use portable_atomic::{AtomicU64, Ordering};
use std::time::Duration;

use super::options::{Rec, raw_mode};
use crate::v2::fake::{self, Ext, Rng, parse_hello};
use crate::v2::flight::{
    HelloView, HostPositions, client_hello, cuts, http_positions, initial_tls_record, position,
    record_split, tls_positions,
};
use crate::v2::frame::RawPacket;
use crate::v2::options::{Stage, b64, go_quote};
use crate::v2::tcp::{Mods, Step, chain_flags, chain_host_part, chain_ttl};

const SNI_ERR: &str = "desync: malformed ClientHello or missing SNI";
const HOST_ERR: &str = "desync: HTTP Host missing";
const MAX_QUEUED: usize = 20 << 10;

static POOL: AtomicU64 = AtomicU64::new(0);

pub fn wraps(o: &Rec) -> bool {
    !matches!(o.s("mode"), "" | "none") || !o.s("http_mod").is_empty()
}

pub fn needs_raw(o: &Rec) -> bool {
    raw_mode(o.s("mode"))
        || !o.s("segment_order").is_empty()
        || o.i("ipfrag") != 0
        || o.i("seqovl") != 0
        || o.i("wsize") != 0
}

pub fn needs_ttl(o: &Rec) -> bool {
    o.recs("chain")
        .unwrap_or(&[])
        .iter()
        .any(|s| !s.s("ip_autottl").is_empty())
}

fn fake_mode(mode: &str) -> bool {
    matches!(
        mode,
        "fake" | "fake_split" | "fake_disorder" | "hostfakesplit" | "oob" | "disoob"
    )
}

fn identity(h: &[u8]) -> HelloView {
    HelloView {
        handshake: h.to_vec(),
        wire: (0..h.len()).collect(),
        end: 0,
    }
}

fn be16(b: &[u8], p: usize) -> usize {
    usize::from(u16::from_be_bytes([b[p], b[p + 1]]))
}

fn add16(b: &mut [u8], p: usize, delta: i64) {
    let v = (be16(b, p) as i64 + delta) as u16;
    b[p..p + 2].copy_from_slice(&v.to_be_bytes());
}

fn hostname(b: &[u8]) -> Result<HostPositions, String> {
    if initial_tls_record(b) {
        let v = client_hello(b)?.ok_or("desync: incomplete ClientHello")?;
        return tls_positions(&v).ok_or_else(|| SNI_ERR.into());
    }
    http_positions(b).ok_or_else(|| HOST_ERR.into())
}

pub fn positions(b: &[u8], spec: &str) -> Result<Vec<usize>, String> {
    let spec = if spec.is_empty() { "1" } else { spec };
    let mut hp: Option<HostPositions> = None;
    let mut out = Vec::new();
    for token in spec.split(',') {
        let token = token.trim();
        if token.is_empty() {
            return Err("desync: empty split marker".into());
        }
        let n = match token.parse::<i64>() {
            Ok(n) => n,
            Err(_) => {
                let (base, delta) = match token.as_bytes()[1..]
                    .iter()
                    .position(|c| *c == b'+' || *c == b'-')
                {
                    Some(i) => {
                        let d = token[i + 1..].parse::<i64>().map_err(|_| {
                            format!("desync: invalid split offset {}", go_quote(token))
                        })?;
                        (&token[..i + 1], d)
                    }
                    None => (token, 0),
                };
                let h = match hp {
                    Some(h) => h,
                    None => {
                        let h = if b[0] == 22 {
                            let v = client_hello(b)?.ok_or("desync: incomplete ClientHello")?;
                            tls_positions(&v).ok_or(SNI_ERR)?
                        } else {
                            http_positions(b).ok_or(HOST_ERR)?
                        };
                        hp = Some(h);
                        h
                    }
                };
                let n = match base {
                    "sni" | "host" => h.start,
                    "endhost" => h.end,
                    "sniext" => h.extension,
                    "extlen" => h.extlen,
                    "midsld" => h.mid,
                    _ => {
                        return Err(format!("desync: unknown split marker {}", go_quote(base)));
                    }
                };
                n as i64 + delta
            }
        };
        if n <= 0 || n >= b.len() as i64 {
            return Err(format!(
                "desync: split {} outside first flight ({} bytes)",
                go_quote(token),
                b.len()
            ));
        }
        out.push(n as usize);
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

pub fn segment_order(
    spec: &str,
    bounds: &[usize],
    host: Option<(usize, usize)>,
) -> Result<Vec<usize>, String> {
    let n = bounds.len() - 1;
    let mut order: Vec<usize> = (0..n).collect();
    match spec {
        "" | "forward" => {}
        "reverse" => order.reverse(),
        "sni_last" => {
            let (hs, he) = host
                .filter(|(s, e)| e > s)
                .ok_or("desync: sni_last requires a parsed hostname")?;
            order.sort_by_key(|&i| bounds[i] < he && bounds[i + 1] > hs);
        }
        _ => {
            let parts: Vec<&str> = spec.split(',').collect();
            if parts.len() != n {
                return Err(format!(
                    "desync: segment order has {} entries for {n} segments",
                    parts.len()
                ));
            }
            let mut seen = vec![false; n];
            for (i, p) in parts.iter().enumerate() {
                match p.parse::<usize>() {
                    Ok(v) if v >= 1 && v <= n && !seen[v - 1] => {
                        seen[v - 1] = true;
                        order[i] = v - 1;
                    }
                    _ => {
                        return Err(format!(
                            "desync: invalid segment permutation {}",
                            go_quote(spec)
                        ));
                    }
                }
            }
        }
    }
    Ok(order)
}

fn fitted_hostname(name: &str, n: usize) -> Vec<u8> {
    let name = if name.is_empty() {
        "www.example.com"
    } else {
        name
    };
    let b = name.as_bytes();
    if b.len() >= n {
        return b[b.len() - n..].to_vec();
    }
    if n == b.len() + 1 {
        return [b"a", b].concat();
    }
    [vec![b'a'; n - b.len() - 1], vec![b'.'], b.to_vec()].concat()
}

pub fn host_decoy(b: &[u8], name: &str) -> Result<Vec<u8>, String> {
    let mut out = b.to_vec();
    if initial_tls_record(b) {
        let v = client_hello(b)?.ok_or("desync: incomplete host decoy source")?;
        let hp = tls_positions(&identity(&v.handshake)).ok_or(SNI_ERR)?;
        for (i, c) in fitted_hostname(name, hp.end - hp.start).iter().enumerate() {
            out[v.wire[hp.start + i]] = *c;
        }
        out.truncate(v.wire[v.wire.len() - 1] + 1);
        return Ok(out);
    }
    let hp = http_positions(b).ok_or(HOST_ERR)?;
    out[hp.start..hp.end].copy_from_slice(&fitted_hostname(name, hp.end - hp.start));
    let end = out
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("desync: incomplete HTTP host decoy source")?;
    out.truncate(end + 4);
    Ok(out)
}

pub fn fake_payload(real: &[u8], sni: &str, host: &str, custom: &[u8]) -> Result<Vec<u8>, String> {
    if !custom.is_empty() {
        return Ok(custom.to_vec());
    }
    if real[0] == 22 {
        let v = client_hello(real)?.ok_or("desync: incomplete fake source")?;
        let mut h = v.handshake;
        let hp = tls_positions(&identity(&h)).ok_or(SNI_ERR)?;
        let sni = if sni.is_empty() {
            "www.example.com"
        } else {
            sni
        };
        let delta = sni.len() as i64 - (hp.end - hp.start) as i64;
        h.splice(hp.start..hp.end, sni.bytes());
        add16(&mut h, hp.extension + 2, delta);
        h[hp.extension + 4..hp.extension + 6]
            .copy_from_slice(&(sni.len() as u16 + 3).to_be_bytes());
        h[hp.extension + 7..hp.extension + 9].copy_from_slice(&(sni.len() as u16).to_be_bytes());
        add16(&mut h, hp.extlen, delta);
        let n = h.len() - 4;
        h[1..4].copy_from_slice(&(n as u32).to_be_bytes()[1..]);
        let mut out = Vec::with_capacity(h.len() + 5);
        for c in h.chunks(16384) {
            out.extend_from_slice(&[22, 3, 1]);
            out.extend_from_slice(&(c.len() as u16).to_be_bytes());
            out.extend_from_slice(c);
        }
        return Ok(out);
    }
    let hp = http_positions(real).ok_or(HOST_ERR)?;
    let host = if host.is_empty() {
        "www.example.com"
    } else {
        host
    };
    Ok([&real[..hp.start], host.as_bytes(), &real[hp.end..]].concat())
}

pub fn transform_fake_tls(
    fake: &[u8],
    randomize: bool,
    target: i64,
    template: &str,
    rng: Rng,
) -> Result<Vec<u8>, String> {
    if !(0..=60000).contains(&target) {
        return Err("desync: fake TLS size must be between 0 and 60000".into());
    }
    if !matches!(template, "" | "original" | "compact") {
        return Err(format!(
            "desync: unknown fake TLS template {}",
            go_quote(template)
        ));
    }
    if !randomize && target == 0 && template != "compact" {
        return Ok(fake.to_vec());
    }
    let v = match client_hello(fake) {
        Err(e) => return Err(format!("desync: fake TLS requires a TLS ClientHello: {e}")),
        Ok(None) => return Err("desync: fake TLS requires a complete TLS ClientHello".into()),
        Ok(Some(v)) => v,
    };
    let mut h = parse_hello(&v.handshake)?;
    let mut exts: Vec<Ext> = std::mem::take(&mut h.exts)
        .into_iter()
        .filter(|e| template != "compact" || matches!(e.id, 0 | 10 | 13 | 43 | 45 | 51))
        .filter(|e| target == 0 || e.id != 21)
        .collect();
    if randomize {
        rng(&mut h.handshake[6..38]);
        rng(&mut h.handshake[39..h.session_end]);
        for e in exts.iter_mut().filter(|e| e.id == 51) {
            let mut p = 2;
            while p < e.data.len() {
                let n = be16(&e.data, p + 2);
                rng(&mut e.data[p + 4..p + 4 + n]);
                p += 4 + n;
            }
        }
    }
    let mut base = h.handshake[..h.ext_start].to_vec();
    let mut has_ext = h.ext_start < h.handshake.len() || !exts.is_empty();
    let mut ext_size: usize = exts.iter().map(|e| 4 + e.data.len()).sum();
    let base_size = base.len() + ext_size + if has_ext { 2 } else { 0 };
    let mut records = base_size.div_ceil(16384);
    let mut padding = None;
    if target != 0 {
        let t = target as usize;
        let fit = (1..=4usize).find_map(|count| {
            let payload = t.checked_sub(5 * count)?;
            if payload < base_size || payload > 16384 * count || payload < count {
                return None;
            }
            let delta = payload - base_size;
            let overhead = if has_ext { 4 } else { 6 };
            if delta != 0 && delta < overhead {
                return None;
            }
            Some((count, (delta != 0).then(|| delta - overhead)))
        });
        let Some((count, pad)) = fit else {
            return Err(format!(
                "desync: fake TLS target size {target} cannot fit ClientHello and padding (minimum {})",
                base_size + 5 * base_size.div_ceil(16384)
            ));
        };
        records = count;
        padding = pad;
        has_ext |= pad.is_some();
    }
    if let Some(pad) = padding {
        let e = Ext {
            id: 21,
            data: vec![0; pad],
        };
        if exts.last().is_some_and(|l| l.id == 41) {
            let last = exts.pop();
            exts.push(e);
            exts.extend(last);
        } else {
            exts.push(e);
        }
        ext_size += 4 + pad;
    }
    if ext_size > 65535 {
        return Err("desync: fake TLS extensions exceed 65535 bytes".into());
    }
    if has_ext {
        base.extend_from_slice(&(ext_size as u16).to_be_bytes());
        for e in &exts {
            base.extend_from_slice(&e.id.to_be_bytes());
            base.extend_from_slice(&(e.data.len() as u16).to_be_bytes());
            base.extend_from_slice(&e.data);
        }
    }
    let n = base.len() - 4;
    base[1..4].copy_from_slice(&(n as u32).to_be_bytes()[1..]);
    let mut out = Vec::with_capacity(base.len() + 5 * records);
    let mut rest = &base[..];
    for remaining in (1..=records).rev() {
        let n = 16384.min(rest.len() - (remaining - 1));
        out.extend_from_slice(&[22, fake[1], fake[2]]);
        out.extend_from_slice(&(n as u16).to_be_bytes());
        out.extend_from_slice(&rest[..n]);
        rest = &rest[n..];
    }
    Ok(out)
}

fn http_token(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c)
}

fn http_domain_end(host: &str) -> Result<usize, String> {
    let fail = || {
        Err(format!(
            "desync: invalid HTTP Host authority {}",
            go_quote(host)
        ))
    };
    if host.is_empty() {
        return fail();
    }
    let mut domain_end = host.len();
    let mut port = "";
    if let Some(inner) = host.strip_prefix('[') {
        let Some(end) = inner.find(']') else {
            return fail();
        };
        let ok = inner[..end].parse::<std::net::Ipv6Addr>().is_ok();
        if !ok {
            return fail();
        }
        let after = &inner[end + 1..];
        if !after.is_empty() {
            let Some(p) = after.strip_prefix(':') else {
                return fail();
            };
            if p.is_empty() {
                return fail();
            }
            port = p;
        }
        domain_end = 0;
    } else {
        if let Some(colon) = host.find(':') {
            domain_end = colon;
            port = &host[colon + 1..];
            if port.is_empty() {
                return fail();
            }
        }
        if domain_end == 0
            || !host.as_bytes()[..domain_end]
                .iter()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'))
        {
            return fail();
        }
    }
    if !port.is_empty()
        && (!port.bytes().all(|c| c.is_ascii_digit()) || port.parse::<u16>().is_err())
    {
        return fail();
    }
    Ok(domain_end)
}

pub fn transform_http(b: &[u8], mods: &str) -> Result<Vec<u8>, String> {
    if mods.is_empty() {
        return Ok(b.to_vec());
    }
    let (mut header_case, mut domain_case, mut remove_space) = (false, false, false);
    for m in mods.split(',') {
        match m.trim() {
            "hcsmix" => header_case = true,
            "dcsmix" => domain_case = true,
            "rmspace" => remove_space = true,
            _ => return Err(format!("desync: unknown HTTP modification {}", go_quote(m))),
        }
    }
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"HEAD ",
        b"POST ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"CONNECT ",
        b"PATCH ",
        b"TRACE ",
    ];
    if !METHODS.iter().any(|m| b.starts_with(m)) {
        return Ok(b.to_vec());
    }
    let end = b
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("desync: incomplete HTTP request headers (CRLF required)")?;
    let head = &b[..end];
    let mut lines = Vec::new();
    let mut rest = head;
    while let Some(i) = rest.windows(2).position(|w| w == b"\r\n") {
        lines.push(&rest[..i]);
        rest = &rest[i + 2..];
    }
    lines.push(rest);
    let parts: Vec<&[u8]> = lines[0].split(|c| *c == b' ').collect();
    if parts.len() != 3 || !matches!(parts[2], b"HTTP/1.0" | b"HTTP/1.1") {
        return Err("desync: malformed HTTP request line".into());
    }
    if parts[1].is_empty()
        || (parts[1][0] != b'/' && !(parts[0] == b"OPTIONS" && parts[1] == b"*"))
        || parts[0] == b"CONNECT"
    {
        return Err("desync: unsafe HTTP request target for Host transformation".into());
    }
    let mut host: Option<(usize, usize, usize)> = None;
    let mut offset = lines[0].len() + 2;
    for line in &lines[1..] {
        let colon = match line.iter().position(|c| *c == b':') {
            Some(c) if c > 0 => c,
            _ => return Err("desync: malformed HTTP header or obsolete folding".into()),
        };
        if !line[..colon].iter().all(|c| http_token(*c)) {
            return Err("desync: invalid HTTP header name".into());
        }
        if line[colon + 1..]
            .iter()
            .any(|c| (*c < 32 && *c != b'\t') || *c == 127)
        {
            return Err("desync: invalid HTTP header value (CRLF required)".into());
        }
        if line[..colon].eq_ignore_ascii_case(b"host") {
            if host.is_some() {
                return Err("desync: duplicate HTTP Host is ambiguous".into());
            }
            host = Some((offset, offset + colon, offset + line.len()));
        }
        offset += line.len() + 2;
    }
    let Some((host_start, host_colon, host_end)) = host else {
        return Ok(b.to_vec());
    };
    let (mut vs, mut ve) = (host_colon + 1, host_end);
    while vs < ve && matches!(b[vs], b' ' | b'\t') {
        vs += 1;
    }
    while ve > vs && matches!(b[ve - 1], b' ' | b'\t') {
        ve -= 1;
    }
    let domain_end = http_domain_end(&String::from_utf8_lossy(&b[vs..ve]))?;
    let mut out = b.to_vec();
    if header_case {
        out[host_start..host_colon].copy_from_slice(b"hOsT");
    }
    if domain_case {
        let mut upper = false;
        for c in &mut out[vs..vs + domain_end] {
            if c.is_ascii_alphabetic() {
                *c = if upper {
                    c.to_ascii_uppercase()
                } else {
                    c.to_ascii_lowercase()
                };
                upper = !upper;
            }
        }
    }
    if remove_space && vs > host_colon + 1 {
        let ows = out[host_colon + 1..vs].to_vec();
        out.copy_within(vs..host_end, host_colon + 1);
        out[host_end - ows.len()..host_end].copy_from_slice(&ows);
    }
    Ok(out)
}

fn genuine(p: &RawPacket) -> bool {
    !p.fake
        && !p.decoy
        && p.fooling.is_empty()
        && p.ttl == 0
        && p.mods.is_none_or(|m| {
            m.seq == 0
                && m.ack == 0
                && m.ts == 0
                && !m.md5
                && !m.badsum
                && m.flags_set == 0
                && m.flags_unset == 0
        })
}

#[derive(Default)]
struct Out {
    steps: Vec<Step>,
    sent: Vec<(i64, Vec<u8>)>,
}

impl Out {
    fn covers(&self, b: &[u8], next: &RawPacket) -> bool {
        if b.is_empty() || b.len() > MAX_QUEUED {
            return false;
        }
        let mut ok = vec![false; b.len()];
        let extra = genuine(next).then_some((next.offset, &next.payload));
        for (off, payload) in self.sent.iter().map(|(o, p)| (*o, p)).chain(extra) {
            for (i, c) in payload.iter().enumerate() {
                let at = off + i as i64;
                if at < 0 {
                    continue;
                }
                match b.get(at as usize) {
                    Some(x) if x == c => ok[at as usize] = true,
                    Some(_) => {}
                    None => break,
                }
            }
        }
        ok.iter().all(|x| *x)
    }

    fn send(&mut self, p: RawPacket) {
        if genuine(&p) {
            self.sent.push((p.offset, p.payload.clone()));
        }
        self.steps.push(Step::Raw(p));
    }

    fn send_real(&mut self, b: &[u8], p: RawPacket) {
        if self.covers(b, &p) {
            self.steps.push(Step::Covered(b.to_vec()));
        }
        self.send(p);
    }

    fn pause(&mut self, nanos: i64) {
        if nanos > 0 {
            self.steps
                .push(Step::Pause(Duration::from_nanos(nanos as u64)));
        }
    }

    fn write(&mut self, b: &[u8]) {
        if !b.is_empty() {
            self.steps.push(Step::Write(b.to_vec()));
        }
    }
}

fn write_all(b: Vec<u8>) -> Vec<Step> {
    if b.is_empty() {
        Vec::new()
    } else {
        vec![Step::Write(b)]
    }
}

pub fn plan(
    o: &Rec,
    b: Vec<u8>,
    transform: bool,
    raw: bool,
    incoming_ttl: i32,
    rng: Rng,
) -> Result<Vec<Step>, String> {
    if b.is_empty() || !transform {
        return Ok(write_all(b));
    }
    if o.s("mode") == "chain" {
        return chain(o, b, incoming_ttl, rng);
    }
    let mut b = transform_http(&b, o.s("http_mod"))?;
    let mut mode = o.s("mode");
    if mode.is_empty() || mode == "none" {
        return Ok(write_all(b));
    }
    let is_tls = initial_tls_record(&b);
    let mut host = hostname(&b);
    let tlsrec_pos = o.s("tlsrec_pos");
    let tlsrec_first = o.b("tlsrec_first");
    let mut specs = vec![o.s("split_pos")];
    if is_tls && mode == "tlsrec" && !tlsrec_pos.is_empty() {
        specs = vec![tlsrec_pos];
    } else if is_tls && tlsrec_first {
        specs.push(tlsrec_pos);
    }
    let named = specs.iter().flat_map(|s| s.split(',')).any(|p| {
        p.trim()
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_lowercase)
    });
    let order_opt = o.s("segment_order");
    let replace_mode = o.s("hostfake_mode") == "replace";
    if host.is_err() && (named || order_opt == "sni_last" || replace_mode) {
        return Ok(write_all(b));
    }
    if mode == "tlsrec" && !is_tls {
        if !raw {
            return Ok(write_all(b));
        }
        mode = "split";
    }
    let mut spec = o.s("split_pos");
    if spec.is_empty() && (mode == "tlsrec" || tlsrec_first) && is_tls {
        spec = "midsld";
    }
    if is_tls && (mode == "tlsrec" || tlsrec_first) {
        let record_spec = if tlsrec_pos.is_empty() {
            spec
        } else {
            tlsrec_pos
        };
        let record_cuts = positions(&b, record_spec)?;
        b = record_split(&b, &record_cuts)?;
        host = hostname(&b);
    }
    let (ipfrag, seqovl, wsize) = (o.i("ipfrag"), o.i("seqovl"), o.i("wsize"));
    let mut cut_list = if mode == "tlsrec" {
        let mut c = Vec::new();
        let mut p = 0;
        while p + 5 <= b.len() && b[p] == 22 {
            p += 5 + be16(&b, p + 3);
            if p < b.len() {
                c.push(p);
            }
        }
        c
    } else {
        match positions(&b, spec) {
            Ok(c) => c,
            Err(_)
                if matches!(mode, "fake" | "oob")
                    && ipfrag == 0
                    && seqovl == 0
                    && wsize == 0
                    && !tlsrec_first =>
            {
                Vec::new()
            }
            Err(e) => return Err(e),
        }
    };
    let replace_host = mode == "hostfakesplit" && replace_mode;
    if replace_host && let Ok(hp) = &host {
        if hp.start > 0 {
            cut_list.push(hp.start);
        }
        if hp.end < b.len() {
            cut_list.push(hp.end);
        }
        cut_list.sort_unstable();
        cut_list.dedup();
    }
    let bounds: Vec<usize> = [0]
        .into_iter()
        .chain(cut_list.iter().copied())
        .chain([b.len()])
        .collect();
    let order_spec = if order_opt.is_empty() && (mode.contains("disorder") || mode == "disoob") {
        "reverse"
    } else {
        order_opt
    };
    let host_range = host.as_ref().ok().map(|h| (h.start, h.end));
    let order = segment_order(order_spec, &bounds, host_range)?;
    let placement = o.s("fake_placement");
    let interleaved = matches!(placement, "between" | "before_between");
    if interleaved && order.len() < 2 {
        return Err("desync: interleaved fake placement needs at least two segments".into());
    }
    let mut fake = Vec::new();
    if fake_mode(mode) && (!o.s("fake_payload").is_empty() || host.is_ok()) {
        let mut sni = o.s("fake_sni").to_string();
        if let Some(pool) = o.strs("fake_sni_pool").filter(|p| !p.is_empty()) {
            let i = POOL.fetch_add(1, Ordering::Relaxed) % pool.len() as u64;
            sni = pool[i as usize].clone();
        }
        if replace_host {
            let name = if is_tls {
                sni.as_str()
            } else {
                o.s("fake_host")
            };
            fake = host_decoy(&b, name)?;
        } else {
            let custom = b64(o.s("fake_payload")).unwrap_or_default();
            fake = fake_payload(&b, &sni, o.s("fake_host"), &custom)?;
            if is_tls {
                fake = transform_fake_tls(
                    &fake,
                    o.b("fake_tls_random"),
                    o.i("fake_tls_size"),
                    o.s("fake_tls_template"),
                    rng,
                )?;
            }
        }
    }
    let delay = o.i("delay");
    let mut fake_delay = o.i("fake_delay");
    if fake_delay == 0 && !o.explicit("fake_delay") {
        fake_delay = delay;
    }
    let fake_packet = RawPacket {
        payload: fake,
        fake: !replace_host,
        decoy: replace_host,
        fooling: o.s("fooling").to_string(),
        ttl: o.i("ttl") as u8,
        fragment: ipfrag as usize,
        window: wsize as u16,
        urgent: matches!(mode, "oob" | "disoob"),
        ..RawPacket::default()
    };
    let send_fake = |out: &mut Out| {
        if fake_packet.payload.is_empty() {
            return;
        }
        for _ in 0..o.i("repeats").max(1) {
            out.send(fake_packet.clone());
            out.pause(fake_delay);
        }
    };
    let mut out = Out::default();
    if placement != "between" {
        send_fake(&mut out);
    }
    if raw {
        let real = !order_spec.is_empty()
            || interleaved
            || replace_host
            || ipfrag != 0
            || seqovl != 0
            || wsize != 0;
        if real {
            let chunk = if ipfrag > 0 { 60000 } else { 1200 };
            for (step, &idx) in order.iter().enumerate() {
                let (mut start, end) = (bounds[idx], bounds[idx + 1]);
                if seqovl > 0 && start > 0 {
                    start = start.saturating_sub(seqovl as usize);
                }
                let mut off = start;
                while off < end {
                    let n = (end - off).min(chunk);
                    let p = RawPacket {
                        payload: b[off..off + n].to_vec(),
                        offset: off as i64,
                        fragment: ipfrag as usize,
                        window: wsize as u16,
                        ..RawPacket::default()
                    };
                    out.send_real(&b, p);
                    off += n;
                }
                out.pause(delay);
                if interleaved && step + 1 < order.len() {
                    send_fake(&mut out);
                }
            }
        }
        out.steps.push(Step::Rest(b.clone()));
    }
    if matches!(mode, "fake" | "oob") {
        out.write(&b);
        return Ok(out.steps);
    }
    let mut start = 0;
    for end in cut_list.iter().copied().chain([b.len()]) {
        out.write(&b[start..end]);
        start = end;
        if end < b.len() {
            out.pause(delay);
        }
    }
    Ok(out.steps)
}

fn chain_packets(
    b: &[u8],
    stages: &[Rec],
    incoming_ttl: i32,
    rng: Rng,
) -> Result<Vec<RawPacket>, String> {
    super::options::validate_chain(stages)?;
    if !initial_tls_record(b) {
        return Ok(Vec::new());
    }
    let Some(v) = client_hello(b)? else {
        return Ok(Vec::new());
    };
    let b = &b[..v.end];
    let mut packets = Vec::new();
    for stage in stages {
        let kind = stage.s("kind");
        let data = if stage.s("blob").is_empty() {
            b.to_vec()
        } else {
            fake::tls_blob(Some(b), stage.s("blob"), stage.s("tls_mod"), &mut *rng)?
        };
        let random_ipid = stage.s("ip_id") == "rnd";
        let mods = Mods {
            seq: stage.i("tcp_seq"),
            ack: stage.i("tcp_ack"),
            ts: stage.i("tcp_ts"),
            ts_first: stage.b("tcp_ts_up"),
            md5: stage.b("tcp_md5"),
            badsum: stage.b("badsum"),
            random_ipid,
            flags_set: chain_flags(stage.s("tcp_flags_set")),
            flags_unset: chain_flags(stage.s("tcp_flags_unset")),
            ..Mods::default()
        };
        let real_mods = Mods {
            ts_first: stage.b("tcp_ts_up"),
            random_ipid,
            ..Mods::default()
        };
        let ttl = chain_ttl(
            &Stage {
                ip_ttl: stage.i("ip_ttl"),
                ip_autottl: stage.s("ip_autottl").to_string(),
                ..Stage::default()
            },
            incoming_ttl,
        ) as u8;
        let split_real = matches!(kind, "hostfakesplit" | "fakedsplit" | "fakeddisorder");
        let repeats = stage.i("repeats").max(1);
        let mut add = |payload: &[u8], offset: i64, fake: bool| {
            let (m, hop, reps) = if !fake && split_real {
                (real_mods, 0, 1)
            } else {
                (mods, ttl, repeats)
            };
            for (k, part) in payload.chunks(60000).enumerate() {
                for _ in 0..reps {
                    packets.push(RawPacket {
                        payload: part.to_vec(),
                        offset: offset + (k * 60000) as i64,
                        ttl: hop,
                        mods: Some(m),
                        ..RawPacket::default()
                    });
                }
            }
        };
        let seqovl = stage.i("seqovl").max(0) as usize;
        let overlap = |part: &[u8], offset: usize, n: usize| -> (Vec<u8>, i64) {
            (
                [vec![0; n], part.to_vec()].concat(),
                offset as i64 - n as i64,
            )
        };
        let mut handled = false;
        match kind {
            "fake" => add(&data, 0, true),
            "multisplit" | "multidisorder" => {
                let c = cuts(&data, stage.s("pos"));
                if c.is_empty() {
                    continue;
                }
                let bounds: Vec<usize> = [0]
                    .into_iter()
                    .chain(c.iter().copied())
                    .chain([data.len()])
                    .collect();
                for step in 0..bounds.len() - 1 {
                    let idx = if kind == "multidisorder" {
                        bounds.len() - 2 - step
                    } else {
                        step
                    };
                    let (start, end) = (bounds[idx], bounds[idx + 1]);
                    let n = if (kind == "multisplit" && idx == 0)
                        || (kind == "multidisorder" && idx == 1 && seqovl < c[0])
                    {
                        seqovl
                    } else {
                        0
                    };
                    let (part, off) = overlap(&data[start..end], start, n);
                    add(&part, off, !stage.s("blob").is_empty());
                }
                handled = true;
            }
            "fakedsplit" | "fakeddisorder" => {
                let first = stage.s("pos").split(',').next().unwrap_or("");
                let Some(pos) = position(&data, first).filter(|p| *p != 0) else {
                    continue;
                };
                let bounds = [0, pos, data.len()];
                let order: &[usize] = if kind == "fakeddisorder" {
                    &[1, 0]
                } else {
                    &[0, 1]
                };
                for (step, &idx) in order.iter().enumerate() {
                    let (start, end) = (bounds[idx], bounds[idx + 1]);
                    let zero = vec![0u8; end - start];
                    add(&zero, start as i64, true);
                    let n = if seqovl > 0
                        && ((kind == "fakedsplit" && idx == 0)
                            || (kind == "fakeddisorder" && idx == 1 && seqovl < pos))
                    {
                        seqovl
                    } else {
                        0
                    };
                    let (part, off) = overlap(&data[start..end], start, n);
                    add(&part, off, false);
                    if step != 0 || !stage.b("nofake2") {
                        add(&zero, start as i64, true);
                    }
                }
                handled = true;
            }
            "hostfakesplit" => {
                let Ok(hp) = hostname(&data) else {
                    continue;
                };
                let fake_host = chain_host_part(&data, hp, stage.s("host"), &mut *rng)?;
                add(&data[..hp.start], 0, false);
                add(&fake_host, hp.start as i64, true);
                let mid = Some(stage.s("midhost"))
                    .filter(|m| !m.is_empty())
                    .and_then(|m| position(&data, m))
                    .filter(|m| *m > hp.start && *m < hp.end);
                match mid {
                    Some(mid) => {
                        add(&data[hp.start..mid], hp.start as i64, false);
                        add(&data[mid..hp.end], mid as i64, false);
                    }
                    None => add(&data[hp.start..hp.end], hp.start as i64, false),
                }
                if !stage.b("nofake2") {
                    add(&fake_host, hp.start as i64, true);
                }
                if stage.b("disorder_after") && data.len() - 1 > hp.end {
                    add(&data[data.len() - 1..], (data.len() - 1) as i64, false);
                    add(&data[hp.end..data.len() - 1], hp.end as i64, false);
                } else {
                    add(&data[hp.end..], hp.end as i64, false);
                }
                handled = true;
            }
            "tcpseg" => {
                let mut parts = stage.s("pos").split(',');
                let first = position(&data, parts.next().unwrap_or(""));
                let last = position(&data, parts.next().unwrap_or(""));
                if first.is_none() && last.is_none() {
                    continue;
                }
                let start = first.unwrap_or(0);
                let end = last.unwrap_or(data.len() - 1);
                if start <= end {
                    let (part, off) = overlap(&data[start..=end], start, seqovl);
                    add(&part, off, !stage.s("blob").is_empty());
                }
            }
            _ => {}
        }
        if handled && !stage.b("nodrop") {
            break;
        }
    }
    Ok(packets)
}

fn chain(o: &Rec, b: Vec<u8>, incoming_ttl: i32, rng: Rng) -> Result<Vec<Step>, String> {
    let stages = o.recs("chain").unwrap_or(&[]);
    let packets = chain_packets(&b, stages, incoming_ttl, rng)?;
    let mut out = Out::default();
    if !packets.is_empty() {
        out.steps.push(Step::Prepare(
            packets.iter().any(|p| p.mods.is_some_and(|m| m.ts != 0)),
        ));
    }
    for p in packets {
        out.send_real(&b, p);
        out.pause(o.i("delay"));
    }
    out.steps.push(Step::Rest(b.clone()));
    out.write(&b);
    Ok(out.steps)
}
