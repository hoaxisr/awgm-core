use super::options::{Profile, Stage};

pub const MAX_FLIGHT: usize = 256 * 1024;

const METHODS: &[&[u8]] = &[
    b"GET ",
    b"POST ",
    b"HEAD ",
    b"PUT ",
    b"DELETE ",
    b"OPTIONS ",
    b"CONNECT ",
    b"PATCH ",
    b"TRACE ",
];

#[derive(Debug, Default, Clone)]
pub struct HelloView {
    pub handshake: Vec<u8>,
    pub wire: Vec<usize>,
    pub end: usize,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HostPositions {
    pub start: usize,
    pub end: usize,
    pub extension: usize,
    pub extlen: usize,
    pub mid: usize,
}

fn be16(b: &[u8], p: usize) -> Option<usize> {
    Some(usize::from(u16::from_be_bytes([
        *b.get(p)?,
        *b.get(p + 1)?,
    ])))
}

pub fn initial_tls_record(b: &[u8]) -> bool {
    !b.is_empty() && b[0] == 22 && (b.len() < 2 || b[1] == 3) && (b.len() < 3 || b[2] <= 3)
}

pub fn client_hello(b: &[u8]) -> Result<Option<HelloView>, String> {
    let mut v = HelloView::default();
    let mut p = 0;
    loop {
        if b.len() - p < 5 {
            return Ok(None);
        }
        if b[p] != 22 || b[p + 1] != 3 {
            return Err("desync: expected TLS handshake record".into());
        }
        let n = usize::from(u16::from_be_bytes([b[p + 3], b[p + 4]]));
        if n == 0 || n > 18432 {
            return Err("desync: invalid TLS record length".into());
        }
        if b.len() - p - 5 < n {
            return Ok(None);
        }
        v.handshake.extend_from_slice(&b[p + 5..p + 5 + n]);
        v.wire.extend(p + 5..p + 5 + n);
        p += 5 + n;
        if v.handshake.len() >= 4 {
            if v.handshake[0] != 1 {
                return Err("desync: first handshake is not ClientHello".into());
            }
            let h = &v.handshake;
            let size = 4 + (usize::from(h[1]) << 16) + (usize::from(h[2]) << 8) + usize::from(h[3]);
            if size > MAX_FLIGHT {
                return Err("desync: ClientHello exceeds buffer limit".into());
            }
            if v.handshake.len() >= size {
                v.handshake.truncate(size);
                v.wire.truncate(size);
                v.end = p;
                return Ok(Some(v));
            }
        }
    }
}

pub fn middle_sld(host: &[u8]) -> usize {
    let labels: Vec<&[u8]> = host.split(|c| *c == b'.').collect();
    let idx = labels.len().saturating_sub(2);
    let prefix: usize = labels[..idx].iter().map(|l| l.len() + 1).sum();
    prefix + labels[idx].len() / 2
}

pub fn tls_positions(v: &HelloView) -> Option<HostPositions> {
    let h = &v.handshake;
    if h.len() < 39 {
        return None;
    }
    let mut p = 39 + usize::from(h[38]);
    p += 2 + be16(h, p)?;
    if p >= h.len() {
        return None;
    }
    p += 1 + usize::from(h[p]);
    let extlen = p;
    let limit = p + 2 + be16(h, p)?;
    p += 2;
    if limit > h.len() {
        return None;
    }
    while p + 4 <= limit {
        let n = be16(h, p + 2)?;
        let next = p + 4 + n;
        if next > limit {
            return None;
        }
        if be16(h, p)? == 0 && n >= 5 {
            let s = p + 9;
            let l = be16(h, p + 7)?;
            if s + l > next || l == 0 {
                return None;
            }
            let host = &h[s..s + l];
            return Some(HostPositions {
                start: v.wire[s],
                end: v.wire[s + l - 1] + 1,
                extension: v.wire[p],
                extlen: v.wire[extlen],
                mid: *v.wire.get(s + middle_sld(host))?,
            });
        }
        p = next;
    }
    None
}

pub(crate) fn http_positions(b: &[u8]) -> Option<HostPositions> {
    let mut offset = 0;
    let mut rest = b;
    loop {
        let (line, next) = match rest.windows(2).position(|w| w == b"\r\n") {
            Some(i) => (&rest[..i], Some(&rest[i + 2..])),
            None => (rest, None),
        };
        if let Some(colon) = line.iter().position(|c| *c == b':')
            && line[..colon].eq_ignore_ascii_case(b"host")
        {
            let mut s = colon + 1;
            while s < line.len() && (line[s] == b' ' || line[s] == b'\t') {
                s += 1;
            }
            let mut e = line.len();
            while e > s && (line[e - 1] == b' ' || line[e - 1] == b'\t') {
                e -= 1;
            }
            if s < e {
                let host = &line[s..e];
                return Some(HostPositions {
                    start: offset + s,
                    end: offset + e,
                    extension: offset,
                    extlen: offset + colon,
                    mid: offset + s + middle_sld(host),
                });
            }
        }
        offset += line.len() + 2;
        rest = next?;
    }
}

pub fn flight_hostname(b: &[u8]) -> Option<HostPositions> {
    if initial_tls_record(b) {
        return tls_positions(&client_hello(b).ok()??);
    }
    http_positions(b)
}

pub fn flight_complete(b: &[u8]) -> Result<bool, String> {
    if b.is_empty() {
        return Ok(false);
    }
    if b[0] == 22 {
        return Ok(client_hello(b)?.is_some());
    }
    for m in METHODS {
        if b.starts_with(m) || m.starts_with(b) {
            return Ok(b.windows(4).any(|w| w == b"\r\n\r\n"));
        }
    }
    Ok(true)
}

pub fn payload_type(b: &[u8]) -> &'static str {
    if initial_tls_record(b) && matches!(client_hello(b), Ok(Some(_))) {
        return "tls_client_hello";
    }
    if METHODS.iter().any(|m| b.starts_with(m)) && b.windows(4).any(|w| w == b"\r\n\r\n") {
        return "http_req";
    }
    "unknown"
}

fn extensions_position(b: &[u8]) -> Option<usize> {
    let v = client_hello(b).ok()??;
    let h = &v.handshake;
    if h.len() < 39 {
        return None;
    }
    let mut p = 39 + usize::from(h[38]);
    p += 2 + be16(h, p)?;
    if p >= h.len() {
        return None;
    }
    p += 1 + usize::from(h[p]);
    if be16(h, p)? > h.len() - p - 2 {
        return None;
    }
    v.wire.get(p).copied()
}

fn second_last_label_is_short(host: &[u8]) -> bool {
    let labels: Vec<&[u8]> = host.split(|c| *c == b'.').collect();
    labels.len() >= 2 && labels[labels.len() - 2].len() == 1
}

pub fn position(b: &[u8], token: &str) -> Option<usize> {
    let len = b.len() as i64;
    let bounded = |n: i64| (n >= 0 && n < len).then_some(n as usize);
    if let Ok(n) = token.parse::<i64>() {
        return bounded(if n < 0 { n + len } else { n });
    }
    let (base, delta) = match token.find(['+', '-']) {
        Some(i) => (&token[..i], token[i..].parse::<i64>().ok()?),
        None => (token, 0),
    };
    if base == "extlen" {
        return bounded(extensions_position(b)? as i64 + delta);
    }
    let hp = flight_hostname(b)?;
    let n = match base {
        "sni" | "host" => hp.start,
        "endhost" => hp.end,
        "sniext" => {
            let v = client_hello(b).ok()??;
            let i = v.wire.iter().position(|w| *w == hp.extension)?;
            *v.wire.get(i + 4)?
        }
        "midsld" if !initial_tls_record(b) => {
            let host = &b[hp.start..hp.end];
            if host.iter().rposition(|c| *c == b'.').is_none_or(|i| i == 0) {
                return None;
            }
            hp.mid + usize::from(second_last_label_is_short(host))
        }
        "midsld" => {
            let v = client_hello(b).ok()??;
            let logical = tls_positions(&HelloView {
                wire: (0..v.handshake.len()).collect(),
                handshake: v.handshake.clone(),
                end: 0,
            })?;
            let host = &v.handshake[logical.start..logical.end];
            if !host.contains(&b'.') {
                return None;
            }
            *v.wire
                .get(logical.mid + usize::from(second_last_label_is_short(host)))?
        }
        _ => return None,
    };
    bounded(n as i64 + delta)
}

pub fn cuts(b: &[u8], spec: &str) -> Vec<usize> {
    let mut out: Vec<usize> = spec
        .split(',')
        .filter_map(|t| position(b, t))
        .filter(|n| *n > 0)
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

pub fn record_split(b: &[u8], cuts: &[usize]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(b.len() + 5 * cuts.len());
    let mut used = vec![false; cuts.len()];
    let mut p = 0;
    while p < b.len() {
        if b.len() - p < 5 || b[p] != 22 {
            out.extend_from_slice(&b[p..]);
            break;
        }
        let end = p + 5 + usize::from(u16::from_be_bytes([b[p + 3], b[p + 4]]));
        if end > b.len() {
            return Err("desync: truncated TLS record".into());
        }
        let mut start = p + 5;
        for (i, cut) in cuts.iter().copied().map(Some).chain([None]).enumerate() {
            let cut = cut.unwrap_or(end);
            if cut <= start || cut > end {
                continue;
            }
            if let Some(u) = used.get_mut(i) {
                *u = true;
            }
            out.extend_from_slice(&b[p..p + 3]);
            out.extend_from_slice(&((cut - start) as u16).to_be_bytes());
            out.extend_from_slice(&b[start..cut]);
            start = cut;
        }
        p = end;
    }
    if let Some(i) = used.iter().position(|u| !u) {
        return Err(format!(
            "desync: TLS record split {} is in a record header or boundary",
            cuts[i]
        ));
    }
    Ok(out)
}

fn port_matches(p: &Profile, port: u16) -> bool {
    let ports = p.ports.as_deref().unwrap_or(&[]);
    ports.is_empty()
        || ports.iter().any(|spec| {
            super::options::parse_ports(spec).is_ok_and(|(a, z)| (a..=z).contains(&i64::from(port)))
        })
}

pub fn payload_matches(filter: Option<&Vec<String>>, kind: &str) -> bool {
    let f = filter.map(Vec::as_slice).unwrap_or(&[]);
    f.is_empty() || f.iter().any(|x| x == "all" || x == kind)
}

pub fn select_profile<'a>(
    profiles: &'a [Profile],
    network: &str,
    port: u16,
    kind: &str,
) -> Option<&'a Profile> {
    profiles.iter().find(|p| {
        p.network == network
            && (kind.is_empty() || payload_matches(p.payload.as_ref(), kind))
            && port_matches(p, port)
    })
}

pub fn matching_stages<'a>(stages: &'a [Stage], kind: &str) -> Vec<&'a Stage> {
    stages
        .iter()
        .filter(|s| payload_matches(s.payload.as_ref(), kind))
        .collect()
}

pub fn raw_stage(s: &Stage) -> bool {
    !matches!(s.kind.as_str(), "split" | "tlsrec" | "oob")
}
