use std::net::IpAddr;
use std::time::Duration;

use awgm_desync::parser::{QuicCryptoReassembler, decrypt_quic_initial, read_varint};
use awgm_router::Sniffer;

pub(crate) const TIMEOUT: Duration = Duration::from_millis(300);

const STREAM_DEFAULT: &[Sniffer] = &[
    Sniffer::Tls,
    Sniffer::Http,
    Sniffer::Dns,
    Sniffer::BitTorrent,
    Sniffer::Ssh,
    Sniffer::Rdp,
];

const PACKET_DEFAULT: &[Sniffer] = &[
    Sniffer::Dns,
    Sniffer::Quic,
    Sniffer::Stun,
    Sniffer::BitTorrent,
    Sniffer::Dtls,
    Sniffer::Ntp,
];

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Peek {
    Found(&'static str, Option<String>),
    More,
    Miss,
}

pub(crate) fn skip(port: u16) -> bool {
    matches!(port, 25 | 465 | 587 | 143 | 993 | 110 | 995)
}

fn is_stream(s: Sniffer) -> bool {
    STREAM_DEFAULT.contains(&s)
}

pub(crate) fn has_stream(list: &[Sniffer]) -> bool {
    list.is_empty() || list.iter().any(|s| is_stream(*s))
}

pub(crate) fn stream(data: &[u8], list: &[Sniffer]) -> Peek {
    if data.is_empty() {
        return Peek::More;
    }
    let list = if list.is_empty() {
        STREAM_DEFAULT
    } else {
        list
    };
    let mut more = false;
    for s in list {
        let r = match s {
            Sniffer::Tls => tls(data),
            Sniffer::Http => http(data),
            Sniffer::Dns => stream_dns(data),
            Sniffer::BitTorrent => bittorrent(data),
            Sniffer::Ssh => ssh(data),
            Sniffer::Rdp => rdp(data),
            _ => Peek::Miss,
        };
        match r {
            Peek::Found(..) => return r,
            Peek::More => more = true,
            Peek::Miss => {}
        }
    }
    if more { Peek::More } else { Peek::Miss }
}

pub(crate) fn has_packet(list: &[Sniffer]) -> bool {
    list.is_empty() || list.iter().any(|s| PACKET_DEFAULT.contains(s))
}

#[cfg(test)]
pub(crate) fn packet(pkts: &[&[u8]], list: &[Sniffer]) -> Peek {
    packet_sniff(pkts, list).0
}

pub(crate) fn packet_sniff(pkts: &[&[u8]], list: &[Sniffer]) -> (Peek, Option<String>) {
    let Some(&data) = pkts.first() else {
        return (Peek::More, None);
    };
    let list = if list.is_empty() {
        PACKET_DEFAULT
    } else {
        list
    };
    let mut more = false;
    for s in list {
        let hit = match s {
            Sniffer::Quic => match quic(pkts) {
                (Peek::More, _) => {
                    more = true;
                    None
                }
                (Peek::Miss, _) => None,
                found => return found,
            },
            Sniffer::Dns => dns_query(data).then_some("dns"),
            Sniffer::Stun => stun(data).then_some("stun"),
            Sniffer::BitTorrent => {
                (utp(data).is_some() || udp_tracker(data) || dht(data)).then_some("bittorrent")
            }
            Sniffer::Dtls => dtls(data).then_some("dtls"),
            Sniffer::Ntp => ntp(data).then_some("ntp"),
            _ => None,
        };
        if let Some(p) = hit {
            return (Peek::Found(p, None), None);
        }
    }
    (if more { Peek::More } else { Peek::Miss }, None)
}

fn quic(pkts: &[&[u8]]) -> (Peek, Option<String>) {
    let mut reasm = None;
    for (i, p) in pkts.iter().enumerate() {
        let added = decrypt_quic_initial(p).and_then(|d| {
            let r = reasm.get_or_insert_with(QuicCryptoReassembler::new);
            r.add_decrypted_initial(&d).map(|done| (done, d))
        });
        match added {
            Ok((true, d)) => {
                let Some(r) = reasm.as_ref() else {
                    break;
                };
                let sni = r.parse_client_hello().ok().and_then(|h| h.sni);
                let client = r
                    .handshake_bytes()
                    .and_then(Hello::parse)
                    .map(|h| quic_client(&frame_types(&d.plaintext), &h).to_string());
                return (
                    Peek::Found("quic", sni.and_then(|s| hostname(&s.host))),
                    client,
                );
            }
            Ok((false, _)) => {}
            Err(_) if i == 0 => return (Peek::Miss, None),
            Err(_) => return (Peek::Found("quic", None), None),
        }
    }
    (Peek::More, None)
}

fn frame_types(plain: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut p = 0;
    let skip = |p: &mut usize, n: u64| -> Option<u64> {
        let mut last = 0;
        for _ in 0..n {
            let (v, len) = read_varint(plain, *p)?;
            *p += len;
            last = v;
        }
        Some(last)
    };
    while let Some(&t) = plain.get(p) {
        out.push(t);
        p += 1;
        let ok = match t {
            0 | 1 => Some(()),
            2 | 3 => (|| {
                skip(&mut p, 2)?;
                let ranges = skip(&mut p, 1)?;
                skip(&mut p, 1)?;
                for _ in 0..ranges {
                    skip(&mut p, 2)?;
                }
                if t == 3 {
                    skip(&mut p, 3)?;
                }
                Some(())
            })(),
            6 => skip(&mut p, 2).map(|len| p += len as usize),
            0x1c => skip(&mut p, 3).map(|len| p += len as usize),
            _ => None,
        };
        if ok.is_none() {
            break;
        }
    }
    out
}

#[derive(Default)]
struct Hello {
    ciphers: Vec<u16>,
    exts: Vec<u16>,
    curves: Vec<u16>,
    versions: Vec<u16>,
    sigs: Vec<u16>,
}

impl Hello {
    fn parse(hs: &[u8]) -> Option<Self> {
        let at =
            |i: usize| -> Option<u16> { Some(u16::from_be_bytes([*hs.get(i)?, *hs.get(i + 1)?])) };
        let list = |b: &[u8]| -> Vec<u16> {
            b.chunks_exact(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect()
        };
        let mut h = Hello::default();
        let mut p = 4 + 2 + 32;
        p += 1 + *hs.get(p)? as usize;
        let cs = at(p)? as usize;
        h.ciphers = list(hs.get(p + 2..p + 2 + cs)?);
        p += 2 + cs;
        p += 1 + *hs.get(p)? as usize;
        let end = (p + 2 + at(p)? as usize).min(hs.len());
        p += 2;
        while p + 4 <= end {
            let (kind, len) = (at(p)?, at(p + 2)? as usize);
            let body = hs.get(p + 4..p + 4 + len)?;
            h.exts.push(kind);
            match kind {
                0x0a => h.curves = list(body.get(2..)?),
                0x0d => h.sigs = list(body.get(2..)?),
                0x2b => h.versions = list(body.get(1..)?),
                _ => {}
            }
            p += 4 + len;
        }
        Some(h)
    }
}

fn quic_client(frames: &[u8], h: &Hello) -> &'static str {
    let grease = |v: &u16| v & 0x0f0f == 0x0a0a;
    let only_padding = |f: &[u8]| f.iter().all(|&t| t == 0);
    let count = |t: u8| frames.iter().filter(|&&f| f == t).count();
    if frames.len() == 1 {
        return "firefox";
    }
    if frames.first() == Some(&6) && only_padding(&frames[1..]) {
        if h.versions.len() == 2
            && h.versions.first().is_some_and(grease)
            && h.curves.len() == 5
            && h.curves.first().is_some_and(grease)
        {
            return "safari";
        }
        if h.ciphers == [0x1302] && h.curves == [0x001d] && h.sigs == [0x0403] {
            return "safari";
        }
    }
    if frames.last() == Some(&6) && only_padding(&frames[..frames.len() - 1]) {
        return "quic-go";
    }
    if count(6) > 1 || count(1) > 0 {
        return if h.curves.contains(&0x11ec) || h.exts.contains(&0xff01) {
            "quic-go"
        } else {
            "chromium"
        };
    }
    "unknown"
}

fn stun(d: &[u8]) -> bool {
    d.len() >= 20
        && d[4..8] == [0x21, 0x12, 0xa4, 0x42]
        && d.len() >= 20 + u16::from_be_bytes([d[2], d[3]]) as usize
}

fn utp(d: &[u8]) -> Option<()> {
    if d.len() < 20 || d[0] & 0x0f != 1 || d[0] >> 4 > 4 {
        return None;
    }
    let mut ext = d[1];
    let mut pos = 20;
    while ext != 0 {
        ext = *d.get(pos)?;
        if ext > 4 {
            return None;
        }
        pos += 2 + *d.get(pos + 1)? as usize;
    }
    Some(())
}

fn udp_tracker(d: &[u8]) -> bool {
    d.len() >= 16 && d[..8] == 0x417_2710_1980u64.to_be_bytes() && d[8..12] == [0; 4]
}

fn dtls(d: &[u8]) -> bool {
    d.len() >= 13 && matches!(d[0], 20..=23 | 25) && d[1] == 0xfe && matches!(d[2], 0xff | 0xfd)
}

fn ntp(d: &[u8]) -> bool {
    let at = |i: usize| u32::from_be_bytes([d[i], d[i + 1], d[i + 2], d[i + 3]]);
    d.len() >= 48
        && matches!((d[0] >> 3) & 7, 3 | 4)
        && d[0] & 7 == 3
        && at(4) <= 16 << 16
        && at(8) <= 16 << 16
}

fn dht(d: &[u8]) -> bool {
    if d.first() != Some(&b'd') {
        return false;
    }
    let (mut pos, mut y, mut t) = (1, None, false);
    while d.get(pos).is_some_and(|&b| b != b'e') {
        let Some(key_end) = bencode(d, pos, 0).filter(|_| d[pos].is_ascii_digit()) else {
            return false;
        };
        let Some(end) = bencode(d, key_end, 0) else {
            return false;
        };
        match &d[pos..key_end] {
            b"1:y" => y = Some(&d[key_end..end]),
            b"1:t" => t = true,
            _ => {}
        }
        pos = end;
    }
    pos + 1 == d.len() && t && matches!(y, Some(b"1:q" | b"1:r" | b"1:e"))
}

fn bencode(d: &[u8], pos: usize, depth: u8) -> Option<usize> {
    match *d.get(pos)? {
        b'i' => {
            let digits = pos + 1 + usize::from(d.get(pos + 1) == Some(&b'-'));
            let n = d[digits..]
                .iter()
                .take_while(|b| b.is_ascii_digit())
                .count();
            (n > 0 && d.get(digits + n) == Some(&b'e')).then_some(digits + n + 1)
        }
        b'0'..=b'9' => {
            let n = d[pos..].iter().take_while(|b| b.is_ascii_digit()).count();
            let len: usize = std::str::from_utf8(&d[pos..pos + n]).ok()?.parse().ok()?;
            let start = pos + n + 1;
            (d.get(pos + n) == Some(&b':') && d.len() >= start.checked_add(len)?)
                .then_some(start + len)
        }
        b'l' | b'd' if depth < 16 => {
            let mut p = pos + 1;
            while *d.get(p)? != b'e' {
                p = bencode(d, p, depth + 1)?;
            }
            Some(p + 1)
        }
        _ => None,
    }
}

fn tls(data: &[u8]) -> Peek {
    if data[0] != 0x16 {
        return Peek::Miss;
    }
    if data.len() < 6 {
        return Peek::More;
    }
    if data[1] != 0x03 || data[5] != 0x01 {
        return Peek::Miss;
    }
    let end = 5 + u16::from_be_bytes([data[3], data[4]]) as usize;
    if data.len() < end {
        return Peek::More;
    }
    Peek::Found("tls", tls_sni(&data[..end]))
}

fn tls_sni(data: &[u8]) -> Option<String> {
    let mut pos = 5 + 4 + 2 + 32;
    let sid = *data.get(pos)? as usize;
    pos += 1 + sid;
    let cs = u16::from_be_bytes([*data.get(pos)?, *data.get(pos + 1)?]) as usize;
    pos += 2 + cs;
    let comp = *data.get(pos)? as usize;
    pos += 1 + comp;
    let exts = u16::from_be_bytes([*data.get(pos)?, *data.get(pos + 1)?]) as usize;
    pos += 2;
    let exts_end = (pos + exts).min(data.len());
    while pos + 4 <= exts_end {
        let etype = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let elen = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;
        if pos + elen > exts_end {
            return None;
        }
        if etype == 0 {
            let e = &data[pos..pos + elen];
            if e.len() >= 5 && e[2] == 0 {
                let hlen = u16::from_be_bytes([e[3], e[4]]) as usize;
                return std::str::from_utf8(e.get(5..5 + hlen)?)
                    .ok()
                    .and_then(hostname);
            }
            return None;
        }
        pos += elen;
    }
    None
}

fn is_token(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn http(data: &[u8]) -> Peek {
    let method_len = data.iter().take_while(|&&b| is_token(b)).count();
    if method_len == 0 {
        return Peek::Miss;
    }
    if method_len == data.len() {
        return if method_len < 32 {
            Peek::More
        } else {
            Peek::Miss
        };
    }
    if data[method_len] != b' ' {
        return Peek::Miss;
    }
    let Some(line_end) = data.windows(2).position(|w| w == b"\r\n") else {
        return if data.len() < 8192 && !data.contains(&b'\n') {
            Peek::More
        } else {
            Peek::Miss
        };
    };
    let line = &data[..line_end];
    let Some(version_at) = line.iter().rposition(|&b| b == b' ') else {
        return Peek::Miss;
    };
    if !line[version_at + 1..].starts_with(b"HTTP/1.") {
        return Peek::Miss;
    }
    let Some(head_end) = data.windows(4).position(|w| w == b"\r\n\r\n") else {
        return if data.len() < 8192 {
            Peek::More
        } else {
            Peek::Miss
        };
    };
    let host = data[line_end..head_end]
        .split(|&b| b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
        .find_map(|l| {
            let colon = l.iter().position(|&b| b == b':')?;
            l[..colon]
                .eq_ignore_ascii_case(b"host")
                .then(|| std::str::from_utf8(&l[colon + 1..]).ok())
                .flatten()
        })
        .and_then(|h| {
            let h = h.trim();
            if h.starts_with('[') {
                return None;
            }
            let h = match h.rsplit_once(':') {
                Some((name, port)) if port.parse::<u16>().is_ok() => name,
                _ => h,
            };
            hostname(h)
        });
    Peek::Found("http", host)
}

fn prefix(data: &[u8], want: &[u8], name: &'static str) -> Peek {
    let n = data.len().min(want.len());
    if data[..n] != want[..n] {
        Peek::Miss
    } else if n < want.len() {
        Peek::More
    } else {
        Peek::Found(name, None)
    }
}

fn bittorrent(data: &[u8]) -> Peek {
    prefix(data, b"\x13BitTorrent protocol", "bittorrent")
}

fn ssh(data: &[u8]) -> Peek {
    prefix(data, b"SSH-2.0-", "ssh")
}

pub(crate) fn stream_client(protocol: &str, data: &[u8]) -> Option<String> {
    if protocol != "ssh" {
        return None;
    }
    let rest = &data[8..];
    let line = rest.split(|&b| b == b'\n').next()?;
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    Some(String::from_utf8_lossy(line).into_owned()).filter(|c| !c.is_empty())
}

fn rdp(data: &[u8]) -> Peek {
    const WANT: [Option<u8>; 14] = [
        Some(3),
        Some(0),
        Some(0),
        Some(19),
        Some(14),
        Some(0xe0),
        None,
        None,
        None,
        None,
        None,
        Some(1),
        None,
        Some(8),
    ];
    for (i, w) in WANT.iter().enumerate() {
        let Some(&b) = data.get(i) else {
            return Peek::More;
        };
        if w.is_some_and(|w| w != b) {
            return Peek::Miss;
        }
    }
    Peek::Found("rdp", None)
}

fn stream_dns(data: &[u8]) -> Peek {
    if data.len() < 2 {
        return Peek::More;
    }
    let len = u16::from_be_bytes([data[0], data[1]]) as usize;
    let body = &data[2..];
    if len < 12 || !dns_header_ok(body) {
        return Peek::Miss;
    }
    match body.get(..len) {
        None => Peek::More,
        Some(msg) if dns_query(msg) => Peek::Found("dns", None),
        Some(_) => Peek::Miss,
    }
}

fn dns_header_ok(h: &[u8]) -> bool {
    let u16_at = |i: usize| h.get(i..i + 2).map(|b| u16::from_be_bytes([b[0], b[1]]));
    h.get(2).is_none_or(|&b| b & 0xfe == 0)
        && h.get(3).is_none_or(|&b| b & 0xcf == 0)
        && u16_at(4).is_none_or(|n| n != 0)
        && u16_at(6).is_none_or(|n| n == 0)
        && u16_at(8).is_none_or(|n| n == 0)
}

fn dns_name(m: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let b = *m.get(pos)?;
        match b & 0xc0 {
            0 if b == 0 => return Some(pos + 1),
            0 => pos += 1 + b as usize,
            0xc0 => return m.get(pos + 1).map(|_| pos + 2),
            _ => return None,
        }
    }
}

fn dns_query(m: &[u8]) -> bool {
    if m.len() < 12 || !dns_header_ok(m) {
        return false;
    }
    let count = |i: usize| u16::from_be_bytes([m[i], m[i + 1]]);
    let mut pos = 12;
    for _ in 0..count(4) {
        let Some(p) = dns_name(m, pos) else {
            return false;
        };
        pos = p + 4;
        if pos > m.len() {
            return false;
        }
    }
    for _ in 0..count(10) {
        let Some(p) = dns_name(m, pos).filter(|p| p + 10 <= m.len()) else {
            return false;
        };
        pos = p + 10 + u16::from_be_bytes([m[p + 8], m[p + 9]]) as usize;
        if pos > m.len() {
            return false;
        }
    }
    pos == m.len()
}

fn hostname(raw: &str) -> Option<String> {
    let t = raw.trim().trim_end_matches('.');
    if t.is_empty()
        || t.len() > 255
        || t.bytes()
            .any(|b| b <= 0x20 || b >= 0x7f || b == b'/' || b == b'[' || b == b']')
        || t.parse::<IpAddr>().is_ok()
    {
        return None;
    }
    Some(t.to_ascii_lowercase())
}

#[cfg(test)]
pub(crate) fn client_hello(sni: Option<&str>) -> Vec<u8> {
    let mut ext = Vec::new();
    if let Some(name) = sni {
        let n = name.as_bytes();
        ext.extend_from_slice(&0u16.to_be_bytes());
        ext.extend_from_slice(&((n.len() + 5) as u16).to_be_bytes());
        ext.extend_from_slice(&((n.len() + 3) as u16).to_be_bytes());
        ext.push(0);
        ext.extend_from_slice(&(n.len() as u16).to_be_bytes());
        ext.extend_from_slice(n);
    }
    ext.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[7u8; 32]);
    body.push(0);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01, 0x01, 0x00]);
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);
    let mut hs = vec![0x01, 0, 0, 0];
    hs[1..4].copy_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend_from_slice(&body);
    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use awgm_desync::parser::QuicVersion;

    #[test]
    fn a_client_hello_gives_tls_and_its_server_name() {
        let ch = client_hello(Some("Www.Example.COM"));
        assert_eq!(
            stream(&ch, &[]),
            Peek::Found("tls", Some("www.example.com".into()))
        );
        assert_eq!(stream(&client_hello(None), &[]), Peek::Found("tls", None));
    }

    #[test]
    fn a_split_client_hello_asks_for_more_data() {
        let ch = client_hello(Some("example.com"));
        for cut in [1, 5, 6, ch.len() - 1] {
            assert_eq!(stream(&ch[..cut], &[]), Peek::More, "cut at {cut}");
        }
        assert_eq!(stream(&[], &[]), Peek::More);
    }

    #[test]
    fn an_http_request_gives_http_and_its_host_without_port() {
        let req =
            b"POST /x HTTP/1.1\r\nUser-Agent: t\r\nhost: Api.Example.com:8080\r\n\r\n\x00\xff";
        assert_eq!(
            stream(req, &[]),
            Peek::Found("http", Some("api.example.com".into()))
        );
        assert_eq!(
            stream(b"GET / HTTP/1.0\r\n\r\n", &[]),
            Peek::Found("http", None)
        );
        assert_eq!(
            stream(b"GET / HTTP/1.1\r\nHost: 10.0.0.1\r\n\r\n", &[]),
            Peek::Found("http", None)
        );
        assert_eq!(
            stream(b"GET / HTTP/1.1\r\nHost: [2001:db8::1]:80\r\n\r\n", &[]),
            Peek::Found("http", None)
        );
        let long = format!("GET / HTTP/1.1\r\nHost: {}.com\r\n\r\n", "a".repeat(256));
        assert_eq!(stream(long.as_bytes(), &[]), Peek::Found("http", None));
    }

    #[test]
    fn a_partial_http_request_asks_for_more_data() {
        for part in [&b"GE"[..], b"GET /ind", b"GET / HTTP/1.1\r\nHost: a.b\r\n"] {
            assert_eq!(stream(part, &[]), Peek::More, "{part:?}");
        }
    }

    #[test]
    fn binary_or_unlisted_protocols_are_missed_at_once() {
        assert_eq!(stream(b"\x00\x01\x02\x03", &[]), Peek::Miss);
        assert_eq!(stream(b"GET / FTP/1.0\r\n\r\n", &[]), Peek::Miss);
        let ch = client_hello(Some("example.com"));
        assert_eq!(stream(&ch, &[Sniffer::Http]), Peek::Miss);
        assert_eq!(
            stream(b"GET / HTTP/1.1\r\nHost: a.b\r\n\r\n", &[Sniffer::Tls]),
            Peek::Miss
        );
    }

    fn dns_query(flags: [u8; 2]) -> Vec<u8> {
        let mut q = vec![0x12, 0x34, flags[0], flags[1], 0, 1, 0, 0, 0, 0, 0, 1];
        q.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
        q.extend_from_slice(&[0, 0, 0x29, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
        q
    }

    fn framed(q: &[u8]) -> Vec<u8> {
        [&(q.len() as u16).to_be_bytes()[..], q].concat()
    }

    #[test]
    fn a_length_framed_dns_query_is_dns() {
        let m = framed(&dns_query([0x01, 0x00]));
        assert_eq!(stream(&m, &[]), Peek::Found("dns", None));
        for cut in [1, 2, 7, m.len() - 1] {
            assert_eq!(
                stream(&m[..cut], &[Sniffer::Dns]),
                Peek::More,
                "cut at {cut}"
            );
        }
    }

    #[test]
    fn dns_responses_short_frames_and_trailing_bytes_are_not_dns() {
        let only = &[Sniffer::Dns];
        assert_eq!(stream(&framed(&dns_query([0x81, 0x80])), only), Peek::Miss);
        assert_eq!(
            stream(&framed(&dns_query([0x81, 0x80]))[..6], only),
            Peek::Miss
        );
        assert_eq!(
            stream(&framed(&dns_query([0x01, 0x00])[..11]), only),
            Peek::Miss
        );
        let mut extra = dns_query([0x01, 0x00]);
        extra.push(0);
        assert_eq!(stream(&framed(&extra), only), Peek::Miss);
        for (at, v) in [(5, 0), (7, 1), (9, 1)] {
            let mut bad = dns_query([0x01, 0x00]);
            bad[at] = v;
            assert_eq!(stream(&framed(&bad), only), Peek::Miss, "byte {at}");
        }
        for flags in [
            [0x05, 0x00],
            [0x09, 0x00],
            [0x01, 0x80],
            [0x01, 0x40],
            [0x01, 0x03],
        ] {
            assert_eq!(
                stream(&framed(&dns_query(flags)), only),
                Peek::Miss,
                "{flags:?}"
            );
        }
        assert_eq!(
            stream(&framed(&dns_query([0x01, 0x20])), only),
            Peek::Found("dns", None)
        );
    }

    #[test]
    fn a_bittorrent_handshake_is_bittorrent() {
        let hs = [&b"\x13BitTorrent protocol"[..], &[0u8; 8], &[0xaa; 40]].concat();
        assert_eq!(stream(&hs, &[]), Peek::Found("bittorrent", None));
        assert_eq!(stream(&hs[..20], &[]), Peek::Found("bittorrent", None));
        assert_eq!(stream(&hs[..7], &[Sniffer::BitTorrent]), Peek::More);
        assert_eq!(
            stream(b"\x13BitTorrenT", &[Sniffer::BitTorrent]),
            Peek::Miss
        );
        assert_eq!(
            stream(b"\x12BitTorrent", &[Sniffer::BitTorrent]),
            Peek::Miss
        );
    }

    #[test]
    fn an_ssh_2_banner_is_ssh() {
        assert_eq!(
            stream(b"SSH-2.0-OpenSSH_9.6\r\n", &[]),
            Peek::Found("ssh", None)
        );
        assert_eq!(
            stream(b"SSH-2.0-", &[Sniffer::Ssh]),
            Peek::Found("ssh", None)
        );
        assert_eq!(stream(b"SSH-2.", &[Sniffer::Ssh]), Peek::More);
        assert_eq!(stream(b"SSH-1.99-x\r\n", &[Sniffer::Ssh]), Peek::Miss);
    }

    #[test]
    fn an_x224_request_with_rdp_negotiation_is_rdp() {
        let req = [3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 3, 0, 0, 0];
        assert_eq!(stream(&req, &[]), Peek::Found("rdp", None));
        assert_eq!(
            stream(&req[..14], &[Sniffer::Rdp]),
            Peek::Found("rdp", None)
        );
        for cut in [1, 4, 6, 12, 13] {
            assert_eq!(
                stream(&req[..cut], &[Sniffer::Rdp]),
                Peek::More,
                "cut at {cut}"
            );
        }
        for (at, v) in [(1, 1), (3, 20), (4, 15), (5, 0xd0), (11, 2), (13, 9)] {
            let mut bad = req;
            bad[at] = v;
            assert_eq!(stream(&bad, &[Sniffer::Rdp]), Peek::Miss, "byte {at}");
        }
        let mut any_flags = req;
        any_flags[12] = 0xff;
        any_flags[6] = 0xff;
        assert_eq!(
            stream(&any_flags, &[Sniffer::Rdp]),
            Peek::Found("rdp", None)
        );
    }

    fn found(d: &[u8], list: &[Sniffer]) -> Option<&'static str> {
        match packet(&[d], list) {
            Peek::Found(p, _) => Some(p),
            _ => None,
        }
    }

    pub(crate) fn initial(version: QuicVersion, pn: u64, frames: &[u8]) -> Vec<u8> {
        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        awgm_desync::parser::seal_quic_initial(version, &dcid, &[1, 2], &[], pn, frames, 1200)
            .unwrap()
    }

    pub(crate) fn crypto(offset: u8, data: &[u8]) -> Vec<u8> {
        let len = data.len() as u16 | 0x4000;
        [&[0x06, 0x40, offset][..], &len.to_be_bytes(), data].concat()
    }

    pub(crate) fn quic_hello(sni: &str) -> Vec<u8> {
        client_hello(Some(sni))[5..].to_vec()
    }

    fn ext(kind: u16, data: &[u8]) -> Vec<u8> {
        [
            &kind.to_be_bytes()[..],
            &(data.len() as u16).to_be_bytes(),
            data,
        ]
        .concat()
    }

    fn u16s(list: &[u16]) -> Vec<u8> {
        list.iter().flat_map(|v| v.to_be_bytes()).collect()
    }

    fn list16(kind: u16, list: &[u16]) -> Vec<u8> {
        let body = u16s(list);
        ext(
            kind,
            &[&(body.len() as u16).to_be_bytes()[..], &body].concat(),
        )
    }

    fn hello(ciphers: &[u16], exts: &[Vec<u8>]) -> Vec<u8> {
        let exts = exts.concat();
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[7u8; 32]);
        body.push(0);
        body.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
        body.extend_from_slice(&u16s(ciphers));
        body.extend_from_slice(&[1, 0]);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        let mut hs = vec![0x01, 0, 0, 0];
        hs[1..4].copy_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend_from_slice(&body);
        hs
    }

    fn versions(list: &[u16]) -> Vec<u8> {
        let body = u16s(list);
        ext(0x2b, &[&[body.len() as u8][..], &body].concat())
    }

    fn client_of(frames: &[u8], pad_to: usize) -> Option<String> {
        let dcid = [9u8; 8];
        let p = awgm_desync::parser::seal_quic_initial(
            QuicVersion::V1,
            &dcid,
            &[],
            &[],
            0,
            frames,
            pad_to,
        )
        .unwrap();
        packet_sniff(&[&p], &[]).1
    }

    #[test]
    fn the_initial_frame_layout_and_hello_name_the_quic_client() {
        let plain = hello(&[0x1301], &[list16(0x0a, &[0x1d, 0x17])]);
        let c = |frames: &[u8], pad| client_of(frames, pad).unwrap();
        assert_eq!(c(&crypto(0, &plain), 0), "firefox");
        assert_eq!(
            c(&[&[0u8; 30][..], &crypto(0, &plain)].concat(), 0),
            "quic-go"
        );
        let (a, b) = plain.split_at(30);
        let two = [crypto(0, a), crypto(30, b)].concat();
        assert_eq!(c(&two, 1200), "chromium");
        assert_eq!(
            c(&[&crypto(0, &plain)[..], &[1]].concat(), 1200),
            "chromium"
        );
        assert_eq!(c(&crypto(0, &plain), 1200), "unknown");
        let kyber = hello(&[0x1301], &[list16(0x0a, &[0x11ec, 0x1d])]);
        let (a, b) = kyber.split_at(30);
        assert_eq!(c(&[crypto(0, a), crypto(30, b)].concat(), 1200), "quic-go");
        let renego = hello(&[0x1301], &[ext(0xff01, &[0])]);
        assert_eq!(
            c(&[&crypto(0, &renego)[..], &[1]].concat(), 1200),
            "quic-go"
        );
    }

    #[test]
    fn safari_is_told_by_grease_versions_and_curves_or_its_single_suite() {
        let c = |plain: &[u8]| client_of(&crypto(0, plain), 1200).unwrap();
        let grease = hello(
            &[0x1301],
            &[
                versions(&[0x3a3a, 0x0304]),
                list16(0x0a, &[0x8a8a, 0x1d, 0x17, 0x18, 0x19]),
            ],
        );
        assert_eq!(c(&grease), "safari");
        let four = hello(
            &[0x1301],
            &[
                versions(&[0x3a3a, 0x0304]),
                list16(0x0a, &[0x8a8a, 0x1d, 0x17, 0x18]),
            ],
        );
        assert_eq!(c(&four), "unknown");
        let no_grease = hello(
            &[0x1301],
            &[
                versions(&[0x0304, 0x0303]),
                list16(0x0a, &[0x8a8a, 0x1d, 0x17, 0x18, 0x19]),
            ],
        );
        assert_eq!(c(&no_grease), "unknown");
        let single = hello(&[0x1302], &[list16(0x0a, &[0x1d]), list16(0x0d, &[0x0403])]);
        assert_eq!(c(&single), "safari");
        let other_sig = hello(&[0x1302], &[list16(0x0a, &[0x1d]), list16(0x0d, &[0x0804])]);
        assert_eq!(c(&other_sig), "unknown");
        let ab = crypto(0, &single);
        assert_eq!(
            client_of(&[&[0u8; 3][..], &ab].concat(), 1200).unwrap(),
            "unknown"
        );
    }

    #[test]
    fn only_quic_names_a_packet_client() {
        assert_eq!(packet_sniff(&[&dns_query([0x01, 0x00])], &[]).1, None);
        let p = initial(QuicVersion::V1, 0, &crypto(0, &quic_hello("a.example.com")));
        assert_eq!(packet_sniff(&[&p], &[]).1.as_deref(), Some("unknown"));
    }

    #[test]
    fn a_quic_initial_gives_quic_and_its_server_name() {
        for v in [QuicVersion::V1, QuicVersion::V2, QuicVersion::Draft29] {
            let p = initial(v, 0, &crypto(0, &quic_hello("Video.Example.com")));
            assert_eq!(
                packet(&[&p], &[]),
                Peek::Found("quic", Some("video.example.com".into())),
                "{v:?}"
            );
        }
    }

    #[test]
    fn a_client_hello_split_over_two_initials_needs_both() {
        let hs = quic_hello("split.example.com");
        let (a, b) = hs.split_at(40);
        let p1 = initial(QuicVersion::V1, 0, &crypto(0, a));
        let p2 = initial(QuicVersion::V1, 1, &crypto(40, b));
        assert_eq!(packet(&[&p1], &[]), Peek::More);
        assert_eq!(packet(&[&p2], &[Sniffer::Quic]), Peek::More);
        let both = Peek::Found("quic", Some("split.example.com".into()));
        assert_eq!(packet(&[&p1, &p2], &[]), both);
        assert_eq!(packet(&[&p2, &p1], &[Sniffer::Quic]), both);
        assert_eq!(packet(&[&p1, b"junk"], &[]), Peek::Found("quic", None));
        assert_eq!(packet(&[&p1], &[Sniffer::Dns, Sniffer::Stun]), Peek::Miss);
    }

    #[test]
    fn a_damaged_initial_is_not_quic() {
        let mut p = initial(QuicVersion::V1, 0, &crypto(0, &quic_hello("a.example.com")));
        let last = p.len() - 1;
        p[last] ^= 1;
        assert_eq!(packet(&[&p], &[Sniffer::Quic]), Peek::Miss);
        assert_eq!(packet(&[&[0xc0; 1200][..]], &[Sniffer::Quic]), Peek::Miss);
    }

    #[test]
    fn a_dns_query_datagram_is_dns() {
        assert_eq!(found(&dns_query([0x01, 0x00]), &[]), Some("dns"));
        assert_eq!(found(&dns_query([0x81, 0x80]), &[]), None);
    }

    #[test]
    fn a_stun_message_is_stun() {
        let mut m = vec![0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42];
        m.extend_from_slice(&[9; 12]);
        assert_eq!(found(&m, &[]), Some("stun"));
        let mut long = m.clone();
        long[3] = 8;
        assert_eq!(found(&long, &[]), None);
        long.extend_from_slice(&[0; 8]);
        assert_eq!(found(&long, &[]), Some("stun"));
        m[7] = 0x43;
        assert_eq!(found(&m, &[]), None);
        assert_eq!(found(&long[..19], &[]), None);
    }

    fn utp(first: u8, ext: u8, tail: &[u8]) -> Vec<u8> {
        let mut p = vec![first, ext];
        p.extend_from_slice(&[7; 18]);
        p.extend_from_slice(tail);
        p
    }

    #[test]
    fn a_utp_packet_is_bittorrent() {
        assert_eq!(found(&utp(0x41, 0, &[]), &[]), Some("bittorrent"));
        assert_eq!(found(&utp(0x01, 0, &[]), &[]), Some("bittorrent"));
        assert_eq!(
            found(&utp(0x21, 2, &[0, 8, 1, 2, 3, 4, 5, 6, 7, 8]), &[]),
            Some("bittorrent")
        );
        assert_eq!(found(&utp(0x21, 1, &[4, 0, 0, 2]), &[]), Some("bittorrent"));
        assert_eq!(found(&utp(0x51, 0, &[]), &[]), None);
        assert_eq!(found(&utp(0x42, 0, &[]), &[]), None);
        assert_eq!(found(&utp(0x21, 1, &[5, 0]), &[]), None);
        assert_eq!(found(&utp(0x21, 1, &[]), &[]), None);
        assert_eq!(found(&utp(0x21, 1, &[4]), &[]), None);
        assert_eq!(found(&utp(0x41, 0, &[])[..19], &[]), None);
    }

    #[test]
    fn a_udp_tracker_connect_is_bittorrent() {
        let mut c = vec![0, 0, 0x04, 0x17, 0x27, 0x10, 0x19, 0x80, 0, 0, 0, 0];
        c.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(found(&c, &[Sniffer::BitTorrent]), Some("bittorrent"));
        assert_eq!(found(&c[..15], &[Sniffer::BitTorrent]), None);
        c[11] = 1;
        assert_eq!(found(&c, &[Sniffer::BitTorrent]), None);
    }

    #[test]
    fn a_dht_query_or_reply_is_bittorrent() {
        let id = [0xab; 20];
        let q = [&b"d1:ad2:id20:"[..], &id, b"e1:q4:ping1:t2:aa1:y1:qe"].concat();
        let r = [
            &b"d1:rd2:id20:"[..],
            &id,
            b"5:nodesl2:xxee1:t2:aa1:v4:LT\x01\x001:y1:re",
        ]
        .concat();
        let e = b"d1:eli201e23:A Generic Error Ocurrede1:t2:aa1:y1:ee";
        for m in [&q[..], &r, e] {
            assert_eq!(
                found(m, &[Sniffer::BitTorrent]),
                Some("bittorrent"),
                "{m:?}"
            );
            assert_eq!(found(m, &[]), Some("bittorrent"), "{m:?}");
        }
        let no_y = [&b"d1:ad2:id20:"[..], &id, b"e1:q4:ping1:t2:aae"].concat();
        let no_t = [&b"d1:ad2:id20:"[..], &id, b"e1:q4:ping1:y1:qe"].concat();
        let bad_y = [&b"d1:ad2:id20:"[..], &id, b"e1:q4:ping1:t2:aa1:y1:xe"].concat();
        let trailing = [&q[..], b"x"].concat();
        let short_str = [&b"d1:ad2:id21:"[..], &id, b"e1:q4:ping1:t2:aa1:y1:qe"].concat();
        let deep = [&b"d1:t1:a1:y1:q1:x"[..], &[b'l'; 40], &[b'e'; 40], b"e"].concat();
        for m in [
            &no_y[..],
            &no_t,
            &bad_y,
            &trailing,
            &q[..q.len() - 1],
            &short_str,
            &deep,
            b"de",
            b"d",
        ] {
            assert_eq!(found(m, &[Sniffer::BitTorrent]), None, "{m:?}");
        }
        assert_eq!(
            found(b"d1:ti-3e1:y1:qe", &[Sniffer::BitTorrent]),
            Some("bittorrent")
        );
        assert_eq!(found(b"d1:ti-e1:y1:qe", &[Sniffer::BitTorrent]), None);
        assert_eq!(found(b"d1:ti3x1:y1:qe", &[Sniffer::BitTorrent]), None);
        assert_eq!(
            found(b"d1:t1:a1:y1:qe", &[Sniffer::Dns, Sniffer::Stun]),
            None
        );
    }

    #[test]
    fn a_dtls_record_is_dtls() {
        let mut r = vec![22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 40];
        assert_eq!(found(&r, &[]), Some("dtls"));
        r[2] = 0xff;
        assert_eq!(found(&r, &[]), Some("dtls"));
        for (at, v) in [(0, 24), (1, 0xfd), (2, 0xfe)] {
            let mut bad = r.clone();
            bad[at] = v;
            assert_eq!(found(&bad, &[]), None, "byte {at}");
        }
        assert_eq!(found(&r[..12], &[]), None);
    }

    #[test]
    fn an_ntp_client_request_is_ntp() {
        let mut p = vec![0u8; 48];
        for first in [0x23, 0x1b, 0xe3] {
            p[0] = first;
            assert_eq!(found(&p, &[]), Some("ntp"), "{first:#x}");
        }
        for first in [0x24, 0x13, 0x2b] {
            p[0] = first;
            assert_eq!(found(&p, &[]), None, "{first:#x}");
        }
        p[0] = 0x23;
        p[4..8].copy_from_slice(&0x0010_0000u32.to_be_bytes());
        p[8..12].copy_from_slice(&0x0010_0000u32.to_be_bytes());
        assert_eq!(found(&p, &[]), Some("ntp"));
        p[7] = 1;
        assert_eq!(found(&p, &[]), None);
        p[7] = 0;
        p[11] = 1;
        assert_eq!(found(&p, &[]), None);
        assert_eq!(found(&[0x23; 47], &[]), None);
    }

    #[test]
    fn stream_only_sniffer_lists_have_nothing_for_packets() {
        assert!(has_packet(&[]));
        assert!(has_packet(&[Sniffer::Tls, Sniffer::BitTorrent]));
        assert!(!has_packet(&[
            Sniffer::Tls,
            Sniffer::Http,
            Sniffer::Ssh,
            Sniffer::Rdp
        ]));
        assert_eq!(found(&dns_query([0x01, 0x00]), &[Sniffer::Stun]), None);
    }

    #[test]
    fn packet_only_sniffer_lists_have_nothing_for_streams() {
        assert!(has_stream(&[]));
        assert!(has_stream(&[Sniffer::Quic, Sniffer::Tls]));
        assert!(!has_stream(&[Sniffer::Quic, Sniffer::Stun]));
    }

    #[test]
    fn mail_ports_where_the_server_speaks_first_are_never_sniffed() {
        for p in [25, 465, 587, 143, 993, 110, 995] {
            assert!(skip(p));
        }
        assert!(!skip(443) && !skip(80) && !skip(22));
    }
}
