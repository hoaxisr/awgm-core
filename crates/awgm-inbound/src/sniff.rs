use std::net::IpAddr;
use std::time::Duration;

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
mod tests {
    use super::*;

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
