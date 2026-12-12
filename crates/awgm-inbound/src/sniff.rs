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
        assert_eq!(stream(b"SSH-2.0-OpenSSH_9.6\r\n", &[]), Peek::Miss);
        assert_eq!(stream(b"GET / FTP/1.0\r\n\r\n", &[]), Peek::Miss);
        let ch = client_hello(Some("example.com"));
        assert_eq!(stream(&ch, &[Sniffer::Http]), Peek::Miss);
        assert_eq!(
            stream(b"GET / HTTP/1.1\r\nHost: a.b\r\n\r\n", &[Sniffer::Tls]),
            Peek::Miss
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
