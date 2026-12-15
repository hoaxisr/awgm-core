use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::io::{AsyncRead, AsyncReadExt};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Network {
    Tcp,
    Udp,
}

impl Network {
    pub fn as_str(self) -> &'static str {
        match self {
            Network::Tcp => "tcp",
            Network::Udp => "udp",
        }
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TargetAddr {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl TargetAddr {
    pub fn from_host_port(host: &str, port: u16) -> Self {
        let clean = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);
        match clean.parse::<IpAddr>() {
            Ok(ip) => TargetAddr::Ip(SocketAddr::new(ip, port)),
            Err(_) => TargetAddr::Domain(host.to_string(), port),
        }
    }

    pub fn parse_host_port(s: &str) -> io::Result<Self> {
        if let Ok(sa) = s.parse::<SocketAddr>() {
            return Ok(TargetAddr::Ip(sa));
        }
        let (host, port_str) = s.rsplit_once(':').ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid target addr: {s}"),
            )
        })?;
        let port: u16 = port_str.parse().map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("invalid port in: {s}"))
        })?;
        Ok(Self::from_host_port(host, port))
    }

    pub fn host_string(&self) -> String {
        match self {
            TargetAddr::Ip(sa) => sa.ip().to_string(),
            TargetAddr::Domain(d, _) => d.clone(),
        }
    }

    pub fn domain(&self) -> Option<&str> {
        match self {
            TargetAddr::Domain(d, _) => Some(d.as_str()),
            TargetAddr::Ip(_) => None,
        }
    }

    pub fn ip(&self) -> Option<IpAddr> {
        match self {
            TargetAddr::Ip(sa) => Some(sa.ip()),
            TargetAddr::Domain(_, _) => None,
        }
    }

    pub fn port(&self) -> u16 {
        match self {
            TargetAddr::Ip(sa) => sa.port(),
            TargetAddr::Domain(_, p) => *p,
        }
    }

    pub fn to_host_port(&self) -> String {
        match self {
            TargetAddr::Ip(SocketAddr::V4(v4)) => format!("{}:{}", v4.ip(), v4.port()),
            TargetAddr::Ip(SocketAddr::V6(v6)) => format!("[{}]:{}", v6.ip(), v6.port()),
            TargetAddr::Domain(d, p) => format!("{d}:{p}"),
        }
    }

    /// Encode address in SOCKS5 / Shadowsocks wire format:
    /// ATYP=1 (IPv4), ATYP=3 (Domain), ATYP=4 (IPv6), followed by port BE.
    pub fn encode_socks5(&self, out: &mut Vec<u8>) -> io::Result<()> {
        match self {
            TargetAddr::Ip(SocketAddr::V4(v4)) => {
                out.push(0x01);
                out.extend_from_slice(&v4.ip().octets());
                out.extend_from_slice(&v4.port().to_be_bytes());
            }
            TargetAddr::Ip(SocketAddr::V6(v6)) => {
                out.push(0x04);
                out.extend_from_slice(&v6.ip().octets());
                out.extend_from_slice(&v6.port().to_be_bytes());
            }
            TargetAddr::Domain(domain, port) => {
                let bytes = domain.as_bytes();
                if bytes.is_empty() || bytes.len() > 255 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "domain length must be 1..=255",
                    ));
                }
                out.push(0x03);
                out.push(bytes.len() as u8);
                out.extend_from_slice(bytes);
                out.extend_from_slice(&port.to_be_bytes());
            }
        }
        Ok(())
    }

    /// Decode address in SOCKS5 / Shadowsocks wire format from slice, returning (addr, consumed).
    pub fn decode_socks5_slice(buf: &[u8]) -> io::Result<(Self, usize)> {
        if buf.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "empty socks5 addr",
            ));
        }
        match buf[0] {
            0x01 => {
                if buf.len() < 7 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "short ipv4 addr",
                    ));
                }
                let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
                let port = u16::from_be_bytes([buf[5], buf[6]]);
                Ok((TargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), port)), 7))
            }
            0x03 => {
                if buf.len() < 2 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "short domain len",
                    ));
                }
                let len = buf[1] as usize;
                if len == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "empty socks5 domain",
                    ));
                }
                if buf.len() < 2 + len + 2 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "short domain addr",
                    ));
                }
                let domain = std::str::from_utf8(&buf[2..2 + len])
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid domain utf8"))?
                    .to_string();
                let port = u16::from_be_bytes([buf[2 + len], buf[2 + len + 1]]);
                Ok((TargetAddr::from_host_port(&domain, port), 4 + len))
            }
            0x04 => {
                if buf.len() < 19 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "short ipv6 addr",
                    ));
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&buf[1..17]);
                let ip = Ipv6Addr::from(octets);
                let port = u16::from_be_bytes([buf[17], buf[18]]);
                Ok((TargetAddr::Ip(SocketAddr::new(IpAddr::V6(ip), port)), 19))
            }
            atyp => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported socks5 atyp: {atyp:#x}"),
            )),
        }
    }

    /// Decode SOCKS5 address directly from an AsyncRead stream.
    pub async fn decode_socks5_async<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Self> {
        let atyp = reader.read_u8().await?;
        match atyp {
            0x01 => {
                let mut b = [0u8; 6];
                reader.read_exact(&mut b).await?;
                let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
                let port = u16::from_be_bytes([b[4], b[5]]);
                Ok(TargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), port)))
            }
            0x03 => {
                let len = reader.read_u8().await? as usize;
                if len == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "empty socks5 domain",
                    ));
                }
                let mut b = vec![0u8; len + 2];
                reader.read_exact(&mut b).await?;
                let domain = String::from_utf8(b[..len].to_vec()).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid domain utf8")
                })?;
                let port = u16::from_be_bytes([b[len], b[len + 1]]);
                Ok(TargetAddr::from_host_port(&domain, port))
            }
            0x04 => {
                let mut b = [0u8; 18];
                reader.read_exact(&mut b).await?;
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&b[..16]);
                let ip = Ipv6Addr::from(octets);
                let port = u16::from_be_bytes([b[16], b[17]]);
                Ok(TargetAddr::Ip(SocketAddr::new(IpAddr::V6(ip), port)))
            }
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported socks5 atyp: {other:#x}"),
            )),
        }
    }

    /// Encode address in VLESS wire format:
    /// Port BE (2B) FIRST, then AddrType (1=IPv4, 2=Domain, 3=IPv6), then address bytes.
    pub fn encode_vless(&self, out: &mut Vec<u8>) -> io::Result<()> {
        out.extend_from_slice(&self.port().to_be_bytes());
        match self {
            TargetAddr::Ip(SocketAddr::V4(v4)) => {
                out.push(0x01);
                out.extend_from_slice(&v4.ip().octets());
            }
            TargetAddr::Domain(domain, _) => {
                let bytes = domain.as_bytes();
                if bytes.is_empty() || bytes.len() > 255 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "domain length must be 1..=255",
                    ));
                }
                out.push(0x02);
                out.push(bytes.len() as u8);
                out.extend_from_slice(bytes);
            }
            TargetAddr::Ip(SocketAddr::V6(v6)) => {
                out.push(0x03);
                out.extend_from_slice(&v6.ip().octets());
            }
        }
        Ok(())
    }
}

pub fn parse_zoned_ip(s: &str) -> Option<(IpAddr, Option<&str>)> {
    match s.split_once('%') {
        Some((ip, zone)) if !zone.is_empty() => {
            Some((IpAddr::V6(ip.parse::<Ipv6Addr>().ok()?), Some(zone)))
        }
        Some(_) => None,
        None => Some((s.parse().ok()?, None)),
    }
}

impl fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_host_port())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_brackets_unwrap_only_when_balanced_like_sing() {
        let ip = |s: &str| TargetAddr::Ip(SocketAddr::new(s.parse().unwrap(), 1));
        let dom = |s: &str| TargetAddr::Domain(s.to_string(), 1);
        for (host, want) in [
            ("[::1]", ip("::1")),
            ("[1.2.3.4]", ip("1.2.3.4")),
            ("2001:db8::1", ip("2001:db8::1")),
            ("[example.com", dom("[example.com")),
            ("example.com]", dom("example.com]")),
            ("[[::1]]", dom("[[::1]]")),
            ("[::1", dom("[::1")),
            ("[]", dom("[]")),
            ("[example.com]", dom("[example.com]")),
        ] {
            assert_eq!(TargetAddr::from_host_port(host, 1), want, "{host}");
        }
    }

    #[tokio::test]
    async fn socks5_fqdn_holding_an_ip_literal_decodes_as_an_ip() {
        for (fqdn, want) in [
            ("1.2.3.4", "1.2.3.4:443"),
            ("2001:db8::1", "[2001:db8::1]:443"),
            ("[::1]", "[::1]:443"),
        ] {
            let mut wire = vec![0x03, fqdn.len() as u8];
            wire.extend_from_slice(fqdn.as_bytes());
            wire.extend_from_slice(&443u16.to_be_bytes());
            let want = TargetAddr::Ip(want.parse().unwrap());
            assert_eq!(
                TargetAddr::decode_socks5_slice(&wire).unwrap(),
                (want.clone(), wire.len())
            );
            assert_eq!(
                TargetAddr::decode_socks5_async(&mut &wire[..])
                    .await
                    .unwrap(),
                want
            );
        }
        let mut wire = vec![0x03, 6];
        wire.extend_from_slice(b"[a.b]x");
        wire.extend_from_slice(&80u16.to_be_bytes());
        assert_eq!(
            TargetAddr::decode_socks5_async(&mut &wire[..])
                .await
                .unwrap(),
            TargetAddr::Domain("[a.b]x".to_string(), 80)
        );
    }

    #[test]
    fn socks5_roundtrip_all_types() {
        let cases = [
            TargetAddr::from_host_port("1.2.3.4", 443),
            TargetAddr::from_host_port("2001:db8::1", 8443),
            TargetAddr::from_host_port("example.com", 80),
        ];
        for c in cases {
            let mut buf = Vec::new();
            c.encode_socks5(&mut buf).unwrap();
            let (dec, used) = TargetAddr::decode_socks5_slice(&buf).unwrap();
            assert_eq!(used, buf.len());
            assert_eq!(dec, c);
        }
    }

    #[test]
    fn vless_encoding_port_first() {
        let mut buf = Vec::new();
        TargetAddr::from_host_port("a.bc", 443)
            .encode_vless(&mut buf)
            .unwrap();
        assert_eq!(buf, vec![0x01, 0xBB, 0x02, 0x04, b'a', b'.', b'b', b'c']);
    }

    #[tokio::test]
    async fn socks5_rejects_empty_domain() {
        let bad = [0x03u8, 0x00, 0x01, 0xbb];
        let err = TargetAddr::decode_socks5_slice(&bad).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        let mut cursor: &[u8] = &bad;
        let err_async = TargetAddr::decode_socks5_async(&mut cursor)
            .await
            .unwrap_err();
        assert_eq!(err_async.kind(), io::ErrorKind::InvalidData);
    }
}
