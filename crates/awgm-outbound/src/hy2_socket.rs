use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::{Result, bail};
use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;

pub(crate) fn parse_ports(specs: &[String]) -> Result<Vec<u16>> {
    let mut out = Vec::new();
    for spec in specs {
        let Some(i) = spec.find(':') else {
            bail!("bad port range: {spec}");
        };
        let num = |s: &str| {
            s.parse::<u16>()
                .map_err(|e| anyhow::anyhow!("bad port range: {spec}: {e}"))
        };
        let start = if i > 0 { num(&spec[..i])? } else { 0 };
        let end = if i == spec.len() - 1 {
            u16::MAX
        } else {
            num(&spec[i + 1..])?
        };
        out.extend(start..=end);
    }
    Ok(out)
}

pub(crate) fn hop_intervals(min: Duration, max: Duration) -> Result<(Duration, Duration)> {
    let (min, max) = match (min.is_zero(), max.is_zero()) {
        (true, true) => (Duration::from_secs(30), Duration::from_secs(30)),
        (false, true) => (min, min),
        (true, false) => bail!("min and max hop interval must both be set"),
        (false, false) if min > max => {
            bail!("min hop interval must not be greater than max hop interval")
        }
        _ => (min, max),
    };
    if min < Duration::from_secs(5) {
        bail!("hop interval must be at least 5 seconds");
    }
    Ok((min, max))
}

pub(crate) fn next_hop_interval(min: Duration, max: Duration, rnd: u64) -> Duration {
    if min == max {
        return min;
    }
    let span = (max - min).as_nanos() as u64 + 1;
    min + Duration::from_nanos(rnd % span)
}

struct Socks {
    current: Arc<UdpSocket>,
    prev: Option<Arc<UdpSocket>>,
}

pub(crate) struct Hy2Socket {
    socks: Mutex<Socks>,
    peer: SocketAddr,
    psk: Option<Vec<u8>>,
    rx_scratch: Mutex<Vec<u8>>,
}

impl fmt::Debug for Hy2Socket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hy2Socket")
            .field("peer", &self.peer)
            .finish()
    }
}

fn tokio_socket(sock: std::net::UdpSocket) -> io::Result<Arc<UdpSocket>> {
    sock.set_nonblocking(true)?;
    Ok(Arc::new(UdpSocket::from_std(sock)?))
}

impl Hy2Socket {
    pub(crate) fn new(
        sock: std::net::UdpSocket,
        peer: SocketAddr,
        psk: Option<Vec<u8>>,
    ) -> io::Result<Self> {
        Ok(Self {
            socks: Mutex::new(Socks {
                current: tokio_socket(sock)?,
                prev: None,
            }),
            peer,
            psk,
            rx_scratch: Mutex::new(vec![0u8; 65_535]),
        })
    }

    pub(crate) fn hop_to(&self, sock: std::net::UdpSocket) -> io::Result<()> {
        let fresh = tokio_socket(sock)?;
        let mut s = self.socks.lock().unwrap_or_else(|e| e.into_inner());
        let old = std::mem::replace(&mut s.current, fresh);
        s.prev = Some(old);
        Ok(())
    }

    fn current(&self) -> Arc<UdpSocket> {
        Arc::clone(&self.socks.lock().unwrap_or_else(|e| e.into_inner()).current)
    }

    fn key(&self, psk: &[u8], salt: &[u8]) -> [u8; 32] {
        let mut h = Blake2b::<U32>::new();
        h.update(psk);
        h.update(salt);
        h.finalize().into()
    }
}

struct Hy2Poller(Arc<Hy2Socket>);

impl fmt::Debug for Hy2Poller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Hy2Poller")
    }
}

impl UdpPoller for Hy2Poller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.current().poll_send_ready(cx)
    }
}

impl AsyncUdpSocket for Hy2Socket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Hy2Poller(self))
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let cur = self.current();
        let res = match &self.psk {
            None => cur.try_send(transmit.contents),
            Some(psk) => {
                let mut salt = [0u8; 8];
                let _ = awgm_crypto::random_bytes(&mut salt);
                let key = self.key(psk, &salt);
                let mut obfs = Vec::with_capacity(8 + transmit.contents.len());
                obfs.extend_from_slice(&salt);
                obfs.extend(
                    transmit
                        .contents
                        .iter()
                        .enumerate()
                        .map(|(i, &b)| b ^ key[i % 32]),
                );
                cur.try_send(&obfs)
            }
        };
        match res {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Err(e),
            _ => Ok(()),
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if bufs.is_empty() || meta.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let (cur, prev) = {
            let s = self.socks.lock().unwrap_or_else(|e| e.into_inner());
            (Arc::clone(&s.current), s.prev.clone())
        };
        let mut raw = self.rx_scratch.lock().unwrap_or_else(|e| e.into_inner());
        for sock in std::iter::once(cur).chain(prev) {
            loop {
                let mut rbuf = ReadBuf::new(&mut raw);
                match sock.poll_recv(cx, &mut rbuf) {
                    Poll::Pending => break,
                    Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::ConnectionRefused => {
                        continue;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let filled = rbuf.filled();
                        let len = match &self.psk {
                            None => {
                                let n = filled.len().min(bufs[0].len());
                                bufs[0][..n].copy_from_slice(&filled[..n]);
                                n
                            }
                            Some(psk) => {
                                if filled.len() < 9 {
                                    continue;
                                }
                                let key = self.key(psk, &filled[..8]);
                                let n = (filled.len() - 8).min(bufs[0].len());
                                for i in 0..n {
                                    bufs[0][i] = filled[8 + i] ^ key[i % 32];
                                }
                                n
                            }
                        };
                        meta[0] = RecvMeta {
                            addr: self.peer,
                            len,
                            stride: len,
                            ecn: None,
                            dst_ip: None,
                        };
                        return Poll::Ready(Ok(1));
                    }
                }
            }
        }
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.current().local_addr()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ports(specs: &[&str]) -> Result<Vec<u16>> {
        parse_ports(&specs.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn ports_follow_sing_quic_parse_ports() {
        assert_eq!(ports(&["20000:20002"]).unwrap(), vec![20000, 20001, 20002]);
        assert_eq!(
            ports(&["443:443", "8443:8444"]).unwrap(),
            vec![443, 8443, 8444]
        );
        assert_eq!(ports(&[":2"]).unwrap(), vec![0, 1, 2]);
        assert_eq!(ports(&["65534:"]).unwrap(), vec![65534, 65535]);
        assert_eq!(ports(&["5:3"]).unwrap(), Vec::<u16>::new());
    }

    #[test]
    fn bad_port_ranges_are_rejected() {
        assert_eq!(
            ports(&["443"]).unwrap_err().to_string(),
            "bad port range: 443"
        );
        assert_eq!(
            ports(&["20000-20009"]).unwrap_err().to_string(),
            "bad port range: 20000-20009"
        );
        assert!(
            ports(&["a:5"])
                .unwrap_err()
                .to_string()
                .starts_with("bad port range: a:5: ")
        );
        assert!(ports(&["1:70000"]).is_err());
    }

    #[test]
    fn hop_intervals_follow_new_hop_conn() {
        let s = Duration::from_secs;
        assert_eq!(hop_intervals(s(0), s(0)).unwrap(), (s(30), s(30)));
        assert_eq!(hop_intervals(s(10), s(0)).unwrap(), (s(10), s(10)));
        assert_eq!(hop_intervals(s(10), s(20)).unwrap(), (s(10), s(20)));
        let err = |a, b| hop_intervals(s(a), s(b)).unwrap_err().to_string();
        assert_eq!(err(0, 20), "min and max hop interval must both be set");
        assert_eq!(
            err(30, 20),
            "min hop interval must not be greater than max hop interval"
        );
        assert_eq!(err(4, 0), "hop interval must be at least 5 seconds");
    }

    #[test]
    fn next_hop_interval_stays_within_bounds() {
        let s = Duration::from_secs;
        assert_eq!(next_hop_interval(s(10), s(10), 12345), s(10));
        assert_eq!(next_hop_interval(s(10), s(20), 0), s(10));
        assert_eq!(next_hop_interval(s(10), s(20), 10_000_000_000), s(20));
        assert_eq!(next_hop_interval(s(10), s(20), 10_000_000_001), s(10));
    }

    async fn recv(sock: &Hy2Socket) -> (Vec<u8>, SocketAddr) {
        let mut buf = [0u8; 1500];
        let mut meta = [RecvMeta::default()];
        let n = tokio::time::timeout(
            Duration::from_secs(2),
            std::future::poll_fn(|cx| {
                let mut bufs = [io::IoSliceMut::new(&mut buf)];
                sock.poll_recv(cx, &mut bufs, &mut meta)
            }),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(n, 1);
        (buf[..meta[0].len].to_vec(), meta[0].addr)
    }

    async fn send(sock: &Hy2Socket, data: &[u8]) {
        sock.current().writable().await.unwrap();
        sock.try_send(&Transmit {
            destination: sock.peer,
            ecn: None,
            contents: data,
            segment_size: None,
            src_ip: None,
        })
        .unwrap();
    }

    fn connected(to: SocketAddr) -> std::net::UdpSocket {
        let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        s.connect(to).unwrap();
        s
    }

    #[tokio::test]
    async fn a_hop_sends_to_the_new_port_and_still_hears_the_old_one() {
        let a = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let b = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let (pa, pb) = (a.local_addr().unwrap(), b.local_addr().unwrap());
        let first = connected(pa);
        let first_local = first.local_addr().unwrap();
        let sock = Hy2Socket::new(first, pa, None).unwrap();
        let mut buf = [0u8; 64];

        send(&sock, b"one").await;
        let (n, from) = a.recv_from(&mut buf).unwrap();
        assert_eq!((&buf[..n], from), (&b"one"[..], first_local));

        let second = connected(pb);
        let second_local = second.local_addr().unwrap();
        sock.hop_to(second).unwrap();
        assert_ne!(second_local, first_local);
        send(&sock, b"two").await;
        let (n, from) = b.recv_from(&mut buf).unwrap();
        assert_eq!((&buf[..n], from), (&b"two"[..], second_local));

        a.send_to(b"late", first_local).unwrap();
        assert_eq!(recv(&sock).await, (b"late".to_vec(), pa));
        b.send_to(b"new", second_local).unwrap();
        assert_eq!(recv(&sock).await, (b"new".to_vec(), pa));
    }

    #[tokio::test]
    async fn the_socket_before_the_previous_one_is_closed_by_a_second_hop() {
        let a = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let pa = a.local_addr().unwrap();
        let first = connected(pa);
        let first_local = first.local_addr().unwrap();
        let sock = Hy2Socket::new(first, pa, None).unwrap();
        sock.hop_to(connected(pa)).unwrap();
        sock.hop_to(connected(pa)).unwrap();
        assert!(std::net::UdpSocket::bind(first_local).is_ok());
    }

    #[tokio::test]
    async fn send_errors_other_than_would_block_are_dropped_like_quinn_udp() {
        let a = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let pa = a.local_addr().unwrap();
        let huge = vec![0u8; 70_000];
        for psk in [None, Some(b"pw".to_vec())] {
            let sock = Hy2Socket::new(connected(pa), pa, psk).unwrap();
            sock.current().writable().await.unwrap();
            let res = sock.try_send(&Transmit {
                destination: pa,
                ecn: None,
                contents: &huge,
                segment_size: None,
                src_ip: None,
            });
            assert!(res.is_ok(), "{res:?}");
        }
    }

    #[tokio::test]
    async fn salamander_round_trips_through_the_socket() {
        let a = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let pa = a.local_addr().unwrap();
        let first = connected(pa);
        let local = first.local_addr().unwrap();
        let sock = Hy2Socket::new(first, pa, Some(b"pw".to_vec())).unwrap();
        send(&sock, b"hello").await;
        let mut buf = [0u8; 64];
        let (n, _) = a.recv_from(&mut buf).unwrap();
        assert_eq!(n, 8 + 5);
        assert_ne!(&buf[8..n], b"hello");
        a.send_to(&buf[..n], local).unwrap();
        assert_eq!(recv(&sock).await.0, b"hello".to_vec());
    }
}
