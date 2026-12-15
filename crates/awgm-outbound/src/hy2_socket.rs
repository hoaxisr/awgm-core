use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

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

const GECKO_FRAGMENT: u8 = 0x80;
const GECKO_HEADER: usize = 5;
const GECKO_MAX_ON_WIRE: i64 = 2048;
const GECKO_TTL: Duration = Duration::from_secs(8);
const GECKO_MAX_PENDING: usize = 8;
const SALT: usize = 8;

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Obfs {
    psk: Vec<u8>,
    gecko: Option<(usize, usize)>,
}

impl Obfs {
    pub(crate) fn from_config(o: &awgm_proto::config::ObfsConfig) -> Result<Self> {
        if !matches!(o.obfs_type.as_str(), "salamander" | "gecko") {
            bail!("unknown obfs type: {}", o.obfs_type);
        }
        if o.password.is_empty() {
            bail!("missing obfs password");
        }
        let mut gecko = None;
        if o.obfs_type == "gecko" {
            let pick = |v: Option<i64>, d: i64| v.filter(|n| *n != 0).unwrap_or(d);
            let min = pick(o.min_packet_size, 512);
            let max = pick(o.max_packet_size, 1200);
            if min <= 0 || min > max || max > GECKO_MAX_ON_WIRE {
                bail!("gecko: invalid packet size range");
            }
            gecko = Some((min as usize, max as usize));
        }
        Ok(Self {
            psk: o.password.as_bytes().to_vec(),
            gecko,
        })
    }

    fn key(&self, salt: &[u8]) -> [u8; 32] {
        let mut h = Blake2b::<U32>::new();
        h.update(&self.psk);
        h.update(salt);
        h.finalize().into()
    }

    fn seal(&self, data: &[u8]) -> Vec<u8> {
        let mut salt = [0u8; SALT];
        let _ = awgm_crypto::random_bytes(&mut salt);
        let key = self.key(&salt);
        let mut out = Vec::with_capacity(SALT + data.len());
        out.extend_from_slice(&salt);
        out.extend(data.iter().enumerate().map(|(i, &b)| b ^ key[i % 32]));
        out
    }

    fn open(&self, wire: &[u8], out: &mut [u8]) -> Option<usize> {
        if wire.len() <= SALT {
            return None;
        }
        let key = self.key(&wire[..SALT]);
        let n = (wire.len() - SALT).min(out.len());
        for i in 0..n {
            out[i] = wire[SALT + i] ^ key[i % 32];
        }
        Some(n)
    }

    fn frames(&self, packet: &[u8], msg_id: u8) -> Vec<Vec<u8>> {
        let Some((min, max)) = self
            .gecko
            .filter(|_| packet.first().is_some_and(|b| b & GECKO_FRAGMENT != 0))
        else {
            return vec![self.seal(packet)];
        };
        let chunks = 2 + rand_below(7);
        let size = packet.len() / chunks;
        (0..chunks)
            .map(|i| {
                let end = if i < chunks - 1 {
                    (i + 1) * size
                } else {
                    packet.len()
                };
                let chunk = &packet[i * size..end];
                let base = SALT + GECKO_HEADER + chunk.len();
                let lo = min.max(base);
                let pad = if lo > max {
                    0
                } else {
                    lo - base + rand_below(max - lo + 1)
                };
                let mut frame = vec![0u8; GECKO_HEADER + pad + chunk.len()];
                frame[0] = GECKO_FRAGMENT;
                frame[1] = msg_id;
                frame[2] = (i as u8) << 4 | chunks as u8;
                frame[3..5].copy_from_slice(&(pad as u16).to_be_bytes());
                let _ = awgm_crypto::random_bytes(&mut frame[GECKO_HEADER..GECKO_HEADER + pad]);
                frame[GECKO_HEADER + pad..].copy_from_slice(chunk);
                self.seal(&frame)
            })
            .collect()
    }
}

fn rand_below(n: usize) -> usize {
    let mut b = [0u8; 4];
    let _ = awgm_crypto::random_bytes(&mut b);
    u32::from_le_bytes(b) as usize % n
}

struct Pending {
    id: u8,
    chunks: Vec<Option<Vec<u8>>>,
    got: usize,
    deadline: Instant,
}

#[derive(Default)]
struct Reassembly(Vec<Pending>);

impl Reassembly {
    fn accept(&mut self, frame: &[u8], now: Instant) -> Option<Vec<u8>> {
        if frame.len() < GECKO_HEADER {
            return None;
        }
        let (id, idx, total) = (
            frame[1],
            (frame[2] >> 4) as usize,
            (frame[2] & 0x0f) as usize,
        );
        let pad = u16::from_be_bytes([frame[3], frame[4]]) as usize;
        if !(2..=8).contains(&total) || idx >= total || GECKO_HEADER + pad > frame.len() {
            return None;
        }
        self.0.retain(|p| p.deadline >= now);
        let pos = match self.0.iter().position(|p| p.id == id) {
            Some(i) if self.0[i].chunks.len() != total => return None,
            Some(i) => i,
            None if self.0.len() >= GECKO_MAX_PENDING => return None,
            None => {
                self.0.push(Pending {
                    id,
                    chunks: vec![None; total],
                    got: 0,
                    deadline: now + GECKO_TTL,
                });
                self.0.len() - 1
            }
        };
        let p = &mut self.0[pos];
        if p.chunks[idx].is_some() {
            return None;
        }
        p.chunks[idx] = Some(frame[GECKO_HEADER + pad..].to_vec());
        p.got += 1;
        if p.got < total {
            return None;
        }
        let p = self.0.swap_remove(pos);
        Some(p.chunks.into_iter().flatten().flatten().collect())
    }
}

struct Socks {
    current: Arc<UdpSocket>,
    prev: Option<Arc<UdpSocket>>,
}

pub(crate) struct Hy2Socket {
    socks: Mutex<Socks>,
    peer: SocketAddr,
    obfs: Option<Obfs>,
    msg_id: AtomicU32,
    reassembly: Mutex<Reassembly>,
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
        obfs: Option<Obfs>,
    ) -> io::Result<Self> {
        Ok(Self {
            socks: Mutex::new(Socks {
                current: tokio_socket(sock)?,
                prev: None,
            }),
            peer,
            obfs,
            msg_id: AtomicU32::new(0),
            reassembly: Mutex::default(),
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
        let res = match &self.obfs {
            None => cur.try_send(transmit.contents),
            Some(o) => {
                let id = self.msg_id.fetch_add(1, Ordering::Relaxed).wrapping_add(1) as u8;
                let mut frames = o.frames(transmit.contents, id).into_iter();
                let first = frames.next().map_or(Ok(0), |f| cur.try_send(&f));
                if first.is_ok() {
                    for f in frames {
                        let _ = cur.try_send(&f);
                    }
                }
                first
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
                        let len = match &self.obfs {
                            None => {
                                let n = filled.len().min(bufs[0].len());
                                bufs[0][..n].copy_from_slice(&filled[..n]);
                                n
                            }
                            Some(o) => {
                                let Some(n) = o.open(filled, &mut bufs[0]) else {
                                    continue;
                                };
                                if o.gecko.is_none() || bufs[0][0] & GECKO_FRAGMENT == 0 {
                                    n
                                } else {
                                    let whole = self
                                        .reassembly
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .accept(&bufs[0][..n], Instant::now());
                                    match whole {
                                        Some(w) if w.len() <= bufs[0].len() => {
                                            bufs[0][..w.len()].copy_from_slice(&w);
                                            w.len()
                                        }
                                        _ => continue,
                                    }
                                }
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
        for psk in [None, Some(salamander("pw"))] {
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

    fn salamander(pw: &str) -> Obfs {
        Obfs {
            psk: pw.as_bytes().to_vec(),
            gecko: None,
        }
    }

    fn xor_with(pw: &[u8], salt: &[u8], data: &[u8]) -> Vec<u8> {
        let mut h = Blake2b::<U32>::new();
        h.update(pw);
        h.update(salt);
        let key: [u8; 32] = h.finalize().into();
        data.iter()
            .enumerate()
            .map(|(i, b)| b ^ key[i % 32])
            .collect()
    }

    fn unseal(wire: &[u8]) -> Vec<u8> {
        xor_with(b"pw", &wire[..8], &wire[8..])
    }

    fn sealed(plain: &[u8]) -> Vec<u8> {
        let salt = [7u8; 8];
        [&salt[..], &xor_with(b"pw", &salt, plain)].concat()
    }

    fn obfs_cfg(t: &str, pw: &str, min: Option<i64>, max: Option<i64>) -> Result<Obfs> {
        Obfs::from_config(&awgm_proto::config::ObfsConfig {
            obfs_type: t.into(),
            password: pw.into(),
            min_packet_size: min,
            max_packet_size: max,
        })
    }

    #[test]
    fn obfs_config_is_checked_like_sing_box() {
        let err = |t, pw, min, max| obfs_cfg(t, pw, min, max).unwrap_err().to_string();
        assert_eq!(err("foo", "", None, None), "unknown obfs type: foo");
        assert_eq!(
            err("Salamander", "x", None, None),
            "unknown obfs type: Salamander"
        );
        assert_eq!(err("salamander", "", None, None), "missing obfs password");
        assert_eq!(err("gecko", "", Some(9), Some(3)), "missing obfs password");
        let range = "gecko: invalid packet size range";
        assert_eq!(err("gecko", "x", Some(900), Some(800)), range);
        assert_eq!(err("gecko", "x", Some(-1), None), range);
        assert_eq!(err("gecko", "x", None, Some(2049)), range);
        assert_eq!(err("gecko", "x", Some(1300), None), range);
        let gecko = |min, max| obfs_cfg("gecko", "x", min, max).unwrap().gecko;
        assert_eq!(gecko(None, None), Some((512, 1200)));
        assert_eq!(gecko(Some(0), Some(2048)), Some((512, 2048)));
        assert_eq!(gecko(Some(1), Some(1)), Some((1, 1)));
        assert_eq!(
            obfs_cfg("salamander", "x", Some(5), None).unwrap().gecko,
            None
        );
    }

    fn drain(a: &std::net::UdpSocket) -> Vec<Vec<u8>> {
        a.set_read_timeout(Some(Duration::from_millis(20))).unwrap();
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        while let Ok(n) = a.recv(&mut buf) {
            out.push(buf[..n].to_vec());
        }
        out
    }

    #[tokio::test]
    async fn gecko_splits_long_header_packets_into_padded_frames() {
        let a = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let pa = a.local_addr().unwrap();
        let mut obfs = salamander("pw");
        obfs.gecko = Some((600, 900));
        let sock = Hy2Socket::new(connected(pa), pa, Some(obfs)).unwrap();
        let mut counts = std::collections::HashSet::new();
        for round in 1..=100u8 {
            let packet: Vec<u8> = std::iter::once(0xc3)
                .chain((1..1200).map(|i| (i as u8) ^ round))
                .collect();
            send(&sock, &packet).await;
            let wires = drain(&a);
            let total = wires.len();
            counts.insert(total);
            assert!((2..=8).contains(&total));
            let size = 1200 / total;
            let mut joined = Vec::new();
            for (i, wire) in wires.iter().enumerate() {
                let f = unseal(wire);
                assert_eq!(&f[..3], &[0x80, round, (i as u8) << 4 | total as u8]);
                let pad = u16::from_be_bytes([f[3], f[4]]) as usize;
                let chunk = &f[5 + pad..];
                let want = if i < total - 1 {
                    size
                } else {
                    1200 - size * (total - 1)
                };
                assert_eq!(chunk.len(), want);
                assert!(
                    wire.len() >= 600.max(13 + want) && wire.len() <= 900,
                    "{}",
                    wire.len()
                );
                joined.extend_from_slice(chunk);
            }
            assert_eq!(joined, packet);
        }
        assert_eq!(counts.len(), 7, "{counts:?}");
        let mut tight = salamander("pw");
        tight.gecko = Some((600, 601));
        let tight = Hy2Socket::new(connected(pa), pa, Some(tight)).unwrap();
        let mut sizes = std::collections::HashSet::new();
        for _ in 0..10 {
            send(&tight, &[0xc1; 200]).await;
            sizes.extend(drain(&a).iter().map(Vec::len));
        }
        assert_eq!(sizes, [600, 601].into());
        let mut exact = salamander("pw");
        exact.gecko = Some((600, 600));
        let exact = Hy2Socket::new(connected(pa), pa, Some(exact)).unwrap();
        send(&exact, &[0xc1; 200]).await;
        assert!(drain(&a).iter().all(|w| w.len() == 600));
        let short = [0x41u8; 300];
        send(&sock, &short).await;
        let wires = drain(&a);
        assert_eq!(wires.len(), 1);
        assert_eq!(unseal(&wires[0]), short);
    }

    fn frame(id: u8, idx: u8, total: u8, pad: usize, chunk: &[u8]) -> Vec<u8> {
        let mut f = vec![0x80, id, idx << 4 | total];
        f.extend_from_slice(&(pad as u16).to_be_bytes());
        f.extend(std::iter::repeat_n(0xee, pad));
        f.extend_from_slice(chunk);
        f
    }

    #[tokio::test]
    async fn gecko_reassembles_fragments_from_the_server() {
        let a = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let pa = a.local_addr().unwrap();
        let first = connected(pa);
        let local = first.local_addr().unwrap();
        let mut obfs = salamander("pw");
        obfs.gecko = Some((512, 1200));
        let sock = Hy2Socket::new(first, pa, Some(obfs)).unwrap();
        let packet: Vec<u8> = std::iter::once(0xc0)
            .chain((1..1000).map(|i| i as u8))
            .collect();
        let parts = [&packet[..333], &packet[333..666], &packet[666..]];
        a.send_to(&[1u8; 8], local).unwrap();
        for wire in [
            frame(9, 2, 3, 40, parts[2]),
            frame(9, 0, 3, 0, parts[0]),
            frame(9, 0, 3, 7, b"dup"),
            vec![0x40, 1, 2, 3],
            frame(9, 1, 3, 300, parts[1]),
            frame(9, 1, 3, 0, parts[1]),
            frame(4, 0, 1, 0, b"one-chunk"),
            frame(6, 0, 2, 0, &[0xc2; 800]),
            frame(6, 1, 2, 0, &[0xc2; 800]),
            frame(9, 3, 3, 0, b"idx"),
            frame(5, 0, 2, 9, b"pa"),
            vec![0x80, 5, 0x12, 0, 200, 1, 2],
            frame(5, 1, 3, 0, b"total"),
            frame(5, 1, 2, 0, b"rt"),
        ] {
            a.send_to(&sealed(&wire), local).unwrap();
        }
        assert_eq!(recv(&sock).await.0, vec![0x40, 1, 2, 3]);
        assert_eq!(recv(&sock).await.0, packet);
        assert_eq!(recv(&sock).await.0, b"part".to_vec());
    }

    #[test]
    fn gecko_reassembly_caps_pending_messages_and_expires_them() {
        let mut r = Reassembly::default();
        let t0 = Instant::now();
        for id in 0..8 {
            assert_eq!(r.accept(&frame(id, 0, 2, 0, b"a"), t0), None);
        }
        assert_eq!(r.accept(&frame(8, 0, 2, 0, b"a"), t0), None);
        assert_eq!(r.accept(&frame(8, 1, 2, 0, b"b"), t0), None);
        assert_eq!(r.accept(&frame(7, 1, 2, 0, b"b"), t0), Some(b"ab".to_vec()));
        assert_eq!(r.accept(&frame(8, 0, 2, 0, b"a"), t0), None);
        let late = t0 + Duration::from_secs(8);
        assert_eq!(
            r.accept(&frame(8, 1, 2, 0, b"b"), late),
            Some(b"ab".to_vec())
        );
        let later = late + Duration::from_millis(1);
        assert_eq!(r.accept(&frame(0, 1, 2, 0, b"b"), later), None);
        assert_eq!(
            r.accept(&frame(0, 0, 2, 0, b"a"), later),
            Some(b"ab".to_vec())
        );
    }

    #[tokio::test]
    async fn salamander_round_trips_through_the_socket() {
        let a = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let pa = a.local_addr().unwrap();
        let first = connected(pa);
        let local = first.local_addr().unwrap();
        let sock = Hy2Socket::new(first, pa, Some(salamander("pw"))).unwrap();
        send(&sock, b"hello").await;
        let mut buf = [0u8; 64];
        let (n, _) = a.recv_from(&mut buf).unwrap();
        assert_eq!(n, 8 + 5);
        assert_ne!(&buf[8..n], b"hello");
        a.send_to(&buf[..n], local).unwrap();
        assert_eq!(recv(&sock).await.0, b"hello".to_vec());
    }
}
