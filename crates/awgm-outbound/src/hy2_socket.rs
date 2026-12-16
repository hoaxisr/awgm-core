use std::fmt;
use std::io;
use std::net::SocketAddr;
#[cfg(target_os = "linux")]
use std::os::unix::io::AsRawFd;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::{Result, bail};
use awgm_crypto::random_bytes;
use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
#[cfg(target_os = "linux")]
use tokio::io::Interest;
#[cfg(not(target_os = "linux"))]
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
    let span = (max - min).as_nanos().saturating_add(1);
    let offset = (u128::from(rnd) % span) as u64;
    min + Duration::from_nanos(offset)
}

// ---- High-throughput Salamander helpers (word-XOR, batched salt pool, zero-alloc TX) ----

thread_local! {
    /// Batched 8-byte Salamander salt pool (64 salts per OS `getrandom` call).
    static SALAMANDER_SALT_POOL: std::cell::RefCell<([u8; 512], usize)> =
        const { std::cell::RefCell::new(([0u8; 512], 512)) };
    /// Thread-local TX obfuscation scratch buffer (avoids mutex contention & per-packet alloc).
    static SALAMANDER_TX_BUF: std::cell::RefCell<Vec<u8>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

#[inline]
fn next_salamander_salt() -> io::Result<[u8; 8]> {
    SALAMANDER_SALT_POOL.with(|cell| {
        let mut guard = cell.borrow_mut();
        if guard.1 + 8 > guard.0.len() {
            random_bytes(&mut guard.0).map_err(|e| io::Error::other(e.to_string()))?;
            guard.1 = 0;
        }
        let mut salt = [0u8; 8];
        salt.copy_from_slice(&guard.0[guard.1..guard.1 + 8]);
        guard.1 += 8;
        Ok(salt)
    })
}

/// Endian-agnostic word-at-a-time XOR of `src` with repeating 32-byte `key` into `dst`
/// (`dst.len() == src.len()`). Eliminates per-byte `% 32` modulo & bounds checks on MIPS/ARM64.
#[inline]
fn salamander_xor_into(src: &[u8], key: &[u8; 32], dst: &mut [u8]) {
    debug_assert_eq!(src.len(), dst.len());
    let k0 = u64::from_ne_bytes(key[0..8].try_into().unwrap());
    let k1 = u64::from_ne_bytes(key[8..16].try_into().unwrap());
    let k2 = u64::from_ne_bytes(key[16..24].try_into().unwrap());
    let k3 = u64::from_ne_bytes(key[24..32].try_into().unwrap());

    let (s_chunks, s_rem) = src.as_chunks::<32>();
    let (d_chunks, d_rem) = dst.as_chunks_mut::<32>();
    for (sc, dc) in s_chunks.iter().zip(d_chunks.iter_mut()) {
        let w0 = u64::from_ne_bytes(sc[0..8].try_into().unwrap()) ^ k0;
        let w1 = u64::from_ne_bytes(sc[8..16].try_into().unwrap()) ^ k1;
        let w2 = u64::from_ne_bytes(sc[16..24].try_into().unwrap()) ^ k2;
        let w3 = u64::from_ne_bytes(sc[24..32].try_into().unwrap()) ^ k3;
        dc[0..8].copy_from_slice(&w0.to_ne_bytes());
        dc[8..16].copy_from_slice(&w1.to_ne_bytes());
        dc[16..24].copy_from_slice(&w2.to_ne_bytes());
        dc[24..32].copy_from_slice(&w3.to_ne_bytes());
    }
    let mut off = 0usize;
    let kw = [k0, k1, k2, k3];
    let mut wi = 0usize;
    while off + 8 <= s_rem.len() {
        let w = u64::from_ne_bytes(s_rem[off..off + 8].try_into().unwrap()) ^ kw[wi];
        d_rem[off..off + 8].copy_from_slice(&w.to_ne_bytes());
        off += 8;
        wi += 1;
    }
    for i in off..s_rem.len() {
        d_rem[i] = s_rem[i] ^ key[i];
    }
}

/// In-place word-at-a-time XOR of `buf` with repeating 32-byte `key` (zero-copy RX path).
#[cfg(target_os = "linux")]
#[inline]
fn salamander_xor_in_place(buf: &mut [u8], key: &[u8; 32]) {
    let k0 = u64::from_ne_bytes(key[0..8].try_into().unwrap());
    let k1 = u64::from_ne_bytes(key[8..16].try_into().unwrap());
    let k2 = u64::from_ne_bytes(key[16..24].try_into().unwrap());
    let k3 = u64::from_ne_bytes(key[24..32].try_into().unwrap());

    let (chunks, rem) = buf.as_chunks_mut::<32>();
    for c in chunks {
        let w0 = u64::from_ne_bytes(c[0..8].try_into().unwrap()) ^ k0;
        let w1 = u64::from_ne_bytes(c[8..16].try_into().unwrap()) ^ k1;
        let w2 = u64::from_ne_bytes(c[16..24].try_into().unwrap()) ^ k2;
        let w3 = u64::from_ne_bytes(c[24..32].try_into().unwrap()) ^ k3;
        c[0..8].copy_from_slice(&w0.to_ne_bytes());
        c[8..16].copy_from_slice(&w1.to_ne_bytes());
        c[16..24].copy_from_slice(&w2.to_ne_bytes());
        c[24..32].copy_from_slice(&w3.to_ne_bytes());
    }
    let kw = [k0, k1, k2, k3];
    let mut off = 0usize;
    let mut wi = 0usize;
    while off + 8 <= rem.len() {
        let w = u64::from_ne_bytes(rem[off..off + 8].try_into().unwrap()) ^ kw[wi];
        rem[off..off + 8].copy_from_slice(&w.to_ne_bytes());
        off += 8;
        wi += 1;
    }
    for i in off..rem.len() {
        rem[i] ^= key[i];
    }
}

#[cfg(target_os = "linux")]
const HY2_RECVMMSG_BATCH: usize = 32;

#[cfg(target_os = "linux")]
struct Hy2RxScratch {
    salts: [[u8; 8]; HY2_RECVMMSG_BATCH],
    iovs: [[libc::iovec; 2]; HY2_RECVMMSG_BATCH],
    hdrs: [libc::mmsghdr; HY2_RECVMMSG_BATCH],
}

#[cfg(target_os = "linux")]
impl Hy2RxScratch {
    fn new_boxed() -> Box<Self> {
        let layout = std::alloc::Layout::new::<Self>();
        // SAFETY: `Hy2RxScratch` is non-zero-sized and consists exclusively of byte arrays
        // and C FFI POD structs (`iovec`, `mmsghdr`) for which all-zero bit patterns are valid.
        unsafe {
            let ptr = std::alloc::alloc_zeroed(layout) as *mut Self;
            if ptr.is_null() {
                std::alloc::handle_alloc_error(layout);
            }
            Box::from_raw(ptr)
        }
    }
}

#[cfg(target_os = "linux")]
thread_local! {
    /// Reusable per-thread `recvmmsg` control arrays (avoids stack zeroing per poll).
    static HY2_RX_SCRATCH: std::cell::RefCell<Option<Box<Hy2RxScratch>>> =
        const { std::cell::RefCell::new(None) };
}

struct Socks {
    current: Arc<UdpSocket>,
    prev: Option<Arc<UdpSocket>>,
    hop_gen: u64,
    recv_waker: Option<std::task::Waker>,
    send_waker: Option<std::task::Waker>,
}

pub(crate) struct Hy2Socket {
    socks: Mutex<Socks>,
    peer: SocketAddr,
    /// Pre-absorbed `Blake2b(psk)` state cloned per packet (avoids re-hashing PSK every datagram).
    psk_hasher: Option<Blake2b<U32>>,
    #[cfg(not(target_os = "linux"))]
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
        psk: Option<&[u8]>,
    ) -> io::Result<Self> {
        let psk_hasher = psk.map(|p| {
            let mut h = Blake2b::<U32>::new();
            h.update(p);
            h
        });
        Ok(Self {
            socks: Mutex::new(Socks {
                current: tokio_socket(sock)?,
                prev: None,
                hop_gen: 0,
                recv_waker: None,
                send_waker: None,
            }),
            peer,
            psk_hasher,
            #[cfg(not(target_os = "linux"))]
            rx_scratch: Mutex::new(vec![0u8; 65_535]),
        })
    }

    pub(crate) fn hop_to(&self, sock: std::net::UdpSocket) -> io::Result<()> {
        let fresh = tokio_socket(sock)?;
        let (rx_waker, tx_waker) = {
            let mut s = self.socks.lock().unwrap_or_else(|e| e.into_inner());
            let old = std::mem::replace(&mut s.current, fresh);
            s.prev = Some(old);
            s.hop_gen = s.hop_gen.wrapping_add(1);
            (s.recv_waker.take(), s.send_waker.take())
        };
        if let Some(w) = rx_waker {
            w.wake();
        }
        if let Some(w) = tx_waker {
            w.wake();
        }
        Ok(())
    }

    fn current(&self) -> Arc<UdpSocket> {
        Arc::clone(&self.socks.lock().unwrap_or_else(|e| e.into_inner()).current)
    }

    #[inline]
    fn key_for_salt(hasher: &Blake2b<U32>, salt: &[u8]) -> [u8; 32] {
        let mut h = hasher.clone();
        h.update(salt);
        h.finalize().into()
    }

    #[cfg(target_os = "linux")]
    fn poll_recv_one_linux(
        &self,
        sock: &UdpSocket,
        cx: &mut Context<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
        max_batch: usize,
    ) -> Poll<io::Result<usize>> {
        let max_runt_rounds = 4usize;
        for _ in 0..max_runt_rounds {
            match sock.poll_recv_ready(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::ConnectionRefused => continue,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }

            let fd = sock.as_raw_fd();
            let has_salamander = self.psk_hasher.is_some();
            let recv_outcome = HY2_RX_SCRATCH.with(|cell| {
                let mut guard = cell.borrow_mut();
                let scratch = guard.get_or_insert_with(Hy2RxScratch::new_boxed);
                let s: &mut Hy2RxScratch = scratch;

                if has_salamander {
                    for ((iov, salt), buf) in s.iovs[..max_batch]
                        .iter_mut()
                        .zip(s.salts[..max_batch].iter_mut())
                        .zip(bufs[..max_batch].iter_mut())
                    {
                        iov[0] = libc::iovec {
                            iov_base: salt.as_mut_ptr().cast::<libc::c_void>(),
                            iov_len: 8,
                        };
                        iov[1] = libc::iovec {
                            iov_base: buf.as_mut_ptr().cast::<libc::c_void>(),
                            iov_len: buf.len(),
                        };
                    }
                } else {
                    for (iov, buf) in s.iovs[..max_batch]
                        .iter_mut()
                        .zip(bufs[..max_batch].iter_mut())
                    {
                        iov[0] = libc::iovec {
                            iov_base: buf.as_mut_ptr().cast::<libc::c_void>(),
                            iov_len: buf.len(),
                        };
                    }
                }

                let iovs_ptr = s.iovs.as_mut_ptr();
                let iovlen = if has_salamander { 2 } else { 1 };
                for (i, hdr) in s.hdrs[..max_batch].iter_mut().enumerate() {
                    hdr.msg_hdr.msg_name = std::ptr::null_mut();
                    hdr.msg_hdr.msg_namelen = 0;
                    hdr.msg_hdr.msg_iov = unsafe { iovs_ptr.add(i) }.cast::<libc::iovec>();
                    hdr.msg_hdr.msg_iovlen = iovlen;
                    hdr.msg_hdr.msg_control = std::ptr::null_mut();
                    hdr.msg_hdr.msg_controllen = 0;
                    hdr.msg_hdr.msg_flags = 0;
                    hdr.msg_len = 0;
                }

                let recv_res = sock.try_io(Interest::READABLE, || {
                    loop {
                        let n = unsafe {
                            libc::recvmmsg(
                                fd,
                                s.hdrs.as_mut_ptr(),
                                max_batch as libc::c_uint,
                                libc::MSG_DONTWAIT as _,
                                std::ptr::null_mut(),
                            )
                        };
                        if n >= 0 {
                            return Ok((n as usize).min(max_batch));
                        }
                        let err = io::Error::last_os_error();
                        if err.kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        return Err(err);
                    }
                });

                match recv_res {
                    Err(e) => Err(e),
                    Ok(0) => Ok(0usize),
                    Ok(n_msgs) => {
                        let mut out_idx = 0usize;
                        for i in 0..n_msgs {
                            let raw_len = s.hdrs[i].msg_len as usize;
                            let truncated = (s.hdrs[i].msg_hdr.msg_flags & libc::MSG_TRUNC) != 0;
                            if let Some(hasher) = &self.psk_hasher {
                                if truncated || raw_len < 9 {
                                    continue;
                                }
                                let plain_len = (raw_len - 8).min(bufs[i].len());
                                if plain_len == 0 {
                                    continue;
                                }
                                let key = Self::key_for_salt(hasher, &s.salts[i]);
                                if out_idx == i {
                                    salamander_xor_in_place(&mut bufs[i][..plain_len], &key);
                                } else {
                                    let (left, right) = bufs.split_at_mut(i);
                                    if plain_len > left[out_idx].len() {
                                        continue;
                                    }
                                    salamander_xor_into(
                                        &right[0][..plain_len],
                                        &key,
                                        &mut left[out_idx][..plain_len],
                                    );
                                }
                                meta[out_idx] = RecvMeta {
                                    addr: self.peer,
                                    len: plain_len,
                                    stride: plain_len,
                                    ecn: None,
                                    dst_ip: None,
                                };
                                out_idx += 1;
                            } else {
                                if truncated {
                                    continue;
                                }
                                let plain_len = raw_len.min(bufs[i].len());
                                if out_idx != i {
                                    let (left, right) = bufs.split_at_mut(i);
                                    if plain_len > left[out_idx].len() {
                                        continue;
                                    }
                                    left[out_idx][..plain_len]
                                        .copy_from_slice(&right[0][..plain_len]);
                                }
                                meta[out_idx] = RecvMeta {
                                    addr: self.peer,
                                    len: plain_len,
                                    stride: plain_len,
                                    ecn: None,
                                    dst_ip: None,
                                };
                                out_idx += 1;
                            }
                        }
                        Ok(out_idx)
                    }
                }
            });

            match recv_outcome {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => continue,
                Err(e) => return Poll::Ready(Err(e)),
                Ok(0) => continue,
                Ok(out_idx) => return Poll::Ready(Ok(out_idx)),
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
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
        loop {
            let (cur, epoch) = {
                let s = self.0.socks.lock().unwrap_or_else(|e| e.into_inner());
                (Arc::clone(&s.current), s.hop_gen)
            };
            match cur.poll_send_ready(cx) {
                Poll::Pending => {
                    let mut s = self.0.socks.lock().unwrap_or_else(|e| e.into_inner());
                    if s.hop_gen != epoch {
                        continue;
                    }
                    s.send_waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                ready => return ready,
            }
        }
    }
}

impl AsyncUdpSocket for Hy2Socket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Hy2Poller(self))
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let cur = self.current();
        let res = match &self.psk_hasher {
            None => cur.try_send(transmit.contents),
            Some(hasher) => {
                let salt = match next_salamander_salt() {
                    Ok(s) => s,
                    Err(_) => return Ok(()),
                };
                let key = Self::key_for_salt(hasher, &salt);
                let total = 8 + transmit.contents.len();
                SALAMANDER_TX_BUF.with(|cell| {
                    let mut obfs = cell.borrow_mut();
                    if obfs.len() < total {
                        obfs.resize(total, 0);
                    }
                    obfs[..8].copy_from_slice(&salt);
                    salamander_xor_into(transmit.contents, &key, &mut obfs[8..total]);
                    cur.try_send(&obfs[..total])
                })
            }
        };
        match res {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Err(e),
            _ => Ok(()),
        }
    }

    #[cfg(target_os = "linux")]
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let max_batch = bufs.len().min(meta.len()).min(HY2_RECVMMSG_BATCH);
        if max_batch == 0 {
            return Poll::Ready(Ok(0));
        }
        loop {
            let (cur, prev, epoch) = {
                let s = self.socks.lock().unwrap_or_else(|e| e.into_inner());
                (Arc::clone(&s.current), s.prev.clone(), s.hop_gen)
            };
            for sock in std::iter::once(cur).chain(prev) {
                match self.poll_recv_one_linux(&sock, cx, bufs, meta, max_batch) {
                    Poll::Pending => continue,
                    ready => return ready,
                }
            }
            let mut s = self.socks.lock().unwrap_or_else(|e| e.into_inner());
            if s.hop_gen != epoch {
                continue;
            }
            s.recv_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if bufs.is_empty() || meta.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            let (cur, prev, epoch) = {
                let s = self.socks.lock().unwrap_or_else(|e| e.into_inner());
                (Arc::clone(&s.current), s.prev.clone(), s.hop_gen)
            };
            {
                let mut raw = self.rx_scratch.lock().unwrap_or_else(|e| e.into_inner());
                for sock in std::iter::once(cur).chain(prev) {
                    loop {
                        let mut rbuf = ReadBuf::new(&mut raw);
                        match sock.poll_recv(cx, &mut rbuf) {
                            Poll::Pending => break,
                            Poll::Ready(Err(e))
                                if matches!(
                                    e.kind(),
                                    io::ErrorKind::ConnectionRefused
                                        | io::ErrorKind::ConnectionReset
                                ) =>
                            {
                                continue;
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let filled = rbuf.filled();
                                let len = match &self.psk_hasher {
                                    None => {
                                        let n = filled.len().min(bufs[0].len());
                                        bufs[0][..n].copy_from_slice(&filled[..n]);
                                        n
                                    }
                                    Some(hasher) => {
                                        if filled.len() < 9 {
                                            continue;
                                        }
                                        let key = Self::key_for_salt(hasher, &filled[..8]);
                                        let n = (filled.len() - 8).min(bufs[0].len());
                                        salamander_xor_into(
                                            &filled[8..8 + n],
                                            &key,
                                            &mut bufs[0][..n],
                                        );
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
            }
            let mut s = self.socks.lock().unwrap_or_else(|e| e.into_inner());
            if s.hop_gen != epoch {
                continue;
            }
            s.recv_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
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

    #[test]
    fn salamander_word_xor_matches_reference_all_lengths() {
        let mut key = [0u8; 32];
        for (i, b) in key.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(17).wrapping_add(3);
        }
        for len in 0..=129 {
            let src: Vec<u8> = (0..len)
                .map(|i| (i as u8).wrapping_mul(31).wrapping_add(7))
                .collect();
            let expected: Vec<u8> = src
                .iter()
                .enumerate()
                .map(|(i, &b)| b ^ key[i % 32])
                .collect();
            let mut actual = vec![0u8; len];
            salamander_xor_into(&src, &key, &mut actual);
            assert_eq!(actual, expected, "mismatch at len={len}");
            #[cfg(target_os = "linux")]
            {
                let mut in_place = src.clone();
                salamander_xor_in_place(&mut in_place, &key);
                assert_eq!(in_place, expected, "in-place mismatch at len={len}");
            }
        }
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
            let sock = Hy2Socket::new(connected(pa), pa, psk.as_deref()).unwrap();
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
        let sock = Hy2Socket::new(first, pa, Some(b"pw".as_slice())).unwrap();
        send(&sock, b"hello").await;
        let mut buf = [0u8; 64];
        let (n, _) = a.recv_from(&mut buf).unwrap();
        assert_eq!(n, 8 + 5);
        assert_ne!(&buf[8..n], b"hello");
        a.send_to(&buf[..n], local).unwrap();
        assert_eq!(recv(&sock).await.0, b"hello".to_vec());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn salamander_recvmmsg_roundtrip_and_runt_skip() {
        let psk = b"test-salamander-psk".to_vec();
        let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let server_addr = server.local_addr().unwrap();
        let cli_std = connected(server_addr);
        let cli_addr = cli_std.local_addr().unwrap();
        let recv_sock = Hy2Socket::new(cli_std, server_addr, Some(&psk)).unwrap();

        let mut hasher = Blake2b::<U32>::new();
        hasher.update(&psk);
        let encode = |salt: [u8; 8], plain: &[u8]| {
            let key = Hy2Socket::key_for_salt(&hasher, &salt);
            let mut out = vec![0u8; 8 + plain.len()];
            out[..8].copy_from_slice(&salt);
            salamander_xor_into(plain, &key, &mut out[8..]);
            out
        };

        let p0 = b"hello salamander packet zero with >32 bytes payload 0123456789abcdef";
        let p1 = b"second valid packet compacted across a runt gap! 9876543210";
        server.send_to(&encode([1; 8], p0), cli_addr).unwrap();
        // Runt packet (< 9 bytes) must be skipped and p1 compacted cleanly.
        server.send_to(&[0xaa; 5], cli_addr).unwrap();
        server.send_to(&encode([2; 8], p1), cli_addr).unwrap();

        let mut b0 = [0u8; 256];
        let mut b1 = [0u8; 256];
        let mut b2 = [0u8; 256];
        let mut meta = [RecvMeta::default(); 3];
        let mut received = Vec::new();
        while received.len() < 2 {
            let n = tokio::time::timeout(
                Duration::from_secs(2),
                std::future::poll_fn(|cx| {
                    let mut bufs = [
                        io::IoSliceMut::new(&mut b0),
                        io::IoSliceMut::new(&mut b1),
                        io::IoSliceMut::new(&mut b2),
                    ];
                    recv_sock.poll_recv(cx, &mut bufs, &mut meta)
                }),
            )
            .await
            .unwrap()
            .unwrap();
            assert!(n >= 1);
            let slices = [&b0[..], &b1[..], &b2[..]];
            for i in 0..n {
                assert_eq!(meta[i].addr, server_addr);
                received.push(slices[i][..meta[i].len].to_vec());
            }
        }
        assert_eq!(received, vec![p0.to_vec(), p1.to_vec()]);
    }

    #[tokio::test]
    async fn hop_to_wakes_parked_poll_recv() {
        let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let server_addr = server.local_addr().unwrap();
        let sock = Arc::new(Hy2Socket::new(connected(server_addr), server_addr, None).unwrap());
        let rx_sock = Arc::clone(&sock);
        let rx_task = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let mut meta = [RecvMeta::default()];
            let n = std::future::poll_fn(|cx| {
                let mut bufs = [io::IoSliceMut::new(&mut buf)];
                rx_sock.poll_recv(cx, &mut bufs, &mut meta)
            })
            .await
            .unwrap();
            assert_eq!(n, 1);
            buf[..meta[0].len].to_vec()
        });
        // Let rx_task park in Poll::Pending on the initial socket before hopping.
        tokio::time::sleep(Duration::from_millis(30)).await;
        let fresh = connected(server_addr);
        let fresh_addr = fresh.local_addr().unwrap();
        sock.hop_to(fresh).unwrap();
        server.send_to(b"after-hop", fresh_addr).unwrap();
        let got = tokio::time::timeout(Duration::from_secs(1), rx_task)
            .await
            .expect("poll_recv must wake after hop_to")
            .unwrap();
        assert_eq!(got, b"after-hop");
    }
}
