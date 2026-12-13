use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use super::fake::os_rng;
use super::frame::{self, Path, RawPacket, Seq};

const SEND_QUEUE: libc::c_int = 2;
const RECV_QUEUE: libc::c_int = 1;
const REPAIR_OFF_NO_WP: libc::c_int = -1;
#[cfg(any(target_arch = "mips", target_arch = "mips64"))]
const SO_SNDBUFFORCE: libc::c_int = 31;
#[cfg(not(any(target_arch = "mips", target_arch = "mips64")))]
const SO_SNDBUFFORCE: libc::c_int = 32;

static FRAGMENT_ID: AtomicU32 = AtomicU32::new(0);

fn errno(what: &str) -> String {
    let e = io::Error::last_os_error();
    let s = e.to_string();
    let base = s.split(" (os error").next().unwrap_or(&s).to_lowercase();
    format!("{what}: {base}")
}

fn setopt(fd: RawFd, level: libc::c_int, name: libc::c_int, v: libc::c_int) -> Result<(), ()> {
    // SAFETY: fd is a live socket; the value is a c_int on the stack.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            (&v as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc == 0 { Ok(()) } else { Err(()) }
}

fn getopt(fd: RawFd, level: libc::c_int, name: libc::c_int) -> Result<libc::c_int, ()> {
    let mut v: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: fd is a live socket; v and len are valid out-pointers for a c_int.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            level,
            name,
            (&mut v as *mut libc::c_int).cast(),
            &mut len,
        )
    };
    if rc == 0 { Ok(v) } else { Err(()) }
}

fn tcp_info(fd: RawFd) -> Result<libc::tcp_info, String> {
    // SAFETY: tcp_info is plain data; getsockopt fills at most `len` bytes of it.
    let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
    // SAFETY: fd is a live TCP socket; info and len are valid out-pointers.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            (&mut info as *mut libc::tcp_info).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(errno("read TCP_INFO"));
    }
    Ok(info)
}

fn repair(fd: RawFd, on: bool) -> Result<(), ()> {
    if on {
        return setopt(fd, libc::IPPROTO_TCP, libc::TCP_REPAIR, 1);
    }
    setopt(fd, libc::IPPROTO_TCP, libc::TCP_REPAIR, REPAIR_OFF_NO_WP).or_else(|_| {
        if io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL) {
            setopt(fd, libc::IPPROTO_TCP, libc::TCP_REPAIR, 0)
        } else {
            Err(())
        }
    })
}

fn sockaddr(addr: &SocketAddr) -> socket2::SockAddr {
    socket2::SockAddr::from(*addr)
}

fn borrow(fd: RawFd) -> std::mem::ManuallyDrop<socket2::Socket> {
    // SAFETY: the socket is wrapped in ManuallyDrop, so the borrowed fd is never closed here.
    std::mem::ManuallyDrop::new(unsafe { socket2::Socket::from_raw_fd(fd) })
}

fn inherit_routing(target: &socket2::Socket, tcp: RawFd, src: SocketAddr) -> Result<(), String> {
    let borrowed = borrow(tcp);
    let device = borrowed
        .device()
        .map_err(|e| format!("read SO_BINDTODEVICE: {e}"))?;
    if let Some(dev) = device.filter(|d| !d.is_empty()) {
        target.bind_device(Some(&dev)).map_err(|e| {
            format!(
                "bind raw socket to interface {}: {e}",
                String::from_utf8_lossy(&dev)
            )
        })?;
    }
    let mark = borrowed.mark().map_err(|e| format!("read SO_MARK: {e}"))?;
    if mark != 0 {
        target
            .set_mark(mark)
            .map_err(|e| format!("set raw socket SO_MARK: {e}"))?;
    }
    target
        .bind(&sockaddr(&src))
        .map_err(|e| format!("bind raw socket to {}: {e}", src.ip()))
}

fn open_raw(tcp: RawFd, src: IpAddr) -> Result<OwnedFd, String> {
    let v4 = src.is_ipv4();
    let (domain, level, hdrincl) = if v4 {
        (libc::AF_INET, libc::IPPROTO_IP, libc::IP_HDRINCL)
    } else {
        (libc::AF_INET6, libc::IPPROTO_IPV6, libc::IPV6_HDRINCL)
    };
    // SAFETY: plain socket(2) call; the result is checked before use.
    let fd = unsafe {
        libc::socket(
            domain,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::IPPROTO_TCP,
        )
    };
    if fd < 0 {
        let e = io::Error::last_os_error();
        let family = if v4 { "AF_INET" } else { "AF_INET6" };
        if matches!(e.raw_os_error(), Some(libc::EPERM | libc::EACCES)) {
            return Err(errno(&format!(
                "open {family} SOCK_RAW: CAP_NET_RAW and CAP_NET_ADMIN are needed (sing-box run as root)"
            )));
        }
        return Err(errno(&format!("open {family} SOCK_RAW")));
    }
    // SAFETY: fd was just returned by socket(2) and is owned by nobody else.
    let raw = unsafe { OwnedFd::from_raw_fd(fd) };
    let flag = if v4 { "IP_HDRINCL" } else { "IPV6_HDRINCL" };
    setopt(fd, level, hdrincl, 1).map_err(|_| errno(&format!("set {flag}")))?;
    inherit_routing(&borrow(fd), tcp, SocketAddr::new(src, 0))?;
    Ok(raw)
}

fn target_addr(dst: SocketAddr) -> socket2::SockAddr {
    match dst {
        SocketAddr::V4(_) => sockaddr(&dst),
        SocketAddr::V6(v) => sockaddr(&SocketAddr::new(IpAddr::V6(*v.ip()), 0)),
    }
}

pub struct Session {
    tcp: RawFd,
    raw: Option<OwnedFd>,
    target: socket2::SockAddr,
    path: Path,
    seq: Seq,
    closed: bool,
}

impl Session {
    pub fn new(tcp: RawFd, local: SocketAddr, remote: SocketAddr) -> Result<Self, String> {
        let unmap = |a: SocketAddr| SocketAddr::new(a.ip().to_canonical(), a.port());
        let (src, dst) = (unmap(local), unmap(remote));
        if src.is_ipv4() != dst.is_ipv4() {
            return Err("tls_spoof: local/remote address family mismatch".into());
        }
        let target = target_addr(dst);
        Ok(Self {
            tcp,
            raw: None,
            target,
            path: Path {
                src,
                dst,
                mtu: 0,
                hop_limit: 0,
            },
            seq: Seq::default(),
            closed: false,
        })
    }

    fn open(&mut self) -> Result<(), String> {
        let raw = open_raw(self.tcp, self.path.src.ip())?;
        let hop = if self.path.src.is_ipv4() {
            getopt(self.tcp, libc::IPPROTO_IP, libc::IP_TTL)
        } else {
            getopt(self.tcp, libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS)
        };
        self.path.hop_limit = hop.ok().filter(|h| (1..=255).contains(h)).unwrap_or(0) as u8;
        let rawref = socket2::SockRef::from(&raw);
        self.load_sequence()?;
        rawref.set_nonblocking(true).map_err(|e| e.to_string())?;
        let info = tcp_info(self.tcp)?;
        self.seq.timestamps = info.tcpi_options & 1 != 0;
        self.path.mtu = info.tcpi_pmtu as usize;
        if self.seq.timestamps {
            let ts = getopt(self.tcp, libc::IPPROTO_TCP, libc::TCP_TIMESTAMP)
                .map_err(|_| errno("read timestamp"))?;
            self.seq.timestamp = ts as u32;
        }
        self.raw = Some(raw);
        Ok(())
    }

    fn load_sequence(&mut self) -> Result<(), String> {
        let fd = self.tcp;
        let info = tcp_info(fd)?;
        if info.tcpi_bytes_received > 0 || info.tcpi_bytes_acked > 1 {
            return Err("the connection has carried data already".into());
        }
        repair(fd, true).map_err(|_| errno("enter TCP_REPAIR (need CAP_NET_ADMIN)"))?;
        let read = || -> Result<(u32, u32), String> {
            setopt(fd, libc::IPPROTO_TCP, libc::TCP_REPAIR_QUEUE, SEND_QUEUE)
                .map_err(|_| errno("select TCP_SEND_QUEUE"))?;
            let send = getopt(fd, libc::IPPROTO_TCP, libc::TCP_QUEUE_SEQ)
                .map_err(|_| errno("read send queue sequence"))?;
            setopt(fd, libc::IPPROTO_TCP, libc::TCP_REPAIR_QUEUE, RECV_QUEUE)
                .map_err(|_| errno("select TCP_RECV_QUEUE"))?;
            let recv = getopt(fd, libc::IPPROTO_TCP, libc::TCP_QUEUE_SEQ)
                .map_err(|_| errno("read recv queue sequence"))?;
            Ok((send as u32, recv as u32))
        };
        let result = read();
        let off = repair(fd, false).map_err(|_| errno("leave TCP_REPAIR"));
        let (send, recv) = result?;
        off?;
        self.seq.send_next = send;
        self.seq.receive_next = recv;
        Ok(())
    }

    pub fn prepare(&mut self, require_timestamps: bool) -> Result<(), String> {
        if self.closed {
            return Err("use of closed network connection".into());
        }
        if self.raw.is_none()
            && let Err(e) = self.open()
        {
            self.raw = None;
            return Err(format!("desync: open raw TCP: {e}"));
        }
        if require_timestamps && !self.seq.timestamps {
            return Err("desync: chain requires negotiated TCP timestamps".into());
        }
        Ok(())
    }

    pub fn queue(&mut self, payload: &[u8], urgent: Option<usize>) -> Result<(), String> {
        if urgent.is_some_and(|u| u >= payload.len()) {
            return Err("desync: invalid urgent byte position".into());
        }
        self.prepare(false)?;
        let required = 2 * payload.len() as i64 + 64 * 1024;
        if required > i64::from(i32::MAX) {
            return Err("desync: original stream exceeds send queue limit".into());
        }
        let fd = self.tcp;
        repair(fd, true).map_err(|_| errno("desync: enter TCP_REPAIR for send queue"))?;
        let mut queued = 0usize;
        let result = (|| -> Result<(), String> {
            setopt(fd, libc::IPPROTO_TCP, libc::TCP_REPAIR_QUEUE, SEND_QUEUE)
                .map_err(|_| errno("desync: select TCP send queue"))?;
            let send = |queued: &mut usize| -> io::Result<()> {
                loop {
                    let (mut end, mut flags) =
                        (payload.len(), libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL);
                    if let Some(u) = urgent {
                        if *queued < u {
                            end = u;
                        } else if *queued == u {
                            end = u + 1;
                            flags |= libc::MSG_OOB;
                        }
                    }
                    let chunk = &payload[*queued..end];
                    // SAFETY: fd is the live TCP socket; chunk is a valid slice.
                    let n = unsafe { libc::send(fd, chunk.as_ptr().cast(), chunk.len(), flags) };
                    if n > 0 {
                        *queued += n as usize;
                        if *queued < payload.len() {
                            continue;
                        }
                        return Ok(());
                    }
                    if n == 0 {
                        return Ok(());
                    }
                    let e = io::Error::last_os_error();
                    if e.raw_os_error() != Some(libc::EINTR) {
                        return Err(e);
                    }
                }
            };
            let mut last = send(&mut queued);
            if queued < payload.len()
                && last
                    .as_ref()
                    .err()
                    .is_none_or(|e| e.raw_os_error() == Some(libc::EAGAIN))
            {
                let size = getopt(fd, libc::SOL_SOCKET, libc::SO_SNDBUF)
                    .map_err(|_| io::Error::last_os_error());
                let grown = match size {
                    Ok(s) if i64::from(s) < required => setopt(
                        fd,
                        libc::SOL_SOCKET,
                        SO_SNDBUFFORCE,
                        ((required + 1) / 2) as libc::c_int,
                    )
                    .map_err(|_| io::Error::last_os_error())
                    .and_then(|_| {
                        getopt(fd, libc::SOL_SOCKET, libc::SO_SNDBUF)
                            .map_err(|_| io::Error::last_os_error())
                    })
                    .and_then(|s| {
                        if i64::from(s) < required {
                            Err(io::Error::other(format!(
                                "send buffer {s} is smaller than reservation {required}"
                            )))
                        } else {
                            Ok(())
                        }
                    }),
                    Ok(_) => Ok(()),
                    Err(e) => Err(e),
                };
                last = grown.and_then(|_| send(&mut queued));
            }
            if let Err(e) = last {
                return Err(format!("desync: queue original stream: {e}"));
            }
            if queued != payload.len() {
                return Err("short write".into());
            }
            Ok(())
        })();
        if result.is_err() && queued > 0 {
            return result;
        }
        if repair(fd, false).is_err() {
            let e = errno("desync: leave TCP_REPAIR after send queue");
            return Err(match result {
                Err(r) => format!("{r}\n{e}"),
                Ok(()) => e,
            });
        }
        result
    }

    pub fn queue_prefix(&mut self, payload: &[u8]) -> Result<usize, String> {
        self.prepare(false)?;
        let fd = self.tcp;
        if repair(fd, true).is_err() {
            return Ok(0);
        }
        let mut queued = 0usize;
        if setopt(fd, libc::IPPROTO_TCP, libc::TCP_REPAIR_QUEUE, SEND_QUEUE).is_ok() {
            while queued < payload.len() {
                let chunk = &payload[queued..];
                // SAFETY: fd is the live TCP socket; chunk is a valid slice.
                let n = unsafe { libc::write(fd, chunk.as_ptr().cast(), chunk.len()) };
                if n <= 0 {
                    break;
                }
                queued += n as usize;
            }
        }
        repair(fd, false).map_err(|_| errno("desync: leave TCP_REPAIR"))?;
        Ok(queued)
    }

    pub fn send(&mut self, p: &RawPacket) -> Result<(), String> {
        self.prepare(false)?;
        let frames = frame::frames(p, &self.path, &self.seq, &mut os_rng, &mut || {
            FRAGMENT_ID.fetch_add(1, Ordering::Relaxed) + 1
        })?;
        let raw = self.raw.as_ref().map(AsRawFd::as_raw_fd).unwrap_or(-1);
        for f in frames {
            // SAFETY: raw is a live raw socket; f and the target address outlive the call.
            let n = unsafe {
                libc::sendto(
                    raw,
                    f.as_ptr().cast(),
                    f.len(),
                    0,
                    self.target.as_ptr().cast(),
                    self.target.len(),
                )
            };
            if n < 0 {
                return Err(errno("desync: raw send"));
            }
        }
        Ok(())
    }

    pub fn close(&mut self) {
        self.closed = true;
        self.raw = None;
    }
}

fn canonical(a: SocketAddr) -> SocketAddr {
    SocketAddr::new(a.ip().to_canonical(), a.port())
}

fn bind_syn_source(
    tcp: RawFd,
    dst: SocketAddr,
    preferred: Option<IpAddr>,
) -> Result<SocketAddr, String> {
    let socket = borrow(tcp);
    let mut source = socket
        .local_addr()
        .ok()
        .and_then(|a| a.as_socket())
        .ok_or("desync: syndata requires an IP TCP socket")?;
    let v4 = source.is_ipv4();
    if let Some(p) = preferred {
        let p = p.to_canonical();
        if p.is_ipv4() != dst.ip().to_canonical().is_ipv4() {
            return Err("desync: SYN source address family does not match destination".into());
        }
        source.set_ip(p);
    }
    if source.ip().is_unspecified() {
        let domain = if v4 {
            socket2::Domain::IPV4
        } else {
            socket2::Domain::IPV6
        };
        let probe =
            socket2::Socket::new(domain, socket2::Type::DGRAM, None).map_err(|e| e.to_string())?;
        inherit_routing(&probe, tcp, SocketAddr::new(source.ip(), 0))?;
        probe.connect(&sockaddr(&dst)).map_err(|e| e.to_string())?;
        let bound = probe
            .local_addr()
            .ok()
            .and_then(|a| a.as_socket())
            .ok_or("desync: syndata requires an IP TCP socket")?;
        source.set_ip(bound.ip());
    }
    if source.port() == 0 {
        setopt(tcp, libc::IPPROTO_IP, libc::IP_BIND_ADDRESS_NO_PORT, 0)
            .map_err(|_| errno("desync: set IP_BIND_ADDRESS_NO_PORT"))?;
        socket
            .bind(&sockaddr(&SocketAddr::new(source.ip(), 0)))
            .map_err(|e| format!("desync: bind SYN tuple: {e}"))?;
        let bound = socket
            .local_addr()
            .ok()
            .and_then(|a| a.as_socket())
            .ok_or("desync: syndata requires an IP TCP socket")?;
        source.set_port(bound.port());
    }
    Ok(source)
}

pub fn inject_syn(
    tcp: RawFd,
    dst: SocketAddr,
    preferred: Option<IpAddr>,
    payload: &[u8],
    ttl: u8,
) -> Result<(), String> {
    if payload.is_empty() || payload.len() > 1200 {
        return Err("desync: syndata must contain 1..1200 bytes".into());
    }
    if let SocketAddr::V6(v) = dst
        && v.scope_id() != 0
    {
        return Err("desync: syndata does not support scoped IPv6 destinations".into());
    }
    let src = canonical(bind_syn_source(tcp, dst, preferred)?);
    let dst = canonical(dst);
    let raw = open_raw(tcp, src.ip())
        .map_err(|e| format!("desync: syndata requires CAP_NET_RAW: {e}"))?;
    let mut seq = [0u8; 4];
    os_rng(&mut seq);
    let f = frame::syn_frame(src, dst, payload, ttl, u32::from_be_bytes(seq));
    let target = target_addr(dst);
    // SAFETY: raw is a live raw socket; f and target outlive the call.
    let n = unsafe {
        libc::sendto(
            raw.as_raw_fd(),
            f.as_ptr().cast(),
            f.len(),
            0,
            target.as_ptr().cast(),
            target.len(),
        )
    };
    if n < 0 {
        return Err(errno("desync: inject fake SYN"));
    }
    Ok(())
}

struct Observations {
    entries: std::collections::HashMap<(SocketAddr, SocketAddr), (u8, Instant)>,
    active: std::collections::HashSet<SocketAddr>,
}

static OBSERVATIONS: Mutex<Option<Observations>> = Mutex::new(None);

fn observations() -> std::sync::MutexGuard<'static, Option<Observations>> {
    let mut g = OBSERVATIONS.lock().unwrap_or_else(|e| e.into_inner());
    g.get_or_insert_with(|| Observations {
        entries: Default::default(),
        active: Default::default(),
    });
    g
}

fn record(remote: SocketAddr, local: SocketAddr, ttl: u8) {
    let mut g = observations();
    let Some(o) = g.as_mut() else { return };
    let now = Instant::now();
    if o.entries.len() >= 4096 {
        o.entries.retain(|_, (_, expires)| *expires > now);
        if o.entries.len() >= 4096
            && let Some(k) = o.entries.keys().next().copied()
        {
            o.entries.remove(&k);
        }
    }
    o.entries
        .insert((remote, local), (ttl, now + Duration::from_secs(600)));
}

pub fn observed_ttl(remote: SocketAddr, local: SocketAddr) -> Option<u8> {
    let g = observations();
    let (ttl, expires) = g
        .as_ref()?
        .entries
        .get(&(canonical(remote), canonical(local)))?;
    (Instant::now() < *expires).then_some(*ttl)
}

fn syn_ack(buf: &[u8], dst: SocketAddr) -> bool {
    buf.len() >= 20 && buf[13] & 0x12 == 0x12 && u16::from_be_bytes([buf[0], buf[1]]) == dst.port()
}

fn receive(fd: RawFd, v4: bool, buf: &mut [u8]) -> Option<(IpAddr, IpAddr, u8, usize, usize)> {
    // SAFETY: sockaddr_in6 is plain data and all-zero is a valid value.
    let mut name: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
    let mut control = [0u64; 16];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    // SAFETY: msghdr is plain data; every pointer set below outlives recvmsg.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = (&mut name as *mut libc::sockaddr_in6).cast();
    msg.msg_namelen = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = std::mem::size_of_val(&control) as _;
    // SAFETY: fd is the observer's raw socket and msg points at live buffers.
    let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
    if n < 0 {
        return None;
    }
    let n = n as usize;
    if v4 {
        if n < 40 || buf[0] >> 4 != 4 {
            return None;
        }
        let ihl = usize::from(buf[0] & 15) * 4;
        if ihl < 20 || n < ihl + 20 {
            return None;
        }
        let remote = IpAddr::from(<[u8; 4]>::try_from(&buf[12..16]).ok()?);
        let local = IpAddr::from(<[u8; 4]>::try_from(&buf[16..20]).ok()?);
        return Some((remote, local, buf[8], ihl, n));
    }
    if n < 20 {
        return None;
    }
    let remote = IpAddr::from(std::net::Ipv6Addr::from(name.sin6_addr.s6_addr));
    let (mut ttl, mut local) = (0u8, None);
    // SAFETY: msg was filled by recvmsg; CMSG_* walk only within msg_controllen.
    unsafe {
        let mut c = libc::CMSG_FIRSTHDR(&msg);
        while !c.is_null() {
            let data = libc::CMSG_DATA(c);
            if (*c).cmsg_level == libc::IPPROTO_IPV6 {
                if (*c).cmsg_type == libc::IPV6_HOPLIMIT {
                    ttl = std::ptr::read_unaligned(data.cast::<libc::c_int>()) as u8;
                }
                if (*c).cmsg_type == libc::IPV6_PKTINFO {
                    let info = std::ptr::read_unaligned(data.cast::<libc::in6_pktinfo>());
                    local = Some(IpAddr::from(std::net::Ipv6Addr::from(
                        info.ipi6_addr.s6_addr,
                    )));
                }
            }
            c = libc::CMSG_NXTHDR(&msg, c);
        }
    }
    Some((remote, local?.to_canonical(), ttl, 0, n))
}

pub fn observe_syn_ack(dst: SocketAddr) -> Result<(), String> {
    let dst = canonical(dst);
    {
        let mut g = observations();
        let Some(o) = g.as_mut() else { return Ok(()) };
        if o.active.contains(&dst) || o.active.len() >= 64 {
            return Ok(());
        }
        o.active.insert(dst);
    }
    let finish = move || {
        if let Some(o) = observations().as_mut() {
            o.active.remove(&dst);
        }
    };
    let v4 = dst.is_ipv4();
    let domain = if v4 { libc::AF_INET } else { libc::AF_INET6 };
    // SAFETY: plain socket(2) call; the result is checked before use.
    let fd = unsafe {
        libc::socket(
            domain,
            libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            libc::IPPROTO_TCP,
        )
    };
    if fd < 0 {
        let e = errno("desync: autottl observation requires CAP_NET_RAW");
        finish();
        return Err(e);
    }
    // SAFETY: fd was just returned by socket(2) and is owned by nobody else.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    if !v4
        && (setopt(fd, libc::IPPROTO_IPV6, libc::IPV6_RECVHOPLIMIT, 1).is_err()
            || setopt(fd, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, 1).is_err())
    {
        let e = errno("desync: autottl observation");
        finish();
        return Err(e);
    }
    let spawned = std::thread::Builder::new()
        .name("desync-synack".into())
        .stack_size(128 * 1024)
        .spawn(move || {
            let fd = owned.as_raw_fd();
            let mut buf = vec![0u8; 65536];
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                let mut p = libc::pollfd {
                    fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: p is a valid pollfd for the observer socket.
                unsafe { libc::poll(&mut p, 1, 100) };
                let Some((remote, local, ttl, off, n)) = receive(fd, v4, &mut buf) else {
                    continue;
                };
                if remote.to_canonical() != dst.ip() || ttl == 0 || !syn_ack(&buf[off..n], dst) {
                    continue;
                }
                let port = u16::from_be_bytes([buf[off + 2], buf[off + 3]]);
                record(dst, SocketAddr::new(local.to_canonical(), port), ttl);
            }
            finish();
        });
    if spawned.is_err() {
        if let Some(o) = observations().as_mut() {
            o.active.remove(&dst);
        }
        return Err("desync: autottl observer thread".into());
    }
    Ok(())
}
