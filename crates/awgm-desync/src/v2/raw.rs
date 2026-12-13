use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicU32, Ordering};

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
        let target = match dst {
            SocketAddr::V4(_) => sockaddr(&dst),
            SocketAddr::V6(v) => sockaddr(&SocketAddr::new(IpAddr::V6(*v.ip()), 0)),
        };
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
        let v4 = self.path.src.is_ipv4();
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
        let hop = if v4 {
            getopt(self.tcp, libc::IPPROTO_IP, libc::IP_TTL)
        } else {
            getopt(self.tcp, libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS)
        };
        self.path.hop_limit = hop.ok().filter(|h| (1..=255).contains(h)).unwrap_or(0) as u8;
        let borrowed = self.tcp_ref();
        let tcp = socket2::SockRef::from(&*borrowed);
        let rawref = socket2::SockRef::from(&raw);
        let device = tcp
            .device()
            .map_err(|e| format!("read SO_BINDTODEVICE: {e}"))?;
        if let Some(dev) = device.filter(|d| !d.is_empty()) {
            rawref.bind_device(Some(&dev)).map_err(|e| {
                format!(
                    "bind raw socket to interface {}: {e}",
                    String::from_utf8_lossy(&dev)
                )
            })?;
        }
        let mark = tcp.mark().map_err(|e| format!("read SO_MARK: {e}"))?;
        if mark != 0 {
            rawref
                .set_mark(mark)
                .map_err(|e| format!("set raw socket SO_MARK: {e}"))?;
        }
        rawref
            .bind(&sockaddr(&SocketAddr::new(self.path.src.ip(), 0)))
            .map_err(|e| format!("bind raw socket to {}: {e}", self.path.src.ip()))?;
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

    fn tcp_ref(&self) -> std::mem::ManuallyDrop<socket2::Socket> {
        // SAFETY: the socket is wrapped in ManuallyDrop, so the borrowed fd is never closed here.
        std::mem::ManuallyDrop::new(unsafe { socket2::Socket::from_raw_fd(self.tcp) })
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
