use std::net::SocketAddr;

use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use crate::error::{DesyncError, Result};

/// Default TTL used as fallback when querying the current socket TTL fails.
pub const DEFAULT_FALLBACK_TTL: u8 = 64;

/// Normalizes IPv4-mapped IPv6 socket addresses (`[::ffff:a.b.c.d]:port`) into native
/// `SocketAddr::V4` so dual-stack Linux sockets emit valid IPv4 wire headers, checksums, and
/// raw/TTL operations.
pub(crate) const fn normalize_socket_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(v4) => SocketAddr::V4(v4),
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(ip4) => SocketAddr::V4(std::net::SocketAddrV4::new(ip4, v6.port())),
            None => SocketAddr::V6(v6),
        },
    }
}

/// Returns `true` for native IPv6 addresses, and `false` for IPv4 as well as IPv4-mapped IPv6
/// addresses (`::ffff:a.b.c.d`) on dual-stack Linux sockets where `IP_TTL` applies instead of
/// `IPV6_UNICAST_HOPS`.
pub(crate) const fn is_native_ipv6(addr: SocketAddr) -> bool {
    normalize_socket_addr(addr).is_ipv6()
}

/// Enables or disables `TCP_NODELAY` on a socket.
pub fn set_tcp_nodelay(sock: &Socket, enabled: bool) -> Result<()> {
    sock.set_nodelay(enabled)
        .map_err(|source| DesyncError::SocketOption {
            option: "TCP_NODELAY",
            source,
        })
}

/// Reads the current unicast IP TTL (`IP_TTL` for IPv4, `IPV6_UNICAST_HOPS` for IPv6).
pub fn get_ip_ttl(sock: &Socket, is_v6: bool) -> Result<u8> {
    let raw = if is_v6 {
        sock.unicast_hops_v6()
            .map_err(|source| DesyncError::SocketOption {
                option: "IPV6_UNICAST_HOPS",
                source,
            })?
    } else {
        sock.ttl().map_err(|source| DesyncError::SocketOption {
            option: "IP_TTL",
            source,
        })?
    };
    if (1..=255).contains(&raw) {
        Ok(raw as u8)
    } else {
        Ok(DEFAULT_FALLBACK_TTL)
    }
}

/// Sets the unicast IP TTL (`IP_TTL` for IPv4, `IPV6_UNICAST_HOPS` for IPv6).
///
/// Rejects `ttl == 0` to prevent invalid kernel hop limits.
pub fn set_ip_ttl(sock: &Socket, is_v6: bool, ttl: u8) -> Result<()> {
    if ttl == 0 {
        return Err(DesyncError::InvalidProfile(
            "TTL/hop limit must be in 1..=255".into(),
        ));
    }
    if is_v6 {
        sock.set_unicast_hops_v6(u32::from(ttl))
            .map_err(|source| DesyncError::SocketOption {
                option: "IPV6_UNICAST_HOPS",
                source,
            })
    } else {
        sock.set_ttl(u32::from(ttl))
            .map_err(|source| DesyncError::SocketOption {
                option: "IP_TTL",
                source,
            })
    }
}

/// RAII guard that temporarily overrides `IP_TTL` / `IPV6_UNICAST_HOPS` and always restores
/// the original value on drop.
pub struct TtlGuard<'a> {
    sock: &'a Socket,
    is_v6: bool,
    original_ttl: u8,
    restored: bool,
}

impl<'a> TtlGuard<'a> {
    /// Saves the current TTL (or falls back to [`DEFAULT_FALLBACK_TTL`]) and applies `temp_ttl`.
    pub fn enter(sock: &'a Socket, is_v6: bool, temp_ttl: u8) -> Result<Self> {
        if temp_ttl == 0 {
            return Err(DesyncError::InvalidProfile(
                "temporary TTL must be in 1..=255".into(),
            ));
        }
        let original_ttl = get_ip_ttl(sock, is_v6).unwrap_or(DEFAULT_FALLBACK_TTL);
        if temp_ttl != original_ttl {
            set_ip_ttl(sock, is_v6, temp_ttl)?;
        }
        Ok(Self {
            sock,
            is_v6,
            original_ttl,
            restored: temp_ttl == original_ttl,
        })
    }

    /// Returns the original TTL that will be restored when this guard drops.
    pub const fn original_ttl(&self) -> u8 {
        self.original_ttl
    }

    /// Restores the original TTL explicitly, returning any error from `setsockopt`.
    pub fn restore(mut self) -> Result<()> {
        if !self.restored {
            self.restored = true;
            set_ip_ttl(self.sock, self.is_v6, self.original_ttl)?;
        }
        Ok(())
    }
}

impl Drop for TtlGuard<'_> {
    fn drop(&mut self) {
        if !self.restored {
            self.restored = true;
            let _ = set_ip_ttl(self.sock, self.is_v6, self.original_ttl);
        }
    }
}

/// Low-level raw-fd `MSG_OOB` send returning `std::io::Result<usize>` (for Tokio `try_io`).
#[cfg(unix)]
pub(crate) fn send_oob_raw_fd(fd: std::os::fd::RawFd, byte: u8) -> std::io::Result<usize> {
    let buf = [byte];
    loop {
        // SAFETY: `fd` is a valid open socket descriptor owned by the caller, and `buf` points to
        // 1 readable byte for the duration of the syscall.
        let rc = unsafe {
            libc::send(
                fd,
                buf.as_ptr().cast::<libc::c_void>(),
                1,
                libc::MSG_OOB | msg_nosignal_flag(),
            )
        };
        if rc >= 0 {
            return Ok(rc as usize);
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

/// Sends a single TCP urgent / Out-Of-Band (`MSG_OOB`) byte on a connected stream socket.
#[cfg(unix)]
pub fn send_oob_byte(sock: &Socket, byte: u8) -> Result<usize> {
    use std::os::fd::AsRawFd;

    send_oob_raw_fd(sock.as_raw_fd(), byte).map_err(|source| DesyncError::SocketOption {
        option: "MSG_OOB",
        source,
    })
}

/// Sends a single TCP urgent / Out-Of-Band (`MSG_OOB`) byte (unsupported on non-Unix).
#[cfg(not(unix))]
pub fn send_oob_byte(_sock: &Socket, _byte: u8) -> Result<usize> {
    Err(DesyncError::Unsupported(
        "MSG_OOB send requires a Unix/Linux socket".into(),
    ))
}

#[cfg(target_os = "linux")]
const fn msg_nosignal_flag() -> libc::c_int {
    libc::MSG_NOSIGNAL
}

#[cfg(all(unix, not(target_os = "linux")))]
const fn msg_nosignal_flag() -> libc::c_int {
    0
}

/// Sets `SO_MARK` on Linux sockets for policy-based routing integration.
#[cfg(target_os = "linux")]
pub fn set_sock_mark(sock: &Socket, mark: u32) -> Result<()> {
    sock.set_mark(mark)
        .map_err(|source| DesyncError::SocketOption {
            option: "SO_MARK",
            source,
        })
}

/// Sets `SO_MARK` (no-op / unsupported on non-Linux).
#[cfg(not(target_os = "linux"))]
pub fn set_sock_mark(_sock: &Socket, _mark: u32) -> Result<()> {
    Err(DesyncError::Unsupported(
        "SO_MARK is only supported on Linux".into(),
    ))
}

/// Binds a socket to a network interface via `SO_BINDTODEVICE` on Linux.
#[cfg(target_os = "linux")]
pub fn bind_to_device(sock: &Socket, iface: &str) -> Result<()> {
    let name = iface.trim();
    if name.is_empty() || name.len() > 15 || name.contains('\0') {
        return Err(DesyncError::InvalidProfile(format!(
            "invalid interface name '{iface}'"
        )));
    }
    sock.bind_device(Some(name.as_bytes()))
        .map_err(|source| DesyncError::SocketOption {
            option: "SO_BINDTODEVICE",
            source,
        })
}

/// Binds a socket to a network interface (unsupported on non-Linux).
#[cfg(not(target_os = "linux"))]
pub fn bind_to_device(_sock: &Socket, _iface: &str) -> Result<()> {
    Err(DesyncError::Unsupported(
        "SO_BINDTODEVICE is only supported on Linux".into(),
    ))
}

/// Enables or disables `TCP_CORK` on Linux (no-op on non-Linux).
#[cfg(target_os = "linux")]
pub fn set_tcp_cork(sock: &Socket, enabled: bool) -> Result<()> {
    use std::io;
    use std::os::fd::AsRawFd;

    let val: libc::c_int = i32::from(enabled);
    // SAFETY: valid `c_int` option value passed to `setsockopt(IPPROTO_TCP, TCP_CORK)`.
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_CORK,
            (&val as *const libc::c_int).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(DesyncError::SocketOption {
            option: "TCP_CORK",
            source: io::Error::last_os_error(),
        })
    }
}

/// Enables or disables `TCP_CORK` (no-op on non-Linux).
#[cfg(not(target_os = "linux"))]
pub fn set_tcp_cork(_sock: &Socket, _enabled: bool) -> Result<()> {
    Ok(())
}

/// Sends a complete pre-built IPv4 or IPv6 raw packet (`IP_HDRINCL` / `IPV6_HDRINCL`) on Linux.
///
/// Requires `CAP_NET_RAW` (or root). Returns `DesyncError::Io` / `SocketOption` with `EPERM`
/// if unprivileged, allowing callers to fall back cleanly to non-raw socket desync.
#[cfg(target_os = "linux")]
pub fn send_raw_ip_packet(
    packet: &[u8],
    dst: SocketAddr,
    mark: Option<u32>,
    bind_dev: Option<&str>,
) -> Result<usize> {
    use std::io;
    use std::os::fd::AsRawFd;

    let dst = normalize_socket_addr(dst);
    let is_v6 = dst.is_ipv6();
    let domain = if is_v6 { Domain::IPV6 } else { Domain::IPV4 };
    let sock = Socket::new(domain, Type::RAW, Some(Protocol::from(libc::IPPROTO_RAW)))?;

    let one: libc::c_int = 1;
    let (level, opt, opt_name) = if is_v6 {
        // IPV6_HDRINCL == 36 on Linux UAPI across all architectures.
        (libc::IPPROTO_IPV6, 36 as libc::c_int, "IPV6_HDRINCL")
    } else {
        (libc::IPPROTO_IP, libc::IP_HDRINCL, "IP_HDRINCL")
    };
    // SAFETY: valid `c_int` option for `IP_HDRINCL` / `IPV6_HDRINCL`.
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            level,
            opt,
            (&one as *const libc::c_int).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(DesyncError::SocketOption {
            option: opt_name,
            source: io::Error::last_os_error(),
        });
    }

    if let Some(m) = mark {
        set_sock_mark(&sock, m)?;
    }
    if let Some(dev) = bind_dev {
        bind_to_device(&sock, dev)?;
    }

    // For raw IP sockets, port must be 0 in destination sockaddr (Linux rejects non-zero port on
    // IPv6 raw); mutate a copy of `dst` to preserve IPv6 `scope_id` and `flowinfo`.
    let mut raw_addr = dst;
    raw_addr.set_port(0);
    let raw_dst = SockAddr::from(raw_addr);
    loop {
        match sock.send_to(packet, &raw_dst) {
            Ok(sent) => return Ok(sent),
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(DesyncError::Io(e)),
        }
    }
}

/// Sends a raw IP packet (unsupported on non-Linux).
#[cfg(not(target_os = "linux"))]
pub fn send_raw_ip_packet(
    _packet: &[u8],
    _dst: SocketAddr,
    _mark: Option<u32>,
    _bind_dev: Option<&str>,
) -> Result<usize> {
    let _ = (Domain::IPV4, Protocol::TCP, SockAddr::from, Type::RAW);
    Err(DesyncError::Unsupported(
        "raw IP packet injection requires Linux with CAP_NET_RAW".into(),
    ))
}

/// Snapshot of a connected TCP socket's sequence numbers and options, used for raw segment
/// injection (`fake`, `badseq`, `disorder`, `md5`, `badsum`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpRawContext {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub snd_nxt: u32,
    pub rcv_nxt: u32,
    pub rcv_win: u16,
    pub pmtu: u16,
    pub hop_limit: u8,
    pub timestamp: Option<(u32, u32)>,
}

/// Infers an approximate fake TTL that expires 1 hop before the destination (`hops - 1`),
/// given the server's observed incoming TTL.
pub const fn infer_auto_ttl(incoming_ttl: u8, delta: i8, min_ttl: u8, max_ttl: u8) -> u8 {
    let init_ttl: i32 = if incoming_ttl <= 64 {
        64
    } else if incoming_ttl <= 128 {
        128
    } else {
        255
    };
    let hops = init_ttl - (incoming_ttl as i32);
    let raw = hops + (delta as i32);
    let lo = if min_ttl == 0 { 1 } else { min_ttl as i32 };
    let hi = if max_ttl < min_ttl || max_ttl == 0 {
        255
    } else {
        max_ttl as i32
    };
    if raw < lo {
        lo as u8
    } else if raw > hi {
        hi as u8
    } else {
        raw as u8
    }
}
