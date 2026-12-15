use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use portable_atomic::AtomicU64;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc;

use awgm_proto::TargetAddr;
use awgm_proto::config::InboundConfig;
use awgm_router::RouteAction;

use crate::relay::{InboundRuntime, UdpInbox, normalize_sockaddr, parse_listen_addr, relay_tcp};

const MAX_TPROXY_UDP_SESSIONS: usize = 512;

pub async fn run_tproxy_inbound(
    cfg: InboundConfig,
    rt: Arc<InboundRuntime>,
    ready: crate::manager::Ready,
) -> Result<()> {
    let host = cfg.listen.as_deref().unwrap_or("0.0.0.0");
    let port = cfg
        .listen_port
        .ok_or_else(|| anyhow::anyhow!("tproxy inbound '{}' missing listen_port", cfg.tag))?;
    let bind_addr = parse_listen_addr(host, port)?;

    let net = cfg
        .network
        .as_deref()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let want_tcp = net.is_empty() || net.contains("tcp");
    let want_udp = net.is_empty() || net.contains("udp");

    if !want_tcp && !want_udp {
        bail!(
            "tproxy inbound '{}': invalid network filter '{}' (expected tcp, udp, or empty)",
            cfg.tag,
            net
        );
    }

    let cfg = Arc::new(cfg);
    let (tcp_bound, tcp_rx) = tokio::sync::oneshot::channel();
    let (udp_bound, udp_rx) = tokio::sync::oneshot::channel();
    let signal = async move {
        if tcp_rx.await.is_ok() && udp_rx.await.is_ok() {
            ready.done();
        }
        Ok::<(), anyhow::Error>(())
    };
    let tcp = async {
        match want_tcp {
            true => run_tproxy_tcp(bind_addr, Arc::clone(&cfg), Arc::clone(&rt), tcp_bound).await,
            false => {
                let _ = tcp_bound.send(());
                Ok(())
            }
        }
    };
    let udp = async {
        match want_udp {
            true => run_tproxy_udp(bind_addr, Arc::clone(&cfg), Arc::clone(&rt), udp_bound).await,
            false => {
                let _ = udp_bound.send(());
                Ok(())
            }
        }
    };
    tokio::try_join!(tcp, udp, signal)?;
    Ok(())
}

async fn run_tproxy_tcp(
    bind_addr: SocketAddr,
    cfg: Arc<InboundConfig>,
    rt: Arc<InboundRuntime>,
    bound: tokio::sync::oneshot::Sender<()>,
) -> Result<()> {
    let domain = if bind_addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_reuse_address(true)?;
    sock.set_nonblocking(true)?;
    set_ip_transparent(&sock, bind_addr.is_ipv6())?;
    awgm_outbound::direct::enable_keepalive(socket2::SockRef::from(&sock))?;
    sock.bind(&bind_addr.into())?;
    sock.listen(1024)?;

    let std_listener: std::net::TcpListener = sock.into();
    let listener = TcpListener::from_std(std_listener)?;
    let _ = bound.send(());
    log::info!(
        "TPROXY TCP inbound '{}' listening on {}",
        cfg.tag,
        bind_addr
    );

    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                log::debug!("TPROXY TCP '{}' accept error: {e}", cfg.tag);
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let peer = normalize_sockaddr(peer);
        let _ = stream.set_nodelay(true);
        let orig_dst = match stream.local_addr() {
            Ok(addr) => normalize_sockaddr(addr),
            Err(e) => {
                log::debug!("TPROXY TCP '{}' local_addr error for {peer}: {e}", cfg.tag);
                continue;
            }
        };
        let cfg_c = Arc::clone(&cfg);
        let rt_c = Arc::clone(&rt);
        tokio::spawn(async move {
            let target = TargetAddr::Ip(orig_dst);
            if let Err(e) = relay_tcp(rt_c, &cfg_c.tag, "tproxy", peer, stream, target, None).await
            {
                log::debug!("tproxy {} -> {} error: {e:#}", peer, orig_dst);
            }
        });
    }
}

#[cfg(target_os = "linux")]
struct TproxyUdpSession {
    tx: mpsc::Sender<Vec<u8>>,
    last_active_secs: Arc<AtomicU64>,
}

#[cfg(target_os = "linux")]
async fn run_tproxy_udp(
    bind_addr: SocketAddr,
    cfg: Arc<InboundConfig>,
    rt: Arc<InboundRuntime>,
    bound: tokio::sync::oneshot::Sender<()>,
) -> Result<()> {
    use std::os::unix::io::AsRawFd;
    use tokio::io::Interest;

    let domain = if bind_addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    let _ = sock.set_reuse_port(true);
    sock.set_nonblocking(true)?;
    set_ip_transparent(&sock, bind_addr.is_ipv6())?;
    set_recv_orig_dst_addr(&sock, bind_addr.is_ipv6())?;
    if bind_addr.is_ipv6() && bind_addr.ip().is_unspecified() {
        // Best-effort enable IPv4 transparent + origdst on dual-stack `[::]` socket.
        let _ = set_ip_transparent(&sock, false);
        let _ = set_recv_orig_dst_addr(&sock, false);
    }
    sock.bind(&bind_addr.into())?;

    let std_udp: std::net::UdpSocket = sock.into();
    let listener = UdpSocket::from_std(std_udp)?;
    let _ = bound.send(());
    let reply_mark = cfg.routing_mark.or_else(|| rt.router.default_mark());
    log::info!(
        "TPROXY UDP inbound '{}' listening on {} (reply_mark={:?})",
        cfg.tag,
        bind_addr,
        reply_mark
    );

    let mut sessions: HashMap<(SocketAddr, SocketAddr), TproxyUdpSession> = HashMap::new();
    let start_instant = Instant::now();
    let mut last_sweep = Instant::now();
    let mut buf = vec![0u8; 65_535];
    let inbound_idle = cfg.udp_timeout.unwrap_or(Duration::from_secs(300));

    loop {
        let (n, peer, orig_dst) = loop {
            listener.readable().await?;
            match listener.try_io(Interest::READABLE, || {
                recv_tproxy_udp(listener.as_raw_fd(), &mut buf)
            }) {
                Ok(v) => break v,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(e) => {
                    log::debug!("tproxy udp recvmsg error: {e}");
                    continue;
                }
            }
        };

        let peer = normalize_sockaddr(peer);
        let orig_dst = normalize_sockaddr(orig_dst);
        if peer.is_ipv6() != orig_dst.is_ipv6() {
            continue;
        }
        let payload = buf[..n].to_vec();
        let key = (peer, orig_dst);
        let now_secs = start_instant.elapsed().as_secs();

        if last_sweep.elapsed() >= Duration::from_secs(10) {
            sessions.retain(|_, s| !s.tx.is_closed());
            last_sweep = Instant::now();
        }

        if let Some(entry) = sessions.get_mut(&key) {
            if !entry.tx.is_closed() {
                entry.last_active_secs.store(now_secs, Ordering::Relaxed);
                let _ = entry.tx.try_send(payload);
                continue;
            }
            sessions.remove(&key);
        }

        if sessions.len() >= MAX_TPROXY_UDP_SESSIONS {
            sessions.retain(|_, s| !s.tx.is_closed());
            if sessions.len() >= MAX_TPROXY_UDP_SESSIONS
                && let Some(oldest_key) = sessions
                    .iter()
                    .min_by_key(|(_, v)| v.last_active_secs.load(Ordering::Relaxed))
                    .map(|(k, _)| *k)
            {
                sessions.remove(&oldest_key);
            }
        }

        let (tx, rx) = mpsc::channel::<Vec<u8>>(32);
        let _ = tx.try_send(payload);
        let last_active_secs = Arc::new(AtomicU64::new(now_secs));
        sessions.insert(
            key,
            TproxyUdpSession {
                tx,
                last_active_secs: Arc::clone(&last_active_secs),
            },
        );

        let rt_c = Arc::clone(&rt);
        let tag_s = cfg.tag.clone();
        tokio::spawn(async move {
            let target = TargetAddr::Ip(orig_dst);
            let mut rx = UdpInbox::new(rx);
            let dec = rx.route(&rt_c.router, &tag_s, peer.ip(), &target).await;
            if dec.action == RouteAction::Reject {
                return;
            }

            if dec.action == RouteAction::HijackDns {
                let Some(dns) = &rt_c.dns else {
                    return;
                };
                let reply_sock = match ReplySock::bind(orig_dst, peer, reply_mark) {
                    Ok(s) => s,
                    Err(e) => {
                        log::debug!(
                            "tproxy udp bind DNS reply socket {orig_dst} -> {peer} failed: {e:#}"
                        );
                        return;
                    }
                };
                while let Ok(Some(pkt)) =
                    tokio::time::timeout(Duration::from_secs(10), rx.recv()).await
                {
                    last_active_secs.store(start_instant.elapsed().as_secs(), Ordering::Relaxed);
                    if let Some(reply) = dns.handle_udp_query(&pkt, Some(peer.ip())).await
                        && reply_sock.send(&reply).await.is_err()
                    {
                        break;
                    }
                }
                return;
            }

            let reply_sock = match ReplySock::bind(orig_dst, peer, reply_mark) {
                Ok(s) => Arc::new(s),
                Err(e) => {
                    log::debug!("tproxy udp bind reply socket {orig_dst} -> {peer} failed: {e:#}");
                    return;
                }
            };

            let dial_target = dec
                .resolved_domain
                .map(|d| TargetAddr::Domain(d, orig_dst.port()))
                .unwrap_or(target);

            let Some(ob) = rt_c.outbounds.get(&dec.outbound) else {
                return;
            };
            let Ok(pkt_stream) = ob.dial_udp(&dial_target).await else {
                return;
            };
            let pkt_arc = Arc::new(pkt_stream);
            let pkt_rx = Arc::clone(&pkt_arc);
            let reply_rx = Arc::clone(&reply_sock);
            let expected_target = dial_target.clone();
            let (down_act_tx, mut down_act_rx) = mpsc::channel::<()>(8);

            let mut rx_task = tokio::spawn(async move {
                let mut rbuf = vec![0u8; 65_535];
                while let Ok((rn, from_addr)) = pkt_rx.recv_from(&mut rbuf).await {
                    if !sender_matches_expected(&expected_target, &from_addr) {
                        continue;
                    }
                    let _ = down_act_tx.try_send(());
                    if reply_rx.send(&rbuf[..rn]).await.is_err() {
                        break;
                    }
                }
            });

            let idle = dec.udp_timeout.unwrap_or(inbound_idle);
            let deadline = tokio::time::sleep(idle);
            tokio::pin!(deadline);

            loop {
                tokio::select! {
                    _ = &mut rx_task => break,
                    _ = &mut deadline => break,
                    act = down_act_rx.recv() => {
                        if act.is_none() {
                            break;
                        }
                        last_active_secs.store(start_instant.elapsed().as_secs(), Ordering::Relaxed);
                        deadline.as_mut().reset(tokio::time::Instant::now() + idle);
                    }
                    res = rx.recv() => {
                        let Some(data) = res else {
                            break;
                        };
                        last_active_secs.store(start_instant.elapsed().as_secs(), Ordering::Relaxed);
                        deadline.as_mut().reset(tokio::time::Instant::now() + idle);
                        if pkt_arc.send_to(&data, &dial_target).await.is_err() {
                            break;
                        }
                    }
                }
            }
            rx_task.abort();
        });
    }
}

#[cfg(not(target_os = "linux"))]
async fn run_tproxy_udp(
    _bind_addr: SocketAddr,
    _cfg: Arc<InboundConfig>,
    _rt: Arc<InboundRuntime>,
    _bound: tokio::sync::oneshot::Sender<()>,
) -> Result<()> {
    bail!("TPROXY UDP is only supported on Linux")
}

#[cfg(any(target_os = "linux", test))]
fn sender_matches_expected(expected: &TargetAddr, from: &TargetAddr) -> bool {
    match expected {
        TargetAddr::Ip(exp) => match from {
            TargetAddr::Ip(got) => normalize_sockaddr(*got) == normalize_sockaddr(*exp),
            TargetAddr::Domain(_, p) => *p == exp.port(),
        },
        TargetAddr::Domain(exp_d, exp_p) => match from {
            TargetAddr::Domain(got_d, p) => *p == *exp_p && got_d.eq_ignore_ascii_case(exp_d),
            TargetAddr::Ip(got) => got.port() == *exp_p,
        },
    }
}

#[cfg(target_os = "linux")]
struct ReplySock {
    sock: UdpSocket,
    src: SocketAddr,
    peer: SocketAddr,
}

impl ReplySock {
    fn bind(orig_dst: SocketAddr, peer: SocketAddr, mark: Option<u32>) -> Result<Self> {
        let src = SocketAddr::new(orig_dst.ip().to_canonical(), orig_dst.port());
        let ipv6 = src.is_ipv6();
        let bind_ip: std::net::IpAddr = if ipv6 {
            std::net::Ipv6Addr::new(0x100, 0, 0, 0, 0, 0, 0, 1).into()
        } else {
            std::net::Ipv4Addr::new(192, 0, 0, 8).into()
        };
        let sock = Socket::new(
            if ipv6 { Domain::IPV6 } else { Domain::IPV4 },
            Type::DGRAM,
            Some(Protocol::UDP),
        )?;
        sock.set_reuse_address(true)?;
        sock.set_nonblocking(true)?;
        if ipv6 {
            let _ = sock.set_only_v6(true);
        }
        if let Some(m) = mark
            && m != 0
        {
            sock.set_mark(m)?;
        }
        set_ip_transparent(&sock, ipv6)?;
        sock.bind(&SocketAddr::new(bind_ip, src.port()).into())?;
        let std_udp: std::net::UdpSocket = sock.into();
        Ok(Self {
            sock: UdpSocket::from_std(std_udp)?,
            src,
            peer: SocketAddr::new(peer.ip().to_canonical(), peer.port()),
        })
    }

    async fn send(&self, data: &[u8]) -> std::io::Result<()> {
        use std::os::fd::AsRawFd;
        self.sock
            .async_io(tokio::io::Interest::WRITABLE, || {
                send_from(self.sock.as_raw_fd(), data, self.src.ip(), self.peer)
            })
            .await
            .map(|_| ())
    }
}

#[cfg(target_os = "linux")]
fn send_from(
    fd: std::os::unix::io::RawFd,
    data: &[u8],
    src: std::net::IpAddr,
    peer: SocketAddr,
) -> std::io::Result<usize> {
    let peer: socket2::SockAddr = peer.into();
    let mut iov = libc::iovec {
        iov_base: data.as_ptr() as *mut libc::c_void,
        iov_len: data.len(),
    };
    let mut cbuf = AlignedCmsgBuf([0u8; 256]);
    let (level, kind, info): (libc::c_int, libc::c_int, Vec<u8>) = match src {
        std::net::IpAddr::V4(ip) => {
            let mut info = vec![0u8; std::mem::size_of::<libc::in_pktinfo>()];
            info[4..8].copy_from_slice(&ip.octets());
            (libc::SOL_IP, libc::IP_PKTINFO, info)
        }
        std::net::IpAddr::V6(ip) => {
            let mut info = vec![0u8; std::mem::size_of::<libc::in6_pktinfo>()];
            info[..16].copy_from_slice(&ip.octets());
            (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO, info)
        }
    };
    // SAFETY: msghdr points at live locals; the control buffer is aligned and large enough for one cmsg.
    let n = unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_name = peer.as_ptr() as *mut libc::c_void;
        msg.msg_namelen = peer.len();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.0.as_mut_ptr().cast();
        msg.msg_controllen = libc::CMSG_SPACE(info.len() as u32) as _;
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        (*cmsg).cmsg_level = level;
        (*cmsg).cmsg_type = kind;
        (*cmsg).cmsg_len = libc::CMSG_LEN(info.len() as u32) as _;
        std::ptr::copy_nonoverlapping(info.as_ptr(), libc::CMSG_DATA(cmsg), info.len());
        libc::sendmsg(fd, &msg, 0)
    };
    if n < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

#[cfg(not(target_os = "linux"))]
fn send_from(
    _fd: std::os::unix::io::RawFd,
    _data: &[u8],
    _src: std::net::IpAddr,
    _peer: SocketAddr,
) -> std::io::Result<usize> {
    Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
}

#[cfg(target_os = "linux")]
#[repr(C, align(16))]
struct AlignedCmsgBuf([u8; 256]);

#[cfg(target_os = "linux")]
fn recv_tproxy_udp(
    fd: std::os::unix::io::RawFd,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr, SocketAddr)> {
    use std::io;
    use std::mem::{size_of, zeroed};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::ptr::read_unaligned;

    let mut name: libc::sockaddr_storage = unsafe { zeroed() };
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut cmsg_buf = AlignedCmsgBuf([0u8; 256]);
    let mut msg: libc::msghdr = unsafe { zeroed() };
    msg.msg_name = (&mut name as *mut libc::sockaddr_storage).cast();
    msg.msg_namelen = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1 as _;
    msg.msg_control = cmsg_buf.0.as_mut_ptr().cast();
    msg.msg_controllen = cmsg_buf.0.len() as _;

    let rc = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_DONTWAIT) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }

    let peer = sockaddr_storage_to_std(&name, msg.msg_namelen)?;

    let mut orig_dst: Option<SocketAddr> = None;
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            let hdr = read_unaligned(cmsg);
            let data = libc::CMSG_DATA(cmsg);
            if hdr.cmsg_level == libc::SOL_IP && hdr.cmsg_type == libc::IP_ORIGDSTADDR {
                let min_len = libc::CMSG_LEN(size_of::<libc::sockaddr_in>() as u32) as usize;
                if (hdr.cmsg_len as usize) >= min_len {
                    let sin = read_unaligned(data.cast::<libc::sockaddr_in>());
                    let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                    let port = u16::from_be(sin.sin_port);
                    orig_dst = Some(SocketAddr::new(IpAddr::V4(ip), port));
                    break;
                }
            } else if hdr.cmsg_level == libc::SOL_IPV6 && hdr.cmsg_type == libc::IPV6_ORIGDSTADDR {
                let min_len = libc::CMSG_LEN(size_of::<libc::sockaddr_in6>() as u32) as usize;
                if (hdr.cmsg_len as usize) >= min_len {
                    let sin6 = read_unaligned(data.cast::<libc::sockaddr_in6>());
                    let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                    let port = u16::from_be(sin6.sin6_port);
                    orig_dst = Some(SocketAddr::new(IpAddr::V6(ip), port));
                    break;
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }

    let orig_dst = orig_dst.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "missing IP_ORIGDSTADDR / IPV6_ORIGDSTADDR control message",
        )
    })?;
    Ok((rc as usize, peer, orig_dst))
}

#[cfg(target_os = "linux")]
fn sockaddr_storage_to_std(
    storage: &libc::sockaddr_storage,
    len: libc::socklen_t,
) -> std::io::Result<SocketAddr> {
    use std::io;
    use std::mem::size_of;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::ptr::read_unaligned;

    let fam = storage.ss_family as libc::c_int;
    if fam == libc::AF_INET && (len as usize) >= size_of::<libc::sockaddr_in>() {
        let sin = unsafe {
            read_unaligned((storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>())
        };
        let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
        let port = u16::from_be(sin.sin_port);
        Ok(SocketAddr::new(IpAddr::V4(ip), port))
    } else if fam == libc::AF_INET6 && (len as usize) >= size_of::<libc::sockaddr_in6>() {
        let sin6 = unsafe {
            read_unaligned((storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>())
        };
        let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
        let port = u16::from_be(sin6.sin6_port);
        Ok(SocketAddr::new(IpAddr::V6(ip), port))
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported sockaddr family {fam}"),
        ))
    }
}

#[cfg(target_os = "linux")]
fn set_ip_transparent(sock: &Socket, ipv6: bool) -> Result<()> {
    use std::os::unix::io::AsRawFd;
    let fd = sock.as_raw_fd();
    let opt: libc::c_int = 1;
    let (level, name) = if ipv6 {
        (libc::SOL_IPV6, libc::IPV6_TRANSPARENT)
    } else {
        (libc::SOL_IP, libc::IP_TRANSPARENT)
    };
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            (&opt as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error()).context("setsockopt IP_TRANSPARENT failed");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn set_recv_orig_dst_addr(sock: &Socket, ipv6: bool) -> Result<()> {
    use std::os::unix::io::AsRawFd;
    let fd = sock.as_raw_fd();
    let opt: libc::c_int = 1;
    let (level, name) = if ipv6 {
        (libc::SOL_IPV6, libc::IPV6_RECVORIGDSTADDR)
    } else {
        (libc::SOL_IP, libc::IP_RECVORIGDSTADDR)
    };
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            (&opt as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error())
            .context("setsockopt IP_RECVORIGDSTADDR failed");
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn set_ip_transparent(_sock: &Socket, _ipv6: bool) -> Result<()> {
    bail!("TPROXY IP_TRANSPARENT is only supported on Linux")
}

#[cfg(test)]
mod tests {

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn replies_leave_from_the_original_destination_through_an_isolated_socket() {
        if std::env::var_os("AWGM_TUN_TESTS").is_none() {
            return;
        }
        assert!(
            std::process::Command::new("ip")
                .args(["link", "set", "lo", "up"])
                .status()
                .unwrap()
                .success()
        );
        for (client, orig, bound) in [
            ("127.0.0.1:0", "203.0.113.5:53", "192.0.0.8:53"),
            ("[::1]:0", "[2001:db8::5]:443", "[100::1]:443"),
        ] {
            let client = UdpSocket::bind(client).await.unwrap();
            let peer = client.local_addr().unwrap();
            let orig: SocketAddr = orig.parse().unwrap();
            let a = ReplySock::bind(orig, peer, None).unwrap();
            let b = ReplySock::bind(orig, peer, None).unwrap();
            for s in [&a, &b] {
                assert_eq!(s.sock.local_addr().unwrap(), bound.parse().unwrap());
                assert!(s.sock.peer_addr().is_err());
            }
            a.send(b"one").await.unwrap();
            b.send(b"two").await.unwrap();
            let mut buf = [0u8; 16];
            for want in [&b"one"[..], &b"two"[..]] {
                let (n, from) = client.recv_from(&mut buf).await.unwrap();
                assert_eq!((&buf[..n], from), (want, orig));
            }
        }
    }
    use super::*;

    #[test]
    fn sender_matches_expected_handles_v4_v6_and_domain() {
        let exp_ip = TargetAddr::Ip("8.8.8.8:53".parse().unwrap());
        assert!(sender_matches_expected(
            &exp_ip,
            &TargetAddr::Ip("8.8.8.8:53".parse().unwrap())
        ));
        assert!(sender_matches_expected(
            &exp_ip,
            &TargetAddr::Ip("[::ffff:8.8.8.8]:53".parse().unwrap())
        ));
        assert!(!sender_matches_expected(
            &exp_ip,
            &TargetAddr::Ip("1.1.1.1:53".parse().unwrap())
        ));
        assert!(!sender_matches_expected(
            &exp_ip,
            &TargetAddr::Ip("8.8.8.8:5353".parse().unwrap())
        ));

        let exp_dom = TargetAddr::Domain("dns.google".to_string(), 53);
        assert!(sender_matches_expected(
            &exp_dom,
            &TargetAddr::Domain("DNS.GOOGLE".to_string(), 53)
        ));
        assert!(!sender_matches_expected(
            &exp_dom,
            &TargetAddr::Domain("evil.test".to_string(), 53)
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sockaddr_storage_to_std_decodes_network_byte_order() {
        use std::mem::{size_of, zeroed};
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

        let mut storage: libc::sockaddr_storage = unsafe { zeroed() };
        let sin = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: 53u16.to_be(),
            sin_addr: libc::in_addr {
                s_addr: u32::from(Ipv4Addr::new(192, 0, 2, 10)).to_be(),
            },
            sin_zero: [0; 8],
        };
        unsafe {
            std::ptr::write_unaligned(
                (&mut storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in>(),
                sin,
            );
        }
        let sa = sockaddr_storage_to_std(&storage, size_of::<libc::sockaddr_in>() as _).unwrap();
        assert_eq!(
            sa,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 53)
        );

        let mut storage6: libc::sockaddr_storage = unsafe { zeroed() };
        let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let sin6 = libc::sockaddr_in6 {
            sin6_family: libc::AF_INET6 as libc::sa_family_t,
            sin6_port: 443u16.to_be(),
            sin6_flowinfo: 0,
            sin6_addr: libc::in6_addr {
                s6_addr: v6.octets(),
            },
            sin6_scope_id: 0,
        };
        unsafe {
            std::ptr::write_unaligned(
                (&mut storage6 as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in6>(),
                sin6,
            );
        }
        let sa6 = sockaddr_storage_to_std(&storage6, size_of::<libc::sockaddr_in6>() as _).unwrap();
        assert_eq!(sa6, SocketAddr::new(IpAddr::V6(v6), 443));
    }
}
