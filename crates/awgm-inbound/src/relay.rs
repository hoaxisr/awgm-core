#[cfg(target_os = "linux")]
use std::any::Any;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
#[cfg(target_os = "linux")]
use tokio::net::TcpStream;

use awgm_outbound::OutboundRegistry;
use awgm_proto::stats::{ActiveConnection, ConnectionMeta, StatsRegistry};
use awgm_proto::{Network, OutboundRef, ProxyStream, TargetAddr};
use awgm_router::{DnsServer, MatchContext, RouteAction, Router};

const RELAY_BUF_SIZE: usize = 64 * 1024;
const EARLY_DATA_WAIT: Duration = Duration::from_millis(50);

pub struct InboundRuntime {
    pub router: Arc<Router>,
    pub outbounds: Arc<OutboundRegistry>,
    pub stats: Arc<StatsRegistry>,
    pub dns: Option<Arc<DnsServer>>,
}

/// Parses a sing-box `listen` string (supporting unbracketed IPv6 like `::` or `::1`) + port.
pub fn parse_listen_addr(host: &str, port: u16) -> Result<SocketAddr> {
    let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
    let ip: IpAddr = clean
        .parse()
        .with_context(|| format!("invalid listen IP '{host}'"))?;
    Ok(SocketAddr::new(ip, port))
}

/// Unwraps IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) from dual-stack `[::]` listeners
/// into native `SocketAddr::V4` so CIDR rules, FakeIP lookups, and SOCKS5 replies work uniformly.
pub fn normalize_sockaddr(sa: SocketAddr) -> SocketAddr {
    match sa {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => sa,
        },
        SocketAddr::V4(_) => sa,
    }
}

pub(crate) struct ConnGuard {
    stats: Arc<StatsRegistry>,
    id: u64,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.stats.unregister(self.id);
    }
}

pub(crate) enum TcpPlan {
    Reject,
    Dns(Arc<DnsServer>),
    Dial(TcpDial),
}

pub(crate) struct TcpDial {
    pub ob: OutboundRef,
    pub target: TargetAddr,
    pub dial_target: TargetAddr,
    pub outbound_tag: String,
    pub rule_name: String,
    pub rule_payload: String,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn plan_tcp(
    rt: &InboundRuntime,
    inbound_tag: &str,
    peer_addr: SocketAddr,
    mut target: TargetAddr,
    pre_buf: &[u8],
    sniff: bool,
    sniff_override: bool,
    forced: Option<&str>,
) -> Result<TcpPlan> {
    if let Some(outbound_tag) = forced {
        let dial_target = target
            .ip()
            .and_then(|ip| rt.router.fakeip().and_then(|p| p.lookup_domain(ip)))
            .map(|d| TargetAddr::Domain(d, target.port()))
            .unwrap_or_else(|| target.clone());
        return Ok(TcpPlan::Dial(TcpDial {
            ob: outbound(rt, outbound_tag)?,
            target,
            dial_target,
            outbound_tag: outbound_tag.to_string(),
            rule_name: "tun-mux".to_string(),
            rule_payload: outbound_tag.to_string(),
        }));
    }

    let mut sniffed_proto: Option<String> = None;
    let mut sniffed_domain: Option<String> = None;
    if sniff && !pre_buf.is_empty() {
        if let Some(sni) = sniff_tls_sni(pre_buf) {
            sniffed_proto = Some("tls".to_string());
            sniffed_domain = Some(sni.clone());
            if sniff_override {
                target = TargetAddr::Domain(sni, target.port());
            }
        } else if let Some(host) = sniff_http_host(pre_buf) {
            sniffed_proto = Some("http".to_string());
            sniffed_domain = Some(host.clone());
            if sniff_override {
                target = TargetAddr::Domain(host, target.port());
            }
        }
    }

    let decision = rt.router.route(&MatchContext {
        inbound: inbound_tag.to_string(),
        network: Network::Tcp,
        source_ip: Some(peer_addr.ip()),
        target: target.clone(),
        protocol: sniffed_proto,
        sniffed_domain,
    });

    match decision.action {
        RouteAction::Reject => {
            log::debug!(
                "rejected tcp {} -> {} ({})",
                peer_addr,
                target,
                decision.rule_name
            );
            Ok(TcpPlan::Reject)
        }
        RouteAction::HijackDns => match &rt.dns {
            Some(dns) => Ok(TcpPlan::Dns(Arc::clone(dns))),
            None => {
                log::debug!(
                    "hijack-dns matched tcp {} -> {} but no DnsServer configured; dropping",
                    peer_addr,
                    target
                );
                Ok(TcpPlan::Reject)
            }
        },
        RouteAction::Route => {
            let dial_target = match decision.resolved_domain {
                Some(real_domain) => TargetAddr::Domain(real_domain, target.port()),
                None => target.clone(),
            };
            Ok(TcpPlan::Dial(TcpDial {
                ob: outbound(rt, &decision.outbound)?,
                target,
                dial_target,
                outbound_tag: decision.outbound,
                rule_name: decision.rule_name,
                rule_payload: decision.rule_payload,
            }))
        }
    }
}

fn outbound(rt: &InboundRuntime, tag: &str) -> Result<OutboundRef> {
    rt.outbounds
        .get(tag)
        .ok_or_else(|| anyhow::anyhow!("outbound '{tag}' not found"))
}

pub(crate) fn track(
    rt: &InboundRuntime,
    inbound_tag: &str,
    inbound_type: &str,
    peer_addr: SocketAddr,
    dial: &TcpDial,
) -> (Arc<ActiveConnection>, ConnGuard) {
    let chains = rt.outbounds.resolve_chain(&dial.outbound_tag);
    let (dst_ip, host) = match &dial.dial_target {
        TargetAddr::Ip(sa) => (sa.ip().to_string(), String::new()),
        TargetAddr::Domain(d, _) => (
            dial.target
                .ip()
                .map(|ip| ip.to_string())
                .unwrap_or_default(),
            d.clone(),
        ),
    };
    let meta = ConnectionMeta {
        network: "tcp".to_string(),
        conn_type: format!("{inbound_type}/{inbound_tag}"),
        source_ip: peer_addr.ip().to_string(),
        source_port: peer_addr.port().to_string(),
        destination_ip: dst_ip,
        destination_port: dial.dial_target.port().to_string(),
        host,
    };
    let conn = rt.stats.register(
        meta,
        chains,
        dial.rule_name.clone(),
        dial.rule_payload.clone(),
    );
    let guard = ConnGuard {
        stats: Arc::clone(&rt.stats),
        id: conn.id,
    };
    (conn, guard)
}

/// Routes, dials, tracks, and relays a TCP connection with 64 KiB buffers.
#[allow(clippy::too_many_arguments)]
pub async fn relay_tcp<S>(
    rt: Arc<InboundRuntime>,
    inbound_tag: &str,
    inbound_type: &str,
    peer_addr: SocketAddr,
    mut client: S,
    target: TargetAddr,
    initial_data: Option<Vec<u8>>,
    sniff: bool,
    sniff_override: bool,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut pre_buf = initial_data.unwrap_or_default();
    if sniff && target.domain().is_none() && pre_buf.is_empty() {
        let mut peek = vec![0u8; 2048];
        if let Ok(Ok(n)) =
            tokio::time::timeout(Duration::from_millis(120), client.read(&mut peek)).await
            && n > 0
        {
            peek.truncate(n);
            pre_buf = peek;
        }
    }
    let sniff = sniff && target.domain().is_none();
    match plan_tcp(
        &rt,
        inbound_tag,
        peer_addr,
        target,
        &pre_buf,
        sniff,
        sniff_override,
        None,
    )? {
        TcpPlan::Reject => Ok(()),
        TcpPlan::Dns(dns) => handle_hijacked_tcp_dns(client, pre_buf, &dns).await,
        TcpPlan::Dial(dial) => {
            relay_tcp_inner(
                rt,
                inbound_tag,
                inbound_type,
                peer_addr,
                client,
                dial,
                pre_buf,
            )
            .await
        }
    }
}

/// Dials a forced outbound directly (used by `tun-mux`), resolving FakeIP domains and
/// sharing `relay_tcp`'s 50ms early-data header flush + `StatsRegistry` tracking.
pub async fn relay_tcp_forced<S>(
    rt: Arc<InboundRuntime>,
    inbound_tag: &str,
    peer_addr: SocketAddr,
    client: S,
    target: TargetAddr,
    outbound_tag: &str,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    match plan_tcp(
        &rt,
        inbound_tag,
        peer_addr,
        target,
        &[],
        false,
        false,
        Some(outbound_tag),
    )? {
        TcpPlan::Dial(dial) => {
            relay_tcp_inner(
                rt,
                inbound_tag,
                "tun-mux",
                peer_addr,
                client,
                dial,
                Vec::new(),
            )
            .await
        }
        TcpPlan::Reject | TcpPlan::Dns(_) => Ok(()),
    }
}

async fn relay_tcp_inner<S>(
    rt: Arc<InboundRuntime>,
    inbound_tag: &str,
    inbound_type: &str,
    peer_addr: SocketAddr,
    mut client: S,
    dial: TcpDial,
    mut pre_buf: Vec<u8>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut upstream: ProxyStream =
        awgm_proto::scope_client_ip(peer_addr.ip(), dial.ob.dial_tcp(&dial.dial_target)).await?;
    let (conn, _guard) = track(&rt, inbound_tag, inbound_type, peer_addr, &dial);

    // Fast path on Linux: when both sides are raw TCP sockets (direct / AWG bind_interface),
    // skip the 50ms proxy-header bundling wait when `pre_buf` is empty and use in-kernel
    // zero-copy `splice(2)` (no userspace copies, no 128 KiB per-connection heap buffers).
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut pre_flushed = false;
    #[cfg(target_os = "linux")]
    if (&client as &dyn Any).is::<TcpStream>()
        && upstream.as_ref().as_any().is::<TcpStream>()
        && let Ok((up_pipe, down_pipe)) = PipePair::new_pair()
    {
        if !pre_buf.is_empty() {
            upstream.write_all(&pre_buf).await?;
            upstream.flush().await?;
            rt.stats.add_upload(&conn, pre_buf.len() as u64);
            pre_buf.clear();
            pre_flushed = true;
        }
        if let (Some(c_tcp), Some(u_tcp)) = (
            (&client as &dyn Any).downcast_ref::<TcpStream>(),
            upstream.as_ref().as_any().downcast_ref::<TcpStream>(),
        ) {
            match splice_bidirectional_tracked(c_tcp, u_tcp, up_pipe, down_pipe, &rt.stats, &conn)
                .await
            {
                Ok(()) | Err(SpliceOutcome::Io) => return Ok(()),
                Err(SpliceOutcome::UnsupportedBeforeMove) => {
                    // Fall back losslessly to userspace relay without re-sending `pre_buf`
                }
            }
        }
    }

    // H11: Wait briefly (50ms) for client's first write so client-speaks-first protocols (HTTP/TLS)
    // still bundle proxy request headers + first payload in 1 RTT (preserving Vision camouflage),
    // while server-speaks-first protocols (SSH/SMTP/MySQL) flush the proxy header automatically after 50ms!
    let mut client_eof = false;
    if pre_buf.is_empty() && !pre_flushed {
        let mut first = vec![0u8; 8192];
        match tokio::time::timeout(EARLY_DATA_WAIT, client.read(&mut first)).await {
            Ok(Ok(n)) if n > 0 => {
                first.truncate(n);
                pre_buf = first;
            }
            Ok(Ok(_)) => {
                client_eof = true;
                upstream.flush().await?;
                let _ = upstream.shutdown().await;
            }
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => {
                // Server-speaks-first: flush proxy request header alone so upstream dials immediately.
                upstream.flush().await?;
            }
        }
    }

    if !pre_buf.is_empty() {
        upstream.write_all(&pre_buf).await?;
        upstream.flush().await?;
        rt.stats.add_upload(&conn, pre_buf.len() as u64);
    }

    if client_eof {
        let _ = copy_downstream_only(&mut client, &mut upstream, &rt.stats, &conn).await;
    } else {
        let _ = copy_bidirectional_tracked(&mut client, &mut upstream, &rt.stats, &conn).await;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
enum SpliceOutcome {
    UnsupportedBeforeMove,
    Io,
}

#[cfg(target_os = "linux")]
struct PipePair {
    r: std::os::fd::RawFd,
    w: std::os::fd::RawFd,
}

#[cfg(target_os = "linux")]
impl PipePair {
    fn new() -> io::Result<Self> {
        let mut fds: [libc::c_int; 2] = [-1, -1];
        let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        // Keep the default 64 KiB kernel pipe size (matches RELAY_BUF_SIZE without inflating
        // `pipe-user-pages-soft` quota on low-RAM MIPS routers).
        Ok(Self {
            r: fds[0],
            w: fds[1],
        })
    }

    fn new_pair() -> io::Result<(Self, Self)> {
        let a = Self::new()?;
        let b = Self::new()?;
        Ok((a, b))
    }
}

#[cfg(target_os = "linux")]
impl Drop for PipePair {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.r);
            libc::close(self.w);
        }
    }
}

#[cfg(target_os = "linux")]
fn is_splice_unsupported_err(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP | libc::EPERM)
    )
}

#[cfg(target_os = "linux")]
fn splice_once(
    fd_in: std::os::fd::RawFd,
    fd_out: std::os::fd::RawFd,
    len: usize,
) -> io::Result<usize> {
    loop {
        let rc = unsafe {
            libc::splice(
                fd_in,
                std::ptr::null_mut(),
                fd_out,
                std::ptr::null_mut(),
                len,
                libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK,
            )
        };
        if rc >= 0 {
            return Ok(rc as usize);
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

#[cfg(target_os = "linux")]
async fn splice_one_direction<F>(
    src: &TcpStream,
    dst: &TcpStream,
    pipe: PipePair,
    any_moved: &AtomicBool,
    on_bytes: F,
) -> Result<(), SpliceOutcome>
where
    F: Fn(u64),
{
    use std::os::fd::AsRawFd;
    use tokio::io::Interest;

    let src_fd = src.as_raw_fd();
    let dst_fd = dst.as_raw_fd();
    let mut in_pipe = 0usize;
    let mut eof = false;

    loop {
        // Invariant: `in_pipe == 0` before reading `src` -> pipe is empty, so EAGAIN means `src`
        // is not readable (never that the pipe is full).
        while in_pipe == 0 && !eof {
            src.readable().await.map_err(|_| SpliceOutcome::Io)?;
            match src.try_io(Interest::READABLE, || {
                splice_once(src_fd, pipe.w, RELAY_BUF_SIZE)
            }) {
                Ok(0) => {
                    any_moved.store(true, Ordering::Release);
                    eof = true;
                }
                Ok(n) => {
                    any_moved.store(true, Ordering::Release);
                    in_pipe = n;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) if is_splice_unsupported_err(&e) && !any_moved.load(Ordering::Acquire) => {
                    return Err(SpliceOutcome::UnsupportedBeforeMove);
                }
                Err(_) => return Err(SpliceOutcome::Io),
            }
        }

        // Invariant: `in_pipe > 0` before writing `dst` -> pipe is non-empty, so EAGAIN means `dst`
        // is not writable (never that the pipe is empty).
        while in_pipe > 0 {
            dst.writable().await.map_err(|_| SpliceOutcome::Io)?;
            match dst.try_io(Interest::WRITABLE, || splice_once(pipe.r, dst_fd, in_pipe)) {
                Ok(0) => return Err(SpliceOutcome::Io),
                Ok(n) => {
                    in_pipe -= n;
                    on_bytes(n as u64);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(_) => return Err(SpliceOutcome::Io),
            }
        }

        if eof {
            let _ = unsafe { libc::shutdown(dst_fd, libc::SHUT_WR) };
            return Ok(());
        }
    }
}

#[cfg(target_os = "linux")]
async fn splice_bidirectional_tracked(
    client: &TcpStream,
    upstream: &TcpStream,
    up_pipe: PipePair,
    down_pipe: PipePair,
    stats: &StatsRegistry,
    conn: &ActiveConnection,
) -> Result<(), SpliceOutcome> {
    let any_moved = AtomicBool::new(false);
    let up_fut = splice_one_direction(client, upstream, up_pipe, &any_moved, |n| {
        stats.add_upload(conn, n);
    });
    let down_fut = splice_one_direction(upstream, client, down_pipe, &any_moved, |n| {
        stats.add_download(conn, n);
    });

    tokio::select! {
        _ = conn.wait_closed() => Ok(()),
        res = async { tokio::try_join!(up_fut, down_fut) } => {
            res.map(|_| ())
        }
    }
}

async fn copy_downstream_only<A, B>(
    client: &mut A,
    upstream: &mut B,
    stats: &StatsRegistry,
    conn: &ActiveConnection,
) -> io::Result<()>
where
    A: AsyncWrite + Unpin,
    B: AsyncRead + Unpin,
{
    let down_fut = async {
        let mut buf = vec![0u8; RELAY_BUF_SIZE];
        loop {
            let n = upstream.read(&mut buf).await?;
            if n == 0 {
                let _ = client.flush().await;
                let _ = client.shutdown().await;
                return Ok::<(), io::Error>(());
            }
            client.write_all(&buf[..n]).await?;
            client.flush().await?;
            stats.add_download(conn, n as u64);
        }
    };
    tokio::select! {
        _ = conn.wait_closed() => Ok(()),
        res = down_fut => res,
    }
}

async fn copy_bidirectional_tracked<A, B>(
    client: &mut A,
    upstream: &mut B,
    stats: &StatsRegistry,
    conn: &ActiveConnection,
) -> io::Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (mut cr, mut cw) = tokio::io::split(client);
    let (mut ur, mut uw) = tokio::io::split(upstream);

    // H2: Always flush after write_all so buffered outbounds (Tls13Stream, Shadowsocks, Vision)
    // never leave encrypted record tail bytes stuck in userspace when TCP send buffers transiently fill.
    let up_fut = async {
        let mut buf = vec![0u8; RELAY_BUF_SIZE];
        loop {
            let n = cr.read(&mut buf).await?;
            if n == 0 {
                let _ = uw.flush().await;
                let _ = uw.shutdown().await;
                return Ok::<(), io::Error>(());
            }
            uw.write_all(&buf[..n]).await?;
            uw.flush().await?;
            stats.add_upload(conn, n as u64);
        }
    };

    let down_fut = async {
        let mut buf = vec![0u8; RELAY_BUF_SIZE];
        loop {
            let n = ur.read(&mut buf).await?;
            if n == 0 {
                let _ = cw.flush().await;
                let _ = cw.shutdown().await;
                return Ok::<(), io::Error>(());
            }
            cw.write_all(&buf[..n]).await?;
            cw.flush().await?;
            stats.add_download(conn, n as u64);
        }
    };

    // M2: try_join! immediately cancels the sibling direction on transport error while still
    // allowing clean TCP half-close when one side returns Ok(()).
    tokio::select! {
        _ = conn.wait_closed() => Ok(()),
        res = async { tokio::try_join!(up_fut, down_fut) } => {
            res.map(|_| ())
        }
    }
}

/// Extracts TLS ClientHello SNI hostname if `data` starts with a TLS Handshake ClientHello.
pub fn sniff_tls_sni(data: &[u8]) -> Option<String> {
    if data.len() < 43 || data[0] != 0x16 || data[5] != 0x01 {
        return None;
    }
    let rec_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    let end = (5 + rec_len).min(data.len());
    let mut pos = 5 + 4 + 2 + 32;
    if pos >= end {
        return None;
    }
    let sid_len = data[pos] as usize;
    pos += 1 + sid_len;
    if pos + 2 > end {
        return None;
    }
    let cs_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if pos >= end {
        return None;
    }
    let comp_len = data[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > end {
        return None;
    }
    let exts_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2;
    let exts_end = (pos + exts_len).min(end);
    while pos + 4 <= exts_end {
        let etype = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let elen = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;
        if pos + elen > exts_end {
            break;
        }
        if etype == 0x0000 && elen >= 5 {
            let sni = &data[pos..pos + elen];
            let list_len = u16::from_be_bytes([sni[0], sni[1]]) as usize;
            if list_len + 2 <= sni.len() && sni[2] == 0x00 {
                let hlen = u16::from_be_bytes([sni[3], sni[4]]) as usize;
                if 5 + hlen <= sni.len()
                    && let Ok(host) = std::str::from_utf8(&sni[5..5 + hlen])
                {
                    return validate_sniffed_hostname(host);
                }
            }
        }
        pos += elen;
    }
    None
}

/// Answers RFC 1035 TCP DNS (2-byte BE length-prefixed messages) via `DnsServer`.
pub(crate) async fn handle_hijacked_tcp_dns<S>(
    mut client: S,
    mut buf: Vec<u8>,
    dns: &DnsServer,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut tmp = [0u8; 4096];
    loop {
        while buf.len() >= 2 {
            let msg_len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
            if msg_len == 0 || msg_len > 4096 {
                return Ok(());
            }
            if buf.len() < 2 + msg_len {
                break;
            }
            let query = buf[2..2 + msg_len].to_vec();
            buf.drain(..2 + msg_len);
            if let Some(reply) = dns.handle_query(&query).await
                && reply.len() <= u16::MAX as usize
            {
                let mut frame = Vec::with_capacity(2 + reply.len());
                frame.extend_from_slice(&(reply.len() as u16).to_be_bytes());
                frame.extend_from_slice(&reply);
                client.write_all(&frame).await?;
                client.flush().await?;
            }
        }
        match tokio::time::timeout(Duration::from_secs(10), client.read(&mut tmp)).await {
            Ok(Ok(0)) | Err(_) => return Ok(()),
            Ok(Ok(n)) => {
                if buf.len() + n > 8192 {
                    return Ok(());
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            Ok(Err(e)) => return Err(e.into()),
        }
    }
}

/// Validates a sniffed hostname so empty strings, >255-byte strings, control/whitespace bytes,
/// and IPv4/IPv6 literals never pollute `TargetAddr::Domain` when `sniff_override_destination` is on.
fn validate_sniffed_hostname(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 255 {
        return None;
    }
    if trimmed
        .bytes()
        .any(|b| b <= 0x20 || b >= 0x7f || b == b'/' || b == b'[' || b == b']')
    {
        return None;
    }
    if trimmed.parse::<IpAddr>().is_ok() {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

/// Extracts HTTP/1.x `Host:` header value if `data` begins with an HTTP method.
/// Scans only the header section (up to `\r\n\r\n`) at byte level so binary POST/PUT bodies
/// inside the initial peek buffer never break UTF-8 decoding.
pub fn sniff_http_host(data: &[u8]) -> Option<String> {
    let methods: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
    ];
    if !methods.iter().any(|m| data.starts_with(m)) {
        return None;
    }
    let header_bytes = match data.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(end) => &data[..end],
        None => data,
    };
    let mut lines = header_bytes.split(|&b| b == b'\n');
    lines.next()?;
    for raw_line in lines {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() {
            break;
        }
        if let Some(colon) = line.iter().position(|&b| b == b':')
            && line[..colon].eq_ignore_ascii_case(b"host")
            && let Ok(val) = std::str::from_utf8(&line[colon + 1..])
        {
            let host = val.trim();
            // Bracketed IPv6 literal (`[2001:db8::1]` or `[2001:db8::1]:8080`) is not a domain.
            if host.starts_with('[') {
                return None;
            }
            let clean = host
                .rsplit_once(':')
                .and_then(|(h, p)| {
                    if p.parse::<u16>().is_ok() {
                        Some(h)
                    } else {
                        None
                    }
                })
                .unwrap_or(host);
            return validate_sniffed_hostname(clean);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniff_http_host_handles_binary_post_body() {
        let mut req =
            b"POST /upload HTTP/1.1\r\nHost: api.example.com:8080\r\nContent-Length: 4\r\n\r\n"
                .to_vec();
        req.extend_from_slice(&[0xFF, 0xFE, 0x00, 0x80]); // non-UTF-8 binary body
        assert_eq!(sniff_http_host(&req).as_deref(), Some("api.example.com"));

        // L2: Reject bracketed IPv6, IPv4 literals, empty, and >255-byte hostnames
        assert_eq!(
            sniff_http_host(b"GET / HTTP/1.1\r\nHost: [2001:db8::1]:8080\r\n\r\n"),
            None
        );
        assert_eq!(
            sniff_http_host(b"GET / HTTP/1.1\r\nHost: 1.2.3.4:80\r\n\r\n"),
            None
        );
        let long_host = format!("GET / HTTP/1.1\r\nHost: {}.com\r\n\r\n", "a".repeat(256));
        assert_eq!(sniff_http_host(long_host.as_bytes()), None);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn splice_tcp_bidirectional_transfers_payload_and_half_closes() {
        use tokio::net::TcpListener;

        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let (mut s, _) = echo_listener.accept().await.unwrap();
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).await.unwrap();
            s.write_all(&buf).await.unwrap();
            s.shutdown().await.unwrap();
        });

        let front_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front_addr = front_listener.local_addr().unwrap();
        let stats = StatsRegistry::new();
        let stats_c = Arc::clone(&stats);
        let relay_task = tokio::spawn(async move {
            #[allow(unused_imports)]
            use awgm_proto::AsyncReadWrite;
            let (cli, _) = front_listener.accept().await.unwrap();
            let up = TcpStream::connect(echo_addr).await.unwrap();
            // Verify `as_ref().as_any()` downcasts cleanly even with `AsyncReadWrite` in scope!
            let boxed: ProxyStream = Box::new(up);
            assert!(boxed.as_ref().as_any().is::<TcpStream>());
            let u_tcp = boxed.as_ref().as_any().downcast_ref::<TcpStream>().unwrap();
            let (up_pipe, down_pipe) = PipePair::new_pair().unwrap();
            let conn = stats_c.register(
                ConnectionMeta {
                    network: "tcp".into(),
                    conn_type: "test".into(),
                    source_ip: "127.0.0.1".into(),
                    source_port: "1".into(),
                    destination_ip: "127.0.0.1".into(),
                    destination_port: echo_addr.port().to_string(),
                    host: String::new(),
                },
                vec!["direct".into()],
                "Match".into(),
                String::new(),
            );
            splice_bidirectional_tracked(&cli, u_tcp, up_pipe, down_pipe, &stats_c, &conn)
                .await
                .map_err(|_| io::Error::other("splice failed"))
                .unwrap();
            stats_c.unregister(conn.id);
        });

        let client = TcpStream::connect(front_addr).await.unwrap();
        let payload: Vec<u8> = (0..256 * 1024).map(|i| (i % 251) as u8).collect();
        let payload_clone = payload.clone();
        let (mut rd, mut wr) = client.into_split();
        let writer = tokio::spawn(async move {
            wr.write_all(&payload_clone).await.unwrap();
            wr.shutdown().await.unwrap();
        });
        let mut echoed = Vec::new();
        rd.read_to_end(&mut echoed).await.unwrap();
        writer.await.unwrap();
        relay_task.await.unwrap();
        echo_task.await.unwrap();
        assert_eq!(echoed, payload);
    }
}
