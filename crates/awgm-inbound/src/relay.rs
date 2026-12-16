#[cfg(target_os = "linux")]
use std::any::Any;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
#[cfg(any(target_os = "linux", test))]
use std::sync::atomic::Ordering;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicBool, AtomicU32};
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
#[cfg(target_os = "linux")]
use tokio::net::TcpStream;

use awgm_outbound::OutboundRegistry;
use awgm_proto::stats::{ActiveConnection, ConnectionMeta, StatsRegistry};
use awgm_proto::{Network, ProxyStream, TargetAddr};
use awgm_router::{DnsServer, MatchContext, RouteAction, Router};

#[cfg(target_pointer_width = "32")]
const RELAY_BUF_SIZE: usize = 16 * 1024;
#[cfg(not(target_pointer_width = "32"))]
const RELAY_BUF_SIZE: usize = 64 * 1024;
#[cfg(target_pointer_width = "32")]
const RELAY_BUF_POOL_MAX: usize = 16;
#[cfg(not(target_pointer_width = "32"))]
const RELAY_BUF_POOL_MAX: usize = 32;
#[cfg(all(target_os = "linux", target_pointer_width = "32"))]
const PIPE_POOL_MAX: usize = 16;
#[cfg(all(target_os = "linux", not(target_pointer_width = "32")))]
const PIPE_POOL_MAX: usize = 32;
/// Flush per-connection byte counts to `StatsRegistry` once this many bytes accumulate locally
/// (or immediately on idle/EOF/drop), avoiding per-chunk MIPS32 `AtomicU64` spinlocks and ARM64 cache-line contention.
const STATS_BATCH_BYTES: u64 = 64 * 1024;
/// Bound consecutive ready iterations per poll so neither direction starves the sibling or Tokio tasks.
const MAX_BURST_STEPS: usize = 16;
/// Both directions silent for this long => the relay is a zombie (dead NAT/mobile peer).
const RELAY_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
/// After one side half-closed, the remaining direction gets a shorter silence budget.
const RELAY_HALF_CLOSE_TIMEOUT: Duration = Duration::from_secs(60);
/// Per-step write/flush timeout so a stalled peer (`WIN=0` / dropped Wi-Fi) can never pin a relay.
const RELAY_WRITE_TIMEOUT: Duration = Duration::from_secs(60);
/// Bounded FIN/TLS close_notify shutdown timeout.
const RELAY_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

static RELAY_BUF_POOL: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());

struct PooledBuf(Vec<u8>);

impl PooledBuf {
    fn acquire() -> Self {
        if let Ok(mut pool) = RELAY_BUF_POOL.lock()
            && let Some(buf) = pool.pop()
        {
            return Self(buf);
        }
        Self(vec![0u8; RELAY_BUF_SIZE])
    }
}

impl std::ops::Deref for PooledBuf {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl std::ops::DerefMut for PooledBuf {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl Drop for PooledBuf {
    fn drop(&mut self) {
        if self.0.len() == RELAY_BUF_SIZE
            && let Ok(mut pool) = RELAY_BUF_POOL.lock()
            && pool.len() < RELAY_BUF_POOL_MAX
        {
            pool.push(std::mem::take(&mut self.0));
        }
    }
}

/// RAII accumulator that flushes batched upload/download counters on drop so cancellation or
/// errors never lose accounted bytes.
struct StatsBatch<'a> {
    stats: &'a StatsRegistry,
    conn: &'a ActiveConnection,
    pending_up: u64,
    pending_down: u64,
}

impl<'a> StatsBatch<'a> {
    fn new(stats: &'a StatsRegistry, conn: &'a ActiveConnection) -> Self {
        Self {
            stats,
            conn,
            pending_up: 0,
            pending_down: 0,
        }
    }

    #[inline]
    fn add_upload(&mut self, n: u64) {
        self.pending_up += n;
        if self.pending_up >= STATS_BATCH_BYTES {
            self.stats.add_upload(self.conn, self.pending_up);
            self.pending_up = 0;
        }
    }

    #[inline]
    fn add_download(&mut self, n: u64) {
        self.pending_down += n;
        if self.pending_down >= STATS_BATCH_BYTES {
            self.stats.add_download(self.conn, self.pending_down);
            self.pending_down = 0;
        }
    }

    #[inline]
    fn flush(&mut self) {
        if self.pending_up > 0 {
            self.stats.add_upload(self.conn, self.pending_up);
            self.pending_up = 0;
        }
        if self.pending_down > 0 {
            self.stats.add_download(self.conn, self.pending_down);
            self.pending_down = 0;
        }
    }
}

impl Drop for StatsBatch<'_> {
    fn drop(&mut self) {
        self.flush();
    }
}

/// Shared liveness for Linux `splice` directions using a lock-free `AtomicU32` elapsed-seconds
/// stamp (no MIPS32 `AtomicU64` spinlock) and reusable pinned `Sleep` timers.
#[cfg(target_os = "linux")]
struct RelayIdle {
    start: tokio::time::Instant,
    last_secs: AtomicU32,
    half_closed: AtomicBool,
}

#[cfg(target_os = "linux")]
impl RelayIdle {
    fn new() -> Self {
        Self {
            start: tokio::time::Instant::now(),
            last_secs: AtomicU32::new(0),
            half_closed: AtomicBool::new(false),
        }
    }

    #[inline]
    fn now_secs(&self, now: tokio::time::Instant) -> u32 {
        now.saturating_duration_since(self.start)
            .as_secs()
            .min(u32::MAX as u64) as u32
    }

    #[inline]
    fn touch_at(&self, now: tokio::time::Instant) {
        self.last_secs.store(self.now_secs(now), Ordering::Relaxed);
    }

    fn remaining(&self, now: tokio::time::Instant) -> Option<Duration> {
        let budget = if self.half_closed.load(Ordering::Relaxed) {
            RELAY_HALF_CLOSE_TIMEOUT
        } else {
            RELAY_IDLE_TIMEOUT
        };
        let idle_secs = self
            .now_secs(now)
            .saturating_sub(self.last_secs.load(Ordering::Relaxed));
        budget
            .checked_sub(Duration::from_secs(u64::from(idle_secs)))
            .filter(|d| !d.is_zero())
    }
}

/// Extracts the underlying raw Linux `TcpStream` when a `ProxyStream` is either a direct
/// `TcpStream` or a `VisionTls13Stream` / `FragmentedTlsStream` that has cleanly entered
/// raw zero-copy direct pass-through mode with zero buffered bytes.
#[cfg(target_os = "linux")]
fn direct_tcp_stream(stream: &dyn awgm_proto::AsyncReadWrite) -> Option<&TcpStream> {
    let any = stream.as_any();
    if let Some(tcp) = any.downcast_ref::<TcpStream>() {
        return Some(tcp);
    }
    if let Some(vis) = any.downcast_ref::<awgm_crypto::vision::VisionTls13Stream<ProxyStream>>()
        && vis.can_splice_direct()
    {
        return direct_tcp_stream(vis.inner_ref().as_ref());
    }
    if let Some(vis) = any.downcast_ref::<awgm_crypto::vision::VisionTls13Stream<TcpStream>>()
        && vis.can_splice_direct()
    {
        return Some(vis.inner_ref());
    }
    if let Some(frag) = any.downcast_ref::<awgm_crypto::tls::FragmentedTlsStream<ProxyStream>>()
        && let Some(inner) = frag.direct_inner()
    {
        return direct_tcp_stream(inner.as_ref());
    }
    if let Some(frag) = any.downcast_ref::<awgm_crypto::tls::FragmentedTlsStream<TcpStream>>() {
        return frag.direct_inner();
    }
    None
}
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

/// Detects legacy BSD `inet_aton` / WHATWG non-canonical IPv4 notations (e.g., decimal
/// `2130706433`, hex `0x7f000001`, octal `0177.0.0.1`, shortened `127.1` / `192.168.23041`)
/// that Rust's strict `IpAddr::from_str` rejects as domains, preventing IP CIDR / `ip_is_private`
/// ACL bypasses when OS `getaddrinfo` or an upstream proxy resolves them as IPv4.
fn is_legacy_ipv4_notation(host: &str) -> bool {
    let mut parts = 0usize;
    for part in host.split('.') {
        parts += 1;
        if part.is_empty() || parts > 4 {
            return false;
        }
        let is_num = if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X"))
        {
            hex.bytes().all(|b| b.is_ascii_hexdigit())
        } else {
            part.bytes().all(|b| b.is_ascii_digit())
        };
        if !is_num {
            return false;
        }
    }
    parts > 0
}

/// Canonicalizes an inbound `TargetAddr` so IP literals (including bracketed IPv6 like `"[::1]"`
/// and trailing-dot IPv4 like `"192.168.90.1."`) sent as `TargetAddr::Domain` are converted into
/// normalized `TargetAddr::Ip`, preventing IP CIDR/private ACL, FakeIP, and sniffing bypasses.
pub(crate) fn canonicalize_inbound_target(target: TargetAddr) -> Result<TargetAddr> {
    match target {
        TargetAddr::Ip(sa) => {
            if matches!(sa, SocketAddr::V6(v6) if v6.scope_id() != 0) {
                anyhow::bail!("IPv6 scope_id is not allowed in proxy targets");
            }
            Ok(TargetAddr::Ip(normalize_sockaddr(sa)))
        }
        TargetAddr::Domain(raw, port) => {
            if raw.is_empty()
                || raw.len() > 255
                || raw.bytes().any(|b| {
                    b <= 0x20 || b >= 0x7f || matches!(b, b'@' | b'/' | b'?' | b'#' | b'\\' | b'%')
                })
            {
                anyhow::bail!("invalid target domain");
            }
            if let Some(inner) = raw.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                let ip: IpAddr = inner
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid bracketed IP target"))?;
                return Ok(TargetAddr::Ip(normalize_sockaddr(SocketAddr::new(
                    ip, port,
                ))));
            }
            let no_dot = raw.trim_end_matches('.');
            if no_dot.is_empty() {
                anyhow::bail!("empty target domain");
            }
            if let Ok(ip) = no_dot.parse::<IpAddr>() {
                return Ok(TargetAddr::Ip(normalize_sockaddr(SocketAddr::new(
                    ip, port,
                ))));
            }
            if is_legacy_ipv4_notation(no_dot) {
                anyhow::bail!("non-canonical IPv4 target domain rejected");
            }
            if no_dot.bytes().any(|b| matches!(b, b':' | b'[' | b']')) {
                anyhow::bail!("invalid characters in target domain");
            }
            Ok(TargetAddr::Domain(no_dot.to_ascii_lowercase(), port))
        }
    }
}

/// Returns `true` when `orig_dst` targets a local address of the transparent/redirect listener
/// itself (including cross-interface router IPs when bound to `0.0.0.0` / `[::]`), preventing
/// recursive self-dial loops until FD exhaustion.
pub fn is_self_listen_target(orig_dst: SocketAddr, bind_addr: SocketAddr) -> bool {
    if orig_dst.port() != bind_addr.port() {
        return false;
    }
    let ip = normalize_sockaddr(orig_dst).ip();
    if ip.is_loopback() || ip.is_unspecified() {
        return true;
    }
    let bind_ip = normalize_sockaddr(bind_addr).ip();
    if !bind_ip.is_unspecified() {
        return ip == bind_ip;
    }
    is_local_interface_ip(ip)
}

#[cfg(target_os = "linux")]
fn is_local_interface_ip(ip: IpAddr) -> bool {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::{OnceLock, RwLock};
    use std::time::{Duration, Instant};

    const LOCAL_IFACE_IP_CACHE_TTL: Duration = Duration::from_secs(5);
    static CACHE: OnceLock<RwLock<(Option<Instant>, Vec<IpAddr>)>> = OnceLock::new();

    let lock = CACHE.get_or_init(|| RwLock::new((None, Vec::new())));
    if let Ok(guard) = lock.read()
        && guard
            .0
            .is_some_and(|at| at.elapsed() < LOCAL_IFACE_IP_CACHE_TTL)
    {
        return guard.1.contains(&ip);
    }

    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills `head` with a heap list we free below with freeifaddrs.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return false;
    }
    let mut ips = Vec::new();
    let mut cur = head;
    while !cur.is_null() {
        // SAFETY: `cur` walks the list returned by getifaddrs until the null terminator.
        let ifa = unsafe { &*cur };
        if !ifa.ifa_addr.is_null() {
            // SAFETY: family read decides which sockaddr layout is valid for the pointer.
            let fam = i32::from(unsafe { (*ifa.ifa_addr).sa_family });
            let addr = if fam == libc::AF_INET {
                // SAFETY: AF_INET entries point at sockaddr_in.
                let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(
                    sin.sin_addr.s_addr,
                ))))
            } else if fam == libc::AF_INET6 {
                // SAFETY: AF_INET6 entries point at sockaddr_in6.
                let sin6 = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                Some(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr)))
            } else {
                None
            };
            if let Some(a) = addr
                && !ips.contains(&a)
            {
                ips.push(a);
            }
        }
        cur = ifa.ifa_next;
    }
    // SAFETY: `head` came from a successful getifaddrs call.
    unsafe { libc::freeifaddrs(head) };
    let found = ips.contains(&ip);
    if let Ok(mut guard) = lock.write() {
        *guard = (Some(Instant::now()), ips);
    }
    found
}

#[cfg(not(target_os = "linux"))]
fn is_local_interface_ip(_ip: IpAddr) -> bool {
    false
}

struct ConnGuard {
    stats: Arc<StatsRegistry>,
    id: u64,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.stats.unregister(self.id);
    }
}

/// Routes, dials, tracks, and relays a TCP connection with 64 KiB buffers.
#[allow(clippy::too_many_arguments)]
pub async fn relay_tcp<S>(
    rt: Arc<InboundRuntime>,
    inbound_tag: &str,
    inbound_type: &str,
    peer_addr: SocketAddr,
    mut client: S,
    mut target: TargetAddr,
    initial_data: Option<Vec<u8>>,
    sniff: bool,
    sniff_override: bool,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut pre_buf = initial_data.unwrap_or_default();
    let mut sniffed_proto: Option<String> = None;
    let mut sniffed_domain: Option<String> = None;

    let rule_sniff = rt.router.sniff_config(inbound_tag, Network::Tcp);
    let effective_sniff = sniff || rule_sniff.is_some();
    let effective_override = rule_sniff.and_then(|(_, ov)| ov).unwrap_or(sniff_override);
    let sniff_timeout = rule_sniff
        .map(|(d, _)| d)
        .unwrap_or(Duration::from_millis(300));

    if effective_sniff && target.domain().is_none() {
        if !read_sniff_prefix(&mut client, &mut pre_buf, sniff_timeout).await? {
            return Ok(());
        }
        if !pre_buf.is_empty() {
            if let Some(sni) = sniff_tls_sni(&pre_buf) {
                sniffed_proto = Some("tls".to_string());
                sniffed_domain = Some(sni.clone());
                if effective_override {
                    target = TargetAddr::Domain(sni, target.port());
                }
            } else if let Some(host) = sniff_http_host(&pre_buf) {
                sniffed_proto = Some("http".to_string());
                sniffed_domain = Some(host.clone());
                if effective_override {
                    target = TargetAddr::Domain(host, target.port());
                }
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
            return Ok(());
        }
        RouteAction::HijackDns => {
            if let Some(dns) = &rt.dns {
                return handle_hijacked_tcp_dns(client, pre_buf, dns, Some(peer_addr.ip())).await;
            }
            log::debug!(
                "hijack-dns matched tcp {} -> {} but no DnsServer configured; dropping",
                peer_addr,
                target
            );
            return Ok(());
        }
        RouteAction::Route => {}
    }

    let dial_target = if let Some(real_domain) = decision.resolved_domain.as_ref() {
        TargetAddr::Domain(real_domain.clone(), target.port())
    } else {
        target.clone()
    };

    relay_tcp_inner(
        rt,
        inbound_tag,
        inbound_type,
        peer_addr,
        client,
        target,
        dial_target,
        pre_buf,
        &decision.outbound,
        decision.rule_name,
        decision.rule_payload,
    )
    .await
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
    let dial_target = if let Some(ip) = target.ip() {
        rt.router
            .fakeip()
            .and_then(|p| p.lookup_domain(ip))
            .map(|d| TargetAddr::Domain(d, target.port()))
            .unwrap_or_else(|| target.clone())
    } else {
        target.clone()
    };

    relay_tcp_inner(
        rt,
        inbound_tag,
        "tun-mux",
        peer_addr,
        client,
        target,
        dial_target,
        Vec::new(),
        outbound_tag,
        "tun-mux".to_string(),
        outbound_tag.to_string(),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn relay_tcp_inner<S>(
    rt: Arc<InboundRuntime>,
    inbound_tag: &str,
    inbound_type: &str,
    peer_addr: SocketAddr,
    mut client: S,
    target: TargetAddr,
    dial_target: TargetAddr,
    mut pre_buf: Vec<u8>,
    outbound_tag: &str,
    rule_name: String,
    rule_payload: String,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let ob = rt
        .outbounds
        .get(outbound_tag)
        .ok_or_else(|| anyhow::anyhow!("outbound '{outbound_tag}' not found"))?;

    let mut upstream: ProxyStream =
        awgm_proto::scope_client_ip(peer_addr.ip(), ob.dial_tcp(&dial_target)).await?;

    let chains = rt.outbounds.resolve_chain(outbound_tag);
    let (dst_ip, host) = match &dial_target {
        TargetAddr::Ip(sa) => (sa.ip().to_string(), String::new()),
        TargetAddr::Domain(d, _) => (
            target.ip().map(|ip| ip.to_string()).unwrap_or_default(),
            d.clone(),
        ),
    };
    let meta = ConnectionMeta {
        network: "tcp".to_string(),
        conn_type: format!("{inbound_type}/{inbound_tag}"),
        source_ip: peer_addr.ip().to_string(),
        source_port: peer_addr.port().to_string(),
        destination_ip: dst_ip,
        destination_port: dial_target.port().to_string(),
        host,
    };

    let conn = rt.stats.register(meta, chains, rule_name, rule_payload);
    let _guard = ConnGuard {
        stats: Arc::clone(&rt.stats),
        id: conn.id,
    };

    // Fast path on Linux: when both sides are raw TCP sockets (direct / AWG bind_interface),
    // skip the 50ms proxy-header bundling wait when `pre_buf` is empty and use in-kernel
    // zero-copy `splice(2)` (no userspace copies, no per-connection heap buffers).
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut pre_flushed = false;
    #[cfg(target_os = "linux")]
    let mut splice_supported = true;
    #[cfg(target_os = "linux")]
    let client_is_tcp = (&client as &dyn Any).is::<TcpStream>();
    #[cfg(target_os = "linux")]
    let upstream_is_raw_tcp = direct_tcp_stream(upstream.as_ref()).is_some();
    #[cfg(not(target_os = "linux"))]
    let upstream_is_raw_tcp = false;
    #[cfg(target_os = "linux")]
    if client_is_tcp
        && upstream_is_raw_tcp
        && let Ok((up_pipe, down_pipe)) = PipePair::acquire_pair()
    {
        if !pre_buf.is_empty() {
            tokio::time::timeout(RELAY_WRITE_TIMEOUT, async {
                upstream.write_all(&pre_buf).await?;
                upstream.flush().await
            })
            .await
            .map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "relay initial write timeout")
            })??;
            rt.stats.add_upload(&conn, pre_buf.len() as u64);
            pre_buf.clear();
            pre_flushed = true;
        }
        if let (Some(c_tcp), Some(u_tcp)) = (
            (&client as &dyn Any).downcast_ref::<TcpStream>(),
            direct_tcp_stream(upstream.as_ref()),
        ) {
            match splice_bidirectional_tracked(c_tcp, u_tcp, up_pipe, down_pipe, &rt.stats, &conn)
                .await
            {
                Ok(()) | Err(SpliceOutcome::Io) => return Ok(()),
                Err(SpliceOutcome::UnsupportedBeforeMove) => {
                    splice_supported = false;
                    // Fall back losslessly to userspace relay without re-sending `pre_buf`
                }
            }
        }
    }

    // H11: Wait briefly (50ms) for client's first write so client-speaks-first protocols (HTTP/TLS)
    // still bundle proxy request headers + first payload in 1 RTT (preserving Vision camouflage),
    // while server-speaks-first protocols (SSH/SMTP/MySQL) flush the proxy header automatically after 50ms!
    // Skip the wait for raw direct TCP upstreams (e.g. TUN -> Direct) that have no proxy header to bundle.
    let mut client_eof = false;
    if pre_buf.is_empty() && !pre_flushed && !upstream_is_raw_tcp {
        let mut first_buf = PooledBuf::acquire();
        let cap = first_buf.len().min(8192);
        match tokio::time::timeout(EARLY_DATA_WAIT, client.read(&mut first_buf[..cap])).await {
            Ok(Ok(n)) if n > 0 => {
                pre_buf.extend_from_slice(&first_buf[..n]);
            }
            Ok(Ok(_)) => {
                client_eof = true;
                tokio::time::timeout(RELAY_WRITE_TIMEOUT, upstream.flush())
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "relay initial flush timeout")
                    })??;
                let _ = tokio::time::timeout(RELAY_SHUTDOWN_TIMEOUT, upstream.shutdown()).await;
            }
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => {
                // Server-speaks-first: flush proxy request header alone so upstream dials immediately.
                tokio::time::timeout(RELAY_WRITE_TIMEOUT, upstream.flush())
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "relay header flush timeout")
                    })??;
            }
        }
    }

    if !pre_buf.is_empty() {
        tokio::time::timeout(RELAY_WRITE_TIMEOUT, async {
            upstream.write_all(&pre_buf).await?;
            upstream.flush().await
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "relay initial write timeout"))??;
        rt.stats.add_upload(&conn, pre_buf.len() as u64);
    }

    if client_eof {
        let _ = copy_downstream_only(&mut client, &mut upstream, &rt.stats, &conn).await;
        return Ok(());
    }

    #[cfg(target_os = "linux")]
    {
        let mut allow_upgrade = client_is_tcp && splice_supported;
        loop {
            match copy_bidirectional_tracked_impl(
                &mut client,
                &mut upstream,
                &rt.stats,
                &conn,
                allow_upgrade,
            )
            .await
            {
                Ok(CopyOutcome::Done) | Err(_) => return Ok(()),
                Ok(CopyOutcome::UpgradeToSplice) => {
                    if let (Some(c_tcp), Some(u_tcp), Ok((up_pipe, down_pipe))) = (
                        (&client as &dyn Any).downcast_ref::<TcpStream>(),
                        direct_tcp_stream(upstream.as_ref()),
                        PipePair::acquire_pair(),
                    ) {
                        match splice_bidirectional_tracked(
                            c_tcp, u_tcp, up_pipe, down_pipe, &rt.stats, &conn,
                        )
                        .await
                        {
                            Ok(()) | Err(SpliceOutcome::Io) => return Ok(()),
                            Err(SpliceOutcome::UnsupportedBeforeMove) => {
                                allow_upgrade = false;
                                continue;
                            }
                        }
                    }
                    allow_upgrade = false;
                }
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ =
            copy_bidirectional_tracked_impl(&mut client, &mut upstream, &rt.stats, &conn, false)
                .await;
        Ok(())
    }
}

#[cfg(target_os = "linux")]
enum SpliceOutcome {
    UnsupportedBeforeMove,
    Io,
}

#[cfg(target_os = "linux")]
static PIPE_POOL: Mutex<Vec<PipePair>> = Mutex::new(Vec::new());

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
        // On low-RAM 32-bit MIPS routers, shrink kernel pipe capacity to 32 KiB (matches 32 KiB
        // `RELAY_BUF_SIZE` chunks 1:1 while halving `pipe-user-pages-soft` consumption).
        #[cfg(target_pointer_width = "32")]
        {
            const F_SETPIPE_SZ: libc::c_int = 1031;
            let _ = unsafe { libc::fcntl(fds[1], F_SETPIPE_SZ, 32 * 1024) };
        }
        Ok(Self {
            r: fds[0],
            w: fds[1],
        })
    }

    fn acquire() -> io::Result<Self> {
        if let Ok(mut pool) = PIPE_POOL.lock()
            && let Some(p) = pool.pop()
        {
            return Ok(p);
        }
        Self::new()
    }

    fn acquire_pair() -> io::Result<(Self, Self)> {
        let a = Self::acquire()?;
        let b = Self::acquire()?;
        Ok((a, b))
    }

    #[cfg(test)]
    fn new_pair() -> io::Result<(Self, Self)> {
        Self::acquire_pair()
    }
}

#[cfg(target_os = "linux")]
impl Drop for PipePair {
    fn drop(&mut self) {
        if self.r >= 0 {
            unsafe {
                libc::close(self.r);
            }
        }
        if self.w >= 0 {
            unsafe {
                libc::close(self.w);
            }
        }
    }
}

/// Guards a `PipePair` during `splice`: returns it to `PIPE_POOL` on drop ONLY when guaranteed
/// empty (`!dirty`), ensuring cancellation mid-transfer can never leak bytes across connections.
#[cfg(target_os = "linux")]
struct PoolablePipe {
    pipe: Option<PipePair>,
    dirty: bool,
}

#[cfg(target_os = "linux")]
impl PoolablePipe {
    fn new(pipe: PipePair) -> Self {
        Self {
            pipe: Some(pipe),
            dirty: false,
        }
    }

    #[inline]
    fn fds(&self) -> (std::os::fd::RawFd, std::os::fd::RawFd) {
        let p = self.pipe.as_ref().expect("pipe present");
        (p.r, p.w)
    }

    fn release_into(&mut self, pool: &mut Vec<PipePair>) {
        if !self.dirty
            && let Some(p) = self.pipe.take()
            && pool.len() < PIPE_POOL_MAX
        {
            pool.push(p);
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for PoolablePipe {
    fn drop(&mut self) {
        if !self.dirty
            && self.pipe.is_some()
            && let Ok(mut pool) = PIPE_POOL.lock()
        {
            self.release_into(&mut pool);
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
#[allow(clippy::too_many_arguments)]
async fn splice_one_direction(
    src: &TcpStream,
    dst: &TcpStream,
    pipe: PipePair,
    any_moved: &AtomicBool,
    idle: &RelayIdle,
    stats: &StatsRegistry,
    conn: &ActiveConnection,
    is_upload: bool,
) -> Result<(), SpliceOutcome> {
    use std::os::fd::AsRawFd;
    use tokio::io::Interest;

    let src_fd = src.as_raw_fd();
    let dst_fd = dst.as_raw_fd();
    let mut pipe = PoolablePipe::new(pipe);
    let (pipe_r, pipe_w) = pipe.fds();
    let mut in_pipe = 0usize;
    let mut eof = false;
    let mut ops_since_touch: u32 = 0;
    let mut burst_steps: usize = 0;
    let mut batch = StatsBatch::new(stats, conn);

    // Single reusable timer armed only on WouldBlock (zero timer-wheel churn during active bursts).
    let sleep = tokio::time::sleep_until(tokio::time::Instant::now() + RELAY_IDLE_TIMEOUT);
    tokio::pin!(sleep);

    loop {
        // Invariant: `in_pipe == 0` before reading `src` -> pipe is empty, so EAGAIN means `src`
        // is not readable (never that the pipe is full).
        while in_pipe == 0 && !eof {
            match src.try_io(Interest::READABLE, || {
                splice_once(src_fd, pipe_w, RELAY_BUF_SIZE)
            }) {
                Ok(0) => {
                    any_moved.store(true, Ordering::Release);
                    idle.touch_at(tokio::time::Instant::now());
                    idle.half_closed.store(true, Ordering::Relaxed);
                    eof = true;
                }
                Ok(n) => {
                    any_moved.store(true, Ordering::Release);
                    pipe.dirty = true;
                    in_pipe = n;
                    ops_since_touch = ops_since_touch.wrapping_add(1);
                    if ops_since_touch & 15 == 0 {
                        idle.touch_at(tokio::time::Instant::now());
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    burst_steps = 0;
                    batch.flush();
                    let now = tokio::time::Instant::now();
                    if ops_since_touch > 0 {
                        idle.touch_at(now);
                        ops_since_touch = 0;
                    }
                    let Some(left) = idle.remaining(now) else {
                        return Err(SpliceOutcome::Io);
                    };
                    let slice = left.min(RELAY_HALF_CLOSE_TIMEOUT);
                    sleep.as_mut().reset(now + slice);
                    tokio::select! {
                        biased;
                        res = src.readable() => res.map_err(|_| SpliceOutcome::Io)?,
                        _ = sleep.as_mut() => continue,
                    }
                }
                Err(e) if is_splice_unsupported_err(&e) && !any_moved.load(Ordering::Acquire) => {
                    return Err(SpliceOutcome::UnsupportedBeforeMove);
                }
                Err(_) => return Err(SpliceOutcome::Io),
            }
        }

        // Invariant: `in_pipe > 0` before writing `dst` -> pipe is non-empty, so EAGAIN means `dst`
        // is not writable (never that the pipe is empty).
        let mut write_stalled_since: Option<tokio::time::Instant> = None;
        while in_pipe > 0 {
            match dst.try_io(Interest::WRITABLE, || splice_once(pipe_r, dst_fd, in_pipe)) {
                Ok(0) => return Err(SpliceOutcome::Io),
                Ok(n) => {
                    in_pipe -= n;
                    if in_pipe == 0 {
                        pipe.dirty = false;
                    }
                    write_stalled_since = None;
                    if is_upload {
                        batch.add_upload(n as u64);
                    } else {
                        batch.add_download(n as u64);
                    }
                    ops_since_touch = ops_since_touch.wrapping_add(1);
                    if ops_since_touch & 15 == 0 {
                        idle.touch_at(tokio::time::Instant::now());
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    burst_steps = 0;
                    batch.flush();
                    let now = tokio::time::Instant::now();
                    if ops_since_touch > 0 {
                        idle.touch_at(now);
                        ops_since_touch = 0;
                    }
                    let Some(left) = idle.remaining(now) else {
                        return Err(SpliceOutcome::Io);
                    };
                    let stalled_at = *write_stalled_since.get_or_insert(now);
                    let Some(write_left) = RELAY_WRITE_TIMEOUT
                        .checked_sub(now.saturating_duration_since(stalled_at))
                        .filter(|d| !d.is_zero())
                    else {
                        return Err(SpliceOutcome::Io);
                    };
                    let step = left.min(write_left);
                    sleep.as_mut().reset(now + step);
                    tokio::select! {
                        biased;
                        res = dst.writable() => res.map_err(|_| SpliceOutcome::Io)?,
                        _ = sleep.as_mut() => continue,
                    }
                }
                Err(_) => return Err(SpliceOutcome::Io),
            }
        }

        if eof {
            batch.flush();
            let _ = unsafe { libc::shutdown(dst_fd, libc::SHUT_WR) };
            return Ok(());
        }

        // Cooperatively yield after sustained synchronous ready bursts so the sibling direction,
        // Clash API `conn.wait_closed()`, and other tasks on 1-2 core MIPS routers are never starved.
        burst_steps += 1;
        if burst_steps >= 32 {
            burst_steps = 0;
            if ops_since_touch > 0 {
                idle.touch_at(tokio::time::Instant::now());
                ops_since_touch = 0;
            }
            tokio::task::yield_now().await;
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
    let idle = RelayIdle::new();
    let up_fut = splice_one_direction(
        client, upstream, up_pipe, &any_moved, &idle, stats, conn, true,
    );
    let down_fut = splice_one_direction(
        upstream, client, down_pipe, &any_moved, &idle, stats, conn, false,
    );

    tokio::select! {
        _ = conn.wait_closed() => Ok(()),
        res = async { tokio::try_join!(up_fut, down_fut) } => {
            res.map(|_| ())
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CopyOutcome {
    Done,
    #[cfg(target_os = "linux")]
    UpgradeToSplice,
}

/// One half of a single-task bidirectional copy (zero `BiLock`, lazy pooled buffer, smart flush).
struct DirCopy {
    buf: Option<PooledBuf>,
    pos: usize,
    cap: usize,
    need_flush: bool,
    read_done: bool,
    shutdown_done: bool,
    write_stalled_since: Option<tokio::time::Instant>,
    shutdown_since: Option<tokio::time::Instant>,
}

impl DirCopy {
    fn new() -> Self {
        Self {
            buf: None,
            pos: 0,
            cap: 0,
            need_flush: false,
            read_done: false,
            shutdown_done: false,
            write_stalled_since: None,
            shutdown_since: None,
        }
    }

    #[cfg(target_os = "linux")]
    #[inline]
    fn is_clean_for_splice(&self) -> bool {
        // `need_flush` is intentionally omitted: splice upgrade is only checked when
        // `allow_splice_upgrade && direct_tcp_stream(upstream).is_some()`, guaranteeing both
        // endpoints are raw `TcpStream`s (no-op `poll_flush`) with zero buffered userspace bytes.
        // Checking `!need_flush` would block mid-stream Vision->splice upgrades during sustained
        // transfers where `src.poll_read` never pauses (`Poll::Pending`).
        self.pos >= self.cap && !self.read_done && !self.shutdown_done
    }

    /// Drives up to `MAX_BURST_STEPS` ready read/write steps for one direction.
    /// Returns `(Poll::Ready(Ok(())) when direction finished, made_progress, hit_burst_limit)`.
    fn poll_step<R, W>(
        &mut self,
        cx: &mut TaskContext<'_>,
        src: &mut R,
        dst: &mut W,
        half_closed: &mut bool,
        mut on_written: impl FnMut(u64),
    ) -> (Poll<io::Result<()>>, bool, bool)
    where
        R: AsyncRead + Unpin + ?Sized,
        W: AsyncWrite + Unpin + ?Sized,
    {
        if self.shutdown_done {
            return (Poll::Ready(Ok(())), false, false);
        }
        let mut made_progress = false;
        for _ in 0..MAX_BURST_STEPS {
            // 1. Drain buffered bytes into `dst` first.
            if self.pos < self.cap {
                let slice = &self.buf.as_ref().expect("buf present")[self.pos..self.cap];
                match Pin::new(&mut *dst).poll_write(cx, slice) {
                    Poll::Ready(Ok(0)) => {
                        return (
                            Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::WriteZero,
                                "relay write zero bytes",
                            ))),
                            made_progress,
                            false,
                        );
                    }
                    Poll::Ready(Ok(n)) => {
                        self.pos += n;
                        self.need_flush = true;
                        self.write_stalled_since = None;
                        made_progress = true;
                        on_written(n as u64);
                        if self.pos >= self.cap {
                            self.pos = 0;
                            self.cap = 0;
                        }
                        continue;
                    }
                    Poll::Ready(Err(e)) => return (Poll::Ready(Err(e)), made_progress, false),
                    Poll::Pending => {
                        self.write_stalled_since
                            .get_or_insert_with(tokio::time::Instant::now);
                        return (Poll::Pending, made_progress, false);
                    }
                }
            }

            // 2. If `src` hit EOF, flush any buffered outbound tail then best-effort shutdown `dst`.
            if self.read_done {
                self.write_stalled_since = None;
                if self.need_flush {
                    match Pin::new(&mut *dst).poll_flush(cx) {
                        Poll::Ready(Ok(())) => {
                            self.need_flush = false;
                            self.shutdown_since = None;
                            made_progress = true;
                        }
                        Poll::Ready(Err(_)) => {
                            self.need_flush = false;
                            self.shutdown_done = true;
                            self.shutdown_since = None;
                            return (Poll::Ready(Ok(())), made_progress, false);
                        }
                        Poll::Pending => {
                            self.shutdown_since
                                .get_or_insert_with(tokio::time::Instant::now);
                            return (Poll::Pending, made_progress, false);
                        }
                    }
                }
                match Pin::new(&mut *dst).poll_shutdown(cx) {
                    Poll::Ready(Ok(())) | Poll::Ready(Err(_)) => {
                        self.shutdown_done = true;
                        self.shutdown_since = None;
                        return (Poll::Ready(Ok(())), true, false);
                    }
                    Poll::Pending => {
                        self.shutdown_since
                            .get_or_insert_with(tokio::time::Instant::now);
                        return (Poll::Pending, made_progress, false);
                    }
                }
            }

            // 3. Buffer is empty; lazily acquire pooled buffer and read from `src`.
            let buf = self.buf.get_or_insert_with(PooledBuf::acquire);
            let mut rbuf = ReadBuf::new(&mut buf[..]);
            match Pin::new(&mut *src).poll_read(cx, &mut rbuf) {
                Poll::Ready(Ok(())) => {
                    let n = rbuf.filled().len();
                    if n == 0 {
                        self.read_done = true;
                        self.write_stalled_since = None;
                        self.buf = None; // return buffer to pool immediately on half-close
                        *half_closed = true;
                        made_progress = true;
                        continue;
                    }
                    self.pos = 0;
                    self.cap = n;
                    made_progress = true;
                }
                Poll::Ready(Err(e)) => {
                    self.buf = None;
                    return (Poll::Ready(Err(e)), made_progress, false);
                }
                Poll::Pending => {
                    // Return the empty buffer to `RELAY_BUF_POOL` immediately while `src` is idle
                    // so hundreds of long-lived/keep-alive TCP flows pin 0 B instead of 2 × RELAY_BUF_SIZE.
                    self.buf = None;
                    // Smart flush: only flush `dst` when `src` burst pauses (`Pending`), avoiding
                    // per-chunk `flush()` syscalls while preserving H2's no-stuck-tail guarantee.
                    if self.need_flush {
                        match Pin::new(&mut *dst).poll_flush(cx) {
                            Poll::Ready(Ok(())) => {
                                self.need_flush = false;
                                self.write_stalled_since = None;
                                made_progress = true;
                            }
                            Poll::Ready(Err(e)) => {
                                return (Poll::Ready(Err(e)), made_progress, false);
                            }
                            Poll::Pending => {
                                self.write_stalled_since
                                    .get_or_insert_with(tokio::time::Instant::now);
                            }
                        }
                    }
                    return (Poll::Pending, made_progress, false);
                }
            }
        }
        (Poll::Pending, made_progress, true)
    }

    /// Expires a stalled best-effort shutdown cleanly so half-close never stalls a relay.
    fn expire_shutdown_if_due(&mut self, now: tokio::time::Instant) -> bool {
        if let Some(since) = self.shutdown_since
            && now.saturating_duration_since(since) >= RELAY_SHUTDOWN_TIMEOUT
        {
            self.need_flush = false;
            self.write_stalled_since = None;
            self.shutdown_done = true;
            self.shutdown_since = None;
            return true;
        }
        false
    }

    fn next_deadline(&self) -> Option<(tokio::time::Instant, bool)> {
        if self.shutdown_done {
            return None;
        }
        if let Some(since) = self.write_stalled_since {
            return Some((since + RELAY_WRITE_TIMEOUT, true));
        }
        if let Some(since) = self.shutdown_since {
            return Some((since + RELAY_SHUTDOWN_TIMEOUT, false));
        }
        None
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
    let mut down = DirCopy::new();
    let mut half_closed = true;
    let mut last_activity = tokio::time::Instant::now();
    let mut armed_deadline: Option<tokio::time::Instant> = None;
    let sleep = tokio::time::sleep_until(last_activity + RELAY_HALF_CLOSE_TIMEOUT);
    tokio::pin!(sleep);
    let mut batch = StatsBatch::new(stats, conn);

    let copy_fut = std::future::poll_fn(|cx| {
        loop {
            let (res, progressed, burst_hit) =
                down.poll_step(cx, upstream, client, &mut half_closed, |n| {
                    batch.add_download(n);
                });
            match res {
                Poll::Ready(Ok(())) => {
                    batch.flush();
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(e)) => {
                    batch.flush();
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => {}
            }
            if burst_hit {
                let now = tokio::time::Instant::now();
                last_activity = now;
                if down.expire_shutdown_if_due(now) {
                    batch.flush();
                    return Poll::Ready(Ok(()));
                }
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            batch.flush();
            let now = tokio::time::Instant::now();
            if progressed {
                last_activity = now;
            }
            if down.expire_shutdown_if_due(now) {
                return Poll::Ready(Ok(()));
            }
            let idle_deadline = last_activity + RELAY_HALF_CLOSE_TIMEOUT;
            if now >= idle_deadline {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "relay idle timeout",
                )));
            }
            let mut next_deadline = idle_deadline;
            if let Some((d, is_fatal)) = down.next_deadline() {
                if is_fatal && now >= d {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "relay write timeout",
                    )));
                }
                if d < next_deadline {
                    next_deadline = d;
                }
            }
            if armed_deadline.is_none_or(|armed| next_deadline < armed) {
                sleep.as_mut().reset(next_deadline);
                armed_deadline = Some(next_deadline);
            }
            if sleep.as_mut().poll(cx).is_ready() {
                armed_deadline = None;
                continue;
            }
            return Poll::Pending;
        }
    });

    tokio::select! {
        _ = conn.wait_closed() => Ok(()),
        res = copy_fut => res,
    }
}

async fn copy_bidirectional_tracked_impl<A>(
    client: &mut A,
    upstream: &mut ProxyStream,
    stats: &StatsRegistry,
    conn: &ActiveConnection,
    #[cfg_attr(not(target_os = "linux"), allow(unused_variables))] allow_splice_upgrade: bool,
) -> io::Result<CopyOutcome>
where
    A: AsyncRead + AsyncWrite + Unpin,
{
    let mut up = DirCopy::new();
    let mut down = DirCopy::new();
    let mut half_closed = false;
    let mut last_activity = tokio::time::Instant::now();
    let mut armed_deadline: Option<tokio::time::Instant> = None;
    let sleep = tokio::time::sleep_until(last_activity + RELAY_IDLE_TIMEOUT);
    tokio::pin!(sleep);
    let mut batch = StatsBatch::new(stats, conn);

    let copy_fut = std::future::poll_fn(|cx| {
        loop {
            #[cfg(target_os = "linux")]
            if allow_splice_upgrade
                && up.is_clean_for_splice()
                && down.is_clean_for_splice()
                && direct_tcp_stream(upstream.as_ref()).is_some()
            {
                batch.flush();
                return Poll::Ready(Ok(CopyOutcome::UpgradeToSplice));
            }

            let (up_res, up_prog, up_burst) =
                up.poll_step(cx, client, upstream, &mut half_closed, |n| {
                    batch.add_upload(n);
                });
            if let Poll::Ready(Err(e)) = up_res {
                batch.flush();
                return Poll::Ready(Err(e));
            }

            let (down_res, down_prog, down_burst) =
                down.poll_step(cx, upstream, client, &mut half_closed, |n| {
                    batch.add_download(n);
                });
            if let Poll::Ready(Err(e)) = down_res {
                batch.flush();
                return Poll::Ready(Err(e));
            }

            if up.shutdown_done && down.shutdown_done {
                batch.flush();
                return Poll::Ready(Ok(CopyOutcome::Done));
            }

            // Mid-stream Linux `splice(2)` upgrade: once Vision + REALITY transitions both directions
            // into raw direct-copy pass-through with zero buffered bytes, drop relay buffers and hand
            // off directly to kernel zero-copy `splice`.
            #[cfg(target_os = "linux")]
            if allow_splice_upgrade
                && up.is_clean_for_splice()
                && down.is_clean_for_splice()
                && direct_tcp_stream(upstream.as_ref()).is_some()
            {
                batch.flush();
                return Poll::Ready(Ok(CopyOutcome::UpgradeToSplice));
            }

            if up_burst || down_burst {
                let now = tokio::time::Instant::now();
                last_activity = now;
                let expired_up = up.expire_shutdown_if_due(now);
                let expired_down = down.expire_shutdown_if_due(now);
                if (expired_up || expired_down) && up.shutdown_done && down.shutdown_done {
                    batch.flush();
                    return Poll::Ready(Ok(CopyOutcome::Done));
                }
                for dir in [&up, &down] {
                    if let Some((d, true)) = dir.next_deadline()
                        && now >= d
                    {
                        batch.flush();
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "relay write timeout",
                        )));
                    }
                }
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }

            batch.flush();
            let now = tokio::time::Instant::now();
            if up_prog || down_prog {
                last_activity = now;
            }

            let expired_up = up.expire_shutdown_if_due(now);
            let expired_down = down.expire_shutdown_if_due(now);
            if (expired_up || expired_down) && up.shutdown_done && down.shutdown_done {
                return Poll::Ready(Ok(CopyOutcome::Done));
            }

            let budget = if half_closed {
                RELAY_HALF_CLOSE_TIMEOUT
            } else {
                RELAY_IDLE_TIMEOUT
            };
            let idle_deadline = last_activity + budget;
            if now >= idle_deadline {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "relay idle timeout",
                )));
            }

            let mut next_deadline = idle_deadline;
            for dir in [&up, &down] {
                if let Some((d, is_fatal)) = dir.next_deadline() {
                    if is_fatal && now >= d {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "relay write timeout",
                        )));
                    }
                    if d < next_deadline {
                        next_deadline = d;
                    }
                }
            }

            // Only reset the Tokio timer wheel when no timer is armed or the deadline moved earlier
            // (write stall, half-close, or 5s shutdown). Moving the idle deadline later costs 0 ops!
            if armed_deadline.is_none_or(|armed| next_deadline < armed) {
                sleep.as_mut().reset(next_deadline);
                armed_deadline = Some(next_deadline);
            }
            if sleep.as_mut().poll(cx).is_ready() {
                armed_deadline = None;
                continue;
            }
            return Poll::Pending;
        }
    });

    tokio::select! {
        _ = conn.wait_closed() => Ok(CopyOutcome::Done),
        res = copy_fut => res,
    }
}

const SNIFF_MAX_BYTES: usize = 8192;

fn looks_like_http_method_prefix(buf: &[u8]) -> bool {
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
        b"CONNECT ",
    ];
    METHODS.iter().any(|m| {
        if buf.len() <= m.len() {
            m.starts_with(buf)
        } else {
            buf.starts_with(m)
        }
    })
}

/// Buffers the initial client handshake prefix for TLS SNI / HTTP Host sniffing.
///
/// Reassembles multi-segment PQ TLS 1.3 ClientHellos (up to 8 KiB) within `timeout`.
/// Returns `Ok(false)` if the client closed cleanly before sending any bytes.
async fn read_sniff_prefix<S: AsyncRead + Unpin>(
    client: &mut S,
    pre_buf: &mut Vec<u8>,
    timeout: Duration,
) -> Result<bool> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut chunk = vec![0u8; 2048];
    loop {
        if pre_buf.len() >= SNIFF_MAX_BYTES {
            break;
        }
        if !pre_buf.is_empty() {
            if pre_buf[0] == 0x16 {
                if pre_buf.len() >= 5 {
                    let rec_len = u16::from_be_bytes([pre_buf[3], pre_buf[4]]) as usize;
                    let target_len = 5usize.saturating_add(rec_len).min(SNIFF_MAX_BYTES);
                    if pre_buf.len() >= target_len {
                        break;
                    }
                }
            } else if looks_like_http_method_prefix(pre_buf) {
                if sniff_http_host(pre_buf).is_some()
                    || pre_buf.windows(4).any(|w| w == b"\r\n\r\n")
                {
                    break;
                }
            } else {
                // Non-TLS, non-HTTP payload: no reason to wait for more bytes.
                break;
            }
        }
        let now = tokio::time::Instant::now();
        let Some(rem) = deadline.checked_duration_since(now) else {
            break;
        };
        if rem.is_zero() {
            break;
        }
        let max_read = (SNIFF_MAX_BYTES - pre_buf.len()).min(chunk.len());
        match tokio::time::timeout(rem, client.read(&mut chunk[..max_read])).await {
            Ok(Ok(0)) => {
                if pre_buf.is_empty() {
                    return Ok(false);
                }
                break;
            }
            Ok(Ok(n)) => {
                pre_buf.extend_from_slice(&chunk[..n]);
            }
            Ok(Err(e)) => {
                if pre_buf.is_empty() {
                    return Err(e.into());
                }
                break;
            }
            Err(_) => break,
        }
    }
    Ok(true)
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
async fn handle_hijacked_tcp_dns<S>(
    mut client: S,
    mut buf: Vec<u8>,
    dns: &DnsServer,
    client_ip: Option<std::net::IpAddr>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut tmp = vec![0u8; 4096];
    let mut pos: usize = 0;
    loop {
        while buf.len() - pos >= 2 {
            let msg_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
            if msg_len == 0 || msg_len > 4096 {
                return Ok(());
            }
            if buf.len() - pos < 2 + msg_len {
                break;
            }
            let query_start = pos + 2;
            let query_end = query_start + msg_len;
            pos = query_end;
            if let Some(reply) = dns
                .handle_query_with_client(&buf[query_start..query_end], client_ip)
                .await
                && reply.len() <= u16::MAX as usize
            {
                let mut frame = Vec::with_capacity(2 + reply.len());
                frame.extend_from_slice(&(reply.len() as u16).to_be_bytes());
                frame.extend_from_slice(&reply);
                tokio::time::timeout(Duration::from_secs(10), async {
                    client.write_all(&frame).await?;
                    client.flush().await
                })
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "hijacked TCP DNS write timeout")
                })??;
            }
        }
        if pos >= buf.len() {
            buf.clear();
            pos = 0;
        } else if pos > 0 {
            let rem = buf.len() - pos;
            buf.copy_within(pos.., 0);
            buf.truncate(rem);
            pos = 0;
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

/// Validates a sniffed hostname so empty strings, >255-byte strings, control/whitespace/URI bytes,
/// and IPv4/IPv6 literals (including trailing-dot IPv4) never pollute `TargetAddr::Domain` when
/// `sniff_override_destination` is enabled.
fn validate_sniffed_hostname(raw: &str) -> Option<String> {
    let no_dot = raw.trim_end_matches('.');
    if no_dot.is_empty() || no_dot.len() > 255 {
        return None;
    }
    if !no_dot
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return None;
    }
    if no_dot.parse::<IpAddr>().is_ok() || is_legacy_ipv4_notation(no_dot) {
        return None;
    }
    Some(no_dot.to_ascii_lowercase())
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
        Some(end) => &data[..end + 2],
        None => data,
    };
    let mut lines = header_bytes.split_inclusive(|&b| b == b'\n');
    lines.next()?;
    for raw_line in lines {
        let Some(no_lf) = raw_line.strip_suffix(b"\n") else {
            break;
        };
        let line = no_lf.strip_suffix(b"\r").unwrap_or(no_lf);
        if line.is_empty() {
            break;
        }
        if let Some(colon) = line.iter().position(|&b| b == b':')
            && line[..colon].eq_ignore_ascii_case(b"host")
            && let Ok(val) = std::str::from_utf8(&line[colon + 1..])
        {
            let host = val.trim_matches([' ', '\t']);
            // Bracketed or unbracketed IPv6 literal (`[2001:db8::1]` or `2001:db8::1`) is not a domain.
            if host.starts_with('[') || host.bytes().filter(|&b| b == b':').count() > 1 {
                return None;
            }
            let clean = match host.rsplit_once(':') {
                Some((h, p)) => {
                    if p.is_empty()
                        || !p.bytes().all(|b| b.is_ascii_digit())
                        || !p.parse::<u16>().is_ok_and(|port| port != 0)
                    {
                        return None;
                    }
                    h
                }
                None => host,
            };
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

        // Trailing-dot IP literals, unbracketed IPv6, and invalid port/colon characters must be rejected.
        assert_eq!(
            sniff_http_host(b"GET / HTTP/1.1\r\nHost: 192.168.90.1.\r\n\r\n"),
            None
        );
        assert_eq!(
            sniff_http_host(b"GET / HTTP/1.1\r\nHost: 2001:db8::1\r\n\r\n"),
            None
        );
        assert_eq!(
            sniff_http_host(b"GET / HTTP/1.1\r\nHost: example.com:99999\r\n\r\n"),
            None
        );
        assert_eq!(
            sniff_http_host(b"GET / HTTP/1.1\r\nHost: example.com:+80\r\n\r\n"),
            None
        );
        assert_eq!(
            sniff_http_host(b"GET / HTTP/1.1\r\nHost: example.com:0\r\n\r\n"),
            None
        );
        assert_eq!(
            sniff_http_host(b"GET / HTTP/1.1\r\nHost: example.com :80\r\n\r\n"),
            None
        );
        assert_eq!(validate_sniffed_hostname("192.168.90.1."), None);
        assert_eq!(validate_sniffed_hostname("127.1"), None);
        assert_eq!(validate_sniffed_hostname("0177.0.0.1"), None);
        assert_eq!(validate_sniffed_hostname("2130706433"), None);
        assert_eq!(validate_sniffed_hostname("0x7f000001"), None);
        assert_eq!(validate_sniffed_hostname("evil.com:443"), None);
        assert_eq!(validate_sniffed_hostname(" allowed.example "), None);
        assert_eq!(
            validate_sniffed_hostname("Example.COM."),
            Some("example.com".to_string())
        );

        // Unterminated Host: header lines (split across TCP segments) must not be accepted early.
        assert_eq!(sniff_http_host(b"GET / HTTP/1.1\r\nHost: blo"), None);
        assert_eq!(sniff_http_host(b"GET / HTTP/1.1\r\nHost: blo\r"), None);
        assert_eq!(
            sniff_http_host(b"GET / HTTP/1.1\r\nHost: blocked.example\r\n").as_deref(),
            Some("blocked.example")
        );
        assert_eq!(
            sniff_http_host(b"GET / HTTP/1.1\r\nHost: blocked.example\r\n\r\n").as_deref(),
            Some("blocked.example")
        );
    }

    #[tokio::test]
    async fn read_sniff_prefix_reassembles_split_http_host_header() {
        let (mut client, mut server) = tokio::io::duplex(256);
        let writer = tokio::spawn(async move {
            client
                .write_all(b"GET / HTTP/1.1\r\nHost: blo")
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
            client.write_all(b"cked.example\r\n\r\n").await.unwrap();
        });
        let mut pre_buf = Vec::new();
        let has_data = read_sniff_prefix(&mut server, &mut pre_buf, Duration::from_secs(1))
            .await
            .unwrap();
        writer.await.unwrap();
        assert!(has_data);
        assert_eq!(
            sniff_http_host(&pre_buf).as_deref(),
            Some("blocked.example")
        );
    }

    #[test]
    fn canonicalize_inbound_target_normalizes_ip_literals_and_rejects_malformed() {
        assert_eq!(
            canonicalize_inbound_target(TargetAddr::Domain("192.168.90.1.".into(), 80)).unwrap(),
            TargetAddr::Ip("192.168.90.1:80".parse().unwrap())
        );
        assert_eq!(
            canonicalize_inbound_target(TargetAddr::Domain("127.0.0.1".into(), 443)).unwrap(),
            TargetAddr::Ip("127.0.0.1:443".parse().unwrap())
        );
        assert_eq!(
            canonicalize_inbound_target(TargetAddr::Domain("[::1]".into(), 8080)).unwrap(),
            TargetAddr::Ip("[::1]:8080".parse().unwrap())
        );
        assert_eq!(
            canonicalize_inbound_target(TargetAddr::Domain("[::ffff:192.168.90.1]".into(), 80))
                .unwrap(),
            TargetAddr::Ip("192.168.90.1:80".parse().unwrap())
        );
        assert_eq!(
            canonicalize_inbound_target(TargetAddr::Domain("Example.COM.".into(), 443)).unwrap(),
            TargetAddr::Domain("example.com".into(), 443)
        );
        assert!(canonicalize_inbound_target(TargetAddr::Domain("...".into(), 80)).is_err());
        assert!(canonicalize_inbound_target(TargetAddr::Domain("127.1".into(), 80)).is_err());
        assert!(canonicalize_inbound_target(TargetAddr::Domain("0177.0.0.1".into(), 80)).is_err());
        assert!(canonicalize_inbound_target(TargetAddr::Domain("2130706433".into(), 80)).is_err());
        assert!(canonicalize_inbound_target(TargetAddr::Domain("0x7f000001".into(), 80)).is_err());
        assert!(
            canonicalize_inbound_target(TargetAddr::Domain("192.168.0x5a01".into(), 80)).is_err()
        );
        assert!(
            canonicalize_inbound_target(TargetAddr::Domain("127%2e0%2e0%2e1".into(), 80)).is_err()
        );
        assert!(
            canonicalize_inbound_target(TargetAddr::Ip(SocketAddr::V6(
                std::net::SocketAddrV6::new(
                    std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
                    80,
                    0,
                    2,
                )
            )))
            .is_err()
        );
        assert_eq!(
            canonicalize_inbound_target(TargetAddr::Domain("12345.example.com".into(), 443))
                .unwrap(),
            TargetAddr::Domain("12345.example.com".into(), 443)
        );
        assert!(canonicalize_inbound_target(TargetAddr::Domain("a@b.com".into(), 80)).is_err());
        assert!(canonicalize_inbound_target(TargetAddr::Domain("a.com:443".into(), 80)).is_err());
        assert!(
            canonicalize_inbound_target(TargetAddr::Domain("\r\nexample.com".into(), 80)).is_err()
        );
        assert!(
            canonicalize_inbound_target(TargetAddr::Domain(" example.com ".into(), 80)).is_err()
        );
    }

    #[tokio::test]
    async fn read_sniff_prefix_reassembles_multi_segment_pq_client_hello() {
        // Build a synthetic ~2100-byte PQ TLS 1.3 ClientHello where SNI sits past 1460 bytes.
        let sni_host = b"pq.example.com";
        let mut sni_ext = Vec::new();
        sni_ext.extend_from_slice(&0x0000u16.to_be_bytes());
        let sni_body_len = 2 + 1 + 2 + sni_host.len();
        sni_ext.extend_from_slice(&(sni_body_len as u16).to_be_bytes());
        sni_ext.extend_from_slice(&((1 + 2 + sni_host.len()) as u16).to_be_bytes());
        sni_ext.push(0x00);
        sni_ext.extend_from_slice(&(sni_host.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(sni_host);

        // Large fake key_share extension (~1800 bytes) before SNI so SNI is in TCP segment 2.
        let mut ks_ext = Vec::new();
        ks_ext.extend_from_slice(&0x0033u16.to_be_bytes());
        ks_ext.extend_from_slice(&1800u16.to_be_bytes());
        ks_ext.resize(ks_ext.len() + 1800, 0xAB);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // legacy_version
        body.extend_from_slice(&[0x11; 32]); // random
        body.push(0); // session_id_len
        body.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites_len
        body.extend_from_slice(&[0x13, 0x01]);
        body.push(1); // comp_methods_len
        body.push(0);
        let exts_len = ks_ext.len() + sni_ext.len();
        body.extend_from_slice(&(exts_len as u16).to_be_bytes());
        body.extend_from_slice(&ks_ext);
        body.extend_from_slice(&sni_ext);

        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        let blen = body.len();
        hs.extend_from_slice(&[(blen >> 16) as u8, (blen >> 8) as u8, blen as u8]);
        hs.extend_from_slice(&body);

        let mut rec = Vec::new();
        rec.extend_from_slice(&[0x16, 0x03, 0x01]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        assert!(rec.len() > 1800);

        let (mut cli_wr, mut srv_rd) = tokio::io::duplex(4096);
        let rec_clone = rec.clone();
        let sender = tokio::spawn(async move {
            cli_wr.write_all(&rec_clone[..1400]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;
            cli_wr.write_all(&rec_clone[1400..]).await.unwrap();
        });

        let mut pre_buf = Vec::new();
        let alive = read_sniff_prefix(&mut srv_rd, &mut pre_buf, Duration::from_secs(2))
            .await
            .unwrap();
        sender.await.unwrap();
        assert!(alive);
        assert_eq!(pre_buf.len(), rec.len());
        assert_eq!(sniff_tls_sni(&pre_buf).as_deref(), Some("pq.example.com"));
    }

    #[tokio::test]
    async fn read_sniff_prefix_returns_false_on_immediate_eof() {
        let (cli_wr, mut srv_rd) = tokio::io::duplex(64);
        drop(cli_wr);
        let mut pre_buf = Vec::new();
        let alive = read_sniff_prefix(&mut srv_rd, &mut pre_buf, Duration::from_millis(200))
            .await
            .unwrap();
        assert!(!alive);
        assert!(pre_buf.is_empty());
    }

    #[tokio::test]
    async fn read_sniff_prefix_does_not_drop_bytes_straddling_cap() {
        // Oversized TLS record (> SNIFF_MAX_BYTES = 8192) split so the final read straddles 8192.
        let rec_body_len: usize = 9500;
        let mut full = Vec::with_capacity(5 + rec_body_len);
        full.extend_from_slice(&[
            0x16,
            0x03,
            0x01,
            (rec_body_len >> 8) as u8,
            (rec_body_len & 0xff) as u8,
        ]);
        for i in 0..rec_body_len {
            full.push((i % 251) as u8);
        }

        let (mut cli_wr, mut srv_rd) = tokio::io::duplex(16 * 1024);
        let full_c = full.clone();
        let writer = tokio::spawn(async move {
            // 7000 bytes first (< 8192), then remaining 2505 bytes in one write (straddles 8192).
            cli_wr.write_all(&full_c[..7000]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;
            cli_wr.write_all(&full_c[7000..]).await.unwrap();
            cli_wr.shutdown().await.unwrap();
        });

        let mut pre_buf = Vec::new();
        let alive = read_sniff_prefix(&mut srv_rd, &mut pre_buf, Duration::from_millis(500))
            .await
            .unwrap();
        assert!(alive);
        assert_eq!(pre_buf.len(), SNIFF_MAX_BYTES);

        let mut rest = Vec::new();
        srv_rd.read_to_end(&mut rest).await.unwrap();
        writer.await.unwrap();

        let mut reassembled = pre_buf;
        reassembled.extend_from_slice(&rest);
        assert_eq!(reassembled, full);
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

    #[tokio::test]
    async fn copy_bidirectional_batches_stats_and_handles_half_close() {
        let (mut cli_a, mut cli_b) = tokio::io::duplex(64 * 1024);
        let (mut up_a, up_b) = tokio::io::duplex(64 * 1024);
        let mut upstream: ProxyStream = Box::new(up_b);

        let stats = StatsRegistry::new();
        let conn = stats.register(
            ConnectionMeta {
                network: "tcp".into(),
                conn_type: "test".into(),
                source_ip: "127.0.0.1".into(),
                source_port: "1".into(),
                destination_ip: "127.0.0.1".into(),
                destination_port: "2".into(),
                host: String::new(),
            },
            vec!["direct".into()],
            "Match".into(),
            String::new(),
        );

        let up_payload: Vec<u8> = (0..180 * 1024).map(|i| (i % 251) as u8).collect();
        let down_payload: Vec<u8> = (0..150 * 1024).map(|i| ((i * 7) % 251) as u8).collect();
        let up_expected = up_payload.clone();
        let down_expected = down_payload.clone();

        let cli_task = tokio::spawn(async move {
            cli_a.write_all(&up_payload).await.unwrap();
            cli_a.shutdown().await.unwrap();
            let mut got = Vec::new();
            cli_a.read_to_end(&mut got).await.unwrap();
            got
        });

        let srv_task = tokio::spawn(async move {
            let mut got = Vec::new();
            up_a.read_to_end(&mut got).await.unwrap();
            up_a.write_all(&down_payload).await.unwrap();
            up_a.shutdown().await.unwrap();
            got
        });

        let outcome =
            copy_bidirectional_tracked_impl(&mut cli_b, &mut upstream, &stats, &conn, false)
                .await
                .unwrap();
        assert_eq!(outcome, CopyOutcome::Done);

        let got_down = cli_task.await.unwrap();
        let got_up = srv_task.await.unwrap();
        assert_eq!(got_up, up_expected);
        assert_eq!(got_down, down_expected);
        assert_eq!(
            conn.upload.load(Ordering::Relaxed),
            up_expected.len() as u64
        );
        assert_eq!(
            conn.download.load(Ordering::Relaxed),
            down_expected.len() as u64
        );
        let (tot_up, tot_down) = stats.totals();
        assert_eq!(tot_up, up_expected.len() as u64);
        assert_eq!(tot_down, down_expected.len() as u64);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn copy_bidirectional_upgrades_direct_tcp_stream_to_splice() {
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
            let (mut cli, _) = front_listener.accept().await.unwrap();
            let up = TcpStream::connect(echo_addr).await.unwrap();
            let mut upstream: ProxyStream = Box::new(up);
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
            let outcome =
                copy_bidirectional_tracked_impl(&mut cli, &mut upstream, &stats_c, &conn, true)
                    .await
                    .unwrap();
            assert_eq!(outcome, CopyOutcome::UpgradeToSplice);
            let u_tcp = direct_tcp_stream(upstream.as_ref()).unwrap();
            let (up_pipe, down_pipe) = PipePair::acquire_pair().unwrap();
            splice_bidirectional_tracked(&cli, u_tcp, up_pipe, down_pipe, &stats_c, &conn)
                .await
                .map_err(|_| io::Error::other("splice failed"))
                .unwrap();
            stats_c.unregister(conn.id);
        });

        let client = TcpStream::connect(front_addr).await.unwrap();
        let payload: Vec<u8> = (0..128 * 1024).map(|i| (i % 251) as u8).collect();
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

    #[cfg(target_os = "linux")]
    #[test]
    fn poolable_pipe_only_returns_clean_pipes_to_pool() {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

        // Test deterministically against a local Vec so parallel splice tests using global
        // `PIPE_POOL` can never race with our length assertions.
        let mut local_pool: Vec<PipePair> = Vec::new();
        let read_dup: OwnedFd;
        {
            let mut p = PoolablePipe::new(PipePair::new().unwrap());
            let dup_fd = unsafe { libc::fcntl(p.fds().0, libc::F_DUPFD_CLOEXEC, 0) };
            assert!(dup_fd >= 0, "F_DUPFD_CLOEXEC failed");
            read_dup = unsafe { OwnedFd::from_raw_fd(dup_fd) };
            p.dirty = true;
            p.release_into(&mut local_pool);
        }
        assert_eq!(local_pool.len(), 0);
        // Immediate EOF (0) on our dup of the non-blocking read end proves `p` closed its sole
        // write end on drop — immune to POSIX lowest-FD reuse by parallel tests.
        let mut byte = 0u8;
        let n = unsafe { libc::read(read_dup.as_raw_fd(), &mut byte as *mut u8 as *mut _, 1) };
        assert_eq!(n, 0, "dirty pipe write end must be closed on drop (EOF)");

        // Clean pipe is returned to local_pool up to PIPE_POOL_MAX, excess pipes are dropped.
        for _ in 0..(PIPE_POOL_MAX + 2) {
            let mut p = PoolablePipe::new(PipePair::new().unwrap());
            p.release_into(&mut local_pool);
        }
        assert_eq!(local_pool.len(), PIPE_POOL_MAX);
    }

    #[tokio::test(start_paused = true)]
    async fn pending_flush_across_eof_clears_write_stall_and_honors_shutdown_timeout() {
        // Regression test for stale `write_stalled_since` across EOF/shutdown:
        // Case A: transient Pending flush -> EOF + clean shutdown -> `next_deadline()` must be None
        //         so a healthy sibling stream running > 60s is NOT aborted with "relay write timeout".
        // Case B: Pending flush persisting across EOF -> `next_deadline()` must arm the 5s
        //         best-effort shutdown timeout (`is_fatal == false`), NOT the 60s fatal write timeout.
        struct ScriptedRead {
            steps: std::collections::VecDeque<Option<&'static [u8]>>,
        }
        impl AsyncRead for ScriptedRead {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                match self.steps.pop_front() {
                    Some(Some(data)) => {
                        buf.put_slice(data);
                        Poll::Ready(Ok(()))
                    }
                    Some(None) => Poll::Pending,
                    None => Poll::Ready(Ok(())), // EOF
                }
            }
        }
        struct ScriptedFlushWrite {
            pending_flushes: usize,
        }
        impl AsyncWrite for ScriptedFlushWrite {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(
                mut self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
            ) -> Poll<io::Result<()>> {
                if self.pending_flushes > 0 {
                    self.pending_flushes -= 1;
                    Poll::Pending
                } else {
                    Poll::Ready(Ok(()))
                }
            }
            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let waker = std::task::Waker::noop();
        let mut cx = TaskContext::from_waker(waker);

        // Case A
        let mut dir_a = DirCopy::new();
        let mut src_a = ScriptedRead {
            steps: std::collections::VecDeque::from([Some(b"req".as_slice()), None]),
        };
        let mut dst_a = ScriptedFlushWrite { pending_flushes: 1 };
        let mut half_closed = false;
        // Poll 1: reads "req", writes it, then src returns Pending -> poll_flush returns Pending,
        // setting `write_stalled_since`.
        let (r1, _, _) = dir_a.poll_step(&mut cx, &mut src_a, &mut dst_a, &mut half_closed, |_| {});
        assert!(matches!(r1, Poll::Pending));
        assert!(dir_a.next_deadline().is_some_and(|(_, fatal)| fatal));
        // Poll 2: src returns EOF, flush & shutdown succeed cleanly -> `next_deadline()` MUST be None.
        let (r2, _, _) = dir_a.poll_step(&mut cx, &mut src_a, &mut dst_a, &mut half_closed, |_| {});
        assert!(matches!(r2, Poll::Ready(Ok(()))));
        assert!(dir_a.shutdown_done);
        assert!(
            dir_a.next_deadline().is_none(),
            "completed shutdown must clear write_stalled_since and return no deadline"
        );

        // Case B
        let mut dir_b = DirCopy::new();
        let mut src_b = ScriptedRead {
            steps: std::collections::VecDeque::from([Some(b"req".as_slice()), None]),
        };
        let mut dst_b = ScriptedFlushWrite {
            pending_flushes: 100,
        };
        let mut half_b = false;
        let _ = dir_b.poll_step(&mut cx, &mut src_b, &mut dst_b, &mut half_b, |_| {});
        assert!(dir_b.next_deadline().is_some_and(|(_, fatal)| fatal));
        // Now src hits EOF while flush remains Pending -> must switch to 5s non-fatal shutdown timer.
        let _ = dir_b.poll_step(&mut cx, &mut src_b, &mut dst_b, &mut half_b, |_| {});
        let (dl, is_fatal) = dir_b
            .next_deadline()
            .expect("shutdown timer must be armed after EOF");
        assert!(
            !is_fatal,
            "EOF flush stall must use 5s non-fatal shutdown timer"
        );
        tokio::time::advance(RELAY_SHUTDOWN_TIMEOUT).await;
        assert!(tokio::time::Instant::now() >= dl);
        assert!(dir_b.expire_shutdown_if_due(tokio::time::Instant::now()));
        assert!(dir_b.shutdown_done);
        assert!(dir_b.next_deadline().is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn sustained_burst_refreshes_last_activity_and_avoids_spurious_idle_timeout() {
        struct BurstThenPauseReader {
            burst_reads_left: usize,
            pause_polls_left: usize,
            sent_final: bool,
        }
        impl AsyncRead for BurstThenPauseReader {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                if self.burst_reads_left > 0 {
                    self.burst_reads_left -= 1;
                    let n = buf.remaining().min(1024);
                    buf.initialize_unfilled_to(n).fill(0x42);
                    buf.advance(n);
                    return Poll::Ready(Ok(()));
                }
                if self.pause_polls_left > 0 {
                    self.pause_polls_left -= 1;
                    return Poll::Pending;
                }
                if !self.sent_final {
                    self.sent_final = true;
                    buf.put_slice(b"done");
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Ok(()))
            }
        }
        impl AsyncWrite for BurstThenPauseReader {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        struct Sink {
            bytes: usize,
            pending_flushes: usize,
        }
        impl AsyncRead for Sink {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        impl AsyncWrite for Sink {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.bytes += buf.len();
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(
                mut self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
            ) -> Poll<io::Result<()>> {
                if self.pending_flushes > 0 {
                    self.pending_flushes -= 1;
                    return Poll::Pending;
                }
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let stats = StatsRegistry::new();
        let conn = stats.register(
            ConnectionMeta {
                network: "tcp".into(),
                conn_type: "test".into(),
                source_ip: "127.0.0.1".into(),
                source_port: "1".into(),
                destination_ip: "127.0.0.1".into(),
                destination_port: "443".into(),
                host: String::new(),
            },
            vec!["direct".into()],
            "Match".into(),
            String::new(),
        );
        // Each read+write pair uses 2 steps inside `DirCopy::poll_step`, so `MAX_BURST_STEPS / 2`
        // ready reads trigger one `burst_hit` yield. Space 3 full bursts 25s apart -> total
        // elapsed 75s > 60s `RELAY_HALF_CLOSE_TIMEOUT`, followed by a Pending poll (where
        // `pending_flushes = 1` keeps `made_progress == false` so the test strictly depends on
        // Burst 3 refreshing `last_activity`) + final EOF.
        let reads_per_burst = MAX_BURST_STEPS / 2;
        let total_burst_reads = 3 * reads_per_burst;
        let mut upstream: ProxyStream = Box::new(BurstThenPauseReader {
            burst_reads_left: total_burst_reads,
            pause_polls_left: 1,
            sent_final: false,
        });
        let mut client = Sink {
            bytes: 0,
            pending_flushes: 1,
        };
        let waker = std::task::Waker::noop();
        let mut cx = TaskContext::from_waker(waker);
        {
            let mut fut = Box::pin(copy_downstream_only(
                &mut client,
                &mut upstream,
                &stats,
                &conn,
            ));
            // Burst 1 at t=0s, Burst 2 at t=25s, Burst 3 at t=50s (each returns Pending on burst_hit).
            for step in 0..3 {
                assert!(
                    matches!(fut.as_mut().poll(&mut cx), Poll::Pending),
                    "burst {step} must yield Pending"
                );
                tokio::time::advance(Duration::from_secs(25)).await;
            }
            // At t=75s (> 60s since t=0s, 25s since Burst 3), first non-progress Pending poll
            // MUST NOT trip "relay idle timeout".
            assert!(
                matches!(fut.as_mut().poll(&mut cx), Poll::Pending),
                "pause after recent burst must not trip idle timeout"
            );
            // Next poll delivers final 4 bytes + EOF cleanly.
            match fut.as_mut().poll(&mut cx) {
                Poll::Ready(Ok(())) => {}
                other => panic!("expected Ready(Ok(())), got {other:?}"),
            }
        }
        assert_eq!(client.bytes, total_burst_reads * 1024 + 4);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn copy_bidirectional_upgrades_mid_burst_without_requiring_flush_pause() {
        use tokio::net::TcpListener;

        // Part 1 (deterministic): when `DirCopy::poll_step` exits at `MAX_BURST_STEPS` on a
        // continuously readable source, `need_flush` is still `true` yet `is_clean_for_splice()`
        // MUST return `true` so Vision/FragmentedTlsStream can upgrade mid-transfer.
        struct AlwaysReadyRead;
        impl AsyncRead for AlwaysReadyRead {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                let n = buf.remaining().min(1024);
                buf.initialize_unfilled_to(n).fill(0x5A);
                buf.advance(n);
                Poll::Ready(Ok(()))
            }
        }
        struct AlwaysReadyWrite;
        impl AsyncWrite for AlwaysReadyWrite {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        let mut dir = DirCopy::new();
        let mut src = AlwaysReadyRead;
        let mut dst = AlwaysReadyWrite;
        let mut half_closed = false;
        let waker = std::task::Waker::noop();
        let mut cx = TaskContext::from_waker(waker);
        let (_, progressed, burst_hit) =
            dir.poll_step(&mut cx, &mut src, &mut dst, &mut half_closed, |_| {});
        assert!(progressed && burst_hit);
        assert!(
            dir.need_flush,
            "burst exit leaves need_flush=true when src never returned Pending"
        );
        assert!(
            dir.is_clean_for_splice(),
            "is_clean_for_splice must allow upgrade during continuous transfers despite need_flush"
        );

        // Part 2 (end-to-end): `FragmentedTlsStream` transitions to `Passthrough` mid-upload
        // before client EOF; `copy_bidirectional_tracked_impl` must upgrade to `splice(2)` and
        // deliver every byte losslessly.
        let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_listener.local_addr().unwrap();
        let srv_task = tokio::spawn(async move {
            let (mut s, _) = srv_listener.accept().await.unwrap();
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).await.unwrap();
            buf
        });

        let front_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front_addr = front_listener.local_addr().unwrap();

        let stats = StatsRegistry::new();
        let stats_c = Arc::clone(&stats);

        let mut payload = vec![0x16u8, 0x03, 0x01, 0x00, 0x10];
        payload.extend_from_slice(&[0xABu8; 16]);
        payload.extend_from_slice(&vec![0xCDu8; 2 * 1024 * 1024]);
        let expected = payload.clone();
        let allow_eof = Arc::new(tokio::sync::Notify::new());
        let allow_eof_c = Arc::clone(&allow_eof);

        let cli_task = tokio::spawn(async move {
            let mut c = TcpStream::connect(front_addr).await.unwrap();
            c.write_all(&payload).await.unwrap();
            allow_eof_c.notified().await;
            c.shutdown().await.unwrap();
        });

        let (mut cli, _) = front_listener.accept().await.unwrap();
        let up_tcp = TcpStream::connect(srv_addr).await.unwrap();
        let frag = awgm_crypto::tls::FragmentedTlsStream::new(up_tcp);
        let mut upstream: ProxyStream = Box::new(frag);
        assert!(
            direct_tcp_stream(upstream.as_ref()).is_none(),
            "must start in Fragmenting state before first record"
        );
        let conn = stats_c.register(
            ConnectionMeta {
                network: "tcp".into(),
                conn_type: "test".into(),
                source_ip: "127.0.0.1".into(),
                source_port: "1".into(),
                destination_ip: "127.0.0.1".into(),
                destination_port: srv_addr.port().to_string(),
                host: String::new(),
            },
            vec!["direct".into()],
            "Match".into(),
            String::new(),
        );

        let outcome =
            copy_bidirectional_tracked_impl(&mut cli, &mut upstream, &stats_c, &conn, true)
                .await
                .unwrap();
        assert_eq!(
            outcome,
            CopyOutcome::UpgradeToSplice,
            "continuous upload must upgrade to splice as soon as upstream enters direct mode"
        );
        allow_eof.notify_one();
        let u_tcp = direct_tcp_stream(upstream.as_ref()).unwrap();
        let (up_pipe, down_pipe) = PipePair::acquire_pair().unwrap();
        splice_bidirectional_tracked(&cli, u_tcp, up_pipe, down_pipe, &stats_c, &conn)
            .await
            .map_err(|_| io::Error::other("splice failed"))
            .unwrap();
        cli_task.await.unwrap();
        let got = srv_task.await.unwrap();
        assert_eq!(got, expected);
    }

    #[tokio::test]
    async fn dir_copy_releases_pooled_buf_while_idle_on_pending() {
        let (_src_tx, mut src_rx) = tokio::io::duplex(64);
        let (mut dst_tx, _dst_rx) = tokio::io::duplex(64);
        let mut dir = DirCopy::new();
        let mut half_closed = false;
        let waker = std::task::Waker::noop();
        let mut cx = TaskContext::from_waker(waker);

        let (poll, progressed, burst_hit) =
            dir.poll_step(&mut cx, &mut src_rx, &mut dst_tx, &mut half_closed, |_| {});
        assert!(matches!(poll, Poll::Pending));
        assert!(!progressed);
        assert!(!burst_hit);
        assert!(
            dir.buf.is_none(),
            "idle DirCopy must return its PooledBuf to RELAY_BUF_POOL on Poll::Pending"
        );
    }
}
