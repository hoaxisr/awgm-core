use std::cell::Cell;
use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, Ordering as AtomicOrdering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpSocket, TcpStream, UdpSocket, lookup_host};

use awgm_proto::{
    BoxFuture, DomainResolver, Outbound, OutboundRef, PacketStream, ProxyStream, TargetAddr,
};

const MAX_DETOUR_DEPTH: usize = 8;

/// Shared late-bound slot for the pure-Rust `DomainResolver` (`DnsServer`) so `OutboundRegistry`
/// and `DnsServer` can reference each other without circular initialization.
pub type DomainResolverSlot = Arc<RwLock<Option<Arc<dyn DomainResolver>>>>;

tokio::task_local! {
    static DETOUR_DEPTH: usize;
}

thread_local! {
    static DETOUR_CAP_DEPTH: Cell<usize> = const { Cell::new(0) };
}

fn with_detour_cap_depth<T>(fallback: T, f: impl FnOnce() -> T) -> T {
    struct ResetGuard(usize);
    impl Drop for ResetGuard {
        fn drop(&mut self) {
            DETOUR_CAP_DEPTH.with(|d| d.set(self.0));
        }
    }
    let prev = DETOUR_CAP_DEPTH.with(|d| d.get());
    if prev >= MAX_DETOUR_DEPTH {
        return fallback;
    }
    DETOUR_CAP_DEPTH.with(|d| d.set(prev + 1));
    let _guard = ResetGuard(prev);
    f()
}

/// Lazy reference to an upstream detour outbound resolved from `OutboundRegistry`.
#[derive(Clone)]
pub struct DetourTarget {
    pub tag: String,
    pub registry: Arc<RwLock<HashMap<String, OutboundRef>>>,
}

impl fmt::Debug for DetourTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DetourTarget")
            .field("tag", &self.tag)
            .finish()
    }
}

impl DetourTarget {
    pub fn resolve(&self) -> Result<OutboundRef> {
        self.registry
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&self.tag)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("detour outbound '{}' not found", self.tag))
    }

    pub fn supports_udp(&self) -> bool {
        with_detour_cap_depth(false, || self.resolve().is_ok_and(|o| o.supports_udp()))
    }

    pub fn udp_multiplexes_targets(&self) -> bool {
        with_detour_cap_depth(false, || {
            self.resolve().is_ok_and(|o| o.udp_multiplexes_targets())
        })
    }

    pub fn udp_families(&self) -> (bool, bool) {
        with_detour_cap_depth((false, false), || {
            self.resolve().map_or((false, false), |o| o.udp_families())
        })
    }
}

#[derive(Clone)]
pub struct DialOptions {
    pub routing_mark: Option<u32>,
    pub bind_interface: Option<String>,
    pub connect_timeout: Duration,
    /// Optional Linux TCP ACK/keepalive watchdog (`firc-worker --silence`), applied via
    /// `TCP_USER_TIMEOUT` + `SO_KEEPALIVE` (`stack.c:585-613`) so healthy uploads/long-polls
    /// are never killed while half-open/blackholed upstream links fail fast.
    pub tcp_user_timeout: Option<Duration>,
    pub tcp_fast_open: bool,
    pub detour: Option<DetourTarget>,
    pub domain_resolver: Option<DomainResolverSlot>,
    pub domain_resolver_tag: Option<String>,
    pub domain_strategy: Option<String>,
}

impl fmt::Debug for DialOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DialOptions")
            .field("routing_mark", &self.routing_mark)
            .field("bind_interface", &self.bind_interface)
            .field("connect_timeout", &self.connect_timeout)
            .field("tcp_user_timeout", &self.tcp_user_timeout)
            .field("tcp_fast_open", &self.tcp_fast_open)
            .field("detour", &self.detour)
            .field("domain_resolver_tag", &self.domain_resolver_tag)
            .field("domain_strategy", &self.domain_strategy)
            .finish()
    }
}

impl Default for DialOptions {
    fn default() -> Self {
        Self {
            routing_mark: None,
            bind_interface: None,
            connect_timeout: Duration::from_secs(10),
            tcp_user_timeout: None,
            tcp_fast_open: false,
            detour: None,
            domain_resolver: None,
            domain_resolver_tag: None,
            domain_strategy: None,
        }
    }
}

impl DialOptions {
    pub fn detour_tag(&self) -> Option<&str> {
        self.detour.as_ref().map(|d| d.tag.as_str())
    }

    pub fn attached_resolver(&self) -> Option<Arc<dyn DomainResolver>> {
        self.domain_resolver
            .as_ref()
            .and_then(|slot| slot.read().unwrap_or_else(|e| e.into_inner()).clone())
    }
}

const MAX_PARSED_DURATION: Duration = Duration::from_secs(365 * 86_400);

fn deadline_after(dur: Duration) -> tokio::time::Instant {
    let now = tokio::time::Instant::now();
    now.checked_add(dur.min(MAX_PARSED_DURATION)).unwrap_or(now)
}

pub fn parse_duration_opt(s: Option<&str>, default: Duration) -> Duration {
    let Some(raw) = s else {
        return default.min(MAX_PARSED_DURATION);
    };
    let trimmed = raw.trim();
    if let Some(ms) = trimmed.strip_suffix("ms") {
        if let Ok(v) = ms.parse::<u64>() {
            return Duration::from_millis(v).min(MAX_PARSED_DURATION);
        }
    } else if let Some(sec) = trimmed.strip_suffix('s') {
        if let Ok(v) = sec.parse::<u64>() {
            return Duration::from_secs(v).min(MAX_PARSED_DURATION);
        }
    } else if let Some(min) = trimmed.strip_suffix('m') {
        if let Ok(v) = min.parse::<u64>() {
            return Duration::from_secs(v.saturating_mul(60)).min(MAX_PARSED_DURATION);
        }
    } else if let Ok(v) = trimmed.parse::<u64>() {
        return Duration::from_secs(v).min(MAX_PARSED_DURATION);
    }
    default.min(MAX_PARSED_DURATION)
}

#[cfg(target_os = "linux")]
pub fn apply_socket_options(sock: &Socket, opts: &DialOptions) -> io::Result<()> {
    if let Some(mark) = opts.routing_mark
        && mark != 0
    {
        sock.set_mark(mark)?;
    }
    if let Some(iface) = opts.bind_interface.as_deref()
        && !iface.is_empty()
    {
        sock.bind_device(Some(iface.as_bytes()))?;
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn apply_socket_options(_sock: &Socket, _opts: &DialOptions) -> io::Result<()> {
    Ok(())
}

pub async fn resolve_target(target: &TargetAddr, timeout: Duration) -> Result<Vec<SocketAddr>> {
    let opts = DialOptions {
        connect_timeout: timeout,
        ..Default::default()
    };
    resolve_target_with_opts(target, &opts).await
}

/// Resolves `target` honoring `opts.domain_resolver` / `domain_resolver_tag` / `domain_strategy`,
/// falling back to a pure-Rust UDP `/etc/resolv.conf` A-first query (bypassing musl `getaddrinfo`
/// `EAI_AGAIN` failures when `AAAA` times out under `options timeout:1 attempts:1`) and finally
/// `tokio::net::lookup_host` (for `/etc/hosts`, Windows, and custom NSS).
pub async fn resolve_target_with_opts(
    target: &TargetAddr,
    opts: &DialOptions,
) -> Result<Vec<SocketAddr>> {
    match target {
        TargetAddr::Ip(sa) => Ok(vec![*sa]),
        TargetAddr::Domain(host, port) => {
            let clean = host
                .trim()
                .trim_start_matches('[')
                .trim_end_matches(']')
                .trim_end_matches('.');
            if clean.is_empty() {
                bail!("empty destination host for {host}:{port}");
            }
            if let Ok(ip) = clean.parse::<IpAddr>() {
                return Ok(vec![SocketAddr::new(ip, *port)]);
            }
            let strat = opts
                .domain_strategy
                .as_deref()
                .map(|s| s.trim().to_ascii_lowercase());
            if clean.eq_ignore_ascii_case("localhost") {
                return Ok(match strat.as_deref() {
                    Some("ipv4_only") => {
                        vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), *port)]
                    }
                    Some("ipv6_only") => {
                        vec![SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), *port)]
                    }
                    Some("prefer_ipv6") => vec![
                        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), *port),
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), *port),
                    ],
                    _ => vec![
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), *port),
                        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), *port),
                    ],
                });
            }

            let deadline = deadline_after(opts.connect_timeout);

            // 1. Built-in pure-Rust DomainResolver (`DnsServer`) when attached.
            // Fail closed whenever `DnsServer` is attached so outbound resolution never bypasses
            // configured DNS rules/policies or loops back into a local port-53 FakeIP listener.
            let attached_resolver = opts
                .domain_resolver
                .as_ref()
                .and_then(|slot| slot.read().unwrap_or_else(|e| e.into_inner()).clone());
            if let Some(resolver) = attached_resolver {
                let rem = deadline
                    .checked_duration_since(tokio::time::Instant::now())
                    .unwrap_or(Duration::ZERO);
                let tag_label = opts.domain_resolver_tag.as_deref().unwrap_or("default");
                let res = tokio::time::timeout(
                    rem,
                    resolver.resolve_host(
                        clean,
                        opts.domain_resolver_tag.as_deref(),
                        opts.domain_strategy.as_deref(),
                    ),
                )
                .await;
                return match res {
                    Ok(Ok(ips)) if !ips.is_empty() => Ok(ips
                        .into_iter()
                        .map(|ip| SocketAddr::new(ip, *port))
                        .collect()),
                    Ok(Ok(_)) => bail!(
                        "domain_resolver '{tag_label}' returned no DNS records for {host}:{port}"
                    ),
                    Ok(Err(e)) => Err(e).with_context(|| {
                        format!("domain_resolver '{tag_label}' failed for {host}:{port}")
                    }),
                    Err(_) => {
                        bail!("domain_resolver '{tag_label}' timeout for {host}:{port}")
                    }
                };
            } else if let Some(tag) = opts.domain_resolver_tag.as_deref() {
                bail!("domain_resolver '{tag}' configured but no DNS server is initialized");
            }

            // 2. Pure-Rust UDP `/etc/resolv.conf` A-first fallback (avoids musl EAI_AGAIN on AAAA timeout)
            if tokio::time::Instant::now() < deadline
                && let Ok(ips) =
                    resolve_via_resolv_conf_udp(clean, strat.as_deref(), opts, deadline).await
                && !ips.is_empty()
            {
                return Ok(ips
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, *port))
                    .collect());
            }

            // 3. Final fallback to OS `getaddrinfo` (covers `/etc/hosts`, Windows, macOS)
            let rem = deadline
                .checked_duration_since(tokio::time::Instant::now())
                .ok_or_else(|| anyhow::anyhow!("DNS resolve timeout for {host}:{port}"))?;
            let mut addrs: Vec<SocketAddr> = tokio::time::timeout(rem, lookup_host((clean, *port)))
                .await
                .with_context(|| format!("DNS resolve timeout for {host}:{port}"))?
                .with_context(|| format!("DNS resolve failed for {host}:{port}"))?
                .collect();
            if addrs.is_empty() {
                anyhow::bail!("no DNS records for {host}:{port}");
            }
            match strat.as_deref() {
                Some("ipv4_only") => addrs.retain(|a| a.is_ipv4()),
                Some("ipv6_only") => addrs.retain(|a| a.is_ipv6()),
                Some("prefer_ipv6") => addrs.sort_by_key(|a| a.is_ipv4()),
                _ => addrs.sort_by_key(|a| a.is_ipv6()),
            }
            if addrs.is_empty() {
                anyhow::bail!("no DNS records matching strategy for {host}:{port}");
            }
            Ok(addrs)
        }
    }
}

const MAX_RESOLVED_DNS_IPS: usize = 16;

type ResolvConfCacheEntry = (std::time::Instant, Vec<SocketAddr>);
static RESOLV_CONF_CACHE: std::sync::OnceLock<std::sync::Mutex<Option<ResolvConfCacheEntry>>> =
    std::sync::OnceLock::new();
static RESOLV_REFRESH_LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> =
    std::sync::OnceLock::new();
static RESOLV_CONF_GEN: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

pub fn invalidate_resolv_conf_cache() {
    RESOLV_CONF_GEN.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    if let Some(lock) = RESOLV_CONF_CACHE.get() {
        *lock.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

async fn read_resolv_conf_servers() -> Vec<SocketAddr> {
    use std::sync::Mutex as StdMutex;
    use std::sync::atomic::Ordering as AtomicOrdering;
    use std::time::Instant;

    const RESOLV_CACHE_TTL: Duration = Duration::from_secs(5);
    let lock = RESOLV_CONF_CACHE.get_or_init(|| StdMutex::new(None));
    let now = Instant::now();
    if let Some((ts, servers)) = lock.lock().unwrap_or_else(|e| e.into_inner()).as_ref()
        && now.saturating_duration_since(*ts) < RESOLV_CACHE_TTL
    {
        return servers.clone();
    }

    // Single-flight async refresh so expired TTL does not stampede blocking disk I/O across workers.
    let refresh_mu = RESOLV_REFRESH_LOCK.get_or_init(|| tokio::sync::Mutex::new(()));
    let _refresh_guard = refresh_mu.lock().await;
    let now = Instant::now();
    if let Some((ts, servers)) = lock.lock().unwrap_or_else(|e| e.into_inner()).as_ref()
        && now.saturating_duration_since(*ts) < RESOLV_CACHE_TTL
    {
        return servers.clone();
    }

    let gen_before = RESOLV_CONF_GEN.load(AtomicOrdering::Acquire);
    let mut out = Vec::new();
    let content_opt = tokio::task::spawn_blocking(|| std::fs::read_to_string("/etc/resolv.conf"))
        .await
        .ok()
        .and_then(Result::ok);
    if let Some(content) = content_opt {
        for line in content.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("nameserver") {
                let ip_str = rest.split_whitespace().next().unwrap_or("");
                if let Ok(ip) = ip_str.parse::<IpAddr>() {
                    let sa = SocketAddr::new(ip, 53);
                    if !out.contains(&sa) {
                        out.push(sa);
                    }
                }
            }
        }
    }
    let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    if RESOLV_CONF_GEN.load(AtomicOrdering::Acquire) == gen_before {
        *guard = Some((Instant::now(), out.clone()));
    }
    out
}

fn build_udp_dns_query(txid: u16, host: &str, qtype: u16) -> Option<Vec<u8>> {
    let trimmed = host.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    let mut pkt = Vec::with_capacity(12 + trimmed.len() + 6);
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
    Some(pkt)
}

fn skip_wire_dns_name(pkt: &[u8], mut pos: usize) -> Option<usize> {
    let mut jumps = 0usize;
    loop {
        if pos >= pkt.len() || jumps > 128 {
            return None;
        }
        let b = pkt[pos];
        if b == 0 {
            return Some(pos + 1);
        }
        if (b & 0xC0) == 0xC0 {
            if pos + 1 >= pkt.len() {
                return None;
            }
            return Some(pos + 2);
        }
        if (b & 0xC0) != 0 {
            return None;
        }
        pos = pos.checked_add(1 + (b as usize))?;
        jumps += 1;
    }
}

/// Validates an uncompressed DNS Question section at offset 12 of `resp` against the sent
/// `query` (case-insensitive QNAME label match + exact QTYPE/QCLASS match) and returns the byte
/// offset immediately after the Question section.
fn match_wire_dns_question(query: &[u8], resp: &[u8]) -> Option<usize> {
    if query.len() < 17 || resp.len() < 17 {
        return None;
    }
    let mut off = 12usize;
    loop {
        if off >= query.len() || off >= resp.len() {
            return None;
        }
        let qlen = query[off];
        let rlen = resp[off];
        if qlen != rlen || (qlen & 0xc0) != 0 {
            return None;
        }
        off += 1;
        if qlen == 0 {
            break;
        }
        let l = qlen as usize;
        let next = off.checked_add(l)?;
        if next > query.len() || next > resp.len() {
            return None;
        }
        if !query[off..next].eq_ignore_ascii_case(&resp[off..next]) {
            return None;
        }
        off = next;
    }
    let end = off.checked_add(4)?;
    if end > query.len() || end > resp.len() || query[off..end] != resp[off..end] {
        return None;
    }
    Some(end)
}

fn validate_and_parse_udp_dns_reply(
    query: &[u8],
    pkt: &[u8],
    expected_qtype: u16,
) -> Option<(u8, Vec<IpAddr>)> {
    if query.len() < 12 || pkt.len() < 12 {
        return None;
    }
    // Require matching TXID, QR=1 (response), OPCODE=0 (standard query), TC=0 (not truncated).
    if pkt[0..2] != query[0..2]
        || (pkt[2] & 0x80) == 0
        || (pkt[2] & 0x78) != 0
        || (pkt[2] & 0x02) != 0
    {
        return None;
    }
    let rcode = pkt[3] & 0x0F;
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let mut pos = if qdcount == 1 {
        match_wire_dns_question(query, pkt)?
    } else if qdcount == 0 {
        // RFC 1035: only error replies other than NOERROR/NXDOMAIN (e.g. FORMERR/SERVFAIL/REFUSED)
        // may legitimately omit the Question section, and carry no usable answers.
        if rcode == 0 || rcode == 3 {
            return None;
        }
        return Some((rcode, Vec::new()));
    } else {
        return None;
    };

    let mut ips = Vec::new();
    if rcode != 0 {
        return Some((rcode, ips));
    }
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    for _ in 0..ancount {
        let Some(next) = skip_wire_dns_name(pkt, pos) else {
            break;
        };
        pos = next;
        if pos + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            break;
        }
        if rclass == 1 && rtype == expected_qtype {
            if rtype == 1 && rdlen == 4 {
                let ip = IpAddr::V4(Ipv4Addr::new(
                    pkt[pos],
                    pkt[pos + 1],
                    pkt[pos + 2],
                    pkt[pos + 3],
                ));
                if ips.len() < MAX_RESOLVED_DNS_IPS && !ips.contains(&ip) {
                    ips.push(ip);
                }
            } else if rtype == 28 && rdlen == 16 {
                let mut octs = [0u8; 16];
                octs.copy_from_slice(&pkt[pos..pos + 16]);
                let ip = IpAddr::V6(Ipv6Addr::from(octs));
                if ips.len() < MAX_RESOLVED_DNS_IPS && !ips.contains(&ip) {
                    ips.push(ip);
                }
            }
        }
        pos += rdlen;
    }
    Some((rcode, ips))
}

static FALLBACK_UDP_TXID: AtomicU16 = AtomicU16::new(0x5A3C);

fn next_udp_dns_txid() -> u16 {
    let mut b = [0u8; 2];
    if getrandom::getrandom(&mut b).is_ok() {
        u16::from_be_bytes(b)
    } else {
        FALLBACK_UDP_TXID.fetch_add(1, AtomicOrdering::Relaxed)
    }
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

async fn query_single_udp_dns(
    ns: SocketAddr,
    host: &str,
    qtype: u16,
    opts: &DialOptions,
    timeout: Duration,
) -> Result<(u8, Vec<IpAddr>)> {
    let txid = next_udp_dns_txid();
    let query = build_udp_dns_query(txid, host, qtype)
        .ok_or_else(|| anyhow::anyhow!("invalid DNS name '{host}'"))?;
    let sock_opts = if is_loopback_ip(ns.ip()) {
        DialOptions {
            connect_timeout: timeout,
            ..Default::default()
        }
    } else {
        opts.clone()
    };
    let sock = bind_udp_with_opts(ns.is_ipv6(), &sock_opts)?;
    sock.connect(ns).await?;
    sock.send(&query).await?;
    let mut buf = vec![0u8; 1500];
    let deadline = deadline_after(timeout);
    for _ in 0..8 {
        let n = tokio::time::timeout_at(deadline, sock.recv(&mut buf))
            .await
            .context("UDP DNS query timeout")??;
        if let Some(parsed) = validate_and_parse_udp_dns_reply(&query, &buf[..n], qtype) {
            return Ok(parsed);
        }
    }
    bail!("UDP DNS upstream returned only invalid or mismatched replies")
}

async fn resolve_via_resolv_conf_udp(
    host: &str,
    strategy: Option<&str>,
    opts: &DialOptions,
    deadline: tokio::time::Instant,
) -> Result<Vec<IpAddr>> {
    let servers = match tokio::time::timeout_at(deadline, read_resolv_conf_servers()).await {
        Ok(s) => s,
        Err(_) => return Ok(Vec::new()),
    };
    if servers.is_empty() {
        return Ok(Vec::new());
    }
    let grace = Duration::from_millis(150);

    for &ns in &servers {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        let per_try = (deadline - now).min(Duration::from_secs(2));
        match strategy {
            Some("ipv4_only") => {
                if let Ok((rcode, ips)) = query_single_udp_dns(ns, host, 1, opts, per_try).await {
                    if !ips.is_empty() {
                        return Ok(ips);
                    }
                    if rcode == 3 {
                        return Ok(Vec::new());
                    }
                }
            }
            Some("ipv6_only") => {
                if let Ok((rcode, ips)) = query_single_udp_dns(ns, host, 28, opts, per_try).await {
                    if !ips.is_empty() {
                        return Ok(ips);
                    }
                    if rcode == 3 {
                        return Ok(Vec::new());
                    }
                }
            }
            other => {
                // Dual-stack (`prefer_ipv4` / `prefer_ipv6`): race primary & secondary qtypes
                // with a short grace window so both address families are collected for fallback
                // without stalling when one family is blackholed.
                let (qt1, qt2) = if other == Some("prefer_ipv6") {
                    (28, 1)
                } else {
                    (1, 28)
                };
                let fut1 = query_single_udp_dns(ns, host, qt1, opts, per_try);
                let fut2 = query_single_udp_dns(ns, host, qt2, opts, per_try);
                tokio::pin!(fut1);
                tokio::pin!(fut2);
                let (r1, r2) = tokio::select! {
                    a = &mut fut1 => {
                        let b = if a.as_ref().is_ok_and(|(_, v)| !v.is_empty()) {
                            tokio::time::timeout(grace, &mut fut2)
                                .await
                                .unwrap_or(Ok((0, Vec::new())))
                        } else {
                            fut2.await
                        };
                        (a, b)
                    }
                    b = &mut fut2 => {
                        let a = if b.as_ref().is_ok_and(|(_, v)| !v.is_empty()) {
                            tokio::time::timeout(grace, &mut fut1)
                                .await
                                .unwrap_or(Ok((0, Vec::new())))
                        } else {
                            fut1.await
                        };
                        (a, b)
                    }
                };
                let mut out = Vec::new();
                let mut saw_nxdomain = false;
                if let Ok((rc, ips)) = r1 {
                    if rc == 3 {
                        saw_nxdomain = true;
                    }
                    out.extend(ips);
                }
                if let Ok((rc, ips)) = r2 {
                    if rc == 3 {
                        saw_nxdomain = true;
                    }
                    for ip in ips {
                        if !out.contains(&ip) {
                            out.push(ip);
                        }
                    }
                }
                if !out.is_empty() {
                    return Ok(out);
                }
                if saw_nxdomain {
                    return Ok(Vec::new());
                }
            }
        }
    }
    Ok(Vec::new())
}

fn cap_resolved_addrs(addrs: &mut Vec<SocketAddr>, max: usize) {
    if addrs.len() <= max {
        return;
    }
    if max == 0 {
        addrs.clear();
        return;
    }
    let first_is_v4 = addrs[0].is_ipv4();
    let mut primary = Vec::new();
    let mut secondary = Vec::new();
    for sa in addrs.drain(..) {
        if sa.is_ipv4() == first_is_v4 {
            primary.push(sa);
        } else {
            secondary.push(sa);
        }
    }
    let keep_secondary = secondary.len().min(max / 2);
    let keep_primary = primary.len().min(max - keep_secondary);
    let extra_secondary =
        (max - keep_primary - keep_secondary).min(secondary.len() - keep_secondary);
    addrs.extend(primary.into_iter().take(keep_primary));
    addrs.extend(secondary.into_iter().take(keep_secondary + extra_secondary));
}

fn per_attempt_tcp_timeout(remaining: Duration, left: usize) -> Duration {
    if left <= 1 {
        return remaining;
    }
    let divisor = u32::try_from(left).unwrap_or(u32::MAX);
    let share = remaining / divisor;
    if share.is_zero() && !remaining.is_zero() {
        Duration::from_millis(1).min(remaining)
    } else {
        share
    }
}

pub async fn dial_tcp_with_opts(target: &TargetAddr, opts: &DialOptions) -> Result<TcpStream> {
    let mut addrs = resolve_target_with_opts(target, opts).await?;
    cap_resolved_addrs(&mut addrs, MAX_RESOLVED_DNS_IPS);
    // Linux `TCP_FASTOPEN_CONNECT` makes `connect()` return 0 immediately before transmitting SYN,
    // which would bypass multi-IP fallback and `TCP_USER_TIMEOUT` post-ESTABLISHED invariants.
    // Only apply TFO on single-endpoint client-speaks-first dials without `tcp_user_timeout`.
    let allow_tfo = opts.tcp_fast_open && addrs.len() == 1 && opts.tcp_user_timeout.is_none();
    let total_addrs = addrs.len();
    let dial_deadline = deadline_after(opts.connect_timeout);
    let mut last_err = None;
    for (idx, sa) in addrs.into_iter().enumerate() {
        let Some(remaining) = dial_deadline
            .checked_duration_since(tokio::time::Instant::now())
            .filter(|d| !d.is_zero())
        else {
            break;
        };
        let left = total_addrs - idx;
        let per_attempt = per_attempt_tcp_timeout(remaining, left);
        match connect_one_tcp(sa, opts, allow_tfo, per_attempt).await {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("TCP connect timeout to {target}")))
}

/// Dials a TCP stream to `target`, routing through `opts.detour` when configured (with recursion guard)
/// or directly via `dial_tcp_with_opts` otherwise.
pub async fn dial_tcp_stream(target: &TargetAddr, opts: &DialOptions) -> Result<ProxyStream> {
    if let Some(detour) = &opts.detour {
        let depth = DETOUR_DEPTH.try_with(|d| *d).unwrap_or(0);
        if depth >= MAX_DETOUR_DEPTH {
            bail!(
                "detour chain exceeded maximum depth ({MAX_DETOUR_DEPTH}) at '{}'",
                detour.tag
            );
        }
        let ob = detour.resolve()?;
        return tokio::time::timeout(
            opts.connect_timeout,
            DETOUR_DEPTH.scope(depth + 1, ob.dial_tcp(target)),
        )
        .await
        .with_context(|| format!("detour '{}' TCP dial timeout for {target}", detour.tag))?
        .with_context(|| format!("detour '{}' TCP dial failed for {target}", detour.tag));
    }
    let stream = dial_tcp_with_opts(target, opts).await?;
    Ok(Box::new(stream) as ProxyStream)
}

/// Dials a UDP `PacketStream` through `opts.detour` with recursion depth protection.
pub async fn dial_udp_via_detour(
    target: &TargetAddr,
    opts: &DialOptions,
) -> Result<Box<dyn PacketStream>> {
    let Some(detour) = &opts.detour else {
        bail!("dial_udp_via_detour called without detour configured");
    };
    let depth = DETOUR_DEPTH.try_with(|d| *d).unwrap_or(0);
    if depth >= MAX_DETOUR_DEPTH {
        bail!(
            "detour chain exceeded maximum depth ({MAX_DETOUR_DEPTH}) at '{}'",
            detour.tag
        );
    }
    let ob = detour.resolve()?;
    tokio::time::timeout(
        opts.connect_timeout,
        DETOUR_DEPTH.scope(depth + 1, ob.dial_udp(target)),
    )
    .await
    .with_context(|| format!("detour '{}' UDP dial timeout for {target}", detour.tag))?
    .with_context(|| format!("detour '{}' UDP dial failed for {target}", detour.tag))
}

#[cfg(target_os = "linux")]
fn apply_tcp_silence_options(stream: &TcpStream, opts: &DialOptions) {
    use std::os::fd::AsRawFd;
    const LINUX_TCP_USER_TIMEOUT: libc::c_int = 18;
    let fd = stream.as_raw_fd();
    let one: libc::c_int = 1;

    let Some(silence) = opts.tcp_user_timeout.filter(|d| d.as_secs() > 0) else {
        // Default TCP keepalive for outbound connections in sing-box mode so half-dead
        // WAN/NAT links are reaped instead of sitting zombie until idle timeout.
        let idle: libc::c_int = 60;
        let intvl: libc::c_int = 15;
        let cnt: libc::c_int = 4;
        unsafe {
            let _ = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_KEEPALIVE,
                (&one as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            let _ = libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_KEEPIDLE,
                (&idle as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            let _ = libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_KEEPINTVL,
                (&intvl as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            let _ = libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_KEEPCNT,
                (&cnt as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        return;
    };
    let secs = silence.as_secs();
    let ms = secs.saturating_mul(1000).min(i32::MAX as u64) as libc::c_uint;
    let idle = (secs / 2).max(5).min(i32::MAX as u64) as libc::c_int;
    let intvl = (secs / 4).max(2).min(i32::MAX as u64) as libc::c_int;
    let cnt: libc::c_int = 3;
    unsafe {
        let _ = libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            LINUX_TCP_USER_TIMEOUT,
            (&ms as *const libc::c_uint).cast(),
            std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
        );
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_KEEPALIVE,
            (&one as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let _ = libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_KEEPIDLE,
            (&idle as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let _ = libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_KEEPINTVL,
            (&intvl as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let _ = libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_KEEPCNT,
            (&cnt as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
}

#[cfg(not(target_os = "linux"))]
fn apply_tcp_silence_options(_stream: &TcpStream, _opts: &DialOptions) {}

#[cfg(target_os = "linux")]
fn apply_tcp_fast_open(sock: &Socket, allow_tfo: bool) {
    if !allow_tfo {
        return;
    }
    use std::os::fd::AsRawFd;
    const LINUX_TCP_FASTOPEN_CONNECT: libc::c_int = 30;
    let one: libc::c_int = 1;
    // SAFETY: valid owned TCP socket fd with initialized c_int option value.
    // Gracefully ignored if kernel lacks TCP_FASTOPEN_CONNECT (e.g. Linux < 4.11).
    unsafe {
        let _ = libc::setsockopt(
            sock.as_raw_fd(),
            libc::IPPROTO_TCP,
            LINUX_TCP_FASTOPEN_CONNECT,
            (&one as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
}

#[cfg(not(target_os = "linux"))]
fn apply_tcp_fast_open(_sock: &Socket, _allow_tfo: bool) {}

async fn connect_one_tcp(
    sa: SocketAddr,
    opts: &DialOptions,
    allow_tfo: bool,
    attempt_timeout: Duration,
) -> Result<TcpStream> {
    let domain = if sa.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_nonblocking(true)?;
    apply_socket_options(&sock, opts)?;
    apply_tcp_fast_open(&sock, allow_tfo);
    let _ = sock.set_nodelay(true);

    let std_sock: std::net::TcpStream = sock.into();
    let tokio_sock = TcpSocket::from_std_stream(std_sock);
    let stream = tokio::time::timeout(attempt_timeout, tokio_sock.connect(sa))
        .await
        .with_context(|| format!("TCP connect timeout to {sa}"))?
        .with_context(|| format!("TCP connect failed to {sa}"))?;
    let _ = stream.set_nodelay(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let one: libc::c_int = 1;
        unsafe {
            let _ = libc::setsockopt(
                stream.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_QUICKACK,
                (&one as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
    // Apply TCP_USER_TIMEOUT + SO_KEEPALIVE only after ESTABLISHED (`stack.c:585-613`) so
    // `--silence < --timeout` cannot cut short the TCP SYN connect handshake.
    apply_tcp_silence_options(&stream, opts);
    Ok(stream)
}

/// Sizes a QUIC/tunnel UDP socket's kernel `SO_RCVBUF`/`SO_SNDBUF` to absorb burst packet
/// deliveries (`1 MiB` on 32-bit routers, `2 MiB` on 64-bit). Best-effort; kernel clamps to `rmem_max`/`wmem_max`.
pub(crate) fn tune_udp_sockbuf(sock: &std::net::UdpSocket) {
    #[cfg(target_pointer_width = "64")]
    const UDP_SOCKBUF_BYTES: usize = 2 * 1024 * 1024;
    #[cfg(not(target_pointer_width = "64"))]
    const UDP_SOCKBUF_BYTES: usize = 512 * 1024;
    let sr = socket2::SockRef::from(sock);
    let _ = sr.set_recv_buffer_size(UDP_SOCKBUF_BYTES);
    let _ = sr.set_send_buffer_size(UDP_SOCKBUF_BYTES);
}

pub fn bind_udp_with_opts(ipv6: bool, opts: &DialOptions) -> Result<UdpSocket> {
    let domain = if ipv6 { Domain::IPV6 } else { Domain::IPV4 };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_nonblocking(true)?;
    if ipv6 {
        let _ = sock.set_only_v6(true);
    }
    apply_socket_options(&sock, opts)?;
    let bind_addr: SocketAddr = if ipv6 {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    sock.bind(&bind_addr.into())?;
    let std_udp: std::net::UdpSocket = sock.into();
    Ok(UdpSocket::from_std(std_udp)?)
}

/// Resolves `target` and binds + connects a UDP socket trying each resolved address in order
/// (IPv4 preferred) so IPv4-only routers do not fail on AAAA-first DNS responses.
pub async fn connect_udp_with_fallback(
    target: &TargetAddr,
    opts: &DialOptions,
) -> Result<(UdpSocket, SocketAddr)> {
    let addrs = resolve_target_with_opts(target, opts).await?;
    let mut last_err = None;
    for sa in addrs {
        match bind_udp_with_opts(sa.is_ipv6(), opts) {
            Ok(sock) => match sock.connect(sa).await {
                Ok(()) => return Ok((sock, sa)),
                Err(e) => last_err = Some(e.into()),
            },
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("UDP connect failed for {target}")))
}

pub struct DirectOutbound {
    tag: String,
    opts: DialOptions,
}

impl DirectOutbound {
    pub fn new(tag: String, mut opts: DialOptions) -> Self {
        // Direct outbound carries arbitrary server-speaks-first protocols (SSH/SMTP/IMAP/MySQL);
        // never defer SYN via Linux TCP_FASTOPEN_CONNECT on raw direct sockets.
        opts.tcp_fast_open = false;
        Self { tag, opts }
    }
}

impl Outbound for DirectOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "Direct"
    }

    fn supports_udp(&self) -> bool {
        if let Some(detour) = &self.opts.detour {
            return detour.supports_udp();
        }
        true
    }

    fn udp_multiplexes_targets(&self) -> bool {
        if let Some(detour) = &self.opts.detour {
            return detour.udp_multiplexes_targets();
        }
        true
    }

    fn udp_families(&self) -> (bool, bool) {
        if let Some(detour) = &self.opts.detour {
            return detour.udp_families();
        }
        (true, true)
    }

    fn detour_tag(&self) -> Option<&str> {
        self.opts.detour_tag()
    }

    fn on_network_change(&self) {
        invalidate_resolv_conf_cache();
    }

    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
        Box::pin(async move { dial_tcp_stream(target, &self.opts).await })
    }

    fn dial_udp<'a>(
        &'a self,
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
        Box::pin(async move {
            if self.opts.detour.is_some() {
                return dial_udp_via_detour(target, &self.opts).await;
            }
            // Bind both IPv4 and IPv6 sockets when supported so a multiplexed DirectPacketStream
            // cleanly handles mixed IPv4, IPv6, and dual-stack domain UDP targets.
            let v4_res = bind_udp_with_opts(false, &self.opts);
            let v6_res = bind_udp_with_opts(true, &self.opts);
            let (v4, v6) = match target {
                TargetAddr::Ip(SocketAddr::V4(_)) => (Some(v4_res?), v6_res.ok()),
                TargetAddr::Ip(SocketAddr::V6(_)) => (v4_res.ok(), Some(v6_res?)),
                TargetAddr::Domain(_, _) => match (v4_res, v6_res) {
                    (Ok(s4), Ok(s6)) => (Some(s4), Some(s6)),
                    (Ok(s4), Err(_)) => (Some(s4), None),
                    (Err(_), Ok(s6)) => (None, Some(s6)),
                    (Err(e4), Err(_)) => return Err(e4),
                },
            };
            Ok(Box::new(DirectPacketStream {
                v4,
                v6,
                opts: self.opts.clone(),
                dns_cache: std::sync::Mutex::new(std::collections::HashMap::new()),
            }) as Box<dyn PacketStream>)
        })
    }
}

const DIRECT_UDP_DNS_CACHE_TTL: Duration = Duration::from_secs(5);
const DIRECT_UDP_DNS_CACHE_CAP: usize = 32;

struct DirectPacketStream {
    v4: Option<UdpSocket>,
    v6: Option<UdpSocket>,
    opts: DialOptions,
    dns_cache: std::sync::Mutex<
        std::collections::HashMap<(String, u16), (SocketAddr, std::time::Instant)>,
    >,
}

impl DirectPacketStream {
    fn lookup_cached_domain(&self, host: &str, port: u16) -> Option<SocketAddr> {
        let now = std::time::Instant::now();
        let g = self.dns_cache.lock().unwrap_or_else(|e| e.into_inner());
        let (sa, ts) = g.get(&(host.to_string(), port))?;
        if now.saturating_duration_since(*ts) < DIRECT_UDP_DNS_CACHE_TTL {
            Some(*sa)
        } else {
            None
        }
    }

    fn cache_domain(&self, host: &str, port: u16, sa: SocketAddr) {
        let now = std::time::Instant::now();
        let key = (host.to_string(), port);
        let mut g = self.dns_cache.lock().unwrap_or_else(|e| e.into_inner());
        if !g.contains_key(&key) && g.len() >= DIRECT_UDP_DNS_CACHE_CAP {
            g.retain(|_, (_, ts)| now.saturating_duration_since(*ts) < DIRECT_UDP_DNS_CACHE_TTL);
            if g.len() >= DIRECT_UDP_DNS_CACHE_CAP {
                let batch = (DIRECT_UDP_DNS_CACHE_CAP / 4).max(1).min(g.len());
                let mut order: Vec<(std::time::Instant, (String, u16))> =
                    g.iter().map(|(k, (_, ts))| (*ts, k.clone())).collect();
                order.select_nth_unstable_by_key(batch - 1, |(ts, _)| *ts);
                for (_, k) in order.into_iter().take(batch) {
                    g.remove(&k);
                }
            }
        }
        g.insert(key, (sa, now));
    }

    fn evict_cached_domain(&self, host: &str, port: u16) {
        let mut g = self.dns_cache.lock().unwrap_or_else(|e| e.into_inner());
        g.remove(&(host.to_string(), port));
    }

    fn try_send_ip(&self, data: &[u8], sa: SocketAddr) -> io::Result<usize> {
        let sock = match sa {
            SocketAddr::V4(_) => self.v4.as_ref().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "IPv4 direct UDP socket unavailable",
                )
            })?,
            SocketAddr::V6(_) => self.v6.as_ref().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "IPv6 direct UDP socket unavailable",
                )
            })?,
        };
        sock.try_send_to(data, sa)
    }
}

impl PacketStream for DirectPacketStream {
    fn addr_families(&self) -> (bool, bool) {
        (self.v4.is_some(), self.v6.is_some())
    }

    fn try_send_to(&self, data: &[u8], target: &TargetAddr) -> Option<io::Result<usize>> {
        match target {
            TargetAddr::Ip(sa) => match self.try_send_ip(data, *sa) {
                Ok(n) => Some(Ok(n)),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    None
                }
                Err(e) => Some(Err(e)),
            },
            TargetAddr::Domain(host, port) => {
                let sa = self.lookup_cached_domain(host, *port)?;
                match self.try_send_ip(data, sa) {
                    Ok(n) => Some(Ok(n)),
                    Err(e) => {
                        if !matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) {
                            self.evict_cached_domain(host, *port);
                        }
                        None
                    }
                }
            }
        }
    }

    fn try_recv_from(&self, buf: &mut [u8]) -> io::Result<Option<(usize, TargetAddr)>> {
        if let Some(s4) = self.v4.as_ref() {
            match s4.try_recv_from(buf) {
                Ok((n, sa)) => return Ok(Some((n, TargetAddr::Ip(sa)))),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(e) => return Err(e),
            }
        }
        if let Some(s6) = self.v6.as_ref() {
            match s6.try_recv_from(buf) {
                Ok((n, sa)) => return Ok(Some((n, TargetAddr::Ip(sa)))),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(None)
    }

    fn send_to<'a>(
        &'a self,
        data: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            match target {
                TargetAddr::Ip(sa @ SocketAddr::V4(_)) => {
                    let sock = self.v4.as_ref().ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::AddrNotAvailable,
                            "IPv4 direct UDP socket unavailable",
                        )
                    })?;
                    sock.send_to(data, *sa).await
                }
                TargetAddr::Ip(sa @ SocketAddr::V6(_)) => {
                    let sock = self.v6.as_ref().ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::AddrNotAvailable,
                            "IPv6 direct UDP socket unavailable",
                        )
                    })?;
                    sock.send_to(data, *sa).await
                }
                TargetAddr::Domain(host, port) => {
                    if let Some(cached) = self.lookup_cached_domain(host, *port) {
                        let sock_opt = match cached {
                            SocketAddr::V4(_) => self.v4.as_ref(),
                            SocketAddr::V6(_) => self.v6.as_ref(),
                        };
                        if let Some(sock) = sock_opt
                            && let Ok(n) = sock.send_to(data, cached).await
                        {
                            return Ok(n);
                        }
                        self.evict_cached_domain(host, *port);
                    }
                    let addrs = resolve_target_with_opts(target, &self.opts)
                        .await
                        .map_err(|e| io::Error::new(io::ErrorKind::AddrNotAvailable, e))?;
                    let mut last_err: Option<io::Error> = None;
                    for sa in addrs {
                        let sock_opt = match sa {
                            SocketAddr::V4(_) => self.v4.as_ref(),
                            SocketAddr::V6(_) => self.v6.as_ref(),
                        };
                        if let Some(sock) = sock_opt {
                            match sock.send_to(data, sa).await {
                                Ok(n) => {
                                    self.cache_domain(host, *port, sa);
                                    return Ok(n);
                                }
                                Err(e) => last_err = Some(e),
                            }
                        }
                    }
                    Err(last_err.unwrap_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::AddrNotAvailable,
                            "no matching address family in DNS response",
                        )
                    }))
                }
            }
        })
    }

    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, TargetAddr)>> {
        Box::pin(async move {
            match (self.v4.as_ref(), self.v6.as_ref()) {
                (Some(s4), Some(s6)) => loop {
                    tokio::select! {
                        res = s4.readable() => {
                            res?;
                            match s4.try_recv_from(buf) {
                                Ok((n, sa)) => return Ok((n, TargetAddr::Ip(sa))),
                                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                                Err(e) => return Err(e),
                            }
                        }
                        res = s6.readable() => {
                            res?;
                            match s6.try_recv_from(buf) {
                                Ok((n, sa)) => return Ok((n, TargetAddr::Ip(sa))),
                                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                                Err(e) => return Err(e),
                            }
                        }
                    }
                },
                (Some(s), None) | (None, Some(s)) => {
                    let (n, sa) = s.recv_from(buf).await?;
                    Ok((n, TargetAddr::Ip(sa)))
                }
                (None, None) => Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "no direct UDP sockets bound",
                )),
            }
        })
    }
}

/// Parses a Go/sing-box duration string (`"10s"`, `"1.5s"`, `"500ms"`, `"250us"`, `"24h"`, `"1m30s"`, `"5"`).
pub fn parse_go_duration_strict(raw: &str, field: &str) -> Result<Duration> {
    let mut s = raw.trim();
    if s.is_empty() {
        bail!("{field}: empty duration");
    }
    if s.starts_with('-') {
        bail!("{field}: negative duration '{raw}' is not allowed");
    }
    if let Some(stripped) = s.strip_prefix('+') {
        s = stripped;
        if s.is_empty() {
            bail!("{field}: invalid duration '{raw}'");
        }
    }
    if s.bytes().all(|b| b.is_ascii_digit()) {
        let secs: u64 = s
            .parse()
            .map_err(|_| anyhow::anyhow!("{field}: duration overflow in '{raw}'"))?;
        return Ok(Duration::from_secs(secs));
    }

    let mut total_ns: u128 = 0;
    let mut rest = s;
    while !rest.is_empty() {
        let mut idx = 0usize;
        let bytes = rest.as_bytes();
        let mut int_val: u128 = 0;
        let mut saw_int = false;
        while idx < bytes.len() && bytes[idx].is_ascii_digit() {
            saw_int = true;
            int_val = int_val
                .checked_mul(10)
                .and_then(|v| v.checked_add((bytes[idx] - b'0') as u128))
                .ok_or_else(|| anyhow::anyhow!("{field}: duration overflow in '{raw}'"))?;
            idx += 1;
        }
        let mut frac_val: u128 = 0;
        let mut frac_scale: u128 = 1;
        let mut saw_frac = false;
        if idx < bytes.len() && bytes[idx] == b'.' {
            idx += 1;
            let mut frac_digits = 0u32;
            while idx < bytes.len() && bytes[idx].is_ascii_digit() {
                saw_frac = true;
                if frac_digits < 9 {
                    frac_val = frac_val * 10 + (bytes[idx] - b'0') as u128;
                    frac_scale *= 10;
                    frac_digits += 1;
                }
                idx += 1;
            }
            if idx < bytes.len() && bytes[idx] == b'.' {
                bail!("{field}: invalid duration '{raw}'");
            }
        }
        if !saw_int && !saw_frac {
            bail!("{field}: invalid duration '{raw}'");
        }
        rest = &rest[idx..];
        let unit_end = rest
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(rest.len());
        let unit = &rest[..unit_end];
        rest = &rest[unit_end..];
        let unit_ns: u128 = match unit {
            "ns" => 1,
            "us" | "\u{00b5}s" | "\u{03bc}s" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60_000_000_000,
            "h" => 3_600_000_000_000,
            "d" => 86_400_000_000_000,
            other => bail!("{field}: unsupported duration unit '{other}' in '{raw}'"),
        };
        let int_ns = int_val
            .checked_mul(unit_ns)
            .ok_or_else(|| anyhow::anyhow!("{field}: duration overflow in '{raw}'"))?;
        let frac_ns = if frac_scale > 1 {
            frac_val
                .checked_mul(unit_ns)
                .map(|v| v / frac_scale)
                .ok_or_else(|| anyhow::anyhow!("{field}: duration overflow in '{raw}'"))?
        } else {
            0
        };
        total_ns = total_ns
            .checked_add(int_ns)
            .and_then(|v| v.checked_add(frac_ns))
            .ok_or_else(|| anyhow::anyhow!("{field}: duration overflow in '{raw}'"))?;
    }
    let secs = u64::try_from(total_ns / 1_000_000_000)
        .map_err(|_| anyhow::anyhow!("{field}: duration overflow in '{raw}'"))?;
    let subsec_ns = (total_ns % 1_000_000_000) as u32;
    Ok(Duration::new(secs, subsec_ns))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::RwLock;

    struct FailingResolver;

    impl awgm_proto::traits::DomainResolver for FailingResolver {
        fn resolve_host<'a>(
            &'a self,
            host: &'a str,
            _server_tag: Option<&'a str>,
            _strategy: Option<&'a str>,
        ) -> BoxFuture<'a, Result<Vec<IpAddr>>> {
            Box::pin(async move { bail!("simulated NXDOMAIN for {host}") })
        }
    }

    #[tokio::test]
    async fn direct_packet_stream_maps_domain_dns_failure_to_addr_not_available() {
        let resolver_slot: DomainResolverSlot =
            Arc::new(RwLock::new(Some(Arc::new(FailingResolver))));
        let opts = DialOptions {
            domain_resolver: Some(resolver_slot),
            ..DialOptions::default()
        };
        let ob = DirectOutbound::new("direct".to_string(), opts);
        let init_dst = TargetAddr::Ip("127.0.0.1:53".parse().unwrap());
        let ps = ob.dial_udp(&init_dst).await.unwrap();
        let bad_dom = TargetAddr::Domain("nonexistent.invalid".to_string(), 53);
        let err = ps.send_to(b"q", &bad_dom).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AddrNotAvailable);
    }

    #[test]
    fn parse_udp_dns_ips_caps_answer_count() {
        // Synthesize a valid DNS response (with matching Question) containing 30 distinct A records.
        let query = build_udp_dns_query(0x1234, "many.example", 1).unwrap();
        let mut pkt = query.clone();
        pkt[2..4].copy_from_slice(&0x8180u16.to_be_bytes()); // flags: response, NOERROR
        pkt[6..8].copy_from_slice(&30u16.to_be_bytes()); // ancount = 30
        for i in 1u8..=30u8 {
            pkt.push(0); // root name
            pkt.extend_from_slice(&1u16.to_be_bytes()); // A
            pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
            pkt.extend_from_slice(&60u32.to_be_bytes()); // ttl
            pkt.extend_from_slice(&4u16.to_be_bytes()); // rdlen
            pkt.extend_from_slice(&[93, 184, 216, i]);
        }
        let (rcode, ips) = validate_and_parse_udp_dns_reply(&query, &pkt, 1).unwrap();
        assert_eq!(rcode, 0);
        assert_eq!(ips.len(), MAX_RESOLVED_DNS_IPS);
    }

    #[test]
    fn per_attempt_tcp_timeout_splits_evenly_without_starving_later_ips() {
        // 3 IPs over 9s -> 3s each (3rd IP still gets 3s, never starved)
        let mut rem = Duration::from_secs(9);
        let t0 = per_attempt_tcp_timeout(rem, 3);
        assert_eq!(t0, Duration::from_secs(3));
        rem -= t0;
        let t1 = per_attempt_tcp_timeout(rem, 2);
        assert_eq!(t1, Duration::from_secs(3));
        rem -= t1;
        let t2 = per_attempt_tcp_timeout(rem, 1);
        assert_eq!(t2, Duration::from_secs(3));

        // Short connect_timeout (1.5s) with 2 IPs -> 750ms each (2nd IP never starved)
        let short0 = per_attempt_tcp_timeout(Duration::from_millis(1500), 2);
        assert_eq!(short0, Duration::from_millis(750));
        let short1 = per_attempt_tcp_timeout(Duration::from_millis(750), 1);
        assert_eq!(short1, Duration::from_millis(750));
    }

    struct StaticListResolver(Vec<IpAddr>);

    impl awgm_proto::traits::DomainResolver for StaticListResolver {
        fn resolve_host<'a>(
            &'a self,
            _host: &'a str,
            _server_tag: Option<&'a str>,
            _strategy: Option<&'a str>,
        ) -> BoxFuture<'a, Result<Vec<IpAddr>>> {
            let ips = self.0.clone();
            Box::pin(async move { Ok(ips) })
        }
    }

    #[tokio::test]
    async fn dial_tcp_with_opts_reaches_third_ip_within_short_timeout() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accept_task = tokio::spawn(async move {
            let (_s, _) = listener.accept().await.unwrap();
        });

        // Two RFC 5737 blackhole / unreachable IPs ahead of working 127.0.0.1.
        let ips = vec![
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        ];
        let resolver_slot: DomainResolverSlot =
            Arc::new(RwLock::new(Some(Arc::new(StaticListResolver(ips)))));
        let opts = DialOptions {
            connect_timeout: Duration::from_millis(1200),
            domain_resolver: Some(resolver_slot),
            ..DialOptions::default()
        };
        let target = TargetAddr::Domain("multi.example.invalid".to_string(), port);
        let stream = tokio::time::timeout(
            Duration::from_millis(1800),
            dial_tcp_with_opts(&target, &opts),
        )
        .await
        .expect("overall dial_tcp_with_opts must complete within shared connect_timeout budget")
        .expect("3rd IP must still be attempted within 1200ms connect_timeout");
        assert_eq!(
            stream.peer_addr().unwrap().ip(),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
        accept_task.await.unwrap();
    }

    #[test]
    fn cap_resolved_addrs_preserves_secondary_ip_family() {
        // 16 preferred IPv6 + 2 fallback IPv4 -> must retain both IPv4 addresses and keep order.
        let mut addrs: Vec<SocketAddr> = (1u16..=16)
            .map(|i| {
                SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, i)),
                    443,
                )
            })
            .collect();
        let v4_a: SocketAddr = "93.184.216.34:443".parse().unwrap();
        let v4_b: SocketAddr = "93.184.216.35:443".parse().unwrap();
        addrs.push(v4_a);
        addrs.push(v4_b);

        cap_resolved_addrs(&mut addrs, MAX_RESOLVED_DNS_IPS);
        assert_eq!(addrs.len(), MAX_RESOLVED_DNS_IPS);
        assert!(addrs[..14].iter().all(SocketAddr::is_ipv6));
        assert_eq!(addrs[14], v4_a);
        assert_eq!(addrs[15], v4_b);

        // 16 preferred IPv4 + 16 fallback IPv6 -> 8 of each, preferred family first.
        let mut balanced: Vec<SocketAddr> = (1u8..=16)
            .map(|i| SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, i)), 443))
            .collect();
        balanced.extend((1u16..=16).map(|i| {
            SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, i)),
                443,
            )
        }));
        cap_resolved_addrs(&mut balanced, MAX_RESOLVED_DNS_IPS);
        assert_eq!(balanced.len(), MAX_RESOLVED_DNS_IPS);
        assert!(balanced[..8].iter().all(SocketAddr::is_ipv4));
        assert!(balanced[8..].iter().all(SocketAddr::is_ipv6));
    }

    #[tokio::test]
    async fn direct_packet_stream_try_send_to_domain_evicts_stale_and_falls_back_to_async() {
        let s4 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ps = DirectPacketStream {
            v4: Some(s4),
            v6: None,
            opts: DialOptions::default(),
            dns_cache: std::sync::Mutex::new(std::collections::HashMap::new()),
        };
        // Cache an IPv6 address on a v4-only stream -> try_send_ip fails with AddrNotAvailable;
        // try_send_to must evict the stale entry and return None so async send_to can re-resolve.
        let v6_sa: SocketAddr = "[2001:db8::1]:53".parse().unwrap();
        ps.cache_domain("stale.example", 53, v6_sa);
        assert_eq!(ps.lookup_cached_domain("stale.example", 53), Some(v6_sa));
        let dom = TargetAddr::Domain("stale.example".to_string(), 53);
        assert!(ps.try_send_to(b"hi", &dom).is_none());
        assert_eq!(ps.lookup_cached_domain("stale.example", 53), None);
    }

    #[test]
    fn direct_udp_dns_reply_validates_question_opcode_and_tc() {
        let query = build_udp_dns_query(0x4242, "example.com", 1).unwrap();
        let make_reply = |q_name: &str, flags_hi: u8, qd: u16| {
            let mut q = build_udp_dns_query(0x4242, q_name, 1).unwrap();
            q[2] = flags_hi;
            q[3] = 0x80; // RA=1, RCODE=0
            q[4..6].copy_from_slice(&qd.to_be_bytes());
            q[6..8].copy_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
            // Pointer to name at offset 12, A/IN, TTL=60, RDLEN=4, 93.184.216.34
            q.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34]);
            q
        };
        // Case-insensitive matching QNAME succeeds.
        let ok = make_reply("ExAmPlE.CoM", 0x81, 1);
        assert_eq!(
            validate_and_parse_udp_dns_reply(&query, &ok, 1),
            Some((0, vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]))
        );
        // Mismatched QNAME rejected.
        let bad_q = make_reply("evil.com", 0x81, 1);
        assert_eq!(validate_and_parse_udp_dns_reply(&query, &bad_q, 1), None);
        // Truncated (TC=1) rejected.
        let tc = make_reply("example.com", 0x83, 1);
        assert_eq!(validate_and_parse_udp_dns_reply(&query, &tc, 1), None);
        // Non-zero OPCODE rejected.
        let bad_op = make_reply("example.com", 0x89, 1);
        assert_eq!(validate_and_parse_udp_dns_reply(&query, &bad_op, 1), None);
        // QDCOUNT=0 with RCODE=0 rejected.
        let qd0 = make_reply("example.com", 0x81, 0);
        assert_eq!(validate_and_parse_udp_dns_reply(&query, &qd0, 1), None);
    }
}
