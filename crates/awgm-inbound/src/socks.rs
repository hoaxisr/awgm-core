use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use portable_atomic::AtomicU64;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, mpsc};

use awgm_proto::config::{InboundConfig, InboundUser};
use awgm_proto::{Network, TargetAddr};
use awgm_router::{MatchContext, RouteAction};

use crate::relay::{
    InboundRuntime, canonicalize_inbound_target, normalize_sockaddr, parse_listen_addr, relay_tcp,
};

const SOCKS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(target_pointer_width = "32")]
const MAX_SOCKS_TCP_CONNS: usize = 256;
#[cfg(not(target_pointer_width = "32"))]
const MAX_SOCKS_TCP_CONNS: usize = 2048;
#[cfg(target_pointer_width = "32")]
const MAX_SOCKS_UDP_ASSOCS: usize = 32;
#[cfg(not(target_pointer_width = "32"))]
const MAX_SOCKS_UDP_ASSOCS: usize = 128;
#[cfg(target_pointer_width = "32")]
const MAX_UDP_ASSOC_UPSTREAMS: usize = 16;
#[cfg(not(target_pointer_width = "32"))]
const MAX_UDP_ASSOC_UPSTREAMS: usize = 64;
#[cfg(target_pointer_width = "32")]
const SOCKS_UDP_CHAN_CAP: usize = 8;
#[cfg(not(target_pointer_width = "32"))]
const SOCKS_UDP_CHAN_CAP: usize = 32;
#[cfg(target_pointer_width = "32")]
const SOCKS_UDP_BUF_SIZE: usize = 4096;
#[cfg(not(target_pointer_width = "32"))]
const SOCKS_UDP_BUF_SIZE: usize = 8192;
#[cfg(target_pointer_width = "32")]
const MAX_SOCKS_UDP_GLOBAL_UPSTREAMS: usize = 128;
#[cfg(not(target_pointer_width = "32"))]
const MAX_SOCKS_UDP_GLOBAL_UPSTREAMS: usize = 512;
#[cfg(target_pointer_width = "32")]
const MAX_SOCKS_DNS_TASKS: usize = 32;
#[cfg(not(target_pointer_width = "32"))]
const MAX_SOCKS_DNS_TASKS: usize = 64;
const SOCKS_UDP_DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const SOCKS_UDP_SEND_TIMEOUT: Duration = Duration::from_secs(10);
const SOCKS_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

static SOCKS_UDP_ASSOC_SEM: OnceLock<Arc<Semaphore>> = OnceLock::new();
static SOCKS_UDP_UPSTREAM_SEM: OnceLock<Arc<Semaphore>> = OnceLock::new();
static SOCKS_DNS_TASK_SEM: OnceLock<Arc<Semaphore>> = OnceLock::new();

fn has_dynamic_selector_in_udp_path(
    root_tag: &str,
    outbounds: &awgm_outbound::OutboundRegistry,
) -> bool {
    let mut visited = HashSet::new();
    let mut stack = vec![root_tag.to_string()];
    while let Some(tag) = stack.pop() {
        if visited.len() >= 64 {
            return true;
        }
        if !visited.insert(tag.clone()) {
            continue;
        }
        let Some(ob) = outbounds.get(&tag) else {
            return true;
        };
        if ob.kind() == "Selector" {
            return true;
        }
        if let Some(members) = ob.all_members() {
            for m in members {
                if !visited.contains(&m) {
                    stack.push(m);
                }
            }
        } else if ob.kind().eq_ignore_ascii_case("direct")
            && let Some(detour) = ob.detour_tag()
            && !visited.contains(detour)
        {
            stack.push(detour.to_string());
        }
    }
    false
}

/// Resolve the concrete outbound to dial for a SOCKS5 UDP associate packet and whether its
/// `PacketStream` can safely be shared across multiple destinations (`can_mux`).
///
/// Unwraps top-level `Selector` groups to pin the chosen member before inspecting
/// `udp_multiplexes_targets()` and dialing, preventing a TOCTOU race where a concurrent Clash API
/// switch swaps a multiplexing member for a single-target one. Does not unwrap
/// `URLTest`/`Fallback` (preserving failover) or `detour` chains, and fails closed (`can_mux =
/// false`) if any nested `Selector` is reachable (including via `Direct` detours) or if the
/// currently selected primary leaf does not support UDP.
fn resolve_socks_udp_mux_policy(
    outbound_tag: &str,
    outbounds: &awgm_outbound::OutboundRegistry,
) -> Option<(awgm_proto::OutboundRef, String, String, bool)> {
    let mut dial_ob = outbounds.get(outbound_tag)?;
    let mut resolved_tag = outbound_tag.to_string();
    let mut seen_sel = HashSet::new();
    seen_sel.insert(resolved_tag.clone());
    for _ in 0..8 {
        if dial_ob.kind() != "Selector" {
            break;
        }
        let Some(next) = dial_ob.selected() else {
            break;
        };
        if !seen_sel.insert(next.clone()) {
            break;
        }
        let Some(next_ob) = outbounds.get(&next) else {
            break;
        };
        resolved_tag = next;
        dial_ob = next_ob;
    }

    let mut selected_ob = Arc::clone(&dial_ob);
    let mut seen_grp = HashSet::new();
    seen_grp.insert(resolved_tag.clone());
    for _ in 0..8 {
        let next = if let Some(sel) = selected_ob.selected() {
            sel
        } else if selected_ob.kind().eq_ignore_ascii_case("direct")
            && let Some(detour) = selected_ob.detour_tag()
        {
            detour.to_string()
        } else {
            break;
        };
        if !seen_grp.insert(next.clone()) {
            break;
        }
        let Some(next_ob) = outbounds.get(&next) else {
            break;
        };
        selected_ob = next_ob;
    }

    let chain = outbounds.resolve_chain(&resolved_tag);
    let leaf_tag = chain
        .last()
        .cloned()
        .unwrap_or_else(|| resolved_tag.clone());
    let selected_has_unresolved_direct_detour =
        selected_ob.kind().eq_ignore_ascii_case("direct") && selected_ob.detour_tag().is_some();
    let can_mux = dial_ob.kind() != "Selector"
        && selected_ob.selected().is_none()
        && !selected_has_unresolved_direct_detour
        && selected_ob.supports_udp()
        && dial_ob.supports_udp()
        && dial_ob.udp_multiplexes_targets()
        && !has_dynamic_selector_in_udp_path(&resolved_tag, outbounds);
    Some((dial_ob, resolved_tag, leaf_tag, can_mux))
}

fn socks_udp_assoc_sem() -> &'static Arc<Semaphore> {
    SOCKS_UDP_ASSOC_SEM.get_or_init(|| Arc::new(Semaphore::new(MAX_SOCKS_UDP_ASSOCS)))
}

fn socks_udp_upstream_sem() -> &'static Arc<Semaphore> {
    SOCKS_UDP_UPSTREAM_SEM.get_or_init(|| Arc::new(Semaphore::new(MAX_SOCKS_UDP_GLOBAL_UPSTREAMS)))
}

fn socks_dns_task_sem() -> &'static Arc<Semaphore> {
    SOCKS_DNS_TASK_SEM.get_or_init(|| Arc::new(Semaphore::new(MAX_SOCKS_DNS_TASKS)))
}

pub async fn run_socks_inbound(cfg: InboundConfig, rt: Arc<InboundRuntime>) -> Result<()> {
    let host = cfg.listen.as_deref().unwrap_or("127.0.0.1");
    let port = cfg
        .listen_port
        .ok_or_else(|| anyhow::anyhow!("socks inbound '{}' missing listen_port", cfg.tag))?;
    let bind_addr = parse_listen_addr(host, port)?;

    let listener = TcpListener::bind(bind_addr)
        .await
        .with_context(|| format!("bind socks inbound {} on {}", cfg.tag, bind_addr))?;
    serve_socks_listener(listener, cfg, rt).await
}

pub async fn serve_socks_listener(
    listener: TcpListener,
    cfg: InboundConfig,
    rt: Arc<InboundRuntime>,
) -> Result<()> {
    let bind_addr = listener.local_addr()?;
    log::info!("SOCKS5 inbound '{}' listening on {}", cfg.tag, bind_addr);

    let cfg = Arc::new(cfg);
    let conn_sem = Arc::new(Semaphore::new(MAX_SOCKS_TCP_CONNS));
    let mut conn_tasks: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();
    loop {
        let accepted = tokio::select! {
            Some(_) = conn_tasks.join_next(), if !conn_tasks.is_empty() => {
                while conn_tasks.try_join_next().is_some() {}
                continue;
            }
            res = listener.accept() => res,
        };
        let (stream, peer) = match accepted {
            Ok(v) => v,
            Err(e) => match e.kind() {
                io::ErrorKind::Interrupted
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::ConnectionReset => continue,
                _ => {
                    log::warn!("socks5 '{}' accept error: {e}", cfg.tag);
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
        };
        while conn_tasks.try_join_next().is_some() {}
        let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let peer = normalize_sockaddr(peer);
        crate::tune_accepted_tcp(&stream);
        let cfg_c = Arc::clone(&cfg);
        let rt_c = Arc::clone(&rt);
        conn_tasks.spawn(async move {
            let _permit = permit;
            if let Err(e) = handle_socks5_stream(stream, peer, &cfg_c, rt_c, false).await {
                log::debug!("socks5 {} error: {e:#}", peer);
            }
        });
    }
}

pub async fn handle_socks5_stream(
    mut stream: TcpStream,
    peer: SocketAddr,
    cfg: &InboundConfig,
    rt: Arc<InboundRuntime>,
    version_already_read: bool,
) -> Result<()> {
    // L4: Bound the entire SOCKS5 greeting/auth/request handshake by timeout.
    let (cmd, target) = tokio::time::timeout(SOCKS_HANDSHAKE_TIMEOUT, async {
        if !version_already_read {
            let ver = stream.read_u8().await?;
            if ver != 0x05 {
                bail!("unsupported socks version {ver}");
            }
        }
        let nmethods = stream.read_u8().await? as usize;
        let mut methods_buf = [0u8; 255];
        let methods = &mut methods_buf[..nmethods];
        stream.read_exact(methods).await?;

        let need_auth = !cfg.users.is_empty();
        if need_auth {
            if !methods.contains(&0x02) {
                stream.write_all(&[0x05, 0xFF]).await?;
                bail!("socks5 client does not support username/password auth");
            }
            stream.write_all(&[0x05, 0x02]).await?;
            verify_socks5_auth(&mut stream, &cfg.users).await?;
        } else {
            if !methods.contains(&0x00) {
                stream.write_all(&[0x05, 0xFF]).await?;
                bail!("socks5 client does not support no-auth");
            }
            stream.write_all(&[0x05, 0x00]).await?;
        }

        let mut hdr = [0u8; 3];
        stream.read_exact(&mut hdr).await?;
        if hdr[0] != 0x05 {
            bail!("invalid socks5 request version {}", hdr[0]);
        }
        let cmd = hdr[1];
        let raw_target = TargetAddr::decode_socks5_async(&mut stream).await?;
        let target = canonicalize_inbound_target(raw_target)?;
        Ok::<(u8, TargetAddr), anyhow::Error>((cmd, target))
    })
    .await
    .context("socks5 handshake timeout")??;

    match cmd {
        0x01 => {
            if target.port() == 0 {
                let _ = stream
                    .write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                bail!("socks5 CONNECT target port cannot be 0");
            }
            let sniff_enabled =
                cfg.sniff || rt.router.sniff_config(&cfg.tag, Network::Tcp).is_some();
            let decision = rt.router.route_peek(&MatchContext {
                inbound: cfg.tag.clone(),
                network: Network::Tcp,
                source_ip: Some(peer.ip()),
                target: target.clone(),
                protocol: None,
                sniffed_domain: None,
            });
            if decision.action == RouteAction::Reject
                && !(target.domain().is_none() && decision.needs_sniff && sniff_enabled)
            {
                let _ = stream
                    .write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                return Ok(());
            }
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            relay_tcp(
                rt,
                &cfg.tag,
                "socks",
                peer,
                stream,
                target,
                None,
                cfg.sniff,
                cfg.sniff_override_destination,
            )
            .await
        }
        0x03 => handle_socks5_udp_associate(stream, peer, cfg, rt).await,
        other => {
            let _ = stream
                .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            bail!("unsupported socks5 command {other:#x}");
        }
    }
}

async fn verify_socks5_auth(stream: &mut TcpStream, users: &[InboundUser]) -> Result<()> {
    let ver = stream.read_u8().await?;
    if ver != 0x01 {
        bail!("unsupported socks5 auth subnegotiation version {ver}");
    }
    let ulen = stream.read_u8().await? as usize;
    let mut ubuf = [0u8; 255];
    stream.read_exact(&mut ubuf[..ulen]).await?;
    struct WipeArray<const N: usize>([u8; N]);
    impl<const N: usize> Drop for WipeArray<N> {
        fn drop(&mut self) {
            for b in &mut self.0 {
                // SAFETY: `b` is a valid, aligned `&mut u8` into live stack storage.
                unsafe { std::ptr::write_volatile(b, 0) };
            }
            std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        }
    }
    let plen = stream.read_u8().await? as usize;
    let mut pbuf = WipeArray([0u8; 255]);
    stream.read_exact(&mut pbuf.0[..plen]).await?;

    let ok = users.iter().any(|u| {
        let eu = u.username.as_bytes();
        let ep = u.password.as_bytes();
        ulen == eu.len()
            && plen == ep.len()
            && bool::from(ubuf[..ulen].ct_eq(eu) & pbuf.0[..plen].ct_eq(ep))
    });
    if ok {
        stream.write_all(&[0x01, 0x00]).await?;
        Ok(())
    } else {
        let _ = stream.write_all(&[0x01, 0x01]).await;
        bail!("socks5 auth rejected");
    }
}

type SharedUpstreamPermit = Arc<StdMutex<Option<tokio::sync::OwnedSemaphorePermit>>>;

struct UpstreamPermitDropGuard(SharedUpstreamPermit);
impl Drop for UpstreamPermitDropGuard {
    fn drop(&mut self) {
        let _ = self.0.lock().unwrap_or_else(|e| e.into_inner()).take();
    }
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct UdpUpstreamEntry {
    tx: mpsc::Sender<(Vec<u8>, TargetAddr)>,
    task: AbortOnDrop,
    permit: SharedUpstreamPermit,
    last_used: Instant,
}

impl Drop for UdpUpstreamEntry {
    fn drop(&mut self) {
        // Synchronously release any unclaimed global semaphore permit on drop so eviction or
        // association teardown does not wait for asynchronous `JoinHandle::abort()` unwinding.
        let _ = self.permit.lock().unwrap_or_else(|e| e.into_inner()).take();
    }
}

/// Attempts to enqueue a datagram on an existing SOCKS5 UDP upstream session.
/// Returns `true` if handled (enqueued, or dropped on transient `TrySendError::Full` backpressure
/// while keeping the live session), or `false` if the entry was missing/dead (`Closed` or
/// finished task) and evicted from `upstreams`.
fn try_dispatch_socks_udp_upstream(
    upstreams: &mut HashMap<String, UdpUpstreamEntry>,
    key: &str,
    payload: &[u8],
    dial_target: &TargetAddr,
    now: Instant,
) -> bool {
    let Some(existing) = upstreams.get_mut(key) else {
        return false;
    };
    if !existing.task.0.is_finished() {
        existing.last_used = now;
        if !matches!(
            existing
                .tx
                .try_send((payload.to_vec(), dial_target.clone())),
            Err(mpsc::error::TrySendError::Closed(_))
        ) {
            return true;
        }
    }
    upstreams.remove(key);
    false
}

/// Ensures room for a new SOCKS5 UDP upstream session by reaping finished tasks first before
/// falling back to batched oldest-used live LRU eviction (amortizing scans on larger caps while
/// preserving single-entry eviction on tiny caps like 2).
fn make_room_for_socks_udp_upstream(upstreams: &mut HashMap<String, UdpUpstreamEntry>, cap: usize) {
    if upstreams.len() >= cap {
        upstreams.retain(|_, v| !v.task.0.is_finished());
    }
    if upstreams.len() >= cap && !upstreams.is_empty() {
        let batch = (cap / 8).max(1).min(upstreams.len());
        let mut order: Vec<(Instant, String)> = upstreams
            .iter()
            .map(|(k, v)| (v.last_used, k.clone()))
            .collect();
        order.select_nth_unstable_by_key(batch - 1, |(ts, _)| *ts);
        for (_, k) in order.into_iter().take(batch) {
            upstreams.remove(&k);
        }
    }
}

/// Acquires a global SOCKS5 UDP upstream semaphore permit while keeping this association within
/// `local_cap`. When the global semaphore is saturated, reaps finished local tasks and, if still
/// saturated, evicts the oldest live local upstream(s) (even when `0 < upstreams.len() < local_cap`)
/// and synchronously hands off the reclaimed permit to the replacement flow without racing
/// asynchronous `JoinHandle::abort()` unwinding.
fn acquire_or_evict_socks_udp_permit(
    upstreams: &mut HashMap<String, UdpUpstreamEntry>,
    sem: &Arc<Semaphore>,
    local_cap: usize,
) -> Option<tokio::sync::OwnedSemaphorePermit> {
    if let Ok(permit) = Arc::clone(sem).try_acquire_owned() {
        make_room_for_socks_udp_upstream(upstreams, local_cap);
        return Some(permit);
    }

    upstreams.retain(|_, v| !v.task.0.is_finished());
    if let Ok(permit) = Arc::clone(sem).try_acquire_owned() {
        make_room_for_socks_udp_upstream(upstreams, local_cap);
        return Some(permit);
    }

    let mut reclaimed: Option<tokio::sync::OwnedSemaphorePermit> = None;
    if !upstreams.is_empty() {
        let evict_count = if local_cap > 0 && upstreams.len() >= local_cap {
            (local_cap / 8).max(1).min(upstreams.len())
        } else {
            1
        };
        let mut order: Vec<(Instant, String)> = upstreams
            .iter()
            .map(|(k, v)| (v.last_used, k.clone()))
            .collect();
        order.select_nth_unstable_by_key(evict_count - 1, |(ts, _)| *ts);
        for (_, k) in order.into_iter().take(evict_count) {
            if let Some(entry) = upstreams.remove(&k)
                && reclaimed.is_none()
            {
                reclaimed = entry
                    .permit
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .take();
            }
        }
    }
    reclaimed.or_else(|| Arc::clone(sem).try_acquire_owned().ok())
}

async fn handle_socks5_udp_associate(
    mut tcp_ctrl: TcpStream,
    peer: SocketAddr,
    cfg: &InboundConfig,
    rt: Arc<InboundRuntime>,
) -> Result<()> {
    let Ok(_assoc_permit) = Arc::clone(socks_udp_assoc_sem()).try_acquire_owned() else {
        let _ = tcp_ctrl
            .write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        bail!("SOCKS5 UDP associate concurrency limit reached");
    };
    let peer = normalize_sockaddr(peer);
    let mut udp_bind = normalize_sockaddr(tcp_ctrl.local_addr()?);
    udp_bind.set_port(0);
    let udp_sock = Arc::new(UdpSocket::bind(udp_bind).await?);
    let bound = udp_sock.local_addr()?;

    let mut reply = Vec::with_capacity(22);
    reply.extend_from_slice(&[0x05, 0x00, 0x00]);
    match bound.ip() {
        IpAddr::V4(v4) => {
            reply.push(0x01);
            reply.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            reply.push(0x04);
            reply.extend_from_slice(&v6.octets());
        }
    }
    reply.extend_from_slice(&bound.port().to_be_bytes());
    tcp_ctrl.write_all(&reply).await?;

    let mut buf = vec![0u8; SOCKS_UDP_BUF_SIZE + 512];
    let mut ctrl_buf = [0u8; 16];
    let mut client_udp: Option<SocketAddr> = None;

    struct CachedUdpRoute {
        cache_key: String,
        dial_target: TargetAddr,
        expires_at: Instant,
    }

    // Couple each upstream relay (dial + TX + RX) in one task fed via bounded channel so slow
    // dials never freeze other flows or TCP control EOF, and eviction/close cancels cleanly.
    let mut upstreams: HashMap<String, UdpUpstreamEntry> = HashMap::new();
    // Short-lived per-target route/mux-policy cache so sustained UDP flows (QUIC/gaming/VoIP)
    // skip full Router + 3×HashSet mux resolution + String formatting on every datagram while
    // still reacting promptly (<= 2s) to Clash API selector changes.
    let mut route_cache: HashMap<TargetAddr, CachedUdpRoute> = HashMap::new();
    let mut last_prune = Instant::now();
    let (down_act_tx, mut down_act_rx) = mpsc::channel::<()>(16);
    let mut dns_tasks: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();
    let deadline = tokio::time::sleep(SOCKS_UDP_IDLE_TIMEOUT);
    tokio::pin!(deadline);

    loop {
        tokio::select! {
            Some(_) = dns_tasks.join_next(), if !dns_tasks.is_empty() => {
                while dns_tasks.try_join_next().is_some() {}
            }
            ctrl_res = tcp_ctrl.read(&mut ctrl_buf) => {
                match ctrl_res {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            _ = &mut deadline => break,
            act = down_act_rx.recv() => {
                if act.is_none() {
                    break;
                }
                deadline.as_mut().reset(tokio::time::Instant::now() + SOCKS_UDP_IDLE_TIMEOUT);
            }
            udp_res = udp_sock.recv_from(&mut buf) => {
                let Ok((n, src)) = udp_res else {
                    break;
                };
                let src = normalize_sockaddr(src);
                // Reject packets from any IP other than the authenticated TCP peer IP.
                if src.ip() != peer.ip() {
                    continue;
                }
                if let Some(bound_client) = client_udp
                    && src != bound_client
                {
                    continue;
                }

                // Validate SOCKS5 UDP header and target BEFORE pinning `client_udp` or resetting
                // the idle timer so stray/malformed/fragmented datagrams cannot hijack or pin the session.
                if n < 4 || buf[0] != 0 || buf[1] != 0 || buf[2] != 0 {
                    continue;
                }
                let Ok((raw_target, consumed)) = TargetAddr::decode_socks5_slice(&buf[3..n]) else {
                    continue;
                };
                let Ok(target) = canonicalize_inbound_target(raw_target) else {
                    continue;
                };
                if target.port() == 0 {
                    continue;
                }
                if client_udp.is_none() {
                    client_udp = Some(src);
                }
                deadline.as_mut().reset(tokio::time::Instant::now() + SOCKS_UDP_IDLE_TIMEOUT);
                let payload = &buf[3 + consumed..n];
                let now = Instant::now();

                // Fast path: reuse cached route + live upstream for repeated datagrams to the same target.
                // Only evict on `TrySendError::Closed` (or finished task); transient backpressure
                // (`TrySendError::Full`) drops only the excess packet without aborting the live session.
                if let Some(cached) = route_cache.get(&target)
                    && now < cached.expires_at
                {
                    if try_dispatch_socks_udp_upstream(
                        &mut upstreams,
                        &cached.cache_key,
                        payload,
                        &cached.dial_target,
                        now,
                    ) {
                        continue;
                    }
                    route_cache.remove(&target);
                }

                let decision = rt.router.route(&MatchContext {
                    inbound: cfg.tag.clone(),
                    network: Network::Udp,
                    source_ip: Some(peer.ip()),
                    target: target.clone(),
                    protocol: None,
                    sniffed_domain: None,
                });
                if decision.action == RouteAction::Reject {
                    continue;
                }
                if decision.action == RouteAction::HijackDns {
                    while dns_tasks.try_join_next().is_some() {}
                    if let Some(dns) = rt.dns.clone()
                        && let Ok(dns_permit) = Arc::clone(socks_dns_task_sem()).try_acquire_owned()
                    {
                        let query = payload.to_vec();
                        let reply_target = target.clone();
                        let sock_tx = Arc::clone(&udp_sock);
                        let act_tx = down_act_tx.clone();
                        let client_ip = peer.ip();
                        dns_tasks.spawn(async move {
                            let _dns_permit = dns_permit;
                            let _ = tokio::time::timeout(Duration::from_secs(10), async move {
                                if let Some(reply) =
                                    dns.handle_query_with_client(&query, Some(client_ip)).await
                                {
                                    let mut frame = Vec::with_capacity(32 + reply.len().min(4096));
                                    frame.extend_from_slice(&[0x00, 0x00, 0x00]);
                                    if reply_target.encode_socks5(&mut frame).is_ok() {
                                        let max_payload = 65_507usize.saturating_sub(frame.len());
                                        let wire =
                                            awgm_router::dns::truncate_dns_reply_for_udp_with_limit_cow(
                                                &query,
                                                &reply,
                                                max_payload,
                                            );
                                        let _ = act_tx.try_send(());
                                        frame.extend_from_slice(&wire);
                                        let _ = sock_tx.send_to(&frame, src).await;
                                    }
                                }
                            })
                            .await;
                        });
                    }
                    continue;
                }
                let orig_target = target.clone();
                // Preserve original FakeIP target so replies from the resolved real IP are
                // unmapped back to the client's FakeIP (required by QUIC/UDP stacks).
                let (dial_target, reply_override) = if let Some(d) = decision.resolved_domain {
                    (TargetAddr::Domain(d, target.port()), Some(target))
                } else {
                    (target, None)
                };
                // Prune finished upstream tasks periodically instead of on every packet.
                if now.saturating_duration_since(last_prune) >= Duration::from_secs(2) {
                    upstreams.retain(|_, v| !v.task.0.is_finished());
                    route_cache.retain(|_, v| now < v.expires_at);
                    last_prune = now;
                }

                let Some((dial_ob, resolved_tag, leaf_tag, base_can_mux)) =
                    resolve_socks_udp_mux_policy(&decision.outbound, &rt.outbounds)
                else {
                    continue;
                };
                if !dial_ob.supports_udp() {
                    continue;
                }
                let can_mux = base_can_mux && reply_override.is_none();
                let cache_key = if let Some(ref fake_ip) = reply_override {
                    format!(
                        "{}|{}|{}|{}|{}",
                        decision.outbound,
                        resolved_tag,
                        leaf_tag,
                        fake_ip.to_host_port(),
                        dial_target.to_host_port()
                    )
                } else if !can_mux {
                    format!(
                        "{}|{}|{}|{}",
                        decision.outbound,
                        resolved_tag,
                        leaf_tag,
                        dial_target.to_host_port()
                    )
                } else {
                    format!("{}|{}|{}", decision.outbound, resolved_tag, leaf_tag)
                };

                if route_cache.len() >= 64 && !route_cache.contains_key(&orig_target) {
                    route_cache.clear();
                }
                route_cache.insert(
                    orig_target,
                    CachedUdpRoute {
                        cache_key: cache_key.clone(),
                        dial_target: dial_target.clone(),
                        expires_at: now + Duration::from_secs(2),
                    },
                );

                if try_dispatch_socks_udp_upstream(
                    &mut upstreams,
                    &cache_key,
                    payload,
                    &dial_target,
                    now,
                ) {
                    continue;
                }

                let Some(upstream_permit) = acquire_or_evict_socks_udp_permit(
                    &mut upstreams,
                    socks_udp_upstream_sem(),
                    MAX_UDP_ASSOC_UPSTREAMS,
                ) else {
                    continue;
                };
                let permit_slot: SharedUpstreamPermit =
                    Arc::new(StdMutex::new(Some(upstream_permit)));
                let task_permit_guard = UpstreamPermitDropGuard(Arc::clone(&permit_slot));

                let (tx, mut rx) = mpsc::channel::<(Vec<u8>, TargetAddr)>(SOCKS_UDP_CHAN_CAP);
                let _ = tx.try_send((payload.to_vec(), dial_target.clone()));
                let sock_tx = Arc::clone(&udp_sock);
                let act_tx = down_act_tx.clone();
                let c_addr = src;
                let client_ip = peer.ip();
                let first_target = dial_target;
                let task = AbortOnDrop(tokio::spawn(async move {
                    let _permit_guard = task_permit_guard;
                    let Ok(Ok(pkt_stream)) = tokio::time::timeout(
                        SOCKS_UDP_DIAL_TIMEOUT,
                        awgm_proto::scope_client_ip(client_ip, dial_ob.dial_udp(&first_target)),
                    )
                    .await
                    else {
                        return;
                    };
                    let pkt_stream: Arc<dyn awgm_proto::PacketStream> = Arc::from(pkt_stream);
                    let rx_stream = Arc::clone(&pkt_stream);
                    let expected_target = first_target.clone();
                    let validate_sender = reply_override.is_some() || !can_mux;
                    let upstream_start = Instant::now();
                    let upstream_last_active_ms = Arc::new(AtomicU64::new(0));
                    let rx_last_active = Arc::clone(&upstream_last_active_ms);
                    let mut rx_task = AbortOnDrop(tokio::spawn(async move {
                        let mut rbuf = vec![0u8; SOCKS_UDP_BUF_SIZE];
                        let mut frame = Vec::with_capacity(SOCKS_UDP_BUF_SIZE + 64);
                        'rx_loop: while let Ok((mut rn, mut from_addr)) =
                            rx_stream.recv_from(&mut rbuf).await
                        {
                            let mut burst = 0usize;
                            loop {
                                if !validate_sender
                                    || crate::tproxy::sender_matches_expected(
                                        &expected_target,
                                        &from_addr,
                                    )
                                {
                                    rx_last_active.store(
                                        upstream_start.elapsed().as_millis() as u64,
                                        Ordering::Relaxed,
                                    );
                                    let _ = act_tx.try_send(());
                                    frame.clear();
                                    frame.extend_from_slice(&[0x00, 0x00, 0x00]);
                                    let reply_addr = reply_override.as_ref().unwrap_or(&from_addr);
                                    if reply_addr.encode_socks5(&mut frame).is_ok() {
                                        frame.extend_from_slice(&rbuf[..rn]);
                                        let _ = sock_tx.send_to(&frame, c_addr).await;
                                    }
                                }
                                burst += 1;
                                if burst >= 16 {
                                    break;
                                }
                                match rx_stream.try_recv_from(&mut rbuf) {
                                    Ok(Some(next)) => {
                                        rn = next.0;
                                        from_addr = next.1;
                                    }
                                    Ok(None) => break,
                                    Err(e) if crate::is_retryable_try_io_err(&e) => break,
                                    Err(_) => break 'rx_loop,
                                }
                            }
                        }
                    }));
                    let idle_sleep = tokio::time::sleep(SOCKS_UDP_IDLE_TIMEOUT);
                    tokio::pin!(idle_sleep);
                    loop {
                        tokio::select! {
                            _ = &mut rx_task.0 => break,
                            _ = &mut idle_sleep => {
                                let elapsed_ms = upstream_start.elapsed().as_millis() as u64;
                                let last_ms = upstream_last_active_ms.load(Ordering::Relaxed);
                                let idle_for = Duration::from_millis(elapsed_ms.saturating_sub(last_ms));
                                if idle_for >= SOCKS_UDP_IDLE_TIMEOUT {
                                    break;
                                }
                                idle_sleep
                                    .as_mut()
                                    .reset(tokio::time::Instant::now() + (SOCKS_UDP_IDLE_TIMEOUT - idle_for));
                            }
                            send_item = rx.recv() => {
                                let Some((data, tgt)) = send_item else {
                                    break;
                                };
                                upstream_last_active_ms.store(
                                    upstream_start.elapsed().as_millis() as u64,
                                    Ordering::Relaxed,
                                );
                                idle_sleep
                                    .as_mut()
                                    .reset(tokio::time::Instant::now() + SOCKS_UDP_IDLE_TIMEOUT);
                                let send_res = match pkt_stream.try_send_to(&data, &tgt) {
                                    Some(Ok(n)) => Ok(Ok(n)),
                                    Some(Err(e)) if !crate::is_retryable_try_io_err(&e) => {
                                        Ok(Err(e))
                                    }
                                    _ => tokio::time::timeout(
                                        SOCKS_UDP_SEND_TIMEOUT,
                                        pkt_stream.send_to(&data, &tgt),
                                    )
                                    .await,
                                };
                                match send_res {
                                    Ok(Ok(_)) => {}
                                    Ok(Err(e))
                                        if crate::is_oversize_udp_err(&e)
                                            || (can_mux && is_nonfatal_mux_udp_send_err(&e)) =>
                                    {
                                        log::debug!(
                                            "socks5 udp ignored per-datagram send error to {tgt}: {e}"
                                        );
                                        continue;
                                    }
                                    _ => break,
                                }
                            }
                        }
                    }
                }));
                upstreams.insert(
                    cache_key,
                    UdpUpstreamEntry {
                        tx,
                        task,
                        permit: permit_slot,
                        last_used: Instant::now(),
                    },
                );
            }
        }
    }

    drop(upstreams);
    Ok(())
}

fn is_nonfatal_mux_udp_send_err(e: &io::Error) -> bool {
    crate::is_oversize_udp_err(e)
        || matches!(
            e.kind(),
            io::ErrorKind::AddrNotAvailable
                | io::ErrorKind::NetworkUnreachable
                | io::ErrorKind::HostUnreachable
                | io::ErrorKind::PermissionDenied
                | io::ErrorKind::InvalidInput
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use awgm_outbound::OutboundRegistry;
    use awgm_proto::config::Config;

    #[test]
    fn socks_udp_mux_policy_handles_direct_detours_and_nested_selectors() {
        let cfg = Config::from_json_str(
            r#"{
                "outbounds": [
                    {"tag": "direct-a", "type": "direct"},
                    {"tag": "direct-b", "type": "direct"},
                    {"tag": "http-tcp", "type": "http", "server": "127.0.0.1", "server_port": 8080},
                    {"tag": "sel", "type": "selector", "outbounds": ["direct-a", "http-tcp"], "default": "direct-a"},
                    {"tag": "direct-via-sel", "type": "direct", "detour": "sel"},
                    {"tag": "auto-with-direct-sel", "type": "urltest", "outbounds": ["direct-via-sel", "direct-b"]},
                    {"tag": "auto-tcp-primary", "type": "fallback", "outbounds": ["http-tcp", "direct-a", "direct-b"]},
                    {"tag": "direct-via-tcp-auto", "type": "direct", "detour": "auto-tcp-primary"},
                    {"tag": "auto-all-udp", "type": "urltest", "outbounds": ["direct-a", "direct-b"]}
                ]
            }"#,
        )
        .unwrap();
        let reg = OutboundRegistry::from_config(&cfg).unwrap();

        // Plain Direct multiplexes safely.
        let (dial_ob, resolved, _, can_mux) =
            resolve_socks_udp_mux_policy("direct-a", &reg).unwrap();
        assert_eq!(dial_ob.tag(), "direct-a");
        assert_eq!(resolved, "direct-a");
        assert!(can_mux);

        // Top-level Selector pins the selected member directly and multiplexes safely.
        let (dial_ob, resolved, _, can_mux) = resolve_socks_udp_mux_policy("sel", &reg).unwrap();
        assert_eq!(dial_ob.tag(), "direct-a");
        assert_eq!(resolved, "direct-a");
        assert!(can_mux);

        // Direct detouring into a Selector must NOT multiplex (nested Selector TOCTOU).
        let (dial_ob, _, _, can_mux) =
            resolve_socks_udp_mux_policy("direct-via-sel", &reg).unwrap();
        assert_eq!(dial_ob.tag(), "direct-via-sel");
        assert!(!can_mux);

        // URLTest containing Direct(detour = Selector) must NOT multiplex.
        let (dial_ob, _, _, can_mux) =
            resolve_socks_udp_mux_policy("auto-with-direct-sel", &reg).unwrap();
        assert_eq!(dial_ob.tag(), "auto-with-direct-sel");
        assert!(!can_mux);

        // Fallback with TCP-only primary (and Direct detouring to it) must NOT multiplex.
        let (_, _, _, can_mux_auto) =
            resolve_socks_udp_mux_policy("auto-tcp-primary", &reg).unwrap();
        assert!(!can_mux_auto);
        let (_, _, _, can_mux_detour) =
            resolve_socks_udp_mux_policy("direct-via-tcp-auto", &reg).unwrap();
        assert!(!can_mux_detour);

        // URLTest whose primary and backups all multiplex UDP without nested Selectors multiplexes.
        let (dial_ob, _, _, can_mux) = resolve_socks_udp_mux_policy("auto-all-udp", &reg).unwrap();
        assert_eq!(dial_ob.tag(), "auto-all-udp");
        assert!(can_mux);
    }

    #[test]
    fn oversize_udp_err_is_treated_as_nonfatal() {
        #[cfg(unix)]
        let emsgsize = io::Error::from_raw_os_error(libc::EMSGSIZE);
        #[cfg(not(unix))]
        let emsgsize = io::Error::new(io::ErrorKind::InvalidInput, "oversize");
        assert!(crate::is_oversize_udp_err(&emsgsize));
        assert!(is_nonfatal_mux_udp_send_err(&emsgsize));
        let broken = io::Error::new(io::ErrorKind::BrokenPipe, "closed");
        assert!(!crate::is_oversize_udp_err(&broken));
        assert!(!is_nonfatal_mux_udp_send_err(&broken));
        assert!(crate::is_retryable_try_io_err(&io::Error::new(
            io::ErrorKind::WouldBlock,
            "would block"
        )));
        assert!(crate::is_retryable_try_io_err(&io::Error::new(
            io::ErrorKind::Interrupted,
            "eintr"
        )));
        assert!(!crate::is_retryable_try_io_err(&broken));
    }

    #[tokio::test]
    async fn socks_udp_fast_path_backpressure_does_not_evict_live_entry() {
        let mut upstreams: HashMap<String, UdpUpstreamEntry> = HashMap::new();
        let tgt = TargetAddr::Ip("1.1.1.1:53".parse().unwrap());
        let now = Instant::now();

        // 1. Live task + channel capacity 1: first packet enqueues, second hits Full without eviction.
        let (tx, mut rx) = mpsc::channel::<(Vec<u8>, TargetAddr)>(1);
        let pending_task = tokio::spawn(std::future::pending::<()>());
        upstreams.insert(
            "live".to_string(),
            UdpUpstreamEntry {
                tx,
                task: AbortOnDrop(pending_task),
                permit: Arc::new(StdMutex::new(None)),
                last_used: now,
            },
        );
        assert!(try_dispatch_socks_udp_upstream(
            &mut upstreams,
            "live",
            b"pkt1",
            &tgt,
            now
        ));
        assert!(try_dispatch_socks_udp_upstream(
            &mut upstreams,
            "live",
            b"pkt2-dropped-full",
            &tgt,
            now
        ));
        assert!(
            upstreams.contains_key("live"),
            "transient Full backpressure must not evict live upstream"
        );
        assert_eq!(rx.try_recv().unwrap().0, b"pkt1");

        // 2. Closed receiver evicts the entry and returns false.
        drop(rx);
        assert!(!try_dispatch_socks_udp_upstream(
            &mut upstreams,
            "live",
            b"pkt3-closed",
            &tgt,
            now
        ));
        assert!(!upstreams.contains_key("live"));

        // 3. Finished task evicts the entry even while channel still has capacity.
        let (tx2, _rx2) = mpsc::channel::<(Vec<u8>, TargetAddr)>(4);
        let done_task = tokio::spawn(async {});
        while !done_task.is_finished() {
            tokio::task::yield_now().await;
        }
        upstreams.insert(
            "finished".to_string(),
            UdpUpstreamEntry {
                tx: tx2,
                task: AbortOnDrop(done_task),
                permit: Arc::new(StdMutex::new(None)),
                last_used: now,
            },
        );
        assert!(!try_dispatch_socks_udp_upstream(
            &mut upstreams,
            "finished",
            b"pkt4",
            &tgt,
            now
        ));
        assert!(!upstreams.contains_key("finished"));

        // 4. Capacity eviction must reap newer finished tasks BEFORE evicting an older live flow.
        let t0 = Instant::now();
        let (tx_live, _rx_live) = mpsc::channel::<(Vec<u8>, TargetAddr)>(1);
        upstreams.insert(
            "older-live".to_string(),
            UdpUpstreamEntry {
                tx: tx_live,
                task: AbortOnDrop(tokio::spawn(std::future::pending::<()>())),
                permit: Arc::new(StdMutex::new(None)),
                last_used: t0,
            },
        );
        let (tx_dead, _rx_dead) = mpsc::channel::<(Vec<u8>, TargetAddr)>(1);
        let done_task2 = tokio::spawn(async {});
        while !done_task2.is_finished() {
            tokio::task::yield_now().await;
        }
        upstreams.insert(
            "newer-finished".to_string(),
            UdpUpstreamEntry {
                tx: tx_dead,
                task: AbortOnDrop(done_task2),
                permit: Arc::new(StdMutex::new(None)),
                last_used: t0 + Duration::from_millis(500),
            },
        );
        make_room_for_socks_udp_upstream(&mut upstreams, 2);
        assert!(
            upstreams.contains_key("older-live"),
            "finished tasks must be reaped before evicting an older live flow"
        );
        assert!(!upstreams.contains_key("newer-finished"));

        // 5. When all entries are live at capacity, LRU evicts the oldest live entry.
        let (tx_live2, _rx_live2) = mpsc::channel::<(Vec<u8>, TargetAddr)>(1);
        upstreams.insert(
            "newer-live".to_string(),
            UdpUpstreamEntry {
                tx: tx_live2,
                task: AbortOnDrop(tokio::spawn(std::future::pending::<()>())),
                permit: Arc::new(StdMutex::new(None)),
                last_used: t0 + Duration::from_secs(1),
            },
        );
        make_room_for_socks_udp_upstream(&mut upstreams, 2);
        assert!(!upstreams.contains_key("older-live"));
        assert!(upstreams.contains_key("newer-live"));

        // 6. Calling with cap == 0 on an empty map must be a safe no-op (no underflow panic).
        let mut empty_upstreams: HashMap<String, UdpUpstreamEntry> = HashMap::new();
        make_room_for_socks_udp_upstream(&mut empty_upstreams, 0);
        assert!(empty_upstreams.is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn socks_udp_global_sem_exhausted_rotates_below_local_cap_and_transfers_permit_sync() {
        // Global cap = 3, local cap = 16: simulate another association holding 1 permit and this
        // association holding 2 live upstreams (2 < 16), exhausting the global semaphore completely.
        let sem = Arc::new(Semaphore::new(3));
        let _other_assoc_permit = Arc::clone(&sem).try_acquire_owned().unwrap();
        let mut upstreams: HashMap<String, UdpUpstreamEntry> = HashMap::new();
        let t0 = Instant::now();

        for (i, key) in ["old-a", "new-b"].iter().enumerate() {
            let p = acquire_or_evict_socks_udp_permit(&mut upstreams, &sem, 16)
                .expect("permit available before saturation");
            let slot: SharedUpstreamPermit = Arc::new(StdMutex::new(Some(p)));
            let guard = UpstreamPermitDropGuard(Arc::clone(&slot));
            let (tx, _rx) = mpsc::channel::<(Vec<u8>, TargetAddr)>(1);
            let task = AbortOnDrop(tokio::spawn(async move {
                let _g = guard;
                std::future::pending::<()>().await;
            }));
            upstreams.insert(
                (*key).to_string(),
                UdpUpstreamEntry {
                    tx,
                    task,
                    permit: slot,
                    last_used: t0 + Duration::from_millis((i as u64) * 100),
                },
            );
        }
        assert_eq!(sem.available_permits(), 0);
        assert_eq!(upstreams.len(), 2);

        // Even with 0 global permits and `upstreams.len() < local_cap (16)`, rotating must
        // synchronously evict `old-a` and transfer its permit without yielding or dropping the flow.
        let handed_off = acquire_or_evict_socks_udp_permit(&mut upstreams, &sem, 16).expect(
            "must synchronously transfer permit from oldest local upstream under global cap",
        );
        assert!(!upstreams.contains_key("old-a"));
        assert!(upstreams.contains_key("new-b"));
        assert_eq!(sem.available_permits(), 0);

        // Dropping the replacement permit + remaining association map returns all permits cleanly.
        drop(handed_off);
        assert_eq!(sem.available_permits(), 1);
        drop(upstreams);
        assert_eq!(sem.available_permits(), 2);
        drop(_other_assoc_permit);
        assert_eq!(sem.available_permits(), 3);
    }

    #[tokio::test]
    async fn aborting_socks_listener_cancels_udp_associate_and_releases_global_permit() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let rt = Arc::new(InboundRuntime {
            router: Arc::new(
                awgm_router::Router::from_config(&awgm_proto::Config::default(), None).unwrap(),
            ),
            outbounds: awgm_outbound::OutboundRegistry::from_entries(Vec::new()),
            stats: awgm_proto::StatsRegistry::new(),
            dns: None,
        });
        let cfg = InboundConfig {
            inbound_type: "socks".to_string(),
            tag: "socks-abort-test".to_string(),
            listen: Some("127.0.0.1".to_string()),
            listen_port: Some(addr.port()),
            ..Default::default()
        };

        let before = socks_udp_assoc_sem().available_permits();
        let listener_handle = tokio::spawn(async move {
            let _ = serve_socks_listener(listener, cfg, rt).await;
        });

        let mut cli = tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(addr))
            .await
            .expect("connect to pre-bound SOCKS5 listener must not time out")
            .unwrap();
        // Complete SOCKS5 no-auth greeting + UDP ASSOCIATE (0x03).
        cli.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut g_resp = [0u8; 2];
        cli.read_exact(&mut g_resp).await.unwrap();
        assert_eq!(g_resp, [0x05, 0x00]);
        cli.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut u_resp = [0u8; 10];
        cli.read_exact(&mut u_resp).await.unwrap();
        assert_eq!(u_resp[1], 0x00);

        assert!(
            socks_udp_assoc_sem().available_permits() < before,
            "UDP ASSOCIATE must hold a global assoc permit while open"
        );

        // Abort the listener WITHOUT closing `cli`: JoinSet drop must cancel the child UDP
        // associate task immediately and restore the global permit.
        listener_handle.abort();
        let _ = listener_handle.await;

        let mut restored = false;
        for _ in 0..100 {
            if socks_udp_assoc_sem().available_permits() >= before {
                restored = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            restored,
            "aborting SOCKS5 listener must cancel child UDP ASSOCIATE task and release permit"
        );
        drop(cli);
    }
}
