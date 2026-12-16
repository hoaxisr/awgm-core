use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use base64::Engine;
use bytes::Bytes;
use h2::{RecvStream, SendStream};
use http::{Method, Request, StatusCode};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Mutex, mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use awgm_proto::config::OutboundConfig;
use awgm_proto::{BoxFuture, Outbound, PacketStream, ProxyStream, TargetAddr};

use crate::direct::DialOptions;
use crate::transport::StreamSecurity;

#[cfg(target_pointer_width = "64")]
const H2_STREAM_WINDOW: u32 = 1_048_576;
#[cfg(target_pointer_width = "64")]
const H2_CONN_WINDOW: u32 = 4_194_304;
#[cfg(not(target_pointer_width = "64"))]
const H2_STREAM_WINDOW: u32 = 524_288;
#[cfg(not(target_pointer_width = "64"))]
const H2_CONN_WINDOW: u32 = 1_048_576;
const MAX_H2_BATCH_FRAMES: usize = 32;
const H2_PING_INTERVAL: Duration = Duration::from_secs(25);
const H2_PING_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_H2_WRITE_CHUNK: usize = 32_768;
const UDP_HDR_IN_LEN: usize = 16 + 2 + 16 + 2; // 36 bytes
const UDP_HDR_OUT_BASE_LEN: usize = 16 + 2 + 16 + 2 + 1; // 37 bytes (+ app_name_len)
const MAX_UDP_PAYLOAD: usize = 65_507;
const MAX_UDP_FRAME_LEN: usize = UDP_HDR_IN_LEN + MAX_UDP_PAYLOAD + 256;
#[cfg(target_pointer_width = "64")]
const UDP_CHANNEL_CAP: usize = 64;
#[cfg(not(target_pointer_width = "64"))]
const UDP_CHANNEL_CAP: usize = 16;
#[cfg(target_pointer_width = "64")]
const UDP_MUX_TX_CAP: usize = 256;
#[cfg(not(target_pointer_width = "64"))]
const UDP_MUX_TX_CAP: usize = 64;
#[cfg(target_pointer_width = "64")]
const MAX_UDP_SESSIONS: usize = 2048;
#[cfg(not(target_pointer_width = "64"))]
const MAX_UDP_SESSIONS: usize = 256;
#[cfg(target_pointer_width = "64")]
const MAX_UDP_SESSION_QUEUED_BYTES: usize = 1024 * 1024;
#[cfg(not(target_pointer_width = "64"))]
const MAX_UDP_SESSION_QUEUED_BYTES: usize = 64 * 1024;
#[cfg(target_pointer_width = "64")]
const MAX_UDP_GLOBAL_QUEUED_BYTES: usize = 8 * 1024 * 1024;
#[cfg(not(target_pointer_width = "64"))]
const MAX_UDP_GLOBAL_QUEUED_BYTES: usize = 2 * 1024 * 1024;
const UDP_WRITE_CAPACITY_TIMEOUT: Duration = Duration::from_secs(15);
const UDP_SEND_QUEUE_TIMEOUT: Duration = Duration::from_millis(500);
const UDP_DNS_CACHE_MAX: usize = 256;
const UDP_DNS_CACHE_TTL: Duration = Duration::from_secs(60);
const UDP_DNS_QUERY_TIMEOUT: Duration = Duration::from_millis(1500);

struct H2PoolEntry {
    epoch: u32,
    sender: h2::client::SendRequest<Bytes>,
    dead: Arc<AtomicBool>,
    ping_tx: mpsc::Sender<oneshot::Sender<bool>>,
}

/// Spawns the HTTP/2 connection driver alongside a periodic + on-demand HTTP/2 PING watchdog so
/// blackholed / half-open TCP connections are detected and evicted instead of wedging until TCP RTO.
fn spawn_h2_driver<T>(
    mut conn: h2::client::Connection<T, Bytes>,
    tag: String,
    ping_timeout: Duration,
) -> (
    Arc<AtomicBool>,
    mpsc::Sender<oneshot::Sender<bool>>,
    JoinHandle<()>,
)
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let ping_pong = conn.ping_pong();
    let dead = Arc::new(AtomicBool::new(false));
    let dead_bg = Arc::clone(&dead);
    let (ping_tx, mut ping_rx) = mpsc::channel::<oneshot::Sender<bool>>(64);

    let handle = tokio::spawn(async move {
        if let Some(mut pp) = ping_pong {
            let ping_loop = async {
                let mut interval = tokio::time::interval(H2_PING_INTERVAL);
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                interval.tick().await;
                let mut rx_open = true;
                loop {
                    let mut waiters: Vec<oneshot::Sender<bool>> = Vec::new();
                    tokio::select! {
                        _ = interval.tick() => {}
                        req = async {
                            if rx_open {
                                ping_rx.recv().await
                            } else {
                                std::future::pending().await
                            }
                        } => {
                            match req {
                                Some(tx) => waiters.push(tx),
                                None => {
                                    rx_open = false;
                                    continue;
                                }
                            }
                        }
                    }
                    if rx_open {
                        while let Ok(tx) = ping_rx.try_recv() {
                            waiters.push(tx);
                        }
                    }
                    let ok = matches!(
                        tokio::time::timeout(ping_timeout, pp.ping(h2::Ping::opaque())).await,
                        Ok(Ok(_))
                    );
                    for tx in waiters {
                        let _ = tx.send(ok);
                    }
                    if !ok {
                        log::debug!(
                            "trusttunnel '{tag}' H2 PING keepalive failed; closing wedged session"
                        );
                        break;
                    }
                }
            };
            tokio::select! {
                res = conn => {
                    if let Err(e) = res {
                        log::debug!("trusttunnel '{tag}' H2 connection closed: {e}");
                    }
                }
                _ = ping_loop => {}
            }
        } else if let Err(e) = conn.await {
            log::debug!("trusttunnel '{tag}' H2 connection closed: {e}");
        }
        dead_bg.store(true, Ordering::Release);
    });
    (dead, ping_tx, handle)
}

struct UdpDatagram {
    payload: Vec<u8>,
    peer: TargetAddr,
    reserved: usize,
    queued: Arc<AtomicUsize>,
    global_queued: Arc<AtomicUsize>,
}

impl Drop for UdpDatagram {
    fn drop(&mut self) {
        if self.reserved > 0 {
            self.queued.fetch_sub(self.reserved, Ordering::AcqRel);
            self.global_queued
                .fetch_sub(self.reserved, Ordering::AcqRel);
        }
    }
}

type AllocatedUdpPort = (u16, mpsc::Receiver<UdpDatagram>);

struct UdpSessionEntry {
    tx: mpsc::Sender<UdpDatagram>,
    queued_bytes: Arc<AtomicUsize>,
}

struct UdpMuxInner {
    closed: bool,
    sessions: HashMap<u16, UdpSessionEntry>,
    total_queued_bytes: Arc<AtomicUsize>,
    last_prune: Option<Instant>,
    empty_prune_streak: u8,
}

#[derive(Default)]
struct BoundedUdpDnsCache {
    entries: HashMap<String, (IpAddr, Instant, u64)>,
    order: std::collections::VecDeque<(String, Instant, u64)>,
    next_seq: u64,
}

impl BoundedUdpDnsCache {
    fn get(&self, key: &str, now: Instant) -> Option<IpAddr> {
        let &(ip, exp, _) = self.entries.get(key)?;
        (exp > now).then_some(ip)
    }

    fn insert(&mut self, key: String, ip: IpAddr, now: Instant) {
        let exp = now + UDP_DNS_CACHE_TTL;
        let already_present = self.entries.contains_key(&key);
        while let Some((front_key, front_exp, seq)) = self.order.front() {
            let live = self
                .entries
                .get(front_key)
                .is_some_and(|&(_, _, s)| s == *seq);
            if !live {
                self.order.pop_front();
                continue;
            }
            if *front_exp <= now || (!already_present && self.entries.len() >= UDP_DNS_CACHE_MAX) {
                let (evict_key, _, _) = self.order.pop_front().unwrap();
                self.entries.remove(&evict_key);
            } else {
                break;
            }
        }
        self.next_seq = self.next_seq.wrapping_add(1);
        let seq = self.next_seq;
        self.order.push_back((key.clone(), exp, seq));
        self.entries.insert(key, (ip, exp, seq));
        if self.order.len() > UDP_DNS_CACHE_MAX * 4 {
            let entries = &self.entries;
            self.order
                .retain(|(k, _, seq)| entries.get(k).is_some_and(|&(_, _, s)| s == *seq));
        }
    }
}

fn try_reserve_udp_bytes(queued: &AtomicUsize, len: usize, cap: usize) -> bool {
    let mut cur = queued.load(Ordering::Relaxed);
    loop {
        let Some(next) = cur.checked_add(len) else {
            return false;
        };
        if next > cap {
            return false;
        }
        match queued.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(actual) => cur = actual,
        }
    }
}

type UdpMuxShared = Arc<StdMutex<UdpMuxInner>>;

struct UdpMuxState {
    epoch: u32,
    tx: mpsc::Sender<Bytes>,
    inner: UdpMuxShared,
    stop_tx: watch::Sender<bool>,
    tasks: StdMutex<Vec<JoinHandle<()>>>,
    next_port: AtomicU16,
    dns_cache: StdMutex<BoundedUdpDnsCache>,
}

fn close_udp_mux(inner: &UdpMuxShared, stop_tx: &watch::Sender<bool>) {
    {
        let mut g = inner.lock().unwrap_or_else(|e| e.into_inner());
        g.closed = true;
        g.sessions.clear();
    }
    let _ = stop_tx.send(true);
}

impl UdpMuxState {
    fn is_closed(&self) -> bool {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).closed
    }

    fn shutdown(&self) {
        close_udp_mux(&self.inner, &self.stop_tx);
        let mut tasks = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
        for handle in tasks.drain(..) {
            handle.abort();
        }
    }

    /// Allocates a virtual local port on this `_udp2` stream.
    /// Returns `Ok(None)` if the mux has already closed so the caller can open a fresh stream.
    fn alloc_port(&self) -> Result<Option<AllocatedUdpPort>> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.closed {
            return Ok(None);
        }
        if g.sessions.len() >= MAX_UDP_SESSIONS {
            let now = Instant::now();
            if g.empty_prune_streak < 4
                || g.last_prune.is_none_or(|prev| {
                    now.saturating_duration_since(prev) >= Duration::from_millis(500)
                })
            {
                let before = g.sessions.len();
                g.sessions.retain(|_, s| !s.tx.is_closed());
                g.last_prune = Some(now);
                if g.sessions.len() < before {
                    g.empty_prune_streak = 0;
                } else {
                    g.empty_prune_streak = g.empty_prune_streak.saturating_add(1);
                }
            }
        }
        if g.sessions.len() >= MAX_UDP_SESSIONS {
            bail!("trusttunnel _udp2 session limit ({MAX_UDP_SESSIONS}) reached");
        }
        for _ in 0..64_000 {
            let raw = self.next_port.fetch_add(1, Ordering::Relaxed);
            let port = if raw < 1024 {
                raw.wrapping_add(1024)
            } else {
                raw
            };
            if let std::collections::hash_map::Entry::Vacant(e) = g.sessions.entry(port) {
                let (tx, rx) = mpsc::channel(UDP_CHANNEL_CAP);
                let queued_bytes = Arc::new(AtomicUsize::new(0));
                e.insert(UdpSessionEntry { tx, queued_bytes });
                g.empty_prune_streak = 0;
                return Ok(Some((port, rx)));
            }
        }
        bail!("trusttunnel _udp2 virtual port pool exhausted")
    }
}

impl Drop for UdpMuxState {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// AdGuard TrustTunnel outbound (`PROTOCOL.md` v1.0):
/// - TCP over pooled HTTP/2 `CONNECT` streams (`:authority: host:port`)
/// - UDP multiplexed over a persistent HTTP/2 `CONNECT _udp2` stream
/// - Supports custom PEM CA (`tls.certificate`/`certificate_path`) and ClientHello fragmentation (`tls.fragment`).
pub struct TrustTunnelOutbound {
    tag: String,
    server: TargetAddr,
    auth_header: zeroize::Zeroizing<String>,
    security: StreamSecurity,
    dial_opts: DialOptions,
    h2_pool: Arc<Mutex<Option<H2PoolEntry>>>,
    udp_mux: Arc<Mutex<Option<Arc<UdpMuxState>>>>,
    net_epoch: AtomicU32,
}

impl TrustTunnelOutbound {
    pub fn from_config(cfg: &OutboundConfig, dial_opts: DialOptions) -> Result<Self> {
        if cfg.quic {
            bail!(
                "trusttunnel '{}' does not support quic=true (HTTP/2 only)",
                cfg.tag
            );
        }
        let host = cfg
            .server
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("trusttunnel '{}' missing server", cfg.tag))?;
        let port = cfg
            .server_port
            .filter(|&p| p > 0)
            .ok_or_else(|| anyhow::anyhow!("trusttunnel '{}' missing server_port", cfg.tag))?;
        let username = cfg
            .username
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("trusttunnel '{}' missing username", cfg.tag))?;
        let password = cfg
            .password
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("trusttunnel '{}' missing password", cfg.tag))?;

        let tls_opt = cfg.tls.as_ref();
        let sni = tls_opt
            .and_then(|t| t.server_name.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(host)
            .to_string();
        let alpn = tls_opt
            .filter(|t| !t.alpn.0.is_empty())
            .map(|t| t.alpn.0.clone())
            .unwrap_or_else(|| vec!["h2".to_string()]);
        let security = StreamSecurity::from_mandatory_tls(tls_opt, &sni, alpn, None, None)?;

        let raw_creds = zeroize::Zeroizing::new(format!("{username}:{password}"));
        let creds = zeroize::Zeroizing::new(
            base64::engine::general_purpose::STANDARD.encode(raw_creds.as_bytes()),
        );
        let auth_header = zeroize::Zeroizing::new(format!("Basic {}", creds.as_str()));

        Ok(Self {
            tag: cfg.tag.clone(),
            server: TargetAddr::from_host_port(host, port),
            auth_header,
            security,
            dial_opts,
            h2_pool: Arc::new(Mutex::new(None)),
            udp_mux: Arc::new(Mutex::new(None)),
            net_epoch: AtomicU32::new(0),
        })
    }

    async fn invalidate_h2(&self, used_dead: &Arc<AtomicBool>) {
        used_dead.store(true, Ordering::Release);
        let mut guard = self.h2_pool.lock().await;
        if let Some(entry) = guard.as_ref()
            && Arc::ptr_eq(&entry.dead, used_dead)
        {
            *guard = None;
        }
    }

    async fn get_h2_sender(
        &self,
    ) -> Result<(
        h2::client::SendRequest<Bytes>,
        Arc<AtomicBool>,
        mpsc::Sender<oneshot::Sender<bool>>,
    )> {
        let dial_epoch = self.net_epoch.load(Ordering::Acquire);
        {
            let mut guard = self.h2_pool.lock().await;
            if let Some(entry) = guard.as_ref() {
                if !entry.dead.load(Ordering::Acquire) && entry.epoch == dial_epoch {
                    return Ok((
                        entry.sender.clone(),
                        Arc::clone(&entry.dead),
                        entry.ping_tx.clone(),
                    ));
                }
                *guard = None;
            }
        }

        // Dial outside the pool lock so slow TLS/DNS or cyclic `domain_resolver` cannot deadlock.
        let label = format!("trusttunnel '{}'", self.tag);
        let tls = self
            .security
            .dial_and_wrap_with_resolver(
                &self.server,
                &self.dial_opts,
                self.dial_opts.connect_timeout,
                &label,
            )
            .await?;

        let (sender, conn) = tokio::time::timeout(
            self.dial_opts.connect_timeout,
            h2::client::Builder::new()
                .initial_window_size(H2_STREAM_WINDOW)
                .initial_connection_window_size(H2_CONN_WINDOW)
                .max_frame_size(32_768)
                .enable_push(false)
                .handshake::<_, Bytes>(tls),
        )
        .await
        .with_context(|| format!("trusttunnel '{}' H2 handshake timeout", self.tag))?
        .with_context(|| format!("trusttunnel '{}' H2 handshake failed", self.tag))?;

        let ping_timeout = H2_PING_TIMEOUT.min(self.dial_opts.connect_timeout);
        let mut guard = self.h2_pool.lock().await;
        let cur_epoch = self.net_epoch.load(Ordering::Acquire);
        if let Some(existing) = guard.as_ref()
            && !existing.dead.load(Ordering::Acquire)
            && existing.epoch == cur_epoch
        {
            return Ok((
                existing.sender.clone(),
                Arc::clone(&existing.dead),
                existing.ping_tx.clone(),
            ));
        }
        let (dead, ping_tx, _driver) = spawn_h2_driver(conn, self.tag.clone(), ping_timeout);
        if cur_epoch == dial_epoch {
            *guard = Some(H2PoolEntry {
                epoch: dial_epoch,
                sender: sender.clone(),
                dead: Arc::clone(&dead),
                ping_tx: ping_tx.clone(),
            });
        } else if guard.as_ref().is_some_and(|e| e.epoch != cur_epoch) {
            *guard = None;
        }
        Ok((sender, dead, ping_tx))
    }

    async fn open_connect_stream(
        &self,
        authority: &str,
        user_agent: &str,
    ) -> Result<(SendStream<Bytes>, RecvStream)> {
        let mut last_err = None;
        for attempt in 0..2 {
            let (sender, dead, ping_tx) = self.get_h2_sender().await?;
            let ready = tokio::time::timeout(self.dial_opts.connect_timeout, sender.ready()).await;
            let mut ready_sender = match ready {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    self.invalidate_h2(&dead).await;
                    last_err = Some(anyhow::anyhow!("trusttunnel H2 ready failed: {e}"));
                    if attempt == 0 {
                        continue;
                    }
                    break;
                }
                Err(_) => {
                    self.invalidate_h2(&dead).await;
                    last_err = Some(anyhow::anyhow!("trusttunnel H2 ready timeout"));
                    if attempt == 0 {
                        continue;
                    }
                    break;
                }
            };

            let req = Request::builder()
                .method(Method::CONNECT)
                .uri(authority)
                .header("user-agent", user_agent)
                .header("proxy-authorization", self.auth_header.as_str())
                .body(())
                .with_context(|| {
                    format!(
                        "trusttunnel '{}' invalid CONNECT authority '{authority}'",
                        self.tag
                    )
                })?;

            let (resp_fut, send_stream) = match ready_sender.send_request(req, false) {
                Ok(pair) => pair,
                Err(e) => {
                    self.invalidate_h2(&dead).await;
                    last_err = Some(anyhow::anyhow!("trusttunnel H2 send_request failed: {e}"));
                    if attempt == 0 {
                        continue;
                    }
                    break;
                }
            };

            let resp = match tokio::time::timeout(self.dial_opts.connect_timeout, resp_fut).await {
                Ok(Ok(r)) => r,
                Ok(Err(e)) => {
                    // Per-stream RST_STREAM (e.g. target refused) must not tear down the shared
                    // H2 session serving other tunnels. Only invalidate on connection-level errors.
                    let conn_dead = dead.load(Ordering::Acquire)
                        || (!e.is_reset() && (e.is_io() || e.is_go_away() || e.is_library()));
                    if conn_dead {
                        self.invalidate_h2(&dead).await;
                        last_err =
                            Some(anyhow::anyhow!("trusttunnel CONNECT response failed: {e}"));
                        if attempt == 0 {
                            continue;
                        }
                        break;
                    }
                    bail!("trusttunnel CONNECT {authority} failed: {e}");
                }
                Err(_) => {
                    // Distinguish a slow remote target from a half-open / blackholed H2 TCP socket
                    // via an immediate HTTP/2 PING before deciding whether to evict `h2_pool`.
                    let ping_limit = H2_PING_TIMEOUT.min(self.dial_opts.connect_timeout);
                    let alive = if dead.load(Ordering::Acquire) {
                        false
                    } else {
                        let (tx, rx) = oneshot::channel();
                        match tokio::time::timeout(ping_limit, ping_tx.send(tx)).await {
                            Ok(Ok(())) => {
                                matches!(tokio::time::timeout(ping_limit, rx).await, Ok(Ok(true)))
                            }
                            Ok(Err(_)) | Err(_) => false,
                        }
                    };
                    if !alive || dead.load(Ordering::Acquire) {
                        self.invalidate_h2(&dead).await;
                        last_err = Some(anyhow::anyhow!(
                            "trusttunnel '{}' H2 session unresponsive during CONNECT {authority}",
                            self.tag
                        ));
                        if attempt == 0 {
                            continue;
                        }
                        break;
                    }
                    bail!("trusttunnel '{}' CONNECT {authority} timeout", self.tag);
                }
            };

            if resp.status() == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
                self.invalidate_h2(&dead).await;
                bail!(
                    "trusttunnel '{}' authentication failed (HTTP 407)",
                    self.tag
                );
            }
            if !resp.status().is_success() {
                bail!(
                    "trusttunnel '{}' CONNECT {authority} rejected with HTTP {}",
                    self.tag,
                    resp.status().as_u16()
                );
            }
            return Ok((send_stream, resp.into_body()));
        }
        Err(last_err.unwrap_or_else(|| {
            anyhow::anyhow!("trusttunnel '{}' CONNECT {authority} failed", self.tag)
        }))
    }

    async fn get_or_open_udp_mux(&self) -> Result<Arc<UdpMuxState>> {
        let dial_epoch = self.net_epoch.load(Ordering::Acquire);
        {
            let mut guard = self.udp_mux.lock().await;
            if let Some(mux) = guard.as_ref() {
                if !mux.is_closed() && mux.epoch == dial_epoch {
                    return Ok(Arc::clone(mux));
                }
                *guard = None;
            }
        }

        let (send_stream, recv_stream) = self.open_connect_stream("_udp2", "Linux _udp2").await?;
        let mux = start_udp_mux_tasks(send_stream, recv_stream, dial_epoch);

        let mut guard = self.udp_mux.lock().await;
        let cur_epoch = self.net_epoch.load(Ordering::Acquire);
        if let Some(existing) = guard.as_ref()
            && !existing.is_closed()
            && existing.epoch == cur_epoch
        {
            // Another caller won the race; immediately shut down our spare stream and tasks.
            mux.shutdown();
            return Ok(Arc::clone(existing));
        }
        if cur_epoch == dial_epoch {
            *guard = Some(Arc::clone(&mux));
        } else if guard.as_ref().is_some_and(|m| m.epoch != cur_epoch) {
            *guard = None;
        }
        Ok(mux)
    }
}

fn start_udp_mux_tasks(
    mut send_stream: SendStream<Bytes>,
    mut recv_stream: RecvStream,
    epoch: u32,
) -> Arc<UdpMuxState> {
    let (tx, mut rx) = mpsc::channel::<Bytes>(UDP_MUX_TX_CAP);
    let inner: UdpMuxShared = Arc::new(StdMutex::new(UdpMuxInner {
        closed: false,
        sessions: HashMap::new(),
        total_queued_bytes: Arc::new(AtomicUsize::new(0)),
        last_prune: None,
        empty_prune_streak: 0,
    }));
    let (stop_tx, stop_rx) = watch::channel(false);

    // Writer task: pumps framed `_udp2` packets into H2 SendStream with bounded flow-control wait.
    let inner_w = Arc::clone(&inner);
    let stop_tx_w = stop_tx.clone();
    let mut stop_rx_w = stop_rx.clone();
    let writer_handle = tokio::spawn(async move {
        loop {
            let frame_opt = tokio::select! {
                _ = stop_rx_w.wait_for(|&v| v) => None,
                msg = rx.recv() => msg,
            };
            let Some(mut frame) = frame_opt else {
                break;
            };
            while !frame.is_empty() {
                let want = frame.len().min(MAX_H2_WRITE_CHUNK);
                send_stream.reserve_capacity(want);
                let granted = tokio::select! {
                    _ = stop_rx_w.wait_for(|&v| v) => None,
                    g = tokio::time::timeout(
                        UDP_WRITE_CAPACITY_TIMEOUT,
                        std::future::poll_fn(|cx| send_stream.poll_capacity(cx)),
                    ) => match g {
                        Ok(cap_res) => cap_res,
                        Err(_) => {
                            log::debug!(
                                "trusttunnel _udp2 H2 send capacity stalled for {:?}; closing mux",
                                UDP_WRITE_CAPACITY_TIMEOUT
                            );
                            None
                        }
                    },
                };
                let Some(Ok(cap)) = granted else {
                    close_udp_mux(&inner_w, &stop_tx_w);
                    return;
                };
                if cap == 0 {
                    continue;
                }
                let piece = frame.split_to(cap.min(frame.len()));
                if send_stream.send_data(piece, false).is_err() {
                    close_udp_mux(&inner_w, &stop_tx_w);
                    return;
                }
            }
        }
        let _ = send_stream.send_data(Bytes::new(), true);
        close_udp_mux(&inner_w, &stop_tx_w);
    });

    // Reader task: parses incoming `_udp2` frames (PROTOCOL.md §6.4) and demuxes by dst_port.
    let inner_r = Arc::clone(&inner);
    let stop_tx_r = stop_tx.clone();
    let mut stop_rx_r = stop_rx;
    let reader_handle = tokio::spawn(async move {
        let mut buf = Vec::with_capacity(8192);
        loop {
            let chunk_opt = tokio::select! {
                _ = stop_rx_r.wait_for(|&v| v) => None,
                item = recv_stream.data() => item,
            };
            let Some(Ok(chunk)) = chunk_opt else {
                break;
            };
            let _ = recv_stream.flow_control().release_capacity(chunk.len());
            if chunk.is_empty() {
                continue;
            }
            buf.extend_from_slice(&chunk);

            let mut consumed = 0usize;
            while buf.len() - consumed >= 4 {
                let frame_len = u32::from_be_bytes([
                    buf[consumed],
                    buf[consumed + 1],
                    buf[consumed + 2],
                    buf[consumed + 3],
                ]) as usize;
                if !(UDP_HDR_IN_LEN..=MAX_UDP_FRAME_LEN).contains(&frame_len) {
                    close_udp_mux(&inner_r, &stop_tx_r);
                    return;
                }
                if buf.len() - consumed < 4 + frame_len {
                    break;
                }
                let f = &buf[consumed + 4..consumed + 4 + frame_len];
                let src_ip = decode_padded_ip(&f[0..16]);
                let src_port = u16::from_be_bytes([f[16], f[17]]);
                let dst_port = u16::from_be_bytes([f[34], f[35]]);
                let payload = f[UDP_HDR_IN_LEN..].to_vec();
                consumed += 4 + frame_len;

                let peer = TargetAddr::Ip(SocketAddr::new(src_ip, src_port));
                let target_entry = {
                    let guard = inner_r.lock().unwrap_or_else(|e| e.into_inner());
                    guard.sessions.get(&dst_port).map(|s| {
                        (
                            s.tx.clone(),
                            Arc::clone(&s.queued_bytes),
                            Arc::clone(&guard.total_queued_bytes),
                        )
                    })
                };
                if let Some((ch, queued_bytes, global_queued)) = target_entry {
                    let plen = payload.len();
                    let reserved = if plen == 0 {
                        true
                    } else if try_reserve_udp_bytes(
                        &queued_bytes,
                        plen,
                        MAX_UDP_SESSION_QUEUED_BYTES,
                    ) {
                        if try_reserve_udp_bytes(&global_queued, plen, MAX_UDP_GLOBAL_QUEUED_BYTES)
                        {
                            true
                        } else {
                            queued_bytes.fetch_sub(plen, Ordering::AcqRel);
                            false
                        }
                    } else {
                        false
                    };
                    if reserved {
                        let pkt = UdpDatagram {
                            payload,
                            peer,
                            reserved: plen,
                            queued: queued_bytes,
                            global_queued,
                        };
                        let _ = ch.try_send(pkt);
                    }
                }
            }
            if consumed > 0 {
                if consumed >= buf.len() {
                    buf.clear();
                    if buf.capacity() > 16_384 {
                        buf.shrink_to(8192);
                    }
                } else {
                    buf.drain(..consumed);
                }
            }
        }
        close_udp_mux(&inner_r, &stop_tx_r);
    });

    Arc::new(UdpMuxState {
        epoch,
        tx,
        inner,
        stop_tx,
        tasks: StdMutex::new(vec![writer_handle, reader_handle]),
        next_port: AtomicU16::new(20_000),
        dns_cache: StdMutex::new(BoundedUdpDnsCache::default()),
    })
}

/// Resolves a proxied UDP domain strictly INSIDE the TrustTunnel `_udp2` tunnel (never calling
/// local/ISP DNS or bypassing `detour`), with a bounded 60-second TTL cache.
async fn resolve_domain_over_udp2(mux: &Arc<UdpMuxState>, domain: &str) -> io::Result<IpAddr> {
    let clean = domain
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return Ok(ip);
    }
    let key = clean.to_ascii_lowercase();
    let now = Instant::now();
    {
        let cache = mux.dns_cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ip) = cache.get(&key, now) {
            return Ok(ip);
        }
    }

    struct TempPortGuard {
        mux: Arc<UdpMuxState>,
        port: u16,
    }
    impl Drop for TempPortGuard {
        fn drop(&mut self) {
            self.mux
                .inner
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .sessions
                .remove(&self.port);
        }
    }

    let Some((tmp_port, mut rx)) = mux
        .alloc_port()
        .map_err(|e| io::Error::other(e.to_string()))?
    else {
        return Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "trusttunnel _udp2 stream closed during DNS lookup",
        ));
    };
    let _guard = TempPortGuard {
        mux: Arc::clone(mux),
        port: tmp_port,
    };

    let resolvers = [
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53),
    ];
    for dns_sa in resolvers {
        let mut txid_b = [0u8; 2];
        awgm_crypto::random_bytes(&mut txid_b)
            .map_err(|e| io::Error::other(format!("DNS TXID CSPRNG failed: {e}")))?;
        let txid = u16::from_be_bytes(txid_b);
        let query = encode_dns_a_query(clean, txid)?;
        let frame = encode_udp2_outgoing(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            tmp_port,
            dns_sa.ip(),
            dns_sa.port(),
            &query,
        );
        let deadline = tokio::time::Instant::now() + UDP_DNS_QUERY_TIMEOUT;
        match tokio::time::timeout_at(deadline, mux.tx.send(Bytes::from(frame))).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "_udp2 writer closed",
                ));
            }
            Err(_) => {
                if mux.is_closed() {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "_udp2 writer closed",
                    ));
                }
                continue;
            }
        }

        for _ in 0..8 {
            let Some(rem) = deadline.checked_duration_since(tokio::time::Instant::now()) else {
                break;
            };
            match tokio::time::timeout(rem, rx.recv()).await {
                Ok(Some(pkt)) => {
                    if pkt.peer != TargetAddr::Ip(dns_sa) {
                        continue;
                    }
                    if let Some(v4) = parse_dns_a_reply(&pkt.payload, &query) {
                        let ip = IpAddr::V4(v4);
                        let mut cache = mux.dns_cache.lock().unwrap_or_else(|e| e.into_inner());
                        cache.insert(key, ip, Instant::now());
                        return Ok(ip);
                    }
                }
                Ok(None) => {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "trusttunnel _udp2 stream closed during DNS lookup",
                    ));
                }
                Err(_) => break,
            }
        }
    }

    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("trusttunnel _udp2 DNS lookup failed for '{domain}'"),
    ))
}

fn encode_dns_a_query(domain: &str, txid: u16) -> io::Result<Vec<u8>> {
    if domain.is_empty() || domain.len() > 253 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid UDP target domain",
        ));
    }
    let mut pkt = Vec::with_capacity(12 + domain.len() + 6);
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid DNS label in UDP target domain",
            ));
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN
    Ok(pkt)
}

fn skip_dns_name(pkt: &[u8], mut off: usize) -> Option<usize> {
    for _ in 0..128 {
        if off >= pkt.len() {
            return None;
        }
        let len = pkt[off];
        if len == 0 {
            return Some(off + 1);
        }
        if (len & 0xc0) == 0xc0 {
            return (off + 2 <= pkt.len()).then_some(off + 2);
        }
        if (len & 0xc0) != 0 {
            return None;
        }
        off = off.checked_add(1 + len as usize)?;
        if off > pkt.len() {
            return None;
        }
    }
    None
}

fn match_dns_a_question(query: &[u8], resp: &[u8]) -> Option<usize> {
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

fn parse_dns_a_reply(pkt: &[u8], expected_query: &[u8]) -> Option<Ipv4Addr> {
    if pkt.len() < 12 || expected_query.len() < 12 {
        return None;
    }
    // Require matching TXID, QR=1, OPCODE=0, TC=0, RCODE=0, QDCOUNT=1, and matching Question.
    if pkt[0..2] != expected_query[0..2]
        || (pkt[2] & 0x80) == 0
        || (pkt[2] & 0x78) != 0
        || (pkt[2] & 0x02) != 0
        || (pkt[3] & 0x0f) != 0
    {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    if qdcount != 1 {
        return None;
    }
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let mut off = match_dns_a_question(expected_query, pkt)?;
    for _ in 0..ancount {
        off = skip_dns_name(pkt, off)?;
        if off.checked_add(10)? > pkt.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
        let rclass = u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]);
        let rdlen = u16::from_be_bytes([pkt[off + 8], pkt[off + 9]]) as usize;
        off += 10;
        if off.checked_add(rdlen)? > pkt.len() {
            return None;
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            return Some(Ipv4Addr::new(
                pkt[off],
                pkt[off + 1],
                pkt[off + 2],
                pkt[off + 3],
            ));
        }
        off += rdlen;
    }
    None
}

impl Outbound for TrustTunnelOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "TrustTunnel"
    }

    fn detour_tag(&self) -> Option<&str> {
        self.dial_opts.detour_tag()
    }

    fn supports_udp(&self) -> bool {
        true
    }

    fn on_network_change(&self) {
        self.net_epoch.fetch_add(1, Ordering::AcqRel);
        let evicted_udp = if let Ok(mut guard) = self.udp_mux.try_lock() {
            let cur_epoch = self.net_epoch.load(Ordering::Acquire);
            if guard
                .as_ref()
                .is_some_and(|m| m.epoch != cur_epoch || m.is_closed())
            {
                guard.take()
            } else {
                None
            }
        } else {
            None
        };
        drop(evicted_udp);
        let evicted_h2 = if let Ok(mut guard) = self.h2_pool.try_lock() {
            let cur_epoch = self.net_epoch.load(Ordering::Acquire);
            if guard
                .as_ref()
                .is_some_and(|e| e.epoch != cur_epoch || e.dead.load(Ordering::Acquire))
            {
                guard.take()
            } else {
                None
            }
        } else {
            None
        };
        drop(evicted_h2);
    }

    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
        Box::pin(async move {
            let authority = format_connect_authority(target)?;
            let (send_stream, recv_stream) = self
                .open_connect_stream(&authority, "Linux awgm-core")
                .await?;
            Ok(Box::new(H2TunnelStream::new(send_stream, recv_stream)) as ProxyStream)
        })
    }

    fn dial_udp<'a>(
        &'a self,
        _target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
        Box::pin(async move {
            for _ in 0..2 {
                let mux = self.get_or_open_udp_mux().await?;
                if let Some((local_port, rx)) = mux.alloc_port()? {
                    return Ok(Box::new(TrustTunnelPacketStream {
                        mux,
                        local_port,
                        rx: Mutex::new(rx),
                    }) as Box<dyn PacketStream>);
                }
            }
            bail!(
                "trusttunnel '{}' _udp2 mux closed during session allocation",
                self.tag
            )
        })
    }
}

struct TrustTunnelPacketStream {
    mux: Arc<UdpMuxState>,
    local_port: u16,
    rx: Mutex<mpsc::Receiver<UdpDatagram>>,
}

impl Drop for TrustTunnelPacketStream {
    fn drop(&mut self) {
        self.mux
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sessions
            .remove(&self.local_port);
    }
}

impl PacketStream for TrustTunnelPacketStream {
    fn send_to<'a>(
        &'a self,
        buf: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            if self.mux.is_closed() {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "trusttunnel _udp2 stream closed",
                ));
            }
            if buf.len() > MAX_UDP_PAYLOAD {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "UDP datagram exceeds maximum payload size",
                ));
            }
            let dst_sa = match target {
                TargetAddr::Ip(sa) => *sa,
                TargetAddr::Domain(domain, port) => {
                    let resolved = resolve_domain_over_udp2(&self.mux, domain).await?;
                    SocketAddr::new(resolved, *port)
                }
            };
            let dst_ip = match dst_sa.ip() {
                IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                    Some(v4) => IpAddr::V4(v4),
                    None => IpAddr::V6(v6),
                },
                IpAddr::V4(v4) => IpAddr::V4(v4),
            };
            let src_ip = match dst_ip {
                IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
            };
            let frame = encode_udp2_outgoing(src_ip, self.local_port, dst_ip, dst_sa.port(), buf);
            match tokio::time::timeout(UDP_SEND_QUEUE_TIMEOUT, self.mux.tx.send(Bytes::from(frame)))
                .await
            {
                Ok(Ok(())) => Ok(buf.len()),
                Ok(Err(_)) => Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "_udp2 writer closed",
                )),
                Err(_) => {
                    if self.mux.is_closed() {
                        Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "_udp2 writer closed",
                        ))
                    } else {
                        log::debug!(
                            "trusttunnel _udp2 send queue saturated; dropping UDP datagram"
                        );
                        Ok(buf.len())
                    }
                }
            }
        })
    }

    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, TargetAddr)>> {
        Box::pin(async move {
            let mut rx = self.rx.lock().await;
            let Some(pkt) = rx.recv().await else {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "trusttunnel _udp2 stream closed",
                ));
            };
            let n = pkt.payload.len().min(buf.len());
            buf[..n].copy_from_slice(&pkt.payload[..n]);
            Ok((n, pkt.peer.clone()))
        })
    }
}

/// Encodes a 16-byte IP field per TrustTunnel `PROTOCOL.md` §11.2:
/// IPv4 -> 12 zero bytes + 4 IPv4 octets; IPv6 -> 16 raw bytes.
pub(crate) fn encode_padded_ip(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v4) => {
            let mut out = [0u8; 16];
            out[12..16].copy_from_slice(&v4.octets());
            out
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                let mut out = [0u8; 16];
                out[12..16].copy_from_slice(&v4.octets());
                out
            } else {
                v6.octets()
            }
        }
    }
}

/// Decodes a 16-byte IP field per TrustTunnel `PROTOCOL.md` §11.2:
/// first 12 bytes zero AND not `::1` -> IPv4, else IPv6.
pub(crate) fn decode_padded_ip(raw: &[u8]) -> IpAddr {
    let mut b = [0u8; 16];
    b.copy_from_slice(&raw[..16]);
    if b[..12] == [0u8; 12] && b != Ipv6Addr::LOCALHOST.octets() {
        IpAddr::V4(Ipv4Addr::new(b[12], b[13], b[14], b[15]))
    } else {
        IpAddr::V6(Ipv6Addr::from(b))
    }
}

/// Encodes a TrustTunnel `_udp2` outgoing frame (`PROTOCOL.md` §6.3) with empty app_name (`L = 0`).
pub(crate) fn encode_udp2_outgoing(
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let body_len = (UDP_HDR_OUT_BASE_LEN + payload.len()) as u32;
    let mut out = Vec::with_capacity(4 + body_len as usize);
    out.extend_from_slice(&body_len.to_be_bytes());
    out.extend_from_slice(&encode_padded_ip(src_ip));
    out.extend_from_slice(&src_port.to_be_bytes());
    out.extend_from_slice(&encode_padded_ip(dst_ip));
    out.extend_from_slice(&dst_port.to_be_bytes());
    out.push(0); // app_name_len = 0
    out.extend_from_slice(payload);
    out
}

fn format_connect_authority(target: &TargetAddr) -> Result<String> {
    match target {
        TargetAddr::Ip(SocketAddr::V4(v4)) => Ok(format!("{}:{}", v4.ip(), v4.port())),
        TargetAddr::Ip(SocketAddr::V6(v6)) => Ok(format!("[{}]:{}", v6.ip(), v6.port())),
        TargetAddr::Domain(host, port) => {
            let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
            if clean.is_empty()
                || clean
                    .bytes()
                    .any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b'/' | b'?' | b'#' | b'@'))
            {
                bail!("invalid CONNECT target host '{host}'");
            }
            if clean.parse::<Ipv6Addr>().is_ok() {
                Ok(format!("[{clean}]:{port}"))
            } else {
                Ok(format!("{clean}:{port}"))
            }
        }
    }
}

/// Bidirectional `AsyncRead + AsyncWrite` wrapper around an HTTP/2 CONNECT stream.
struct H2TunnelStream {
    send: SendStream<Bytes>,
    recv: RecvStream,
    read_buf: Bytes,
    eof: bool,
    pending_err: Option<io::Error>,
    write_reserved: usize,
    shutdown_sent: bool,
}

impl H2TunnelStream {
    fn new(send: SendStream<Bytes>, recv: RecvStream) -> Self {
        Self {
            send,
            recv,
            read_buf: Bytes::new(),
            eof: false,
            pending_err: None,
            write_reserved: 0,
            shutdown_sent: false,
        }
    }
}

impl AsyncRead for H2TunnelStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let start_filled = buf.filled().len();
        if !this.read_buf.is_empty() {
            let n = this.read_buf.len().min(buf.remaining());
            buf.put_slice(&this.read_buf[..n]);
            let _ = this.read_buf.split_to(n);
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
        }
        if this.pending_err.is_some() {
            if buf.filled().len() > start_filled {
                return Poll::Ready(Ok(()));
            }
            return Poll::Ready(Err(this.pending_err.take().unwrap()));
        }
        if this.eof {
            return Poll::Ready(Ok(()));
        }
        let mut frames = 0usize;
        while buf.remaining() > 0 {
            if frames >= MAX_H2_BATCH_FRAMES {
                if buf.filled().len() > start_filled {
                    break;
                }
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            match this.recv.poll_data(cx) {
                Poll::Pending => {
                    if buf.filled().len() > start_filled {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Pending;
                }
                Poll::Ready(None) => {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(e))) => {
                    this.eof = true;
                    let err = io::Error::other(format!("H2 read error: {e}"));
                    if buf.filled().len() > start_filled {
                        this.pending_err = Some(err);
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(err));
                }
                Poll::Ready(Some(Ok(chunk))) => {
                    let len = chunk.len();
                    if len == 0 {
                        frames += 1;
                        continue;
                    }
                    let _ = this.recv.flow_control().release_capacity(len);
                    let n = len.min(buf.remaining());
                    buf.put_slice(&chunk[..n]);
                    if n < len {
                        this.read_buf = chunk.slice(n..);
                        return Poll::Ready(Ok(()));
                    }
                    frames += 1;
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for H2TunnelStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let want = buf.len().min(MAX_H2_WRITE_CHUNK);
        let mut zero_retries = 0u8;
        loop {
            if this.write_reserved < want {
                this.send.reserve_capacity(want);
                this.write_reserved = want;
            }
            match this.send.poll_capacity(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "H2 stream closed",
                    )));
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::other(format!("H2 write capacity: {e}"))));
                }
                Poll::Ready(Some(Ok(cap))) => {
                    this.write_reserved = 0;
                    let n = cap.min(want);
                    if n == 0 {
                        if zero_retries > 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::WriteZero,
                                "H2 stream granted zero write capacity",
                            )));
                        }
                        zero_retries += 1;
                        continue;
                    }
                    this.send
                        .send_data(Bytes::copy_from_slice(&buf[..n]), false)
                        .map_err(|e| io::Error::other(format!("H2 send_data: {e}")))?;
                    return Poll::Ready(Ok(n));
                }
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if !this.shutdown_sent {
            this.shutdown_sent = true;
            let _ = this.send.send_data(Bytes::new(), true);
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn encodes_and_decodes_padded_ipv4_ipv6_and_loopback() {
        let v4 = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));
        let enc_v4 = encode_padded_ip(v4);
        assert_eq!(&enc_v4[..12], &[0u8; 12]);
        assert_eq!(&enc_v4[12..], &[1, 2, 3, 4]);
        assert_eq!(decode_padded_ip(&enc_v4), v4);

        // `::1` must remain IPv6 per TrustTunnel PROTOCOL.md §11.2
        let v6_lo = IpAddr::V6(Ipv6Addr::LOCALHOST);
        assert_eq!(decode_padded_ip(&encode_padded_ip(v6_lo)), v6_lo);

        let v6 = IpAddr::V6("2001:db8::42".parse().unwrap());
        assert_eq!(decode_padded_ip(&encode_padded_ip(v6)), v6);
    }

    #[tokio::test]
    async fn trusttunnel_h2_connect_and_udp2_multiplex_roundtrip() {
        let (cli_io, srv_io) = tokio::io::duplex(64 * 1024);

        // Minimal TrustTunnel H2 server supporting TCP echo CONNECT and `_udp2` echo
        let srv_task = tokio::spawn(async move {
            let mut h2_srv = h2::server::handshake(srv_io).await.unwrap();
            while let Some(Ok((req, mut respond))) = h2_srv.accept().await {
                assert_eq!(req.method(), Method::CONNECT);
                let auth = req
                    .headers()
                    .get("proxy-authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                assert_eq!(auth, "Basic dXNlcjpwYXNz");
                let authority = req.uri().to_string();
                let resp = http::Response::builder().status(200).body(()).unwrap();
                let send = respond.send_response(resp, false).unwrap();
                let recv = req.into_body();
                if authority == "_udp2" {
                    tokio::spawn(async move {
                        let mut stream = H2TunnelStream::new(send, recv);
                        let mut len_b = [0u8; 4];
                        while stream.read_exact(&mut len_b).await.is_ok() {
                            let flen = u32::from_be_bytes(len_b) as usize;
                            let mut body = vec![0u8; flen];
                            stream.read_exact(&mut body).await.unwrap();
                            let src_ip = &body[0..16];
                            let src_port = &body[16..18];
                            let dst_ip = &body[18..34];
                            let dst_port = &body[34..36];
                            let app_len = body[36] as usize;
                            let payload = &body[37 + app_len..];

                            // Answer in-tunnel DNS A query to 1.1.1.1:53 for domain-target test
                            let dst_decoded = decode_padded_ip(dst_ip);
                            let dst_p = u16::from_be_bytes([dst_port[0], dst_port[1]]);
                            let reply_payload: Vec<u8> = if dst_decoded
                                == IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))
                                && dst_p == 53
                                && payload.len() >= 12
                            {
                                let mut ans = Vec::new();
                                ans.extend_from_slice(&payload[0..2]); // txid
                                ans.extend_from_slice(&[
                                    0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
                                ]);
                                ans.extend_from_slice(&payload[12..]); // question
                                // Answer: pointer 0xC00C, TYPE=A, CLASS=IN, TTL=60, RDLEN=4, 9.8.7.6
                                ans.extend_from_slice(&[
                                    0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c,
                                    0x00, 0x04, 9, 8, 7, 6,
                                ]);
                                ans
                            } else {
                                payload.to_vec()
                            };

                            // Incoming frame omits app_name (PROTOCOL.md §6.4) and swaps src/dst
                            let in_len = (36 + reply_payload.len()) as u32;
                            let mut reply = Vec::with_capacity(4 + in_len as usize);
                            reply.extend_from_slice(&in_len.to_be_bytes());
                            reply.extend_from_slice(dst_ip);
                            reply.extend_from_slice(dst_port);
                            reply.extend_from_slice(src_ip);
                            reply.extend_from_slice(src_port);
                            reply.extend_from_slice(&reply_payload);
                            stream.write_all(&reply).await.unwrap();
                        }
                    });
                } else {
                    tokio::spawn(async move {
                        let mut stream = H2TunnelStream::new(send, recv);
                        let mut tmp = [0u8; 4096];
                        while let Ok(n) = stream.read(&mut tmp).await {
                            if n == 0 {
                                break;
                            }
                            stream.write_all(&tmp[..n]).await.unwrap();
                        }
                        let _ = stream.shutdown().await;
                    });
                }
            }
        });

        let (sender, conn) = h2::client::Builder::new()
            .initial_window_size(H2_STREAM_WINDOW)
            .handshake::<_, Bytes>(cli_io)
            .await
            .unwrap();
        let (dead, ping_tx, conn_task) =
            spawn_h2_driver(conn, "tt-test".to_string(), H2_PING_TIMEOUT);

        let ob = TrustTunnelOutbound {
            tag: "tt-test".to_string(),
            server: TargetAddr::from_host_port("127.0.0.1", 443),
            auth_header: zeroize::Zeroizing::new("Basic dXNlcjpwYXNz".to_string()),
            security: StreamSecurity::from_mandatory_tls(
                Some(&awgm_proto::config::TlsConfig {
                    insecure: true,
                    ..Default::default()
                }),
                "vpn.example.com",
                vec!["h2".to_string()],
                None,
                None,
            )
            .unwrap(),
            dial_opts: DialOptions::default(),
            h2_pool: Arc::new(Mutex::new(Some(H2PoolEntry {
                epoch: 0,
                sender,
                dead,
                ping_tx,
            }))),
            udp_mux: Arc::new(Mutex::new(None)),
            net_epoch: AtomicU32::new(0),
        };

        // 1. TCP CONNECT stream roundtrip
        let mut tcp = ob
            .dial_tcp(&TargetAddr::from_host_port("example.com", 443))
            .await
            .unwrap();
        tcp.write_all(b"hello trusttunnel").await.unwrap();
        tcp.shutdown().await.unwrap();
        let mut got = Vec::new();
        tcp.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"hello trusttunnel");

        // 2. Multiplexed `_udp2` IPv4, IPv4-mapped IPv6, native IPv6, AND in-tunnel domain DNS
        let dst4 = TargetAddr::Ip("8.8.8.8:53".parse().unwrap());
        let dst4_mapped = TargetAddr::Ip("[::ffff:8.8.4.4]:53".parse().unwrap());
        let dst6 = TargetAddr::Ip("[2001:4860:4860::8888]:53".parse().unwrap());
        let dst_dom = TargetAddr::Domain("udp-in-tunnel.test".to_string(), 443);
        let udp1 = ob.dial_udp(&dst4).await.unwrap();
        let udp2 = ob.dial_udp(&dst6).await.unwrap();

        udp1.send_to(b"dns-v4", &dst4).await.unwrap();
        udp1.send_to(b"dns-v4m", &dst4_mapped).await.unwrap();
        udp1.send_to(b"via-tunnel-dns", &dst_dom).await.unwrap();
        udp2.send_to(b"dns-v6", &dst6).await.unwrap();

        let mut b1 = [0u8; 64];
        let (n1, from1) = udp1.recv_from(&mut b1).await.unwrap();
        assert_eq!(&b1[..n1], b"dns-v4");
        assert_eq!(from1, dst4);

        let (n1m, from1m) = udp1.recv_from(&mut b1).await.unwrap();
        assert_eq!(&b1[..n1m], b"dns-v4m");
        assert_eq!(from1m, TargetAddr::Ip("8.8.4.4:53".parse().unwrap()));

        let (n1d, from1d) = udp1.recv_from(&mut b1).await.unwrap();
        assert_eq!(&b1[..n1d], b"via-tunnel-dns");
        assert_eq!(from1d, TargetAddr::Ip("9.8.7.6:443".parse().unwrap()));

        let mut b2 = [0u8; 64];
        let (n2, from2) = udp2.recv_from(&mut b2).await.unwrap();
        assert_eq!(&b2[..n2], b"dns-v6");
        assert_eq!(from2, dst6);

        drop(udp1);
        drop(udp2);
        drop(ob);
        conn_task.abort();
        srv_task.abort();
    }

    #[tokio::test]
    async fn trusttunnel_per_stream_error_preserves_shared_h2_pool() {
        let (cli_io, srv_io) = tokio::io::duplex(64 * 1024);

        let srv_task = tokio::spawn(async move {
            let mut h2_srv = h2::server::handshake(srv_io).await.unwrap();
            while let Some(Ok((req, mut respond))) = h2_srv.accept().await {
                let authority = req.uri().to_string();
                if authority == "reset.example:443" {
                    respond.send_reset(h2::Reason::REFUSED_STREAM);
                    continue;
                }
                if authority == "slow.example:443" {
                    // Hold stream open past connect_timeout without responding
                    tokio::spawn(async move {
                        let _keep = (req, respond);
                        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                    });
                    continue;
                }
                let resp = http::Response::builder().status(200).body(()).unwrap();
                let send = respond.send_response(resp, false).unwrap();
                let recv = req.into_body();
                tokio::spawn(async move {
                    let mut stream = H2TunnelStream::new(send, recv);
                    let _ = stream.write_all(b"ok").await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        let (sender, conn) = h2::client::Builder::new()
            .initial_window_size(H2_STREAM_WINDOW)
            .handshake::<_, Bytes>(cli_io)
            .await
            .unwrap();
        let (dead, ping_tx, conn_task) =
            spawn_h2_driver(conn, "tt-iso".to_string(), Duration::from_millis(80));

        let ob = TrustTunnelOutbound {
            tag: "tt-iso".to_string(),
            server: TargetAddr::from_host_port("127.0.0.1", 1), // unreachable if re-dialed!
            auth_header: zeroize::Zeroizing::new("Basic dXNlcjpwYXNz".to_string()),
            security: StreamSecurity::from_mandatory_tls(
                Some(&awgm_proto::config::TlsConfig {
                    insecure: true,
                    ..Default::default()
                }),
                "vpn.example.com",
                vec!["h2".to_string()],
                None,
                None,
            )
            .unwrap(),
            dial_opts: DialOptions {
                connect_timeout: std::time::Duration::from_millis(80),
                ..Default::default()
            },
            h2_pool: Arc::new(Mutex::new(Some(H2PoolEntry {
                epoch: 0,
                sender,
                dead: Arc::clone(&dead),
                ping_tx,
            }))),
            udp_mux: Arc::new(Mutex::new(None)),
            net_epoch: AtomicU32::new(0),
        };

        // Per-stream RST_STREAM must fail only that stream, NOT wipe the shared H2 pool.
        assert!(
            ob.dial_tcp(&TargetAddr::from_host_port("reset.example", 443))
                .await
                .is_err()
        );
        // Per-stream CONNECT timeout with live H2 server responds to PING -> preserves shared H2 pool.
        assert!(
            ob.dial_tcp(&TargetAddr::from_host_port("slow.example", 443))
                .await
                .is_err()
        );
        assert!(!dead.load(Ordering::Acquire));

        // Subsequent CONNECT on the SAME H2 pool succeeds without redialing server port 1.
        let mut ok_stream = ob
            .dial_tcp(&TargetAddr::from_host_port("good.example", 443))
            .await
            .unwrap();
        let mut out = Vec::new();
        ok_stream.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"ok");

        drop(ob);
        conn_task.abort();
        srv_task.abort();
    }

    #[tokio::test]
    async fn trusttunnel_blackholed_h2_session_evicted_by_ping_check() {
        let (cli_io, srv_io) = tokio::io::duplex(64 * 1024);

        // Complete H2 handshake, then freeze the server side without closing (blackholed TCP).
        let srv_task = tokio::spawn(async move {
            let h2_srv = h2::server::handshake(srv_io).await.unwrap();
            let _keep_frozen = h2_srv;
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let (sender, conn) = h2::client::Builder::new()
            .initial_window_size(H2_STREAM_WINDOW)
            .handshake::<_, Bytes>(cli_io)
            .await
            .unwrap();
        let (dead, ping_tx, conn_task) =
            spawn_h2_driver(conn, "tt-bh".to_string(), Duration::from_millis(60));

        let ob = TrustTunnelOutbound {
            tag: "tt-bh".to_string(),
            server: TargetAddr::from_host_port("127.0.0.1", 1),
            auth_header: zeroize::Zeroizing::new("Basic dXNlcjpwYXNz".to_string()),
            security: StreamSecurity::from_mandatory_tls(
                Some(&awgm_proto::config::TlsConfig {
                    insecure: true,
                    ..Default::default()
                }),
                "vpn.example.com",
                vec!["h2".to_string()],
                None,
                None,
            )
            .unwrap(),
            dial_opts: DialOptions {
                connect_timeout: Duration::from_millis(60),
                ..Default::default()
            },
            h2_pool: Arc::new(Mutex::new(Some(H2PoolEntry {
                epoch: 0,
                sender,
                dead: Arc::clone(&dead),
                ping_tx,
            }))),
            udp_mux: Arc::new(Mutex::new(None)),
            net_epoch: AtomicU32::new(0),
        };

        assert!(
            ob.dial_tcp(&TargetAddr::from_host_port("any.example", 443))
                .await
                .is_err()
        );
        // Blackholed H2 connection failed the on-demand PING check -> marked dead & evicted!
        assert!(dead.load(Ordering::Acquire));
        assert!(ob.h2_pool.lock().await.is_none());

        drop(ob);
        conn_task.abort();
        srv_task.abort();
    }

    #[tokio::test]
    async fn h2_tunnel_stream_batches_frames_and_defers_pending_error() {
        use std::sync::atomic::AtomicUsize;
        use tokio::sync::Notify;

        /// Observes HTTP/2 frames delivered to the client connection so tests can wait
        /// deterministically on exact complete DATA/EOS/RST_STREAM arrival without fixed sleeps.
        struct H2FrameObserver<S> {
            inner: S,
            hdr: [u8; 9],
            hdr_pos: usize,
            rem_payload: usize,
            cur_type: u8,
            cur_flags: u8,
            cur_len: usize,
            cur_stream_id: u32,
            data_bytes: Arc<AtomicUsize>,
            eos_frames: Arc<AtomicUsize>,
            last_rst_stream: Arc<AtomicU32>,
            notify: Arc<Notify>,
        }

        impl<S> H2FrameObserver<S> {
            fn finish_frame(&mut self) -> bool {
                if self.cur_type == 0x00 {
                    self.data_bytes.fetch_add(self.cur_len, Ordering::Release);
                    if (self.cur_flags & 0x01) != 0 {
                        self.eos_frames.fetch_add(1, Ordering::Release);
                    }
                    true
                } else if self.cur_type == 0x03 {
                    self.last_rst_stream
                        .store(self.cur_stream_id, Ordering::Release);
                    true
                } else {
                    false
                }
            }

            fn observe(&mut self, mut slice: &[u8]) {
                let mut changed = false;
                while !slice.is_empty() {
                    if self.rem_payload > 0 {
                        let skip = self.rem_payload.min(slice.len());
                        self.rem_payload -= skip;
                        slice = &slice[skip..];
                        if self.rem_payload == 0 && self.finish_frame() {
                            changed = true;
                        }
                        continue;
                    }
                    let take = (9 - self.hdr_pos).min(slice.len());
                    self.hdr[self.hdr_pos..self.hdr_pos + take].copy_from_slice(&slice[..take]);
                    self.hdr_pos += take;
                    slice = &slice[take..];
                    if self.hdr_pos == 9 {
                        self.cur_len = ((self.hdr[0] as usize) << 16)
                            | ((self.hdr[1] as usize) << 8)
                            | (self.hdr[2] as usize);
                        self.cur_type = self.hdr[3];
                        self.cur_flags = self.hdr[4];
                        self.cur_stream_id = u32::from_be_bytes([
                            self.hdr[5] & 0x7f,
                            self.hdr[6],
                            self.hdr[7],
                            self.hdr[8],
                        ]);
                        self.hdr_pos = 0;
                        self.rem_payload = self.cur_len;
                        if self.rem_payload == 0 && self.finish_frame() {
                            changed = true;
                        }
                    }
                }
                if changed {
                    self.notify.notify_waiters();
                }
            }
        }

        async fn wait_for(notify: &Notify, mut cond: impl FnMut() -> bool) {
            loop {
                let fut = notify.notified();
                tokio::pin!(fut);
                fut.as_mut().enable();
                if cond() {
                    return;
                }
                fut.await;
            }
        }

        impl<S: AsyncRead + Unpin> AsyncRead for H2FrameObserver<S> {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut TaskContext<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                let this = self.as_mut().get_mut();
                let before = buf.filled().len();
                let poll = Pin::new(&mut this.inner).poll_read(cx, buf);
                if let Poll::Ready(Ok(())) = &poll {
                    let after = buf.filled().len();
                    if after > before {
                        this.observe(&buf.filled()[before..after]);
                    }
                }
                poll
            }
        }

        impl<S: AsyncWrite + Unpin> AsyncWrite for H2FrameObserver<S> {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut TaskContext<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Pin::new(&mut self.as_mut().get_mut().inner).poll_write(cx, buf)
            }
            fn poll_flush(
                mut self: Pin<&mut Self>,
                cx: &mut TaskContext<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.as_mut().get_mut().inner).poll_flush(cx)
            }
            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut TaskContext<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.as_mut().get_mut().inner).poll_shutdown(cx)
            }
        }

        let (cli_io, srv_io) = tokio::io::duplex(64 * 1024);
        let data_bytes = Arc::new(AtomicUsize::new(0));
        let eos_frames = Arc::new(AtomicUsize::new(0));
        let last_rst_stream = Arc::new(AtomicU32::new(0));
        let notify = Arc::new(Notify::new());
        let (reset_go_tx, reset_go_rx) = oneshot::channel::<()>();
        let reset_go_rx = Arc::new(Mutex::new(Some(reset_go_rx)));

        let srv_task = tokio::spawn({
            let reset_go_rx = Arc::clone(&reset_go_rx);
            async move {
                let mut h2_srv = h2::server::handshake(srv_io).await.unwrap();
                while let Some(Ok((req, mut respond))) = h2_srv.accept().await {
                    let authority = req.uri().to_string();
                    let _rx = req.into_body();
                    let resp = http::Response::builder().status(200).body(()).unwrap();
                    let mut send = respond.send_response(resp, false).unwrap();
                    if authority == "err.example:443" {
                        send.send_data(Bytes::from_static(b"ok1-"), false).unwrap();
                        send.send_data(Bytes::from_static(b"ok2"), false).unwrap();
                        let rx = reset_go_rx.lock().await.take().unwrap();
                        tokio::spawn(async move {
                            let _ = rx.await;
                            send.send_reset(h2::Reason::INTERNAL_ERROR);
                        });
                    } else {
                        send.send_data(Bytes::from_static(b"chunk1-"), false)
                            .unwrap();
                        send.send_data(Bytes::from_static(b"chunk2-"), false)
                            .unwrap();
                        send.send_data(Bytes::from_static(b"chunk3"), true).unwrap();
                    }
                }
            }
        });

        let obs_io = H2FrameObserver {
            inner: cli_io,
            hdr: [0u8; 9],
            hdr_pos: 0,
            rem_payload: 0,
            cur_type: 0,
            cur_flags: 0,
            cur_len: 0,
            cur_stream_id: 0,
            data_bytes: Arc::clone(&data_bytes),
            eos_frames: Arc::clone(&eos_frames),
            last_rst_stream: Arc::clone(&last_rst_stream),
            notify: Arc::clone(&notify),
        };
        let (mut sender, conn) = h2::client::Builder::new()
            .initial_window_size(H2_STREAM_WINDOW)
            .initial_connection_window_size(H2_CONN_WINDOW)
            .handshake::<_, Bytes>(obs_io)
            .await
            .unwrap();
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });

        // 1. Multi-frame single-call batch read + partial buffer spill + clean EOF
        let req = Request::builder()
            .method(Method::CONNECT)
            .uri("example.com:443")
            .body(())
            .unwrap();
        let (resp_fut, send_stream) = sender.send_request(req, false).unwrap();
        let resp = resp_fut.await.unwrap();
        let mut stream = H2TunnelStream::new(send_stream, resp.into_body());

        // Deterministically wait until all 3 DATA frames (20 bytes + EOS) reach client H2 driver.
        wait_for(&notify, || {
            data_bytes.load(Ordering::Acquire) >= 20 && eos_frames.load(Ordering::Acquire) >= 1
        })
        .await;
        tokio::task::yield_now().await;

        let mut small = [0u8; 4];
        stream.read_exact(&mut small).await.unwrap();
        assert_eq!(&small, b"chun");

        let mut coalesced = [0u8; 64];
        let n = stream.read(&mut coalesced).await.unwrap();
        assert_eq!(&coalesced[..n], b"k1-chunk2-chunk3");
        assert_eq!(stream.read(&mut coalesced).await.unwrap(), 0);

        // 2. Real mid-batch H2 RST_STREAM defers error without clobbering queued DATA bytes
        let req2 = Request::builder()
            .method(Method::CONNECT)
            .uri("err.example:443")
            .body(())
            .unwrap();
        let (resp_fut2, send_stream2) = sender.send_request(req2, false).unwrap();
        let err_stream_id = send_stream2.stream_id().as_u32();
        let resp2 = resp_fut2.await.unwrap();
        let mut stream2 = H2TunnelStream::new(send_stream2, resp2.into_body());
        // Wait until both DATA frames (7 bytes -> 27 total) are delivered into client H2 recv queue.
        wait_for(&notify, || data_bytes.load(Ordering::Acquire) >= 27).await;
        let _ = reset_go_tx.send(());
        wait_for(&notify, || {
            last_rst_stream.load(Ordering::Acquire) == err_stream_id
        })
        .await;
        tokio::task::yield_now().await;

        let mut out = [0u8; 32];
        let n2 = stream2.read(&mut out).await.unwrap();
        assert_eq!(&out[..n2], b"ok1-ok2");
        assert!(stream2.pending_err.is_some());
        assert!(stream2.read(&mut out).await.is_err());
        // Polling again after stream error deterministically returns EOF (0 bytes).
        assert_eq!(stream2.read(&mut out).await.unwrap(), 0);

        drop(stream);
        drop(stream2);
        drop(sender);
        conn_task.abort();
        let _ = conn_task.await;
        srv_task.await.unwrap();
    }

    #[tokio::test]
    async fn udp2_send_to_does_not_wedge_when_tx_queue_full_and_session_cap_enforced() {
        let (tx, _rx_held_full) = mpsc::channel::<Bytes>(1);
        tx.send(Bytes::from_static(b"fill")).await.unwrap();
        let inner: UdpMuxShared = Arc::new(StdMutex::new(UdpMuxInner {
            closed: false,
            sessions: HashMap::new(),
            total_queued_bytes: Arc::new(AtomicUsize::new(0)),
            last_prune: None,
            empty_prune_streak: 0,
        }));
        let (stop_tx, _stop_rx) = watch::channel(false);
        let mux = Arc::new(UdpMuxState {
            epoch: 0,
            tx,
            inner,
            stop_tx,
            tasks: StdMutex::new(Vec::new()),
            next_port: AtomicU16::new(20_000),
            dns_cache: StdMutex::new(BoundedUdpDnsCache::default()),
        });

        // Verify per-session byte cap helper rejects oversize reservation.
        let q = Arc::new(AtomicUsize::new(0));
        assert!(try_reserve_udp_bytes(&q, 128, 200));
        assert!(!try_reserve_udp_bytes(&q, 100, 200));

        // Verify send_to finishes within bounded time even when mux.tx is saturated.
        let (port, rx) = mux.alloc_port().unwrap().unwrap();
        let pkt_stream = TrustTunnelPacketStream {
            mux: Arc::clone(&mux),
            local_port: port,
            rx: Mutex::new(rx),
        };
        let target = TargetAddr::Ip("1.1.1.1:53".parse().unwrap());
        let res = tokio::time::timeout(
            Duration::from_secs(2),
            pkt_stream.send_to(b"hello", &target),
        )
        .await
        .expect("send_to must not hang indefinitely when _udp2 tx queue is full");
        assert!(res.is_ok());

        // Verify alloc_port() enforces MAX_UDP_SESSIONS and prunes closed sessions.
        let mut held_rxs = Vec::with_capacity(MAX_UDP_SESSIONS);
        for _ in 1..MAX_UDP_SESSIONS {
            let (_p, r) = mux.alloc_port().unwrap().unwrap();
            held_rxs.push(r);
        }
        assert!(
            mux.alloc_port().is_err(),
            "alloc_port must fail when MAX_UDP_SESSIONS active receivers exist"
        );
        // Dropping one receiver must allow alloc_port to prune it and succeed.
        held_rxs.pop();
        let (_reclaimed_p, _reclaimed_rx) = mux
            .alloc_port()
            .expect("alloc_port must reclaim closed receiver slots")
            .unwrap();
        drop(held_rxs);

        // Once mux closes, send_to surfaces BrokenPipe immediately.
        mux.shutdown();
        let err = pkt_stream.send_to(b"hello", &target).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    #[test]
    fn bounded_udp_dns_cache_evicts_fifo_at_cap_and_reclaims_expired() {
        let mut cache = BoundedUdpDnsCache::default();
        let t0 = Instant::now();
        for i in 0..UDP_DNS_CACHE_MAX {
            cache.insert(
                format!("d{i}.example.test"),
                IpAddr::V4(Ipv4Addr::new(10, 0, (i >> 8) as u8, (i & 0xff) as u8)),
                t0,
            );
        }
        assert_eq!(cache.entries.len(), UDP_DNS_CACHE_MAX);

        // Refreshing d0 bumps its sequence so it must NOT be evicted ahead of d1.
        cache.insert(
            "d0.example.test".to_string(),
            IpAddr::V4(Ipv4Addr::new(10, 9, 0, 1)),
            t0 + Duration::from_millis(1),
        );
        // Inserting a brand-new key at cap evicts the oldest live entry (d1).
        cache.insert(
            "fresh.example.test".to_string(),
            IpAddr::V4(Ipv4Addr::new(10, 9, 0, 2)),
            t0 + Duration::from_millis(2),
        );
        assert_eq!(cache.entries.len(), UDP_DNS_CACHE_MAX);
        assert_eq!(
            cache.get("d0.example.test", t0 + Duration::from_millis(2)),
            Some(IpAddr::V4(Ipv4Addr::new(10, 9, 0, 1)))
        );
        assert!(
            cache
                .get("d1.example.test", t0 + Duration::from_millis(2))
                .is_none(),
            "oldest non-refreshed entry d1 must be evicted FIFO"
        );
        assert_eq!(
            cache.get("fresh.example.test", t0 + Duration::from_millis(2)),
            Some(IpAddr::V4(Ipv4Addr::new(10, 9, 0, 2)))
        );

        // Once TTL passes, inserting one new key reclaims expired entries from the front.
        let t_after = t0 + UDP_DNS_CACHE_TTL + Duration::from_secs(1);
        cache.insert(
            "after_ttl.example.test".to_string(),
            IpAddr::V4(Ipv4Addr::new(10, 9, 0, 3)),
            t_after,
        );
        assert_eq!(cache.entries.len(), 1);
        assert_eq!(
            cache.get("after_ttl.example.test", t_after),
            Some(IpAddr::V4(Ipv4Addr::new(10, 9, 0, 3)))
        );

        // Repeated refreshes of existing keys must keep `order` bounded (no memory leak).
        for i in 0..(UDP_DNS_CACHE_MAX * 6) {
            cache.insert(
                "after_ttl.example.test".to_string(),
                IpAddr::V4(Ipv4Addr::new(10, 9, (i >> 8) as u8, (i & 0xff) as u8)),
                t_after + Duration::from_millis(i as u64),
            );
        }
        assert_eq!(cache.entries.len(), 1);
        assert!(
            cache.order.len() <= UDP_DNS_CACHE_MAX * 4,
            "order queue must stay bounded on repeated key refreshes (got {})",
            cache.order.len()
        );
    }

    #[test]
    fn udp_datagram_drop_releases_session_and_global_budgets() {
        let sess_q = Arc::new(AtomicUsize::new(0));
        let glob_q = Arc::new(AtomicUsize::new(0));
        assert!(try_reserve_udp_bytes(&sess_q, 1400, 2000));
        assert!(try_reserve_udp_bytes(&glob_q, 1400, 2000));
        assert!(!try_reserve_udp_bytes(&glob_q, 1400, 2000));
        {
            let _dg = UdpDatagram {
                payload: vec![0u8; 1400],
                peer: TargetAddr::Ip("1.1.1.1:53".parse().unwrap()),
                reserved: 1400,
                queued: Arc::clone(&sess_q),
                global_queued: Arc::clone(&glob_q),
            };
            assert_eq!(sess_q.load(Ordering::Acquire), 1400);
            assert_eq!(glob_q.load(Ordering::Acquire), 1400);
        }
        assert_eq!(sess_q.load(Ordering::Acquire), 0);
        assert_eq!(glob_q.load(Ordering::Acquire), 0);
    }

    #[test]
    fn parse_dns_a_reply_validates_question_opcode_tc_and_qdcount() {
        let query = encode_dns_a_query("api.example.org", 0x9a31).unwrap();
        let make_reply = |domain: &str, flags_hi: u8, qd: u16| {
            let mut pkt = encode_dns_a_query(domain, 0x9a31).unwrap();
            pkt[2] = flags_hi;
            pkt[3] = 0x80;
            pkt[4..6].copy_from_slice(&qd.to_be_bytes());
            pkt[6..8].copy_from_slice(&1u16.to_be_bytes());
            pkt.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
            pkt
        };
        // Case-insensitive QNAME match accepted.
        assert_eq!(
            parse_dns_a_reply(&make_reply("API.ExAmPlE.OrG", 0x81, 1), &query),
            Some(Ipv4Addr::new(1, 2, 3, 4))
        );
        // Mismatched QNAME rejected.
        assert_eq!(
            parse_dns_a_reply(&make_reply("spoof.example.org", 0x81, 1), &query),
            None
        );
        // Truncated (TC=1) rejected.
        assert_eq!(
            parse_dns_a_reply(&make_reply("api.example.org", 0x83, 1), &query),
            None
        );
        // Non-zero OPCODE rejected.
        assert_eq!(
            parse_dns_a_reply(&make_reply("api.example.org", 0x89, 1), &query),
            None
        );
        // QDCOUNT != 1 rejected.
        assert_eq!(
            parse_dns_a_reply(&make_reply("api.example.org", 0x81, 0), &query),
            None
        );
    }
}
