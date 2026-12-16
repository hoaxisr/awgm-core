use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::task::{Context as TaskContext, Poll, Waker};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use md5::Md5;
use portable_atomic::AtomicU64;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc::{self, OwnedPermit};
use tokio::sync::{Mutex, Notify, oneshot, watch};

use awgm_crypto::random_bytes;
use awgm_proto::config::{OutboundConfig, TlsConfig};
use awgm_proto::{BoxFuture, Outbound, PacketStream, ProxyStream, TargetAddr};

use crate::direct::{DialOptions, parse_duration_opt};
use crate::transport::{StreamSecurity, StreamTransport};
use crate::uot::{UOT_V2_MAGIC_HOST, UotV2PacketStream, encode_uot_v2_request_header};

// ---- AnyTLS v2 wire command constants (`anytls/anytls-go`) ----
const CMD_WASTE: u8 = 0;
const CMD_SYN: u8 = 1;
const CMD_PSH: u8 = 2;
const CMD_FIN: u8 = 3;
const CMD_SETTINGS: u8 = 4;
const CMD_ALERT: u8 = 5;
const CMD_UPDATE_PADDING_SCHEME: u8 = 6;
const CMD_SYNACK: u8 = 7;
const CMD_HEART_REQUEST: u8 = 8;
const CMD_HEART_RESPONSE: u8 = 9;
const CMD_SERVER_SETTINGS: u8 = 10;

const MAX_ANYTLS_PSH_CHUNK: usize = 16_384;
const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 30;
const MAX_PADDING_STOP: u32 = 64;
const MAX_PADDING_RULES: usize = 64;
const MAX_PADDING_ACTIONS_PER_RULE: usize = 16;
const MAX_WASTE_BYTES_PER_BATCH: usize = 65_536;
#[cfg(target_pointer_width = "64")]
const STREAM_RX_CHANNEL_CAP: usize = 128;
#[cfg(not(target_pointer_width = "64"))]
const STREAM_RX_CHANNEL_CAP: usize = 32;
#[cfg(target_pointer_width = "64")]
const WRITER_TX_CHANNEL_CAP: usize = 256;
#[cfg(not(target_pointer_width = "64"))]
const WRITER_TX_CHANNEL_CAP: usize = 32;
#[cfg(target_pointer_width = "64")]
const MAX_STREAM_RX_BYTES: usize = 1024 * 1024;
#[cfg(not(target_pointer_width = "64"))]
const MAX_STREAM_RX_BYTES: usize = 256 * 1024;
#[cfg(target_pointer_width = "64")]
const MAX_SESSION_RX_BYTES: usize = 4 * 1024 * 1024;
#[cfg(not(target_pointer_width = "64"))]
const MAX_SESSION_RX_BYTES: usize = 512 * 1024;
#[cfg(target_pointer_width = "64")]
const MAX_ANYTLS_POOL_SESSIONS: usize = 16;
#[cfg(not(target_pointer_width = "64"))]
const MAX_ANYTLS_POOL_SESSIONS: usize = 4;
const STREAM_RX_DELIVERY_TIMEOUT: Duration = Duration::from_secs(2);
const DEFAULT_PADDING_SCHEME: &str = "\
stop=8\n\
0=30-30\n\
1=100-400\n\
2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n\
3=9-9,500-1000\n\
4=500-1000\n\
5=500-1000\n\
6=500-1000\n\
7=500-1000";

fn monotonic_now_secs() -> u64 {
    static BASE: OnceLock<Instant> = OnceLock::new();
    BASE.get_or_init(Instant::now).elapsed().as_secs()
}

fn rand_range(min: usize, max: usize) -> usize {
    if max <= min {
        return min;
    }
    let mut b = [0u8; 4];
    let _ = random_bytes(&mut b);
    let span = (max - min).saturating_add(1);
    min + (u32::from_be_bytes(b) as usize) % span
}

#[derive(Debug, Clone)]
enum PadAction {
    Size(usize, usize),
    CheckMark,
}

#[derive(Debug, Clone)]
struct PaddingScheme {
    stop: u32,
    rules: HashMap<u32, Vec<PadAction>>,
    md5_hex: String,
}

impl PaddingScheme {
    fn parse(raw: &str) -> Self {
        let mut stop = 0u32;
        let mut rules: HashMap<u32, Vec<PadAction>> = HashMap::new();
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let Some((k, v)) = trimmed.split_once('=') else {
                continue;
            };
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("stop") {
                if let Ok(n) = val.parse::<u32>() {
                    stop = n.min(MAX_PADDING_STOP);
                }
                continue;
            }
            if rules.len() >= MAX_PADDING_RULES {
                continue;
            }
            if let Ok(idx) = key.parse::<u32>()
                && idx <= MAX_PADDING_STOP
            {
                let mut actions = Vec::new();
                for token in val.split(',').take(MAX_PADDING_ACTIONS_PER_RULE) {
                    let t = token.trim();
                    if t.eq_ignore_ascii_case("c") {
                        actions.push(PadAction::CheckMark);
                    } else if let Some((lo_s, hi_s)) = t.split_once('-') {
                        if let (Ok(lo), Ok(hi)) =
                            (lo_s.trim().parse::<usize>(), hi_s.trim().parse::<usize>())
                        {
                            let (a, b) = if lo <= hi { (lo, hi) } else { (hi, lo) };
                            actions.push(PadAction::Size(a.min(16_384), b.min(16_384)));
                        }
                    } else if let Ok(exact) = t.parse::<usize>() {
                        let clamped = exact.min(16_384);
                        actions.push(PadAction::Size(clamped, clamped));
                    }
                }
                if !actions.is_empty() {
                    rules.insert(idx, actions);
                }
            }
        }
        let md5_hex = hex::encode(Md5::digest(raw.as_bytes()));
        Self {
            stop,
            rules,
            md5_hex,
        }
    }

    fn padding0_len(&self) -> usize {
        if let Some(actions) = self.rules.get(&0) {
            for a in actions {
                if let PadAction::Size(lo, hi) = *a {
                    return rand_range(lo, hi);
                }
            }
        }
        30
    }

    fn sizes_for_pkt(&self, pkt_idx: u32) -> Option<Vec<Option<usize>>> {
        if pkt_idx == 0 || pkt_idx >= self.stop {
            return None;
        }
        let actions = self.rules.get(&pkt_idx)?;
        let mut out = Vec::with_capacity(actions.len());
        for a in actions {
            match *a {
                PadAction::CheckMark => out.push(None),
                PadAction::Size(lo, hi) => out.push(Some(rand_range(lo, hi))),
            }
        }
        Some(out)
    }
}

/// Pure-Rust AnyTLS v2 multiplexed TLS outbound matching `anytls/anytls-go` and `sing-box`,
/// with SHA-256 auth, configurable/server-updatable padding schemes, session pooling, UoT v2 UDP,
/// and `detour` chaining.
pub struct AnytlsOutbound {
    tag: String,
    server: TargetAddr,
    password_sha256: zeroize::Zeroizing<[u8; 32]>,
    security: StreamSecurity,
    padding_scheme: Arc<RwLock<PaddingScheme>>,
    idle_timeout_secs: u64,
    min_idle_session: usize,
    dial_opts: DialOptions,
    sessions: Mutex<Vec<Arc<AnyTlsSession>>>,
    net_epoch: AtomicU32,
}

impl AnytlsOutbound {
    pub fn from_config(cfg: &OutboundConfig, dial_opts: DialOptions) -> Result<Self> {
        let host = cfg
            .server
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("anytls '{}' missing server", cfg.tag))?;
        let port = cfg
            .server_port
            .filter(|&p| p != 0)
            .ok_or_else(|| anyhow::anyhow!("anytls '{}' missing server_port", cfg.tag))?;
        let password = cfg
            .password
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("anytls '{}' missing password", cfg.tag))?;

        let mut password_sha256 = zeroize::Zeroizing::new([0u8; 32]);
        password_sha256.copy_from_slice(&Sha256::digest(password.as_bytes()));

        // AnyTLS has no transport encryption of its own and always requires TLS.
        let effective_tls = match &cfg.tls {
            Some(t) => {
                if !t.enabled {
                    bail!(
                        "anytls '{}' requires TLS (tls.enabled must be true)",
                        cfg.tag
                    );
                }
                t.clone()
            }
            None => TlsConfig {
                enabled: true,
                server_name: Some(host.to_string()),
                ..Default::default()
            },
        };
        let security =
            StreamSecurity::from_config(Some(&effective_tls), host, &StreamTransport::None)
                .with_context(|| format!("anytls '{}' TLS config invalid", cfg.tag))?;

        let raw_scheme = if cfg.padding_scheme.is_empty() {
            DEFAULT_PADDING_SCHEME.to_string()
        } else {
            cfg.padding_scheme.join("\n")
        };
        let padding_scheme = Arc::new(RwLock::new(PaddingScheme::parse(&raw_scheme)));

        let idle_timeout_secs = parse_duration_opt(
            cfg.idle_session_timeout.as_deref(),
            Duration::from_secs(DEFAULT_IDLE_TIMEOUT_SECS),
        )
        .as_secs()
        .max(5);
        let min_idle_session = cfg.min_idle_session.unwrap_or(0).min(8);

        Ok(Self {
            tag: cfg.tag.clone(),
            server: TargetAddr::from_host_port(host, port),
            password_sha256,
            security,
            padding_scheme,
            idle_timeout_secs,
            min_idle_session,
            dial_opts,
            sessions: Mutex::new(Vec::new()),
            net_epoch: AtomicU32::new(0),
        })
    }

    async fn get_or_open_session(&self) -> Result<Arc<AnyTlsSession>> {
        let dial_epoch = self.net_epoch.load(Ordering::Acquire);
        {
            let now = monotonic_now_secs();
            let mut pool = self.sessions.lock().await;

            let max_idle_keep = self.min_idle_session.max(1);
            let mut idle_kept = 0usize;
            pool.retain(|s| {
                if !s.is_pool_eligible() || s.epoch != dial_epoch {
                    return false;
                }
                if s.active_streams() == 0 {
                    // Always evict expired idle sessions (stale NAT/server state),
                    // and cap surplus unexpired idle sessions to `min_idle_session.max(1)`.
                    if now.saturating_sub(s.last_active_secs()) > self.idle_timeout_secs
                        || idle_kept >= max_idle_keep
                    {
                        return false;
                    }
                    idle_kept += 1;
                }
                true
            });

            // Prefer an existing alive session with spare capacity (up to 64 concurrent streams/session)
            if let Some(sess) = pool
                .iter()
                .filter(|s| s.active_streams() < 64)
                .min_by_key(|s| s.active_streams())
                .cloned()
            {
                return Ok(sess);
            }
        }

        // Dial outside the pool lock so a cyclic `domain_resolver` detour or slow TLS handshake
        // cannot self-deadlock or block sibling callers waiting for an active session.
        let label = format!("anytls '{}'", self.tag);
        let tls_stream = self
            .security
            .dial_and_wrap_with_resolver(
                &self.server,
                &self.dial_opts,
                self.dial_opts.connect_timeout,
                &label,
            )
            .await?;

        let mut pool = self.sessions.lock().await;
        let cur_epoch = self.net_epoch.load(Ordering::Acquire);
        let now = monotonic_now_secs();
        pool.retain(|s| {
            s.is_pool_eligible()
                && s.epoch == cur_epoch
                && !(s.active_streams() == 0
                    && now.saturating_sub(s.last_active_secs()) > self.idle_timeout_secs)
        });
        // Re-check pool under lock to coalesce thundering-herd dials before spawning session tasks.
        if cur_epoch == dial_epoch
            && let Some(existing) = pool
                .iter()
                .filter(|s| s.active_streams() < 64)
                .min_by_key(|s| s.active_streams())
                .cloned()
        {
            drop(tls_stream);
            return Ok(existing);
        }
        let sess = AnyTlsSession::from_stream_with_epoch(
            tls_stream,
            self.password_sha256.clone(),
            Arc::clone(&self.padding_scheme),
            dial_epoch,
        );
        if cur_epoch == dial_epoch {
            if pool.len() >= MAX_ANYTLS_POOL_SESSIONS
                && let Some(idle_idx) = pool.iter().position(|s| s.active_streams() == 0)
            {
                pool.swap_remove(idle_idx);
            }
            if pool.len() < MAX_ANYTLS_POOL_SESSIONS {
                pool.push(Arc::clone(&sess));
            }
        }
        Ok(sess)
    }

    async fn open_logical_stream(&self, target: &TargetAddr) -> Result<AnyTlsStream> {
        let mut dst_wire = Vec::with_capacity(64);
        target.encode_socks5(&mut dst_wire)?;

        let mut last_err = None;
        for attempt in 0..2 {
            let sess = self.get_or_open_session().await?;
            match sess
                .open_stream(&dst_wire, self.dial_opts.connect_timeout)
                .await
            {
                Ok(stream) => return Ok(stream),
                Err(e) => {
                    // Evict from pool for future dials without killing healthy sibling streams.
                    sess.evict_from_pool();
                    last_err = Some(e);
                    if attempt == 0 {
                        continue;
                    }
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("anytls '{}' open stream failed", self.tag)))
    }
}

impl Outbound for AnytlsOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "AnyTLS"
    }

    fn supports_udp(&self) -> bool {
        true
    }

    fn udp_multiplexes_targets(&self) -> bool {
        true
    }

    fn detour_tag(&self) -> Option<&str> {
        self.dial_opts.detour_tag()
    }

    fn on_network_change(&self) {
        self.net_epoch.fetch_add(1, Ordering::AcqRel);
        let evicted = if let Ok(mut pool) = self.sessions.try_lock() {
            let cur_epoch = self.net_epoch.load(Ordering::Acquire);
            let mut removed = Vec::new();
            let mut i = 0;
            while i < pool.len() {
                if pool[i].epoch != cur_epoch || !pool[i].is_pool_eligible() {
                    let s = pool.swap_remove(i);
                    s.evict_from_pool();
                    removed.push(s);
                } else {
                    i += 1;
                }
            }
            removed
        } else {
            Vec::new()
        };
        // Dropping idle sessions outside the pool lock releases their reader/writer tasks and FDs immediately
        // while active streams holding `Arc<AnyTlsSession>` keep running cleanly.
        drop(evicted);
    }

    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
        Box::pin(async move {
            let stream = self.open_logical_stream(target).await?;
            Ok(Box::new(stream) as ProxyStream)
        })
    }

    fn dial_udp<'a>(
        &'a self,
        _target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
        Box::pin(async move {
            let uot_target = TargetAddr::Domain(UOT_V2_MAGIC_HOST.to_string(), 0);
            let mut stream: ProxyStream = Box::new(self.open_logical_stream(&uot_target).await?);
            let mut req_hdr = Vec::with_capacity(8);
            encode_uot_v2_request_header(&mut req_hdr)?;
            tokio::time::timeout(self.dial_opts.connect_timeout, async {
                stream.write_all(&req_hdr).await?;
                stream.flush().await
            })
            .await
            .context("anytls UoT v2 header timeout")??;
            Ok(Box::new(UotV2PacketStream::from_stream(stream)) as Box<dyn PacketStream>)
        })
    }
}

// ---- AnyTLS Session Multiplexer ----

enum AnyTlsOutMsg {
    Frame {
        cmd: u8,
        sid: u32,
        data: Vec<u8>,
    },
    /// Atomically send CMD_SYN(sid) + CMD_PSH(sid, dst_wire) in one flush and notify caller
    /// once the write completes so stale pooled sessions fail immediately and trigger retry.
    OpenStream {
        sid: u32,
        dst_wire: Vec<u8>,
        written: oneshot::Sender<io::Result<()>>,
    },
    Flush(oneshot::Sender<()>),
}

struct StreamCloseState {
    fin: AtomicBool,
    write_closed: AtomicBool,
    fin_sent: AtomicBool,
    err: std::sync::Mutex<Option<io::Error>>,
}

impl StreamCloseState {
    fn new() -> Self {
        Self {
            fin: AtomicBool::new(false),
            write_closed: AtomicBool::new(false),
            fin_sent: AtomicBool::new(false),
            err: std::sync::Mutex::new(None),
        }
    }
}

struct RxChunk {
    data: Vec<u8>,
    reserved: usize,
    stream_queued: Arc<AtomicUsize>,
    session_queued: Arc<AtomicUsize>,
    space_notify: Arc<Notify>,
    rx_waiters: Arc<AtomicUsize>,
}

impl Drop for RxChunk {
    fn drop(&mut self) {
        if self.reserved > 0 {
            self.stream_queued
                .fetch_sub(self.reserved, Ordering::AcqRel);
            self.session_queued
                .fetch_sub(self.reserved, Ordering::AcqRel);
            // Pairs with `notified.enable()` + `RxWaiterGuard::enter` (`fetch_add(Release)` +
            // `fence(SeqCst)`) before `can_enqueue` in `run_anytls_reader`: skips
            // `Notify::notify_waiters()` lock overhead on the unthrottled fast path while
            // guaranteeing strict C++20 sequential consistency (F_A / F_B fence pairing) and
            // happens-before ordering from `notified.enable()` to `notify_waiters()`.
            std::sync::atomic::fence(Ordering::SeqCst);
            if self.rx_waiters.load(Ordering::Acquire) > 0 {
                self.space_notify.notify_waiters();
            }
        }
    }
}

fn try_reserve_rx_pair(stream_q: &AtomicUsize, session_q: &AtomicUsize, len: usize) -> bool {
    let mut s_cur = stream_q.load(Ordering::Acquire);
    loop {
        let Some(s_next) = s_cur.checked_add(len) else {
            return false;
        };
        if s_next > MAX_STREAM_RX_BYTES {
            return false;
        }
        match stream_q.compare_exchange_weak(s_cur, s_next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => break,
            Err(actual) => s_cur = actual,
        }
    }
    let mut g_cur = session_q.load(Ordering::Acquire);
    loop {
        let Some(g_next) = g_cur.checked_add(len) else {
            stream_q.fetch_sub(len, Ordering::AcqRel);
            return false;
        };
        if g_next > MAX_SESSION_RX_BYTES {
            stream_q.fetch_sub(len, Ordering::AcqRel);
            return false;
        }
        match session_q.compare_exchange_weak(g_cur, g_next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(actual) => g_cur = actual,
        }
    }
}

struct StreamRxQueue {
    chunks: VecDeque<RxChunk>,
    closed: bool,
    reader_dropped: bool,
    waker: Option<Waker>,
}

impl StreamRxQueue {
    fn new() -> Self {
        Self {
            chunks: VecDeque::new(),
            closed: false,
            reader_dropped: false,
            waker: None,
        }
    }
}

#[derive(Clone)]
struct StreamEntry {
    rx_queue: Arc<std::sync::Mutex<StreamRxQueue>>,
    close: Arc<StreamCloseState>,
    queued_bytes: Arc<AtomicUsize>,
}

impl StreamEntry {
    fn is_closed_or_dropped(&self) -> bool {
        let q = self.rx_queue.lock().unwrap_or_else(|e| e.into_inner());
        q.closed || q.reader_dropped
    }

    fn chunks_len(&self) -> usize {
        self.rx_queue
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .chunks
            .len()
    }

    fn reclaimable_bytes(&self) -> usize {
        self.rx_queue
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .chunks
            .iter()
            .map(|c| c.reserved)
            .sum()
    }

    fn push_chunk(&self, chunk: RxChunk) -> std::result::Result<(), RxChunk> {
        let waker = {
            let mut q = self.rx_queue.lock().unwrap_or_else(|e| e.into_inner());
            if q.closed || q.reader_dropped {
                return Err(chunk);
            }
            q.chunks.push_back(chunk);
            q.waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
        Ok(())
    }

    fn close_graceful(&self) {
        let waker = {
            let mut q = self.rx_queue.lock().unwrap_or_else(|e| e.into_inner());
            q.closed = true;
            q.waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    /// Immediately drops all queued RX chunks (releasing RAM and `session_rx_bytes` via
    /// `RxChunk::drop` outside the queue lock) and wakes the reader so it observes reset/close.
    /// Clears `close.fin` only when unread data was discarded or the stream had not cleanly finished,
    /// so a post-FIN stream whose final chunk was already popped preserves clean EOF.
    fn evict_and_clear(&self) {
        self.close.write_closed.store(true, Ordering::Release);
        let (drained, waker) = {
            let mut q = self.rx_queue.lock().unwrap_or_else(|e| e.into_inner());
            let had_data = !q.chunks.is_empty();
            let was_closed = q.closed;
            if had_data || !was_closed {
                self.close.fin.store(false, Ordering::Release);
            }
            q.closed = true;
            (std::mem::take(&mut q.chunks), q.waker.take())
        };
        drop(drained);
        if let Some(w) = waker {
            w.wake();
        }
    }
}

type StreamTable = Arc<RwLock<HashMap<u32, StreamEntry>>>;

fn try_send_fin_once(writer_tx: &mpsc::Sender<AnyTlsOutMsg>, fin_sent: &AtomicBool, sid: u32) {
    if !fin_sent.swap(true, Ordering::AcqRel)
        && let Err(mpsc::error::TrySendError::Full(_)) = writer_tx.try_send(AnyTlsOutMsg::Frame {
            cmd: CMD_FIN,
            sid,
            data: Vec::new(),
        })
    {
        fin_sent.store(false, Ordering::Release);
    }
}

fn close_all_streams(streams: &StreamTable) {
    let entries: Vec<StreamEntry> = {
        let mut map = streams.write().unwrap_or_else(|e| e.into_inner());
        map.drain().map(|(_, v)| v).collect()
    };
    for entry in entries {
        entry.close_graceful();
    }
}

/// RAII registration guard making `AnyTlsSession::open_stream` cancel-safe under outer timeouts.
struct AnyTlsRegGuard {
    streams: StreamTable,
    rx_queue: Arc<std::sync::Mutex<StreamRxQueue>>,
    rx_space_notify: Arc<Notify>,
    writer_tx: mpsc::Sender<AnyTlsOutMsg>,
    sid: u32,
    open_sent: bool,
    armed: bool,
}

impl Drop for AnyTlsRegGuard {
    fn drop(&mut self) {
        if self.armed {
            let drained = {
                let mut q = self.rx_queue.lock().unwrap_or_else(|e| e.into_inner());
                q.reader_dropped = true;
                q.closed = true;
                q.waker = None;
                std::mem::take(&mut q.chunks)
            };
            drop(drained);
            self.rx_space_notify.notify_waiters();
            self.streams
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&self.sid);
            if self.open_sent {
                let _ = self.writer_tx.try_send(AnyTlsOutMsg::Frame {
                    cmd: CMD_FIN,
                    sid: self.sid,
                    data: Vec::new(),
                });
            }
        }
    }
}

struct AnyTlsSession {
    epoch: u32,
    writer_tx: mpsc::Sender<AnyTlsOutMsg>,
    streams: StreamTable,
    rx_space_notify: Arc<Notify>,
    next_sid: AtomicU32,
    alive: Arc<AtomicBool>,
    evicted: AtomicBool,
    last_active: Arc<AtomicU64>,
    stop_tx: watch::Sender<bool>,
    reader_task: tokio::task::JoinHandle<()>,
    writer_task: tokio::task::JoinHandle<()>,
}

impl Drop for AnyTlsSession {
    fn drop(&mut self) {
        self.alive.store(false, Ordering::Release);
        let _ = self.stop_tx.send(true);
        self.reader_task.abort();
        self.writer_task.abort();
    }
}

impl AnyTlsSession {
    #[cfg(test)]
    fn from_stream<S>(
        stream: S,
        password_sha256: [u8; 32],
        padding_scheme: Arc<RwLock<PaddingScheme>>,
    ) -> Arc<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::from_stream_with_epoch(
            stream,
            zeroize::Zeroizing::new(password_sha256),
            padding_scheme,
            0,
        )
    }

    fn from_stream_with_epoch<S>(
        stream: S,
        password_sha256: zeroize::Zeroizing<[u8; 32]>,
        padding_scheme: Arc<RwLock<PaddingScheme>>,
        epoch: u32,
    ) -> Arc<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (rx, tx) = tokio::io::split(stream);
        let (writer_tx, writer_rx) = mpsc::channel::<AnyTlsOutMsg>(WRITER_TX_CHANNEL_CAP);
        let streams: StreamTable = Arc::new(RwLock::new(HashMap::new()));
        let alive = Arc::new(AtomicBool::new(true));
        let last_active = Arc::new(AtomicU64::new(monotonic_now_secs()));
        let (stop_tx, stop_rx_w) = watch::channel(false);
        let stop_rx_r = stop_tx.subscribe();
        let session_rx_bytes = Arc::new(AtomicUsize::new(0));
        let rx_space_notify = Arc::new(Notify::new());
        let rx_waiters = Arc::new(AtomicUsize::new(0));

        let writer_task = tokio::spawn(run_anytls_writer(
            tx,
            writer_rx,
            password_sha256,
            Arc::clone(&padding_scheme),
            Arc::clone(&streams),
            Arc::clone(&alive),
            Arc::clone(&last_active),
            stop_tx.clone(),
            stop_rx_w,
        ));

        let reader_task = tokio::spawn(run_anytls_reader(
            rx,
            writer_tx.clone(),
            Arc::clone(&streams),
            padding_scheme,
            Arc::clone(&alive),
            Arc::clone(&last_active),
            stop_tx.clone(),
            stop_rx_r,
            session_rx_bytes,
            Arc::clone(&rx_space_notify),
            rx_waiters,
        ));

        Arc::new(Self {
            epoch,
            writer_tx,
            streams,
            rx_space_notify,
            next_sid: AtomicU32::new(1),
            alive,
            evicted: AtomicBool::new(false),
            last_active,
            stop_tx,
            reader_task,
            writer_task,
        })
    }

    fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
            && !self.reader_task.is_finished()
            && !self.writer_task.is_finished()
    }

    fn is_pool_eligible(&self) -> bool {
        self.is_alive() && !self.evicted.load(Ordering::Acquire)
    }

    fn evict_from_pool(&self) {
        self.evicted.store(true, Ordering::Release);
    }

    fn active_streams(&self) -> usize {
        self.streams.read().unwrap_or_else(|e| e.into_inner()).len()
    }

    fn last_active_secs(&self) -> u64 {
        self.last_active.load(Ordering::Relaxed)
    }

    async fn open_stream(
        self: &Arc<Self>,
        dst_wire: &[u8],
        write_timeout: Duration,
    ) -> Result<AnyTlsStream> {
        if !self.is_alive() {
            bail!("AnyTLS session is closed");
        }
        let sid = {
            let mut cur = self.next_sid.load(Ordering::Acquire);
            loop {
                if cur == 0 {
                    self.evict_from_pool();
                    bail!("AnyTLS stream ID wraparound");
                }
                let next = cur.wrapping_add(1);
                match self.next_sid.compare_exchange_weak(
                    cur,
                    next,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => {
                        if cur == u32::MAX {
                            self.evict_from_pool();
                        }
                        break cur;
                    }
                    Err(actual) => cur = actual,
                }
            }
        };
        let rx_queue = Arc::new(std::sync::Mutex::new(StreamRxQueue::new()));
        let close = Arc::new(StreamCloseState::new());
        self.streams
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                sid,
                StreamEntry {
                    rx_queue: Arc::clone(&rx_queue),
                    close: Arc::clone(&close),
                    queued_bytes: Arc::new(AtomicUsize::new(0)),
                },
            );

        let mut reg_guard = AnyTlsRegGuard {
            streams: Arc::clone(&self.streams),
            rx_queue: Arc::clone(&rx_queue),
            rx_space_notify: Arc::clone(&self.rx_space_notify),
            writer_tx: self.writer_tx.clone(),
            sid,
            open_sent: false,
            armed: true,
        };

        let deadline = tokio::time::Instant::now() + write_timeout;
        let (written_tx, written_rx) = oneshot::channel();
        match tokio::time::timeout_at(
            deadline,
            self.writer_tx.send(AnyTlsOutMsg::OpenStream {
                sid,
                dst_wire: dst_wire.to_vec(),
                written: written_tx,
            }),
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(_)) => bail!("AnyTLS session writer closed"),
            Err(_) => bail!("AnyTLS open stream queue timeout"),
        }
        reg_guard.open_sent = true;

        match tokio::time::timeout_at(deadline, written_rx).await {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(e))) => {
                bail!("AnyTLS session write failed on open stream: {e}");
            }
            Ok(Err(_)) => {
                bail!("AnyTLS session closed while opening stream");
            }
            Err(_) => {
                bail!("AnyTLS open stream write timeout");
            }
        }

        reg_guard.armed = false;
        Ok(AnyTlsStream {
            session: Arc::clone(self),
            sid,
            rx_queue,
            close,
            rx_buf: None,
            rx_pos: 0,
            rx_eof: false,
            write_closed: false,
            fin_sent: false,
            reserve_fut: None,
            flush_rx: None,
        })
    }
}

fn encode_frame(out: &mut Vec<u8>, cmd: u8, sid: u32, data: &[u8]) {
    out.push(cmd);
    out.extend_from_slice(&sid.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

async fn write_shaped_batch<W: AsyncWrite + Unpin>(
    tx: &mut W,
    wire: &mut Vec<u8>,
    pkt_counter: &mut u32,
    padding_scheme: &RwLock<PaddingScheme>,
) -> io::Result<()> {
    *pkt_counter = pkt_counter.saturating_add(1);
    let plan = {
        let scheme = padding_scheme.read().unwrap_or_else(|e| e.into_inner());
        scheme.sizes_for_pkt(*pkt_counter)
    };

    let Some(steps) = plan else {
        tx.write_all(wire).await?;
        tx.flush().await?;
        wire.clear();
        return Ok(());
    };

    let mut pos = 0usize;
    let mut waste_emitted = 0usize;
    for step in steps {
        match step {
            None => {
                // `c` check-mark: stop splitting once all real data has been emitted
                if pos >= wire.len() {
                    break;
                }
            }
            Some(target_len) => {
                let rem = wire.len().saturating_sub(pos);
                if rem > target_len {
                    tx.write_all(&wire[pos..pos + target_len]).await?;
                    tx.flush().await?;
                    pos += target_len;
                } else {
                    let mut chunk =
                        zeroize::Zeroizing::new(Vec::with_capacity(target_len.max(rem)));
                    if rem > 0 {
                        chunk.extend_from_slice(&wire[pos..]);
                        pos = wire.len();
                    }
                    let pad_need = target_len
                        .saturating_sub(chunk.len())
                        .min(MAX_WASTE_BYTES_PER_BATCH.saturating_sub(waste_emitted));
                    if pad_need > 7 {
                        let waste_data_len = pad_need - 7;
                        chunk.push(CMD_WASTE);
                        chunk.extend_from_slice(&0u32.to_be_bytes());
                        chunk.extend_from_slice(&(waste_data_len as u16).to_be_bytes());
                        let new_len = chunk.len() + waste_data_len;
                        chunk.resize(new_len, 0u8);
                        waste_emitted = waste_emitted.saturating_add(pad_need);
                    }
                    if !chunk.is_empty() {
                        tx.write_all(&chunk).await?;
                        tx.flush().await?;
                    }
                }
            }
        }
    }
    if pos < wire.len() {
        tx.write_all(&wire[pos..]).await?;
        tx.flush().await?;
    }
    wire.clear();
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_anytls_writer<W: AsyncWrite + Unpin>(
    mut tx: W,
    mut rx: mpsc::Receiver<AnyTlsOutMsg>,
    password_sha256: zeroize::Zeroizing<[u8; 32]>,
    padding_scheme: Arc<RwLock<PaddingScheme>>,
    streams: StreamTable,
    alive: Arc<AtomicBool>,
    last_active: Arc<AtomicU64>,
    stop_tx: watch::Sender<bool>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let mut handshake_sent = false;
    let mut pkt_counter = 0u32;
    let mut wire = zeroize::Zeroizing::new(Vec::with_capacity(4096));

    loop {
        let msg = tokio::select! {
            biased;
            _ = stop_rx.wait_for(|&v| v) => break,
            m = rx.recv() => match m {
                Some(m) => m,
                None => break,
            }
        };

        let mut wrote_handshake = false;
        if !handshake_sent {
            let (pad0_len, md5_hex) = {
                let sc = padding_scheme.read().unwrap_or_else(|e| e.into_inner());
                (sc.padding0_len(), sc.md5_hex.clone())
            };
            let settings = format!("v=2\nclient=awgm-core/0.1\npadding-md5={md5_hex}\n");
            let msg_wire_len = match &msg {
                AnyTlsOutMsg::OpenStream { dst_wire, .. } => 14usize.saturating_add(dst_wire.len()),
                AnyTlsOutMsg::Frame { data, .. } => {
                    if data.len() <= u16::MAX as usize {
                        7usize.saturating_add(data.len())
                    } else {
                        let chunks = data.len().div_ceil(MAX_ANYTLS_PSH_CHUNK);
                        chunks.saturating_mul(7).saturating_add(data.len())
                    }
                }
                AnyTlsOutMsg::Flush(_) => 0,
            };
            let hs_total = 34usize
                .saturating_add(pad0_len)
                .saturating_add(7)
                .saturating_add(settings.len())
                .saturating_add(msg_wire_len);
            // Pre-reserve exact handshake + first-message size before writing `password_sha256`
            // so `wire` cannot reallocate and free an unzeroized copy of the digest.
            wire.reserve(hs_total);
            wire.extend_from_slice(&*password_sha256);
            wire.extend_from_slice(&(pad0_len as u16).to_be_bytes());
            let new_len = wire.len() + pad0_len;
            wire.resize(new_len, 0u8);
            encode_frame(&mut wire, CMD_SETTINGS, 0, settings.as_bytes());
            handshake_sent = true;
            wrote_handshake = true;
        }

        let mut open_acks: Vec<oneshot::Sender<io::Result<()>>> = Vec::new();
        let mut flush_dones: Vec<oneshot::Sender<()>> = Vec::new();
        let append_msg = |m: AnyTlsOutMsg,
                          wire: &mut Vec<u8>,
                          open_acks: &mut Vec<oneshot::Sender<io::Result<()>>>,
                          flush_dones: &mut Vec<oneshot::Sender<()>>| {
            match m {
                AnyTlsOutMsg::OpenStream {
                    sid,
                    dst_wire,
                    written,
                } => {
                    encode_frame(wire, CMD_SYN, sid, &[]);
                    encode_frame(wire, CMD_PSH, sid, &dst_wire);
                    open_acks.push(written);
                }
                AnyTlsOutMsg::Frame { cmd, sid, data } => {
                    if data.len() <= u16::MAX as usize {
                        encode_frame(wire, cmd, sid, &data);
                    } else {
                        for chunk in data.chunks(MAX_ANYTLS_PSH_CHUNK) {
                            encode_frame(wire, cmd, sid, chunk);
                        }
                    }
                }
                AnyTlsOutMsg::Flush(done) => {
                    flush_dones.push(done);
                }
            }
        };
        append_msg(msg, &mut wire, &mut open_acks, &mut flush_dones);
        // Once initial padding-scheme shaping has finished, coalesce up to 15 already-queued
        // frames (<= 48 KiB) into a single TLS write+flush to slash syscalls and record overhead.
        // Skip extra coalescing on the handshake batch so `wire` never reallocates while holding
        // `password_sha256`.
        let past_shaping = !wrote_handshake && {
            let sc = padding_scheme.read().unwrap_or_else(|e| e.into_inner());
            pkt_counter >= sc.stop
        };
        if past_shaping {
            let mut batched = 1usize;
            while batched < 16 && wire.len() < 48 * 1024 {
                match rx.try_recv() {
                    Ok(more) => {
                        append_msg(more, &mut wire, &mut open_acks, &mut flush_dones);
                        batched += 1;
                    }
                    Err(_) => break,
                }
            }
        }

        const ANYTLS_WRITE_TIMEOUT: Duration = Duration::from_secs(30);
        let write_op = async {
            if !wire.is_empty() {
                write_shaped_batch(&mut tx, &mut wire, &mut pkt_counter, &padding_scheme).await
            } else {
                tx.flush().await
            }
        };
        let res = tokio::select! {
            biased;
            _ = stop_rx.wait_for(|&v| v) => break,
            timed = tokio::time::timeout(ANYTLS_WRITE_TIMEOUT, write_op) => {
                match timed {
                    Ok(r) => r,
                    Err(_) => Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "AnyTLS session write timed out",
                    )),
                }
            }
        };
        if wrote_handshake {
            // Wipe `password_sha256` from `wire`'s full backing capacity before any future
            // `shrink_to` or growth reallocation can free the buffer.
            zeroize::Zeroize::zeroize(&mut *wire);
        }
        if wire.capacity() > 64 * 1024 && wire.is_empty() {
            wire.shrink_to(16 * 1024);
        }

        match res {
            Ok(()) => {
                last_active.store(monotonic_now_secs(), Ordering::Relaxed);
                for ack in open_acks {
                    let _ = ack.send(Ok(()));
                }
                for done in flush_dones {
                    let _ = done.send(());
                }
            }
            Err(e) => {
                let kind = e.kind();
                let msg_s = e.to_string();
                for ack in open_acks {
                    let _ = ack.send(Err(io::Error::new(kind, msg_s.clone())));
                }
                break;
            }
        }
    }

    alive.store(false, Ordering::Release);
    let _ = stop_tx.send(true);
    close_all_streams(&streams);
    drop(rx);
    drop(wire);
    let _ = tokio::time::timeout(Duration::from_secs(2), tx.shutdown()).await;
}

struct RxWaiterGuard<'a>(&'a AtomicUsize);

impl<'a> RxWaiterGuard<'a> {
    #[inline]
    fn enter(counter: &'a AtomicUsize) -> Self {
        counter.fetch_add(1, Ordering::Release);
        std::sync::atomic::fence(Ordering::SeqCst);
        Self(counter)
    }
}

impl Drop for RxWaiterGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_anytls_reader<R: AsyncRead + Unpin>(
    mut rx: R,
    writer_tx: mpsc::Sender<AnyTlsOutMsg>,
    streams: StreamTable,
    padding_scheme: Arc<RwLock<PaddingScheme>>,
    alive: Arc<AtomicBool>,
    last_active: Arc<AtomicU64>,
    stop_tx: watch::Sender<bool>,
    mut stop_rx: watch::Receiver<bool>,
    session_rx_bytes: Arc<AtomicUsize>,
    rx_space_notify: Arc<Notify>,
    rx_waiters: Arc<AtomicUsize>,
) {
    let mut hdr = [0u8; 7];
    let mut waste_sink = vec![0u8; 4096];
    'reader: loop {
        let hdr_ok = tokio::select! {
            biased;
            _ = stop_rx.wait_for(|&v| v) => false,
            r = rx.read_exact(&mut hdr) => r.is_ok(),
        };
        if !hdr_ok {
            break 'reader;
        }
        let cmd = hdr[0];
        let sid = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
        let len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;

        if matches!(cmd, CMD_WASTE | CMD_HEART_RESPONSE) {
            let mut rem = len;
            while rem > 0 {
                let want = rem.min(waste_sink.len());
                let ok = tokio::select! {
                    biased;
                    _ = stop_rx.wait_for(|&v| v) => false,
                    r = rx.read_exact(&mut waste_sink[..want]) => r.is_ok(),
                };
                if !ok {
                    break 'reader;
                }
                rem -= want;
            }
            last_active.store(monotonic_now_secs(), Ordering::Relaxed);
            continue;
        }

        let mut data = vec![0u8; len];
        if len > 0 {
            let body_ok = tokio::select! {
                biased;
                _ = stop_rx.wait_for(|&v| v) => false,
                r = rx.read_exact(&mut data) => r.is_ok(),
            };
            if !body_ok {
                break 'reader;
            }
        }
        last_active.store(monotonic_now_secs(), Ordering::Relaxed);

        match cmd {
            CMD_WASTE | CMD_HEART_RESPONSE => {}
            CMD_PSH => {
                let target = streams
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&sid)
                    .cloned();
                match target {
                    Some(entry) if !data.is_empty() => {
                        if entry.is_closed_or_dropped() {
                            let _ = writer_tx.try_send(AnyTlsOutMsg::Frame {
                                cmd: CMD_FIN,
                                sid,
                                data: Vec::new(),
                            });
                            continue;
                        }
                        let plen = data.len();
                        let deadline = tokio::time::Instant::now() + STREAM_RX_DELIVERY_TIMEOUT;
                        let can_enqueue = |e: &StreamEntry| {
                            !e.is_closed_or_dropped()
                                && e.chunks_len() < STREAM_RX_CHANNEL_CAP
                                && try_reserve_rx_pair(&e.queued_bytes, &session_rx_bytes, plen)
                        };
                        // Reserve both per-stream and session-wide RX byte budgets before enqueueing
                        // so slow readers cannot OOM 64 MiB routers; evict stalled streams and
                        // immediately reclaim their queued RAM & budget.
                        let mut reserved = can_enqueue(&entry);
                        while !reserved {
                            if entry.is_closed_or_dropped() {
                                break;
                            }
                            let notified = rx_space_notify.notified();
                            tokio::pin!(notified);
                            notified.as_mut().enable();
                            let _wait_guard = RxWaiterGuard::enter(&rx_waiters);
                            if entry.is_closed_or_dropped() {
                                break;
                            }
                            if can_enqueue(&entry) {
                                reserved = true;
                                break;
                            }
                            let wait_res = tokio::select! {
                                biased;
                                _ = stop_rx.wait_for(|&v| v) => break 'reader,
                                t = tokio::time::timeout_at(deadline, &mut notified) => t,
                            };
                            drop(_wait_guard);
                            if wait_res.is_err() {
                                reserved = can_enqueue(&entry);
                                break;
                            }
                            reserved = can_enqueue(&entry);
                        }

                        // If session-wide RX budget is saturated by stalled sibling stream(s)
                        // (including post-FIN unread streams kept in `streams`) while `sid` itself
                        // is within its per-stream limit, evict the heaviest stalled sibling(s)
                        // first (reclaiming RAM + budget immediately) instead of punishing `sid`.
                        if !reserved
                            && !entry.is_closed_or_dropped()
                            && entry.chunks_len() < STREAM_RX_CHANNEL_CAP
                            && entry
                                .queued_bytes
                                .load(Ordering::Acquire)
                                .saturating_add(plen)
                                <= MAX_STREAM_RX_BYTES
                        {
                            while !reserved && !entry.is_closed_or_dropped() {
                                if can_enqueue(&entry) {
                                    reserved = true;
                                    break;
                                }
                                // Snapshot candidates without holding `streams` while locking
                                // individual `rx_queue`s, and evict only siblings with actually
                                // reclaimable bytes in `rx_queue.chunks`.
                                let candidates: Vec<(u32, StreamEntry)> = {
                                    let map = streams.read().unwrap_or_else(|e| e.into_inner());
                                    map.iter()
                                        .filter(|&(&other_sid, _)| other_sid != sid)
                                        .map(|(&other_sid, other)| (other_sid, other.clone()))
                                        .collect()
                                };
                                let victim_sid = candidates
                                    .into_iter()
                                    .map(|(other_sid, other)| {
                                        (other_sid, other.reclaimable_bytes())
                                    })
                                    .filter(|&(_, rb)| rb > 0)
                                    .max_by_key(|&(_, rb)| rb)
                                    .map(|(other_sid, _)| other_sid);
                                let Some(victim_sid) = victim_sid else {
                                    reserved = can_enqueue(&entry);
                                    break;
                                };
                                let victim_entry = streams
                                    .write()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .remove(&victim_sid);
                                if let Some(victim_entry) = victim_entry {
                                    log::debug!(
                                        "AnyTLS evicting stalled sibling stream {victim_sid} to reclaim session RX budget for stream {sid}"
                                    );
                                    victim_entry.evict_and_clear();
                                    try_send_fin_once(
                                        &writer_tx,
                                        &victim_entry.close.fin_sent,
                                        victim_sid,
                                    );
                                }
                                reserved = can_enqueue(&entry);
                            }
                        }

                        if !reserved {
                            if !entry.is_closed_or_dropped() {
                                log::debug!(
                                    "AnyTLS stream {sid} exceeded RX byte budget > {:?}; closing stream to protect session",
                                    STREAM_RX_DELIVERY_TIMEOUT
                                );
                            }
                            let removed = streams
                                .write()
                                .unwrap_or_else(|e| e.into_inner())
                                .remove(&sid);
                            if let Some(removed) = removed {
                                removed.evict_and_clear();
                            } else {
                                entry.evict_and_clear();
                            }
                            try_send_fin_once(&writer_tx, &entry.close.fin_sent, sid);
                            continue;
                        }

                        let chunk = RxChunk {
                            data,
                            reserved: plen,
                            stream_queued: Arc::clone(&entry.queued_bytes),
                            session_queued: Arc::clone(&session_rx_bytes),
                            space_notify: Arc::clone(&rx_space_notify),
                            rx_waiters: Arc::clone(&rx_waiters),
                        };

                        if let Err(chunk) = entry.push_chunk(chunk) {
                            drop(chunk);
                            streams
                                .write()
                                .unwrap_or_else(|e| e.into_inner())
                                .remove(&sid);
                            try_send_fin_once(&writer_tx, &entry.close.fin_sent, sid);
                        }
                    }
                    Some(_) => {}
                    None => {
                        // Re-notify server if a prior best-effort CMD_FIN was dropped under load
                        let _ = writer_tx.try_send(AnyTlsOutMsg::Frame {
                            cmd: CMD_FIN,
                            sid,
                            data: Vec::new(),
                        });
                    }
                }
            }
            CMD_FIN => {
                // Keep post-FIN entry tracked in `streams` until `AnyTlsStream::drop` so unread
                // queued chunks stay visible to `active_streams()` and session-budget eviction.
                let entry = streams
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&sid)
                    .cloned();
                if let Some(entry) = entry {
                    entry.close.fin.store(true, Ordering::Release);
                    entry.close.write_closed.store(true, Ordering::Release);
                    entry.close_graceful();
                }
            }
            CMD_SYNACK => {
                if !data.is_empty() {
                    let msg = String::from_utf8_lossy(&data).into_owned();
                    let entry = streams
                        .write()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&sid);
                    if let Some(entry) = entry {
                        {
                            let mut guard =
                                entry.close.err.lock().unwrap_or_else(|e| e.into_inner());
                            if guard.is_none() {
                                *guard = Some(io::Error::new(
                                    io::ErrorKind::ConnectionRefused,
                                    format!("AnyTLS remote dial error: {msg}"),
                                ));
                            }
                        }
                        entry.evict_and_clear();
                    }
                }
            }
            CMD_HEART_REQUEST => {
                let _ = writer_tx.try_send(AnyTlsOutMsg::Frame {
                    cmd: CMD_HEART_RESPONSE,
                    sid,
                    data: Vec::new(),
                });
            }
            CMD_UPDATE_PADDING_SCHEME => {
                if let Ok(text) = std::str::from_utf8(&data) {
                    let updated = PaddingScheme::parse(text);
                    *padding_scheme.write().unwrap_or_else(|e| e.into_inner()) = updated;
                }
            }
            CMD_SERVER_SETTINGS => {
                log::debug!(
                    "AnyTLS server settings: {}",
                    String::from_utf8_lossy(&data).trim()
                );
            }
            CMD_ALERT => {
                log::warn!("AnyTLS server alert: {}", String::from_utf8_lossy(&data));
                break;
            }
            other => {
                log::debug!("AnyTLS ignoring unknown frame cmd={other}");
            }
        }
    }

    alive.store(false, Ordering::Release);
    let _ = stop_tx.send(true);
    close_all_streams(&streams);
}

type ReserveOutFut = Pin<
    Box<
        dyn Future<
                Output = std::result::Result<OwnedPermit<AnyTlsOutMsg>, mpsc::error::SendError<()>>,
            > + Send,
    >,
>;

struct AnyTlsStream {
    session: Arc<AnyTlsSession>,
    sid: u32,
    rx_queue: Arc<std::sync::Mutex<StreamRxQueue>>,
    close: Arc<StreamCloseState>,
    rx_buf: Option<RxChunk>,
    rx_pos: usize,
    rx_eof: bool,
    write_closed: bool,
    fin_sent: bool,
    reserve_fut: Option<ReserveOutFut>,
    flush_rx: Option<oneshot::Receiver<()>>,
}

impl AnyTlsStream {
    fn poll_writer_permit(
        &mut self,
        cx: &mut TaskContext<'_>,
    ) -> Poll<io::Result<OwnedPermit<AnyTlsOutMsg>>> {
        if self.reserve_fut.is_none() {
            match self.session.writer_tx.clone().try_reserve_owned() {
                Ok(permit) => return Poll::Ready(Ok(permit)),
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "AnyTLS session writer closed",
                    )));
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    self.reserve_fut =
                        Some(Box::pin(self.session.writer_tx.clone().reserve_owned()));
                }
            }
        }
        let fut = self.reserve_fut.as_mut().unwrap();
        match fut.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(permit)) => {
                self.reserve_fut = None;
                Poll::Ready(Ok(permit))
            }
            Poll::Ready(Err(_)) => {
                self.reserve_fut = None;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "AnyTLS session writer closed",
                )))
            }
        }
    }
}

impl Drop for AnyTlsStream {
    fn drop(&mut self) {
        self.rx_buf = None;
        let drained = {
            let mut q = self.rx_queue.lock().unwrap_or_else(|e| e.into_inner());
            q.reader_dropped = true;
            q.waker = None;
            std::mem::take(&mut q.chunks)
        };
        drop(drained);
        self.session.rx_space_notify.notify_waiters();
        self.session
            .streams
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.sid);
        if !self.fin_sent {
            self.fin_sent = true;
            try_send_fin_once(&self.session.writer_tx, &self.close.fin_sent, self.sid);
        }
    }
}

impl AsyncRead for AnyTlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.as_mut().get_mut();
        if let Some(ref chunk) = this.rx_buf {
            let avail = &chunk.data[this.rx_pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            this.rx_pos += n;
            if this.rx_pos >= chunk.data.len() {
                this.rx_buf = None;
                this.rx_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }

        if this.rx_eof {
            return Poll::Ready(Ok(()));
        }

        let (next, was_at_cap) = {
            let mut q = this.rx_queue.lock().unwrap_or_else(|e| e.into_inner());
            let at_cap = q.chunks.len() >= STREAM_RX_CHANNEL_CAP;
            if let Some(chunk) = q.chunks.pop_front() {
                (Some(Ok(chunk)), at_cap)
            } else if q.closed {
                (Some(Err(())), false)
            } else {
                q.waker = Some(cx.waker().clone());
                (None, false)
            }
        };

        match next {
            None => Poll::Pending,
            Some(Err(())) => {
                if let Some(err) = this
                    .close
                    .err
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .take()
                {
                    return Poll::Ready(Err(err));
                }
                if this.close.fin.load(Ordering::Acquire) {
                    this.rx_eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "AnyTLS session closed before CMD_FIN",
                )))
            }
            Some(Ok(chunk)) => {
                if chunk.data.is_empty() {
                    if was_at_cap {
                        this.session.rx_space_notify.notify_waiters();
                    }
                    return Poll::Ready(Ok(()));
                }
                let n = chunk.data.len().min(buf.remaining());
                buf.put_slice(&chunk.data[..n]);
                if n < chunk.data.len() {
                    this.rx_buf = Some(chunk);
                    this.rx_pos = n;
                    if was_at_cap {
                        this.session.rx_space_notify.notify_waiters();
                    }
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWrite for AnyTlsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if this.write_closed || this.fin_sent || this.close.write_closed.load(Ordering::Acquire) {
            this.reserve_fut = None;
            this.flush_rx = None;
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "AnyTLS stream write half closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if !this.session.is_alive() {
            this.reserve_fut = None;
            this.flush_rx = None;
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "AnyTLS session closed",
            )));
        }
        let take = buf.len().min(MAX_ANYTLS_PSH_CHUNK);
        match this.poll_writer_permit(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(permit)) => {
                permit.send(AnyTlsOutMsg::Frame {
                    cmd: CMD_PSH,
                    sid: this.sid,
                    data: buf[..take].to_vec(),
                });
                this.flush_rx = None;
                Poll::Ready(Ok(take))
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if !this.session.is_alive() {
            this.reserve_fut = None;
            this.flush_rx = None;
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "AnyTLS session closed",
            )));
        }
        if this.flush_rx.is_none() {
            let permit = match this.poll_writer_permit(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(p)) => p,
            };
            let (tx, rx) = oneshot::channel();
            permit.send(AnyTlsOutMsg::Flush(tx));
            this.flush_rx = Some(rx);
        }
        let rx = this.flush_rx.as_mut().unwrap();
        match Pin::new(rx).poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => {
                this.flush_rx = None;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(_)) => {
                this.flush_rx = None;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "AnyTLS flush cancelled",
                )))
            }
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        this.write_closed = true;
        // AnyTLS `CMD_FIN` closes both directions on the server; do NOT send `CMD_FIN` on
        // TCP write-half shutdown so half-closed request/response flows can still read replies.
        // `CMD_FIN` is emitted on `Drop` once both halves are finished.
        if !this.session.is_alive() || this.close.write_closed.load(Ordering::Acquire) {
            this.reserve_fut = None;
            this.flush_rx = None;
            return Poll::Ready(Ok(()));
        }
        self.poll_flush(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn anytls_session_auth_mux_heartbeat_and_synack_error() {
        let (mut srv, cli) = tokio::io::duplex(65_536);
        let mut pw_hash = [0u8; 32];
        pw_hash.copy_from_slice(&Sha256::digest(b"my-pass"));
        let scheme = Arc::new(RwLock::new(PaddingScheme::parse("stop=0\n0=8-8")));
        let sess = AnyTlsSession::from_stream(cli, pw_hash, scheme);

        let srv_task = tokio::spawn(async move {
            // 1. Read auth header: 32B SHA256(pw) + u16 pad0_len + pad0
            let mut got_hash = [0u8; 32];
            srv.read_exact(&mut got_hash).await.unwrap();
            assert_eq!(got_hash, pw_hash);
            let mut plen_b = [0u8; 2];
            srv.read_exact(&mut plen_b).await.unwrap();
            let plen = u16::from_be_bytes(plen_b) as usize;
            assert_eq!(plen, 8);
            let mut pad0 = vec![0u8; plen];
            srv.read_exact(&mut pad0).await.unwrap();

            let mut saw_settings = false;
            let mut saw_syn1 = false;
            let mut saw_fin1 = false;
            let mut saw_syn2 = false;
            let mut stream_data = Vec::new();
            let mut got_heart_resp = false;

            // Trigger heartbeat request from server side
            let mut hb = Vec::new();
            encode_frame(&mut hb, CMD_HEART_REQUEST, 0, &[]);
            srv.write_all(&hb).await.unwrap();
            srv.flush().await.unwrap();

            loop {
                let mut hdr = [0u8; 7];
                if srv.read_exact(&mut hdr).await.is_err() {
                    break;
                }
                let cmd = hdr[0];
                let sid = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
                let len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
                let mut data = vec![0u8; len];
                if len > 0 {
                    srv.read_exact(&mut data).await.unwrap();
                }
                match cmd {
                    CMD_WASTE => {}
                    CMD_SETTINGS => {
                        let s = std::str::from_utf8(&data).unwrap();
                        assert!(s.contains("v=2"));
                        assert!(s.contains("padding-md5="));
                        saw_settings = true;
                    }
                    CMD_SYN if sid == 1 => {
                        assert!(data.is_empty());
                        saw_syn1 = true;
                        let mut ack = Vec::new();
                        encode_frame(&mut ack, CMD_SYNACK, sid, &[]);
                        srv.write_all(&ack).await.unwrap();
                        srv.flush().await.unwrap();
                    }
                    CMD_SYN if sid == 2 => {
                        assert!(data.is_empty());
                        saw_syn2 = true;
                        let mut nack = Vec::new();
                        encode_frame(&mut nack, CMD_SYNACK, sid, b"dial refused");
                        srv.write_all(&nack).await.unwrap();
                        srv.flush().await.unwrap();
                    }
                    CMD_PSH if sid == 1 => {
                        stream_data.extend_from_slice(&data);
                        if stream_data.ends_with(b"HELLO-ANYTLS") {
                            let mut rep = Vec::new();
                            encode_frame(&mut rep, CMD_PSH, 1, b"WORLD-ANYTLS");
                            encode_frame(&mut rep, CMD_FIN, 1, &[]);
                            srv.write_all(&rep).await.unwrap();
                            srv.flush().await.unwrap();
                        }
                    }
                    CMD_HEART_RESPONSE => {
                        got_heart_resp = true;
                    }
                    CMD_FIN if sid == 1 => {
                        saw_fin1 = true;
                    }
                    CMD_FIN if sid == 2 && saw_fin1 && saw_syn2 && got_heart_resp => {
                        break;
                    }
                    _ => {}
                }
            }
            assert!(saw_settings && saw_syn1 && saw_fin1 && saw_syn2 && got_heart_resp);
            let (dst, consumed) = TargetAddr::decode_socks5_slice(&stream_data).unwrap();
            assert_eq!(dst, TargetAddr::from_host_port("example.com", 443));
            assert_eq!(&stream_data[consumed..], b"HELLO-ANYTLS");
        });

        let mut dst_wire = Vec::new();
        TargetAddr::from_host_port("example.com", 443)
            .encode_socks5(&mut dst_wire)
            .unwrap();
        let mut s1 = sess
            .open_stream(&dst_wire, Duration::from_secs(5))
            .await
            .unwrap();
        s1.write_all(b"HELLO-ANYTLS").await.unwrap();
        s1.flush().await.unwrap();

        let mut got = Vec::new();
        s1.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"WORLD-ANYTLS");
        drop(s1);

        // Stream 2 receives a non-empty CMD_SYNACK error payload -> must surface as io::Error
        let mut s2 = sess
            .open_stream(&dst_wire, Duration::from_secs(5))
            .await
            .unwrap();
        let mut buf2 = [0u8; 32];
        let err = s2.read(&mut buf2).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
        drop(s2);

        srv_task.await.unwrap();
    }

    #[tokio::test]
    async fn anytls_padding_scheme_shaping_bounds_and_stale_session_error() {
        // 1. PaddingScheme clamps hostile stop/actions and emits valid CMD_WASTE frames
        let huge = format!("stop=9999\n1={}", vec!["16384-16384"; 100].join(","));
        let parsed = PaddingScheme::parse(&huge);
        assert_eq!(parsed.stop, MAX_PADDING_STOP);
        assert_eq!(parsed.rules[&1].len(), MAX_PADDING_ACTIONS_PER_RULE);

        let scheme = RwLock::new(PaddingScheme::parse("stop=3\n1=64-64,c,32-32"));
        let mut wire = Vec::new();
        encode_frame(&mut wire, CMD_PSH, 1, b"abc");
        let mut out = Vec::new();
        let mut pkt_counter = 0u32;
        write_shaped_batch(&mut out, &mut wire, &mut pkt_counter, &scheme)
            .await
            .unwrap();
        assert_eq!(pkt_counter, 1);
        // Should contain the original CMD_PSH(3 bytes => 10 wire bytes) + CMD_WASTE padding up to 64B,
        // and stop at `c` check-mark since wire was exhausted!
        assert_eq!(out.len(), 64);
        assert_eq!(out[0], CMD_PSH);
        assert_eq!(out[10], CMD_WASTE);

        // 2. Stale session with closed peer must fail `open_stream` promptly (enabling retry)
        let (srv, cli) = tokio::io::duplex(1024);
        drop(srv);
        let mut pw_hash = [0u8; 32];
        pw_hash.copy_from_slice(&Sha256::digest(b"pw"));
        let sess = AnyTlsSession::from_stream(
            cli,
            pw_hash,
            Arc::new(RwLock::new(PaddingScheme::parse("stop=0\n0=0-0"))),
        );
        let res = sess
            .open_stream(b"\x01\x7f\x00\x00\x01\x00\x50", Duration::from_secs(2))
            .await;
        assert!(res.is_err(), "stale closed session must fail open_stream");
        assert_eq!(sess.active_streams(), 0);

        // 3. Abrupt server session close without CMD_FIN must return ConnectionReset, not clean EOF
        let (mut srv2, cli2) = tokio::io::duplex(4096);
        let sess2 = AnyTlsSession::from_stream(
            cli2,
            pw_hash,
            Arc::new(RwLock::new(PaddingScheme::parse("stop=0\n0=0-0"))),
        );
        let mut s_abrupt = sess2
            .open_stream(b"\x01\x7f\x00\x00\x01\x00\x50", Duration::from_secs(2))
            .await
            .unwrap();
        // Send one data chunk then abruptly drop `srv2` without sending CMD_FIN
        let mut part = Vec::new();
        encode_frame(&mut part, CMD_PSH, 1, b"PARTIAL");
        srv2.write_all(&part).await.unwrap();
        srv2.flush().await.unwrap();
        drop(srv2);

        let mut got = [0u8; 7];
        s_abrupt.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"PARTIAL");
        let mut tail = [0u8; 8];
        let err = s_abrupt.read(&mut tail).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);

        // 4. Full RX channel burst (256 PSH + FIN) must still yield clean EOF after draining,
        // and write after shutdown must fail with BrokenPipe.
        let (mut srv3, cli3) = tokio::io::duplex(262_144);
        let sess3 = AnyTlsSession::from_stream(
            cli3,
            pw_hash,
            Arc::new(RwLock::new(PaddingScheme::parse("stop=0\n0=0-0"))),
        );
        let mut s_burst = sess3
            .open_stream(b"\x01\x7f\x00\x00\x01\x00\x50", Duration::from_secs(2))
            .await
            .unwrap();
        let mut burst = Vec::new();
        for _ in 0..STREAM_RX_CHANNEL_CAP {
            encode_frame(&mut burst, CMD_PSH, 1, b"X");
        }
        encode_frame(&mut burst, CMD_FIN, 1, &[]);
        srv3.write_all(&burst).await.unwrap();
        srv3.flush().await.unwrap();
        // Give reader_loop time to fill all 256 channel slots and process CMD_FIN before reading
        tokio::time::sleep(Duration::from_millis(30)).await;

        let mut drained = Vec::new();
        s_burst.read_to_end(&mut drained).await.unwrap();
        assert_eq!(drained.len(), STREAM_RX_CHANNEL_CAP);
        assert!(drained.iter().all(|&b| b == b'X'));

        s_burst.shutdown().await.unwrap();
        let werr = s_burst.write_all(b"LATE").await.unwrap_err();
        assert_eq!(werr.kind(), io::ErrorKind::BrokenPipe);

        // 5. Full writer_tx queue on a wedged session must honor write_timeout and clean up sid
        let (_srv4, cli4) = tokio::io::duplex(64);
        let sess4 = AnyTlsSession::from_stream(
            cli4,
            pw_hash,
            Arc::new(RwLock::new(PaddingScheme::parse("stop=0\n0=0-0"))),
        );
        // Saturate underlying duplex + 512-slot writer_tx channel without draining _srv4
        while sess4
            .writer_tx
            .try_send(AnyTlsOutMsg::Frame {
                cmd: CMD_WASTE,
                sid: 0,
                data: vec![0u8; 64],
            })
            .is_ok()
        {}
        let res = sess4
            .open_stream(b"\x01\x7f\x00\x00\x01\x00\x50", Duration::from_millis(50))
            .await;
        assert!(res.is_err(), "wedged writer_tx queue must time out cleanly");
        assert_eq!(sess4.active_streams(), 0);
    }

    #[tokio::test]
    async fn anytls_poll_shutdown_preserves_read_half_and_writer_failure_wakes_reader() {
        let mut pw_hash = [0u8; 32];
        pw_hash.copy_from_slice(&Sha256::digest(b"half-close-pw"));

        // 1. Half-closing writes via shutdown() must NOT emit CMD_FIN before Drop, so the server
        // can still reply and the client reads the full response cleanly.
        let (mut srv, cli) = tokio::io::duplex(65_536);
        let sess = AnyTlsSession::from_stream(
            cli,
            pw_hash,
            Arc::new(RwLock::new(PaddingScheme::parse("stop=0\n0=0-0"))),
        );
        let srv_task = tokio::spawn(async move {
            let mut auth = [0u8; 34];
            srv.read_exact(&mut auth).await.unwrap();
            let mut got = Vec::new();
            let mut saw_fin_after_drop = false;
            loop {
                let mut hdr = [0u8; 7];
                if srv.read_exact(&mut hdr).await.is_err() {
                    break;
                }
                let cmd = hdr[0];
                let sid = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
                let len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
                let mut data = vec![0u8; len];
                if len > 0 {
                    srv.read_exact(&mut data).await.unwrap();
                }
                if cmd == CMD_PSH && sid == 1 {
                    got.extend_from_slice(&data);
                    if got.ends_with(b"REQ") {
                        // Actively probe the wire after client's `shutdown()` to prove NO `CMD_FIN`
                        // arrived before `drop(s)`.
                        let mut probe = [0u8; 1];
                        let unexpected = tokio::time::timeout(
                            Duration::from_millis(40),
                            srv.read_exact(&mut probe),
                        )
                        .await;
                        assert!(
                            unexpected.is_err(),
                            "poll_shutdown must NOT emit CMD_FIN before Drop"
                        );
                        let mut rep = Vec::new();
                        encode_frame(&mut rep, CMD_PSH, 1, b"RESP");
                        encode_frame(&mut rep, CMD_FIN, 1, &[]);
                        srv.write_all(&rep).await.unwrap();
                        srv.flush().await.unwrap();
                    }
                } else if cmd == CMD_FIN && sid == 1 {
                    saw_fin_after_drop = true;
                    break;
                }
            }
            assert!(saw_fin_after_drop, "Drop must emit final CMD_FIN");
        });

        let mut s = sess
            .open_stream(b"\x01\x7f\x00\x00\x01\x00\x50", Duration::from_secs(2))
            .await
            .unwrap();
        s.write_all(b"REQ").await.unwrap();
        s.shutdown().await.unwrap();
        // Further writes after shutdown must fail with BrokenPipe.
        assert_eq!(
            s.write_all(b"NO").await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        // Read half must still receive the full response!
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, b"RESP");
        drop(s);
        tokio::time::timeout(Duration::from_secs(2), srv_task)
            .await
            .unwrap()
            .unwrap();

        // 2. Writer exit must stop reader & clear streams so blocked poll_read wakes immediately.
        struct FailWriteHangRead;
        impl AsyncRead for FailWriteHangRead {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Pending
            }
        }
        impl AsyncWrite for FailWriteHangRead {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
                _buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "blackholed write failure",
                )))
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

        let sess_fail = AnyTlsSession::from_stream(
            FailWriteHangRead,
            pw_hash,
            Arc::new(RwLock::new(PaddingScheme::parse("stop=0\n0=0-0"))),
        );
        // Trigger writer failure via a write frame; reader must exit and wake streams promptly.
        let rx_queue = Arc::new(std::sync::Mutex::new(StreamRxQueue::new()));
        let close = Arc::new(StreamCloseState::new());
        sess_fail.streams.write().unwrap().insert(
            99,
            StreamEntry {
                rx_queue: Arc::clone(&rx_queue),
                close: Arc::clone(&close),
                queued_bytes: Arc::new(AtomicUsize::new(0)),
            },
        );
        let mut fake_stream = AnyTlsStream {
            session: Arc::clone(&sess_fail),
            sid: 99,
            rx_queue,
            close,
            rx_buf: None,
            rx_pos: 0,
            rx_eof: false,
            write_closed: false,
            fin_sent: true,
            reserve_fut: None,
            flush_rx: None,
        };
        let _ = sess_fail
            .writer_tx
            .send(AnyTlsOutMsg::Frame {
                cmd: CMD_HEART_REQUEST,
                sid: 0,
                data: Vec::new(),
            })
            .await;
        // Blocked stream receiver must wake with ConnectionReset within 1s, not hang forever,
        // and BOTH writer_task and reader_task must exit promptly without leaking the FD.
        let mut tmp = [0u8; 8];
        let got = tokio::time::timeout(Duration::from_secs(1), fake_stream.read(&mut tmp))
            .await
            .expect("writer exit must wake blocked stream reader");
        assert!(got.is_err());
        assert!(!sess_fail.is_alive());
        let mut both_finished = false;
        for _ in 0..100 {
            if sess_fail.reader_task.is_finished() && sess_fail.writer_task.is_finished() {
                both_finished = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            both_finished,
            "writer failure must stop reader_task as well as writer_task"
        );

        // 3. RxChunk RAII byte budget enforces per-stream/session caps, wakes waiters on drop,
        // and releases counters cleanly to 0 with no drift.
        let stream_q = Arc::new(AtomicUsize::new(0));
        let session_q = Arc::new(AtomicUsize::new(0));
        let notify = Arc::new(Notify::new());
        let rx_waiters = Arc::new(AtomicUsize::new(0));
        assert!(try_reserve_rx_pair(
            &stream_q,
            &session_q,
            MAX_STREAM_RX_BYTES
        ));
        assert!(!try_reserve_rx_pair(&stream_q, &session_q, 1));
        let chunk = RxChunk {
            data: vec![0xABu8; 16],
            reserved: MAX_STREAM_RX_BYTES,
            stream_queued: Arc::clone(&stream_q),
            session_queued: Arc::clone(&session_q),
            space_notify: Arc::clone(&notify),
            rx_waiters: Arc::clone(&rx_waiters),
        };
        let (armed_tx, armed_rx) = oneshot::channel::<()>();
        let waiter = {
            let n = Arc::clone(&notify);
            let sq = Arc::clone(&stream_q);
            let gq = Arc::clone(&session_q);
            let rw = Arc::clone(&rx_waiters);
            tokio::spawn(async move {
                let fut = n.notified();
                tokio::pin!(fut);
                fut.as_mut().enable();
                let _guard = RxWaiterGuard::enter(&rw);
                assert!(!try_reserve_rx_pair(&sq, &gq, 16));
                let _ = armed_tx.send(());
                fut.await;
                assert!(try_reserve_rx_pair(&sq, &gq, 16));
                sq.fetch_sub(16, Ordering::AcqRel);
                gq.fetch_sub(16, Ordering::AcqRel);
            })
        };
        armed_rx.await.unwrap();
        drop(chunk);
        tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("dropping RxChunk must wake notified waiter")
            .unwrap();
        assert_eq!(stream_q.load(Ordering::Acquire), 0);
        assert_eq!(session_q.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn on_network_change_evicts_idle_pooled_sessions_immediately() {
        let cfg = OutboundConfig {
            tag: "anytls-netchg".to_string(),
            outbound_type: "anytls".to_string(),
            server: Some("127.0.0.1".to_string()),
            server_port: Some(443),
            password: Some("secret".to_string()),
            ..Default::default()
        };
        let ob = AnytlsOutbound::from_config(&cfg, DialOptions::default()).unwrap();
        let (cli, _srv) = tokio::io::duplex(4096);
        let sess = AnyTlsSession::from_stream_with_epoch(
            cli,
            ob.password_sha256.clone(),
            Arc::clone(&ob.padding_scheme),
            0,
        );
        let weak = Arc::downgrade(&sess);
        ob.sessions.lock().await.push(sess);
        assert_eq!(ob.sessions.lock().await.len(), 1);

        ob.on_network_change();
        assert_eq!(ob.sessions.lock().await.len(), 0);
        assert!(
            weak.upgrade().is_none(),
            "idle AnyTlsSession must be dropped immediately on_network_change"
        );
    }
}
