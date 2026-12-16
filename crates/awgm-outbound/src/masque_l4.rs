use std::io;
use std::net::{Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, Weak};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use http::Uri;
use quinn::{
    Connection, Endpoint, RecvStream as QuicRecvStream, SendStream as QuicSendStream,
    TransportConfig,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Mutex, Notify, mpsc};
use zeroize::Zeroizing;

use awgm_crypto::quic_crypto::new_pure_endpoint_config_with_cid_len;
use awgm_proto::{ProxyStream, TargetAddr};

use crate::direct::{bind_udp_with_opts, resolve_target_with_opts};
use crate::masque::{
    CF_QUIC_CID_LEN, H3_FRAME_HEADERS, H3_FRAME_SETTINGS, H3_SETTING_QPACK_BLOCKED_STREAMS,
    H3_SETTING_QPACK_MAX_TABLE_CAPACITY, H3_STREAM_TYPE_CONTROL, MasqueInnerConfig,
    MasqueTargetState, decode_quic_varint, h3_connection_memory_budget, h3_connection_send_window,
    parse_h3_server_settings, push_quic_varint, qpack_push_literal_header, read_h3_response_status,
    read_quic_varint_async, wait_for_network_change,
};
use crate::transport::{connect_quic_with_ech_retry, resolve_dynamic_quic_crypto};

const H3_FRAME_DATA: u64 = 0x00;
const H3_FRAME_GOAWAY: u64 = 0x07;
const H3_REQUEST_CANCELLED: u32 = 0x010c;
const L4_GOAWAY_DRAIN_TIMEOUT: Duration = Duration::from_secs(30);
const L4_DATA_CHUNK_MAX: usize = 16_384;
const MAX_GOAWAY_PAYLOAD: u64 = 64;
const MAX_SKIP_FRAME_STEP: usize = 4096;
const MAX_UNI_DRAIN_TASKS: usize = 16;

/// One pooled QUIC / HTTP/3 session supporting multiplexed RFC 9114 TCP `CONNECT` streams.
struct H3L4Session {
    _endpoint: Endpoint,
    _ctrl: QuicSendStream,
    conn: Connection,
    epoch: u32,
    draining: Arc<AtomicBool>,
    active_streams: Arc<AtomicUsize>,
    drain_notify: Arc<Notify>,
    bg_tasks: StdMutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl H3L4Session {
    fn is_usable(&self, cur_epoch: u32) -> bool {
        self.epoch == cur_epoch
            && !self.draining.load(Ordering::Acquire)
            && self.conn.close_reason().is_none()
    }

    fn mark_draining(&self) {
        self.draining.store(true, Ordering::Release);
        self.drain_notify.notify_waiters();
    }
}

impl Drop for H3L4Session {
    fn drop(&mut self) {
        self.conn.close(0u32.into(), b"");
        if let Ok(mut tasks) = self.bg_tasks.lock() {
            for h in tasks.drain(..) {
                h.abort();
            }
        }
        // Wake any GOAWAY reaper holding a Weak reference so it exits immediately on pool drop.
        self.drain_notify.notify_waiters();
    }
}

struct L4CleanupGuard {
    conn: Connection,
    bg_tasks: Vec<tokio::task::JoinHandle<()>>,
    armed: bool,
}

impl Drop for L4CleanupGuard {
    fn drop(&mut self) {
        if self.armed {
            self.conn.close(0u32.into(), b"");
            for h in self.bg_tasks.drain(..) {
                h.abort();
            }
        }
    }
}

async fn await_drain_or_timeout(
    active_streams: &AtomicUsize,
    drain_notify: &Notify,
    is_closed: impl Fn() -> bool,
    drain_timeout: Duration,
) -> bool {
    let deadline = tokio::time::Instant::now() + drain_timeout;
    loop {
        if active_streams.load(Ordering::Acquire) == 0 || is_closed() {
            return true;
        }
        let notified = drain_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if active_streams.load(Ordering::Acquire) == 0 || is_closed() {
            return true;
        }
        if tokio::time::timeout_at(deadline, notified).await.is_err() {
            return false;
        }
    }
}

/// RAII lease counting an in-flight `CONNECT` handshake or active `MasqueL4Stream` against
/// `H3L4Session::active_streams`. Acquired under `slot.lock()` so concurrent eviction /
/// `spawn_graceful_drain` always observes `active_streams >= 1` and enforces `L4_GOAWAY_DRAIN_TIMEOUT`.
struct L4StreamLease {
    session: Arc<H3L4Session>,
}

impl L4StreamLease {
    fn acquire(session: Arc<H3L4Session>) -> Self {
        session.active_streams.fetch_add(1, Ordering::AcqRel);
        Self { session }
    }

    fn session(&self) -> &Arc<H3L4Session> {
        &self.session
    }
}

impl Drop for L4StreamLease {
    fn drop(&mut self) {
        if self.session.active_streams.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.session.drain_notify.notify_waiters();
        }
    }
}

/// Waits until `draining` becomes `true`, `net_epoch` advances past `session_epoch`, or
/// `still_alive()` becomes `false` (e.g. session dropped). Arms both `drain_notify` and
/// `net_change` BEFORE checking state so no wakeup can be lost.
async fn wait_for_draining_or_drop(
    draining: &AtomicBool,
    drain_notify: &Notify,
    net_epoch: &AtomicU32,
    net_change: &Notify,
    session_epoch: u32,
    mut still_alive: impl FnMut() -> bool,
) -> bool {
    loop {
        if draining.load(Ordering::Acquire) || net_epoch.load(Ordering::Acquire) != session_epoch {
            return true;
        }
        if !still_alive() {
            return false;
        }
        let drain_notified = drain_notify.notified();
        let net_notified = net_change.notified();
        tokio::pin!(drain_notified);
        tokio::pin!(net_notified);
        drain_notified.as_mut().enable();
        net_notified.as_mut().enable();
        if draining.load(Ordering::Acquire) || net_epoch.load(Ordering::Acquire) != session_epoch {
            return true;
        }
        if !still_alive() {
            return false;
        }
        tokio::select! {
            _ = drain_notified => {}
            _ = net_notified => {}
        }
    }
}

/// Proactively evicts and drains a pooled session as soon as an unsolicited server `GOAWAY`,
/// control-stream EOF, or a `net_epoch` change invalidates it — without waiting for a future
/// `dial_tcp` on that slot (and recovering reliably even if `on_network_change`'s `try_lock()`
/// saw transient contention). Holds only `Weak` references to slot/session to avoid `Arc` cycles
/// and exits immediately if the session drops.
fn spawn_goaway_reaper(
    weak_slot: Weak<Mutex<L4Slot>>,
    weak_session: Weak<H3L4Session>,
    cfg: Arc<MasqueInnerConfig>,
    session_epoch: u32,
    draining: Arc<AtomicBool>,
    drain_notify: Arc<Notify>,
    drain_timeout: Duration,
) {
    tokio::spawn(async move {
        let should_evict = wait_for_draining_or_drop(
            &draining,
            &drain_notify,
            &cfg.net_epoch,
            &cfg.net_change,
            session_epoch,
            || weak_session.strong_count() > 0 && weak_slot.strong_count() > 0,
        )
        .await;
        if !should_evict {
            return;
        }
        let (Some(slot), Some(session)) = (weak_slot.upgrade(), weak_session.upgrade()) else {
            return;
        };
        let evicted = {
            let mut guard = slot.lock().await;
            if guard
                .session
                .as_ref()
                .is_some_and(|cur| Arc::ptr_eq(cur, &session))
            {
                guard.session.take()
            } else {
                None
            }
        };
        drop(session);
        if let Some(old) = evicted {
            spawn_graceful_drain(old, drain_timeout);
        }
    });
}

/// Gracefully drains an evicted/GOAWAY L4 QUIC session for up to `drain_timeout`, keeping
/// in-flight TCP streams alive until they finish or the timeout expires.
fn spawn_graceful_drain(session: Arc<H3L4Session>, drain_timeout: Duration) {
    session.mark_draining();
    if session.conn.close_reason().is_some() || session.active_streams.load(Ordering::Acquire) == 0
    {
        drop(session);
        return;
    }
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        session.conn.close(0u32.into(), b"network changed");
        drop(session);
        return;
    };
    handle.spawn(async move {
        let drained = await_drain_or_timeout(
            &session.active_streams,
            &session.drain_notify,
            || session.conn.close_reason().is_some(),
            drain_timeout,
        )
        .await;
        if !drained {
            session.conn.close(0u32.into(), b"drain timeout");
        }
        drop(session);
    });
}

struct L4Slot {
    session: Option<Arc<H3L4Session>>,
}

/// Pool of `1..=8` HTTP/3 QUIC sessions serving RFC 9114 TCP `CONNECT` streams directly
/// without QUIC datagrams or `smoltcp` L3 stack overhead.
pub(crate) struct MasqueL4Pool {
    cfg: Arc<MasqueInnerConfig>,
    slots: Vec<Arc<Mutex<L4Slot>>>,
    rr_cursor: AtomicUsize,
    drain_timeout: Duration,
}

impl MasqueL4Pool {
    pub(crate) fn new(cfg: Arc<MasqueInnerConfig>) -> Self {
        let n = usize::from(cfg.masque_connections.clamp(1, 8));
        let slots = (0..n)
            .map(|_| Arc::new(Mutex::new(L4Slot { session: None })))
            .collect();
        Self {
            cfg,
            slots,
            rr_cursor: AtomicUsize::new(0),
            drain_timeout: L4_GOAWAY_DRAIN_TIMEOUT,
        }
    }

    /// Marks every pooled L4 session draining so subsequent `dial_tcp` calls immediately open
    /// fresh sessions while in-flight TCP streams drain gracefully.
    pub(crate) fn on_network_change(&self) {
        self.cfg.net_change.notify_waiters();
        let drain_timeout = self.drain_timeout;
        for slot in &self.slots {
            let evicted = if let Ok(mut guard) = slot.try_lock() {
                let cur_epoch = self.cfg.net_epoch.load(Ordering::Acquire);
                if guard
                    .session
                    .as_ref()
                    .is_some_and(|s| !s.is_usable(cur_epoch))
                {
                    guard.session.take()
                } else {
                    None
                }
            } else {
                None
            };
            if let Some(old) = evicted {
                spawn_graceful_drain(old, drain_timeout);
            }
        }
    }

    async fn acquire_session(&self, slot_idx: usize) -> Result<(L4StreamLease, bool, u32)> {
        let slot = &self.slots[slot_idx];
        for attempt in 0..2 {
            let cur_epoch = {
                let mut guard = slot.lock().await;
                let cur_epoch = self.cfg.net_epoch.load(Ordering::Acquire);
                if let Some(existing) = guard.session.as_ref() {
                    if existing.is_usable(cur_epoch) {
                        return Ok((
                            L4StreamLease::acquire(Arc::clone(existing)),
                            true,
                            cur_epoch,
                        ));
                    }
                    if let Some(old) = guard.session.take() {
                        spawn_graceful_drain(old, self.drain_timeout);
                    }
                }
                cur_epoch
            };
            // Dial DNS/ECH/QUIC/H3 outside `slot` mutex so cyclic `domain_resolver` detours,
            // `on_network_change()`, `evict_session_if_same()`, and `spawn_goaway_reaper()`
            // cannot deadlock or stall behind a slow handshake.
            let target = self.cfg.current_target();
            let connect_res = tokio::select! {
                biased;
                _ = wait_for_network_change(&self.cfg, cur_epoch) => None,
                res = connect_masque_h3_l4(&self.cfg, &target, cur_epoch) => Some(res),
            };
            let fresh = match connect_res {
                None => {
                    if attempt == 0 {
                        continue;
                    }
                    bail!(
                        "masque '{}' (L4) handshake interrupted by repeated endpoint/network change",
                        self.cfg.tag
                    );
                }
                Some(Ok(sess)) => Arc::new(sess),
                Some(Err(err)) => {
                    if attempt == 0 && self.cfg.net_epoch.load(Ordering::Acquire) != cur_epoch {
                        continue;
                    }
                    // Coalesce onto a usable session installed by a concurrent dialer on this slot
                    // instead of failing on a redundant dial's transient error.
                    let guard = slot.lock().await;
                    let latest_epoch = self.cfg.net_epoch.load(Ordering::Acquire);
                    if let Some(existing) = guard.session.as_ref()
                        && existing.is_usable(latest_epoch)
                    {
                        return Ok((
                            L4StreamLease::acquire(Arc::clone(existing)),
                            true,
                            latest_epoch,
                        ));
                    }
                    return Err(err);
                }
            };
            let mut guard = slot.lock().await;
            let post_epoch = self.cfg.net_epoch.load(Ordering::Acquire);
            if post_epoch == cur_epoch {
                // Coalesce with any concurrent dialer that already installed a usable session
                // for this epoch; dropping the zero-stream `fresh` closes its QUIC socket via Drop.
                if let Some(existing) = guard.session.as_ref() {
                    if existing.is_usable(cur_epoch) {
                        let lease = L4StreamLease::acquire(Arc::clone(existing));
                        drop(guard);
                        drop(fresh);
                        return Ok((lease, true, cur_epoch));
                    }
                    if let Some(old) = guard.session.take() {
                        spawn_graceful_drain(old, self.drain_timeout);
                    }
                }
                let lease = L4StreamLease::acquire(Arc::clone(&fresh));
                spawn_goaway_reaper(
                    Arc::downgrade(slot),
                    Arc::downgrade(&fresh),
                    Arc::clone(&self.cfg),
                    cur_epoch,
                    Arc::clone(&fresh.draining),
                    Arc::clone(&fresh.drain_notify),
                    self.drain_timeout,
                );
                guard.session = Some(fresh);
                return Ok((lease, false, cur_epoch));
            }
            drop(guard);
            // Network/endpoint epoch changed mid-handshake: drop the zero-stream stale session
            // immediately and re-dial once on the updated epoch/target.
            if attempt == 0 {
                drop(fresh);
                continue;
            }
            let lease = L4StreamLease::acquire(Arc::clone(&fresh));
            spawn_graceful_drain(fresh, self.drain_timeout);
            return Ok((lease, false, post_epoch));
        }
        unreachable!()
    }

    async fn evict_session_if_same(&self, slot_idx: usize, dead: &Arc<H3L4Session>) {
        let mut guard = self.slots[slot_idx].lock().await;
        if guard
            .session
            .as_ref()
            .is_some_and(|cur| Arc::ptr_eq(cur, dead))
            && let Some(old) = guard.session.take()
        {
            spawn_graceful_drain(old, self.drain_timeout);
        }
    }

    pub(crate) async fn dial_tcp(&self, target: &TargetAddr) -> Result<ProxyStream> {
        let authority = validate_connect_authority(target)?;
        let hdr_frame = build_h3_tcp_connect_headers(&authority, &self.cfg);
        let slot_idx = self.rr_cursor.fetch_add(1, Ordering::Relaxed) % self.slots.len();

        for attempt in 0..2 {
            let (lease, reused, seen_epoch) = self.acquire_session(slot_idx).await?;
            let session_ref = Arc::clone(lease.session());
            match open_l4_connect_stream(&self.cfg, lease, &hdr_frame, seen_epoch).await {
                Ok(stream) => return Ok(stream),
                Err(err) => {
                    let is_http_rejected = matches!(err, L4ConnectErr::HttpRejected(_));
                    let cur_epoch = self.cfg.net_epoch.load(Ordering::Acquire);
                    let conn_unhealthy = !session_ref.is_usable(cur_epoch);
                    let (evict, retry) =
                        should_evict_and_retry(is_http_rejected, conn_unhealthy, reused, attempt);
                    let retry =
                        retry || (!is_http_rejected && cur_epoch != seen_epoch && attempt == 0);
                    if evict {
                        self.evict_session_if_same(slot_idx, &session_ref).await;
                    }
                    if retry {
                        continue;
                    }
                    return Err(err.into_anyhow());
                }
            }
        }
        unreachable!()
    }
}

enum L4ConnectErr {
    /// Server rejected a single TCP CONNECT stream with a non-2xx HTTP status (e.g. 403/404/502/504)
    /// while the underlying QUIC/H3 session itself may remain healthy.
    HttpRejected(anyhow::Error),
    /// Stream open/write/response read failed due to a QUIC/H3 transport or timeout error.
    Transport(anyhow::Error),
}

impl L4ConnectErr {
    fn into_anyhow(self) -> anyhow::Error {
        match self {
            Self::HttpRejected(e) | Self::Transport(e) => e,
        }
    }
}

/// Decides `(evict_session, retry_once)` after an L4 `CONNECT` failure.
/// Per-target HTTP rejections (403/404/502/504) never evict or retry a healthy pooled session.
fn should_evict_and_retry(
    is_http_rejected: bool,
    conn_unhealthy: bool,
    reused: bool,
    attempt: usize,
) -> (bool, bool) {
    if is_http_rejected {
        (conn_unhealthy, false)
    } else {
        (conn_unhealthy || reused, attempt == 0 && reused)
    }
}

async fn open_l4_connect_stream(
    cfg: &MasqueInnerConfig,
    lease: L4StreamLease,
    hdr_frame: &[u8],
    seen_epoch: u32,
) -> std::result::Result<ProxyStream, L4ConnectErr> {
    let (mut send, mut recv) = tokio::select! {
        biased;
        _ = wait_for_network_change(cfg, seen_epoch) => {
            return Err(L4ConnectErr::Transport(anyhow::anyhow!(
                "masque '{}' (L4) H3 CONNECT interrupted by endpoint/network change",
                cfg.tag
            )));
        }
        res = tokio::time::timeout(cfg.dial_opts.connect_timeout, async {
            let (mut send, recv) = lease
                .session()
                .conn
                .open_bi()
                .await
                .context("masque L4 open H3 CONNECT bidi stream")?;
            send.write_all(hdr_frame)
                .await
                .context("masque L4 write H3 CONNECT headers")?;
            Ok::<(QuicSendStream, QuicRecvStream), anyhow::Error>((send, recv))
        }) => {
            res.context("masque L4 H3 CONNECT send timeout")
                .and_then(|r| r)
                .map_err(L4ConnectErr::Transport)?
        }
    };

    let status = tokio::select! {
        biased;
        _ = wait_for_network_change(cfg, seen_epoch) => {
            let _ = send.reset(H3_REQUEST_CANCELLED.into());
            return Err(L4ConnectErr::Transport(anyhow::anyhow!(
                "masque '{}' (L4) H3 CONNECT response interrupted by endpoint/network change",
                cfg.tag
            )));
        }
        res = tokio::time::timeout(
            cfg.dial_opts.connect_timeout,
            read_h3_response_status(&mut recv),
        ) => {
            res.context("masque L4 H3 CONNECT response timeout")
                .and_then(|r| r)
                .map_err(L4ConnectErr::Transport)?
        }
    };

    if !(200..=299).contains(&status) {
        let _ = send.reset(H3_REQUEST_CANCELLED.into());
        return Err(L4ConnectErr::HttpRejected(anyhow::anyhow!(
            "masque '{}' (L4) H3 CONNECT rejected with HTTP {status}",
            cfg.tag
        )));
    }

    Ok(Box::new(MasqueL4Stream::new(lease, send, recv)) as ProxyStream)
}

async fn connect_masque_h3_l4(
    cfg: &MasqueInnerConfig,
    target: &MasqueTargetState,
    epoch: u32,
) -> Result<H3L4Session> {
    let addrs = resolve_target_with_opts(&target.server, &cfg.dial_opts).await?;
    let mut last_err = None;
    for &server_sa in &addrs {
        match connect_masque_h3_l4_once(cfg, target, server_sa, epoch).await {
            Ok(sess) => return Ok(sess),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("masque '{}' (L4) H3 connect failed", cfg.tag)))
}

async fn connect_masque_h3_l4_once(
    cfg: &MasqueInnerConfig,
    target: &MasqueTargetState,
    server_sa: SocketAddr,
    epoch: u32,
) -> Result<H3L4Session> {
    let quic_crypto = resolve_dynamic_quic_crypto(
        &target.h3_quic_crypto,
        target.h3_dynamic_ech.as_ref(),
        &cfg.dial_opts,
    )
    .await?;

    let mut transport = TransportConfig::default();
    transport.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
    let idle = cfg.keepalive.saturating_mul(3).max(Duration::from_secs(60));
    transport.max_idle_timeout(Some(idle.try_into()?));
    if !cfg.keepalive.is_zero() {
        transport.keep_alive_interval(Some(cfg.keepalive));
    }
    // Scale QUIC windows across `N + 1` slots to reserve headroom for GOAWAY-draining
    // connections without growing global router RAM budget, and disallow server-initiated bidi streams.
    let (_, conn_win, stream_win) = h3_connection_memory_budget(cfg.masque_connections);
    let send_win = h3_connection_send_window(cfg.masque_connections);
    transport.max_concurrent_bidi_streams(0u32.into());
    transport.max_concurrent_uni_streams(16u32.into());
    transport.receive_window(quinn::VarInt::from_u32(conn_win));
    transport.stream_receive_window(quinn::VarInt::from_u32(stream_win));
    transport.send_window(send_win);
    // L4 mode carries TCP streams over QUIC bidi streams only (no QUIC datagram buffers needed).
    transport.datagram_receive_buffer_size(None);
    if cfg.initial_packet_size > 0 {
        transport.initial_mtu(cfg.initial_packet_size.clamp(1200, 1500));
        transport.mtu_discovery_config(None);
    }
    let transport = Arc::new(transport);

    let tokio_udp = bind_udp_with_opts(server_sa.is_ipv6(), &cfg.dial_opts)?;
    let std_udp = tokio_udp.into_std()?;
    crate::direct::tune_udp_sockbuf(&std_udp);
    let ep_cfg = new_pure_endpoint_config_with_cid_len(CF_QUIC_CID_LEN)?;
    let endpoint = Endpoint::new(ep_cfg, None, std_udp, Arc::new(quinn::TokioRuntime))?;

    let label = format!("masque '{}' (L4)", cfg.tag);
    let conn = connect_quic_with_ech_retry(
        &endpoint,
        &quic_crypto,
        transport,
        server_sa,
        &target.sni,
        cfg.dial_opts.connect_timeout,
        &label,
    )
    .await?;

    let mut cleanup = L4CleanupGuard {
        conn: conn.clone(),
        bg_tasks: Vec::new(),
        armed: true,
    };

    let ctrl_frame = build_h3_l4_settings();
    let ctrl = tokio::time::timeout(cfg.dial_opts.connect_timeout, async {
        let mut ctrl = conn.open_uni().await.context("masque L4 open H3 ctrl")?;
        ctrl.write_all(&ctrl_frame)
            .await
            .context("masque L4 write H3 ctrl")?;
        Ok::<QuicSendStream, anyhow::Error>(ctrl)
    })
    .await
    .context("masque L4 H3 ctrl setup timeout")??;

    let draining = Arc::new(AtomicBool::new(false));
    let drain_notify = Arc::new(Notify::new());

    // Receive initial server SETTINGS on H3 control stream and monitor for GOAWAY (0x07).
    tokio::time::timeout(
        cfg.dial_opts.connect_timeout,
        await_l4_server_settings(
            &cfg.tag,
            &conn,
            Arc::clone(&draining),
            Arc::clone(&drain_notify),
            &mut cleanup.bg_tasks,
        ),
    )
    .await
    .context("masque L4 H3 server SETTINGS timeout")??;

    // Drain any subsequent server unidirectional streams (QPACK / GREASE) with bounded concurrency.
    let conn_uni = conn.clone();
    cleanup.bg_tasks.push(tokio::spawn(async move {
        let mut drain_set = tokio::task::JoinSet::new();
        loop {
            while drain_set.len() >= MAX_UNI_DRAIN_TASKS {
                if drain_set.join_next().await.is_none() {
                    break;
                }
            }
            tokio::select! {
                _ = drain_set.join_next(), if !drain_set.is_empty() => {}
                res = conn_uni.accept_uni() => {
                    let Ok(mut uni) = res else {
                        break;
                    };
                    drain_set.spawn(async move {
                        let mut sink = [0u8; 512];
                        while let Ok(Some(_)) = uni.read(&mut sink).await {}
                    });
                }
            }
        }
    }));

    log::info!(
        "masque '{}' (L4) H3 session connected to {server_sa}",
        cfg.tag
    );

    cleanup.armed = false;
    let bg_tasks = std::mem::take(&mut cleanup.bg_tasks);
    Ok(H3L4Session {
        _endpoint: endpoint,
        _ctrl: ctrl,
        conn,
        epoch,
        draining,
        active_streams: Arc::new(AtomicUsize::new(0)),
        drain_notify,
        bg_tasks: StdMutex::new(bg_tasks),
    })
}

fn build_h3_l4_settings() -> Vec<u8> {
    let mut payload = Vec::with_capacity(12);
    for (k, v) in [
        (H3_SETTING_QPACK_MAX_TABLE_CAPACITY, 0u64),
        (H3_SETTING_QPACK_BLOCKED_STREAMS, 0u64),
    ] {
        push_quic_varint(&mut payload, k);
        push_quic_varint(&mut payload, v);
    }
    let mut out = Vec::with_capacity(payload.len() + 8);
    push_quic_varint(&mut out, H3_STREAM_TYPE_CONTROL);
    push_quic_varint(&mut out, H3_FRAME_SETTINGS);
    push_quic_varint(&mut out, payload.len() as u64);
    out.extend_from_slice(&payload);
    out
}

async fn await_l4_server_settings(
    tag: &str,
    conn: &Connection,
    draining: Arc<AtomicBool>,
    drain_notify: Arc<Notify>,
    bg_tasks: &mut Vec<tokio::task::JoinHandle<()>>,
) -> Result<()> {
    const MAX_INITIAL_UNI_STREAMS: usize = 16;
    let (res_tx, mut res_rx) = mpsc::channel::<Option<Result<()>>>(MAX_INITIAL_UNI_STREAMS);
    let mut accepted = 0usize;
    let mut non_control_done = 0usize;

    loop {
        if non_control_done >= MAX_INITIAL_UNI_STREAMS {
            bail!(
                "masque L4 server did not open control stream within {MAX_INITIAL_UNI_STREAMS} unidirectional streams"
            );
        }
        tokio::select! {
            msg = res_rx.recv() => match msg {
                Some(Some(res)) => return res,
                Some(None) => {
                    non_control_done += 1;
                }
                None => {
                    bail!("masque L4 server did not open control stream");
                }
            },
            uni_res = conn.accept_uni(), if accepted < MAX_INITIAL_UNI_STREAMS => {
                let mut uni = uni_res
                    .context("masque L4 H3 connection closed before server SETTINGS")?;
                accepted += 1;
                let tx = res_tx.clone();
                let tag_owned = tag.to_string();
                let draining_c = Arc::clone(&draining);
                let drain_notify_c = Arc::clone(&drain_notify);
                bg_tasks.push(tokio::spawn(async move {
                    // RFC 9114 §6.2: tolerate unidirectional streams closed/reset before stream type header.
                    let Ok(stype) = read_quic_varint_async(&mut uni).await else {
                        let _ = tx.send(None).await;
                        return;
                    };
                    if stype == H3_STREAM_TYPE_CONTROL {
                        let parsed = async {
                            let ftype = read_quic_varint_async(&mut uni)
                                .await
                                .context("masque L4 failed reading control frame type")?;
                            let flen = read_quic_varint_async(&mut uni)
                                .await
                                .context("masque L4 failed reading control frame length")?;
                            if ftype != H3_FRAME_SETTINGS {
                                bail!(
                                    "masque L4 server control stream first frame is 0x{ftype:x}, expected SETTINGS (0x04)"
                                );
                            }
                            if flen > 16_384 {
                                bail!("masque L4 server SETTINGS frame too large ({flen})");
                            }
                            let mut body = vec![0u8; flen as usize];
                            tokio::io::AsyncReadExt::read_exact(&mut uni, &mut body)
                                .await
                                .context("masque L4 server SETTINGS frame truncated")?;
                            let _ = parse_h3_server_settings(&body)?;
                            Ok::<(), anyhow::Error>(())
                        }
                        .await;
                        let keep_monitoring = parsed.is_ok();
                        let _ = tx.send(Some(parsed)).await;
                        if keep_monitoring {
                            // Continue monitoring the server control stream for RFC 9114 GOAWAY (0x07)
                            // and keep the critical stream open for the connection lifetime (RFC 9114 §6.2.1).
                            monitor_h3_control_stream(&tag_owned, uni, draining_c, drain_notify_c)
                                .await;
                        }
                    } else {
                        let _ = tx.send(None).await;
                        // Drain QPACK encoder/decoder or GREASE unidirectional streams without blocking control setup.
                        let mut sink = [0u8; 512];
                        while let Ok(Some(_)) = uni.read(&mut sink).await {}
                    }
                }));
            }
            _ = conn.closed(), if accepted >= MAX_INITIAL_UNI_STREAMS => {
                bail!("masque L4 H3 connection closed before server SETTINGS");
            }
        }
    }
}

async fn monitor_h3_control_stream<R: AsyncRead + Unpin>(
    tag: &str,
    mut uni: R,
    draining: Arc<AtomicBool>,
    drain_notify: Arc<Notify>,
) {
    let mut skip_buf = vec![0u8; MAX_SKIP_FRAME_STEP];
    loop {
        let Ok(ftype) = read_quic_varint_async(&mut uni).await else {
            draining.store(true, Ordering::Release);
            drain_notify.notify_waiters();
            return;
        };
        let Ok(flen) = read_quic_varint_async(&mut uni).await else {
            draining.store(true, Ordering::Release);
            drain_notify.notify_waiters();
            return;
        };
        if ftype == H3_FRAME_GOAWAY {
            if flen <= MAX_GOAWAY_PAYLOAD {
                let mut payload = vec![0u8; flen as usize];
                if tokio::io::AsyncReadExt::read_exact(&mut uni, &mut payload)
                    .await
                    .is_err()
                {
                    draining.store(true, Ordering::Release);
                    drain_notify.notify_waiters();
                    return;
                }
                let goaway_id = decode_quic_varint(&payload).map(|(id, _)| id);
                log::info!(
                    "masque '{tag}' (L4) received H3 GOAWAY (id={goaway_id:?}); draining session"
                );
            } else {
                let mut rem = flen;
                while rem > 0 {
                    let step = rem.min(skip_buf.len() as u64) as usize;
                    if tokio::io::AsyncReadExt::read_exact(&mut uni, &mut skip_buf[..step])
                        .await
                        .is_err()
                    {
                        draining.store(true, Ordering::Release);
                        drain_notify.notify_waiters();
                        return;
                    }
                    rem -= step as u64;
                }
                log::info!(
                    "masque '{tag}' (L4) received oversized H3 GOAWAY ({flen}B); draining session"
                );
            }
            draining.store(true, Ordering::Release);
            drain_notify.notify_waiters();
            // RFC 9114 §6.2.1: keep reading the server critical control stream open until EOF
            // or session drop; returning early would drop `uni`, send STOP_SENDING, and trigger
            // fatal H3_CLOSED_CRITICAL_STREAM (0x0104) while in-flight TCP streams are draining.
            continue;
        }
        // Skip unknown/GREASE control frames without unbounded allocation.
        let mut rem = flen;
        while rem > 0 {
            let step = rem.min(skip_buf.len() as u64) as usize;
            if tokio::io::AsyncReadExt::read_exact(&mut uni, &mut skip_buf[..step])
                .await
                .is_err()
            {
                draining.store(true, Ordering::Release);
                drain_notify.notify_waiters();
                return;
            }
            rem -= step as u64;
        }
    }
}

pub(crate) fn format_connect_authority(target: &TargetAddr) -> String {
    match target {
        TargetAddr::Ip(sa) => sa.to_string(),
        TargetAddr::Domain(host, port) => {
            let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
            if clean.parse::<Ipv6Addr>().is_ok() {
                format!("[{clean}]:{port}")
            } else {
                format!("{clean}:{port}")
            }
        }
    }
}

pub(crate) fn validate_connect_authority(target: &TargetAddr) -> Result<String> {
    let authority = format_connect_authority(target);
    let uri = Uri::builder()
        .authority(authority.as_str())
        .build()
        .with_context(|| format!("invalid MASQUE L4 CONNECT authority '{authority}'"))?;
    let auth = uri
        .authority()
        .ok_or_else(|| anyhow::anyhow!("missing MASQUE L4 CONNECT authority '{authority}'"))?;
    if auth.host().is_empty()
        || auth.port_u16().is_none_or(|p| p == 0)
        || auth.as_str().contains('@')
    {
        bail!("invalid MASQUE L4 CONNECT authority '{authority}'");
    }
    Ok(authority)
}

/// Builds an RFC 9114 §4.4 HTTP/3 `HEADERS` frame for classic TCP `CONNECT`
/// (`:method = CONNECT`, `:authority = host:port`, omitting `:scheme`, `:path`, and `:protocol`).
pub(crate) fn build_h3_tcp_connect_headers(
    authority: &str,
    cfg: &MasqueInnerConfig,
) -> Zeroizing<Vec<u8>> {
    let mut qpack = Zeroizing::new(Vec::with_capacity(128));
    // QPACK Encoded Field Section Prefix: Required Insert Count = 0, Delta Base = 0
    qpack.push(0x00);
    qpack.push(0x00);
    // :method = CONNECT (QPACK static table index 15 -> 0xc0 | 15 = 0xcf)
    qpack.push(0xc0 | 15);
    // :authority = host:port
    qpack_push_literal_header(&mut qpack, ":authority", authority);
    let has_custom_ua = cfg
        .extra_headers
        .iter()
        .any(|(k, _)| k == http::header::USER_AGENT);
    if !has_custom_ua {
        qpack_push_literal_header(&mut qpack, "user-agent", "");
    }

    if let Some(auth) = &cfg.auth_header {
        // RFC 9110 §11.7.2: classic TCP CONNECT authenticates to the proxy via Proxy-Authorization.
        qpack_push_literal_header(&mut qpack, "proxy-authorization", auth.as_str());
    }
    for (k, v) in &cfg.extra_headers {
        if let Ok(vs) = v.to_str() {
            qpack_push_literal_header(&mut qpack, k.as_str(), vs);
        }
    }

    let mut frame = Zeroizing::new(Vec::with_capacity(qpack.len() + 8));
    push_quic_varint(&mut frame, H3_FRAME_HEADERS);
    push_quic_varint(&mut frame, qpack.len() as u64);
    frame.extend_from_slice(&qpack);
    frame
}

// ---- RFC 9114 HTTP/3 DATA-framed Bidirectional Stream ----

enum H3L4RxState {
    ReadType {
        buf: [u8; 8],
        pos: usize,
        need: Option<usize>,
    },
    ReadLen {
        buf: [u8; 8],
        pos: usize,
        need: Option<usize>,
    },
    ReadData,
    SkipFrame,
}

struct H3DataStream<S, R> {
    send: S,
    recv: R,
    tx_buf: Vec<u8>,
    tx_pos: usize,
    rx_state: H3L4RxState,
    rx_frame_type: u64,
    rx_frame_rem: u64,
}

impl<S, R> H3DataStream<S, R> {
    fn new(send: S, recv: R) -> Self {
        Self {
            send,
            recv,
            tx_buf: Vec::new(),
            tx_pos: 0,
            rx_state: H3L4RxState::ReadType {
                buf: [0u8; 8],
                pos: 0,
                need: None,
            },
            rx_frame_type: 0,
            rx_frame_rem: 0,
        }
    }

    fn poll_flush_tx(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        while self.tx_pos < self.tx_buf.len() {
            match Pin::new(&mut self.send).poll_write(cx, &self.tx_buf[self.tx_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "masque L4 H3 send stream closed",
                    )));
                }
                Poll::Ready(Ok(n)) => self.tx_pos += n,
            }
        }
        self.tx_buf.clear();
        self.tx_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: Unpin, R: AsyncRead + Unpin> AsyncRead for H3DataStream<S, R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        const MAX_H3_POLL_STEPS: usize = 64;
        const MAX_H3_SKIP_FRAME_BYTES: u64 = 65_536;
        let this = self.as_mut().get_mut();
        let mut steps = 0usize;
        loop {
            if steps >= MAX_H3_POLL_STEPS {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            steps += 1;
            match &mut this.rx_state {
                H3L4RxState::ReadType {
                    buf: vbuf,
                    pos,
                    need,
                } => {
                    let want = need.unwrap_or(1);
                    let mut sub = ReadBuf::new(&mut vbuf[*pos..want]);
                    match Pin::new(&mut this.recv).poll_read(cx, &mut sub) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = sub.filled().len();
                            if n == 0 {
                                if *pos == 0 {
                                    return Poll::Ready(Ok(()));
                                }
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "truncated H3 frame type varint",
                                )));
                            }
                            *pos += n;
                            if need.is_none() {
                                *need = Some(1usize << (vbuf[0] >> 6));
                            }
                            if *pos == need.unwrap() {
                                this.rx_frame_type = decode_quic_varint(&vbuf[..*pos])
                                    .map(|(v, _)| v)
                                    .unwrap_or(0);
                                // RFC 9114 §7.2: fail fast on control-only or reserved HTTP/2
                                // frame types arriving on a request/CONNECT bidirectional stream.
                                if matches!(
                                    this.rx_frame_type,
                                    0x02 | 0x03 | 0x04 | 0x05 | 0x06 | 0x07 | 0x08 | 0x09 | 0x0d
                                ) {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        format!(
                                            "masque L4 unexpected H3 frame type 0x{:x} on CONNECT stream",
                                            this.rx_frame_type
                                        ),
                                    )));
                                }
                                this.rx_state = H3L4RxState::ReadLen {
                                    buf: [0u8; 8],
                                    pos: 0,
                                    need: None,
                                };
                            }
                        }
                    }
                }
                H3L4RxState::ReadLen {
                    buf: vbuf,
                    pos,
                    need,
                } => {
                    let want = need.unwrap_or(1);
                    let mut sub = ReadBuf::new(&mut vbuf[*pos..want]);
                    match Pin::new(&mut this.recv).poll_read(cx, &mut sub) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = sub.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "truncated H3 frame length varint",
                                )));
                            }
                            *pos += n;
                            if need.is_none() {
                                *need = Some(1usize << (vbuf[0] >> 6));
                            }
                            if *pos == need.unwrap() {
                                this.rx_frame_rem = decode_quic_varint(&vbuf[..*pos])
                                    .map(|(v, _)| v)
                                    .unwrap_or(0);
                                if this.rx_frame_rem == 0 {
                                    this.rx_state = H3L4RxState::ReadType {
                                        buf: [0u8; 8],
                                        pos: 0,
                                        need: None,
                                    };
                                } else if this.rx_frame_type == H3_FRAME_DATA {
                                    this.rx_state = H3L4RxState::ReadData;
                                } else {
                                    if this.rx_frame_rem > MAX_H3_SKIP_FRAME_BYTES {
                                        return Poll::Ready(Err(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            format!(
                                                "masque L4 non-DATA H3 frame too large ({} bytes)",
                                                this.rx_frame_rem
                                            ),
                                        )));
                                    }
                                    this.rx_state = H3L4RxState::SkipFrame;
                                }
                            }
                        }
                    }
                }
                H3L4RxState::ReadData => {
                    let limit = this.rx_frame_rem.min(buf.remaining() as u64) as usize;
                    let dst = buf.initialize_unfilled_to(limit);
                    let mut sub = ReadBuf::new(dst);
                    match Pin::new(&mut this.recv).poll_read(cx, &mut sub) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = sub.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "truncated H3 DATA frame",
                                )));
                            }
                            buf.advance(n);
                            this.rx_frame_rem -= n as u64;
                            if this.rx_frame_rem == 0 {
                                this.rx_state = H3L4RxState::ReadType {
                                    buf: [0u8; 8],
                                    pos: 0,
                                    need: None,
                                };
                            }
                            return Poll::Ready(Ok(()));
                        }
                    }
                }
                H3L4RxState::SkipFrame => {
                    let mut scratch = [0u8; 512];
                    let limit = this.rx_frame_rem.min(scratch.len() as u64) as usize;
                    let mut sub = ReadBuf::new(&mut scratch[..limit]);
                    match Pin::new(&mut this.recv).poll_read(cx, &mut sub) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = sub.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "truncated H3 non-DATA frame",
                                )));
                            }
                            this.rx_frame_rem -= n as u64;
                            if this.rx_frame_rem == 0 {
                                this.rx_state = H3L4RxState::ReadType {
                                    buf: [0u8; 8],
                                    pos: 0,
                                    need: None,
                                };
                            }
                        }
                    }
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin, R: Unpin> AsyncWrite for H3DataStream<S, R> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        match this.poll_flush_tx(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(L4_DATA_CHUNK_MAX);
        push_quic_varint(&mut this.tx_buf, H3_FRAME_DATA);
        push_quic_varint(&mut this.tx_buf, take as u64);
        this.tx_buf.extend_from_slice(&buf[..take]);
        if let Poll::Ready(Err(e)) = this.poll_flush_tx(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        match this.poll_flush_tx(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        this.tx_buf = Vec::new();
        Pin::new(&mut this.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        match this.poll_flush_tx(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.send).poll_shutdown(cx)
    }
}

struct MasqueL4Stream {
    // Declare `inner` before `_lease` so Rust drops the QUIC send/recv stream handles
    // before `L4StreamLease::drop` decrements `active_streams` (and potentially triggers
    // graceful GOAWAY drain completion or `H3L4Session::drop`).
    inner: H3DataStream<QuicSendStream, QuicRecvStream>,
    _lease: L4StreamLease,
}

impl MasqueL4Stream {
    fn new(lease: L4StreamLease, send: QuicSendStream, recv: QuicRecvStream) -> Self {
        Self {
            inner: H3DataStream::new(send, recv),
            _lease: lease,
        }
    }
}

impl AsyncRead for MasqueL4Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for MasqueL4Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        match this.inner.poll_flush_tx(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        let _ = this.inner.send.finish();
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    use awgm_proto::{EndpointSwapSpec, Outbound};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use crate::direct::DialOptions;
    use crate::masque::MasqueOutbound;

    #[test]
    fn builds_rfc9114_tcp_connect_headers_without_scheme_path_or_protocol() {
        let ep = awgm_proto::config::EndpointConfig {
            tag: "m-l4-hdr".to_string(),
            endpoint_type: "masque".to_string(),
            server: Some("162.159.198.1".to_string()),
            server_port: Some(443),
            masque_mode: Some("l4".to_string()),
            username: Some("u".to_string()),
            password: Some("p".to_string()),
            ..Default::default()
        };
        let ob = MasqueOutbound::from_endpoint(&ep, DialOptions::default()).unwrap();
        let auth =
            validate_connect_authority(&TargetAddr::Domain("example.com".into(), 443)).unwrap();
        assert_eq!(auth, "example.com:443");

        let v6_auth =
            validate_connect_authority(&TargetAddr::Domain("2606:4700::1".into(), 8443)).unwrap();
        assert_eq!(v6_auth, "[2606:4700::1]:8443");

        assert!(
            validate_connect_authority(&TargetAddr::Domain("user@evil.com".into(), 443)).is_err()
        );
        assert!(validate_connect_authority(&TargetAddr::Domain("example.com".into(), 0)).is_err());

        let frame = build_h3_tcp_connect_headers(&auth, ob.inner_cfg());
        let (ftype, n1) = decode_quic_varint(&frame).unwrap();
        assert_eq!(ftype, H3_FRAME_HEADERS);
        let (flen, n2) = decode_quic_varint(&frame[n1..]).unwrap();
        let qpack = &frame[n1 + n2..n1 + n2 + flen as usize];
        assert_eq!(&qpack[..3], &[0x00, 0x00, 0xc0 | 15]);
        let as_str = String::from_utf8_lossy(qpack);
        assert!(as_str.contains(":authority"));
        assert!(as_str.contains("example.com:443"));
        assert!(as_str.contains("proxy-authorization"));
        assert!(
            !as_str.contains(":protocol"),
            "TCP CONNECT must omit :protocol"
        );
        assert!(!as_str.contains(":scheme"), "TCP CONNECT must omit :scheme");
        assert!(!as_str.contains(":path"), "TCP CONNECT must omit :path");
    }

    #[tokio::test]
    async fn masque_l4_rejects_udp_l3_and_h2_swap_and_accepts_h3_l4_swap() {
        let cfg_json = r#"{
            "endpoints": [{
                "type": "masque",
                "tag": "warp-l4",
                "endpoint_v4": "162.159.198.1",
                "transport": "h3",
                "masque_mode": "l4",
                "masque_connections": 3
            }]
        }"#;
        let cfg = awgm_proto::Config::from_json_str(cfg_json).unwrap();
        let ob = MasqueOutbound::from_endpoint(&cfg.endpoints[0], DialOptions::default()).unwrap();

        assert_eq!(ob.kind(), "MASQUE-L4");
        assert!(!ob.supports_udp());
        assert!(!ob.supports_l3());
        assert_eq!(ob.l3_families(), (false, false));

        // Verify pool slot count & round-robin cursor across 3 connections
        let pool = MasqueL4Pool::new(Arc::clone(ob.inner_cfg_arc()));
        assert_eq!(pool.slots.len(), 3);
        let seq: Vec<usize> = (0..6)
            .map(|_| pool.rr_cursor.fetch_add(1, Ordering::Relaxed) % pool.slots.len())
            .collect();
        assert_eq!(seq, vec![0, 1, 2, 0, 1, 2]);

        let udp_err = ob
            .dial_udp(&TargetAddr::Ip(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                53,
            )))
            .await
            .err()
            .expect("L4 mode must reject dial_udp")
            .to_string();
        assert!(udp_err.contains("L4"));

        let l3_err = ob
            .open_l3()
            .await
            .err()
            .expect("L4 mode must reject open_l3")
            .to_string();
        assert!(l3_err.contains("L4"));

        assert!(
            ob.swap_endpoint(&EndpointSwapSpec {
                endpoint: "162.159.198.2:443".into(),
                transport: Some("h2".into()),
                ..Default::default()
            })
            .is_err()
        );

        let swapped = ob
            .swap_endpoint(&EndpointSwapSpec {
                endpoint: "162.159.198.2:8443".into(),
                sni: Some("yandex.ru".into()),
                transport: Some("h3-l4".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(swapped.kind, "MASQUE-L4");
        assert_eq!(swapped.transport.as_deref(), Some("h3-l4"));
        assert_eq!(swapped.endpoint, "162.159.198.2:8443");
        assert_eq!(swapped.sni.as_deref(), Some("yandex.ru"));
    }

    #[tokio::test]
    async fn h3_data_stream_roundtrips_data_frames_and_skips_grease_frames() {
        let (c2s_w, mut c2s_r) = tokio::io::duplex(64 * 1024);
        let (mut s2c_w, s2c_r) = tokio::io::duplex(64 * 1024);
        let mut client = H3DataStream::new(c2s_w, s2c_r);

        client.write_all(b"hello-l4").await.unwrap();
        client.write_all(b"-world").await.unwrap();
        client.flush().await.unwrap();

        let t1 = read_quic_varint_async(&mut c2s_r).await.unwrap();
        let l1 = read_quic_varint_async(&mut c2s_r).await.unwrap();
        assert_eq!((t1, l1), (H3_FRAME_DATA, 8));
        let mut p1 = vec![0u8; 8];
        c2s_r.read_exact(&mut p1).await.unwrap();
        assert_eq!(&p1, b"hello-l4");

        let t2 = read_quic_varint_async(&mut c2s_r).await.unwrap();
        let l2 = read_quic_varint_async(&mut c2s_r).await.unwrap();
        assert_eq!((t2, l2), (H3_FRAME_DATA, 6));
        let mut p2 = vec![0u8; 6];
        c2s_r.read_exact(&mut p2).await.unwrap();
        assert_eq!(&p2, b"-world");

        let mut wire = Vec::new();
        push_quic_varint(&mut wire, 0x21); // GREASE frame
        push_quic_varint(&mut wire, 4);
        wire.extend_from_slice(b"SKIP");
        push_quic_varint(&mut wire, H3_FRAME_DATA);
        push_quic_varint(&mut wire, 0);
        push_quic_varint(&mut wire, H3_FRAME_DATA);
        push_quic_varint(&mut wire, 9);
        wire.extend_from_slice(b"PONG-H3L4");
        s2c_w.write_all(&wire).await.unwrap();
        drop(s2c_w);

        let mut got = Vec::new();
        client.read_to_end(&mut got).await.unwrap();
        assert_eq!(&got, b"PONG-H3L4");
    }

    #[tokio::test]
    async fn h3_control_monitor_handles_grease_and_marks_session_draining_on_goaway() {
        let (mut srv_ctrl, cli_ctrl) = tokio::io::duplex(4096);
        let draining = Arc::new(AtomicBool::new(false));
        let drain_notify = Arc::new(Notify::new());

        let mon = tokio::spawn(monitor_h3_control_stream(
            "test-l4",
            cli_ctrl,
            Arc::clone(&draining),
            Arc::clone(&drain_notify),
        ));

        // GREASE frame must not prematurely mark session draining
        let mut grease = Vec::new();
        push_quic_varint(&mut grease, 0x21);
        push_quic_varint(&mut grease, 5);
        grease.extend_from_slice(b"12345");
        srv_ctrl.write_all(&grease).await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(!draining.load(Ordering::Acquire));

        // RFC 9114 GOAWAY (0x07) must mark draining and wake drain_notify
        let notified = drain_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let mut goaway = Vec::new();
        push_quic_varint(&mut goaway, H3_FRAME_GOAWAY);
        push_quic_varint(&mut goaway, 1);
        push_quic_varint(&mut goaway, 4);
        srv_ctrl.write_all(&goaway).await.unwrap();

        tokio::time::timeout(Duration::from_secs(2), notified)
            .await
            .expect("GOAWAY must notify drain_notify");
        assert!(draining.load(Ordering::Acquire));

        // RFC 9114 §6.2.1: control monitor must stay alive after first GOAWAY (no STOP_SENDING)
        // and cleanly accept a subsequent GOAWAY until the server closes the stream.
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            !mon.is_finished(),
            "control monitor must keep server control stream open while draining"
        );
        let mut goaway2 = Vec::new();
        push_quic_varint(&mut goaway2, H3_FRAME_GOAWAY);
        push_quic_varint(&mut goaway2, 1);
        push_quic_varint(&mut goaway2, 0);
        srv_ctrl
            .write_all(&goaway2)
            .await
            .expect("second GOAWAY write must succeed while control stream remains open");
        drop(srv_ctrl);
        mon.await.unwrap();
    }

    #[test]
    fn http_connect_rejection_preserves_healthy_pooled_session() {
        // Healthy reused session + HTTP 403/502 rejection: do NOT evict, do NOT retry.
        assert_eq!(should_evict_and_retry(true, false, true, 0), (false, false));
        // Unhealthy session (GOAWAY / closed) + HTTP rejection: evict, do NOT retry.
        assert_eq!(should_evict_and_retry(true, true, true, 0), (true, false));
        // Transport failure on reused session attempt 0: evict AND retry once.
        assert_eq!(should_evict_and_retry(false, false, true, 0), (true, true));
        // Transport failure on attempt 1: evict, do NOT retry again.
        assert_eq!(should_evict_and_retry(false, false, true, 1), (true, false));
        // Transport failure on fresh healthy session: do NOT evict or retry.
        assert_eq!(
            should_evict_and_retry(false, false, false, 0),
            (false, false)
        );
    }

    #[tokio::test]
    async fn graceful_drain_completes_on_zero_streams_and_enforces_timeout() {
        // Case 1: finishes immediately once last active stream drops
        let active = Arc::new(AtomicUsize::new(1));
        let notify = Arc::new(Notify::new());
        let active_c = Arc::clone(&active);
        let notify_c = Arc::clone(&notify);
        let task = tokio::spawn(async move {
            await_drain_or_timeout(&active_c, &notify_c, || false, Duration::from_secs(5)).await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!task.is_finished());
        active.store(0, Ordering::Release);
        notify.notify_waiters();
        assert!(
            task.await.unwrap(),
            "drain must succeed once active_streams hits 0"
        );

        // Case 2: times out cleanly if stream stays open past drain deadline
        let stuck = AtomicUsize::new(1);
        let notify2 = Notify::new();
        let drained =
            await_drain_or_timeout(&stuck, &notify2, || false, Duration::from_millis(40)).await;
        assert!(!drained, "drain must return false on timeout");

        // Case 3: RAII lease held across eviction guarantees active_streams >= 1 during CONNECT
        // handshake so the drain watchdog is armed and wakes immediately when the lease drops.
        struct MockLease {
            active: Arc<AtomicUsize>,
            notify: Arc<Notify>,
        }
        impl Drop for MockLease {
            fn drop(&mut self) {
                if self.active.fetch_sub(1, Ordering::AcqRel) == 1 {
                    self.notify.notify_waiters();
                }
            }
        }
        let active3 = Arc::new(AtomicUsize::new(0));
        let notify3 = Arc::new(Notify::new());
        active3.fetch_add(1, Ordering::AcqRel);
        let lease = MockLease {
            active: Arc::clone(&active3),
            notify: Arc::clone(&notify3),
        };
        assert_eq!(active3.load(Ordering::Acquire), 1);
        let a3 = Arc::clone(&active3);
        let n3 = Arc::clone(&notify3);
        let drain_task = tokio::spawn(async move {
            await_drain_or_timeout(&a3, &n3, || false, Duration::from_secs(5)).await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!drain_task.is_finished());
        drop(lease);
        assert!(drain_task.await.unwrap());

        // Case 4: Unsolicited GOAWAY wakes wait_for_draining_or_drop immediately (no dial_tcp needed),
        // and dropping a non-draining session also wakes it cleanly without leaking the task.
        let draining_flag = Arc::new(AtomicBool::new(false));
        let goaway_notify = Arc::new(Notify::new());
        let epoch_zero = Arc::new(AtomicU32::new(0));
        let net_notify = Arc::new(Notify::new());
        let df_c = Arc::clone(&draining_flag);
        let gn_c = Arc::clone(&goaway_notify);
        let ez_c = Arc::clone(&epoch_zero);
        let nn_c = Arc::clone(&net_notify);
        let reaper = tokio::spawn(async move {
            wait_for_draining_or_drop(&df_c, &gn_c, &ez_c, &nn_c, 0, || true).await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!reaper.is_finished());
        draining_flag.store(true, Ordering::Release);
        goaway_notify.notify_waiters();
        assert!(
            tokio::time::timeout(Duration::from_secs(2), reaper)
                .await
                .unwrap()
                .unwrap(),
            "GOAWAY must wake reaper immediately"
        );

        // Case 5: Network/swap epoch advance wakes reaper even without GOAWAY (covers contended
        // slots skipped by `try_lock()` in `on_network_change`).
        let epoch_swap = Arc::new(AtomicU32::new(7));
        let net_notify2 = Arc::new(Notify::new());
        let df_net = Arc::new(AtomicBool::new(false));
        let dn_net = Arc::new(Notify::new());
        let es_c = Arc::clone(&epoch_swap);
        let nn2_c = Arc::clone(&net_notify2);
        let reaper_net = tokio::spawn(async move {
            wait_for_draining_or_drop(&df_net, &dn_net, &es_c, &nn2_c, 7, || true).await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!reaper_net.is_finished());
        epoch_swap.store(8, Ordering::Release);
        net_notify2.notify_waiters();
        assert!(
            tokio::time::timeout(Duration::from_secs(2), reaper_net)
                .await
                .unwrap()
                .unwrap(),
            "net_epoch bump must wake reaper immediately to evict stale slot"
        );

        let alive_flag = Arc::new(AtomicBool::new(true));
        let drop_notify = Arc::new(Notify::new());
        let df2 = Arc::new(AtomicBool::new(false));
        let ez2 = Arc::new(AtomicU32::new(0));
        let nn3 = Arc::new(Notify::new());
        let af_c = Arc::clone(&alive_flag);
        let dn_c = Arc::clone(&drop_notify);
        let reaper2 = tokio::spawn(async move {
            wait_for_draining_or_drop(&df2, &dn_c, &ez2, &nn3, 0, || af_c.load(Ordering::Acquire))
                .await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!reaper2.is_finished());
        alive_flag.store(false, Ordering::Release);
        drop_notify.notify_waiters();
        assert!(
            !tokio::time::timeout(Duration::from_secs(2), reaper2)
                .await
                .unwrap()
                .unwrap(),
            "session drop without GOAWAY must cleanly terminate reaper"
        );
    }

    #[tokio::test]
    async fn acquire_session_cancels_stalled_handshake_on_swap_and_redials_new_endpoint() {
        // Two silent UDP sockets that never answer QUIC Initial packets (would stall for the full
        // 10s connect_timeout unless `acquire_session` cancels on `swap_endpoint`/`on_network_change`).
        let blackhole1 = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr1 = blackhole1.local_addr().unwrap();
        let blackhole2 = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr2 = blackhole2.local_addr().unwrap();

        let ep = awgm_proto::config::EndpointConfig {
            tag: "warp-l4-cancel".to_string(),
            endpoint_type: "masque".to_string(),
            server: Some(addr1.ip().to_string()),
            server_port: Some(addr1.port()),
            masque_mode: Some("l4".to_string()),
            masque_connections: Some(1),
            ..Default::default()
        };
        let opts = DialOptions {
            connect_timeout: Duration::from_secs(10),
            ..Default::default()
        };
        let ob = Arc::new(MasqueOutbound::from_endpoint(&ep, opts).unwrap());
        let ob_dial = Arc::clone(&ob);
        let started = tokio::time::Instant::now();
        let dial_task = tokio::spawn(async move {
            ob_dial
                .dial_tcp(&TargetAddr::Domain("example.com".into(), 443))
                .await
        });

        // Wait for the first QUIC Initial packet on blackhole1 (confirming handshake is stalled).
        let mut pkt1 = [0u8; 2048];
        let (n1, _) = tokio::time::timeout(Duration::from_secs(2), blackhole1.recv_from(&mut pkt1))
            .await
            .expect("expected initial QUIC handshake packet on blackhole1")
            .unwrap();
        assert!(n1 >= 1200, "QUIC Initial must be padded to >= 1200 bytes");

        // Swap to blackhole2 -> must immediately cancel stalled attempt 0 and dial blackhole2.
        ob.swap_endpoint(&EndpointSwapSpec {
            endpoint: addr2.to_string(),
            transport: Some("h3-l4".to_string()),
            ..Default::default()
        })
        .unwrap();

        let mut pkt2 = [0u8; 2048];
        let (n2, _) = tokio::time::timeout(Duration::from_secs(2), blackhole2.recv_from(&mut pkt2))
            .await
            .expect("expected immediate redial QUIC Initial on swapped blackhole2")
            .unwrap();
        assert!(
            n2 >= 1200,
            "redial QUIC Initial must be padded to >= 1200 bytes"
        );

        // Second epoch advance during attempt 1 -> must cancel promptly without waiting 10s.
        ob.on_network_change();
        let err = tokio::time::timeout(Duration::from_secs(2), dial_task)
            .await
            .expect("dial_tcp must return promptly after network change")
            .unwrap()
            .err()
            .expect("dial_tcp against blackholes must return Err");
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "handshake cancellation took too long: {:?}",
            started.elapsed()
        );
        assert!(
            err.to_string().contains("interrupted"),
            "expected interruption error on repeated epoch change, got: {err:#}"
        );
    }

    #[test]
    fn l4_headers_dedup_user_agent_and_reject_duplicate_proxy_authorization() {
        let mut extra = std::collections::HashMap::new();
        extra.insert("User-Agent".to_string(), "CustomAgent/1.0".to_string());
        extra.insert("Authorization".to_string(), "Bearer upstream".to_string());
        let ep_ok = awgm_proto::config::EndpointConfig {
            tag: "m-l4-ua".to_string(),
            endpoint_type: "masque".to_string(),
            server: Some("162.159.198.1".to_string()),
            server_port: Some(443),
            masque_mode: Some("l4".to_string()),
            username: Some("u".to_string()),
            password: Some("p".to_string()),
            extra_headers: extra,
            ..Default::default()
        };
        let ob = MasqueOutbound::from_endpoint(&ep_ok, DialOptions::default()).unwrap();
        let frame = build_h3_tcp_connect_headers("example.com:443", ob.inner_cfg());
        let as_str = String::from_utf8_lossy(&frame);
        assert_eq!(
            as_str.matches("user-agent").count(),
            1,
            "custom User-Agent must suppress empty default user-agent"
        );
        assert!(as_str.contains("CustomAgent/1.0"));
        assert_eq!(as_str.matches("proxy-authorization").count(), 1);

        let mut dup = std::collections::HashMap::new();
        dup.insert("Proxy-Authorization".to_string(), "Basic ZHVw".to_string());
        let ep_dup = awgm_proto::config::EndpointConfig {
            tag: "m-l4-dup".to_string(),
            endpoint_type: "masque".to_string(),
            server: Some("162.159.198.1".to_string()),
            server_port: Some(443),
            masque_mode: Some("l4".to_string()),
            username: Some("u".to_string()),
            password: Some("p".to_string()),
            extra_headers: dup,
            ..Default::default()
        };
        let err = MasqueOutbound::from_endpoint(&ep_dup, DialOptions::default())
            .err()
            .expect("L4 mode must reject duplicate Proxy-Authorization when username/password set");
        assert!(
            err.to_string()
                .to_ascii_lowercase()
                .contains("proxy-authorization")
        );
    }

    #[tokio::test]
    async fn h3_data_stream_rejects_forbidden_rfc9114_control_frames_and_skips_grease() {
        for forbidden in [0x02u64, 0x04, 0x07, 0x0d] {
            let (mut srv, cli) = tokio::io::duplex(256);
            let mut raw = Vec::new();
            push_quic_varint(&mut raw, forbidden);
            push_quic_varint(&mut raw, 0);
            srv.write_all(&raw).await.unwrap();
            drop(srv);

            let (tx_unused, _rx_unused) = tokio::io::duplex(64);
            let mut ds = H3DataStream::new(tx_unused, cli);
            let mut out = [0u8; 32];
            let err = ds
                .read(&mut out)
                .await
                .expect_err("forbidden RFC 9114 frame on CONNECT stream must fail fast");
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }

        // Unknown/GREASE frame (0x21) followed by DATA (0x00) must still succeed.
        let (mut srv, cli) = tokio::io::duplex(256);
        let mut raw = Vec::new();
        push_quic_varint(&mut raw, 0x21);
        push_quic_varint(&mut raw, 2);
        raw.extend_from_slice(&[0xaa, 0xbb]);
        push_quic_varint(&mut raw, H3_FRAME_DATA);
        push_quic_varint(&mut raw, 4);
        raw.extend_from_slice(b"pong");
        srv.write_all(&raw).await.unwrap();
        drop(srv);

        let (tx_unused, _rx_unused) = tokio::io::duplex(64);
        let mut ds = H3DataStream::new(tx_unused, cli);
        let mut out = Vec::new();
        ds.read_to_end(&mut out).await.unwrap();
        assert_eq!(&out, b"pong");

        // Oversized non-DATA frame must fail fast instead of draining indefinitely.
        let (mut srv, cli) = tokio::io::duplex(256);
        let mut raw = Vec::new();
        push_quic_varint(&mut raw, 0x21);
        push_quic_varint(&mut raw, 100_000);
        srv.write_all(&raw).await.unwrap();
        drop(srv);
        let (tx_unused, _rx_unused) = tokio::io::duplex(64);
        let mut ds = H3DataStream::new(tx_unused, cli);
        let mut buf = [0u8; 16];
        let err = ds.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // Zero-length frame burst must yield via Poll::Pending instead of starving the executor.
        let (mut srv, cli) = tokio::io::duplex(4096);
        let mut raw = Vec::new();
        for _ in 0..80 {
            push_quic_varint(&mut raw, 0x21);
            push_quic_varint(&mut raw, 0);
        }
        push_quic_varint(&mut raw, H3_FRAME_DATA);
        push_quic_varint(&mut raw, 2);
        raw.extend_from_slice(b"ok");
        srv.write_all(&raw).await.unwrap();
        drop(srv);
        let (tx_unused, _rx_unused) = tokio::io::duplex(64);
        let mut ds = H3DataStream::new(tx_unused, cli);
        let mut cx = TaskContext::from_waker(std::task::Waker::noop());
        let mut b = [0u8; 8];
        let mut rb = ReadBuf::new(&mut b);
        assert!(matches!(
            Pin::new(&mut ds).poll_read(&mut cx, &mut rb),
            Poll::Pending
        ));
        let mut rest = Vec::new();
        ds.read_to_end(&mut rest).await.unwrap();
        assert_eq!(&rest, b"ok");
    }
}
