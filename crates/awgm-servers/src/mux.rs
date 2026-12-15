//! Shared VLESS Mux.Cool / XUDP (`0x03`) framing, bounded byte-budget accounting,
//! sub-session runner, and full-duplex XHTTP Mux relay shared by `reality_server` and `vless`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use awgm_proto::{Outbound, TargetAddr};
use portable_atomic::AtomicU64;
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Notify, mpsc};
use tokio::time::{Instant as TokioInstant, timeout, timeout_at};
use tokio_util::sync::CancellationToken;

use crate::acl::DestinationAcl;
use crate::guard::ClientLease;
use crate::util::{IdleTracker, TargetResolveOptions, cancel_or_timeout};
use crate::vless::{
    ResolveAclError, VLESS_ADDR_DOMAIN, VLESS_ADDR_IPV4, VLESS_ADDR_IPV6, dial_tcp_targets,
    dial_udp_targets, resolve_and_check_targets_with_options, write_http_chunk,
    write_http_chunk_end,
};

pub(crate) const MUX_STATUS_NEW: u8 = 0x01;
pub(crate) const MUX_STATUS_KEEP: u8 = 0x02;
pub(crate) const MUX_STATUS_END: u8 = 0x03;
pub(crate) const MUX_STATUS_KEEPALIVE: u8 = 0x04;
pub(crate) const MUX_OPT_DATA: u8 = 0x01;
pub(crate) const MUX_OPT_ERROR: u8 = 0x02;
pub(crate) const MUX_NET_TCP: u8 = 0x01;
pub(crate) const MUX_NET_UDP: u8 = 0x02;

#[cfg(target_pointer_width = "32")]
pub(crate) const MUX_MAX_SUBS: usize = 16;
#[cfg(not(target_pointer_width = "32"))]
pub(crate) const MUX_MAX_SUBS: usize = 32;
#[cfg(target_pointer_width = "32")]
pub(crate) const MUX_MAX_UDP_SUBS: usize = 4;
#[cfg(not(target_pointer_width = "32"))]
pub(crate) const MUX_MAX_UDP_SUBS: usize = 16;
#[cfg(target_pointer_width = "32")]
pub(crate) const MUX_MAX_UPLINK_QUEUED_BYTES: usize = 128 * 1024;
#[cfg(not(target_pointer_width = "32"))]
pub(crate) const MUX_MAX_UPLINK_QUEUED_BYTES: usize = 1024 * 1024;
#[cfg(target_pointer_width = "32")]
pub(crate) const MUX_MAX_DOWNLINK_QUEUED_BYTES: usize = 128 * 1024;
#[cfg(not(target_pointer_width = "32"))]
pub(crate) const MUX_MAX_DOWNLINK_QUEUED_BYTES: usize = 1024 * 1024;
pub(crate) const MUX_SUB_CHAN_CAP: usize = 16;
pub(crate) const MUX_DOWN_CHAN_CAP: usize = 32;
pub(crate) const MUX_LOCAL_CTRL_CAP: usize = 128;
pub(crate) const MUX_MAX_SNIFF_BYTES: usize = 4096;
pub(crate) const MUX_META_MAX: usize = 1024;
pub(crate) const MUX_DOWN_BUF: usize = 8192;
pub(crate) const MUX_TCP_COALESCE_SIZE: usize = 16 * 1024;
#[cfg(target_pointer_width = "32")]
pub(crate) const MUX_ACC_MAX_BYTES: usize = 96 * 1024;
#[cfg(not(target_pointer_width = "32"))]
pub(crate) const MUX_ACC_MAX_BYTES: usize = 256 * 1024;
#[cfg(target_pointer_width = "32")]
const MUX_UDP_RECV_BUF: usize = 16 * 1024;
#[cfg(not(target_pointer_width = "32"))]
const MUX_UDP_RECV_BUF: usize = 65_535;
pub(crate) const MUX_ACC_FEED_STEP: usize = MUX_TCP_COALESCE_SIZE;
pub(crate) const MUX_ACC_SHRINK_THRESHOLD: usize = 32 * 1024;

pub(crate) const RELAY_IDLE_ACTIVE: u8 = 0;
pub(crate) const RELAY_IDLE_HALF_CLOSED: u8 = 1;
pub(crate) const RELAY_IDLE_UDP_GRACE: u8 = 2;

#[derive(Debug, Clone, Copy)]
pub(crate) struct MuxTimeouts {
    pub dial: Duration,
    pub write: Duration,
    pub close: Duration,
    pub tcp_idle: Duration,
    pub half_close_idle: Duration,
    pub udp_idle: Duration,
    pub udp_half_close_grace: Duration,
}

#[derive(Debug, Clone)]
pub(crate) struct MuxPolicySnapshot {
    pub version: u64,
    pub acl: DestinationAcl,
    pub skip_dns_acl: bool,
    pub resolve_opts: TargetResolveOptions,
    pub reject_udp_443: bool,
}

/// Lock-free version-checked store of live Mux ACL / DNS / QUIC policy snapshots.
/// Steady-state UDP sub-session checks perform a single `AtomicU64::load(Acquire)` with
/// zero lock acquisitions or heap allocations until `update()` bumps the policy version.
#[derive(Debug)]
pub(crate) struct MuxPolicyStore {
    version: AtomicU64,
    reject_udp_443: AtomicBool,
    inner: RwLock<Arc<MuxPolicySnapshot>>,
}

impl MuxPolicyStore {
    pub(crate) fn new(
        acl: DestinationAcl,
        skip_dns_acl: bool,
        resolve_opts: TargetResolveOptions,
        reject_udp_443: bool,
    ) -> Self {
        Self {
            version: AtomicU64::new(0),
            reject_udp_443: AtomicBool::new(reject_udp_443),
            inner: RwLock::new(Arc::new(MuxPolicySnapshot {
                version: 0,
                acl,
                skip_dns_acl,
                resolve_opts,
                reject_udp_443,
            })),
        }
    }

    pub(crate) fn version(&self) -> u64 {
        self.version.load(Ordering::Acquire)
    }

    pub(crate) fn reject_udp_443(&self) -> bool {
        self.reject_udp_443.load(Ordering::Acquire)
    }

    pub(crate) fn snapshot(&self) -> Arc<MuxPolicySnapshot> {
        Arc::clone(&self.inner.read().unwrap_or_else(|e| e.into_inner()))
    }

    pub(crate) fn update(
        &self,
        acl: DestinationAcl,
        skip_dns_acl: bool,
        resolve_opts: TargetResolveOptions,
        reject_udp_443: bool,
    ) {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if guard.acl == acl
            && guard.skip_dns_acl == skip_dns_acl
            && guard.resolve_opts == resolve_opts
            && guard.reject_udp_443 == reject_udp_443
        {
            return;
        }
        let next_version = guard.version.wrapping_add(1);
        *guard = Arc::new(MuxPolicySnapshot {
            version: next_version,
            acl,
            skip_dns_acl,
            resolve_opts,
            reject_udp_443,
        });
        self.reject_udp_443.store(reject_udp_443, Ordering::Release);
        self.version.store(next_version, Ordering::Release);
    }
}

pub(crate) enum MuxReadEvent {
    Data(Vec<u8>),
    Eof,
    Err,
}

pub(crate) trait MuxUplinkSource {
    fn next_chunk(&mut self) -> impl Future<Output = MuxReadEvent> + Send;
}

fn relay_idle_limit(mode: u8, timeouts: MuxTimeouts) -> Duration {
    match mode {
        RELAY_IDLE_HALF_CLOSED => timeouts.half_close_idle,
        RELAY_IDLE_UDP_GRACE => timeouts.udp_half_close_grace,
        _ => timeouts.tcp_idle,
    }
}

pub(crate) async fn wait_relay_idle_with_timeouts(
    idle: &IdleTracker,
    mode: &AtomicU8,
    notify: &Notify,
    timeouts: MuxTimeouts,
    cancel: &CancellationToken,
) {
    loop {
        let notified = notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let limit = relay_idle_limit(mode.load(Ordering::Acquire), timeouts);
        let Some(rem) = idle.remaining(limit) else {
            return;
        };
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return,
            _ = &mut notified => continue,
            _ = tokio::time::sleep(rem) => {
                let limit_now = relay_idle_limit(mode.load(Ordering::Acquire), timeouts);
                if idle.remaining(limit_now).is_none() {
                    return;
                }
            }
        }
    }
}

/// Shared per-Mux-connection byte budget with RAII permits (`MuxBudgetPermit`) that automatically
/// release queued bytes on consumption, channel rejection, or sub-session task abort.
pub(crate) struct MuxByteBudget {
    used: AtomicUsize,
    limit: usize,
    notify: Notify,
}

pub(crate) struct MuxBudgetPermit {
    budget: Arc<MuxByteBudget>,
    bytes: usize,
}

impl Drop for MuxBudgetPermit {
    fn drop(&mut self) {
        if self.bytes > 0 {
            self.budget.used.fetch_sub(self.bytes, Ordering::AcqRel);
            self.budget.notify.notify_waiters();
        }
    }
}

impl MuxByteBudget {
    pub(crate) fn new(limit: usize) -> Self {
        Self {
            used: AtomicUsize::new(0),
            limit,
            notify: Notify::new(),
        }
    }

    #[cfg(test)]
    pub(crate) fn used_bytes(&self) -> usize {
        self.used.load(Ordering::Acquire)
    }

    pub(crate) fn try_acquire(self: &Arc<Self>, bytes: usize) -> Option<MuxBudgetPermit> {
        if bytes == 0 {
            return Some(MuxBudgetPermit {
                budget: Arc::clone(self),
                bytes: 0,
            });
        }
        let mut cur = self.used.load(Ordering::Acquire);
        loop {
            let next = cur.checked_add(bytes)?;
            if next > self.limit {
                return None;
            }
            match self
                .used
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => {
                    return Some(MuxBudgetPermit {
                        budget: Arc::clone(self),
                        bytes,
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }

    pub(crate) async fn acquire_until(
        self: &Arc<Self>,
        bytes: usize,
        deadline: TokioInstant,
        stop: &CancellationToken,
    ) -> Option<MuxBudgetPermit> {
        if bytes > self.limit {
            return None;
        }
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(permit) = self.try_acquire(bytes) {
                return Some(permit);
            }
            tokio::select! {
                biased;
                _ = stop.cancelled() => return None,
                r = timeout_at(deadline, &mut notified) => {
                    if r.is_err() {
                        return None;
                    }
                }
            }
        }
    }

    pub(crate) async fn wait_for_space(self: &Arc<Self>, bytes: usize, stop: &CancellationToken) {
        if bytes > self.limit {
            stop.cancelled().await;
            return;
        }
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.used.load(Ordering::Acquire).saturating_add(bytes) <= self.limit {
                return;
            }
            tokio::select! {
                biased;
                _ = stop.cancelled() => return,
                _ = &mut notified => {}
            }
        }
    }
}

pub(crate) struct MuxDownFrame {
    pub data: Vec<u8>,
    pub _permit: Option<MuxBudgetPermit>,
}

pub(crate) async fn wait_any_tx_ready(txs: &[mpsc::Sender<MuxSubMsg>]) {
    if txs.is_empty() {
        std::future::pending::<()>().await;
        return;
    }
    let mut futs: Vec<_> = txs.iter().map(|tx| Box::pin(tx.reserve())).collect();
    std::future::poll_fn(|cx| {
        for fut in &mut futs {
            if std::future::Future::poll(fut.as_mut(), cx).is_ready() {
                return std::task::Poll::Ready(());
            }
        }
        std::task::Poll::Pending
    })
    .await;
}

pub(crate) struct MuxSubMsg {
    pub data: Vec<u8>,
    pub target_override: Option<TargetAddr>,
    pub _permit: MuxBudgetPermit,
}

pub(crate) struct MuxSubHandle {
    pub tx: Option<mpsc::Sender<MuxSubMsg>>,
    pub cancel: CancellationToken,
    pub task: tokio::task::JoinHandle<()>,
    pub is_udp: bool,
    pub half_closed: bool,
}

pub(crate) struct MuxFrame {
    pub sub_id: u16,
    pub status: u8,
    pub option: u8,
    pub has_meta_target: bool,
    pub target: Option<(u8, TargetAddr)>,
    pub data: Option<Vec<u8>>,
}

pub(crate) fn try_pop_mux_frame_at(buf: &[u8], off: &mut usize) -> Option<Result<MuxFrame, ()>> {
    let slice = buf.get(*off..)?;
    if slice.len() < 2 {
        return None;
    }
    let meta_len = u16::from_be_bytes([slice[0], slice[1]]) as usize;
    if !(4..=MUX_META_MAX).contains(&meta_len) {
        return Some(Err(()));
    }
    if slice.len() < 2 + meta_len {
        return None;
    }
    let sub_id = u16::from_be_bytes([slice[2], slice[3]]);
    let status = slice[4];
    let option = slice[5];
    let has_data = (option & MUX_OPT_DATA) != 0;

    let mut total_len = 2 + meta_len;
    let data_len = if has_data {
        if slice.len() < total_len + 2 {
            return None;
        }
        let dlen = u16::from_be_bytes([slice[total_len], slice[total_len + 1]]) as usize;
        if slice.len() < total_len + 2 + dlen {
            return None;
        }
        total_len += 2 + dlen;
        Some(dlen)
    } else {
        None
    };

    let has_meta_target = meta_len > 4;
    let target = if (status == MUX_STATUS_NEW || status == MUX_STATUS_KEEP) && has_meta_target {
        parse_mux_target(&slice[6..2 + meta_len])
    } else {
        None
    };

    let data = data_len.map(|dlen| {
        let start = 2 + meta_len + 2;
        slice[start..start + dlen].to_vec()
    });
    *off += total_len;
    Some(Ok(MuxFrame {
        sub_id,
        status,
        option,
        has_meta_target,
        target,
        data,
    }))
}

#[cfg(test)]
pub(crate) fn try_pop_mux_frame(acc: &mut Vec<u8>) -> Option<Result<MuxFrame, ()>> {
    let mut off = 0usize;
    let res = try_pop_mux_frame_at(acc, &mut off)?;
    if off > 0 {
        acc.drain(..off);
    }
    Some(res)
}

pub(crate) fn compact_mux_acc(acc: &mut Vec<u8>, acc_off: &mut usize) {
    if *acc_off >= acc.len() {
        acc.clear();
        *acc_off = 0;
        if acc.capacity() > MUX_ACC_SHRINK_THRESHOLD {
            acc.shrink_to(MUX_DOWN_BUF);
        }
    } else if *acc_off >= 4096 && *acc_off * 2 >= acc.len() {
        let rem = acc.len() - *acc_off;
        acc.copy_within(*acc_off.., 0);
        acc.truncate(rem);
        *acc_off = 0;
        if rem <= MUX_DOWN_BUF && acc.capacity() > MUX_ACC_SHRINK_THRESHOLD {
            acc.shrink_to(MUX_DOWN_BUF);
        }
    }
}

pub(crate) fn extend_mux_acc_bounded(acc: &mut Vec<u8>, acc_off: &mut usize, src: &[u8]) -> bool {
    if *acc_off >= acc.len() {
        acc.clear();
        *acc_off = 0;
    }
    let unread = acc.len() - *acc_off;
    if unread.saturating_add(src.len()) > MUX_ACC_MAX_BYTES {
        return false;
    }
    if *acc_off > 0 && acc.len().saturating_add(src.len()) > MUX_ACC_MAX_BYTES {
        acc.copy_within(*acc_off.., 0);
        acc.truncate(unread);
        *acc_off = 0;
    }
    acc.extend_from_slice(src);
    true
}

pub(crate) fn parse_mux_target(meta: &[u8]) -> Option<(u8, TargetAddr)> {
    if meta.len() < 4 {
        return None;
    }
    let net = meta[0];
    if net != MUX_NET_TCP && net != MUX_NET_UDP {
        return None;
    }
    let port = u16::from_be_bytes([meta[1], meta[2]]);
    if port == 0 {
        return None;
    }
    let atyp = meta[3];
    let pos = 4;
    let target = match atyp {
        VLESS_ADDR_IPV4 => {
            if meta.len() < pos + 4 {
                return None;
            }
            let ip = Ipv4Addr::new(meta[pos], meta[pos + 1], meta[pos + 2], meta[pos + 3]);
            TargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), port))
        }
        VLESS_ADDR_DOMAIN => {
            if meta.len() < pos + 1 {
                return None;
            }
            let dlen = meta[pos] as usize;
            if dlen == 0 || meta.len() < pos + 1 + dlen {
                return None;
            }
            let host = std::str::from_utf8(&meta[pos + 1..pos + 1 + dlen]).ok()?;
            if host.bytes().any(|b| b <= 0x20 || b == 0x7f) {
                return None;
            }
            TargetAddr::from_host_port(host, port)
        }
        VLESS_ADDR_IPV6 => {
            if meta.len() < pos + 16 {
                return None;
            }
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&meta[pos..pos + 16]);
            TargetAddr::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(oct)), port))
        }
        _ => return None,
    };
    // Optional trailing 8-byte XUDP GlobalID is intentionally accepted and ignored.
    Some((net, target))
}

pub(crate) fn encode_mux_end(sub_id: u16, is_error: bool) -> Vec<u8> {
    vec![
        0x00,
        0x04,
        (sub_id >> 8) as u8,
        (sub_id & 0xff) as u8,
        MUX_STATUS_END,
        if is_error { MUX_OPT_ERROR } else { 0x00 },
    ]
}

pub(crate) fn encode_mux_keep_tcp(sub_id: u16, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + data.len());
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&sub_id.to_be_bytes());
    out.push(MUX_STATUS_KEEP);
    out.push(MUX_OPT_DATA);
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

pub(crate) fn encode_mux_keep_udp(sub_id: u16, target: &TargetAddr, data: &[u8]) -> Vec<u8> {
    // Format address metadata on the stack (max 1 + 2 + 1 + 1 + 255 = 260 B) to avoid
    // a second per-datagram heap allocation on the UDP reply hot path.
    let mut addr_meta = [0u8; 260];
    addr_meta[0] = MUX_NET_UDP;
    addr_meta[1..3].copy_from_slice(&target.port().to_be_bytes());
    let addr_len = match target {
        TargetAddr::Ip(SocketAddr::V4(v4)) => {
            addr_meta[3] = VLESS_ADDR_IPV4;
            addr_meta[4..8].copy_from_slice(&v4.ip().octets());
            8
        }
        TargetAddr::Ip(SocketAddr::V6(v6)) => {
            addr_meta[3] = VLESS_ADDR_IPV6;
            addr_meta[4..20].copy_from_slice(&v6.ip().octets());
            20
        }
        TargetAddr::Domain(host, _) => {
            addr_meta[3] = VLESS_ADDR_DOMAIN;
            let b = host.as_bytes();
            let n = b.len().min(255);
            addr_meta[4] = n as u8;
            addr_meta[5..5 + n].copy_from_slice(&b[..n]);
            5 + n
        }
    };
    let meta_len = (4 + addr_len) as u16;
    let mut out = Vec::with_capacity(2 + meta_len as usize + 2 + data.len());
    out.extend_from_slice(&meta_len.to_be_bytes());
    out.extend_from_slice(&sub_id.to_be_bytes());
    out.push(MUX_STATUS_KEEP);
    out.push(MUX_OPT_DATA);
    out.extend_from_slice(&addr_meta[..addr_len]);
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

pub(crate) async fn send_mux_down_data(
    down_tx: &mpsc::Sender<MuxDownFrame>,
    down_budget: &Arc<MuxByteBudget>,
    data: Vec<u8>,
    write_timeout: Duration,
    stop: &CancellationToken,
) -> bool {
    let deadline = TokioInstant::now() + write_timeout;
    let Some(permit) = down_budget.acquire_until(data.len(), deadline, stop).await else {
        return false;
    };
    let frame = MuxDownFrame {
        data,
        _permit: Some(permit),
    };
    tokio::select! {
        biased;
        _ = stop.cancelled() => false,
        res = timeout_at(deadline, down_tx.send(frame)) => matches!(res, Ok(Ok(()))),
    }
}

pub(crate) async fn send_mux_down_ctrl(
    down_tx: &mpsc::Sender<MuxDownFrame>,
    data: Vec<u8>,
    write_timeout: Duration,
    stop: &CancellationToken,
) -> bool {
    let frame = MuxDownFrame {
        data,
        _permit: None,
    };
    tokio::select! {
        biased;
        _ = stop.cancelled() => false,
        res = timeout(write_timeout, down_tx.send(frame)) => matches!(res, Ok(Ok(()))),
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_mux_subsession(
    sub_id: u16,
    is_udp: bool,
    target: TargetAddr,
    initial_tcp_payload: Option<Vec<u8>>,
    policy_store: Arc<MuxPolicyStore>,
    outbound: Arc<dyn Outbound>,
    mut rx: mpsc::Receiver<MuxSubMsg>,
    down_tx: mpsc::Sender<MuxDownFrame>,
    down_budget: Arc<MuxByteBudget>,
    timeouts: MuxTimeouts,
    stop: CancellationToken,
) {
    let mut policy = policy_store.snapshot();
    if is_udp && policy.reject_udp_443 && target.port() == 443 {
        let _ = send_mux_down_ctrl(
            &down_tx,
            encode_mux_end(sub_id, true),
            timeouts.write,
            &stop,
        )
        .await;
        return;
    }
    let mut deferred_tcp_msg: Option<MuxSubMsg> = None;
    let mut deferred_up_closed = false;
    if !is_udp
        && initial_tcp_payload.is_none()
        && crate::util::should_defer_dial_for_sniff(&target, &policy.resolve_opts)
    {
        let sniff_res = tokio::select! {
            biased;
            _ = stop.cancelled() => return,
            r = timeout(crate::util::SNIFF_DEFER_TIMEOUT, rx.recv()) => r,
        };
        match sniff_res {
            Ok(Some(msg)) => deferred_tcp_msg = Some(msg),
            Ok(None) => deferred_up_closed = true,
            Err(_) => {}
        }
        if policy_store.version() != policy.version {
            policy = policy_store.snapshot();
        }
    }
    let deadline = TokioInstant::now() + timeouts.dial;
    let sniff_slice = (!is_udp)
        .then_some(
            initial_tcp_payload
                .as_deref()
                .or_else(|| deferred_tcp_msg.as_ref().map(|m| m.data.as_slice())),
        )
        .flatten();
    let targets = match tokio::select! {
        biased;
        _ = stop.cancelled() => return,
        r = timeout_at(
            deadline,
            resolve_and_check_targets_with_options(
                &target,
                sniff_slice,
                policy.acl,
                policy.skip_dns_acl,
                &policy.resolve_opts,
            ),
        ) => r,
    } {
        Ok(Ok(t)) => t,
        _ => {
            let _ = send_mux_down_ctrl(
                &down_tx,
                encode_mux_end(sub_id, true),
                timeouts.write,
                &stop,
            )
            .await;
            return;
        }
    };
    drop(initial_tcp_payload);

    if is_udp {
        const MAX_UDP_OVERRIDE_CACHE: usize = 64;
        // Pin multiplexing capability around `dial_udp_targets` (TOCTOU-safe for dynamic outbounds).
        let can_mux_before = outbound.udp_multiplexes_targets();
        let Some((pkt_stream, mut resolved)) =
            dial_udp_targets(outbound.as_ref(), &targets, deadline, &stop).await
        else {
            let _ = send_mux_down_ctrl(
                &down_tx,
                encode_mux_end(sub_id, true),
                timeouts.write,
                &stop,
            )
            .await;
            return;
        };
        let can_multiplex_targets = can_mux_before && outbound.udp_multiplexes_targets();
        let mut buf = vec![0u8; MUX_UDP_RECV_BUF];
        let mut up_closed = false;
        let mut down_failed = false;
        let mut multi_target = false;
        let mut default_policy_version = policy.version;
        let mut default_target_allowed = true;
        let mut override_cache: HashMap<TargetAddr, TargetAddr> = HashMap::new();
        let mut dns_reply_orig: VecDeque<(u16, SocketAddr, TargetAddr)> = VecDeque::new();
        let mut last_dns_orig: Option<(SocketAddr, TargetAddr)> = None;
        let resolved_is_v6 = matches!(resolved, TargetAddr::Ip(SocketAddr::V6(_)));
        let idle = IdleTracker::new();
        idle.touch();
        loop {
            if stop.is_cancelled() {
                break;
            }
            let timeout_dur = if up_closed {
                timeouts.udp_half_close_grace
            } else {
                timeouts.udp_idle
            };
            let Some(rem) = idle.remaining(timeout_dur) else {
                break;
            };
            tokio::select! {
                _ = stop.cancelled() => break,
                _ = tokio::time::sleep(rem) => break,
                maybe_pkt = rx.recv(), if !up_closed => match maybe_pkt {
                    Some(msg) => {
                        idle.touch();
                        if policy_store.version() != policy.version {
                            override_cache.clear();
                            policy = policy_store.snapshot();
                        }
                        let (send_dst, is_override, orig_for_dns) = if let Some(ov_dst) =
                            msg.target_override
                            && ov_dst != target
                        {
                            if !can_multiplex_targets
                                || (policy.reject_udp_443 && ov_dst.port() == 443)
                            {
                                continue;
                            }
                            if let Some(cached) = override_cache.get(&ov_dst) {
                                (cached.clone(), true, ov_dst)
                            } else {
                                let ov_deadline = TokioInstant::now() + timeouts.dial;
                                let resolved_list = match tokio::select! {
                                    biased;
                                    _ = stop.cancelled() => break,
                                    r = timeout_at(
                                        ov_deadline,
                                        resolve_and_check_targets_with_options(
                                            &ov_dst,
                                            None,
                                            policy.acl,
                                            policy.skip_dns_acl,
                                            &policy.resolve_opts,
                                        ),
                                    ) => r,
                                } {
                                    Ok(Ok(list)) if !list.is_empty() => list,
                                    _ => continue,
                                };
                                let chosen = resolved_list
                                    .iter()
                                    .find(|t| match t {
                                        TargetAddr::Ip(SocketAddr::V6(_)) => resolved_is_v6,
                                        TargetAddr::Ip(SocketAddr::V4(_)) => !resolved_is_v6,
                                        TargetAddr::Domain(_, _) => true,
                                    })
                                    .cloned()
                                    .unwrap_or_else(|| resolved_list[0].clone());
                                if override_cache.len() >= MAX_UDP_OVERRIDE_CACHE {
                                    override_cache.clear();
                                }
                                override_cache.insert(ov_dst.clone(), chosen.clone());
                                (chosen, true, ov_dst)
                            }
                        } else {
                            if default_policy_version != policy.version {
                                if policy.reject_udp_443 && target.port() == 443 {
                                    default_target_allowed = false;
                                    default_policy_version = policy.version;
                                    continue;
                                }
                                let ov_deadline = TokioInstant::now() + timeouts.dial;
                                let resolved_list = match tokio::select! {
                                    biased;
                                    _ = stop.cancelled() => break,
                                    r = timeout_at(
                                        ov_deadline,
                                        resolve_and_check_targets_with_options(
                                            &target,
                                            None,
                                            policy.acl,
                                            policy.skip_dns_acl,
                                            &policy.resolve_opts,
                                        ),
                                    ) => r,
                                } {
                                    Ok(Ok(list)) if !list.is_empty() => list,
                                    Ok(Err(ResolveAclError::Blocked)) => {
                                        default_target_allowed = false;
                                        default_policy_version = policy.version;
                                        continue;
                                    }
                                    _ => continue,
                                };
                                let next_resolved = select_udp_revalidated_target(
                                    &resolved_list,
                                    &resolved,
                                    resolved_is_v6,
                                );
                                if !can_multiplex_targets && next_resolved != resolved {
                                    break;
                                }
                                resolved = next_resolved;
                                default_target_allowed = true;
                                default_policy_version = policy.version;
                            } else if !default_target_allowed {
                                continue;
                            }
                            (resolved.clone(), false, target.clone())
                        };
                        match cancel_or_timeout(
                            timeouts.write,
                            &stop,
                            pkt_stream.send_to(&msg.data, &send_dst),
                        )
                        .await
                        {
                            Some(Ok(_)) => {
                                if let Some(dns_sa) = policy.resolve_opts.dns_forward_port53
                                    && send_dst == TargetAddr::Ip(dns_sa)
                                    && orig_for_dns != send_dst
                                {
                                    if msg.data.len() >= 2 {
                                        let txid = u16::from_be_bytes([msg.data[0], msg.data[1]]);
                                        if dns_reply_orig.len() >= 32 {
                                            dns_reply_orig.pop_front();
                                        }
                                        dns_reply_orig.push_back((
                                            txid,
                                            dns_sa,
                                            orig_for_dns.clone(),
                                        ));
                                    }
                                    last_dns_orig = Some((dns_sa, orig_for_dns));
                                }
                                if is_override {
                                    multi_target = true;
                                }
                            }
                            Some(Err(e))
                                if is_override
                                    && matches!(
                                        e.kind(),
                                        io::ErrorKind::AddrNotAvailable
                                            | io::ErrorKind::InvalidInput
                                            | io::ErrorKind::NetworkUnreachable
                                            | io::ErrorKind::HostUnreachable
                                            | io::ErrorKind::PermissionDenied
                                    ) =>
                            {
                                // Drop only the incompatible/unroutable override datagram so one
                                // bad target (e.g. IPv6 on an IPv4-only host) never tears down the
                                // shared multiplexed XUDP sub-session.
                                continue;
                            }
                            _ => break,
                        }
                    }
                    None => {
                        up_closed = true;
                        idle.touch();
                    }
                },
                r = pkt_stream.recv_from(&mut buf) => match r {
                    Ok((n, src)) if n > 0 && n <= u16::MAX as usize => {
                        idle.touch();
                        let translated_src = if multi_target
                            && let TargetAddr::Ip(src_sa) = src
                        {
                            let by_txid = if n >= 2 {
                                let txid = u16::from_be_bytes([buf[0], buf[1]]);
                                dns_reply_orig
                                    .iter()
                                    .rposition(|(id, fwd_sa, _)| *id == txid && *fwd_sa == src_sa)
                                    .and_then(|idx| dns_reply_orig.remove(idx))
                                    .map(|(_, _, orig)| orig)
                            } else {
                                None
                            };
                            by_txid.or_else(|| {
                                last_dns_orig
                                    .as_ref()
                                    .filter(|(fwd_sa, _)| *fwd_sa == src_sa)
                                    .map(|(_, orig)| orig.clone())
                            })
                        } else {
                            None
                        };
                        let reply_target = if multi_target {
                            translated_src.as_ref().unwrap_or(&src)
                        } else {
                            &target
                        };
                        let frame = encode_mux_keep_udp(sub_id, reply_target, &buf[..n]);
                        if !send_mux_down_data(&down_tx, &down_budget, frame, timeouts.write, &stop)
                            .await
                        {
                            down_failed = true;
                            break;
                        }
                    }
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
        }
        if down_failed {
            let _ = down_tx.try_send(MuxDownFrame {
                data: encode_mux_end(sub_id, true),
                _permit: None,
            });
        } else {
            let _ = send_mux_down_ctrl(
                &down_tx,
                encode_mux_end(sub_id, false),
                timeouts.write,
                &stop,
            )
            .await;
        }
        return;
    }

    drop(policy);
    drop(policy_store);
    let Some(upstream) = dial_tcp_targets(outbound.as_ref(), &targets, deadline, &stop).await
    else {
        let _ = send_mux_down_ctrl(
            &down_tx,
            encode_mux_end(sub_id, true),
            timeouts.write,
            &stop,
        )
        .await;
        return;
    };
    let (mut rd, mut wr) = tokio::io::split(upstream);
    let idle = Arc::new(IdleTracker::new());
    idle.touch();
    let idle_mode = Arc::new(AtomicU8::new(if deferred_up_closed {
        RELAY_IDLE_HALF_CLOSED
    } else {
        RELAY_IDLE_ACTIVE
    }));
    let idle_notify = Arc::new(Notify::new());
    let sub_cancel = stop.child_token();
    let ended_err = Arc::new(AtomicBool::new(false));
    let down_failed = Arc::new(AtomicBool::new(false));

    if let Some(msg) = deferred_tcp_msg
        && !msg.data.is_empty()
        && !matches!(
            cancel_or_timeout(timeouts.write, &stop, async {
                wr.write_all(&msg.data).await?;
                wr.flush().await
            })
            .await,
            Some(Ok(()))
        )
    {
        let _ = send_mux_down_ctrl(
            &down_tx,
            encode_mux_end(sub_id, true),
            timeouts.write,
            &stop,
        )
        .await;
        return;
    }
    if deferred_up_closed {
        let _ = cancel_or_timeout(timeouts.close, &stop, wr.shutdown()).await;
    }

    let sub_c2u = {
        let idle = Arc::clone(&idle);
        let idle_mode = Arc::clone(&idle_mode);
        let idle_notify = Arc::clone(&idle_notify);
        let cancel = sub_cancel.clone();
        let ended_err = Arc::clone(&ended_err);
        async move {
            if deferred_up_closed {
                return;
            }
            loop {
                let maybe_chunk = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    r = rx.recv() => r,
                };
                match maybe_chunk {
                    Some(msg) => {
                        idle.touch();
                        if !matches!(
                            cancel_or_timeout(timeouts.write, &cancel, async {
                                wr.write_all(&msg.data).await?;
                                wr.flush().await
                            })
                            .await,
                            Some(Ok(()))
                        ) {
                            ended_err.store(true, Ordering::Release);
                            cancel.cancel();
                            break;
                        }
                        drop(msg);
                    }
                    None => {
                        idle.touch();
                        let _ = cancel_or_timeout(timeouts.close, &cancel, wr.shutdown()).await;
                        idle_mode.store(RELAY_IDLE_HALF_CLOSED, Ordering::Release);
                        idle_notify.notify_waiters();
                        break;
                    }
                }
            }
        }
    };

    let sub_u2c = {
        let idle = Arc::clone(&idle);
        let cancel = sub_cancel.clone();
        let down_tx = down_tx.clone();
        let down_budget = Arc::clone(&down_budget);
        let ended_err = Arc::clone(&ended_err);
        let down_failed = Arc::clone(&down_failed);
        async move {
            let mut buf = vec![0u8; MUX_DOWN_BUF];
            loop {
                let r = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    r = rd.read(&mut buf) => r,
                };
                match r {
                    Ok(0) => {
                        cancel.cancel();
                        break;
                    }
                    Ok(n) => {
                        idle.touch();
                        if !send_mux_down_data(
                            &down_tx,
                            &down_budget,
                            encode_mux_keep_tcp(sub_id, &buf[..n]),
                            timeouts.write,
                            &cancel,
                        )
                        .await
                        {
                            if !cancel.is_cancelled() {
                                down_failed.store(true, Ordering::Release);
                            }
                            ended_err.store(true, Ordering::Release);
                            cancel.cancel();
                            break;
                        }
                    }
                    Err(_) => {
                        ended_err.store(true, Ordering::Release);
                        cancel.cancel();
                        break;
                    }
                }
            }
        }
    };

    let watchdog_stop = sub_cancel.child_token();
    let watchdog = async {
        wait_relay_idle_with_timeouts(&idle, &idle_mode, &idle_notify, timeouts, &watchdog_stop)
            .await;
        if !watchdog_stop.is_cancelled() {
            sub_cancel.cancel();
        }
    };
    let relay = async {
        tokio::join!(sub_c2u, sub_u2c);
        watchdog_stop.cancel();
    };
    tokio::join!(relay, watchdog);

    if down_failed.load(Ordering::Acquire) {
        let _ = down_tx.try_send(MuxDownFrame {
            data: encode_mux_end(sub_id, true),
            _permit: None,
        });
    } else {
        let _ = send_mux_down_ctrl(
            &down_tx,
            encode_mux_end(sub_id, ended_err.load(Ordering::Acquire)),
            timeouts.write,
            &stop,
        )
        .await;
    }
}

/// Full-duplex VLESS Mux.Cool / XUDP (`0x03`) relay over XHTTP chunked HTTP/1.1 streams
/// (`stream-one` and `packet-up`). Assumes HTTP 200 headers and VLESS `[0x00, 0x00]` header
/// have already been written to `client_wr`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_xhttp_mux<U, W>(
    initial_payload: Vec<u8>,
    mut uplink: U,
    client_wr: &mut W,
    policy_store: Arc<MuxPolicyStore>,
    outbound: Arc<dyn Outbound>,
    lease: &ClientLease,
    timeouts: MuxTimeouts,
    stop: CancellationToken,
) where
    U: MuxUplinkSource,
    W: AsyncWrite + Unpin,
{
    let uplink_budget = Arc::new(MuxByteBudget::new(MUX_MAX_UPLINK_QUEUED_BYTES));
    let downlink_budget = Arc::new(MuxByteBudget::new(MUX_MAX_DOWNLINK_QUEUED_BYTES));
    let (down_tx, mut down_rx) = mpsc::channel::<MuxDownFrame>(MUX_DOWN_CHAN_CAP);
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<Vec<u8>>(MUX_LOCAL_CTRL_CAP);
    let idle = Arc::new(IdleTracker::new());
    idle.touch();
    let idle_mode = Arc::new(AtomicU8::new(RELAY_IDLE_ACTIVE));
    let idle_notify = Arc::new(Notify::new());
    let relay_cancel = stop.child_token();
    let aborted_on_err = Arc::new(AtomicBool::new(false));

    let mux_reader = {
        let idle = Arc::clone(&idle);
        let idle_mode = Arc::clone(&idle_mode);
        let idle_notify = Arc::clone(&idle_notify);
        let cancel = relay_cancel.clone();
        let uplink_budget = Arc::clone(&uplink_budget);
        let downlink_budget = Arc::clone(&downlink_budget);
        let aborted_on_err = Arc::clone(&aborted_on_err);
        async move {
            let mut acc: Vec<u8> = Vec::with_capacity(initial_payload.len().min(MUX_ACC_FEED_STEP));
            let mut acc_off: usize = 0;
            let mut need_more_acc = true;
            let mut pending_in: Vec<u8> = initial_payload;
            let mut pending_in_off: usize = 0;
            let mut local_ctrl: VecDeque<Vec<u8>> = VecDeque::new();
            let mut subs: HashMap<u16, MuxSubHandle> = HashMap::new();
            let mut uplink_eof = false;
            let mut backlog: HashMap<u16, VecDeque<Vec<u8>>> = HashMap::new();
            let mut backlog_end: HashSet<u16> = HashSet::new();

            loop {
                subs.retain(|_, s| !s.task.is_finished());

                let mut blocked_txs: Vec<mpsc::Sender<MuxSubMsg>> = Vec::new();
                let mut blocked_need_budget: Option<usize> = None;
                backlog.retain(|sid, q| {
                    let Some(tx) = subs
                        .get(sid)
                        .filter(|s| !s.is_udp)
                        .and_then(|s| s.tx.as_ref())
                        .filter(|tx| !tx.is_closed())
                    else {
                        return false;
                    };
                    while let Some(chunk) = q.pop_front() {
                        let Some(permit) = uplink_budget.try_acquire(chunk.len()) else {
                            blocked_need_budget = Some(
                                blocked_need_budget.map_or(chunk.len(), |cur| cur.min(chunk.len())),
                            );
                            q.push_front(chunk);
                            return true;
                        };
                        let dlen = chunk.len() as u64;
                        match tx.try_send(MuxSubMsg {
                            data: chunk,
                            target_override: None,
                            _permit: permit,
                        }) {
                            Ok(()) => {
                                idle.touch();
                                lease.record_activity(dlen, 0);
                            }
                            Err(mpsc::error::TrySendError::Full(m)) => {
                                blocked_txs.push(tx.clone());
                                q.push_front(m.data);
                                return true;
                            }
                            Err(mpsc::error::TrySendError::Closed(_)) => return false,
                        }
                    }
                    false
                });
                backlog_end.retain(|sid| {
                    if backlog.contains_key(sid) {
                        return true;
                    }
                    if let Some(sub) = subs.get_mut(sid)
                        && sub.half_closed
                        && !sub.is_udp
                    {
                        sub.tx = None;
                    }
                    false
                });
                let blocked = !backlog.is_empty();

                // Feed `pending_in` into `acc` in bounded 16 KiB slices only when `acc` has been
                // drained of complete frames (`need_more_acc`), preventing `paused_for_ctrl` loops
                // from inflating `acc` to 256 KiB or overshooting `uplink_budget` in `backlog`.
                if !blocked && need_more_acc && pending_in_off < pending_in.len() {
                    if acc_off >= acc.len() {
                        acc.clear();
                        acc_off = 0;
                    }
                    let unread = acc.len() - acc_off;
                    let space = MUX_ACC_MAX_BYTES.saturating_sub(unread);
                    let take = space
                        .min(MUX_ACC_FEED_STEP)
                        .min(pending_in.len() - pending_in_off);
                    if take > 0 {
                        if acc_off > 0 && acc.len().saturating_add(take) > MUX_ACC_MAX_BYTES {
                            acc.copy_within(acc_off.., 0);
                            acc.truncate(unread);
                            acc_off = 0;
                        }
                        acc.extend_from_slice(&pending_in[pending_in_off..pending_in_off + take]);
                        pending_in_off += take;
                    }
                    if pending_in_off >= pending_in.len() {
                        pending_in.clear();
                        pending_in.shrink_to_fit();
                        pending_in_off = 0;
                    }
                }

                let mut parse_err = false;
                let mut pending_tcp_data: HashMap<u16, Vec<Vec<u8>>> = HashMap::new();
                let mut pending_tcp_end: HashSet<u16> = HashSet::new();
                let mut paused_for_ctrl = false;

                let push_tcp_coalesced =
                    |map: &mut HashMap<u16, Vec<Vec<u8>>>, sid: u16, data: Vec<u8>| {
                        let chunks = map.entry(sid).or_default();
                        if data.len() <= MUX_TCP_COALESCE_SIZE
                            && chunks
                                .last()
                                .is_none_or(|last| last.len() >= MUX_TCP_COALESCE_SIZE)
                        {
                            chunks.push(data);
                        } else {
                            let mut rem = data.as_slice();
                            if let Some(last) = chunks.last_mut()
                                && last.len() < MUX_TCP_COALESCE_SIZE
                            {
                                let take = (MUX_TCP_COALESCE_SIZE - last.len()).min(rem.len());
                                last.extend_from_slice(&rem[..take]);
                                rem = &rem[take..];
                            }
                            while !rem.is_empty() {
                                let take = MUX_TCP_COALESCE_SIZE.min(rem.len());
                                chunks.push(rem[..take].to_vec());
                                rem = &rem[take..];
                            }
                        }
                    };

                while !blocked && let Some(res) = try_pop_mux_frame_at(&acc, &mut acc_off) {
                    let Ok(mut frame) = res else {
                        parse_err = true;
                        break;
                    };
                    idle.touch();
                    match frame.status {
                        MUX_STATUS_KEEPALIVE => {}
                        MUX_STATUS_NEW => {
                            let Some((net, target)) = frame.target else {
                                local_ctrl.push_back(encode_mux_end(frame.sub_id, true));
                                if local_ctrl.len() >= MUX_LOCAL_CTRL_CAP {
                                    paused_for_ctrl = true;
                                    break;
                                }
                                continue;
                            };
                            let is_udp = net == MUX_NET_UDP;
                            if subs.len() >= MUX_MAX_SUBS
                                || subs
                                    .get(&frame.sub_id)
                                    .is_some_and(|s| s.task.is_finished())
                                || (is_udp
                                    && subs.values().filter(|s| s.is_udp).count()
                                        >= MUX_MAX_UDP_SUBS)
                            {
                                subs.retain(|sid, s| {
                                    let alive = !s.task.is_finished();
                                    if !alive {
                                        pending_tcp_data.remove(sid);
                                        pending_tcp_end.remove(sid);
                                    }
                                    alive
                                });
                            }
                            let udp_count = subs.values().filter(|s| s.is_udp).count();
                            if subs.contains_key(&frame.sub_id)
                                || subs.len() >= MUX_MAX_SUBS
                                || (is_udp && udp_count >= MUX_MAX_UDP_SUBS)
                                || (is_udp && target.port() == 443 && policy_store.reject_udp_443())
                            {
                                local_ctrl.push_back(encode_mux_end(frame.sub_id, true));
                                if local_ctrl.len() >= MUX_LOCAL_CTRL_CAP {
                                    paused_for_ctrl = true;
                                    break;
                                }
                                continue;
                            }
                            let initial_udp_msg = if is_udp {
                                if let Some(data) = frame.data.take()
                                    && !data.is_empty()
                                {
                                    let Some(permit) = uplink_budget.try_acquire(data.len()) else {
                                        local_ctrl.push_back(encode_mux_end(frame.sub_id, true));
                                        if local_ctrl.len() >= MUX_LOCAL_CTRL_CAP {
                                            paused_for_ctrl = true;
                                            break;
                                        }
                                        continue;
                                    };
                                    Some((data, permit))
                                } else {
                                    None
                                }
                            } else {
                                None
                            };

                            pending_tcp_data.remove(&frame.sub_id);
                            pending_tcp_end.remove(&frame.sub_id);
                            let (sub_tx, sub_rx) = mpsc::channel::<MuxSubMsg>(MUX_SUB_CHAN_CAP);
                            let sub_cancel = cancel.child_token();
                            let outbound = Arc::clone(&outbound);
                            let sub_policy_store = Arc::clone(&policy_store);
                            let dtx = down_tx.clone();
                            let dbudget = Arc::clone(&downlink_budget);
                            let sid = frame.sub_id;
                            let sub_stop = sub_cancel.clone();
                            let initial_sniff_data = if !is_udp {
                                frame
                                    .data
                                    .as_ref()
                                    .filter(|d| !d.is_empty())
                                    .map(|d| d[..d.len().min(MUX_MAX_SNIFF_BYTES)].to_vec())
                            } else {
                                None
                            };
                            if let Some((data, permit)) = initial_udp_msg {
                                let dlen = data.len() as u64;
                                if sub_tx
                                    .try_send(MuxSubMsg {
                                        data,
                                        target_override: None,
                                        _permit: permit,
                                    })
                                    .is_ok()
                                {
                                    lease.record_activity(dlen, 0);
                                }
                            } else if !is_udp
                                && let Some(data) = frame.data
                                && !data.is_empty()
                            {
                                push_tcp_coalesced(&mut pending_tcp_data, sid, data);
                            }
                            let handle = tokio::spawn(async move {
                                run_mux_subsession(
                                    sid,
                                    is_udp,
                                    target,
                                    initial_sniff_data,
                                    sub_policy_store,
                                    outbound,
                                    sub_rx,
                                    dtx,
                                    dbudget,
                                    timeouts,
                                    sub_stop,
                                )
                                .await;
                            });
                            subs.insert(
                                frame.sub_id,
                                MuxSubHandle {
                                    tx: Some(sub_tx),
                                    cancel: sub_cancel,
                                    task: handle,
                                    is_udp,
                                    half_closed: false,
                                },
                            );
                        }
                        MUX_STATUS_KEEP => {
                            if let Some(data) = frame.data
                                && !data.is_empty()
                            {
                                let mut overflowed = false;
                                if let Some(sub) = subs.get(&frame.sub_id)
                                    && !sub.half_closed
                                    && let Some(ref tx) = sub.tx
                                {
                                    if sub.is_udp {
                                        let target_override = if frame.has_meta_target {
                                            match frame.target {
                                                Some((MUX_NET_UDP, dst))
                                                    if dst.port() != 443
                                                        || !policy_store.reject_udp_443() =>
                                                {
                                                    Some(dst)
                                                }
                                                _ => continue,
                                            }
                                        } else {
                                            None
                                        };
                                        if let Some(permit) = uplink_budget.try_acquire(data.len())
                                        {
                                            let dlen = data.len() as u64;
                                            match tx.try_send(MuxSubMsg {
                                                data,
                                                target_override,
                                                _permit: permit,
                                            }) {
                                                Ok(()) => lease.record_activity(dlen, 0),
                                                Err(mpsc::error::TrySendError::Full(_)) => {
                                                    overflowed = true;
                                                }
                                                Err(mpsc::error::TrySendError::Closed(_)) => {}
                                            }
                                        } else {
                                            overflowed = true;
                                        }
                                    } else {
                                        push_tcp_coalesced(
                                            &mut pending_tcp_data,
                                            frame.sub_id,
                                            data,
                                        );
                                    }
                                }
                                if overflowed && let Some(sub) = subs.remove(&frame.sub_id) {
                                    sub.cancel.cancel();
                                    sub.task.abort();
                                    local_ctrl.push_back(encode_mux_end(frame.sub_id, true));
                                    if local_ctrl.len() >= MUX_LOCAL_CTRL_CAP {
                                        paused_for_ctrl = true;
                                        break;
                                    }
                                }
                            }
                        }
                        MUX_STATUS_END => {
                            if (frame.option & MUX_OPT_ERROR) != 0 {
                                pending_tcp_data.remove(&frame.sub_id);
                                pending_tcp_end.remove(&frame.sub_id);
                                if let Some(sub) = subs.remove(&frame.sub_id) {
                                    sub.cancel.cancel();
                                    sub.task.abort();
                                }
                            } else if let Some(sub) = subs.get_mut(&frame.sub_id) {
                                let mut overflowed = false;
                                if !sub.half_closed
                                    && let Some(ref tx) = sub.tx
                                    && let Some(data) = frame.data
                                    && !data.is_empty()
                                {
                                    if sub.is_udp {
                                        if let Some(permit) = uplink_budget.try_acquire(data.len())
                                        {
                                            let dlen = data.len() as u64;
                                            match tx.try_send(MuxSubMsg {
                                                data,
                                                target_override: None,
                                                _permit: permit,
                                            }) {
                                                Ok(()) => lease.record_activity(dlen, 0),
                                                Err(mpsc::error::TrySendError::Full(_)) => {
                                                    overflowed = true;
                                                }
                                                Err(mpsc::error::TrySendError::Closed(_)) => {}
                                            }
                                        } else {
                                            overflowed = true;
                                        }
                                    } else {
                                        push_tcp_coalesced(
                                            &mut pending_tcp_data,
                                            frame.sub_id,
                                            data,
                                        );
                                    }
                                }
                                sub.half_closed = true;
                                if sub.is_udp {
                                    sub.tx = None;
                                } else {
                                    pending_tcp_end.insert(frame.sub_id);
                                }
                                if overflowed && let Some(sub) = subs.remove(&frame.sub_id) {
                                    pending_tcp_end.remove(&frame.sub_id);
                                    sub.cancel.cancel();
                                    sub.task.abort();
                                    local_ctrl.push_back(encode_mux_end(frame.sub_id, true));
                                    if local_ctrl.len() >= MUX_LOCAL_CTRL_CAP {
                                        paused_for_ctrl = true;
                                        break;
                                    }
                                }
                            }
                        }
                        _ => {
                            parse_err = true;
                            break;
                        }
                    }
                }
                if !blocked {
                    need_more_acc = !paused_for_ctrl;
                }
                compact_mux_acc(&mut acc, &mut acc_off);

                for (sid, chunks) in pending_tcp_data {
                    if let Some(sub) = subs.get(&sid)
                        && !sub.is_udp
                        && let Some(ref tx) = sub.tx
                        && !tx.is_closed()
                    {
                        let mut chunks = VecDeque::from(chunks);
                        while let Some(chunk) = chunks.pop_front() {
                            let Some(permit) = uplink_budget.try_acquire(chunk.len()) else {
                                blocked_need_budget = Some(
                                    blocked_need_budget
                                        .map_or(chunk.len(), |cur| cur.min(chunk.len())),
                                );
                                chunks.push_front(chunk);
                                backlog.insert(sid, chunks);
                                break;
                            };
                            let dlen = chunk.len() as u64;
                            match tx.try_send(MuxSubMsg {
                                data: chunk,
                                target_override: None,
                                _permit: permit,
                            }) {
                                Ok(()) => {
                                    idle.touch();
                                    lease.record_activity(dlen, 0);
                                }
                                Err(mpsc::error::TrySendError::Full(m)) => {
                                    blocked_txs.push(tx.clone());
                                    chunks.push_front(m.data);
                                    backlog.insert(sid, chunks);
                                    break;
                                }
                                Err(mpsc::error::TrySendError::Closed(_)) => break,
                            }
                        }
                    }
                }
                for sid in pending_tcp_end {
                    if backlog.contains_key(&sid) {
                        backlog_end.insert(sid);
                        continue;
                    }
                    if let Some(sub) = subs.get_mut(&sid)
                        && sub.half_closed
                        && !sub.is_udp
                    {
                        sub.tx = None;
                    }
                }

                let mut write_failed = false;
                while let Some(pkt) = local_ctrl.pop_front() {
                    idle.touch();
                    let sent = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => false,
                        r = timeout(timeouts.write, ctrl_tx.send(pkt)) => matches!(r, Ok(Ok(()))),
                    };
                    if !sent {
                        write_failed = true;
                        break;
                    }
                }
                if write_failed || parse_err {
                    aborted_on_err.store(true, Ordering::Release);
                    cancel.cancel();
                    break;
                }
                if paused_for_ctrl {
                    continue;
                }
                if !backlog.is_empty() {
                    tokio::select! {
                        biased;
                        _ = cancel.cancelled() => break,
                        _ = wait_any_tx_ready(&blocked_txs), if !blocked_txs.is_empty() => {}
                        _ = async {
                            if let Some(need) = blocked_need_budget {
                                uplink_budget.wait_for_space(need, &cancel).await;
                            }
                        }, if blocked_need_budget.is_some() => {}
                    }
                    continue;
                }
                let acc_unread = acc.len().saturating_sub(acc_off);
                if acc_unread >= MUX_ACC_MAX_BYTES {
                    aborted_on_err.store(true, Ordering::Release);
                    cancel.cancel();
                    break;
                }
                if pending_in_off < pending_in.len() {
                    continue;
                }
                if uplink_eof {
                    for sub in subs.values_mut() {
                        sub.tx = None;
                    }
                    break;
                }

                let ev = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    r = uplink.next_chunk() => r,
                };
                match ev {
                    MuxReadEvent::Data(chunk) => {
                        if !chunk.is_empty() {
                            pending_in = chunk;
                            pending_in_off = 0;
                            idle.touch();
                        }
                    }
                    MuxReadEvent::Eof => {
                        uplink_eof = true;
                        idle.touch();
                    }
                    MuxReadEvent::Err => {
                        aborted_on_err.store(true, Ordering::Release);
                        cancel.cancel();
                        break;
                    }
                }
            }

            // Release reader's channel clones so `mux_writer` terminates once all subs finish.
            drop(down_tx);
            drop(ctrl_tx);

            if uplink_eof && !cancel.is_cancelled() {
                subs.retain(|_, s| !s.task.is_finished());
                if !subs.is_empty() {
                    let has_tcp_sub = subs.values().any(|s| !s.is_udp);
                    idle_mode.store(
                        if has_tcp_sub {
                            RELAY_IDLE_HALF_CLOSED
                        } else {
                            RELAY_IDLE_UDP_GRACE
                        },
                        Ordering::Release,
                    );
                    idle_notify.notify_waiters();
                    for sub in subs.values_mut() {
                        tokio::select! {
                            biased;
                            _ = cancel.cancelled() => break,
                            _ = &mut sub.task => {}
                        }
                    }
                }
            }

            for (_, sub) in subs {
                sub.cancel.cancel();
                sub.task.abort();
            }
        }
    };

    let mux_writer = {
        let idle = Arc::clone(&idle);
        let cancel = relay_cancel.clone();
        let stop_close = stop.clone();
        let aborted_on_err = Arc::clone(&aborted_on_err);
        async move {
            let mut ctrl_closed = false;
            let mut down_closed = false;
            let mut write_broken = false;

            while !(ctrl_closed && down_closed) {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    res = ctrl_rx.recv(), if !ctrl_closed => match res {
                        Some(pkt) => {
                            idle.touch();
                            let ok = matches!(
                                cancel_or_timeout(timeouts.write, &cancel, async {
                                    write_http_chunk(client_wr, &pkt).await?;
                                    client_wr.flush().await
                                })
                                .await,
                                Some(Ok(()))
                            );
                            if !ok {
                                write_broken = true;
                                cancel.cancel();
                                break;
                            }
                            lease.record_activity(0, pkt.len() as u64);
                        }
                        None => ctrl_closed = true,
                    },
                    res = down_rx.recv(), if !down_closed => match res {
                        Some(frame) => {
                            idle.touch();
                            let n = frame.data.len() as u64;
                            let ok = matches!(
                                cancel_or_timeout(timeouts.write, &cancel, async {
                                    write_http_chunk(client_wr, &frame.data).await?;
                                    client_wr.flush().await
                                })
                                .await,
                                Some(Ok(()))
                            );
                            if !ok {
                                write_broken = true;
                                cancel.cancel();
                                break;
                            }
                            drop(frame);
                            lease.record_activity(0, n);
                        }
                        None => down_closed = true,
                    },
                }
            }

            if !write_broken
                && !aborted_on_err.load(Ordering::Acquire)
                && !stop_close.is_cancelled()
            {
                let _ = cancel_or_timeout(timeouts.close, &stop_close, async {
                    write_http_chunk_end(client_wr).await?;
                    client_wr.flush().await
                })
                .await;
            }
        }
    };

    let watchdog_stop = relay_cancel.child_token();
    let watchdog = async {
        wait_relay_idle_with_timeouts(&idle, &idle_mode, &idle_notify, timeouts, &watchdog_stop)
            .await;
        if !watchdog_stop.is_cancelled() {
            relay_cancel.cancel();
        }
    };
    let relay = async {
        tokio::join!(mux_reader, mux_writer);
        watchdog_stop.cancel();
    };
    tokio::join!(relay, watchdog);
}

fn select_udp_revalidated_target(
    resolved_list: &[TargetAddr],
    current: &TargetAddr,
    resolved_is_v6: bool,
) -> TargetAddr {
    if resolved_list.contains(current) {
        return current.clone();
    }
    resolved_list
        .iter()
        .find(|t| match t {
            TargetAddr::Ip(SocketAddr::V6(_)) => resolved_is_v6,
            TargetAddr::Ip(SocketAddr::V4(_)) => !resolved_is_v6,
            TargetAddr::Domain(_, _) => true,
        })
        .cloned()
        .unwrap_or_else(|| resolved_list[0].clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mux_policy_store_skips_noop_version_bump_and_preserves_pinned_udp_ip() {
        let acl = DestinationAcl {
            allow_private: false,
            allow_fakeip: false,
        };
        let opts = TargetResolveOptions::default();
        let store = MuxPolicyStore::new(acl, false, opts.clone(), true);
        assert_eq!(store.version(), 0);
        assert!(store.reject_udp_443());

        // Identical policy update must not bump version (avoids flushing XUDP caches on user-list reloads).
        store.update(acl, false, opts.clone(), true);
        assert_eq!(store.version(), 0);

        // Changing any policy field bumps version and updates atomic reject_udp_443.
        store.update(acl, false, opts, false);
        assert_eq!(store.version(), 1);
        assert!(!store.reject_udp_443());
        assert_eq!(store.snapshot().version, 1);

        // Revalidation preserves an already-pinned IP when round-robin DNS rotates order.
        let ip1 = TargetAddr::Ip("1.1.1.1:53".parse().unwrap());
        let ip2 = TargetAddr::Ip("8.8.8.8:53".parse().unwrap());
        let ip3 = TargetAddr::Ip("9.9.9.9:53".parse().unwrap());
        assert_eq!(
            select_udp_revalidated_target(&[ip2.clone(), ip1.clone()], &ip1, false),
            ip1
        );
        // When the pinned IP is no longer in the validated list, select the matching-family replacement.
        assert_eq!(
            select_udp_revalidated_target(&[ip3.clone(), ip2.clone()], &ip1, false),
            ip3
        );
    }
}
