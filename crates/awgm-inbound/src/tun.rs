use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use portable_atomic::AtomicU64;
#[cfg(any(target_os = "linux", test))]
use tokio::sync::mpsc;

use awgm_proto::config::{InboundConfig, TunChannelConfig, TunMuxConfig};
use awgm_proto::{FircEvent, L3Channel, Network, OutboundRef, TargetAddr};
use awgm_router::{MatchContext, RouteAction};

use crate::l3_nat::{L3NatTable, OutboundNatAction};
use crate::relay::{InboundRuntime, normalize_sockaddr};
#[cfg(target_os = "linux")]
use crate::tunloop::Engine;

const MAX_TUN_UDP_FLOWS: usize = 1024;
const MAX_L3_PINNED_FLOWS: usize = 4096;
const MAX_L3_STAGED_PACKETS: usize = 32;
#[cfg(target_os = "linux")]
const TUN_TXQLEN: libc::c_int = 4096;
#[cfg(target_os = "linux")]
const SIOCSIFTXQLEN: libc::c_ulong = 0x8943;

/// Cross-architecture `TUNSETIFF` ioctl constant (`_IOW('T', 202, int)`):
/// MIPS uses `_IOC_WRITE = 0x8000_0000`, while x86_64/aarch64 use `0x4000_0000`.
#[cfg(all(target_os = "linux", any(target_arch = "mips", target_arch = "mips64")))]
const TUNSETIFF: libc::c_ulong = 0x8004_54ca;
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "mips", target_arch = "mips64"))
))]
const TUNSETIFF: libc::c_ulong = 0x4004_54ca;

#[cfg(target_os = "linux")]
const IFF_TUN: libc::c_short = 0x0001;
#[cfg(target_os = "linux")]
const IFF_NO_PI: libc::c_short = 0x1000;
#[cfg(target_os = "linux")]
const IFF_VNET_HDR: libc::c_short = 0x4000;
const VNET_HDR_LEN: usize = 10;

/// Default interface name for `sing-box` `"type": "tun"` inbounds when `interface_name` is omitted.
pub const DEFAULT_TUN_INTERFACE_NAME: &str = "awgm0";

/// Launches a single `sing-box` `"type": "tun"` inbound.
pub async fn run_tun_inbound(cfg: InboundConfig, rt: Arc<InboundRuntime>) -> Result<()> {
    let iface_name = cfg
        .interface_name
        .clone()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_TUN_INTERFACE_NAME.to_string());
    let mtu = cfg.mtu.unwrap_or(1400).clamp(576, 9000) as usize;
    let mut addrs = cfg.address.0.clone();
    if addrs.is_empty() {
        addrs.extend(cfg.inet4_address.0.clone());
        addrs.extend(cfg.inet6_address.0.clone());
    }
    run_tun_loop(
        cfg.tag.clone(),
        iface_name,
        addrs,
        mtu,
        cfg.external_configuration,
        cfg.sniff,
        cfg.sniff_override_destination,
        None,
        rt,
        None,
        None,
    )
    .await
}

pub type FircEventSink = Arc<dyn Fn(&FircEvent) + Send + Sync>;

/// Launches Mode 2 (`awgm-core tun-mux`): multiple TUN channels inside one shared Rust process
/// with optional `fircd`-compatible JSON-line event reporting.
pub async fn run_tun_mux(
    mux: TunMuxConfig,
    rt: Arc<InboundRuntime>,
    emit_firc: Option<FircEventSink>,
) -> Result<Vec<tokio::task::JoinHandle<()>>> {
    let mut handles = Vec::with_capacity(mux.channels.len());
    for ch in mux.channels {
        let rt_c = Arc::clone(&rt);
        let emit_c = emit_firc.clone();
        let h = tokio::spawn(async move {
            if let Err(e) = run_tun_channel(ch.clone(), rt_c, emit_c).await {
                log::error!(
                    "tun-mux channel '{}' ({}) failed: {e:#}",
                    ch.name,
                    ch.interface_name
                );
            }
        });
        handles.push(h);
    }
    Ok(handles)
}

/// Runs a single TUN channel and notifies `ready_tx` once the kernel TUN device has been
/// opened (and `FircEvent::Ready` emitted) or if opening failed.
pub async fn run_tun_channel_with_ready(
    ch: TunChannelConfig,
    rt: Arc<InboundRuntime>,
    emit_firc: Option<FircEventSink>,
    ready_tx: Option<tokio::sync::oneshot::Sender<Result<String>>>,
) -> Result<()> {
    let forced_outbound = if ch.outbound.is_empty() {
        None
    } else {
        Some(ch.outbound.clone())
    };
    run_tun_loop(
        ch.name,
        ch.interface_name,
        ch.address.0,
        ch.mtu.clamp(576, 9000) as usize,
        false,
        true,
        false,
        forced_outbound,
        rt,
        emit_firc,
        ready_tx,
    )
    .await
}

async fn run_tun_channel(
    ch: TunChannelConfig,
    rt: Arc<InboundRuntime>,
    emit_firc: Option<FircEventSink>,
) -> Result<()> {
    run_tun_channel_with_ready(ch, rt, emit_firc, None).await
}

#[cfg(not(target_os = "linux"))]
#[allow(clippy::too_many_arguments)]
async fn run_tun_loop(
    tag: String,
    iface_name: String,
    _addrs: Vec<String>,
    _mtu: usize,
    _external_configuration: bool,
    _sniff: bool,
    _sniff_override: bool,
    _forced_outbound: Option<String>,
    _rt: Arc<InboundRuntime>,
    _emit_firc: Option<FircEventSink>,
    ready_tx: Option<tokio::sync::oneshot::Sender<Result<String>>>,
) -> Result<()> {
    let err = anyhow::anyhow!("TUN inbound '{tag}' ({iface_name}) is only supported on Linux");
    if let Some(tx) = ready_tx {
        let _ = tx.send(Err(anyhow::anyhow!("{err:#}")));
    }
    Err(err)
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
async fn run_tun_loop(
    tag: String,
    iface_name: String,
    addrs: Vec<String>,
    mtu: usize,
    external_configuration: bool,
    sniff: bool,
    sniff_override: bool,
    forced_outbound: Option<String>,
    rt: Arc<InboundRuntime>,
    emit_firc: Option<FircEventSink>,
    ready_tx: Option<tokio::sync::oneshot::Sender<Result<String>>>,
) -> Result<()> {
    use std::os::unix::io::{FromRawFd, OwnedFd};
    use tokio::io::unix::AsyncFd;

    let (raw_fd, actual_name) =
        match open_linux_tun(&iface_name, mtu, &addrs, external_configuration) {
            Ok(v) => v,
            Err(e) => {
                if let Some(tx) = ready_tx {
                    let _ = tx.send(Err(anyhow::anyhow!("{e:#}")));
                }
                return Err(e);
            }
        };
    let owned_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    // SAFETY: `owned_fd` exclusively owns the non-blocking `/dev/net/tun` fd for the lifetime of `async_fd`.
    let async_fd = match unsafe { AsyncFd::register(owned_fd) }.context("wrap TUN fd in AsyncFd") {
        Ok(fd) => fd,
        Err(e) => {
            if let Some(tx) = ready_tx {
                let _ = tx.send(Err(anyhow::anyhow!("{e:#}")));
            }
            return Err(e);
        }
    };
    log::info!(
        "TUN '{}' ready on interface '{}' (mtu={})",
        tag,
        actual_name,
        mtu
    );

    if let Some(emit) = &emit_firc {
        emit(&FircEvent::Ready {
            dev: actual_name.clone(),
            tcp_port: 0,
        });
    }
    if let Some(tx) = ready_tx {
        let _ = tx.send(Ok(actual_name.clone()));
    }

    serve(
        async_fd,
        mtu,
        crate::tunloop::Opts {
            tag,
            sniff,
            sniff_override,
            forced: forced_outbound,
        },
        rt,
        emit_firc,
    )
    .await
}

#[cfg(target_os = "linux")]
pub(crate) async fn serve(
    async_fd: tokio::io::unix::AsyncFd<std::os::unix::io::OwnedFd>,
    mtu: usize,
    opts: crate::tunloop::Opts,
    rt: Arc<InboundRuntime>,
    emit_firc: Option<FircEventSink>,
) -> Result<()> {
    use std::os::unix::io::AsRawFd;
    let tag = opts.tag.clone();
    let sniff = opts.sniff;
    let sniff_override = opts.sniff_override;
    let forced_outbound = opts.forced.clone();
    let fd = async_fd.as_raw_fd();
    let mut engine = Engine::new(fd, mtu, opts, Arc::clone(&rt));
    let engine_ready = engine.ready();
    let mut engine_tick = tokio::time::interval(crate::tunloop::TICK);
    let mut udp_flows: HashMap<FlowKey, UdpFlowEntry> = HashMap::new();
    let mut l3_mgr = L3BypassManager::new();
    let (udp_tx_pkt, mut udp_rx_pkt) = mpsc::channel::<Vec<u8>>(512);
    let tx_bytes = Arc::new(AtomicU64::new(0));
    let rx_bytes = Arc::new(AtomicU64::new(0));
    let mut pkt_buf = vec![0u8; mtu + 128];
    let mut housekeeping = tokio::time::interval(Duration::from_secs(2));

    loop {
        engine.flush();
        l3_mgr.drain_ready(fd, &tx_bytes);
        l3_mgr.drain_inbound(fd, &rx_bytes, 128);

        tokio::select! {
            _ = housekeeping.tick() => {
                if let Some(emit) = &emit_firc {
                    let tx_delta = tx_bytes.swap(0, Ordering::Relaxed).min(u32::MAX as u64) as u32;
                    let rx_delta = rx_bytes.swap(0, Ordering::Relaxed).min(u32::MAX as u64) as u32;
                    if rx_delta > 0 || tx_delta > 0 {
                        emit(&FircEvent::Bytes {
                            rx: rx_delta,
                            tx: tx_delta,
                        });
                    }
                }
                udp_flows.retain(|_, v| {
                    !v.tx.is_closed() && v.last_active.elapsed() < Duration::from_secs(60)
                });
                l3_mgr.prune_expired(Instant::now());
            }
            _ = engine_ready.notify.notified() => engine.woken(),
            _ = engine_tick.tick(), if engine.busy() => engine.tick(),
            Some((leaf_tag, open_res)) = l3_mgr.ready_rx.recv() => {
                l3_mgr.handle_open_result(leaf_tag, open_res, fd, &tx_bytes);
                l3_mgr.drain_ready(fd, &tx_bytes);
            }
            Some((leaf_tag, pkt)) = l3_mgr.in_rx.recv() => {
                l3_mgr.handle_inbound_packet(&leaf_tag, pkt, fd, &rx_bytes);
                l3_mgr.drain_inbound(fd, &rx_bytes, 127);
            }
            Some(udp_reply) = udp_rx_pkt.recv() => {
                rx_bytes.fetch_add(udp_reply.len() as u64, Ordering::Relaxed);
                let _ = write_fd_nonblock(fd, &udp_reply);
                for _ in 0..63 {
                    let Ok(more) = udp_rx_pkt.try_recv() else { break; };
                    rx_bytes.fetch_add(more.len() as u64, Ordering::Relaxed);
                    let _ = write_fd_nonblock(fd, &more);
                }
            }
            readable = async_fd.readable() => {
                let mut guard = readable?;
                drain_fd(fd, &mut pkt_buf, |pkt| {
                    if engine.existing(pkt) {
                        return;
                    }
                    handle_incoming_ip_packet(
                        pkt,
                        fd,
                        mtu,
                        &tag,
                        sniff,
                        sniff_override,
                        forced_outbound.as_deref(),
                        &rt,
                        &mut udp_flows,
                        &mut l3_mgr,
                        &udp_tx_pkt,
                        &tx_bytes,
                        &mut engine,
                    );
                })?;
                guard.clear_ready();
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    src: SocketAddr,
    dst: SocketAddr,
}

struct UdpFlowEntry {
    tx: mpsc::Sender<Vec<u8>>,
    last_active: Instant,
}

#[cfg(target_os = "linux")]
struct PumpAbortGuard(tokio::task::JoinHandle<()>);

#[cfg(target_os = "linux")]
impl Drop for PumpAbortGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(target_os = "linux")]
struct L3Attachment {
    nat: L3NatTable,
    tx: mpsc::Sender<Vec<u8>>,
    last_active: Instant,
    _pump: PumpAbortGuard,
}

#[cfg(target_os = "linux")]
struct L3PinnedFlow {
    leaf_tag: Arc<str>,
    last_active: Instant,
    is_tcp: bool,
    closing: bool,
}

#[cfg(target_os = "linux")]
const L3_ATTACH_RETRY_COOLDOWN: Duration = Duration::from_secs(30);
#[cfg(target_os = "linux")]
const L3_ATTACHMENT_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
#[cfg(target_os = "linux")]
const L3_PRUNE_MIN_INTERVAL: Duration = Duration::from_secs(1);

/// Manages direct L3-bypass attachments (`TUN -> WG / AWG 3.1 / MASQUE`) inside `run_tun_loop`
/// with zero lock contention on the packet hot path, automatic L4 fallback on attach failure or
/// address-family mismatch, and immediate `L3Hub` slot reclamation on drop/idle.
#[cfg(target_os = "linux")]
struct L3BypassManager {
    attached: HashMap<Arc<str>, L3Attachment>,
    pending: HashMap<Arc<str>, VecDeque<Vec<u8>>>,
    failed_until: HashMap<Arc<str>, Instant>,
    pinned_flows: HashMap<(u8, FlowKey), L3PinnedFlow>,
    in_tx: mpsc::Sender<(Arc<str>, Vec<u8>)>,
    in_rx: mpsc::Receiver<(Arc<str>, Vec<u8>)>,
    ready_tx: mpsc::Sender<(Arc<str>, Result<L3Channel>)>,
    ready_rx: mpsc::Receiver<(Arc<str>, Result<L3Channel>)>,
    open_tasks: Vec<tokio::task::JoinHandle<()>>,
    last_prune: Option<Instant>,
}

#[cfg(target_os = "linux")]
impl Drop for L3BypassManager {
    fn drop(&mut self) {
        for h in self.open_tasks.drain(..) {
            h.abort();
        }
    }
}

#[cfg(target_os = "linux")]
impl L3BypassManager {
    fn new() -> Self {
        let (in_tx, in_rx) = mpsc::channel(1024);
        let (ready_tx, ready_rx) = mpsc::channel(16);
        Self {
            attached: HashMap::new(),
            pending: HashMap::new(),
            failed_until: HashMap::new(),
            pinned_flows: HashMap::new(),
            in_tx,
            in_rx,
            ready_tx,
            ready_rx,
            open_tasks: Vec::new(),
            last_prune: None,
        }
    }

    fn can_use_l3(&self, leaf_ob: &dyn awgm_proto::Outbound, is_v6: bool, now: Instant) -> bool {
        let leaf_tag = leaf_ob.tag();
        if self
            .failed_until
            .get(leaf_tag)
            .is_some_and(|&until| now < until)
        {
            return false;
        }
        if let Some(att) = self.attached.get(leaf_tag) {
            if att.tx.is_closed() {
                return false;
            }
            return if is_v6 {
                att.nat.info().local_v6.is_some()
            } else {
                att.nat.info().local_v4.is_some()
            };
        }
        let (has_v4, has_v6) = leaf_ob.l3_families();
        if is_v6 { has_v6 } else { has_v4 }
    }

    fn send_outbound(
        &mut self,
        leaf_tag: &str,
        leaf_ob: OutboundRef,
        mut pkt: Vec<u8>,
        now: Instant,
        tun_fd: libc::c_int,
        tx_bytes: &Arc<AtomicU64>,
    ) {
        if let Some(att) = self.attached.get_mut(leaf_tag) {
            if att.tx.is_closed() {
                // Dropping L3Attachment aborts its pump task and frees its L3Hub NAT slot.
                // Enter cooldown and unpin flows so traffic falls back cleanly to L4 without churn.
                self.attached.remove(leaf_tag);
                self.failed_until
                    .insert(Arc::from(leaf_tag), now + L3_ATTACH_RETRY_COOLDOWN);
                self.pinned_flows
                    .retain(|_, f| f.leaf_tag.as_ref() != leaf_tag);
                return;
            } else {
                att.last_active = now;
                forward_l3_outbound(att, &mut pkt, now, tun_fd, tx_bytes);
                return;
            }
        }
        let queue = if let Some(q) = self.pending.get_mut(leaf_tag) {
            q
        } else {
            let tag_arc: Arc<str> = Arc::from(leaf_tag);
            let tag_s = Arc::clone(&tag_arc);
            let ready_tx = self.ready_tx.clone();
            let h = tokio::spawn(async move {
                let res = leaf_ob.open_l3().await;
                let _ = ready_tx.send((tag_s, res)).await;
            });
            self.open_tasks.push(h);
            self.pending
                .entry(tag_arc)
                .or_insert_with(|| VecDeque::with_capacity(MAX_L3_STAGED_PACKETS))
        };
        if queue.len() >= MAX_L3_STAGED_PACKETS {
            queue.pop_front();
        }
        queue.push_back(pkt);
    }

    fn drain_ready(&mut self, tun_fd: libc::c_int, tx_bytes: &Arc<AtomicU64>) {
        while let Ok((leaf_tag, res)) = self.ready_rx.try_recv() {
            self.handle_open_result(leaf_tag, res, tun_fd, tx_bytes);
        }
    }

    fn handle_open_result(
        &mut self,
        leaf_tag: Arc<str>,
        res: Result<L3Channel>,
        tun_fd: libc::c_int,
        tx_bytes: &Arc<AtomicU64>,
    ) {
        let staged = self.pending.remove(leaf_tag.as_ref()).unwrap_or_default();
        let now = Instant::now();
        match res {
            Ok(ch) if ch.tx.is_closed() => {
                log::warn!(
                    "TUN L3-bypass attach to '{leaf_tag}' returned closed channel; falling back to L4 for 30s"
                );
                self.failed_until
                    .insert(Arc::clone(&leaf_tag), now + L3_ATTACH_RETRY_COOLDOWN);
                self.pinned_flows.retain(|_, f| f.leaf_tag != leaf_tag);
            }
            Ok(ch) => {
                self.failed_until.remove(leaf_tag.as_ref());
                let info = ch.info;
                // Unpin any pre-attach flows whose IP family is unsupported by this L3 channel
                // so retransmits immediately fall back to L4 instead of blackholing.
                self.pinned_flows.retain(|(_, fk), f| {
                    if f.leaf_tag != leaf_tag {
                        return true;
                    }
                    if fk.dst.is_ipv6() {
                        info.local_v6.is_some()
                    } else {
                        info.local_v4.is_some()
                    }
                });
                log::info!(
                    "TUN direct L3-bypass attached to '{}' (v4={:?}, v6={:?}, mtu={}, nat={}..={})",
                    leaf_tag,
                    info.local_v4,
                    info.local_v6,
                    info.mtu,
                    info.nat_port_min,
                    info.nat_port_max
                );
                let mut rx = ch.rx;
                let in_tx = self.in_tx.clone();
                let pump_tag = Arc::clone(&leaf_tag);
                let pump = tokio::spawn(async move {
                    while let Some(pkt) = rx.recv().await {
                        if in_tx.send((Arc::clone(&pump_tag), pkt)).await.is_err() {
                            break;
                        }
                    }
                });

                let mut att = L3Attachment {
                    nat: L3NatTable::new(info),
                    tx: ch.tx,
                    last_active: now,
                    _pump: PumpAbortGuard(pump),
                };
                for mut pkt in staged {
                    // Only replay staged TCP/UDP packets that are still pinned to `leaf_tag`
                    // and sync their pin timestamp with NAT allocation so no stale flow leaks.
                    if let Some((proto, fk)) = extract_l3_flow_tuple(&pkt) {
                        if let Some(pinned) = self.pinned_flows.get_mut(&(proto, fk))
                            && pinned.leaf_tag == leaf_tag
                        {
                            pinned.last_active = now;
                        } else {
                            continue;
                        }
                    }
                    forward_l3_outbound(&mut att, &mut pkt, now, tun_fd, tx_bytes);
                }
                self.attached.insert(leaf_tag, att);
            }
            Err(e) => {
                // Back off L3 attach attempts for 30s and unpin flows so traffic falls back cleanly to L4.
                log::warn!(
                    "TUN L3-bypass attach to '{leaf_tag}' failed ({e:#}); falling back to L4 for 30s"
                );
                self.failed_until
                    .insert(Arc::clone(&leaf_tag), now + L3_ATTACH_RETRY_COOLDOWN);
                self.pinned_flows.retain(|_, f| f.leaf_tag != leaf_tag);
            }
        }
    }

    fn drain_inbound(&mut self, tun_fd: libc::c_int, rx_bytes: &Arc<AtomicU64>, limit: usize) {
        for _ in 0..limit {
            let Ok((leaf_tag, pkt)) = self.in_rx.try_recv() else {
                break;
            };
            self.handle_inbound_packet(&leaf_tag, pkt, tun_fd, rx_bytes);
        }
    }

    fn handle_inbound_packet(
        &mut self,
        leaf_tag: &str,
        mut pkt: Vec<u8>,
        tun_fd: libc::c_int,
        rx_bytes: &Arc<AtomicU64>,
    ) {
        let now = Instant::now();
        let translated = {
            let Some(att) = self.attached.get_mut(leaf_tag) else {
                return;
            };
            if att.nat.translate_inbound(&mut pkt, now) {
                att.last_active = now;
                true
            } else {
                false
            }
        };
        if translated {
            self.sync_inbound_pin(leaf_tag, &pkt, now);
            rx_bytes.fetch_add(pkt.len() as u64, Ordering::Relaxed);
            let _ = write_fd_nonblock(tun_fd, &pkt);
        }
    }

    /// Keeps `pinned_flows` synchronized with inbound translated TCP/UDP packets:
    /// refreshes `last_active` (preventing UDP split-brain on >60s inbound-active streams)
    /// and marks TCP `closing = true` on remote FIN/RST so stale pins expire in 15s.
    fn sync_inbound_pin(&mut self, leaf_tag: &str, pkt: &[u8], now: Instant) {
        let Some(parsed) = parse_ip_packet(pkt) else {
            return;
        };
        let l4 = parsed.l4_offset;
        let (client_port, remote_port, is_closing) = match parsed.proto {
            6 if parsed.ip_pkt.len() >= l4 + 20 => (
                u16::from_be_bytes([parsed.ip_pkt[l4 + 2], parsed.ip_pkt[l4 + 3]]),
                u16::from_be_bytes([parsed.ip_pkt[l4], parsed.ip_pkt[l4 + 1]]),
                (parsed.ip_pkt[l4 + 13] & 0x05) != 0,
            ),
            17 if parsed.ip_pkt.len() >= l4 + 8 => (
                u16::from_be_bytes([parsed.ip_pkt[l4 + 2], parsed.ip_pkt[l4 + 3]]),
                u16::from_be_bytes([parsed.ip_pkt[l4], parsed.ip_pkt[l4 + 1]]),
                false,
            ),
            _ => return,
        };
        let key = FlowKey {
            src: SocketAddr::new(parsed.dst_ip, client_port),
            dst: SocketAddr::new(parsed.src_ip, remote_port),
        };
        if let Some(pinned) = self.pinned_flows.get_mut(&(parsed.proto, key))
            && pinned.leaf_tag.as_ref() == leaf_tag
        {
            pinned.last_active = now;
            if parsed.proto == 6 && is_closing {
                pinned.closing = true;
            }
        }
    }

    fn remove_nat_flow(&mut self, leaf_tag: &str, proto: u8, key: FlowKey) {
        if let Some(att) = self.attached.get_mut(leaf_tag) {
            att.nat.remove_flow(
                proto,
                key.src.ip(),
                key.src.port(),
                key.dst.ip(),
                key.dst.port(),
            );
        }
        if let Some(queue) = self.pending.get_mut(leaf_tag) {
            queue.retain(|pkt| extract_l3_flow_tuple(pkt) != Some((proto, key)));
        }
    }

    fn prune_expired_if_due(&mut self, now: Instant) {
        if self
            .last_prune
            .is_some_and(|last| now.saturating_duration_since(last) < L3_PRUNE_MIN_INTERVAL)
        {
            return;
        }
        self.prune_expired(now);
    }

    fn prune_expired(&mut self, now: Instant) {
        self.last_prune = Some(now);
        for att in self.attached.values_mut() {
            att.nat.prune_expired(now);
        }
        self.pinned_flows.retain(|_, f| {
            let ttl = if f.is_tcp && f.closing {
                Duration::from_secs(15)
            } else if f.is_tcp {
                Duration::from_secs(300)
            } else {
                Duration::from_secs(60)
            };
            now.saturating_duration_since(f.last_active) < ttl
        });
        // Detach idle/closed L3Attachments so their PumpAbortGuard drops `ch.rx` and frees L3Hub slots.
        let mut closed_tags: Vec<Arc<str>> = Vec::new();
        let pinned_flows = &self.pinned_flows;
        self.attached.retain(|tag, att| {
            if att.tx.is_closed() {
                closed_tags.push(Arc::clone(tag));
                return false;
            }
            let has_pinned = pinned_flows.values().any(|f| f.leaf_tag == *tag);
            if att.nat.is_empty()
                && !has_pinned
                && now.saturating_duration_since(att.last_active) >= L3_ATTACHMENT_IDLE_TIMEOUT
            {
                return false;
            }
            true
        });
        for tag in closed_tags {
            self.failed_until
                .insert(Arc::clone(&tag), now + L3_ATTACH_RETRY_COOLDOWN);
            self.pinned_flows.retain(|_, f| f.leaf_tag != tag);
        }
        self.failed_until.retain(|_, &mut until| now < until);
        self.open_tasks.retain(|h| !h.is_finished());
    }
}

#[cfg(target_os = "linux")]
fn extract_l3_flow_tuple(pkt: &[u8]) -> Option<(u8, FlowKey)> {
    let parsed = parse_ip_packet(pkt)?;
    let l4 = parsed.l4_offset;
    let (src_port, dst_port) = match parsed.proto {
        6 if parsed.ip_pkt.len() >= l4 + 20 => (
            u16::from_be_bytes([parsed.ip_pkt[l4], parsed.ip_pkt[l4 + 1]]),
            u16::from_be_bytes([parsed.ip_pkt[l4 + 2], parsed.ip_pkt[l4 + 3]]),
        ),
        17 if parsed.ip_pkt.len() >= l4 + 8 => (
            u16::from_be_bytes([parsed.ip_pkt[l4], parsed.ip_pkt[l4 + 1]]),
            u16::from_be_bytes([parsed.ip_pkt[l4 + 2], parsed.ip_pkt[l4 + 3]]),
        ),
        _ => return None,
    };
    Some((
        parsed.proto,
        FlowKey {
            src: SocketAddr::new(parsed.src_ip, src_port),
            dst: SocketAddr::new(parsed.dst_ip, dst_port),
        },
    ))
}

#[cfg(target_os = "linux")]
fn forward_l3_outbound(
    att: &mut L3Attachment,
    pkt: &mut Vec<u8>,
    now: Instant,
    tun_fd: libc::c_int,
    tx_bytes: &Arc<AtomicU64>,
) {
    match att.nat.translate_outbound(pkt, now) {
        OutboundNatAction::Forward => {
            let len = pkt.len() as u64;
            if att.tx.try_send(std::mem::take(pkt)).is_ok() {
                tx_bytes.fetch_add(len, Ordering::Relaxed);
            }
        }
        OutboundNatAction::SendIcmpBack(icmp) => {
            let _ = write_fd_nonblock(tun_fd, &icmp);
        }
        OutboundNatAction::Drop => {}
    }
}

fn resolve_active_leaf_outbound(
    outbounds: &awgm_outbound::OutboundRegistry,
    start_tag: &str,
) -> Option<OutboundRef> {
    let mut cur = outbounds.get(start_tag)?;
    let mut visited: Vec<String> = Vec::with_capacity(8);
    for _ in 0..8 {
        match cur.selected() {
            Some(next_tag) => {
                if next_tag == cur.tag() || visited.iter().any(|t| t == &next_tag) {
                    return None;
                }
                visited.push(cur.tag().to_string());
                cur = outbounds.get(&next_tag)?;
            }
            None => return Some(cur),
        }
    }
    // Reject non-leaf groups that exceed max nesting depth so L3 attachments never key on a group tag.
    if cur.selected().is_some() {
        None
    } else {
        Some(cur)
    }
}

#[derive(Debug, Clone, Copy)]
struct ParsedIpPacket<'a> {
    is_v6: bool,
    ip_pkt: &'a [u8],
    l4_offset: usize,
    proto: u8,
    src_ip: IpAddr,
    dst_ip: IpAddr,
}

fn parse_ip_packet(pkt: &[u8]) -> Option<ParsedIpPacket<'_>> {
    if pkt.is_empty() {
        return None;
    }
    match pkt[0] >> 4 {
        4 => {
            if pkt.len() < 20 {
                return None;
            }
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
            if ihl < 20 || total_len < ihl || total_len > pkt.len() {
                return None;
            }
            let ip_pkt = &pkt[..total_len];
            // Drop all fragmented IPv4 packets (offset != 0 or MF != 0)
            let frag = u16::from_be_bytes([ip_pkt[6], ip_pkt[7]]);
            if (frag & 0x3fff) != 0 {
                return None;
            }
            let src_ip = IpAddr::V4(Ipv4Addr::new(
                ip_pkt[12], ip_pkt[13], ip_pkt[14], ip_pkt[15],
            ));
            let dst_ip = IpAddr::V4(Ipv4Addr::new(
                ip_pkt[16], ip_pkt[17], ip_pkt[18], ip_pkt[19],
            ));
            Some(ParsedIpPacket {
                is_v6: false,
                ip_pkt,
                l4_offset: ihl,
                proto: ip_pkt[9],
                src_ip,
                dst_ip,
            })
        }
        6 => {
            if pkt.len() < 40 {
                return None;
            }
            let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
            let total_len = 40 + payload_len;
            if total_len > pkt.len() {
                return None;
            }
            let ip_pkt = &pkt[..total_len];
            let mut s = [0u8; 16];
            let mut d = [0u8; 16];
            s.copy_from_slice(&ip_pkt[8..24]);
            d.copy_from_slice(&ip_pkt[24..40]);
            Some(ParsedIpPacket {
                is_v6: true,
                ip_pkt,
                l4_offset: 40,
                proto: ip_pkt[6],
                src_ip: IpAddr::V6(Ipv6Addr::from(s)),
                dst_ip: IpAddr::V6(Ipv6Addr::from(d)),
            })
        }
        _ => None,
    }
}

/// Evaluates whether a new TUN flow can bypass `smoltcp` and forward directly at L3 into a
/// `wireguard`, `awg`, or `masque` endpoint without breaking FakeIP, HijackDns, Reject,
/// `sniff_override_destination`, or domain/protocol SNI sniffing rules.
#[allow(clippy::too_many_arguments)]
fn select_l3_bypass_leaf(
    rt: &InboundRuntime,
    tag: &str,
    forced_outbound: Option<&str>,
    sniff: bool,
    sniff_override: bool,
    network: Network,
    src_ip: IpAddr,
    dst: SocketAddr,
) -> Option<OutboundRef> {
    // FakeIP destinations must go through L4 so domain names are resolved upstream.
    if rt.router.fakeip().is_some_and(|p| p.contains(dst.ip())) {
        return None;
    }
    let ob_tag = if let Some(f) = forced_outbound {
        f.to_string()
    } else {
        let dec = rt.router.route(&MatchContext {
            inbound: tag.to_string(),
            network,
            source_ip: Some(src_ip),
            target: TargetAddr::Ip(dst),
            protocol: None,
            sniffed_domain: None,
        });
        if dec.action != RouteAction::Route {
            return None;
        }
        if network == Network::Tcp && sniff && (sniff_override || dec.needs_sniff) {
            return None;
        }
        dec.outbound
    };
    let leaf = resolve_active_leaf_outbound(&rt.outbounds, &ob_tag)?;
    leaf.supports_l3().then_some(leaf)
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn handle_incoming_ip_packet(
    pkt: &[u8],
    tun_fd: libc::c_int,
    mtu: usize,
    tag: &str,
    sniff: bool,
    sniff_override: bool,
    forced_outbound: Option<&str>,
    rt: &Arc<InboundRuntime>,
    udp_flows: &mut HashMap<FlowKey, UdpFlowEntry>,
    l3_mgr: &mut L3BypassManager,
    udp_tx_pkt: &mpsc::Sender<Vec<u8>>,
    tx_bytes: &Arc<AtomicU64>,
    engine: &mut Engine,
) {
    let Some(parsed) = parse_ip_packet(pkt) else {
        return;
    };
    let ip_pkt = parsed.ip_pkt;
    let l4 = parsed.l4_offset;
    let proto = parsed.proto;
    let src_ip = parsed.src_ip;
    let dst_ip = parsed.dst_ip;
    let now = Instant::now();

    match proto {
        6 => {
            if ip_pkt.len() < l4 + 20 {
                return;
            }
            let src_port = u16::from_be_bytes([ip_pkt[l4], ip_pkt[l4 + 1]]);
            let dst_port = u16::from_be_bytes([ip_pkt[l4 + 2], ip_pkt[l4 + 3]]);
            let flags = ip_pkt[l4 + 13];
            // Pure SYN only (SYN=1, ACK=0, FIN=0, RST=0) so SYN|FIN or SYN|RST cannot open flows.
            let is_syn = (flags & 0x17) == 0x02;
            let is_closing = (flags & 0x05) != 0;
            let key = FlowKey {
                src: SocketAddr::new(src_ip, src_port),
                dst: SocketAddr::new(dst_ip, dst_port),
            };

            // 2. Existing pinned L3-bypass TCP flow -> zero-TCP-termination direct L3 forward.
            //    Always unpin on any pure SYN (retransmit after dead tunnel failover or 4-tuple reuse
            //    after remote RST) so the new-SYN path re-evaluates the current active outbound;
            //    if the outbound is unchanged, L3NatTable reuses the existing nat_port cleanly,
            //    and if the outbound changed (or fell back to L4), the stale NAT entry on the old
            //    attachment is evicted so late packets from the old tunnel cannot collide.
            let mut prev_l3_tag: Option<Arc<str>> = None;
            if let Some(leaf_tag) = l3_mgr
                .pinned_flows
                .get(&(6, key))
                .map(|p| Arc::clone(&p.leaf_tag))
            {
                if is_syn {
                    l3_mgr.pinned_flows.remove(&(6, key));
                    prev_l3_tag = Some(leaf_tag);
                } else if let Some(leaf_ob) = rt.outbounds.get(&leaf_tag)
                    && l3_mgr.can_use_l3(leaf_ob.as_ref(), parsed.is_v6, now)
                {
                    if let Some(pinned) = l3_mgr.pinned_flows.get_mut(&(6, key)) {
                        pinned.last_active = now;
                        if is_closing {
                            pinned.closing = true;
                        }
                    }
                    l3_mgr.send_outbound(
                        &leaf_tag,
                        leaf_ob,
                        ip_pkt.to_vec(),
                        now,
                        tun_fd,
                        tx_bytes,
                    );
                    return;
                } else {
                    l3_mgr.pinned_flows.remove(&(6, key));
                    l3_mgr.remove_nat_flow(&leaf_tag, 6, key);
                }
            }

            // 3. New TCP SYN -> prefer direct L3-bypass when targeting WG/AWG/MASQUE
            if is_syn {
                if let Some(leaf_ob) = select_l3_bypass_leaf(
                    rt,
                    tag,
                    forced_outbound,
                    sniff,
                    sniff_override,
                    Network::Tcp,
                    src_ip,
                    key.dst,
                ) && l3_mgr.can_use_l3(leaf_ob.as_ref(), parsed.is_v6, now)
                {
                    if l3_mgr.pinned_flows.len() >= MAX_L3_PINNED_FLOWS {
                        l3_mgr.prune_expired_if_due(now);
                    }
                    if l3_mgr.pinned_flows.len() < MAX_L3_PINNED_FLOWS {
                        let leaf_tag: Arc<str> = Arc::from(leaf_ob.tag());
                        if let Some(prev) = prev_l3_tag.as_deref()
                            && prev != leaf_tag.as_ref()
                        {
                            l3_mgr.remove_nat_flow(prev, 6, key);
                        }
                        l3_mgr.pinned_flows.insert(
                            (6, key),
                            L3PinnedFlow {
                                leaf_tag: Arc::clone(&leaf_tag),
                                last_active: now,
                                is_tcp: true,
                                closing: false,
                            },
                        );
                        l3_mgr.send_outbound(
                            &leaf_tag,
                            leaf_ob,
                            ip_pkt.to_vec(),
                            now,
                            tun_fd,
                            tx_bytes,
                        );
                        return;
                    }
                }
                if let Some(prev) = prev_l3_tag.as_deref() {
                    l3_mgr.remove_nat_flow(prev, 6, key);
                }
            }
            engine.packet(ip_pkt);
        }
        17 => {
            if ip_pkt.len() < l4 + 8 {
                return;
            }
            let src_port = u16::from_be_bytes([ip_pkt[l4], ip_pkt[l4 + 1]]);
            let dst_port = u16::from_be_bytes([ip_pkt[l4 + 2], ip_pkt[l4 + 3]]);
            let udp_len = u16::from_be_bytes([ip_pkt[l4 + 4], ip_pkt[l4 + 5]]) as usize;
            if udp_len < 8 || l4 + udp_len > ip_pkt.len() {
                return;
            }
            let key = FlowKey {
                src: SocketAddr::new(src_ip, src_port),
                dst: SocketAddr::new(dst_ip, dst_port),
            };

            // 1. Existing pinned L3-bypass UDP flow
            if let Some(leaf_tag) = l3_mgr
                .pinned_flows
                .get(&(17, key))
                .map(|p| Arc::clone(&p.leaf_tag))
            {
                if let Some(leaf_ob) = rt.outbounds.get(&leaf_tag)
                    && l3_mgr.can_use_l3(leaf_ob.as_ref(), parsed.is_v6, now)
                {
                    if let Some(pinned) = l3_mgr.pinned_flows.get_mut(&(17, key)) {
                        pinned.last_active = now;
                    }
                    l3_mgr.send_outbound(
                        &leaf_tag,
                        leaf_ob,
                        ip_pkt.to_vec(),
                        now,
                        tun_fd,
                        tx_bytes,
                    );
                    return;
                }
                l3_mgr.pinned_flows.remove(&(17, key));
                l3_mgr.remove_nat_flow(&leaf_tag, 17, key);
            }

            // 2. Existing L4 UDP flow
            let payload = &ip_pkt[l4 + 8..l4 + udp_len];
            if let Some(entry) = udp_flows.get_mut(&key) {
                if !entry.tx.is_closed() {
                    tx_bytes.fetch_add(payload.len() as u64, Ordering::Relaxed);
                    entry.last_active = now;
                    let _ = entry.tx.try_send(payload.to_vec());
                    return;
                }
                udp_flows.remove(&key);
            }

            // 3. New UDP flow -> prefer direct L3-bypass when targeting WG/AWG/MASQUE (and not HijackDns/FakeIP)
            if let Some(leaf_ob) = select_l3_bypass_leaf(
                rt,
                tag,
                forced_outbound,
                sniff,
                false,
                Network::Udp,
                src_ip,
                key.dst,
            ) && l3_mgr.can_use_l3(leaf_ob.as_ref(), parsed.is_v6, now)
            {
                if l3_mgr.pinned_flows.len() >= MAX_L3_PINNED_FLOWS {
                    l3_mgr.prune_expired_if_due(now);
                }
                if l3_mgr.pinned_flows.len() < MAX_L3_PINNED_FLOWS {
                    let leaf_tag: Arc<str> = Arc::from(leaf_ob.tag());
                    l3_mgr.pinned_flows.insert(
                        (17, key),
                        L3PinnedFlow {
                            leaf_tag: Arc::clone(&leaf_tag),
                            last_active: now,
                            is_tcp: false,
                            closing: false,
                        },
                    );
                    l3_mgr.send_outbound(
                        &leaf_tag,
                        leaf_ob,
                        ip_pkt.to_vec(),
                        now,
                        tun_fd,
                        tx_bytes,
                    );
                    return;
                }
            }

            // 4. L4 UDP relay (HijackDns, FakeIP, VLESS/Trojan/Hy2/TUIC/SS/Direct)
            tx_bytes.fetch_add(payload.len() as u64, Ordering::Relaxed);
            if udp_flows.len() >= MAX_TUN_UDP_FLOWS {
                udp_flows.retain(|_, v| {
                    !v.tx.is_closed() && v.last_active.elapsed() < Duration::from_secs(30)
                });
                if udp_flows.len() >= MAX_TUN_UDP_FLOWS {
                    return;
                }
            }

            let (tx, mut rx) = mpsc::channel::<Vec<u8>>(32);
            let _ = tx.try_send(payload.to_vec());
            udp_flows.insert(
                key,
                UdpFlowEntry {
                    tx,
                    last_active: now,
                },
            );

            let rt_c = Arc::clone(rt);
            let tag_s = tag.to_string();
            let forced = forced_outbound.map(|s| s.to_string());
            let reply_tx = udp_tx_pkt.clone();
            let ip_hdr_overhead = if parsed.is_v6 { 48 } else { 28 };
            let max_udp_payload = mtu.min(65_535).saturating_sub(ip_hdr_overhead);
            tokio::spawn(async move {
                let target = TargetAddr::Ip(key.dst);
                let (ob_tag, dial_target) = if let Some(f) = forced {
                    let dt = rt_c
                        .router
                        .fakeip()
                        .and_then(|p| p.lookup_domain(key.dst.ip()))
                        .map(|d| TargetAddr::Domain(d, dst_port))
                        .unwrap_or(target);
                    (f, dt)
                } else {
                    let dec = rt_c.router.route(&MatchContext {
                        inbound: tag_s,
                        network: Network::Udp,
                        source_ip: Some(key.src.ip()),
                        target: target.clone(),
                        protocol: None,
                        sniffed_domain: None,
                    });
                    if dec.action == RouteAction::Reject {
                        return;
                    }
                    if dec.action == RouteAction::HijackDns {
                        if let Some(dns) = &rt_c.dns {
                            while let Ok(Some(data)) =
                                tokio::time::timeout(Duration::from_secs(10), rx.recv()).await
                            {
                                if let Some(reply) = dns.handle_query(&data).await
                                    && reply.len() <= max_udp_payload
                                    && let Some(ip_pkt) = build_ip_udp_packet(
                                        dst_ip, dst_port, src_ip, src_port, &reply,
                                    )
                                    && reply_tx.send(ip_pkt).await.is_err()
                                {
                                    break;
                                }
                            }
                        }
                        return;
                    }
                    let dt = dec
                        .resolved_domain
                        .map(|d| TargetAddr::Domain(d, dst_port))
                        .unwrap_or(target);
                    (dec.outbound, dt)
                };
                let Some(ob) = rt_c.outbounds.get(&ob_tag) else {
                    return;
                };
                let Ok(pkt_stream) =
                    awgm_proto::scope_client_ip(key.src.ip(), ob.dial_udp(&dial_target)).await
                else {
                    return;
                };
                let pkt_arc = Arc::new(pkt_stream);
                let pkt_rx = Arc::clone(&pkt_arc);
                let expected_target = dial_target.clone();
                let mut rx_task = tokio::spawn(async move {
                    let mut rbuf = vec![0u8; 65_535];
                    while let Ok((rn, from_addr)) = pkt_rx.recv_from(&mut rbuf).await {
                        // M8: Reject off-path spoofed UDP packets whose sender does not match the
                        // flow destination before forging `(dst_ip, dst_port)` into the TUN.
                        let sender_ok = match &expected_target {
                            TargetAddr::Ip(exp) => match from_addr {
                                TargetAddr::Ip(got) => {
                                    normalize_sockaddr(got) == normalize_sockaddr(*exp)
                                }
                                TargetAddr::Domain(_, p) => p == exp.port(),
                            },
                            TargetAddr::Domain(exp_d, exp_p) => match from_addr {
                                TargetAddr::Domain(ref got_d, p) => {
                                    p == *exp_p && got_d.eq_ignore_ascii_case(exp_d)
                                }
                                TargetAddr::Ip(got) => got.port() == *exp_p,
                            },
                        };
                        if !sender_ok || rn > max_udp_payload {
                            continue;
                        }
                        if let Some(ip_pkt) =
                            build_ip_udp_packet(dst_ip, dst_port, src_ip, src_port, &rbuf[..rn])
                            && reply_tx.send(ip_pkt).await.is_err()
                        {
                            break;
                        }
                    }
                });
                // M3: Tear down immediately when either upstream RX terminates or TX fails so
                // the TUN loop drops the dead flow and recreates it cleanly on next packet.
                loop {
                    tokio::select! {
                        _ = &mut rx_task => break,
                        res = tokio::time::timeout(Duration::from_secs(60), rx.recv()) => {
                            let Ok(Some(data)) = res else {
                                break;
                            };
                            if pkt_arc.send_to(&data, &dial_target).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                rx_task.abort();
            });
        }
        // Native ICMPv4 Echo Request (type 8) / ICMPv6 Echo Request (type 128) via L3-bypass
        1 if !parsed.is_v6 && ip_pkt.len() >= l4 + 8 && ip_pkt[l4] == 8 => {
            if let Some(leaf_ob) = select_l3_bypass_leaf(
                rt,
                tag,
                forced_outbound,
                false,
                false,
                Network::Udp,
                src_ip,
                SocketAddr::new(dst_ip, 0),
            ) && l3_mgr.can_use_l3(leaf_ob.as_ref(), false, now)
            {
                let leaf_tag = leaf_ob.tag().to_string();
                l3_mgr.send_outbound(&leaf_tag, leaf_ob, ip_pkt.to_vec(), now, tun_fd, tx_bytes);
            }
        }
        58 if parsed.is_v6 && ip_pkt.len() >= l4 + 8 && ip_pkt[l4] == 128 => {
            if let Some(leaf_ob) = select_l3_bypass_leaf(
                rt,
                tag,
                forced_outbound,
                false,
                false,
                Network::Udp,
                src_ip,
                SocketAddr::new(dst_ip, 0),
            ) && l3_mgr.can_use_l3(leaf_ob.as_ref(), true, now)
            {
                let leaf_tag = leaf_ob.tag().to_string();
                l3_mgr.send_outbound(&leaf_tag, leaf_ob, ip_pkt.to_vec(), now, tun_fd, tx_bytes);
            }
        }
        _ => {}
    }
}

pub(crate) fn build_ip_udp_packet(
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    match (src_ip, dst_ip) {
        (IpAddr::V4(s4), IpAddr::V4(d4)) => {
            build_ipv4_udp_packet(s4, src_port, d4, dst_port, payload)
        }
        (IpAddr::V6(s6), IpAddr::V6(d6)) => {
            build_ipv6_udp_packet(s6, src_port, d6, dst_port, payload)
        }
        _ => None,
    }
}

fn build_ipv4_udp_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    // M10: Guard against u16 overflow (max IPv4 UDP payload = 65507 bytes).
    if payload.len() > 65_507 {
        return None;
    }
    let udp_len = 8 + payload.len();
    let total_len = 20 + udp_len;
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17;
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());
    let ip_csum = internet_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[28..].copy_from_slice(payload);
    Some(pkt)
}

fn build_ipv6_udp_packet(
    src_ip: Ipv6Addr,
    src_port: u16,
    dst_ip: Ipv6Addr,
    dst_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    if payload.len() > 65_527 {
        return None;
    }
    let udp_len = 8 + payload.len();
    let mut pkt = vec![0u8; 40 + udp_len];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[6] = 17;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&src_ip.octets());
    pkt[24..40].copy_from_slice(&dst_ip.octets());

    pkt[40..42].copy_from_slice(&src_port.to_be_bytes());
    pkt[42..44].copy_from_slice(&dst_port.to_be_bytes());
    pkt[44..46].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[48..].copy_from_slice(payload);

    let sum = checksum_part(&src_ip.octets())
        + checksum_part(&dst_ip.octets())
        + (udp_len as u32)
        + 17u32
        + checksum_part(&pkt[40..]);
    let mut csum = fold_checksum_sum(sum);
    if csum == 0 {
        csum = 0xffff;
    }
    pkt[46..48].copy_from_slice(&csum.to_be_bytes());
    Some(pkt)
}

fn checksum_part(data: &[u8]) -> u32 {
    let mut sum: u32 = 0;
    let (chunks, rem) = data.as_chunks::<2>();
    for c in chunks {
        sum += u16::from_be_bytes(*c) as u32;
    }
    if let Some(&b) = rem.first() {
        sum += (b as u32) << 8;
    }
    sum
}

fn fold_checksum_sum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn internet_checksum(data: &[u8]) -> u16 {
    fold_checksum_sum(checksum_part(data))
}

// ---- Linux /dev/net/tun ioctl setup ----

#[cfg(target_os = "linux")]
fn open_linux_tun(
    name: &str,
    mtu: usize,
    addrs: &[String],
    external_configuration: bool,
) -> Result<(libc::c_int, String)> {
    use std::ffi::CString;

    let path = CString::new("/dev/net/tun").unwrap();
    let fd = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error()).context("open /dev/net/tun failed");
    }

    #[repr(C)]
    struct IfReqFlags {
        ifr_name: [libc::c_char; libc::IFNAMSIZ],
        ifr_flags: libc::c_short,
        _pad: [u8; 22],
    }

    let mut req: IfReqFlags = unsafe { std::mem::zeroed() };
    for (i, &b) in name.as_bytes().iter().take(libc::IFNAMSIZ - 1).enumerate() {
        req.ifr_name[i] = b as libc::c_char;
    }
    req.ifr_flags = IFF_TUN | IFF_NO_PI | IFF_VNET_HDR;

    let rc = unsafe { libc::ioctl(fd, TUNSETIFF as _, &mut req) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(err).with_context(|| format!("TUNSETIFF failed for '{name}'"));
    }

    let actual_bytes: Vec<u8> = req
        .ifr_name
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as u8)
        .collect();
    let actual_name = String::from_utf8_lossy(&actual_bytes).into_owned();

    if !external_configuration {
        let _ = configure_tun_interface(&actual_name, mtu, addrs);
    }
    Ok((fd, actual_name))
}

#[cfg(target_os = "linux")]
fn configure_tun_interface(name: &str, mtu: usize, addrs: &[String]) -> Result<()> {
    let ctl = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if ctl < 0 {
        return Err(io::Error::last_os_error().into());
    }
    struct CloseGuard(libc::c_int);
    impl Drop for CloseGuard {
        fn drop(&mut self) {
            unsafe { libc::close(self.0) };
        }
    }
    let _guard = CloseGuard(ctl);

    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    for (i, &b) in name.as_bytes().iter().take(libc::IFNAMSIZ - 1).enumerate() {
        ifr.ifr_name[i] = b as libc::c_char;
    }

    ifr.ifr_ifru.ifru_mtu = mtu as libc::c_int;
    unsafe { libc::ioctl(ctl, libc::SIOCSIFMTU as _, &ifr) };
    ifr.ifr_ifru.ifru_metric = TUN_TXQLEN;
    if unsafe { libc::ioctl(ctl, SIOCSIFTXQLEN as _, &ifr) } != 0 {
        log::info!(
            "{name}: queue length left at the kernel default (asked {TUN_TXQLEN}: {})",
            io::Error::last_os_error()
        );
    }

    for addr_str in addrs {
        if let Ok(net) = addr_str.parse::<ipnet::Ipv4Net>() {
            let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            sa.sin_family = libc::AF_INET as libc::sa_family_t;
            sa.sin_addr.s_addr = u32::from_ne_bytes(net.addr().octets());
            unsafe {
                std::ptr::copy_nonoverlapping(
                    (&sa as *const libc::sockaddr_in).cast::<u8>(),
                    (&mut ifr.ifr_ifru.ifru_addr as *mut libc::sockaddr).cast::<u8>(),
                    std::mem::size_of::<libc::sockaddr_in>(),
                );
                libc::ioctl(ctl, libc::SIOCSIFADDR as _, &ifr);
            }

            let mut mask_sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            mask_sa.sin_family = libc::AF_INET as libc::sa_family_t;
            mask_sa.sin_addr.s_addr = u32::from_ne_bytes(net.netmask().octets());
            unsafe {
                std::ptr::copy_nonoverlapping(
                    (&mask_sa as *const libc::sockaddr_in).cast::<u8>(),
                    (&mut ifr.ifr_ifru.ifru_addr as *mut libc::sockaddr).cast::<u8>(),
                    std::mem::size_of::<libc::sockaddr_in>(),
                );
                libc::ioctl(ctl, libc::SIOCSIFNETMASK as _, &ifr);
            }
            break;
        }
    }

    unsafe {
        if libc::ioctl(ctl, libc::SIOCGIFFLAGS as _, &mut ifr) == 0 {
            ifr.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
            libc::ioctl(ctl, libc::SIOCSIFFLAGS as _, &ifr);
        }
    }

    // Configure IPv6 address(es) on the TUN interface via AF_INET6 SIOCSIFADDR (`in6_ifreq`)
    let has_v6 = addrs.iter().any(|s| s.parse::<ipnet::Ipv6Net>().is_ok());
    if has_v6 {
        let ctl6 = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM, 0) };
        if ctl6 >= 0 {
            let _guard6 = CloseGuard(ctl6);
            if let Ok(cname) = std::ffi::CString::new(name) {
                let ifindex = unsafe { libc::if_nametoindex(cname.as_ptr()) };
                if ifindex != 0 {
                    #[repr(C)]
                    struct In6IfReq {
                        ifr6_addr: libc::in6_addr,
                        ifr6_prefixlen: u32,
                        ifr6_ifindex: libc::c_int,
                    }
                    for addr_str in addrs {
                        if let Ok(net6) = addr_str.parse::<ipnet::Ipv6Net>() {
                            let req6 = In6IfReq {
                                ifr6_addr: libc::in6_addr {
                                    s6_addr: net6.addr().octets(),
                                },
                                ifr6_prefixlen: u32::from(net6.prefix_len()),
                                ifr6_ifindex: ifindex as libc::c_int,
                            };
                            unsafe {
                                libc::ioctl(ctl6, libc::SIOCSIFADDR as _, &req6);
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn drain_fd(fd: libc::c_int, buf: &mut [u8], mut each: impl FnMut(&[u8])) -> io::Result<()> {
    loop {
        match read_fd_nonblock(fd, buf) {
            Ok(n) if n >= 20 => each(&buf[..n]),
            Ok(_) => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(()),
            Err(e) => return Err(e),
        }
    }
}

fn read_fd_nonblock(fd: libc::c_int, buf: &mut [u8]) -> io::Result<usize> {
    let mut hdr = [0u8; VNET_HDR_LEN];
    let iov = [
        libc::iovec {
            iov_base: hdr.as_mut_ptr().cast(),
            iov_len: VNET_HDR_LEN,
        },
        libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        },
    ];
    loop {
        // SAFETY: both iovecs point at live, writable buffers of the stated lengths.
        let rc = unsafe { libc::readv(fd, iov.as_ptr(), 2) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        return Ok((rc as usize).saturating_sub(VNET_HDR_LEN));
    }
}

#[cfg(target_os = "linux")]
fn write_fd_nonblock(fd: libc::c_int, buf: &[u8]) -> io::Result<usize> {
    let hdr = [0u8; VNET_HDR_LEN];
    let iov = [
        libc::iovec {
            iov_base: hdr.as_ptr() as *mut libc::c_void,
            iov_len: VNET_HDR_LEN,
        },
        libc::iovec {
            iov_base: buf.as_ptr() as *mut libc::c_void,
            iov_len: buf.len(),
        },
    ];
    loop {
        // SAFETY: both iovecs point at live buffers of the stated lengths; writev only reads them.
        let rc = unsafe { libc::writev(fd, iov.as_ptr(), 2) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        return Ok((rc as usize).saturating_sub(VNET_HDR_LEN));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tun_io_carries_an_empty_virtio_header() {
        let mut fds = [0; 2];
        assert_eq!(
            unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_DGRAM | libc::SOCK_NONBLOCK,
                    0,
                    fds.as_mut_ptr(),
                )
            },
            0
        );
        let pkt: Vec<u8> = (0..40u8).collect();
        assert_eq!(write_fd_nonblock(fds[0], &pkt).unwrap(), pkt.len());
        let mut raw = [0u8; 100];
        let n = unsafe { libc::read(fds[1], raw.as_mut_ptr().cast(), raw.len()) };
        assert_eq!(&raw[..n as usize], &[&[0u8; 10][..], &pkt].concat()[..]);

        let framed = [&[1u8, 1, 0, 0, 0, 0, 0, 0, 0, 0][..], &pkt[..30]].concat();
        let w = unsafe { libc::write(fds[1], framed.as_ptr().cast(), framed.len()) };
        assert_eq!(w as usize, framed.len());
        let mut got = [0u8; 100];
        let n = read_fd_nonblock(fds[0], &mut got).unwrap();
        assert_eq!(&got[..n], &pkt[..30]);
        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
    }

    #[test]
    fn the_tun_is_read_until_it_would_block() {
        let mut fds = [0; 2];
        assert_eq!(
            unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_DGRAM | libc::SOCK_NONBLOCK,
                    0,
                    fds.as_mut_ptr(),
                )
            },
            0
        );
        let mut sent = 0;
        for i in 0..300u32 {
            let len = if i % 50 == 7 {
                4
            } else {
                20 + (i as usize % 9)
            };
            let pkt = vec![i as u8; len];
            if write_fd_nonblock(fds[1], &pkt).is_ok() && len >= 20 {
                sent += 1;
            }
        }
        let mut buf = vec![0u8; 1500];
        let mut got = Vec::new();
        drain_fd(fds[0], &mut buf, |p| got.push(p.len())).unwrap();
        assert!(sent > 128, "{sent}");
        assert_eq!(got.len(), sent);
        assert!(got.iter().all(|&n| n >= 20));
        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
    }

    #[test]
    fn ipv4_udp_packet_builder_valid_checksum_and_bounds() {
        let pkt = build_ipv4_udp_packet(
            Ipv4Addr::new(1, 1, 1, 1),
            53,
            Ipv4Addr::new(172, 19, 0, 2),
            54321,
            b"dns-reply",
        )
        .unwrap();
        assert_eq!(pkt.len(), 20 + 8 + 9);
        assert_eq!(internet_checksum(&pkt[..20]), 0);

        // Oversized payload must return None instead of truncating u16
        let huge = vec![0u8; 65_508];
        assert!(
            build_ipv4_udp_packet(
                Ipv4Addr::new(1, 1, 1, 1),
                53,
                Ipv4Addr::new(172, 19, 0, 2),
                54321,
                &huge,
            )
            .is_none()
        );

        let pkt6 = build_ipv6_udp_packet(
            "2606:4700:4700::1111".parse().unwrap(),
            53,
            "fd00::2".parse().unwrap(),
            54321,
            b"dns-v6",
        )
        .unwrap();
        assert_eq!(pkt6[0] >> 4, 6);
        assert_eq!(pkt6[6], 17);
        assert_eq!(&pkt6[48..], b"dns-v6");
        let parsed6 = parse_ip_packet(&pkt6).unwrap();
        assert!(parsed6.is_v6);
        assert_eq!(parsed6.proto, 17);
    }

    #[test]
    fn l3_bypass_selection_respects_fakeip_sniff_rules_and_forced_outbound() {
        let priv_key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
        // RFC 7748 Curve25519 basepoint u=9
        let peer_pub = "CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let cfg_json = format!(
            r#"{{
            "endpoints": [{{
                "type": "wireguard",
                "tag": "wg0",
                "address": ["10.0.0.2/32"],
                "private_key": "{priv_key}",
                "peers": [{{
                    "address": "127.0.0.1",
                    "port": 51820,
                    "public_key": "{peer_pub}",
                    "allowed_ips": ["0.0.0.0/0"]
                }}]
            }}],
            "outbounds": [
                {{ "type": "direct", "tag": "direct" }},
                {{ "type": "selector", "tag": "sel", "outbounds": ["wg0", "direct"], "default": "wg0" }}
            ],
            "route": {{
                "rules": [
                    {{ "ip_cidr": ["1.1.1.0/24"], "outbound": "sel" }},
                    {{ "domain_suffix": ["google.com"], "outbound": "direct" }}
                ],
                "final": "sel"
            }}
        }}"#
        );
        let cfg = awgm_proto::Config::from_json_str(&cfg_json).unwrap();
        let outbounds = awgm_outbound::OutboundRegistry::from_config(&cfg).unwrap();
        let fakeip = Arc::new(
            awgm_router::FakeIpPool::from_config(&awgm_proto::config::FakeIpConfig {
                enabled: true,
                inet4_range: "198.18.0.0/15".to_string(),
                inet6_range: "fc00::/18".to_string(),
            })
            .unwrap(),
        );
        let router = Arc::new(awgm_router::Router::from_config(&cfg, Some(fakeip)).unwrap());
        let rt = InboundRuntime {
            router,
            outbounds,
            dns: None,
            stats: awgm_proto::StatsRegistry::new(),
        };

        // 1. Matches IP rule BEFORE domain rule -> L3 bypass allowed when sniff_override=false,
        //    resolves through Selector to wg0
        let leaf = select_l3_bypass_leaf(
            &rt,
            "tun-in",
            None,
            true,
            false,
            Network::Tcp,
            IpAddr::V4(Ipv4Addr::new(192, 168, 90, 5)),
            "1.1.1.1:443".parse().unwrap(),
        )
        .expect("IP-matched flow before domain rule must use L3 bypass");
        assert_eq!(leaf.tag(), "wg0");

        // 1b. Same IP-matched rule with sniff=true AND sniff_override_destination=true MUST fall back
        //     to L4 relay_tcp so sniffed domain overrides TargetAddr::Ip before routing/dialing
        assert!(
            select_l3_bypass_leaf(
                &rt,
                "tun-in",
                None,
                true,
                true,
                Network::Tcp,
                IpAddr::V4(Ipv4Addr::new(192, 168, 90, 5)),
                "1.1.1.1:443".parse().unwrap(),
            )
            .is_none(),
            "sniff_override_destination must disable TCP L3-bypass when routing is active"
        );

        // 2. Falls past domain_suffix rule -> with sniff=true must NOT L3-bypass TCP (needs SNI sniff!)
        assert!(
            select_l3_bypass_leaf(
                &rt,
                "tun-in",
                None,
                true,
                false,
                Network::Tcp,
                IpAddr::V4(Ipv4Addr::new(192, 168, 90, 5)),
                "8.8.8.8:443".parse().unwrap(),
            )
            .is_none()
        );

        // 3. Same IP with sniff=false OR forced_outbound="sel" -> L3 bypass allowed!
        assert_eq!(
            select_l3_bypass_leaf(
                &rt,
                "tun-in",
                None,
                false,
                true,
                Network::Tcp,
                IpAddr::V4(Ipv4Addr::new(192, 168, 90, 5)),
                "8.8.8.8:443".parse().unwrap(),
            )
            .unwrap()
            .tag(),
            "wg0"
        );
        assert_eq!(
            select_l3_bypass_leaf(
                &rt,
                "tun-in",
                Some("sel"),
                true,
                true,
                Network::Tcp,
                IpAddr::V4(Ipv4Addr::new(192, 168, 90, 5)),
                "8.8.8.8:443".parse().unwrap(),
            )
            .unwrap()
            .tag(),
            "wg0"
        );

        // 4. FakeIP destination must NEVER L3-bypass (must go through L4 domain resolution)
        assert!(
            select_l3_bypass_leaf(
                &rt,
                "tun-in",
                Some("sel"),
                false,
                false,
                Network::Tcp,
                IpAddr::V4(Ipv4Addr::new(192, 168, 90, 5)),
                "198.18.0.10:443".parse().unwrap(),
            )
            .is_none()
        );

        // 5. Switching Selector to "direct" disables L3 bypass for new flows immediately
        rt.outbounds.get("sel").unwrap().select("direct").unwrap();
        assert!(
            select_l3_bypass_leaf(
                &rt,
                "tun-in",
                Some("sel"),
                false,
                false,
                Network::Tcp,
                IpAddr::V4(Ipv4Addr::new(192, 168, 90, 5)),
                "1.1.1.1:443".parse().unwrap(),
            )
            .is_none()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn l3_bypass_sync_inbound_pin_tracks_tcp_rst_and_refreshes_udp() {
        let mut mgr = L3BypassManager::new();
        let t0 = Instant::now();
        let client = IpAddr::V4(Ipv4Addr::new(192, 168, 90, 5));
        let remote = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
        let tcp_key = FlowKey {
            src: SocketAddr::new(client, 50000),
            dst: SocketAddr::new(remote, 443),
        };
        let udp_key = FlowKey {
            src: SocketAddr::new(client, 50001),
            dst: SocketAddr::new(remote, 443),
        };
        mgr.pinned_flows.insert(
            (6, tcp_key),
            L3PinnedFlow {
                leaf_tag: Arc::from("wg0"),
                last_active: t0,
                is_tcp: true,
                closing: false,
            },
        );
        mgr.pinned_flows.insert(
            (17, udp_key),
            L3PinnedFlow {
                leaf_tag: Arc::from("wg0"),
                last_active: t0,
                is_tcp: false,
                closing: false,
            },
        );

        // Inbound TCP RST from remote -> client marks pin closing=true (15s TTL instead of 300s)
        let mut rst = vec![0u8; 40];
        rst[0] = 0x45;
        rst[2..4].copy_from_slice(&40u16.to_be_bytes());
        rst[9] = 6;
        rst[12..16].copy_from_slice(&[1, 1, 1, 1]);
        rst[16..20].copy_from_slice(&[192, 168, 90, 5]);
        rst[20..22].copy_from_slice(&443u16.to_be_bytes());
        rst[22..24].copy_from_slice(&50000u16.to_be_bytes());
        rst[33] = 0x04; // RST
        mgr.sync_inbound_pin("wg0", &rst, t0 + Duration::from_secs(5));
        assert!(mgr.pinned_flows.get(&(6, tcp_key)).unwrap().closing);

        // Inbound UDP reply at t0+40s refreshes UDP last_active so it stays alive at t0+70s
        let udp_reply = build_ipv4_udp_packet(
            Ipv4Addr::new(1, 1, 1, 1),
            443,
            Ipv4Addr::new(192, 168, 90, 5),
            50001,
            b"pong",
        )
        .unwrap();
        mgr.sync_inbound_pin("wg0", &udp_reply, t0 + Duration::from_secs(40));

        // At t0+70s: closing TCP pin (last_active t0+5s + 15s = t0+20s) must be pruned,
        // while inbound-refreshed UDP pin (last_active t0+40s + 60s = t0+100s) must remain!
        mgr.prune_expired(t0 + Duration::from_secs(70));
        assert!(
            !mgr.pinned_flows.contains_key(&(6, tcp_key)),
            "remote TCP RST must mark pin closing so it expires in 15s"
        );
        assert!(
            mgr.pinned_flows.contains_key(&(17, udp_key)),
            "inbound UDP traffic must keep pinned flow synchronized with NAT table"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn l3_bypass_pending_eviction_and_closed_channel_cooldown() {
        let mut mgr = L3BypassManager::new();
        let t0 = Instant::now();
        let client = IpAddr::V4(Ipv4Addr::new(192, 168, 90, 5));
        let remote = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
        let key = FlowKey {
            src: SocketAddr::new(client, 51234),
            dst: SocketAddr::new(remote, 443),
        };
        let mut syn = vec![0u8; 40];
        syn[0] = 0x45;
        syn[2..4].copy_from_slice(&40u16.to_be_bytes());
        syn[8] = 64;
        syn[9] = 6;
        syn[12..16].copy_from_slice(&[192, 168, 90, 5]);
        syn[16..20].copy_from_slice(&[1, 1, 1, 1]);
        syn[20..22].copy_from_slice(&51234u16.to_be_bytes());
        syn[22..24].copy_from_slice(&443u16.to_be_bytes());
        syn[32] = 0x50;
        syn[33] = 0x02;

        // 1. Stage SYN on wg0, then re-route to wg1 (calling remove_nat_flow + replacing pin)
        mgr.pinned_flows.insert(
            (6, key),
            L3PinnedFlow {
                leaf_tag: Arc::from("wg0"),
                last_active: t0,
                is_tcp: true,
                closing: false,
            },
        );
        mgr.pending
            .entry(Arc::from("wg0"))
            .or_default()
            .push_back(syn.clone());
        // Simulate re-routing to wg1 (plus also keep a second unpinned copy to verify double guard)
        mgr.remove_nat_flow("wg0", 6, key);
        assert!(mgr.pending.get("wg0").unwrap().is_empty());
        mgr.pending.get_mut("wg0").unwrap().push_back(syn);
        mgr.pinned_flows.get_mut(&(6, key)).unwrap().leaf_tag = Arc::from("wg1");

        let (tx_out, mut rx_out) = mpsc::channel::<Vec<u8>>(8);
        let (_tx_in, rx_in) = mpsc::channel::<Vec<u8>>(8);
        let info = awgm_proto::L3TunnelInfo {
            local_v4: Some(Ipv4Addr::new(172, 16, 0, 2)),
            local_v6: None,
            mtu: 1280,
            nat_port_min: 40_000,
            nat_port_max: 45_999,
        };
        let tx_bytes = Arc::new(AtomicU64::new(0));
        mgr.handle_open_result(
            Arc::from("wg0"),
            Ok(L3Channel {
                info,
                tx: tx_out,
                rx: rx_in,
            }),
            -1,
            &tx_bytes,
        );
        assert!(
            rx_out.try_recv().is_err(),
            "stale staged SYN for re-routed flow must not be forwarded"
        );
        assert!(
            mgr.attached.get("wg0").unwrap().nat.is_empty(),
            "stale staged SYN must not allocate a NAT entry"
        );

        // 2. Closing tx_out causes prune_expired to enter cooldown and unpin wg0 flows
        mgr.pinned_flows.insert(
            (
                6,
                FlowKey {
                    src: SocketAddr::new(client, 51235),
                    dst: SocketAddr::new(remote, 443),
                },
            ),
            L3PinnedFlow {
                leaf_tag: Arc::from("wg0"),
                last_active: Instant::now(),
                is_tcp: true,
                closing: false,
            },
        );
        drop(rx_out);
        mgr.prune_expired(Instant::now());
        assert!(!mgr.attached.contains_key("wg0"));
        assert!(mgr.failed_until.contains_key("wg0"));
        assert!(
            mgr.pinned_flows
                .values()
                .all(|f| f.leaf_tag.as_ref() != "wg0")
        );

        // 3. handle_open_result receiving an already-closed tx enters cooldown immediately
        let (dead_tx, dead_rx) = mpsc::channel::<Vec<u8>>(1);
        drop(dead_rx);
        let (_in2, rx_in2) = mpsc::channel::<Vec<u8>>(1);
        mgr.handle_open_result(
            Arc::from("wg2"),
            Ok(L3Channel {
                info,
                tx: dead_tx,
                rx: rx_in2,
            }),
            -1,
            &tx_bytes,
        );
        assert!(!mgr.attached.contains_key("wg2"));
        assert!(mgr.failed_until.contains_key("wg2"));
    }
}
