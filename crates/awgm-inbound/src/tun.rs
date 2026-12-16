use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::sync::atomic::AtomicU32;
use std::sync::atomic::Ordering;
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
#[cfg(any(target_os = "linux", test))]
use smoltcp::iface::PollResult;
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Checksum, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, State as TcpState};
use smoltcp::time::{Duration as SmolDuration, Instant as SmolInstant};
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address, Ipv6Address};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;
use tokio::sync::mpsc::{self, OwnedPermit};
#[cfg(target_os = "linux")]
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use awgm_proto::config::{InboundConfig, TunChannelConfig, TunMuxConfig};
use awgm_proto::{FircEvent, L3Channel, L3RxPacket, Network, OutboundRef, TargetAddr};
use awgm_router::{MatchContext, RouteAction};

#[cfg(target_os = "linux")]
use crate::l3_nat::{FastBuildHasher, FastHashMap};
use crate::l3_nat::{InboundNatMeta, L3NatTable, OutboundNatAction};
use crate::relay::{InboundRuntime, relay_tcp, relay_tcp_forced};

#[cfg(target_pointer_width = "64")]
const MAX_TUN_TCP_FLOWS: usize = 1024;
#[cfg(not(target_pointer_width = "64"))]
const MAX_TUN_TCP_FLOWS: usize = 128;
#[cfg(target_os = "linux")]
const MAX_TUN_SYN_HALF_OPEN: usize = 64;
#[cfg(all(target_os = "linux", target_pointer_width = "64"))]
const MAX_TUN_UDP_FLOWS: usize = 1024;
#[cfg(all(target_os = "linux", not(target_pointer_width = "64")))]
const MAX_TUN_UDP_FLOWS: usize = 128;
#[cfg(all(target_os = "linux", target_pointer_width = "64"))]
const TUN_UDP_EVICT_BATCH: usize = 32;
#[cfg(all(target_os = "linux", not(target_pointer_width = "64")))]
const TUN_UDP_EVICT_BATCH: usize = 16;
#[cfg(target_os = "linux")]
const TUN_UDP_CAP_PRUNE_MIN_INTERVAL: Duration = Duration::from_millis(500);
#[cfg(all(target_os = "linux", target_pointer_width = "64"))]
const TUN_UDP_CHAN_CAP: usize = 32;
#[cfg(all(target_os = "linux", not(target_pointer_width = "64")))]
const TUN_UDP_CHAN_CAP: usize = 8;
#[cfg(all(target_os = "linux", target_pointer_width = "64"))]
const TUN_UDP_REPLY_CHAN_CAP: usize = 512;
#[cfg(all(target_os = "linux", not(target_pointer_width = "64")))]
const TUN_UDP_REPLY_CHAN_CAP: usize = 128;
#[cfg(target_pointer_width = "64")]
const MAX_L3_PINNED_FLOWS: usize = 4096;
#[cfg(not(target_pointer_width = "64"))]
const MAX_L3_PINNED_FLOWS: usize = 1024;
const MAX_L3_STAGED_PACKETS: usize = 32;
#[cfg(target_pointer_width = "64")]
const MAX_RX_POOL: usize = 128;
#[cfg(not(target_pointer_width = "64"))]
const MAX_RX_POOL: usize = 64;
#[cfg(any(target_os = "linux", test))]
const MAX_SMOLTCP_EGRESS_ROUNDS: usize = 64;
#[cfg(all(target_os = "linux", target_pointer_width = "64"))]
const MAX_TUN_TX_BACKLOG: usize = 256;
#[cfg(all(target_os = "linux", not(target_pointer_width = "64")))]
const MAX_TUN_TX_BACKLOG: usize = 128;
#[cfg(target_pointer_width = "64")]
const TUN_CHAN_CHUNK_BYTES: usize = 64 * 1024;
#[cfg(not(target_pointer_width = "64"))]
const TUN_CHAN_CHUNK_BYTES: usize = 16 * 1024;
#[cfg(all(target_os = "linux", target_pointer_width = "64"))]
const TUN_CHAN_SLOTS: usize = 16;
#[cfg(all(target_os = "linux", not(target_pointer_width = "64")))]
const TUN_CHAN_SLOTS: usize = 2;
// Per-flow smoltcp buffers are allocated per active flow (worst case `MAX_TUN_TCP_FLOWS * (RX + TX)`:
// ~192 MiB on 64-bit, ~6 MiB on 32-bit MIPS; adding `pending_down` up to `16 KiB` and
// `TUN_CHAN_SLOTS = 2` `from_relay` / `to_relay` channels (`2 * 16 KiB` each) bounds 32-bit
// worst-case bidirectional TUN TCP peak to ~16 MiB at 128 active flows, while idle DirCopy flows
// release pooled buffers immediately).
// RX (client upload) is smaller than TX (download to client) since LAN RTT is tiny.
#[cfg(target_pointer_width = "64")]
const TUN_TCP_RX_BUF_BYTES: usize = 64 * 1024;
#[cfg(target_pointer_width = "64")]
const TUN_TCP_TX_BUF_BYTES: usize = 128 * 1024;
#[cfg(not(target_pointer_width = "64"))]
const TUN_TCP_RX_BUF_BYTES: usize = 16 * 1024;
#[cfg(not(target_pointer_width = "64"))]
const TUN_TCP_TX_BUF_BYTES: usize = 32 * 1024;
/// Upper bound on establishing an upstream UDP session (blackholed servers must not pin flows).
const TUN_UDP_DIAL_TIMEOUT: Duration = Duration::from_secs(10);
/// Upper bound on sending a single UDP datagram over a potentially stalled TCP-tunneled outbound.
#[cfg(target_os = "linux")]
const TUN_UDP_SEND_TIMEOUT: Duration = Duration::from_secs(10);

/// Cross-architecture `TUNSETIFF` ioctl constant (`_IOW('T', 202, int)`):
/// MIPS uses `_IOC_WRITE = 0x8000_0000`, while x86_64/aarch64 use `0x4000_0000`.
#[cfg(all(target_os = "linux", any(target_arch = "mips", target_arch = "mips64")))]
const TUNSETIFF: libc::c_ulong = 0x8004_54ca;
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "mips", target_arch = "mips64"))
))]
const TUNSETIFF: libc::c_ulong = 0x4004_54ca;

/// Cross-architecture `TUNSETOFFLOAD` ioctl constant (`_IOW('T', 208, unsigned int)`).
#[cfg(all(target_os = "linux", any(target_arch = "mips", target_arch = "mips64")))]
const TUNSETOFFLOAD: libc::c_ulong = 0x8004_54d0;
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "mips", target_arch = "mips64"))
))]
const TUNSETOFFLOAD: libc::c_ulong = 0x4004_54d0;

#[cfg(target_os = "linux")]
const IFF_TUN: libc::c_short = 0x0001;
#[cfg(target_os = "linux")]
const IFF_NO_PI: libc::c_short = 0x1000;
#[cfg(target_os = "linux")]
const IFF_VNET_HDR: libc::c_short = 0x4000;

#[cfg(target_os = "linux")]
const TUN_F_CSUM: libc::c_ulong = 0x01;
#[cfg(target_os = "linux")]
const TUN_F_TSO4: libc::c_ulong = 0x02;
#[cfg(target_os = "linux")]
const TUN_F_TSO6: libc::c_ulong = 0x04;

#[cfg(any(target_os = "linux", test))]
const VIRTIO_NET_HDR_LEN: usize = 10;
#[cfg(any(target_os = "linux", test))]
const VIRTIO_NET_HDR_F_NEEDS_CSUM: u8 = 1;
#[cfg(any(target_os = "linux", test))]
const VIRTIO_NET_HDR_GSO_NONE: u8 = 0;
#[cfg(any(target_os = "linux", test))]
const VIRTIO_NET_HDR_GSO_TCPV4: u8 = 1;
#[cfg(any(target_os = "linux", test))]
const VIRTIO_NET_HDR_GSO_TCPV6: u8 = 4;
#[cfg(any(target_os = "linux", test))]
const VIRTIO_NET_HDR_GSO_ECN: u8 = 0x80;

#[cfg(all(any(target_os = "linux", test), target_pointer_width = "64"))]
const MAX_TX_GSO_BYTES: usize = 60 * 1024;
#[cfg(all(any(target_os = "linux", test), not(target_pointer_width = "64")))]
const MAX_TX_GSO_BYTES: usize = 32 * 1024;

#[cfg(target_pointer_width = "64")]
const TUN_CHAN_BUF_POOL_MAX: usize = 32;
#[cfg(not(target_pointer_width = "64"))]
const TUN_CHAN_BUF_POOL_MAX: usize = 16;

static TUN_CHAN_BUF_POOL: std::sync::Mutex<Vec<Vec<u8>>> = std::sync::Mutex::new(Vec::new());

#[inline]
fn tun_chan_buf_take_copy(src: &[u8]) -> Vec<u8> {
    let pooled = if src.len() <= TUN_CHAN_CHUNK_BYTES {
        TUN_CHAN_BUF_POOL
            .lock()
            .ok()
            .and_then(|mut pool| pool.pop())
    } else {
        None
    };
    let mut v = match pooled {
        Some(mut v) => {
            v.clear();
            if v.capacity() < src.len() {
                v.reserve_exact(src.len());
            }
            v
        }
        None => Vec::with_capacity(src.len().max(4096)),
    };
    v.extend_from_slice(src);
    v
}

#[inline]
fn tun_chan_buf_recycle(mut buf: Vec<u8>) {
    let cap = buf.capacity();
    if (4096..=TUN_CHAN_CHUNK_BYTES).contains(&cap)
        && let Ok(mut pool) = TUN_CHAN_BUF_POOL.lock()
        && pool.len() < TUN_CHAN_BUF_POOL_MAX
    {
        buf.clear();
        pool.push(buf);
    }
}

#[cfg(target_os = "linux")]
const ZERO_VNET_HDR: [u8; VIRTIO_NET_HDR_LEN] = [0u8; VIRTIO_NET_HDR_LEN];

/// Linux `struct virtio_net_hdr` (10 bytes, host-endian fields when `IFF_VNET_HDR` is active).
#[cfg(any(target_os = "linux", test))]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct VirtioNetHdr {
    flags: u8,
    gso_type: u8,
    hdr_len: u16,
    gso_size: u16,
    csum_start: u16,
    csum_offset: u16,
}

#[cfg(any(target_os = "linux", test))]
impl VirtioNetHdr {
    #[inline]
    fn from_bytes(buf: &[u8]) -> Self {
        Self {
            flags: buf[0],
            gso_type: buf[1],
            hdr_len: u16::from_ne_bytes([buf[2], buf[3]]),
            gso_size: u16::from_ne_bytes([buf[4], buf[5]]),
            csum_start: u16::from_ne_bytes([buf[6], buf[7]]),
            csum_offset: u16::from_ne_bytes([buf[8], buf[9]]),
        }
    }

    #[inline]
    fn to_bytes(self) -> [u8; VIRTIO_NET_HDR_LEN] {
        let mut out = [0u8; VIRTIO_NET_HDR_LEN];
        out[0] = self.flags;
        out[1] = self.gso_type;
        out[2..4].copy_from_slice(&self.hdr_len.to_ne_bytes());
        out[4..6].copy_from_slice(&self.gso_size.to_ne_bytes());
        out[6..8].copy_from_slice(&self.csum_start.to_ne_bytes());
        out[8..10].copy_from_slice(&self.csum_offset.to_ne_bytes());
        out
    }
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Default)]
struct TunOffloadCaps {
    vnet_hdr: bool,
    rx_gso: bool,
    tx_gso: bool,
}

/// Type-safe Linux `/dev/net/tun` writer that enforces 10-byte `VirtioNetHdr` framing on every
/// `write`/`writev` when `IFF_VNET_HDR` is active.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug)]
struct TunSink {
    fd: libc::c_int,
    vnet_hdr: bool,
    tx_gso: bool,
}

#[cfg(target_os = "linux")]
impl TunSink {
    #[cfg(test)]
    const fn plain(fd: libc::c_int) -> Self {
        Self {
            fd,
            vnet_hdr: false,
            tx_gso: false,
        }
    }

    const fn with_caps(fd: libc::c_int, caps: TunOffloadCaps) -> Self {
        Self {
            fd,
            vnet_hdr: caps.vnet_hdr,
            tx_gso: caps.tx_gso,
        }
    }

    #[inline]
    fn write_plain(self, pkt: &[u8]) -> io::Result<usize> {
        if !self.vnet_hdr {
            return write_fd_nonblock(self.fd, pkt);
        }
        writev_fd_nonblock(self.fd, &ZERO_VNET_HDR, pkt)
    }

    #[inline]
    fn write_framed(self, framed: &[u8]) -> io::Result<usize> {
        write_fd_nonblock(self.fd, framed)
    }
}

#[cfg(any(target_os = "linux", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RxCsumMode {
    /// Packet already carries a valid L4 checksum.
    Valid,
    /// Single packet received with `VIRTIO_NET_HDR_F_NEEDS_CSUM`.
    Partial { csum_start: u16, csum_offset: u16 },
    /// TCP segment produced by splitting an RX GSO super-packet (TCP checksum uncomputed).
    NeedsFullTcp,
}

#[cfg(any(target_os = "linux", test))]
impl RxCsumMode {
    /// Completes any deferred L4 checksum before forwarding raw IP packets across L3-bypass
    /// tunnels (`WireGuard` / `AWG` / `MASQUE`).
    #[inline]
    fn complete_for_l3(self, pkt: &mut [u8]) {
        match self {
            Self::Valid => {}
            Self::Partial {
                csum_start,
                csum_offset,
            } => complete_partial_csum(pkt, csum_start as usize, csum_offset as usize),
            Self::NeedsFullTcp => fill_tcp_checksum(pkt),
        }
    }
}

/// Default interface name for `sing-box` `"type": "tun"` inbounds when `interface_name` is omitted.
pub const DEFAULT_TUN_INTERFACE_NAME: &str = "awgm0";

fn parse_tun_udp_timeout(raw: Option<&str>) -> Duration {
    const DEFAULT_TUN_UDP_IDLE: Duration = Duration::from_secs(60);
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return DEFAULT_TUN_UDP_IDLE;
    };
    let parsed = if let Some(v) = s.strip_suffix("ms") {
        v.trim().parse::<u64>().ok().map(Duration::from_millis)
    } else if let Some(v) = s.strip_suffix('s') {
        v.trim().parse::<u64>().ok().map(Duration::from_secs)
    } else if let Some(v) = s.strip_suffix('m') {
        v.trim()
            .parse::<u64>()
            .ok()
            .map(|m| Duration::from_secs(m.saturating_mul(60)))
    } else if let Some(v) = s.strip_suffix('h') {
        v.trim()
            .parse::<u64>()
            .ok()
            .map(|h| Duration::from_secs(h.saturating_mul(3600)))
    } else {
        s.parse::<u64>().ok().map(Duration::from_secs)
    };
    parsed
        .unwrap_or(DEFAULT_TUN_UDP_IDLE)
        .clamp(Duration::from_secs(10), Duration::from_secs(1800))
}

/// Launches a single `sing-box` `"type": "tun"` inbound.
pub async fn run_tun_inbound(cfg: InboundConfig, rt: Arc<InboundRuntime>) -> Result<()> {
    let iface_name = cfg
        .interface_name
        .clone()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_TUN_INTERFACE_NAME.to_string());
    let mtu = cfg.mtu.unwrap_or(1400).clamp(576, 9000) as usize;
    let udp_idle_timeout = parse_tun_udp_timeout(cfg.udp_timeout.as_deref());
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
        udp_idle_timeout,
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
        Duration::from_secs(60),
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
    _udp_idle_timeout: Duration,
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
    udp_idle_timeout: Duration,
    forced_outbound: Option<String>,
    rt: Arc<InboundRuntime>,
    emit_firc: Option<FircEventSink>,
    ready_tx: Option<tokio::sync::oneshot::Sender<Result<String>>>,
) -> Result<()> {
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
    use tokio::io::unix::AsyncFd;

    let (raw_fd, actual_name, offload_caps) =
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
        "TUN '{}' ready on interface '{}' (mtu={}, vnet_hdr={}, rx_gso={}, tx_gso={})",
        tag,
        actual_name,
        mtu,
        offload_caps.vnet_hdr,
        offload_caps.rx_gso,
        offload_caps.tx_gso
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

    let tun_sink = TunSink::with_caps(async_fd.as_raw_fd(), offload_caps);
    let mut device = VirtualTunDevice::new_direct_with_sink(mtu, tun_sink);
    let mut iface_cfg = IfaceConfig::new(HardwareAddress::Ip);
    iface_cfg.random_seed = random_smoltcp_seed();
    let start_instant = Instant::now();
    let mut iface = Interface::new(iface_cfg, &mut device, smol_now(start_instant));
    iface.set_any_ip(true);
    iface.update_ip_addrs(|ips| {
        let _ = ips.push(IpCidr::new(IpAddress::v4(10, 0, 0, 1), 0));
        let _ = ips.push(IpCidr::new(IpAddress::v6(0xfd00, 0, 0, 0, 0, 0, 0, 1), 0));
    });
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(10, 0, 0, 1));
    let _ = iface
        .routes_mut()
        .add_default_ipv6_route(Ipv6Address::new(0xfd00, 0, 0, 0, 0, 0, 0, 1));

    let mut sockets = SocketSet::new(vec![]);
    let mut tcp_flows: HashMap<FlowKey, TcpFlowEntry> = HashMap::new();
    let mut udp_flows: HashMap<FlowKey, UdpFlowEntry> = HashMap::new();
    let mut l3_mgr = L3BypassManager::new(offload_caps.tx_gso);

    let wake_notify = Arc::new(Notify::new());
    let tcp_relay_sem = Arc::new(Semaphore::new(MAX_TUN_TCP_FLOWS));
    let mut tcp_relay_tasks: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();
    let udp_relay_sem = Arc::new(Semaphore::new(MAX_TUN_UDP_FLOWS));
    let (udp_tx_pkt, mut udp_rx_pkt) = mpsc::channel::<Vec<u8>>(TUN_UDP_REPLY_CHAN_CAP);

    let mut tx_bytes: u64 = 0;
    let mut rx_bytes: u64 = 0;
    let mut last_firc_report = Instant::now();
    let pkt_buf_len = if offload_caps.vnet_hdr {
        65_535 + VIRTIO_NET_HDR_LEN + 64
    } else {
        mtu + 128
    };
    let mut pkt_buf = vec![0u8; pkt_buf_len];
    let mut gso_seg_buf = if offload_caps.rx_gso {
        Vec::with_capacity(mtu + 128)
    } else {
        Vec::new()
    };
    let mut need_rx_poll = true;
    let mut tcp_dirty = true;
    let mut dead_flows: Vec<FlowKey> = Vec::new();
    let mut aborted_flows: Vec<FlowKey> = Vec::new();
    let mut last_udp_cap_prune: Option<Instant> = None;
    let mut next_smol_poll: Option<SmolInstant> = Some(SmolInstant::ZERO);
    let mut next_sleep_at = tokio::time::Instant::now() + Duration::from_secs(2);
    let loop_sleep = tokio::time::sleep_until(next_sleep_at);
    tokio::pin!(loop_sleep);
    let mut cached_now = Instant::now();
    let mut clock_tick: u32 = 0;

    loop {
        let was_tx_full = device.tx_queue.len() >= MAX_TUN_TX_BACKLOG;
        device.flush_tx_queue();
        if was_tx_full && device.tx_queue.len() < MAX_TUN_TX_BACKLOG {
            need_rx_poll = true;
        }
        let need_precise_clock =
            !tcp_flows.is_empty() || !device.rx_queue.is_empty() || tcp_dirty || need_rx_poll;
        if need_precise_clock || (clock_tick & 31) == 0 {
            cached_now = Instant::now();
        }
        clock_tick = clock_tick.wrapping_add(1);
        let now = if need_precise_clock {
            smol_now_at(start_instant, cached_now)
        } else {
            SmolInstant::ZERO
        };
        if !tcp_dirty && !tcp_flows.is_empty() && next_smol_poll.is_some_and(|at| at <= now) {
            tcp_dirty = true;
        }
        let run_tcp_pass = tcp_dirty || !device.rx_queue.is_empty() || need_rx_poll;
        if run_tcp_pass {
            if should_poll_smoltcp(
                need_rx_poll,
                !device.rx_queue.is_empty(),
                !tcp_flows.is_empty(),
                now,
                next_smol_poll,
            ) {
                poll_smoltcp_burst(&mut iface, now, &mut device, &mut sockets);
                need_rx_poll = false;
            }

            let mut any_tcp_activity = false;
            dead_flows.clear();
            aborted_flows.clear();
            let loop_now = cached_now;
            for (key, flow) in tcp_flows.iter_mut() {
                let sock = sockets.get_mut::<tcp::Socket>(flow.handle);
                let mut aborted_now = false;

                // Spawn deferred `relay_tcp` only once the client completes the 3-way TCP handshake
                // (leaving `SynReceived`), preventing half-open SYN floods or immediately-reset
                // `Closed` sockets (with no unread data) from dialing upstreams.
                if sock.state() == TcpState::Closed && !sock.can_recv() {
                    flow.pending_relay = None;
                } else if !matches!(sock.state(), TcpState::SynReceived | TcpState::Listen)
                    && let Some(stream) = flow.pending_relay.take()
                {
                    if let Ok(permit) = Arc::clone(&tcp_relay_sem).try_acquire_owned() {
                        spawn_tun_tcp_relay(
                            &mut tcp_relay_tasks,
                            Arc::clone(&rt),
                            tag.clone(),
                            forced_outbound.clone(),
                            sniff,
                            sniff_override,
                            *key,
                            stream,
                            permit,
                        );
                    } else {
                        sock.abort();
                        aborted_now = true;
                        any_tcp_activity = true;
                    }
                }

                // C4 + M2: Drain all immediately available slices while channel has capacity
                // (reserving BEFORE dequeuing so backpressure shrinks TCP receive window losslessly).
                // Use `sock.recv` closure so bytes copy directly out of smoltcp's ring buffer without
                // zero-filling a fresh Vec first.
                let mut sender_closed = false;
                while sock.can_recv() {
                    let Some(sender) = &flow.to_relay else {
                        break;
                    };
                    match sender.try_reserve() {
                        Ok(permit) => {
                            match sock.recv(|data| {
                                let take = data.len().min(TUN_CHAN_CHUNK_BYTES);
                                (take, tun_chan_buf_take_copy(&data[..take]))
                            }) {
                                Ok(tmp) if !tmp.is_empty() => {
                                    tx_bytes = tx_bytes.wrapping_add(tmp.len() as u64);
                                    permit.send(tmp);
                                    any_tcp_activity = true;
                                }
                                _ => break,
                            }
                        }
                        Err(mpsc::error::TrySendError::Full(())) => break,
                        Err(mpsc::error::TrySendError::Closed(())) => {
                            sender_closed = true;
                            break;
                        }
                    }
                }
                if sender_closed || flow.to_relay.as_ref().is_some_and(|tx| tx.is_closed()) {
                    flow.to_relay = None;
                } else if tcp_peer_closed_upload(sock) && flow.to_relay.is_some() {
                    // H4: Client sent FIN (half-close); drop to_relay so ChannelStream::poll_read gets EOF.
                    flow.to_relay = None;
                }

                // relay -> smoltcp (download from remote server)
                let mut down_pushed = false;
                while sock.can_send() {
                    if flow.pending_down_pos < flow.pending_down.len() {
                        if let Ok(sent) =
                            sock.send_slice(&flow.pending_down[flow.pending_down_pos..])
                        {
                            if sent > 0 {
                                rx_bytes = rx_bytes.wrapping_add(sent as u64);
                                flow.pending_down_pos += sent;
                                any_tcp_activity = true;
                                down_pushed = true;
                                if flow.pending_down_pos >= flow.pending_down.len() {
                                    let done = std::mem::take(&mut flow.pending_down);
                                    tun_chan_buf_recycle(done);
                                    flow.pending_down_pos = 0;
                                } else {
                                    break;
                                }
                            } else {
                                break;
                            }
                        } else {
                            break;
                        }
                    }
                    match flow.from_relay.try_recv() {
                        Ok(chunk) if chunk.is_empty() => {
                            tun_chan_buf_recycle(chunk);
                            flow.down_eof = true;
                            sock.close();
                            any_tcp_activity = true;
                            break;
                        }
                        Ok(chunk) => {
                            if let Ok(sent) = sock.send_slice(&chunk) {
                                if sent > 0 {
                                    rx_bytes = rx_bytes.wrapping_add(sent as u64);
                                    any_tcp_activity = true;
                                    down_pushed = true;
                                }
                                if sent < chunk.len() {
                                    let old = std::mem::replace(&mut flow.pending_down, chunk);
                                    tun_chan_buf_recycle(old);
                                    flow.pending_down_pos = sent;
                                    break;
                                }
                                tun_chan_buf_recycle(chunk);
                            } else {
                                tun_chan_buf_recycle(chunk);
                            }
                        }
                        Err(mpsc::error::TryRecvError::Empty) => break,
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            flow.down_eof = true;
                            sock.close();
                            any_tcp_activity = true;
                            break;
                        }
                    }
                }

                // Reap zombie flows whose relay has already exited while undelivered download chunks
                // remain stuck behind a WIN=0 / full smoltcp tx_buffer for >= 30s.
                if check_stalled_download_drain(flow, sock, down_pushed, loop_now) {
                    aborted_now = true;
                    any_tcp_activity = true;
                }

                // H2: Only close after ALL buffered download chunks in `from_relay` and
                // `pending_down` have been drained into smoltcp (`is_closed()` alone is true
                // while buffered chunks remain in the channel!). Check both CloseWait and
                // Established so relay-initiated shutdowns also close cleanly once drained.
                if !aborted_now
                    && matches!(
                        sock.state(),
                        TcpState::CloseWait | TcpState::Established | TcpState::SynReceived
                    )
                    && flow.pending_relay.is_none()
                    && flow.pending_down_pos >= flow.pending_down.len()
                    && (flow.down_eof
                        || (flow.from_relay.is_closed() && flow.from_relay.is_empty()))
                {
                    if sock.state() == TcpState::SynReceived
                        && flow.to_relay.as_ref().is_none_or(|tx| tx.is_closed())
                    {
                        sock.abort();
                        aborted_now = true;
                    } else {
                        sock.close();
                    }
                    any_tcp_activity = true;
                }
                // Abort orphaned SynReceived (uncompleted handshake) or FIN_WAIT_2/Closing/LastAck
                // sockets that smoltcp does not time out on its own, preventing slow fd/RAM leaks.
                if !aborted_now {
                    match sock.state() {
                        TcpState::SynReceived
                            if loop_now.duration_since(flow.created_at)
                                >= Duration::from_secs(15) =>
                        {
                            sock.abort();
                            aborted_now = true;
                            any_tcp_activity = true;
                        }
                        TcpState::FinWait1
                        | TcpState::FinWait2
                        | TcpState::Closing
                        | TcpState::LastAck => {
                            let since = *flow.closing_since.get_or_insert(loop_now);
                            if loop_now.duration_since(since) >= Duration::from_secs(30) {
                                sock.abort();
                                aborted_now = true;
                                any_tcp_activity = true;
                            }
                        }
                        _ => {}
                    }
                }
                if aborted_now {
                    // Defer removal until AFTER `poll_smoltcp_burst` so smoltcp actually emits the
                    // queued TCP RST packet onto `/dev/net/tun` before the socket is destroyed.
                    aborted_flows.push(*key);
                } else if tcp_flow_is_dead(
                    sock,
                    flow.to_relay.as_ref().is_some_and(|tx| !tx.is_closed()),
                ) {
                    dead_flows.push(*key);
                }
            }
            for key in dead_flows.drain(..) {
                if let Some(flow) = tcp_flows.remove(&key) {
                    sockets.remove(flow.handle);
                    any_tcp_activity = true;
                }
            }

            if any_tcp_activity || !aborted_flows.is_empty() || !device.rx_queue.is_empty() {
                poll_smoltcp_burst(
                    &mut iface,
                    smol_now(start_instant),
                    &mut device,
                    &mut sockets,
                );
            }
            for key in aborted_flows.drain(..) {
                if let Some(flow) = tcp_flows.remove(&key) {
                    sockets.remove(flow.handle);
                }
            }
            tcp_dirty = false;
        }

        device.flush_tx_queue();
        for _ in 0..128 {
            let Ok(udp_reply) = udp_rx_pkt.try_recv() else {
                break;
            };
            rx_bytes = rx_bytes.wrapping_add(udp_reply.len() as u64);
            let _ = tun_sink.write_plain(&udp_reply);
        }
        l3_mgr.drain_ready(tun_sink, &mut tx_bytes);
        l3_mgr.flush_outbound(&mut tx_bytes);
        let l3_rx_budget = if tcp_flows.is_empty() { 256 } else { 128 };
        l3_mgr.drain_inbound(tun_sink, &mut rx_bytes, l3_rx_budget, cached_now);

        if cached_now.saturating_duration_since(last_firc_report) >= Duration::from_secs(2) {
            cached_now = Instant::now();
            if let Some(emit) = &emit_firc {
                let tx_delta = std::mem::take(&mut tx_bytes).min(u32::MAX as u64) as u32;
                let rx_delta = std::mem::take(&mut rx_bytes).min(u32::MAX as u64) as u32;
                if rx_delta > 0 || tx_delta > 0 {
                    emit(&FircEvent::Bytes {
                        rx: rx_delta,
                        tx: tx_delta,
                    });
                }
            } else {
                tx_bytes = 0;
                rx_bytes = 0;
            }
            // H1: Use `.elapsed()` instead of `Instant::now() - Duration` to prevent boot-time
            // underflow panics on Linux routers when `CLOCK_MONOTONIC` uptime < 60s.
            udp_flows.retain(|_, v| !v.tx.is_closed());
            l3_mgr.prune_expired(cached_now);
            last_firc_report = cached_now;
        }

        if run_tcp_pass {
            let poll_now = smol_now(start_instant);
            next_smol_poll = if tcp_flows.is_empty() {
                None
            } else {
                iface.poll_at(poll_now, &sockets)
            };
            let wait_dur = if tcp_flows.is_empty() {
                Duration::from_secs(2)
            } else {
                match next_smol_poll {
                    Some(at) if at <= poll_now => Duration::from_millis(1),
                    Some(at) => Duration::from_micros(
                        (at - poll_now).total_micros().clamp(1_000, 1_000_000),
                    ),
                    None => Duration::from_secs(1),
                }
            };

            let desired_deadline = tokio::time::Instant::now() + wait_dur;
            if desired_deadline < next_sleep_at {
                next_sleep_at = desired_deadline;
                loop_sleep.as_mut().reset(next_sleep_at);
            }
        }

        let has_active_l3_rx = l3_mgr.has_active_rx();
        tokio::select! {
            Some(_) = tcp_relay_tasks.join_next(), if !tcp_relay_tasks.is_empty() => {
                while tcp_relay_tasks.try_join_next().is_some() {}
            }
            _ = &mut loop_sleep => {
                cached_now = Instant::now();
                need_rx_poll = true;
                tcp_dirty = true;
                next_sleep_at = tokio::time::Instant::from_std(cached_now) + Duration::from_secs(2);
                loop_sleep.as_mut().reset(next_sleep_at);
            }
            _ = wake_notify.notified() => {
                tcp_dirty = true;
            }
            writable = async_fd.writable(), if !device.tx_queue.is_empty() => {
                let mut guard = writable?;
                let was_full = device.tx_queue.len() >= MAX_TUN_TX_BACKLOG;
                if device.flush_tx_queue() {
                    guard.clear_ready();
                }
                if was_full && device.tx_queue.len() < MAX_TUN_TX_BACKLOG {
                    need_rx_poll = true;
                    tcp_dirty = true;
                }
            }
            Some((leaf_tag, open_res)) = l3_mgr.ready_rx.recv() => {
                l3_mgr.handle_open_result(leaf_tag, open_res, tun_sink, &mut tx_bytes);
                l3_mgr.drain_ready(tun_sink, &mut tx_bytes);
            }
            (leaf_tag, pkts) = poll_l3_inbound(&mut l3_mgr.attached, &mut l3_mgr.rx_poll_cursor), if has_active_l3_rx => {
                let first_n = pkts.len();
                let l3_rx_budget = if tcp_flows.is_empty() { 256 } else { 128 };
                l3_mgr.handle_inbound_batch(&leaf_tag, pkts, tun_sink, &mut rx_bytes, cached_now);
                if first_n < l3_rx_budget {
                    l3_mgr.drain_inbound(tun_sink, &mut rx_bytes, l3_rx_budget - first_n, cached_now);
                } else {
                    l3_mgr.flush_inbound_coalescer(tun_sink);
                }
            }
            Some(udp_reply) = udp_rx_pkt.recv() => {
                rx_bytes = rx_bytes.wrapping_add(udp_reply.len() as u64);
                let _ = tun_sink.write_plain(&udp_reply);
                for _ in 0..63 {
                    let Ok(more) = udp_rx_pkt.try_recv() else { break; };
                    rx_bytes = rx_bytes.wrapping_add(more.len() as u64);
                    let _ = tun_sink.write_plain(&more);
                }
            }
            readable = async_fd.readable() => {
                let mut guard = readable?;
                let batch_now = cached_now;
                let mut rx_budget: usize = 128;
                let mut rx_batch = TunRxBatchState {
                    tcp_dirty: &mut tcp_dirty,
                    tcp_reap_needed: false,
                    reaped_at_cap: false,
                    syn_half_open_count: None,
                    dead_scratch: &mut dead_flows,
                    last_udp_cap_prune: &mut last_udp_cap_prune,
                    tcp_relay_tasks: &mut tcp_relay_tasks,
                };
                while rx_budget > 0 && device.rx_queue.len() < 64 {
                    match read_fd_nonblock(async_fd.as_raw_fd(), &mut pkt_buf) {
                        Ok(n) => {
                            if offload_caps.vnet_hdr {
                                if n < VIRTIO_NET_HDR_LEN + 20 {
                                    break;
                                }
                                let vh = VirtioNetHdr::from_bytes(&pkt_buf[..VIRTIO_NET_HDR_LEN]);
                                let ip_raw = &pkt_buf[VIRTIO_NET_HDR_LEN..n];
                                let gso_base = vh.gso_type & !VIRTIO_NET_HDR_GSO_ECN;
                                if gso_base == VIRTIO_NET_HDR_GSO_NONE {
                                    let rx_csum = if (vh.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) != 0 {
                                        RxCsumMode::Partial {
                                            csum_start: vh.csum_start,
                                            csum_offset: vh.csum_offset,
                                        }
                                    } else {
                                        RxCsumMode::Valid
                                    };
                                    rx_budget = rx_budget.saturating_sub(1);
                                    handle_incoming_ip_packet(
                                        ip_raw,
                                        rx_csum,
                                        batch_now,
                                        tun_sink,
                                        mtu,
                                        &tag,
                                        sniff,
                                        sniff_override,
                                        udp_idle_timeout,
                                        forced_outbound.as_deref(),
                                        &rt,
                                        start_instant,
                                        &mut iface,
                                        &mut device,
                                        &mut sockets,
                                        &mut tcp_flows,
                                        &mut udp_flows,
                                        &mut l3_mgr,
                                        &wake_notify,
                                        &tcp_relay_sem,
                                        &udp_relay_sem,
                                        &udp_tx_pkt,
                                        &mut tx_bytes,
                                        &mut rx_batch,
                                    );
                                } else if gso_base == VIRTIO_NET_HDR_GSO_TCPV4 && vh.gso_size > 0 {
                                    let segs = split_rx_gso_tcpv4(
                                        ip_raw,
                                        vh,
                                        &mut gso_seg_buf,
                                        |seg| {
                                            handle_incoming_ip_packet(
                                                seg,
                                                RxCsumMode::NeedsFullTcp,
                                                batch_now,
                                                tun_sink,
                                                mtu,
                                                &tag,
                                                sniff,
                                                sniff_override,
                                                udp_idle_timeout,
                                                forced_outbound.as_deref(),
                                                &rt,
                                                start_instant,
                                                &mut iface,
                                                &mut device,
                                                &mut sockets,
                                                &mut tcp_flows,
                                                &mut udp_flows,
                                                &mut l3_mgr,
                                                &wake_notify,
                                                &tcp_relay_sem,
                                                &udp_relay_sem,
                                                &udp_tx_pkt,
                                                &mut tx_bytes,
                                                &mut rx_batch,
                                            );
                                        },
                                    );
                                    rx_budget = rx_budget.saturating_sub(segs.max(1));
                                } else if gso_base == VIRTIO_NET_HDR_GSO_TCPV6 && vh.gso_size > 0 {
                                    let segs = split_rx_gso_tcpv6(
                                        ip_raw,
                                        vh,
                                        &mut gso_seg_buf,
                                        |seg| {
                                            handle_incoming_ip_packet(
                                                seg,
                                                RxCsumMode::NeedsFullTcp,
                                                batch_now,
                                                tun_sink,
                                                mtu,
                                                &tag,
                                                sniff,
                                                sniff_override,
                                                udp_idle_timeout,
                                                forced_outbound.as_deref(),
                                                &rt,
                                                start_instant,
                                                &mut iface,
                                                &mut device,
                                                &mut sockets,
                                                &mut tcp_flows,
                                                &mut udp_flows,
                                                &mut l3_mgr,
                                                &wake_notify,
                                                &tcp_relay_sem,
                                                &udp_relay_sem,
                                                &udp_tx_pkt,
                                                &mut tx_bytes,
                                                &mut rx_batch,
                                            );
                                        },
                                    );
                                    rx_budget = rx_budget.saturating_sub(segs.max(1));
                                } else {
                                    rx_budget = rx_budget.saturating_sub(1);
                                }
                            } else {
                                if n < 20 {
                                    break;
                                }
                                let pkt = &pkt_buf[..n];
                                rx_budget = rx_budget.saturating_sub(1);
                                handle_incoming_ip_packet(
                                    pkt,
                                    RxCsumMode::Valid,
                                    batch_now,
                                    tun_sink,
                                    mtu,
                                    &tag,
                                    sniff,
                                    sniff_override,
                                    udp_idle_timeout,
                                    forced_outbound.as_deref(),
                                    &rt,
                                    start_instant,
                                    &mut iface,
                                    &mut device,
                                    &mut sockets,
                                    &mut tcp_flows,
                                    &mut udp_flows,
                                    &mut l3_mgr,
                                    &wake_notify,
                                    &tcp_relay_sem,
                                    &udp_relay_sem,
                                    &udp_tx_pkt,
                                    &mut tx_bytes,
                                    &mut rx_batch,
                                );
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            guard.clear_ready();
                            break;
                        }
                        Err(e) => return Err(e.into()),
                    }
                }
                l3_mgr.flush_outbound(&mut tx_bytes);
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    src: SocketAddr,
    dst: SocketAddr,
}

struct TcpFlowEntry {
    handle: SocketHandle,
    to_relay: Option<mpsc::Sender<Vec<u8>>>,
    from_relay: mpsc::Receiver<Vec<u8>>,
    pending_relay: Option<ChannelStream>,
    pending_down: Vec<u8>,
    pending_down_pos: usize,
    down_eof: bool,
    created_at: Instant,
    closing_since: Option<Instant>,
    drain_stalled_since: Option<Instant>,
}

/// Cryptographically randomized seed for smoltcp TCP ISN generation (RFC 6528).
fn random_smoltcp_seed() -> u64 {
    #[cfg(target_os = "linux")]
    {
        let mut buf = [0u8; 8];
        let n = unsafe { libc::getrandom(buf.as_mut_ptr().cast::<libc::c_void>(), buf.len(), 0) };
        if n == buf.len() as isize {
            let seed = u64::from_ne_bytes(buf);
            if seed != 0 {
                return seed;
            }
        }
    }
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u64(0x51a7_9b23);
    h.finish().max(1)
}

/// Abort a zombie flow whose relay task has already exited (`from_relay.is_closed()`) while
/// undelivered download bytes remain stuck behind a `WIN=0` / full `smoltcp` TX buffer for >= 30s.
/// Returns `true` when `sock.abort()` was invoked (caller must defer socket removal until after
/// `poll_smoltcp_burst` so the wire `RST` is transmitted).
#[cfg(any(target_os = "linux", test))]
fn check_stalled_download_drain(
    flow: &mut TcpFlowEntry,
    sock: &mut tcp::Socket<'_>,
    down_pushed: bool,
    now: Instant,
) -> bool {
    const STALLED_DRAIN_TIMEOUT: Duration = Duration::from_secs(30);
    let has_backlog =
        flow.pending_down_pos < flow.pending_down.len() || !flow.from_relay.is_empty();
    if down_pushed
        || flow.pending_relay.is_some()
        || !flow.from_relay.is_closed()
        || flow.to_relay.as_ref().is_some_and(|tx| !tx.is_closed())
        || !has_backlog
    {
        flow.drain_stalled_since = None;
        return false;
    }
    let since = *flow.drain_stalled_since.get_or_insert(now);
    if now.duration_since(since) >= STALLED_DRAIN_TIMEOUT {
        flow.pending_down.clear();
        flow.pending_down.shrink_to_fit();
        flow.pending_down_pos = 0;
        while flow.from_relay.try_recv().is_ok() {}
        flow.down_eof = true;
        flow.to_relay = None;
        sock.abort();
        return true;
    }
    false
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn spawn_tun_tcp_relay(
    tasks: &mut tokio::task::JoinSet<()>,
    rt_c: Arc<InboundRuntime>,
    tag_s: String,
    forced: Option<String>,
    sniff: bool,
    sniff_override: bool,
    key: FlowKey,
    stream: ChannelStream,
    permit: OwnedSemaphorePermit,
) {
    while tasks.try_join_next().is_some() {}
    tasks.spawn(async move {
        let _permit = permit;
        let res = if let Some(ob_tag) = forced {
            relay_tcp_forced(
                rt_c,
                &tag_s,
                key.src,
                stream,
                TargetAddr::Ip(key.dst),
                &ob_tag,
            )
            .await
        } else {
            relay_tcp(
                rt_c,
                &tag_s,
                "tun",
                key.src,
                stream,
                TargetAddr::Ip(key.dst),
                None,
                sniff,
                sniff_override,
            )
            .await
        };
        if let Err(e) = res {
            log::debug!("tun tcp {} -> {} error: {e:#}", key.src, key.dst);
        }
    });
}

#[cfg(target_os = "linux")]
struct UdpFlowEntry {
    tx: mpsc::Sender<Vec<u8>>,
    last_active_secs: Arc<AtomicU32>,
    _task: PumpAbortGuard,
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
const L3_TX_FLUSH_BATCH: usize = 32;

#[cfg(target_os = "linux")]
struct L3Attachment {
    nat: L3NatTable,
    tx: mpsc::Sender<Vec<u8>>,
    tx_pending: Vec<Vec<u8>>,
    rx: mpsc::Receiver<Vec<L3RxPacket>>,
    rx_closed: bool,
    last_active: Instant,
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
/// with zero lock contention on the packet hot path, direct RX polling (zero pump tasks /
/// intermediate channels), automatic L4 fallback on attach failure or address-family mismatch,
/// and immediate `L3Hub` slot reclamation on drop/idle.
#[cfg(target_os = "linux")]
struct L3BypassManager {
    attached: HashMap<Arc<str>, L3Attachment>,
    pending: HashMap<Arc<str>, VecDeque<Vec<u8>>>,
    failed_until: HashMap<Arc<str>, Instant>,
    pinned_flows: FastHashMap<(u8, FlowKey), L3PinnedFlow>,
    ready_tx: mpsc::Sender<(Arc<str>, Result<L3Channel>)>,
    ready_rx: mpsc::Receiver<(Arc<str>, Result<L3Channel>)>,
    open_tasks: Vec<tokio::task::JoinHandle<()>>,
    last_prune: Option<Instant>,
    rx_poll_cursor: usize,
    recycle_bufs: Vec<Vec<u8>>,
    tx_coalescer: TunTxCoalescer,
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
    fn new(tx_gso: bool) -> Self {
        let (ready_tx, ready_rx) = mpsc::channel(16);
        Self {
            attached: HashMap::new(),
            pending: HashMap::new(),
            failed_until: HashMap::new(),
            pinned_flows: FastHashMap::with_hasher(FastBuildHasher::new()),
            ready_tx,
            ready_rx,
            open_tasks: Vec::new(),
            last_prune: None,
            rx_poll_cursor: 0,
            recycle_bufs: Vec::with_capacity(64),
            tx_coalescer: TunTxCoalescer::new(tx_gso, false),
        }
    }

    #[inline]
    fn has_active_rx(&self) -> bool {
        self.attached.values().any(|att| !att.rx_closed)
    }

    /// Fast path for steady-state pinned L3-bypass TCP/UDP packets:
    /// avoids `OutboundRegistry` RwLock read, `Arc::clone`, and redundant map lookups
    /// whenever the leaf attachment is already live and supports this IP family.
    /// Returns `Ok(true)` if forwarded, `Ok(false)` if not pinned, or `Err(leaf_tag)`
    /// when slow-path handling is required (pending attach, closed channel, or family mismatch).
    #[allow(clippy::too_many_arguments)]
    fn try_forward_pinned_fast(
        &mut self,
        proto: u8,
        key: FlowKey,
        is_v6: bool,
        is_closing: bool,
        ip_pkt: &[u8],
        rx_csum: RxCsumMode,
        now: Instant,
        tun_sink: TunSink,
        tx_bytes: &mut u64,
    ) -> std::result::Result<bool, Arc<str>> {
        let Some(pinned) = self.pinned_flows.get_mut(&(proto, key)) else {
            return Ok(false);
        };
        if let Some(att) = self.attached.get_mut(pinned.leaf_tag.as_ref()) {
            let family_ok = if is_v6 {
                att.nat.info().local_v6.is_some()
            } else {
                att.nat.info().local_v4.is_some()
            };
            if !att.tx.is_closed() && family_ok {
                pinned.last_active = now;
                if is_closing {
                    pinned.closing = true;
                }
                att.last_active = now;
                let mut pkt_vec = awgm_proto::take_l3_pkt_buf(ip_pkt);
                rx_csum.complete_for_l3(&mut pkt_vec);
                forward_l3_outbound(att, &mut pkt_vec, now, tun_sink, tx_bytes);
                return Ok(true);
            }
        }
        Err(Arc::clone(&pinned.leaf_tag))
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

    #[allow(clippy::too_many_arguments)]
    fn send_outbound(
        &mut self,
        leaf_tag: &str,
        leaf_ob: OutboundRef,
        mut pkt: Vec<u8>,
        rx_csum: RxCsumMode,
        now: Instant,
        tun_sink: TunSink,
        tx_bytes: &mut u64,
    ) {
        rx_csum.complete_for_l3(&mut pkt);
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
                forward_l3_outbound(att, &mut pkt, now, tun_sink, tx_bytes);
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

    fn drain_ready(&mut self, tun_sink: TunSink, tx_bytes: &mut u64) {
        while let Ok((leaf_tag, res)) = self.ready_rx.try_recv() {
            self.handle_open_result(leaf_tag, res, tun_sink, tx_bytes);
        }
    }

    fn handle_open_result(
        &mut self,
        leaf_tag: Arc<str>,
        res: Result<L3Channel>,
        tun_sink: TunSink,
        tx_bytes: &mut u64,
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
                let mut att = L3Attachment {
                    nat: L3NatTable::new(info),
                    tx: ch.tx,
                    tx_pending: Vec::with_capacity(L3_TX_FLUSH_BATCH),
                    rx: ch.rx,
                    rx_closed: false,
                    last_active: now,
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
                    forward_l3_outbound(&mut att, &mut pkt, now, tun_sink, tx_bytes);
                }
                flush_attachment_tx(&mut att, tx_bytes);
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

    fn flush_outbound(&mut self, tx_bytes: &mut u64) {
        for att in self.attached.values_mut() {
            if !att.tx_pending.is_empty() {
                flush_attachment_tx(att, tx_bytes);
            }
        }
    }

    fn drain_inbound(&mut self, tun_sink: TunSink, rx_bytes: &mut u64, limit: usize, now: Instant) {
        let mut processed = 0usize;
        while processed < limit {
            let mut found: Option<(Arc<str>, Vec<L3RxPacket>)> = None;
            for (tag, att) in self.attached.iter_mut() {
                if att.rx_closed {
                    continue;
                }
                match att.rx.try_recv() {
                    Ok(pkts) => {
                        found = Some((Arc::clone(tag), pkts));
                        break;
                    }
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        att.rx_closed = true;
                    }
                    Err(mpsc::error::TryRecvError::Empty) => {}
                }
            }
            let Some((leaf_tag, pkts)) = found else {
                break;
            };
            processed += pkts.len();
            self.handle_inbound_batch(&leaf_tag, pkts, tun_sink, rx_bytes, now);
        }
        self.flush_inbound_coalescer(tun_sink);
    }

    #[inline]
    fn flush_inbound_coalescer(&mut self, tun_sink: TunSink) {
        self.tx_coalescer.flush(|framed| {
            let _ = tun_sink.write_framed(framed);
        });
    }

    fn handle_inbound_batch(
        &mut self,
        leaf_tag: &str,
        mut pkts: Vec<L3RxPacket>,
        tun_sink: TunSink,
        rx_bytes: &mut u64,
        now: Instant,
    ) {
        let Some(att) = self.attached.get_mut(leaf_tag) else {
            awgm_proto::recycle_l3_rx_bufs(pkts.drain(..).map(|p| p.buf));
            awgm_proto::recycle_l3_rx_batch(pkts);
            return;
        };
        let mut batch_bytes = 0u64;
        let mut last_synced: Option<(u8, FlowKey)> = None;
        self.recycle_bufs.clear();
        for mut pkt in pkts.drain(..) {
            if let Some(meta) = att.nat.translate_inbound_slice(pkt.as_mut_slice(), now) {
                att.last_active = now;
                if meta.has_flow {
                    Self::sync_inbound_pin_from_meta(
                        &mut self.pinned_flows,
                        leaf_tag,
                        meta,
                        now,
                        &mut last_synced,
                    );
                }
                let slice = &pkt.as_slice()[..meta.trimmed_len];
                batch_bytes += slice.len() as u64;
                if !self.tx_coalescer.push_with_csum_verified(
                    slice,
                    pkt.tcp_csum_verified,
                    &mut |framed| {
                        let _ = tun_sink.write_framed(framed);
                    },
                ) {
                    let _ = tun_sink.write_plain(slice);
                }
            }
            self.recycle_bufs.push(pkt.buf);
        }
        awgm_proto::recycle_l3_rx_batch(pkts);
        if !self.recycle_bufs.is_empty() {
            awgm_proto::recycle_l3_rx_bufs(self.recycle_bufs.drain(..));
        }
        if batch_bytes > 0 {
            *rx_bytes = rx_bytes.wrapping_add(batch_bytes);
        }
    }

    #[inline]
    fn sync_inbound_pin_from_meta(
        pinned_flows: &mut FastHashMap<(u8, FlowKey), L3PinnedFlow>,
        leaf_tag: &str,
        meta: InboundNatMeta,
        now: Instant,
        last_synced: &mut Option<(u8, FlowKey)>,
    ) {
        let key = FlowKey {
            src: SocketAddr::new(meta.client_ip, meta.client_port),
            dst: SocketAddr::new(meta.remote_ip, meta.remote_port),
        };
        let tuple = (meta.proto, key);
        if !meta.is_closing && *last_synced == Some(tuple) {
            return;
        }
        *last_synced = Some(tuple);
        if let Some(pinned) = pinned_flows.get_mut(&tuple)
            && pinned.leaf_tag.as_ref() == leaf_tag
        {
            pinned.last_active = now;
            if meta.proto == 6 && meta.is_closing {
                pinned.closing = true;
            }
        }
    }

    #[cfg(test)]
    fn sync_inbound_pin(&mut self, leaf_tag: &str, pkt: &[u8], now: Instant) {
        let mut cache = None;
        Self::sync_inbound_pin_map_cached(&mut self.pinned_flows, leaf_tag, pkt, now, &mut cache);
    }

    #[cfg(test)]
    fn sync_inbound_pin_map_cached(
        pinned_flows: &mut FastHashMap<(u8, FlowKey), L3PinnedFlow>,
        leaf_tag: &str,
        pkt: &[u8],
        now: Instant,
        last_synced: &mut Option<(u8, FlowKey)>,
    ) {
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
        let tuple = (parsed.proto, key);
        if !is_closing && *last_synced == Some(tuple) {
            return;
        }
        *last_synced = Some(tuple);
        if let Some(pinned) = pinned_flows.get_mut(&tuple)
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
        // Detach idle/closed L3Attachments so dropping `att.rx` immediately frees L3Hub slots.
        let mut closed_tags: Vec<Arc<str>> = Vec::new();
        let pinned_flows = &self.pinned_flows;
        self.attached.retain(|tag, att| {
            if att.tx.is_closed() || att.rx_closed {
                closed_tags.push(Arc::clone(tag));
                return false;
            }
            if att.nat.is_empty()
                && now.saturating_duration_since(att.last_active) >= L3_ATTACHMENT_IDLE_TIMEOUT
                && !pinned_flows.values().any(|f| f.leaf_tag == *tag)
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
        if self.pinned_flows.capacity() > 512
            && self.pinned_flows.len() * 4 < self.pinned_flows.capacity()
        {
            self.pinned_flows.shrink_to(256);
        }
    }
}

/// Directly polls attached `L3Channel::rx` receivers without spawning intermediate pump tasks.
/// Split out as a free function so `run_tun_loop`'s `tokio::select!` can borrow `ready_rx` and
/// `attached`/`rx_poll_cursor` disjointly. Cancel-safe.
#[cfg(target_os = "linux")]
async fn poll_l3_inbound(
    attached: &mut HashMap<Arc<str>, L3Attachment>,
    rx_poll_cursor: &mut usize,
) -> (Arc<str>, Vec<L3RxPacket>) {
    std::future::poll_fn(|cx| {
        let n = attached.len();
        if n == 0 {
            return Poll::Pending;
        }
        let start = if n > 1 { *rx_poll_cursor % n } else { 0 };
        for pass in 0..2 {
            for (idx, (tag, att)) in attached.iter_mut().enumerate() {
                if (pass == 0 && idx < start) || (pass == 1 && idx >= start) {
                    continue;
                }
                if att.rx_closed {
                    continue;
                }
                match att.rx.poll_recv(cx) {
                    Poll::Ready(Some(batch)) => {
                        *rx_poll_cursor = rx_poll_cursor.wrapping_add(1);
                        return Poll::Ready((Arc::clone(tag), batch));
                    }
                    Poll::Ready(None) => {
                        att.rx_closed = true;
                    }
                    Poll::Pending => {}
                }
            }
        }
        Poll::Pending
    })
    .await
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
fn flush_attachment_tx(att: &mut L3Attachment, tx_bytes: &mut u64) {
    for pkt in att.tx_pending.drain(..) {
        let len = pkt.len() as u64;
        match att.tx.try_send(pkt) {
            Ok(()) => {
                *tx_bytes = tx_bytes.wrapping_add(len);
            }
            Err(mpsc::error::TrySendError::Full(p) | mpsc::error::TrySendError::Closed(p)) => {
                awgm_proto::recycle_l3_pkt_buf(p);
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn forward_l3_outbound(
    att: &mut L3Attachment,
    pkt: &mut Vec<u8>,
    now: Instant,
    tun_sink: TunSink,
    tx_bytes: &mut u64,
) {
    match att.nat.translate_outbound(pkt, now) {
        OutboundNatAction::Forward => {
            att.tx_pending.push(std::mem::take(pkt));
            if att.tx_pending.len() >= L3_TX_FLUSH_BATCH {
                flush_attachment_tx(att, tx_bytes);
            }
        }
        OutboundNatAction::SendIcmpBack(icmp) => {
            let _ = tun_sink.write_plain(&icmp);
        }
        OutboundNatAction::Drop => {}
    }
}

fn is_definitely_reject_outbound(
    outbounds: &awgm_outbound::OutboundRegistry,
    start_tag: &str,
) -> bool {
    let Some(mut cur) = outbounds.get(start_tag) else {
        return false;
    };
    let mut visited: Vec<String> = Vec::with_capacity(8);
    for _ in 0..8 {
        if cur.kind() == "Reject" {
            return true;
        }
        if cur.kind() != "Selector" {
            return false;
        }
        let Some(next_tag) = cur.selected() else {
            return false;
        };
        if next_tag == cur.tag() || visited.iter().any(|t| t == &next_tag) {
            return false;
        }
        visited.push(cur.tag().to_string());
        let Some(next) = outbounds.get(&next_tag) else {
            return false;
        };
        cur = next;
    }
    cur.kind() == "Reject"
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

enum L3Probe {
    UseL3(OutboundRef),
    FallbackL4,
    Reject,
}

/// Evaluates whether a new TUN flow can bypass `smoltcp` and forward directly at L3 into a
/// `wireguard`, `awg`, or `masque` endpoint without breaking FakeIP, HijackDns, Reject,
/// `sniff_override_destination`, or domain/protocol SNI sniffing rules.
/// Uses `route_peek` so speculative probes never double-count Autolist hits or mutate LRU state.
#[allow(clippy::too_many_arguments)]
fn probe_l3_bypass(
    rt: &InboundRuntime,
    tag: &str,
    forced_outbound: Option<&str>,
    sniff: bool,
    sniff_override: bool,
    network: Network,
    src_ip: IpAddr,
    dst: SocketAddr,
) -> L3Probe {
    let is_fakeip = rt.router.fakeip().is_some_and(|p| p.contains(dst.ip()));
    let (ob_tag, tcp_might_flip, tcp_needs_l4_sniff) = if let Some(f) = forced_outbound {
        (f.to_string(), false, false)
    } else {
        // Always evaluate `route_peek` even for FakeIP targets (it resolves FakeIP -> domain
        // internally) so rejected FakeIP flows fail fast before allocating smoltcp/UDP state.
        let dec = rt.router.route_peek(&MatchContext {
            inbound: tag.to_string(),
            network,
            source_ip: Some(src_ip),
            target: TargetAddr::Ip(dst),
            protocol: None,
            sniffed_domain: None,
        });
        let rule_sniff = rt.router.sniff_config(tag, Network::Tcp);
        let effective_sniff = sniff || rule_sniff.is_some();
        let effective_override = rule_sniff.and_then(|(_, ov)| ov).unwrap_or(sniff_override);
        let tcp_might_flip = network == Network::Tcp && effective_sniff && dec.needs_sniff;
        match dec.action {
            RouteAction::Reject => {
                return if tcp_might_flip {
                    L3Probe::FallbackL4
                } else {
                    L3Probe::Reject
                };
            }
            RouteAction::HijackDns => {
                return if rt.dns.is_none() && !tcp_might_flip {
                    L3Probe::Reject
                } else {
                    L3Probe::FallbackL4
                };
            }
            RouteAction::Route => {}
        }
        let tcp_needs_l4_sniff =
            network == Network::Tcp && effective_sniff && (effective_override || dec.needs_sniff);
        (dec.outbound, tcp_might_flip, tcp_needs_l4_sniff)
    };

    let Some(ob) = rt.outbounds.get(&ob_tag) else {
        return if tcp_might_flip {
            L3Probe::FallbackL4
        } else {
            L3Probe::Reject
        };
    };
    if is_definitely_reject_outbound(&rt.outbounds, &ob_tag) {
        return if tcp_might_flip {
            L3Probe::FallbackL4
        } else {
            L3Probe::Reject
        };
    }
    if network == Network::Udp && !ob.supports_udp() {
        return L3Probe::Reject;
    }
    // FakeIP destinations and sniff-dependent TCP flows must go through L4 so domains/SNI are resolved.
    if is_fakeip || tcp_needs_l4_sniff {
        return L3Probe::FallbackL4;
    }
    let Some(leaf) = resolve_active_leaf_outbound(&rt.outbounds, &ob_tag) else {
        return L3Probe::FallbackL4;
    };
    if leaf.supports_l3() {
        L3Probe::UseL3(leaf)
    } else {
        L3Probe::FallbackL4
    }
}

#[cfg(test)]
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
    match probe_l3_bypass(
        rt,
        tag,
        forced_outbound,
        sniff,
        sniff_override,
        network,
        src_ip,
        dst,
    ) {
        L3Probe::UseL3(leaf) => Some(leaf),
        L3Probe::FallbackL4 | L3Probe::Reject => None,
    }
}

#[cfg(target_os = "linux")]
fn record_committed_l3_route(
    rt: &InboundRuntime,
    tag: &str,
    forced_outbound: Option<&str>,
    network: Network,
    src_ip: IpAddr,
    dst: SocketAddr,
) {
    if forced_outbound.is_none() {
        let _ = rt.router.route(&MatchContext {
            inbound: tag.to_string(),
            network,
            source_ip: Some(src_ip),
            target: TargetAddr::Ip(dst),
            protocol: None,
            sniffed_domain: None,
        });
    }
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn handle_incoming_ip_packet(
    pkt: &[u8],
    rx_csum: RxCsumMode,
    now: Instant,
    tun_sink: TunSink,
    mtu: usize,
    tag: &str,
    sniff: bool,
    sniff_override: bool,
    udp_idle_timeout: Duration,
    forced_outbound: Option<&str>,
    rt: &Arc<InboundRuntime>,
    start_instant: Instant,
    iface: &mut Interface,
    device: &mut VirtualTunDevice,
    sockets: &mut SocketSet<'static>,
    tcp_flows: &mut HashMap<FlowKey, TcpFlowEntry>,
    udp_flows: &mut HashMap<FlowKey, UdpFlowEntry>,
    l3_mgr: &mut L3BypassManager,
    wake_notify: &Arc<Notify>,
    tcp_relay_sem: &Arc<Semaphore>,
    udp_relay_sem: &Arc<Semaphore>,
    udp_tx_pkt: &mpsc::Sender<Vec<u8>>,
    tx_bytes: &mut u64,
    rx_batch: &mut TunRxBatchState<'_>,
) {
    let Some(parsed) = parse_ip_packet(pkt) else {
        return;
    };
    let ip_pkt = parsed.ip_pkt;
    let l4 = parsed.l4_offset;
    let proto = parsed.proto;
    let src_ip = parsed.src_ip;
    let dst_ip = parsed.dst_ip;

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

            // 1. Existing L4 smoltcp TCP flow -> always stay on L4.
            //    If a pure SYN arrives for an existing 4-tuple while earlier packets (e.g. RST)
            //    are still queued in this batch, flush and reap dead flows first so a peer RST
            //    in SynReceived cannot silently revive the stale relay session.
            if is_syn && tcp_flows.contains_key(&key) {
                if !device.rx_queue.is_empty() {
                    iface.poll(smol_now(start_instant), device, sockets);
                    device.flush_tx_coalescer();
                    *rx_batch.tcp_dirty = true;
                    rx_batch.tcp_reap_needed = true;
                    rx_batch.syn_half_open_count = None;
                }
                if rx_batch.tcp_reap_needed {
                    reap_dead_tcp_flows_with_scratch(tcp_flows, sockets, rx_batch.dead_scratch);
                    rx_batch.tcp_reap_needed = false;
                    rx_batch.syn_half_open_count = None;
                } else if let Some(existing) = tcp_flows.get(&key) {
                    // O(1) liveness check for 4-tuple SYN reuse in case this socket expired or
                    // its relay dropped asynchronously after the previous reap pass.
                    let s = sockets.get::<tcp::Socket>(existing.handle);
                    let has_upload_sink =
                        existing.to_relay.as_ref().is_some_and(|tx| !tx.is_closed());
                    if tcp_flow_is_dead(s, has_upload_sink)
                        && let Some(flow) = tcp_flows.remove(&key)
                    {
                        sockets.remove(flow.handle);
                        rx_batch.syn_half_open_count = None;
                    }
                }
            }
            if tcp_flows.contains_key(&key) {
                *rx_batch.tcp_dirty = true;
                rx_batch.tcp_reap_needed = true;
                device.push_rx(ip_pkt);
                return;
            }

            // 2. Existing pinned L3-bypass TCP flow -> zero-TCP-termination direct L3 forward.
            //    Always unpin on any pure SYN (retransmit after dead tunnel failover or 4-tuple reuse
            //    after remote RST) so the new-SYN path re-evaluates the current active outbound;
            //    if the outbound is unchanged, L3NatTable reuses the existing nat_port cleanly,
            //    and if the outbound changed (or fell back to L4), the stale NAT entry on the old
            //    attachment is evicted so late packets from the old tunnel cannot collide.
            let mut prev_l3_tag: Option<Arc<str>> = None;
            if is_syn {
                if let Some(pinned) = l3_mgr.pinned_flows.remove(&(6, key)) {
                    prev_l3_tag = Some(pinned.leaf_tag);
                }
            } else {
                match l3_mgr.try_forward_pinned_fast(
                    6,
                    key,
                    parsed.is_v6,
                    is_closing,
                    ip_pkt,
                    rx_csum,
                    now,
                    tun_sink,
                    tx_bytes,
                ) {
                    Ok(true) => return,
                    Ok(false) => {}
                    Err(leaf_tag) => {
                        if let Some(leaf_ob) = rt.outbounds.get(&leaf_tag)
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
                                rx_csum,
                                now,
                                tun_sink,
                                tx_bytes,
                            );
                            return;
                        } else {
                            l3_mgr.pinned_flows.remove(&(6, key));
                            l3_mgr.remove_nat_flow(&leaf_tag, 6, key);
                        }
                    }
                }
            }

            // 3. New TCP SYN -> prefer direct L3-bypass when targeting WG/AWG/MASQUE,
            //    and drop immediately on RouteAction::Reject without completing TCP handshake.
            if is_syn {
                match probe_l3_bypass(
                    rt,
                    tag,
                    forced_outbound,
                    sniff,
                    sniff_override,
                    Network::Tcp,
                    src_ip,
                    key.dst,
                ) {
                    L3Probe::Reject => {
                        if let Some(prev) = prev_l3_tag.as_deref() {
                            l3_mgr.remove_nat_flow(prev, 6, key);
                        }
                        return;
                    }
                    L3Probe::UseL3(leaf_ob)
                        if l3_mgr.can_use_l3(leaf_ob.as_ref(), parsed.is_v6, now) =>
                    {
                        if l3_mgr.pinned_flows.len() >= MAX_L3_PINNED_FLOWS {
                            l3_mgr.prune_expired_if_due(Instant::now());
                        }
                        if l3_mgr.pinned_flows.len() < MAX_L3_PINNED_FLOWS {
                            record_committed_l3_route(
                                rt,
                                tag,
                                forced_outbound,
                                Network::Tcp,
                                src_ip,
                                key.dst,
                            );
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
                                rx_csum,
                                now,
                                tun_sink,
                                tx_bytes,
                            );
                            return;
                        }
                    }
                    L3Probe::UseL3(_) | L3Probe::FallbackL4 => {}
                }
                if let Some(prev) = prev_l3_tag.as_deref() {
                    l3_mgr.remove_nat_flow(prev, 6, key);
                }

                // Fallback: L4 userspace TCP termination in smoltcp (for VLESS/Trojan/Hy2/FakeIP/SNI sniff)
                // Flush any queued packets from earlier in the current batch and reap
                // any sockets reverted to Listen (by a peer RST in SynReceived) or Closed BEFORE
                // checking MAX_TUN_TCP_FLOWS and BEFORE inserting a new Listen socket, so zombie
                // Listen sockets cannot hijack the incoming SYN.
                if !device.rx_queue.is_empty() {
                    iface.poll(smol_now(start_instant), device, sockets);
                    device.flush_tx_coalescer();
                    *rx_batch.tcp_dirty = true;
                    rx_batch.tcp_reap_needed = true;
                    rx_batch.syn_half_open_count = None;
                }
                let at_cap = tcp_flows.len() >= MAX_TUN_TCP_FLOWS;
                if rx_batch.tcp_reap_needed || (at_cap && !rx_batch.reaped_at_cap) {
                    reap_dead_tcp_flows_with_scratch(tcp_flows, sockets, rx_batch.dead_scratch);
                    rx_batch.tcp_reap_needed = false;
                    if at_cap {
                        rx_batch.reaped_at_cap = true;
                    }
                    rx_batch.syn_half_open_count = None;
                }
                if tcp_flows.len() >= MAX_TUN_TCP_FLOWS {
                    return;
                }
                if tcp_flows.len() >= MAX_TUN_SYN_HALF_OPEN {
                    let syn_half_open = *rx_batch.syn_half_open_count.get_or_insert_with(|| {
                        tcp_flows
                            .values()
                            .filter(|f| {
                                sockets.get::<tcp::Socket>(f.handle).state()
                                    == TcpState::SynReceived
                            })
                            .count()
                    });
                    if syn_half_open >= MAX_TUN_SYN_HALF_OPEN {
                        return;
                    }
                }
                let rx_buf = tcp::SocketBuffer::new(vec![0u8; TUN_TCP_RX_BUF_BYTES]);
                let tx_buf = tcp::SocketBuffer::new(vec![0u8; TUN_TCP_TX_BUF_BYTES]);
                let mut sock = tcp::Socket::new(rx_buf, tx_buf);
                sock.set_timeout(Some(SmolDuration::from_secs(60)));
                sock.set_keep_alive(Some(SmolDuration::from_secs(30)));
                sock.set_nagle_enabled(false);
                sock.set_ack_delay(None);
                let listen_ep = IpEndpoint::new(to_smol_ip(dst_ip), dst_port);
                if sock.listen(listen_ep).is_err() {
                    return;
                }
                let handle = sockets.add(sock);
                *rx_batch.tcp_dirty = true;
                device.push_rx(ip_pkt);
                iface.poll(smol_now(start_instant), device, sockets);
                device.flush_tx_coalescer();

                let expected_remote = IpEndpoint::new(to_smol_ip(src_ip), src_port);
                let sock_state = {
                    let s = sockets.get::<tcp::Socket>(handle);
                    if s.state() != TcpState::Listen
                        && s.state() != TcpState::Closed
                        && s.remote_endpoint() == Some(expected_remote)
                    {
                        Some(s.state())
                    } else {
                        None
                    }
                };
                let Some(sock_state) = sock_state else {
                    sockets.remove(handle);
                    return;
                };

                let (to_relay_tx, to_relay_rx) = mpsc::channel::<Vec<u8>>(TUN_CHAN_SLOTS);
                let (from_relay_tx, from_relay_rx) = mpsc::channel::<Vec<u8>>(TUN_CHAN_SLOTS);
                let stream = ChannelStream {
                    rx: to_relay_rx,
                    rx_buf: Vec::new(),
                    rx_pos: 0,
                    tx: Some(from_relay_tx),
                    reserve_fut: None,
                    wake: Arc::clone(wake_notify),
                };
                let pending_relay = if sock_state == TcpState::SynReceived {
                    Some(stream)
                } else if let Ok(permit) = Arc::clone(tcp_relay_sem).try_acquire_owned() {
                    spawn_tun_tcp_relay(
                        rx_batch.tcp_relay_tasks,
                        Arc::clone(rt),
                        tag.to_string(),
                        forced_outbound.map(|s| s.to_string()),
                        sniff,
                        sniff_override,
                        key,
                        stream,
                        permit,
                    );
                    None
                } else {
                    sockets.get_mut::<tcp::Socket>(handle).abort();
                    iface.poll(smol_now(start_instant), device, sockets);
                    device.flush_tx_coalescer();
                    sockets.remove(handle);
                    return;
                };
                if sock_state == TcpState::SynReceived
                    && let Some(c) = rx_batch.syn_half_open_count.as_mut()
                {
                    *c += 1;
                }
                tcp_flows.insert(
                    key,
                    TcpFlowEntry {
                        handle,
                        to_relay: Some(to_relay_tx),
                        from_relay: from_relay_rx,
                        pending_relay,
                        pending_down: Vec::new(),
                        pending_down_pos: 0,
                        down_eof: false,
                        created_at: Instant::now(),
                        closing_since: None,
                        drain_stalled_since: None,
                    },
                );
                return;
            }
            *rx_batch.tcp_dirty = true;
            rx_batch.tcp_reap_needed = true;
            device.push_rx(ip_pkt);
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
            match l3_mgr.try_forward_pinned_fast(
                17,
                key,
                parsed.is_v6,
                false,
                ip_pkt,
                rx_csum,
                now,
                tun_sink,
                tx_bytes,
            ) {
                Ok(true) => return,
                Ok(false) => {}
                Err(leaf_tag) => {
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
                            rx_csum,
                            now,
                            tun_sink,
                            tx_bytes,
                        );
                        return;
                    }
                    l3_mgr.pinned_flows.remove(&(17, key));
                    l3_mgr.remove_nat_flow(&leaf_tag, 17, key);
                }
            }

            // 2. Existing L4 UDP flow
            let payload = &ip_pkt[l4 + 8..l4 + udp_len];
            if let Some(entry) = udp_flows.get_mut(&key) {
                if !entry.tx.is_closed() {
                    *tx_bytes = tx_bytes.wrapping_add(payload.len() as u64);
                    let elapsed_s = now.saturating_duration_since(start_instant).as_secs() as u32;
                    entry.last_active_secs.store(elapsed_s, Ordering::Relaxed);
                    let _ = entry.tx.try_send(payload.to_vec());
                    return;
                }
                udp_flows.remove(&key);
            }

            // 3. New UDP flow -> drop rejected flows immediately without evicting live UDP sessions
            //    or spawning tasks; otherwise prefer direct L3-bypass when targeting WG/AWG/MASQUE.
            match probe_l3_bypass(
                rt,
                tag,
                forced_outbound,
                sniff,
                false,
                Network::Udp,
                src_ip,
                key.dst,
            ) {
                L3Probe::Reject => return,
                L3Probe::UseL3(leaf_ob)
                    if l3_mgr.can_use_l3(leaf_ob.as_ref(), parsed.is_v6, now) =>
                {
                    if l3_mgr.pinned_flows.len() >= MAX_L3_PINNED_FLOWS {
                        l3_mgr.prune_expired_if_due(Instant::now());
                    }
                    if l3_mgr.pinned_flows.len() < MAX_L3_PINNED_FLOWS {
                        record_committed_l3_route(
                            rt,
                            tag,
                            forced_outbound,
                            Network::Udp,
                            src_ip,
                            key.dst,
                        );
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
                            rx_csum,
                            now,
                            tun_sink,
                            tx_bytes,
                        );
                        return;
                    }
                }
                L3Probe::UseL3(_) | L3Probe::FallbackL4 => {}
            }

            // 4. L4 UDP relay (HijackDns, FakeIP, VLESS/Trojan/Hy2/TUIC/SS/Direct)
            let udp_permit = match udp_relay_sem.clone().try_acquire_owned() {
                Ok(p) => p,
                Err(_) => {
                    // Throttle `retain` only when eviction is already in flight (`len < MAX`);
                    // whenever `len >= MAX`, always reap finished entries before evicting live flows.
                    let prune_now = Instant::now();
                    if udp_flows.len() >= MAX_TUN_UDP_FLOWS
                        || rx_batch.last_udp_cap_prune.is_none_or(|prev| {
                            prune_now.saturating_duration_since(prev)
                                >= TUN_UDP_CAP_PRUNE_MIN_INTERVAL
                        })
                    {
                        udp_flows.retain(|_, v| !v.tx.is_closed());
                        *rx_batch.last_udp_cap_prune = Some(prune_now);
                    }
                    if let Ok(p) = udp_relay_sem.clone().try_acquire_owned() {
                        p
                    } else {
                        // Batch-evict oldest live flows only when no eviction is already in
                        // flight (`udp_flows.len() >= MAX_TUN_UDP_FLOWS`), amortizing scans and
                        // permit unwinds while preventing a 128-packet burst from wiping the table.
                        if udp_flows.len() >= MAX_TUN_UDP_FLOWS {
                            evict_oldest_tun_udp_flows(udp_flows, TUN_UDP_EVICT_BATCH);
                        }
                        return;
                    }
                }
            };
            if udp_flows.len() >= MAX_TUN_UDP_FLOWS {
                // Live flows own their idle timeout (uplink OR downlink activity), so always reap
                // finished entries first before ever falling back to live batch eviction.
                udp_flows.retain(|_, v| !v.tx.is_closed());
                *rx_batch.last_udp_cap_prune = Some(Instant::now());
                if udp_flows.len() >= MAX_TUN_UDP_FLOWS {
                    evict_oldest_tun_udp_flows(udp_flows, TUN_UDP_EVICT_BATCH);
                }
            }
            *tx_bytes = tx_bytes.wrapping_add(payload.len() as u64);

            let (tx, mut rx) = mpsc::channel::<Vec<u8>>(TUN_UDP_CHAN_CAP);
            let _ = tx.try_send(payload.to_vec());
            let init_secs = now.saturating_duration_since(start_instant).as_secs() as u32;
            let last_active_secs = Arc::new(AtomicU32::new(init_secs));
            let last_active_bg = Arc::clone(&last_active_secs);
            let udp_permit = Arc::new(udp_permit);

            let rt_c = Arc::clone(rt);
            let tag_s = tag.to_string();
            let forced = forced_outbound.map(|s| s.to_string());
            let reply_tx = udp_tx_pkt.clone();
            let ip_hdr_overhead = if parsed.is_v6 { 48 } else { 28 };
            let max_udp_payload = mtu.min(65_535).saturating_sub(ip_hdr_overhead);
            let udp_task = PumpAbortGuard(tokio::spawn(async move {
                let _udp_permit = udp_permit;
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
                                if let Some(reply) =
                                    dns.handle_query_with_client(&data, Some(src_ip)).await
                                {
                                    let wire =
                                        awgm_router::dns::truncate_dns_reply_for_udp_with_limit_cow(
                                            &data,
                                            &reply,
                                            max_udp_payload,
                                        );
                                    if wire.len() <= max_udp_payload
                                        && let Some(ip_pkt) = build_ip_udp_packet(
                                            dst_ip, dst_port, src_ip, src_port, &wire,
                                        )
                                        && reply_tx.send(ip_pkt).await.is_err()
                                    {
                                        break;
                                    }
                                    last_active_bg.store(
                                        start_instant.elapsed().as_secs() as u32,
                                        Ordering::Relaxed,
                                    );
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
                let Ok(Ok(pkt_stream)) = tokio::time::timeout(
                    TUN_UDP_DIAL_TIMEOUT,
                    awgm_proto::scope_client_ip(key.src.ip(), ob.dial_udp(&dial_target)),
                )
                .await
                else {
                    return;
                };
                let pkt_arc = Arc::new(pkt_stream);
                let pkt_rx = Arc::clone(&pkt_arc);
                let expected_target = dial_target.clone();
                let (down_act_tx, mut down_act_rx) = mpsc::channel::<()>(8);
                let rx_permit = Arc::clone(&_udp_permit);
                let mut rx_task = PumpAbortGuard(tokio::spawn(async move {
                    let _rx_permit = rx_permit;
                    // One byte above the deliverable limit: oversized datagrams are detected
                    // (rn > max_udp_payload) and dropped instead of costing 64 KiB per flow.
                    let mut rbuf = vec![0u8; max_udp_payload + 1];
                    while let Ok((rn, from_addr)) = pkt_rx.recv_from(&mut rbuf).await {
                        let mut notified_act = false;
                        // Process first packet + drain up to 15 immediately-queued packets via
                        // non-blocking `try_recv_from` to amortize async task polls on QUIC/gaming.
                        let mut cur = Some((rn, from_addr));
                        for i in 0..16 {
                            let (n, from) = match cur.take() {
                                Some(v) => v,
                                None => match pkt_rx.try_recv_from(&mut rbuf) {
                                    Ok(Some(v)) => v,
                                    Ok(None) => break,
                                    Err(e) if crate::is_retryable_try_io_err(&e) => break,
                                    Err(_) => return,
                                },
                            };
                            // M8: Reject off-path spoofed UDP packets whose sender does not match the
                            // flow destination before forging `(dst_ip, dst_port)` into the TUN.
                            let sender_ok =
                                crate::tproxy::sender_matches_expected(&expected_target, &from);
                            if !sender_ok || n > max_udp_payload {
                                continue;
                            }
                            if !notified_act {
                                let _ = down_act_tx.try_send(());
                                notified_act = true;
                            }
                            if let Some(ip_pkt) =
                                build_ip_udp_packet(dst_ip, dst_port, src_ip, src_port, &rbuf[..n])
                                && reply_tx.send(ip_pkt).await.is_err()
                            {
                                return;
                            }
                            if i == 15 {
                                break;
                            }
                        }
                    }
                }));
                // M3: Tear down immediately when either upstream RX terminates or TX fails so
                // the TUN loop drops the dead flow and recreates it cleanly on next packet.
                // The idle deadline is refreshed by traffic in EITHER direction.
                let idle = udp_idle_timeout;
                let deadline = tokio::time::sleep(idle);
                tokio::pin!(deadline);
                loop {
                    tokio::select! {
                        _ = &mut rx_task.0 => break,
                        _ = &mut deadline => break,
                        act = down_act_rx.recv() => {
                            if act.is_none() {
                                break;
                            }
                            last_active_bg
                                .store(start_instant.elapsed().as_secs() as u32, Ordering::Relaxed);
                            deadline.as_mut().reset(tokio::time::Instant::now() + idle);
                        }
                        res = rx.recv() => {
                            let Some(first) = res else {
                                break;
                            };
                            deadline.as_mut().reset(tokio::time::Instant::now() + idle);
                            let mut cur = Some(first);
                            let mut fatal_tx = false;
                            for _ in 0..16 {
                                let data = match cur.take() {
                                    Some(d) => d,
                                    None => match rx.try_recv() {
                                        Ok(d) => d,
                                        Err(_) => break,
                                    },
                                };
                                match pkt_arc.try_send_to(&data, &dial_target) {
                                    Some(Ok(_)) => continue,
                                    None => {}
                                    Some(Err(e)) if crate::is_retryable_try_io_err(&e) => {}
                                    Some(Err(e)) if crate::is_oversize_udp_err(&e) => {
                                        log::debug!(
                                            "tun udp dropped oversize datagram to {dial_target}: {e}"
                                        );
                                        continue;
                                    }
                                    Some(Err(_)) => {
                                        fatal_tx = true;
                                        break;
                                    }
                                }
                                match tokio::time::timeout(
                                    TUN_UDP_SEND_TIMEOUT,
                                    pkt_arc.send_to(&data, &dial_target),
                                )
                                .await
                                {
                                    Ok(Ok(_)) => {}
                                    Ok(Err(e)) if crate::is_oversize_udp_err(&e) => {
                                        log::debug!(
                                            "tun udp dropped oversize datagram to {dial_target}: {e}"
                                        );
                                    }
                                    _ => {
                                        fatal_tx = true;
                                        break;
                                    }
                                }
                            }
                            if fatal_tx {
                                break;
                            }
                        }
                    }
                }
            }));
            udp_flows.insert(
                key,
                UdpFlowEntry {
                    tx,
                    last_active_secs,
                    _task: udp_task,
                },
            );
        }
        // Native ICMPv4 Echo Request (type 8) / ICMPv6 Echo Request (type 128) via L3-bypass
        1 if !parsed.is_v6 && ip_pkt.len() >= l4 + 8 && ip_pkt[l4] == 8 => {
            let icmp_dst = SocketAddr::new(dst_ip, 0);
            if let L3Probe::UseL3(leaf_ob) = probe_l3_bypass(
                rt,
                tag,
                forced_outbound,
                false,
                false,
                Network::Udp,
                src_ip,
                icmp_dst,
            ) && l3_mgr.can_use_l3(leaf_ob.as_ref(), false, now)
            {
                record_committed_l3_route(rt, tag, forced_outbound, Network::Udp, src_ip, icmp_dst);
                let leaf_tag = leaf_ob.tag().to_string();
                l3_mgr.send_outbound(
                    &leaf_tag,
                    leaf_ob,
                    ip_pkt.to_vec(),
                    rx_csum,
                    now,
                    tun_sink,
                    tx_bytes,
                );
            }
        }
        58 if parsed.is_v6 && ip_pkt.len() >= l4 + 8 && ip_pkt[l4] == 128 => {
            let icmp_dst = SocketAddr::new(dst_ip, 0);
            if let L3Probe::UseL3(leaf_ob) = probe_l3_bypass(
                rt,
                tag,
                forced_outbound,
                false,
                false,
                Network::Udp,
                src_ip,
                icmp_dst,
            ) && l3_mgr.can_use_l3(leaf_ob.as_ref(), true, now)
            {
                record_committed_l3_route(rt, tag, forced_outbound, Network::Udp, src_ip, icmp_dst);
                let leaf_tag = leaf_ob.tag().to_string();
                l3_mgr.send_outbound(
                    &leaf_tag,
                    leaf_ob,
                    ip_pkt.to_vec(),
                    rx_csum,
                    now,
                    tun_sink,
                    tx_bytes,
                );
            }
        }
        _ => {}
    }
}

fn to_smol_ip(ip: IpAddr) -> IpAddress {
    match ip {
        IpAddr::V4(v4) => IpAddress::Ipv4(v4),
        IpAddr::V6(v6) => IpAddress::Ipv6(v6),
    }
}

// ---- AsyncRead/AsyncWrite channel bridge for smoltcp sockets (H3/M1/M2) ----

type ChanReserveFut = Pin<
    Box<
        dyn Future<
                Output = std::result::Result<
                    OwnedPermit<Vec<u8>>,
                    tokio::sync::mpsc::error::SendError<()>,
                >,
            > + Send,
    >,
>;

struct ChannelStream {
    rx: mpsc::Receiver<Vec<u8>>,
    rx_buf: Vec<u8>,
    rx_pos: usize,
    tx: Option<mpsc::Sender<Vec<u8>>>,
    reserve_fut: Option<ChanReserveFut>,
    wake: Arc<Notify>,
}

impl AsyncRead for ChannelStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.rx_pos < this.rx_buf.len() {
            let avail = &this.rx_buf[this.rx_pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            this.rx_pos += n;
            if this.rx_pos == this.rx_buf.len() {
                let done = std::mem::take(&mut this.rx_buf);
                tun_chan_buf_recycle(done);
                this.rx_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        match this.rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Ready(Some(chunk)) => {
                // M2: Wake TUN loop immediately when freeing `to_relay` channel capacity.
                this.wake.notify_one();
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    let old = std::mem::replace(&mut this.rx_buf, chunk);
                    tun_chan_buf_recycle(old);
                    this.rx_pos = n;
                } else {
                    tun_chan_buf_recycle(chunk);
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWrite for ChannelStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // Fast path: avoid `Arc` clone + `Box::pin(reserve_owned)` heap allocation when the
        // channel has spare capacity; only allocate a parked reservation under real backpressure.
        if this.reserve_fut.is_none() {
            let Some(tx) = &this.tx else {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "TUN flow write half closed",
                )));
            };
            match tx.try_reserve() {
                Ok(permit) => {
                    let take = buf.len().min(TUN_CHAN_CHUNK_BYTES);
                    permit.send(tun_chan_buf_take_copy(&buf[..take]));
                    this.wake.notify_one();
                    return Poll::Ready(Ok(take));
                }
                Err(mpsc::error::TrySendError::Closed(())) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "TUN flow closed",
                    )));
                }
                Err(mpsc::error::TrySendError::Full(())) => {
                    let tx_owned = tx.clone();
                    this.reserve_fut =
                        Some(Box::pin(async move { tx_owned.reserve_owned().await }));
                }
            }
        }
        let fut = this.reserve_fut.as_mut().unwrap();
        match fut.as_mut().poll(cx) {
            Poll::Pending => {
                this.wake.notify_one();
                Poll::Pending
            }
            Poll::Ready(Err(_)) => {
                this.reserve_fut = None;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "TUN flow closed",
                )))
            }
            Poll::Ready(Ok(permit)) => {
                this.reserve_fut = None;
                let take = buf.len().min(TUN_CHAN_CHUNK_BYTES);
                permit.send(tun_chan_buf_take_copy(&buf[..take]));
                this.wake.notify_one();
                Poll::Ready(Ok(take))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        // `poll_write` already notifies `wake` whenever a chunk is enqueued; avoid double wakeups.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        // M1: Drop the sender instead of `try_send(empty)` so `from_relay` drains all queued
        // data chunks losslessly and then triggers `TryRecvError::Disconnected` -> `sock.close()`.
        let this = self.as_mut().get_mut();
        this.tx = None;
        this.reserve_fut = None;
        this.wake.notify_one();
        Poll::Ready(Ok(()))
    }
}

impl Drop for ChannelStream {
    fn drop(&mut self) {
        self.tx = None;
        self.reserve_fut = None;
        self.wake.notify_one();
    }
}

// ---- smoltcp virtual IP Device ----

struct VirtualTunDevice {
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    rx_pool: Vec<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
    #[cfg(target_os = "linux")]
    tun_sink: Option<TunSink>,
    #[cfg(target_os = "linux")]
    tx_scratch: Vec<u8>,
    #[cfg(target_os = "linux")]
    tx_coalescer: TunTxCoalescer,
}

impl VirtualTunDevice {
    #[cfg(test)]
    fn new(mtu: usize) -> Self {
        Self {
            mtu,
            rx_queue: VecDeque::with_capacity(128),
            rx_pool: Vec::with_capacity(MAX_RX_POOL),
            tx_queue: VecDeque::with_capacity(64),
            #[cfg(target_os = "linux")]
            tun_sink: None,
            #[cfg(target_os = "linux")]
            tx_scratch: Vec::new(),
            #[cfg(target_os = "linux")]
            tx_coalescer: TunTxCoalescer::new(false, true),
        }
    }

    #[cfg(all(target_os = "linux", test))]
    fn new_direct(mtu: usize, tun_fd: libc::c_int) -> Self {
        Self::new_direct_with_sink(mtu, TunSink::plain(tun_fd))
    }

    #[cfg(target_os = "linux")]
    fn new_direct_with_sink(mtu: usize, tun_sink: TunSink) -> Self {
        let scratch_len = mtu
            + 128
            + if tun_sink.vnet_hdr {
                VIRTIO_NET_HDR_LEN
            } else {
                0
            };
        Self {
            mtu,
            rx_queue: VecDeque::with_capacity(128),
            rx_pool: Vec::with_capacity(MAX_RX_POOL),
            tx_queue: VecDeque::with_capacity(64),
            tun_sink: Some(tun_sink),
            tx_scratch: vec![0u8; scratch_len],
            tx_coalescer: TunTxCoalescer::new(tun_sink.tx_gso, true),
        }
    }

    #[cfg(target_os = "linux")]
    fn flush_tx_coalescer(&mut self) {
        let Some(sink) = self.tun_sink else {
            return;
        };
        let tx_queue = &mut self.tx_queue;
        self.tx_coalescer.flush(|framed| {
            emit_to_sink_or_queue(sink, tx_queue, framed);
        });
    }

    /// Flushes queued TX packets to the TUN fd. Returns `true` if kernel reported `WouldBlock`.
    #[cfg(target_os = "linux")]
    fn flush_tx_queue(&mut self) -> bool {
        self.flush_tx_coalescer();
        let Some(sink) = self.tun_sink else {
            return false;
        };
        while let Some(out_pkt) = self.tx_queue.front() {
            match sink.write_framed(out_pkt) {
                Ok(_) => {
                    self.tx_queue.pop_front();
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return true,
                Err(_) => {
                    self.tx_queue.pop_front();
                }
            }
        }
        false
    }

    fn push_rx(&mut self, pkt: &[u8]) {
        let mut buf = self
            .rx_pool
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(self.mtu + 128));
        buf.clear();
        buf.extend_from_slice(pkt);
        self.rx_queue.push_back(buf);
    }
}

#[cfg(target_os = "linux")]
#[inline]
fn emit_to_sink_or_queue(sink: TunSink, tx_queue: &mut VecDeque<Vec<u8>>, framed: &[u8]) {
    if tx_queue.is_empty() {
        match sink.write_framed(framed) {
            Ok(_) => return,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(_) => return,
        }
    }
    if tx_queue.len() < MAX_TUN_TX_BACKLOG {
        tx_queue.push_back(framed.to_vec());
    }
}

struct BufRxToken<'a> {
    pkt: Vec<u8>,
    pool: &'a mut Vec<Vec<u8>>,
    max_buf_cap: usize,
}

impl Drop for BufRxToken<'_> {
    fn drop(&mut self) {
        if self.pkt.capacity() > 0
            && self.pkt.capacity() <= self.max_buf_cap
            && self.pool.len() < MAX_RX_POOL
        {
            let mut buf = std::mem::take(&mut self.pkt);
            buf.clear();
            self.pool.push(buf);
        }
    }
}

impl RxToken for BufRxToken<'_> {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.pkt)
    }
}

struct BufTxToken<'a> {
    tx_queue: &'a mut VecDeque<Vec<u8>>,
    #[cfg(target_os = "linux")]
    tun_sink: Option<TunSink>,
    #[cfg(target_os = "linux")]
    tx_scratch: &'a mut Vec<u8>,
    #[cfg(target_os = "linux")]
    tx_coalescer: &'a mut TunTxCoalescer,
}

impl<'a> TxToken for BufTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        #[cfg(target_os = "linux")]
        if let Some(sink) = self.tun_sink {
            if !sink.vnet_hdr {
                if self.tx_queue.is_empty() && len <= self.tx_scratch.len() {
                    let slice = &mut self.tx_scratch[..len];
                    let res = f(slice);
                    emit_to_sink_or_queue(sink, self.tx_queue, slice);
                    return res;
                }
                let mut buf = vec![0u8; len];
                let res = f(&mut buf);
                if self.tx_queue.len() < MAX_TUN_TX_BACKLOG {
                    self.tx_queue.push_back(buf);
                }
                return res;
            }

            if self.tx_queue.is_empty() && VIRTIO_NET_HDR_LEN + len <= self.tx_scratch.len() {
                let pkt_slice = &mut self.tx_scratch[VIRTIO_NET_HDR_LEN..VIRTIO_NET_HDR_LEN + len];
                let res = f(pkt_slice);
                let consumed = if sink.tx_gso {
                    let tx_queue = &mut *self.tx_queue;
                    self.tx_coalescer.push(pkt_slice, &mut |framed| {
                        emit_to_sink_or_queue(sink, tx_queue, framed);
                    })
                } else {
                    false
                };
                if !consumed {
                    let hdr = prepare_smoltcp_vnet_hdr(pkt_slice);
                    self.tx_scratch[..VIRTIO_NET_HDR_LEN].copy_from_slice(&hdr.to_bytes());
                    emit_to_sink_or_queue(
                        sink,
                        self.tx_queue,
                        &self.tx_scratch[..VIRTIO_NET_HDR_LEN + len],
                    );
                }
                return res;
            }

            let tx_queue = &mut *self.tx_queue;
            self.tx_coalescer.flush(|framed| {
                emit_to_sink_or_queue(sink, tx_queue, framed);
            });
            let mut framed = vec![0u8; VIRTIO_NET_HDR_LEN + len];
            let res = f(&mut framed[VIRTIO_NET_HDR_LEN..]);
            if self.tx_queue.len() < MAX_TUN_TX_BACKLOG {
                let hdr = prepare_smoltcp_vnet_hdr(&mut framed[VIRTIO_NET_HDR_LEN..]);
                framed[..VIRTIO_NET_HDR_LEN].copy_from_slice(&hdr.to_bytes());
                self.tx_queue.push_back(framed);
            }
            return res;
        }
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.tx_queue.push_back(buf);
        res
    }
}

impl Device for VirtualTunDevice {
    type RxToken<'a> = BufRxToken<'a>;
    type TxToken<'a> = BufTxToken<'a>;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((
            BufRxToken {
                pkt,
                pool: &mut self.rx_pool,
                max_buf_cap: self.mtu + 256,
            },
            BufTxToken {
                tx_queue: &mut self.tx_queue,
                #[cfg(target_os = "linux")]
                tun_sink: self.tun_sink,
                #[cfg(target_os = "linux")]
                tx_scratch: &mut self.tx_scratch,
                #[cfg(target_os = "linux")]
                tx_coalescer: &mut self.tx_coalescer,
            },
        ))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        #[cfg(target_os = "linux")]
        if self.tun_sink.is_some() && self.tx_queue.len() >= MAX_TUN_TX_BACKLOG {
            return None;
        }
        Some(BufTxToken {
            tx_queue: &mut self.tx_queue,
            #[cfg(target_os = "linux")]
            tun_sink: self.tun_sink,
            #[cfg(target_os = "linux")]
            tx_scratch: &mut self.tx_scratch,
            #[cfg(target_os = "linux")]
            tx_coalescer: &mut self.tx_coalescer,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        // Linux kernel already validates IPv4 header checksums before delivering packets to TUN;
        // when `IFF_VNET_HDR` + `TUN_F_CSUM` is active, TCP checksums are offloaded in both
        // directions (kernel validates/offloads RX; `VirtioNetHdr::F_NEEDS_CSUM` offloads TX).
        caps.checksum.ipv4 = Checksum::Tx;
        #[cfg(target_os = "linux")]
        if self.tun_sink.is_some_and(|s| s.vnet_hdr) {
            caps.checksum.tcp = Checksum::None;
        }
        caps
    }
}

fn smol_now(start: Instant) -> SmolInstant {
    SmolInstant::from_micros(start.elapsed().as_micros() as i64)
}

#[cfg(target_os = "linux")]
#[inline]
fn smol_now_at(start: Instant, now: Instant) -> SmolInstant {
    SmolInstant::from_micros(now.saturating_duration_since(start).as_micros() as i64)
}

/// Returns `true` when `run_tun_loop` must run the top-of-loop `iface.poll`:
/// on explicit timer wakeups, whenever RX packets are queued, or whenever `smoltcp`'s
/// recorded timer deadline has elapsed (preventing TCP RTO/keepalive starvation when
/// concurrent L3-bypass/UDP/notify events continuously cancel `tokio::time::sleep`).
#[cfg(any(target_os = "linux", test))]
fn should_poll_smoltcp(
    need_rx_poll: bool,
    has_rx: bool,
    has_tcp_flows: bool,
    now: SmolInstant,
    next_poll: Option<SmolInstant>,
) -> bool {
    need_rx_poll || has_rx || (has_tcp_flows && next_poll.is_some_and(|at| now >= at))
}

/// Polls `smoltcp` ingress and drains up to `MAX_SMOLTCP_EGRESS_ROUNDS` TCP egress segments
/// per wakeup (`Interface::poll()` emits at most 1 MSS segment per socket per call), then flushes
/// any coalesced TX GSO super-packet to `/dev/net/tun`.
#[cfg(any(target_os = "linux", test))]
fn poll_smoltcp_burst(
    iface: &mut Interface,
    now: SmolInstant,
    device: &mut VirtualTunDevice,
    sockets: &mut SocketSet<'_>,
) {
    iface.poll(now, device, sockets);
    for _ in 1..MAX_SMOLTCP_EGRESS_ROUNDS {
        #[cfg(target_os = "linux")]
        if device.tun_sink.is_some() && device.tx_queue.len() >= MAX_TUN_TX_BACKLOG {
            break;
        }
        if iface.poll_egress(now, device, sockets) == PollResult::None {
            break;
        }
    }
    #[cfg(target_os = "linux")]
    device.flush_tx_coalescer();
}

fn build_ip_udp_packet(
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

/// Accumulates a big-endian 16-bit one's-complement checksum sum over `data` using native
/// 32-bit word loads (zero per-word byte swaps on both little-endian and big-endian CPUs).
#[inline]
fn checksum_part(data: &[u8]) -> u32 {
    let mut sum: u64 = 0;
    let (chunks4, rem4) = data.as_chunks::<4>();
    for c in chunks4 {
        sum += u32::from_ne_bytes(*c) as u64;
    }
    let (chunks2, rem1) = rem4.as_chunks::<2>();
    for c in chunks2 {
        sum += u16::from_ne_bytes(*c) as u64;
    }
    if let Some(&b) = rem1.first() {
        sum += u16::from_ne_bytes([b, 0]) as u64;
    }
    while (sum >> 32) != 0 {
        sum = (sum & 0xffff_ffff) + (sum >> 32);
    }
    let mut s = sum as u32;
    while (s >> 16) != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    u16::from_be(s as u16) as u32
}

#[inline]
fn fold_no_complement(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

#[inline]
fn fold_checksum_sum(sum: u32) -> u16 {
    !fold_no_complement(sum)
}

#[inline]
fn internet_checksum(data: &[u8]) -> u16 {
    fold_checksum_sum(checksum_part(data))
}

#[cfg(any(target_os = "linux", test))]
#[inline]
fn tcp4_pseudo_sum(src: &[u8], dst: &[u8], tcp_len: usize) -> u32 {
    checksum_part(src) + checksum_part(dst) + 6u32 + (tcp_len as u32)
}

#[cfg(any(target_os = "linux", test))]
#[inline]
fn tcp6_pseudo_sum(src: &[u8], dst: &[u8], tcp_len: usize) -> u32 {
    checksum_part(src) + checksum_part(dst) + (tcp_len as u32) + 6u32
}

/// Uncomplemented folded 16-bit pseudo-header checksum expected by Linux `VIRTIO_NET_HDR_F_NEEDS_CSUM`.
#[cfg(any(target_os = "linux", test))]
#[inline]
fn tcp4_pseudo_partial(src: &[u8], dst: &[u8], tcp_len: usize) -> u16 {
    fold_no_complement(tcp4_pseudo_sum(src, dst, tcp_len))
}

#[cfg(any(target_os = "linux", test))]
#[inline]
fn tcp6_pseudo_partial(src: &[u8], dst: &[u8], tcp_len: usize) -> u16 {
    fold_no_complement(tcp6_pseudo_sum(src, dst, tcp_len))
}

/// Completes a Linux `CHECKSUM_PARTIAL` (`VIRTIO_NET_HDR_F_NEEDS_CSUM`) L4 checksum in place.
#[cfg(any(target_os = "linux", test))]
fn complete_partial_csum(ip_pkt: &mut [u8], csum_start: usize, csum_offset: usize) {
    let Some(csum_pos) = csum_start.checked_add(csum_offset) else {
        return;
    };
    if csum_start >= ip_pkt.len() || csum_pos + 2 > ip_pkt.len() {
        return;
    }
    let mut csum = fold_checksum_sum(checksum_part(&ip_pkt[csum_start..]));
    // RFC 768: UDP checksum 0x0000 is transmitted as 0xffff.
    if csum == 0 && csum_offset == 6 && is_udp_ip_packet(ip_pkt) {
        csum = 0xffff;
    }
    ip_pkt[csum_pos..csum_pos + 2].copy_from_slice(&csum.to_be_bytes());
}

#[cfg(any(target_os = "linux", test))]
#[inline]
fn is_udp_ip_packet(pkt: &[u8]) -> bool {
    if pkt.len() >= 20 && (pkt[0] >> 4) == 4 {
        pkt[9] == 17
    } else if pkt.len() >= 40 && (pkt[0] >> 4) == 6 {
        pkt[6] == 17
    } else {
        false
    }
}

/// Computes and writes the full TCP checksum for an IPv4 or IPv6 TCP packet (used when an RX GSO
/// segment is forwarded onto an L3-bypass tunnel instead of `smoltcp`).
#[cfg(any(target_os = "linux", test))]
fn fill_tcp_checksum(ip_pkt: &mut [u8]) {
    if ip_pkt.len() >= 40 && (ip_pkt[0] >> 4) == 4 {
        let ihl = ((ip_pkt[0] & 0x0f) as usize) * 4;
        if ihl >= 20 && ip_pkt[9] == 6 && ip_pkt.len() >= ihl + 20 {
            ip_pkt[ihl + 16] = 0;
            ip_pkt[ihl + 17] = 0;
            let sum = tcp4_pseudo_sum(&ip_pkt[12..16], &ip_pkt[16..20], ip_pkt.len() - ihl)
                + checksum_part(&ip_pkt[ihl..]);
            let csum = fold_checksum_sum(sum);
            ip_pkt[ihl + 16..ihl + 18].copy_from_slice(&csum.to_be_bytes());
        }
    } else if ip_pkt.len() >= 60 && (ip_pkt[0] >> 4) == 6 && ip_pkt[6] == 6 {
        ip_pkt[40 + 16] = 0;
        ip_pkt[40 + 17] = 0;
        let sum = tcp6_pseudo_sum(&ip_pkt[8..24], &ip_pkt[24..40], ip_pkt.len() - 40)
            + checksum_part(&ip_pkt[40..]);
        let csum = fold_checksum_sum(sum);
        ip_pkt[40 + 16..40 + 18].copy_from_slice(&csum.to_be_bytes());
    }
}

/// Prepares the 10-byte `VirtioNetHdr` (and partial pseudo-header TCP checksum) for a single
/// IP packet emitted by `smoltcp` when `caps.checksum.tcp == Checksum::None`.
#[cfg(any(target_os = "linux", test))]
fn prepare_smoltcp_vnet_hdr(pkt: &mut [u8]) -> VirtioNetHdr {
    if pkt.len() >= 40 && (pkt[0] >> 4) == 4 {
        let ihl = ((pkt[0] & 0x0f) as usize) * 4;
        if ihl >= 20 && pkt[9] == 6 && pkt.len() >= ihl + 20 {
            let partial = tcp4_pseudo_partial(&pkt[12..16], &pkt[16..20], pkt.len() - ihl);
            pkt[ihl + 16..ihl + 18].copy_from_slice(&partial.to_be_bytes());
            return VirtioNetHdr {
                flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                gso_type: VIRTIO_NET_HDR_GSO_NONE,
                hdr_len: 0,
                gso_size: 0,
                csum_start: ihl as u16,
                csum_offset: 16,
            };
        }
    } else if pkt.len() >= 60 && (pkt[0] >> 4) == 6 && pkt[6] == 6 {
        let partial = tcp6_pseudo_partial(&pkt[8..24], &pkt[24..40], pkt.len() - 40);
        pkt[40 + 16..40 + 18].copy_from_slice(&partial.to_be_bytes());
        return VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_NONE,
            hdr_len: 0,
            gso_size: 0,
            csum_start: 40,
            csum_offset: 16,
        };
    }
    VirtioNetHdr::default()
}

/// Splits an RX `VIRTIO_NET_HDR_GSO_TCPV4` super-packet into MSS segments in `seg_buf`.
/// Returns the number of segments emitted.
#[cfg(any(target_os = "linux", test))]
fn split_rx_gso_tcpv4(
    ip_raw: &[u8],
    vh: VirtioNetHdr,
    seg_buf: &mut Vec<u8>,
    mut on_seg: impl FnMut(&[u8]),
) -> usize {
    if ip_raw.len() < 40 || (ip_raw[0] >> 4) != 4 || ip_raw[9] != 6 || vh.gso_size == 0 {
        return 0;
    }
    let ihl = ((ip_raw[0] & 0x0f) as usize) * 4;
    if ihl < 20 || ip_raw.len() < ihl + 20 {
        return 0;
    }
    let tcp_hdr_len = ((ip_raw[ihl + 12] >> 4) as usize) * 4;
    if tcp_hdr_len < 20 {
        return 0;
    }
    let seg_hdr = ihl + tcp_hdr_len;
    if seg_hdr > ip_raw.len() {
        return 0;
    }
    // Note: Linux `virtio_net_hdr_from_skb()` sets `vh.hdr_len = skb_headlen(skb)` purely as a
    // linearization hint, which can be smaller than `ihl + tcp_hdr_len` on `napi_gro_frags()`
    // paged skbs with TCP options (e.g. 20 or 40 vs 52) even though `tun_put_user()` already
    // linearized the full packet into `ip_raw`. Rely on `seg_hdr <= ip_raw.len()` instead.
    let ip_tot_len = u16::from_be_bytes([ip_raw[2], ip_raw[3]]) as usize;
    let pkt_len = if ip_tot_len >= seg_hdr && ip_tot_len <= ip_raw.len() {
        ip_tot_len
    } else {
        ip_raw.len()
    };
    let payload_len = pkt_len - seg_hdr;
    let mss = vh.gso_size as usize;
    if seg_hdr + mss > u16::MAX as usize {
        return 0;
    }
    let base_id = u16::from_be_bytes([ip_raw[4], ip_raw[5]]);
    let base_seq = u32::from_be_bytes([
        ip_raw[ihl + 4],
        ip_raw[ihl + 5],
        ip_raw[ihl + 6],
        ip_raw[ihl + 7],
    ]);
    let base_flags = ip_raw[ihl + 13];

    let mut off = 0usize;
    let mut seg_idx = 0usize;
    loop {
        let chunk = (payload_len - off).min(mss);
        let is_first = off == 0;
        let is_last = off + chunk >= payload_len;
        let seg_len = seg_hdr + chunk;

        seg_buf.clear();
        seg_buf.extend_from_slice(&ip_raw[..seg_hdr]);
        seg_buf.extend_from_slice(&ip_raw[seg_hdr + off..seg_hdr + off + chunk]);

        seg_buf[2..4].copy_from_slice(&(seg_len as u16).to_be_bytes());
        seg_buf[4..6].copy_from_slice(&base_id.wrapping_add(seg_idx as u16).to_be_bytes());
        seg_buf[10] = 0;
        seg_buf[11] = 0;
        let ip_csum = internet_checksum(&seg_buf[..ihl]);
        seg_buf[10..12].copy_from_slice(&ip_csum.to_be_bytes());

        let seq = base_seq.wrapping_add(off as u32);
        seg_buf[ihl + 4..ihl + 8].copy_from_slice(&seq.to_be_bytes());
        let mut flags = base_flags;
        if !is_first {
            flags &= !0x80; // clear CWR on non-first segments
        }
        if !is_last {
            flags &= !(0x01 | 0x08); // clear FIN and PSH on non-last segments
        }
        seg_buf[ihl + 13] = flags;
        seg_buf[ihl + 16] = 0;
        seg_buf[ihl + 17] = 0;

        on_seg(seg_buf.as_slice());
        seg_idx += 1;
        off += chunk;
        if is_last {
            break;
        }
    }
    seg_idx
}

/// Splits an RX `VIRTIO_NET_HDR_GSO_TCPV6` super-packet into MSS segments in `seg_buf`.
/// Returns the number of segments emitted.
#[cfg(any(target_os = "linux", test))]
fn split_rx_gso_tcpv6(
    ip_raw: &[u8],
    vh: VirtioNetHdr,
    seg_buf: &mut Vec<u8>,
    mut on_seg: impl FnMut(&[u8]),
) -> usize {
    if ip_raw.len() < 60 || (ip_raw[0] >> 4) != 6 || ip_raw[6] != 6 || vh.gso_size == 0 {
        return 0;
    }
    let tcp_hdr_len = ((ip_raw[40 + 12] >> 4) as usize) * 4;
    if tcp_hdr_len < 20 {
        return 0;
    }
    let seg_hdr = 40 + tcp_hdr_len;
    if seg_hdr > ip_raw.len() {
        return 0;
    }
    // See IPv4 note: `vh.hdr_len` is `skb_headlen(skb)` (can be < 40 + tcp_hdr_len on paged
    // `napi_gro_frags()` skbs with TCP options); `seg_hdr <= ip_raw.len()` is the exact bound.
    let ipv6_plen = u16::from_be_bytes([ip_raw[4], ip_raw[5]]) as usize;
    let pkt_len = if ipv6_plen >= tcp_hdr_len && 40 + ipv6_plen <= ip_raw.len() {
        40 + ipv6_plen
    } else {
        ip_raw.len()
    };
    let payload_len = pkt_len - seg_hdr;
    let mss = vh.gso_size as usize;
    if tcp_hdr_len + mss > u16::MAX as usize {
        return 0;
    }
    let base_seq = u32::from_be_bytes([
        ip_raw[40 + 4],
        ip_raw[40 + 5],
        ip_raw[40 + 6],
        ip_raw[40 + 7],
    ]);
    let base_flags = ip_raw[40 + 13];

    let mut off = 0usize;
    let mut seg_idx = 0usize;
    loop {
        let chunk = (payload_len - off).min(mss);
        let is_first = off == 0;
        let is_last = off + chunk >= payload_len;

        seg_buf.clear();
        seg_buf.extend_from_slice(&ip_raw[..seg_hdr]);
        seg_buf.extend_from_slice(&ip_raw[seg_hdr + off..seg_hdr + off + chunk]);

        seg_buf[4..6].copy_from_slice(&((tcp_hdr_len + chunk) as u16).to_be_bytes());
        let seq = base_seq.wrapping_add(off as u32);
        seg_buf[40 + 4..40 + 8].copy_from_slice(&seq.to_be_bytes());
        let mut flags = base_flags;
        if !is_first {
            flags &= !0x80;
        }
        if !is_last {
            flags &= !(0x01 | 0x08);
        }
        seg_buf[40 + 13] = flags;
        seg_buf[40 + 16] = 0;
        seg_buf[40 + 17] = 0;

        on_seg(seg_buf.as_slice());
        seg_idx += 1;
        off += chunk;
        if is_last {
            break;
        }
    }
    seg_idx
}

#[cfg(any(target_os = "linux", test))]
struct CoalesceTcpInfo {
    is_v6: bool,
    ip_hdr_len: usize,
    tcp_hdr_len: usize,
    seq: u32,
    flags: u8,
    payload_len: usize,
}

#[cfg(any(target_os = "linux", test))]
#[inline]
fn parse_coalesceable_tcp(pkt: &[u8]) -> Option<CoalesceTcpInfo> {
    if pkt.len() < 40 {
        return None;
    }
    let (is_v6, ip_hdr_len) = match pkt[0] >> 4 {
        4 => {
            if (pkt[0] & 0x0f) != 5 || pkt[9] != 6 {
                return None;
            }
            let tot_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
            let frag = u16::from_be_bytes([pkt[6], pkt[7]]);
            if tot_len != pkt.len() || (frag & 0x3fff) != 0 {
                return None;
            }
            (false, 20usize)
        }
        6 => {
            if pkt.len() < 60 || pkt[6] != 6 {
                return None;
            }
            let plen = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
            if 40 + plen != pkt.len() {
                return None;
            }
            (true, 40usize)
        }
        _ => return None,
    };
    let l4 = ip_hdr_len;
    let tcp_hdr_len = ((pkt[l4 + 12] >> 4) as usize) * 4;
    if tcp_hdr_len < 20 || l4 + tcp_hdr_len >= pkt.len() {
        return None;
    }
    let flags = pkt[l4 + 13];
    // Disallow SYN (0x02), RST (0x04), URG (0x20), ECE (0x40), CWR (0x80).
    if (flags & 0xe6) != 0 {
        return None;
    }
    let seq = u32::from_be_bytes([pkt[l4 + 4], pkt[l4 + 5], pkt[l4 + 6], pkt[l4 + 7]]);
    let payload_len = pkt.len() - (l4 + tcp_hdr_len);
    Some(CoalesceTcpInfo {
        is_v6,
        ip_hdr_len,
        tcp_hdr_len,
        seq,
        flags,
        payload_len,
    })
}

#[cfg(any(target_os = "linux", test))]
#[inline]
fn verify_l3_tcp_checksums(pkt: &[u8], info: &CoalesceTcpInfo) -> bool {
    if !info.is_v6 {
        if internet_checksum(&pkt[..20]) != 0 {
            return false;
        }
        let sum =
            tcp4_pseudo_sum(&pkt[12..16], &pkt[16..20], pkt.len() - 20) + checksum_part(&pkt[20..]);
        fold_checksum_sum(sum) == 0
    } else {
        let sum =
            tcp6_pseudo_sum(&pkt[8..24], &pkt[24..40], pkt.len() - 40) + checksum_part(&pkt[40..]);
        fold_checksum_sum(sum) == 0
    }
}

/// Coalesces consecutive same-flow TCP segments into a single `VIRTIO_NET_HDR_GSO_TCPV4/6`
/// super-packet before writing to `/dev/net/tun`, cutting TUN `write()` syscalls and kernel
/// `skb` allocations by 8-20x during bulk downloads.
#[cfg(any(target_os = "linux", test))]
struct TunTxCoalescer {
    enabled: bool,
    needs_csum_single: bool,
    active: bool,
    is_v6: bool,
    ip_hdr_len: usize,
    tcp_hdr_len: usize,
    gso_size: usize,
    seg_count: u16,
    next_seq: u32,
    buf: Vec<u8>,
}

#[cfg(any(target_os = "linux", test))]
impl TunTxCoalescer {
    fn new(enabled: bool, needs_csum_single: bool) -> Self {
        Self {
            enabled,
            needs_csum_single,
            active: false,
            is_v6: false,
            ip_hdr_len: 0,
            tcp_hdr_len: 0,
            gso_size: 0,
            seg_count: 0,
            next_seq: 0,
            buf: Vec::new(),
        }
    }

    #[inline]
    fn headers_match(&self, pkt: &[u8]) -> bool {
        let base = &self.buf[VIRTIO_NET_HDR_LEN..];
        if !self.is_v6 {
            if pkt[0] != base[0]
                || pkt[1] != base[1]
                || (pkt[6] & 0x40) != (base[6] & 0x40)
                || pkt[8] != base[8]
                || pkt[12..20] != base[12..20]
            {
                return false;
            }
            if (base[6] & 0x40) == 0 {
                let base_id = u16::from_be_bytes([base[4], base[5]]);
                let pkt_id = u16::from_be_bytes([pkt[4], pkt[5]]);
                if pkt_id != base_id.wrapping_add(self.seg_count) {
                    return false;
                }
            }
        } else if pkt[0..4] != base[0..4] || pkt[7] != base[7] || pkt[8..40] != base[8..40] {
            return false;
        }
        let l4 = self.ip_hdr_len;
        // Ports, ack number, data offset, ACK bit, window, urgent pointer, and TCP options must match.
        pkt[l4..l4 + 4] == base[l4..l4 + 4]
            && pkt[l4 + 8..l4 + 12] == base[l4 + 8..l4 + 12]
            && pkt[l4 + 12] == base[l4 + 12]
            && (pkt[l4 + 13] & 0x10) == (base[l4 + 13] & 0x10)
            && pkt[l4 + 14..l4 + 16] == base[l4 + 14..l4 + 16]
            && pkt[l4 + 18..l4 + 20] == base[l4 + 18..l4 + 20]
            && (self.tcp_hdr_len == 20
                || pkt[l4 + 20..l4 + self.tcp_hdr_len] == base[l4 + 20..l4 + self.tcp_hdr_len])
    }

    /// Attempts to coalesce `pkt`. Returns `true` if `pkt` was consumed (or emitted via `emit`),
    /// or `false` if the coalescer is empty and the caller should emit `pkt` directly zero-copy.
    fn push(&mut self, pkt: &[u8], emit: &mut impl FnMut(&[u8])) -> bool {
        self.push_with_csum_verified(pkt, false, emit)
    }

    /// Same as `push`, but allows callers that already verified IP+TCP checksums on a parallel
    /// worker (e.g. WireGuard/AWG crypto pool) to skip redundant checksum recomputation.
    fn push_with_csum_verified(
        &mut self,
        pkt: &[u8],
        csum_verified: bool,
        emit: &mut impl FnMut(&[u8]),
    ) -> bool {
        if !self.enabled {
            return false;
        }
        let Some(info) = parse_coalesceable_tcp(pkt) else {
            if self.active {
                self.flush(emit);
            }
            return false;
        };
        // For untrusted remote wire segments (L3 bypass, `needs_csum_single == false`), verify
        // IPv4/TCP checksums BEFORE coalescing so corrupted packets are never laundered into
        // valid-checksum GSO super-packets.
        if !self.needs_csum_single && !csum_verified && !verify_l3_tcp_checksums(pkt, &info) {
            if self.active {
                self.flush(emit);
            }
            return false;
        }
        let hdr_len = info.ip_hdr_len + info.tcp_hdr_len;
        let has_end_flag = (info.flags & 0x09) != 0; // FIN | PSH

        if self.active {
            let cur_ip_len = self.buf.len() - VIRTIO_NET_HDR_LEN;
            let can_append = info.is_v6 == self.is_v6
                && info.ip_hdr_len == self.ip_hdr_len
                && info.tcp_hdr_len == self.tcp_hdr_len
                && info.seq == self.next_seq
                && info.payload_len <= self.gso_size
                && cur_ip_len + info.payload_len <= MAX_TX_GSO_BYTES
                && self.headers_match(pkt);
            if can_append {
                self.buf.extend_from_slice(&pkt[hdr_len..]);
                self.next_seq = self.next_seq.wrapping_add(info.payload_len as u32);
                self.seg_count = self.seg_count.saturating_add(1);
                if has_end_flag {
                    self.buf[VIRTIO_NET_HDR_LEN + self.ip_hdr_len + 13] |= info.flags & 0x09;
                }
                let new_ip_len = self.buf.len() - VIRTIO_NET_HDR_LEN;
                if has_end_flag
                    || info.payload_len < self.gso_size
                    || new_ip_len + self.gso_size > MAX_TX_GSO_BYTES
                {
                    self.flush(emit);
                }
                return true;
            }
            self.flush(emit);
        }

        // Cannot coalesce further segments after FIN/PSH or if even 2 segments exceed max GSO size.
        if has_end_flag || hdr_len + info.payload_len.saturating_mul(2) > MAX_TX_GSO_BYTES {
            return false;
        }

        let target_cap = VIRTIO_NET_HDR_LEN + MAX_TX_GSO_BYTES;
        if self.buf.capacity() < target_cap {
            self.buf.reserve(target_cap - self.buf.len());
        }
        self.buf.clear();
        self.buf.extend_from_slice(&[0u8; VIRTIO_NET_HDR_LEN]);
        self.buf.extend_from_slice(pkt);
        self.active = true;
        self.is_v6 = info.is_v6;
        self.ip_hdr_len = info.ip_hdr_len;
        self.tcp_hdr_len = info.tcp_hdr_len;
        self.gso_size = info.payload_len;
        self.seg_count = 1;
        self.next_seq = info.seq.wrapping_add(info.payload_len as u32);
        true
    }

    fn flush(&mut self, mut emit: impl FnMut(&[u8])) {
        if !self.active {
            return;
        }
        self.active = false;
        let ip_len = self.buf.len() - VIRTIO_NET_HDR_LEN;
        let pkt = &mut self.buf[VIRTIO_NET_HDR_LEN..];
        if self.seg_count == 1 {
            if self.needs_csum_single {
                let hdr = prepare_smoltcp_vnet_hdr(pkt);
                self.buf[..VIRTIO_NET_HDR_LEN].copy_from_slice(&hdr.to_bytes());
            } else {
                self.buf[..VIRTIO_NET_HDR_LEN].fill(0);
            }
            emit(&self.buf);
            return;
        }

        if !self.is_v6 {
            pkt[2..4].copy_from_slice(&(ip_len as u16).to_be_bytes());
            pkt[10] = 0;
            pkt[11] = 0;
            let ip_csum = internet_checksum(&pkt[..20]);
            pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());
            let tcp_len = ip_len - 20;
            let partial = tcp4_pseudo_partial(&pkt[12..16], &pkt[16..20], tcp_len);
            pkt[20 + 16..20 + 18].copy_from_slice(&partial.to_be_bytes());
            let hdr = VirtioNetHdr {
                flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
                hdr_len: (20 + self.tcp_hdr_len) as u16,
                gso_size: self.gso_size as u16,
                csum_start: 20,
                csum_offset: 16,
            };
            self.buf[..VIRTIO_NET_HDR_LEN].copy_from_slice(&hdr.to_bytes());
        } else {
            let tcp_len = ip_len - 40;
            pkt[4..6].copy_from_slice(&(tcp_len as u16).to_be_bytes());
            let partial = tcp6_pseudo_partial(&pkt[8..24], &pkt[24..40], tcp_len);
            pkt[40 + 16..40 + 18].copy_from_slice(&partial.to_be_bytes());
            let hdr = VirtioNetHdr {
                flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                gso_type: VIRTIO_NET_HDR_GSO_TCPV6,
                hdr_len: (40 + self.tcp_hdr_len) as u16,
                gso_size: self.gso_size as u16,
                csum_start: 40,
                csum_offset: 16,
            };
            self.buf[..VIRTIO_NET_HDR_LEN].copy_from_slice(&hdr.to_bytes());
        }
        emit(&self.buf);
    }
}

// ---- Linux /dev/net/tun ioctl setup ----

#[cfg(target_os = "linux")]
fn open_tun_dev_fd() -> Result<libc::c_int> {
    use std::ffi::CString;

    let path = CString::new("/dev/net/tun").unwrap();
    let fd = loop {
        let rc = unsafe {
            libc::open(
                path.as_ptr(),
                libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if rc >= 0 {
            break rc;
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err).context("open /dev/net/tun failed");
    };
    Ok(fd)
}

#[cfg(target_os = "linux")]
fn attach_tun_iff(fd: libc::c_int, name: &str, flags: libc::c_short) -> io::Result<String> {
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
    req.ifr_flags = flags;

    let rc = unsafe { libc::ioctl(fd, TUNSETIFF as _, &mut req) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    let actual_bytes: Vec<u8> = req
        .ifr_name
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as u8)
        .collect();
    Ok(String::from_utf8_lossy(&actual_bytes).into_owned())
}

#[cfg(target_os = "linux")]
fn open_linux_tun(
    name: &str,
    mtu: usize,
    addrs: &[String],
    external_configuration: bool,
) -> Result<(libc::c_int, String, TunOffloadCaps)> {
    let disable_vnet = std::env::var_os("AWGM_TUN_NO_VNET").is_some_and(|v| v == "1");
    let disable_rx_gso = std::env::var_os("AWGM_TUN_NO_RX_GSO").is_some_and(|v| v == "1");

    let mut fd = open_tun_dev_fd()?;
    let mut caps = TunOffloadCaps::default();
    let actual_name = if !disable_vnet {
        match attach_tun_iff(fd, name, IFF_TUN | IFF_NO_PI | IFF_VNET_HDR) {
            Ok(actual) => {
                let offload_ok = if !disable_rx_gso
                    && (unsafe {
                        libc::ioctl(fd, TUNSETOFFLOAD as _, TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6)
                    } == 0
                        || unsafe { libc::ioctl(fd, TUNSETOFFLOAD as _, TUN_F_CSUM | TUN_F_TSO4) }
                            == 0)
                {
                    caps = TunOffloadCaps {
                        vnet_hdr: true,
                        rx_gso: true,
                        tx_gso: true,
                    };
                    true
                } else if unsafe { libc::ioctl(fd, TUNSETOFFLOAD as _, TUN_F_CSUM) } == 0 {
                    caps = TunOffloadCaps {
                        vnet_hdr: true,
                        rx_gso: false,
                        tx_gso: true,
                    };
                    true
                } else {
                    false
                };
                if offload_ok {
                    actual
                } else {
                    unsafe { libc::close(fd) };
                    fd = open_tun_dev_fd()?;
                    attach_tun_iff(fd, name, IFF_TUN | IFF_NO_PI)
                        .inspect_err(|_| unsafe {
                            libc::close(fd);
                        })
                        .with_context(|| format!("TUNSETIFF fallback failed for '{name}'"))?
                }
            }
            Err(_) => {
                unsafe { libc::close(fd) };
                fd = open_tun_dev_fd()?;
                attach_tun_iff(fd, name, IFF_TUN | IFF_NO_PI)
                    .inspect_err(|_| unsafe {
                        libc::close(fd);
                    })
                    .with_context(|| format!("TUNSETIFF failed for '{name}'"))?
            }
        }
    } else {
        attach_tun_iff(fd, name, IFF_TUN | IFF_NO_PI)
            .inspect_err(|_| unsafe {
                libc::close(fd);
            })
            .with_context(|| format!("TUNSETIFF failed for '{name}'"))?
    };

    if !external_configuration && let Err(e) = configure_tun_interface(&actual_name, mtu, addrs) {
        unsafe { libc::close(fd) };
        return Err(e).with_context(|| format!("configure TUN interface '{actual_name}'"));
    }
    Ok((fd, actual_name, caps))
}

#[cfg(target_os = "linux")]
fn configure_tun_interface(name: &str, mtu: usize, addrs: &[String]) -> Result<()> {
    let ctl = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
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
    if unsafe { libc::ioctl(ctl, libc::SIOCSIFMTU as _, &ifr) } < 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("SIOCSIFMTU({mtu}) failed on '{name}'"));
    }

    for addr_str in addrs {
        if let Ok(net) = addr_str.parse::<ipnet::Ipv4Net>() {
            let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            sa.sin_family = libc::AF_INET as libc::sa_family_t;
            sa.sin_addr.s_addr = u32::from_ne_bytes(net.addr().octets());
            let rc_addr = unsafe {
                std::ptr::copy_nonoverlapping(
                    (&sa as *const libc::sockaddr_in).cast::<u8>(),
                    (&mut ifr.ifr_ifru.ifru_addr as *mut libc::sockaddr).cast::<u8>(),
                    std::mem::size_of::<libc::sockaddr_in>(),
                );
                libc::ioctl(ctl, libc::SIOCSIFADDR as _, &ifr)
            };
            if rc_addr < 0 {
                return Err(io::Error::last_os_error())
                    .with_context(|| format!("SIOCSIFADDR({net}) failed on '{name}'"));
            }

            let mut mask_sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            mask_sa.sin_family = libc::AF_INET as libc::sa_family_t;
            mask_sa.sin_addr.s_addr = u32::from_ne_bytes(net.netmask().octets());
            let rc_mask = unsafe {
                std::ptr::copy_nonoverlapping(
                    (&mask_sa as *const libc::sockaddr_in).cast::<u8>(),
                    (&mut ifr.ifr_ifru.ifru_addr as *mut libc::sockaddr).cast::<u8>(),
                    std::mem::size_of::<libc::sockaddr_in>(),
                );
                libc::ioctl(ctl, libc::SIOCSIFNETMASK as _, &ifr)
            };
            if rc_mask < 0 {
                return Err(io::Error::last_os_error())
                    .with_context(|| format!("SIOCSIFNETMASK({net}) failed on '{name}'"));
            }
            break;
        }
    }

    if unsafe { libc::ioctl(ctl, libc::SIOCGIFFLAGS as _, &mut ifr) } < 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("SIOCGIFFLAGS failed on '{name}'"));
    }
    unsafe {
        ifr.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
    }
    if unsafe { libc::ioctl(ctl, libc::SIOCSIFFLAGS as _, &ifr) } < 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("SIOCSIFFLAGS(IFF_UP) failed on '{name}'"));
    }

    // Configure IPv6 address(es) on the TUN interface via AF_INET6 SIOCSIFADDR (`in6_ifreq`)
    let has_v6 = addrs.iter().any(|s| s.parse::<ipnet::Ipv6Net>().is_ok());
    if has_v6 {
        let ctl6 =
            unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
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
                            let rc6 = unsafe { libc::ioctl(ctl6, libc::SIOCSIFADDR as _, &req6) };
                            if rc6 < 0 {
                                let err = io::Error::last_os_error();
                                if err.raw_os_error() != Some(libc::EEXIST) {
                                    log::warn!(
                                        "TUN '{name}': optional IPv6 SIOCSIFADDR({net6}) failed: {err}"
                                    );
                                }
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
fn read_fd_nonblock(fd: libc::c_int, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        let rc = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        return Ok(rc as usize);
    }
}

#[cfg(target_os = "linux")]
fn write_fd_nonblock(fd: libc::c_int, buf: &[u8]) -> io::Result<usize> {
    loop {
        let rc = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        return Ok(rc as usize);
    }
}

#[cfg(target_os = "linux")]
fn writev_fd_nonblock(fd: libc::c_int, head: &[u8], body: &[u8]) -> io::Result<usize> {
    let iov = [
        libc::iovec {
            iov_base: head.as_ptr().cast_mut().cast(),
            iov_len: head.len(),
        },
        libc::iovec {
            iov_base: body.as_ptr().cast_mut().cast(),
            iov_len: body.len(),
        },
    ];
    loop {
        let rc = unsafe { libc::writev(fd, iov.as_ptr(), 2) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        return Ok(rc as usize);
    }
}

/// Returns `true` only once the TCP peer has sent FIN/RST (or the socket is closed/reset back
/// to `Listen`) and all buffered upload bytes have been drained from `sock`.
///
/// Do NOT replace this with `!sock.may_recv()`: `smoltcp` also returns `may_recv() == false`
/// in `TcpState::SynReceived` right after accepting a client SYN, before the client's ACK and
/// request payload arrive — dropping `to_relay` there causes immediate 0-byte EOF on every flow.
#[cfg(target_os = "linux")]
fn tcp_peer_closed_upload(sock: &tcp::Socket<'_>) -> bool {
    !sock.can_recv()
        && matches!(
            sock.state(),
            TcpState::CloseWait
                | TcpState::LastAck
                | TcpState::Closing
                | TcpState::TimeWait
                | TcpState::Closed
                | TcpState::Listen
        )
}

/// Returns `true` when an accepted passive TCP flow socket should be reaped from `tcp_flows`
/// and `SocketSet`.
///
/// - In `smoltcp`, a passive socket initialized via `sock.listen(...)` transitions back to
///   `TcpState::Listen` (not `Closed`) if the peer sends `RST` while in `TcpState::SynReceived`.
///   Reaping `Listen` prevents leaking the flow entry and prevents zombie sockets from hijacking
///   subsequent SYNs to the same destination endpoint.
/// - Graceful teardown (`LastAck -> Closed` / `TimeWait -> Closed`) can reach `TcpState::Closed`
///   while unread client upload bytes are still buffered in `rx_buffer`; preserve such flows
///   until `rx_buffer` drains or `to_relay` is closed (`!has_upload_sink`).
#[cfg(target_os = "linux")]
fn tcp_flow_is_dead(sock: &tcp::Socket<'_>, has_upload_sink: bool) -> bool {
    matches!(sock.state(), TcpState::Listen)
        || (sock.state() == TcpState::Closed && !(sock.can_recv() && has_upload_sink))
}

#[cfg(target_os = "linux")]
struct TunRxBatchState<'a> {
    tcp_dirty: &'a mut bool,
    tcp_reap_needed: bool,
    reaped_at_cap: bool,
    syn_half_open_count: Option<usize>,
    dead_scratch: &'a mut Vec<FlowKey>,
    last_udp_cap_prune: &'a mut Option<Instant>,
    tcp_relay_tasks: &'a mut tokio::task::JoinSet<()>,
}

#[cfg(target_os = "linux")]
fn evict_oldest_tun_udp_flows(udp_flows: &mut HashMap<FlowKey, UdpFlowEntry>, batch: usize) {
    let mut order: Vec<(bool, u32, FlowKey)> = udp_flows
        .iter()
        .map(|(k, v)| {
            (
                !v.tx.is_closed(),
                v.last_active_secs.load(Ordering::Relaxed),
                *k,
            )
        })
        .collect();
    let n = batch.min(order.len());
    if n == 0 {
        return;
    }
    order.select_nth_unstable_by_key(n - 1, |(alive, ts, _)| (*alive, *ts));
    for (_, _, k) in &order[..n] {
        udp_flows.remove(k);
    }
}

#[cfg(target_os = "linux")]
fn reap_dead_tcp_flows_with_scratch(
    tcp_flows: &mut HashMap<FlowKey, TcpFlowEntry>,
    sockets: &mut SocketSet<'_>,
    dead_keys: &mut Vec<FlowKey>,
) {
    dead_keys.clear();
    dead_keys.extend(tcp_flows.iter().filter_map(|(k, f)| {
        let s = sockets.get::<tcp::Socket>(f.handle);
        let has_upload_sink = f.to_relay.as_ref().is_some_and(|tx| !tx.is_closed());
        tcp_flow_is_dead(s, has_upload_sink).then_some(*k)
    }));
    for k in dead_keys.drain(..) {
        if let Some(flow) = tcp_flows.remove(&k) {
            sockets.remove(flow.handle);
        }
    }
}

#[cfg(all(target_os = "linux", test))]
fn reap_dead_tcp_flows(
    tcp_flows: &mut HashMap<FlowKey, TcpFlowEntry>,
    sockets: &mut SocketSet<'_>,
) {
    let mut dead_keys = Vec::new();
    reap_dead_tcp_flows_with_scratch(tcp_flows, sockets, &mut dead_keys);
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let mut mgr = L3BypassManager::new(false);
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
        // Warm the per-batch last_synced cache with a non-closing ACK, then verify RST bypasses it.
        let mut ack = rst.clone();
        ack[33] = 0x10; // ACK
        let mut last_synced = None;
        L3BypassManager::sync_inbound_pin_map_cached(
            &mut mgr.pinned_flows,
            "wg0",
            &ack,
            t0 + Duration::from_secs(2),
            &mut last_synced,
        );
        assert_eq!(last_synced, Some((6, tcp_key)));
        assert!(!mgr.pinned_flows.get(&(6, tcp_key)).unwrap().closing);

        rst[33] = 0x04; // RST
        L3BypassManager::sync_inbound_pin_map_cached(
            &mut mgr.pinned_flows,
            "wg0",
            &rst,
            t0 + Duration::from_secs(5),
            &mut last_synced,
        );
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
        let mut mgr = L3BypassManager::new(false);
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
        let (_tx_in, rx_in) = mpsc::channel::<Vec<L3RxPacket>>(8);
        let info = awgm_proto::L3TunnelInfo {
            local_v4: Some(Ipv4Addr::new(172, 16, 0, 2)),
            local_v6: None,
            mtu: 1280,
            nat_port_min: 40_000,
            nat_port_max: 45_999,
        };
        let mut tx_bytes: u64 = 0;
        mgr.handle_open_result(
            Arc::from("wg0"),
            Ok(L3Channel {
                info,
                tx: tx_out,
                rx: rx_in,
            }),
            TunSink::plain(-1),
            &mut tx_bytes,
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
        let (_in2, rx_in2) = mpsc::channel::<Vec<L3RxPacket>>(1);
        mgr.handle_open_result(
            Arc::from("wg2"),
            Ok(L3Channel {
                info,
                tx: dead_tx,
                rx: rx_in2,
            }),
            TunSink::plain(-1),
            &mut tx_bytes,
        );
        assert!(!mgr.attached.contains_key("wg2"));
        assert!(mgr.failed_until.contains_key("wg2"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn tcp_peer_closed_upload_preserves_syn_received_and_triggers_on_close_wait() {
        let mut cli_dev = VirtualTunDevice::new(1500);
        let mut srv_dev = VirtualTunDevice::new(1500);
        let now = SmolInstant::from_millis(0);

        let mut cli_cfg = IfaceConfig::new(HardwareAddress::Ip);
        cli_cfg.random_seed = 1;
        let mut cli_iface = Interface::new(cli_cfg, &mut cli_dev, now);
        cli_iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::v4(10, 0, 0, 2), 24));
        });
        let _ = cli_iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(10, 0, 0, 1));

        let mut srv_cfg = IfaceConfig::new(HardwareAddress::Ip);
        srv_cfg.random_seed = 2;
        let mut srv_iface = Interface::new(srv_cfg, &mut srv_dev, now);
        srv_iface.set_any_ip(true);
        srv_iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::v4(10, 0, 0, 1), 0));
        });
        let _ = srv_iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(10, 0, 0, 1));

        let mut cli_sockets = SocketSet::new(vec![]);
        let mut srv_sockets = SocketSet::new(vec![]);

        let mut cli_sock = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 4096]),
            tcp::SocketBuffer::new(vec![0u8; 4096]),
        );
        let mut srv_sock = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 4096]),
            tcp::SocketBuffer::new(vec![0u8; 4096]),
        );
        let dst = IpEndpoint::new(IpAddress::v4(1, 1, 1, 1), 80);
        srv_sock.listen(dst).unwrap();
        cli_sock.connect(cli_iface.context(), dst, 40000).unwrap();

        let cli_h = cli_sockets.add(cli_sock);
        let srv_h = srv_sockets.add(srv_sock);

        // Step 1: Client emits SYN -> Server accepts into SynReceived.
        let t1 = SmolInstant::from_millis(10);
        cli_iface.poll(t1, &mut cli_dev, &mut cli_sockets);
        while let Some(pkt) = cli_dev.tx_queue.pop_front() {
            srv_dev.rx_queue.push_back(pkt);
        }
        srv_iface.poll(t1, &mut srv_dev, &mut srv_sockets);
        {
            let s = srv_sockets.get::<tcp::Socket>(srv_h);
            assert_eq!(s.state(), TcpState::SynReceived);
            assert!(
                !s.may_recv(),
                "sanity: smoltcp reports may_recv()==false in SynReceived"
            );
            assert!(
                !tcp_peer_closed_upload(s),
                "must NOT drop upload channel in SynReceived before client ACK/request arrives"
            );
        }

        // Step 2: Deliver SYN-ACK -> client sends ACK + HTTP request + FIN.
        let t2 = SmolInstant::from_millis(20);
        while let Some(pkt) = srv_dev.tx_queue.pop_front() {
            cli_dev.rx_queue.push_back(pkt);
        }
        cli_iface.poll(t2, &mut cli_dev, &mut cli_sockets);
        {
            let c = cli_sockets.get_mut::<tcp::Socket>(cli_h);
            assert_eq!(c.state(), TcpState::Established);
            c.send_slice(b"GET / HTTP/1.1\r\n\r\n").unwrap();
            c.close();
        }
        cli_iface.poll(t2, &mut cli_dev, &mut cli_sockets);
        while let Some(pkt) = cli_dev.tx_queue.pop_front() {
            srv_dev.rx_queue.push_back(pkt);
        }
        srv_iface.poll(t2, &mut srv_dev, &mut srv_sockets);

        // Step 3: Server is now in CloseWait WITH unread bytes in rx buffer.
        // tcp_peer_closed_upload must remain false until all buffered upload bytes are drained!
        let s = srv_sockets.get_mut::<tcp::Socket>(srv_h);
        assert_eq!(s.state(), TcpState::CloseWait);
        assert!(s.can_recv());
        assert!(
            !tcp_peer_closed_upload(s),
            "must NOT signal EOF while buffered upload bytes remain unread"
        );
        let mut buf = [0u8; 64];
        let n = s.recv_slice(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"GET / HTTP/1.1\r\n\r\n");
        assert!(!s.can_recv());
        assert!(
            tcp_peer_closed_upload(s),
            "must signal upload EOF once CloseWait buffer is fully drained"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn syn_received_peer_rst_returns_to_listen_and_is_reaped() {
        let mut cli_dev = VirtualTunDevice::new(1500);
        let mut srv_dev = VirtualTunDevice::new(1500);
        let now = SmolInstant::from_millis(0);

        let mut cli_cfg = IfaceConfig::new(HardwareAddress::Ip);
        cli_cfg.random_seed = 3;
        let mut cli_iface = Interface::new(cli_cfg, &mut cli_dev, now);
        cli_iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::v4(10, 0, 0, 2), 24));
        });
        let _ = cli_iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(10, 0, 0, 1));

        let mut srv_cfg = IfaceConfig::new(HardwareAddress::Ip);
        srv_cfg.random_seed = 4;
        let mut srv_iface = Interface::new(srv_cfg, &mut srv_dev, now);
        srv_iface.set_any_ip(true);
        srv_iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::v4(10, 0, 0, 1), 0));
        });
        let _ = srv_iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(10, 0, 0, 1));

        let mut cli_sockets = SocketSet::new(vec![]);
        let mut srv_sockets = SocketSet::new(vec![]);

        let mut cli_sock = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 4096]),
            tcp::SocketBuffer::new(vec![0u8; 4096]),
        );
        let mut srv_sock = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 4096]),
            tcp::SocketBuffer::new(vec![0u8; 4096]),
        );
        let dst = IpEndpoint::new(IpAddress::v4(1, 1, 1, 1), 443);
        srv_sock.listen(dst).unwrap();
        cli_sock.connect(cli_iface.context(), dst, 40001).unwrap();

        let cli_h = cli_sockets.add(cli_sock);
        let srv_h = srv_sockets.add(srv_sock);

        // Client sends SYN -> server enters SynReceived
        let t1 = SmolInstant::from_millis(10);
        cli_iface.poll(t1, &mut cli_dev, &mut cli_sockets);
        while let Some(pkt) = cli_dev.tx_queue.pop_front() {
            srv_dev.rx_queue.push_back(pkt);
        }
        srv_iface.poll(t1, &mut srv_dev, &mut srv_sockets);
        assert_eq!(
            srv_sockets.get::<tcp::Socket>(srv_h).state(),
            TcpState::SynReceived
        );
        assert!(!tcp_flow_is_dead(
            srv_sockets.get::<tcp::Socket>(srv_h),
            true
        ));

        // Client aborts (emits RST) before completing 3-way handshake -> server reverts to Listen
        let t2 = SmolInstant::from_millis(20);
        cli_sockets.get_mut::<tcp::Socket>(cli_h).abort();
        cli_iface.poll(t2, &mut cli_dev, &mut cli_sockets);
        while let Some(pkt) = cli_dev.tx_queue.pop_front() {
            srv_dev.rx_queue.push_back(pkt);
        }
        srv_iface.poll(t2, &mut srv_dev, &mut srv_sockets);
        let s = srv_sockets.get::<tcp::Socket>(srv_h);
        assert_eq!(s.state(), TcpState::Listen);
        assert!(
            tcp_peer_closed_upload(s),
            "peer RST reverting passive socket to Listen must close upload"
        );
        assert!(
            tcp_flow_is_dead(s, true),
            "passive socket reverted to Listen after RST must be reaped"
        );

        // Verify reap_dead_tcp_flows evicts the zombie Listen socket so a new SYN to the same
        // destination endpoint is accepted by the fresh socket rather than hijacked.
        let key_a = FlowKey {
            src: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 40001),
            dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443),
        };
        let (tx_a, _rx_a) = mpsc::channel::<Vec<u8>>(4);
        let (_tx_down_a, rx_down_a) = mpsc::channel::<Vec<u8>>(4);
        let mut tcp_flows = HashMap::new();
        tcp_flows.insert(
            key_a,
            TcpFlowEntry {
                handle: srv_h,
                to_relay: Some(tx_a),
                from_relay: rx_down_a,
                pending_relay: None,
                pending_down: Vec::new(),
                pending_down_pos: 0,
                down_eof: false,
                created_at: Instant::now(),
                closing_since: None,
                drain_stalled_since: None,
            },
        );
        reap_dead_tcp_flows(&mut tcp_flows, &mut srv_sockets);
        assert!(!tcp_flows.contains_key(&key_a));

        let mut cli_b = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 4096]),
            tcp::SocketBuffer::new(vec![0u8; 4096]),
        );
        cli_b.connect(cli_iface.context(), dst, 40002).unwrap();
        let _cli_b_h = cli_sockets.add(cli_b);
        let mut srv_b = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 4096]),
            tcp::SocketBuffer::new(vec![0u8; 4096]),
        );
        srv_b.listen(dst).unwrap();
        let srv_b_h = srv_sockets.add(srv_b);

        let t3 = SmolInstant::from_millis(30);
        cli_iface.poll(t3, &mut cli_dev, &mut cli_sockets);
        while let Some(pkt) = cli_dev.tx_queue.pop_front() {
            srv_dev.rx_queue.push_back(pkt);
        }
        srv_iface.poll(t3, &mut srv_dev, &mut srv_sockets);
        let sb = srv_sockets.get::<tcp::Socket>(srv_b_h);
        assert_eq!(sb.state(), TcpState::SynReceived);
        assert_eq!(
            sb.remote_endpoint(),
            Some(IpEndpoint::new(IpAddress::v4(10, 0, 0, 2), 40002))
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn closed_socket_retains_unread_upload_bytes_until_drained_or_sink_gone() {
        let mut cli_dev = VirtualTunDevice::new(1500);
        let mut srv_dev = VirtualTunDevice::new(1500);
        let now = SmolInstant::from_millis(0);

        let mut cli_cfg = IfaceConfig::new(HardwareAddress::Ip);
        cli_cfg.random_seed = 5;
        let mut cli_iface = Interface::new(cli_cfg, &mut cli_dev, now);
        cli_iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::v4(10, 0, 0, 2), 24));
        });
        let _ = cli_iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(10, 0, 0, 1));

        let mut srv_cfg = IfaceConfig::new(HardwareAddress::Ip);
        srv_cfg.random_seed = 6;
        let mut srv_iface = Interface::new(srv_cfg, &mut srv_dev, now);
        srv_iface.set_any_ip(true);
        srv_iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::v4(10, 0, 0, 1), 0));
        });
        let _ = srv_iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(10, 0, 0, 1));

        let mut cli_sockets = SocketSet::new(vec![]);
        let mut srv_sockets = SocketSet::new(vec![]);

        let mut cli_sock = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 4096]),
            tcp::SocketBuffer::new(vec![0u8; 4096]),
        );
        let mut srv_sock = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 4096]),
            tcp::SocketBuffer::new(vec![0u8; 4096]),
        );
        let dst = IpEndpoint::new(IpAddress::v4(1, 1, 1, 1), 80);
        srv_sock.listen(dst).unwrap();
        cli_sock.connect(cli_iface.context(), dst, 40003).unwrap();
        let cli_h = cli_sockets.add(cli_sock);
        let srv_h = srv_sockets.add(srv_sock);

        // Complete 3-way handshake, client uploads payload + FIN, server closes (LastAck),
        // client ACKs server's FIN -> server reaches Closed while rx_buffer still holds payload.
        for step in 1..=6 {
            let t = SmolInstant::from_millis(step * 10);
            cli_iface.poll(t, &mut cli_dev, &mut cli_sockets);
            if step == 2 {
                let c = cli_sockets.get_mut::<tcp::Socket>(cli_h);
                c.send_slice(b"upload-tail").unwrap();
                c.close();
                cli_iface.poll(t, &mut cli_dev, &mut cli_sockets);
            }
            while let Some(pkt) = cli_dev.tx_queue.pop_front() {
                srv_dev.rx_queue.push_back(pkt);
            }
            srv_iface.poll(t, &mut srv_dev, &mut srv_sockets);
            if step == 2 {
                srv_sockets.get_mut::<tcp::Socket>(srv_h).close();
                srv_iface.poll(t, &mut srv_dev, &mut srv_sockets);
            }
            while let Some(pkt) = srv_dev.tx_queue.pop_front() {
                cli_dev.rx_queue.push_back(pkt);
            }
        }

        let s = srv_sockets.get_mut::<tcp::Socket>(srv_h);
        assert_eq!(s.state(), TcpState::Closed);
        assert!(s.can_recv());
        assert!(
            !tcp_flow_is_dead(s, true),
            "Closed socket with unread upload bytes and active sink must not be reaped yet"
        );
        assert!(
            tcp_flow_is_dead(s, false),
            "Closed socket with dropped upload sink must be reaped"
        );

        // Verify reap_dead_tcp_flows preserves the Closed socket while to_relay_rx is alive,
        // and immediately reaps it once to_relay_rx is dropped (even while to_relay is still Some).
        let key = FlowKey {
            src: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 40003),
            dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 80),
        };
        let (to_tx, to_rx) = mpsc::channel::<Vec<u8>>(4);
        let (_from_tx, from_rx) = mpsc::channel::<Vec<u8>>(4);
        let mut tcp_flows = HashMap::new();
        tcp_flows.insert(
            key,
            TcpFlowEntry {
                handle: srv_h,
                to_relay: Some(to_tx),
                from_relay: from_rx,
                pending_relay: None,
                pending_down: Vec::new(),
                pending_down_pos: 0,
                down_eof: false,
                created_at: Instant::now(),
                closing_since: None,
                drain_stalled_since: None,
            },
        );
        reap_dead_tcp_flows(&mut tcp_flows, &mut srv_sockets);
        assert!(
            tcp_flows.contains_key(&key),
            "reap_dead_tcp_flows must preserve Closed socket with unread bytes while sink is open"
        );
        let mut buf = [0u8; 32];
        let n = srv_sockets
            .get_mut::<tcp::Socket>(srv_h)
            .recv_slice(&mut buf)
            .unwrap();
        assert_eq!(&buf[..n], b"upload-tail");
        assert!(
            tcp_flow_is_dead(srv_sockets.get::<tcp::Socket>(srv_h), true),
            "Closed socket must be reaped once unread upload bytes are drained"
        );

        // Re-check with a fresh unread Closed socket whose receiver drops while to_relay is Some
        let mut srv2_sock = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 4096]),
            tcp::SocketBuffer::new(vec![0u8; 4096]),
        );
        let mut cli2_sock = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 4096]),
            tcp::SocketBuffer::new(vec![0u8; 4096]),
        );
        srv2_sock.listen(dst).unwrap();
        cli2_sock.connect(cli_iface.context(), dst, 40004).unwrap();
        let cli2_h = cli_sockets.add(cli2_sock);
        let srv2_h = srv_sockets.add(srv2_sock);
        for step in 10..=15 {
            let t = SmolInstant::from_millis(step * 10);
            cli_iface.poll(t, &mut cli_dev, &mut cli_sockets);
            if step == 11 {
                let c = cli_sockets.get_mut::<tcp::Socket>(cli2_h);
                c.send_slice(b"dropped-sink").unwrap();
                c.close();
                cli_iface.poll(t, &mut cli_dev, &mut cli_sockets);
            }
            while let Some(pkt) = cli_dev.tx_queue.pop_front() {
                srv_dev.rx_queue.push_back(pkt);
            }
            srv_iface.poll(t, &mut srv_dev, &mut srv_sockets);
            if step == 11 {
                srv_sockets.get_mut::<tcp::Socket>(srv2_h).close();
                srv_iface.poll(t, &mut srv_dev, &mut srv_sockets);
            }
            while let Some(pkt) = srv_dev.tx_queue.pop_front() {
                cli_dev.rx_queue.push_back(pkt);
            }
        }
        assert_eq!(
            srv_sockets.get::<tcp::Socket>(srv2_h).state(),
            TcpState::Closed
        );
        assert!(srv_sockets.get::<tcp::Socket>(srv2_h).can_recv());
        let key2 = FlowKey {
            src: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 40004),
            dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 80),
        };
        let (to_tx2, to_rx2) = mpsc::channel::<Vec<u8>>(4);
        let (_from_tx2, from_rx2) = mpsc::channel::<Vec<u8>>(4);
        drop(to_rx2);
        drop(to_rx);
        tcp_flows.insert(
            key2,
            TcpFlowEntry {
                handle: srv2_h,
                to_relay: Some(to_tx2),
                from_relay: from_rx2,
                pending_relay: None,
                pending_down: Vec::new(),
                pending_down_pos: 0,
                down_eof: false,
                created_at: Instant::now(),
                closing_since: None,
                drain_stalled_since: None,
            },
        );
        reap_dead_tcp_flows(&mut tcp_flows, &mut srv_sockets);
        assert!(
            !tcp_flows.contains_key(&key2),
            "reap_dead_tcp_flows must reap Closed socket once to_relay receiver is dropped"
        );
    }

    #[test]
    fn virtual_tun_device_recycles_rx_buffers_and_sets_ipv4_tx_checksum() {
        let mut dev = VirtualTunDevice::new(1400);
        assert!(matches!(dev.capabilities().checksum.ipv4, Checksum::Tx));
        assert!(matches!(dev.capabilities().checksum.tcp, Checksum::Both));

        dev.push_rx(b"packet-one");
        dev.push_rx(b"packet-two");
        assert_eq!(dev.rx_queue.len(), 2);
        assert_eq!(dev.rx_pool.len(), 0);

        let now = SmolInstant::from_millis(0);
        let (rx1, _) = dev.receive(now).unwrap();
        rx1.consume(|b| assert_eq!(b, b"packet-one"));
        assert_eq!(dev.rx_pool.len(), 1);

        let (rx2, _) = dev.receive(now).unwrap();
        rx2.consume(|b| assert_eq!(b, b"packet-two"));
        assert_eq!(dev.rx_pool.len(), 2);

        // Next push_rx reuses pooled buffer without growing pool past previous allocations
        dev.push_rx(b"packet-three");
        assert_eq!(dev.rx_pool.len(), 1);
        let (rx3, _) = dev.receive(now).unwrap();
        rx3.consume(|b| assert_eq!(b, b"packet-three"));
        assert_eq!(dev.rx_pool.len(), 2);
    }

    #[tokio::test]
    async fn channel_stream_fast_path_and_backpressure_wake_notify() {
        use tokio::io::AsyncWriteExt;

        let (_to_tx, to_rx) = mpsc::channel::<Vec<u8>>(4);
        let (from_tx, mut from_rx) = mpsc::channel::<Vec<u8>>(1);
        let wake = Arc::new(Notify::new());
        let mut stream = ChannelStream {
            rx: to_rx,
            rx_buf: Vec::new(),
            rx_pos: 0,
            tx: Some(from_tx),
            reserve_fut: None,
            wake: Arc::clone(&wake),
        };

        // Fast path writes up to TUN_CHAN_CHUNK_BYTES in one chunk and notifies TUN loop
        let big = vec![0x5Au8; TUN_CHAN_CHUNK_BYTES];
        let n = stream.write(&big).await.unwrap();
        assert_eq!(n, TUN_CHAN_CHUNK_BYTES);
        wake.notified().await;

        // Channel (cap=1) is now full -> second write exercises backpressure slow path until drained
        let write_fut = async {
            stream.write_all(b"after-drain").await.unwrap();
            stream.shutdown().await.unwrap();
        };
        let drain_fut = async {
            let first = from_rx.recv().await.unwrap();
            assert_eq!(first.len(), TUN_CHAN_CHUNK_BYTES);
            let second = from_rx.recv().await.unwrap();
            assert_eq!(second, b"after-drain");
            assert!(from_rx.recv().await.is_none());
        };
        tokio::join!(write_fut, drain_fut);
    }

    #[test]
    fn should_poll_smoltcp_dispatches_overdue_timer_without_rx_or_sleep() {
        let t10 = SmolInstant::from_millis(10);
        let t20 = SmolInstant::from_millis(20);
        // Relay wake before deadline with no RX packets skips redundant top-of-loop poll
        assert!(!should_poll_smoltcp(false, false, true, t10, Some(t20)));
        // Once deadline is reached/passed, poll MUST run even if sleep was cancelled by L3/UDP traffic
        assert!(should_poll_smoltcp(false, false, true, t20, Some(t20)));
        assert!(should_poll_smoltcp(false, false, true, t20, Some(t10)));
        // Idle (no TCP flows) does not poll on stale deadline when rx_queue is empty
        assert!(!should_poll_smoltcp(false, false, false, t20, Some(t10)));
        // Explicit sleep wake or queued RX always polls
        assert!(should_poll_smoltcp(true, false, false, t10, None));
        assert!(should_poll_smoltcp(false, true, false, t10, None));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn virtual_tun_device_direct_tx_backpressure_preserves_fifo_and_resumes() {
        use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};

        let mut fds = [-1 as libc::c_int; 2];
        let rc = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        };
        assert_eq!(rc, 0, "socketpair failed");
        let tx_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let rx_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        // Shrink buffers so WouldBlock triggers quickly and deterministically.
        let small: libc::c_int = 4096;
        unsafe {
            libc::setsockopt(
                tx_fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&small as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            libc::setsockopt(
                rx_fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                (&small as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }

        let mut dev = VirtualTunDevice::new_direct(1400, tx_fd.as_raw_fd());
        let now = SmolInstant::from_millis(0);

        // 1. Direct tx_scratch fast path delivers immediately without queuing in tx_queue
        dev.transmit(now)
            .unwrap()
            .consume(64, |buf| buf.copy_from_slice(&[0x11u8; 64]));
        assert!(dev.tx_queue.is_empty());
        let mut got = [0u8; 1024];
        let n = read_fd_nonblock(rx_fd.as_raw_fd(), &mut got).unwrap();
        assert_eq!(n, 64);
        assert_eq!(&got[..n], &[0x11u8; 64]);

        // 2. Flood until kernel socketpair hits WouldBlock and tx_queue reaches MAX_TUN_TX_BACKLOG
        let mut seq: u32 = 0;
        for _ in 0..(MAX_TUN_TX_BACKLOG + 2048) {
            let Some(tok) = dev.transmit(now) else {
                break;
            };
            let s = seq;
            tok.consume(512, |buf| {
                buf.fill(0);
                buf[..4].copy_from_slice(&s.to_be_bytes());
            });
            seq += 1;
        }
        assert_eq!(
            dev.tx_queue.len(),
            MAX_TUN_TX_BACKLOG,
            "tx_queue must cap at MAX_TUN_TX_BACKLOG under WouldBlock"
        );
        assert!(
            dev.transmit(now).is_none(),
            "transmit() must pause smoltcp egress losslessly when tx_queue is full"
        );

        // 3. Drain peer socket + flush_tx_queue() and verify strict FIFO ordering & resumption
        let mut received_seqs: Vec<u32> = Vec::with_capacity(seq as usize);
        for _ in 0..((seq as usize) + 32) {
            while let Ok(rn) = read_fd_nonblock(rx_fd.as_raw_fd(), &mut got) {
                assert_eq!(rn, 512);
                received_seqs.push(u32::from_be_bytes([got[0], got[1], got[2], got[3]]));
            }
            dev.flush_tx_queue();
            if dev.tx_queue.is_empty() && received_seqs.len() == seq as usize {
                break;
            }
        }
        assert!(dev.tx_queue.is_empty());
        assert!(
            dev.transmit(now).is_some(),
            "transmit() must resume once flush_tx_queue drains backlog"
        );
        let expected: Vec<u32> = (0..seq).collect();
        assert_eq!(
            received_seqs, expected,
            "all packets must arrive in strict FIFO order"
        );
    }

    #[test]
    fn poll_smoltcp_burst_drains_multi_mss_window_in_single_call() {
        let mut cli_dev = VirtualTunDevice::new(1400);
        let mut srv_dev = VirtualTunDevice::new(1400);
        let t0 = SmolInstant::from_millis(0);

        let mut cli_cfg = IfaceConfig::new(HardwareAddress::Ip);
        cli_cfg.random_seed = 7;
        let mut cli_iface = Interface::new(cli_cfg, &mut cli_dev, t0);
        cli_iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::v4(10, 0, 0, 2), 24));
        });
        let _ = cli_iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(10, 0, 0, 1));

        let mut srv_cfg = IfaceConfig::new(HardwareAddress::Ip);
        srv_cfg.random_seed = 8;
        let mut srv_iface = Interface::new(srv_cfg, &mut srv_dev, t0);
        srv_iface.set_any_ip(true);
        srv_iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::v4(10, 0, 0, 1), 0));
        });
        let _ = srv_iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(10, 0, 0, 1));

        let mut cli_sockets = SocketSet::new(vec![]);
        let mut srv_sockets = SocketSet::new(vec![]);

        let mut cli_sock = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
            tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
        );
        cli_sock.set_nagle_enabled(false);
        cli_sock.set_ack_delay(None);

        let mut srv_sock = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
            tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
        );
        srv_sock.set_nagle_enabled(false);
        srv_sock.set_ack_delay(None);

        let dst = IpEndpoint::new(IpAddress::v4(1, 1, 1, 1), 443);
        srv_sock.listen(dst).unwrap();
        cli_sock.connect(cli_iface.context(), dst, 45000).unwrap();
        let cli_h = cli_sockets.add(cli_sock);
        let srv_h = srv_sockets.add(srv_sock);

        // Complete 3-way TCP handshake
        for step in 1..=4 {
            let t = SmolInstant::from_millis(step * 10);
            cli_iface.poll(t, &mut cli_dev, &mut cli_sockets);
            while let Some(pkt) = cli_dev.tx_queue.pop_front() {
                srv_dev.push_rx(&pkt);
            }
            srv_iface.poll(t, &mut srv_dev, &mut srv_sockets);
            while let Some(pkt) = srv_dev.tx_queue.pop_front() {
                cli_dev.push_rx(&pkt);
            }
        }
        assert_eq!(
            srv_sockets.get::<tcp::Socket>(srv_h).state(),
            TcpState::Established
        );
        assert_eq!(
            cli_sockets.get::<tcp::Socket>(cli_h).state(),
            TcpState::Established
        );

        // Queue 16 KiB (~12 MSS segments at MTU 1400) and emit with a SINGLE poll_smoltcp_burst()
        let payload = vec![0xABu8; 16 * 1024];
        let sent = srv_sockets
            .get_mut::<tcp::Socket>(srv_h)
            .send_slice(&payload)
            .unwrap();
        assert_eq!(sent, payload.len());

        let t5 = SmolInstant::from_millis(50);
        poll_smoltcp_burst(&mut srv_iface, t5, &mut srv_dev, &mut srv_sockets);
        assert!(
            srv_dev.tx_queue.len() >= 12,
            "poll_smoltcp_burst must emit all ~12 MSS segments in one call, got {}",
            srv_dev.tx_queue.len()
        );

        // Deliver all emitted segments to client and verify complete 16 KiB arrival in one pass
        while let Some(pkt) = srv_dev.tx_queue.pop_front() {
            cli_dev.push_rx(&pkt);
        }
        cli_iface.poll(t5, &mut cli_dev, &mut cli_sockets);
        let mut received = vec![0u8; payload.len()];
        let got = cli_sockets
            .get_mut::<tcp::Socket>(cli_h)
            .recv_slice(&mut received)
            .unwrap();
        assert_eq!(got, payload.len());
        assert_eq!(received, payload);
    }

    #[test]
    fn random_smoltcp_seed_is_nonzero_and_unpredictable() {
        let s1 = random_smoltcp_seed();
        let s2 = random_smoltcp_seed();
        assert_ne!(s1, 0);
        assert_ne!(s2, 0);
        assert_ne!(s1, 0x51a7_9b23);
        assert_ne!(s1, s2);
    }

    #[test]
    fn stalled_download_drain_aborts_after_30s_and_emits_rst_when_polled_before_removal() {
        let mut cli_dev = VirtualTunDevice::new(1500);
        let mut srv_dev = VirtualTunDevice::new(1500);
        let t0 = SmolInstant::from_millis(0);

        let mut cli_cfg = IfaceConfig::new(HardwareAddress::Ip);
        cli_cfg.random_seed = 11;
        let mut cli_iface = Interface::new(cli_cfg, &mut cli_dev, t0);
        cli_iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::v4(10, 0, 0, 2), 24));
        });
        let _ = cli_iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(10, 0, 0, 1));

        let mut srv_cfg = IfaceConfig::new(HardwareAddress::Ip);
        srv_cfg.random_seed = 12;
        let mut srv_iface = Interface::new(srv_cfg, &mut srv_dev, t0);
        srv_iface.set_any_ip(true);
        srv_iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::v4(10, 0, 0, 1), 0));
        });
        let _ = srv_iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(10, 0, 0, 1));

        let mut cli_sockets = SocketSet::new(vec![]);
        let mut srv_sockets = SocketSet::new(vec![]);
        let mut cli_sock = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 4096]),
            tcp::SocketBuffer::new(vec![0u8; 4096]),
        );
        let mut srv_sock = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 4096]),
            tcp::SocketBuffer::new(vec![0u8; 4096]),
        );
        let dst = IpEndpoint::new(IpAddress::v4(1, 1, 1, 1), 443);
        srv_sock.listen(dst).unwrap();
        cli_sock.connect(cli_iface.context(), dst, 46000).unwrap();
        let _cli_h = cli_sockets.add(cli_sock);
        let srv_h = srv_sockets.add(srv_sock);

        for step in 1..=4 {
            let t = SmolInstant::from_millis(step * 10);
            cli_iface.poll(t, &mut cli_dev, &mut cli_sockets);
            while let Some(pkt) = cli_dev.tx_queue.pop_front() {
                srv_dev.push_rx(&pkt);
            }
            srv_iface.poll(t, &mut srv_dev, &mut srv_sockets);
            while let Some(pkt) = srv_dev.tx_queue.pop_front() {
                cli_dev.push_rx(&pkt);
            }
        }
        assert_eq!(
            srv_sockets.get::<tcp::Socket>(srv_h).state(),
            TcpState::Established
        );

        let (to_tx, to_rx) = mpsc::channel::<Vec<u8>>(4);
        let (from_tx, from_rx) = mpsc::channel::<Vec<u8>>(4);
        from_tx.try_send(vec![0x77u8; 1024]).unwrap();
        drop(from_tx); // Server half-closed download while chunk remains buffered

        let base = Instant::now();
        let mut entry = TcpFlowEntry {
            handle: srv_h,
            to_relay: Some(to_tx),
            from_relay: from_rx,
            pending_relay: None,
            pending_down: vec![0x88u8; 512],
            pending_down_pos: 0,
            down_eof: false,
            created_at: base,
            closing_since: None,
            drain_stalled_since: None,
        };

        let sock = srv_sockets.get_mut::<tcp::Socket>(srv_h);
        // While `to_rx` is still alive (active half-closed TCP upload), must NOT abort even after >= 30s!
        assert!(!check_stalled_download_drain(&mut entry, sock, false, base));
        assert!(entry.drain_stalled_since.is_none());
        assert!(!check_stalled_download_drain(
            &mut entry,
            sock,
            false,
            base + Duration::from_secs(60)
        ));
        assert_eq!(sock.state(), TcpState::Established);

        // Once relay exits (dropping `to_rx`), progress still resets stall timer; zero progress aborts at +30s.
        drop(to_rx);
        assert!(!check_stalled_download_drain(&mut entry, sock, true, base));
        assert!(entry.drain_stalled_since.is_none());
        assert!(!check_stalled_download_drain(&mut entry, sock, false, base));
        assert!(entry.drain_stalled_since.is_some());
        assert!(!check_stalled_download_drain(
            &mut entry,
            sock,
            false,
            base + Duration::from_secs(29)
        ));
        assert!(check_stalled_download_drain(
            &mut entry,
            sock,
            false,
            base + Duration::from_secs(30)
        ));
        assert!(entry.pending_down.is_empty());
        assert!(entry.from_relay.is_empty());
        assert!(entry.to_relay.is_none());
        assert_eq!(sock.state(), TcpState::Closed);

        // Polling smoltcp BEFORE removing the aborted socket must emit the wire TCP RST.
        srv_dev.tx_queue.clear();
        poll_smoltcp_burst(
            &mut srv_iface,
            SmolInstant::from_millis(100),
            &mut srv_dev,
            &mut srv_sockets,
        );
        let saw_rst = srv_dev.tx_queue.iter().any(|pkt| {
            pkt.len() >= 40 && (pkt[0] >> 4) == 4 && pkt[9] == 6 && (pkt[33] & 0x04) != 0
        });
        assert!(
            saw_rst,
            "polling smoltcp before removing an aborted socket must emit a TCP RST packet"
        );
    }

    #[test]
    fn probe_l3_bypass_returns_reject_and_does_not_mutate_autolist_hits() {
        let cfg_json = r#"{
            "outbounds": [
                { "type": "direct", "tag": "direct" }
            ],
            "route": {
                "rules": [
                    { "domain_suffix": ["allowed.example"], "outbound": "direct" },
                    { "network": "udp", "port": 443, "action": "reject" },
                    { "network": "tcp", "port": 443, "action": "reject" }
                ],
                "final": "direct"
            }
        }"#;
        let cfg = awgm_proto::Config::from_json_str(cfg_json).unwrap();
        let outbounds = awgm_outbound::OutboundRegistry::from_config(&cfg).unwrap();
        let router = Arc::new(awgm_router::Router::from_config(&cfg, None).unwrap());
        let autolist = Arc::new(awgm_router::AutolistEngine::new(
            awgm_router::AutolistConfig::default(),
        ));
        autolist
            .add_ip(
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                Some(300),
                Some("direct"),
            )
            .unwrap();
        router.attach_autolist(Arc::clone(&autolist));
        let rt = InboundRuntime {
            router,
            outbounds,
            dns: None,
            stats: awgm_proto::StatsRegistry::new(),
        };
        let res = probe_l3_bypass(
            &rt,
            "tun-in",
            None,
            true,
            false,
            Network::Udp,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443),
        );
        assert!(matches!(res, L3Probe::Reject));
        // TCP Reject preceded by a domain rule with sniff=true MUST return FallbackL4 (needs SNI sniff).
        let tcp_sniff_reject = probe_l3_bypass(
            &rt,
            "tun-in",
            None,
            true,
            false,
            Network::Tcp,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443),
        );
        assert!(matches!(tcp_sniff_reject, L3Probe::FallbackL4));
        // Same TCP Reject with sniff=false returns Reject.
        let tcp_nosniff_reject = probe_l3_bypass(
            &rt,
            "tun-in",
            None,
            false,
            false,
            Network::Tcp,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443),
        );
        assert!(matches!(tcp_nosniff_reject, L3Probe::Reject));
        let non_reject = probe_l3_bypass(
            &rt,
            "tun-in",
            None,
            false,
            false,
            Network::Udp,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
        );
        assert!(matches!(non_reject, L3Probe::FallbackL4));
        // Speculative L3 probes must use route_peek() and NEVER increment Autolist hit counters.
        assert_eq!(autolist.snapshot().stats.total_route_hits, 0);
        // Sanity check: an actual committed route() call DOES hit the attached Autolist entry.
        let _ = rt.router.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Udp,
            source_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
            target: TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53)),
            protocol: None,
            sniffed_domain: None,
        });
        assert_eq!(autolist.snapshot().stats.total_route_hits, 1);
    }

    #[test]
    fn probe_l3_bypass_rejects_fakeip_block_missing_dns_and_tcp_only_udp() {
        let cfg_json = r#"{
            "outbounds": [
                { "type": "direct", "tag": "direct" },
                { "type": "block", "tag": "block" },
                { "type": "selector", "tag": "sel-block", "outbounds": ["block", "direct"], "default": "block" },
                { "type": "http", "tag": "http-tcp-only", "server": "127.0.0.1", "server_port": 8080 }
            ],
            "route": {
                "rules": [
                    { "domain_suffix": ["ads.example"], "action": "reject" },
                    { "domain_suffix": ["blocked.example"], "outbound": "sel-block" },
                    { "port": 53, "action": "hijack-dns" },
                    { "port": 8443, "outbound": "http-tcp-only" }
                ],
                "final": "direct"
            }
        }"#;
        let cfg = awgm_proto::Config::from_json_str(cfg_json).unwrap();
        let outbounds = awgm_outbound::OutboundRegistry::from_config(&cfg).unwrap();
        let fakeip = Arc::new(
            awgm_router::FakeIpPool::from_config(&awgm_proto::config::FakeIpConfig::default())
                .unwrap(),
        );
        let ads_ip = fakeip.try_allocate_v4("ads.example").unwrap();
        let blocked_ip = fakeip.try_allocate_v4("blocked.example").unwrap();
        let ok_ip = fakeip.try_allocate_v4("ok.example").unwrap();
        let router = Arc::new(awgm_router::Router::from_config(&cfg, Some(fakeip)).unwrap());
        let rt = InboundRuntime {
            router,
            outbounds,
            dns: None,
            stats: awgm_proto::StatsRegistry::new(),
        };
        let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

        // 1. FakeIP matching a Reject rule rejects early on both TCP (no prior sniffable rule) and UDP.
        assert!(matches!(
            probe_l3_bypass(
                &rt,
                "tun-in",
                None,
                true,
                false,
                Network::Udp,
                src,
                SocketAddr::new(IpAddr::V4(ads_ip), 443),
            ),
            L3Probe::Reject
        ));
        assert!(matches!(
            probe_l3_bypass(
                &rt,
                "tun-in",
                None,
                true,
                false,
                Network::Tcp,
                src,
                SocketAddr::new(IpAddr::V4(ads_ip), 443),
            ),
            L3Probe::Reject
        ));

        // 2. FakeIP matching a Selector -> Block outbound rejects early on UDP.
        assert!(matches!(
            probe_l3_bypass(
                &rt,
                "tun-in",
                None,
                false,
                false,
                Network::Udp,
                src,
                SocketAddr::new(IpAddr::V4(blocked_ip), 443),
            ),
            L3Probe::Reject
        ));

        // 3. Allowed FakeIP still falls back to L4 (never UseL3).
        assert!(matches!(
            probe_l3_bypass(
                &rt,
                "tun-in",
                None,
                false,
                false,
                Network::Udp,
                src,
                SocketAddr::new(IpAddr::V4(ok_ip), 443),
            ),
            L3Probe::FallbackL4
        ));

        // 4. HijackDns with rt.dns == None rejects early on UDP.
        assert!(matches!(
            probe_l3_bypass(
                &rt,
                "tun-in",
                None,
                false,
                false,
                Network::Udp,
                src,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53),
            ),
            L3Probe::Reject
        ));

        // 5. TCP-only outbound rejects early on UDP, falls back to L4 on TCP.
        assert!(matches!(
            probe_l3_bypass(
                &rt,
                "tun-in",
                None,
                false,
                false,
                Network::Udp,
                src,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 8443),
            ),
            L3Probe::Reject
        ));
        assert!(matches!(
            probe_l3_bypass(
                &rt,
                "tun-in",
                None,
                false,
                false,
                Network::Tcp,
                src,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 8443),
            ),
            L3Probe::FallbackL4
        ));

        // 6. Missing forced outbound rejects early.
        assert!(matches!(
            probe_l3_bypass(
                &rt,
                "tun-in",
                Some("missing-ob"),
                false,
                false,
                Network::Udp,
                src,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 9443),
            ),
            L3Probe::Reject
        ));
    }

    fn reference_checksum_part(data: &[u8]) -> u32 {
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

    #[allow(clippy::too_many_arguments)]
    fn make_ipv4_tcp_seg(
        src: [u8; 4],
        dst: [u8; 4],
        sport: u16,
        dport: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let tot_len = 40 + payload.len();
        let mut pkt = vec![0u8; tot_len];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(tot_len as u16).to_be_bytes());
        pkt[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
        pkt[6] = 0x40; // DF
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&src);
        pkt[16..20].copy_from_slice(&dst);
        let ip_csum = internet_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

        pkt[20..22].copy_from_slice(&sport.to_be_bytes());
        pkt[22..24].copy_from_slice(&dport.to_be_bytes());
        pkt[24..28].copy_from_slice(&seq.to_be_bytes());
        pkt[28..32].copy_from_slice(&ack.to_be_bytes());
        pkt[32] = 0x50; // 20-byte TCP header
        pkt[33] = flags;
        pkt[34..36].copy_from_slice(&65535u16.to_be_bytes());
        pkt[40..].copy_from_slice(payload);
        fill_tcp_checksum(&mut pkt);
        pkt
    }

    #[allow(clippy::too_many_arguments)]
    fn make_ipv6_tcp_seg(
        src: [u8; 16],
        dst: [u8; 16],
        sport: u16,
        dport: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let tcp_len = 20 + payload.len();
        let mut pkt = vec![0u8; 40 + tcp_len];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&(tcp_len as u16).to_be_bytes());
        pkt[6] = 6;
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&src);
        pkt[24..40].copy_from_slice(&dst);

        pkt[40..42].copy_from_slice(&sport.to_be_bytes());
        pkt[42..44].copy_from_slice(&dport.to_be_bytes());
        pkt[44..48].copy_from_slice(&seq.to_be_bytes());
        pkt[48..52].copy_from_slice(&ack.to_be_bytes());
        pkt[52] = 0x50;
        pkt[53] = flags;
        pkt[54..56].copy_from_slice(&65535u16.to_be_bytes());
        pkt[60..].copy_from_slice(payload);
        fill_tcp_checksum(&mut pkt);
        pkt
    }

    #[test]
    fn virtio_net_hdr_layout_and_host_endian_roundtrip() {
        assert_eq!(std::mem::size_of::<VirtioNetHdr>(), VIRTIO_NET_HDR_LEN);
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: 52,
            gso_size: 1360,
            csum_start: 20,
            csum_offset: 16,
        };
        let raw = hdr.to_bytes();
        assert_eq!(VirtioNetHdr::from_bytes(&raw), hdr);
    }

    #[test]
    fn fast_word_checksum_matches_reference_and_completes_partial_offload() {
        let mut sample = Vec::with_capacity(257);
        for i in 0..257u32 {
            sample.push(((i.wrapping_mul(73).wrapping_add(19)) & 0xff) as u8);
        }
        for len in 0..=sample.len() {
            let slice = &sample[..len];
            let fast = fold_checksum_sum(checksum_part(slice));
            let ref_csum = fold_checksum_sum(reference_checksum_part(slice));
            assert_eq!(fast, ref_csum, "checksum mismatch at len={len}");
        }
        // Carry across byte boundary inside 16-bit lane
        for edge in [
            &[0xff, 0x80, 0x00, 0x80][..],
            &[0x80, 0xff, 0x80, 0x00][..],
            &[0xff, 0xff, 0xff, 0xff, 0xff][..],
        ] {
            assert_eq!(
                fold_checksum_sum(checksum_part(edge)),
                fold_checksum_sum(reference_checksum_part(edge))
            );
        }

        // Verify `prepare_smoltcp_vnet_hdr` + `complete_partial_csum` == `fill_tcp_checksum`
        let payload = b"hello-partial-checksum-odd-length!";
        let mut pkt_partial = make_ipv4_tcp_seg(
            [10, 0, 0, 2],
            [1, 1, 1, 1],
            443,
            51000,
            1000,
            2000,
            0x18,
            payload,
        );
        let mut pkt_full = pkt_partial.clone();
        let vh = prepare_smoltcp_vnet_hdr(&mut pkt_partial);
        assert_eq!(vh.flags, VIRTIO_NET_HDR_F_NEEDS_CSUM);
        assert_eq!(vh.csum_start, 20);
        assert_eq!(vh.csum_offset, 16);
        complete_partial_csum(
            &mut pkt_partial,
            vh.csum_start as usize,
            vh.csum_offset as usize,
        );
        fill_tcp_checksum(&mut pkt_full);
        assert_eq!(pkt_partial[36..38], pkt_full[36..38]);
        // Full TCP checksum verification (pseudo + TCP header + payload must fold to 0)
        let verify = fold_checksum_sum(
            tcp4_pseudo_sum(
                &pkt_partial[12..16],
                &pkt_partial[16..20],
                pkt_partial.len() - 20,
            ) + checksum_part(&pkt_partial[20..]),
        );
        assert_eq!(verify, 0);

        // Same verification for IPv6 TCP
        let src6 = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let dst6 = [
            0x26, 0x06, 0x47, 0, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11,
        ];
        let mut pkt6_partial = make_ipv6_tcp_seg(src6, dst6, 443, 51001, 500, 600, 0x18, payload);
        let mut pkt6_full = pkt6_partial.clone();
        let vh6 = prepare_smoltcp_vnet_hdr(&mut pkt6_partial);
        assert_eq!(vh6.csum_start, 40);
        complete_partial_csum(
            &mut pkt6_partial,
            vh6.csum_start as usize,
            vh6.csum_offset as usize,
        );
        fill_tcp_checksum(&mut pkt6_full);
        assert_eq!(pkt6_partial[56..58], pkt6_full[56..58]);
    }

    #[test]
    fn rx_gso_tcpv4_and_tcpv6_split_handles_forwarded_hdr_len_and_flags() {
        // IPv4: 2500 bytes payload with MSS=1000 -> 3 segments (1000, 1000, 500)
        // Set `vh.hdr_len = 64 > seg_hdr (40)` to simulate LAN-forwarded skb_headlen.
        let payload: Vec<u8> = (0..2500).map(|i| (i & 0xff) as u8).collect();
        let gso_v4 = make_ipv4_tcp_seg(
            [192, 168, 90, 5],
            [1, 1, 1, 1],
            50000,
            443,
            10_000,
            20_000,
            0x99, // CWR | ACK | PSH | FIN
            &payload,
        );
        let vh4 = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: 64,
            gso_size: 1000,
            csum_start: 20,
            csum_offset: 16,
        };
        let mut scratch = Vec::new();
        let mut segs: Vec<Vec<u8>> = Vec::new();
        let n = split_rx_gso_tcpv4(&gso_v4, vh4, &mut scratch, |s| segs.push(s.to_vec()));
        assert_eq!(n, 3);
        assert_eq!(segs.len(), 3);
        assert_eq!(segs[0].len(), 1040);
        assert_eq!(segs[1].len(), 1040);
        assert_eq!(segs[2].len(), 540);
        // Valid IPv4 header checksums and incrementing IP ID
        for (idx, s) in segs.iter().enumerate() {
            assert_eq!(internet_checksum(&s[..20]), 0);
            assert_eq!(
                u16::from_be_bytes([s[4], s[5]]),
                0x1234u16.wrapping_add(idx as u16)
            );
        }
        // Sequence numbers & TCP flags (CWR only on first; FIN|PSH only on last)
        assert_eq!(
            u32::from_be_bytes(segs[0][24..28].try_into().unwrap()),
            10_000
        );
        assert_eq!(
            u32::from_be_bytes(segs[1][24..28].try_into().unwrap()),
            11_000
        );
        assert_eq!(
            u32::from_be_bytes(segs[2][24..28].try_into().unwrap()),
            12_000
        );
        assert_eq!(segs[0][33], 0x90); // CWR | ACK
        assert_eq!(segs[1][33], 0x10); // ACK only
        assert_eq!(segs[2][33], 0x19); // ACK | PSH | FIN
        assert_eq!(&segs[0][40..], &payload[..1000]);
        assert_eq!(&segs[1][40..], &payload[1000..2000]);
        assert_eq!(&segs[2][40..], &payload[2000..]);

        // IPv6 GSO split
        let src6 = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let dst6 = [
            0x26, 0x06, 0x47, 0, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11,
        ];
        let gso_v6 = make_ipv6_tcp_seg(src6, dst6, 50001, 443, 30_000, 40_000, 0x18, &payload);
        let vh6 = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV6,
            hdr_len: 60,
            gso_size: 1000,
            csum_start: 40,
            csum_offset: 16,
        };
        let mut segs6: Vec<Vec<u8>> = Vec::new();
        let n6 = split_rx_gso_tcpv6(&gso_v6, vh6, &mut scratch, |s| segs6.push(s.to_vec()));
        assert_eq!(n6, 3);
        assert_eq!(segs6[0][53], 0x10);
        assert_eq!(segs6[2][53], 0x18);
        assert_eq!(u16::from_be_bytes([segs6[2][4], segs6[2][5]]), 520);

        // Regression: Linux `napi_gro_frags()` paged skbs set `vh.hdr_len = skb_headlen(skb)`,
        // which can be smaller than `ihl + tcp_hdr_len` when TCP options (e.g. 12B Timestamps)
        // are present (IPv4 seg_hdr=52 with hdr_len=20; IPv6 seg_hdr=72 with hdr_len=40).
        let tcp_opts = [0x01u8, 0x01, 0x08, 0x0a, 1, 2, 3, 4, 5, 6, 7, 8];
        let mut gso_v4_opts = Vec::with_capacity(52 + payload.len());
        gso_v4_opts.extend_from_slice(&gso_v4[..40]);
        gso_v4_opts.extend_from_slice(&tcp_opts);
        gso_v4_opts.extend_from_slice(&payload);
        let v4_opt_tot = gso_v4_opts.len() as u16;
        gso_v4_opts[2..4].copy_from_slice(&v4_opt_tot.to_be_bytes());
        gso_v4_opts[32] = 0x80; // data offset = 8 * 4 = 32 bytes (seg_hdr = 52)
        let vh4_paged = VirtioNetHdr {
            hdr_len: 20, // skb_headlen < seg_hdr (52)
            ..vh4
        };
        let mut segs4_opts: Vec<Vec<u8>> = Vec::new();
        let n4_opts = split_rx_gso_tcpv4(&gso_v4_opts, vh4_paged, &mut scratch, |s| {
            segs4_opts.push(s.to_vec())
        });
        assert_eq!(n4_opts, 3);
        assert_eq!(segs4_opts[0].len(), 1052);
        assert_eq!(&segs4_opts[0][40..52], &tcp_opts);
        assert_eq!(&segs4_opts[2][52..], &payload[2000..]);
        assert_eq!(internet_checksum(&segs4_opts[0][..20]), 0);

        let mut gso_v6_opts = Vec::with_capacity(72 + payload.len());
        gso_v6_opts.extend_from_slice(&gso_v6[..60]);
        gso_v6_opts.extend_from_slice(&tcp_opts);
        gso_v6_opts.extend_from_slice(&payload);
        let v6_opt_plen = (gso_v6_opts.len() - 40) as u16;
        gso_v6_opts[4..6].copy_from_slice(&v6_opt_plen.to_be_bytes());
        gso_v6_opts[52] = 0x80; // data offset = 32 bytes (seg_hdr = 72)
        let vh6_paged = VirtioNetHdr {
            hdr_len: 40, // skb_headlen < seg_hdr (72)
            ..vh6
        };
        let mut segs6_opts: Vec<Vec<u8>> = Vec::new();
        let n6_opts = split_rx_gso_tcpv6(&gso_v6_opts, vh6_paged, &mut scratch, |s| {
            segs6_opts.push(s.to_vec())
        });
        assert_eq!(n6_opts, 3);
        assert_eq!(segs6_opts[0].len(), 1072);
        assert_eq!(&segs6_opts[0][60..72], &tcp_opts);
        assert_eq!(&segs6_opts[2][72..], &payload[2000..]);
        assert_eq!(
            u16::from_be_bytes([segs6_opts[2][4], segs6_opts[2][5]]),
            532
        );
    }

    #[test]
    fn tx_coalescer_merges_contiguous_segments_and_flushes_on_psh_and_mismatch() {
        let mut coalescer = TunTxCoalescer::new(true, true);
        let mut emitted: Vec<Vec<u8>> = Vec::new();
        let p1 = vec![0xAAu8; 1000];
        let p2 = vec![0xBBu8; 1000];
        let p3 = vec![0xCCu8; 400];

        let s1 = make_ipv4_tcp_seg([1, 1, 1, 1], [10, 0, 0, 2], 443, 50000, 100, 50, 0x10, &p1);
        let s2 = make_ipv4_tcp_seg([1, 1, 1, 1], [10, 0, 0, 2], 443, 50000, 1100, 50, 0x10, &p2);
        let s3 = make_ipv4_tcp_seg([1, 1, 1, 1], [10, 0, 0, 2], 443, 50000, 2100, 50, 0x18, &p3);

        assert!(coalescer.push(&s1, &mut |f| emitted.push(f.to_vec())));
        assert!(emitted.is_empty());
        assert!(coalescer.push(&s2, &mut |f| emitted.push(f.to_vec())));
        assert!(emitted.is_empty());
        // s3 has PSH + short payload -> appends and immediately flushes ONE GSO super-packet!
        assert!(coalescer.push(&s3, &mut |f| emitted.push(f.to_vec())));
        assert_eq!(emitted.len(), 1);

        let frame = &emitted[0];
        let vh = VirtioNetHdr::from_bytes(&frame[..VIRTIO_NET_HDR_LEN]);
        assert_eq!(vh.flags, VIRTIO_NET_HDR_F_NEEDS_CSUM);
        assert_eq!(vh.gso_type, VIRTIO_NET_HDR_GSO_TCPV4);
        assert_eq!(vh.hdr_len, 40);
        assert_eq!(vh.gso_size, 1000);
        assert_eq!(vh.csum_start, 20);
        assert_eq!(vh.csum_offset, 16);

        let ip = &frame[VIRTIO_NET_HDR_LEN..];
        assert_eq!(ip.len(), 40 + 2400);
        assert_eq!(u16::from_be_bytes([ip[2], ip[3]]), 2440);
        assert_eq!(internet_checksum(&ip[..20]), 0);
        assert_eq!(ip[33], 0x18); // ACK | PSH propagated to coalesced header
        assert_eq!(&ip[40..1040], p1.as_slice());
        assert_eq!(&ip[1040..2040], p2.as_slice());
        assert_eq!(&ip[2040..2440], p3.as_slice());

        // Single PSH segment when coalescer is idle returns `false` (zero-copy direct emit)
        assert!(!coalescer.push(&s3, &mut |f| emitted.push(f.to_vec())));
        assert_eq!(emitted.len(), 1);

        // Non-matching flow flushes prior single-segment run with NEEDS_CSUM (since needs_csum_single=true)
        assert!(coalescer.push(&s1, &mut |f| emitted.push(f.to_vec())));
        let other = make_ipv4_tcp_seg([8, 8, 8, 8], [10, 0, 0, 2], 443, 50001, 1, 1, 0x18, &p3);
        assert!(!coalescer.push(&other, &mut |f| emitted.push(f.to_vec())));
        assert_eq!(emitted.len(), 2);
        let vh_single = VirtioNetHdr::from_bytes(&emitted[1][..VIRTIO_NET_HDR_LEN]);
        assert_eq!(vh_single.flags, VIRTIO_NET_HDR_F_NEEDS_CSUM);
        assert_eq!(vh_single.gso_type, VIRTIO_NET_HDR_GSO_NONE);

        // L3-bypass coalescer (`needs_csum_single=false`) leaves single packet with zero VirtioNetHdr
        let mut l3_coal = TunTxCoalescer::new(true, false);
        let mut l3_out: Vec<Vec<u8>> = Vec::new();
        assert!(l3_coal.push(&s1, &mut |f| l3_out.push(f.to_vec())));
        l3_coal.flush(|f| l3_out.push(f.to_vec()));
        assert_eq!(l3_out.len(), 1);
        assert_eq!(
            VirtioNetHdr::from_bytes(&l3_out[0][..VIRTIO_NET_HDR_LEN]),
            VirtioNetHdr::default()
        );

        // Corrupted TCP or IPv4 checksum MUST NOT be coalesced by L3-bypass coalescer
        let mut bad_tcp = s2.clone();
        bad_tcp[45] ^= 0xff; // corrupt payload without updating TCP checksum
        assert!(l3_coal.push(&s1, &mut |f| l3_out.push(f.to_vec())));
        assert!(!l3_coal.push(&bad_tcp, &mut |f| l3_out.push(f.to_vec())));
        assert_eq!(l3_out.len(), 2); // flushed valid s1 alone, declined bad_tcp

        let mut bad_ip = s1.clone();
        bad_ip[10] ^= 0xff; // corrupt IPv4 header checksum
        assert!(!l3_coal.push(&bad_ip, &mut |f| l3_out.push(f.to_vec())));

        // Pre-verified L3 segments (`csum_verified = true` from parallel WG/AWG worker) coalesce
        // into the same GSO super-packet without recomputing checksums in the TUN loop.
        assert!(awgm_proto::verify_l3_tcp_checksum(&s1));
        assert!(awgm_proto::verify_l3_tcp_checksum(&s2));
        assert!(!awgm_proto::verify_l3_tcp_checksum(&bad_tcp));
        assert!(!awgm_proto::verify_l3_tcp_checksum(&bad_ip));
        let mut verified_out: Vec<Vec<u8>> = Vec::new();
        assert!(l3_coal.push_with_csum_verified(&s1, true, &mut |f| verified_out.push(f.to_vec())));
        assert!(l3_coal.push_with_csum_verified(&s2, true, &mut |f| verified_out.push(f.to_vec())));
        l3_coal.flush(|f| verified_out.push(f.to_vec()));
        assert_eq!(verified_out.len(), 1);
        assert_eq!(verified_out[0].len(), VIRTIO_NET_HDR_LEN + 40 + 2000);

        // Non-DF IPv4 packets require contiguous IP IDs (+1 per segment) to coalesce
        let mut df0_a = s1.clone();
        df0_a[6] = 0x00;
        df0_a[4..6].copy_from_slice(&100u16.to_be_bytes());
        df0_a[10..12].fill(0);
        let c_a = internet_checksum(&df0_a[..20]);
        df0_a[10..12].copy_from_slice(&c_a.to_be_bytes());
        let mut df0_b_bad_id = s2.clone();
        df0_b_bad_id[6] = 0x00;
        df0_b_bad_id[4..6].copy_from_slice(&105u16.to_be_bytes());
        df0_b_bad_id[10..12].fill(0);
        let c_b = internet_checksum(&df0_b_bad_id[..20]);
        df0_b_bad_id[10..12].copy_from_slice(&c_b.to_be_bytes());
        let mut df0_out: Vec<Vec<u8>> = Vec::new();
        assert!(l3_coal.push(&df0_a, &mut |f| df0_out.push(f.to_vec())));
        assert!(l3_coal.push(&df0_b_bad_id, &mut |f| df0_out.push(f.to_vec())));
        l3_coal.flush(|f| df0_out.push(f.to_vec()));
        assert_eq!(
            df0_out.len(),
            2,
            "non-contiguous DF=0 IP IDs must not coalesce"
        );

        // Oversized gso_size exceeding u16 IP length is rejected cleanly without wraparound
        let mut big_seg = Vec::new();
        let big_vh = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: 40,
            gso_size: 65_520,
            csum_start: 20,
            csum_offset: 16,
        };
        assert_eq!(split_rx_gso_tcpv4(&s1, big_vh, &mut big_seg, |_| {}), 0);
        let s6 = make_ipv6_tcp_seg([0x20; 16], [0x21; 16], 443, 50000, 1, 1, 0x10, &p1);
        assert_eq!(split_rx_gso_tcpv6(&s6, big_vh, &mut big_seg, |_| {}), 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn virtual_tun_device_with_vnet_hdr_offloads_tcp_checksums() {
        let dev = VirtualTunDevice::new_direct_with_sink(
            1400,
            TunSink::with_caps(
                -1,
                TunOffloadCaps {
                    vnet_hdr: true,
                    rx_gso: true,
                    tx_gso: true,
                },
            ),
        );
        let caps = dev.capabilities();
        assert!(matches!(caps.checksum.ipv4, Checksum::Tx));
        assert!(matches!(caps.checksum.tcp, Checksum::None));
    }

    #[test]
    fn tun_chan_buf_pool_mixed_sizes_stay_recyclable() {
        let small = tun_chan_buf_take_copy(&[1u8; 256]);
        assert!(small.capacity() >= 4096);
        tun_chan_buf_recycle(small);

        // Growing a pooled 4 KiB buffer up to TUN_CHAN_CHUNK_BYTES must not overshoot capacity.
        let full = tun_chan_buf_take_copy(&vec![2u8; TUN_CHAN_CHUNK_BYTES]);
        assert_eq!(full.len(), TUN_CHAN_CHUNK_BYTES);
        assert!(full.capacity() <= TUN_CHAN_CHUNK_BYTES);
        tun_chan_buf_recycle(full);

        // Oversized buffer (> TUN_CHAN_CHUNK_BYTES) must be rejected by recycle.
        let huge = Vec::with_capacity(TUN_CHAN_CHUNK_BYTES + 4096);
        tun_chan_buf_recycle(huge);
        let next = tun_chan_buf_take_copy(&[3u8; 64]);
        assert!(next.capacity() <= TUN_CHAN_CHUNK_BYTES);
        tun_chan_buf_recycle(next);
    }
}
