use portable_atomic::AtomicU64;
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU16, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use quinn::{Connection, Endpoint, RecvStream, SendStream, TransportConfig};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Mutex, mpsc};

use awgm_crypto::quic_crypto::new_pure_endpoint_config;
use awgm_crypto::random_bytes;
use awgm_crypto::utls::UtlsClientConfig;
use awgm_proto::config::OutboundConfig;
use awgm_proto::{BoxFuture, Outbound, PacketStream, ProxyStream, TargetAddr};

use crate::direct::{DialOptions, bind_udp_with_opts, resolve_target_with_opts, tune_udp_sockbuf};
use crate::transport::{
    ResolvedQuicCrypto, build_outbound_quic_crypto, connect_quic_with_ech_retry_parrot,
    resolve_dynamic_quic_crypto,
};

const HY2_FRAME_TCP: u64 = 0x401;
const HY2_AUTH_OK_STATUS: u16 = 233;
#[cfg(target_pointer_width = "64")]
const MAX_RASM_ENTRIES: usize = 64;
#[cfg(not(target_pointer_width = "64"))]
const MAX_RASM_ENTRIES: usize = 16;
const MAX_UDP_REASSEMBLED_LEN: usize = 65_535;
#[cfg(target_pointer_width = "64")]
const HY2_UDP_CHAN_CAP: usize = 128;
#[cfg(not(target_pointer_width = "64"))]
const HY2_UDP_CHAN_CAP: usize = 32;
#[cfg(target_pointer_width = "64")]
const HY2_UDP_MAX_QUEUED_BYTES: usize = 1024 * 1024;
#[cfg(not(target_pointer_width = "64"))]
const HY2_UDP_MAX_QUEUED_BYTES: usize = 64 * 1024;
#[cfg(target_pointer_width = "64")]
const HY2_UDP_GLOBAL_MAX_QUEUED_BYTES: usize = 8 * 1024 * 1024;
#[cfg(not(target_pointer_width = "64"))]
const HY2_UDP_GLOBAL_MAX_QUEUED_BYTES: usize = 2 * 1024 * 1024;
#[cfg(target_pointer_width = "64")]
const MAX_HY2_UDP_SESSIONS: usize = 1024;
#[cfg(not(target_pointer_width = "64"))]
const MAX_HY2_UDP_SESSIONS: usize = 128;

struct Hy2UdpRxPkt {
    data: Bytes,
    addr: TargetAddr,
    reserved: usize,
    queued: Arc<AtomicUsize>,
    global_queued: Arc<AtomicUsize>,
}

impl Drop for Hy2UdpRxPkt {
    fn drop(&mut self) {
        if self.reserved > 0 {
            self.queued.fetch_sub(self.reserved, Ordering::AcqRel);
            self.global_queued
                .fetch_sub(self.reserved, Ordering::AcqRel);
        }
    }
}

fn try_reserve_udp_bytes_capped(queued: &AtomicUsize, len: usize, cap: usize) -> bool {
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

#[derive(Clone)]
struct Hy2UdpSessionTx {
    tx: mpsc::Sender<Hy2UdpRxPkt>,
    queued_bytes: Arc<AtomicUsize>,
}

struct Hy2UdpDemux {
    closed: bool,
    sessions: HashMap<u32, Hy2UdpSessionTx>,
    total_queued_bytes: Arc<AtomicUsize>,
    last_prune: Option<Instant>,
    empty_prune_streak: u8,
}

type UdpDemuxMap = Arc<RwLock<Hy2UdpDemux>>;

pub struct Hysteria2Outbound {
    tag: String,
    server: TargetAddr,
    sni: String,
    password: zeroize::Zeroizing<String>,
    quic_crypto: ResolvedQuicCrypto,
    dynamic_ech: Option<(UtlsClientConfig, String)>,
    down_bps: u64,
    salamander_psk: Option<zeroize::Zeroizing<Vec<u8>>>,
    dial_opts: DialOptions,
    quic: Hy2Quic,
    send_bps: u64,
    ports: Arc<[u16]>,
    hop: (Duration, Duration),
    conn: Mutex<Option<Arc<Hy2Session>>>,
    next_udp_sid: AtomicU32,
    net_epoch: AtomicU32,
}

struct Hy2Session {
    epoch: u32,
    _endpoint: Endpoint,
    _ctrl: SendStream,
    conn: Connection,
    udp_enabled: bool,
    udp_demux: UdpDemuxMap,
    demux_task: tokio::task::JoinHandle<()>,
    hop_task: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for Hy2Session {
    fn drop(&mut self) {
        self.conn.close(0u32.into(), b"");
        self.demux_task.abort();
        if let Some(t) = &self.hop_task {
            t.abort();
        }
    }
}

fn rand_u64() -> u64 {
    let mut b = [0u8; 8];
    let _ = random_bytes(&mut b);
    u64::from_le_bytes(b)
}

fn pick_port(ports: &[u16]) -> u16 {
    ports[(rand_u64() % ports.len() as u64) as usize]
}

fn spawn_hop(
    sock: std::sync::Weak<crate::hy2_socket::Hy2Socket>,
    server: SocketAddr,
    ports: Arc<[u16]>,
    (min, max): (Duration, Duration),
    opts: DialOptions,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(crate::hy2_socket::next_hop_interval(min, max, rand_u64())).await;
            let Some(sock) = sock.upgrade() else {
                return;
            };
            let next = SocketAddr::new(server.ip(), pick_port(&ports));
            if let Ok(fresh) = open_quic_socket(next, &opts, true) {
                let _ = sock.hop_to(fresh);
            }
        }
    })
}

fn open_quic_socket(
    server: SocketAddr,
    opts: &DialOptions,
    connect: bool,
) -> Result<std::net::UdpSocket> {
    let sock = bind_udp_with_opts(server.is_ipv6(), opts)?.into_std()?;
    tune_udp_sockbuf(&sock);
    if connect {
        sock.connect(server)?;
    }
    Ok(sock)
}

#[derive(Debug, Clone, PartialEq)]
struct Hy2Quic {
    idle: Duration,
    keep_alive: Duration,
    stream_window: u64,
    conn_window: u64,
    max_streams: Option<u32>,
    initial_mtu: Option<u16>,
    mtu_discovery: bool,
    parrot: bool,
}

impl Hy2Quic {
    fn from_config(cfg: &OutboundConfig) -> Result<Self> {
        let dur = |raw: &Option<String>, field: &str, default: Duration| -> Result<Duration> {
            match raw.as_deref() {
                Some(r) => {
                    let d = crate::direct::parse_go_duration_strict(r, field)?;
                    Ok(if d.is_zero() { default } else { d })
                }
                None => Ok(default),
            }
        };
        let window = |v: Option<awgm_proto::bytes::MemoryBytes>, default: u64| match v {
            Some(m) if m.0 != 0 => m.0,
            _ => default,
        };
        let initial_mtu = match cfg.initial_packet_size.filter(|&n| n > 0) {
            Some(mtu) if mtu < 1200 => {
                bail!("initial_packet_size must be at least 1200, got {mtu}")
            }
            other => other,
        };
        Ok(Self {
            idle: dur(&cfg.idle_timeout, "idle_timeout", Duration::from_secs(30))?,
            keep_alive: dur(
                &cfg.keep_alive_period,
                "keep_alive_period",
                Duration::from_secs(10),
            )?,
            stream_window: window(cfg.stream_receive_window, 2_097_152),
            conn_window: window(cfg.connection_receive_window, 20_971_520),
            max_streams: cfg.max_concurrent_streams.filter(|&n| n > 0),
            initial_mtu,
            mtu_discovery: !cfg.disable_path_mtu_discovery,
            parrot: false,
        }
        .pinned(!cfg.disable_chrome_parrot))
    }

    fn pinned(self, parrot: bool) -> Self {
        if !parrot {
            return self;
        }
        Self {
            idle: Duration::from_secs(30),
            stream_window: 6_291_456,
            conn_window: 15_728_640,
            max_streams: Some(100),
            initial_mtu: Some(1250),
            parrot: true,
            ..self
        }
    }

    fn transport(&self) -> Result<TransportConfig> {
        #[cfg(target_pointer_width = "64")]
        const HY2_DGRAM_BUF: usize = 2 * 1024 * 1024;
        #[cfg(not(target_pointer_width = "64"))]
        const HY2_DGRAM_BUF: usize = 512 * 1024;

        let mut t = TransportConfig::default();
        t.max_idle_timeout(Some(self.idle.try_into()?));
        t.keep_alive_interval(Some(self.keep_alive));
        #[cfg(target_pointer_width = "64")]
        let (stream_window, conn_window) = (self.stream_window, self.conn_window);
        #[cfg(not(target_pointer_width = "64"))]
        let (stream_window, conn_window) = {
            t.send_window(2 * 1024 * 1024);
            (
                self.stream_window.min(512 * 1024),
                self.conn_window.min(2 * 1024 * 1024),
            )
        };
        t.stream_receive_window(quinn::VarInt::from_u64(stream_window)?);
        t.receive_window(quinn::VarInt::from_u64(conn_window)?);
        if let Some(n) = self.max_streams {
            t.max_concurrent_bidi_streams(n.into());
        }
        if self.parrot {
            t.max_concurrent_uni_streams(103u32.into());
        }
        if let Some(mtu) = self.initial_mtu {
            if mtu < 1200 {
                bail!("initial_packet_size must be at least 1200, got {mtu}");
            }
            t.initial_mtu(mtu);
        }
        if !self.mtu_discovery {
            t.mtu_discovery_config(None);
        }
        t.datagram_receive_buffer_size(Some(HY2_DGRAM_BUF));
        t.datagram_send_buffer_size(HY2_DGRAM_BUF);
        Ok(t)
    }
}

impl Hysteria2Outbound {
    pub fn from_config(cfg: &OutboundConfig, dial_opts: DialOptions) -> Result<Self> {
        if dial_opts.detour.is_some() {
            bail!("hysteria2 '{}' does not support detour", cfg.tag);
        }
        let host = cfg
            .server
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("hysteria2 '{}' missing server", cfg.tag))?;
        let ports: Arc<[u16]> = crate::hy2_socket::parse_ports(&cfg.server_ports.0)?.into();
        let port = match cfg.server_port.filter(|&p| p != 0) {
            Some(p) => p,
            None if !ports.is_empty() => 0,
            None => bail!("hysteria2 '{}' missing server_port", cfg.tag),
        };
        let hop_dur = |raw: &Option<String>, field: &str| -> Result<Duration> {
            raw.as_deref()
                .map(|r| crate::direct::parse_go_duration_strict(r, field))
                .transpose()
                .map(Option::unwrap_or_default)
        };
        let hop = (
            hop_dur(&cfg.hop_interval, "hop_interval")?,
            hop_dur(&cfg.hop_interval_max, "hop_interval_max")?,
        );
        let password = zeroize::Zeroizing::new(cfg.password.clone().unwrap_or_default());
        let sni = cfg
            .tls
            .as_ref()
            .and_then(|t| t.server_name.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| host.to_string())
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        let alpn = vec!["h3".to_string()];
        let (quic_crypto, dynamic_ech) = if !cfg.disable_chrome_parrot {
            let default_tls = awgm_proto::config::TlsConfig::default();
            let t = cfg.tls.as_ref().unwrap_or(&default_tls);
            let (mut ucfg, ech_query) =
                crate::transport::build_utls_client_config_from_tls(t, &sni, alpn, None, None)?;
            ucfg.fingerprint = awgm_crypto::utls::UtlsFingerprint::Chrome;
            ucfg.pq_enabled = true;
            ucfg.quic_parrot = true;
            let dynamic_ech = ech_query.map(|dom| (ucfg.clone(), dom));
            let utls = awgm_crypto::tls::build_utls_quic_client_config(ucfg);
            (ResolvedQuicCrypto::from_utls(utls), dynamic_ech)
        } else {
            build_outbound_quic_crypto(cfg.tls.as_ref(), &sni, &alpn, None, None)?
        };
        let salamander_psk = match cfg.obfs.as_ref() {
            None => None,
            Some(o) => {
                let kind = o.obfs_type.trim();
                if kind.is_empty() {
                    None
                } else if kind.eq_ignore_ascii_case("salamander") {
                    if o.password.is_empty() {
                        bail!(
                            "hysteria2 '{}' salamander obfs requires non-empty password",
                            cfg.tag
                        );
                    }
                    Some(zeroize::Zeroizing::new(o.password.as_bytes().to_vec()))
                } else {
                    bail!(
                        "hysteria2 '{}' unsupported obfs type '{}'",
                        cfg.tag,
                        o.obfs_type
                    );
                }
            }
        };
        let down_bps = cfg.down_mbps.unwrap_or(0).saturating_mul(125_000);
        if let Some(p) = cfg.bbr_profile.as_deref().filter(|p| !p.is_empty())
            && !matches!(p, "standard" | "conservative" | "aggressive")
        {
            bail!("unsupported BBR profile: {p}");
        }
        let quic = Hy2Quic::from_config(cfg)?;
        quic.transport()?;
        let send_bps = cfg.up_mbps.unwrap_or(0).saturating_mul(125_000);

        Ok(Self {
            tag: cfg.tag.clone(),
            server: TargetAddr::from_host_port(host, port),
            sni,
            password,
            quic_crypto,
            dynamic_ech,
            down_bps,
            salamander_psk,
            dial_opts,
            quic,
            send_bps,
            ports,
            hop,
            conn: Mutex::new(None),
            next_udp_sid: AtomicU32::new(1),
            net_epoch: AtomicU32::new(0),
        })
    }

    async fn evict_session(&self, dead: &Arc<Hy2Session>) {
        dead.conn.close(0u32.into(), b"evict");
        if let Some(t) = &dead.hop_task {
            t.abort();
        }
        let mut guard = self.conn.lock().await;
        if guard.as_ref().is_some_and(|s| Arc::ptr_eq(s, dead)) {
            *guard = None;
        }
    }

    fn teardown_stale_session(sess: Arc<Hy2Session>) {
        sess.conn.close(0u32.into(), b"network changed");
        if let Some(t) = &sess.hop_task {
            t.abort();
        }
        drop(sess);
    }

    async fn get_or_connect(&self) -> Result<(Arc<Hy2Session>, bool)> {
        let (dial_epoch, stale_first) = {
            let mut guard = self.conn.lock().await;
            let cur_epoch = self.net_epoch.load(Ordering::Acquire);
            if let Some(sess) = guard.as_ref() {
                if sess.epoch == cur_epoch && sess.conn.close_reason().is_none() {
                    return Ok((Arc::clone(sess), true));
                }
                (cur_epoch, guard.take())
            } else {
                (cur_epoch, None)
            }
        };
        if let Some(old) = stale_first {
            Self::teardown_stale_session(old);
        }
        // Resolve outside `self.conn` mutex so DNS domain_resolver detours can never self-deadlock.
        let addrs = resolve_target_with_opts(&self.server, &self.dial_opts).await?;
        let quic_crypto = resolve_dynamic_quic_crypto(
            &self.quic_crypto,
            self.dynamic_ech.as_ref(),
            &self.dial_opts,
        )
        .await?;
        let mut guard = self.conn.lock().await;
        let cur_epoch = self.net_epoch.load(Ordering::Acquire);
        if let Some(sess) = guard.as_ref() {
            if sess.epoch == cur_epoch && sess.conn.close_reason().is_none() {
                return Ok((Arc::clone(sess), true));
            }
            if let Some(old) = guard.take() {
                Self::teardown_stale_session(old);
            }
        }
        let sess = Arc::new(
            self.connect_fresh_addrs(&addrs, quic_crypto, dial_epoch)
                .await?,
        );
        let now_epoch = self.net_epoch.load(Ordering::Acquire);
        if now_epoch == dial_epoch {
            if let Some(old) = guard.replace(Arc::clone(&sess)) {
                Self::teardown_stale_session(old);
            }
        } else if guard.as_ref().is_some_and(|s| s.epoch != now_epoch)
            && let Some(old) = guard.take()
        {
            Self::teardown_stale_session(old);
        }
        drop(guard);
        Ok((sess, false))
    }

    async fn connect_fresh_addrs(
        &self,
        addrs: &[SocketAddr],
        quic_crypto: ResolvedQuicCrypto,
        epoch: u32,
    ) -> Result<Hy2Session> {
        let rate: crate::hy2_cc::BrutalRate = Arc::new(AtomicU64::new(0));
        let mut transport = self.quic.transport()?;
        transport.congestion_controller_factory(Arc::new(crate::hy2_cc::Hy2CcFactory {
            rate: Arc::clone(&rate),
        }));
        let transport = Arc::new(transport);
        let label = format!("hysteria2 '{}'", self.tag);

        let total_budget = self
            .dial_opts
            .connect_timeout
            .saturating_mul(2)
            .clamp(Duration::from_secs(10), Duration::from_secs(30));
        let dial_deadline = Instant::now() + total_budget;

        let mut last_err = None;
        let mut connected = None;
        for &server_sa in addrs {
            let remaining = dial_deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                last_err = Some(anyhow::anyhow!("hysteria2 dial deadline exceeded"));
                break;
            }
            let step_timeout = self.dial_opts.connect_timeout.min(remaining);
            let res = async {
                let hop = if self.ports.is_empty() {
                    None
                } else {
                    Some(crate::hy2_socket::hop_intervals(self.hop.0, self.hop.1)?)
                };
                let server_sa = match hop {
                    Some(_) => SocketAddr::new(server_sa.ip(), pick_port(&self.ports)),
                    None => server_sa,
                };
                let use_hy2_socket = hop.is_some() || self.salamander_psk.is_some();
                let make_endpoint = || -> Result<_> {
                    let std_udp = open_quic_socket(server_sa, &self.dial_opts, use_hy2_socket)?;
                    let mut ep_cfg = new_pure_endpoint_config()?;
                    if self.quic.parrot {
                        ep_cfg.cid_generator(|| {
                            Box::new(quinn_proto::RandomConnectionIdGenerator::new(0))
                        });
                    }
                    if use_hy2_socket {
                        let sock = Arc::new(crate::hy2_socket::Hy2Socket::new(
                            std_udp,
                            server_sa,
                            self.salamander_psk.as_deref().map(Vec::as_slice),
                        )?);
                        let hop_setup =
                            hop.map(|bounds| (Arc::downgrade(&sock), server_sa, bounds));
                        let ep = Endpoint::new_with_abstract_socket(
                            ep_cfg,
                            None,
                            sock,
                            Arc::new(quinn::TokioRuntime),
                        )?;
                        Ok((ep, hop_setup))
                    } else {
                        let ep =
                            Endpoint::new(ep_cfg, None, std_udp, Arc::new(quinn::TokioRuntime))?;
                        Ok((ep, None))
                    }
                };
                connect_quic_with_ech_retry_parrot(
                    make_endpoint,
                    &quic_crypto,
                    Arc::clone(&transport),
                    server_sa,
                    &self.sni,
                    step_timeout,
                    &label,
                    self.quic.parrot,
                )
                .await
            }
            .await;
            match res {
                Ok(triple) => {
                    connected = Some(triple);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let (endpoint, conn, hop_setup) = connected
            .ok_or_else(|| last_err.unwrap_or_else(|| anyhow::anyhow!("hysteria2 dial failed")))?;

        let hs_timeout = self.dial_opts.connect_timeout;
        // 1. Open H3 unidirectional control stream with empty QPACK settings (stored in Hy2Session!)
        let mut ctrl = tokio::time::timeout(hs_timeout, async {
            let mut ctrl = conn.open_uni().await.context("hysteria2 open H3 ctrl")?;
            ctrl.write_all(&[0x00, 0x04, 0x05, 0x06, 0x80, 0xa0, 0x00, 0x00])
                .await
                .context("hysteria2 write H3 ctrl")?;
            Ok::<quinn::SendStream, anyhow::Error>(ctrl)
        })
        .await
        .context("hysteria2 H3 ctrl setup timeout")??;

        // 2. Open H3 request stream and send POST /auth
        let mut pad_rnd = [0u8; 32];
        random_bytes(&mut pad_rnd)?;
        let pad_str = alnum_pad(&pad_rnd);
        let auth_frame = build_hy2_auth_request(&self.password, self.down_bps, &pad_str);
        let mut recv = tokio::time::timeout(hs_timeout, async {
            let (mut send, recv) = conn.open_bi().await.context("hysteria2 open H3 auth")?;
            send.write_all(&auth_frame)
                .await
                .context("hysteria2 write H3 auth")?;
            send.finish()?;
            Ok::<quinn::RecvStream, anyhow::Error>(recv)
        })
        .await
        .context("hysteria2 H3 auth send timeout")??;

        let resp_bytes = tokio::time::timeout(hs_timeout, recv.read_to_end(8192))
            .await
            .context("hysteria2 auth response timeout")?
            .context("hysteria2 auth response read failed")?;
        let _ = &mut ctrl;
        let auth = parse_hy2_auth_response(&resp_bytes)?;
        let (status, udp_enabled) = (auth.status, auth.udp_enabled);
        if status == HY2_AUTH_OK_STATUS
            && let Some(bps) = brutal_rate(&auth, self.send_bps)
        {
            rate.store(bps, Ordering::Relaxed);
        }
        if status != HY2_AUTH_OK_STATUS {
            bail!(
                "hysteria2 '{}' auth rejected with HTTP/3 status {status}",
                self.tag
            );
        }

        let hop_task = hop_setup.map(|(weak_sock, server_sa, bounds)| {
            spawn_hop(
                weak_sock,
                server_sa,
                Arc::clone(&self.ports),
                bounds,
                self.dial_opts.clone(),
            )
        });

        // H6 + M3: Single per-session UDP datagram demux + fragment reassembly task
        let udp_demux: UdpDemuxMap = Arc::new(RwLock::new(Hy2UdpDemux {
            closed: false,
            sessions: HashMap::new(),
            total_queued_bytes: Arc::new(AtomicUsize::new(0)),
            last_prune: None,
            empty_prune_streak: 0,
        }));
        let demux_task = spawn_hy2_udp_demux(conn.clone(), Arc::clone(&udp_demux));

        Ok(Hy2Session {
            epoch,
            _endpoint: endpoint,
            _ctrl: ctrl,
            conn,
            udp_enabled,
            udp_demux,
            demux_task,
            hop_task,
        })
    }
}

struct RasmEntry {
    created: Instant,
    seq: u64,
    count: u8,
    received: u8,
    total_len: usize,
    addr: TargetAddr,
    parts: Vec<Option<Vec<u8>>>,
}

fn spawn_hy2_udp_demux(conn: Connection, demux: UdpDemuxMap) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut rasm: HashMap<(u32, u16), RasmEntry> = HashMap::new();
        let mut rasm_order: std::collections::VecDeque<((u32, u16), Instant, u64)> =
            std::collections::VecDeque::new();
        let mut rasm_seq: u64 = 0;
        while let Ok(dg) = conn.read_datagram().await {
            if dg.len() < 9 {
                continue;
            }
            let sid = u32::from_be_bytes([dg[0], dg[1], dg[2], dg[3]]);
            let session_tx = {
                let guard = demux.read().unwrap_or_else(|e| e.into_inner());
                guard
                    .sessions
                    .get(&sid)
                    .cloned()
                    .map(|s| (s, Arc::clone(&guard.total_queued_bytes)))
            };
            let Some((session_tx, global_queued)) = session_tx else {
                continue;
            };
            let pkt_id = u16::from_be_bytes([dg[4], dg[5]]);
            let frag_id = dg[6];
            let frag_count = dg[7];
            let Some((addr_len_u64, used)) = get_varint(&dg[8..]) else {
                continue;
            };
            let Ok(alen) = usize::try_from(addr_len_u64) else {
                continue;
            };
            let Some(addr_start) = 8usize.checked_add(used) else {
                continue;
            };
            let Some(payload_start) = addr_start.checked_add(alen) else {
                continue;
            };
            if payload_start > dg.len() {
                continue;
            }
            let Ok(addr_str) = std::str::from_utf8(&dg[addr_start..payload_start]) else {
                continue;
            };
            let Ok(target) = TargetAddr::parse_host_port(addr_str) else {
                continue;
            };
            let payload = &dg[payload_start..];

            // L3: Reject invalid frag_count == 0 or frag_id >= frag_count
            let complete: Option<(Bytes, TargetAddr)> = if frag_count == 0
                || frag_id >= frag_count
                || frag_count > 64
            {
                None
            } else if frag_count == 1 {
                Some((dg.slice(payload_start..), target))
            } else {
                let now = Instant::now();
                let replace_stale = rasm.get(&(sid, pkt_id)).is_some_and(|e| {
                    now.saturating_duration_since(e.created) >= Duration::from_secs(5)
                        || e.count != frag_count
                });
                if replace_stale {
                    rasm.remove(&(sid, pkt_id));
                }
                if !rasm.contains_key(&(sid, pkt_id)) {
                    // O(1) amortized FIFO TTL + cap eviction (avoiding O(N) retain+min_by_key sawtooth).
                    while let Some(&(front_key, created, seq)) = rasm_order.front() {
                        let live = rasm.get(&front_key).is_some_and(|e| e.seq == seq);
                        if !live {
                            rasm_order.pop_front();
                            continue;
                        }
                        if now.saturating_duration_since(created) >= Duration::from_secs(5)
                            || rasm.len() >= MAX_RASM_ENTRIES
                        {
                            rasm_order.pop_front();
                            rasm.remove(&front_key);
                        } else {
                            break;
                        }
                    }
                    if rasm_order.len() > MAX_RASM_ENTRIES * 4 {
                        rasm_order.retain(|(k, _, seq)| rasm.get(k).is_some_and(|e| e.seq == *seq));
                    }
                }
                let entry = rasm.entry((sid, pkt_id)).or_insert_with(|| {
                    rasm_seq = rasm_seq.wrapping_add(1);
                    rasm_order.push_back(((sid, pkt_id), now, rasm_seq));
                    RasmEntry {
                        created: now,
                        seq: rasm_seq,
                        count: frag_count,
                        received: 0,
                        total_len: 0,
                        addr: target.clone(),
                        parts: vec![None; frag_count as usize],
                    }
                });
                if entry.count != frag_count || (frag_id as usize) >= entry.parts.len() {
                    None
                } else if entry.parts[frag_id as usize].is_some() {
                    // Ignore duplicate/retransmitted fragment without aborting in-progress reassembly.
                    None
                } else if entry.total_len.saturating_add(payload.len()) > MAX_UDP_REASSEMBLED_LEN {
                    rasm.remove(&(sid, pkt_id));
                    None
                } else {
                    entry.total_len += payload.len();
                    entry.parts[frag_id as usize] = Some(payload.to_vec());
                    entry.received += 1;
                    if entry.received == entry.count {
                        let done = rasm.remove(&(sid, pkt_id)).unwrap();
                        let mut assembled = Vec::with_capacity(done.total_len);
                        for p in done.parts.into_iter().flatten() {
                            assembled.extend_from_slice(&p);
                        }
                        Some((Bytes::from(assembled), done.addr))
                    } else {
                        None
                    }
                }
            };

            if let Some((data, addr)) = complete {
                let dlen = data.len();
                let reserved = if dlen == 0 {
                    true
                } else if try_reserve_udp_bytes_capped(
                    &session_tx.queued_bytes,
                    dlen,
                    HY2_UDP_MAX_QUEUED_BYTES,
                ) {
                    if try_reserve_udp_bytes_capped(
                        &global_queued,
                        dlen,
                        HY2_UDP_GLOBAL_MAX_QUEUED_BYTES,
                    ) {
                        true
                    } else {
                        session_tx.queued_bytes.fetch_sub(dlen, Ordering::AcqRel);
                        false
                    }
                } else {
                    false
                };
                if reserved {
                    let pkt = Hy2UdpRxPkt {
                        data,
                        addr,
                        reserved: dlen,
                        queued: Arc::clone(&session_tx.queued_bytes),
                        global_queued,
                    };
                    let _ = session_tx.tx.try_send(pkt);
                }
            }
        }
        // H4: Mark demux closed and clear map when QUIC connection ends so both in-flight
        // recv_from() callers and concurrent dial_udp() registrations fail cleanly instead of hanging.
        let mut guard = demux.write().unwrap_or_else(|e| e.into_inner());
        guard.closed = true;
        guard.sessions.clear();
    })
}

impl Outbound for Hysteria2Outbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "Hysteria2"
    }

    fn supports_udp(&self) -> bool {
        true
    }

    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
        Box::pin(async move {
            enum Hy2DialErr {
                SessionDead(anyhow::Error),
                StreamOnly(anyhow::Error),
            }

            let addr_str = target.to_host_port();
            let mut pad_rnd = [0u8; 16];
            random_bytes(&mut pad_rnd)?;
            let pad = alnum_pad(&pad_rnd);
            let mut req = Vec::with_capacity(16 + addr_str.len() + pad.len());
            put_varint(&mut req, HY2_FRAME_TCP);
            put_varint(&mut req, addr_str.len() as u64);
            req.extend_from_slice(addr_str.as_bytes());
            put_varint(&mut req, pad.len() as u64);
            req.extend_from_slice(pad.as_bytes());

            let timeout = self.dial_opts.connect_timeout;
            for attempt in 0..2 {
                let (sess, reused) = self.get_or_connect().await?;
                let rx_before = sess.conn.stats().udp_rx.datagrams;
                let res: std::result::Result<ProxyStream, Hy2DialErr> =
                    match tokio::time::timeout(timeout, async {
                        let (mut send, mut recv) = sess
                            .conn
                            .open_bi()
                            .await
                            .context("hysteria2 open TCP stream failed")
                            .map_err(Hy2DialErr::SessionDead)?;
                        if let Err(e) = send.write_all(&req).await {
                            return match e {
                                quinn::WriteError::ConnectionLost(_) => {
                                    Err(Hy2DialErr::SessionDead(
                                        anyhow::Error::from(e)
                                            .context("hysteria2 write TCP request failed"),
                                    ))
                                }
                                other => Err(if sess.conn.close_reason().is_some() {
                                    Hy2DialErr::SessionDead(
                                        anyhow::Error::from(other)
                                            .context("hysteria2 write TCP request failed"),
                                    )
                                } else {
                                    Hy2DialErr::StreamOnly(
                                        anyhow::Error::from(other)
                                            .context("hysteria2 write TCP request failed"),
                                    )
                                }),
                            };
                        }

                        let mut hdr_buf = Vec::with_capacity(64);
                        let mut chunk = [0u8; 64];
                        loop {
                            let n = match recv.read(&mut chunk).await {
                                Ok(opt) => opt.unwrap_or(0),
                                Err(quinn::ReadError::ConnectionLost(e)) => {
                                    return Err(Hy2DialErr::SessionDead(e.into()));
                                }
                                Err(e) => {
                                    return Err(if sess.conn.close_reason().is_some() {
                                        Hy2DialErr::SessionDead(e.into())
                                    } else {
                                        Hy2DialErr::StreamOnly(e.into())
                                    });
                                }
                            };
                            if n == 0 {
                                let err = anyhow::anyhow!("hysteria2 TCP response EOF");
                                return Err(if sess.conn.close_reason().is_some() {
                                    Hy2DialErr::SessionDead(err)
                                } else {
                                    Hy2DialErr::StreamOnly(err)
                                });
                            }
                            hdr_buf.extend_from_slice(&chunk[..n]);
                            if let Some((ok, msg, used)) =
                                try_parse_tcp_response(&hdr_buf).map_err(Hy2DialErr::StreamOnly)?
                            {
                                if !ok {
                                    return Err(Hy2DialErr::StreamOnly(anyhow::anyhow!(
                                        "hysteria2 server rejected TCP connect to {target}: {msg}"
                                    )));
                                }
                                let leftover = hdr_buf[used..].to_vec();
                                return Ok(Box::new(Hy2TcpStream {
                                    inner: QuinnBiStream {
                                        send,
                                        recv,
                                        leftover,
                                        leftover_pos: 0,
                                    },
                                    _sess: Arc::clone(&sess),
                                }) as ProxyStream);
                            }
                            if hdr_buf.len() > 8192 {
                                return Err(Hy2DialErr::StreamOnly(anyhow::anyhow!(
                                    "hysteria2 TCP response header too large"
                                )));
                            }
                        }
                    })
                    .await
                    {
                        Ok(inner) => inner,
                        Err(_) => {
                            let err = anyhow::anyhow!("hysteria2 TCP dial timeout");
                            // Only evict the shared QUIC session if the connection closed or made
                            // zero QUIC RX progress (not even ACKing our STREAM frame), so a single
                            // slow/blackholed TCP destination never tears down healthy sibling streams.
                            if sess.conn.close_reason().is_some()
                                || sess.conn.stats().udp_rx.datagrams == rx_before
                            {
                                Err(Hy2DialErr::SessionDead(err))
                            } else {
                                Err(Hy2DialErr::StreamOnly(err))
                            }
                        }
                    };

                match res {
                    Ok(stream) => return Ok(stream),
                    Err(Hy2DialErr::StreamOnly(e)) => return Err(e),
                    Err(Hy2DialErr::SessionDead(e)) => {
                        self.evict_session(&sess).await;
                        if attempt == 0 && reused {
                            continue;
                        }
                        return Err(e);
                    }
                }
            }
            unreachable!()
        })
    }

    fn dial_udp<'a>(
        &'a self,
        _target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
        Box::pin(async move {
            for attempt in 0..2 {
                let (sess, reused) = self.get_or_connect().await?;
                if !sess.udp_enabled {
                    bail!("hysteria2 '{}' server disabled UDP relay", self.tag);
                }
                let sid = self.next_udp_sid.fetch_add(1, Ordering::Relaxed);
                let (tx, rx) = mpsc::channel(HY2_UDP_CHAN_CAP);
                let session_tx = Hy2UdpSessionTx {
                    tx,
                    queued_bytes: Arc::new(AtomicUsize::new(0)),
                };
                enum Hy2UdpReg {
                    Ok,
                    Closed,
                    LimitReached,
                }
                let reg = {
                    let mut guard = sess.udp_demux.write().unwrap_or_else(|e| e.into_inner());
                    if guard.closed || sess.conn.close_reason().is_some() {
                        Hy2UdpReg::Closed
                    } else {
                        if guard.sessions.len() >= MAX_HY2_UDP_SESSIONS {
                            let now = Instant::now();
                            if guard.empty_prune_streak < 4
                                || guard.last_prune.is_none_or(|prev| {
                                    now.saturating_duration_since(prev)
                                        >= Duration::from_millis(500)
                                })
                            {
                                let before = guard.sessions.len();
                                guard.sessions.retain(|_, s| !s.tx.is_closed());
                                guard.last_prune = Some(now);
                                if guard.sessions.len() < before {
                                    guard.empty_prune_streak = 0;
                                } else {
                                    guard.empty_prune_streak =
                                        guard.empty_prune_streak.saturating_add(1);
                                }
                            }
                        }
                        if guard.sessions.len() >= MAX_HY2_UDP_SESSIONS {
                            Hy2UdpReg::LimitReached
                        } else {
                            guard.sessions.insert(sid, session_tx);
                            guard.empty_prune_streak = 0;
                            Hy2UdpReg::Ok
                        }
                    }
                };
                match reg {
                    Hy2UdpReg::Ok => {
                        return Ok(Box::new(Hy2UdpStream {
                            sess,
                            session_id: sid,
                            next_pkt_id: AtomicU16::new(1),
                            rx: Mutex::new(rx),
                        }) as Box<dyn PacketStream>);
                    }
                    Hy2UdpReg::LimitReached => {
                        bail!(
                            "hysteria2 '{}' UDP session limit ({MAX_HY2_UDP_SESSIONS}) reached",
                            self.tag
                        );
                    }
                    Hy2UdpReg::Closed => {}
                }
                self.evict_session(&sess).await;
                if attempt == 0 && reused {
                    continue;
                }
                bail!(
                    "hysteria2 '{}' QUIC session closed before UDP registration",
                    self.tag
                );
            }
            unreachable!()
        })
    }

    fn on_network_change(&self) {
        self.net_epoch.fetch_add(1, Ordering::AcqRel);
        let evicted = if let Ok(mut guard) = self.conn.try_lock() {
            let cur_epoch = self.net_epoch.load(Ordering::Acquire);
            if guard
                .as_ref()
                .is_some_and(|s| s.epoch != cur_epoch || s.conn.close_reason().is_some())
            {
                guard.take()
            } else {
                None
            }
        } else {
            None
        };
        if let Some(sess) = evicted {
            Self::teardown_stale_session(sess);
        }
    }
}

pub(crate) struct QuinnBiStream {
    pub send: SendStream,
    pub recv: RecvStream,
    pub leftover: Vec<u8>,
    pub leftover_pos: usize,
}

impl AsyncRead for QuinnBiStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.leftover_pos < this.leftover.len() {
            let avail = &this.leftover[this.leftover_pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            this.leftover_pos += n;
            if this.leftover_pos == this.leftover.len() {
                this.leftover = Vec::new();
                this.leftover_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuinnBiStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.as_mut().get_mut().send)
            .poll_write(cx, buf)
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.as_mut().get_mut().send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.as_mut().get_mut().send).poll_shutdown(cx)
    }
}

/// Keeps `Arc<Hy2Session>` (and thus its mandatory HTTP/3 `_ctrl` unidirectional control stream)
/// alive for the full lifetime of an active TCP stream even after the session is evicted from the pool.
struct Hy2TcpStream {
    inner: QuinnBiStream,
    _sess: Arc<Hy2Session>,
}

impl AsyncRead for Hy2TcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.as_mut().get_mut().inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Hy2TcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.as_mut().get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.as_mut().get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.as_mut().get_mut().inner).poll_shutdown(cx)
    }
}

struct Hy2UdpStream {
    sess: Arc<Hy2Session>,
    session_id: u32,
    next_pkt_id: AtomicU16,
    rx: Mutex<mpsc::Receiver<Hy2UdpRxPkt>>,
}

impl Drop for Hy2UdpStream {
    fn drop(&mut self) {
        self.sess
            .udp_demux
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .sessions
            .remove(&self.session_id);
    }
}

impl Hy2UdpStream {
    fn send_sync(&self, data: &[u8], target: &TargetAddr) -> io::Result<usize> {
        use std::io::Write as _;
        let mut ip_addr_buf = [0u8; 64];
        let owned_domain: String;
        let addr_bytes: &[u8] = match target {
            TargetAddr::Ip(sa) => {
                let mut cur = io::Cursor::new(&mut ip_addr_buf[..]);
                match sa {
                    SocketAddr::V4(v4) => write!(cur, "{}:{}", v4.ip(), v4.port()),
                    SocketAddr::V6(v6) => write!(cur, "[{}]:{}", v6.ip(), v6.port()),
                }?;
                let n = cur.position() as usize;
                &ip_addr_buf[..n]
            }
            TargetAddr::Domain(_, _) => {
                owned_domain = target.to_host_port();
                owned_domain.as_bytes()
            }
        };
        let pkt_id = self.next_pkt_id.fetch_add(1, Ordering::Relaxed);
        let max_dgram = self.sess.conn.max_datagram_size().unwrap_or(1200);
        let mut varint_buf = [0u8; 8];
        let varint_len = encode_varint_arr(addr_bytes.len() as u64, &mut varint_buf);
        let hdr_len = 8 + varint_len + addr_bytes.len();

        let max_payload = max_dgram.saturating_sub(hdr_len);
        if max_payload == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "QUIC datagram MTU too small",
            ));
        }

        if data.len() <= max_payload {
            let mut pkt = Vec::with_capacity(hdr_len + data.len());
            pkt.extend_from_slice(&self.session_id.to_be_bytes());
            pkt.extend_from_slice(&pkt_id.to_be_bytes());
            pkt.push(0);
            pkt.push(1);
            pkt.extend_from_slice(&varint_buf[..varint_len]);
            pkt.extend_from_slice(addr_bytes);
            pkt.extend_from_slice(data);
            self.sess
                .conn
                .send_datagram(Bytes::from(pkt))
                .map_err(|e| io::Error::other(e.to_string()))?;
        } else {
            let count = data.len().div_ceil(max_payload);
            if count > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "UDP datagram too large to fragment",
                ));
            }
            let count_u8 = count as u8;
            for (i, ch) in data.chunks(max_payload).enumerate() {
                let mut pkt = Vec::with_capacity(hdr_len + ch.len());
                pkt.extend_from_slice(&self.session_id.to_be_bytes());
                pkt.extend_from_slice(&pkt_id.to_be_bytes());
                pkt.push(i as u8);
                pkt.push(count_u8);
                pkt.extend_from_slice(&varint_buf[..varint_len]);
                pkt.extend_from_slice(addr_bytes);
                pkt.extend_from_slice(ch);
                self.sess
                    .conn
                    .send_datagram(Bytes::from(pkt))
                    .map_err(|e| io::Error::other(e.to_string()))?;
            }
        }
        Ok(data.len())
    }
}

impl PacketStream for Hy2UdpStream {
    fn try_send_to(&self, data: &[u8], target: &TargetAddr) -> Option<io::Result<usize>> {
        Some(self.send_sync(data, target))
    }

    fn try_recv_from(&self, buf: &mut [u8]) -> io::Result<Option<(usize, TargetAddr)>> {
        let Ok(mut rx) = self.rx.try_lock() else {
            return Ok(None);
        };
        match rx.try_recv() {
            Ok(pkt) => {
                let n = pkt.data.len().min(buf.len());
                buf[..n].copy_from_slice(&pkt.data[..n]);
                Ok(Some((n, pkt.addr.clone())))
            }
            Err(mpsc::error::TryRecvError::Empty) => Ok(None),
            Err(mpsc::error::TryRecvError::Disconnected) => Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "HY2 UDP closed",
            )),
        }
    }

    fn send_to<'a>(
        &'a self,
        data: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move { self.send_sync(data, target) })
    }

    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, TargetAddr)>> {
        Box::pin(async move {
            let mut rx = self.rx.lock().await;
            let pkt = rx
                .recv()
                .await
                .ok_or_else(|| io::Error::new(io::ErrorKind::ConnectionReset, "HY2 UDP closed"))?;
            let n = pkt.data.len().min(buf.len());
            buf[..n].copy_from_slice(&pkt.data[..n]);
            Ok((n, pkt.addr.clone()))
        })
    }
}

// ---- Wire helpers: QUIC Varint, checked H3 QPACK auth, Salamander UDP obfs ----

fn encode_varint_arr(v: u64, out: &mut [u8; 8]) -> usize {
    if v < 64 {
        out[0] = v as u8;
        1
    } else if v < 16_384 {
        let b = (v as u16).to_be_bytes();
        out[0] = b[0] | 0x40;
        out[1] = b[1];
        2
    } else if v < (1u64 << 30) {
        let mut b = (v as u32).to_be_bytes();
        b[0] |= 0x80;
        out[..4].copy_from_slice(&b);
        4
    } else {
        let mut b = v.to_be_bytes();
        b[0] |= 0xc0;
        out[..8].copy_from_slice(&b);
        8
    }
}

pub(crate) fn put_varint(out: &mut Vec<u8>, v: u64) {
    if v < 64 {
        out.push(v as u8);
    } else if v < 16_384 {
        let b = (v as u16).to_be_bytes();
        out.push(b[0] | 0x40);
        out.push(b[1]);
    } else if v < (1u64 << 30) {
        let mut b = (v as u32).to_be_bytes();
        b[0] |= 0x80;
        out.extend_from_slice(&b);
    } else {
        let mut b = v.to_be_bytes();
        b[0] |= 0xc0;
        out.extend_from_slice(&b);
    }
}

pub(crate) fn get_varint(d: &[u8]) -> Option<(u64, usize)> {
    if d.is_empty() {
        return None;
    }
    let len = 1usize << (d[0] >> 6);
    if d.len() < len {
        return None;
    }
    let mut x = (d[0] & 0x3f) as u64;
    for &b in &d[1..len] {
        x = (x << 8) | (b as u64);
    }
    Some((x, len))
}

fn try_parse_tcp_response(d: &[u8]) -> Result<Option<(bool, String, usize)>> {
    if d.is_empty() {
        return Ok(None);
    }
    let ok = d[0] == 0;
    let Some((ml_u64, k1)) = get_varint(&d[1..]) else {
        return Ok(None);
    };
    if ml_u64 > 2048 {
        bail!("hysteria2 TCP response msg too large");
    }
    let ml = ml_u64 as usize;
    let o1 = 1usize
        .checked_add(k1)
        .ok_or_else(|| anyhow::anyhow!("overflow"))?;
    let o2 = o1
        .checked_add(ml)
        .ok_or_else(|| anyhow::anyhow!("overflow"))?;
    if d.len() < o2 {
        return Ok(None);
    }
    let Some((pl_u64, k2)) = get_varint(&d[o2..]) else {
        return Ok(None);
    };
    if pl_u64 > 4096 {
        bail!("hysteria2 TCP response padding too large");
    }
    let pl = pl_u64 as usize;
    let end = o2
        .checked_add(k2)
        .and_then(|v| v.checked_add(pl))
        .ok_or_else(|| anyhow::anyhow!("overflow"))?;
    if d.len() < end {
        return Ok(None);
    }
    let msg = String::from_utf8_lossy(&d[o1..o2]).into_owned();
    Ok(Some((ok, msg, end)))
}

fn alnum_pad(rnd: &[u8]) -> String {
    const ALPHA: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    rnd.iter()
        .map(|&b| ALPHA[(b as usize) % ALPHA.len()] as char)
        .collect()
}

fn qpack_put_int(out: &mut Vec<u8>, bits: u8, flags: u8, mut v: u64) {
    let k = (1u64 << bits) - 1;
    if v < k {
        out.push(flags | (v as u8));
        return;
    }
    out.push(flags | (k as u8));
    v -= k;
    while v >= 128 {
        out.push(0x80 | ((v & 0x7f) as u8));
        v >>= 7;
    }
    out.push(v as u8);
}

fn qpack_put_literal_field(out: &mut Vec<u8>, name: &str, value: &str) {
    qpack_put_int(out, 3, 0x20, name.len() as u64);
    out.extend_from_slice(name.as_bytes());
    qpack_put_int(out, 7, 0x00, value.len() as u64);
    out.extend_from_slice(value.as_bytes());
}

fn build_hy2_auth_request(auth: &str, rx_bps: u64, pad: &str) -> zeroize::Zeroizing<Vec<u8>> {
    let mut section = zeroize::Zeroizing::new(Vec::with_capacity(256));
    section.push(0);
    section.push(0);
    qpack_put_int(&mut section, 6, 0xc0, 20);
    qpack_put_int(&mut section, 6, 0xc0, 23);
    qpack_put_literal_field(&mut section, ":authority", "hysteria");
    qpack_put_literal_field(&mut section, ":path", "/auth");
    qpack_put_literal_field(&mut section, "hysteria-auth", auth);
    qpack_put_literal_field(&mut section, "hysteria-cc-rx", &rx_bps.to_string());
    qpack_put_literal_field(&mut section, "hysteria-padding", pad);
    qpack_put_int(&mut section, 6, 0xc0, 4);
    qpack_put_literal_field(&mut section, "user-agent", "quic-go HTTP/3");

    let mut frame = zeroize::Zeroizing::new(Vec::with_capacity(8 + section.len()));
    frame.push(0x01);
    put_varint(&mut frame, section.len() as u64);
    frame.extend_from_slice(&section);
    frame
}

fn qpack_read_int(d: &[u8], pos: &mut usize, bits: u8) -> Option<u64> {
    if *pos >= d.len() {
        return None;
    }
    let k = (1u64 << bits) - 1;
    let mut x = (d[*pos] as u64) & k;
    *pos += 1;
    if x < k {
        return Some(x);
    }
    let mut shift = 0u32;
    loop {
        if *pos >= d.len() || shift > 56 {
            return None;
        }
        let b = d[*pos];
        *pos += 1;
        x = x.checked_add(((b & 0x7f) as u64) << shift)?;
        shift += 7;
        if b & 0x80 == 0 {
            break;
        }
    }
    Some(x)
}

fn qpack_read_str(d: &[u8], pos: &mut usize, bits: u8) -> Option<String> {
    if *pos >= d.len() {
        return None;
    }
    let huff = (d[*pos] >> bits) & 1 != 0;
    let len_u64 = qpack_read_int(d, pos, bits)?;
    let len = usize::try_from(len_u64).ok()?;
    let end = (*pos).checked_add(len)?;
    if end > d.len() {
        return None;
    }
    let raw = &d[*pos..end];
    *pos = end;
    if huff {
        hpack_huff_decode(raw)
    } else {
        Some(String::from_utf8_lossy(raw).into_owned())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Hy2AuthResponse {
    status: u16,
    udp_enabled: bool,
    rx: u64,
    rx_auto: bool,
}

fn brutal_rate(auth: &Hy2AuthResponse, send_bps: u64) -> Option<u64> {
    let tx = if auth.rx == 0 || auth.rx > send_bps {
        send_bps
    } else {
        auth.rx
    };
    (!auth.rx_auto && tx > 0).then_some(tx)
}

fn go_parse_bool(v: &str) -> bool {
    matches!(v, "1" | "t" | "T" | "true" | "TRUE" | "True")
}

fn parse_hy2_auth_response(data: &[u8]) -> Result<Hy2AuthResponse> {
    let mut off = 0usize;
    while off < data.len() {
        let Some((ftype, k1)) = get_varint(&data[off..]) else {
            break;
        };
        let Some(next_off) = off.checked_add(k1) else {
            break;
        };
        if next_off >= data.len() {
            break;
        }
        let Some((flen_u64, k2)) = get_varint(&data[next_off..]) else {
            break;
        };
        let Ok(flen) = usize::try_from(flen_u64) else {
            break;
        };
        let Some(body_start) = next_off.checked_add(k2) else {
            break;
        };
        let Some(body_end) = body_start.checked_add(flen) else {
            break;
        };
        if body_end > data.len() {
            break;
        }
        if ftype == 0x01 {
            return decode_qpack_auth_headers(&data[body_start..body_end]);
        }
        off = body_end;
    }
    bail!("hysteria2 auth response missing HTTP/3 HEADERS frame")
}

fn decode_qpack_auth_headers(sec: &[u8]) -> Result<Hy2AuthResponse> {
    let mut pos = 0usize;
    let ric = qpack_read_int(sec, &mut pos, 8)
        .ok_or_else(|| anyhow::anyhow!("bad QPACK required insert count"))?;
    if ric != 0 {
        bail!("unsupported QPACK dynamic table reference (ric={ric})");
    }
    let _delta_base =
        qpack_read_int(sec, &mut pos, 7).ok_or_else(|| anyhow::anyhow!("bad QPACK delta base"))?;

    let mut status: Option<u16> = None;
    let mut udp = false;
    let mut rx = 0u64;
    let mut rx_auto = false;

    while pos < sec.len() {
        let b = sec[pos];
        if b & 0x80 != 0 {
            let is_static = (b & 0x40) != 0;
            if !is_static {
                bail!("unexpected QPACK dynamic indexed reference with ric=0");
            }
            let idx = qpack_read_int(sec, &mut pos, 6)
                .ok_or_else(|| anyhow::anyhow!("bad QPACK indexed int"))?;
            match idx {
                24 => status = Some(103),
                25 => status = Some(200),
                26 => status = Some(304),
                27 => status = Some(404),
                28 => status = Some(503),
                63 => status = Some(100),
                64 => status = Some(204),
                65 => status = Some(206),
                66 => status = Some(302),
                67 => status = Some(400),
                68 => status = Some(403),
                69 => status = Some(421),
                70 => status = Some(425),
                71 => status = Some(500),
                _ => {}
            }
        } else if b & 0x40 != 0 {
            let is_static = (b & 0x10) != 0;
            if !is_static {
                bail!("unexpected QPACK dynamic name reference with ric=0");
            }
            let idx = qpack_read_int(sec, &mut pos, 4)
                .ok_or_else(|| anyhow::anyhow!("bad QPACK name-ref int"))?;
            let val = qpack_read_str(sec, &mut pos, 7)
                .ok_or_else(|| anyhow::anyhow!("bad QPACK name-ref val"))?;
            if matches!(idx, 24..=28 | 63..=71)
                && let Ok(code) = val.parse::<u16>()
            {
                status = Some(code);
            }
        } else if b & 0x20 != 0 {
            let name = qpack_read_str(sec, &mut pos, 3)
                .ok_or_else(|| anyhow::anyhow!("bad QPACK literal name"))?;
            let val = qpack_read_str(sec, &mut pos, 7)
                .ok_or_else(|| anyhow::anyhow!("bad QPACK literal val"))?;
            if name.eq_ignore_ascii_case(":status") {
                if let Ok(code) = val.parse::<u16>() {
                    status = Some(code);
                }
            } else if name.eq_ignore_ascii_case("hysteria-udp") {
                udp = go_parse_bool(&val);
            } else if name.eq_ignore_ascii_case("hysteria-cc-rx") {
                rx_auto = val == "auto";
                rx = if rx_auto { 0 } else { val.parse().unwrap_or(0) };
            }
        } else {
            bail!("unsupported QPACK line prefix {b:#04x}");
        }
    }

    let code = status.ok_or_else(|| anyhow::anyhow!("Hysteria2 auth response missing :status"))?;
    Ok(Hy2AuthResponse {
        status: code,
        udp_enabled: udp,
        rx,
        rx_auto,
    })
}

fn hpack_huff_decode(src: &[u8]) -> Option<String> {
    crate::naive::hpack_huff_decode_ascii(src)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn quic_of(extra: serde_json::Value) -> Result<Hy2Quic> {
        let mut v = serde_json::json!({"type": "hysteria2", "tag": "h", "server": "a.test", "server_port": 443});
        for (k, val) in extra.as_object().unwrap() {
            v[k] = val.clone();
        }
        Hy2Quic::from_config(&serde_json::from_value(v).unwrap())
    }

    fn build(v: serde_json::Value) -> Result<Hysteria2Outbound> {
        let cfg: OutboundConfig = serde_json::from_value(v).unwrap();
        Hysteria2Outbound::from_config(&cfg, DialOptions::default())
    }

    #[tokio::test]
    async fn quic_socket_is_connected_to_the_server() {
        let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let sa = server.local_addr().unwrap();
        let sock = open_quic_socket(sa, &DialOptions::default(), true).unwrap();
        assert_eq!(sock.peer_addr().unwrap(), sa);
    }

    fn auth_section(fields: &[(&str, &str)]) -> Vec<u8> {
        let mut sec = vec![0, 0];
        qpack_put_literal_field(&mut sec, ":status", "233");
        for (n, v) in fields {
            qpack_put_literal_field(&mut sec, n, v);
        }
        sec
    }

    fn auth(fields: &[(&str, &str)]) -> Hy2AuthResponse {
        decode_qpack_auth_headers(&auth_section(fields)).unwrap()
    }

    #[test]
    fn auth_response_reads_rx_and_udp() {
        assert_eq!(
            auth(&[("hysteria-udp", "true"), ("hysteria-cc-rx", "1250000")]),
            Hy2AuthResponse {
                status: 233,
                udp_enabled: true,
                rx: 1_250_000,
                rx_auto: false,
            }
        );
    }

    #[test]
    fn auth_response_rx_auto_requests_bandwidth_detection() {
        let r = auth(&[("hysteria-cc-rx", "auto")]);
        assert!(r.rx_auto);
        assert_eq!(r.rx, 0);
    }

    #[test]
    fn auth_response_udp_follows_go_parse_bool() {
        assert!(!auth(&[]).udp_enabled);
        assert!(auth(&[("hysteria-udp", "1")]).udp_enabled);
        assert!(auth(&[("hysteria-udp", "T")]).udp_enabled);
        assert!(auth(&[("hysteria-udp", "TRUE")]).udp_enabled);
        assert!(!auth(&[("hysteria-udp", "yes")]).udp_enabled);
        assert!(!auth(&[("hysteria-udp", "tRUE")]).udp_enabled);
    }

    #[test]
    fn auth_response_bad_rx_is_zero() {
        assert_eq!(auth(&[("hysteria-cc-rx", "12x")]).rx, 0);
    }

    fn resp(rx: u64, rx_auto: bool) -> Hy2AuthResponse {
        Hy2AuthResponse {
            status: 233,
            udp_enabled: true,
            rx,
            rx_auto,
        }
    }

    #[test]
    fn brutal_rate_takes_the_lower_of_server_rx_and_up() {
        assert_eq!(brutal_rate(&resp(500, false), 1000), Some(500));
        assert_eq!(brutal_rate(&resp(2000, false), 1000), Some(1000));
        assert_eq!(brutal_rate(&resp(0, false), 1000), Some(1000));
    }

    #[test]
    fn brutal_rate_is_off_for_rx_auto_or_nothing_to_send() {
        assert_eq!(brutal_rate(&resp(500, true), 1000), None);
        assert_eq!(brutal_rate(&resp(0, false), 0), None);
        assert_eq!(brutal_rate(&resp(500, false), 0), None);
    }

    #[test]
    fn server_ports_stand_in_for_server_port() {
        let ob = build(serde_json::json!({"type": "hysteria2", "tag": "h", "server": "a.test", "server_ports": ["20000:20002"], "hop_interval": "10s"})).unwrap();
        assert_eq!(&*ob.ports, &[20000, 20001, 20002]);
        assert_eq!(ob.hop, (Duration::from_secs(10), Duration::ZERO));
        assert!(
            build(serde_json::json!({"type": "hysteria2", "tag": "h", "server": "a.test"}))
                .is_err()
        );
    }

    #[test]
    fn bad_server_ports_or_hop_interval_fail_the_outbound() {
        let e = build(
            serde_json::json!({"type": "hysteria2", "tag": "h", "server": "a.test", "server_ports": "443"}),
        )
        .err()
        .unwrap();
        assert_eq!(e.to_string(), "bad port range: 443");
        assert!(build(serde_json::json!({"type": "hysteria2", "tag": "h", "server": "a.test", "server_ports": ["1:2"], "hop_interval": "ten"})).is_err());
    }

    #[test]
    fn hop_interval_limits_are_checked_at_dial_not_at_build() {
        assert!(build(serde_json::json!({"type": "hysteria2", "tag": "h", "server": "a.test", "server_ports": ["1:2"], "hop_interval": "1s"})).is_ok());
    }

    #[test]
    fn unknown_bbr_profile_is_rejected_like_sing_quic() {
        let mut v = serde_json::json!({"type": "hysteria2", "tag": "h", "server": "a.test", "server_port": 443});
        v["bbr_profile"] = "fast".into();
        let cfg: OutboundConfig = serde_json::from_value(v).unwrap();
        let err = Hysteria2Outbound::from_config(&cfg, DialOptions::default())
            .err()
            .unwrap();
        assert_eq!(err.to_string(), "unsupported BBR profile: fast");
        for ok in ["standard", "conservative", "aggressive"] {
            let mut v = serde_json::json!({"type": "hysteria2", "tag": "h", "server": "a.test", "server_port": 443});
            v["bbr_profile"] = ok.into();
            let cfg: OutboundConfig = serde_json::from_value(v).unwrap();
            assert!(Hysteria2Outbound::from_config(&cfg, DialOptions::default()).is_ok());
        }
    }

    #[test]
    fn quic_defaults_follow_sing_quic_except_a_2mib_stream_window() {
        assert_eq!(
            quic_of(serde_json::json!({"disable_chrome_parrot": true})).unwrap(),
            Hy2Quic {
                idle: Duration::from_secs(30),
                keep_alive: Duration::from_secs(10),
                stream_window: 2_097_152,
                conn_window: 20_971_520,
                max_streams: None,
                initial_mtu: None,
                mtu_discovery: true,
                parrot: false,
            }
        );
    }

    #[test]
    fn quic_options_override_defaults() {
        assert_eq!(
            quic_of(serde_json::json!({
                "idle_timeout": "1m30s",
                "keep_alive_period": "250ms",
                "stream_receive_window": "1MB",
                "connection_receive_window": 3145728,
                "max_concurrent_streams": 7,
                "initial_packet_size": 1350,
                "disable_path_mtu_discovery": true,
                "disable_chrome_parrot": true
            }))
            .unwrap(),
            Hy2Quic {
                idle: Duration::from_secs(90),
                keep_alive: Duration::from_millis(250),
                stream_window: 1_048_576,
                conn_window: 3_145_728,
                max_streams: Some(7),
                initial_mtu: Some(1350),
                mtu_discovery: false,
                parrot: false,
            }
        );
    }

    #[test]
    fn the_chrome_parrot_pins_chrome_quic_values_over_the_options() {
        assert_eq!(
            quic_of(serde_json::json!({
                "idle_timeout": "1m30s",
                "keep_alive_period": "250ms",
                "stream_receive_window": "1MB",
                "connection_receive_window": 3145728,
                "max_concurrent_streams": 7,
                "initial_packet_size": 1350,
                "disable_path_mtu_discovery": true
            }))
            .unwrap(),
            Hy2Quic {
                idle: Duration::from_secs(30),
                keep_alive: Duration::from_millis(250),
                stream_window: 6_291_456,
                conn_window: 15_728_640,
                max_streams: Some(100),
                initial_mtu: Some(1250),
                mtu_discovery: false,
                parrot: true,
            }
        );
    }

    async fn first_initial(extra: serde_json::Value) -> (usize, usize, Vec<u8>) {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut v = serde_json::json!({"type": "hysteria2", "tag": "h", "server": "127.0.0.1",
            "server_port": server.local_addr().unwrap().port(), "password": "x",
            "idle_timeout": "1m",
            "tls": {"enabled": true, "server_name": "hy2.example.com", "insecure": true}});
        for (k, val) in extra.as_object().unwrap() {
            v[k] = val.clone();
        }
        let ob = Hysteria2Outbound::from_config(
            &serde_json::from_value(v).unwrap(),
            DialOptions::default(),
        )
        .unwrap();
        let dial = tokio::spawn(async move {
            let _ = ob
                .dial_tcp(&TargetAddr::Domain("example.com".into(), 80))
                .await;
        });
        let mut buf = vec![0u8; 2048];
        let mut reasm = awgm_desync::parser::QuicCryptoReassembler::new();
        let mut cids = None;
        loop {
            let (n, _) = tokio::time::timeout(Duration::from_secs(5), server.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            let d = awgm_desync::parser::decrypt_quic_initial(&buf[..n]).unwrap();
            cids.get_or_insert((d.header.dcid.len(), d.header.scid.len()));
            if reasm.add_decrypted_initial(&d).unwrap() {
                break;
            }
        }
        dial.abort();
        let (dcid, scid) = cids.unwrap();
        (dcid, scid, reasm.handshake_bytes().unwrap().to_vec())
    }

    fn hello_exts(hello: &[u8]) -> Vec<(u16, Vec<u8>)> {
        let mut p = 4 + 2 + 32;
        p += 1 + hello[p] as usize;
        p += 2 + u16::from_be_bytes([hello[p], hello[p + 1]]) as usize;
        p += 1 + hello[p] as usize;
        let end = p + 2 + u16::from_be_bytes([hello[p], hello[p + 1]]) as usize;
        p += 2;
        let mut out = Vec::new();
        while p + 4 <= end {
            let k = u16::from_be_bytes([hello[p], hello[p + 1]]);
            let l = u16::from_be_bytes([hello[p + 2], hello[p + 3]]) as usize;
            out.push((k, hello[p + 4..p + 4 + l].to_vec()));
            p += 4 + l;
        }
        out
    }

    fn tp_ids(tp: &[u8]) -> Vec<(u64, Vec<u8>)> {
        let mut out = Vec::new();
        let mut p = 0;
        while p < tp.len() {
            let (id, a) = awgm_desync::parser::read_varint(tp, p).unwrap();
            p += a;
            let (n, b) = awgm_desync::parser::read_varint(tp, p).unwrap();
            p += b;
            out.push((id, tp[p..p + n as usize].to_vec()));
            p += n as usize;
        }
        out
    }

    #[tokio::test]
    async fn the_first_flight_parrots_chrome_by_default() {
        let (dcid, scid, hello) = first_initial(serde_json::json!({})).await;
        assert_eq!(dcid, 8);
        assert_eq!(scid, 0);
        let exts = hello_exts(&hello);
        assert!(exts.iter().any(|(k, _)| *k == 0xca34));
        let tp = tp_ids(&exts.iter().find(|(k, _)| *k == 0x39).unwrap().1);
        let get = |id: u64| tp.iter().find(|(k, _)| *k == id).map(|(_, v)| v.clone());
        assert_eq!(get(0x3128).as_deref(), Some(&b"ORIG"[..]));
        assert_eq!(get(0xf).as_deref(), Some(&[][..]));
        assert_eq!(get(0x1).as_deref(), Some(&[0x80, 0x00, 0x75, 0x30][..]));
        assert_eq!(get(0x9).as_deref(), Some(&[0x40, 0x67][..]));
        assert_eq!(get(0x20).as_deref(), Some(&[0x80, 0x01, 0x00, 0x00][..]));
        assert_eq!(get(0xe), None);
    }

    #[tokio::test]
    async fn disable_chrome_parrot_keeps_the_plain_quic_flight() {
        let (_, scid, hello) =
            first_initial(serde_json::json!({"disable_chrome_parrot": true})).await;
        assert!(scid > 0);
        let exts = hello_exts(&hello);
        assert!(!exts.iter().any(|(k, _)| *k == 0xca34));
        let tp = tp_ids(&exts.iter().find(|(k, _)| *k == 0x39).unwrap().1);
        assert!(!tp.iter().any(|(k, _)| *k == 0x3128));
    }

    #[test]
    fn zero_quic_options_keep_defaults() {
        let q = quic_of(serde_json::json!({
            "idle_timeout": "0s",
            "keep_alive_period": "0s",
            "stream_receive_window": 0,
            "max_concurrent_streams": 0,
            "initial_packet_size": 0
        }))
        .unwrap();
        assert_eq!(q, quic_of(serde_json::json!({})).unwrap());
    }

    #[test]
    fn bad_quic_duration_is_rejected() {
        assert!(quic_of(serde_json::json!({"idle_timeout": "30x"})).is_err());
    }

    #[test]
    fn qpack_read_str_rejects_huge_integer_without_panic() {
        // Malicious QPACK literal length crafting overflow (`0x7f` + continuation bytes -> huge u64)
        let bad = [0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f];
        let mut pos = 0;
        assert!(qpack_read_str(&bad, &mut pos, 7).is_none());
    }

    #[test]
    fn decode_qpack_auth_headers_checks_ric_and_static_bit() {
        // Valid static :status 200 (0x00, 0x00, 0xc0 | 25 = 0xd9); absent Hysteria-UDP -> false per spec.
        let r = decode_qpack_auth_headers(&[0x00, 0x00, 0xd9]).unwrap();
        assert_eq!(r.status, 200);
        assert!(!r.udp_enabled);

        // Explicit Hysteria-UDP: true -> enabled; Hysteria-UDP: false / other -> disabled.
        let mut with_udp_true = vec![0x00, 0x00, 0xd9];
        qpack_put_literal_field(&mut with_udp_true, "hysteria-udp", "true");
        let r = decode_qpack_auth_headers(&with_udp_true).unwrap();
        assert_eq!(r.status, 200);
        assert!(r.udp_enabled);

        let mut with_udp_false = vec![0x00, 0x00, 0xd9];
        qpack_put_literal_field(&mut with_udp_false, "hysteria-udp", "false");
        let r = decode_qpack_auth_headers(&with_udp_false).unwrap();
        assert_eq!(r.status, 200);
        assert!(!r.udp_enabled);

        // Non-zero Required Insert Count must be rejected.
        assert!(decode_qpack_auth_headers(&[0x01, 0x00, 0xd9]).is_err());

        // Dynamic indexed field line (T=0: 0x80 | 25 = 0x99) with ric=0 must be rejected.
        assert!(decode_qpack_auth_headers(&[0x00, 0x00, 0x99]).is_err());

        // Dynamic name-ref field line (T=0: 0x40 | 0x00 | 0x00) with ric=0 must be rejected.
        assert!(decode_qpack_auth_headers(&[0x00, 0x00, 0x40, 0x03, b'2', b'3', b'3']).is_err());

        // Multi-byte delta_base (0x7f, 0x01) followed by static :status 200 must parse cleanly.
        let r = decode_qpack_auth_headers(&[0x00, 0x7f, 0x01, 0xd9]).unwrap();
        assert_eq!(r.status, 200);
    }

    #[test]
    fn down_mbps_overflow_saturates_and_partial_tcp_response_waits_for_padding() {
        let cfg = OutboundConfig {
            tag: "hy2-ovf".to_string(),
            outbound_type: "hysteria2".to_string(),
            server: Some("127.0.0.1".to_string()),
            server_port: Some(443),
            down_mbps: Some(u64::MAX),
            ..OutboundConfig::default()
        };
        let ob = Hysteria2Outbound::from_config(&cfg, DialOptions::default()).unwrap();
        assert_eq!(ob.down_bps, u64::MAX);

        // Partial TCP response with 2-byte msg "ok" and 4-byte padding (only 2 pad bytes arrived).
        let partial = [0u8, 2, b'o', b'k', 4, b'a', b'b'];
        assert!(try_parse_tcp_response(&partial).unwrap().is_none());
        let full = [0u8, 2, b'o', b'k', 4, b'a', b'b', b'c', b'd'];
        let (ok, msg, used) = try_parse_tcp_response(&full).unwrap().unwrap();
        assert!(ok);
        assert_eq!(msg, "ok");
        assert_eq!(used, full.len());
    }

    #[test]
    fn small_initial_packet_size_is_rejected_and_tls_none_still_parrots() {
        let mut cfg = OutboundConfig {
            tag: "hy2-mtu".to_string(),
            outbound_type: "hysteria2".to_string(),
            server: Some("127.0.0.1".to_string()),
            server_port: Some(443),
            initial_packet_size: Some(500),
            disable_chrome_parrot: true,
            ..OutboundConfig::default()
        };
        assert!(Hysteria2Outbound::from_config(&cfg, DialOptions::default()).is_err());

        cfg.initial_packet_size = None;
        cfg.disable_chrome_parrot = false;
        cfg.tls = None;
        let ob = Hysteria2Outbound::from_config(&cfg, DialOptions::default()).unwrap();
        assert!(ob.quic.parrot);
        assert!(ob.quic_crypto.has_utls());
    }

    #[test]
    fn hy2_udp_rx_pkt_drop_releases_both_session_and_global_budgets() {
        let sess_q = Arc::new(AtomicUsize::new(0));
        let glob_q = Arc::new(AtomicUsize::new(0));
        let sz = 1200usize;
        assert!(try_reserve_udp_bytes_capped(&sess_q, sz, 2000));
        assert!(try_reserve_udp_bytes_capped(&glob_q, sz, 2000));
        assert!(!try_reserve_udp_bytes_capped(&glob_q, sz, 2000));
        {
            let _pkt = Hy2UdpRxPkt {
                data: Bytes::from(vec![0u8; sz]),
                addr: TargetAddr::Ip("1.1.1.1:53".parse().unwrap()),
                reserved: sz,
                queued: Arc::clone(&sess_q),
                global_queued: Arc::clone(&glob_q),
            };
            assert_eq!(sess_q.load(Ordering::Acquire), sz);
            assert_eq!(glob_q.load(Ordering::Acquire), sz);
        }
        assert_eq!(sess_q.load(Ordering::Acquire), 0);
        assert_eq!(glob_q.load(Ordering::Acquire), 0);
    }
}
