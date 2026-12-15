use portable_atomic::AtomicU64;
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
use std::sync::{Arc, RwLock};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use quinn::{ClientConfig, Connection, Endpoint, RecvStream, SendStream, TransportConfig};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Mutex, mpsc};

use awgm_crypto::quic_crypto::new_pure_endpoint_config;
use awgm_crypto::random_bytes;
use awgm_crypto::utls::UtlsClientConfig;
use awgm_proto::config::OutboundConfig;
use awgm_proto::{BoxFuture, Outbound, PacketStream, ProxyStream, TargetAddr};

use crate::direct::{DialOptions, bind_udp_with_opts, resolve_target_with_opts};
use crate::transport::{build_outbound_quic_crypto, resolve_dynamic_quic_crypto};

const HY2_FRAME_TCP: u64 = 0x401;
const HY2_AUTH_OK_STATUS: u16 = 233;
const MAX_RASM_ENTRIES: usize = 64;
const MAX_UDP_REASSEMBLED_LEN: usize = 65_535;

type UdpDemuxMap = Arc<RwLock<HashMap<u32, mpsc::Sender<(Vec<u8>, TargetAddr)>>>>;

pub struct Hysteria2Outbound {
    tag: String,
    server: TargetAddr,
    sni: String,
    password: String,
    quic_crypto: Arc<dyn quinn::crypto::ClientConfig>,
    dynamic_ech: Option<(UtlsClientConfig, String)>,
    down_bps: u64,
    obfs: Option<crate::hy2_socket::Obfs>,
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
}

impl Drop for Hy2Session {
    fn drop(&mut self) {
        self.demux_task.abort();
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
) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(crate::hy2_socket::next_hop_interval(min, max, rand_u64())).await;
            let Some(sock) = sock.upgrade() else {
                return;
            };
            let next = SocketAddr::new(server.ip(), pick_port(&ports));
            if let Ok(fresh) = open_quic_socket(next, &opts) {
                let _ = sock.hop_to(fresh);
            }
        }
    });
}

fn open_quic_socket(server: SocketAddr, opts: &DialOptions) -> Result<std::net::UdpSocket> {
    let sock = bind_udp_with_opts(server.is_ipv6(), opts)?.into_std()?;
    sock.connect(server)?;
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
            initial_mtu: cfg.initial_packet_size.filter(|&n| n > 0),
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
        let mut t = TransportConfig::default();
        t.max_idle_timeout(Some(self.idle.try_into()?));
        t.keep_alive_interval(Some(self.keep_alive));
        t.stream_receive_window(quinn::VarInt::from_u64(self.stream_window)?);
        t.receive_window(quinn::VarInt::from_u64(self.conn_window)?);
        if let Some(n) = self.max_streams {
            t.max_concurrent_bidi_streams(n.into());
        }
        if self.parrot {
            t.max_concurrent_uni_streams(103u32.into());
            t.min_mtu(1250);
            t.chrome_parrot(true);
        }
        if let Some(mtu) = self.initial_mtu {
            t.initial_mtu(mtu);
        }
        if !self.mtu_discovery {
            t.mtu_discovery_config(None);
        }
        t.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
        t.datagram_send_buffer_size(2 * 1024 * 1024);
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
            .ok_or_else(|| anyhow::anyhow!("hysteria2 '{}' missing server", cfg.tag))?;
        let ports: Arc<[u16]> = crate::hy2_socket::parse_ports(&cfg.server_ports.0)?.into();
        let port = match cfg.server_port {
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
        let password = cfg.password.clone().unwrap_or_default();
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
        let (quic_crypto, dynamic_ech) = match cfg.tls.as_ref() {
            Some(t) if !cfg.disable_chrome_parrot => {
                let (mut ucfg, ech_query) =
                    crate::transport::build_utls_client_config_from_tls(t, &sni, alpn, None, None)?;
                ucfg.fingerprint = awgm_crypto::utls::UtlsFingerprint::Chrome;
                ucfg.pq_enabled = true;
                ucfg.quic_parrot = true;
                let dynamic_ech = ech_query.map(|dom| (ucfg.clone(), dom));
                (
                    awgm_crypto::tls::build_utls_quic_client_config(ucfg)
                        as Arc<dyn quinn::crypto::ClientConfig>,
                    dynamic_ech,
                )
            }
            tls => build_outbound_quic_crypto(tls, &sni, &alpn, None, None)?,
        };
        let obfs = cfg
            .obfs
            .as_ref()
            .map(crate::hy2_socket::Obfs::from_config)
            .transpose()?;
        let down_bps = cfg.down_mbps.unwrap_or(0) * 125_000;
        if let Some(p) = cfg.bbr_profile.as_deref().filter(|p| !p.is_empty())
            && !matches!(p, "standard" | "conservative" | "aggressive")
        {
            bail!("unsupported BBR profile: {p}");
        }
        let quic = Hy2Quic::from_config(cfg)?;
        quic.transport()?;
        let send_bps = cfg.up_mbps.unwrap_or(0) * 125_000;

        Ok(Self {
            tag: cfg.tag.clone(),
            server: TargetAddr::from_host_port(host, port),
            sni,
            password,
            quic_crypto,
            dynamic_ech,
            down_bps,
            obfs,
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

    async fn get_or_connect(&self) -> Result<Arc<Hy2Session>> {
        let dial_epoch = self.net_epoch.load(Ordering::Acquire);
        {
            let mut guard = self.conn.lock().await;
            if let Some(sess) = guard.as_ref() {
                if sess.epoch == dial_epoch && sess.conn.close_reason().is_none() {
                    return Ok(Arc::clone(sess));
                }
                *guard = None;
            }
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
                return Ok(Arc::clone(sess));
            }
            *guard = None;
        }
        let sess = Arc::new(
            self.connect_fresh_addrs(&addrs, quic_crypto, dial_epoch)
                .await?,
        );
        let now_epoch = self.net_epoch.load(Ordering::Acquire);
        if now_epoch == dial_epoch {
            *guard = Some(Arc::clone(&sess));
        } else if guard.as_ref().is_some_and(|s| s.epoch != now_epoch) {
            *guard = None;
        }
        Ok(sess)
    }

    async fn connect_fresh_addrs(
        &self,
        addrs: &[SocketAddr],
        quic_crypto: Arc<dyn quinn::crypto::ClientConfig>,
        epoch: u32,
    ) -> Result<Hy2Session> {
        let mut client_cfg = ClientConfig::new(quic_crypto);
        if self.quic.parrot {
            client_cfg.initial_dst_cid_provider(Arc::new(|| {
                let mut id = [0u8; 8];
                let _ = awgm_crypto::random_bytes(&mut id);
                quinn::ConnectionId::new(&id)
            }));
        }
        let rate: crate::hy2_cc::BrutalRate = Arc::new(AtomicU64::new(0));
        let mut transport = self.quic.transport()?;
        transport.congestion_controller_factory(Arc::new(crate::hy2_cc::Hy2CcFactory {
            rate: Arc::clone(&rate),
        }));
        client_cfg.transport_config(Arc::new(transport));

        let mut last_err = None;
        let mut connected = None;
        for &server_sa in addrs {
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
                let std_udp = open_quic_socket(server_sa, &self.dial_opts)?;
                let mut ep_cfg = new_pure_endpoint_config()?;
                if self.quic.parrot {
                    ep_cfg.cid_generator(|| {
                        Box::new(quinn_proto::RandomConnectionIdGenerator::new(0))
                    });
                }
                let endpoint = if hop.is_some() || self.obfs.is_some() {
                    let sock = Arc::new(crate::hy2_socket::Hy2Socket::new(
                        std_udp,
                        server_sa,
                        self.obfs.clone(),
                    )?);
                    if let Some((min, max)) = hop {
                        spawn_hop(
                            Arc::downgrade(&sock),
                            server_sa,
                            Arc::clone(&self.ports),
                            (min, max),
                            self.dial_opts.clone(),
                        );
                    }
                    Endpoint::new_with_abstract_socket(
                        ep_cfg,
                        None,
                        sock,
                        Arc::new(quinn::TokioRuntime),
                    )?
                } else {
                    Endpoint::new(ep_cfg, None, std_udp, Arc::new(quinn::TokioRuntime))?
                };
                let connecting = endpoint
                    .connect_with(client_cfg.clone(), server_sa, &self.sni)
                    .with_context(|| {
                        format!("hysteria2 '{}' QUIC connect init failed", self.tag)
                    })?;
                let conn = tokio::time::timeout(self.dial_opts.connect_timeout, connecting)
                    .await
                    .context("hysteria2 QUIC handshake timeout")?
                    .context("hysteria2 QUIC handshake failed")?;
                Ok::<(Endpoint, Connection), anyhow::Error>((endpoint, conn))
            }
            .await;
            match res {
                Ok(pair) => {
                    connected = Some(pair);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let (endpoint, conn) = connected
            .ok_or_else(|| last_err.unwrap_or_else(|| anyhow::anyhow!("hysteria2 dial failed")))?;

        // 1. Open H3 unidirectional control stream with empty QPACK settings (stored in Hy2Session!)
        let mut ctrl = conn.open_uni().await.context("hysteria2 open H3 ctrl")?;
        ctrl.write_all(&[0x00, 0x04, 0x05, 0x06, 0x80, 0xa0, 0x00, 0x00])
            .await?;

        // 2. Open H3 request stream and send POST /auth
        let (mut send, mut recv) = conn.open_bi().await.context("hysteria2 open H3 auth")?;
        let mut pad_rnd = [0u8; 32];
        random_bytes(&mut pad_rnd)?;
        let pad_str = alnum_pad(&pad_rnd);
        let auth_frame = build_hy2_auth_request(&self.password, self.down_bps, &pad_str);
        send.write_all(&auth_frame).await?;
        send.finish()?;

        let resp_bytes = tokio::time::timeout(Duration::from_secs(10), recv.read_to_end(8192))
            .await
            .context("hysteria2 auth response timeout")?
            .context("hysteria2 auth response read failed")?;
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

        // H6 + M3: Single per-session UDP datagram demux + fragment reassembly task
        let udp_demux: UdpDemuxMap = Arc::new(RwLock::new(HashMap::new()));
        let demux_task = spawn_hy2_udp_demux(conn.clone(), Arc::clone(&udp_demux));

        Ok(Hy2Session {
            epoch,
            _endpoint: endpoint,
            _ctrl: ctrl,
            conn,
            udp_enabled,
            udp_demux,
            demux_task,
        })
    }
}

struct RasmEntry {
    created: Instant,
    count: u8,
    received: u8,
    total_len: usize,
    addr: TargetAddr,
    parts: Vec<Option<Vec<u8>>>,
}

fn spawn_hy2_udp_demux(conn: Connection, demux: UdpDemuxMap) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut rasm: HashMap<(u32, u16), RasmEntry> = HashMap::new();
        while let Ok(dg) = conn.read_datagram().await {
            if dg.len() < 9 {
                continue;
            }
            let sid = u32::from_be_bytes([dg[0], dg[1], dg[2], dg[3]]);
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
            let complete = if frag_count == 0 || frag_id >= frag_count || frag_count > 64 {
                None
            } else if frag_count == 1 {
                Some((payload.to_vec(), target))
            } else {
                let now = Instant::now();
                if rasm.len() >= MAX_RASM_ENTRIES {
                    rasm.retain(|_, e| now.duration_since(e.created) < Duration::from_secs(5));
                    if rasm.len() >= MAX_RASM_ENTRIES {
                        rasm.clear();
                    }
                }
                let replace_stale = rasm.get(&(sid, pkt_id)).is_some_and(|e| {
                    now.duration_since(e.created) >= Duration::from_secs(5) || e.count != frag_count
                });
                if replace_stale {
                    rasm.remove(&(sid, pkt_id));
                }
                let entry = rasm.entry((sid, pkt_id)).or_insert_with(|| RasmEntry {
                    created: now,
                    count: frag_count,
                    received: 0,
                    total_len: 0,
                    addr: target.clone(),
                    parts: vec![None; frag_count as usize],
                });
                if entry.count == frag_count
                    && (frag_id as usize) < entry.parts.len()
                    && entry.parts[frag_id as usize].is_none()
                    && entry.total_len.saturating_add(payload.len()) <= MAX_UDP_REASSEMBLED_LEN
                {
                    entry.total_len += payload.len();
                    entry.parts[frag_id as usize] = Some(payload.to_vec());
                    entry.received += 1;
                }
                if entry.received == entry.count {
                    let done = rasm.remove(&(sid, pkt_id)).unwrap();
                    let mut assembled = Vec::with_capacity(done.total_len);
                    for p in done.parts.into_iter().flatten() {
                        assembled.extend_from_slice(&p);
                    }
                    Some((assembled, done.addr))
                } else {
                    None
                }
            };

            if let Some(pkt) = complete {
                let tx_opt = demux.read().unwrap().get(&sid).cloned();
                if let Some(tx) = tx_opt {
                    let _ = tx.try_send(pkt);
                }
            }
        }
        // H4: Clear demux map when QUIC connection ends so all blocked recv_from() callers wake immediately.
        if let Ok(mut map) = demux.write() {
            map.clear();
        }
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
            let sess = self.get_or_connect().await?;
            let (mut send, mut recv) = sess
                .conn
                .open_bi()
                .await
                .context("hysteria2 open TCP stream failed")?;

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
            send.write_all(&req).await?;

            // M6: Bound TCP response header read with connect_timeout so a stalled server cannot hang.
            tokio::time::timeout(self.dial_opts.connect_timeout, async {
                let mut hdr_buf = Vec::with_capacity(64);
                let mut one = [0u8; 1];
                loop {
                    let n = recv.read(&mut one).await?.unwrap_or(0);
                    if n == 0 {
                        bail!("hysteria2 TCP response EOF");
                    }
                    hdr_buf.push(one[0]);
                    if let Some((ok, msg, used)) = try_parse_tcp_response(&hdr_buf)? {
                        if !ok {
                            bail!("hysteria2 server rejected TCP connect to {target}: {msg}");
                        }
                        let leftover = hdr_buf[used..].to_vec();
                        return Ok(Box::new(Hy2TcpStream {
                            inner: QuinnBiStream {
                                send,
                                recv,
                                leftover,
                                leftover_pos: 0,
                            },
                            _sess: sess,
                        }) as ProxyStream);
                    }
                    if hdr_buf.len() > 8192 {
                        bail!("hysteria2 TCP response header too large");
                    }
                }
            })
            .await
            .context("hysteria2 TCP response timeout")?
        })
    }

    fn dial_udp<'a>(
        &'a self,
        _target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
        Box::pin(async move {
            let sess = self.get_or_connect().await?;
            if !sess.udp_enabled {
                bail!("hysteria2 '{}' server disabled UDP relay", self.tag);
            }
            let sid = self.next_udp_sid.fetch_add(1, Ordering::Relaxed);
            let (tx, rx) = mpsc::channel(128);
            sess.udp_demux.write().unwrap().insert(sid, tx);
            Ok(Box::new(Hy2UdpStream {
                sess,
                session_id: sid,
                next_pkt_id: AtomicU16::new(1),
                rx: Mutex::new(rx),
            }) as Box<dyn PacketStream>)
        })
    }

    fn on_network_change(&self) {
        self.net_epoch.fetch_add(1, Ordering::AcqRel);
        if let Ok(mut guard) = self.conn.try_lock()
            && let Some(sess) = guard.take()
        {
            sess.conn.close(0u32.into(), b"network changed");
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
                this.leftover.clear();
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
    rx: Mutex<mpsc::Receiver<(Vec<u8>, TargetAddr)>>,
}

impl Drop for Hy2UdpStream {
    fn drop(&mut self) {
        if let Ok(mut map) = self.sess.udp_demux.write() {
            map.remove(&self.session_id);
        }
    }
}

impl PacketStream for Hy2UdpStream {
    fn send_to<'a>(
        &'a self,
        data: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            let addr_str = target.to_host_port();
            let pkt_id = self.next_pkt_id.fetch_add(1, Ordering::Relaxed);
            let max_dgram = self.sess.conn.max_datagram_size().unwrap_or(1200);
            let mut hdr_prefix = Vec::with_capacity(16 + addr_str.len());
            hdr_prefix.extend_from_slice(&self.session_id.to_be_bytes());
            hdr_prefix.extend_from_slice(&pkt_id.to_be_bytes());
            hdr_prefix.push(0);
            hdr_prefix.push(1);
            put_varint(&mut hdr_prefix, addr_str.len() as u64);
            hdr_prefix.extend_from_slice(addr_str.as_bytes());

            let max_payload = max_dgram.saturating_sub(hdr_prefix.len());
            if max_payload == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "QUIC datagram MTU too small",
                ));
            }

            if data.len() <= max_payload {
                let mut pkt = Vec::with_capacity(hdr_prefix.len() + data.len());
                pkt.extend_from_slice(&hdr_prefix);
                pkt.extend_from_slice(data);
                self.sess
                    .conn
                    .send_datagram(Bytes::from(pkt))
                    .map_err(|e| io::Error::other(e.to_string()))?;
            } else {
                let chunks: Vec<&[u8]> = data.chunks(max_payload).collect();
                if chunks.len() > 255 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "UDP datagram too large to fragment",
                    ));
                }
                let count = chunks.len() as u8;
                for (i, ch) in chunks.iter().enumerate() {
                    let mut pkt = Vec::with_capacity(hdr_prefix.len() + ch.len());
                    pkt.extend_from_slice(&hdr_prefix);
                    pkt[6] = i as u8;
                    pkt[7] = count;
                    pkt.extend_from_slice(ch);
                    self.sess
                        .conn
                        .send_datagram(Bytes::from(pkt))
                        .map_err(|e| io::Error::other(e.to_string()))?;
                }
            }
            Ok(data.len())
        })
    }

    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, TargetAddr)>> {
        Box::pin(async move {
            let mut rx = self.rx.lock().await;
            let (data, addr) = rx
                .recv()
                .await
                .ok_or_else(|| io::Error::new(io::ErrorKind::ConnectionReset, "HY2 UDP closed"))?;
            let n = data.len().min(buf.len());
            buf[..n].copy_from_slice(&data[..n]);
            Ok((n, addr))
        })
    }
}

// ---- Wire helpers: QUIC Varint, checked H3 QPACK auth, Salamander UDP obfs ----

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
    let msg = String::from_utf8_lossy(&d[o1..o2]).into_owned();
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

fn build_hy2_auth_request(auth: &str, rx_bps: u64, pad: &str) -> Vec<u8> {
    let mut section = Vec::with_capacity(256);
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

    let mut frame = Vec::with_capacity(8 + section.len());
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
    if sec.len() < 2 {
        bail!("short QPACK header section");
    }
    let mut pos = 2usize;
    let mut status: Option<u16> = None;
    let mut udp = false;
    let mut rx = 0u64;
    let mut rx_auto = false;

    while pos < sec.len() {
        let b = sec[pos];
        if b & 0x80 != 0 {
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
                67 => status = Some(400),
                68 => status = Some(403),
                71 => status = Some(500),
                _ => {}
            }
        } else if b & 0x40 != 0 {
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
            if name == ":status" {
                if let Ok(code) = val.parse::<u16>() {
                    status = Some(code);
                }
            } else if name == "hysteria-udp" {
                udp = go_parse_bool(&val);
            } else if name == "hysteria-cc-rx" {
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
    const SYMS: &[(u8, u32, u8)] = &[
        (b'0', 0x0, 5),
        (b'1', 0x1, 5),
        (b'2', 0x2, 5),
        (b'a', 0x3, 5),
        (b'c', 0x4, 5),
        (b'e', 0x5, 5),
        (b'i', 0x6, 5),
        (b'o', 0x7, 5),
        (b's', 0x8, 5),
        (b't', 0x9, 5),
        (b' ', 0x14, 6),
        (b'%', 0x15, 6),
        (b'-', 0x16, 6),
        (b'.', 0x17, 6),
        (b'/', 0x18, 6),
        (b'3', 0x19, 6),
        (b'4', 0x1a, 6),
        (b'5', 0x1b, 6),
        (b'6', 0x1c, 6),
        (b'7', 0x1d, 6),
        (b'8', 0x1e, 6),
        (b'9', 0x1f, 6),
        (b'=', 0x20, 6),
        (b'A', 0x21, 6),
        (b'_', 0x22, 6),
        (b'b', 0x23, 6),
        (b'd', 0x24, 6),
        (b'f', 0x25, 6),
        (b'g', 0x26, 6),
        (b'h', 0x27, 6),
        (b'l', 0x28, 6),
        (b'm', 0x29, 6),
        (b'n', 0x2a, 6),
        (b'p', 0x2b, 6),
        (b'r', 0x2c, 6),
        (b'u', 0x2d, 6),
        (b':', 0x5c, 7),
        (b'B', 0x5d, 7),
        (b'C', 0x5e, 7),
        (b'D', 0x5f, 7),
        (b'E', 0x60, 7),
        (b'F', 0x61, 7),
        (b'G', 0x62, 7),
        (b'H', 0x63, 7),
        (b'I', 0x64, 7),
        (b'J', 0x65, 7),
        (b'K', 0x66, 7),
        (b'L', 0x67, 7),
        (b'M', 0x68, 7),
        (b'N', 0x69, 7),
        (b'O', 0x6a, 7),
        (b'P', 0x6b, 7),
        (b'Q', 0x6c, 7),
        (b'R', 0x6d, 7),
        (b'S', 0x6e, 7),
        (b'T', 0x6f, 7),
        (b'U', 0x70, 7),
        (b'V', 0x71, 7),
        (b'W', 0x72, 7),
        (b'Y', 0x73, 7),
        (b'j', 0x74, 7),
        (b'k', 0x75, 7),
        (b'q', 0x76, 7),
        (b'v', 0x77, 7),
        (b'w', 0x78, 7),
        (b'x', 0x79, 7),
        (b'y', 0x7a, 7),
        (b'z', 0x7b, 7),
        (b'&', 0xf8, 8),
        (b'*', 0xf9, 8),
        (b',', 0xfa, 8),
        (b';', 0xfb, 8),
        (b'X', 0xfc, 8),
        (b'Z', 0xfd, 8),
    ];
    let mut out = Vec::with_capacity(src.len() * 2);
    let mut acc = 0u64;
    let mut bits = 0u8;
    for &byte in src {
        acc = (acc << 8) | (byte as u64);
        bits += 8;
        while bits >= 5 {
            let mut matched = false;
            for &(ch, code, len) in SYMS {
                if bits >= len && ((acc >> (bits - len)) & ((1u64 << len) - 1)) == code as u64 {
                    out.push(ch);
                    bits -= len;
                    acc &= (1u64 << bits) - 1;
                    matched = true;
                    break;
                }
            }
            if !matched {
                if bits >= 8 {
                    return Some(String::from_utf8_lossy(&out).into_owned());
                }
                break;
            }
        }
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

// ---- Salamander UDP obfuscation socket wrapper for quinn ----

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

    #[tokio::test]
    async fn quic_socket_is_connected_to_the_server() {
        let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let sa = server.local_addr().unwrap();
        let sock = open_quic_socket(sa, &DialOptions::default()).unwrap();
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

    fn build(v: serde_json::Value) -> Result<Hysteria2Outbound> {
        let cfg: OutboundConfig = serde_json::from_value(v).unwrap();
        Hysteria2Outbound::from_config(&cfg, DialOptions::default())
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
        let e = build(serde_json::json!({"type": "hysteria2", "tag": "h", "server": "a.test", "server_ports": "443"})).err().unwrap();
        assert_eq!(e.to_string(), "bad port range: 443");
        assert!(build(serde_json::json!({"type": "hysteria2", "tag": "h", "server": "a.test", "server_ports": ["1:2"], "hop_interval": "ten"})).is_err());
    }

    #[test]
    fn hop_interval_limits_are_checked_at_dial_not_at_build() {
        assert!(build(serde_json::json!({"type": "hysteria2", "tag": "h", "server": "a.test", "server_ports": ["1:2"], "hop_interval": "1s"})).is_ok());
    }

    #[test]
    fn obfs_errors_fail_the_outbound() {
        let with = |obfs: serde_json::Value| {
            build(
                serde_json::json!({"type": "hysteria2", "tag": "h", "server": "a.test", "server_port": 443, "obfs": obfs}),
            )
        };
        let err = with(serde_json::json!({"type": "salamander"}))
            .err()
            .unwrap();
        assert_eq!(err.to_string(), "missing obfs password");
        let ob =
            with(serde_json::json!({"type": "gecko", "password": "x", "max_packet_size": 1000}))
                .unwrap();
        assert!(ob.obfs.is_some());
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

    struct Flight {
        dcid: usize,
        scid: usize,
        hello: Vec<u8>,
        packets: Vec<(usize, awgm_desync::parser::QuicInitialDecrypted)>,
    }

    async fn first_initial(extra: serde_json::Value) -> Flight {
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
        let mut packets = Vec::new();
        loop {
            let (n, _) = tokio::time::timeout(Duration::from_secs(5), server.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            let d = awgm_desync::parser::decrypt_quic_initial(&buf[..n]).unwrap();
            let done = reasm.add_decrypted_initial(&d).unwrap();
            packets.push((n, d));
            if done {
                break;
            }
        }
        dial.abort();
        Flight {
            dcid: packets[0].1.header.dcid.len(),
            scid: packets[0].1.header.scid.len(),
            hello: reasm.handshake_bytes().unwrap().to_vec(),
            packets,
        }
    }

    fn covered(d: &awgm_desync::parser::QuicInitialDecrypted) -> Vec<(usize, usize)> {
        let mut r: Vec<(usize, usize)> = d
            .crypto_frames
            .iter()
            .map(|c| (c.offset, c.offset + c.data.len()))
            .collect();
        r.sort();
        let mut out: Vec<(usize, usize)> = Vec::new();
        for (a, b) in r {
            match out.last_mut() {
                Some(last) if last.1 == a => last.1 = b,
                _ => out.push((a, b)),
            }
        }
        out
    }

    fn in_order(d: &awgm_desync::parser::QuicInitialDecrypted) -> bool {
        d.crypto_frames
            .windows(2)
            .all(|w| w[0].offset < w[1].offset)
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
        let f = first_initial(serde_json::json!({})).await;
        assert_eq!(f.dcid, 8);
        assert_eq!(f.scid, 0);
        let exts = hello_exts(&f.hello);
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
    async fn the_parrot_lays_out_initials_like_chrome() {
        let f = first_initial(serde_json::json!({})).await;
        let total = f.hello.len();
        assert_eq!(f.packets.len(), 2);
        assert!(f.packets.iter().all(|(n, _)| *n == 1250));
        let pns: Vec<u64> = f.packets.iter().map(|(_, d)| d.packet_number).collect();
        assert_eq!(pns, [1, 2]);
        let first = covered(&f.packets[0].1);
        assert_eq!(first.len(), 2);
        assert_eq!(first[0].0, 0);
        assert!((55..87).contains(&first[0].1));
        assert_eq!(first[1].1, total);
        assert_eq!(covered(&f.packets[1].1), [(first[0].1, first[1].0)]);
        for (_, d) in &f.packets {
            assert!(d.crypto_frames.len() >= 3);
            assert!(d.other_frames.iter().filter(|b| **b == 0x01).count() >= 2);
            assert!(d.other_frames.iter().all(|b| *b == 0x01));
        }
        assert!(f.packets.iter().any(|(_, d)| !in_order(d)));
    }

    fn packets(d: &[u8]) -> Vec<(u8, &[u8])> {
        let mut out = Vec::new();
        let mut i = 0;
        while i < d.len() {
            if d[i] & 0x80 == 0 {
                out.push((4, &d[i..]));
                break;
            }
            let start = i;
            let t = (d[i] >> 4) & 3;
            i += 5;
            i += 1 + d[i] as usize;
            i += 1 + d[i] as usize;
            if t == 0 {
                let (tl, n) = awgm_desync::parser::read_varint(d, i).unwrap();
                i += n + tl as usize;
            }
            let (ln, n) = awgm_desync::parser::read_varint(d, i).unwrap();
            i += n + ln as usize;
            out.push((t, &d[start..i]));
        }
        out
    }

    fn packet_kinds(d: &[u8]) -> Vec<u8> {
        packets(d).into_iter().map(|(t, _)| t).collect()
    }

    async fn handshake_flight(extra: serde_json::Value, split: bool) -> Vec<(usize, Vec<u8>)> {
        use p256::pkcs8::EncodePrivateKey;
        let key = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let cert = awgm_crypto::tls::generate_self_signed_p256_cert(&key).unwrap();
        let pkcs8 = key.to_pkcs8_der().unwrap().as_bytes().to_vec();
        let mut tls =
            rustls::ServerConfig::builder_with_provider(awgm_crypto::tls::crypto_provider())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert],
                    rustls::pki_types::PrivateKeyDer::Pkcs8(pkcs8.into()),
                )
                .unwrap();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let qcfg = quinn_proto::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
        let server = quinn::Endpoint::new(
            new_pure_endpoint_config().unwrap(),
            Some(quinn::ServerConfig::with_crypto(Arc::new(qcfg))),
            std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
            Arc::new(quinn::TokioRuntime),
        )
        .unwrap();
        let relay = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let up = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        up.connect(server.local_addr().unwrap()).await.unwrap();
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (r, l) = (relay.clone(), log.clone());
        let pump = tokio::spawn(async move {
            let (mut a, mut b) = (vec![0u8; 2048], vec![0u8; 2048]);
            let mut client = None;
            loop {
                tokio::select! {
                    Ok((n, from)) = r.recv_from(&mut a) => {
                        client = Some(from);
                        l.lock().unwrap().push((n, packet_kinds(&a[..n])));
                        let _ = up.send(&a[..n]).await;
                    }
                    Ok(n) = up.recv(&mut b) => {
                        if let Some(c) = client {
                            let ps = packets(&b[..n]);
                            if split && ps.len() > 1 && ps[0].0 == 0 {
                                let at = ps.iter().take_while(|(t, _)| *t == 0).map(|(_, p)| p.len()).sum();
                                let _ = r.send_to(&b[..at], c).await;
                                tokio::time::sleep(Duration::from_millis(20)).await;
                                let _ = r.send_to(&b[at..n], c).await;
                            } else {
                                let _ = r.send_to(&b[..n], c).await;
                            }
                        }
                    }
                }
            }
        });
        let mut v = serde_json::json!({"type": "hysteria2", "tag": "h", "server": "127.0.0.1",
            "server_port": relay.local_addr().unwrap().port(), "password": "x",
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
        let incoming = tokio::time::timeout(Duration::from_secs(5), server.accept())
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), incoming)
            .await
            .unwrap()
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        dial.abort();
        pump.abort();
        let all = log.lock().unwrap().clone();
        all.into_iter()
            .take_while(|(_, k)| !k.contains(&4))
            .collect()
    }

    #[tokio::test]
    async fn the_parrot_handshake_sends_one_packet_per_datagram_and_its_ack_apart() {
        let flight = handshake_flight(serde_json::json!({}), false).await;
        assert!(flight.iter().all(|(_, k)| k.len() == 1));
        assert!(
            flight
                .iter()
                .filter(|(_, k)| k[0] == 0)
                .all(|(n, _)| *n == 1250)
        );
        let hs: Vec<usize> = flight
            .iter()
            .filter(|(_, k)| k[0] == 2)
            .map(|(n, _)| *n)
            .collect();
        assert_eq!(hs.len(), 2);
        assert!(hs[0] < hs[1]);
    }

    #[tokio::test]
    async fn the_parrot_handshake_survives_a_server_that_sends_initial_and_handshake_apart() {
        let flight = handshake_flight(serde_json::json!({}), true).await;
        assert!(flight.iter().all(|(_, k)| k.len() == 1));
        assert!(
            flight
                .iter()
                .filter(|(_, k)| k[0] == 0)
                .all(|(n, _)| *n == 1250)
        );
    }

    #[tokio::test]
    async fn without_the_parrot_the_client_coalesces_its_handshake() {
        let flight =
            handshake_flight(serde_json::json!({"disable_chrome_parrot": true}), false).await;
        assert!(flight.iter().any(|(_, k)| k.len() > 1));
    }

    #[tokio::test]
    async fn disable_chrome_parrot_keeps_the_plain_quic_flight() {
        let f = first_initial(serde_json::json!({"disable_chrome_parrot": true})).await;
        assert!(f.scid > 0);
        assert_eq!(f.packets[0].1.packet_number, 0);
        assert!(f.packets.iter().all(|(_, d)| d.crypto_frames.len() == 1));
        assert_eq!(covered(&f.packets[0].1)[0].0, 0);
        let exts = hello_exts(&f.hello);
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
}
