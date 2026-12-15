use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU16, AtomicU32, AtomicUsize, Ordering};
#[cfg(not(target_os = "linux"))]
use std::sync::Mutex as StdMutex;
use std::sync::{Arc, RwLock};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};
use bytes::Bytes;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{
    AsyncUdpSocket, Connection, Endpoint, RecvStream, SendStream, TransportConfig, UdpPoller,
};
#[cfg(target_os = "linux")]
use std::os::unix::io::AsRawFd;
#[cfg(target_os = "linux")]
use tokio::io::Interest;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Mutex, mpsc};

use awgm_crypto::quic_crypto::new_pure_endpoint_config;
use awgm_crypto::random_bytes;
use awgm_crypto::utls::UtlsClientConfig;
use awgm_proto::config::OutboundConfig;
use awgm_proto::{BoxFuture, Outbound, PacketStream, ProxyStream, TargetAddr};

use crate::direct::{DialOptions, bind_udp_with_opts, resolve_target_with_opts, tune_udp_sockbuf};
use crate::transport::{
    ResolvedQuicCrypto, build_outbound_quic_crypto, connect_quic_with_ech_retry,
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
const HY2_UDP_MAX_QUEUED_BYTES: usize = 256 * 1024;
#[cfg(target_pointer_width = "64")]
const MAX_HY2_UDP_SESSIONS: usize = 1024;
#[cfg(not(target_pointer_width = "64"))]
const MAX_HY2_UDP_SESSIONS: usize = 128;

struct Hy2UdpRxPkt {
    data: Bytes,
    addr: TargetAddr,
    reserved: usize,
    queued: Arc<AtomicUsize>,
}

impl Drop for Hy2UdpRxPkt {
    fn drop(&mut self) {
        if self.reserved > 0 {
            self.queued.fetch_sub(self.reserved, Ordering::AcqRel);
        }
    }
}

fn try_reserve_udp_bytes(queued: &AtomicUsize, len: usize) -> bool {
    let mut cur = queued.load(Ordering::Relaxed);
    loop {
        let Some(next) = cur.checked_add(len) else {
            return false;
        };
        if next > HY2_UDP_MAX_QUEUED_BYTES {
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
}

type UdpDemuxMap = Arc<RwLock<Hy2UdpDemux>>;

pub struct Hysteria2Outbound {
    tag: String,
    server: TargetAddr,
    sni: String,
    password: String,
    quic_crypto: ResolvedQuicCrypto,
    dynamic_ech: Option<(UtlsClientConfig, String)>,
    down_bps: u64,
    salamander_psk: Option<Vec<u8>>,
    dial_opts: DialOptions,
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
        self.conn.close(0u32.into(), b"");
        self.demux_task.abort();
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
        let port = cfg
            .server_port
            .filter(|&p| p != 0)
            .ok_or_else(|| anyhow::anyhow!("hysteria2 '{}' missing server_port", cfg.tag))?;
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
        let (quic_crypto, dynamic_ech) =
            build_outbound_quic_crypto(cfg.tls.as_ref(), &sni, &["h3".to_string()], None, None)?;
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
                    Some(o.password.as_bytes().to_vec())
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
            conn: Mutex::new(None),
            next_udp_sid: AtomicU32::new(1),
            net_epoch: AtomicU32::new(0),
        })
    }

    async fn evict_session(&self, dead: &Arc<Hy2Session>) {
        dead.conn.close(0u32.into(), b"evict");
        let mut guard = self.conn.lock().await;
        if guard.as_ref().is_some_and(|s| Arc::ptr_eq(s, dead)) {
            *guard = None;
        }
    }

    async fn get_or_connect(&self) -> Result<(Arc<Hy2Session>, bool)> {
        let dial_epoch = self.net_epoch.load(Ordering::Acquire);
        {
            let mut guard = self.conn.lock().await;
            if let Some(sess) = guard.as_ref() {
                if sess.epoch == dial_epoch && sess.conn.close_reason().is_none() {
                    return Ok((Arc::clone(sess), true));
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
                return Ok((Arc::clone(sess), true));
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
        Ok((sess, false))
    }

    async fn connect_fresh_addrs(
        &self,
        addrs: &[SocketAddr],
        quic_crypto: ResolvedQuicCrypto,
        epoch: u32,
    ) -> Result<Hy2Session> {
        #[cfg(target_pointer_width = "64")]
        const HY2_STREAM_RECV_WINDOW: u32 = 1024 * 1024;
        #[cfg(not(target_pointer_width = "64"))]
        const HY2_STREAM_RECV_WINDOW: u32 = 512 * 1024;

        #[cfg(target_pointer_width = "64")]
        const HY2_CONN_RECV_WINDOW: u32 = 4 * 1024 * 1024;
        #[cfg(not(target_pointer_width = "64"))]
        const HY2_CONN_RECV_WINDOW: u32 = 2 * 1024 * 1024;

        #[cfg(target_pointer_width = "64")]
        const HY2_SEND_WINDOW: u64 = 4 * 1024 * 1024;
        #[cfg(not(target_pointer_width = "64"))]
        const HY2_SEND_WINDOW: u64 = 2 * 1024 * 1024;

        #[cfg(target_pointer_width = "64")]
        const HY2_DGRAM_BUF: usize = 2 * 1024 * 1024;
        #[cfg(not(target_pointer_width = "64"))]
        const HY2_DGRAM_BUF: usize = 512 * 1024;

        let mut transport = TransportConfig::default();
        transport.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
        transport.max_idle_timeout(Some(Duration::from_secs(30).try_into()?));
        transport.keep_alive_interval(Some(Duration::from_secs(10)));
        transport.max_concurrent_bidi_streams(0u32.into());
        transport.max_concurrent_uni_streams(4u32.into());
        transport.stream_receive_window(HY2_STREAM_RECV_WINDOW.into());
        transport.receive_window(HY2_CONN_RECV_WINDOW.into());
        transport.send_window(HY2_SEND_WINDOW);
        transport.datagram_receive_buffer_size(Some(HY2_DGRAM_BUF));
        transport.datagram_send_buffer_size(HY2_DGRAM_BUF);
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
                let tokio_udp = bind_udp_with_opts(server_sa.is_ipv6(), &self.dial_opts)?;
                let std_udp = tokio_udp.into_std()?;
                tune_udp_sockbuf(&std_udp);
                let ep_cfg = new_pure_endpoint_config()?;
                let endpoint = if let Some(psk) = &self.salamander_psk {
                    let obfs_sock = SalamanderUdpSocket::new(std_udp, psk.clone())?;
                    Endpoint::new_with_abstract_socket(
                        ep_cfg,
                        None,
                        Arc::new(obfs_sock),
                        Arc::new(quinn::TokioRuntime),
                    )?
                } else {
                    Endpoint::new(ep_cfg, None, std_udp, Arc::new(quinn::TokioRuntime))?
                };
                let conn = connect_quic_with_ech_retry(
                    &endpoint,
                    &quic_crypto,
                    Arc::clone(&transport),
                    server_sa,
                    &self.sni,
                    step_timeout,
                    &label,
                )
                .await?;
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
        let (status, udp_enabled) = parse_hy2_auth_response(&resp_bytes)?;
        if status != HY2_AUTH_OK_STATUS {
            bail!(
                "hysteria2 '{}' auth rejected with HTTP/3 status {status}",
                self.tag
            );
        }

        // H6 + M3: Single per-session UDP datagram demux + fragment reassembly task
        let udp_demux: UdpDemuxMap = Arc::new(RwLock::new(Hy2UdpDemux {
            closed: false,
            sessions: HashMap::new(),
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
            let session_tx = {
                demux
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .sessions
                    .get(&sid)
                    .cloned()
            };
            let Some(session_tx) = session_tx else {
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
                if !rasm.contains_key(&(sid, pkt_id)) && rasm.len() >= MAX_RASM_ENTRIES {
                    rasm.retain(|_, e| {
                        now.saturating_duration_since(e.created) < Duration::from_secs(5)
                    });
                    if rasm.len() >= MAX_RASM_ENTRIES
                        && let Some(oldest_key) =
                            rasm.iter().min_by_key(|(_, e)| e.created).map(|(k, _)| *k)
                    {
                        rasm.remove(&oldest_key);
                    }
                }
                let entry = rasm.entry((sid, pkt_id)).or_insert_with(|| RasmEntry {
                    created: now,
                    count: frag_count,
                    received: 0,
                    total_len: 0,
                    addr: target.clone(),
                    parts: vec![None; frag_count as usize],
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
                if dlen == 0 || try_reserve_udp_bytes(&session_tx.queued_bytes, dlen) {
                    let pkt = Hy2UdpRxPkt {
                        data,
                        addr,
                        reserved: dlen,
                        queued: Arc::clone(&session_tx.queued_bytes),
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
                            guard.sessions.retain(|_, s| !s.tx.is_closed());
                        }
                        if guard.sessions.len() >= MAX_HY2_UDP_SESSIONS {
                            Hy2UdpReg::LimitReached
                        } else {
                            guard.sessions.insert(sid, session_tx);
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

fn parse_hy2_auth_response(data: &[u8]) -> Result<(u16, bool)> {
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

fn decode_qpack_auth_headers(sec: &[u8]) -> Result<(u16, bool)> {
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
                udp = val.trim().eq_ignore_ascii_case("true");
            }
        } else {
            bail!("unsupported QPACK line prefix {b:#04x}");
        }
    }

    let code = status.ok_or_else(|| anyhow::anyhow!("Hysteria2 auth response missing :status"))?;
    Ok((code, udp))
}

fn hpack_huff_decode(src: &[u8]) -> Option<String> {
    crate::naive::hpack_huff_decode_ascii(src)
}

// ---- Salamander UDP obfuscation socket wrapper for quinn ----

thread_local! {
    /// Batched 8-byte Salamander salt pool (64 salts per OS `getrandom` call).
    static SALAMANDER_SALT_POOL: std::cell::RefCell<([u8; 512], usize)> =
        const { std::cell::RefCell::new(([0u8; 512], 512)) };
    /// Thread-local TX obfuscation scratch buffer (avoids mutex contention & per-packet alloc).
    static SALAMANDER_TX_BUF: std::cell::RefCell<Vec<u8>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

#[inline]
fn next_salamander_salt() -> io::Result<[u8; 8]> {
    SALAMANDER_SALT_POOL.with(|cell| {
        let mut guard = cell.borrow_mut();
        if guard.1 + 8 > guard.0.len() {
            random_bytes(&mut guard.0).map_err(|e| io::Error::other(e.to_string()))?;
            guard.1 = 0;
        }
        let mut salt = [0u8; 8];
        salt.copy_from_slice(&guard.0[guard.1..guard.1 + 8]);
        guard.1 += 8;
        Ok(salt)
    })
}

/// Endian-agnostic word-at-a-time XOR of `src` with repeating 32-byte `key` into `dst`
/// (`dst.len() == src.len()`). Eliminates per-byte `% 32` modulo & bounds checks on MIPS/ARM64.
#[inline]
fn salamander_xor_into(src: &[u8], key: &[u8; 32], dst: &mut [u8]) {
    debug_assert_eq!(src.len(), dst.len());
    let k0 = u64::from_ne_bytes(key[0..8].try_into().unwrap());
    let k1 = u64::from_ne_bytes(key[8..16].try_into().unwrap());
    let k2 = u64::from_ne_bytes(key[16..24].try_into().unwrap());
    let k3 = u64::from_ne_bytes(key[24..32].try_into().unwrap());

    let (s_chunks, s_rem) = src.as_chunks::<32>();
    let (d_chunks, d_rem) = dst.as_chunks_mut::<32>();
    for (sc, dc) in s_chunks.iter().zip(d_chunks.iter_mut()) {
        let w0 = u64::from_ne_bytes(sc[0..8].try_into().unwrap()) ^ k0;
        let w1 = u64::from_ne_bytes(sc[8..16].try_into().unwrap()) ^ k1;
        let w2 = u64::from_ne_bytes(sc[16..24].try_into().unwrap()) ^ k2;
        let w3 = u64::from_ne_bytes(sc[24..32].try_into().unwrap()) ^ k3;
        dc[0..8].copy_from_slice(&w0.to_ne_bytes());
        dc[8..16].copy_from_slice(&w1.to_ne_bytes());
        dc[16..24].copy_from_slice(&w2.to_ne_bytes());
        dc[24..32].copy_from_slice(&w3.to_ne_bytes());
    }
    let mut off = 0usize;
    let kw = [k0, k1, k2, k3];
    let mut wi = 0usize;
    while off + 8 <= s_rem.len() {
        let w = u64::from_ne_bytes(s_rem[off..off + 8].try_into().unwrap()) ^ kw[wi];
        d_rem[off..off + 8].copy_from_slice(&w.to_ne_bytes());
        off += 8;
        wi += 1;
    }
    for i in off..s_rem.len() {
        d_rem[i] = s_rem[i] ^ key[i];
    }
}

/// In-place word-at-a-time XOR of `buf` with repeating 32-byte `key` (zero-copy RX path).
#[cfg(target_os = "linux")]
#[inline]
fn salamander_xor_in_place(buf: &mut [u8], key: &[u8; 32]) {
    let k0 = u64::from_ne_bytes(key[0..8].try_into().unwrap());
    let k1 = u64::from_ne_bytes(key[8..16].try_into().unwrap());
    let k2 = u64::from_ne_bytes(key[16..24].try_into().unwrap());
    let k3 = u64::from_ne_bytes(key[24..32].try_into().unwrap());

    let (chunks, rem) = buf.as_chunks_mut::<32>();
    for c in chunks {
        let w0 = u64::from_ne_bytes(c[0..8].try_into().unwrap()) ^ k0;
        let w1 = u64::from_ne_bytes(c[8..16].try_into().unwrap()) ^ k1;
        let w2 = u64::from_ne_bytes(c[16..24].try_into().unwrap()) ^ k2;
        let w3 = u64::from_ne_bytes(c[24..32].try_into().unwrap()) ^ k3;
        c[0..8].copy_from_slice(&w0.to_ne_bytes());
        c[8..16].copy_from_slice(&w1.to_ne_bytes());
        c[16..24].copy_from_slice(&w2.to_ne_bytes());
        c[24..32].copy_from_slice(&w3.to_ne_bytes());
    }
    let kw = [k0, k1, k2, k3];
    let mut off = 0usize;
    let mut wi = 0usize;
    while off + 8 <= rem.len() {
        let w = u64::from_ne_bytes(rem[off..off + 8].try_into().unwrap()) ^ kw[wi];
        rem[off..off + 8].copy_from_slice(&w.to_ne_bytes());
        off += 8;
        wi += 1;
    }
    for i in off..rem.len() {
        rem[i] ^= key[i];
    }
}

#[cfg(target_os = "linux")]
const SALAMANDER_RECVMMSG_BATCH: usize = 32;

#[cfg(target_os = "linux")]
struct SalamanderRxScratch {
    salts: [[u8; 8]; SALAMANDER_RECVMMSG_BATCH],
    addrs: [libc::sockaddr_storage; SALAMANDER_RECVMMSG_BATCH],
    iovs: [[libc::iovec; 2]; SALAMANDER_RECVMMSG_BATCH],
    hdrs: [libc::mmsghdr; SALAMANDER_RECVMMSG_BATCH],
}

#[cfg(target_os = "linux")]
impl SalamanderRxScratch {
    fn new_boxed() -> Box<Self> {
        Box::new(unsafe { std::mem::zeroed() })
    }
}

#[cfg(target_os = "linux")]
thread_local! {
    /// Reusable per-thread `recvmmsg` control arrays (avoids zeroing ~7.5 KiB on stack per poll).
    static SALAMANDER_RX_SCRATCH: std::cell::RefCell<Option<Box<SalamanderRxScratch>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(target_os = "linux")]
#[inline]
fn sockaddr_storage_to_socket_addr(
    ss: &libc::sockaddr_storage,
    namelen: libc::socklen_t,
) -> Option<SocketAddr> {
    let namelen = namelen as usize;
    if namelen < std::mem::size_of::<libc::sa_family_t>() {
        return None;
    }
    match ss.ss_family as libc::c_int {
        libc::AF_INET => {
            if namelen < std::mem::size_of::<libc::sockaddr_in>() {
                return None;
            }
            let sin: libc::sockaddr_in =
                unsafe { std::ptr::read_unaligned(ss as *const _ as *const libc::sockaddr_in) };
            let ip = std::net::Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            let port = u16::from_be(sin.sin_port);
            Some(SocketAddr::from((ip, port)))
        }
        libc::AF_INET6 => {
            if namelen < std::mem::size_of::<libc::sockaddr_in6>() {
                return None;
            }
            let sin6: libc::sockaddr_in6 =
                unsafe { std::ptr::read_unaligned(ss as *const _ as *const libc::sockaddr_in6) };
            let ip = std::net::Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            let port = u16::from_be(sin6.sin6_port);
            let flowinfo = u32::from_be(sin6.sin6_flowinfo);
            let scope_id = sin6.sin6_scope_id;
            Some(SocketAddr::V6(std::net::SocketAddrV6::new(
                ip, port, flowinfo, scope_id,
            )))
        }
        _ => None,
    }
}

struct SalamanderUdpSocket {
    inner: Arc<tokio::net::UdpSocket>,
    /// Pre-absorbed `Blake2b(psk)` state cloned per packet (avoids re-hashing PSK every datagram).
    psk_hasher: Blake2b<U32>,
    #[cfg(not(target_os = "linux"))]
    rx_scratch: StdMutex<Vec<u8>>,
}

impl fmt::Debug for SalamanderUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SalamanderUdpSocket").finish()
    }
}

impl SalamanderUdpSocket {
    fn new(std_sock: std::net::UdpSocket, psk: Vec<u8>) -> Result<Self> {
        std_sock.set_nonblocking(true)?;
        let mut psk_hasher = Blake2b::<U32>::new();
        psk_hasher.update(&psk);
        Ok(Self {
            inner: Arc::new(tokio::net::UdpSocket::from_std(std_sock)?),
            psk_hasher,
            #[cfg(not(target_os = "linux"))]
            rx_scratch: StdMutex::new(vec![0u8; 65_535]),
        })
    }

    #[inline]
    fn key_for_salt(&self, salt: &[u8]) -> [u8; 32] {
        let mut h = self.psk_hasher.clone();
        h.update(salt);
        h.finalize().into()
    }
}

struct SalamanderPoller {
    sock: Arc<tokio::net::UdpSocket>,
}

impl fmt::Debug for SalamanderPoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SalamanderPoller").finish()
    }
}

impl UdpPoller for SalamanderPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.sock.poll_send_ready(cx)
    }
}

impl AsyncUdpSocket for SalamanderUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(SalamanderPoller {
            sock: Arc::clone(&self.inner),
        })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let salt = next_salamander_salt()?;
        let key = self.key_for_salt(&salt);
        let total = 8 + transmit.contents.len();
        SALAMANDER_TX_BUF.with(|cell| {
            let mut obfs = cell.borrow_mut();
            if obfs.len() < total {
                obfs.resize(total, 0);
            }
            obfs[..8].copy_from_slice(&salt);
            salamander_xor_into(transmit.contents, &key, &mut obfs[8..total]);
            self.inner
                .try_send_to(&obfs[..total], transmit.destination)?;
            Ok(())
        })
    }

    #[cfg(target_os = "linux")]
    fn poll_recv(
        &self,
        cx: &mut TaskContext<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let max_batch = bufs.len().min(meta.len()).min(SALAMANDER_RECVMMSG_BATCH);
        if max_batch == 0 {
            return Poll::Ready(Ok(0));
        }
        let max_runt_rounds = 4usize;
        for _ in 0..max_runt_rounds {
            match self.inner.poll_recv_ready(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }

            let fd = self.inner.as_raw_fd();
            let recv_outcome = SALAMANDER_RX_SCRATCH.with(|cell| {
                let mut guard = cell.borrow_mut();
                let scratch = guard.get_or_insert_with(SalamanderRxScratch::new_boxed);
                let s: &mut SalamanderRxScratch = scratch;
                // Pass 1: populate iovecs with disjoint element borrows (Stacked Borrows safe).
                for ((iov, salt), buf) in s.iovs[..max_batch]
                    .iter_mut()
                    .zip(s.salts[..max_batch].iter_mut())
                    .zip(bufs[..max_batch].iter_mut())
                {
                    iov[0] = libc::iovec {
                        iov_base: salt.as_mut_ptr().cast::<libc::c_void>(),
                        iov_len: 8,
                    };
                    iov[1] = libc::iovec {
                        iov_base: buf.as_mut_ptr().cast::<libc::c_void>(),
                        iov_len: buf.len(),
                    };
                }
                // Pass 2: derive base raw pointers once so later slots never invalidate earlier provenance.
                let addrs_ptr = s.addrs.as_mut_ptr();
                let iovs_ptr = s.iovs.as_mut_ptr();
                for (i, hdr) in s.hdrs[..max_batch].iter_mut().enumerate() {
                    hdr.msg_hdr.msg_name = unsafe { addrs_ptr.add(i) }.cast::<libc::c_void>();
                    hdr.msg_hdr.msg_namelen =
                        std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
                    hdr.msg_hdr.msg_iov = unsafe { iovs_ptr.add(i) }.cast::<libc::iovec>();
                    hdr.msg_hdr.msg_iovlen = 2;
                    hdr.msg_hdr.msg_control = std::ptr::null_mut();
                    hdr.msg_hdr.msg_controllen = 0;
                    hdr.msg_hdr.msg_flags = 0;
                    hdr.msg_len = 0;
                }

                let recv_res = self.inner.try_io(Interest::READABLE, || loop {
                    let n = unsafe {
                        libc::recvmmsg(
                            fd,
                            s.hdrs.as_mut_ptr(),
                            max_batch as libc::c_uint,
                            libc::MSG_DONTWAIT as _,
                            std::ptr::null_mut(),
                        )
                    };
                    if n >= 0 {
                        return Ok((n as usize).min(max_batch));
                    }
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                });

                match recv_res {
                    Err(e) => Err(e),
                    Ok(0) => Ok(0usize),
                    Ok(n_msgs) => {
                        let mut out_idx = 0usize;
                        for i in 0..n_msgs {
                            let raw_len = s.hdrs[i].msg_len as usize;
                            if (s.hdrs[i].msg_hdr.msg_flags & libc::MSG_TRUNC) != 0 || raw_len < 9 {
                                continue;
                            }
                            let Some(addr) = sockaddr_storage_to_socket_addr(
                                &s.addrs[i],
                                s.hdrs[i].msg_hdr.msg_namelen,
                            ) else {
                                continue;
                            };
                            let plain_len = (raw_len - 8).min(bufs[i].len());
                            if plain_len == 0 {
                                continue;
                            }
                            let key = self.key_for_salt(&s.salts[i]);
                            if out_idx == i {
                                salamander_xor_in_place(&mut bufs[i][..plain_len], &key);
                            } else {
                                let (left, right) = bufs.split_at_mut(i);
                                if plain_len > left[out_idx].len() {
                                    continue;
                                }
                                salamander_xor_into(
                                    &right[0][..plain_len],
                                    &key,
                                    &mut left[out_idx][..plain_len],
                                );
                            }
                            meta[out_idx] = RecvMeta {
                                addr,
                                len: plain_len,
                                stride: plain_len,
                                ecn: None,
                                dst_ip: None,
                            };
                            out_idx += 1;
                        }
                        Ok(out_idx)
                    }
                }
            });

            match recv_outcome {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Poll::Ready(Err(e)),
                Ok(0) => continue,
                Ok(out_idx) => return Poll::Ready(Ok(out_idx)),
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    #[cfg(not(target_os = "linux"))]
    fn poll_recv(
        &self,
        cx: &mut TaskContext<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let max_batch = bufs.len().min(meta.len());
        if max_batch == 0 {
            return Poll::Ready(Ok(0));
        }
        let mut raw = self.rx_scratch.lock().unwrap_or_else(|e| e.into_inner());
        let max_attempts = max_batch.saturating_mul(2).max(16);
        let mut runt_drops = 0usize;
        let mut count = loop {
            let mut rbuf = ReadBuf::new(&mut raw);
            match self.inner.poll_recv_from(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(addr)) => {
                    let filled = rbuf.filled();
                    if filled.len() < 9 {
                        runt_drops += 1;
                        if runt_drops >= max_attempts {
                            cx.waker().wake_by_ref();
                            return Poll::Pending;
                        }
                        continue;
                    }
                    let key = self.key_for_salt(&filled[..8]);
                    let plain_len = (filled.len() - 8).min(bufs[0].len());
                    salamander_xor_into(&filled[8..8 + plain_len], &key, &mut bufs[0][..plain_len]);
                    meta[0] = RecvMeta {
                        addr,
                        len: plain_len,
                        stride: plain_len,
                        ecn: None,
                        dst_ip: None,
                    };
                    break 1usize;
                }
            }
        };
        let mut attempts = 0usize;
        while count < max_batch && attempts < max_attempts {
            attempts += 1;
            match self.inner.try_recv_from(&mut raw) {
                Ok((n, addr)) => {
                    if n < 9 {
                        continue;
                    }
                    let key = self.key_for_salt(&raw[..8]);
                    let plain_len = (n - 8).min(bufs[count].len());
                    salamander_xor_into(
                        &raw[8..8 + plain_len],
                        &key,
                        &mut bufs[count][..plain_len],
                    );
                    meta[count] = RecvMeta {
                        addr,
                        len: plain_len,
                        stride: plain_len,
                        ecn: None,
                        dst_ip: None,
                    };
                    count += 1;
                }
                Err(_) => break,
            }
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let (code, udp) = decode_qpack_auth_headers(&[0x00, 0x00, 0xd9]).unwrap();
        assert_eq!(code, 200);
        assert!(!udp);

        // Explicit Hysteria-UDP: true -> enabled; Hysteria-UDP: false / other -> disabled.
        let mut with_udp_true = vec![0x00, 0x00, 0xd9];
        qpack_put_literal_field(&mut with_udp_true, "hysteria-udp", "true");
        let (code, udp) = decode_qpack_auth_headers(&with_udp_true).unwrap();
        assert_eq!(code, 200);
        assert!(udp);

        let mut with_udp_false = vec![0x00, 0x00, 0xd9];
        qpack_put_literal_field(&mut with_udp_false, "hysteria-udp", "false");
        let (code, udp) = decode_qpack_auth_headers(&with_udp_false).unwrap();
        assert_eq!(code, 200);
        assert!(!udp);

        // Non-zero Required Insert Count must be rejected.
        assert!(decode_qpack_auth_headers(&[0x01, 0x00, 0xd9]).is_err());

        // Dynamic indexed field line (T=0: 0x80 | 25 = 0x99) with ric=0 must be rejected.
        assert!(decode_qpack_auth_headers(&[0x00, 0x00, 0x99]).is_err());

        // Dynamic name-ref field line (T=0: 0x40 | 0x00 | 0x00) with ric=0 must be rejected.
        assert!(decode_qpack_auth_headers(&[0x00, 0x00, 0x40, 0x03, b'2', b'3', b'3']).is_err());

        // Multi-byte delta_base (0x7f, 0x01) followed by static :status 200 must parse cleanly.
        let (code, _) = decode_qpack_auth_headers(&[0x00, 0x7f, 0x01, 0xd9]).unwrap();
        assert_eq!(code, 200);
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
    fn salamander_word_xor_matches_reference_all_lengths() {
        let mut key = [0u8; 32];
        for (i, b) in key.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(17).wrapping_add(3);
        }
        for len in 0..=129 {
            let src: Vec<u8> = (0..len)
                .map(|i| (i as u8).wrapping_mul(31).wrapping_add(7))
                .collect();
            let expected: Vec<u8> = src
                .iter()
                .enumerate()
                .map(|(i, &b)| b ^ key[i % 32])
                .collect();
            let mut actual = vec![0u8; len];
            salamander_xor_into(&src, &key, &mut actual);
            assert_eq!(actual, expected, "mismatch at len={len}");
            #[cfg(target_os = "linux")]
            {
                let mut in_place = src.clone();
                salamander_xor_in_place(&mut in_place, &key);
                assert_eq!(in_place, expected, "in-place mismatch at len={len}");
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn salamander_recvmmsg_roundtrip_and_runt_skip() {
        let psk = b"test-salamander-psk".to_vec();
        let recv_std = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let recv_addr = recv_std.local_addr().unwrap();
        let recv_sock = SalamanderUdpSocket::new(recv_std, psk.clone()).unwrap();

        let send_std = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let send_addr = send_std.local_addr().unwrap();
        let send_sock = SalamanderUdpSocket::new(send_std, psk).unwrap();

        let raw_sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        // Wait for Tokio's initial epoll writable readiness (mirrors quinn's UdpPoller).
        send_sock.inner.writable().await.unwrap();
        // 1. Valid packet at slot 0 (exercises out_idx == i in-place path)
        let p0 = b"hello salamander packet zero with >32 bytes payload 0123456789abcdef";
        send_sock
            .try_send(&Transmit {
                destination: recv_addr,
                ecn: None,
                contents: p0,
                segment_size: None,
                src_ip: None,
            })
            .unwrap();
        // 2. Runt (< 9 bytes) at slot 1 (must be skipped so slot 2 compacts into out_idx == 1 != 2)
        raw_sender.send_to(&[1, 2, 3, 4, 5, 6, 7, 8], recv_addr).unwrap();
        // 3. Valid packet at slot 2 (exercises out_idx != i compaction path)
        let p2 = b"second packet after runt";
        send_sock
            .try_send(&Transmit {
                destination: recv_addr,
                ecn: None,
                contents: p2,
                segment_size: None,
                src_ip: None,
            })
            .unwrap();

        // Collect both valid packets across one or more poll_recv calls.
        let mut received: Vec<Vec<u8>> = Vec::new();
        while received.len() < 2 {
            let mut b0 = [0u8; 256];
            let mut b1 = [0u8; 256];
            let mut b2 = [0u8; 256];
            let mut b3 = [0u8; 256];
            let mut bufs = [
                io::IoSliceMut::new(&mut b0),
                io::IoSliceMut::new(&mut b1),
                io::IoSliceMut::new(&mut b2),
                io::IoSliceMut::new(&mut b3),
            ];
            let mut meta = [RecvMeta::default(); 4];
            let n = std::future::poll_fn(|cx| recv_sock.poll_recv(cx, &mut bufs, &mut meta))
                .await
                .unwrap();
            assert!(n > 0);
            for i in 0..n {
                assert_eq!(meta[i].addr, send_addr);
                assert_eq!(meta[i].len, meta[i].stride);
                received.push(bufs[i][..meta[i].len].to_vec());
            }
        }
        assert_eq!(received.len(), 2);
        assert_eq!(received[0].as_slice(), p0);
        assert_eq!(received[1].as_slice(), p2);
    }
}
