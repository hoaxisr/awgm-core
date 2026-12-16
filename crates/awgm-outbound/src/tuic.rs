use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use portable_atomic::AtomicU64;
use quinn::{Connection, Endpoint, TransportConfig};
use tokio::sync::{Mutex, Semaphore, mpsc};

use awgm_crypto::quic_crypto::new_pure_endpoint_config;
use awgm_crypto::utls::UtlsClientConfig;
use awgm_proto::config::OutboundConfig;
use awgm_proto::{BoxFuture, Outbound, PacketStream, ProxyStream, TargetAddr};

use crate::direct::{DialOptions, bind_udp_with_opts, resolve_target_with_opts, tune_udp_sockbuf};
use crate::hysteria2::QuinnBiStream;
use crate::transport::{
    ResolvedQuicCrypto, build_outbound_quic_crypto, connect_quic_with_ech_retry,
    resolve_dynamic_quic_crypto,
};

const TUIC_VERSION: u8 = 0x05;
const TUIC_CMD_AUTH: u8 = 0x00;
const TUIC_CMD_CONNECT: u8 = 0x01;
const TUIC_CMD_PACKET: u8 = 0x02;
const TUIC_CMD_DISSOCIATE: u8 = 0x03;
const MAX_TUIC_UDP_LEN: usize = 65_535;

#[cfg(target_pointer_width = "64")]
const MAX_TUIC_RASM_ENTRIES: usize = 64;
#[cfg(not(target_pointer_width = "64"))]
const MAX_TUIC_RASM_ENTRIES: usize = 16;

#[cfg(target_pointer_width = "64")]
const MAX_TUIC_UNI_CONCURRENCY: usize = 64;
#[cfg(not(target_pointer_width = "64"))]
const MAX_TUIC_UNI_CONCURRENCY: usize = 16;

#[cfg(target_pointer_width = "64")]
const MAX_TUIC_DISSOCIATE_TASKS: usize = 16;
#[cfg(not(target_pointer_width = "64"))]
const MAX_TUIC_DISSOCIATE_TASKS: usize = 8;

#[cfg(target_pointer_width = "64")]
const MAX_TUIC_UDP_ASSOCS: usize = 1024;
#[cfg(not(target_pointer_width = "64"))]
const MAX_TUIC_UDP_ASSOCS: usize = 128;

#[cfg(target_pointer_width = "64")]
const TUIC_UDP_CHANNEL_CAP: usize = 64;
#[cfg(not(target_pointer_width = "64"))]
const TUIC_UDP_CHANNEL_CAP: usize = 16;

#[cfg(target_pointer_width = "64")]
const TUIC_UDP_ASSOC_MAX_BYTES: usize = 1024 * 1024;
#[cfg(not(target_pointer_width = "64"))]
const TUIC_UDP_ASSOC_MAX_BYTES: usize = 64 * 1024;

#[cfg(target_pointer_width = "64")]
const TUIC_UDP_GLOBAL_MAX_BYTES: usize = 8 * 1024 * 1024;
#[cfg(not(target_pointer_width = "64"))]
const TUIC_UDP_GLOBAL_MAX_BYTES: usize = 2 * 1024 * 1024;

#[cfg(target_pointer_width = "64")]
const TUIC_DGRAM_BUF_BYTES: usize = 1024 * 1024;
#[cfg(not(target_pointer_width = "64"))]
const TUIC_DGRAM_BUF_BYTES: usize = 256 * 1024;

#[cfg(target_pointer_width = "64")]
const TUIC_STREAM_RECV_WINDOW: u32 = 1024 * 1024;
#[cfg(not(target_pointer_width = "64"))]
const TUIC_STREAM_RECV_WINDOW: u32 = 512 * 1024;

#[cfg(target_pointer_width = "64")]
const TUIC_CONN_RECV_WINDOW: u32 = 4 * 1024 * 1024;
#[cfg(not(target_pointer_width = "64"))]
const TUIC_CONN_RECV_WINDOW: u32 = 1024 * 1024;

#[cfg(target_pointer_width = "64")]
const TUIC_SEND_WINDOW: u64 = 4 * 1024 * 1024;
#[cfg(not(target_pointer_width = "64"))]
const TUIC_SEND_WINDOW: u64 = 1024 * 1024;

struct TuicUdpRxPkt {
    data: Bytes,
    addr: TargetAddr,
    reserved: usize,
    queued: Arc<AtomicUsize>,
    global_queued: Arc<AtomicUsize>,
}

impl Drop for TuicUdpRxPkt {
    fn drop(&mut self) {
        if self.reserved > 0 {
            self.queued.fetch_sub(self.reserved, Ordering::AcqRel);
            self.global_queued
                .fetch_sub(self.reserved, Ordering::AcqRel);
        }
    }
}

struct TuicUdpSlot {
    gen_id: u64,
    tx: mpsc::Sender<TuicUdpRxPkt>,
    queued_bytes: Arc<AtomicUsize>,
}

struct TuicUdpDemux {
    closed: bool,
    sessions: HashMap<u16, TuicUdpSlot>,
    total_queued_bytes: Arc<AtomicUsize>,
    last_prune: Option<Instant>,
    empty_prune_streak: u8,
}

type TuicDemuxMap = Arc<RwLock<TuicUdpDemux>>;

fn try_reserve_queued_bytes(queued: &AtomicUsize, len: usize, cap: usize) -> bool {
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

pub struct TuicOutbound {
    tag: String,
    server: TargetAddr,
    sni: String,
    quic_crypto: ResolvedQuicCrypto,
    dynamic_ech: Option<(UtlsClientConfig, String)>,
    uuid: zeroize::Zeroizing<[u8; 16]>,
    password: zeroize::Zeroizing<String>,
    udp_over_stream: bool,
    dial_opts: DialOptions,
    conn: Mutex<Option<Arc<TuicSession>>>,
    next_assoc_id: AtomicU16,
    next_assoc_gen: AtomicU64,
    net_epoch: AtomicU32,
}

struct TuicSession {
    epoch: u32,
    _endpoint: Endpoint,
    conn: Connection,
    udp_demux: TuicDemuxMap,
    demux_tasks: Vec<tokio::task::JoinHandle<()>>,
    dissociate_sem: Arc<Semaphore>,
}

impl Drop for TuicSession {
    fn drop(&mut self) {
        for t in &self.demux_tasks {
            t.abort();
        }
    }
}

impl TuicOutbound {
    pub fn from_config(cfg: &OutboundConfig, dial_opts: DialOptions) -> Result<Self> {
        if dial_opts.detour.is_some() {
            bail!("tuic '{}' does not support detour", cfg.tag);
        }
        let host = cfg
            .server
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("tuic '{}' missing server", cfg.tag))?;
        let port = cfg
            .server_port
            .ok_or_else(|| anyhow::anyhow!("tuic '{}' missing server_port", cfg.tag))?;
        let uuid_str = cfg
            .uuid
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("tuic '{}' missing uuid", cfg.tag))?;
        let parsed = uuid::Uuid::parse_str(uuid_str)
            .with_context(|| format!("tuic '{}' invalid uuid", cfg.tag))?;
        let password = zeroize::Zeroizing::new(cfg.password.clone().unwrap_or_default());

        let (sni, alpn) = if let Some(tls) = &cfg.tls {
            let s = tls
                .server_name
                .clone()
                .filter(|x| !x.is_empty())
                .unwrap_or_else(|| host.to_string())
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_string();
            let a = if tls.alpn.0.is_empty() {
                vec!["h3".to_string()]
            } else {
                tls.alpn.0.clone()
            };
            (s, a)
        } else {
            (
                host.trim_start_matches('[')
                    .trim_end_matches(']')
                    .to_string(),
                vec!["h3".to_string()],
            )
        };
        let (quic_crypto, dynamic_ech) =
            build_outbound_quic_crypto(cfg.tls.as_ref(), &sni, &alpn, None, None)?;

        let udp_over_stream = cfg
            .udp_relay_mode
            .as_deref()
            .map(|m| m.eq_ignore_ascii_case("quic"))
            .unwrap_or(false);

        Ok(Self {
            tag: cfg.tag.clone(),
            server: TargetAddr::from_host_port(host, port),
            sni,
            quic_crypto,
            dynamic_ech,
            uuid: zeroize::Zeroizing::new(*parsed.as_bytes()),
            password,
            udp_over_stream,
            dial_opts,
            conn: Mutex::new(None),
            next_assoc_id: AtomicU16::new(1),
            next_assoc_gen: AtomicU64::new(1),
            net_epoch: AtomicU32::new(0),
        })
    }

    async fn evict_session(&self, dead: &Arc<TuicSession>) {
        dead.conn.close(0u32.into(), b"evict");
        let mut guard = self.conn.lock().await;
        if guard.as_ref().is_some_and(|s| Arc::ptr_eq(s, dead)) {
            *guard = None;
        }
    }

    async fn get_or_connect(&self) -> Result<(Arc<TuicSession>, bool)> {
        let (dial_epoch, stale_first) = {
            let mut guard = self.conn.lock().await;
            let cur_epoch = self.net_epoch.load(Ordering::Acquire);
            if let Some(s) = guard.as_ref() {
                if s.epoch == cur_epoch && s.conn.close_reason().is_none() {
                    return Ok((Arc::clone(s), true));
                }
                (cur_epoch, guard.take())
            } else {
                (cur_epoch, None)
            }
        };
        if let Some(old) = stale_first {
            old.conn.close(0u32.into(), b"network changed");
            drop(old);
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
        if let Some(s) = guard.as_ref() {
            if s.epoch == cur_epoch && s.conn.close_reason().is_none() {
                return Ok((Arc::clone(s), true));
            }
            if let Some(old) = guard.take() {
                old.conn.close(0u32.into(), b"network changed");
                drop(old);
            }
        }
        let fresh = Arc::new(
            self.connect_fresh_addrs(&addrs, quic_crypto, dial_epoch)
                .await?,
        );
        let now_epoch = self.net_epoch.load(Ordering::Acquire);
        if now_epoch == dial_epoch {
            if let Some(old) = guard.replace(Arc::clone(&fresh)) {
                old.conn.close(0u32.into(), b"network changed");
                drop(old);
            }
        } else if guard.as_ref().is_some_and(|s| s.epoch != now_epoch)
            && let Some(old) = guard.take()
        {
            old.conn.close(0u32.into(), b"network changed");
            drop(old);
        }
        drop(guard);
        Ok((fresh, false))
    }

    async fn connect_fresh_addrs(
        &self,
        addrs: &[SocketAddr],
        quic_crypto: ResolvedQuicCrypto,
        epoch: u32,
    ) -> Result<TuicSession> {
        let mut transport = TransportConfig::default();
        transport.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
        transport.max_idle_timeout(Some(Duration::from_secs(30).try_into()?));
        transport.keep_alive_interval(Some(Duration::from_secs(10)));
        transport.max_concurrent_bidi_streams(0u32.into());
        transport.max_concurrent_uni_streams((MAX_TUIC_UNI_CONCURRENCY as u32).into());
        transport.stream_receive_window(TUIC_STREAM_RECV_WINDOW.into());
        transport.receive_window(TUIC_CONN_RECV_WINDOW.into());
        transport.send_window(TUIC_SEND_WINDOW);
        transport.datagram_receive_buffer_size(Some(TUIC_DGRAM_BUF_BYTES));
        transport.datagram_send_buffer_size(TUIC_DGRAM_BUF_BYTES);
        let transport = Arc::new(transport);
        let label = format!("tuic '{}'", self.tag);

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
                last_err = Some(anyhow::anyhow!("tuic dial deadline exceeded"));
                break;
            }
            let step_timeout = self.dial_opts.connect_timeout.min(remaining);
            let res = async {
                let tokio_udp = bind_udp_with_opts(server_sa.is_ipv6(), &self.dial_opts)?;
                let std_udp = tokio_udp.into_std()?;
                tune_udp_sockbuf(&std_udp);
                let endpoint = Endpoint::new(
                    new_pure_endpoint_config()?,
                    None,
                    std_udp,
                    Arc::new(quinn::TokioRuntime),
                )?;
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
            .ok_or_else(|| last_err.unwrap_or_else(|| anyhow::anyhow!("tuic dial failed")))?;

        let mut token = zeroize::Zeroizing::new([0u8; 32]);
        conn.export_keying_material(&mut *token, &*self.uuid, self.password.as_bytes())
            .map_err(|_| anyhow::anyhow!("TUIC export_keying_material failed"))?;

        let mut auth_buf = zeroize::Zeroizing::new(Vec::with_capacity(50));
        auth_buf.push(TUIC_VERSION);
        auth_buf.push(TUIC_CMD_AUTH);
        auth_buf.extend_from_slice(&*self.uuid);
        auth_buf.extend_from_slice(&*token);

        tokio::time::timeout(self.dial_opts.connect_timeout, async {
            let mut uni = conn.open_uni().await.context("tuic open auth uni stream")?;
            uni.write_all(&auth_buf)
                .await
                .context("tuic write auth uni stream")?;
            uni.finish()?;
            Ok::<(), anyhow::Error>(())
        })
        .await
        .context("tuic auth uni stream timeout")??;

        // H6 + M3: Per-session UDP demux for BOTH native datagrams and QUIC uni-streams
        let udp_demux: TuicDemuxMap = Arc::new(RwLock::new(TuicUdpDemux {
            closed: false,
            sessions: HashMap::new(),
            total_queued_bytes: Arc::new(AtomicUsize::new(0)),
            last_prune: None,
            empty_prune_streak: 0,
        }));
        let mut demux_tasks = vec![spawn_tuic_datagram_demux(
            conn.clone(),
            Arc::clone(&udp_demux),
        )];
        demux_tasks.push(spawn_tuic_uni_demux(conn.clone(), Arc::clone(&udp_demux)));

        Ok(TuicSession {
            epoch,
            _endpoint: endpoint,
            conn,
            udp_demux,
            demux_tasks,
            dissociate_sem: Arc::new(Semaphore::new(MAX_TUIC_DISSOCIATE_TASKS)),
        })
    }
}

struct TuicRasmEntry {
    created: Instant,
    seq: u64,
    total: u8,
    received: u8,
    total_len: usize,
    addr: Option<TargetAddr>,
    parts: Vec<Option<Vec<u8>>>,
}

#[derive(Default)]
struct TuicRasmTable {
    entries: HashMap<(u16, u16), TuicRasmEntry>,
    order: std::collections::VecDeque<((u16, u16), Instant, u64)>,
    next_seq: u64,
}

fn dispatch_tuic_packet(raw: Bytes, rasm: &mut TuicRasmTable, demux: &TuicDemuxMap) {
    if raw.len() < 11 || raw[0] != TUIC_VERSION || raw[1] != TUIC_CMD_PACKET {
        return;
    }
    let assoc = u16::from_be_bytes([raw[2], raw[3]]);
    let pkt_id = u16::from_be_bytes([raw[4], raw[5]]);
    let frag_total = raw[6];
    let frag_id = raw[7];
    let size = u16::from_be_bytes([raw[8], raw[9]]) as usize;
    let Ok((addr_opt, used)) = decode_tuic_addr_opt(&raw[10..]) else {
        return;
    };
    let Some(pstart) = 10usize.checked_add(used) else {
        return;
    };
    let Some(pend) = pstart.checked_add(size) else {
        return;
    };
    if pend > raw.len() {
        return;
    }

    // L3: Reject invalid frag_total == 0 or frag_id >= frag_total
    let complete: Option<(Bytes, TargetAddr)> =
        if frag_total == 0 || frag_id >= frag_total || frag_total > 64 {
            None
        } else if frag_total == 1 {
            addr_opt.map(|a| (raw.slice(pstart..pend), a))
        } else {
            let payload = &raw[pstart..pend];
            let now = Instant::now();
            let replace_stale = rasm.entries.get(&(assoc, pkt_id)).is_some_and(|e| {
                now.saturating_duration_since(e.created) >= Duration::from_secs(5)
                    || e.total != frag_total
            });
            if replace_stale {
                rasm.entries.remove(&(assoc, pkt_id));
            }
            if !rasm.entries.contains_key(&(assoc, pkt_id)) {
                while let Some(&(front_key, created, seq)) = rasm.order.front() {
                    let live = rasm.entries.get(&front_key).is_some_and(|e| e.seq == seq);
                    if !live {
                        rasm.order.pop_front();
                        continue;
                    }
                    if now.saturating_duration_since(created) >= Duration::from_secs(5)
                        || rasm.entries.len() >= MAX_TUIC_RASM_ENTRIES
                    {
                        rasm.order.pop_front();
                        rasm.entries.remove(&front_key);
                    } else {
                        break;
                    }
                }
                if rasm.order.len() > MAX_TUIC_RASM_ENTRIES * 4 {
                    let entries = &rasm.entries;
                    rasm.order
                        .retain(|(k, _, seq)| entries.get(k).is_some_and(|e| e.seq == *seq));
                }
            }
            let next_seq = &mut rasm.next_seq;
            let order = &mut rasm.order;
            let entry = rasm.entries.entry((assoc, pkt_id)).or_insert_with(|| {
                *next_seq = next_seq.wrapping_add(1);
                let seq = *next_seq;
                order.push_back(((assoc, pkt_id), now, seq));
                TuicRasmEntry {
                    created: now,
                    seq,
                    total: frag_total,
                    received: 0,
                    total_len: 0,
                    addr: None,
                    parts: vec![None; frag_total as usize],
                }
            });
            if entry.addr.is_none() && addr_opt.is_some() {
                entry.addr = addr_opt;
            }
            if entry.total == frag_total
                && (frag_id as usize) < entry.parts.len()
                && entry.parts[frag_id as usize].is_none()
                && entry.total_len.saturating_add(payload.len()) <= MAX_TUIC_UDP_LEN
            {
                entry.total_len += payload.len();
                entry.parts[frag_id as usize] = Some(payload.to_vec());
                entry.received += 1;
            }
            if entry.received == entry.total {
                let done = rasm.entries.remove(&(assoc, pkt_id)).unwrap();
                done.addr.map(|a| {
                    let mut assembled = Vec::with_capacity(done.total_len);
                    for p in done.parts.into_iter().flatten() {
                        assembled.extend_from_slice(&p);
                    }
                    (Bytes::from(assembled), a)
                })
            } else {
                None
            }
        };

    if let Some(pkt) = complete {
        let slot_opt = {
            let guard = demux.read().unwrap_or_else(|e| e.into_inner());
            guard.sessions.get(&assoc).map(|s| {
                (
                    s.tx.clone(),
                    Arc::clone(&s.queued_bytes),
                    Arc::clone(&guard.total_queued_bytes),
                )
            })
        };
        if let Some((tx, queued_bytes, global_queued)) = slot_opt {
            let (data, addr) = pkt;
            let plen = data.len();
            let reserved = if plen == 0 {
                true
            } else if try_reserve_queued_bytes(&queued_bytes, plen, TUIC_UDP_ASSOC_MAX_BYTES) {
                if try_reserve_queued_bytes(&global_queued, plen, TUIC_UDP_GLOBAL_MAX_BYTES) {
                    true
                } else {
                    queued_bytes.fetch_sub(plen, Ordering::AcqRel);
                    false
                }
            } else {
                false
            };
            if reserved {
                let rx_pkt = TuicUdpRxPkt {
                    data,
                    addr,
                    reserved: plen,
                    queued: queued_bytes,
                    global_queued,
                };
                let _ = tx.try_send(rx_pkt);
            }
        }
    }
}

fn close_tuic_demux(demux: &TuicDemuxMap) {
    let mut guard = demux.write().unwrap_or_else(|e| e.into_inner());
    guard.closed = true;
    guard.sessions.clear();
}

fn spawn_tuic_datagram_demux(conn: Connection, demux: TuicDemuxMap) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut rasm = TuicRasmTable::default();
        while let Ok(dg) = conn.read_datagram().await {
            dispatch_tuic_packet(dg, &mut rasm, &demux);
        }
        // H4: Mark closed and clear demux map when QUIC connection ends so blocked recv_from()
        // wakes immediately and concurrent dial_udp() registrations fail cleanly.
        close_tuic_demux(&demux);
    })
}

fn spawn_tuic_uni_demux(conn: Connection, demux: TuicDemuxMap) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let rasm = Arc::new(Mutex::new(TuicRasmTable::default()));
        let mut children: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();
        while let Ok(mut recv) = conn.accept_uni().await {
            while children.try_join_next().is_some() {}
            if children.len() >= MAX_TUIC_UNI_CONCURRENCY {
                continue;
            }
            let demux_c = Arc::clone(&demux);
            let rasm_c = Arc::clone(&rasm);
            children.spawn(async move {
                if let Ok(Ok(bytes)) = tokio::time::timeout(
                    Duration::from_secs(10),
                    recv.read_to_end(MAX_TUIC_UDP_LEN + 512),
                )
                .await
                {
                    let mut g = rasm_c.lock().await;
                    dispatch_tuic_packet(Bytes::from(bytes), &mut g, &demux_c);
                }
            });
        }
        // Abort any in-flight uni-stream child readers immediately when the QUIC connection ends
        // (and `JoinSet::drop` also aborts them immediately if `demux_tasks` is aborted on Drop).
        children.abort_all();
        close_tuic_demux(&demux);
    })
}

impl Outbound for TuicOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "TUIC"
    }

    fn supports_udp(&self) -> bool {
        true
    }

    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
        Box::pin(async move {
            let mut hdr = Vec::with_capacity(64);
            hdr.push(TUIC_VERSION);
            hdr.push(TUIC_CMD_CONNECT);
            encode_tuic_addr(target, &mut hdr)?;
            let timeout = self.dial_opts.connect_timeout;

            for attempt in 0..2 {
                let (sess, reused) = self.get_or_connect().await?;
                let rx_before = sess.conn.stats().udp_rx.datagrams;
                enum TuicDialErr {
                    SessionDead(anyhow::Error),
                    StreamOnly(anyhow::Error),
                }
                let res: std::result::Result<ProxyStream, TuicDialErr> =
                    match tokio::time::timeout(timeout, async {
                        let (mut send, recv) = sess
                            .conn
                            .open_bi()
                            .await
                            .context("tuic open TCP stream failed")
                            .map_err(TuicDialErr::SessionDead)?;
                        if let Err(e) = send.write_all(&hdr).await {
                            return match e {
                                quinn::WriteError::ConnectionLost(_) => {
                                    Err(TuicDialErr::SessionDead(
                                        anyhow::Error::from(e)
                                            .context("tuic write TCP header failed"),
                                    ))
                                }
                                other => Err(if sess.conn.close_reason().is_some() {
                                    TuicDialErr::SessionDead(
                                        anyhow::Error::from(other)
                                            .context("tuic write TCP header failed"),
                                    )
                                } else {
                                    TuicDialErr::StreamOnly(
                                        anyhow::Error::from(other)
                                            .context("tuic write TCP header failed"),
                                    )
                                }),
                            };
                        }
                        Ok(Box::new(QuinnBiStream {
                            send,
                            recv,
                            leftover: Vec::new(),
                            leftover_pos: 0,
                        }) as ProxyStream)
                    })
                    .await
                    {
                        Ok(inner) => inner,
                        Err(_) => {
                            let err = anyhow::anyhow!("tuic TCP dial timeout");
                            if sess.conn.close_reason().is_some()
                                || sess.conn.stats().udp_rx.datagrams == rx_before
                            {
                                Err(TuicDialErr::SessionDead(err))
                            } else {
                                Err(TuicDialErr::StreamOnly(err))
                            }
                        }
                    };
                match res {
                    Ok(stream) => return Ok(stream),
                    Err(TuicDialErr::StreamOnly(e)) => return Err(e),
                    Err(TuicDialErr::SessionDead(e)) => {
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
                let (tx, rx) = mpsc::channel(TUIC_UDP_CHANNEL_CAP);
                let queued_bytes = Arc::new(AtomicUsize::new(0));
                let assoc_gen = self.next_assoc_gen.fetch_add(1, Ordering::Relaxed);
                enum RegOutcome {
                    Ok(u16),
                    SessionClosed,
                    LimitReached,
                }
                let outcome = {
                    let mut guard = sess.udp_demux.write().unwrap_or_else(|e| e.into_inner());
                    if guard.closed || sess.conn.close_reason().is_some() {
                        RegOutcome::SessionClosed
                    } else {
                        if guard.sessions.len() >= MAX_TUIC_UDP_ASSOCS {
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
                        if guard.sessions.len() >= MAX_TUIC_UDP_ASSOCS {
                            RegOutcome::LimitReached
                        } else {
                            guard.empty_prune_streak = 0;
                            let mut chosen = None;
                            for _ in 0..=u16::MAX {
                                let cand = self.next_assoc_id.fetch_add(1, Ordering::Relaxed);
                                match guard.sessions.entry(cand) {
                                    Entry::Vacant(v) => {
                                        v.insert(TuicUdpSlot {
                                            gen_id: assoc_gen,
                                            tx,
                                            queued_bytes: Arc::clone(&queued_bytes),
                                        });
                                        chosen = Some(cand);
                                        break;
                                    }
                                    Entry::Occupied(mut o) if o.get().tx.is_closed() => {
                                        o.insert(TuicUdpSlot {
                                            gen_id: assoc_gen,
                                            tx,
                                            queued_bytes: Arc::clone(&queued_bytes),
                                        });
                                        chosen = Some(cand);
                                        break;
                                    }
                                    Entry::Occupied(_) => continue,
                                }
                            }
                            match chosen {
                                Some(id) => RegOutcome::Ok(id),
                                None => RegOutcome::LimitReached,
                            }
                        }
                    }
                };
                match outcome {
                    RegOutcome::Ok(assoc_id) => {
                        return Ok(Box::new(TuicUdpStream {
                            sess,
                            assoc_id,
                            assoc_gen,
                            next_pkt_id: AtomicU16::new(1),
                            udp_over_stream: self.udp_over_stream,
                            rx: Mutex::new(rx),
                        }) as Box<dyn PacketStream>);
                    }
                    RegOutcome::LimitReached => {
                        bail!(
                            "tuic '{}' UDP association limit ({MAX_TUIC_UDP_ASSOCS}) reached",
                            self.tag
                        );
                    }
                    RegOutcome::SessionClosed => {
                        self.evict_session(&sess).await;
                        if attempt == 0 && reused {
                            continue;
                        }
                        bail!(
                            "tuic '{}' QUIC session closed before UDP registration",
                            self.tag
                        );
                    }
                }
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
            sess.conn.close(0u32.into(), b"network changed");
            drop(sess);
        }
    }
}

struct TuicUdpStream {
    sess: Arc<TuicSession>,
    assoc_id: u16,
    assoc_gen: u64,
    next_pkt_id: AtomicU16,
    udp_over_stream: bool,
    rx: Mutex<mpsc::Receiver<TuicUdpRxPkt>>,
}

impl Drop for TuicUdpStream {
    fn drop(&mut self) {
        let mut removed = false;
        {
            let mut guard = self
                .sess
                .udp_demux
                .write()
                .unwrap_or_else(|e| e.into_inner());
            if guard
                .sessions
                .get(&self.assoc_id)
                .is_some_and(|s| s.gen_id == self.assoc_gen)
            {
                guard.sessions.remove(&self.assoc_id);
                removed = true;
            }
        }
        if removed
            && self.sess.conn.close_reason().is_none()
            && let Ok(permit) = Arc::clone(&self.sess.dissociate_sem).try_acquire_owned()
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            let conn = self.sess.conn.clone();
            let assoc_id = self.assoc_id;
            handle.spawn(async move {
                let _permit = permit;
                if let Ok(Ok(mut uni)) =
                    tokio::time::timeout(Duration::from_secs(2), conn.open_uni()).await
                {
                    let pkt = encode_tuic_dissociate(assoc_id);
                    let _ = tokio::time::timeout(Duration::from_secs(2), uni.write_all(&pkt)).await;
                    let _ = uni.finish();
                }
            });
        }
    }
}

impl TuicUdpStream {
    fn send_datagram_sync(&self, data: &[u8], target: &TargetAddr) -> io::Result<usize> {
        if data.len() > u16::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUIC UDP payload exceeds 65535 bytes",
            ));
        }
        let pkt_id = self.next_pkt_id.fetch_add(1, Ordering::Relaxed);
        let mut addr_bytes = Vec::with_capacity(64);
        encode_tuic_addr(target, &mut addr_bytes)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;

        let max_dgram = self.sess.conn.max_datagram_size().unwrap_or(1200);
        let max_first_payload = max_dgram.saturating_sub(10 + addr_bytes.len());
        let max_next_payload = max_dgram.saturating_sub(11); // 10B hdr + 1B AddrType::None(0xFF)
        if max_first_payload == 0 || max_next_payload == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUIC QUIC datagram MTU too small",
            ));
        }

        if data.len() <= max_first_payload {
            let mut pkt = Vec::with_capacity(10 + addr_bytes.len() + data.len());
            pkt.push(TUIC_VERSION);
            pkt.push(TUIC_CMD_PACKET);
            pkt.extend_from_slice(&self.assoc_id.to_be_bytes());
            pkt.extend_from_slice(&pkt_id.to_be_bytes());
            pkt.push(1);
            pkt.push(0);
            pkt.extend_from_slice(&(data.len() as u16).to_be_bytes());
            pkt.extend_from_slice(&addr_bytes);
            pkt.extend_from_slice(data);
            self.sess
                .conn
                .send_datagram(Bytes::from(pkt))
                .map_err(|e| io::Error::other(e.to_string()))?;
        } else {
            let mut slices: Vec<&[u8]> = Vec::new();
            slices.push(&data[..max_first_payload]);
            let mut off = max_first_payload;
            while off < data.len() {
                let end = (off + max_next_payload).min(data.len());
                slices.push(&data[off..end]);
                off = end;
            }
            if slices.len() > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "TUIC UDP payload requires >255 fragments",
                ));
            }
            let total = slices.len() as u8;
            for (i, ch) in slices.iter().enumerate() {
                let extra_addr = if i == 0 {
                    addr_bytes.as_slice()
                } else {
                    &[0xFFu8]
                };
                let mut pkt = Vec::with_capacity(10 + extra_addr.len() + ch.len());
                pkt.push(TUIC_VERSION);
                pkt.push(TUIC_CMD_PACKET);
                pkt.extend_from_slice(&self.assoc_id.to_be_bytes());
                pkt.extend_from_slice(&pkt_id.to_be_bytes());
                pkt.push(total);
                pkt.push(i as u8);
                pkt.extend_from_slice(&(ch.len() as u16).to_be_bytes());
                pkt.extend_from_slice(extra_addr);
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

impl PacketStream for TuicUdpStream {
    fn try_send_to(&self, data: &[u8], target: &TargetAddr) -> Option<io::Result<usize>> {
        if self.udp_over_stream {
            return None;
        }
        Some(self.send_datagram_sync(data, target))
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
                "TUIC UDP closed",
            )),
        }
    }

    fn send_to<'a>(
        &'a self,
        data: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            if !self.udp_over_stream {
                return self.send_datagram_sync(data, target);
            }
            // M5: Validate u16 max UDP payload size.
            if data.len() > u16::MAX as usize {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "TUIC UDP payload exceeds 65535 bytes",
                ));
            }
            let pkt_id = self.next_pkt_id.fetch_add(1, Ordering::Relaxed);
            let mut addr_bytes = Vec::with_capacity(64);
            encode_tuic_addr(target, &mut addr_bytes)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;

            let mut pkt = Vec::with_capacity(10 + addr_bytes.len() + data.len());
            pkt.push(TUIC_VERSION);
            pkt.push(TUIC_CMD_PACKET);
            pkt.extend_from_slice(&self.assoc_id.to_be_bytes());
            pkt.extend_from_slice(&pkt_id.to_be_bytes());
            pkt.push(1);
            pkt.push(0);
            pkt.extend_from_slice(&(data.len() as u16).to_be_bytes());
            pkt.extend_from_slice(&addr_bytes);
            pkt.extend_from_slice(data);

            const TUIC_UDP_STREAM_SEND_TIMEOUT: Duration = Duration::from_secs(10);
            tokio::time::timeout(TUIC_UDP_STREAM_SEND_TIMEOUT, async {
                let mut uni = self
                    .sess
                    .conn
                    .open_uni()
                    .await
                    .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
                uni.write_all(&pkt)
                    .await
                    .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
                let _ = uni.finish();
                Ok::<(), io::Error>(())
            })
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "TUIC UDP-over-stream send timed out",
                )
            })??;
            Ok(data.len())
        })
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
                .ok_or_else(|| io::Error::new(io::ErrorKind::ConnectionReset, "TUIC UDP closed"))?;
            let n = pkt.data.len().min(buf.len());
            buf[..n].copy_from_slice(&pkt.data[..n]);
            Ok((n, pkt.addr.clone()))
        })
    }
}

fn encode_tuic_addr(target: &TargetAddr, out: &mut Vec<u8>) -> Result<()> {
    match target {
        TargetAddr::Domain(host, port) => {
            let b = host.as_bytes();
            if b.is_empty() || b.len() > 255 {
                bail!("TUIC domain length out of range");
            }
            out.push(0x00);
            out.push(b.len() as u8);
            out.extend_from_slice(b);
            out.extend_from_slice(&port.to_be_bytes());
        }
        TargetAddr::Ip(SocketAddr::V4(v4)) => {
            out.push(0x01);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        TargetAddr::Ip(SocketAddr::V6(v6)) => {
            out.push(0x02);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
    Ok(())
}

fn decode_tuic_addr_opt(d: &[u8]) -> Result<(Option<TargetAddr>, usize)> {
    if d.is_empty() {
        bail!("empty TUIC addr");
    }
    match d[0] {
        0xFF => Ok((None, 1)), // None (subsequent UDP fragments)
        0x00 => {
            if d.len() < 2 {
                bail!("short TUIC domain");
            }
            let len = d[1] as usize;
            if d.len() < 2 + len + 2 {
                bail!("truncated TUIC domain");
            }
            let dom = String::from_utf8_lossy(&d[2..2 + len]).into_owned();
            let port = u16::from_be_bytes([d[2 + len], d[3 + len]]);
            Ok((Some(TargetAddr::Domain(dom, port)), 4 + len))
        }
        0x01 => {
            if d.len() < 7 {
                bail!("short TUIC ipv4");
            }
            let ip = Ipv4Addr::new(d[1], d[2], d[3], d[4]);
            let port = u16::from_be_bytes([d[5], d[6]]);
            Ok((
                Some(TargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), port))),
                7,
            ))
        }
        0x02 => {
            if d.len() < 19 {
                bail!("short TUIC ipv6");
            }
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&d[1..17]);
            let port = u16::from_be_bytes([d[17], d[18]]);
            Ok((
                Some(TargetAddr::Ip(SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::from(oct)),
                    port,
                ))),
                19,
            ))
        }
        other => bail!("unsupported TUIC addr type {other:#04x}"),
    }
}

fn encode_tuic_dissociate(assoc_id: u16) -> [u8; 4] {
    let [hi, lo] = assoc_id.to_be_bytes();
    [TUIC_VERSION, TUIC_CMD_DISSOCIATE, hi, lo]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tuic_dissociate_wire_header_uses_v5_cmd_0x03() {
        assert_eq!(encode_tuic_dissociate(0x1234), [0x05, 0x03, 0x12, 0x34]);
    }

    #[test]
    fn tuic_demux_close_and_queued_byte_budget_work() {
        let demux: TuicDemuxMap = Arc::new(RwLock::new(TuicUdpDemux {
            closed: false,
            sessions: HashMap::new(),
            total_queued_bytes: Arc::new(AtomicUsize::new(0)),
            last_prune: None,
            empty_prune_streak: 0,
        }));
        let (tx, mut rx) = mpsc::channel(4);
        let q = Arc::new(AtomicUsize::new(0));
        demux.write().unwrap().sessions.insert(
            7,
            TuicUdpSlot {
                gen_id: 1,
                tx,
                queued_bytes: Arc::clone(&q),
            },
        );
        assert!(try_reserve_queued_bytes(&q, 100, 150));
        assert!(!try_reserve_queued_bytes(&q, 60, 150));
        assert_eq!(q.load(Ordering::Acquire), 100);

        close_tuic_demux(&demux);
        assert!(demux.read().unwrap().closed);
        assert!(demux.read().unwrap().sessions.is_empty());
        assert!(rx.try_recv().is_err());

        // Verify RAII drop of unread TuicUdpRxPkt restores both per-session and global counters.
        let sess_q = Arc::new(AtomicUsize::new(0));
        let glob_q = Arc::new(AtomicUsize::new(0));
        assert!(try_reserve_queued_bytes(&sess_q, 1024, 2048));
        assert!(try_reserve_queued_bytes(&glob_q, 1024, 2048));
        {
            let _pkt = TuicUdpRxPkt {
                data: Bytes::from(vec![0u8; 1024]),
                addr: TargetAddr::Ip("8.8.8.8:53".parse().unwrap()),
                reserved: 1024,
                queued: Arc::clone(&sess_q),
                global_queued: Arc::clone(&glob_q),
            };
            assert_eq!(sess_q.load(Ordering::Acquire), 1024);
            assert_eq!(glob_q.load(Ordering::Acquire), 1024);
        }
        assert_eq!(sess_q.load(Ordering::Acquire), 0);
        assert_eq!(glob_q.load(Ordering::Acquire), 0);
    }
}
