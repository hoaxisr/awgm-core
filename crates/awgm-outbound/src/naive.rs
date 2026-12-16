use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use base64::Engine;
use bytes::Bytes;
use h2::client::SendRequest;
use h2::{RecvStream as H2RecvStream, SendStream as H2SendStream};
use http::{HeaderName, HeaderValue, Method, Request, Uri};
use portable_atomic::AtomicU64;
use quinn::{
    Connection, Endpoint, RecvStream as QuicRecvStream, SendStream as QuicSendStream,
    TransportConfig,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

use awgm_crypto::quic_crypto::new_pure_endpoint_config;
use awgm_crypto::random_bytes;
use awgm_crypto::utls::UtlsClientConfig;
use awgm_proto::config::{OutboundConfig, validate_http_extra_headers};
use awgm_proto::{BoxFuture, Outbound, PacketStream, ProxyStream, TargetAddr};

use crate::direct::{DialOptions, bind_udp_with_opts, resolve_target_with_opts, tune_udp_sockbuf};
use crate::transport::{
    ResolvedQuicCrypto, StreamSecurity, build_outbound_quic_crypto, connect_quic_with_ech_retry,
    resolve_dynamic_quic_crypto,
};

const NUM_FIRST_PADDINGS: usize = 8;
const MAX_NAIVE_PAD_CHUNK: usize = 16_384;
const H3_FRAME_DATA: u64 = 0x00;
const H3_FRAME_HEADERS: u64 = 0x01;
const UOT_V2_MAGIC_HOST: &str = "sp.v2.udp-over-tcp.arpa";
const UOT_ATYP_IPV4: u8 = 0x00;
const UOT_ATYP_IPV6: u8 = 0x01;
const UOT_ATYP_DOMAIN: u8 = 0x02;

/// NaiveProxy outbound supporting both HTTP/2 CONNECT (TLS 1.3) and HTTP/3 CONNECT (pure-Rust QUIC),
/// Caddy `forwardproxy` / NaiveProxy Variant1 padding negotiation, connection pooling
/// (`insecure_concurrency`), custom headers, and optional `udp_over_tcp` v2.
pub struct NaiveOutbound {
    tag: String,
    server: TargetAddr,
    sni: String,
    h2_security: Option<StreamSecurity>,
    h3_quic_crypto: Option<ResolvedQuicCrypto>,
    h3_dynamic_ech: Option<(UtlsClientConfig, String)>,
    quic: bool,
    quic_congestion_control: Option<String>,
    udp_over_tcp: bool,
    auth_header: Option<zeroize::Zeroizing<String>>,
    extra_headers: Vec<(HeaderName, HeaderValue)>,
    dial_opts: DialOptions,
    h2_pool: Vec<Mutex<Option<H2PooledConn>>>,
    h3_pool: Vec<Mutex<Option<Arc<H3PooledConn>>>>,
    rr_idx: AtomicUsize,
    conn_gen: AtomicU64,
    net_epoch: AtomicU32,
}

struct H2PooledConn {
    gen_id: u64,
    epoch: u32,
    send: SendRequest<Bytes>,
    driver: tokio::task::JoinHandle<()>,
}

struct H3PooledConn {
    gen_id: u64,
    epoch: u32,
    _endpoint: Endpoint,
    _ctrl: QuicSendStream,
    conn: Connection,
    uni_drain: tokio::task::JoinHandle<()>,
}

impl Drop for H3PooledConn {
    fn drop(&mut self) {
        // Drop only runs once the pool slot AND every active NaiveH3Stream have released Arc<H3PooledConn>.
        // Closing the QUIC connection releases the UDP socket and terminates detached server uni-drain tasks.
        self.conn.close(0u32.into(), b"");
        self.uni_drain.abort();
    }
}

impl NaiveOutbound {
    pub fn from_config(cfg: &OutboundConfig, dial_opts: DialOptions) -> Result<Self> {
        let host = cfg
            .server
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("naive '{}' missing server", cfg.tag))?;
        let port = cfg
            .server_port
            .filter(|&p| p != 0)
            .ok_or_else(|| anyhow::anyhow!("naive '{}' missing server_port", cfg.tag))?;
        let server = TargetAddr::from_host_port(host, port);

        let sni = cfg
            .tls
            .as_ref()
            .and_then(|t| t.server_name.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| host.to_string());
        let (h2_security, h3_quic_crypto, h3_dynamic_ech) = if cfg.quic {
            let (qc, ech) = build_outbound_quic_crypto(
                cfg.tls.as_ref(),
                &sni,
                &["h3".to_string()],
                None,
                None,
            )?;
            (None, Some(qc), ech)
        } else {
            let sec = StreamSecurity::from_mandatory_tls(
                cfg.tls.as_ref(),
                &sni,
                vec!["h2".to_string()],
                None,
                None,
            )?;
            (Some(sec), None, None)
        };

        let user = cfg.username.as_deref().unwrap_or("");
        let pass = cfg.password.as_deref().unwrap_or("");
        let auth_header = if !user.is_empty() || !pass.is_empty() {
            let raw = zeroize::Zeroizing::new(format!("{user}:{pass}"));
            let encoded = zeroize::Zeroizing::new(
                base64::engine::general_purpose::STANDARD.encode(raw.as_bytes()),
            );
            Some(zeroize::Zeroizing::new(format!(
                "Basic {}",
                encoded.as_str()
            )))
        } else {
            None
        };

        validate_http_extra_headers(&cfg.extra_headers)
            .map_err(|e| anyhow::anyhow!("naive '{}': {e}", cfg.tag))?;
        let mut extra_headers = Vec::new();
        for (k, v) in &cfg.extra_headers {
            let k_ows = k.trim_matches(|c| c == ' ' || c == '\t');
            let v_ows = v.trim_matches(|c| c == ' ' || c == '\t');
            let name = HeaderName::from_bytes(k_ows.as_bytes())
                .with_context(|| format!("naive '{}' invalid extra header name '{k}'", cfg.tag))?;
            let val = HeaderValue::from_str(v_ows).with_context(|| {
                format!("naive '{}' invalid extra header value for '{k}'", cfg.tag)
            })?;
            extra_headers.push((name, val));
        }

        if cfg.quic && dial_opts.detour.is_some() {
            bail!("naive '{}' with quic=true does not support detour", cfg.tag);
        }

        #[cfg(target_pointer_width = "64")]
        const MAX_NAIVE_CONCURRENCY: u32 = 16;
        #[cfg(not(target_pointer_width = "64"))]
        const MAX_NAIVE_CONCURRENCY: u32 = 2;

        let concurrency = cfg
            .insecure_concurrency
            .unwrap_or(1)
            .clamp(1, MAX_NAIVE_CONCURRENCY) as usize;
        let udp_over_tcp = parse_uot_enabled(&cfg.udp_over_tcp);

        let (mut h2_pool, mut h3_pool) = if cfg.quic {
            (Vec::new(), Vec::with_capacity(concurrency))
        } else {
            (Vec::with_capacity(concurrency), Vec::new())
        };
        for _ in 0..concurrency {
            if cfg.quic {
                h3_pool.push(Mutex::new(None));
            } else {
                h2_pool.push(Mutex::new(None));
            }
        }

        Ok(Self {
            tag: cfg.tag.clone(),
            server,
            sni,
            h2_security,
            h3_quic_crypto,
            h3_dynamic_ech,
            quic: cfg.quic,
            quic_congestion_control: cfg.quic_congestion_control.clone(),
            udp_over_tcp,
            auth_header,
            extra_headers,
            dial_opts,
            h2_pool,
            h3_pool,
            rr_idx: AtomicUsize::new(0),
            conn_gen: AtomicU64::new(1),
            net_epoch: AtomicU32::new(0),
        })
    }

    async fn get_h2_sender(&self, slot: usize) -> Result<(SendRequest<Bytes>, u64, bool)> {
        let dial_epoch = self.net_epoch.load(Ordering::Acquire);
        {
            let mut guard = self.h2_pool[slot].lock().await;
            if let Some(existing) = guard.as_ref() {
                if existing.epoch == dial_epoch && !existing.driver.is_finished() {
                    return Ok((existing.send.clone(), existing.gen_id, true));
                }
                *guard = None;
            }
        }
        // Dial + TLS/ECH outside pool mutex so DNS domain_resolver detours cannot self-deadlock `h2_pool`.
        let label = format!("naive '{}'", self.tag);
        let h2_security = self.h2_security.as_ref().ok_or_else(|| {
            anyhow::anyhow!("naive '{}' H2 security unavailable in QUIC mode", self.tag)
        })?;
        let tls_stream = h2_security
            .dial_and_wrap_with_resolver(
                &self.server,
                &self.dial_opts,
                self.dial_opts.connect_timeout,
                &label,
            )
            .await?;
        let mut guard = self.h2_pool[slot].lock().await;
        let cur_epoch = self.net_epoch.load(Ordering::Acquire);
        if let Some(existing) = guard.as_ref() {
            if existing.epoch == cur_epoch && !existing.driver.is_finished() {
                return Ok((existing.send.clone(), existing.gen_id, true));
            }
            *guard = None;
        }

        #[cfg(target_pointer_width = "64")]
        const NAIVE_H2_STREAM_WINDOW: u32 = 2 * 1024 * 1024;
        #[cfg(not(target_pointer_width = "64"))]
        const NAIVE_H2_STREAM_WINDOW: u32 = 512 * 1024;

        #[cfg(target_pointer_width = "64")]
        const NAIVE_H2_CONN_WINDOW: u32 = 4 * 1024 * 1024;
        #[cfg(not(target_pointer_width = "64"))]
        const NAIVE_H2_CONN_WINDOW: u32 = 1024 * 1024;

        let (send, mut h2_conn) = tokio::time::timeout(
            self.dial_opts.connect_timeout,
            h2::client::Builder::new()
                .initial_window_size(NAIVE_H2_STREAM_WINDOW)
                .initial_connection_window_size(NAIVE_H2_CONN_WINDOW)
                .max_frame_size(32_768)
                .enable_push(false)
                .handshake(tls_stream),
        )
        .await
        .context("naive H2 handshake timeout")?
        .context("naive H2 handshake failed")?;

        let ping_pong = h2_conn.ping_pong();
        let driver = tokio::spawn(async move {
            let Some(mut pp) = ping_pong else {
                let _ = h2_conn.await;
                return;
            };
            let ping_fut = async move {
                let mut interval = tokio::time::interval(Duration::from_secs(30));
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                interval.tick().await;
                loop {
                    interval.tick().await;
                    if !matches!(
                        tokio::time::timeout(Duration::from_secs(10), pp.ping(h2::Ping::opaque()),)
                            .await,
                        Ok(Ok(_))
                    ) {
                        break;
                    }
                }
            };
            tokio::select! {
                _ = h2_conn => {}
                _ = ping_fut => {}
            }
        });
        let gen_id = self.conn_gen.fetch_add(1, Ordering::Relaxed);
        let cloned = send.clone();
        let now_epoch = self.net_epoch.load(Ordering::Acquire);
        if now_epoch == dial_epoch {
            *guard = Some(H2PooledConn {
                gen_id,
                epoch: dial_epoch,
                send,
                driver,
            });
        } else if guard.as_ref().is_some_and(|c| c.epoch != now_epoch) {
            *guard = None;
        }
        Ok((cloned, gen_id, false))
    }

    async fn evict_h2_slot(&self, slot: usize, gen_id: u64) {
        let mut guard = self.h2_pool[slot].lock().await;
        if guard.as_ref().is_some_and(|c| c.gen_id == gen_id) {
            // Dropping H2PooledConn does NOT abort `driver`, so in-flight streams finish cleanly.
            *guard = None;
        }
    }

    async fn dial_h2(&self, target: &TargetAddr) -> Result<ProxyStream> {
        let (_authority, uri) = validate_connect_authority(target)?;
        let slot = self.rr_idx.fetch_add(1, Ordering::Relaxed) % self.h2_pool.len();

        let mut last_err = None;
        let mut connected = None;
        for attempt in 0..2 {
            let (sender, gen_id, reused) = self.get_h2_sender(slot).await?;
            let ready = match tokio::time::timeout(self.dial_opts.connect_timeout, sender.ready())
                .await
                .context("naive H2 ready timeout")
                .and_then(|r| r.context("naive H2 connection not ready"))
            {
                Ok(r) => r,
                Err(e) => {
                    self.evict_h2_slot(slot, gen_id).await;
                    last_err = Some(e);
                    if attempt == 0 {
                        continue;
                    }
                    break;
                }
            };

            let pad_hdr = generate_naive_padding_header()?;
            let mut req_b = Request::builder()
                .method(Method::CONNECT)
                .uri(uri.clone())
                .header("padding", pad_hdr)
                .header("padding-type-request", "1, 0");

            if let Some(auth) = &self.auth_header {
                req_b = req_b.header("proxy-authorization", auth.as_str());
            }
            let mut has_ua = false;
            for (k, v) in &self.extra_headers {
                if k == http::header::USER_AGENT {
                    has_ua = true;
                }
                req_b = req_b.header(k, v);
            }
            if !has_ua {
                req_b = req_b.header(
                    "user-agent",
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36",
                );
            }

            let req = req_b.body(())?;
            let mut ready = ready;
            let (resp_fut, send_stream) = match ready.send_request(req, false) {
                Ok(pair) => pair,
                Err(e) => {
                    self.evict_h2_slot(slot, gen_id).await;
                    last_err = Some(anyhow::anyhow!("naive H2 CONNECT send_request failed: {e}"));
                    if attempt == 0 {
                        continue;
                    }
                    break;
                }
            };

            match tokio::time::timeout(self.dial_opts.connect_timeout, resp_fut).await {
                Ok(Ok(r)) => {
                    connected = Some((r, send_stream));
                    break;
                }
                Ok(Err(e)) => {
                    let is_conn_err = e.is_io() || e.is_go_away() || e.reason().is_none();
                    if is_conn_err {
                        self.evict_h2_slot(slot, gen_id).await;
                        last_err = Some(anyhow::anyhow!("naive H2 CONNECT response failed: {e}"));
                        if attempt == 0 && reused {
                            continue;
                        }
                    } else {
                        return Err(anyhow::anyhow!("naive H2 CONNECT response failed: {e}"));
                    }
                    break;
                }
                Err(_) => {
                    if attempt == 0 && reused {
                        self.evict_h2_slot(slot, gen_id).await;
                        last_err = Some(anyhow::anyhow!("naive H2 CONNECT response timeout"));
                        continue;
                    }
                    bail!("naive H2 CONNECT response timeout");
                }
            }
        }
        let (resp, send_stream) = connected.ok_or_else(|| {
            last_err.unwrap_or_else(|| anyhow::anyhow!("naive H2 CONNECT failed"))
        })?;

        if resp.status() != http::StatusCode::OK {
            bail!(
                "naive '{}' H2 CONNECT rejected with HTTP {}",
                self.tag,
                resp.status()
            );
        }

        let padding_enabled = negotiate_padding_from_h2_headers(resp.headers());
        let recv_stream = resp.into_body();
        let inner = NaiveH2Stream {
            send: send_stream,
            recv: recv_stream,
            rx_chunk: Bytes::new(),
            rx_pos: 0,
            read_eof: false,
            pending_err: None,
        };
        Ok(Box::new(NaivePaddedStream::new(inner, padding_enabled)) as ProxyStream)
    }

    async fn get_h3_session(&self, slot: usize) -> Result<(Arc<H3PooledConn>, bool)> {
        #[cfg(target_pointer_width = "64")]
        const NAIVE_H3_STREAM_RECV_WINDOW: u32 = 1024 * 1024;
        #[cfg(not(target_pointer_width = "64"))]
        const NAIVE_H3_STREAM_RECV_WINDOW: u32 = 512 * 1024;

        #[cfg(target_pointer_width = "64")]
        const NAIVE_H3_CONN_RECV_WINDOW: u32 = 4 * 1024 * 1024;
        #[cfg(not(target_pointer_width = "64"))]
        const NAIVE_H3_CONN_RECV_WINDOW: u32 = 1024 * 1024;

        #[cfg(target_pointer_width = "64")]
        const NAIVE_H3_SEND_WINDOW: u64 = 4 * 1024 * 1024;
        #[cfg(not(target_pointer_width = "64"))]
        const NAIVE_H3_SEND_WINDOW: u64 = 1024 * 1024;

        let dial_epoch = self.net_epoch.load(Ordering::Acquire);
        {
            let mut guard = self.h3_pool[slot].lock().await;
            if let Some(existing) = guard.as_ref() {
                if existing.epoch == dial_epoch && existing.conn.close_reason().is_none() {
                    return Ok((Arc::clone(existing), true));
                }
                *guard = None;
            }
        }
        // Resolve outside pool mutex so DNS domain_resolver detours cannot self-deadlock `h3_pool`.
        let addrs = resolve_target_with_opts(&self.server, &self.dial_opts).await?;
        let base_quic_crypto = self.h3_quic_crypto.as_ref().ok_or_else(|| {
            anyhow::anyhow!("naive '{}' H3 QUIC crypto unavailable in H2 mode", self.tag)
        })?;
        let quic_crypto = resolve_dynamic_quic_crypto(
            base_quic_crypto,
            self.h3_dynamic_ech.as_ref(),
            &self.dial_opts,
        )
        .await?;
        let mut guard = self.h3_pool[slot].lock().await;
        let cur_epoch = self.net_epoch.load(Ordering::Acquire);
        if let Some(existing) = guard.as_ref() {
            if existing.epoch == cur_epoch && existing.conn.close_reason().is_none() {
                return Ok((Arc::clone(existing), true));
            }
            *guard = None;
        }
        let mut transport = TransportConfig::default();
        transport.max_idle_timeout(Some(Duration::from_secs(30).try_into()?));
        transport.keep_alive_interval(Some(Duration::from_secs(10)));
        transport.max_concurrent_bidi_streams(0u32.into());
        transport.max_concurrent_uni_streams(16u32.into());
        transport.stream_receive_window(NAIVE_H3_STREAM_RECV_WINDOW.into());
        transport.receive_window(NAIVE_H3_CONN_RECV_WINDOW.into());
        transport.send_window(NAIVE_H3_SEND_WINDOW);
        match self
            .quic_congestion_control
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref()
        {
            None | Some("") | Some("bbr") => {
                transport.congestion_controller_factory(Arc::new(
                    quinn::congestion::BbrConfig::default(),
                ));
            }
            Some("new_reno") | Some("newreno") | Some("reno") => {
                transport.congestion_controller_factory(Arc::new(
                    quinn::congestion::NewRenoConfig::default(),
                ));
            }
            Some(_) => {
                transport.congestion_controller_factory(Arc::new(
                    quinn::congestion::CubicConfig::default(),
                ));
            }
        }
        let transport = Arc::new(transport);
        let label = format!("naive '{}'", self.tag);

        let sni_clean = self.sni.trim_start_matches('[').trim_end_matches(']');
        let total_budget = self
            .dial_opts
            .connect_timeout
            .saturating_mul(2)
            .clamp(Duration::from_secs(10), Duration::from_secs(30));
        let dial_deadline = tokio::time::Instant::now() + total_budget;
        let mut last_err = None;
        let mut connected = None;
        for server_sa in addrs {
            let remaining = dial_deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                last_err = Some(anyhow::anyhow!("naive QUIC dial deadline exceeded"));
                break;
            }
            let step_timeout = self.dial_opts.connect_timeout.min(remaining);
            let res = async {
                let tokio_udp = bind_udp_with_opts(server_sa.is_ipv6(), &self.dial_opts)?;
                let std_udp = tokio_udp.into_std()?;
                tune_udp_sockbuf(&std_udp);
                let ep_cfg = new_pure_endpoint_config()?;
                let endpoint = Endpoint::new(ep_cfg, None, std_udp, Arc::new(quinn::TokioRuntime))?;
                let conn = connect_quic_with_ech_retry(
                    &endpoint,
                    &quic_crypto,
                    Arc::clone(&transport),
                    server_sa,
                    sni_clean,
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
            .ok_or_else(|| last_err.unwrap_or_else(|| anyhow::anyhow!("naive QUIC dial failed")))?;

        // Open HTTP/3 client control stream (0x00) + empty SETTINGS frame (0x04, len 0).
        // Keeping QPACK_MAX_TABLE_CAPACITY=0 (default) ensures server uses static QPACK only.
        let mut ctrl = tokio::time::timeout(self.dial_opts.connect_timeout, conn.open_uni())
            .await
            .context("naive H3 open control uni timeout")?
            .context("naive H3 open control uni")?;
        tokio::time::timeout(
            self.dial_opts.connect_timeout,
            ctrl.write_all(&[0x00, 0x04, 0x00]),
        )
        .await
        .context("naive H3 write SETTINGS timeout")?
        .context("naive H3 write SETTINGS failed")?;

        // Drain server unidirectional HTTP/3 control / QPACK streams in background with bounded concurrency.
        let conn_bg = conn.clone();
        let uni_drain = tokio::spawn(async move {
            let sem = Arc::new(tokio::sync::Semaphore::new(16));
            while let Ok(mut uni) = conn_bg.accept_uni().await {
                let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                    continue;
                };
                tokio::spawn(async move {
                    let _permit = permit;
                    let mut discard = vec![0u8; 2048];
                    // RFC 9114 §6.2.1: HTTP/3 control & QPACK uni streams stay open for the
                    // entire connection lifetime; NEVER timeout/drop `uni` early or Quinn sends
                    // `STOP_SENDING` triggering `H3_CLOSED_CRITICAL_STREAM (0x104)`.
                    while let Ok(Some(_)) = uni.read(&mut discard).await {}
                });
            }
        });

        let gen_id = self.conn_gen.fetch_add(1, Ordering::Relaxed);
        let sess = Arc::new(H3PooledConn {
            gen_id,
            epoch: dial_epoch,
            _endpoint: endpoint,
            _ctrl: ctrl,
            conn,
            uni_drain,
        });
        let now_epoch = self.net_epoch.load(Ordering::Acquire);
        if now_epoch == dial_epoch {
            *guard = Some(Arc::clone(&sess));
        } else if guard.as_ref().is_some_and(|c| c.epoch != now_epoch) {
            *guard = None;
        }
        Ok((sess, false))
    }

    async fn evict_h3_slot(&self, slot: usize, gen_id: u64) {
        let mut guard = self.h3_pool[slot].lock().await;
        if guard.as_ref().is_some_and(|c| c.gen_id == gen_id) {
            *guard = None;
        }
    }

    async fn dial_h3(&self, target: &TargetAddr) -> Result<ProxyStream> {
        let (authority, _uri) = validate_connect_authority(target)?;
        let slot = self.rr_idx.fetch_add(1, Ordering::Relaxed) % self.h3_pool.len();
        let pad_hdr = generate_naive_padding_header()?;

        let extra_cap: usize = self
            .extra_headers
            .iter()
            .map(|(k, v)| k.as_str().len() + v.len() + 8)
            .sum();
        let auth_cap = self.auth_header.as_ref().map_or(0, |a| 28 + a.len());
        let hdr_cap = 220 + authority.len() + pad_hdr.len() + auth_cap + extra_cap;
        let mut hdr_block = zeroize::Zeroizing::new(Vec::with_capacity(hdr_cap));
        // QPACK header block prefix: Required Insert Count = 0, Delta Base = 0
        hdr_block.extend_from_slice(&[0x00, 0x00]);
        // Static indexed `:method = CONNECT` (RFC 9204 Appendix A, index 15 => 0xC0 | 15 = 0xCF)
        hdr_block.push(0xCF);
        // Literal field line with static name ref `:authority` (index 0 => 0x50)
        hdr_block.push(0x50);
        qpack_write_str_plain(&mut hdr_block, &authority);
        qpack_write_literal(&mut hdr_block, "padding", &pad_hdr);
        qpack_write_literal(&mut hdr_block, "padding-type-request", "1, 0");
        if let Some(auth) = &self.auth_header {
            qpack_write_literal(&mut hdr_block, "proxy-authorization", auth.as_str());
        }
        let mut has_ua = false;
        for (k, v) in &self.extra_headers {
            let name_lower = k.as_str().to_ascii_lowercase();
            if name_lower == "user-agent" {
                has_ua = true;
            }
            if let Ok(val_str) = v.to_str() {
                qpack_write_literal(&mut hdr_block, &name_lower, val_str);
            }
        }
        if !has_ua {
            qpack_write_literal(
                &mut hdr_block,
                "user-agent",
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36",
            );
        }

        let mut frame = zeroize::Zeroizing::new(Vec::with_capacity(16 + hdr_block.len()));
        write_quic_varint(&mut frame, H3_FRAME_HEADERS);
        write_quic_varint(&mut frame, hdr_block.len() as u64);
        frame.extend_from_slice(&hdr_block);

        for attempt in 0..2 {
            let (sess, reused) = self.get_h3_session(slot).await?;
            let gen_id = sess.gen_id;
            let rx_before = sess.conn.stats().udp_rx.datagrams;
            let open_res =
                tokio::time::timeout(self.dial_opts.connect_timeout, sess.conn.open_bi())
                    .await
                    .context("naive H3 open_bi timeout")
                    .and_then(|r| r.context("naive H3 open_bi failed"));
            let (mut send, mut recv) = match open_res {
                Ok(pair) => pair,
                Err(e) => {
                    self.evict_h3_slot(slot, gen_id).await;
                    if attempt == 0 && reused {
                        continue;
                    }
                    return Err(e);
                }
            };

            match tokio::time::timeout(self.dial_opts.connect_timeout, send.write_all(&frame)).await
            {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    let conn_dead = sess.conn.close_reason().is_some()
                        || matches!(e, quinn::WriteError::ConnectionLost(_));
                    if conn_dead {
                        self.evict_h3_slot(slot, gen_id).await;
                        if attempt == 0 && reused {
                            continue;
                        }
                    }
                    return Err(
                        anyhow::Error::new(e).context("naive H3 write CONNECT HEADERS failed")
                    );
                }
                Err(_) => {
                    let session_dead = sess.conn.close_reason().is_some()
                        || sess.conn.stats().udp_rx.datagrams == rx_before;
                    if session_dead {
                        self.evict_h3_slot(slot, gen_id).await;
                        if attempt == 0 && reused {
                            continue;
                        }
                    }
                    bail!("naive H3 write CONNECT HEADERS timeout");
                }
            }

            // Read HTTP/3 response HEADERS frame (rejecting unexpected DATA before HEADERS).
            // Evict & retry once if a reused pooled QUIC session died silently after `open_bi()`,
            // while preserving healthy sessions when only a remote target is slow/blackholed
            // or a single stream is reset.
            async fn read_quinn_varint(recv: &mut QuicRecvStream) -> Result<u64> {
                let mut first = [0u8; 1];
                recv.read_exact(&mut first).await?;
                let prefix = first[0] >> 6;
                let len = 1usize << prefix;
                let mut v = u64::from(first[0] & 0x3f);
                if len > 1 {
                    let mut rest = [0u8; 7];
                    recv.read_exact(&mut rest[..len - 1]).await?;
                    for &b in &rest[..len - 1] {
                        v = (v << 8) | u64::from(b);
                    }
                }
                Ok(v)
            }
            let (status, padding_enabled) =
                match tokio::time::timeout(self.dial_opts.connect_timeout, async {
                    const MAX_H3_RESPONSE_FRAMES: usize = 32;
                    for _ in 0..MAX_H3_RESPONSE_FRAMES {
                        let ftype = read_quinn_varint(&mut recv).await?;
                        // RFC 9114 §7.2: reject control-only and reserved HTTP/2 frame types.
                        if matches!(
                            ftype,
                            0x02 | 0x03 | 0x04 | 0x05 | 0x06 | 0x07 | 0x08 | 0x09 | 0x0d
                        ) {
                            bail!("naive H3 forbidden frame type 0x{ftype:x} on CONNECT stream");
                        }
                        let flen = read_quinn_varint(&mut recv).await?;
                        if flen > 65_536 {
                            bail!("naive H3 response frame too large ({flen})");
                        }
                        if ftype == H3_FRAME_DATA {
                            bail!("naive H3 unexpected DATA frame before response HEADERS");
                        }
                        if ftype == H3_FRAME_HEADERS {
                            let mut body = vec![0u8; flen as usize];
                            recv.read_exact(&mut body).await?;
                            return parse_h3_connect_response(&body);
                        }
                        let mut rem = flen as usize;
                        let mut scratch = [0u8; 512];
                        while rem > 0 {
                            let take = rem.min(scratch.len());
                            recv.read_exact(&mut scratch[..take]).await?;
                            rem -= take;
                        }
                    }
                    bail!("naive H3 exceeded {MAX_H3_RESPONSE_FRAMES} frames before HEADERS")
                })
                .await
                {
                    Ok(Ok(pair)) => pair,
                    Ok(Err(e)) => {
                        let conn_lost = sess.conn.close_reason().is_some()
                            || e.chain().any(|cause| {
                                cause
                                    .downcast_ref::<quinn::ReadExactError>()
                                    .is_some_and(|re| {
                                        matches!(
                                            re,
                                            quinn::ReadExactError::ReadError(
                                                quinn::ReadError::ConnectionLost(_)
                                            )
                                        )
                                    })
                                    || cause.downcast_ref::<quinn::ReadError>().is_some_and(|re| {
                                        matches!(re, quinn::ReadError::ConnectionLost(_))
                                    })
                            });
                        if conn_lost {
                            self.evict_h3_slot(slot, gen_id).await;
                            if attempt == 0 && reused {
                                continue;
                            }
                        }
                        return Err(e);
                    }
                    Err(_) => {
                        let session_dead = sess.conn.close_reason().is_some()
                            || sess.conn.stats().udp_rx.datagrams == rx_before;
                        if session_dead {
                            self.evict_h3_slot(slot, gen_id).await;
                            if attempt == 0 && reused {
                                continue;
                            }
                        }
                        bail!("naive H3 CONNECT response timeout");
                    }
                };

            if status != 200 {
                bail!(
                    "naive '{}' H3 CONNECT rejected with HTTP {status}",
                    self.tag
                );
            }

            let inner = NaiveH3Stream {
                _session: sess,
                send,
                recv,
                tx_buf: Vec::new(),
                tx_pos: 0,
                rx_state: H3RxState::ReadType {
                    buf: [0u8; 8],
                    pos: 0,
                    need: None,
                },
                rx_frame_type: 0,
                rx_frame_rem: 0,
            };
            return Ok(Box::new(NaivePaddedStream::new(inner, padding_enabled)) as ProxyStream);
        }
        unreachable!()
    }
}

impl Outbound for NaiveOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        if self.quic { "NaiveQUIC" } else { "Naive" }
    }

    fn supports_udp(&self) -> bool {
        self.udp_over_tcp
    }

    fn detour_tag(&self) -> Option<&str> {
        self.dial_opts.detour_tag()
    }

    fn on_network_change(&self) {
        self.net_epoch.fetch_add(1, Ordering::AcqRel);
        for slot in &self.h2_pool {
            let evicted = if let Ok(mut guard) = slot.try_lock() {
                let cur_epoch = self.net_epoch.load(Ordering::Acquire);
                if guard
                    .as_ref()
                    .is_some_and(|c| c.epoch != cur_epoch || c.driver.is_finished())
                {
                    guard.take()
                } else {
                    None
                }
            } else {
                None
            };
            drop(evicted);
        }
        for slot in &self.h3_pool {
            let evicted = if let Ok(mut guard) = slot.try_lock() {
                let cur_epoch = self.net_epoch.load(Ordering::Acquire);
                if guard
                    .as_ref()
                    .is_some_and(|c| c.epoch != cur_epoch || c.conn.close_reason().is_some())
                {
                    guard.take()
                } else {
                    None
                }
            } else {
                None
            };
            drop(evicted);
        }
    }

    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
        Box::pin(async move {
            if self.quic {
                self.dial_h3(target).await
            } else {
                self.dial_h2(target).await
            }
        })
    }

    fn dial_udp<'a>(
        &'a self,
        _target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
        Box::pin(async move {
            if !self.udp_over_tcp {
                bail!(
                    "naive '{}' UDP is disabled (set udp_over_tcp: true for sing-box UoT v2 server)",
                    self.tag
                );
            }
            let uot_target = TargetAddr::Domain(UOT_V2_MAGIC_HOST.to_string(), 0);
            let mut stream = if self.quic {
                self.dial_h3(&uot_target).await?
            } else {
                self.dial_h2(&uot_target).await?
            };
            // sing-box UoT v2 request header: is_connect = 0 || SocksaddrSerializer(0.0.0.0:0)
            // Note: per SagerNet/sing/common/uot, the initial Request header uses SOCKS5 ATYP (0x01=IPv4),
            // whereas subsequent per-packet headers use uot.AddrParser ATYP (0x00=IPv4, 0x01=IPv6, 0x02=Domain).
            let mut req_hdr = Vec::with_capacity(8);
            encode_uot_v2_request_header(&mut req_hdr)?;
            tokio::time::timeout(self.dial_opts.connect_timeout, async {
                stream.write_all(&req_hdr).await?;
                stream.flush().await
            })
            .await
            .context("naive UoT v2 request header timeout")?
            .context("naive UoT v2 request header write failed")?;
            let (r, w) = tokio::io::split(stream);
            Ok(Box::new(UotV2PacketStream {
                reader: Mutex::new(crate::replay::ReplayReader::new(r)),
                writer: Mutex::new(crate::replay::CancelSafeFrameWriter::new(w)),
            }) as Box<dyn PacketStream>)
        })
    }
}

fn parse_uot_enabled(val: &Option<serde_json::Value>) -> bool {
    match val {
        Some(serde_json::Value::Bool(b)) => *b,
        Some(serde_json::Value::Object(map)) => map
            .get("enabled")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        _ => false,
    }
}

fn format_connect_authority(target: &TargetAddr) -> String {
    match target {
        TargetAddr::Ip(sa) => sa.to_string(),
        TargetAddr::Domain(host, port) => {
            let clean = host.trim_start_matches('[').trim_end_matches(']');
            if clean.parse::<Ipv6Addr>().is_ok() {
                format!("[{clean}]:{port}")
            } else {
                format!("{clean}:{port}")
            }
        }
    }
}

fn validate_connect_authority(target: &TargetAddr) -> Result<(String, Uri)> {
    let authority = format_connect_authority(target);
    let uri = Uri::builder()
        .authority(authority.as_str())
        .build()
        .with_context(|| format!("invalid CONNECT authority '{authority}'"))?;
    let auth = uri
        .authority()
        .ok_or_else(|| anyhow::anyhow!("missing CONNECT authority '{authority}'"))?;
    if auth.host().is_empty() || auth.as_str().contains('@') {
        bail!("invalid CONNECT authority '{authority}'");
    }
    Ok((authority, uri))
}

/// Generates a NaiveProxy / Caddy `forwardproxy` non-Huffman `Padding` header value
/// (`16` random chars from `"!#$()+<>?@[]^`{}"` + `14..45` `'~'` chars, length `30..61`).
fn generate_naive_padding_header() -> Result<String> {
    const NON_HUFFMAN: &[u8; 16] = b"!#$()+<>?@[]^`{}";
    let mut rnd = [0u8; 9];
    random_bytes(&mut rnd)?;
    let extra = (rnd[8] % 32) as usize;
    let total = 30 + extra;
    let mut out = Vec::with_capacity(total);
    let mut bits = u64::from_le_bytes(rnd[..8].try_into().unwrap());
    for _ in 0..16 {
        out.push(NON_HUFFMAN[(bits & 0x0f) as usize]);
        bits >>= 4;
    }
    out.resize(total, b'~');
    Ok(String::from_utf8(out).expect("ASCII"))
}

fn negotiate_padding_from_h2_headers(headers: &http::HeaderMap) -> bool {
    if let Some(val) = headers
        .get("padding-type-reply")
        .and_then(|v| v.to_str().ok())
    {
        return val.trim() == "1";
    }
    headers
        .get("padding")
        .map(|v| !v.is_empty())
        .unwrap_or(false)
}

// ---- HTTP/2 CONNECT bidirectional stream ----

struct NaiveH2Stream {
    send: H2SendStream<Bytes>,
    recv: H2RecvStream,
    rx_chunk: Bytes,
    rx_pos: usize,
    read_eof: bool,
    pending_err: Option<io::Error>,
}

impl AsyncRead for NaiveH2Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.as_mut().get_mut();
        let start_filled = buf.filled().len();
        if this.rx_pos < this.rx_chunk.len() {
            let avail = &this.rx_chunk[this.rx_pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            this.rx_pos += n;
            if this.rx_pos == this.rx_chunk.len() {
                this.rx_chunk = Bytes::new();
                this.rx_pos = 0;
            }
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
        if this.read_eof {
            return Poll::Ready(Ok(()));
        }

        let mut frames = 0usize;
        while buf.remaining() > 0 && frames < 32 {
            match this.recv.poll_data(cx) {
                Poll::Pending => {
                    if buf.filled().len() > start_filled {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Pending;
                }
                Poll::Ready(None) => {
                    this.read_eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(e))) => {
                    this.read_eof = true;
                    let err = io::Error::new(io::ErrorKind::BrokenPipe, e.to_string());
                    if buf.filled().len() > start_filled {
                        this.pending_err = Some(err);
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(err));
                }
                Poll::Ready(Some(Ok(chunk))) => {
                    frames += 1;
                    if chunk.is_empty() {
                        continue;
                    }
                    let _ = this.recv.flow_control().release_capacity(chunk.len());
                    let n = chunk.len().min(buf.remaining());
                    buf.put_slice(&chunk[..n]);
                    if n < chunk.len() {
                        this.rx_chunk = chunk;
                        this.rx_pos = n;
                        break;
                    }
                }
            }
        }
        if buf.filled().len() > start_filled {
            Poll::Ready(Ok(()))
        } else {
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

impl AsyncWrite for NaiveH2Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let chunk_len = buf.len().min(32_768);
        loop {
            this.send.reserve_capacity(chunk_len);
            match this.send.poll_capacity(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "naive H2 send stream closed",
                    )));
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        e.to_string(),
                    )));
                }
                Poll::Ready(Some(Ok(0))) => continue,
                Poll::Ready(Some(Ok(cap))) => {
                    let n = cap.min(chunk_len);
                    this.send
                        .send_data(Bytes::copy_from_slice(&buf[..n]), false)
                        .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
                    return Poll::Ready(Ok(n));
                }
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let _ = self.as_mut().get_mut().send.send_data(Bytes::new(), true);
        Poll::Ready(Ok(()))
    }
}

// ---- HTTP/3 CONNECT DATA-framed bidirectional stream ----

enum H3RxState {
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

struct NaiveH3Stream {
    // Keeps H3 control stream (_ctrl), uni_drain, and Endpoint alive while any tunnel uses this QUIC conn.
    _session: Arc<H3PooledConn>,
    send: QuicSendStream,
    recv: QuicRecvStream,
    tx_buf: Vec<u8>,
    tx_pos: usize,
    rx_state: H3RxState,
    rx_frame_type: u64,
    rx_frame_rem: u64,
}

impl NaiveH3Stream {
    fn poll_flush_tx(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        while self.tx_pos < self.tx_buf.len() {
            match Pin::new(&mut self.send).poll_write(cx, &self.tx_buf[self.tx_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e.into())),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "naive H3 QUIC send stream closed",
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

fn poll_read_h3_connect<R: AsyncRead + Unpin>(
    recv: &mut R,
    rx_state: &mut H3RxState,
    rx_frame_type: &mut u64,
    rx_frame_rem: &mut u64,
    cx: &mut TaskContext<'_>,
    buf: &mut ReadBuf<'_>,
) -> Poll<io::Result<()>> {
    const MAX_H3_POLL_STEPS: usize = 64;
    const MAX_H3_SKIP_FRAME_BYTES: u64 = 65_536;
    if buf.remaining() == 0 {
        return Poll::Ready(Ok(()));
    }
    let mut steps = 0usize;
    loop {
        if steps >= MAX_H3_POLL_STEPS {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        steps += 1;
        match rx_state {
            H3RxState::ReadType {
                buf: vbuf,
                pos,
                need,
            } => {
                let want = need.unwrap_or(1);
                let mut sub = ReadBuf::new(&mut vbuf[*pos..want]);
                match Pin::new(&mut *recv).poll_read(cx, &mut sub) {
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
                            *rx_frame_type = decode_quic_varint(&vbuf[..*pos]);
                            // RFC 9114 §7.2: fail fast on control-only or reserved HTTP/2 frames.
                            if matches!(
                                *rx_frame_type,
                                0x02 | 0x03 | 0x04 | 0x05 | 0x06 | 0x07 | 0x08 | 0x09 | 0x0d
                            ) {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!(
                                        "naive H3 unexpected frame type 0x{:x} on CONNECT stream",
                                        *rx_frame_type
                                    ),
                                )));
                            }
                            *rx_state = H3RxState::ReadLen {
                                buf: [0u8; 8],
                                pos: 0,
                                need: None,
                            };
                        }
                    }
                }
            }
            H3RxState::ReadLen {
                buf: vbuf,
                pos,
                need,
            } => {
                let want = need.unwrap_or(1);
                let mut sub = ReadBuf::new(&mut vbuf[*pos..want]);
                match Pin::new(&mut *recv).poll_read(cx, &mut sub) {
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
                            *rx_frame_rem = decode_quic_varint(&vbuf[..*pos]);
                            if *rx_frame_rem == 0 {
                                *rx_state = H3RxState::ReadType {
                                    buf: [0u8; 8],
                                    pos: 0,
                                    need: None,
                                };
                            } else if *rx_frame_type == H3_FRAME_DATA {
                                *rx_state = H3RxState::ReadData;
                            } else {
                                if *rx_frame_rem > MAX_H3_SKIP_FRAME_BYTES {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        format!(
                                            "naive H3 non-DATA frame too large ({} bytes)",
                                            *rx_frame_rem
                                        ),
                                    )));
                                }
                                *rx_state = H3RxState::SkipFrame;
                            }
                        }
                    }
                }
            }
            H3RxState::ReadData => {
                let limit = (*rx_frame_rem).min(buf.remaining() as u64) as usize;
                let dst = buf.initialize_unfilled_to(limit);
                let mut sub = ReadBuf::new(dst);
                match Pin::new(&mut *recv).poll_read(cx, &mut sub) {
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
                        *rx_frame_rem -= n as u64;
                        if *rx_frame_rem == 0 {
                            *rx_state = H3RxState::ReadType {
                                buf: [0u8; 8],
                                pos: 0,
                                need: None,
                            };
                        }
                        return Poll::Ready(Ok(()));
                    }
                }
            }
            H3RxState::SkipFrame => {
                let mut scratch = [0u8; 512];
                let limit = (*rx_frame_rem).min(scratch.len() as u64) as usize;
                let mut sub = ReadBuf::new(&mut scratch[..limit]);
                match Pin::new(&mut *recv).poll_read(cx, &mut sub) {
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
                        *rx_frame_rem -= n as u64;
                        if *rx_frame_rem == 0 {
                            *rx_state = H3RxState::ReadType {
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

impl AsyncRead for NaiveH3Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        poll_read_h3_connect(
            &mut this.recv,
            &mut this.rx_state,
            &mut this.rx_frame_type,
            &mut this.rx_frame_rem,
            cx,
            buf,
        )
    }
}

impl AsyncWrite for NaiveH3Stream {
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
        let take = buf.len().min(16_384);
        write_quic_varint(&mut this.tx_buf, H3_FRAME_DATA);
        write_quic_varint(&mut this.tx_buf, take as u64);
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
        let _ = this.send.finish();
        Poll::Ready(Ok(()))
    }
}

// ---- NaiveProxy Variant1 Padding Wrapper (first 8 reads & writes) ----

enum RxPadState {
    Header { buf: [u8; 3], filled: usize },
    Payload { left: usize, pad_after: usize },
    SkipPad(usize),
}

pub(crate) struct NaivePaddedStream<S> {
    inner: S,
    tx_paddings_left: usize,
    rx_paddings_left: usize,
    tx_buf: Vec<u8>,
    tx_pos: usize,
    rx_state: RxPadState,
}

impl<S> NaivePaddedStream<S> {
    pub(crate) fn new(inner: S, padding_enabled: bool) -> Self {
        let count = if padding_enabled {
            NUM_FIRST_PADDINGS
        } else {
            0
        };
        Self {
            inner,
            tx_paddings_left: count,
            rx_paddings_left: count,
            tx_buf: Vec::new(),
            tx_pos: 0,
            rx_state: RxPadState::Header {
                buf: [0u8; 3],
                filled: 0,
            },
        }
    }

    fn poll_flush_tx(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        while self.tx_pos < self.tx_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.tx_buf[self.tx_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "naive underlying stream closed during padding flush",
                    )));
                }
                Poll::Ready(Ok(n)) => self.tx_pos += n,
            }
        }
        if self.tx_paddings_left == 0 {
            self.tx_buf = Vec::new();
        } else {
            self.tx_buf.clear();
        }
        self.tx_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for NaivePaddedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.as_mut().get_mut();
        if this.rx_paddings_left == 0 {
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }

        loop {
            if this.rx_paddings_left == 0 {
                return Pin::new(&mut this.inner).poll_read(cx, buf);
            }
            match &mut this.rx_state {
                RxPadState::Header { buf: hbuf, filled } => {
                    let mut sub = ReadBuf::new(&mut hbuf[*filled..3]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut sub) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = sub.filled().len();
                            if n == 0 {
                                if *filled == 0 {
                                    return Poll::Ready(Ok(()));
                                }
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "truncated Naive Variant1 padding header",
                                )));
                            }
                            *filled += n;
                            if *filled == 3 {
                                let orig_len = ((hbuf[0] as usize) << 8) | (hbuf[1] as usize);
                                let pad_len = hbuf[2] as usize;
                                if orig_len > 0 {
                                    this.rx_state = RxPadState::Payload {
                                        left: orig_len,
                                        pad_after: pad_len,
                                    };
                                } else if pad_len > 0 {
                                    this.rx_state = RxPadState::SkipPad(pad_len);
                                } else {
                                    this.rx_paddings_left -= 1;
                                    this.rx_state = RxPadState::Header {
                                        buf: [0u8; 3],
                                        filled: 0,
                                    };
                                }
                            }
                        }
                    }
                }
                RxPadState::Payload { left, pad_after } => {
                    let limit = (*left).min(buf.remaining());
                    let dst = buf.initialize_unfilled_to(limit);
                    let mut sub = ReadBuf::new(dst);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut sub) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = sub.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "truncated Naive Variant1 padded payload",
                                )));
                            }
                            buf.advance(n);
                            *left -= n;
                            if *left == 0 {
                                let pad = *pad_after;
                                if pad > 0 {
                                    this.rx_state = RxPadState::SkipPad(pad);
                                } else {
                                    this.rx_paddings_left -= 1;
                                    this.rx_state = RxPadState::Header {
                                        buf: [0u8; 3],
                                        filled: 0,
                                    };
                                }
                            }
                            return Poll::Ready(Ok(()));
                        }
                    }
                }
                RxPadState::SkipPad(left) => {
                    let mut junk = [0u8; 256];
                    let limit = (*left).min(junk.len());
                    let mut sub = ReadBuf::new(&mut junk[..limit]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut sub) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = sub.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "truncated Naive Variant1 trailing padding",
                                )));
                            }
                            *left -= n;
                            if *left == 0 {
                                this.rx_paddings_left -= 1;
                                this.rx_state = RxPadState::Header {
                                    buf: [0u8; 3],
                                    filled: 0,
                                };
                            }
                        }
                    }
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for NaivePaddedStream<S> {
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
        if this.tx_paddings_left == 0 {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }

        let mut r = [0u8; 1];
        let _ = random_bytes(&mut r);
        let pad_len = r[0];
        let max_payload = (65_535usize - 3 - pad_len as usize).min(MAX_NAIVE_PAD_CHUNK);
        let take = buf.len().min(max_payload);

        this.tx_buf.reserve(3 + take + pad_len as usize);
        this.tx_buf.push((take >> 8) as u8);
        this.tx_buf.push((take & 0xff) as u8);
        this.tx_buf.push(pad_len);
        this.tx_buf.extend_from_slice(&buf[..take]);
        this.tx_buf
            .resize(this.tx_buf.len() + pad_len as usize, 0u8);
        this.tx_paddings_left -= 1;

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
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        match this.poll_flush_tx(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

// ---- Optional sing-box UoT v2 over Naive CONNECT ----

struct UotV2PacketStream<R = ReadHalf<ProxyStream>, W = WriteHalf<ProxyStream>> {
    reader: Mutex<crate::replay::ReplayReader<R>>,
    writer: Mutex<crate::replay::CancelSafeFrameWriter<W>>,
}

/// Encodes the sing-box UoT v2 request header (`is_connect = 0` + `SocksaddrSerializer(0.0.0.0:0)`).
/// Upstream `SagerNet/sing/common/uot/protocol.go` uses SOCKS5 ATYPs (`0x01=IPv4`) for `Request.Destination`,
/// distinct from `uot.AddrParser` (`0x00=IPv4`) used for per-packet headers inside `UotV2PacketStream`.
fn encode_uot_v2_request_header(out: &mut Vec<u8>) -> io::Result<()> {
    out.push(0x00); // is_connect = 0 (multi-destination packet mode)
    TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)).encode_socks5(out)
}

/// Encodes `TargetAddr` in sing-box `SagerNet/sing/common/uot` `AddrParser` wire format
/// (`0x00=IPv4`, `0x01=IPv6`, `0x02=Domain`, followed by `port` in big-endian).
fn encode_uot_addr(target: &TargetAddr, out: &mut Vec<u8>) -> io::Result<()> {
    match target {
        TargetAddr::Ip(SocketAddr::V4(v4)) => {
            out.push(UOT_ATYP_IPV4);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        TargetAddr::Ip(SocketAddr::V6(v6)) => {
            out.push(UOT_ATYP_IPV6);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
        TargetAddr::Domain(host, port) => {
            let b = host.as_bytes();
            if b.is_empty() || b.len() > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "UoT v2 domain must be 1..=255 bytes",
                ));
            }
            out.push(UOT_ATYP_DOMAIN);
            out.push(b.len() as u8);
            out.extend_from_slice(b);
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
    Ok(())
}

async fn decode_uot_addr_async<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<TargetAddr> {
    let mut atyp = [0u8; 1];
    r.read_exact(&mut atyp).await?;
    match atyp[0] {
        UOT_ATYP_IPV4 => {
            let mut buf = [0u8; 6];
            r.read_exact(&mut buf).await?;
            let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            Ok(TargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), port)))
        }
        UOT_ATYP_IPV6 => {
            let mut buf = [0u8; 18];
            r.read_exact(&mut buf).await?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[..16]);
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            Ok(TargetAddr::Ip(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(octets)),
                port,
            )))
        }
        UOT_ATYP_DOMAIN => {
            let mut len_b = [0u8; 1];
            r.read_exact(&mut len_b).await?;
            let dlen = len_b[0] as usize;
            if dlen == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "empty domain in UoT v2 address",
                ));
            }
            let mut buf = vec![0u8; dlen + 2];
            r.read_exact(&mut buf).await?;
            let host = String::from_utf8(buf[..dlen].to_vec()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 in UoT v2 domain")
            })?;
            let port = u16::from_be_bytes([buf[dlen], buf[dlen + 1]]);
            Ok(TargetAddr::Domain(host, port))
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported UoT v2 ATYP {other:#04x}"),
        )),
    }
}

impl<R, W> PacketStream for UotV2PacketStream<R, W>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    fn send_to<'a>(
        &'a self,
        data: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            if data.len() > u16::MAX as usize {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "UoT v2 datagram exceeds u16::MAX",
                ));
            }
            let mut w = self.writer.lock().await;
            w.write_frame_with(|pkt| {
                pkt.reserve(32 + data.len());
                encode_uot_addr(target, pkt)?;
                pkt.extend_from_slice(&(data.len() as u16).to_be_bytes());
                pkt.extend_from_slice(data);
                Ok(())
            })
            .await?;
            Ok(data.len())
        })
    }

    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, TargetAddr)>> {
        Box::pin(async move {
            let mut r = self.reader.lock().await;
            r.begin();
            let addr = decode_uot_addr_async(&mut *r).await?;
            let mut len_b = [0u8; 2];
            r.read_exact(&mut len_b).await?;
            let len = u16::from_be_bytes(len_b) as usize;
            let n = if len <= buf.len() {
                r.read_exact(&mut buf[..len]).await?;
                len
            } else {
                r.read_exact(buf).await?;
                let mut rem = len - buf.len();
                let mut discard = vec![0u8; rem.min(4096)];
                while rem > 0 {
                    let want = rem.min(discard.len());
                    r.read_exact(&mut discard[..want]).await?;
                    rem -= want;
                }
                buf.len()
            };
            r.commit();
            Ok((n, addr))
        })
    }
}

// ---- QUIC Varint & QPACK static/literal helpers for HTTP/3 CONNECT ----

fn write_quic_varint(out: &mut Vec<u8>, v: u64) {
    if v < (1 << 6) {
        out.push(v as u8);
    } else if v < (1 << 14) {
        out.extend_from_slice(&(((v as u16) | 0x4000).to_be_bytes()));
    } else if v < (1 << 30) {
        out.extend_from_slice(&(((v as u32) | 0x8000_0000).to_be_bytes()));
    } else {
        out.extend_from_slice(&((v | 0xC000_0000_0000_0000).to_be_bytes()));
    }
}

fn decode_quic_varint(bytes: &[u8]) -> u64 {
    let mut v = (bytes[0] & 0x3f) as u64;
    for &b in &bytes[1..] {
        v = (v << 8) | (b as u64);
    }
    v
}

fn qpack_write_int(out: &mut Vec<u8>, prefix_mask: u8, prefix_bits: u8, mut val: usize) {
    let max_pref = (1usize << prefix_bits) - 1;
    if val < max_pref {
        out.push(prefix_mask | (val as u8));
        return;
    }
    out.push(prefix_mask | (max_pref as u8));
    val -= max_pref;
    while val >= 128 {
        out.push(((val & 0x7f) as u8) | 0x80);
        val >>= 7;
    }
    out.push(val as u8);
}

fn qpack_write_str_plain(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    qpack_write_int(out, 0x00, 7, bytes.len());
    out.extend_from_slice(bytes);
}

fn qpack_write_literal(out: &mut Vec<u8>, name_lower: &str, val: &str) {
    let nb = name_lower.as_bytes();
    // Literal Field Line With Literal Name: 001 N=0 H=0 NameLen(3+)
    qpack_write_int(out, 0x20, 3, nb.len());
    out.extend_from_slice(nb);
    qpack_write_str_plain(out, val);
}

fn qpack_read_int(data: &[u8], pos: &mut usize, prefix_bits: u8) -> Option<usize> {
    if *pos >= data.len() {
        return None;
    }
    let max_pref = (1usize << prefix_bits) - 1;
    let mut val = (data[*pos] as usize) & max_pref;
    *pos += 1;
    if val < max_pref {
        return Some(val);
    }
    let mut shift = 0u32;
    loop {
        if *pos >= data.len() || shift >= 28 {
            return None;
        }
        let b = data[*pos];
        *pos += 1;
        val = val.checked_add(((b & 0x7f) as usize).checked_shl(shift)?)?;
        if b & 0x80 == 0 {
            return Some(val);
        }
        shift += 7;
    }
}

fn qpack_read_str(data: &[u8], pos: &mut usize, prefix_bits: u8) -> Option<String> {
    if *pos >= data.len() {
        return None;
    }
    let huffman = (data[*pos] & (1u8 << prefix_bits)) != 0;
    let len = qpack_read_int(data, pos, prefix_bits)?;
    let end = (*pos).checked_add(len)?;
    if end > data.len() {
        return None;
    }
    let slice = &data[*pos..end];
    *pos = end;
    if huffman {
        hpack_huff_decode_ascii(slice)
    } else {
        Some(String::from_utf8_lossy(slice).into_owned())
    }
}

/// Parses an HTTP/3 QPACK response header section for CONNECT (`:status`, `padding`, `padding-type-reply`).
fn parse_h3_connect_response(sec: &[u8]) -> Result<(u16, bool)> {
    let mut pos = 0usize;
    let ric = qpack_read_int(sec, &mut pos, 8)
        .ok_or_else(|| anyhow::anyhow!("bad QPACK required insert count"))?;
    if ric != 0 {
        bail!("unsupported QPACK dynamic table reference (ric={ric})");
    }
    let _db =
        qpack_read_int(sec, &mut pos, 7).ok_or_else(|| anyhow::anyhow!("bad QPACK delta base"))?;

    let mut status: Option<u16> = None;
    let mut headers_map: HashMap<String, String> = HashMap::new();

    while pos < sec.len() {
        let b = sec[pos];
        if b & 0x80 != 0 {
            // Indexed Field Line (T=1 static table; dynamic table forbidden when ric == 0)
            let is_static = (b & 0x40) != 0;
            if !is_static {
                bail!("unexpected QPACK dynamic indexed reference with ric=0");
            }
            let idx = qpack_read_int(sec, &mut pos, 6)
                .ok_or_else(|| anyhow::anyhow!("bad QPACK indexed int"))?;
            let code = match idx {
                24 => Some(103),
                25 => Some(200),
                26 => Some(304),
                27 => Some(404),
                28 => Some(503),
                63 => Some(100),
                64 => Some(204),
                65 => Some(206),
                66 => Some(302),
                67 => Some(400),
                68 => Some(403),
                69 => Some(421),
                70 => Some(425),
                71 => Some(500),
                _ => None,
            };
            if let Some(c) = code {
                status = Some(c);
            }
        } else if b & 0x40 != 0 {
            // Literal Field Line With Name Reference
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
            // Literal Field Line With Literal Name
            let name = qpack_read_str(sec, &mut pos, 3)
                .ok_or_else(|| anyhow::anyhow!("bad QPACK literal name"))?;
            let val = qpack_read_str(sec, &mut pos, 7)
                .ok_or_else(|| anyhow::anyhow!("bad QPACK literal val"))?;
            let low = name.to_ascii_lowercase();
            if low == ":status" {
                if let Ok(code) = val.parse::<u16>() {
                    status = Some(code);
                }
            } else {
                headers_map.insert(low, val);
            }
        } else {
            bail!("unsupported QPACK response line prefix {b:#04x}");
        }
    }

    let code = status.ok_or_else(|| anyhow::anyhow!("naive H3 response missing :status"))?;
    let padding_enabled = if let Some(ptr) = headers_map.get("padding-type-reply") {
        ptr.trim() == "1"
    } else {
        headers_map
            .get("padding")
            .map(|v| !v.is_empty())
            .unwrap_or(false)
    };
    Ok((code, padding_enabled))
}

/// Full RFC 7541 Appendix B HPACK/QPACK Huffman decoder (all 256 byte symbols, 5..=30 bit codes).
pub(crate) fn hpack_huff_decode_bytes(src: &[u8]) -> Option<Vec<u8>> {
    #[rustfmt::skip]
    const CODES: [u32; 256] = [
        0x1ff8, 0x7fffd8, 0xfffffe2, 0xfffffe3, 0xfffffe4, 0xfffffe5, 0xfffffe6, 0xfffffe7,
        0xfffffe8, 0xffffea, 0x3ffffffc, 0xfffffe9, 0xfffffea, 0x3ffffffd, 0xfffffeb, 0xfffffec,
        0xfffffed, 0xfffffee, 0xfffffef, 0xffffff0, 0xffffff1, 0xffffff2, 0x3ffffffe, 0xffffff3,
        0xffffff4, 0xffffff5, 0xffffff6, 0xffffff7, 0xffffff8, 0xffffff9, 0xffffffa, 0xffffffb,
        0x14, 0x3f8, 0x3f9, 0xffa, 0x1ff9, 0x15, 0xf8, 0x7fa,
        0x3fa, 0x3fb, 0xf9, 0x7fb, 0xfa, 0x16, 0x17, 0x18,
        0x0, 0x1, 0x2, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
        0x1e, 0x1f, 0x5c, 0xfb, 0x7ffc, 0x20, 0xffb, 0x3fc,
        0x1ffa, 0x21, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62,
        0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a,
        0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72,
        0xfc, 0x73, 0xfd, 0x1ffb, 0x7fff0, 0x1ffc, 0x3ffc, 0x22,
        0x7ffd, 0x3, 0x23, 0x4, 0x24, 0x5, 0x25, 0x26,
        0x27, 0x6, 0x74, 0x75, 0x28, 0x29, 0x2a, 0x7,
        0x2b, 0x76, 0x2c, 0x8, 0x9, 0x2d, 0x77, 0x78,
        0x79, 0x7a, 0x7b, 0x7ffe, 0x7fc, 0x3ffd, 0x1ffd, 0xffffffc,
        0xfffe6, 0x3fffd2, 0xfffe7, 0xfffe8, 0x3fffd3, 0x3fffd4, 0x3fffd5, 0x7fffd9,
        0x3fffd6, 0x7fffda, 0x7fffdb, 0x7fffdc, 0x7fffdd, 0x7fffde, 0xffffeb, 0x7fffdf,
        0xffffec, 0xffffed, 0x3fffd7, 0x7fffe0, 0xffffee, 0x7fffe1, 0x7fffe2, 0x7fffe3,
        0x7fffe4, 0x1fffdc, 0x3fffd8, 0x7fffe5, 0x3fffd9, 0x7fffe6, 0x7fffe7, 0xffffef,
        0x3fffda, 0x1fffdd, 0xfffe9, 0x3fffdb, 0x3fffdc, 0x7fffe8, 0x7fffe9, 0x1fffde,
        0x7fffea, 0x3fffdd, 0x3fffde, 0xfffff0, 0x1fffdf, 0x3fffdf, 0x7fffeb, 0x7fffec,
        0x1fffe0, 0x1fffe1, 0x3fffe0, 0x1fffe2, 0x7fffed, 0x3fffe1, 0x7fffee, 0x7fffef,
        0xfffea, 0x3fffe2, 0x3fffe3, 0x3fffe4, 0x7ffff0, 0x3fffe5, 0x3fffe6, 0x7ffff1,
        0x3ffffe0, 0x3ffffe1, 0xfffeb, 0x7fff1, 0x3fffe7, 0x7ffff2, 0x3fffe8, 0x1ffffec,
        0x3ffffe2, 0x3ffffe3, 0x3ffffe4, 0x7ffffde, 0x7ffffdf, 0x3ffffe5, 0xfffff1, 0x1ffffed,
        0x7fff2, 0x1fffe3, 0x3ffffe6, 0x7ffffe0, 0x7ffffe1, 0x3ffffe7, 0x7ffffe2, 0xfffff2,
        0x1fffe4, 0x1fffe5, 0x3ffffe8, 0x3ffffe9, 0xffffffd, 0x7ffffe3, 0x7ffffe4, 0x7ffffe5,
        0xfffec, 0xfffff3, 0xfffed, 0x1fffe6, 0x3fffe9, 0x1fffe7, 0x1fffe8, 0x7ffff3,
        0x3fffea, 0x3fffeb, 0x1ffffee, 0x1ffffef, 0xfffff4, 0xfffff5, 0x3ffffea, 0x7ffff4,
        0x3ffffeb, 0x7ffffe6, 0x3ffffec, 0x3ffffed, 0x7ffffe7, 0x7ffffe8, 0x7ffffe9, 0x7ffffea,
        0x7ffffeb, 0xffffffe, 0x7ffffec, 0x7ffffed, 0x7ffffee, 0x7ffffef, 0x7fffff0, 0x3ffffee,
    ];
    #[rustfmt::skip]
    const LENS: [u8; 256] = [
        13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28,
        28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28,
        6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6,
        5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10,
        13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
        7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6,
        15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5,
        6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28,
        20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23,
        24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24,
        22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23,
        21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23,
        26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25,
        19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27,
        20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23,
        26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
    ];

    let mut out = Vec::with_capacity(src.len() * 2);
    let mut acc = 0u64;
    let mut bits = 0u8;
    for &byte in src {
        acc = (acc << 8) | (byte as u64);
        bits += 8;
        while bits >= 5 {
            let mut matched = false;
            for sym in 0..256usize {
                let len = LENS[sym];
                if bits >= len && ((acc >> (bits - len)) & ((1u64 << len) - 1)) == CODES[sym] as u64
                {
                    out.push(sym as u8);
                    bits -= len;
                    acc &= if bits == 0 { 0 } else { (1u64 << bits) - 1 };
                    matched = true;
                    break;
                }
            }
            if !matched {
                if bits >= 30 {
                    // Invalid Huffman code or embedded EOS (30 one-bits)
                    return None;
                }
                break;
            }
        }
    }
    // RFC 7541 §5.2: trailing padding must be at most 7 bits and all 1s.
    if bits > 7 || (bits > 0 && acc != (1u64 << bits) - 1) {
        return None;
    }
    Some(out)
}

pub(crate) fn hpack_huff_decode_ascii(src: &[u8]) -> Option<String> {
    hpack_huff_decode_bytes(src).map(|out| String::from_utf8_lossy(&out).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn naive_variant1_padding_roundtrip_past_8_frames() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let mut client = NaivePaddedStream::new(client_io, true);
        let mut server = NaivePaddedStream::new(server_io, true);

        let writer = tokio::spawn(async move {
            for i in 0..12u32 {
                let msg = format!("chunk-{i:02}-payload-data!");
                client.write_all(msg.as_bytes()).await.unwrap();
                client.flush().await.unwrap();
            }
            client.shutdown().await.unwrap();
        });

        let mut received = Vec::new();
        server.read_to_end(&mut received).await.unwrap();
        writer.await.unwrap();

        let expected: String = (0..12u32)
            .map(|i| format!("chunk-{i:02}-payload-data!"))
            .collect();
        assert_eq!(String::from_utf8(received).unwrap(), expected);
    }

    #[test]
    fn naive_h3_response_qpack_parses_status_and_padding() {
        let mut sec = vec![0x00, 0x00, 0xD9]; // RIC=0, DB=0, indexed :status=200 (0xC0|25=0xD9)
        qpack_write_literal(&mut sec, "padding", "!#$()+<>?@[]^`{}~~~~~~~~~~~~~~");
        let (code, pad) = parse_h3_connect_response(&sec).unwrap();
        assert_eq!(code, 200);
        assert!(pad);

        let mut sec2 = vec![0x00, 0x00, 0xD9];
        qpack_write_literal(&mut sec2, "padding-type-reply", "0");
        let (code2, pad2) = parse_h3_connect_response(&sec2).unwrap();
        assert_eq!(code2, 200);
        assert!(!pad2);
    }

    #[test]
    fn hpack_huffman_decodes_naive_non_huffman_padding_chars() {
        // Test Huffman decoding of high-bit-length Naive padding chars ('!', '~', '{', '<')
        // '!' = 0x3f8 (10b), '~' = 0x1ffd (13b), pad = 1 (1b) => 24 bits: 0xfe3ffb
        let encoded = [0xfe, 0x3f, 0xfb];
        assert_eq!(hpack_huff_decode_ascii(&encoded).as_deref(), Some("!~"));
    }

    #[tokio::test]
    async fn uot_v2_addr_and_packet_stream_matches_singbox_atyp() {
        // Verify exact sing-box UoT v2 request header: is_connect=0 + SOCKS5 ATYP 0x01 (IPv4 0.0.0.0:0)
        let mut req_hdr = Vec::new();
        encode_uot_v2_request_header(&mut req_hdr).unwrap();
        assert_eq!(req_hdr, vec![0x00, 0x01, 0, 0, 0, 0, 0, 0]);

        // Verify exact sing-box UoT per-packet AddrParser ATYP bytes: 0x00=IPv4, 0x01=IPv6, 0x02=Domain
        let v4 = TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53));
        let mut wire_v4 = Vec::new();
        encode_uot_addr(&v4, &mut wire_v4).unwrap();
        assert_eq!(wire_v4, vec![0x00, 8, 8, 8, 8, 0x00, 0x35]);

        let v6 = TargetAddr::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 443));
        let mut wire_v6 = Vec::new();
        encode_uot_addr(&v6, &mut wire_v6).unwrap();
        assert_eq!(wire_v6[0], 0x01);
        assert_eq!(wire_v6.len(), 1 + 16 + 2);

        let dom = TargetAddr::Domain("dns.google".to_string(), 53);
        let mut wire_dom = Vec::new();
        encode_uot_addr(&dom, &mut wire_dom).unwrap();
        assert_eq!(wire_dom[0], 0x02);
        assert_eq!(wire_dom[1], 10);
        assert_eq!(&wire_dom[2..12], b"dns.google");

        // Empty domain must be rejected (matches TargetAddr::encode_socks5)
        let mut empty_wire = Vec::new();
        assert!(encode_uot_addr(&TargetAddr::Domain(String::new(), 53), &mut empty_wire).is_err());

        let (a, b) = tokio::io::duplex(4096);
        let (ar, aw) = tokio::io::split(a);
        let (br, bw) = tokio::io::split(b);
        let client = UotV2PacketStream {
            reader: Mutex::new(crate::replay::ReplayReader::new(ar)),
            writer: Mutex::new(crate::replay::CancelSafeFrameWriter::new(aw)),
        };
        let server = UotV2PacketStream {
            reader: Mutex::new(crate::replay::ReplayReader::new(br)),
            writer: Mutex::new(crate::replay::CancelSafeFrameWriter::new(bw)),
        };

        for (target, payload) in [
            (v4.clone(), b"v4-pkt".as_slice()),
            (v6.clone(), b"v6-pkt".as_slice()),
            (dom.clone(), b"dom-pkt".as_slice()),
        ] {
            client.send_to(payload, &target).await.unwrap();
            let mut rbuf = [0u8; 64];
            let (n, got_addr) = server.recv_from(&mut rbuf).await.unwrap();
            assert_eq!(&rbuf[..n], payload);
            assert_eq!(got_addr, target);
        }
    }

    #[tokio::test]
    async fn naive_padded_stream_handles_zero_len_read_buf_without_eof() {
        let (mut tx, rx) = tokio::io::duplex(1024);
        let mut padded = NaivePaddedStream::new(rx, true);
        // Send one padded frame: orig_len=5 ("hello"), pad_len=2
        tx.write_all(&[0x00, 0x05, 0x02, b'h', b'e', b'l', b'l', b'o', 0, 0])
            .await
            .unwrap();
        // Prime first 2 bytes, leaving RxPadState::Payload { left: 3, pad_after: 2 }
        let mut part = [0u8; 2];
        padded.read_exact(&mut part).await.unwrap();
        assert_eq!(&part, b"he");

        // Zero-length read must succeed cleanly with 0 bytes (NOT UnexpectedEof)
        let mut empty = [];
        let n0 = padded.read(&mut empty).await.unwrap();
        assert_eq!(n0, 0);

        let mut rest = [0u8; 3];
        padded.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest, b"llo");
    }

    #[test]
    fn connect_authority_validates_strictly() {
        let ok_targets = [
            TargetAddr::Ip("1.1.1.1:443".parse().unwrap()),
            TargetAddr::Ip("[2001:4860:4860::8888]:443".parse().unwrap()),
            TargetAddr::Domain("example.com".into(), 443),
            TargetAddr::Domain(UOT_V2_MAGIC_HOST.into(), 0),
        ];
        for t in ok_targets {
            assert!(
                validate_connect_authority(&t).is_ok(),
                "should accept {t:?}"
            );
        }
        let bad_hosts = [
            "",
            "bad host",
            "evil.com/path",
            "evil.com?q=1",
            "evil.com#frag",
            "evil.com\r\nX: 1",
            "user@evil.com",
        ];
        for h in bad_hosts {
            let t = TargetAddr::Domain(h.into(), 443);
            assert!(
                validate_connect_authority(&t).is_err(),
                "should reject host {h:?}"
            );
        }
    }

    #[tokio::test]
    async fn decode_uot_addr_rejects_empty_domain_and_padded_stream_releases_tx_buf() {
        let mut cursor = std::io::Cursor::new(&[UOT_ATYP_DOMAIN, 0x00, 0x00, 0x35][..]);
        let err = decode_uot_addr_async(&mut cursor).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        let (mut client_io, mut server_io) = tokio::io::duplex(64 * 1024);
        let drain_task = tokio::spawn(async move {
            let mut sink = [0u8; 4096];
            while let Ok(n) = server_io.read(&mut sink).await {
                if n == 0 {
                    break;
                }
            }
        });
        let mut padded = NaivePaddedStream::new(&mut client_io, true);
        for _ in 0..8 {
            padded.write_all(&[0x42u8; 1024]).await.unwrap();
        }
        padded.flush().await.unwrap();
        assert_eq!(padded.tx_paddings_left, 0);
        assert_eq!(
            padded.tx_buf.capacity(),
            0,
            "tx_buf capacity must be released once padding phase finishes"
        );
        drop(padded);
        drop(client_io);
        drain_task.await.unwrap();
    }

    #[tokio::test]
    async fn naive_h3_reader_rejects_forbidden_oversized_and_yields_on_zero_len_burst() {
        let mut cx = TaskContext::from_waker(std::task::Waker::noop());
        let init_state = || H3RxState::ReadType {
            buf: [0u8; 8],
            pos: 0,
            need: None,
        };

        // 1. RFC 9114 §7.2 forbidden control-only frame type fails fast.
        let mut raw = Vec::new();
        write_quic_varint(&mut raw, 0x04); // SETTINGS
        write_quic_varint(&mut raw, 0);
        let mut cursor = std::io::Cursor::new(raw);
        let (mut st, mut ft, mut fr) = (init_state(), 0u64, 0u64);
        let mut out = [0u8; 16];
        let mut rb = ReadBuf::new(&mut out);
        match poll_read_h3_connect(&mut cursor, &mut st, &mut ft, &mut fr, &mut cx, &mut rb) {
            Poll::Ready(Err(e)) => assert_eq!(e.kind(), io::ErrorKind::InvalidData),
            other => panic!("expected InvalidData for SETTINGS on CONNECT, got {other:?}"),
        }

        // 2. Oversized non-DATA frame fails fast.
        let mut raw = Vec::new();
        write_quic_varint(&mut raw, 0x21);
        write_quic_varint(&mut raw, 100_000);
        let mut cursor = std::io::Cursor::new(raw);
        let (mut st, mut ft, mut fr) = (init_state(), 0u64, 0u64);
        let mut out = [0u8; 16];
        let mut rb = ReadBuf::new(&mut out);
        match poll_read_h3_connect(&mut cursor, &mut st, &mut ft, &mut fr, &mut cx, &mut rb) {
            Poll::Ready(Err(e)) => assert_eq!(e.kind(), io::ErrorKind::InvalidData),
            other => panic!("expected InvalidData for huge non-DATA frame, got {other:?}"),
        }

        // 3. Burst of zero-len frames yields Poll::Pending rather than spinning unboundedly.
        let mut raw = Vec::new();
        for _ in 0..80 {
            write_quic_varint(&mut raw, 0x21);
            write_quic_varint(&mut raw, 0);
        }
        write_quic_varint(&mut raw, H3_FRAME_DATA);
        write_quic_varint(&mut raw, 2);
        raw.extend_from_slice(b"hi");
        let mut cursor = std::io::Cursor::new(raw);
        let (mut st, mut ft, mut fr) = (init_state(), 0u64, 0u64);
        let mut out = [0u8; 16];
        let mut rb = ReadBuf::new(&mut out);
        assert!(matches!(
            poll_read_h3_connect(&mut cursor, &mut st, &mut ft, &mut fr, &mut cx, &mut rb),
            Poll::Pending
        ));
        let mut got = Vec::new();
        loop {
            let mut b = [0u8; 16];
            let mut rb = ReadBuf::new(&mut b);
            match poll_read_h3_connect(&mut cursor, &mut st, &mut ft, &mut fr, &mut cx, &mut rb) {
                Poll::Pending => continue,
                Poll::Ready(Ok(())) => {
                    if rb.filled().is_empty() {
                        break;
                    }
                    got.extend_from_slice(rb.filled());
                }
                Poll::Ready(Err(e)) => panic!("unexpected err: {e}"),
            }
        }
        assert_eq!(&got, b"hi");
    }
}
