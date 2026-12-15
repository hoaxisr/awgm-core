use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use base64::Engine;
use bytes::{BufMut, Bytes, BytesMut};
use h2::client::SendRequest;
use h2::{RecvStream, SendStream};
use http::{Method, Request};
use portable_atomic::AtomicU64;
use rustls::pki_types::ServerName;
use sha1::{Digest, Sha1};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::Mutex as AsyncMutex;
use tokio_rustls::TlsConnector;

use awgm_crypto::random_bytes;
use awgm_crypto::reality::{Fingerprint, RealityCertAuthFailed, RealityClientConfig, Tls13Stream};
use awgm_crypto::tls::{
    FragmentedTlsStream, build_masque_quic_client_config, build_masque_tls_client_config,
    build_p256_client_cert_resolver, build_quic_client_config_with_ca, build_server_cert_verifier,
    build_tls_client_config_with_ca, build_utls_quic_client_config, load_ech_config_list,
    prefer_chacha20_cipher,
};
use awgm_crypto::utls::{UtlsClientConfig, UtlsFingerprint, connect_utls};
use awgm_crypto::{decode_reality_key, decode_short_id};
use awgm_proto::config::{TlsConfig, TransportConfig};
use awgm_proto::{ProxyStream, TargetAddr};

use crate::xhttp::{XhttpConfig, XhttpDialer, connect_xhttp};

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_HTTP_UPGRADE_HDR: usize = 16_384;
const MAX_WS_WRITE_CHUNK: usize = 32_768;
#[cfg(target_pointer_width = "64")]
const MAX_WS_FRAME_LEN: usize = 4 * 1024 * 1024;
#[cfg(not(target_pointer_width = "64"))]
const MAX_WS_FRAME_LEN: usize = 1024 * 1024;
const MAX_GRPC_WRITE_CHUNK: usize = 32_768;
#[cfg(target_pointer_width = "64")]
const MAX_GRPC_FRAME_LEN: usize = 4 * 1024 * 1024;
#[cfg(not(target_pointer_width = "64"))]
const MAX_GRPC_FRAME_LEN: usize = 1024 * 1024;

/// Wraps an inner stream with already-read prefix bytes (e.g., leftover bytes after HTTP 101 / CONNECT).
pub struct PrefixedStream<S> {
    inner: S,
    prefix: Vec<u8>,
    pos: usize,
}

impl<S> PrefixedStream<S> {
    pub fn new(inner: S, prefix: Vec<u8>) -> Self {
        Self {
            inner,
            prefix,
            pos: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.pos < this.prefix.len() {
            let avail = &this.prefix[this.pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            this.pos += n;
            if this.pos == this.prefix.len() {
                this.prefix.clear();
                this.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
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

#[derive(Debug, Clone)]
pub struct WsConfig {
    pub host: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub max_early_data: usize,
    pub early_data_header_name: String,
}

#[derive(Debug, Clone)]
pub struct HttpUpgradeConfig {
    pub host: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
}

#[derive(Debug, Clone)]
pub struct GrpcConfig {
    pub authority: String,
    pub service_name: String,
}

#[cfg(target_pointer_width = "64")]
const H2_POOL_MAX_CONNS: usize = 8;
#[cfg(not(target_pointer_width = "64"))]
const H2_POOL_MAX_CONNS: usize = 4;
/// Conservative per-connection stream cap for 1-stream-per-flow transports (`gRPC`),
/// keeping safely below standard server `SETTINGS_MAX_CONCURRENT_STREAMS` (100–128).
const H2_POOL_MAX_STREAMS_SINGLE: usize = 64;

struct H2StreamGuard(Arc<std::sync::atomic::AtomicUsize>);

impl Drop for H2StreamGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

struct GuardedH2Stream {
    inner: ProxyStream,
    _guard: H2StreamGuard,
}

impl AsyncRead for GuardedH2Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for GuardedH2Stream {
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
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct PooledH2Conn {
    gen_id: u64,
    epoch: u32,
    active_streams: Arc<std::sync::atomic::AtomicUsize>,
    send: SendRequest<Bytes>,
    driver: tokio::task::JoinHandle<()>,
}

/// Shared bounded HTTP/2 connection pool used by gRPC and XHTTP transports so concurrent proxied
/// flows multiplex onto pooled TLS/REALITY + H2 connections (saving 1 RTT + TLS handshake CPU +
/// ~80 KiB per flow on MIPS routers) while bounding concurrent streams per connection to prevent
/// `SETTINGS_MAX_CONCURRENT_STREAMS` stalls and `XHTTP packet-up` GET/POST deadlocks.
pub struct H2TransportPool {
    conns: AsyncMutex<Vec<PooledH2Conn>>,
    conn_gen: AtomicU64,
    net_epoch: AtomicU32,
}

impl fmt::Debug for H2TransportPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("H2TransportPool").finish()
    }
}

impl H2TransportPool {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            conns: AsyncMutex::new(Vec::new()),
            conn_gen: AtomicU64::new(1),
            net_epoch: AtomicU32::new(0),
        })
    }

    pub fn on_network_change(&self) {
        self.net_epoch.fetch_add(1, Ordering::AcqRel);
        if let Ok(mut guard) = self.conns.try_lock() {
            // Drop stale pre-change idle handles immediately without wiping any freshly dialed
            // current-epoch connections inserted concurrently after the epoch bump.
            let cur_epoch = self.net_epoch.load(Ordering::Acquire);
            guard.retain(|c| c.epoch == cur_epoch && !c.driver.is_finished());
        }
    }

    async fn evict(&self, gen_id: u64) {
        let mut guard = self.conns.lock().await;
        // Removing a `PooledH2Conn` drops the `JoinHandle` without aborting `driver`,
        // so existing healthy streams finish cleanly.
        guard.retain(|c| c.gen_id != gen_id);
    }

    #[allow(clippy::too_many_arguments)]
    async fn get_sender(
        &self,
        security: &StreamSecurity,
        server: &TargetAddr,
        dial_opts: &crate::direct::DialOptions,
        hs_timeout: Duration,
        label: &str,
        stream_window: u32,
        conn_window: u32,
        max_streams_per_conn: usize,
        min_gen_id: u64,
    ) -> Result<(SendRequest<Bytes>, u64, bool, H2StreamGuard)> {
        let cap = max_streams_per_conn.max(1);
        for attempt in 0..2 {
            let dial_epoch = if min_gen_id != u64::MAX {
                let mut guard = self.conns.lock().await;
                let epoch = self.net_epoch.load(Ordering::Acquire);
                guard.retain(|c| c.epoch == epoch && !c.driver.is_finished());
                if let Some(existing) = guard.iter().find(|c| {
                    c.gen_id >= min_gen_id && c.active_streams.load(Ordering::Acquire) < cap
                }) {
                    existing.active_streams.fetch_add(1, Ordering::AcqRel);
                    return Ok((
                        existing.send.clone(),
                        existing.gen_id,
                        true,
                        H2StreamGuard(Arc::clone(&existing.active_streams)),
                    ));
                }
                epoch
            } else {
                self.net_epoch.load(Ordering::Acquire)
            };
            // Dial + TLS/REALITY + H2 handshake outside the pool mutex so DNS resolver detours
            // can never self-deadlock on the pool lock.
            let secured = security
                .dial_and_wrap_with_resolver(server, dial_opts, hs_timeout, label)
                .await?;
            let (send, mut h2_conn) = tokio::time::timeout(
                hs_timeout,
                h2::client::Builder::new()
                    .initial_window_size(stream_window)
                    .initial_connection_window_size(conn_window)
                    .max_frame_size(H2_POOL_MAX_FRAME_SIZE)
                    .enable_push(false)
                    .handshake::<_, Bytes>(secured),
            )
            .await
            .with_context(|| format!("{label} H2 handshake timeout"))?
            .with_context(|| format!("{label} H2 handshake failed"))?;

            let mut guard = self.conns.lock().await;
            let cur_epoch = self.net_epoch.load(Ordering::Acquire);
            guard.retain(|c| c.epoch == cur_epoch && !c.driver.is_finished());
            if cur_epoch != dial_epoch {
                // Network changed mid-dial: drop stale pre-change H2 connection before spawning
                // any driver task and re-dial once on the current epoch.
                drop(guard);
                drop(send);
                drop(h2_conn);
                if attempt == 0 {
                    continue;
                }
                bail!("{label} H2 dial aborted by repeated network changes");
            }
            // If a concurrent dialer just populated a fresh connection (`gen_id >= min_gen_id`)
            // with free capacity, reuse it and drop the redundant connection before spawning a
            // driver — bypassing any pre-existing draining entries while coalescing concurrent
            // retries onto a single fresh connection.
            if min_gen_id != u64::MAX
                && let Some(existing) = guard.iter().find(|c| {
                    c.gen_id >= min_gen_id && c.active_streams.load(Ordering::Acquire) < cap
                })
            {
                existing.active_streams.fetch_add(1, Ordering::AcqRel);
                let res = (
                    existing.send.clone(),
                    existing.gen_id,
                    true,
                    H2StreamGuard(Arc::clone(&existing.active_streams)),
                );
                drop(guard);
                drop(send);
                drop(h2_conn);
                return Ok(res);
            }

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
                            tokio::time::timeout(
                                Duration::from_secs(10),
                                pp.ping(h2::Ping::opaque())
                            )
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

            let gen_id = self.conn_gen.fetch_add(1, Ordering::AcqRel);
            let active_streams = Arc::new(std::sync::atomic::AtomicUsize::new(1));
            let cloned = send.clone();
            if guard.len() >= H2_POOL_MAX_CONNS {
                // Evict the fullest (breaking ties by oldest) pooled handle without aborting its
                // driver so active streams complete normally while new dials use the fresh
                // connection.
                if let Some((idx, _)) = guard.iter().enumerate().max_by_key(|(idx, c)| {
                    (
                        c.active_streams.load(Ordering::Relaxed),
                        std::cmp::Reverse(*idx),
                    )
                }) {
                    guard.remove(idx);
                }
            }
            guard.push(PooledH2Conn {
                gen_id,
                epoch: dial_epoch,
                active_streams: Arc::clone(&active_streams),
                send,
                driver,
            });
            return Ok((cloned, gen_id, false, H2StreamGuard(active_streams)));
        }
        unreachable!()
    }
}

#[derive(Debug, Clone)]
pub enum StreamTransport {
    None,
    Xhttp(XhttpConfig),
    Ws(WsConfig),
    HttpUpgrade(HttpUpgradeConfig),
    Grpc(GrpcConfig, Arc<H2TransportPool>),
}

fn xhttp_endpoint(raw_host: &str, raw_path: &str) -> Result<(String, String, String)> {
    fn trim_ows(s: &str) -> &str {
        s.trim_matches([' ', '\t'])
    }
    validate_header_val("Host", raw_host)?;
    let xhost = format_uri_host(raw_host);
    let auth: http::uri::Authority = xhost
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid XHTTP host authority '{raw_host}'"))?;
    let auth_host = auth.host();
    let invalid_brackets = (auth_host.starts_with('[') || auth_host.ends_with(']'))
        && auth_host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .is_none_or(|inner| inner.parse::<std::net::Ipv6Addr>().is_err());
    if auth_host.is_empty() || xhost.contains('@') || invalid_brackets {
        bail!("invalid XHTTP host authority '{raw_host}'");
    }
    let raw_path = trim_ows(raw_path);
    if raw_path.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        bail!("invalid whitespace or control char in XHTTP path '{raw_path}'");
    }
    let xpath = normalize_http_path(raw_path)?;
    let pq = xpath
        .split_once('#')
        .map_or(xpath.as_str(), |(before, _)| before);
    let has_illegal_uri_char = pq.bytes().any(|b| {
        matches!(
            b,
            b'"' | b'<' | b'>' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}'
        )
    });
    if has_illegal_uri_char
        || pq.parse::<http::uri::PathAndQuery>().is_err()
        || format!("https://{xhost}{pq}").parse::<http::Uri>().is_err()
    {
        bail!("invalid XHTTP path '{raw_path}'");
    }
    let pq = pq.to_string();
    Ok((xhost, xpath, pq))
}

fn xhttp_download(d: awgm_proto::xhttp::XhttpDownload) -> Result<crate::xhttp::XhttpDownloadCfg> {
    let t = d.target;
    let server = t.server.clone().unwrap_or_default();
    let tls = t.tls.filter(|t| t.enabled).map(|mut t| {
        if t.alpn.0.is_empty() {
            t.alpn.0 = vec!["h2".into()];
        }
        t
    });
    let sni = tls
        .as_ref()
        .and_then(|t| t.server_name.clone())
        .filter(|s| !s.is_empty());
    let raw_host = Some(d.base.host.clone())
        .filter(|h| !h.is_empty())
        .or(sni)
        .unwrap_or_else(|| server.clone());
    let path = if d.base.path.is_empty() {
        "/"
    } else {
        d.base.path.as_str()
    };
    let (xhost, xpath, pq) = if raw_host.is_empty() {
        (String::new(), path.to_string(), path.to_string())
    } else {
        xhttp_endpoint(&raw_host, path)?
    };
    let mut opts = d.base;
    opts.path = pq;
    let security = StreamSecurity::from_config(tls.as_ref(), &server, &StreamTransport::None)?;
    Ok(crate::xhttp::XhttpDownloadCfg {
        cfg: XhttpConfig::new(
            xhost,
            xpath,
            String::new(),
            opts,
            tls.as_ref().map(|t| t.alpn.0.as_slice()),
        ),
        server: t
            .server_port
            .filter(|&p| p != 0)
            .filter(|_| !server.is_empty())
            .map(|p| awgm_proto::TargetAddr::from_host_port(&server, p)),
        security,
        detour: t.detour,
    })
}

impl StreamTransport {
    pub fn is_none(&self) -> bool {
        matches!(self, StreamTransport::None)
    }

    pub fn preferred_alpn(&self) -> Option<&'static str> {
        match self {
            StreamTransport::Xhttp(_) | StreamTransport::Grpc(_, _) => Some("h2"),
            StreamTransport::Ws(_) | StreamTransport::HttpUpgrade(_) => Some("http/1.1"),
            StreamTransport::None => None,
        }
    }

    pub fn on_network_change(&self) {
        match self {
            StreamTransport::Xhttp(cfg) => {
                cfg.xmux.on_network_change();
                if let Some(d) = &cfg.download {
                    d.cfg.xmux.on_network_change();
                }
            }
            StreamTransport::Grpc(_, pool) => {
                pool.on_network_change();
            }
            _ => {}
        }
    }

    pub fn from_config(
        tr_opt: Option<&TransportConfig>,
        tls: Option<&TlsConfig>,
        default_host: &str,
    ) -> Result<Self> {
        let Some(tr) = tr_opt else {
            return Ok(StreamTransport::None);
        };
        let t = tr.transport_type.trim().to_ascii_lowercase();
        fn trim_ows(s: &str) -> &str {
            s.trim_matches([' ', '\t'])
        }
        let sni_host = tls
            .filter(|tl| tl.enabled)
            .and_then(|tl| tl.server_name.as_deref())
            .map(trim_ows)
            .filter(|s| !s.is_empty());

        match t.as_str() {
            "" | "tcp" | "raw" => Ok(StreamTransport::None),
            "xhttp" | "splithttp" => {
                let raw_host = tr
                    .host
                    .0
                    .first()
                    .map(|s| trim_ows(s))
                    .filter(|s| !s.is_empty())
                    .or(sni_host)
                    .unwrap_or_else(|| trim_ows(default_host));
                let (xhost, xpath, pq) =
                    xhttp_endpoint(raw_host, tr.path.as_deref().unwrap_or("/"))?;
                let xo = awgm_proto::xhttp::XhttpOptions::from_transport(tr)?;
                let mut opts = xo.base;
                opts.path = pq;
                if tr
                    .extra
                    .as_ref()
                    .and_then(|v| v.get("noGRPCHeader"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
                {
                    opts.no_grpc_header = true;
                }
                let alpn = tls.filter(|t| t.enabled).map(|t| t.alpn.0.as_slice());
                let mut cfg = XhttpConfig::new(xhost, xpath, xo.mode, opts, alpn);
                cfg.download = xo.download.map(xhttp_download).transpose()?.map(Arc::new);
                Ok(StreamTransport::Xhttp(cfg))
            }
            "ws" | "websocket" => {
                let (hdr_host, custom_headers) = extract_headers(&tr.headers)?;
                let raw_host = hdr_host
                    .or_else(|| {
                        tr.host
                            .0
                            .first()
                            .map(|s| trim_ows(s))
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                    })
                    .or_else(|| sni_host.map(str::to_string))
                    .unwrap_or_else(|| default_host.to_string());
                validate_header_val("Host", &raw_host)?;
                let host = format_uri_host(&raw_host);
                let raw_path = tr.path.as_deref().unwrap_or("/");
                let (clean_path, ed_from_path) = strip_ed_query_param(raw_path);
                let path = normalize_http_path(&clean_path)?;
                let max_early_data = tr.max_early_data.or(ed_from_path).unwrap_or(0);
                let early_data_header_name = tr
                    .early_data_header_name
                    .as_deref()
                    .map(|s| s.trim_matches(|c| c == ' ' || c == '\t'))
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .unwrap_or_else(|| {
                        if max_early_data > 0 {
                            "Sec-WebSocket-Protocol".to_string()
                        } else {
                            String::new()
                        }
                    });
                if !early_data_header_name.is_empty() {
                    validate_header_name(&early_data_header_name)?;
                }
                Ok(StreamTransport::Ws(WsConfig {
                    host,
                    path,
                    headers: custom_headers,
                    max_early_data,
                    early_data_header_name,
                }))
            }
            "httpupgrade" => {
                let (hdr_host, custom_headers) = extract_headers(&tr.headers)?;
                let raw_host = tr
                    .host
                    .0
                    .first()
                    .map(|s| trim_ows(s))
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .or(hdr_host)
                    .or_else(|| sni_host.map(str::to_string))
                    .unwrap_or_else(|| default_host.to_string());
                validate_header_val("Host", &raw_host)?;
                let host = format_uri_host(&raw_host);
                let path = normalize_http_path(tr.path.as_deref().unwrap_or("/"))?;
                Ok(StreamTransport::HttpUpgrade(HttpUpgradeConfig {
                    host,
                    path,
                    headers: custom_headers,
                }))
            }
            "grpc" => {
                let raw_authority = tr
                    .host
                    .0
                    .first()
                    .map(|s| trim_ows(s))
                    .filter(|s| !s.is_empty())
                    .or(sni_host)
                    .unwrap_or_else(|| trim_ows(default_host));
                validate_header_val("Host", raw_authority)?;
                let authority = format_uri_host(raw_authority);
                let auth: http::uri::Authority = authority
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid gRPC authority '{raw_authority}'"))?;
                let auth_host = auth.host();
                let invalid_brackets = (auth_host.starts_with('[') || auth_host.ends_with(']'))
                    && !auth_host
                        .strip_prefix('[')
                        .and_then(|s| s.strip_suffix(']'))
                        .is_some_and(|inner| inner.parse::<std::net::Ipv6Addr>().is_ok());
                if auth_host.is_empty() || authority.contains('@') || invalid_brackets {
                    bail!("invalid gRPC authority '{raw_authority}'");
                }
                let service_name = tr
                    .service_name
                    .as_deref()
                    .or(tr.path.as_deref())
                    .map(|s| s.trim().trim_matches('/').to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "GunService".to_string());
                if service_name.bytes().any(|b| {
                    b <= 0x20
                        || b >= 0x7f
                        || matches!(
                            b,
                            b'?' | b'#'
                                | b'"'
                                | b'<'
                                | b'>'
                                | b'\\'
                                | b'^'
                                | b'`'
                                | b'{'
                                | b'|'
                                | b'}'
                                | b'['
                                | b']'
                        )
                }) || format!("https://{authority}/{service_name}/Tun")
                    .parse::<http::Uri>()
                    .is_err()
                {
                    bail!("invalid gRPC service_name '{service_name}'");
                }
                Ok(StreamTransport::Grpc(
                    GrpcConfig {
                        authority,
                        service_name,
                    },
                    H2TransportPool::new(),
                ))
            }
            other => bail!("unsupported transport type '{other}'"),
        }
    }

    /// Dials the underlying security layer and wraps it with the configured transport,
    /// pooling HTTP/2 connections automatically for `gRPC` and `XHTTP` transports.
    /// Returns `(stream, early_data_bytes_consumed)`.
    pub async fn dial_and_wrap(
        &self,
        security: &StreamSecurity,
        server: &TargetAddr,
        dial_opts: &crate::direct::DialOptions,
        early_data: Option<&[u8]>,
        hs_timeout: Duration,
        label: &str,
    ) -> Result<(ProxyStream, usize)> {
        match self {
            StreamTransport::Grpc(cfg, pool) => {
                let retry_min_gen = pool.conn_gen.load(Ordering::Acquire);
                let mut min_gen_id = 0u64;
                for attempt in 0..2 {
                    let (sender, gen_id, reused, stream_guard) = pool
                        .get_sender(
                            security,
                            server,
                            dial_opts,
                            hs_timeout,
                            label,
                            GRPC_H2_STREAM_WINDOW,
                            GRPC_H2_CONN_WINDOW,
                            H2_POOL_MAX_STREAMS_SINGLE,
                            min_gen_id,
                        )
                        .await?;
                    match tokio::time::timeout(hs_timeout, open_grpc_stream(sender, cfg)).await {
                        Ok(Ok(stream)) => {
                            return Ok((
                                Box::new(GuardedH2Stream {
                                    inner: stream,
                                    _guard: stream_guard,
                                }) as ProxyStream,
                                0,
                            ));
                        }
                        Ok(Err(e)) => {
                            drop(stream_guard);
                            pool.evict(gen_id).await;
                            if attempt == 0 && reused {
                                min_gen_id = retry_min_gen.max(gen_id.saturating_add(1));
                                continue;
                            }
                            return Err(e);
                        }
                        Err(_) => {
                            drop(stream_guard);
                            pool.evict(gen_id).await;
                            if attempt == 0 && reused {
                                min_gen_id = retry_min_gen.max(gen_id.saturating_add(1));
                                continue;
                            }
                            bail!("{label} gRPC stream open timeout");
                        }
                    }
                }
                unreachable!()
            }
            StreamTransport::Xhttp(cfg) => {
                let (server_c, sec_c, opts_c, label_c) = (
                    server.clone(),
                    security.clone(),
                    dial_opts.clone(),
                    label.to_owned(),
                );
                let dial: XhttpDialer = Arc::new(move || {
                    let (server, sec, o, l) = (
                        server_c.clone(),
                        sec_c.clone(),
                        opts_c.clone(),
                        label_c.clone(),
                    );
                    Box::pin(async move {
                        sec.dial_and_wrap_with_resolver(&server, &o, o.connect_timeout, &l)
                            .await
                    })
                });
                let dial2 = cfg.download.as_ref().map(|d| {
                    let (dl_server, dl_sec, dl_opts, dl_label, dl_detour) = (
                        d.server.clone(),
                        d.security.clone(),
                        dial_opts.clone(),
                        label.to_owned(),
                        d.detour.clone(),
                    );
                    let dial: XhttpDialer = Arc::new(move || {
                        let (server, sec, o, l, detour) = (
                            dl_server.clone(),
                            dl_sec.clone(),
                            dl_opts.clone(),
                            dl_label.clone(),
                            dl_detour.clone(),
                        );
                        Box::pin(async move {
                            if let Some(tag) = detour {
                                bail!("{l} xhttp download detour '{tag}' is not supported");
                            }
                            let Some(server) = server else {
                                bail!("{l} xhttp download server is not set");
                            };
                            sec.dial_and_wrap_with_resolver(&server, &o, o.connect_timeout, &l)
                                .await
                        })
                    });
                    dial
                });
                let s = tokio::time::timeout(
                    hs_timeout,
                    connect_xhttp(dial, dial2, cfg, security.is_reality()),
                )
                .await
                .context("XHTTP handshake timeout")?
                .with_context(|| format!("{label} transport handshake failed"))?;
                Ok((s, 0))
            }
            _ => {
                let secured = security
                    .dial_and_wrap_with_resolver(server, dial_opts, hs_timeout, label)
                    .await?;
                self.wrap(secured, security.is_reality(), early_data, hs_timeout)
                    .await
            }
        }
    }

    /// Wraps an already-established TLS/REALITY/TCP stream with the configured transport layer.
    /// Returns `(stream, early_data_bytes_consumed)`.
    pub async fn wrap(
        &self,
        stream: ProxyStream,
        _is_reality: bool,
        early_data: Option<&[u8]>,
        timeout: Duration,
    ) -> Result<(ProxyStream, usize)> {
        match self {
            StreamTransport::None => Ok((stream, 0)),
            StreamTransport::Xhttp(_) => bail!("xhttp is dialed through its pool"),
            StreamTransport::Ws(cfg) => {
                tokio::time::timeout(timeout, connect_ws(stream, cfg, early_data))
                    .await
                    .context("WebSocket handshake timeout")?
            }
            StreamTransport::HttpUpgrade(cfg) => {
                let s = tokio::time::timeout(timeout, connect_httpupgrade(stream, cfg))
                    .await
                    .context("HTTPUpgrade handshake timeout")??;
                Ok((s, 0))
            }
            StreamTransport::Grpc(cfg, _) => {
                let s = tokio::time::timeout(timeout, connect_grpc(stream, cfg))
                    .await
                    .context("gRPC handshake timeout")??;
                Ok((s, 0))
            }
        }
    }
}

#[derive(Clone)]
pub enum StreamSecurity {
    None,
    Tls {
        server_name: String,
        tls_cfg: Arc<rustls::ClientConfig>,
        fragment: bool,
    },
    Utls {
        cfg: UtlsClientConfig,
        ech_query_domain: Option<String>,
    },
    Reality {
        cfg: RealityClientConfig,
        fragment: bool,
        /// Latched to `true` after a legacy pre-25.5.16 Xray / pre-1.14 sing-box server rejects
        /// a `0x1303`-first ClientHello (`aesgcmPreferred == false`) and succeeds with `0x1301`
        /// first, avoiding extra fallback RTTs on subsequent dials.
        force_aes_first: Arc<std::sync::atomic::AtomicBool>,
    },
}

/// Returns `true` if `TlsConfig` explicitly enables native `uTLS` fingerprinting or `ECH`.
pub fn tls_uses_utls(tls: &TlsConfig) -> bool {
    tls.utls.as_ref().is_some_and(|u| u.enabled) || tls.ech.as_ref().is_some_and(|e| e.enabled)
}

/// Builds a `UtlsClientConfig` and optional dynamic DNS `HTTPS` RR ECH query domain from `TlsConfig`.
pub fn build_utls_client_config_from_tls(
    tls: &TlsConfig,
    sni: &str,
    alpn: Vec<String>,
    client_key: Option<&p256::ecdsa::SigningKey>,
    pinned_spki: Option<[u8; 65]>,
) -> Result<(UtlsClientConfig, Option<String>)> {
    let ca_pems = load_tls_ca_pems(tls)?;
    let verifier = build_server_cert_verifier(tls.insecure, &ca_pems, pinned_spki)?;
    let client_cert = client_key.map(build_p256_client_cert_resolver);
    let fp = tls
        .utls
        .as_ref()
        .filter(|u| u.enabled && !u.fingerprint.trim().is_empty())
        .map(|u| UtlsFingerprint::parse(&u.fingerprint))
        .unwrap_or(UtlsFingerprint::Chrome);

    let (ech_config_list, ech_query_domain) = if let Some(ech) = &tls.ech
        && ech.enabled
    {
        let static_ech = load_ech_config_list(&ech.config.0, ech.config_path.as_deref())?;
        let query_dom = if static_ech.is_none() {
            Some(
                ech.query_server_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(sni)
                    .to_string(),
            )
        } else {
            None
        };
        (static_ech, query_dom)
    } else {
        (None, None)
    };

    Ok((
        UtlsClientConfig {
            fingerprint: fp,
            server_name: sni.to_string(),
            disable_sni: tls.disable_sni,
            alpn,
            verifier,
            client_cert,
            ech_config_list,
            pq_enabled: true,
            record_fragment: tls.fragment || tls.record_fragment,
            quic_parrot: false,
        },
        ech_query_domain,
    ))
}

/// QUIC crypto client configuration paired with an optional native `UtlsQuicClientConfig` handle
/// so QUIC dialers can perform RFC 9849 §6.1.6 single-shot ECH `retry_configs` retries cleanly.
#[derive(Clone)]
pub struct ResolvedQuicCrypto {
    crypto: Arc<dyn quinn::crypto::ClientConfig>,
    utls: Option<Arc<awgm_crypto::quic_crypto::UtlsQuicClientConfig>>,
}

impl ResolvedQuicCrypto {
    pub fn from_utls(utls: Arc<awgm_crypto::quic_crypto::UtlsQuicClientConfig>) -> Self {
        let crypto = Arc::clone(&utls) as Arc<dyn quinn::crypto::ClientConfig>;
        Self {
            crypto,
            utls: Some(utls),
        }
    }

    pub fn as_client_config(&self) -> Arc<dyn quinn::crypto::ClientConfig> {
        Arc::clone(&self.crypto)
    }

    #[cfg(test)]
    pub(crate) fn has_utls(&self) -> bool {
        self.utls.is_some()
    }
}

pub type DynamicQuicEch = Option<(UtlsClientConfig, String)>;
pub type OutboundQuicCrypto = (ResolvedQuicCrypto, DynamicQuicEch);

/// Builds a QUIC `quinn_proto::crypto::ClientConfig` for Hysteria2 / TUIC / Naive H3 / MASQUE H3,
/// automatically engaging native `uTLS` + `ECH` + `X25519MLKEM768` whenever `tls.utls.enabled` or
/// `tls.ech.enabled` is configured, or falling back to `PureQuicClientConfig` (backed by `aws-lc-rs`
/// when compiled with `--features aws-lc`).
pub fn build_outbound_quic_crypto(
    tls: Option<&TlsConfig>,
    sni: &str,
    alpn: &[String],
    client_key: Option<&p256::ecdsa::SigningKey>,
    pinned_spki: Option<[u8; 65]>,
) -> Result<OutboundQuicCrypto> {
    if let Some(t) = tls
        && tls_uses_utls(t)
    {
        let (ucfg, ech_query) =
            build_utls_client_config_from_tls(t, sni, alpn.to_vec(), client_key, pinned_spki)?;
        let dynamic_ech = ech_query.map(|dom| (ucfg.clone(), dom));
        let utls = build_utls_quic_client_config(ucfg);
        let crypto = Arc::clone(&utls) as Arc<dyn quinn::crypto::ClientConfig>;
        return Ok((
            ResolvedQuicCrypto {
                crypto,
                utls: Some(utls),
            },
            dynamic_ech,
        ));
    }
    let insecure = tls.is_some_and(|t| t.insecure);
    let ca_pems = match tls {
        Some(t) => load_tls_ca_pems(t)?,
        None => Vec::new(),
    };
    let crypto: Arc<dyn quinn::crypto::ClientConfig> =
        if client_key.is_some() || pinned_spki.is_some() {
            build_masque_quic_client_config(alpn, client_key, pinned_spki, insecure, &ca_pems)?
        } else {
            build_quic_client_config_with_ca(alpn, insecure, &ca_pems)?
        };
    Ok((ResolvedQuicCrypto { crypto, utls: None }, None))
}

/// Resolves dynamic DNS `HTTPS` RR ECH config for QUIC outbounds when `ech.enabled = true`
/// without a static `ech.config`, returning a refreshed `ResolvedQuicCrypto`.
pub async fn resolve_dynamic_quic_crypto(
    base: &ResolvedQuicCrypto,
    dynamic_ech: Option<&(UtlsClientConfig, String)>,
    dial_opts: &crate::direct::DialOptions,
) -> Result<ResolvedQuicCrypto> {
    let Some((ucfg, query_dom)) = dynamic_ech else {
        return Ok(base.clone());
    };
    let Some(res) = dial_opts.attached_resolver() else {
        bail!(
            "QUIC ECH enabled for '{query_dom}' without static tls.ech.config and no DNS resolver available"
        );
    };
    let server_tag = dial_opts.domain_resolver_tag.as_deref();
    let Some(ech_wire) = tokio::time::timeout(
        dial_opts.connect_timeout,
        res.lookup_ech_config(query_dom, server_tag),
    )
    .await
    .with_context(|| format!("QUIC DNS HTTPS ECH lookup timeout for '{query_dom}'"))?
    .with_context(|| format!("QUIC DNS HTTPS ECH lookup failed for '{query_dom}'"))?
    else {
        bail!("DNS HTTPS record for '{query_dom}' published no supported ECH config");
    };
    let mut cfg = ucfg.clone();
    cfg.ech_config_list = Some(ech_wire);
    let utls = build_utls_quic_client_config(cfg);
    let crypto = Arc::clone(&utls) as Arc<dyn quinn::crypto::ClientConfig>;
    Ok(ResolvedQuicCrypto {
        crypto,
        utls: Some(utls),
    })
}

/// Extracts and validates server-supplied RFC 9849 §6.1.6 `retry_configs` from an `anyhow::Error`
/// chain, returning `None` if absent, empty, malformed, or unsupported by `select_ech_config`.
fn extract_valid_ech_retry_configs(err: &anyhow::Error) -> Option<Vec<u8>> {
    err.chain()
        .find_map(|c| c.downcast_ref::<awgm_crypto::utls::EchRejectedError>())
        .and_then(|e| e.retry_configs.as_ref())
        .filter(|b| awgm_crypto::ech::select_ech_config(b).is_ok())
        .cloned()
}

/// Establishes a QUIC connection with RFC 9849 §6.1.6 single-shot ECH `retry_configs` recovery
/// when using `UtlsQuicClientConfig`.
pub async fn connect_quic_with_ech_retry(
    endpoint: &quinn::Endpoint,
    quic_crypto: &ResolvedQuicCrypto,
    transport: Arc<quinn::TransportConfig>,
    server_sa: std::net::SocketAddr,
    sni: &str,
    timeout: Duration,
    label: &str,
) -> Result<quinn::Connection> {
    let attempt_utls = quic_crypto.utls.as_ref().map(|u| Arc::new(u.clone_fresh()));
    let first_crypto: Arc<dyn quinn::crypto::ClientConfig> = match &attempt_utls {
        Some(u) => Arc::clone(u) as Arc<dyn quinn::crypto::ClientConfig>,
        None => quic_crypto.as_client_config(),
    };
    let mut client_cfg = quinn::ClientConfig::new(first_crypto);
    client_cfg.transport_config(Arc::clone(&transport));

    let connecting = endpoint
        .connect_with(client_cfg, server_sa, sni)
        .with_context(|| format!("{label} QUIC connect init failed"))?;
    let first_res = tokio::time::timeout(timeout, connecting)
        .await
        .with_context(|| format!("{label} QUIC handshake timeout"))?;

    match first_res {
        Ok(conn) => Ok(conn),
        Err(first_conn_err) => {
            let first_err = anyhow::Error::new(first_conn_err)
                .context(format!("{label} QUIC handshake failed"));
            let Some(attempt_u) = attempt_utls.as_ref() else {
                return Err(first_err);
            };
            let Some(retry_cfgs) = attempt_u
                .take_ech_retry_configs()
                .filter(|b| awgm_crypto::ech::select_ech_config(b).is_ok())
            else {
                return Err(first_err);
            };
            log::debug!(
                "{label}: QUIC ECH rejected by {server_sa}; retrying once with {}B retry_configs",
                retry_cfgs.len()
            );
            let retry_utls = Arc::new(attempt_u.with_ech_retry_configs(retry_cfgs));
            let mut retry_cfg =
                quinn::ClientConfig::new(retry_utls as Arc<dyn quinn::crypto::ClientConfig>);
            retry_cfg.transport_config(transport);
            let retry_conn = endpoint
                .connect_with(retry_cfg, server_sa, sni)
                .with_context(|| format!("{label} QUIC ECH retry connect init failed"))?;
            tokio::time::timeout(timeout, retry_conn)
                .await
                .with_context(|| format!("{label} QUIC ECH retry handshake timeout"))?
                .with_context(|| format!("{label} QUIC ECH retry handshake failed"))
        }
    }
}

/// Same as [`connect_quic_with_ech_retry`], optionally overriding the initial DCID length to
/// 8 random bytes for Chrome QUIC parroting (`parrot_dcid = true`) and constructing a fresh
/// [`quinn::Endpoint`] on ECH retry so zero-length local CIDs never collide with a draining
/// first attempt in `quinn-proto`'s `outgoing_connection_remotes` map.
#[allow(clippy::too_many_arguments)]
pub async fn connect_quic_with_ech_retry_parrot<T>(
    mut make_endpoint: impl FnMut() -> Result<(quinn::Endpoint, T)>,
    quic_crypto: &ResolvedQuicCrypto,
    transport: Arc<quinn::TransportConfig>,
    server_sa: std::net::SocketAddr,
    sni: &str,
    timeout: Duration,
    label: &str,
    parrot_dcid: bool,
) -> Result<(quinn::Endpoint, quinn::Connection, T)> {
    let apply_parrot = |cfg: &mut quinn::ClientConfig| {
        if parrot_dcid {
            cfg.initial_dst_cid_provider(Arc::new(|| {
                let mut id = [0u8; 8];
                let _ = awgm_crypto::random_bytes(&mut id);
                quinn::ConnectionId::new(&id)
            }));
        }
    };
    let (endpoint, meta) = make_endpoint()?;
    let attempt_utls = quic_crypto.utls.as_ref().map(|u| Arc::new(u.clone_fresh()));
    let first_crypto: Arc<dyn quinn::crypto::ClientConfig> = match &attempt_utls {
        Some(u) => Arc::clone(u) as Arc<dyn quinn::crypto::ClientConfig>,
        None => quic_crypto.as_client_config(),
    };
    let mut client_cfg = quinn::ClientConfig::new(first_crypto);
    apply_parrot(&mut client_cfg);
    client_cfg.transport_config(Arc::clone(&transport));

    let connecting = endpoint
        .connect_with(client_cfg, server_sa, sni)
        .with_context(|| format!("{label} QUIC connect init failed"))?;
    let first_res = tokio::time::timeout(timeout, connecting)
        .await
        .with_context(|| format!("{label} QUIC handshake timeout"))?;

    match first_res {
        Ok(conn) => Ok((endpoint, conn, meta)),
        Err(first_conn_err) => {
            let first_err = anyhow::Error::new(first_conn_err)
                .context(format!("{label} QUIC handshake failed"));
            let Some(attempt_u) = attempt_utls.as_ref() else {
                return Err(first_err);
            };
            let Some(retry_cfgs) = attempt_u
                .take_ech_retry_configs()
                .filter(|b| awgm_crypto::ech::select_ech_config(b).is_ok())
            else {
                return Err(first_err);
            };
            log::debug!(
                "{label}: QUIC ECH rejected by {server_sa}; retrying once on fresh endpoint with {}B retry_configs",
                retry_cfgs.len()
            );
            endpoint.close(0u32.into(), b"ech retry");
            drop(endpoint);
            drop(meta);
            let (retry_ep, retry_meta) = make_endpoint()?;
            let retry_utls = Arc::new(attempt_u.with_ech_retry_configs(retry_cfgs));
            let mut retry_cfg =
                quinn::ClientConfig::new(retry_utls as Arc<dyn quinn::crypto::ClientConfig>);
            apply_parrot(&mut retry_cfg);
            retry_cfg.transport_config(transport);
            let retry_conn = retry_ep
                .connect_with(retry_cfg, server_sa, sni)
                .with_context(|| format!("{label} QUIC ECH retry connect init failed"))?;
            let conn = tokio::time::timeout(timeout, retry_conn)
                .await
                .with_context(|| format!("{label} QUIC ECH retry handshake timeout"))?
                .with_context(|| format!("{label} QUIC ECH retry handshake failed"))?;
            Ok((retry_ep, conn, retry_meta))
        }
    }
}

/// Loads inline `tls.certificate` PEM entries (supporting both multi-block arrays and sing-box
/// line-split PEM arrays) and optional `tls.certificate_path` file.
pub fn load_tls_ca_pems(tls: &TlsConfig) -> Result<Vec<String>> {
    let mut pems = Vec::new();
    let inline_parts: Vec<&str> = tls
        .certificate
        .0
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if !inline_parts.is_empty() {
        pems.push(inline_parts.join("\n"));
    }
    if let Some(path) = tls
        .certificate_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read tls.certificate_path '{path}'"))?;
        if content.trim().is_empty() {
            bail!("tls.certificate_path '{path}' is empty");
        }
        pems.push(content);
    }
    Ok(pems)
}

impl StreamSecurity {
    pub fn from_config(
        tls: Option<&TlsConfig>,
        default_host: &str,
        transport: &StreamTransport,
    ) -> Result<Self> {
        Self::from_config_with(tls, default_host, transport, false)
    }

    pub fn from_config_with(
        tls: Option<&TlsConfig>,
        default_host: &str,
        transport: &StreamTransport,
        force_utls: bool,
    ) -> Result<Self> {
        let Some(tls) = tls else {
            return Ok(StreamSecurity::None);
        };
        if !tls.enabled {
            return Ok(StreamSecurity::None);
        }
        let sni = tls
            .server_name
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| default_host.to_string());
        let alpn = if tls.alpn.0.is_empty() {
            transport
                .preferred_alpn()
                .map(|a| vec![a.to_string()])
                .unwrap_or_default()
        } else {
            tls.alpn.0.clone()
        };

        if let Some(rc) = &tls.reality
            && rc.enabled
        {
            let public_key = decode_reality_key(&rc.public_key)?;
            let short_id = decode_short_id(&rc.short_id)?;
            let fp = tls
                .utls
                .as_ref()
                .map(|u| Fingerprint::parse(&u.fingerprint))
                .unwrap_or(Fingerprint::Chrome);
            Ok(StreamSecurity::Reality {
                cfg: RealityClientConfig {
                    server_name: sni,
                    public_key,
                    short_id,
                    fingerprint: fp,
                    alpn,
                },
                fragment: tls.fragment || tls.record_fragment,
                force_aes_first: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            })
        } else if force_utls || tls_uses_utls(tls) {
            let (ucfg, ech_query_domain) =
                build_utls_client_config_from_tls(tls, &sni, alpn, None, None)?;
            Ok(StreamSecurity::Utls {
                cfg: ucfg,
                ech_query_domain,
            })
        } else {
            let ca_pems = load_tls_ca_pems(tls)?;
            let mut tls_cfg =
                (*build_tls_client_config_with_ca(&alpn, tls.insecure, &ca_pems)?).clone();
            if tls.disable_sni {
                tls_cfg.enable_sni = false;
            }
            Ok(StreamSecurity::Tls {
                server_name: sni,
                tls_cfg: Arc::new(tls_cfg),
                fragment: tls.fragment || tls.record_fragment,
            })
        }
    }

    pub fn is_reality(&self) -> bool {
        matches!(self, StreamSecurity::Reality { .. })
    }

    /// Builds mandatory TLS/uTLS security for protocols that always run over TLS (Naive H2,
    /// TrustTunnel H2, MASQUE H2), supporting optional mTLS client auth, SPKI pinning, uTLS,
    /// ECH (static or DNS HTTPS RR), custom CA PEMs, and ClientHello record fragmentation.
    pub fn from_mandatory_tls(
        tls: Option<&TlsConfig>,
        sni: &str,
        alpn: Vec<String>,
        client_key: Option<&p256::ecdsa::SigningKey>,
        pinned_spki: Option<[u8; 65]>,
    ) -> Result<Self> {
        if let Some(t) = tls
            && tls_uses_utls(t)
        {
            let (ucfg, ech_query_domain) =
                build_utls_client_config_from_tls(t, sni, alpn, client_key, pinned_spki)?;
            return Ok(StreamSecurity::Utls {
                cfg: ucfg,
                ech_query_domain,
            });
        }
        let insecure = tls.is_some_and(|t| t.insecure);
        let disable_sni = tls.is_some_and(|t| t.disable_sni);
        let fragment = tls.is_some_and(|t| t.fragment || t.record_fragment);
        let ca_pems = match tls {
            Some(t) => load_tls_ca_pems(t)?,
            None => Vec::new(),
        };
        let mut tls_cfg = if client_key.is_some() || pinned_spki.is_some() {
            (*build_masque_tls_client_config(&alpn, client_key, pinned_spki, insecure, &ca_pems)?)
                .clone()
        } else {
            (*build_tls_client_config_with_ca(&alpn, insecure, &ca_pems)?).clone()
        };
        if disable_sni {
            tls_cfg.enable_sni = false;
        }
        Ok(StreamSecurity::Tls {
            server_name: sni.to_string(),
            tls_cfg: Arc::new(tls_cfg),
            fragment,
        })
    }

    pub async fn wrap_stream(
        &self,
        tcp: ProxyStream,
        timeout: Duration,
        label: &str,
    ) -> Result<ProxyStream> {
        self.wrap_stream_with_resolver(tcp, None, timeout, label)
            .await
    }

    /// Dials TCP + REALITY handshake directly returning the concrete `Tls13Stream<ProxyStream>`
    /// (used by both `StreamSecurity::dial_and_wrap_with_resolver` and VLESS Vision).
    ///
    /// On CPUs without hardware AES, offers `0x1303` first for 4–6× faster ChaCha20 with modern
    /// servers (Xray >= 25.5.16, sing-box >= 1.14, `awgm-servers`); if a legacy `aesgcmPreferred`
    /// server rejects auth and falls back to its camouflage cert (`RealityCertAuthFailed`),
    /// retries once with `0x1301` first and latches `force_aes_first` on success.
    pub async fn dial_reality_stream(
        server: &awgm_proto::TargetAddr,
        dial_opts: &crate::direct::DialOptions,
        rc: &RealityClientConfig,
        fragment: bool,
        force_aes_first: &std::sync::atomic::AtomicBool,
        timeout: Duration,
        label: &str,
    ) -> Result<Tls13Stream<ProxyStream>> {
        Self::dial_reality_stream_with_pref(
            server,
            dial_opts,
            rc,
            fragment,
            force_aes_first,
            timeout,
            label,
            prefer_chacha20_cipher(),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn dial_reality_stream_with_pref(
        server: &awgm_proto::TargetAddr,
        dial_opts: &crate::direct::DialOptions,
        rc: &RealityClientConfig,
        fragment: bool,
        force_aes_first: &std::sync::atomic::AtomicBool,
        timeout: Duration,
        label: &str,
        prefer_chacha_default: bool,
    ) -> Result<Tls13Stream<ProxyStream>> {
        let prefer_chacha = prefer_chacha_default && !force_aes_first.load(Ordering::Relaxed);
        let tcp = crate::direct::dial_tcp_stream(server, dial_opts)
            .await
            .with_context(|| format!("{label} dial server {server}"))?;
        let wire: ProxyStream = if fragment {
            Box::new(FragmentedTlsStream::new(tcp))
        } else {
            tcp
        };
        match tokio::time::timeout(
            timeout,
            Tls13Stream::connect_reality_with_cipher_order(wire, rc, prefer_chacha),
        )
        .await
        .with_context(|| format!("{label} REALITY handshake timeout"))?
        .with_context(|| format!("{label} REALITY handshake failed"))
        {
            Ok(s) => Ok(s),
            Err(first_err)
                if prefer_chacha && first_err.chain().any(|e| e.is::<RealityCertAuthFailed>()) =>
            {
                log::debug!(
                    "{label}: REALITY cert auth failed with ChaCha20-first on {server}; retrying once with AES-GCM-first for legacy server compatibility"
                );
                let tcp2 = crate::direct::dial_tcp_stream(server, dial_opts)
                    .await
                    .with_context(|| {
                        format!("{label} REALITY legacy-AES retry dial server {server}")
                    })?;
                let wire2: ProxyStream = if fragment {
                    Box::new(FragmentedTlsStream::new(tcp2))
                } else {
                    tcp2
                };
                let s = tokio::time::timeout(
                    timeout,
                    Tls13Stream::connect_reality_with_cipher_order(wire2, rc, false),
                )
                .await
                .with_context(|| format!("{label} REALITY legacy-AES handshake timeout"))?
                .with_context(|| format!("{label} REALITY legacy-AES handshake failed"))?;
                force_aes_first.store(true, Ordering::Relaxed);
                Ok(s)
            }
            Err(e) => Err(e),
        }
    }

    /// Dials TCP to `server` and wraps the connection with TLS/uTLS/REALITY, automatically
    /// performing an RFC 9849 §6.1.6 single-shot re-dial if the server rejects ECH with
    /// updated `retry_configs`, or a single-shot AES-first fallback for legacy REALITY servers.
    pub async fn dial_and_wrap_with_resolver(
        &self,
        server: &awgm_proto::TargetAddr,
        dial_opts: &crate::direct::DialOptions,
        timeout: Duration,
        label: &str,
    ) -> Result<ProxyStream> {
        if let StreamSecurity::Reality {
            cfg: rc,
            fragment,
            force_aes_first,
        } = self
        {
            let tls_stream = Self::dial_reality_stream(
                server,
                dial_opts,
                rc,
                *fragment,
                force_aes_first,
                timeout,
                label,
            )
            .await?;
            return Ok(Box::new(tls_stream) as ProxyStream);
        }
        let tcp = crate::direct::dial_tcp_stream(server, dial_opts)
            .await
            .with_context(|| format!("{label} dial server {server}"))?;
        match self
            .wrap_stream_with_resolver_inner(tcp, Some(dial_opts), timeout, label, None)
            .await
        {
            Ok(s) => Ok(s),
            Err(first_err) => {
                let Some(retry_cfgs) = extract_valid_ech_retry_configs(&first_err) else {
                    return Err(first_err);
                };
                log::debug!(
                    "{label}: ECH rejected by {server}; retrying once with {}B retry_configs",
                    retry_cfgs.len()
                );
                let tcp2 = crate::direct::dial_tcp_stream(server, dial_opts)
                    .await
                    .with_context(|| format!("{label} ECH retry dial server {server}"))?;
                self.wrap_stream_with_resolver_inner(
                    tcp2,
                    Some(dial_opts),
                    timeout,
                    label,
                    Some(retry_cfgs),
                )
                .await
            }
        }
    }

    /// Dials TCP to `server` and returns a concrete `Tls13Stream<ProxyStream>` for REALITY or uTLS
    /// (used by VLESS `xtls-rprx-vision`), preserving both REALITY legacy-AES fallback and RFC 9849
    /// single-shot ECH `retry_configs` recovery.
    pub async fn dial_tls13(
        &self,
        server: &awgm_proto::TargetAddr,
        dial_opts: &crate::direct::DialOptions,
        timeout: Duration,
        label: &str,
    ) -> Result<Option<Tls13Stream<ProxyStream>>> {
        match self {
            StreamSecurity::Reality {
                cfg: rc,
                fragment,
                force_aes_first,
            } => {
                let s = Self::dial_reality_stream(
                    server,
                    dial_opts,
                    rc,
                    *fragment,
                    force_aes_first,
                    timeout,
                    label,
                )
                .await?;
                Ok(Some(s))
            }
            StreamSecurity::Utls { .. } => {
                let tcp = crate::direct::dial_tcp_stream(server, dial_opts)
                    .await
                    .with_context(|| format!("{label} dial server {server}"))?;
                match self
                    .connect_tls13_inner(tcp, Some(dial_opts), timeout, label, None)
                    .await
                {
                    Ok(s) => Ok(s),
                    Err(first_err) => {
                        let Some(retry_cfgs) = extract_valid_ech_retry_configs(&first_err) else {
                            return Err(first_err);
                        };
                        log::debug!(
                            "{label}: ECH rejected by {server}; retrying once with {}B retry_configs",
                            retry_cfgs.len()
                        );
                        let tcp2 = crate::direct::dial_tcp_stream(server, dial_opts)
                            .await
                            .with_context(|| format!("{label} ECH retry dial server {server}"))?;
                        self.connect_tls13_inner(
                            tcp2,
                            Some(dial_opts),
                            timeout,
                            label,
                            Some(retry_cfgs),
                        )
                        .await
                    }
                }
            }
            StreamSecurity::None | StreamSecurity::Tls { .. } => Ok(None),
        }
    }

    pub async fn connect_tls13(
        &self,
        tcp: ProxyStream,
        dial_opts: Option<&crate::direct::DialOptions>,
        timeout: Duration,
        label: &str,
    ) -> Result<Option<Tls13Stream<ProxyStream>>> {
        self.connect_tls13_inner(tcp, dial_opts, timeout, label, None)
            .await
    }

    async fn connect_tls13_inner(
        &self,
        tcp: ProxyStream,
        dial_opts: Option<&crate::direct::DialOptions>,
        timeout: Duration,
        label: &str,
        ech_override: Option<Vec<u8>>,
    ) -> Result<Option<Tls13Stream<ProxyStream>>> {
        match self {
            StreamSecurity::Reality {
                cfg: rc,
                fragment,
                force_aes_first,
            } => {
                let wire: ProxyStream = if *fragment {
                    Box::new(FragmentedTlsStream::new(tcp))
                } else {
                    tcp
                };
                let prefer_chacha =
                    prefer_chacha20_cipher() && !force_aes_first.load(Ordering::Relaxed);
                let s = tokio::time::timeout(
                    timeout,
                    Tls13Stream::connect_reality_with_cipher_order(wire, rc, prefer_chacha),
                )
                .await
                .with_context(|| format!("{label} REALITY handshake timeout"))?
                .with_context(|| format!("{label} REALITY handshake failed"))?;
                Ok(Some(s))
            }
            StreamSecurity::Utls {
                cfg,
                ech_query_domain,
            } => {
                let ucfg = resolve_utls_cfg(
                    cfg,
                    ech_query_domain.as_deref(),
                    dial_opts,
                    timeout,
                    label,
                    ech_override,
                )
                .await?;
                let s =
                    tokio::time::timeout(timeout, awgm_crypto::utls::connect_utls_tls13(tcp, ucfg))
                        .await
                        .with_context(|| format!("{label} uTLS handshake timeout"))?
                        .with_context(|| format!("{label} uTLS handshake failed"))?;
                Ok(Some(s))
            }
            StreamSecurity::None | StreamSecurity::Tls { .. } => Ok(None),
        }
    }

    pub async fn wrap_stream_with_resolver(
        &self,
        tcp: ProxyStream,
        dial_opts: Option<&crate::direct::DialOptions>,
        timeout: Duration,
        label: &str,
    ) -> Result<ProxyStream> {
        self.wrap_stream_with_resolver_inner(tcp, dial_opts, timeout, label, None)
            .await
    }

    async fn wrap_stream_with_resolver_inner(
        &self,
        tcp: ProxyStream,
        dial_opts: Option<&crate::direct::DialOptions>,
        timeout: Duration,
        label: &str,
        ech_override: Option<Vec<u8>>,
    ) -> Result<ProxyStream> {
        match self {
            StreamSecurity::None => Ok(tcp),
            StreamSecurity::Reality {
                cfg: rc,
                fragment,
                force_aes_first,
            } => {
                let wire: ProxyStream = if *fragment {
                    Box::new(FragmentedTlsStream::new(tcp))
                } else {
                    tcp
                };
                let prefer_chacha =
                    prefer_chacha20_cipher() && !force_aes_first.load(Ordering::Relaxed);
                let tls_stream = tokio::time::timeout(
                    timeout,
                    Tls13Stream::connect_reality_with_cipher_order(wire, rc, prefer_chacha),
                )
                .await
                .with_context(|| format!("{label} REALITY handshake timeout"))?
                .with_context(|| format!("{label} REALITY handshake failed"))?;
                Ok(Box::new(tls_stream) as ProxyStream)
            }
            StreamSecurity::Utls {
                cfg,
                ech_query_domain,
            } => {
                let ucfg = resolve_utls_cfg(
                    cfg,
                    ech_query_domain.as_deref(),
                    dial_opts,
                    timeout,
                    label,
                    ech_override,
                )
                .await?;
                let tls_stream = tokio::time::timeout(timeout, connect_utls(tcp, ucfg))
                    .await
                    .with_context(|| format!("{label} uTLS handshake timeout"))?
                    .with_context(|| format!("{label} uTLS handshake failed"))?;
                Ok(Box::new(tls_stream) as ProxyStream)
            }
            StreamSecurity::Tls {
                server_name,
                tls_cfg,
                fragment,
            } => {
                let wire: ProxyStream = if *fragment {
                    Box::new(FragmentedTlsStream::new(tcp))
                } else {
                    tcp
                };
                let connector = TlsConnector::from(Arc::clone(tls_cfg));
                let sni_clean = server_name
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .to_string();
                let sni = ServerName::try_from(sni_clean)
                    .map_err(|_| anyhow::anyhow!("invalid TLS server_name '{server_name}'"))?;
                let tls_stream = tokio::time::timeout(timeout, connector.connect(sni, wire))
                    .await
                    .with_context(|| format!("{label} TLS handshake timeout"))?
                    .with_context(|| format!("{label} TLS handshake failed"))?;
                Ok(Box::new(tls_stream) as ProxyStream)
            }
        }
    }
}

async fn resolve_utls_cfg(
    cfg: &UtlsClientConfig,
    ech_query_domain: Option<&str>,
    dial_opts: Option<&crate::direct::DialOptions>,
    timeout: Duration,
    label: &str,
    ech_override: Option<Vec<u8>>,
) -> Result<UtlsClientConfig> {
    let mut ucfg = cfg.clone();
    if let Some(override_ech) = ech_override {
        ucfg.ech_config_list = Some(override_ech);
    } else if ucfg.ech_config_list.is_none()
        && let Some(dom) = ech_query_domain
    {
        let Some(res) = dial_opts.and_then(|o| o.attached_resolver()) else {
            bail!("{label}: tls.ech enabled without static config and no DNS resolver for '{dom}'");
        };
        let server_tag = dial_opts.and_then(|o| o.domain_resolver_tag.as_deref());
        let ech_wire = tokio::time::timeout(timeout, res.lookup_ech_config(dom, server_tag))
            .await
            .with_context(|| format!("{label}: DNS HTTPS ECH lookup timeout for '{dom}'"))?
            .with_context(|| format!("{label}: DNS HTTPS ECH lookup failed for '{dom}'"))?
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "{label}: DNS HTTPS record for '{dom}' published no supported ECH config"
                )
            })?;
        ucfg.ech_config_list = Some(ech_wire);
    }
    Ok(ucfg)
}

fn strip_ed_query_param(raw: &str) -> (String, Option<usize>) {
    if let Some(idx) = raw.find("?ed=") {
        let rest = &raw[idx + 4..];
        let (num_str, tail) = match rest.find('&') {
            Some(amp) => (&rest[..amp], Some(&rest[amp + 1..])),
            None => (rest, None),
        };
        if let Ok(n) = num_str.parse::<usize>() {
            let prefix = &raw[..idx];
            let rebuilt = match tail {
                Some(t) if !t.is_empty() => format!("{prefix}?{t}"),
                _ => prefix.to_string(),
            };
            return (rebuilt, Some(n));
        }
    }
    (raw.to_string(), None)
}

fn normalize_http_path(p: &str) -> Result<String> {
    let trimmed = p.trim();
    if trimmed.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        bail!("invalid whitespace or control char in HTTP transport path '{p}'");
    }
    if trimmed.is_empty() {
        Ok("/".to_string())
    } else if trimmed.starts_with('/') {
        Ok(trimmed.to_string())
    } else {
        Ok(format!("/{trimmed}"))
    }
}

pub(crate) fn validate_header_name(k: &str) -> Result<()> {
    if k.is_empty()
        || !k.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
    {
        bail!("invalid HTTP header name '{k}'");
    }
    Ok(())
}

pub(crate) fn validate_header_val(name: &str, v: &str) -> Result<()> {
    if !v.bytes().all(|b| b == b'\t' || (0x20..=0x7e).contains(&b)) {
        bail!("invalid HTTP header value for '{name}'");
    }
    Ok(())
}

type ExtractedHeaders = (Option<String>, Vec<(String, String)>);

fn extract_headers(
    map: &HashMap<String, awgm_proto::config::StringOrVec>,
) -> Result<ExtractedHeaders> {
    let mut host = None;
    let mut custom = Vec::new();
    for (k, vals) in map {
        // RFC 7230 OWS trimming (SP / HTAB only so leading/trailing CR/LF are rejected)
        let key = k.trim_matches(|c| c == ' ' || c == '\t');
        validate_header_name(key)?;
        for raw_v in &vals.0 {
            let val = raw_v.trim_matches(|c| c == ' ' || c == '\t');
            validate_header_val(key, val)?;
            if key.eq_ignore_ascii_case("host") {
                if !val.is_empty() {
                    host = Some(val.to_string());
                }
            } else if !matches!(
                key.to_ascii_lowercase().as_str(),
                "connection" | "upgrade" | "sec-websocket-key" | "sec-websocket-version"
            ) {
                custom.push((key.to_string(), val.to_string()));
            }
        }
    }
    Ok((host, custom))
}

async fn read_http_upgrade_headers<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<(String, Vec<u8>)> {
    let mut buf = Vec::with_capacity(512);
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = std::str::from_utf8(&buf[..pos])
                .context("HTTP upgrade response headers not valid UTF-8")?
                .to_string();
            let leftover = buf[pos + 4..].to_vec();
            return Ok((head, leftover));
        }
        if buf.len() >= MAX_HTTP_UPGRADE_HDR {
            bail!("HTTP upgrade response headers exceeded {MAX_HTTP_UPGRADE_HDR} bytes");
        }
        let mut tmp = [0u8; 1024];
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            bail!("connection closed during HTTP upgrade response");
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

// ---- WebSocket (RFC 6455) ----

pub async fn connect_ws(
    mut stream: ProxyStream,
    cfg: &WsConfig,
    early_data: Option<&[u8]>,
) -> Result<(ProxyStream, usize)> {
    let mut key_raw = [0u8; 16];
    random_bytes(&mut key_raw)?;
    let ws_key = base64::engine::general_purpose::STANDARD.encode(key_raw);

    let mut sha1 = Sha1::new();
    sha1.update(ws_key.as_bytes());
    sha1.update(WS_GUID.as_bytes());
    let expected_accept = base64::engine::general_purpose::STANDARD.encode(sha1.finalize());

    let mut req = String::with_capacity(512);
    req.push_str(&format!(
        "GET {} HTTP/1.1\r\n\
         Host: {}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {}\r\n\
         Sec-WebSocket-Version: 13\r\n",
        cfg.path, cfg.host, ws_key
    ));

    let mut early_consumed = 0usize;
    if cfg.max_early_data > 0
        && !cfg.early_data_header_name.is_empty()
        && let Some(ed) = early_data
        && !ed.is_empty()
    {
        let take = ed.len().min(cfg.max_early_data).min(2048);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&ed[..take]);
        req.push_str(&format!("{}: {}\r\n", cfg.early_data_header_name, encoded));
        early_consumed = take;
    }

    for (k, v) in &cfg.headers {
        if !cfg.early_data_header_name.is_empty()
            && k.eq_ignore_ascii_case(&cfg.early_data_header_name)
            && early_consumed > 0
        {
            continue;
        }
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let (head, leftover) = read_http_upgrade_headers(&mut stream).await?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if status_code != 101 {
        bail!("WebSocket upgrade rejected with HTTP {status_code} ({status_line})");
    }

    let mut accept_ok = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.eq_ignore_ascii_case("sec-websocket-accept")
            && v.trim() == expected_accept
        {
            accept_ok = true;
        }
    }
    if !accept_ok {
        bail!("WebSocket server returned invalid or missing Sec-WebSocket-Accept");
    }

    Ok((
        Box::new(WsStream::new(stream, leftover)) as ProxyStream,
        early_consumed,
    ))
}

#[cfg(target_pointer_width = "64")]
const WS_RETAIN_RAW_BUF_CAP: usize = 64 * 1024;
#[cfg(not(target_pointer_width = "64"))]
const WS_RETAIN_RAW_BUF_CAP: usize = 16 * 1024;
#[cfg(target_pointer_width = "64")]
const WS_SHRINK_TARGET_CAP: usize = 32 * 1024;
#[cfg(not(target_pointer_width = "64"))]
const WS_SHRINK_TARGET_CAP: usize = 16 * 1024;
const MAX_WS_BATCH_FRAMES: usize = 64;

struct WsStream<S> {
    inner: S,
    raw_in: Vec<u8>,
    raw_pos: usize,
    plain_in: Vec<u8>,
    plain_pos: usize,
    read_eof: bool,
    pending_err: Option<io::Error>,
    tx_buf: Vec<u8>,
    tx_pos: usize,
    /// True ONLY while an `AsyncWrite` call (`poll_write`/`poll_flush`/`poll_shutdown`) has
    /// returned `Poll::Pending` and is parked on `inner`, so `poll_read` Pong replies never
    /// steal `inner`'s write-readiness waker or busy-spin under write backpressure.
    writer_parked: bool,
    pong_pending: bool,
    shutdown_started: bool,
}

thread_local! {
    /// Batched 4-byte RFC 6455 masking-key pool (64 masks per OS `getrandom` call).
    static WS_MASK_POOL: std::cell::RefCell<([u8; 256], usize)> =
        const { std::cell::RefCell::new(([0u8; 256], 256)) };
}

#[inline]
fn next_ws_mask() -> io::Result<[u8; 4]> {
    WS_MASK_POOL.with(|cell| {
        let mut g = cell.borrow_mut();
        if g.1 + 4 > g.0.len() {
            random_bytes(&mut g.0).map_err(|e| io::Error::other(e.to_string()))?;
            g.1 = 0;
        }
        let mask = [g.0[g.1], g.0[g.1 + 1], g.0[g.1 + 2], g.0[g.1 + 3]];
        g.1 += 4;
        Ok(mask)
    })
}

/// Endian-agnostic word-at-a-time RFC 6455 WebSocket payload masking (`u64`/`u32` chunks).
#[inline]
fn apply_ws_mask(data: &mut [u8], mask: [u8; 4]) {
    let m64 = u64::from_ne_bytes([
        mask[0], mask[1], mask[2], mask[3], mask[0], mask[1], mask[2], mask[3],
    ]);
    let (chunks, rem) = data.as_chunks_mut::<8>();
    for ch in chunks {
        let w = u64::from_ne_bytes(*ch) ^ m64;
        *ch = w.to_ne_bytes();
    }
    let mut off = 0usize;
    if rem.len() >= 4 {
        let m32 = u32::from_ne_bytes(mask);
        let w = u32::from_ne_bytes(rem[..4].try_into().unwrap()) ^ m32;
        rem[..4].copy_from_slice(&w.to_ne_bytes());
        off = 4;
    }
    for (i, b) in rem[off..].iter_mut().enumerate() {
        *b ^= mask[(off + i) & 3];
    }
}

impl<S> WsStream<S> {
    fn new(inner: S, leftover: Vec<u8>) -> Self {
        Self {
            inner,
            raw_in: leftover,
            raw_pos: 0,
            plain_in: Vec::new(),
            plain_pos: 0,
            read_eof: false,
            pending_err: None,
            tx_buf: Vec::with_capacity(4096),
            tx_pos: 0,
            writer_parked: false,
            pong_pending: false,
            shutdown_started: false,
        }
    }

    fn encode_client_frame(&mut self, opcode: u8, payload: &[u8]) -> io::Result<()> {
        let mask = next_ws_mask()?;

        self.tx_buf.push(0x80 | (opcode & 0x0F));
        let len = payload.len();
        if len < 126 {
            self.tx_buf.push(0x80 | (len as u8));
        } else if len <= u16::MAX as usize {
            self.tx_buf.push(0x80 | 126);
            self.tx_buf.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            self.tx_buf.push(0x80 | 127);
            self.tx_buf.extend_from_slice(&(len as u64).to_be_bytes());
        }
        self.tx_buf.extend_from_slice(&mask);
        let start = self.tx_buf.len();
        self.tx_buf.extend_from_slice(payload);
        apply_ws_mask(&mut self.tx_buf[start..], mask);
        Ok(())
    }

    fn compact_raw_in(&mut self) {
        if self.raw_pos > 0 {
            if self.raw_pos >= self.raw_in.len() {
                self.raw_in.clear();
            } else {
                self.raw_in.drain(..self.raw_pos);
            }
            self.raw_pos = 0;
        }
        if self.raw_in.capacity() > WS_RETAIN_RAW_BUF_CAP
            && self.raw_in.len() <= WS_SHRINK_TARGET_CAP
        {
            self.raw_in.shrink_to(WS_SHRINK_TARGET_CAP);
        }
    }

    fn consume_raw_in(&mut self, n: usize) {
        self.raw_pos += n;
        if self.raw_pos >= self.raw_in.len() {
            self.raw_in.clear();
            self.raw_pos = 0;
            if self.raw_in.capacity() > WS_RETAIN_RAW_BUF_CAP {
                self.raw_in.shrink_to(WS_SHRINK_TARGET_CAP);
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> WsStream<S> {
    fn try_drain_tx(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        while self.tx_pos < self.tx_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.tx_buf[self.tx_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "WebSocket inner stream closed",
                    )));
                }
                Poll::Ready(Ok(n)) => self.tx_pos += n,
            }
        }
        self.tx_buf.clear();
        self.tx_pos = 0;
        if self.tx_buf.capacity() > WS_RETAIN_RAW_BUF_CAP {
            self.tx_buf.shrink_to(WS_SHRINK_TARGET_CAP);
        }
        self.pong_pending = false;
        Poll::Ready(Ok(()))
    }

    /// Best-effort Pong drain/flush called from `poll_read` ONLY when no `AsyncWrite` call
    /// is parked on `inner` (`!writer_parked`) and shutdown has not started. When a writer IS
    /// parked, `inner` already holds its waker and will wake it once writable to drain both the
    /// pending data and any queued Pong without spinning or stealing the write waker.
    fn maybe_flush_pong_from_reader(&mut self, cx: &mut TaskContext<'_>) {
        if !self.pong_pending || self.shutdown_started || self.writer_parked {
            return;
        }
        while self.tx_pos < self.tx_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.tx_buf[self.tx_pos..]) {
                Poll::Pending => return,
                Poll::Ready(Ok(n)) if n > 0 => self.tx_pos += n,
                Poll::Ready(_) => {
                    self.pong_pending = false;
                    return;
                }
            }
        }
        self.tx_buf.clear();
        self.tx_pos = 0;
        if Pin::new(&mut self.inner).poll_flush(cx).is_ready() {
            self.pong_pending = false;
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        this.maybe_flush_pong_from_reader(cx);

        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let start_filled = buf.filled().len();

        if this.plain_pos < this.plain_in.len() {
            let avail = &this.plain_in[this.plain_pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            this.plain_pos += n;
            if this.plain_pos == this.plain_in.len() {
                this.plain_in = Vec::new();
                this.plain_pos = 0;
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

        macro_rules! fail_or_defer {
            ($err:expr) => {{
                let err: io::Error = $err;
                this.read_eof = true;
                if buf.filled().len() > start_filled {
                    this.pending_err = Some(err);
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(err));
            }};
        }

        let mut frames = 0usize;
        loop {
            while buf.remaining() > 0 {
                if frames >= MAX_WS_BATCH_FRAMES {
                    if buf.filled().len() > start_filled {
                        return Poll::Ready(Ok(()));
                    }
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                let avail = this.raw_in.len() - this.raw_pos;
                if avail < 2 {
                    break;
                }
                let s = &this.raw_in[this.raw_pos..];
                let opcode = s[0] & 0x0F;
                let masked = (s[1] & 0x80) != 0;
                let len7 = (s[1] & 0x7F) as usize;
                let (hdr_len, payload_len) = if len7 < 126 {
                    (2usize, len7)
                } else if len7 == 126 {
                    if avail < 4 {
                        break;
                    }
                    (4, u16::from_be_bytes([s[2], s[3]]) as usize)
                } else if avail < 10 {
                    break;
                } else {
                    let v = u64::from_be_bytes([s[2], s[3], s[4], s[5], s[6], s[7], s[8], s[9]]);
                    if v > MAX_WS_FRAME_LEN as u64 {
                        fail_or_defer!(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("WebSocket frame too large: {v}"),
                        ));
                    }
                    (10, v as usize)
                };

                if opcode >= 0x08 && payload_len > 125 {
                    fail_or_defer!(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "WebSocket control frame exceeds 125 bytes",
                    ));
                }
                if payload_len > MAX_WS_FRAME_LEN {
                    fail_or_defer!(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("WebSocket frame exceeds {MAX_WS_FRAME_LEN} bytes"),
                    ));
                }
                let mask_len = if masked { 4 } else { 0 };
                let total_len = hdr_len + mask_len + payload_len;
                if avail < total_len {
                    break;
                }

                let start = this.raw_pos;
                let mask_key = if masked {
                    let m = &this.raw_in[start + hdr_len..start + hdr_len + 4];
                    Some([m[0], m[1], m[2], m[3]])
                } else {
                    None
                };
                let pstart = start + hdr_len + mask_len;
                let pend = pstart + payload_len;
                match opcode {
                    0x00..=0x02 => {
                        if payload_len > 0 {
                            if let Some(mk) = mask_key {
                                apply_ws_mask(&mut this.raw_in[pstart..pend], mk);
                            }
                            let n = payload_len.min(buf.remaining());
                            buf.put_slice(&this.raw_in[pstart..pstart + n]);
                            if n < payload_len {
                                this.plain_in.clear();
                                this.plain_in
                                    .extend_from_slice(&this.raw_in[pstart + n..pend]);
                                this.plain_pos = 0;
                            }
                        }
                        this.consume_raw_in(total_len);
                        frames += 1;
                    }
                    0x08 => {
                        this.consume_raw_in(total_len);
                        this.read_eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    0x09 => {
                        let mut ping_buf = [0u8; 125];
                        ping_buf[..payload_len].copy_from_slice(&this.raw_in[pstart..pend]);
                        if let Some(mk) = mask_key {
                            apply_ws_mask(&mut ping_buf[..payload_len], mk);
                        }
                        this.consume_raw_in(total_len);
                        // Ping -> queue masked Pong unless shutdown already started
                        if !this.shutdown_started
                            && this.tx_buf.len() < 64 * 1024
                            && this
                                .encode_client_frame(0x0A, &ping_buf[..payload_len])
                                .is_ok()
                        {
                            this.pong_pending = true;
                            this.maybe_flush_pong_from_reader(cx);
                        }
                        frames += 1;
                    }
                    0x0A => {
                        this.consume_raw_in(total_len);
                        frames += 1;
                    }
                    other => {
                        fail_or_defer!(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("unsupported WebSocket opcode {other:#x}"),
                        ));
                    }
                }
            }

            if buf.filled().len() > start_filled {
                return Poll::Ready(Ok(()));
            }

            if this.raw_pos > 16_384 || (this.raw_pos > 0 && this.raw_pos == this.raw_in.len()) {
                this.compact_raw_in();
            }
            if this.raw_in.capacity() - this.raw_in.len() < 16_384 {
                this.compact_raw_in();
                this.raw_in.reserve(16_384);
            }
            let old_len = this.raw_in.len();
            let spare = this.raw_in.spare_capacity_mut();
            let read_cap = spare.len().min(32_768);
            let expected_ptr = spare.as_ptr() as *const u8;
            let mut rbuf = ReadBuf::uninit(&mut spare[..read_cap]);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    let n = filled.len();
                    if n == 0 {
                        this.read_eof = true;
                        if this.raw_pos < this.raw_in.len() {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated WebSocket frame at EOF",
                            )));
                        }
                        return Poll::Ready(Ok(()));
                    }
                    if filled.as_ptr() == expected_ptr && n <= read_cap {
                        // SAFETY: `poll_read` initialized `n` bytes at `spare[..n]` via `ReadBuf::uninit`.
                        unsafe {
                            this.raw_in.set_len(old_len + n);
                        }
                    } else {
                        let copy = filled.to_vec();
                        this.raw_in.extend_from_slice(&copy);
                    }
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WsStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        match this.try_drain_tx(cx) {
            Poll::Pending => {
                this.writer_parked = true;
                return Poll::Pending;
            }
            Poll::Ready(Err(e)) => {
                this.writer_parked = false;
                return Poll::Ready(Err(e));
            }
            Poll::Ready(Ok(())) => {
                this.writer_parked = false;
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(MAX_WS_WRITE_CHUNK);
        this.encode_client_frame(0x02, &buf[..take])?;
        if let Poll::Ready(Err(e)) = this.try_drain_tx(cx) {
            return Poll::Ready(Err(e));
        }
        // Returning Ready means no writer task is parked on `inner`, even if eager drain got Pending.
        this.writer_parked = false;
        Poll::Ready(Ok(take))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        match this.try_drain_tx(cx) {
            Poll::Pending => {
                this.writer_parked = true;
                return Poll::Pending;
            }
            Poll::Ready(Err(e)) => {
                this.writer_parked = false;
                return Poll::Ready(Err(e));
            }
            Poll::Ready(Ok(())) => {
                this.writer_parked = false;
            }
        }
        match Pin::new(&mut this.inner).poll_flush(cx) {
            Poll::Pending => {
                this.writer_parked = true;
                Poll::Pending
            }
            Poll::Ready(res) => {
                this.writer_parked = false;
                Poll::Ready(res)
            }
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        this.shutdown_started = true;
        match this.try_drain_tx(cx) {
            Poll::Pending => {
                this.writer_parked = true;
                return Poll::Pending;
            }
            Poll::Ready(Err(e)) => {
                this.writer_parked = false;
                return Poll::Ready(Err(e));
            }
            Poll::Ready(Ok(())) => {
                this.writer_parked = false;
            }
        }
        match Pin::new(&mut this.inner).poll_shutdown(cx) {
            Poll::Pending => {
                this.writer_parked = true;
                Poll::Pending
            }
            Poll::Ready(res) => {
                this.writer_parked = false;
                Poll::Ready(res)
            }
        }
    }
}

// ---- HTTPUpgrade ----

pub async fn connect_httpupgrade(
    mut stream: ProxyStream,
    cfg: &HttpUpgradeConfig,
) -> Result<ProxyStream> {
    let has_ua = cfg
        .headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("user-agent"));
    let mut req = format!(
        "GET {} HTTP/1.1\r\n\
         Host: {}\r\n\
         Connection: Upgrade\r\n\
         Upgrade: websocket\r\n",
        cfg.path, cfg.host
    );
    if !has_ua {
        req.push_str("User-Agent: Mozilla/5.0\r\n");
    }
    for (k, v) in &cfg.headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let (head, leftover) = read_http_upgrade_headers(&mut stream).await?;
    let status_line = head.split("\r\n").next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if status_code != 101 {
        bail!("HTTPUpgrade rejected with HTTP {status_code} ({status_line})");
    }

    Ok(Box::new(PrefixedStream::new(stream, leftover)) as ProxyStream)
}

// ---- gRPC (Xray / sing-box Gun over HTTP/2) ----

pub(crate) fn format_uri_host(host: &str) -> String {
    let trimmed = host.trim();
    if trimmed.starts_with('[') && trimmed.contains("]:") {
        return trimmed.to_string();
    }
    let clean = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if clean.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{clean}]")
    } else {
        trimmed.to_string()
    }
}

#[cfg(target_pointer_width = "64")]
const H2_POOL_MAX_FRAME_SIZE: u32 = 65_536;
#[cfg(not(target_pointer_width = "64"))]
const H2_POOL_MAX_FRAME_SIZE: u32 = 32_768;

#[cfg(target_pointer_width = "64")]
const GRPC_H2_STREAM_WINDOW: u32 = 2 * 1024 * 1024;
#[cfg(target_pointer_width = "64")]
const GRPC_H2_CONN_WINDOW: u32 = 4 * 1024 * 1024;
#[cfg(not(target_pointer_width = "64"))]
const GRPC_H2_STREAM_WINDOW: u32 = 512 * 1024;
#[cfg(not(target_pointer_width = "64"))]
const GRPC_H2_CONN_WINDOW: u32 = 1024 * 1024;
#[cfg(target_pointer_width = "64")]
const GRPC_RETAIN_RAW_BUF_CAP: usize = 64 * 1024;
#[cfg(not(target_pointer_width = "64"))]
const GRPC_RETAIN_RAW_BUF_CAP: usize = 16 * 1024;
#[cfg(target_pointer_width = "64")]
const GRPC_SHRINK_TARGET_CAP: usize = 32 * 1024;
#[cfg(not(target_pointer_width = "64"))]
const GRPC_SHRINK_TARGET_CAP: usize = 16 * 1024;
const MAX_GRPC_BATCH_FRAMES: usize = 64;
const MAX_GRPC_BATCH_H2_POLLS: usize = 16;

/// Decodes a 64-bit protobuf base-128 varint (at most 10 bytes, rejecting overflow past bit 63)
/// so 32-bit targets (MIPS) never silently truncate high bits or reject valid 64-bit unknown fields.
fn decode_proto_varint_u64(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    for byte_idx in 0..10 {
        if *pos >= buf.len() {
            return None;
        }
        let b = buf[*pos];
        *pos += 1;
        if byte_idx == 9 && (b & 0xFE) != 0 {
            return None;
        }
        val |= ((b & 0x7F) as u64) << shift;
        if (b & 0x80) == 0 {
            return Some(val);
        }
        shift += 7;
    }
    None
}

/// Encodes raw bytes into a single gRPC Gun `Hunk` frame:
/// `[0x00 (uncompressed)][u32 BE proto_len][0x0A][varint(data.len())][data]`
fn encode_grpc_hunk_frame<B: BufMut>(data: &[u8], out: &mut B) {
    let mut varint_buf = [0u8; 10];
    let mut varint_len = 0usize;
    let mut v = data.len();
    while v >= 0x80 {
        varint_buf[varint_len] = ((v & 0x7F) as u8) | 0x80;
        varint_len += 1;
        v >>= 7;
    }
    varint_buf[varint_len] = v as u8;
    varint_len += 1;
    let proto_len = 1 + varint_len + data.len();
    out.put_u8(0x00);
    out.put_slice(&(proto_len as u32).to_be_bytes());
    out.put_u8(0x0A);
    out.put_slice(&varint_buf[..varint_len]);
    out.put_slice(data);
}

/// Zero-copy fast path for standard single-field protobuf `Hunk { bytes data = 1; }`
/// (`0x0A <varint len> <exact payload bytes>`). Returns `None` if unknown/multiple fields
/// or malformed framing are present so `decode_grpc_hunk_body` handles full validation.
fn try_slice_single_grpc_hunk(body: &[u8]) -> Option<&[u8]> {
    if body.is_empty() {
        return Some(&[]);
    }
    if body[0] != 0x0A {
        return None;
    }
    let mut pos = 1usize;
    let raw_len = decode_proto_varint_u64(body, &mut pos)?;
    let len = usize::try_from(raw_len).ok()?;
    let end = pos.checked_add(len)?;
    if end == body.len() {
        Some(&body[pos..end])
    } else {
        None
    }
}

/// Decodes protobuf `Hunk { bytes data = 1; }` body, ignoring any unknown fields cleanly.
fn decode_grpc_hunk_body(body: &[u8]) -> io::Result<Vec<u8>> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos < body.len() {
        let tag = decode_proto_varint_u64(body, &mut pos)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad protobuf tag"))?;
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        match wire_type {
            0 => {
                let _ = decode_proto_varint_u64(body, &mut pos).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "bad protobuf varint")
                })?;
            }
            1 => {
                if pos + 8 > body.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "truncated protobuf fixed64",
                    ));
                }
                pos += 8;
            }
            2 => {
                let raw_len = decode_proto_varint_u64(body, &mut pos).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "bad protobuf bytes len")
                })?;
                let len = usize::try_from(raw_len).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "protobuf bytes len overflow")
                })?;
                if pos.checked_add(len).is_none_or(|end| end > body.len()) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "truncated protobuf bytes field",
                    ));
                }
                if field_num == 1 {
                    out.extend_from_slice(&body[pos..pos + len]);
                }
                pos += len;
            }
            5 => {
                if pos + 4 > body.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "truncated protobuf fixed32",
                    ));
                }
                pos += 4;
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unsupported protobuf wire type {wire_type}"),
                ));
            }
        }
    }
    Ok(out)
}

pub async fn connect_grpc(transport: ProxyStream, cfg: &GrpcConfig) -> Result<ProxyStream> {
    let (h2_send, conn) = h2::client::Builder::new()
        .initial_window_size(GRPC_H2_STREAM_WINDOW)
        .initial_connection_window_size(GRPC_H2_CONN_WINDOW)
        .max_frame_size(H2_POOL_MAX_FRAME_SIZE)
        .enable_push(false)
        .handshake(transport)
        .await
        .context("gRPC HTTP/2 handshake failed")?;

    tokio::spawn(async move {
        if let Err(e) = conn.await {
            log::debug!("gRPC H2 connection ended: {e}");
        }
    });

    open_grpc_stream(h2_send, cfg).await
}

async fn open_grpc_stream(h2_send: SendRequest<Bytes>, cfg: &GrpcConfig) -> Result<ProxyStream> {
    let mut ready = h2_send.ready().await.context("gRPC H2 not ready")?;
    let uri_host = format_uri_host(&cfg.authority);
    let uri = format!("https://{uri_host}/{}/Tun", cfg.service_name);
    let req = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .header("user-agent", "grpc-go/1.64.0")
        .body(())?;

    let (resp_fut, send_stream) = ready
        .send_request(req, false)
        .context("gRPC send_request failed")?;

    Ok(Box::new(GrpcStream {
        send: send_stream,
        tx_buf: BytesMut::new(),
        shutdown_sent: false,
        resp_fut: Some(Box::pin(resp_fut)),
        recv: None,
        raw_in: Vec::new(),
        raw_pos: 0,
        plain_in: Vec::new(),
        plain_pos: 0,
        read_eof: false,
        pending_err: None,
    }) as ProxyStream)
}

struct GrpcStream {
    send: SendStream<Bytes>,
    tx_buf: BytesMut,
    shutdown_sent: bool,
    resp_fut: Option<Pin<Box<h2::client::ResponseFuture>>>,
    recv: Option<RecvStream>,
    raw_in: Vec<u8>,
    raw_pos: usize,
    plain_in: Vec<u8>,
    plain_pos: usize,
    read_eof: bool,
    pending_err: Option<io::Error>,
}

impl GrpcStream {
    fn drain_tx(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        while !self.tx_buf.is_empty() {
            let rem = self.tx_buf.len();
            self.send.reserve_capacity(rem);
            match self.send.poll_capacity(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "gRPC H2 send stream closed",
                    )));
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e)));
                }
                Poll::Ready(Some(Ok(0))) => continue,
                Poll::Ready(Some(Ok(cap))) => {
                    let take = cap.min(rem);
                    let chunk = self.tx_buf.split_to(take).freeze();
                    self.send
                        .send_data(chunk, false)
                        .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))?;
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    fn compact_raw_in(&mut self) {
        if self.raw_pos > 0 {
            if self.raw_pos >= self.raw_in.len() {
                self.raw_in.clear();
            } else {
                self.raw_in.drain(..self.raw_pos);
            }
            self.raw_pos = 0;
        }
        if self.raw_in.capacity() > GRPC_RETAIN_RAW_BUF_CAP
            && self.raw_in.len() <= GRPC_SHRINK_TARGET_CAP
        {
            self.raw_in.shrink_to(GRPC_SHRINK_TARGET_CAP);
        }
    }

    fn consume_raw_in(&mut self, n: usize) {
        self.raw_pos += n;
        if self.raw_pos >= self.raw_in.len() {
            self.raw_in.clear();
            self.raw_pos = 0;
            if self.raw_in.capacity() > GRPC_RETAIN_RAW_BUF_CAP {
                self.raw_in.shrink_to(GRPC_SHRINK_TARGET_CAP);
            }
        }
    }
}

impl AsyncRead for GrpcStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let start_filled = buf.filled().len();

        if this.plain_pos < this.plain_in.len() {
            let avail = &this.plain_in[this.plain_pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            this.plain_pos += n;
            if this.plain_pos == this.plain_in.len() {
                this.plain_in = Vec::new();
                this.plain_pos = 0;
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

        if let Some(rf) = this.resp_fut.as_mut() {
            match rf.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    this.resp_fut = None;
                    this.read_eof = true;
                    return Poll::Ready(Err(io::Error::other(format!("gRPC response error: {e}"))));
                }
                Poll::Ready(Ok(resp)) => {
                    this.resp_fut = None;
                    if !resp.status().is_success() {
                        this.read_eof = true;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::ConnectionRefused,
                            format!("gRPC rejected with HTTP {}", resp.status()),
                        )));
                    }
                    this.recv = Some(resp.into_body());
                }
            }
        }

        macro_rules! fail_or_defer {
            ($err:expr) => {{
                let err: io::Error = $err;
                this.read_eof = true;
                if buf.filled().len() > start_filled {
                    this.pending_err = Some(err);
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(err));
            }};
        }

        let mut frames = 0usize;
        let mut h2_polls = 0usize;
        loop {
            while buf.remaining() > 0 {
                if frames >= MAX_GRPC_BATCH_FRAMES {
                    if buf.filled().len() > start_filled {
                        return Poll::Ready(Ok(()));
                    }
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                let avail = this.raw_in.len() - this.raw_pos;
                if avail < 5 {
                    break;
                }
                let s = &this.raw_in[this.raw_pos..];
                let comp = s[0];
                if comp != 0 {
                    fail_or_defer!(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("compressed gRPC frames not supported (flag={comp})"),
                    ));
                }
                let msg_len = u32::from_be_bytes([s[1], s[2], s[3], s[4]]) as usize;
                if msg_len > MAX_GRPC_FRAME_LEN {
                    fail_or_defer!(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("gRPC frame length {msg_len} exceeds limit"),
                    ));
                }
                if avail < 5 + msg_len {
                    break;
                }

                let body_start = this.raw_pos + 5;
                let body_end = body_start + msg_len;
                let body = &this.raw_in[body_start..body_end];
                if let Some(slice) = try_slice_single_grpc_hunk(body) {
                    if !slice.is_empty() {
                        let n = slice.len().min(buf.remaining());
                        buf.put_slice(&slice[..n]);
                        if n < slice.len() {
                            this.plain_in.clear();
                            this.plain_in.extend_from_slice(&slice[n..]);
                            this.plain_pos = 0;
                        }
                    }
                } else {
                    let decoded = match decode_grpc_hunk_body(body) {
                        Ok(d) => d,
                        Err(e) => fail_or_defer!(e),
                    };
                    if !decoded.is_empty() {
                        let n = decoded.len().min(buf.remaining());
                        buf.put_slice(&decoded[..n]);
                        if n < decoded.len() {
                            this.plain_in = decoded;
                            this.plain_pos = n;
                        }
                    }
                }
                this.consume_raw_in(5 + msg_len);
                frames += 1;
            }

            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            if h2_polls >= MAX_GRPC_BATCH_H2_POLLS {
                if buf.filled().len() > start_filled {
                    return Poll::Ready(Ok(()));
                }
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }

            if this.raw_pos > 16_384 {
                this.compact_raw_in();
            }

            let Some(recv) = this.recv.as_mut() else {
                this.read_eof = true;
                return Poll::Ready(Ok(()));
            };
            match recv.poll_data(cx) {
                Poll::Pending => {
                    if buf.filled().len() > start_filled {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Pending;
                }
                Poll::Ready(None) => {
                    this.read_eof = true;
                    if this.raw_pos < this.raw_in.len() {
                        fail_or_defer!(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated gRPC frame at EOF",
                        ));
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(e))) => {
                    fail_or_defer!(io::Error::new(io::ErrorKind::BrokenPipe, e));
                }
                Poll::Ready(Some(Ok(chunk))) => {
                    if !chunk.is_empty() {
                        let _ = recv.flow_control().release_capacity(chunk.len());
                        this.raw_in.extend_from_slice(&chunk);
                    }
                    h2_polls += 1;
                }
            }
        }
    }
}

impl AsyncWrite for GrpcStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        match this.drain_tx(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(MAX_GRPC_WRITE_CHUNK);
        this.tx_buf.reserve(take + 16);
        encode_grpc_hunk_frame(&buf[..take], &mut this.tx_buf);
        if let Poll::Ready(Err(e)) = this.drain_tx(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.as_mut().get_mut().drain_tx(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        match this.drain_tx(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        if !this.shutdown_sent {
            this.shutdown_sent = true;
            let _ = this.send.send_data(Bytes::new(), true);
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn read_masked_ws_frame<R: AsyncRead + Unpin>(r: &mut R) -> (u8, Vec<u8>) {
        let mut h = [0u8; 2];
        r.read_exact(&mut h).await.unwrap();
        let opcode = h[0] & 0x0F;
        assert_eq!(h[1] & 0x80, 0x80, "client WS frame must be masked");
        let len7 = (h[1] & 0x7F) as usize;
        let len = if len7 < 126 {
            len7
        } else if len7 == 126 {
            let mut b = [0u8; 2];
            r.read_exact(&mut b).await.unwrap();
            u16::from_be_bytes(b) as usize
        } else {
            let mut b = [0u8; 8];
            r.read_exact(&mut b).await.unwrap();
            u64::from_be_bytes(b) as usize
        };
        let mut mask = [0u8; 4];
        r.read_exact(&mut mask).await.unwrap();
        let mut body = vec![0u8; len];
        r.read_exact(&mut body).await.unwrap();
        for (i, b) in body.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
        (opcode, body)
    }

    #[tokio::test]
    async fn websocket_handshake_early_data_ping_pong_extended_len_and_close() {
        let (mut srv, cli) = tokio::io::duplex(65_536);
        let cfg = WsConfig {
            host: "cdn.example.com".to_string(),
            path: "/ws".to_string(),
            headers: vec![("X-Custom".to_string(), "ok".to_string())],
            max_early_data: 2048,
            early_data_header_name: "Sec-WebSocket-Protocol".to_string(),
        };

        let server_task = tokio::spawn(async move {
            let (head, leftover) = read_http_upgrade_headers(&mut srv).await.unwrap();
            assert!(leftover.is_empty());
            let mut key = String::new();
            let mut ed_hdr = String::new();
            for line in head.split("\r\n") {
                if let Some((k, v)) = line.split_once(':') {
                    if k.eq_ignore_ascii_case("sec-websocket-key") {
                        key = v.trim().to_string();
                    } else if k.eq_ignore_ascii_case("sec-websocket-protocol") {
                        ed_hdr = v.trim().to_string();
                    }
                }
            }
            let decoded_ed = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(&ed_hdr)
                .unwrap();
            assert_eq!(decoded_ed, b"EARLY");

            let mut sha1 = Sha1::new();
            sha1.update(key.as_bytes());
            sha1.update(WS_GUID.as_bytes());
            let accept = base64::engine::general_purpose::STANDARD.encode(sha1.finalize());
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            srv.write_all(resp.as_bytes()).await.unwrap();
            // Send Ping (0x09) + 300-byte extended-16-bit binary frame (len7=126) + Close (0x08)
            let mut frames = Vec::new();
            frames.extend_from_slice(&[0x89, 4, b'p', b'i', b'n', b'g']);
            frames.push(0x82);
            frames.push(126);
            frames.extend_from_slice(&300u16.to_be_bytes());
            frames.extend_from_slice(&vec![0x5Au8; 300]);
            frames.extend_from_slice(&[0x88, 0]);
            srv.write_all(&frames).await.unwrap();
            srv.flush().await.unwrap();

            // Expect masked Pong reply and client's 300-byte write
            let (op1, b1) = read_masked_ws_frame(&mut srv).await;
            let (op2, b2) = read_masked_ws_frame(&mut srv).await;
            let got_pong = (op1 == 0x0A && b1 == b"ping") || (op2 == 0x0A && b2 == b"ping");
            let got_data = (op1 == 0x02 && b1 == vec![0x33u8; 300])
                || (op2 == 0x02 && b2 == vec![0x33u8; 300]);
            assert!(got_pong, "expected masked Pong frame");
            assert!(got_data, "expected extended-len binary frame");
        });

        let (ws, consumed) = connect_ws(Box::new(cli), &cfg, Some(b"EARLY"))
            .await
            .unwrap();
        assert_eq!(consumed, 5);
        let (mut rd, mut wr) = tokio::io::split(ws);
        let read_fut = tokio::spawn(async move {
            let mut all = Vec::new();
            rd.read_to_end(&mut all).await.unwrap();
            all
        });
        wr.write_all(&vec![0x33u8; 300]).await.unwrap();
        wr.flush().await.unwrap();
        let got = read_fut.await.unwrap();
        assert_eq!(got, vec![0x5Au8; 300]);
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn httpupgrade_handshake_and_leftover_passthrough() {
        let (mut srv, cli) = tokio::io::duplex(4096);
        let cfg = HttpUpgradeConfig {
            host: "up.example.com".to_string(),
            path: "/tunnel".to_string(),
            headers: vec![("User-Agent".to_string(), "CustomUA".to_string())],
        };
        let t = tokio::spawn(async move {
            let (head, _) = read_http_upgrade_headers(&mut srv).await.unwrap();
            assert!(head.contains("GET /tunnel HTTP/1.1"));
            assert!(head.contains("Upgrade: websocket"));
            assert_eq!(head.matches("User-Agent:").count(), 1);
            srv.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nFIRST")
                .await
                .unwrap();
            let mut echo = [0u8; 4];
            srv.read_exact(&mut echo).await.unwrap();
            assert_eq!(&echo, b"DATA");
        });

        let mut s = connect_httpupgrade(Box::new(cli), &cfg).await.unwrap();
        let mut got = [0u8; 5];
        s.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"FIRST");
        s.write_all(b"DATA").await.unwrap();
        s.flush().await.unwrap();
        t.await.unwrap();
    }

    #[tokio::test]
    async fn grpc_stream_end_to_end_over_h2() {
        let (srv_io, cli_io) = tokio::io::duplex(65_536);
        let cfg = GrpcConfig {
            authority: "grpc.example.com".to_string(),
            service_name: "myservice".to_string(),
        };

        let srv_task = tokio::spawn(async move {
            let mut conn = h2::server::handshake(srv_io).await.unwrap();
            let mut handlers = Vec::new();
            while let Some(Ok((req, mut respond))) = conn.accept().await {
                handlers.push(tokio::spawn(async move {
                    assert_eq!(req.uri().path(), "/myservice/Tun");
                    assert_eq!(
                        req.headers().get("content-type").unwrap(),
                        "application/grpc"
                    );
                    let mut body = req.into_body();
                    let resp = http::Response::builder()
                        .status(200)
                        .header("content-type", "application/grpc")
                        .body(())
                        .unwrap();
                    let mut send = respond.send_response(resp, false).unwrap();

                    let mut rx_raw = Vec::new();
                    while let Some(chunk) = body.data().await {
                        let d = chunk.unwrap();
                        let _ = body.flow_control().release_capacity(d.len());
                        rx_raw.extend_from_slice(&d);
                        if rx_raw.len() >= 5 {
                            let mlen =
                                u32::from_be_bytes([rx_raw[1], rx_raw[2], rx_raw[3], rx_raw[4]])
                                    as usize;
                            if rx_raw.len() >= 5 + mlen {
                                let dec = decode_grpc_hunk_body(&rx_raw[5..5 + mlen]).unwrap();
                                assert_eq!(dec, b"GRPC-REQ");
                                let mut out_frame = Vec::new();
                                encode_grpc_hunk_frame(b"GRPC-RESP", &mut out_frame);
                                send.send_data(Bytes::from(out_frame), true).unwrap();
                                break;
                            }
                        }
                    }
                }));
            }
            for h in handlers {
                h.await.unwrap();
            }
        });

        let mut s = connect_grpc(Box::new(cli_io), &cfg).await.unwrap();
        s.write_all(b"GRPC-REQ").await.unwrap();
        s.flush().await.unwrap();
        s.shutdown().await.unwrap();
        let mut got = Vec::new();
        s.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"GRPC-RESP");
        drop(s);
        srv_task.await.unwrap();
    }

    #[test]
    fn grpc_hunk_and_64bit_varint_and_alpn_selection() {
        let mut wire = Vec::new();
        let payload = vec![0xABu8; 300];
        encode_grpc_hunk_frame(&payload, &mut wire);
        assert_eq!(wire[0], 0x00);
        let msg_len = u32::from_be_bytes([wire[1], wire[2], wire[3], wire[4]]) as usize;
        assert_eq!(msg_len + 5, wire.len());
        let decoded = decode_grpc_hunk_body(&wire[5..]).unwrap();
        assert_eq!(decoded, payload);

        // 64-bit unknown varint field (field 2, wire type 0) before field 1 must skip cleanly
        let mut with_u64 = vec![
            0x10, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01,
        ];
        with_u64.extend_from_slice(&[0x0A, 0x02, b'O', b'K']);
        assert_eq!(decode_grpc_hunk_body(&with_u64).unwrap(), b"OK");

        // Overflowing 10th varint byte (> 1) must be rejected
        let mut p = 0;
        assert!(decode_proto_varint_u64(&[0x80; 10], &mut p).is_none());

        // Trailing slash in gRPC service_name trimmed cleanly, and ALPN auto-selected
        let tr = TransportConfig {
            transport_type: "grpc".to_string(),
            service_name: Some("/svc/".to_string()),
            ..Default::default()
        };
        let st = StreamTransport::from_config(Some(&tr), None, "example.com").unwrap();
        assert_eq!(st.preferred_alpn(), Some("h2"));
        if let StreamTransport::Grpc(gc, _) = st {
            assert_eq!(gc.service_name, "svc");
        } else {
            panic!("expected grpc transport");
        }

        // format_uri_host preserves bracketed IPv6 host:port authorities
        assert_eq!(format_uri_host("[2001:db8::1]:8443"), "[2001:db8::1]:8443");
        assert_eq!(format_uri_host("2001:db8::1"), "[2001:db8::1]");
        assert_eq!(format_uri_host("[2001:db8::1]"), "[2001:db8::1]");
        assert_eq!(
            format_uri_host("grpc.example.com:443"),
            "grpc.example.com:443"
        );

        // WS and HTTPUpgrade bracket bare IPv6 literals for RFC 9110 Host header compliance
        let ws_v6 = StreamTransport::from_config(
            Some(&TransportConfig {
                transport_type: "ws".to_string(),
                ..Default::default()
            }),
            None,
            "2001:db8::1",
        )
        .unwrap();
        assert!(matches!(ws_v6, StreamTransport::Ws(c) if c.host == "[2001:db8::1]"));

        let hu_v6 = StreamTransport::from_config(
            Some(&TransportConfig {
                transport_type: "httpupgrade".to_string(),
                ..Default::default()
            }),
            None,
            "2001:db8::1",
        )
        .unwrap();
        assert!(matches!(hu_v6, StreamTransport::HttpUpgrade(c) if c.host == "[2001:db8::1]"));
    }

    #[tokio::test]
    async fn ws_stream_backpressured_ping_does_not_busy_spin_and_flushes_on_resume() {
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::task::Waker;

        struct GateStream {
            rd: tokio::io::DuplexStream,
            wr_buf: Arc<Mutex<Vec<u8>>>,
            writable: Arc<AtomicBool>,
            wr_waker: Arc<Mutex<Option<Waker>>>,
            read_polls: Arc<AtomicUsize>,
            write_polls: Arc<AtomicUsize>,
        }

        impl AsyncRead for GateStream {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut TaskContext<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                self.read_polls.fetch_add(1, Ordering::Relaxed);
                Pin::new(&mut self.rd).poll_read(cx, buf)
            }
        }

        impl AsyncWrite for GateStream {
            fn poll_write(
                self: Pin<&mut Self>,
                cx: &mut TaskContext<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.write_polls.fetch_add(1, Ordering::Relaxed);
                if !self.writable.load(Ordering::Acquire) {
                    *self.wr_waker.lock().unwrap() = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                self.wr_buf.lock().unwrap().extend_from_slice(buf);
                Poll::Ready(Ok(buf.len()))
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

        let (mut srv_tx, cli_rx) = tokio::io::duplex(4096);
        let wr_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
        let writable = Arc::new(AtomicBool::new(false));
        let wr_waker = Arc::new(Mutex::new(None::<Waker>));
        let read_polls = Arc::new(AtomicUsize::new(0));
        let write_polls = Arc::new(AtomicUsize::new(0));

        let ws = WsStream::new(
            GateStream {
                rd: cli_rx,
                wr_buf: Arc::clone(&wr_buf),
                writable: Arc::clone(&writable),
                wr_waker: Arc::clone(&wr_waker),
                read_polls: Arc::clone(&read_polls),
                write_polls: Arc::clone(&write_polls),
            },
            Vec::new(),
        );
        let (mut rd, mut wr) = tokio::io::split(ws);

        // Single-task try_join mirroring relay.rs: writer parks on flush while reader receives Ping
        let writable_bg = Arc::clone(&writable);
        let wr_waker_bg = Arc::clone(&wr_waker);
        let read_polls_bg = Arc::clone(&read_polls);
        let write_polls_bg = Arc::clone(&write_polls);
        let driver = tokio::spawn(async move {
            // Send Ping while writer is backpressured
            srv_tx.write_all(&[0x89, 2, b'h', b'i']).await.unwrap();
            srv_tx.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(60)).await;
            // Must NOT have busy-spun while blocked
            let rp = read_polls_bg.load(Ordering::Relaxed);
            let wp = write_polls_bg.load(Ordering::Relaxed);
            assert!(
                rp < 32 && wp < 32,
                "busy-spin detected under write backpressure: read_polls={rp}, write_polls={wp}"
            );
            // Release backpressure & wake writer, then send Close frame
            writable_bg.store(true, Ordering::Release);
            if let Some(w) = wr_waker_bg.lock().unwrap().take() {
                w.wake();
            }
            srv_tx.write_all(&[0x88, 0]).await.unwrap();
            srv_tx.flush().await.unwrap();
        });

        let write_fut = async move {
            wr.write_all(b"DATA").await?;
            wr.flush().await
        };
        let read_fut = async move {
            let mut out = Vec::new();
            rd.read_to_end(&mut out).await?;
            Ok::<(), io::Error>(())
        };
        tokio::try_join!(write_fut, read_fut).unwrap();
        driver.await.unwrap();

        // Parse both emitted masked client frames: binary "DATA" and Pong "hi"
        let captured = wr_buf.lock().unwrap().clone();
        let (mut cur, mut cli_cur) = tokio::io::duplex(4096);
        cli_cur.write_all(&captured).await.unwrap();
        let (op1, p1) = read_masked_ws_frame(&mut cur).await;
        let (op2, p2) = read_masked_ws_frame(&mut cur).await;
        assert_eq!((op1, p1.as_slice()), (0x02, b"DATA".as_slice()));
        assert_eq!((op2, p2.as_slice()), (0x0A, b"hi".as_slice()));
    }

    #[test]
    fn strips_ed_query_from_ws_path() {
        let (p, ed) = strip_ed_query_param("/vless?ed=2048");
        assert_eq!(p, "/vless");
        assert_eq!(ed, Some(2048));
        let (p2, ed2) = strip_ed_query_param("/vless?ed=1024&foo=bar");
        assert_eq!(p2, "/vless?foo=bar");
        assert_eq!(ed2, Some(1024));
    }

    #[test]
    fn load_tls_ca_pems_handles_singbox_line_split_certificate_array() {
        let tls = TlsConfig {
            enabled: true,
            certificate: awgm_proto::config::StringOrVec(vec![
                "-----BEGIN CERTIFICATE-----".to_string(),
                "AQIDBA==".to_string(),
                "-----END CERTIFICATE-----".to_string(),
            ]),
            ..Default::default()
        };
        let pems = load_tls_ca_pems(&tls).unwrap();
        assert_eq!(pems.len(), 1);
        let certs = awgm_crypto::tls::parse_pem_certificates(&pems[0]).unwrap();
        assert_eq!(certs.len(), 1);
        assert_eq!(certs[0].as_ref(), &[1, 2, 3, 4]);
    }

    #[test]
    fn xhttp_from_config_trims_and_rejects_invalid_host_or_path() {
        let ok_tr = TransportConfig {
            transport_type: "xhttp".to_string(),
            host: awgm_proto::config::StringOrVec(vec![" example.com ".to_string()]),
            path: Some(" /abc ".to_string()),
            ..Default::default()
        };
        match StreamTransport::from_config(Some(&ok_tr), None, "fallback.com").unwrap() {
            StreamTransport::Xhttp(cfg) => {
                assert_eq!(cfg.host, "example.com");
                assert_eq!(cfg.path, "/abc");
            }
            other => panic!("expected Xhttp, got {other:?}"),
        }

        let bad_path = TransportConfig {
            transport_type: "xhttp".to_string(),
            path: Some("/bad path".to_string()),
            ..Default::default()
        };
        assert!(StreamTransport::from_config(Some(&bad_path), None, "example.com").is_err());

        let bad_host = TransportConfig {
            transport_type: "xhttp".to_string(),
            host: awgm_proto::config::StringOrVec(vec!["bad\r\nhost".to_string()]),
            ..Default::default()
        };
        assert!(StreamTransport::from_config(Some(&bad_host), None, "example.com").is_err());

        for invalid in [
            "bad host",
            "example.com/inject",
            "example.com?q=1",
            "example.com\r\n",
            "user@example.com",
            "[example.com]",
            "[127.0.0.1]",
            "[[::1]]",
        ] {
            let tr = TransportConfig {
                transport_type: "xhttp".to_string(),
                host: awgm_proto::config::StringOrVec(vec![invalid.to_string()]),
                ..Default::default()
            };
            assert!(
                StreamTransport::from_config(Some(&tr), None, "fallback.com").is_err(),
                "expected invalid XHTTP host '{invalid}' to be rejected"
            );
        }

        // Trailing CR/LF and illegal RFC 3986 URI chars on path must also be rejected
        for invalid_path in ["/abc\r\n", "/bad{path}", "/bad\\path", "/bad<path>"] {
            let tr = TransportConfig {
                transport_type: "xhttp".to_string(),
                path: Some(invalid_path.to_string()),
                ..Default::default()
            };
            assert!(
                StreamTransport::from_config(Some(&tr), None, "example.com").is_err(),
                "expected invalid XHTTP path '{invalid_path}' to be rejected"
            );
        }

        // Valid query and fragment paths remain accepted
        for valid_path in ["/abc?foo=bar#frag", "#onlyfrag"] {
            let tr = TransportConfig {
                transport_type: "xhttp".to_string(),
                path: Some(valid_path.to_string()),
                ..Default::default()
            };
            assert!(
                StreamTransport::from_config(Some(&tr), None, "example.com").is_ok(),
                "expected valid XHTTP path '{valid_path}' to be accepted"
            );
        }

        // Whitespace-only TLS server_name falls through to default_host, and bracketed IPv6:port works
        let ws_sni_tls = TlsConfig {
            enabled: true,
            server_name: Some("   ".to_string()),
            ..Default::default()
        };
        let ipv6_tr = TransportConfig {
            transport_type: "xhttp".to_string(),
            ..Default::default()
        };
        match StreamTransport::from_config(Some(&ipv6_tr), Some(&ws_sni_tls), "[2001:db8::1]:8443")
            .unwrap()
        {
            StreamTransport::Xhttp(cfg) => assert_eq!(cfg.host, "[2001:db8::1]:8443"),
            other => panic!("expected Xhttp, got {other:?}"),
        }
    }

    #[test]
    fn try_slice_single_grpc_hunk_matches_full_decoder_and_falls_back_cleanly() {
        assert_eq!(try_slice_single_grpc_hunk(&[]), Some(&[][..]));
        assert_eq!(try_slice_single_grpc_hunk(&[0x0A, 0x00]), Some(&[][..]));

        let mut wire = Vec::new();
        let payload = vec![0x5Au8; 300];
        encode_grpc_hunk_frame(&payload, &mut wire);
        assert_eq!(
            try_slice_single_grpc_hunk(&wire[5..]),
            Some(payload.as_slice())
        );

        // Extra trailing field -> falls back to `decode_grpc_hunk_body`
        let mut multi = wire[5..].to_vec();
        multi.extend_from_slice(&[0x0A, 0x02, b'O', b'K']);
        assert_eq!(try_slice_single_grpc_hunk(&multi), None);
        let mut expected = payload.clone();
        expected.extend_from_slice(b"OK");
        assert_eq!(decode_grpc_hunk_body(&multi).unwrap(), expected);

        // Unknown leading field -> falls back to `decode_grpc_hunk_body`
        let unknown_first = [0x10, 0x01, 0x0A, 0x02, b'H', b'I'];
        assert_eq!(try_slice_single_grpc_hunk(&unknown_first), None);
        assert_eq!(decode_grpc_hunk_body(&unknown_first).unwrap(), b"HI");

        // Truncated payload -> returns None so `decode_grpc_hunk_body` reports InvalidData
        let truncated = [0x0A, 0x05, b'a', b'b'];
        assert_eq!(try_slice_single_grpc_hunk(&truncated), None);
        assert!(decode_grpc_hunk_body(&truncated).is_err());
    }

    #[tokio::test]
    async fn grpc_stream_batches_hunks_and_defers_subsequent_framing_error() {
        let (srv_io, cli_io) = tokio::io::duplex(65_536);
        let cfg = GrpcConfig {
            authority: "grpc.example.com".to_string(),
            service_name: "svc".to_string(),
        };

        let srv_task = tokio::spawn(async move {
            let mut conn = h2::server::handshake(srv_io).await.unwrap();
            while let Some(Ok((_req, mut respond))) = conn.accept().await {
                let resp = http::Response::builder()
                    .status(200)
                    .header("content-type", "application/grpc")
                    .body(())
                    .unwrap();
                let mut send = respond.send_response(resp, false).unwrap();

                let mut batch = Vec::new();
                encode_grpc_hunk_frame(b"ONE-", &mut batch);
                encode_grpc_hunk_frame(b"TWO", &mut batch);
                // Append an invalid compressed gRPC frame immediately after valid frames
                batch.extend_from_slice(&[0x01, 0, 0, 0, 2, 0x0A, 0x00]);
                send.send_data(Bytes::from(batch), true).unwrap();
            }
        });

        let mut s = connect_grpc(Box::new(cli_io), &cfg).await.unwrap();
        let mut small = [0u8; 2];
        s.read_exact(&mut small).await.unwrap();
        assert_eq!(&small, b"ON");

        let mut big = [0u8; 32];
        let n = s.read(&mut big).await.unwrap();
        assert_eq!(&big[..n], b"E-TWO");

        let err = s.read(&mut big).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        drop(s);
        srv_task.await.unwrap();
    }

    #[tokio::test]
    async fn ws_stream_batches_frames_unmasks_in_place_and_defers_invalid_opcode() {
        let (mut srv_tx, cli_rx) = tokio::io::duplex(4096);
        let mut wire = Vec::new();
        // Frame 1: unmasked binary "HELLO-"
        wire.extend_from_slice(&[0x82, 6]);
        wire.extend_from_slice(b"HELLO-");
        // Frame 2: masked binary "WORLD" (mask key 0x11, 0x22, 0x33, 0x44)
        let mask = [0x11u8, 0x22, 0x33, 0x44];
        wire.extend_from_slice(&[0x82, 0x80 | 5]);
        wire.extend_from_slice(&mask);
        for (i, &b) in b"WORLD".iter().enumerate() {
            wire.push(b ^ mask[i & 3]);
        }
        // Frame 3: unsupported opcode 0x07
        wire.extend_from_slice(&[0x87, 0]);

        srv_tx.write_all(&wire).await.unwrap();
        drop(srv_tx);

        let mut ws = WsStream::new(cli_rx, Vec::new());
        let mut small = [0u8; 3];
        ws.read_exact(&mut small).await.unwrap();
        assert_eq!(&small, b"HEL");

        let mut big = [0u8; 32];
        let n = ws.read(&mut big).await.unwrap();
        assert_eq!(&big[..n], b"LO-WORLD");

        let err = ws.read(&mut big).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // Pipelined oversized `raw_in` shrinks once compacted below 32 KiB
        ws.raw_in = Vec::with_capacity(128 * 1024);
        ws.raw_in.resize(70 * 1024, 0xAA);
        ws.raw_pos = 70 * 1024 - 16;
        ws.compact_raw_in();
        assert_eq!(ws.raw_in.len(), 16);
        assert!(ws.raw_in.capacity() <= WS_RETAIN_RAW_BUF_CAP);

        // > MAX_WS_BATCH_FRAMES empty frames cooperatively yield without false EOF and deliver trailing data
        let (mut srv2, cli2) = tokio::io::duplex(4096);
        let mut empty_flood = Vec::new();
        for _ in 0..(MAX_WS_BATCH_FRAMES + 8) {
            empty_flood.extend_from_slice(&[0x82, 0]);
        }
        empty_flood.extend_from_slice(&[0x82, 2, b'O', b'K']);
        srv2.write_all(&empty_flood).await.unwrap();
        drop(srv2);
        let mut ws2 = WsStream::new(cli2, Vec::new());
        let mut out = [0u8; 8];
        let n = ws2.read(&mut out).await.unwrap();
        assert_eq!(&out[..n], b"OK");
    }

    #[test]
    fn extract_valid_ech_retry_configs_validates_rfc9849_list_through_anyhow_context() {
        let mut body = Vec::new();
        body.push(0x07);
        body.extend_from_slice(&awgm_crypto::ech::HPKE_KEM_X25519_SHA256.to_be_bytes());
        body.extend_from_slice(&32u16.to_be_bytes());
        body.extend_from_slice(&[0x22u8; 32]);
        body.extend_from_slice(&4u16.to_be_bytes());
        body.extend_from_slice(&awgm_crypto::ech::HPKE_KDF_SHA256.to_be_bytes());
        body.extend_from_slice(&awgm_crypto::ech::HPKE_AEAD_AES_128_GCM.to_be_bytes());
        body.push(64);
        let pub_name = b"cloudflare-ech.com";
        body.push(pub_name.len() as u8);
        body.extend_from_slice(pub_name);
        body.extend_from_slice(&0u16.to_be_bytes());

        let mut cfg = Vec::new();
        cfg.extend_from_slice(&awgm_crypto::ech::ECH_VERSION.to_be_bytes());
        cfg.extend_from_slice(&(body.len() as u16).to_be_bytes());
        cfg.extend_from_slice(&body);
        let mut valid_list = Vec::new();
        valid_list.extend_from_slice(&(cfg.len() as u16).to_be_bytes());
        valid_list.extend_from_slice(&cfg);

        // Wrapped in anyhow::Context: valid ECHConfigList is extracted.
        let wrapped = anyhow::Error::new(awgm_crypto::utls::EchRejectedError {
            retry_configs: Some(valid_list.clone()),
        })
        .context("uTLS handshake failed");
        assert_eq!(extract_valid_ech_retry_configs(&wrapped), Some(valid_list));

        // Empty [0x00, 0x00] ECHConfigList must NOT trigger retry.
        let empty_list = anyhow::Error::new(awgm_crypto::utls::EchRejectedError {
            retry_configs: Some(vec![0x00, 0x00]),
        })
        .context("uTLS handshake failed");
        assert!(extract_valid_ech_retry_configs(&empty_list).is_none());

        // Unsupported ECH version must NOT trigger retry.
        let bad_ver = anyhow::Error::new(awgm_crypto::utls::EchRejectedError {
            retry_configs: Some(vec![0x00, 0x04, 0xfe, 0x0a, 0x00, 0x00]),
        })
        .context("uTLS handshake failed");
        assert!(extract_valid_ech_retry_configs(&bad_ver).is_none());

        // Unrelated timeout error must NOT trigger retry.
        let unrelated = anyhow::anyhow!("uTLS handshake timeout");
        assert!(extract_valid_ech_retry_configs(&unrelated).is_none());
    }

    #[test]
    fn ws_word_mask_matches_reference_all_lengths() {
        let mask = [0xA5, 0x3C, 0x71, 0xE2];
        for len in 0..=129 {
            let orig: Vec<u8> = (0..len)
                .map(|i| (i as u8).wrapping_mul(29).wrapping_add(11))
                .collect();
            let expected: Vec<u8> = orig
                .iter()
                .enumerate()
                .map(|(i, &b)| b ^ mask[i & 3])
                .collect();
            let mut actual = orig.clone();
            apply_ws_mask(&mut actual, mask);
            assert_eq!(actual, expected, "WS mask mismatch at len={len}");
            // Roundtrip restores original bytes
            apply_ws_mask(&mut actual, mask);
            assert_eq!(actual, orig, "WS unmask mismatch at len={len}");
        }
    }

    #[tokio::test]
    async fn h2_transport_pool_reuses_rotates_at_cap_and_handles_mid_dial_epoch_change() {
        use std::net::{IpAddr, Ipv4Addr};
        use std::sync::atomic::AtomicUsize;

        struct GateResolver {
            port_ip: IpAddr,
            calls: Arc<AtomicUsize>,
            gate_on_call: usize,
            started: Arc<tokio::sync::Notify>,
            release: Arc<tokio::sync::Notify>,
        }

        impl awgm_proto::DomainResolver for GateResolver {
            fn resolve_host<'a>(
                &'a self,
                _domain: &'a str,
                _server_tag: Option<&'a str>,
                _strategy: Option<&'a str>,
            ) -> awgm_proto::BoxFuture<'a, Result<Vec<IpAddr>>> {
                Box::pin(async move {
                    let n = self.calls.fetch_add(1, Ordering::AcqRel) + 1;
                    if n == self.gate_on_call {
                        self.started.notify_one();
                        self.release.notified().await;
                    }
                    Ok(vec![self.port_ip])
                })
            }
        }

        async fn ping_h2(sender: &SendRequest<Bytes>) {
            let mut ready = sender.clone().ready().await.unwrap();
            let req = http::Request::builder()
                .method(http::Method::GET)
                .uri("http://127.0.0.1/")
                .body(())
                .unwrap();
            let (resp_fut, _) = ready.send_request(req, true).unwrap();
            let resp = resp_fut.await.unwrap();
            assert!(resp.status().is_success());
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_c = Arc::clone(&accepted);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = listener.accept().await else {
                    break;
                };
                accepted_c.fetch_add(1, Ordering::AcqRel);
                tokio::spawn(async move {
                    let Ok(mut conn) = h2::server::handshake(sock).await else {
                        return;
                    };
                    while let Some(Ok((_req, mut respond))) = conn.accept().await {
                        let _ = respond.send_response(http::Response::new(()), true);
                    }
                });
            }
        });

        let pool = H2TransportPool::new();
        let sec = StreamSecurity::None;
        let server = TargetAddr::Ip(addr);
        let opts = crate::direct::DialOptions::default();
        let to = Duration::from_secs(3);

        // 1. First two streams share conn #1 when cap == 2.
        let (s1, g1, reused1, guard1) = pool
            .get_sender(&sec, &server, &opts, to, "test", 65_536, 131_072, 2, 0)
            .await
            .unwrap();
        assert!(!reused1);
        ping_h2(&s1).await;
        let (s2, g2, reused2, guard2) = pool
            .get_sender(&sec, &server, &opts, to, "test", 65_536, 131_072, 2, 0)
            .await
            .unwrap();
        assert!(reused2);
        assert_eq!(g1, g2);
        ping_h2(&s2).await;
        assert_eq!(accepted.load(Ordering::Acquire), 1);

        // 2. Third concurrent stream hits cap (2) -> rotates to fresh conn #2 immediately.
        let (s3, g3, reused3, guard3) = pool
            .get_sender(&sec, &server, &opts, to, "test", 65_536, 131_072, 2, 0)
            .await
            .unwrap();
        assert!(!reused3);
        assert_ne!(g3, g1);
        ping_h2(&s3).await;
        assert_eq!(accepted.load(Ordering::Acquire), 2);

        // Dropping `guard1` frees a slot on conn #1 -> next dial reuses without opening conn #3.
        drop(guard1);
        let (s4, g4, reused4, guard4) = pool
            .get_sender(&sec, &server, &opts, to, "test", 65_536, 131_072, 2, 0)
            .await
            .unwrap();
        assert!(reused4);
        assert!(g4 == g1 || g4 == g3);
        ping_h2(&s4).await;
        assert_eq!(accepted.load(Ordering::Acquire), 2);
        drop((guard2, guard3, guard4));

        // 2b. `on_network_change()` immediately clears idle handles when pool lock is uncontended.
        assert_eq!(pool.conns.lock().await.len(), 2);
        pool.on_network_change();
        assert_eq!(pool.conns.lock().await.len(), 0);

        // 3. Mid-dial `on_network_change()` pauses during DNS resolve, bumps epoch, drops stale
        //    pre-change conn #3 without spawning an orphaned driver, and re-dials conn #4.
        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let resolve_calls = Arc::new(AtomicUsize::new(0));
        let resolver_slot = Arc::new(std::sync::RwLock::new(Some(Arc::new(GateResolver {
            port_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            calls: Arc::clone(&resolve_calls),
            gate_on_call: 1,
            started: Arc::clone(&started),
            release: Arc::clone(&release),
        })
            as Arc<dyn awgm_proto::DomainResolver>)));
        let dom_opts = crate::direct::DialOptions {
            domain_resolver: Some(resolver_slot),
            ..crate::direct::DialOptions::default()
        };
        let dom_server = TargetAddr::Domain("h2pool.test".to_string(), addr.port());
        let pool_c = Arc::clone(&pool);
        let sec_c = sec.clone();
        let dial_task = tokio::spawn(async move {
            pool_c
                .get_sender(
                    &sec_c,
                    &dom_server,
                    &dom_opts,
                    to,
                    "test",
                    65_536,
                    131_072,
                    2,
                    0,
                )
                .await
        });
        started.notified().await;
        pool.on_network_change();
        release.notify_one();
        let (s5, _g5, reused5, _guard5) = dial_task.await.unwrap().unwrap();
        assert!(!reused5);
        ping_h2(&s5).await;
        assert_eq!(resolve_calls.load(Ordering::Acquire), 2);
        assert_eq!(accepted.load(Ordering::Acquire), 4);

        // 4. Contended lock waiter must read `net_epoch` AFTER acquiring `self.conns.lock().await`
        //    so a `on_network_change()` whose `try_lock()` contended cannot leak a stale conn.
        let held_lock = pool.conns.lock().await;
        assert_eq!(held_lock.len(), 1);
        let pool_wait = Arc::clone(&pool);
        let sec_w = sec.clone();
        let server_w = server.clone();
        let opts_w = opts.clone();
        let waiter = tokio::spawn(async move {
            pool_wait
                .get_sender(
                    &sec_w, &server_w, &opts_w, to, "test", 65_536, 131_072, 2, 0,
                )
                .await
        });
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        pool.on_network_change();
        drop(held_lock);
        let (s6, _g6, reused6, _guard6) = waiter.await.unwrap().unwrap();
        assert!(!reused6, "waiter must not reuse pre-network-change entry");
        ping_h2(&s6).await;

        // 5. Pool-full eviction breaks equal-load ties by evicting the OLDEST entry, not newest.
        pool.on_network_change();
        let mut guards = Vec::new();
        let mut gens = Vec::new();
        for _ in 0..=H2_POOL_MAX_CONNS {
            let (s, g, reused, gd) = pool
                .get_sender(&sec, &server, &opts, to, "test", 65_536, 131_072, 1, 0)
                .await
                .unwrap();
            assert!(!reused);
            ping_h2(&s).await;
            gens.push(g);
            guards.push(gd);
        }
        {
            let conns = pool.conns.lock().await;
            let live_gens: Vec<u64> = conns.iter().map(|c| c.gen_id).collect();
            assert_eq!(live_gens, gens[1..]);
        }
        drop(guards);
        srv.abort();
    }

    #[tokio::test]
    async fn grpc_dial_and_wrap_retry_forces_fresh_conn_past_multiple_draining_entries() {
        use std::sync::atomic::AtomicUsize;

        // Connections #1 and #2 keep one stream open and send GOAWAY (`graceful_shutdown`), so
        // their client H2 driver tasks stay alive (`!driver.is_finished()`) while rejecting any
        // new stream. Connection #3 accepts gRPC POST streams normally.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_c = Arc::clone(&accepted);
        let release_draining = Arc::new(tokio::sync::Notify::new());
        let release_c = Arc::clone(&release_draining);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = listener.accept().await else {
                    break;
                };
                let idx = accepted_c.fetch_add(1, Ordering::AcqRel) + 1;
                let rel = Arc::clone(&release_c);
                tokio::spawn(async move {
                    let Ok(mut conn) = h2::server::handshake(sock).await else {
                        return;
                    };
                    if idx <= 2 {
                        // Hold the initial stream open while initiating graceful GOAWAY so the
                        // TCP/H2 connection stays up (driver alive) yet refuses all new streams.
                        if let Some(Ok((_req, mut respond))) = conn.accept().await {
                            let _keep_open = respond.send_response(http::Response::new(()), false);
                            conn.graceful_shutdown();
                            tokio::select! {
                                _ = async { while conn.accept().await.is_some() {} } => {}
                                _ = rel.notified() => {}
                            }
                        }
                    } else {
                        while let Some(Ok((_req, mut respond))) = conn.accept().await {
                            if let Ok(mut send) =
                                respond.send_response(http::Response::new(()), false)
                            {
                                let mut frame = BytesMut::new();
                                encode_grpc_hunk_frame(b"ok", &mut frame);
                                let _ = send.send_data(frame.freeze(), true);
                            }
                        }
                    }
                });
            }
        });

        let pool = H2TransportPool::new();
        let sec = StreamSecurity::None;
        let server = TargetAddr::Ip(addr);
        let opts = crate::direct::DialOptions::default();
        let to = Duration::from_secs(3);

        // Seed 2 distinct pooled H2 connections via `min_gen_id = u64::MAX`.
        let (s1, _g1, reused1, guard1) = pool
            .get_sender(
                &sec,
                &server,
                &opts,
                to,
                "test",
                65_536,
                131_072,
                100,
                u64::MAX,
            )
            .await
            .unwrap();
        assert!(!reused1);
        let (s2, _g2, reused2, guard2) = pool
            .get_sender(
                &sec,
                &server,
                &opts,
                to,
                "test",
                65_536,
                131_072,
                100,
                u64::MAX,
            )
            .await
            .unwrap();
        assert!(!reused2);
        assert_eq!(pool.conns.lock().await.len(), 2);

        // Open one long-lived request on each so the server sends GOAWAY while keeping drivers up.
        let mut r1 = s1.clone().ready().await.unwrap();
        let (resp1, _send1) = r1
            .send_request(
                http::Request::builder()
                    .method(http::Method::GET)
                    .uri("http://127.0.0.1/hold1")
                    .body(())
                    .unwrap(),
                false,
            )
            .unwrap();
        let _ = resp1.await.unwrap();

        let mut r2 = s2.clone().ready().await.unwrap();
        let (resp2, _send2) = r2
            .send_request(
                http::Request::builder()
                    .method(http::Method::GET)
                    .uri("http://127.0.0.1/hold2")
                    .body(())
                    .unwrap(),
                false,
            )
            .unwrap();
        let _ = resp2.await.unwrap();

        // Wait until the client H2 drivers have processed both servers' GOAWAY frames so new
        // streams on both pooled entries are deterministically refused while drivers stay alive.
        tokio::time::timeout(Duration::from_secs(2), async {
            while s1.clone().ready().await.is_ok() || s2.clone().ready().await.is_ok() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("both pooled connections should transition to GOAWAY");
        {
            let guard = pool.conns.lock().await;
            assert_eq!(guard.len(), 2);
            assert!(guard.iter().all(|c| !c.driver.is_finished()));
        }

        // `dial_and_wrap` hits draining conn #1 on attempt 0, evicts it, and on attempt 1 uses
        // `min_gen_id >= retry_min_gen` to bypass draining conn #2 and dial fresh conn #3.
        let grpc = StreamTransport::Grpc(
            GrpcConfig {
                service_name: "TunService".to_string(),
                authority: "127.0.0.1".to_string(),
            },
            Arc::clone(&pool),
        );
        let (mut stream, consumed) = grpc
            .dial_and_wrap(&sec, &server, &opts, None, to, "test-grpc")
            .await
            .expect("retry with min_gen_id must bypass second draining entry and dial conn #3");
        assert_eq!(consumed, 0);
        let mut got = Vec::new();
        stream.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"ok");
        assert_eq!(accepted.load(Ordering::Acquire), 3);

        // Also verify concurrent GOAWAY retries coalesce onto a single fresh pooled connection
        // instead of spawning N separate H2 connections / drivers.
        let mut handles = Vec::new();
        for _ in 0..8 {
            let g = grpc.clone();
            let s = sec.clone();
            let sv = server.clone();
            let o = opts.clone();
            handles.push(tokio::spawn(async move {
                let (mut st, _) = g.dial_and_wrap(&s, &sv, &o, None, to, "test-burst").await?;
                let mut buf = Vec::new();
                st.read_to_end(&mut buf).await?;
                Ok::<_, anyhow::Error>(buf)
            }));
        }
        for h in handles {
            assert_eq!(h.await.unwrap().unwrap(), b"ok");
        }
        // Only conn #3 (plus the still-alive draining conn #2) should be in `pool.conns` — never 8+.
        {
            let live = pool.conns.lock().await;
            assert!(
                live.len() <= 2,
                "concurrent retries must coalesce, got {} pooled conns",
                live.len()
            );
        }

        drop((guard1, guard2));
        release_draining.notify_waiters();
        srv.abort();
    }

    #[tokio::test]
    async fn dial_reality_stream_retries_aes_first_on_cert_auth_failure_and_latches() {
        use std::sync::atomic::{AtomicBool, AtomicUsize};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Mock server that inspects ClientHello's first cipher suite:
        // - If `0x1303` is first (simulating legacy pre-25.5.16 server `aesgcmPreferred == false`),
        //   replies with a TLS 1.3 ServerHello + bogus camouflage Certificate so client sees
        //   `RealityCertAuthFailed`.
        // - Records all offered first cipher suites across connections so we verify single-shot
        //   retry with `0x1301` first AND confirm `force_aes_first` is NOT latched when retry fails.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let first_suites = Arc::new(std::sync::Mutex::new(Vec::<u16>::new()));
        let first_suites_c = Arc::clone(&first_suites);
        let conn_count = Arc::new(AtomicUsize::new(0));
        let conn_count_c = Arc::clone(&conn_count);

        let srv = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                conn_count_c.fetch_add(1, Ordering::AcqRel);
                let mut hdr = [0u8; 5];
                sock.read_exact(&mut hdr).await.unwrap();
                let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                let mut ch = vec![0u8; len];
                sock.read_exact(&mut ch).await.unwrap();
                let sid_len = ch[38] as usize;
                let sid = &ch[39..39 + sid_len];
                let cs_off = 39 + sid_len;
                let cs_len = u16::from_be_bytes([ch[cs_off], ch[cs_off + 1]]) as usize;
                let first_suite = u16::from_be_bytes([ch[cs_off + 2], ch[cs_off + 3]]);
                first_suites_c.lock().unwrap().push(first_suite);

                // Extract X25519 share
                let comp_off = cs_off + 2 + cs_len;
                let comp_len = ch[comp_off] as usize;
                let exts_off = comp_off + 1 + comp_len;
                let exts_len = u16::from_be_bytes([ch[exts_off], ch[exts_off + 1]]) as usize;
                let mut p = exts_off + 2;
                let exts_end = p + exts_len;
                let mut cli_pk = [0u8; 32];
                while p + 4 <= exts_end {
                    let et = u16::from_be_bytes([ch[p], ch[p + 1]]);
                    let el = u16::from_be_bytes([ch[p + 2], ch[p + 3]]) as usize;
                    p += 4;
                    if et == 0x0033 {
                        let mut kp = p + 2;
                        let kend = p + el;
                        while kp + 4 <= kend {
                            let grp = u16::from_be_bytes([ch[kp], ch[kp + 1]]);
                            let kl = u16::from_be_bytes([ch[kp + 2], ch[kp + 3]]) as usize;
                            kp += 4;
                            if grp == 0x001d && kl == 32 {
                                cli_pk.copy_from_slice(&ch[kp..kp + 32]);
                            }
                            kp += kl;
                        }
                    }
                    p += el;
                }

                // Reply with ServerHello choosing `first_suite` + EncryptedExtensions + bogus cert
                // so attempt 1 triggers `RealityCertAuthFailed`, forcing retry with `0x1301` first.
                let srv_eph = x25519_dalek::StaticSecret::from([0x66u8; 32]);
                let srv_eph_pub = x25519_dalek::PublicKey::from(&srv_eph);
                let shared = srv_eph.diffie_hellman(&x25519_dalek::PublicKey::from(cli_pk));

                let mut sh_body = Vec::new();
                sh_body.extend_from_slice(&0x0303u16.to_be_bytes());
                sh_body.extend_from_slice(&[0x44u8; 32]);
                sh_body.push(sid.len() as u8);
                sh_body.extend_from_slice(sid);
                sh_body.extend_from_slice(&first_suite.to_be_bytes());
                sh_body.push(0x00);
                let mut sh_exts = Vec::new();
                sh_exts.extend_from_slice(&0x002bu16.to_be_bytes());
                sh_exts.extend_from_slice(&2u16.to_be_bytes());
                sh_exts.extend_from_slice(&0x0304u16.to_be_bytes());
                sh_exts.extend_from_slice(&0x0033u16.to_be_bytes());
                sh_exts.extend_from_slice(&36u16.to_be_bytes());
                sh_exts.extend_from_slice(&0x001du16.to_be_bytes());
                sh_exts.extend_from_slice(&32u16.to_be_bytes());
                sh_exts.extend_from_slice(srv_eph_pub.as_bytes());
                sh_body.extend_from_slice(&(sh_exts.len() as u16).to_be_bytes());
                sh_body.extend_from_slice(&sh_exts);

                let mut sh_msg = Vec::with_capacity(4 + sh_body.len());
                sh_msg.push(0x02);
                sh_msg.push(((sh_body.len() >> 16) & 0xff) as u8);
                sh_msg.push(((sh_body.len() >> 8) & 0xff) as u8);
                sh_msg.push((sh_body.len() & 0xff) as u8);
                sh_msg.extend_from_slice(&sh_body);

                let mut rec = Vec::new();
                rec.push(0x16);
                rec.extend_from_slice(&0x0303u16.to_be_bytes());
                rec.extend_from_slice(&(sh_msg.len() as u16).to_be_bytes());
                rec.extend_from_slice(&sh_msg);
                sock.write_all(&rec).await.unwrap();

                // Derive handshake key with SHA-256 HKDF for 0x1303 or 0x1301
                use hkdf::Hkdf;
                use sha2::{Digest as _, Sha256};
                let mut th = Sha256::new();
                th.update(&ch);
                th.update(&sh_msg);
                let th_hash = th.finalize();
                let empty_h = Sha256::digest([]);
                let zeros = [0u8; 32];
                let hk_early = Hkdf::<Sha256>::new(Some(&zeros), &zeros);
                let expand_lbl = |hk: &Hkdf<Sha256>, lbl: &[u8], ctx: &[u8], out_len: usize| {
                    let mut info = Vec::new();
                    info.extend_from_slice(&(out_len as u16).to_be_bytes());
                    let full_lbl_len = 6 + lbl.len();
                    info.push(full_lbl_len as u8);
                    info.extend_from_slice(b"tls13 ");
                    info.extend_from_slice(lbl);
                    info.push(ctx.len() as u8);
                    info.extend_from_slice(ctx);
                    let mut out = vec![0u8; out_len];
                    hk.expand(&info, &mut out).unwrap();
                    out
                };
                let derived = expand_lbl(&hk_early, b"derived", &empty_h, 32);
                let (_, hk_hs) = Hkdf::<Sha256>::extract(Some(&derived), shared.as_bytes());
                let s_hs = expand_lbl(&hk_hs, b"s hs traffic", &th_hash, 32);
                let hk_s = Hkdf::<Sha256>::from_prk(&s_hs).unwrap();
                let klen = if first_suite == 0x1303 { 32 } else { 16 };
                let s_key = expand_lbl(&hk_s, b"key", &[], klen);
                let s_iv = expand_lbl(&hk_s, b"iv", &[], 12);
                let aead = if first_suite == 0x1303 {
                    awgm_crypto::aead::AeadCipher::new_chacha20_poly1305(
                        s_key.as_slice().try_into().unwrap(),
                    )
                } else {
                    awgm_crypto::aead::AeadCipher::new_aes128_gcm(
                        s_key.as_slice().try_into().unwrap(),
                    )
                };

                let mut flight = vec![0x08, 0x00, 0x00, 0x02, 0x00, 0x00];
                let bogus_der = [0x30u8, 0x06, 0x02, 0x01, 0x01, 0x05, 0x00, 0x00];
                let cert_list_len = 3 + bogus_der.len() + 2;
                let cert_body_len = 1 + 3 + cert_list_len;
                flight.push(0x0b);
                flight.push(((cert_body_len >> 16) & 0xff) as u8);
                flight.push(((cert_body_len >> 8) & 0xff) as u8);
                flight.push((cert_body_len & 0xff) as u8);
                flight.push(0x00);
                flight.push(((cert_list_len >> 16) & 0xff) as u8);
                flight.push(((cert_list_len >> 8) & 0xff) as u8);
                flight.push((cert_list_len & 0xff) as u8);
                flight.push(((bogus_der.len() >> 16) & 0xff) as u8);
                flight.push(((bogus_der.len() >> 8) & 0xff) as u8);
                flight.push((bogus_der.len() & 0xff) as u8);
                flight.extend_from_slice(&bogus_der);
                flight.extend_from_slice(&0u16.to_be_bytes());
                flight.push(0x16); // inner content type: Handshake

                let rec_len = (flight.len() + 16) as u16;
                let aad = [
                    0x17,
                    0x03,
                    0x03,
                    (rec_len >> 8) as u8,
                    (rec_len & 0xff) as u8,
                ];
                let nonce: [u8; 12] = s_iv.as_slice().try_into().unwrap();
                let tag = aead
                    .seal_in_place_detached(&nonce, &aad, &mut flight)
                    .unwrap();
                let mut enc = Vec::with_capacity(5 + flight.len() + 16);
                enc.extend_from_slice(&aad);
                enc.extend_from_slice(&flight);
                enc.extend_from_slice(&tag);
                sock.write_all(&enc).await.unwrap();
                sock.flush().await.unwrap();
            }
        });

        let srv_static = x25519_dalek::StaticSecret::from([0x33u8; 32]);
        let rc = RealityClientConfig {
            server_name: "example.com".to_string(),
            public_key: x25519_dalek::PublicKey::from(&srv_static).to_bytes(),
            short_id: vec![0x01, 0x02],
            fingerprint: Fingerprint::Chrome,
            alpn: vec!["h2".to_string()],
        };
        let force_aes_first = AtomicBool::new(false);
        let res = StreamSecurity::dial_reality_stream_with_pref(
            &TargetAddr::Ip(addr),
            &crate::direct::DialOptions::default(),
            &rc,
            false,
            &force_aes_first,
            Duration::from_secs(3),
            "test-reality",
            true,
        )
        .await;
        assert!(res.is_err());
        srv.await.unwrap();
        assert_eq!(conn_count.load(Ordering::Acquire), 2);
        assert_eq!(*first_suites.lock().unwrap(), vec![0x1303, 0x1301]);
        // Retry also failed auth -> must NOT latch `force_aes_first`.
        assert!(!force_aes_first.load(Ordering::Acquire));
    }
}
