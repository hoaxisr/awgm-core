use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};

use anyhow::{Context, Result};
use bytes::{Bytes, BytesMut};
use h2::client::SendRequest;
use h2::{RecvStream, SendStream};
use http::{Method, Request};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Semaphore;
use tokio::sync::mpsc::{OwnedPermit, Sender};

use awgm_crypto::random_bytes;
use awgm_proto::ProxyStream;

use crate::transport::format_uri_host;

const MAX_INFLIGHT_XHTTP_POSTS: usize = 16;
const MAX_H2_BATCH_FRAMES: usize = 32;
#[cfg(target_pointer_width = "64")]
pub(crate) const XHTTP_H2_STREAM_WINDOW: u32 = 2 * 1024 * 1024;
#[cfg(target_pointer_width = "64")]
pub(crate) const XHTTP_H2_CONN_WINDOW: u32 = 4 * 1024 * 1024;
#[cfg(not(target_pointer_width = "64"))]
pub(crate) const XHTTP_H2_STREAM_WINDOW: u32 = 524_288;
#[cfg(not(target_pointer_width = "64"))]
pub(crate) const XHTTP_H2_CONN_WINDOW: u32 = 1_048_576;
#[cfg(target_pointer_width = "64")]
const XHTTP_H2_MAX_FRAME_SIZE: u32 = 65_536;
#[cfg(not(target_pointer_width = "64"))]
const XHTTP_H2_MAX_FRAME_SIZE: u32 = 32_768;
#[cfg(target_pointer_width = "64")]
const XHTTP_PACKET_UP_COALESCE_MAX: usize = 128 * 1024;
#[cfg(not(target_pointer_width = "64"))]
const XHTTP_PACKET_UP_COALESCE_MAX: usize = 64 * 1024;

#[derive(Debug, Clone)]
pub struct XhttpConfig {
    pub host: String,
    pub path: String,
    pub mode: String, // "stream-one" | "packet-up" | "auto"
    pub no_grpc: bool,
}

const STATIC_XPAD_BYTES: [u8; 1024] = [b'X'; 1024];

thread_local! {
    /// Batched random pool for XHTTP padding lengths (64 lengths per `getrandom` syscall).
    static XPAD_RAND_POOL: std::cell::RefCell<([u8; 128], usize)> =
        const { std::cell::RefCell::new(([0u8; 128], 128)) };
}

fn next_xpad_u16() -> u16 {
    XPAD_RAND_POOL.with(|cell| {
        let mut g = cell.borrow_mut();
        if g.1 + 2 > g.0.len() {
            let _ = random_bytes(&mut g.0);
            g.1 = 0;
        }
        let v = u16::from_be_bytes([g.0[g.1], g.0[g.1 + 1]]);
        g.1 += 2;
        v
    })
}

fn make_xpadding_slice(lo: usize, hi: usize) -> &'static str {
    let span = hi.saturating_sub(lo).max(1);
    let len = (lo + (next_xpad_u16() as usize) % span).min(STATIC_XPAD_BYTES.len());
    // SAFETY: `STATIC_XPAD_BYTES` is all ASCII `b'X'`.
    unsafe { std::str::from_utf8_unchecked(&STATIC_XPAD_BYTES[..len]) }
}

/// Normalizes an XHTTP path to match Xray-core's `splithttp.Config.GetNormalizedPath()`:
/// trims surrounding whitespace, strips any `#fragment`, always starts and ends with `/`,
/// and keeps any inline `?query` separate so it is appended after the trailing slash.
fn normalized_path_and_query(p: &str) -> (String, Option<String>) {
    let clean = p.trim();
    let without_frag = clean.split_once('#').map_or(clean, |(before, _)| before);
    let (raw_path, raw_query) = match without_frag.split_once('?') {
        Some((path, q)) => (path, (!q.is_empty()).then(|| q.to_string())),
        None => (without_frag, None),
    };
    let mut path = if raw_path.is_empty() {
        "/".to_string()
    } else if raw_path.starts_with('/') {
        raw_path.to_string()
    } else {
        format!("/{raw_path}")
    };
    if !path.ends_with('/') {
        path.push('/');
    }
    (path, raw_query)
}

fn format_xhttp_uri_and_referer(
    uri_host: &str,
    path: &str,
    query: Option<&str>,
    pad: &str,
) -> (String, String) {
    match query {
        Some(q) => (
            format!("https://{uri_host}{path}?{q}"),
            format!("https://{uri_host}{path}?{q}&x_padding={pad}"),
        ),
        None => (
            format!("https://{uri_host}{path}"),
            format!("https://{uri_host}{path}?x_padding={pad}"),
        ),
    }
}

/// Establishes an XHTTP (`stream-one` or `packet-up`) transport stream over an already-connected
/// TLS / REALITY / TCP `ProxyStream` using HTTP/2 (`h2`).
pub async fn connect_xhttp(
    transport: ProxyStream,
    cfg: &XhttpConfig,
    is_reality: bool,
) -> Result<ProxyStream> {
    let (h2_send, conn) = h2::client::Builder::new()
        .initial_window_size(XHTTP_H2_STREAM_WINDOW)
        .initial_connection_window_size(XHTTP_H2_CONN_WINDOW)
        .max_frame_size(XHTTP_H2_MAX_FRAME_SIZE)
        .enable_push(false)
        .handshake(transport)
        .await
        .context("XHTTP HTTP/2 handshake failed")?;

    tokio::spawn(async move {
        if let Err(e) = conn.await {
            log::debug!("XHTTP H2 connection ended: {e}");
        }
    });

    open_xhttp_stream(h2_send, cfg, is_reality).await
}

/// Opens a new XHTTP (`stream-one` or `packet-up`) logical stream over an existing HTTP/2 `SendRequest`.
pub(crate) async fn open_xhttp_stream(
    h2_send: SendRequest<Bytes>,
    cfg: &XhttpConfig,
    is_reality: bool,
) -> Result<ProxyStream> {
    let mode = match cfg.mode.as_str() {
        "stream-one" => "stream-one",
        "packet-up" => "packet-up",
        _ => {
            if is_reality {
                "stream-one"
            } else {
                "packet-up"
            }
        }
    };

    let (base_path, base_query) = normalized_path_and_query(&cfg.path);
    if mode == "stream-one" {
        connect_stream_one(
            h2_send,
            &cfg.host,
            &base_path,
            base_query.as_deref(),
            cfg.no_grpc,
        )
        .await
    } else {
        connect_packet_up(h2_send, &cfg.host, &base_path, base_query).await
    }
}

async fn connect_stream_one(
    h2_send: SendRequest<Bytes>,
    host: &str,
    path: &str,
    query: Option<&str>,
    no_grpc: bool,
) -> Result<ProxyStream> {
    let mut ready = h2_send
        .ready()
        .await
        .context("XHTTP stream-one H2 not ready")?;
    let uri_host = format_uri_host(host);
    let pad = make_xpadding_slice(100, 1000);
    let (uri, referer) = format_xhttp_uri_and_referer(&uri_host, path, query, pad);

    let mut req_b = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header("referer", referer)
        .header("user-agent", "Mozilla/5.0");
    if !no_grpc {
        req_b = req_b.header("content-type", "application/grpc");
    }
    let req = req_b.body(())?;
    let (resp_fut, send_stream) = ready
        .send_request(req, false)
        .context("XHTTP stream-one send_request failed")?;

    Ok(Box::new(H2StreamOne {
        send: send_stream,
        read: H2ReadState::new(resp_fut),
    }) as ProxyStream)
}

async fn send_all_h2_body(body_tx: &mut SendStream<Bytes>, mut data: Bytes) -> Result<()> {
    while !data.is_empty() {
        body_tx.reserve_capacity(data.len());
        let cap = std::future::poll_fn(|cx| body_tx.poll_capacity(cx))
            .await
            .ok_or_else(|| anyhow::anyhow!("H2 stream closed before capacity granted"))?
            .context("H2 poll_capacity error")?;
        if cap == 0 {
            continue;
        }
        let n = cap.min(data.len());
        let piece = data.split_to(n);
        let eos = data.is_empty();
        body_tx
            .send_data(piece, eos)
            .context("H2 send_data failed")?;
    }
    Ok(())
}

async fn connect_packet_up(
    h2_send: SendRequest<Bytes>,
    host: &str,
    base_path: &str,
    base_query: Option<String>,
) -> Result<ProxyStream> {
    let sid = uuid::Uuid::new_v4().to_string();
    // `base_path` is guaranteed to end with `/` by `normalized_path_and_query`
    let dl_path = format!("{base_path}{sid}");
    let uri_host = format_uri_host(host);
    let pad = make_xpadding_slice(100, 1000);
    let (dl_uri, referer) =
        format_xhttp_uri_and_referer(&uri_host, &dl_path, base_query.as_deref(), pad);

    let mut ready = h2_send
        .clone()
        .ready()
        .await
        .context("XHTTP packet-up H2 GET not ready")?;
    let req = Request::builder()
        .method(Method::GET)
        .uri(dl_uri)
        .header("referer", referer)
        .header("user-agent", "Mozilla/5.0")
        .body(())?;
    let (resp_fut, _) = ready
        .send_request(req, true)
        .context("XHTTP packet-up GET failed")?;

    let (tx, mut rx) = tokio::sync::mpsc::channel::<Bytes>(32);
    let up_host = uri_host;
    let up_base = dl_path.clone();
    let up_query = base_query;
    let sem = Arc::new(Semaphore::new(MAX_INFLIGHT_XHTTP_POSTS));
    let failed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let failed_up = Arc::clone(&failed);

    let uploader = tokio::spawn(async move {
        let mut seq: u64 = 0;
        let mut tasks: tokio::task::JoinSet<bool> = tokio::task::JoinSet::new();
        let mut errored = false;
        while let Some(first_chunk) = rx.recv().await {
            if failed_up.load(std::sync::atomic::Ordering::Acquire) {
                errored = true;
                break;
            }
            // Coalesce any immediately queued chunks into a single POST body to slash H2
            // header/POST overhead during bulk upload without adding latency when idle.
            let chunk = if first_chunk.len() < XHTTP_PACKET_UP_COALESCE_MAX {
                if let Ok(second) = rx.try_recv() {
                    let mut merged = BytesMut::with_capacity(
                        (first_chunk.len() + second.len()).min(XHTTP_PACKET_UP_COALESCE_MAX),
                    );
                    merged.extend_from_slice(&first_chunk);
                    merged.extend_from_slice(&second);
                    while merged.len() < XHTTP_PACKET_UP_COALESCE_MAX {
                        match rx.try_recv() {
                            Ok(more) => {
                                merged.extend_from_slice(&more);
                            }
                            Err(_) => break,
                        }
                    }
                    merged.freeze()
                } else {
                    first_chunk
                }
            } else {
                first_chunk
            };
            while let Some(res) = tasks.try_join_next() {
                if !matches!(res, Ok(true)) {
                    failed_up.store(true, std::sync::atomic::Ordering::Release);
                    errored = true;
                    break;
                }
            }
            if errored {
                break;
            }
            let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
                errored = true;
                break;
            };
            let Ok(Ok(mut r)) =
                tokio::time::timeout(std::time::Duration::from_secs(30), h2_send.clone().ready())
                    .await
            else {
                errored = true;
                break;
            };
            let up_path = format!("{up_base}/{seq}");
            seq += 1;
            let pad = make_xpadding_slice(100, 1000);
            let (up_uri, referer) =
                format_xhttp_uri_and_referer(&up_host, &up_path, up_query.as_deref(), pad);
            let Ok(req) = Request::builder()
                .method(Method::POST)
                .uri(up_uri)
                .header("referer", referer)
                .header("content-type", "application/octet-stream")
                .header("user-agent", "Mozilla/5.0")
                .body(())
            else {
                errored = true;
                break;
            };
            let Ok((resp_f, mut body_tx)) = r.send_request(req, false) else {
                errored = true;
                break;
            };
            if send_all_h2_body(&mut body_tx, chunk).await.is_err() {
                errored = true;
                break;
            }
            let failed_task = Arc::clone(&failed_up);
            tasks.spawn(async move {
                let _p = permit;
                match resp_f.await {
                    Ok(resp) if resp.status().is_success() => {
                        let mut body = resp.into_body();
                        while let Some(item) = body.data().await {
                            match item {
                                Ok(d) => {
                                    let _ = body.flow_control().release_capacity(d.len());
                                }
                                Err(_) => {
                                    failed_task.store(true, std::sync::atomic::Ordering::Release);
                                    return false;
                                }
                            }
                        }
                        true
                    }
                    _ => {
                        failed_task.store(true, std::sync::atomic::Ordering::Release);
                        false
                    }
                }
            });
            while let Some(res) = tasks.try_join_next() {
                if !matches!(res, Ok(true)) {
                    failed_up.store(true, std::sync::atomic::Ordering::Release);
                    errored = true;
                    break;
                }
            }
            if errored {
                break;
            }
        }
        if errored {
            failed_up.store(true, std::sync::atomic::Ordering::Release);
        } else {
            // M4: On clean half-close (`rx` closed without error), let in-flight POSTs complete
            // instead of cancelling them with RST_STREAM.
            let _ = tokio::time::timeout(std::time::Duration::from_secs(10), async {
                while let Some(res) = tasks.join_next().await {
                    if !matches!(res, Ok(true)) {
                        failed_up.store(true, std::sync::atomic::Ordering::Release);
                    }
                }
            })
            .await;
        }
        tasks.abort_all();
    });

    Ok(Box::new(H2PacketUp {
        tx: Some(tx),
        reserve_fut: None,
        uploader: Some(uploader),
        failed,
        read: H2ReadState::new(resp_fut),
    }) as ProxyStream)
}

struct H2StreamOne {
    send: SendStream<Bytes>,
    read: H2ReadState,
}

impl AsyncRead for H2StreamOne {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.as_mut().get_mut().read.poll_read(cx, buf)
    }
}

impl AsyncWrite for H2StreamOne {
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
                        "H2 send stream closed",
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

type ReserveFuture = Pin<
    Box<
        dyn Future<
                Output = std::result::Result<
                    OwnedPermit<Bytes>,
                    tokio::sync::mpsc::error::SendError<()>,
                >,
            > + Send,
    >,
>;

struct H2PacketUp {
    tx: Option<Sender<Bytes>>,
    reserve_fut: Option<ReserveFuture>,
    uploader: Option<tokio::task::JoinHandle<()>>,
    failed: Arc<std::sync::atomic::AtomicBool>,
    read: H2ReadState,
}

impl Drop for H2PacketUp {
    fn drop(&mut self) {
        self.tx = None;
        self.reserve_fut = None;
        if let Some(h) = self.uploader.take() {
            h.abort();
        }
    }
}

impl AsyncRead for H2PacketUp {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.as_mut().get_mut().read.poll_read(cx, buf)
    }
}

impl AsyncWrite for H2PacketUp {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if this.failed.load(std::sync::atomic::Ordering::Acquire) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "XHTTP packet-up upload failed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // Fast path: grab a channel permit without cloning `tx` or boxing `reserve_owned()`.
        if this.reserve_fut.is_none() {
            let Some(tx) = this.tx.as_ref() else {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "XHTTP closed",
                )));
            };
            match tx.try_reserve() {
                Ok(permit) => {
                    let take = buf.len().min(32_768);
                    permit.send(Bytes::copy_from_slice(&buf[..take]));
                    return Poll::Ready(Ok(take));
                }
                Err(tokio::sync::mpsc::error::TrySendError::Closed(())) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "XHTTP uploader closed",
                    )));
                }
                Err(tokio::sync::mpsc::error::TrySendError::Full(())) => {
                    let tx = tx.clone();
                    this.reserve_fut = Some(Box::pin(async move { tx.reserve_owned().await }));
                }
            }
        }
        let fut = this.reserve_fut.as_mut().unwrap();
        match fut.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(_)) => {
                this.reserve_fut = None;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "XHTTP uploader closed",
                )))
            }
            Poll::Ready(Ok(permit)) => {
                this.reserve_fut = None;
                let take = buf.len().min(32_768);
                permit.send(Bytes::copy_from_slice(&buf[..take]));
                Poll::Ready(Ok(take))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        this.tx = None;
        this.reserve_fut = None;
        if let Some(ref mut h) = this.uploader {
            match Pin::new(h).poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(_) => {
                    this.uploader = None;
                }
            }
        }
        if this.failed.load(std::sync::atomic::Ordering::Acquire) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "XHTTP packet-up upload failed during shutdown",
            )));
        }
        Poll::Ready(Ok(()))
    }
}

struct H2ReadState {
    resp_fut: Option<Pin<Box<h2::client::ResponseFuture>>>,
    recv: Option<RecvStream>,
    rx_chunk: Bytes,
    rx_pos: usize,
    read_eof: bool,
    pending_err: Option<io::Error>,
}

impl H2ReadState {
    fn new(resp_fut: h2::client::ResponseFuture) -> Self {
        Self {
            resp_fut: Some(Box::pin(resp_fut)),
            recv: None,
            rx_chunk: Bytes::new(),
            rx_pos: 0,
            read_eof: false,
            pending_err: None,
        }
    }

    fn poll_read(
        &mut self,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let start_filled = buf.filled().len();
        if self.rx_pos < self.rx_chunk.len() {
            let avail = &self.rx_chunk[self.rx_pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            self.rx_pos += n;
            if self.rx_pos == self.rx_chunk.len() {
                self.rx_chunk = Bytes::new();
                self.rx_pos = 0;
            }
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
        }

        if self.pending_err.is_some() {
            if buf.filled().len() > start_filled {
                return Poll::Ready(Ok(()));
            }
            return Poll::Ready(Err(self.pending_err.take().unwrap()));
        }
        if self.read_eof {
            return Poll::Ready(Ok(()));
        }

        if let Some(fut) = self.resp_fut.as_mut() {
            match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    self.resp_fut = None;
                    self.read_eof = true;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        e.to_string(),
                    )));
                }
                Poll::Ready(Ok(resp)) => {
                    self.resp_fut = None;
                    if !resp.status().is_success() {
                        self.read_eof = true;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!("XHTTP server returned HTTP {}", resp.status()),
                        )));
                    }
                    self.recv = Some(resp.into_body());
                }
            }
        }

        let Some(body) = self.recv.as_mut() else {
            self.read_eof = true;
            return Poll::Ready(Ok(()));
        };

        let mut frames = 0usize;
        while buf.remaining() > 0 {
            if frames >= MAX_H2_BATCH_FRAMES {
                if buf.filled().len() > start_filled {
                    break;
                }
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            match body.poll_data(cx) {
                Poll::Pending => {
                    if buf.filled().len() > start_filled {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Pending;
                }
                Poll::Ready(None) => {
                    self.read_eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(e))) => {
                    self.read_eof = true;
                    let err = io::Error::new(io::ErrorKind::ConnectionReset, e.to_string());
                    if buf.filled().len() > start_filled {
                        self.pending_err = Some(err);
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(err));
                }
                Poll::Ready(Some(Ok(data))) => {
                    if data.is_empty() {
                        frames += 1;
                        continue;
                    }
                    let _ = body.flow_control().release_capacity(data.len());
                    let n = data.len().min(buf.remaining());
                    buf.put_slice(&data[..n]);
                    if n < data.len() {
                        self.rx_chunk = data;
                        self.rx_pos = n;
                        return Poll::Ready(Ok(()));
                    }
                    frames += 1;
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalized_path_and_query_appends_trailing_slash() {
        assert_eq!(normalized_path_and_query(""), ("/".to_string(), None));
        assert_eq!(normalized_path_and_query("/"), ("/".to_string(), None));
        assert_eq!(
            normalized_path_and_query("/c123-uuid"),
            ("/c123-uuid/".to_string(), None)
        );
        assert_eq!(
            normalized_path_and_query("c123-uuid"),
            ("/c123-uuid/".to_string(), None)
        );
        assert_eq!(
            normalized_path_and_query("/c123-uuid/"),
            ("/c123-uuid/".to_string(), None)
        );
        assert_eq!(
            normalized_path_and_query("/c123-uuid?foo=bar"),
            ("/c123-uuid/".to_string(), Some("foo=bar".to_string()))
        );
        assert_eq!(
            normalized_path_and_query("/c123-uuid/?foo=bar"),
            ("/c123-uuid/".to_string(), Some("foo=bar".to_string()))
        );
        assert_eq!(
            normalized_path_and_query("/c123-uuid?"),
            ("/c123-uuid/".to_string(), None)
        );
        assert_eq!(
            normalized_path_and_query(" /c123-uuid "),
            ("/c123-uuid/".to_string(), None)
        );
        assert_eq!(
            normalized_path_and_query("/c123-uuid#frag"),
            ("/c123-uuid/".to_string(), None)
        );
        assert_eq!(
            normalized_path_and_query("/c123-uuid?foo=bar#frag"),
            ("/c123-uuid/".to_string(), Some("foo=bar".to_string()))
        );
        assert_eq!(
            normalized_path_and_query("#onlyfrag"),
            ("/".to_string(), None)
        );
        assert_eq!(format_uri_host(" example.com "), "example.com");
        assert_eq!(format_uri_host(" ::1 "), "[::1]");
        assert_eq!(format_uri_host("[2001:db8::1]:8443"), "[2001:db8::1]:8443");
        assert_eq!(format_uri_host(" [::1]:443 "), "[::1]:443");
    }

    #[test]
    fn format_xhttp_uri_and_referer_preserves_query_and_padding() {
        let (uri, referer) = format_xhttp_uri_and_referer("example.com", "/abc/", None, "XXXX");
        assert_eq!(uri, "https://example.com/abc/");
        assert_eq!(referer, "https://example.com/abc/?x_padding=XXXX");

        let (uri_q, ref_q) =
            format_xhttp_uri_and_referer("example.com", "/abc/", Some("ed=2048"), "YYYY");
        assert_eq!(uri_q, "https://example.com/abc/?ed=2048");
        assert_eq!(ref_q, "https://example.com/abc/?ed=2048&x_padding=YYYY");
    }

    #[tokio::test]
    async fn xhttp_stream_one_batches_frames_and_packet_up_try_reserve_handles_backpressure() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::sync::{Notify, oneshot};

        struct H2FrameObserver<S> {
            inner: S,
            hdr: [u8; 9],
            hdr_pos: usize,
            rem_payload: usize,
            cur_type: u8,
            cur_flags: u8,
            cur_len: usize,
            data_bytes: Arc<AtomicUsize>,
            eos_frames: Arc<AtomicUsize>,
            rst_frames: Arc<AtomicUsize>,
            notify: Arc<Notify>,
        }

        impl<S> H2FrameObserver<S> {
            fn finish_frame(&mut self) -> bool {
                if self.cur_type == 0x00 {
                    self.data_bytes.fetch_add(self.cur_len, Ordering::Release);
                    if (self.cur_flags & 0x01) != 0 {
                        self.eos_frames.fetch_add(1, Ordering::Release);
                    }
                    true
                } else if self.cur_type == 0x03 {
                    self.rst_frames.fetch_add(1, Ordering::Release);
                    true
                } else {
                    false
                }
            }

            fn observe(&mut self, mut slice: &[u8]) {
                let mut changed = false;
                while !slice.is_empty() {
                    if self.rem_payload > 0 {
                        let skip = self.rem_payload.min(slice.len());
                        self.rem_payload -= skip;
                        slice = &slice[skip..];
                        if self.rem_payload == 0 && self.finish_frame() {
                            changed = true;
                        }
                        continue;
                    }
                    let take = (9 - self.hdr_pos).min(slice.len());
                    self.hdr[self.hdr_pos..self.hdr_pos + take].copy_from_slice(&slice[..take]);
                    self.hdr_pos += take;
                    slice = &slice[take..];
                    if self.hdr_pos == 9 {
                        self.cur_len = ((self.hdr[0] as usize) << 16)
                            | ((self.hdr[1] as usize) << 8)
                            | (self.hdr[2] as usize);
                        self.cur_type = self.hdr[3];
                        self.cur_flags = self.hdr[4];
                        self.hdr_pos = 0;
                        self.rem_payload = self.cur_len;
                        if self.rem_payload == 0 && self.finish_frame() {
                            changed = true;
                        }
                    }
                }
                if changed {
                    self.notify.notify_waiters();
                }
            }
        }

        async fn wait_for(notify: &Notify, mut cond: impl FnMut() -> bool) {
            loop {
                let fut = notify.notified();
                tokio::pin!(fut);
                fut.as_mut().enable();
                if cond() {
                    return;
                }
                fut.await;
            }
        }

        impl<S: AsyncRead + Unpin> AsyncRead for H2FrameObserver<S> {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut TaskContext<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                let this = self.as_mut().get_mut();
                let before = buf.filled().len();
                let poll = Pin::new(&mut this.inner).poll_read(cx, buf);
                if let Poll::Ready(Ok(())) = &poll {
                    let after = buf.filled().len();
                    if after > before {
                        this.observe(&buf.filled()[before..after]);
                    }
                }
                poll
            }
        }

        impl<S: AsyncWrite + Unpin> AsyncWrite for H2FrameObserver<S> {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut TaskContext<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Pin::new(&mut self.as_mut().get_mut().inner).poll_write(cx, buf)
            }
            fn poll_flush(
                mut self: Pin<&mut Self>,
                cx: &mut TaskContext<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.as_mut().get_mut().inner).poll_flush(cx)
            }
            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut TaskContext<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.as_mut().get_mut().inner).poll_shutdown(cx)
            }
        }

        // 1. Stream-one single-call batch-read across multiple H2 DATA frames + spill + EOF
        let (cli_io, srv_io) = tokio::io::duplex(64 * 1024);
        let d1 = Arc::new(AtomicUsize::new(0));
        let eos1 = Arc::new(AtomicUsize::new(0));
        let n1 = Arc::new(Notify::new());
        let obs1 = H2FrameObserver {
            inner: cli_io,
            hdr: [0u8; 9],
            hdr_pos: 0,
            rem_payload: 0,
            cur_type: 0,
            cur_flags: 0,
            cur_len: 0,
            data_bytes: Arc::clone(&d1),
            eos_frames: Arc::clone(&eos1),
            rst_frames: Arc::new(AtomicUsize::new(0)),
            notify: Arc::clone(&n1),
        };
        let srv_task = tokio::spawn(async move {
            let mut h2_srv = h2::server::handshake(srv_io).await.unwrap();
            let mut handlers = Vec::new();
            while let Some(Ok((req, mut respond))) = h2_srv.accept().await {
                handlers.push(tokio::spawn(async move {
                    let mut rx = req.into_body();
                    let mut req_bytes = Vec::new();
                    while let Some(Ok(d)) = rx.data().await {
                        let _ = rx.flow_control().release_capacity(d.len());
                        req_bytes.extend_from_slice(&d);
                    }
                    assert_eq!(req_bytes, b"REQ-XHTTP");

                    let resp = http::Response::builder().status(200).body(()).unwrap();
                    let mut send = respond.send_response(resp, false).unwrap();
                    send.send_data(Bytes::from_static(b"aaa-"), false).unwrap();
                    send.send_data(Bytes::from_static(b"bbb-"), false).unwrap();
                    send.send_data(Bytes::from_static(b"ccc"), true).unwrap();
                }));
            }
            for h in handlers {
                h.await.unwrap();
            }
        });

        let cfg = XhttpConfig {
            host: "xhttp.example.com".to_string(),
            path: "/x".to_string(),
            mode: "stream-one".to_string(),
            no_grpc: false,
        };
        let mut s = connect_xhttp(Box::new(obs1), &cfg, true).await.unwrap();
        s.write_all(b"REQ-XHTTP").await.unwrap();
        s.shutdown().await.unwrap();
        wait_for(&n1, || {
            d1.load(Ordering::Acquire) >= 11 && eos1.load(Ordering::Acquire) >= 1
        })
        .await;
        tokio::task::yield_now().await;
        let mut head = [0u8; 2];
        s.read_exact(&mut head).await.unwrap();
        assert_eq!(&head, b"aa");
        let mut coalesced = [0u8; 64];
        let n = s.read(&mut coalesced).await.unwrap();
        assert_eq!(&coalesced[..n], b"a-bbb-ccc");
        assert_eq!(s.read(&mut coalesced).await.unwrap(), 0);
        drop(s);
        srv_task.await.unwrap();

        // 2. Packet-up fast-path `try_reserve()`, full-channel fallback, and real H2 RST_STREAM deferral
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Bytes>(1);
        let (cli2, srv2) = tokio::io::duplex(4096);
        let d2 = Arc::new(AtomicUsize::new(0));
        let rst2 = Arc::new(AtomicUsize::new(0));
        let n2 = Arc::new(Notify::new());
        let (reset_go_tx, reset_go_rx) = oneshot::channel::<()>();
        let reset_go_rx = Arc::new(tokio::sync::Mutex::new(Some(reset_go_rx)));
        let obs2 = H2FrameObserver {
            inner: cli2,
            hdr: [0u8; 9],
            hdr_pos: 0,
            rem_payload: 0,
            cur_type: 0,
            cur_flags: 0,
            cur_len: 0,
            data_bytes: Arc::clone(&d2),
            eos_frames: Arc::new(AtomicUsize::new(0)),
            rst_frames: Arc::clone(&rst2),
            notify: Arc::clone(&n2),
        };
        let srv2_task = tokio::spawn({
            let reset_go_rx = Arc::clone(&reset_go_rx);
            async move {
                let mut h2_srv = h2::server::handshake(srv2).await.unwrap();
                while let Some(Ok((_req, mut respond))) = h2_srv.accept().await {
                    let resp = http::Response::builder().status(200).body(()).unwrap();
                    let mut send = respond.send_response(resp, false).unwrap();
                    send.send_data(Bytes::from_static(b"dl1-"), false).unwrap();
                    send.send_data(Bytes::from_static(b"dl2"), false).unwrap();
                    let rrx = reset_go_rx.lock().await.take().unwrap();
                    tokio::spawn(async move {
                        let _ = rrx.await;
                        send.send_reset(h2::Reason::INTERNAL_ERROR);
                    });
                }
            }
        });
        let (mut h2_cli, conn2) = h2::client::handshake(obs2).await.unwrap();
        let conn2_task = tokio::spawn(async move {
            let _ = conn2.await;
        });
        let get_req = Request::builder()
            .method(Method::GET)
            .uri("https://example.com/sid")
            .body(())
            .unwrap();
        let (resp_fut, _) = h2_cli.send_request(get_req, true).unwrap();

        let mut pu = H2PacketUp {
            tx: Some(tx),
            reserve_fut: None,
            uploader: None,
            failed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            read: H2ReadState::new(resp_fut),
        };
        // First write hits `try_reserve()` fast path (capacity 1 -> full).
        assert_eq!(pu.write(b"first").await.unwrap(), 5);
        // Second write hits full-channel `reserve_owned()` fallback and completes once drained.
        let (drain_tx, drain_rx) = oneshot::channel::<()>();
        let consumer = tokio::spawn(async move {
            let _ = drain_rx.await;
            let c1 = rx.recv().await.unwrap();
            let c2 = rx.recv().await.unwrap();
            (c1, c2)
        });
        let write2 = pu.write(b"second");
        tokio::pin!(write2);
        // Poll once while channel is full -> enters `reserve_owned()` fallback (Pending)
        let pending = std::future::poll_fn(|cx| match write2.as_mut().poll(cx) {
            Poll::Pending => Poll::Ready(true),
            Poll::Ready(res) => panic!("expected Pending on full channel, got {res:?}"),
        })
        .await;
        assert!(pending);
        let _ = drain_tx.send(());
        assert_eq!(write2.await.unwrap(), 6);
        let (c1, c2) = consumer.await.unwrap();
        assert_eq!(&c1[..], b"first");
        assert_eq!(&c2[..], b"second");

        // Deterministically wait for both DATA frames (7 bytes), trigger RST_STREAM, then wait for RST.
        wait_for(&n2, || d2.load(Ordering::Acquire) >= 7).await;
        let _ = reset_go_tx.send(());
        wait_for(&n2, || rst2.load(Ordering::Acquire) >= 1).await;
        tokio::task::yield_now().await;

        let mut out = [0u8; 32];
        let n_dl = pu.read(&mut out).await.unwrap();
        assert_eq!(&out[..n_dl], b"dl1-dl2");
        assert!(pu.read.pending_err.is_some());
        let err = pu.read(&mut out).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
        // Polling again after stream error deterministically returns EOF (0 bytes).
        assert_eq!(pu.read(&mut out).await.unwrap(), 0);

        drop(pu);
        drop(h2_cli);
        conn2_task.abort();
        let _ = conn2_task.await;
        srv2_task.await.unwrap();
    }
}
