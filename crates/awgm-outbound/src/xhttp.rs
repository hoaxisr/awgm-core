use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, Ordering};
use std::task::{Context as TaskContext, Poll};

use anyhow::{Context, Result};
use bytes::{Bytes, BytesMut};
use h2::client::SendRequest;
use h2::{RecvStream, SendStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Semaphore;
use tokio::sync::mpsc::{OwnedPermit, Sender};

use awgm_proto::ProxyStream;
use awgm_proto::xhttp::{XhttpBase, XhttpXmux, XrayRange};

use crate::xhttp_h1::{ChunkedWriter, Framing, H1Reader, encode_head};
use crate::xhttp_req::{
    XhttpUrl, max_each_post, packet_cap, packet_request, post_interval, rand_between, session_id,
    stream_request,
};

#[cfg(target_pointer_width = "64")]
const MAX_INFLIGHT_XHTTP_POSTS: usize = 16;
#[cfg(not(target_pointer_width = "64"))]
const MAX_INFLIGHT_XHTTP_POSTS: usize = 4;
#[cfg(target_pointer_width = "64")]
const XHTTP_PACKET_UP_CHAN_CAP: usize = 32;
#[cfg(not(target_pointer_width = "64"))]
const XHTTP_PACKET_UP_CHAN_CAP: usize = 8;
#[cfg(not(target_pointer_width = "64"))]
const XHTTP_32BIT_MAX_POST_BYTES: usize = 128 * 1024;
const MAX_H2_BATCH_FRAMES: usize = 32;
const XHTTP_IDLE_CONN_SECS: u32 = 300;
const XHTTP_BROKEN_IDLE_SECS: u32 = 5;
const XHTTP_PING_TIMEOUT_SECS: u64 = 15;
const XHTTP_H2_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
const XHTTP_POST_IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
const MAX_H1_POST_RESP_BYTES: usize = 1024 * 1024;
const MAX_H2_POST_RESP_BYTES: usize = MAX_H1_POST_RESP_BYTES;
#[cfg(target_pointer_width = "64")]
const MAX_XMUX_CONNECTIONS: i32 = 32;
#[cfg(not(target_pointer_width = "64"))]
const MAX_XMUX_CONNECTIONS: i32 = 8;
#[cfg(target_pointer_width = "64")]
const XHTTP_H2_STREAM_WINDOW: u32 = 2 * 1024 * 1024;
#[cfg(target_pointer_width = "64")]
const XHTTP_H2_CONN_WINDOW: u32 = 4 * 1024 * 1024;
#[cfg(not(target_pointer_width = "64"))]
const XHTTP_H2_STREAM_WINDOW: u32 = 524_288;
#[cfg(not(target_pointer_width = "64"))]
const XHTTP_H2_CONN_WINDOW: u32 = 1_048_576;
#[cfg(target_pointer_width = "64")]
const XHTTP_H2_MAX_FRAME_SIZE: u32 = 65_536;
#[cfg(not(target_pointer_width = "64"))]
const XHTTP_H2_MAX_FRAME_SIZE: u32 = 32_768;

#[derive(Debug, Clone)]
pub struct XhttpConfig {
    pub host: String,
    pub path: String,
    pub mode: String,
    pub(crate) opts: Arc<XhttpBase>,
    pub(crate) url: XhttpUrl,
    pub(crate) xmux: Arc<Xmux>,
    pub(crate) download: Option<Arc<XhttpDownloadCfg>>,
    pub(crate) version: HttpVersion,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HttpVersion {
    H1,
    H2,
    H3,
}

impl HttpVersion {
    pub(crate) fn decide(alpn: Option<&[String]>) -> Self {
        match alpn.map(|a| a.first().map_or("h2", String::as_str)) {
            None | Some("http/1.1") => HttpVersion::H1,
            Some("h3") => HttpVersion::H3,
            _ => HttpVersion::H2,
        }
    }
}

pub(crate) struct XhttpDownloadCfg {
    pub(crate) cfg: XhttpConfig,
    pub(crate) server: Option<awgm_proto::TargetAddr>,
    pub(crate) security: crate::transport::StreamSecurity,
    pub(crate) detour: Option<String>,
}

impl std::fmt::Debug for XhttpDownloadCfg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XhttpDownloadCfg")
            .field("cfg", &self.cfg)
            .field("server", &self.server)
            .field("detour", &self.detour)
            .finish()
    }
}

pub(crate) type XhttpDialer =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = Result<ProxyStream>> + Send>> + Send + Sync>;

#[derive(Debug)]
pub(crate) struct Xmux {
    opts: XhttpXmux,
    concurrency: i32,
    connections: i32,
    clients: std::sync::Mutex<Vec<Arc<XmuxClient>>>,
}

impl Xmux {
    fn new(opts: XhttpXmux) -> Self {
        Self {
            concurrency: rand_between(opts.max_concurrency) as i32,
            connections: (rand_between(opts.max_connections) as i32).min(MAX_XMUX_CONNECTIONS),
            opts,
            clients: std::sync::Mutex::new(Vec::new()),
        }
    }

    pub(crate) fn on_network_change(&self) {
        let old = {
            let mut clients = self.clients.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *clients)
        };
        for c in old {
            c.broken.store(true, Ordering::Release);
            let _dropped_conn = c.conn.lock().unwrap_or_else(|e| e.into_inner()).take();
            c.h1_posts
                .0
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
        }
    }

    fn new_client(&self, clients: &mut Vec<Arc<XmuxClient>>) -> Arc<XmuxClient> {
        let reuse = rand_between(self.opts.c_max_reuse_times) as i32;
        let requests = rand_between(self.opts.h_max_request_times) as i32;
        let secs = rand_between(self.opts.h_max_reusable_secs);
        let c = Arc::new(XmuxClient {
            conn: std::sync::Mutex::new(None),
            broken: Arc::new(AtomicBool::new(false)),
            streams: Arc::new(AtomicI32::new(0)),
            h1_posts: H1Pool::default(),
            keep_alive: self.opts.h_keep_alive_period,
            open_usage: AtomicI32::new(0),
            left_usage: AtomicI32::new(if reuse > 0 { reuse - 1 } else { -1 }),
            left_requests: AtomicI32::new(if requests > 0 { requests } else { i32::MAX }),
            unreusable_at: (secs > 0)
                .then(|| std::time::Instant::now() + std::time::Duration::from_secs(secs as u64)),
        });
        clients.push(Arc::clone(&c));
        c
    }

    fn get(&self) -> Arc<XmuxClient> {
        let mut clients = self.clients.lock().unwrap_or_else(|e| e.into_inner());
        let now = std::time::Instant::now();
        clients.retain(|c| c.reusable(now) && c.left_usage.load(Ordering::Acquire) != 0);
        if clients.is_empty() || (self.connections > 0 && (clients.len() as i32) < self.connections)
        {
            return self.new_client(&mut clients);
        }
        let free: Vec<&Arc<XmuxClient>> = clients
            .iter()
            .filter(|c| {
                self.concurrency <= 0 || c.open_usage.load(Ordering::Acquire) < self.concurrency
            })
            .collect();
        if free.is_empty() {
            return self.new_client(&mut clients);
        }
        let c = Arc::clone(
            free[rand_between(XrayRange {
                from: 0,
                to: free.len() as i32,
            }) as usize],
        );
        if c.left_usage.load(Ordering::Acquire) > 0 {
            c.left_usage.fetch_sub(1, Ordering::AcqRel);
        }
        c
    }
}

#[derive(Debug)]
pub(crate) struct XmuxClient {
    conn: std::sync::Mutex<Option<(SendRequest<Bytes>, Arc<PeerLimit>)>>,
    broken: Arc<AtomicBool>,
    streams: Arc<AtomicI32>,
    h1_posts: H1Pool,
    keep_alive: i64,
    open_usage: AtomicI32,
    left_usage: AtomicI32,
    left_requests: AtomicI32,
    unreusable_at: Option<std::time::Instant>,
}

impl XmuxClient {
    fn reusable(&self, now: std::time::Instant) -> bool {
        !self.broken.load(Ordering::Acquire)
            && self.left_requests.load(Ordering::Acquire) > 0
            && self.unreusable_at.is_none_or(|t| now <= t)
    }

    fn take_request(&self) -> bool {
        if self.broken.load(Ordering::Acquire)
            || self
                .unreusable_at
                .is_some_and(|t| std::time::Instant::now() > t)
        {
            return false;
        }
        loop {
            let cur = self.left_requests.load(Ordering::Acquire);
            if cur <= 0 {
                return false;
            }
            if self
                .left_requests
                .compare_exchange_weak(cur, cur - 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return true;
            }
        }
    }

    async fn h2(&self, dial: &XhttpDialer) -> Result<(SendRequest<Bytes>, Arc<PeerLimit>)> {
        {
            let guard = self.conn.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((send, limit)) = guard.as_ref() {
                if self.broken.load(Ordering::Acquire) {
                    anyhow::bail!("XHTTP client invalidated");
                }
                return Ok((send.clone(), Arc::clone(limit)));
            }
        }
        if self.broken.load(Ordering::Acquire) {
            anyhow::bail!("XHTTP client invalidated");
        }
        // Dial TCP/TLS/ECH and complete the HTTP/2 handshake OUTSIDE any client/pool lock so
        // cyclic `domain_resolver` / `detour` chains cannot self-deadlock on a shared OnceCell.
        let dial_res: Result<_> = async {
            let stream = dial().await?;
            let limit = Arc::new(PeerLimit::default());
            let reads = Arc::new(AtomicU32::new(0));
            let sniff = SettingsSniff {
                inner: stream,
                head: Vec::new(),
                done: false,
                out: Arc::clone(&limit),
                reads: Arc::clone(&reads),
            };
            let (send, conn) = tokio::time::timeout(
                XHTTP_H2_HANDSHAKE_TIMEOUT,
                h2::client::Builder::new()
                    .initial_window_size(XHTTP_H2_STREAM_WINDOW)
                    .initial_connection_window_size(XHTTP_H2_CONN_WINDOW)
                    .max_frame_size(XHTTP_H2_MAX_FRAME_SIZE)
                    .enable_push(false)
                    .handshake(sniff),
            )
            .await
            .map_err(|_| anyhow::anyhow!("XHTTP HTTP/2 handshake timed out"))?
            .context("XHTTP HTTP/2 handshake failed")?;
            Ok((send, conn, limit, reads))
        }
        .await;
        let (send, mut conn, limit, reads) = match dial_res {
            Ok(v) => v,
            Err(e) => {
                // Coalesce onto a live connection installed by a concurrent dialer rather than
                // poisoning a healthy `XmuxClient` with a redundant dial's failure.
                // Mark `broken` while holding `self.conn` so a concurrent winner cannot install
                // a fresh connection between releasing the lock and setting `broken`.
                let guard = self.conn.lock().unwrap_or_else(|e| e.into_inner());
                if !self.broken.load(Ordering::Acquire)
                    && let Some((existing_send, existing_limit)) = guard.as_ref()
                {
                    return Ok((existing_send.clone(), Arc::clone(existing_limit)));
                }
                self.broken.store(true, Ordering::Release);
                drop(guard);
                return Err(e);
            }
        };
        let mut guard = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        if self.broken.load(Ordering::Acquire) {
            drop(guard);
            drop(send);
            drop(conn);
            anyhow::bail!("XHTTP client invalidated during dial");
        }
        if let Some((existing_send, existing_limit)) = guard.as_ref() {
            let res = (existing_send.clone(), Arc::clone(existing_limit));
            drop(guard);
            drop(send);
            drop(conn);
            return Ok(res);
        }
        let ping = conn.ping_pong();
        let broken = Arc::clone(&self.broken);
        let task = tokio::spawn(async move {
            if let Err(e) = conn.await {
                log::debug!("XHTTP H2 connection ended: {e}");
            }
            broken.store(true, Ordering::Release);
        });
        if let Some(ping) = ping {
            tokio::spawn(keep_conn(
                ping,
                reads,
                Arc::clone(&self.streams),
                Arc::clone(&self.broken),
                self.keep_alive,
                task.abort_handle(),
            ));
        }
        *guard = Some((send.clone(), Arc::clone(&limit)));
        Ok((send, limit))
    }

    async fn h1_dial(&self, dial: &XhttpDialer, mark: bool) -> Result<ProxyStream> {
        let res = dial().await;
        if res.is_err() && mark {
            self.broken.store(true, Ordering::Release);
        }
        res
    }

    async fn post_h1(&self, dial: &XhttpDialer, wire: Vec<u8>) -> Result<()> {
        const H1_POST_IDLE_TTL: std::time::Duration = std::time::Duration::from_secs(30);
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        loop {
            let pooled = {
                let mut pool = self.h1_posts.0.lock().unwrap_or_else(|e| e.into_inner());
                let mut found = None;
                while let Some((c, at)) = pool.pop() {
                    if at.elapsed() < H1_POST_IDLE_TTL {
                        found = Some(c);
                        break;
                    }
                }
                found
            };
            let fresh = pooled.is_none();
            let mut conn = match pooled {
                Some(mut c) => {
                    // Reject idle sockets that already received FIN / RST / stray bytes
                    // before writing the next POST into a dead keep-alive socket.
                    let mut probe = [0u8; 1];
                    let mut rb = ReadBuf::new(&mut probe);
                    let mut noop_cx = TaskContext::from_waker(std::task::Waker::noop());
                    let alive = matches!(
                        Pin::new(&mut c).poll_read(&mut noop_cx, &mut rb),
                        Poll::Pending
                    );
                    if !alive {
                        continue;
                    }
                    c
                }
                None => self.h1_dial(dial, false).await?,
            };
            let sent = tokio::time::timeout(XHTTP_POST_IO_TIMEOUT, async {
                conn.write_all(&wire).await?;
                conn.flush().await
            })
            .await;
            match sent {
                Ok(Ok(())) => {}
                Ok(Err(e)) if fresh => return Err(e.into()),
                Ok(Err(_)) => continue,
                Err(_) => anyhow::bail!("XHTTP H1 POST write timed out"),
            }
            // Read and validate this POST's own response before returning the socket
            // to the shared pool so errors never contaminate unrelated flows or go
            // undetected on single/final POSTs.
            let mut reader = H1Reader::new(&mut conn);
            let mut discard = vec![0u8; 4096];
            let mut drained = 0usize;
            let mut retry_stale = false;
            let drain_res = tokio::time::timeout(XHTTP_POST_IO_TIMEOUT, async {
                loop {
                    match reader.read(&mut discard).await {
                        Ok(0) => return Ok(()),
                        Ok(n) => {
                            drained = drained.saturating_add(n);
                            if drained > MAX_H1_POST_RESP_BYTES {
                                anyhow::bail!("XHTTP POST response body too large");
                            }
                        }
                        Err(e) => {
                            if !fresh
                                && !reader.saw_bytes()
                                && matches!(
                                    e.kind(),
                                    io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
                                )
                            {
                                retry_stale = true;
                                return Ok(());
                            }
                            return Err(anyhow::Error::new(e).context("XHTTP POST response"));
                        }
                    }
                }
            })
            .await;
            match drain_res {
                Ok(Ok(())) => {}
                Ok(Err(e)) => return Err(e),
                Err(_) => anyhow::bail!("XHTTP H1 POST response timed out"),
            }
            if retry_stale {
                continue;
            }
            let keep = !reader.should_close() && !reader.has_trailing_bytes();
            drop(reader);
            if keep {
                let mut pool = self.h1_posts.0.lock().unwrap_or_else(|e| e.into_inner());
                if pool.len() < MAX_INFLIGHT_XHTTP_POSTS && !self.broken.load(Ordering::Acquire) {
                    pool.push((conn, std::time::Instant::now()));
                }
            }
            return Ok(());
        }
    }
}

async fn keep_conn(
    mut ping: h2::PingPong,
    reads: Arc<AtomicU32>,
    streams: Arc<AtomicI32>,
    broken: Arc<AtomicBool>,
    keep_alive: i64,
    conn: tokio::task::AbortHandle,
) {
    let period = match keep_alive {
        0 => 45,
        p if p < 0 => 0,
        p => p.min(i64::from(u32::MAX)) as u32,
    };
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
    tick.tick().await;
    let (mut last, mut quiet, mut idle) = (reads.load(Ordering::Acquire), 0u32, 0u32);
    loop {
        tick.tick().await;
        if conn.is_finished() {
            return;
        }
        let now = reads.load(Ordering::Acquire);
        quiet = if now == last { quiet + 1 } else { 0 };
        last = now;
        idle = if streams.load(Ordering::Acquire) > 0 {
            0
        } else {
            idle + 1
        };
        let idle_limit = if broken.load(Ordering::Acquire) {
            XHTTP_BROKEN_IDLE_SECS
        } else {
            XHTTP_IDLE_CONN_SECS
        };
        let mut dead = idle >= idle_limit;
        if !dead && period > 0 && quiet >= period {
            let pong = tokio::time::timeout(
                std::time::Duration::from_secs(XHTTP_PING_TIMEOUT_SECS),
                ping.ping(h2::Ping::opaque()),
            )
            .await;
            dead = !matches!(pong, Ok(Ok(_)));
            quiet = 0;
            last = reads.load(Ordering::Acquire);
        }
        if dead {
            broken.store(true, Ordering::Release);
            conn.abort();
            return;
        }
    }
}

struct Active(Arc<AtomicI32>);

impl Active {
    fn new(c: &Arc<AtomicI32>) -> Self {
        c.fetch_add(1, Ordering::AcqRel);
        Self(Arc::clone(c))
    }
}

impl Drop for Active {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Default)]
struct H1Pool(std::sync::Mutex<Vec<(ProxyStream, std::time::Instant)>>);

impl std::fmt::Debug for H1Pool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("H1Pool")
    }
}

enum DownRead {
    H2(H2ReadState),
    H1(Box<H1Reader<Box<dyn AsyncRead + Send + Unpin>>>),
}

impl DownRead {
    fn poll_read(
        &mut self,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self {
            DownRead::H2(s) => s.poll_read(cx, buf),
            DownRead::H1(r) => Pin::new(&mut **r).poll_read(cx, buf),
        }
    }
}

enum UpWrite {
    H2(SendStream<Bytes>),
    H1(ChunkedWriter),
}

async fn open_down(
    c: &XmuxClient,
    dial: &XhttpDialer,
    dcfg: &XhttpConfig,
    sid: &str,
) -> Result<DownRead> {
    use tokio::io::AsyncWriteExt;
    let req = stream_request(&dcfg.opts, &dcfg.url, sid, false)?;
    if dcfg.version == HttpVersion::H1 {
        let mut s = c.h1_dial(dial, true).await?;
        s.write_all(&encode_head(&req, None, true)).await?;
        s.flush().await?;
        return Ok(DownRead::H1(Box::new(H1Reader::new(Box::new(s)))));
    }
    let (h2, _) = c.h2(dial).await?;
    let mut ready = match h2.ready().await {
        Ok(r) => r,
        Err(e) => {
            c.broken.store(true, Ordering::Release);
            return Err(e).context("XHTTP H2 GET not ready");
        }
    };
    let (resp, _) = match ready.send_request(req, true) {
        Ok(pair) => pair,
        Err(e) => {
            c.broken.store(true, Ordering::Release);
            return Err(e).context("XHTTP GET failed");
        }
    };
    Ok(DownRead::H2(H2ReadState::new(resp)))
}

async fn open_stream(
    c: &XmuxClient,
    dial: &XhttpDialer,
    cfg: &XhttpConfig,
    sid: &str,
    mark: bool,
) -> Result<(UpWrite, DownRead)> {
    use tokio::io::AsyncWriteExt;
    let req = stream_request(&cfg.opts, &cfg.url, sid, true)?;
    if cfg.version == HttpVersion::H1 {
        let mut s = c.h1_dial(dial, mark).await?;
        s.write_all(&encode_head(&req, Some(Framing::Chunked), true))
            .await?;
        s.flush().await?;
        let (r, w) = tokio::io::split(s);
        return Ok((
            UpWrite::H1(ChunkedWriter::new(Box::new(w))),
            DownRead::H1(Box::new(H1Reader::new(Box::new(r)))),
        ));
    }
    let (h2, _) = c.h2(dial).await?;
    let mut ready = match h2.ready().await {
        Ok(r) => r,
        Err(e) => {
            c.broken.store(true, Ordering::Release);
            return Err(e).context("XHTTP H2 not ready");
        }
    };
    let (resp, send) = match ready.send_request(req, false) {
        Ok(pair) => pair,
        Err(e) => {
            c.broken.store(true, Ordering::Release);
            return Err(e).context("XHTTP send_request failed");
        }
    };
    Ok((UpWrite::H2(send), DownRead::H2(H2ReadState::new(resp))))
}

struct Usage {
    client: Arc<XmuxClient>,
    _active: Active,
}

impl Usage {
    fn new(c: Arc<XmuxClient>) -> Self {
        c.open_usage.fetch_add(1, Ordering::AcqRel);
        let _active = Active::new(&c.streams);
        Self { client: c, _active }
    }
}

struct Usages {
    up: Usage,
    _down: Option<Usage>,
}

impl Drop for Usage {
    fn drop(&mut self) {
        self.client.open_usage.fetch_sub(1, Ordering::AcqRel);
    }
}

impl XhttpConfig {
    pub(crate) fn new(
        host: String,
        path: String,
        mode: String,
        opts: XhttpBase,
        alpn: Option<&[String]>,
    ) -> Self {
        let url = XhttpUrl::new(alpn.is_some(), &host, &opts);
        let xmux = Arc::new(Xmux::new(opts.xmux.clone().unwrap_or_default()));
        Self {
            host,
            path,
            mode,
            opts: Arc::new(opts),
            url,
            xmux,
            download: None,
            version: HttpVersion::decide(alpn),
        }
    }
}

pub(crate) async fn connect_xhttp(
    dial: XhttpDialer,
    dial2: Option<XhttpDialer>,
    cfg: &XhttpConfig,
    is_reality: bool,
) -> Result<ProxyStream> {
    let mode = resolve_mode(&cfg.mode, is_reality, cfg.download.is_some());
    let client = cfg.xmux.get();
    let usage = Usage::new(Arc::clone(&client));
    let split = cfg
        .download
        .as_ref()
        .zip(dial2)
        .filter(|_| mode != "stream-one");
    let split_on = split.is_some();
    let (down_cfg, down_client, down_dial, usage2) = match split {
        Some((d, dial2)) => {
            let c2 = d.cfg.xmux.get();
            let u2 = Usage::new(Arc::clone(&c2));
            (&d.cfg, c2, dial2, Some(u2))
        }
        None => (cfg, Arc::clone(&client), Arc::clone(&dial), None),
    };
    let usages = Usages {
        up: usage,
        _down: usage2,
    };
    if cfg.version == HttpVersion::H3 || down_cfg.version == HttpVersion::H3 {
        anyhow::bail!("XHTTP over HTTP/3 is not supported");
    }
    let res = async {
        if mode == "stream-one" {
            client.left_requests.fetch_sub(1, Ordering::AcqRel);
            let (send, read) = open_stream(&client, &dial, cfg, "", true).await?;
            return Ok(Box::new(XhttpStream {
                send,
                read,
                resp_task: None,
                _usage: usages,
            }) as ProxyStream);
        }
        let sid = session_id(&cfg.opts);
        down_client.left_requests.fetch_sub(1, Ordering::AcqRel);
        let down = open_down(&down_client, &down_dial, down_cfg, &sid).await?;
        if mode == "stream-up" {
            client.left_requests.fetch_sub(1, Ordering::AcqRel);
            let (send, mut resp) = open_stream(&client, &dial, cfg, &sid, false).await?;
            let resp_task = tokio::spawn(async move {
                let mut b = [0u8; 512];
                loop {
                    let mut rb = ReadBuf::new(&mut b);
                    match std::future::poll_fn(|cx| resp.poll_read(cx, &mut rb)).await {
                        Ok(()) if !rb.filled().is_empty() => {}
                        _ => break,
                    }
                }
            });
            Ok(Box::new(XhttpStream {
                send,
                read: down,
                resp_task: Some(resp_task),
                _usage: usages,
            }) as ProxyStream)
        } else {
            connect_packet_up(down, cfg, usages, dial, sid).await
        }
    }
    .await;
    if res.is_err() && !split_on {
        client.broken.store(true, Ordering::Release);
    }
    res
}

fn resolve_mode(mode: &str, reality: bool, download: bool) -> &str {
    match mode {
        "auto" | "" if !reality => "packet-up",
        "auto" | "" if download => "stream-up",
        "auto" | "" => "stream-one",
        m => m,
    }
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
    down: DownRead,
    cfg: &XhttpConfig,
    usage: Usages,
    dial: XhttpDialer,
    sid: String,
) -> Result<ProxyStream> {
    let h1 = cfg.version == HttpVersion::H1;

    let (tx, mut rx) = tokio::sync::mpsc::channel::<Bytes>(XHTTP_PACKET_UP_CHAN_CAP);
    let opts = Arc::clone(&cfg.opts);
    let url = cfg.url.clone();
    let xmux = Arc::clone(&cfg.xmux);
    let mut cur = Arc::clone(&usage.up.client);
    let sem = Arc::new(Semaphore::new(MAX_INFLIGHT_XHTTP_POSTS));
    let failed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let failed_up = Arc::clone(&failed);

    let uploader = tokio::spawn(async move {
        let mut seq: u64 = 0;
        let mut tasks: tokio::task::JoinSet<bool> = tokio::task::JoinSet::new();
        let mut errored = false;
        let mut pending: Option<Bytes> = None;
        let max_upload = {
            let raw = rand_between(max_each_post(&opts)).max(1) as usize;
            #[cfg(not(target_pointer_width = "64"))]
            {
                raw.min(XHTTP_32BIT_MAX_POST_BYTES)
            }
            #[cfg(target_pointer_width = "64")]
            {
                raw
            }
        };
        let interval = post_interval(&opts);
        let mut last_write: Option<tokio::time::Instant> = None;
        loop {
            let chunk = match pending.take() {
                Some(p) => p,
                None => match rx.recv().await {
                    Some(c) => c,
                    None => break,
                },
            };
            if interval.from > 0
                && let Some(last) = last_write
            {
                let wait = std::time::Duration::from_millis(rand_between(interval) as u64);
                tokio::time::sleep_until(last + wait).await;
            }
            last_write = Some(tokio::time::Instant::now());
            if !cur.take_request() {
                cur = xmux.get();
                let _ = cur.take_request();
            }
            let h2 = if h1 {
                None
            } else {
                let Ok(h2) = cur.h2(&dial).await else {
                    errored = true;
                    break;
                };
                Some(h2)
            };
            let peer = match &h2 {
                Some((_, limit))
                    if matches!(opts.uplink_data_placement.as_str(), "header" | "cookie") =>
                {
                    usize::try_from(limit.get(std::time::Duration::from_secs(5)).await)
                        .unwrap_or(usize::MAX)
                }
                _ => 0,
            };
            let own = if opts.server_max_header_bytes > 0 {
                usize::try_from(opts.server_max_header_bytes).unwrap_or(usize::MAX)
            } else {
                8192
            };
            let budget = if peer == 0 { own } else { own.min(peer) };
            let Ok(cap) = packet_cap(&opts, &url, &sid, &seq.to_string(), budget) else {
                errored = true;
                break;
            };
            let cap = cap.min(max_upload);
            let chunk = if chunk.len() < cap && !rx.is_empty() {
                let mut buf = BytesMut::from(&chunk[..]);
                while buf.len() < cap {
                    match rx.try_recv() {
                        Ok(c) => buf.extend_from_slice(&c),
                        Err(_) => break,
                    }
                }
                buf.freeze()
            } else {
                chunk
            };
            let chunk = if chunk.len() > cap {
                let mut head = chunk;
                pending = Some(head.split_off(cap));
                head
            } else {
                chunk
            };
            if failed_up.load(std::sync::atomic::Ordering::Acquire) {
                errored = true;
                break;
            }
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
            let Some((h2_send, _)) = h2 else {
                let Ok((req, body)) = packet_request(&opts, &url, &sid, &seq.to_string(), chunk)
                else {
                    errored = true;
                    break;
                };
                seq += 1;
                let len = body.as_ref().map_or(0, Bytes::len);
                let mut wire = encode_head(&req, Some(Framing::Length(len)), false);
                if let Some(b) = body {
                    wire.extend_from_slice(&b);
                }
                let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
                    errored = true;
                    break;
                };
                let post_client = Arc::clone(&cur);
                let active = Active::new(&cur.streams);
                let dial = Arc::clone(&dial);
                let failed_task = Arc::clone(&failed_up);
                tasks.spawn(async move {
                    let _p = permit;
                    let _a = active;
                    let ok = post_client.post_h1(&dial, wire).await.is_ok();
                    if !ok {
                        failed_task.store(true, std::sync::atomic::Ordering::Release);
                    }
                    ok
                });
                continue;
            };
            let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
                errored = true;
                break;
            };
            let Ok(Ok(mut r)) =
                tokio::time::timeout(std::time::Duration::from_secs(30), h2_send.clone().ready())
                    .await
            else {
                cur.broken.store(true, Ordering::Release);
                errored = true;
                break;
            };
            let Ok((req, body)) = packet_request(&opts, &url, &sid, &seq.to_string(), chunk) else {
                errored = true;
                break;
            };
            seq += 1;
            let Ok((resp_f, mut body_tx)) = r.send_request(req, body.is_none()) else {
                cur.broken.store(true, Ordering::Release);
                errored = true;
                break;
            };
            if let Some(body) = body
                && !matches!(
                    tokio::time::timeout(
                        XHTTP_POST_IO_TIMEOUT,
                        send_all_h2_body(&mut body_tx, body),
                    )
                    .await,
                    Ok(Ok(()))
                )
            {
                cur.broken.store(true, Ordering::Release);
                errored = true;
                break;
            }
            let failed_task = Arc::clone(&failed_up);
            let post_client = Arc::clone(&cur);
            let active = Active::new(&cur.streams);
            tasks.spawn(async move {
                let _p = permit;
                let _a = active;
                let drained = tokio::time::timeout(XHTTP_POST_IO_TIMEOUT, async {
                    match resp_f.await {
                        Ok(resp) if resp.status().is_success() => {
                            let mut body = resp.into_body();
                            let mut total = 0usize;
                            while let Some(item) = body.data().await {
                                match item {
                                    Ok(d) => {
                                        total = total.saturating_add(d.len());
                                        if total > MAX_H2_POST_RESP_BYTES {
                                            return Err(true);
                                        }
                                        let _ = body.flow_control().release_capacity(d.len());
                                    }
                                    Err(_) => return Err(false),
                                }
                            }
                            Ok(())
                        }
                        Ok(_) => Err(false),
                        Err(_) => Err(true),
                    }
                })
                .await;
                match drained {
                    Ok(Ok(())) => true,
                    Ok(Err(mark_broken)) => {
                        if mark_broken {
                            post_client.broken.store(true, Ordering::Release);
                        }
                        failed_task.store(true, std::sync::atomic::Ordering::Release);
                        false
                    }
                    Err(_) => {
                        post_client.broken.store(true, Ordering::Release);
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
        read: down,
        _usage: usage,
    }) as ProxyStream)
}

#[derive(Debug, Default)]
struct PeerLimit {
    value: AtomicU32,
    known: tokio::sync::Notify,
}

impl PeerLimit {
    fn set(&self, v: u32) {
        self.value.store(v, Ordering::Release);
        self.known.notify_waiters();
    }

    async fn get(&self, wait: std::time::Duration) -> u32 {
        let known = self.known.notified();
        tokio::pin!(known);
        known.as_mut().enable();
        let v = self.value.load(Ordering::Acquire);
        if v != 0 {
            return v;
        }
        let _ = tokio::time::timeout(wait, known).await;
        self.value.load(Ordering::Acquire)
    }
}

struct SettingsSniff {
    inner: ProxyStream,
    head: Vec<u8>,
    done: bool,
    out: Arc<PeerLimit>,
    reads: Arc<AtomicU32>,
}

fn peer_max_header_list(head: &[u8]) -> Option<Option<u32>> {
    let hdr = head.get(..9)?;
    let len = u32::from_be_bytes([0, hdr[0], hdr[1], hdr[2]]) as usize;
    if hdr[3] != 4 {
        return Some(None);
    }
    let end = 9usize.checked_add(len)?;
    let payload = head.get(9..end)?;
    Some(
        payload
            .as_chunks::<6>()
            .0
            .iter()
            .find(|e| u16::from_be_bytes([e[0], e[1]]) == 6)
            .map(|e| u32::from_be_bytes([e[2], e[3], e[4], e[5]])),
    )
}

impl AsyncRead for SettingsSniff {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if buf.filled().len() > before {
            self.reads.fetch_add(1, Ordering::AcqRel);
        }
        if !self.done {
            let me = &mut *self;
            me.head.extend_from_slice(&buf.filled()[before..]);
            let found = peer_max_header_list(&me.head);
            let eof = matches!(res, Poll::Ready(Ok(()))) && buf.filled().len() == before;
            let failed = matches!(res, Poll::Ready(Err(_)));
            if found.is_some() || me.head.len() > 4096 || eof || failed {
                me.out.set(found.flatten().unwrap_or(u32::MAX));
                me.done = true;
                me.head = Vec::new();
            }
        }
        res
    }
}

impl AsyncWrite for SettingsSniff {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct XhttpStream {
    send: UpWrite,
    read: DownRead,
    resp_task: Option<tokio::task::JoinHandle<()>>,
    _usage: Usages,
}

impl Drop for XhttpStream {
    fn drop(&mut self) {
        if let Some(t) = self.resp_task.take() {
            t.abort();
        }
    }
}

impl AsyncRead for XhttpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.as_mut().get_mut().read.poll_read(cx, buf)
    }
}

impl AsyncWrite for XhttpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let send = match &mut this.send {
            UpWrite::H1(w) => return Pin::new(w).poll_write(cx, buf),
            UpWrite::H2(s) => s,
        };
        let chunk_len = buf.len().min(XHTTP_H2_MAX_FRAME_SIZE as usize);
        loop {
            send.reserve_capacity(chunk_len);
            match send.poll_capacity(cx) {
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
                    send.send_data(Bytes::copy_from_slice(&buf[..n]), false)
                        .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
                    return Poll::Ready(Ok(n));
                }
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().send {
            UpWrite::H1(w) => Pin::new(w).poll_flush(cx),
            UpWrite::H2(_) => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().send {
            UpWrite::H1(w) => Pin::new(w).poll_shutdown(cx),
            UpWrite::H2(s) => {
                let _ = s.send_data(Bytes::new(), true);
                Poll::Ready(Ok(()))
            }
        }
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
    read: DownRead,
    _usage: Usages,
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

    fn once(s: ProxyStream) -> XhttpDialer {
        let slot = Arc::new(std::sync::Mutex::new(Some(s)));
        Arc::new(move || {
            let s = slot.lock().unwrap().take();
            Box::pin(async move { s.ok_or_else(|| anyhow::anyhow!("dialed twice")) })
        })
    }

    #[tokio::test]
    async fn settings_sniff_waits_through_partial_and_pending_reads() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (cli, mut srv) = tokio::io::duplex(1024);
        let limit = Arc::new(PeerLimit::default());
        let mut sniff = SettingsSniff {
            inner: Box::new(cli),
            head: Vec::new(),
            done: false,
            out: Arc::clone(&limit),
            reads: Arc::new(AtomicU32::new(0)),
        };
        let reader = tokio::spawn(async move {
            let mut b = [0u8; 64];
            let mut n = 0;
            while n < 21 {
                n += sniff.read(&mut b).await.unwrap();
            }
        });
        let frame = [
            0, 0, 12, 4, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 100, 0, 6, 0, 0, 0x11, 0x40,
        ];
        srv.write_all(&frame[..5]).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        assert_eq!(limit.get(std::time::Duration::from_millis(1)).await, 0);
        srv.write_all(&frame[5..]).await.unwrap();
        reader.await.unwrap();
        assert_eq!(limit.get(std::time::Duration::from_millis(1)).await, 0x1140);
    }

    #[tokio::test]
    async fn peer_limit_waits_for_the_server_settings() {
        let l = Arc::new(PeerLimit::default());
        let short = std::time::Duration::from_millis(20);
        assert_eq!(l.get(short).await, 0);
        let l2 = Arc::clone(&l);
        let waiter = tokio::spawn(async move { l2.get(std::time::Duration::from_secs(5)).await });
        tokio::time::sleep(short).await;
        l.set(4416);
        assert_eq!(waiter.await.unwrap(), 4416);
        assert_eq!(l.get(short).await, 4416);
    }

    #[test]
    fn peer_max_header_list_is_read_from_the_first_settings_frame() {
        let frame = [
            0, 0, 12, 4, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 100, 0, 6, 0, 0, 0x11, 0x40,
        ];
        assert_eq!(peer_max_header_list(&frame), Some(Some(0x1140)));
        assert_eq!(peer_max_header_list(&frame[..15]), None);
        assert_eq!(
            peer_max_header_list(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 100]),
            Some(None)
        );
        assert_eq!(
            peer_max_header_list(&[0, 0, 0, 1, 0, 0, 0, 0, 1]),
            Some(None)
        );
    }

    fn r(n: i32) -> XrayRange {
        XrayRange { from: n, to: n }
    }

    fn distinct(cs: &[Arc<XmuxClient>]) -> usize {
        let mut v: Vec<*const XmuxClient> = cs.iter().map(Arc::as_ptr).collect();
        v.sort();
        v.dedup();
        v.len()
    }

    #[test]
    fn xmux_opens_max_connections_clients_then_reuses_them() {
        let m = Xmux::new(XhttpXmux {
            max_connections: r(3),
            ..Default::default()
        });
        let first: Vec<_> = (0..3).map(|_| m.get()).collect();
        assert_eq!(distinct(&first), 3);
        let more: Vec<_> = (0..20).map(|_| m.get()).collect();
        let mut all = first.clone();
        all.extend(more);
        assert_eq!(distinct(&all), 3);
    }

    #[test]
    fn xmux_concurrency_counts_open_streams() {
        let m = Xmux::new(XhttpXmux {
            max_concurrency: r(2),
            ..Default::default()
        });
        let a = m.get();
        let u1 = Usage::new(Arc::clone(&a));
        assert!(Arc::ptr_eq(&m.get(), &a));
        let u2 = Usage::new(Arc::clone(&a));
        let b = m.get();
        assert!(!Arc::ptr_eq(&b, &a));
        drop((u1, u2));
        assert_eq!(a.open_usage.load(Ordering::Acquire), 0);
    }

    #[test]
    fn xmux_retires_clients_by_reuse_requests_age_and_breakage() {
        let m = Xmux::new(XhttpXmux {
            max_concurrency: r(100),
            c_max_reuse_times: r(2),
            ..Default::default()
        });
        let a = m.get();
        assert!(Arc::ptr_eq(&m.get(), &a));
        assert!(!Arc::ptr_eq(&m.get(), &a));

        let m = Xmux::new(XhttpXmux {
            max_concurrency: r(100),
            h_max_request_times: r(2),
            ..Default::default()
        });
        let a = m.get();
        assert!(a.take_request());
        assert!(a.take_request());
        assert!(!a.take_request());
        assert!(!Arc::ptr_eq(&m.get(), &a));

        let m = Xmux::new(XhttpXmux {
            max_concurrency: r(100),
            ..Default::default()
        });
        let a = m.get();
        assert_eq!(a.left_requests.load(Ordering::Acquire), i32::MAX);
        assert!(a.unreusable_at.is_none());
        a.broken.store(true, Ordering::Release);
        assert!(!a.take_request());
        assert!(!Arc::ptr_eq(&m.get(), &a));

        let m = Xmux::new(XhttpXmux {
            max_concurrency: r(100),
            h_max_reusable_secs: r(1800),
            ..Default::default()
        });
        let at = m.get().unreusable_at.unwrap();
        let left = at - std::time::Instant::now();
        assert!(
            left > std::time::Duration::from_secs(1799)
                && left <= std::time::Duration::from_secs(1800)
        );
    }

    #[tokio::test]
    async fn stream_one_dials_reuse_one_pooled_connection() {
        use tokio::io::AsyncReadExt;
        let (cli_io, srv_io) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let mut srv = h2::server::handshake(srv_io).await.unwrap();
            while let Some(Ok((_req, mut respond))) = srv.accept().await {
                let resp = http::Response::builder().status(200).body(()).unwrap();
                let mut send = respond.send_response(resp, false).unwrap();
                send.send_data(Bytes::from_static(b"ok"), true).unwrap();
            }
        });
        let mut t = awgm_proto::config::TransportConfig {
            transport_type: "xhttp".into(),
            mode: Some("stream-one".into()),
            ..Default::default()
        };
        t.rest
            .insert("xmux".into(), serde_json::json!({"max_connections": 1}));
        let cfg = XhttpConfig::new(
            "h".into(),
            "/x".into(),
            "stream-one".into(),
            awgm_proto::xhttp::XhttpOptions::from_transport(&t)
                .unwrap()
                .base,
            Some(&[]),
        );
        let dial = once(Box::new(cli_io));
        for _ in 0..3 {
            let mut s = connect_xhttp(Arc::clone(&dial), None, &cfg, false)
                .await
                .unwrap();
            let mut b = [0u8; 2];
            s.read_exact(&mut b).await.unwrap();
            assert_eq!(&b, b"ok");
        }
    }

    struct Kept {
        _send: SendRequest<Bytes>,
        reads: Arc<AtomicU32>,
        streams: Arc<AtomicI32>,
        broken: Arc<AtomicBool>,
        conn_handle: tokio::task::AbortHandle,
    }

    async fn kept(keep_alive: i64) -> Kept {
        let (cli, srv) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let mut s = h2::server::handshake(srv).await.unwrap();
            while let Some(Ok(_)) = s.accept().await {}
        });
        let reads = Arc::new(AtomicU32::new(0));
        let sniff = SettingsSniff {
            inner: Box::new(cli),
            head: Vec::new(),
            done: false,
            out: Arc::new(PeerLimit::default()),
            reads: Arc::clone(&reads),
        };
        let (send, mut conn) = h2::client::handshake(sniff).await.unwrap();
        let ping = conn.ping_pong().unwrap();
        let broken = Arc::new(AtomicBool::new(false));
        let b = Arc::clone(&broken);
        let task = tokio::spawn(async move {
            let _ = conn.await;
            b.store(true, Ordering::Release);
        });
        let conn_handle = task.abort_handle();
        let streams = Arc::new(AtomicI32::new(0));
        tokio::spawn(keep_conn(
            ping,
            Arc::clone(&reads),
            Arc::clone(&streams),
            Arc::clone(&broken),
            keep_alive,
            task.abort_handle(),
        ));
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        Kept {
            _send: send,
            reads,
            streams,
            broken,
            conn_handle,
        }
    }

    async fn pongs_in(k: &Kept, secs: u64) -> u32 {
        let r0 = k.reads.load(Ordering::Acquire);
        tokio::time::sleep(std::time::Duration::from_secs(secs)).await;
        k.reads.load(Ordering::Acquire) - r0
    }

    #[tokio::test(start_paused = true)]
    async fn keep_alive_pings_a_quiet_connection_each_period() {
        let k = kept(2).await;
        k.streams.store(1, Ordering::Release);
        let n = pongs_in(&k, 10).await;
        assert!((4..=5).contains(&n), "{n}");
        let k = kept(-1).await;
        k.streams.store(1, Ordering::Release);
        assert_eq!(pongs_in(&k, 100).await, 0);
        let k = kept(0).await;
        k.streams.store(1, Ordering::Release);
        assert_eq!(pongs_in(&k, 44).await, 0);
        assert_eq!(pongs_in(&k, 2).await, 1);
        assert!(!k.broken.load(Ordering::Acquire));
    }

    #[tokio::test(start_paused = true)]
    async fn a_connection_without_streams_closes_after_300_s() {
        let k = kept(-1).await;
        tokio::time::sleep(std::time::Duration::from_secs(299)).await;
        assert!(!k.broken.load(Ordering::Acquire));
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        assert!(k.broken.load(Ordering::Acquire));
        let k = kept(-1).await;
        k.streams.store(1, Ordering::Release);
        tokio::time::sleep(std::time::Duration::from_secs(400)).await;
        assert!(!k.broken.load(Ordering::Acquire));
    }

    #[test]
    fn http_version_follows_tls_and_the_first_alpn() {
        let v = |a: Option<&[&str]>| {
            let a: Option<Vec<String>> = a.map(|a| a.iter().map(|s| s.to_string()).collect());
            HttpVersion::decide(a.as_deref())
        };
        assert_eq!(v(None), HttpVersion::H1);
        assert_eq!(v(Some(&[])), HttpVersion::H2);
        assert_eq!(v(Some(&["h2", "http/1.1"])), HttpVersion::H2);
        assert_eq!(v(Some(&["http/1.1", "h2"])), HttpVersion::H1);
        assert_eq!(v(Some(&["h3"])), HttpVersion::H3);
        assert_eq!(
            xcfg(serde_json::json!({"type": "xhttp"})).version,
            HttpVersion::H1
        );
    }

    fn dialer() -> (
        XhttpDialer,
        tokio::sync::mpsc::UnboundedReceiver<tokio::io::DuplexStream>,
    ) {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let d: XhttpDialer = Arc::new(move || {
            let (c, s) = tokio::io::duplex(64 * 1024);
            let _ = tx.send(s);
            Box::pin(async move { Ok(Box::new(c) as ProxyStream) })
        });
        (d, rx)
    }

    async fn head_of<R: tokio::io::AsyncBufRead + Unpin>(r: &mut R) -> String {
        use tokio::io::AsyncBufReadExt;
        let mut head = String::new();
        loop {
            let mut line = String::new();
            assert!(r.read_line(&mut line).await.unwrap() > 0, "{head}");
            head.push_str(&line);
            if line == "\r\n" {
                return head;
            }
        }
    }

    #[tokio::test]
    async fn h1_stream_one_posts_chunks_and_reads_the_chunked_response() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let cfg = xcfg(
            serde_json::json!({"type": "xhttp", "mode": "stream-one", "host": "h.test", "path": "/x", "headers": {"User-Agent": "golang"}}),
        );
        let (dial, mut conns) = dialer();
        let mut s = connect_xhttp(dial, None, &cfg, false).await.unwrap();
        s.write_all(b"ping").await.unwrap();
        s.flush().await.unwrap();
        let mut srv = tokio::io::BufReader::new(conns.recv().await.unwrap());
        let head = head_of(&mut srv).await;
        assert!(
            head.starts_with(
                "POST /x/ HTTP/1.1\r\nHost: h.test\r\nUser-Agent: Go-http-client/1.1\r\nTransfer-Encoding: chunked\r\n"
            ),
            "{head}"
        );
        assert!(head.ends_with("Connection: close\r\n\r\n"), "{head}");
        assert!(!head.contains("Accept-Encoding: gzip"), "{head}");
        let mut b = [0u8; 9];
        srv.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"4\r\nping\r\n");
        srv.get_mut()
            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\npong\r\n")
            .await
            .unwrap();
        let mut b = [0u8; 4];
        s.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"pong");
        s.shutdown().await.unwrap();
        let mut b = [0u8; 5];
        srv.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"0\r\n\r\n");
        assert!(conns.try_recv().is_err());
    }

    #[tokio::test]
    async fn h1_packet_up_reads_the_last_response_before_reusing_a_post_connection() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let cfg = xcfg(
            serde_json::json!({"type": "xhttp", "mode": "packet-up", "path": "/x", "headers": {"User-Agent": "golang"}}),
        );
        let (dial, mut conns) = dialer();
        let mut s = connect_xhttp(dial, None, &cfg, false).await.unwrap();
        let mut down = tokio::io::BufReader::new(conns.recv().await.unwrap());
        let get = head_of(&mut down).await;
        assert!(get.starts_with("GET /x/"), "{get}");
        let sid = get[7..].split(' ').next().unwrap().to_string();
        assert!(get.contains("Connection: close\r\n"), "{get}");
        down.get_mut()
            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ndown\r\n")
            .await
            .unwrap();
        let mut b = [0u8; 4];
        s.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"down");

        s.write_all(b"a").await.unwrap();
        s.flush().await.unwrap();
        let mut up = tokio::io::BufReader::new(conns.recv().await.unwrap());
        let first = head_of(&mut up).await;
        assert!(
            first.starts_with(&format!(
                "POST /x/{sid}/0 HTTP/1.1\r\nHost: main.test\r\nUser-Agent: Go-http-client/1.1\r\nContent-Length: 1\r\nReferer: "
            )),
            "{first}"
        );
        assert!(!first.contains("Connection:"), "{first}");
        let mut b = [0u8; 1];
        up.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"a");
        // Complete POST #0 response so the keep-alive socket returns to the pool
        // before POST #1 is written; POST #1 must reuse it without a second dial.
        up.get_mut()
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;

        s.write_all(b"b").await.unwrap();
        s.flush().await.unwrap();
        let second = head_of(&mut up).await;
        assert!(
            second.starts_with(&format!("POST /x/{sid}/1 HTTP/1.1\r\n")),
            "{second}"
        );
        up.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"b");
        up.get_mut()
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        assert!(conns.try_recv().is_err());
    }

    #[test]
    fn auto_mode_resolves_like_the_reference() {
        assert_eq!(resolve_mode("auto", false, true), "packet-up");
        assert_eq!(resolve_mode("auto", true, false), "stream-one");
        assert_eq!(resolve_mode("auto", true, true), "stream-up");
        assert_eq!(resolve_mode("", true, false), "stream-one");
        assert_eq!(resolve_mode("stream-up", false, false), "stream-up");
        assert_eq!(resolve_mode("packet-up", true, false), "packet-up");
    }

    #[tokio::test]
    async fn stream_up_downloads_on_a_get_and_uploads_on_one_post_of_the_same_session() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (cli_io, srv_io) = tokio::io::duplex(64 * 1024);
        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let mut srv = h2::server::handshake(srv_io).await.unwrap();
            let mut seen = Vec::new();
            let mut _down = None;
            let mut seen_tx = Some(seen_tx);
            while let Some(Ok((req, mut respond))) = srv.accept().await {
                let line = (req.method().clone(), req.uri().path().to_string());
                if req.method() == http::Method::GET {
                    seen.push((line, Vec::new()));
                    let resp = http::Response::builder().status(200).body(()).unwrap();
                    let mut s = respond.send_response(resp, false).unwrap();
                    s.send_data(Bytes::from_static(b"down"), false).unwrap();
                    _down = Some(s);
                    continue;
                }
                let mut seen = std::mem::take(&mut seen);
                let seen_tx = seen_tx.take().unwrap();
                tokio::spawn(async move {
                    let mut body = req.into_body();
                    let mut got = Vec::new();
                    while got.len() < 2 {
                        let d = body.data().await.unwrap().unwrap();
                        let _ = body.flow_control().release_capacity(d.len());
                        got.extend_from_slice(&d);
                    }
                    seen.push((line, got));
                    let _ = seen_tx.send(seen);
                    let resp = http::Response::builder().status(200).body(()).unwrap();
                    let _keep = respond.send_response(resp, false).unwrap();
                    std::future::pending::<()>().await;
                });
            }
        });
        let mut t = awgm_proto::config::TransportConfig {
            transport_type: "xhttp".into(),
            mode: Some("stream-up".into()),
            ..Default::default()
        };
        t.path = Some("/x".into());
        let cfg = XhttpConfig::new(
            "h".into(),
            "/x".into(),
            "stream-up".into(),
            awgm_proto::xhttp::XhttpOptions::from_transport(&t)
                .unwrap()
                .base,
            Some(&[]),
        );
        let mut s = connect_xhttp(once(Box::new(cli_io)), None, &cfg, false)
            .await
            .unwrap();
        s.write_all(b"up").await.unwrap();
        let mut b = [0u8; 4];
        s.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"down");
        let seen = tokio::time::timeout(std::time::Duration::from_secs(5), seen_rx)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(seen.len(), 2);
        let ((m0, p0), _) = &seen[0];
        let ((m1, p1), up) = &seen[1];
        assert_eq!(m0, http::Method::GET);
        assert_eq!(m1, http::Method::POST);
        assert!(p0.starts_with("/x/") && p0.len() > 3, "{p0}");
        assert_eq!(p0, p1);
        assert_eq!(up, b"up");
    }

    fn xcfg(t: serde_json::Value) -> XhttpConfig {
        let t: awgm_proto::config::TransportConfig = serde_json::from_value(t).unwrap();
        match crate::transport::StreamTransport::from_config(Some(&t), None, "main.test").unwrap() {
            crate::transport::StreamTransport::Xhttp(c) => c,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn download_takes_host_from_its_options_then_sni_then_server() {
        let d = |dl: serde_json::Value| {
            let c = xcfg(serde_json::json!({"type": "xhttp", "mode": "packet-up", "download": dl}));
            let d = c.download.clone().unwrap();
            (d.cfg.url.clone(), d.server.clone())
        };
        let (u, srv) = d(
            serde_json::json!({"server": "dl.test", "server_port": 8443, "host": "cdn.test", "path": "/d", "tls": {"enabled": true, "server_name": "sni.test"}}),
        );
        assert_eq!(
            stream_request(&XhttpBase::default(), &u, "", false)
                .unwrap()
                .uri()
                .to_string(),
            "https://cdn.test/d/"
        );
        assert_eq!(
            srv,
            Some(awgm_proto::TargetAddr::from_host_port("dl.test", 8443))
        );
        let (u, _) = d(
            serde_json::json!({"server": "dl.test", "server_port": 8443, "tls": {"enabled": true, "server_name": "sni.test"}}),
        );
        assert_eq!(u.host, "sni.test");
        assert_eq!(u.path, "/");
        let (u, _) = d(serde_json::json!({"server": "dl.test", "server_port": 80}));
        assert_eq!((u.scheme, u.host.as_str()), ("http", "dl.test"));
        let (_, srv) = d(serde_json::json!({"path": "/d"}));
        assert_eq!(srv, None);
    }

    #[tokio::test]
    async fn packet_up_with_download_gets_from_the_download_server_and_posts_to_the_main_one() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        fn serve(
            io: tokio::io::DuplexStream,
            tx: tokio::sync::mpsc::UnboundedSender<(http::Method, String, Vec<u8>)>,
        ) {
            tokio::spawn(async move {
                let mut srv = h2::server::handshake(io).await.unwrap();
                while let Some(Ok((req, mut respond))) = srv.accept().await {
                    let tx = tx.clone();
                    tokio::spawn(async move {
                        let (m, path) = (req.method().clone(), req.uri().path().to_string());
                        let resp = http::Response::builder().status(200).body(()).unwrap();
                        if m == http::Method::GET {
                            let mut s = respond.send_response(resp, false).unwrap();
                            s.send_data(Bytes::from_static(b"down"), false).unwrap();
                            let _ = tx.send((m, path, Vec::new()));
                            std::future::pending::<()>().await;
                        } else {
                            let mut body = req.into_body();
                            let mut got = Vec::new();
                            while let Some(Ok(d)) = body.data().await {
                                let _ = body.flow_control().release_capacity(d.len());
                                got.extend_from_slice(&d);
                            }
                            respond.send_response(resp, true).unwrap();
                            let _ = tx.send((m, path, got));
                        }
                    });
                }
            });
        }
        let (main_tx, mut main_rx) = tokio::sync::mpsc::unbounded_channel();
        let (dl_tx, mut dl_rx) = tokio::sync::mpsc::unbounded_channel();
        let (c1, s1) = tokio::io::duplex(64 * 1024);
        let (c2, s2) = tokio::io::duplex(64 * 1024);
        serve(s1, main_tx);
        serve(s2, dl_tx);
        let mut cfg = xcfg(
            serde_json::json!({"type": "xhttp", "mode": "packet-up", "path": "/up",
            "download": {"server": "dl.test", "server_port": 443, "path": "/dl", "tls": {"enabled": true}}}),
        );
        cfg.version = HttpVersion::H2;
        let mut s = connect_xhttp(once(Box::new(c1)), Some(once(Box::new(c2))), &cfg, false)
            .await
            .unwrap();
        s.write_all(b"hello").await.unwrap();
        s.flush().await.unwrap();
        let mut b = [0u8; 4];
        s.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"down");
        let wait = std::time::Duration::from_secs(5);
        let (m, dpath, _) = tokio::time::timeout(wait, dl_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(m, http::Method::GET);
        let (m, upath, body) = tokio::time::timeout(wait, main_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(m, http::Method::POST);
        assert_eq!(body, b"hello");
        let sid = dpath.strip_prefix("/dl/").unwrap();
        assert!(!sid.is_empty());
        assert_eq!(upath, format!("/up/{sid}/0"));
        assert!(dl_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn packet_up_coalesces_writes_buffered_during_the_post_interval() {
        use tokio::io::AsyncWriteExt;
        let (cli_io, srv_io) = tokio::io::duplex(256 * 1024);
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let (post_tx, mut post_rx) = tokio::sync::mpsc::unbounded_channel::<(u64, Vec<u8>)>();
        tokio::spawn(async move {
            let mut srv = h2::server::handshake(srv_io).await.unwrap();
            let mut _down = None;
            while let Some(Ok((req, mut respond))) = srv.accept().await {
                if req.method() == http::Method::GET {
                    let resp = http::Response::builder().status(200).body(()).unwrap();
                    _down = Some(respond.send_response(resp, false).unwrap());
                    continue;
                }
                let seq: u64 = req
                    .uri()
                    .path()
                    .rsplit('/')
                    .next()
                    .unwrap()
                    .parse()
                    .unwrap();
                let post_tx = post_tx.clone();
                tokio::spawn(async move {
                    let mut body = req.into_body();
                    let mut got = Vec::new();
                    while let Some(d) = body.data().await {
                        let d = d.unwrap();
                        let _ = body.flow_control().release_capacity(d.len());
                        got.extend_from_slice(&d);
                    }
                    respond
                        .send_response(
                            http::Response::builder().status(200).body(()).unwrap(),
                            true,
                        )
                        .unwrap();
                    let _ = post_tx.send((seq, got));
                });
            }
        });
        tokio::spawn(async move {
            let mut posts = std::collections::BTreeMap::new();
            while let Some((seq, got)) = post_rx.recv().await {
                posts.insert(seq, got);
                if posts.values().map(Vec::len).sum::<usize>() == 100 {
                    let _ = done_tx.send(posts.into_values().collect::<Vec<_>>());
                    break;
                }
            }
        });
        let cfg = XhttpConfig::new(
            "h".into(),
            "/x".into(),
            "packet-up".into(),
            awgm_proto::xhttp::XhttpOptions::from_transport(&awgm_proto::config::TransportConfig {
                transport_type: "xhttp".into(),
                mode: Some("packet-up".into()),
                ..Default::default()
            })
            .unwrap()
            .base,
            Some(&[]),
        );
        let mut s = connect_xhttp(once(Box::new(cli_io)), None, &cfg, false)
            .await
            .unwrap();
        for i in 0..10u8 {
            if i == 5 {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            s.write_all(&[i; 10]).await.unwrap();
            s.flush().await.unwrap();
        }
        let posts = tokio::time::timeout(std::time::Duration::from_secs(5), done_rx)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            posts.len(),
            2,
            "{:?}",
            posts.iter().map(Vec::len).collect::<Vec<_>>()
        );
        let all: Vec<u8> = posts.concat();
        assert_eq!(all, (0..10u8).flat_map(|i| [i; 10]).collect::<Vec<_>>());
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

        let cfg = XhttpConfig::new(
            "xhttp.example.com".to_string(),
            "/x".to_string(),
            "stream-one".to_string(),
            awgm_proto::xhttp::XhttpOptions::from_transport(&awgm_proto::config::TransportConfig {
                transport_type: "xhttp".into(),
                path: Some("/x".into()),
                ..Default::default()
            })
            .unwrap()
            .base,
            Some(&[]),
        );
        let mut s = connect_xhttp(once(Box::new(obs1)), None, &cfg, true)
            .await
            .unwrap();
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
        drop(cfg);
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
        let get_req = http::Request::builder()
            .method(http::Method::GET)
            .uri("https://example.com/sid")
            .body(())
            .unwrap();
        let (resp_fut, _) = h2_cli.send_request(get_req, true).unwrap();

        let mut pu = H2PacketUp {
            tx: Some(tx),
            reserve_fut: None,
            uploader: None,
            failed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            read: DownRead::H2(H2ReadState::new(resp_fut)),
            _usage: Usages {
                up: Usage::new(Xmux::new(XhttpXmux::default()).get()),
                _down: None,
            },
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
        let _ = drain_tx.send(());
        assert_eq!(pu.write(b"second").await.unwrap(), 6);
        let (c1, c2) = consumer.await.unwrap();
        assert_eq!(&c1[..], b"first");
        assert_eq!(&c2[..], b"second");

        // Wait until both DATA frames arrive, then trigger real H2 RST_STREAM and wait for it.
        wait_for(&n2, || d2.load(Ordering::Acquire) >= 7).await;
        let _ = reset_go_tx.send(());
        wait_for(&n2, || rst2.load(Ordering::Acquire) >= 1).await;
        tokio::task::yield_now().await;

        let mut out = [0u8; 32];
        let n_dl = pu.read(&mut out).await.unwrap();
        assert_eq!(&out[..n_dl], b"dl1-dl2");
        assert!(matches!(&pu.read, DownRead::H2(r) if r.pending_err.is_some()));
        let err = pu.read(&mut out).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
        // Polling again after stream error deterministically returns EOF (0 bytes).
        assert_eq!(pu.read(&mut out).await.unwrap(), 0);
        drop(pu);
        drop(h2_cli);
        srv2_task.await.unwrap();
        conn2_task.await.unwrap();
    }

    #[tokio::test]
    async fn post_h1_re_dials_after_connection_close_and_idle_fin() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let dials = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let received = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
        let dials_c = Arc::clone(&dials);
        let recv_c = Arc::clone(&received);
        let dial: XhttpDialer = Arc::new(move || {
            let n = dials_c.fetch_add(1, Ordering::AcqRel);
            let recv_c = Arc::clone(&recv_c);
            Box::pin(async move {
                let (cli, mut srv) = tokio::io::duplex(4096);
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let got = srv.read(&mut buf).await.unwrap();
                    recv_c.lock().unwrap().push(buf[..got].to_vec());
                    match n {
                        // First socket returns Connection: close.
                        0 => {
                            let _ = srv
                                .write_all(
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                )
                                .await;
                        }
                        // Second socket returns 200 OK and then closes (FIN) while idle.
                        1 => {
                            let _ = srv
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                                .await;
                            let _ = srv.shutdown().await;
                        }
                        // Third socket stays open for keep-alive.
                        _ => {
                            let _ = srv
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                                .await;
                            if let Ok(got2) = srv.read(&mut buf).await
                                && got2 > 0
                            {
                                recv_c.lock().unwrap().push(buf[..got2].to_vec());
                                let _ = srv
                                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                                    .await;
                            }
                        }
                    }
                });
                Ok(Box::new(cli) as ProxyStream)
            })
        });

        let client = Xmux::new(XhttpXmux::default()).get();
        client
            .post_h1(&dial, b"POST /0 HTTP/1.1\r\n\r\n".to_vec())
            .await
            .unwrap();
        client
            .post_h1(&dial, b"POST /1 HTTP/1.1\r\n\r\n".to_vec())
            .await
            .unwrap();
        // Give the second mock server a moment to send FIN after its 200 OK.
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        client
            .post_h1(&dial, b"POST /2 HTTP/1.1\r\n\r\n".to_vec())
            .await
            .unwrap();
        // Fourth POST should reuse the healthy keep-alive third socket.
        client
            .post_h1(&dial, b"POST /3 HTTP/1.1\r\n\r\n".to_vec())
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;

        assert_eq!(dials.load(Ordering::Acquire), 3);
        let got = received.lock().unwrap();
        assert_eq!(got.len(), 4);
        assert!(got[0].starts_with(b"POST /0 "));
        assert!(got[1].starts_with(b"POST /1 "));
        assert!(got[2].starts_with(b"POST /2 "));
        assert!(got[3].starts_with(b"POST /3 "));
    }

    #[tokio::test]
    async fn post_h1_reports_single_post_http_error_without_poisoning_other_flows() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let dials = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let dials_c = Arc::clone(&dials);
        let dial: XhttpDialer = Arc::new(move || {
            let n = dials_c.fetch_add(1, Ordering::AcqRel);
            Box::pin(async move {
                let (cli, mut srv) = tokio::io::duplex(4096);
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let _ = srv.read(&mut buf).await.unwrap();
                    if n == 0 {
                        let _ = srv
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    } else {
                        let _ = srv
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    }
                });
                Ok(Box::new(cli) as ProxyStream)
            })
        });

        let client = Xmux::new(XhttpXmux::default()).get();
        // Single-POST 404 must fail immediately on the owning call.
        let err = client
            .post_h1(&dial, b"POST /bad HTTP/1.1\r\n\r\n".to_vec())
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("404"), "{err:#}");
        // Must NOT mark XmuxClient broken or contaminate subsequent independent flows.
        assert!(!client.broken.load(Ordering::Acquire));
        client
            .post_h1(&dial, b"POST /ok HTTP/1.1\r\n\r\n".to_vec())
            .await
            .unwrap();
        assert_eq!(dials.load(Ordering::Acquire), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn keep_conn_stays_active_when_broken_set_externally_and_reaps_when_idle() {
        let k = kept(2).await;
        k.streams.store(1, Ordering::Release);
        // Simulate external invalidation (e.g. `on_network_change` or single-stream error):
        // live sibling streams must still receive H2 PING watchdog ticks.
        k.broken.store(true, Ordering::Release);
        let pongs = pongs_in(&k, 6).await;
        assert!(
            pongs >= 2,
            "keep_conn must keep PING watchdog active on externally broken live conn, got {pongs}"
        );
        // Once active streams drain to 0 on an externally broken client, keep_conn must reap
        // `conn` promptly within `XHTTP_BROKEN_IDLE_SECS` instead of exiting and leaking it.
        k.streams.store(0, Ordering::Release);
        tokio::time::sleep(std::time::Duration::from_secs(
            u64::from(XHTTP_BROKEN_IDLE_SECS) + 2,
        ))
        .await;
        assert!(
            k.conn_handle.is_finished(),
            "broken idle H2 conn task itself must be aborted by keep_conn"
        );
        let pongs_after = pongs_in(&k, 6).await;
        assert_eq!(
            pongs_after, 0,
            "broken idle H2 conn must be aborted promptly by keep_conn"
        );
    }

    #[tokio::test]
    async fn xmux_h2_dial_does_not_hold_lock_across_dial_and_rejects_invalidated_dial() {
        let xmux = Xmux::new(XhttpXmux::default());
        let client = xmux.get();
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let entered = Arc::new(std::sync::Mutex::new(Some(entered_tx)));
        let release = Arc::new(std::sync::Mutex::new(Some(release_rx)));
        let dial_n = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let dial: XhttpDialer = Arc::new({
            let entered = Arc::clone(&entered);
            let release = Arc::clone(&release);
            let dial_n = Arc::clone(&dial_n);
            move || {
                let idx = dial_n.fetch_add(1, Ordering::AcqRel);
                let entered = Arc::clone(&entered);
                let release = Arc::clone(&release);
                Box::pin(async move {
                    let (cli, srv) = tokio::io::duplex(64 * 1024);
                    tokio::spawn(async move {
                        if let Ok(mut s) = h2::server::handshake(srv).await {
                            while let Some(Ok(_)) = s.accept().await {}
                        }
                    });
                    if idx == 0 {
                        let tx = entered.lock().unwrap().take();
                        if let Some(tx) = tx {
                            let _ = tx.send(());
                        }
                        let rx = release.lock().unwrap().take();
                        if let Some(rx) = rx {
                            let _ = rx.await;
                        }
                    }
                    Ok(Box::new(cli) as ProxyStream)
                })
            }
        });

        let c1 = Arc::clone(&client);
        let d1 = Arc::clone(&dial);
        let t1 = tokio::spawn(async move { c1.h2(&d1).await });
        entered_rx.await.unwrap();

        // While Caller 1 is blocked inside `dial()`, Caller 2 MUST NOT deadlock on `client.h2()`.
        let c2 = Arc::clone(&client);
        let d2 = Arc::clone(&dial);
        let res2 = tokio::time::timeout(std::time::Duration::from_secs(2), c2.h2(&d2))
            .await
            .expect("concurrent caller must not deadlock behind slow dial()");
        assert!(res2.is_ok());

        // Now release Caller 1: it coalesces onto Caller 2's installed H2 connection cleanly.
        let _ = release_tx.send(());
        assert!(t1.await.unwrap().is_ok());

        // Network change mid-dial must reject the stale dial without caching it.
        let xmux2 = Xmux::new(XhttpXmux::default());
        let client_stale = xmux2.get();
        let (e2_tx, e2_rx) = tokio::sync::oneshot::channel::<()>();
        let (r2_tx, r2_rx) = tokio::sync::oneshot::channel::<()>();
        let e2 = Arc::new(std::sync::Mutex::new(Some(e2_tx)));
        let r2 = Arc::new(std::sync::Mutex::new(Some(r2_rx)));
        let stale_dial: XhttpDialer = Arc::new(move || {
            let e2 = Arc::clone(&e2);
            let r2 = Arc::clone(&r2);
            Box::pin(async move {
                let (cli, srv) = tokio::io::duplex(64 * 1024);
                tokio::spawn(async move {
                    if let Ok(mut s) = h2::server::handshake(srv).await {
                        while let Some(Ok(_)) = s.accept().await {}
                    }
                });
                let tx = e2.lock().unwrap().take();
                if let Some(tx) = tx {
                    let _ = tx.send(());
                }
                let rx = r2.lock().unwrap().take();
                if let Some(rx) = rx {
                    let _ = rx.await;
                }
                Ok(Box::new(cli) as ProxyStream)
            })
        });
        let cs = Arc::clone(&client_stale);
        let ts = tokio::spawn(async move { cs.h2(&stale_dial).await });
        e2_rx.await.unwrap();
        xmux2.on_network_change();
        let _ = r2_tx.send(());
        assert!(ts.await.unwrap().is_err());
        assert!(client_stale.conn.lock().unwrap().is_none());

        // Redundant concurrent dial failure must coalesce onto winner instead of poisoning `broken`.
        let xmux3 = Xmux::new(XhttpXmux::default());
        let client_race = xmux3.get();
        let (e3_tx, e3_rx) = tokio::sync::oneshot::channel::<()>();
        let (r3_tx, r3_rx) = tokio::sync::oneshot::channel::<()>();
        let e3 = Arc::new(std::sync::Mutex::new(Some(e3_tx)));
        let r3 = Arc::new(std::sync::Mutex::new(Some(r3_rx)));
        let race_n = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let race_dial: XhttpDialer = Arc::new(move || {
            let idx = race_n.fetch_add(1, Ordering::AcqRel);
            let e3 = Arc::clone(&e3);
            let r3 = Arc::clone(&r3);
            Box::pin(async move {
                if idx == 0 {
                    let tx = e3.lock().unwrap().take();
                    if let Some(tx) = tx {
                        let _ = tx.send(());
                    }
                    let rx = r3.lock().unwrap().take();
                    if let Some(rx) = rx {
                        let _ = rx.await;
                    }
                    anyhow::bail!("simulated redundant dial failure");
                }
                let (cli, srv) = tokio::io::duplex(64 * 1024);
                tokio::spawn(async move {
                    if let Ok(mut s) = h2::server::handshake(srv).await {
                        while let Some(Ok(_)) = s.accept().await {}
                    }
                });
                Ok(Box::new(cli) as ProxyStream)
            })
        });
        let cr1 = Arc::clone(&client_race);
        let rd1 = Arc::clone(&race_dial);
        let tr1 = tokio::spawn(async move { cr1.h2(&rd1).await });
        e3_rx.await.unwrap();
        // Caller 2 wins and installs a healthy H2 connection.
        assert!(client_race.h2(&race_dial).await.is_ok());
        // Caller 1's redundant dial fails -> must coalesce onto Caller 2 without marking `broken`.
        let _ = r3_tx.send(());
        assert!(tr1.await.unwrap().is_ok());
        assert!(!client_race.broken.load(Ordering::Acquire));

        // Xmux::new must clamp untrusted huge `max_connections` values.
        let clamped = Xmux::new(XhttpXmux {
            max_connections: XrayRange {
                from: 100_000,
                to: 100_000,
            },
            ..Default::default()
        });
        assert_eq!(clamped.connections, MAX_XMUX_CONNECTIONS);
    }
}
