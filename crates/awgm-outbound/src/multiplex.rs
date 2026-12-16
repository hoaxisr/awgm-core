use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use bytes::{Buf, Bytes, BytesMut};
use h2::client::SendRequest;
use h2::{RecvStream, SendStream};
use portable_atomic::AtomicU64;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Mutex, Notify, mpsc, watch};

use awgm_crypto::random_bytes;
use awgm_proto::config::MultiplexConfig;
use awgm_proto::{BoxFuture, PacketStream, ProxyStream, TargetAddr};

/// Magic destination domain & port mandated by `sing-mux` v1 (`github.com/sagernet/sing-mux`).
pub const SING_MUX_HOST: &str = "sp.mux.sing-box.arpa";
pub const SING_MUX_PORT: u16 = 444;

const SING_MUX_VERSION_1: u8 = 1;
const PROTO_SMUX: u8 = 0;
const PROTO_YAMUX: u8 = 1;
const PROTO_H2MUX: u8 = 2;

const FLAG_UDP: u16 = 1;
const FLAG_ADDR: u16 = 2;
const STATUS_SUCCESS: u8 = 0;
const STATUS_ERROR: u8 = 1;

const SING_MUX_FIRST_PADDINGS: usize = 16;
const MAX_MUX_FRAME_BYTES: usize = 65_535;
const MAX_MUX_RESP_BUF: usize = 1 + 10 + 4096;
// Upstream `sing-box` (`sing-mux/session.go`) uses `smux.DefaultConfig()` which strictly requires Version 1.
const SMUX_V1_VER: u8 = 1;
const SMUX_CMD_SYN: u8 = 0;
const SMUX_CMD_FIN: u8 = 1;
const SMUX_CMD_PSH: u8 = 2;
const SMUX_CMD_NOP: u8 = 3;
const SMUX_CMD_UPD: u8 = 4;
#[cfg(target_pointer_width = "64")]
const SMUX_MAX_STREAM_BUF: usize = 1024 * 1024;
#[cfg(not(target_pointer_width = "64"))]
const SMUX_MAX_STREAM_BUF: usize = 256 * 1024;
#[cfg(target_pointer_width = "64")]
const FRAMED_MUX_SESSION_RX_BUDGET: usize = 4 * 1024 * 1024;
#[cfg(not(target_pointer_width = "64"))]
const FRAMED_MUX_SESSION_RX_BUDGET: usize = 1024 * 1024;
#[cfg(target_pointer_width = "64")]
const FRAMED_MUX_TX_DATA_CAP: usize = 64;
#[cfg(not(target_pointer_width = "64"))]
const FRAMED_MUX_TX_DATA_CAP: usize = 16;
#[cfg(target_pointer_width = "64")]
const FRAMED_MUX_TX_CTRL_CAP: usize = 256;
#[cfg(not(target_pointer_width = "64"))]
const FRAMED_MUX_TX_CTRL_CAP: usize = 64;
const SMUX_MAX_PAYLOAD: usize = 32 * 1024;

const YAMUX_VER: u8 = 0;
const YAMUX_TYPE_DATA: u8 = 0;
const YAMUX_TYPE_WINDOW_UPDATE: u8 = 1;
const YAMUX_TYPE_PING: u8 = 2;
const YAMUX_TYPE_GO_AWAY: u8 = 3;
const YAMUX_FLAG_SYN: u16 = 0x0001;
const YAMUX_FLAG_ACK: u16 = 0x0002;
const YAMUX_FLAG_FIN: u16 = 0x0004;
const YAMUX_FLAG_RST: u16 = 0x0008;
const YAMUX_INIT_WINDOW: u32 = 256 * 1024;
const YAMUX_MAX_PAYLOAD: usize = 32 * 1024;

#[cfg(target_pointer_width = "64")]
const H2_STREAM_WINDOW: u32 = 1024 * 1024;
#[cfg(not(target_pointer_width = "64"))]
const H2_STREAM_WINDOW: u32 = 256 * 1024;
#[cfg(target_pointer_width = "64")]
const H2_CONN_WINDOW: u32 = 4 * 1024 * 1024;
#[cfg(not(target_pointer_width = "64"))]
const H2_CONN_WINDOW: u32 = 1024 * 1024;
#[cfg(target_pointer_width = "64")]
const H2_MAX_SEND_BUF: usize = 256 * 1024;
#[cfg(not(target_pointer_width = "64"))]
const H2_MAX_SEND_BUF: usize = 64 * 1024;
#[cfg(target_pointer_width = "64")]
const MAX_MUX_CONNECTIONS_CAP: usize = 64;
#[cfg(not(target_pointer_width = "64"))]
const MAX_MUX_CONNECTIONS_CAP: usize = 4;
const MUX_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const FRAMED_MUX_WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const FRAMED_MUX_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);
const FRAMED_MUX_KEEPALIVE_SECS: u64 = 30;
const FRAMED_MUX_PING_TIMEOUT_SECS: u64 = 15;
const SMUX_KEEPALIVE_TX_SECS: u64 = 10;
const SMUX_DEAD_PEER_RX_SECS: u64 = 45;

pub fn sing_mux_target() -> TargetAddr {
    TargetAddr::Domain(SING_MUX_HOST.to_string(), SING_MUX_PORT)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MuxProtocol {
    Smux,
    Yamux,
    H2Mux,
}

impl MuxProtocol {
    pub fn parse(raw: Option<&str>) -> Result<Self> {
        match raw
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            None | Some("h2mux") => Ok(Self::H2Mux),
            Some("smux") => Ok(Self::Smux),
            Some("yamux") => Ok(Self::Yamux),
            Some(other) => bail!("unsupported multiplex protocol '{other}'"),
        }
    }

    fn wire_id(self) -> u8 {
        match self {
            Self::Smux => PROTO_SMUX,
            Self::Yamux => PROTO_YAMUX,
            Self::H2Mux => PROTO_H2MUX,
        }
    }
}

#[derive(Debug, Clone)]
pub struct MuxOptions {
    pub protocol: MuxProtocol,
    pub max_connections: usize,
    pub min_streams: usize,
    pub max_streams: usize,
    pub padding: bool,
}

impl MuxOptions {
    pub fn from_config(cfg: &MultiplexConfig) -> Result<Option<Self>> {
        if !cfg.enabled {
            return Ok(None);
        }
        if cfg.brutal.as_ref().is_some_and(|b| b.enabled) {
            bail!("multiplex.brutal requires kernel TCP Brutal module and is not supported");
        }
        let protocol = MuxProtocol::parse(cfg.protocol.as_deref())?;
        let raw_max_streams = cfg.max_streams.unwrap_or(0);
        if raw_max_streams > 0
            && (cfg.max_connections.unwrap_or(0) > 0 || cfg.min_streams.unwrap_or(0) > 0)
        {
            bail!("multiplex cannot combine max_streams with max_connections or min_streams");
        }
        let (max_connections, min_streams, max_streams) = if raw_max_streams > 0 {
            (
                MAX_MUX_CONNECTIONS_CAP,
                0usize,
                raw_max_streams.clamp(1, 1024),
            )
        } else {
            (
                cfg.max_connections
                    .unwrap_or(4)
                    .clamp(1, MAX_MUX_CONNECTIONS_CAP),
                cfg.min_streams.unwrap_or(4).clamp(1, 1024),
                0usize,
            )
        };
        Ok(Some(Self {
            protocol,
            max_connections,
            min_streams,
            max_streams,
            padding: cfg.padding,
        }))
    }
}

/// Generates a random padding length in `256..768` matching `sing-mux` (`256 + rand.Intn(512)`).
fn random_sing_mux_padding_len() -> usize {
    let mut b = [0u8; 2];
    let _ = random_bytes(&mut b);
    256 + ((u16::from_be_bytes(b) as usize) % 512)
}

/// Encodes the `sing-mux` v1 outer request header (`version(1) || protocol(1) || padding(1) || [padLen(2) || pad]`).
pub fn encode_sing_mux_request_header(protocol: MuxProtocol, padding: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(if padding { 5 + 512 } else { 3 });
    out.push(SING_MUX_VERSION_1);
    out.push(protocol.wire_id());
    out.push(u8::from(padding));
    if padding {
        let plen = random_sing_mux_padding_len();
        out.extend_from_slice(&(plen as u16).to_be_bytes());
        let start = out.len();
        out.resize(start + plen, 0);
        let _ = random_bytes(&mut out[start..]);
    }
    out
}

/// Encodes a `sing-mux` per-stream `StreamRequest` header (`flags: u16 BE || Socksaddr`).
pub fn encode_stream_request(
    is_udp: bool,
    packet_addr: bool,
    target: &TargetAddr,
) -> Result<Vec<u8>> {
    let mut flags: u16 = 0;
    if is_udp {
        flags |= FLAG_UDP;
    }
    if packet_addr {
        flags |= FLAG_ADDR;
    }
    let mut out = Vec::with_capacity(32);
    out.extend_from_slice(&flags.to_be_bytes());
    encode_socksaddr(target, &mut out)?;
    Ok(out)
}

fn encode_socksaddr(target: &TargetAddr, out: &mut Vec<u8>) -> Result<()> {
    match target {
        TargetAddr::Ip(SocketAddr::V4(v4)) => {
            out.push(1);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        TargetAddr::Ip(SocketAddr::V6(v6)) => {
            out.push(4);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
        TargetAddr::Domain(host, port) => {
            let b = host.as_bytes();
            if b.is_empty() || b.len() > 255 {
                bail!("invalid sing-mux domain length {}", b.len());
            }
            out.push(3);
            out.push(b.len() as u8);
            out.extend_from_slice(b);
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
    Ok(())
}

async fn read_socksaddr<R: AsyncRead + Unpin>(reader: &mut R) -> Result<TargetAddr> {
    let atype = reader.read_u8().await?;
    match atype {
        1 => {
            let mut ip = [0u8; 4];
            reader.read_exact(&mut ip).await?;
            let port = reader.read_u16().await?;
            Ok(TargetAddr::Ip(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::from(ip)),
                port,
            )))
        }
        3 => {
            let len = reader.read_u8().await? as usize;
            if len == 0 {
                bail!("empty domain in sing-mux address");
            }
            let mut dom = vec![0u8; len];
            reader.read_exact(&mut dom).await?;
            let port = reader.read_u16().await?;
            let s =
                String::from_utf8(dom).context("invalid UTF-8 domain in sing-mux UDP packet")?;
            Ok(TargetAddr::Domain(s, port))
        }
        4 => {
            let mut ip = [0u8; 16];
            reader.read_exact(&mut ip).await?;
            let port = reader.read_u16().await?;
            Ok(TargetAddr::Ip(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(ip)),
                port,
            )))
        }
        other => bail!("invalid SOCKS address type {other} in sing-mux"),
    }
}

async fn read_uvarint<R: AsyncRead + Unpin>(reader: &mut R) -> Result<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let b = reader.read_u8().await?;
        if shift == 63 && b > 1 {
            bail!("uvarint overflow");
        }
        val |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Ok(val);
        }
        shift += 7;
    }
    bail!("uvarint exceeds 10 bytes")
}

/// Reads the `sing-mux` per-stream `StreamResponse` (`status: u8`, plus varint error msg if `status == 1`).
async fn read_stream_response<R: AsyncRead + Unpin>(reader: &mut R) -> Result<()> {
    let status = reader
        .read_u8()
        .await
        .context("read sing-mux stream status")?;
    match status {
        STATUS_SUCCESS => Ok(()),
        STATUS_ERROR => {
            let msg_len_u64 = read_uvarint(reader).await?;
            if msg_len_u64 > 4096 {
                bail!("sing-mux remote error message too large ({msg_len_u64})");
            }
            let msg_len = msg_len_u64 as usize;
            let mut msg = vec![0u8; msg_len];
            reader.read_exact(&mut msg).await?;
            bail!("sing-mux server error: {}", String::from_utf8_lossy(&msg));
        }
        other => bail!("unexpected sing-mux stream response status {other}"),
    }
}

// ---- `sing-mux` Padding Transport Wrapper (`kFirstPaddings = 16`) ----

enum PadReadState {
    ReadHdr { buf: [u8; 4], pos: usize },
    ReadData { rem: usize, pad_after: usize },
    SkipPad { rem: usize },
    PassThrough,
}

/// Exact async implementation of `github.com/sagernet/sing-mux/padding.go`:
/// frames the first 16 writes and first 16 reads as `[orig_len: u16 BE][pad_len: u16 BE][data][pad]`,
/// then switches to zero-copy passthrough.
pub struct SingMuxPaddingStream<S> {
    inner: S,
    read_count: usize,
    read_state: PadReadState,
    write_count: usize,
    write_buf: Vec<u8>,
    write_pos: usize,
}

impl<S> SingMuxPaddingStream<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            read_count: 0,
            read_state: PadReadState::ReadHdr {
                buf: [0u8; 4],
                pos: 0,
            },
            write_count: 0,
            write_buf: Vec::new(),
            write_pos: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for SingMuxPaddingStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        loop {
            match &mut this.read_state {
                PadReadState::PassThrough => {
                    return Pin::new(&mut this.inner).poll_read(cx, buf);
                }
                PadReadState::SkipPad { rem } => {
                    let mut scratch = [0u8; 1024];
                    while *rem > 0 {
                        let want = (*rem).min(scratch.len());
                        let mut rb = ReadBuf::new(&mut scratch[..want]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let got = rb.filled().len();
                                if got == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "EOF while skipping sing-mux padding",
                                    )));
                                }
                                *rem -= got;
                            }
                        }
                    }
                    if this.read_count >= SING_MUX_FIRST_PADDINGS {
                        this.read_state = PadReadState::PassThrough;
                    } else {
                        this.read_state = PadReadState::ReadHdr {
                            buf: [0u8; 4],
                            pos: 0,
                        };
                    }
                }
                PadReadState::ReadHdr { buf: hdr, pos } => {
                    while *pos < 4 {
                        let mut rb = ReadBuf::new(&mut hdr[*pos..]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let got = rb.filled().len();
                                if got == 0 {
                                    if *pos == 0 {
                                        return Poll::Ready(Ok(()));
                                    }
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "truncated sing-mux padding header",
                                    )));
                                }
                                *pos += got;
                            }
                        }
                    }
                    let orig_len = u16::from_be_bytes([hdr[0], hdr[1]]) as usize;
                    let pad_len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
                    this.read_count += 1;
                    if orig_len == 0 {
                        if pad_len > 0 {
                            this.read_state = PadReadState::SkipPad { rem: pad_len };
                        } else if this.read_count >= SING_MUX_FIRST_PADDINGS {
                            this.read_state = PadReadState::PassThrough;
                        } else {
                            *pos = 0;
                        }
                    } else {
                        this.read_state = PadReadState::ReadData {
                            rem: orig_len,
                            pad_after: pad_len,
                        };
                    }
                }
                PadReadState::ReadData { rem, pad_after } => {
                    let want = (*rem).min(buf.remaining());
                    if want == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    let dst = buf.initialize_unfilled_to(want);
                    let mut limited = ReadBuf::new(dst);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut limited) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let got = limited.filled().len();
                            buf.advance(got);
                            if got == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "EOF inside sing-mux padded frame",
                                )));
                            }
                            *rem -= got;
                            if *rem == 0 {
                                let p = *pad_after;
                                if p > 0 {
                                    this.read_state = PadReadState::SkipPad { rem: p };
                                } else if this.read_count >= SING_MUX_FIRST_PADDINGS {
                                    this.read_state = PadReadState::PassThrough;
                                } else {
                                    this.read_state = PadReadState::ReadHdr {
                                        buf: [0u8; 4],
                                        pos: 0,
                                    };
                                }
                            }
                            return Poll::Ready(Ok(()));
                        }
                    }
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for SingMuxPaddingStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        while this.write_pos < this.write_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf[this.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "sing-mux padding write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_pos += n,
            }
        }
        if this.write_count >= SING_MUX_FIRST_PADDINGS {
            this.write_buf = Vec::new();
            this.write_pos = 0;
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }
        this.write_buf.clear();
        this.write_pos = 0;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let chunk_len = buf.len().min(MAX_MUX_FRAME_BYTES);
        let pad_len = random_sing_mux_padding_len();
        this.write_buf.reserve(4 + chunk_len + pad_len);
        this.write_buf
            .extend_from_slice(&(chunk_len as u16).to_be_bytes());
        this.write_buf
            .extend_from_slice(&(pad_len as u16).to_be_bytes());
        this.write_buf.extend_from_slice(&buf[..chunk_len]);
        let start = this.write_buf.len();
        this.write_buf.resize(start + pad_len, 0);
        let _ = random_bytes(&mut this.write_buf[start..]);
        this.write_count += 1;

        while this.write_pos < this.write_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf[this.write_pos..]) {
                Poll::Pending => break,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "sing-mux padding write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_pos += n,
            }
        }
        if this.write_pos == this.write_buf.len() {
            if this.write_count >= SING_MUX_FIRST_PADDINGS {
                this.write_buf = Vec::new();
            } else {
                this.write_buf.clear();
            }
            this.write_pos = 0;
        }
        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        while this.write_pos < this.write_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf[this.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "sing-mux padding flush zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_pos += n,
            }
        }
        if this.write_count >= SING_MUX_FIRST_PADDINGS {
            this.write_buf = Vec::new();
        } else {
            this.write_buf.clear();
        }
        this.write_pos = 0;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.as_mut().get_mut().inner).poll_shutdown(cx)
    }
}

// ---- H2Mux Session (HTTP/2 CONNECT `localhost`, matching `sing-mux/h2mux.go`) ----

struct H2MuxSession {
    send: SendRequest<Bytes>,
    closed: Arc<AtomicBool>,
    active_streams: Arc<AtomicUsize>,
}

struct H2RawStream {
    send: SendStream<Bytes>,
    recv: Option<RecvStream>,
    resp_fut: Option<Pin<Box<dyn std::future::Future<Output = Result<RecvStream>> + Send>>>,
    read_buf: Bytes,
    read_eof: bool,
    pending_err: Option<io::Error>,
    active_streams: Arc<AtomicUsize>,
    decremented: bool,
}

impl Drop for H2RawStream {
    fn drop(&mut self) {
        if !self.decremented {
            self.decremented = true;
            self.active_streams.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

impl AsyncRead for H2RawStream {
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
        if !this.read_buf.is_empty() {
            let n = this.read_buf.len().min(buf.remaining());
            buf.put_slice(&this.read_buf[..n]);
            this.read_buf.advance(n);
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
        if this.recv.is_none() {
            let Some(fut) = this.resp_fut.as_mut() else {
                this.read_eof = true;
                return Poll::Ready(Ok(()));
            };
            match fut.as_mut().poll(cx) {
                Poll::Pending => {
                    if buf.filled().len() > start_filled {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) => {
                    this.resp_fut = None;
                    this.read_eof = true;
                    return Poll::Ready(Err(io::Error::other(e.to_string())));
                }
                Poll::Ready(Ok(r)) => {
                    this.resp_fut = None;
                    this.recv = Some(r);
                }
            }
        }
        let Some(recv) = this.recv.as_mut() else {
            this.read_eof = true;
            return Poll::Ready(Ok(()));
        };
        let mut frames = 0usize;
        while buf.remaining() > 0 && frames < 32 {
            match recv.poll_data(cx) {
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
                    let err = io::Error::other(format!("h2mux read: {e}"));
                    if buf.filled().len() > start_filled {
                        this.pending_err = Some(err);
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(err));
                }
                Poll::Ready(Some(Ok(data))) => {
                    frames += 1;
                    if data.is_empty() {
                        continue;
                    }
                    let _ = recv.flow_control().release_capacity(data.len());
                    let n = data.len().min(buf.remaining());
                    buf.put_slice(&data[..n]);
                    if n < data.len() {
                        this.read_buf = data.slice(n..);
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

impl AsyncWrite for H2RawStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.as_mut().get_mut();
        let want = buf.len().min(32 * 1024);
        loop {
            this.send.reserve_capacity(want);
            match this.send.poll_capacity(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "h2mux stream closed",
                    )));
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::other(format!("h2mux capacity: {e}"))));
                }
                Poll::Ready(Some(Ok(0))) => continue,
                Poll::Ready(Some(Ok(cap))) => {
                    let n = want.min(cap);
                    this.send
                        .send_data(Bytes::copy_from_slice(&buf[..n]), false)
                        .map_err(|e| io::Error::other(format!("h2mux send: {e}")))?;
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

impl H2MuxSession {
    async fn connect(underlay: ProxyStream) -> Result<Self> {
        let (send, mut h2_conn) = tokio::time::timeout(
            MUX_HANDSHAKE_TIMEOUT,
            h2::client::Builder::new()
                .initial_window_size(H2_STREAM_WINDOW)
                .initial_connection_window_size(H2_CONN_WINDOW)
                .max_frame_size(32_768)
                .max_send_buffer_size(H2_MAX_SEND_BUF)
                .enable_push(false)
                .handshake::<_, Bytes>(underlay),
        )
        .await
        .context("h2mux handshake timeout")?
        .context("h2mux handshake failed")?;

        let closed = Arc::new(AtomicBool::new(false));
        let closed_bg = Arc::clone(&closed);
        let ping_pong = h2_conn.ping_pong();
        tokio::spawn(async move {
            if let Some(mut pp) = ping_pong {
                let ping_fut = async move {
                    let mut interval = tokio::time::interval(Duration::from_secs(30));
                    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                    interval.tick().await;
                    loop {
                        interval.tick().await;
                        if !matches!(
                            tokio::time::timeout(
                                Duration::from_secs(10),
                                pp.ping(h2::Ping::opaque()),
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
            } else {
                let _ = h2_conn.await;
            }
            closed_bg.store(true, Ordering::Release);
        });

        Ok(Self {
            send,
            closed,
            active_streams: Arc::new(AtomicUsize::new(0)),
        })
    }

    async fn open_raw_stream(&self) -> Result<ProxyStream> {
        if self.closed.load(Ordering::Acquire) {
            bail!("h2mux session closed");
        }
        let mut ready = tokio::time::timeout(MUX_HANDSHAKE_TIMEOUT, self.send.clone().ready())
            .await
            .context("h2mux session ready timeout")?
            .context("h2mux session not ready")?;
        let req = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri("localhost")
            .body(())
            .context("build h2mux CONNECT request")?;
        let (resp_fut, send_stream) = ready
            .send_request(req, false)
            .context("send h2mux CONNECT request")?;
        self.active_streams.fetch_add(1, Ordering::Relaxed);
        // Do NOT put a fixed handshake timeout on `resp_fut`: upstream `sing-mux` Go HTTP/2
        // defers flushing the 200 HEADERS frame until the remote target sends its first byte,
        // which can legitimately exceed 10s on long uploads or slow-TTFB backends.
        let resp_box: Pin<Box<dyn std::future::Future<Output = Result<RecvStream>> + Send>> =
            Box::pin(async move {
                let resp = resp_fut.await.context("h2mux CONNECT response error")?;
                if resp.status() != http::StatusCode::OK {
                    bail!("h2mux server rejected stream with HTTP {}", resp.status());
                }
                Ok(resp.into_body())
            });
        Ok(Box::new(H2RawStream {
            send: send_stream,
            recv: None,
            resp_fut: Some(resp_box),
            read_buf: Bytes::new(),
            read_eof: false,
            pending_err: None,
            active_streams: Arc::clone(&self.active_streams),
            decremented: false,
        }) as ProxyStream)
    }
}

// ---- Shared Framed Multiplexer (Smux v1 & Yamux v0) ----

struct StreamRxInner {
    chunks: VecDeque<Bytes>,
    buffered_bytes: usize,
    eof: bool,
    reset: bool,
    waker: Option<std::task::Waker>,
}

struct StreamRxQueue {
    inner: std::sync::Mutex<StreamRxInner>,
    session_rx_bytes: Arc<AtomicUsize>,
}

fn try_reserve_rx_budget(counter: &AtomicUsize, len: usize, cap: usize) -> bool {
    let mut cur = counter.load(Ordering::Relaxed);
    loop {
        let Some(next) = cur.checked_add(len) else {
            return false;
        };
        if next > cap {
            return false;
        }
        match counter.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(actual) => cur = actual,
        }
    }
}

enum RxPushOutcome {
    Ok,
    StreamExceeded,
    SessionBudgetFull(Bytes),
}

impl StreamRxQueue {
    fn new(session_rx_bytes: Arc<AtomicUsize>) -> Arc<Self> {
        Arc::new(Self {
            inner: std::sync::Mutex::new(StreamRxInner {
                chunks: VecDeque::new(),
                buffered_bytes: 0,
                eof: false,
                reset: false,
                waker: None,
            }),
            session_rx_bytes,
        })
    }

    fn buffered_bytes(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .buffered_bytes
    }

    fn evict_reset(&self) {
        let (released, waker) = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.chunks.clear();
            let released = std::mem::take(&mut g.buffered_bytes);
            g.reset = true;
            (released, g.waker.take())
        };
        if released > 0 {
            self.session_rx_bytes.fetch_sub(released, Ordering::AcqRel);
        }
        if let Some(w) = waker {
            w.wake();
        }
    }

    fn try_push_nonblocking(
        &self,
        data: Bytes,
        max_stream_bytes: usize,
        max_session_bytes: usize,
    ) -> RxPushOutcome {
        if data.is_empty() {
            return RxPushOutcome::Ok;
        }
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.eof || g.reset {
            return RxPushOutcome::Ok;
        }
        let len = data.len();
        if g.buffered_bytes.saturating_add(len) > max_stream_bytes {
            g.chunks.clear();
            let released = std::mem::take(&mut g.buffered_bytes);
            g.reset = true;
            let waker = g.waker.take();
            drop(g);
            if released > 0 {
                self.session_rx_bytes.fetch_sub(released, Ordering::AcqRel);
            }
            if let Some(w) = waker {
                w.wake();
            }
            return RxPushOutcome::StreamExceeded;
        }
        if !try_reserve_rx_budget(&self.session_rx_bytes, len, max_session_bytes) {
            return RxPushOutcome::SessionBudgetFull(data);
        }
        g.buffered_bytes += len;
        g.chunks.push_back(data);
        let waker = g.waker.take();
        drop(g);
        if let Some(w) = waker {
            w.wake();
        }
        RxPushOutcome::Ok
    }

    fn clear_and_release(&self) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.chunks.clear();
        let released = std::mem::take(&mut g.buffered_bytes);
        g.eof = true;
        if let Some(w) = g.waker.take() {
            w.wake();
        }
        drop(g);
        if released > 0 {
            self.session_rx_bytes.fetch_sub(released, Ordering::AcqRel);
        }
    }

    fn mark_eof(&self) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.eof = true;
        if let Some(w) = g.waker.take() {
            w.wake();
        }
    }

    fn mark_reset(&self) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.reset = true;
        if let Some(w) = g.waker.take() {
            w.wake();
        }
    }

    fn is_eof_or_reset(&self) -> bool {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.eof || g.reset
    }
}

impl Drop for StreamRxQueue {
    fn drop(&mut self) {
        let released = std::mem::take(
            &mut self
                .inner
                .get_mut()
                .unwrap_or_else(|e| e.into_inner())
                .buffered_bytes,
        );
        if released > 0 {
            self.session_rx_bytes.fetch_sub(released, Ordering::AcqRel);
        }
    }
}

struct FramedStreamEntry {
    rx: Arc<StreamRxQueue>,
    send_window: Arc<AtomicU32>,
    send_win_notify: Arc<Notify>,
    stream_closed: Arc<AtomicBool>,
}

struct DataTxFrame {
    frame: Vec<u8>,
    in_flight: Option<Arc<AtomicUsize>>,
}

impl DataTxFrame {
    fn into_frame(mut self) -> Vec<u8> {
        std::mem::take(&mut self.frame)
    }
}

impl Drop for DataTxFrame {
    fn drop(&mut self) {
        if let Some(ref c) = self.in_flight {
            c.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

struct DeferCloseFrame {
    frame: Vec<u8>,
    in_flight: Arc<AtomicUsize>,
}

struct FramedMuxSession {
    proto: MuxProtocol,
    next_sid: AtomicU32,
    tx_ctrl: mpsc::Sender<Vec<u8>>,
    tx_data: mpsc::Sender<DataTxFrame>,
    tx_defer_close: mpsc::Sender<DeferCloseFrame>,
    shutdown_tx: watch::Sender<bool>,
    streams: Arc<std::sync::Mutex<HashMap<u32, FramedStreamEntry>>>,
    closed: Arc<AtomicBool>,
    active_streams: Arc<AtomicUsize>,
    session_rx_bytes: Arc<AtomicUsize>,
}

fn encode_smux_frame(cmd: u8, sid: u32, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(8 + payload.len());
    frame.push(SMUX_V1_VER);
    frame.push(cmd);
    frame.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    frame.extend_from_slice(&sid.to_le_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn encode_yamux_frame(ftype: u8, flags: u16, sid: u32, len_or_val: u32, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(12 + payload.len());
    frame.push(YAMUX_VER);
    frame.push(ftype);
    frame.extend_from_slice(&flags.to_be_bytes());
    frame.extend_from_slice(&sid.to_be_bytes());
    frame.extend_from_slice(&len_or_val.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn close_all_framed_streams(streams: &std::sync::Mutex<HashMap<u32, FramedStreamEntry>>) {
    let entries: Vec<FramedStreamEntry> = {
        let mut map = streams.lock().unwrap_or_else(|e| e.into_inner());
        map.drain().map(|(_, v)| v).collect()
    };
    for e in entries {
        e.stream_closed.store(true, Ordering::Release);
        e.rx.mark_eof();
        e.send_win_notify.notify_waiters();
    }
}

impl FramedMuxSession {
    fn start(proto: MuxProtocol, underlay: ProxyStream) -> Self {
        let (mut rd, mut wr) = tokio::io::split(underlay);
        let (tx_ctrl, mut rx_ctrl) = mpsc::channel::<Vec<u8>>(FRAMED_MUX_TX_CTRL_CAP);
        let (tx_data, mut rx_data) = mpsc::channel::<DataTxFrame>(FRAMED_MUX_TX_DATA_CAP);
        let (tx_defer_close, mut rx_defer_close) =
            mpsc::channel::<DeferCloseFrame>(FRAMED_MUX_TX_CTRL_CAP);
        let (shutdown_tx, mut shutdown_rx_w) = watch::channel(false);
        let mut shutdown_rx_r = shutdown_tx.subscribe();
        let ping_ack_slot: Arc<std::sync::Mutex<Option<u32>>> =
            Arc::new(std::sync::Mutex::new(None));
        let ping_ack_notify = Arc::new(Notify::new());
        let streams: Arc<std::sync::Mutex<HashMap<u32, FramedStreamEntry>>> =
            Arc::new(std::sync::Mutex::new(HashMap::new()));
        let closed = Arc::new(AtomicBool::new(false));
        let active_streams = Arc::new(AtomicUsize::new(0));
        let session_rx_bytes = Arc::new(AtomicUsize::new(0));
        let start_at = Instant::now();
        let last_tx_sec = Arc::new(AtomicU64::new(0));

        let closed_w = Arc::clone(&closed);
        let streams_w = Arc::clone(&streams);
        let shutdown_tx_w = shutdown_tx.clone();
        let ping_slot_w = Arc::clone(&ping_ack_slot);
        let ping_notify_w = Arc::clone(&ping_ack_notify);
        let last_tx_w = Arc::clone(&last_tx_sec);
        tokio::spawn(async move {
            let mut pending_defer: VecDeque<DeferCloseFrame> = VecDeque::new();
            let mut write_batch: Vec<u8> = Vec::with_capacity(4096);
            let mut batch_data_frames: Vec<DataTxFrame> = Vec::with_capacity(16);
            loop {
                if *shutdown_rx_w.borrow() {
                    let _ = tokio::time::timeout(FRAMED_MUX_SHUTDOWN_TIMEOUT, async {
                        while let Ok(f) = rx_ctrl.try_recv() {
                            if wr.write_all(&f).await.is_err() {
                                break;
                            }
                        }
                        let _ = wr.flush().await;
                    })
                    .await;
                    break;
                }
                while pending_defer.len() < 256 {
                    match rx_defer_close.try_recv() {
                        Ok(d) => pending_defer.push_back(d),
                        Err(_) => break,
                    }
                }
                // Priority order:
                // 1) Shutdown (drains pending control frames like Yamux GO_AWAY under bounded timeout)
                // 2) Coalesced PING(ACK)
                // 3) Control frames (SYN, WINDOW_UPDATE, zero-in-flight abort RST)
                // 4) Ready deferred Drop FIN/RST (whose stream's `tx_in_flight == 0`: strictly AFTER
                //    this stream's queued DATA, yet never starved by other streams' continuous uploads)
                // 5) Ordered data & explicit FIN
                write_batch.clear();
                batch_data_frames.clear();
                let pending_ping = ping_slot_w.lock().unwrap_or_else(|e| e.into_inner()).take();
                let mut single_frame: Option<Vec<u8>> = None;
                let mut check_defer = !pending_defer.is_empty();
                if let Some(val) = pending_ping {
                    single_frame = Some(encode_yamux_frame(
                        YAMUX_TYPE_PING,
                        YAMUX_FLAG_ACK,
                        0,
                        val,
                        &[],
                    ));
                } else if let Ok(f) = rx_ctrl.try_recv() {
                    single_frame = Some(f);
                } else if let Some(pos) = pending_defer
                    .iter()
                    .position(|d| d.in_flight.load(Ordering::Acquire) == 0)
                {
                    single_frame = Some(pending_defer.swap_remove_back(pos).unwrap().frame);
                } else {
                    check_defer = false;
                    tokio::select! {
                        biased;
                        _ = shutdown_rx_w.changed() => {
                            let _ = tokio::time::timeout(FRAMED_MUX_SHUTDOWN_TIMEOUT, async {
                                while let Ok(f) = rx_ctrl.try_recv() {
                                    if wr.write_all(&f).await.is_err() {
                                        break;
                                    }
                                }
                                let _ = wr.flush().await;
                            })
                            .await;
                            break;
                        }
                        _ = ping_notify_w.notified() => {
                            if let Some(val) = ping_slot_w.lock().unwrap_or_else(|e| e.into_inner()).take() {
                                single_frame = Some(encode_yamux_frame(YAMUX_TYPE_PING, YAMUX_FLAG_ACK, 0, val, &[]));
                            } else {
                                continue;
                            }
                        }
                        ctrl = rx_ctrl.recv() => match ctrl {
                            Some(f) => single_frame = Some(f),
                            None => break,
                        },
                        data = rx_data.recv() => match data {
                            Some(df) => batch_data_frames.push(df),
                            None => break,
                        },
                        defer = rx_defer_close.recv(), if pending_defer.len() < 256 => match defer {
                            Some(d) => {
                                pending_defer.push_back(d);
                                continue;
                            }
                            None => break,
                        },
                    }
                }
                // Opportunistically coalesce up to 15 additional immediately-ready frames (<= 48 KiB)
                // into a single TLS/TCP write+flush while preserving exact `in_flight` drop ordering.
                let first_len = single_frame
                    .as_ref()
                    .map(Vec::len)
                    .or_else(|| batch_data_frames.first().map(|df| df.frame.len()))
                    .unwrap_or(0);
                let mut total_len = first_len;
                let mut batched = 1usize;
                let mut coalesced = false;
                while batched < 16 && total_len < 48 * 1024 {
                    let next_ctrl = rx_ctrl.try_recv().ok();
                    let next_defer = if next_ctrl.is_none() && check_defer {
                        match pending_defer
                            .iter()
                            .position(|d| d.in_flight.load(Ordering::Acquire) == 0)
                        {
                            Some(pos) => Some(pending_defer.swap_remove_back(pos).unwrap().frame),
                            None => {
                                // `batch_data_frames` is only dropped after `write_all`, so no
                                // pending defer entry can transition to `in_flight == 0` during
                                // this coalescing pass.
                                check_defer = false;
                                None
                            }
                        }
                    } else {
                        None
                    };
                    let next_data = if next_ctrl.is_none() && next_defer.is_none() {
                        rx_data.try_recv().ok()
                    } else {
                        None
                    };
                    if next_ctrl.is_none() && next_defer.is_none() && next_data.is_none() {
                        break;
                    }
                    if !coalesced {
                        if let Some(f) = single_frame.take() {
                            write_batch.extend_from_slice(&f);
                        } else if let Some(df) = batch_data_frames.first() {
                            write_batch.extend_from_slice(&df.frame);
                        }
                        coalesced = true;
                    }
                    if let Some(f) = next_ctrl.or(next_defer) {
                        total_len += f.len();
                        write_batch.extend_from_slice(&f);
                    } else if let Some(df) = next_data {
                        total_len += df.frame.len();
                        write_batch.extend_from_slice(&df.frame);
                        batch_data_frames.push(df);
                    }
                    batched += 1;
                }

                let wire_slice: &[u8] = if coalesced {
                    &write_batch
                } else if let Some(ref f) = single_frame {
                    f.as_slice()
                } else {
                    &batch_data_frames[0].frame
                };
                let write_ok = tokio::select! {
                    biased;
                    _ = shutdown_rx_w.changed() => false,
                    timed = tokio::time::timeout(FRAMED_MUX_WRITE_TIMEOUT, async {
                        wr.write_all(wire_slice).await?;
                        wr.flush().await
                    }) => matches!(timed, Ok(Ok(()))),
                };
                batch_data_frames.clear();
                if write_batch.capacity() > 64 * 1024 {
                    write_batch.clear();
                    write_batch.shrink_to(16 * 1024);
                }
                if !write_ok {
                    break;
                }
                last_tx_w.store(start_at.elapsed().as_secs(), Ordering::Release);
            }
            closed_w.store(true, Ordering::Release);
            let _ = shutdown_tx_w.send(true);
            close_all_framed_streams(&streams_w);
            let _ = tokio::time::timeout(FRAMED_MUX_SHUTDOWN_TIMEOUT, wr.shutdown()).await;
        });

        let closed_r = Arc::clone(&closed);
        let streams_r = Arc::clone(&streams);
        let tx_ctrl_r = tx_ctrl.clone();
        let tx_ctrl_ka = tx_ctrl.clone();
        let shutdown_tx_r = shutdown_tx.clone();
        let ping_slot_r = Arc::clone(&ping_ack_slot);
        let ping_notify_r = Arc::clone(&ping_ack_notify);
        let active_streams_r = Arc::clone(&active_streams);
        let last_rx_sec = Arc::new(AtomicU64::new(0));
        let rx_frames = Arc::new(AtomicU64::new(0));
        let last_rx_ka = Arc::clone(&last_rx_sec);
        let last_tx_ka = Arc::clone(&last_tx_sec);
        let rx_frames_ka = Arc::clone(&rx_frames);
        tokio::spawn(async move {
            let reader_fut = async {
                match proto {
                    MuxProtocol::Smux => {
                        run_smux_reader(
                            &mut rd,
                            &streams_r,
                            &tx_ctrl_r,
                            start_at,
                            &last_rx_sec,
                            &rx_frames,
                        )
                        .await
                    }
                    MuxProtocol::Yamux => {
                        run_yamux_reader(
                            &mut rd,
                            &streams_r,
                            &tx_ctrl_r,
                            &ping_slot_r,
                            &ping_notify_r,
                            start_at,
                            &last_rx_sec,
                            &rx_frames,
                        )
                        .await
                    }
                    MuxProtocol::H2Mux => Ok(()),
                }
            };
            tokio::pin!(reader_fut);
            let mut ka_tick = tokio::time::interval_at(
                tokio::time::Instant::now() + Duration::from_secs(10),
                Duration::from_secs(10),
            );
            ka_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut pending_ping: Option<(u64, u64)> = None;
            let mut ping_seq: u32 = 0;
            let mut last_nop_sec: u64 = 0;
            loop {
                tokio::select! {
                    _ = shutdown_rx_r.changed() => break,
                    _ = &mut reader_fut => break,
                    _ = ka_tick.tick() => {
                        let now_s = start_at.elapsed().as_secs();
                        let rx_s = last_rx_ka.load(Ordering::Acquire);
                        let frames = rx_frames_ka.load(Ordering::Acquire);
                        match proto {
                            MuxProtocol::Yamux => {
                                if let Some((sent_s, frames_at_send)) = pending_ping {
                                    if frames != frames_at_send {
                                        pending_ping = None;
                                    } else if now_s.saturating_sub(sent_s) >= FRAMED_MUX_PING_TIMEOUT_SECS {
                                        break;
                                    }
                                } else if now_s.saturating_sub(rx_s) >= FRAMED_MUX_KEEPALIVE_SECS {
                                    ping_seq = ping_seq.wrapping_add(1);
                                    let _ = tx_ctrl_ka.try_send(encode_yamux_frame(
                                        YAMUX_TYPE_PING,
                                        YAMUX_FLAG_SYN,
                                        0,
                                        ping_seq,
                                        &[],
                                    ));
                                    pending_ping = Some((now_s, frames));
                                }
                            }
                            MuxProtocol::Smux => {
                                // Tear down blackholed/dead peers regardless of active_streams
                                // (alive smux peers emit SMUX_CMD_NOP every 10s, so >=45s of RX
                                // silence indicates a dead session and avoids reusing stale pool entries).
                                if now_s.saturating_sub(rx_s) >= SMUX_DEAD_PEER_RX_SECS {
                                    break;
                                }
                                let tx_s = last_tx_ka.load(Ordering::Acquire);
                                if active_streams_r.load(Ordering::Acquire) > 0
                                    && now_s.saturating_sub(tx_s) >= SMUX_KEEPALIVE_TX_SECS
                                    && now_s.saturating_sub(last_nop_sec)
                                        >= SMUX_KEEPALIVE_TX_SECS
                                {
                                    // Emit client-side SMUX_CMD_NOP based on TX inactivity (not RX) so
                                    // download-only or quiet streams keep upstream `sing-box` alive past 30s.
                                    let _ = tx_ctrl_ka
                                        .try_send(encode_smux_frame(SMUX_CMD_NOP, 0, &[]));
                                    last_nop_sec = now_s;
                                }
                            }
                            MuxProtocol::H2Mux => {}
                        }
                    }
                }
            }
            closed_r.store(true, Ordering::Release);
            let _ = shutdown_tx_r.send(true);
            close_all_framed_streams(&streams_r);
        });

        Self {
            proto,
            // Client-initiated stream IDs are odd (1, 3, 5, ...) in both smux and yamux.
            next_sid: AtomicU32::new(1),
            tx_ctrl,
            tx_data,
            tx_defer_close,
            shutdown_tx,
            streams,
            closed,
            active_streams,
            session_rx_bytes,
        }
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        close_all_framed_streams(&self.streams);
        if self.proto == MuxProtocol::Yamux {
            let _ = self
                .tx_ctrl
                .try_send(encode_yamux_frame(YAMUX_TYPE_GO_AWAY, 0, 0, 0, &[]));
        }
        let _ = self.shutdown_tx.send(true);
    }

    async fn open_raw_stream(self: &Arc<Self>) -> Result<ProxyStream> {
        if self.closed.load(Ordering::Acquire) {
            bail!("multiplex session closed");
        }
        // Reserve tx_ctrl permit BEFORE mutating `self.streams` so cancellation/timeout never leaks an entry.
        let permit = tokio::time::timeout(MUX_HANDSHAKE_TIMEOUT, self.tx_ctrl.reserve())
            .await
            .context("multiplex session open timeout")?
            .map_err(|_| anyhow::anyhow!("multiplex session writer closed"))?;
        if self.closed.load(Ordering::Acquire) {
            bail!("multiplex session closed");
        }
        let sid = {
            let mut cur = self.next_sid.load(Ordering::Acquire);
            loop {
                if cur == 0 {
                    bail!("multiplex session stream IDs exhausted");
                }
                let next = if cur == u32::MAX { 0 } else { cur + 2 };
                match self.next_sid.compare_exchange_weak(
                    cur,
                    next,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break cur,
                    Err(actual) => cur = actual,
                }
            }
        };
        let rx = StreamRxQueue::new(Arc::clone(&self.session_rx_bytes));
        let send_window = Arc::new(AtomicU32::new(match self.proto {
            MuxProtocol::Yamux => YAMUX_INIT_WINDOW,
            MuxProtocol::Smux | MuxProtocol::H2Mux => u32::MAX,
        }));
        let send_win_notify = Arc::new(Notify::new());
        let stream_closed = Arc::new(AtomicBool::new(false));
        let syn_frame = match self.proto {
            MuxProtocol::Smux => encode_smux_frame(SMUX_CMD_SYN, sid, &[]),
            MuxProtocol::Yamux => {
                encode_yamux_frame(YAMUX_TYPE_WINDOW_UPDATE, YAMUX_FLAG_SYN, sid, 0, &[])
            }
            MuxProtocol::H2Mux => unreachable!(),
        };
        {
            let mut map = self.streams.lock().unwrap_or_else(|e| e.into_inner());
            if self.closed.load(Ordering::Acquire) {
                bail!("multiplex session closed");
            }
            map.insert(
                sid,
                FramedStreamEntry {
                    rx: Arc::clone(&rx),
                    send_window: Arc::clone(&send_window),
                    send_win_notify: Arc::clone(&send_win_notify),
                    stream_closed: Arc::clone(&stream_closed),
                },
            );
            permit.send(syn_frame);
            self.active_streams.fetch_add(1, Ordering::AcqRel);
        }

        Ok(Box::new(FramedMuxStream {
            _session: Arc::clone(self),
            proto: self.proto,
            sid,
            rx,
            read_buf: Bytes::new(),
            rx_unacked: 0,
            tx_ctrl: self.tx_ctrl.clone(),
            tx_data: self.tx_data.clone(),
            tx_defer_close: self.tx_defer_close.clone(),
            tx_in_flight: Arc::new(AtomicUsize::new(0)),
            ctrl_reserve_fut: None,
            reserve_fut: None,
            send_window,
            send_win_notify,
            win_wait: None,
            session_closed: Arc::clone(&self.closed),
            stream_closed,
            streams: Arc::clone(&self.streams),
            active_streams: Arc::clone(&self.active_streams),
            fin_sent: false,
            decremented: false,
        }) as ProxyStream)
    }
}

impl Drop for FramedMuxSession {
    fn drop(&mut self) {
        self.close();
    }
}

fn send_rx_eviction_frame(proto: MuxProtocol, tx_ctrl: &mpsc::Sender<Vec<u8>>, sid: u32) {
    let frame = match proto {
        MuxProtocol::Smux => encode_smux_frame(SMUX_CMD_FIN, sid, &[]),
        MuxProtocol::Yamux => {
            encode_yamux_frame(YAMUX_TYPE_WINDOW_UPDATE, YAMUX_FLAG_RST, sid, 0, &[])
        }
        MuxProtocol::H2Mux => return,
    };
    let _ = tx_ctrl.try_send(frame);
}

fn deliver_rx_with_hog_eviction(
    proto: MuxProtocol,
    streams: &Arc<std::sync::Mutex<HashMap<u32, FramedStreamEntry>>>,
    tx_ctrl: &mpsc::Sender<Vec<u8>>,
    sid: u32,
    rx: &Arc<StreamRxQueue>,
    mut data: Bytes,
    max_stream_bytes: usize,
) -> bool {
    loop {
        match rx.try_push_nonblocking(data, max_stream_bytes, FRAMED_MUX_SESSION_RX_BUDGET) {
            RxPushOutcome::Ok => return true,
            RxPushOutcome::StreamExceeded => {
                let removed = streams
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&sid);
                if let Some(removed) = removed {
                    removed.stream_closed.store(true, Ordering::Release);
                    removed.send_win_notify.notify_waiters();
                }
                send_rx_eviction_frame(proto, tx_ctrl, sid);
                return false;
            }
            RxPushOutcome::SessionBudgetFull(returned) => {
                data = returned;
                let candidates: Vec<(u32, Arc<StreamRxQueue>)> = {
                    let map = streams.lock().unwrap_or_else(|e| e.into_inner());
                    map.iter()
                        .filter(|&(&other_sid, _)| other_sid != sid)
                        .map(|(&other_sid, e)| (other_sid, Arc::clone(&e.rx)))
                        .collect()
                };
                let victim_sid = candidates
                    .into_iter()
                    .map(|(other_sid, other_rx)| (other_sid, other_rx.buffered_bytes()))
                    .filter(|&(_, b)| b > 0)
                    .max_by_key(|&(_, b)| b)
                    .map(|(other_sid, _)| other_sid);
                let Some(victim_sid) = victim_sid else {
                    let removed = streams
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&sid);
                    if let Some(removed) = removed {
                        removed.stream_closed.store(true, Ordering::Release);
                        removed.rx.evict_reset();
                        removed.send_win_notify.notify_waiters();
                    } else {
                        rx.evict_reset();
                    }
                    send_rx_eviction_frame(proto, tx_ctrl, sid);
                    return false;
                };
                let victim = streams
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&victim_sid);
                if let Some(victim) = victim {
                    victim.stream_closed.store(true, Ordering::Release);
                    victim.rx.evict_reset();
                    victim.send_win_notify.notify_waiters();
                    send_rx_eviction_frame(proto, tx_ctrl, victim_sid);
                }
            }
        }
    }
}

async fn run_smux_reader<R: AsyncRead + Unpin>(
    rd: &mut R,
    streams: &Arc<std::sync::Mutex<HashMap<u32, FramedStreamEntry>>>,
    tx_ctrl: &mpsc::Sender<Vec<u8>>,
    start_at: Instant,
    last_rx_sec: &AtomicU64,
    rx_frames: &AtomicU64,
) -> Result<()> {
    let mut hdr = [0u8; 8];
    loop {
        rd.read_exact(&mut hdr).await?;
        let ver = hdr[0];
        if ver != SMUX_V1_VER && ver != 2 {
            bail!("unsupported smux version {ver}");
        }
        let cmd = hdr[1];
        let len = u16::from_le_bytes([hdr[2], hdr[3]]) as usize;
        let sid = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
        let mut payload = vec![0u8; len];
        if len > 0 {
            rd.read_exact(&mut payload).await?;
        }
        last_rx_sec.store(start_at.elapsed().as_secs(), Ordering::Release);
        rx_frames.fetch_add(1, Ordering::AcqRel);
        match cmd {
            SMUX_CMD_PSH => {
                if len == 0 {
                    continue;
                }
                let rx_opt = streams
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&sid)
                    .map(|e| Arc::clone(&e.rx));
                if let Some(rx) = rx_opt {
                    let _ = deliver_rx_with_hog_eviction(
                        MuxProtocol::Smux,
                        streams,
                        tx_ctrl,
                        sid,
                        &rx,
                        Bytes::from(payload),
                        SMUX_MAX_STREAM_BUF,
                    );
                }
            }
            SMUX_CMD_FIN => {
                let removed = streams
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&sid);
                if let Some(entry) = removed {
                    entry.stream_closed.store(true, Ordering::Release);
                    entry.rx.mark_eof();
                }
            }
            // Per upstream `sagernet/smux/session.go:425`, cmdNOP is a one-way keepalive (do not echo).
            SMUX_CMD_NOP | SMUX_CMD_SYN | SMUX_CMD_UPD => {}
            other => bail!("unknown smux cmd {other}"),
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_yamux_reader<R: AsyncRead + Unpin>(
    rd: &mut R,
    streams: &Arc<std::sync::Mutex<HashMap<u32, FramedStreamEntry>>>,
    tx_ctrl: &mpsc::Sender<Vec<u8>>,
    ping_slot: &Arc<std::sync::Mutex<Option<u32>>>,
    ping_notify: &Arc<Notify>,
    start_at: Instant,
    last_rx_sec: &AtomicU64,
    rx_frames: &AtomicU64,
) -> Result<()> {
    let mut hdr = [0u8; 12];
    let yamux_rx_cap = (YAMUX_INIT_WINDOW as usize).saturating_add(65_536);
    loop {
        rd.read_exact(&mut hdr).await?;
        let ver = hdr[0];
        if ver != YAMUX_VER {
            bail!("unsupported yamux version {ver}");
        }
        let ftype = hdr[1];
        let flags = u16::from_be_bytes([hdr[2], hdr[3]]);
        let sid = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
        let length = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
        last_rx_sec.store(start_at.elapsed().as_secs(), Ordering::Release);
        rx_frames.fetch_add(1, Ordering::AcqRel);

        match ftype {
            YAMUX_TYPE_DATA => {
                let len = length as usize;
                if len > YAMUX_INIT_WINDOW as usize {
                    bail!("yamux DATA frame too large ({len})");
                }
                let mut payload = vec![0u8; len];
                if len > 0 {
                    rd.read_exact(&mut payload).await?;
                }
                if len > 0 {
                    let rx_opt = streams
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .get(&sid)
                        .map(|e| Arc::clone(&e.rx));
                    if let Some(rx) = rx_opt {
                        if !deliver_rx_with_hog_eviction(
                            MuxProtocol::Yamux,
                            streams,
                            tx_ctrl,
                            sid,
                            &rx,
                            Bytes::from(payload),
                            yamux_rx_cap,
                        ) {
                            continue;
                        }
                    } else if (flags & (YAMUX_FLAG_FIN | YAMUX_FLAG_RST)) == 0 {
                        // Notify peer immediately when data arrives for a dropped/unknown stream
                        // so `hashicorp/yamux` releases its server goroutine instead of blocking.
                        let _ = tx_ctrl.try_send(encode_yamux_frame(
                            YAMUX_TYPE_WINDOW_UPDATE,
                            YAMUX_FLAG_RST,
                            sid,
                            0,
                            &[],
                        ));
                    }
                }
                if (flags & YAMUX_FLAG_RST) != 0 {
                    if let Some(entry) = streams
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&sid)
                    {
                        entry.stream_closed.store(true, Ordering::Release);
                        entry.rx.mark_reset();
                        entry.send_win_notify.notify_waiters();
                    }
                } else if (flags & YAMUX_FLAG_FIN) != 0 {
                    let rx_opt = streams
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .get(&sid)
                        .map(|e| Arc::clone(&e.rx));
                    if let Some(rx) = rx_opt {
                        rx.mark_eof();
                    }
                }
            }
            YAMUX_TYPE_WINDOW_UPDATE => {
                if length > 0 {
                    let win_info = streams
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .get(&sid)
                        .map(|e| (Arc::clone(&e.send_window), Arc::clone(&e.send_win_notify)));
                    if let Some((win, notify)) = win_info {
                        let mut cur = win.load(Ordering::Acquire);
                        while let Err(actual) = win.compare_exchange_weak(
                            cur,
                            cur.saturating_add(length),
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        ) {
                            cur = actual;
                        }
                        notify.notify_waiters();
                    }
                }
                if (flags & YAMUX_FLAG_RST) != 0 {
                    if let Some(entry) = streams
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&sid)
                    {
                        entry.stream_closed.store(true, Ordering::Release);
                        entry.rx.mark_reset();
                        entry.send_win_notify.notify_waiters();
                    }
                } else if (flags & YAMUX_FLAG_FIN) != 0 {
                    let rx_opt = streams
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .get(&sid)
                        .map(|e| Arc::clone(&e.rx));
                    if let Some(rx) = rx_opt {
                        rx.mark_eof();
                    }
                }
            }
            YAMUX_TYPE_PING => {
                if (flags & YAMUX_FLAG_SYN) != 0 {
                    *ping_slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(length);
                    ping_notify.notify_one();
                }
            }
            YAMUX_TYPE_GO_AWAY => {
                return Ok(());
            }
            other => bail!("unknown yamux frame type {other}"),
        }
    }
}

type ReserveCtrlFut = Pin<
    Box<
        dyn std::future::Future<
                Output = Result<mpsc::OwnedPermit<Vec<u8>>, mpsc::error::SendError<()>>,
            > + Send,
    >,
>;

type ReserveDataFut = Pin<
    Box<
        dyn std::future::Future<
                Output = Result<mpsc::OwnedPermit<DataTxFrame>, mpsc::error::SendError<()>>,
            > + Send,
    >,
>;

struct FramedMuxStream {
    _session: Arc<FramedMuxSession>,
    proto: MuxProtocol,
    sid: u32,
    rx: Arc<StreamRxQueue>,
    read_buf: Bytes,
    rx_unacked: u32,
    tx_ctrl: mpsc::Sender<Vec<u8>>,
    tx_data: mpsc::Sender<DataTxFrame>,
    tx_defer_close: mpsc::Sender<DeferCloseFrame>,
    tx_in_flight: Arc<AtomicUsize>,
    ctrl_reserve_fut: Option<ReserveCtrlFut>,
    reserve_fut: Option<ReserveDataFut>,
    send_window: Arc<AtomicU32>,
    send_win_notify: Arc<Notify>,
    win_wait: Option<Pin<Box<tokio::sync::futures::OwnedNotified>>>,
    session_closed: Arc<AtomicBool>,
    stream_closed: Arc<AtomicBool>,
    streams: Arc<std::sync::Mutex<HashMap<u32, FramedStreamEntry>>>,
    active_streams: Arc<AtomicUsize>,
    fin_sent: bool,
    decremented: bool,
}

impl FramedMuxStream {
    fn maybe_send_window_update(&mut self, consumed_now: usize) {
        if self.proto != MuxProtocol::Yamux || consumed_now == 0 {
            return;
        }
        self.rx_unacked = self.rx_unacked.saturating_add(consumed_now as u32);
        let threshold = YAMUX_INIT_WINDOW / 4;
        if self.rx_unacked >= threshold && self.ctrl_reserve_fut.is_none() {
            let delta = self.rx_unacked;
            let frame = encode_yamux_frame(YAMUX_TYPE_WINDOW_UPDATE, 0, self.sid, delta, &[]);
            if self.tx_ctrl.try_send(frame).is_ok() {
                self.rx_unacked = 0;
            }
        }
    }

    /// Ensures any pending Yamux `WINDOW_UPDATE` that missed the non-blocking `try_send` fast path
    /// is asynchronously reserved and sent before `poll_read` parks on an empty `rx` queue.
    fn poll_flush_pending_window_update(&mut self, cx: &mut TaskContext<'_>) -> Poll<()> {
        if self.proto != MuxProtocol::Yamux || self.rx_unacked < YAMUX_INIT_WINDOW / 4 {
            self.ctrl_reserve_fut = None;
            return Poll::Ready(());
        }
        if self.session_closed.load(Ordering::Acquire) || self.stream_closed.load(Ordering::Acquire)
        {
            self.ctrl_reserve_fut = None;
            return Poll::Ready(());
        }
        let permit = if let Some(fut) = self.ctrl_reserve_fut.as_mut() {
            match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(p)) => {
                    self.ctrl_reserve_fut = None;
                    p
                }
                Poll::Ready(Err(_)) => {
                    self.ctrl_reserve_fut = None;
                    return Poll::Ready(());
                }
            }
        } else {
            match self.tx_ctrl.clone().try_reserve_owned() {
                Ok(p) => p,
                Err(mpsc::error::TrySendError::Closed(_)) => return Poll::Ready(()),
                Err(mpsc::error::TrySendError::Full(_)) => {
                    let mut fut: ReserveCtrlFut = Box::pin(self.tx_ctrl.clone().reserve_owned());
                    match fut.as_mut().poll(cx) {
                        Poll::Pending => {
                            self.ctrl_reserve_fut = Some(fut);
                            return Poll::Pending;
                        }
                        Poll::Ready(Ok(p)) => p,
                        Poll::Ready(Err(_)) => return Poll::Ready(()),
                    }
                }
            }
        };
        let delta = self.rx_unacked;
        self.rx_unacked = 0;
        permit.send(encode_yamux_frame(
            YAMUX_TYPE_WINDOW_UPDATE,
            0,
            self.sid,
            delta,
            &[],
        ));
        Poll::Ready(())
    }

    fn send_drop_close_best_effort(&mut self) {
        match self.proto {
            MuxProtocol::Yamux => {
                // If peer hasn't closed its read side yet (aborted/cancelled download or early drop),
                // emit RST so `hashicorp/yamux` releases the server stream immediately instead of
                // stalling 5 minutes on a full 256 KiB send window. Only take the priority `tx_ctrl`
                // fast path if THIS stream has zero DATA/FIN frames in flight; otherwise order it
                // strictly after this stream's queued frames via `tx_data` / `tx_defer_close`.
                if !self.rx.is_eof_or_reset() {
                    self.fin_sent = true;
                    let rst_frame = encode_yamux_frame(
                        YAMUX_TYPE_WINDOW_UPDATE,
                        YAMUX_FLAG_RST,
                        self.sid,
                        0,
                        &[],
                    );
                    if self.tx_in_flight.load(Ordering::Acquire) == 0 {
                        if let Err(mpsc::error::TrySendError::Full(frame)) =
                            self.tx_ctrl.try_send(rst_frame)
                        {
                            let _ = self.tx_defer_close.try_send(DeferCloseFrame {
                                frame,
                                in_flight: Arc::clone(&self.tx_in_flight),
                            });
                        }
                    } else if let Err(err) = self.tx_data.try_send(DataTxFrame {
                        frame: rst_frame,
                        in_flight: None,
                    }) {
                        let _ = self.tx_defer_close.try_send(DeferCloseFrame {
                            frame: err.into_inner().into_frame(),
                            in_flight: Arc::clone(&self.tx_in_flight),
                        });
                    }
                    return;
                }
                if self.fin_sent {
                    return;
                }
                self.fin_sent = true;
                let fin_frame =
                    encode_yamux_frame(YAMUX_TYPE_WINDOW_UPDATE, YAMUX_FLAG_FIN, self.sid, 0, &[]);
                // Never jump ahead of queued DATA frames: fall back to `tx_defer_close` gated on `tx_in_flight == 0`.
                if let Err(err) = self.tx_data.try_send(DataTxFrame {
                    frame: fin_frame,
                    in_flight: None,
                }) {
                    let _ = self.tx_defer_close.try_send(DeferCloseFrame {
                        frame: err.into_inner().into_frame(),
                        in_flight: Arc::clone(&self.tx_in_flight),
                    });
                }
            }
            MuxProtocol::Smux => {
                if self.fin_sent {
                    return;
                }
                self.fin_sent = true;
                let fin_frame = encode_smux_frame(SMUX_CMD_FIN, self.sid, &[]);
                // Never jump ahead of queued SMUX_CMD_PSH frames: fall back to `tx_defer_close` gated on `tx_in_flight == 0`.
                if let Err(err) = self.tx_data.try_send(DataTxFrame {
                    frame: fin_frame,
                    in_flight: None,
                }) {
                    let _ = self.tx_defer_close.try_send(DeferCloseFrame {
                        frame: err.into_inner().into_frame(),
                        in_flight: Arc::clone(&self.tx_in_flight),
                    });
                }
            }
            MuxProtocol::H2Mux => {}
        }
    }
}

impl Drop for FramedMuxStream {
    fn drop(&mut self) {
        self.send_drop_close_best_effort();
        self.rx.clear_and_release();
        self.streams
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.sid);
        if !self.decremented {
            self.decremented = true;
            self.active_streams.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

impl AsyncRead for FramedMuxStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.as_mut().get_mut();
        if !this.read_buf.is_empty() {
            let n = this.read_buf.len().min(buf.remaining());
            buf.put_slice(&this.read_buf[..n]);
            this.read_buf.advance(n);
            this.maybe_send_window_update(n);
            if this.ctrl_reserve_fut.is_some() {
                let _ = this.poll_flush_pending_window_update(cx);
            }
            return Poll::Ready(Ok(()));
        }
        let next_chunk = {
            let mut g = this.rx.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(chunk) = g.chunks.pop_front() {
                g.buffered_bytes = g.buffered_bytes.saturating_sub(chunk.len());
                this.rx
                    .session_rx_bytes
                    .fetch_sub(chunk.len(), Ordering::AcqRel);
                Some(Ok(chunk))
            } else if g.reset {
                Some(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "multiplex stream reset",
                )))
            } else if g.eof || this.session_closed.load(Ordering::Acquire) {
                None
            } else {
                g.waker = Some(cx.waker().clone());
                drop(g);
                // Flush any deferred Yamux WINDOW_UPDATE before parking so peer never starves at window=0.
                let _ = this.poll_flush_pending_window_update(cx);
                return Poll::Pending;
            }
        };
        match next_chunk {
            None => {
                this.ctrl_reserve_fut = None;
                Poll::Ready(Ok(()))
            }
            Some(Err(e)) => {
                this.ctrl_reserve_fut = None;
                Poll::Ready(Err(e))
            }
            Some(Ok(data)) => {
                let n = data.len().min(buf.remaining());
                buf.put_slice(&data[..n]);
                if n < data.len() {
                    this.read_buf = data.slice(n..);
                }
                this.maybe_send_window_update(n);
                if this.ctrl_reserve_fut.is_some() {
                    let _ = this.poll_flush_pending_window_update(cx);
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWrite for FramedMuxStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.as_mut().get_mut();
        if this.fin_sent
            || this.session_closed.load(Ordering::Acquire)
            || this.stream_closed.load(Ordering::Acquire)
        {
            this.reserve_fut = None;
            this.win_wait = None;
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                if this.fin_sent {
                    "multiplex stream write half closed"
                } else {
                    "multiplex session closed"
                },
            )));
        }

        // Enforce Yamux 256 KiB peer receive window without busy-spinning.
        if this.proto == MuxProtocol::Yamux {
            while this.send_window.load(Ordering::Acquire) == 0 {
                if this.session_closed.load(Ordering::Acquire)
                    || this.stream_closed.load(Ordering::Acquire)
                {
                    this.win_wait = None;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "multiplex session closed",
                    )));
                }
                let fut = this.win_wait.get_or_insert_with(|| {
                    Box::pin(Arc::clone(&this.send_win_notify).notified_owned())
                });
                fut.as_mut().enable();
                if this.send_window.load(Ordering::Acquire) > 0 {
                    this.win_wait = None;
                    break;
                }
                if this.session_closed.load(Ordering::Acquire)
                    || this.stream_closed.load(Ordering::Acquire)
                {
                    this.win_wait = None;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "multiplex session closed",
                    )));
                }
                match fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(()) => {
                        this.win_wait = None;
                    }
                }
            }
            this.win_wait = None;
        }

        // Reserve bounded data channel permit without busy-spinning or allocating frames before capacity exists.
        let permit = if let Some(fut) = this.reserve_fut.as_mut() {
            match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(p)) => {
                    this.reserve_fut = None;
                    p
                }
                Poll::Ready(Err(_)) => {
                    this.reserve_fut = None;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "multiplex session closed",
                    )));
                }
            }
        } else {
            match this.tx_data.clone().try_reserve_owned() {
                Ok(p) => p,
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "multiplex session closed",
                    )));
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    let mut fut: ReserveDataFut = Box::pin(this.tx_data.clone().reserve_owned());
                    match fut.as_mut().poll(cx) {
                        Poll::Pending => {
                            this.reserve_fut = Some(fut);
                            return Poll::Pending;
                        }
                        Poll::Ready(Ok(p)) => p,
                        Poll::Ready(Err(_)) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::BrokenPipe,
                                "multiplex session closed",
                            )));
                        }
                    }
                }
            }
        };

        let max_pay = match this.proto {
            MuxProtocol::Smux => SMUX_MAX_PAYLOAD,
            MuxProtocol::Yamux => YAMUX_MAX_PAYLOAD,
            MuxProtocol::H2Mux => SMUX_MAX_PAYLOAD,
        };
        let n = if this.proto == MuxProtocol::Yamux {
            let win = this.send_window.load(Ordering::Acquire) as usize;
            let take = buf.len().min(max_pay).min(win);
            if take == 0 {
                // Concurrent race shouldn't happen (single writer), drop permit cleanly and retry.
                drop(permit);
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            this.send_window.fetch_sub(take as u32, Ordering::AcqRel);
            take
        } else {
            buf.len().min(max_pay)
        };

        let frame = match this.proto {
            MuxProtocol::Smux => encode_smux_frame(SMUX_CMD_PSH, this.sid, &buf[..n]),
            MuxProtocol::Yamux => {
                encode_yamux_frame(YAMUX_TYPE_DATA, 0, this.sid, n as u32, &buf[..n])
            }
            MuxProtocol::H2Mux => unreachable!(),
        };
        this.tx_in_flight.fetch_add(1, Ordering::AcqRel);
        permit.send(DataTxFrame {
            frame,
            in_flight: Some(Arc::clone(&this.tx_in_flight)),
        });
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        // Upstream `smux` (`sagernet/smux`) does NOT support TCP half-close: `cmdFIN` aborts
        // server writes with EOF (`sing-mux/client.go:103-107`). Full close sends `cmdFIN` on Drop.
        if this.proto == MuxProtocol::Smux {
            this.reserve_fut = None;
            this.win_wait = None;
            return Poll::Ready(Ok(()));
        }
        if this.fin_sent {
            this.reserve_fut = None;
            this.win_wait = None;
            return Poll::Ready(Ok(()));
        }
        if this.session_closed.load(Ordering::Acquire) || this.stream_closed.load(Ordering::Acquire)
        {
            this.reserve_fut = None;
            this.win_wait = None;
            this.fin_sent = true;
            return Poll::Ready(Ok(()));
        }
        let permit = if let Some(fut) = this.reserve_fut.as_mut() {
            match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(p)) => {
                    this.reserve_fut = None;
                    p
                }
                Poll::Ready(Err(_)) => {
                    this.reserve_fut = None;
                    this.fin_sent = true;
                    return Poll::Ready(Ok(()));
                }
            }
        } else {
            match this.tx_data.clone().try_reserve_owned() {
                Ok(p) => p,
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    this.fin_sent = true;
                    return Poll::Ready(Ok(()));
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    let mut fut: ReserveDataFut = Box::pin(this.tx_data.clone().reserve_owned());
                    match fut.as_mut().poll(cx) {
                        Poll::Pending => {
                            this.reserve_fut = Some(fut);
                            return Poll::Pending;
                        }
                        Poll::Ready(Ok(p)) => p,
                        Poll::Ready(Err(_)) => {
                            this.fin_sent = true;
                            return Poll::Ready(Ok(()));
                        }
                    }
                }
            }
        };
        let frame = encode_yamux_frame(YAMUX_TYPE_WINDOW_UPDATE, YAMUX_FLAG_FIN, this.sid, 0, &[]);
        this.tx_in_flight.fetch_add(1, Ordering::AcqRel);
        permit.send(DataTxFrame {
            frame,
            in_flight: Some(Arc::clone(&this.tx_in_flight)),
        });
        this.fin_sent = true;
        Poll::Ready(Ok(()))
    }
}

// ---- `sing-mux` Lazy Stream Wrapper (validates StreamResponse on first read) ----

enum MuxRespState {
    Pending { buf: Vec<u8> },
    Ready,
}

struct SingMuxTcpStream {
    inner: ProxyStream,
    resp_state: MuxRespState,
    pending_plain: VecDeque<u8>,
}

impl AsyncRead for SingMuxTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        loop {
            if !this.pending_plain.is_empty() {
                let n = this.pending_plain.len().min(buf.remaining());
                let (s1, s2) = this.pending_plain.as_slices();
                let first = n.min(s1.len());
                buf.put_slice(&s1[..first]);
                if first < n {
                    buf.put_slice(&s2[..n - first]);
                }
                this.pending_plain.drain(..n);
                return Poll::Ready(Ok(()));
            }
            match &mut this.resp_state {
                MuxRespState::Ready => return Pin::new(&mut this.inner).poll_read(cx, buf),
                MuxRespState::Pending { buf: rbuf } => {
                    let mut tmp = [0u8; 512];
                    let mut rb = ReadBuf::new(&mut tmp);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let filled = rb.filled();
                            if filled.is_empty() {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "EOF waiting for sing-mux stream response",
                                )));
                            }
                            if rbuf.len().saturating_add(filled.len()) > MAX_MUX_RESP_BUF {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "sing-mux stream response exceeded maximum size",
                                )));
                            }
                            rbuf.extend_from_slice(filled);
                            if rbuf[0] == STATUS_SUCCESS {
                                if rbuf.len() > 1 {
                                    this.pending_plain.extend(&rbuf[1..]);
                                }
                                this.resp_state = MuxRespState::Ready;
                                continue;
                            }
                            if rbuf[0] != STATUS_ERROR {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!("invalid sing-mux stream status {}", rbuf[0]),
                                )));
                            }
                            // Decode uvarint error message length starting at rbuf[1..] (max 10 bytes)
                            let mut pos = 1usize;
                            let mut val = 0u64;
                            let mut shift = 0u32;
                            let mut decoded = false;
                            while pos < rbuf.len() && pos <= 10 {
                                let b = rbuf[pos];
                                pos += 1;
                                if shift == 63 && b > 1 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "sing-mux error uvarint overflow",
                                    )));
                                }
                                val |= u64::from(b & 0x7f) << shift;
                                if b & 0x80 == 0 {
                                    decoded = true;
                                    break;
                                }
                                shift += 7;
                            }
                            if !decoded && pos > 10 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "sing-mux error uvarint exceeds 10 bytes",
                                )));
                            }
                            if decoded {
                                if val > 4096 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "sing-mux error message too long",
                                    )));
                                }
                                let mlen = val as usize;
                                if rbuf.len() >= pos + mlen {
                                    let msg = String::from_utf8_lossy(&rbuf[pos..pos + mlen]);
                                    return Poll::Ready(Err(io::Error::other(format!(
                                        "sing-mux remote error: {msg}"
                                    ))));
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

impl AsyncWrite for SingMuxTcpStream {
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

// ---- `sing-mux` UDP PacketStream (single-target or PacketAddr multi-target) ----

struct CancelSafeUdpWriter {
    wr: tokio::io::WriteHalf<ProxyStream>,
    pending: Bytes,
    pos: usize,
}

impl CancelSafeUdpWriter {
    fn new(wr: tokio::io::WriteHalf<ProxyStream>) -> Self {
        Self {
            wr,
            pending: Bytes::new(),
            pos: 0,
        }
    }

    async fn flush_pending(&mut self) -> io::Result<()> {
        while self.pos < self.pending.len() {
            let n = self.wr.write(&self.pending[self.pos..]).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "sing-mux UDP writer returned 0 bytes",
                ));
            }
            self.pos += n;
        }
        if !self.pending.is_empty() {
            self.pending = Bytes::new();
            self.pos = 0;
        }
        Ok(())
    }
}

struct SingMuxUdpStream {
    rd: Mutex<crate::replay::ReplayReader<tokio::io::ReadHalf<ProxyStream>>>,
    wr: Mutex<CancelSafeUdpWriter>,
    resp_checked: AtomicBool,
    packet_addr: bool,
    fixed_target: TargetAddr,
}

impl PacketStream for SingMuxUdpStream {
    fn send_to<'a>(
        &'a self,
        data: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            if data.len() > MAX_MUX_FRAME_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "sing-mux UDP packet exceeds 65535 bytes",
                ));
            }
            let mut pkt = BytesMut::with_capacity(32 + data.len());
            if self.packet_addr {
                let mut addr_buf = Vec::with_capacity(24);
                encode_socksaddr(target, &mut addr_buf)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
                pkt.extend_from_slice(&addr_buf);
            }
            pkt.extend_from_slice(&(data.len() as u16).to_be_bytes());
            pkt.extend_from_slice(data);

            let mut wr = self.wr.lock().await;
            wr.flush_pending().await?;
            wr.pending = pkt.freeze();
            wr.pos = 0;
            wr.flush_pending().await?;
            wr.wr.flush().await?;
            Ok(data.len())
        })
    }

    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, TargetAddr)>> {
        Box::pin(async move {
            let mut rd = self.rd.lock().await;
            if !self.resp_checked.load(Ordering::Acquire) {
                rd.begin();
                read_stream_response(&mut *rd)
                    .await
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                rd.commit();
                self.resp_checked.store(true, Ordering::Release);
            }
            rd.begin();
            let src = if self.packet_addr {
                read_socksaddr(&mut *rd)
                    .await
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?
            } else {
                self.fixed_target.clone()
            };
            let len = rd.read_u16().await? as usize;
            let mut data = vec![0u8; len];
            if len > 0 {
                rd.read_exact(&mut data).await?;
            }
            rd.commit();
            let n = len.min(buf.len());
            buf[..n].copy_from_slice(&data[..n]);
            Ok((n, src))
        })
    }
}

// ---- Pooled `sing-mux` Client Manager ----

enum MuxSessionKind {
    H2(H2MuxSession),
    Framed(Arc<FramedMuxSession>),
}

impl MuxSessionKind {
    fn is_usable(&self) -> bool {
        match self {
            Self::H2(h) => !h.closed.load(Ordering::Acquire),
            Self::Framed(f) => {
                !f.closed.load(Ordering::Acquire) && f.next_sid.load(Ordering::Acquire) != 0
            }
        }
    }

    fn close(&self) {
        match self {
            Self::H2(h) => {
                h.closed.store(true, Ordering::Release);
            }
            Self::Framed(f) => f.close(),
        }
    }

    fn active_streams(&self) -> usize {
        match self {
            Self::H2(h) => h.active_streams.load(Ordering::Acquire),
            Self::Framed(f) => f.active_streams.load(Ordering::Acquire),
        }
    }

    async fn open_raw_stream(&self) -> Result<ProxyStream> {
        match self {
            Self::H2(h) => h.open_raw_stream().await,
            Self::Framed(f) => f.open_raw_stream().await,
        }
    }
}

struct PooledMuxSession {
    epoch: u32,
    sess: Arc<MuxSessionKind>,
}

pub struct MuxPool {
    opts: MuxOptions,
    sessions: Mutex<Vec<PooledMuxSession>>,
    net_epoch: AtomicU32,
}

impl MuxPool {
    pub fn new(opts: MuxOptions) -> Self {
        Self {
            opts,
            sessions: Mutex::new(Vec::new()),
            net_epoch: AtomicU32::new(0),
        }
    }

    pub fn options(&self) -> &MuxOptions {
        &self.opts
    }

    /// Invalidates cached multiplex sessions on host network change so the next dial
    /// establishes a fresh transport underlay immediately without aborting live streams.
    pub fn on_network_change(&self) {
        self.net_epoch.fetch_add(1, Ordering::AcqRel);
        let evicted = if let Ok(mut guard) = self.sessions.try_lock() {
            let cur_epoch = self.net_epoch.load(Ordering::Acquire);
            let mut removed = Vec::new();
            let mut i = 0;
            while i < guard.len() {
                if guard[i].epoch != cur_epoch || !guard[i].sess.is_usable() {
                    removed.push(guard.swap_remove(i));
                } else {
                    i += 1;
                }
            }
            removed
        } else {
            Vec::new()
        };
        drop(evicted);
    }

    async fn evict_session(&self, sess: &Arc<MuxSessionKind>) {
        let mut guard = self.sessions.lock().await;
        guard.retain(|e| !Arc::ptr_eq(&e.sess, sess) && e.sess.is_usable());
    }

    async fn acquire_session<F, Fut>(
        &self,
        dial_underlay: &F,
        force_new: bool,
    ) -> Result<(Arc<MuxSessionKind>, bool)>
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = Result<ProxyStream>>,
    {
        let dial_epoch = self.net_epoch.load(Ordering::Acquire);
        if !force_new {
            let mut guard = self.sessions.lock().await;
            // Dropping stale-epoch entries from the pool releases the pool's Arc so truly idle
            // sessions close via Drop without prematurely closing a session between acquire and open.
            guard.retain(|e| e.sess.is_usable() && e.epoch == dial_epoch);
            if let Some(best) = guard.iter().min_by_key(|e| e.sess.active_streams()) {
                let active = best.sess.active_streams();
                let at_conn_cap =
                    self.opts.max_connections > 0 && guard.len() >= self.opts.max_connections;
                let should_reuse = if self.opts.max_streams > 0 {
                    active < self.opts.max_streams || at_conn_cap
                } else {
                    active < self.opts.min_streams || at_conn_cap
                };
                if should_reuse {
                    return Ok((Arc::clone(&best.sess), true));
                }
            }
        }

        // Dial underlay & complete `sing-mux` handshake OUTSIDE pool lock so DNS/detour cannot deadlock.
        let mut underlay = dial_underlay().await?;
        let req_hdr = encode_sing_mux_request_header(self.opts.protocol, self.opts.padding);
        tokio::time::timeout(MUX_HANDSHAKE_TIMEOUT, async {
            underlay
                .write_all(&req_hdr)
                .await
                .context("write sing-mux v1 request header")?;
            underlay.flush().await?;
            Ok::<(), anyhow::Error>(())
        })
        .await
        .context("sing-mux v1 request header timeout")??;

        let transport: ProxyStream = if self.opts.padding {
            Box::new(SingMuxPaddingStream::new(underlay))
        } else {
            underlay
        };

        let sess = Arc::new(match self.opts.protocol {
            MuxProtocol::H2Mux => MuxSessionKind::H2(H2MuxSession::connect(transport).await?),
            MuxProtocol::Smux | MuxProtocol::Yamux => MuxSessionKind::Framed(Arc::new(
                FramedMuxSession::start(self.opts.protocol, transport),
            )),
        });

        let mut guard = self.sessions.lock().await;
        let cur_epoch = self.net_epoch.load(Ordering::Acquire);
        guard.retain(|e| e.sess.is_usable() && e.epoch == cur_epoch);
        if cur_epoch != dial_epoch {
            return Ok((sess, false));
        }
        if self.opts.max_connections > 0
            && guard.len() >= self.opts.max_connections
            && let Some(existing) = guard
                .iter()
                .min_by_key(|e| e.sess.active_streams())
                .map(|e| Arc::clone(&e.sess))
        {
            // Another concurrent cold-start dial already filled the pool to `max_connections`.
            drop(guard);
            sess.close();
            return Ok((existing, true));
        }
        guard.push(PooledMuxSession {
            epoch: dial_epoch,
            sess: Arc::clone(&sess),
        });
        Ok((sess, false))
    }

    pub async fn dial_tcp<F, Fut>(
        &self,
        target: &TargetAddr,
        dial_underlay: F,
    ) -> Result<ProxyStream>
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = Result<ProxyStream>>,
    {
        let hdr = encode_stream_request(false, false, target)?;
        for attempt in 0..2 {
            let (sess, reused) = self.acquire_session(&dial_underlay, attempt == 1).await?;
            let open_res: Result<ProxyStream> =
                tokio::time::timeout(MUX_HANDSHAKE_TIMEOUT, async {
                    let mut raw = sess.open_raw_stream().await?;
                    raw.write_all(&hdr).await?;
                    raw.flush().await?;
                    Ok(raw)
                })
                .await
                .context("sing-mux stream open timeout")
                .and_then(|r| r);
            match open_res {
                Ok(raw) => {
                    return Ok(Box::new(SingMuxTcpStream {
                        inner: raw,
                        resp_state: MuxRespState::Pending {
                            buf: Vec::with_capacity(64),
                        },
                        pending_plain: VecDeque::new(),
                    }) as ProxyStream);
                }
                Err(e) => {
                    self.evict_session(&sess).await;
                    if !reused || attempt == 1 {
                        return Err(e);
                    }
                }
            }
        }
        unreachable!()
    }

    pub async fn dial_udp<F, Fut>(
        &self,
        target: &TargetAddr,
        packet_addr: bool,
        dial_underlay: F,
    ) -> Result<Box<dyn PacketStream>>
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = Result<ProxyStream>>,
    {
        // Match upstream `sagernet/sing-mux` (`protocol.go:EncodeStreamRequest`): always pass the
        // actual initial `target` in `StreamRequest.Destination` even when `FLAG_ADDR` (`packet_addr`)
        // is set, so `sing-box` outbound `ListenPacket` receives a valid routable destination instead
        // of trying to DNS-resolve `sp.mux.sing-box.arpa`.
        let hdr = encode_stream_request(true, packet_addr, target)?;
        for attempt in 0..2 {
            let (sess, reused) = self.acquire_session(&dial_underlay, attempt == 1).await?;
            let open_res: Result<ProxyStream> =
                tokio::time::timeout(MUX_HANDSHAKE_TIMEOUT, async {
                    let mut raw = sess.open_raw_stream().await?;
                    raw.write_all(&hdr).await?;
                    raw.flush().await?;
                    Ok(raw)
                })
                .await
                .context("sing-mux stream open timeout")
                .and_then(|r| r);
            match open_res {
                Ok(raw) => {
                    let (rd, wr) = tokio::io::split(raw);
                    return Ok(Box::new(SingMuxUdpStream {
                        rd: Mutex::new(crate::replay::ReplayReader::new(rd)),
                        wr: Mutex::new(CancelSafeUdpWriter::new(wr)),
                        resp_checked: AtomicBool::new(false),
                        packet_addr,
                        fixed_target: target.clone(),
                    }));
                }
                Err(e) => {
                    self.evict_session(&sess).await;
                    if !reused || attempt == 1 {
                        return Err(e);
                    }
                }
            }
        }
        unreachable!()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn read_sing_mux_server_header<R: AsyncRead + Unpin>(r: &mut R) -> (u8, bool) {
        let ver = r.read_u8().await.unwrap();
        assert_eq!(ver, SING_MUX_VERSION_1);
        let proto = r.read_u8().await.unwrap();
        let pad = r.read_u8().await.unwrap() != 0;
        if pad {
            let plen = r.read_u16().await.unwrap() as usize;
            let mut skip = vec![0u8; plen];
            r.read_exact(&mut skip).await.unwrap();
        }
        (proto, pad)
    }

    #[tokio::test]
    async fn sing_mux_padding_stream_roundtrips_more_than_16_frames() {
        let (cli_io, srv_io) = tokio::io::duplex(65_536);
        let mut cli = SingMuxPaddingStream::new(cli_io);
        let mut srv = SingMuxPaddingStream::new(srv_io);

        let srv_task = tokio::spawn(async move {
            for i in 0u8..20 {
                let mut buf = [0u8; 16];
                srv.read_exact(&mut buf).await.unwrap();
                assert_eq!(buf, [i; 16]);
                srv.write_all(&[i ^ 0xff; 16]).await.unwrap();
                srv.flush().await.unwrap();
            }
        });

        for i in 0u8..20 {
            cli.write_all(&[i; 16]).await.unwrap();
            cli.flush().await.unwrap();
            let mut reply = [0u8; 16];
            cli.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, [i ^ 0xff; 16]);
        }
        srv_task.await.unwrap();
    }

    #[tokio::test]
    async fn sing_mux_h2mux_with_padding_multiplexes_tcp_and_udp_streams() {
        let (cli_io, mut srv_io) = tokio::io::duplex(65_536);
        let srv_task = tokio::spawn(async move {
            let (proto, pad) = read_sing_mux_server_header(&mut srv_io).await;
            assert_eq!(proto, PROTO_H2MUX);
            assert!(pad);
            let padded = SingMuxPaddingStream::new(srv_io);
            let mut h2_srv = h2::server::handshake(padded).await.unwrap();
            while let Some(Ok((req, mut respond))) = h2_srv.accept().await {
                assert_eq!(req.method(), http::Method::CONNECT);
                let mut recv = req.into_body();
                let mut send = respond
                    .send_response(http::Response::new(()), false)
                    .unwrap();
                tokio::spawn(async move {
                    let first = recv.data().await.unwrap().unwrap();
                    let _ = recv.flow_control().release_capacity(first.len());
                    let flags = u16::from_be_bytes([first[0], first[1]]);
                    // Verify StreamRequest.Destination carries the real target (never sp.mux.sing-box.arpa)
                    let mut req_cur = std::io::Cursor::new(&first[2..]);
                    let req_dst = read_socksaddr(&mut req_cur).await.unwrap();
                    assert_ne!(
                        req_dst,
                        sing_mux_target(),
                        "StreamRequest.Destination must not be sp.mux.sing-box.arpa"
                    );
                    // Send statusSuccess (0x00)
                    send.send_data(Bytes::from_static(&[0x00]), false).unwrap();
                    if (flags & FLAG_UDP) != 0 {
                        assert_eq!(flags, FLAG_UDP | FLAG_ADDR);
                        assert_eq!(req_dst, TargetAddr::Ip("8.8.8.8:53".parse().unwrap()));
                        // Echo all UDP PacketAddr frames until client finishes
                        while let Some(Ok(pkt)) = recv.data().await {
                            let _ = recv.flow_control().release_capacity(pkt.len());
                            if !pkt.is_empty() {
                                send.send_data(pkt, false).unwrap();
                            }
                        }
                        let _ = send.send_data(Bytes::new(), true);
                    } else {
                        // Echo TCP data
                        while let Some(Ok(chunk)) = recv.data().await {
                            let _ = recv.flow_control().release_capacity(chunk.len());
                            send.send_data(chunk, false).unwrap();
                        }
                        let _ = send.send_data(Bytes::new(), true);
                    }
                });
            }
        });

        let pool = MuxPool::new(MuxOptions {
            protocol: MuxProtocol::H2Mux,
            max_connections: 1,
            min_streams: 4,
            max_streams: 0,
            padding: true,
        });
        let underlay_slot = Mutex::new(Some(Box::new(cli_io) as ProxyStream));

        // Stream 1: TCP echo
        let target = TargetAddr::Domain("example.com".to_string(), 443);
        let mut s1 = pool
            .dial_tcp(&target, || async {
                underlay_slot
                    .lock()
                    .await
                    .take()
                    .ok_or_else(|| anyhow::anyhow!("expected reuse"))
            })
            .await
            .unwrap();
        s1.write_all(b"hello-h2mux").await.unwrap();
        s1.flush().await.unwrap();
        let mut r1 = [0u8; 11];
        s1.read_exact(&mut r1).await.unwrap();
        assert_eq!(&r1, b"hello-h2mux");
        s1.shutdown().await.unwrap();

        // Stream 2 (reuses SAME pooled H2 session!): multi-target UDP PacketAddr echo
        let dst1 = TargetAddr::Ip("8.8.8.8:53".parse().unwrap());
        let dst2 = TargetAddr::Ip("1.1.1.1:53".parse().unwrap());
        let udp = pool
            .dial_udp(&dst1, true, || async {
                bail!("must reuse existing pooled H2Mux session")
            })
            .await
            .unwrap();
        udp.send_to(b"dns-ping-1", &dst1).await.unwrap();
        let mut rbuf = [0u8; 64];
        let (n, src) = udp.recv_from(&mut rbuf).await.unwrap();
        assert_eq!(src, dst1);
        assert_eq!(&rbuf[..n], b"dns-ping-1");

        udp.send_to(b"dns-ping-2", &dst2).await.unwrap();
        let (n2, src2) = udp.recv_from(&mut rbuf).await.unwrap();
        assert_eq!(src2, dst2);
        assert_eq!(&rbuf[..n2], b"dns-ping-2");

        drop(s1);
        drop(udp);
        drop(pool);
        let _ = tokio::time::timeout(Duration::from_secs(2), srv_task).await;
    }

    #[tokio::test]
    async fn sing_mux_smux_v1_and_yamux_v0_flow_control_and_error_guards() {
        // 1. smux v1 (strictly version == 1, never sends v2 CMD_UPD)
        let (cli_io, mut srv_io) = tokio::io::duplex(65_536);
        let srv_smux = tokio::spawn(async move {
            let (proto, pad) = read_sing_mux_server_header(&mut srv_io).await;
            assert_eq!(proto, PROTO_SMUX);
            assert!(!pad);
            let mut hdr = [0u8; 8];
            let mut seen_meta = false;
            loop {
                if srv_io.read_exact(&mut hdr).await.is_err() {
                    break;
                }
                assert_eq!(hdr[0], SMUX_V1_VER, "sing-box requires smux version 1");
                let cmd = hdr[1];
                assert_ne!(cmd, SMUX_CMD_UPD, "smux v1 must not emit v2 CMD_UPD");
                let len = u16::from_le_bytes([hdr[2], hdr[3]]) as usize;
                let sid = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
                let mut body = vec![0u8; len];
                if len > 0 {
                    srv_io.read_exact(&mut body).await.unwrap();
                }
                if cmd == SMUX_CMD_PSH {
                    if !seen_meta {
                        seen_meta = true;
                        let resp = encode_smux_frame(SMUX_CMD_PSH, sid, &[STATUS_SUCCESS]);
                        srv_io.write_all(&resp).await.unwrap();
                    } else {
                        let echo = encode_smux_frame(SMUX_CMD_PSH, sid, &body);
                        srv_io.write_all(&echo).await.unwrap();
                    }
                    srv_io.flush().await.unwrap();
                } else if cmd == SMUX_CMD_FIN {
                    break;
                }
            }
        });

        let pool = MuxPool::new(MuxOptions {
            protocol: MuxProtocol::Smux,
            max_connections: 1,
            min_streams: 4,
            max_streams: 0,
            padding: false,
        });
        let smux_slot = std::sync::Mutex::new(Some(Box::new(cli_io) as ProxyStream));
        let mut s = pool
            .dial_tcp(&TargetAddr::Ip("1.1.1.1:80".parse().unwrap()), || {
                let st = smux_slot.lock().unwrap().take();
                async move { st.ok_or_else(|| anyhow::anyhow!("underlay already taken")) }
            })
            .await
            .unwrap();
        s.write_all(b"smux-ok").await.unwrap();
        s.flush().await.unwrap();
        // Client half-close (`shutdown()`) MUST NOT emit SMUX_CMD_FIN so server response arrives cleanly!
        s.shutdown().await.unwrap();
        let mut buf = [0u8; 7];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"smux-ok");
        drop(s);
        let _ = tokio::time::timeout(Duration::from_secs(2), srv_smux).await;

        // 2. yamux v0 with strict 256 KiB receive window enforcement (>300 KiB upload requires WINDOW_UPDATE!)
        let (cli2, mut srv2) = tokio::io::duplex(512 * 1024);
        let srv_yamux = tokio::spawn(async move {
            let (proto, _) = read_sing_mux_server_header(&mut srv2).await;
            assert_eq!(proto, PROTO_YAMUX);
            let mut hdr = [0u8; 12];
            let mut seen_meta = false;
            let mut peer_win = YAMUX_INIT_WINDOW as usize;
            let mut total_payload = 0usize;
            loop {
                if srv2.read_exact(&mut hdr).await.is_err() {
                    break;
                }
                let ftype = hdr[1];
                let flags = u16::from_be_bytes([hdr[2], hdr[3]]);
                let sid = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
                let len = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
                if ftype == YAMUX_TYPE_DATA {
                    // Enforce hashicorp/yamux strict recvWindow check!
                    assert!(
                        len <= peer_win,
                        "yamux client exceeded recvWindow (got {len}, rem {peer_win})"
                    );
                    peer_win -= len;
                    let mut body = vec![0u8; len];
                    if len > 0 {
                        srv2.read_exact(&mut body).await.unwrap();
                    }
                    if !seen_meta {
                        seen_meta = true;
                        let resp =
                            encode_yamux_frame(YAMUX_TYPE_DATA, 0, sid, 1, &[STATUS_SUCCESS]);
                        srv2.write_all(&resp).await.unwrap();
                    } else {
                        total_payload += body.len();
                        let echo =
                            encode_yamux_frame(YAMUX_TYPE_DATA, 0, sid, body.len() as u32, &body);
                        srv2.write_all(&echo).await.unwrap();
                    }
                    // Grant fresh window credit once half the initial window is consumed
                    if peer_win <= (YAMUX_INIT_WINDOW as usize) / 2 {
                        let credit = (YAMUX_INIT_WINDOW as usize) - peer_win;
                        peer_win += credit;
                        let wu = encode_yamux_frame(
                            YAMUX_TYPE_WINDOW_UPDATE,
                            0,
                            sid,
                            credit as u32,
                            &[],
                        );
                        srv2.write_all(&wu).await.unwrap();
                    }
                    srv2.flush().await.unwrap();
                } else if (flags & YAMUX_FLAG_FIN) != 0 {
                    break;
                }
            }
            assert_eq!(total_payload, 300 * 1024);
        });

        let pool2 = MuxPool::new(MuxOptions {
            protocol: MuxProtocol::Yamux,
            max_connections: 1,
            min_streams: 4,
            max_streams: 0,
            padding: false,
        });
        let yamux_slot = std::sync::Mutex::new(Some(Box::new(cli2) as ProxyStream));
        let s2 = pool2
            .dial_tcp(&TargetAddr::Ip("1.1.1.1:80".parse().unwrap()), || {
                let st = yamux_slot.lock().unwrap().take();
                async move { st.ok_or_else(|| anyhow::anyhow!("underlay already taken")) }
            })
            .await
            .unwrap();
        let big: Vec<u8> = (0..300 * 1024).map(|i| (i % 251) as u8).collect();
        let (mut rd2, mut wr2) = tokio::io::split(s2);
        let big_send = big.clone();
        let writer_task = tokio::spawn(async move {
            wr2.write_all(&big_send).await.unwrap();
            wr2.flush().await.unwrap();
            wr2.shutdown().await.unwrap();
        });
        let mut got2 = vec![0u8; big.len()];
        rd2.read_exact(&mut got2).await.unwrap();
        writer_task.await.unwrap();
        assert_eq!(got2, big);
        let _ = tokio::time::timeout(Duration::from_secs(3), srv_yamux).await;

        // 3. Malformed 11-byte continuation uvarint in SingMuxTcpStream must fail immediately (no OOM)
        let (cli_bad, mut srv_bad) = tokio::io::duplex(1024);
        tokio::spawn(async move {
            let mut bad = vec![STATUS_ERROR];
            bad.extend_from_slice(&[0x80u8; 16]);
            let _ = srv_bad.write_all(&bad).await;
        });
        let mut bad_stream = SingMuxTcpStream {
            inner: Box::new(cli_bad),
            resp_state: MuxRespState::Pending {
                buf: Vec::with_capacity(64),
            },
            pending_plain: VecDeque::new(),
        };
        let mut b1 = [0u8; 8];
        let err = bad_stream.read(&mut b1).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn mux_pool_network_change_invalidates_cached_sessions_and_dials_fresh() {
        let pool = MuxPool::new(MuxOptions {
            protocol: MuxProtocol::Smux,
            max_connections: 2,
            min_streams: 4,
            max_streams: 0,
            padding: false,
        });
        let dial_count = Arc::new(AtomicUsize::new(0));
        let target = TargetAddr::Ip("1.1.1.1:80".parse().unwrap());

        let dial_fn = || {
            let cnt = Arc::clone(&dial_count);
            async move {
                cnt.fetch_add(1, Ordering::AcqRel);
                let (cli, mut srv) = tokio::io::duplex(64 * 1024);
                tokio::spawn(async move {
                    let mut req_hdr = [0u8; 3];
                    if srv.read_exact(&mut req_hdr).await.is_err() {
                        return;
                    }
                    let mut got_req: std::collections::HashSet<u32> =
                        std::collections::HashSet::new();
                    let mut fh = [0u8; 8];
                    while srv.read_exact(&mut fh).await.is_ok() {
                        let cmd = fh[1];
                        let len = u16::from_le_bytes([fh[2], fh[3]]) as usize;
                        let sid = u32::from_le_bytes([fh[4], fh[5], fh[6], fh[7]]);
                        let mut body = vec![0u8; len];
                        if len > 0 && srv.read_exact(&mut body).await.is_err() {
                            break;
                        }
                        if cmd == SMUX_CMD_SYN {
                            let ok = encode_smux_frame(SMUX_CMD_PSH, sid, &[STATUS_SUCCESS]);
                            if srv.write_all(&ok).await.is_err() {
                                break;
                            }
                            let _ = srv.flush().await;
                        } else if cmd == SMUX_CMD_PSH && !body.is_empty() && !got_req.insert(sid) {
                            let echo = encode_smux_frame(SMUX_CMD_PSH, sid, &body);
                            if srv.write_all(&echo).await.is_err() {
                                break;
                            }
                            let _ = srv.flush().await;
                        }
                    }
                });
                Ok(Box::new(cli) as ProxyStream)
            }
        };

        let mut s1 = pool.dial_tcp(&target, dial_fn).await.unwrap();
        let s2 = pool.dial_tcp(&target, dial_fn).await.unwrap();
        assert_eq!(dial_count.load(Ordering::Acquire), 1);

        // Simulate WAN/PPPoE reconnect: cached session is invalidated for new dials without killing s1/s2
        pool.on_network_change();
        let mut s3 = pool.dial_tcp(&target, dial_fn).await.unwrap();
        assert_eq!(dial_count.load(Ordering::Acquire), 2);

        // Active stream s1 from the evicted pre-flap session MUST still roundtrip data cleanly!
        s1.write_all(b"OLD").await.unwrap();
        s1.flush().await.unwrap();
        let mut old_buf = [0u8; 3];
        s1.read_exact(&mut old_buf).await.unwrap();
        assert_eq!(&old_buf, b"OLD");

        // Also verify mid-dial network change does NOT immediately kill the freshly dialed stream
        let pool_mid = Arc::new(MuxPool::new(MuxOptions {
            protocol: MuxProtocol::Smux,
            max_connections: 2,
            min_streams: 4,
            max_streams: 0,
            padding: false,
        }));
        let pool_mid_c = Arc::clone(&pool_mid);
        let mut s_mid = pool_mid
            .dial_tcp(&target, || {
                let p = Arc::clone(&pool_mid_c);
                async move {
                    // Network changes mid-dial before session is cached!
                    p.on_network_change();
                    let (cli, mut srv) = tokio::io::duplex(64 * 1024);
                    tokio::spawn(async move {
                        let mut req_hdr = [0u8; 3];
                        if srv.read_exact(&mut req_hdr).await.is_err() {
                            return;
                        }
                        let mut got_req: std::collections::HashSet<u32> =
                            std::collections::HashSet::new();
                        let mut fh = [0u8; 8];
                        while srv.read_exact(&mut fh).await.is_ok() {
                            let cmd = fh[1];
                            let len = u16::from_le_bytes([fh[2], fh[3]]) as usize;
                            let sid = u32::from_le_bytes([fh[4], fh[5], fh[6], fh[7]]);
                            let mut body = vec![0u8; len];
                            if len > 0 && srv.read_exact(&mut body).await.is_err() {
                                break;
                            }
                            if cmd == SMUX_CMD_SYN {
                                let ok = encode_smux_frame(SMUX_CMD_PSH, sid, &[STATUS_SUCCESS]);
                                if srv.write_all(&ok).await.is_err() {
                                    break;
                                }
                                let _ = srv.flush().await;
                            } else if cmd == SMUX_CMD_PSH
                                && !body.is_empty()
                                && !got_req.insert(sid)
                            {
                                let echo = encode_smux_frame(SMUX_CMD_PSH, sid, &body);
                                if srv.write_all(&echo).await.is_err() {
                                    break;
                                }
                                let _ = srv.flush().await;
                            }
                        }
                    });
                    Ok(Box::new(cli) as ProxyStream)
                }
            })
            .await
            .unwrap();
        s_mid.write_all(b"MID").await.unwrap();
        s_mid.flush().await.unwrap();
        let mut mid_buf = [0u8; 3];
        s_mid.read_exact(&mut mid_buf).await.unwrap();
        assert_eq!(&mid_buf, b"MID");

        // Confirm s3 on the new post-flap session also roundtrips cleanly
        s3.write_all(b"NEW").await.unwrap();
        s3.flush().await.unwrap();
        let mut new_buf = [0u8; 3];
        s3.read_exact(&mut new_buf).await.unwrap();
        assert_eq!(&new_buf, b"NEW");
        drop((s1, s2, s3, s_mid));
    }

    #[tokio::test]
    async fn sing_mux_udp_cancel_after_stream_response_preserves_first_packet() {
        let (cli, mut srv) = tokio::io::duplex(4096);
        let (rd, wr) = tokio::io::split(Box::new(cli) as ProxyStream);
        let fixed = TargetAddr::from_host_port("1.1.1.1", 53);
        let udp = SingMuxUdpStream {
            rd: tokio::sync::Mutex::new(crate::replay::ReplayReader::new(rd)),
            wr: tokio::sync::Mutex::new(CancelSafeUdpWriter::new(wr)),
            resp_checked: AtomicBool::new(false),
            packet_addr: false,
            fixed_target: fixed.clone(),
        };

        // Server writes stream response STATUS_SUCCESS (0x00) + 1 byte of the 2-byte UDP len,
        // then pauses so `recv_from` is cancelled mid-packet after `resp_checked` flips true.
        let writer = tokio::spawn(async move {
            srv.write_all(&[STATUS_SUCCESS, 0x00]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(80)).await;
            srv.write_all(&[0x05]).await.unwrap();
            srv.write_all(b"HELLO").await.unwrap();
        });

        let mut buf = [0u8; 32];
        assert!(
            tokio::time::timeout(Duration::from_millis(25), udp.recv_from(&mut buf))
                .await
                .is_err()
        );
        assert!(udp.resp_checked.load(Ordering::Acquire));

        let (n, src) = udp.recv_from(&mut buf).await.unwrap();
        assert_eq!(src, fixed);
        assert_eq!(&buf[..n], b"HELLO");
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn stream_rx_queue_enforces_session_budget_and_padding_releases_write_buf() {
        let session_bytes = Arc::new(AtomicUsize::new(0));
        let q1 = StreamRxQueue::new(Arc::clone(&session_bytes));
        let q2 = StreamRxQueue::new(Arc::clone(&session_bytes));
        assert!(matches!(
            q1.try_push_nonblocking(Bytes::from(vec![1u8; 64]), 128, 100),
            RxPushOutcome::Ok
        ));
        assert_eq!(session_bytes.load(Ordering::Acquire), 64);
        // Second stream pushing 40 bytes exceeds shared 100-byte session cap -> reports SessionBudgetFull
        // without resetting innocent q2 so caller can evict hogging sibling q1.
        assert!(matches!(
            q2.try_push_nonblocking(Bytes::from(vec![2u8; 40]), 128, 100),
            RxPushOutcome::SessionBudgetFull(_)
        ));
        assert_eq!(session_bytes.load(Ordering::Acquire), 64);
        // Overflowing q1 (64 + 80 > 128) must immediately release q1's 64 bytes so siblings aren't starved.
        assert!(matches!(
            q1.try_push_nonblocking(Bytes::from(vec![1u8; 80]), 128, 100),
            RxPushOutcome::StreamExceeded
        ));
        assert_eq!(session_bytes.load(Ordering::Acquire), 0);
        // Subsequent clear_and_release / Drop on already-released q1 must not underflow.
        q1.clear_and_release();
        assert_eq!(session_bytes.load(Ordering::Acquire), 0);

        // SingMuxPaddingStream releases write_buf heap allocation once padding phase completes.
        let (cli, mut srv) = tokio::io::duplex(256 * 1024);
        let drain = tokio::spawn(async move {
            let mut sink = [0u8; 4096];
            while let Ok(n) = srv.read(&mut sink).await {
                if n == 0 {
                    break;
                }
            }
        });
        let mut pad_stream = SingMuxPaddingStream::new(Box::new(cli) as ProxyStream);
        for _ in 0..SING_MUX_FIRST_PADDINGS {
            pad_stream.write_all(&[0x55u8; 1024]).await.unwrap();
        }
        pad_stream.flush().await.unwrap();
        assert_eq!(
            pad_stream.write_buf.capacity(),
            0,
            "write_buf capacity must be freed after SING_MUX_FIRST_PADDINGS frames"
        );
        drop(pad_stream);
        drain.await.unwrap();
    }

    #[tokio::test]
    async fn mux_pool_on_network_change_evicts_idle_sessions_immediately() {
        let pool = MuxPool::new(MuxOptions {
            protocol: MuxProtocol::Yamux,
            max_connections: 2,
            min_streams: 4,
            max_streams: 0,
            padding: false,
        });
        let (cli, _srv) = tokio::io::duplex(8192);
        let sess = Arc::new(MuxSessionKind::Framed(Arc::new(FramedMuxSession::start(
            MuxProtocol::Yamux,
            Box::new(cli) as ProxyStream,
        ))));
        let weak = Arc::downgrade(&sess);
        pool.sessions
            .lock()
            .await
            .push(PooledMuxSession { epoch: 0, sess });
        assert_eq!(pool.sessions.lock().await.len(), 1);

        pool.on_network_change();
        assert_eq!(pool.sessions.lock().await.len(), 0);
        assert!(
            weak.upgrade().is_none(),
            "idle MuxSessionKind must be dropped immediately on_network_change"
        );
    }
}
