use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Buf, BytesMut};
use http::{Method, Request};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const MAX_HEAD: usize = 64 * 1024;

pub(crate) enum Framing {
    Length(usize),
    Chunked,
}

fn canonical(name: &str) -> String {
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
    {
        return name.to_string();
    }
    let mut up = true;
    name.chars()
        .map(|c| {
            let c = if up {
                c.to_ascii_uppercase()
            } else {
                c.to_ascii_lowercase()
            };
            up = c == '-';
            c
        })
        .collect()
}

fn clean(v: &str) -> String {
    v.replace(['\r', '\n'], " ").trim().to_string()
}

pub(crate) fn encode_head(
    req: &Request<()>,
    framing: Option<Framing>,
    transport_extra: bool,
) -> Vec<u8> {
    let uri = req.uri();
    let target = uri.path_and_query().map_or("/", |p| p.as_str());
    let host = uri.authority().map_or("", |a| a.as_str());
    let mut out = format!("{} {} HTTP/1.1\r\nHost: {}\r\n", req.method(), target, host);
    let h = req.headers();
    match h.get("user-agent") {
        Some(v) => {
            let ua = clean(v.to_str().unwrap_or(""));
            if !ua.is_empty() {
                out.push_str(&format!("User-Agent: {ua}\r\n"));
            }
        }
        None => out.push_str("User-Agent: Go-http-client/1.1\r\n"),
    }
    match framing {
        Some(Framing::Chunked) => out.push_str("Transfer-Encoding: chunked\r\n"),
        Some(Framing::Length(n))
            if n > 0 || matches!(*req.method(), Method::POST | Method::PUT | Method::PATCH) =>
        {
            out.push_str(&format!("Content-Length: {n}\r\n"));
        }
        Some(Framing::Length(_)) => {}
        None => {}
    }
    let mut keys: Vec<String> = h
        .keys()
        .map(|k| k.as_str())
        .filter(|k| {
            !matches!(
                *k,
                "host" | "user-agent" | "content-length" | "transfer-encoding" | "trailer"
            )
        })
        .map(canonical)
        .collect();
    keys.sort();
    keys.dedup();
    for k in &keys {
        for v in h.get_all(k.as_str()) {
            out.push_str(&format!("{k}: {}\r\n", clean(v.to_str().unwrap_or(""))));
        }
    }
    if transport_extra {
        out.push_str("Connection: close\r\n");
    }
    out.push_str("\r\n");
    out.into_bytes()
}

enum Body {
    Head,
    Length(u64),
    ChunkSize,
    ChunkData(u64),
    ChunkEnd,
    Trailer,
    ToEof,
    Done,
}

pub(crate) struct H1Reader<R> {
    inner: R,
    buf: BytesMut,
    state: Body,
    eof: bool,
    close: bool,
    trailer_bytes: usize,
    received_bytes: bool,
}

pub(crate) fn status_error(status: u16) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "XHTTP server returned HTTP {}",
            http::StatusCode::from_u16(status)
                .map_or_else(|_| status.to_string(), |s| s.to_string())
        ),
    )
}

fn bad(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("XHTTP HTTP/1.1: {msg}"))
}

fn find(buf: &[u8], pat: &[u8]) -> Option<usize> {
    buf.windows(pat.len()).position(|w| w == pat)
}

pub(crate) struct Head {
    pub(crate) status: u16,
    framing: Body,
    close: bool,
}

fn parse_head(head: &[u8]) -> io::Result<Head> {
    let text = std::str::from_utf8(head).map_err(|_| bad("response head is not text"))?;
    let mut lines = text.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let mut parts = status_line.splitn(3, ' ');
    let proto = parts.next().unwrap_or("");
    if !proto.starts_with("HTTP/1.") {
        return Err(bad("malformed status line"));
    }
    let is_http10 = proto == "HTTP/1.0";
    let status = parts
        .next()
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or_else(|| bad("malformed status code"))?;
    let mut has_te = false;
    let mut last_te_chunked = false;
    let mut length: Option<u64> = None;
    let mut conn_close = false;
    let mut conn_keep_alive = false;
    for line in lines {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let v = v.trim();
        if k.eq_ignore_ascii_case("transfer-encoding") {
            has_te = true;
            let mut saw_token = false;
            for tok in v.split(',').map(str::trim).filter(|t| !t.is_empty()) {
                saw_token = true;
                last_te_chunked = tok.eq_ignore_ascii_case("chunked");
            }
            if !saw_token {
                last_te_chunked = false;
            }
        } else if k.eq_ignore_ascii_case("content-length") {
            if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                return Err(bad("bad content-length"));
            }
            let n = v.parse::<u64>().map_err(|_| bad("bad content-length"))?;
            if let Some(prev) = length
                && prev != n
            {
                return Err(bad("conflicting content-length"));
            }
            length = Some(n);
        } else if k.eq_ignore_ascii_case("connection") {
            for tok in v.split(',').map(str::trim) {
                if tok.eq_ignore_ascii_case("close") {
                    conn_close = true;
                } else if tok.eq_ignore_ascii_case("keep-alive") {
                    conn_keep_alive = true;
                }
            }
        }
    }
    // RFC 9112 §6.3: Transfer-Encoding overrides Content-Length; if the final
    // coding is not `chunked`, the message is delimited by EOF rather than CL.
    let framing = if has_te {
        if last_te_chunked {
            Body::ChunkSize
        } else {
            Body::ToEof
        }
    } else if let Some(n) = length {
        Body::Length(n)
    } else {
        Body::ToEof
    };
    let close = conn_close || (is_http10 && !conn_keep_alive) || matches!(framing, Body::ToEof);
    Ok(Head {
        status,
        framing,
        close,
    })
}

impl<R: AsyncRead + Unpin> H1Reader<R> {
    pub(crate) fn new(inner: R) -> Self {
        Self {
            inner,
            buf: BytesMut::new(),
            state: Body::Head,
            eof: false,
            close: false,
            trailer_bytes: 0,
            received_bytes: false,
        }
    }

    pub(crate) fn should_close(&self) -> bool {
        self.close || self.eof
    }

    pub(crate) fn has_trailing_bytes(&self) -> bool {
        !self.buf.is_empty()
    }

    pub(crate) fn saw_bytes(&self) -> bool {
        self.received_bytes
    }

    fn maybe_reset_empty_buf(&mut self) {
        if self.buf.is_empty() && self.buf.try_reclaim(16_385) {
            self.buf = BytesMut::new();
        }
    }

    fn fill(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        self.maybe_reset_empty_buf();
        const READ_CHUNK: usize = 8192;
        if self.buf.capacity() - self.buf.len() < READ_CHUNK {
            self.buf.reserve(READ_CHUNK);
        }
        let old_len = self.buf.len();
        let spare = self.buf.spare_capacity_mut();
        let read_cap = spare.len().min(READ_CHUNK);
        let expected_ptr = spare.as_ptr() as *const u8;
        let mut rb = ReadBuf::uninit(&mut spare[..read_cap]);
        match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
            Poll::Ready(Ok(())) => {
                let filled = rb.filled();
                let n = filled.len();
                if n == 0 {
                    self.eof = true;
                } else {
                    self.received_bytes = true;
                    if filled.as_ptr() == expected_ptr && n <= read_cap {
                        // SAFETY: `poll_read` initialized `n` bytes at `spare[..n]` via `ReadBuf::uninit`.
                        unsafe {
                            self.buf.set_len(old_len + n);
                        }
                    } else {
                        let copy = filled.to_vec();
                        self.buf.extend_from_slice(&copy);
                    }
                }
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    pub(crate) fn poll_head(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<u16>> {
        loop {
            if let Some(end) = find(&self.buf, b"\r\n\r\n") {
                let head = self.buf.split_to(end + 4);
                let h = parse_head(&head[..end])?;
                drop(head);
                self.maybe_reset_empty_buf();
                self.state = h.framing;
                self.close = h.close;
                return Poll::Ready(Ok(h.status));
            }
            if self.buf.len() > MAX_HEAD {
                return Poll::Ready(Err(bad("response head too large")));
            }
            if self.eof {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "XHTTP HTTP/1.1: connection closed before the response",
                )));
            }
            if let Err(e) = std::task::ready!(self.fill(cx)) {
                return Poll::Ready(Err(e));
            }
        }
    }

    fn take(&mut self, out: &mut ReadBuf<'_>, limit: u64) -> usize {
        let n = (out.remaining() as u64)
            .min(limit)
            .min(self.buf.len() as u64) as usize;
        out.put_slice(&self.buf[..n]);
        self.buf.advance(n);
        self.maybe_reset_empty_buf();
        n
    }

    pub(crate) fn poll_body(
        &mut self,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            match self.state {
                Body::Head => {
                    let status = std::task::ready!(self.poll_head(cx))?;
                    if status != 200 {
                        self.state = Body::Done;
                        return Poll::Ready(Err(status_error(status)));
                    }
                }
                Body::Done => return Poll::Ready(Ok(())),
                Body::Length(0) => self.state = Body::Done,
                Body::Length(left) | Body::ChunkData(left) => {
                    if self.buf.is_empty() {
                        if self.eof {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "XHTTP HTTP/1.1: body cut short",
                            )));
                        }
                        std::task::ready!(self.fill(cx))?;
                        continue;
                    }
                    let n = self.take(out, left) as u64;
                    self.state = match self.state {
                        Body::Length(_) => Body::Length(left - n),
                        _ if left == n => Body::ChunkEnd,
                        _ => Body::ChunkData(left - n),
                    };
                    return Poll::Ready(Ok(()));
                }
                Body::ToEof => {
                    if self.buf.is_empty() {
                        if self.eof {
                            self.state = Body::Done;
                            continue;
                        }
                        std::task::ready!(self.fill(cx))?;
                        continue;
                    }
                    self.take(out, u64::MAX);
                    return Poll::Ready(Ok(()));
                }
                Body::ChunkSize => {
                    let Some(end) = find(&self.buf, b"\r\n") else {
                        if self.eof || self.buf.len() > 4096 {
                            return Poll::Ready(Err(bad("bad chunk size line")));
                        }
                        std::task::ready!(self.fill(cx))?;
                        continue;
                    };
                    let line = self.buf.split_to(end + 2);
                    let hex = std::str::from_utf8(&line[..end])
                        .ok()
                        .and_then(|l| l.split(';').next())
                        .map(str::trim)
                        .filter(|h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_hexdigit()))
                        .and_then(|h| u64::from_str_radix(h, 16).ok())
                        .ok_or_else(|| bad("bad chunk size"))?;
                    drop(line);
                    self.maybe_reset_empty_buf();
                    self.state = if hex == 0 {
                        Body::Trailer
                    } else {
                        Body::ChunkData(hex)
                    };
                }
                Body::ChunkEnd => {
                    if self.buf.len() < 2 {
                        if self.eof {
                            return Poll::Ready(Err(bad("chunk without its CRLF")));
                        }
                        std::task::ready!(self.fill(cx))?;
                        continue;
                    }
                    if &self.buf[..2] != b"\r\n" {
                        return Poll::Ready(Err(bad("chunk without its CRLF")));
                    }
                    self.buf.advance(2);
                    self.state = Body::ChunkSize;
                }
                Body::Trailer => {
                    let Some(end) = find(&self.buf, b"\r\n") else {
                        if self.trailer_bytes.saturating_add(self.buf.len()) > MAX_HEAD {
                            return Poll::Ready(Err(bad("trailer too large")));
                        }
                        if self.eof {
                            self.state = Body::Done;
                            continue;
                        }
                        std::task::ready!(self.fill(cx))?;
                        continue;
                    };
                    self.trailer_bytes = self.trailer_bytes.saturating_add(end + 2);
                    if self.trailer_bytes > MAX_HEAD {
                        return Poll::Ready(Err(bad("trailer too large")));
                    }
                    self.buf.advance(end + 2);
                    self.maybe_reset_empty_buf();
                    if end == 0 {
                        self.state = Body::Done;
                    }
                }
            }
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for H1Reader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.get_mut().poll_body(cx, out)
    }
}

pub(crate) struct ChunkedWriter {
    inner: Box<dyn AsyncWrite + Send + Unpin>,
    pending: BytesMut,
    finished: bool,
}

impl ChunkedWriter {
    pub(crate) fn new(inner: Box<dyn AsyncWrite + Send + Unpin>) -> Self {
        Self {
            inner,
            pending: BytesMut::new(),
            finished: false,
        }
    }

    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.pending.is_empty() {
            let n = std::task::ready!(Pin::new(&mut self.inner).poll_write(cx, &self.pending))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.pending.advance(n);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for ChunkedWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        std::task::ready!(me.drain(cx))?;
        if me.finished {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = data.len().min(64 * 1024);
        me.pending
            .extend_from_slice(format!("{n:x}\r\n").as_bytes());
        me.pending.extend_from_slice(&data[..n]);
        me.pending.extend_from_slice(b"\r\n");
        let _ = me.drain(cx)?;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        std::task::ready!(me.drain(cx))?;
        Pin::new(&mut me.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        if !me.finished {
            std::task::ready!(me.drain(cx))?;
            me.finished = true;
            me.pending.extend_from_slice(b"0\r\n\r\n");
        }
        std::task::ready!(me.drain(cx))?;
        Pin::new(&mut me.inner).poll_flush(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn req(method: &str, uri: &str, headers: &[(&str, &str)]) -> Request<()> {
        let mut b = Request::builder().method(method).uri(uri);
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        b.body(()).unwrap()
    }

    #[test]
    fn heads_are_written_in_go_request_write_order() {
        let r = req(
            "POST",
            "http://a.test:8080/x/sid?b=2",
            &[
                ("x-padding", "XXX"),
                ("user-agent", " UA 1 "),
                ("content-type", "application/grpc"),
                ("cookie", "k=v"),
                ("content-length", "9"),
            ],
        );
        assert_eq!(
            String::from_utf8(encode_head(&r, Some(Framing::Chunked), true)).unwrap(),
            "POST /x/sid?b=2 HTTP/1.1\r\nHost: a.test:8080\r\nUser-Agent: UA 1\r\nTransfer-Encoding: chunked\r\nContent-Type: application/grpc\r\nCookie: k=v\r\nX-Padding: XXX\r\nConnection: close\r\n\r\n"
        );
        let g = req("GET", "http://a.test/d/", &[("sec-ch-ua-mobile", "?0")]);
        assert_eq!(
            String::from_utf8(encode_head(&g, None, true)).unwrap(),
            "GET /d/ HTTP/1.1\r\nHost: a.test\r\nUser-Agent: Go-http-client/1.1\r\nSec-Ch-Ua-Mobile: ?0\r\nConnection: close\r\n\r\n"
        );
    }

    #[test]
    fn packet_posts_carry_content_length_like_go_transfer_writer() {
        let p = req("POST", "http://a.test/x/s/0", &[("user-agent", "U")]);
        assert_eq!(
            String::from_utf8(encode_head(&p, Some(Framing::Length(0)), false)).unwrap(),
            "POST /x/s/0 HTTP/1.1\r\nHost: a.test\r\nUser-Agent: U\r\nContent-Length: 0\r\n\r\n"
        );
        let g = req(
            "GET",
            "http://a.test/x/s/0",
            &[("user-agent", "U"), ("accept-encoding", "br")],
        );
        assert_eq!(
            String::from_utf8(encode_head(&g, Some(Framing::Length(0)), true)).unwrap(),
            "GET /x/s/0 HTTP/1.1\r\nHost: a.test\r\nUser-Agent: U\r\nAccept-Encoding: br\r\nConnection: close\r\n\r\n"
        );
        let d = req("DELETE", "http://a.test/x", &[("user-agent", "U")]);
        assert_eq!(
            String::from_utf8(encode_head(&d, Some(Framing::Length(0)), false)).unwrap(),
            "DELETE /x HTTP/1.1\r\nHost: a.test\r\nUser-Agent: U\r\n\r\n"
        );
        let b = req("PUT", "http://a.test/x", &[("user-agent", "")]);
        assert_eq!(
            String::from_utf8(encode_head(&b, Some(Framing::Length(5)), false)).unwrap(),
            "PUT /x HTTP/1.1\r\nHost: a.test\r\nContent-Length: 5\r\n\r\n"
        );
    }

    async fn body_of(wire: &'static [u8], split: usize) -> io::Result<Vec<u8>> {
        let (mut w, r) = tokio::io::duplex(64);
        tokio::spawn(async move {
            for part in wire.chunks(split) {
                if w.write_all(part).await.is_err() {
                    return;
                }
                tokio::task::yield_now().await;
            }
        });
        let mut rd = H1Reader::new(Box::new(r));
        let mut out = Vec::new();
        rd.read_to_end(&mut out).await?;
        Ok(out)
    }

    #[tokio::test]
    async fn response_bodies_decode_by_chunks_length_or_close() {
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX: y\r\n\r\n5;ext=1\r\nhello\r\nA\r\n0123456789\r\n0\r\nT: 1\r\n\r\nGARBAGE";
        for split in [1, 3, 7, 1000] {
            assert_eq!(body_of(chunked, split).await.unwrap(), b"hello0123456789");
        }
        let len = b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\nabcdEXTRA";
        assert_eq!(body_of(len, 2).await.unwrap(), b"abcd");
        let close = b"HTTP/1.0 200 OK\r\n\r\nuntil-close";
        assert_eq!(body_of(close, 4).await.unwrap(), b"until-close");
    }

    #[tokio::test]
    async fn bad_status_and_cut_bodies_are_errors() {
        let e = body_of(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n", 100)
            .await
            .unwrap_err();
        assert_eq!(e.to_string(), "XHTTP server returned HTTP 404 Not Found");
        let e = body_of(b"HTTP/1.1 204 No Content\r\n\r\n", 100)
            .await
            .unwrap_err();
        assert!(e.to_string().contains("204"), "{e}");
        let e = body_of(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabc", 100)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof);
        let e = body_of(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabcXX",
            100,
        )
        .await
        .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        assert!(
            body_of(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nab",
                100
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn chunked_writer_frames_writes_and_ends_with_a_zero_chunk() {
        let (w, mut r) = tokio::io::duplex(1024);
        let mut cw = ChunkedWriter::new(Box::new(w));
        cw.write_all(b"hello").await.unwrap();
        cw.write_all(&[b'z'; 26]).await.unwrap();
        cw.shutdown().await.unwrap();
        drop(cw);
        let mut got = Vec::new();
        r.read_to_end(&mut got).await.unwrap();
        let mut want = b"5\r\nhello\r\n1a\r\n".to_vec();
        want.extend_from_slice(&[b'z'; 26]);
        want.extend_from_slice(b"\r\n0\r\n\r\n");
        assert_eq!(got, want);
    }

    #[tokio::test]
    async fn framing_hardening_rejects_plus_signs_te_cl_desync_and_trailer_flood() {
        // Leading '+' in Content-Length and chunk size must be rejected.
        assert!(
            body_of(b"HTTP/1.1 200 OK\r\nContent-Length: +4\r\n\r\nabcd", 100)
                .await
                .is_err()
        );
        assert!(
            body_of(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n+3\r\nabc\r\n0\r\n\r\n",
                100
            )
            .await
            .is_err()
        );
        // Transfer-Encoding followed by non-chunked TE must NOT fall back to Content-Length.
        let h = parse_head(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: identity\r\nContent-Length: 2",
        )
        .unwrap();
        assert!(matches!(h.framing, Body::ToEof));
        assert!(h.close);

        // Connection: close and HTTP/1.0 without keep-alive set close=true.
        assert!(
            parse_head(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close")
                .unwrap()
                .close
        );
        assert!(
            parse_head(b"HTTP/1.0 200 OK\r\nContent-Length: 0")
                .unwrap()
                .close
        );
        assert!(
            !parse_head(b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive")
                .unwrap()
                .close
        );

        // Cumulative trailer lines exceeding MAX_HEAD must error instead of spinning.
        let mut flood = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n".to_vec();
        for _ in 0..8500 {
            flood.extend_from_slice(b"X-T: 123\r\n");
        }
        flood.extend_from_slice(b"\r\n");
        let (mut w, r) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let _ = w.write_all(&flood).await;
        });
        let mut rd = H1Reader::new(Box::new(r));
        let mut out = Vec::new();
        let err = rd.read_to_end(&mut out).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn h1_reader_direct_fill_parses_large_body_and_resets_oversized_buf() {
        // Real >16 KiB response head forces `rd.buf` to grow past 16 KiB during live reads, then
        // draining head + body via `split_to()`/`advance()` must release the oversized backing allocation.
        let payload = vec![0x5au8; 32_768];
        let pad_header = "X-Pad: ".to_string() + &"a".repeat(20_000) + "\r\n";
        let mut raw = format!(
            "HTTP/1.1 200 OK\r\n{pad_header}Content-Length: {}\r\n\r\n",
            payload.len()
        )
        .into_bytes();
        raw.extend_from_slice(&payload);
        let (mut w, r) = tokio::io::duplex(65_536);
        tokio::spawn(async move {
            let _ = w.write_all(&raw).await;
            let _ = w.shutdown().await;
        });
        let mut rd = H1Reader::new(Box::new(r));
        let mut out = Vec::new();
        rd.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, payload);
        assert!(rd.buf.is_empty());
        assert!(
            !rd.buf.try_reclaim(16_385),
            "oversized empty H1Reader BytesMut must release its backing allocation after draining"
        );

        // Chunked response with >16 KiB header + trailing `0\r\n\r\n` must also release on Body::Trailer -> Body::Done.
        let chunked_raw =
            format!("HTTP/1.1 200 OK\r\n{pad_header}Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
                .into_bytes();
        let (mut w2, r2) = tokio::io::duplex(65_536);
        tokio::spawn(async move {
            let _ = w2.write_all(&chunked_raw).await;
            let _ = w2.shutdown().await;
        });
        let mut rd2 = H1Reader::new(Box::new(r2));
        let mut out2 = Vec::new();
        rd2.read_to_end(&mut out2).await.unwrap();
        assert!(out2.is_empty());
        assert!(rd2.buf.is_empty());
        assert!(
            !rd2.buf.try_reclaim(16_385),
            "Body::Trailer -> Body::Done must release oversized H1Reader BytesMut"
        );
    }
}
