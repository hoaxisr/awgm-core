//! Cancel-safe framing helper for UDP-over-stream `recv_from` implementations.
//!
//! `recv_from` futures are routinely dropped mid-flight by `tokio::select!` / `timeout`
//! (idle timers in TUN, tproxy, SOCKS relays). A frame parser built from several sequential
//! `read_exact` calls loses the bytes it already consumed when that happens, and the stream
//! falls out of sync forever. [`ReplayReader`] records every byte read between [`begin`] and
//! [`commit`]; if a parse is abandoned, the next [`begin`] replays the recorded bytes first, so
//! the parser restarts from the frame boundary without touching its logic.
//!
//! [`begin`]: ReplayReader::begin
//! [`commit`]: ReplayReader::commit

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

/// Upper bound on one in-flight frame (u16 payload + address/header overhead).
const MAX_REPLAY_FRAME: usize = 64 * 1024 + 1024;

/// Cancel-safe framed writer for UDP-over-stream `send_to` implementations.
///
/// If a `send_to` future is dropped mid-write (for example by `tokio::select!`, a timeout,
/// or aborting a handshake emitter task), a plain `write_all` leaves a truncated frame on
/// the underlying byte stream, permanently desynchronizing framing for all subsequent
/// datagrams on the same live UDP tunnel. `CancelSafeFrameWriter` retains the partially
/// written frame inside the writer state and drains its remaining suffix before encoding
/// or writing the next frame.
pub(crate) struct CancelSafeFrameWriter<W> {
    inner: W,
    pending: Vec<u8>,
    pos: usize,
    needs_flush: bool,
}

impl<W> CancelSafeFrameWriter<W> {
    pub(crate) fn new(inner: W) -> Self {
        Self {
            inner,
            pending: Vec::new(),
            pos: 0,
            needs_flush: false,
        }
    }
}

impl<W: AsyncWrite + Unpin> CancelSafeFrameWriter<W> {
    /// Finishes any previously interrupted frame or pending flush, encodes the next frame into the
    /// internal buffer via `build`, writes it completely, and flushes `inner`.
    pub(crate) async fn write_frame_with<F>(&mut self, build: F) -> io::Result<()>
    where
        F: FnOnce(&mut Vec<u8>) -> io::Result<()>,
    {
        self.drain_pending().await?;
        self.pending.clear();
        self.pos = 0;
        if let Err(e) = build(&mut self.pending) {
            self.pending.clear();
            self.pos = 0;
            return Err(e);
        }
        self.needs_flush = true;
        self.drain_pending().await
    }

    async fn drain_pending(&mut self) -> io::Result<()> {
        while self.pos < self.pending.len() {
            match self.inner.write(&self.pending[self.pos..]).await {
                Ok(0) => {
                    if self.pos == 0 {
                        self.pending.clear();
                        self.needs_flush = false;
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "UDP-over-stream writer returned 0 bytes",
                    ));
                }
                Ok(n) => self.pos += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                    tokio::task::yield_now().await;
                    continue;
                }
                Err(e) => {
                    if self.pos == 0 {
                        self.pending.clear();
                        self.needs_flush = false;
                    }
                    return Err(e);
                }
            }
        }
        if !self.pending.is_empty() {
            self.pending.clear();
            self.pos = 0;
            if self.pending.capacity() > 4096 {
                self.pending.shrink_to(2048);
            }
        }
        if self.needs_flush {
            loop {
                match self.inner.flush().await {
                    Ok(()) => {
                        self.needs_flush = false;
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                        tokio::task::yield_now().await;
                        continue;
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(())
    }
}

pub(crate) struct ReplayReader<R> {
    inner: R,
    rec: Vec<u8>,
    pos: usize,
    active: bool,
}

impl<R> ReplayReader<R> {
    pub(crate) fn new(inner: R) -> Self {
        Self {
            inner,
            rec: Vec::new(),
            pos: 0,
            active: false,
        }
    }

    /// Starts (or, after a cancelled attempt, restarts) parsing one frame.
    pub(crate) fn begin(&mut self) {
        if !self.active {
            self.rec.clear();
            self.active = true;
        }
        self.pos = 0;
    }

    /// Marks the current frame as fully consumed.
    pub(crate) fn commit(&mut self) {
        self.active = false;
        self.rec.clear();
        self.pos = 0;
        if self.rec.capacity() > 4096 {
            self.rec.shrink_to(4096);
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for ReplayReader<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.pos < this.rec.len() {
            let avail = &this.rec[this.pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            this.pos += n;
            return Poll::Ready(Ok(()));
        }
        let before = buf.filled().len();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                if this.active {
                    let new = &buf.filled()[before..];
                    if this.rec.len() + new.len() > MAX_REPLAY_FRAME {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "UDP-over-stream frame exceeds replay limit",
                        )));
                    }
                    this.rec.extend_from_slice(new);
                    this.pos = this.rec.len();
                }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn cancelled_frame_is_replayed_from_boundary() {
        let (mut tx, rx) = tokio::io::duplex(64);
        let mut r = ReplayReader::new(rx);

        // First attempt: header arrives, body does not -> cancelled by timeout.
        tx.write_all(&[0x00, 0x03]).await.unwrap();
        r.begin();
        let attempt = async {
            let len = r.read_u16().await? as usize;
            let mut body = vec![0u8; len];
            r.read_exact(&mut body).await?;
            Ok::<_, io::Error>(body)
        };
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(20), attempt)
                .await
                .is_err()
        );

        // Body arrives; the restarted parse must see the whole frame again.
        tx.write_all(b"abc").await.unwrap();
        r.begin();
        let len = r.read_u16().await.unwrap() as usize;
        let mut body = vec![0u8; len];
        r.read_exact(&mut body).await.unwrap();
        r.commit();
        assert_eq!(body, b"abc");

        // Next frame parses independently.
        tx.write_all(&[0x00, 0x01, b'z']).await.unwrap();
        r.begin();
        let len = r.read_u16().await.unwrap() as usize;
        let mut body = vec![0u8; len];
        r.read_exact(&mut body).await.unwrap();
        r.commit();
        assert_eq!(body, b"z");
    }

    #[tokio::test]
    async fn cancel_safe_frame_writer_preserves_framing_after_mid_write_cancel() {
        let (tx, mut rx) = tokio::io::duplex(4);
        let mut w = CancelSafeFrameWriter::new(tx);

        // First frame (10 bytes) writes 4 bytes into duplex(4) then stalls -> cancelled by timeout.
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(20),
                w.write_frame_with(|buf| {
                    buf.extend_from_slice(&8u16.to_be_bytes());
                    buf.extend_from_slice(b"12345678");
                    Ok(())
                }),
            )
            .await
            .is_err()
        );
        assert_eq!(w.pos, 4);
        assert_eq!(w.pending.len(), 10);

        // Drain reader in background while sending a second frame; the interrupted first frame
        // must be finished cleanly before the second frame begins.
        let reader = tokio::spawn(async move {
            let mut frames = Vec::new();
            for _ in 0..2 {
                let len = rx.read_u16().await.unwrap() as usize;
                let mut body = vec![0u8; len];
                rx.read_exact(&mut body).await.unwrap();
                frames.push(body);
            }
            frames
        });

        w.write_frame_with(|buf| {
            buf.extend_from_slice(&4u16.to_be_bytes());
            buf.extend_from_slice(b"WXYZ");
            Ok(())
        })
        .await
        .unwrap();

        // A build error after partial push must not pollute `pending` for subsequent frames.
        let err = w
            .write_frame_with(|buf| {
                buf.extend_from_slice(b"garbage");
                Err(io::Error::new(io::ErrorKind::InvalidInput, "bad frame"))
            })
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(w.pending.is_empty());

        let frames = reader.await.unwrap();
        assert_eq!(frames, vec![b"12345678".to_vec(), b"WXYZ".to_vec()]);
    }

    #[tokio::test]
    async fn cancel_safe_frame_writer_retries_interrupted_and_finishes_cancelled_flush() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        struct MockWriter {
            buf: Vec<u8>,
            flushed: Vec<u8>,
            eintr_writes: Arc<AtomicUsize>,
            eintr_flushes: Arc<AtomicUsize>,
            block_flush: Arc<AtomicBool>,
            fail_next_write: Arc<AtomicBool>,
        }

        impl AsyncWrite for MockWriter {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                src: &[u8],
            ) -> Poll<io::Result<usize>> {
                if self.fail_next_write.swap(false, Ordering::AcqRel) {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "fail0")));
                }
                if self
                    .eintr_writes
                    .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
                    .is_ok()
                {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::Interrupted)));
                }
                self.buf.extend_from_slice(src);
                Poll::Ready(Ok(src.len()))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                if self.block_flush.load(Ordering::Acquire) {
                    return Poll::Pending;
                }
                if self
                    .eintr_flushes
                    .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
                    .is_ok()
                {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::Interrupted)));
                }
                let this = self.get_mut();
                this.flushed.extend_from_slice(&this.buf);
                this.buf.clear();
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                self.poll_flush(cx)
            }
        }

        let eintr_writes = Arc::new(AtomicUsize::new(2));
        let eintr_flushes = Arc::new(AtomicUsize::new(1));
        let block_flush = Arc::new(AtomicBool::new(true));
        let fail_next_write = Arc::new(AtomicBool::new(false));
        let mut w = CancelSafeFrameWriter::new(MockWriter {
            buf: Vec::new(),
            flushed: Vec::new(),
            eintr_writes: Arc::clone(&eintr_writes),
            eintr_flushes: Arc::clone(&eintr_flushes),
            block_flush: Arc::clone(&block_flush),
            fail_next_write: Arc::clone(&fail_next_write),
        });

        // 1. Write retries Interrupted twice, buffers frame1, then stalls and cancels in flush().
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(20),
                w.write_frame_with(|b| {
                    b.extend_from_slice(b"frame1");
                    Ok(())
                }),
            )
            .await
            .is_err()
        );
        assert!(w.pending.is_empty());
        assert!(w.needs_flush);
        assert!(w.inner.flushed.is_empty());

        // 2. Unblock flush; next call fails in `build()` AFTER `drain_pending()` -> frame1 MUST
        //    already be flushed (including retrying EINTR on flush)!
        block_flush.store(false, Ordering::Release);
        let err = w
            .write_frame_with(|_| Err(io::Error::new(io::ErrorKind::InvalidInput, "bad target")))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(!w.needs_flush);
        assert_eq!(w.inner.flushed, b"frame1");

        // 3. A non-Interrupted write error at pos == 0 rolls back `pending` & `needs_flush` cleanly.
        fail_next_write.store(true, Ordering::Release);
        let err2 = w
            .write_frame_with(|b| {
                b.extend_from_slice(b"dropped");
                Ok(())
            })
            .await
            .unwrap_err();
        assert_eq!(err2.kind(), io::ErrorKind::BrokenPipe);
        assert!(w.pending.is_empty());
        assert!(!w.needs_flush);

        w.write_frame_with(|b| {
            b.extend_from_slice(b"frame2");
            Ok(())
        })
        .await
        .unwrap();
        assert_eq!(w.inner.flushed, b"frame1frame2");
    }
}
