use std::collections::VecDeque;
use std::fmt;
use std::io::{self, Write};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::config::SCOUT_VERSION;

#[cfg(target_pointer_width = "64")]
const SCOUT_STDOUT_QUEUE_CAP: usize = 512;
#[cfg(not(target_pointer_width = "64"))]
const SCOUT_STDOUT_QUEUE_CAP: usize = 256;
const SCOUT_STDOUT_THREAD_STACK: usize = 128 * 1024;
const SCOUT_FINISH_FLUSH_TIMEOUT: Duration = Duration::from_secs(5);

/// Returned when writing or flushing NDJSON output to stdout fails (maps to exit code `3`).
#[derive(Debug)]
pub struct StdoutBroken(pub io::Error);

impl fmt::Display for StdoutBroken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "stdout write failed: {}", self.0)
    }
}

impl std::error::Error for StdoutBroken {}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ScoutEvent<'a> {
    Start {
        total: u64,
        version: &'a str,
    },
    Progress {
        done: u64,
        total: u64,
        hits: u64,
    },
    Hit {
        endpoint: &'a str,
        handshake_ms: i64,
        ping_ms: i64,
        colo: &'a str,
        loc: &'a str,
        warp: &'a str,
        tg_ok: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        label: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        transport: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        sni: Option<&'a str>,
    },
    Reject {
        endpoint: &'a str,
        reason: &'a str,
        colo: &'a str,
        loc: &'a str,
        ping_ms: i64,
        handshake_ms: i64,
        #[serde(skip_serializing_if = "Option::is_none")]
        label: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        transport: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        sni: Option<&'a str>,
    },
    Done {
        scanned: u64,
        hits: u64,
        elapsed_ms: u64,
        aborted: bool,
    },
    Error {
        message: &'a str,
    },
}

impl ScoutEvent<'_> {
    fn is_critical(&self) -> bool {
        !matches!(self, Self::Progress { .. } | Self::Reject { .. })
    }
}

struct ThreadedQueueState {
    lines: VecDeque<(bool, String)>,
    closed: bool,
    done: bool,
    err: Option<(io::ErrorKind, String)>,
}

struct ThreadedWriter {
    state: Arc<Mutex<ThreadedQueueState>>,
    wake_writer: Arc<Condvar>,
    wake_done: Arc<Condvar>,
    cap: usize,
}

impl ThreadedWriter {
    fn spawn(sink: Box<dyn Write + Send>, cap: usize) -> Result<Self, Box<dyn Write + Send>> {
        let cap = cap.max(1);
        let state = Arc::new(Mutex::new(ThreadedQueueState {
            lines: VecDeque::new(),
            closed: false,
            done: false,
            err: None,
        }));
        let wake_writer = Arc::new(Condvar::new());
        let wake_done = Arc::new(Condvar::new());
        let sink_slot = Arc::new(Mutex::new(Some(sink)));

        let try_spawn = |use_compact_stack: bool| {
            let sink_bg = Arc::clone(&sink_slot);
            let state_bg = Arc::clone(&state);
            let wake_writer_bg = Arc::clone(&wake_writer);
            let wake_done_bg = Arc::clone(&wake_done);
            let mut builder = std::thread::Builder::new().name("scout-stdout".into());
            if use_compact_stack {
                builder = builder.stack_size(SCOUT_STDOUT_THREAD_STACK);
            }
            builder.spawn(move || {
                let Some(out) = sink_bg.lock().unwrap_or_else(|e| e.into_inner()).take() else {
                    let mut g = state_bg.lock().unwrap_or_else(|e| e.into_inner());
                    g.done = true;
                    g.closed = true;
                    wake_done_bg.notify_all();
                    return;
                };
                run_scout_writer_loop(out, state_bg, wake_writer_bg, wake_done_bg);
            })
        };

        let spawn_res = try_spawn(true).or_else(|_| try_spawn(false));
        match spawn_res {
            Ok(_) => Ok(Self {
                state,
                wake_writer,
                wake_done,
                cap,
            }),
            Err(_) => Err(sink_slot
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
                .unwrap_or_else(|| Box::new(io::stdout()))),
        }
    }

    fn enqueue(&self, line: String, critical: bool) -> Result<(), StdoutBroken> {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((kind, ref msg)) = g.err {
            return Err(StdoutBroken(io::Error::new(kind, msg.clone())));
        }
        if g.done || g.closed {
            return Err(StdoutBroken(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "scout stdout writer closed",
            )));
        }
        if g.lines.len() >= self.cap {
            if !critical {
                return Ok(());
            }
            if let Some(pos) = g.lines.iter().position(|(is_crit, _)| !*is_crit) {
                g.lines.remove(pos);
            } else if g.lines.len() >= self.cap.saturating_mul(2) {
                // Keep memory strictly bounded even if the consumer stalls indefinitely.
                g.lines.pop_front();
            }
        }
        g.lines.push_back((critical, line));
        self.wake_writer.notify_one();
        Ok(())
    }

    fn finish(&self, timeout: Duration) -> Result<(), StdoutBroken> {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        g.closed = true;
        self.wake_writer.notify_one();
        let deadline = Instant::now() + timeout;
        while !g.done {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                return Err(StdoutBroken(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "scout stdout flush timed out",
                )));
            };
            let (next_g, wait_res) = self
                .wake_done
                .wait_timeout(g, rem)
                .unwrap_or_else(|e| e.into_inner());
            g = next_g;
            if wait_res.timed_out() && !g.done {
                return Err(StdoutBroken(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "scout stdout flush timed out",
                )));
            }
        }
        if let Some((kind, ref msg)) = g.err {
            return Err(StdoutBroken(io::Error::new(kind, msg.clone())));
        }
        Ok(())
    }
}

impl Drop for ThreadedWriter {
    fn drop(&mut self) {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        g.closed = true;
        self.wake_writer.notify_one();
    }
}

fn run_scout_writer_loop(
    mut sink: Box<dyn Write + Send>,
    state: Arc<Mutex<ThreadedQueueState>>,
    wake_writer: Arc<Condvar>,
    wake_done: Arc<Condvar>,
) {
    let mut batch: Vec<String> = Vec::with_capacity(64);
    let mut fatal: Option<io::Error> = None;
    loop {
        batch.clear();
        {
            let mut g = state.lock().unwrap_or_else(|e| e.into_inner());
            while g.lines.is_empty() && !g.closed {
                g = wake_writer.wait(g).unwrap_or_else(|e| e.into_inner());
            }
            if g.lines.is_empty() && g.closed {
                break;
            }
            while batch.len() < 64 {
                let Some((_, line)) = g.lines.pop_front() else {
                    break;
                };
                batch.push(line);
            }
        }
        for line in &batch {
            if let Err(e) = sink.write_all(line.as_bytes()) {
                fatal = Some(e);
                break;
            }
        }
        if fatal.is_none()
            && let Err(e) = sink.flush()
        {
            fatal = Some(e);
        }
        if fatal.is_some() {
            break;
        }
    }
    let mut g = state.lock().unwrap_or_else(|e| e.into_inner());
    g.done = true;
    g.closed = true;
    g.lines.clear();
    if let Some(e) = fatal {
        g.err = Some((e.kind(), e.to_string()));
    }
    wake_done.notify_all();
}

enum WriterBackend {
    Direct(Mutex<Box<dyn Write + Send>>),
    Threaded(ThreadedWriter),
}

/// Synchronized NDJSON line writer flushing after every event (matching `emit()` in `main.c`).
///
/// `ScoutEventWriter::stdout()` offloads stdout pipe writes to a dedicated OS thread so a slow
/// consumer cannot block Tokio worker threads while still propagating `StdoutBroken` (`EPIPE`).
pub struct ScoutEventWriter {
    backend: WriterBackend,
}

impl ScoutEventWriter {
    pub fn stdout() -> Self {
        match ThreadedWriter::spawn(Box::new(io::stdout()), SCOUT_STDOUT_QUEUE_CAP) {
            Ok(tw) => Self {
                backend: WriterBackend::Threaded(tw),
            },
            Err(sink) => Self::new(sink),
        }
    }

    pub fn new(sink: Box<dyn Write + Send>) -> Self {
        Self {
            backend: WriterBackend::Direct(Mutex::new(sink)),
        }
    }

    pub fn emit(&self, ev: &ScoutEvent<'_>) -> Result<(), StdoutBroken> {
        let mut line =
            serde_json::to_string(ev).map_err(|e| StdoutBroken(io::Error::other(e.to_string())))?;
        line.push('\n');
        match &self.backend {
            WriterBackend::Direct(sink) => {
                let mut guard = sink.lock().unwrap_or_else(|e| e.into_inner());
                guard.write_all(line.as_bytes()).map_err(StdoutBroken)?;
                guard.flush().map_err(StdoutBroken)?;
                Ok(())
            }
            WriterBackend::Threaded(tw) => tw.enqueue(line, ev.is_critical()),
        }
    }

    /// Flushes any queued background output and surfaces deferred `EPIPE` errors before exit.
    pub fn finish(self) -> Result<(), StdoutBroken> {
        match &self.backend {
            WriterBackend::Direct(sink) => {
                let mut guard = sink.lock().unwrap_or_else(|e| e.into_inner());
                guard.flush().map_err(StdoutBroken)
            }
            WriterBackend::Threaded(tw) => tw.finish(SCOUT_FINISH_FLUSH_TIMEOUT),
        }
    }

    pub fn emit_start(&self, total: u64) -> Result<(), StdoutBroken> {
        self.emit(&ScoutEvent::Start {
            total,
            version: SCOUT_VERSION,
        })
    }

    pub fn emit_progress(&self, done: u64, total: u64, hits: u64) -> Result<(), StdoutBroken> {
        self.emit(&ScoutEvent::Progress { done, total, hits })
    }

    pub fn emit_done(
        &self,
        scanned: u64,
        hits: u64,
        elapsed_ms: u64,
        aborted: bool,
    ) -> Result<(), StdoutBroken> {
        self.emit(&ScoutEvent::Done {
            scanned,
            hits,
            elapsed_ms,
            aborted,
        })
    }

    pub fn emit_error(&self, message: &str) -> Result<(), StdoutBroken> {
        self.emit(&ScoutEvent::Error { message })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    struct SharedBuf(Arc<Mutex<Vec<u8>>>);
    impl Write for SharedBuf {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn emits_exact_warpscout_ndjson_schema() {
        let buf = Arc::new(Mutex::new(Vec::new()));
        let w = ScoutEventWriter::new(Box::new(SharedBuf(Arc::clone(&buf))));
        w.emit_start(10).unwrap();
        w.emit(&ScoutEvent::Hit {
            endpoint: "162.159.192.1:2408",
            handshake_ms: 42,
            ping_ms: 51,
            colo: "FRA",
            loc: "DE",
            warp: "on",
            tg_ok: true,
            label: None,
            transport: None,
            sni: None,
        })
        .unwrap();
        w.emit_done(1, 1, 95, false).unwrap();

        let text = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3);
        let hit: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(hit["type"], "hit");
        assert_eq!(hit["endpoint"], "162.159.192.1:2408");
        assert_eq!(hit["colo"], "FRA");
        assert!(hit.get("label").is_none());
        assert!(hit.get("transport").is_none());
        assert!(hit.get("sni").is_none());
    }

    struct BlockingBufSink {
        gate: Arc<(Mutex<bool>, Condvar)>,
        buf: Arc<Mutex<Vec<u8>>>,
    }

    impl Write for BlockingBufSink {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            let (lock, cvar) = &*self.gate;
            let mut open = lock.lock().unwrap();
            while !*open {
                open = cvar.wait(open).unwrap();
            }
            self.buf.lock().unwrap().extend_from_slice(data);
            Ok(data.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct BrokenPipeBufSink;

    impl Write for BrokenPipeBufSink {
        fn write(&mut self, _data: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn threaded_writer_is_nonblocking_preserves_critical_events_and_propagates_broken_pipe() {
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let buf = Arc::new(Mutex::new(Vec::new()));
        let tw = ThreadedWriter::spawn(
            Box::new(BlockingBufSink {
                gate: Arc::clone(&gate),
                buf: Arc::clone(&buf),
            }),
            4,
        )
        .ok()
        .expect("threaded writer spawned");
        let writer = ScoutEventWriter {
            backend: WriterBackend::Threaded(tw),
        };

        let start = Instant::now();
        for i in 0..20u64 {
            writer.emit_progress(i, 20, 0).unwrap();
        }
        writer
            .emit(&ScoutEvent::Hit {
                endpoint: "162.159.192.1:2408",
                handshake_ms: 10,
                ping_ms: 20,
                colo: "FRA",
                loc: "DE",
                warp: "on",
                tg_ok: true,
                label: None,
                transport: None,
                sni: None,
            })
            .unwrap();
        writer.emit_done(20, 1, 100, false).unwrap();
        assert!(
            start.elapsed() < Duration::from_millis(200),
            "threaded emit must not block caller when stdout stalls"
        );

        {
            let (lock, cvar) = &*gate;
            *lock.lock().unwrap() = true;
            cvar.notify_all();
        }
        writer.finish().unwrap();

        let text = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
        assert!(
            text.contains("\"type\":\"hit\""),
            "critical hit event must survive progress flood: {text}"
        );
        assert!(
            text.contains("\"type\":\"done\""),
            "critical done event must be flushed by finish(): {text}"
        );

        let bp_tw = ThreadedWriter::spawn(Box::new(BrokenPipeBufSink), 4)
            .ok()
            .expect("broken pipe threaded writer spawned");
        let bp_writer = ScoutEventWriter {
            backend: WriterBackend::Threaded(bp_tw),
        };
        let _ = bp_writer.emit_start(1);
        // Wait for background thread to hit BrokenPipe, then confirm error is sticky across both
        // subsequent `emit` calls and `finish()`.
        let mut saw_emit_err = false;
        for _ in 0..100 {
            if let Err(e) = bp_writer.emit_start(2) {
                assert_eq!(e.0.kind(), io::ErrorKind::BrokenPipe);
                saw_emit_err = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(saw_emit_err, "emit must report sticky BrokenPipe error");
        let err = bp_writer.finish().unwrap_err();
        assert_eq!(err.0.kind(), io::ErrorKind::BrokenPipe);
    }
}
