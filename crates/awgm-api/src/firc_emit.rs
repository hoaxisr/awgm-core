use std::collections::VecDeque;
use std::io::Write;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use awgm_proto::FircEvent;

#[cfg(target_pointer_width = "64")]
const FIRC_EMIT_QUEUE_CAP: usize = 512;
#[cfg(not(target_pointer_width = "64"))]
const FIRC_EMIT_QUEUE_CAP: usize = 256;
const FIRC_EMIT_THREAD_STACK: usize = 128 * 1024;

fn is_critical_firc_event(ev: &FircEvent) -> bool {
    !matches!(
        ev,
        FircEvent::Bytes { .. }
            | FircEvent::Ibytes { .. }
            | FircEvent::Miss { .. }
            | FircEvent::PinsFull
    )
}

struct FircQueueState {
    lines: VecDeque<(bool, String)>,
    closed: bool,
    done: bool,
}

struct ThreadedFircWriter {
    state: Arc<Mutex<FircQueueState>>,
    wake_writer: Arc<Condvar>,
    wake_done: Arc<Condvar>,
    cap: usize,
}

impl ThreadedFircWriter {
    fn spawn(
        sink: Box<dyn Write + Send>,
        cap: usize,
    ) -> Result<(Self, std::thread::JoinHandle<()>), Box<dyn Write + Send>> {
        let cap = cap.max(1);
        let state = Arc::new(Mutex::new(FircQueueState {
            lines: VecDeque::new(),
            closed: false,
            done: false,
        }));
        let wake_writer = Arc::new(Condvar::new());
        let wake_done = Arc::new(Condvar::new());
        let sink_slot = Arc::new(Mutex::new(Some(sink)));

        let try_spawn = |use_compact_stack: bool| {
            let sink_bg = Arc::clone(&sink_slot);
            let state_bg = Arc::clone(&state);
            let wake_writer_bg = Arc::clone(&wake_writer);
            let wake_done_bg = Arc::clone(&wake_done);
            let mut builder = std::thread::Builder::new().name("firc-stdout".into());
            if use_compact_stack {
                builder = builder.stack_size(FIRC_EMIT_THREAD_STACK);
            }
            builder.spawn(move || {
                let Some(out) = sink_bg.lock().unwrap_or_else(|e| e.into_inner()).take() else {
                    let mut g = state_bg.lock().unwrap_or_else(|e| e.into_inner());
                    g.done = true;
                    g.closed = true;
                    wake_done_bg.notify_all();
                    return;
                };
                run_writer_loop(out, state_bg, wake_writer_bg, wake_done_bg);
            })
        };

        let handle = match try_spawn(true) {
            Ok(h) => Ok(h),
            Err(e) => {
                log::debug!(
                    "firc-stdout compact thread spawn failed ({e}); retrying default stack"
                );
                try_spawn(false)
            }
        };
        match handle {
            Ok(h) => Ok((
                Self {
                    state,
                    wake_writer,
                    wake_done,
                    cap,
                },
                h,
            )),
            Err(e) => {
                log::warn!("firc-stdout writer thread spawn failed ({e}); using direct fallback");
                Err(sink_slot
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .take()
                    .unwrap_or_else(|| Box::new(std::io::stdout())))
            }
        }
    }

    fn enqueue(&self, line: String, critical: bool) {
        enum EnqueueLog {
            None,
            DroppedTelemetry,
            EvictedCritical,
        }
        let log_action = {
            let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if g.done || g.closed {
                return;
            }
            let mut action = EnqueueLog::None;
            if g.lines.len() >= self.cap {
                if !critical {
                    action = EnqueueLog::DroppedTelemetry;
                } else if let Some(pos) = g.lines.iter().position(|(is_crit, _)| !*is_crit) {
                    g.lines.remove(pos);
                } else if g.lines.len() >= self.cap.saturating_mul(2) {
                    action = EnqueueLog::EvictedCritical;
                    g.lines.pop_front();
                }
            }
            if !matches!(action, EnqueueLog::DroppedTelemetry) {
                g.lines.push_back((critical, line));
                self.wake_writer.notify_one();
            }
            action
        };
        match log_action {
            EnqueueLog::None => {}
            EnqueueLog::DroppedTelemetry => {
                log::debug!("firc stdout emitter queue full; dropping telemetry event");
            }
            EnqueueLog::EvictedCritical => {
                log::debug!("firc stdout emitter critical queue full; evicting oldest event");
            }
        }
    }

    fn finish(&self, timeout: Duration) {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        g.closed = true;
        self.wake_writer.notify_one();
        let deadline = Instant::now() + timeout;
        while !g.done {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            let (next_g, wait_res) = self
                .wake_done
                .wait_timeout(g, rem)
                .unwrap_or_else(|e| e.into_inner());
            g = next_g;
            if wait_res.timed_out() && !g.done {
                break;
            }
        }
    }
}

impl Drop for ThreadedFircWriter {
    fn drop(&mut self) {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        g.closed = true;
        self.wake_writer.notify_one();
    }
}

fn run_writer_loop(
    mut out: Box<dyn Write + Send>,
    state: Arc<Mutex<FircQueueState>>,
    wake_writer: Arc<Condvar>,
    wake_done: Arc<Condvar>,
) {
    let mut batch: Vec<String> = Vec::with_capacity(64);
    let mut broken = false;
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
            if out.write_all(line.as_bytes()).is_err() {
                broken = true;
                break;
            }
        }
        if broken || out.flush().is_err() {
            break;
        }
    }
    let mut g = state.lock().unwrap_or_else(|e| e.into_inner());
    g.done = true;
    g.closed = true;
    g.lines.clear();
    wake_done.notify_all();
}

enum FircBackend {
    Disabled,
    Direct(Mutex<Box<dyn Write + Send>>),
    Threaded(ThreadedFircWriter),
}

/// Emits newline-delimited JSON events to stdout in the exact format parsed by `fircd` (`tunproto.c`).
///
/// Writes are offloaded to a dedicated OS thread fed by a bounded priority-preserving queue so a
/// slow or stalled `fircd` stdout pipe can never block Tokio async worker threads (preventing
/// two-process stdin/stdout AB-BA pipe deadlocks on 1-2 worker 32-bit routers), while preserving
/// protocol-critical control events (`Ready`, `Active`, `Inbounds`, `DesyncStats`, etc.) over
/// droppable telemetry bursts (`Bytes`, `Ibytes`, `Miss`, `PinsFull`).
pub struct FircEmitter {
    backend: FircBackend,
}

impl FircEmitter {
    pub fn new(enabled: bool) -> Self {
        if !enabled {
            return Self {
                backend: FircBackend::Disabled,
            };
        }
        Self::with_sink_and_cap(Box::new(std::io::stdout()), FIRC_EMIT_QUEUE_CAP).0
    }

    fn with_sink_and_cap(
        sink: Box<dyn Write + Send>,
        cap: usize,
    ) -> (Self, Option<std::thread::JoinHandle<()>>) {
        match ThreadedFircWriter::spawn(sink, cap) {
            Ok((tw, handle)) => (
                Self {
                    backend: FircBackend::Threaded(tw),
                },
                Some(handle),
            ),
            Err(recovered_sink) => (
                Self {
                    backend: FircBackend::Direct(Mutex::new(recovered_sink)),
                },
                None,
            ),
        }
    }

    pub fn emit(&self, ev: &FircEvent) {
        let mut line = match &self.backend {
            FircBackend::Disabled => return,
            FircBackend::Direct(_) | FircBackend::Threaded(_) => ev.to_json_line(),
        };
        line.push('\n');
        match &self.backend {
            FircBackend::Disabled => {}
            FircBackend::Direct(out) => {
                let mut g = out.lock().unwrap_or_else(|e| e.into_inner());
                let _ = g.write_all(line.as_bytes());
                let _ = g.flush();
            }
            FircBackend::Threaded(tw) => tw.enqueue(line, is_critical_firc_event(ev)),
        }
    }

    /// Signals the background writer to drain already-queued events and waits up to `timeout`
    /// so trailing command ACKs are flushed cleanly before process exit without hanging on a
    /// wedged stdout pipe.
    pub fn finish(&self, timeout: Duration) {
        match &self.backend {
            FircBackend::Disabled => {}
            FircBackend::Direct(out) => {
                let mut g = out.lock().unwrap_or_else(|e| e.into_inner());
                let _ = g.flush();
            }
            FircBackend::Threaded(tw) => tw.finish(timeout),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::{Duration, Instant};

    use super::*;

    struct BlockingSink {
        gate: Arc<(Mutex<bool>, Condvar)>,
        written: Arc<Mutex<Vec<u8>>>,
    }

    impl Write for BlockingSink {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let (lock, cvar) = &*self.gate;
            let mut open = lock.lock().unwrap();
            while !*open {
                open = cvar.wait(open).unwrap();
            }
            self.written.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct BrokenPipeSink;

    impl Write for BrokenPipeSink {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "pipe closed"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn emit_never_blocks_preserves_critical_control_events_and_flushes_on_finish() {
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let written = Arc::new(Mutex::new(Vec::new()));
        let (emitter, handle) = FircEmitter::with_sink_and_cap(
            Box::new(BlockingSink {
                gate: Arc::clone(&gate),
                written: Arc::clone(&written),
            }),
            4,
        );
        let handle = handle.expect("writer thread spawned");

        let start = Instant::now();
        // Flood non-critical telemetry while stdout is blocked, then emit critical control events.
        for i in 0..32u32 {
            emitter.emit(&FircEvent::Bytes { rx: i, tx: i + 1 });
            emitter.emit(&FircEvent::Miss {
                fake: format!("198.18.0.{i}"),
            });
        }
        emitter.emit(&FircEvent::Inbounds { count: 2 });
        emitter.emit(&FircEvent::DesyncStats { ok: true, seq: 99 });
        assert!(
            start.elapsed() < Duration::from_millis(200),
            "FircEmitter::emit must stay non-blocking even when stdout stalls"
        );

        // Unblock sink and drain via finish(); critical control events must survive telemetry flood.
        {
            let (lock, cvar) = &*gate;
            *lock.lock().unwrap() = true;
            cvar.notify_all();
        }
        emitter.finish(Duration::from_secs(2));
        handle.join().unwrap();
        let text = String::from_utf8(written.lock().unwrap().clone()).unwrap();
        assert!(
            text.contains("\"type\":\"inbounds\""),
            "critical Inbounds event must survive telemetry flood: {text}"
        );
        assert!(
            text.contains("\"type\":\"desync_stats\""),
            "critical DesyncStats event must survive telemetry flood: {text}"
        );
        assert!(text.lines().all(|l| l.starts_with('{') && l.ends_with('}')));

        // BrokenPipe terminates the background writer thread immediately without panicking.
        let (bp_emitter, bp_handle) = FircEmitter::with_sink_and_cap(Box::new(BrokenPipeSink), 4);
        let bp_handle = bp_handle.expect("bp writer thread spawned");
        bp_emitter.emit(&FircEvent::Bytes { rx: 1, tx: 2 });
        bp_handle.join().unwrap();
        bp_emitter.emit(&FircEvent::Bytes { rx: 3, tx: 4 });
        bp_emitter.finish(Duration::from_secs(1));
    }
}
