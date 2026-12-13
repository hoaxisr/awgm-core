use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker, ready};
use std::time::{Duration, SystemTime};

use anyhow::{Result, anyhow};
use awgm_desync::v1::adaptive::{
    Dest, Learner, destination_keys, possible_client_hello, replayable_client_hello,
};
use awgm_desync::v1::options::Rec;
use awgm_desync::v2::snapshot::is_domain_name;
use awgm_proto::{BoxFuture, ProxyStream, TargetAddr};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep};

use super::dial;
use crate::direct::DialOptions;

pub(super) struct Learning {
    pub(super) learner: Learner,
    pub(super) candidates: Vec<Arc<Rec>>,
    pub(super) dial: DialOptions,
}

impl Learning {
    pub(super) fn new(learner: Learner, dial: DialOptions) -> Arc<Self> {
        let candidates = learner.catalog.iter().cloned().map(Arc::new).collect();
        Arc::new(Self {
            learner,
            candidates,
            dial,
        })
    }

    fn observe(&self, keys: &[String], idx: usize, reason: &str, ok: bool, latency: Duration) {
        self.learner
            .observe(keys, idx, reason, ok, latency, SystemTime::now());
    }
}

fn partition(generation: u64) -> u64 {
    if generation == 0 {
        return 0;
    }
    let mut key = [0u8; 16];
    key[8..].copy_from_slice(&generation.to_be_bytes());
    let sum = Sha256::digest(key);
    u64::from_be_bytes(sum[..8].try_into().unwrap_or_default())
}

pub(super) fn keys_for(target: &TargetAddr, generation: u64) -> Vec<String> {
    let g = partition(generation);
    match target {
        TargetAddr::Ip(sa) => {
            let numeric = destination_keys(Dest::Ip(sa.ip()), sa.port(), g);
            match awgm_proto::learning_identity().filter(|id| is_domain_name(id)) {
                Some(id) => {
                    let id = id.to_ascii_lowercase();
                    let id = id.strip_suffix('.').unwrap_or(&id);
                    let mut keys = destination_keys(Dest::Domain(id), sa.port(), g);
                    keys.pop();
                    keys.extend(numeric.into_iter().skip(1));
                    keys
                }
                None => numeric,
            }
        }
        TargetAddr::Domain(h, port) => {
            let h = h.to_ascii_lowercase();
            destination_keys(Dest::Domain(h.strip_suffix('.').unwrap_or(&h)), *port, g)
        }
    }
}

pub(super) async fn adaptive_dial(l: &Arc<Learning>, target: &TargetAddr) -> Result<ProxyStream> {
    if l.learner.closed() {
        return Err(anyhow!("use of closed network connection"));
    }
    let keys = keys_for(target, l.learner.route_generation());
    let probe = l.learner.acquire(&keys[0]);
    let attempts = if probe { l.learner.max_attempts } else { 1 };
    let candidates = l.learner.ranked(&keys, attempts, SystemTime::now());
    let started = Instant::now();
    let deadline = started + l.learner.timeout;
    let mut last = None;
    for index in 0..candidates.len() {
        let begin = Instant::now();
        let opts = Arc::clone(&l.candidates[candidates[index]]);
        let err = match tokio::time::timeout_at(deadline, dial(&l.dial, target, opts)).await {
            Ok(Ok(conn)) => {
                return Ok(Box::new(AdaptiveStream::new(
                    Arc::clone(l),
                    target.clone(),
                    keys,
                    candidates,
                    attempts,
                    index,
                    started,
                    deadline,
                    conn,
                    probe,
                )));
            }
            Ok(Err(e)) => e,
            Err(_) => anyhow!("i/o timeout"),
        };
        l.observe(
            &keys,
            candidates[index],
            &format!("connect: {err}"),
            false,
            begin.elapsed(),
        );
        last = Some(err);
        if Instant::now() >= deadline {
            break;
        }
    }
    if probe {
        l.learner.release(&keys[0]);
    }
    Err(last.unwrap_or_else(|| anyhow!("desync: no strategy to dial")))
}

struct AdaptiveStream {
    l: Arc<Learning>,
    target: TargetAddr,
    keys: Vec<String>,
    candidates: Vec<usize>,
    attempts: usize,
    index: usize,
    started: Instant,
    deadline: Instant,
    conn: ProxyStream,
    probe: bool,
    released: bool,
    probe_timer: Pin<Box<Sleep>>,
    attempt_timer: Option<Pin<Box<Sleep>>>,
    replacing: Option<BoxFuture<'static, Result<ProxyStream>>>,
    replay_at: Option<usize>,
    write_waker: Option<Waker>,
    flight: Vec<u8>,
    sealed: bool,
    observed: bool,
    probe_expired: bool,
    initial_write_done: bool,
    initial_read_done: bool,
    read_bytes: u64,
    write_bytes: u64,
    sampled_write_bytes: u64,
    last_write: Option<Instant>,
    read_started: Option<Instant>,
    slow_samples: u8,
}

impl AdaptiveStream {
    #[allow(clippy::too_many_arguments)]
    fn new(
        l: Arc<Learning>,
        target: TargetAddr,
        keys: Vec<String>,
        candidates: Vec<usize>,
        attempts: usize,
        index: usize,
        started: Instant,
        deadline: Instant,
        conn: ProxyStream,
        probe: bool,
    ) -> Self {
        Self {
            l,
            target,
            keys,
            candidates,
            attempts,
            index,
            started,
            deadline,
            conn,
            probe,
            released: false,
            probe_timer: Box::pin(tokio::time::sleep_until(deadline)),
            attempt_timer: None,
            replacing: None,
            replay_at: None,
            write_waker: None,
            flight: Vec::new(),
            sealed: false,
            observed: false,
            probe_expired: false,
            initial_write_done: false,
            initial_read_done: false,
            read_bytes: 0,
            write_bytes: 0,
            sampled_write_bytes: 0,
            last_write: None,
            read_started: None,
            slow_samples: 0,
        }
    }

    fn record(&self, reason: &str, ok: bool, latency: Duration) {
        self.l
            .observe(&self.keys, self.candidates[self.index], reason, ok, latency);
    }

    fn release(&mut self) {
        if self.probe && !self.released {
            self.l.learner.release(&self.keys[0]);
            self.released = true;
        }
    }

    fn seal(&mut self) {
        self.sealed = true;
        self.flight = Vec::new();
        self.release();
    }

    fn wake_writer(&mut self) {
        if let Some(w) = self.write_waker.take() {
            w.wake();
        }
    }

    fn active(&self) -> bool {
        self.write_bytes > self.sampled_write_bytes
            && self
                .last_write
                .is_some_and(|t| t.elapsed() < Duration::from_secs(10))
    }

    fn expire_probe(&mut self, reading: bool) {
        if self.sealed || Instant::now() < self.deadline {
            return;
        }
        if !self.observed
            && reading
            && self.replacing.is_none()
            && self.initial_write_done
            && replayable_client_hello(&self.flight)
        {
            self.record(
                "initial probe budget exhausted",
                false,
                self.started.elapsed(),
            );
        }
        self.probe_expired = true;
        self.observed = true;
        self.seal();
    }

    fn early_read(&mut self, err: &str) {
        if !self.observed {
            self.record(&format!("early read: {err}"), false, self.started.elapsed());
            self.observed = true;
        }
    }

    fn arm_attempt(&mut self) {
        if self.sealed || self.attempt_timer.is_some() || !replayable_client_hello(&self.flight) {
            return;
        }
        let share = self.l.learner.timeout / self.attempts.max(1) as u32;
        let at = (Instant::now() + share).min(self.deadline);
        self.attempt_timer = Some(Box::pin(tokio::time::sleep_until(at)));
    }

    fn finish_initial_write(&mut self) {
        if !self.sealed && !self.initial_read_done && !replayable_client_hello(&self.flight) {
            return;
        }
        self.initial_write_done = true;
    }

    fn on_data(&mut self, n: usize, first: u8, elapsed: Duration) {
        self.initial_read_done = true;
        self.attempt_timer = None;
        self.read_bytes += n as u64;
        if !self.observed {
            let alert = !self.flight.is_empty() && first == 21;
            let reason = if alert {
                "TLS alert"
            } else {
                "server response"
            };
            self.record(reason, !alert, self.started.elapsed());
            self.observed = true;
        }
        self.seal();
        if self.replay_at.is_none() {
            self.finish_initial_write();
        }
        if elapsed > Duration::from_secs(2) && n < 1024 && self.active() {
            self.slow_samples += 1;
        } else {
            self.slow_samples = 0;
        }
        if self.slow_samples == 3 && !self.probe_expired {
            self.record("three active slow-read observations", false, elapsed);
        }
        self.sampled_write_bytes = self.write_bytes;
    }

    fn sealed_error(&mut self, err: Option<&io::Error>, text: &str) {
        self.early_read(text);
        let Some(e) = err else { return };
        if self.probe_expired || self.read_bytes == 0 {
            return;
        }
        if e.kind() == io::ErrorKind::TimedOut {
            if self.active() {
                self.slow_samples += 1;
            } else {
                self.slow_samples = 0;
            }
            if self.slow_samples == 3 {
                self.record(
                    "three active stalled-read observations",
                    false,
                    Duration::ZERO,
                );
            }
        } else {
            self.record(&format!("stream: {e}"), false, Duration::ZERO);
        }
    }

    fn fail_replacement(&mut self, e: &str, opts: usize) -> io::Error {
        if !self.observed && !self.probe_expired {
            self.l.observe(
                &self.keys,
                opts,
                &format!("retry: {e}"),
                false,
                Duration::ZERO,
            );
        }
        self.observed = true;
        self.seal();
        self.wake_writer();
        io::Error::other(e.to_string())
    }

    fn poll_replay(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let opts = self.candidates[self.index];
        if let Some(f) = &mut self.replacing {
            let r = ready!(f.as_mut().poll(cx));
            self.replacing = None;
            match r {
                Ok(conn) => {
                    self.conn = conn;
                    self.initial_write_done = false;
                    self.attempt_timer = None;
                    self.observed = self.probe_expired;
                    self.arm_attempt();
                    self.replay_at = Some(0);
                }
                Err(e) => return Poll::Ready(Err(self.fail_replacement(&e.to_string(), opts))),
            }
        }
        while let Some(at) = self.replay_at {
            if at >= self.flight.len() {
                self.replay_at = None;
                self.finish_initial_write();
                self.wake_writer();
                break;
            }
            let flight = std::mem::take(&mut self.flight);
            let r = Pin::new(&mut self.conn).poll_write(cx, &flight[at..]);
            self.flight = flight;
            match ready!(r) {
                Ok(0) => {
                    self.replay_at = None;
                    return Poll::Ready(Err(self.fail_replacement("short write", opts)));
                }
                Ok(n) => self.replay_at = Some(at + n),
                Err(e) => {
                    self.replay_at = None;
                    return Poll::Ready(Err(self.fail_replacement(&e.to_string(), opts)));
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    fn eligible(&self) -> bool {
        !self.sealed
            && replayable_client_hello(&self.flight)
            && self.index + 1 < self.attempts
            && self.index + 1 < self.candidates.len()
            && Instant::now() < self.deadline
    }
}

impl Drop for AdaptiveStream {
    fn drop(&mut self) {
        self.release();
    }
}

impl AsyncRead for AdaptiveStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            this.expire_probe(true);
            ready!(this.poll_replay(cx))?;
            let started = *this.read_started.get_or_insert_with(Instant::now);
            let before = buf.filled().len();
            let polled = Pin::new(&mut this.conn).poll_read(cx, buf);
            if polled.is_ready() {
                this.read_started = None;
            }
            let err = match polled {
                Poll::Ready(Ok(())) => {
                    let n = buf.filled().len() - before;
                    if n > 0 {
                        let first = buf.filled()[before];
                        this.on_data(n, first, started.elapsed());
                        return Poll::Ready(Ok(()));
                    }
                    None
                }
                Poll::Ready(Err(e)) => Some(e),
                Poll::Pending => {
                    let fired = this
                        .attempt_timer
                        .as_mut()
                        .is_some_and(|t| t.as_mut().poll(cx).is_ready());
                    if !fired {
                        if this.probe
                            && !this.sealed
                            && this.probe_timer.as_mut().poll(cx).is_ready()
                        {
                            this.expire_probe(true);
                        }
                        return Poll::Pending;
                    }
                    this.attempt_timer = None;
                    Some(io::Error::new(io::ErrorKind::TimedOut, "i/o timeout"))
                }
            };
            let text = err.as_ref().map_or("EOF".to_string(), |e| e.to_string());
            if this.sealed {
                this.sealed_error(err.as_ref(), &text);
                return Poll::Ready(err.map_or(Ok(()), Err));
            }
            let eligible = this.eligible();
            this.early_read(&text);
            if !eligible {
                this.seal();
                return Poll::Ready(err.map_or(Ok(()), Err));
            }
            this.index += 1;
            let opts = Arc::clone(&this.l.candidates[this.candidates[this.index]]);
            let (l, target) = (Arc::clone(&this.l), this.target.clone());
            this.replacing = Some(Box::pin(async move { dial(&l.dial, &target, opts).await }));
        }
    }
}

impl AsyncWrite for AdaptiveStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.replacing.is_some() || this.replay_at.is_some() {
            this.write_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        this.expire_probe(false);
        let r = ready!(Pin::new(&mut this.conn).poll_write(cx, b));
        match r {
            Ok(n) => {
                if !this.sealed {
                    if this.flight.len() + n > this.l.learner.max_buffer {
                        this.seal();
                    } else {
                        this.flight.extend_from_slice(&b[..n]);
                        if !possible_client_hello(&this.flight) {
                            this.seal();
                        }
                    }
                }
                if !this.initial_read_done {
                    this.arm_attempt();
                }
                if !this.initial_write_done {
                    this.finish_initial_write();
                }
                this.write_bytes += n as u64;
                if n > 0 {
                    this.last_write = Some(Instant::now());
                }
                Poll::Ready(Ok(n))
            }
            Err(e) => {
                this.seal();
                if !this.observed {
                    this.record(&format!("write: {e}"), false, Duration::ZERO);
                    this.observed = true;
                }
                Poll::Ready(Err(e))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.replacing.is_some() || this.replay_at.is_some() {
            this.write_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        Pin::new(&mut this.conn).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.replacing.is_some() || this.replay_at.is_some() {
            this.write_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        this.seal();
        Pin::new(&mut this.conn).poll_shutdown(cx)
    }
}
