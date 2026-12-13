use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker, ready};
use std::time::SystemTime;

use anyhow::{Result, anyhow};
use awgm_desync::v2::adaptive::{
    Dest, Learner, Outcome, destination_keys, possible_client_hello, replayable_client_hello,
};
use awgm_desync::v2::options::Options;
use awgm_desync::v2::snapshot::is_domain_name;
use awgm_proto::{BoxFuture, ProxyStream, TargetAddr};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep};

use super::{Dialed, dial_once};
use crate::direct::DialOptions;

pub(super) struct Learning {
    pub(super) learner: Arc<Learner>,
    pub(super) candidates: Vec<Arc<Options>>,
    pub(super) dial: DialOptions,
    pub(super) relearn: bool,
}

impl Learning {
    pub(super) fn observe(
        self: &Arc<Self>,
        keys: &[String],
        idx: usize,
        reason: &str,
        outcome: Outcome,
        latency: std::time::Duration,
    ) {
        let now = SystemTime::now();
        if self
            .learner
            .record(keys, &self.learner.ids[idx], reason, outcome, latency, now)
        {
            let _ = super::relearn::schedule(self, keys, false);
        }
    }
}

pub(super) fn keys_now(l: &Learning, target: &TargetAddr) -> Vec<String> {
    keys_for(target, l.learner.route_generation())
}

pub(super) fn partition(generation: u64) -> u64 {
    if generation == 0 {
        return 0;
    }
    let mut key = [0u8; 16];
    key[8..].copy_from_slice(&generation.to_be_bytes());
    let sum = Sha256::digest(key);
    u64::from_be_bytes(sum[..8].try_into().unwrap_or_default())
}

fn keys_for(target: &TargetAddr, generation: u64) -> Vec<String> {
    let g = partition(generation);
    if let (TargetAddr::Ip(sa), Some(id)) = (target, awgm_proto::learning_identity())
        && is_domain_name(&id)
    {
        let id = id.to_ascii_lowercase();
        return destination_keys(
            Dest::Domain(id.strip_suffix('.').unwrap_or(&id)),
            sa.port(),
            g,
        );
    }
    match target {
        TargetAddr::Domain(h, port) => destination_keys(Dest::Domain(h), *port, g),
        TargetAddr::Ip(sa) => destination_keys(Dest::Ip(sa.ip()), sa.port(), g),
    }
}

#[cfg(test)]
pub(super) fn keys_for_test(target: &TargetAddr) -> String {
    keys_for(target, 0).remove(0)
}

pub(super) async fn adaptive_dial(
    l: &Arc<Learning>,
    dial: &DialOptions,
    target: &TargetAddr,
) -> Result<ProxyStream> {
    let lim = l.learner.limits;
    let keys = keys_for(target, l.learner.route_generation());
    let probe = l.learner.acquire(&keys[0]);
    let want = if probe { lim.max_attempts } else { 1 };
    let candidates = l.learner.ranked(&keys, want, SystemTime::now());
    let attempts = candidates.len();
    let started = Instant::now();
    let deadline = started + lim.timeout;
    let mut last = None;
    for index in 0..attempts {
        let begin = Instant::now();
        let opts = Arc::clone(&l.candidates[candidates[index]]);
        let err = match tokio::time::timeout_at(deadline, dial_once(dial, target, opts)).await {
            Ok(Ok(conn)) => {
                return Ok(Box::new(AdaptiveStream::new(
                    Arc::clone(l),
                    dial.clone(),
                    target.clone(),
                    keys,
                    candidates,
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
            Outcome::Failure,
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
    dial: DialOptions,
    target: TargetAddr,
    keys: Vec<String>,
    candidates: Vec<usize>,
    index: usize,
    started: Instant,
    deadline: Instant,
    conn: Dialed,
    probe: bool,
    probe_timer: Pin<Box<Sleep>>,
    attempt_timer: Option<Pin<Box<Sleep>>>,
    replacing: Option<BoxFuture<'static, Result<Dialed>>>,
    replay_at: Option<usize>,
    write_waker: Option<Waker>,
    flight: Vec<u8>,
    sealed: bool,
    observed: bool,
    released: bool,
    legacy_sent: bool,
    tls_flight: bool,
    tls_header: usize,
    tls_length: usize,
    initial_write_done: bool,
    initial_read_done: bool,
    exchange_started: bool,
    response_bytes: u64,
    verified: bool,
    terminal: bool,
    transport_error: bool,
    probe_expired: bool,
    suspected: bool,
    read_eof: bool,
    last_read: Option<Instant>,
    read_started: Option<Instant>,
    write_bytes: u64,
    sampled_write_bytes: u64,
    last_write: Option<Instant>,
    slow_samples: u8,
    transfer_timer: Option<Pin<Box<Sleep>>>,
}

impl AdaptiveStream {
    #[allow(clippy::too_many_arguments)]
    fn new(
        l: Arc<Learning>,
        dial: DialOptions,
        target: TargetAddr,
        keys: Vec<String>,
        candidates: Vec<usize>,
        index: usize,
        started: Instant,
        deadline: Instant,
        conn: Dialed,
        probe: bool,
    ) -> Self {
        Self {
            l,
            dial,
            target,
            keys,
            candidates,
            index,
            started,
            deadline,
            conn,
            probe,
            probe_timer: Box::pin(tokio::time::sleep_until(deadline)),
            attempt_timer: None,
            replacing: None,
            replay_at: None,
            write_waker: None,
            flight: Vec::new(),
            sealed: false,
            observed: false,
            released: false,
            legacy_sent: false,
            tls_flight: false,
            tls_header: 0,
            tls_length: 0,
            initial_write_done: false,
            initial_read_done: false,
            exchange_started: false,
            response_bytes: 0,
            verified: false,
            terminal: false,
            transport_error: false,
            probe_expired: false,
            suspected: false,
            read_eof: false,
            last_read: None,
            read_started: None,
            write_bytes: 0,
            sampled_write_bytes: 0,
            last_write: None,
            slow_samples: 0,
            transfer_timer: None,
        }
    }

    fn record(&self, reason: &str, outcome: Outcome) {
        self.l.observe(
            &self.keys,
            self.candidates[self.index],
            reason,
            outcome,
            self.started.elapsed(),
        );
    }

    fn suspect(&mut self, reason: &str, latency: std::time::Duration) {
        if self.verified
            || self.suspected
            || self.terminal
            || self.probe_expired
            || !self.conn.sent().unwrap_or(true)
        {
            return;
        }
        self.suspected = true;
        let idx = self.candidates[self.index];
        self.l
            .observe(&self.keys, idx, reason, Outcome::Suspected, latency);
    }

    fn recent(t: Option<Instant>) -> bool {
        t.is_some_and(|t| t.elapsed() < std::time::Duration::from_secs(10))
    }

    fn transport_failure(&mut self, e: &io::Error) {
        if !self.app_sent()
            || self.transport_error
            || self.terminal
            || self.probe_expired
            || e.kind() == io::ErrorKind::TimedOut
        {
            return;
        }
        self.transport_error = true;
        if self.initial_read_done {
            if !self.read_eof && !self.verified && Self::recent(self.last_read) {
                self.suspect(
                    &format!("unverified transport degradation: {e}"),
                    std::time::Duration::ZERO,
                );
            }
            return;
        }
        if !self.observed {
            self.record(&format!("write: {e}"), Outcome::Failure);
            self.observed = true;
            self.terminal = true;
        }
    }

    fn watch_transfer(&mut self, cx: &mut Context<'_>) {
        if self.verified
            || self.suspected
            || self.terminal
            || self.transport_error
            || self.probe_expired
            || !self.exchange_started
            || self.response_bytes < 14 * 1024
        {
            return;
        }
        let Some(start) = self.read_started else {
            return;
        };
        let t = self.transfer_timer.get_or_insert_with(|| {
            Box::pin(tokio::time::sleep_until(
                start + std::time::Duration::from_secs(15),
            ))
        });
        if t.as_mut().poll(cx).is_ready() {
            self.transfer_timer = None;
            self.suspect(
                "suspected transfer degradation after partial response",
                start.elapsed(),
            );
        }
    }

    fn sample_read(&mut self, n: usize, elapsed: std::time::Duration) {
        let active = self.write_bytes > self.sampled_write_bytes && Self::recent(self.last_write);
        if elapsed > std::time::Duration::from_secs(2) && n < 1024 && active {
            self.slow_samples += 1;
        } else {
            self.slow_samples = 0;
        }
        if self.slow_samples == 3 {
            self.suspect("three active slow-read observations", elapsed);
        }
        self.sampled_write_bytes = self.write_bytes;
    }

    fn app_sent(&self) -> bool {
        self.conn.sent().unwrap_or(self.legacy_sent)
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

    fn expire_probe(&mut self, reading: bool) {
        if self.sealed || Instant::now() < self.deadline {
            return;
        }
        if !self.observed
            && reading
            && self.replacing.is_none()
            && self.initial_write_done
            && self.app_sent()
            && replayable_client_hello(&self.flight)
        {
            self.record("initial probe budget exhausted", Outcome::Failure);
        }
        self.probe_expired = true;
        self.observed = true;
        self.seal();
    }

    fn early_read_error(&mut self, err: &str) {
        if self.observed || !self.app_sent() || self.probe_expired {
            return;
        }
        self.record(&format!("early read: {err}"), Outcome::Failure);
        self.observed = true;
    }

    fn arm_attempt(&mut self) {
        if self.sealed || self.attempt_timer.is_some() || !replayable_client_hello(&self.flight) {
            return;
        }
        let now = Instant::now();
        let left = self.candidates.len() - self.index;
        let share = self.deadline.saturating_duration_since(now) / left.max(1) as u32;
        self.attempt_timer = Some(Box::pin(tokio::time::sleep_until(now + share)));
    }

    fn finish_initial_write(&mut self) {
        if !self.sealed && !self.initial_read_done && !replayable_client_hello(&self.flight) {
            return;
        }
        self.initial_write_done = true;
    }

    fn observe_tls_write(&mut self, p: &[u8]) {
        if self.tls_flight {
            return;
        }
        for (i, &b) in p.iter().enumerate() {
            let valid = match self.tls_header {
                0 => i == 0 && b == 22,
                1 => b == 3,
                2 => b <= 3,
                3 => {
                    self.tls_length = usize::from(b) << 8;
                    self.tls_length <= 18432
                }
                4 => {
                    self.tls_length += usize::from(b);
                    self.tls_length > 0 && self.tls_length <= 18432
                }
                _ => {
                    self.tls_flight = b == 1;
                    self.tls_header = 0;
                    return;
                }
            };
            if !valid {
                self.tls_header = 0;
                return;
            }
            self.tls_header += 1;
        }
    }

    fn verify(&mut self) {
        if !self.tls_flight
            && self.tls_header == 0
            && self.exchange_started
            && !self.verified
            && !self.terminal
            && !self.transport_error
            && !self.probe_expired
            && self.response_bytes >= self.l.learner.limits.verify_bytes
        {
            self.record("verified transfer", Outcome::Verified);
            self.verified = true;
        }
    }

    fn on_data(&mut self, n: usize, first: u8) {
        self.initial_read_done = true;
        self.attempt_timer = None;
        if !self.observed {
            if self.tls_flight && first == 21 && self.app_sent() {
                self.record("TLS alert", Outcome::Failure);
                self.terminal = true;
            } else {
                self.record("server response; transfer unverified", Outcome::Handshake);
            }
        }
        self.observed = true;
        if self.exchange_started && self.app_sent() {
            let cap = self.l.learner.limits.verify_bytes.max(14 * 1024);
            self.response_bytes = (self.response_bytes + n as u64).min(cap);
            self.verify();
        }
        self.seal();
        self.initial_write_done = true;
    }

    fn fail_replacement(&mut self, e: &str) -> io::Error {
        self.early_read_error(e);
        self.observed = true;
        self.seal();
        self.wake_writer();
        io::Error::other(e.to_string())
    }

    fn poll_replay(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(f) = &mut self.replacing {
            match ready!(f.as_mut().poll(cx)) {
                Ok(conn) => {
                    self.replacing = None;
                    self.conn = conn;
                    self.legacy_sent = false;
                    self.initial_write_done = false;
                    self.attempt_timer = None;
                    self.observed = self.probe_expired;
                    self.arm_attempt();
                    self.replay_at = Some(0);
                }
                Err(e) => {
                    self.replacing = None;
                    return Poll::Ready(Err(self.fail_replacement(&e.to_string())));
                }
            }
        }
        while let Some(at) = self.replay_at {
            if at >= self.flight.len() {
                self.replay_at = None;
                self.legacy_sent = true;
                self.finish_initial_write();
                self.wake_writer();
                break;
            }
            let flight = std::mem::take(&mut self.flight);
            let r = self.conn.io().poll_write(cx, &flight[at..]);
            self.flight = flight;
            match ready!(r) {
                Ok(0) => {
                    self.replay_at = None;
                    return Poll::Ready(Err(self.fail_replacement("short write")));
                }
                Ok(n) => self.replay_at = Some(at + n),
                Err(e) => {
                    self.replay_at = None;
                    return Poll::Ready(Err(self.fail_replacement(&e.to_string())));
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    fn eligible(&self) -> bool {
        self.app_sent()
            && !self.sealed
            && replayable_client_hello(&self.flight)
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
            let polled = this.conn.io().poll_read(cx, buf);
            if polled.is_ready() {
                this.read_started = None;
                this.transfer_timer = None;
            }
            let err = match polled {
                Poll::Ready(Ok(())) => {
                    let n = buf.filled().len() - before;
                    if n > 0 {
                        let first = buf.filled()[before];
                        this.on_data(n, first);
                        this.last_read = Some(Instant::now());
                        this.sample_read(n, started.elapsed());
                        return Poll::Ready(Ok(()));
                    }
                    this.read_eof = true;
                    None
                }
                Poll::Ready(Err(e)) => Some(e),
                Poll::Pending => {
                    this.watch_transfer(cx);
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
                this.early_read_error(&text);
                if let Some(e) = &err
                    && this.initial_read_done
                {
                    this.transport_failure(e);
                }
                return Poll::Ready(err.map_or(Ok(()), Err));
            }
            let eligible = this.eligible();
            this.early_read_error(&text);
            if !eligible {
                this.seal();
                return Poll::Ready(err.map_or(Ok(()), Err));
            }
            this.index += 1;
            let opts = Arc::clone(&this.l.candidates[this.candidates[this.index]]);
            let (dial, target) = (this.dial.clone(), this.target.clone());
            this.replacing = Some(Box::pin(
                async move { dial_once(&dial, &target, opts).await },
            ));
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
        let after_response = this.initial_read_done;
        let r = ready!(this.conn.io().poll_write(cx, b));
        match r {
            Ok(n) => {
                let w = &b[..n];
                this.observe_tls_write(w);
                if !this.sealed {
                    if this.flight.len() + n > this.l.learner.limits.max_buffer {
                        this.seal();
                    } else {
                        this.flight.extend_from_slice(w);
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
                this.last_write = Some(Instant::now());
                if n > 0 && n == b.len() {
                    this.legacy_sent = this.legacy_sent || this.initial_write_done;
                    if !this.tls_flight || after_response {
                        this.exchange_started = true;
                    }
                }
                Poll::Ready(Ok(n))
            }
            Err(e) => {
                this.seal();
                this.transport_failure(&e);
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
        this.conn.io().poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.replacing.is_some() || this.replay_at.is_some() {
            this.write_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        this.seal();
        this.conn.io().poll_shutdown(cx)
    }
}
