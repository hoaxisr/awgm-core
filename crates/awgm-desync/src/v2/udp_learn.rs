use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use super::adaptive::{
    Dest, Learner, Outcome, ReplyKey, destination_keys, established_quic_packet, expects_reply,
    request_key,
};
use super::udp::quic_initial;

type At = (SocketAddr, usize);

#[derive(Debug, Default)]
struct Request {
    key: Option<ReplyKey>,
    sent: bool,
    in_flight: bool,
    pending_bytes: u64,
    pending_ambiguous: bool,
    pending_error: bool,
}

#[derive(Debug)]
struct Flow {
    keys: Vec<String>,
    option: usize,
    quic: bool,
    protocol: &'static str,
    reported: bool,
    probe: bool,
    start: Instant,
    deadline: Option<Instant>,
    requests: Vec<Request>,
    started: bool,
    ambiguous: bool,
    aborted: bool,
    wait_started: Duration,
}

#[derive(Debug, Default)]
struct Meta {
    fakes: Vec<ReplyKey>,
    unverifiable: [bool; 4],
}

pub struct UdpLearning {
    learner: Arc<Learner>,
    generation: u64,
    logical: Option<(String, SocketAddr)>,
    flows: HashMap<At, Flow>,
    meta: HashMap<SocketAddr, Meta>,
    waiting: Vec<At>,
    readers: u32,
    read_started: Instant,
    read_wait: Duration,
    closed: bool,
}

fn protocol_index(kind: &str) -> usize {
    match kind {
        "quic" => 1,
        "stun" => 2,
        "discord" => 3,
        _ => 0,
    }
}

fn canonical(a: SocketAddr) -> SocketAddr {
    SocketAddr::new(a.ip().to_canonical(), a.port())
}

impl UdpLearning {
    pub fn new(
        learner: Arc<Learner>,
        generation: u64,
        logical: Option<(String, SocketAddr)>,
        now: Instant,
    ) -> Self {
        Self {
            learner,
            generation,
            logical: logical.map(|(h, a)| (h, canonical(a))),
            flows: HashMap::new(),
            meta: HashMap::new(),
            waiting: Vec::new(),
            readers: 0,
            read_started: now,
            read_wait: Duration::ZERO,
            closed: false,
        }
    }

    fn timeout(&self) -> Duration {
        self.learner.limits.timeout
    }

    fn waited(&self, now: Instant) -> Duration {
        let mut w = self.read_wait;
        if self.readers > 0 {
            w += now.saturating_duration_since(self.read_started);
        }
        w
    }

    fn record(&self, at: At, reason: &str, outcome: Outcome, latency: Duration) {
        let Some(f) = self.flows.get(&at) else { return };
        self.learner.record_for(
            &f.keys,
            &self.learner.ids[f.option],
            reason,
            outcome,
            latency,
            SystemTime::now(),
            f.protocol,
        );
    }

    fn release_probe(&mut self, at: At) {
        self.waiting.retain(|w| *w != at);
        let Some(f) = self.flows.get_mut(&at) else {
            return;
        };
        f.deadline = None;
        if f.probe {
            f.probe = false;
            self.learner.release(&f.keys[0]);
        }
    }

    fn stop_unverifiable(&mut self, at: At) {
        if let Some(f) = self.flows.get_mut(&at) {
            f.reported = true;
        }
        self.release_probe(at);
    }

    fn abort_flow(&mut self, at: At) {
        self.release_probe(at);
        if let Some(f) = self.flows.get_mut(&at) {
            f.aborted = true;
            f.started = false;
            f.ambiguous = false;
            for r in &mut f.requests {
                r.in_flight = false;
                r.pending_bytes = 0;
                r.pending_ambiguous = false;
                r.pending_error = false;
            }
        }
    }

    fn abort_pending(&mut self) {
        let open: Vec<At> = self
            .flows
            .iter()
            .filter(|(_, f)| !f.reported)
            .map(|(at, _)| *at)
            .collect();
        for at in open {
            self.abort_flow(at);
        }
    }

    fn start_probe(&mut self, at: At, now: Instant) {
        let waited = self.waited(now);
        let timeout = self.timeout();
        let learner = Arc::clone(&self.learner);
        let Some(f) = self.flows.get_mut(&at) else {
            return;
        };
        if f.reported || f.aborted || f.probe {
            return;
        }
        f.probe = learner.acquire(&f.keys[0]);
        if !f.probe {
            f.reported = true;
            return;
        }
        let mut remaining = timeout.checked_sub(waited - f.wait_started);
        if remaining.is_none_or(|r| r.is_zero()) {
            f.wait_started = waited;
            remaining = Some(timeout);
        }
        f.deadline = remaining.map(|r| now + r);
    }

    fn add_request(&mut self, at: At, key: ReplyKey) {
        if key.kind == "quic" && key.id.is_empty() {
            return;
        }
        let faked = self.meta.get(&at.0).is_some_and(|m| m.fakes.contains(&key));
        let Some(f) = self.flows.get_mut(&at) else {
            return;
        };
        if let Some(r) = f.requests.iter_mut().find(|r| r.key.as_ref() == Some(&key)) {
            r.in_flight = true;
            return;
        }
        if f.requests.len() >= 8 || faked {
            self.stop_unverifiable(at);
            return;
        }
        f.requests.push(Request {
            key: Some(key),
            in_flight: true,
            ..Request::default()
        });
    }

    pub fn select(
        &mut self,
        payload: &[u8],
        addr: SocketAddr,
        now: Instant,
    ) -> Result<usize, String> {
        if self.closed {
            return Err("use of closed network connection".into());
        }
        let addr = canonical(addr);
        let request = request_key(payload);
        let kind = request.as_ref().map_or("", |k| k.kind);
        let idx = protocol_index(kind);
        if self.meta.contains_key(&addr) {
            if request.is_none()
                && established_quic_packet(payload)
                && let Some(f) = self.flows.get(&(addr, 1))
            {
                return Ok(f.option);
            }
            if let Some(f) = self.flows.get(&(addr, idx)) {
                let (option, reported) = (f.option, f.reported);
                if let Some(k) = request
                    && !reported
                {
                    self.add_request((addr, idx), k);
                }
                return Ok(option);
            }
        } else if self.meta.len() >= 1024 {
            return Err("desync: UDP learning destination limit reached".into());
        }
        let keys = match &self.logical {
            Some((host, actual)) if *actual == addr => {
                destination_keys(Dest::Domain(host), addr.port(), self.generation)
            }
            _ => destination_keys(Dest::Ip(addr.ip()), addr.port(), self.generation),
        };
        let option = self
            .learner
            .ranked_for(&keys, 1, SystemTime::now(), kind)
            .first()
            .copied()
            .unwrap_or(0);
        let meta = self.meta.entry(addr).or_default();
        let reported = !expects_reply(payload) || meta.unverifiable[idx];
        self.release_probe((addr, idx));
        self.flows.insert(
            (addr, idx),
            Flow {
                keys,
                option,
                quic: quic_initial(payload),
                protocol: kind,
                reported,
                probe: false,
                start: now,
                deadline: None,
                requests: Vec::new(),
                started: false,
                ambiguous: false,
                aborted: false,
                wait_started: Duration::ZERO,
            },
        );
        if let Some(k) = request
            && !reported
        {
            self.add_request((addr, idx), k);
        }
        Ok(option)
    }

    pub fn sent(&mut self, payload: &[u8], addr: SocketAddr, success: bool, now: Instant) {
        let addr = canonical(addr);
        if self.closed || !self.meta.contains_key(&addr) {
            return;
        }
        let Some(key) = request_key(payload) else {
            return;
        };
        let at = (addr, protocol_index(key.kind));
        let waited = self.waited(now);
        let readers = self.readers;
        let Some(f) = self.flows.get_mut(&at) else {
            return;
        };
        if f.reported {
            return;
        }
        let Some(r) = f.requests.iter_mut().find(|r| r.key.as_ref() == Some(&key)) else {
            return;
        };
        let in_flight = r.in_flight;
        r.in_flight = false;
        if !success {
            r.pending_bytes = 0;
            r.pending_ambiguous = false;
            r.pending_error = false;
            return;
        }
        r.sent = true;
        if !in_flight {
            return;
        }
        let n = std::mem::take(&mut r.pending_bytes);
        let error = std::mem::take(&mut r.pending_error);
        let ambiguous = std::mem::take(&mut r.pending_ambiguous);
        let fresh = !f.started;
        if fresh {
            f.started = true;
            f.aborted = false;
            f.start = now;
            f.wait_started = waited;
        }
        f.ambiguous |= ambiguous;
        if fresh {
            if readers > 0 {
                self.start_probe(at, now);
            } else {
                self.waiting.push(at);
            }
        }
        self.receive_bytes(at, n, error, now);
    }

    pub fn fake(&mut self, payload: &[u8], addr: SocketAddr) {
        let addr = canonical(addr);
        if self.closed || !self.meta.contains_key(&addr) {
            return;
        }
        let Some(key) = request_key(payload) else {
            return;
        };
        let idx = protocol_index(key.kind);
        let Some(meta) = self.meta.get_mut(&addr) else {
            return;
        };
        if meta.unverifiable[idx] || meta.fakes.contains(&key) {
            return;
        }
        if meta.fakes.len() >= 16 {
            meta.unverifiable[idx] = true;
            if self.flows.contains_key(&(addr, idx)) {
                self.stop_unverifiable((addr, idx));
            }
            return;
        }
        meta.fakes.push(key.clone());
        for i in 0..4 {
            let hit = self
                .flows
                .get(&(addr, i))
                .is_some_and(|f| f.requests.iter().any(|r| r.key.as_ref() == Some(&key)));
            if hit {
                self.stop_unverifiable((addr, i));
            }
        }
    }

    pub fn begin_read(&mut self, now: Instant) {
        if self.readers == 0 {
            self.read_started = now;
        }
        self.readers += 1;
        if self.closed {
            self.abort_pending();
            return;
        }
        for at in std::mem::take(&mut self.waiting) {
            self.start_probe(at, now);
        }
    }

    pub fn end_read(&mut self, packet: Option<(&[u8], SocketAddr)>, aborted: bool, now: Instant) {
        if self.readers > 0 {
            self.readers -= 1;
            if self.readers == 0 {
                self.read_wait += now.saturating_duration_since(self.read_started);
            }
        }
        if aborted {
            self.abort_pending();
            return;
        }
        if let Some((p, a)) = packet
            && !p.is_empty()
        {
            self.receive(p, a, now);
        }
    }

    pub fn receive(&mut self, payload: &[u8], addr: SocketAddr, now: Instant) {
        let addr = canonical(addr);
        if self.closed {
            return;
        }
        let Some(meta) = self.meta.get(&addr) else {
            return;
        };
        let fake_reply = meta.fakes.iter().any(|k| k.matches(payload));
        for i in 0..4 {
            let at = (addr, i);
            let Some(f) = self.flows.get_mut(&at) else {
                continue;
            };
            if f.reported {
                continue;
            }
            let mut best: Option<usize> = None;
            for (j, r) in f.requests.iter().enumerate() {
                let Some(k) = &r.key else { continue };
                if !k.matches(payload) {
                    continue;
                }
                let better = match best {
                    None => true,
                    Some(b) => {
                        let bl = f.requests[b].key.as_ref().map_or(0, |k| k.id.len());
                        k.id.len() > bl || (k.id.len() == bl && (r.sent || r.in_flight))
                    }
                };
                if better {
                    best = Some(j);
                }
            }
            let Some(j) = best else { continue };
            let r = &mut f.requests[j];
            if fake_reply {
                if r.sent {
                    f.ambiguous = true;
                } else if r.in_flight {
                    r.pending_ambiguous = true;
                }
            } else if r.sent {
                let error = r.key.as_ref().is_some_and(|k| k.error_response(payload));
                self.receive_bytes(at, payload.len() as u64, error, now);
            } else if r.in_flight {
                r.pending_bytes = (r.pending_bytes + payload.len() as u64).min(1 << 20);
                r.pending_error |= r.key.as_ref().is_some_and(|k| k.error_response(payload));
            }
        }
    }

    fn receive_bytes(&mut self, at: At, n: u64, error: bool, now: Instant) {
        let Some(f) = self.flows.get(&at) else { return };
        if n == 0 || f.reported {
            return;
        }
        let (quic, latency) = (f.quic, now.saturating_duration_since(f.start));
        self.stop_unverifiable(at);
        if quic {
            self.record(
                at,
                "QUIC response observed; transfer unverified",
                Outcome::Handshake,
                latency,
            );
        } else if error {
            self.record(
                at,
                "STUN error response observed; transfer unverified",
                Outcome::Handshake,
                latency,
            );
        } else {
            self.record(at, "verified UDP transfer", Outcome::Verified, latency);
        }
    }

    pub fn next_deadline(&self) -> Option<Instant> {
        self.flows.values().filter_map(|f| f.deadline).min()
    }

    pub fn tick(&mut self, now: Instant) {
        let due: Vec<At> = self
            .flows
            .iter()
            .filter(|(_, f)| f.deadline.is_some_and(|d| d <= now))
            .map(|(at, _)| *at)
            .collect();
        let waited = self.waited(now);
        let timeout = self.timeout();
        for at in due {
            let Some(f) = self.flows.get_mut(&at) else {
                continue;
            };
            f.deadline = None;
            if self.readers > 0
                && let Some(r) = timeout.checked_sub(waited - f.wait_started)
                && !r.is_zero()
            {
                f.deadline = Some(now + r);
                continue;
            }
            self.expire(at);
        }
    }

    fn expire(&mut self, at: At) {
        let Some(f) = self.flows.get(&at) else { return };
        if self.closed || !f.started || f.reported {
            return;
        }
        self.release_probe(at);
        if self.readers == 0 {
            self.waiting.push(at);
            return;
        }
        let Some(f) = self.flows.get_mut(&at) else {
            return;
        };
        if f.ambiguous {
            return;
        }
        f.reported = true;
        self.record(at, "UDP response timeout", Outcome::Failure, Duration::ZERO);
    }

    pub fn close(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        let all: Vec<At> = self.flows.keys().copied().collect();
        for at in all {
            self.stop_unverifiable(at);
        }
    }
}

impl Drop for UdpLearning {
    fn drop(&mut self) {
        self.close();
    }
}
