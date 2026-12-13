use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use sha2::{Digest, Sha256};

use super::gojson::{J, to_compact};
use super::options::{self, Options, Profile};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Failure,
    Handshake,
    Verified,
    Suspected,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Diagnostics {
    pub phase: &'static str,
    pub cause: &'static str,
    pub outcome: &'static str,
    pub counts: [u64; 10],
}

pub const DIAGNOSTIC_COUNTS: [&str; 10] = [
    "timeout",
    "eof",
    "reset",
    "tls_alert",
    "stall",
    "slow_read",
    "refused",
    "unreachable",
    "permission",
    "transport",
];

pub fn observation_class(reason: &str) -> (&'static str, &'static str) {
    let t = reason.to_lowercase();
    let has = |x: &str| t.contains(x);
    let phase = if t.starts_with("connect:") {
        "connect"
    } else if t.starts_with("background") {
        "verification"
    } else if has("udp") || t.starts_with("quic response") || t.starts_with("stun error response") {
        "udp"
    } else if t.starts_with("server response") {
        "first_flight"
    } else if t.starts_with("unverified transport degradation")
        || has("transfer")
        || has("active slow")
        || has("active stalled")
    {
        "transfer"
    } else {
        "first_flight"
    };
    let cause = if t == "tls alert" {
        "tls_alert"
    } else if has("partial response") || has("stalled-read") {
        "stall"
    } else if has("slow-read") {
        "slow_read"
    } else if has("timeout")
        || has("timed out")
        || has("deadline exceeded")
        || t == "initial probe budget exhausted"
    {
        "timeout"
    } else if has("connection reset") || has("broken pipe") {
        "reset"
    } else if has("eof") {
        "eof"
    } else if has("connection refused") {
        "refused"
    } else if has("unreachable") || has("no route to host") {
        "unreachable"
    } else if has("permission denied") || has("operation not permitted") {
        "permission"
    } else {
        "transport"
    };
    (phase, cause)
}

fn update_diagnostics(s: &mut Score, reason: &str, outcome: Outcome) {
    let mut d = s.diagnostics.take().unwrap_or_default();
    (d.phase, d.cause) = observation_class(reason);
    match outcome {
        Outcome::Verified => (d.outcome, d.cause) = ("verified", "verified_transfer"),
        Outcome::Handshake => (d.outcome, d.cause) = ("observed", "unverified_response"),
        Outcome::Suspected => d.outcome = "suspected",
        Outcome::Failure => d.outcome = "failure",
    }
    if matches!(outcome, Outcome::Failure | Outcome::Suspected) {
        let i = DIAGNOSTIC_COUNTS
            .iter()
            .position(|c| *c == d.cause)
            .unwrap_or(9);
        d.counts[i] += 1;
    }
    s.diagnostics = Some(d);
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Score {
    pub diagnostics: Option<Diagnostics>,
    pub success: u64,
    pub failure: u64,
    pub latency_ms: f64,
    pub last_reason: String,
    pub handshakes: u64,
    pub verified: u64,
    pub suspected: u64,
    pub consecutive_failures: u32,
    pub banned_until: Option<SystemTime>,
    pub last_failure: Option<SystemTime>,
    pub last_success: Option<SystemTime>,
    pub quic: Option<Box<Score>>,
    pub stun: Option<Box<Score>>,
    pub discord: Option<Box<Score>>,
    pub quic_last_failure: Option<SystemTime>,
    pub quic_last_success: Option<SystemTime>,
}

impl Score {
    fn slot(&self, protocol: &str) -> Option<&Option<Box<Score>>> {
        match protocol {
            "quic" => Some(&self.quic),
            "stun" => Some(&self.stun),
            "discord" => Some(&self.discord),
            _ => None,
        }
    }

    pub fn for_protocol(&self, protocol: &str) -> Score {
        if protocol.is_empty() {
            return self.clone();
        }
        if let Some(Some(p)) = self.slot(protocol) {
            return Score {
                diagnostics: p.diagnostics.clone(),
                success: p.success,
                failure: p.failure,
                latency_ms: p.latency_ms,
                consecutive_failures: p.consecutive_failures,
                banned_until: p.banned_until,
                last_failure: p.last_failure,
                last_success: p.last_success,
                ..Score::default()
            };
        }
        let mut r = Score::default();
        if protocol == "quic" {
            r.last_failure = self.quic_last_failure;
            r.last_success = self.quic_last_success;
            r.failure = u64::from(r.last_failure.is_some());
            r.success = u64::from(r.last_success.is_some());
        }
        r
    }

    pub(crate) fn set_protocol(&mut self, protocol: &str, v: &Score) {
        let p = Box::new(Score {
            diagnostics: v.diagnostics.clone(),
            success: v.success,
            failure: v.failure,
            latency_ms: v.latency_ms,
            consecutive_failures: v.consecutive_failures,
            banned_until: v.banned_until,
            last_failure: v.last_failure,
            last_success: v.last_success,
            ..Score::default()
        });
        match protocol {
            "quic" => self.quic = Some(p),
            "stun" => self.stun = Some(p),
            "discord" => self.discord = Some(p),
            _ => {}
        }
    }
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub updated: SystemTime,
    pub strategies: HashMap<String, Score>,
    pub hosts: Vec<String>,
    pub pinned: String,
    pub relearn_next: usize,
}

#[derive(Debug, Default)]
pub struct State {
    pub entries: HashMap<String, Entry>,
    pub active: HashMap<String, i64>,
    pub total: i64,
    pub current: String,
    pub reason: String,
    pub last_switch: String,
    pub route_generation: u64,
    pub closed: bool,
    pub relearning: HashMap<String, (SystemTime, bool)>,
    pub relearn_active: i64,
}

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_attempts: usize,
    pub max_concurrent: i64,
    pub max_entries: usize,
    pub ttl: Duration,
    pub timeout: Duration,
    pub max_buffer: usize,
    pub verify_bytes: u64,
}

#[derive(Debug)]
pub struct Learner {
    pub limits: Limits,
    pub catalog: Vec<Options>,
    pub ids: Vec<String>,
    pub state: Mutex<State>,
}

pub enum Dest<'a> {
    Domain(&'a str),
    Ip(IpAddr),
}

fn tcp_then_udp(profiles: &[Profile]) -> Vec<Profile> {
    let mut out = Vec::new();
    for net in ["tcp", "udp"] {
        for p in profiles.iter().filter(|p| p.network == net) {
            out.push(Profile {
                name: String::new(),
                ..p.clone()
            });
        }
    }
    out
}

pub fn strategy_id(o: &Options) -> String {
    let profiles = J::Arr(
        tcp_then_udp(o.profiles.as_deref().unwrap_or(&[]))
            .iter()
            .map(options::profile_json)
            .collect(),
    );
    let data = match &o.socket {
        Some(s) => to_compact(&J::Obj(vec![
            ("Profiles".into(), profiles),
            ("Socket".into(), options::socket_json(s)),
        ])),
        None => to_compact(&profiles),
    };
    let sum = Sha256::digest(data.as_bytes());
    format!("v2:{}", hex::encode(&sum[..16]))
}

const DEFAULT_CANDIDATES: &[&str] = &[
    "split",
    "tlsrec",
    "flowseal-general",
    "flowseal-youtube",
    "flowseal-simple",
    "flowseal-fake-tls-auto",
    "fake-md5",
    "fake-autottl",
    "fake-tlsrec",
    "seven-disorder",
    "hostfake-md5",
    "sni-delete",
    "oob",
    "disoob",
    "ipfrag",
    "fake-md5-badack",
    "fake-badack",
    "fake-badsum",
    "fake-noack",
    "fake-finrst",
    "split-overlap",
];

fn with_udp_of(tcp_from: &[Profile], o: &Options) -> Vec<Profile> {
    let mut out: Vec<Profile> = tcp_from
        .iter()
        .filter(|p| p.network == "tcp")
        .cloned()
        .collect();
    out.extend(
        o.profiles
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .filter(|p| p.network == "udp")
            .cloned(),
    );
    out
}

pub fn catalog(o: &Options) -> Vec<Options> {
    let mut out: Vec<Options> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut add = |mut c: Options| {
        c.auto_tune = None;
        c.adaptive = None;
        c.preset = String::new();
        if options::validate_engine(&c).is_err() || !seen.insert(strategy_id(&c)) {
            return;
        }
        out.push(c);
    };
    add(o.clone());
    let names: Vec<String> = match o.adaptive.as_ref().and_then(|a| a.candidates.clone()) {
        Some(c) => c,
        None => DEFAULT_CANDIDATES.iter().map(|s| s.to_string()).collect(),
    };
    for name in names {
        let Ok(c) = options::normalize(Options {
            preset: name,
            auto_tune: Some(false),
            ..Options::default()
        }) else {
            continue;
        };
        add(Options {
            profiles: Some(with_udp_of(c.profiles.as_deref().unwrap_or(&[]), o)),
            socket: o.socket.clone(),
            detour: o.detour.clone(),
            ..c
        });
    }
    for p in o
        .adaptive
        .as_ref()
        .and_then(|a| a.programs.as_deref())
        .unwrap_or(&[])
    {
        add(Options {
            profiles: Some(with_udp_of(p.profiles.as_deref().unwrap_or(&[]), o)),
            socket: p.socket.clone().or_else(|| o.socket.clone()),
            detour: o.detour.clone(),
            ..Options::default()
        });
    }
    if out.is_empty() {
        out.push(o.clone());
    }
    out
}

pub fn udp_catalog(o: &Options) -> Vec<Options> {
    let mut out: Vec<Options> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut add = |profiles: &[Profile]| {
        let c = Options {
            profiles: Some(
                profiles
                    .iter()
                    .filter(|p| p.network == "udp")
                    .cloned()
                    .collect(),
            ),
            detour: o.detour.clone(),
            ..Options::default()
        };
        if options::validate_engine(&c).is_ok() && seen.insert(strategy_id(&c)) {
            out.push(c);
        }
    };
    add(o.profiles.as_deref().unwrap_or(&[]));
    let stage = |blob: &str, ttl: i64, repeats: i64| options::Stage {
        kind: "fake".into(),
        blob: blob.into(),
        ip_ttl: ttl,
        repeats,
        ..options::Stage::default()
    };
    for recipe in 0..6i64 {
        let blob = match recipe {
            2 => "quic_initial_v2",
            1 | 4 | 5 => "udp_opaque",
            _ => "quic_initial",
        };
        let mut stages = Vec::new();
        if recipe == 4 {
            stages.extend((2..=5).map(|ttl| stage(blob, ttl, 2)));
        } else {
            let mut fake = stage(blob, 2 + recipe % 3, 2 + recipe);
            if blob != "udp_opaque" {
                fake.sni_pool = Some(
                    ["www.google.com", "fonts.googleapis.com", "dl.google.com"]
                        .map(String::from)
                        .to_vec(),
                );
            }
            stages.push(fake);
        }
        if recipe == 1 || recipe == 5 {
            stages.push(options::Stage {
                kind: "udplen".into(),
                increment: 16 + recipe * 4,
                ..options::Stage::default()
            });
        }
        add(&[Profile {
            name: format!("udp-{recipe}"),
            network: "udp".into(),
            payload: Some(
                ["quic_initial", "stun", "discord_ip_discovery"]
                    .map(String::from)
                    .to_vec(),
            ),
            stages: Some(stages),
            ..Profile::default()
        }]);
    }
    for p in o
        .adaptive
        .as_ref()
        .and_then(|a| a.programs.as_deref())
        .unwrap_or(&[])
    {
        add(p.profiles.as_deref().unwrap_or(&[]));
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplyKey {
    pub kind: &'static str,
    pub id: Vec<u8>,
    pub method: u16,
}

fn quic_reply_ids(b: &[u8]) -> Option<(&[u8], &[u8])> {
    if b.len() < 7 || b[0] & 0x80 == 0 {
        return None;
    }
    let n = usize::from(b[5]);
    if n > 20 || 6 + n >= b.len() {
        return None;
    }
    let dst = &b[6..6 + n];
    let p = 6 + n;
    let n = usize::from(b[p]);
    if n > 20 || p + 1 + n > b.len() {
        return None;
    }
    Some((dst, &b[p + 1..p + 1 + n]))
}

pub fn established_quic_packet(b: &[u8]) -> bool {
    if b.is_empty() || b[0] & 0x40 == 0 {
        return false;
    }
    if b[0] & 0x80 == 0 {
        return true;
    }
    if quic_reply_ids(b).is_none() {
        return false;
    }
    matches!(
        u32::from_be_bytes([b[1], b[2], b[3], b[4]]),
        1 | 0x6b33_43cf | 0xff00_001d
    )
}

fn be16(b: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([b[i], b[i + 1]])
}

fn stun_shape(b: &[u8]) -> bool {
    b.len() >= 20
        && b[0] & 0xc0 == 0
        && u32::from_be_bytes([b[4], b[5], b[6], b[7]]) == 0x2112_a442
        && usize::from(be16(b, 2)) + 20 == b.len()
}

pub fn request_key(b: &[u8]) -> Option<ReplyKey> {
    if super::udp::quic_initial(b) {
        let (_, src) = quic_reply_ids(b)?;
        return Some(ReplyKey {
            kind: "quic",
            id: src.to_vec(),
            method: 0,
        });
    }
    if stun_shape(b) && be16(b, 0) & 0x0110 == 0 {
        return Some(ReplyKey {
            kind: "stun",
            id: b[8..20].to_vec(),
            method: be16(b, 0) & 0x3eef,
        });
    }
    if b.len() == 74 && be16(b, 0) == 1 && be16(b, 2) == 70 {
        return Some(ReplyKey {
            kind: "discord",
            id: b[4..8].to_vec(),
            method: 0,
        });
    }
    None
}

impl ReplyKey {
    pub fn matches(&self, b: &[u8]) -> bool {
        match self.kind {
            "stun" => {
                stun_shape(b) && {
                    let typ = be16(b, 0);
                    typ & 0x0100 != 0 && typ & 0x3eef == self.method && b[8..20] == self.id[..]
                }
            }
            "discord" => {
                b.len() == 74 && be16(b, 0) == 2 && be16(b, 2) == 70 && b[4..8] == self.id[..]
            }
            "quic" => {
                if b.is_empty() {
                    return false;
                }
                if b[0] & 0x80 != 0 {
                    return quic_reply_ids(b).is_some_and(|(d, _)| d == &self.id[..]);
                }
                b[0] & 0x40 != 0
                    && b.len() >= 1 + self.id.len() + 17
                    && b[1..1 + self.id.len()] == self.id[..]
            }
            _ => false,
        }
    }

    pub fn error_response(&self, b: &[u8]) -> bool {
        self.kind == "stun" && b.len() >= 2 && b[1] & 0x10 != 0
    }
}

pub fn expects_reply(b: &[u8]) -> bool {
    match super::udp::udp_payload_type(b) {
        "quic_initial" | "discord_ip_discovery" => true,
        "stun" => be16(b, 0) & 0x0110 == 0,
        _ => false,
    }
}

fn parent_domain(host: &str) -> Option<String> {
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 || labels.iter().any(|l| l.is_empty()) {
        return None;
    }
    let n = labels.len();
    let second = labels[n - 2];
    let take = if labels[n - 1].len() == 2
        && matches!(second, "co" | "com" | "net" | "org" | "gov" | "edu" | "ac")
    {
        3
    } else {
        2
    };
    (n >= take).then(|| labels[n - take..].join("."))
}

pub fn destination_keys(d: Dest, port: u16, generation: u64) -> Vec<String> {
    let suffix = format!("|route:{generation}");
    match d {
        Dest::Domain(fqdn) => {
            let mut keys = vec![format!("host:{}:{port}{suffix}", fqdn.to_lowercase())];
            let host = fqdn.to_lowercase();
            let host = host.trim_end_matches('.');
            if let Some(parent) = parent_domain(host).filter(|p| p != host) {
                keys.push(format!("parent:{parent}:{port}{suffix}"));
            }
            keys.push(format!("global{suffix}"));
            keys
        }
        Dest::Ip(ip) => {
            let ip = ip.to_canonical();
            let (host, subnet) = match ip {
                IpAddr::V4(v) => {
                    let o = v.octets();
                    (v.to_string(), format!("{}.{}.{}.0/24", o[0], o[1], o[2]))
                }
                IpAddr::V6(v) => {
                    let mut o = v.octets();
                    o[7..].fill(0);
                    (
                        format!("[{v}]"),
                        format!("{}/56", std::net::Ipv6Addr::from(o)),
                    )
                }
            };
            vec![
                format!("host:{host}:{port}{suffix}"),
                format!("subnet:{subnet}:{port}{suffix}"),
                format!("global{suffix}"),
            ]
        }
    }
}

fn after(a: Option<SystemTime>, b: Option<SystemTime>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => a > b,
        (Some(_), None) => true,
        _ => false,
    }
}

fn banned(s: &Score, now: SystemTime) -> bool {
    s.banned_until.is_some_and(|b| b > now)
}

fn update_score(s: &mut Score, outcome: Outcome, latency: Duration, now: SystemTime) {
    match outcome {
        Outcome::Verified => {
            s.last_success = Some(now);
            s.success += 1;
            s.verified += 1;
            s.consecutive_failures = 0;
            s.banned_until = None;
        }
        Outcome::Failure => {
            s.failure += 1;
            let stale = s.last_failure.is_none_or(|f| {
                now.duration_since(f).unwrap_or_default() > Duration::from_secs(60)
            });
            if stale {
                s.consecutive_failures = 0;
            }
            s.consecutive_failures += 1;
            s.last_failure = Some(now);
            if s.consecutive_failures >= 2 {
                s.banned_until =
                    Some(now + Duration::from_secs(60 * u64::from(s.consecutive_failures.min(5))));
            }
        }
        Outcome::Suspected => s.suspected += 1,
        Outcome::Handshake => s.handshakes += 1,
    }
    if !latency.is_zero() {
        let ms = latency.as_micros() as f64 / 1000.0;
        s.latency_ms = if s.latency_ms == 0.0 {
            ms
        } else {
            0.8 * s.latency_ms + 0.2 * ms
        };
    }
}

impl Learner {
    pub fn new(o: &Options) -> Self {
        Self::with_catalog(o, catalog(o))
    }

    pub fn new_udp(o: &Options) -> Self {
        Self::with_catalog(o, udp_catalog(o))
    }

    fn with_catalog(o: &Options, catalog: Vec<Options>) -> Self {
        let a = o.adaptive.clone().unwrap_or_default();
        Self {
            limits: Limits {
                max_attempts: a.max_attempts.max(1) as usize,
                max_concurrent: a.max_concurrent.max(1),
                max_entries: a.max_entries.max(1) as usize,
                ttl: Duration::from_nanos(a.ttl.max(0) as u64),
                timeout: Duration::from_nanos(a.timeout.max(0) as u64),
                max_buffer: a.max_buffer.max(0) as usize,
                verify_bytes: if a.verify_bytes == 0 {
                    32768
                } else {
                    a.verify_bytes as u64
                },
            },
            ids: catalog.iter().map(strategy_id).collect(),
            catalog,
            state: Mutex::new(State::default()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn prune(&self, s: &mut State, now: SystemTime) {
        let ttl = self.limits.ttl;
        s.entries
            .retain(|_, e| now.duration_since(e.updated).unwrap_or_default() <= ttl);
        while s.entries.len() > self.limits.max_entries {
            let Some(oldest) = s
                .entries
                .iter()
                .min_by_key(|(_, e)| e.updated)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            s.entries.remove(&oldest);
        }
    }

    pub fn acquire(&self, key: &str) -> bool {
        let mut s = self.lock();
        let limit = self.limits.max_concurrent;
        if s.closed || s.total >= limit * 16 || s.active.get(key).copied().unwrap_or(0) >= limit {
            return false;
        }
        s.total += 1;
        *s.active.entry(key.into()).or_default() += 1;
        true
    }

    pub fn release(&self, key: &str) {
        let mut s = self.lock();
        if let Some(n) = s.active.get_mut(key)
            && *n > 0
        {
            *n -= 1;
            let zero = *n == 0;
            s.total -= 1;
            if zero {
                s.active.remove(key);
            }
        }
    }

    pub fn route_generation(&self) -> u64 {
        self.lock().route_generation
    }

    pub fn interface_updated(&self) {
        let mut s = self.lock();
        if !s.closed {
            s.route_generation += 1;
        }
    }

    pub fn weights(&self, keys: &[String], now: SystemTime) -> Result<Vec<f64>, usize> {
        self.weights_for(keys, now, "")
    }

    pub fn weights_for(
        &self,
        keys: &[String],
        now: SystemTime,
        protocol: &str,
    ) -> Result<Vec<f64>, usize> {
        let mut s = self.lock();
        self.prune(&mut s, now);
        let first = s.entries.get(&keys[0]);
        if let Some(e) = first.filter(|e| !e.pinned.is_empty())
            && let Some(i) = self.ids.iter().position(|id| *id == e.pinned)
        {
            return Err(i);
        }
        let mut latest: Option<(&str, SystemTime)> = None;
        if let Some(e) = first {
            for (id, sc) in &e.strategies {
                let sc = sc.for_protocol(protocol);
                if after(sc.last_success, latest.map(|l| l.1))
                    && after(sc.last_success, sc.last_failure)
                    && !banned(&sc, now)
                {
                    latest = sc.last_success.map(|t| (id.as_str(), t));
                }
            }
        }
        let weight = |id: &str| -> f64 {
            if first
                .and_then(|e| e.strategies.get(id))
                .is_some_and(|sc| banned(&sc.for_protocol(protocol), now))
            {
                return -1.0;
            }
            if latest.is_some_and(|l| l.0 == id) {
                return 2.0;
            }
            for (i, key) in keys.iter().enumerate() {
                let Some(e) = s.entries.get(key) else {
                    continue;
                };
                let Some(sc) = e.strategies.get(id) else {
                    continue;
                };
                let sc = sc.for_protocol(protocol);
                if i > 0 && !key.starts_with("global") && (e.hosts.len() < 3 || sc.success < 8) {
                    continue;
                }
                let n = sc.success + sc.failure;
                return (sc.success as f64 + 1.0) / (n as f64 + 2.0)
                    - i as f64 * 0.03
                    - sc.latency_ms / 1e7;
            }
            0.5
        };
        Ok(self.ids.iter().map(|id| weight(id)).collect())
    }

    pub fn ranked(&self, keys: &[String], limit: usize, now: SystemTime) -> Vec<usize> {
        self.ranked_for(keys, limit, now, "")
    }

    pub fn ranked_for(
        &self,
        keys: &[String],
        limit: usize,
        now: SystemTime,
        protocol: &str,
    ) -> Vec<usize> {
        let weights = match self.weights_for(keys, now, protocol) {
            Ok(w) => w,
            Err(pinned) => return vec![pinned],
        };
        let mut weighted: Vec<(usize, f64)> = weights.into_iter().enumerate().collect();
        weighted.sort_by(|a, b| b.1.total_cmp(&a.1));
        let mut out: Vec<usize> = weighted
            .iter()
            .filter(|w| w.1 >= 0.0)
            .take(limit)
            .map(|w| w.0)
            .collect();
        if out.is_empty()
            && let Some(w) = weighted.first()
        {
            out.push(w.0);
        }
        out
    }

    pub fn record(
        &self,
        keys: &[String],
        id: &str,
        reason: &str,
        outcome: Outcome,
        latency: Duration,
        now: SystemTime,
    ) -> bool {
        self.record_for(keys, id, reason, outcome, latency, now, "")
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_for(
        &self,
        keys: &[String],
        id: &str,
        reason: &str,
        outcome: Outcome,
        latency: Duration,
        now: SystemTime,
        protocol: &str,
    ) -> bool {
        let mut s = self.lock();
        if s.closed {
            return false;
        }
        for key in keys {
            let e = s.entries.entry(key.clone()).or_insert_with(|| Entry {
                updated: now,
                strategies: HashMap::new(),
                hosts: Vec::new(),
                pinned: String::new(),
                relearn_next: 0,
            });
            let sc = e.strategies.entry(id.into()).or_default();
            if !protocol.is_empty() {
                let mut p = sc.for_protocol(protocol);
                update_score(&mut p, outcome, latency, now);
                update_diagnostics(&mut p, reason, outcome);
                sc.set_protocol(protocol, &p);
            }
            update_score(sc, outcome, latency, now);
            update_diagnostics(sc, reason, outcome);
            if protocol == "quic" {
                match outcome {
                    Outcome::Verified => sc.quic_last_success = Some(now),
                    Outcome::Failure => sc.quic_last_failure = Some(now),
                    _ => {}
                }
            }
            sc.last_reason = reason.into();
            e.updated = now;
            if e.hosts.len() < 8 && !e.hosts.contains(&keys[0]) {
                e.hosts.push(keys[0].clone());
            }
        }
        if !s.current.is_empty() && s.current != id {
            s.last_switch = format!("{} -> {id}: {reason}", s.current);
        }
        s.current = id.into();
        s.reason = reason.into();
        self.prune(&mut s, now);
        matches!(outcome, Outcome::Failure | Outcome::Suspected)
            && keys
                .first()
                .and_then(|k| s.entries.get(k))
                .is_some_and(|e| {
                    e.pinned.is_empty()
                        && (outcome == Outcome::Suspected
                            || e.strategies
                                .get(id)
                                .is_some_and(|sc| sc.consecutive_failures >= 2))
                })
    }

    pub fn relearn_begin(
        &self,
        key: &str,
        force: bool,
        now: SystemTime,
    ) -> Result<Option<Vec<usize>>, String> {
        let mut s = self.lock();
        if s.closed {
            return Err("use of closed network connection".into());
        }
        let since = |at: SystemTime| now.duration_since(at).unwrap_or_default();
        if let Some(&(at, running)) = s.relearning.get(key) {
            if running {
                return Ok(None);
            }
            if !force && since(at) < Duration::from_secs(45) {
                return Ok(None);
            }
        }
        let cap = self.limits.max_entries;
        if s.relearning.len() >= cap {
            s.relearning
                .retain(|_, (at, running)| *running || since(*at) <= Duration::from_secs(60));
        }
        if s.relearning.len() >= cap || s.relearn_active >= self.limits.max_concurrent {
            return Err("background verification limit reached".into());
        }
        self.prune(&mut s, now);
        let (offset, pinned) = s
            .entries
            .get(key)
            .map_or((0, ""), |e| (e.relearn_next, e.pinned.as_str()));
        let n = self.ids.len();
        let mut order: Vec<usize> = (0..n).map(|i| (i + offset) % n).collect();
        if let Some(i) = self
            .ids
            .iter()
            .position(|id| !pinned.is_empty() && id == pinned)
        {
            order = vec![i];
        }
        order.truncate(self.limits.max_attempts);
        s.relearning.insert(key.into(), (now, true));
        s.relearn_active += 1;
        Ok(Some(order))
    }

    pub fn relearn_end(&self, key: &str) {
        let mut s = self.lock();
        s.relearn_active -= 1;
        if let Some(r) = s.relearning.get_mut(key) {
            r.1 = false;
        }
    }

    pub fn pin_changed(&self, key: &str, idx: usize) -> bool {
        let s = self.lock();
        s.entries
            .get(key)
            .is_some_and(|e| !e.pinned.is_empty() && e.pinned != self.ids[idx])
    }

    pub fn relearn_attempt(&self, key: &str, idx: usize, now: SystemTime) -> bool {
        let mut s = self.lock();
        let pinned = s
            .entries
            .get(key)
            .map(|e| e.pinned.clone())
            .unwrap_or_default();
        if s.closed || (!pinned.is_empty() && pinned != self.ids[idx]) {
            return false;
        }
        if !pinned.is_empty() {
            return true;
        }
        let next = (idx + 1) % self.ids.len();
        if next == 0 && !s.entries.contains_key(key) {
            return true;
        }
        let e = s.entries.entry(key.into()).or_insert_with(|| Entry {
            updated: now,
            strategies: HashMap::new(),
            hosts: Vec::new(),
            pinned: String::new(),
            relearn_next: 0,
        });
        e.relearn_next = next;
        e.updated = now;
        self.prune(&mut s, now);
        true
    }
}

fn u16_at(b: &[u8], i: usize) -> usize {
    usize::from(u16::from_be_bytes([b[i], b[i + 1]]))
}

pub fn possible_client_hello(mut data: &[u8]) -> bool {
    if data.is_empty() {
        return true;
    }
    if data[0] != 22 {
        return false;
    }
    while !data.is_empty() {
        if data.len() < 5 {
            return true;
        }
        if data[0] != 22 || data[1] != 3 || data[2] > 3 {
            return false;
        }
        let n = u16_at(data, 3);
        if n == 0 || n > 18432 {
            return false;
        }
        if data.len() < 5 + n {
            return true;
        }
        data = &data[5 + n..];
    }
    true
}

pub fn replayable_client_hello(mut data: &[u8]) -> bool {
    if data.is_empty() || !possible_client_hello(data) {
        return false;
    }
    let mut hello = Vec::new();
    while !data.is_empty() {
        if data.len() < 5 {
            return false;
        }
        let n = u16_at(data, 3);
        if data.len() < 5 + n {
            return false;
        }
        hello.extend_from_slice(&data[5..5 + n]);
        data = &data[5 + n..];
    }
    if hello.len() < 4 || hello[0] != 1 {
        return false;
    }
    let length = usize::from(hello[1]) << 16 | usize::from(hello[2]) << 8 | usize::from(hello[3]);
    if length != hello.len() - 4 || length < 41 {
        return false;
    }
    let p = &hello[4..];
    if p[0] != 3 || p[1] > 3 {
        return false;
    }
    let p = &p[34..];
    let n = usize::from(p[0]);
    if n > 32 || p.len() < 1 + n + 2 {
        return false;
    }
    let p = &p[1 + n..];
    let n = u16_at(p, 0);
    if n < 2 || !n.is_multiple_of(2) || p.len() < 2 + n + 1 {
        return false;
    }
    let p = &p[2 + n..];
    let n = usize::from(p[0]);
    if n < 1 || p.len() < 1 + n {
        return false;
    }
    let p = &p[1 + n..];
    if p.is_empty() {
        return true;
    }
    if p.len() < 2 {
        return false;
    }
    let n = u16_at(p, 0);
    let mut p = &p[2..];
    if n != p.len() {
        return false;
    }
    let mut seen = std::collections::HashSet::new();
    while !p.is_empty() {
        if p.len() < 4 {
            return false;
        }
        let kind = u16_at(p, 0);
        let size = u16_at(p, 2);
        if kind == 42 || !seen.insert(kind) || p.len() < 4 + size {
            return false;
        }
        p = &p[4 + size..];
    }
    true
}
