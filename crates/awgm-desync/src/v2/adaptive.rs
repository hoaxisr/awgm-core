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

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Score {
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
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub updated: SystemTime,
    pub strategies: HashMap<String, Score>,
    pub hosts: Vec<String>,
    pub pinned: String,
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
        let a = o.adaptive.clone().unwrap_or_default();
        let catalog = catalog(o);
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

    fn prune(&self, s: &mut State, now: SystemTime) {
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
                if after(sc.last_success, latest.map(|l| l.1))
                    && after(sc.last_success, sc.last_failure)
                    && !banned(sc, now)
                {
                    latest = sc.last_success.map(|t| (id.as_str(), t));
                }
            }
        }
        let weight = |id: &str| -> f64 {
            if first
                .and_then(|e| e.strategies.get(id))
                .is_some_and(|sc| banned(sc, now))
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
        let weights = match self.weights(keys, now) {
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
    ) {
        let mut s = self.lock();
        if s.closed {
            return;
        }
        for key in keys {
            let e = s.entries.entry(key.clone()).or_insert_with(|| Entry {
                updated: now,
                strategies: HashMap::new(),
                hosts: Vec::new(),
                pinned: String::new(),
            });
            let sc = e.strategies.entry(id.into()).or_default();
            update_score(sc, outcome, latency, now);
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
