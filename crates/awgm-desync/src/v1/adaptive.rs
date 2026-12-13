use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use sha2::{Digest, Sha256};

use super::catalogue;
use super::options::{self, OPTIONS, Rec, V};
use crate::v2::gojson::{J, to_compact};
use crate::v2::snapshot::go_time;

pub use crate::v2::adaptive::{
    Dest, destination_keys, possible_client_hello, replayable_client_hello,
};

pub const MAX_STRATEGIES: usize = 544;

type Obj = Vec<(String, J)>;

fn get<'a>(o: &'a Obj, key: &str) -> Option<&'a J> {
    o.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn put(o: &mut Obj, key: &str, v: J) {
    match o.iter_mut().find(|(k, _)| k == key) {
        Some(slot) => slot.1 = v,
        None => o.push((key.to_string(), v)),
    }
}

fn same(a: Option<&J>, b: Option<&J>) -> bool {
    a.map(to_compact) == b.map(to_compact)
}

fn into_obj(j: J) -> Obj {
    match j {
        J::Obj(o) => o,
        _ => Vec::new(),
    }
}

pub fn strategy_params(o: &Rec) -> Obj {
    let mut c = o.clone();
    c.set_s("preset", "");
    c.set_s("strategy", "");
    c.set("auto_tune", V::OptBool(None));
    c.set("adaptive", V::Rec(None));
    let mut p = into_obj(c.to_json(None, true));
    if o.explicit("wscale") {
        put(&mut p, "wscale", J::int(o.i("wscale")));
    }
    p.sort_by(|a, b| a.0.cmp(&b.0));
    p
}

pub fn strategy_id(o: &Rec) -> String {
    let mut c = o.clone();
    let mode = o.s("mode").to_string();
    if c.s("tlsrec_pos").is_empty() && (mode == "tlsrec" || c.b("tlsrec_first")) {
        let pos = c.s("split_pos").to_string();
        c.set_s("tlsrec_pos", &pos);
    }
    for (key, default) in [
        ("fake_placement", "before"),
        ("fake_tls_template", "original"),
        ("hostfake_mode", "legacy"),
        ("quic_order", "forward"),
    ] {
        if c.s(key) == default {
            c.set_s(key, "");
        }
    }
    let order = if mode.contains("disorder") || mode == "disoob" {
        "reverse"
    } else {
        "forward"
    };
    if c.s("segment_order") == order {
        c.set_s("segment_order", "");
    }
    if !c.s("http_mod").is_empty() {
        let mut mods: Vec<&str> = o.s("http_mod").split(',').collect();
        mods.sort_unstable();
        c.set_s("http_mod", &mods.join(","));
    }
    let data = to_compact(&J::Obj(strategy_params(&c)));
    let sum = Sha256::digest(data.as_bytes());
    format!("{mode}:{}", hex::encode(&sum[..16]))
}

fn default_params(mode: &str) -> Obj {
    let mut d = Rec::new(&OPTIONS);
    d.set_s("mode", mode);
    match super::normalize(d) {
        Ok(d) => strategy_params(&d),
        Err(_) => vec![
            ("mode".into(), J::str(mode)),
            ("udp_mode".into(), J::str("none")),
        ],
    }
}

pub fn catalog(o: &Rec) -> Vec<Rec> {
    let mut params = into_obj(options::options_json(o));
    params.retain(|(k, _)| !matches!(k.as_str(), "preset" | "strategy" | "auto_tune" | "adaptive"));
    let udp = o.s("udp_mode");
    if !udp.is_empty() && udp != "none" {
        put(
            &mut params,
            "udp_keep_socket",
            J::Bool(o.b("udp_keep_socket")),
        );
    }
    if o.explicit("wscale") {
        put(&mut params, "wscale", J::int(o.i("wscale")));
    }
    let defaults = default_params(o.s("mode"));
    let constrained = |key: &str| o.explicit(key) || !same(get(&params, key), get(&defaults, key));
    let mut out: Vec<Rec> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    let mut add = |mode: &str, changes: Vec<(&str, J)>| {
        if out.len() == MAX_STRATEGIES || (o.explicit("mode") && mode != o.s("mode")) {
            return;
        }
        let mut trial = params.clone();
        put(&mut trial, "mode", J::str(mode));
        for (key, value) in changes {
            if constrained(key) && !same(Some(&value), get(&params, key)) {
                return;
            }
            put(&mut trial, key, value);
        }
        let Ok(candidate) = options::decode_options(&J::Obj(trial)) else {
            return;
        };
        let Ok(candidate) = super::normalize(candidate) else {
            return;
        };
        if options::validate_engine(&candidate).is_err() {
            return;
        }
        let id = strategy_id(&candidate);
        if !seen.contains(&id) {
            seen.push(id);
            out.push(candidate);
        }
    };
    let mode = o.s("mode");
    add(mode, vec![]);
    for m in ["split", "tlsrec", "multi_split", "disorder", "fake_split"] {
        if m == "multi_split" && !constrained("split_pos") {
            add(m, vec![("split_pos", J::str("1,midsld"))]);
            continue;
        }
        add(m, vec![]);
    }
    let split_mode = match mode {
        "none" | "fake" | "oob" | "tlsrec" => "split",
        m => m,
    };
    let record_mode = if o.b("tlsrec_first") { mode } else { "tlsrec" };
    for pos in ["6", "sni+1", "midsld"] {
        add(record_mode, vec![("tlsrec_pos", J::str(pos))]);
    }
    for pos in ["1", "sni+1", "1,midsld", "host+1,midsld,endhost-1"] {
        add(split_mode, vec![("split_pos", J::str(pos))]);
    }
    let delay_mode = if mode == "none" { "split" } else { mode };
    for delay in ["5ms", "20ms"] {
        add(delay_mode, vec![("delay", J::str(delay))]);
    }
    for pos in ["6", "sni+1"] {
        add(
            split_mode,
            vec![("tlsrec_first", J::Bool(true)), ("tlsrec_pos", J::str(pos))],
        );
    }
    add(split_mode, vec![("segment_order", J::str("reverse"))]);
    let fake_mode = match mode {
        "fake" | "fake_split" | "fake_disorder" | "hostfakesplit" | "oob" | "disoob" => mode,
        _ => "fake_split",
    };
    for placement in ["between", "before_between"] {
        add(fake_mode, vec![("fake_placement", J::str(placement))]);
    }
    add(fake_mode, vec![("fake_delay", J::str("5ms"))]);
    if o.s("fake_payload").is_empty() {
        add(fake_mode, vec![("fake_tls_random", J::Bool(true))]);
        add(fake_mode, vec![("fake_tls_size", J::int(4096))]);
        add(fake_mode, vec![("fake_tls_size", J::int(8192))]);
        add(fake_mode, vec![("fake_tls_template", J::str("compact"))]);
    }
    add("hostfakesplit", vec![("hostfake_mode", J::str("replace"))]);
    for m in ["hcsmix", "dcsmix", "rmspace", "hcsmix,dcsmix,rmspace"] {
        add(split_mode, vec![("http_mod", J::str(m))]);
    }
    for p in catalogue::profiles() {
        let chain = J::Arr(p.chain.iter().map(|s| s.to_json(None, false)).collect());
        add("chain", vec![("split_pos", J::str("")), ("chain", chain)]);
    }
    if out.is_empty() {
        out.push(o.clone());
    }
    out
}

pub fn partition(tag: &str, o: &Rec) -> String {
    let mut h = Sha256::new();
    h.update(tag.as_bytes());
    h.update([0]);
    h.update(to_compact(&options::options_json(o)).as_bytes());
    hex::encode(&h.finalize()[..16])
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Score {
    pub success: u64,
    pub failure: u64,
    pub latency_ms: f64,
    pub last_reason: String,
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub updated: SystemTime,
    pub strategies: HashMap<String, Score>,
    pub hosts: Vec<String>,
}

#[derive(Debug, Default)]
struct State {
    entries: HashMap<String, Entry>,
    active: HashMap<String, usize>,
    total: usize,
    current: String,
    reason: String,
    last_switch: String,
    route_generation: u64,
    closed: bool,
}

pub struct Learner {
    pub catalog: Vec<Rec>,
    pub ids: Vec<String>,
    pub partition: String,
    pub max_attempts: usize,
    pub timeout: Duration,
    pub max_buffer: usize,
    max_concurrent: usize,
    max_entries: usize,
    ttl: Duration,
    state: Mutex<State>,
}

fn int(a: Option<&Rec>, key: &str) -> usize {
    a.map_or(0, |a| a.i(key).max(0) as usize)
}

fn nanos(a: Option<&Rec>, key: &str) -> Duration {
    Duration::from_nanos(a.map_or(0, |a| a.i(key).max(0) as u64))
}

impl Learner {
    pub fn new(tag: &str, o: &Rec) -> Self {
        let catalog = catalog(o);
        let a = o.rec("adaptive");
        Self {
            ids: catalog.iter().map(strategy_id).collect(),
            catalog,
            partition: partition(tag, o),
            max_attempts: int(a, "max_attempts").max(1),
            timeout: nanos(a, "timeout"),
            max_buffer: int(a, "max_buffer"),
            max_concurrent: int(a, "max_concurrent"),
            max_entries: int(a, "max_entries"),
            ttl: nanos(a, "ttl"),
            state: Mutex::new(State::default()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn prune(&self, s: &mut State, now: SystemTime) {
        let ttl = self.ttl;
        s.entries
            .retain(|_, e| now.duration_since(e.updated).unwrap_or_default() <= ttl);
        while s.entries.len() > self.max_entries {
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
        let limit = self.max_concurrent;
        if s.closed || s.total >= limit * 16 || s.active.get(key).copied().unwrap_or(0) >= limit {
            return false;
        }
        s.total += 1;
        *s.active.entry(key.to_string()).or_default() += 1;
        true
    }

    pub fn release(&self, key: &str) {
        let mut s = self.lock();
        if let Some(n) = s.active.get_mut(key) {
            *n -= 1;
            let empty = *n == 0;
            s.total -= 1;
            if empty {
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

    pub fn close(&self) {
        self.lock().closed = true;
    }

    pub fn closed(&self) -> bool {
        self.lock().closed
    }

    pub fn ranked(&self, keys: &[String], limit: usize, now: SystemTime) -> Vec<usize> {
        let mut s = self.lock();
        self.prune(&mut s, now);
        let weight = |id: &str| {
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
        let mut w: Vec<(usize, f64)> = self.ids.iter().map(|id| weight(id)).enumerate().collect();
        w.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        w.into_iter().take(limit).map(|(i, _)| i).collect()
    }

    pub fn observe(
        &self,
        keys: &[String],
        idx: usize,
        reason: &str,
        success: bool,
        latency: Duration,
        now: SystemTime,
    ) {
        let mut s = self.lock();
        if s.closed {
            return;
        }
        let id = &self.ids[idx];
        for key in keys {
            let e = s.entries.entry(key.clone()).or_insert_with(|| Entry {
                updated: now,
                strategies: HashMap::new(),
                hosts: Vec::new(),
            });
            let sc = e.strategies.entry(id.clone()).or_default();
            if success {
                sc.success += 1;
            } else {
                sc.failure += 1;
            }
            if !latency.is_zero() {
                let ms = latency.as_micros() as f64 / 1000.0;
                sc.latency_ms = if sc.latency_ms == 0.0 {
                    ms
                } else {
                    0.8 * sc.latency_ms + 0.2 * ms
                };
            }
            sc.last_reason = reason.to_string();
            e.updated = now;
            if e.hosts.len() < 8 && !e.hosts.contains(&keys[0]) {
                e.hosts.push(keys[0].clone());
            }
        }
        if !s.current.is_empty() && s.current != *id {
            s.last_switch = format!("{} -> {id}: {reason}", s.current);
        }
        s.current = id.clone();
        s.reason = reason.to_string();
        self.prune(&mut s, now);
    }

    pub fn clear(&self) {
        let mut s = self.lock();
        s.entries.clear();
        s.current.clear();
        s.reason = "cleared".into();
        s.last_switch.clear();
    }

    pub fn stats(&self, now: SystemTime) -> Snapshot {
        let mut s = self.lock();
        self.prune(&mut s, now);
        Snapshot {
            route_generation: s.route_generation,
            last_switch: s.last_switch.clone(),
            partition: self.partition.clone(),
            entries: s
                .entries
                .iter()
                .map(|(k, e)| (k.clone(), e.updated, entry_json(e)))
                .collect(),
            active: s.total,
            current: s.current.clone(),
            reason: s.reason.clone(),
        }
    }
}

fn entry_json(e: &Entry) -> J {
    let mut ids: Vec<&String> = e.strategies.keys().collect();
    ids.sort();
    let mut o = vec![
        ("updated".into(), J::Str(go_time(Some(e.updated)))),
        (
            "strategies".into(),
            J::Obj(
                ids.into_iter()
                    .map(|id| {
                        let s = &e.strategies[id];
                        (
                            id.clone(),
                            J::Obj(vec![
                                ("success".into(), J::Num(s.success.to_string())),
                                ("failure".into(), J::Num(s.failure.to_string())),
                                ("latency_ms".into(), J::Num(format!("{}", s.latency_ms))),
                                ("last_reason".into(), J::str(&s.last_reason)),
                            ]),
                        )
                    })
                    .collect(),
            ),
        ),
    ];
    if !e.hosts.is_empty() {
        o.push((
            "hosts".into(),
            J::Arr(e.hosts.iter().map(|h| J::str(h)).collect()),
        ));
    }
    J::Obj(o)
}

#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    pub route_generation: u64,
    pub last_switch: String,
    pub partition: String,
    pub entries: Vec<(String, SystemTime, J)>,
    pub active: usize,
    pub current: String,
    pub reason: String,
}

impl Snapshot {
    pub fn manual(current: String) -> Self {
        Self {
            current,
            reason: "manual strategy".into(),
            ..Self::default()
        }
    }

    fn json(&self, entries: &[&(String, SystemTime, J)], tail: Option<(usize, bool)>) -> J {
        let mut o = Vec::new();
        if self.route_generation != 0 {
            o.push((
                "route_generation".into(),
                J::Num(self.route_generation.to_string()),
            ));
        }
        if !self.last_switch.is_empty() {
            o.push(("last_switch".into(), J::str(&self.last_switch)));
        }
        o.push(("version".into(), J::int(1)));
        o.push(("partition".into(), J::str(&self.partition)));
        let mut sorted = entries.to_vec();
        sorted.sort_by(|a, b| a.0.cmp(&b.0));
        o.push((
            "entries".into(),
            J::Obj(
                sorted
                    .iter()
                    .map(|(k, _, v)| (k.clone(), v.clone()))
                    .collect(),
            ),
        ));
        o.push(("active".into(), J::int(self.active as i64)));
        if !self.current.is_empty() {
            o.push(("current".into(), J::str(&self.current)));
        }
        if !self.reason.is_empty() {
            o.push(("reason".into(), J::str(&self.reason)));
        }
        if let Some((count, truncated)) = tail {
            o.push(("entry_count".into(), J::int(count as i64)));
            o.push(("entries_truncated".into(), J::Bool(truncated)));
        }
        J::Obj(o)
    }

    pub fn to_json(&self) -> J {
        let all: Vec<&(String, SystemTime, J)> = self.entries.iter().collect();
        self.json(&all, None)
    }

    pub fn diagnostic(mut self, budget: usize) -> (J, usize) {
        if self.reason.len() > 1024 {
            let mut cut = 1024;
            while !self.reason.is_char_boundary(cut) {
                cut -= 1;
            }
            self.reason.truncate(cut);
        }
        let count = self.entries.len();
        let base = self.json(&[], Some((count, count > 0)));
        let mut used = to_compact(&base).len();
        if used >= budget {
            return (base, used);
        }
        let mut order: Vec<&(String, SystemTime, J)> = self.entries.iter().collect();
        order.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let mut kept = Vec::new();
        for item in order {
            if kept.len() >= 64 {
                break;
            }
            let cost = to_compact(&J::str(&item.0)).len() + to_compact(&item.2).len() + 2;
            if used + cost > budget {
                continue;
            }
            kept.push(item);
            used += cost;
        }
        let out = self.json(&kept, Some((count, kept.len() < count)));
        (out, used)
    }
}
