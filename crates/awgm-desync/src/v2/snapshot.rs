use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use super::adaptive::{DIAGNOSTIC_COUNTS, Dest, Entry, Learner, Score, destination_keys};
use super::gojson::{J, to_compact};
use super::options::{self, Options};

const ZERO_TIME: &str = "0001-01-01T00:00:00Z";

pub fn go_time(t: Option<SystemTime>) -> String {
    let Some(d) = t.and_then(|t| t.duration_since(UNIX_EPOCH).ok()) else {
        return ZERO_TIME.into();
    };
    let secs = d.as_secs();
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let mut out = format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    );
    let nanos = d.subsec_nanos();
    if nanos != 0 {
        let frac = format!("{nanos:09}");
        out.push('.');
        out.push_str(frac.trim_end_matches('0'));
    }
    out.push('Z');
    out
}

fn num(n: u64) -> J {
    J::Num(n.to_string())
}

fn float(f: f64) -> J {
    J::Num(format!("{f}"))
}

fn time(t: Option<SystemTime>) -> J {
    J::Str(go_time(t))
}

fn diagnostics_json(s: &Score, out: &mut Vec<(String, J)>) {
    let Some(d) = &s.diagnostics else { return };
    let counts = DIAGNOSTIC_COUNTS
        .iter()
        .zip(d.counts)
        .filter(|(_, n)| *n != 0)
        .map(|(k, n)| ((*k).to_string(), num(n)))
        .collect();
    out.push((
        "diagnostics".into(),
        J::Obj(vec![
            ("phase".into(), J::str(d.phase)),
            ("cause".into(), J::str(d.cause)),
            ("outcome".into(), J::str(d.outcome)),
            ("counts".into(), J::Obj(counts)),
        ]),
    ));
}

fn protocol_json(s: &Score) -> J {
    let mut o = Vec::new();
    diagnostics_json(s, &mut o);
    o.push(("success".into(), num(s.success)));
    o.push(("failure".into(), num(s.failure)));
    o.push(("latency_ms".into(), float(s.latency_ms)));
    if s.consecutive_failures != 0 {
        o.push((
            "consecutive_failures".into(),
            num(u64::from(s.consecutive_failures)),
        ));
    }
    o.push(("banned_until".into(), time(s.banned_until)));
    o.push(("last_failure".into(), time(s.last_failure)));
    o.push(("last_success".into(), time(s.last_success)));
    J::Obj(o)
}

fn score_json(s: &Score) -> J {
    let mut o = Vec::new();
    let slots: Vec<(String, J)> = [
        ("quic", &s.quic),
        ("stun", &s.stun),
        ("discord", &s.discord),
    ]
    .into_iter()
    .filter_map(|(k, v)| v.as_ref().map(|p| (k.to_string(), protocol_json(p))))
    .collect();
    if s.quic.is_some() || s.stun.is_some() || s.discord.is_some() {
        o.push(("protocols".into(), J::Obj(slots)));
    }
    diagnostics_json(s, &mut o);
    o.push(("success".into(), num(s.success)));
    o.push(("failure".into(), num(s.failure)));
    o.push(("latency_ms".into(), float(s.latency_ms)));
    o.push(("last_reason".into(), J::str(&s.last_reason)));
    for (k, v) in [
        ("handshakes", s.handshakes),
        ("verified", s.verified),
        ("suspected", s.suspected),
        ("consecutive_failures", u64::from(s.consecutive_failures)),
    ] {
        if v != 0 {
            o.push((k.into(), num(v)));
        }
    }
    o.push(("banned_until".into(), time(s.banned_until)));
    o.push(("last_failure".into(), time(s.last_failure)));
    o.push(("last_success".into(), time(s.last_success)));
    o.push(("quic_last_failure".into(), time(s.quic_last_failure)));
    o.push(("quic_last_success".into(), time(s.quic_last_success)));
    J::Obj(o)
}

pub fn entry_json(e: &Entry) -> J {
    let mut ids: Vec<&String> = e.strategies.keys().collect();
    ids.sort();
    let mut o = vec![
        ("updated".into(), time(Some(e.updated))),
        (
            "strategies".into(),
            J::Obj(
                ids.into_iter()
                    .map(|id| (id.clone(), score_json(&e.strategies[id])))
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
    if !e.pinned.is_empty() {
        o.push(("pinned".into(), J::str(&e.pinned)));
    }
    if e.relearn_next != 0 {
        o.push(("relearn_next".into(), num(e.relearn_next as u64)));
    }
    J::Obj(o)
}

fn candidate_json(o: &Options) -> J {
    let mut out = vec![(
        "profiles".into(),
        match &o.profiles {
            Some(p) => J::Arr(p.iter().map(options::profile_json).collect()),
            None => J::Null,
        },
    )];
    if let Some(s) = &o.socket {
        out.push(("socket".into(), options::socket_json(s)));
    }
    J::Obj(out)
}

#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    pub entry_count: usize,
    pub entries_truncated: bool,
    pub candidates_truncated: bool,
    pub candidates: Vec<(String, J)>,
    pub udp: Option<Box<Snapshot>>,
    pub route_generation: u64,
    pub last_switch: String,
    pub partition: String,
    pub entries: Vec<(String, SystemTime, J)>,
    pub active: i64,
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

    pub fn to_json(&self) -> J {
        let mut o = vec![
            ("entry_count".into(), num(self.entry_count as u64)),
            ("entries_truncated".into(), J::Bool(self.entries_truncated)),
        ];
        if self.candidates_truncated {
            o.push(("candidates_truncated".into(), J::Bool(true)));
        }
        if !self.candidates.is_empty() {
            o.push(("candidates".into(), J::Obj(self.candidates.clone())));
        }
        if let Some(u) = &self.udp {
            o.push(("udp".into(), u.to_json()));
        }
        if self.route_generation != 0 {
            o.push(("route_generation".into(), num(self.route_generation)));
        }
        if !self.last_switch.is_empty() {
            o.push(("last_switch".into(), J::str(&self.last_switch)));
        }
        o.push(("version".into(), J::int(1)));
        o.push(("partition".into(), J::str(&self.partition)));
        let mut entries: Vec<&(String, SystemTime, J)> = self.entries.iter().collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        o.push((
            "entries".into(),
            J::Obj(
                entries
                    .into_iter()
                    .map(|(k, _, v)| (k.clone(), v.clone()))
                    .collect(),
            ),
        ));
        o.push(("active".into(), J::int(self.active)));
        if !self.current.is_empty() {
            o.push(("current".into(), J::str(&self.current)));
        }
        if !self.reason.is_empty() {
            o.push(("reason".into(), J::str(&self.reason)));
        }
        J::Obj(o)
    }

    pub fn bounded(mut self, budget: usize) -> (Snapshot, usize) {
        let mut entries = std::mem::take(&mut self.entries);
        if let Some(u) = self.udp.take() {
            self.udp = Some(Box::new(u.bounded(budget / 3).0));
        }
        if to_compact(&J::Obj(self.candidates.clone())).len() > budget / 3 {
            for (_, c) in &mut self.candidates {
                *c = J::Obj(vec![("profiles".into(), J::Arr(Vec::new()))]);
            }
            self.candidates_truncated = true;
        }
        if self.reason.len() > 1024 {
            let mut cut = 1024;
            while !self.reason.is_char_boundary(cut) {
                cut -= 1;
            }
            self.reason.truncate(cut);
        }
        self.entry_count = entries.len();
        self.entries_truncated = !entries.is_empty();
        let mut used = to_compact(&self.to_json()).len();
        if used >= budget {
            return (self, used);
        }
        entries.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        for (key, updated, entry) in entries {
            if self.entries.len() >= 64 {
                break;
            }
            let cost = to_compact(&J::str(&key)).len() + to_compact(&entry).len() + 2;
            if used + cost > budget {
                continue;
            }
            self.entries.push((key, updated, entry));
            used += cost;
        }
        self.entries_truncated = self.entries.len() < self.entry_count;
        (self, used)
    }
}

pub fn partition(tag: &str, o: &Options) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(tag.as_bytes());
    h.update([0]);
    h.update(to_compact(&options::options_json(o)).as_bytes());
    hex::encode(&h.finalize()[..16])
}

impl Learner {
    pub fn stats(&self, partition: String, now: SystemTime) -> Snapshot {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.prune(&mut s, now);
        let mut candidates: Vec<(String, J)> = self
            .ids
            .iter()
            .zip(&self.catalog)
            .map(|(id, o)| (id.clone(), candidate_json(o)))
            .collect();
        candidates.sort_by(|a, b| a.0.cmp(&b.0));
        let entries: Vec<(String, SystemTime, J)> = s
            .entries
            .iter()
            .map(|(k, e)| (k.clone(), e.updated, entry_json(e)))
            .collect();
        Snapshot {
            entry_count: entries.len(),
            candidates,
            route_generation: s.route_generation,
            last_switch: s.last_switch.clone(),
            partition,
            entries,
            active: s.total,
            current: s.current.clone(),
            reason: s.reason.clone(),
            ..Snapshot::default()
        }
    }

    pub fn clear(&self) {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        s.entries.clear();
        s.current.clear();
        s.reason = "cleared".into();
        s.last_switch.clear();
    }

    pub fn control(
        &self,
        key: &str,
        action: &str,
        id: &str,
        now: SystemTime,
    ) -> Result<(), String> {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if s.closed {
            return Err("desync learning is closed".into());
        }
        if !id.is_empty() && !self.ids.iter().any(|k| k == id) {
            return Err(format!(
                "unknown strategy \"{id}\"; use a candidate ID from GET /desync2"
            ));
        }
        match action {
            "pin" => {
                if id.is_empty() {
                    return Err("pin requires strategy".into());
                }
                let e = s.entries.entry(key.into()).or_insert_with(|| Entry {
                    updated: now,
                    strategies: Default::default(),
                    hosts: Vec::new(),
                    pinned: String::new(),
                    relearn_next: 0,
                });
                e.pinned = id.into();
                e.updated = now;
                e.strategies.entry(id.into()).or_default();
            }
            "forget" => {
                s.entries.remove(key);
            }
            "unban" => {
                if let Some(e) = s.entries.get_mut(key) {
                    for (known, sc) in &mut e.strategies {
                        if !id.is_empty() && known != id {
                            continue;
                        }
                        sc.consecutive_failures = 0;
                        sc.banned_until = None;
                        sc.last_failure = None;
                        sc.quic_last_failure = None;
                        if sc.quic.is_some() || sc.stun.is_some() || sc.discord.is_some() {
                            for p in ["quic", "stun", "discord"] {
                                let mut v = sc.for_protocol(p);
                                v.consecutive_failures = 0;
                                v.banned_until = None;
                                v.last_failure = None;
                                sc.set_protocol(p, &v);
                            }
                        }
                    }
                }
            }
            "unpin" => {
                if let Some(e) = s.entries.get_mut(key) {
                    e.pinned.clear();
                }
            }
            _ => return Err(format!("unknown desync control action \"{action}\"")),
        }
        self.prune(&mut s, now);
        Ok(())
    }
}

fn go_is_domain_name(s: &str) -> bool {
    if s == "." {
        return true;
    }
    let b = s.as_bytes();
    let l = b.len();
    if l == 0 || l > 254 || l == 254 && b[l - 1] != b'.' {
        return false;
    }
    let mut last = b'.';
    let mut non_numeric = false;
    let mut part = 0;
    for &c in b {
        match c {
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                non_numeric = true;
                part += 1;
            }
            b'0'..=b'9' => part += 1,
            b'-' => {
                if last == b'.' {
                    return false;
                }
                part += 1;
                non_numeric = true;
            }
            b'.' => {
                if last == b'.' || last == b'-' || part > 63 || part == 0 {
                    return false;
                }
                part = 0;
            }
            _ => return false,
        }
        last = c;
    }
    last != b'-' && part <= 63 && non_numeric
}

fn split_host_port(h: &str) -> Option<(&str, &str)> {
    let i = h.rfind(':')?;
    let (host, port) = (&h[..i], &h[i + 1..]);
    if let Some(inner) = host.strip_prefix('[') {
        let inner = inner.strip_suffix(']')?;
        return (!inner.contains('[') && !inner.contains(']')).then_some((inner, port));
    }
    (!host.contains(':') && !host.contains('[') && !host.contains(']')).then_some((host, port))
}

pub fn control_keys(host: &str, generation: u64) -> Result<Vec<String>, String> {
    if host.len() > 512 || host.contains(['\0', '\r', '\n', ' ', '/', '|', '\\']) {
        return Err("invalid desync host".into());
    }
    let (mut name, mut port) = (host, 443u16);
    if let Some((h, p)) = split_host_port(host) {
        match p.parse::<u16>() {
            Ok(n) if n != 0 && p.bytes().all(|c| c.is_ascii_digit()) => (name, port) = (h, n),
            _ => return Err("port must be a number from 1 to 65535".into()),
        }
    }
    let bare = name
        .strip_prefix('[')
        .and_then(|n| n.strip_suffix(']'))
        .filter(|_| name.len() > 2)
        .unwrap_or(name);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return Ok(destination_keys(Dest::Ip(ip), port, generation));
    }
    if name.is_empty() || !go_is_domain_name(name) {
        return Err("host must be a hostname or IP with an optional port".into());
    }
    let lower = name.to_ascii_lowercase();
    let fqdn = lower.strip_suffix('.').unwrap_or(&lower);
    Ok(destination_keys(Dest::Domain(fqdn), port, generation))
}
