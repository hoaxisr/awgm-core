use std::cell::Cell;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use tokio::sync::{Notify, Semaphore};
use tokio::task::JoinHandle;

use awgm_proto::traits::OutboundRef;
use awgm_proto::{BoxFuture, L3Channel, Outbound, PacketStream, ProxyStream, TargetAddr};

use crate::registry::{DelayHistoryEntry, probe_outbound_delay, record_delay_history};

const MAX_GROUP_DEPTH: usize = 8;
pub const DEFAULT_PROBE_URL: &str = "http://www.gstatic.com/generate_204";
pub const DEFAULT_PROBE_INTERVAL: Duration = Duration::from_secs(180);
pub const MIN_PROBE_INTERVAL: Duration = Duration::from_secs(15);
pub const DEFAULT_PROBE_TIMEOUT_MS: u64 = 5_000;
pub const DEFAULT_TOLERANCE_MS: u32 = 50;
const FAILOVER_THRESHOLD: u32 = 2;
const MAX_CONCURRENT_PROBES: usize = 4;
const MIN_REPROBE_GAP: Duration = Duration::from_secs(5);

tokio::task_local! {
    static GROUP_DEPTH: usize;
}

/// Resolves the immediate 1-hop member outbound so nested groups (e.g. `Selector -> URLTest`)
/// execute each intermediate group's reactive failover and failure accounting.
fn resolve_immediate_member(
    group_tag: &str,
    member: &str,
    resolver: &RwLock<HashMap<String, OutboundRef>>,
) -> Result<OutboundRef> {
    let depth = GROUP_DEPTH.try_with(|d| *d).unwrap_or(0);
    if depth >= MAX_GROUP_DEPTH {
        bail!("group outbound '{group_tag}' exceeded maximum nesting depth ({MAX_GROUP_DEPTH})");
    }
    let map = resolver.read().unwrap_or_else(|e| e.into_inner());
    map.get(member).cloned().ok_or_else(|| {
        anyhow::anyhow!("group '{group_tag}' references unknown outbound '{member}'")
    })
}

async fn dial_tcp_next_hop(ob: OutboundRef, target: &TargetAddr) -> Result<ProxyStream> {
    let depth = GROUP_DEPTH.try_with(|d| *d).unwrap_or(0);
    GROUP_DEPTH.scope(depth + 1, ob.dial_tcp(target)).await
}

async fn dial_udp_next_hop(ob: OutboundRef, target: &TargetAddr) -> Result<Box<dyn PacketStream>> {
    let depth = GROUP_DEPTH.try_with(|d| *d).unwrap_or(0);
    GROUP_DEPTH.scope(depth + 1, ob.dial_udp(target)).await
}

async fn open_l3_next_hop(ob: OutboundRef) -> Result<L3Channel> {
    let depth = GROUP_DEPTH.try_with(|d| *d).unwrap_or(0);
    GROUP_DEPTH.scope(depth + 1, ob.open_l3()).await
}

thread_local! {
    static CAP_DEPTH: Cell<usize> = const { Cell::new(0) };
}

/// Guards recursive synchronous capability queries (`supports_udp`, `udp_multiplexes_targets`)
/// against excessive nesting or cycles without holding any lock across member calls.
fn with_cap_depth<T>(fallback: T, f: impl FnOnce() -> T) -> T {
    struct ResetGuard(usize);
    impl Drop for ResetGuard {
        fn drop(&mut self) {
            CAP_DEPTH.with(|d| d.set(self.0));
        }
    }
    let prev = CAP_DEPTH.with(|d| d.get());
    if prev >= MAX_GROUP_DEPTH {
        return fallback;
    }
    CAP_DEPTH.with(|d| d.set(prev + 1));
    let _guard = ResetGuard(prev);
    f()
}

fn lookup_member_sync(
    member: &str,
    resolver: &RwLock<HashMap<String, OutboundRef>>,
) -> Option<OutboundRef> {
    resolver
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .get(member)
        .cloned()
}

fn check_would_create_cycle(
    group_tag: &str,
    candidate: &str,
    resolver: &RwLock<HashMap<String, OutboundRef>>,
) -> bool {
    if candidate == group_tag {
        return true;
    }
    let map = resolver.read().unwrap_or_else(|e| e.into_inner());
    let mut cur = candidate.to_string();
    for _ in 0..=MAX_GROUP_DEPTH {
        if cur == group_tag {
            return true;
        }
        let Some(ob) = map.get(&cur) else {
            return false;
        };
        match ob.selected() {
            Some(next) => cur = next,
            None => return false,
        }
    }
    true
}

pub struct SelectorOutbound {
    tag: String,
    kind: &'static str,
    members: Vec<String>,
    selected: RwLock<String>,
    resolver: Arc<RwLock<HashMap<String, OutboundRef>>>,
}

impl SelectorOutbound {
    pub fn new(
        tag: String,
        kind: &'static str,
        members: Vec<String>,
        default_member: Option<String>,
        resolver: Arc<RwLock<HashMap<String, OutboundRef>>>,
    ) -> Result<Self> {
        if members.is_empty() {
            bail!("group outbound '{tag}' has no members");
        }
        let initial = default_member
            .filter(|d| members.iter().any(|m| m == d))
            .unwrap_or_else(|| members[0].clone());
        Ok(Self {
            tag,
            kind,
            members,
            selected: RwLock::new(initial),
            resolver,
        })
    }

    fn selected_member_sync(&self) -> Option<OutboundRef> {
        let cur = self
            .selected
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        lookup_member_sync(&cur, &self.resolver)
    }

    fn resolve_next(&self) -> Result<OutboundRef> {
        let cur = self
            .selected
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        resolve_immediate_member(&self.tag, &cur, &self.resolver)
    }
}

impl Outbound for SelectorOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        self.kind
    }

    fn supports_udp(&self) -> bool {
        with_cap_depth(false, || {
            self.selected_member_sync()
                .is_some_and(|m| m.supports_udp())
        })
    }

    fn udp_multiplexes_targets(&self) -> bool {
        with_cap_depth(false, || {
            self.selected_member_sync()
                .is_some_and(|m| m.udp_multiplexes_targets())
        })
    }

    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
        Box::pin(async move {
            let next = self.resolve_next()?;
            dial_tcp_next_hop(next, target).await
        })
    }

    fn dial_udp<'a>(
        &'a self,
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
        Box::pin(async move {
            let next = self.resolve_next()?;
            dial_udp_next_hop(next, target).await
        })
    }

    fn supports_l3(&self) -> bool {
        with_cap_depth(false, || {
            self.selected_member_sync().is_some_and(|m| m.supports_l3())
        })
    }

    fn l3_families(&self) -> (bool, bool) {
        with_cap_depth((false, false), || {
            self.selected_member_sync()
                .map_or((false, false), |m| m.l3_families())
        })
    }

    fn open_l3<'a>(&'a self) -> BoxFuture<'a, Result<L3Channel>> {
        Box::pin(async move {
            let next = self.resolve_next()?;
            open_l3_next_hop(next).await
        })
    }

    fn selected(&self) -> Option<String> {
        Some(
            self.selected
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
        )
    }

    fn all_members(&self) -> Option<Vec<String>> {
        Some(self.members.clone())
    }

    fn select(&self, member: &str) -> Result<()> {
        if !self.members.iter().any(|m| m == member) {
            bail!("'{}' is not a member of group '{}'", member, self.tag);
        }
        if check_would_create_cycle(&self.tag, member, &self.resolver) {
            bail!(
                "selecting '{}' in group '{}' would create a cycle",
                member,
                self.tag
            );
        }
        *self.selected.write().unwrap_or_else(|e| e.into_inner()) = member.to_string();
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoGroupMode {
    UrlTest { tolerance_ms: u32 },
    Fallback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Priority {
    Failed,
    Unknown,
    Passed,
}

pub struct BandwidthTest {
    url: String,
    min_kbps: i64,
    max_bytes: u64,
    timeout: Duration,
    interval: Duration,
    samples: RwLock<HashMap<String, (String, Priority)>>,
    cursor: std::sync::Mutex<usize>,
    ready: Notify,
}

impl BandwidthTest {
    pub fn from_config(c: &awgm_proto::config::BandwidthTestConfig) -> Result<Self> {
        let dur = |v: &Option<String>, f: &str| -> Result<Duration> {
            v.as_deref().map_or(Ok(Duration::ZERO), |r| {
                awgm_proto::duration::parse_go_duration_strict(r, f)
            })
        };
        let timeout = dur(&c.timeout, "bandwidth_test.timeout")?;
        let interval = dur(&c.interval, "bandwidth_test.interval")?;
        if !bandwidth_url_ok(&c.url) {
            bail!("bandwidth_test.url must be an HTTP(S) file URL without credentials");
        }
        if c.min_kbps < 1 {
            bail!("bandwidth_test.min_kbps must be positive");
        }
        if !(16384..=4194304).contains(&c.max_bytes) {
            bail!("bandwidth_test.max_bytes must be between 16384 and 4194304");
        }
        if !(Duration::from_secs(1)..=Duration::from_secs(60)).contains(&timeout) {
            bail!("bandwidth_test.timeout must be between 1s and 1m");
        }
        if !(Duration::from_secs(30)..=Duration::from_secs(86400)).contains(&interval) {
            bail!("bandwidth_test.interval must be between 30s and 24h");
        }
        Ok(Self {
            url: c.url.clone(),
            min_kbps: c.min_kbps,
            max_bytes: c.max_bytes as u64,
            timeout,
            interval,
            samples: RwLock::new(HashMap::new()),
            cursor: std::sync::Mutex::new(0),
            ready: Notify::new(),
        })
    }
}

fn bandwidth_url_ok(url: &str) -> bool {
    let Some((scheme, rest)) = url.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.contains('@') {
        return false;
    }
    let host = match authority.strip_prefix('[') {
        Some(r) => r.split(']').next().unwrap_or_default(),
        None => authority.rsplit_once(':').map_or(authority, |(h, _)| h),
    };
    !host.is_empty()
        && host
            .bytes()
            .all(|b| b > 0x20 && b != 0x7f && !b"<>\"{}|\\^`".contains(&b))
}

#[derive(Default)]
struct Priorities {
    of: HashMap<String, Priority>,
}

impl Priorities {
    fn get(&self, member: &str) -> Priority {
        self.of.get(member).copied().unwrap_or(Priority::Unknown)
    }
}

struct AutoGroupState {
    selected: String,
    manual_override: Option<String>,
    delays: HashMap<String, u32>,
    consecutive_failures: HashMap<String, u32>,
}

/// Active health-checking outbound group implementing both `urltest` (lowest-RTT with hysteresis
/// tolerance) and `fallback` (first-healthy in configured order), with reactive failover on dial errors.
pub struct AutoGroupOutbound {
    tag: String,
    mode: AutoGroupMode,
    members: Vec<String>,
    probe_url: String,
    interval: Duration,
    probe_timeout_ms: u64,
    resolver: Arc<RwLock<HashMap<String, OutboundRef>>>,
    history: Arc<RwLock<HashMap<String, Vec<DelayHistoryEntry>>>>,
    state: RwLock<AutoGroupState>,
    reprobe_notify: Arc<Notify>,
    bandwidth: Option<BandwidthTest>,
}

impl AutoGroupOutbound {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tag: String,
        mode: AutoGroupMode,
        members: Vec<String>,
        probe_url: Option<String>,
        interval: Duration,
        probe_timeout_ms: u64,
        resolver: Arc<RwLock<HashMap<String, OutboundRef>>>,
        history: Arc<RwLock<HashMap<String, Vec<DelayHistoryEntry>>>>,
    ) -> Result<Self> {
        if members.is_empty() {
            bail!("auto group outbound '{tag}' has no members");
        }
        let initial = members[0].clone();
        let url = probe_url
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty())
            .unwrap_or_else(|| DEFAULT_PROBE_URL.to_string());
        Ok(Self {
            tag,
            mode,
            members,
            probe_url: url,
            interval: interval.max(MIN_PROBE_INTERVAL),
            probe_timeout_ms: probe_timeout_ms.clamp(200, 30_000),
            resolver,
            history,
            state: RwLock::new(AutoGroupState {
                selected: initial,
                manual_override: None,
                delays: HashMap::new(),
                consecutive_failures: HashMap::new(),
            }),
            reprobe_notify: Arc::new(Notify::new()),
            bandwidth: None,
        })
    }

    pub fn with_bandwidth(mut self, b: Option<BandwidthTest>) -> Self {
        self.bandwidth = b;
        self
    }

    fn real_leaf(&self, member: &str) -> Option<(String, OutboundRef)> {
        let mut tag = member.to_string();
        for _ in 0..MAX_GROUP_DEPTH {
            let ob = lookup_member_sync(&tag, &self.resolver)?;
            match ob.selected() {
                Some(next) => tag = next,
                None => return Some((tag, ob)),
            }
        }
        None
    }

    fn priorities(&self) -> Priorities {
        let Some(b) = &self.bandwidth else {
            return Priorities::default();
        };
        let samples = b.samples.read().unwrap_or_else(|e| e.into_inner()).clone();
        let mut p = Priorities::default();
        for (member, (leaf, prio)) in samples {
            if self.real_leaf(&member).is_some_and(|(t, _)| t == leaf) {
                p.of.insert(member, prio);
            }
        }
        p
    }

    fn is_member_healthy(st: &AutoGroupState, member: &str) -> bool {
        st.delays.contains_key(member)
            && st.consecutive_failures.get(member).copied().unwrap_or(0) < FAILOVER_THRESHOLD
    }

    fn recompute_selected(&self, st: &mut AutoGroupState, prio: &Priorities) {
        if let Some(pinned) = st.manual_override.as_deref()
            && st.consecutive_failures.get(pinned).copied().unwrap_or(0) < FAILOVER_THRESHOLD
        {
            st.selected = pinned.to_string();
            return;
        }
        st.manual_override = None;

        match self.mode {
            AutoGroupMode::Fallback => {
                let mut pick: Option<&String> = None;
                for m in self
                    .members
                    .iter()
                    .filter(|m| Self::is_member_healthy(st, m))
                {
                    let p = prio.get(m);
                    if p == Priority::Passed {
                        pick = Some(m);
                        break;
                    }
                    if pick.is_none_or(|b| p > prio.get(b)) {
                        pick = Some(m);
                    }
                }
                if let Some(first_alive) = pick {
                    st.selected = first_alive.clone();
                } else if let Some(least_failed) = self.members.iter().min_by_key(|m| {
                    st.consecutive_failures
                        .get(m.as_str())
                        .copied()
                        .unwrap_or(0)
                }) {
                    st.selected = least_failed.clone();
                }
            }
            AutoGroupMode::UrlTest { tolerance_ms } => {
                let top = self
                    .members
                    .iter()
                    .filter(|m| Self::is_member_healthy(st, m))
                    .map(|m| prio.get(m))
                    .max();
                let best = self
                    .members
                    .iter()
                    .filter(|m| Self::is_member_healthy(st, m) && Some(prio.get(m)) == top)
                    .filter_map(|m| st.delays.get(m.as_str()).map(|&d| (m, d)))
                    .min_by_key(|&(_, d)| d);
                if let Some((best_tag, best_delay)) = best {
                    let keep_current = Self::is_member_healthy(st, &st.selected)
                        && Some(prio.get(&st.selected)) == top
                        && st
                            .delays
                            .get(&st.selected)
                            .is_some_and(|&cur_d| cur_d <= best_delay.saturating_add(tolerance_ms));
                    if !keep_current {
                        st.selected = best_tag.clone();
                    }
                } else if let Some(least_failed) = self.members.iter().min_by_key(|m| {
                    st.consecutive_failures
                        .get(m.as_str())
                        .copied()
                        .unwrap_or(0)
                }) {
                    st.selected = least_failed.clone();
                }
            }
        }
    }

    fn member_supports_udp(&self, member: &str) -> bool {
        resolve_immediate_member(&self.tag, member, &self.resolver)
            .map(|ob| ob.supports_udp())
            .unwrap_or(false)
    }

    fn pick_backup_candidate(&self, exclude: &[&str], require_udp: bool) -> Option<String> {
        // Resolve UDP capability before taking `self.state.read()` to avoid nested lock ordering.
        let candidates: Vec<&String> = self
            .members
            .iter()
            .filter(|m| {
                !exclude.contains(&m.as_str()) && (!require_udp || self.member_supports_udp(m))
            })
            .collect();
        if candidates.is_empty() {
            return None;
        }
        let st = self.state.read().unwrap_or_else(|e| e.into_inner());
        match self.mode {
            AutoGroupMode::Fallback => candidates
                .iter()
                .copied()
                .find(|m| Self::is_member_healthy(&st, m))
                .or_else(|| {
                    candidates.iter().copied().min_by_key(|m| {
                        st.consecutive_failures
                            .get(m.as_str())
                            .copied()
                            .unwrap_or(0)
                    })
                })
                .cloned(),
            AutoGroupMode::UrlTest { .. } => candidates
                .iter()
                .copied()
                .filter(|m| Self::is_member_healthy(&st, m))
                .filter_map(|m| st.delays.get(m.as_str()).map(|&d| (m, d)))
                .min_by_key(|&(_, d)| d)
                .map(|(m, _)| m.clone())
                .or_else(|| {
                    candidates
                        .iter()
                        .copied()
                        .min_by_key(|m| {
                            st.consecutive_failures
                                .get(m.as_str())
                                .copied()
                                .unwrap_or(0)
                        })
                        .cloned()
                }),
        }
    }

    fn record_success(&self, member: &str) {
        if self
            .state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .consecutive_failures
            .get(member)
            .copied()
            .unwrap_or(0)
            == 0
        {
            return;
        }
        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
        st.consecutive_failures.insert(member.to_string(), 0);
    }

    fn record_failure(&self, member: &str) {
        let mut should_reprobe = false;
        let prio = self.priorities();
        {
            let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
            let fail_count = {
                let fails = st
                    .consecutive_failures
                    .entry(member.to_string())
                    .or_insert(0);
                *fails = fails.saturating_add(1);
                *fails
            };
            if fail_count >= FAILOVER_THRESHOLD {
                st.delays.remove(member);
                if st.manual_override.as_deref() == Some(member) {
                    st.manual_override = None;
                }
                let prev = st.selected.clone();
                self.recompute_selected(&mut st, &prio);
                if st.selected != prev {
                    log::info!(
                        "group '{}' failed over from '{}' to '{}' after {} errors",
                        self.tag,
                        prev,
                        st.selected,
                        fail_count
                    );
                }
                should_reprobe = true;
            }
        }
        if should_reprobe {
            self.reprobe_notify.notify_one();
        }
    }

    /// Probes all members concurrently (bounded concurrency) and updates selection & delay history.
    pub async fn probe_once(&self) {
        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_PROBES));
        let mut tasks = Vec::with_capacity(self.members.len());

        for member in &self.members {
            let member_tag = member.clone();
            let ob = match resolve_immediate_member(&self.tag, &member_tag, &self.resolver) {
                Ok(ob) => ob,
                Err(e) => {
                    log::debug!(
                        "group '{}' skipping unresolvable member '{}': {e:#}",
                        self.tag,
                        member_tag
                    );
                    continue;
                }
            };
            let sem_c = Arc::clone(&sem);
            let url = self.probe_url.clone();
            let timeout_ms = self.probe_timeout_ms;
            tasks.push(tokio::spawn(async move {
                let Ok(_permit) = sem_c.acquire_owned().await else {
                    return (member_tag, Err(anyhow::anyhow!("probe semaphore closed")));
                };
                let res = probe_outbound_delay(ob, &url, timeout_ms).await;
                (member_tag, res)
            }));
        }

        let mut results = Vec::with_capacity(tasks.len());
        for t in tasks {
            if let Ok(r) = t.await {
                results.push(r);
            }
        }

        let prio = self.priorities();
        let (prev_selected, next_selected) = {
            let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
            let prev = st.selected.clone();
            for (member_tag, res) in results {
                match res {
                    Ok(ms) => {
                        st.delays.insert(member_tag.clone(), ms);
                        st.consecutive_failures.insert(member_tag.clone(), 0);
                        record_delay_history(&self.history, &member_tag, ms);
                    }
                    Err(e) => {
                        st.delays.remove(&member_tag);
                        let fails = st
                            .consecutive_failures
                            .entry(member_tag.clone())
                            .or_insert(0);
                        *fails = (*fails).max(FAILOVER_THRESHOLD);
                        log::debug!("group '{}' probe '{}' failed: {e:#}", self.tag, member_tag);
                    }
                }
            }
            self.recompute_selected(&mut st, &prio);
            (prev, st.selected.clone())
        };
        if prev_selected != next_selected {
            log::info!(
                "group '{}' ({}) selected '{}' (was '{}')",
                self.tag,
                self.kind(),
                next_selected,
                prev_selected
            );
        }
    }

    async fn bandwidth_probe(&self, b: &BandwidthTest, member: &str) -> (bool, bool) {
        let healthy = Self::is_member_healthy(
            &self.state.read().unwrap_or_else(|e| e.into_inner()),
            member,
        );
        let Some((leaf, ob)) = self.real_leaf(member).filter(|_| healthy) else {
            let removed = b
                .samples
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .remove(member)
                .is_some();
            return (false, removed);
        };
        let prio =
            match crate::download::download(ob.as_ref(), &b.url, b.max_bytes, b.timeout).await {
                Ok(kbps) => {
                    log::debug!("outbound {leaf} download: {kbps} kbit/s");
                    if kbps >= b.min_kbps {
                        Priority::Passed
                    } else {
                        Priority::Failed
                    }
                }
                Err(e) => {
                    log::debug!("outbound {leaf} download test failed: {e:#}");
                    Priority::Failed
                }
            };
        let sample = (leaf, prio);
        let prev = b
            .samples
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(member.to_string(), sample.clone());
        (true, prev != Some(sample))
    }

    pub async fn bandwidth_round(&self) {
        let Some(b) = &self.bandwidth else {
            return;
        };
        let current = self
            .state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .selected
            .clone();
        let (_, mut changed) = self.bandwidth_probe(b, &current).await;
        let mut tested = 0;
        for _ in 0..self.members.len() {
            if tested >= 2 {
                break;
            }
            let member = {
                let mut c = b.cursor.lock().unwrap_or_else(|e| e.into_inner());
                let m = self.members[*c].clone();
                *c = (*c + 1) % self.members.len();
                m
            };
            if member == current {
                continue;
            }
            let (probed, ch) = self.bandwidth_probe(b, &member).await;
            tested += usize::from(probed);
            changed |= ch;
        }
        if changed {
            let prio = self.priorities();
            let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
            let prev = st.selected.clone();
            self.recompute_selected(&mut st, &prio);
            if st.selected != prev {
                log::info!(
                    "group '{}' ({}) selected '{}' (was '{}')",
                    self.tag,
                    self.kind(),
                    st.selected,
                    prev
                );
            }
        }
    }

    /// Spawns the periodic background health-check task for this `urltest`/`fallback` group.
    pub fn member_delays(&self) -> HashMap<String, u32> {
        self.state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .delays
            .clone()
    }

    pub fn spawn_background(self: &Arc<Self>) -> JoinHandle<()> {
        struct AbortOnDrop(Option<JoinHandle<()>>);
        impl Drop for AbortOnDrop {
            fn drop(&mut self) {
                if let Some(h) = &self.0 {
                    h.abort();
                }
            }
        }
        let this = Arc::clone(self);
        tokio::spawn(async move {
            let _bandwidth = AbortOnDrop(this.bandwidth.as_ref().map(|_| {
                let bw = Arc::clone(&this);
                tokio::spawn(async move {
                    let Some(b) = &bw.bandwidth else {
                        return;
                    };
                    b.ready.notified().await;
                    loop {
                        bw.bandwidth_round().await;
                        tokio::time::sleep(b.interval).await;
                    }
                })
            }));
            tokio::time::sleep(Duration::from_millis(200)).await;
            let mut first = true;
            loop {
                this.probe_once().await;
                if std::mem::take(&mut first)
                    && let Some(b) = &this.bandwidth
                {
                    b.ready.notify_one();
                }
                let last_probe = Instant::now();
                tokio::select! {
                    _ = tokio::time::sleep(this.interval) => {}
                    _ = this.reprobe_notify.notified() => {
                        let elapsed = last_probe.elapsed();
                        if elapsed < MIN_REPROBE_GAP {
                            tokio::time::sleep(MIN_REPROBE_GAP - elapsed).await;
                        }
                    }
                }
            }
        })
    }

    fn snapshot_members(&self) -> Vec<OutboundRef> {
        let map = self.resolver.read().unwrap_or_else(|e| e.into_inner());
        self.members
            .iter()
            .filter_map(|m| map.get(m).cloned())
            .collect()
    }
}

impl Outbound for AutoGroupOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        match self.mode {
            AutoGroupMode::UrlTest { .. } => "URLTest",
            AutoGroupMode::Fallback => "Fallback",
        }
    }

    fn supports_udp(&self) -> bool {
        with_cap_depth(false, || {
            let members = self.snapshot_members();
            members.iter().any(|ob| ob.supports_udp())
        })
    }

    fn udp_multiplexes_targets(&self) -> bool {
        with_cap_depth(false, || {
            let members = self.snapshot_members();
            let mut any_udp = false;
            for ob in &members {
                if ob.supports_udp() {
                    any_udp = true;
                    if !ob.udp_multiplexes_targets() {
                        return false;
                    }
                }
            }
            any_udp
        })
    }

    fn supports_l3(&self) -> bool {
        with_cap_depth(false, || {
            let sel = self
                .state
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .selected
                .clone();
            lookup_member_sync(&sel, &self.resolver).is_some_and(|ob| ob.supports_l3())
        })
    }

    fn l3_families(&self) -> (bool, bool) {
        with_cap_depth((false, false), || {
            let sel = self
                .state
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .selected
                .clone();
            lookup_member_sync(&sel, &self.resolver).map_or((false, false), |ob| ob.l3_families())
        })
    }

    fn open_l3<'a>(&'a self) -> BoxFuture<'a, Result<L3Channel>> {
        Box::pin(async move {
            let primary = self
                .state
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .selected
                .clone();
            let primary_ob = resolve_immediate_member(&self.tag, &primary, &self.resolver)?;
            open_l3_next_hop(primary_ob).await
        })
    }

    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
        Box::pin(async move {
            let primary = self
                .state
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .selected
                .clone();
            let primary_ob = resolve_immediate_member(&self.tag, &primary, &self.resolver)?;
            match dial_tcp_next_hop(primary_ob, target).await {
                Ok(stream) => {
                    self.record_success(&primary);
                    Ok(stream)
                }
                Err(first_err) => {
                    self.record_failure(&primary);
                    if let Some(backup) = self.pick_backup_candidate(&[&primary], false)
                        && let Ok(backup_ob) =
                            resolve_immediate_member(&self.tag, &backup, &self.resolver)
                    {
                        match dial_tcp_next_hop(backup_ob, target).await {
                            Ok(stream) => {
                                self.record_success(&backup);
                                return Ok(stream);
                            }
                            Err(_) => {
                                self.record_failure(&backup);
                            }
                        }
                    }
                    Err(first_err)
                }
            }
        })
    }

    fn dial_udp<'a>(
        &'a self,
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
        Box::pin(async move {
            let primary = self
                .state
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .selected
                .clone();
            let primary_ob = resolve_immediate_member(&self.tag, &primary, &self.resolver)?;
            if primary_ob.supports_udp() {
                match dial_udp_next_hop(primary_ob, target).await {
                    Ok(pkt) => {
                        self.record_success(&primary);
                        return Ok(pkt);
                    }
                    Err(first_err) => {
                        self.record_failure(&primary);
                        if let Some(backup) = self.pick_backup_candidate(&[&primary], true)
                            && let Ok(backup_ob) =
                                resolve_immediate_member(&self.tag, &backup, &self.resolver)
                            && backup_ob.supports_udp()
                        {
                            match dial_udp_next_hop(backup_ob, target).await {
                                Ok(pkt) => {
                                    self.record_success(&backup);
                                    return Ok(pkt);
                                }
                                Err(_) => {
                                    self.record_failure(&backup);
                                }
                            }
                        }
                        return Err(first_err);
                    }
                }
            }

            // Selected primary is statically TCP-only: never poison TCP selection.
            // Pick the best UDP-capable member as UDP primary, with 1 reactive UDP backup failover.
            let Some(udp_primary) = self.pick_backup_candidate(&[&primary], true) else {
                bail!(
                    "group '{}' primary '{}' does not support UDP and no UDP-capable backup exists",
                    self.tag,
                    primary
                );
            };
            let udp_primary_ob = resolve_immediate_member(&self.tag, &udp_primary, &self.resolver)?;
            match dial_udp_next_hop(udp_primary_ob, target).await {
                Ok(pkt) => {
                    self.record_success(&udp_primary);
                    Ok(pkt)
                }
                Err(first_err) => {
                    self.record_failure(&udp_primary);
                    if let Some(udp_backup) =
                        self.pick_backup_candidate(&[&primary, &udp_primary], true)
                        && let Ok(backup_ob) =
                            resolve_immediate_member(&self.tag, &udp_backup, &self.resolver)
                        && backup_ob.supports_udp()
                    {
                        match dial_udp_next_hop(backup_ob, target).await {
                            Ok(pkt) => {
                                self.record_success(&udp_backup);
                                return Ok(pkt);
                            }
                            Err(_) => {
                                self.record_failure(&udp_backup);
                            }
                        }
                    }
                    Err(first_err)
                }
            }
        })
    }

    fn selected(&self) -> Option<String> {
        Some(
            self.state
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .selected
                .clone(),
        )
    }

    fn all_members(&self) -> Option<Vec<String>> {
        Some(self.members.clone())
    }

    fn select(&self, member: &str) -> Result<()> {
        if !self.members.iter().any(|m| m == member) {
            bail!("'{}' is not a member of group '{}'", member, self.tag);
        }
        if check_would_create_cycle(&self.tag, member, &self.resolver) {
            bail!(
                "selecting '{}' in group '{}' would create a cycle",
                member,
                self.tag
            );
        }
        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
        st.selected = member.to_string();
        st.manual_override = Some(member.to_string());
        st.consecutive_failures.insert(member.to_string(), 0);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    struct DummyPkt;
    impl PacketStream for DummyPkt {
        fn send_to<'a>(
            &'a self,
            data: &'a [u8],
            _target: &'a TargetAddr,
        ) -> BoxFuture<'a, io::Result<usize>> {
            let n = data.len();
            Box::pin(async move { Ok(n) })
        }
        fn recv_from<'a>(
            &'a self,
            _buf: &'a mut [u8],
        ) -> BoxFuture<'a, io::Result<(usize, TargetAddr)>> {
            Box::pin(async move { Err(io::Error::new(io::ErrorKind::UnexpectedEof, "dummy")) })
        }
    }

    struct MockOutbound {
        tag: String,
        delay_ms: u64,
        alive: Arc<AtomicBool>,
        udp: bool,
        udp_mux: bool,
    }

    impl Outbound for MockOutbound {
        fn tag(&self) -> &str {
            &self.tag
        }

        fn kind(&self) -> &'static str {
            "Mock"
        }

        fn supports_udp(&self) -> bool {
            self.udp
        }

        fn udp_multiplexes_targets(&self) -> bool {
            self.udp_mux
        }

        fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
            Box::pin(async move {
                if !self.alive.load(Ordering::Relaxed) {
                    bail!("mock '{}' down", self.tag);
                }
                if self.delay_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(self.delay_ms)).await;
                }
                let TargetAddr::Ip(sa) = target else {
                    bail!("mock expects IP target");
                };
                let stream = tokio::net::TcpStream::connect(sa).await?;
                Ok(Box::new(stream) as ProxyStream)
            })
        }

        fn dial_udp<'a>(
            &'a self,
            _target: &'a TargetAddr,
        ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
            Box::pin(async move {
                if !self.alive.load(Ordering::Relaxed) {
                    bail!("mock '{}' udp down", self.tag);
                }
                Ok(Box::new(DummyPkt) as Box<dyn PacketStream>)
            })
        }
    }

    async fn spawn_http_204_server() -> (std::net::SocketAddr, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let _ = s.read(&mut buf).await;
                    let _ = s
                        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                        .await;
                    let _ = s.flush().await;
                });
            }
        });
        (addr, handle)
    }

    #[tokio::test]
    async fn urltest_selects_fastest_respects_tolerance_and_fails_over() {
        let (addr, srv) = spawn_http_204_server().await;
        let slow_alive = Arc::new(AtomicBool::new(true));
        let fast_alive = Arc::new(AtomicBool::new(true));

        let map: Arc<RwLock<HashMap<String, OutboundRef>>> = Arc::new(RwLock::new(HashMap::new()));
        map.write().unwrap().insert(
            "slow".to_string(),
            Arc::new(MockOutbound {
                tag: "slow".to_string(),
                delay_ms: 140,
                alive: Arc::clone(&slow_alive),
                udp: true,
                udp_mux: true,
            }),
        );
        map.write().unwrap().insert(
            "fast".to_string(),
            Arc::new(MockOutbound {
                tag: "fast".to_string(),
                delay_ms: 5,
                alive: Arc::clone(&fast_alive),
                udp: true,
                udp_mux: true,
            }),
        );
        let hist = Arc::new(RwLock::new(HashMap::new()));

        let grp = AutoGroupOutbound::new(
            "auto".to_string(),
            AutoGroupMode::UrlTest { tolerance_ms: 30 },
            vec!["slow".to_string(), "fast".to_string()],
            Some(format!("http://{addr}/generate_204")),
            Duration::from_secs(60),
            2000,
            Arc::clone(&map),
            Arc::clone(&hist),
        )
        .unwrap();

        assert_eq!(grp.selected().as_deref(), Some("slow"));
        grp.probe_once().await;
        assert_eq!(grp.selected().as_deref(), Some("fast"));
        assert!(
            hist.read()
                .unwrap()
                .get("fast")
                .is_some_and(|v| !v.is_empty())
        );

        // Kill fast -> reactive dial failover should still succeed via slow, and after 2 failures switch selection
        fast_alive.store(false, Ordering::Relaxed);
        let target = TargetAddr::Ip(addr);
        let _s1 = grp.dial_tcp(&target).await.unwrap();
        let _s2 = grp.dial_tcp(&target).await.unwrap();
        assert_eq!(grp.selected().as_deref(), Some("slow"));

        srv.abort();
    }

    #[tokio::test]
    async fn nested_selector_to_urltest_preserves_reactive_failover_and_manual_override() {
        let (addr, srv) = spawn_http_204_server().await;
        let a_alive = Arc::new(AtomicBool::new(true));
        let b_alive = Arc::new(AtomicBool::new(true));

        let map: Arc<RwLock<HashMap<String, OutboundRef>>> = Arc::new(RwLock::new(HashMap::new()));
        map.write().unwrap().insert(
            "node-a".to_string(),
            Arc::new(MockOutbound {
                tag: "node-a".to_string(),
                delay_ms: 5,
                alive: Arc::clone(&a_alive),
                udp: true,
                udp_mux: true,
            }),
        );
        map.write().unwrap().insert(
            "node-b".to_string(),
            Arc::new(MockOutbound {
                tag: "node-b".to_string(),
                delay_ms: 20,
                alive: Arc::clone(&b_alive),
                udp: true,
                udp_mux: true,
            }),
        );
        let hist = Arc::new(RwLock::new(HashMap::new()));

        let auto = Arc::new(
            AutoGroupOutbound::new(
                "auto".to_string(),
                AutoGroupMode::UrlTest { tolerance_ms: 10 },
                vec!["node-a".to_string(), "node-b".to_string()],
                Some(format!("http://{addr}/generate_204")),
                Duration::from_secs(60),
                2000,
                Arc::clone(&map),
                Arc::clone(&hist),
            )
            .unwrap(),
        );
        map.write()
            .unwrap()
            .insert("auto".to_string(), Arc::clone(&auto) as OutboundRef);

        let selector = SelectorOutbound::new(
            "proxy".to_string(),
            "Selector",
            vec!["auto".to_string(), "node-b".to_string()],
            Some("auto".to_string()),
            Arc::clone(&map),
        )
        .unwrap();

        auto.probe_once().await;
        assert_eq!(auto.selected().as_deref(), Some("node-a"));

        // Manual override pins node-b even while node-a is faster
        auto.select("node-b").unwrap();
        auto.probe_once().await;
        assert_eq!(auto.selected().as_deref(), Some("node-b"));

        // Dial through outer Selector when pinned node-b fails -> must trigger inner auto failover!
        b_alive.store(false, Ordering::Relaxed);
        let target = TargetAddr::Ip(addr);
        let _s1 = selector.dial_tcp(&target).await.unwrap();
        let _u1 = selector.dial_udp(&target).await.unwrap();
        assert_eq!(auto.selected().as_deref(), Some("node-a"));

        srv.abort();
    }

    #[tokio::test]
    async fn fallback_preserves_order_and_switches_when_primary_dies() {
        let (addr, srv) = spawn_http_204_server().await;
        let primary_alive = Arc::new(AtomicBool::new(true));
        let backup_alive = Arc::new(AtomicBool::new(true));

        let map: Arc<RwLock<HashMap<String, OutboundRef>>> = Arc::new(RwLock::new(HashMap::new()));
        map.write().unwrap().insert(
            "primary".to_string(),
            Arc::new(MockOutbound {
                tag: "primary".to_string(),
                delay_ms: 80,
                alive: Arc::clone(&primary_alive),
                udp: true,
                udp_mux: true,
            }),
        );
        map.write().unwrap().insert(
            "backup".to_string(),
            Arc::new(MockOutbound {
                tag: "backup".to_string(),
                delay_ms: 5,
                alive: Arc::clone(&backup_alive),
                udp: true,
                udp_mux: true,
            }),
        );
        let hist = Arc::new(RwLock::new(HashMap::new()));

        let grp = AutoGroupOutbound::new(
            "fb".to_string(),
            AutoGroupMode::Fallback,
            vec!["primary".to_string(), "backup".to_string()],
            Some(format!("http://{addr}/generate_204")),
            Duration::from_secs(60),
            2000,
            Arc::clone(&map),
            Arc::clone(&hist),
        )
        .unwrap();

        // Fallback keeps primary even though backup is faster
        grp.probe_once().await;
        assert_eq!(grp.selected().as_deref(), Some("primary"));

        // When primary dies, next probe selects backup
        primary_alive.store(false, Ordering::Relaxed);
        grp.probe_once().await;
        assert_eq!(grp.selected().as_deref(), Some("backup"));

        // When primary recovers, fallback returns to primary
        primary_alive.store(true, Ordering::Relaxed);
        grp.probe_once().await;
        assert_eq!(grp.selected().as_deref(), Some("primary"));

        srv.abort();
    }

    #[tokio::test]
    async fn tcp_only_primary_udp_dial_uses_udp_backup_without_poisoning_selection() {
        let (addr, srv) = spawn_http_204_server().await;
        let tcp_only_alive = Arc::new(AtomicBool::new(true));
        let udp_backup_alive = Arc::new(AtomicBool::new(true));

        let map: Arc<RwLock<HashMap<String, OutboundRef>>> = Arc::new(RwLock::new(HashMap::new()));
        map.write().unwrap().insert(
            "tcp-fast".to_string(),
            Arc::new(MockOutbound {
                tag: "tcp-fast".to_string(),
                delay_ms: 5,
                alive: Arc::clone(&tcp_only_alive),
                udp: false,
                udp_mux: true,
            }),
        );
        map.write().unwrap().insert(
            "tcp-mid".to_string(),
            Arc::new(MockOutbound {
                tag: "tcp-mid".to_string(),
                delay_ms: 15,
                alive: Arc::clone(&tcp_only_alive),
                udp: false,
                udp_mux: true,
            }),
        );
        map.write().unwrap().insert(
            "udp-slow".to_string(),
            Arc::new(MockOutbound {
                tag: "udp-slow".to_string(),
                delay_ms: 60,
                alive: Arc::clone(&udp_backup_alive),
                udp: true,
                udp_mux: false,
            }),
        );
        let hist = Arc::new(RwLock::new(HashMap::new()));

        let grp = AutoGroupOutbound::new(
            "auto".to_string(),
            AutoGroupMode::UrlTest { tolerance_ms: 10 },
            vec![
                "tcp-fast".to_string(),
                "tcp-mid".to_string(),
                "udp-slow".to_string(),
            ],
            Some(format!("http://{addr}/generate_204")),
            Duration::from_secs(60),
            2000,
            Arc::clone(&map),
            Arc::clone(&hist),
        )
        .unwrap();

        grp.probe_once().await;
        assert_eq!(grp.selected().as_deref(), Some("tcp-fast"));

        // Even while TCP-only `tcp-fast` is selected, `supports_udp()` must reflect UDP backup
        // capability, and `udp_multiplexes_targets()` must be false because `udp-slow` is non-mux
        // (like VLESS UDP), both directly and through an outer SelectorOutbound.
        assert!(grp.supports_udp());
        assert!(!grp.udp_multiplexes_targets());

        let grp_arc = Arc::new(grp);
        map.write()
            .unwrap()
            .insert("auto".to_string(), Arc::clone(&grp_arc) as OutboundRef);
        let sel = SelectorOutbound::new(
            "proxy".to_string(),
            "Selector",
            vec!["auto".to_string()],
            Some("auto".to_string()),
            Arc::clone(&map),
        )
        .unwrap();
        assert!(sel.supports_udp());
        assert!(!sel.udp_multiplexes_targets());

        // Outer Fallback(["auto", "dead-direct"]) must route UDP into `auto` (not skip it!)
        let dead_direct_alive = Arc::new(AtomicBool::new(false));
        map.write().unwrap().insert(
            "dead-direct".to_string(),
            Arc::new(MockOutbound {
                tag: "dead-direct".to_string(),
                delay_ms: 1,
                alive: dead_direct_alive,
                udp: true,
                udp_mux: true,
            }),
        );
        let outer = AutoGroupOutbound::new(
            "outer".to_string(),
            AutoGroupMode::Fallback,
            vec!["auto".to_string(), "dead-direct".to_string()],
            None,
            Duration::from_secs(60),
            2000,
            Arc::clone(&map),
            Arc::clone(&hist),
        )
        .unwrap();
        assert!(outer.supports_udp());
        assert!(!outer.udp_multiplexes_targets());

        // Repeated UDP dials through both `grp_arc` and `outer` must skip TCP-only members,
        // succeed via `udp-slow`, and NEVER evict healthy `tcp-fast` from primary TCP selection.
        let target = TargetAddr::Ip(addr);
        for _ in 0..5 {
            let _pkt = outer.dial_udp(&target).await.unwrap();
        }
        assert_eq!(grp_arc.selected().as_deref(), Some("tcp-fast"));

        // Even if `udp-slow` is down, UDP failure preserves `udp-slow`'s real error
        // (and immediately fails over to a 2nd UDP backup if present) without poisoning `tcp-fast`.
        udp_backup_alive.store(false, Ordering::Relaxed);
        for _ in 0..3 {
            let err = grp_arc.dial_udp(&target).await.err().unwrap().to_string();
            assert!(
                err.contains("udp-slow"),
                "expected real UDP backup error, got: {err}"
            );
        }
        assert_eq!(grp_arc.selected().as_deref(), Some("tcp-fast"));

        // With a second healthy UDP backup in a TCP-only primary group, dial_udp fails over on attempt 1
        let udp2_alive = Arc::new(AtomicBool::new(true));
        map.write().unwrap().insert(
            "udp-backup2".to_string(),
            Arc::new(MockOutbound {
                tag: "udp-backup2".to_string(),
                delay_ms: 90,
                alive: udp2_alive,
                udp: true,
                udp_mux: true,
            }),
        );
        let grp2 = AutoGroupOutbound::new(
            "auto2".to_string(),
            AutoGroupMode::Fallback,
            vec![
                "tcp-fast".to_string(),
                "udp-slow".to_string(),
                "udp-backup2".to_string(),
            ],
            None,
            Duration::from_secs(60),
            2000,
            Arc::clone(&map),
            Arc::clone(&hist),
        )
        .unwrap();
        let _pkt = grp2.dial_udp(&target).await.unwrap();
        assert_eq!(grp2.selected().as_deref(), Some("tcp-fast"));

        srv.abort();
    }

    fn bt(extra: serde_json::Value) -> Result<BandwidthTest> {
        let mut v = serde_json::json!({
            "url": "https://example.com/f", "min_kbps": 1, "max_bytes": 16384,
            "timeout": "1s", "interval": "30s"
        });
        for (k, x) in extra.as_object().unwrap() {
            v[k] = x.clone();
        }
        BandwidthTest::from_config(&serde_json::from_value(v).unwrap())
    }

    fn bt_err(extra: serde_json::Value) -> String {
        bt(extra).err().map(|e| e.to_string()).unwrap_or_default()
    }

    #[test]
    fn bandwidth_test_limits_match_the_reference() {
        let url = "bandwidth_test.url must be an HTTP(S) file URL without credentials";
        for ok in [
            serde_json::json!({}),
            serde_json::json!({"url": "HTTP://x:99999/f?a@b"}),
            serde_json::json!({"url": "https://[::1]/f"}),
            serde_json::json!({"max_bytes": 4194304, "timeout": "1m", "interval": "24h"}),
            serde_json::json!({"interval": "1d"}),
        ] {
            assert!(bt(ok.clone()).is_ok(), "{ok}");
        }
        for (bad, msg) in [
            (serde_json::json!({"url": "ftp://x/f"}), url),
            (serde_json::json!({"url": "https://u@x/f"}), url),
            (serde_json::json!({"url": "//x/f"}), url),
            (serde_json::json!({"url": "https://x y/f"}), url),
            (serde_json::json!({"url": "https://:80/f"}), url),
            (serde_json::json!({"url": ""}), url),
            (
                serde_json::json!({"min_kbps": 0}),
                "bandwidth_test.min_kbps must be positive",
            ),
            (
                serde_json::json!({"max_bytes": 16383}),
                "bandwidth_test.max_bytes must be between 16384 and 4194304",
            ),
            (
                serde_json::json!({"max_bytes": 4194305}),
                "bandwidth_test.max_bytes must be between 16384 and 4194304",
            ),
            (
                serde_json::json!({"timeout": "999ms"}),
                "bandwidth_test.timeout must be between 1s and 1m",
            ),
            (
                serde_json::json!({"timeout": "1m1ms"}),
                "bandwidth_test.timeout must be between 1s and 1m",
            ),
            (
                serde_json::json!({"interval": "29s"}),
                "bandwidth_test.interval must be between 30s and 24h",
            ),
            (
                serde_json::json!({"interval": "24h1s"}),
                "bandwidth_test.interval must be between 30s and 24h",
            ),
        ] {
            assert_eq!(bt_err(bad.clone()), msg, "{bad}");
        }
        let parse = |bt: &str| {
            serde_json::from_str::<awgm_proto::config::OutboundConfig>(&format!(
                r#"{{"type":"urltest","tag":"g","outbounds":["a"],"bandwidth_test":{bt}}}"#
            ))
            .map(|o| o.bandwidth_test.is_some())
            .map_err(|e| e.to_string())
        };
        assert_eq!(parse("{}"), Ok(false));
        assert_eq!(parse("null"), Ok(false));
        assert_eq!(parse(r#"{"url":""}"#), Ok(true));
        assert!(
            parse(r#"{"x":1}"#)
                .unwrap_err()
                .contains("unknown field `x`")
        );
    }

    fn mock_group(mode: AutoGroupMode, members: &[(&str, bool)]) -> AutoGroupOutbound {
        let map: Arc<RwLock<HashMap<String, OutboundRef>>> = Arc::new(RwLock::new(HashMap::new()));
        for (tag, alive) in members {
            map.write().unwrap().insert(
                tag.to_string(),
                Arc::new(MockOutbound {
                    tag: tag.to_string(),
                    delay_ms: 0,
                    alive: Arc::new(AtomicBool::new(*alive)),
                    udp: false,
                    udp_mux: false,
                }),
            );
        }
        AutoGroupOutbound::new(
            "g".into(),
            mode,
            members.iter().map(|(t, _)| t.to_string()).collect(),
            None,
            Duration::from_secs(60),
            2000,
            map,
            Arc::new(RwLock::new(HashMap::new())),
        )
        .unwrap()
    }

    fn pick(
        g: &AutoGroupOutbound,
        delays: &[(&str, u32)],
        samples: &[(&str, &str, Priority)],
    ) -> String {
        *g.bandwidth.as_ref().unwrap().samples.write().unwrap() = samples
            .iter()
            .map(|(m, l, p)| (m.to_string(), (l.to_string(), *p)))
            .collect();
        let prio = g.priorities();
        let mut st = g.state.write().unwrap();
        st.delays = delays.iter().map(|(m, d)| (m.to_string(), *d)).collect();
        g.recompute_selected(&mut st, &prio);
        st.selected.clone()
    }

    #[test]
    fn urltest_prefers_the_best_bandwidth_tier_then_latency() {
        use Priority::*;
        let g = mock_group(
            AutoGroupMode::UrlTest { tolerance_ms: 50 },
            &[("a", true), ("b", true), ("c", true)],
        )
        .with_bandwidth(Some(bt(serde_json::json!({})).unwrap()));
        let d = [("a", 10), ("b", 50), ("c", 200)];
        assert_eq!(pick(&g, &d, &[]), "a");
        assert_eq!(pick(&g, &d, &[("a", "a", Failed)]), "b");
        assert_eq!(pick(&g, &d, &[("a", "a", Failed), ("b", "b", Failed)]), "c");
        assert_eq!(pick(&g, &d, &[("a", "a", Failed), ("c", "c", Passed)]), "c");
        assert_eq!(pick(&g, &d, &[("b", "b", Passed), ("c", "c", Passed)]), "b");
        assert_eq!(pick(&g, &d, &[("c", "c", Passed), ("b", "x", Passed)]), "c");
        assert_eq!(
            pick(&g, &[("a", 10), ("b", 50)], &[("c", "c", Passed)]),
            "a"
        );
    }

    #[test]
    fn fallback_takes_the_first_passed_member_or_the_best_tier() {
        use Priority::*;
        let g = mock_group(
            AutoGroupMode::Fallback,
            &[("a", true), ("b", true), ("c", true)],
        )
        .with_bandwidth(Some(bt(serde_json::json!({})).unwrap()));
        let d = [("a", 300), ("b", 200), ("c", 100)];
        assert_eq!(pick(&g, &d, &[]), "a");
        assert_eq!(pick(&g, &d, &[("c", "c", Passed)]), "c");
        assert_eq!(pick(&g, &d, &[("b", "b", Passed), ("c", "c", Passed)]), "b");
        assert_eq!(pick(&g, &d, &[("a", "a", Failed)]), "b");
        assert_eq!(pick(&g, &d, &[("a", "a", Failed), ("b", "b", Failed)]), "c");
        assert_eq!(
            pick(
                &g,
                &d,
                &[("a", "a", Failed), ("b", "b", Failed), ("c", "c", Failed)]
            ),
            "a"
        );
        assert_eq!(pick(&g, &d, &[("a", "x", Failed)]), "a");
        assert_eq!(pick(&g, &[("b", 1)], &[("c", "c", Passed)]), "b");
    }

    async fn file_server(
        len: usize,
    ) -> (std::net::SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let h = Arc::clone(&hits);
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                h.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = s.read(&mut buf).await;
                    let mut r =
                        format!("HTTP/1.1 200 OK\r\nContent-Length: {len}\r\n\r\n").into_bytes();
                    r.resize(r.len() + len, b'x');
                    let _ = s.write_all(&r).await;
                });
            }
        });
        (addr, hits)
    }

    fn sampled(g: &AutoGroupOutbound) -> Vec<(String, Priority)> {
        let mut v: Vec<_> = g
            .bandwidth
            .as_ref()
            .unwrap()
            .samples
            .read()
            .unwrap()
            .iter()
            .map(|(m, (_, p))| (m.clone(), *p))
            .collect();
        v.sort();
        v
    }

    #[tokio::test]
    async fn bandwidth_rounds_test_the_current_member_and_two_more_in_turn() {
        use Priority::*;
        let _serial = crate::download::SERIAL.lock().await;
        let (addr, hits) = file_server(16384).await;
        let g = mock_group(
            AutoGroupMode::UrlTest { tolerance_ms: 10 },
            &[("m1", true), ("m2", false), ("m3", true), ("m4", true)],
        )
        .with_bandwidth(Some(
            bt(serde_json::json!({"url": format!("http://{addr}/f")})).unwrap(),
        ));
        {
            let mut st = g.state.write().unwrap();
            st.delays = [("m1", 100), ("m2", 5), ("m3", 100), ("m4", 100)]
                .iter()
                .map(|(m, d)| (m.to_string(), *d))
                .collect();
            st.selected = "m2".into();
        }
        g.bandwidth_round().await;
        assert_eq!(
            sampled(&g),
            vec![
                ("m1".into(), Passed),
                ("m2".into(), Failed),
                ("m3".into(), Passed)
            ]
        );
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        assert_eq!(g.selected().as_deref(), Some("m1"));
        g.bandwidth_round().await;
        assert_eq!(hits.load(Ordering::SeqCst), 4);
        assert_eq!(sampled(&g).len(), 4);
        g.state.write().unwrap().delays.remove("m4");
        g.bandwidth
            .as_ref()
            .unwrap()
            .samples
            .write()
            .unwrap()
            .remove("m2");
        g.bandwidth_round().await;
        assert_eq!(hits.load(Ordering::SeqCst), 6);
        assert_eq!(
            sampled(&g),
            vec![
                ("m1".into(), Passed),
                ("m2".into(), Failed),
                ("m3".into(), Passed)
            ]
        );
    }

    #[tokio::test]
    async fn a_slow_member_fails_the_bandwidth_floor() {
        let _serial = crate::download::SERIAL.lock().await;
        let (addr, _) = file_server(16384).await;
        let g = mock_group(AutoGroupMode::Fallback, &[("m1", true)]).with_bandwidth(Some(
            bt(serde_json::json!({"url": format!("http://{addr}/f"), "min_kbps": i64::MAX}))
                .unwrap(),
        ));
        g.state.write().unwrap().delays.insert("m1".into(), 1);
        g.bandwidth_round().await;
        assert_eq!(sampled(&g), vec![("m1".into(), Priority::Failed)]);
    }

    #[tokio::test]
    async fn background_bandwidth_starts_after_the_first_latency_round() {
        let _serial = crate::download::SERIAL.lock().await;
        let (addr, _) = file_server(16384).await;
        let mut g = mock_group(AutoGroupMode::Fallback, &[("m1", true)]).with_bandwidth(Some(
            bt(serde_json::json!({"url": format!("http://{addr}/f")})).unwrap(),
        ));
        g.probe_url = format!("http://{addr}/generate_204");
        let g = Arc::new(g);
        let task = g.spawn_background();
        let filled = tokio::time::timeout(Duration::from_secs(5), async {
            while sampled(&g).is_empty() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        task.abort();
        assert!(filled.is_ok());
        assert_eq!(sampled(&g), vec![("m1".into(), Priority::Passed)]);
    }
}
