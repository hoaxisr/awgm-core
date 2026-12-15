use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use portable_atomic::{AtomicU64, Ordering};
use serde::Serialize;
use tokio_util::sync::CancellationToken;

/// Default anti-ping-pong cooldown for an evicted IP (matches `CG_COOLDOWN_MS` / `DefaultEvictCooldown`).
pub const DEFAULT_EVICT_COOLDOWN: Duration = Duration::from_secs(15);

/// Maximum simultaneous distinct IP slots tracked per client (bounds memory on routers).
const MAX_IP_SLOTS_PER_CLIENT: usize = 128;

/// Connection classification for per-client active connection breakdown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnKind {
    Direct,
    Web,
}

/// Configuration specification for one authorized server client/user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientSpec {
    pub id: String,
    /// `0` means unlimited unique active IPs.
    pub max_ips: u32,
}

/// Live statistics snapshot for a single client, JSON-compatible with `awg-manager`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ClientStatsSnapshot {
    pub id: String,
    pub active_conns: u32,
    pub direct_conns: u32,
    pub web_conns: u32,
    pub max_ips: u32,
    pub up_bytes: u64,
    pub down_bytes: u64,
    pub last_active_unix: u64,
    pub blocked: bool,
    pub active_ips: Vec<String>,
}

/// Parse a raw IP / `SocketAddr` string into an `IpAddr` (rejecting unparseable garbage).
pub fn parse_client_ip(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return None;
    }
    if let Ok(sa) = trimmed.parse::<SocketAddr>() {
        return Some(sa.ip());
    }
    let clean = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return Some(ip);
    }
    if let Some((host, port_s)) = clean.rsplit_once(':')
        && port_s.parse::<u16>().is_ok()
        && let Ok(ip) = host.parse::<IpAddr>()
    {
        return Some(ip);
    }
    None
}

/// Normalize client IP strings consistently with Go (`tgwebproxy/ipguard.go`) and C (`client_guard.c`):
/// - Strips brackets and `:port` if present.
/// - IPv4 and `::ffff:IPv4` -> dotted quad IPv4 string.
/// - Loopback (`::1`) and link-local (`fe80::/10`) IPv6 -> exact canonical IPv6 string.
/// - Global / ULA IPv6 -> masked `/64` canonical IPv6 string.
/// - Invalid / unparseable inputs -> `"unknown"` (never stores raw untrusted strings).
pub fn normalize_client_ip(raw: &str) -> String {
    match parse_client_ip(raw) {
        Some(ip) => normalize_ip(ip),
        None => "unknown".to_string(),
    }
}

pub fn normalize_ip(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4.to_string();
            }
            let oct = v6.octets();
            let is_link_local = oct[0] == 0xfe && (oct[1] & 0xc0) == 0x80;
            if v6.is_loopback() || is_link_local {
                return v6.to_string();
            }
            let masked = Ipv6Addr::from([
                oct[0], oct[1], oct[2], oct[3], oct[4], oct[5], oct[6], oct[7], 0, 0, 0, 0, 0, 0,
                0, 0,
            ]);
            masked.to_string()
        }
    }
}

/// Normalize client identifier (trimmed lowercase, matching `vlessserver` UUID canonicalization).
pub fn normalize_client_id(id: &str) -> String {
    id.trim().to_ascii_lowercase()
}

type MonoClockFn = Arc<dyn Fn() -> u64 + Send + Sync>;

fn system_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug)]
struct ActiveConnEntry {
    conn_id: u64,
    kind: ConnKind,
    cancel: CancellationToken,
}

#[derive(Debug)]
struct IpSlot {
    generation: u64,
    first_seen_ms: u64,
    last_seen_ms: u64,
    evicted_until_ms: u64,
    conns: HashMap<u64, ActiveConnEntry>,
}

impl IpSlot {
    fn is_active(&self) -> bool {
        !self.conns.is_empty()
    }
}

#[derive(Debug)]
struct ClientRecord {
    canonical_id: String,
    in_config: bool,
    blocked: bool,
    max_ips: u32,
    up_bytes: u64,
    down_bytes: u64,
    direct_conns: u32,
    web_conns: u32,
    last_active_unix: u64,
    ip_slots: HashMap<String, IpSlot>,
    active_ip_count: usize,
    /// Lower bound on `evicted_until_ms` across inactive cooldown slots so acquire/roam can skip
    /// O(N) cooldown expiry scans when no slot has expired yet.
    min_cooldown_until_ms: Option<u64>,
}

impl ClientRecord {
    fn new(canonical_id: String, max_ips: u32, in_config: bool, blocked: bool) -> Self {
        Self {
            canonical_id,
            in_config,
            blocked,
            max_ips,
            up_bytes: 0,
            down_bytes: 0,
            direct_conns: 0,
            web_conns: 0,
            last_active_unix: 0,
            ip_slots: HashMap::new(),
            active_ip_count: 0,
            min_cooldown_until_ms: None,
        }
    }

    fn active_conns(&self) -> u32 {
        self.direct_conns.saturating_add(self.web_conns)
    }

    fn note_cooldown_until(&mut self, until_ms: u64) {
        if until_ms > 0 {
            self.min_cooldown_until_ms = Some(
                self.min_cooldown_until_ms
                    .map_or(until_ms, |cur| cur.min(until_ms)),
            );
        }
    }

    fn expire_cooldowns(&mut self, now_ms: u64) {
        if self
            .min_cooldown_until_ms
            .is_none_or(|min_cd| now_ms < min_cd)
        {
            return;
        }
        let mut next_min: Option<u64> = None;
        self.ip_slots.retain(|_, slot| {
            if slot.is_active() {
                return true;
            }
            if slot.evicted_until_ms <= now_ms {
                slot.evicted_until_ms = 0;
                return false;
            }
            next_min =
                Some(next_min.map_or(slot.evicted_until_ms, |c| c.min(slot.evicted_until_ms)));
            true
        });
        self.min_cooldown_until_ms = next_min;
    }

    fn dec_kind(&mut self, kind: ConnKind) {
        match kind {
            ConnKind::Direct => self.direct_conns = self.direct_conns.saturating_sub(1),
            ConnKind::Web => self.web_conns = self.web_conns.saturating_sub(1),
        }
    }

    fn inc_kind(&mut self, kind: ConnKind) {
        match kind {
            ConnKind::Direct => self.direct_conns = self.direct_conns.saturating_add(1),
            ConnKind::Web => self.web_conns = self.web_conns.saturating_add(1),
        }
    }

    fn evict_slot_by_ip(
        &mut self,
        ip: &str,
        cd_until: u64,
        next_gen: &AtomicU64,
        to_cancel: &mut Vec<CancellationToken>,
    ) {
        let remove_entry = if let Some(slot) = self.ip_slots.get_mut(ip) {
            if !slot.is_active() {
                false
            } else {
                let drained = std::mem::take(&mut slot.conns);
                self.active_ip_count = self.active_ip_count.saturating_sub(1);
                slot.generation = next_gen.fetch_add(1, Ordering::Relaxed) + 1;
                slot.evicted_until_ms = cd_until;
                for (_, entry) in drained {
                    self.dec_kind(entry.kind);
                    to_cancel.push(entry.cancel);
                }
                cd_until == 0
            }
        } else {
            false
        };
        if remove_entry {
            self.ip_slots.remove(ip);
        } else if cd_until > 0 {
            self.note_cooldown_until(cd_until);
        }
    }

    /// Evicts oldest active IP slots until `active_ip_count <= target_active_ips` in O(N).
    /// Returns tokens to cancel strictly AFTER the guard mutex is released.
    fn evict_down_to(
        &mut self,
        target_active_ips: usize,
        now_ms: u64,
        cooldown_ms: u64,
        set_cooldown: bool,
        next_gen: &AtomicU64,
        to_cancel: &mut Vec<CancellationToken>,
    ) {
        if self.active_ip_count <= target_active_ips {
            return;
        }
        let cd_until = if set_cooldown && cooldown_ms > 0 {
            now_ms.saturating_add(cooldown_ms)
        } else {
            0
        };
        let to_evict = self.active_ip_count - target_active_ips;
        if target_active_ips == 0 {
            let active_ips: Vec<String> = self
                .ip_slots
                .iter()
                .filter(|(_, s)| s.is_active())
                .map(|(ip, _)| ip.clone())
                .collect();
            for ip in active_ips {
                self.evict_slot_by_ip(&ip, cd_until, next_gen, to_cancel);
            }
            return;
        }
        if to_evict == 1 {
            let victim = self
                .ip_slots
                .iter()
                .filter(|(_, s)| s.is_active())
                .min_by(|(ip_a, a), (ip_b, b)| {
                    (a.last_seen_ms, a.first_seen_ms, ip_a.as_str()).cmp(&(
                        b.last_seen_ms,
                        b.first_seen_ms,
                        ip_b.as_str(),
                    ))
                })
                .map(|(ip, _)| ip.clone());
            if let Some(ip) = victim {
                self.evict_slot_by_ip(&ip, cd_until, next_gen, to_cancel);
            }
            return;
        }
        let mut cands: Vec<(u64, u64, String)> = self
            .ip_slots
            .iter()
            .filter(|(_, s)| s.is_active())
            .map(|(ip, s)| (s.last_seen_ms, s.first_seen_ms, ip.clone()))
            .collect();
        if cands.len() > to_evict {
            cands.select_nth_unstable(to_evict - 1);
            cands.truncate(to_evict);
        }
        for (_, _, ip) in cands {
            self.evict_slot_by_ip(&ip, cd_until, next_gen, to_cancel);
        }
    }

    /// Evicts all active connections matching `kind` without setting IP cooldown.
    fn evict_kind(
        &mut self,
        kind: ConnKind,
        next_gen: &AtomicU64,
        to_cancel: &mut Vec<CancellationToken>,
    ) {
        let mut total_removed = 0u32;
        let mut newly_inactive = 0usize;
        self.ip_slots.retain(|_, slot| {
            let was_active = slot.is_active();
            let mut slot_removed = 0u32;
            slot.conns.retain(|_, entry| {
                if entry.kind == kind {
                    to_cancel.push(entry.cancel.clone());
                    slot_removed += 1;
                    false
                } else {
                    true
                }
            });
            total_removed += slot_removed;
            if was_active && !slot.is_active() {
                slot.generation = next_gen.fetch_add(1, Ordering::Relaxed) + 1;
                newly_inactive += 1;
            }
            slot.is_active() || slot.evicted_until_ms > 0
        });
        self.active_ip_count = self.active_ip_count.saturating_sub(newly_inactive);
        for _ in 0..total_removed {
            self.dec_kind(kind);
        }
    }
}

#[derive(Default)]
struct GuardState {
    clients: HashMap<String, ClientRecord>,
    /// Persistent set of quota-blocked canonical client IDs (preserved across `sync_clients` calls).
    blocked_ids: HashSet<String>,
}

/// RAII lease representing one admitted connection in `ServerClientGuard`.
/// Dropping the lease automatically releases the connection (ABA-safe via `slot_gen` and `conn_id`).
#[derive(Debug)]
pub struct ClientLease {
    guard: Arc<ServerClientGuard>,
    client_id: String,
    norm_ip: String,
    slot_gen: u64,
    conn_id: u64,
    cancel: CancellationToken,
    released: bool,
}

impl ClientLease {
    /// Cancellation token triggered immediately if this connection is evicted, kicked, or blocked.
    pub fn cancel_token(&self) -> CancellationToken {
        self.cancel.clone()
    }

    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    pub fn norm_ip(&self) -> &str {
        &self.norm_ip
    }

    pub(crate) fn slot_gen(&self) -> u64 {
        self.slot_gen
    }

    /// Record upload/download bytes for this admitted connection.
    pub fn add_traffic(&self, up_bytes: u64, down_bytes: u64) {
        self.guard
            .add_traffic_canonical(&self.client_id, up_bytes, down_bytes);
    }

    /// Refresh `last_seen_ms` for this IP so active streams stay fresh under Last-IP-Wins.
    pub fn touch(&self) {
        self.guard
            .touch_slot(&self.client_id, &self.norm_ip, self.slot_gen);
    }

    /// Record traffic bytes AND refresh slot activity under a single mutex acquisition.
    pub fn record_activity(&self, up_bytes: u64, down_bytes: u64) {
        self.guard.record_slot_activity(
            &self.client_id,
            &self.norm_ip,
            self.slot_gen,
            up_bytes,
            down_bytes,
        );
    }
}

impl Drop for ClientLease {
    fn drop(&mut self) {
        if !self.released {
            self.released = true;
            self.guard
                .release(&self.client_id, &self.norm_ip, self.slot_gen, self.conn_id);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcquireError {
    UnknownClient,
    Blocked,
    CooldownActive,
    CapacityExceeded,
}

/// Unified leaf-lock client guard for all `awgm-core` server inbounds (VLESS/XHTTP/FP + Telegram Proxy).
///
/// - Uses a monotonic clock (`Instant`) for cooldowns and Last-IP-Wins ordering (immune to NTP jumps).
/// - Lock order contract: `inner` is strictly a leaf lock. All `CancellationToken::cancel()`
///   calls happen AFTER releasing `inner`.
pub struct ServerClientGuard {
    cooldown_ms: AtomicU64,
    mono_clock: MonoClockFn,
    wall_unix_clock: MonoClockFn,
    next_gen: AtomicU64,
    next_conn_id: AtomicU64,
    inner: Mutex<GuardState>,
}

impl std::fmt::Debug for ServerClientGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerClientGuard")
            .field("cooldown_ms", &self.cooldown_ms.load(Ordering::Relaxed))
            .finish()
    }
}

impl ServerClientGuard {
    pub fn new(cooldown: Duration) -> Arc<Self> {
        let origin = Instant::now();
        Self::with_clocks(
            cooldown,
            Arc::new(move || origin.elapsed().as_millis() as u64 + 1),
            Arc::new(system_unix_secs),
        )
    }

    /// Deterministic constructor for tests where `mono_clock` returns synthetic milliseconds.
    pub fn with_clock(cooldown: Duration, mono_clock: MonoClockFn) -> Arc<Self> {
        let wall_clock = Arc::clone(&mono_clock);
        Self::with_clocks(cooldown, mono_clock, Arc::new(move || wall_clock() / 1000))
    }

    pub fn with_clocks(
        cooldown: Duration,
        mono_clock: MonoClockFn,
        wall_unix_clock: MonoClockFn,
    ) -> Arc<Self> {
        Arc::new(Self {
            cooldown_ms: AtomicU64::new(cooldown.as_millis().min(u64::MAX as u128) as u64),
            mono_clock,
            wall_unix_clock,
            next_gen: AtomicU64::new(1),
            next_conn_id: AtomicU64::new(1),
            inner: Mutex::new(GuardState::default()),
        })
    }

    /// Dynamically update anti-ping-pong eviction cooldown (clamping any longer parked cooldowns).
    pub fn set_cooldown(&self, cooldown: Duration) {
        let new_ms = cooldown.as_millis().min(u64::MAX as u128) as u64;
        let now_ms = (self.mono_clock)();
        let max_until = now_ms.saturating_add(new_ms);
        let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        self.cooldown_ms.store(new_ms, Ordering::Relaxed);
        for rec in st.clients.values_mut() {
            let mut next_min: Option<u64> = None;
            for slot in rec.ip_slots.values_mut() {
                if !slot.is_active() {
                    if slot.evicted_until_ms > max_until {
                        slot.evicted_until_ms = if new_ms == 0 { 0 } else { max_until };
                    }
                    if slot.evicted_until_ms > 0 {
                        next_min = Some(
                            next_min
                                .map_or(slot.evicted_until_ms, |c| c.min(slot.evicted_until_ms)),
                        );
                    }
                }
            }
            if new_ms == 0 {
                rec.ip_slots.retain(|_, s| s.is_active());
                rec.min_cooldown_until_ms = None;
            } else {
                rec.min_cooldown_until_ms = next_min;
            }
        }
    }

    pub fn cooldown(&self) -> Duration {
        Duration::from_millis(self.cooldown_ms.load(Ordering::Relaxed))
    }

    /// Synchronize authorized clients and their `max_ips` limits.
    /// - Removed clients immediately have all live sessions cancelled (no cooldown).
    /// - Clients whose `max_ips` decreased immediately have oldest IPs evicted with cooldown.
    /// - Clients set to `max_ips == 0` have stale cooldowns cleared.
    /// - Previously registered `blocked_ids` remain enforced on newly added / re-added clients.
    pub fn sync_clients(&self, clients: &[ClientSpec]) {
        let now_ms = (self.mono_clock)();
        let mut to_cancel = Vec::new();

        {
            let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            for rec in st.clients.values_mut() {
                rec.in_config = false;
            }
            for spec in clients {
                let cid = normalize_client_id(&spec.id);
                if cid.is_empty() {
                    continue;
                }
                let is_blocked = st.blocked_ids.contains(&cid);
                let rec = st
                    .clients
                    .entry(cid.clone())
                    .or_insert_with(|| ClientRecord::new(cid, spec.max_ips, true, is_blocked));
                rec.in_config = true;
                rec.blocked = is_blocked;
                rec.max_ips = spec.max_ips;
                if rec.max_ips == 0 {
                    for slot in rec.ip_slots.values_mut() {
                        slot.evicted_until_ms = 0;
                    }
                    rec.ip_slots.retain(|_, s| s.is_active());
                    rec.min_cooldown_until_ms = None;
                }
            }

            let cd_ms = self.cooldown_ms.load(Ordering::Relaxed);
            for rec in st.clients.values_mut() {
                if !rec.in_config || rec.blocked {
                    rec.evict_down_to(0, now_ms, cd_ms, false, &self.next_gen, &mut to_cancel);
                } else if rec.max_ips > 0 {
                    rec.evict_down_to(
                        rec.max_ips as usize,
                        now_ms,
                        cd_ms,
                        true,
                        &self.next_gen,
                        &mut to_cancel,
                    );
                }
            }

            st.clients
                .retain(|_, rec| rec.in_config || rec.active_conns() > 0);
        }

        cancel_all(to_cancel);
    }

    /// Update quota-blocked client IDs; newly blocked clients are kicked immediately.
    /// Persists the blocked set so future `sync_clients()` calls inherit the blocked state.
    pub fn set_blocked_clients<I, S>(&self, blocked_ids: I)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let now_ms = (self.mono_clock)();
        let blocked_set: HashSet<String> = blocked_ids
            .into_iter()
            .map(|s| normalize_client_id(s.as_ref()))
            .filter(|s| !s.is_empty())
            .collect();
        let mut to_cancel = Vec::new();

        {
            let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let state = &mut *st;
            state.blocked_ids = blocked_set;
            for (cid, rec) in state.clients.iter_mut() {
                let now_blocked = state.blocked_ids.contains(cid);
                rec.blocked = now_blocked;
                if now_blocked {
                    rec.evict_down_to(
                        0,
                        now_ms,
                        self.cooldown_ms.load(Ordering::Relaxed),
                        false,
                        &self.next_gen,
                        &mut to_cancel,
                    );
                }
            }
        }

        cancel_all(to_cancel);
    }

    /// Block or unblock a single client ID; blocking immediately kicks all active connections.
    pub fn set_client_blocked(&self, client_id: &str, blocked: bool) {
        let cid = normalize_client_id(client_id);
        if cid.is_empty() {
            return;
        }
        let now_ms = (self.mono_clock)();
        let mut to_cancel = Vec::new();

        {
            let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let state = &mut *st;
            if blocked {
                state.blocked_ids.insert(cid.clone());
            } else {
                state.blocked_ids.remove(&cid);
            }
            if let Some(rec) = state.clients.get_mut(&cid) {
                rec.blocked = blocked;
                if blocked {
                    rec.evict_down_to(
                        0,
                        now_ms,
                        self.cooldown_ms.load(Ordering::Relaxed),
                        false,
                        &self.next_gen,
                        &mut to_cancel,
                    );
                }
            }
        }

        cancel_all(to_cancel);
    }

    /// Immediately terminate all active sessions for `client_id` (and optionally reset its counters).
    pub fn kick_client(&self, client_id: &str, reset_counters: bool) {
        let cid = normalize_client_id(client_id);
        let now_ms = (self.mono_clock)();
        let mut to_cancel = Vec::new();

        {
            let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(rec) = st.clients.get_mut(&cid) {
                rec.evict_down_to(
                    0,
                    now_ms,
                    self.cooldown_ms.load(Ordering::Relaxed),
                    false,
                    &self.next_gen,
                    &mut to_cancel,
                );
                if reset_counters {
                    rec.up_bytes = 0;
                    rec.down_bytes = 0;
                    rec.last_active_unix = 0;
                }
            }
        }

        cancel_all(to_cancel);
    }

    /// Immediately terminate only active sessions of `kind` (`Direct` or `Web`) for `client_id`.
    pub fn kick_client_kind(&self, client_id: &str, kind: ConnKind) {
        let cid = normalize_client_id(client_id);
        let mut to_cancel = Vec::new();

        {
            let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(rec) = st.clients.get_mut(&cid) {
                rec.evict_kind(kind, &self.next_gen, &mut to_cancel);
            }
        }

        cancel_all(to_cancel);
    }

    /// Reset cumulative counters for `client_id` without disconnecting active sessions.
    pub fn reset_client_counters(&self, client_id: &str) {
        let cid = normalize_client_id(client_id);
        let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(rec) = st.clients.get_mut(&cid) {
            rec.up_bytes = 0;
            rec.down_bytes = 0;
            rec.last_active_unix = 0;
        }
    }

    fn check_record_admissible(
        rec: &ClientRecord,
        norm_ip: &str,
        now_ms: u64,
    ) -> Result<(), AcquireError> {
        if !rec.in_config {
            return Err(AcquireError::UnknownClient);
        }
        if rec.blocked {
            return Err(AcquireError::Blocked);
        }
        if let Some(existing) = rec.ip_slots.get(norm_ip) {
            if !existing.is_active() && rec.max_ips > 0 && existing.evicted_until_ms > now_ms {
                return Err(AcquireError::CooldownActive);
            }
            return Ok(());
        }
        if rec.ip_slots.len() >= MAX_IP_SLOTS_PER_CLIENT && rec.max_ips > 0 {
            let live_slots_after_expire = if rec.min_cooldown_until_ms.is_none_or(|m| now_ms < m) {
                rec.ip_slots.len()
            } else {
                rec.ip_slots
                    .values()
                    .filter(|s| s.is_active() || s.evicted_until_ms > now_ms)
                    .count()
            };
            if live_slots_after_expire >= MAX_IP_SLOTS_PER_CLIENT {
                let active_count = rec.active_ip_count;
                let has_inactive_cd = live_slots_after_expire > active_count;
                let will_evict_any = active_count > (rec.max_ips as usize).saturating_sub(1);
                if !has_inactive_cd && !will_evict_any {
                    return Err(AcquireError::CapacityExceeded);
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_acquire_locked(
        &self,
        rec: &mut ClientRecord,
        norm_ip: &str,
        kind: ConnKind,
        conn_id: u64,
        cancel: &CancellationToken,
        now_ms: u64,
        now_unix: u64,
        to_cancel: &mut Vec<CancellationToken>,
    ) -> Result<u64, AcquireError> {
        Self::check_record_admissible(rec, norm_ip, now_ms)?;

        // Expire finished cooldown entries first (O(1) skip when nothing is due).
        rec.expire_cooldowns(now_ms);

        // Check if this normalized IP is currently active or under cooldown in O(1).
        if let Some(existing) = rec.ip_slots.get_mut(norm_ip) {
            let (slot_gen, became_active) = if existing.is_active() {
                existing.last_seen_ms = now_ms;
                existing.conns.insert(
                    conn_id,
                    ActiveConnEntry {
                        conn_id,
                        kind,
                        cancel: cancel.clone(),
                    },
                );
                (existing.generation, false)
            } else if rec.max_ips > 0 && existing.evicted_until_ms > now_ms {
                return Err(AcquireError::CooldownActive);
            } else {
                let slot_gen = self.next_gen.fetch_add(1, Ordering::Relaxed) + 1;
                existing.generation = slot_gen;
                existing.first_seen_ms = now_ms;
                existing.last_seen_ms = now_ms;
                existing.evicted_until_ms = 0;
                existing.conns.insert(
                    conn_id,
                    ActiveConnEntry {
                        conn_id,
                        kind,
                        cancel: cancel.clone(),
                    },
                );
                (slot_gen, true)
            };
            if became_active {
                rec.active_ip_count += 1;
            }
            rec.inc_kind(kind);
            rec.last_active_unix = now_unix;
            return Ok(slot_gen);
        }

        if rec.max_ips > 0 {
            rec.evict_down_to(
                (rec.max_ips as usize).saturating_sub(1),
                now_ms,
                self.cooldown_ms.load(Ordering::Relaxed),
                true,
                &self.next_gen,
                to_cancel,
            );
        }

        // Bound total slot table size to MAX_IP_SLOTS_PER_CLIENT.
        if rec.ip_slots.len() >= MAX_IP_SLOTS_PER_CLIENT {
            if let Some(oldest_cd_ip) = rec
                .ip_slots
                .iter()
                .filter(|(_, s)| !s.is_active())
                .min_by_key(|(_, s)| s.evicted_until_ms)
                .map(|(ip, _)| ip.clone())
            {
                rec.ip_slots.remove(&oldest_cd_ip);
            } else if rec.max_ips == 0 {
                rec.evict_down_to(
                    MAX_IP_SLOTS_PER_CLIENT - 1,
                    now_ms,
                    0,
                    false,
                    &self.next_gen,
                    to_cancel,
                );
            } else {
                return Err(AcquireError::CapacityExceeded);
            }
        }

        let slot_gen = self.next_gen.fetch_add(1, Ordering::Relaxed) + 1;
        let mut conns = HashMap::with_capacity(1);
        conns.insert(
            conn_id,
            ActiveConnEntry {
                conn_id,
                kind,
                cancel: cancel.clone(),
            },
        );
        rec.ip_slots.insert(
            norm_ip.to_string(),
            IpSlot {
                generation: slot_gen,
                first_seen_ms: now_ms,
                last_seen_ms: now_ms,
                evicted_until_ms: 0,
                conns,
            },
        );
        rec.active_ip_count += 1;
        rec.inc_kind(kind);
        rec.last_active_unix = now_unix;
        Ok(slot_gen)
    }

    /// Admit a new connection for `client_id` from `raw_ip` (`ConnKind::Direct` or `ConnKind::Web`).
    /// Applies Last-IP-Wins + cooldown when `max_ips > 0` and cancels any evicted sessions after unlock.
    pub fn acquire(
        self: &Arc<Self>,
        client_id: &str,
        raw_ip: &str,
        kind: ConnKind,
    ) -> Result<ClientLease, AcquireError> {
        let cid = normalize_client_id(client_id);
        let norm_ip = normalize_client_ip(raw_ip);
        let now_ms = (self.mono_clock)();
        let now_unix = (self.wall_unix_clock)();
        let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let cancel = CancellationToken::new();
        let mut to_cancel = Vec::new();

        let slot_gen = {
            let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let Some(rec) = st.clients.get_mut(&cid) else {
                return Err(AcquireError::UnknownClient);
            };
            self.commit_acquire_locked(
                rec,
                &norm_ip,
                kind,
                conn_id,
                &cancel,
                now_ms,
                now_unix,
                &mut to_cancel,
            )?
        };

        cancel_all(to_cancel);

        Ok(ClientLease {
            guard: Arc::clone(self),
            client_id: cid,
            norm_ip,
            slot_gen,
            conn_id,
            cancel,
            released: false,
        })
    }

    /// Atomically admit a single connection that must satisfy BOTH `primary_id` and `secondary_id`
    /// (e.g. VLESS-in-FP over an unowned FP credential). Validates both client records under one
    /// lock BEFORE performing any eviction so a blocked/cooldown client cannot evict legitimate
    /// sessions on the other record.
    pub fn acquire_pair(
        self: &Arc<Self>,
        primary_id: &str,
        secondary_id: &str,
        raw_ip: &str,
        kind: ConnKind,
    ) -> Result<(ClientLease, ClientLease), AcquireError> {
        let cid1 = normalize_client_id(primary_id);
        let cid2 = normalize_client_id(secondary_id);
        if cid1 == cid2 {
            return Err(AcquireError::UnknownClient);
        }
        let norm_ip = normalize_client_ip(raw_ip);
        let now_ms = (self.mono_clock)();
        let now_unix = (self.wall_unix_clock)();
        let conn_id1 = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let conn_id2 = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let cancel1 = CancellationToken::new();
        let cancel2 = CancellationToken::new();
        let mut to_cancel = Vec::new();

        let (slot_gen1, slot_gen2) = {
            let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            // Phase 1: Pure validation of BOTH records before mutating either.
            {
                let Some(rec1) = st.clients.get(&cid1) else {
                    return Err(AcquireError::UnknownClient);
                };
                Self::check_record_admissible(rec1, &norm_ip, now_ms)?;
                let Some(rec2) = st.clients.get(&cid2) else {
                    return Err(AcquireError::UnknownClient);
                };
                Self::check_record_admissible(rec2, &norm_ip, now_ms)?;
            }
            // Phase 2: Commit both records (infallible after Phase 1 checks).
            let sg1 = {
                let rec1 = st.clients.get_mut(&cid1).unwrap();
                self.commit_acquire_locked(
                    rec1,
                    &norm_ip,
                    kind,
                    conn_id1,
                    &cancel1,
                    now_ms,
                    now_unix,
                    &mut to_cancel,
                )?
            };
            let sg2 = {
                let rec2 = st.clients.get_mut(&cid2).unwrap();
                self.commit_acquire_locked(
                    rec2,
                    &norm_ip,
                    kind,
                    conn_id2,
                    &cancel2,
                    now_ms,
                    now_unix,
                    &mut to_cancel,
                )?
            };
            (sg1, sg2)
        };

        cancel_all(to_cancel);

        Ok((
            ClientLease {
                guard: Arc::clone(self),
                client_id: cid1,
                norm_ip: norm_ip.clone(),
                slot_gen: slot_gen1,
                conn_id: conn_id1,
                cancel: cancel1,
                released: false,
            },
            ClientLease {
                guard: Arc::clone(self),
                client_id: cid2,
                norm_ip,
                slot_gen: slot_gen2,
                conn_id: conn_id2,
                cancel: cancel2,
                released: false,
            },
        ))
    }

    /// Check whether `client_id` is unknown, blocked, or `raw_ip` is currently under post-eviction cooldown.
    /// Used by `tg_web` before issuing single-use bootstrap tokens.
    pub fn is_admissible(&self, client_id: &str, raw_ip: &str) -> Result<(), AcquireError> {
        let cid = normalize_client_id(client_id);
        let norm_ip = normalize_client_ip(raw_ip);
        let now_ms = (self.mono_clock)();
        let st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(rec) = st.clients.get(&cid) else {
            return Err(AcquireError::UnknownClient);
        };
        if !rec.in_config {
            return Err(AcquireError::UnknownClient);
        }
        if rec.blocked {
            return Err(AcquireError::Blocked);
        }
        if rec.max_ips > 0
            && rec
                .ip_slots
                .get(&norm_ip)
                .is_some_and(|s| !s.is_active() && s.evicted_until_ms > now_ms)
        {
            return Err(AcquireError::CooldownActive);
        }
        Ok(())
    }

    /// Observe activity for an existing `lease` (touching if same normalized IP, or atomically migrating
    /// `lease` to a new IP slot if the client roamed, enforcing cooldown and Last-IP-Wins without
    /// self-cancelling `lease`).
    pub fn observe_or_roam(
        &self,
        lease: &mut ClientLease,
        raw_ip: &str,
    ) -> Result<(), AcquireError> {
        if lease.released || lease.cancel.is_cancelled() {
            return Err(AcquireError::Blocked);
        }
        let norm_ip = normalize_client_ip(raw_ip);
        if norm_ip == lease.norm_ip {
            return self.touch_and_verify_slot(
                &lease.client_id,
                &lease.norm_ip,
                lease.slot_gen,
                lease.conn_id,
            );
        }
        let now_ms = (self.mono_clock)();
        let now_unix = (self.wall_unix_clock)();
        let mut to_cancel = Vec::new();

        let new_slot_gen = {
            let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let Some(rec) = st.clients.get_mut(&lease.client_id) else {
                return Err(AcquireError::UnknownClient);
            };
            if !rec.in_config {
                return Err(AcquireError::UnknownClient);
            }
            if rec.blocked {
                return Err(AcquireError::Blocked);
            }

            rec.expire_cooldowns(now_ms);

            // Check cooldown on destination IP before mutating slots (O(1)).
            if rec.max_ips > 0
                && rec
                    .ip_slots
                    .get(&norm_ip)
                    .is_some_and(|s| !s.is_active() && s.evicted_until_ms > now_ms)
            {
                return Err(AcquireError::CooldownActive);
            }

            // Locate existing lease entry before mutating anything (O(1)).
            let old_slot_ref = rec
                .ip_slots
                .get(&lease.norm_ip)
                .filter(|s| s.generation == lease.slot_gen)
                .ok_or(AcquireError::Blocked)?;
            if !old_slot_ref.conns.contains_key(&lease.conn_id) {
                return Err(AcquireError::Blocked);
            }

            // Pre-check capacity if destination IP requires a new slot and old slot will stay occupied.
            let dest_exists = rec.ip_slots.contains_key(&norm_ip);
            let old_will_remain = old_slot_ref.conns.len() > 1 || old_slot_ref.evicted_until_ms > 0;
            if !dest_exists
                && old_will_remain
                && rec.max_ips > 0
                && rec.ip_slots.len() >= MAX_IP_SLOTS_PER_CLIENT
                && rec.active_ip_count == rec.ip_slots.len()
                && (rec.max_ips as usize) > MAX_IP_SLOTS_PER_CLIENT
            {
                return Err(AcquireError::CapacityExceeded);
            }

            // Detach this connection entry from its old IP slot.
            let (moved_entry, old_became_inactive, remove_old_slot) = {
                let old_slot = rec.ip_slots.get_mut(&lease.norm_ip).unwrap();
                let entry = old_slot.conns.remove(&lease.conn_id).unwrap();
                let became_inactive = !old_slot.is_active();
                let remove_slot = became_inactive && old_slot.evicted_until_ms == 0;
                (entry, became_inactive, remove_slot)
            };
            if old_became_inactive {
                rec.active_ip_count = rec.active_ip_count.saturating_sub(1);
            }
            if remove_old_slot {
                rec.ip_slots.remove(&lease.norm_ip);
            }

            if let Some(existing) = rec.ip_slots.get_mut(&norm_ip) {
                let (slot_gen, became_active) = if existing.is_active() {
                    existing.last_seen_ms = now_ms;
                    existing.conns.insert(moved_entry.conn_id, moved_entry);
                    (existing.generation, false)
                } else {
                    let g = self.next_gen.fetch_add(1, Ordering::Relaxed) + 1;
                    existing.generation = g;
                    existing.first_seen_ms = now_ms;
                    existing.last_seen_ms = now_ms;
                    existing.evicted_until_ms = 0;
                    existing.conns.insert(moved_entry.conn_id, moved_entry);
                    (g, true)
                };
                if became_active {
                    rec.active_ip_count += 1;
                }
                rec.last_active_unix = now_unix;
                slot_gen
            } else {
                if rec.max_ips > 0 {
                    rec.evict_down_to(
                        (rec.max_ips as usize).saturating_sub(1),
                        now_ms,
                        self.cooldown_ms.load(Ordering::Relaxed),
                        true,
                        &self.next_gen,
                        &mut to_cancel,
                    );
                }
                if rec.ip_slots.len() >= MAX_IP_SLOTS_PER_CLIENT {
                    if let Some(oldest_cd_ip) = rec
                        .ip_slots
                        .iter()
                        .filter(|(_, s)| !s.is_active())
                        .min_by_key(|(_, s)| s.evicted_until_ms)
                        .map(|(ip, _)| ip.clone())
                    {
                        rec.ip_slots.remove(&oldest_cd_ip);
                    } else if rec.max_ips == 0 {
                        rec.evict_down_to(
                            MAX_IP_SLOTS_PER_CLIENT - 1,
                            now_ms,
                            0,
                            false,
                            &self.next_gen,
                            &mut to_cancel,
                        );
                    } else {
                        rec.dec_kind(moved_entry.kind);
                        lease.released = true;
                        return Err(AcquireError::CapacityExceeded);
                    }
                }
                let slot_gen = self.next_gen.fetch_add(1, Ordering::Relaxed) + 1;
                let mut conns = HashMap::with_capacity(1);
                conns.insert(moved_entry.conn_id, moved_entry);
                rec.ip_slots.insert(
                    norm_ip.clone(),
                    IpSlot {
                        generation: slot_gen,
                        first_seen_ms: now_ms,
                        last_seen_ms: now_ms,
                        evicted_until_ms: 0,
                        conns,
                    },
                );
                rec.active_ip_count += 1;
                rec.last_active_unix = now_unix;
                slot_gen
            }
        };

        cancel_all(to_cancel);
        lease.norm_ip = norm_ip;
        lease.slot_gen = new_slot_gen;
        Ok(())
    }

    pub fn add_traffic(&self, client_id: &str, up_bytes: u64, down_bytes: u64) {
        if up_bytes == 0 && down_bytes == 0 {
            return;
        }
        let cid = normalize_client_id(client_id);
        self.add_traffic_canonical(&cid, up_bytes, down_bytes);
    }

    fn add_traffic_canonical(&self, cid: &str, up_bytes: u64, down_bytes: u64) {
        if up_bytes == 0 && down_bytes == 0 {
            return;
        }
        let now_unix = (self.wall_unix_clock)();
        let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(rec) = st.clients.get_mut(cid) {
            rec.up_bytes = rec.up_bytes.saturating_add(up_bytes);
            rec.down_bytes = rec.down_bytes.saturating_add(down_bytes);
            rec.last_active_unix = now_unix;
        }
    }

    pub(crate) fn record_slot_activity(
        &self,
        cid: &str,
        norm_ip: &str,
        slot_gen: u64,
        up_bytes: u64,
        down_bytes: u64,
    ) {
        let now_ms = (self.mono_clock)();
        let now_unix = (self.wall_unix_clock)();
        let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(rec) = st.clients.get_mut(cid) {
            rec.up_bytes = rec.up_bytes.saturating_add(up_bytes);
            rec.down_bytes = rec.down_bytes.saturating_add(down_bytes);
            rec.last_active_unix = now_unix;
            if let Some(slot) = rec.ip_slots.get_mut(norm_ip)
                && slot.generation == slot_gen
                && slot.is_active()
            {
                slot.last_seen_ms = now_ms;
            }
        }
    }

    fn touch_and_verify_slot(
        &self,
        client_id: &str,
        norm_ip: &str,
        slot_gen: u64,
        conn_id: u64,
    ) -> Result<(), AcquireError> {
        let now_ms = (self.mono_clock)();
        let now_unix = (self.wall_unix_clock)();
        let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(rec) = st.clients.get_mut(client_id) else {
            return Err(AcquireError::UnknownClient);
        };
        if !rec.in_config {
            return Err(AcquireError::UnknownClient);
        }
        if rec.blocked {
            return Err(AcquireError::Blocked);
        }
        let Some(slot) = rec
            .ip_slots
            .get_mut(norm_ip)
            .filter(|s| s.generation == slot_gen)
        else {
            return Err(AcquireError::Blocked);
        };
        if !slot.conns.contains_key(&conn_id) {
            return Err(AcquireError::Blocked);
        }
        slot.last_seen_ms = now_ms;
        rec.last_active_unix = now_unix;
        Ok(())
    }

    fn touch_slot(&self, client_id: &str, norm_ip: &str, slot_gen: u64) {
        let now_ms = (self.mono_clock)();
        let now_unix = (self.wall_unix_clock)();
        let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(rec) = st.clients.get_mut(client_id)
            && let Some(slot) = rec.ip_slots.get_mut(norm_ip)
            && slot.generation == slot_gen
            && slot.is_active()
        {
            slot.last_seen_ms = now_ms;
            rec.last_active_unix = now_unix;
        }
    }

    fn release(&self, client_id: &str, norm_ip: &str, slot_gen: u64, conn_id: u64) {
        let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(rec) = st.clients.get_mut(client_id) else {
            return;
        };
        let (removed_kind, became_inactive, remove_slot) = if let Some(slot) =
            rec.ip_slots.get_mut(norm_ip)
            && slot.generation == slot_gen
        {
            let was_active = slot.is_active();
            let removed = slot.conns.remove(&conn_id).map(|e| e.kind);
            let now_inactive = was_active && !slot.is_active();
            (
                removed,
                now_inactive,
                !slot.is_active() && slot.evicted_until_ms == 0,
            )
        } else {
            (None, false, false)
        };
        if let Some(kind) = removed_kind {
            rec.dec_kind(kind);
        }
        if became_inactive {
            rec.active_ip_count = rec.active_ip_count.saturating_sub(1);
        }
        if remove_slot {
            rec.ip_slots.remove(norm_ip);
        }
        if !rec.in_config && rec.active_conns() == 0 {
            st.clients.remove(client_id);
        }
    }

    /// Snapshot live metrics for all configured (or still-draining) clients, sorted by client ID.
    pub fn snapshot_stats(&self) -> Vec<ClientStatsSnapshot> {
        let st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<ClientStatsSnapshot> = st
            .clients
            .values()
            .filter(|rec| rec.in_config || rec.active_conns() > 0)
            .map(|rec| {
                let mut active_ips: Vec<String> = rec
                    .ip_slots
                    .iter()
                    .filter(|(_, s)| s.is_active())
                    .map(|(ip, _)| ip.clone())
                    .collect();
                active_ips.sort();
                ClientStatsSnapshot {
                    id: rec.canonical_id.clone(),
                    active_conns: rec.active_conns(),
                    direct_conns: rec.direct_conns,
                    web_conns: rec.web_conns,
                    max_ips: rec.max_ips,
                    up_bytes: rec.up_bytes,
                    down_bytes: rec.down_bytes,
                    last_active_unix: rec.last_active_unix,
                    blocked: rec.blocked,
                    active_ips,
                }
            })
            .collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }
}

fn cancel_all(tokens: Vec<CancellationToken>) {
    for tok in tokens {
        tok.cancel();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_guard(now_ms: Arc<AtomicU64>) -> Arc<ServerClientGuard> {
        ServerClientGuard::with_clock(
            DEFAULT_EVICT_COOLDOWN,
            Arc::new(move || now_ms.load(Ordering::Relaxed)),
        )
    }

    #[test]
    fn normalize_ip_matches_go_and_c_and_rejects_garbage() {
        assert_eq!(normalize_client_ip("203.0.113.5:54321"), "203.0.113.5");
        assert_eq!(normalize_client_ip("::ffff:198.51.100.7"), "198.51.100.7");
        assert_eq!(
            normalize_client_ip("[2001:db8:1234:5678::abcd]:443"),
            "2001:db8:1234:5678::"
        );
        assert_eq!(normalize_client_ip("::1"), "::1");
        assert_eq!(normalize_client_ip("[fe80::1234]:8443"), "fe80::1234");
        assert_eq!(normalize_client_ip(""), "unknown");
        assert_eq!(normalize_client_ip("not-an-ip-spoof-string"), "unknown");
    }

    #[test]
    fn last_ip_wins_cooldown_aba_and_sync_downgrade() {
        let clock = Arc::new(AtomicU64::new(500_000));
        let guard = test_guard(Arc::clone(&clock));
        guard.sync_clients(&[ClientSpec {
            id: "11111111-1111-1111-1111-111111111111".to_string(),
            max_ips: 2,
        }]);

        let l1a = guard
            .acquire(
                "11111111-1111-1111-1111-111111111111",
                "1.1.1.1:1001",
                ConnKind::Direct,
            )
            .expect("first IP allowed");
        clock.fetch_add(100, Ordering::Relaxed);
        let l1b = guard
            .acquire(
                "11111111-1111-1111-1111-111111111111",
                "1.1.1.1:1002",
                ConnKind::Web,
            )
            .expect("second conn same IP allowed");
        clock.fetch_add(100, Ordering::Relaxed);
        let l2 = guard
            .acquire(
                "11111111-1111-1111-1111-111111111111",
                "2.2.2.2",
                ConnKind::Direct,
            )
            .expect("second IP allowed");

        clock.fetch_add(100, Ordering::Relaxed);
        l1a.touch();

        clock.fetch_add(100, Ordering::Relaxed);
        let l3 = guard
            .acquire(
                "11111111-1111-1111-1111-111111111111",
                "3.3.3.3",
                ConnKind::Direct,
            )
            .expect("third IP allowed via Last-IP-Wins");
        assert!(l2.cancel_token().is_cancelled());
        assert!(!l1a.cancel_token().is_cancelled());
        assert!(!l3.cancel_token().is_cancelled());

        drop(l2);
        let snaps = guard.snapshot_stats();
        assert_eq!(snaps.len(), 1);
        assert_eq!(snaps[0].active_conns, 3);
        assert_eq!(snaps[0].direct_conns, 2);
        assert_eq!(snaps[0].web_conns, 1);
        assert_eq!(snaps[0].active_ips, vec!["1.1.1.1", "3.3.3.3"]);

        clock.fetch_add(5_000, Ordering::Relaxed);
        assert_eq!(
            guard
                .acquire(
                    "11111111-1111-1111-1111-111111111111",
                    "2.2.2.2",
                    ConnKind::Direct
                )
                .unwrap_err(),
            AcquireError::CooldownActive
        );

        clock.fetch_add(15_010, Ordering::Relaxed);
        let l2_new = guard
            .acquire(
                "11111111-1111-1111-1111-111111111111",
                "2.2.2.2",
                ConnKind::Direct,
            )
            .expect("IP2 allowed after cooldown");
        assert!(l1a.cancel_token().is_cancelled());
        assert!(l1b.cancel_token().is_cancelled());
        drop(l1a);
        drop(l1b);

        l2_new.add_traffic(1234, 5678);
        guard.sync_clients(&[ClientSpec {
            id: "11111111-1111-1111-1111-111111111111".to_string(),
            max_ips: 1,
        }]);
        assert!(l3.cancel_token().is_cancelled());
        assert!(!l2_new.cancel_token().is_cancelled());
        assert_eq!(
            guard
                .acquire(
                    "11111111-1111-1111-1111-111111111111",
                    "3.3.3.3",
                    ConnKind::Direct
                )
                .unwrap_err(),
            AcquireError::CooldownActive
        );
        drop(l3);

        let snap = &guard.snapshot_stats()[0];
        assert_eq!(snap.up_bytes, 1234);
        assert_eq!(snap.down_bytes, 5678);
        assert_eq!(snap.active_conns, 1);
        assert_eq!(snap.max_ips, 1);

        guard.sync_clients(&[]);
        assert!(l2_new.cancel_token().is_cancelled());
        drop(l2_new);
        assert!(guard.snapshot_stats().is_empty());
    }

    #[test]
    fn blocking_persists_across_sync_clients_and_kick_kind_is_selective() {
        let clock = Arc::new(AtomicU64::new(100_000));
        let guard = test_guard(Arc::clone(&clock));

        // set_blocked_clients BEFORE sync_clients must not be lost!
        guard.set_blocked_clients(["alice"]);
        guard.sync_clients(&[
            ClientSpec {
                id: "Alice".to_string(),
                max_ips: 0,
            },
            ClientSpec {
                id: "Bob".to_string(),
                max_ips: 0,
            },
        ]);

        assert_eq!(
            guard
                .acquire("alice", "10.0.0.5", ConnKind::Direct)
                .unwrap_err(),
            AcquireError::Blocked
        );

        guard.set_blocked_clients(Vec::<String>::new());
        let l_direct = guard
            .acquire("bob", "10.0.0.6", ConnKind::Direct)
            .expect("bob direct");
        let l_web = guard
            .acquire("bob", "10.0.0.6", ConnKind::Web)
            .expect("bob web");

        guard.kick_client_kind("bob", ConnKind::Web);
        assert!(l_web.cancel_token().is_cancelled());
        assert!(!l_direct.cancel_token().is_cancelled());
        drop(l_web);
        drop(l_direct);
    }

    #[test]
    fn observe_or_roam_and_is_admissible_semantics() {
        let clock = Arc::new(AtomicU64::new(200_000));
        let guard = test_guard(Arc::clone(&clock));
        guard.sync_clients(&[ClientSpec {
            id: "roamer".to_string(),
            max_ips: 1,
        }]);

        assert!(guard.is_admissible("roamer", "198.51.100.1").is_ok());

        // Acquire initial lease on IP A.
        let mut lease_a = guard
            .acquire("roamer", "198.51.100.1", ConnKind::Web)
            .expect("lease A");
        // Same-IP observe is a no-op and does not cancel.
        assert!(guard.observe_or_roam(&mut lease_a, "198.51.100.1").is_ok());
        assert!(!lease_a.cancel_token().is_cancelled());

        // Roam lease A to IP B (max_ips=1) -> must NOT self-cancel!
        clock.store(201_000, Ordering::SeqCst);
        assert!(guard.observe_or_roam(&mut lease_a, "198.51.100.2").is_ok());
        assert_eq!(lease_a.norm_ip(), "198.51.100.2");
        assert!(!lease_a.cancel_token().is_cancelled());

        // Another lease acquires IP C (evicting IP B -> lease_a gets cancelled & IP B enters cooldown).
        clock.store(202_000, Ordering::SeqCst);
        let mut lease_c = guard
            .acquire("roamer", "198.51.100.3", ConnKind::Web)
            .expect("lease C");
        assert!(lease_a.cancel_token().is_cancelled());
        assert_eq!(
            guard.is_admissible("roamer", "198.51.100.2").unwrap_err(),
            AcquireError::CooldownActive
        );
        // Roaming lease_c back onto evicted IP B during cooldown must fail!
        assert_eq!(
            guard
                .observe_or_roam(&mut lease_c, "198.51.100.2")
                .unwrap_err(),
            AcquireError::CooldownActive
        );
        // After blocking, is_admissible fails with Blocked.
        guard.set_client_blocked("roamer", true);
        assert_eq!(
            guard.is_admissible("roamer", "198.51.100.4").unwrap_err(),
            AcquireError::Blocked
        );
        drop(lease_a);
        drop(lease_c);
    }

    #[test]
    fn guard_hashmap_evict_down_to_cap_and_cooldown_expiry() {
        let clock = Arc::new(AtomicU64::new(10_000));
        let clk_ref = Arc::clone(&clock);
        let guard = ServerClientGuard::with_clock(
            Duration::from_secs(30),
            Arc::new(move || clk_ref.load(Ordering::Relaxed)),
        );
        guard.sync_clients(&[ClientSpec {
            id: "mass".to_string(),
            max_ips: 64,
        }]);

        // Acquire 64 distinct IPs at monotonically increasing timestamps.
        let mut leases = Vec::new();
        for i in 0..64u8 {
            clock.fetch_add(10, Ordering::Relaxed);
            let ip = format!("198.51.100.{}", i + 1);
            leases.push(guard.acquire("mass", &ip, ConnKind::Direct).expect("admit"));
        }
        assert_eq!(guard.snapshot_stats()[0].active_ips.len(), 64);

        // Shrink max_ips from 64 down to 8: oldest 56 IPs (1..=56) must be evicted in one O(N) pass,
        // newest 8 IPs (57..=64) must remain active.
        guard.sync_clients(&[ClientSpec {
            id: "mass".to_string(),
            max_ips: 8,
        }]);
        for (idx, l) in leases.iter().enumerate() {
            if idx < 56 {
                assert!(
                    l.cancel_token().is_cancelled(),
                    "oldest IP index {idx} must be cancelled"
                );
            } else {
                assert!(
                    !l.cancel_token().is_cancelled(),
                    "newest IP index {idx} must stay active"
                );
            }
        }
        assert_eq!(guard.snapshot_stats()[0].active_ips.len(), 8);

        // Evicted IP 1 must be under cooldown before 30s and admissible once cooldown elapses.
        assert_eq!(
            guard
                .acquire("mass", "198.51.100.1", ConnKind::Direct)
                .unwrap_err(),
            AcquireError::CooldownActive
        );
        clock.fetch_add(31_000, Ordering::Relaxed);
        let reclaimed = guard
            .acquire("mass", "198.51.100.1", ConnKind::Direct)
            .expect("admissible after cooldown");
        assert_eq!(guard.snapshot_stats()[0].active_ips.len(), 8);
        assert!(leases[56].cancel_token().is_cancelled());
        drop(reclaimed);
        drop(leases);
        assert_eq!(guard.snapshot_stats()[0].active_conns, 0);
        assert!(guard.snapshot_stats()[0].active_ips.is_empty());
    }
}
