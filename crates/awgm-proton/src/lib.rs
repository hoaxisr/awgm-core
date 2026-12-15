//! Pure-Rust ProtonVPN native provider crate for `awgm-core`.
//!
//! Zero C/C++ build dependencies (100% pure Rust across Keenetic `mips`/`mipsel`/`aarch64`).
//! All API requests and LocalAgent (`10.2.0.1:65432`) sessions run over arbitrary
//! `awgm_proto::OutboundRef` transports (`direct`, `masque`, `wireguard`, `vless`, etc.).

pub mod api;
pub mod bcrypt;
pub mod http_client;
pub mod keys;
pub mod local_agent;
pub mod srp;

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use tokio::sync::RwLock;

pub use api::{
    DEFAULT_PROTON_API_BASE_URL, DEFAULT_PROTON_LOCAL_IPV4, DEFAULT_PROTON_WG_PORT,
    HumanVerificationChallenge, HumanVerificationHeaders, ProtonApiClient,
    ProtonCertificateResponse, ProtonError, ProtonServerFilter, ProtonServerNode, ProtonSession,
    ProtonTunnelBundle, is_better_server_node,
};
pub use keys::ProtonKeyPair;
pub use local_agent::{
    LOCAL_AGENT_IP, LOCAL_AGENT_PORT, LocalAgentClient, LocalAgentFeatures, LocalAgentStatus,
    PROTON_VPN_CA_PEM, validate_local_agent_sni,
};

const MAX_STORED_TUNNELS: usize = 64;

/// Redacted summary of a stored Proton tunnel (no private keys or auth tokens).
#[derive(Debug, Clone, Serialize)]
pub struct ProtonTunnelSummary {
    pub tunnel_id: String,
    pub server_name: String,
    pub server_domain: String,
    pub exit_country: String,
    pub entry_ip: String,
    pub port: u16,
    pub wg_public_key: String,
    pub serial_number: String,
    pub refresh_time: u64,
    pub expiration_time: u64,
    pub created_at: u64,
}

/// Redacted snapshot of `ProtonManager` state safe for HTTP API exposure.
#[derive(Debug, Clone, Serialize)]
pub struct ProtonStatusSnapshot {
    pub authenticated: bool,
    pub is_guest: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uid: Option<String>,
    pub two_factor_required: bool,
    pub cached_servers_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cached_servers_fetched_at: Option<u64>,
    pub tunnels: Vec<ProtonTunnelSummary>,
}

#[derive(Clone)]
pub struct StoredProtonTunnel {
    pub tunnel_id: String,
    pub bundle: ProtonTunnelBundle,
    pub created_at: u64,
}

impl StoredProtonTunnel {
    pub fn summary(&self) -> ProtonTunnelSummary {
        ProtonTunnelSummary {
            tunnel_id: self.tunnel_id.clone(),
            server_name: self.bundle.server.name.clone(),
            server_domain: self.bundle.server.domain.clone(),
            exit_country: self.bundle.server.exit_country.clone(),
            entry_ip: self.bundle.server.entry_ip.clone(),
            port: self.bundle.server.port,
            wg_public_key: self.bundle.keypair.wg_public_key_b64(),
            serial_number: self.bundle.certificate.serial_number.clone(),
            refresh_time: self.bundle.certificate.refresh_time,
            expiration_time: self.bundle.certificate.expiration_time,
            created_at: self.created_at,
        }
    }
}

#[derive(Default)]
struct ProtonState {
    generation: u64,
    session: Option<ProtonSession>,
    cached_servers: Vec<ProtonServerNode>,
    cached_servers_fetched_at: Option<u64>,
    tunnels: HashMap<String, StoredProtonTunnel>,
}

/// Thread-safe in-memory ProtonVPN session, server catalog, and per-tunnel credential store.
#[derive(Default)]
pub struct ProtonManager {
    state: RwLock<ProtonState>,
}

impl ProtonManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the current session generation counter (incremented on logout or account switch).
    pub async fn generation(&self) -> u64 {
        self.state.read().await.generation
    }

    pub async fn status(&self) -> ProtonStatusSnapshot {
        let st = self.state.read().await;
        let mut tunnels: Vec<ProtonTunnelSummary> = st
            .tunnels
            .values()
            .map(StoredProtonTunnel::summary)
            .collect();
        tunnels.sort_by(|a, b| a.tunnel_id.cmp(&b.tunnel_id));
        match st.session.as_ref() {
            Some(sess) => ProtonStatusSnapshot {
                authenticated: !sess.two_factor_required,
                is_guest: sess.is_guest,
                uid: Some(sess.uid.clone()),
                two_factor_required: sess.two_factor_required,
                cached_servers_count: st.cached_servers.len(),
                cached_servers_fetched_at: st.cached_servers_fetched_at,
                tunnels,
            },
            None => ProtonStatusSnapshot {
                authenticated: false,
                is_guest: false,
                uid: None,
                two_factor_required: false,
                cached_servers_count: st.cached_servers.len(),
                cached_servers_fetched_at: st.cached_servers_fetched_at,
                tunnels,
            },
        }
    }

    pub async fn set_session(&self, session: ProtonSession) {
        let mut st = self.state.write().await;
        Self::apply_session(&mut st, session);
    }

    /// Installs a new login/guest session only if `generation` still equals `expected_gen`
    /// (preventing a concurrent `clear_all()` / logout or newer login from being clobbered).
    pub async fn set_session_if_gen(&self, expected_gen: u64, session: ProtonSession) -> bool {
        let mut st = self.state.write().await;
        if st.generation != expected_gen {
            return false;
        }
        Self::apply_session(&mut st, session);
        true
    }

    /// Updates an existing session (e.g. after 2FA completion) only if `generation`
    /// matches and the active UID is unchanged, bumping `generation` so concurrent stale
    /// logins or duplicate 2FA calls cannot overwrite the verified session.
    pub async fn update_session_if_gen(&self, expected_gen: u64, updated: ProtonSession) -> bool {
        let mut st = self.state.write().await;
        if st.generation != expected_gen {
            return false;
        }
        if st.session.as_ref().is_none_or(|cur| cur.uid != updated.uid) {
            return false;
        }
        st.generation = st.generation.wrapping_add(1);
        st.session = Some(updated);
        true
    }

    fn apply_session(st: &mut ProtonState, session: ProtonSession) {
        let uid_changed = st
            .session
            .as_ref()
            .is_none_or(|prev| prev.uid != session.uid);
        st.generation = st.generation.wrapping_add(1);
        if uid_changed {
            let _ = std::mem::take(&mut st.cached_servers);
            st.cached_servers_fetched_at = None;
            let _ = std::mem::take(&mut st.tunnels);
        }
        st.session = Some(session);
    }

    pub async fn session(&self) -> Option<ProtonSession> {
        self.state.read().await.session.clone()
    }

    pub async fn session_with_generation(&self) -> Option<(u64, ProtonSession)> {
        let st = self.state.read().await;
        st.session.clone().map(|s| (st.generation, s))
    }

    /// Clears the active session, cached server list, and stored per-tunnel keys (zeroized on drop).
    pub async fn clear_all(&self) {
        let mut st = self.state.write().await;
        st.generation = st.generation.wrapping_add(1);
        st.session = None;
        let _ = std::mem::take(&mut st.cached_servers);
        st.cached_servers_fetched_at = None;
        let _ = std::mem::take(&mut st.tunnels);
    }

    pub async fn set_cached_servers(&self, servers: Vec<ProtonServerNode>) {
        let mut st = self.state.write().await;
        st.cached_servers = servers;
        st.cached_servers_fetched_at = Some(now_unix_secs());
    }

    pub async fn set_cached_servers_if_gen(
        &self,
        expected_gen: u64,
        servers: Vec<ProtonServerNode>,
    ) -> bool {
        let mut st = self.state.write().await;
        if st.generation != expected_gen || st.session.is_none() {
            return false;
        }
        st.cached_servers = servers;
        st.cached_servers_fetched_at = Some(now_unix_secs());
        true
    }

    pub async fn cached_servers(&self) -> Vec<ProtonServerNode> {
        self.state.read().await.cached_servers.clone()
    }

    pub async fn store_tunnel(
        &self,
        tunnel_id: String,
        bundle: ProtonTunnelBundle,
    ) -> StoredProtonTunnel {
        let mut st = self.state.write().await;
        Self::insert_tunnel(&mut st, tunnel_id, bundle)
    }

    pub async fn store_tunnel_if_gen(
        &self,
        expected_gen: u64,
        tunnel_id: String,
        bundle: ProtonTunnelBundle,
    ) -> Option<StoredProtonTunnel> {
        let mut st = self.state.write().await;
        if st.generation != expected_gen || st.session.is_none() {
            return None;
        }
        Some(Self::insert_tunnel(&mut st, tunnel_id, bundle))
    }

    fn insert_tunnel(
        st: &mut ProtonState,
        tunnel_id: String,
        bundle: ProtonTunnelBundle,
    ) -> StoredProtonTunnel {
        if !st.tunnels.contains_key(&tunnel_id) && st.tunnels.len() >= MAX_STORED_TUNNELS {
            // Evict oldest stored tunnel to enforce bounded memory on Keenetic routers.
            if let Some(oldest_key) = st
                .tunnels
                .values()
                .min_by_key(|t| t.created_at)
                .map(|t| t.tunnel_id.clone())
            {
                st.tunnels.remove(&oldest_key);
            }
        }
        let stored = StoredProtonTunnel {
            tunnel_id: tunnel_id.clone(),
            bundle,
            created_at: now_unix_secs(),
        };
        st.tunnels.insert(tunnel_id, stored.clone());
        stored
    }

    pub async fn get_tunnel(&self, tunnel_id: &str) -> Option<StoredProtonTunnel> {
        self.state.read().await.tunnels.get(tunnel_id).cloned()
    }

    pub async fn remove_tunnel(&self, tunnel_id: &str) -> bool {
        self.state.write().await.tunnels.remove(tunnel_id).is_some()
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn set_session_clears_cache_and_tunnels_when_switching_uid() {
        let mgr = ProtonManager::new();
        let node = ProtonServerNode {
            logical_id: "l1".into(),
            server_id: "s1".into(),
            name: "NL-FREE#1".into(),
            entry_country: "NL".into(),
            exit_country: "NL".into(),
            city: None,
            domain: "node-nl-01.protonvpn.net".into(),
            entry_ip: "185.159.157.10".into(),
            exit_ip: None,
            port: 51820,
            x25519_public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            label: None,
            tier: 0,
            load: 20,
            score: 1.0,
            features: 0,
            status: 1,
        };
        let sess1 = ProtonSession::new_for_test("uid-guest", true);
        mgr.set_session(sess1).await;
        mgr.set_cached_servers(vec![node.clone()]).await;
        mgr.store_tunnel(
            "t1".into(),
            ProtonTunnelBundle {
                keypair: ProtonKeyPair::from_ed25519_seed([1u8; 32]),
                certificate: ProtonCertificateResponse {
                    serial_number: "1".into(),
                    certificate_pem: PROTON_VPN_CA_PEM.into(),
                    refresh_time: 100,
                    expiration_time: 200,
                    mode: "session".into(),
                },
                server: node,
                local_ipv4: DEFAULT_PROTON_LOCAL_IPV4.into(),
            },
        )
        .await;

        // Refreshing the SAME uid must preserve cached servers and tunnels.
        mgr.set_session(ProtonSession::new_for_test("uid-guest", true))
            .await;
        assert_eq!(mgr.cached_servers().await.len(), 1);
        assert!(mgr.get_tunnel("t1").await.is_some());

        // Switching to a DIFFERENT uid must purge stale cache and tunnels.
        mgr.set_session(ProtonSession::new_for_test("uid-paid", false))
            .await;
        assert!(mgr.cached_servers().await.is_empty());
        assert!(mgr.get_tunnel("t1").await.is_none());
    }

    #[tokio::test]
    async fn generation_guards_reject_stale_writes_after_logout() {
        let mgr = ProtonManager::new();
        let start_gen = mgr.generation().await;
        assert!(
            mgr.set_session_if_gen(start_gen, ProtonSession::new_for_test("uid-1", false))
                .await
        );
        let (active_gen, sess) = mgr.session_with_generation().await.unwrap();

        // Logout invalidates the active generation.
        mgr.clear_all().await;
        assert!(!mgr.update_session_if_gen(active_gen, sess).await);
        assert!(!mgr.set_cached_servers_if_gen(active_gen, Vec::new()).await);
        assert!(
            !mgr.set_session_if_gen(start_gen, ProtonSession::new_for_test("uid-stale", true))
                .await
        );
        assert!(mgr.session().await.is_none());
    }

    #[tokio::test]
    async fn generation_bumps_on_same_uid_login_and_2fa_preventing_stale_clobber() {
        let mgr = ProtonManager::new();
        let initial_gen = mgr.generation().await;

        // Login #1 for uid-A starts at `initial_gen` while Login #2 for uid-A completes first.
        let mut pending_2fa = ProtonSession::new_for_test("uid-A", false);
        pending_2fa.two_factor_required = true;
        assert!(
            mgr.set_session_if_gen(initial_gen, pending_2fa.clone())
                .await
        );
        let gen_after_login2 = mgr.generation().await;
        assert_ne!(gen_after_login2, initial_gen);

        // Concurrent slow login started at `gen_after_login2`, then 2FA completes first.
        let mut verified = ProtonSession::new_for_test("uid-A", false);
        verified.two_factor_required = false;
        assert!(
            mgr.update_session_if_gen(gen_after_login2, verified.clone())
                .await
        );
        let gen_after_2fa = mgr.generation().await;
        assert_ne!(gen_after_2fa, gen_after_login2);

        // Stale slow same-UID login (or duplicate 2FA) using `gen_after_login2` MUST be rejected
        // rather than clobbering the verified session back to `two_factor_required = true`.
        assert!(!mgr.set_session_if_gen(gen_after_login2, pending_2fa).await);
        assert!(!mgr.update_session_if_gen(gen_after_login2, verified).await);
        let active = mgr.session().await.unwrap();
        assert_eq!(active.uid, "uid-A");
        assert!(!active.two_factor_required);

        // Same-UID fresh login at current generation still succeeds, bumps generation, and keeps cache.
        mgr.set_cached_servers(vec![]).await;
        assert!(
            mgr.set_session_if_gen(gen_after_2fa, ProtonSession::new_for_test("uid-A", false))
                .await
        );
        assert_ne!(mgr.generation().await, gen_after_2fa);
    }
}
