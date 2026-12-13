//! HTTP API controller for `/v1/proton/*` backed by `awgm-proton`.
//!
//! All API routes are authenticated by `clash.rs` (`verify_api_secret`), enforce bounded
//! request bodies with `ZeroizingBuf`, hardcode the official `https://vpn-api.proton.me`
//! origin (preventing SSRF), never leak session tokens in status snapshots, and surface
//! Proton Human Verification (`Code == 9001`) cleanly for manual user completion.

use std::collections::HashMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::{Zeroize, Zeroizing};

use awgm_outbound::OutboundRegistry;
use awgm_proto::OutboundRef;
use awgm_proto::config::EndpointConfig;
use awgm_proton::{
    HumanVerificationHeaders, LocalAgentClient, LocalAgentFeatures, ProtonApiClient,
    ProtonCertificateResponse, ProtonError, ProtonManager, ProtonServerFilter, ProtonServerNode,
    ProtonTunnelSummary, is_better_server_node, validate_local_agent_sni,
};

const DEFAULT_API_TIMEOUT_MS: u64 = 15_000;
const MIN_API_TIMEOUT_MS: u64 = 1_000;
const MAX_API_TIMEOUT_MS: u64 = 60_000;

/// HTTP status + serialized JSON payload returned to `clash.rs` (zeroized on drop so private keys
/// returned when `include_private_key: true` are wiped from heap memory immediately after sending).
pub(crate) struct ProtonApiReply {
    pub status: u16,
    pub reason: &'static str,
    pub body: Zeroizing<String>,
}

impl ProtonApiReply {
    fn json(status: u16, reason: &'static str, val: &Value) -> Self {
        Self {
            status,
            reason,
            body: Zeroizing::new(serde_json::to_string(val).unwrap_or_else(|_| "{}".to_string())),
        }
    }

    fn err(status: u16, reason: &'static str, message: impl Into<String>) -> Self {
        Self::json(status, reason, &json!({ "message": message.into() }))
    }

    fn from_proton_err(err: ProtonError) -> Self {
        match err {
            ProtonError::HumanVerification(ch) => Self::json(
                428,
                "Precondition Required",
                &json!({
                    "message": "Proton Human Verification required",
                    "human_verification": ch,
                }),
            ),
            ProtonError::SessionExpired => Self::err(401, "Unauthorized", "Proton session expired"),
            ProtonError::Api {
                http_status,
                code,
                message,
            } => Self::json(
                if (400..500).contains(&http_status) {
                    400
                } else {
                    502
                },
                if (400..500).contains(&http_status) {
                    "Bad Request"
                } else {
                    "Bad Gateway"
                },
                &json!({
                    "message": message,
                    "proton_code": code,
                    "upstream_status": http_status,
                }),
            ),
            ProtonError::InvalidResponse(msg) => Self::err(502, "Bad Gateway", msg),
            ProtonError::Transport(e) => Self::err(502, "Bad Gateway", format!("{e:#}")),
        }
    }
}

#[derive(Default, Deserialize)]
struct GuestReq {
    #[serde(default)]
    detour: Option<String>,
    #[serde(default)]
    timeout_ms: Option<u64>,
    #[serde(default)]
    human_verification: Option<HumanVerificationHeaders>,
}

#[derive(Deserialize)]
struct LoginReq {
    username: String,
    password: String,
    #[serde(default)]
    detour: Option<String>,
    #[serde(default)]
    timeout_ms: Option<u64>,
    #[serde(default)]
    human_verification: Option<HumanVerificationHeaders>,
}

impl Drop for LoginReq {
    fn drop(&mut self) {
        self.password.zeroize();
        self.username.zeroize();
    }
}

#[derive(Deserialize)]
struct TwoFactorReq {
    code: String,
    #[serde(default)]
    detour: Option<String>,
    #[serde(default)]
    timeout_ms: Option<u64>,
}

impl Drop for TwoFactorReq {
    fn drop(&mut self) {
        self.code.zeroize();
    }
}

#[derive(Default, Deserialize)]
struct CertificateReq {
    #[serde(default)]
    tunnel_id: Option<String>,
    #[serde(default)]
    server_name: Option<String>,
    #[serde(default)]
    country: Option<String>,
    #[serde(default)]
    max_tier: Option<u8>,
    #[serde(default)]
    device_name: Option<String>,
    #[serde(default)]
    detour: Option<String>,
    #[serde(default)]
    wg_detour: Option<String>,
    #[serde(default)]
    mtu: Option<u32>,
    #[serde(default)]
    include_private_key: bool,
    #[serde(default)]
    features: Option<Value>,
    #[serde(default)]
    timeout_ms: Option<u64>,
}

#[derive(Deserialize)]
struct LocalAgentReq {
    outbound: String,
    tunnel_id: String,
    #[serde(default)]
    server_sni: Option<String>,
    #[serde(default)]
    features: Option<LocalAgentFeatures>,
    #[serde(default)]
    timeout_ms: Option<u64>,
}

/// Thin controller wrapping `ProtonManager` inside `ClashApiState`.
#[derive(Default)]
pub struct ProtonController {
    manager: ProtonManager,
}

impl ProtonController {
    pub fn new() -> Self {
        Self {
            manager: ProtonManager::new(),
        }
    }

    pub async fn status_json(&self) -> Value {
        serde_json::to_value(self.manager.status().await).unwrap_or_else(|_| json!({}))
    }

    pub(crate) async fn handle_status(&self) -> ProtonApiReply {
        let snap = self.manager.status().await;
        match serde_json::to_string(&snap) {
            Ok(body) => ProtonApiReply {
                status: 200,
                reason: "OK",
                body: Zeroizing::new(body),
            },
            Err(e) => ProtonApiReply::err(500, "Internal Server Error", e.to_string()),
        }
    }

    pub(crate) async fn handle_logout(&self) -> ProtonApiReply {
        self.manager.clear_all().await;
        ProtonApiReply::json(200, "OK", &json!({ "ok": true }))
    }

    pub(crate) async fn handle_guest(
        &self,
        body: Zeroizing<Vec<u8>>,
        outbounds: &OutboundRegistry,
    ) -> ProtonApiReply {
        let req: GuestReq = if body.iter().all(u8::is_ascii_whitespace) {
            GuestReq::default()
        } else {
            match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => return ProtonApiReply::err(400, "Bad Request", e.to_string()),
            }
        };
        drop(body);
        let outbound = match resolve_detour_outbound(outbounds, req.detour.as_deref()) {
            Ok(ob) => ob,
            Err(reply) => return reply,
        };
        let start_gen = self.manager.generation().await;
        let timeout = clamp_timeout(req.timeout_ms);
        let client = match ProtonApiClient::new(outbound, None, timeout) {
            Ok(c) => c,
            Err(e) => return ProtonApiReply::from_proton_err(e),
        };
        match client
            .create_guest_session(req.human_verification.as_ref())
            .await
        {
            Ok(sess) => {
                if !self.manager.set_session_if_gen(start_gen, sess).await {
                    return ProtonApiReply::err(
                        409,
                        "Conflict",
                        "Proton session changed or logged out during guest setup",
                    );
                }
                self.handle_status().await
            }
            Err(e) => ProtonApiReply::from_proton_err(e),
        }
    }

    pub(crate) async fn handle_login(
        &self,
        body: Zeroizing<Vec<u8>>,
        outbounds: &OutboundRegistry,
    ) -> ProtonApiReply {
        let req: LoginReq = match serde_json::from_slice(&body) {
            Ok(r) => r,
            Err(e) => return ProtonApiReply::err(400, "Bad Request", e.to_string()),
        };
        drop(body);
        if req.username.trim().is_empty() || req.password.is_empty() {
            return ProtonApiReply::err(400, "Bad Request", "username and password are required");
        }
        let outbound = match resolve_detour_outbound(outbounds, req.detour.as_deref()) {
            Ok(ob) => ob,
            Err(reply) => return reply,
        };
        let start_gen = self.manager.generation().await;
        let timeout = clamp_timeout(req.timeout_ms);
        let client = match ProtonApiClient::new(outbound, None, timeout) {
            Ok(c) => c,
            Err(e) => return ProtonApiReply::from_proton_err(e),
        };
        let res = client
            .login_srp(
                &req.username,
                req.password.as_bytes(),
                req.human_verification.as_ref(),
            )
            .await;
        drop(req);
        match res {
            Ok(sess) => {
                if !self.manager.set_session_if_gen(start_gen, sess).await {
                    return ProtonApiReply::err(
                        409,
                        "Conflict",
                        "Proton session changed or logged out during login",
                    );
                }
                self.handle_status().await
            }
            Err(e) => ProtonApiReply::from_proton_err(e),
        }
    }

    pub(crate) async fn handle_2fa(
        &self,
        body: Zeroizing<Vec<u8>>,
        outbounds: &OutboundRegistry,
    ) -> ProtonApiReply {
        let req: TwoFactorReq = match serde_json::from_slice(&body) {
            Ok(r) => r,
            Err(e) => return ProtonApiReply::err(400, "Bad Request", e.to_string()),
        };
        drop(body);
        if req.code.trim().is_empty() {
            return ProtonApiReply::err(400, "Bad Request", "2FA code is required");
        }
        let Some((sess_gen, sess)) = self.manager.session_with_generation().await else {
            return ProtonApiReply::err(401, "Unauthorized", "no active Proton session");
        };
        let outbound = match resolve_detour_outbound(outbounds, req.detour.as_deref()) {
            Ok(ob) => ob,
            Err(reply) => return reply,
        };
        let timeout = clamp_timeout(req.timeout_ms);
        let client = match ProtonApiClient::new(outbound, None, timeout) {
            Ok(c) => c,
            Err(e) => return ProtonApiReply::from_proton_err(e),
        };
        let res = client.submit_2fa(&sess, &req.code).await;
        drop(req);
        match res {
            Ok(updated) => {
                if !self.manager.update_session_if_gen(sess_gen, updated).await {
                    return ProtonApiReply::err(
                        409,
                        "Conflict",
                        "Proton session changed or logged out during 2FA verification",
                    );
                }
                self.handle_status().await
            }
            Err(e) => ProtonApiReply::from_proton_err(e),
        }
    }

    pub(crate) async fn handle_servers(
        &self,
        query: &HashMap<String, String>,
        outbounds: &OutboundRegistry,
    ) -> ProtonApiReply {
        let Some((sess_gen, sess)) = self.manager.session_with_generation().await else {
            return ProtonApiReply::err(401, "Unauthorized", "no active Proton session");
        };
        if sess.two_factor_required {
            return ProtonApiReply::err(
                401,
                "Unauthorized",
                "Proton 2FA verification required before fetching servers",
            );
        }

        let max_tier = match parse_optional_query_u8(query, "max_tier") {
            Ok(v) => v,
            Err(reply) => return reply,
        };
        let max_load = match parse_optional_query_u8(query, "max_load") {
            Ok(v) => v,
            Err(reply) => return reply,
        };
        let timeout_ms = match parse_optional_query_u64(query, "timeout_ms") {
            Ok(v) => v,
            Err(reply) => return reply,
        };

        let refresh = query
            .get("refresh")
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
        let filter = ProtonServerFilter {
            country: query
                .get("country")
                .cloned()
                .filter(|s| !s.trim().is_empty()),
            max_tier,
            max_load,
            online_only: query
                .get("online_only")
                .map(|v| !(v == "0" || v.eq_ignore_ascii_case("false")))
                .unwrap_or(true),
        };

        let mut all_nodes = if refresh {
            Vec::new()
        } else {
            self.manager.cached_servers().await
        };

        if all_nodes.is_empty() {
            let outbound =
                match resolve_detour_outbound(outbounds, query.get("detour").map(String::as_str)) {
                    Ok(ob) => ob,
                    Err(reply) => return reply,
                };
            let timeout = clamp_timeout(timeout_ms);
            let client = match ProtonApiClient::new(outbound, None, timeout) {
                Ok(c) => c,
                Err(e) => return ProtonApiReply::from_proton_err(e),
            };
            let fetch_all = ProtonServerFilter {
                country: None,
                max_tier: None,
                max_load: None,
                online_only: false,
            };
            match client.fetch_logicals(&sess, &fetch_all).await {
                Ok(nodes) => {
                    if !self
                        .manager
                        .set_cached_servers_if_gen(sess_gen, nodes.clone())
                        .await
                    {
                        return ProtonApiReply::err(
                            409,
                            "Conflict",
                            "Proton session changed or logged out while fetching servers",
                        );
                    }
                    all_nodes = nodes;
                }
                Err(e) => return ProtonApiReply::from_proton_err(e),
            }
        }

        let filtered = filter_cached_nodes(&all_nodes, &filter);
        ProtonApiReply::json(
            200,
            "OK",
            &json!({
                "count": filtered.len(),
                "servers": filtered,
            }),
        )
    }

    pub(crate) async fn handle_certificate(
        &self,
        body: Zeroizing<Vec<u8>>,
        outbounds: &OutboundRegistry,
    ) -> ProtonApiReply {
        let req: CertificateReq = if body.iter().all(u8::is_ascii_whitespace) {
            CertificateReq::default()
        } else {
            match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => return ProtonApiReply::err(400, "Bad Request", e.to_string()),
            }
        };
        drop(body);
        let Some((sess_gen, sess)) = self.manager.session_with_generation().await else {
            return ProtonApiReply::err(401, "Unauthorized", "no active Proton session");
        };
        if sess.two_factor_required {
            return ProtonApiReply::err(
                401,
                "Unauthorized",
                "Proton 2FA verification required before issuing certificates",
            );
        }

        let outbound = match resolve_detour_outbound(outbounds, req.detour.as_deref()) {
            Ok(ob) => ob,
            Err(reply) => return reply,
        };
        let timeout = clamp_timeout(req.timeout_ms);
        let client = match ProtonApiClient::new(outbound, None, timeout) {
            Ok(c) => c,
            Err(e) => return ProtonApiReply::from_proton_err(e),
        };

        let mut servers = self.manager.cached_servers().await;
        if servers.is_empty() {
            let fetch_all = ProtonServerFilter {
                country: None,
                max_tier: None,
                max_load: None,
                online_only: false,
            };
            match client.fetch_logicals(&sess, &fetch_all).await {
                Ok(nodes) => {
                    if !self
                        .manager
                        .set_cached_servers_if_gen(sess_gen, nodes.clone())
                        .await
                    {
                        return ProtonApiReply::err(
                            409,
                            "Conflict",
                            "Proton session changed or logged out while fetching servers",
                        );
                    }
                    servers = nodes;
                }
                Err(e) => return ProtonApiReply::from_proton_err(e),
            }
        }

        let selected = select_server_node(&servers, &req);
        let Some(node) = selected else {
            return ProtonApiReply::err(404, "Not Found", "no matching online Proton server found");
        };

        let bundle = match client
            .provision_tunnel(&sess, &node, req.device_name.as_deref(), req.features)
            .await
        {
            Ok(b) => b,
            Err(e) => return ProtonApiReply::from_proton_err(e),
        };

        let tunnel_id = req
            .tunnel_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| {
                format!(
                    "proton-{}-{}",
                    node.exit_country.to_ascii_lowercase(),
                    bundle.certificate.serial_number
                )
            });

        let Some(stored) = self
            .manager
            .store_tunnel_if_gen(sess_gen, tunnel_id.clone(), bundle.clone())
            .await
        else {
            return ProtonApiReply::err(
                409,
                "Conflict",
                "Proton session changed or logged out during certificate provisioning",
            );
        };

        let wg_detour = req
            .wg_detour
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let mut endpoint_cfg = bundle.to_wireguard_endpoint_config(
            tunnel_id,
            wg_detour,
            req.mtu,
            req.include_private_key,
        );

        #[derive(Serialize)]
        struct CertificateReply<'a> {
            tunnel: ProtonTunnelSummary,
            certificate: &'a ProtonCertificateResponse,
            endpoint_config: &'a EndpointConfig,
        }

        let serialized = serde_json::to_string(&CertificateReply {
            tunnel: stored.summary(),
            certificate: &bundle.certificate,
            endpoint_config: &endpoint_cfg,
        });
        if let Some(ref mut pk) = endpoint_cfg.private_key {
            pk.zeroize();
        }
        match serialized {
            Ok(body) => ProtonApiReply {
                status: 200,
                reason: "OK",
                body: Zeroizing::new(body),
            },
            Err(e) => ProtonApiReply::err(500, "Internal Server Error", e.to_string()),
        }
    }

    pub(crate) async fn handle_local_agent(
        &self,
        body: Zeroizing<Vec<u8>>,
        outbounds: &OutboundRegistry,
    ) -> ProtonApiReply {
        let req: LocalAgentReq = match serde_json::from_slice(&body) {
            Ok(r) => r,
            Err(e) => return ProtonApiReply::err(400, "Bad Request", e.to_string()),
        };
        drop(body);
        let ob_tag = req.outbound.trim();
        let tun_id = req.tunnel_id.trim();
        if ob_tag.is_empty() || tun_id.is_empty() {
            return ProtonApiReply::err(400, "Bad Request", "outbound and tunnel_id are required");
        }
        let Some(outbound) = outbounds.get(ob_tag) else {
            return ProtonApiReply::err(404, "Not Found", format!("outbound '{ob_tag}' not found"));
        };
        let Some(stored) = self.manager.get_tunnel(tun_id).await else {
            return ProtonApiReply::err(
                404,
                "Not Found",
                format!("Proton tunnel '{tun_id}' not found"),
            );
        };

        let sni = req
            .server_sni
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&stored.bundle.server.domain);
        if let Err(e) = validate_local_agent_sni(sni) {
            return ProtonApiReply::err(400, "Bad Request", format!("{e:#}"));
        }

        let timeout = clamp_timeout(req.timeout_ms);
        let mut client = match LocalAgentClient::connect(
            outbound,
            sni,
            &stored.bundle.certificate.certificate_pem,
            &stored.bundle.keypair,
            timeout,
        )
        .await
        {
            Ok(c) => c,
            Err(e) => return ProtonApiReply::err(502, "Bad Gateway", format!("{e:#}")),
        };

        let res = match req.features.as_ref() {
            Some(feat) if !feat.is_empty() => client.set_features(feat, timeout).await,
            _ => client.get_status(timeout).await,
        };
        match res {
            Ok(status) => ProtonApiReply::json(200, "OK", &json!(status)),
            Err(e) => ProtonApiReply::err(502, "Bad Gateway", format!("{e:#}")),
        }
    }
}

fn parse_optional_query_u8(
    query: &HashMap<String, String>,
    key: &str,
) -> Result<Option<u8>, ProtonApiReply> {
    let Some(raw) = query.get(key).map(|s| s.trim()).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    raw.parse::<u8>().map(Some).map_err(|_| {
        ProtonApiReply::err(
            400,
            "Bad Request",
            format!("invalid '{key}' query parameter '{raw}' (expected integer 0..=255)"),
        )
    })
}

fn parse_optional_query_u64(
    query: &HashMap<String, String>,
    key: &str,
) -> Result<Option<u64>, ProtonApiReply> {
    let Some(raw) = query.get(key).map(|s| s.trim()).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    raw.parse::<u64>().map(Some).map_err(|_| {
        ProtonApiReply::err(
            400,
            "Bad Request",
            format!("invalid '{key}' query parameter '{raw}' (expected unsigned integer)"),
        )
    })
}

fn clamp_timeout(timeout_ms: Option<u64>) -> Duration {
    let ms = timeout_ms
        .unwrap_or(DEFAULT_API_TIMEOUT_MS)
        .clamp(MIN_API_TIMEOUT_MS, MAX_API_TIMEOUT_MS);
    Duration::from_millis(ms)
}

fn resolve_detour_outbound(
    outbounds: &OutboundRegistry,
    detour: Option<&str>,
) -> Result<OutboundRef, ProtonApiReply> {
    if let Some(tag) = detour.map(str::trim).filter(|s| !s.is_empty()) {
        outbounds.get(tag).ok_or_else(|| {
            ProtonApiReply::err(
                404,
                "Not Found",
                format!("detour outbound '{tag}' not found"),
            )
        })
    } else {
        Ok(outbounds.default_direct_outbound())
    }
}

fn filter_cached_nodes(
    nodes: &[ProtonServerNode],
    filter: &ProtonServerFilter,
) -> Vec<ProtonServerNode> {
    let want_cc = filter
        .country
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_uppercase());
    // Apply caller's tier/country/load filters FIRST, then deduplicate by
    // `(entry_ip, pubkey, exit_country)` so lower-load paid logicals never shadow Free-tier
    // entries and Secure Core multi-exit logicals sharing an entry host are preserved.
    let mut dedup: HashMap<(&str, &str, String), &ProtonServerNode> = HashMap::new();
    for n in nodes {
        if filter.online_only && n.status == 0 {
            continue;
        }
        if let Some(max_tier) = filter.max_tier
            && n.tier > max_tier
        {
            continue;
        }
        if let Some(max_load) = filter.max_load
            && n.load > max_load
        {
            continue;
        }
        if let Some(ref cc) = want_cc
            && !n.exit_country.eq_ignore_ascii_case(cc)
            && !n.entry_country.eq_ignore_ascii_case(cc)
        {
            continue;
        }
        let key = (
            n.entry_ip.as_str(),
            n.x25519_public_key.as_str(),
            n.exit_country.to_ascii_uppercase(),
        );
        match dedup.get(&key) {
            Some(existing) if !is_better_server_node(n, existing) => {}
            _ => {
                dedup.insert(key, n);
            }
        }
    }
    let mut out: Vec<ProtonServerNode> = dedup.into_values().cloned().collect();
    out.sort_by(|a, b| {
        a.load
            .cmp(&b.load)
            .then_with(|| a.score.total_cmp(&b.score))
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.entry_ip.cmp(&b.entry_ip))
    });
    out
}

fn select_server_node(
    servers: &[ProtonServerNode],
    req: &CertificateReq,
) -> Option<ProtonServerNode> {
    if let Some(name) = req
        .server_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return servers
            .iter()
            .find(|n| n.status > 0 && n.name.eq_ignore_ascii_case(name))
            .cloned();
    }
    let filter = ProtonServerFilter {
        country: req.country.clone(),
        max_tier: req.max_tier,
        max_load: None,
        online_only: true,
    };
    filter_cached_nodes(servers, &filter).into_iter().next()
}

#[cfg(test)]
mod tests {
    use super::*;
    use awgm_proto::Config;
    use std::sync::Arc;

    fn test_registry() -> Arc<OutboundRegistry> {
        let cfg: Config =
            serde_json::from_str(r#"{"outbounds": [{"type": "direct", "tag": "direct"}]}"#)
                .unwrap();
        OutboundRegistry::from_config(&cfg).unwrap()
    }

    #[tokio::test]
    async fn status_logout_and_error_guards() {
        let ctrl = ProtonController::new();
        let reg = test_registry();

        let st = ctrl.handle_status().await;
        assert_eq!(st.status, 200);
        let v: Value = serde_json::from_str(&st.body).unwrap();
        assert_eq!(v["authenticated"], false);
        assert!(v.get("access_token").is_none());
        assert!(v.get("refresh_token").is_none());

        // Missing session -> 401 on servers, 2fa, certificate
        let srv_rep = ctrl.handle_servers(&HashMap::new(), &reg).await;
        assert_eq!(srv_rep.status, 401);

        let twofa_rep = ctrl
            .handle_2fa(Zeroizing::new(br#"{"code":"123456"}"#.to_vec()), &reg)
            .await;
        assert_eq!(twofa_rep.status, 401);

        // Blank 2FA code -> 400 Bad Request (not 502)
        let blank_2fa = ctrl
            .handle_2fa(Zeroizing::new(br#"{"code":"   "}"#.to_vec()), &reg)
            .await;
        assert_eq!(blank_2fa.status, 400);

        let cert_rep = ctrl
            .handle_certificate(Zeroizing::new(b"{}".to_vec()), &reg)
            .await;
        assert_eq!(cert_rep.status, 401);

        // Unknown detour -> 404 (never silently falls back to direct)
        let guest_rep = ctrl
            .handle_guest(
                Zeroizing::new(br#"{"detour":"missing-masque"}"#.to_vec()),
                &reg,
            )
            .await;
        assert_eq!(guest_rep.status, 404);

        // Empty login credentials -> 400
        let bad_login = ctrl
            .handle_login(
                Zeroizing::new(br#"{"username":"","password":""}"#.to_vec()),
                &reg,
            )
            .await;
        assert_eq!(bad_login.status, 400);

        // Unknown outbound / tunnel on local-agent -> 404
        let la_rep = ctrl
            .handle_local_agent(
                Zeroizing::new(br#"{"outbound":"no-such-wg","tunnel_id":"t1"}"#.to_vec()),
                &reg,
            )
            .await;
        assert_eq!(la_rep.status, 404);

        let logout_rep = ctrl.handle_logout().await;
        assert_eq!(logout_rep.status, 200);
    }

    #[test]
    fn filter_cached_nodes_keeps_free_tier_entry_when_paid_logical_shares_physical_host() {
        let shared_pk = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string();
        let paid = ProtonServerNode {
            logical_id: "paid".into(),
            server_id: "s1".into(),
            name: "NL#5".into(),
            entry_country: "NL".into(),
            exit_country: "NL".into(),
            city: None,
            domain: "node-nl-01.protonvpn.net".into(),
            entry_ip: "185.159.157.50".into(),
            exit_ip: None,
            port: 51820,
            x25519_public_key: shared_pk.clone(),
            label: Some("1".into()),
            tier: 2,
            load: 10,
            score: 0.5,
            features: 0,
            status: 1,
        };
        let free = ProtonServerNode {
            logical_id: "free".into(),
            server_id: "s2".into(),
            name: "NL-FREE#10".into(),
            entry_country: "NL".into(),
            exit_country: "NL".into(),
            city: None,
            domain: "node-nl-01.protonvpn.net".into(),
            entry_ip: "185.159.157.50".into(),
            exit_ip: None,
            port: 51820,
            x25519_public_key: shared_pk,
            label: Some("2".into()),
            tier: 0,
            load: 45,
            score: 1.8,
            features: 0,
            status: 1,
        };
        let cache = vec![paid, free];

        // max_tier=0 must return NL-FREE#10 despite NL#5 having lower load on same physical host
        let free_res = filter_cached_nodes(
            &cache,
            &ProtonServerFilter {
                country: Some("NL".into()),
                max_tier: Some(0),
                max_load: None,
                online_only: true,
            },
        );
        assert_eq!(free_res.len(), 1);
        assert_eq!(free_res[0].name, "NL-FREE#10");

        // Unfiltered deduplicates by (entry_ip, pubkey, exit_country) choosing lowest load (NL#5)
        let all_res = filter_cached_nodes(&cache, &ProtonServerFilter::default());
        assert_eq!(all_res.len(), 1);
        assert_eq!(all_res[0].name, "NL#5");

        // Secure Core entries sharing (entry_ip, pubkey) with different exit_country must both survive.
        let mut sc_us = all_res[0].clone();
        sc_us.name = "CH-US#1".into();
        sc_us.entry_country = "CH".into();
        sc_us.exit_country = "US".into();
        let mut sc_de = sc_us.clone();
        sc_de.name = "CH-DE#1".into();
        sc_de.exit_country = "DE".into();
        let sc_res = filter_cached_nodes(&[sc_us, sc_de], &ProtonServerFilter::default());
        assert_eq!(sc_res.len(), 2);
    }

    #[test]
    fn parse_optional_query_rejects_malformed_numeric_params() {
        let mut q = HashMap::new();
        q.insert("max_tier".to_string(), "free".to_string());
        assert!(matches!(
            parse_optional_query_u8(&q, "max_tier"),
            Err(r) if r.status == 400
        ));

        q.insert("max_tier".to_string(), "-1".to_string());
        assert!(matches!(
            parse_optional_query_u8(&q, "max_tier"),
            Err(r) if r.status == 400
        ));

        q.insert("max_load".to_string(), "300".to_string());
        assert!(matches!(
            parse_optional_query_u8(&q, "max_load"),
            Err(r) if r.status == 400
        ));

        q.insert("timeout_ms".to_string(), "abc".to_string());
        assert!(matches!(
            parse_optional_query_u64(&q, "timeout_ms"),
            Err(r) if r.status == 400
        ));

        q.insert("max_tier".to_string(), "0".to_string());
        q.insert("max_load".to_string(), "80".to_string());
        q.insert("timeout_ms".to_string(), "5000".to_string());
        assert_eq!(parse_optional_query_u8(&q, "max_tier").ok(), Some(Some(0)));
        assert_eq!(parse_optional_query_u8(&q, "max_load").ok(), Some(Some(80)));
        assert_eq!(
            parse_optional_query_u64(&q, "timeout_ms").ok(),
            Some(Some(5000))
        );
    }

    #[test]
    fn local_agent_sni_validation_matches_rustls_dns_name() {
        assert!(validate_local_agent_sni("node-nl-01.protonvpn.net").is_ok());
        assert!(validate_local_agent_sni("10.2.0.1").is_err());
        assert!(validate_local_agent_sni("[::1]").is_err());
        assert!(validate_local_agent_sni("node.protonvpn.net:65432").is_err());
        assert!(validate_local_agent_sni("bad..host").is_err());
        assert!(validate_local_agent_sni("invalid_host!").is_err());
        assert!(validate_local_agent_sni("").is_err());
    }
}
