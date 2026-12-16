//! ProtonVPN REST API client operating transparently over any `awgm_proto::OutboundRef`.
//!
//! Supports:
//! - Guest / credentialless sessions (`POST /auth/v4/sessions` -> `POST /auth/v4/credentialless`)
//! - Account SRP-6a v3/v4 login (`POST /auth/v4/info` -> `POST /auth/v4` + `ServerProof` verification)
//! - Optional TOTP 2FA (`POST /auth/v4/2fa`) and session refresh (`POST /auth/v4/refresh`)
//! - Clean Human Verification propagation (`Code == 9001`, never bypassing CAPTCHA)
//! - Server catalog fetch (`GET /vpn/v2/logicals`) with multi-entry `(entry_ip, pubkey)` dedup
//! - Per-tunnel Ed25519/X25519 certificate issuance (`POST /vpn/v1/certificate`)

use std::collections::HashMap;
use std::io::{self, BufReader, Read};
use std::net::IpAddr;
use std::time::Duration;

use base64::Engine as _;
use flate2::read::GzDecoder;
use serde::de::{DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};
use zeroize::{Zeroize, Zeroizing};

use awgm_proto::OutboundRef;
use awgm_proto::config::{EndpointConfig, EndpointPeerConfig, StringOrVec, UintRangeField};

use crate::http_client::{HttpResponse, HttpsClientConfig, OutboundHttpsClient, RawHttpResponse};
use crate::keys::ProtonKeyPair;
use crate::srp::compute_srp_proofs;

pub const DEFAULT_PROTON_API_BASE_URL: &str = "https://vpn-api.proton.me";
pub const DEFAULT_PROTON_APP_VERSION: &str = "android-vpn@5.7.93.0";
pub const DEFAULT_PROTON_USER_AGENT: &str = "ProtonVPN/5.7.93.0 (Android 15; Pixel 8)";
pub const DEFAULT_PROTON_WG_PORT: u16 = 51820;
pub const DEFAULT_PROTON_LOCAL_IPV4: &str = "10.2.0.2/32";

/// Human Verification challenge returned by Proton (`Code == 9001`).
/// Callers must surface this to the user for manual completion — never bypass CAPTCHA.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HumanVerificationChallenge {
    pub token: String,
    pub methods: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verification_url: Option<String>,
}

impl std::fmt::Debug for HumanVerificationChallenge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HumanVerificationChallenge")
            .field("token", &"<redacted>")
            .field("methods", &self.methods)
            .field(
                "verification_url",
                &self.verification_url.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

impl Drop for HumanVerificationChallenge {
    fn drop(&mut self) {
        self.token.zeroize();
        if let Some(ref mut url) = self.verification_url {
            url.zeroize();
        }
    }
}

/// Optional Human Verification solution headers supplied by the user after completing a challenge.
#[derive(Clone, Deserialize)]
pub struct HumanVerificationHeaders {
    pub token_type: String,
    pub token: String,
}

impl std::fmt::Debug for HumanVerificationHeaders {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HumanVerificationHeaders")
            .field("token_type", &self.token_type)
            .field("token", &"<redacted>")
            .finish()
    }
}

impl Drop for HumanVerificationHeaders {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

/// RAII wrapper that zeroizes known sensitive string fields in a Proton auth JSON object on drop
/// (including error/early-return paths before `take_required_secret` runs).
struct SecretJsonGuard(Value);

impl std::ops::Deref for SecretJsonGuard {
    type Target = Value;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for SecretJsonGuard {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

fn zeroize_proton_json_secrets(val: &mut Value) {
    if let Some(map) = val.as_object_mut() {
        for key in [
            "AccessToken",
            "RefreshToken",
            "ServerProof",
            "SRPSession",
            "ClientProof",
            "HumanVerificationToken",
        ] {
            if let Some(Value::String(s)) = map.get_mut(key) {
                s.zeroize();
            }
        }
        if let Some(Value::Object(details)) = map.get_mut("Details")
            && let Some(Value::String(tok)) = details.get_mut("HumanVerificationToken")
        {
            tok.zeroize();
        }
    }
}

impl Drop for SecretJsonGuard {
    fn drop(&mut self) {
        zeroize_proton_json_secrets(&mut self.0);
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ProtonError {
    #[error("Proton Human Verification required (methods: {})", .0.methods.join(", "))]
    HumanVerification(HumanVerificationChallenge),
    #[error("Proton session expired or unauthorized")]
    SessionExpired,
    #[error("Proton API error (HTTP {http_status}, code {code}): {message}")]
    Api {
        http_status: u16,
        code: i64,
        message: String,
    },
    #[error("invalid Proton API response: {0}")]
    InvalidResponse(String),
    #[error("Proton transport error: {0:#}")]
    Transport(#[from] anyhow::Error),
}

/// Active authenticated Proton session (either Guest/credentialless or account SRP).
#[derive(Clone)]
pub struct ProtonSession {
    pub uid: String,
    access_token: Zeroizing<String>,
    refresh_token: Zeroizing<String>,
    pub is_guest: bool,
    pub two_factor_required: bool,
    /// Raw Proton `2FA.Enabled` bitmask (`1` = TOTP, `2` = FIDO2/WebAuthn, `3` = both).
    pub two_factor_enabled_mask: u64,
    pub scopes: Vec<String>,
}

impl std::fmt::Debug for ProtonSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProtonSession")
            .field("uid", &self.uid)
            .field("is_guest", &self.is_guest)
            .field("two_factor_required", &self.two_factor_required)
            .field("two_factor_enabled_mask", &self.two_factor_enabled_mask)
            .field("scopes", &self.scopes)
            .field("tokens", &"<redacted>")
            .finish()
    }
}

impl ProtonSession {
    pub fn access_token(&self) -> &str {
        &self.access_token
    }

    pub fn refresh_token(&self) -> &str {
        &self.refresh_token
    }

    #[cfg(test)]
    pub(crate) fn new_for_test(uid: &str, is_guest: bool) -> Self {
        Self {
            uid: uid.to_string(),
            access_token: Zeroizing::new("test-access".to_string()),
            refresh_token: Zeroizing::new("test-refresh".to_string()),
            is_guest,
            two_factor_required: false,
            two_factor_enabled_mask: 0,
            scopes: vec!["full".to_string()],
        }
    }
}

/// Filter parameters for `/vpn/v2/logicals` server listing.
#[derive(Debug, Clone, Deserialize)]
pub struct ProtonServerFilter {
    #[serde(default)]
    pub country: Option<String>,
    #[serde(default)]
    pub max_tier: Option<u8>,
    #[serde(default)]
    pub max_load: Option<u8>,
    #[serde(default = "default_online_only")]
    pub online_only: bool,
}

impl Default for ProtonServerFilter {
    fn default() -> Self {
        Self {
            country: None,
            max_tier: None,
            max_load: None,
            online_only: default_online_only(),
        }
    }
}

const fn default_online_only() -> bool {
    true
}

/// Normalized, deduplicated WireGuard server entry from `/vpn/v2/logicals`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProtonServerNode {
    pub logical_id: String,
    pub server_id: String,
    pub name: String,
    pub entry_country: String,
    pub exit_country: String,
    pub city: Option<String>,
    pub domain: String,
    pub entry_ip: String,
    pub exit_ip: Option<String>,
    pub port: u16,
    pub x25519_public_key: String,
    pub label: Option<String>,
    pub tier: u8,
    pub load: u8,
    pub score: f64,
    pub features: u64,
    pub status: u8,
}

/// Response payload from `POST /vpn/v1/certificate`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtonCertificateResponse {
    pub serial_number: String,
    pub certificate_pem: String,
    pub refresh_time: u64,
    pub expiration_time: u64,
    pub mode: String,
}

/// Dedicated per-tunnel WireGuard + LocalAgent provisioning bundle.
#[derive(Clone)]
pub struct ProtonTunnelBundle {
    pub keypair: ProtonKeyPair,
    pub certificate: ProtonCertificateResponse,
    pub server: ProtonServerNode,
    pub local_ipv4: String,
}

impl std::fmt::Debug for ProtonTunnelBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProtonTunnelBundle")
            .field("wg_public_key", &self.keypair.wg_public_key_b64())
            .field("serial_number", &self.certificate.serial_number)
            .field("expiration_time", &self.certificate.expiration_time)
            .field("server", &self.server.name)
            .field("entry_ip", &self.server.entry_ip)
            .finish()
    }
}

impl ProtonTunnelBundle {
    /// Converts this provisioned tunnel bundle into an `awgm-core` WireGuard `EndpointConfig`
    /// that can be mounted directly (or cascaded over any UDP-capable `detour` such as MASQUE/WARP).
    /// When `include_private_key` is `false`, `private_key` is left `None` without copying secret bytes.
    pub fn to_wireguard_endpoint_config(
        &self,
        tag: impl Into<String>,
        detour: Option<String>,
        mtu: Option<u32>,
        include_private_key: bool,
    ) -> EndpointConfig {
        let private_key = if include_private_key {
            Some(self.keypair.wg_private_key_b64().to_string())
        } else {
            None
        };
        EndpointConfig {
            endpoint_type: "wireguard".to_string(),
            tag: tag.into(),
            address: StringOrVec(vec![self.local_ipv4.clone()]),
            private_key,
            listen_port: None,
            mtu,
            system: Some(false),
            peers: vec![EndpointPeerConfig {
                address: Some(self.server.entry_ip.clone()),
                port: Some(self.server.port),
                endpoint: None,
                public_key: self.server.x25519_public_key.clone(),
                preshared_key: None,
                allowed_ips: StringOrVec(vec!["0.0.0.0/0".to_string(), "::/0".to_string()]),
                persistent_keepalive_interval: Some(UintRangeField::single(25)),
                reserved: None,
            }],
            detour,
            ..EndpointConfig::default()
        }
    }
}

/// Official ProtonVPN API client routed over any `OutboundRef`.
#[derive(Clone)]
pub struct ProtonApiClient {
    http: OutboundHttpsClient,
    base_url: String,
}

impl std::fmt::Debug for ProtonApiClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProtonApiClient")
            .field("base_url", &self.base_url)
            .finish()
    }
}

impl ProtonApiClient {
    /// Creates a strict HTTPS client pointed at `https://vpn-api.proton.me` (or a custom HTTPS base URL).
    pub fn new(
        outbound: OutboundRef,
        base_url: Option<String>,
        timeout: Duration,
    ) -> Result<Self, ProtonError> {
        let base = base_url
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_PROTON_API_BASE_URL.to_string());
        if !base.starts_with("https://") {
            return Err(ProtonError::Transport(anyhow::anyhow!(
                "Proton API base_url must use https:// (got '{base}')"
            )));
        }
        let cfg = HttpsClientConfig::strict(timeout)?;
        Ok(Self {
            http: OutboundHttpsClient::new(outbound, cfg),
            base_url: base,
        })
    }

    #[cfg(test)]
    pub(crate) fn new_for_test(
        outbound: OutboundRef,
        base_url: String,
        timeout: Duration,
    ) -> Result<Self, ProtonError> {
        let cfg = HttpsClientConfig::insecure_http_for_test(timeout)?;
        Ok(Self {
            http: OutboundHttpsClient::new(outbound, cfg),
            base_url: base_url.trim_end_matches('/').to_string(),
        })
    }

    async fn send_json_serialized<T: Serialize>(
        &self,
        method: &str,
        path_and_query: &str,
        auth: SessionAuth<'_>,
        hv: Option<&HumanVerificationHeaders>,
        body: Option<&T>,
    ) -> Result<SecretJsonGuard, ProtonError> {
        let mut headers: Vec<(&str, String)> = vec![
            ("x-pm-appversion", DEFAULT_PROTON_APP_VERSION.to_string()),
            ("user-agent", DEFAULT_PROTON_USER_AGENT.to_string()),
            ("accept", "application/vnd.protonmail.v1+json".to_string()),
        ];
        if body.is_some() {
            headers.push(("content-type", "application/json".to_string()));
        }
        let mut auth_bearer: Option<Zeroizing<String>> = None;
        match auth {
            SessionAuth::None => {}
            SessionAuth::UidOnly(uid) => {
                if !uid.is_empty() {
                    headers.push(("x-pm-uid", uid.to_string()));
                }
            }
            SessionAuth::Bearer(s) => {
                if !s.uid.is_empty() {
                    headers.push(("x-pm-uid", s.uid.clone()));
                }
                if !s.access_token().is_empty() {
                    auth_bearer = Some(Zeroizing::new(format!("Bearer {}", s.access_token())));
                }
            }
        }
        let mut hv_token: Option<Zeroizing<String>> = None;
        if let Some(hv) = hv {
            let tt = hv.token_type.trim();
            let tok = hv.token.trim();
            if !tt.is_empty() && !tok.is_empty() {
                headers.push(("x-pm-human-verification-token-type", tt.to_string()));
                hv_token = Some(Zeroizing::new(tok.to_string()));
            }
        }

        let mut hdr_refs: Vec<(&str, &str)> =
            headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
        if let Some(ref tok) = hv_token {
            hdr_refs.push(("x-pm-human-verification-token", tok.as_str()));
        }
        if let Some(ref bearer) = auth_bearer {
            hdr_refs.push(("authorization", bearer.as_str()));
        }

        let body_bytes: Option<Zeroizing<Vec<u8>>> = match body {
            Some(v) => Some(Zeroizing::new(serde_json::to_vec(v).map_err(|e| {
                ProtonError::Transport(anyhow::anyhow!("serialize JSON: {e}"))
            })?)),
            None => None,
        };

        let resp = self
            .http
            .request(
                method,
                &self.base_url,
                path_and_query,
                &hdr_refs,
                body_bytes.as_deref().map(Vec::as_slice),
            )
            .await?;

        parse_proton_response(&resp)
    }

    async fn send_json(
        &self,
        method: &str,
        path_and_query: &str,
        session: Option<&ProtonSession>,
        hv: Option<&HumanVerificationHeaders>,
        body: Option<&Value>,
    ) -> Result<SecretJsonGuard, ProtonError> {
        let auth = match session {
            Some(s) => SessionAuth::Bearer(s),
            None => SessionAuth::None,
        };
        self.send_json_serialized(method, path_and_query, auth, hv, body)
            .await
    }

    /// Creates a Guest (credentialless) ProtonVPN session (`POST /auth/v4/sessions` -> `POST /auth/v4/credentialless`).
    pub async fn create_guest_session(
        &self,
        hv: Option<&HumanVerificationHeaders>,
    ) -> Result<ProtonSession, ProtonError> {
        let mut init_val = self
            .send_json("POST", "/auth/v4/sessions", None, hv, Some(&json!({})))
            .await?;
        let init_uid = required_str(&init_val, "UID")?;
        let init_access = take_required_secret(&mut init_val, "AccessToken")?;
        let init_refresh = take_optional_secret(&mut init_val, "RefreshToken")
            .unwrap_or_else(|| Zeroizing::new(String::new()));

        let bootstrap_session = ProtonSession {
            uid: init_uid.clone(),
            access_token: init_access,
            refresh_token: init_refresh,
            is_guest: true,
            two_factor_required: false,
            two_factor_enabled_mask: 0,
            scopes: parse_scopes(&init_val),
        };

        let mut guest_val = self
            .send_json(
                "POST",
                "/auth/v4/credentialless",
                Some(&bootstrap_session),
                hv,
                Some(&json!({})),
            )
            .await?;

        let uid = optional_str(&guest_val, "UID").unwrap_or(init_uid);
        let access_token = take_optional_secret(&mut guest_val, "AccessToken")
            .unwrap_or_else(|| bootstrap_session.access_token.clone());
        let refresh_token = take_optional_secret(&mut guest_val, "RefreshToken")
            .unwrap_or_else(|| bootstrap_session.refresh_token.clone());
        let scopes = {
            let s = parse_scopes(&guest_val);
            if s.is_empty() {
                bootstrap_session.scopes
            } else {
                s
            }
        };

        Ok(ProtonSession {
            uid,
            access_token,
            refresh_token,
            is_guest: true,
            two_factor_required: false,
            two_factor_enabled_mask: 0,
            scopes,
        })
    }

    /// Authenticates an existing Proton account via SRP-6a v3/v4 (`POST /auth/v4/info` -> `POST /auth/v4`).
    pub async fn login_srp(
        &self,
        username: &str,
        password: &[u8],
        hv: Option<&HumanVerificationHeaders>,
    ) -> Result<ProtonSession, ProtonError> {
        let user = username.trim();
        if user.is_empty() || password.is_empty() {
            return Err(ProtonError::InvalidResponse(
                "username and password must be non-empty".to_string(),
            ));
        }

        let mut info_val = self
            .send_json(
                "POST",
                "/auth/v4/info",
                None,
                hv,
                Some(&json!({ "Username": user })),
            )
            .await?;

        let srp_version = info_val
            .get("Version")
            .and_then(Value::as_u64)
            .and_then(|v| u8::try_from(v).ok())
            .ok_or_else(|| ProtonError::InvalidResponse("missing SRP Version".to_string()))?;
        let salt = required_str(&info_val, "Salt")?;
        let modulus = required_str(&info_val, "Modulus")?;
        let server_ephemeral = required_str(&info_val, "ServerEphemeral")?;
        let srp_session = take_required_secret(&mut info_val, "SRPSession")?;

        let pw_owned = Zeroizing::new(password.to_vec());
        let proofs = tokio::task::spawn_blocking(move || {
            compute_srp_proofs(srp_version, &pw_owned, &salt, &modulus, &server_ephemeral)
        })
        .await
        .map_err(|e| ProtonError::Transport(anyhow::anyhow!("SRP worker task failed: {e}")))?
        .map_err(|e| ProtonError::InvalidResponse(format!("SRP proof computation failed: {e}")))?;

        let auth_body = SecretJsonGuard(json!({
            "Username": user,
            "ClientEphemeral": proofs.client_ephemeral_b64,
            "ClientProof": proofs.client_proof_b64,
            "SRPSession": srp_session.as_str(),
        }));

        let mut auth_val = self
            .send_json("POST", "/auth/v4", None, hv, Some(&auth_body))
            .await?;

        let server_proof = take_required_secret(&mut auth_val, "ServerProof")?;
        proofs
            .verify_server_proof(&server_proof)
            .map_err(|e| ProtonError::InvalidResponse(e.to_string()))?;

        let uid = required_str(&auth_val, "UID")?;
        let access_token = take_required_secret(&mut auth_val, "AccessToken")?;
        let refresh_token = take_required_secret(&mut auth_val, "RefreshToken")?;
        let scopes = parse_scopes(&auth_val);
        let two_fa_enabled = auth_val
            .get("2FA")
            .and_then(|v| v.get("Enabled"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        // Any non-zero bit (bit 0 = TOTP, bit 1 = FIDO2/WebAuthn) means 2FA is required before full auth.
        let two_factor_required = two_fa_enabled != 0;

        Ok(ProtonSession {
            uid,
            access_token,
            refresh_token,
            is_guest: false,
            two_factor_required,
            two_factor_enabled_mask: two_fa_enabled,
            scopes,
        })
    }

    /// Submits a TOTP 2FA code for a session with `two_factor_required == true` (`POST /auth/v4/2fa`).
    pub async fn submit_2fa(
        &self,
        session: &ProtonSession,
        totp_code: &str,
    ) -> Result<ProtonSession, ProtonError> {
        if session.two_factor_enabled_mask != 0 && (session.two_factor_enabled_mask & 1) == 0 {
            return Err(ProtonError::Api {
                http_status: 400,
                code: 0,
                message: "account requires FIDO2/WebAuthn 2FA; TOTP is not enabled".to_string(),
            });
        }
        let code = totp_code.trim();
        if code.is_empty() {
            return Err(ProtonError::InvalidResponse(
                "TOTP code must be non-empty".to_string(),
            ));
        }
        #[derive(Serialize)]
        struct TwoFactorBody<'a> {
            #[serde(rename = "TwoFactorCode")]
            two_factor_code: &'a str,
        }
        let body = TwoFactorBody {
            two_factor_code: code,
        };
        let val = self
            .send_json_serialized(
                "POST",
                "/auth/v4/2fa",
                SessionAuth::Bearer(session),
                None,
                Some(&body),
            )
            .await?;
        let mut updated = session.clone();
        updated.two_factor_required = false;
        updated.two_factor_enabled_mask = 0;
        let new_scopes = parse_scopes(&val);
        if !new_scopes.is_empty() {
            updated.scopes = new_scopes;
        }
        Ok(updated)
    }

    /// Refreshes access/refresh tokens for an existing session (`POST /auth/v4/refresh`).
    pub async fn refresh_session(
        &self,
        session: &ProtonSession,
    ) -> Result<ProtonSession, ProtonError> {
        if session.refresh_token().is_empty() {
            return Err(ProtonError::SessionExpired);
        }
        #[derive(Serialize)]
        struct RefreshBody<'a> {
            #[serde(rename = "UID")]
            uid: &'a str,
            #[serde(rename = "RefreshToken")]
            refresh_token: &'a str,
            #[serde(rename = "ResponseType")]
            response_type: &'static str,
            #[serde(rename = "GrantType")]
            grant_type: &'static str,
            #[serde(rename = "RedirectURI")]
            redirect_uri: &'static str,
        }
        let body = RefreshBody {
            uid: &session.uid,
            refresh_token: session.refresh_token(),
            response_type: "token",
            grant_type: "refresh_token",
            redirect_uri: "https://protonvpn.com",
        };
        let mut val = self
            .send_json_serialized(
                "POST",
                "/auth/v4/refresh",
                SessionAuth::UidOnly(&session.uid),
                None,
                Some(&body),
            )
            .await?;
        let uid = optional_str(&val, "UID").unwrap_or_else(|| session.uid.clone());
        let access_token = take_required_secret(&mut val, "AccessToken")?;
        let refresh_token = take_optional_secret(&mut val, "RefreshToken")
            .unwrap_or_else(|| session.refresh_token.clone());
        let scopes = {
            let s = parse_scopes(&val);
            if s.is_empty() {
                session.scopes.clone()
            } else {
                s
            }
        };
        Ok(ProtonSession {
            uid,
            access_token,
            refresh_token,
            is_guest: session.is_guest,
            two_factor_required: session.two_factor_required,
            two_factor_enabled_mask: session.two_factor_enabled_mask,
            scopes,
        })
    }

    /// Fetches `/vpn/v2/logicals`, streaming directly through gzip/JSON without building an untyped
    /// `serde_json::Value` DOM (keeping RSS low on 64 MiB routers), filters WireGuard UDP entries,
    /// and deduplicates by `(entry_ip, x25519_public_key)`.
    pub async fn fetch_logicals(
        &self,
        session: &ProtonSession,
        filter: &ProtonServerFilter,
    ) -> Result<Vec<ProtonServerNode>, ProtonError> {
        let mut headers: Vec<(&str, String)> = vec![
            ("x-pm-appversion", DEFAULT_PROTON_APP_VERSION.to_string()),
            ("user-agent", DEFAULT_PROTON_USER_AGENT.to_string()),
            ("accept", "application/vnd.protonmail.v1+json".to_string()),
        ];
        if !session.uid.is_empty() {
            headers.push(("x-pm-uid", session.uid.clone()));
        }
        let auth_bearer = if session.access_token().is_empty() {
            None
        } else {
            Some(Zeroizing::new(format!("Bearer {}", session.access_token())))
        };
        let mut hdr_refs: Vec<(&str, &str)> =
            headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
        if let Some(ref bearer) = auth_bearer {
            hdr_refs.push(("authorization", bearer.as_str()));
        }

        let raw_resp = self
            .http
            .request_raw(
                "GET",
                &self.base_url,
                "/vpn/v2/logicals?WithEntriesForProtocols=WireGuardUDP&WithState=true",
                &hdr_refs,
                None,
            )
            .await?;

        let filter_owned = filter.clone();
        tokio::task::spawn_blocking(move || stream_parse_logicals(raw_resp, &filter_owned))
            .await
            .map_err(|e| {
                ProtonError::Transport(anyhow::anyhow!("logicals parser worker failed: {e}"))
            })?
    }

    /// Issues or renews a ProtonVPN Ed25519/WireGuard client certificate (`POST /vpn/v1/certificate`).
    pub async fn issue_certificate(
        &self,
        session: &ProtonSession,
        keypair: &ProtonKeyPair,
        device_name: Option<&str>,
        features: Option<Value>,
    ) -> Result<ProtonCertificateResponse, ProtonError> {
        let mut req = json!({
            "ClientPublicKey": keypair.ed25519_public_pem(),
            "ClientPublicKeyMode": "EC",
            "DeviceName": device_name
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("awgm-core"),
            "Mode": "session",
        });
        if let Some(feat) = features
            && let Some(obj) = req.as_object_mut()
        {
            obj.insert("Features".to_string(), feat);
        }

        let val = self
            .send_json(
                "POST",
                "/vpn/v1/certificate",
                Some(session),
                None,
                Some(&req),
            )
            .await?;

        let certificate_pem = required_str(&val, "Certificate")?;
        let parsed_certs = awgm_crypto::tls::parse_pem_certificates(&certificate_pem)
            .map_err(|e| ProtonError::InvalidResponse(format!("invalid certificate PEM: {e}")))?;
        if parsed_certs.is_empty() {
            return Err(ProtonError::InvalidResponse(
                "Proton certificate PEM contained no CERTIFICATE blocks".to_string(),
            ));
        }

        let serial_number = optional_str(&val, "SerialNumber").unwrap_or_default();
        let refresh_time = val.get("RefreshTime").and_then(Value::as_u64).unwrap_or(0);
        let expiration_time = val
            .get("ExpirationTime")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let mode = optional_str(&val, "Mode").unwrap_or_else(|| "session".to_string());

        Ok(ProtonCertificateResponse {
            serial_number,
            certificate_pem,
            refresh_time,
            expiration_time,
            mode,
        })
    }

    /// Generates a fresh per-tunnel Ed25519/X25519 keypair and provisions a signed certificate for `node`.
    pub async fn provision_tunnel(
        &self,
        session: &ProtonSession,
        node: &ProtonServerNode,
        device_name: Option<&str>,
        features: Option<Value>,
    ) -> Result<ProtonTunnelBundle, ProtonError> {
        let keypair = ProtonKeyPair::generate();
        let certificate = self
            .issue_certificate(session, &keypair, device_name, features)
            .await?;
        Ok(ProtonTunnelBundle {
            keypair,
            certificate,
            server: node.clone(),
            local_ipv4: DEFAULT_PROTON_LOCAL_IPV4.to_string(),
        })
    }
}

enum SessionAuth<'a> {
    None,
    UidOnly(&'a str),
    Bearer(&'a ProtonSession),
}

struct BoundedReader<R> {
    inner: R,
    read_so_far: usize,
    limit: usize,
}

impl<R: Read> Read for BoundedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.read_so_far = self.read_so_far.saturating_add(n);
        if self.read_so_far > self.limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "decompressed HTTP response exceeds limit ({} bytes)",
                    self.limit
                ),
            ));
        }
        Ok(n)
    }
}

#[derive(Deserialize)]
struct WireWgUdpEntry {
    #[serde(rename = "IPv4", default)]
    ipv4: Option<String>,
    #[serde(rename = "Ports", default)]
    ports: Option<Vec<u64>>,
}

#[derive(Deserialize)]
struct WireEntryPerProtocol {
    #[serde(rename = "WireGuardUDP", default)]
    wireguard_udp: Option<WireWgUdpEntry>,
}

#[derive(Deserialize)]
struct WirePhysicalServer {
    #[serde(rename = "ID", default)]
    id: Option<String>,
    #[serde(rename = "EntryIP", default)]
    entry_ip: Option<String>,
    #[serde(rename = "ExitIP", default)]
    exit_ip: Option<String>,
    #[serde(rename = "Domain", default)]
    domain: Option<String>,
    #[serde(rename = "Status", default)]
    status: Option<u64>,
    #[serde(rename = "Label", default)]
    label: Option<String>,
    #[serde(rename = "X25519PublicKey", default)]
    x25519_public_key: Option<String>,
    #[serde(rename = "EntryPerProtocol", default)]
    entry_per_protocol: Option<WireEntryPerProtocol>,
}

#[derive(Deserialize)]
struct WireLogicalServer {
    #[serde(rename = "ID", default)]
    id: Option<String>,
    #[serde(rename = "Name", default)]
    name: Option<String>,
    #[serde(rename = "EntryCountry", default)]
    entry_country: Option<String>,
    #[serde(rename = "ExitCountry", default)]
    exit_country: Option<String>,
    #[serde(rename = "Domain", default)]
    domain: Option<String>,
    #[serde(rename = "City", default)]
    city: Option<String>,
    #[serde(rename = "Tier", default)]
    tier: Option<u64>,
    #[serde(rename = "Load", default)]
    load: Option<u64>,
    #[serde(rename = "Score", default)]
    score: Option<f64>,
    #[serde(rename = "Features", default)]
    features: Option<u64>,
    #[serde(rename = "Status", default)]
    status: Option<u64>,
    #[serde(rename = "Servers", default)]
    servers: Option<Vec<WirePhysicalServer>>,
}

/// Deduplication key preserving distinct tiers and exit countries that share a physical WireGuard host.
type LogicalsDedupKey = (String, String, u8, String);

struct LogicalServerListSeed<'a> {
    filter: &'a ProtonServerFilter,
    country_filter: Option<&'a str>,
    dedup: &'a mut HashMap<LogicalsDedupKey, ProtonServerNode>,
}

impl<'de> DeserializeSeed<'de> for LogicalServerListSeed<'_> {
    type Value = bool;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        struct SeqVisitor<'a> {
            filter: &'a ProtonServerFilter,
            country_filter: Option<&'a str>,
            dedup: &'a mut HashMap<LogicalsDedupKey, ProtonServerNode>,
        }

        impl<'de> Visitor<'de> for SeqVisitor<'_> {
            type Value = bool;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("LogicalServers array or null")
            }

            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(false)
            }

            fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(false)
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while let Some(logical) = seq.next_element::<WireLogicalServer>()? {
                    ingest_wire_logical(logical, self.filter, self.country_filter, self.dedup);
                }
                Ok(true)
            }
        }

        deserializer.deserialize_any(SeqVisitor {
            filter: self.filter,
            country_filter: self.country_filter,
            dedup: self.dedup,
        })
    }
}

struct LogicalsEnvelope {
    code: i64,
    error: Option<String>,
    details: Option<SecretJsonGuard>,
    saw_logical_servers: bool,
    dedup: HashMap<LogicalsDedupKey, ProtonServerNode>,
}

struct LogicalsEnvelopeSeed<'a> {
    filter: &'a ProtonServerFilter,
    country_filter: Option<&'a str>,
}

impl<'de> DeserializeSeed<'de> for LogicalsEnvelopeSeed<'_> {
    type Value = LogicalsEnvelope;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        struct EnvVisitor<'a> {
            filter: &'a ProtonServerFilter,
            country_filter: Option<&'a str>,
        }

        impl<'de> Visitor<'de> for EnvVisitor<'_> {
            type Value = LogicalsEnvelope;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("Proton /vpn/v2/logicals JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut code = 0i64;
                let mut error = None;
                let mut details = None;
                let mut saw_logical_servers = false;
                let mut dedup = HashMap::new();

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "Code" => {
                            code = map.next_value::<Option<i64>>()?.unwrap_or(0);
                        }
                        "Error" => {
                            error = map.next_value::<Option<String>>()?;
                        }
                        "Details" => {
                            details = map.next_value::<Option<Value>>()?.map(SecretJsonGuard);
                        }
                        "LogicalServers" => {
                            saw_logical_servers = map.next_value_seed(LogicalServerListSeed {
                                filter: self.filter,
                                country_filter: self.country_filter,
                                dedup: &mut dedup,
                            })?;
                        }
                        _ => {
                            let _ = map.next_value::<IgnoredAny>()?;
                        }
                    }
                }

                Ok(LogicalsEnvelope {
                    code,
                    error,
                    details,
                    saw_logical_servers,
                    dedup,
                })
            }
        }

        deserializer.deserialize_map(EnvVisitor {
            filter: self.filter,
            country_filter: self.country_filter,
        })
    }
}

fn clamp_u8(v: u64) -> u8 {
    v.min(u64::from(u8::MAX)) as u8
}

fn clean_opt_str(opt: Option<String>) -> Option<String> {
    opt.and_then(|s| {
        let t = s.trim();
        if t.is_empty() {
            None
        } else {
            Some(t.to_string())
        }
    })
}

fn ingest_wire_logical(
    logical: WireLogicalServer,
    filter: &ProtonServerFilter,
    country_filter: Option<&str>,
    dedup: &mut HashMap<LogicalsDedupKey, ProtonServerNode>,
) {
    let logical_status = clamp_u8(logical.status.unwrap_or(0));
    if filter.online_only && logical_status == 0 {
        return;
    }
    let tier = clamp_u8(logical.tier.unwrap_or(0));
    if let Some(max_tier) = filter.max_tier
        && tier > max_tier
    {
        return;
    }
    let load = clamp_u8(logical.load.unwrap_or(100));
    if let Some(max_load) = filter.max_load
        && load > max_load
    {
        return;
    }
    let entry_country = clean_opt_str(logical.entry_country).unwrap_or_default();
    let exit_country = clean_opt_str(logical.exit_country).unwrap_or_else(|| entry_country.clone());
    if let Some(want_cc) = country_filter
        && !exit_country.eq_ignore_ascii_case(want_cc)
        && !entry_country.eq_ignore_ascii_case(want_cc)
    {
        return;
    }

    let logical_id = clean_opt_str(logical.id).unwrap_or_default();
    let name = clean_opt_str(logical.name).unwrap_or_default();
    let logical_domain = clean_opt_str(logical.domain).unwrap_or_default();
    let city = clean_opt_str(logical.city);
    let score = logical.score.filter(|s| s.is_finite()).unwrap_or(100.0);
    let features = logical.features.unwrap_or(0);

    for srv in logical.servers.unwrap_or_default() {
        let srv_status = clamp_u8(srv.status.unwrap_or(0));
        if filter.online_only && srv_status == 0 {
            continue;
        }
        let Some(pubkey) = clean_opt_str(srv.x25519_public_key) else {
            continue;
        };
        if !is_valid_x25519_b64(&pubkey) {
            continue;
        }
        let (entry_ip, port) =
            if let Some(wg) = srv.entry_per_protocol.and_then(|ep| ep.wireguard_udp) {
                let ip = clean_opt_str(wg.ipv4).or_else(|| clean_opt_str(srv.entry_ip));
                let port = wg
                    .ports
                    .unwrap_or_default()
                    .into_iter()
                    .find_map(|p| u16::try_from(p).ok().filter(|&v| v > 0))
                    .unwrap_or(DEFAULT_PROTON_WG_PORT);
                (ip, port)
            } else {
                (clean_opt_str(srv.entry_ip), DEFAULT_PROTON_WG_PORT)
            };
        let Some(entry_ip) = entry_ip else {
            continue;
        };
        if entry_ip.parse::<IpAddr>().is_err() {
            continue;
        }
        let domain = clean_opt_str(srv.domain).unwrap_or_else(|| logical_domain.clone());
        let server_id = clean_opt_str(srv.id).unwrap_or_default();
        let exit_ip = clean_opt_str(srv.exit_ip);
        let label = clean_opt_str(srv.label);

        let candidate = ProtonServerNode {
            logical_id: logical_id.clone(),
            server_id,
            name: name.clone(),
            entry_country: entry_country.clone(),
            exit_country: exit_country.clone(),
            city: city.clone(),
            domain,
            entry_ip: entry_ip.clone(),
            exit_ip,
            port,
            x25519_public_key: pubkey.clone(),
            label,
            tier,
            load,
            score,
            features,
            status: srv_status.min(logical_status),
        };

        let key = (entry_ip, pubkey, tier, exit_country.to_ascii_uppercase());
        match dedup.get(&key) {
            Some(existing) if !is_better_server_node(&candidate, existing) => {}
            _ => {
                dedup.insert(key, candidate);
            }
        }
    }
}

fn stream_parse_logicals(
    raw: RawHttpResponse,
    filter: &ProtonServerFilter,
) -> Result<Vec<ProtonServerNode>, ProtonError> {
    let country_filter = filter
        .country
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_uppercase());

    let seed = LogicalsEnvelopeSeed {
        filter,
        country_filter: country_filter.as_deref(),
    };

    let parse_res = if raw.is_gzip && !raw.raw_body.is_empty() {
        let reader = BoundedReader {
            inner: GzDecoder::new(raw.raw_body.as_slice()),
            read_so_far: 0,
            limit: raw.max_decompressed_bytes,
        };
        // Buffer 8 KiB chunks so serde_json's IoRead doesn't call GzDecoder::read() 1 byte at a time.
        let buffered = BufReader::with_capacity(8192, reader);
        let mut de = serde_json::Deserializer::from_reader(buffered);
        seed.deserialize(&mut de)
    } else {
        let mut de = serde_json::Deserializer::from_slice(&raw.raw_body);
        seed.deserialize(&mut de)
    };

    let env = match parse_res {
        Ok(e) => e,
        Err(e) => {
            if raw.status == 401 {
                return Err(ProtonError::SessionExpired);
            }
            if raw.status >= 400 {
                return Err(ProtonError::Api {
                    http_status: raw.status,
                    code: 0,
                    message: format!(
                        "HTTP {} (failed to decode Proton response: {e})",
                        raw.status
                    ),
                });
            }
            return Err(ProtonError::InvalidResponse(format!(
                "failed to stream-parse /vpn/v2/logicals (HTTP {}): {e}",
                raw.status
            )));
        }
    };

    check_proton_envelope(
        raw.status,
        env.code,
        env.error.as_deref(),
        env.details.as_deref(),
    )?;
    if !env.saw_logical_servers {
        return Err(ProtonError::InvalidResponse(
            "missing LogicalServers array".to_string(),
        ));
    }

    let mut out: Vec<ProtonServerNode> = env.dedup.into_values().collect();
    out.sort_by(|a, b| {
        a.load
            .cmp(&b.load)
            .then_with(|| a.score.total_cmp(&b.score))
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.entry_ip.cmp(&b.entry_ip))
    });
    Ok(out)
}

/// Canonical preference order when deduplicating multiple logicals sharing a WireGuard host.
pub fn is_better_server_node(candidate: &ProtonServerNode, existing: &ProtonServerNode) -> bool {
    std::cmp::Reverse(candidate.status)
        .cmp(&std::cmp::Reverse(existing.status))
        .then_with(|| candidate.load.cmp(&existing.load))
        .then_with(|| candidate.score.total_cmp(&existing.score))
        .then_with(|| candidate.name.cmp(&existing.name))
        .is_lt()
}

fn is_valid_x25519_b64(key: &str) -> bool {
    base64::engine::general_purpose::STANDARD
        .decode(key.trim().as_bytes())
        .is_ok_and(|raw| raw.len() == 32)
}

fn check_proton_envelope(
    http_status: u16,
    code: i64,
    error_msg: Option<&str>,
    details: Option<&Value>,
) -> Result<(), ProtonError> {
    if code == 9001 {
        let token = details
            .and_then(|d| d.get("HumanVerificationToken"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let methods: Vec<String> = details
            .and_then(|d| d.get("HumanVerificationMethods"))
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let verification_url = if !token.is_empty() && methods.iter().any(|m| m == "captcha") {
            Some(format!(
                "https://verify.proton.me/?methods=captcha&token={}",
                percent_encode_query(&token)
            ))
        } else {
            None
        };
        return Err(ProtonError::HumanVerification(HumanVerificationChallenge {
            token,
            methods,
            verification_url,
        }));
    }

    if http_status == 401 || code == 401 || code == 10013 {
        return Err(ProtonError::SessionExpired);
    }

    if http_status >= 400 || !matches!(code, 1000 | 1001) {
        let message = error_msg.unwrap_or("unknown Proton API error").to_string();
        return Err(ProtonError::Api {
            http_status,
            code,
            message,
        });
    }

    Ok(())
}

fn parse_proton_response(resp: &HttpResponse) -> Result<SecretJsonGuard, ProtonError> {
    let parsed: Result<Value, _> = serde_json::from_slice(&resp.body);
    let val = match parsed {
        Ok(v) => SecretJsonGuard(v),
        Err(e) => {
            if resp.status == 401 {
                return Err(ProtonError::SessionExpired);
            }
            if resp.status >= 400 {
                let snippet = String::from_utf8_lossy(&resp.body[..resp.body.len().min(256)]);
                return Err(ProtonError::Api {
                    http_status: resp.status,
                    code: 0,
                    message: snippet.trim().to_string(),
                });
            }
            return Err(ProtonError::InvalidResponse(format!(
                "non-JSON Proton response (HTTP {}): {e}",
                resp.status
            )));
        }
    };

    let code = val.get("Code").and_then(Value::as_i64).unwrap_or(0);
    let error_msg = val.get("Error").and_then(Value::as_str);
    let details = val.get("Details");
    check_proton_envelope(resp.status, code, error_msg, details)?;
    Ok(val)
}

fn take_optional_secret(val: &mut Value, key: &str) -> Option<Zeroizing<String>> {
    let raw = val.as_object_mut()?.remove(key)?;
    let Value::String(mut s) = raw else {
        return None;
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        zeroize::Zeroize::zeroize(&mut s);
        return None;
    }
    if trimmed.len() == s.len() {
        Some(Zeroizing::new(s))
    } else {
        let out = Zeroizing::new(trimmed.to_string());
        zeroize::Zeroize::zeroize(&mut s);
        Some(out)
    }
}

fn take_required_secret(val: &mut Value, key: &str) -> Result<Zeroizing<String>, ProtonError> {
    take_optional_secret(val, key)
        .ok_or_else(|| ProtonError::InvalidResponse(format!("missing or empty field '{key}'")))
}

fn required_str(val: &Value, key: &str) -> Result<String, ProtonError> {
    optional_str(val, key)
        .ok_or_else(|| ProtonError::InvalidResponse(format!("missing or empty field '{key}'")))
}

fn optional_str(val: &Value, key: &str) -> Option<String> {
    val.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

fn parse_scopes(val: &Value) -> Vec<String> {
    val.get("Scopes")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn percent_encode_query(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_mock_proton_server<F>(handler: F) -> String
    where
        F: Fn(String, String, HashMap<String, String>, String) -> (u16, Value)
            + Send
            + Sync
            + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handler = Arc::new(handler);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let h = Arc::clone(&handler);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let header_end = loop {
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos;
                        }
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    };
                    let head = std::str::from_utf8(&buf[..header_end]).unwrap();
                    let mut lines = head.split("\r\n");
                    let req_line = lines.next().unwrap();
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap().to_string();
                    let path = parts.next().unwrap().to_string();
                    let mut headers = HashMap::new();
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':') {
                            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                        }
                    }
                    let cl: usize = headers
                        .get("content-length")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                    let mut body = buf[header_end + 4..].to_vec();
                    while body.len() < cl {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        body.extend_from_slice(&tmp[..n]);
                    }
                    body.truncate(cl);
                    let body_str = String::from_utf8_lossy(&body).to_string();
                    let (status, json_body) = h(method, path, headers, body_str);
                    let payload = serde_json::to_vec(&json_body).unwrap();
                    let resp = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        payload.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.write_all(&payload).await;
                    let _ = sock.flush().await;
                });
            }
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn guest_session_logicals_dedup_and_certificate_flow() {
        let base_url = spawn_mock_proton_server(|method, path, headers, body| {
            match (method.as_str(), path.as_str()) {
                ("POST", "/auth/v4/sessions") => (
                    200,
                    json!({
                        "Code": 1000,
                        "UID": "uid-init",
                        "AccessToken": "tok-init",
                        "RefreshToken": "ref-init"
                    }),
                ),
                ("POST", "/auth/v4/credentialless") => {
                    assert_eq!(
                        headers.get("x-pm-uid").map(String::as_str),
                        Some("uid-init")
                    );
                    assert_eq!(
                        headers.get("authorization").map(String::as_str),
                        Some("Bearer tok-init")
                    );
                    (
                        200,
                        json!({
                            "Code": 1000,
                            "UID": "uid-guest",
                            "AccessToken": "tok-guest",
                            "RefreshToken": "ref-guest",
                            "Scopes": ["full"]
                        }),
                    )
                }
                ("GET", p) if p.starts_with("/vpn/v2/logicals") => {
                    assert_eq!(
                        headers.get("x-pm-uid").map(String::as_str),
                        Some("uid-guest")
                    );
                    let pk1 = base64::engine::general_purpose::STANDARD.encode([1u8; 32]);
                    let pk2 = base64::engine::general_purpose::STANDARD.encode([2u8; 32]);
                    (
                        200,
                        json!({
                            "Code": 1000,
                            "LogicalServers": [
                                {
                                    "ID": "log-hi",
                                    "Name": "NL-FREE#20",
                                    "EntryCountry": "NL",
                                    "ExitCountry": "NL",
                                    "Domain": "node-nl-01.protonvpn.net",
                                    "Tier": 0,
                                    "Load": 80,
                                    "Score": 2.5,
                                    "Status": 1,
                                    "Servers": [
                                        {
                                            "ID": "srv-1a",
                                            "EntryIP": "185.159.157.10",
                                            "ExitIP": "185.159.157.11",
                                            "Domain": "node-nl-01.protonvpn.net",
                                            "Status": 1,
                                            "Label": "1",
                                            "X25519PublicKey": pk1
                                        }
                                    ]
                                },
                                {
                                    "ID": "log-lo",
                                    "Name": "NL-FREE#10",
                                    "EntryCountry": "NL",
                                    "ExitCountry": "NL",
                                    "Domain": "node-nl-01.protonvpn.net",
                                    "Tier": 0,
                                    "Load": 25,
                                    "Score": 1.1,
                                    "Status": 1,
                                    "Servers": [
                                        {
                                            "ID": "srv-1b",
                                            "EntryIP": "185.159.157.10",
                                            "ExitIP": "185.159.157.12",
                                            "Domain": "node-nl-01.protonvpn.net",
                                            "Status": 1,
                                            "Label": "2",
                                            "X25519PublicKey": pk1
                                        },
                                        {
                                            "ID": "srv-2",
                                            "EntryIP": "185.159.157.20",
                                            "Status": 1,
                                            "X25519PublicKey": pk2,
                                            "EntryPerProtocol": {
                                                "WireGuardUDP": {
                                                    "IPv4": "185.159.157.21",
                                                    "Ports": [443, 51820]
                                                }
                                            }
                                        }
                                    ]
                                },
                                {
                                    "ID": "log-off",
                                    "Name": "US-FREE#99",
                                    "EntryCountry": "US",
                                    "ExitCountry": "US",
                                    "Domain": "node-us-99.protonvpn.net",
                                    "Tier": 0,
                                    "Load": 10,
                                    "Score": 0.5,
                                    "Status": 0,
                                    "Servers": [
                                        {
                                            "ID": "srv-off",
                                            "EntryIP": "1.2.3.4",
                                            "Status": 0,
                                            "X25519PublicKey": pk2
                                        }
                                    ]
                                }
                            ]
                        }),
                    )
                }
                ("POST", "/vpn/v1/certificate") => {
                    let req: Value = serde_json::from_str(&body).unwrap();
                    assert_eq!(req["ClientPublicKeyMode"], "EC");
                    assert!(
                        req["ClientPublicKey"]
                            .as_str()
                            .unwrap()
                            .contains("BEGIN PUBLIC KEY")
                    );
                    (
                        200,
                        json!({
                            "Code": 1000,
                            "SerialNumber": "42",
                            "Certificate": crate::local_agent::PROTON_VPN_CA_PEM,
                            "RefreshTime": 1_900_000_000u64,
                            "ExpirationTime": 1_900_086_400u64,
                            "Mode": "session"
                        }),
                    )
                }
                _ => (404, json!({ "Code": 404, "Error": "not found" })),
            }
        })
        .await;

        let direct: OutboundRef = Arc::new(awgm_outbound::direct::DirectOutbound::new(
            "direct".to_string(),
            awgm_outbound::direct::DialOptions::default(),
        ));
        let client =
            ProtonApiClient::new_for_test(direct, base_url, Duration::from_secs(5)).unwrap();

        let session = client.create_guest_session(None).await.unwrap();
        assert_eq!(session.uid, "uid-guest");
        assert!(session.is_guest);

        let nodes = client
            .fetch_logicals(
                &session,
                &ProtonServerFilter {
                    country: Some("nl".to_string()),
                    max_tier: Some(0),
                    max_load: Some(90),
                    online_only: true,
                },
            )
            .await
            .unwrap();
        // Deduplicated `(185.159.157.10, pk1)` keeps Load=25 (`NL-FREE#10`) plus `(185.159.157.21, pk2)` port 443.
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].name, "NL-FREE#10");
        assert_eq!(nodes[0].load, 25);
        assert_eq!(nodes[0].port, 51820);
        assert_eq!(nodes[1].entry_ip, "185.159.157.21");
        assert_eq!(nodes[1].port, 443);

        let bundle = client
            .provision_tunnel(&session, &nodes[0], Some("keenetic-test"), None)
            .await
            .unwrap();
        assert_eq!(bundle.certificate.serial_number, "42");
        let ep = bundle.to_wireguard_endpoint_config(
            "proton-nl",
            Some("masque".to_string()),
            None,
            false,
        );
        assert_eq!(ep.endpoint_type, "wireguard");
        assert_eq!(ep.detour.as_deref(), Some("masque"));
        assert!(ep.private_key.is_none());
        assert_eq!(ep.peers[0].address.as_deref(), Some("185.159.157.10"));
        assert_eq!(ep.peers[0].port, Some(51820));
        let ep_with_key = bundle.to_wireguard_endpoint_config("proton-nl", None, None, true);
        assert!(ep_with_key.private_key.is_some());
    }

    #[tokio::test]
    async fn propagates_human_verification_challenge_and_accepts_hv_headers() {
        let base_url = spawn_mock_proton_server(|_method, path, headers, _body| {
            if path == "/auth/v4/sessions" {
                if headers
                    .get("x-pm-human-verification-token")
                    .map(String::as_str)
                    == Some("solved-tok")
                {
                    return (
                        200,
                        json!({
                            "Code": 1000,
                            "UID": "uid-hv",
                            "AccessToken": "tok-hv",
                            "RefreshToken": "ref-hv"
                        }),
                    );
                }
                return (
                    422,
                    json!({
                        "Code": 9001,
                        "Error": "Human verification required",
                        "Details": {
                            "HumanVerificationToken": "hv-tok+123",
                            "HumanVerificationMethods": ["captcha", "email"]
                        }
                    }),
                );
            }
            (
                200,
                json!({
                    "Code": 1000,
                    "UID": "uid-hv",
                    "AccessToken": "tok-hv",
                    "RefreshToken": "ref-hv"
                }),
            )
        })
        .await;

        let direct: OutboundRef = Arc::new(awgm_outbound::direct::DirectOutbound::new(
            "direct".to_string(),
            awgm_outbound::direct::DialOptions::default(),
        ));
        let client =
            ProtonApiClient::new_for_test(direct, base_url, Duration::from_secs(5)).unwrap();

        let err = client.create_guest_session(None).await.unwrap_err();
        match err {
            ProtonError::HumanVerification(ch) => {
                assert_eq!(ch.token, "hv-tok+123");
                assert_eq!(ch.methods, vec!["captcha", "email"]);
                assert_eq!(
                    ch.verification_url.as_deref(),
                    Some("https://verify.proton.me/?methods=captcha&token=hv-tok%2B123")
                );
            }
            other => panic!("expected HumanVerification error, got {other:?}"),
        }

        let session = client
            .create_guest_session(Some(&HumanVerificationHeaders {
                token_type: "captcha".to_string(),
                token: "solved-tok".to_string(),
            }))
            .await
            .unwrap();
        assert_eq!(session.uid, "uid-hv");
    }

    #[tokio::test]
    async fn srp_rejects_tampered_server_proof_and_2fa_refresh_succeed() {
        let modulus = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nW2z5HBi8RvsfYzZTS7qBaUxxPhsfHJFZpu3Kd6s1JafNrCCH9rfvPLrfuqocxWPgWDH2R8neK7PkNvjxto9TStuY5z7jAzWRvFWN9cQhAKkdWgy0JY6ywVn22+HFpF4cYesHrqFIKUPDMSSIlWjBVmEJZ/MusD44ZT29xcPrOqeZvwtCffKtGAIjLYPZIEbZKnDM1Dm3q2K/xS5h+xdhjnndhsrkwm9U9oyA2wxzSXFL+pdfj2fOdRwuR5nW0J2NFrq3kJjkRmpO/Genq1UW+TEknIWAb6VzJJJA244K/H8cnSx2+nSNZO3bbo6Ys228ruV9A8m6DhxmS+bihN3ttQ==\n-----BEGIN PGP SIGNATURE-----\nVersion: ProtonMail\nComment: https://protonmail.com\n\nwl4EARYIABAFAlwB1j0JEDUFhcTpUY8mAAD8CgEAnsFnF4cF0uSHKkXa1GIa\nGO86yMV4zDZEZcDSJo0fgr8A/AlupGN9EdHlsrZLmTA1vhIx+rOgxdEff28N\nkvNM7qIK\n=q6vu\n-----END PGP SIGNATURE-----";
        let srv_eph = "l13IQSVFBEV0ZZREuRQ4ZgP6OpGiIfIjbSDYQG3Yp39FkT2B/k3n1ZhwqrAdy+qvPPFq/le0b7UDtayoX4aOTJihoRvifas8Hr3icd9nAHqd0TUBbkZkT6Iy6UpzmirCXQtEhvGQIdOLuwvy+vZWh24G2ahBM75dAqwkP961EJMh67/I5PA5hJdQZjdPT5luCyVa7BS1d9ZdmuR0/VCjUOdJbYjgtIH7BQoZs+KacjhUN8gybu+fsycvTK3eC+9mCN2Y6GdsuCMuR3pFB0RF9eKae7cA6RbJfF1bjm0nNfWLXzgKguKBOeF3GEAsnCgK68q82/pq9etiUDizUlUBcA==";
        let bad_proof = base64::engine::general_purpose::STANDARD.encode([0xAAu8; 256]);

        let base_url = spawn_mock_proton_server(move |method, path, headers, body| {
            match (method.as_str(), path.as_str()) {
                ("POST", "/auth/v4/info") => (
                    200,
                    json!({
                        "Code": 1000,
                        "Version": 4,
                        "Salt": "yKlc5/CvObfoiw==",
                        "Modulus": modulus,
                        "ServerEphemeral": srv_eph,
                        "SRPSession": "sess-1"
                    }),
                ),
                ("POST", "/auth/v4") => {
                    let req: Value = serde_json::from_str(&body).unwrap();
                    assert_eq!(req["SRPSession"], "sess-1");
                    assert!(
                        req["ClientEphemeral"]
                            .as_str()
                            .is_some_and(|s| !s.is_empty())
                    );
                    assert!(req["ClientProof"].as_str().is_some_and(|s| !s.is_empty()));
                    (
                        200,
                        json!({
                            "Code": 1000,
                            "UID": "u1",
                            "AccessToken": "a1",
                            "RefreshToken": "r1",
                            "ServerProof": bad_proof
                        }),
                    )
                }
                ("POST", "/auth/v4/2fa") => {
                    assert_eq!(headers.get("x-pm-uid").map(String::as_str), Some("u-2fa"));
                    let req: Value = serde_json::from_str(&body).unwrap();
                    assert_eq!(req["TwoFactorCode"], "123456");
                    (200, json!({ "Code": 1000, "Scopes": ["full"] }))
                }
                ("POST", "/auth/v4/refresh") => {
                    // Must send x-pm-uid ONLY and omit expired Authorization: Bearer header
                    assert_eq!(headers.get("x-pm-uid").map(String::as_str), Some("u-2fa"));
                    assert!(
                        !headers.contains_key("authorization"),
                        "POST /auth/v4/refresh must omit Authorization: Bearer"
                    );
                    let req: Value = serde_json::from_str(&body).unwrap();
                    assert_eq!(req["RefreshToken"], "ref-old");
                    (
                        200,
                        json!({
                            "Code": 1000,
                            "UID": "u-2fa",
                            "AccessToken": "tok-new",
                            "RefreshToken": "ref-new"
                        }),
                    )
                }
                _ => (404, json!({ "Code": 404 })),
            }
        })
        .await;

        let direct: OutboundRef = Arc::new(awgm_outbound::direct::DirectOutbound::new(
            "direct".to_string(),
            awgm_outbound::direct::DialOptions::default(),
        ));
        let client =
            ProtonApiClient::new_for_test(direct, base_url, Duration::from_secs(5)).unwrap();

        let err = client
            .login_srp("alice", b"abc123", None)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("ServerProof mismatch"));

        let pending = ProtonSession {
            uid: "u-2fa".to_string(),
            access_token: Zeroizing::new("tok-old".to_string()),
            refresh_token: Zeroizing::new("ref-old".to_string()),
            is_guest: false,
            two_factor_required: true,
            two_factor_enabled_mask: 1,
            scopes: vec![],
        };
        let verified = client.submit_2fa(&pending, "123456").await.unwrap();
        assert!(!verified.two_factor_required);
        assert_eq!(verified.scopes, vec!["full"]);

        // FIDO2-only 2FA session (mask == 2) must be flagged two_factor_required and rejected by TOTP submit_2fa.
        let fido_only = ProtonSession {
            uid: "u-fido".to_string(),
            access_token: Zeroizing::new("tok-fido".to_string()),
            refresh_token: Zeroizing::new("ref-fido".to_string()),
            is_guest: false,
            two_factor_required: true,
            two_factor_enabled_mask: 2,
            scopes: vec![],
        };
        let fido_err = client.submit_2fa(&fido_only, "123456").await.unwrap_err();
        assert!(fido_err.to_string().contains("FIDO2"));

        let refreshed = client.refresh_session(&verified).await.unwrap();
        assert_eq!(refreshed.access_token(), "tok-new");
        assert_eq!(refreshed.refresh_token(), "ref-new");
    }

    #[tokio::test]
    async fn rejects_plaintext_base_url_in_production_constructor() {
        let direct: OutboundRef = Arc::new(awgm_outbound::direct::DirectOutbound::new(
            "direct".to_string(),
            awgm_outbound::direct::DialOptions::default(),
        ));
        let err = ProtonApiClient::new(
            direct,
            Some("http://vpn-api.proton.me".to_string()),
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert!(err.to_string().contains("https://"));
    }

    #[test]
    fn stream_parse_logicals_handles_gzip_and_clamps_overflowing_u8_fields() {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use std::io::Write as _;

        let pk = base64::engine::general_purpose::STANDARD.encode([9u8; 32]);
        let payload = json!({
            "Code": 1000,
            "LogicalServers": [
                {
                    "ID": "wrap-test",
                    "Name": "CH-OVERFLOW#1",
                    "EntryCountry": "CH",
                    "ExitCountry": "CH",
                    "Domain": "node-ch-01.protonvpn.net",
                    "Tier": 256,
                    "Load": 300,
                    "Score": 1.0,
                    "Status": 512,
                    "Servers": [{
                        "ID": "s-wrap",
                        "EntryIP": "185.159.158.1",
                        "Status": 512,
                        "X25519PublicKey": pk
                    }]
                },
                {
                    "ID": "good-test",
                    "Name": "CH-FREE#1",
                    "EntryCountry": "CH",
                    "ExitCountry": "CH",
                    "Domain": "node-ch-02.protonvpn.net",
                    "Tier": 0,
                    "Load": 15,
                    "Score": 0.8,
                    "Status": 1,
                    "Servers": [{
                        "ID": "s-good",
                        "EntryIP": "185.159.158.2",
                        "Status": 1,
                        "X25519PublicKey": pk
                    }]
                }
            ]
        });
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&serde_json::to_vec(&payload).unwrap())
            .unwrap();
        let gz = enc.finish().unwrap();

        let raw = RawHttpResponse {
            status: 200,
            headers: HashMap::new(),
            raw_body: Zeroizing::new(gz),
            is_gzip: true,
            max_decompressed_bytes: 1024 * 1024,
        };
        // max_tier=0 MUST filter out Tier=256 (clamped to 255, NOT wrapped to 0!)
        let free_only = stream_parse_logicals(
            raw.clone(),
            &ProtonServerFilter {
                country: Some("CH".into()),
                max_tier: Some(0),
                max_load: Some(50),
                online_only: true,
            },
        )
        .unwrap();
        assert_eq!(free_only.len(), 1);
        assert_eq!(free_only[0].name, "CH-FREE#1");

        // Unfiltered confirms Tier=256 -> 255, Load=300 -> 255, Status=512 -> 255
        let all = stream_parse_logicals(raw, &ProtonServerFilter::default()).unwrap();
        assert_eq!(all.len(), 2);
        let overflow = all.iter().find(|n| n.name == "CH-OVERFLOW#1").unwrap();
        assert_eq!(overflow.tier, 255);
        assert_eq!(overflow.load, 255);
        assert_eq!(overflow.status, 255);
    }

    #[test]
    fn stream_parse_logicals_handles_explicit_nulls_and_preserves_multi_tier_entries() {
        let pk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
        // Explicit JSON nulls in Load/Score/Ports/Servers must not abort parsing, and Tier 0 + Tier 2
        // logicals sharing the same (entry_ip, pubkey) must both survive unfiltered caching.
        let payload = json!({
            "Code": 1000,
            "LogicalServers": [
                {
                    "ID": "paid",
                    "Name": "NL#5",
                    "EntryCountry": "NL",
                    "ExitCountry": "NL",
                    "Domain": "node-nl-01.protonvpn.net",
                    "Tier": 2,
                    "Load": 10,
                    "Score": 0.5,
                    "Status": 1,
                    "Servers": [{
                        "ID": "s-paid",
                        "EntryIP": "185.159.157.50",
                        "Status": 1,
                        "X25519PublicKey": pk,
                        "EntryPerProtocol": {
                            "WireGuardUDP": { "IPv4": "185.159.157.50", "Ports": null }
                        }
                    }]
                },
                {
                    "ID": "free",
                    "Name": "NL-FREE#10",
                    "EntryCountry": "NL",
                    "ExitCountry": "NL",
                    "Domain": "node-nl-01.protonvpn.net",
                    "Tier": 0,
                    "Load": null,
                    "Score": null,
                    "Features": null,
                    "Status": 1,
                    "Servers": [{
                        "ID": "s-free",
                        "EntryIP": "185.159.157.50",
                        "Status": 1,
                        "X25519PublicKey": pk
                    }]
                },
                {
                    "ID": "null-servers",
                    "Name": "US#1",
                    "Status": 1,
                    "Servers": null
                }
            ]
        });
        let raw = RawHttpResponse {
            status: 200,
            headers: HashMap::new(),
            raw_body: Zeroizing::new(serde_json::to_vec(&payload).unwrap()),
            is_gzip: false,
            max_decompressed_bytes: 1024 * 1024,
        };
        let nodes = stream_parse_logicals(raw, &ProtonServerFilter::default()).unwrap();
        assert_eq!(nodes.len(), 2);
        assert!(
            nodes
                .iter()
                .any(|n| n.name == "NL#5" && n.tier == 2 && n.port == 51820)
        );
        assert!(
            nodes
                .iter()
                .any(|n| n.name == "NL-FREE#10" && n.tier == 0 && n.load == 100)
        );

        // Explicit `"LogicalServers": null` on a Code 9001 error envelope must report HumanVerification,
        // NOT a serde deserialization error.
        let err_payload = json!({
            "Code": 9001,
            "Error": "Human verification required",
            "Details": {
                "HumanVerificationToken": "tok-null",
                "HumanVerificationMethods": ["captcha"]
            },
            "LogicalServers": null
        });
        let raw_err = RawHttpResponse {
            status: 422,
            headers: HashMap::new(),
            raw_body: Zeroizing::new(serde_json::to_vec(&err_payload).unwrap()),
            is_gzip: false,
            max_decompressed_bytes: 1024 * 1024,
        };
        assert!(matches!(
            stream_parse_logicals(raw_err, &ProtonServerFilter::default()),
            Err(ProtonError::HumanVerification(_))
        ));
    }

    #[test]
    fn proton_hv_debug_redacts_and_secret_json_guard_wipes_nested_details() {
        let ch = HumanVerificationChallenge {
            token: "hv-secret-token-123".into(),
            methods: vec!["captcha".into()],
            verification_url: Some("https://verify.proton.me/?token=hv-secret-token-123".into()),
        };
        let ch_dbg = format!("{ch:?}");
        assert!(!ch_dbg.contains("hv-secret-token-123"), "{ch_dbg}");
        assert!(ch_dbg.contains("<redacted>"), "{ch_dbg}");

        let hdrs = HumanVerificationHeaders {
            token_type: "captcha".into(),
            token: "hv-solution-secret-456".into(),
        };
        let hdrs_dbg = format!("{hdrs:?}");
        assert!(!hdrs_dbg.contains("hv-solution-secret-456"), "{hdrs_dbg}");
        assert!(hdrs_dbg.contains("<redacted>"), "{hdrs_dbg}");

        let mut v = json!({
            "Code": 9001,
            "AccessToken": "acc-secret",
            "RefreshToken": "ref-secret",
            "ServerProof": "proof-secret",
            "SRPSession": "srp-secret",
            "Details": {
                "HumanVerificationToken": "nested-hv-secret",
                "HumanVerificationMethods": ["captcha"]
            }
        });
        zeroize_proton_json_secrets(&mut v);
        assert_eq!(v["AccessToken"].as_str(), Some(""));
        assert_eq!(v["RefreshToken"].as_str(), Some(""));
        assert_eq!(v["ServerProof"].as_str(), Some(""));
        assert_eq!(v["SRPSession"].as_str(), Some(""));
        assert_eq!(v["Details"]["HumanVerificationToken"].as_str(), Some(""));
    }
}
