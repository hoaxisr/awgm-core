//! In-memory ProtonVPN LocalAgent (`10.2.0.1:65432`) mTLS client over any `OutboundRef`.
//!
//! Wire protocol (verified against Proton's `local-agent` specification):
//! - Transport: TLS 1.3 (or 1.2) mutual-TLS TCP connection to `10.2.0.1:65432` inside the WireGuard tunnel.
//! - Server auth: verified against Proton's pinned VPN CA (`vpn_ca.pem`) with server DNS SNI.
//! - Client auth: Ed25519 leaf certificate from `POST /vpn/v1/certificate` + matching `ProtonKeyPair`.
//! - Framing: 4-byte BIG-ENDIAN unsigned length prefix (`1..=32768`) followed by UTF-8 JSON object.
//! - Because `LocalAgentClient` connects via `OutboundRef::dial_tcp`, it operates completely in-memory
//!   over `WireGuardOutbound`'s `VirtualIpStack` with zero kernel TUN requirement.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use ed25519_dalek::{Signer as _, SigningKey};
use rustls::client::ResolvesClientCert;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::sign::{CertifiedKey, Signer as RustlsSigner, SigningKey as RustlsSigningKey};
use rustls::{ClientConfig, RootCertStore, SignatureAlgorithm, SignatureScheme};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use zeroize::Zeroizing;

use awgm_proto::{OutboundRef, ProxyStream, TargetAddr};

use crate::keys::ProtonKeyPair;

pub const LOCAL_AGENT_IP: Ipv4Addr = Ipv4Addr::new(10, 2, 0, 1);
pub const LOCAL_AGENT_PORT: u16 = 65432;
pub const MAX_LOCAL_AGENT_FRAME_BYTES: usize = 32 * 1024;
pub const PROTON_VPN_CA_PEM: &str = include_str!("vpn_ca.pem");

/// Expected SHA-256 DER fingerprints of the two official ProtonVPN root certificates in `vpn_ca.pem`.
pub const EXPECTED_PROTON_CA_SHA256: [&str; 2] = [
    "474792c86ca0e72f6c04ea87cbfd499da38c58f4466e7b258cdf67da34656e31",
    "a3705cd0790c8a665ae7e8e4269974c2ee318aed03cf0c7e860c2228cf17e4ab",
];

/// Feature configuration payload sent in `{"features-set": { ... }}`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LocalAgentFeatures {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bouncing: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub netshield_level: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub moderate_nat: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub randomized_nat: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub safe_mode: Option<bool>,
}

impl LocalAgentFeatures {
    pub fn is_empty(&self) -> bool {
        self.bouncing.is_none()
            && self.netshield_level.is_none()
            && self.moderate_nat.is_none()
            && self.randomized_nat.is_none()
            && self.safe_mode.is_none()
    }

    fn to_wire_json(&self) -> Value {
        let mut map = Map::new();
        if let Some(ref b) = self.bouncing {
            map.insert("bouncing".to_string(), Value::String(b.clone()));
        }
        if let Some(lvl) = self.netshield_level {
            map.insert("netshield-level".to_string(), json!(lvl));
        }
        if let Some(v) = self.moderate_nat {
            map.insert("moderate-nat".to_string(), Value::Bool(v));
        }
        if let Some(v) = self.randomized_nat {
            map.insert("randomized-nat".to_string(), Value::Bool(v));
        }
        if let Some(v) = self.safe_mode {
            map.insert("safe-mode".to_string(), Value::Bool(v));
        }
        Value::Object(map)
    }
}

/// Parsed LocalAgent status frame (`{"status": { ... }}`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalAgentStatus {
    pub state: String,
    pub features: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connection_details: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<u64>,
    pub reason_final: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason_description: Option<String>,
    /// True when the server reports a certificate expiration / refresh reason (`86101..=86106`).
    pub needs_cert_refresh: bool,
}

impl LocalAgentStatus {
    fn from_status_obj(obj: &Value) -> Result<Self> {
        let state = obj
            .get("state")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("LocalAgent status frame missing 'state'"))?
            .to_string();
        let features = obj.get("features").cloned().unwrap_or_else(|| json!({}));
        let connection_details = obj.get("connection-details").cloned();
        let reason = obj.get("reason");
        let reason_code = reason.and_then(|r| r.get("code")).and_then(Value::as_u64);
        let reason_final = reason
            .and_then(|r| r.get("final"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let reason_description = reason
            .and_then(|r| r.get("description"))
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let needs_cert_refresh = reason_code.is_some_and(|c| (86101..=86106).contains(&c));

        Ok(Self {
            state,
            features,
            connection_details,
            reason_code,
            reason_final,
            reason_description,
            needs_cert_refresh,
        })
    }
}

// ---- Pure-Rust Ed25519 rustls client cert signer (works on both rustls-rustcrypto & aws-lc) ----

struct Ed25519RustlsSigner {
    seed: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for Ed25519RustlsSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Ed25519RustlsSigner(<redacted>)")
    }
}

impl RustlsSigner for Ed25519RustlsSigner {
    fn sign(&self, message: &[u8]) -> std::result::Result<Vec<u8>, rustls::Error> {
        let signing = SigningKey::from_bytes(&self.seed);
        Ok(signing.sign(message).to_bytes().to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

struct Ed25519ClientSigningKey {
    seed: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for Ed25519ClientSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Ed25519ClientSigningKey(<redacted>)")
    }
}

impl RustlsSigningKey for Ed25519ClientSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn RustlsSigner>> {
        if offered.contains(&SignatureScheme::ED25519) {
            Some(Box::new(Ed25519RustlsSigner {
                seed: self.seed.clone(),
            }))
        } else {
            None
        }
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ED25519
    }
}

struct StaticEd25519ClientCertResolver {
    cert_chain: Vec<CertificateDer<'static>>,
    key: Arc<dyn RustlsSigningKey>,
}

impl std::fmt::Debug for StaticEd25519ClientCertResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StaticEd25519ClientCertResolver")
    }
}

impl ResolvesClientCert for StaticEd25519ClientCertResolver {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        if !sigschemes.contains(&SignatureScheme::ED25519) {
            return None;
        }
        Some(Arc::new(CertifiedKey::new(
            self.cert_chain.clone(),
            Arc::clone(&self.key),
        )))
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// Builds a strict mTLS `rustls::ClientConfig` pinned to `ca_pem` with Ed25519 client authentication.
pub fn build_local_agent_tls_config(
    client_cert_pem: &str,
    keypair: &ProtonKeyPair,
    ca_pem: &str,
) -> Result<Arc<ClientConfig>> {
    let ca_certs = awgm_crypto::tls::parse_pem_certificates(ca_pem)
        .context("parse Proton LocalAgent CA PEM")?;
    if ca_certs.is_empty() {
        bail!("Proton LocalAgent CA bundle is empty");
    }
    let mut store = RootCertStore::empty();
    let (ok, ignored) = store.add_parsable_certificates(ca_certs);
    if ok == 0 {
        bail!("no usable X.509 CA certificates in Proton LocalAgent CA bundle (ignored {ignored})");
    }

    let client_chain = awgm_crypto::tls::parse_pem_certificates(client_cert_pem)
        .context("parse Proton client certificate PEM")?;
    if client_chain.is_empty() {
        bail!("Proton client certificate PEM contained no CERTIFICATE blocks");
    }

    let signer: Arc<dyn RustlsSigningKey> = Arc::new(Ed25519ClientSigningKey {
        seed: keypair.ed25519_seed(),
    });
    let resolver = Arc::new(StaticEd25519ClientCertResolver {
        cert_chain: client_chain,
        key: signer,
    });

    let cfg = ClientConfig::builder_with_provider(awgm_crypto::tls::crypto_provider())
        .with_safe_default_protocol_versions()
        .context("build rustls protocol versions for LocalAgent")?
        .with_root_certificates(store)
        .with_client_cert_resolver(resolver);

    Ok(Arc::new(cfg))
}

/// Writes a 4-byte BIG-ENDIAN length-prefixed JSON frame (`1..=MAX_LOCAL_AGENT_FRAME_BYTES`).
pub async fn write_agent_frame<W: AsyncWrite + Unpin>(writer: &mut W, msg: &Value) -> Result<()> {
    let payload = serde_json::to_vec(msg).context("serialize LocalAgent JSON frame")?;
    if payload.is_empty() || payload.len() > MAX_LOCAL_AGENT_FRAME_BYTES {
        bail!(
            "LocalAgent outgoing frame size {} out of bounds (1..={MAX_LOCAL_AGENT_FRAME_BYTES})",
            payload.len()
        );
    }
    let len_be = (payload.len() as u32).to_be_bytes();
    writer
        .write_all(&len_be)
        .await
        .context("write LocalAgent frame length")?;
    writer
        .write_all(&payload)
        .await
        .context("write LocalAgent frame payload")?;
    writer.flush().await.context("flush LocalAgent frame")?;
    Ok(())
}

/// Reads a 4-byte BIG-ENDIAN length-prefixed JSON frame (`1..=MAX_LOCAL_AGENT_FRAME_BYTES`).
pub async fn read_agent_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Value> {
    let mut len_be = [0u8; 4];
    reader
        .read_exact(&mut len_be)
        .await
        .context("read LocalAgent frame length")?;
    let frame_len = u32::from_be_bytes(len_be) as usize;
    if frame_len == 0 || frame_len > MAX_LOCAL_AGENT_FRAME_BYTES {
        bail!(
            "LocalAgent incoming frame length {frame_len} out of bounds (1..={MAX_LOCAL_AGENT_FRAME_BYTES})"
        );
    }
    let mut buf = vec![0u8; frame_len];
    reader
        .read_exact(&mut buf)
        .await
        .context("read LocalAgent frame payload")?;
    serde_json::from_slice(&buf).context("parse LocalAgent JSON frame")
}

/// Validates and parses a Proton LocalAgent TLS SNI, enforcing a valid DNS hostname
/// (rejecting empty strings, IP literals, port suffixes, and malformed DNS labels).
pub fn parse_local_agent_sni(server_sni: &str) -> Result<ServerName<'static>> {
    let sni_clean = server_sni.trim();
    if sni_clean.is_empty() {
        bail!("LocalAgent TLS SNI cannot be empty");
    }
    let sni = ServerName::try_from(sni_clean.to_string())
        .map_err(|_| anyhow::anyhow!("invalid LocalAgent TLS SNI '{sni_clean}'"))?;
    if !matches!(sni, ServerName::DnsName(_)) {
        bail!("LocalAgent TLS SNI must be a server DNS hostname (got '{sni_clean}')");
    }
    Ok(sni)
}

/// Validates that `server_sni` is a valid DNS hostname accepted by `LocalAgentClient::connect`.
pub fn validate_local_agent_sni(server_sni: &str) -> Result<()> {
    parse_local_agent_sni(server_sni).map(|_| ())
}

/// Connected mTLS Proton LocalAgent session running over any `OutboundRef` (such as a `WireGuardOutbound`).
pub struct LocalAgentClient {
    stream: TlsStream<ProxyStream>,
}

impl LocalAgentClient {
    /// Connects to Proton LocalAgent (`10.2.0.1:65432`) via `outbound.dial_tcp` with pinned `vpn_ca.pem`
    /// and Ed25519 client mTLS authentication.
    pub async fn connect(
        outbound: OutboundRef,
        server_sni: &str,
        client_cert_pem: &str,
        keypair: &ProtonKeyPair,
        timeout: Duration,
    ) -> Result<Self> {
        let sni = parse_local_agent_sni(server_sni)?;
        let tls_cfg = build_local_agent_tls_config(client_cert_pem, keypair, PROTON_VPN_CA_PEM)?;
        let addr = SocketAddr::new(IpAddr::V4(LOCAL_AGENT_IP), LOCAL_AGENT_PORT);
        Self::connect_with_config(outbound, addr, sni, tls_cfg, timeout).await
    }

    pub(crate) async fn connect_with_config(
        outbound: OutboundRef,
        addr: SocketAddr,
        sni: ServerName<'static>,
        tls_cfg: Arc<ClientConfig>,
        timeout: Duration,
    ) -> Result<Self> {
        let target = TargetAddr::Ip(addr);
        let fut = async {
            let tcp = outbound
                .dial_tcp(&target)
                .await
                .with_context(|| format!("dial LocalAgent {addr} via '{}'", outbound.tag()))?;
            let connector = TlsConnector::from(tls_cfg);
            let stream = connector
                .connect(sni, tcp)
                .await
                .context("LocalAgent mTLS handshake failed")?;
            Ok::<_, anyhow::Error>(Self { stream })
        };
        tokio::time::timeout(timeout, fut)
            .await
            .context("LocalAgent connect timed out")?
    }

    /// Queries LocalAgent status (`{"status-get":{"features-statistics":false}}`).
    pub async fn get_status(&mut self, timeout: Duration) -> Result<LocalAgentStatus> {
        let req = json!({
            "status-get": {
                "features-statistics": false
            }
        });
        tokio::time::timeout(timeout, async {
            write_agent_frame(&mut self.stream, &req).await?;
            self.read_next_status().await
        })
        .await
        .context("LocalAgent status-get timed out")?
    }

    /// Applies LocalAgent features (`{"features-set": { ... }}`) and returns the resulting status.
    pub async fn set_features(
        &mut self,
        features: &LocalAgentFeatures,
        timeout: Duration,
    ) -> Result<LocalAgentStatus> {
        if features.is_empty() {
            return self.get_status(timeout).await;
        }
        let req = json!({
            "features-set": features.to_wire_json()
        });
        tokio::time::timeout(timeout, async {
            write_agent_frame(&mut self.stream, &req).await?;
            self.read_next_status().await
        })
        .await
        .context("LocalAgent features-set timed out")?
    }

    async fn read_next_status(&mut self) -> Result<LocalAgentStatus> {
        for _ in 0..8 {
            let frame = read_agent_frame(&mut self.stream).await?;
            if let Some(status_obj) = frame.get("status") {
                return LocalAgentStatus::from_status_obj(status_obj);
            }
            if let Some(err_obj) = frame.get("error") {
                let code = err_obj.get("code").and_then(Value::as_u64).unwrap_or(0);
                let desc = err_obj
                    .get("description")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown LocalAgent error");
                bail!("LocalAgent error (code {code}): {desc}");
            }
        }
        bail!("LocalAgent did not return a status frame within 8 messages")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::ServerConfig;
    use rustls::server::WebPkiClientVerifier;
    use sha2::{Digest, Sha256};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    #[test]
    fn pinned_proton_ca_bundle_matches_exact_sha256_fingerprints() {
        let certs = awgm_crypto::tls::parse_pem_certificates(PROTON_VPN_CA_PEM).unwrap();
        assert_eq!(certs.len(), 2, "expected 2 official ProtonVPN root CAs");

        let mut hashes: Vec<String> = certs
            .iter()
            .map(|c| hex::encode(Sha256::digest(c.as_ref())))
            .collect();
        hashes.sort();

        let mut expected: Vec<String> = EXPECTED_PROTON_CA_SHA256
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        expected.sort();
        assert_eq!(hashes, expected);

        let mut store = RootCertStore::empty();
        let (ok, ignored) = store.add_parsable_certificates(certs);
        assert_eq!(ok, 2);
        assert_eq!(ignored, 0);

        // Verify WebPKI server verifier builds cleanly with the active CryptoProvider.
        let _verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(store),
            awgm_crypto::tls::crypto_provider(),
        )
        .build()
        .unwrap();
    }

    #[tokio::test]
    async fn frame_roundtrip_and_oversize_rejection() {
        let (mut a, mut b) = tokio::io::duplex(64 * 1024);
        let msg = json!({"status-get": {"features-statistics": false}});
        write_agent_frame(&mut a, &msg).await.unwrap();
        let got = read_agent_frame(&mut b).await.unwrap();
        assert_eq!(got, msg);

        // Oversized incoming frame length (> 32 KiB) must be rejected immediately.
        let too_big = ((MAX_LOCAL_AGENT_FRAME_BYTES as u32) + 1).to_be_bytes();
        a.write_all(&too_big).await.unwrap();
        let err = read_agent_frame(&mut b).await.unwrap_err();
        assert!(err.to_string().contains("out of bounds"));

        // Zero-length frame must also be rejected.
        let (mut c, mut d) = tokio::io::duplex(64);
        c.write_all(&0u32.to_be_bytes()).await.unwrap();
        assert!(read_agent_frame(&mut d).await.is_err());
    }

    // Minimal pure-Rust X.509 v3 Ed25519 certificate builder for deterministic loopback mTLS tests.
    fn der_len(len: usize) -> Vec<u8> {
        if len < 0x80 {
            vec![len as u8]
        } else if len < 0x100 {
            vec![0x81, len as u8]
        } else {
            let b = (len as u16).to_be_bytes();
            vec![0x82, b[0], b[1]]
        }
    }

    fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + 3 + val.len());
        out.push(tag);
        out.extend_from_slice(&der_len(val.len()));
        out.extend_from_slice(val);
        out
    }

    fn build_ed25519_cert(
        subject_cn: &str,
        issuer_cn: &str,
        subject_pub: &[u8; 32],
        issuer_key: &SigningKey,
        is_ca: bool,
        san_dns: Option<&str>,
        serial: u8,
    ) -> CertificateDer<'static> {
        let oid_ed25519 = [0x06, 0x03, 0x2b, 0x65, 0x70];
        let alg_id = der_tlv(0x30, &oid_ed25519);

        let name = |cn: &str| {
            let oid_cn = [0x06, 0x03, 0x55, 0x04, 0x03];
            let mut atv = Vec::new();
            atv.extend_from_slice(&oid_cn);
            atv.extend_from_slice(&der_tlv(0x0c, cn.as_bytes()));
            let set = der_tlv(0x31, &der_tlv(0x30, &atv));
            der_tlv(0x30, &set)
        };

        let mut validity = Vec::new();
        validity.extend_from_slice(&der_tlv(0x17, b"240101000000Z"));
        validity.extend_from_slice(&der_tlv(0x17, b"350101000000Z"));
        let validity_seq = der_tlv(0x30, &validity);

        let mut spki_pub = Vec::with_capacity(33);
        spki_pub.push(0x00);
        spki_pub.extend_from_slice(subject_pub);
        let mut spki = Vec::new();
        spki.extend_from_slice(&alg_id);
        spki.extend_from_slice(&der_tlv(0x03, &spki_pub));
        let spki_seq = der_tlv(0x30, &spki);

        let mut exts = Vec::new();
        // BasicConstraints (2.5.29.19)
        let bc_val = if is_ca {
            der_tlv(0x30, &[0x01, 0x01, 0xff])
        } else {
            der_tlv(0x30, &[])
        };
        let mut bc_ext = Vec::new();
        bc_ext.extend_from_slice(&[0x06, 0x03, 0x55, 0x1d, 0x13]);
        bc_ext.extend_from_slice(&[0x01, 0x01, 0xff]); // critical = true
        bc_ext.extend_from_slice(&der_tlv(0x04, &bc_val));
        exts.extend_from_slice(&der_tlv(0x30, &bc_ext));

        if let Some(dns) = san_dns {
            // SubjectAltName (2.5.29.17) dNSName [2]
            let san_seq = der_tlv(0x30, &der_tlv(0x82, dns.as_bytes()));
            let mut san_ext = Vec::new();
            san_ext.extend_from_slice(&[0x06, 0x03, 0x55, 0x1d, 0x11]);
            san_ext.extend_from_slice(&der_tlv(0x04, &san_seq));
            exts.extend_from_slice(&der_tlv(0x30, &san_ext));
        }

        let mut tbs = Vec::new();
        tbs.extend_from_slice(&der_tlv(0xa0, &der_tlv(0x02, &[0x02]))); // v3
        tbs.extend_from_slice(&der_tlv(0x02, &[serial]));
        tbs.extend_from_slice(&alg_id);
        tbs.extend_from_slice(&name(issuer_cn));
        tbs.extend_from_slice(&validity_seq);
        tbs.extend_from_slice(&name(subject_cn));
        tbs.extend_from_slice(&spki_seq);
        tbs.extend_from_slice(&der_tlv(0xa3, &der_tlv(0x30, &exts)));
        let tbs_seq = der_tlv(0x30, &tbs);

        let sig = issuer_key.sign(&tbs_seq).to_bytes();
        let mut sig_bits = Vec::with_capacity(65);
        sig_bits.push(0x00);
        sig_bits.extend_from_slice(&sig);

        let mut cert = Vec::new();
        cert.extend_from_slice(&tbs_seq);
        cert.extend_from_slice(&alg_id);
        cert.extend_from_slice(&der_tlv(0x03, &sig_bits));
        CertificateDer::from(der_tlv(0x30, &cert))
    }

    #[tokio::test]
    async fn full_loopback_mtls_local_agent_status_and_features() {
        let ca_kp = ProtonKeyPair::from_ed25519_seed([0x11u8; 32]);
        let srv_kp = ProtonKeyPair::from_ed25519_seed([0x22u8; 32]);
        let cli_kp = ProtonKeyPair::from_ed25519_seed([0x33u8; 32]);

        let ca_key = SigningKey::from_bytes(&ca_kp.ed25519_seed());
        let srv_key = SigningKey::from_bytes(&srv_kp.ed25519_seed());
        let cli_key = SigningKey::from_bytes(&cli_kp.ed25519_seed());

        let ca_cert = build_ed25519_cert(
            "Test Proton Root CA",
            "Test Proton Root CA",
            &ca_key.verifying_key().to_bytes(),
            &ca_key,
            true,
            None,
            1,
        );
        let srv_cert = build_ed25519_cert(
            "node-no-01.protonvpn.net",
            "Test Proton Root CA",
            &srv_key.verifying_key().to_bytes(),
            &ca_key,
            false,
            Some("node-no-01.protonvpn.net"),
            2,
        );
        let cli_cert = build_ed25519_cert(
            "proton-client",
            "Test Proton Root CA",
            &cli_key.verifying_key().to_bytes(),
            &ca_key,
            false,
            None,
            3,
        );

        let ca_pem = crate::keys::encode_pem("CERTIFICATE", ca_cert.as_ref());
        let cli_pem = crate::keys::encode_pem("CERTIFICATE", cli_cert.as_ref());

        // Configure mock LocalAgent server requiring valid Ed25519 client certificate signed by CA.
        let mut client_roots = RootCertStore::empty();
        client_roots.add(ca_cert.clone()).unwrap();
        let client_verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(client_roots),
            awgm_crypto::tls::crypto_provider(),
        )
        .build()
        .unwrap();

        let srv_signer: Arc<dyn RustlsSigningKey> = Arc::new(Ed25519ClientSigningKey {
            seed: srv_kp.ed25519_seed(),
        });
        let srv_certified = Arc::new(CertifiedKey::new(vec![srv_cert], srv_signer));

        #[derive(Debug)]
        struct SingleServerCert(Arc<CertifiedKey>);
        impl rustls::server::ResolvesServerCert for SingleServerCert {
            fn resolve(
                &self,
                _client_hello: rustls::server::ClientHello<'_>,
            ) -> Option<Arc<CertifiedKey>> {
                Some(Arc::clone(&self.0))
            }
        }

        let server_cfg = ServerConfig::builder_with_provider(awgm_crypto::tls::crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(client_verifier)
            .with_cert_resolver(Arc::new(SingleServerCert(srv_certified)));
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            // Request 1: status-get
            let req1 = read_agent_frame(&mut tls).await.unwrap();
            assert!(req1.get("status-get").is_some());
            write_agent_frame(
                &mut tls,
                &json!({
                    "status": {
                        "state": "connected",
                        "features": { "netshield-level": 2 },
                        "connection-details": { "device-ip": "10.2.0.2", "server-ipv4": "185.159.157.10" }
                    }
                }),
            )
            .await
            .unwrap();

            // Request 2: features-set returning hard-jailed reason 86101 (cert expired)
            let req2 = read_agent_frame(&mut tls).await.unwrap();
            assert_eq!(req2["features-set"]["bouncing"], "2");
            assert_eq!(req2["features-set"]["netshield-level"], 1);
            write_agent_frame(
                &mut tls,
                &json!({
                    "status": {
                        "state": "hard-jailed",
                        "features": { "bouncing": "2", "netshield-level": 1 },
                        "reason": {
                            "code": 86101,
                            "final": false,
                            "description": "certificate expired"
                        }
                    }
                }),
            )
            .await
            .unwrap();
        });

        let direct: OutboundRef = Arc::new(awgm_outbound::direct::DirectOutbound::new(
            "direct".to_string(),
            awgm_outbound::direct::DialOptions::default(),
        ));
        let tls_cfg = build_local_agent_tls_config(&cli_pem, &cli_kp, &ca_pem).unwrap();
        let sni = ServerName::try_from("node-no-01.protonvpn.net".to_string()).unwrap();

        let mut client = LocalAgentClient::connect_with_config(
            direct,
            addr,
            sni,
            tls_cfg,
            Duration::from_secs(5),
        )
        .await
        .unwrap();

        let st1 = client.get_status(Duration::from_secs(5)).await.unwrap();
        assert_eq!(st1.state, "connected");
        assert!(!st1.needs_cert_refresh);
        assert_eq!(st1.features["netshield-level"], 2);

        let st2 = client
            .set_features(
                &LocalAgentFeatures {
                    bouncing: Some("2".to_string()),
                    netshield_level: Some(1),
                    moderate_nat: None,
                    randomized_nat: None,
                    safe_mode: None,
                },
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert_eq!(st2.state, "hard-jailed");
        assert_eq!(st2.reason_code, Some(86101));
        assert!(st2.needs_cert_refresh);
    }
}
