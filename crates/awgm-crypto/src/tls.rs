#[cfg(not(any(feature = "aws-lc", feature = "pure-rust-tls")))]
compile_error!("awgm-crypto requires either the `pure-rust-tls` or `aws-lc` feature");

use std::io;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use base64::Engine;
use p256::ecdsa::{
    Signature as P256Signature, SigningKey as P256SigningKey, signature::Signer as _,
};
use rustls::client::ResolvesClientCert;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::sign::{CertifiedKey, Signer as RustlsSigner, SigningKey as RustlsSigningKey};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as TlsError, RootCertStore, SignatureAlgorithm,
    SignatureScheme,
};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

static CRYPTO_PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
static ROOT_STORE: OnceLock<Arc<RootCertStore>> = OnceLock::new();
static CPU_HAS_AES_HW: OnceLock<bool> = OnceLock::new();
static SHARED_HTTP1_TLS: OnceLock<Arc<ClientConfig>> = OnceLock::new();

/// Runtime detection of hardware AES + carryless-multiply (GHASH/PMULL) instructions.
///
/// Mirrors Chrome/BoringSSL (`EVP_has_aes_hardware()`), Go `crypto/tls` (`hasGCMAsm`), and
/// `tunvless` (`cpu_has_aes()`):
/// - `x86` / `x86_64`: checks CPUID `aes` + `pclmulqdq`.
/// - `aarch64`: checks kernel `AT_HWCAP` for BOTH `aes` and `pmull` (safe on Cortex-A53 cores
///   without ARMv8 Crypto Extensions; avoids SIGILL and prefers NEON ChaCha20 there).
/// - `mips` / `mipsel` / 32-bit ARM / RISC-V: always `false`.
///
/// Optional override `AWGM_CIPHER=aes|chacha` allows A/B benchmarking on live routers.
pub fn cpu_has_aes_hw() -> bool {
    *CPU_HAS_AES_HW.get_or_init(|| {
        if let Ok(val) = std::env::var("AWGM_CIPHER") {
            let v = val.trim();
            if v.eq_ignore_ascii_case("aes") {
                return true;
            }
            if v.eq_ignore_ascii_case("chacha") {
                return false;
            }
        }
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        {
            std::is_x86_feature_detected!("aes") && std::is_x86_feature_detected!("pclmulqdq")
        }
        #[cfg(target_arch = "aarch64")]
        {
            std::arch::is_aarch64_feature_detected!("aes")
                && std::arch::is_aarch64_feature_detected!("pmull")
        }
        #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
        {
            false
        }
    })
}

/// Returns `true` on CPUs without hardware AES-GCM acceleration (MIPS/MIPSEL, ARM32, RISC-V,
/// and AArch64 SoCs lacking ARMv8 Crypto Extensions), where ChaCha20-Poly1305 is 2–6× faster
/// than software AES-GCM.
#[inline]
pub fn prefer_chacha20_cipher() -> bool {
    !cpu_has_aes_hw()
}

fn cipher_suite_rank(cs: rustls::SupportedCipherSuite, prefer_chacha20: bool) -> u8 {
    use rustls::{CipherSuite, SupportedCipherSuite};
    let suite = cs.suite();
    let fallback = if matches!(cs, SupportedCipherSuite::Tls13(_)) {
        3
    } else {
        15
    };
    if prefer_chacha20 {
        match suite {
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256 => 0,
            CipherSuite::TLS13_AES_128_GCM_SHA256 => 1,
            CipherSuite::TLS13_AES_256_GCM_SHA384 => 2,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 => 4,
            CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 => 5,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 => 6,
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 => 7,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 => 8,
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 => 9,
            _ => fallback,
        }
    } else {
        match suite {
            CipherSuite::TLS13_AES_128_GCM_SHA256 => 0,
            CipherSuite::TLS13_AES_256_GCM_SHA384 => 1,
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256 => 2,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 => 4,
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 => 5,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 => 6,
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 => 7,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 => 8,
            CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 => 9,
            _ => fallback,
        }
    }
}

pub(crate) fn order_provider_cipher_suites(
    suites: &mut [rustls::SupportedCipherSuite],
    prefer_chacha20: bool,
) {
    suites.sort_by_key(|cs| cipher_suite_rank(*cs, prefer_chacha20));
}

fn kx_group_rank(name: rustls::NamedGroup) -> u8 {
    match name {
        rustls::NamedGroup::X25519MLKEM768 => 0,
        rustls::NamedGroup::X25519 => 1,
        rustls::NamedGroup::secp256r1 => 2,
        rustls::NamedGroup::secp384r1 => 3,
        _ => 4,
    }
}

pub(crate) fn order_provider_kx_groups(
    groups: &mut [&'static dyn rustls::crypto::SupportedKxGroup],
) {
    groups.sort_by_key(|g| kx_group_rank(g.name()));
}

/// Returns the active `rustls::crypto::CryptoProvider`:
/// - When built with `--features aws-lc`: AWS-LC / BoringSSL hardware assembly backend
///   (ARMv8-CE AES-GCM/PMULL/SHA256, NEON ChaCha20-Poly1305, X25519MLKEM768 PQ, native QUIC HP/AEAD),
///   ordered with AES-128-GCM before AES-256-GCM (or ChaCha20 first on non-AES-CE CPUs) and X25519 before P-384.
/// - Otherwise: 100% pure-Rust RustCrypto provider with pure-Rust QUIC header & packet protection.
pub fn crypto_provider() -> Arc<CryptoProvider> {
    Arc::clone(CRYPTO_PROVIDER.get_or_init(|| {
        #[cfg(feature = "aws-lc")]
        {
            let mut prov = rustls::crypto::aws_lc_rs::default_provider();
            order_provider_cipher_suites(&mut prov.cipher_suites, prefer_chacha20_cipher());
            order_provider_kx_groups(&mut prov.kx_groups);
            Arc::new(prov)
        }
        #[cfg(not(feature = "aws-lc"))]
        {
            let mut prov = rustls_rustcrypto::provider();
            prov.cipher_suites = crate::quic_crypto::quic_enabled_tls13_suites();
            prov.kx_groups.insert(0, crate::pq_kx::X25519_MLKEM768);
            order_provider_kx_groups(&mut prov.kx_groups);
            Arc::new(prov)
        }
    }))
}

/// Compatibility alias returning the active `CryptoProvider` (`aws-lc-rs` when enabled, pure-Rust otherwise).
pub fn pure_rust_provider() -> Arc<CryptoProvider> {
    crypto_provider()
}

/// Builds a `quinn_proto::crypto::ClientConfig` (for Hysteria2 / TUIC / Naive H3).
pub fn build_quic_client_config(
    alpn: &[String],
    insecure: bool,
) -> Result<Arc<crate::quic_crypto::PureQuicClientConfig>> {
    build_quic_client_config_with_ca(alpn, insecure, &[])
}

/// Builds a `quinn_proto::crypto::ClientConfig` with optional extra PEM CA certificates.
pub fn build_quic_client_config_with_ca(
    alpn: &[String],
    insecure: bool,
    extra_ca_pems: &[String],
) -> Result<Arc<crate::quic_crypto::PureQuicClientConfig>> {
    let tls_cfg = build_tls_client_config_with_ca(alpn, insecure, extra_ca_pems)?;
    Ok(Arc::new(crate::quic_crypto::PureQuicClientConfig::new(
        tls_cfg,
    )?))
}

pub fn root_cert_store() -> Arc<RootCertStore> {
    Arc::clone(ROOT_STORE.get_or_init(|| {
        let env_path = std::env::var_os("SSL_CERT_FILE").filter(|p| !p.is_empty());
        let pem = env_path.as_ref().and_then(|p| match std::fs::read_to_string(p) {
            Ok(content) => Some(content),
            Err(e) => {
                log::warn!(
                    "failed to read SSL_CERT_FILE '{}': {e}; falling back to bundled roots",
                    p.to_string_lossy()
                );
                None
            }
        });
        let (store, used_custom) = roots_from_bundle_checked(pem.as_deref());
        if let Some(p) = &env_path
            && pem.is_some()
            && !used_custom
        {
            log::warn!(
                "SSL_CERT_FILE '{}' contained no usable X.509 certificates; falling back to bundled roots",
                p.to_string_lossy()
            );
        }
        Arc::new(store)
    }))
}

fn roots_from_bundle_checked(pem: Option<&str>) -> (RootCertStore, bool) {
    let mut store = RootCertStore::empty();
    if let Some(certs) = pem.and_then(|p| parse_pem_certificates(p).ok()) {
        store.add_parsable_certificates(certs);
    }
    let used_custom = !store.is_empty();
    if !used_custom {
        store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    (store, used_custom)
}

#[cfg(test)]
fn roots_from_bundle(pem: Option<&str>) -> RootCertStore {
    roots_from_bundle_checked(pem).0
}

#[derive(Debug)]
struct InsecureServerCertVerifier {
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for InsecureServerCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Parses one or more PEM-encoded `CERTIFICATE` blocks into DER bytes without extra C crates.
pub fn parse_pem_certificates(pem: &str) -> Result<Vec<CertificateDer<'static>>> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut certs = Vec::new();
    let mut rest = pem;
    while let Some(start) = rest.find(BEGIN) {
        let after_begin = &rest[start + BEGIN.len()..];
        let Some(end) = after_begin.find(END) else {
            bail!("unterminated PEM CERTIFICATE block");
        };
        let b64: String = after_begin[..end]
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let der = base64::engine::general_purpose::STANDARD
            .decode(&b64)
            .context("invalid base64 inside PEM CERTIFICATE block")?;
        if der.is_empty() {
            bail!("empty PEM CERTIFICATE block");
        }
        certs.push(CertificateDer::from(der));
        rest = &after_begin[end + END.len()..];
    }
    Ok(certs)
}

pub fn build_tls_client_config(alpn: &[String], insecure: bool) -> Result<Arc<ClientConfig>> {
    build_tls_client_config_with_ca(alpn, insecure, &[])
}

/// Returns a process-wide cached `rustls::ClientConfig` for verified HTTP/1.1 probes and
/// fetches, avoiding per-call `WebPkiServerVerifier` / `RootCertStore` reconstruction.
/// TLS session resumption is explicitly disabled so sharing across `direct` and VPN outbounds
/// never leaks `NewSessionTicket` PSKs between egress identities or skews URLTest latencies.
pub fn shared_http1_client_config() -> Result<Arc<ClientConfig>> {
    if let Some(cfg) = SHARED_HTTP1_TLS.get() {
        return Ok(Arc::clone(cfg));
    }
    let mut cfg = ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .context("failed to configure TLS protocol versions")?
        .with_root_certificates(root_cert_store())
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    cfg.resumption = rustls::client::Resumption::disabled();
    let built = Arc::new(cfg);
    Ok(Arc::clone(SHARED_HTTP1_TLS.get_or_init(|| built)))
}

/// Builds a `ServerCertVerifier` supporting `insecure`, ECDSA P-256 SPKI pinning (Cloudflare WARP),
/// custom PEM root CA certificates, or the bundled Mozilla `webpki-roots` trust store.
pub fn build_server_cert_verifier(
    insecure: bool,
    extra_ca_pems: &[String],
    pinned_p256_point: Option<[u8; 65]>,
) -> Result<Arc<dyn ServerCertVerifier>> {
    let provider = crypto_provider();
    if insecure {
        return Ok(Arc::new(InsecureServerCertVerifier { provider }));
    }
    if let Some(expected_p256_point) = pinned_p256_point {
        return Ok(Arc::new(PinnedSpkiServerCertVerifier {
            provider,
            expected_p256_point,
        }));
    }
    let (roots, anchors) = if !extra_ca_pems.is_empty() {
        let mut store = RootCertStore::empty();
        let mut anchors = Vec::new();
        let mut added = 0usize;
        for pem in extra_ca_pems {
            let parsed = parse_pem_certificates(pem)?;
            if parsed.is_empty() {
                bail!("custom TLS certificate entry contained no valid PEM CERTIFICATE blocks");
            }
            let mut ok = 0usize;
            let mut ignored = 0usize;
            for cert in parsed {
                match store.add(cert.clone()) {
                    Ok(()) => {
                        anchors.push(cert);
                        ok += 1;
                    }
                    Err(_) => ignored += 1,
                }
            }
            if ignored > 0 {
                log::warn!(
                    "ignored {ignored} unparsable root certificate(s) in custom CA bundle ({ok} added)"
                );
            }
            if ok == 0 {
                bail!("custom TLS certificate entry contained no usable X.509 CA certificates");
            }
            added += ok;
        }
        if added == 0 {
            bail!("custom TLS certificate list contained no valid PEM CERTIFICATE blocks");
        }
        (Arc::new(store), anchors)
    } else {
        (root_cert_store(), Vec::new())
    };
    let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(roots, provider)
        .build()
        .context("failed to build WebPKI server certificate verifier")?;
    if anchors.is_empty() {
        return Ok(verifier);
    }
    Ok(Arc::new(AnchoredLeafVerifier {
        inner: verifier,
        anchors,
    }))
}

#[derive(Debug)]
struct AnchoredLeafVerifier {
    inner: Arc<rustls::client::WebPkiServerVerifier>,
    anchors: Vec<CertificateDer<'static>>,
}

impl ServerCertVerifier for AnchoredLeafVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, TlsError> {
        if self
            .anchors
            .iter()
            .any(|a| a.as_ref() == end_entity.as_ref())
        {
            let parsed = rustls::server::ParsedCertificate::try_from(end_entity)?;
            rustls::client::verify_server_name(&parsed, server_name)?;
            let (not_before, not_after) = extract_x509_validity_unix(end_entity.as_ref())
                .map_err(|_| TlsError::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
            let now_secs = i64::try_from(now.as_secs()).unwrap_or(i64::MAX);
            if now_secs < not_before {
                return Err(TlsError::InvalidCertificate(
                    rustls::CertificateError::NotValidYet,
                ));
            }
            if now_secs > not_after {
                return Err(TlsError::InvalidCertificate(
                    rustls::CertificateError::Expired,
                ));
            }
            return Ok(ServerCertVerified::assertion());
        }
        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Builds a dynamic self-signed ECDSA P-256 client certificate resolver (for MASQUE mTLS over uTLS).
/// Caches the 24-hour self-signed certificate for 12 hours to avoid ECDSA signing on every reconnect.
pub fn build_p256_client_cert_resolver(key: &P256SigningKey) -> Arc<dyn ResolvesClientCert> {
    Arc::new(DynamicP256ClientCertResolver {
        key: key.clone(),
        cached: std::sync::RwLock::new(None),
    })
}

/// Loads static ECHConfigList wire bytes from inline PEM/base64 strings or an optional file path.
pub fn load_ech_config_list(inline: &[String], path: Option<&str>) -> Result<Option<Vec<u8>>> {
    let inline_parts: Vec<&str> = inline
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if !inline_parts.is_empty() {
        let joined = inline_parts.join("\n");
        return Ok(Some(crate::ech::decode_ech_config_list_text(&joined)?));
    }
    if let Some(p) = path.map(str::trim).filter(|s| !s.is_empty()) {
        let content = std::fs::read_to_string(p)
            .with_context(|| format!("failed to read tls.ech.config_path '{p}'"))?;
        return Ok(Some(crate::ech::decode_ech_config_list_text(&content)?));
    }
    Ok(None)
}

/// Builds a `quinn_proto::crypto::ClientConfig` backed by native `uTLS` + `ECH` + `X25519MLKEM768`.
pub fn build_utls_quic_client_config(
    cfg: crate::utls::UtlsClientConfig,
) -> Arc<crate::quic_crypto::UtlsQuicClientConfig> {
    Arc::new(crate::quic_crypto::UtlsQuicClientConfig::new(cfg))
}

/// Builds a `rustls::ClientConfig`, pinning custom PEM root certificates when provided.
pub fn build_tls_client_config_with_ca(
    alpn: &[String],
    insecure: bool,
    extra_ca_pems: &[String],
) -> Result<Arc<ClientConfig>> {
    let provider = pure_rust_provider();
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .context("failed to build rustls protocol versions")?;

    let mut cfg = if insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureServerCertVerifier { provider }))
            .with_no_client_auth()
    } else if !extra_ca_pems.is_empty() {
        builder
            .dangerous()
            .with_custom_certificate_verifier(build_server_cert_verifier(
                false,
                extra_ca_pems,
                None,
            )?)
            .with_no_client_auth()
    } else {
        builder
            .with_root_certificates(root_cert_store())
            .with_no_client_auth()
    };

    if !alpn.is_empty() {
        cfg.alpn_protocols = alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
    }
    Ok(Arc::new(cfg))
}

// ---- Pure-Rust ECDSA P-256 client auth & SPKI pinning for MASQUE (Cloudflare WARP / RFC 9484) ----

const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_ID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_SECP256R1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

fn read_der_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input
        .split_first()
        .ok_or_else(|| anyhow::anyhow!("unexpected EOF in DER TLV"))?;
    let (&len_first, rest) = rest
        .split_first()
        .ok_or_else(|| anyhow::anyhow!("unexpected EOF reading DER length"))?;
    let (len, rest) = if len_first & 0x80 == 0 {
        (len_first as usize, rest)
    } else {
        let count = (len_first & 0x7f) as usize;
        if count == 0 || count > 4 || rest.len() < count {
            bail!("invalid DER length encoding");
        }
        let mut val = 0usize;
        for &b in &rest[..count] {
            val = (val << 8) | (b as usize);
        }
        (val, &rest[count..])
    };
    if rest.len() < len {
        bail!("truncated DER value (need {len}, have {})", rest.len());
    }
    Ok((tag, &rest[..len], &rest[len..]))
}

fn der_push_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len < 0x100 {
        out.push(0x81);
        out.push(len as u8);
    } else if len < 0x1_0000 {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        let bytes = (len as u32).to_be_bytes();
        let start = bytes.iter().position(|&b| b != 0).unwrap_or(3);
        let n = 4 - start;
        out.push(0x80 | (n as u8));
        out.extend_from_slice(&bytes[start..]);
    }
}

fn der_wrap(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 6);
    out.push(tag);
    der_push_len(&mut out, body.len());
    out.extend_from_slice(body);
    out
}

fn der_seq(items: &[&[u8]]) -> Vec<u8> {
    let total: usize = items.iter().map(|i| i.len()).sum();
    let mut body = Vec::with_capacity(total);
    for item in items {
        body.extend_from_slice(item);
    }
    der_wrap(0x30, &body)
}

fn der_bit_string(payload: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(payload.len() + 1);
    body.push(0x00); // 0 unused bits
    body.extend_from_slice(payload);
    der_wrap(0x03, &body)
}

fn der_asn1_time(unix_secs: u64) -> Vec<u8> {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    if (1950..=2049).contains(&year) {
        let yy = (year % 100) as u32;
        let s = format!("{yy:02}{m:02}{d:02}{hour:02}{min:02}{sec:02}Z");
        der_wrap(0x17, s.as_bytes()) // UTCTime
    } else {
        let s = format!("{year:04}{m:02}{d:02}{hour:02}{min:02}{sec:02}Z");
        der_wrap(0x18, s.as_bytes()) // GeneralizedTime
    }
}

fn decode_pem_or_base64(raw: &str) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    let trimmed = raw.trim();
    if trimmed.contains("-----BEGIN ") {
        let mut b64 = zeroize::Zeroizing::new(String::with_capacity(trimmed.len()));
        let mut inside = false;
        for line in trimmed.lines() {
            let l = line.trim();
            if l.starts_with("-----BEGIN ") {
                inside = true;
                continue;
            }
            if l.starts_with("-----END ") {
                break;
            }
            if inside && !l.is_empty() {
                b64.push_str(l);
            }
        }
        let mut out = zeroize::Zeroizing::new(Vec::with_capacity((b64.len() / 4 + 1) * 3));
        base64::engine::general_purpose::STANDARD
            .decode_vec(b64.as_str(), &mut out)
            .context("invalid base64 inside PEM block")?;
        return Ok(out);
    }
    let mut compact = zeroize::Zeroizing::new(String::with_capacity(trimmed.len()));
    for ch in trimmed.chars().filter(|c| !c.is_ascii_whitespace()) {
        compact.push(ch);
    }
    if compact.len() == 64 && compact.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut out = zeroize::Zeroizing::new(vec![0u8; 32]);
        if hex::decode_to_slice(compact.as_str(), &mut out).is_ok() {
            return Ok(out);
        }
    }
    let mut out = zeroize::Zeroizing::new(Vec::with_capacity((compact.len() / 4 + 1) * 3));
    for engine in [
        &base64::engine::general_purpose::STANDARD,
        &base64::engine::general_purpose::STANDARD_NO_PAD,
        &base64::engine::general_purpose::URL_SAFE,
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
    ] {
        zeroize::Zeroize::zeroize(&mut *out);
        if engine.decode_vec(compact.as_str(), &mut out).is_ok() {
            return Ok(out);
        }
    }
    bail!("invalid base64 key material")
}

fn parse_sec1_p256_scalar(der: &[u8]) -> Result<zeroize::Zeroizing<[u8; 32]>> {
    let (tag, body, tail) = read_der_tlv(der)?;
    if tag != 0x30 || !tail.is_empty() {
        bail!("SEC1 ECPrivateKey must be a DER SEQUENCE");
    }
    let (ver_tag, ver_val, rest) = read_der_tlv(body)?;
    if ver_tag != 0x02 || ver_val != [1] {
        bail!("unsupported SEC1 ECPrivateKey version");
    }
    let (key_tag, key_bytes, mut rest) = read_der_tlv(rest)?;
    if key_tag != 0x04 || key_bytes.is_empty() || key_bytes.len() > 32 {
        bail!(
            "SEC1 ECPrivateKey scalar must be 1..=32 bytes, got {}",
            key_bytes.len()
        );
    }
    // If optional `[0] parameters` OID is present, verify it names secp256r1.
    if !rest.is_empty() {
        let (opt_tag, opt_body, next_rest) = read_der_tlv(rest)?;
        rest = next_rest;
        if opt_tag == 0xa0 {
            let (oid_tag, oid_val, oid_tail) = read_der_tlv(opt_body)?;
            if oid_tag != 0x06 || !oid_tail.is_empty() || oid_val != OID_SECP256R1 {
                bail!("ECPrivateKey curve is not secp256r1 (P-256)");
            }
        }
    }
    let _ = rest;
    let mut scalar = zeroize::Zeroizing::new([0u8; 32]);
    scalar[32 - key_bytes.len()..].copy_from_slice(key_bytes);
    Ok(scalar)
}

/// Parses an ECDSA P-256 private key from PEM (`EC PRIVATE KEY` / `PRIVATE KEY`),
/// base64-encoded SEC1 DER (`usque` format), base64-encoded PKCS#8 DER, or raw 32-byte scalar.
pub fn parse_ec_p256_private_key(input: &str) -> Result<P256SigningKey> {
    let der = decode_pem_or_base64(input)?;
    let scalar: zeroize::Zeroizing<[u8; 32]> = if der.len() == 32 {
        let mut s = zeroize::Zeroizing::new([0u8; 32]);
        s.copy_from_slice(&der);
        s
    } else if der.first() == Some(&0x30) {
        let (_, seq_body, tail) = read_der_tlv(&der)?;
        if !tail.is_empty() {
            bail!("trailing garbage after EC private key DER");
        }
        let (ver_tag, ver_val, rest) = read_der_tlv(seq_body)?;
        if ver_tag != 0x02 {
            bail!("missing version in EC private key DER");
        }
        if ver_val == [1] {
            // SEC1 ECPrivateKey (RFC 5915 — exact format used by usque config.json)
            parse_sec1_p256_scalar(&der)?
        } else if ver_val == [0] {
            // PKCS#8 PrivateKeyInfo (RFC 5958)
            let (alg_tag, alg_body, rest) = read_der_tlv(rest)?;
            if alg_tag != 0x30 {
                bail!("PKCS#8 missing AlgorithmIdentifier SEQUENCE");
            }
            let (oid1_tag, oid1, alg_rest) = read_der_tlv(alg_body)?;
            let (oid2_tag, oid2, _) = read_der_tlv(alg_rest)?;
            if oid1_tag != 0x06
                || oid1 != OID_ID_EC_PUBLIC_KEY
                || oid2_tag != 0x06
                || oid2 != OID_SECP256R1
            {
                bail!("PKCS#8 private key is not ECDSA secp256r1 (P-256)");
            }
            let (oct_tag, inner_sec1, _) = read_der_tlv(rest)?;
            if oct_tag != 0x04 {
                bail!("PKCS#8 missing privateKey OCTET STRING");
            }
            parse_sec1_p256_scalar(inner_sec1)?
        } else {
            bail!("unsupported EC private key DER version");
        }
    } else {
        bail!(
            "unsupported ECDSA P-256 private key format ({} bytes)",
            der.len()
        );
    };
    P256SigningKey::from_bytes((&*scalar).into())
        .map_err(|_| anyhow::anyhow!("invalid ECDSA P-256 private scalar"))
}

/// Parses an ECDSA P-256 `SubjectPublicKeyInfo` DER structure and returns the canonical
/// 65-byte uncompressed SEC1 point (`0x04 || X || Y`).
pub fn parse_ec_p256_spki_der(spki_der: &[u8]) -> Result<[u8; 65]> {
    use p256::elliptic_curve::sec1::ToEncodedPoint;
    let (tag, body, tail) = read_der_tlv(spki_der)?;
    if tag != 0x30 || !tail.is_empty() {
        bail!("SPKI must be a DER SEQUENCE");
    }
    let (alg_tag, alg_body, rest) = read_der_tlv(body)?;
    if alg_tag != 0x30 {
        bail!("SPKI missing AlgorithmIdentifier");
    }
    let (oid1_tag, oid1, alg_rest) = read_der_tlv(alg_body)?;
    let (oid2_tag, oid2, _) = read_der_tlv(alg_rest)?;
    if oid1_tag != 0x06 || oid1 != OID_ID_EC_PUBLIC_KEY || oid2_tag != 0x06 || oid2 != OID_SECP256R1
    {
        bail!("SPKI public key is not ECDSA secp256r1 (P-256)");
    }
    let (bs_tag, bs_val, bs_tail) = read_der_tlv(rest)?;
    if bs_tag != 0x03 || !bs_tail.is_empty() || bs_val.len() < 2 || bs_val[0] != 0 {
        bail!("SPKI invalid subjectPublicKey BIT STRING");
    }
    let pk = p256::PublicKey::from_sec1_bytes(&bs_val[1..])
        .map_err(|_| anyhow::anyhow!("invalid P-256 public key point"))?;
    let uncompressed = pk.to_encoded_point(false);
    let mut out = [0u8; 65];
    out.copy_from_slice(uncompressed.as_bytes());
    Ok(out)
}

/// Parses a PEM (`-----BEGIN PUBLIC KEY-----`) or base64-encoded ECDSA P-256 SPKI public key
/// (exact format used by `usque`'s `endpoint_pub_key`) into its canonical 65-byte uncompressed point.
pub fn parse_ec_p256_spki_pem(input: &str) -> Result<[u8; 65]> {
    let der = decode_pem_or_base64(input)?;
    parse_ec_p256_spki_der(&der)
}

/// Extracts the `SubjectPublicKeyInfo` DER slice from an X.509 certificate DER byte slice.
pub fn extract_x509_spki_der(cert_der: &[u8]) -> Result<&[u8]> {
    let (outer_tag, outer_body, outer_tail) = read_der_tlv(cert_der)?;
    if outer_tag != 0x30 || !outer_tail.is_empty() {
        bail!("X.509 certificate must be a DER SEQUENCE");
    }
    let (tbs_tag, mut tbs_rest, _) = read_der_tlv(outer_body)?;
    if tbs_tag != 0x30 {
        bail!("X.509 certificate missing TBSCertificate SEQUENCE");
    }
    // Optional [0] EXPLICIT version
    if tbs_rest.first() == Some(&0xa0) {
        let (_, _, next) = read_der_tlv(tbs_rest)?;
        tbs_rest = next;
    }
    // Skip 5 mandatory fields: serialNumber, signature, issuer, validity, subject
    for _ in 0..5 {
        let (_, _, next) = read_der_tlv(tbs_rest)?;
        tbs_rest = next;
    }
    let before = tbs_rest;
    let (spki_tag, _, after) = read_der_tlv(tbs_rest)?;
    if spki_tag != 0x30 {
        bail!("X.509 TBSCertificate missing SubjectPublicKeyInfo SEQUENCE");
    }
    Ok(&before[..before.len() - after.len()])
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn parse_ascii_digits(bytes: &[u8]) -> Result<i64> {
    let mut val = 0i64;
    for &b in bytes {
        if !b.is_ascii_digit() {
            bail!("non-digit in X.509 time");
        }
        val = val * 10 + i64::from(b - b'0');
    }
    Ok(val)
}

fn parse_x509_time_unix(tag: u8, val: &[u8]) -> Result<i64> {
    let (year, rest) = match tag {
        0x17 => {
            // UTCTime: YYMMDDHHMMSSZ (RFC 5280 §4.1.2.5.1)
            if val.len() != 13 || val[12] != b'Z' {
                bail!("invalid X.509 UTCTime length or suffix");
            }
            let yy = parse_ascii_digits(&val[0..2])?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, &val[2..12])
        }
        0x18 => {
            // GeneralizedTime: YYYYMMDDHHMMSSZ (RFC 5280 §4.1.2.5.2)
            if val.len() != 15 || val[14] != b'Z' {
                bail!("invalid X.509 GeneralizedTime length or suffix");
            }
            let year = parse_ascii_digits(&val[0..4])?;
            (year, &val[4..14])
        }
        _ => bail!("unsupported X.509 time tag {tag:#04x}"),
    };
    let month = parse_ascii_digits(&rest[0..2])?;
    let day = parse_ascii_digits(&rest[2..4])?;
    let hour = parse_ascii_digits(&rest[4..6])?;
    let minute = parse_ascii_digits(&rest[6..8])?;
    let second = parse_ascii_digits(&rest[8..10])?;
    if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 59 {
        bail!("out-of-range X.509 time field");
    }
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap {
                29
            } else {
                28
            }
        }
        _ => unreachable!(),
    };
    if !(1..=max_day).contains(&day) {
        bail!("invalid X.509 calendar day");
    }
    let days = days_from_civil(year, month, day);
    Ok(days * 86_400 + hour * 3600 + minute * 60 + second)
}

fn extract_x509_validity_unix(cert_der: &[u8]) -> Result<(i64, i64)> {
    let (outer_tag, outer_body, outer_tail) = read_der_tlv(cert_der)?;
    if outer_tag != 0x30 || !outer_tail.is_empty() {
        bail!("X.509 certificate must be a DER SEQUENCE");
    }
    let (tbs_tag, mut tbs_rest, _) = read_der_tlv(outer_body)?;
    if tbs_tag != 0x30 {
        bail!("X.509 certificate missing TBSCertificate SEQUENCE");
    }
    if tbs_rest.first() == Some(&0xa0) {
        let (_, _, next) = read_der_tlv(tbs_rest)?;
        tbs_rest = next;
    }
    // Skip 3 mandatory fields: serialNumber, signature, issuer
    for _ in 0..3 {
        let (_, _, next) = read_der_tlv(tbs_rest)?;
        tbs_rest = next;
    }
    let (val_tag, val_body, _) = read_der_tlv(tbs_rest)?;
    if val_tag != 0x30 {
        bail!("X.509 TBSCertificate missing Validity SEQUENCE");
    }
    let (nb_tag, nb_val, rest) = read_der_tlv(val_body)?;
    let (na_tag, na_val, tail) = read_der_tlv(rest)?;
    if !tail.is_empty() {
        bail!("trailing bytes in X.509 Validity SEQUENCE");
    }
    Ok((
        parse_x509_time_unix(nb_tag, nb_val)?,
        parse_x509_time_unix(na_tag, na_val)?,
    ))
}

fn encode_positive_der_serial(mut serial_bytes: [u8; 8]) -> Vec<u8> {
    // Always set bit 0 of the MSB byte and clear bit 7 so the 8-byte ASN.1 INTEGER is
    // strictly positive (MSB in 0x01..=0x7f) and minimally encoded per X.690 §8.3 / RFC 5280 §4.1.2.2.
    serial_bytes[0] = (serial_bytes[0] & 0x7f) | 0x01;
    der_wrap(0x02, &serial_bytes)
}

/// Generates a minimal self-signed X.509 v3 DER certificate for an ECDSA P-256 client key
/// (matching `usque`'s `GenerateCert` for Cloudflare WARP MASQUE mTLS authentication).
pub fn generate_self_signed_p256_cert(
    signing_key: &P256SigningKey,
) -> Result<CertificateDer<'static>> {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let not_before = der_asn1_time(now_secs.saturating_sub(60));
    let not_after = der_asn1_time(now_secs.saturating_add(86_400));

    let version = der_wrap(0xa0, &der_wrap(0x02, &[0x02])); // [0] EXPLICIT INTEGER 2 (v3)
    let mut serial_bytes = [0u8; 8];
    crate::random_bytes(&mut serial_bytes)?;
    let serial = encode_positive_der_serial(serial_bytes);

    let sig_oid = der_wrap(0x06, OID_ECDSA_SHA256);
    let sig_alg = der_seq(&[&sig_oid]);
    let empty_name = der_seq(&[]);
    let validity = der_seq(&[&not_before, &not_after]);

    let ec_oid = der_wrap(0x06, OID_ID_EC_PUBLIC_KEY);
    let curve_oid = der_wrap(0x06, OID_SECP256R1);
    let spki_alg = der_seq(&[&ec_oid, &curve_oid]);
    let pub_point = signing_key.verifying_key().to_encoded_point(false);
    let spki_bits = der_bit_string(pub_point.as_bytes());
    let spki = der_seq(&[&spki_alg, &spki_bits]);

    let tbs = der_seq(&[
        &version,
        &serial,
        &sig_alg,
        &empty_name,
        &validity,
        &empty_name,
        &spki,
    ]);

    let sig: P256Signature = signing_key.sign(&tbs);
    let sig_der = sig.to_der();
    let sig_bits = der_bit_string(sig_der.as_bytes());
    let cert_der = der_seq(&[&tbs, &sig_alg, &sig_bits]);
    Ok(CertificateDer::from(cert_der))
}

struct P256RustlsSigner {
    key: P256SigningKey,
}

impl std::fmt::Debug for P256RustlsSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("P256RustlsSigner(<redacted>)")
    }
}

impl RustlsSigner for P256RustlsSigner {
    fn sign(&self, message: &[u8]) -> std::result::Result<Vec<u8>, TlsError> {
        let sig: P256Signature = self.key.sign(message);
        Ok(sig.to_der().as_bytes().to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_NISTP256_SHA256
    }
}

struct P256ClientSigningKey {
    key: P256SigningKey,
}

impl std::fmt::Debug for P256ClientSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("P256ClientSigningKey(<redacted>)")
    }
}

impl RustlsSigningKey for P256ClientSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn RustlsSigner>> {
        if offered.contains(&SignatureScheme::ECDSA_NISTP256_SHA256) {
            Some(Box::new(P256RustlsSigner {
                key: self.key.clone(),
            }))
        } else {
            None
        }
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
}

const P256_CERT_CACHE_TTL: Duration = Duration::from_secs(12 * 3600);

struct DynamicP256ClientCertResolver {
    key: P256SigningKey,
    cached: std::sync::RwLock<Option<(Instant, u64, Arc<CertifiedKey>)>>,
}

impl std::fmt::Debug for DynamicP256ClientCertResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DynamicP256ClientCertResolver")
    }
}

impl DynamicP256ClientCertResolver {
    fn resolve_at(
        &self,
        now_inst: Instant,
        now_unix: u64,
        sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        if !sigschemes.contains(&SignatureScheme::ECDSA_NISTP256_SHA256) {
            return None;
        }
        if let Ok(guard) = self.cached.read()
            && let Some((issued_inst, issued_unix, ref ck)) = *guard
            && now_inst.saturating_duration_since(issued_inst) < P256_CERT_CACHE_TTL
            && now_unix < issued_unix.saturating_add(P256_CERT_CACHE_TTL.as_secs())
            && now_unix >= issued_unix.saturating_sub(30)
        {
            return Some(Arc::clone(ck));
        }
        let cert = generate_self_signed_p256_cert(&self.key).ok()?;
        let signer: Arc<dyn RustlsSigningKey> = Arc::new(P256ClientSigningKey {
            key: self.key.clone(),
        });
        let ck = Arc::new(CertifiedKey::new(vec![cert], signer));
        if let Ok(mut guard) = self.cached.write() {
            *guard = Some((now_inst, now_unix, Arc::clone(&ck)));
        }
        Some(ck)
    }
}

impl ResolvesClientCert for DynamicP256ClientCertResolver {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        let now_inst = Instant::now();
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        self.resolve_at(now_inst, now_unix, sigschemes)
    }

    fn has_certs(&self) -> bool {
        true
    }
}

#[derive(Debug)]
struct PinnedSpkiServerCertVerifier {
    provider: Arc<CryptoProvider>,
    expected_p256_point: [u8; 65],
}

impl ServerCertVerifier for PinnedSpkiServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, TlsError> {
        let spki = extract_x509_spki_der(end_entity.as_ref()).map_err(|e| {
            TlsError::InvalidCertificate(rustls::CertificateError::Other(rustls::OtherError(
                Arc::new(io::Error::new(io::ErrorKind::InvalidData, e.to_string())),
            )))
        })?;
        let peer_point = parse_ec_p256_spki_der(spki).map_err(|e| {
            TlsError::InvalidCertificate(rustls::CertificateError::Other(rustls::OtherError(
                Arc::new(io::Error::new(io::ErrorKind::InvalidData, e.to_string())),
            )))
        })?;
        if bool::from(peer_point.ct_eq(&self.expected_p256_point)) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(TlsError::InvalidCertificate(
                rustls::CertificateError::BadSignature,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Builds a `rustls::ClientConfig` for MASQUE (HTTP/2 or HTTP/3), supporting
/// optional ECDSA P-256 self-signed mTLS client authentication and optional ECDSA P-256
/// endpoint SPKI pinning (Cloudflare WARP / `usque`), custom CA PEMs, or `insecure`.
pub fn build_masque_tls_client_config(
    alpn: &[String],
    client_key: Option<&P256SigningKey>,
    pinned_p256_point: Option<[u8; 65]>,
    insecure: bool,
    extra_ca_pems: &[String],
) -> Result<Arc<ClientConfig>> {
    let provider = pure_rust_provider();
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .context("failed to build rustls protocol versions for MASQUE")?;

    let wants_auth = if insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureServerCertVerifier { provider }))
    } else if let Some(expected_p256_point) = pinned_p256_point {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedSpkiServerCertVerifier {
                provider,
                expected_p256_point,
            }))
    } else if !extra_ca_pems.is_empty() {
        let mut store = RootCertStore::empty();
        let mut added = 0usize;
        for pem in extra_ca_pems {
            let parsed = parse_pem_certificates(pem)?;
            let (ok, _) = store.add_parsable_certificates(parsed);
            added += ok;
        }
        if added == 0 {
            bail!("custom MASQUE TLS CA list contained no valid certificates");
        }
        builder.with_root_certificates(store)
    } else {
        builder.with_root_certificates(root_cert_store())
    };

    let mut cfg = if let Some(key) = client_key {
        wants_auth.with_client_cert_resolver(build_p256_client_cert_resolver(key))
    } else {
        wants_auth.with_no_client_auth()
    };
    if !alpn.is_empty() {
        cfg.alpn_protocols = alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
    }
    Ok(Arc::new(cfg))
}

/// Builds a `quinn_proto::crypto::ClientConfig` for MASQUE over HTTP/3 (QUIC).
pub fn build_masque_quic_client_config(
    alpn: &[String],
    client_key: Option<&P256SigningKey>,
    pinned_p256_point: Option<[u8; 65]>,
    insecure: bool,
    extra_ca_pems: &[String],
) -> Result<Arc<crate::quic_crypto::PureQuicClientConfig>> {
    let tls_cfg = build_masque_tls_client_config(
        alpn,
        client_key,
        pinned_p256_point,
        insecure,
        extra_ca_pems,
    )?;
    Ok(Arc::new(crate::quic_crypto::PureQuicClientConfig::new(
        tls_cfg,
    )?))
}

const MAX_FRAGMENT_CH_LEN: usize = 16_384;
const TLS_FRAGMENT_CHUNK_SIZE: usize = 32;

/// Wraps a transport stream and fragments ONLY the initial TLS ClientHello record (`0x16 0x03 ...`)
/// into multiple small TLS handshake records (`anti_dpi` / `tls.fragment`), then switches to
/// zero-overhead passthrough for the rest of the connection.
pub struct FragmentedTlsStream<S> {
    inner: S,
    state: FragmentState,
}

enum FragmentState {
    /// Collecting the initial TLS record header + body until the first ClientHello is complete.
    Buffering {
        in_buf: Vec<u8>,
        expected_total: Option<usize>,
    },
    /// Flushing queued fragmented TLS records (plus any trailing bytes written in the same call).
    Flushing {
        chunks: Vec<Vec<u8>>,
        chunk_idx: usize,
        offset: usize,
    },
    /// Initial handshake record has been flushed; pass all subsequent writes straight through.
    Passthrough,
}

impl<S> FragmentedTlsStream<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            state: FragmentState::Buffering {
                in_buf: Vec::with_capacity(512),
                expected_total: None,
            },
        }
    }

    /// Returns a reference to the inner stream once ClientHello fragmentation has finished
    /// and all subsequent I/O passes straight through.
    pub fn direct_inner(&self) -> Option<&S> {
        if matches!(self.state, FragmentState::Passthrough) {
            Some(&self.inner)
        } else {
            None
        }
    }

    fn build_fragments(record: &[u8], trailing: &[u8]) -> Vec<Vec<u8>> {
        let payload = &record[5..];
        let mut chunks = Vec::new();
        for piece in payload.chunks(TLS_FRAGMENT_CHUNK_SIZE) {
            let mut rec = Vec::with_capacity(5 + piece.len());
            rec.push(0x16); // Handshake
            rec.push(0x03);
            rec.push(0x01); // TLS 1.0 legacy record version (RFC 8446 §5.1)
            rec.extend_from_slice(&(piece.len() as u16).to_be_bytes());
            rec.extend_from_slice(piece);
            chunks.push(rec);
        }
        if !trailing.is_empty() {
            chunks.push(trailing.to_vec());
        }
        chunks
    }

    fn poll_flush_chunks(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        let FragmentState::Flushing {
            chunks,
            chunk_idx,
            offset,
        } = &mut self.state
        else {
            return Poll::Ready(Ok(()));
        };
        while *chunk_idx < chunks.len() {
            let cur = &chunks[*chunk_idx];
            while *offset < cur.len() {
                match Pin::new(&mut self.inner).poll_write(cx, &cur[*offset..]) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "fragmented TLS write zero",
                        )));
                    }
                    Poll::Ready(Ok(n)) => *offset += n,
                }
            }
            // Flush between TLS records so each fragment leaves as a distinct TCP segment.
            match Pin::new(&mut self.inner).poll_flush(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
            *chunk_idx += 1;
            *offset = 0;
        }
        self.state = FragmentState::Passthrough;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for FragmentedTlsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.as_mut().get_mut().inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for FragmentedTlsStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        loop {
            match &mut this.state {
                FragmentState::Passthrough => {
                    return Pin::new(&mut this.inner).poll_write(cx, buf);
                }
                FragmentState::Flushing { .. } => match this.poll_flush_chunks(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => continue,
                },
                FragmentState::Buffering {
                    in_buf,
                    expected_total,
                } => {
                    if buf.is_empty() {
                        return Poll::Ready(Ok(0));
                    }
                    in_buf.extend_from_slice(buf);
                    if expected_total.is_none() && in_buf.len() >= 5 {
                        // Only fragment a genuine TLS ClientHello handshake record (`0x16 0x03 xx`)
                        let rlen = u16::from_be_bytes([in_buf[3], in_buf[4]]) as usize;
                        if in_buf[0] == 0x16
                            && in_buf[1] == 0x03
                            && rlen > TLS_FRAGMENT_CHUNK_SIZE
                            && rlen <= MAX_FRAGMENT_CH_LEN
                        {
                            *expected_total = Some(5 + rlen);
                        } else {
                            let raw = std::mem::take(in_buf);
                            this.state = FragmentState::Flushing {
                                chunks: vec![raw],
                                chunk_idx: 0,
                                offset: 0,
                            };
                            if let Poll::Ready(Err(e)) = this.poll_flush_chunks(cx) {
                                return Poll::Ready(Err(e));
                            }
                            return Poll::Ready(Ok(buf.len()));
                        }
                    }
                    if let Some(total) = *expected_total
                        && in_buf.len() >= total
                    {
                        let raw = std::mem::take(in_buf);
                        let chunks = Self::build_fragments(&raw[..total], &raw[total..]);
                        this.state = FragmentState::Flushing {
                            chunks,
                            chunk_idx: 0,
                            offset: 0,
                        };
                        if let Poll::Ready(Err(e)) = this.poll_flush_chunks(cx) {
                            return Poll::Ready(Err(e));
                        }
                        return Poll::Ready(Ok(buf.len()));
                    }
                    return Poll::Ready(Ok(buf.len()));
                }
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if let FragmentState::Buffering { in_buf, .. } = &mut this.state
            && !in_buf.is_empty()
        {
            let raw = std::mem::take(in_buf);
            this.state = FragmentState::Flushing {
                chunks: vec![raw],
                chunk_idx: 0,
                offset: 0,
            };
        }
        if matches!(this.state, FragmentState::Flushing { .. }) {
            match this.poll_flush_chunks(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.as_mut().get_mut().inner).poll_shutdown(cx)
    }
}

#[derive(Debug, Clone)]
pub struct TlsProbeResult {
    pub target: String,
    pub sni: String,
    pub tcp_ms: f64,
    pub tls_ms: f64,
    pub protocol_version: String,
    pub cipher_suite: String,
    pub key_exchange: Option<String>,
    pub alpn: Option<String>,
    pub ech_accepted: bool,
    pub cert_count: usize,
}

/// Probes a TLS endpoint for `awgm-core probe-tls <host:port>` (useful for checking REALITY target sites).
pub async fn probe_tls(host: &str, port: u16, sni: Option<&str>) -> Result<TlsProbeResult> {
    probe_tls_with_options(host, port, sni, None, None).await
}

/// Probes a TLS endpoint with optional native `uTLS` browser fingerprint and optional raw `ECHConfigList`.
pub async fn probe_tls_with_options(
    host: &str,
    port: u16,
    sni: Option<&str>,
    fingerprint: Option<crate::utls::UtlsFingerprint>,
    ech_config_list: Option<Vec<u8>>,
) -> Result<TlsProbeResult> {
    let clean_host = host.trim_start_matches('[').trim_end_matches(']');
    let sni_host = sni
        .unwrap_or(clean_host)
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    let addr = if clean_host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{clean_host}]:{port}")
    } else {
        format!("{clean_host}:{port}")
    };
    let t0 = Instant::now();
    let tcp = tokio::time::timeout(
        Duration::from_secs(10),
        TcpStream::connect((clean_host, port)),
    )
    .await
    .context("TCP connect timeout")?
    .with_context(|| format!("TCP connect to {addr} failed"))?;
    let tcp_ms = t0.elapsed().as_secs_f64() * 1000.0;

    if fingerprint.is_some() || ech_config_list.is_some() {
        let verifier = build_server_cert_verifier(false, &[], None)?;
        let base_cfg = crate::utls::UtlsClientConfig {
            fingerprint: fingerprint.unwrap_or(crate::utls::UtlsFingerprint::Chrome),
            server_name: sni_host.clone(),
            disable_sni: false,
            alpn: vec!["h2".to_string(), "http/1.1".to_string()],
            verifier,
            client_cert: None,
            ech_config_list,
            pq_enabled: true,
            record_fragment: false,
            quic_parrot: false,
        };
        let t1 = Instant::now();
        let tls_stream = match tokio::time::timeout(
            Duration::from_secs(10),
            crate::utls::connect_utls(tcp, base_cfg.clone()),
        )
        .await
        .context("uTLS handshake timeout")?
        {
            Ok(s) => s,
            Err(err) => {
                // RFC 9849 §6.1.6 single-shot ECH retry using server-supplied retry_configs.
                if let Some(rej) = err.downcast_ref::<crate::utls::EchRejectedError>()
                    && let Some(retry_cfgs) = &rej.retry_configs
                {
                    let retry_tcp = tokio::time::timeout(
                        Duration::from_secs(10),
                        TcpStream::connect((clean_host, port)),
                    )
                    .await
                    .context("TCP connect timeout on ECH retry")?
                    .with_context(|| format!("TCP connect to {addr} failed on ECH retry"))?;
                    let mut retry_cfg = base_cfg;
                    retry_cfg.ech_config_list = Some(retry_cfgs.clone());
                    tokio::time::timeout(
                        Duration::from_secs(10),
                        crate::utls::connect_utls(retry_tcp, retry_cfg),
                    )
                    .await
                    .context("uTLS ECH retry handshake timeout")?
                    .context("uTLS ECH retry handshake failed")?
                } else {
                    return Err(err).context("uTLS handshake failed");
                }
            }
        };
        let tls_ms = t1.elapsed().as_secs_f64() * 1000.0;
        let info = tls_stream.info();
        let kx = match info.key_exchange_group {
            crate::utls::GROUP_X25519_MLKEM768 => "X25519MLKEM768".to_string(),
            crate::utls::GROUP_X25519 => "X25519".to_string(),
            crate::utls::GROUP_SECP256R1 => "secp256r1".to_string(),
            other => format!("{other:#06x}"),
        };
        return Ok(TlsProbeResult {
            target: addr,
            sni: sni_host,
            tcp_ms,
            tls_ms,
            protocol_version: "TLSv1_3".to_string(),
            cipher_suite: info.cipher_suite.name().to_string(),
            key_exchange: Some(kx),
            alpn: info
                .alpn
                .as_deref()
                .map(|a| String::from_utf8_lossy(a).into_owned()),
            ech_accepted: info.ech_accepted,
            cert_count: info.cert_count,
        });
    }

    let cfg = build_tls_client_config(&["h2".to_string(), "http/1.1".to_string()], false)?;
    let connector = TlsConnector::from(cfg);
    let server_name = ServerName::try_from(sni_host.clone())
        .map_err(|_| anyhow::anyhow!("invalid SNI '{sni_host}'"))?;

    let t1 = Instant::now();
    let tls_stream =
        tokio::time::timeout(Duration::from_secs(10), connector.connect(server_name, tcp))
            .await
            .context("TLS handshake timeout")?
            .context("TLS handshake failed")?;
    let tls_ms = t1.elapsed().as_secs_f64() * 1000.0;

    let (_, conn) = tls_stream.get_ref();
    let protocol_version = conn
        .protocol_version()
        .map(|v| format!("{v:?}"))
        .unwrap_or_else(|| "unknown".to_string());
    let cipher_suite = conn
        .negotiated_cipher_suite()
        .map(|c| format!("{:?}", c.suite()))
        .unwrap_or_else(|| "unknown".to_string());
    let alpn = conn
        .alpn_protocol()
        .map(|a| String::from_utf8_lossy(a).into_owned());
    let cert_count = conn.peer_certificates().map(|c| c.len()).unwrap_or(0);

    Ok(TlsProbeResult {
        target: addr,
        sni: sni_host,
        tcp_ms,
        tls_ms,
        protocol_version,
        cipher_suite,
        key_exchange: None,
        alpn,
        ech_accepted: false,
        cert_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn verify_with_ca(ca: &str, presented: &str, name: &str) -> Result<(), TlsError> {
        let v = build_server_cert_verifier(false, &[ca.to_string()], None).unwrap();
        let ee = parse_pem_certificates(presented).unwrap().remove(0);
        let name = ServerName::try_from(name.to_string()).unwrap();
        v.verify_server_cert(&ee, &[], &name, &[], rustls::pki_types::UnixTime::now())
            .map(|_| ())
    }

    #[tokio::test]
    async fn rustls_client_with_ca_accepts_a_server_presenting_that_leaf() {
        let pem = include_str!("testdata/anchor.pem");
        let cert = parse_pem_certificates(pem).unwrap().remove(0);
        let mut sec1 = vec![0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20];
        sec1.extend_from_slice(&[0u8; 31]);
        sec1.push(11);
        sec1.extend_from_slice(&[
            0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
        ]);
        let srv_cfg = rustls::ServerConfig::builder_with_provider(crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert],
                rustls::pki_types::PrivateKeyDer::Sec1(sec1.into()),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_cfg));
        let (c, s) = tokio::io::duplex(65_536);
        let srv = tokio::spawn(async move {
            let mut tls = acceptor.accept(s).await.unwrap();
            tls.write_all(b"ok").await.unwrap();
            tls.flush().await.unwrap();
        });
        let cfg = build_tls_client_config_with_ca(&[], false, &[pem.to_string()]).unwrap();
        let name = ServerName::try_from("anchor.test".to_string()).unwrap();
        let mut tls = tokio_rustls::TlsConnector::from(cfg)
            .connect(name, c)
            .await
            .unwrap();
        let mut buf = [0u8; 2];
        tls.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ok");
        srv.await.unwrap();
    }

    #[test]
    fn cert_file_bundle_replaces_the_builtin_roots() {
        let store = roots_from_bundle(Some(include_str!("testdata/anchor.pem")));
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn missing_or_empty_cert_file_keeps_the_builtin_roots() {
        let builtin = webpki_roots::TLS_SERVER_ROOTS.len();
        assert_eq!(roots_from_bundle(None).len(), builtin);
        assert_eq!(roots_from_bundle(Some("no pem here")).len(), builtin);
        let corrupt_der_pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        let (store, used_custom) = roots_from_bundle_checked(Some(corrupt_der_pem));
        assert!(!used_custom);
        assert_eq!(store.len(), builtin);
    }

    #[test]
    fn leaf_listed_as_ca_is_trusted_for_its_own_name() {
        let anchor = include_str!("testdata/anchor.pem");
        assert!(verify_with_ca(anchor, anchor, "anchor.test").is_ok());
    }

    #[test]
    fn leaf_listed_as_ca_still_needs_a_matching_name() {
        let anchor = include_str!("testdata/anchor.pem");
        assert!(verify_with_ca(anchor, anchor, "other.test").is_err());
    }

    #[test]
    fn leaf_not_in_the_ca_list_is_refused() {
        let anchor = include_str!("testdata/anchor.pem");
        let other = include_str!("testdata/other.pem");
        assert!(verify_with_ca(anchor, other, "other.test").is_err());
    }

    #[test]
    fn anchored_leaf_enforces_not_before_and_not_after_validity_window() {
        // `testdata/anchor.pem` is valid 2026-01-01T00:00:00Z ..= 2126-01-01T00:00:00Z.
        let anchor = include_str!("testdata/anchor.pem");
        let v = build_server_cert_verifier(false, &[anchor.to_string()], None).unwrap();
        let ee = parse_pem_certificates(anchor).unwrap().remove(0);
        let name = ServerName::try_from("anchor.test".to_string()).unwrap();

        let (nb, na) = extract_x509_validity_unix(ee.as_ref()).unwrap();
        assert!(nb > 0 && na > nb);

        let before = UnixTime::since_unix_epoch(Duration::from_secs((nb - 1) as u64));
        assert!(matches!(
            v.verify_server_cert(&ee, &[], &name, &[], before),
            Err(TlsError::InvalidCertificate(
                rustls::CertificateError::NotValidYet
            ))
        ));

        let within = UnixTime::since_unix_epoch(Duration::from_secs((nb + 60) as u64));
        assert!(v.verify_server_cert(&ee, &[], &name, &[], within).is_ok());

        let after = UnixTime::since_unix_epoch(Duration::from_secs((na + 1) as u64));
        assert!(matches!(
            v.verify_server_cert(&ee, &[], &name, &[], after),
            Err(TlsError::InvalidCertificate(
                rustls::CertificateError::Expired
            ))
        ));
    }

    #[tokio::test]
    async fn fragmented_tls_stream_splits_client_hello_and_passes_subsequent_writes() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        let mut frag = FragmentedTlsStream::new(&mut client);

        // Build a synthetic 100-byte TLS ClientHello record (`0x16 0x03 0x01 0x00 0x64 ...`)
        let body: Vec<u8> = (0u8..100).collect();
        let mut rec = vec![0x16, 0x03, 0x01, 0x00, 100];
        rec.extend_from_slice(&body);

        // Deliver in two partial writes (header + half body, then rest)
        frag.write_all(&rec[..30]).await.unwrap();
        frag.write_all(&rec[30..]).await.unwrap();
        frag.flush().await.unwrap();
        // Subsequent application-data write passes through verbatim
        frag.write_all(b"RAW_AFTER").await.unwrap();
        frag.shutdown().await.unwrap();

        let mut wire = Vec::new();
        server.read_to_end(&mut wire).await.unwrap();

        // Reassemble fragmented handshake records and verify exact payload + record sizes <= 32
        let mut pos = 0;
        let mut reassembled = Vec::new();
        let mut record_count = 0;
        while pos < wire.len() && wire[pos] == 0x16 {
            assert_eq!(&wire[pos..pos + 3], &[0x16, 0x03, 0x01]);
            let rlen = u16::from_be_bytes([wire[pos + 3], wire[pos + 4]]) as usize;
            assert!(rlen > 0 && rlen <= TLS_FRAGMENT_CHUNK_SIZE);
            reassembled.extend_from_slice(&wire[pos + 5..pos + 5 + rlen]);
            pos += 5 + rlen;
            record_count += 1;
        }
        assert_eq!(record_count, 4); // 32 + 32 + 32 + 4
        assert_eq!(reassembled, body);
        assert_eq!(&wire[pos..], b"RAW_AFTER");
    }

    #[test]
    fn parses_multi_block_pem_and_rejects_unterminated() {
        let pem = "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n\
                   -----BEGIN CERTIFICATE-----\nBAUG\n-----END CERTIFICATE-----\n";
        let certs = parse_pem_certificates(pem).unwrap();
        assert_eq!(certs.len(), 2);
        assert_eq!(certs[0].as_ref(), &[1, 2, 3]);
        assert_eq!(certs[1].as_ref(), &[4, 5, 6]);
        assert!(parse_pem_certificates("-----BEGIN CERTIFICATE-----\nAQID").is_err());
        assert!(build_tls_client_config_with_ca(&[], false, &["not-a-pem".to_string()]).is_err());
    }

    #[tokio::test]
    async fn fragmented_tls_stream_propagates_write_errors() {
        let (mut client, server) = tokio::io::duplex(64);
        drop(server); // peer closed -> BrokenPipe on write
        let mut frag = FragmentedTlsStream::new(&mut client);
        let mut rec = vec![0x16, 0x03, 0x01, 0x00, 64];
        rec.extend_from_slice(&[0x42u8; 64]);
        let err = frag.write_all(&rec).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    #[test]
    fn masque_p256_key_parsing_self_signed_cert_and_spki_pinning() {
        let mut scalar = [0u8; 32];
        scalar[31] = 7;
        let sk = P256SigningKey::from_bytes((&scalar).into()).unwrap();
        let expected_point = sk.verifying_key().to_encoded_point(false);

        // 1. Raw 32-byte base64 & hex
        let raw_b64 = base64::engine::general_purpose::STANDARD.encode(scalar);
        let parsed_raw = parse_ec_p256_private_key(&raw_b64).unwrap();
        assert_eq!(parsed_raw.to_bytes().as_slice(), &scalar);

        // 2. SEC1 DER (exact format used by usque config.json)
        let ver = der_wrap(0x02, &[1]);
        let oct = der_wrap(0x04, &scalar);
        let curve = der_wrap(0xa0, &der_wrap(0x06, OID_SECP256R1));
        let sec1_der = der_seq(&[&ver, &oct, &curve]);
        let sec1_b64 = base64::engine::general_purpose::STANDARD.encode(&sec1_der);
        assert_eq!(
            parse_ec_p256_private_key(&sec1_b64)
                .unwrap()
                .to_bytes()
                .as_slice(),
            &scalar
        );

        // 3. PKCS#8 PEM
        let pkcs8_ver = der_wrap(0x02, &[0]);
        let alg = der_seq(&[
            &der_wrap(0x06, OID_ID_EC_PUBLIC_KEY),
            &der_wrap(0x06, OID_SECP256R1),
        ]);
        let inner = der_wrap(0x04, &sec1_der);
        let pkcs8_der = der_seq(&[&pkcs8_ver, &alg, &inner]);
        let pkcs8_pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            base64::engine::general_purpose::STANDARD.encode(&pkcs8_der)
        );
        assert_eq!(
            parse_ec_p256_private_key(&pkcs8_pem)
                .unwrap()
                .to_bytes()
                .as_slice(),
            &scalar
        );

        // 4. Self-signed X.509 v3 cert generation + SPKI extraction + pinning verifier
        let cert = generate_self_signed_p256_cert(&sk).unwrap();
        let spki = extract_x509_spki_der(cert.as_ref()).unwrap();
        let spki_pem = format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            base64::engine::general_purpose::STANDARD.encode(spki)
        );
        let pinned = parse_ec_p256_spki_pem(&spki_pem).unwrap();
        assert_eq!(pinned.as_slice(), expected_point.as_bytes());

        let verifier = PinnedSpkiServerCertVerifier {
            provider: pure_rust_provider(),
            expected_p256_point: pinned,
        };
        let sni = ServerName::try_from("consumer-masque.cloudflareclient.com").unwrap();
        verifier
            .verify_server_cert(&cert, &[], &sni, &[], UnixTime::now())
            .unwrap();

        // Mismatched key must be rejected
        let mut wrong_point = pinned;
        wrong_point[64] ^= 0x01;
        let bad_verifier = PinnedSpkiServerCertVerifier {
            provider: pure_rust_provider(),
            expected_p256_point: wrong_point,
        };
        assert!(
            bad_verifier
                .verify_server_cert(&cert, &[], &sni, &[], UnixTime::now())
                .is_err()
        );

        // Full TLS & QUIC client config builders succeed with client auth + SPKI pin
        let _tls = build_masque_tls_client_config(
            &["h2".to_string()],
            Some(&sk),
            Some(pinned),
            false,
            &[],
        )
        .unwrap();
        let _quic = build_masque_quic_client_config(
            &["h3".to_string()],
            Some(&sk),
            Some(pinned),
            false,
            &[],
        )
        .unwrap();

        // Regression test (M6): edge-case random serial bytes starting with [0x00, 0x80, ...]
        // must always produce a strictly positive minimal DER INTEGER (first value byte in 0x01..=0x7f).
        for raw in [
            [0x00, 0x80, 0xff, 0, 0, 0, 0, 0],
            [0x80, 0x80, 0, 0, 0, 0, 0, 0],
            [0x00, 0x00, 0, 0, 0, 0, 0, 0],
            [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        ] {
            let encoded = encode_positive_der_serial(raw);
            let (tag, val, tail) = read_der_tlv(&encoded).unwrap();
            assert_eq!(tag, 0x02);
            assert!(tail.is_empty());
            assert_eq!(val.len(), 8);
            assert!(val[0] >= 1 && val[0] <= 0x7f);
        }
    }

    #[test]
    fn active_crypto_provider_supports_quic_and_pq_when_aws_lc() {
        let prov = crypto_provider();
        let tls13_quic_count = prov
            .cipher_suites
            .iter()
            .filter(|cs| {
                matches!(
                    cs,
                    rustls::SupportedCipherSuite::Tls13(s) if s.quic.is_some()
                )
            })
            .count();
        assert!(
            tls13_quic_count >= 3,
            "active provider must enable QUIC on all 3 TLS 1.3 suites, got {tls13_quic_count}"
        );
        assert_eq!(
            prov.kx_groups.first().map(|g| g.name()),
            Some(rustls::NamedGroup::X25519MLKEM768)
        );
        #[cfg(feature = "aws-lc")]
        {
            assert!(crate::has_hw_asm_crypto());
        }
        #[cfg(not(feature = "aws-lc"))]
        {
            assert!(!crate::has_hw_asm_crypto());
        }

        // Verify fast cipher suite & KX ordering (AES-128 before AES-256 when HW AES is present,
        // ChaCha20 first otherwise; X25519 always before secp384r1).
        let first_suite = prov.cipher_suites[0].suite();
        if prefer_chacha20_cipher() {
            assert_eq!(
                first_suite,
                rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
            );
        } else {
            assert_eq!(first_suite, rustls::CipherSuite::TLS13_AES_128_GCM_SHA256);
        }
        let pos_x25519 = prov
            .kx_groups
            .iter()
            .position(|g| g.name() == rustls::NamedGroup::X25519);
        let pos_p384 = prov
            .kx_groups
            .iter()
            .position(|g| g.name() == rustls::NamedGroup::secp384r1);
        if let (Some(x), Some(p)) = (pos_x25519, pos_p384) {
            assert!(x < p, "X25519 must be preferred ahead of secp384r1");
        }
    }

    #[test]
    fn shared_http1_config_and_p256_resolver_are_cached() {
        let a = shared_http1_client_config().unwrap();
        let b = shared_http1_client_config().unwrap();
        assert!(Arc::ptr_eq(&a, &b));

        // Verify `shared_http1_client_config()` disables TLS session resumption so `direct` and
        // VPN probes cannot share `NewSessionTicket` PSKs across egress identities.
        {
            use std::io::Write as _;

            #[derive(Debug)]
            struct StaticServerCert(Arc<CertifiedKey>);
            impl rustls::server::ResolvesServerCert for StaticServerCert {
                fn resolve(
                    &self,
                    _client_hello: rustls::server::ClientHello<'_>,
                ) -> Option<Arc<CertifiedKey>> {
                    Some(Arc::clone(&self.0))
                }
            }

            let srv_sk = P256SigningKey::from_slice(&[0x55u8; 32]).unwrap();
            let srv_cert = generate_self_signed_p256_cert(&srv_sk).unwrap();
            let srv_signer: Arc<dyn RustlsSigningKey> =
                Arc::new(P256ClientSigningKey { key: srv_sk });
            let srv_ck = Arc::new(CertifiedKey::new(vec![srv_cert], srv_signer));
            let srv_cfg = Arc::new(
                rustls::ServerConfig::builder_with_provider(crypto_provider())
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_no_client_auth()
                    .with_cert_resolver(Arc::new(StaticServerCert(srv_ck))),
            );
            let mut cli_cfg = (*a).clone();
            cli_cfg
                .dangerous()
                .set_certificate_verifier(build_server_cert_verifier(true, &[], None).unwrap());
            let shared_cli_cfg = Arc::new(cli_cfg);

            let mut control_cfg = (*shared_cli_cfg).clone();
            control_cfg.resumption = rustls::client::Resumption::in_memory_sessions(16);
            let control_cli_cfg = Arc::new(control_cfg);

            let run_hs = |cli_cfg: &Arc<ClientConfig>, srv_cfg: &Arc<rustls::ServerConfig>| {
                let sni = rustls::pki_types::ServerName::try_from("localhost").unwrap();
                let mut cli = rustls::ClientConnection::new(Arc::clone(cli_cfg), sni).unwrap();
                let mut srv = rustls::ServerConnection::new(Arc::clone(srv_cfg)).unwrap();
                let mut c2s = Vec::new();
                let mut s2c = Vec::new();
                let mut sent_post_hs = false;
                for _ in 0..16 {
                    c2s.clear();
                    let _ = cli.write_tls(&mut c2s).unwrap();
                    if !c2s.is_empty() {
                        let _ = srv.read_tls(&mut &c2s[..]).unwrap();
                        let _ = srv.process_new_packets().unwrap();
                    }
                    if !srv.is_handshaking() && !sent_post_hs {
                        sent_post_hs = true;
                        let _ = srv.writer().write_all(b"x");
                    }
                    s2c.clear();
                    let _ = srv.write_tls(&mut s2c).unwrap();
                    if !s2c.is_empty() {
                        let _ = cli.read_tls(&mut &s2c[..]).unwrap();
                        let _ = cli.process_new_packets().unwrap();
                    }
                    if !cli.is_handshaking()
                        && !srv.is_handshaking()
                        && sent_post_hs
                        && s2c.is_empty()
                        && c2s.is_empty()
                    {
                        break;
                    }
                }
                cli.handshake_kind()
            };

            // Positive control: server issues usable TLS 1.3 tickets when resumption is enabled.
            assert_eq!(
                run_hs(&control_cli_cfg, &srv_cfg),
                Some(rustls::HandshakeKind::Full)
            );
            assert_eq!(
                run_hs(&control_cli_cfg, &srv_cfg),
                Some(rustls::HandshakeKind::Resumed)
            );

            // Actual shared config MUST stay Full on repeated handshakes.
            assert_eq!(
                run_hs(&shared_cli_cfg, &srv_cfg),
                Some(rustls::HandshakeKind::Full)
            );
            assert_eq!(
                run_hs(&shared_cli_cfg, &srv_cfg),
                Some(rustls::HandshakeKind::Full),
                "shared_http1_client_config must not resume TLS session tickets across handshakes"
            );
        }

        let sk = P256SigningKey::from_slice(&[0x44u8; 32]).unwrap();
        let resolver = build_p256_client_cert_resolver(&sk);
        let schemes = [SignatureScheme::ECDSA_NISTP256_SHA256];
        let c1 = resolver.resolve(&[], &schemes).unwrap();
        let c2 = resolver.resolve(&[], &schemes).unwrap();
        assert!(Arc::ptr_eq(&c1, &c2));

        // Verify NTP forward and backward wall-clock jumps invalidate cached cert immediately
        // (critical on Keenetic routers without battery-backed RTCs).
        let dyn_res = DynamicP256ClientCertResolver {
            key: sk,
            cached: std::sync::RwLock::new(None),
        };
        let t0 = Instant::now();
        let unix0 = 1_700_000_000u64;
        let k0 = dyn_res.resolve_at(t0, unix0, &schemes).unwrap();
        let k_same = dyn_res.resolve_at(t0, unix0 + 60, &schemes).unwrap();
        assert!(Arc::ptr_eq(&k0, &k_same));
        // Forward NTP jump past 12h TTL regenerates cert
        let k_fwd = dyn_res
            .resolve_at(t0, unix0 + P256_CERT_CACHE_TTL.as_secs(), &schemes)
            .unwrap();
        assert!(!Arc::ptr_eq(&k0, &k_fwd));
        // Backward NTP jump > 30s regenerates cert
        let k_back = dyn_res
            .resolve_at(t0, unix0 + P256_CERT_CACHE_TTL.as_secs() - 31, &schemes)
            .unwrap();
        assert!(!Arc::ptr_eq(&k_fwd, &k_back));
    }
}
