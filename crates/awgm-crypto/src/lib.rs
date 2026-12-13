pub mod aead;
pub mod ech;
pub mod mieru_crypto;
pub mod quic_crypto;
pub mod reality;
pub mod tls;
pub mod utls;
pub mod vision;

use anyhow::Result;
use base64::Engine;
use rand_core::OsRng;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

/// Returns a human-readable identifier of the compiled cryptographic backend.
pub const fn crypto_backend_name() -> &'static str {
    #[cfg(feature = "aws-lc")]
    {
        "aws-lc-rs (hw/asm + PQ)"
    }
    #[cfg(not(feature = "aws-lc"))]
    {
        "pure-rust (RustCrypto)"
    }
}

/// Returns `true` when compiled with the AWS-LC / BoringSSL hardware assembly backend.
pub const fn has_hw_asm_crypto() -> bool {
    cfg!(feature = "aws-lc")
}

pub fn random_bytes(buf: &mut [u8]) -> Result<()> {
    getrandom::getrandom(buf).map_err(|e| anyhow::anyhow!("getrandom failed: {e}"))
}

pub fn generate_uuid_v4() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// Generates a REALITY X25519 keypair in raw URL-safe base64 without padding
/// (exact format used by `xray x25519` and `sing-box generate reality-keypair`).
pub fn generate_reality_keypair() -> (String, String) {
    let secret = StaticSecret::random_from_rng(OsRng);
    let public = PublicKey::from(&secret);
    let raw_priv = Zeroizing::new(secret.to_bytes());
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    (
        b64.encode(raw_priv.as_slice()),
        b64.encode(public.to_bytes()),
    )
}

/// Generates a WireGuard / AmneziaWG X25519 keypair in standard base64 with padding.
pub fn generate_wg_keypair() -> (String, String) {
    let secret = StaticSecret::random_from_rng(OsRng);
    let public = PublicKey::from(&secret);
    let raw_priv = Zeroizing::new(secret.to_bytes());
    let b64 = base64::engine::general_purpose::STANDARD;
    (
        b64.encode(raw_priv.as_slice()),
        b64.encode(public.to_bytes()),
    )
}

/// Decodes a 32-byte WireGuard / AmneziaWG key from base64 (standard/no-pad/url-safe) or 64-char hex.
pub fn decode_wg_key(s: &str) -> Result<[u8; 32]> {
    let trimmed = s.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut out = Zeroizing::new([0u8; 32]);
        hex::decode_to_slice(trimmed, &mut *out)
            .map_err(|e| anyhow::anyhow!("invalid hex WireGuard/AWG key: {e}"))?;
        return Ok(*out);
    }
    if !(43..=44).contains(&trimmed.len()) {
        anyhow::bail!(
            "WireGuard/AWG key must be 32 bytes (invalid encoded length {})",
            trimmed.len()
        );
    }
    let mut scratch = Zeroizing::new([0u8; 34]);
    let n = base64::engine::general_purpose::STANDARD
        .decode_slice(trimmed, &mut *scratch)
        .or_else(|_| {
            base64::engine::general_purpose::STANDARD_NO_PAD.decode_slice(trimmed, &mut *scratch)
        })
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode_slice(trimmed, &mut *scratch))
        .or_else(|_| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD.decode_slice(trimmed, &mut *scratch)
        })
        .map_err(|e| anyhow::anyhow!("invalid WireGuard/AWG key encoding: {e}"))?;
    if n != 32 {
        anyhow::bail!("WireGuard/AWG key must be 32 bytes, got {n}");
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&scratch[..32]);
    Ok(out)
}

pub fn decode_reality_key(s: &str) -> Result<[u8; 32]> {
    let trimmed = s.trim();
    if !(43..=44).contains(&trimmed.len()) {
        anyhow::bail!(
            "reality key must be 32 bytes (invalid encoded length {})",
            trimmed.len()
        );
    }
    let mut scratch = Zeroizing::new([0u8; 34]);
    let n = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode_slice(trimmed, &mut *scratch)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode_slice(trimmed, &mut *scratch))
        .or_else(|_| {
            base64::engine::general_purpose::STANDARD_NO_PAD.decode_slice(trimmed, &mut *scratch)
        })
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode_slice(trimmed, &mut *scratch))
        .map_err(|e| anyhow::anyhow!("invalid base64 reality key: {e}"))?;
    if n != 32 {
        anyhow::bail!("reality key must be 32 bytes, got {n}");
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&scratch[..32]);
    Ok(out)
}

pub fn decode_short_id(s: &str) -> Result<Vec<u8>> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed.len() > 16 || !trimmed.len().is_multiple_of(2) {
        anyhow::bail!(
            "short_id must be even hex up to 16 chars, got '{}'",
            trimmed
        );
    }
    hex::decode(trimmed).map_err(|e| anyhow::anyhow!("invalid short_id hex: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reality_keypair_roundtrip() {
        let (priv_k, pub_k) = generate_reality_keypair();
        let priv_b = decode_reality_key(&priv_k).unwrap();
        let pub_b = decode_reality_key(&pub_k).unwrap();
        let derived = PublicKey::from(&StaticSecret::from(priv_b));
        assert_eq!(derived.to_bytes(), pub_b);
    }
}
