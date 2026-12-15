#![cfg_attr(
    all(target_arch = "mips", target_endian = "little", not(feature = "aws-lc")),
    feature(asm_experimental_arch)
)]

pub mod aead;
pub mod chrome_quic;
pub mod ech;
pub mod mieru_crypto;
#[cfg(any(
    all(target_arch = "mips", target_endian = "little", not(feature = "aws-lc")),
    test
))]
pub mod mips32r2_chacha;
#[cfg(not(feature = "aws-lc"))]
pub mod pq_kx;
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
    #[cfg(all(not(feature = "aws-lc"), target_arch = "mips", target_endian = "little"))]
    {
        "pure-rust (RustCrypto + MIPS32r2 ASM)"
    }
    #[cfg(all(
        not(feature = "aws-lc"),
        not(all(target_arch = "mips", target_endian = "little"))
    ))]
    {
        "pure-rust (RustCrypto)"
    }
}

/// Returns `true` when compiled with the AWS-LC / BoringSSL hardware assembly backend.
pub const fn has_hw_asm_crypto() -> bool {
    cfg!(feature = "aws-lc")
}

/// Applies raw RFC 8439 ChaCha20 keystream XOR in place (counter = `counter`),
/// using the MIPS32r2 ASM kernel on `mipsel` and `chacha20` (NEON/AVX2/soft) elsewhere.
#[inline]
pub fn chacha20_xor_bytes(buf: &mut [u8], key: &[u8; 32], counter: u32, nonce: &[u8; 12]) {
    #[cfg(all(target_arch = "mips", target_endian = "little", not(feature = "aws-lc")))]
    {
        mips32r2_chacha::chacha20_xor_bytes(buf, key, counter, nonce);
    }
    #[cfg(not(all(target_arch = "mips", target_endian = "little", not(feature = "aws-lc"))))]
    {
        use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
        let mut cip = chacha20::ChaCha20::new(key.into(), nonce.into());
        if counter != 0 {
            cip.seek((counter as u64) * 64);
        }
        cip.apply_keystream(buf);
    }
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

    #[test]
    fn chacha20_xor_bytes_matches_rfc8439_and_mips_backend() {
        // RFC 8439 §2.4.2 test vector
        let key: [u8; 32] = hex::decode(
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let nonce: [u8; 12] = hex::decode("000000000000004a00000000")
            .unwrap()
            .try_into()
            .unwrap();
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expected_ct = hex::decode(
            "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b\
             f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8\
             07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736\
             5af90bbf74a35be6b40b8eedf2785e42874d",
        )
        .unwrap();
        let mut buf = pt.to_vec();
        chacha20_xor_bytes(&mut buf, &key, 1, &nonce);
        assert_eq!(buf, expected_ct);

        // Parity between chacha20_xor_bytes and mips32r2_chacha::chacha20_xor_bytes across counters & lengths
        for counter in [0u32, 1u32, 7u32] {
            for len in [0usize, 1, 16, 63, 64, 65, 191] {
                let src: Vec<u8> = (0..len)
                    .map(|i| (i as u8).wrapping_mul(37).wrapping_add(11))
                    .collect();
                let mut a = src.clone();
                let mut b = src.clone();
                chacha20_xor_bytes(&mut a, &key, counter, &nonce);
                mips32r2_chacha::chacha20_xor_bytes(&mut b, &key, counter, &nonce);
                assert_eq!(a, b, "parity mismatch counter={counter} len={len}");
                // Involution: applying again recovers original plaintext
                chacha20_xor_bytes(&mut a, &key, counter, &nonce);
                assert_eq!(a, src);
            }
        }
    }
}
