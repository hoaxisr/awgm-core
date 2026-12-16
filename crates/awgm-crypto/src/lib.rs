#![cfg_attr(
    all(target_arch = "mips", target_endian = "little", not(feature = "aws-lc")),
    feature(asm_experimental_arch)
)]

pub mod aead;
pub mod aes_ctr;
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

/// Pre-expanded RFC 8439 ChaCha20 key optimized for 16-byte AWG 3.x header-protection masks
/// (counter = 0). Uses a zero-stack-scrub MIPS32r2 ASM block on `mipsel`, a single-block scalar
/// kernel or 4-way ARMv8 NEON SIMD (`mask16_x4`) on `aarch64`, avoiding `chacha20`'s 4-block
/// 256-byte buffer waste when only 16 mask bytes are needed per packet.
#[derive(Clone)]
pub struct ChaCha20HeaderKey {
    key_words: Zeroizing<[u32; 8]>,
}

impl std::fmt::Debug for ChaCha20HeaderKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ChaCha20HeaderKey([REDACTED])")
    }
}

impl ChaCha20HeaderKey {
    pub fn new(key: &[u8; 32]) -> Self {
        let mut kw = Zeroizing::new([0u32; 8]);
        for (i, w) in kw.iter_mut().enumerate() {
            *w = u32::from_le_bytes([
                key[i * 4],
                key[i * 4 + 1],
                key[i * 4 + 2],
                key[i * 4 + 3],
            ]);
        }
        Self { key_words: kw }
    }

    #[inline]
    pub fn mask16(&self, nonce: &[u8; 12]) -> [u8; 16] {
        #[cfg(all(target_arch = "mips", target_endian = "little", not(feature = "aws-lc")))]
        {
            mips32r2_chacha::chacha20_block0_16_words(&self.key_words, nonce)
        }
        #[cfg(not(all(target_arch = "mips", target_endian = "little", not(feature = "aws-lc"))))]
        {
            chacha20_block0_16_scalar(&self.key_words, nonce)
        }
    }

    /// Computes four independent 16-byte ChaCha20 counter=0 header masks in parallel
    /// (4-way ARMv8 NEON SIMD on `aarch64`, scalar fallback elsewhere).
    #[inline]
    pub fn mask16_x4(&self, nonces: &[[u8; 12]; 4]) -> [[u8; 16]; 4] {
        #[cfg(target_arch = "aarch64")]
        {
            // SAFETY: NEON (`asimd`) is mandatory on all AArch64 targets.
            unsafe { chacha20_block0_16_x4_neon(&self.key_words, nonces) }
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            [
                self.mask16(&nonces[0]),
                self.mask16(&nonces[1]),
                self.mask16(&nonces[2]),
                self.mask16(&nonces[3]),
            ]
        }
    }
}

#[cfg(not(all(target_arch = "mips", target_endian = "little", not(feature = "aws-lc"))))]
#[inline]
fn chacha20_block0_16_scalar(key: &[u32; 8], nonce: &[u8; 12]) -> [u8; 16] {
    #[inline(always)]
    fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        s[a] = s[a].wrapping_add(s[b]);
        s[d] = (s[d] ^ s[a]).rotate_left(16);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] = (s[b] ^ s[c]).rotate_left(12);
        s[a] = s[a].wrapping_add(s[b]);
        s[d] = (s[d] ^ s[a]).rotate_left(8);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] = (s[b] ^ s[c]).rotate_left(7);
    }
    let mut w = [
        0x6170_7865u32,
        0x3320_646e,
        0x7962_2d32,
        0x6b20_6574,
        key[0],
        key[1],
        key[2],
        key[3],
        key[4],
        key[5],
        key[6],
        key[7],
        0,
        u32::from_le_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]),
        u32::from_le_bytes([nonce[4], nonce[5], nonce[6], nonce[7]]),
        u32::from_le_bytes([nonce[8], nonce[9], nonce[10], nonce[11]]),
    ];
    for _ in 0..10 {
        qr(&mut w, 0, 4, 8, 12);
        qr(&mut w, 1, 5, 9, 13);
        qr(&mut w, 2, 6, 10, 14);
        qr(&mut w, 3, 7, 11, 15);
        qr(&mut w, 0, 5, 10, 15);
        qr(&mut w, 1, 6, 11, 12);
        qr(&mut w, 2, 7, 8, 13);
        qr(&mut w, 3, 4, 9, 14);
    }
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&w[0].wrapping_add(0x6170_7865).to_le_bytes());
    out[4..8].copy_from_slice(&w[1].wrapping_add(0x3320_646e).to_le_bytes());
    out[8..12].copy_from_slice(&w[2].wrapping_add(0x7962_2d32).to_le_bytes());
    out[12..16].copy_from_slice(&w[3].wrapping_add(0x6b20_6574).to_le_bytes());
    out
}

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn chacha20_block0_16_x4_neon(key: &[u32; 8], nonces: &[[u8; 12]; 4]) -> [[u8; 16]; 4] {
    use core::arch::aarch64::*;
    #[inline(always)]
    unsafe fn rot16(x: uint32x4_t) -> uint32x4_t {
        unsafe { vreinterpretq_u32_u16(vrev32q_u16(vreinterpretq_u16_u32(x))) }
    }
    #[inline(always)]
    unsafe fn qr_neon(
        a: &mut uint32x4_t,
        b: &mut uint32x4_t,
        c: &mut uint32x4_t,
        d: &mut uint32x4_t,
    ) {
        unsafe {
            *a = vaddq_u32(*a, *b);
            *d = rot16(veorq_u32(*d, *a));
            *c = vaddq_u32(*c, *d);
            let t = veorq_u32(*b, *c);
            *b = vsriq_n_u32(vshlq_n_u32(t, 12), t, 20);
            *a = vaddq_u32(*a, *b);
            let t = veorq_u32(*d, *a);
            *d = vsriq_n_u32(vshlq_n_u32(t, 8), t, 24);
            *c = vaddq_u32(*c, *d);
            let t = veorq_u32(*b, *c);
            *b = vsriq_n_u32(vshlq_n_u32(t, 7), t, 25);
        }
    }
    unsafe {
        let c0 = vdupq_n_u32(0x6170_7865);
        let c1 = vdupq_n_u32(0x3320_646e);
        let c2 = vdupq_n_u32(0x7962_2d32);
        let c3 = vdupq_n_u32(0x6b20_6574);
        let mut s0 = c0;
        let mut s1 = c1;
        let mut s2 = c2;
        let mut s3 = c3;
        let mut s4 = vdupq_n_u32(key[0]);
        let mut s5 = vdupq_n_u32(key[1]);
        let mut s6 = vdupq_n_u32(key[2]);
        let mut s7 = vdupq_n_u32(key[3]);
        let mut s8 = vdupq_n_u32(key[4]);
        let mut s9 = vdupq_n_u32(key[5]);
        let mut s10 = vdupq_n_u32(key[6]);
        let mut s11 = vdupq_n_u32(key[7]);
        let mut s12 = vdupq_n_u32(0);
        let n0 = [
            u32::from_le_bytes([nonces[0][0], nonces[0][1], nonces[0][2], nonces[0][3]]),
            u32::from_le_bytes([nonces[1][0], nonces[1][1], nonces[1][2], nonces[1][3]]),
            u32::from_le_bytes([nonces[2][0], nonces[2][1], nonces[2][2], nonces[2][3]]),
            u32::from_le_bytes([nonces[3][0], nonces[3][1], nonces[3][2], nonces[3][3]]),
        ];
        let n1 = [
            u32::from_le_bytes([nonces[0][4], nonces[0][5], nonces[0][6], nonces[0][7]]),
            u32::from_le_bytes([nonces[1][4], nonces[1][5], nonces[1][6], nonces[1][7]]),
            u32::from_le_bytes([nonces[2][4], nonces[2][5], nonces[2][6], nonces[2][7]]),
            u32::from_le_bytes([nonces[3][4], nonces[3][5], nonces[3][6], nonces[3][7]]),
        ];
        let n2 = [
            u32::from_le_bytes([nonces[0][8], nonces[0][9], nonces[0][10], nonces[0][11]]),
            u32::from_le_bytes([nonces[1][8], nonces[1][9], nonces[1][10], nonces[1][11]]),
            u32::from_le_bytes([nonces[2][8], nonces[2][9], nonces[2][10], nonces[2][11]]),
            u32::from_le_bytes([nonces[3][8], nonces[3][9], nonces[3][10], nonces[3][11]]),
        ];
        let mut s13 = vld1q_u32(n0.as_ptr());
        let mut s14 = vld1q_u32(n1.as_ptr());
        let mut s15 = vld1q_u32(n2.as_ptr());

        for _ in 0..10 {
            qr_neon(&mut s0, &mut s4, &mut s8, &mut s12);
            qr_neon(&mut s1, &mut s5, &mut s9, &mut s13);
            qr_neon(&mut s2, &mut s6, &mut s10, &mut s14);
            qr_neon(&mut s3, &mut s7, &mut s11, &mut s15);
            qr_neon(&mut s0, &mut s5, &mut s10, &mut s15);
            qr_neon(&mut s1, &mut s6, &mut s11, &mut s12);
            qr_neon(&mut s2, &mut s7, &mut s8, &mut s13);
            qr_neon(&mut s3, &mut s4, &mut s9, &mut s14);
        }

        let mut w0 = [0u32; 4];
        let mut w1 = [0u32; 4];
        let mut w2 = [0u32; 4];
        let mut w3 = [0u32; 4];
        vst1q_u32(w0.as_mut_ptr(), vaddq_u32(s0, c0));
        vst1q_u32(w1.as_mut_ptr(), vaddq_u32(s1, c1));
        vst1q_u32(w2.as_mut_ptr(), vaddq_u32(s2, c2));
        vst1q_u32(w3.as_mut_ptr(), vaddq_u32(s3, c3));

        let mut out = [[0u8; 16]; 4];
        for i in 0..4 {
            out[i][0..4].copy_from_slice(&w0[i].to_le_bytes());
            out[i][4..8].copy_from_slice(&w1[i].to_le_bytes());
            out[i][8..12].copy_from_slice(&w2[i].to_le_bytes());
            out[i][12..16].copy_from_slice(&w3[i].to_le_bytes());
        }
        out
    }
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

        let hpk = ChaCha20HeaderKey::new(&key);
        let nonces = [
            nonce,
            [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12],
            [0xff; 12],
            [0x00; 12],
        ];
        let x4 = hpk.mask16_x4(&nonces);
        for (idx, n) in nonces.iter().enumerate() {
            let mut expected = [0u8; 16];
            chacha20_xor_bytes(&mut expected, &key, 0, n);
            assert_eq!(hpk.mask16(n), expected);
            assert_eq!(x4[idx], expected);
        }
    }
}
