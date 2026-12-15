use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit as BlockKeyInit};
use aes::{Aes128, Aes256};
#[cfg(not(feature = "aws-lc"))]
use aes_gcm::aead::AeadInPlace;
#[cfg(not(feature = "aws-lc"))]
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce as AesNonce};
use anyhow::{Result, bail};
use base64::Engine;
#[cfg(all(
    not(feature = "aws-lc"),
    not(all(target_arch = "mips", target_endian = "little"))
))]
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce};
#[cfg(all(not(feature = "aws-lc"), target_arch = "mips", target_endian = "little"))]
use crate::mips32r2_chacha::MipsChaCha20Poly1305;
use hkdf::Hkdf;
use md5::{Digest, Md5};
use sha1::Sha1;
use zeroize::Zeroizing;

pub const AEAD_TAG_LEN: usize = 16;
pub const AEAD_NONCE_LEN: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsCipherKind {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20IetfPoly1305,
    Blake3Aes128Gcm,
    Blake3Aes256Gcm,
    Blake3ChaCha20Poly1305,
}

impl SsCipherKind {
    pub fn parse(method: &str) -> Result<Self> {
        match method.to_ascii_lowercase().as_str() {
            "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "aes-256-gcm" => Ok(Self::Aes256Gcm),
            "chacha20-ietf-poly1305" | "chacha20-poly1305" => Ok(Self::ChaCha20IetfPoly1305),
            "2022-blake3-aes-128-gcm" => Ok(Self::Blake3Aes128Gcm),
            "2022-blake3-aes-256-gcm" => Ok(Self::Blake3Aes256Gcm),
            "2022-blake3-chacha20-poly1305" => Ok(Self::Blake3ChaCha20Poly1305),
            other => bail!("unsupported shadowsocks cipher method: {other}"),
        }
    }

    pub fn is_2022(self) -> bool {
        matches!(
            self,
            Self::Blake3Aes128Gcm | Self::Blake3Aes256Gcm | Self::Blake3ChaCha20Poly1305
        )
    }

    pub fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm | Self::Blake3Aes128Gcm => 16,
            Self::Aes256Gcm
            | Self::ChaCha20IetfPoly1305
            | Self::Blake3Aes256Gcm
            | Self::Blake3ChaCha20Poly1305 => 32,
        }
    }

    pub fn salt_len(self) -> usize {
        self.key_len()
    }

    /// Derive master key from config password:
    /// - Legacy AEAD: OpenSSL EVP_BytesToKey(MD5)
    /// - SS-2022: raw base64-decoded PSK of exact key_len
    pub fn derive_master_key(self, password: &str) -> Result<Vec<u8>> {
        if self.is_2022() {
            let trimmed = password.trim();
            let want = self.key_len();
            let (min_b64, max_b64) = match want {
                16 => (22, 24),
                32 => (43, 44),
                _ => (1, 64),
            };
            if !(min_b64..=max_b64).contains(&trimmed.len()) {
                bail!(
                    "SS-2022 key must be {want} bytes (invalid encoded length {})",
                    trimmed.len()
                );
            }
            let mut scratch = Zeroizing::new([0u8; 48]);
            let n = base64::engine::general_purpose::STANDARD
                .decode_slice(trimmed, &mut *scratch)
                .or_else(|_| {
                    base64::engine::general_purpose::STANDARD_NO_PAD
                        .decode_slice(trimmed, &mut *scratch)
                })
                .map_err(|e| anyhow::anyhow!("invalid base64 SS-2022 password: {e}"))?;
            if n != want {
                bail!("SS-2022 key must be {want} bytes, got {n}");
            }
            Ok(scratch[..want].to_vec())
        } else {
            Ok(evp_bytes_to_key(password.as_bytes(), self.key_len()))
        }
    }

    pub fn derive_session_cipher(self, master_key: &[u8], salt: &[u8]) -> Result<AeadCipher> {
        let subkey = Zeroizing::new(if self.is_2022() {
            ss2022_session_subkey(master_key, salt, self.key_len())
        } else {
            ss_aead_subkey(master_key, salt, self.key_len())?
        });
        AeadCipher::new(self, &subkey)
    }
}

/// Legacy Shadowsocks key derivation (OpenSSL EVP_BytesToKey with MD5, no salt).
pub fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(key_len + 16);
    let mut prev: Option<Zeroizing<[u8; 16]>> = None;
    while out.len() < key_len {
        let mut hasher = Md5::new();
        if let Some(ref p) = prev {
            hasher.update(**p);
        }
        hasher.update(password);
        let digest = Zeroizing::new(<[u8; 16]>::from(hasher.finalize()));
        out.extend_from_slice(&*digest);
        prev = Some(digest);
    }
    out.truncate(key_len);
    out
}

/// Legacy Shadowsocks AEAD per-session subkey: HKDF-SHA1(ikm = master_key, salt = salt, info = "ss-subkey").
pub fn ss_aead_subkey(master_key: &[u8], salt: &[u8], key_len: usize) -> Result<Vec<u8>> {
    let hk = Hkdf::<Sha1>::new(Some(salt), master_key);
    let mut okm = vec![0u8; key_len];
    hk.expand(b"ss-subkey", &mut okm)
        .map_err(|_| anyhow::anyhow!("HKDF-SHA1 expand failed"))?;
    Ok(okm)
}

/// Shadowsocks-2022 per-session subkey: BLAKE3 derive_key("shadowsocks 2022 session subkey", psk || salt).
pub fn ss2022_session_subkey(psk: &[u8], salt: &[u8], key_len: usize) -> Vec<u8> {
    let mut hasher = Zeroizing::new(blake3::Hasher::new_derive_key(
        "shadowsocks 2022 session subkey",
    ));
    hasher.update(psk);
    hasher.update(salt);
    let mut out = vec![0u8; key_len];
    let mut xof = Zeroizing::new(hasher.finalize_xof());
    xof.fill(&mut out);
    out
}

/// AES-128/256-ECB single 16-byte block encrypt/decrypt for SS-2022 UDP packet header protection.
pub fn ss2022_aes_ecb_encrypt_block(key: &[u8], block: &mut [u8; 16]) -> Result<()> {
    match key.len() {
        16 => {
            let cipher =
                Aes128::new_from_slice(key).map_err(|_| anyhow::anyhow!("invalid AES-128 key"))?;
            cipher.encrypt_block(block.into());
            Ok(())
        }
        32 => {
            let cipher =
                Aes256::new_from_slice(key).map_err(|_| anyhow::anyhow!("invalid AES-256 key"))?;
            cipher.encrypt_block(block.into());
            Ok(())
        }
        n => bail!("invalid AES-ECB key length: {n}"),
    }
}

/// Pre-expanded AES-128 / AES-256 ECB block cipher for SS-2022 UDP headers, avoiding
/// per-packet AES key-schedule expansion on hot UDP paths.
pub enum Ss2022AesEcb {
    Aes128(Box<Aes128>),
    Aes256(Box<Aes256>),
}

impl Ss2022AesEcb {
    pub fn new(key: &[u8]) -> Result<Self> {
        match key.len() {
            16 => Ok(Self::Aes128(Box::new(
                Aes128::new_from_slice(key).map_err(|_| anyhow::anyhow!("invalid AES-128 key"))?,
            ))),
            32 => Ok(Self::Aes256(Box::new(
                Aes256::new_from_slice(key).map_err(|_| anyhow::anyhow!("invalid AES-256 key"))?,
            ))),
            n => bail!("invalid AES-ECB key length: {n}"),
        }
    }

    #[inline]
    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        match self {
            Self::Aes128(c) => c.encrypt_block(block.into()),
            Self::Aes256(c) => c.encrypt_block(block.into()),
        }
    }

    #[inline]
    pub fn decrypt_block(&self, block: &mut [u8; 16]) {
        match self {
            Self::Aes128(c) => c.decrypt_block(block.into()),
            Self::Aes256(c) => c.decrypt_block(block.into()),
        }
    }
}

pub fn ss2022_aes_ecb_decrypt_block(key: &[u8], block: &mut [u8; 16]) -> Result<()> {
    match key.len() {
        16 => {
            let cipher =
                Aes128::new_from_slice(key).map_err(|_| anyhow::anyhow!("invalid AES-128 key"))?;
            cipher.decrypt_block(block.into());
            Ok(())
        }
        32 => {
            let cipher =
                Aes256::new_from_slice(key).map_err(|_| anyhow::anyhow!("invalid AES-256 key"))?;
            cipher.decrypt_block(block.into());
            Ok(())
        }
        n => bail!("invalid AES-ECB key length: {n}"),
    }
}

/// Opaque AEAD cipher backed by AWS-LC hardware/ASM when compiled with `--features aws-lc`,
/// or pure-Rust RustCrypto otherwise, preserving an identical additive public API across features.
pub struct AeadCipher(AeadCipherInner);

#[cfg(feature = "aws-lc")]
enum AeadCipherInner {
    AwsLc(aws_lc_rs::aead::LessSafeKey),
}

#[cfg(not(feature = "aws-lc"))]
enum AeadCipherInner {
    Aes128Gcm(Box<Aes128Gcm>),
    Aes256Gcm(Box<Aes256Gcm>),
    #[cfg(not(all(target_arch = "mips", target_endian = "little")))]
    ChaCha20Poly1305(Box<ChaCha20Poly1305>),
    #[cfg(all(target_arch = "mips", target_endian = "little"))]
    ChaCha20Poly1305(Box<MipsChaCha20Poly1305>),
}

#[cfg(feature = "aws-lc")]
impl AeadCipher {
    pub fn new(kind: SsCipherKind, key: &[u8]) -> Result<Self> {
        let alg = match kind {
            SsCipherKind::Aes128Gcm | SsCipherKind::Blake3Aes128Gcm => {
                &aws_lc_rs::aead::AES_128_GCM
            }
            SsCipherKind::Aes256Gcm | SsCipherKind::Blake3Aes256Gcm => {
                &aws_lc_rs::aead::AES_256_GCM
            }
            SsCipherKind::ChaCha20IetfPoly1305 | SsCipherKind::Blake3ChaCha20Poly1305 => {
                &aws_lc_rs::aead::CHACHA20_POLY1305
            }
        };
        let unbound = aws_lc_rs::aead::UnboundKey::new(alg, key)
            .map_err(|_| anyhow::anyhow!("invalid AEAD key length for {kind:?}"))?;
        Ok(Self(AeadCipherInner::AwsLc(
            aws_lc_rs::aead::LessSafeKey::new(unbound),
        )))
    }

    pub fn new_aes128_gcm(key: &[u8; 16]) -> Self {
        let unbound = aws_lc_rs::aead::UnboundKey::new(&aws_lc_rs::aead::AES_128_GCM, key)
            .expect("16-byte AES-128-GCM key is valid");
        Self(AeadCipherInner::AwsLc(aws_lc_rs::aead::LessSafeKey::new(
            unbound,
        )))
    }

    pub fn new_aes256_gcm(key: &[u8; 32]) -> Self {
        let unbound = aws_lc_rs::aead::UnboundKey::new(&aws_lc_rs::aead::AES_256_GCM, key)
            .expect("32-byte AES-256-GCM key is valid");
        Self(AeadCipherInner::AwsLc(aws_lc_rs::aead::LessSafeKey::new(
            unbound,
        )))
    }

    pub fn new_chacha20_poly1305(key: &[u8; 32]) -> Self {
        let unbound = aws_lc_rs::aead::UnboundKey::new(&aws_lc_rs::aead::CHACHA20_POLY1305, key)
            .expect("32-byte ChaCha20-Poly1305 key is valid");
        Self(AeadCipherInner::AwsLc(aws_lc_rs::aead::LessSafeKey::new(
            unbound,
        )))
    }

    /// Encrypts `buf` in place using AWS-LC hardware/ASM AEAD and returns the 16-byte tag.
    pub fn seal_in_place_detached(
        &self,
        nonce: &[u8; AEAD_NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<[u8; AEAD_TAG_LEN]> {
        let AeadCipherInner::AwsLc(key) = &self.0;
        let tag = key
            .seal_in_place_separate_tag(
                aws_lc_rs::aead::Nonce::assume_unique_for_key(*nonce),
                aws_lc_rs::aead::Aad::from(aad),
                buf,
            )
            .map_err(|_| anyhow::anyhow!("AWS-LC AEAD seal failed"))?;
        let mut out = [0u8; AEAD_TAG_LEN];
        out.copy_from_slice(tag.as_ref());
        Ok(out)
    }

    /// Decrypts `buf` in place verifying the 16-byte authentication tag via AWS-LC hardware/ASM AEAD.
    pub fn open_in_place_detached(
        &self,
        nonce: &[u8; AEAD_NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; AEAD_TAG_LEN],
    ) -> Result<()> {
        let AeadCipherInner::AwsLc(key) = &self.0;
        key.open_in_place_separate_tag(
            aws_lc_rs::aead::Nonce::assume_unique_for_key(*nonce),
            aws_lc_rs::aead::Aad::from(aad),
            tag.as_slice(),
            buf,
        )
        .map_err(|_| anyhow::anyhow!("AWS-LC AEAD auth tag mismatch"))?;
        Ok(())
    }
}

#[cfg(not(feature = "aws-lc"))]
impl AeadCipher {
    pub fn new(kind: SsCipherKind, key: &[u8]) -> Result<Self> {
        match kind {
            SsCipherKind::Aes128Gcm | SsCipherKind::Blake3Aes128Gcm => {
                let c = Aes128Gcm::new_from_slice(key)
                    .map_err(|_| anyhow::anyhow!("invalid AES-128-GCM key"))?;
                Ok(Self(AeadCipherInner::Aes128Gcm(Box::new(c))))
            }
            SsCipherKind::Aes256Gcm | SsCipherKind::Blake3Aes256Gcm => {
                let c = Aes256Gcm::new_from_slice(key)
                    .map_err(|_| anyhow::anyhow!("invalid AES-256-GCM key"))?;
                Ok(Self(AeadCipherInner::Aes256Gcm(Box::new(c))))
            }
            SsCipherKind::ChaCha20IetfPoly1305 | SsCipherKind::Blake3ChaCha20Poly1305 => {
                #[cfg(not(all(target_arch = "mips", target_endian = "little")))]
                let c = ChaCha20Poly1305::new_from_slice(key)
                    .map_err(|_| anyhow::anyhow!("invalid ChaCha20-Poly1305 key"))?;
                #[cfg(all(target_arch = "mips", target_endian = "little"))]
                let c = MipsChaCha20Poly1305::new_from_slice(key)
                    .map_err(|_| anyhow::anyhow!("invalid ChaCha20-Poly1305 key"))?;
                Ok(Self(AeadCipherInner::ChaCha20Poly1305(Box::new(c))))
            }
        }
    }

    pub fn new_aes128_gcm(key: &[u8; 16]) -> Self {
        Self(AeadCipherInner::Aes128Gcm(Box::new(Aes128Gcm::new(
            key.into(),
        ))))
    }

    pub fn new_aes256_gcm(key: &[u8; 32]) -> Self {
        Self(AeadCipherInner::Aes256Gcm(Box::new(Aes256Gcm::new(
            key.into(),
        ))))
    }

    pub fn new_chacha20_poly1305(key: &[u8; 32]) -> Self {
        #[cfg(not(all(target_arch = "mips", target_endian = "little")))]
        let c = ChaCha20Poly1305::new(key.into());
        #[cfg(all(target_arch = "mips", target_endian = "little"))]
        let c = MipsChaCha20Poly1305::new(key);
        Self(AeadCipherInner::ChaCha20Poly1305(Box::new(c)))
    }

    /// Encrypts `buf` in place and returns the 16-byte authentication tag.
    pub fn seal_in_place_detached(
        &self,
        nonce: &[u8; AEAD_NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<[u8; AEAD_TAG_LEN]> {
        let tag = match &self.0 {
            AeadCipherInner::Aes128Gcm(c) => c
                .encrypt_in_place_detached(AesNonce::from_slice(nonce), aad, buf)
                .map_err(|_| anyhow::anyhow!("AES-128-GCM seal failed"))?
                .into(),
            AeadCipherInner::Aes256Gcm(c) => c
                .encrypt_in_place_detached(AesNonce::from_slice(nonce), aad, buf)
                .map_err(|_| anyhow::anyhow!("AES-256-GCM seal failed"))?
                .into(),
            #[cfg(not(all(target_arch = "mips", target_endian = "little")))]
            AeadCipherInner::ChaCha20Poly1305(c) => c
                .encrypt_in_place_detached(ChaChaNonce::from_slice(nonce), aad, buf)
                .map_err(|_| anyhow::anyhow!("ChaCha20-Poly1305 seal failed"))?
                .into(),
            #[cfg(all(target_arch = "mips", target_endian = "little"))]
            AeadCipherInner::ChaCha20Poly1305(c) => c.seal_in_place_detached(nonce, aad, buf),
        };
        Ok(tag)
    }

    /// Decrypts `buf` in place verifying the 16-byte authentication tag.
    pub fn open_in_place_detached(
        &self,
        nonce: &[u8; AEAD_NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; AEAD_TAG_LEN],
    ) -> Result<()> {
        match &self.0 {
            AeadCipherInner::Aes128Gcm(c) => c
                .decrypt_in_place_detached(AesNonce::from_slice(nonce), aad, buf, tag.into())
                .map_err(|_| anyhow::anyhow!("AES-128-GCM auth tag mismatch")),
            AeadCipherInner::Aes256Gcm(c) => c
                .decrypt_in_place_detached(AesNonce::from_slice(nonce), aad, buf, tag.into())
                .map_err(|_| anyhow::anyhow!("AES-256-GCM auth tag mismatch")),
            #[cfg(not(all(target_arch = "mips", target_endian = "little")))]
            AeadCipherInner::ChaCha20Poly1305(c) => c
                .decrypt_in_place_detached(ChaChaNonce::from_slice(nonce), aad, buf, tag.into())
                .map_err(|_| anyhow::anyhow!("ChaCha20-Poly1305 auth tag mismatch")),
            #[cfg(all(target_arch = "mips", target_endian = "little"))]
            AeadCipherInner::ChaCha20Poly1305(c) => c
                .open_in_place_detached(nonce, aad, buf, tag)
                .map_err(|_| anyhow::anyhow!("ChaCha20-Poly1305 auth tag mismatch")),
        }
    }
}

/// Increment 12-byte little-endian Shadowsocks AEAD nonce.
#[inline]
pub fn increment_nonce_le(nonce: &mut [u8; AEAD_NONCE_LEN]) {
    for b in nonce.iter_mut() {
        let (v, carry) = b.overflowing_add(1);
        *b = v;
        if !carry {
            break;
        }
    }
}

/// Compute TLS 1.3 per-record nonce: static_iv XOR zero-padded 64-bit big-endian sequence number.
#[inline]
pub fn tls13_record_nonce(iv: &[u8; AEAD_NONCE_LEN], seq: u64) -> [u8; AEAD_NONCE_LEN] {
    let mut nonce = *iv;
    let seq_be = seq.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= seq_be[i];
    }
    nonce
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evp_and_aead_roundtrip() {
        let key = evp_bytes_to_key(b"test-password", 16);
        assert_eq!(key.len(), 16);
        let salt = [7u8; 16];
        let cipher = SsCipherKind::Aes128Gcm
            .derive_session_cipher(&key, &salt)
            .unwrap();
        let mut nonce = [0u8; 12];
        let mut data = b"hello awgm-core".to_vec();
        let tag = cipher
            .seal_in_place_detached(&nonce, &[], &mut data)
            .unwrap();
        assert_ne!(&data, b"hello awgm-core");
        cipher
            .open_in_place_detached(&nonce, &[], &mut data, &tag)
            .unwrap();
        assert_eq!(&data, b"hello awgm-core");
        increment_nonce_le(&mut nonce);
        assert_eq!(nonce[0], 1);
    }

    #[test]
    fn ss2022_subkey_and_ecb_roundtrip() {
        let psk = [0x42u8; 16];
        let salt = [0x11u8; 16];
        let c = SsCipherKind::Blake3Aes128Gcm
            .derive_session_cipher(&psk, &salt)
            .unwrap();
        let nonce = [0u8; 12];
        let mut data = b"ss2022 payload".to_vec();
        let tag = c.seal_in_place_detached(&nonce, &[], &mut data).unwrap();
        c.open_in_place_detached(&nonce, &[], &mut data, &tag)
            .unwrap();
        assert_eq!(&data, b"ss2022 payload");

        let mut blk = *b"0123456789abcdef";
        ss2022_aes_ecb_encrypt_block(&psk, &mut blk).unwrap();
        assert_ne!(&blk, b"0123456789abcdef");
        let ecb = Ss2022AesEcb::new(&psk).unwrap();
        let mut blk2 = *b"0123456789abcdef";
        ecb.encrypt_block(&mut blk2);
        assert_eq!(blk, blk2);
        ecb.decrypt_block(&mut blk2);
        assert_eq!(&blk2, b"0123456789abcdef");
        ss2022_aes_ecb_decrypt_block(&psk, &mut blk).unwrap();
        assert_eq!(&blk, b"0123456789abcdef");
    }

    #[test]
    fn aead_wire_interop_with_rustcrypto_all_algorithms() {
        use aes_gcm::aead::AeadInPlace as _;
        use aes_gcm::{Aes128Gcm, Aes256Gcm, KeyInit as _};
        use chacha20poly1305::ChaCha20Poly1305;

        let nonce = [0x12u8; 12];
        let aad = b"awgm-core-aad";
        let bad_aad = b"awgm-core-bad";
        let plain = b"hello hardware accelerated AEAD world 0123456789";

        // 1. AES-128-GCM (normal payload + empty payload + tampered tag & AAD)
        let k16 = [0x11u8; 16];
        let c128 = AeadCipher::new_aes128_gcm(&k16);
        let mut buf = plain.to_vec();
        let tag = c128.seal_in_place_detached(&nonce, aad, &mut buf).unwrap();
        let mut ref_buf = buf.clone();
        Aes128Gcm::new((&k16).into())
            .decrypt_in_place_detached((&nonce).into(), aad, &mut ref_buf, (&tag).into())
            .unwrap();
        assert_eq!(ref_buf.as_slice(), plain);
        let mut bad_tag = tag;
        bad_tag[0] ^= 0x01;
        assert!(
            c128.open_in_place_detached(&nonce, aad, &mut buf.clone(), &bad_tag)
                .is_err()
        );
        assert!(
            c128.open_in_place_detached(&nonce, bad_aad, &mut buf.clone(), &tag)
                .is_err()
        );
        let mut bad_ct = buf.clone();
        bad_ct[0] ^= 0x01;
        assert!(
            c128.open_in_place_detached(&nonce, aad, &mut bad_ct, &tag)
                .is_err()
        );
        c128.open_in_place_detached(&nonce, aad, &mut buf, &tag)
            .unwrap();
        assert_eq!(buf.as_slice(), plain);
        let empty_tag128 = c128.seal_in_place_detached(&nonce, aad, &mut []).unwrap();
        Aes128Gcm::new((&k16).into())
            .decrypt_in_place_detached((&nonce).into(), aad, &mut [], (&empty_tag128).into())
            .unwrap();
        c128.open_in_place_detached(&nonce, aad, &mut [], &empty_tag128)
            .unwrap();

        // 2. AES-256-GCM (normal payload + empty payload + tampered tag & AAD)
        let k32 = [0x22u8; 32];
        let c256 = AeadCipher::new_aes256_gcm(&k32);
        let mut buf = plain.to_vec();
        let tag = c256.seal_in_place_detached(&nonce, aad, &mut buf).unwrap();
        let mut ref_buf = buf.clone();
        Aes256Gcm::new((&k32).into())
            .decrypt_in_place_detached((&nonce).into(), aad, &mut ref_buf, (&tag).into())
            .unwrap();
        assert_eq!(ref_buf.as_slice(), plain);
        let mut bad_tag = tag;
        bad_tag[15] ^= 0x80;
        assert!(
            c256.open_in_place_detached(&nonce, aad, &mut buf.clone(), &bad_tag)
                .is_err()
        );
        assert!(
            c256.open_in_place_detached(&nonce, bad_aad, &mut buf.clone(), &tag)
                .is_err()
        );
        let mut bad_ct = buf.clone();
        bad_ct[0] ^= 0x01;
        assert!(
            c256.open_in_place_detached(&nonce, aad, &mut bad_ct, &tag)
                .is_err()
        );
        c256.open_in_place_detached(&nonce, aad, &mut buf, &tag)
            .unwrap();
        assert_eq!(buf.as_slice(), plain);
        let empty_tag256 = c256.seal_in_place_detached(&nonce, aad, &mut []).unwrap();
        Aes256Gcm::new((&k32).into())
            .decrypt_in_place_detached((&nonce).into(), aad, &mut [], (&empty_tag256).into())
            .unwrap();
        c256.open_in_place_detached(&nonce, aad, &mut [], &empty_tag256)
            .unwrap();

        // 3. ChaCha20-Poly1305 (normal payload + empty payload + tampered tag & AAD)
        let kcc = [0x33u8; 32];
        let ccc = AeadCipher::new_chacha20_poly1305(&kcc);
        let mut buf = plain.to_vec();
        let tag = ccc.seal_in_place_detached(&nonce, aad, &mut buf).unwrap();
        let mut ref_buf = buf.clone();
        ChaCha20Poly1305::new((&kcc).into())
            .decrypt_in_place_detached((&nonce).into(), aad, &mut ref_buf, (&tag).into())
            .unwrap();
        assert_eq!(ref_buf.as_slice(), plain);
        let mut bad_tag = tag;
        bad_tag[0] ^= 0x01;
        assert!(
            ccc.open_in_place_detached(&nonce, aad, &mut buf.clone(), &bad_tag)
                .is_err()
        );
        assert!(
            ccc.open_in_place_detached(&nonce, bad_aad, &mut buf.clone(), &tag)
                .is_err()
        );
        let mut bad_ct = buf.clone();
        bad_ct[0] ^= 0x01;
        assert!(
            ccc.open_in_place_detached(&nonce, aad, &mut bad_ct, &tag)
                .is_err()
        );
        ccc.open_in_place_detached(&nonce, aad, &mut buf, &tag)
            .unwrap();
        assert_eq!(buf.as_slice(), plain);
        let empty_tagcc = ccc.seal_in_place_detached(&nonce, aad, &mut []).unwrap();
        ChaCha20Poly1305::new((&kcc).into())
            .decrypt_in_place_detached((&nonce).into(), aad, &mut [], (&empty_tagcc).into())
            .unwrap();
        ccc.open_in_place_detached(&nonce, aad, &mut [], &empty_tagcc)
            .unwrap();
    }
}
