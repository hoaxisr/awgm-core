#[cfg(all(
    target_arch = "mips",
    target_endian = "little",
    not(feature = "aws-lc")
))]
use crate::mips32r2_chacha::MipsXChaCha20Poly1305 as XChaCha20Poly1305;
use anyhow::{Result, bail};
#[cfg(not(any(
    feature = "aws-lc",
    all(target_arch = "mips", target_endian = "little")
)))]
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
#[cfg(not(any(
    feature = "aws-lc",
    all(target_arch = "mips", target_endian = "little")
)))]
use chacha20poly1305::{Key, Tag, XChaCha20Poly1305, XNonce};
#[cfg(any(
    feature = "aws-lc",
    all(target_arch = "mips", target_endian = "little")
))]
use chacha20poly1305::{Key, Tag, XNonce};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

#[cfg(feature = "aws-lc")]
mod aws_lc_xchacha {
    use aws_lc_rs::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
    use chacha20poly1305::{Key, Tag, XNonce};
    use zeroize::Zeroizing;

    #[inline(always)]
    fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        s[a] = s[a].wrapping_add(s[b]);
        s[d] ^= s[a];
        s[d] = s[d].rotate_left(16);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] ^= s[c];
        s[b] = s[b].rotate_left(12);
        s[a] = s[a].wrapping_add(s[b]);
        s[d] ^= s[a];
        s[d] = s[d].rotate_left(8);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] ^= s[c];
        s[b] = s[b].rotate_left(7);
    }

    #[inline]
    fn load_le32(b: &[u8]) -> u32 {
        u32::from_le_bytes([b[0], b[1], b[2], b[3]])
    }

    /// HChaCha20 subkey derivation (draft-irtf-cfrg-xchacha §2.2).
    fn hchacha20_bytes(key: &[u32; 8], nonce16: &[u8]) -> Zeroizing<[u8; 32]> {
        let mut w = Zeroizing::new([0u32; 16]);
        w[0] = 0x6170_7865;
        w[1] = 0x3320_646e;
        w[2] = 0x7962_2d32;
        w[3] = 0x6b20_6574;
        w[4..12].copy_from_slice(key);
        w[12] = load_le32(&nonce16[0..4]);
        w[13] = load_le32(&nonce16[4..8]);
        w[14] = load_le32(&nonce16[8..12]);
        w[15] = load_le32(&nonce16[12..16]);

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

        let mut out = Zeroizing::new([0u8; 32]);
        for i in 0..4 {
            out[i * 4..i * 4 + 4].copy_from_slice(&w[i].to_le_bytes());
            out[16 + i * 4..16 + i * 4 + 4].copy_from_slice(&w[12 + i].to_le_bytes());
        }
        out
    }

    /// XChaCha20-Poly1305 backed by AWS-LC / BoringSSL NEON/AVX2 ASM ChaCha20-Poly1305.
    pub(super) struct AwsLcXChaCha20Poly1305 {
        key: Zeroizing<[u32; 8]>,
    }

    impl AwsLcXChaCha20Poly1305 {
        pub(super) fn new(key: &Key) -> Self {
            let mut kw = Zeroizing::new([0u32; 8]);
            let bytes = key.as_slice();
            for (i, w) in kw.iter_mut().enumerate() {
                *w = load_le32(&bytes[i * 4..i * 4 + 4]);
            }
            Self { key: kw }
        }

        #[inline]
        fn subkey_and_nonce(&self, nonce: &XNonce) -> (LessSafeKey, [u8; 12]) {
            let nb = nonce.as_slice();
            let subkey = hchacha20_bytes(&self.key, &nb[0..16]);
            let unbound =
                UnboundKey::new(&CHACHA20_POLY1305, &*subkey).expect("32-byte HChaCha20 subkey");
            let mut inner_nonce = [0u8; 12];
            inner_nonce[4..12].copy_from_slice(&nb[16..24]);
            (LessSafeKey::new(unbound), inner_nonce)
        }

        pub(super) fn encrypt_in_place_detached(
            &self,
            nonce: &XNonce,
            aad: &[u8],
            buf: &mut [u8],
        ) -> Result<Tag, ()> {
            let (lsk, inner_nonce) = self.subkey_and_nonce(nonce);
            let tag = lsk
                .seal_in_place_separate_tag(
                    Nonce::assume_unique_for_key(inner_nonce),
                    Aad::from(aad),
                    buf,
                )
                .map_err(|_| ())?;
            let mut out = [0u8; 16];
            out.copy_from_slice(tag.as_ref());
            Ok(out.into())
        }

        pub(super) fn decrypt_in_place_detached(
            &self,
            nonce: &XNonce,
            aad: &[u8],
            buf: &mut [u8],
            tag: &Tag,
        ) -> Result<(), ()> {
            let (lsk, inner_nonce) = self.subkey_and_nonce(nonce);
            lsk.open_in_place_separate_tag(
                Nonce::assume_unique_for_key(inner_nonce),
                Aad::from(aad),
                tag.as_slice(),
                buf,
            )
            .map(|_| ())
            .map_err(|_| ())
        }
    }
}

#[cfg(feature = "aws-lc")]
use aws_lc_xchacha::AwsLcXChaCha20Poly1305 as XChaCha20Poly1305;

use crate::random_bytes;

type HmacSha256 = Hmac<Sha256>;

pub const MIERU_KEY_LEN: usize = 32;
pub const MIERU_NONCE_LEN: usize = 24;
pub const MIERU_TAG_LEN: usize = 16;
pub const MIERU_KEY_ITER: u32 = 64;
pub const MIERU_KEY_REFRESH_SECS: u64 = 120;
const NONCE_USER_HINT_PREFIX: usize = 16;
const NONCE_USER_HINT_SUFFIX: usize = 4;

/// `SHA-256(password || 0x00 || username)` — exact `enfein/mieru/v3/pkg/cipher.HashPassword`.
pub fn hash_password(password: &[u8], username: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(password);
    h.update([0x00]);
    h.update(username);
    h.finalize().into()
}

/// Pure-Rust PBKDF2-HMAC-SHA256 (RFC 2898) producing a 32-byte key (1 block, exact match for mieru).
pub fn pbkdf2_hmac_sha256_32(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    assert!(iterations > 0, "PBKDF2 iterations must be >= 1");
    let mut mac = <HmacSha256 as Mac>::new_from_slice(password).expect("HMAC accepts any key size");
    mac.update(salt);
    mac.update(&1u32.to_be_bytes());
    let mut u = Zeroizing::new(<[u8; 32]>::from(mac.finalize().into_bytes()));
    let mut out = *u;

    for _ in 1..iterations {
        let mut m =
            <HmacSha256 as Mac>::new_from_slice(password).expect("HMAC accepts any key size");
        m.update(&*u);
        *u = m.finalize().into_bytes().into();
        for (o, b) in out.iter_mut().zip(u.iter()) {
            *o ^= *b;
        }
    }
    out
}

/// Matches Go's `time.Unix(secs, 0).Round(2 * time.Minute).Unix()` (half-away-from-zero rounding).
pub fn round_time_2min(unix_secs: u64) -> u64 {
    (unix_secs.saturating_add(MIERU_KEY_REFRESH_SECS / 2) / MIERU_KEY_REFRESH_SECS)
        * MIERU_KEY_REFRESH_SECS
}

/// Derives the 3 rolling Mieru v3 XChaCha20-Poly1305 keys for `[rounded - 120s, rounded, rounded + 120s]`.
/// Index `1` is the primary current-window key used by clients for encryption.
pub fn derive_time_keys(hashed_password: &[u8; 32], unix_secs: u64) -> [[u8; 32]; 3] {
    let rounded = round_time_2min(unix_secs);
    let windows = [
        rounded.saturating_sub(MIERU_KEY_REFRESH_SECS),
        rounded,
        rounded.saturating_add(MIERU_KEY_REFRESH_SECS),
    ];
    let mut keys = [[0u8; 32]; 3];
    for (dst, ts) in keys.iter_mut().zip(windows.iter()) {
        let salt: [u8; 32] = Sha256::digest(ts.to_be_bytes()).into();
        *dst = pbkdf2_hmac_sha256_32(hashed_password, &salt, MIERU_KEY_ITER);
    }
    keys
}

/// Overwrites `nonce[20..24]` with `SHA-256(username || nonce[0..16])[0..4]` for server user lookup.
pub fn apply_user_hint(username: &str, nonce: &mut [u8; MIERU_NONCE_LEN]) {
    if username.is_empty() {
        return;
    }
    let mut h = Sha256::new();
    h.update(username.as_bytes());
    h.update(&nonce[..NONCE_USER_HINT_PREFIX]);
    let digest = h.finalize();
    nonce[MIERU_NONCE_LEN - NONCE_USER_HINT_SUFFIX..]
        .copy_from_slice(&digest[..NONCE_USER_HINT_SUFFIX]);
}

/// Big-endian 192-bit nonce increment matching `enfein/mieru/v3/pkg/cipher.increaseNonce`.
pub fn increase_nonce_be(nonce: &mut [u8; MIERU_NONCE_LEN]) {
    for b in nonce.iter_mut().rev() {
        *b = b.wrapping_add(1);
        if *b != 0 {
            break;
        }
    }
}

/// Mieru v3 XChaCha20-Poly1305 block cipher supporting both TCP stateful (`implicit_nonce = true`)
/// and UDP stateless (`implicit_nonce = false`) modes.
pub struct MieruCipher {
    key: Zeroizing<[u8; MIERU_KEY_LEN]>,
    aead: XChaCha20Poly1305,
    username: String,
    implicit_nonce_mode: bool,
    implicit_nonce: Option<[u8; MIERU_NONCE_LEN]>,
}

impl MieruCipher {
    pub fn new(key: [u8; MIERU_KEY_LEN], username: String, implicit_nonce_mode: bool) -> Self {
        let key = Zeroizing::new(key);
        let aead = XChaCha20Poly1305::new(Key::from_slice(&*key));
        Self {
            key,
            aead,
            username,
            implicit_nonce_mode,
            implicit_nonce: None,
        }
    }

    pub fn key(&self) -> &[u8; MIERU_KEY_LEN] {
        &self.key
    }

    pub fn is_first_write(&self) -> bool {
        !self.implicit_nonce_mode || self.implicit_nonce.is_none()
    }

    pub fn is_first_read(&self) -> bool {
        !self.implicit_nonce_mode || self.implicit_nonce.is_none()
    }

    /// Encrypts `plaintext` and appends `[nonce?][ciphertext][tag]` to `out`.
    /// Returns the 24-byte nonce used (needed by UDP packets to encrypt the payload with the same nonce).
    pub fn encrypt(
        &mut self,
        plaintext: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<[u8; MIERU_NONCE_LEN]> {
        let need_send_nonce = self.is_first_write();
        let nonce = if self.implicit_nonce_mode {
            match self.implicit_nonce {
                None => {
                    let mut n = [0u8; MIERU_NONCE_LEN];
                    random_bytes(&mut n)?;
                    apply_user_hint(&self.username, &mut n);
                    n
                }
                Some(mut n) => {
                    increase_nonce_be(&mut n);
                    n
                }
            }
        } else {
            let mut n = [0u8; MIERU_NONCE_LEN];
            random_bytes(&mut n)?;
            apply_user_hint(&self.username, &mut n);
            n
        };

        let start_len = out.len();
        out.reserve(
            (if need_send_nonce { MIERU_NONCE_LEN } else { 0 }) + plaintext.len() + MIERU_TAG_LEN,
        );
        if need_send_nonce {
            out.extend_from_slice(&nonce);
        }
        let ct_start = out.len();
        out.extend_from_slice(plaintext);
        let tag = match self.aead.encrypt_in_place_detached(
            XNonce::from_slice(&nonce),
            &[],
            &mut out[ct_start..],
        ) {
            Ok(t) => t,
            Err(_) => {
                out.truncate(start_len);
                bail!("Mieru XChaCha20-Poly1305 encrypt failed");
            }
        };
        out.extend_from_slice(&tag);
        if self.implicit_nonce_mode {
            self.implicit_nonce = Some(nonce);
        }
        Ok(nonce)
    }

    /// Stateless encryption using a caller-supplied nonce (used by Mieru UDP payloads sharing
    /// the packet's metadata nonce).
    pub fn encrypt_with_nonce(
        &self,
        nonce: &[u8; MIERU_NONCE_LEN],
        plaintext: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<()> {
        let start_len = out.len();
        out.reserve(plaintext.len() + MIERU_TAG_LEN);
        out.extend_from_slice(plaintext);
        let tag = match self.aead.encrypt_in_place_detached(
            XNonce::from_slice(nonce),
            &[],
            &mut out[start_len..],
        ) {
            Ok(t) => t,
            Err(_) => {
                out.truncate(start_len);
                bail!("Mieru XChaCha20-Poly1305 encrypt_with_nonce failed");
            }
        };
        out.extend_from_slice(&tag);
        Ok(())
    }

    /// Decrypts a block (expecting a 24-byte nonce prefix when stateless or on the first TCP read).
    /// In stateful mode, `implicit_nonce` is updated only after AEAD verification succeeds.
    pub fn decrypt(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        let (nonce, body) = if self.implicit_nonce_mode {
            match self.implicit_nonce {
                None => {
                    if data.len() < MIERU_NONCE_LEN + MIERU_TAG_LEN {
                        bail!("Mieru first TCP block too short");
                    }
                    let mut n = [0u8; MIERU_NONCE_LEN];
                    n.copy_from_slice(&data[..MIERU_NONCE_LEN]);
                    (n, &data[MIERU_NONCE_LEN..])
                }
                Some(mut n) => {
                    if data.len() < MIERU_TAG_LEN {
                        bail!("Mieru TCP block too short");
                    }
                    increase_nonce_be(&mut n);
                    (n, data)
                }
            }
        } else {
            if data.len() < MIERU_NONCE_LEN + MIERU_TAG_LEN {
                bail!("Mieru UDP block too short");
            }
            let mut n = [0u8; MIERU_NONCE_LEN];
            n.copy_from_slice(&data[..MIERU_NONCE_LEN]);
            (n, &data[MIERU_NONCE_LEN..])
        };

        let ct_len = body.len() - MIERU_TAG_LEN;
        let mut pt = body[..ct_len].to_vec();
        let tag = Tag::from_slice(&body[ct_len..]);
        self.aead
            .decrypt_in_place_detached(XNonce::from_slice(&nonce), &[], &mut pt, tag)
            .map_err(|_| anyhow::anyhow!("Mieru XChaCha20-Poly1305 decrypt failed"))?;
        if self.implicit_nonce_mode {
            self.implicit_nonce = Some(nonce);
        }
        Ok(pt)
    }

    /// Decrypts `buf` (containing `ciphertext || tag(16)` after the first TCP block, or
    /// `nonce(24) || ciphertext || tag(16)` on first block / stateless) in place, truncating
    /// `buf` to the decrypted plaintext without allocating a second buffer.
    pub fn decrypt_in_place(&mut self, buf: &mut Vec<u8>) -> Result<()> {
        let (nonce, body_start) = if self.implicit_nonce_mode {
            match self.implicit_nonce {
                None => {
                    if buf.len() < MIERU_NONCE_LEN + MIERU_TAG_LEN {
                        bail!("Mieru first TCP block too short");
                    }
                    let mut n = [0u8; MIERU_NONCE_LEN];
                    n.copy_from_slice(&buf[..MIERU_NONCE_LEN]);
                    (n, MIERU_NONCE_LEN)
                }
                Some(mut n) => {
                    if buf.len() < MIERU_TAG_LEN {
                        bail!("Mieru TCP block too short");
                    }
                    increase_nonce_be(&mut n);
                    (n, 0)
                }
            }
        } else {
            if buf.len() < MIERU_NONCE_LEN + MIERU_TAG_LEN {
                bail!("Mieru UDP block too short");
            }
            let mut n = [0u8; MIERU_NONCE_LEN];
            n.copy_from_slice(&buf[..MIERU_NONCE_LEN]);
            (n, MIERU_NONCE_LEN)
        };
        let ct_end = buf.len() - MIERU_TAG_LEN;
        let mut tag_bytes = [0u8; MIERU_TAG_LEN];
        tag_bytes.copy_from_slice(&buf[ct_end..]);
        self.aead
            .decrypt_in_place_detached(
                XNonce::from_slice(&nonce),
                &[],
                &mut buf[body_start..ct_end],
                Tag::from_slice(&tag_bytes),
            )
            .map_err(|_| anyhow::anyhow!("Mieru XChaCha20-Poly1305 decrypt failed"))?;
        if self.implicit_nonce_mode {
            self.implicit_nonce = Some(nonce);
        }
        let plain_len = ct_end - body_start;
        if body_start > 0 {
            buf.copy_within(body_start..ct_end, 0);
        }
        buf.truncate(plain_len);
        Ok(())
    }

    /// Stateless decryption using a caller-supplied nonce (used by Mieru UDP payloads).
    pub fn decrypt_with_nonce(
        &self,
        nonce: &[u8; MIERU_NONCE_LEN],
        ciphertext_and_tag: &[u8],
    ) -> Result<Vec<u8>> {
        if ciphertext_and_tag.len() < MIERU_TAG_LEN {
            bail!("Mieru ciphertext too short");
        }
        let ct_len = ciphertext_and_tag.len() - MIERU_TAG_LEN;
        let mut pt = ciphertext_and_tag[..ct_len].to_vec();
        let tag = Tag::from_slice(&ciphertext_and_tag[ct_len..]);
        self.aead
            .decrypt_in_place_detached(XNonce::from_slice(nonce), &[], &mut pt, tag)
            .map_err(|_| anyhow::anyhow!("Mieru XChaCha20-Poly1305 decrypt_with_nonce failed"))?;
        Ok(pt)
    }
}

/// Pre-initialized rolling 3-window XChaCha20-Poly1305 cipher set for Mieru UDP underlays,
/// eliminating per-packet cipher construction and heap allocation on hot UDP RX/TX paths.
pub struct MieruWindowCiphers {
    keys: Zeroizing<[[u8; 32]; 3]>,
    ciphers: [XChaCha20Poly1305; 3],
}

impl MieruWindowCiphers {
    pub fn new(keys: [[u8; 32]; 3]) -> Self {
        let ciphers = [
            XChaCha20Poly1305::new(Key::from_slice(&keys[0])),
            XChaCha20Poly1305::new(Key::from_slice(&keys[1])),
            XChaCha20Poly1305::new(Key::from_slice(&keys[2])),
        ];
        Self {
            keys: Zeroizing::new(keys),
            ciphers,
        }
    }

    /// Decrypts a fixed-length metadata block (`nonce(24) || ct || tag(16)`) into caller-owned
    /// `plain_out` (length must equal `data.len() - MIERU_NONCE_LEN - MIERU_TAG_LEN`) with zero
    /// heap allocation. Returns `(winning_idx, nonce)`.
    pub fn try_decrypt_stateless_into(
        &self,
        data: &[u8],
        plain_out: &mut [u8],
    ) -> Result<(usize, [u8; MIERU_NONCE_LEN])> {
        if data.len() < MIERU_NONCE_LEN + MIERU_TAG_LEN {
            bail!("Mieru packet too short for nonce + tag");
        }
        let ct_len = data.len() - MIERU_NONCE_LEN - MIERU_TAG_LEN;
        if plain_out.len() != ct_len {
            bail!("Mieru output slice length mismatch");
        }
        let mut nonce = [0u8; MIERU_NONCE_LEN];
        nonce.copy_from_slice(&data[..MIERU_NONCE_LEN]);
        let ct = &data[MIERU_NONCE_LEN..MIERU_NONCE_LEN + ct_len];
        let tag = Tag::from_slice(&data[MIERU_NONCE_LEN + ct_len..]);
        let xnonce = XNonce::from_slice(&nonce);
        for idx in [1usize, 0, 2] {
            plain_out.copy_from_slice(ct);
            if self.ciphers[idx]
                .decrypt_in_place_detached(xnonce, &[], plain_out, tag)
                .is_ok()
            {
                return Ok((idx, nonce));
            }
        }
        bail!("Mieru decryption failed across all 3 time windows")
    }

    pub fn decrypt_with_nonce(
        &self,
        idx: usize,
        nonce: &[u8; MIERU_NONCE_LEN],
        ciphertext_and_tag: &[u8],
    ) -> Result<Vec<u8>> {
        let cipher = self
            .ciphers
            .get(idx)
            .ok_or_else(|| anyhow::anyhow!("Mieru key window index out of range: {idx}"))?;
        if ciphertext_and_tag.len() < MIERU_TAG_LEN {
            bail!("Mieru ciphertext too short");
        }
        let ct_len = ciphertext_and_tag.len() - MIERU_TAG_LEN;
        let mut pt = ciphertext_and_tag[..ct_len].to_vec();
        let tag = Tag::from_slice(&ciphertext_and_tag[ct_len..]);
        cipher
            .decrypt_in_place_detached(XNonce::from_slice(nonce), &[], &mut pt, tag)
            .map_err(|_| anyhow::anyhow!("Mieru XChaCha20-Poly1305 decrypt_with_nonce failed"))?;
        Ok(pt)
    }

    /// Decrypts `ciphertext_and_tag` in place inside `buf`, returning the decrypted plaintext length
    /// (`buf.len() - MIERU_TAG_LEN`) with zero heap allocation.
    pub fn decrypt_with_nonce_in_place(
        &self,
        idx: usize,
        nonce: &[u8; MIERU_NONCE_LEN],
        buf: &mut [u8],
    ) -> Result<usize> {
        let cipher = self
            .ciphers
            .get(idx)
            .ok_or_else(|| anyhow::anyhow!("Mieru key window index out of range: {idx}"))?;
        if buf.len() < MIERU_TAG_LEN {
            bail!("Mieru ciphertext too short");
        }
        let ct_len = buf.len() - MIERU_TAG_LEN;
        let mut tag_bytes = [0u8; MIERU_TAG_LEN];
        tag_bytes.copy_from_slice(&buf[ct_len..]);
        cipher
            .decrypt_in_place_detached(
                XNonce::from_slice(nonce),
                &[],
                &mut buf[..ct_len],
                Tag::from_slice(&tag_bytes),
            )
            .map_err(|_| anyhow::anyhow!("Mieru XChaCha20-Poly1305 decrypt_with_nonce failed"))?;
        Ok(ct_len)
    }

    pub fn encrypt_stateless(
        &self,
        idx: usize,
        username: &str,
        plaintext: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<[u8; MIERU_NONCE_LEN]> {
        let cipher = self
            .ciphers
            .get(idx)
            .ok_or_else(|| anyhow::anyhow!("Mieru key window index out of range: {idx}"))?;
        let mut nonce = [0u8; MIERU_NONCE_LEN];
        random_bytes(&mut nonce)?;
        apply_user_hint(username, &mut nonce);
        let start_len = out.len();
        out.reserve(MIERU_NONCE_LEN + plaintext.len() + MIERU_TAG_LEN);
        out.extend_from_slice(&nonce);
        let ct_start = out.len();
        out.extend_from_slice(plaintext);
        let tag = match cipher.encrypt_in_place_detached(
            XNonce::from_slice(&nonce),
            &[],
            &mut out[ct_start..],
        ) {
            Ok(t) => t,
            Err(_) => {
                out.truncate(start_len);
                bail!("Mieru XChaCha20-Poly1305 encrypt failed");
            }
        };
        out.extend_from_slice(&tag);
        Ok(nonce)
    }

    pub fn encrypt_with_nonce(
        &self,
        idx: usize,
        nonce: &[u8; MIERU_NONCE_LEN],
        plaintext: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<()> {
        let cipher = self
            .ciphers
            .get(idx)
            .ok_or_else(|| anyhow::anyhow!("Mieru key window index out of range: {idx}"))?;
        let start_len = out.len();
        out.reserve(plaintext.len() + MIERU_TAG_LEN);
        out.extend_from_slice(plaintext);
        let tag = match cipher.encrypt_in_place_detached(
            XNonce::from_slice(nonce),
            &[],
            &mut out[start_len..],
        ) {
            Ok(t) => t,
            Err(_) => {
                out.truncate(start_len);
                bail!("Mieru XChaCha20-Poly1305 encrypt_with_nonce failed");
            }
        };
        out.extend_from_slice(&tag);
        Ok(())
    }

    /// Returns the 32-byte key for window `idx` (caller must pass `idx < 3`).
    pub fn key(&self, idx: usize) -> [u8; 32] {
        self.keys[idx]
    }
}

/// Attempts stateless decryption across the 3 rolling Mieru time-window keys (checking center
/// window first for fast path). Returns `(winning_key, nonce, plaintext)`.
pub fn try_decrypt_stateless(
    keys: &[[u8; 32]; 3],
    data: &[u8],
) -> Result<([u8; 32], [u8; MIERU_NONCE_LEN], Vec<u8>)> {
    if data.len() < MIERU_NONCE_LEN + MIERU_TAG_LEN {
        bail!("Mieru packet too short for nonce + tag");
    }
    let mut nonce = [0u8; MIERU_NONCE_LEN];
    nonce.copy_from_slice(&data[..MIERU_NONCE_LEN]);
    let ct_len = data.len() - MIERU_NONCE_LEN - MIERU_TAG_LEN;
    let ct = &data[MIERU_NONCE_LEN..MIERU_NONCE_LEN + ct_len];
    let tag = Tag::from_slice(&data[MIERU_NONCE_LEN + ct_len..]);
    let xnonce = XNonce::from_slice(&nonce);
    let mut plain = vec![0u8; ct_len];
    for idx in [1usize, 0, 2] {
        plain.copy_from_slice(ct);
        let aead = XChaCha20Poly1305::new(Key::from_slice(&keys[idx]));
        if aead
            .decrypt_in_place_detached(xnonce, &[], &mut plain, tag)
            .is_ok()
        {
            return Ok((keys[idx], nonce, plain));
        }
    }
    bail!("Mieru decryption failed across all 3 time windows")
}

/// Attempts first-block TCP stateful decryption across the 3 rolling Mieru time-window keys
/// and initializes a stateful `MieruCipher` locked to the winning key + received nonce.
pub fn try_decrypt_stateful_init(
    keys: &[[u8; 32]; 3],
    username: String,
    data: &[u8],
) -> Result<(MieruCipher, Vec<u8>)> {
    let (win_key, nonce, plain) = try_decrypt_stateless(keys, data)?;
    let mut cipher = MieruCipher::new(win_key, username, true);
    cipher.implicit_nonce = Some(nonce);
    Ok((cipher, plain))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pbkdf2_hmac_sha256_matches_known_vector() {
        // Known PBKDF2-HMAC-SHA256 vector: password="password", salt="salt", c=2, dkLen=32
        let dk = pbkdf2_hmac_sha256_32(b"password", b"salt", 2);
        assert_eq!(
            hex::encode(dk),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );
    }

    #[test]
    fn round_time_2min_matches_go_time_round() {
        assert_eq!(round_time_2min(0), 0);
        assert_eq!(round_time_2min(59), 0);
        assert_eq!(round_time_2min(60), 120);
        assert_eq!(round_time_2min(120), 120);
        assert_eq!(round_time_2min(179), 120);
        assert_eq!(round_time_2min(180), 240);
    }

    #[test]
    fn big_endian_nonce_increment_and_user_hint() {
        let mut n = [0u8; 24];
        n[23] = 0xff;
        n[22] = 0xff;
        increase_nonce_be(&mut n);
        assert_eq!(n[21], 1);
        assert_eq!(n[22], 0);
        assert_eq!(n[23], 0);

        apply_user_hint("alice", &mut n);
        let mut h = Sha256::new();
        h.update(b"alice");
        h.update(&n[..16]);
        let d = h.finalize();
        assert_eq!(&n[20..24], &d[..4]);
    }

    #[test]
    fn mieru_tcp_stateful_and_udp_stateless_roundtrip() {
        let hpw = hash_password(b"secret", b"alice");
        let keys = derive_time_keys(&hpw, 1_700_000_000);

        // TCP stateful mode: first write includes 24-byte nonce, second omits it
        let mut tx = MieruCipher::new(keys[1], "alice".to_string(), true);
        let mut wire1 = Vec::new();
        tx.encrypt(b"metadata-block-1", &mut wire1).unwrap();
        assert_eq!(wire1.len(), 24 + 16 + 16);

        let mut wire2 = Vec::new();
        tx.encrypt(b"payload-block-1", &mut wire2).unwrap();
        assert_eq!(wire2.len(), 15 + 16);

        let (mut rx, p1) = try_decrypt_stateful_init(&keys, "alice".to_string(), &wire1).unwrap();
        assert_eq!(p1, b"metadata-block-1");
        // Tampered ciphertext must fail WITHOUT mutating implicit_nonce
        let mut tampered = wire2.clone();
        tampered[0] ^= 0xff;
        assert!(rx.decrypt(&tampered).is_err());
        let p2 = rx.decrypt(&wire2).unwrap();
        assert_eq!(p2, b"payload-block-1");

        // UDP stateless mode: metadata + payload share the same nonce
        let mut udp_tx = MieruCipher::new(keys[1], "alice".to_string(), false);
        let mut meta_wire = Vec::new();
        let nonce = udp_tx.encrypt(b"udp-meta", &mut meta_wire).unwrap();
        let mut payload_wire = Vec::new();
        udp_tx
            .encrypt_with_nonce(&nonce, b"udp-payload", &mut payload_wire)
            .unwrap();

        let (win_k, dec_nonce, dec_meta) = try_decrypt_stateless(&keys, &meta_wire).unwrap();
        assert_eq!(dec_meta, b"udp-meta");
        assert_eq!(dec_nonce, nonce);
        let udp_rx = MieruCipher::new(win_k, String::new(), false);
        let dec_payload = udp_rx
            .decrypt_with_nonce(&dec_nonce, &payload_wire)
            .unwrap();
        assert_eq!(dec_payload, b"udp-payload");
    }

    #[test]
    fn mieru_decrypt_in_place_and_window_ciphers_edge_cases() {
        let hpw = hash_password(b"secret", b"bob");
        let keys = derive_time_keys(&hpw, 1_700_000_000);

        // Stateful decrypt_in_place: first block with nonce, tampered second block leaves
        // implicit_nonce intact, valid second block + empty third block succeed.
        let mut tx = MieruCipher::new(keys[1], "bob".to_string(), true);
        let mut w1 = Vec::new();
        tx.encrypt(b"first-block", &mut w1).unwrap();
        let mut w2 = Vec::new();
        tx.encrypt(b"second-block", &mut w2).unwrap();
        let mut w3 = Vec::new();
        tx.encrypt(b"", &mut w3).unwrap();

        let mut rx = MieruCipher::new(keys[1], "bob".to_string(), true);
        let mut short = vec![0u8; MIERU_NONCE_LEN + MIERU_TAG_LEN - 1];
        assert!(rx.decrypt_in_place(&mut short).is_err());

        let mut b1 = w1.clone();
        rx.decrypt_in_place(&mut b1).unwrap();
        assert_eq!(b1, b"first-block");

        let mut bad2 = w2.clone();
        bad2[0] ^= 0x55;
        assert!(rx.decrypt_in_place(&mut bad2).is_err());

        let mut b2 = w2.clone();
        rx.decrypt_in_place(&mut b2).unwrap();
        assert_eq!(b2, b"second-block");

        let mut b3 = w3.clone();
        rx.decrypt_in_place(&mut b3).unwrap();
        assert!(b3.is_empty());

        // MieruWindowCiphers across all 3 windows (0, 1, 2), empty plaintext, length checks,
        // and out-of-range index returning Err rather than panicking.
        let win = MieruWindowCiphers::new(keys);
        for idx in [0usize, 1, 2] {
            let mut meta_wire = Vec::new();
            let nonce = win
                .encrypt_stateless(idx, "bob", b"meta-32b", &mut meta_wire)
                .unwrap();
            let mut out = [0u8; 8];
            let (got_idx, got_nonce) = win
                .try_decrypt_stateless_into(&meta_wire, &mut out)
                .unwrap();
            assert_eq!(got_idx, idx);
            assert_eq!(got_nonce, nonce);
            assert_eq!(&out, b"meta-32b");
            assert_eq!(win.key(idx), keys[idx]);

            let mut pay_wire = Vec::new();
            win.encrypt_with_nonce(idx, &nonce, b"udp-body", &mut pay_wire)
                .unwrap();
            assert_eq!(
                win.decrypt_with_nonce(idx, &nonce, &pay_wire).unwrap(),
                b"udp-body"
            );

            // Wrong output slice length & short input
            let mut wrong_len = [0u8; 7];
            assert!(
                win.try_decrypt_stateless_into(&meta_wire, &mut wrong_len)
                    .is_err()
            );
        }
        assert!(win.try_decrypt_stateless_into(&[0u8; 10], &mut []).is_err());
        // Empty plaintext roundtrip on window 1
        let mut empty_wire = Vec::new();
        let n_empty = win
            .encrypt_stateless(1, "bob", b"", &mut empty_wire)
            .unwrap();
        let (gi, gn) = win
            .try_decrypt_stateless_into(&empty_wire, &mut [])
            .unwrap();
        assert_eq!((gi, gn), (1, n_empty));
        // Out-of-range window index returns Err cleanly
        assert!(
            win.encrypt_stateless(3, "bob", b"x", &mut Vec::new())
                .is_err()
        );
        assert!(
            win.encrypt_with_nonce(3, &n_empty, b"x", &mut Vec::new())
                .is_err()
        );
        assert!(win.decrypt_with_nonce(3, &n_empty, &[0u8; 32]).is_err());
    }

    #[test]
    fn active_xchacha20_poly1305_matches_ietf_vector_and_rustcrypto_wire_interop() {
        use chacha20poly1305::aead::{AeadInPlace as _, KeyInit as _};

        // draft-irtf-cfrg-xchacha §A.3.1 official test vector
        let key_bytes: [u8; 32] =
            hex::decode("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
                .unwrap()
                .try_into()
                .unwrap();
        let nonce_bytes: [u8; 24] = hex::decode("404142434445464748494a4b4c4d4e4f5051525354555657")
            .unwrap()
            .try_into()
            .unwrap();
        let aad = hex::decode("50515253c0c1c2c3c4c5c6c7").unwrap();
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expected_ct = hex::decode(
            "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb\
             731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452\
             2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9\
             21f9664c97637da9768812f615c68b13b52e",
        )
        .unwrap();
        let expected_tag = hex::decode("c0875924c1c7987947deafd8780acf49").unwrap();

        let active = XChaCha20Poly1305::new(Key::from_slice(&key_bytes));
        let reference = chacha20poly1305::XChaCha20Poly1305::new(Key::from_slice(&key_bytes));
        let nonce = XNonce::from_slice(&nonce_bytes);

        let mut buf = pt.to_vec();
        let tag = active
            .encrypt_in_place_detached(nonce, &aad, &mut buf)
            .unwrap();
        assert_eq!(buf, expected_ct);
        assert_eq!(tag.as_slice(), expected_tag.as_slice());

        // Reference decrypts active ciphertext
        let mut ref_dec = buf.clone();
        reference
            .decrypt_in_place_detached(nonce, &aad, &mut ref_dec, &tag)
            .unwrap();
        assert_eq!(ref_dec.as_slice(), pt.as_slice());

        // Active decrypts reference ciphertext
        let mut act_dec = buf.clone();
        active
            .decrypt_in_place_detached(nonce, &aad, &mut act_dec, &tag)
            .unwrap();
        assert_eq!(act_dec.as_slice(), pt.as_slice());

        // Tampered tag & tampered ciphertext must be rejected
        let mut bad_tag = tag;
        bad_tag[0] ^= 0x01;
        let mut tamper_buf = buf.clone();
        assert!(
            active
                .decrypt_in_place_detached(nonce, &aad, &mut tamper_buf, &bad_tag)
                .is_err()
        );
        let mut bad_ct = buf.clone();
        bad_ct[0] ^= 0x80;
        assert!(
            active
                .decrypt_in_place_detached(nonce, &aad, &mut bad_ct, &tag)
                .is_err()
        );

        // Empty plaintext + non-empty AAD wire parity
        let mut empty_a = Vec::new();
        let mut empty_r = Vec::new();
        let tag_a = active
            .encrypt_in_place_detached(nonce, &aad, &mut empty_a)
            .unwrap();
        let tag_r = reference
            .encrypt_in_place_detached(nonce, &aad, &mut empty_r)
            .unwrap();
        assert_eq!(tag_a.as_slice(), tag_r.as_slice());
        active
            .decrypt_in_place_detached(nonce, &aad, &mut empty_a, &tag_r)
            .unwrap();
    }
}
