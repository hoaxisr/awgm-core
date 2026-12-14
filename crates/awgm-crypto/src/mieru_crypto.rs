use anyhow::{Result, bail};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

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
    let mut u: [u8; 32] = mac.finalize().into_bytes().into();
    let mut out = u;

    for _ in 1..iterations {
        let mut m =
            <HmacSha256 as Mac>::new_from_slice(password).expect("HMAC accepts any key size");
        m.update(&u);
        u = m.finalize().into_bytes().into();
        for (o, b) in out.iter_mut().zip(u.iter()) {
            *o ^= *b;
        }
    }
    out
}

/// Matches Go's `time.Unix(secs, 0).Round(2 * time.Minute).Unix()` (half-away-from-zero rounding).
pub fn round_time_2min(unix_secs: u64) -> u64 {
    ((unix_secs + (MIERU_KEY_REFRESH_SECS / 2)) / MIERU_KEY_REFRESH_SECS) * MIERU_KEY_REFRESH_SECS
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
pub type NonceHook = std::sync::Arc<dyn Fn(&mut [u8; MIERU_NONCE_LEN]) + Send + Sync>;

#[derive(Clone)]
pub struct MieruCipher {
    key: [u8; MIERU_KEY_LEN],
    aead: XChaCha20Poly1305,
    username: String,
    implicit_nonce_mode: bool,
    implicit_nonce: Option<[u8; MIERU_NONCE_LEN]>,
    nonce_hook: Option<NonceHook>,
}

impl MieruCipher {
    pub fn new(key: [u8; MIERU_KEY_LEN], username: String, implicit_nonce_mode: bool) -> Self {
        let aead = XChaCha20Poly1305::new(Key::from_slice(&key));
        Self {
            key,
            aead,
            username,
            implicit_nonce_mode,
            implicit_nonce: None,
            nonce_hook: None,
        }
    }

    pub fn with_nonce_hook(mut self, hook: Option<NonceHook>) -> Self {
        self.nonce_hook = hook;
        self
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
            match &mut self.implicit_nonce {
                None => {
                    let mut n = [0u8; MIERU_NONCE_LEN];
                    random_bytes(&mut n)?;
                    if let Some(h) = &self.nonce_hook {
                        h(&mut n);
                    }
                    apply_user_hint(&self.username, &mut n);
                    self.implicit_nonce = Some(n);
                    n
                }
                Some(n) => {
                    increase_nonce_be(n);
                    *n
                }
            }
        } else {
            let mut n = [0u8; MIERU_NONCE_LEN];
            random_bytes(&mut n)?;
            if let Some(h) = &self.nonce_hook {
                h(&mut n);
            }
            apply_user_hint(&self.username, &mut n);
            n
        };

        let ct = self
            .aead
            .encrypt(XNonce::from_slice(&nonce), plaintext)
            .map_err(|_| anyhow::anyhow!("Mieru XChaCha20-Poly1305 encrypt failed"))?;
        if need_send_nonce {
            out.extend_from_slice(&nonce);
        }
        out.extend_from_slice(&ct);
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
        let ct = self
            .aead
            .encrypt(XNonce::from_slice(nonce), plaintext)
            .map_err(|_| anyhow::anyhow!("Mieru XChaCha20-Poly1305 encrypt_with_nonce failed"))?;
        out.extend_from_slice(&ct);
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

        let pt = self
            .aead
            .decrypt(XNonce::from_slice(&nonce), body)
            .map_err(|_| anyhow::anyhow!("Mieru XChaCha20-Poly1305 decrypt failed"))?;
        if self.implicit_nonce_mode {
            self.implicit_nonce = Some(nonce);
        }
        Ok(pt)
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
        self.aead
            .decrypt(XNonce::from_slice(nonce), ciphertext_and_tag)
            .map_err(|_| anyhow::anyhow!("Mieru XChaCha20-Poly1305 decrypt_with_nonce failed"))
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
    let ct = &data[MIERU_NONCE_LEN..];
    for idx in [1usize, 0, 2] {
        let aead = XChaCha20Poly1305::new(Key::from_slice(&keys[idx]));
        if let Ok(plain) = aead.decrypt(XNonce::from_slice(&nonce), ct) {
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
}
