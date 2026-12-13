use anyhow::{Context, Result, bail};
use base64::Engine as _;
use ed25519_dalek::SigningKey;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha512};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, Zeroizing};

const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];
const ED25519_PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

/// ProtonVPN Ed25519 identity keypair and its RFC 8032 / birationally derived WireGuard X25519 keypair.
/// All secret key material is zeroized automatically on drop.
#[derive(Clone)]
pub struct ProtonKeyPair {
    ed25519_seed: Zeroizing<[u8; 32]>,
    ed25519_public: [u8; 32],
    wg_private: Zeroizing<[u8; 32]>,
    wg_public: [u8; 32],
}

impl std::fmt::Debug for ProtonKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProtonKeyPair")
            .field("wg_public", &self.wg_public_key_b64())
            .field("secrets", &"<redacted>")
            .finish()
    }
}

impl ProtonKeyPair {
    /// Generates a fresh Ed25519 keypair using OS CSPRNG and derives the matching WireGuard X25519 keypair.
    pub fn generate() -> Self {
        let mut seed = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *seed);
        Self::from_ed25519_seed(*seed)
    }

    /// Deterministically derives a `ProtonKeyPair` from a 32-byte Ed25519 seed.
    pub fn from_ed25519_seed(seed: [u8; 32]) -> Self {
        let signing = SigningKey::from_bytes(&seed);
        let ed25519_public = signing.verifying_key().to_bytes();

        // RFC 8032 SHA-512 clamping matches ProtonVPN's Go/Android/Rust clients.
        let mut digest = Zeroizing::new(Sha512::digest(seed));
        let mut wg_priv = Zeroizing::new([0u8; 32]);
        wg_priv.copy_from_slice(&digest[..32]);
        wg_priv[0] &= 248;
        wg_priv[31] &= 127;
        wg_priv[31] |= 64;

        let x_secret = X25519StaticSecret::from(*wg_priv);
        let wg_public = X25519PublicKey::from(&x_secret).to_bytes();

        // Clear local copy of digest explicitly.
        digest.zeroize();

        Self {
            ed25519_seed: Zeroizing::new(seed),
            ed25519_public,
            wg_private: wg_priv,
            wg_public,
        }
    }

    /// Standard base64 WireGuard private key (`X25519`), zeroized when dropped.
    pub fn wg_private_key_b64(&self) -> Zeroizing<String> {
        Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(*self.wg_private))
    }

    /// Standard base64 WireGuard public key (`X25519`).
    pub fn wg_public_key_b64(&self) -> String {
        base64::engine::general_purpose::STANDARD.encode(self.wg_public)
    }

    /// Ed25519 SubjectPublicKeyInfo PEM (`-----BEGIN PUBLIC KEY-----`) sent to `/vpn/v1/certificate`.
    pub fn ed25519_public_pem(&self) -> String {
        let mut der = Vec::with_capacity(ED25519_SPKI_PREFIX.len() + 32);
        der.extend_from_slice(&ED25519_SPKI_PREFIX);
        der.extend_from_slice(&self.ed25519_public);
        encode_pem("PUBLIC KEY", &der)
    }

    /// Ed25519 PKCS#8 private key DER for rustls LocalAgent mTLS authentication.
    pub fn ed25519_pkcs8_der(&self) -> Zeroizing<Vec<u8>> {
        let mut der = Zeroizing::new(Vec::with_capacity(ED25519_PKCS8_PREFIX.len() + 32));
        der.extend_from_slice(&ED25519_PKCS8_PREFIX);
        der.extend_from_slice(&*self.ed25519_seed);
        der
    }

    /// Raw 32-byte Ed25519 seed (zeroized on drop) for pure-Rust rustls mTLS signing.
    pub(crate) fn ed25519_seed(&self) -> Zeroizing<[u8; 32]> {
        self.ed25519_seed.clone()
    }

    /// Ed25519 PKCS#8 private key PEM (`-----BEGIN PRIVATE KEY-----`), zeroized when dropped.
    pub fn ed25519_private_pem(&self) -> Zeroizing<String> {
        let der = self.ed25519_pkcs8_der();
        Zeroizing::new(encode_pem("PRIVATE KEY", &der))
    }

    /// Parses an Ed25519 PKCS#8 PEM private key back into a `ProtonKeyPair`.
    pub fn from_ed25519_private_pem(pem: &str) -> Result<Self> {
        let der = Zeroizing::new(decode_single_pem(pem, "PRIVATE KEY")?);
        if der.len() != ED25519_PKCS8_PREFIX.len() + 32 || !der.starts_with(&ED25519_PKCS8_PREFIX) {
            bail!("expected 48-byte Ed25519 PKCS#8 private key DER");
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&der[ED25519_PKCS8_PREFIX.len()..]);
        Ok(Self::from_ed25519_seed(*seed))
    }
}

pub(crate) fn encode_pem(label: &str, der: &[u8]) -> String {
    let mut b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = String::with_capacity(b64.len() + label.len() * 2 + 64);
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 is ASCII"));
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    b64.zeroize();
    out
}

pub(crate) fn decode_single_pem(pem: &str, expected_label: &str) -> Result<Vec<u8>> {
    let begin = format!("-----BEGIN {expected_label}-----");
    let end = format!("-----END {expected_label}-----");
    let start_idx = pem
        .find(&begin)
        .ok_or_else(|| anyhow::anyhow!("missing PEM header '{begin}'"))?
        + begin.len();
    let rest = &pem[start_idx..];
    let end_idx = rest
        .find(&end)
        .ok_or_else(|| anyhow::anyhow!("missing PEM footer '{end}'"))?;
    let mut body: String = rest[..end_idx]
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    let res = base64::engine::general_purpose::STANDARD
        .decode(body.as_bytes())
        .with_context(|| format!("invalid base64 in PEM '{expected_label}'"));
    body.zeroize();
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_to_x25519_derivation_and_pem_roundtrip() {
        let seed = [0x42u8; 32];
        let kp = ProtonKeyPair::from_ed25519_seed(seed);

        // Verify clamping and X25519 consistency
        assert_eq!(kp.wg_private[0] & 0x07, 0);
        assert_eq!(kp.wg_private[31] & 0x80, 0);
        assert_eq!(kp.wg_private[31] & 0x40, 0x40);
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(kp.wg_public_key_b64())
                .unwrap()
                .len(),
            32
        );

        let spki_pem = kp.ed25519_public_pem();
        assert!(spki_pem.starts_with("-----BEGIN PUBLIC KEY-----\n"));
        assert!(spki_pem.ends_with("-----END PUBLIC KEY-----\n"));
        let spki_der = decode_single_pem(&spki_pem, "PUBLIC KEY").unwrap();
        assert_eq!(spki_der.len(), 44);
        assert_eq!(&spki_der[..12], &ED25519_SPKI_PREFIX);

        let priv_pem = kp.ed25519_private_pem();
        let restored = ProtonKeyPair::from_ed25519_private_pem(&priv_pem).unwrap();
        assert_eq!(restored.wg_public_key_b64(), kp.wg_public_key_b64());
        assert_eq!(*restored.wg_private_key_b64(), *kp.wg_private_key_b64());
        assert_eq!(restored.ed25519_public_pem(), spki_pem);
    }
}
