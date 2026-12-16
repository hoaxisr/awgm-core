use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll, Wake, Waker};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ml_kem::kem::{Decapsulate, DecapsulationKey};
use ml_kem::{EncodedSizeUser, KemCore, MlKem768, MlKem768Params};
use rand_core::OsRng;
use sha2::{Digest, Sha256, Sha384, Sha512};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::aead::{AEAD_NONCE_LEN, AEAD_TAG_LEN, AeadCipher, tls13_record_nonce};
use crate::random_bytes;

const GROUP_X25519: u16 = 0x001d;
const GROUP_X25519_MLKEM768: u16 = 0x11ec;
const MLKEM768_EK_LEN: usize = 1184;
const MLKEM768_CT_LEN: usize = 1088;

const MAX_TLS_PLAINTEXT: usize = 16_384;
const MAX_TLS_RECORD_LEN: usize = MAX_TLS_PLAINTEXT + 256;

const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fingerprint {
    Chrome,
    Firefox,
}

impl Fingerprint {
    pub fn parse(s: &str) -> Self {
        match s.to_ascii_lowercase().as_str() {
            "firefox" => Self::Firefox,
            _ => Self::Chrome,
        }
    }
}

/// Typed error returned when REALITY server certificate authentication fails (e.g. peer fell
/// back to its camouflage `dest` host because a legacy pre-25.5.16 Xray / pre-1.14 sing-box
/// server selected ChaCha20 instead of AES-256-GCM for `SessionId` decryption when `0x1303`
/// was offered first).
#[derive(Debug)]
pub struct RealityCertAuthFailed(pub String);

impl std::fmt::Display for RealityCertAuthFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RealityCertAuthFailed {}

#[derive(Debug, Clone)]
pub struct RealityClientConfig {
    pub server_name: String,
    pub public_key: [u8; 32],
    pub short_id: Vec<u8>,
    pub fingerprint: Fingerprint,
    pub alpn: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tls13Suite {
    Aes128GcmSha256,
    Aes256GcmSha384,
    ChaCha20Poly1305Sha256,
}

impl Tls13Suite {
    fn from_u16(v: u16) -> Result<Self> {
        match v {
            0x1301 => Ok(Self::Aes128GcmSha256),
            0x1302 => Ok(Self::Aes256GcmSha384),
            0x1303 => Ok(Self::ChaCha20Poly1305Sha256),
            other => bail!("unsupported TLS 1.3 cipher suite: {other:#06x}"),
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::Aes256GcmSha384 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }

    fn hash_len(self) -> usize {
        match self {
            Self::Aes256GcmSha384 => 48,
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }

    fn is_sha384(self) -> bool {
        matches!(self, Self::Aes256GcmSha384)
    }

    fn make_cipher(self, key: &[u8]) -> Result<AeadCipher> {
        match self {
            Self::Aes128GcmSha256 => {
                let k = Zeroizing::new(
                    <[u8; 16]>::try_from(key).map_err(|_| anyhow::anyhow!("bad aes128 key"))?,
                );
                Ok(AeadCipher::new_aes128_gcm(&k))
            }
            Self::Aes256GcmSha384 => {
                let k = Zeroizing::new(
                    <[u8; 32]>::try_from(key).map_err(|_| anyhow::anyhow!("bad aes256 key"))?,
                );
                Ok(AeadCipher::new_aes256_gcm(&k))
            }
            Self::ChaCha20Poly1305Sha256 => {
                let k = Zeroizing::new(
                    <[u8; 32]>::try_from(key).map_err(|_| anyhow::anyhow!("bad chacha key"))?,
                );
                Ok(AeadCipher::new_chacha20_poly1305(&k))
            }
        }
    }
}

enum Transcript {
    Dual { sha256: Sha256, sha384: Sha384 },
    Single256(Sha256),
    Single384(Sha384),
}

impl Transcript {
    fn new() -> Self {
        Self::Dual {
            sha256: Sha256::new(),
            sha384: Sha384::new(),
        }
    }

    /// Drops the unused hash context once ServerHello fixes the cipher suite, avoiding
    /// wasted 64-bit SHA-384 hashing over certificate chains on 32-bit MIPS routers.
    fn lock_suite(&mut self, suite: Tls13Suite) {
        let prev = std::mem::replace(self, Self::Single256(Sha256::new()));
        *self = match (prev, suite.is_sha384()) {
            (Self::Dual { sha384, .. }, true) | (Self::Single384(sha384), true) => {
                Self::Single384(sha384)
            }
            (Self::Dual { sha256, .. }, false) | (Self::Single256(sha256), false) => {
                Self::Single256(sha256)
            }
            (other, _) => other,
        };
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            Self::Dual { sha256, sha384 } => {
                sha256.update(data);
                sha384.update(data);
            }
            Self::Single256(sha256) => sha256.update(data),
            Self::Single384(sha384) => sha384.update(data),
        }
    }

    fn hash(&self, suite: Tls13Suite) -> Vec<u8> {
        match (self, suite.is_sha384()) {
            (Self::Dual { sha384, .. }, true) | (Self::Single384(sha384), true) => {
                sha384.clone().finalize().to_vec()
            }
            (Self::Dual { sha256, .. }, false) | (Self::Single256(sha256), false) => {
                sha256.clone().finalize().to_vec()
            }
            _ => unreachable!("Transcript locked to mismatched hash suite"),
        }
    }
}

fn empty_hash(suite: Tls13Suite) -> Vec<u8> {
    if suite.is_sha384() {
        Sha384::digest([]).to_vec()
    } else {
        Sha256::digest([]).to_vec()
    }
}

fn hkdf_extract(suite: Tls13Suite, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    if suite.is_sha384() {
        let (prk, _) = Hkdf::<Sha384>::extract(Some(salt), ikm);
        prk.to_vec()
    } else {
        let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
        prk.to_vec()
    }
}

fn hkdf_expand_label(
    suite: Tls13Suite,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    len: usize,
) -> Result<Vec<u8>> {
    let full_label_len = 6 + label.len();
    let mut info = Vec::with_capacity(2 + 1 + full_label_len + 1 + context.len());
    info.extend_from_slice(&(len as u16).to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);

    let mut out = vec![0u8; len];
    if suite.is_sha384() {
        let hk =
            Hkdf::<Sha384>::from_prk(secret).map_err(|_| anyhow::anyhow!("invalid sha384 prk"))?;
        hk.expand(&info, &mut out)
            .map_err(|_| anyhow::anyhow!("hkdf-sha384 expand failed"))?;
    } else {
        let hk =
            Hkdf::<Sha256>::from_prk(secret).map_err(|_| anyhow::anyhow!("invalid sha256 prk"))?;
        hk.expand(&info, &mut out)
            .map_err(|_| anyhow::anyhow!("hkdf-sha256 expand failed"))?;
    }
    Ok(out)
}

fn derive_secret(
    suite: Tls13Suite,
    secret: &[u8],
    label: &[u8],
    transcript_hash: &[u8],
) -> Result<Vec<u8>> {
    hkdf_expand_label(suite, secret, label, transcript_hash, suite.hash_len())
}

fn tls_hmac(suite: Tls13Suite, key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    if suite.is_sha384() {
        let mut mac = <Hmac<Sha384> as Mac>::new_from_slice(key)
            .map_err(|_| anyhow::anyhow!("hmac-sha384 key error"))?;
        mac.update(data);
        Ok(mac.finalize().into_bytes().to_vec())
    } else {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key)
            .map_err(|_| anyhow::anyhow!("hmac-sha256 key error"))?;
        mac.update(data);
        Ok(mac.finalize().into_bytes().to_vec())
    }
}

fn derive_traffic_keys(
    suite: Tls13Suite,
    traffic_secret: &[u8],
) -> Result<(AeadCipher, Zeroizing<[u8; AEAD_NONCE_LEN]>)> {
    let key = Zeroizing::new(hkdf_expand_label(
        suite,
        traffic_secret,
        b"key",
        &[],
        suite.key_len(),
    )?);
    let iv_vec = Zeroizing::new(hkdf_expand_label(
        suite,
        traffic_secret,
        b"iv",
        &[],
        AEAD_NONCE_LEN,
    )?);
    let mut iv = Zeroizing::new([0u8; AEAD_NONCE_LEN]);
    iv.copy_from_slice(&iv_vec);
    let cipher = suite.make_cipher(&key)?;
    Ok((cipher, iv))
}

fn push_ext(buf: &mut Vec<u8>, ext_type: u16, body: &[u8]) -> Result<()> {
    let len = u16::try_from(body.len())
        .map_err(|_| anyhow::anyhow!("TLS extension {ext_type:#06x} exceeds u16 length"))?;
    buf.extend_from_slice(&ext_type.to_be_bytes());
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(body);
    Ok(())
}

struct ClientHelloOut {
    record: Vec<u8>,
    session_id: [u8; 32],
    ephemeral_secret: StaticSecret,
    pq_x25519_secret: StaticSecret,
    pq_mlkem_dk: Box<DecapsulationKey<MlKem768Params>>,
    authkey: Zeroizing<[u8; 32]>,
    offered_suites: &'static [u16],
}

#[cfg(test)]
fn build_reality_client_hello(cfg: &RealityClientConfig) -> Result<ClientHelloOut> {
    build_reality_client_hello_with_cipher_order(cfg, crate::tls::prefer_chacha20_cipher())
}

fn build_reality_client_hello_with_cipher_order(
    cfg: &RealityClientConfig,
    prefer_chacha20: bool,
) -> Result<ClientHelloOut> {
    let mut priv_bytes = Zeroizing::new([0u8; 32]);
    random_bytes(&mut *priv_bytes)?;
    let ephemeral_secret = StaticSecret::from(*priv_bytes);
    let ephemeral_pub = PublicKey::from(&ephemeral_secret);

    let mut pq_x_bytes = Zeroizing::new([0u8; 32]);
    random_bytes(&mut *pq_x_bytes)?;
    let pq_x25519_secret = StaticSecret::from(*pq_x_bytes);
    let pq_x25519_pub = PublicKey::from(&pq_x25519_secret);
    let (pq_mlkem_dk, pq_mlkem_ek) = MlKem768::generate(&mut OsRng);
    let pq_mlkem_ek_bytes = pq_mlkem_ek.as_bytes();

    let server_static_pub = PublicKey::from(cfg.public_key);
    let static_shared = ephemeral_secret.diffie_hellman(&server_static_pub);
    if !static_shared.was_contributory() {
        bail!("non-contributory X25519 static public key in REALITY config");
    }

    let mut client_random = [0u8; 32];
    random_bytes(&mut client_random)?;

    // Build 16-byte REALITY plaintext inside legacy_session_id[0..16]
    let mut session_id = [0u8; 32];
    session_id[0] = 26;
    session_id[1] = 9;
    session_id[2] = 8;
    session_id[3] = 0;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    session_id[4..8].copy_from_slice(&now.to_be_bytes());
    let sid_copy = cfg.short_id.len().min(8);
    session_id[8..8 + sid_copy].copy_from_slice(&cfg.short_id[..sid_copy]);

    let mut rec = Vec::with_capacity(1664);
    // Record header (version 0x0301 for browser compatibility)
    rec.push(0x16);
    rec.extend_from_slice(&0x0301u16.to_be_bytes());
    let rec_len_pos = rec.len();
    rec.extend_from_slice(&[0, 0]);

    // Handshake header
    let hs_start = rec.len();
    rec.push(0x01); // ClientHello
    let hs_len_pos = rec.len();
    rec.extend_from_slice(&[0, 0, 0]);

    // legacy_version TLS 1.2 (0x0303)
    rec.extend_from_slice(&0x0303u16.to_be_bytes());
    rec.extend_from_slice(&client_random);
    rec.push(32); // session_id len
    let sid_pos = rec.len();
    rec.extend_from_slice(&session_id);

    let suites = reality_cipher_suites(prefer_chacha20);
    rec.extend_from_slice(&((suites.len() * 2) as u16).to_be_bytes());
    for &s in suites {
        rec.extend_from_slice(&s.to_be_bytes());
    }

    // compression_methods: null
    rec.extend_from_slice(&[0x01, 0x00]);

    // Extensions
    let exts_len_pos = rec.len();
    rec.extend_from_slice(&[0, 0]);
    let exts_start = rec.len();

    // 1. SNI (0x0000) — RFC 6066 §3 forbids IPv4/IPv6 literals in host_name.
    let sni_trimmed = cfg.server_name.trim();
    let sni_is_ip = sni_trimmed
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<std::net::IpAddr>()
        .is_ok();
    if !sni_trimmed.is_empty() && !sni_is_ip {
        let sni_bytes = sni_trimmed.as_bytes();
        if sni_bytes.len() > 255 {
            bail!(
                "REALITY server_name exceeds 255 bytes ({})",
                sni_bytes.len()
            );
        }
        let mut sni = Vec::with_capacity(5 + sni_bytes.len());
        sni.extend_from_slice(&((3 + sni_bytes.len()) as u16).to_be_bytes());
        sni.push(0x00); // host_name
        sni.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
        sni.extend_from_slice(sni_bytes);
        push_ext(&mut rec, 0x0000, &sni)?;
    }

    // 2. extended_master_secret (0x0017) & renegotiation_info (0xff01)
    push_ext(&mut rec, 0x0017, &[])?;
    push_ext(&mut rec, 0xff01, &[0x00])?;

    // 3. supported_groups (0x000a): X25519MLKEM768 (PQ), x25519, secp256r1, secp384r1
    let groups: &[u16] = match cfg.fingerprint {
        Fingerprint::Firefox => &[GROUP_X25519_MLKEM768, GROUP_X25519, 0x0017, 0x0018, 0x0019],
        Fingerprint::Chrome => &[GROUP_X25519_MLKEM768, GROUP_X25519, 0x0017, 0x0018],
    };
    let mut gbuf = Vec::with_capacity(2 + groups.len() * 2);
    gbuf.extend_from_slice(&((groups.len() * 2) as u16).to_be_bytes());
    for &g in groups {
        gbuf.extend_from_slice(&g.to_be_bytes());
    }
    push_ext(&mut rec, 0x000a, &gbuf)?;

    // 4. ec_point_formats (0x000b) & session_ticket (0x0023)
    push_ext(&mut rec, 0x000b, &[0x01, 0x00])?;
    push_ext(&mut rec, 0x0023, &[])?;

    // 5. ALPN (0x0010)
    let default_alpn = ["h2".to_string(), "http/1.1".to_string()];
    let alpn: &[String] = if cfg.alpn.is_empty() {
        &default_alpn
    } else {
        &cfg.alpn
    };
    {
        let mut list = Vec::new();
        for p in alpn {
            let pb = p.as_bytes();
            if pb.is_empty() || pb.len() > 255 {
                continue;
            }
            if list.len().saturating_add(1 + pb.len()) > (u16::MAX as usize) - 2 {
                bail!("REALITY ALPN extension exceeds maximum length");
            }
            list.push(pb.len() as u8);
            list.extend_from_slice(pb);
        }
        if !list.is_empty() {
            let list_len = u16::try_from(list.len())
                .map_err(|_| anyhow::anyhow!("REALITY ALPN list exceeds u16 length"))?;
            let mut alpn = Vec::with_capacity(2 + list.len());
            alpn.extend_from_slice(&list_len.to_be_bytes());
            alpn.extend_from_slice(&list);
            push_ext(&mut rec, 0x0010, &alpn)?;
        }
    }

    // 6. status_request (0x0005)
    push_ext(&mut rec, 0x0005, &[0x01, 0x00, 0x00, 0x00, 0x00])?;

    // 7. signature_algorithms (0x000d) — MUST include 0x0807 (Ed25519) for REALITY!
    let sig_algs: &[u16] = &[
        0x0403, // ecdsa_secp256r1_sha256
        0x0804, // rsa_pss_rsae_sha256
        0x0401, // rsa_pkcs1_sha256
        0x0503, // ecdsa_secp384r1_sha384
        0x0805, // rsa_pss_rsae_sha384
        0x0501, // rsa_pkcs1_sha384
        0x0806, // rsa_pss_rsae_sha512
        0x0601, // rsa_pkcs1_sha512
        0x0807, // ed25519
    ];
    let mut sbuf = Vec::with_capacity(2 + sig_algs.len() * 2);
    sbuf.extend_from_slice(&((sig_algs.len() * 2) as u16).to_be_bytes());
    for &sa in sig_algs {
        sbuf.extend_from_slice(&sa.to_be_bytes());
    }
    push_ext(&mut rec, 0x000d, &sbuf)?;

    // 8. psk_key_exchange_modes (0x002d)
    push_ext(&mut rec, 0x002d, &[0x01, 0x01])?;

    // 9. supported_versions (0x002b): TLS 1.3 only (0x0304)
    push_ext(&mut rec, 0x002b, &[0x02, 0x03, 0x04])?;

    // 10. key_share (0x0033): X25519MLKEM768 (1184 ML-KEM-768 ek || 32 X25519 pk) + X25519 (32)
    // REALITY derives its authkey from the 0x001d X25519 share, while TLS 1.3 key exchange
    // can negotiate either post-quantum X25519MLKEM768 (modern servers) or classic X25519.
    let pq_entry_len = MLKEM768_EK_LEN + 32;
    let ks_list_len = (4 + pq_entry_len) + (4 + 32);
    let mut ks = Vec::with_capacity(2 + ks_list_len);
    ks.extend_from_slice(&(ks_list_len as u16).to_be_bytes());
    ks.extend_from_slice(&GROUP_X25519_MLKEM768.to_be_bytes());
    ks.extend_from_slice(&(pq_entry_len as u16).to_be_bytes());
    ks.extend_from_slice(pq_mlkem_ek_bytes.as_slice());
    ks.extend_from_slice(pq_x25519_pub.as_bytes());
    ks.extend_from_slice(&GROUP_X25519.to_be_bytes());
    ks.extend_from_slice(&32u16.to_be_bytes());
    ks.extend_from_slice(ephemeral_pub.as_bytes());
    push_ext(&mut rec, 0x0033, &ks)?;

    // Back-fill lengths with explicit RFC 8446 §5.1 bounds checks
    let exts_len = u16::try_from(rec.len() - exts_start)
        .map_err(|_| anyhow::anyhow!("REALITY ClientHello extensions exceed u16 length"))?;
    rec[exts_len_pos..exts_len_pos + 2].copy_from_slice(&exts_len.to_be_bytes());

    let hs_len = rec.len() - hs_start - 4;
    let rec_len = rec.len() - 5;
    if rec_len > MAX_TLS_PLAINTEXT {
        bail!(
            "REALITY ClientHello exceeds maximum TLS record size ({rec_len} > {MAX_TLS_PLAINTEXT})"
        );
    }
    rec[hs_len_pos] = ((hs_len >> 16) & 0xff) as u8;
    rec[hs_len_pos + 1] = ((hs_len >> 8) & 0xff) as u8;
    rec[hs_len_pos + 2] = (hs_len & 0xff) as u8;

    rec[rec_len_pos..rec_len_pos + 2].copy_from_slice(&(rec_len as u16).to_be_bytes());

    // Compute REALITY authkey & encrypt session_id[0..16] with AES-256-GCM unconditionally
    // (Xray-core >= v25.5.16, sing-box >= 1.14, and awgm-servers always open session_id with
    // AES-256-GCM regardless of ClientHello cipher suite order. If a legacy pre-25.5.16
    // `aesgcmPreferred` server rejects a `0x1303`-first ClientHello and falls back to its
    // camouflage cert, `verify_reality_certificate` returns `RealityCertAuthFailed` so callers
    // like `StreamSecurity::dial_and_wrap_with_resolver` can retry once with `0x1301` first).
    let hk = Hkdf::<Sha256>::new(Some(&client_random[0..20]), static_shared.as_bytes());
    let mut authkey = Zeroizing::new([0u8; 32]);
    hk.expand(b"REALITY", &mut *authkey)
        .map_err(|_| anyhow::anyhow!("REALITY HKDF expand failed"))?;

    let mut aad = rec[5..].to_vec();
    let sid_offset_in_hs = sid_pos - 5;
    aad[sid_offset_in_hs..sid_offset_in_hs + 32].fill(0);

    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&client_random[20..32]);

    let mut plain = [0u8; 16];
    plain.copy_from_slice(&rec[sid_pos..sid_pos + 16]);

    let aead = AeadCipher::new_aes256_gcm(&authkey);
    let tag = aead.seal_in_place_detached(&nonce, &aad, &mut plain)?;

    rec[sid_pos..sid_pos + 16].copy_from_slice(&plain);
    rec[sid_pos + 16..sid_pos + 32].copy_from_slice(&tag);
    let mut session_id = [0u8; 32];
    session_id.copy_from_slice(&rec[sid_pos..sid_pos + 32]);

    Ok(ClientHelloOut {
        record: rec,
        session_id,
        ephemeral_secret,
        pq_x25519_secret,
        pq_mlkem_dk: Box::new(pq_mlkem_dk),
        authkey,
        offered_suites: suites,
    })
}

enum ServerKeyShare {
    X25519([u8; 32]),
    X25519MlKem768(Vec<u8>),
}

struct ServerHelloParsed {
    suite: Tls13Suite,
    key_share: ServerKeyShare,
}

fn parse_server_hello(
    body: &[u8],
    expected_session_id: &[u8; 32],
    offered_suites: &[u16],
) -> Result<ServerHelloParsed> {
    if body.len() < 2 + 32 + 1 {
        bail!("ServerHello too short");
    }
    if body[0..2] != [0x03, 0x03] {
        bail!("ServerHello invalid legacy_version");
    }
    if body[2..34] == HELLO_RETRY_REQUEST_RANDOM {
        bail!("server sent HelloRetryRequest (unsupported key_share group)");
    }
    let sid_len = body[34] as usize;
    if sid_len != 32 || 35 + sid_len + 3 > body.len() {
        bail!("ServerHello invalid or truncated legacy_session_id_echo");
    }
    if !bool::from(body[35..67].ct_eq(expected_session_id)) {
        bail!("ServerHello legacy_session_id_echo mismatch");
    }
    let mut pos = 35 + sid_len;
    let suite_u16 = u16::from_be_bytes([body[pos], body[pos + 1]]);
    if !offered_suites.contains(&suite_u16) {
        bail!("ServerHello selected unoffered TLS 1.3 cipher suite {suite_u16:#06x}");
    }
    let suite = Tls13Suite::from_u16(suite_u16)?;
    pos += 2;
    let compression = body[pos];
    if compression != 0x00 {
        bail!("ServerHello invalid legacy_compression_method {compression:#04x}");
    }
    pos += 1;

    if pos + 2 > body.len() {
        bail!("ServerHello missing extensions");
    }
    let exts_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if pos + exts_len != body.len() {
        bail!("ServerHello extensions length mismatch");
    }
    let exts_end = pos + exts_len;

    let mut seen_supported_versions = false;
    let mut tls13_ok = false;
    let mut server_share: Option<ServerKeyShare> = None;

    while pos + 4 <= exts_end {
        let etype = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let elen = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + elen > exts_end {
            bail!("ServerHello extension overflow");
        }
        let edata = &body[pos..pos + elen];
        pos += elen;

        match etype {
            0x002b => {
                if seen_supported_versions {
                    bail!("duplicate supported_versions extension in ServerHello");
                }
                seen_supported_versions = true;
                if edata == [0x03, 0x04] {
                    tls13_ok = true;
                }
            }
            0x0033 => {
                if server_share.is_some() {
                    bail!("duplicate key_share extension in ServerHello");
                }
                if edata.len() < 4 {
                    bail!("malformed ServerHello key_share extension");
                }
                let group = u16::from_be_bytes([edata[0], edata[1]]);
                let klen = u16::from_be_bytes([edata[2], edata[3]]) as usize;
                if group == GROUP_X25519 && klen == 32 && edata.len() == 36 {
                    let mut k = [0u8; 32];
                    k.copy_from_slice(&edata[4..36]);
                    server_share = Some(ServerKeyShare::X25519(k));
                } else if group == GROUP_X25519_MLKEM768
                    && klen == MLKEM768_CT_LEN + 32
                    && edata.len() == 4 + MLKEM768_CT_LEN + 32
                {
                    server_share = Some(ServerKeyShare::X25519MlKem768(edata[4..].to_vec()));
                } else {
                    bail!(
                        "unsupported or malformed ServerHello key_share group {group:#06x} (klen={klen}, len={})",
                        edata.len()
                    );
                }
            }
            other => {
                bail!("unexpected extension {other:#06x} in TLS 1.3 ServerHello");
            }
        }
    }
    if pos != exts_end {
        bail!("ServerHello trailing bytes inside extensions block");
    }

    if !tls13_ok {
        bail!("server did not negotiate TLS 1.3");
    }
    let key_share = server_share.ok_or_else(|| {
        anyhow::anyhow!("ServerHello missing supported X25519 / X25519MLKEM768 key_share")
    })?;

    Ok(ServerHelloParsed { suite, key_share })
}

fn compute_reality_shared_secret(
    ch: &ClientHelloOut,
    key_share: &ServerKeyShare,
) -> Result<Vec<u8>> {
    match key_share {
        ServerKeyShare::X25519(server_x25519_pub) => {
            let server_ephem_pub = PublicKey::from(*server_x25519_pub);
            let ephem_shared = ch.ephemeral_secret.diffie_hellman(&server_ephem_pub);
            if !ephem_shared.was_contributory() {
                bail!("non-contributory X25519 ephemeral key_share from server");
            }
            Ok(ephem_shared.as_bytes().to_vec())
        }
        ServerKeyShare::X25519MlKem768(server_share) => {
            if server_share.len() != MLKEM768_CT_LEN + 32 {
                bail!(
                    "invalid X25519MLKEM768 server key_share length {}",
                    server_share.len()
                );
            }
            // draft-kwiatkowski-tls-ecdhe-mlkem-03 §3.2: ML-KEM-768 ct (1088) || X25519 pk (32)
            let ct = ml_kem::Ciphertext::<MlKem768>::try_from(&server_share[..MLKEM768_CT_LEN])
                .map_err(|_| anyhow::anyhow!("invalid ML-KEM-768 ciphertext"))?;
            let mut pq_ss = ch
                .pq_mlkem_dk
                .decapsulate(&ct)
                .map_err(|_| anyhow::anyhow!("ML-KEM-768 decapsulation failed"))?;
            let mut pq_ss_z = Zeroizing::new([0u8; 32]);
            pq_ss_z.copy_from_slice(pq_ss.as_slice());
            zeroize::Zeroize::zeroize(pq_ss.as_mut_slice());
            let mut srv_x = [0u8; 32];
            srv_x.copy_from_slice(&server_share[MLKEM768_CT_LEN..MLKEM768_CT_LEN + 32]);
            let x_ss = ch.pq_x25519_secret.diffie_hellman(&PublicKey::from(srv_x));
            if !x_ss.was_contributory() {
                bail!("non-contributory X25519 component in X25519MLKEM768");
            }
            let mut combined = Vec::with_capacity(64);
            combined.extend_from_slice(&*pq_ss_z);
            combined.extend_from_slice(x_ss.as_bytes());
            Ok(combined)
        }
    }
}

/// Minimal DER TLV step for verifying REALITY Ed25519 certificate signature.
fn der_next<'a>(input: &mut &'a [u8]) -> Result<(u8, &'a [u8])> {
    if input.len() < 2 {
        bail!("DER truncated");
    }
    let tag = input[0];
    let len_byte = input[1];
    *input = &input[2..];
    let len = if len_byte & 0x80 == 0 {
        len_byte as usize
    } else {
        let nbytes = (len_byte & 0x7f) as usize;
        if nbytes == 0 || nbytes > 4 || input.len() < nbytes {
            bail!("DER invalid length");
        }
        let mut v = 0usize;
        for &b in &input[..nbytes] {
            v = (v << 8) | (b as usize);
        }
        *input = &input[nbytes..];
        v
    };
    if input.len() < len {
        bail!("DER value truncated");
    }
    let val = &input[..len];
    *input = &input[len..];
    Ok((tag, val))
}

fn verify_reality_certificate(cert_body: &[u8], authkey: &[u8; 32]) -> Result<[u8; 32]> {
    if cert_body.is_empty() {
        bail!("empty TLS 1.3 Certificate body");
    }
    // RFC 8446 §4.4.2: server Certificate MUST carry an empty certificate_request_context.
    if cert_body[0] != 0 {
        bail!("non-empty certificate_request_context in server Certificate");
    }
    let mut pos = 1usize;
    if pos + 3 > cert_body.len() {
        bail!("truncated Certificate list length");
    }
    let list_len = ((cert_body[pos] as usize) << 16)
        | ((cert_body[pos + 1] as usize) << 8)
        | (cert_body[pos + 2] as usize);
    pos += 3;
    if list_len < 5 || pos + list_len != cert_body.len() {
        bail!("invalid TLS 1.3 Certificate list length");
    }
    let list_end = pos + list_len;
    let clen = ((cert_body[pos] as usize) << 16)
        | ((cert_body[pos + 1] as usize) << 8)
        | (cert_body[pos + 2] as usize);
    pos += 3;
    if clen == 0 || pos + clen + 2 > list_end {
        bail!("truncated leaf certificate DER");
    }
    let der = &cert_body[pos..pos + clen];
    pos += clen;
    let leaf_ext_len = u16::from_be_bytes([cert_body[pos], cert_body[pos + 1]]) as usize;
    pos += 2;
    if pos + leaf_ext_len > list_end {
        bail!("truncated leaf CertificateEntry extensions");
    }
    // Validate framing of any remaining CertificateEntry items in `certificate_list`.
    pos += leaf_ext_len;
    while pos < list_end {
        if pos + 3 > list_end {
            bail!("truncated trailing CertificateEntry length");
        }
        let entry_len = ((cert_body[pos] as usize) << 16)
            | ((cert_body[pos + 1] as usize) << 8)
            | (cert_body[pos + 2] as usize);
        pos += 3;
        if pos + entry_len + 2 > list_end {
            bail!("truncated trailing CertificateEntry DER");
        }
        pos += entry_len;
        let ext_len = u16::from_be_bytes([cert_body[pos], cert_body[pos + 1]]) as usize;
        pos += 2;
        if pos + ext_len > list_end {
            bail!("truncated trailing CertificateEntry extensions");
        }
        pos += ext_len;
    }

    // Structurally parse outer Certificate SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    let mut outer = der;
    let (tag, cert_seq) = der_next(&mut outer)?;
    if tag != 0x30 || !outer.is_empty() {
        bail!("expected exact DER SEQUENCE for Certificate");
    }
    let mut inner = cert_seq;
    let (t1, tbs_seq) = der_next(&mut inner)?;
    let (t2, _) = der_next(&mut inner)?;
    let (t3, sig_bits) = der_next(&mut inner)?;
    if !inner.is_empty()
        || t1 != 0x30
        || t2 != 0x30
        || t3 != 0x03
        || sig_bits.len() < 2
        || sig_bits[0] != 0
    {
        bail!("malformed X.509 certificate signature");
    }
    let cert_sig = &sig_bits[1..];

    // Structurally parse RFC 5280 TBSCertificate up to `subjectPublicKeyInfo`:
    //   [0] EXPLICIT version (optional), serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo
    let mut tbs = tbs_seq;
    let (mut field_tag, _) = der_next(&mut tbs)?;
    if field_tag == 0xA0 {
        let (next_tag, _) = der_next(&mut tbs)?;
        field_tag = next_tag;
    }
    if field_tag != 0x02 {
        bail!("malformed X.509 tbsCertificate serialNumber");
    }
    for _ in 0..4 {
        let (seq_tag, _) = der_next(&mut tbs)?;
        if seq_tag != 0x30 {
            bail!("malformed X.509 tbsCertificate field");
        }
    }
    let spki_before = tbs;
    let (spki_tag, _) = der_next(&mut tbs)?;
    if spki_tag != 0x30 {
        bail!("malformed X.509 subjectPublicKeyInfo");
    }
    let spki_tlv = &spki_before[..spki_before.len() - tbs.len()];
    const ED25519_SPKI: [u8; 12] = [
        0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    if spki_tlv.len() != ED25519_SPKI.len() + 32 || !spki_tlv.starts_with(&ED25519_SPKI) {
        bail!("REALITY auth rejected: server returned non-Ed25519 camouflage certificate");
    }
    let mut ed_pub = [0u8; 32];
    ed_pub.copy_from_slice(&spki_tlv[ED25519_SPKI.len()..]);

    // REALITY proves authenticity by setting leaf cert signature = HMAC-SHA512(authkey, ed25519_pub)
    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(authkey)
        .map_err(|_| anyhow::anyhow!("hmac-sha512 init failed"))?;
    mac.update(&ed_pub);
    let expected = mac.finalize().into_bytes();

    if cert_sig.len() != 64 || !bool::from(cert_sig.ct_eq(expected.as_slice())) {
        bail!(
            "REALITY certificate HMAC mismatch (wrong public_key/short_id or camouflage fallback)"
        );
    }

    Ok(ed_pub)
}

fn verify_cert_verify_ed25519(
    body: &[u8],
    ed_pub: &[u8; 32],
    transcript_hash: &[u8],
) -> Result<()> {
    if body.len() < 4 {
        bail!("CertificateVerify too short");
    }
    let scheme = u16::from_be_bytes([body[0], body[1]]);
    let sig_len = u16::from_be_bytes([body[2], body[3]]) as usize;
    if scheme != 0x0807 || sig_len != 64 || body.len() != 4 + sig_len {
        bail!("unexpected CertificateVerify scheme {scheme:#06x} or len {sig_len}");
    }
    let mut msg = Vec::with_capacity(64 + 34 + transcript_hash.len());
    msg.extend_from_slice(&[0x20u8; 64]);
    msg.extend_from_slice(b"TLS 1.3, server CertificateVerify\x00");
    msg.extend_from_slice(transcript_hash);

    let vk = VerifyingKey::from_bytes(ed_pub)
        .map_err(|e| anyhow::anyhow!("invalid Ed25519 verifying key: {e}"))?;
    let sig = Signature::from_slice(&body[4..68])
        .map_err(|e| anyhow::anyhow!("invalid Ed25519 signature: {e}"))?;
    vk.verify(&msg, &sig)
        .map_err(|e| anyhow::anyhow!("TLS 1.3 CertificateVerify signature invalid: {e}"))
}

async fn read_tls_record_raw<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<(u8, [u8; 5], Vec<u8>)> {
    let mut hdr = [0u8; 5];
    stream
        .read_exact(&mut hdr)
        .await
        .context("read TLS record header")?;
    let rtype = hdr[0];
    let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    let max_len = if rtype == 0x17 {
        MAX_TLS_RECORD_LEN
    } else {
        // RFC 8446 §5.1: plaintext handshake/alert/CCS records MUST NOT exceed 2^14 bytes.
        MAX_TLS_PLAINTEXT
    };
    if rlen > max_len {
        bail!("TLS record exceeds maximum length: {rlen} > {max_len}");
    }
    let mut payload = vec![0u8; rlen];
    stream
        .read_exact(&mut payload)
        .await
        .context("read TLS record payload")?;
    Ok((rtype, hdr, payload))
}

fn decrypt_tls13_record_slice<'a>(
    cipher: &AeadCipher,
    iv: &[u8; AEAD_NONCE_LEN],
    seq: &mut u64,
    hdr: &[u8; 5],
    buf: &'a mut [u8],
) -> Result<(u8, &'a [u8])> {
    if hdr[0] != 0x17 || hdr[1..3] != [0x03, 0x03] {
        bail!(
            "invalid TLS 1.3 ciphertext record header {:02x} {:02x}{:02x}",
            hdr[0],
            hdr[1],
            hdr[2]
        );
    }
    if buf.len() < AEAD_TAG_LEN + 1 {
        bail!("TLS 1.3 ciphertext too short");
    }
    let next_seq = seq
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("TLS seq overflow"))?;
    let tag_start = buf.len() - AEAD_TAG_LEN;
    let mut tag = [0u8; AEAD_TAG_LEN];
    tag.copy_from_slice(&buf[tag_start..]);

    let nonce = tls13_record_nonce(iv, *seq);
    let ct = &mut buf[..tag_start];
    cipher.open_in_place_detached(&nonce, hdr, ct, &tag)?;
    *seq = next_seq;

    let mut end = ct.len();
    while end > 0 && ct[end - 1] == 0 {
        end -= 1;
    }
    if end == 0 {
        bail!("TLS 1.3 record missing inner content type");
    }
    let inner_type = ct[end - 1];
    let plain = &ct[..end - 1];
    // RFC 8446 §5.4: unpadded inner plaintext MUST NOT exceed 2^14 bytes.
    if plain.len() > MAX_TLS_PLAINTEXT {
        bail!(
            "TLS 1.3 inner plaintext exceeds maximum length ({})",
            plain.len()
        );
    }
    Ok((inner_type, plain))
}

fn decrypt_tls13_record(
    cipher: &AeadCipher,
    iv: &[u8; AEAD_NONCE_LEN],
    seq: &mut u64,
    hdr: &[u8; 5],
    buf: &mut Vec<u8>,
) -> Result<u8> {
    let (inner_type, plain_len) = {
        let (t, plain) = decrypt_tls13_record_slice(cipher, iv, seq, hdr, buf)?;
        (t, plain.len())
    };
    buf.truncate(plain_len);
    Ok(inner_type)
}

fn encrypt_tls13_record_into(
    cipher: &AeadCipher,
    iv: &[u8; AEAD_NONCE_LEN],
    seq: &mut u64,
    inner_type: u8,
    plaintext: &[u8],
    out: &mut Vec<u8>,
) -> Result<()> {
    if plaintext.len() > MAX_TLS_PLAINTEXT {
        bail!(
            "TLS 1.3 plaintext record exceeds maximum length ({} > {MAX_TLS_PLAINTEXT})",
            plaintext.len()
        );
    }
    let next_seq = seq
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("TLS seq overflow"))?;
    let total_cipher_len = plaintext.len() + 1 + AEAD_TAG_LEN;
    let hdr = [
        0x17u8,
        0x03,
        0x03,
        ((total_cipher_len >> 8) & 0xff) as u8,
        (total_cipher_len & 0xff) as u8,
    ];
    let start = out.len();
    out.reserve(5 + total_cipher_len);
    out.extend_from_slice(&hdr);
    out.extend_from_slice(plaintext);
    out.push(inner_type);

    let nonce = tls13_record_nonce(iv, *seq);
    match cipher.seal_in_place_detached(&nonce, &hdr, &mut out[start + 5..]) {
        Ok(tag) => {
            out.extend_from_slice(&tag);
            *seq = next_seq;
            Ok(())
        }
        Err(e) => {
            out[start..].fill(0);
            out.truncate(start);
            Err(e)
        }
    }
}

const MAX_POST_HS_BUF: usize = 65_536;
const MAX_CONSECUTIVE_POST_HS_MSGS: usize = 64;
const MAX_PENDING_KEY_UPDATES: usize = 8;
/// RFC 8446 §5.5: rotate AES-GCM write key proactively well before the 2^24.5-record confidentiality limit.
const AES_GCM_KEY_UPDATE_SEQ: u64 = 1 << 23;
/// RFC 8446 §5.5: hard cap on received AES-GCM records under a single key if the peer ignores KeyUpdate(1)
/// (strictly below 2^24.5 ≈ 23.7M records).
const AES_GCM_RX_HARD_LIMIT: u64 = 1 << 24;

struct DualWaker {
    a: Waker,
    b: Waker,
}

impl Wake for DualWaker {
    fn wake(self: Arc<Self>) {
        self.a.wake_by_ref();
        self.b.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.a.wake_by_ref();
        self.b.wake_by_ref();
    }
}

pub(crate) fn combine_wakers(a: &Waker, b: &Waker) -> Waker {
    Waker::from(Arc::new(DualWaker {
        a: a.clone(),
        b: b.clone(),
    }))
}

/// Pure-Rust TLS 1.3 stream supporting seamless zero-copy switch to direct raw underlying I/O
/// in either direction for `xtls-rprx-vision` (`VISION_CMD_DIRECT`).
pub struct Tls13Stream<S = TcpStream> {
    io: S,
    suite: Tls13Suite,
    read_cipher: AeadCipher,
    read_iv: Zeroizing<[u8; AEAD_NONCE_LEN]>,
    read_seq: u64,
    server_app_secret: Zeroizing<Vec<u8>>,
    write_cipher: AeadCipher,
    write_iv: Zeroizing<[u8; AEAD_NONCE_LEN]>,
    write_seq: u64,
    client_app_secret: Zeroizing<Vec<u8>>,

    // Read state
    raw_in: Vec<u8>,
    raw_in_pos: usize,
    plain_in: Vec<u8>,
    plain_in_pos: usize,
    post_hs_buf: Vec<u8>,
    consecutive_post_hs_msgs: usize,
    consecutive_post_hs_records: usize,
    consecutive_empty_records: usize,
    pending_key_updates: usize,
    rx_key_update_requested: bool,
    read_eof: bool,
    read_fatal: bool,
    read_direct: bool,
    batch_read: bool,
    pending_err: Option<io::Error>,

    // Write state
    max_write_plaintext: usize,
    enc_out: Vec<u8>,
    enc_out_pos: usize,
    write_direct: bool,
    write_shutdown: bool,
    /// True after a `KeyUpdate(0)` record has been written to `io` until `io.poll_flush` finishes.
    pending_key_update_flush: bool,
    /// Saved waker of an `AsyncWrite` call currently parked (`Poll::Pending`) on `io`,
    /// combined via `DualWaker` if `poll_read` drives a `KeyUpdate(0)` write/flush so neither
    /// a live writer's waker is stolen nor a cancelled write can permanently disable KeyUpdate flushing.
    parked_writer: Option<Waker>,
    /// Saved waker of a `poll_read` call parked on `io` while flushing a `KeyUpdate(0)` reply,
    /// combined via `DualWaker` if `poll_write`/`poll_flush` subsequently polls `io` so a
    /// cancelled writer cannot steal the reader's write/flush waker.
    parked_key_update_reader: Option<Waker>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Tls13Stream<S> {
    /// Performs a complete TLS 1.3 + REALITY client handshake over `stream` using the platform's
    /// default cipher-suite preference (`prefer_chacha20_cipher()`).
    pub async fn connect_reality(stream: S, cfg: &RealityClientConfig) -> Result<Self> {
        Self::connect_reality_with_cipher_order(stream, cfg, crate::tls::prefer_chacha20_cipher())
            .await
    }

    /// Performs a complete TLS 1.3 + REALITY client handshake over `stream` with an explicit
    /// `prefer_chacha20` ClientHello cipher-suite order (used both by the default fast path and
    /// by automatic single-shot fallback to `0x1301`-first for legacy pre-25.5.16 servers).
    pub async fn connect_reality_with_cipher_order(
        mut stream: S,
        cfg: &RealityClientConfig,
        prefer_chacha20: bool,
    ) -> Result<Self> {
        let ch = build_reality_client_hello_with_cipher_order(cfg, prefer_chacha20)?;
        let mut transcript = Transcript::new();
        transcript.update(&ch.record[5..]);

        stream
            .write_all(&ch.record)
            .await
            .context("write REALITY ClientHello")?;
        stream.flush().await?;

        // Read ServerHello (skipping optional ChangeCipherSpec, bounded against DoS)
        const MAX_HANDSHAKE_BUF: usize = 65_536;
        const MAX_CCS_RECORDS: usize = 4;
        const MAX_HANDSHAKE_RECORDS: usize = 512;
        let mut hs_buf = Vec::new();
        let mut ccs_seen = 0usize;
        let mut hs_records = 0usize;
        let sh = loop {
            let (rtype, _hdr, payload) = read_tls_record_raw(&mut stream).await?;
            match rtype {
                0x14 => {
                    if payload.as_slice() != [0x01] || !hs_buf.is_empty() {
                        bail!("invalid or interleaved ChangeCipherSpec during ServerHello");
                    }
                    ccs_seen += 1;
                    if ccs_seen > MAX_CCS_RECORDS {
                        bail!("too many ChangeCipherSpec records during ServerHello");
                    }
                    continue;
                }
                0x15 => bail!("TLS alert during ServerHello: {:02x?}", payload),
                0x16 => {
                    if payload.is_empty() {
                        bail!("empty plaintext TLS 1.3 handshake record");
                    }
                    hs_records += 1;
                    if hs_records > MAX_HANDSHAKE_RECORDS {
                        bail!("too many TLS handshake records (max {MAX_HANDSHAKE_RECORDS})");
                    }
                    if hs_buf.len().saturating_add(payload.len()) > MAX_HANDSHAKE_BUF {
                        bail!("ServerHello handshake buffer exceeded limit");
                    }
                    hs_buf.extend_from_slice(&payload);
                    if hs_buf.len() >= 4 {
                        let mtype = hs_buf[0];
                        let mlen = ((hs_buf[1] as usize) << 16)
                            | ((hs_buf[2] as usize) << 8)
                            | (hs_buf[3] as usize);
                        if mlen > MAX_HANDSHAKE_BUF {
                            bail!("ServerHello message length {mlen} exceeds limit");
                        }
                        if hs_buf.len() >= 4 + mlen {
                            if mtype != 0x02 {
                                bail!("expected ServerHello (0x02), got {mtype:#04x}");
                            }
                            let msg: Vec<u8> = hs_buf.drain(..4 + mlen).collect();
                            if !hs_buf.is_empty() {
                                bail!(
                                    "trailing bytes after ServerHello in plaintext handshake record"
                                );
                            }
                            transcript.update(&msg);
                            break parse_server_hello(
                                &msg[4..],
                                &ch.session_id,
                                ch.offered_suites,
                            )?;
                        }
                    }
                }
                other => bail!("unexpected TLS record type {other:#04x} before ServerHello"),
            }
        };

        let suite = sh.suite;
        transcript.lock_suite(suite);
        let ephem_shared = Zeroizing::new(compute_reality_shared_secret(&ch, &sh.key_share)?);

        let zeros = vec![0u8; suite.hash_len()];
        let early_secret = Zeroizing::new(hkdf_extract(suite, &zeros, &zeros));
        let derived_early = Zeroizing::new(derive_secret(
            suite,
            &early_secret,
            b"derived",
            &empty_hash(suite),
        )?);
        let handshake_secret = Zeroizing::new(hkdf_extract(suite, &derived_early, &ephem_shared));

        let ch_sh_hash = transcript.hash(suite);
        let client_hs_secret = Zeroizing::new(derive_secret(
            suite,
            &handshake_secret,
            b"c hs traffic",
            &ch_sh_hash,
        )?);
        let server_hs_secret = Zeroizing::new(derive_secret(
            suite,
            &handshake_secret,
            b"s hs traffic",
            &ch_sh_hash,
        )?);

        let (client_hs_cipher, client_hs_iv) = derive_traffic_keys(suite, &client_hs_secret)?;
        let (server_hs_cipher, server_hs_iv) = derive_traffic_keys(suite, &server_hs_secret)?;
        let mut server_hs_seq = 0u64;
        let mut client_hs_seq = 0u64;

        // Read encrypted server handshake flight: EncryptedExtensions -> Certificate -> CertificateVerify -> Finished
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum EncHsPhase {
            WaitEe,
            WaitCert,
            WaitCertVerify,
            WaitFinished,
            Done,
        }
        let mut enc_hs_buf = Vec::with_capacity(4096);
        let mut enc_phase = EncHsPhase::WaitEe;
        let mut ed_pub: Option<[u8; 32]> = None;

        while enc_phase != EncHsPhase::Done {
            let (rtype, hdr, mut payload) = read_tls_record_raw(&mut stream).await?;
            match rtype {
                0x14 => {
                    if payload.as_slice() != [0x01] || !enc_hs_buf.is_empty() {
                        bail!("invalid or interleaved ChangeCipherSpec during encrypted handshake");
                    }
                    ccs_seen += 1;
                    if ccs_seen > MAX_CCS_RECORDS {
                        bail!("too many ChangeCipherSpec records during encrypted handshake");
                    }
                    continue;
                }
                0x15 => bail!("plaintext TLS alert during handshake: {:02x?}", payload),
                0x17 => {
                    let inner_type = decrypt_tls13_record(
                        &server_hs_cipher,
                        &server_hs_iv,
                        &mut server_hs_seq,
                        &hdr,
                        &mut payload,
                    )?;
                    match inner_type {
                        0x15 => bail!("encrypted TLS alert during handshake: {:02x?}", payload),
                        0x16 => {
                            if payload.is_empty() {
                                bail!("empty encrypted TLS 1.3 handshake record");
                            }
                            hs_records += 1;
                            if hs_records > MAX_HANDSHAKE_RECORDS {
                                bail!(
                                    "too many TLS handshake records (max {MAX_HANDSHAKE_RECORDS})"
                                );
                            }
                            if enc_hs_buf.len().saturating_add(payload.len()) > MAX_HANDSHAKE_BUF {
                                bail!("encrypted TLS handshake flight exceeds size limit");
                            }
                            enc_hs_buf.extend_from_slice(&payload);
                        }
                        other => bail!("unexpected inner TLS record {other:#04x} during handshake"),
                    }
                }
                other => {
                    bail!("unexpected TLS record type {other:#04x} during encrypted handshake")
                }
            }

            while enc_hs_buf.len() >= 4 {
                let mtype = enc_hs_buf[0];
                let mlen = ((enc_hs_buf[1] as usize) << 16)
                    | ((enc_hs_buf[2] as usize) << 8)
                    | (enc_hs_buf[3] as usize);
                if mlen > MAX_HANDSHAKE_BUF {
                    bail!("encrypted handshake message length {mlen} exceeds limit");
                }
                if enc_hs_buf.len() < 4 + mlen {
                    break;
                }
                let msg: Vec<u8> = enc_hs_buf.drain(..4 + mlen).collect();
                let body = &msg[4..];

                match (enc_phase, mtype) {
                    (EncHsPhase::WaitEe, 0x08) => {
                        // EncryptedExtensions
                        transcript.update(&msg);
                        enc_phase = EncHsPhase::WaitCert;
                    }
                    (EncHsPhase::WaitCert, 0x0b) => {
                        // Certificate
                        let pubkey =
                            verify_reality_certificate(body, &ch.authkey).map_err(|e| {
                                anyhow::Error::new(RealityCertAuthFailed(format!("{e:#}")))
                            })?;
                        ed_pub = Some(pubkey);
                        transcript.update(&msg);
                        enc_phase = EncHsPhase::WaitCertVerify;
                    }
                    (EncHsPhase::WaitCertVerify, 0x0f) => {
                        // CertificateVerify
                        let pk = ed_pub.as_ref().ok_or_else(|| {
                            anyhow::anyhow!("CertificateVerify before Certificate")
                        })?;
                        let th = transcript.hash(suite);
                        verify_cert_verify_ed25519(body, pk, &th)?;
                        transcript.update(&msg);
                        enc_phase = EncHsPhase::WaitFinished;
                    }
                    (EncHsPhase::WaitFinished, 0x14) => {
                        // Server Finished
                        if !enc_hs_buf.is_empty() {
                            bail!("trailing bytes after Server Finished in handshake record");
                        }
                        let th = transcript.hash(suite);
                        let fin_key = Zeroizing::new(hkdf_expand_label(
                            suite,
                            &server_hs_secret,
                            b"finished",
                            &[],
                            suite.hash_len(),
                        )?);
                        let expected = tls_hmac(suite, &fin_key, &th)?;
                        if body.len() != expected.len() || !bool::from(body.ct_eq(&expected)) {
                            bail!("TLS 1.3 Server Finished MAC mismatch");
                        }
                        transcript.update(&msg);
                        enc_phase = EncHsPhase::Done;
                        break;
                    }
                    (_, other) => {
                        bail!("unexpected REALITY handshake message {other:#04x}");
                    }
                }
            }
        }

        // Derive application traffic keys
        let sf_hash = transcript.hash(suite);
        let derived_hs = Zeroizing::new(derive_secret(
            suite,
            &handshake_secret,
            b"derived",
            &empty_hash(suite),
        )?);
        let master_secret = Zeroizing::new(hkdf_extract(suite, &derived_hs, &zeros));
        let client_app_secret = Zeroizing::new(derive_secret(
            suite,
            &master_secret,
            b"c ap traffic",
            &sf_hash,
        )?);
        let server_app_secret = Zeroizing::new(derive_secret(
            suite,
            &master_secret,
            b"s ap traffic",
            &sf_hash,
        )?);

        let (write_cipher, write_iv) = derive_traffic_keys(suite, &client_app_secret)?;
        let (read_cipher, read_iv) = derive_traffic_keys(suite, &server_app_secret)?;

        // Send middlebox ChangeCipherSpec + encrypted Client Finished in one write
        let c_fin_key = Zeroizing::new(hkdf_expand_label(
            suite,
            &client_hs_secret,
            b"finished",
            &[],
            suite.hash_len(),
        )?);
        let c_verify = tls_hmac(suite, &c_fin_key, &sf_hash)?;
        let mut c_fin_msg = Vec::with_capacity(4 + c_verify.len());
        c_fin_msg.push(0x14);
        c_fin_msg.push(0);
        c_fin_msg.push(0);
        c_fin_msg.push(c_verify.len() as u8);
        c_fin_msg.extend_from_slice(&c_verify);

        let mut flight = Vec::with_capacity(6 + 5 + c_fin_msg.len() + 1 + AEAD_TAG_LEN);
        flight.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
        encrypt_tls13_record_into(
            &client_hs_cipher,
            &client_hs_iv,
            &mut client_hs_seq,
            0x16,
            &c_fin_msg,
            &mut flight,
        )?;
        stream
            .write_all(&flight)
            .await
            .context("write Client Finished")?;
        stream.flush().await?;

        Ok(Self::from_traffic_keys(
            stream,
            suite,
            (read_cipher, read_iv, server_app_secret),
            (write_cipher, write_iv, client_app_secret),
            MAX_TLS_PLAINTEXT,
        ))
    }
}

impl<S> Tls13Stream<S> {
    pub(crate) fn from_traffic_keys(
        io: S,
        suite: Tls13Suite,
        read: (
            AeadCipher,
            Zeroizing<[u8; AEAD_NONCE_LEN]>,
            Zeroizing<Vec<u8>>,
        ),
        write: (
            AeadCipher,
            Zeroizing<[u8; AEAD_NONCE_LEN]>,
            Zeroizing<Vec<u8>>,
        ),
        max_write_plaintext: usize,
    ) -> Self {
        Self {
            io,
            suite,
            read_cipher: read.0,
            read_iv: read.1,
            read_seq: 0,
            server_app_secret: read.2,
            write_cipher: write.0,
            write_iv: write.1,
            write_seq: 0,
            client_app_secret: write.2,
            raw_in: Vec::new(),
            raw_in_pos: 0,
            plain_in: Vec::new(),
            plain_in_pos: 0,
            post_hs_buf: Vec::new(),
            consecutive_post_hs_msgs: 0,
            consecutive_post_hs_records: 0,
            consecutive_empty_records: 0,
            pending_key_updates: 0,
            rx_key_update_requested: false,
            read_eof: false,
            read_fatal: false,
            read_direct: false,
            batch_read: true,
            pending_err: None,
            max_write_plaintext: max_write_plaintext.clamp(1, MAX_TLS_PLAINTEXT),
            enc_out: Vec::new(),
            enc_out_pos: 0,
            write_direct: false,
            write_shutdown: false,
            pending_key_update_flush: false,
            parked_writer: None,
            parked_key_update_reader: None,
        }
    }
    /// Enables or disables multi-record coalescing within a single `poll_read`.
    /// Must be disabled while `xtls-rprx-vision` is scanning for `VISION_CMD_DIRECT`
    /// so a coalesced raw inner TLS record is not decrypted with the outer cipher.
    pub fn set_batch_read(&mut self, enabled: bool) {
        self.batch_read = enabled;
    }

    /// Switches read path to raw underlying TCP pass-through (used by `xtls-rprx-vision` DIRECT).
    pub fn enable_read_direct(&mut self) {
        self.read_direct = true;
        if self.plain_in_pos >= self.plain_in.len() {
            self.plain_in = Vec::new();
            self.plain_in_pos = 0;
        }
        if self.raw_in_pos >= self.raw_in.len() {
            self.raw_in = Vec::new();
            self.raw_in_pos = 0;
        }
        if self.post_hs_buf.is_empty() {
            self.post_hs_buf = Vec::new();
        }
    }

    /// Switches write path to raw underlying TCP pass-through (used by `xtls-rprx-vision` DIRECT).
    /// Must only be called after flushing the final TLS-encrypted Vision command record!
    pub fn enable_write_direct(&mut self) {
        self.write_direct = true;
        self.pending_key_updates = 0;
        self.pending_key_update_flush = false;
        self.parked_writer = None;
        self.parked_key_update_reader = None;
        if self.enc_out_pos >= self.enc_out.len() {
            self.enc_out = Vec::new();
            self.enc_out_pos = 0;
        }
    }

    pub(crate) fn clear_parked_writer(&mut self) {
        self.parked_writer = None;
    }

    pub fn is_read_direct(&self) -> bool {
        self.read_direct
    }

    pub fn is_write_direct(&self) -> bool {
        self.write_direct
    }

    pub fn inner_ref(&self) -> &S {
        &self.io
    }

    /// Returns `true` when both directions are in raw direct pass-through mode with zero
    /// buffered ciphertext/plaintext/error state, allowing Linux `splice(2)` handoff on `io`.
    pub fn can_splice_direct(&self) -> bool {
        self.read_direct
            && self.write_direct
            && !self.read_eof
            && !self.read_fatal
            && !self.write_shutdown
            && self.pending_err.is_none()
            && self.plain_in_pos >= self.plain_in.len()
            && self.raw_in_pos >= self.raw_in.len()
            && self.enc_out_pos >= self.enc_out.len()
            && self.post_hs_buf.is_empty()
    }

    #[cfg(test)]
    pub(crate) fn from_raw_for_test(io: S, key: [u8; 16], iv: [u8; 12]) -> Self {
        Self {
            io,
            suite: Tls13Suite::Aes128GcmSha256,
            read_cipher: AeadCipher::new_aes128_gcm(&key),
            read_iv: Zeroizing::new(iv),
            read_seq: 0,
            server_app_secret: Zeroizing::new(vec![0x11u8; 32]),
            write_cipher: AeadCipher::new_aes128_gcm(&key),
            write_iv: Zeroizing::new(iv),
            write_seq: 0,
            client_app_secret: Zeroizing::new(vec![0x22u8; 32]),
            raw_in: Vec::with_capacity(32 * 1024),
            raw_in_pos: 0,
            plain_in: Vec::with_capacity(32 * 1024),
            plain_in_pos: 0,
            post_hs_buf: Vec::new(),
            consecutive_post_hs_msgs: 0,
            consecutive_post_hs_records: 0,
            consecutive_empty_records: 0,
            pending_key_updates: 0,
            rx_key_update_requested: false,
            read_eof: false,
            read_fatal: false,
            read_direct: false,
            batch_read: true,
            pending_err: None,
            max_write_plaintext: MAX_TLS_PLAINTEXT,
            enc_out: Vec::with_capacity(32 * 1024),
            enc_out_pos: 0,
            write_direct: false,
            write_shutdown: false,
            pending_key_update_flush: false,
            parked_writer: None,
            parked_key_update_reader: None,
        }
    }

    fn compact_raw_in(&mut self) {
        if self.raw_in_pos > 0 {
            if self.raw_in_pos >= self.raw_in.len() {
                self.raw_in.clear();
            } else {
                self.raw_in.drain(..self.raw_in_pos);
            }
            self.raw_in_pos = 0;
        }
    }

    fn reset_raw_in_if_empty(&mut self) {
        #[cfg(target_pointer_width = "32")]
        const RAW_TARGET_CAP: usize = MAX_TLS_RECORD_LEN + 5;
        #[cfg(not(target_pointer_width = "32"))]
        const RAW_TARGET_CAP: usize = MAX_TLS_RECORD_LEN + 5 + 16_384;
        #[cfg(target_pointer_width = "32")]
        const MAX_RAW_RETAIN_CAP: usize = 20 * 1024;
        #[cfg(not(target_pointer_width = "32"))]
        const MAX_RAW_RETAIN_CAP: usize = 36 * 1024;
        self.raw_in.clear();
        self.raw_in_pos = 0;
        if self.raw_in.capacity() > MAX_RAW_RETAIN_CAP {
            self.raw_in.shrink_to(RAW_TARGET_CAP);
        }
    }

    fn release_read_buffers(&mut self) {
        self.raw_in = Vec::new();
        self.raw_in_pos = 0;
        self.post_hs_buf = Vec::new();
        if self.plain_in_pos >= self.plain_in.len() {
            self.plain_in = Vec::new();
            self.plain_in_pos = 0;
        }
    }

    fn enqueue_client_key_update(&mut self, request_peer_update: bool) -> io::Result<()> {
        let ku = [0x18, 0x00, 0x00, 0x01, u8::from(request_peer_update)];
        encrypt_tls13_record_into(
            &self.write_cipher,
            &self.write_iv,
            &mut self.write_seq,
            0x16,
            &ku,
            &mut self.enc_out,
        )
        .map_err(|e| io::Error::other(e.to_string()))?;

        let next_c = Zeroizing::new(
            hkdf_expand_label(
                self.suite,
                &self.client_app_secret,
                b"traffic upd",
                &[],
                self.suite.hash_len(),
            )
            .map_err(|e| io::Error::other(e.to_string()))?,
        );
        let (new_wcip, new_wiv) = derive_traffic_keys(self.suite, &next_c)
            .map_err(|e| io::Error::other(e.to_string()))?;
        self.write_cipher = new_wcip;
        self.write_iv = new_wiv;
        self.write_seq = 0;
        self.client_app_secret = next_c;
        Ok(())
    }

    fn handle_post_handshake_msg(&mut self, data: &[u8]) -> io::Result<()> {
        if self.post_hs_buf.len().saturating_add(data.len()) > MAX_POST_HS_BUF {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "post-handshake TLS buffer overflow",
            ));
        }
        self.post_hs_buf.extend_from_slice(data);
        let mut pos = 0usize;
        let mut loop_err: Option<io::Error> = None;
        while self.post_hs_buf.len() - pos >= 4 {
            let hs_type = self.post_hs_buf[pos];
            let hs_len = ((self.post_hs_buf[pos + 1] as usize) << 16)
                | ((self.post_hs_buf[pos + 2] as usize) << 8)
                | (self.post_hs_buf[pos + 3] as usize);
            if 4 + hs_len > MAX_POST_HS_BUF {
                loop_err = Some(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "post-handshake TLS message exceeds limit",
                ));
                break;
            }
            if self.post_hs_buf.len() - pos < 4 + hs_len {
                break;
            }
            let body_start = pos + 4;
            let msg_end = body_start + hs_len;
            pos = msg_end;
            if self.consecutive_post_hs_msgs >= MAX_CONSECUTIVE_POST_HS_MSGS {
                loop_err = Some(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "excessive consecutive post-handshake TLS messages without application data",
                ));
                break;
            }
            self.consecutive_post_hs_msgs += 1;
            match hs_type {
                0x04 => {
                    // NewSessionTicket — safely ignored
                }
                0x18 => {
                    // RFC 8446 §4.6.3: KeyUpdate body must be exactly 1 byte in {0, 1}.
                    let ku_req = if hs_len == 1 {
                        self.post_hs_buf[body_start]
                    } else {
                        u8::MAX
                    };
                    if ku_req > 1 {
                        loop_err = Some(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid TLS 1.3 KeyUpdate payload",
                        ));
                        break;
                    }
                    // RFC 8446 §5.1: KeyUpdate MUST NOT share a record with trailing handshake bytes.
                    if pos < self.post_hs_buf.len() {
                        loop_err = Some(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "trailing handshake bytes after TLS 1.3 KeyUpdate in same record",
                        ));
                        break;
                    }
                    let next_s = match hkdf_expand_label(
                        self.suite,
                        &self.server_app_secret,
                        b"traffic upd",
                        &[],
                        self.suite.hash_len(),
                    ) {
                        Ok(v) => Zeroizing::new(v),
                        Err(e) => {
                            loop_err = Some(io::Error::other(e.to_string()));
                            break;
                        }
                    };
                    let (new_cip, new_iv) = match derive_traffic_keys(self.suite, &next_s) {
                        Ok(v) => v,
                        Err(e) => {
                            loop_err = Some(io::Error::other(e.to_string()));
                            break;
                        }
                    };
                    self.read_cipher = new_cip;
                    self.read_iv = new_iv;
                    self.read_seq = 0;
                    self.rx_key_update_requested = false;
                    self.server_app_secret = next_s;

                    if ku_req == 1 && !self.write_direct && !self.write_shutdown {
                        if self.pending_key_updates >= MAX_PENDING_KEY_UPDATES
                            || self.enc_out.len().saturating_sub(self.enc_out_pos)
                                >= MAX_TLS_PLAINTEXT * 2
                        {
                            loop_err = Some(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "excessive unacknowledged peer KeyUpdate requests",
                            ));
                            break;
                        }
                        self.pending_key_updates += 1;
                        if let Err(e) = self.enqueue_client_key_update(false) {
                            loop_err = Some(e);
                            break;
                        }
                    }
                }
                other => {
                    loop_err = Some(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected post-handshake TLS message type {other:#04x}"),
                    ));
                    break;
                }
            }
        }
        if pos >= self.post_hs_buf.len() {
            self.post_hs_buf.clear();
        } else if pos > 0 {
            self.post_hs_buf.drain(..pos);
        }
        if self.post_hs_buf.is_empty() && self.post_hs_buf.capacity() > 0 {
            self.post_hs_buf = Vec::new();
        }
        if let Some(err) = loop_err {
            return Err(err);
        }
        Ok(())
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Tls13Stream<S> {
    /// RFC 8446 §5.5: request peer key rotation once per AES-GCM RX epoch when `read_seq`
    /// reaches `AES_GCM_KEY_UPDATE_SEQ`, flushing proactively so downlink-only streams don't stall.
    fn maybe_request_rx_key_update(&mut self, cx: &mut TaskContext<'_>) -> io::Result<()> {
        if matches!(
            self.suite,
            Tls13Suite::Aes128GcmSha256 | Tls13Suite::Aes256GcmSha384
        ) && self.read_seq >= AES_GCM_KEY_UPDATE_SEQ
            && !self.rx_key_update_requested
            && !self.write_direct
            && !self.write_shutdown
        {
            self.enqueue_client_key_update(true)?;
            self.rx_key_update_requested = true;
            self.pending_key_updates = self.pending_key_updates.saturating_add(1);
            self.try_flush_pending_key_update(cx);
        }
        Ok(())
    }

    fn try_flush_pending_key_update(&mut self, cx: &mut TaskContext<'_>) {
        if self.write_direct
            || self.write_shutdown
            || (self.pending_key_updates == 0 && !self.pending_key_update_flush)
        {
            return;
        }
        let dual_waker = self
            .parked_writer
            .as_ref()
            .filter(|w| !w.will_wake(cx.waker()))
            .map(|w| combine_wakers(cx.waker(), w));
        let mut local_cx = TaskContext::from_waker(dual_waker.as_ref().unwrap_or(cx.waker()));
        let io_cx = &mut local_cx;
        let mut made_progress = false;
        let mut hit_pending = false;
        const MAX_EINTR_RETRIES: u8 = 4;
        let mut eintr_retries = 0u8;

        while self.enc_out_pos < self.enc_out.len() {
            match Pin::new(&mut self.io).poll_write(io_cx, &self.enc_out[self.enc_out_pos..]) {
                Poll::Ready(Ok(n)) if n > 0 => {
                    self.enc_out_pos += n;
                    made_progress = true;
                    eintr_retries = 0;
                }
                Poll::Pending => {
                    hit_pending = true;
                    break;
                }
                Poll::Ready(Err(e))
                    if e.kind() == io::ErrorKind::Interrupted
                        && eintr_retries < MAX_EINTR_RETRIES =>
                {
                    eintr_retries += 1;
                    continue;
                }
                _ => {
                    self.parked_key_update_reader = None;
                    if let Some(w) = self.parked_writer.take() {
                        w.wake();
                    }
                    return;
                }
            }
        }
        if self.enc_out_pos >= self.enc_out.len() {
            if !self.enc_out.is_empty() {
                self.enc_out.clear();
                self.enc_out_pos = 0;
            }
            if self.pending_key_updates > 0 {
                self.pending_key_update_flush = true;
            }
        }
        eintr_retries = 0;
        while !hit_pending && self.pending_key_update_flush {
            match Pin::new(&mut self.io).poll_flush(io_cx) {
                Poll::Ready(Ok(())) => {
                    self.pending_key_update_flush = false;
                    self.pending_key_updates = 0;
                    made_progress = true;
                }
                Poll::Pending => {
                    hit_pending = true;
                }
                Poll::Ready(Err(e))
                    if e.kind() == io::ErrorKind::Interrupted
                        && eintr_retries < MAX_EINTR_RETRIES =>
                {
                    eintr_retries += 1;
                }
                Poll::Ready(Err(_)) => {
                    self.parked_key_update_reader = None;
                    if let Some(w) = self.parked_writer.take() {
                        w.wake();
                    }
                    return;
                }
            }
        }
        if hit_pending {
            self.parked_key_update_reader = Some(cx.waker().clone());
        } else {
            self.parked_key_update_reader = None;
            if made_progress && let Some(w) = self.parked_writer.take() {
                w.wake();
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Tls13Stream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        this.try_flush_pending_key_update(cx);

        // 1. Drain any already-decrypted plaintext first
        if this.plain_in_pos < this.plain_in.len() {
            let avail = &this.plain_in[this.plain_in_pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            this.plain_in_pos += n;
            if this.plain_in_pos == this.plain_in.len() {
                this.plain_in = Vec::new();
                this.plain_in_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }

        // 1b. Surface any deferred error captured after partial batch plaintext delivery.
        if let Some(err) = this.pending_err.take() {
            return Poll::Ready(Err(err));
        }
        if this.read_fatal {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TLS stream read closed after fatal error",
            )));
        }

        // 2. If switched to XTLS-Vision direct mode, drain buffered raw bytes then read TcpStream directly
        if this.read_direct {
            if this.raw_in_pos < this.raw_in.len() {
                let avail = &this.raw_in[this.raw_in_pos..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                this.raw_in_pos += n;
                if this.raw_in_pos == this.raw_in.len() {
                    this.raw_in = Vec::new();
                    this.raw_in_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            return Pin::new(&mut this.io).poll_read(cx, buf);
        }

        if this.read_eof || buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        let start_filled = buf.filled().len();
        macro_rules! fail_or_defer {
            ($err:expr) => {{
                let err = $err;
                this.read_fatal = true;
                this.release_read_buffers();
                if buf.filled().len() > start_filled {
                    this.pending_err = Some(err);
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(err));
            }};
        }

        loop {
            // Check if raw_in contains a complete TLS record
            let avail_len = this.raw_in.len() - this.raw_in_pos;
            if avail_len >= 5 {
                let slice = &this.raw_in[this.raw_in_pos..];
                let rtype = slice[0];
                let rlen = u16::from_be_bytes([slice[3], slice[4]]) as usize;
                if rlen > MAX_TLS_RECORD_LEN {
                    fail_or_defer!(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("TLS record too large: {rlen}"),
                    ));
                }
                if avail_len >= 5 + rlen {
                    let rec_start = this.raw_in_pos;
                    let mut hdr = [0u8; 5];
                    hdr.copy_from_slice(&this.raw_in[rec_start..rec_start + 5]);
                    this.raw_in_pos += 5 + rlen;
                    let reset_raw = this.raw_in_pos == this.raw_in.len();

                    match rtype {
                        0x14 => {
                            // RFC 8446 §5: unencrypted ChangeCipherSpec records after handshake are invalid.
                            fail_or_defer!(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "unexpected ChangeCipherSpec record after handshake",
                            ));
                        }
                        0x15 => {
                            // RFC 8446 §5: unencrypted outer alerts after handshake are invalid.
                            fail_or_defer!(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "unexpected plaintext TLS alert after handshake",
                            ));
                        }
                        0x17 => {
                            if matches!(
                                this.suite,
                                Tls13Suite::Aes128GcmSha256 | Tls13Suite::Aes256GcmSha384
                            ) && this.read_seq >= AES_GCM_RX_HARD_LIMIT
                            {
                                fail_or_defer!(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "TLS 1.3 AES-GCM receive record confidentiality limit exceeded without peer KeyUpdate",
                                ));
                            }
                            let payload_slice =
                                &mut this.raw_in[rec_start + 5..rec_start + 5 + rlen];
                            let (inner_type, plain) = match decrypt_tls13_record_slice(
                                &this.read_cipher,
                                &this.read_iv,
                                &mut this.read_seq,
                                &hdr,
                                payload_slice,
                            ) {
                                Ok(v) => v,
                                Err(e) => {
                                    fail_or_defer!(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        e.to_string(),
                                    ));
                                }
                            };
                            match inner_type {
                                0x17 => {
                                    if !this.post_hs_buf.is_empty() {
                                        fail_or_defer!(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            "TLS application_data interleaved with fragmented post-handshake message",
                                        ));
                                    }
                                    if plain.is_empty() {
                                        const MAX_CONSECUTIVE_EMPTY_RECORDS: usize = 32;
                                        this.consecutive_empty_records += 1;
                                        if this.consecutive_empty_records
                                            > MAX_CONSECUTIVE_EMPTY_RECORDS
                                        {
                                            fail_or_defer!(io::Error::new(
                                                io::ErrorKind::InvalidData,
                                                "excessive consecutive empty TLS application_data records",
                                            ));
                                        }
                                        if reset_raw {
                                            this.reset_raw_in_if_empty();
                                        }
                                        continue;
                                    }
                                    this.consecutive_empty_records = 0;
                                    this.consecutive_post_hs_msgs = 0;
                                    this.consecutive_post_hs_records = 0;
                                    let n = plain.len().min(buf.remaining());
                                    buf.put_slice(&plain[..n]);
                                    if n < plain.len() {
                                        this.plain_in.extend_from_slice(&plain[n..]);
                                        this.plain_in_pos = 0;
                                    }
                                    if reset_raw {
                                        this.reset_raw_in_if_empty();
                                    }
                                    if let Err(e) = this.maybe_request_rx_key_update(cx) {
                                        fail_or_defer!(e);
                                    }
                                    // Batch-drain additional complete records already buffered in raw_in
                                    // without blocking on another socket read (when batching is allowed).
                                    if this.batch_read && buf.remaining() > 0 && !this.read_direct {
                                        let rem_avail = this.raw_in.len() - this.raw_in_pos;
                                        if rem_avail >= 5 {
                                            let next_len = u16::from_be_bytes([
                                                this.raw_in[this.raw_in_pos + 3],
                                                this.raw_in[this.raw_in_pos + 4],
                                            ])
                                                as usize;
                                            if rem_avail >= 5 + next_len {
                                                continue;
                                            }
                                        }
                                    }
                                    return Poll::Ready(Ok(()));
                                }
                                0x16 => {
                                    const MAX_CONSECUTIVE_POST_HS_RECORDS: usize = 128;
                                    if plain.is_empty() {
                                        fail_or_defer!(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            "empty post-handshake TLS record",
                                        ));
                                    }
                                    this.consecutive_post_hs_records += 1;
                                    if this.consecutive_post_hs_records
                                        > MAX_CONSECUTIVE_POST_HS_RECORDS
                                    {
                                        fail_or_defer!(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            "excessive consecutive post-handshake TLS records without application data",
                                        ));
                                    }
                                    let hs_copy = plain.to_vec();
                                    if reset_raw {
                                        this.reset_raw_in_if_empty();
                                    }
                                    if let Err(e) = this.handle_post_handshake_msg(&hs_copy) {
                                        fail_or_defer!(e);
                                    }
                                    if let Err(e) = this.maybe_request_rx_key_update(cx) {
                                        fail_or_defer!(e);
                                    }
                                    // Best-effort flush of any KeyUpdate(0) reply queued by server
                                    // KeyUpdate(1) so download-only streams don't stall, without
                                    // stealing a parked writer's epoll waker.
                                    this.try_flush_pending_key_update(cx);
                                    continue;
                                }
                                0x15 => {
                                    if plain.len() != 2 {
                                        fail_or_defer!(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            format!("invalid TLS alert length {}", plain.len()),
                                        ));
                                    }
                                    if plain[1] == 0 {
                                        if !this.post_hs_buf.is_empty() {
                                            fail_or_defer!(io::Error::new(
                                                io::ErrorKind::UnexpectedEof,
                                                "TLS close_notify with truncated post-handshake message",
                                            ));
                                        }
                                        this.read_eof = true;
                                        this.release_read_buffers();
                                        return Poll::Ready(Ok(()));
                                    }
                                    fail_or_defer!(io::Error::new(
                                        io::ErrorKind::ConnectionAborted,
                                        format!("TLS alert: {:02x?}", plain),
                                    ));
                                }
                                other => {
                                    fail_or_defer!(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        format!("unexpected TLS inner content type {other:#04x}"),
                                    ));
                                }
                            }
                        }
                        other => {
                            fail_or_defer!(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("unexpected TLS outer record type {other:#04x}"),
                            ));
                        }
                    }
                }
            }

            // If we already decrypted plaintext into `buf`, return immediately instead of waiting on I/O.
            if buf.filled().len() > start_filled {
                return Poll::Ready(Ok(()));
            }

            // Read directly into `raw_in` spare capacity without stack zeroing, extra memcpy, or
            // quadratic `reserve_exact` reallocations on fragmented records. All complete records at
            // `raw_in_pos` have already been drained above, so post-compaction `raw_in.len() < MAX_TLS_RECORD_LEN + 5`.
            #[cfg(target_pointer_width = "32")]
            const RAW_TARGET_CAP: usize = MAX_TLS_RECORD_LEN + 5;
            #[cfg(not(target_pointer_width = "32"))]
            const RAW_TARGET_CAP: usize = MAX_TLS_RECORD_LEN + 5 + 16_384;
            #[cfg(target_pointer_width = "32")]
            const RAW_COMPACT_SPARE_MIN: usize = 4096;
            #[cfg(not(target_pointer_width = "32"))]
            const RAW_COMPACT_SPARE_MIN: usize = 16_384;
            if this.raw_in_pos > 0
                && (this.raw_in_pos >= this.raw_in.len()
                    || this.raw_in_pos > 16_384
                    || this.raw_in.capacity() - this.raw_in.len() < RAW_COMPACT_SPARE_MIN)
            {
                this.compact_raw_in();
            }
            if this.raw_in.capacity() < RAW_TARGET_CAP {
                let need = RAW_TARGET_CAP.saturating_sub(this.raw_in.len());
                this.raw_in.reserve_exact(need);
            }
            let old_len = this.raw_in.len();
            let spare = this.raw_in.spare_capacity_mut();
            #[cfg(target_pointer_width = "32")]
            const MAX_RAW_READ_CAP: usize = 32_768;
            #[cfg(not(target_pointer_width = "32"))]
            const MAX_RAW_READ_CAP: usize = 65_536;
            let read_cap = spare.len().min(MAX_RAW_READ_CAP);
            let expected_ptr = spare.as_ptr() as *const u8;
            let mut rbuf = ReadBuf::uninit(&mut spare[..read_cap]);
            match Pin::new(&mut this.io).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    if !matches!(
                        e.kind(),
                        io::ErrorKind::Interrupted
                            | io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                    ) {
                        this.read_fatal = true;
                        this.release_read_buffers();
                    }
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    let n = filled.len();
                    if n == 0 {
                        this.read_eof = true;
                        let truncated =
                            this.raw_in_pos < this.raw_in.len() || !this.post_hs_buf.is_empty();
                        this.release_read_buffers();
                        if truncated {
                            this.read_fatal = true;
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated TLS 1.3 record at EOF",
                            )));
                        }
                        return Poll::Ready(Ok(()));
                    }
                    // Verify `poll_read` wrote into `spare[..read_cap]` rather than replacing `ReadBuf`.
                    if filled.as_ptr() == expected_ptr && n <= read_cap {
                        // SAFETY: `poll_read` initialized `n` bytes at `spare[..n]` via `ReadBuf::uninit`.
                        unsafe {
                            this.raw_in.set_len(old_len + n);
                        }
                    } else {
                        let copy = filled.to_vec();
                        this.raw_in.extend_from_slice(&copy);
                    }
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Tls13Stream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        this.parked_writer = None;
        let dual_waker = this
            .parked_key_update_reader
            .as_ref()
            .filter(|w| !w.will_wake(cx.waker()))
            .map(|w| combine_wakers(cx.waker(), w));
        let mut local_cx = TaskContext::from_waker(dual_waker.as_ref().unwrap_or(cx.waker()));
        let io_cx = &mut local_cx;

        // Flush any pending encrypted record bytes first
        while this.enc_out_pos < this.enc_out.len() {
            match Pin::new(&mut this.io).poll_write(io_cx, &this.enc_out[this.enc_out_pos..]) {
                Poll::Pending => {
                    this.parked_writer = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) => {
                    if let Some(w) = this.parked_key_update_reader.take() {
                        w.wake();
                    }
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(0)) => {
                    if let Some(w) = this.parked_key_update_reader.take() {
                        w.wake();
                    }
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "underlying TCP stream closed",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    this.enc_out_pos += n;
                }
            }
        }
        if this.write_direct {
            if !this.enc_out.is_empty() || this.enc_out.capacity() > 0 {
                this.enc_out = Vec::new();
            }
            this.enc_out_pos = 0;
            this.pending_key_updates = 0;
            this.pending_key_update_flush = false;
            this.parked_key_update_reader = None;
            return Pin::new(&mut this.io).poll_write(cx, buf);
        }
        this.enc_out.clear();
        this.enc_out_pos = 0;
        if this.pending_key_updates > 0 {
            this.pending_key_update_flush = true;
        }
        if this.pending_key_update_flush {
            match Pin::new(&mut this.io).poll_flush(io_cx) {
                Poll::Pending => {
                    this.parked_writer = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) => {
                    if let Some(w) = this.parked_key_update_reader.take() {
                        w.wake();
                    }
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(())) => {
                    this.pending_key_update_flush = false;
                    this.pending_key_updates = 0;
                    this.parked_key_update_reader = None;
                }
            }
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        // RFC 8446 §5.5: proactively rotate AES-GCM traffic key well before 2^24.5 records.
        if matches!(
            this.suite,
            Tls13Suite::Aes128GcmSha256 | Tls13Suite::Aes256GcmSha384
        ) && this.write_seq >= AES_GCM_KEY_UPDATE_SEQ
            && let Err(e) = this.enqueue_client_key_update(false)
        {
            return Poll::Ready(Err(e));
        }

        // Encrypt up to negotiated `max_write_plaintext` (RFC 8449 record_size_limit, <= 16 KiB)
        let chunk_len = buf.len().min(this.max_write_plaintext);
        if let Err(e) = encrypt_tls13_record_into(
            &this.write_cipher,
            &this.write_iv,
            &mut this.write_seq,
            0x17,
            &buf[..chunk_len],
            &mut this.enc_out,
        ) {
            return Poll::Ready(Err(io::Error::other(e.to_string())));
        }

        // Best-effort eager flush right away so latency stays minimal
        while this.enc_out_pos < this.enc_out.len() {
            match Pin::new(&mut this.io).poll_write(cx, &this.enc_out[this.enc_out_pos..]) {
                Poll::Pending => break,
                Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::Interrupted => break,
                Poll::Ready(Err(e)) => {
                    this.enc_out.clear();
                    this.enc_out_pos = 0;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(0)) => {
                    this.enc_out.clear();
                    this.enc_out_pos = 0;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "underlying TCP stream closed",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    this.enc_out_pos += n;
                }
            }
        }
        if this.enc_out_pos == this.enc_out.len() {
            this.enc_out.clear();
            this.enc_out_pos = 0;
        }
        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        this.parked_writer = None;
        let dual_waker = this
            .parked_key_update_reader
            .as_ref()
            .filter(|w| !w.will_wake(cx.waker()))
            .map(|w| combine_wakers(cx.waker(), w));
        let mut local_cx = TaskContext::from_waker(dual_waker.as_ref().unwrap_or(cx.waker()));
        let io_cx = &mut local_cx;
        while this.enc_out_pos < this.enc_out.len() {
            match Pin::new(&mut this.io).poll_write(io_cx, &this.enc_out[this.enc_out_pos..]) {
                Poll::Pending => {
                    this.parked_writer = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) => {
                    if let Some(w) = this.parked_key_update_reader.take() {
                        w.wake();
                    }
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(0)) => {
                    if let Some(w) = this.parked_key_update_reader.take() {
                        w.wake();
                    }
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "underlying TCP stream closed during flush",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    this.enc_out_pos += n;
                }
            }
        }
        this.enc_out = Vec::new();
        this.enc_out_pos = 0;
        if this.pending_key_updates > 0 {
            this.pending_key_update_flush = true;
        }
        match Pin::new(&mut this.io).poll_flush(io_cx) {
            Poll::Pending => {
                this.parked_writer = Some(cx.waker().clone());
                Poll::Pending
            }
            Poll::Ready(Ok(())) => {
                this.pending_key_update_flush = false;
                this.pending_key_updates = 0;
                this.parked_key_update_reader = None;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => {
                if let Some(w) = this.parked_key_update_reader.take() {
                    w.wake();
                }
                Poll::Ready(Err(e))
            }
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        let this = self.as_mut().get_mut();
        this.write_shutdown = true;
        match Pin::new(&mut this.io).poll_shutdown(cx) {
            Poll::Pending => {
                this.parked_writer = Some(cx.waker().clone());
                Poll::Pending
            }
            Poll::Ready(res) => {
                this.parked_writer = None;
                Poll::Ready(res)
            }
        }
    }
}

/// Selects the REALITY ClientHello cipher suite list.
///
/// Mirrors Chrome/BoringSSL (`EVP_has_aes_hardware()`), Go `crypto/tls`, and `tunvless`:
/// - When `prefer_chacha20 == true` (MIPS/MIPSEL and ARM64 CPUs without hardware AES-CE/PMULL):
///   places `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`) ahead of AES-GCM (`0x1301`, `0x1302`),
///   matching Chrome's exact suite set and causing Go `crypto/tls` / Xray >= 25.5.16 / sing-box /
///   `awgm-servers` to pick ChaCha20-Poly1305 (up to 6× faster on MIPS32 software crypto).
/// - When `prefer_chacha20 == false` (hardware AES-NI / ARMv8 AES-CE + PMULL):
///   places `TLS_AES_128_GCM_SHA256` (`0x1301`) first.
const fn reality_cipher_suites(prefer_chacha20: bool) -> &'static [u16] {
    if prefer_chacha20 {
        &[
            0x1303, 0x1301, 0x1302, 0xcca9, 0xcca8, 0xc02b, 0xc02f, 0xc02c, 0xc030,
        ]
    } else {
        &[
            0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8,
        ]
    }
}

#[cfg(test)]
pub(crate) fn encrypt_test_record(
    key: &[u8; 16],
    iv: &[u8; 12],
    seq: &mut u64,
    plaintext: &[u8],
    out: &mut Vec<u8>,
) {
    let cipher = AeadCipher::new_aes128_gcm(key);
    encrypt_tls13_record_into(&cipher, iv, seq, 0x17, plaintext, out).unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reality_client_hello_seals_and_verifies_authenticator() {
        let server_priv = StaticSecret::from([0x11u8; 32]);
        let server_pub = PublicKey::from(&server_priv);

        let cfg = RealityClientConfig {
            server_name: "www.microsoft.com".to_string(),
            public_key: server_pub.to_bytes(),
            short_id: vec![0xab, 0xcd, 0xef, 0x01],
            fingerprint: Fingerprint::Chrome,
            alpn: vec![],
        };
        let out = build_reality_client_hello(&cfg).unwrap();
        assert_eq!(out.record[0], 0x16);
        assert_eq!(out.record[1], 0x03);
        assert_eq!(out.record[2], 0x01);

        // Server side reproduces authkey & decrypts session_id
        let hs = &out.record[5..];
        assert_eq!(hs[0], 0x01); // ClientHello
        let client_random = &hs[6..38];
        let sid_encrypted = &hs[39..71];

        let mut aad = hs.to_vec();
        aad[39..71].fill(0);

        let client_pub = PublicKey::from(&out.ephemeral_secret);
        let shared = server_priv.diffie_hellman(&client_pub);
        let hk = Hkdf::<Sha256>::new(Some(&client_random[0..20]), shared.as_bytes());
        let mut authkey = [0u8; 32];
        hk.expand(b"REALITY", &mut authkey).unwrap();
        assert_eq!(authkey, *out.authkey);

        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&client_random[20..32]);
        let mut plain = sid_encrypted[0..16].to_vec();
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&sid_encrypted[16..32]);
        let aead = AeadCipher::new_aes256_gcm(&authkey);
        aead.open_in_place_detached(&nonce, &aad, &mut plain, &tag)
            .unwrap();
        assert_eq!(&plain[0..4], &[26, 9, 8, 0]);
        assert_eq!(&plain[8..12], &[0xab, 0xcd, 0xef, 0x01]);
    }

    #[test]
    fn reality_client_hello_includes_pq_mlkem768_and_decapsulates_server_share() {
        use ml_kem::kem::{Encapsulate, EncapsulationKey};

        let server_priv = StaticSecret::from([0x22u8; 32]);
        let server_pub = PublicKey::from(&server_priv);
        let cfg = RealityClientConfig {
            server_name: "example.com".to_string(),
            public_key: server_pub.to_bytes(),
            short_id: vec![0x01, 0x02, 0x03, 0x04],
            fingerprint: Fingerprint::Firefox,
            alpn: vec!["h2".to_string()],
        };
        let out = build_reality_client_hello(&cfg).unwrap();

        // Parse ClientHello key_share extension (0x0033) and verify both 0x11ec and 0x001d exist
        let hs = &out.record[5..];
        let sid_len = hs[38] as usize;
        let mut p = 39 + sid_len;
        let cs_len = u16::from_be_bytes([hs[p], hs[p + 1]]) as usize;
        p += 2 + cs_len;
        let comp_len = hs[p] as usize;
        p += 1 + comp_len;
        let exts_len = u16::from_be_bytes([hs[p], hs[p + 1]]) as usize;
        p += 2;
        let exts_end = p + exts_len;

        let mut pq_client_share: Option<Vec<u8>> = None;
        let mut x25519_client_share: Option<Vec<u8>> = None;
        while p + 4 <= exts_end {
            let et = u16::from_be_bytes([hs[p], hs[p + 1]]);
            let el = u16::from_be_bytes([hs[p + 2], hs[p + 3]]) as usize;
            let ed = &hs[p + 4..p + 4 + el];
            if et == 0x0033 {
                let mut kp = 2;
                while kp + 4 <= ed.len() {
                    let grp = u16::from_be_bytes([ed[kp], ed[kp + 1]]);
                    let kl = u16::from_be_bytes([ed[kp + 2], ed[kp + 3]]) as usize;
                    let kd = &ed[kp + 4..kp + 4 + kl];
                    if grp == GROUP_X25519_MLKEM768 {
                        pq_client_share = Some(kd.to_vec());
                    } else if grp == GROUP_X25519 {
                        x25519_client_share = Some(kd.to_vec());
                    }
                    kp += 4 + kl;
                }
            }
            p += 4 + el;
        }

        let pq_share = pq_client_share.expect("ClientHello must include 0x11ec X25519MLKEM768");
        assert_eq!(pq_share.len(), MLKEM768_EK_LEN + 32);
        let x_share = x25519_client_share.expect("ClientHello must include 0x001d X25519");
        assert_eq!(x_share.len(), 32);
        assert_eq!(
            x_share.as_slice(),
            PublicKey::from(&out.ephemeral_secret).as_bytes()
        );

        // Simulate server encapsulating ML-KEM-768 + X25519 and building a ServerHello
        let ek_enc = ml_kem::Encoded::<EncapsulationKey<MlKem768Params>>::try_from(
            &pq_share[..MLKEM768_EK_LEN],
        )
        .unwrap();
        let ek = EncapsulationKey::<MlKem768Params>::from_bytes(&ek_enc);
        let (ct, server_pq_ss) = ek.encapsulate(&mut OsRng).unwrap();
        let srv_x_priv = StaticSecret::from([0x77u8; 32]);
        let srv_x_pub = PublicKey::from(&srv_x_priv);
        let mut cli_pq_x = [0u8; 32];
        cli_pq_x.copy_from_slice(&pq_share[MLKEM768_EK_LEN..]);
        let server_x_ss = srv_x_priv.diffie_hellman(&PublicKey::from(cli_pq_x));

        let mut expected_ss = Vec::with_capacity(64);
        expected_ss.extend_from_slice(server_pq_ss.as_slice());
        expected_ss.extend_from_slice(server_x_ss.as_bytes());

        // Construct synthetic ServerHello selecting 0x11ec and verify parse_server_hello + decapsulate
        let mut sh = Vec::new();
        sh.extend_from_slice(&0x0303u16.to_be_bytes());
        sh.extend_from_slice(&[0x44u8; 32]); // random
        sh.push(32); // session_id len
        sh.extend_from_slice(&out.session_id);
        sh.extend_from_slice(&0x1301u16.to_be_bytes()); // AES-128-GCM-SHA256
        sh.push(0); // compression
        let mut exts = Vec::new();
        push_ext(&mut exts, 0x002b, &[0x03, 0x04]).unwrap();
        let mut ks = Vec::with_capacity(4 + MLKEM768_CT_LEN + 32);
        ks.extend_from_slice(&GROUP_X25519_MLKEM768.to_be_bytes());
        ks.extend_from_slice(&((MLKEM768_CT_LEN + 32) as u16).to_be_bytes());
        ks.extend_from_slice(ct.as_slice());
        ks.extend_from_slice(srv_x_pub.as_bytes());
        push_ext(&mut exts, 0x0033, &ks).unwrap();
        sh.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        sh.extend_from_slice(&exts);

        let parsed = parse_server_hello(&sh, &out.session_id, out.offered_suites).unwrap();
        assert_eq!(parsed.suite, Tls13Suite::Aes128GcmSha256);
        let client_ss = compute_reality_shared_secret(&out, &parsed.key_share).unwrap();
        assert_eq!(client_ss, expected_ss);
    }

    #[test]
    fn reality_rejects_oversized_client_hello_and_malformed_server_hello() {
        let server_pub = PublicKey::from(&StaticSecret::from([0x33u8; 32]));

        // Oversized SNI (> 255 bytes)
        let bad_sni = RealityClientConfig {
            server_name: "a".repeat(256),
            public_key: server_pub.to_bytes(),
            short_id: vec![],
            fingerprint: Fingerprint::Chrome,
            alpn: vec![],
        };
        assert!(build_reality_client_hello(&bad_sni).is_err());

        // Oversized ALPN pushing ClientHello past MAX_TLS_PLAINTEXT (16,384 bytes)
        let huge_alpn = RealityClientConfig {
            server_name: "example.com".to_string(),
            public_key: server_pub.to_bytes(),
            short_id: vec![],
            fingerprint: Fingerprint::Chrome,
            alpn: vec!["x".repeat(200); 80],
        };
        assert!(build_reality_client_hello(&huge_alpn).is_err());

        let expected_sid = [0x66u8; 32];
        let make_sh = |exts: &[u8], trailing: &[u8]| {
            let mut sh = Vec::new();
            sh.extend_from_slice(&0x0303u16.to_be_bytes());
            sh.extend_from_slice(&[0x55u8; 32]);
            sh.push(32);
            sh.extend_from_slice(&expected_sid);
            sh.extend_from_slice(&0x1301u16.to_be_bytes());
            sh.push(0);
            sh.extend_from_slice(&(exts.len() as u16).to_be_bytes());
            sh.extend_from_slice(exts);
            sh.extend_from_slice(trailing);
            sh
        };

        let mut x25519_ks = Vec::new();
        x25519_ks.extend_from_slice(&GROUP_X25519.to_be_bytes());
        x25519_ks.extend_from_slice(&32u16.to_be_bytes());
        x25519_ks.extend_from_slice(&[0x7au8; 32]);

        // Duplicate 0x0033 key_share must be rejected
        let mut dup_ks = Vec::new();
        push_ext(&mut dup_ks, 0x002b, &[0x03, 0x04]).unwrap();
        push_ext(&mut dup_ks, 0x0033, &x25519_ks).unwrap();
        push_ext(&mut dup_ks, 0x0033, &x25519_ks).unwrap();
        let all_suites = reality_cipher_suites(false);
        assert!(parse_server_hello(&make_sh(&dup_ks, &[]), &expected_sid, all_suites).is_err());

        // Duplicate 0x002b supported_versions must be rejected
        let mut dup_sv = Vec::new();
        push_ext(&mut dup_sv, 0x002b, &[0x03, 0x04]).unwrap();
        push_ext(&mut dup_sv, 0x002b, &[0x03, 0x04]).unwrap();
        push_ext(&mut dup_sv, 0x0033, &x25519_ks).unwrap();
        assert!(parse_server_hello(&make_sh(&dup_sv, &[]), &expected_sid, all_suites).is_err());

        // Truncated 0x0033 followed by valid 0x0033 must be rejected
        let mut bad_ks = Vec::new();
        push_ext(&mut bad_ks, 0x002b, &[0x03, 0x04]).unwrap();
        push_ext(&mut bad_ks, 0x0033, &[0x00, 0x1d]).unwrap();
        push_ext(&mut bad_ks, 0x0033, &x25519_ks).unwrap();
        assert!(parse_server_hello(&make_sh(&bad_ks, &[]), &expected_sid, all_suites).is_err());

        // Valid extensions + trailing garbage outside extensions must be rejected
        let mut valid_exts = Vec::new();
        push_ext(&mut valid_exts, 0x002b, &[0x03, 0x04]).unwrap();
        push_ext(&mut valid_exts, 0x0033, &x25519_ks).unwrap();
        assert!(parse_server_hello(&make_sh(&valid_exts, &[]), &expected_sid, all_suites).is_ok());
        assert!(
            parse_server_hello(&make_sh(&valid_exts, &[0x00]), &expected_sid, all_suites).is_err()
        );
        // Wrong session_id echo must be rejected
        assert!(parse_server_hello(&make_sh(&valid_exts, &[]), &[0x99u8; 32], all_suites).is_err());
        // Unexpected extension in TLS 1.3 ServerHello must be rejected
        let mut extra_ext = valid_exts.clone();
        push_ext(&mut extra_ext, 0x0017, &[]).unwrap();
        assert!(parse_server_hello(&make_sh(&extra_ext, &[]), &expected_sid, all_suites).is_err());

        // Trailing 2 bytes inside extensions block must be rejected
        let mut trailing_inner = valid_exts.clone();
        trailing_inner.extend_from_slice(&[0xaa, 0xbb]);
        assert!(
            parse_server_hello(&make_sh(&trailing_inner, &[]), &expected_sid, all_suites).is_err()
        );
    }

    fn make_test_tls13_stream<S>(io: S, key: [u8; 16], iv: [u8; 12]) -> Tls13Stream<S> {
        Tls13Stream {
            io,
            suite: Tls13Suite::Aes128GcmSha256,
            read_cipher: AeadCipher::new_aes128_gcm(&key),
            read_iv: Zeroizing::new(iv),
            read_seq: 0,
            server_app_secret: Zeroizing::new(vec![0x11u8; 32]),
            write_cipher: AeadCipher::new_aes128_gcm(&key),
            write_iv: Zeroizing::new(iv),
            write_seq: 0,
            client_app_secret: Zeroizing::new(vec![0x22u8; 32]),
            raw_in: Vec::with_capacity(32 * 1024),
            raw_in_pos: 0,
            plain_in: Vec::with_capacity(32 * 1024),
            plain_in_pos: 0,
            post_hs_buf: Vec::new(),
            consecutive_post_hs_msgs: 0,
            consecutive_post_hs_records: 0,
            consecutive_empty_records: 0,
            pending_key_updates: 0,
            rx_key_update_requested: false,
            read_eof: false,
            read_fatal: false,
            read_direct: false,
            batch_read: true,
            pending_err: None,
            max_write_plaintext: MAX_TLS_PLAINTEXT,
            enc_out: Vec::with_capacity(32 * 1024),
            enc_out_pos: 0,
            write_direct: false,
            write_shutdown: false,
            pending_key_update_flush: false,
            parked_writer: None,
            parked_key_update_reader: None,
        }
    }

    #[tokio::test]
    async fn tls13_batch_read_preserves_plaintext_and_defers_subsequent_error() {
        let key = [0x42u8; 16];
        let iv = [0x24u8; 12];
        let cipher = AeadCipher::new_aes128_gcm(&key);
        let mut seq = 0u64;

        // Coalesce one valid TLS 1.3 app-data record + one fatal TLS alert record in one write.
        let mut wire = Vec::new();
        encrypt_tls13_record_into(&cipher, &iv, &mut seq, 0x17, b"valid-first", &mut wire).unwrap();
        encrypt_tls13_record_into(&cipher, &iv, &mut seq, 0x15, &[2, 40], &mut wire).unwrap();

        let (mut srv, cli) = tokio::io::duplex(4096);
        srv.write_all(&wire).await.unwrap();
        drop(srv);

        let mut tls = make_test_tls13_stream(cli, key, iv);
        let mut buf = [0u8; 64];
        let n = tls.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"valid-first");

        let err = tls.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
    }

    #[tokio::test]
    async fn vision_coalesced_direct_record_does_not_decrypt_inner_tls() {
        let key = [0x33u8; 16];
        let iv = [0x11u8; 12];
        let uuid = [0xaa; 16];
        let cipher = AeadCipher::new_aes128_gcm(&key);
        let mut seq = 0u64;

        // First outer REALITY record: VLESS response [0, 0] + Vision frame with CMD_DIRECT (2)
        // carrying a tiny inner TLS app-data snippet, followed IMMEDIATELY in the same TCP read
        // by a raw unencrypted-by-outer-cipher inner TLS record (0x17 0x03 0x03 ...).
        let mut vless_vision = vec![0u8, 0u8];
        vless_vision.extend_from_slice(&uuid);
        vless_vision.push(2); // VISION_CMD_DIRECT
        vless_vision.extend_from_slice(&(5u16).to_be_bytes());
        vless_vision.extend_from_slice(&(0u16).to_be_bytes());
        vless_vision.extend_from_slice(b"inner");

        let raw_inner_tls_record = [
            0x17u8, 0x03, 0x03, 0x00, 0x06, b'r', b'a', b'w', b'T', b'L', b'S',
        ];
        let mut wire = Vec::new();
        encrypt_tls13_record_into(&cipher, &iv, &mut seq, 0x17, &vless_vision, &mut wire).unwrap();
        wire.extend_from_slice(&raw_inner_tls_record);

        let (mut srv, cli) = tokio::io::duplex(4096);
        srv.write_all(&wire).await.unwrap();
        drop(srv);

        let tls = make_test_tls13_stream(cli, key, iv);
        let mut vision = crate::vision::VisionTls13Stream::new(tls, uuid, Vec::new(), true);
        let mut out = Vec::new();
        vision.read_to_end(&mut out).await.unwrap();
        let mut expected = Vec::from(&b"inner"[..]);
        expected.extend_from_slice(&raw_inner_tls_record);
        assert_eq!(out, expected);
    }

    #[tokio::test]
    async fn tls13_read_handles_replaced_readbuf_safely() {
        struct ReplacingReader {
            data: Vec<u8>,
            sent: bool,
        }
        impl AsyncRead for ReplacingReader {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                if self.sent {
                    return Poll::Ready(Ok(()));
                }
                self.sent = true;
                // Deliberately replace `buf` with a slice NOT backed by `raw_in`'s spare capacity.
                let leaked: &'static mut [u8] = Box::leak(self.data.clone().into_boxed_slice());
                let len = leaked.len();
                *buf = ReadBuf::new(leaked);
                buf.advance(len);
                Poll::Ready(Ok(()))
            }
        }
        impl AsyncWrite for ReplacingReader {
            fn poll_write(
                self: Pin<&mut Self>,
                _: &mut TaskContext<'_>,
                b: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(b.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: Pin<&mut Self>,
                _: &mut TaskContext<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let key = [0x55u8; 16];
        let iv = [0x66u8; 12];
        let cipher = AeadCipher::new_aes128_gcm(&key);
        let mut seq = 0u64;
        let mut wire = Vec::new();
        encrypt_tls13_record_into(&cipher, &iv, &mut seq, 0x17, b"safe-readbuf", &mut wire)
            .unwrap();

        let reader = ReplacingReader {
            data: wire,
            sent: false,
        };
        let mut tls = make_test_tls13_stream(reader, key, iv);
        let mut out = [0u8; 32];
        let n = tls.read(&mut out).await.unwrap();
        assert_eq!(&out[..n], b"safe-readbuf");
    }

    #[test]
    fn reality_cipher_suites_prefers_chacha20_without_hw_aes_and_aes128_with_hw_aes() {
        let no_hw_aes = reality_cipher_suites(true);
        assert_eq!(&no_hw_aes[..3], &[0x1303, 0x1301, 0x1302]);
        assert_eq!(&no_hw_aes[3..5], &[0xcca9, 0xcca8]);

        let hw_aes = reality_cipher_suites(false);
        assert_eq!(&hw_aes[..3], &[0x1301, 0x1302, 0x1303]);
        assert_eq!(&hw_aes[3..5], &[0xc02b, 0xc02f]);

        // RFC 8446 §4.1.3: ServerHello selecting an offered suite is accepted; an unoffered suite is rejected.
        let make_sh = |suite_u16: u16, expected_sid: &[u8; 32]| {
            let mut exts = Vec::new();
            push_ext(&mut exts, 0x002b, &[0x03, 0x04]).unwrap();
            let mut ks = Vec::new();
            ks.extend_from_slice(&GROUP_X25519.to_be_bytes());
            ks.extend_from_slice(&32u16.to_be_bytes());
            ks.extend_from_slice(&[0x7au8; 32]);
            push_ext(&mut exts, 0x0033, &ks).unwrap();
            let mut sh = Vec::new();
            sh.extend_from_slice(&0x0303u16.to_be_bytes());
            sh.extend_from_slice(&[0x55u8; 32]);
            sh.push(32);
            sh.extend_from_slice(expected_sid);
            sh.extend_from_slice(&suite_u16.to_be_bytes());
            sh.push(0);
            sh.extend_from_slice(&(exts.len() as u16).to_be_bytes());
            sh.extend_from_slice(&exts);
            sh
        };
        let expected_sid = [0x33u8; 32];
        assert_eq!(
            parse_server_hello(&make_sh(0x1303, &expected_sid), &expected_sid, no_hw_aes)
                .unwrap()
                .suite,
            Tls13Suite::ChaCha20Poly1305Sha256
        );
        assert_eq!(
            parse_server_hello(&make_sh(0x1302, &expected_sid), &expected_sid, hw_aes)
                .unwrap()
                .suite,
            Tls13Suite::Aes256GcmSha384
        );
        assert!(
            parse_server_hello(
                &make_sh(0x1302, &expected_sid),
                &expected_sid,
                &[0x1303, 0x1301]
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn tls13_post_handshake_key_update_rotates_read_and_write_keys() {
        let suite = Tls13Suite::Aes128GcmSha256;
        let s_secret = vec![0x31u8; 32];
        let c_secret = vec![0x42u8; 32];
        let (s_cip0, s_iv0) = derive_traffic_keys(suite, &s_secret).unwrap();
        let (c_cip0, c_iv0) = derive_traffic_keys(suite, &c_secret).unwrap();

        let (mut srv, cli) = tokio::io::duplex(8192);
        let mut tls = Tls13Stream {
            io: cli,
            suite,
            read_cipher: derive_traffic_keys(suite, &s_secret).unwrap().0,
            read_iv: s_iv0.clone(),
            read_seq: 0,
            server_app_secret: Zeroizing::new(s_secret.clone()),
            write_cipher: derive_traffic_keys(suite, &c_secret).unwrap().0,
            write_iv: c_iv0.clone(),
            write_seq: 0,
            client_app_secret: Zeroizing::new(c_secret.clone()),
            raw_in: Vec::with_capacity(32 * 1024),
            raw_in_pos: 0,
            plain_in: Vec::with_capacity(32 * 1024),
            plain_in_pos: 0,
            post_hs_buf: Vec::new(),
            consecutive_post_hs_msgs: 0,
            consecutive_post_hs_records: 0,
            consecutive_empty_records: 0,
            pending_key_updates: 0,
            rx_key_update_requested: false,
            read_eof: false,
            read_fatal: false,
            read_direct: false,
            batch_read: true,
            pending_err: None,
            max_write_plaintext: MAX_TLS_PLAINTEXT,
            enc_out: Vec::with_capacity(32 * 1024),
            enc_out_pos: 0,
            write_direct: false,
            write_shutdown: false,
            pending_key_update_flush: false,
            parked_writer: None,
            parked_key_update_reader: None,
        };

        // Server sends KeyUpdate(1) under s_cip0, then app data under rotated s_cip1.
        let mut s_seq0 = 0u64;
        let mut wire = Vec::new();
        encrypt_tls13_record_into(
            &s_cip0,
            &s_iv0,
            &mut s_seq0,
            0x16,
            &[0x18, 0x00, 0x00, 0x01, 0x01],
            &mut wire,
        )
        .unwrap();
        let next_s = hkdf_expand_label(suite, &s_secret, b"traffic upd", &[], 32).unwrap();
        let (s_cip1, s_iv1) = derive_traffic_keys(suite, &next_s).unwrap();
        let mut s_seq1 = 0u64;
        encrypt_tls13_record_into(&s_cip1, &s_iv1, &mut s_seq1, 0x17, b"after-ku", &mut wire)
            .unwrap();
        srv.write_all(&wire).await.unwrap();

        let mut got = [0u8; 32];
        let n = tls.read(&mut got).await.unwrap();
        assert_eq!(&got[..n], b"after-ku");

        // Client's next write must be encrypted under rotated c_cip1, after KeyUpdate(0) under c_cip0.
        tls.write_all(b"client-new-key").await.unwrap();
        tls.flush().await.unwrap();

        let mut c_seq0 = 0u64;
        let (outer0, hdr0, mut pay0) = read_tls_record_raw(&mut srv).await.unwrap();
        assert_eq!(outer0, 0x17);
        let t0 = decrypt_tls13_record(&c_cip0, &c_iv0, &mut c_seq0, &hdr0, &mut pay0).unwrap();
        assert_eq!(t0, 0x16);
        assert_eq!(pay0, vec![0x18, 0x00, 0x00, 0x01, 0x00]);

        let next_c = hkdf_expand_label(suite, &c_secret, b"traffic upd", &[], 32).unwrap();
        let (c_cip1, c_iv1) = derive_traffic_keys(suite, &next_c).unwrap();
        let mut c_seq1 = 0u64;
        let (outer1, hdr1, mut pay1) = read_tls_record_raw(&mut srv).await.unwrap();
        assert_eq!(outer1, 0x17);
        let t1 = decrypt_tls13_record(&c_cip1, &c_iv1, &mut c_seq1, &hdr1, &mut pay1).unwrap();
        assert_eq!(t1, 0x17);
        assert_eq!(&pay1, b"client-new-key");

        // Invalid KeyUpdate(2) must be rejected.
        let mut bad_wire = Vec::new();
        encrypt_tls13_record_into(
            &s_cip1,
            &s_iv1,
            &mut s_seq1,
            0x16,
            &[0x18, 0x00, 0x00, 0x01, 0x02],
            &mut bad_wire,
        )
        .unwrap();
        srv.write_all(&bad_wire).await.unwrap();
        let err = tls.read(&mut got).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn reality_encrypt_tls13_record_into_guards_seq_overflow_and_oversize() {
        let key = [0x55u8; 16];
        let iv = [0x66u8; 12];
        let cip = AeadCipher::new_aes128_gcm(&key);
        let mut out = b"prefix".to_vec();

        let mut seq = u64::MAX;
        assert!(encrypt_tls13_record_into(&cip, &iv, &mut seq, 0x17, b"secret", &mut out).is_err());
        assert_eq!(out, b"prefix");
        assert_eq!(seq, u64::MAX);

        let mut seq2 = 0u64;
        let huge = vec![0x42u8; MAX_TLS_PLAINTEXT + 1];
        assert!(encrypt_tls13_record_into(&cip, &iv, &mut seq2, 0x17, &huge, &mut out).is_err());
        assert_eq!(out, b"prefix");
        assert_eq!(seq2, 0);
    }

    #[tokio::test]
    async fn reality_proactive_aes_gcm_key_update_and_post_hs_framing_guards() {
        let suite = Tls13Suite::Aes128GcmSha256;
        let s_secret = vec![0x31u8; 32];
        let c_secret = vec![0x42u8; 32];
        let (c_cip0, c_iv0) = derive_traffic_keys(suite, &c_secret).unwrap();

        // 1. Proactive AES-GCM KeyUpdate when write_seq reaches AES_GCM_KEY_UPDATE_SEQ
        let (mut srv, cli) = tokio::io::duplex(8192);
        let mut tls = Tls13Stream {
            io: cli,
            suite,
            read_cipher: derive_traffic_keys(suite, &s_secret).unwrap().0,
            read_iv: derive_traffic_keys(suite, &s_secret).unwrap().1,
            read_seq: 0,
            server_app_secret: Zeroizing::new(s_secret.clone()),
            write_cipher: derive_traffic_keys(suite, &c_secret).unwrap().0,
            write_iv: c_iv0.clone(),
            write_seq: AES_GCM_KEY_UPDATE_SEQ,
            client_app_secret: Zeroizing::new(c_secret.clone()),
            raw_in: Vec::new(),
            raw_in_pos: 0,
            plain_in: Vec::new(),
            plain_in_pos: 0,
            post_hs_buf: Vec::new(),
            consecutive_post_hs_msgs: 0,
            consecutive_post_hs_records: 0,
            consecutive_empty_records: 0,
            pending_key_updates: 0,
            rx_key_update_requested: false,
            read_eof: false,
            read_fatal: false,
            read_direct: false,
            batch_read: true,
            pending_err: None,
            max_write_plaintext: MAX_TLS_PLAINTEXT,
            enc_out: Vec::new(),
            enc_out_pos: 0,
            write_direct: false,
            write_shutdown: false,
            pending_key_update_flush: false,
            parked_writer: None,
            parked_key_update_reader: None,
        };
        tls.write_all(b"rotated").await.unwrap();
        tls.flush().await.unwrap();

        let mut c_seq0 = AES_GCM_KEY_UPDATE_SEQ;
        let (_, hdr0, mut pay0) = read_tls_record_raw(&mut srv).await.unwrap();
        let t0 = decrypt_tls13_record(&c_cip0, &c_iv0, &mut c_seq0, &hdr0, &mut pay0).unwrap();
        assert_eq!(t0, 0x16);
        assert_eq!(pay0, vec![0x18, 0x00, 0x00, 0x01, 0x00]);

        let next_c = hkdf_expand_label(suite, &c_secret, b"traffic upd", &[], 32).unwrap();
        let (c_cip1, c_iv1) = derive_traffic_keys(suite, &next_c).unwrap();
        let mut c_seq1 = 0u64;
        let (_, hdr1, mut pay1) = read_tls_record_raw(&mut srv).await.unwrap();
        let t1 = decrypt_tls13_record(&c_cip1, &c_iv1, &mut c_seq1, &hdr1, &mut pay1).unwrap();
        assert_eq!(t1, 0x17);
        assert_eq!(&pay1, b"rotated");

        // 2. Post-handshake plaintext ChangeCipherSpec (0x14) must be rejected
        let (mut srv2, cli2) = tokio::io::duplex(256);
        srv2.write_all(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01])
            .await
            .unwrap();
        let mut tls2 = make_test_tls13_stream(cli2, [0x42u8; 16], [0x24u8; 12]);
        let mut buf = [0u8; 16];
        assert_eq!(
            tls2.read(&mut buf).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        // 3. Post-handshake empty 0x16 record and 1-byte 0x15 alert must be rejected
        let key = [0x42u8; 16];
        let iv = [0x24u8; 12];
        let cip = AeadCipher::new_aes128_gcm(&key);
        let (mut srv3, cli3) = tokio::io::duplex(256);
        let mut seq = 0u64;
        let mut w = Vec::new();
        encrypt_tls13_record_into(&cip, &iv, &mut seq, 0x16, &[], &mut w).unwrap();
        srv3.write_all(&w).await.unwrap();
        let mut tls3 = make_test_tls13_stream(cli3, key, iv);
        assert_eq!(
            tls3.read(&mut buf).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        let (mut srv4, cli4) = tokio::io::duplex(256);
        let mut seq4 = 0u64;
        let mut w4 = Vec::new();
        encrypt_tls13_record_into(&cip, &iv, &mut seq4, 0x15, &[0x01], &mut w4).unwrap();
        srv4.write_all(&w4).await.unwrap();
        let mut tls4 = make_test_tls13_stream(cli4, key, iv);
        assert_eq!(
            tls4.read(&mut buf).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[tokio::test]
    async fn reality_chacha_first_returns_cert_auth_failed_on_camouflage_cert_and_locks_transcript()
    {
        // 1. Verify `Transcript::lock_suite` produces identical hashes to a fresh single hash for
        //    both SHA-256 (ChaCha20-Poly1305) and SHA-384 (AES-256-GCM).
        let mut tr256 = Transcript::new();
        tr256.update(b"client-hello");
        tr256.lock_suite(Tls13Suite::ChaCha20Poly1305Sha256);
        tr256.update(b"server-flight");
        let mut ref256 = Sha256::new();
        ref256.update(b"client-hello");
        ref256.update(b"server-flight");
        assert_eq!(
            tr256.hash(Tls13Suite::ChaCha20Poly1305Sha256),
            ref256.finalize().as_slice()
        );

        let mut tr384 = Transcript::new();
        tr384.update(b"client-hello");
        tr384.lock_suite(Tls13Suite::Aes256GcmSha384);
        tr384.update(b"server-flight");
        let mut ref384 = Sha384::new();
        ref384.update(b"client-hello");
        ref384.update(b"server-flight");
        assert_eq!(
            tr384.hash(Tls13Suite::Aes256GcmSha384),
            ref384.finalize().as_slice()
        );

        // 2. Drive `connect_reality_with_cipher_order(..., true)` against a mock TLS 1.3
        //    camouflage responder: verify ClientHello offers 0x1303 before 0x1301 on the wire,
        //    and replying with a non-REALITY cert yields `RealityCertAuthFailed` in the error chain.
        let srv_static = StaticSecret::from([0x22u8; 32]);
        let srv_static_pub = PublicKey::from(&srv_static);
        let cfg = RealityClientConfig {
            server_name: "example.com".to_string(),
            public_key: srv_static_pub.to_bytes(),
            short_id: vec![0x01, 0x02],
            fingerprint: Fingerprint::Chrome,
            alpn: vec!["h2".to_string()],
        };
        let (cli_io, mut srv_io) = tokio::io::duplex(32 * 1024);

        let srv_task = tokio::spawn(async move {
            let (rtype, _hdr, ch_payload) = read_tls_record_raw(&mut srv_io).await.unwrap();
            assert_eq!(rtype, 0x16);
            assert_eq!(ch_payload[0], 0x01); // ClientHello
            // Parse ClientHello: [type(1)][len(3)][ver(2)][rand(32)][sid_len(1)][sid(32)][suites_len(2)][suites...]
            let sid_len = ch_payload[38] as usize;
            assert_eq!(sid_len, 32);
            let sid = &ch_payload[39..39 + 32];
            let cs_off = 39 + sid_len;
            let cs_len = u16::from_be_bytes([ch_payload[cs_off], ch_payload[cs_off + 1]]) as usize;
            let first_suite = u16::from_be_bytes([ch_payload[cs_off + 2], ch_payload[cs_off + 3]]);
            let second_suite = u16::from_be_bytes([ch_payload[cs_off + 4], ch_payload[cs_off + 5]]);
            assert_eq!(
                first_suite, 0x1303,
                "prefer_chacha20=true must put 0x1303 first"
            );
            assert_eq!(second_suite, 0x1301);

            // Locate X25519 key_share (group 0x001d, 32 bytes) inside extensions
            let comp_off = cs_off + 2 + cs_len;
            let comp_len = ch_payload[comp_off] as usize;
            let exts_off = comp_off + 1 + comp_len;
            let exts_len =
                u16::from_be_bytes([ch_payload[exts_off], ch_payload[exts_off + 1]]) as usize;
            let mut p = exts_off + 2;
            let exts_end = p + exts_len;
            let mut cli_x25519 = None;
            while p + 4 <= exts_end {
                let et = u16::from_be_bytes([ch_payload[p], ch_payload[p + 1]]);
                let el = u16::from_be_bytes([ch_payload[p + 2], ch_payload[p + 3]]) as usize;
                p += 4;
                if et == 0x0033 {
                    let mut kp = p + 2;
                    let kend = p + el;
                    while kp + 4 <= kend {
                        let grp = u16::from_be_bytes([ch_payload[kp], ch_payload[kp + 1]]);
                        let kl =
                            u16::from_be_bytes([ch_payload[kp + 2], ch_payload[kp + 3]]) as usize;
                        kp += 4;
                        if grp == 0x001d && kl == 32 {
                            let mut pk = [0u8; 32];
                            pk.copy_from_slice(&ch_payload[kp..kp + 32]);
                            cli_x25519 = Some(pk);
                        }
                        kp += kl;
                    }
                }
                p += el;
            }
            let cli_pub = PublicKey::from(cli_x25519.expect("client x25519 share"));

            // Build ServerHello choosing 0x1303 + X25519 share
            let srv_eph = StaticSecret::from([0x77u8; 32]);
            let srv_eph_pub = PublicKey::from(&srv_eph);
            let shared = srv_eph.diffie_hellman(&cli_pub);

            let mut sh_body = Vec::new();
            sh_body.extend_from_slice(&0x0303u16.to_be_bytes());
            sh_body.extend_from_slice(&[0x55u8; 32]); // server_random
            sh_body.push(32);
            sh_body.extend_from_slice(sid);
            sh_body.extend_from_slice(&0x1303u16.to_be_bytes());
            sh_body.push(0x00); // compression
            let mut sh_exts = Vec::new();
            // supported_versions: 0x0304
            sh_exts.extend_from_slice(&0x002bu16.to_be_bytes());
            sh_exts.extend_from_slice(&2u16.to_be_bytes());
            sh_exts.extend_from_slice(&0x0304u16.to_be_bytes());
            // key_share: X25519
            sh_exts.extend_from_slice(&0x0033u16.to_be_bytes());
            sh_exts.extend_from_slice(&36u16.to_be_bytes());
            sh_exts.extend_from_slice(&0x001du16.to_be_bytes());
            sh_exts.extend_from_slice(&32u16.to_be_bytes());
            sh_exts.extend_from_slice(srv_eph_pub.as_bytes());
            sh_body.extend_from_slice(&(sh_exts.len() as u16).to_be_bytes());
            sh_body.extend_from_slice(&sh_exts);

            let mut sh_msg = Vec::with_capacity(4 + sh_body.len());
            sh_msg.push(0x02);
            sh_msg.push(((sh_body.len() >> 16) & 0xff) as u8);
            sh_msg.push(((sh_body.len() >> 8) & 0xff) as u8);
            sh_msg.push((sh_body.len() & 0xff) as u8);
            sh_msg.extend_from_slice(&sh_body);

            let mut rec = Vec::new();
            rec.push(0x16);
            rec.extend_from_slice(&0x0303u16.to_be_bytes());
            rec.extend_from_slice(&(sh_msg.len() as u16).to_be_bytes());
            rec.extend_from_slice(&sh_msg);
            srv_io.write_all(&rec).await.unwrap();

            // Derive server handshake traffic keys for 0x1303 and send EncryptedExtensions + bogus
            // camouflage Certificate (non-REALITY DER) so client triggers `RealityCertAuthFailed`.
            let suite = Tls13Suite::ChaCha20Poly1305Sha256;
            let mut tr = Transcript::new();
            tr.update(&ch_payload);
            tr.update(&sh_msg);
            tr.lock_suite(suite);
            let zeros = vec![0u8; 32];
            let early = hkdf_extract(suite, &zeros, &zeros);
            let derived = derive_secret(suite, &early, b"derived", &empty_hash(suite)).unwrap();
            let hs_sec = hkdf_extract(suite, &derived, shared.as_bytes());
            let s_hs = derive_secret(suite, &hs_sec, b"s hs traffic", &tr.hash(suite)).unwrap();
            let (s_cip, s_iv) = derive_traffic_keys(suite, &s_hs).unwrap();
            let mut s_seq = 0u64;

            // EncryptedExtensions (0x08, len 2: [0, 0]) + Certificate (0x0b) with bogus DER cert
            let mut flight = vec![0x08, 0x00, 0x00, 0x02, 0x00, 0x00];
            let bogus_der = [0x30u8, 0x06, 0x02, 0x01, 0x01, 0x05, 0x00, 0x00];
            let cert_list_len = 3 + bogus_der.len() + 2;
            let cert_body_len = 1 + 3 + cert_list_len;
            flight.push(0x0b);
            flight.push(((cert_body_len >> 16) & 0xff) as u8);
            flight.push(((cert_body_len >> 8) & 0xff) as u8);
            flight.push((cert_body_len & 0xff) as u8);
            flight.push(0x00); // request context len
            flight.push(((cert_list_len >> 16) & 0xff) as u8);
            flight.push(((cert_list_len >> 8) & 0xff) as u8);
            flight.push((cert_list_len & 0xff) as u8);
            flight.push(((bogus_der.len() >> 16) & 0xff) as u8);
            flight.push(((bogus_der.len() >> 8) & 0xff) as u8);
            flight.push((bogus_der.len() & 0xff) as u8);
            flight.extend_from_slice(&bogus_der);
            flight.extend_from_slice(&0u16.to_be_bytes());

            let mut enc = Vec::new();
            encrypt_tls13_record_into(&s_cip, &s_iv, &mut s_seq, 0x16, &flight, &mut enc).unwrap();
            srv_io.write_all(&enc).await.unwrap();
            srv_io.flush().await.unwrap();
        });

        let err = Tls13Stream::connect_reality_with_cipher_order(cli_io, &cfg, true)
            .await
            .err()
            .expect("camouflage certificate must fail REALITY auth");
        assert!(
            err.chain().any(|e| e.is::<RealityCertAuthFailed>()),
            "expected RealityCertAuthFailed in error chain, got: {err:#}"
        );
        srv_task.await.unwrap();
    }

    fn hello_ext(record: &[u8], ty: u16) -> Option<Vec<u8>> {
        let hs = &record[5..];
        let mut p = 39 + hs[38] as usize;
        p += 2 + u16::from_be_bytes([hs[p], hs[p + 1]]) as usize;
        p += 1 + hs[p] as usize;
        let end = p + 2 + u16::from_be_bytes([hs[p], hs[p + 1]]) as usize;
        p += 2;
        while p + 4 <= end {
            let et = u16::from_be_bytes([hs[p], hs[p + 1]]);
            let el = u16::from_be_bytes([hs[p + 2], hs[p + 3]]) as usize;
            if et == ty {
                return Some(hs[p + 4..p + 4 + el].to_vec());
            }
            p += 4 + el;
        }
        None
    }

    #[test]
    fn reality_client_hello_without_configured_alpn_offers_h2_and_http11() {
        for fingerprint in [Fingerprint::Chrome, Fingerprint::Firefox] {
            let cfg = RealityClientConfig {
                server_name: "example.com".to_string(),
                public_key: PublicKey::from(&StaticSecret::from([0x22u8; 32])).to_bytes(),
                short_id: vec![1, 2],
                fingerprint,
                alpn: vec![],
            };
            let out = build_reality_client_hello(&cfg).unwrap();
            assert_eq!(
                hello_ext(&out.record, 0x0010).as_deref(),
                Some(&b"\x00\x0c\x02h2\x08http/1.1"[..])
            );
            let only_h2 = RealityClientConfig {
                alpn: vec!["h2".to_string()],
                ..cfg
            };
            let out = build_reality_client_hello(&only_h2).unwrap();
            assert_eq!(
                hello_ext(&out.record, 0x0010).as_deref(),
                Some(&b"\x00\x03\x02h2"[..])
            );
        }
    }

    #[tokio::test]
    async fn tls13_stream_respects_negotiated_max_write_plaintext() {
        let (client_io, mut wire_io) = tokio::io::duplex(65_536);
        let key = [0x33u8; 16];
        let iv = [0x44u8; AEAD_NONCE_LEN];
        let mut s = Tls13Stream::from_traffic_keys(
            client_io,
            Tls13Suite::Aes128GcmSha256,
            (
                AeadCipher::new_aes128_gcm(&key),
                Zeroizing::new(iv),
                Zeroizing::new(vec![0x11u8; 32]),
            ),
            (
                AeadCipher::new_aes128_gcm(&key),
                Zeroizing::new(iv),
                Zeroizing::new(vec![0x22u8; 32]),
            ),
            1024,
        );
        let payload = vec![0x7au8; 2500];
        s.write_all(&payload).await.unwrap();
        s.flush().await.unwrap();
        drop(s);

        let mut record_plain_lens = Vec::new();
        loop {
            let mut hdr = [0u8; 5];
            match wire_io.read_exact(&mut hdr).await {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
                Err(e) => panic!("unexpected wire error: {e}"),
            }
            assert_eq!(hdr[0], 0x17);
            let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            let mut body = vec![0u8; rlen];
            wire_io.read_exact(&mut body).await.unwrap();
            // TLS 1.3 ciphertext = plaintext + 1B content type + 16B AEAD tag
            let plain_len = rlen - 1 - AEAD_TAG_LEN;
            assert!(
                plain_len <= 1024,
                "record exceeded negotiated max_write_plaintext: {plain_len}"
            );
            record_plain_lens.push(plain_len);
        }
        assert_eq!(record_plain_lens, vec![1024, 1024, 452]);
    }

    #[tokio::test]
    async fn tls13_stream_releases_plain_in_and_enc_out_after_drain_and_flush() {
        let (client_io, mut server_io) = tokio::io::duplex(65_536);
        let key = [0x55u8; 16];
        let iv = [0x66u8; AEAD_NONCE_LEN];
        let mut s = Tls13Stream::from_traffic_keys(
            client_io,
            Tls13Suite::Aes128GcmSha256,
            (
                AeadCipher::new_aes128_gcm(&key),
                Zeroizing::new(iv),
                Zeroizing::new(vec![0x11u8; 32]),
            ),
            (
                AeadCipher::new_aes128_gcm(&key),
                Zeroizing::new(iv),
                Zeroizing::new(vec![0x22u8; 32]),
            ),
            MAX_TLS_PLAINTEXT,
        );
        // Write + flush must release enc_out capacity to 0.
        s.write_all(&vec![0x42u8; 8192]).await.unwrap();
        s.flush().await.unwrap();
        assert_eq!(
            s.enc_out.capacity(),
            0,
            "enc_out must release capacity on flush"
        );

        // Encrypt a 4096-byte record from server_io and read in two smaller 2048-byte chunks so
        // `plain_in` is populated then drained to empty -> capacity must drop to 0.
        let mut rec = Vec::new();
        let mut seq = 0u64;
        encrypt_tls13_record_into(
            &AeadCipher::new_aes128_gcm(&key),
            &iv,
            &mut seq,
            0x17,
            &vec![0x99u8; 4096],
            &mut rec,
        )
        .unwrap();
        server_io.write_all(&rec).await.unwrap();

        let mut half1 = [0u8; 2048];
        s.read_exact(&mut half1).await.unwrap();
        assert!(s.plain_in.capacity() >= 2048);
        let mut half2 = [0u8; 2048];
        s.read_exact(&mut half2).await.unwrap();
        assert_eq!(
            s.plain_in.capacity(),
            0,
            "plain_in must release capacity immediately once fully drained"
        );
        assert!(half1.iter().all(|&b| b == 0x99));
        assert!(half2.iter().all(|&b| b == 0x99));
    }

    #[tokio::test]
    async fn tls13_stream_fragmented_records_do_not_grow_or_reallocate_raw_in() {
        let (client_io, mut server_io) = tokio::io::duplex(65_536);
        let key = [0x77u8; 16];
        let iv = [0x88u8; AEAD_NONCE_LEN];
        let mut s = Tls13Stream::from_traffic_keys(
            client_io,
            Tls13Suite::Aes128GcmSha256,
            (
                AeadCipher::new_aes128_gcm(&key),
                Zeroizing::new(iv),
                Zeroizing::new(vec![0x11u8; 32]),
            ),
            (
                AeadCipher::new_aes128_gcm(&key),
                Zeroizing::new(iv),
                Zeroizing::new(vec![0x22u8; 32]),
            ),
            MAX_TLS_PLAINTEXT,
        );

        let mut records = Vec::new();
        let mut seq = 0u64;
        let plain_rec = vec![0x33u8; 16_000];
        for _ in 0..3 {
            encrypt_tls13_record_into(
                &AeadCipher::new_aes128_gcm(&key),
                &iv,
                &mut seq,
                0x17,
                &plain_rec,
                &mut records,
            )
            .unwrap();
        }

        // Feed 3 full 16 KiB TLS records in 512-byte fragments so `poll_read` sees dozens of
        // partial reads per record. `raw_in` must allocate once to `RAW_TARGET_CAP` and never grow.
        let writer = tokio::spawn(async move {
            for chunk in records.chunks(512) {
                server_io.write_all(chunk).await.unwrap();
                tokio::task::yield_now().await;
            }
        });

        let mut out = vec![0u8; 16_000];
        let mut stable_cap = 0usize;
        for i in 0..3 {
            s.read_exact(&mut out).await.unwrap();
            assert!(out.iter().all(|&b| b == 0x33));
            let cap = s.raw_in.capacity();
            if i == 0 {
                stable_cap = cap;
                assert!(
                    cap <= 36 * 1024,
                    "raw_in capacity exceeded target cap on fragmented reads: {cap}"
                );
            } else {
                assert_eq!(
                    cap, stable_cap,
                    "raw_in must not grow or thrash across fragmented 16 KiB records"
                );
            }
        }
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn tls13_key_update_flushes_buffered_inner_and_recovers_after_cancelled_or_live_writer() {
        use std::sync::Mutex as StdMutex;
        use std::sync::atomic::{AtomicBool, Ordering};

        struct BufferedGateIo {
            inner: tokio::io::DuplexStream,
            buf: Vec<u8>,
            write_blocked: Arc<AtomicBool>,
            waker: Arc<StdMutex<Option<Waker>>>,
        }

        impl AsyncRead for BufferedGateIo {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut TaskContext<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_read(cx, buf)
            }
        }

        impl AsyncWrite for BufferedGateIo {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut TaskContext<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                if self.write_blocked.load(Ordering::Acquire) {
                    *self.waker.lock().unwrap() = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                self.buf.extend_from_slice(buf);
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
                if self.write_blocked.load(Ordering::Acquire) {
                    *self.waker.lock().unwrap() = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                let this = self.get_mut();
                while !this.buf.is_empty() {
                    match Pin::new(&mut this.inner).poll_write(cx, &this.buf) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(0)) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::WriteZero,
                                "eof",
                            )));
                        }
                        Poll::Ready(Ok(n)) => {
                            this.buf.drain(..n);
                        }
                    }
                }
                Pin::new(&mut this.inner).poll_flush(cx)
            }

            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut TaskContext<'_>,
            ) -> Poll<io::Result<()>> {
                match self.as_mut().poll_flush(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {}
                }
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        let (cli_duplex, mut srv_io) = tokio::io::duplex(65_536);
        let write_blocked = Arc::new(AtomicBool::new(false));
        let stored_waker = Arc::new(StdMutex::new(None::<Waker>));
        let io = BufferedGateIo {
            inner: cli_duplex,
            buf: Vec::new(),
            write_blocked: Arc::clone(&write_blocked),
            waker: Arc::clone(&stored_waker),
        };
        let key = [0x44u8; 16];
        let iv = [0x55u8; AEAD_NONCE_LEN];
        let mut s_secret = vec![0x11u8; 32];
        let c_secret = vec![0x22u8; 32];
        let mut tls = Tls13Stream::from_traffic_keys(
            io,
            Tls13Suite::Aes128GcmSha256,
            (
                AeadCipher::new_aes128_gcm(&key),
                Zeroizing::new(iv),
                Zeroizing::new(s_secret.clone()),
            ),
            (
                AeadCipher::new_aes128_gcm(&key),
                Zeroizing::new(iv),
                Zeroizing::new(c_secret.clone()),
            ),
            MAX_TLS_PLAINTEXT,
        );
        let mut srv_cipher = AeadCipher::new_aes128_gcm(&key);
        let mut srv_iv = iv;
        let mut srv_seq = 0u64;

        // 1. Park a writer in Poll::Pending, then CANCEL it (simulating select!/timeout drop).
        //    Previously `writer_parked` latched true forever; now KeyUpdate(0) must still flush
        //    AND invoke inner `poll_flush` so buffered bytes actually reach `srv_io`.
        write_blocked.store(true, Ordering::Release);
        let _ = tls.write(b"queued").await.unwrap(); // encrypted into enc_out, eager flush Pending
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(20), tls.flush())
                .await
                .is_err()
        );
        assert!(tls.parked_writer.is_some());

        // Unblock inner IO without ever calling AsyncWrite again; send KeyUpdate(1) + app data.
        write_blocked.store(false, Ordering::Release);
        let mut ku_wire = Vec::new();
        encrypt_tls13_record_into(
            &srv_cipher,
            &srv_iv,
            &mut srv_seq,
            0x16,
            &[0x18, 0x00, 0x00, 0x01, 0x01],
            &mut ku_wire,
        )
        .unwrap();
        s_secret = hkdf_expand_label(
            Tls13Suite::Aes128GcmSha256,
            &s_secret,
            b"traffic upd",
            &[],
            32,
        )
        .unwrap();
        let (next_cip, next_iv) =
            derive_traffic_keys(Tls13Suite::Aes128GcmSha256, &s_secret).unwrap();
        srv_cipher = next_cip;
        srv_iv = *next_iv;
        srv_seq = 0;
        encrypt_tls13_record_into(
            &srv_cipher,
            &srv_iv,
            &mut srv_seq,
            0x17,
            b"pong",
            &mut ku_wire,
        )
        .unwrap();
        srv_io.write_all(&ku_wire).await.unwrap();

        let mut rd_buf = [0u8; 4];
        tls.read_exact(&mut rd_buf).await.unwrap();
        assert_eq!(&rd_buf, b"pong");
        assert_eq!(tls.pending_key_updates, 0);
        assert!(!tls.pending_key_update_flush);

        // Verify BOTH earlier "queued" record AND KeyUpdate(0) actually flushed to `srv_io`!
        let mut c_seq = 0u64;
        let c_cip = AeadCipher::new_aes128_gcm(&key);
        let (_, hdr1, mut pay1) = read_tls_record_raw(&mut srv_io).await.unwrap();
        let t1 = decrypt_tls13_record(&c_cip, &iv, &mut c_seq, &hdr1, &mut pay1).unwrap();
        assert_eq!(t1, 0x17);
        assert_eq!(&pay1, b"queued");
        let (_, hdr2, mut pay2) = read_tls_record_raw(&mut srv_io).await.unwrap();
        let t2 = decrypt_tls13_record(&c_cip, &iv, &mut c_seq, &hdr2, &mut pay2).unwrap();
        assert_eq!(t2, 0x16);
        assert_eq!(&pay2, &[0x18, 0x00, 0x00, 0x01, 0x00]);

        // 2. Live parked writer + concurrent KeyUpdate(1) while blocked: DualWaker must wake BOTH.
        let (mut rd_half, mut wr_half) = tokio::io::split(tls);
        write_blocked.store(true, Ordering::Release);
        wr_half.write_all(b"live").await.unwrap();
        let flush_task = tokio::spawn(async move {
            wr_half.flush().await.unwrap();
        });
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;

        let mut ku2 = Vec::new();
        encrypt_tls13_record_into(
            &srv_cipher,
            &srv_iv,
            &mut srv_seq,
            0x16,
            &[0x18, 0x00, 0x00, 0x01, 0x01],
            &mut ku2,
        )
        .unwrap();
        s_secret = hkdf_expand_label(
            Tls13Suite::Aes128GcmSha256,
            &s_secret,
            b"traffic upd",
            &[],
            32,
        )
        .unwrap();
        let (next_cip2, next_iv2) =
            derive_traffic_keys(Tls13Suite::Aes128GcmSha256, &s_secret).unwrap();
        srv_cipher = next_cip2;
        srv_iv = *next_iv2;
        srv_seq = 0;
        encrypt_tls13_record_into(&srv_cipher, &srv_iv, &mut srv_seq, 0x17, b"ok", &mut ku2)
            .unwrap();
        srv_io.write_all(&ku2).await.unwrap();

        let mut b2 = [0u8; 2];
        rd_half.read_exact(&mut b2).await.unwrap();
        assert_eq!(&b2, b"ok");

        // Unblock inner IO and wake DualWaker -> live `flush_task` must complete promptly!
        write_blocked.store(false, Ordering::Release);
        if let Some(w) = stored_waker.lock().unwrap().take() {
            w.wake();
        }
        tokio::time::timeout(std::time::Duration::from_secs(2), flush_task)
            .await
            .expect("live parked writer must not lose its waker after KeyUpdate poll_read")
            .unwrap();

        // 3. Sustained `write_all` (never calling `flush`) across > MAX_PENDING_KEY_UPDATES
        //    server KeyUpdate(1) requests must reset `pending_key_updates` via poll_write flush,
        //    AND a cancelled writer polling after a parked KeyUpdate reader must NOT steal the
        //    reader's write waker.
        let (cli3, mut srv3) = tokio::io::duplex(65_536);
        let blk3 = Arc::new(AtomicBool::new(false));
        let wak3 = Arc::new(StdMutex::new(None::<Waker>));
        let mut s_sec3 = vec![0x71u8; 32];
        let c_sec3 = vec![0x81u8; 32];
        let (mut srv_cip3, mut srv_iv3) =
            derive_traffic_keys(Tls13Suite::Aes128GcmSha256, &s_sec3).unwrap();
        let (r_cip3, r_iv3) = derive_traffic_keys(Tls13Suite::Aes128GcmSha256, &s_sec3).unwrap();
        let (w_cip3, w_iv3) = derive_traffic_keys(Tls13Suite::Aes128GcmSha256, &c_sec3).unwrap();
        let mut tls3 = Tls13Stream::from_traffic_keys(
            BufferedGateIo {
                inner: cli3,
                buf: Vec::new(),
                write_blocked: Arc::clone(&blk3),
                waker: Arc::clone(&wak3),
            },
            Tls13Suite::Aes128GcmSha256,
            (r_cip3, r_iv3, Zeroizing::new(s_sec3.clone())),
            (w_cip3, w_iv3, Zeroizing::new(c_sec3)),
            MAX_TLS_PLAINTEXT,
        );
        let mut srv_seq3 = 0u64;
        // 3a. Reader parks on write-blocked KeyUpdate(0), writer polls & cancels, then unblock:
        //     `stored_waker` MUST still wake reader so KeyUpdate(0) flushes!
        blk3.store(true, Ordering::Release);
        let mut ku_sym = Vec::new();
        encrypt_tls13_record_into(
            &srv_cip3,
            &srv_iv3,
            &mut srv_seq3,
            0x16,
            &[0x18, 0x00, 0x00, 0x01, 0x01],
            &mut ku_sym,
        )
        .unwrap();
        s_sec3 = hkdf_expand_label(
            Tls13Suite::Aes128GcmSha256,
            &s_sec3,
            b"traffic upd",
            &[],
            32,
        )
        .unwrap();
        let (nc3, ni3) = derive_traffic_keys(Tls13Suite::Aes128GcmSha256, &s_sec3).unwrap();
        srv_cip3 = nc3;
        srv_iv3 = ni3;
        srv_seq3 = 0;
        srv3.write_all(&ku_sym).await.unwrap();

        let (mut rd3, mut wr3) = tokio::io::split(tls3);
        let reader_task = tokio::spawn(async move {
            let mut b = [0u8; 2];
            rd3.read_exact(&mut b).await.unwrap();
            (rd3, b)
        });
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        // Writer enters poll_flush (hits Pending) and gets cancelled while reader is parked.
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(20), wr3.flush())
                .await
                .is_err()
        );
        // Unblock inner IO and fire stored waker; reader must wake and flush KeyUpdate(0) to srv3!
        blk3.store(false, Ordering::Release);
        if let Some(w) = wak3.lock().unwrap().take() {
            w.wake();
        }
        let (_, _, mut ku0_pay) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            read_tls_record_raw(&mut srv3),
        )
        .await
        .expect("KeyUpdate(0) must still flush after cancelled writer polled inner IO")
        .unwrap();
        assert!(!ku0_pay.is_empty());
        ku0_pay.clear();
        let mut app_done = Vec::new();
        encrypt_tls13_record_into(
            &srv_cip3,
            &srv_iv3,
            &mut srv_seq3,
            0x17,
            b"go",
            &mut app_done,
        )
        .unwrap();
        srv3.write_all(&app_done).await.unwrap();
        let (rd3, got_go) = reader_task.await.unwrap();
        assert_eq!(&got_go, b"go");
        tls3 = rd3.unsplit(wr3);

        // 3b. Sustained write_all loop without flush across MAX_PENDING_KEY_UPDATES + 3 KeyUpdates.
        let drain_srv3 = tokio::spawn(async move {
            let mut sink = [0u8; 4096];
            let _ = tokio::time::timeout(std::time::Duration::from_secs(2), async {
                loop {
                    match srv3.read(&mut sink).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
            })
            .await;
        });
        for _ in 0..(MAX_PENDING_KEY_UPDATES + 3) {
            tls3.pending_key_updates += 1;
            tls3.enqueue_client_key_update(false).unwrap();
            tls3.write_all(b"chunk").await.unwrap();
            assert_eq!(
                tls3.pending_key_updates, 0,
                "poll_write must flush pending KeyUpdate(0) and reset pending_key_updates"
            );
        }
        drop(tls3);
        drain_srv3.await.unwrap();
    }

    #[tokio::test]
    async fn test_tls13_key_update_interrupted_retries_and_wakes_reader() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::task::{Wake, Waker};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        struct EintrIo {
            inner: tokio::io::DuplexStream,
            write_eintr: Arc<AtomicUsize>,
            flush_eintr: Arc<AtomicUsize>,
        }
        impl AsyncRead for EintrIo {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut TaskContext<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_read(cx, buf)
            }
        }
        impl AsyncWrite for EintrIo {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut TaskContext<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                if self
                    .write_eintr
                    .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
                    .is_ok()
                {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "injected eintr write",
                    )));
                }
                Pin::new(&mut self.inner).poll_write(cx, buf)
            }
            fn poll_flush(
                mut self: Pin<&mut Self>,
                cx: &mut TaskContext<'_>,
            ) -> Poll<io::Result<()>> {
                if self
                    .flush_eintr
                    .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
                    .is_ok()
                {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "injected eintr flush",
                    )));
                }
                Pin::new(&mut self.inner).poll_flush(cx)
            }
            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut TaskContext<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        struct FlagWake(AtomicBool);
        impl Wake for FlagWake {
            fn wake(self: Arc<Self>) {
                self.0.store(true, Ordering::Release);
            }
            fn wake_by_ref(self: &Arc<Self>) {
                self.0.store(true, Ordering::Release);
            }
        }

        let (cli, mut srv) = tokio::io::duplex(65_536);
        let write_eintr = Arc::new(AtomicUsize::new(2));
        let flush_eintr = Arc::new(AtomicUsize::new(2));
        let mut s_sec = vec![0x91u8; 32];
        let c_sec = vec![0xa1u8; 32];
        let (mut srv_cip, mut srv_iv) =
            derive_traffic_keys(Tls13Suite::Aes128GcmSha256, &s_sec).unwrap();
        let (r_cip, r_iv) = derive_traffic_keys(Tls13Suite::Aes128GcmSha256, &s_sec).unwrap();
        let (w_cip, w_iv) = derive_traffic_keys(Tls13Suite::Aes128GcmSha256, &c_sec).unwrap();
        let (chk_cip, chk_iv) = derive_traffic_keys(Tls13Suite::Aes128GcmSha256, &c_sec).unwrap();
        let mut tls = Tls13Stream::from_traffic_keys(
            EintrIo {
                inner: cli,
                write_eintr: Arc::clone(&write_eintr),
                flush_eintr: Arc::clone(&flush_eintr),
            },
            Tls13Suite::Aes128GcmSha256,
            (r_cip, r_iv, Zeroizing::new(s_sec.clone())),
            (w_cip, w_iv, Zeroizing::new(c_sec)),
            MAX_TLS_PLAINTEXT,
        );

        // 1. try_flush_pending_key_update retries transient EINTR on both poll_write and poll_flush.
        let mut srv_seq = 0u64;
        let mut wire = Vec::new();
        encrypt_tls13_record_into(
            &srv_cip,
            &srv_iv,
            &mut srv_seq,
            0x16,
            &[0x18, 0x00, 0x00, 0x01, 0x01],
            &mut wire,
        )
        .unwrap();
        s_sec = hkdf_expand_label(Tls13Suite::Aes128GcmSha256, &s_sec, b"traffic upd", &[], 32)
            .unwrap();
        let (nc, ni) = derive_traffic_keys(Tls13Suite::Aes128GcmSha256, &s_sec).unwrap();
        srv_cip = nc;
        srv_iv = ni;
        srv_seq = 0;
        encrypt_tls13_record_into(&srv_cip, &srv_iv, &mut srv_seq, 0x17, b"ok", &mut wire).unwrap();
        srv.write_all(&wire).await.unwrap();

        let mut got = [0u8; 2];
        tls.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ok");
        assert_eq!(tls.pending_key_updates, 0);
        assert!(!tls.pending_key_update_flush);
        assert_eq!(write_eintr.load(Ordering::Acquire), 0);
        assert_eq!(flush_eintr.load(Ordering::Acquire), 0);
        let (_, hdr, mut pay) = read_tls_record_raw(&mut srv).await.unwrap();
        let mut c_seq = 0u64;
        let rec_ty = decrypt_tls13_record(&chk_cip, &chk_iv, &mut c_seq, &hdr, &mut pay).unwrap();
        assert_eq!(rec_ty, 0x16);
        assert_eq!(&pay, &[0x18, 0x00, 0x00, 0x01, 0x00]);

        // 2. Interrupted errors in poll_write / poll_flush must still wake parked_key_update_reader.
        let noop_waker = Waker::from(Arc::new(FlagWake(AtomicBool::new(false))));
        let mut cx = TaskContext::from_waker(&noop_waker);

        tls.pending_key_updates = 1;
        tls.enqueue_client_key_update(false).unwrap();
        let w1 = Arc::new(FlagWake(AtomicBool::new(false)));
        tls.parked_key_update_reader = Some(Waker::from(Arc::clone(&w1)));
        write_eintr.store(1, Ordering::Release);
        match Pin::new(&mut tls).poll_write(&mut cx, b"x") {
            Poll::Ready(Err(e)) => assert_eq!(e.kind(), io::ErrorKind::Interrupted),
            other => panic!("expected Interrupted on poll_write drain, got {other:?}"),
        }
        assert!(w1.0.load(Ordering::Acquire));
        assert!(tls.parked_key_update_reader.is_none());

        let w2 = Arc::new(FlagWake(AtomicBool::new(false)));
        tls.parked_key_update_reader = Some(Waker::from(Arc::clone(&w2)));
        flush_eintr.store(1, Ordering::Release);
        match Pin::new(&mut tls).poll_write(&mut cx, b"x") {
            Poll::Ready(Err(e)) => assert_eq!(e.kind(), io::ErrorKind::Interrupted),
            other => panic!("expected Interrupted on poll_write flush, got {other:?}"),
        }
        assert!(w2.0.load(Ordering::Acquire));
        assert!(tls.parked_key_update_reader.is_none());

        tls.enqueue_client_key_update(false).unwrap();
        let w3 = Arc::new(FlagWake(AtomicBool::new(false)));
        tls.parked_key_update_reader = Some(Waker::from(Arc::clone(&w3)));
        write_eintr.store(1, Ordering::Release);
        match Pin::new(&mut tls).poll_flush(&mut cx) {
            Poll::Ready(Err(e)) => assert_eq!(e.kind(), io::ErrorKind::Interrupted),
            other => panic!("expected Interrupted on poll_flush drain, got {other:?}"),
        }
        assert!(w3.0.load(Ordering::Acquire));
        assert!(tls.parked_key_update_reader.is_none());

        let w4 = Arc::new(FlagWake(AtomicBool::new(false)));
        tls.parked_key_update_reader = Some(Waker::from(Arc::clone(&w4)));
        flush_eintr.store(1, Ordering::Release);
        match Pin::new(&mut tls).poll_flush(&mut cx) {
            Poll::Ready(Err(e)) => assert_eq!(e.kind(), io::ErrorKind::Interrupted),
            other => panic!("expected Interrupted on poll_flush inner flush, got {other:?}"),
        }
        assert!(w4.0.load(Ordering::Acquire));
        assert!(tls.parked_key_update_reader.is_none());

        tls.flush().await.unwrap();
        assert_eq!(tls.pending_key_updates, 0);
        assert!(!tls.pending_key_update_flush);
    }

    #[tokio::test]
    async fn test_tls13_stream_rejects_empty_record_and_post_hs_record_floods() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // 1. 33 consecutive empty 0x17 application_data records must fail with InvalidData.
        let (cli1, mut srv1) = tokio::io::duplex(65_536);
        let s_sec = vec![0x33u8; 32];
        let c_sec = vec![0x44u8; 32];
        let (srv_cip, srv_iv) = derive_traffic_keys(Tls13Suite::Aes128GcmSha256, &s_sec).unwrap();
        let (r_cip, r_iv) = derive_traffic_keys(Tls13Suite::Aes128GcmSha256, &s_sec).unwrap();
        let (w_cip, w_iv) = derive_traffic_keys(Tls13Suite::Aes128GcmSha256, &c_sec).unwrap();
        let mut tls1 = Tls13Stream::from_traffic_keys(
            cli1,
            Tls13Suite::Aes128GcmSha256,
            (r_cip, r_iv, Zeroizing::new(s_sec.clone())),
            (w_cip, w_iv, Zeroizing::new(c_sec.clone())),
            MAX_TLS_PLAINTEXT,
        );
        let mut seq1 = 0u64;
        let mut flood1 = Vec::new();
        for _ in 0..33 {
            encrypt_tls13_record_into(&srv_cip, &srv_iv, &mut seq1, 0x17, &[], &mut flood1)
                .unwrap();
        }
        srv1.write_all(&flood1).await.unwrap();
        let mut buf = [0u8; 16];
        let err1 = tls1.read(&mut buf).await.unwrap_err();
        assert_eq!(err1.kind(), io::ErrorKind::InvalidData);

        // 2. 129 consecutive 1-byte fragmented 0x16 post-handshake records must fail with InvalidData.
        let (cli2, mut srv2) = tokio::io::duplex(65_536);
        let (srv_cip2, srv_iv2) = derive_traffic_keys(Tls13Suite::Aes128GcmSha256, &s_sec).unwrap();
        let (r_cip2, r_iv2) = derive_traffic_keys(Tls13Suite::Aes128GcmSha256, &s_sec).unwrap();
        let (w_cip2, w_iv2) = derive_traffic_keys(Tls13Suite::Aes128GcmSha256, &c_sec).unwrap();
        let mut tls2 = Tls13Stream::from_traffic_keys(
            cli2,
            Tls13Suite::Aes128GcmSha256,
            (r_cip2, r_iv2, Zeroizing::new(s_sec)),
            (w_cip2, w_iv2, Zeroizing::new(c_sec)),
            MAX_TLS_PLAINTEXT,
        );
        let mut seq2 = 0u64;
        let mut flood2 = Vec::new();
        // Send a 4-byte header declaring a 500-byte NewSessionTicket, then 128 1-byte fragments.
        encrypt_tls13_record_into(
            &srv_cip2,
            &srv_iv2,
            &mut seq2,
            0x16,
            &[0x04, 0x00, 0x01, 0xf4],
            &mut flood2,
        )
        .unwrap();
        for _ in 0..128 {
            encrypt_tls13_record_into(&srv_cip2, &srv_iv2, &mut seq2, 0x16, &[0xaa], &mut flood2)
                .unwrap();
        }
        srv2.write_all(&flood2).await.unwrap();
        let err2 = tls2.read(&mut buf).await.unwrap_err();
        assert_eq!(err2.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn tls13_aes_gcm_rx_requests_key_update_and_enforces_hard_limit() {
        let s_sec0 = vec![0x51u8; 32];
        let c_sec0 = vec![0x62u8; 32];
        let (s_cip0, s_iv0) = derive_traffic_keys(Tls13Suite::Aes128GcmSha256, &s_sec0).unwrap();
        let (r_cip0, r_iv0) = derive_traffic_keys(Tls13Suite::Aes128GcmSha256, &s_sec0).unwrap();
        let (w_cip0, w_iv0) = derive_traffic_keys(Tls13Suite::Aes128GcmSha256, &c_sec0).unwrap();
        let (c_cip0, c_iv0) = derive_traffic_keys(Tls13Suite::Aes128GcmSha256, &c_sec0).unwrap();

        let (cli, mut srv) = tokio::io::duplex(65_536);
        let mut tls = Tls13Stream::from_traffic_keys(
            cli,
            Tls13Suite::Aes128GcmSha256,
            (r_cip0, r_iv0, Zeroizing::new(s_sec0.clone())),
            (w_cip0, w_iv0, Zeroizing::new(c_sec0.clone())),
            MAX_TLS_PLAINTEXT,
        );
        tls.read_seq = AES_GCM_KEY_UPDATE_SEQ - 1;

        // 1. Receiving record AES_GCM_KEY_UPDATE_SEQ-1 pushes read_seq to threshold and flushes KeyUpdate(1).
        let mut s_seq = AES_GCM_KEY_UPDATE_SEQ - 1;
        let mut wire = Vec::new();
        encrypt_tls13_record_into(&s_cip0, &s_iv0, &mut s_seq, 0x17, b"hi", &mut wire).unwrap();
        srv.write_all(&wire).await.unwrap();
        let mut out = [0u8; 16];
        let n = tls.read(&mut out).await.unwrap();
        assert_eq!(&out[..n], b"hi");
        assert!(tls.rx_key_update_requested);

        let (_, hdr, mut pay) = read_tls_record_raw(&mut srv).await.unwrap();
        let mut c_seq = 0u64;
        let t = decrypt_tls13_record(&c_cip0, &c_iv0, &mut c_seq, &hdr, &mut pay).unwrap();
        assert_eq!(t, 0x16);
        assert_eq!(pay.as_slice(), &[0x18, 0x00, 0x00, 0x01, 0x01]);

        // 2. Peer KeyUpdate rotates RX key, resets read_seq and rx_key_update_requested.
        let mut ku_wire = Vec::new();
        encrypt_tls13_record_into(
            &s_cip0,
            &s_iv0,
            &mut s_seq,
            0x16,
            &[0x18, 0x00, 0x00, 0x01, 0x00],
            &mut ku_wire,
        )
        .unwrap();
        let s_sec1 = hkdf_expand_label(
            Tls13Suite::Aes128GcmSha256,
            &s_sec0,
            b"traffic upd",
            &[],
            32,
        )
        .unwrap();
        let (s_cip1, s_iv1) = derive_traffic_keys(Tls13Suite::Aes128GcmSha256, &s_sec1).unwrap();
        let mut s_seq1 = 0u64;
        encrypt_tls13_record_into(&s_cip1, &s_iv1, &mut s_seq1, 0x17, b"ok", &mut ku_wire).unwrap();
        srv.write_all(&ku_wire).await.unwrap();
        let n2 = tls.read(&mut out).await.unwrap();
        assert_eq!(&out[..n2], b"ok");
        assert!(!tls.rx_key_update_requested);
        assert_eq!(tls.read_seq, 1);

        // 3. If peer ignores KeyUpdate(1) and read_seq reaches AES_GCM_RX_HARD_LIMIT, fail closed.
        tls.read_seq = AES_GCM_RX_HARD_LIMIT;
        let mut s_seq_over = AES_GCM_RX_HARD_LIMIT;
        let mut over_wire = Vec::new();
        encrypt_tls13_record_into(
            &s_cip1,
            &s_iv1,
            &mut s_seq_over,
            0x17,
            b"late",
            &mut over_wire,
        )
        .unwrap();
        srv.write_all(&over_wire).await.unwrap();
        let err = tls.read(&mut out).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}
