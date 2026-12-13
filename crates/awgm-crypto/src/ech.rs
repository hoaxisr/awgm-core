use anyhow::{Context, Result, bail};
use base64::Engine;
use hkdf::Hkdf;
use sha2::{Digest, Sha256, Sha384};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::aead::{AEAD_NONCE_LEN, AEAD_TAG_LEN, AeadCipher};
use crate::random_bytes;

pub const ECH_VERSION: u16 = 0xfe0d;
pub const EXT_ECH: u16 = 0xfe0d;
pub const EXT_ECH_OUTER_EXTENSIONS: u16 = 0xfd00;

pub const HPKE_KEM_X25519_SHA256: u16 = 0x0020;
pub const HPKE_KDF_SHA256: u16 = 0x0001;
pub const HPKE_AEAD_AES_128_GCM: u16 = 0x0001;
pub const HPKE_AEAD_AES_256_GCM: u16 = 0x0002;
pub const HPKE_AEAD_CHACHA20_POLY1305: u16 = 0x0003;

const HPKE_VERSION_LABEL: &[u8] = b"HPKE-v1";
const KEM_SUITE_ID: [u8; 5] = [b'K', b'E', b'M', 0x00, 0x20];

fn labeled_extract(suite_id: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> [u8; 32] {
    let mut labeled_ikm = Zeroizing::new(Vec::with_capacity(
        HPKE_VERSION_LABEL.len() + suite_id.len() + label.len() + ikm.len(),
    ));
    labeled_ikm.extend_from_slice(HPKE_VERSION_LABEL);
    labeled_ikm.extend_from_slice(suite_id);
    labeled_ikm.extend_from_slice(label);
    labeled_ikm.extend_from_slice(ikm);
    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), &labeled_ikm);
    prk.into()
}

fn labeled_expand(
    suite_id: &[u8],
    prk: &[u8; 32],
    label: &[u8],
    info: &[u8],
    out_len: usize,
) -> Result<Vec<u8>> {
    let len_u16 = u16::try_from(out_len).map_err(|_| anyhow::anyhow!("HPKE expand too long"))?;
    let mut labeled_info = Vec::with_capacity(
        2 + HPKE_VERSION_LABEL.len() + suite_id.len() + label.len() + info.len(),
    );
    labeled_info.extend_from_slice(&len_u16.to_be_bytes());
    labeled_info.extend_from_slice(HPKE_VERSION_LABEL);
    labeled_info.extend_from_slice(suite_id);
    labeled_info.extend_from_slice(label);
    labeled_info.extend_from_slice(info);
    let hk = Hkdf::<Sha256>::from_prk(prk).map_err(|_| anyhow::anyhow!("invalid HPKE PRK"))?;
    let mut out = vec![0u8; out_len];
    hk.expand(&labeled_info, &mut out)
        .map_err(|_| anyhow::anyhow!("HPKE HKDF-SHA256 expand failed"))?;
    Ok(out)
}

fn hpke_suite_id(aead_id: u16) -> [u8; 10] {
    [
        b'H',
        b'P',
        b'K',
        b'E',
        (HPKE_KEM_X25519_SHA256 >> 8) as u8,
        (HPKE_KEM_X25519_SHA256 & 0xff) as u8,
        (HPKE_KDF_SHA256 >> 8) as u8,
        (HPKE_KDF_SHA256 & 0xff) as u8,
        (aead_id >> 8) as u8,
        (aead_id & 0xff) as u8,
    ]
}

fn aead_key_len(aead_id: u16) -> Result<usize> {
    match aead_id {
        HPKE_AEAD_AES_128_GCM => Ok(16),
        HPKE_AEAD_AES_256_GCM | HPKE_AEAD_CHACHA20_POLY1305 => Ok(32),
        other => bail!("unsupported HPKE AEAD id {other:#06x}"),
    }
}

fn make_hpke_cipher(aead_id: u16, key: &[u8]) -> Result<AeadCipher> {
    match aead_id {
        HPKE_AEAD_AES_128_GCM => {
            let k = Zeroizing::new(
                <[u8; 16]>::try_from(key).map_err(|_| anyhow::anyhow!("bad HPKE AES-128 key"))?,
            );
            Ok(AeadCipher::new_aes128_gcm(&k))
        }
        HPKE_AEAD_AES_256_GCM => {
            let k = Zeroizing::new(
                <[u8; 32]>::try_from(key).map_err(|_| anyhow::anyhow!("bad HPKE AES-256 key"))?,
            );
            Ok(AeadCipher::new_aes256_gcm(&k))
        }
        HPKE_AEAD_CHACHA20_POLY1305 => {
            let k = Zeroizing::new(
                <[u8; 32]>::try_from(key).map_err(|_| anyhow::anyhow!("bad HPKE ChaCha20 key"))?,
            );
            Ok(AeadCipher::new_chacha20_poly1305(&k))
        }
        other => bail!("unsupported HPKE AEAD id {other:#06x}"),
    }
}

/// RFC 9180 HPKE Base-Mode encryption context (`DHKEM(X25519, HKDF-SHA256)` + `HKDF-SHA256`).
/// Uses `awgm_crypto::aead::AeadCipher` so ARM64/x86_64 automatically get AWS-LC hardware ASM.
pub struct HpkeSenderContext {
    cipher: AeadCipher,
    base_nonce: Zeroizing<[u8; AEAD_NONCE_LEN]>,
    seq: u64,
}

impl HpkeSenderContext {
    /// Sets up an HPKE Base sender context with a fresh random X25519 ephemeral keypair.
    /// Returns `(enc_32bytes, sender_context)`.
    pub fn setup_base(
        recipient_pub: &[u8; 32],
        aead_id: u16,
        info: &[u8],
    ) -> Result<([u8; 32], Self)> {
        let mut eph_priv = Zeroizing::new([0u8; 32]);
        random_bytes(&mut *eph_priv)?;
        Self::setup_base_with_ephemeral(&eph_priv, recipient_pub, aead_id, info)
    }

    /// Deterministic HPKE Base sender setup (RFC 9180 §5.1.1) using a provided ephemeral X25519 scalar.
    pub fn setup_base_with_ephemeral(
        eph_priv: &[u8; 32],
        recipient_pub: &[u8; 32],
        aead_id: u16,
        info: &[u8],
    ) -> Result<([u8; 32], Self)> {
        let sk_e = StaticSecret::from(*eph_priv);
        let pk_e = PublicKey::from(&sk_e);
        let enc = pk_e.to_bytes();

        let pk_r = PublicKey::from(*recipient_pub);
        let dh = sk_e.diffie_hellman(&pk_r);
        if !dh.was_contributory() {
            bail!("non-contributory X25519 ECH/HPKE recipient public key");
        }

        let mut kem_context = [0u8; 64];
        kem_context[..32].copy_from_slice(&enc);
        kem_context[32..].copy_from_slice(recipient_pub);

        let eae_prk = Zeroizing::new(labeled_extract(
            &KEM_SUITE_ID,
            &[],
            b"eae_prk",
            dh.as_bytes(),
        ));
        let shared_secret_vec = Zeroizing::new(labeled_expand(
            &KEM_SUITE_ID,
            &eae_prk,
            b"shared_secret",
            &kem_context,
            32,
        )?);

        let ctx = Self::key_schedule_base(&shared_secret_vec, aead_id, info)?;
        Ok((enc, ctx))
    }

    fn key_schedule_base(shared_secret: &[u8], aead_id: u16, info: &[u8]) -> Result<Self> {
        let suite_id = hpke_suite_id(aead_id);
        let nk = aead_key_len(aead_id)?;

        let psk_id_hash = labeled_extract(&suite_id, &[], b"psk_id_hash", &[]);
        let info_hash = labeled_extract(&suite_id, &[], b"info_hash", info);

        let mut ks_context = [0u8; 65];
        ks_context[0] = 0x00; // mode_base
        ks_context[1..33].copy_from_slice(&psk_id_hash);
        ks_context[33..65].copy_from_slice(&info_hash);

        let secret = Zeroizing::new(labeled_extract(&suite_id, shared_secret, b"secret", &[]));
        let key = Zeroizing::new(labeled_expand(&suite_id, &secret, b"key", &ks_context, nk)?);
        let nonce_vec = Zeroizing::new(labeled_expand(
            &suite_id,
            &secret,
            b"base_nonce",
            &ks_context,
            AEAD_NONCE_LEN,
        )?);
        let mut base_nonce = Zeroizing::new([0u8; AEAD_NONCE_LEN]);
        base_nonce.copy_from_slice(&nonce_vec);

        let cipher = make_hpke_cipher(aead_id, &key)?;
        Ok(Self {
            cipher,
            base_nonce,
            seq: 0,
        })
    }

    fn current_nonce(&self) -> [u8; AEAD_NONCE_LEN] {
        let mut nonce = *self.base_nonce;
        let seq_be = self.seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq_be[i];
        }
        nonce
    }

    /// Seals `plaintext` with `aad` and advances the HPKE sequence number (used for initial CH
    /// at `seq=0` and optional second CH after HelloRetryRequest at `seq=1`).
    pub fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        if self.seq == u64::MAX {
            bail!("HPKE sequence number overflow");
        }
        let nonce = self.current_nonce();
        let mut out = Vec::with_capacity(plaintext.len() + AEAD_TAG_LEN);
        out.extend_from_slice(plaintext);
        let tag = self.cipher.seal_in_place_detached(&nonce, aad, &mut out)?;
        out.extend_from_slice(&tag);
        self.seq += 1;
        Ok(out)
    }

    /// Opens `ciphertext || tag` with `aad` and advances sequence number (used for unit/E2E tests).
    #[cfg(test)]
    pub fn open(&mut self, aad: &[u8], ciphertext_and_tag: &[u8]) -> Result<Vec<u8>> {
        if ciphertext_and_tag.len() < AEAD_TAG_LEN {
            bail!("HPKE ciphertext shorter than tag");
        }
        if self.seq == u64::MAX {
            bail!("HPKE sequence number overflow");
        }
        let nonce = self.current_nonce();
        let split = ciphertext_and_tag.len() - AEAD_TAG_LEN;
        let mut plain = ciphertext_and_tag[..split].to_vec();
        let mut tag = [0u8; AEAD_TAG_LEN];
        tag.copy_from_slice(&ciphertext_and_tag[split..]);
        self.cipher
            .open_in_place_detached(&nonce, aad, &mut plain, &tag)?;
        self.seq += 1;
        Ok(plain)
    }
}

/// Recipient-side HPKE Base setup (used to verify ECH roundtrip in tests).
#[cfg(test)]
pub fn hpke_setup_base_recipient(
    enc: &[u8; 32],
    recipient_priv: &[u8; 32],
    aead_id: u16,
    info: &[u8],
) -> Result<HpkeSenderContext> {
    let sk_r = StaticSecret::from(*recipient_priv);
    let pk_r = PublicKey::from(&sk_r).to_bytes();
    let pk_e = PublicKey::from(*enc);
    let dh = sk_r.diffie_hellman(&pk_e);
    if !dh.was_contributory() {
        bail!("non-contributory X25519 enc");
    }
    let mut kem_context = [0u8; 64];
    kem_context[..32].copy_from_slice(enc);
    kem_context[32..].copy_from_slice(&pk_r);
    let eae_prk = labeled_extract(&KEM_SUITE_ID, &[], b"eae_prk", dh.as_bytes());
    let shared_secret_vec =
        labeled_expand(&KEM_SUITE_ID, &eae_prk, b"shared_secret", &kem_context, 32)?;
    HpkeSenderContext::key_schedule_base(&shared_secret_vec, aead_id, info)
}

// ---- RFC 9849 ECHConfigList parsing & selection ----

#[derive(Debug, Clone)]
pub struct EchCipherSuite {
    pub kdf_id: u16,
    pub aead_id: u16,
}

#[derive(Debug, Clone)]
pub struct ParsedEchConfig {
    /// Exact serialized `ECHConfig` (`version(2) || length(2) || contents`) used in HPKE info.
    pub raw_config: Vec<u8>,
    pub config_id: u8,
    pub kem_id: u16,
    pub public_key: [u8; 32],
    pub selected_suite: EchCipherSuite,
    pub maximum_name_length: u8,
    pub public_name: String,
}

impl ParsedEchConfig {
    /// Returns the exact HPKE `info` parameter (`b"tls ech\0" || raw_config`, RFC 9849 §6.1).
    pub fn hpke_info(&self) -> Vec<u8> {
        let mut info = Vec::with_capacity(8 + self.raw_config.len());
        info.extend_from_slice(b"tls ech\0");
        info.extend_from_slice(&self.raw_config);
        info
    }
}

/// Decodes an `ECHConfigList` from raw base64, PEM (`-----BEGIN ECH CONFIGS-----`),
/// or multi-line sing-box string arrays.
pub fn decode_ech_config_list_text(text: &str) -> Result<Vec<u8>> {
    // RFC 9849 `ECHConfigList` has a 2-byte `u16` length prefix (max 65,537 wire bytes -> <= 87,384 b64 chars).
    const MAX_ECH_B64_CHARS: usize = 87_384;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        bail!("empty ECH config text");
    }
    let mut b64 = String::new();
    if trimmed.contains("-----BEGIN ") {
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
            if inside {
                if b64.len().saturating_add(l.len()) > MAX_ECH_B64_CHARS {
                    bail!("ECHConfigList base64 exceeds RFC 9849 maximum size");
                }
                b64.push_str(l);
            }
        }
    } else {
        for ch in trimmed.chars() {
            if ch.is_ascii_whitespace() {
                continue;
            }
            if b64.len() >= MAX_ECH_B64_CHARS {
                bail!("ECHConfigList base64 exceeds RFC 9849 maximum size");
            }
            b64.push(ch);
        }
    }
    if b64.is_empty() {
        bail!("empty ECH config base64");
    }
    let wire = base64::engine::general_purpose::STANDARD
        .decode(&b64)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(&b64))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(&b64))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&b64))
        .context("invalid base64 in ECHConfigList")?;
    // Validate structurally before returning
    let _ = select_ech_config(&wire)?;
    Ok(wire)
}

/// Parses an RFC 9849 wire `ECHConfigList` and selects the first supported `ECHConfig`
/// (`version == 0xfe0d`, `kem_id == DHKEM(X25519, HKDF-SHA256)`, `kdf_id == HKDF-SHA256`,
/// `aead_id in {AES-128-GCM, AES-256-GCM, ChaCha20Poly1305}`).
pub fn select_ech_config(wire: &[u8]) -> Result<ParsedEchConfig> {
    if wire.len() < 2 {
        bail!("ECHConfigList too short");
    }
    let list_len = u16::from_be_bytes([wire[0], wire[1]]) as usize;
    if list_len == 0 || 2 + list_len != wire.len() {
        bail!(
            "ECHConfigList length mismatch (declared {list_len}, actual {})",
            wire.len().saturating_sub(2)
        );
    }

    let mut pos = 2usize;
    let mut selected: Option<ParsedEchConfig> = None;
    while pos < wire.len() {
        if pos + 4 > wire.len() {
            bail!("truncated ECHConfig header");
        }
        let cfg_start = pos;
        let version = u16::from_be_bytes([wire[pos], wire[pos + 1]]);
        let cfg_len = u16::from_be_bytes([wire[pos + 2], wire[pos + 3]]) as usize;
        pos += 4;
        if pos + cfg_len > wire.len() {
            bail!("truncated ECHConfig body");
        }
        let contents = &wire[pos..pos + cfg_len];
        let raw_config = &wire[cfg_start..pos + cfg_len];
        pos += cfg_len;

        if version != ECH_VERSION {
            continue;
        }
        if let Some(parsed) = parse_ech_config_contents(raw_config, contents)?
            && selected.is_none()
        {
            selected = Some(parsed);
        }
    }
    selected.ok_or_else(|| anyhow::anyhow!("no supported ECHConfig found in ECHConfigList"))
}

fn parse_ech_config_contents(
    raw_config: &[u8],
    contents: &[u8],
) -> Result<Option<ParsedEchConfig>> {
    let mut p = 0usize;
    if contents.len() < 1 + 2 + 2 {
        bail!("ECHConfigContents too short");
    }
    let config_id = contents[p];
    p += 1;
    let kem_id = u16::from_be_bytes([contents[p], contents[p + 1]]);
    p += 2;
    let pk_len = u16::from_be_bytes([contents[p], contents[p + 1]]) as usize;
    p += 2;
    if pk_len == 0 || p + pk_len + 2 > contents.len() {
        bail!("invalid ECHConfig public_key");
    }
    let pk_slice = &contents[p..p + pk_len];
    p += pk_len;

    let suites_len = u16::from_be_bytes([contents[p], contents[p + 1]]) as usize;
    p += 2;
    if suites_len == 0 || !suites_len.is_multiple_of(4) || p + suites_len + 2 > contents.len() {
        bail!("invalid ECHConfig cipher_suites length");
    }
    let mut selected_suite: Option<EchCipherSuite> = None;
    let suites_end = p + suites_len;
    while p < suites_end {
        let kdf_id = u16::from_be_bytes([contents[p], contents[p + 1]]);
        let aead_id = u16::from_be_bytes([contents[p + 2], contents[p + 3]]);
        p += 4;
        if selected_suite.is_none()
            && kdf_id == HPKE_KDF_SHA256
            && matches!(
                aead_id,
                HPKE_AEAD_AES_128_GCM | HPKE_AEAD_AES_256_GCM | HPKE_AEAD_CHACHA20_POLY1305
            )
        {
            selected_suite = Some(EchCipherSuite { kdf_id, aead_id });
        }
    }

    let maximum_name_length = contents[p];
    p += 1;
    let name_len = contents[p] as usize;
    p += 1;
    if name_len == 0 || p + name_len + 2 > contents.len() {
        bail!("invalid ECHConfig public_name");
    }
    let public_name_bytes = &contents[p..p + name_len];
    p += name_len;

    let exts_len = u16::from_be_bytes([contents[p], contents[p + 1]]) as usize;
    p += 2;
    if p + exts_len != contents.len() {
        bail!("invalid ECHConfig extensions length");
    }
    // RFC 9849 §4 / §4.2: validate full extensions framing, reject duplicate extension types,
    // and skip the config only after validating the entire extensions block if any unrecognized
    // mandatory extension (MSB set) is present.
    let mut ep = p;
    let exts_end = p + exts_len;
    let mut seen_exts = (exts_len > 0).then(std::collections::HashSet::new);
    let mut has_mandatory_ext = false;
    while ep < exts_end {
        if ep + 4 > exts_end {
            bail!("truncated ECHConfig extension");
        }
        let ext_type = u16::from_be_bytes([contents[ep], contents[ep + 1]]);
        let ext_len = u16::from_be_bytes([contents[ep + 2], contents[ep + 3]]) as usize;
        ep += 4;
        if ep + ext_len > exts_end {
            bail!("truncated ECHConfig extension body");
        }
        if let Some(seen) = seen_exts.as_mut()
            && !seen.insert(ext_type)
        {
            bail!("duplicate ECHConfig extension type {ext_type:#06x}");
        }
        ep += ext_len;
        if (ext_type & 0x8000) != 0 {
            has_mandatory_ext = true;
        }
    }
    if has_mandatory_ext {
        return Ok(None);
    }

    if kem_id != HPKE_KEM_X25519_SHA256 || pk_slice.len() != 32 {
        return Ok(None);
    }
    let Some(suite) = selected_suite else {
        return Ok(None);
    };
    // RFC 9849 §4: ignore entries with invalid `public_name` instead of aborting the whole list.
    let Ok(public_name) = std::str::from_utf8(public_name_bytes) else {
        return Ok(None);
    };
    if validate_ech_public_name(public_name).is_err() {
        return Ok(None);
    }
    let public_name = public_name.to_string();
    let mut public_key = [0u8; 32];
    public_key.copy_from_slice(pk_slice);
    Ok(Some(ParsedEchConfig {
        raw_config: raw_config.to_vec(),
        config_id,
        kem_id,
        public_key,
        selected_suite: suite,
        maximum_name_length,
        public_name,
    }))
}

/// Validates RFC 9849 §4 `public_name`: must be a non-IP DNS hostname (labels 1..=63,
/// ASCII LDH without leading/trailing hyphens or empty/leading/trailing dots, total <= 253).
fn validate_ech_public_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 253
        || name.starts_with('.')
        || name.ends_with('.')
        || name.parse::<std::net::IpAddr>().is_ok()
    {
        bail!("invalid ECHConfig public_name '{name}'");
    }
    let mut last_label = "";
    for label in name.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            bail!("invalid DNS label '{label}' in ECHConfig public_name '{name}'");
        }
        last_label = label;
    }
    // RFC 9849 §4 / RFC 3696 §2: reject shorthand numeric IPv4 / all-numeric final TLD labels.
    if last_label.bytes().all(|b| b.is_ascii_digit()) {
        bail!("numeric final label in ECHConfig public_name '{name}'");
    }
    Ok(())
}

/// Computes the exact RFC 9849 §6.1.3 zero-padding length for `EncodedClientHelloInner`.
pub fn compute_ech_inner_padding(
    encoded_inner_len: usize,
    inner_sni_len: Option<usize>,
    maximum_name_length: u8,
) -> usize {
    let max_name = usize::from(maximum_name_length);
    let sni_pad = match inner_sni_len {
        Some(n) => max_name.saturating_sub(n),
        None => max_name + 9,
    };
    let after_sni = encoded_inner_len + sni_pad;
    let mod_pad = if after_sni == 0 {
        0
    } else {
        31 - ((after_sni - 1) % 32)
    };
    sni_pad + mod_pad
}

/// Encodes an RFC 9849 §5.1 `ClientHelloOuter` `encrypted_client_hello` (`0xfe0d`) extension body.
pub fn encode_ech_outer_extension(
    kdf_id: u16,
    aead_id: u16,
    config_id: u8,
    enc: &[u8],
    payload: &[u8],
) -> Result<Vec<u8>> {
    let enc_len = u16::try_from(enc.len())
        .map_err(|_| anyhow::anyhow!("ECH outer enc exceeds u16::MAX ({})", enc.len()))?;
    let payload_len = u16::try_from(payload.len())
        .map_err(|_| anyhow::anyhow!("ECH outer payload exceeds u16::MAX ({})", payload.len()))?;
    let total_len = 10usize
        .saturating_add(enc.len())
        .saturating_add(payload.len());
    if total_len > usize::from(u16::MAX) {
        bail!("ECH outer extension body exceeds u16::MAX ({total_len})");
    }
    let mut out = Vec::with_capacity(total_len);
    out.push(0x00); // ClientHelloType::outer
    out.extend_from_slice(&kdf_id.to_be_bytes());
    out.extend_from_slice(&aead_id.to_be_bytes());
    out.push(config_id);
    out.extend_from_slice(&enc_len.to_be_bytes());
    out.extend_from_slice(enc);
    out.extend_from_slice(&payload_len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Builds a browser-authentic GREASE ECH (`0xfe0d`) extension payload (RFC 9849 §6.2)
/// matching Chrome 131+ / Firefox wire shape (`32*k + 16` post-tag lengths) when real ECH is off.
pub fn build_grease_ech_extension() -> Result<Vec<u8>> {
    // Plaintext padded EncodedClientHelloInner lengths (multiples of 32); sealing adds 16B AEAD tag
    // -> post-tag payload lengths {144, 176, 208, 240}, all congruent to 16 (mod 32) per RFC 9849 §6.2.
    const PLAINTEXT_LENS: [usize; 4] = [128, 160, 192, 224];
    let mut rnd = [0u8; 2];
    random_bytes(&mut rnd)?;
    let config_id = rnd[0];
    let payload_len = PLAINTEXT_LENS[(rnd[1] as usize) % PLAINTEXT_LENS.len()] + AEAD_TAG_LEN;
    let mut enc = [0u8; 32];
    random_bytes(&mut enc)?;
    let mut payload = vec![0u8; payload_len];
    random_bytes(&mut payload)?;
    encode_ech_outer_extension(
        HPKE_KDF_SHA256,
        HPKE_AEAD_AES_128_GCM,
        config_id,
        &enc,
        &payload,
    )
}

fn tls13_hkdf_expand_label_ech(
    is_sha384: bool,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    len: usize,
) -> Result<Vec<u8>> {
    let len_u16 = u16::try_from(len)
        .map_err(|_| anyhow::anyhow!("ECH HKDF expand length {len} exceeds u16::MAX"))?;
    let full_label_len = u8::try_from(6usize.saturating_add(label.len()))
        .map_err(|_| anyhow::anyhow!("ECH HKDF label too long"))?;
    let context_len = u8::try_from(context.len())
        .map_err(|_| anyhow::anyhow!("ECH HKDF context length exceeds u8::MAX"))?;
    let mut info = Vec::with_capacity(2 + 1 + full_label_len as usize + 1 + context.len());
    info.extend_from_slice(&len_u16.to_be_bytes());
    info.push(full_label_len);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context_len);
    info.extend_from_slice(context);

    let mut out = vec![0u8; len];
    if is_sha384 {
        let hk = Hkdf::<Sha384>::from_prk(secret)
            .map_err(|_| anyhow::anyhow!("invalid SHA-384 PRK for ECH confirmation"))?;
        hk.expand(&info, &mut out)
            .map_err(|_| anyhow::anyhow!("HKDF-SHA384 ECH expand failed"))?;
    } else {
        let hk = Hkdf::<Sha256>::from_prk(secret)
            .map_err(|_| anyhow::anyhow!("invalid SHA-256 PRK for ECH confirmation"))?;
        hk.expand(&info, &mut out)
            .map_err(|_| anyhow::anyhow!("HKDF-SHA256 ECH expand failed"))?;
    }
    Ok(out)
}

/// Computes the 8-byte RFC 9849 §7.2 `accept_confirmation` (or `hrr ech accept confirmation`)
/// value from `client_hello_inner_random` and the modified transcript hash.
pub fn compute_ech_accept_confirmation(
    is_sha384: bool,
    client_hello_inner_random: &[u8; 32],
    transcript_hash: &[u8],
    is_hrr: bool,
) -> Result<[u8; 8]> {
    let expected_hash_len = if is_sha384 { 48 } else { 32 };
    if transcript_hash.len() != expected_hash_len {
        bail!(
            "ECH confirmation transcript_hash length {} != expected {expected_hash_len}",
            transcript_hash.len()
        );
    }
    let extract_secret = Zeroizing::new(if is_sha384 {
        let (prk, _) = Hkdf::<Sha384>::extract(Some(&[0u8; 48]), client_hello_inner_random);
        prk.to_vec()
    } else {
        let (prk, _) = Hkdf::<Sha256>::extract(Some(&[0u8; 32]), client_hello_inner_random);
        prk.to_vec()
    });
    let label: &[u8] = if is_hrr {
        b"hrr ech accept confirmation"
    } else {
        b"ech accept confirmation"
    };
    let val = tls13_hkdf_expand_label_ech(is_sha384, &extract_secret, label, transcript_hash, 8)?;
    let mut out = [0u8; 8];
    out.copy_from_slice(&val);
    Ok(out)
}

/// Verifies RFC 9849 §7.2 ECH acceptance in `ServerHello.random[24..32]` given the full
/// `ServerHello` handshake message (with 4-byte handshake header) and inner transcript prefix.
pub fn verify_server_hello_ech_confirmation(
    is_sha384: bool,
    client_hello_inner_random: &[u8; 32],
    inner_transcript_before_sh: &[u8],
    server_hello_hs_msg: &[u8],
) -> Result<bool> {
    if server_hello_hs_msg.len() < 4 + 2 + 32 {
        bail!("ServerHello handshake message too short for ECH confirmation");
    }
    let received_conf = &server_hello_hs_msg[4 + 2 + 24..4 + 2 + 32];
    let mut sh_zeroed = server_hello_hs_msg.to_vec();
    sh_zeroed[4 + 2 + 24..4 + 2 + 32].fill(0);

    let th: Vec<u8> = if is_sha384 {
        let mut h = Sha384::new();
        h.update(inner_transcript_before_sh);
        h.update(&sh_zeroed);
        h.finalize().to_vec()
    } else {
        let mut h = Sha256::new();
        h.update(inner_transcript_before_sh);
        h.update(&sh_zeroed);
        h.finalize().to_vec()
    };
    let expected =
        compute_ech_accept_confirmation(is_sha384, client_hello_inner_random, &th, false)?;
    Ok(bool::from(expected.ct_eq(received_conf)))
}

/// Verifies RFC 9849 §7.2.1 ECH acceptance in a `HelloRetryRequest` carrying an 8-byte
/// `encrypted_client_hello` (`0xfe0d`) extension.
pub fn verify_hrr_ech_confirmation(
    is_sha384: bool,
    client_hello_inner_random: &[u8; 32],
    inner_ch1_hs_msg: &[u8],
    hrr_hs_msg: &[u8],
    ech_ext_value_offset_in_hs: usize,
) -> Result<bool> {
    let Some(end) = ech_ext_value_offset_in_hs.checked_add(8) else {
        bail!("HRR ECH extension offset overflow");
    };
    if end > hrr_hs_msg.len() {
        bail!("HRR ECH extension offset out of bounds");
    }
    let received_conf = &hrr_hs_msg[ech_ext_value_offset_in_hs..end];
    let mut hrr_zeroed = hrr_hs_msg.to_vec();
    hrr_zeroed[ech_ext_value_offset_in_hs..end].fill(0);

    // RFC 8446 §4.4.1 synthetic message_hash(CH1_inner) || HRR_zeroed
    let th: Vec<u8> = if is_sha384 {
        let ch1_hash = Sha384::digest(inner_ch1_hs_msg);
        let mut h = Sha384::new();
        h.update([0xfe, 0x00, 0x00, 48]);
        h.update(ch1_hash);
        h.update(&hrr_zeroed);
        h.finalize().to_vec()
    } else {
        let ch1_hash = Sha256::digest(inner_ch1_hs_msg);
        let mut h = Sha256::new();
        h.update([0xfe, 0x00, 0x00, 32]);
        h.update(ch1_hash);
        h.update(&hrr_zeroed);
        h.finalize().to_vec()
    };
    let expected =
        compute_ech_accept_confirmation(is_sha384, client_hello_inner_random, &th, true)?;
    Ok(bool::from(expected.ct_eq(received_conf)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Exact official RFC 9180 Appendix A.1.1 test vector:
    /// DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM, Base mode.
    #[test]
    fn rfc9180_appendix_a1_1_hpke_base_vector() {
        let sk_e: [u8; 32] =
            hex::decode("52c4a758a802cd8b936eceea314432798d5baf2d7e9235dc084ab1b9cfa2f736")
                .unwrap()
                .try_into()
                .unwrap();
        let pk_r: [u8; 32] =
            hex::decode("3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d")
                .unwrap()
                .try_into()
                .unwrap();
        let sk_r: [u8; 32] =
            hex::decode("4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8")
                .unwrap()
                .try_into()
                .unwrap();
        let expected_enc =
            hex::decode("37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431")
                .unwrap();
        let info = hex::decode("4f6465206f6e2061204772656369616e2055726e").unwrap();
        let aad0 = hex::decode("436f756e742d30").unwrap();
        let pt = hex::decode("4265617574792069732074727574682c20747275746820626561757479").unwrap();
        let expected_ct0 = hex::decode(
            "f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a",
        )
        .unwrap();

        let (enc, mut sender) = HpkeSenderContext::setup_base_with_ephemeral(
            &sk_e,
            &pk_r,
            HPKE_AEAD_AES_128_GCM,
            &info,
        )
        .unwrap();
        assert_eq!(enc.as_slice(), expected_enc.as_slice());

        let ct0 = sender.seal(&aad0, &pt).unwrap();
        assert_eq!(ct0, expected_ct0);

        // Second message (`seq = 1`, exact RFC 9180 A.1.1 encryption #1 vector)
        let aad1 = hex::decode("436f756e742d31").unwrap();
        let expected_ct1 = hex::decode(
            "af2d7e9ac9ae7e270f46ba1f975be53c09f8d875bdc8535458c2494e8a6eab251c03d0c22a56b8ca42c2063b84",
        )
        .unwrap();
        let ct1 = sender.seal(&aad1, &pt).unwrap();
        assert_eq!(ct1, expected_ct1);

        // Third message (`seq = 2`, exact RFC 9180 A.1.1 encryption #2 vector)
        let aad2 = hex::decode("436f756e742d32").unwrap();
        let expected_ct2 = hex::decode(
            "498dfcabd92e8acedc281e85af1cb4e3e31c7dc394a1ca20e173cb72516491588d96a19ad4a683518973dcc180",
        )
        .unwrap();
        let ct2 = sender.seal(&aad2, &pt).unwrap();
        assert_eq!(ct2, expected_ct2);

        // Recipient opens all three messages in sequence
        let mut recipient =
            hpke_setup_base_recipient(&enc, &sk_r, HPKE_AEAD_AES_128_GCM, &info).unwrap();
        assert_eq!(recipient.open(&aad0, &ct0).unwrap(), pt);
        assert_eq!(recipient.open(&aad1, &ct1).unwrap(), pt);
        assert_eq!(recipient.open(&aad2, &ct2).unwrap(), pt);
    }

    #[test]
    fn ech_config_list_parse_pem_padding_and_confirmation() {
        // Construct a valid RFC 9849 ECHConfigList with X25519 + HKDF-SHA256 + AES-128-GCM / ChaCha20
        let sk_r = [0x42u8; 32];
        let pk_r = PublicKey::from(&StaticSecret::from(sk_r)).to_bytes();
        let mut contents = Vec::new();
        contents.push(0x07); // config_id
        contents.extend_from_slice(&HPKE_KEM_X25519_SHA256.to_be_bytes());
        contents.extend_from_slice(&32u16.to_be_bytes());
        contents.extend_from_slice(&pk_r);
        contents.extend_from_slice(&8u16.to_be_bytes()); // 2 suites
        contents.extend_from_slice(&HPKE_KDF_SHA256.to_be_bytes());
        contents.extend_from_slice(&HPKE_AEAD_AES_128_GCM.to_be_bytes());
        contents.extend_from_slice(&HPKE_KDF_SHA256.to_be_bytes());
        contents.extend_from_slice(&HPKE_AEAD_CHACHA20_POLY1305.to_be_bytes());
        contents.push(64); // maximum_name_length
        let pub_name = b"cloudflare-ech.com";
        contents.push(pub_name.len() as u8);
        contents.extend_from_slice(pub_name);
        contents.extend_from_slice(&0u16.to_be_bytes()); // extensions len

        let mut cfg = Vec::new();
        cfg.extend_from_slice(&ECH_VERSION.to_be_bytes());
        cfg.extend_from_slice(&(contents.len() as u16).to_be_bytes());
        cfg.extend_from_slice(&contents);

        let mut list = Vec::new();
        list.extend_from_slice(&(cfg.len() as u16).to_be_bytes());
        list.extend_from_slice(&cfg);

        let pem = format!(
            "-----BEGIN ECH CONFIGS-----\n{}\n-----END ECH CONFIGS-----\n",
            base64::engine::general_purpose::STANDARD.encode(&list)
        );
        let decoded = decode_ech_config_list_text(&pem).unwrap();
        assert_eq!(decoded, list);

        let parsed = select_ech_config(&decoded).unwrap();
        assert_eq!(parsed.config_id, 0x07);
        assert_eq!(parsed.public_name, "cloudflare-ech.com");
        assert_eq!(parsed.maximum_name_length, 64);
        assert_eq!(parsed.selected_suite.aead_id, HPKE_AEAD_AES_128_GCM);

        // Padding formula checks (RFC 9849 §6.1.3)
        let pad1 = compute_ech_inner_padding(120, Some(21), 64);
        assert_eq!((120 + pad1) % 32, 0);
        let pad2 = compute_ech_inner_padding(120, None, 64);
        assert_eq!((120 + pad2) % 32, 0);
        assert!(pad2 >= 64 + 9);

        // ECH accept confirmation roundtrip
        let inner_rand = [0x99u8; 32];
        let inner_ch = b"\x01\x00\x00\x04test";
        let mut sh = vec![0u8; 4 + 2 + 32 + 1 + 2 + 1 + 2];
        sh[0] = 0x02;
        let body_len = (sh.len() - 4) as u32;
        sh[1] = ((body_len >> 16) & 0xff) as u8;
        sh[2] = ((body_len >> 8) & 0xff) as u8;
        sh[3] = (body_len & 0xff) as u8;
        let th_zeroed = {
            let mut h = Sha256::new();
            h.update(inner_ch);
            h.update(&sh);
            h.finalize().to_vec()
        };
        let conf = compute_ech_accept_confirmation(false, &inner_rand, &th_zeroed, false).unwrap();
        sh[4 + 2 + 24..4 + 2 + 32].copy_from_slice(&conf);
        assert!(verify_server_hello_ech_confirmation(false, &inner_rand, inner_ch, &sh).unwrap());
        sh[4 + 2 + 31] ^= 0x01;
        assert!(!verify_server_hello_ech_confirmation(false, &inner_rand, inner_ch, &sh).unwrap());

        // RFC 9849 §4 public_name validation (reject IPs, empty labels, leading/trailing dots/hyphens)
        assert!(validate_ech_public_name("cloudflare-ech.com").is_ok());
        assert!(validate_ech_public_name("1.2.3.4").is_err());
        assert!(validate_ech_public_name("127.1").is_err());
        assert!(validate_ech_public_name("2130706433").is_err());
        assert!(validate_ech_public_name("::1").is_err());
        assert!(validate_ech_public_name(".example.com").is_err());
        assert!(validate_ech_public_name("example..com").is_err());
        assert!(validate_ech_public_name("-bad.example.com").is_err());

        // RFC 9849 §6.2 GREASE ECH payload length must be 16 (mod 32)
        for _ in 0..16 {
            let ext = build_grease_ech_extension().unwrap();
            let enc_len = u16::from_be_bytes([ext[6], ext[7]]) as usize;
            let pay_off = 8 + enc_len;
            let pay_len = u16::from_be_bytes([ext[pay_off], ext[pay_off + 1]]) as usize;
            assert_eq!(
                pay_len % 32,
                16,
                "GREASE ECH payload len {pay_len} must be 16 mod 32"
            );
        }
        // Invalid transcript_hash length must fail cleanly
        assert!(compute_ech_accept_confirmation(false, &inner_rand, &[0u8; 16], false).is_err());

        // Oversized ECH outer extension body must return Err instead of panicking
        let huge = vec![0u8; usize::from(u16::MAX)];
        assert!(
            encode_ech_outer_extension(
                HPKE_KDF_SHA256,
                HPKE_AEAD_AES_128_GCM,
                1,
                &[0u8; 32],
                &huge
            )
            .is_err()
        );

        // RFC 9849 §4.2: duplicate ECHConfig extension types must be rejected
        let mut dup_contents = contents[..contents.len() - 2].to_vec();
        dup_contents.extend_from_slice(&8u16.to_be_bytes());
        dup_contents.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00]);
        let mut dup_cfg = Vec::new();
        dup_cfg.extend_from_slice(&ECH_VERSION.to_be_bytes());
        dup_cfg.extend_from_slice(&(dup_contents.len() as u16).to_be_bytes());
        dup_cfg.extend_from_slice(&dup_contents);
        let mut dup_list = Vec::new();
        dup_list.extend_from_slice(&(dup_cfg.len() as u16).to_be_bytes());
        dup_list.extend_from_slice(&dup_cfg);
        assert!(select_ech_config(&dup_list).is_err());

        // Trailing truncated entry after a valid first ECHConfig must fail full-list validation
        let mut bad_tail = Vec::new();
        let bad_tail_len = cfg.len() + 2;
        bad_tail.extend_from_slice(&(bad_tail_len as u16).to_be_bytes());
        bad_tail.extend_from_slice(&cfg);
        bad_tail.extend_from_slice(&[0xfe, 0x0d]);
        assert!(select_ech_config(&bad_tail).is_err());
    }
}
