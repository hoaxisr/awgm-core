use std::fmt;
use std::net::IpAddr;

use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit};
use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes128Gcm, Nonce};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::error::{DesyncError, Result};

/// Maximum number of split markers parsed from a single specification.
pub const MAX_SPLIT_MARKERS: usize = 16;

/// Maximum TLS ClientHello / QUIC CRYPTO reassembly buffer (8 KiB).
pub const MAX_QUIC_CRYPTO_REASM: usize = 8192;

/// Maximum number of TLS extensions recorded in a single ClientHello parse.
pub const MAX_TLS_EXTENSIONS: usize = 128;

/// Maximum number of TLS extensions scanned in a single ClientHello (DoS guard).
const MAX_TLS_EXTENSIONS_SCAN: usize = 512;

/// Maximum number of QUIC ACK ranges skipped in one ACK frame (DoS guard).
const MAX_QUIC_ACK_RANGES: u64 = 256;

/// RFC 9000 / RFC 9369 / draft-29 QUIC versions supported for Initial parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum QuicVersion {
    V1,
    V2,
    Draft29,
}

impl QuicVersion {
    pub const V1_WIRE: u32 = 0x0000_0001;
    pub const V2_WIRE: u32 = 0x6b33_43cf;
    pub const DRAFT29_WIRE: u32 = 0xff00_001d;

    pub fn from_u32(v: u32) -> Option<Self> {
        match v {
            Self::V1_WIRE => Some(Self::V1),
            Self::V2_WIRE => Some(Self::V2),
            Self::DRAFT29_WIRE => Some(Self::Draft29),
            _ => None,
        }
    }

    pub const fn to_u32(self) -> u32 {
        match self {
            Self::V1 => Self::V1_WIRE,
            Self::V2 => Self::V2_WIRE,
            Self::Draft29 => Self::DRAFT29_WIRE,
        }
    }

    /// Long-header 2-bit packet type field for Initial packets (RFC 9000 §17.2.2 vs RFC 9369 §3.2).
    pub const fn initial_packet_type(self) -> u8 {
        match self {
            Self::V2 => 1,
            Self::V1 | Self::Draft29 => 0,
        }
    }

    const fn initial_salt(self) -> &'static [u8; 20] {
        const SALT_V1: [u8; 20] = [
            0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8,
            0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
        ];
        const SALT_V2: [u8; 20] = [
            0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26,
            0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
        ];
        const SALT_D29: [u8; 20] = [
            0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97, 0x86, 0xf1, 0x9c, 0x61,
            0x11, 0xe0, 0x43, 0x90, 0xa8, 0x99,
        ];
        match self {
            Self::V1 => &SALT_V1,
            Self::V2 => &SALT_V2,
            Self::Draft29 => &SALT_D29,
        }
    }
}

/// Byte span of a single TLS record in a stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsRecordSpan {
    pub content_type: u8,
    pub version: u16,
    /// Full record range `[start, end)` including the 5-byte TLS record header.
    pub record_range: (usize, usize),
    /// Payload range `[start + 5, end)`.
    pub payload_range: (usize, usize),
}

/// Byte span of one TLS ClientHello extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsExtensionSpan {
    pub ext_type: u16,
    /// Offset of the 4-byte extension header `(type: u16, len: u16)` in the inspected buffer.
    pub ext_offset: usize,
    /// Range `[data_start, data_end)` of the extension's body.
    pub data_range: (usize, usize),
}

/// Extracted SNI (Server Name Indication) metadata and byte offsets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SniInfo {
    /// Lowercased ASCII hostname.
    pub host: String,
    /// Offset of the `server_name` (`0x0000`) extension header.
    pub extension_offset: usize,
    /// Byte range `[start, end)` of the hostname bytes in the inspected buffer.
    pub host_range: (usize, usize),
    /// Midpoint of the full hostname (`start + len / 2`, clamped to `start + 1` when len > 1).
    pub mid_host_offset: usize,
    /// Midpoint of the Second-Level Domain (SLD) label (Zapret2 `midsld`).
    pub mid_sld_offset: usize,
}

/// Parsed TLS ClientHello structure with exact byte positions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsClientHelloInfo {
    /// Outer TLS record range if parsed from a TLS record stream, or `(0, handshake_end)` for raw handshake.
    pub record_range: (usize, usize),
    /// Handshake message range `[hs_start, hs_end)` (`0x01` + 24-bit length + body).
    pub handshake_range: (usize, usize),
    /// Outer TLS record version (e.g. `0x0301`), or `0` for raw handshake (QUIC CRYPTO).
    pub record_version: u16,
    /// ClientHello legacy version field (usually `0x0303`).
    pub client_version: u16,
    /// Offset of the 2-byte extensions length prefix, if present.
    pub extensions_len_offset: Option<usize>,
    /// All parsed extensions in wire order (capped at [`MAX_TLS_EXTENSIONS`]).
    pub extensions: Vec<TlsExtensionSpan>,
    /// Extracted SNI extension details, if present.
    pub sni: Option<SniInfo>,
    /// True if TLS 1.3 `early_data` (`0x002a`) extension is present.
    pub has_early_data: bool,
    /// True if TLS 1.3 `encrypted_client_hello` (`0xfe0d`) extension is present.
    pub has_ech: bool,
    /// True if the full ClientHello handshake bytes were present in the input buffer.
    pub is_complete: bool,
}

/// Parsed HTTP/1.x request head and `Host` header byte offsets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequestInfo {
    pub method: String,
    /// Normalized lowercased host (without `:port` or trailing dot).
    pub host: String,
    /// Full `Host: ...` header line range (without trailing CRLF/LF).
    pub host_header_range: (usize, usize),
    /// Raw trimmed `Host` header value range (may include `:port`).
    pub raw_host_value_range: (usize, usize),
    /// Hostname-only byte range (excluding `:port`, and excluding IPv6 brackets if bracketed).
    pub host_name_range: (usize, usize),
    /// Byte offset immediately after `\r\n\r\n` or `\n\n`.
    pub headers_end: usize,
    /// Midpoint of the hostname.
    pub mid_host_offset: usize,
    /// Midpoint of the SLD label.
    pub mid_sld_offset: usize,
    /// True if this is a complete, bodyless, non-upgraded, non-pipelined `GET` or `HEAD` request.
    pub is_idempotent_bodyless: bool,
}

/// Semantic anchor used by Zapret2 / firc split markers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MarkerAnchor {
    /// Absolute 1-based/0-based byte offset from payload start (positive integer).
    Offset,
    /// Start of TLS SNI hostname (or HTTP Host name).
    Sni,
    /// Alias for `Sni` / HTTP Host start.
    Host,
    /// Midpoint of full hostname (`host_start + host_len / 2`).
    MidHost,
    /// Midpoint of the Second-Level Domain label (`midsld`).
    MidSld,
    /// Start of TLS `server_name` (`0x0000`) extension header (`sniext`).
    SniExt,
    /// End of hostname (`endhost`).
    EndHost,
    /// Offset of the TLS ClientHello 2-byte extensions length field (`extlen`).
    ExtLen,
}

/// One parsed split marker token (e.g., `1`, `midsld`, `sni+1`, `endhost-1`, `midhost`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SplitMarker {
    pub anchor: MarkerAnchor,
    pub delta: i32,
}

impl SplitMarker {
    pub const fn offset(pos: u16) -> Self {
        Self {
            anchor: MarkerAnchor::Offset,
            delta: pos as i32,
        }
    }

    pub const fn semantic(anchor: MarkerAnchor, delta: i32) -> Self {
        Self { anchor, delta }
    }
}

impl fmt::Display for SplitMarker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.anchor == MarkerAnchor::Offset {
            return write!(f, "{}", self.delta);
        }
        let name = match self.anchor {
            MarkerAnchor::Offset => "",
            MarkerAnchor::Sni => "sni",
            MarkerAnchor::Host => "host",
            MarkerAnchor::MidHost => "midhost",
            MarkerAnchor::MidSld => "midsld",
            MarkerAnchor::SniExt => "sniext",
            MarkerAnchor::EndHost => "endhost",
            MarkerAnchor::ExtLen => "extlen",
        };
        if self.delta > 0 {
            write!(f, "{name}+{}", self.delta)
        } else if self.delta < 0 {
            write!(f, "{name}{}", self.delta)
        } else {
            f.write_str(name)
        }
    }
}

/// Derived QUIC Initial encryption & header protection keys (RFC 9001 §5.2).
#[derive(Clone)]
pub struct QuicInitialKeys {
    pub key: [u8; 16],
    pub iv: [u8; 12],
    pub hp: [u8; 16],
}

impl fmt::Debug for QuicInitialKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuicInitialKeys")
            .field("key", &"<redacted>")
            .field("iv", &"<redacted>")
            .field("hp", &"<redacted>")
            .finish()
    }
}

/// Parsed QUIC Initial long header metadata.
#[derive(Debug, Clone)]
pub struct QuicInitialHeader {
    pub version: QuicVersion,
    pub dcid: Vec<u8>,
    pub scid: Vec<u8>,
    pub token: Vec<u8>,
    /// Byte offset where the encrypted Packet Number starts.
    pub pn_offset: usize,
    /// Total byte length of this QUIC Initial packet within the UDP datagram
    /// (may be smaller than the datagram if coalesced with Handshake/0-RTT packets).
    pub packet_len: usize,
    pub keys: QuicInitialKeys,
}

/// One QUIC `CRYPTO` (`0x06`) frame extracted from a decrypted Initial payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuicCryptoFrame {
    pub offset: usize,
    pub data: Vec<u8>,
}

/// Decrypted QUIC Initial packet contents.
#[derive(Debug, Clone)]
pub struct QuicInitialDecrypted {
    pub header: QuicInitialHeader,
    pub packet_number: u64,
    pub pn_len: usize,
    pub plaintext: Vec<u8>,
    pub crypto_frames: Vec<QuicCryptoFrame>,
    /// Non-CRYPTO, non-PADDING frames (e.g., PING, ACK, CONNECTION_CLOSE) preserved for re-sealing.
    pub other_frames: Vec<u8>,
    /// True if an unrecognized trailing frame type was encountered (callers must not rewrite).
    pub has_unknown_frames: bool,
}

/// Stateful reassembler for single- or multi-packet QUIC Initial `CRYPTO` streams.
#[derive(Debug, Clone)]
pub struct QuicCryptoReassembler {
    buf: Vec<u8>,
    got: Vec<u8>,
    contiguous: usize,
    expected_len: Option<usize>,
}

impl Default for QuicCryptoReassembler {
    fn default() -> Self {
        Self::new()
    }
}

impl QuicCryptoReassembler {
    pub fn new() -> Self {
        Self {
            buf: vec![0u8; MAX_QUIC_CRYPTO_REASM],
            got: vec![0u8; MAX_QUIC_CRYPTO_REASM / 8],
            contiguous: 0,
            expected_len: None,
        }
    }

    pub fn reset(&mut self) {
        self.buf.fill(0);
        self.got.fill(0);
        self.contiguous = 0;
        self.expected_len = None;
    }

    /// Feeds one `CRYPTO` frame `(offset, data)` into the reassembly buffer.
    ///
    /// Returns `Ok(true)` once a complete TLS ClientHello handshake has been assembled,
    /// `Ok(false)` if more bytes are still needed, or `Err` on malformed/oversized data.
    pub fn add_crypto_frame(&mut self, offset: usize, data: &[u8]) -> Result<bool> {
        let end = offset
            .checked_add(data.len())
            .ok_or_else(|| DesyncError::Parse("QUIC CRYPTO offset overflow".into()))?;
        if end > MAX_QUIC_CRYPTO_REASM {
            return Err(DesyncError::Parse(format!(
                "QUIC CRYPTO frame exceeds {MAX_QUIC_CRYPTO_REASM} byte cap"
            )));
        }
        if !data.is_empty() {
            self.buf[offset..end].copy_from_slice(data);
            for i in offset..end {
                self.got[i >> 3] |= 1u8 << (i & 7);
            }
        }
        while self.contiguous < MAX_QUIC_CRYPTO_REASM
            && ((self.got[self.contiguous >> 3] >> (self.contiguous & 7)) & 1) != 0
        {
            self.contiguous += 1;
        }
        if self.contiguous < 4 {
            return Ok(false);
        }
        if self.buf[0] != 0x01 {
            return Err(DesyncError::Parse(format!(
                "unexpected TLS handshake type 0x{:02x} in QUIC CRYPTO",
                self.buf[0]
            )));
        }
        let body_len =
            ((self.buf[1] as usize) << 16) | ((self.buf[2] as usize) << 8) | (self.buf[3] as usize);
        let total = 4usize
            .checked_add(body_len)
            .ok_or_else(|| DesyncError::Parse("QUIC ClientHello length overflow".into()))?;
        if total > MAX_QUIC_CRYPTO_REASM {
            return Err(DesyncError::Parse(format!(
                "QUIC ClientHello length {total} exceeds {MAX_QUIC_CRYPTO_REASM} byte cap"
            )));
        }
        self.expected_len = Some(total);
        Ok(self.contiguous >= total)
    }

    /// Feeds all `CRYPTO` frames from a decrypted QUIC Initial packet.
    pub fn add_decrypted_initial(&mut self, dec: &QuicInitialDecrypted) -> Result<bool> {
        for frame in &dec.crypto_frames {
            let _ = self.add_crypto_frame(frame.offset, &frame.data)?;
        }
        Ok(self.is_complete())
    }

    /// Returns `true` if a complete ClientHello handshake has been reassembled.
    pub fn is_complete(&self) -> bool {
        self.expected_len
            .is_some_and(|total| self.contiguous >= total)
    }

    /// Returns the complete reassembled ClientHello handshake bytes, if available.
    pub fn handshake_bytes(&self) -> Option<&[u8]> {
        let total = self.expected_len?;
        if self.contiguous >= total {
            self.buf.get(..total)
        } else {
            None
        }
    }

    /// Parses the reassembled ClientHello handshake and returns its metadata (including SNI).
    pub fn parse_client_hello(&self) -> Result<TlsClientHelloInfo> {
        let hs = self
            .handshake_bytes()
            .ok_or_else(|| DesyncError::Parse("QUIC ClientHello incomplete".into()))?;
        parse_tls_handshake_client_hello(hs)
    }
}

/* -------------------------------------------------------------------------- */
/*  Hostname / SLD helper                                                     */
/* -------------------------------------------------------------------------- */

pub(crate) const TWO_PART_SUFFIXES: &[&str] = &[
    "co.uk", "org.uk", "ac.uk", "gov.uk", "net.uk", "com.au", "net.au", "org.au", "co.jp", "ne.jp",
    "or.jp", "ac.jp", "com.br", "net.br", "org.br", "com.cn", "net.cn", "org.cn", "com.tr",
    "org.tr", "com.ua", "org.ua", "net.ua", "co.nz", "co.za", "co.kr", "co.in", "com.mx", "com.tw",
    "com.hk", "com.sg", "com.my", "com.ar", "com.pl", "org.ru", "net.ru", "pp.ru", "msk.ru",
    "spb.ru",
];

fn compute_mid_host_offset(host_start: usize, host_len: usize) -> usize {
    if host_len <= 1 {
        host_start
    } else {
        host_start.saturating_add(host_len / 2)
    }
}

/// Computes Zapret2-compatible `midsld` byte offset inside `host` starting at `host_start`.
pub fn compute_mid_sld_offset(host: &str, host_start: usize) -> usize {
    let trimmed = host.trim_end_matches('.');
    if trimmed.is_empty() {
        return host_start;
    }
    if trimmed.parse::<IpAddr>().is_ok() {
        return compute_mid_host_offset(host_start, trimmed.len());
    }

    // Collect `(label_start_rel, label_end_rel)` pairs without allocating (RFC 1035 max 127 labels).
    let bytes = trimmed.as_bytes();
    let mut labels = [(0usize, 0usize); 128];
    let mut n = 0usize;
    let mut start = 0usize;
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'.' {
            if n < labels.len() && idx > start {
                labels[n] = (start, idx);
                n += 1;
            }
            start = idx + 1;
        }
    }
    if n < labels.len() && start < bytes.len() {
        labels[n] = (start, bytes.len());
        n += 1;
    }
    if n == 0 {
        return host_start;
    }

    let sld_idx = if n == 1 {
        0
    } else if n >= 3 {
        let last_two_start = labels[n - 2].0;
        let tail = &trimmed[last_two_start..];
        let is_two_part = TWO_PART_SUFFIXES
            .iter()
            .any(|s| s.eq_ignore_ascii_case(tail));
        if is_two_part { n - 3 } else { n - 2 }
    } else {
        n - 2
    };

    let (ls, le) = labels[sld_idx];
    let len = le.saturating_sub(ls);
    host_start.saturating_add(ls).saturating_add(len / 2)
}

pub(crate) fn is_valid_hostname_bytes(b: &[u8]) -> bool {
    if b.is_empty() || b.len() > 253 {
        return false;
    }
    let trimmed = b.strip_suffix(b".").unwrap_or(b);
    if trimmed.is_empty() {
        return false;
    }
    for label in trimmed.split(|&c| c == b'.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label[0] == b'-' || label[label.len() - 1] == b'-' {
            return false;
        }
        if !label
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
        {
            return false;
        }
    }
    true
}

/* -------------------------------------------------------------------------- */
/*  TLS Record & ClientHello Parser (zero-panic)                              */
/* -------------------------------------------------------------------------- */

fn read_u16_be(buf: &[u8], off: usize) -> Option<u16> {
    let slice = buf.get(off..off.checked_add(2)?)?;
    Some(u16::from_be_bytes([slice[0], slice[1]]))
}

fn read_u24_be(buf: &[u8], off: usize) -> Option<usize> {
    let slice = buf.get(off..off.checked_add(3)?)?;
    Some(((slice[0] as usize) << 16) | ((slice[1] as usize) << 8) | (slice[2] as usize))
}

fn read_u32_be(buf: &[u8], off: usize) -> Option<u32> {
    let slice = buf.get(off..off.checked_add(4)?)?;
    Some(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Scans sequential TLS records from the start of `buf`, returning all complete record spans.
pub fn scan_tls_records(buf: &[u8]) -> Vec<TlsRecordSpan> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < buf.len() {
        let Some(&content_type) = buf.get(off) else {
            break;
        };
        if !matches!(content_type, 0x14..=0x17) {
            break;
        }
        let Some(version) = read_u16_be(buf, off + 1) else {
            break;
        };
        if !(0x0300..=0x0304).contains(&version) {
            break;
        }
        let Some(rec_len) = read_u16_be(buf, off + 3) else {
            break;
        };
        let payload_start = off + 5;
        let Some(record_end) = payload_start.checked_add(rec_len as usize) else {
            break;
        };
        if record_end > buf.len() {
            break;
        }
        out.push(TlsRecordSpan {
            content_type,
            version,
            record_range: (off, record_end),
            payload_range: (payload_start, record_end),
        });
        off = record_end;
        if out.len() >= 64 {
            break;
        }
    }
    out
}

/// Parses a TLS ClientHello from a raw TLS record byte slice (starting with `0x16`).
///
/// Zero-panic on any truncated, corrupted, or non-TLS input.
pub fn parse_tls_client_hello(buf: &[u8]) -> Result<TlsClientHelloInfo> {
    if buf.len() < 9 {
        return Err(DesyncError::Parse("TLS buffer too short".into()));
    }
    if buf[0] != 0x16 {
        return Err(DesyncError::Parse(format!(
            "not a TLS handshake record (type 0x{:02x})",
            buf[0]
        )));
    }
    let record_version =
        read_u16_be(buf, 1).ok_or_else(|| DesyncError::Parse("truncated TLS version".into()))?;
    if !(0x0300..=0x0304).contains(&record_version) {
        return Err(DesyncError::Parse(format!(
            "invalid TLS record version 0x{record_version:04x}"
        )));
    }
    let rec_len = read_u16_be(buf, 3)
        .ok_or_else(|| DesyncError::Parse("truncated TLS record length".into()))?
        as usize;
    if rec_len == 0 || rec_len > 16_384 + 2048 {
        return Err(DesyncError::Parse(format!(
            "invalid TLS record length {rec_len}"
        )));
    }
    let record_end = 5usize
        .checked_add(rec_len)
        .ok_or_else(|| DesyncError::Parse("TLS record length overflow".into()))?;

    let avail_end = record_end.min(buf.len());
    let hs_slice = buf
        .get(5..avail_end)
        .ok_or_else(|| DesyncError::Parse("missing TLS handshake bytes".into()))?;

    let mut info = parse_tls_handshake_at(hs_slice, 5)?;
    info.record_range = (0, avail_end);
    info.record_version = record_version;
    info.is_complete = info.is_complete && record_end <= buf.len();
    Ok(info)
}

/// Parses a bare TLS ClientHello handshake message (without the 5-byte TLS record header),
/// such as inside a QUIC Initial `CRYPTO` frame.
pub fn parse_tls_handshake_client_hello(hs: &[u8]) -> Result<TlsClientHelloInfo> {
    parse_tls_handshake_at(hs, 0)
}

fn parse_tls_handshake_at(hs: &[u8], base_offset: usize) -> Result<TlsClientHelloInfo> {
    if hs.len() < 4 {
        return Err(DesyncError::Parse("TLS handshake header truncated".into()));
    }
    if hs[0] != 0x01 {
        return Err(DesyncError::Parse(format!(
            "not a TLS ClientHello handshake (type 0x{:02x})",
            hs[0]
        )));
    }
    let hs_body_len = read_u24_be(hs, 1)
        .ok_or_else(|| DesyncError::Parse("truncated ClientHello length".into()))?;
    let hs_total = 4usize
        .checked_add(hs_body_len)
        .ok_or_else(|| DesyncError::Parse("ClientHello length overflow".into()))?;
    let mut is_complete = hs_total <= hs.len();
    let limit = hs_total.min(hs.len());

    // Minimum ClientHello body: version (2) + random (32) + session_id_len (1) = 35 bytes.
    if limit < 4 + 35 {
        return Err(DesyncError::Parse("ClientHello body truncated".into()));
    }
    let client_version =
        read_u16_be(hs, 4).ok_or_else(|| DesyncError::Parse("truncated client version".into()))?;

    let mut pos = 4 + 2 + 32; // after legacy_version + random
    let sid_len = *hs
        .get(pos)
        .ok_or_else(|| DesyncError::Parse("missing session_id length".into()))?
        as usize;
    pos = pos
        .checked_add(1)
        .and_then(|p| p.checked_add(sid_len))
        .ok_or_else(|| DesyncError::Parse("session_id overflow".into()))?;
    if pos > limit {
        return Err(DesyncError::Parse("session_id truncated".into()));
    }

    let cs_len = read_u16_be(hs, pos)
        .ok_or_else(|| DesyncError::Parse("missing cipher_suites length".into()))?
        as usize;
    if cs_len == 0 || !cs_len.is_multiple_of(2) {
        return Err(DesyncError::Parse(format!(
            "invalid cipher_suites length {cs_len}"
        )));
    }
    pos = pos
        .checked_add(2)
        .and_then(|p| p.checked_add(cs_len))
        .ok_or_else(|| DesyncError::Parse("cipher_suites overflow".into()))?;
    if pos > limit {
        return Err(DesyncError::Parse("cipher_suites truncated".into()));
    }

    let comp_len = *hs
        .get(pos)
        .ok_or_else(|| DesyncError::Parse("missing compression_methods length".into()))?
        as usize;
    if comp_len == 0 {
        return Err(DesyncError::Parse("empty compression_methods".into()));
    }
    pos = pos
        .checked_add(1)
        .and_then(|p| p.checked_add(comp_len))
        .ok_or_else(|| DesyncError::Parse("compression_methods overflow".into()))?;
    if pos > limit {
        return Err(DesyncError::Parse("compression_methods truncated".into()));
    }

    let mut extensions_len_offset = None;
    let mut extensions = Vec::new();
    let mut sni = None;
    let mut has_early_data = false;
    let mut has_ech = false;

    if pos < limit {
        if pos + 2 > limit {
            return Err(DesyncError::Parse("extensions length truncated".into()));
        }
        let ext_total = read_u16_be(hs, pos)
            .ok_or_else(|| DesyncError::Parse("extensions length missing".into()))?
            as usize;
        extensions_len_offset = Some(base_offset.saturating_add(pos));
        pos += 2;
        let ext_end = pos
            .checked_add(ext_total)
            .ok_or_else(|| DesyncError::Parse("extensions end overflow".into()))?;
        if ext_end > limit {
            is_complete = false;
        }
        let scan_end = ext_end.min(limit);
        let mut scanned = 0usize;

        while pos + 4 <= scan_end {
            if scanned >= MAX_TLS_EXTENSIONS_SCAN {
                is_complete = false;
                break;
            }
            scanned += 1;
            let ext_offset_rel = pos;
            let ext_type = read_u16_be(hs, pos).unwrap_or(0);
            let ext_len = read_u16_be(hs, pos + 2).unwrap_or(0) as usize;
            let data_start = pos + 4;
            let Some(data_end) = data_start.checked_add(ext_len) else {
                is_complete = false;
                break;
            };
            if data_end > scan_end {
                is_complete = false;
                break;
            }
            if extensions.len() < MAX_TLS_EXTENSIONS {
                extensions.push(TlsExtensionSpan {
                    ext_type,
                    ext_offset: base_offset.saturating_add(ext_offset_rel),
                    data_range: (
                        base_offset.saturating_add(data_start),
                        base_offset.saturating_add(data_end),
                    ),
                });
            }

            match ext_type {
                0x0000 if sni.is_none() => {
                    if let Some(parsed) =
                        parse_sni_extension(hs, ext_offset_rel, data_start, data_end, base_offset)
                    {
                        sni = Some(parsed);
                    }
                }
                0x002a => has_early_data = true,
                0xfe0d => has_ech = true,
                _ => {}
            }
            pos = data_end;
        }
        if pos != limit {
            is_complete = false;
        }
    }

    Ok(TlsClientHelloInfo {
        record_range: (base_offset, base_offset.saturating_add(limit)),
        handshake_range: (base_offset, base_offset.saturating_add(limit)),
        record_version: 0,
        client_version,
        extensions_len_offset,
        extensions,
        sni,
        has_early_data,
        has_ech,
        is_complete,
    })
}

fn parse_sni_extension(
    hs: &[u8],
    ext_offset_rel: usize,
    data_start: usize,
    data_end: usize,
    base_offset: usize,
) -> Option<SniInfo> {
    if data_start + 2 > data_end {
        return None;
    }
    let list_len = read_u16_be(hs, data_start)? as usize;
    let mut p = data_start + 2;
    let list_end = p.checked_add(list_len)?.min(data_end);
    while p + 3 <= list_end {
        let name_type = *hs.get(p)?;
        let name_len = read_u16_be(hs, p + 1)? as usize;
        let name_start = p + 3;
        let name_end = name_start.checked_add(name_len)?;
        if name_end > list_end {
            return None;
        }
        if name_type == 0 && name_len > 0 {
            let raw = hs.get(name_start..name_end)?;
            if !is_valid_hostname_bytes(raw) {
                return None;
            }
            let host = String::from_utf8(raw.to_vec()).ok()?.to_ascii_lowercase();
            let abs_start = base_offset.saturating_add(name_start);
            let abs_end = base_offset.saturating_add(name_end);
            let mid_host_offset = compute_mid_host_offset(abs_start, name_len);
            let mid_sld_offset = compute_mid_sld_offset(&host, abs_start);
            return Some(SniInfo {
                host,
                extension_offset: base_offset.saturating_add(ext_offset_rel),
                host_range: (abs_start, abs_end),
                mid_host_offset,
                mid_sld_offset,
            });
        }
        p = name_end;
    }
    None
}

/// Parses either a single-record or multi-record fragmented TLS ClientHello.
///
/// When the first TLS handshake record (`0x16`) holds a complete ClientHello, returns its
/// [`TlsClientHelloInfo`] with raw wire offsets directly. Otherwise, concatenates all leading
/// handshake records (`0x16`, up to 16 KiB — ignoring trailing `ChangeCipherSpec`/`ApplicationData`
/// records) and parses the reassembled handshake stream so SNI and extensions split across record
/// boundaries are still extracted (note: offsets in a reassembled result are relative to the
/// concatenated handshake bytes).
pub fn parse_tls_client_hello_any(buf: &[u8]) -> Option<TlsClientHelloInfo> {
    let single = parse_tls_client_hello(buf).ok();
    if let Some(ref info) = single
        && info.is_complete
    {
        return single;
    }
    let recs = scan_tls_records(buf);
    let hs_recs: Vec<&TlsRecordSpan> = recs.iter().take_while(|r| r.content_type == 0x16).collect();
    if hs_recs.len() < 2 {
        return single;
    }
    let mut combined = Vec::with_capacity(buf.len().min(16_384));
    for r in hs_recs {
        if let Some(p) = buf.get(r.payload_range.0..r.payload_range.1) {
            if combined.len().saturating_add(p.len()) > 16_384 {
                return single;
            }
            combined.extend_from_slice(p);
        }
    }
    parse_tls_handshake_client_hello(&combined).ok().or(single)
}

/// Checks whether `buf` contains one or more complete TLS handshake records forming exactly
/// one complete ClientHello without `early_data` (`0x002a`) and without trailing application data,
/// making it safe to replay across adaptive desync retries.
pub fn is_replayable_client_hello(buf: &[u8], max_buffer: usize) -> bool {
    if buf.is_empty() || buf.len() > max_buffer {
        return false;
    }
    let records = scan_tls_records(buf);
    if records.is_empty() {
        return false;
    }
    let last_end = records.last().map_or(0, |r| r.record_range.1);
    if last_end != buf.len() {
        return false;
    }
    if records.iter().any(|r| r.content_type != 0x16) {
        return false;
    }
    if records.len() == 1 {
        let Ok(info) = parse_tls_client_hello(buf) else {
            return false;
        };
        return info.is_complete
            && !info.has_early_data
            && info.handshake_range.1 == info.record_range.1;
    }
    // Multi-record ClientHello: concatenate handshake payload fragments and verify exact fit.
    let mut combined = Vec::with_capacity(buf.len());
    for r in &records {
        if let Some(payload) = buf.get(r.payload_range.0..r.payload_range.1) {
            combined.extend_from_slice(payload);
        }
    }
    let Ok(info) = parse_tls_handshake_client_hello(&combined) else {
        return false;
    };
    info.is_complete && !info.has_early_data && info.handshake_range.1 == combined.len()
}

/// Splits a single TLS ClientHello record into multiple valid TLS handshake records at `split_offsets`
/// (offsets relative to the start of `record`).
///
/// Offsets outside the TLS record payload `(5..record_end)` are ignored. If no valid split points
/// apply (or input is not a single complete TLS handshake record), returns `Ok(record.to_vec())`.
pub fn fragment_tls_record(record: &[u8], split_offsets: &[usize]) -> Result<Vec<u8>> {
    if record.len() < 6 || record[0] != 0x16 {
        return Err(DesyncError::Parse(
            "cannot TLS-fragment non-handshake record".into(),
        ));
    }
    let ver_hi = record[1];
    let ver_lo = record[2];
    if ver_hi != 0x03 || ver_lo > 0x04 {
        return Err(DesyncError::Parse("invalid TLS record version".into()));
    }
    let rec_len = read_u16_be(record, 3).unwrap_or(0) as usize;
    let rec_end = 5usize
        .checked_add(rec_len)
        .ok_or_else(|| DesyncError::Parse("TLS record length overflow".into()))?;
    if rec_end > record.len() || rec_len < 2 {
        return Err(DesyncError::Parse(
            "incomplete TLS record for fragmentation".into(),
        ));
    }

    let mut cuts: Vec<usize> = split_offsets
        .iter()
        .copied()
        .filter(|&o| o > 5 && o < rec_end)
        .collect();
    cuts.sort_unstable();
    cuts.dedup();
    if cuts.is_empty() {
        return Ok(record.to_vec());
    }

    let tail = &record[rec_end..];
    let mut out = Vec::with_capacity(record.len() + cuts.len() * 5);
    let mut cur = 5usize;
    for cut in cuts.into_iter().chain(std::iter::once(rec_end)) {
        if cut <= cur {
            continue;
        }
        let mut chunk_start = cur;
        while chunk_start < cut {
            let chunk_end = (chunk_start + 16_384).min(cut);
            let chunk_len = chunk_end - chunk_start;
            out.push(0x16);
            out.push(ver_hi);
            out.push(ver_lo);
            out.extend_from_slice(&(chunk_len as u16).to_be_bytes());
            out.extend_from_slice(&record[chunk_start..chunk_end]);
            chunk_start = chunk_end;
        }
        cur = cut;
    }
    out.extend_from_slice(tail);
    Ok(out)
}

/* -------------------------------------------------------------------------- */
/*  HTTP/1.x Host Parser (zero-panic)                                         */
/* -------------------------------------------------------------------------- */

const HTTP_METHODS: &[&[u8]] = &[
    b"GET", b"HEAD", b"POST", b"PUT", b"DELETE", b"OPTIONS", b"PATCH", b"CONNECT", b"TRACE",
];

fn find_header_end(buf: &[u8]) -> Option<(usize, usize)> {
    // Returns `(end_of_headers_before_sep, offset_after_sep)` across CRLF, LF, and mixed endings.
    for i in 0..buf.len() {
        if buf.get(i..i + 4) == Some(b"\r\n\r\n") {
            return Some((i, i + 4));
        }
        if buf.get(i..i + 3) == Some(b"\n\r\n") {
            return Some((i, i + 3));
        }
        if buf.get(i..i + 2) == Some(b"\n\n") {
            return Some((i, i + 2));
        }
    }
    None
}

/// Parses an HTTP/1.x request head, extracting the `Host` header and exact byte offsets.
///
/// Zero-panic on arbitrary binary or truncated input.
pub fn parse_http_request(buf: &[u8]) -> Result<HttpRequestInfo> {
    if buf.len() < 16 {
        return Err(DesyncError::Parse("HTTP request too short".into()));
    }
    let first_lf = buf
        .iter()
        .position(|&b| b == b'\n')
        .ok_or_else(|| DesyncError::Parse("missing HTTP request-line newline".into()))?;
    let req_line_end = if first_lf > 0 && buf[first_lf - 1] == b'\r' {
        first_lf - 1
    } else {
        first_lf
    };
    let req_line = &buf[..req_line_end];

    let sp1 = req_line
        .iter()
        .position(|&b| b == b' ')
        .ok_or_else(|| DesyncError::Parse("malformed HTTP request line".into()))?;
    let method_bytes = &req_line[..sp1];
    if !HTTP_METHODS.contains(&method_bytes) {
        return Err(DesyncError::Parse("unrecognized HTTP method".into()));
    }
    let rest = &req_line[sp1 + 1..];
    let sp2 = rest
        .iter()
        .rposition(|&b| b == b' ')
        .ok_or_else(|| DesyncError::Parse("missing HTTP version".into()))?;
    let version = &rest[sp2 + 1..];
    if !version.starts_with(b"HTTP/1.") || version.len() != 8 {
        return Err(DesyncError::Parse("unsupported HTTP version".into()));
    }

    let (hdr_block_end, headers_end) =
        find_header_end(buf).ok_or_else(|| DesyncError::Parse("incomplete HTTP headers".into()))?;

    struct HttpHostFound {
        host: String,
        header_range: (usize, usize),
        raw_value_range: (usize, usize),
        name_range: (usize, usize),
    }

    let mut pos = first_lf + 1;
    let mut host_found: Option<HttpHostFound> = None;
    let mut host_header_seen = false;
    let mut duplicate_host = false;
    let mut has_body_or_upgrade = false;

    while pos <= hdr_block_end && pos < buf.len() {
        let line_lf = buf[pos..]
            .iter()
            .position(|&b| b == b'\n')
            .map(|rel| pos + rel)
            .unwrap_or(buf.len());
        let line_end = if line_lf > pos && buf[line_lf - 1] == b'\r' {
            line_lf - 1
        } else {
            line_lf
        };
        if line_end == pos {
            break;
        }
        let line = &buf[pos..line_end];
        if let Some(colon) = line.iter().position(|&b| b == b':') {
            let name = &line[..colon];
            let mut val_start = pos + colon + 1;
            let mut val_end = line_end;
            while val_start < val_end && matches!(buf[val_start], b' ' | b'\t') {
                val_start += 1;
            }
            while val_end > val_start && matches!(buf[val_end - 1], b' ' | b'\t') {
                val_end -= 1;
            }

            if name.eq_ignore_ascii_case(b"host") {
                if host_header_seen {
                    duplicate_host = true;
                } else {
                    host_header_seen = true;
                    if val_start < val_end {
                        let val = &buf[val_start..val_end];
                        let (name_start, name_end) = split_http_host_port(val, val_start)?;
                        let host_bytes = &buf[name_start..name_end];
                        if host_bytes.is_empty()
                            || !host_bytes
                                .iter()
                                .all(|&c| c.is_ascii_graphic() && c != b'/' && c != b'@')
                        {
                            return Err(DesyncError::Parse("invalid HTTP Host header".into()));
                        }
                        let host = String::from_utf8(host_bytes.to_vec())
                            .map_err(|_| DesyncError::Parse("non-UTF8 HTTP Host".into()))?
                            .trim_end_matches('.')
                            .to_ascii_lowercase();
                        if host.is_empty() {
                            return Err(DesyncError::Parse("empty HTTP Host header".into()));
                        }
                        host_found = Some(HttpHostFound {
                            host,
                            header_range: (pos, line_end),
                            raw_value_range: (val_start, val_end),
                            name_range: (name_start, name_end),
                        });
                    }
                }
            } else if name.eq_ignore_ascii_case(b"transfer-encoding")
                || name.eq_ignore_ascii_case(b"upgrade")
            {
                has_body_or_upgrade = true;
            } else if name.eq_ignore_ascii_case(b"content-length") {
                let cl_str = std::str::from_utf8(&buf[val_start..val_end]).unwrap_or("");
                if cl_str.parse::<u64>().unwrap_or(1) > 0 {
                    has_body_or_upgrade = true;
                }
            }
        }
        if line_lf >= buf.len() {
            break;
        }
        pos = line_lf + 1;
    }

    let HttpHostFound {
        host,
        header_range: host_header_range,
        raw_value_range: raw_host_value_range,
        name_range: host_name_range,
    } = host_found.ok_or_else(|| DesyncError::Parse("HTTP Host header not found".into()))?;
    let host_len = host_name_range.1.saturating_sub(host_name_range.0);
    let mid_host_offset = compute_mid_host_offset(host_name_range.0, host_len);
    let mid_sld_offset = compute_mid_sld_offset(&host, host_name_range.0);
    let method = String::from_utf8_lossy(method_bytes).into_owned();
    let is_idempotent_bodyless = matches!(method.as_str(), "GET" | "HEAD")
        && !duplicate_host
        && !has_body_or_upgrade
        && headers_end == buf.len();

    Ok(HttpRequestInfo {
        method,
        host,
        host_header_range,
        raw_host_value_range,
        host_name_range,
        headers_end,
        mid_host_offset,
        mid_sld_offset,
        is_idempotent_bodyless,
    })
}

fn split_http_host_port(val: &[u8], val_start: usize) -> Result<(usize, usize)> {
    if val.is_empty() {
        return Err(DesyncError::Parse("empty HTTP Host value".into()));
    }
    if val[0] == b'[' {
        let close = val
            .iter()
            .position(|&b| b == b']')
            .ok_or_else(|| DesyncError::Parse("unclosed IPv6 bracket in Host".into()))?;
        if close <= 1 {
            return Err(DesyncError::Parse("empty IPv6 Host".into()));
        }
        return Ok((val_start + 1, val_start + close));
    }
    if let Some(colon) = val.iter().rposition(|&b| b == b':') {
        let port_part = &val[colon + 1..];
        if !port_part.is_empty() && port_part.iter().all(|b| b.is_ascii_digit()) {
            return Ok((val_start, val_start + colon));
        }
    }
    Ok((val_start, val_start + val.len()))
}

/// Checks whether `buf` is a bodyless, idempotent HTTP/1.x GET/HEAD request safe to replay.
pub fn is_replayable_http_request(buf: &[u8], max_buffer: usize) -> bool {
    if buf.is_empty() || buf.len() > max_buffer {
        return false;
    }
    parse_http_request(buf).is_ok_and(|info| info.is_idempotent_bodyless)
}

/* -------------------------------------------------------------------------- */
/*  Split Marker Parser & Resolver                                            */
/* -------------------------------------------------------------------------- */

/// Parses a comma-separated Zapret2 / firc split marker list (e.g. `"1,midsld"`, `"sni+1,endhost-1"`).
pub fn parse_split_markers(spec: &str) -> Result<Vec<SplitMarker>> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for raw_tok in trimmed.split(',') {
        let tok = raw_tok.trim();
        if tok.is_empty() {
            return Err(DesyncError::InvalidMarker(format!(
                "empty token in marker spec '{spec}'"
            )));
        }
        if out.len() >= MAX_SPLIT_MARKERS {
            return Err(DesyncError::InvalidMarker(format!(
                "too many split markers (max {MAX_SPLIT_MARKERS})"
            )));
        }
        out.push(parse_single_marker(tok)?);
    }
    Ok(out)
}

fn parse_single_marker(tok: &str) -> Result<SplitMarker> {
    if tok.bytes().all(|b| b.is_ascii_digit()) {
        let val: u16 = tok
            .parse()
            .map_err(|_| DesyncError::InvalidMarker(format!("invalid numeric offset '{tok}'")))?;
        if val == 0 {
            return Err(DesyncError::InvalidMarker(
                "numeric split offset must be >= 1".into(),
            ));
        }
        return Ok(SplitMarker::offset(val));
    }

    let (base, delta) = if let Some(idx) = tok.find(['+', '-']) {
        let (b, d_str) = tok.split_at(idx);
        let d: i32 = d_str
            .parse()
            .map_err(|_| DesyncError::InvalidMarker(format!("invalid marker delta '{tok}'")))?;
        if !(-65_535..=65_535).contains(&d) {
            return Err(DesyncError::InvalidMarker(format!(
                "marker delta out of range in '{tok}'"
            )));
        }
        (b, d)
    } else {
        (tok, 0)
    };

    let anchor = match base.to_ascii_lowercase().as_str() {
        "sni" => MarkerAnchor::Sni,
        "host" => MarkerAnchor::Host,
        "midhost" => MarkerAnchor::MidHost,
        "midsld" => MarkerAnchor::MidSld,
        "sniext" => MarkerAnchor::SniExt,
        "endhost" => MarkerAnchor::EndHost,
        "extlen" => MarkerAnchor::ExtLen,
        _ => {
            return Err(DesyncError::InvalidMarker(format!(
                "unknown split marker '{tok}'"
            )));
        }
    };
    Ok(SplitMarker::semantic(anchor, delta))
}

/// Anchors extracted from a TLS ClientHello or HTTP request for resolving split markers.
#[derive(Debug, Clone, Copy, Default)]
pub struct HostAnchors {
    pub host_start: Option<usize>,
    pub host_end: Option<usize>,
    pub mid_host: Option<usize>,
    pub mid_sld: Option<usize>,
    pub sni_ext: Option<usize>,
    pub ext_len: Option<usize>,
}

impl HostAnchors {
    pub fn from_tls(info: &TlsClientHelloInfo) -> Self {
        let (host_start, host_end, mid_host, mid_sld, sni_ext) = match &info.sni {
            Some(s) => (
                Some(s.host_range.0),
                Some(s.host_range.1),
                Some(s.mid_host_offset),
                Some(s.mid_sld_offset),
                Some(s.extension_offset),
            ),
            None => (None, None, None, None, None),
        };
        Self {
            host_start,
            host_end,
            mid_host,
            mid_sld,
            sni_ext,
            ext_len: info.extensions_len_offset,
        }
    }

    pub fn from_http(info: &HttpRequestInfo) -> Self {
        Self {
            host_start: Some(info.host_name_range.0),
            host_end: Some(info.host_name_range.1),
            mid_host: Some(info.mid_host_offset),
            mid_sld: Some(info.mid_sld_offset),
            sni_ext: None,
            ext_len: None,
        }
    }

    /// Inspects `payload` as TLS ClientHello first, then HTTP/1.x request.
    pub fn detect(payload: &[u8]) -> Self {
        if let Ok(tls) = parse_tls_client_hello(payload) {
            return Self::from_tls(&tls);
        }
        if let Ok(http) = parse_http_request(payload) {
            return Self::from_http(&http);
        }
        Self::default()
    }
}

/// Resolves `markers` against `anchors` and `payload_len` into strictly sorted, deduplicated
/// byte positions in `1..payload_len`.
pub fn resolve_split_positions(
    markers: &[SplitMarker],
    anchors: &HostAnchors,
    payload_len: usize,
) -> Vec<usize> {
    if payload_len <= 1 {
        return Vec::new();
    }
    let mut positions = Vec::with_capacity(markers.len());
    for m in markers {
        let base = match m.anchor {
            MarkerAnchor::Offset => {
                let pos = m.delta;
                if pos > 0 && (pos as usize) < payload_len {
                    positions.push(pos as usize);
                }
                continue;
            }
            MarkerAnchor::Sni | MarkerAnchor::Host => anchors.host_start,
            MarkerAnchor::MidHost => anchors.mid_host,
            MarkerAnchor::MidSld => anchors.mid_sld,
            MarkerAnchor::SniExt => anchors.sni_ext,
            MarkerAnchor::EndHost => anchors.host_end,
            MarkerAnchor::ExtLen => anchors.ext_len,
        };
        if let Some(b) = base
            && b <= payload_len
        {
            let shifted = (b as i128) + i128::from(m.delta);
            if shifted > 0
                && let Ok(pos) = usize::try_from(shifted)
                && pos < payload_len
            {
                positions.push(pos);
            }
        }
    }
    positions.sort_unstable();
    positions.dedup();
    positions
}

/* -------------------------------------------------------------------------- */
/*  QUIC Initial Varint, Key Derivation, Decrypt & Seal (zero-panic)          */
/* -------------------------------------------------------------------------- */

/// Reads a QUIC variable-length integer (RFC 9000 §16), returning `(value, bytes_consumed)`.
pub fn read_varint(buf: &[u8], off: usize) -> Option<(u64, usize)> {
    let first = *buf.get(off)?;
    let len = 1usize << (first >> 6);
    let end = off.checked_add(len)?;
    let slice = buf.get(off..end)?;
    let mut val = (first & 0x3f) as u64;
    for &b in &slice[1..] {
        val = (val << 8) | (b as u64);
    }
    Some((val, len))
}

/// Encodes a QUIC variable-length integer (RFC 9000 §16) into `out`.
pub fn write_varint(out: &mut Vec<u8>, v: u64) -> Result<()> {
    if v < (1u64 << 6) {
        out.push(v as u8);
    } else if v < (1u64 << 14) {
        out.push(0x40 | ((v >> 8) as u8));
        out.push(v as u8);
    } else if v < (1u64 << 30) {
        out.push(0x80 | ((v >> 24) as u8));
        out.push((v >> 16) as u8);
        out.push((v >> 8) as u8);
        out.push(v as u8);
    } else if v < (1u64 << 62) {
        let mut be = v.to_be_bytes();
        be[0] |= 0xc0;
        out.extend_from_slice(&be);
    } else {
        return Err(DesyncError::Parse("QUIC varint exceeds 62-bit max".into()));
    }
    Ok(())
}

fn hkdf_expand_label(prk: &Hkdf<Sha256>, label: &[u8], out: &mut [u8]) -> Result<()> {
    let full_len = 6usize + label.len();
    if full_len > 255 || out.len() > u16::MAX as usize {
        return Err(DesyncError::Crypto("invalid HKDF label length".into()));
    }
    let mut info = Vec::with_capacity(4 + full_len);
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    info.push(full_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0u8);
    prk.expand(&info, out)
        .map_err(|_| DesyncError::Crypto("HKDF-Expand-Label failed".into()))
}

/// Derives client Initial AEAD key, IV, and header protection key for `version` and `dcid`.
pub fn derive_quic_initial_keys(version: QuicVersion, dcid: &[u8]) -> Result<QuicInitialKeys> {
    let initial_prk = Hkdf::<Sha256>::new(Some(version.initial_salt()), dcid);
    let mut client_secret = [0u8; 32];
    hkdf_expand_label(&initial_prk, b"client in", &mut client_secret)?;

    let client_prk = Hkdf::<Sha256>::from_prk(&client_secret)
        .map_err(|_| DesyncError::Crypto("invalid client initial PRK".into()))?;
    let (k_lbl, iv_lbl, hp_lbl): (&[u8], &[u8], &[u8]) = match version {
        QuicVersion::V2 => (b"quicv2 key", b"quicv2 iv", b"quicv2 hp"),
        QuicVersion::V1 | QuicVersion::Draft29 => (b"quic key", b"quic iv", b"quic hp"),
    };

    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];
    let mut hp = [0u8; 16];
    hkdf_expand_label(&client_prk, k_lbl, &mut key)?;
    hkdf_expand_label(&client_prk, iv_lbl, &mut iv)?;
    hkdf_expand_label(&client_prk, hp_lbl, &mut hp)?;
    Ok(QuicInitialKeys { key, iv, hp })
}

fn aes128_hp_mask(hp_key: &[u8; 16], sample: &[u8]) -> Result<[u8; 16]> {
    let sample_arr: [u8; 16] = sample.try_into().map_err(|_| {
        DesyncError::Crypto("QUIC header protection sample must be 16 bytes".into())
    })?;
    let cipher = Aes128::new_from_slice(hp_key)
        .map_err(|_| DesyncError::Crypto("invalid AES-128 HP key".into()))?;
    let mut block = aes::Block::from(sample_arr);
    cipher.encrypt_block(&mut block);
    Ok(block.into())
}

fn quic_packet_nonce(iv: &[u8; 12], pn: u64) -> [u8; 12] {
    let mut nonce = *iv;
    let pn_bytes = pn.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= pn_bytes[i];
    }
    nonce
}

/// Parses a QUIC Initial long-header packet and derives its RFC 9001 / RFC 9369 Initial keys.
pub fn parse_quic_initial_header(dgram: &[u8]) -> Result<QuicInitialHeader> {
    if dgram.len() < 7 {
        return Err(DesyncError::Parse("QUIC datagram too short".into()));
    }
    let first = dgram[0];
    if (first & 0x80) == 0 {
        return Err(DesyncError::Parse("not a QUIC long-header packet".into()));
    }
    let version_raw =
        read_u32_be(dgram, 1).ok_or_else(|| DesyncError::Parse("truncated QUIC version".into()))?;
    let version = QuicVersion::from_u32(version_raw).ok_or_else(|| {
        DesyncError::Parse(format!("unsupported QUIC version 0x{version_raw:08x}"))
    })?;
    let pkt_type = (first >> 4) & 0x03;
    if pkt_type != version.initial_packet_type() {
        return Err(DesyncError::Parse(format!(
            "not a QUIC Initial packet (type {pkt_type})"
        )));
    }

    let mut p = 5usize;
    let dcid_len = *dgram
        .get(p)
        .ok_or_else(|| DesyncError::Parse("missing DCID length".into()))?
        as usize;
    p += 1;
    if dcid_len > 20 {
        return Err(DesyncError::Parse("QUIC DCID length > 20".into()));
    }
    let dcid = dgram
        .get(
            p..p.checked_add(dcid_len)
                .ok_or_else(|| DesyncError::Parse("DCID overflow".into()))?,
        )
        .ok_or_else(|| DesyncError::Parse("truncated QUIC DCID".into()))?
        .to_vec();
    p += dcid_len;

    let scid_len = *dgram
        .get(p)
        .ok_or_else(|| DesyncError::Parse("missing SCID length".into()))?
        as usize;
    p += 1;
    if scid_len > 20 {
        return Err(DesyncError::Parse("QUIC SCID length > 20".into()));
    }
    let scid = dgram
        .get(
            p..p.checked_add(scid_len)
                .ok_or_else(|| DesyncError::Parse("SCID overflow".into()))?,
        )
        .ok_or_else(|| DesyncError::Parse("truncated QUIC SCID".into()))?
        .to_vec();
    p += scid_len;

    let (token_len_u64, tok_varint_len) = read_varint(dgram, p)
        .ok_or_else(|| DesyncError::Parse("truncated QUIC token len".into()))?;
    p += tok_varint_len;
    let token_len = usize::try_from(token_len_u64)
        .map_err(|_| DesyncError::Parse("QUIC token len overflow".into()))?;
    let token_end = p
        .checked_add(token_len)
        .ok_or_else(|| DesyncError::Parse("QUIC token end overflow".into()))?;
    let token = dgram
        .get(p..token_end)
        .ok_or_else(|| DesyncError::Parse("truncated QUIC token".into()))?
        .to_vec();
    p = token_end;

    let (payload_len_u64, len_varint_len) =
        read_varint(dgram, p).ok_or_else(|| DesyncError::Parse("truncated QUIC length".into()))?;
    p += len_varint_len;
    let payload_len = usize::try_from(payload_len_u64)
        .map_err(|_| DesyncError::Parse("QUIC payload len overflow".into()))?;
    // Minimum payload = 4-byte sample offset + 16-byte AEAD tag = 20 bytes.
    if payload_len < 20 {
        return Err(DesyncError::Parse(format!(
            "QUIC Initial payload length {payload_len} < 20"
        )));
    }
    let packet_len = p
        .checked_add(payload_len)
        .ok_or_else(|| DesyncError::Parse("QUIC packet length overflow".into()))?;
    if packet_len > dgram.len() {
        return Err(DesyncError::Parse("QUIC Initial packet truncated".into()));
    }

    let keys = derive_quic_initial_keys(version, &dcid)?;
    Ok(QuicInitialHeader {
        version,
        dcid,
        scid,
        token,
        pn_offset: p,
        packet_len,
        keys,
    })
}

/// Decrypts a QUIC Initial packet, removes header protection, verifies AES-128-GCM tag,
/// and parses contained `CRYPTO` / `PING` / `ACK` / `PADDING` frames.
pub fn decrypt_quic_initial(dgram: &[u8]) -> Result<QuicInitialDecrypted> {
    let header = parse_quic_initial_header(dgram)?;
    let pkt = &dgram[..header.packet_len];
    let sample_start = header
        .pn_offset
        .checked_add(4)
        .ok_or_else(|| DesyncError::Parse("QUIC sample offset overflow".into()))?;
    let sample_end = sample_start
        .checked_add(16)
        .ok_or_else(|| DesyncError::Parse("QUIC sample end overflow".into()))?;
    let sample = pkt
        .get(sample_start..sample_end)
        .ok_or_else(|| DesyncError::Parse("QUIC HP sample out of bounds".into()))?;

    let mask = aes128_hp_mask(&header.keys.hp, sample)?;
    let first_unmasked = pkt[0] ^ (mask[0] & 0x0f);
    let pn_len = ((first_unmasked & 0x03) as usize) + 1;
    let hdr_len = header
        .pn_offset
        .checked_add(pn_len)
        .ok_or_else(|| DesyncError::Parse("QUIC header length overflow".into()))?;
    if hdr_len + 16 > pkt.len() {
        return Err(DesyncError::Parse(
            "QUIC Initial too short for PN + AEAD tag".into(),
        ));
    }

    let mut aad = pkt[..hdr_len].to_vec();
    aad[0] = first_unmasked;
    let mut pn: u64 = 0;
    for i in 0..pn_len {
        let b = pkt[header.pn_offset + i] ^ mask[1 + i];
        aad[header.pn_offset + i] = b;
        pn = (pn << 8) | (b as u64);
    }

    let mut plaintext = pkt[hdr_len..].to_vec();
    let cipher = Aes128Gcm::new_from_slice(&header.keys.key)
        .map_err(|_| DesyncError::Crypto("invalid AES-128-GCM key".into()))?;
    let nonce_bytes = quic_packet_nonce(&header.keys.iv, pn);
    let nonce = Nonce::from_slice(&nonce_bytes);
    cipher
        .decrypt_in_place(nonce, &aad, &mut plaintext)
        .map_err(|_| DesyncError::Crypto("QUIC Initial AEAD authentication failed".into()))?;

    let (crypto_frames, other_frames, has_unknown_frames) = parse_quic_initial_frames(&plaintext)?;

    Ok(QuicInitialDecrypted {
        header,
        packet_number: pn,
        pn_len,
        plaintext,
        crypto_frames,
        other_frames,
        has_unknown_frames,
    })
}

fn skip_quic_ack_frame(plain: &[u8], pos: &mut usize, has_ecn: bool) -> Result<()> {
    let (_, l1) =
        read_varint(plain, *pos).ok_or_else(|| DesyncError::Parse("ACK largest".into()))?;
    *pos += l1;
    let (_, l2) = read_varint(plain, *pos).ok_or_else(|| DesyncError::Parse("ACK delay".into()))?;
    *pos += l2;
    let (range_count, l3) =
        read_varint(plain, *pos).ok_or_else(|| DesyncError::Parse("ACK range count".into()))?;
    *pos += l3;
    if range_count > MAX_QUIC_ACK_RANGES {
        return Err(DesyncError::Parse(
            "QUIC ACK range count exceeds cap".into(),
        ));
    }
    let (_, l4) =
        read_varint(plain, *pos).ok_or_else(|| DesyncError::Parse("ACK first range".into()))?;
    *pos += l4;
    for _ in 0..range_count {
        let (_, lg) =
            read_varint(plain, *pos).ok_or_else(|| DesyncError::Parse("ACK gap".into()))?;
        *pos += lg;
        let (_, lr) =
            read_varint(plain, *pos).ok_or_else(|| DesyncError::Parse("ACK range".into()))?;
        *pos += lr;
    }
    if has_ecn {
        for _ in 0..3 {
            let (_, le) =
                read_varint(plain, *pos).ok_or_else(|| DesyncError::Parse("ACK ECN".into()))?;
            *pos += le;
        }
    }
    Ok(())
}

fn parse_quic_initial_frames(plain: &[u8]) -> Result<(Vec<QuicCryptoFrame>, Vec<u8>, bool)> {
    let mut crypto_frames = Vec::new();
    let mut other_frames = Vec::new();
    let mut has_unknown_frames = false;
    let mut p = 0usize;
    while p < plain.len() {
        let start = p;
        let ftype = plain[p];
        p += 1;
        match ftype {
            0x00 => {
                // PADDING: skip consecutive zeros cleanly
            }
            0x01 => {
                // PING
                other_frames.push(0x01);
            }
            0x02 | 0x03 => {
                // ACK / ACK_ECN
                skip_quic_ack_frame(plain, &mut p, ftype == 0x03)?;
                other_frames.extend_from_slice(&plain[start..p]);
            }
            0x06 => {
                // CRYPTO
                let (off_u64, lo) = read_varint(plain, p)
                    .ok_or_else(|| DesyncError::Parse("truncated CRYPTO offset".into()))?;
                p += lo;
                let (len_u64, ll) = read_varint(plain, p)
                    .ok_or_else(|| DesyncError::Parse("truncated CRYPTO length".into()))?;
                p += ll;
                let off = usize::try_from(off_u64)
                    .map_err(|_| DesyncError::Parse("CRYPTO offset overflow".into()))?;
                let len = usize::try_from(len_u64)
                    .map_err(|_| DesyncError::Parse("CRYPTO length overflow".into()))?;
                let end = p
                    .checked_add(len)
                    .ok_or_else(|| DesyncError::Parse("CRYPTO end overflow".into()))?;
                let data = plain
                    .get(p..end)
                    .ok_or_else(|| DesyncError::Parse("CRYPTO frame truncated".into()))?;
                crypto_frames.push(QuicCryptoFrame {
                    offset: off,
                    data: data.to_vec(),
                });
                p = end;
            }
            0x1c => {
                // CONNECTION_CLOSE (transport, valid in Initial packets per RFC 9000 §12.4)
                let (_, l1) = read_varint(plain, p)
                    .ok_or_else(|| DesyncError::Parse("truncated CONNECTION_CLOSE error".into()))?;
                p += l1;
                let (_, l2) = read_varint(plain, p)
                    .ok_or_else(|| DesyncError::Parse("truncated CONNECTION_CLOSE frame".into()))?;
                p += l2;
                let (reason_len_u64, l3) = read_varint(plain, p).ok_or_else(|| {
                    DesyncError::Parse("truncated CONNECTION_CLOSE reason len".into())
                })?;
                p += l3;
                let reason_len = usize::try_from(reason_len_u64).map_err(|_| {
                    DesyncError::Parse("CONNECTION_CLOSE reason len overflow".into())
                })?;
                let end = p.checked_add(reason_len).ok_or_else(|| {
                    DesyncError::Parse("CONNECTION_CLOSE reason end overflow".into())
                })?;
                if end > plain.len() {
                    return Err(DesyncError::Parse(
                        "CONNECTION_CLOSE reason truncated".into(),
                    ));
                }
                p = end;
                other_frames.extend_from_slice(&plain[start..p]);
            }
            _ => {
                // Stop scanning on unrecognized frame types and mark packet non-rewritable.
                has_unknown_frames = true;
                break;
            }
        }
    }
    Ok((crypto_frames, other_frames, has_unknown_frames))
}

/// Seals plaintext QUIC Initial frames into a wire-valid, header-protected QUIC Initial packet.
///
/// Uses a 4-byte Packet Number so the header protection sample always sits at `pn_offset + 4`,
/// and pads with `0x00` PADDING frames up to `pad_to` bytes when `pad_to` exceeds the unpadded size.
pub fn seal_quic_initial(
    version: QuicVersion,
    dcid: &[u8],
    scid: &[u8],
    token: &[u8],
    packet_number: u64,
    plaintext_frames: &[u8],
    pad_to: usize,
) -> Result<Vec<u8>> {
    if dcid.len() > 20 || scid.len() > 20 {
        return Err(DesyncError::Parse(
            "QUIC connection ID exceeds 20 bytes".into(),
        ));
    }
    let keys = derive_quic_initial_keys(version, dcid)?;
    seal_quic_initial_with_keys(
        version,
        dcid,
        scid,
        token,
        &keys,
        packet_number,
        plaintext_frames,
        pad_to,
    )
}

/// Seals a QUIC Initial packet using pre-derived [`QuicInitialKeys`].
#[allow(clippy::too_many_arguments)]
pub fn seal_quic_initial_with_keys(
    version: QuicVersion,
    dcid: &[u8],
    scid: &[u8],
    token: &[u8],
    keys: &QuicInitialKeys,
    packet_number: u64,
    plaintext_frames: &[u8],
    pad_to: usize,
) -> Result<Vec<u8>> {
    if dcid.len() > 20 || scid.len() > 20 {
        return Err(DesyncError::Parse(
            "QUIC connection ID exceeds 20 bytes".into(),
        ));
    }
    if packet_number > u64::from(u32::MAX) {
        return Err(DesyncError::Parse(
            "QUIC Initial packet number exceeds 32-bit wire encoding".into(),
        ));
    }
    if pad_to > u16::MAX as usize {
        return Err(DesyncError::Parse(format!(
            "QUIC Initial pad_to {pad_to} exceeds maximum UDP datagram size"
        )));
    }
    let pn_len = 4usize;
    let first_byte = 0xc0u8 | (version.initial_packet_type() << 4) | ((pn_len as u8) - 1);

    let mut prefix = Vec::with_capacity(64 + token.len());
    prefix.push(first_byte);
    prefix.extend_from_slice(&version.to_u32().to_be_bytes());
    prefix.push(dcid.len() as u8);
    prefix.extend_from_slice(dcid);
    prefix.push(scid.len() as u8);
    prefix.extend_from_slice(scid);
    write_varint(&mut prefix, token.len() as u64)?;
    prefix.extend_from_slice(token);

    // Compute exact plaintext padding length so the sealed wire packet is guaranteed >= `pad_to`,
    // even across QUIC varint length boundaries (63->64, 16383->16384).
    let min_plain = plaintext_frames.len().max(1);
    let mut padded_plain_len = min_plain;
    let mut len_field;
    loop {
        len_field = pn_len
            .checked_add(padded_plain_len)
            .and_then(|v| v.checked_add(16))
            .ok_or_else(|| DesyncError::Parse("QUIC Initial length overflow".into()))?;
        let total = prefix
            .len()
            .checked_add(varint_len(len_field as u64))
            .and_then(|v| v.checked_add(len_field))
            .ok_or_else(|| DesyncError::Parse("QUIC Initial total length overflow".into()))?;
        if total >= pad_to {
            // If crossing a varint boundary overshot `pad_to`, shrink only when doing so
            // preserves `total >= pad_to` (never shrinks below `pad_to`).
            if total > pad_to && padded_plain_len > min_plain {
                let over = total - pad_to;
                if padded_plain_len.saturating_sub(min_plain) >= over {
                    let cand_plain = padded_plain_len - over;
                    if let Some(cand_len) = pn_len
                        .checked_add(cand_plain)
                        .and_then(|v| v.checked_add(16))
                        && let Some(cand_total) = prefix
                            .len()
                            .checked_add(varint_len(cand_len as u64))
                            .and_then(|v| v.checked_add(cand_len))
                        && cand_total >= pad_to
                    {
                        padded_plain_len = cand_plain;
                        len_field = cand_len;
                    }
                }
            }
            break;
        }
        padded_plain_len = padded_plain_len
            .checked_add(pad_to - total)
            .ok_or_else(|| DesyncError::Parse("QUIC Initial padding overflow".into()))?;
    }

    write_varint(&mut prefix, len_field as u64)?;
    let pn_offset = prefix.len();
    let pn_be = (packet_number as u32).to_be_bytes();
    prefix.extend_from_slice(&pn_be);

    let mut body = Vec::with_capacity(padded_plain_len + 16);
    body.extend_from_slice(plaintext_frames);
    if body.len() < padded_plain_len {
        body.resize(padded_plain_len, 0u8);
    }

    let cipher = Aes128Gcm::new_from_slice(&keys.key)
        .map_err(|_| DesyncError::Crypto("invalid AES-128-GCM key".into()))?;
    let nonce_bytes = quic_packet_nonce(&keys.iv, packet_number);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let tag = cipher
        .encrypt_in_place_detached(nonce, &prefix, &mut body)
        .map_err(|_| DesyncError::Crypto("QUIC Initial AEAD encryption failed".into()))?;
    body.extend_from_slice(&tag);

    let mut packet = Vec::with_capacity(prefix.len() + body.len());
    packet.extend_from_slice(&prefix);
    packet.extend_from_slice(&body);

    let sample_start = pn_offset + 4;
    let sample_end = sample_start + 16;
    let sample = packet
        .get(sample_start..sample_end)
        .ok_or_else(|| DesyncError::Crypto("sealed QUIC Initial too short for HP sample".into()))?;
    let mask = aes128_hp_mask(&keys.hp, sample)?;
    packet[0] ^= mask[0] & 0x0f;
    for i in 0..pn_len {
        packet[pn_offset + i] ^= mask[1 + i];
    }

    Ok(packet)
}

const fn varint_len(v: u64) -> usize {
    if v < (1u64 << 6) {
        1
    } else if v < (1u64 << 14) {
        2
    } else if v < (1u64 << 30) {
        4
    } else {
        8
    }
}

/// Convenience helper: decrypts a single QUIC Initial datagram and extracts its TLS ClientHello SNI.
pub fn parse_quic_initial_sni(dgram: &[u8]) -> Result<TlsClientHelloInfo> {
    let dec = decrypt_quic_initial(dgram)?;
    let mut reasm = QuicCryptoReassembler::new();
    let ready = reasm.add_decrypted_initial(&dec)?;
    if !ready {
        return Err(DesyncError::Parse(
            "QUIC Initial ClientHello spans multiple packets".into(),
        ));
    }
    reasm.parse_client_hello()
}
