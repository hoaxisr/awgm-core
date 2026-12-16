//! Native FiniteProto (`FP01` / `fp/1`) HTTP tunnel server.
//!
//! Wire-compatible with `awg-manager/c-core/xhttpd/finiteproto.c` and `crypto.c`:
//! - Universal HTTP methods (`POST`, `GET`, `HEAD`, `OPTIONS`, `DELETE`, `PUT`, `PATCH`).
//! - Dual request payload carrier: HTTP body (`Content-Length` / `Transfer-Encoding: chunked`)
//!   or lenient base64/base64url concatenation of `X-FP-Data` / `X-FP-Data-*` headers.
//! - Dual response header/body carrier: always emits `X-FP-Resp: <78-char base64url(58B)>`;
//!   `HEAD` clamps `max_down_bytes` to `2048`, emits `X-FP-Data: <base64url(payload)>` and
//!   `Content-Length: 0`; all other methods send `[58B header][payload]` as body.
//! - HMAC-SHA256 authentication (`X-FP-Auth: <client_id>:<ts_ms>:<nonce>:<sig_hex>`) with ±5 min
//!   clock-skew window, query-string secret guard, and FP v2 UUID-derived secret ban.
//! - `OPEN` / `UP` / `DOWN` / `CLOSE` over TCP, UDP (`[u16_be len][datagram]` stream reassembly),
//!   and VLESS-in-FP (TCP/UDP, rejecting MUX and QUIC UDP/443).
//! - Unified `ServerClientGuard` (IP limits, Last-IP-Wins, kick, traffic counters),
//!   `DestinationAcl`, live credential rotation/revocation, bounded per-session (2 MiB)
//!   and global (16 MiB / 8 MiB on 32-bit) buffers, and background idle/drained reaper.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Result, anyhow, bail};
use awgm_proto::{Outbound, PacketStream, ProxyStream, TargetAddr};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
    WriteHalf,
};
use tokio::net::TcpListener;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant as TokioInstant, MissedTickBehavior, timeout};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::acl::DestinationAcl;
use crate::guard::{
    ClientLease, ClientSpec, ConnKind, ServerClientGuard, normalize_client_id, normalize_client_ip,
    parse_client_ip,
};
use crate::util::{
    SecretKey32, TargetResolveOptions, cancel_or_timeout, is_http_token, link_cancellation,
    parse_ascii_hex_usize, parse_ascii_u64, read_bounded_line, strip_http_line_ending,
    write_all_vectored,
};
use crate::vless::{
    ResolveAclError, VLESS_CMD_TCP, VLESS_CMD_UDP, VlessClientSpec, dial_tcp_targets,
    dial_udp_targets, parse_vless_header, resolve_and_check_targets_with_options,
};

type HmacSha256 = Hmac<Sha256>;

pub const FP_MAGIC: [u8; 4] = *b"FP01";
pub const FP_PROTO_VERSION: &str = "fp/1";
pub const FP_REQ_HEADER_SIZE: usize = 54;
pub const FP_RESP_HEADER_SIZE: usize = 58;
pub const FP_RESP_HEADER_B64_LEN: usize = 78;

pub const FP_OP_OPEN: u8 = 1;
pub const FP_OP_UP: u8 = 2;
pub const FP_OP_DOWN: u8 = 3;
pub const FP_OP_CLOSE: u8 = 4;

pub const FP_REQ_FLAG_EOF: u8 = 0x01;

pub const FP_STATUS_OK: u8 = 0;
pub const FP_STATUS_BAD_REQUEST: u8 = 1;
pub const FP_STATUS_UNAUTHORIZED: u8 = 2;
pub const FP_STATUS_FORBIDDEN: u8 = 3;
pub const FP_STATUS_UNKNOWN_SESSION: u8 = 4;
pub const FP_STATUS_RESOURCE_LIMIT: u8 = 5;
pub const FP_STATUS_BACKPRESSURE: u8 = 6;
pub const FP_STATUS_DIAL_ERROR: u8 = 7;

pub const FP_RESP_FLAG_TARGET_EOF: u8 = 0x01;
pub const FP_RESP_FLAG_TARGET_RESET: u8 = 0x02;
pub const FP_RESP_FLAG_SESSION_CLOSED: u8 = 0x04;

#[cfg(target_pointer_width = "32")]
pub const FP_MAX_SESSIONS: usize = 128;
#[cfg(not(target_pointer_width = "32"))]
pub const FP_MAX_SESSIONS: usize = 512;
pub const FP_MAX_PENDING_UP: usize = 16;
pub const FP_MAX_REQ_PAYLOAD: usize = 256 * 1024;
#[cfg(target_pointer_width = "32")]
pub const FP_MAX_RESP_PAYLOAD: usize = 256 * 1024;
#[cfg(not(target_pointer_width = "32"))]
pub const FP_MAX_RESP_PAYLOAD: usize = 512 * 1024;
pub const FP_HEAD_MAX_DOWN_BYTES: usize = 2048;
#[cfg(target_pointer_width = "32")]
pub const FP_MAX_SESS_BUF: usize = 512 * 1024;
#[cfg(not(target_pointer_width = "32"))]
pub const FP_MAX_SESS_BUF: usize = 2 * 1024 * 1024;
#[cfg(target_pointer_width = "32")]
pub const FP_MAX_GLOBAL_BUF: usize = 8 * 1024 * 1024;
#[cfg(not(target_pointer_width = "32"))]
pub const FP_MAX_GLOBAL_BUF: usize = 16 * 1024 * 1024;

const FP_MAX_PATH_BYTES: usize = 511;
const FP_MAX_QUERY_BYTES: usize = 4095;
const FP_MAX_REQUEST_LINE_BYTES: usize = FP_MAX_PATH_BYTES + FP_MAX_QUERY_BYTES + 64;
const FP_MAX_HEADERS: usize = 128;
const FP_MAX_HEADER_BYTES: usize = 65_536;
const FP_MAX_XFF_BYTES: usize = 4096;
const FP_MAX_HTTP_BODY_BYTES: usize = FP_REQ_HEADER_SIZE + FP_MAX_REQ_PAYLOAD;
#[cfg(target_pointer_width = "32")]
const FP_MAX_CONCURRENT_PREAUTH_BODIES: usize = 64;
#[cfg(not(target_pointer_width = "32"))]
const FP_MAX_CONCURRENT_PREAUTH_BODIES: usize = 256;
#[cfg(target_pointer_width = "32")]
const FP_MAX_PREAUTH_BODIES_PER_IP: usize = 2;
#[cfg(not(target_pointer_width = "32"))]
const FP_MAX_PREAUTH_BODIES_PER_IP: usize = 4;
const FP_MAX_HEADER_DATA_BYTES: usize = 65_536;
const FP_MAX_CHUNK_LINE_BYTES: usize = 128;
const FP_MAX_TRAILER_LINES: usize = 32;
const FP_MAX_TRAILER_BYTES: usize = 4096;
#[cfg(target_pointer_width = "32")]
const FP_MAX_CONCURRENT_CONNS: usize = 128;
#[cfg(not(target_pointer_width = "32"))]
const FP_MAX_CONCURRENT_CONNS: usize = 1024;
#[cfg(target_pointer_width = "32")]
const FP_MAX_CONCURRENT_PREAUTH_CONNS: usize = 32;
#[cfg(not(target_pointer_width = "32"))]
const FP_MAX_CONCURRENT_PREAUTH_CONNS: usize = 128;
const FP_MAX_UNAUTH_REQS_PER_CONN: usize = 8;
#[cfg(target_pointer_width = "32")]
const FP_BUF_READER_CAP: usize = 4096;
#[cfg(not(target_pointer_width = "32"))]
const FP_BUF_READER_CAP: usize = 8192;
#[cfg(target_pointer_width = "32")]
const FP_MAX_INFLIGHT_REQ_BYTES: usize = 2 * 1024 * 1024;
#[cfg(not(target_pointer_width = "32"))]
const FP_MAX_INFLIGHT_REQ_BYTES: usize = 8 * 1024 * 1024;
#[cfg(target_pointer_width = "32")]
const FP_MAX_PREAUTH_REQ_BYTES_PER_IP: usize =
    FP_MAX_PREAUTH_BODIES_PER_IP * FP_MAX_HTTP_BODY_BYTES + FP_MAX_XFF_BYTES;
#[cfg(not(target_pointer_width = "32"))]
const FP_MAX_PREAUTH_REQ_BYTES_PER_IP: usize =
    FP_MAX_PREAUTH_BODIES_PER_IP * FP_MAX_HTTP_BODY_BYTES + 16 * 1024;
const FP_MAX_VERSION_HEADER_LEN: usize = 16;
const FP_MAX_AUTH_HEADER_LEN: usize = 320;
const FP_MAX_CF_IP_HEADER_LEN: usize = 64;
#[cfg(target_pointer_width = "32")]
const FP_MAX_UDP_SESSIONS: usize = 32;
#[cfg(not(target_pointer_width = "32"))]
const FP_MAX_UDP_SESSIONS: usize = 128;
#[cfg(target_pointer_width = "32")]
const FP_TCP_READ_CHUNK: usize = 8 * 1024;
#[cfg(not(target_pointer_width = "32"))]
const FP_TCP_READ_CHUNK: usize = 16 * 1024;
const FP_AUTH_SKEW_MS: i128 = 300_000;
const FP_MAX_CLIENT_ID_LEN: usize = 63;
const FP_MIN_NONCE_LEN: usize = 16;
const FP_MAX_NONCE_LEN: usize = 128;

pub const FP_IO_HEADER_TIMEOUT: Duration = Duration::from_secs(15);
const FP_PREAUTH_BODY_TIMEOUT: Duration = Duration::from_secs(5);
pub const FP_KEEPALIVE_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const FP_DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const FP_WRITE_TIMEOUT: Duration = Duration::from_secs(15);
const FP_DOWN_WAIT_TIMEOUT: Duration = Duration::from_millis(100);
const FP_DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const FP_DRAINED_TIMEOUT: Duration = Duration::from_secs(10);
const FP_REAPER_INTERVAL: Duration = Duration::from_secs(2);
const ACCEPT_ERR_BACKOFF: Duration = Duration::from_millis(50);

/// Authorized FiniteProto credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FpCredential {
    pub client_id: String,
    pub secret: SecretKey32,
    /// Optional explicit owner UUID in `ServerClientGuard` (shared with VLESS clients).
    pub owner_uuid: Option<Uuid>,
    /// Per-client unique IP limit used when `owner_uuid` is `None` (`0` = unlimited).
    pub max_ips: u32,
}

/// Configuration for [`FpServer`].
#[derive(Debug, Clone)]
pub struct FpServerConfig {
    /// Accepted HTTP URL path prefixes (e.g. `["/fp"]`). Longest prefix wins.
    pub path_prefixes: Vec<String>,
    /// Authorized FP v2 credentials (every secret is validated against the UUID-derived ban).
    pub credentials: Vec<FpCredential>,
    /// Optional VLESS clients accepted inside `FP_OP_OPEN` (VLESS-in-FP).
    pub vless_clients: Vec<VlessClientSpec>,
    pub acl: DestinationAcl,
    /// Trusted local/reverse proxy peer IPs allowed to supply `X-Forwarded-For` / `CF-Connecting-IP`.
    pub trusted_proxies: Vec<IpAddr>,
    /// Explicitly opt in to honoring `CF-Connecting-IP` from `trusted_proxies` (default `false`).
    pub trust_cf_connecting_ip: bool,
    /// Skip local DNS resolution for domain targets when `acl.allow_private == false`
    /// (only set `true` when dialing through a remote proxy outbound that resolves DNS remotely).
    pub skip_dns_acl: bool,
    /// Optional custom DNS, port-53 forwarding, and SNI/Host sniffing resolution policy.
    pub resolve_opts: TargetResolveOptions,
    /// Session idle timeout (defaults to 120s).
    pub idle_timeout: Duration,
    /// Maximum active/dialing sessions (defaults to `FP_MAX_SESSIONS = 512`).
    pub max_sessions: usize,
    /// Maximum global buffer budget in bytes (defaults to `FP_MAX_GLOBAL_BUF`).
    pub max_global_buf_bytes: usize,
}

impl Default for FpServerConfig {
    fn default() -> Self {
        Self {
            path_prefixes: vec!["/fp".to_string()],
            credentials: Vec::new(),
            vless_clients: Vec::new(),
            acl: DestinationAcl::default(),
            trusted_proxies: vec![
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
            ],
            trust_cf_connecting_ip: false,
            skip_dns_acl: false,
            resolve_opts: TargetResolveOptions::default(),
            idle_timeout: FP_DEFAULT_IDLE_TIMEOUT,
            max_sessions: FP_MAX_SESSIONS,
            max_global_buf_bytes: FP_MAX_GLOBAL_BUF,
        }
    }
}

/// Parse a 64-character hex string into a 32-byte `SecretKey32`.
pub fn parse_fp_secret_hex(hex_str: &str) -> Result<SecretKey32> {
    let trimmed = hex_str.trim();
    if trimmed.len() != 64 {
        bail!(
            "FiniteProto secret must be exactly 64 hex chars (got {})",
            trimmed.len()
        );
    }
    let decoded =
        hex::decode(trimmed).map_err(|e| anyhow!("invalid FiniteProto hex secret: {e}"))?;
    let arr: [u8; 32] = decoded
        .try_into()
        .map_err(|_| anyhow!("FiniteProto secret must decode to 32 bytes"))?;
    Ok(SecretKey32::new(arr))
}

fn secret_matches_derived_uuid(secret: &[u8; 32], uuid: &Uuid) -> bool {
    let canon = uuid.hyphenated().to_string().to_ascii_lowercase();
    let v1_input = format!("awgm-fp-v1:{canon}");
    let h_v1 = Sha256::digest(v1_input.as_bytes());
    let h_raw = Sha256::digest(uuid.as_bytes());
    let ascii_hex = uuid.simple().to_string().to_ascii_lowercase();

    let m1 = secret.ct_eq(h_v1.as_slice());
    let m2 = secret.ct_eq(h_raw.as_slice());
    let m3 = secret.ct_eq(ascii_hex.as_bytes());
    bool::from(m1 | m2 | m3)
}

/// Validate a FiniteProto v2 credential secret against the all-zero and UUID-derived secret bans
/// (matching `c-core/xhttpd/crypto.c` / `tests/xhttpd_audit_test.c`).
pub fn validate_fp_secret(
    secret: &SecretKey32,
    client_id: &str,
    owner_uuid: Option<Uuid>,
    vless_clients: &[VlessClientSpec],
) -> Result<()> {
    let cid = client_id.trim();
    if cid.is_empty() || cid.len() > FP_MAX_CLIENT_ID_LEN {
        bail!("FiniteProto client_id must be 1..={FP_MAX_CLIENT_ID_LEN} bytes");
    }
    if cid.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b':') {
        bail!("FiniteProto client_id contains forbidden whitespace, control, or ':' character");
    }
    if secret.is_all_zero() {
        bail!("FiniteProto secret for '{cid}' must not be all-zero");
    }
    let bytes = secret.as_bytes();
    if let Ok(cid_uuid) = Uuid::parse_str(cid)
        && secret_matches_derived_uuid(bytes, &cid_uuid)
    {
        bail!("FiniteProto secret for '{cid}' is forbidden (derived from client_id UUID)");
    }
    if let Some(ou) = owner_uuid
        && secret_matches_derived_uuid(bytes, &ou)
    {
        bail!("FiniteProto secret for '{cid}' is forbidden (derived from owner_uuid)");
    }
    for vc in vless_clients {
        if secret_matches_derived_uuid(bytes, &vc.uuid) {
            bail!("FiniteProto secret for '{cid}' is forbidden (derived from VLESS client UUID)");
        }
    }
    Ok(())
}

/// Validate all credentials and normalize path prefixes in `FpServerConfig`.
pub fn validate_fp_config(cfg: &FpServerConfig) -> Result<()> {
    for cred in &cfg.credentials {
        validate_fp_secret(
            &cred.secret,
            &cred.client_id,
            cred.owner_uuid,
            &cfg.vless_clients,
        )?;
    }
    if cfg.max_sessions == 0 || cfg.max_sessions > 4096 {
        bail!("FiniteProto max_sessions must be 1..=4096");
    }
    if cfg.max_global_buf_bytes < 64 * 1024 {
        bail!("FiniteProto max_global_buf_bytes must be at least 65536");
    }
    Ok(())
}

fn normalize_path_prefix(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut p = if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    };
    while p.len() > 1 && p.ends_with('/') {
        p.pop();
    }
    Some(p)
}

fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return path.starts_with('/');
    }
    if path == prefix {
        return true;
    }
    path.len() > prefix.len() && path.starts_with(prefix) && path.as_bytes()[prefix.len()] == b'/'
}

fn best_matching_prefix<'a>(path: &str, prefixes: &'a [String]) -> Option<&'a str> {
    prefixes
        .iter()
        .filter(|p| path_matches_prefix(path, p.as_str()))
        .max_by_key(|p| p.len())
        .map(String::as_str)
}

fn is_supported_fp_method(method: &str) -> bool {
    method.eq_ignore_ascii_case("POST")
        || method.eq_ignore_ascii_case("GET")
        || method.eq_ignore_ascii_case("HEAD")
        || method.eq_ignore_ascii_case("OPTIONS")
        || method.eq_ignore_ascii_case("DELETE")
        || method.eq_ignore_ascii_case("PUT")
        || method.eq_ignore_ascii_case("PATCH")
}

fn contains_ascii_case_insensitive(haystack: &str, needle: &str) -> bool {
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    if nb.is_empty() || nb.len() > hb.len() {
        return false;
    }
    hb.windows(nb.len()).any(|w| w.eq_ignore_ascii_case(nb))
}

fn query_has_forbidden_secret_param(query: &str) -> bool {
    if query.is_empty() {
        return false;
    }
    const FORBIDDEN: [&str; 5] = ["token", "secret", "key", "auth", "password"];
    FORBIDDEN
        .iter()
        .any(|kw| contains_ascii_case_insensitive(query, kw))
}

/// Lenient base64/base64url decoder matching `c-core/xhttpd` (`X-FP-Data*`):
/// accepts both standard (`+`, `/`) and URL-safe (`-`, `_`) alphabets, skips `=`,
/// ASCII whitespace (`' '`, `'\t'`, `'\r'`, `'\n'`), and `','`.
pub fn decode_fp_b64_lenient(input: &str) -> Result<Vec<u8>> {
    let mut vals: Vec<u8> = Vec::with_capacity(input.len());
    for &b in input.as_bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' | b' ' | b'\t' | b'\r' | b'\n' | b',' => continue,
            _ => bail!("invalid base64 character in X-FP-Data"),
        };
        vals.push(v);
    }
    if vals.len() % 4 == 1 {
        bail!("invalid truncated base64 length in X-FP-Data");
    }
    let mut out = Vec::with_capacity((vals.len() * 3) / 4);
    let (chunks, rem) = vals.as_chunks::<4>();
    for c in chunks {
        let n =
            ((c[0] as u32) << 18) | ((c[1] as u32) << 12) | ((c[2] as u32) << 6) | (c[3] as u32);
        out.push((n >> 16) as u8);
        out.push((n >> 8) as u8);
        out.push(n as u8);
    }
    match rem.len() {
        0 => {}
        2 => {
            let n = ((rem[0] as u32) << 18) | ((rem[1] as u32) << 12);
            out.push((n >> 16) as u8);
        }
        3 => {
            let n = ((rem[0] as u32) << 18) | ((rem[1] as u32) << 12) | ((rem[2] as u32) << 6);
            out.push((n >> 16) as u8);
            out.push((n >> 8) as u8);
        }
        _ => unreachable!(),
    }
    Ok(out)
}

/// Decoded 54-byte FiniteProto request envelope + payload slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FpRequestEnvelope<'a> {
    pub op: u8,
    pub flags: u8,
    pub sid: [u8; 16],
    pub up_offset: u64,
    pub ack_down_offset: u64,
    pub want_down_offset: u64,
    pub max_down_bytes: u32,
    pub payload: &'a [u8],
}

/// Encode a 54-byte FiniteProto request envelope + payload.
pub fn encode_fp_request(env: &FpRequestEnvelope<'_>) -> Result<Vec<u8>> {
    if env.payload.len() > FP_MAX_REQ_PAYLOAD {
        bail!("request payload exceeds FP_MAX_REQ_PAYLOAD");
    }
    let mut buf = Vec::with_capacity(FP_REQ_HEADER_SIZE + env.payload.len());
    buf.extend_from_slice(&FP_MAGIC);
    buf.push(env.op);
    buf.push(env.flags);
    buf.extend_from_slice(&env.sid);
    buf.extend_from_slice(&env.up_offset.to_be_bytes());
    buf.extend_from_slice(&env.ack_down_offset.to_be_bytes());
    buf.extend_from_slice(&env.want_down_offset.to_be_bytes());
    buf.extend_from_slice(&env.max_down_bytes.to_be_bytes());
    buf.extend_from_slice(&(env.payload.len() as u32).to_be_bytes());
    buf.extend_from_slice(env.payload);
    Ok(buf)
}

/// Decode a 54-byte FiniteProto request envelope + payload.
pub fn decode_fp_request(raw: &[u8]) -> Result<FpRequestEnvelope<'_>> {
    if raw.len() < FP_REQ_HEADER_SIZE {
        bail!("FP request shorter than 54 bytes");
    }
    if raw[0..4] != FP_MAGIC {
        bail!("invalid FP magic");
    }
    let plen = u32::from_be_bytes([raw[50], raw[51], raw[52], raw[53]]) as usize;
    if plen > FP_MAX_REQ_PAYLOAD {
        bail!("FP request payload length exceeds maximum");
    }
    if raw.len() != FP_REQ_HEADER_SIZE + plen {
        bail!("FP request frame length mismatch");
    }
    let mut sid = [0u8; 16];
    sid.copy_from_slice(&raw[6..22]);
    Ok(FpRequestEnvelope {
        op: raw[4],
        flags: raw[5],
        sid,
        up_offset: u64::from_be_bytes(raw[22..30].try_into().unwrap()),
        ack_down_offset: u64::from_be_bytes(raw[30..38].try_into().unwrap()),
        want_down_offset: u64::from_be_bytes(raw[38..46].try_into().unwrap()),
        max_down_bytes: u32::from_be_bytes(raw[46..50].try_into().unwrap()),
        payload: &raw[FP_REQ_HEADER_SIZE..],
    })
}

/// 58-byte FiniteProto response envelope + optional payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FpResponseEnvelope {
    pub status: u8,
    pub flags: u8,
    pub sid: [u8; 16],
    pub acked_up_offset: u64,
    pub down_offset_start: u64,
    pub down_offset_end: u64,
    pub target_eof_offset: u64,
    pub payload: Vec<u8>,
}

impl FpResponseEnvelope {
    fn error(status: u8, flags: u8, sid: [u8; 16], acked_up_offset: u64) -> Self {
        Self {
            status,
            flags,
            sid,
            acked_up_offset,
            down_offset_start: 0,
            down_offset_end: 0,
            target_eof_offset: 0,
            payload: Vec::new(),
        }
    }

    pub fn encode_header(&self) -> [u8; FP_RESP_HEADER_SIZE] {
        let mut hdr = [0u8; FP_RESP_HEADER_SIZE];
        hdr[0..4].copy_from_slice(&FP_MAGIC);
        hdr[4] = self.status;
        hdr[5] = self.flags;
        hdr[6..22].copy_from_slice(&self.sid);
        hdr[22..30].copy_from_slice(&self.acked_up_offset.to_be_bytes());
        hdr[30..38].copy_from_slice(&self.down_offset_start.to_be_bytes());
        hdr[38..46].copy_from_slice(&self.down_offset_end.to_be_bytes());
        hdr[46..54].copy_from_slice(&self.target_eof_offset.to_be_bytes());
        let plen = u32::try_from(self.payload.len()).unwrap_or(u32::MAX);
        hdr[54..58].copy_from_slice(&plen.to_be_bytes());
        hdr
    }

    pub fn decode_header(raw: &[u8]) -> Result<(Self, usize)> {
        if raw.len() < FP_RESP_HEADER_SIZE {
            bail!("FP response shorter than 58 bytes");
        }
        if raw[0..4] != FP_MAGIC {
            bail!("invalid FP response magic");
        }
        let mut sid = [0u8; 16];
        sid.copy_from_slice(&raw[6..22]);
        let plen = u32::from_be_bytes([raw[54], raw[55], raw[56], raw[57]]) as usize;
        Ok((
            Self {
                status: raw[4],
                flags: raw[5],
                sid,
                acked_up_offset: u64::from_be_bytes(raw[22..30].try_into().unwrap()),
                down_offset_start: u64::from_be_bytes(raw[30..38].try_into().unwrap()),
                down_offset_end: u64::from_be_bytes(raw[38..46].try_into().unwrap()),
                target_eof_offset: u64::from_be_bytes(raw[46..54].try_into().unwrap()),
                payload: Vec::new(),
            },
            plen,
        ))
    }
}

/// Compute FiniteProto `fp/1` HMAC-SHA256 authentication tag.
pub fn compute_fp_hmac(
    secret: &SecretKey32,
    method: &str,
    path: &str,
    client_id: &str,
    ts_str: &str,
    nonce_hex: &str,
    raw_fp_bytes: &[u8],
) -> [u8; 32] {
    let body_hash = Sha256::digest(raw_fp_bytes);
    compute_fp_hmac_with_hash(
        secret,
        method,
        path,
        client_id,
        ts_str,
        nonce_hex,
        body_hash.as_slice(),
    )
}

fn compute_fp_hmac_with_hash(
    secret: &SecretKey32,
    method: &str,
    path: &str,
    client_id: &str,
    ts_str: &str,
    nonce_hex: &str,
    body_sha256: &[u8],
) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret.as_bytes())
        .expect("HMAC-SHA256 accepts 32-byte key");
    mac.update(FP_PROTO_VERSION.as_bytes());
    mac.update(&[0]);
    mac.update(method.as_bytes());
    mac.update(&[0]);
    mac.update(path.as_bytes());
    mac.update(&[0]);
    mac.update(client_id.as_bytes());
    mac.update(&[0]);
    mac.update(ts_str.as_bytes());
    mac.update(&[0]);
    mac.update(nonce_hex.as_bytes());
    mac.update(&[0]);
    mac.update(body_sha256);
    let out = mac.finalize().into_bytes();
    let mut sig = [0u8; 32];
    sig.copy_from_slice(&out);
    sig
}

fn sid_is_zero(sid: &[u8; 16]) -> bool {
    bool::from(sid.ct_eq(&[0u8; 16]))
}

fn random_nonzero_sid() -> Result<[u8; 16]> {
    let mut sid = [0u8; 16];
    for _ in 0..8 {
        awgm_crypto::random_bytes(&mut sid)?;
        if !sid_is_zero(&sid) {
            return Ok(sid);
        }
    }
    bail!("CSPRNG returned zero session ID repeatedly")
}

fn current_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

fn parse_strict_i64(s: &str) -> Option<i64> {
    if s.is_empty() {
        return None;
    }
    let digits = s.strip_prefix('-').unwrap_or(s);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<i64>().ok()
}

fn parse_host_port_payload(payload: &[u8]) -> Option<TargetAddr> {
    if payload.is_empty() || payload.len() > 319 {
        return None;
    }
    let s = std::str::from_utf8(payload).ok()?.trim();
    if s.is_empty() || s.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return None;
    }
    let (host_part, port_str) = s.rsplit_once(':')?;
    if host_part.is_empty() || port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let port = port_str.parse::<u16>().ok()?;
    if port == 0 {
        return None;
    }
    let host = if let Some(inner) = host_part
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
    {
        inner
    } else if host_part.contains(':') {
        // Unbracketed IPv6 literal is ambiguous / invalid in host:port.
        return None;
    } else {
        host_part
    };
    if host.is_empty() || host.len() > 255 {
        return None;
    }
    Some(TargetAddr::from_host_port(host, port))
}

struct GlobalBufBudget {
    used: AtomicUsize,
    max_bytes: AtomicUsize,
    space_notify: Notify,
}

impl GlobalBufBudget {
    fn new(max_bytes: usize) -> Self {
        Self {
            used: AtomicUsize::new(0),
            max_bytes: AtomicUsize::new(max_bytes),
            space_notify: Notify::new(),
        }
    }

    fn set_max(&self, max_bytes: usize) {
        self.max_bytes.store(max_bytes, Ordering::Release);
        self.space_notify.notify_waiters();
    }

    fn used(&self) -> usize {
        self.used.load(Ordering::Acquire)
    }

    fn try_reserve(&self, n: usize) -> bool {
        if n == 0 {
            return true;
        }
        let max_buf = self.max_bytes.load(Ordering::Acquire);
        let mut cur = self.used.load(Ordering::Acquire);
        loop {
            if n > max_buf || cur > max_buf - n {
                return false;
            }
            match self
                .used
                .compare_exchange_weak(cur, cur + n, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    fn try_reserve_up_to(&self, want: usize) -> usize {
        if want == 0 {
            return 0;
        }
        let max_buf = self.max_bytes.load(Ordering::Acquire);
        let mut cur = self.used.load(Ordering::Acquire);
        loop {
            if cur >= max_buf {
                return 0;
            }
            let take = want.min(max_buf - cur);
            match self.used.compare_exchange_weak(
                cur,
                cur + take,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return take,
                Err(actual) => cur = actual,
            }
        }
    }

    fn release(&self, n: usize) {
        if n == 0 {
            return;
        }
        let mut cur = self.used.load(Ordering::Acquire);
        loop {
            let next = cur.saturating_sub(n);
            match self
                .used
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
        self.space_notify.notify_waiters();
    }
}

/// RAII lease over bytes reserved in a `GlobalBufBudget` (auto-releases on drop).
struct BudgetLease {
    budget: Arc<GlobalBufBudget>,
    bytes: usize,
}

impl BudgetLease {
    fn new(budget: Arc<GlobalBufBudget>) -> Self {
        Self { budget, bytes: 0 }
    }

    fn try_reserve(&mut self, n: usize) -> bool {
        if self.budget.try_reserve(n) {
            self.bytes = self.bytes.saturating_add(n);
            true
        } else {
            false
        }
    }

    fn absorb_existing(&mut self, n: usize) {
        self.bytes = self.bytes.saturating_add(n);
    }

    fn take_without_release(&mut self, n: usize) -> usize {
        let take = n.min(self.bytes);
        self.bytes -= take;
        take
    }
}

impl Drop for BudgetLease {
    fn drop(&mut self) {
        if self.bytes > 0 {
            self.budget.release(self.bytes);
            self.bytes = 0;
        }
    }
}

/// RAII guard for per-client-IP concurrent pre-auth body reads.
struct PreauthIpGuard {
    map: Arc<Mutex<HashMap<String, usize>>>,
    key: String,
}

impl PreauthIpGuard {
    fn try_acquire(
        map: &Arc<Mutex<HashMap<String, usize>>>,
        key: String,
        limit: usize,
    ) -> Option<Self> {
        let mut g = map.lock().unwrap_or_else(|e| e.into_inner());
        let cnt = g.get(&key).copied().unwrap_or(0);
        if cnt >= limit {
            return None;
        }
        g.insert(key.clone(), cnt + 1);
        Some(Self {
            map: Arc::clone(map),
            key,
        })
    }
}

impl Drop for PreauthIpGuard {
    fn drop(&mut self) {
        let mut g = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cnt) = g.get_mut(&self.key) {
            if *cnt <= 1 {
                g.remove(&self.key);
            } else {
                *cnt -= 1;
            }
        }
    }
}

struct PreauthIpByteCap {
    map: Arc<Mutex<HashMap<String, usize>>>,
    key: String,
    cap: usize,
    held: usize,
}

/// Request-scoped RAII byte lease tracking both global `req_budget` and (while unauthenticated
/// from a direct non-proxy peer) per-IP pre-auth byte cap to prevent single-IP `req_budget`
/// starvation.
struct ReqBudgetLease {
    global: BudgetLease,
    preauth_ip: Option<PreauthIpByteCap>,
}

impl ReqBudgetLease {
    fn new(req_budget: Arc<GlobalBufBudget>, preauth_ip: Option<PreauthIpByteCap>) -> Self {
        Self {
            global: BudgetLease::new(req_budget),
            preauth_ip,
        }
    }

    fn try_reserve(&mut self, n: usize) -> bool {
        if n == 0 {
            return true;
        }
        if let Some(ref mut ip) = self.preauth_ip {
            let mut g = ip.map.lock().unwrap_or_else(|e| e.into_inner());
            let cur = g.get(&ip.key).copied().unwrap_or(0);
            if cur.saturating_add(n) > ip.cap {
                return false;
            }
            if !self.global.try_reserve(n) {
                return false;
            }
            g.insert(ip.key.clone(), cur + n);
            ip.held = ip.held.saturating_add(n);
            true
        } else {
            self.global.try_reserve(n)
        }
    }

    fn release_part(&mut self, n: usize) {
        if n == 0 {
            return;
        }
        let g_take = n.min(self.global.bytes);
        if g_take > 0 {
            self.global.bytes -= g_take;
            self.global.budget.release(g_take);
        }
        if let Some(ref mut ip) = self.preauth_ip {
            let ip_take = n.min(ip.held);
            if ip_take > 0 {
                ip.held -= ip_take;
                let mut g = ip.map.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(cur) = g.get_mut(&ip.key) {
                    if *cur <= ip_take {
                        g.remove(&ip.key);
                    } else {
                        *cur -= ip_take;
                    }
                }
            }
        }
    }

    /// Attach a per-IP pre-auth byte cap once the effective client IP is resolved behind a
    /// trusted proxy, charging already-reserved `self.global.bytes` against `cap`.
    fn attach_preauth_ip(
        &mut self,
        map: Arc<Mutex<HashMap<String, usize>>>,
        key: String,
        cap: usize,
    ) -> bool {
        if self.preauth_ip.is_some() {
            return true;
        }
        let held = self.global.bytes;
        if held > 0 {
            let mut g = map.lock().unwrap_or_else(|e| e.into_inner());
            let cur = g.get(&key).copied().unwrap_or(0);
            if cur.saturating_add(held) > cap {
                return false;
            }
            g.insert(key.clone(), cur + held);
        }
        self.preauth_ip = Some(PreauthIpByteCap {
            map,
            key,
            cap,
            held,
        });
        true
    }

    /// Lift the per-IP pre-auth cap once HMAC authentication succeeds while retaining the
    /// global `req_budget` reservation until the request buffers are dropped.
    fn release_preauth_ip(&mut self) {
        if let Some(ip) = self.preauth_ip.take()
            && ip.held > 0
        {
            let mut g = ip.map.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(cur) = g.get_mut(&ip.key) {
                if *cur <= ip.held {
                    g.remove(&ip.key);
                } else {
                    *cur -= ip.held;
                }
            }
        }
    }
}

impl Drop for ReqBudgetLease {
    fn drop(&mut self) {
        self.release_preauth_ip();
    }
}

enum FpUpstreamWriter {
    Tcp(WriteHalf<ProxyStream>),
    Udp {
        stream: Arc<dyn PacketStream>,
        target: TargetAddr,
    },
}

struct SessionLeases {
    primary: ClientLease,
    extra_cred: Option<ClientLease>,
}

impl SessionLeases {
    fn is_cancelled(&self) -> bool {
        self.primary.cancel_token().is_cancelled()
            || self
                .extra_cred
                .as_ref()
                .is_some_and(|l| l.cancel_token().is_cancelled())
    }

    fn cancel_watch(&self) -> LeaseCancelWatch {
        LeaseCancelWatch {
            primary: Some(self.primary.cancel_token()),
            extra: self.extra_cred.as_ref().map(ClientLease::cancel_token),
        }
    }
}

#[derive(Clone, Default)]
struct LeaseCancelWatch {
    primary: Option<CancellationToken>,
    extra: Option<CancellationToken>,
}

impl LeaseCancelWatch {
    fn is_cancelled(&self) -> bool {
        self.primary
            .as_ref()
            .is_some_and(CancellationToken::is_cancelled)
            || self
                .extra
                .as_ref()
                .is_some_and(CancellationToken::is_cancelled)
    }

    async fn cancelled(&self) {
        match (&self.primary, &self.extra) {
            (Some(a), Some(b)) => {
                tokio::select! {
                    _ = a.cancelled() => {}
                    _ = b.cancelled() => {}
                }
            }
            (Some(a), None) | (None, Some(a)) => a.cancelled().await,
            (None, None) => std::future::pending::<()>().await,
        }
    }
}

struct FpSessionState {
    dialing: bool,
    active: bool,
    closed: bool,
    last_active: Instant,

    next_up_offset: u64,
    client_eof_rcvd: bool,
    client_eof_offset: u64,
    client_half_closed: bool,
    pending_up: BTreeMap<u64, Vec<u8>>,
    pending_up_bytes: usize,

    base_acked_down: u64,
    generated_down: u64,
    max_sent_down: u64,
    unacked_down: VecDeque<u8>,
    target_eof: bool,
    target_reset: bool,

    udp_up_buf: Vec<u8>,
    /// Exact bytes currently reserved in `GlobalBufBudget` by this session.
    reserved_bytes: usize,
    leases: Option<SessionLeases>,
}

impl FpSessionState {
    fn new(leases: Option<SessionLeases>) -> Self {
        Self {
            dialing: true,
            active: false,
            closed: false,
            last_active: Instant::now(),
            next_up_offset: 0,
            client_eof_rcvd: false,
            client_eof_offset: 0,
            client_half_closed: false,
            pending_up: BTreeMap::new(),
            pending_up_bytes: 0,
            base_acked_down: 0,
            generated_down: 0,
            max_sent_down: 0,
            unacked_down: VecDeque::new(),
            target_eof: false,
            target_reset: false,
            udp_up_buf: Vec::new(),
            reserved_bytes: 0,
            leases,
        }
    }

    fn used_sess_bytes(&self) -> usize {
        self.unacked_down
            .len()
            .saturating_add(self.pending_up_bytes)
            .saturating_add(self.udp_up_buf.len())
    }

    /// Release all session buffers and return `(freed_budget_bytes, Option<SessionLeases>)`.
    /// Caller MUST drop the returned `SessionLeases` outside of any table/session lock.
    fn mark_closed_and_drain(&mut self) -> (usize, Option<SessionLeases>) {
        self.dialing = false;
        self.active = false;
        self.closed = true;
        let _ = std::mem::take(&mut self.pending_up);
        self.pending_up_bytes = 0;
        let _ = std::mem::take(&mut self.unacked_down);
        self.base_acked_down = self.generated_down;
        let _ = std::mem::take(&mut self.udp_up_buf);
        let freed = std::mem::take(&mut self.reserved_bytes);
        let leases = self.leases.take();
        (freed, leases)
    }
}

struct FpSession {
    sid: [u8; 16],
    open_id: [u8; 16],
    owner_id_lower: String,
    owner_secret: SecretKey32,
    vless_owner: Option<Uuid>,
    is_udp: bool,
    idle_timeout: Duration,
    guard_client_id: String,
    cred_guard_client_id: Option<String>,
    up_lock: tokio::sync::Mutex<()>,
    tx: tokio::sync::Mutex<Option<FpUpstreamWriter>>,
    state: Mutex<FpSessionState>,
    notify: Notify,
    cancel: CancellationToken,
    budget: Arc<GlobalBufBudget>,
}

impl FpSession {
    fn owner_matches(&self, client_id: &str, secret: &SecretKey32) -> bool {
        self.owner_id_lower.eq_ignore_ascii_case(client_id) && &self.owner_secret == secret
    }

    fn record_lease_activity(&self, guard: &ServerClientGuard, up_bytes: u64, down_bytes: u64) {
        let (primary_slot, extra_slot) = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            match st.leases.as_ref() {
                Some(leases) => (
                    Some((
                        leases.primary.norm_ip().to_string(),
                        leases.primary.slot_gen(),
                    )),
                    leases
                        .extra_cred
                        .as_ref()
                        .map(|l| (l.norm_ip().to_string(), l.slot_gen())),
                ),
                None => (None, None),
            }
        };
        if let Some((norm_ip, slot_gen)) = primary_slot {
            guard.record_slot_activity(
                &self.guard_client_id,
                &norm_ip,
                slot_gen,
                up_bytes,
                down_bytes,
            );
        } else {
            guard.add_traffic(&self.guard_client_id, up_bytes, down_bytes);
        }
        if let (Some(cred_id), Some((norm_ip, slot_gen))) =
            (self.cred_guard_client_id.as_deref(), extra_slot)
        {
            guard.record_slot_activity(cred_id, &norm_ip, slot_gen, 0, 0);
        }
    }

    fn close_and_cleanup(&self) -> Option<SessionLeases> {
        let (freed, leases) = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.mark_closed_and_drain()
        };
        if freed > 0 {
            self.budget.release(freed);
        }
        self.cancel.cancel();
        self.notify.notify_waiters();
        leases
    }

    fn is_lease_cancelled(&self) -> bool {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.leases.as_ref().is_some_and(SessionLeases::is_cancelled)
    }

    fn lease_cancel_watch(&self) -> LeaseCancelWatch {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.leases
            .as_ref()
            .map(SessionLeases::cancel_watch)
            .unwrap_or_default()
    }
}

impl Drop for FpSession {
    fn drop(&mut self) {
        let freed = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut st.reserved_bytes)
        };
        if freed > 0 {
            self.budget.release(freed);
        }
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct OpenIdKey {
    owner_id_lower: String,
    secret_digest: [u8; 32],
    open_id: [u8; 16],
    vless_owner: Option<Uuid>,
}

impl OpenIdKey {
    fn new(
        owner_id: &str,
        secret: &SecretKey32,
        open_id: [u8; 16],
        vless_owner: Option<Uuid>,
    ) -> Self {
        let d = Sha256::digest(secret.as_bytes());
        let mut secret_digest = [0u8; 32];
        secret_digest.copy_from_slice(&d);
        Self {
            owner_id_lower: owner_id.to_ascii_lowercase(),
            secret_digest,
            open_id,
            vless_owner,
        }
    }
}

struct FpTable {
    sessions: HashMap<[u8; 16], Arc<FpSession>>,
    open_index: HashMap<OpenIdKey, [u8; 16]>,
}

impl FpTable {
    fn new() -> Self {
        Self {
            sessions: HashMap::new(),
            open_index: HashMap::new(),
        }
    }
}

struct RuntimeConfig {
    path_prefixes: Vec<String>,
    credentials: Vec<FpCredential>,
    vless_clients: Vec<VlessClientSpec>,
    acl: DestinationAcl,
    trusted_proxies: Vec<IpAddr>,
    trust_cf_connecting_ip: bool,
    skip_dns_acl: bool,
    resolve_opts: TargetResolveOptions,
    idle_timeout: Duration,
    max_sessions: usize,
}

fn merge_max_ips(a: u32, b: u32) -> u32 {
    match (a, b) {
        (0, x) | (x, 0) => x,
        (x, y) => x.min(y),
    }
}

fn canonicalize_fp_client_id(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Ok(uuid) = Uuid::parse_str(trimmed) {
        return uuid.hyphenated().to_string();
    }
    normalize_client_id(trimmed)
}

/// Pre-validated FiniteProto configuration ready for infallible hot-reload commit.
pub struct PreparedFpReload {
    rt: Arc<RuntimeConfig>,
    max_global: usize,
}

impl PreparedFpReload {
    /// Guard specs implied by this validated FiniteProto configuration.
    pub fn guard_specs(&self) -> Vec<ClientSpec> {
        self.rt.build_guard_specs()
    }
}

impl RuntimeConfig {
    fn from_config(cfg: FpServerConfig) -> Result<Self> {
        validate_fp_config(&cfg)?;
        let mut prefixes: Vec<String> = cfg
            .path_prefixes
            .iter()
            .filter_map(|p| normalize_path_prefix(p))
            .collect();
        prefixes.sort();
        prefixes.dedup();
        if prefixes.is_empty() {
            prefixes.push("/fp".to_string());
        }
        let idle_timeout = if cfg.idle_timeout.is_zero() {
            FP_DEFAULT_IDLE_TIMEOUT
        } else {
            cfg.idle_timeout
        };
        Ok(Self {
            path_prefixes: prefixes,
            credentials: cfg.credentials,
            vless_clients: cfg.vless_clients,
            acl: cfg.acl,
            trusted_proxies: cfg.trusted_proxies,
            trust_cf_connecting_ip: cfg.trust_cf_connecting_ip,
            skip_dns_acl: cfg.skip_dns_acl,
            resolve_opts: cfg.resolve_opts,
            idle_timeout,
            max_sessions: cfg.max_sessions,
        })
    }

    fn build_guard_specs(&self) -> Vec<ClientSpec> {
        let mut by_id: HashMap<String, u32> = HashMap::new();
        for vc in &self.vless_clients {
            let id = vc.canonical_id();
            by_id
                .entry(id)
                .and_modify(|cur| *cur = merge_max_ips(*cur, vc.max_ips))
                .or_insert(vc.max_ips);
        }
        for cred in &self.credentials {
            let id = if let Some(ou) = cred.owner_uuid {
                ou.hyphenated().to_string()
            } else {
                canonicalize_fp_client_id(&cred.client_id)
            };
            by_id
                .entry(id)
                .and_modify(|cur| *cur = merge_max_ips(*cur, cred.max_ips))
                .or_insert(cred.max_ips);
        }
        by_id
            .into_iter()
            .map(|(id, max_ips)| ClientSpec { id, max_ips })
            .collect()
    }

    fn is_session_authorized(
        &self,
        client_id: &str,
        secret: &SecretKey32,
        vless_owner: Option<Uuid>,
        guard_client_id: &str,
        cred_guard_client_id: Option<&str>,
    ) -> bool {
        let cred_matches = self.credentials.iter().any(|c| {
            if !c.client_id.eq_ignore_ascii_case(client_id) || &c.secret != secret {
                return false;
            }
            if let (Some(ou), Some(vu)) = (c.owner_uuid, vless_owner)
                && ou != vu
            {
                return false;
            }
            let eff_guard_id = if let Some(ou) = c.owner_uuid {
                ou.hyphenated().to_string()
            } else if let Some(vu) = vless_owner {
                vu.hyphenated().to_string()
            } else {
                canonicalize_fp_client_id(&c.client_id)
            };
            let eff_cred_guard_id = (c.owner_uuid.is_none() && vless_owner.is_some())
                .then(|| canonicalize_fp_client_id(&c.client_id))
                .filter(|cid| cid != &eff_guard_id);
            eff_guard_id == guard_client_id && eff_cred_guard_id.as_deref() == cred_guard_client_id
        });
        cred_matches
            && vless_owner.is_none_or(|vu| self.vless_clients.iter().any(|vc| vc.uuid == vu))
    }
}

#[cfg(target_pointer_width = "32")]
const FP_REPLAY_CACHE_MAX: usize = 4096;
#[cfg(not(target_pointer_width = "32"))]
const FP_REPLAY_CACHE_MAX: usize = 16_384;
const FP_REPLAY_TTL_MS: i64 = (FP_AUTH_SKEW_MS as i64) * 2 + 1_000;

struct FpReplayCache {
    /// `replay_key -> (req_ts_ms, exp_ms)`
    entries: HashMap<[u8; 32], (i64, i64)>,
    /// FIFO insertion order: `(replay_key, client_id_lower, req_ts_ms, exp_ms)`
    order: VecDeque<([u8; 32], String, i64, i64)>,
    /// Per-client highest `req_ts_ms` of any *unexpired* entry evicted due to `FP_REPLAY_CACHE_MAX`.
    /// Prevents bounded-cache FIFO eviction from reopening replay of earlier captured `FP_OP_OPEN`
    /// requests within the ±5 min auth skew window, while isolating clients from each other.
    evicted_watermark: HashMap<String, i64>,
}

impl FpReplayCache {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            evicted_watermark: HashMap::new(),
        }
    }

    fn record_evicted_watermark(&mut self, client_id_lower: String, req_ts_ms: i64) {
        self.evicted_watermark
            .entry(client_id_lower)
            .and_modify(|wm| {
                if req_ts_ms > *wm {
                    *wm = req_ts_ms;
                }
            })
            .or_insert(req_ts_ms);
    }

    fn prune(&mut self, now_ms: i64) {
        // Drop watermarks older than the ±5 min acceptance window (`verify_fp_auth` already
        // rejects timestamps below `now_ms - FP_AUTH_SKEW_MS`).
        let min_window_ts = now_ms.saturating_sub(FP_AUTH_SKEW_MS as i64);
        self.evicted_watermark.retain(|_, wm| *wm >= min_window_ts);

        while let Some(front) = self.order.front() {
            if front.3 > now_ms && self.entries.len() <= FP_REPLAY_CACHE_MAX {
                break;
            }
            if let Some((k, cid, ts_ms, exp)) = self.order.pop_front()
                && self.entries.get(&k).copied() == Some((ts_ms, exp))
            {
                self.entries.remove(&k);
                if exp > now_ms {
                    self.record_evicted_watermark(cid, ts_ms);
                }
            }
        }
        if self.entries.len() > FP_REPLAY_CACHE_MAX {
            self.entries.retain(|_, &mut (_, exp)| exp > now_ms);
            while self.entries.len() > FP_REPLAY_CACHE_MAX {
                if let Some((k, cid, ts_ms, exp)) = self.order.pop_front() {
                    if self.entries.get(&k).copied() == Some((ts_ms, exp)) {
                        self.entries.remove(&k);
                        if exp > now_ms {
                            self.record_evicted_watermark(cid, ts_ms);
                        }
                    }
                } else {
                    self.entries.clear();
                    break;
                }
            }
        }
    }

    /// Returns `true` if `key` is fresh and was inserted; `false` if it was already seen
    /// within its replay window or falls at/below this client's capacity-eviction watermark.
    fn check_and_insert(
        &mut self,
        key: [u8; 32],
        client_id: &str,
        req_ts_ms: i64,
        now_ms: i64,
    ) -> bool {
        self.prune(now_ms);
        let cid_lower = client_id.to_ascii_lowercase();
        if let Some(&wm) = self.evicted_watermark.get(&cid_lower)
            && req_ts_ms <= wm
        {
            return false;
        }
        if let Some(&(_, exp)) = self.entries.get(&key)
            && exp > now_ms
        {
            return false;
        }
        let exp = now_ms.saturating_add(FP_REPLAY_TTL_MS);
        self.entries.insert(key, (req_ts_ms, exp));
        self.order.push_back((key, cid_lower, req_ts_ms, exp));
        if self.entries.len() > FP_REPLAY_CACHE_MAX {
            self.prune(now_ms);
        }
        true
    }
}

/// Outcome of serving one HTTP/1.1 request in [`FpServer::handle_one_http_request_outcome`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FpHttpReqResult {
    pub keep_alive: bool,
    pub authenticated: bool,
}

/// Native FiniteProto (`FP01` / `fp/1`) server.
pub struct FpServer {
    config: RwLock<Arc<RuntimeConfig>>,
    reload_mu: Mutex<()>,
    guard: Arc<ServerClientGuard>,
    outbound: Arc<dyn Outbound>,
    table: Mutex<FpTable>,
    replay_cache: Mutex<FpReplayCache>,
    budget: Arc<GlobalBufBudget>,
    req_budget: Arc<GlobalBufBudget>,
    conn_sem: Arc<Semaphore>,
    preauth_conn_sem: Arc<Semaphore>,
    preauth_body_sem: Arc<Semaphore>,
    preauth_ip_counts: Arc<Mutex<HashMap<String, usize>>>,
    preauth_ip_bytes: Arc<Mutex<HashMap<String, usize>>>,
    udp_session_sem: Arc<Semaphore>,
    clock_ms: Arc<dyn Fn() -> i64 + Send + Sync>,
}

impl FpServer {
    pub fn new(
        config: FpServerConfig,
        guard: Arc<ServerClientGuard>,
        outbound: Arc<dyn Outbound>,
    ) -> Result<Arc<Self>> {
        Self::with_clock(config, guard, outbound, Arc::new(current_epoch_ms))
    }

    /// Build the deduplicated `ServerClientGuard` client specs implied by `cfg`
    /// (`vless_clients` + `credentials` owner UUIDs / standalone FP IDs).
    pub fn build_guard_specs(cfg: &FpServerConfig) -> Result<Vec<ClientSpec>> {
        let rt = RuntimeConfig::from_config(cfg.clone())?;
        Ok(rt.build_guard_specs())
    }

    /// Construct an `FpServer` when the caller manages a shared `ServerClientGuard`
    /// (for example, when multiplexing VLESS XHTTP and FiniteProto on the same HTTP listener).
    pub fn new_without_guard_sync(
        config: FpServerConfig,
        guard: Arc<ServerClientGuard>,
        outbound: Arc<dyn Outbound>,
    ) -> Result<Arc<Self>> {
        let max_global = config.max_global_buf_bytes;
        let rt = Arc::new(RuntimeConfig::from_config(config)?);
        Ok(Arc::new(Self {
            config: RwLock::new(rt),
            reload_mu: Mutex::new(()),
            guard,
            outbound,
            table: Mutex::new(FpTable::new()),
            replay_cache: Mutex::new(FpReplayCache::new()),
            budget: Arc::new(GlobalBufBudget::new(max_global)),
            req_budget: Arc::new(GlobalBufBudget::new(FP_MAX_INFLIGHT_REQ_BYTES)),
            conn_sem: Arc::new(Semaphore::new(FP_MAX_CONCURRENT_CONNS)),
            preauth_conn_sem: Arc::new(Semaphore::new(FP_MAX_CONCURRENT_PREAUTH_CONNS)),
            preauth_body_sem: Arc::new(Semaphore::new(FP_MAX_CONCURRENT_PREAUTH_BODIES)),
            preauth_ip_counts: Arc::new(Mutex::new(HashMap::new())),
            preauth_ip_bytes: Arc::new(Mutex::new(HashMap::new())),
            udp_session_sem: Arc::new(Semaphore::new(FP_MAX_UDP_SESSIONS)),
            clock_ms: Arc::new(current_epoch_ms),
        }))
    }

    pub fn with_clock(
        config: FpServerConfig,
        guard: Arc<ServerClientGuard>,
        outbound: Arc<dyn Outbound>,
        clock_ms: Arc<dyn Fn() -> i64 + Send + Sync>,
    ) -> Result<Arc<Self>> {
        let max_global = config.max_global_buf_bytes;
        let rt = Arc::new(RuntimeConfig::from_config(config)?);
        let specs = rt.build_guard_specs();
        guard.sync_clients(&specs);
        Ok(Arc::new(Self {
            config: RwLock::new(rt),
            reload_mu: Mutex::new(()),
            guard,
            outbound,
            table: Mutex::new(FpTable::new()),
            replay_cache: Mutex::new(FpReplayCache::new()),
            budget: Arc::new(GlobalBufBudget::new(max_global)),
            req_budget: Arc::new(GlobalBufBudget::new(FP_MAX_INFLIGHT_REQ_BYTES)),
            conn_sem: Arc::new(Semaphore::new(FP_MAX_CONCURRENT_CONNS)),
            preauth_conn_sem: Arc::new(Semaphore::new(FP_MAX_CONCURRENT_PREAUTH_CONNS)),
            preauth_body_sem: Arc::new(Semaphore::new(FP_MAX_CONCURRENT_PREAUTH_BODIES)),
            preauth_ip_counts: Arc::new(Mutex::new(HashMap::new())),
            preauth_ip_bytes: Arc::new(Mutex::new(HashMap::new())),
            udp_session_sem: Arc::new(Semaphore::new(FP_MAX_UDP_SESSIONS)),
            clock_ms,
        }))
    }

    pub fn guard(&self) -> &Arc<ServerClientGuard> {
        &self.guard
    }

    pub fn global_buf_used(&self) -> usize {
        self.budget.used()
    }

    /// Returns `true` if `peer_ip` belongs to the configured `trusted_proxies` set
    /// (normalizing IPv4-mapped IPv6 addresses).
    pub fn is_trusted_proxy_peer(&self, peer_ip: IpAddr) -> bool {
        let normalized = match peer_ip {
            IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .map(IpAddr::V4)
                .unwrap_or(IpAddr::V6(v6)),
            IpAddr::V4(v4) => IpAddr::V4(v4),
        };
        let cfg_snap = self.config.read().unwrap_or_else(|e| e.into_inner());
        is_trusted_proxy_ip(normalized, &cfg_snap.trusted_proxies)
    }

    pub fn active_session_count(&self) -> usize {
        let tbl = self.table.lock().unwrap_or_else(|e| e.into_inner());
        tbl.sessions.len()
    }

    /// Pre-validate a FiniteProto configuration for two-phase atomic hot-reload.
    pub fn prepare_reload(config: FpServerConfig) -> Result<PreparedFpReload> {
        let max_global = config.max_global_buf_bytes;
        let rt = Arc::new(RuntimeConfig::from_config(config)?);
        Ok(PreparedFpReload { rt, max_global })
    }

    /// Atomically reload configuration and immediately revoke/close any sessions
    /// whose `(client_id, secret)` credential is no longer active.
    pub fn reload_config(&self, config: FpServerConfig) -> Result<()> {
        let prepared = Self::prepare_reload(config)?;
        self.apply_prepared_reload(prepared, true);
        Ok(())
    }

    /// Atomically reload configuration and revoke removed sessions without calling
    /// `self.guard.sync_clients` (used when `self.guard` is synchronized centrally across
    /// multiplexed servers).
    pub fn reload_config_without_guard_sync(&self, config: FpServerConfig) -> Result<()> {
        let prepared = Self::prepare_reload(config)?;
        self.apply_prepared_reload(prepared, false);
        Ok(())
    }

    /// Infallibly install a pre-validated configuration and revoke removed sessions.
    pub fn apply_prepared_reload(&self, prepared: PreparedFpReload, sync_guard: bool) {
        let PreparedFpReload { rt, max_global } = prepared;
        let _reload_guard = self.reload_mu.lock().unwrap_or_else(|e| e.into_inner());
        self.budget.set_max(max_global);
        if sync_guard {
            let specs = rt.build_guard_specs();
            self.guard.sync_clients(&specs);
        }

        // Install new config and evict revoked sessions atomically under `table -> config` lock order.
        let revoked: Vec<Arc<FpSession>> = {
            let mut tbl = self.table.lock().unwrap_or_else(|e| e.into_inner());
            {
                let mut cfg_w = self.config.write().unwrap_or_else(|e| e.into_inner());
                *cfg_w = Arc::clone(&rt);
            }
            let mut to_remove = Vec::new();
            for (&sid, sess) in &tbl.sessions {
                if !rt.is_session_authorized(
                    &sess.owner_id_lower,
                    &sess.owner_secret,
                    sess.vless_owner,
                    &sess.guard_client_id,
                    sess.cred_guard_client_id.as_deref(),
                ) {
                    to_remove.push(sid);
                }
            }
            let mut evicted = Vec::with_capacity(to_remove.len());
            for sid in to_remove {
                if let Some(sess) = tbl.sessions.remove(&sid) {
                    let okey = OpenIdKey::new(
                        &sess.owner_id_lower,
                        &sess.owner_secret,
                        sess.open_id,
                        sess.vless_owner,
                    );
                    if tbl.open_index.get(&okey) == Some(&sid) {
                        tbl.open_index.remove(&okey);
                    }
                    evicted.push(sess);
                }
            }
            evicted
        };

        // Close evicted sessions and drop their leases strictly outside table/state locks.
        for sess in revoked {
            let lease = sess.close_and_cleanup();
            drop(lease);
        }
    }

    /// Close all active/dialing sessions (used on shutdown).
    pub fn close_all_sessions(&self) {
        let all: Vec<Arc<FpSession>> = {
            let mut tbl = self.table.lock().unwrap_or_else(|e| e.into_inner());
            tbl.open_index.clear();
            tbl.sessions.drain().map(|(_, s)| s).collect()
        };
        for sess in all {
            let lease = sess.close_and_cleanup();
            drop(lease);
        }
    }

    /// Reap idle, drained, reset, or guard-evicted sessions.
    pub fn reap_stale_sessions(&self) {
        let now = Instant::now();
        let to_close: Vec<Arc<FpSession>> = {
            let mut tbl = self.table.lock().unwrap_or_else(|e| e.into_inner());
            let mut expired_sids = Vec::new();
            for (&sid, sess) in &tbl.sessions {
                let st = sess.state.lock().unwrap_or_else(|e| e.into_inner());
                if st.closed {
                    expired_sids.push(sid);
                    continue;
                }
                if st.leases.as_ref().is_some_and(SessionLeases::is_cancelled) {
                    expired_sids.push(sid);
                    continue;
                }
                let idle = now.saturating_duration_since(st.last_active);
                if st.dialing {
                    if idle > FP_DIAL_TIMEOUT + FP_WRITE_TIMEOUT + Duration::from_secs(5) {
                        expired_sids.push(sid);
                    }
                    continue;
                }
                let mut limit = sess.idle_timeout;
                if (st.target_reset || (st.target_eof && st.unacked_down.is_empty()))
                    && limit > FP_DRAINED_TIMEOUT
                {
                    limit = FP_DRAINED_TIMEOUT;
                }
                if idle > limit {
                    expired_sids.push(sid);
                }
            }
            let mut out = Vec::with_capacity(expired_sids.len());
            for sid in expired_sids {
                if let Some(sess) = tbl.sessions.remove(&sid) {
                    let okey = OpenIdKey::new(
                        &sess.owner_id_lower,
                        &sess.owner_secret,
                        sess.open_id,
                        sess.vless_owner,
                    );
                    if tbl.open_index.get(&okey) == Some(&sid) {
                        tbl.open_index.remove(&okey);
                    }
                    out.push(sess);
                }
            }
            out
        };

        for sess in to_close {
            let lease = sess.close_and_cleanup();
            drop(lease);
        }
    }

    fn remove_session_if_present(&self, sess: &Arc<FpSession>) {
        let removed = {
            let mut tbl = self.table.lock().unwrap_or_else(|e| e.into_inner());
            let same = tbl
                .sessions
                .get(&sess.sid)
                .is_some_and(|cur| Arc::ptr_eq(cur, sess));
            if same {
                let s = tbl.sessions.remove(&sess.sid);
                let okey = OpenIdKey::new(
                    &sess.owner_id_lower,
                    &sess.owner_secret,
                    sess.open_id,
                    sess.vless_owner,
                );
                if tbl.open_index.get(&okey) == Some(&sess.sid) {
                    tbl.open_index.remove(&okey);
                }
                s
            } else {
                None
            }
        };
        let lease = if let Some(s) = removed {
            s.close_and_cleanup()
        } else {
            sess.close_and_cleanup()
        };
        drop(lease);
    }

    /// Serve incoming HTTP/1.1 connections on `listener` until `stop` is cancelled.
    pub async fn serve_listener(
        self: Arc<Self>,
        listener: TcpListener,
        stop: CancellationToken,
    ) -> Result<()> {
        struct ListenerGuard {
            stop: CancellationToken,
            reaper: tokio::task::JoinHandle<()>,
            server: Arc<FpServer>,
        }
        impl Drop for ListenerGuard {
            fn drop(&mut self) {
                self.stop.cancel();
                self.reaper.abort();
                self.server.close_all_sessions();
            }
        }

        let listener_stop = stop.child_token();
        let reaper_server = Arc::clone(&self);
        let reaper_stop = listener_stop.clone();
        let reaper_handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(FP_REAPER_INTERVAL);
            ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    biased;
                    _ = reaper_stop.cancelled() => break,
                    _ = ticker.tick() => reaper_server.reap_stale_sessions(),
                }
            }
        });
        let _guard = ListenerGuard {
            stop: listener_stop.clone(),
            reaper: reaper_handle,
            server: Arc::clone(&self),
        };

        loop {
            let accepted = tokio::select! {
                biased;
                _ = listener_stop.cancelled() => break,
                res = listener.accept() => res,
            };
            let (stream, peer) = match accepted {
                Ok(pair) => pair,
                Err(_) => {
                    tokio::select! {
                        biased;
                        _ = listener_stop.cancelled() => break,
                        _ = tokio::time::sleep(ACCEPT_ERR_BACKOFF) => continue,
                    }
                }
            };
            let _ = stream.set_nodelay(true);
            let Ok(permit) = Arc::clone(&self.conn_sem).try_acquire_owned() else {
                drop(stream);
                continue;
            };
            let Ok(preauth_permit) = Arc::clone(&self.preauth_conn_sem).try_acquire_owned() else {
                drop(permit);
                drop(stream);
                continue;
            };
            let srv = Arc::clone(&self);
            let conn_stop = listener_stop.clone();
            tokio::spawn(async move {
                let _permit = permit;
                srv.handle_http_conn_with_preauth(stream, peer, conn_stop, Some(preauth_permit))
                    .await;
            });
        }

        Ok(())
    }

    /// Serve one HTTP/1.1 connection (supports keep-alive pipelined sequential requests).
    pub async fn handle_http_conn<S>(
        self: Arc<Self>,
        stream: S,
        peer: SocketAddr,
        stop: CancellationToken,
    ) where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let Ok(preauth_permit) = Arc::clone(&self.preauth_conn_sem).try_acquire_owned() else {
            return;
        };
        self.handle_http_conn_with_preauth(stream, peer, stop, Some(preauth_permit))
            .await;
    }

    async fn handle_http_conn_with_preauth<S>(
        self: Arc<Self>,
        stream: S,
        peer: SocketAddr,
        stop: CancellationToken,
        mut preauth_permit: Option<OwnedSemaphorePermit>,
    ) where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mut reader = BufReader::with_capacity(FP_BUF_READER_CAP, stream);
        let mut has_authenticated = false;
        let mut proxy_promoted = false;
        let mut unauth_reqs = 0usize;

        loop {
            // Re-check `trusted_proxies` live on every iteration so hot-reload removal takes
            // effect immediately and never leaves a dropped-preauth socket unguarded.
            let is_trusted_proxy = self.is_trusted_proxy_peer(peer.ip());
            if proxy_promoted && !has_authenticated && !is_trusted_proxy {
                return;
            }
            let idle_trusted =
                (has_authenticated && unauth_reqs == 0) || (proxy_promoted && is_trusted_proxy);
            let read_timeout = if idle_trusted {
                FP_KEEPALIVE_IDLE_TIMEOUT
            } else {
                FP_IO_HEADER_TIMEOUT
            };
            let allow_unauth_keep_alive =
                is_trusted_proxy || unauth_reqs + 1 < FP_MAX_UNAUTH_REQS_PER_CONN;

            let outcome = self
                .handle_one_http_request_outcome(
                    &mut reader,
                    peer,
                    read_timeout,
                    allow_unauth_keep_alive,
                    &mut preauth_permit,
                    &stop,
                )
                .await;
            let is_trusted_proxy_now = self.is_trusted_proxy_peer(peer.ip());
            if outcome.authenticated {
                has_authenticated = true;
                unauth_reqs = 0;
                drop(preauth_permit.take());
            } else if is_trusted_proxy_now {
                proxy_promoted = true;
                unauth_reqs = 0;
                drop(preauth_permit.take());
            } else {
                if proxy_promoted && !has_authenticated {
                    return;
                }
                unauth_reqs += 1;
                if unauth_reqs >= FP_MAX_UNAUTH_REQS_PER_CONN {
                    return;
                }
            }
            if !outcome.keep_alive {
                return;
            }
        }
    }

    /// Serve exactly ONE HTTP/1.1 request from `reader` and return `true` if the connection may
    /// remain open for subsequent keep-alive requests (leaving `reader` positioned cleanly at the
    /// start of the next request, including any already-buffered pipelined bytes).
    pub async fn handle_one_http_request<S>(
        self: &Arc<Self>,
        reader: &mut BufReader<S>,
        peer: SocketAddr,
        read_timeout: Duration,
        stop: &CancellationToken,
    ) -> bool
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut no_permit = None;
        self.handle_one_http_request_outcome(reader, peer, read_timeout, true, &mut no_permit, stop)
            .await
            .keep_alive
    }

    /// Serve exactly ONE HTTP/1.1 request and return both keep-alive eligibility and whether
    /// the request passed full authenticated FiniteProto verification (non-replay).
    /// When `preauth_permit` is supplied, it is released immediately upon fresh-nonce auth
    /// BEFORE any upstream dial or response write.
    pub async fn handle_one_http_request_outcome<S>(
        self: &Arc<Self>,
        reader: &mut BufReader<S>,
        peer: SocketAddr,
        read_timeout: Duration,
        allow_unauth_keep_alive: bool,
        preauth_permit: &mut Option<OwnedSemaphorePermit>,
        stop: &CancellationToken,
    ) -> FpHttpReqResult
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let closed_unauth = FpHttpReqResult {
            keep_alive: false,
            authenticated: false,
        };
        // Wait for the first byte of the next request with `read_timeout` (up to 60s on keep-alive),
        // then bound reading the entire request head strictly to remaining time on first-request
        // connections (never doubling `FP_IO_HEADER_TIMEOUT`), or a fresh `FP_IO_HEADER_TIMEOUT`
        // once a keep-alive peer sends the first byte of a subsequent request.
        let wait_start = TokioInstant::now();
        let first_ok = tokio::select! {
            biased;
            _ = stop.cancelled() => return closed_unauth,
            res = timeout(read_timeout, reader.fill_buf()) => match res {
                Ok(Ok(buf)) => !buf.is_empty(),
                _ => false,
            },
        };
        if !first_ok {
            return closed_unauth;
        }
        let head_timeout = if read_timeout <= FP_IO_HEADER_TIMEOUT {
            let rem = read_timeout.saturating_sub(wait_start.elapsed());
            if rem.is_zero() {
                return closed_unauth;
            }
            rem
        } else {
            FP_IO_HEADER_TIMEOUT
        };
        let preauth_ip_spec = {
            let cfg_snap = self.config.read().unwrap_or_else(|e| e.into_inner());
            let peer_ip = match peer.ip() {
                IpAddr::V6(v6) => v6
                    .to_ipv4_mapped()
                    .map(IpAddr::V4)
                    .unwrap_or(IpAddr::V6(v6)),
                IpAddr::V4(v4) => IpAddr::V4(v4),
            };
            if is_trusted_proxy_ip(peer_ip, &cfg_snap.trusted_proxies) {
                None
            } else {
                Some(PreauthIpByteCap {
                    map: Arc::clone(&self.preauth_ip_bytes),
                    key: normalize_client_ip(&peer_ip.to_string()),
                    cap: FP_MAX_PREAUTH_REQ_BYTES_PER_IP,
                    held: 0,
                })
            }
        };
        let mut req_lease = ReqBudgetLease::new(Arc::clone(&self.req_budget), preauth_ip_spec);
        let head = tokio::select! {
            biased;
            _ = stop.cancelled() => return closed_unauth,
            res = timeout(head_timeout, read_http_head(reader, &mut req_lease)) => match res {
                Ok(Ok(Some(head))) => head,
                Ok(Ok(None)) => return closed_unauth, // clean EOF
                Ok(Err(HttpParseError::Busy)) => {
                    drop(req_lease);
                    let _ = write_plain_http(reader.get_mut(), 503, "Service Unavailable", "busy\n", false, false, stop).await;
                    return closed_unauth;
                }
                Ok(Err(HttpParseError::UriTooLong)) => {
                    drop(req_lease);
                    let _ = write_plain_http(reader.get_mut(), 414, "URI Too Long", "uri too long\n", false, false, stop).await;
                    return closed_unauth;
                }
                Ok(Err(HttpParseError::PayloadTooLarge)) => {
                    drop(req_lease);
                    let _ = write_plain_http(reader.get_mut(), 413, "Payload Too Large", "payload too large\n", false, false, stop).await;
                    return closed_unauth;
                }
                Ok(Err(HttpParseError::BadRequest)) => {
                    drop(req_lease);
                    let _ = write_plain_http(reader.get_mut(), 400, "Bad Request", "bad request\n", false, false, stop).await;
                    return closed_unauth;
                }
                Ok(Err(HttpParseError::Io)) | Err(_) => return closed_unauth,
            },
        };

        self.dispatch_request(
            reader,
            head,
            req_lease,
            peer,
            allow_unauth_keep_alive,
            preauth_permit,
            stop,
        )
        .await
    }

    /// Handle one parsed HTTP request head (pre-validating path/version/auth BEFORE reading body
    /// incrementally so unauthenticated requests cannot amplify memory).
    #[allow(clippy::too_many_arguments)]
    async fn dispatch_request<S: AsyncRead + AsyncWrite + Unpin>(
        self: &Arc<Self>,
        reader: &mut BufReader<S>,
        mut head: ParsedHttpHead,
        mut req_lease: ReqBudgetLease,
        peer: SocketAddr,
        allow_unauth_keep_alive: bool,
        preauth_permit: &mut Option<OwnedSemaphorePermit>,
        stop: &CancellationToken,
    ) -> FpHttpReqResult {
        let closed_unauth = FpHttpReqResult {
            keep_alive: false,
            authenticated: false,
        };
        let cfg = self
            .config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let is_head = head.method.eq_ignore_ascii_case("HEAD");
        let early_ka = allow_unauth_keep_alive && head.keep_alive && !head.has_body_carrier;

        if !is_supported_fp_method(&head.method) {
            drop(head);
            drop(req_lease);
            let _ = write_plain_http(
                reader.get_mut(),
                405,
                "Method Not Allowed",
                "method not allowed\n",
                is_head,
                false,
                stop,
            )
            .await;
            return closed_unauth;
        }

        if best_matching_prefix(&head.path, &cfg.path_prefixes).is_none() {
            drop(head);
            drop(req_lease);
            let ka = write_plain_http(
                reader.get_mut(),
                404,
                "Not Found",
                "not found\n",
                is_head,
                early_ka,
                stop,
            )
            .await
            .is_ok()
                && early_ka;
            return FpHttpReqResult {
                keep_alive: ka,
                authenticated: false,
            };
        }

        if head.fp_version.is_none() && head.fp_auth.is_none() {
            drop(head);
            drop(req_lease);
            let ka = write_plain_http(
                reader.get_mut(),
                404,
                "Not Found",
                "not found\n",
                is_head,
                early_ka,
                stop,
            )
            .await
            .is_ok()
                && early_ka;
            return FpHttpReqResult {
                keep_alive: ka,
                authenticated: false,
            };
        }

        if cfg.credentials.is_empty() {
            drop(head);
            drop(req_lease);
            let ka = write_plain_http(
                reader.get_mut(),
                403,
                "Forbidden",
                "forbidden\n",
                is_head,
                early_ka,
                stop,
            )
            .await
            .is_ok()
                && early_ka;
            return FpHttpReqResult {
                keep_alive: ka,
                authenticated: false,
            };
        }

        // 1. Query-string secret guard & X-FP-Version exact check -> 400 BAD_REQUEST (before reading body!).
        if query_has_forbidden_secret_param(&head.query)
            || head.fp_version.as_deref() != Some(FP_PROTO_VERSION)
        {
            drop(head);
            drop(req_lease);
            let eresp = FpResponseEnvelope::error(FP_STATUS_BAD_REQUEST, 0, [0u8; 16], 0);
            let ka = write_fp_response(
                reader.get_mut(),
                400,
                "Bad Request",
                &eresp,
                is_head,
                early_ka,
                stop,
            )
            .await
            .is_ok()
                && early_ka;
            return FpHttpReqResult {
                keep_alive: ka,
                authenticated: false,
            };
        }

        // 2. Pre-validate X-FP-Auth syntax and timestamp skew BEFORE reading body (without
        //    checking whether `client_id` exists in `cfg.credentials`, eliminating any 401-vs-400
        //    `client_id` enumeration oracle).
        let now_ms = (self.clock_ms)();
        if !precheck_fp_auth_head(&head, now_ms) {
            drop(head);
            drop(req_lease);
            let eresp = FpResponseEnvelope::error(FP_STATUS_UNAUTHORIZED, 0, [0u8; 16], 0);
            let ka = write_fp_response(
                reader.get_mut(),
                401,
                "Unauthorized",
                &eresp,
                is_head,
                early_ka,
                stop,
            )
            .await
            .is_ok()
                && early_ka;
            return FpHttpReqResult {
                keep_alive: ka,
                authenticated: false,
            };
        }

        // 3. Read HTTP body incrementally (bounded by `req_budget`, global pre-auth concurrency
        //    semaphore, and per-client-IP pre-auth cap normalized to IPv6 /64) so neither
        //    single-IP/prefix slow-body floods nor multi-connection body bursts can lock out
        //    legitimate clients or OOM 64 MiB routers.
        let (body, preauth_body_permit, _preauth_ip_guard) = if head.has_body_carrier {
            // `X-FP-Data` headers are unused whenever a body carrier is present; free them
            // before attaching per-IP byte caps and waiting on `read_http_body_incremental`.
            if !head.fp_data_raw.is_empty() {
                let unused_hdr = std::mem::take(&mut head.fp_data_raw);
                let unused_len = unused_hdr.len();
                drop(unused_hdr);
                req_lease.release_part(unused_len);
            }
            let eff_ip = normalize_client_ip(&resolve_client_ip_from_headers(
                head.x_forwarded_for.as_deref(),
                head.cf_connecting_ip.as_deref(),
                peer,
                &cfg,
            ));
            if !req_lease.attach_preauth_ip(
                Arc::clone(&self.preauth_ip_bytes),
                eff_ip.clone(),
                FP_MAX_PREAUTH_REQ_BYTES_PER_IP,
            ) {
                drop(head);
                drop(req_lease);
                let _ = write_plain_http(
                    reader.get_mut(),
                    503,
                    "Service Unavailable",
                    "busy\n",
                    is_head,
                    false,
                    stop,
                )
                .await;
                return closed_unauth;
            }
            let Some(ip_guard) = PreauthIpGuard::try_acquire(
                &self.preauth_ip_counts,
                eff_ip,
                FP_MAX_PREAUTH_BODIES_PER_IP,
            ) else {
                drop(head);
                drop(req_lease);
                let _ = write_plain_http(
                    reader.get_mut(),
                    503,
                    "Service Unavailable",
                    "busy\n",
                    is_head,
                    false,
                    stop,
                )
                .await;
                return closed_unauth;
            };
            let Ok(permit) = self.preauth_body_sem.try_acquire() else {
                drop(ip_guard);
                drop(head);
                drop(req_lease);
                let _ = write_plain_http(
                    reader.get_mut(),
                    503,
                    "Service Unavailable",
                    "busy\n",
                    is_head,
                    false,
                    stop,
                )
                .await;
                return closed_unauth;
            };
            let read_res = tokio::select! {
                biased;
                _ = stop.cancelled() => return closed_unauth,
                r = timeout(
                    FP_PREAUTH_BODY_TIMEOUT,
                    read_http_body_incremental(reader, head.chunked, head.content_length, &mut req_lease),
                ) => r,
            };
            match read_res {
                Ok(Ok(b)) => (b, Some(permit), Some(ip_guard)),
                Ok(Err(HttpParseError::Busy)) => {
                    drop(permit);
                    drop(ip_guard);
                    drop(head);
                    drop(req_lease);
                    let _ = write_plain_http(
                        reader.get_mut(),
                        503,
                        "Service Unavailable",
                        "busy\n",
                        is_head,
                        false,
                        stop,
                    )
                    .await;
                    return closed_unauth;
                }
                Ok(Err(HttpParseError::PayloadTooLarge)) => {
                    drop(permit);
                    drop(ip_guard);
                    drop(head);
                    drop(req_lease);
                    let _ = write_plain_http(
                        reader.get_mut(),
                        413,
                        "Payload Too Large",
                        "payload too large\n",
                        is_head,
                        false,
                        stop,
                    )
                    .await;
                    return closed_unauth;
                }
                Ok(Err(HttpParseError::BadRequest)) => {
                    drop(permit);
                    drop(ip_guard);
                    drop(head);
                    drop(req_lease);
                    let _ = write_plain_http(
                        reader.get_mut(),
                        400,
                        "Bad Request",
                        "bad request\n",
                        is_head,
                        false,
                        stop,
                    )
                    .await;
                    return closed_unauth;
                }
                Ok(Err(_)) | Err(_) => return closed_unauth,
            }
        } else {
            (Vec::new(), None, None)
        };

        let mut req = ParsedHttpRequest {
            method: head.method,
            path: head.path,
            keep_alive: head.keep_alive,
            fp_auth: head.fp_auth,
            fp_data_raw: head.fp_data_raw,
            has_body_carrier: head.has_body_carrier,
            x_forwarded_for: head.x_forwarded_for,
            cf_connecting_ip: head.cf_connecting_ip,
        };
        let keep_alive = req.keep_alive;
        let writer = reader.get_mut();

        // Extract raw FP payload without retaining `req.fp_data_raw` alongside decoded bytes.
        let raw_fp_bytes: Vec<u8> = if req.has_body_carrier {
            let unused_hdr = std::mem::take(&mut req.fp_data_raw);
            let unused_len = unused_hdr.len();
            drop(unused_hdr);
            req_lease.release_part(unused_len);
            body
        } else if !req.fp_data_raw.is_empty() {
            let fp_data_raw = std::mem::take(&mut req.fp_data_raw);
            let raw_hdr_len = fp_data_raw.len();
            let decoded = decode_fp_b64_lenient(&fp_data_raw);
            drop(fp_data_raw);
            match decoded {
                Ok(bytes) => {
                    if let Some(excess) = raw_hdr_len.checked_sub(bytes.len()) {
                        req_lease.release_part(excess);
                    }
                    bytes
                }
                Err(_) => {
                    drop(req);
                    drop(preauth_body_permit);
                    drop(_preauth_ip_guard);
                    drop(req_lease);
                    let unauth_ka = allow_unauth_keep_alive && keep_alive;
                    let eresp = FpResponseEnvelope::error(FP_STATUS_BAD_REQUEST, 0, [0u8; 16], 0);
                    let ka = write_fp_response(
                        writer,
                        400,
                        "Bad Request",
                        &eresp,
                        is_head,
                        unauth_ka,
                        stop,
                    )
                    .await
                    .is_ok()
                        && unauth_ka;
                    return FpHttpReqResult {
                        keep_alive: ka,
                        authenticated: false,
                    };
                }
            }
        } else {
            Vec::new()
        };

        // 4. Full X-FP-Auth HMAC verification -> 401 UNAUTHORIZED on any failure.
        let Some((matched_cred, replay_key, req_ts_ms)) =
            verify_fp_auth(&req, &cfg.credentials, &raw_fp_bytes, now_ms)
        else {
            // Free ALL request buffers BEFORE releasing permits/budget and awaiting the 401 write.
            drop(raw_fp_bytes);
            drop(req);
            drop(preauth_body_permit);
            drop(_preauth_ip_guard);
            drop(req_lease);
            let unauth_ka = allow_unauth_keep_alive && keep_alive;
            let eresp = FpResponseEnvelope::error(FP_STATUS_UNAUTHORIZED, 0, [0u8; 16], 0);
            let ka = write_fp_response(
                writer,
                401,
                "Unauthorized",
                &eresp,
                is_head,
                unauth_ka,
                stop,
            )
            .await
            .is_ok()
                && unauth_ka;
            return FpHttpReqResult {
                keep_alive: ka,
                authenticated: false,
            };
        };
        drop(preauth_body_permit);
        drop(_preauth_ip_guard);
        req_lease.release_preauth_ip();

        // 5. Decode 54-byte FP01 binary request envelope.
        let mut fpreq = match decode_fp_request(&raw_fp_bytes) {
            Ok(env) => env,
            Err(_) => {
                drop(raw_fp_bytes);
                drop(req);
                drop(req_lease);
                let unauth_ka = allow_unauth_keep_alive && keep_alive;
                let eresp = FpResponseEnvelope::error(FP_STATUS_BAD_REQUEST, 0, [0u8; 16], 0);
                let ka =
                    write_fp_response(writer, 400, "Bad Request", &eresp, is_head, unauth_ka, stop)
                        .await
                        .is_ok()
                        && unauth_ka;
                return FpHttpReqResult {
                    keep_alive: ka,
                    authenticated: false,
                };
            }
        };

        // 5b. Nonce replay protection within the ±5 min auth skew window.
        // Exact replays are rejected with 401, except idempotent HTTP retries of an `FP_OP_OPEN`
        // whose `OpenIdKey` still maps to an active session — served directly via
        // `wait_idempotent_open` without re-entering `handle_open`, DNS, or `ServerClientGuard`.
        let is_fresh_nonce = {
            let mut rc = self.replay_cache.lock().unwrap_or_else(|e| e.into_inner());
            rc.check_and_insert(replay_key, &matched_cred.client_id, req_ts_ms, now_ms)
        };
        if !is_fresh_nonce {
            if fpreq.op == FP_OP_OPEN {
                let looks_vless = fpreq.payload.first() == Some(&0x00) && fpreq.payload.len() >= 22;
                let replay_vless_owner = looks_vless
                    .then(|| {
                        parse_vless_header(fpreq.payload, &cfg.vless_clients)
                            .ok()
                            .filter(|v| {
                                (v.command == VLESS_CMD_TCP || v.command == VLESS_CMD_UDP)
                                    && matched_cred.owner_uuid.is_none_or(|ou| v.client_uuid == ou)
                            })
                            .map(|v| v.client_uuid)
                    })
                    .flatten();
                if (!looks_vless || replay_vless_owner.is_some())
                    && let Some(existing) = self.find_idempotent_session(&OpenIdKey::new(
                        &matched_cred.client_id,
                        &matched_cred.secret,
                        fpreq.sid,
                        replay_vless_owner,
                    ))
                {
                    let open_sid = fpreq.sid;
                    drop(raw_fp_bytes);
                    drop(req);
                    drop(req_lease);
                    let (http_code, http_reason, resp_env) =
                        wait_idempotent_open(&existing, open_sid, stop).await;
                    // Replayed idempotent OPENs must NOT drop `preauth_permit` or promote an
                    // untrusted connection out of `preauth_conn_sem`; fresh-nonce UP/DOWN will.
                    let unauth_ka = allow_unauth_keep_alive && keep_alive;
                    let ka = write_fp_response(
                        writer,
                        http_code,
                        http_reason,
                        &resp_env,
                        is_head,
                        unauth_ka,
                        stop,
                    )
                    .await
                    .is_ok()
                        && unauth_ka;
                    return FpHttpReqResult {
                        keep_alive: ka,
                        authenticated: false,
                    };
                }
            }
            drop(raw_fp_bytes);
            drop(req);
            drop(req_lease);
            let unauth_ka = allow_unauth_keep_alive && keep_alive;
            let eresp = FpResponseEnvelope::error(FP_STATUS_UNAUTHORIZED, 0, [0u8; 16], 0);
            let ka = write_fp_response(
                writer,
                401,
                "Unauthorized",
                &eresp,
                is_head,
                unauth_ka,
                stop,
            )
            .await
            .is_ok()
                && unauth_ka;
            return FpHttpReqResult {
                keep_alive: ka,
                authenticated: false,
            };
        }

        // Release connection-level pre-auth slot immediately once HMAC + fresh-nonce verification
        // succeeds, BEFORE any slow upstream DNS/dial/write or response flush.
        drop(preauth_permit.take());

        if is_head && fpreq.max_down_bytes as usize > FP_HEAD_MAX_DOWN_BYTES {
            fpreq.max_down_bytes = FP_HEAD_MAX_DOWN_BYTES as u32;
        }

        let (http_code, http_reason, resp_env) = match fpreq.op {
            FP_OP_OPEN => {
                let client_ip = resolve_effective_client_ip(&req, peer, &cfg);
                self.handle_open(&cfg, &matched_cred, &client_ip, &fpreq, stop)
                    .await
            }
            FP_OP_UP => self.handle_up(&matched_cred, &fpreq, stop).await,
            FP_OP_DOWN => self.handle_down(&matched_cred, &fpreq, stop).await,
            FP_OP_CLOSE => self.handle_close(&matched_cred, &fpreq),
            _ => (
                400,
                "Bad Request",
                FpResponseEnvelope::error(FP_STATUS_BAD_REQUEST, 0, fpreq.sid, 0),
            ),
        };
        drop(raw_fp_bytes);
        drop(req);
        drop(req_lease);

        let ka = write_fp_response(
            writer,
            http_code,
            http_reason,
            &resp_env,
            is_head,
            keep_alive,
            stop,
        )
        .await
        .is_ok()
            && keep_alive;
        FpHttpReqResult {
            keep_alive: ka,
            authenticated: true,
        }
    }

    async fn handle_open(
        self: &Arc<Self>,
        cfg: &Arc<RuntimeConfig>,
        cred: &FpCredential,
        client_ip: &str,
        req: &FpRequestEnvelope<'_>,
        stop: &CancellationToken,
    ) -> (u16, &'static str, FpResponseEnvelope) {
        if sid_is_zero(&req.sid) || req.payload.is_empty() {
            return (
                400,
                "Bad Request",
                FpResponseEnvelope::error(FP_STATUS_BAD_REQUEST, 0, req.sid, 0),
            );
        }

        // Parse payload: (1) VLESS v0 header (TCP/UDP only), (2) udp://host:port, (3) host:port.
        let mut vless_framed = false;
        let mut is_udp = false;
        let mut vless_owner: Option<Uuid> = None;
        let mut initial_up: &[u8] = &[];

        let target: TargetAddr = if req.payload[0] == 0x00 && req.payload.len() >= 22 {
            match parse_vless_header(req.payload, &cfg.vless_clients) {
                Ok(vreq) if vreq.command == VLESS_CMD_TCP || vreq.command == VLESS_CMD_UDP => {
                    if let Some(ou) = cred.owner_uuid
                        && vreq.client_uuid != ou
                    {
                        return (
                            403,
                            "Forbidden",
                            FpResponseEnvelope::error(FP_STATUS_FORBIDDEN, 0, req.sid, 0),
                        );
                    }
                    vless_framed = true;
                    is_udp = vreq.command == VLESS_CMD_UDP;
                    vless_owner = Some(vreq.client_uuid);
                    initial_up = &req.payload[vreq.header_len..];
                    vreq.target
                }
                _ => {
                    return (
                        400,
                        "Bad Request",
                        FpResponseEnvelope::error(FP_STATUS_BAD_REQUEST, 0, req.sid, 0),
                    );
                }
            }
        } else if req.payload.len() > 6 && req.payload[..6].eq_ignore_ascii_case(b"udp://") {
            is_udp = true;
            match parse_host_port_payload(&req.payload[6..]) {
                Some(t) => t,
                None => {
                    return (
                        400,
                        "Bad Request",
                        FpResponseEnvelope::error(FP_STATUS_BAD_REQUEST, 0, req.sid, 0),
                    );
                }
            }
        } else {
            match parse_host_port_payload(req.payload) {
                Some(t) => t,
                None => {
                    return (
                        400,
                        "Bad Request",
                        FpResponseEnvelope::error(FP_STATUS_BAD_REQUEST, 0, req.sid, 0),
                    );
                }
            }
        };

        // Reject QUIC (UDP/443) so clients fall back to TCP/443.
        if is_udp && target.port() == 443 {
            return (
                403,
                "Forbidden",
                FpResponseEnvelope::error(FP_STATUS_FORBIDDEN, 0, req.sid, 0),
            );
        }

        // Check destination ACL & resolve targets with bounded timeout and shutdown cancellation
        // before allocating session/guard resources.
        let resolve_res = tokio::select! {
            biased;
            _ = stop.cancelled() => {
                return (
                    502,
                    "Bad Gateway",
                    FpResponseEnvelope::error(FP_STATUS_DIAL_ERROR, 0, req.sid, 0),
                );
            }
            r = timeout(
                FP_DIAL_TIMEOUT,
                resolve_and_check_targets_with_options(
                    &target,
                    (!is_udp && !initial_up.is_empty()).then_some(initial_up),
                    cfg.acl,
                    cfg.skip_dns_acl,
                    &cfg.resolve_opts,
                ),
            ) => r,
        };
        let dial_targets = match resolve_res {
            Ok(Ok(t)) => t,
            Ok(Err(ResolveAclError::Blocked)) => {
                return (
                    403,
                    "Forbidden",
                    FpResponseEnvelope::error(FP_STATUS_FORBIDDEN, 0, req.sid, 0),
                );
            }
            Ok(Err(ResolveAclError::ResolveFailed)) | Err(_) => {
                return (
                    502,
                    "Bad Gateway",
                    FpResponseEnvelope::error(FP_STATUS_DIAL_ERROR, 0, req.sid, 0),
                );
            }
        };

        let guard_client_id = if let Some(ou) = cred.owner_uuid {
            ou.hyphenated().to_string()
        } else if let Some(vu) = vless_owner {
            vu.hyphenated().to_string()
        } else {
            canonicalize_fp_client_id(&cred.client_id)
        };

        let okey = OpenIdKey::new(&cred.client_id, &cred.secret, req.sid, vless_owner);

        // Fast idempotency check before acquiring a new ClientGuard lease.
        if let Some(existing) = self.find_idempotent_session(&okey) {
            return wait_idempotent_open(&existing, req.sid, stop).await;
        }

        // Bound concurrent UDP sessions (`run_udp_reader` allocates a 64 KiB datagram buffer per
        // active UDP session) before acquiring guard leases or dialing.
        let udp_permit = if is_udp {
            match self.udp_session_sem.clone().try_acquire_owned() {
                Ok(p) => Some(p),
                Err(_) => {
                    return (
                        503,
                        "Service Unavailable",
                        FpResponseEnvelope::error(FP_STATUS_RESOURCE_LIMIT, 0, req.sid, 0),
                    );
                }
            }
        } else {
            None
        };

        let cred_guard_client_id = (cred.owner_uuid.is_none() && vless_owner.is_some())
            .then(|| canonicalize_fp_client_id(&cred.client_id))
            .filter(|cid| cid != &guard_client_id);

        // Re-check shutdown and live credentials before acquiring a ClientGuard lease so a stale
        // in-flight request after async DNS cannot leak a post-shutdown lease or evict a rotated slot.
        if stop.is_cancelled() {
            return (
                502,
                "Bad Gateway",
                FpResponseEnvelope::error(FP_STATUS_DIAL_ERROR, 0, req.sid, 0),
            );
        }
        {
            let cur_cfg = self.config.read().unwrap_or_else(|e| e.into_inner());
            if !cur_cfg.is_session_authorized(
                &cred.client_id,
                &cred.secret,
                vless_owner,
                &guard_client_id,
                cred_guard_client_id.as_deref(),
            ) {
                return (
                    401,
                    "Unauthorized",
                    FpResponseEnvelope::error(FP_STATUS_UNAUTHORIZED, 0, req.sid, 0),
                );
            }
        }

        // Acquire ServerClientGuard lease(s) atomically (outside table lock!).
        // When an unowned FP credential tunnels a VLESS user, `acquire_pair` validates BOTH
        // records under a single lock before any eviction so a blocked/cooldown VLESS user
        // cannot evict legitimate users sharing the FP credential (and vice versa).
        let lease = if let Some(ref cid) = cred_guard_client_id {
            match self
                .guard
                .acquire_pair(&guard_client_id, cid, client_ip, ConnKind::Web)
            {
                Ok((primary, extra_cred)) => SessionLeases {
                    primary,
                    extra_cred: Some(extra_cred),
                },
                Err(_) => {
                    return (
                        429,
                        "Too Many Requests",
                        FpResponseEnvelope::error(FP_STATUS_RESOURCE_LIMIT, 0, req.sid, 0),
                    );
                }
            }
        } else {
            match self
                .guard
                .acquire(&guard_client_id, client_ip, ConnKind::Web)
            {
                Ok(primary) => SessionLeases {
                    primary,
                    extra_cred: None,
                },
                Err(_) => {
                    return (
                        429,
                        "Too Many Requests",
                        FpResponseEnvelope::error(FP_STATUS_RESOURCE_LIMIT, 0, req.sid, 0),
                    );
                }
            }
        };

        // Insert dialing session atomically under `table -> config` lock order
        // (preventing stale-config TOCTOU against concurrent `reload_config`).
        let (sess, existing_instead) = {
            let mut tbl = self.table.lock().unwrap_or_else(|e| e.into_inner());
            let cur_cfg = self
                .config
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if stop.is_cancelled() {
                drop(tbl);
                drop(lease);
                return (
                    502,
                    "Bad Gateway",
                    FpResponseEnvelope::error(FP_STATUS_DIAL_ERROR, 0, req.sid, 0),
                );
            }
            if !cur_cfg.is_session_authorized(
                &cred.client_id,
                &cred.secret,
                vless_owner,
                &guard_client_id,
                cred_guard_client_id.as_deref(),
            ) {
                drop(tbl);
                drop(lease);
                return (
                    401,
                    "Unauthorized",
                    FpResponseEnvelope::error(FP_STATUS_UNAUTHORIZED, 0, req.sid, 0),
                );
            }
            if let Some(&existing_sid) = tbl.open_index.get(&okey)
                && let Some(existing) = tbl.sessions.get(&existing_sid).cloned()
            {
                drop(tbl);
                drop(lease);
                (None, Some(existing))
            } else if tbl.sessions.len() >= cur_cfg.max_sessions {
                drop(tbl);
                drop(lease);
                return (
                    503,
                    "Service Unavailable",
                    FpResponseEnvelope::error(FP_STATUS_RESOURCE_LIMIT, 0, req.sid, 0),
                );
            } else {
                // Generate unique non-zero server-assigned sid.
                let mut assigned_sid = [0u8; 16];
                let mut sid_ok = false;
                for _ in 0..8 {
                    if let Ok(candidate) = random_nonzero_sid()
                        && !tbl.sessions.contains_key(&candidate)
                    {
                        assigned_sid = candidate;
                        sid_ok = true;
                        break;
                    }
                }
                if !sid_ok {
                    drop(tbl);
                    drop(lease);
                    return (
                        503,
                        "Service Unavailable",
                        FpResponseEnvelope::error(FP_STATUS_RESOURCE_LIMIT, 0, req.sid, 0),
                    );
                }

                // If VLESS-framed, reserve 2 bytes for `[0x00, 0x00]` downlink header now.
                if vless_framed && !self.budget.try_reserve(2) {
                    drop(tbl);
                    drop(lease);
                    return (
                        503,
                        "Service Unavailable",
                        FpResponseEnvelope::error(FP_STATUS_RESOURCE_LIMIT, 0, req.sid, 0),
                    );
                }

                let mut st = FpSessionState::new(Some(lease));
                if vless_framed {
                    st.unacked_down.extend([0x00, 0x00]);
                    st.generated_down = 2;
                    st.reserved_bytes = 2;
                }
                let sess = Arc::new(FpSession {
                    sid: assigned_sid,
                    open_id: req.sid,
                    owner_id_lower: cred.client_id.to_ascii_lowercase(),
                    owner_secret: cred.secret.clone(),
                    vless_owner,
                    is_udp,
                    idle_timeout: cur_cfg.idle_timeout,
                    guard_client_id: guard_client_id.clone(),
                    cred_guard_client_id,
                    up_lock: tokio::sync::Mutex::new(()),
                    tx: tokio::sync::Mutex::new(None),
                    state: Mutex::new(st),
                    notify: Notify::new(),
                    cancel: CancellationToken::new(),
                    budget: Arc::clone(&self.budget),
                });
                tbl.sessions.insert(assigned_sid, Arc::clone(&sess));
                tbl.open_index.insert(okey.clone(), assigned_sid);
                (Some(sess), None)
            }
        };

        if let Some(existing) = existing_instead {
            drop(udp_permit);
            return wait_idempotent_open(&existing, req.sid, stop).await;
        }
        let sess = sess.unwrap();

        // Ensure an abandoned/cancelled `handle_open` future always cancels `dial_stop` and
        // removes the unpublished dialing session (freeing table slot, budget, and guard leases).
        struct DialingCleanupGuard<'a> {
            server: &'a FpServer,
            sess: Option<Arc<FpSession>>,
        }
        impl Drop for DialingCleanupGuard<'_> {
            fn drop(&mut self) {
                if let Some(sess) = self.sess.take() {
                    self.server.remove_session_if_present(&sess);
                }
            }
        }
        let mut cleanup_guard = DialingCleanupGuard {
            server: self,
            sess: Some(Arc::clone(&sess)),
        };

        // Build combined cancellation token for dial & initial write (server stop | session cancel | guard lease cancel).
        let dial_stop = CancellationToken::new();
        let _dial_stop_guard = dial_stop.clone().drop_guard();
        let lease_cancel = sess.lease_cancel_watch();
        let dial_watcher =
            if stop.is_cancelled() || sess.cancel.is_cancelled() || lease_cancel.is_cancelled() {
                dial_stop.cancel();
                None
            } else {
                let ds = dial_stop.clone();
                let ss = stop.clone();
                let sc = sess.cancel.clone();
                Some(tokio::spawn(async move {
                    tokio::select! {
                        _ = ss.cancelled() => ds.cancel(),
                        _ = sc.cancelled() => ds.cancel(),
                        _ = lease_cancel.cancelled() => ds.cancel(),
                        _ = ds.cancelled() => {}
                    }
                }))
            };

        // Dial target outside any lock.
        let dial_deadline = TokioInstant::now() + FP_DIAL_TIMEOUT;
        enum Dialed {
            Tcp(ProxyStream),
            Udp(Arc<dyn PacketStream>, TargetAddr),
        }
        let dialed = if is_udp {
            dial_udp_targets(&*self.outbound, &dial_targets, dial_deadline, &dial_stop)
                .await
                .map(|(pkt, addr)| Dialed::Udp(Arc::from(pkt), addr))
        } else {
            dial_tcp_targets(&*self.outbound, &dial_targets, dial_deadline, &dial_stop)
                .await
                .map(Dialed::Tcp)
        };

        let Some(dialed) = dialed else {
            dial_stop.cancel();
            if let Some(h) = dial_watcher {
                h.abort();
            }
            let revoked = self.is_session_revoked(&sess);
            cleanup_guard.sess = None;
            self.remove_session_if_present(&sess);
            if revoked {
                return (
                    401,
                    "Unauthorized",
                    FpResponseEnvelope::error(FP_STATUS_UNAUTHORIZED, 0, req.sid, 0),
                );
            }
            return (
                502,
                "Bad Gateway",
                FpResponseEnvelope::error(FP_STATUS_DIAL_ERROR, 0, req.sid, 0),
            );
        };

        // Post-dial revocation check BEFORE sending any initial_up bytes.
        if self.is_session_revoked(&sess) || dial_stop.is_cancelled() {
            dial_stop.cancel();
            if let Some(h) = dial_watcher {
                h.abort();
            }
            cleanup_guard.sess = None;
            self.remove_session_if_present(&sess);
            return (
                401,
                "Unauthorized",
                FpResponseEnvelope::error(FP_STATUS_UNAUTHORIZED, 0, req.sid, 0),
            );
        }

        // Split upstream transport and send optional VLESS initial_up.
        match dialed {
            Dialed::Tcp(stream) => {
                let (mut rh, mut wh) = tokio::io::split(stream);
                if !initial_up.is_empty() {
                    let write_res = tokio::select! {
                        biased;
                        _ = dial_stop.cancelled() => Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled")),
                        r = timeout(FP_WRITE_TIMEOUT, async {
                            wh.write_all(initial_up).await?;
                            wh.flush().await
                        }) => match r {
                            Ok(inner) => inner,
                            Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "initial write timeout")),
                        },
                    };
                    if write_res.is_err() {
                        dial_stop.cancel();
                        if let Some(h) = dial_watcher {
                            h.abort();
                        }
                        let revoked = self.is_session_revoked(&sess);
                        cleanup_guard.sess = None;
                        self.remove_session_if_present(&sess);
                        return if revoked {
                            (
                                401,
                                "Unauthorized",
                                FpResponseEnvelope::error(FP_STATUS_UNAUTHORIZED, 0, req.sid, 0),
                            )
                        } else {
                            (
                                502,
                                "Bad Gateway",
                                FpResponseEnvelope::error(FP_STATUS_DIAL_ERROR, 0, req.sid, 0),
                            )
                        };
                    }
                }
                dial_stop.cancel();
                if let Some(h) = dial_watcher {
                    h.abort();
                }

                // Final atomic publish check under table lock.
                if !self
                    .publish_session(&sess, FpUpstreamWriter::Tcp(wh), stop)
                    .await
                {
                    let revoked = self.is_session_revoked(&sess);
                    cleanup_guard.sess = None;
                    self.remove_session_if_present(&sess);
                    return if revoked {
                        (
                            401,
                            "Unauthorized",
                            FpResponseEnvelope::error(FP_STATUS_UNAUTHORIZED, 0, req.sid, 0),
                        )
                    } else {
                        (
                            502,
                            "Bad Gateway",
                            FpResponseEnvelope::error(FP_STATUS_DIAL_ERROR, 0, req.sid, 0),
                        )
                    };
                }
                cleanup_guard.sess = None;

                if !initial_up.is_empty() {
                    sess.record_lease_activity(&self.guard, initial_up.len() as u64, 0);
                }

                // Spawn background TCP reader task.
                let srv = Arc::clone(self);
                let rsess = Arc::clone(&sess);
                let rstop = stop.clone();
                tokio::spawn(async move {
                    srv.run_tcp_reader(rsess, &mut rh, rstop).await;
                });
            }
            Dialed::Udp(pkt_stream, udp_target) => {
                if !initial_up.is_empty() {
                    let urc = self
                        .udp_feed_and_send(
                            &sess,
                            &pkt_stream,
                            &udp_target,
                            initial_up,
                            None,
                            &dial_stop,
                        )
                        .await;
                    if urc != UdpSendOutcome::Ok {
                        dial_stop.cancel();
                        if let Some(h) = dial_watcher {
                            h.abort();
                        }
                        let revoked = self.is_session_revoked(&sess);
                        cleanup_guard.sess = None;
                        self.remove_session_if_present(&sess);
                        return if revoked {
                            (
                                401,
                                "Unauthorized",
                                FpResponseEnvelope::error(FP_STATUS_UNAUTHORIZED, 0, req.sid, 0),
                            )
                        } else if matches!(urc, UdpSendOutcome::ResourceLimit { .. }) {
                            (
                                503,
                                "Service Unavailable",
                                FpResponseEnvelope::error(FP_STATUS_RESOURCE_LIMIT, 0, req.sid, 0),
                            )
                        } else {
                            (
                                502,
                                "Bad Gateway",
                                FpResponseEnvelope::error(FP_STATUS_DIAL_ERROR, 0, req.sid, 0),
                            )
                        };
                    }
                }
                dial_stop.cancel();
                if let Some(h) = dial_watcher {
                    h.abort();
                }

                let writer = FpUpstreamWriter::Udp {
                    stream: Arc::clone(&pkt_stream),
                    target: udp_target,
                };
                if !self.publish_session(&sess, writer, stop).await {
                    let revoked = self.is_session_revoked(&sess);
                    cleanup_guard.sess = None;
                    self.remove_session_if_present(&sess);
                    return if revoked {
                        (
                            401,
                            "Unauthorized",
                            FpResponseEnvelope::error(FP_STATUS_UNAUTHORIZED, 0, req.sid, 0),
                        )
                    } else {
                        (
                            502,
                            "Bad Gateway",
                            FpResponseEnvelope::error(FP_STATUS_DIAL_ERROR, 0, req.sid, 0),
                        )
                    };
                }
                cleanup_guard.sess = None;

                if !initial_up.is_empty() {
                    sess.record_lease_activity(&self.guard, initial_up.len() as u64, 0);
                }

                // Spawn background UDP reader task (holds `udp_permit` for its entire lifetime).
                let srv = Arc::clone(self);
                let rsess = Arc::clone(&sess);
                let rstop = stop.clone();
                tokio::spawn(async move {
                    let _udp_permit = udp_permit;
                    srv.run_udp_reader(rsess, pkt_stream, rstop).await;
                });
            }
        }

        (
            200,
            "OK",
            FpResponseEnvelope {
                status: FP_STATUS_OK,
                flags: 0,
                sid: sess.sid,
                acked_up_offset: 0,
                down_offset_start: 0,
                down_offset_end: 0,
                target_eof_offset: 0,
                payload: Vec::new(),
            },
        )
    }

    async fn publish_session(
        &self,
        sess: &Arc<FpSession>,
        writer: FpUpstreamWriter,
        stop: &CancellationToken,
    ) -> bool {
        {
            let mut tx = sess.tx.lock().await;
            *tx = Some(writer);
        }
        let tbl = self.table.lock().unwrap_or_else(|e| e.into_inner());
        let cur_cfg = self
            .config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let mut st = sess.state.lock().unwrap_or_else(|e| e.into_inner());
        let in_table = tbl
            .sessions
            .get(&sess.sid)
            .is_some_and(|cur| Arc::ptr_eq(cur, sess));
        if stop.is_cancelled()
            || !in_table
            || st.closed
            || !cur_cfg.is_session_authorized(
                &sess.owner_id_lower,
                &sess.owner_secret,
                sess.vless_owner,
                &sess.guard_client_id,
                sess.cred_guard_client_id.as_deref(),
            )
            || st.leases.as_ref().is_some_and(SessionLeases::is_cancelled)
        {
            return false;
        }
        st.dialing = false;
        st.active = true;
        st.last_active = Instant::now();
        drop(st);
        drop(tbl);
        sess.notify.notify_waiters();
        true
    }

    fn is_session_revoked(&self, sess: &FpSession) -> bool {
        let _tbl = self.table.lock().unwrap_or_else(|e| e.into_inner());
        let cur_cfg = self
            .config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if !cur_cfg.is_session_authorized(
            &sess.owner_id_lower,
            &sess.owner_secret,
            sess.vless_owner,
            &sess.guard_client_id,
            sess.cred_guard_client_id.as_deref(),
        ) {
            return true;
        }
        let st = sess.state.lock().unwrap_or_else(|e| e.into_inner());
        st.closed || st.leases.as_ref().is_some_and(SessionLeases::is_cancelled)
    }

    fn find_idempotent_session(&self, okey: &OpenIdKey) -> Option<Arc<FpSession>> {
        let tbl = self.table.lock().unwrap_or_else(|e| e.into_inner());
        let sid = tbl.open_index.get(okey)?;
        tbl.sessions.get(sid).cloned()
    }

    fn lookup_active_session(
        &self,
        sid: &[u8; 16],
        cred: &FpCredential,
    ) -> Result<Arc<FpSession>, (u16, &'static str, u8)> {
        let sess = {
            let tbl = self.table.lock().unwrap_or_else(|e| e.into_inner());
            tbl.sessions.get(sid).cloned()
        };
        let Some(sess) = sess else {
            return Err((410, "Gone", FP_STATUS_UNKNOWN_SESSION));
        };
        {
            let st = sess.state.lock().unwrap_or_else(|e| e.into_inner());
            if !st.active || st.closed {
                return Err((410, "Gone", FP_STATUS_UNKNOWN_SESSION));
            }
        }
        if !sess.owner_matches(&cred.client_id, &cred.secret) {
            return Err((403, "Forbidden", FP_STATUS_FORBIDDEN));
        }
        if sess.is_lease_cancelled() {
            self.remove_session_if_present(&sess);
            return Err((410, "Gone", FP_STATUS_UNKNOWN_SESSION));
        }
        Ok(sess)
    }

    async fn handle_up(
        self: &Arc<Self>,
        cred: &FpCredential,
        req: &FpRequestEnvelope<'_>,
        stop: &CancellationToken,
    ) -> (u16, &'static str, FpResponseEnvelope) {
        let sess = match self.lookup_active_session(&req.sid, cred) {
            Ok(s) => s,
            Err((code, reason, status)) => {
                let flags = if status == FP_STATUS_UNKNOWN_SESSION {
                    FP_RESP_FLAG_SESSION_CLOSED
                } else {
                    0
                };
                return (
                    code,
                    reason,
                    FpResponseEnvelope::error(status, flags, req.sid, 0),
                );
            }
        };

        let Some(end_off) = req.up_offset.checked_add(req.payload.len() as u64) else {
            return (
                400,
                "Bad Request",
                FpResponseEnvelope::error(FP_STATUS_BAD_REQUEST, 0, req.sid, 0),
            );
        };

        // Serialize uplink operations per session without blocking DOWN or table locks.
        let _up_guard = sess.up_lock.lock().await;

        enum UpSegment<'a> {
            Borrowed(&'a [u8]),
            Owned(Vec<u8>, usize),
        }
        impl UpSegment<'_> {
            fn as_slice(&self) -> &[u8] {
                match self {
                    Self::Borrowed(s) => s,
                    Self::Owned(v, skip) => &v[*skip..],
                }
            }
        }
        enum UpWriteData<'a> {
            Empty,
            Borrowed(&'a [u8]),
            TcpSegments {
                segments: Vec<UpSegment<'a>>,
                total_len: usize,
            },
            UdpAssembled(Vec<u8>),
        }
        impl UpWriteData<'_> {
            fn total_len(&self) -> usize {
                match self {
                    Self::Empty => 0,
                    Self::Borrowed(s) => s.len(),
                    Self::TcpSegments { total_len, .. } => *total_len,
                    Self::UdpAssembled(v) => v.len(),
                }
            }
            fn is_empty(&self) -> bool {
                self.total_len() == 0
            }
        }

        let mut inflight_lease = BudgetLease::new(Arc::clone(&self.budget));
        let (to_write, ooo_only_acked, base_up_off, popped_ranges, deferred_ooo) = {
            let mut st = sess.state.lock().unwrap_or_else(|e| e.into_inner());
            if !st.active || st.closed {
                return (
                    410,
                    "Gone",
                    FpResponseEnvelope::error(
                        FP_STATUS_UNKNOWN_SESSION,
                        FP_RESP_FLAG_SESSION_CLOSED,
                        req.sid,
                        0,
                    ),
                );
            }
            if st.leases.as_ref().is_some_and(SessionLeases::is_cancelled) {
                drop(st);
                self.remove_session_if_present(&sess);
                return (
                    410,
                    "Gone",
                    FpResponseEnvelope::error(
                        FP_STATUS_UNKNOWN_SESSION,
                        FP_RESP_FLAG_SESSION_CLOSED,
                        req.sid,
                        0,
                    ),
                );
            }
            st.last_active = Instant::now();

            // Validate & apply downlink ACK.
            let freed_ack = match apply_ack_down_locked(&mut st, req.ack_down_offset) {
                Ok(n) => n,
                Err(()) => {
                    return (
                        400,
                        "Bad Request",
                        FpResponseEnvelope::error(FP_STATUS_BAD_REQUEST, 0, req.sid, 0),
                    );
                }
            };
            if freed_ack > 0 {
                self.budget.release(freed_ack);
                sess.notify.notify_waiters();
            }

            // Once upstream reset/write-timeout occurred, reject further uplink writes so a
            // retried or queued `FP_OP_UP` can never corrupt a half-written TCP stream, while
            // still returning buffered downlink bytes and `FP_RESP_FLAG_TARGET_RESET`.
            if st.target_reset {
                let resp = build_down_slice_locked(
                    &mut st,
                    sess.sid,
                    req.want_down_offset,
                    req.max_down_bytes,
                );
                return (200, "OK", resp);
            }

            // Validate EOF flag & conflicting offsets (reject EOF before already-acked or pending data).
            if (req.flags & FP_REQ_FLAG_EOF) != 0 {
                let exceeds_pending = st
                    .pending_up
                    .iter()
                    .any(|(&k, v)| k.saturating_add(v.len() as u64) > end_off);
                if (st.client_eof_rcvd && st.client_eof_offset != end_off)
                    || end_off < st.next_up_offset
                    || exceeds_pending
                {
                    return (
                        400,
                        "Bad Request",
                        FpResponseEnvelope::error(FP_STATUS_BAD_REQUEST, 0, req.sid, 0),
                    );
                }
                st.client_eof_rcvd = true;
                st.client_eof_offset = end_off;
            } else if st.client_eof_rcvd && end_off > st.client_eof_offset {
                return (
                    400,
                    "Bad Request",
                    FpResponseEnvelope::error(FP_STATUS_BAD_REQUEST, 0, req.sid, 0),
                );
            }

            // Deduplicate already-acked prefix (compare in u64 before casting for 32-bit MIPS safety).
            let mut up_off = req.up_offset;
            let mut payload = req.payload;
            if up_off < st.next_up_offset {
                let overlap_u64 = st.next_up_offset - up_off;
                if overlap_u64 >= payload.len() as u64 {
                    payload = &[];
                } else {
                    payload = &payload[overlap_u64 as usize..];
                }
                up_off = st.next_up_offset;
            }

            let base_off = st.next_up_offset;
            let has_ready_pending = st.pending_up.keys().next().is_some_and(|&k| k <= base_off);

            // Pure out-of-order uplink segment (no ready prefix at `next_up_offset`) -> store in pending_up.
            if !has_ready_pending && up_off > base_off && !payload.is_empty() {
                if !st.pending_up.contains_key(&up_off) {
                    let plen = payload.len();
                    if st.pending_up.len() >= FP_MAX_PENDING_UP
                        || st.used_sess_bytes().saturating_add(plen) > FP_MAX_SESS_BUF
                        || !self.budget.try_reserve(plen)
                    {
                        let acked = st.next_up_offset;
                        return (
                            429,
                            "Too Many Requests",
                            FpResponseEnvelope::error(FP_STATUS_BACKPRESSURE, 0, req.sid, acked),
                        );
                    }
                    st.pending_up.insert(up_off, payload.to_vec());
                    st.pending_up_bytes += plen;
                    st.reserved_bytes += plen;
                }
                (
                    UpWriteData::Empty,
                    Some(base_off),
                    base_off,
                    Vec::new(),
                    None,
                )
            } else if up_off == base_off && !payload.is_empty() && !has_ready_pending {
                // Fast path: in-order uplink with no pending_up merge -> zero copy!
                let next_key = st.pending_up.keys().next().copied();
                let payload_end = up_off.saturating_add(payload.len() as u64);
                let merges_pending = next_key.is_some_and(|k| k <= payload_end);
                if !merges_pending {
                    (
                        UpWriteData::Borrowed(payload),
                        None,
                        base_off,
                        Vec::new(),
                        None,
                    )
                } else if !sess.is_udp {
                    // TCP zero-copy chunk list: keep all popped pending_up bytes charged to
                    // `inflight_lease` until after `write_all` completes and chunks are dropped.
                    let mut segments: Vec<UpSegment<'_>> = vec![UpSegment::Borrowed(payload)];
                    let mut total_len = payload.len();
                    let mut cursor = payload_end;
                    let mut freed_pending = 0usize;
                    while let Some(&k) = st.pending_up.keys().next() {
                        if k > cursor {
                            break;
                        }
                        let chunk = st.pending_up.remove(&k).unwrap();
                        let clen = chunk.len();
                        st.pending_up_bytes -= clen;
                        st.reserved_bytes -= clen;
                        freed_pending += clen;
                        let chunk_end = k.saturating_add(clen as u64);
                        if chunk_end > cursor {
                            let skip = (cursor - k) as usize;
                            total_len += clen - skip;
                            segments.push(UpSegment::Owned(chunk, skip));
                            cursor = chunk_end;
                        }
                    }
                    inflight_lease.absorb_existing(freed_pending);
                    (
                        UpWriteData::TcpSegments {
                            segments,
                            total_len,
                        },
                        None,
                        base_off,
                        Vec::new(),
                        None,
                    )
                } else {
                    // UDP merge: assemble into a single contiguous buffer without keeping a
                    // duplicate `popped_pending` Vec; record `(stream_off, start, len)` ranges
                    // so `ResourceLimit` can restore unconsumed previously-accepted OOO bytes
                    // directly from `assembled` while `inflight_lease` retains the `pending_up`
                    // budget until dropped.
                    // Pre-scan exact contiguous merged length across `st.pending_up` (<= 16 entries)
                    // so unmerged OOO chunks beyond the first gap never inflate `assembled` capacity.
                    let mut scan_cursor = payload_end;
                    for (&k, v) in &st.pending_up {
                        if k > scan_cursor {
                            break;
                        }
                        scan_cursor = scan_cursor.max(k.saturating_add(v.len() as u64));
                    }
                    let exact_len = (scan_cursor - base_off) as usize;
                    let mut assembled = Vec::with_capacity(exact_len);
                    assembled.extend_from_slice(payload);
                    let mut cursor = payload_end;
                    let mut freed_pending = 0usize;
                    let mut popped_ranges: Vec<(u64, usize, usize)> = Vec::new();
                    while let Some(&k) = st.pending_up.keys().next() {
                        if k > cursor {
                            break;
                        }
                        let chunk = st.pending_up.remove(&k).unwrap();
                        let clen = chunk.len();
                        st.pending_up_bytes -= clen;
                        st.reserved_bytes -= clen;
                        freed_pending += clen;
                        let chunk_end = k.saturating_add(clen as u64);
                        if chunk_end > base_off {
                            let eff_k = k.max(base_off);
                            let eff_skip = (eff_k - k) as usize;
                            let eff_slice = &chunk[eff_skip..];
                            let a_start = (eff_k - base_off) as usize;
                            let a_end = a_start + eff_slice.len();
                            if a_end > assembled.len() {
                                assembled.resize(a_end, 0);
                            }
                            assembled[a_start..a_end].copy_from_slice(eff_slice);
                            popped_ranges.push((eff_k, a_start, eff_slice.len()));
                            cursor = cursor.max(chunk_end);
                        }
                    }
                    inflight_lease.absorb_existing(freed_pending);
                    (
                        UpWriteData::UdpAssembled(assembled),
                        None,
                        base_off,
                        popped_ranges,
                        None,
                    )
                }
            } else if has_ready_pending {
                if !sess.is_udp {
                    // TCP zero-copy splice: move pending_up chunks without copying or keeping
                    // `popped_pending`, retaining their budget in `inflight_lease` until sent.
                    let mut segments: Vec<UpSegment<'_>> = Vec::new();
                    let mut total_len = 0usize;
                    let mut cursor = base_off;
                    let mut freed_pending = 0usize;
                    let mut payload_consumed = payload.is_empty();
                    loop {
                        if !payload_consumed && up_off <= cursor {
                            let p_end_off = up_off.saturating_add(payload.len() as u64);
                            if p_end_off > cursor {
                                let skip = (cursor - up_off) as usize;
                                total_len += payload.len() - skip;
                                segments.push(UpSegment::Borrowed(&payload[skip..]));
                                cursor = p_end_off;
                            }
                            payload_consumed = true;
                            continue;
                        }
                        let Some(&k) = st.pending_up.keys().next() else {
                            break;
                        };
                        if k > cursor {
                            break;
                        }
                        let chunk = st.pending_up.remove(&k).unwrap();
                        let clen = chunk.len();
                        st.pending_up_bytes -= clen;
                        st.reserved_bytes -= clen;
                        freed_pending += clen;
                        let chunk_end = k.saturating_add(clen as u64);
                        if chunk_end > cursor {
                            let skip = (cursor - k) as usize;
                            total_len += clen - skip;
                            segments.push(UpSegment::Owned(chunk, skip));
                            cursor = chunk_end;
                        }
                    }
                    inflight_lease.absorb_existing(freed_pending);
                    let deferred_ooo = (!payload_consumed).then_some((up_off, payload));
                    (
                        UpWriteData::TcpSegments {
                            segments,
                            total_len,
                        },
                        None,
                        base_off,
                        Vec::new(),
                        deferred_ooo,
                    )
                } else {
                    // UDP splice: assemble into a single contiguous buffer without keeping a
                    // duplicate `popped_pending` Vec; record `(stream_off, start, len)` ranges
                    // for previously-accepted OOO bytes while retaining their budget in
                    // `inflight_lease`.
                    // Pre-scan exact contiguous merged length across `payload` + `st.pending_up`.
                    let mut scan_cursor = base_off;
                    let mut scan_payload_used = payload.is_empty();
                    let mut pending_iter = st.pending_up.iter().peekable();
                    loop {
                        if !scan_payload_used && up_off <= scan_cursor {
                            scan_cursor =
                                scan_cursor.max(up_off.saturating_add(payload.len() as u64));
                            scan_payload_used = true;
                            continue;
                        }
                        let Some(&(&k, v)) = pending_iter.peek() else {
                            break;
                        };
                        if k > scan_cursor {
                            break;
                        }
                        pending_iter.next();
                        scan_cursor = scan_cursor.max(k.saturating_add(v.len() as u64));
                    }
                    let exact_len = (scan_cursor - base_off) as usize;
                    let mut assembled = Vec::with_capacity(exact_len);
                    let mut cursor = base_off;
                    let mut freed_pending = 0usize;
                    let mut payload_consumed = payload.is_empty();
                    let mut popped_ranges: Vec<(u64, usize, usize)> = Vec::new();
                    loop {
                        if !payload_consumed && up_off <= cursor {
                            let p_end_off = up_off.saturating_add(payload.len() as u64);
                            if p_end_off > cursor {
                                let skip = (cursor - up_off) as usize;
                                assembled.extend_from_slice(&payload[skip..]);
                                cursor = p_end_off;
                            }
                            payload_consumed = true;
                            continue;
                        }
                        let Some(&k) = st.pending_up.keys().next() else {
                            break;
                        };
                        if k > cursor {
                            break;
                        }
                        let chunk = st.pending_up.remove(&k).unwrap();
                        let clen = chunk.len();
                        st.pending_up_bytes -= clen;
                        st.reserved_bytes -= clen;
                        freed_pending += clen;
                        let chunk_end = k.saturating_add(clen as u64);
                        if chunk_end > base_off {
                            let eff_k = k.max(base_off);
                            let eff_skip = (eff_k - k) as usize;
                            let eff_slice = &chunk[eff_skip..];
                            let a_start = (eff_k - base_off) as usize;
                            let a_end = a_start + eff_slice.len();
                            if a_end > assembled.len() {
                                assembled.resize(a_end, 0);
                            }
                            assembled[a_start..a_end].copy_from_slice(eff_slice);
                            popped_ranges.push((eff_k, a_start, eff_slice.len()));
                            cursor = cursor.max(chunk_end);
                        }
                    }
                    inflight_lease.absorb_existing(freed_pending);
                    let deferred_ooo = (!payload_consumed).then_some((up_off, payload));
                    (
                        UpWriteData::UdpAssembled(assembled),
                        None,
                        base_off,
                        popped_ranges,
                        deferred_ooo,
                    )
                }
            } else {
                (UpWriteData::Empty, None, base_off, Vec::new(), None)
            }
        };

        if let Some(acked) = ooo_only_acked {
            return (
                200,
                "OK",
                FpResponseEnvelope {
                    status: FP_STATUS_OK,
                    flags: 0,
                    sid: sess.sid,
                    acked_up_offset: acked,
                    down_offset_start: 0,
                    down_offset_end: 0,
                    target_eof_offset: 0,
                    payload: Vec::new(),
                },
            );
        }

        // Transmit contiguous uplink bytes outside state lock while keeping `inflight_lease` active.
        let write_len = to_write.total_len();
        if !to_write.is_empty() {
            let (write_stop, _write_guard) = link_cancellation(sess.cancel.clone(), stop.clone());

            let write_outcome = {
                let mut tx_guard = sess.tx.lock().await;
                match tx_guard.as_mut() {
                    None => WriteOutcome::Reset,
                    Some(FpUpstreamWriter::Tcp(wh)) => {
                        let res = tokio::select! {
                            biased;
                            _ = write_stop.cancelled() => Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled")),
                            r = timeout(FP_WRITE_TIMEOUT, async {
                                match &to_write {
                                    UpWriteData::Borrowed(s) => {
                                        wh.write_all(s).await?;
                                    }
                                    UpWriteData::TcpSegments { segments, .. } => {
                                        for seg in segments {
                                            let slice = seg.as_slice();
                                            if !slice.is_empty() {
                                                wh.write_all(slice).await?;
                                            }
                                        }
                                    }
                                    UpWriteData::UdpAssembled(assembled) => {
                                        wh.write_all(assembled).await?;
                                    }
                                    UpWriteData::Empty => {}
                                }
                                wh.flush().await
                            }) => match r {
                                Ok(inner) => inner,
                                Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "write timeout")),
                            },
                        };
                        if res.is_ok() {
                            WriteOutcome::Ok
                        } else {
                            // Close/drop the half-written TCP upstream writer immediately so no
                            // subsequent `FP_OP_UP` can append duplicate/corrupted bytes onto it.
                            *tx_guard = None;
                            WriteOutcome::Reset
                        }
                    }
                    Some(FpUpstreamWriter::Udp { stream, target }) => {
                        let stream = Arc::clone(stream);
                        let target = target.clone();
                        drop(tx_guard);
                        let udp_slice: &[u8] = match &to_write {
                            UpWriteData::Borrowed(s) => s,
                            UpWriteData::UdpAssembled(assembled) => assembled,
                            UpWriteData::Empty | UpWriteData::TcpSegments { .. } => &[],
                        };
                        match self
                            .udp_feed_and_send(
                                &sess,
                                &stream,
                                &target,
                                udp_slice,
                                Some(&mut inflight_lease),
                                &write_stop,
                            )
                            .await
                        {
                            UdpSendOutcome::Ok => WriteOutcome::Ok,
                            UdpSendOutcome::ResourceLimit { consumed } => {
                                WriteOutcome::ResourceLimit { consumed }
                            }
                            UdpSendOutcome::Fatal => WriteOutcome::Reset,
                        }
                    }
                }
            };
            drop(_write_guard);

            match write_outcome {
                WriteOutcome::Ok => {
                    drop(to_write);
                    drop(inflight_lease);
                    sess.notify.notify_waiters();
                    let deferred_bp_acked = {
                        let mut st = sess.state.lock().unwrap_or_else(|e| e.into_inner());
                        if st.closed {
                            return (
                                410,
                                "Gone",
                                FpResponseEnvelope::error(
                                    FP_STATUS_UNKNOWN_SESSION,
                                    FP_RESP_FLAG_SESSION_CLOSED,
                                    req.sid,
                                    0,
                                ),
                            );
                        }
                        st.next_up_offset += write_len as u64;
                        if let Some((ooo_off, ooo_payload)) = deferred_ooo
                            && ooo_off > st.next_up_offset
                            && !ooo_payload.is_empty()
                            && !st.pending_up.contains_key(&ooo_off)
                        {
                            let plen = ooo_payload.len();
                            if st.pending_up.len() >= FP_MAX_PENDING_UP
                                || st.used_sess_bytes().saturating_add(plen) > FP_MAX_SESS_BUF
                                || !self.budget.try_reserve(plen)
                            {
                                Some(st.next_up_offset)
                            } else {
                                st.pending_up.insert(ooo_off, ooo_payload.to_vec());
                                st.pending_up_bytes += plen;
                                st.reserved_bytes += plen;
                                None
                            }
                        } else {
                            None
                        }
                    };
                    sess.record_lease_activity(&self.guard, write_len as u64, 0);
                    if let Some(acked) = deferred_bp_acked {
                        return (
                            429,
                            "Too Many Requests",
                            FpResponseEnvelope::error(FP_STATUS_BACKPRESSURE, 0, req.sid, acked),
                        );
                    }
                }
                WriteOutcome::ResourceLimit { consumed } => {
                    let mut reset_resp: Option<FpResponseEnvelope> = None;
                    let acked = {
                        let mut st = sess.state.lock().unwrap_or_else(|e| e.into_inner());
                        if st.closed {
                            return (
                                410,
                                "Gone",
                                FpResponseEnvelope::error(
                                    FP_STATUS_UNKNOWN_SESSION,
                                    FP_RESP_FLAG_SESSION_CLOSED,
                                    req.sid,
                                    0,
                                ),
                            );
                        }
                        st.next_up_offset = st.next_up_offset.saturating_add(consumed as u64);
                        // Restore every unconsumed suffix strictly from `popped_ranges` beyond
                        // `base_up_off + consumed`, transferring budget directly from `inflight_lease`
                        // so concurrent sessions cannot steal the reservation mid-restore.
                        let mut restore_cursor = base_up_off.saturating_add(consumed as u64);
                        let mut to_restore: Vec<(u64, Vec<u8>)> = Vec::new();
                        if let UpWriteData::UdpAssembled(ref assembled) = to_write {
                            for (k, a_start, a_len) in popped_ranges {
                                let end = k.saturating_add(a_len as u64);
                                if end <= restore_cursor {
                                    continue;
                                }
                                if k >= restore_cursor {
                                    to_restore
                                        .push((k, assembled[a_start..a_start + a_len].to_vec()));
                                } else {
                                    let skip = (restore_cursor - k) as usize;
                                    to_restore.push((
                                        restore_cursor,
                                        assembled[a_start + skip..a_start + a_len].to_vec(),
                                    ));
                                }
                                restore_cursor = end;
                            }
                        }
                        if !to_restore.is_empty() {
                            let total_rlen: usize = to_restore.iter().map(|(_, v)| v.len()).sum();
                            let can_fit = st.pending_up.len().saturating_add(to_restore.len())
                                <= FP_MAX_PENDING_UP
                                && st.used_sess_bytes().saturating_add(total_rlen)
                                    <= FP_MAX_SESS_BUF;
                            let budget_ok = if !can_fit {
                                false
                            } else if inflight_lease.bytes >= total_rlen {
                                let _ = inflight_lease.take_without_release(total_rlen);
                                true
                            } else {
                                let extra = total_rlen - inflight_lease.bytes;
                                if self.budget.try_reserve(extra) {
                                    let _ =
                                        inflight_lease.take_without_release(inflight_lease.bytes);
                                    true
                                } else {
                                    false
                                }
                            };
                            if budget_ok {
                                for (off, bytes) in to_restore {
                                    let rlen = bytes.len();
                                    st.pending_up.insert(off, bytes);
                                    st.pending_up_bytes += rlen;
                                    st.reserved_bytes += rlen;
                                }
                            } else {
                                // Cannot preserve previously accepted OOO bytes under concurrent budget
                                // pressure -> reset session instead of silently corrupting the stream.
                                st.target_reset = true;
                                reset_resp = Some(build_down_slice_locked(
                                    &mut st,
                                    sess.sid,
                                    req.want_down_offset,
                                    req.max_down_bytes,
                                ));
                            }
                        }
                        st.next_up_offset
                    };
                    drop(to_write);
                    drop(inflight_lease);
                    sess.notify.notify_waiters();
                    if consumed > 0 {
                        sess.record_lease_activity(&self.guard, consumed as u64, 0);
                    }
                    if let Some(resp) = reset_resp {
                        *sess.tx.lock().await = None;
                        sess.notify.notify_waiters();
                        return (200, "OK", resp);
                    }
                    return (
                        503,
                        "Service Unavailable",
                        FpResponseEnvelope::error(FP_STATUS_RESOURCE_LIMIT, 0, sess.sid, acked),
                    );
                }
                WriteOutcome::Reset => {
                    drop(to_write);
                    drop(inflight_lease);
                    *sess.tx.lock().await = None;
                    let resp = {
                        let mut st = sess.state.lock().unwrap_or_else(|e| e.into_inner());
                        if st.closed {
                            return (
                                410,
                                "Gone",
                                FpResponseEnvelope::error(
                                    FP_STATUS_UNKNOWN_SESSION,
                                    FP_RESP_FLAG_SESSION_CLOSED,
                                    req.sid,
                                    0,
                                ),
                            );
                        }
                        st.target_reset = true;
                        build_down_slice_locked(
                            &mut st,
                            sess.sid,
                            req.want_down_offset,
                            req.max_down_bytes,
                        )
                    };
                    sess.notify.notify_waiters();
                    return (200, "OK", resp);
                }
            }
        }

        // Check client half-close (EOF reached).
        let need_half_close = {
            let mut st = sess.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.closed {
                return (
                    410,
                    "Gone",
                    FpResponseEnvelope::error(
                        FP_STATUS_UNKNOWN_SESSION,
                        FP_RESP_FLAG_SESSION_CLOSED,
                        req.sid,
                        0,
                    ),
                );
            }
            if st.client_eof_rcvd
                && !st.client_half_closed
                && st.next_up_offset == st.client_eof_offset
            {
                st.client_half_closed = true;
                !sess.is_udp
            } else {
                false
            }
        };
        if need_half_close {
            let (sd_stop, _sd_guard) = link_cancellation(sess.cancel.clone(), stop.clone());
            let mut tx_guard = sess.tx.lock().await;
            if let Some(FpUpstreamWriter::Tcp(wh)) = tx_guard.as_mut() {
                let _ = cancel_or_timeout(Duration::from_secs(2), &sd_stop, wh.shutdown()).await;
            }
        }

        // Build piggybacked downlink slice (non-waiting).
        let resp = {
            let mut st = sess.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.closed {
                return (
                    410,
                    "Gone",
                    FpResponseEnvelope::error(
                        FP_STATUS_UNKNOWN_SESSION,
                        FP_RESP_FLAG_SESSION_CLOSED,
                        req.sid,
                        0,
                    ),
                );
            }
            build_down_slice_locked(&mut st, sess.sid, req.want_down_offset, req.max_down_bytes)
        };
        (200, "OK", resp)
    }

    async fn handle_down(
        self: &Arc<Self>,
        cred: &FpCredential,
        req: &FpRequestEnvelope<'_>,
        stop: &CancellationToken,
    ) -> (u16, &'static str, FpResponseEnvelope) {
        let sess = match self.lookup_active_session(&req.sid, cred) {
            Ok(s) => s,
            Err((code, reason, status)) => {
                let flags = if status == FP_STATUS_UNKNOWN_SESSION {
                    FP_RESP_FLAG_SESSION_CLOSED
                } else {
                    0
                };
                return (
                    code,
                    reason,
                    FpResponseEnvelope::error(status, flags, req.sid, 0),
                );
            }
        };

        // Apply ACK and check whether we already have data to return immediately.
        let (want, need_wait) = {
            let mut st = sess.state.lock().unwrap_or_else(|e| e.into_inner());
            if !st.active || st.closed {
                return (
                    410,
                    "Gone",
                    FpResponseEnvelope::error(
                        FP_STATUS_UNKNOWN_SESSION,
                        FP_RESP_FLAG_SESSION_CLOSED,
                        req.sid,
                        0,
                    ),
                );
            }
            st.last_active = Instant::now();
            let freed_ack = match apply_ack_down_locked(&mut st, req.ack_down_offset) {
                Ok(n) => n,
                Err(()) => {
                    return (
                        400,
                        "Bad Request",
                        FpResponseEnvelope::error(FP_STATUS_BAD_REQUEST, 0, req.sid, 0),
                    );
                }
            };
            if freed_ack > 0 {
                self.budget.release(freed_ack);
                sess.notify.notify_waiters();
            }
            let want = req.want_down_offset.max(st.base_acked_down);
            let wait =
                st.generated_down <= want && !st.target_eof && !st.target_reset && !st.closed;
            if !wait {
                let resp = build_down_slice_locked(&mut st, sess.sid, want, req.max_down_bytes);
                return (200, "OK", resp);
            }
            (want, true)
        };

        if need_wait {
            let deadline = TokioInstant::now() + FP_DOWN_WAIT_TIMEOUT;
            loop {
                let notified = sess.notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();

                {
                    let st = sess.state.lock().unwrap_or_else(|e| e.into_inner());
                    if st.closed
                        || st.target_eof
                        || st.target_reset
                        || st.generated_down > want
                        || st.leases.as_ref().is_some_and(SessionLeases::is_cancelled)
                    {
                        break;
                    }
                }

                let now = TokioInstant::now();
                if now >= deadline {
                    break;
                }
                tokio::select! {
                    biased;
                    _ = stop.cancelled() => break,
                    _ = sess.cancel.cancelled() => break,
                    _ = notified => {}
                    _ = tokio::time::sleep_until(deadline) => break,
                }
            }
        }

        if sess.is_lease_cancelled() {
            self.remove_session_if_present(&sess);
            return (
                410,
                "Gone",
                FpResponseEnvelope::error(
                    FP_STATUS_UNKNOWN_SESSION,
                    FP_RESP_FLAG_SESSION_CLOSED,
                    req.sid,
                    0,
                ),
            );
        }

        let mut st = sess.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.closed {
            return (
                410,
                "Gone",
                FpResponseEnvelope::error(
                    FP_STATUS_UNKNOWN_SESSION,
                    FP_RESP_FLAG_SESSION_CLOSED,
                    req.sid,
                    0,
                ),
            );
        }
        let resp = build_down_slice_locked(&mut st, sess.sid, want, req.max_down_bytes);
        (200, "OK", resp)
    }

    fn handle_close(
        &self,
        cred: &FpCredential,
        req: &FpRequestEnvelope<'_>,
    ) -> (u16, &'static str, FpResponseEnvelope) {
        let removed: Option<Arc<FpSession>> = {
            let mut tbl = self.table.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(sess) = tbl.sessions.get(&req.sid) {
                if !sess.owner_matches(&cred.client_id, &cred.secret) {
                    return (
                        403,
                        "Forbidden",
                        FpResponseEnvelope::error(FP_STATUS_FORBIDDEN, 0, req.sid, 0),
                    );
                }
                let s = tbl.sessions.remove(&req.sid).unwrap();
                let okey =
                    OpenIdKey::new(&s.owner_id_lower, &s.owner_secret, s.open_id, s.vless_owner);
                if tbl.open_index.get(&okey) == Some(&s.sid) {
                    tbl.open_index.remove(&okey);
                }
                Some(s)
            } else {
                None
            }
        };

        if let Some(sess) = removed {
            let lease = sess.close_and_cleanup();
            drop(lease);
        }

        (
            200,
            "OK",
            FpResponseEnvelope {
                status: FP_STATUS_OK,
                flags: FP_RESP_FLAG_SESSION_CLOSED,
                sid: req.sid,
                acked_up_offset: 0,
                down_offset_start: 0,
                down_offset_end: 0,
                target_eof_offset: 0,
                payload: Vec::new(),
            },
        )
    }

    async fn udp_feed_and_send(
        &self,
        sess: &Arc<FpSession>,
        stream: &Arc<dyn PacketStream>,
        target: &TargetAddr,
        data: &[u8],
        mut inflight_lease: Option<&mut BudgetLease>,
        cancel: &CancellationToken,
    ) -> UdpSendOutcome {
        if data.is_empty() {
            return UdpSendOutcome::Ok;
        }
        let deadline = TokioInstant::now() + FP_WRITE_TIMEOUT;
        let mut pos = 0usize;

        // 1. If a partial UDP datagram is already buffered in `st.udp_up_buf`, pull ONLY the
        //    minimal prefix from `data` needed to complete and flush that single frame so we
        //    never double-buffer or double-charge the remaining burst in `data`.
        loop {
            enum PartialStep {
                Empty,
                ReadyToSend(Vec<u8>),
                ConsumedAll,
                ResourceLimit,
                Fatal,
            }
            let step = {
                let mut st = sess.state.lock().unwrap_or_else(|e| e.into_inner());
                if st.closed {
                    PartialStep::Fatal
                } else if st.udp_up_buf.is_empty() {
                    PartialStep::Empty
                } else {
                    let rem_data = &data[pos..];
                    // First ensure we have the 2-byte length prefix in `udp_up_buf`.
                    let need_hdr = 2usize.saturating_sub(st.udp_up_buf.len());
                    let take_hdr = need_hdr.min(rem_data.len());
                    let mut append_len = take_hdr;
                    if st.udp_up_buf.len() + take_hdr >= 2 {
                        let (b0, b1) = match st.udp_up_buf.len() {
                            0 => (rem_data[0], rem_data[1]),
                            1 => (st.udp_up_buf[0], rem_data[0]),
                            _ => (st.udp_up_buf[0], st.udp_up_buf[1]),
                        };
                        let dlen = u16::from_be_bytes([b0, b1]) as usize;
                        let frame_len = 2 + dlen;
                        let need_body = frame_len.saturating_sub(st.udp_up_buf.len() + take_hdr);
                        let take_body = need_body.min(rem_data.len() - take_hdr);
                        append_len += take_body;
                    }
                    if append_len > 0 {
                        if st.used_sess_bytes().saturating_add(append_len) > FP_MAX_SESS_BUF {
                            PartialStep::ResourceLimit
                        } else {
                            let from_lease = inflight_lease
                                .as_deref()
                                .map_or(0, |l| l.bytes.min(append_len));
                            let extra_needed = append_len - from_lease;
                            if !self.budget.try_reserve(extra_needed) {
                                PartialStep::ResourceLimit
                            } else {
                                if let Some(l) = inflight_lease.as_deref_mut() {
                                    let _ = l.take_without_release(from_lease);
                                }
                                st.udp_up_buf.extend_from_slice(&rem_data[..append_len]);
                                st.reserved_bytes += append_len;
                                pos += append_len;

                                if st.udp_up_buf.len() >= 2 {
                                    let dlen =
                                        u16::from_be_bytes([st.udp_up_buf[0], st.udp_up_buf[1]])
                                            as usize;
                                    let frame_len = 2 + dlen;
                                    if st.udp_up_buf.len() >= frame_len {
                                        let pkt = st.udp_up_buf[2..frame_len].to_vec();
                                        st.udp_up_buf.drain(..frame_len);
                                        st.reserved_bytes -= frame_len;
                                        // Return `from_lease` bytes back to `inflight_lease` so
                                        // later `ResourceLimit` restoration cannot lose its
                                        // reservation under concurrent pressure.
                                        let reclaim = from_lease.min(frame_len);
                                        if let Some(l) = inflight_lease.as_deref_mut() {
                                            l.absorb_existing(reclaim);
                                        }
                                        let net_release = frame_len - reclaim;
                                        if net_release > 0 {
                                            self.budget.release(net_release);
                                        }
                                        if st.udp_up_buf.is_empty() {
                                            st.udp_up_buf.shrink_to_fit();
                                        }
                                        PartialStep::ReadyToSend(pkt)
                                    } else {
                                        PartialStep::ConsumedAll
                                    }
                                } else {
                                    PartialStep::ConsumedAll
                                }
                            }
                        }
                    } else {
                        PartialStep::ConsumedAll
                    }
                }
            };
            match step {
                PartialStep::Empty => break,
                PartialStep::ConsumedAll => return UdpSendOutcome::Ok,
                PartialStep::ResourceLimit => {
                    return UdpSendOutcome::ResourceLimit { consumed: pos };
                }
                PartialStep::Fatal => return UdpSendOutcome::Fatal,
                PartialStep::ReadyToSend(pkt) => {
                    if !pkt.is_empty() {
                        if cancel.is_cancelled() {
                            return UdpSendOutcome::Fatal;
                        }
                        let res = tokio::select! {
                            biased;
                            _ = cancel.cancelled() => return UdpSendOutcome::Fatal,
                            r = tokio::time::timeout_at(deadline, stream.send_to(&pkt, target)) => r,
                        };
                        match res {
                            Ok(Ok(_)) => {}
                            Ok(Err(e)) if is_fatal_udp_err(&e) => return UdpSendOutcome::Fatal,
                            Ok(Err(_)) => {}
                            Err(_) => return UdpSendOutcome::Fatal,
                        }
                    }
                    if pos == data.len() {
                        return UdpSendOutcome::Ok;
                    }
                }
            }
        }

        // 2. Zero-copy fast path: send complete `[u16_be len][datagram]` frames directly.
        while pos + 2 <= data.len() {
            let dlen = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
            if pos + 2 + dlen > data.len() {
                break;
            }
            if dlen > 0 {
                if cancel.is_cancelled() {
                    return UdpSendOutcome::Fatal;
                }
                let pkt = &data[pos + 2..pos + 2 + dlen];
                let res = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return UdpSendOutcome::Fatal,
                    r = tokio::time::timeout_at(deadline, stream.send_to(pkt, target)) => r,
                };
                match res {
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) if is_fatal_udp_err(&e) => return UdpSendOutcome::Fatal,
                    Ok(Err(_)) => {}
                    Err(_) => return UdpSendOutcome::Fatal,
                }
            }
            pos += 2 + dlen;
        }
        if pos == data.len() {
            return UdpSendOutcome::Ok;
        }

        // 3. Buffer the single trailing incomplete datagram in `st.udp_up_buf`, transferring
        //    already-reserved bytes from `inflight_lease` so `pending_up` bytes are never
        //    double-charged against `self.budget`.
        let rem = &data[pos..];
        {
            let mut st = sess.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.closed {
                return UdpSendOutcome::Fatal;
            }
            if st.used_sess_bytes().saturating_add(rem.len()) > FP_MAX_SESS_BUF {
                return UdpSendOutcome::ResourceLimit { consumed: pos };
            }
            let from_lease = inflight_lease
                .as_deref()
                .map_or(0, |l| l.bytes.min(rem.len()));
            let extra_needed = rem.len() - from_lease;
            if !self.budget.try_reserve(extra_needed) {
                return UdpSendOutcome::ResourceLimit { consumed: pos };
            }
            if let Some(l) = inflight_lease {
                let _ = l.take_without_release(from_lease);
            }
            st.udp_up_buf.extend_from_slice(rem);
            st.reserved_bytes += rem.len();
        }
        UdpSendOutcome::Ok
    }

    async fn run_tcp_reader<R: AsyncRead + Unpin>(
        self: Arc<Self>,
        sess: Arc<FpSession>,
        rh: &mut R,
        stop: CancellationToken,
    ) {
        let lease_cancel = sess.lease_cancel_watch();

        loop {
            // Reserve buffer space BEFORE allocating or reading from upstream so idle/backpressured
            // TCP readers hold 0 bytes and active readers stay strictly inside `GlobalBufBudget`.
            let max_read = match self
                .wait_and_reserve_down_space(&sess, FP_TCP_READ_CHUNK, &stop, &lease_cancel)
                .await
            {
                Some(n) if n > 0 => n,
                _ => {
                    if lease_cancel.is_cancelled() {
                        self.remove_session_if_present(&sess);
                    }
                    return;
                }
            };
            let mut buf = vec![0u8; max_read];

            let read_res = tokio::select! {
                biased;
                _ = stop.cancelled() => {
                    self.budget.release(max_read);
                    return;
                }
                _ = sess.cancel.cancelled() => {
                    self.budget.release(max_read);
                    return;
                }
                _ = lease_cancel.cancelled() => {
                    self.budget.release(max_read);
                    self.remove_session_if_present(&sess);
                    return;
                }
                r = rh.read(&mut buf[..max_read]) => r,
            };

            match read_res {
                Ok(0) => {
                    self.budget.release(max_read);
                    {
                        let mut st = sess.state.lock().unwrap_or_else(|e| e.into_inner());
                        st.target_eof = true;
                        st.last_active = Instant::now();
                    }
                    sess.notify.notify_waiters();
                    return;
                }
                Ok(n) => {
                    let unused = max_read - n;
                    if unused > 0 {
                        self.budget.release(unused);
                    }
                    let committed = {
                        let mut st = sess.state.lock().unwrap_or_else(|e| e.into_inner());
                        if st.closed {
                            false
                        } else {
                            st.unacked_down.extend(&buf[..n]);
                            st.generated_down += n as u64;
                            st.reserved_bytes += n;
                            st.last_active = Instant::now();
                            true
                        }
                    };
                    if !committed {
                        self.budget.release(n);
                        return;
                    }
                    sess.record_lease_activity(&self.guard, 0, n as u64);
                    sess.notify.notify_waiters();
                }
                Err(_) => {
                    self.budget.release(max_read);
                    {
                        let mut st = sess.state.lock().unwrap_or_else(|e| e.into_inner());
                        st.target_reset = true;
                        st.last_active = Instant::now();
                    }
                    sess.notify.notify_waiters();
                    return;
                }
            }
        }
    }

    async fn run_udp_reader(
        self: Arc<Self>,
        sess: Arc<FpSession>,
        pkt_stream: Arc<dyn PacketStream>,
        stop: CancellationToken,
    ) {
        let lease_cancel = sess.lease_cancel_watch();
        #[cfg(target_pointer_width = "64")]
        const FP_UDP_RECV_BUF: usize = 65_536;
        #[cfg(not(target_pointer_width = "64"))]
        const FP_UDP_RECV_BUF: usize = 16_384;
        let mut buf = vec![0u8; FP_UDP_RECV_BUF];

        loop {
            let recv_res = tokio::select! {
                biased;
                _ = stop.cancelled() => return,
                _ = sess.cancel.cancelled() => return,
                _ = lease_cancel.cancelled() => {
                    self.remove_session_if_present(&sess);
                    return;
                }
                r = pkt_stream.recv_from(&mut buf) => r,
            };

            let n = match recv_res {
                Ok((n, _src)) => n,
                Err(_) => {
                    {
                        let mut st = sess.state.lock().unwrap_or_else(|e| e.into_inner());
                        st.target_reset = true;
                        st.last_active = Instant::now();
                    }
                    sess.notify.notify_waiters();
                    return;
                }
            };
            if n == 0 || n > u16::MAX as usize {
                continue;
            }
            let framed_len = 2 + n;

            // Reserve exact framed length under session & global budgets (drop packet if budget full, UDP semantics).
            let committed = {
                let mut st = sess.state.lock().unwrap_or_else(|e| e.into_inner());
                if st.closed {
                    return;
                }
                if st.used_sess_bytes().saturating_add(framed_len) <= FP_MAX_SESS_BUF
                    && self.budget.try_reserve(framed_len)
                {
                    let len_be = (n as u16).to_be_bytes();
                    st.unacked_down.extend(len_be);
                    st.unacked_down.extend(&buf[..n]);
                    st.generated_down += framed_len as u64;
                    st.reserved_bytes += framed_len;
                    st.last_active = Instant::now();
                    true
                } else {
                    false
                }
            };
            if committed {
                sess.record_lease_activity(&self.guard, 0, n as u64);
                sess.notify.notify_waiters();
            }
        }
    }

    async fn wait_and_reserve_down_space(
        &self,
        sess: &Arc<FpSession>,
        want: usize,
        stop: &CancellationToken,
        lease_cancel: &LeaseCancelWatch,
    ) -> Option<usize> {
        loop {
            let sess_notified = sess.notify.notified();
            tokio::pin!(sess_notified);
            sess_notified.as_mut().enable();

            let global_notified = self.budget.space_notify.notified();
            tokio::pin!(global_notified);
            global_notified.as_mut().enable();

            let avail_sess = {
                let st = sess.state.lock().unwrap_or_else(|e| e.into_inner());
                if st.closed {
                    return None;
                }
                FP_MAX_SESS_BUF.saturating_sub(st.used_sess_bytes())
            };

            if avail_sess > 0 {
                let take = self.budget.try_reserve_up_to(want.min(avail_sess));
                if take > 0 {
                    return Some(take);
                }
            }

            tokio::select! {
                biased;
                _ = stop.cancelled() => return None,
                _ = sess.cancel.cancelled() => return None,
                _ = lease_cancel.cancelled() => return None,
                _ = sess_notified => {}
                _ = global_notified => {}
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UdpSendOutcome {
    Ok,
    ResourceLimit { consumed: usize },
    Fatal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WriteOutcome {
    Ok,
    ResourceLimit { consumed: usize },
    Reset,
}

fn is_fatal_udp_err(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::PermissionDenied
            | io::ErrorKind::NotConnected
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::UnexpectedEof
    )
}

async fn wait_idempotent_open(
    sess: &Arc<FpSession>,
    req_sid: [u8; 16],
    stop: &CancellationToken,
) -> (u16, &'static str, FpResponseEnvelope) {
    let deadline = TokioInstant::now() + FP_DIAL_TIMEOUT;
    loop {
        let notified = sess.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        {
            let mut st = sess.state.lock().unwrap_or_else(|e| e.into_inner());
            if !st.dialing {
                let cancelled = st.leases.as_ref().is_some_and(SessionLeases::is_cancelled);
                if st.active && !st.closed && !cancelled {
                    st.last_active = Instant::now();
                    return (
                        200,
                        "OK",
                        FpResponseEnvelope {
                            status: FP_STATUS_OK,
                            flags: 0,
                            sid: sess.sid,
                            acked_up_offset: 0,
                            down_offset_start: 0,
                            down_offset_end: 0,
                            target_eof_offset: 0,
                            payload: Vec::new(),
                        },
                    );
                }
                return (
                    502,
                    "Bad Gateway",
                    FpResponseEnvelope::error(FP_STATUS_DIAL_ERROR, 0, req_sid, 0),
                );
            }
        }

        let now = TokioInstant::now();
        if now >= deadline {
            return (
                502,
                "Bad Gateway",
                FpResponseEnvelope::error(FP_STATUS_DIAL_ERROR, 0, req_sid, 0),
            );
        }
        tokio::select! {
            biased;
            _ = stop.cancelled() => {
                return (
                    502,
                    "Bad Gateway",
                    FpResponseEnvelope::error(FP_STATUS_DIAL_ERROR, 0, req_sid, 0),
                );
            }
            _ = sess.cancel.cancelled() => {
                return (
                    502,
                    "Bad Gateway",
                    FpResponseEnvelope::error(FP_STATUS_DIAL_ERROR, 0, req_sid, 0),
                );
            }
            _ = notified => {}
            _ = tokio::time::sleep_until(deadline) => {}
        }
    }
}

/// Apply `ack_down_offset` to `st`, returning bytes released from `GlobalBufBudget`.
/// Rejects `ack_down_offset > max_sent_down`.
fn apply_ack_down_locked(st: &mut FpSessionState, ack_down_offset: u64) -> Result<usize, ()> {
    if ack_down_offset > st.max_sent_down {
        return Err(());
    }
    if ack_down_offset <= st.base_acked_down {
        return Ok(0);
    }
    let delta = (ack_down_offset - st.base_acked_down) as usize;
    let drop_n = delta.min(st.unacked_down.len());
    st.unacked_down.drain(..drop_n);
    if st.unacked_down.is_empty() && st.unacked_down.capacity() > 16 * 1024 {
        st.unacked_down.shrink_to(0);
    } else if st.unacked_down.len() <= 8 * 1024 && st.unacked_down.capacity() > 32 * 1024 {
        st.unacked_down.shrink_to(8 * 1024);
    }
    st.base_acked_down += drop_n as u64;
    st.reserved_bytes = st.reserved_bytes.saturating_sub(drop_n);
    Ok(drop_n)
}

fn build_down_slice_locked(
    st: &mut FpSessionState,
    sid: [u8; 16],
    want_off: u64,
    max_bytes: u32,
) -> FpResponseEnvelope {
    let start_off = want_off.clamp(st.base_acked_down, st.generated_down);
    let max_take = (max_bytes as usize).min(FP_MAX_RESP_PAYLOAD) as u64;
    let avail = st.generated_down.saturating_sub(start_off);
    let rel_start =
        usize::try_from(start_off - st.base_acked_down).unwrap_or(st.unacked_down.len());
    let buf_avail = st.unacked_down.len().saturating_sub(rel_start);
    let take = (avail.min(max_take) as usize).min(buf_avail);

    let mut payload = Vec::with_capacity(take);
    if take > 0 {
        let (s1, s2) = st.unacked_down.as_slices();
        if rel_start < s1.len() {
            let n1 = (s1.len() - rel_start).min(take);
            payload.extend_from_slice(&s1[rel_start..rel_start + n1]);
            if n1 < take {
                payload.extend_from_slice(&s2[..take - n1]);
            }
        } else {
            let rel2 = rel_start - s1.len();
            payload.extend_from_slice(&s2[rel2..rel2 + take]);
        }
    }

    let down_end = start_off + take as u64;
    if down_end > st.max_sent_down {
        st.max_sent_down = down_end;
    }

    let mut flags = 0u8;
    let mut target_eof_offset = 0u64;
    if st.target_eof {
        flags |= FP_RESP_FLAG_TARGET_EOF;
        target_eof_offset = st.generated_down;
    }
    if st.target_reset {
        flags |= FP_RESP_FLAG_TARGET_RESET;
    }
    if st.closed {
        flags |= FP_RESP_FLAG_SESSION_CLOSED;
    }

    FpResponseEnvelope {
        status: FP_STATUS_OK,
        flags,
        sid,
        acked_up_offset: st.next_up_offset,
        down_offset_start: start_off,
        down_offset_end: down_end,
        target_eof_offset,
        payload,
    }
}

fn verify_fp_auth(
    req: &ParsedHttpRequest,
    creds: &[FpCredential],
    raw_fp_bytes: &[u8],
    now_ms: i64,
) -> Option<(FpCredential, [u8; 32], i64)> {
    let auth = req.fp_auth.as_deref()?;
    let mut parts = auth.split(':');
    let client_id = parts.next()?;
    let ts_str = parts.next()?;
    let nonce_hex = parts.next()?;
    let sig_hex = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if client_id.is_empty()
        || client_id.len() > FP_MAX_CLIENT_ID_LEN
        || nonce_hex.len() < FP_MIN_NONCE_LEN
        || nonce_hex.len() > FP_MAX_NONCE_LEN
        || sig_hex.len() != 64
    {
        return None;
    }
    let ts_ms = parse_strict_i64(ts_str)?;
    let diff = (now_ms as i128 - ts_ms as i128).abs();
    if diff > FP_AUTH_SKEW_MS {
        return None;
    }
    let got_sig_vec = hex::decode(sig_hex).ok()?;
    let got_sig: [u8; 32] = got_sig_vec.try_into().ok()?;
    let body_hash = Sha256::digest(raw_fp_bytes);

    let alt_path = if req.path.len() > 1 && req.path.ends_with('/') {
        Some(&req.path[..req.path.len() - 1])
    } else {
        None
    };

    let mut matched: Option<FpCredential> = None;
    for cred in creds {
        if !cred.client_id.eq_ignore_ascii_case(client_id) {
            continue;
        }
        let want1 = compute_fp_hmac_with_hash(
            &cred.secret,
            &req.method,
            &req.path,
            client_id,
            ts_str,
            nonce_hex,
            body_hash.as_slice(),
        );
        let mut ok = bool::from(got_sig.ct_eq(&want1));
        if !ok && let Some(ap) = alt_path {
            let want2 = compute_fp_hmac_with_hash(
                &cred.secret,
                &req.method,
                ap,
                client_id,
                ts_str,
                nonce_hex,
                body_hash.as_slice(),
            );
            ok = bool::from(got_sig.ct_eq(&want2));
        }
        if ok && matched.is_none() {
            matched = Some(cred.clone());
        }
    }
    let cred = matched?;
    let mut rk = Sha256::new();
    rk.update(cred.client_id.to_ascii_lowercase().as_bytes());
    rk.update([0u8]);
    rk.update(ts_str.as_bytes());
    rk.update([0u8]);
    rk.update(nonce_hex.as_bytes());
    rk.update([0u8]);
    rk.update(got_sig);
    let replay_key: [u8; 32] = rk.finalize().into();
    Some((cred, replay_key, ts_ms))
}

fn is_trusted_proxy_ip(ip: IpAddr, trusted: &[IpAddr]) -> bool {
    let norm = match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    };
    trusted.iter().any(|&tp| match (tp, norm) {
        (IpAddr::V6(a), IpAddr::V4(b)) => a.to_ipv4_mapped() == Some(b),
        (IpAddr::V4(a), IpAddr::V6(b)) => b.to_ipv4_mapped() == Some(a),
        (a, b) => a == b,
    })
}

fn precheck_fp_auth_head(head: &ParsedHttpHead, now_ms: i64) -> bool {
    let Some(auth) = head.fp_auth.as_deref() else {
        return false;
    };
    let mut parts = auth.split(':');
    let (Some(client_id), Some(ts_str), Some(nonce_hex), Some(sig_hex), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return false;
    };
    if client_id.is_empty()
        || client_id.len() > FP_MAX_CLIENT_ID_LEN
        || nonce_hex.len() < FP_MIN_NONCE_LEN
        || nonce_hex.len() > FP_MAX_NONCE_LEN
        || sig_hex.len() != 64
        || !sig_hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return false;
    }
    let Some(ts_ms) = parse_strict_i64(ts_str) else {
        return false;
    };
    (now_ms as i128 - ts_ms as i128).abs() <= FP_AUTH_SKEW_MS
}

fn resolve_client_ip_from_headers(
    x_forwarded_for: Option<&str>,
    cf_connecting_ip: Option<&str>,
    peer: SocketAddr,
    cfg: &RuntimeConfig,
) -> String {
    let peer_ip = match peer.ip() {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    };
    if !is_trusted_proxy_ip(peer_ip, &cfg.trusted_proxies) {
        return peer_ip.to_string();
    }
    if cfg.trust_cf_connecting_ip
        && let Some(cf) = cf_connecting_ip
        && let Some(ip) = parse_client_ip(cf)
    {
        let norm = match ip {
            IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .map(IpAddr::V4)
                .unwrap_or(IpAddr::V6(v6)),
            IpAddr::V4(v4) => IpAddr::V4(v4),
        };
        return norm.to_string();
    }
    if let Some(xff) = x_forwarded_for {
        // Walk right-to-left skipping trusted proxies to find the first untrusted client IP.
        for item in xff.rsplit(',') {
            let Some(ip) = parse_client_ip(item) else {
                break;
            };
            let norm = match ip {
                IpAddr::V6(v6) => v6
                    .to_ipv4_mapped()
                    .map(IpAddr::V4)
                    .unwrap_or(IpAddr::V6(v6)),
                IpAddr::V4(v4) => IpAddr::V4(v4),
            };
            if !is_trusted_proxy_ip(norm, &cfg.trusted_proxies) {
                return norm.to_string();
            }
        }
    }
    peer_ip.to_string()
}

fn resolve_effective_client_ip(
    req: &ParsedHttpRequest,
    peer: SocketAddr,
    cfg: &RuntimeConfig,
) -> String {
    resolve_client_ip_from_headers(
        req.x_forwarded_for.as_deref(),
        req.cf_connecting_ip.as_deref(),
        peer,
        cfg,
    )
}

struct ParsedHttpHead {
    method: String,
    path: String,
    query: String,
    keep_alive: bool,
    fp_version: Option<String>,
    fp_auth: Option<String>,
    fp_data_raw: String,
    content_length: Option<usize>,
    chunked: bool,
    has_body_carrier: bool,
    x_forwarded_for: Option<String>,
    cf_connecting_ip: Option<String>,
}

struct ParsedHttpRequest {
    method: String,
    path: String,
    keep_alive: bool,
    fp_auth: Option<String>,
    fp_data_raw: String,
    has_body_carrier: bool,
    x_forwarded_for: Option<String>,
    cf_connecting_ip: Option<String>,
}

enum HttpParseError {
    BadRequest,
    UriTooLong,
    PayloadTooLarge,
    Busy,
    Io,
}

/// Incrementally read one bounded HTTP line (`\n`-terminated) while reserving every buffered
/// byte in `req_lease` so stalled unfinished header lines cannot bypass `req_budget`.
async fn read_bounded_line_budgeted<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_len: usize,
    req_lease: &mut ReqBudgetLease,
) -> Result<Option<Vec<u8>>, HttpParseError> {
    let mut out = Vec::new();
    loop {
        let avail = reader.fill_buf().await.map_err(|_| HttpParseError::Io)?;
        if avail.is_empty() {
            let n = out.len();
            drop(out);
            req_lease.release_part(n);
            return if n == 0 {
                Ok(None)
            } else {
                Err(HttpParseError::Io)
            };
        }
        let (take, found_nl) = match avail.iter().position(|&b| b == b'\n') {
            Some(idx) => (idx + 1, true),
            None => (avail.len(), false),
        };
        if out.len().saturating_add(take) > max_len {
            let n = out.len();
            drop(out);
            req_lease.release_part(n);
            return Err(HttpParseError::BadRequest);
        }
        if !req_lease.try_reserve(take) {
            let n = out.len();
            drop(out);
            req_lease.release_part(n);
            return Err(HttpParseError::Busy);
        }
        out.extend_from_slice(&avail[..take]);
        reader.consume(take);
        if found_nl {
            return Ok(Some(out));
        }
    }
}

async fn read_http_head<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    req_lease: &mut ReqBudgetLease,
) -> Result<Option<ParsedHttpHead>, HttpParseError> {
    let raw_line =
        match read_bounded_line_budgeted(reader, FP_MAX_REQUEST_LINE_BYTES, req_lease).await {
            Ok(Some(l)) => l,
            Ok(None) => return Ok(None),
            Err(HttpParseError::BadRequest) => return Err(HttpParseError::UriTooLong),
            Err(e) => return Err(e),
        };
    let raw_line_len = raw_line.len();
    let parse_req_line = (|| -> Result<(String, String, String, bool), HttpParseError> {
        let line = strip_http_line_ending(&raw_line, true).ok_or(HttpParseError::BadRequest)?;
        let line_str = std::str::from_utf8(line).map_err(|_| HttpParseError::BadRequest)?;
        let mut parts = line_str.split(' ');
        let method = parts.next().ok_or(HttpParseError::BadRequest)?;
        let target = parts.next().ok_or(HttpParseError::BadRequest)?;
        let version = parts.next().ok_or(HttpParseError::BadRequest)?;
        if parts.next().is_some() || !is_http_token(method) || !target.starts_with('/') {
            return Err(HttpParseError::BadRequest);
        }
        let is_http11 = match version {
            "HTTP/1.1" => true,
            "HTTP/1.0" => false,
            _ => return Err(HttpParseError::BadRequest),
        };
        let (path, query) = match target.split_once('?') {
            Some((p, q)) => (p, q),
            None => (target, ""),
        };
        if path.len() > FP_MAX_PATH_BYTES || query.len() > FP_MAX_QUERY_BYTES {
            return Err(HttpParseError::UriTooLong);
        }
        Ok((
            method.to_string(),
            path.to_string(),
            query.to_string(),
            is_http11,
        ))
    })();
    drop(raw_line);
    req_lease.release_part(raw_line_len);
    let (method, path, query, is_http11) = parse_req_line?;

    let mut header_count = 0usize;
    let mut header_bytes = 0usize;
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut has_te = false;
    let mut conn_close = false;
    let mut conn_keep_alive = false;
    let mut fp_version: Option<String> = None;
    let mut fp_auth: Option<String> = None;
    let mut fp_data_raw = String::new();
    let mut xff_parts: Vec<String> = Vec::new();
    let mut xff_bytes = 0usize;
    let mut cf_ip: Option<String> = None;
    let mut cf_ip_count = 0usize;

    loop {
        let rem_hdr = FP_MAX_HEADER_BYTES.saturating_sub(header_bytes);
        if rem_hdr == 0 {
            return Err(HttpParseError::BadRequest);
        }
        let hline_raw = match read_bounded_line_budgeted(reader, rem_hdr, req_lease).await {
            Ok(Some(l)) => l,
            Ok(None) => return Err(HttpParseError::Io),
            Err(e) => return Err(e),
        };
        let hline_raw_len = hline_raw.len();
        header_bytes = header_bytes.saturating_add(hline_raw_len);
        if header_bytes > FP_MAX_HEADER_BYTES {
            drop(hline_raw);
            req_lease.release_part(hline_raw_len);
            return Err(HttpParseError::BadRequest);
        }
        let mut retained_bytes = 0usize;
        let line_res: Result<bool, HttpParseError> = (|| {
            let hline =
                strip_http_line_ending(&hline_raw, true).ok_or(HttpParseError::BadRequest)?;
            if hline.is_empty() {
                return Ok(true);
            }
            header_count += 1;
            if header_count > FP_MAX_HEADERS {
                return Err(HttpParseError::BadRequest);
            }
            let hstr = std::str::from_utf8(hline).map_err(|_| HttpParseError::BadRequest)?;
            let (name, val_raw) = hstr.split_once(':').ok_or(HttpParseError::BadRequest)?;
            if !is_http_token(name) {
                return Err(HttpParseError::BadRequest);
            }
            let val = val_raw.trim_matches(|c| c == ' ' || c == '\t');

            if name.eq_ignore_ascii_case("content-length") {
                if content_length.is_some() {
                    return Err(HttpParseError::BadRequest);
                }
                let cl = parse_ascii_u64(val).ok_or(HttpParseError::BadRequest)?;
                let cl_usize = usize::try_from(cl).map_err(|_| HttpParseError::PayloadTooLarge)?;
                if cl_usize > FP_MAX_HTTP_BODY_BYTES {
                    return Err(HttpParseError::PayloadTooLarge);
                }
                content_length = Some(cl_usize);
            } else if name.eq_ignore_ascii_case("transfer-encoding") {
                if has_te {
                    return Err(HttpParseError::BadRequest);
                }
                has_te = true;
                if val.eq_ignore_ascii_case("chunked") {
                    chunked = true;
                } else {
                    return Err(HttpParseError::BadRequest);
                }
            } else if name.eq_ignore_ascii_case("connection") {
                for tok in val.split(',') {
                    let t = tok.trim();
                    if t.eq_ignore_ascii_case("close") {
                        conn_close = true;
                    } else if t.eq_ignore_ascii_case("keep-alive") {
                        conn_keep_alive = true;
                    }
                }
            } else if name.eq_ignore_ascii_case("x-fp-version") {
                if !val.is_empty() {
                    if val.len() <= FP_MAX_VERSION_HEADER_LEN {
                        fp_version = Some(val.to_string());
                    } else {
                        fp_version = Some(String::from("__oversized__"));
                    }
                }
            } else if name.eq_ignore_ascii_case("x-fp-auth") {
                if !val.is_empty() {
                    if val.len() <= FP_MAX_AUTH_HEADER_LEN {
                        fp_auth = Some(val.to_string());
                    } else {
                        fp_auth = Some(String::from("bad"));
                    }
                }
            } else if name.eq_ignore_ascii_case("x-fp-data")
                || (name.len() > 10 && name[..10].eq_ignore_ascii_case("x-fp-data-"))
            {
                if fp_data_raw.len().saturating_add(val.len()) > FP_MAX_HEADER_DATA_BYTES {
                    return Err(HttpParseError::BadRequest);
                }
                // `val.len() <= hline_raw_len` is already reserved in `req_lease` by
                // `read_bounded_line_budgeted`; keep `val.len()` reserved and release the rest.
                fp_data_raw.reserve_exact(val.len());
                fp_data_raw.push_str(val);
                retained_bytes = val.len();
            } else if name.eq_ignore_ascii_case("x-forwarded-for") {
                if !val.is_empty() {
                    if xff_bytes.saturating_add(val.len()) > FP_MAX_XFF_BYTES {
                        return Err(HttpParseError::BadRequest);
                    }
                    xff_bytes += val.len();
                    xff_parts.push(val.to_string());
                    retained_bytes = val.len();
                }
            } else if name.eq_ignore_ascii_case("cf-connecting-ip") {
                cf_ip_count += 1;
                if cf_ip_count == 1
                    && !val.is_empty()
                    && val.len() <= FP_MAX_CF_IP_HEADER_LEN
                    && !val.contains(',')
                {
                    cf_ip = Some(val.to_string());
                } else {
                    cf_ip = None;
                }
            }
            Ok(false)
        })();
        drop(hline_raw);
        let release_now = hline_raw_len.saturating_sub(retained_bytes);
        req_lease.release_part(release_now);
        if line_res? {
            break;
        }
    }

    if has_te && (content_length.is_some() || !is_http11) {
        return Err(HttpParseError::BadRequest);
    }

    let has_body_carrier = chunked || content_length.unwrap_or(0) > 0;
    let keep_alive = if conn_close {
        false
    } else if is_http11 {
        true
    } else {
        conn_keep_alive
    };
    let x_forwarded_for = if xff_parts.is_empty() {
        None
    } else {
        Some(xff_parts.join(", "))
    };

    Ok(Some(ParsedHttpHead {
        method,
        path,
        query,
        keep_alive,
        fp_version,
        fp_auth,
        fp_data_raw,
        content_length,
        chunked,
        has_body_carrier,
        x_forwarded_for,
        cf_connecting_ip: cf_ip,
    }))
}

async fn read_exact_incremental<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    out: &mut Vec<u8>,
    mut remaining: usize,
    max_cap: usize,
    req_lease: &mut ReqBudgetLease,
) -> Result<(), HttpParseError> {
    if remaining == 0 {
        return Ok(());
    }
    let mut tmp = vec![0u8; remaining.min(8192)];
    while remaining > 0 {
        let want = remaining.min(tmp.len());
        let n = reader
            .read(&mut tmp[..want])
            .await
            .map_err(|_| HttpParseError::Io)?;
        if n == 0 {
            return Err(HttpParseError::Io);
        }
        if !req_lease.try_reserve(n) {
            return Err(HttpParseError::Busy);
        }
        let need = out.len().saturating_add(n);
        if need > out.capacity() {
            let target = out.capacity().saturating_mul(2).max(need).min(max_cap);
            out.reserve_exact(target.saturating_sub(out.len()));
        }
        out.extend_from_slice(&tmp[..n]);
        remaining -= n;
    }
    Ok(())
}

async fn read_http_body_incremental<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    chunked: bool,
    content_length: Option<usize>,
    req_lease: &mut ReqBudgetLease,
) -> Result<Vec<u8>, HttpParseError> {
    if chunked {
        return read_chunked_body(reader, FP_MAX_HTTP_BODY_BYTES, req_lease).await;
    }
    let Some(cl) = content_length else {
        return Ok(Vec::new());
    };
    if cl == 0 {
        return Ok(Vec::new());
    }
    if cl > FP_MAX_HTTP_BODY_BYTES {
        return Err(HttpParseError::PayloadTooLarge);
    }
    let mut body = Vec::with_capacity(cl.min(4096));
    read_exact_incremental(reader, &mut body, cl, cl, req_lease).await?;
    Ok(body)
}

async fn read_chunked_body<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
    req_lease: &mut ReqBudgetLease,
) -> Result<Vec<u8>, HttpParseError> {
    let mut out = Vec::new();
    loop {
        let size_raw = match read_bounded_line(reader, FP_MAX_CHUNK_LINE_BYTES).await {
            Ok(Some(l)) => l,
            Ok(None) => return Err(HttpParseError::Io),
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                return Err(HttpParseError::BadRequest);
            }
            Err(_) => return Err(HttpParseError::Io),
        };
        let size_line =
            strip_http_line_ending(&size_raw, true).ok_or(HttpParseError::BadRequest)?;
        let size_str = std::str::from_utf8(size_line).map_err(|_| HttpParseError::BadRequest)?;
        // RFC 9112 §7.1.1: `chunk-size = 1*HEXDIG` with NO leading whitespace, and optional
        // trailing ASCII BWS (`' '` / `'\t'`) ONLY immediately before `;`.
        let hex_part = match size_str.split_once(';') {
            Some((before, _)) => before.trim_end_matches([' ', '\t']),
            None => size_str,
        };
        let chunk_len = parse_ascii_hex_usize(hex_part).ok_or(HttpParseError::BadRequest)?;

        if chunk_len == 0 {
            let mut trailer_lines = 0usize;
            let mut trailer_bytes = 0usize;
            loop {
                let rem_tr = FP_MAX_TRAILER_BYTES.saturating_sub(trailer_bytes);
                if rem_tr == 0 {
                    return Err(HttpParseError::BadRequest);
                }
                let t_raw = match read_bounded_line(reader, rem_tr).await {
                    Ok(Some(l)) => l,
                    Ok(None) => return Err(HttpParseError::Io),
                    Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                        return Err(HttpParseError::BadRequest);
                    }
                    Err(_) => return Err(HttpParseError::Io),
                };
                trailer_bytes = trailer_bytes.saturating_add(t_raw.len());
                if trailer_bytes > FP_MAX_TRAILER_BYTES {
                    return Err(HttpParseError::BadRequest);
                }
                let tline =
                    strip_http_line_ending(&t_raw, true).ok_or(HttpParseError::BadRequest)?;
                if tline.is_empty() {
                    break;
                }
                trailer_lines += 1;
                if trailer_lines > FP_MAX_TRAILER_LINES {
                    return Err(HttpParseError::BadRequest);
                }
            }
            return Ok(out);
        }

        if out.len().saturating_add(chunk_len) > max_bytes {
            return Err(HttpParseError::PayloadTooLarge);
        }
        read_exact_incremental(reader, &mut out, chunk_len, max_bytes, req_lease).await?;
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .await
            .map_err(|_| HttpParseError::Io)?;
        if crlf != *b"\r\n" {
            return Err(HttpParseError::BadRequest);
        }
    }
}

async fn write_plain_http<W: AsyncWrite + Unpin>(
    writer: &mut W,
    status: u16,
    reason: &str,
    body: &str,
    is_head: bool,
    keep_alive: bool,
    stop: &CancellationToken,
) -> io::Result<()> {
    let conn = if keep_alive { "keep-alive" } else { "close" };
    let hdr = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         Cache-Control: no-store\r\n\
         Content-Length: {}\r\n\
         Connection: {conn}\r\n\
         \r\n",
        body.len()
    );
    match cancel_or_timeout(FP_WRITE_TIMEOUT, stop, async {
        if is_head {
            writer.write_all(hdr.as_bytes()).await?;
        } else {
            write_all_vectored(writer, &[hdr.as_bytes(), body.as_bytes()]).await?;
        }
        writer.flush().await
    })
    .await
    {
        Some(res) => res,
        None => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "FP HTTP response write timed out or cancelled",
        )),
    }
}

async fn write_fp_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    http_status: u16,
    status_text: &str,
    env: &FpResponseEnvelope,
    is_head: bool,
    keep_alive: bool,
    stop: &CancellationToken,
) -> io::Result<()> {
    let hdr_frame = env.encode_header();
    let resp_b64 = URL_SAFE_NO_PAD.encode(hdr_frame);
    debug_assert_eq!(resp_b64.len(), FP_RESP_HEADER_B64_LEN);

    let data_hdr =
        if is_head && !env.payload.is_empty() && env.payload.len() <= FP_HEAD_MAX_DOWN_BYTES {
            format!("X-FP-Data: {}\r\n", URL_SAFE_NO_PAD.encode(&env.payload))
        } else {
            String::new()
        };

    let body_len = if is_head {
        0
    } else {
        FP_RESP_HEADER_SIZE + env.payload.len()
    };
    let conn = if keep_alive { "keep-alive" } else { "close" };
    let http_hdr = format!(
        "HTTP/1.1 {http_status} {status_text}\r\n\
         Content-Type: application/octet-stream\r\n\
         Cache-Control: no-store, no-cache, must-revalidate, max-age=0\r\n\
         Pragma: no-cache\r\n\
         Expires: 0\r\n\
         X-Accel-Buffering: no\r\n\
         X-FP-Version: {FP_PROTO_VERSION}\r\n\
         X-FP-Resp: {resp_b64}\r\n\
         {data_hdr}\
         Content-Length: {body_len}\r\n\
         Connection: {conn}\r\n\
         \r\n"
    );

    match cancel_or_timeout(FP_WRITE_TIMEOUT, stop, async {
        if is_head {
            writer.write_all(http_hdr.as_bytes()).await?;
        } else if env.payload.is_empty() {
            write_all_vectored(writer, &[http_hdr.as_bytes(), &hdr_frame]).await?;
        } else {
            write_all_vectored(writer, &[http_hdr.as_bytes(), &hdr_frame, &env.payload]).await?;
        }
        writer.flush().await
    })
    .await
    {
        Some(res) => res,
        None => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "FP response write timed out or cancelled",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use awgm_proto::{BoxFuture, PacketStream, ProxyStream};
    use tokio::net::{TcpStream, UdpSocket};

    struct DirectTestOutbound;

    struct DirectUdp(UdpSocket);

    impl PacketStream for DirectUdp {
        fn send_to<'a>(
            &'a self,
            buf: &'a [u8],
            addr: &'a TargetAddr,
        ) -> BoxFuture<'a, io::Result<usize>> {
            Box::pin(async move {
                let sa = match addr {
                    TargetAddr::Ip(sa) => *sa,
                    TargetAddr::Domain(h, p) => tokio::net::lookup_host((h.as_str(), *p))
                        .await?
                        .next()
                        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "dns empty"))?,
                };
                self.0.send_to(buf, sa).await
            })
        }

        fn recv_from<'a>(
            &'a self,
            buf: &'a mut [u8],
        ) -> BoxFuture<'a, io::Result<(usize, TargetAddr)>> {
            Box::pin(async move {
                let (n, sa) = self.0.recv_from(buf).await?;
                Ok((n, TargetAddr::Ip(sa)))
            })
        }
    }

    impl Outbound for DirectTestOutbound {
        fn tag(&self) -> &str {
            "direct-test"
        }

        fn kind(&self) -> &'static str {
            "direct-test"
        }

        fn dial_tcp<'a>(&'a self, addr: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
            Box::pin(async move {
                let stream = match addr {
                    TargetAddr::Ip(sa) => TcpStream::connect(*sa).await?,
                    TargetAddr::Domain(h, p) => TcpStream::connect((h.as_str(), *p)).await?,
                };
                let _ = stream.set_nodelay(true);
                Ok(Box::new(stream) as ProxyStream)
            })
        }

        fn dial_udp<'a>(
            &'a self,
            addr: &'a TargetAddr,
        ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
            Box::pin(async move {
                let bind = match addr {
                    TargetAddr::Ip(SocketAddr::V6(_)) => "[::]:0",
                    _ => "127.0.0.1:0",
                };
                let sock = UdpSocket::bind(bind).await?;
                Ok(Box::new(DirectUdp(sock)) as Box<dyn PacketStream>)
            })
        }
    }

    fn test_secret(byte: u8) -> SecretKey32 {
        let mut s = [0u8; 32];
        for (i, b) in s.iter_mut().enumerate() {
            *b = byte.wrapping_add((i as u8).wrapping_mul(13));
        }
        SecretKey32::new(s)
    }

    fn build_vless_header(uuid: &Uuid, cmd: u8, addr: SocketAddr, initial: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(0x00);
        out.extend_from_slice(uuid.as_bytes());
        out.push(0x00); // addons len
        out.push(cmd);
        out.extend_from_slice(&addr.port().to_be_bytes());
        match addr {
            SocketAddr::V4(v4) => {
                out.push(0x01);
                out.extend_from_slice(&v4.ip().octets());
            }
            SocketAddr::V6(v6) => {
                out.push(0x03);
                out.extend_from_slice(&v6.ip().octets());
            }
        }
        out.extend_from_slice(initial);
        out
    }

    struct RawHttpResp {
        status: u16,
        headers: HashMap<String, String>,
        body: Vec<u8>,
    }

    async fn send_raw_http(addr: SocketAddr, req_bytes: &[u8]) -> RawHttpResp {
        let mut conn = TcpStream::connect(addr).await.unwrap();
        conn.write_all(req_bytes).await.unwrap();
        conn.flush().await.unwrap();

        let mut reader = BufReader::new(conn);
        let status_line = read_bounded_line(&mut reader, 4096).await.unwrap().unwrap();
        let status_str = std::str::from_utf8(&status_line).unwrap();
        let status = status_str
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse::<u16>()
            .unwrap();

        let mut headers = HashMap::new();
        loop {
            let line = read_bounded_line(&mut reader, 8192).await.unwrap().unwrap();
            if line == b"\r\n" {
                break;
            }
            let s = std::str::from_utf8(&line[..line.len() - 2]).unwrap();
            let (k, v) = s.split_once(':').unwrap();
            headers.insert(k.to_ascii_lowercase(), v.trim().to_string());
        }
        let cl = headers
            .get("content-length")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0);
        let mut body = vec![0u8; cl];
        if cl > 0 {
            reader.read_exact(&mut body).await.unwrap();
        }
        RawHttpResp {
            status,
            headers,
            body,
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_fp_call(
        addr: SocketAddr,
        method: &str,
        path_and_query: &str,
        client_id: &str,
        secret: &SecretKey32,
        env: &FpRequestEnvelope<'_>,
        use_header_carrier: bool,
        extra_headers: &str,
    ) -> (RawHttpResp, FpResponseEnvelope) {
        let raw_fp = encode_fp_request(env).unwrap();
        let path_only = path_and_query.split('?').next().unwrap();
        static TEST_NONCE_SEQ: portable_atomic::AtomicU64 = portable_atomic::AtomicU64::new(1);
        let ts_str = current_epoch_ms().to_string();
        let nonce_seq = TEST_NONCE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nonce = format!("0123456789abcdef{nonce_seq:016x}");
        let sig = compute_fp_hmac(
            secret, method, path_only, client_id, &ts_str, &nonce, &raw_fp,
        );
        let sig_hex = hex::encode(sig);

        let mut req_buf = Vec::new();
        if use_header_carrier {
            let b64 = URL_SAFE_NO_PAD.encode(&raw_fp);
            let split_at = b64.len() / 2;
            let req = format!(
                "{method} {path_and_query} HTTP/1.1\r\n\
                 Host: example.com\r\n\
                 X-FP-Version: fp/1\r\n\
                 X-FP-Auth: {client_id}:{ts_str}:{nonce}:{sig_hex}\r\n\
                 X-FP-Data-0: {}\r\n\
                 X-FP-Data-1: {}\r\n\
                 {extra_headers}\
                 Connection: close\r\n\
                 \r\n",
                &b64[..split_at],
                &b64[split_at..]
            );
            req_buf.extend_from_slice(req.as_bytes());
        } else {
            let req = format!(
                "{method} {path_and_query} HTTP/1.1\r\n\
                 Host: example.com\r\n\
                 X-FP-Version: fp/1\r\n\
                 X-FP-Auth: {client_id}:{ts_str}:{nonce}:{sig_hex}\r\n\
                 Content-Length: {}\r\n\
                 {extra_headers}\
                 Connection: close\r\n\
                 \r\n",
                raw_fp.len()
            );
            req_buf.extend_from_slice(req.as_bytes());
            req_buf.extend_from_slice(&raw_fp);
        }

        let resp = send_raw_http(addr, &req_buf).await;
        let x_resp = resp
            .headers
            .get("x-fp-resp")
            .expect("missing X-FP-Resp header");
        assert_eq!(x_resp.len(), FP_RESP_HEADER_B64_LEN);
        let hdr_bytes = URL_SAFE_NO_PAD.decode(x_resp).unwrap();
        let (mut parsed, plen) = FpResponseEnvelope::decode_header(&hdr_bytes).unwrap();
        if method.eq_ignore_ascii_case("HEAD") {
            assert!(resp.body.is_empty());
            if let Some(dh) = resp.headers.get("x-fp-data") {
                parsed.payload = URL_SAFE_NO_PAD.decode(dh).unwrap();
            }
            assert_eq!(parsed.payload.len(), plen);
        } else {
            assert_eq!(resp.body.len(), FP_RESP_HEADER_SIZE + plen);
            assert_eq!(&resp.body[..FP_RESP_HEADER_SIZE], hdr_bytes.as_slice());
            parsed.payload = resp.body[FP_RESP_HEADER_SIZE..].to_vec();
        }
        (resp, parsed)
    }

    #[test]
    fn test_fp_v2_uuid_derived_secret_ban_vectors() {
        let uuid = Uuid::parse_str("11223344-5566-7788-99aa-bbccddeeff00").unwrap();
        let vless_clients = vec![VlessClientSpec { uuid, max_ips: 0 }];

        // 1. All-zero secret -> rejected.
        assert!(
            validate_fp_secret(&SecretKey32::new([0u8; 32]), "c1", None, &vless_clients).is_err()
        );

        // 2. SHA256("awgm-fp-v1:" + lowercase hyphenated UUID) -> rejected.
        let h1 = Sha256::digest(b"awgm-fp-v1:11223344-5566-7788-99aa-bbccddeeff00");
        let s1 = SecretKey32::new(h1.into());
        assert!(validate_fp_secret(&s1, "c1", None, &vless_clients).is_err());
        assert!(
            validate_fp_secret(&s1, "11223344-5566-7788-99aa-bbccddeeff00", None, &[]).is_err()
        );

        // 3. SHA256(raw 16B UUID) -> rejected.
        let h2 = Sha256::digest(uuid.as_bytes());
        let s2 = SecretKey32::new(h2.into());
        assert!(validate_fp_secret(&s2, "c1", None, &vless_clients).is_err());

        // 4. ASCII 32-byte lowercase hex without dashes -> rejected.
        let mut s3_bytes = [0u8; 32];
        s3_bytes.copy_from_slice(b"112233445566778899aabbccddeeff00");
        let s3 = SecretKey32::new(s3_bytes);
        assert!(validate_fp_secret(&s3, "c1", None, &vless_clients).is_err());

        // 5. Random unrelated 32B secret -> accepted.
        let good = test_secret(0x42);
        assert!(validate_fp_secret(&good, "c1", Some(uuid), &vless_clients).is_ok());
    }

    #[test]
    fn test_58byte_resp_header_base64url_vector() {
        // Matches xhttpd_audit_test.c: orig[i] = (i * 7 + 3) & 0xFF -> 78-char unpadded base64url.
        let mut orig = [0u8; 58];
        for (i, b) in orig.iter_mut().enumerate() {
            *b = ((i * 7 + 3) & 0xff) as u8;
        }
        let encoded = URL_SAFE_NO_PAD.encode(orig);
        assert_eq!(encoded.len(), 78);
        let decoded = decode_fp_b64_lenient(&encoded).unwrap();
        assert_eq!(decoded.as_slice(), &orig);
        // Lenient decoder also handles whitespace, commas, padding, and std alphabet.
        let messy = format!("  {} , {}== \r\n", &encoded[..20], &encoded[20..]);
        let decoded2 = decode_fp_b64_lenient(&messy).unwrap();
        assert_eq!(decoded2.as_slice(), &orig);
    }

    #[tokio::test]
    async fn test_fp_tcp_universal_methods_ooo_eof_and_query_guard() {
        // Start TCP echo server.
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = echo_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if s.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    let _ = s.shutdown().await;
                });
            }
        });

        let secret = test_secret(0x77);
        let cfg = FpServerConfig {
            path_prefixes: vec!["/fp".to_string()],
            credentials: vec![FpCredential {
                client_id: "alice".to_string(),
                secret: secret.clone(),
                owner_uuid: None,
                max_ips: 0,
            }],
            acl: DestinationAcl {
                allow_private: true,
                allow_fakeip: false,
            },
            ..Default::default()
        };
        let guard = ServerClientGuard::new(Duration::from_secs(15));
        let srv = FpServer::new(cfg, guard, Arc::new(DirectTestOutbound)).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = listener.local_addr().unwrap();
        let stop = CancellationToken::new();
        let srv_task = tokio::spawn(Arc::clone(&srv).serve_listener(listener, stop.clone()));

        // Query-string secret guard -> 400 BAD_REQUEST.
        let open_id = [0x11u8; 16];
        let payload = echo_addr.to_string().into_bytes();
        let open_env = FpRequestEnvelope {
            op: FP_OP_OPEN,
            flags: 0,
            sid: open_id,
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 4096,
            payload: &payload,
        };
        let (r_badq, p_badq) = send_fp_call(
            srv_addr,
            "POST",
            "/fp?Token=abc",
            "alice",
            &secret,
            &open_env,
            false,
            "",
        )
        .await;
        assert_eq!(r_badq.status, 400);
        assert_eq!(p_badq.status, FP_STATUS_BAD_REQUEST);

        // OPEN via GET + X-FP-Data-0/X-FP-Data-1 header transport!
        let (r_open, p_open) = send_fp_call(
            srv_addr, "GET", "/fp", "alice", &secret, &open_env, true, "",
        )
        .await;
        assert_eq!(r_open.status, 200);
        assert_eq!(p_open.status, FP_STATUS_OK);
        let sid = p_open.sid;
        assert_ne!(sid, [0u8; 16]);
        assert_ne!(sid, open_id);

        // Idempotent OPEN retry returns exact same sid.
        let (r_open2, p_open2) = send_fp_call(
            srv_addr, "POST", "/fp/", "alice", &secret, &open_env, false, "",
        )
        .await;
        assert_eq!(r_open2.status, 200);
        assert_eq!(p_open2.sid, sid);

        // Send out-of-order second chunk first ("WORLD") via OPTIONS + header transport!
        let up_ooo = FpRequestEnvelope {
            op: FP_OP_UP,
            flags: FP_REQ_FLAG_EOF,
            sid,
            up_offset: 5,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 4096,
            payload: b"WORLD",
        };
        let (r_ooo, p_ooo) = send_fp_call(
            srv_addr, "OPTIONS", "/fp", "alice", &secret, &up_ooo, true, "",
        )
        .await;
        assert_eq!(r_ooo.status, 200);
        assert_eq!(p_ooo.acked_up_offset, 0);

        // Now send gap chunk ("HELLO") via DELETE + header transport -> triggers reassembly + TCP half-close!
        let up_gap = FpRequestEnvelope {
            op: FP_OP_UP,
            flags: 0,
            sid,
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: b"HELLO",
        };
        let (r_gap, p_gap) = send_fp_call(
            srv_addr, "DELETE", "/fp", "alice", &secret, &up_gap, true, "",
        )
        .await;
        assert_eq!(r_gap.status, 200);
        assert_eq!(p_gap.acked_up_offset, 10);

        // Pull echoed bytes via HEAD (header-only X-FP-Resp + X-FP-Data, 0 body bytes)!
        let down_env = FpRequestEnvelope {
            op: FP_OP_DOWN,
            flags: 0,
            sid,
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 65_536, // clamped to 2048 by HEAD
            payload: &[],
        };
        let mut received = Vec::new();
        let mut saw_eof = false;
        for _ in 0..10 {
            let mut env = down_env.clone();
            env.ack_down_offset = received.len() as u64;
            env.want_down_offset = received.len() as u64;
            let (r_down, p_down) =
                send_fp_call(srv_addr, "HEAD", "/fp", "alice", &secret, &env, true, "").await;
            assert_eq!(r_down.status, 200);
            received.extend_from_slice(&p_down.payload);
            if (p_down.flags & FP_RESP_FLAG_TARGET_EOF) != 0
                && received.len() as u64 == p_down.target_eof_offset
            {
                saw_eof = true;
                break;
            }
        }
        assert_eq!(received, b"HELLOWORLD");
        assert!(saw_eof, "expected TARGET_EOF after client EOF half-close");

        // Invalid ack_down_offset > max_sent_down -> 400 BAD_REQUEST.
        let bad_ack = FpRequestEnvelope {
            op: FP_OP_DOWN,
            flags: 0,
            sid,
            up_offset: 0,
            ack_down_offset: 999,
            want_down_offset: 10,
            max_down_bytes: 1024,
            payload: &[],
        };
        let (r_badack, p_badack) = send_fp_call(
            srv_addr, "POST", "/fp", "alice", &secret, &bad_ack, false, "",
        )
        .await;
        assert_eq!(r_badack.status, 400);
        assert_eq!(p_badack.status, FP_STATUS_BAD_REQUEST);

        // CLOSE returns 200 + SESSION_CLOSED and frees global buffer.
        let close_env = FpRequestEnvelope {
            op: FP_OP_CLOSE,
            flags: 0,
            sid,
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: &[],
        };
        let (r_close, p_close) = send_fp_call(
            srv_addr, "POST", "/fp", "alice", &secret, &close_env, false, "",
        )
        .await;
        assert_eq!(r_close.status, 200);
        assert_ne!(p_close.flags & FP_RESP_FLAG_SESSION_CLOSED, 0);
        assert_eq!(srv.global_buf_used(), 0);
        assert_eq!(srv.active_session_count(), 0);

        stop.cancel();
        let _ = srv_task.await;
    }

    #[tokio::test]
    async fn test_fp_vless_udp_split_datagram_quic_reject_and_mux_reject() {
        // Start UDP echo server.
        let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_addr = udp_sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, src)) = udp_sock.recv_from(&mut buf).await {
                let _ = udp_sock.send_to(&buf[..n], src).await;
            }
        });

        let client_uuid = Uuid::new_v4();
        let secret = test_secret(0x99);
        let cfg = FpServerConfig {
            path_prefixes: vec!["/fp".to_string()],
            credentials: vec![FpCredential {
                client_id: "u1".to_string(),
                secret: secret.clone(),
                owner_uuid: Some(client_uuid),
                max_ips: 0,
            }],
            vless_clients: vec![VlessClientSpec {
                uuid: client_uuid,
                max_ips: 0,
            }],
            acl: DestinationAcl {
                allow_private: true,
                allow_fakeip: false,
            },
            ..Default::default()
        };
        let guard = ServerClientGuard::new(Duration::from_secs(15));
        let srv = FpServer::new(cfg, guard, Arc::new(DirectTestOutbound)).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = listener.local_addr().unwrap();
        let stop = CancellationToken::new();
        let srv_task = tokio::spawn(Arc::clone(&srv).serve_listener(listener, stop.clone()));

        // 1. QUIC (UDP 443) rejected with 403 FORBIDDEN.
        let quic_payload = b"udp://127.0.0.1:443";
        let quic_env = FpRequestEnvelope {
            op: FP_OP_OPEN,
            flags: 0,
            sid: [0x21; 16],
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: quic_payload,
        };
        let (r_quic, p_quic) =
            send_fp_call(srv_addr, "POST", "/fp", "u1", &secret, &quic_env, false, "").await;
        assert_eq!(r_quic.status, 403);
        assert_eq!(p_quic.status, FP_STATUS_FORBIDDEN);

        // 2. VLESS MUX (cmd=0x03) inside FP_OP_OPEN rejected with 400 BAD_REQUEST.
        let mux_payload = build_vless_header(&client_uuid, 0x03, udp_addr, &[]);
        let mux_env = FpRequestEnvelope {
            op: FP_OP_OPEN,
            flags: 0,
            sid: [0x22; 16],
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: &mux_payload,
        };
        let (r_mux, p_mux) =
            send_fp_call(srv_addr, "POST", "/fp", "u1", &secret, &mux_env, false, "").await;
        assert_eq!(r_mux.status, 400);
        assert_eq!(p_mux.status, FP_STATUS_BAD_REQUEST);

        // 3. VLESS-in-FP UDP with initial_up (`00 04 "VLUD"`).
        let open_payload =
            build_vless_header(&client_uuid, VLESS_CMD_UDP, udp_addr, b"\x00\x04VLUD");
        let open_env = FpRequestEnvelope {
            op: FP_OP_OPEN,
            flags: 0,
            sid: [0x23; 16],
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: &open_payload,
        };
        let (r_open, p_open) =
            send_fp_call(srv_addr, "POST", "/fp", "u1", &secret, &open_env, false, "").await;
        assert_eq!(r_open.status, 200);
        let sid = p_open.sid;

        // Pull VLESS [0x00, 0x00] + echoed [0x00, 0x04, 'V', 'L', 'U', 'D'].
        let mut down_buf = Vec::new();
        for _ in 0..10 {
            let down_env = FpRequestEnvelope {
                op: FP_OP_DOWN,
                flags: 0,
                sid,
                up_offset: 0,
                ack_down_offset: down_buf.len() as u64,
                want_down_offset: down_buf.len() as u64,
                max_down_bytes: 4096,
                payload: &[],
            };
            let (_, p_d) =
                send_fp_call(srv_addr, "POST", "/fp", "u1", &secret, &down_env, false, "").await;
            down_buf.extend_from_slice(&p_d.payload);
            if down_buf.len() >= 8 {
                break;
            }
        }
        assert_eq!(down_buf, b"\x00\x00\x00\x04VLUD");

        // 4. Split UDP datagram across two FP_OP_UP calls: `\x00\x05AB` then `CDE`.
        let up1 = FpRequestEnvelope {
            op: FP_OP_UP,
            flags: 0,
            sid,
            up_offset: 0,
            ack_down_offset: 8,
            want_down_offset: 8,
            max_down_bytes: 0,
            payload: b"\x00\x05AB",
        };
        let (r_u1, p_u1) =
            send_fp_call(srv_addr, "POST", "/fp", "u1", &secret, &up1, false, "").await;
        assert_eq!(r_u1.status, 200);
        assert_eq!(p_u1.acked_up_offset, 4);

        let up2 = FpRequestEnvelope {
            op: FP_OP_UP,
            flags: 0,
            sid,
            up_offset: 4,
            ack_down_offset: 8,
            want_down_offset: 8,
            max_down_bytes: 4096,
            payload: b"CDE",
        };
        let (r_u2, p_u2) =
            send_fp_call(srv_addr, "POST", "/fp", "u1", &secret, &up2, false, "").await;
        assert_eq!(r_u2.status, 200);
        assert_eq!(p_u2.acked_up_offset, 7);

        let mut down2 = p_u2.payload;
        for _ in 0..10 {
            if down2.len() >= 7 {
                break;
            }
            let down_env = FpRequestEnvelope {
                op: FP_OP_DOWN,
                flags: 0,
                sid,
                up_offset: 0,
                ack_down_offset: 8 + down2.len() as u64,
                want_down_offset: 8 + down2.len() as u64,
                max_down_bytes: 4096,
                payload: &[],
            };
            let (_, p_d) =
                send_fp_call(srv_addr, "POST", "/fp", "u1", &secret, &down_env, false, "").await;
            down2.extend_from_slice(&p_d.payload);
        }
        assert_eq!(down2, b"\x00\x05ABCDE");

        stop.cancel();
        let _ = srv_task.await;
    }

    #[tokio::test]
    async fn test_fp_credential_rotation_revocation_and_guard_kick() {
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = echo_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let secret1 = test_secret(0x10);
        let secret2 = test_secret(0x20);
        let cfg = FpServerConfig {
            path_prefixes: vec!["/fp".to_string()],
            credentials: vec![FpCredential {
                client_id: "bob".to_string(),
                secret: secret1.clone(),
                owner_uuid: None,
                max_ips: 1,
            }],
            acl: DestinationAcl {
                allow_private: true,
                allow_fakeip: false,
            },
            ..Default::default()
        };
        let guard = ServerClientGuard::new(Duration::from_secs(15));
        let srv = FpServer::new(cfg, Arc::clone(&guard), Arc::new(DirectTestOutbound)).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = listener.local_addr().unwrap();
        let stop = CancellationToken::new();
        let srv_task = tokio::spawn(Arc::clone(&srv).serve_listener(listener, stop.clone()));

        // Open session with secret1 from X-Forwarded-For: 203.0.113.10.
        let payload = echo_addr.to_string().into_bytes();
        let open_env = FpRequestEnvelope {
            op: FP_OP_OPEN,
            flags: 0,
            sid: [0x31; 16],
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: &payload,
        };
        let (r_open, p_open) = send_fp_call(
            srv_addr,
            "POST",
            "/fp",
            "bob",
            &secret1,
            &open_env,
            false,
            "X-Forwarded-For: 203.0.113.10\r\n",
        )
        .await;
        assert_eq!(r_open.status, 200);
        let sid1 = p_open.sid;

        // Rotate credential secret1 -> secret2.
        srv.reload_config(FpServerConfig {
            path_prefixes: vec!["/fp".to_string()],
            credentials: vec![FpCredential {
                client_id: "bob".to_string(),
                secret: secret2.clone(),
                owner_uuid: None,
                max_ips: 1,
            }],
            acl: DestinationAcl {
                allow_private: true,
                allow_fakeip: false,
            },
            ..Default::default()
        })
        .unwrap();

        let down_old = FpRequestEnvelope {
            op: FP_OP_DOWN,
            flags: 0,
            sid: sid1,
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 1024,
            payload: &[],
        };
        // Old secret -> 401 Unauthorized.
        let (r_old, p_old) = send_fp_call(
            srv_addr, "POST", "/fp", "bob", &secret1, &down_old, false, "",
        )
        .await;
        assert_eq!(r_old.status, 401);
        assert_eq!(p_old.status, FP_STATUS_UNAUTHORIZED);

        // New secret on pre-rotation sid -> 410 Gone (session revoked on reload).
        let (r_new_oldsid, p_new_oldsid) = send_fp_call(
            srv_addr, "POST", "/fp", "bob", &secret2, &down_old, false, "",
        )
        .await;
        assert_eq!(r_new_oldsid.status, 410);
        assert_eq!(p_new_oldsid.status, FP_STATUS_UNKNOWN_SESSION);

        // Open new session with secret2, then kick bob via ServerClientGuard.
        let open2 = FpRequestEnvelope {
            op: FP_OP_OPEN,
            flags: 0,
            sid: [0x32; 16],
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: &payload,
        };
        let (r_o2, p_o2) = send_fp_call(
            srv_addr,
            "POST",
            "/fp",
            "bob",
            &secret2,
            &open2,
            false,
            "X-Forwarded-For: 203.0.113.11\r\n",
        )
        .await;
        assert_eq!(r_o2.status, 200);
        let sid2 = p_o2.sid;

        guard.kick_client("bob", false);
        let down2 = FpRequestEnvelope {
            op: FP_OP_DOWN,
            flags: 0,
            sid: sid2,
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 1024,
            payload: &[],
        };
        let (r_kicked, p_kicked) =
            send_fp_call(srv_addr, "POST", "/fp", "bob", &secret2, &down2, false, "").await;
        assert_eq!(r_kicked.status, 410);
        assert_eq!(p_kicked.status, FP_STATUS_UNKNOWN_SESSION);

        // Blocking bob rejects new OPEN with 429 RESOURCE_LIMIT.
        guard.set_client_blocked("bob", true);
        let open3 = FpRequestEnvelope {
            op: FP_OP_OPEN,
            flags: 0,
            sid: [0x33; 16],
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: &payload,
        };
        let (r_blk, p_blk) = send_fp_call(
            srv_addr,
            "POST",
            "/fp",
            "bob",
            &secret2,
            &open3,
            false,
            "X-Forwarded-For: 203.0.113.12\r\n",
        )
        .await;
        assert_eq!(r_blk.status, 429);
        assert_eq!(p_blk.status, FP_STATUS_RESOURCE_LIMIT);

        stop.cancel();
        let _ = srv_task.await;
    }

    #[tokio::test]
    async fn regression_fp_head_404_keepalive_eof_bounds_and_unrelated_reload() {
        let echo_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_lis.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = echo_lis.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let secret1 = test_secret(0x41);
        let secret2 = test_secret(0x42);
        let cfg = FpServerConfig {
            path_prefixes: vec!["/fp".to_string()],
            credentials: vec![FpCredential {
                client_id: "alice".to_string(),
                secret: secret1.clone(),
                owner_uuid: None,
                max_ips: 0,
            }],
            acl: DestinationAcl {
                allow_private: true,
                allow_fakeip: false,
            },
            ..Default::default()
        };
        let guard = ServerClientGuard::new(Duration::from_secs(15));
        let srv = FpServer::new(cfg, guard, Arc::new(DirectTestOutbound)).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = listener.local_addr().unwrap();
        let stop = CancellationToken::new();
        let srv_task = tokio::spawn(Arc::clone(&srv).serve_listener(listener, stop.clone()));

        // 1. HEAD /wrong on keep-alive connection must emit 0 body bytes so a second request
        //    on the same TCP connection parses cleanly without HTTP/1.1 desync!
        {
            let mut conn = TcpStream::connect(srv_addr).await.unwrap();
            conn.write_all(
                b"HEAD /wrong HTTP/1.1\r\nHost: example.com\r\nConnection: keep-alive\r\n\r\n\
                  GET /also-wrong HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            let mut reader = BufReader::new(conn);
            // Response 1: HEAD 404 with 0 body bytes on wire.
            let line1 = read_bounded_line(&mut reader, 1024).await.unwrap().unwrap();
            assert!(String::from_utf8_lossy(&line1).contains(" 404 "));
            loop {
                let l = read_bounded_line(&mut reader, 1024).await.unwrap().unwrap();
                if l == b"\r\n" {
                    break;
                }
            }
            // Response 2 starts immediately with "HTTP/1.1 404 Not Found\r\n" (no stray "not found\n"!)
            let line2 = read_bounded_line(&mut reader, 1024).await.unwrap().unwrap();
            assert!(
                String::from_utf8_lossy(&line2).starts_with("HTTP/1.1 404 "),
                "HEAD 404 leaked body onto keep-alive stream: {:?}",
                String::from_utf8_lossy(&line2)
            );
        }

        // 2. Open session for alice, upload 4 bytes, verify EOF with end_off < next_up_offset -> 400!
        let payload = echo_addr.to_string().into_bytes();
        let open_env = FpRequestEnvelope {
            op: FP_OP_OPEN,
            flags: 0,
            sid: [0x55; 16],
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: &payload,
        };
        let (ro, po) = send_fp_call(
            srv_addr, "POST", "/fp", "alice", &secret1, &open_env, false, "",
        )
        .await;
        assert_eq!(ro.status, 200);
        let sid = po.sid;

        let up1 = FpRequestEnvelope {
            op: FP_OP_UP,
            flags: 0,
            sid,
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: b"ABCD",
        };
        let (ru1, pu1) =
            send_fp_call(srv_addr, "POST", "/fp", "alice", &secret1, &up1, false, "").await;
        assert_eq!(ru1.status, 200);
        assert_eq!(pu1.acked_up_offset, 4);

        let bad_eof = FpRequestEnvelope {
            op: FP_OP_UP,
            flags: FP_REQ_FLAG_EOF,
            sid,
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: b"AB", // end_off = 2 < next_up_offset = 4
        };
        let (r_beof, p_beof) = send_fp_call(
            srv_addr, "POST", "/fp", "alice", &secret1, &bad_eof, false, "",
        )
        .await;
        assert_eq!(r_beof.status, 400);
        assert_eq!(p_beof.status, FP_STATUS_BAD_REQUEST);

        // 3. Reload adding unrelated user "carol" must NOT disrupt alice's active session!
        srv.reload_config(FpServerConfig {
            path_prefixes: vec!["/fp".to_string()],
            credentials: vec![
                FpCredential {
                    client_id: "alice".to_string(),
                    secret: secret1.clone(),
                    owner_uuid: None,
                    max_ips: 0,
                },
                FpCredential {
                    client_id: "carol".to_string(),
                    secret: secret2,
                    owner_uuid: None,
                    max_ips: 0,
                },
            ],
            acl: DestinationAcl {
                allow_private: true,
                allow_fakeip: false,
            },
            ..Default::default()
        })
        .unwrap();

        let down = FpRequestEnvelope {
            op: FP_OP_DOWN,
            flags: 0,
            sid,
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 1024,
            payload: &[],
        };
        let (rd, pd) =
            send_fp_call(srv_addr, "POST", "/fp", "alice", &secret1, &down, false, "").await;
        assert_eq!(rd.status, 200);
        assert_eq!(pd.payload, b"ABCD");

        stop.cancel();
        let _ = srv_task.await;
    }

    #[test]
    fn test_fp_closed_drain_and_build_down_slice_no_panic() {
        let mut st = FpSessionState::new(None);
        st.unacked_down.extend(b"0123456789");
        st.generated_down = 10;
        st.reserved_bytes = 10;

        let (freed, lease) = st.mark_closed_and_drain();
        assert_eq!(freed, 10);
        assert!(lease.is_none());
        assert!(st.closed);
        assert!(st.unacked_down.is_empty());
        assert_eq!(st.base_acked_down, st.generated_down);

        let env = build_down_slice_locked(&mut st, [1u8; 16], 0, 1024);
        assert!(env.payload.is_empty());
        assert_ne!(env.flags & FP_RESP_FLAG_SESSION_CLOSED, 0);
    }

    #[tokio::test]
    async fn test_fp_vless_owner_uuid_mismatch_and_blocked_fp_cred_enforced() {
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let _echo_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = echo.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    if let Ok(n) = s.read(&mut buf).await {
                        let _ = s.write_all(&buf[..n]).await;
                    }
                });
            }
        });

        let uuid_a = Uuid::parse_str("11111111-2222-3333-4444-555555555555").unwrap();
        let uuid_b = Uuid::parse_str("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee").unwrap();
        let secret_owned = SecretKey32::new([0x31; 32]);
        let secret_shared = SecretKey32::new([0x32; 32]);

        let guard = ServerClientGuard::new(Duration::from_secs(0));
        let cfg = FpServerConfig {
            path_prefixes: vec!["/fp".to_string()],
            credentials: vec![
                FpCredential {
                    client_id: "owned_a".to_string(),
                    secret: secret_owned.clone(),
                    owner_uuid: Some(uuid_a),
                    max_ips: 0,
                },
                FpCredential {
                    client_id: "shared_fp".to_string(),
                    secret: secret_shared.clone(),
                    owner_uuid: None,
                    max_ips: 0,
                },
            ],
            vless_clients: vec![
                VlessClientSpec {
                    uuid: uuid_a,
                    max_ips: 0,
                },
                VlessClientSpec {
                    uuid: uuid_b,
                    max_ips: 0,
                },
            ],
            acl: DestinationAcl {
                allow_private: true,
                allow_fakeip: false,
            },
            ..Default::default()
        };
        let srv = FpServer::new(cfg, Arc::clone(&guard), Arc::new(DirectTestOutbound)).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = listener.local_addr().unwrap();
        let stop = CancellationToken::new();
        let srv_c = Arc::clone(&srv);
        let stop_c = stop.clone();
        let srv_task = tokio::spawn(async move {
            let _ = srv_c.serve_listener(listener, stop_c).await;
        });

        let make_vless_open_payload = |u: Uuid| -> Vec<u8> {
            let mut p = Vec::new();
            p.push(0x00); // version 0
            p.extend_from_slice(u.as_bytes());
            p.push(0x00); // addons len
            p.push(VLESS_CMD_TCP);
            p.extend_from_slice(&echo_addr.port().to_be_bytes());
            p.push(0x01); // IPv4
            let IpAddr::V4(v4) = echo_addr.ip() else {
                unreachable!();
            };
            p.extend_from_slice(&v4.octets());
            p
        };

        // 1. `owned_a` (owner_uuid = uuid_a) attempting to tunnel `uuid_b` must get 403 Forbidden.
        let bad_payload = make_vless_open_payload(uuid_b);
        let open_bad = FpRequestEnvelope {
            op: FP_OP_OPEN,
            flags: 0,
            sid: [0x61; 16],
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: &bad_payload,
        };
        let (r1, p1) = send_fp_call(
            srv_addr,
            "POST",
            "/fp",
            "owned_a",
            &secret_owned,
            &open_bad,
            false,
            "",
        )
        .await;
        assert_eq!(r1.status, 403);
        assert_eq!(p1.status, FP_STATUS_FORBIDDEN);

        // 2. Blocking unowned FP credential `fp:shared_fp` must block VLESS-in-FP opens even when
        //    `uuid_b` itself is not blocked.
        guard.set_client_blocked(&canonicalize_fp_client_id("shared_fp"), true);
        let open_blocked = FpRequestEnvelope {
            op: FP_OP_OPEN,
            flags: 0,
            sid: [0x62; 16],
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: &bad_payload,
        };
        let (r2, p2) = send_fp_call(
            srv_addr,
            "POST",
            "/fp",
            "shared_fp",
            &secret_shared,
            &open_blocked,
            false,
            "",
        )
        .await;
        assert_eq!(r2.status, 429);
        assert_eq!(p2.status, FP_STATUS_RESOURCE_LIMIT);

        // 3. Unblocking `fp:shared_fp` allows the VLESS-in-FP open to succeed, and re-blocking
        //    kicks the active session immediately.
        guard.set_client_blocked(&canonicalize_fp_client_id("shared_fp"), false);
        let open_ok = FpRequestEnvelope {
            op: FP_OP_OPEN,
            flags: 0,
            sid: [0x63; 16],
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: &bad_payload,
        };
        let (r3, p3) = send_fp_call(
            srv_addr,
            "POST",
            "/fp",
            "shared_fp",
            &secret_shared,
            &open_ok,
            false,
            "",
        )
        .await;
        assert_eq!(r3.status, 200);
        assert_eq!(p3.status, FP_STATUS_OK);

        guard.set_client_blocked(&canonicalize_fp_client_id("shared_fp"), true);
        let down_after_block = FpRequestEnvelope {
            op: FP_OP_DOWN,
            flags: 0,
            sid: p3.sid,
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 64,
            payload: &[],
        };
        let (r4, _) = send_fp_call(
            srv_addr,
            "POST",
            "/fp",
            "shared_fp",
            &secret_shared,
            &down_after_block,
            false,
            "",
        )
        .await;
        assert_eq!(
            r4.status, 410,
            "blocking fp:shared_fp must kick live VLESS-in-FP session"
        );

        stop.cancel();
        let _ = srv_task.await;
    }

    #[tokio::test]
    async fn test_fp_udp_resource_limit_advances_acked_and_preserves_ooo_tail() {
        let udp_dst = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_addr = udp_dst.local_addr().unwrap();
        let (rx_tx, mut rx_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, _)) = udp_dst.recv_from(&mut buf).await {
                let _ = rx_tx.send(buf[..n].to_vec());
            }
        });

        let secret = SecretKey32::new([0x44; 32]);
        let guard = ServerClientGuard::new(Duration::from_secs(0));
        // Tight global budget (32 bytes): enough to store a 10-byte OOO segment, but too small
        // to buffer a 40-byte trailing partial UDP frame in `udp_up_buf`.
        let cfg = FpServerConfig {
            path_prefixes: vec!["/fp".to_string()],
            credentials: vec![FpCredential {
                client_id: "udp_u".to_string(),
                secret: secret.clone(),
                owner_uuid: None,
                max_ips: 0,
            }],
            acl: DestinationAcl {
                allow_private: true,
                allow_fakeip: false,
            },
            ..Default::default()
        };
        let srv = FpServer::new(cfg, guard, Arc::new(DirectTestOutbound)).unwrap();
        srv.budget.set_max(32);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = listener.local_addr().unwrap();
        let stop = CancellationToken::new();
        let srv_c = Arc::clone(&srv);
        let stop_c = stop.clone();
        let srv_task = tokio::spawn(async move {
            let _ = srv_c.serve_listener(listener, stop_c).await;
        });

        let open_payload = format!("udp://{udp_addr}").into_bytes();
        let open_env = FpRequestEnvelope {
            op: FP_OP_OPEN,
            flags: 0,
            sid: [0x71; 16],
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: &open_payload,
        };
        let (ro, po) = send_fp_call(
            srv_addr, "POST", "/fp", "udp_u", &secret, &open_env, false, "",
        )
        .await;
        assert_eq!(ro.status, 200);
        let sid = po.sid;

        // Frame 1 (6 bytes total): len=4 + "PKT1" (offsets 0..6)
        // Partial Frame 2 (40 bytes total): declared len=100, 38 bytes payload (offsets 6..46)
        // OOO segment (8 bytes): offsets 46..54 (tail of Frame 2, <= 32B budget)
        let mut up0 = Vec::new();
        up0.extend_from_slice(&4u16.to_be_bytes());
        up0.extend_from_slice(b"PKT1");
        up0.extend_from_slice(&100u16.to_be_bytes());
        up0.extend_from_slice(&[b'A'; 38]);
        assert_eq!(up0.len(), 46);

        let ooo_seg = vec![b'B'; 8];
        let up_ooo = FpRequestEnvelope {
            op: FP_OP_UP,
            flags: 0,
            sid,
            up_offset: 46,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: &ooo_seg,
        };
        let (r_ooo, p_ooo) = send_fp_call(
            srv_addr, "POST", "/fp", "udp_u", &secret, &up_ooo, false, "",
        )
        .await;
        assert_eq!(r_ooo.status, 200);
        assert_eq!(p_ooo.acked_up_offset, 0);

        // Sending offsets 0..46 transmits PKT1 (6 bytes), then hits 32-byte global budget on
        // the 48-byte incomplete trailing frame (`40 + 8 = 48 > 32`).
        let up_head = FpRequestEnvelope {
            op: FP_OP_UP,
            flags: 0,
            sid,
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: &up0,
        };
        let (r_head, p_head) = send_fp_call(
            srv_addr, "POST", "/fp", "udp_u", &secret, &up_head, false, "",
        )
        .await;
        assert_eq!(r_head.status, 503);
        assert_eq!(p_head.status, FP_STATUS_RESOURCE_LIMIT);
        assert_eq!(
            p_head.acked_up_offset, 6,
            "already-transmitted PKT1 (6B) must be reflected in acked_up_offset"
        );
        let pkt1 = timeout(Duration::from_secs(2), rx_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pkt1, b"PKT1");

        // Verify the 8-byte OOO segment at offset 46 was restored into `pending_up` (not lost!).
        {
            let tbl = srv.table.lock().unwrap();
            let sess = tbl.sessions.get(&sid).unwrap();
            let st = sess.state.lock().unwrap();
            assert_eq!(st.next_up_offset, 6);
            assert_eq!(st.pending_up.get(&46), Some(&ooo_seg));
        }

        // Now send an overlapping `UP(offset=6, len=44)` (covering 6..50, overlapping 46..50 of
        // the already-accepted OOO segment 46..54) which again exceeds the 32-byte budget -> 503.
        // The entire accepted OOO segment `46..54` MUST survive intact in `pending_up[46]`!
        let mut overlap_up = Vec::new();
        overlap_up.extend_from_slice(&100u16.to_be_bytes());
        overlap_up.extend_from_slice(&[b'A'; 38]);
        overlap_up.extend_from_slice(&[b'B'; 4]);
        assert_eq!(overlap_up.len(), 44);
        let up_ov = FpRequestEnvelope {
            op: FP_OP_UP,
            flags: 0,
            sid,
            up_offset: 6,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: &overlap_up,
        };
        let (r_ov, p_ov) =
            send_fp_call(srv_addr, "POST", "/fp", "udp_u", &secret, &up_ov, false, "").await;
        assert_eq!(r_ov.status, 503);
        assert_eq!(p_ov.acked_up_offset, 6);
        {
            let tbl = srv.table.lock().unwrap();
            let sess = tbl.sessions.get(&sid).unwrap();
            let st = sess.state.lock().unwrap();
            assert_eq!(
                st.pending_up.get(&46),
                Some(&ooo_seg),
                "overlapping 503 UP must preserve all previously-accepted OOO bytes 46..54"
            );
        }

        stop.cancel();
        udp_task.abort();
        let _ = srv_task.await;
    }

    #[tokio::test]
    async fn test_fp_rejects_oversized_http_body_above_max_frame() {
        let secret = SecretKey32::new([0x45; 32]);
        let guard = ServerClientGuard::new(Duration::from_secs(0));
        let cfg = FpServerConfig {
            path_prefixes: vec!["/fp".to_string()],
            credentials: vec![FpCredential {
                client_id: "bob".to_string(),
                secret: secret.clone(),
                owner_uuid: None,
                max_ips: 0,
            }],
            ..Default::default()
        };
        let srv = FpServer::new(cfg, guard, Arc::new(DirectTestOutbound)).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = listener.local_addr().unwrap();
        let stop = CancellationToken::new();
        let srv_c = Arc::clone(&srv);
        let stop_c = stop.clone();
        let srv_task = tokio::spawn(async move {
            let _ = srv_c.serve_listener(listener, stop_c).await;
        });

        let mut stream = TcpStream::connect(srv_addr).await.unwrap();
        let over = FP_MAX_HTTP_BODY_BYTES + 1;
        let req = format!(
            "POST /fp HTTP/1.1\r\nHost: localhost\r\nContent-Length: {over}\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        let _ = stream.read_to_end(&mut resp).await;
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 413"),
            "body > FP_REQ_HEADER_SIZE + FP_MAX_REQ_PAYLOAD must get 413, got: {resp_str}"
        );

        stop.cancel();
        let _ = srv_task.await;
    }

    #[tokio::test]
    async fn test_fp_acquire_pair_atomic_and_owner_uuid_reload_revokes_session() {
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let _echo_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = echo.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    if let Ok(n) = s.read(&mut buf).await {
                        let _ = s.write_all(&buf[..n]).await;
                    }
                });
            }
        });

        let uuid_a = Uuid::parse_str("11111111-2222-3333-4444-555555555555").unwrap();
        let uuid_b = Uuid::parse_str("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee").unwrap();
        let secret = SecretKey32::new([0x55; 32]);

        let guard = ServerClientGuard::new(Duration::from_secs(15));
        let cfg = FpServerConfig {
            path_prefixes: vec!["/fp".to_string()],
            credentials: vec![FpCredential {
                client_id: "shared_max1".to_string(),
                secret: secret.clone(),
                owner_uuid: None,
                max_ips: 1,
            }],
            vless_clients: vec![
                VlessClientSpec {
                    uuid: uuid_a,
                    max_ips: 0,
                },
                VlessClientSpec {
                    uuid: uuid_b,
                    max_ips: 0,
                },
            ],
            trusted_proxies: vec!["127.0.0.1".parse().unwrap()],
            acl: DestinationAcl {
                allow_private: true,
                allow_fakeip: false,
            },
            ..Default::default()
        };
        let srv = FpServer::new(cfg, Arc::clone(&guard), Arc::new(DirectTestOutbound)).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = listener.local_addr().unwrap();
        let stop = CancellationToken::new();
        let srv_c = Arc::clone(&srv);
        let stop_c = stop.clone();
        let srv_task = tokio::spawn(async move {
            let _ = srv_c.serve_listener(listener, stop_c).await;
        });

        let make_vless_open = |u: Uuid| -> Vec<u8> {
            let mut p = Vec::new();
            p.push(0x00);
            p.extend_from_slice(u.as_bytes());
            p.push(0x00);
            p.push(VLESS_CMD_TCP);
            p.extend_from_slice(&echo_addr.port().to_be_bytes());
            p.push(0x01);
            let IpAddr::V4(v4) = echo_addr.ip() else {
                unreachable!();
            };
            p.extend_from_slice(&v4.octets());
            p
        };

        // 1. Legitimate uuid_a opens a session from 203.0.113.1 on shared_max1 (max_ips=1).
        let open_a_payload = make_vless_open(uuid_a);
        let open_a = FpRequestEnvelope {
            op: FP_OP_OPEN,
            flags: 0,
            sid: [0x81; 16],
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: &open_a_payload,
        };
        let (ra, pa) = send_fp_call(
            srv_addr,
            "POST",
            "/fp",
            "shared_max1",
            &secret,
            &open_a,
            false,
            "X-Forwarded-For: 203.0.113.1\r\n",
        )
        .await;
        assert_eq!(ra.status, 200);
        let sid_a = pa.sid;

        // 2. Blocked uuid_b tries to open from 203.0.113.2 -> MUST fail with 429 WITHOUT evicting uuid_a!
        guard.set_client_blocked(&uuid_b.hyphenated().to_string(), true);
        let open_b_payload = make_vless_open(uuid_b);
        let open_b = FpRequestEnvelope {
            op: FP_OP_OPEN,
            flags: 0,
            sid: [0x82; 16],
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: &open_b_payload,
        };
        let (rb, _) = send_fp_call(
            srv_addr,
            "POST",
            "/fp",
            "shared_max1",
            &secret,
            &open_b,
            false,
            "X-Forwarded-For: 203.0.113.2\r\n",
        )
        .await;
        assert_eq!(rb.status, 429);

        // Verify uuid_a's session is STILL alive (not evicted by blocked uuid_b!).
        let down_a = FpRequestEnvelope {
            op: FP_OP_DOWN,
            flags: 0,
            sid: sid_a,
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 64,
            payload: &[],
        };
        let (rda, _) = send_fp_call(
            srv_addr,
            "POST",
            "/fp",
            "shared_max1",
            &secret,
            &down_a,
            false,
            "X-Forwarded-For: 203.0.113.1\r\n",
        )
        .await;
        assert_eq!(
            rda.status, 200,
            "blocked VLESS user must not evict legitimate user sharing FP credential"
        );

        // 3. Reloading credential owner_uuid from None -> Some(uuid_a) and back Some(uuid_a) -> None
        //    must revoke sessions whose cred_guard_client_id requirement changed.
        srv.reload_config(FpServerConfig {
            path_prefixes: vec!["/fp".to_string()],
            credentials: vec![FpCredential {
                client_id: "shared_max1".to_string(),
                secret: secret.clone(),
                owner_uuid: Some(uuid_a),
                max_ips: 1,
            }],
            vless_clients: vec![VlessClientSpec {
                uuid: uuid_a,
                max_ips: 0,
            }],
            trusted_proxies: vec!["127.0.0.1".parse().unwrap()],
            acl: DestinationAcl {
                allow_private: true,
                allow_fakeip: false,
            },
            ..Default::default()
        })
        .unwrap();
        let (rda2, _) = send_fp_call(
            srv_addr,
            "POST",
            "/fp",
            "shared_max1",
            &secret,
            &down_a,
            false,
            "",
        )
        .await;
        assert_eq!(rda2.status, 410);

        // Open under owner_uuid=Some(uuid_a), then reload to owner_uuid=None -> must be revoked.
        let open_owned = FpRequestEnvelope {
            op: FP_OP_OPEN,
            flags: 0,
            sid: [0x83; 16],
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: &open_a_payload,
        };
        let (ro2, po2) = send_fp_call(
            srv_addr,
            "POST",
            "/fp",
            "shared_max1",
            &secret,
            &open_owned,
            false,
            "X-Forwarded-For: 203.0.113.1\r\n",
        )
        .await;
        assert_eq!(ro2.status, 200);
        srv.reload_config(FpServerConfig {
            path_prefixes: vec!["/fp".to_string()],
            credentials: vec![FpCredential {
                client_id: "shared_max1".to_string(),
                secret: secret.clone(),
                owner_uuid: None,
                max_ips: 1,
            }],
            vless_clients: vec![VlessClientSpec {
                uuid: uuid_a,
                max_ips: 0,
            }],
            trusted_proxies: vec!["127.0.0.1".parse().unwrap()],
            acl: DestinationAcl {
                allow_private: true,
                allow_fakeip: false,
            },
            ..Default::default()
        })
        .unwrap();
        let down_owned = FpRequestEnvelope {
            op: FP_OP_DOWN,
            flags: 0,
            sid: po2.sid,
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 64,
            payload: &[],
        };
        let (rdo, _) = send_fp_call(
            srv_addr,
            "POST",
            "/fp",
            "shared_max1",
            &secret,
            &down_owned,
            false,
            "",
        )
        .await;
        assert_eq!(
            rdo.status, 410,
            "owner_uuid Some -> None reload must revoke live session lacking extra_cred lease"
        );

        stop.cancel();
        let _ = srv_task.await;
    }

    #[tokio::test]
    async fn test_fp_udp_restored_ooo_at_next_up_offset_does_not_deadlock_subsequent_chunk() {
        let udp_dst = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_addr = udp_dst.local_addr().unwrap();
        let (rx_tx, mut rx_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, _)) = udp_dst.recv_from(&mut buf).await {
                let _ = rx_tx.send(buf[..n].to_vec());
            }
        });

        let secret = SecretKey32::new([0x46; 32]);
        let guard = ServerClientGuard::new(Duration::from_secs(0));
        let cfg = FpServerConfig {
            path_prefixes: vec!["/fp".to_string()],
            credentials: vec![FpCredential {
                client_id: "udp_dl".to_string(),
                secret: secret.clone(),
                owner_uuid: None,
                max_ips: 0,
            }],
            acl: DestinationAcl {
                allow_private: true,
                allow_fakeip: false,
            },
            ..Default::default()
        };
        let srv = FpServer::new(cfg, guard, Arc::new(DirectTestOutbound)).unwrap();
        srv.budget.set_max(20);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = listener.local_addr().unwrap();
        let stop = CancellationToken::new();
        let srv_c = Arc::clone(&srv);
        let stop_c = stop.clone();
        let srv_task = tokio::spawn(async move {
            let _ = srv_c.serve_listener(listener, stop_c).await;
        });

        let open_payload = format!("udp://{udp_addr}").into_bytes();
        let open_env = FpRequestEnvelope {
            op: FP_OP_OPEN,
            flags: 0,
            sid: [0x72; 16],
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: &open_payload,
        };
        let (ro, po) = send_fp_call(
            srv_addr, "POST", "/fp", "udp_dl", &secret, &open_env, false, "",
        )
        .await;
        assert_eq!(ro.status, 200);
        let sid = po.sid;

        // Frame 2 (32B total = 2B len(30) + 30B body):
        //   - Part A (16B): offsets 6..22 (fits 20B budget as OOO segment)
        //   - Part B (16B): offsets 22..38 (completes Frame 2!)
        let mut frame2 = Vec::new();
        frame2.extend_from_slice(&30u16.to_be_bytes());
        frame2.extend_from_slice(&[b'Z'; 30]);
        assert_eq!(frame2.len(), 32);

        // Store Part A at offset 6 as OOO segment, then advance `next_up_offset` to 6
        // to reproduce the exact state left after `ResourceLimit` restores an OOO segment
        // starting right at `st.next_up_offset`.
        let up_part_a = FpRequestEnvelope {
            op: FP_OP_UP,
            flags: 0,
            sid,
            up_offset: 6,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: &frame2[..16],
        };
        let (ra, _) = send_fp_call(
            srv_addr, "POST", "/fp", "udp_dl", &secret, &up_part_a, false, "",
        )
        .await;
        assert_eq!(ra.status, 200);
        {
            let tbl = srv.table.lock().unwrap();
            let sess = tbl.sessions.get(&sid).unwrap();
            let mut st = sess.state.lock().unwrap();
            st.next_up_offset = 6;
        }

        // Client sends `UP(offset = 22, payload = frame2[16..32])` (`up_off > next_up_offset`).
        // Must splice Part A + Part B and immediately transmit Frame 2 without deadlocking!
        let up_part_b = FpRequestEnvelope {
            op: FP_OP_UP,
            flags: 0,
            sid,
            up_offset: 22,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: &frame2[16..],
        };
        let (rb, pb) = send_fp_call(
            srv_addr, "POST", "/fp", "udp_dl", &secret, &up_part_b, false, "",
        )
        .await;
        assert_eq!(rb.status, 200);
        assert_eq!(pb.acked_up_offset, 38);
        let got_f2 = timeout(Duration::from_secs(2), rx_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got_f2, vec![b'Z'; 30]);

        stop.cancel();
        udp_task.abort();
        let _ = srv_task.await;
    }

    #[test]
    fn fp_replay_cache_rejects_duplicate_and_expires_after_ttl() {
        let mut rc = FpReplayCache::new();
        let key = [0x42u8; 32];
        assert!(rc.check_and_insert(key, "c1", 1_000, 1_000));
        assert!(!rc.check_and_insert(key, "c1", 1_000, 1_000 + FP_REPLAY_TTL_MS - 1));
        assert!(rc.check_and_insert(
            key,
            "c1",
            1_000 + FP_REPLAY_TTL_MS,
            1_000 + FP_REPLAY_TTL_MS
        ));

        // Capacity eviction of unexpired nonces advances per-client watermark so evicted
        // FP_OP_OPEN nonces cannot be replayed, while other clients remain isolated.
        let mut rc2 = FpReplayCache::new();
        let base_now = 1_000_000i64;
        let open_key = [0x99u8; 32];
        assert!(rc2.check_and_insert(open_key, "alice", base_now, base_now));
        // Malicious client "bob" floods FP_REPLAY_CACHE_MAX + 32 entries with future timestamps,
        // forcing alice's unexpired `open_key` out of the bounded map.
        for i in 0..(FP_REPLAY_CACHE_MAX + 32) {
            let mut k = [0u8; 32];
            k[..8].copy_from_slice(&(i as u64).to_be_bytes());
            assert!(rc2.check_and_insert(k, "bob", base_now + 200_000 + i as i64, base_now + 100));
        }
        // Replaying alice's evicted open_key at `base_now` MUST be rejected by alice's watermark.
        assert!(!rc2.check_and_insert(open_key, "alice", base_now, base_now + 500));
        // Alice's newer request (`base_now + 500 > base_now`) MUST still succeed (bob's future
        // timestamps did NOT poison alice's watermark!).
        let fresh_alice = [0x88u8; 32];
        assert!(rc2.check_and_insert(fresh_alice, "alice", base_now + 500, base_now + 500));
    }

    #[tokio::test]
    async fn fp_hardening_no_client_id_oracle_strict_chunk_size_and_reset_blocks_writes() {
        let secret = SecretKey32::new([0x77u8; 32]);
        let cfg = FpServerConfig {
            path_prefixes: vec!["/fp".to_string()],
            credentials: vec![FpCredential {
                client_id: "known_user".to_string(),
                secret: secret.clone(),
                owner_uuid: None,
                max_ips: 4,
            }],
            acl: DestinationAcl {
                allow_private: true,
                allow_fakeip: false,
            },
            ..Default::default()
        };
        let guard = ServerClientGuard::new(Duration::from_secs(15));
        let srv = FpServer::new(cfg, guard, Arc::new(DirectTestOutbound)).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = listener.local_addr().unwrap();
        let stop = CancellationToken::new();
        let srv_task = {
            let s = Arc::clone(&srv);
            let st = stop.clone();
            tokio::spawn(async move {
                let _ = s.serve_listener(listener, st).await;
            })
        };

        // 1. No `client_id` enumeration oracle: unknown and known `client_id` with malformed
        //    chunked body return identical 400 status (neither leaks credential existence).
        let now_ms = current_epoch_ms();
        let zeros = "0".repeat(64);
        for cid in ["unknown_user", "known_user"] {
            let raw = format!(
                "POST /fp HTTP/1.1\r\nHost: example.com\r\nX-FP-Version: fp/1\r\nX-FP-Auth: {cid}:{now_ms}:0123456789abcdef:{zeros}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n 2\r\n{{}}\r\n0\r\n\r\n"
            );
            let mut tcp = TcpStream::connect(srv_addr).await.unwrap();
            tcp.write_all(raw.as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            tcp.read_to_end(&mut resp).await.unwrap();
            let resp_s = String::from_utf8_lossy(&resp);
            assert!(
                resp_s.starts_with("HTTP/1.1 400 "),
                "cid={cid} with leading-space chunk size must return 400 (no oracle & RFC 9112): {resp_s}"
            );
        }

        // 2. Once `st.target_reset` is set on a TCP session, subsequent `FP_OP_UP` must NOT
        //    deliver bytes to upstream and must return `FP_RESP_FLAG_TARGET_RESET`.
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        let (up_tx, mut up_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let up_task = tokio::spawn(async move {
            let Ok((mut s, _)) = upstream.accept().await else {
                return;
            };
            let mut buf = [0u8; 256];
            if let Ok(n) = s.read(&mut buf).await
                && n > 0
            {
                let _ = up_tx.send(buf[..n].to_vec());
            }
        });
        let open_id = [0x99u8; 16];
        let open_payload = up_addr.to_string().into_bytes();
        let open_env = FpRequestEnvelope {
            op: FP_OP_OPEN,
            flags: 0,
            sid: open_id,
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: &open_payload,
        };
        let (r_open, p_open) = send_fp_call(
            srv_addr,
            "POST",
            "/fp",
            "known_user",
            &secret,
            &open_env,
            false,
            "",
        )
        .await;
        assert_eq!(r_open.status, 200);
        let sid = p_open.sid;

        {
            let tbl = srv.table.lock().unwrap();
            let sess = tbl.sessions.get(&sid).unwrap();
            let mut st = sess.state.lock().unwrap();
            st.target_reset = true;
        }
        let up_env = FpRequestEnvelope {
            op: FP_OP_UP,
            flags: 0,
            sid,
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 1024,
            payload: b"SHOULD_NOT_BE_WRITTEN",
        };
        let (r_up, p_up) = send_fp_call(
            srv_addr,
            "POST",
            "/fp",
            "known_user",
            &secret,
            &up_env,
            false,
            "",
        )
        .await;
        assert_eq!(r_up.status, 200);
        assert_ne!(p_up.flags & FP_RESP_FLAG_TARGET_RESET, 0);
        assert!(
            timeout(Duration::from_millis(100), up_rx.recv())
                .await
                .is_err(),
            "post-reset FP_OP_UP must not write to upstream TCP socket"
        );

        stop.cancel();
        up_task.abort();
        let _ = srv_task.await;
    }

    #[tokio::test]
    async fn test_fp_pass4_vless_openid_isolation_h10_te_and_trusted_proxy_preauth_cap() {
        let secret = SecretKey32::new([0x5au8; 32]);
        let uuid_a = Uuid::from_bytes([0x11u8; 16]);
        let uuid_b = Uuid::from_bytes([0x22u8; 16]);

        let cfg = FpServerConfig {
            path_prefixes: vec!["/fp".to_string()],
            credentials: vec![FpCredential {
                client_id: "shared_fp".to_string(),
                secret: secret.clone(),
                owner_uuid: None,
                max_ips: 0,
            }],
            vless_clients: vec![
                VlessClientSpec {
                    uuid: uuid_a,
                    max_ips: 0,
                },
                VlessClientSpec {
                    uuid: uuid_b,
                    max_ips: 0,
                },
            ],
            acl: DestinationAcl {
                allow_private: true,
                allow_fakeip: false,
            },
            trusted_proxies: vec![IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
            skip_dns_acl: true,
            ..Default::default()
        };

        let guard = ServerClientGuard::new(Duration::from_secs(0));
        // Blocked VLESS user must NOT hijack uuid_a's open_id!
        guard.set_client_blocked(&uuid_b.hyphenated().to_string(), true);
        let srv = FpServer::new(cfg, Arc::clone(&guard), Arc::new(DirectTestOutbound)).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = listener.local_addr().unwrap();
        let stop = CancellationToken::new();
        let srv_task = {
            let s = Arc::clone(&srv);
            let st = stop.clone();
            tokio::spawn(async move {
                let _ = s.serve_listener(listener, st).await;
            })
        };

        // 1. HTTP/1.0 + Transfer-Encoding: chunked MUST be rejected with 400 Bad Request.
        let mut s = TcpStream::connect(srv_addr).await.unwrap();
        s.write_all(
            b"POST /fp HTTP/1.0\r\nHost: x\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n0\r\n\r\n",
        )
        .await
        .unwrap();
        let mut resp_buf = Vec::new();
        let _ = s.read_to_end(&mut resp_buf).await;
        let resp_s = String::from_utf8_lossy(&resp_buf);
        assert!(
            resp_s.starts_with("HTTP/1.1 400 "),
            "HTTP/1.0 with Transfer-Encoding: chunked must return 400: {resp_s}"
        );

        // 2. Two VLESS users sharing one unowned FP credential with the SAME open_id MUST NOT
        //    share/hijack sessions; blocked uuid_b must receive 429, not uuid_a's sid.
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        let up_task = tokio::spawn(async move {
            let mut conns = Vec::new();
            while let Ok((c, _)) = upstream.accept().await {
                conns.push(c);
            }
        });

        let make_vless_open = |u: Uuid| -> Vec<u8> {
            let mut p = Vec::new();
            p.push(0x00); // VLESS v0
            p.extend_from_slice(u.as_bytes());
            p.push(0x00); // addons len = 0
            p.push(VLESS_CMD_TCP);
            p.extend_from_slice(&up_addr.port().to_be_bytes());
            p.push(0x01); // IPv4
            p.extend_from_slice(&[127, 0, 0, 1]);
            p
        };
        let shared_open_id = [0xabu8; 16];
        let payload_a = make_vless_open(uuid_a);
        let env_a = FpRequestEnvelope {
            op: FP_OP_OPEN,
            flags: 0,
            sid: shared_open_id,
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: &payload_a,
        };
        let (ra, pa) = send_fp_call(
            srv_addr,
            "POST",
            "/fp",
            "shared_fp",
            &secret,
            &env_a,
            false,
            "",
        )
        .await;
        assert_eq!(ra.status, 200);
        assert_ne!(pa.sid, [0u8; 16]);

        let payload_b = make_vless_open(uuid_b);
        let env_b = FpRequestEnvelope {
            op: FP_OP_OPEN,
            flags: 0,
            sid: shared_open_id,
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: &payload_b,
        };
        let (rb, pb) = send_fp_call(
            srv_addr,
            "POST",
            "/fp",
            "shared_fp",
            &secret,
            &env_b,
            false,
            "",
        )
        .await;
        assert_eq!(
            rb.status, 429,
            "blocked VLESS user with colliding open_id must not hijack uuid_a's session"
        );
        assert_ne!(pb.sid, pa.sid);

        // 3. `read_exact_incremental` must cap Vec capacity at `max_cap` (no 256 KiB -> 512 KiB
        //    doubling overshoot on `FP_MAX_HTTP_BODY_BYTES = 262_198`).
        let full_body = vec![0x42u8; FP_MAX_HTTP_BODY_BYTES];
        let mut cursor = std::io::Cursor::new(full_body.as_slice());
        let mut lease = ReqBudgetLease::new(Arc::new(GlobalBufBudget::new(1024 * 1024)), None);
        let Ok(got) = read_http_body_incremental(
            &mut cursor,
            false,
            Some(FP_MAX_HTTP_BODY_BYTES),
            &mut lease,
        )
        .await
        else {
            panic!("read_http_body_incremental failed");
        };
        assert_eq!(got.len(), FP_MAX_HTTP_BODY_BYTES);
        assert!(
            got.capacity() <= FP_MAX_HTTP_BODY_BYTES + 4096,
            "body Vec capacity {} overshot max_cap {}",
            got.capacity(),
            FP_MAX_HTTP_BODY_BYTES
        );

        // 4. `publish_session` must return `false` if the dialing session was already evicted
        //    from `tbl.sessions` before `close_and_cleanup()` set `st.closed`.
        let evicted_sid = [0xddu8; 16];
        let evicted_sess = Arc::new(FpSession {
            sid: evicted_sid,
            open_id: [0xeeu8; 16],
            owner_id_lower: "shared_fp".to_string(),
            owner_secret: secret.clone(),
            vless_owner: None,
            is_udp: false,
            idle_timeout: FP_DEFAULT_IDLE_TIMEOUT,
            guard_client_id: canonicalize_fp_client_id("shared_fp"),
            cred_guard_client_id: None,
            up_lock: tokio::sync::Mutex::new(()),
            tx: tokio::sync::Mutex::new(None),
            state: Mutex::new(FpSessionState::new(None)),
            notify: Notify::new(),
            cancel: CancellationToken::new(),
            budget: Arc::clone(&srv.budget),
        });
        let (duplex_client, _duplex_peer) = tokio::io::duplex(64);
        let (_, wh) = tokio::io::split(Box::new(duplex_client) as ProxyStream);
        assert!(
            !srv.publish_session(&evicted_sess, FpUpstreamWriter::Tcp(wh), &stop)
                .await,
            "publish_session must reject a dialing session that is no longer in tbl.sessions"
        );

        // 5. `publish_session` must also reject when `stop` is cancelled even if still in table.
        {
            let mut tbl = srv.table.lock().unwrap();
            tbl.sessions.insert(evicted_sid, Arc::clone(&evicted_sess));
        }
        let cancelled_stop = CancellationToken::new();
        cancelled_stop.cancel();
        let (duplex_client2, _duplex_peer2) = tokio::io::duplex(64);
        let (_, wh2) = tokio::io::split(Box::new(duplex_client2) as ProxyStream);
        assert!(
            !srv.publish_session(&evicted_sess, FpUpstreamWriter::Tcp(wh2), &cancelled_stop)
                .await,
            "publish_session must reject after shutdown cancellation"
        );
        srv.remove_session_if_present(&evicted_sess);

        stop.cancel();
        up_task.abort();
        let _ = srv_task.await;
    }

    #[test]
    fn test_fp_ack_down_shrinks_high_water_mark_capacity() {
        let mut st = FpSessionState::new(None);
        let burst = vec![0xABu8; 128 * 1024];
        st.unacked_down.extend(burst);
        st.generated_down = 128 * 1024;
        st.max_sent_down = 128 * 1024;
        st.reserved_bytes = 128 * 1024;
        assert!(st.unacked_down.capacity() >= 128 * 1024);

        // Partial ACK leaving <= 8 KiB shrinks capacity down from 128 KiB.
        let freed1 = apply_ack_down_locked(&mut st, 124 * 1024).unwrap();
        assert_eq!(freed1, 124 * 1024);
        assert_eq!(st.unacked_down.len(), 4 * 1024);
        assert!(
            st.unacked_down.capacity() <= 16 * 1024,
            "partial ACK must shrink oversized unacked_down (got cap {})",
            st.unacked_down.capacity()
        );

        // Full ACK empties and shrinks to 0 when oversized, or stays small.
        st.unacked_down.extend(vec![0xCDu8; 64 * 1024]);
        st.generated_down += 64 * 1024;
        st.max_sent_down += 64 * 1024;
        st.reserved_bytes += 64 * 1024;
        let target_ack = st.max_sent_down;
        let freed2 = apply_ack_down_locked(&mut st, target_ack).unwrap();
        assert_eq!(freed2, 68 * 1024);
        assert!(st.unacked_down.is_empty());
        assert_eq!(
            st.unacked_down.capacity(),
            0,
            "full ACK after large burst must release unacked_down capacity"
        );
    }

    #[tokio::test]
    async fn test_fp_unauthenticated_idle_conns_bounded_by_preauth_sem_and_req_cap() {
        let secret = SecretKey32::new([0x5au8; 32]);
        let cfg = FpServerConfig {
            path_prefixes: vec!["/fp".to_string()],
            credentials: vec![FpCredential {
                client_id: "c1".to_string(),
                secret: secret.clone(),
                owner_uuid: None,
                max_ips: 0,
            }],
            vless_clients: Vec::new(),
            acl: DestinationAcl {
                allow_private: true,
                allow_fakeip: false,
            },
            trusted_proxies: Vec::new(),
            trust_cf_connecting_ip: false,
            skip_dns_acl: true,
            resolve_opts: TargetResolveOptions::default(),
            max_sessions: 16,
            max_global_buf_bytes: 256 * 1024,
            idle_timeout: Duration::from_secs(30),
        };
        let guard = ServerClientGuard::new(Duration::from_secs(15));
        let outbound: Arc<dyn Outbound> = Arc::new(DirectTestOutbound);
        let srv = FpServer::new(cfg, guard, outbound).unwrap();
        let lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = lis.local_addr().unwrap();
        let stop = CancellationToken::new();
        let srv_run = Arc::clone(&srv);
        let sd = stop.clone();
        let srv_task = tokio::spawn(async move {
            let _ = srv_run.serve_listener(lis, sd).await;
        });

        async fn read_http_resp_head<S: AsyncRead + Unpin>(reader: &mut BufReader<S>) -> String {
            let status_line = timeout(Duration::from_secs(2), read_bounded_line(reader, 4096))
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            let mut head = String::from_utf8(status_line).unwrap();
            let mut cl = 0usize;
            loop {
                let line = timeout(Duration::from_secs(2), read_bounded_line(reader, 4096))
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap();
                if line == b"\r\n" {
                    break;
                }
                let s_line = std::str::from_utf8(&line).unwrap();
                if let Some((k, v)) = s_line.trim_end_matches("\r\n").split_once(':')
                    && k.eq_ignore_ascii_case("content-length")
                {
                    cl = v.trim().parse::<usize>().unwrap();
                }
                head.push_str(s_line);
            }
            if cl > 0 {
                let mut body = vec![0u8; cl];
                timeout(Duration::from_secs(2), reader.read_exact(&mut body))
                    .await
                    .unwrap()
                    .unwrap();
            }
            head
        }

        // 1. Unauthenticated connection closes after FP_MAX_UNAUTH_REQS_PER_CONN requests.
        let s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut reader = BufReader::new(s);
        let mut last_head = String::new();
        for i in 0..FP_MAX_UNAUTH_REQS_PER_CONN {
            reader
                .get_mut()
                .write_all(b"GET /wrong HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\n\r\n")
                .await
                .unwrap();
            reader.get_mut().flush().await.unwrap();
            let head = read_http_resp_head(&mut reader).await;
            assert!(
                head.starts_with("HTTP/1.1 404 "),
                "req #{i} expected 404 response, got: {head}"
            );
            if i + 1 < FP_MAX_UNAUTH_REQS_PER_CONN {
                assert!(
                    head.to_ascii_lowercase().contains("connection: keep-alive"),
                    "req #{i} before cap must send Connection: keep-alive, got: {head}"
                );
            }
            last_head = head;
        }
        assert!(
            last_head.to_ascii_lowercase().contains("connection: close"),
            "final unauthenticated request must send Connection: close, got: {last_head}"
        );
        // Socket must now reach EOF.
        let mut eof_buf = [0u8; 16];
        let n = timeout(Duration::from_secs(2), reader.read(&mut eof_buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 0);

        // 2. Idle unauthenticated connections cap at FP_MAX_CONCURRENT_PREAUTH_CONNS even when
        //    flooded beyond the cap (+16), rejecting overflow without consuming or leaking conn_sem.
        const { assert!(FP_MAX_CONCURRENT_PREAUTH_CONNS < FP_MAX_CONCURRENT_CONNS) };
        let mut held = Vec::with_capacity(FP_MAX_CONCURRENT_PREAUTH_CONNS);
        for _ in 0..FP_MAX_CONCURRENT_PREAUTH_CONNS {
            held.push(tokio::net::TcpStream::connect(addr).await.unwrap());
        }
        let sat_deadline = TokioInstant::now() + Duration::from_secs(2);
        while srv.preauth_conn_sem.available_permits() > 0 && TokioInstant::now() < sat_deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(srv.preauth_conn_sem.available_permits(), 0);

        let mut overflow = Vec::with_capacity(16);
        for _ in 0..16 {
            overflow.push(tokio::net::TcpStream::connect(addr).await.unwrap());
        }
        for mut extra in overflow {
            let mut b = [0u8; 8];
            let res = timeout(Duration::from_secs(2), extra.read(&mut b))
                .await
                .expect("overflow pre-auth socket must close promptly");
            assert!(
                matches!(res, Ok(0) | Err(_)),
                "overflow socket must be rejected/closed, got {res:?}"
            );
        }
        assert!(
            srv.conn_sem.available_permits()
                >= FP_MAX_CONCURRENT_CONNS - FP_MAX_CONCURRENT_PREAUTH_CONNS,
            "conn_sem must stay isolated from >MAX_PREAUTH flood"
        );
        drop(held);

        // 3. Replayed idempotent FP_OP_OPEN must NOT promote an untrusted connection or drop preauth_permit.
        let echo_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_lis.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let _conn = echo_lis.accept().await;
            tokio::time::sleep(Duration::from_secs(2)).await;
        });
        let sid = [0x77u8; 16];
        let target_payload = echo_addr.to_string().into_bytes();
        let env = FpRequestEnvelope {
            op: FP_OP_OPEN,
            flags: 0,
            sid,
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 1024,
            payload: &target_payload,
        };
        let raw_fp = encode_fp_request(&env).unwrap();
        let ts_str = current_epoch_ms().to_string();
        let nonce = "abcdef0123456789replaynonce1";
        let sig = compute_fp_hmac(&secret, "POST", "/fp", "c1", &ts_str, nonce, &raw_fp);
        let mut open_wire = format!(
            "POST /fp HTTP/1.1\r\nHost: x\r\nX-FP-Version: fp/1\r\nX-FP-Auth: c1:{ts_str}:{nonce}:{}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
            hex::encode(sig),
            raw_fp.len()
        )
        .into_bytes();
        open_wire.extend_from_slice(&raw_fp);

        // Fresh OPEN promotes (`authenticated == true`), creates session, and drops `preauth_permit`.
        let (mut cli_a, srv_a) = tokio::io::duplex(4096);
        cli_a.write_all(&open_wire).await.unwrap();
        let mut r_a = BufReader::new(srv_a);
        let mut permit_a = Some(
            timeout(
                Duration::from_secs(2),
                Arc::clone(&srv.preauth_conn_sem).acquire_owned(),
            )
            .await
            .unwrap()
            .unwrap(),
        );
        let out_a = srv
            .handle_one_http_request_outcome(
                &mut r_a,
                "198.51.100.10:12345".parse().unwrap(),
                FP_IO_HEADER_TIMEOUT,
                true,
                &mut permit_a,
                &stop,
            )
            .await;
        assert!(out_a.authenticated);
        assert!(out_a.keep_alive);
        assert!(
            permit_a.is_none(),
            "fresh authenticated OPEN must release preauth_permit"
        );
        assert_eq!(
            srv.active_session_count(),
            1,
            "fresh OPEN must actually create an active session"
        );
        let mut cli_a_reader = BufReader::new(cli_a);
        let head_a = read_http_resp_head(&mut cli_a_reader).await;
        assert!(
            head_a.starts_with("HTTP/1.1 200 OK\r\n"),
            "fresh OPEN must succeed with 200 OK, got: {head_a}"
        );

        // Exact replay of the same OPEN hits idempotent 200 OK cache, but must NOT promote or drop permit!
        let (mut cli_b, srv_b) = tokio::io::duplex(4096);
        cli_b.write_all(&open_wire).await.unwrap();
        let mut r_b = BufReader::new(srv_b);
        let mut permit_b = Some(
            timeout(
                Duration::from_secs(2),
                Arc::clone(&srv.preauth_conn_sem).acquire_owned(),
            )
            .await
            .unwrap()
            .unwrap(),
        );
        let out_b = srv
            .handle_one_http_request_outcome(
                &mut r_b,
                "198.51.100.11:12346".parse().unwrap(),
                FP_IO_HEADER_TIMEOUT,
                false,
                &mut permit_b,
                &stop,
            )
            .await;
        assert!(
            !out_b.authenticated,
            "replayed idempotent OPEN must not promote untrusted connection"
        );
        assert!(
            !out_b.keep_alive,
            "replayed OPEN must honor allow_unauth_keep_alive=false"
        );
        assert!(
            permit_b.is_some(),
            "replayed OPEN must NOT release preauth_permit"
        );
        let mut cli_b_reader = BufReader::new(cli_b);
        let head_b = read_http_resp_head(&mut cli_b_reader).await;
        assert!(
            head_b.starts_with("HTTP/1.1 200 OK\r\n")
                && head_b.to_ascii_lowercase().contains("connection: close"),
            "replayed idempotent OPEN must return 200 OK with Connection: close, got: {head_b}"
        );
        drop(permit_b);

        echo_task.abort();
        stop.cancel();
        let _ = srv_task.await;
    }

    #[tokio::test]
    async fn serve_listener_abort_cleans_up_reaper_and_sessions() {
        let secret = SecretKey32::new([0x5au8; 32]);
        let cfg = FpServerConfig {
            path_prefixes: vec!["/fp".to_string()],
            credentials: vec![FpCredential {
                client_id: "c1".to_string(),
                secret: secret.clone(),
                owner_uuid: None,
                max_ips: 0,
            }],
            vless_clients: Vec::new(),
            acl: DestinationAcl {
                allow_private: true,
                allow_fakeip: false,
            },
            trusted_proxies: Vec::new(),
            trust_cf_connecting_ip: false,
            skip_dns_acl: true,
            resolve_opts: TargetResolveOptions::default(),
            max_sessions: 16,
            max_global_buf_bytes: 256 * 1024,
            idle_timeout: Duration::from_secs(30),
        };
        let guard = ServerClientGuard::new(Duration::from_secs(15));
        let outbound: Arc<dyn Outbound> = Arc::new(DirectTestOutbound);
        let srv = FpServer::new(cfg, guard, outbound).unwrap();
        let lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = lis.local_addr().unwrap();
        let stop = CancellationToken::new();
        let srv_run = Arc::clone(&srv);
        let sd = stop.clone();
        let srv_task = tokio::spawn(async move {
            let _ = srv_run.serve_listener(lis, sd).await;
        });

        let echo_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_lis.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let _conn = echo_lis.accept().await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let sid = [0x88u8; 16];
        let target_payload = echo_addr.to_string().into_bytes();
        let env = FpRequestEnvelope {
            op: FP_OP_OPEN,
            flags: 0,
            sid,
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 1024,
            payload: &target_payload,
        };
        let raw_fp = encode_fp_request(&env).unwrap();
        let ts_str = current_epoch_ms().to_string();
        let nonce = "abort0123456789testnonce1234";
        let sig = compute_fp_hmac(&secret, "POST", "/fp", "c1", &ts_str, nonce, &raw_fp);
        let mut open_wire = format!(
            "POST /fp HTTP/1.1\r\nHost: x\r\nX-FP-Version: fp/1\r\nX-FP-Auth: c1:{ts_str}:{nonce}:{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            hex::encode(sig),
            raw_fp.len()
        )
        .into_bytes();
        open_wire.extend_from_slice(&raw_fp);

        let mut cli = tokio::net::TcpStream::connect(addr).await.unwrap();
        cli.write_all(&open_wire).await.unwrap();
        let mut resp = Vec::new();
        timeout(Duration::from_secs(2), cli.read_to_end(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200 OK\r\n"));
        assert_eq!(srv.active_session_count(), 1);

        // Abort serve_listener directly WITHOUT cancelling parent `stop`.
        srv_task.abort();
        let _ = srv_task.await;
        assert!(
            !stop.is_cancelled(),
            "parent stop token must remain untouched"
        );
        assert_eq!(
            srv.active_session_count(),
            0,
            "aborting serve_listener must close all active sessions via Drop guard"
        );

        // Reaper task must also terminate so Arc<FpServer> strong count returns to 1.
        let deadline = TokioInstant::now() + Duration::from_secs(2);
        while Arc::strong_count(&srv) > 1 && TokioInstant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            Arc::strong_count(&srv),
            1,
            "reaper task must not leak Arc<FpServer> after serve_listener abort"
        );
        echo_task.abort();
    }
}
