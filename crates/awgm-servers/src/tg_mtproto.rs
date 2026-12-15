use std::collections::HashMap;
use std::fmt;
use std::io;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aes::Aes256;
use anyhow::{Context as _, Result, anyhow, bail};
use awgm_proto::{Outbound, ProxyStream, TargetAddr};
use ctr::cipher::{KeyIvInit, StreamCipher};
use hmac::{Hmac, Mac};
use lru::LruCache;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use zeroize::{Zeroize, Zeroizing};

use crate::guard::{ClientLease, ClientSpec, ConnKind, ServerClientGuard, normalize_client_id};
use crate::util::{
    IdleTracker, cancel_or_timeout, link_cancellation, wait_idle_expired, write_all_vectored,
};

type Aes256Ctr = ctr::Ctr128BE<Aes256>;
type HmacSha256 = Hmac<Sha256>;

pub const CONN_TYPE_SECURE: [u8; 4] = [0xdd, 0xdd, 0xdd, 0xdd];
pub const CONN_TYPE_INTERMEDIATE: [u8; 4] = [0xee, 0xee, 0xee, 0xee];
pub const CONN_TYPE_ABRIDGED: [u8; 4] = [0xef, 0xef, 0xef, 0xef];

const TLS_RECORD_HEADER_LEN: usize = 5;
const TLS_TYPE_CHANGE_CIPHER_SPEC: u8 = 0x14;
const TLS_TYPE_ALERT: u8 = 0x15;
const TLS_TYPE_HANDSHAKE: u8 = 0x16;
const TLS_TYPE_APPLICATION_DATA: u8 = 0x17;
const TLS_MAX_RECORD_PAYLOAD: usize = 16 * 1024;
const TLS_MIN_CLIENT_HELLO_PAYLOAD: usize = 39;
const MAX_CONSECUTIVE_NON_DATA_TLS_RECORDS: usize = 16;
const FAKE_TLS_TIMESTAMP_TOLERANCE_SECS: u64 = 300;
#[cfg(target_pointer_width = "32")]
const REPLAY_CACHE_CAPACITY: usize = 1024;
#[cfg(not(target_pointer_width = "32"))]
const REPLAY_CACHE_CAPACITY: usize = 4096;
#[cfg(target_pointer_width = "32")]
const MAX_CONCURRENT_CONNS: usize = 256;
#[cfg(not(target_pointer_width = "32"))]
const MAX_CONCURRENT_CONNS: usize = 1024;
#[cfg(target_pointer_width = "32")]
const MAX_PREAUTH_HANDSHAKES: usize = 32;
#[cfg(not(target_pointer_width = "32"))]
const MAX_PREAUTH_HANDSHAKES: usize = 128;
#[cfg(target_pointer_width = "32")]
const MAX_CONCURRENT_FALLBACKS: usize = 16;
#[cfg(not(target_pointer_width = "32"))]
const MAX_CONCURRENT_FALLBACKS: usize = 32;
#[cfg(target_pointer_width = "32")]
const RELAY_BUF_SIZE: usize = 8 * 1024;
#[cfg(not(target_pointer_width = "32"))]
const RELAY_BUF_SIZE: usize = 16 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DC_DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const RELAY_WRITE_TIMEOUT: Duration = Duration::from_secs(15);
const HALF_CLOSE_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const TCP_RELAY_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const FALLBACK_MAX_DURATION: Duration = Duration::from_secs(30);
const ACCEPT_ERR_BACKOFF: Duration = Duration::from_millis(50);

/// Default production Telegram core datacenter addresses (IPv4 preferred, IPv6 fallback;
/// matches `AYastrebov/mtg/v2/essentials/addresses.go` including CDN DC 203).
pub fn default_telegram_dc_addrs(dc: u16) -> &'static [&'static str] {
    match dc {
        1 => &["149.154.175.50:443", "[2001:b28:f23d:f001::a]:443"],
        2 => &[
            "149.154.167.51:443",
            "95.161.76.100:443",
            "[2001:67c:4e8:f002::a]:443",
        ],
        3 => &["149.154.175.100:443", "[2001:b28:f23d:f003::a]:443"],
        4 => &["149.154.167.91:443", "[2001:67c:4e8:f004::a]:443"],
        5 => &[
            "149.154.171.5:443",
            "91.108.56.130:443",
            "[2001:b28:f23f:f005::a]:443",
        ],
        203 => &["91.105.192.100:443", "[2a0a:f280:203:a:5000::100]:443"],
        _ => &[
            "149.154.167.51:443",
            "95.161.76.100:443",
            "[2001:67c:4e8:f002::a]:443",
        ],
    }
}

/// Authorized Telegram proxy user configuration.
#[derive(Clone, Eq)]
pub struct TelegramUserSpec {
    pub id: String,
    pub secret_key: [u8; 16],
    pub allow_mtproto: bool,
    pub allow_web: bool,
    pub max_ips: u32,
}

impl fmt::Debug for TelegramUserSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TelegramUserSpec")
            .field("id", &self.id)
            .field("secret_key", &"[REDACTED]")
            .field("allow_mtproto", &self.allow_mtproto)
            .field("allow_web", &self.allow_web)
            .field("max_ips", &self.max_ips)
            .finish()
    }
}

impl PartialEq for TelegramUserSpec {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
            && bool::from(self.secret_key.ct_eq(&other.secret_key))
            && self.allow_mtproto == other.allow_mtproto
            && self.allow_web == other.allow_web
            && self.max_ips == other.max_ips
    }
}

impl Drop for TelegramUserSpec {
    fn drop(&mut self) {
        self.secret_key.zeroize();
    }
}

impl TelegramUserSpec {
    /// Parse hex secret in raw 32-hex, `dd`+32-hex, or `ee`+32-hex+<domain-hex> format.
    pub fn parse_secret_key(raw_hex: &str) -> Result<[u8; 16]> {
        let s = raw_hex.trim();
        let bytes = Zeroizing::new(hex::decode(s).context("invalid hex secret")?);
        let key_slice = match bytes.len() {
            16 => &bytes[0..16],
            17 if bytes[0] == 0xdd => &bytes[1..17],
            n if n >= 17 && bytes[0] == 0xee => &bytes[1..17],
            _ => bail!("unsupported Telegram secret length: {} bytes", bytes.len()),
        };
        let mut key = [0u8; 16];
        key.copy_from_slice(key_slice);
        Ok(key)
    }
}

#[derive(Debug, Clone)]
pub struct TelegramProxyConfig {
    /// Cover TLS domain used for active-probing fallback (e.g., `"ya.ru"`).
    pub tls_domain: String,
    /// Optional DC address overrides (primarily for testing / custom routing).
    pub dc_overrides: HashMap<u16, Vec<String>>,
    /// Initial authorized user list.
    pub users: Vec<TelegramUserSpec>,
}

impl Default for TelegramProxyConfig {
    fn default() -> Self {
        Self {
            tls_domain: "ya.ru".to_string(),
            dc_overrides: HashMap::new(),
            users: Vec::new(),
        }
    }
}

/// Parsed 64-byte `obfuscated2` client handshake.
pub struct ParsedObfuscated2 {
    pub user_id: String,
    pub secret_key: Zeroizing<[u8; 16]>,
    pub conn_type: [u8; 4],
    pub dc_bytes: [u8; 2],
    pub dc: u16,
    pub recv_cipher: Aes256Ctr,
    pub send_cipher: Aes256Ctr,
}

/// Match a 64-byte `obfuscated2` frame against candidate `(user_id, secret_key)` pairs.
pub fn parse_obfuscated2_frame<'a, I>(frame: &[u8; 64], candidates: I) -> Option<ParsedObfuscated2>
where
    I: IntoIterator<Item = (&'a str, &'a [u8; 16])>,
{
    for (user_id, secret_key) in candidates {
        let mut h = Sha256::new();
        h.update(&frame[8..40]);
        h.update(secret_key);
        let mut recv_key = h.finalize();
        let recv_cipher_res = Aes256Ctr::new_from_slices(&recv_key, &frame[40..56]);
        recv_key.zeroize();
        let mut recv_cipher = recv_cipher_res.ok()?;

        let mut dec = Zeroizing::new(*frame);
        recv_cipher.apply_keystream(&mut *dec);

        let conn_type: [u8; 4] = [dec[56], dec[57], dec[58], dec[59]];
        let is_secure = bool::from(conn_type.ct_eq(&CONN_TYPE_SECURE));
        let is_interm = bool::from(conn_type.ct_eq(&CONN_TYPE_INTERMEDIATE));
        let is_abridg = bool::from(conn_type.ct_eq(&CONN_TYPE_ABRIDGED));
        if !is_secure && !is_interm && !is_abridg {
            continue;
        }

        let mut rev = Zeroizing::new([0u8; 48]);
        rev.copy_from_slice(&frame[8..56]);
        rev.reverse();

        let mut sh = Sha256::new();
        sh.update(&rev[0..32]);
        sh.update(secret_key);
        let mut send_key = sh.finalize();
        let send_cipher_res = Aes256Ctr::new_from_slices(&send_key, &rev[32..48]);
        send_key.zeroize();
        let send_cipher = send_cipher_res.ok()?;

        let dc_bytes = [dec[60], dec[61]];
        let dc_raw = i16::from_le_bytes(dc_bytes);
        let dc = match dc_raw.unsigned_abs() {
            0 => 2,
            d => d,
        };

        return Some(ParsedObfuscated2 {
            user_id: user_id.to_string(),
            secret_key: Zeroizing::new(*secret_key),
            conn_type,
            dc_bytes,
            dc,
            recv_cipher,
            send_cipher,
        });
    }
    None
}

/// Build an outbound 64-byte `obfuscated2` handshake for a Telegram DC connection.
/// Wire bytes `hs[0..56]` remain plaintext so the forbidden-prefix checks on `hs[0..8]` hold on the wire.
pub fn build_dc_obfuscated2_handshake(
    conn_type: [u8; 4],
    dc_bytes: [u8; 2],
) -> Result<([u8; 64], Aes256Ctr, Aes256Ctr)> {
    let mut hs = [0u8; 64];
    loop {
        getrandom::getrandom(&mut hs).map_err(|e| anyhow!("getrandom failed: {e}"))?;
        if hs[0] == 0xef {
            continue;
        }
        let first4 = u32::from_le_bytes([hs[0], hs[1], hs[2], hs[3]]);
        if matches!(
            first4,
            0x4441_4548
                | 0x5453_4f50
                | 0x2054_4547
                | 0x4954_504f
                | 0x0201_0316
                | 0xdddd_dddd
                | 0xeeee_eeee
        ) {
            continue;
        }
        if (hs[4] | hs[5] | hs[6] | hs[7]) == 0 {
            continue;
        }
        hs[56..60].copy_from_slice(&conn_type);
        hs[60..62].copy_from_slice(&dc_bytes);
        break;
    }

    // Preserve plaintext hs[0..56] (both prefix hs[0..8] and key/IV hs[8..56]);
    // only hs[56..64] is encrypted on the wire while advancing the keystream by 64 bytes.
    let mut orig_prefix = Zeroizing::new([0u8; 56]);
    orig_prefix.copy_from_slice(&hs[0..56]);

    let mut send_cipher = Aes256Ctr::new_from_slices(&orig_prefix[8..40], &orig_prefix[40..56])
        .map_err(|e| anyhow!("init DC send cipher: {e}"))?;

    let mut rev = Zeroizing::new([0u8; 48]);
    rev.copy_from_slice(&orig_prefix[8..56]);
    rev.reverse();
    let recv_cipher = Aes256Ctr::new_from_slices(&rev[0..32], &rev[32..48])
        .map_err(|e| anyhow!("init DC recv cipher: {e}"))?;

    send_cipher.apply_keystream(&mut hs);
    hs[0..56].copy_from_slice(&*orig_prefix);
    Ok((hs, send_cipher, recv_cipher))
}

#[derive(Clone)]
pub struct ParsedFakeTlsHello {
    pub user_id: String,
    pub secret_key: [u8; 16],
    pub client_random: [u8; 32],
    /// Un-malleable 28-byte HMAC digest prefix used as the anti-replay cache key.
    pub replay_key: [u8; 28],
    pub session_id: Vec<u8>,
}

impl fmt::Debug for ParsedFakeTlsHello {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedFakeTlsHello")
            .field("user_id", &self.user_id)
            .field("secret_key", &"[REDACTED]")
            .field("client_random", &self.client_random)
            .field("replay_key", &self.replay_key)
            .field("session_id", &self.session_id)
            .finish()
    }
}

impl Drop for ParsedFakeTlsHello {
    fn drop(&mut self) {
        self.secret_key.zeroize();
    }
}

/// Validate a raw TLS `ClientHello` record (including 5-byte TLS record header) against candidate users.
pub fn validate_fake_tls_client_hello(
    record: &[u8],
    users: &[TelegramUserSpec],
    now_unix: u64,
) -> Option<ParsedFakeTlsHello> {
    if record.len() < 44 {
        return None;
    }
    if record[0] != TLS_TYPE_HANDSHAKE || record[1] != 0x03 {
        return None;
    }
    let rec_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    if record.len() != TLS_RECORD_HEADER_LEN + rec_len {
        return None;
    }
    if record[5] != 0x01 {
        return None;
    }
    let hs_len = ((record[6] as usize) << 16) | ((record[7] as usize) << 8) | (record[8] as usize);
    if hs_len + 4 > rec_len {
        return None;
    }
    let mut client_random = [0u8; 32];
    client_random.copy_from_slice(&record[11..43]);

    let sid_len = record[43] as usize;
    if sid_len > 32 || 44 + sid_len > record.len() {
        return None;
    }
    let session_id = record[44..44 + sid_len].to_vec();

    for u in users {
        if !u.allow_mtproto {
            continue;
        }
        let Ok(mut mac) = HmacSha256::new_from_slice(&u.secret_key) else {
            continue;
        };
        mac.update(&record[..11]);
        mac.update(&[0u8; 32]);
        mac.update(&record[43..]);
        let digest = mac.finalize().into_bytes();

        if !bool::from(digest[0..28].ct_eq(&client_random[0..28])) {
            continue;
        }
        let ts_bytes = [
            digest[28] ^ client_random[28],
            digest[29] ^ client_random[29],
            digest[30] ^ client_random[30],
            digest[31] ^ client_random[31],
        ];
        let ts = u32::from_le_bytes(ts_bytes);
        if now_unix.abs_diff(u64::from(ts)) > FAKE_TLS_TIMESTAMP_TOLERANCE_SECS {
            continue;
        }
        let mut replay_key = [0u8; 28];
        replay_key.copy_from_slice(&client_random[0..28]);
        return Some(ParsedFakeTlsHello {
            user_id: u.id.clone(),
            secret_key: u.secret_key,
            client_random,
            replay_key,
            session_id,
        });
    }
    None
}

type Fe = [i64; 16];

fn car25519(o: &mut Fe) {
    for i in 0..16 {
        o[i] += 1 << 16;
        let c = o[i] >> 16;
        if i < 15 {
            o[i + 1] += c - 1;
        } else {
            o[0] += 38 * (c - 1);
        }
        o[i] -= c << 16;
    }
}

fn sel25519(p: &mut Fe, q: &mut Fe, b: i64) {
    let c = !(b - 1);
    for i in 0..16 {
        let t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

fn fe_add(a: &Fe, b: &Fe) -> Fe {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = a[i] + b[i];
    }
    o
}

fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = a[i] - b[i];
    }
    o
}

fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    let mut t = [0i64; 31];
    for i in 0..16 {
        for j in 0..16 {
            t[i + j] += a[i] * b[j];
        }
    }
    for i in 0..15 {
        t[i] += 38 * t[i + 16];
    }
    let mut o = [0i64; 16];
    o.copy_from_slice(&t[..16]);
    car25519(&mut o);
    car25519(&mut o);
    o
}

fn fe_sq(a: &Fe) -> Fe {
    fe_mul(a, a)
}

fn fe_inv(i: &Fe) -> Fe {
    let mut c = *i;
    for a in (0..=253).rev() {
        c = fe_sq(&c);
        if a != 2 && a != 4 {
            c = fe_mul(&c, i);
        }
    }
    c
}

fn pack25519(n: &Fe) -> [u8; 32] {
    let mut t = *n;
    car25519(&mut t);
    car25519(&mut t);
    car25519(&mut t);
    let mut m = [0i64; 16];
    for _ in 0..2 {
        m[0] = t[0] - 0xffed;
        for i in 1..15 {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        let b = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        sel25519(&mut t, &mut m, 1 - b);
    }
    let mut o = [0u8; 32];
    for i in 0..16 {
        o[2 * i] = (t[i] & 0xff) as u8;
        o[2 * i + 1] = ((t[i] >> 8) & 0xff) as u8;
    }
    o
}

/// RFC 7748 Curve25519 basepoint scalar multiplication (produces a genuine X25519 public key).
fn x25519_basepoint(mut z: [u8; 32]) -> [u8; 32] {
    z[0] &= 248;
    z[31] &= 127;
    z[31] |= 64;

    let mut x = [0i64; 16];
    x[0] = 9;
    let mut a = [0i64; 16];
    a[0] = 1;
    let mut b = x;
    let mut c = [0i64; 16];
    let mut d = [0i64; 16];
    d[0] = 1;
    let mut c121665 = [0i64; 16];
    c121665[0] = 0xdb41;
    c121665[1] = 1;

    for i in (0..=254).rev() {
        let r = i64::from((z[i >> 3] >> (i & 7)) & 1);
        sel25519(&mut a, &mut b, r);
        sel25519(&mut c, &mut d, r);
        let e = fe_add(&a, &c);
        let a_sub = fe_sub(&a, &c);
        let c_add = fe_add(&b, &d);
        let b_sub = fe_sub(&b, &d);
        let d_sq = fe_sq(&e);
        let f = fe_sq(&a_sub);
        let a_mul = fe_mul(&c_add, &a_sub);
        let c_mul = fe_mul(&b_sub, &e);
        let e_sum = fe_add(&a_mul, &c_mul);
        let a_diff = fe_sub(&a_mul, &c_mul);
        let b_sq = fe_sq(&a_diff);
        let c_diff = fe_sub(&d_sq, &f);
        let a_121665 = fe_mul(&c_diff, &c121665);
        let a_121665_plus = fe_add(&a_121665, &d_sq);
        c = fe_mul(&c_diff, &a_121665_plus);
        a = fe_mul(&d_sq, &f);
        d = fe_mul(&b_sq, &x);
        b = fe_sq(&e_sum);
        sel25519(&mut a, &mut b, r);
        sel25519(&mut c, &mut d, r);
    }
    let inv_c = fe_inv(&c);
    let res = fe_mul(&a, &inv_c);
    pack25519(&res)
}

/// Build TLS 1.3 Fake-TLS server response (`ServerHello` + `ChangeCipherSpec` + padded `ApplicationData`).
pub fn build_fake_tls_server_response(hello: &ParsedFakeTlsHello) -> Result<Vec<u8>> {
    if hello.session_id.len() > 32 {
        bail!(
            "Fake-TLS session_id length {} exceeds TLS 1.3 maximum (32)",
            hello.session_id.len()
        );
    }
    let mut scalar = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(&mut *scalar).map_err(|e| anyhow!("getrandom key_share: {e}"))?;
    let key_share_pub = x25519_basepoint(*scalar);

    let mut pad_len_byte = [0u8; 1];
    getrandom::getrandom(&mut pad_len_byte).map_err(|e| anyhow!("getrandom pad_len: {e}"))?;
    let fake_cert_len = 512 + (pad_len_byte[0] as usize) * 2;
    let mut fake_cert = vec![0u8; fake_cert_len];
    getrandom::getrandom(&mut fake_cert).map_err(|e| anyhow!("getrandom fake_cert: {e}"))?;

    let mut exts = Vec::with_capacity(46);
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
    exts.extend_from_slice(&[0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]);
    exts.extend_from_slice(&key_share_pub);

    let mut sh_body = Vec::with_capacity(64 + hello.session_id.len() + exts.len());
    sh_body.extend_from_slice(&[0x03, 0x03]);
    let random_offset_in_body = sh_body.len();
    sh_body.extend_from_slice(&[0u8; 32]);
    sh_body.push(hello.session_id.len() as u8);
    sh_body.extend_from_slice(&hello.session_id);
    sh_body.extend_from_slice(&[0x13, 0x01]);
    sh_body.push(0x00);
    sh_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    sh_body.extend_from_slice(&exts);

    let hs_len = sh_body.len();
    let rec_len = 4 + hs_len;

    let mut resp = Vec::with_capacity(5 + rec_len + 6 + 5 + fake_cert.len());
    resp.extend_from_slice(&[TLS_TYPE_HANDSHAKE, 0x03, 0x03]);
    resp.extend_from_slice(&(rec_len as u16).to_be_bytes());
    resp.push(0x02);
    resp.push(((hs_len >> 16) & 0xff) as u8);
    resp.push(((hs_len >> 8) & 0xff) as u8);
    resp.push((hs_len & 0xff) as u8);
    let random_offset_in_resp = resp.len() + random_offset_in_body;
    resp.extend_from_slice(&sh_body);

    resp.extend_from_slice(&[TLS_TYPE_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x01]);

    resp.extend_from_slice(&[TLS_TYPE_APPLICATION_DATA, 0x03, 0x03]);
    resp.extend_from_slice(&(fake_cert.len() as u16).to_be_bytes());
    resp.extend_from_slice(&fake_cert);

    let mut mac = HmacSha256::new_from_slice(&hello.secret_key)
        .map_err(|e| anyhow!("init fake-tls server hmac: {e}"))?;
    mac.update(&hello.client_random);
    mac.update(&resp);
    let server_random = mac.finalize().into_bytes();
    resp[random_offset_in_resp..random_offset_in_resp + 32].copy_from_slice(&server_random);

    Ok(resp)
}

enum InitialTlsRead {
    /// Complete TLS Handshake record (header + payload) ready for Fake-TLS validation.
    ClientHelloRecord(Vec<u8>),
    /// Non-TLS probe or malformed/truncated record prefix to forward immediately to cover host.
    Probe(Vec<u8>),
    /// Peer closed before sending any bytes.
    EmptyEof,
}

/// Incrementally read the initial TLS ClientHello record without eager 16 KiB allocation or
/// non-TLS probe hangs (eliminates active-probing timing oracles and 5-byte OOM amplification).
async fn read_initial_client_hello_or_probe<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> io::Result<InitialTlsRead> {
    let mut hdr = [0u8; TLS_RECORD_HEADER_LEN];
    let mut filled = 0usize;
    while filled < TLS_RECORD_HEADER_LEN {
        let n = stream.read(&mut hdr[filled..]).await?;
        if n == 0 {
            if filled == 0 {
                return Ok(InitialTlsRead::EmptyEof);
            }
            return Ok(InitialTlsRead::Probe(hdr[..filled].to_vec()));
        }
        filled += n;
        // Immediately classify non-TLS probes (e.g., `GET / HTTP/1.1`) without waiting for 5 bytes.
        if hdr[0] != TLS_TYPE_HANDSHAKE || (filled >= 2 && hdr[1] != 0x03) {
            return Ok(InitialTlsRead::Probe(hdr[..filled].to_vec()));
        }
    }

    let payload_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if !(TLS_MIN_CLIENT_HELLO_PAYLOAD..=TLS_MAX_RECORD_PAYLOAD).contains(&payload_len) {
        return Ok(InitialTlsRead::Probe(hdr.to_vec()));
    }

    // Incremental read: allocate at most 512 B initially so a 5-byte Slowloris client cannot force 16 KiB RAM.
    let target_len = TLS_RECORD_HEADER_LEN + payload_len;
    let mut out = Vec::with_capacity(TLS_RECORD_HEADER_LEN + payload_len.min(512));
    out.extend_from_slice(&hdr);
    let mut tmp = vec![0u8; 1024];
    while out.len() < target_len {
        let want = (target_len - out.len()).min(tmp.len());
        let n = stream.read(&mut tmp[..want]).await?;
        if n == 0 {
            return Ok(InitialTlsRead::Probe(out));
        }
        out.extend_from_slice(&tmp[..n]);
    }
    Ok(InitialTlsRead::ClientHelloRecord(out))
}

/// Dedicated read half for a Fake-TLS connection (owned exclusively by the c2d task, never cancelled mid-record by d2c).
struct FakeTlsReader<R> {
    inner: R,
    record_rem: usize,
    consecutive_non_data: usize,
}

impl<R: AsyncRead + Unpin> FakeTlsReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            record_rem: 0,
            consecutive_non_data: 0,
        }
    }

    async fn read_app_data(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.record_rem > 0 {
                if dst.is_empty() {
                    return Ok(0);
                }
                let want = self.record_rem.min(dst.len());
                let n = self.inner.read(&mut dst[..want]).await?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated Fake-TLS application record",
                    ));
                }
                self.record_rem -= n;
                return Ok(n);
            }

            // Read first header byte separately to distinguish clean record-boundary EOF from truncated headers.
            let mut hdr = [0u8; TLS_RECORD_HEADER_LEN];
            match self.inner.read(&mut hdr[..1]).await? {
                0 => return Ok(0),
                _ => {
                    self.inner.read_exact(&mut hdr[1..]).await?;
                }
            }

            let rec_type = hdr[0];
            let rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            if rec_len > TLS_MAX_RECORD_PAYLOAD {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "oversized Fake-TLS record",
                ));
            }
            match rec_type {
                TLS_TYPE_CHANGE_CIPHER_SPEC => {
                    self.consecutive_non_data += 1;
                    if self.consecutive_non_data > MAX_CONSECUTIVE_NON_DATA_TLS_RECORDS {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "excessive non-data TLS records",
                        ));
                    }
                    let mut rem = rec_len;
                    let mut discard = [0u8; 256];
                    while rem > 0 {
                        let step = rem.min(discard.len());
                        self.inner.read_exact(&mut discard[..step]).await?;
                        rem -= step;
                    }
                    continue;
                }
                TLS_TYPE_APPLICATION_DATA => {
                    if rec_len == 0 {
                        self.consecutive_non_data += 1;
                        if self.consecutive_non_data > MAX_CONSECUTIVE_NON_DATA_TLS_RECORDS {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "excessive empty TLS records",
                            ));
                        }
                        continue;
                    }
                    self.consecutive_non_data = 0;
                    self.record_rem = rec_len;
                    if dst.is_empty() {
                        return Ok(0);
                    }
                    continue;
                }
                TLS_TYPE_ALERT => return Ok(0),
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected TLS record type: 0x{rec_type:02x}"),
                    ));
                }
            }
        }
    }

    async fn read_exact_app_data(&mut self, mut dst: &mut [u8]) -> io::Result<()> {
        while !dst.is_empty() {
            let n = self.read_app_data(dst).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF inside Fake-TLS stream",
                ));
            }
            dst = &mut dst[n..];
        }
        Ok(())
    }
}

/// Dedicated write half for a Fake-TLS connection (owned exclusively by the d2c task).
struct FakeTlsWriter<W> {
    inner: W,
}

impl<W: AsyncWrite + Unpin> FakeTlsWriter<W> {
    fn new(inner: W) -> Self {
        Self { inner }
    }

    async fn write_app_data(&mut self, data: &[u8]) -> io::Result<()> {
        for chunk in data.chunks(TLS_MAX_RECORD_PAYLOAD) {
            let mut hdr = [TLS_TYPE_APPLICATION_DATA, 0x03, 0x03, 0, 0];
            let len_be = (chunk.len() as u16).to_be_bytes();
            hdr[3] = len_be[0];
            hdr[4] = len_be[1];
            write_all_vectored(&mut self.inner, &[&hdr, chunk]).await?;
        }
        self.inner.flush().await
    }

    async fn shutdown(&mut self) -> io::Result<()> {
        self.inner.shutdown().await
    }
}

/// Native Rust Telegram MTProto (Fake-TLS + Raw/Web Obfuscated2) server bound to `Outbound` + `ServerClientGuard`.
pub struct TelegramProxyServer {
    outbound: Arc<dyn Outbound>,
    guard: Arc<ServerClientGuard>,
    reload_mu: Mutex<()>,
    config: RwLock<TelegramProxyConfig>,
    /// Bounded LRU of un-malleable 28-byte Fake-TLS HMAC prefixes (prevents timestamp-XOR replay).
    replay_cache: Mutex<LruCache<[u8; 28], ()>>,
    conn_sem: Arc<Semaphore>,
    preauth_sem: Arc<Semaphore>,
    fallback_sem: Arc<Semaphore>,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
}

impl TelegramProxyServer {
    pub fn new(
        outbound: Arc<dyn Outbound>,
        guard: Arc<ServerClientGuard>,
        config: TelegramProxyConfig,
    ) -> Arc<Self> {
        Self::with_clock(
            outbound,
            guard,
            config,
            Arc::new(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0)
            }),
        )
    }

    /// Build the `ServerClientGuard` client specs implied by `users` (skipping users with both
    /// `allow_mtproto == false` and `allow_web == false`).
    pub fn active_guard_specs(users: &[TelegramUserSpec]) -> Vec<ClientSpec> {
        active_guard_specs(users)
    }

    /// Construct a `TelegramProxyServer` when the caller manages a shared `ServerClientGuard`
    /// centrally (e.g. combining `telegram` users with external-TCP `tg_web` profiles).
    pub fn new_without_guard_sync(
        outbound: Arc<dyn Outbound>,
        guard: Arc<ServerClientGuard>,
        config: TelegramProxyConfig,
    ) -> Arc<Self> {
        Self::with_clock_inner(
            outbound,
            guard,
            config,
            Arc::new(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0)
            }),
            false,
        )
    }

    pub fn with_clock(
        outbound: Arc<dyn Outbound>,
        guard: Arc<ServerClientGuard>,
        config: TelegramProxyConfig,
        clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    ) -> Arc<Self> {
        Self::with_clock_inner(outbound, guard, config, clock, true)
    }

    fn with_clock_inner(
        outbound: Arc<dyn Outbound>,
        guard: Arc<ServerClientGuard>,
        config: TelegramProxyConfig,
        clock: Arc<dyn Fn() -> u64 + Send + Sync>,
        sync_guard: bool,
    ) -> Arc<Self> {
        if sync_guard {
            let specs = active_guard_specs(&config.users);
            guard.sync_clients(&specs);
        }

        Arc::new(Self {
            outbound,
            guard,
            reload_mu: Mutex::new(()),
            config: RwLock::new(config),
            replay_cache: Mutex::new(LruCache::new(
                NonZeroUsize::new(REPLAY_CACHE_CAPACITY).expect("non-zero replay cap"),
            )),
            conn_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS)),
            preauth_sem: Arc::new(Semaphore::new(MAX_PREAUTH_HANDSHAKES)),
            fallback_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_FALLBACKS)),
            clock,
        })
    }

    /// Verify against live `self.config` that `user_id` still has `secret_key` and transport `kind` enabled.
    fn is_user_authorized(&self, user_id: &str, secret_key: &[u8; 16], kind: ConnKind) -> bool {
        let cid = normalize_client_id(user_id);
        let r = self.config.read().unwrap_or_else(|e| e.into_inner());
        r.users.iter().any(|u| {
            normalize_client_id(&u.id) == cid
                && bool::from(u.secret_key.ct_eq(secret_key))
                && match kind {
                    ConnKind::Direct => u.allow_mtproto,
                    ConnKind::Web => u.allow_web,
                }
        })
    }

    /// Hot-reload authorized users, TLS domain, and guard IP limits:
    /// - Serialized by `reload_mu` so concurrent reloads never interleave `config` and `guard`.
    /// - Syncs guard BEFORE publishing new config so newly added users never see spurious `UnknownClient`.
    /// - Computes old->new diffs atomically under `config.write()` and kicks AFTER publish so handlers
    ///   re-checking `is_user_authorized` after `guard.acquire` cannot slip through with revoked creds.
    pub fn reload_config(&self, config: TelegramProxyConfig) {
        self.reload_config_inner(config, true);
    }

    /// Hot-reload authorized users and TLS domain without calling `self.guard.sync_clients`
    /// (used when `self.guard` is synchronized centrally across `telegram` and `tg_web`).
    /// Still immediately kicks rotated-secret, revoked-capability, and removed-user sessions.
    pub fn reload_config_without_guard_sync(&self, config: TelegramProxyConfig) {
        self.reload_config_inner(config, false);
    }

    fn reload_config_inner(&self, config: TelegramProxyConfig, sync_guard: bool) {
        let _reload_guard = self.reload_mu.lock().unwrap_or_else(|e| e.into_inner());
        if sync_guard {
            let specs = active_guard_specs(&config.users);
            // 1. Register new clients and drop removed/all-revoked clients first.
            self.guard.sync_clients(&specs);
        }

        // 2. Atomically swap config and compute rotated-secret / revoked-capability / removed kicks under write lock.
        let (rotated_ids, revoked_mt_ids, revoked_web_ids) = {
            let mut w = self.config.write().unwrap_or_else(|e| e.into_inner());
            let old_by_id: HashMap<String, (bool, bool, Zeroizing<[u8; 16]>)> = w
                .users
                .iter()
                .map(|u| {
                    (
                        normalize_client_id(&u.id),
                        (u.allow_mtproto, u.allow_web, Zeroizing::new(u.secret_key)),
                    )
                })
                .collect();
            let mut seen_new = std::collections::HashSet::with_capacity(config.users.len());
            let mut rotated = Vec::new();
            let mut revoked_mt = Vec::new();
            let mut revoked_web = Vec::new();
            for new_u in &config.users {
                let cid = normalize_client_id(&new_u.id);
                seen_new.insert(cid.clone());
                if let Some((old_mt, old_web, old_key)) = old_by_id.get(&cid) {
                    if !bool::from(old_key.ct_eq(&new_u.secret_key)) {
                        rotated.push(cid);
                    } else {
                        if *old_mt && !new_u.allow_mtproto {
                            revoked_mt.push(cid.clone());
                        }
                        if *old_web && !new_u.allow_web {
                            revoked_web.push(cid);
                        }
                    }
                }
            }
            if !sync_guard {
                // Users removed from `telegram.users` may still exist in a shared guard via external
                // `tg_web` profiles, so explicitly kick their revoked MTProto / Raw-Web sessions.
                for (old_cid, (old_mt, old_web, _)) in old_by_id {
                    if !seen_new.contains(&old_cid) {
                        if old_mt {
                            revoked_mt.push(old_cid.clone());
                        }
                        if old_web {
                            revoked_web.push(old_cid);
                        }
                    }
                }
            }
            *w = config;
            (rotated, revoked_mt, revoked_web)
        };

        // 3. Kick sessions AFTER new config is visible (linearizes with handler's post-acquire re-check).
        for cid in rotated_ids {
            self.guard.kick_client(&cid, false);
        }
        for cid in revoked_mt_ids {
            self.guard.kick_client_kind(&cid, ConnKind::Direct);
        }
        for cid in revoked_web_ids {
            self.guard.kick_client_kind(&cid, ConnKind::Web);
        }
    }

    pub fn guard(&self) -> &Arc<ServerClientGuard> {
        &self.guard
    }

    /// Serve Direct MTProto Fake-TLS connections on `listener` until `shutdown` is cancelled.
    pub async fn serve_direct_listener(
        self: &Arc<Self>,
        listener: TcpListener,
        shutdown: CancellationToken,
    ) -> Result<()> {
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => return Ok(()),
                res = listener.accept() => {
                    match res {
                        Ok((stream, peer)) => {
                            let Ok(permit) = self.conn_sem.clone().try_acquire_owned() else {
                                drop(stream);
                                continue;
                            };
                            let _ = stream.set_nodelay(true);
                            let srv = Arc::clone(self);
                            let peer_ip = peer.ip().to_string();
                            let conn_shutdown = shutdown.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                let _ = srv.handle_direct_fake_tls(stream, &peer_ip, conn_shutdown).await;
                            });
                        }
                        Err(_) => {
                            tokio::select! {
                                _ = shutdown.cancelled() => return Ok(()),
                                _ = tokio::time::sleep(ACCEPT_ERR_BACKOFF) => {}
                            }
                        }
                    }
                }
            }
        }
    }

    /// Serve Raw/Web Obfuscated2 connections (e.g., from tproxy / CDN bridge) until `shutdown`.
    pub async fn serve_raw_web_listener(
        self: &Arc<Self>,
        listener: TcpListener,
        shutdown: CancellationToken,
    ) -> Result<()> {
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => return Ok(()),
                res = listener.accept() => {
                    match res {
                        Ok((stream, peer)) => {
                            let Ok(permit) = self.conn_sem.clone().try_acquire_owned() else {
                                drop(stream);
                                continue;
                            };
                            let _ = stream.set_nodelay(true);
                            let srv = Arc::clone(self);
                            let peer_ip = peer.ip().to_string();
                            let conn_shutdown = shutdown.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                let _ = srv.handle_raw_web_stream(stream, &peer_ip, conn_shutdown).await;
                            });
                        }
                        Err(_) => {
                            tokio::select! {
                                _ = shutdown.cancelled() => return Ok(()),
                                _ = tokio::time::sleep(ACCEPT_ERR_BACKOFF) => {}
                            }
                        }
                    }
                }
            }
        }
    }

    fn check_and_record_replay(&self, replay_key: [u8; 28]) -> bool {
        let mut cache = self.replay_cache.lock().unwrap_or_else(|e| e.into_inner());
        if cache.get(&replay_key).is_some() {
            return false;
        }
        cache.put(replay_key, ());
        true
    }

    async fn dial_dc(
        &self,
        dc: u16,
        conn_type: [u8; 4],
        dc_bytes: [u8; 2],
    ) -> Result<(ProxyStream, Aes256Ctr, Aes256Ctr)> {
        let addrs: Vec<String> = {
            let cfg = self.config.read().unwrap_or_else(|e| e.into_inner());
            if let Some(list) = cfg.dc_overrides.get(&dc)
                && !list.is_empty()
            {
                list.clone()
            } else {
                default_telegram_dc_addrs(dc)
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect()
            }
        };

        let mut last_err = None;
        let mut dc_stream: Option<ProxyStream> = None;
        for addr_str in &addrs {
            let target = TargetAddr::parse_host_port(addr_str)?;
            match timeout(DC_DIAL_TIMEOUT, self.outbound.dial_tcp(&target)).await {
                Ok(Ok(s)) => {
                    dc_stream = Some(s);
                    break;
                }
                Ok(Err(e)) => last_err = Some(e),
                Err(_) => last_err = Some(anyhow!("timeout dialing DC {dc} ({addr_str})")),
            }
        }
        let mut stream =
            dc_stream.ok_or_else(|| last_err.unwrap_or_else(|| anyhow!("no DC addrs")))?;

        let (hs, send_cipher, recv_cipher) = build_dc_obfuscated2_handshake(conn_type, dc_bytes)?;
        timeout(HANDSHAKE_TIMEOUT, stream.write_all(&hs))
            .await
            .map_err(|_| anyhow!("timeout writing DC handshake"))??;
        timeout(HANDSHAKE_TIMEOUT, stream.flush())
            .await
            .map_err(|_| anyhow!("timeout flushing DC handshake"))??;

        Ok((stream, send_cipher, recv_cipher))
    }

    async fn proxy_fallback_cover(
        &self,
        mut client: TcpStream,
        initial_bytes: Vec<u8>,
        shutdown: CancellationToken,
    ) -> Result<()> {
        let Ok(_permit) = self.fallback_sem.clone().try_acquire_owned() else {
            return Ok(());
        };
        let cover_host = {
            let cfg = self.config.read().unwrap_or_else(|e| e.into_inner());
            cfg.tls_domain.clone()
        };
        if cover_host.is_empty() {
            return Ok(());
        }
        let target = TargetAddr::from_host_port(&cover_host, 443);
        drop(cover_host);
        let mut upstream = tokio::select! {
            _ = shutdown.cancelled() => return Ok(()),
            res = timeout(DC_DIAL_TIMEOUT, self.outbound.dial_tcp(&target)) => res.map_err(|_| anyhow!("timeout dialing cover domain"))??,
        };
        drop(target);
        tokio::select! {
            _ = shutdown.cancelled() => return Ok(()),
            res = timeout(HANDSHAKE_TIMEOUT, async {
                upstream.write_all(&initial_bytes).await?;
                upstream.flush().await
            }) => res.map_err(|_| anyhow!("timeout writing cover domain"))??,
        }
        drop(initial_bytes);
        tokio::select! {
            _ = shutdown.cancelled() => {}
            _ = timeout(FALLBACK_MAX_DURATION, tokio::io::copy_bidirectional(&mut client, &mut upstream)) => {}
        }
        Ok(())
    }

    /// Handle one incoming Direct MTProto Fake-TLS connection.
    pub async fn handle_direct_fake_tls(
        &self,
        mut client: TcpStream,
        peer_ip: &str,
        shutdown: CancellationToken,
    ) -> Result<()> {
        let Ok(preauth_permit) = self.preauth_sem.clone().try_acquire_owned() else {
            return Ok(());
        };

        let raw_record = match tokio::select! {
            _ = shutdown.cancelled() => return Ok(()),
            res = timeout(HANDSHAKE_TIMEOUT, read_initial_client_hello_or_probe(&mut client)) => res,
        } {
            Ok(Ok(InitialTlsRead::ClientHelloRecord(r))) => r,
            Ok(Ok(InitialTlsRead::Probe(bytes))) => {
                drop(preauth_permit);
                return self.proxy_fallback_cover(client, bytes, shutdown).await;
            }
            Ok(Ok(InitialTlsRead::EmptyEof)) | Ok(Err(_)) | Err(_) => return Ok(()),
        };

        // Scope `users_snapshot` so it is dropped immediately before any fallback or relay await.
        let hello = {
            let now_unix = (self.clock)();
            let users_snapshot = {
                let cfg = self.config.read().unwrap_or_else(|e| e.into_inner());
                cfg.users.clone()
            };
            validate_fake_tls_client_hello(&raw_record, &users_snapshot, now_unix)
        };

        let Some(hello) = hello else {
            drop(preauth_permit);
            return self
                .proxy_fallback_cover(client, raw_record, shutdown)
                .await;
        };

        if !self.check_and_record_replay(hello.replay_key) {
            drop(hello);
            drop(preauth_permit);
            return self
                .proxy_fallback_cover(client, raw_record, shutdown)
                .await;
        }
        drop(raw_record);

        {
            let server_resp = build_fake_tls_server_response(&hello)?;
            tokio::select! {
                _ = shutdown.cancelled() => return Ok(()),
                res = timeout(HANDSHAKE_TIMEOUT, async {
                    client.write_all(&server_resp).await?;
                    client.flush().await
                }) => res.map_err(|_| anyhow!("timeout writing Fake-TLS server response"))??,
            }
        }

        let (c_rd, c_wr) = client.into_split();
        let mut tls_rd = FakeTlsReader::new(c_rd);
        let tls_wr = FakeTlsWriter::new(c_wr);

        let mut obf_frame = [0u8; 64];
        tokio::select! {
            _ = shutdown.cancelled() => return Ok(()),
            res = timeout(HANDSHAKE_TIMEOUT, tls_rd.read_exact_app_data(&mut obf_frame)) => {
                res.map_err(|_| anyhow!("timeout reading obfuscated2 frame inside Fake-TLS"))??;
            }
        }

        // Authenticate obfuscated2 BEFORE acquiring a ServerClientGuard slot so unauthenticated
        // probes cannot evict a legitimate user via Last-IP-Wins.
        let ParsedObfuscated2 {
            dc,
            conn_type,
            dc_bytes,
            recv_cipher,
            send_cipher,
            ..
        } = parse_obfuscated2_frame(
            &obf_frame,
            std::iter::once((hello.user_id.as_str(), &hello.secret_key)),
        )
        .ok_or_else(|| anyhow!("invalid obfuscated2 frame after Fake-TLS"))?;

        // Re-check live config BEFORE guard.acquire so a rotated/revoked secret during the handshake
        // cannot trigger Last-IP-Wins eviction against active sessions.
        if !self.is_user_authorized(&hello.user_id, &hello.secret_key, ConnKind::Direct) {
            return Ok(());
        }

        let Ok(lease) = self
            .guard
            .acquire(&hello.user_id, peer_ip, ConnKind::Direct)
        else {
            return Ok(());
        };

        // Re-check live config AFTER guard.acquire to linearize with `reload_config`'s publish->kick sequence.
        if !self.is_user_authorized(&hello.user_id, &hello.secret_key, ConnKind::Direct) {
            return Ok(());
        }
        drop(hello);
        drop(preauth_permit);

        let (stop, _stop_guard) = link_cancellation(lease.cancel_token(), shutdown);

        let (dc_stream, dc_send, dc_recv) = tokio::select! {
            biased;
            _ = stop.cancelled() => return Ok(()),
            res = self.dial_dc(dc, conn_type, dc_bytes) => res?,
        };

        if stop.is_cancelled() {
            return Ok(());
        }

        relay_fake_tls_obfuscated2(
            tls_rd,
            tls_wr,
            dc_stream,
            recv_cipher,
            send_cipher,
            dc_send,
            dc_recv,
            &lease,
            stop,
            HALF_CLOSE_IDLE_TIMEOUT,
            TCP_RELAY_IDLE_TIMEOUT,
        )
        .await
    }

    /// Handle one incoming Raw/Web Obfuscated2 stream (`allow_web` users only).
    pub async fn handle_raw_web_stream<S>(
        &self,
        mut client: S,
        peer_ip: &str,
        shutdown: CancellationToken,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        let Ok(preauth_permit) = self.preauth_sem.clone().try_acquire_owned() else {
            return Ok(());
        };

        let mut obf_frame = [0u8; 64];
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => return Ok(()),
            res = timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut obf_frame)) => {
                res.map_err(|_| anyhow!("timeout reading raw obfuscated2 frame"))??;
            }
        }

        // Scope `users_snapshot` so it is dropped immediately before dialing/relaying.
        let ParsedObfuscated2 {
            user_id,
            secret_key,
            dc,
            conn_type,
            dc_bytes,
            recv_cipher,
            send_cipher,
        } = {
            let users_snapshot = {
                let cfg = self.config.read().unwrap_or_else(|e| e.into_inner());
                cfg.users.clone()
            };
            parse_obfuscated2_frame(
                &obf_frame,
                users_snapshot
                    .iter()
                    .filter(|u| u.allow_web)
                    .map(|u| (u.id.as_str(), &u.secret_key)),
            )
        }
        .ok_or_else(|| anyhow!("unmatched raw/web obfuscated2 frame"))?;

        if !self.is_user_authorized(&user_id, &secret_key, ConnKind::Web) {
            return Ok(());
        }

        let Ok(lease) = self.guard.acquire(&user_id, peer_ip, ConnKind::Web) else {
            return Ok(());
        };

        if !self.is_user_authorized(&user_id, &secret_key, ConnKind::Web) {
            return Ok(());
        }
        drop(secret_key);
        drop(user_id);
        drop(preauth_permit);

        let (stop, _stop_guard) = link_cancellation(lease.cancel_token(), shutdown);

        let (dc_stream, dc_send, dc_recv) = tokio::select! {
            biased;
            _ = stop.cancelled() => return Ok(()),
            res = self.dial_dc(dc, conn_type, dc_bytes) => res?,
        };

        if stop.is_cancelled() {
            return Ok(());
        }

        relay_raw_obfuscated2(
            client,
            dc_stream,
            recv_cipher,
            send_cipher,
            dc_send,
            dc_recv,
            |up, down| lease.record_activity(up, down),
            stop,
            HALF_CLOSE_IDLE_TIMEOUT,
            TCP_RELAY_IDLE_TIMEOUT,
        )
        .await
    }

    /// Handle an in-process Raw/Web `obfuscated2` stream when the caller (e.g. `TgWebProxyServer`)
    /// already holds the session's `ServerClientGuard` `ClientLease` (preventing double IP-slot
    /// accounting and `max_ips = 1` self-eviction on IP roam).
    /// Still verifies the MTProto `obfuscated2` secret, `allow_web`, and optional `expected_user_id`.
    pub async fn handle_raw_web_stream_with_external_lease<S, F>(
        &self,
        mut client: S,
        expected_user_id: Option<&str>,
        session_cancel: CancellationToken,
        on_traffic: F,
        shutdown: CancellationToken,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
        F: Fn(u64, u64) + Sync,
    {
        let Ok(preauth_permit) = self.preauth_sem.clone().try_acquire_owned() else {
            return Ok(());
        };

        let (stop, _stop_guard) = link_cancellation(session_cancel, shutdown);

        let mut obf_frame = [0u8; 64];
        tokio::select! {
            biased;
            _ = stop.cancelled() => return Ok(()),
            res = timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut obf_frame)) => {
                res.map_err(|_| anyhow!("timeout reading raw obfuscated2 frame"))??;
            }
        }

        let expected_norm = expected_user_id.map(normalize_client_id);
        let ParsedObfuscated2 {
            user_id,
            secret_key,
            dc,
            conn_type,
            dc_bytes,
            recv_cipher,
            send_cipher,
        } = {
            let users_snapshot = {
                let cfg = self.config.read().unwrap_or_else(|e| e.into_inner());
                cfg.users.clone()
            };
            parse_obfuscated2_frame(
                &obf_frame,
                users_snapshot
                    .iter()
                    .filter(|u| {
                        u.allow_web
                            && expected_norm
                                .as_deref()
                                .is_none_or(|exp| normalize_client_id(&u.id) == exp)
                    })
                    .map(|u| (u.id.as_str(), &u.secret_key)),
            )
        }
        .ok_or_else(|| anyhow!("unmatched raw/web obfuscated2 frame"))?;

        if !self.is_user_authorized(&user_id, &secret_key, ConnKind::Web) {
            return Ok(());
        }
        drop(preauth_permit);

        let (dc_stream, dc_send, dc_recv) = tokio::select! {
            biased;
            _ = stop.cancelled() => return Ok(()),
            res = self.dial_dc(dc, conn_type, dc_bytes) => res?,
        };

        if stop.is_cancelled() || !self.is_user_authorized(&user_id, &secret_key, ConnKind::Web) {
            return Ok(());
        }
        drop(secret_key);
        drop(user_id);

        relay_raw_obfuscated2(
            client,
            dc_stream,
            recv_cipher,
            send_cipher,
            dc_send,
            dc_recv,
            on_traffic,
            stop,
            HALF_CLOSE_IDLE_TIMEOUT,
            TCP_RELAY_IDLE_TIMEOUT,
        )
        .await
    }
}

fn merge_max_ips(a: u32, b: u32) -> u32 {
    match (a, b) {
        (0, x) | (x, 0) => x,
        (x, y) => x.min(y),
    }
}

fn active_guard_specs(users: &[TelegramUserSpec]) -> Vec<ClientSpec> {
    let mut by_id: HashMap<String, u32> = HashMap::with_capacity(users.len());
    for u in users {
        if !u.allow_mtproto && !u.allow_web {
            continue;
        }
        let id = normalize_client_id(&u.id);
        if id.is_empty() {
            continue;
        }
        by_id
            .entry(id)
            .and_modify(|cur| *cur = merge_max_ips(*cur, u.max_ips))
            .or_insert(u.max_ips);
    }
    by_id
        .into_iter()
        .map(|(id, max_ips)| ClientSpec { id, max_ips })
        .collect()
}

/// Cancel-safe two-direction relay for Fake-TLS: c2d and d2c run as independent futures
/// joined with `tokio::join!`, so `FakeTlsReader::read_app_data` is never cancelled mid-record by DC traffic.
/// Enforces both `half_close_idle` (after client EOF) and bidirectional `idle_timeout` (zombie WAN drops).
#[allow(clippy::too_many_arguments)]
async fn relay_fake_tls_obfuscated2<R, W>(
    mut tls_rd: FakeTlsReader<R>,
    mut tls_wr: FakeTlsWriter<W>,
    dc: ProxyStream,
    mut client_recv: Aes256Ctr,
    mut client_send: Aes256Ctr,
    mut dc_send: Aes256Ctr,
    mut dc_recv: Aes256Ctr,
    lease: &ClientLease,
    stop: CancellationToken,
    half_close_idle: Duration,
    idle_timeout: Duration,
) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let (mut dc_rd, mut dc_wr) = tokio::io::split(dc);
    let client_eof = CancellationToken::new();
    let idle = IdleTracker::new();
    let stop_c2d = stop.clone();
    let stop_d2c = stop.clone();
    let stop_idle = stop.clone();

    let idle_watcher = async {
        wait_idle_expired(&idle, idle_timeout, &stop_idle).await;
        if !stop_idle.is_cancelled() {
            stop_idle.cancel();
        }
    };

    let c2d = async {
        let mut buf = vec![0u8; RELAY_BUF_SIZE];
        loop {
            let n = tokio::select! {
                biased;
                _ = stop_c2d.cancelled() => break,
                res = tls_rd.read_app_data(&mut buf) => match res {
                    Ok(0) => {
                        client_eof.cancel();
                        let _ = cancel_or_timeout(RELAY_WRITE_TIMEOUT, &stop_c2d, dc_wr.shutdown()).await;
                        break;
                    }
                    Ok(n) => n,
                    Err(_) => {
                        stop_c2d.cancel();
                        break;
                    }
                }
            };
            client_recv.apply_keystream(&mut buf[..n]);
            dc_send.apply_keystream(&mut buf[..n]);
            let write_res = cancel_or_timeout(RELAY_WRITE_TIMEOUT, &stop_c2d, async {
                dc_wr.write_all(&buf[..n]).await?;
                dc_wr.flush().await
            })
            .await;
            if !matches!(write_res, Some(Ok(()))) {
                stop_c2d.cancel();
                break;
            }
            idle.touch();
            lease.record_activity(n as u64, 0);
        }
    };

    let d2c = async {
        let mut buf = vec![0u8; RELAY_BUF_SIZE];
        loop {
            let n = if client_eof.is_cancelled() {
                tokio::select! {
                    biased;
                    _ = stop_d2c.cancelled() => break,
                    res = timeout(half_close_idle, dc_rd.read(&mut buf)) => match res {
                        Ok(Ok(0)) | Err(_) => {
                            let _ = cancel_or_timeout(RELAY_WRITE_TIMEOUT, &stop_d2c, tls_wr.shutdown()).await;
                            stop_d2c.cancel();
                            break;
                        }
                        Ok(Ok(n)) => n,
                        Ok(Err(_)) => {
                            stop_d2c.cancel();
                            break;
                        }
                    }
                }
            } else {
                tokio::select! {
                    biased;
                    _ = stop_d2c.cancelled() => break,
                    _ = client_eof.cancelled() => continue,
                    res = dc_rd.read(&mut buf) => match res {
                        Ok(0) => {
                            let _ = cancel_or_timeout(RELAY_WRITE_TIMEOUT, &stop_d2c, tls_wr.shutdown()).await;
                            stop_d2c.cancel();
                            break;
                        }
                        Ok(n) => n,
                        Err(_) => {
                            stop_d2c.cancel();
                            break;
                        }
                    }
                }
            };
            dc_recv.apply_keystream(&mut buf[..n]);
            client_send.apply_keystream(&mut buf[..n]);
            let write_res = cancel_or_timeout(
                RELAY_WRITE_TIMEOUT,
                &stop_d2c,
                tls_wr.write_app_data(&buf[..n]),
            )
            .await;
            if !matches!(write_res, Some(Ok(()))) {
                stop_d2c.cancel();
                break;
            }
            idle.touch();
            lease.record_activity(0, n as u64);
        }
    };

    tokio::join!(c2d, d2c, idle_watcher);
    stop.cancel();
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn relay_raw_obfuscated2<S, F>(
    client: S,
    dc: ProxyStream,
    mut client_recv: Aes256Ctr,
    mut client_send: Aes256Ctr,
    mut dc_send: Aes256Ctr,
    mut dc_recv: Aes256Ctr,
    on_traffic: F,
    stop: CancellationToken,
    half_close_idle: Duration,
    idle_timeout: Duration,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    F: Fn(u64, u64) + Sync,
{
    let (mut c_rd, mut c_wr) = tokio::io::split(client);
    let (mut dc_rd, mut dc_wr) = tokio::io::split(dc);
    let client_eof = CancellationToken::new();
    let idle = IdleTracker::new();
    let stop_c2d = stop.clone();
    let stop_d2c = stop.clone();
    let stop_idle = stop.clone();

    let idle_watcher = async {
        wait_idle_expired(&idle, idle_timeout, &stop_idle).await;
        if !stop_idle.is_cancelled() {
            stop_idle.cancel();
        }
    };

    let c2d = async {
        let mut buf = vec![0u8; RELAY_BUF_SIZE];
        loop {
            let n = tokio::select! {
                biased;
                _ = stop_c2d.cancelled() => break,
                res = c_rd.read(&mut buf) => match res {
                    Ok(0) => {
                        client_eof.cancel();
                        let _ = cancel_or_timeout(RELAY_WRITE_TIMEOUT, &stop_c2d, dc_wr.shutdown()).await;
                        break;
                    }
                    Ok(n) => n,
                    Err(_) => {
                        stop_c2d.cancel();
                        break;
                    }
                }
            };
            client_recv.apply_keystream(&mut buf[..n]);
            dc_send.apply_keystream(&mut buf[..n]);
            let write_res = cancel_or_timeout(RELAY_WRITE_TIMEOUT, &stop_c2d, async {
                dc_wr.write_all(&buf[..n]).await?;
                dc_wr.flush().await
            })
            .await;
            if !matches!(write_res, Some(Ok(()))) {
                stop_c2d.cancel();
                break;
            }
            idle.touch();
            on_traffic(n as u64, 0);
        }
    };

    let d2c = async {
        let mut buf = vec![0u8; RELAY_BUF_SIZE];
        loop {
            let n = if client_eof.is_cancelled() {
                tokio::select! {
                    biased;
                    _ = stop_d2c.cancelled() => break,
                    res = timeout(half_close_idle, dc_rd.read(&mut buf)) => match res {
                        Ok(Ok(0)) | Err(_) => {
                            let _ = cancel_or_timeout(RELAY_WRITE_TIMEOUT, &stop_d2c, c_wr.shutdown()).await;
                            stop_d2c.cancel();
                            break;
                        }
                        Ok(Ok(n)) => n,
                        Ok(Err(_)) => {
                            stop_d2c.cancel();
                            break;
                        }
                    }
                }
            } else {
                tokio::select! {
                    biased;
                    _ = stop_d2c.cancelled() => break,
                    _ = client_eof.cancelled() => continue,
                    res = dc_rd.read(&mut buf) => match res {
                        Ok(0) => {
                            let _ = cancel_or_timeout(RELAY_WRITE_TIMEOUT, &stop_d2c, c_wr.shutdown()).await;
                            stop_d2c.cancel();
                            break;
                        }
                        Ok(n) => n,
                        Err(_) => {
                            stop_d2c.cancel();
                            break;
                        }
                    }
                }
            };
            dc_recv.apply_keystream(&mut buf[..n]);
            client_send.apply_keystream(&mut buf[..n]);
            let write_res = cancel_or_timeout(RELAY_WRITE_TIMEOUT, &stop_d2c, async {
                c_wr.write_all(&buf[..n]).await?;
                c_wr.flush().await
            })
            .await;
            if !matches!(write_res, Some(Ok(()))) {
                stop_d2c.cancel();
                break;
            }
            idle.touch();
            on_traffic(0, n as u64);
        }
    };

    tokio::join!(c2d, d2c, idle_watcher);
    stop.cancel();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::DEFAULT_EVICT_COOLDOWN;
    use awgm_proto::BoxFuture;

    struct DirectTestOutbound {
        cover_override: Option<String>,
    }

    impl Outbound for DirectTestOutbound {
        fn tag(&self) -> &str {
            "test-direct"
        }
        fn kind(&self) -> &'static str {
            "direct"
        }
        fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
            let addr = if let (Some(ov), TargetAddr::Domain(_, _)) = (&self.cover_override, target)
            {
                ov.clone()
            } else {
                target.to_host_port()
            };
            Box::pin(async move {
                let s = TcpStream::connect(&addr).await?;
                Ok(Box::new(s) as ProxyStream)
            })
        }
    }

    async fn read_tls_record<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<Vec<u8>> {
        let mut hdr = [0u8; TLS_RECORD_HEADER_LEN];
        stream.read_exact(&mut hdr).await?;
        let payload_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        let mut out = vec![0u8; TLS_RECORD_HEADER_LEN + payload_len];
        out[..TLS_RECORD_HEADER_LEN].copy_from_slice(&hdr);
        stream.read_exact(&mut out[TLS_RECORD_HEADER_LEN..]).await?;
        Ok(out)
    }

    fn build_client_fake_tls_hello(secret_key: &[u8; 16], ts: u32, salt: u8) -> Vec<u8> {
        let mut sid = [0x42u8; 32];
        sid[0] = salt;
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0u8; 32]);
        body.push(sid.len() as u8);
        body.extend_from_slice(&sid);
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        body.extend_from_slice(&[0x01, 0x00]);
        body.extend_from_slice(&[0x00, 0x00]);

        let hs_len = body.len();
        let rec_len = 4 + hs_len;
        let mut rec = Vec::with_capacity(5 + rec_len);
        rec.extend_from_slice(&[TLS_TYPE_HANDSHAKE, 0x03, 0x01]);
        rec.extend_from_slice(&(rec_len as u16).to_be_bytes());
        rec.push(0x01);
        rec.push(((hs_len >> 16) & 0xff) as u8);
        rec.push(((hs_len >> 8) & 0xff) as u8);
        rec.push((hs_len & 0xff) as u8);
        rec.extend_from_slice(&body);

        let mut mac = HmacSha256::new_from_slice(secret_key).unwrap();
        mac.update(&rec);
        let mut digest = mac.finalize().into_bytes();
        let ts_bytes = ts.to_le_bytes();
        for i in 0..4 {
            digest[28 + i] ^= ts_bytes[i];
        }
        rec[11..43].copy_from_slice(&digest);
        rec
    }

    fn build_client_obfuscated2(
        secret_key: &[u8; 16],
        conn_type: [u8; 4],
        dc: i16,
    ) -> ([u8; 64], Aes256Ctr, Aes256Ctr) {
        let mut hs = [0x11u8; 64];
        getrandom::getrandom(&mut hs).unwrap();
        hs[0] = 0x22;
        hs[56..60].copy_from_slice(&conn_type);
        hs[60..62].copy_from_slice(&dc.to_le_bytes());

        let mut h = Sha256::new();
        h.update(&hs[8..40]);
        h.update(secret_key);
        let send_key = h.finalize();
        let mut send_cipher = Aes256Ctr::new_from_slices(&send_key, &hs[40..56]).unwrap();

        let mut rev = [0u8; 48];
        rev.copy_from_slice(&hs[8..56]);
        rev.reverse();
        let mut rh = Sha256::new();
        rh.update(&rev[0..32]);
        rh.update(secret_key);
        let recv_key = rh.finalize();
        let recv_cipher = Aes256Ctr::new_from_slices(&recv_key, &rev[32..48]).unwrap();

        let orig = hs;
        send_cipher.apply_keystream(&mut hs);
        hs[0..56].copy_from_slice(&orig[0..56]);
        (hs, send_cipher, recv_cipher)
    }

    async fn spawn_mock_telegram_dc() -> String {
        let lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = lis.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = lis.accept().await {
                tokio::spawn(async move {
                    let mut hs = [0u8; 64];
                    if s.read_exact(&mut hs).await.is_err() {
                        return;
                    }
                    let mut recv_c = Aes256Ctr::new_from_slices(&hs[8..40], &hs[40..56]).unwrap();
                    let mut rev = [0u8; 48];
                    rev.copy_from_slice(&hs[8..56]);
                    rev.reverse();
                    let mut send_c = Aes256Ctr::new_from_slices(&rev[0..32], &rev[32..48]).unwrap();
                    let mut dec = hs;
                    recv_c.apply_keystream(&mut dec);

                    let mut buf = [0u8; 4096];
                    loop {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                recv_c.apply_keystream(&mut buf[..n]);
                                send_c.apply_keystream(&mut buf[..n]);
                                if s.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        addr
    }

    #[test]
    fn dc_handshake_preserves_non_forbidden_wire_prefix() {
        for _ in 0..2000 {
            let (hs, _, _) =
                build_dc_obfuscated2_handshake(CONN_TYPE_SECURE, 2i16.to_le_bytes()).unwrap();
            assert_ne!(hs[0], 0xef, "wire hs[0] must never be 0xef");
            let first4 = u32::from_le_bytes([hs[0], hs[1], hs[2], hs[3]]);
            assert!(!matches!(
                first4,
                0x4441_4548
                    | 0x5453_4f50
                    | 0x2054_4547
                    | 0x4954_504f
                    | 0x0201_0316
                    | 0xdddd_dddd
                    | 0xeeee_eeee
            ));
            assert_ne!(hs[4] | hs[5] | hs[6] | hs[7], 0);
        }
    }

    #[test]
    fn parse_secret_formats() {
        let raw = "00112233445566778899aabbccddeeff";
        let k1 = TelegramUserSpec::parse_secret_key(raw).unwrap();
        let k2 = TelegramUserSpec::parse_secret_key(&format!("dd{raw}")).unwrap();
        let k3 = TelegramUserSpec::parse_secret_key(&format!("ee{raw}79612e7275")).unwrap();
        assert_eq!(k1, k2);
        assert_eq!(k2, k3);
        assert!(TelegramUserSpec::parse_secret_key("deadbeef").is_err());
    }

    #[tokio::test]
    async fn e2e_fake_tls_fragmented_relay_timestamp_xor_replay_and_cover_fallback() {
        let dc_addr = spawn_mock_telegram_dc().await;

        let cover_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cover_addr = cover_lis.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = cover_lis.accept().await {
                tokio::spawn(async move {
                    let mut tmp = [0u8; 128];
                    let _ = s.read(&mut tmp).await;
                    let _ = s.write_all(b"COVER-OK").await;
                });
            }
        });

        let secret =
            TelegramUserSpec::parse_secret_key("00112233445566778899aabbccddeeff").unwrap();
        let mut dc_overrides = HashMap::new();
        dc_overrides.insert(2, vec![dc_addr]);

        let now_ts: u64 = 1_750_000_000;
        let guard = ServerClientGuard::new(DEFAULT_EVICT_COOLDOWN);
        let outbound: Arc<dyn Outbound> = Arc::new(DirectTestOutbound {
            cover_override: Some(cover_addr),
        });
        let server = TelegramProxyServer::with_clock(
            outbound,
            Arc::clone(&guard),
            TelegramProxyConfig {
                tls_domain: "cover.example".to_string(),
                dc_overrides,
                users: vec![TelegramUserSpec {
                    id: "alice".to_string(),
                    secret_key: secret,
                    allow_mtproto: true,
                    allow_web: false,
                    max_ips: 2,
                }],
            },
            Arc::new(move || now_ts),
        );

        let lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = lis.local_addr().unwrap();
        let shutdown = CancellationToken::new();
        let srv_run = Arc::clone(&server);
        let sd_clone = shutdown.clone();
        tokio::spawn(async move {
            let _ = srv_run.serve_direct_listener(lis, sd_clone).await;
        });

        // 1. Valid Fake-TLS + fragmented TLS record writes (C1 cancel-safety regression test)
        let hello_bytes = build_client_fake_tls_hello(&secret, now_ts as u32, 1);
        let mut c = TcpStream::connect(srv_addr).await.unwrap();
        c.write_all(&hello_bytes).await.unwrap();

        let sh = read_tls_record(&mut c).await.unwrap();
        assert_eq!(sh[0], TLS_TYPE_HANDSHAKE);
        let ccs = read_tls_record(&mut c).await.unwrap();
        assert_eq!(ccs[0], TLS_TYPE_CHANGE_CIPHER_SPEC);
        let fake_cert = read_tls_record(&mut c).await.unwrap();
        assert_eq!(fake_cert[0], TLS_TYPE_APPLICATION_DATA);

        let (c_rd, mut c_wr) = c.into_split();
        let mut tls_rd = FakeTlsReader::new(c_rd);
        let (obf_hs, mut c_send, mut c_recv) =
            build_client_obfuscated2(&secret, CONN_TYPE_SECURE, 2);

        // Send obfuscated2 handshake wrapped in TLS AppData
        let mut hs_rec = vec![TLS_TYPE_APPLICATION_DATA, 0x03, 0x03, 0x00, 64];
        hs_rec.extend_from_slice(&obf_hs);
        c_wr.write_all(&hs_rec).await.unwrap();

        // Stream 10 fragmented TLS AppData records split across TCP writes
        let expected_plain: Vec<u8> = (0u8..=255).cycle().take(1024).collect();
        let mut enc_payload = expected_plain.clone();
        c_send.apply_keystream(&mut enc_payload);

        let write_task = tokio::spawn(async move {
            for chunk in enc_payload.chunks(128) {
                let mut rec = vec![TLS_TYPE_APPLICATION_DATA, 0x03, 0x03];
                rec.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
                rec.extend_from_slice(chunk);
                // Intentionally split the TLS record header and body across small TCP segments
                for sub in rec.chunks(7) {
                    c_wr.write_all(sub).await.unwrap();
                    tokio::task::yield_now().await;
                }
            }
            c_wr
        });

        let mut echoed = vec![0u8; expected_plain.len()];
        tls_rd.read_exact_app_data(&mut echoed).await.unwrap();
        c_recv.apply_keystream(&mut echoed);
        assert_eq!(echoed, expected_plain);
        let c_wr = write_task.await.unwrap();

        let snaps = guard.snapshot_stats();
        assert_eq!(snaps.len(), 1);
        assert_eq!(snaps[0].id, "alice");
        assert_eq!(snaps[0].direct_conns, 1);
        assert_eq!(snaps[0].up_bytes, expected_plain.len() as u64);
        assert_eq!(snaps[0].down_bytes, expected_plain.len() as u64);

        drop(tls_rd);
        drop(c_wr);

        // 2. C3 regression: XORing timestamp bytes client_random[28..32] MUST STILL trigger replay fallback!
        let mut forged_replay = hello_bytes.clone();
        forged_replay[39] ^= 0x01; // flip 1 bit in timestamp byte (shifts ts by +/-1s)
        let mut c_replay = TcpStream::connect(srv_addr).await.unwrap();
        c_replay.write_all(&forged_replay).await.unwrap();
        let mut cover_reply = [0u8; 8];
        c_replay.read_exact(&mut cover_reply).await.unwrap();
        assert_eq!(&cover_reply, b"COVER-OK");

        // 3. R9-M1 regression: XORing client_random[28..32] to forge ts == 0 (post-restart / unseen in replay cache)
        // and stale timestamps outside +/-300s MUST both be rejected and forwarded to the cover host.
        let mut zero_ts_hello = build_client_fake_tls_hello(&secret, now_ts as u32, 99);
        let orig_ts_le = (now_ts as u32).to_le_bytes();
        for i in 0..4 {
            zero_ts_hello[39 + i] ^= orig_ts_le[i];
        }
        let mut c_zero_ts = TcpStream::connect(srv_addr).await.unwrap();
        c_zero_ts.write_all(&zero_ts_hello).await.unwrap();
        let mut cover_zero = [0u8; 8];
        c_zero_ts.read_exact(&mut cover_zero).await.unwrap();
        assert_eq!(&cover_zero, b"COVER-OK");

        let stale_hello = build_client_fake_tls_hello(&secret, (now_ts - 600) as u32, 100);
        let mut c_stale = TcpStream::connect(srv_addr).await.unwrap();
        c_stale.write_all(&stale_hello).await.unwrap();
        let mut cover_stale = [0u8; 8];
        c_stale.read_exact(&mut cover_stale).await.unwrap();
        assert_eq!(&cover_stale, b"COVER-OK");

        shutdown.cancel();
    }

    #[tokio::test]
    async fn e2e_raw_web_respects_allow_web_and_reload_kicks_revoked_capability() {
        let dc_addr = spawn_mock_telegram_dc().await;
        let secret_web =
            TelegramUserSpec::parse_secret_key("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap();
        let secret_mt_only =
            TelegramUserSpec::parse_secret_key("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").unwrap();
        let mut dc_overrides = HashMap::new();
        dc_overrides.insert(2, vec![dc_addr]);

        let guard = ServerClientGuard::new(DEFAULT_EVICT_COOLDOWN);
        let outbound: Arc<dyn Outbound> = Arc::new(DirectTestOutbound {
            cover_override: None,
        });
        let server = TelegramProxyServer::new(
            outbound,
            Arc::clone(&guard),
            TelegramProxyConfig {
                tls_domain: "ya.ru".to_string(),
                dc_overrides: dc_overrides.clone(),
                users: vec![
                    TelegramUserSpec {
                        id: "web-user".to_string(),
                        secret_key: secret_web,
                        allow_mtproto: false,
                        allow_web: true,
                        max_ips: 2,
                    },
                    TelegramUserSpec {
                        id: "mt-only".to_string(),
                        secret_key: secret_mt_only,
                        allow_mtproto: true,
                        allow_web: false,
                        max_ips: 2,
                    },
                ],
            },
        );

        let lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = lis.local_addr().unwrap();
        let shutdown = CancellationToken::new();
        let srv_run = Arc::clone(&server);
        let sd_clone = shutdown.clone();
        tokio::spawn(async move {
            let _ = srv_run.serve_raw_web_listener(lis, sd_clone).await;
        });

        let mut c_denied = TcpStream::connect(srv_addr).await.unwrap();
        let (obf_denied, _, _) =
            build_client_obfuscated2(&secret_mt_only, CONN_TYPE_INTERMEDIATE, 2);
        c_denied.write_all(&obf_denied).await.unwrap();
        let mut tmp = [0u8; 8];
        let n = c_denied.read(&mut tmp).await.unwrap();
        assert_eq!(n, 0, "mtproto-only user must be rejected on web listener");

        let mut c_ok = TcpStream::connect(srv_addr).await.unwrap();
        let (obf_ok, mut c_send, mut c_recv) =
            build_client_obfuscated2(&secret_web, CONN_TYPE_INTERMEDIATE, 2);
        c_ok.write_all(&obf_ok).await.unwrap();

        let mut msg = b"web-bridge-ok".to_vec();
        c_send.apply_keystream(&mut msg);
        c_ok.write_all(&msg).await.unwrap();

        let mut reply = vec![0u8; msg.len()];
        c_ok.read_exact(&mut reply).await.unwrap();
        c_recv.apply_keystream(&mut reply);
        assert_eq!(&reply, b"web-bridge-ok");

        let snaps = guard.snapshot_stats();
        let web_snap = snaps.iter().find(|s| s.id == "web-user").unwrap();
        assert_eq!(web_snap.web_conns, 1);

        // M5 regression: revoking allow_web via reload_config must kick active web session!
        server.reload_config(TelegramProxyConfig {
            tls_domain: "ya.ru".to_string(),
            dc_overrides,
            users: vec![TelegramUserSpec {
                id: "web-user".to_string(),
                secret_key: secret_web,
                allow_mtproto: true,
                allow_web: false,
                max_ips: 2,
            }],
        });

        let mut eof_buf = [0u8; 8];
        let n_after = timeout(Duration::from_secs(2), c_ok.read(&mut eof_buf))
            .await
            .expect("revoked web session must close promptly")
            .unwrap();
        assert_eq!(n_after, 0);

        shutdown.cancel();
    }

    #[test]
    fn x25519_basepoint_matches_rfc7748_vector() {
        // RFC 7748 Section 6.1 Alice private -> public test vector
        let scalar: [u8; 32] =
            hex::decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
                .unwrap()
                .try_into()
                .unwrap();
        let expected: [u8; 32] =
            hex::decode("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
                .unwrap()
                .try_into()
                .unwrap();
        let pubkey = x25519_basepoint(scalar);
        assert_eq!(pubkey, expected);
        assert_eq!(pubkey[31] & 0x80, 0);
    }

    #[tokio::test]
    async fn fake_tls_non_tls_probe_forwards_immediately_and_reader_caps_empty_records() {
        // 1. FakeTlsReader caps excessive empty ApplicationData records and rejects truncated headers.
        let mut flood = Vec::new();
        for _ in 0..=MAX_CONSECUTIVE_NON_DATA_TLS_RECORDS {
            flood.extend_from_slice(&[TLS_TYPE_APPLICATION_DATA, 0x03, 0x03, 0x00, 0x00]);
        }
        let mut rd = FakeTlsReader::new(&flood[..]);
        let mut buf = [0u8; 32];
        let err = rd.read_app_data(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        let truncated_hdr = [TLS_TYPE_APPLICATION_DATA, 0x03];
        let mut rd_trunc = FakeTlsReader::new(&truncated_hdr[..]);
        let err2 = rd_trunc.read_app_data(&mut buf).await.unwrap_err();
        assert_eq!(err2.kind(), io::ErrorKind::UnexpectedEof);

        // Unknown record type with large declared payload fails immediately with InvalidData without reading payload.
        let unknown_type_hdr = [TLS_TYPE_HANDSHAKE, 0x03, 0x03, 0x40, 0x00];
        let mut rd_unknown = FakeTlsReader::new(&unknown_type_hdr[..]);
        let err3 = rd_unknown.read_app_data(&mut buf).await.unwrap_err();
        assert_eq!(err3.kind(), io::ErrorKind::InvalidData);

        // 2. Active-probing oracle check: HTTP GET on port 8443 forwards to cover host immediately (<1s).
        let cover_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cover_addr = cover_lis.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = cover_lis.accept().await {
                let mut b = [0u8; 64];
                let _ = s.read(&mut b).await;
                let _ = s.write_all(b"HTTP/1.1 400 Cover\r\n\r\n").await;
            }
        });

        let guard = ServerClientGuard::new(DEFAULT_EVICT_COOLDOWN);
        let server = TelegramProxyServer::new(
            Arc::new(DirectTestOutbound {
                cover_override: Some(cover_addr.to_string()),
            }),
            guard,
            TelegramProxyConfig {
                tls_domain: "ya.ru".to_string(),
                dc_overrides: HashMap::new(),
                users: Vec::new(),
            },
        );

        let lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = lis.local_addr().unwrap();
        let shutdown = CancellationToken::new();
        let srv_run = Arc::clone(&server);
        let sd = shutdown.clone();
        tokio::spawn(async move {
            let _ = srv_run.serve_direct_listener(lis, sd).await;
        });

        let mut probe = TcpStream::connect(srv_addr).await.unwrap();
        probe
            .write_all(b"GET / HTTP/1.1\r\nHost: ya.ru\r\n\r\n")
            .await
            .unwrap();
        let mut resp = [0u8; 32];
        let n = timeout(Duration::from_secs(1), probe.read(&mut resp))
            .await
            .expect("non-TLS probe must forward immediately without 10s hang")
            .unwrap();
        assert_eq!(&resp[..n], b"HTTP/1.1 400 Cover\r\n\r\n");

        shutdown.cancel();
    }

    #[tokio::test]
    async fn fake_tls_mid_handshake_secret_rotation_and_half_close_timeout() {
        // 1. Mid-handshake secret rotation TOCTOU regression: rotate secret between ClientHello and obfuscated2.
        let fixed_now = 1_750_000_000u64;
        let secret1 =
            TelegramUserSpec::parse_secret_key("00112233445566778899aabbccddeeff").unwrap();
        let secret2 =
            TelegramUserSpec::parse_secret_key("ffeeddccbbaa99887766554433221100").unwrap();
        let dc_addr = spawn_mock_telegram_dc().await;
        let mut dc_overrides = HashMap::new();
        dc_overrides.insert(2, vec![dc_addr]);

        let guard = ServerClientGuard::new(DEFAULT_EVICT_COOLDOWN);
        let server = TelegramProxyServer::with_clock(
            Arc::new(DirectTestOutbound {
                cover_override: None,
            }),
            Arc::clone(&guard),
            TelegramProxyConfig {
                tls_domain: "ya.ru".to_string(),
                dc_overrides: dc_overrides.clone(),
                users: vec![TelegramUserSpec {
                    id: "alice".to_string(),
                    secret_key: secret1,
                    allow_mtproto: true,
                    allow_web: true,
                    max_ips: 2,
                }],
            },
            Arc::new(move || fixed_now),
        );

        let lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = lis.local_addr().unwrap();
        let shutdown = CancellationToken::new();
        let srv_run = Arc::clone(&server);
        let sd = shutdown.clone();
        tokio::spawn(async move {
            let _ = srv_run.serve_direct_listener(lis, sd).await;
        });

        let mut c = TcpStream::connect(srv_addr).await.unwrap();
        let hello = build_client_fake_tls_hello(&secret1, fixed_now as u32, 0x77);
        c.write_all(&hello).await.unwrap();
        let _sh = read_tls_record(&mut c).await.unwrap();
        let _ccs = read_tls_record(&mut c).await.unwrap();
        let _fake_cert = read_tls_record(&mut c).await.unwrap();

        // Rotate alice's secret BEFORE client sends obfuscated2 frame!
        server.reload_config(TelegramProxyConfig {
            tls_domain: "ya.ru".to_string(),
            dc_overrides,
            users: vec![TelegramUserSpec {
                id: "alice".to_string(),
                secret_key: secret2,
                allow_mtproto: true,
                allow_web: true,
                max_ips: 2,
            }],
        });

        let (obf, _, _) = build_client_obfuscated2(&secret1, CONN_TYPE_SECURE, 2);
        let mut rec = vec![TLS_TYPE_APPLICATION_DATA, 0x03, 0x03, 0x00, 64];
        rec.extend_from_slice(&obf);
        let _ = c.write_all(&rec).await;

        let mut eof = [0u8; 8];
        let n = timeout(Duration::from_secs(2), c.read(&mut eof))
            .await
            .expect("mid-handshake rotated secret must be rejected promptly")
            .unwrap();
        assert_eq!(n, 0);
        assert_eq!(guard.snapshot_stats()[0].active_conns, 0);

        // 2. Half-close idle timeout regression: silent upstream must not leak task/lease after client EOF.
        let (mut c_end, c_srv) = tokio::io::duplex(256);
        let (_dc_silent, dc_srv) = tokio::io::duplex(256);
        let lease = guard
            .acquire("alice", "198.51.100.5", ConnKind::Web)
            .unwrap();
        let stop = CancellationToken::new();
        let zero_key = [0u8; 32];
        let zero_iv = [0u8; 16];
        c_end.shutdown().await.unwrap(); // client immediately half-closes!

        let relay_res = timeout(
            Duration::from_secs(1),
            relay_raw_obfuscated2(
                c_srv,
                Box::new(dc_srv),
                Aes256Ctr::new(&zero_key.into(), &zero_iv.into()),
                Aes256Ctr::new(&zero_key.into(), &zero_iv.into()),
                Aes256Ctr::new(&zero_key.into(), &zero_iv.into()),
                Aes256Ctr::new(&zero_key.into(), &zero_iv.into()),
                |up, down| lease.record_activity(up, down),
                stop,
                Duration::from_millis(40),
                Duration::from_secs(5),
            ),
        )
        .await;
        assert!(
            relay_res.is_ok(),
            "half-close idle timeout must terminate relay with silent upstream"
        );
        drop(lease);

        // 3. Bidirectional idle timeout regression: zombie connection with both sides silent exits promptly.
        let (_c_idle, c_srv2) = tokio::io::duplex(256);
        let (_dc_idle, dc_srv2) = tokio::io::duplex(256);
        let lease2 = guard
            .acquire("alice", "198.51.100.6", ConnKind::Web)
            .unwrap();
        let stop2 = CancellationToken::new();
        let idle_res = timeout(
            Duration::from_secs(1),
            relay_raw_obfuscated2(
                c_srv2,
                Box::new(dc_srv2),
                Aes256Ctr::new(&zero_key.into(), &zero_iv.into()),
                Aes256Ctr::new(&zero_key.into(), &zero_iv.into()),
                Aes256Ctr::new(&zero_key.into(), &zero_iv.into()),
                Aes256Ctr::new(&zero_key.into(), &zero_iv.into()),
                |up, down| lease2.record_activity(up, down),
                stop2,
                Duration::from_secs(5),
                Duration::from_millis(40),
            ),
        )
        .await;
        assert!(
            idle_res.is_ok(),
            "bidirectional idle timeout must terminate zombie relay"
        );
        drop(lease2);

        shutdown.cancel();
    }

    #[tokio::test]
    async fn mtproto_secret_redaction_session_id_cap_and_streaming_fake_tls_reader() {
        let secret = [0x42u8; 16];
        let spec = TelegramUserSpec {
            id: "alice".to_string(),
            secret_key: secret,
            allow_mtproto: true,
            allow_web: true,
            max_ips: 2,
        };
        let dbg_spec = format!("{spec:?}");
        assert!(dbg_spec.contains("[REDACTED]"), "spec debug: {dbg_spec}");
        assert!(
            !dbg_spec.contains("66, 66, 66"),
            "spec debug must not leak raw secret bytes: {dbg_spec}"
        );

        let oversized_hello = ParsedFakeTlsHello {
            user_id: "alice".to_string(),
            secret_key: secret,
            client_random: [0x11u8; 32],
            replay_key: [0x22u8; 28],
            session_id: vec![0x33u8; 33],
        };
        let dbg_hello = format!("{oversized_hello:?}");
        assert!(dbg_hello.contains("[REDACTED]"), "hello debug: {dbg_hello}");
        assert!(
            !dbg_hello.contains("66, 66, 66"),
            "hello debug must not leak raw secret bytes: {dbg_hello}"
        );
        assert!(
            build_fake_tls_server_response(&oversized_hello).is_err(),
            "session_id > 32 bytes must be rejected"
        );

        // Streaming FakeTlsReader reads partial chunks directly into caller buffer without
        // waiting for the full declared 16 KiB record and reports UnexpectedEof on truncation.
        let (mut tx, rx) = tokio::io::duplex(256);
        let mut reader = FakeTlsReader::new(rx);
        tx.write_all(&[
            TLS_TYPE_APPLICATION_DATA,
            0x03,
            0x03,
            0x40,
            0x00,
            0xAA,
            0xBB,
            0xCC,
        ])
        .await
        .unwrap();
        let mut out = [0u8; 16];
        let n = timeout(Duration::from_secs(1), reader.read_app_data(&mut out))
            .await
            .expect("streaming reader must return available bytes without waiting for full 16 KiB")
            .unwrap();
        assert_eq!(&out[..n], &[0xAA, 0xBB, 0xCC]);
        drop(tx);
        let err = reader.read_app_data(&mut out).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }
}
