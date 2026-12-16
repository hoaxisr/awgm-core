use std::cell::{RefCell, UnsafeCell};
use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(target_os = "linux")]
use std::os::unix::io::AsRawFd;
#[cfg(not(target_os = "linux"))]
use std::sync::Condvar;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering, fence};
use std::sync::{Arc, Mutex as StdMutex, OnceLock, RwLock as StdRwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use blake2::digest::consts::U16;
use blake2::{Blake2s256, Blake2sMac, Digest};
use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use hmac::{Mac, SimpleHmac};
use ipnet::IpNet;
use portable_atomic::AtomicU64 as PortableAtomicU64;
use rand_core::OsRng;
use socket2::SockRef;
use subtle::ConstantTimeEq;
#[cfg(target_os = "linux")]
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, Notify, mpsc, watch};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use awgm_crypto::aead::AeadCipher;
use awgm_crypto::{decode_wg_key, random_bytes};
use awgm_proto::config::{
    EndpointConfig, UintRangeField, parse_ip_or_cidr, split_host_port_default,
};
use awgm_proto::{
    BoxFuture, EndpointSwapResult, EndpointSwapSpec, L3Channel, L3RxPacket, Outbound, PacketStream,
    ProxyStream, TargetAddr,
};

use crate::direct::{
    DialOptions, bind_udp_with_opts, dial_udp_via_detour, resolve_target_with_opts,
};
use crate::ip_stack::{L3Dispatcher, L3Hub, VirtualIpConfig, VirtualIpStack};

const NOISE_CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const WG_IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
const WG_LABEL_MAC1: &[u8] = b"mac1----";
const WG_LABEL_COOKIE: &[u8] = b"cookie--";

const MSG_INITIATION_TYPE: u32 = 1;
const MSG_RESPONSE_TYPE: u32 = 2;
const MSG_COOKIE_REPLY_TYPE: u32 = 3;
const MSG_TRANSPORT_TYPE: u32 = 4;

#[cfg(target_pointer_width = "64")]
const WG_TUNNEL_CHAN_CAP: usize = 1024;
#[cfg(not(target_pointer_width = "64"))]
const WG_TUNNEL_CHAN_CAP: usize = 256;

const MSG_INITIATION_SIZE: usize = 148;
const MSG_RESPONSE_SIZE: usize = 92;
const MSG_COOKIE_REPLY_SIZE: usize = 64;
const MSG_TRANSPORT_HEADER_SIZE: usize = 16;
const AEAD_TAG_SIZE: usize = 16;
const MSG_TRANSPORT_MIN_SIZE: usize = MSG_TRANSPORT_HEADER_SIZE + AEAD_TAG_SIZE;
const HEADER_CIPHER_NONCE_SIZE: usize = 12;

const REKEY_AFTER_MESSAGES: u64 = 1u64 << 60;
const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1u64 << 13) - 1;
const DEFAULT_REKEY_AFTER_TIME_SECS: u32 = 120;
const DEFAULT_REKEY_TIMEOUT_SECS: u32 = 5;
const DEFAULT_REJECT_AFTER_TIME_SECS: u32 = 180;
const DEFAULT_KEEPALIVE_TIMEOUT_SECS: u32 = 10;
const DEFAULT_MAX_HANDSHAKE_ATTEMPTS: u32 = 18;
const COOKIE_LIFETIME: Duration = Duration::from_secs(120);
const DEFAULT_UDP_WINDOW: usize = 500;
const MAX_STAGED_PACKETS: usize = 128;
const PADDING_MULTIPLE: usize = 16;
#[cfg(target_pointer_width = "64")]
const WG_BATCH_SIZE: usize = 64;
#[cfg(not(target_pointer_width = "64"))]
const WG_BATCH_SIZE: usize = 32;
#[cfg(target_pointer_width = "64")]
const WG_PARALLEL_MIN_BATCH: usize = 6;
#[cfg(not(target_pointer_width = "64"))]
const WG_PARALLEL_MIN_BATCH: usize = 6;
#[cfg(target_pointer_width = "64")]
const WG_CRYPTO_STRIDE: usize = 4;
#[cfg(not(target_pointer_width = "64"))]
const WG_CRYPTO_STRIDE: usize = 2;
#[cfg(target_pointer_width = "64")]
const WG_CRYPTO_MAX_WORKERS: usize = 4;
#[cfg(not(target_pointer_width = "64"))]
const WG_CRYPTO_MAX_WORKERS: usize = 3;
#[cfg(target_pointer_width = "64")]
const WG_CRYPTO_HELPER_SPINS: usize = 1024;
#[cfg(not(target_pointer_width = "64"))]
const WG_CRYPTO_HELPER_SPINS: usize = 256;
#[cfg(target_pointer_width = "64")]
const WG_CRYPTO_LEADER_SPINS: u32 = 2048;
#[cfg(not(target_pointer_width = "64"))]
const WG_CRYPTO_LEADER_SPINS: u32 = 512;
const WG_CRYPTO_WORKER_STACK: usize = 128 * 1024;
const DEFAULT_DIRECT_WG_MTU: u32 = 1408;
const DEFAULT_DETOUR_WG_MTU: u32 = 1220;
const DETOUR_INITIAL_BACKOFF: Duration = Duration::from_millis(500);
const DETOUR_MAX_BACKOFF: Duration = Duration::from_secs(10);
const DETOUR_HEALTHY_RESET_SECS: u64 = 5;
#[cfg(target_pointer_width = "64")]
const WG_UDP_SOCKBUF_BYTES: usize = 4 * 1024 * 1024;
#[cfg(not(target_pointer_width = "64"))]
const WG_UDP_SOCKBUF_BYTES: usize = 512 * 1024;
const CSPRNG_BUF_LEN: usize = 4096;
/// Rekey ChaCha20 from its own keystream every 64 MiB (16,384 × 4 KiB refills),
/// keeping the 32-bit block counter orders of magnitude below wrap while doing
/// zero OS `getrandom()` syscalls on the packet hot path.
const CSPRNG_REKEY_REFILLS: u32 = 16_384;

type HmacBlake2s = SimpleHmac<Blake2s256>;

fn blake2s256(data: &[u8]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    h.update(data);
    h.finalize().into()
}

fn blake2s256_pair(a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    h.update(a);
    h.update(b);
    h.finalize().into()
}

fn blake2s128_mac(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut mac = <Blake2sMac<U16> as blake2::digest::KeyInit>::new_from_slice(key)
        .expect("valid BLAKE2s-128 MAC key");
    blake2::digest::Update::update(&mut mac, data);
    mac.finalize().into_bytes().into()
}

fn hmac_blake2s(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = <HmacBlake2s as Mac>::new_from_slice(key).expect("valid HMAC-BLAKE2s key");
    for p in parts {
        mac.update(p);
    }
    mac.finalize().into_bytes().into()
}

type Secret32 = Zeroizing<[u8; 32]>;

fn kdf1(key: &[u8; 32], input: &[u8]) -> Secret32 {
    let prk = Zeroizing::new(hmac_blake2s(key, &[input]));
    Zeroizing::new(hmac_blake2s(&prk[..], &[&[0x01]]))
}

fn kdf2(key: &[u8; 32], input: &[u8]) -> (Secret32, Secret32) {
    let prk = Zeroizing::new(hmac_blake2s(key, &[input]));
    let t1 = Zeroizing::new(hmac_blake2s(&prk[..], &[&[0x01]]));
    let t2 = Zeroizing::new(hmac_blake2s(&prk[..], &[&t1[..], &[0x02]]));
    (t1, t2)
}

fn kdf3(key: &[u8; 32], input: &[u8]) -> (Secret32, Secret32, Secret32) {
    let prk = Zeroizing::new(hmac_blake2s(key, &[input]));
    let t1 = Zeroizing::new(hmac_blake2s(&prk[..], &[&[0x01]]));
    let t2 = Zeroizing::new(hmac_blake2s(&prk[..], &[&t1[..], &[0x02]]));
    let t3 = Zeroizing::new(hmac_blake2s(&prk[..], &[&t2[..], &[0x03]]));
    (t1, t2, t3)
}

fn initial_noise_state() -> ([u8; 32], [u8; 32]) {
    let ck = blake2s256(NOISE_CONSTRUCTION);
    let h = blake2s256_pair(&ck, WG_IDENTIFIER);
    (ck, h)
}

fn x25519_shared(priv_bytes: &[u8; 32], pub_bytes: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
    let sk = StaticSecret::from(*priv_bytes);
    let pk = PublicKey::from(*pub_bytes);
    let ss = Zeroizing::new(sk.diffie_hellman(&pk).to_bytes());
    if bool::from(ss.ct_eq(&[0u8; 32])) {
        bail!("X25519 low-order point produced all-zero shared secret");
    }
    Ok(ss)
}

fn rand_u32() -> u32 {
    let mut b = [0u8; 4];
    let _ = random_bytes(&mut b);
    u32::from_le_bytes(b)
}

fn pick_range(r: UintRangeField) -> u32 {
    if r.min >= r.max {
        return r.min;
    }
    let span = u64::from(r.max) - u64::from(r.min) + 1;
    let offset = (u64::from(rand_u32()) % span) as u32;
    r.min.wrapping_add(offset)
}

fn rand_below(limit: usize) -> usize {
    if limit <= 1 {
        return 0;
    }
    (rand_u32() as usize) % limit
}

/// Fast userspace CSPRNG backed by ChaCha20 (seeded once from OS `getrandom`).
/// Eliminates per-packet `getrandom()` syscalls for AWG 3.x S4/HPK nonces, H4 ranges,
/// and content padding while keeping OS `OsRng` for Noise handshake ephemerals.
struct FastCsprng {
    cipher: ChaCha20,
    // Heap-allocated so async worker futures stay small on 128 KiB MIPS32 stacks.
    buf: Box<[u8; CSPRNG_BUF_LEN]>,
    pos: usize,
    refills: u32,
}

impl FastCsprng {
    fn new() -> Self {
        let mut seed = Zeroizing::new([0u8; 44]);
        // Fail closed if OS CSPRNG is unavailable: never fall back to SystemTime (which can
        // produce repeatable seeds and AWG 3.x header-protection nonce reuse on RTC-less routers).
        random_bytes(&mut *seed).expect("OS CSPRNG failed to seed WireGuard/AWG FastCsprng");
        let mut key = Zeroizing::new([0u8; 32]);
        let mut nonce = Zeroizing::new([0u8; 12]);
        key.copy_from_slice(&seed[..32]);
        nonce.copy_from_slice(&seed[32..44]);
        let buf: Box<[u8; CSPRNG_BUF_LEN]> = vec![0u8; CSPRNG_BUF_LEN]
            .into_boxed_slice()
            .try_into()
            .unwrap_or_else(|_| unreachable!());
        Self {
            cipher: ChaCha20::new((&*key).into(), (&*nonce).into()),
            buf,
            pos: CSPRNG_BUF_LEN,
            refills: 0,
        }
    }

    fn refill(&mut self) {
        if self.refills >= CSPRNG_REKEY_REFILLS {
            let mut seed = Zeroizing::new([0u8; 44]);
            self.cipher.apply_keystream(&mut *seed);
            let mut key = Zeroizing::new([0u8; 32]);
            let mut nonce = Zeroizing::new([0u8; 12]);
            key.copy_from_slice(&seed[..32]);
            nonce.copy_from_slice(&seed[32..44]);
            self.cipher = ChaCha20::new((&*key).into(), (&*nonce).into());
            self.refills = 0;
        }
        self.buf.fill(0);
        self.cipher.apply_keystream(&mut self.buf[..]);
        self.pos = 0;
        self.refills += 1;
    }

    fn fill_bytes(&mut self, mut dst: &mut [u8]) {
        while !dst.is_empty() {
            if self.pos >= CSPRNG_BUF_LEN {
                self.refill();
            }
            let avail = CSPRNG_BUF_LEN - self.pos;
            let take = avail.min(dst.len());
            dst[..take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
            dst = &mut dst[take..];
        }
    }

    #[inline]
    fn next_u32(&mut self) -> u32 {
        if self.pos + 4 > CSPRNG_BUF_LEN {
            let mut b = [0u8; 4];
            self.fill_bytes(&mut b);
            return u32::from_le_bytes(b);
        }
        let p = self.pos;
        self.pos += 4;
        u32::from_le_bytes([
            self.buf[p],
            self.buf[p + 1],
            self.buf[p + 2],
            self.buf[p + 3],
        ])
    }

    #[inline]
    fn pick_range(&mut self, r: UintRangeField) -> u32 {
        if r.min >= r.max {
            return r.min;
        }
        let span = u64::from(r.max) - u64::from(r.min) + 1;
        let offset = (u64::from(self.next_u32()) % span) as u32;
        r.min.wrapping_add(offset)
    }

    #[inline]
    fn rand_below(&mut self, limit: usize) -> usize {
        if limit <= 1 {
            return 0;
        }
        (self.next_u32() as usize) % limit
    }
}

#[inline]
fn elapsed_sec_nonzero(start: Instant) -> u32 {
    (start.elapsed().as_secs().min(u64::from(u32::MAX - 1)) as u32) + 1
}

// ---- Strictly monotonic TAI64N timestamp generator ----

struct Tai64nClock {
    last_secs: u64,
    last_nanos: u32,
}

impl Tai64nClock {
    fn new() -> Self {
        Self {
            last_secs: 0,
            last_nanos: 0,
        }
    }

    fn now(&mut self) -> [u8; 12] {
        let dur = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let mut secs = dur.as_secs().wrapping_add(0x4000_0000_0000_000a);
        let mut nanos = dur.subsec_nanos() & !0xff; // WireGuard truncates sub-256ns bits
        if secs < self.last_secs || (secs == self.last_secs && nanos <= self.last_nanos) {
            secs = self.last_secs;
            nanos = self.last_nanos.saturating_add(1);
            if nanos >= 1_000_000_000 {
                secs = secs.wrapping_add(1);
                nanos = 0;
            }
        }
        self.last_secs = secs;
        self.last_nanos = nanos;
        let mut out = [0u8; 12];
        out[..8].copy_from_slice(&secs.to_be_bytes());
        out[8..12].copy_from_slice(&nanos.to_be_bytes());
        out
    }
}

// ---- RFC 6479 2048-bit Anti-Replay Sliding Window ----

struct ReplayFilter {
    last: u64,
    ring: [u64; 64], // 64 * 64 = 4096 bits (> WINDOW_BITS + 64, preventing wrap aliasing)
}

impl ReplayFilter {
    fn new() -> Self {
        Self {
            last: 0,
            ring: [0u64; 64],
        }
    }

    fn validate_and_record(&mut self, counter: u64) -> bool {
        const WINDOW_BITS: u64 = 2048;
        const RING_WORDS: usize = 64;
        const RING_MASK: usize = RING_WORDS - 1;
        if counter >= REJECT_AFTER_MESSAGES {
            return false;
        }
        // Keep block arithmetic in u64 so 32-bit MIPS/MIPSEL targets never truncate large jumps.
        let block = counter >> 6;
        let last_block = self.last >> 6;
        let bit = 1u64 << (counter & 63);

        if counter > self.last {
            let diff = block - last_block;
            if diff >= RING_WORDS as u64 {
                self.ring = [0u64; RING_WORDS];
            } else {
                for i in 1..=diff {
                    self.ring[(last_block.wrapping_add(i) as usize) & RING_MASK] = 0;
                }
            }
            self.ring[(block as usize) & RING_MASK] |= bit;
            self.last = counter;
            true
        } else {
            if self.last.saturating_sub(counter) >= WINDOW_BITS {
                return false;
            }
            let word = &mut self.ring[(block as usize) & RING_MASK];
            if (*word & bit) != 0 {
                return false;
            }
            *word |= bit;
            true
        }
    }
}

// ---- AWG 1.5–3.1 CPS (Custom Protocol Signature) I1..I5 Generator ----

#[derive(Debug, Clone)]
enum CpsTag {
    Bytes(Vec<u8>),
    Rand(usize),
    RandChars(usize),
    RandDigits(usize),
    Timestamp,
    Counter,
    WaitMs(u64),
    DataSize(usize),
}

#[derive(Debug, Clone)]
struct CpsChain {
    tags: Vec<CpsTag>,
}

impl CpsChain {
    fn parse(spec: &str) -> Result<Self> {
        const MAX_CPS_TAGS: usize = 256;
        let mut tags = Vec::new();
        let mut rem = spec;
        while let Some(start) = rem.find('<') {
            if tags.len() >= MAX_CPS_TAGS {
                bail!("AWG CPS chain exceeds max tag count ({MAX_CPS_TAGS})");
            }
            let after = &rem[start + 1..];
            let Some(end) = after.find('>') else {
                bail!("AWG CPS template missing '>'");
            };
            let inner = after[..end].trim();
            let mut parts = inner.split_whitespace();
            let Some(key) = parts.next() else {
                bail!("empty AWG CPS tag");
            };
            const MAX_CPS_TAG_BYTES: usize = 4096;
            const MAX_CPS_PACKET_BYTES: usize = 65_507;
            const MAX_CPS_WAIT_MS: u64 = 30_000;
            let val = parts.next().unwrap_or("");
            match key {
                "b" => {
                    let h = val
                        .strip_prefix("0x")
                        .or_else(|| val.strip_prefix("0X"))
                        .unwrap_or(val);
                    if h.len() > MAX_CPS_PACKET_BYTES * 2 {
                        bail!("AWG CPS <b> tag too large");
                    }
                    let bytes = hex::decode(h)
                        .map_err(|e| anyhow::anyhow!("invalid <b {val}> hex: {e}"))?;
                    tags.push(CpsTag::Bytes(bytes));
                }
                "r" => {
                    let n: usize = val.parse()?;
                    if n > MAX_CPS_TAG_BYTES {
                        bail!("AWG CPS <r {n}> exceeds limit ({MAX_CPS_TAG_BYTES})");
                    }
                    tags.push(CpsTag::Rand(n));
                }
                "rc" => {
                    let n: usize = val.parse()?;
                    if n > MAX_CPS_TAG_BYTES {
                        bail!("AWG CPS <rc {n}> exceeds limit ({MAX_CPS_TAG_BYTES})");
                    }
                    tags.push(CpsTag::RandChars(n));
                }
                "rd" => {
                    let n: usize = val.parse()?;
                    if n > MAX_CPS_TAG_BYTES {
                        bail!("AWG CPS <rd {n}> exceeds limit ({MAX_CPS_TAG_BYTES})");
                    }
                    tags.push(CpsTag::RandDigits(n));
                }
                "t" => tags.push(CpsTag::Timestamp),
                "c" => tags.push(CpsTag::Counter),
                "wt" => {
                    let ms: u64 = val.parse()?;
                    if ms > MAX_CPS_WAIT_MS {
                        bail!("AWG CPS <wt {ms}> exceeds limit ({MAX_CPS_WAIT_MS} ms)");
                    }
                    tags.push(CpsTag::WaitMs(ms));
                }
                "dz" => {
                    let n: usize = val.parse()?;
                    if n > MAX_CPS_TAG_BYTES {
                        bail!("AWG CPS <dz {n}> exceeds limit ({MAX_CPS_TAG_BYTES})");
                    }
                    tags.push(CpsTag::DataSize(n));
                }
                "d" | "ds" => {
                    // Empty data for I1..I5 init imitation packets (ObfuscatedLen(0) == 0)
                }
                other => bail!("unsupported AWG CPS tag '<{other}>'"),
            }
            rem = &after[end + 1..];
        }
        // Validate per-packet byte budget, total chain byte/packet budget, and cumulative wait budget.
        const MAX_CPS_CHAIN_BYTES: usize = 262_144;
        const MAX_CPS_PACKETS: usize = 64;
        let mut cur_pkt_bytes: usize = 0;
        let mut total_chain_bytes: usize = 0;
        let mut packet_count: usize = 0;
        let mut total_wait_ms: u64 = 0;
        for tag in &tags {
            match tag {
                CpsTag::WaitMs(ms) => {
                    if cur_pkt_bytes > 0 {
                        packet_count = packet_count.saturating_add(1);
                        cur_pkt_bytes = 0;
                    }
                    total_wait_ms = total_wait_ms.saturating_add(*ms);
                    if total_wait_ms > 30_000 {
                        bail!("AWG CPS cumulative <wt> exceeds 30000 ms");
                    }
                }
                CpsTag::Bytes(b) => {
                    cur_pkt_bytes = cur_pkt_bytes.saturating_add(b.len());
                    total_chain_bytes = total_chain_bytes.saturating_add(b.len());
                }
                CpsTag::Rand(n)
                | CpsTag::RandChars(n)
                | CpsTag::RandDigits(n)
                | CpsTag::DataSize(n) => {
                    cur_pkt_bytes = cur_pkt_bytes.saturating_add(*n);
                    total_chain_bytes = total_chain_bytes.saturating_add(*n);
                }
                CpsTag::Timestamp | CpsTag::Counter => {
                    cur_pkt_bytes = cur_pkt_bytes.saturating_add(4);
                    total_chain_bytes = total_chain_bytes.saturating_add(4);
                }
            }
            if cur_pkt_bytes > 65_507 {
                bail!("AWG CPS packet exceeds max UDP payload (65507 bytes)");
            }
            if total_chain_bytes > MAX_CPS_CHAIN_BYTES {
                bail!("AWG CPS chain exceeds max total size ({MAX_CPS_CHAIN_BYTES} bytes)");
            }
            if packet_count > MAX_CPS_PACKETS {
                bail!("AWG CPS chain exceeds max packet count ({MAX_CPS_PACKETS})");
            }
        }
        if cur_pkt_bytes > 0 && packet_count.saturating_add(1) > MAX_CPS_PACKETS {
            bail!("AWG CPS chain exceeds max packet count ({MAX_CPS_PACKETS})");
        }
        Ok(Self { tags })
    }

    /// Evaluates one `I_k` chain into a sequence of UDP packet bytes and optional `<wt N>` waits.
    fn materialize(&self, counter: &AtomicU32) -> Vec<CpsStep> {
        const CHARS52: &[u8; 52] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
        const DIGITS10: &[u8; 10] = b"0123456789";

        let mut steps = Vec::new();
        let mut cur = Vec::new();
        for tag in &self.tags {
            match tag {
                CpsTag::WaitMs(ms) => {
                    if !cur.is_empty() {
                        steps.push(CpsStep::SendPacket(std::mem::take(&mut cur)));
                    }
                    if *ms > 0 {
                        steps.push(CpsStep::Sleep(Duration::from_millis(*ms)));
                    }
                }
                CpsTag::Bytes(b) => cur.extend_from_slice(b),
                CpsTag::Rand(n) => {
                    let start = cur.len();
                    cur.resize(start + *n, 0);
                    let _ = random_bytes(&mut cur[start..]);
                }
                CpsTag::RandChars(n) => {
                    let start = cur.len();
                    cur.resize(start + *n, 0);
                    let _ = random_bytes(&mut cur[start..]);
                    for b in &mut cur[start..] {
                        *b = CHARS52[(*b as usize) % 52];
                    }
                }
                CpsTag::RandDigits(n) => {
                    let start = cur.len();
                    cur.resize(start + *n, 0);
                    let _ = random_bytes(&mut cur[start..]);
                    for b in &mut cur[start..] {
                        *b = DIGITS10[(*b as usize) % 10];
                    }
                }
                CpsTag::Timestamp => {
                    let ts = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs() as u32;
                    cur.extend_from_slice(&ts.to_be_bytes());
                }
                CpsTag::Counter => {
                    let c = counter.fetch_add(1, Ordering::Relaxed);
                    cur.extend_from_slice(&c.to_be_bytes());
                }
                CpsTag::DataSize(n) => {
                    cur.resize(cur.len() + *n, 0);
                }
            }
        }
        if !cur.is_empty() {
            steps.push(CpsStep::SendPacket(cur));
        }
        steps
    }
}

enum CpsStep {
    SendPacket(Vec<u8>),
    Sleep(Duration),
}

impl Drop for FastCsprng {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

// ---- AWG 1.0–3.1 Device Obfuscation & Timing Configuration ----

#[derive(Clone)]
pub struct AwgObfConfig {
    pub jc: u32,
    pub jmin: usize,
    pub jmax: usize,
    pub s1: usize,
    pub s2: usize,
    pub s3: usize,
    pub s4: usize,
    pub h1: UintRangeField,
    pub h2: UintRangeField,
    pub h3: UintRangeField,
    pub h4: UintRangeField,
    ipackets: Vec<CpsChain>,
    pub header_protection_key: Option<Zeroizing<[u8; 32]>>,
    header_protection_cipher: Option<awgm_crypto::ChaCha20HeaderKey>,
    pub content_padding_addition: UintRangeField,
    pub random_trailers: bool,
    pub disable_cookies: bool,
    pub rekey_after_time: UintRangeField,
    pub rekey_timeout: UintRangeField,
    pub reject_after_time: UintRangeField,
    pub keepalive_timeout: UintRangeField,
    pub max_handshake_attempts: UintRangeField,
    pub reserved: Option<[u8; 3]>,
}

impl std::fmt::Debug for AwgObfConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AwgObfConfig")
            .field("jc", &self.jc)
            .field("jmin", &self.jmin)
            .field("jmax", &self.jmax)
            .field("s1", &self.s1)
            .field("s2", &self.s2)
            .field("s3", &self.s3)
            .field("s4", &self.s4)
            .field("h1", &self.h1)
            .field("h2", &self.h2)
            .field("h3", &self.h3)
            .field("h4", &self.h4)
            .field(
                "header_protection_key",
                &self.header_protection_key.as_ref().map(|_| "<redacted>"),
            )
            .field("random_trailers", &self.random_trailers)
            .field("disable_cookies", &self.disable_cookies)
            .field("reserved", &self.reserved)
            .finish_non_exhaustive()
    }
}

impl Default for AwgObfConfig {
    fn default() -> Self {
        Self {
            jc: 0,
            jmin: 0,
            jmax: 0,
            s1: 0,
            s2: 0,
            s3: 0,
            s4: 0,
            h1: UintRangeField::single(MSG_INITIATION_TYPE),
            h2: UintRangeField::single(MSG_RESPONSE_TYPE),
            h3: UintRangeField::single(MSG_COOKIE_REPLY_TYPE),
            h4: UintRangeField::single(MSG_TRANSPORT_TYPE),
            ipackets: Vec::new(),
            header_protection_key: None,
            header_protection_cipher: None,
            content_padding_addition: UintRangeField::single(0),
            random_trailers: false,
            disable_cookies: false,
            rekey_after_time: UintRangeField::single(DEFAULT_REKEY_AFTER_TIME_SECS),
            rekey_timeout: UintRangeField::single(DEFAULT_REKEY_TIMEOUT_SECS),
            reject_after_time: UintRangeField::single(DEFAULT_REJECT_AFTER_TIME_SECS),
            keepalive_timeout: UintRangeField::single(DEFAULT_KEEPALIVE_TIMEOUT_SECS),
            max_handshake_attempts: UintRangeField::single(DEFAULT_MAX_HANDSHAKE_ATTEMPTS),
            reserved: None,
        }
    }
}

#[derive(Clone, Copy)]
enum WgMsgKind {
    #[cfg(test)]
    Init,
    Response,
    Cookie,
    Transport,
}

impl AwgObfConfig {
    fn from_endpoint(ep: &EndpointConfig) -> Result<Self> {
        let mut cfg = Self {
            jc: ep.jc.unwrap_or(0),
            jmin: ep.jmin.unwrap_or(0) as usize,
            jmax: ep.jmax.unwrap_or(0) as usize,
            s1: ep.s1.unwrap_or(0) as usize,
            s2: ep.s2.unwrap_or(0) as usize,
            s3: ep.s3.unwrap_or(0) as usize,
            s4: ep.s4.unwrap_or(0) as usize,
            h1: ep
                .h1
                .filter(|r| !r.is_zero())
                .unwrap_or(UintRangeField::single(MSG_INITIATION_TYPE)),
            h2: ep
                .h2
                .filter(|r| !r.is_zero())
                .unwrap_or(UintRangeField::single(MSG_RESPONSE_TYPE)),
            h3: ep
                .h3
                .filter(|r| !r.is_zero())
                .unwrap_or(UintRangeField::single(MSG_COOKIE_REPLY_TYPE)),
            h4: ep
                .h4
                .filter(|r| !r.is_zero())
                .unwrap_or(UintRangeField::single(MSG_TRANSPORT_TYPE)),
            ipackets: Vec::new(),
            header_protection_key: None,
            header_protection_cipher: None,
            content_padding_addition: ep
                .content_padding_addition
                .unwrap_or(UintRangeField::single(0)),
            random_trailers: ep.random_trailers,
            disable_cookies: ep.disable_cookies,
            rekey_after_time: ep
                .rekey_after_time
                .filter(|r| !r.is_zero())
                .unwrap_or(UintRangeField::single(DEFAULT_REKEY_AFTER_TIME_SECS)),
            rekey_timeout: ep
                .rekey_timeout
                .filter(|r| !r.is_zero())
                .unwrap_or(UintRangeField::single(DEFAULT_REKEY_TIMEOUT_SECS)),
            reject_after_time: ep
                .reject_after_time
                .filter(|r| !r.is_zero())
                .unwrap_or(UintRangeField::single(DEFAULT_REJECT_AFTER_TIME_SECS)),
            keepalive_timeout: ep
                .keepalive_timeout
                .filter(|r| !r.is_zero())
                .unwrap_or(UintRangeField::single(DEFAULT_KEEPALIVE_TIMEOUT_SECS)),
            max_handshake_attempts: ep
                .max_handshake_attempts
                .filter(|r| !r.is_zero())
                .unwrap_or(UintRangeField::single(DEFAULT_MAX_HANDSHAKE_ATTEMPTS)),
            reserved: ep.reserved.map(|r| r.0),
        };
        if cfg.jc > 128 {
            bail!(
                "{} '{}' jc={} exceeds maximum allowed 128",
                ep.endpoint_type,
                ep.tag,
                cfg.jc
            );
        }
        if cfg.jc > 0 && (cfg.jmin > cfg.jmax || cfg.jmax > 1450) {
            bail!(
                "{} '{}' invalid junk size bounds jmin={} jmax={} (must satisfy jmin <= jmax <= 1450)",
                ep.endpoint_type,
                ep.tag,
                cfg.jmin,
                cfg.jmax
            );
        }
        for (name, s) in [
            ("s1", cfg.s1),
            ("s2", cfg.s2),
            ("s3", cfg.s3),
            ("s4", cfg.s4),
        ] {
            if s > 1280 {
                bail!(
                    "{} '{}' {name}={s} exceeds maximum allowed 1280",
                    ep.endpoint_type,
                    ep.tag
                );
            }
        }
        let hs = [
            ("h1", cfg.h1),
            ("h2", cfg.h2),
            ("h3", cfg.h3),
            ("h4", cfg.h4),
        ];
        for (name, r) in hs {
            if r.min == 0 {
                bail!(
                    "{} '{}' {name} range must be >= 1",
                    ep.endpoint_type,
                    ep.tag
                );
            }
        }
        for i in 0..hs.len() {
            for j in (i + 1)..hs.len() {
                if hs[i].1.overlaps(hs[j].1) {
                    bail!(
                        "{} '{}' {} and {} ranges overlap",
                        ep.endpoint_type,
                        ep.tag,
                        hs[i].0,
                        hs[j].0
                    );
                }
            }
        }
        for (name, r) in [
            ("content_padding_addition", cfg.content_padding_addition),
            ("rekey_after_time", cfg.rekey_after_time),
            ("rekey_timeout", cfg.rekey_timeout),
            ("reject_after_time", cfg.reject_after_time),
            ("keepalive_timeout", cfg.keepalive_timeout),
            ("max_handshake_attempts", cfg.max_handshake_attempts),
        ] {
            if r.max > u32::from(u16::MAX) {
                bail!(
                    "{} '{}' {name} max={} exceeds {}",
                    ep.endpoint_type,
                    ep.tag,
                    r.max,
                    u16::MAX
                );
            }
        }
        if let Some(hpk_str) = ep
            .header_protection_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let key = Zeroizing::new(decode_wg_key(hpk_str).with_context(|| {
                format!(
                    "{} '{}' invalid header_protection_key",
                    ep.endpoint_type, ep.tag
                )
            })?);
            if cfg.s1 < HEADER_CIPHER_NONCE_SIZE
                || cfg.s2 < HEADER_CIPHER_NONCE_SIZE
                || cfg.s3 < HEADER_CIPHER_NONCE_SIZE
                || cfg.s4 < HEADER_CIPHER_NONCE_SIZE
            {
                bail!(
                    "{} '{}': header_protection_key requires s1..s4 >= {HEADER_CIPHER_NONCE_SIZE}",
                    ep.endpoint_type,
                    ep.tag
                );
            }
            cfg.header_protection_cipher = Some(awgm_crypto::ChaCha20HeaderKey::new(&key));
            cfg.header_protection_key = Some(key);
        }
        for spec_opt in [&ep.i1, &ep.i2, &ep.i3, &ep.i4, &ep.i5] {
            if let Some(spec) = spec_opt.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                let chain = CpsChain::parse(spec)?;
                if !chain.tags.is_empty() {
                    cfg.ipackets.push(chain);
                }
            }
        }
        Ok(cfg)
    }

    fn pick_msg_type(
        &self,
        std_type: u32,
        range: UintRangeField,
        peer_reserved: Option<[u8; 3]>,
    ) -> u32 {
        let res = peer_reserved.or(self.reserved);
        if let Some([r0, r1, r2]) = res
            && range == UintRangeField::single(std_type)
        {
            return u32::from_le_bytes([std_type as u8, r0, r1, r2]);
        }
        pick_range(range)
    }

    fn pick_msg_type_with_rng(
        &self,
        std_type: u32,
        range: UintRangeField,
        peer_reserved: Option<[u8; 3]>,
        rng: &mut FastCsprng,
    ) -> u32 {
        let res = peer_reserved.or(self.reserved);
        if let Some([r0, r1, r2]) = res
            && range == UintRangeField::single(std_type)
        {
            return u32::from_le_bytes([std_type as u8, r0, r1, r2]);
        }
        rng.pick_range(range)
    }

    fn matches_msg_type(
        &self,
        std_type: u32,
        range: UintRangeField,
        raw: u32,
        has_reserved: bool,
    ) -> bool {
        if range.contains(raw) {
            return true;
        }
        if has_reserved && range == UintRangeField::single(std_type) {
            return (raw & 0xff) == std_type;
        }
        false
    }

    fn init_header_cipher(&self, pkt: &[u8]) -> Option<ChaCha20> {
        let hpk: &[u8; 32] = self.header_protection_key.as_deref()?;
        if pkt.len() < HEADER_CIPHER_NONCE_SIZE {
            return None;
        }
        Some(ChaCha20::new(
            hpk.into(),
            pkt[..HEADER_CIPHER_NONCE_SIZE].into(),
        ))
    }

    /// Ensures `header_protection_cipher` is pre-expanded when `header_protection_key` is set.
    fn ensure_header_cipher(&mut self) {
        if self.header_protection_cipher.is_none()
            && let Some(hpk) = self.header_protection_key.as_deref()
        {
            self.header_protection_cipher = Some(awgm_crypto::ChaCha20HeaderKey::new(hpk));
        }
    }

    /// Computes a single 16-byte AWG 3.x ChaCha20 header-protection mask for `nonce`.
    #[inline]
    fn header_mask16(&self, nonce: &[u8; HEADER_CIPHER_NONCE_SIZE]) -> Option<[u8; 16]> {
        if let Some(ref cipher) = self.header_protection_cipher {
            return Some(cipher.mask16(nonce));
        }
        let hpk = self.header_protection_key.as_deref()?;
        Some(awgm_crypto::ChaCha20HeaderKey::new(hpk).mask16(nonce))
    }

    /// Computes 4 independent 16-byte AWG 3.x ChaCha20 header-protection masks in parallel
    /// (4-way ARMv8 NEON SIMD on `aarch64`, scalar fallback elsewhere).
    #[cfg(target_arch = "aarch64")]
    #[inline]
    fn header_mask16_x4(
        &self,
        nonces: &[[u8; HEADER_CIPHER_NONCE_SIZE]; 4],
    ) -> Option<[[u8; 16]; 4]> {
        if let Some(ref cipher) = self.header_protection_cipher {
            return Some(cipher.mask16_x4(nonces));
        }
        let hpk = self.header_protection_key.as_deref()?;
        Some(awgm_crypto::ChaCha20HeaderKey::new(hpk).mask16_x4(nonces))
    }

    /// XORs `dst` with the AWG 3.0 header-protection ChaCha20 keystream derived from
    /// `pkt[..12]`, using MIPS32r2 ASM on `mipsel` and pre-expanded single-block ChaCha20 elsewhere.
    #[inline]
    fn apply_header_mask(&self, pkt: &[u8], dst: &mut [u8]) {
        let Some(nonce_slice) = pkt.get(..HEADER_CIPHER_NONCE_SIZE) else {
            return;
        };
        let nonce: &[u8; HEADER_CIPHER_NONCE_SIZE] = nonce_slice.try_into().unwrap();
        if dst.len() == MSG_TRANSPORT_HEADER_SIZE {
            let Some(mask) = self.header_mask16(nonce) else {
                return;
            };
            for (b, m) in dst.iter_mut().zip(mask.iter()) {
                *b ^= *m;
            }
            return;
        }
        let Some(hpk) = self.header_protection_key.as_deref() else {
            return;
        };
        awgm_crypto::chacha20_xor_bytes(dst, hpk, 0, nonce);
    }

    fn probe_type(
        &self,
        pkt: &[u8],
        kind: WgMsgKind,
        type_hash: [u8; 4],
        has_reserved: bool,
    ) -> bool {
        let (padding, range, std_type, msg_size, is_transport) = match kind {
            #[cfg(test)]
            WgMsgKind::Init => (
                self.s1,
                self.h1,
                MSG_INITIATION_TYPE,
                MSG_INITIATION_SIZE,
                false,
            ),
            WgMsgKind::Response => (
                self.s2,
                self.h2,
                MSG_RESPONSE_TYPE,
                MSG_RESPONSE_SIZE,
                false,
            ),
            WgMsgKind::Cookie => (
                self.s3,
                self.h3,
                MSG_COOKIE_REPLY_TYPE,
                MSG_COOKIE_REPLY_SIZE,
                false,
            ),
            WgMsgKind::Transport => (
                self.s4,
                self.h4,
                MSG_TRANSPORT_TYPE,
                MSG_TRANSPORT_MIN_SIZE,
                true,
            ),
        };
        let size = pkt.len();
        let Some(expected) = padding.checked_add(msg_size) else {
            return false;
        };
        let len_ok = if is_transport {
            size >= expected
        } else {
            size == expected || (self.random_trailers && size > expected)
        };
        if !len_ok || padding.checked_add(4).is_none_or(|end| size < end) {
            return false;
        }
        let raw_bytes = [
            pkt[padding] ^ type_hash[0],
            pkt[padding + 1] ^ type_hash[1],
            pkt[padding + 2] ^ type_hash[2],
            pkt[padding + 3] ^ type_hash[3],
        ];
        let wire_type = u32::from_le_bytes(raw_bytes);
        self.matches_msg_type(std_type, range, wire_type, has_reserved)
    }

    /// Decrypts a fixed-size handshake/cookie candidate into `out` without mutating `raw`,
    /// so a failed MAC1/cookie match under `random_trailers = true` can cleanly fall through
    /// to transport decryption at offset `s4`.
    fn decrypt_fixed_copy(&self, raw: &[u8], padding: usize, out: &mut [u8]) {
        let msg_size = out.len();
        out.copy_from_slice(&raw[padding..padding + msg_size]);
        if let Some(mut cip) = self.init_header_cipher(raw) {
            cip.apply_keystream(out);
        }
    }

    /// Exact port of `amneziawg-go` `DeterminePacketTypeAndPadding` (`device/receive.go:605-659`).
    #[cfg(test)]
    fn classify_incoming(
        &self,
        pkt: &[u8],
        type_hash: [u8; 4],
        has_reserved: bool,
    ) -> Option<(usize, u32, usize)> {
        if self.probe_type(pkt, WgMsgKind::Init, type_hash, has_reserved) {
            Some((MSG_INITIATION_SIZE, MSG_INITIATION_TYPE, self.s1))
        } else if self.probe_type(pkt, WgMsgKind::Response, type_hash, has_reserved) {
            Some((MSG_RESPONSE_SIZE, MSG_RESPONSE_TYPE, self.s2))
        } else if self.probe_type(pkt, WgMsgKind::Cookie, type_hash, has_reserved) {
            Some((MSG_COOKIE_REPLY_SIZE, MSG_COOKIE_REPLY_TYPE, self.s3))
        } else if self.probe_type(pkt, WgMsgKind::Transport, type_hash, has_reserved) {
            Some((MSG_TRANSPORT_MIN_SIZE, MSG_TRANSPORT_TYPE, self.s4))
        } else {
            None
        }
    }

    fn build_junk_packets(&self) -> Vec<Vec<u8>> {
        let mut out = Vec::with_capacity(self.jc as usize);
        let span = self.jmax.saturating_sub(self.jmin);
        for _ in 0..self.jc {
            let len = if span > 0 {
                self.jmin + rand_below(span)
            } else {
                self.jmin
            };
            let mut buf = vec![0u8; len];
            let _ = random_bytes(&mut buf);
            out.push(buf);
        }
        out
    }

    fn handshake_trailer_len(&self, packet_size: usize, udp_window: usize) -> usize {
        if !self.random_trailers || udp_window <= packet_size {
            return 0;
        }
        rand_below(udp_window - packet_size)
    }

    fn transport_padding_len_with_rng(
        &self,
        plaintext_len: usize,
        mtu: usize,
        udp_window: usize,
        rng: &mut FastCsprng,
    ) -> usize {
        let pkt_size = plaintext_len + MSG_TRANSPORT_MIN_SIZE + self.s4;
        if !self.content_padding_addition.is_zero() {
            if udp_window <= pkt_size {
                return 0;
            }
            let add = rng.pick_range(self.content_padding_addition) as usize;
            return add.min(udp_window - pkt_size);
        }
        if self.random_trailers {
            if udp_window <= pkt_size {
                return 0;
            }
            return rng.rand_below(udp_window - pkt_size);
        }
        wg_calculate_padding_size(plaintext_len, mtu)
    }
}

fn wg_calculate_padding_size(packet_size: usize, mtu: usize) -> usize {
    let mut last_unit = packet_size;
    if mtu == 0 {
        return ((last_unit + PADDING_MULTIPLE - 1) & !(PADDING_MULTIPLE - 1)) - last_unit;
    }
    if last_unit > mtu {
        last_unit %= mtu;
    }
    let mut padded = (last_unit + PADDING_MULTIPLE - 1) & !(PADDING_MULTIPLE - 1);
    if padded > mtu {
        padded = mtu;
    }
    padded.saturating_sub(last_unit)
}

// ---- Peer State & Symmetric Session Keypairs ----

#[derive(Clone)]
struct PeerConfig {
    endpoint_target: TargetAddr,
    public_key: [u8; 32],
    preshared_key: [u8; 32],
    allowed_ips: Vec<IpNet>,
    persistent_keepalive: UintRangeField,
    reserved: Option<[u8; 3]>,
}

impl std::fmt::Debug for PeerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerConfig")
            .field("endpoint_target", &self.endpoint_target)
            .field("public_key", &self.public_key)
            .field("preshared_key", &"<redacted>")
            .field("allowed_ips", &self.allowed_ips)
            .field("persistent_keepalive", &self.persistent_keepalive)
            .field("reserved", &self.reserved)
            .finish()
    }
}

impl Drop for PeerConfig {
    fn drop(&mut self) {
        self.preshared_key.zeroize();
    }
}

struct PendingHandshake {
    local_index: u32,
    local_ephemeral: [u8; 32],
    chain_key: [u8; 32],
    hash: [u8; 32],
    last_mac1: [u8; 16],
}

impl Drop for PendingHandshake {
    fn drop(&mut self) {
        self.local_ephemeral.zeroize();
        self.chain_key.zeroize();
        self.hash.zeroize();
        self.last_mac1.zeroize();
    }
}

struct SessionKeypair {
    local_index: u32,
    remote_index: u32,
    send_cipher: AeadCipher,
    recv_cipher: AeadCipher,
    send_nonce: PortableAtomicU64,
    replay: StdMutex<ReplayFilter>,
    created: Instant,
    rekey_after: Duration,
    reject_after: Duration,
    rekey_triggered: AtomicBool,
    rekey_notified: AtomicBool,
    rekey_needed: AtomicBool,
}

impl SessionKeypair {
    #[inline]
    fn is_expired_at(&self, now: Instant) -> bool {
        self.send_nonce.load(Ordering::Relaxed) >= REJECT_AFTER_MESSAGES
            || now.saturating_duration_since(self.created) >= self.reject_after
    }

    #[inline]
    fn is_expired(&self) -> bool {
        self.is_expired_at(Instant::now())
    }

    #[inline]
    fn should_rekey_at(&self, now: Instant) -> bool {
        !self.is_expired_at(now)
            && !self.rekey_triggered.load(Ordering::Relaxed)
            && (self.send_nonce.load(Ordering::Relaxed) >= REKEY_AFTER_MESSAGES
                || now.saturating_duration_since(self.created) >= self.rekey_after)
    }

    #[inline]
    fn should_rekey(&self) -> bool {
        self.should_rekey_at(Instant::now())
    }

    #[inline]
    fn next_send_nonce_at(&self, now: Instant) -> Option<u64> {
        if now.saturating_duration_since(self.created) >= self.reject_after {
            return None;
        }
        self.send_nonce
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n < REJECT_AFTER_MESSAGES).then_some(n + 1)
            })
            .ok()
    }

    #[cfg(test)]
    #[inline]
    fn next_send_nonce(&self) -> Option<u64> {
        self.next_send_nonce_at(Instant::now())
    }
}

/// Lock-free per-peer hot-path telemetry shared across TX, RX, and Control tasks.
struct PeerActivity {
    udp_window: AtomicUsize,
    last_any_sent_sec: AtomicU32,
    needs_passive_ka: AtomicBool,
}

impl PeerActivity {
    fn new() -> Self {
        Self {
            udp_window: AtomicUsize::new(DEFAULT_UDP_WINDOW),
            last_any_sent_sec: AtomicU32::new(0),
            needs_passive_ka: AtomicBool::new(false),
        }
    }

    #[inline]
    fn observe_udp_window(&self, obs: usize) -> usize {
        let cur = self.udp_window.load(Ordering::Relaxed);
        if obs > cur {
            self.udp_window.fetch_max(obs, Ordering::Relaxed).max(obs)
        } else {
            cur
        }
    }

    #[inline]
    fn note_sent(&self, now_sec: u32) {
        if self.last_any_sent_sec.load(Ordering::Relaxed) != now_sec {
            self.last_any_sent_sec.store(now_sec, Ordering::Relaxed);
        }
        if self.needs_passive_ka.load(Ordering::Relaxed) {
            self.needs_passive_ka.store(false, Ordering::Relaxed);
        }
    }

    #[inline]
    fn note_recv(&self, arm_passive_ka: bool) {
        if arm_passive_ka && !self.needs_passive_ka.load(Ordering::Relaxed) {
            self.needs_passive_ka.store(true, Ordering::Relaxed);
        }
    }
}

struct PeerState {
    cfg: PeerConfig,
    precomputed_ss: Zeroizing<[u8; 32]>,
    mac1_key: [u8; 32],
    cookie_key: [u8; 32],
    resolved_addrs: Vec<SocketAddr>,
    addr_idx: usize,
    dns_in_flight: bool,
    rehandshake_on_dns: bool,
    rehandshake_on_transport: bool,
    next_dns_retry: Option<Instant>,
    dns_backoff: Duration,
    pending_hs: Option<PendingHandshake>,
    current: Option<Arc<SessionKeypair>>,
    previous: Option<Arc<SessionKeypair>>,
    cookie: Option<([u8; 16], Instant)>,
    staged: VecDeque<Vec<u8>>,
    activity: Arc<PeerActivity>,
    last_hs_sent: Option<Instant>,
    hs_emit_abort: Option<tokio::task::AbortHandle>,
    hs_retry_delay: Duration,
    hs_attempts: u32,
    max_hs_attempts: u32,
    keepalive_deadline: Option<Instant>,
    passive_ka_interval_secs: u64,
    next_persistent_keepalive: Option<Instant>,
    persistent_ka_interval_secs: u64,
}

impl Drop for PeerState {
    fn drop(&mut self) {
        if let Some(h) = self.hs_emit_abort.take() {
            h.abort();
        }
        self.mac1_key.zeroize();
        self.cookie_key.zeroize();
        if let Some((c, _)) = self.cookie.as_mut() {
            c.zeroize();
        }
    }
}

impl PeerState {
    fn new(local_priv: &[u8; 32], cfg: PeerConfig, obf: &AwgObfConfig) -> Result<Self> {
        let precomputed_ss = x25519_shared(local_priv, &cfg.public_key)?;
        let mac1_key = blake2s256_pair(WG_LABEL_MAC1, &cfg.public_key);
        let cookie_key = blake2s256_pair(WG_LABEL_COOKIE, &cfg.public_key);
        let (next_persistent_keepalive, persistent_ka_interval_secs) =
            if !cfg.persistent_keepalive.is_zero() {
                (
                    Some(Instant::now()),
                    u64::from(pick_range(cfg.persistent_keepalive).max(1)),
                )
            } else {
                (None, 0)
            };
        let initial_addrs = match &cfg.endpoint_target {
            TargetAddr::Ip(sa) => vec![*sa],
            TargetAddr::Domain(h, p) => h
                .trim()
                .trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<IpAddr>()
                .ok()
                .map(|ip| vec![SocketAddr::new(ip, *p)])
                .unwrap_or_default(),
        };
        Ok(Self {
            cfg,
            precomputed_ss,
            mac1_key,
            cookie_key,
            resolved_addrs: initial_addrs,
            addr_idx: 0,
            dns_in_flight: false,
            rehandshake_on_dns: false,
            rehandshake_on_transport: false,
            next_dns_retry: None,
            dns_backoff: Duration::from_secs(1),
            pending_hs: None,
            current: None,
            previous: None,
            cookie: None,
            staged: VecDeque::with_capacity(32),
            activity: Arc::new(PeerActivity::new()),
            last_hs_sent: None,
            hs_emit_abort: None,
            hs_retry_delay: Duration::from_secs(u64::from(pick_range(obf.rekey_timeout).max(1))),
            hs_attempts: 0,
            max_hs_attempts: pick_range(obf.max_handshake_attempts).max(1),
            keepalive_deadline: None,
            passive_ka_interval_secs: 0,
            next_persistent_keepalive,
            persistent_ka_interval_secs,
        })
    }

    fn current_addr(&self, transport: &WgTransport) -> Option<SocketAddr> {
        if self.resolved_addrs.is_empty() {
            return None;
        }
        for offset in 0..self.resolved_addrs.len() {
            let idx = (self.addr_idx + offset) % self.resolved_addrs.len();
            let sa = self.resolved_addrs[idx];
            if transport.supports_addr_family(sa) {
                return Some(sa);
            }
        }
        None
    }

    fn set_active_addr(&mut self, addr: SocketAddr) {
        const MAX_RESOLVED_ADDRS: usize = 8;
        if let Some(pos) = self.resolved_addrs.iter().position(|&a| a == addr) {
            self.addr_idx = pos;
        } else if self.resolved_addrs.len() >= MAX_RESOLVED_ADDRS {
            // Replace the most-recent roamed slot while keeping configured/DNS endpoints at the tail
            // reachable within `max_hs_attempts` retries.
            self.resolved_addrs[0] = addr;
            self.addr_idx = 0;
        } else {
            self.resolved_addrs.insert(0, addr);
            self.addr_idx = 0;
        }
    }

    fn matches_session_index(&self, local_index: u32) -> bool {
        self.current
            .as_ref()
            .is_some_and(|kp| kp.local_index == local_index)
            || self
                .previous
                .as_ref()
                .is_some_and(|kp| kp.local_index == local_index)
    }

    fn rotate_addr(&mut self) {
        if self.resolved_addrs.len() > 1 {
            self.addr_idx = (self.addr_idx + 1) % self.resolved_addrs.len();
        }
    }

    fn active_cookie(&self, disable_cookies: bool) -> Option<[u8; 16]> {
        if disable_cookies {
            return None;
        }
        self.cookie
            .and_then(|(c, ts)| (ts.elapsed() < COOKIE_LIFETIME).then_some(c))
    }

    fn is_active_or_waiting(&self, now: Instant) -> bool {
        self.current.is_some()
            || self.pending_hs.is_some()
            || self.rehandshake_on_transport
            || self.rehandshake_on_dns
            || !self.staged.is_empty()
            || self.next_persistent_keepalive.is_some_and(|t| now >= t)
    }

    fn needs_handshake(&self) -> bool {
        match &self.current {
            None => true,
            Some(kp) => kp.is_expired(),
        }
    }

    fn should_rekey(&self) -> bool {
        self.current.as_ref().is_some_and(|kp| kp.should_rekey())
    }

    fn rekey_requested(&self) -> bool {
        self.current
            .as_ref()
            .is_some_and(|kp| kp.should_rekey() && kp.rekey_needed.load(Ordering::Relaxed))
    }

    /// Prepare peer state for starting or re-issuing a handshake when a transport becomes ready.
    /// Resets `hs_attempts` only when starting a brand-new handshake sequence (neither waiting
    /// on a transport reconnect/dial via `want_rehs` nor carrying an in-flight `pending_hs`), so
    /// detour dial retries and reconnects preserve the retry budget and still exhaust cleanly.
    fn prepare_transport_handshake(
        &mut self,
        want_rehs: bool,
        obf: &AwgObfConfig,
        rng: &mut FastCsprng,
    ) {
        let starting_fresh = !want_rehs && self.pending_hs.is_none();
        if let Some(h) = self.hs_emit_abort.take() {
            h.abort();
        }
        self.pending_hs = None;
        if starting_fresh {
            self.hs_attempts = 0;
            self.max_hs_attempts = rng.pick_range(obf.max_handshake_attempts).max(1);
        }
    }

    /// Cleanly abandon an exhausted handshake sequence, dropping queued packets and clearing
    /// cached DNS addresses for domain peers so the next traffic wave triggers a fresh lookup.
    fn exhaust_handshake(&mut self, tag: &str) {
        log::warn!(
            "WG '{tag}': handshake attempts exhausted for peer {}",
            self.cfg.endpoint_target
        );
        if let Some(h) = self.hs_emit_abort.take() {
            h.abort();
        }
        self.pending_hs = None;
        self.rehandshake_on_transport = false;
        self.rehandshake_on_dns = false;
        self.staged.clear();
        self.hs_attempts = 0;
        if let Some(kp) = self.current.as_ref() {
            kp.rekey_needed.store(false, Ordering::Relaxed);
            kp.rekey_triggered.store(false, Ordering::Relaxed);
            kp.rekey_notified.store(false, Ordering::Relaxed);
            if kp.is_expired() {
                self.current = None;
            }
        }
        if matches!(self.cfg.endpoint_target, TargetAddr::Domain(_, _)) {
            self.resolved_addrs.clear();
            self.addr_idx = 0;
        }
    }

    /// Decide the periodic handshake maintenance action for the 500ms control tick:
    /// - `0`: no action
    /// - `1`: handshake attempts exhausted
    /// - `2`: retransmit handshake initiation (rotate endpoint)
    /// - `3`: schedule DNS resolution for waiting traffic
    /// - `4`: initiate rekey
    /// - `5`: initiate fresh handshake for queued `staged` packets once `needs_handshake()` is true
    /// - `6`: re-emit handshake immediately when `rehandshake_on_transport` rotated onto an already-ready transport
    ///
    /// While `rehandshake_on_transport` is set and the transport is not yet ready for the peer's
    /// current address, `detour_ctrl` owns the dial/backoff lifecycle; skipping retransmit/exhaustion
    /// prevents 500ms tick thrashing on slow non-mux dials and prevents burning `hs_attempts` during
    /// detour reconnect backoff.
    fn tick_hs_action(&self, transport: &WgTransport, now: Instant) -> u8 {
        if self.rehandshake_on_transport {
            if self
                .current_addr(transport)
                .is_some_and(|a| transport.is_ready_for(a))
            {
                6u8
            } else {
                0u8
            }
        } else if self.pending_hs.is_some()
            && let Some(last_sent) = self.last_hs_sent
            && now.duration_since(last_sent) >= self.hs_retry_delay
        {
            if self.hs_attempts >= self.max_hs_attempts {
                1u8
            } else {
                2u8
            }
        } else if self.pending_hs.is_none()
            && (!self.staged.is_empty() || self.rekey_requested())
            && self.current_addr(transport).is_none()
        {
            3u8
        } else if self.pending_hs.is_none()
            && self.rekey_requested()
            && self.current_addr(transport).is_some()
        {
            4u8
        } else if self.pending_hs.is_none()
            && !self.staged.is_empty()
            && self.needs_handshake()
            && self.current_addr(transport).is_some()
        {
            5u8
        } else {
            0u8
        }
    }

    fn build_handshake_initiation(
        &mut self,
        local_pub: &[u8; 32],
        clock: &mut Tai64nClock,
        obf: &AwgObfConfig,
    ) -> Result<Vec<u8>> {
        let (ck_init, mut hash) = initial_noise_state();
        let mut ck = Zeroizing::new(ck_init);
        hash = blake2s256_pair(&hash, &self.cfg.public_key);

        let e_priv = StaticSecret::random_from_rng(OsRng);
        let e_pub = PublicKey::from(&e_priv).to_bytes();
        let mut e_priv_bytes = Zeroizing::new(e_priv.to_bytes());

        ck = kdf1(&ck, &e_pub);
        hash = blake2s256_pair(&hash, &e_pub);

        let ss_ephem = x25519_shared(&e_priv_bytes, &self.cfg.public_key)?;
        let (ck_next, k1) = kdf2(&ck, &ss_ephem[..]);
        ck = ck_next;

        let mut enc_static = [0u8; 48];
        enc_static[..32].copy_from_slice(local_pub);
        let tag1 = AeadCipher::new_chacha20_poly1305(&k1)
            .seal_in_place_detached(&[0u8; 12], &hash, &mut enc_static[..32])
            .map_err(|_| anyhow::anyhow!("WG initiation static encrypt failed"))?;
        enc_static[32..48].copy_from_slice(&tag1);
        hash = blake2s256_pair(&hash, &enc_static);

        let (ck_next, k2) = kdf2(&ck, &self.precomputed_ss[..]);
        ck = ck_next;

        let ts = clock.now();
        let mut enc_ts = [0u8; 28];
        enc_ts[..12].copy_from_slice(&ts);
        let tag2 = AeadCipher::new_chacha20_poly1305(&k2)
            .seal_in_place_detached(&[0u8; 12], &hash, &mut enc_ts[..12])
            .map_err(|_| anyhow::anyhow!("WG initiation timestamp encrypt failed"))?;
        enc_ts[12..28].copy_from_slice(&tag2);
        hash = blake2s256_pair(&hash, &enc_ts);

        let mut local_index = rand_u32();
        if local_index == 0 {
            local_index = 1;
        }
        let warp_reserved = if obf.h1 == UintRangeField::single(MSG_INITIATION_TYPE) {
            self.cfg.reserved.or(obf.reserved)
        } else {
            None
        };
        let msg_type = if warp_reserved.is_some() {
            MSG_INITIATION_TYPE
        } else {
            obf.pick_msg_type(MSG_INITIATION_TYPE, obf.h1, self.cfg.reserved)
        };

        let trailer_len = obf.handshake_trailer_len(
            obf.s1 + MSG_INITIATION_SIZE,
            self.activity.udp_window.load(Ordering::Relaxed),
        );
        let mut wire = vec![0u8; obf.s1 + MSG_INITIATION_SIZE + trailer_len];
        if obf.s1 > 0 {
            random_bytes(&mut wire[..obf.s1])?;
        }
        let msg = &mut wire[obf.s1..obf.s1 + MSG_INITIATION_SIZE];
        msg[0..4].copy_from_slice(&msg_type.to_le_bytes());
        msg[4..8].copy_from_slice(&local_index.to_le_bytes());
        msg[8..40].copy_from_slice(&e_pub);
        msg[40..88].copy_from_slice(&enc_static);
        msg[88..116].copy_from_slice(&enc_ts);

        let mac1 = blake2s128_mac(&self.mac1_key, &msg[..116]);
        msg[116..132].copy_from_slice(&mac1);
        if let Some(cookie) = self.active_cookie(obf.disable_cookies) {
            let mac2 = blake2s128_mac(&cookie, &msg[..132]);
            msg[132..148].copy_from_slice(&mac2);
        } else {
            msg[132..148].fill(0);
        }
        // Cloudflare WARP overlays its 3-byte client_id onto bytes [1..4] AFTER MAC1/MAC2
        // (Cloudflare's edge zeroes bytes [1..4] before verifying standard WireGuard MACs).
        if let Some(res) = warp_reserved {
            msg[1..4].copy_from_slice(&res);
        }

        if let Some(mut cip) = obf.init_header_cipher(&wire) {
            cip.apply_keystream(&mut wire[obf.s1..obf.s1 + MSG_INITIATION_SIZE]);
        }
        if trailer_len > 0 {
            random_bytes(&mut wire[obf.s1 + MSG_INITIATION_SIZE..])?;
        }

        self.pending_hs = Some(PendingHandshake {
            local_index,
            local_ephemeral: std::mem::take(&mut *e_priv_bytes),
            chain_key: std::mem::take(&mut *ck),
            hash,
            last_mac1: mac1,
        });
        self.last_hs_sent = Some(Instant::now());
        let base_retry = u64::from(pick_range(obf.rekey_timeout).max(1)) * 1000;
        let jitter = u64::from(rand_u32() % 334);
        self.hs_retry_delay = Duration::from_millis(base_retry + jitter);

        Ok(wire)
    }

    fn consume_handshake_response(
        &mut self,
        local_priv: &[u8; 32],
        local_mac1_key: &[u8; 32],
        msg: &[u8],
        obf: &AwgObfConfig,
    ) -> bool {
        if msg.len() != MSG_RESPONSE_SIZE {
            return false;
        }
        let expected_mac1 = if obf.h2 == UintRangeField::single(MSG_RESPONSE_TYPE)
            && self.cfg.reserved.or(obf.reserved).is_some()
            && msg[1..4] != [0, 0, 0]
        {
            let mut normalized = [0u8; 60];
            normalized.copy_from_slice(&msg[..60]);
            normalized[1..4].fill(0);
            blake2s128_mac(local_mac1_key, &normalized)
        } else {
            blake2s128_mac(local_mac1_key, &msg[..60])
        };
        if !bool::from(expected_mac1.ct_eq(&msg[60..76])) {
            return false;
        }
        let sender_index = u32::from_le_bytes([msg[4], msg[5], msg[6], msg[7]]);
        let receiver_index = u32::from_le_bytes([msg[8], msg[9], msg[10], msg[11]]);

        let Some(hs) = self.pending_hs.as_ref() else {
            return false;
        };
        if hs.local_index != receiver_index {
            return false;
        }

        let mut remote_ephem = [0u8; 32];
        remote_ephem.copy_from_slice(&msg[12..44]);
        let mut enc_nothing = [0u8; 16];
        enc_nothing.copy_from_slice(&msg[44..60]);

        let mut hash = Zeroizing::new(blake2s256_pair(&hs.hash, &remote_ephem));
        let mut ck = kdf1(&hs.chain_key, &remote_ephem);

        let Ok(ss_ee) = x25519_shared(&hs.local_ephemeral, &remote_ephem) else {
            return false;
        };
        ck = kdf1(&ck, &ss_ee[..]);

        let Ok(ss_se) = x25519_shared(local_priv, &remote_ephem) else {
            return false;
        };
        ck = kdf1(&ck, &ss_se[..]);

        let (ck_next, tau, key) = kdf3(&ck, &self.cfg.preshared_key);
        ck = ck_next;
        *hash = blake2s256_pair(&hash[..], &tau[..]);

        let mut empty = [];
        if AeadCipher::new_chacha20_poly1305(&key)
            .open_in_place_detached(&[0u8; 12], &*hash, &mut empty, &enc_nothing)
            .is_err()
        {
            return false;
        }

        let (send_key, recv_key) = kdf2(&ck, &[]);
        let rekey_secs = u64::from(pick_range(obf.rekey_after_time).max(5));
        let reject_secs =
            u64::from(pick_range(obf.reject_after_time)).max(rekey_secs.saturating_add(10));

        let kp = Arc::new(SessionKeypair {
            local_index: hs.local_index,
            remote_index: sender_index,
            send_cipher: AeadCipher::new_chacha20_poly1305(&send_key),
            recv_cipher: AeadCipher::new_chacha20_poly1305(&recv_key),
            send_nonce: PortableAtomicU64::new(0),
            replay: StdMutex::new(ReplayFilter::new()),
            created: Instant::now(),
            rekey_after: Duration::from_secs(rekey_secs),
            reject_after: Duration::from_secs(reject_secs),
            rekey_triggered: AtomicBool::new(false),
            rekey_notified: AtomicBool::new(false),
            rekey_needed: AtomicBool::new(false),
        });
        self.previous = self.current.take();
        self.current = Some(kp);
        self.pending_hs = None;
        self.rehandshake_on_transport = false;
        self.rehandshake_on_dns = false;
        self.hs_attempts = 0;
        self.next_dns_retry = None;
        true
    }

    fn consume_cookie_reply(&mut self, msg: &[u8], disable_cookies: bool) -> bool {
        if disable_cookies || msg.len() != MSG_COOKIE_REPLY_SIZE {
            return false;
        }
        let receiver_index = u32::from_le_bytes([msg[4], msg[5], msg[6], msg[7]]);
        let Some(hs) = self.pending_hs.as_ref() else {
            return false;
        };
        if hs.local_index != receiver_index {
            return false;
        }
        let mut nonce24 = [0u8; 24];
        nonce24.copy_from_slice(&msg[8..32]);
        let mut buf = [0u8; 16];
        buf.copy_from_slice(&msg[32..48]);
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&msg[48..64]);

        if XChaCha20Poly1305::new((&self.cookie_key).into())
            .decrypt_in_place_detached((&nonce24).into(), &hs.last_mac1, &mut buf, (&tag).into())
            .is_err()
        {
            return false;
        }
        self.cookie = Some((buf, Instant::now()));
        true
    }

    fn encrypt_transport_with_rng(
        &mut self,
        plaintext: &[u8],
        mtu: usize,
        obf: &AwgObfConfig,
        rng: &mut FastCsprng,
        now_sec: u32,
    ) -> Result<Option<Vec<u8>>> {
        let Some(kp) = self.current.as_ref() else {
            return Ok(None);
        };
        let mut wire = Vec::with_capacity(
            obf.s4 + MSG_TRANSPORT_HEADER_SIZE + plaintext.len() + PADDING_MULTIPLE + AEAD_TAG_SIZE,
        );
        if !encrypt_transport_into(
            kp,
            plaintext,
            self.cfg.reserved,
            &self.activity,
            mtu,
            obf,
            rng,
            &mut wire,
        )? {
            return Ok(None);
        }
        self.activity.note_sent(now_sec);
        self.keepalive_deadline = None;
        if !self.cfg.persistent_keepalive.is_zero() {
            let secs = u64::from(rng.pick_range(self.cfg.persistent_keepalive).max(1));
            self.persistent_ka_interval_secs = secs;
            self.next_persistent_keepalive = Some(Instant::now() + Duration::from_secs(secs));
        }
        Ok(Some(wire))
    }
}

/// Zero-allocation transport packet encryption into a caller-provided reusable buffer `wire`.
/// Uses `FastCsprng` for AWG 3.x S4/HPK nonces, H4 range, and content padding (zero OS syscalls).
#[allow(clippy::too_many_arguments)]
fn encrypt_transport_into(
    kp: &SessionKeypair,
    plaintext: &[u8],
    peer_reserved: Option<[u8; 3]>,
    activity: &PeerActivity,
    mtu: usize,
    obf: &AwgObfConfig,
    rng: &mut FastCsprng,
    wire: &mut Vec<u8>,
) -> Result<bool> {
    encrypt_transport_into_at(
        kp,
        plaintext,
        peer_reserved,
        activity,
        mtu,
        obf,
        rng,
        wire,
        Instant::now(),
    )
}

#[allow(clippy::too_many_arguments)]
fn encrypt_transport_into_at(
    kp: &SessionKeypair,
    plaintext: &[u8],
    peer_reserved: Option<[u8; 3]>,
    activity: &PeerActivity,
    mtu: usize,
    obf: &AwgObfConfig,
    rng: &mut FastCsprng,
    wire: &mut Vec<u8>,
    now: Instant,
) -> Result<bool> {
    let Some(nonce_val) = kp.next_send_nonce_at(now) else {
        return Ok(false);
    };

    let obs_window = obf.s4 + MSG_TRANSPORT_MIN_SIZE + plaintext.len();
    let udp_window = activity.observe_udp_window(obs_window);
    let pad_len = obf.transport_padding_len_with_rng(plaintext.len(), mtu, udp_window, rng);
    let padded_plain_len = plaintext.len() + pad_len;
    let total_len = obf.s4 + MSG_TRANSPORT_HEADER_SIZE + padded_plain_len + AEAD_TAG_SIZE;

    wire.clear();
    wire.reserve(total_len);
    if obf.s4 > 0 {
        wire.resize(obf.s4, 0);
        rng.fill_bytes(&mut wire[..obf.s4]);
    }
    let msg_type = obf.pick_msg_type_with_rng(MSG_TRANSPORT_TYPE, obf.h4, peer_reserved, rng);
    let hdr_start = obf.s4;
    wire.extend_from_slice(&msg_type.to_le_bytes());
    wire.extend_from_slice(&kp.remote_index.to_le_bytes());
    wire.extend_from_slice(&nonce_val.to_le_bytes());
    let hdr_end = wire.len();

    let content_start = hdr_end;
    wire.extend_from_slice(plaintext);
    if pad_len > 0 {
        wire.resize(content_start + padded_plain_len, 0);
    }
    let content_end = wire.len();

    let mut aead_nonce = [0u8; 12];
    aead_nonce[4..12].copy_from_slice(&nonce_val.to_le_bytes());
    let tag = kp
        .send_cipher
        .seal_in_place_detached(&aead_nonce, &[], &mut wire[content_start..content_end])
        .map_err(|_| anyhow::anyhow!("WG transport encrypt failed"))?;
    wire.extend_from_slice(&tag);

    if obf.header_protection_key.is_some() && wire.len() >= HEADER_CIPHER_NONCE_SIZE {
        let mut nonce = [0u8; HEADER_CIPHER_NONCE_SIZE];
        nonce.copy_from_slice(&wire[..HEADER_CIPHER_NONCE_SIZE]);
        obf.apply_header_mask(&nonce, &mut wire[hdr_start..hdr_end]);
    }
    Ok(true)
}

#[cfg(any(not(target_os = "linux"), test))]
fn decrypt_transport_with_entry_at(
    peer: &PeerFastEntry,
    msg: &mut [u8],
    padding: usize,
    now: Instant,
) -> Option<(Option<Vec<u8>>, bool, u32)> {
    if msg.len() < MSG_TRANSPORT_MIN_SIZE {
        return None;
    }
    let receiver_index = u32::from_le_bytes([msg[4], msg[5], msg[6], msg[7]]);
    let counter = u64::from_le_bytes([
        msg[8], msg[9], msg[10], msg[11], msg[12], msg[13], msg[14], msg[15],
    ]);
    let (kp, is_current) = if let Some(cur) = peer.current.as_ref()
        && cur.local_index == receiver_index
    {
        (cur, true)
    } else if let Some(prev) = peer.previous.as_ref()
        && prev.local_index == receiver_index
    {
        (prev, false)
    } else {
        return None;
    };

    if now.saturating_duration_since(kp.created) >= kp.reject_after {
        return None;
    }

    let content_end = msg.len() - AEAD_TAG_SIZE;
    let mut tag = [0u8; AEAD_TAG_SIZE];
    tag.copy_from_slice(&msg[content_end..]);
    let mut aead_nonce = [0u8; 12];
    aead_nonce[4..12].copy_from_slice(&counter.to_le_bytes());

    if kp
        .recv_cipher
        .open_in_place_detached(
            &aead_nonce,
            &[],
            &mut msg[MSG_TRANSPORT_HEADER_SIZE..content_end],
            &tag,
        )
        .is_err()
    {
        return None;
    }
    {
        let mut replay = kp.replay.lock().unwrap_or_else(|e| e.into_inner());
        if !replay.validate_and_record(counter) {
            return None;
        }
    }

    let plain = &msg[MSG_TRANSPORT_HEADER_SIZE..content_end];
    let obs_window = padding + MSG_TRANSPORT_MIN_SIZE + plain.len();
    peer.activity.observe_udp_window(obs_window);

    let need_rekey = if is_current && kp.should_rekey_at(now) {
        kp.rekey_needed.store(true, Ordering::Relaxed);
        !kp.rekey_notified.swap(true, Ordering::Relaxed)
    } else {
        false
    };

    if plain.is_empty() || plain[0] == 0 {
        peer.activity.note_recv(false);
        return Some((None, need_rekey, receiver_index));
    }

    // Trim IPv4/IPv6 packet to exact IP length (stripping WG/AWG trailing zero padding)
    // and enforce peer AllowedIPs source filter.
    let (trimmed, src_ip) = match plain[0] >> 4 {
        4 => {
            if plain.len() < 20 {
                peer.activity.note_recv(false);
                return Some((None, need_rekey, receiver_index));
            }
            let total_len = u16::from_be_bytes([plain[2], plain[3]]) as usize;
            if total_len < 20 || total_len > plain.len() {
                peer.activity.note_recv(false);
                return Some((None, need_rekey, receiver_index));
            }
            let src = IpAddr::V4(Ipv4Addr::new(plain[12], plain[13], plain[14], plain[15]));
            (&plain[..total_len], src)
        }
        6 => {
            if plain.len() < 40 {
                peer.activity.note_recv(false);
                return Some((None, need_rekey, receiver_index));
            }
            let payload_len = u16::from_be_bytes([plain[4], plain[5]]) as usize;
            let total_len = 40 + payload_len;
            if total_len > plain.len() {
                peer.activity.note_recv(false);
                return Some((None, need_rekey, receiver_index));
            }
            let mut src_b = [0u8; 16];
            src_b.copy_from_slice(&plain[8..24]);
            let src = IpAddr::V6(Ipv6Addr::from(src_b));
            (&plain[..total_len], src)
        }
        _ => {
            peer.activity.note_recv(false);
            return Some((None, need_rekey, receiver_index));
        }
    };

    if peer.matches_allowed_ip(src_ip).is_none() {
        peer.activity.note_recv(false);
        return Some((None, need_rekey, receiver_index));
    }

    peer.activity.note_recv(true);
    Some((
        Some(awgm_proto::take_l3_pkt_buf(trimmed)),
        need_rekey,
        receiver_index,
    ))
}

// ---- WireGuard / AmneziaWG Outbound ----

struct WgRuntime {
    stack: Arc<VirtualIpStack>,
    l3_hub: Arc<L3Hub>,
    _engine_guard: EngineAbortGuard,
}

struct EngineAbortGuard([tokio::task::JoinHandle<()>; 3]);

impl Drop for EngineAbortGuard {
    fn drop(&mut self) {
        for h in &self.0 {
            h.abort();
        }
    }
}

/// Pure-Rust WireGuard + AmneziaWG (1.0 / 1.5 / 2.0 / 3.0 / 3.1) userspace outbound/endpoint.
pub struct WireGuardOutbound {
    tag: String,
    kind: &'static str,
    local_priv: [u8; 32],
    local_pub: [u8; 32],
    ip_cfg: VirtualIpConfig,
    obf: AwgObfConfig,
    peers: Arc<StdRwLock<Vec<PeerConfig>>>,
    dial_opts: DialOptions,
    net_epoch: Arc<AtomicU32>,
    swap_epoch: Arc<AtomicU32>,
    net_change: Arc<Notify>,
    runtime: Mutex<Option<Arc<WgRuntime>>>,
}

impl Drop for WireGuardOutbound {
    fn drop(&mut self) {
        self.local_priv.zeroize();
    }
}

impl WireGuardOutbound {
    pub fn from_endpoint(ep: &EndpointConfig, dial_opts: DialOptions) -> Result<Self> {
        let kind: &'static str = if ep.endpoint_type == "awg" {
            "AmneziaWG"
        } else {
            "WireGuard"
        };

        let pk_str = ep.private_key.as_deref().ok_or_else(|| {
            anyhow::anyhow!("{} '{}' missing private_key", ep.endpoint_type, ep.tag)
        })?;
        let mut local_priv =
            Zeroizing::new(decode_wg_key(pk_str).with_context(|| {
                format!("{} '{}' invalid private_key", ep.endpoint_type, ep.tag)
            })?);
        let local_pub = PublicKey::from(&StaticSecret::from(*local_priv)).to_bytes();

        let mut local_v4 = None;
        let mut local_v6 = None;
        for a in &ep.address.0 {
            let (ip, pfx) = parse_ip_or_cidr(a)?;
            match ip {
                IpAddr::V4(v4) if local_v4.is_none() => local_v4 = Some((v4, pfx)),
                IpAddr::V6(v6) if local_v6.is_none() => local_v6 = Some((v6, pfx)),
                _ => {}
            }
        }
        if local_v4.is_none() && local_v6.is_none() {
            bail!(
                "{} '{}' requires at least one valid IPv4 or IPv6 local address",
                ep.endpoint_type,
                ep.tag
            );
        }

        let default_mtu = if dial_opts.detour.is_some() {
            DEFAULT_DETOUR_WG_MTU
        } else {
            DEFAULT_DIRECT_WG_MTU
        };
        let mtu = ep.mtu.unwrap_or(default_mtu).clamp(576, 9000) as usize;
        let obf = AwgObfConfig::from_endpoint(ep)?;

        let mut peers = Vec::new();
        if ep.peers.is_empty() {
            let host = ep
                .server
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    anyhow::anyhow!("{} '{}' missing server/peers", ep.endpoint_type, ep.tag)
                })?;
            let port = ep.server_port.filter(|&p| p != 0).ok_or_else(|| {
                anyhow::anyhow!("{} '{}' missing server_port", ep.endpoint_type, ep.tag)
            })?;
            let peer_pk_str = ep.peer_public_key.as_deref().ok_or_else(|| {
                anyhow::anyhow!("{} '{}' missing peer_public_key", ep.endpoint_type, ep.tag)
            })?;
            let public_key = decode_wg_key(peer_pk_str)?;
            let mut preshared_key = Zeroizing::new(
                match ep
                    .pre_shared_key
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    Some(s) => decode_wg_key(s)?,
                    None => [0u8; 32],
                },
            );
            peers.push(PeerConfig {
                endpoint_target: TargetAddr::from_host_port(host, port),
                public_key,
                preshared_key: std::mem::take(&mut *preshared_key),
                allowed_ips: vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()],
                persistent_keepalive: UintRangeField::single(0),
                reserved: ep.reserved.map(|r| r.0),
            });
        } else {
            for (idx, p) in ep.peers.iter().enumerate() {
                let public_key = decode_wg_key(&p.public_key).with_context(|| {
                    format!(
                        "{} '{}' peers[{idx}] invalid public_key",
                        ep.endpoint_type, ep.tag
                    )
                })?;
                let mut preshared_key = Zeroizing::new(
                    match p
                        .preshared_key
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        Some(s) => decode_wg_key(s).with_context(|| {
                            format!(
                                "{} '{}' peers[{idx}] invalid preshared_key",
                                ep.endpoint_type, ep.tag
                            )
                        })?,
                        None => [0u8; 32],
                    },
                );
                let (host, port) = if let Some(addr) = p
                    .address
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    && let Some(port) = p.port.filter(|&port| port != 0)
                {
                    (addr.to_string(), port)
                } else if let Some(raw_ep) = p
                    .endpoint
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    split_host_port_default(raw_ep, p.port.unwrap_or(0))?
                } else {
                    bail!(
                        "{} '{}' peers[{idx}] missing address+port or endpoint",
                        ep.endpoint_type,
                        ep.tag
                    );
                };
                let mut allowed_ips = Vec::new();
                if p.allowed_ips.0.is_empty() {
                    allowed_ips.push("0.0.0.0/0".parse().unwrap());
                    allowed_ips.push("::/0".parse().unwrap());
                } else {
                    for cidr in &p.allowed_ips.0 {
                        let (ip, pfx) = parse_ip_or_cidr(cidr)?;
                        allowed_ips.push(IpNet::new(ip, pfx)?);
                    }
                }
                let persistent_keepalive = p
                    .persistent_keepalive_interval
                    .unwrap_or(UintRangeField::single(0));
                if persistent_keepalive.max > u32::from(u16::MAX) {
                    bail!(
                        "{} '{}' peers[{idx}] persistent_keepalive_interval max={} exceeds {}",
                        ep.endpoint_type,
                        ep.tag,
                        persistent_keepalive.max,
                        u16::MAX
                    );
                }
                peers.push(PeerConfig {
                    endpoint_target: TargetAddr::from_host_port(&host, port),
                    public_key,
                    preshared_key: std::mem::take(&mut *preshared_key),
                    allowed_ips,
                    persistent_keepalive,
                    reserved: p.reserved.map(|r| r.0),
                });
            }
        }

        // Pre-validate X25519 shared secrets at config check time
        for p in &peers {
            let _ = x25519_shared(&local_priv, &p.public_key)?;
        }

        Ok(Self {
            tag: ep.tag.clone(),
            kind,
            local_priv: std::mem::take(&mut *local_priv),
            local_pub,
            ip_cfg: VirtualIpConfig {
                local_v4,
                local_v6,
                mtu,
            },
            obf,
            peers: Arc::new(StdRwLock::new(peers)),
            dial_opts,
            net_epoch: Arc::new(AtomicU32::new(0)),
            swap_epoch: Arc::new(AtomicU32::new(0)),
            net_change: Arc::new(Notify::new()),
            runtime: Mutex::new(None),
        })
    }

    async fn get_or_start_runtime(&self) -> Result<Arc<WgRuntime>> {
        let mut guard = self.runtime.lock().await;
        if let Some(rt) = guard.as_ref() {
            return Ok(Arc::clone(rt));
        }

        // Never await DNS under `self.runtime` mutex (prevents self-deadlock on DNS self-detour
        // and avoids stalling concurrent dials). Bind separate IPv4 + best-effort IPv6 UDP sockets
        // because `bind_udp_with_opts(true, ...)` sets `IPV6_V6ONLY`.
        let initial_epoch = self.net_epoch.load(Ordering::Acquire);
        let (peers_snapshot, initial_swap_epoch) = {
            let guard = self.peers.read().unwrap_or_else(|e| e.into_inner());
            (guard.clone(), self.swap_epoch.load(Ordering::Acquire))
        };
        let mut peer_states = Vec::with_capacity(peers_snapshot.len());
        for pcfg in peers_snapshot {
            peer_states.push(PeerState::new(&self.local_priv, pcfg, &self.obf)?);
        }

        let transport = if self.dial_opts.detour.is_some() {
            WgTransport::disconnected_detour(&self.dial_opts)
        } else {
            WgTransport::Direct(UdpPair::bind(&self.dial_opts)?)
        };
        let (tx_to_tunnel, rx_from_stack) = mpsc::channel::<Vec<u8>>(WG_TUNNEL_CHAN_CAP);
        let (tx_to_stack, rx_from_tunnel) = mpsc::channel::<Vec<u8>>(WG_TUNNEL_CHAN_CAP);
        let l3_hub = L3Hub::new(self.ip_cfg.clone(), tx_to_tunnel.clone());
        let stack = VirtualIpStack::spawn(self.ip_cfg.clone(), tx_to_tunnel, rx_from_tunnel)?;
        let inbound_disp = L3Dispatcher::new(tx_to_stack, Arc::clone(&l3_hub))
            .with_udp_bypass(stack.udp_bypass_table());

        let start_instant = Instant::now();
        let coarse_clock = Arc::new(CoarseClock::new(start_instant));
        let initial_snap = build_snapshot(&transport, &peer_states, &self.obf);
        let (snap_tx, snap_rx_tx) = watch::channel(initial_snap);
        let snap_rx_rx = snap_rx_tx.clone();
        let (ctrl_tx, ctrl_rx) = mpsc::channel::<CtrlEvent>(128);
        let (stage_tx, stage_rx) = mpsc::channel::<(usize, Vec<u8>)>(64);

        let tx_handle = {
            let obf = self.obf.clone();
            let mtu = self.ip_cfg.mtu;
            let ctrl_tx_c = ctrl_tx.clone();
            let clock_c = Arc::clone(&coarse_clock);
            tokio::spawn(async move {
                run_tx_worker(
                    rx_from_stack,
                    snap_rx_tx,
                    stage_tx,
                    ctrl_tx_c,
                    obf,
                    mtu,
                    clock_c,
                )
                .await;
            })
        };

        let rx_handle = {
            let obf = self.obf.clone();
            let mtu = self.ip_cfg.mtu;
            let ctrl_tx_c = ctrl_tx.clone();
            let clock_c = Arc::clone(&coarse_clock);
            tokio::spawn(async move {
                run_rx_worker_with_clock(
                    snap_rx_rx,
                    ctrl_tx_c,
                    inbound_disp,
                    obf,
                    mtu,
                    Some(clock_c),
                )
                .await;
            })
        };

        let tag = self.tag.clone();
        let local_priv = Zeroizing::new(self.local_priv);
        let local_pub = self.local_pub;
        let mtu = self.ip_cfg.mtu;
        let obf = self.obf.clone();
        let dial_opts = self.dial_opts.clone();
        let shared_peers = Arc::clone(&self.peers);
        let net_epoch = Arc::clone(&self.net_epoch);
        let swap_epoch = Arc::clone(&self.swap_epoch);
        let net_change = Arc::clone(&self.net_change);
        let ctrl_handle = tokio::spawn(async move {
            run_wg_control(
                tag,
                local_priv,
                local_pub,
                mtu,
                obf,
                dial_opts,
                transport,
                peer_states,
                shared_peers,
                snap_tx,
                stage_rx,
                ctrl_rx,
                net_epoch,
                swap_epoch,
                net_change,
                initial_epoch,
                initial_swap_epoch,
                start_instant,
                coarse_clock,
            )
            .await;
        });

        let rt = Arc::new(WgRuntime {
            stack,
            l3_hub,
            _engine_guard: EngineAbortGuard([ctrl_handle, tx_handle, rx_handle]),
        });
        *guard = Some(Arc::clone(&rt));
        Ok(rt)
    }
}

impl Outbound for WireGuardOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        self.kind
    }

    fn supports_udp(&self) -> bool {
        if let Some(detour) = &self.dial_opts.detour {
            return detour.supports_udp();
        }
        true
    }

    fn detour_tag(&self) -> Option<&str> {
        self.dial_opts.detour_tag()
    }

    fn supports_l3(&self) -> bool {
        true
    }

    fn l3_families(&self) -> (bool, bool) {
        (
            self.ip_cfg.local_v4.is_some(),
            self.ip_cfg.local_v6.is_some(),
        )
    }

    fn open_l3<'a>(&'a self) -> BoxFuture<'a, Result<L3Channel>> {
        Box::pin(async move {
            let rt = self.get_or_start_runtime().await?;
            rt.l3_hub.attach()
        })
    }

    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
        Box::pin(async move {
            let rt = self.get_or_start_runtime().await?;
            rt.stack.dial_tcp(target, &self.dial_opts).await
        })
    }

    fn dial_udp<'a>(
        &'a self,
        _target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
        Box::pin(async move {
            let rt = self.get_or_start_runtime().await?;
            rt.stack.dial_udp(self.dial_opts.clone()).await
        })
    }

    fn on_network_change(&self) {
        self.net_epoch.fetch_add(1, Ordering::AcqRel);
        self.net_change.notify_waiters();
    }

    fn supports_endpoint_swap(&self) -> bool {
        true
    }

    fn swap_endpoint(&self, spec: &EndpointSwapSpec) -> Result<EndpointSwapResult> {
        let ep_raw = spec.endpoint.trim();
        if ep_raw.is_empty() {
            bail!("{} '{}': swap endpoint is required", self.kind, self.tag);
        }
        let (host, port) = split_host_port_default(ep_raw, 0)?;
        if host.is_empty()
            || host.len() > 255
            || host.bytes().any(|b| {
                b <= 0x20 || b == 0x7f || b == b'/' || b == b'\\' || b == b'[' || b == b']'
            })
        {
            bail!("{} '{}': invalid swap endpoint host", self.kind, self.tag);
        }
        if port == 0 {
            bail!(
                "{} '{}': swap endpoint '{ep_raw}' requires port 1..65535",
                self.kind,
                self.tag
            );
        }
        let new_target = TargetAddr::from_host_port(&host, port);

        let new_pub = match spec
            .peer_public_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(s) => {
                let pk = decode_wg_key(s).with_context(|| {
                    format!("{} '{}': invalid swap peer_public_key", self.kind, self.tag)
                })?;
                // Pre-validate non-degenerate DH before mutating live peer state.
                let _ = x25519_shared(&self.local_priv, &pk)?;
                Some(pk)
            }
            None => None,
        };
        let new_psk = match spec.preshared_key.as_ref().map(|s| s.as_str()) {
            Some(raw) => {
                let t = raw.trim();
                if t.is_empty() {
                    Some(Zeroizing::new([0u8; 32]))
                } else {
                    Some(Zeroizing::new(decode_wg_key(t).with_context(|| {
                        format!("{} '{}': invalid swap preshared_key", self.kind, self.tag)
                    })?))
                }
            }
            None => None,
        };

        {
            let mut peers = self.peers.write().unwrap_or_else(|e| e.into_inner());
            let Some(primary) = peers.first_mut() else {
                bail!("{} '{}': no configured peers to swap", self.kind, self.tag);
            };
            primary.endpoint_target = new_target.clone();
            if let Some(pk) = new_pub {
                primary.public_key = pk;
            }
            if let Some(mut psk) = new_psk {
                primary.preshared_key.zeroize();
                primary.preshared_key = std::mem::take(&mut *psk);
            }
            if let Some(res) = spec.reserved {
                primary.reserved = Some(res);
            }
            self.swap_epoch.fetch_add(1, Ordering::AcqRel);
        }

        self.net_change.notify_waiters();
        log::info!(
            "{} '{}': live endpoint swapped to {new_target}",
            self.kind,
            self.tag
        );
        Ok(EndpointSwapResult {
            tag: self.tag.clone(),
            kind: self.kind.to_string(),
            endpoint: new_target.to_string(),
            sni: None,
            transport: None,
        })
    }
}

fn tune_wg_udp_socket(sock: &UdpSocket) {
    let sr = SockRef::from(sock);
    let _ = sr.set_recv_buffer_size(WG_UDP_SOCKBUF_BYTES);
    let _ = sr.set_send_buffer_size(WG_UDP_SOCKBUF_BYTES);
}

#[derive(Clone)]
struct UdpPair {
    v4: Option<Arc<UdpSocket>>,
    v6: Option<Arc<UdpSocket>>,
}

impl UdpPair {
    fn bind(opts: &DialOptions) -> Result<Self> {
        let v4 = bind_udp_with_opts(false, opts).ok().map(|s| {
            tune_wg_udp_socket(&s);
            Arc::new(s)
        });
        let v6 = bind_udp_with_opts(true, opts).ok().map(|s| {
            tune_wg_udp_socket(&s);
            Arc::new(s)
        });
        if v4.is_none() && v6.is_none() {
            bail!("failed to bind either IPv4 or IPv6 UDP socket for WireGuard/AWG");
        }
        Ok(Self { v4, v6 })
    }

    fn supports_addr(&self, addr: SocketAddr) -> bool {
        if addr.is_ipv6() {
            self.v6.is_some()
        } else {
            self.v4.is_some()
        }
    }

    async fn send_to(&self, data: &[u8], addr: SocketAddr) -> std::io::Result<usize> {
        let sock = if addr.is_ipv6() {
            self.v6.as_ref()
        } else {
            self.v4.as_ref()
        };
        match sock {
            Some(s) => s.send_to(data, addr).await,
            None => Err(std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                "matching IPv4/IPv6 UDP socket unavailable",
            )),
        }
    }
}

#[cfg(target_os = "linux")]
fn socket_addr_to_storage(addr: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    match addr {
        SocketAddr::V4(v4) => {
            let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            sa.sin_family = libc::AF_INET as libc::sa_family_t;
            sa.sin_port = v4.port().to_be();
            sa.sin_addr.s_addr = u32::from_ne_bytes(v4.ip().octets());
            unsafe {
                std::ptr::write_unaligned(
                    (&mut storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in>(),
                    sa,
                );
            }
            (
                storage,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        }
        SocketAddr::V6(v6) => {
            let mut sa: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sa.sin6_port = v6.port().to_be();
            sa.sin6_flowinfo = v6.flowinfo().to_be();
            sa.sin6_addr.s6_addr = v6.ip().octets();
            sa.sin6_scope_id = v6.scope_id();
            unsafe {
                std::ptr::write_unaligned(
                    (&mut storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in6>(),
                    sa,
                );
            }
            (
                storage,
                std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
            )
        }
    }
}

#[cfg(target_os = "linux")]
fn storage_to_socket_addr(
    storage: &libc::sockaddr_storage,
    len: libc::socklen_t,
) -> Option<SocketAddr> {
    let len = len as usize;
    if len < std::mem::size_of::<libc::sa_family_t>() {
        return None;
    }
    match storage.ss_family as libc::c_int {
        libc::AF_INET if len >= std::mem::size_of::<libc::sockaddr_in>() => {
            let sa = unsafe {
                std::ptr::read_unaligned(
                    (storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>(),
                )
            };
            let ip = Ipv4Addr::from(sa.sin_addr.s_addr.to_ne_bytes());
            let port = u16::from_be(sa.sin_port);
            Some(SocketAddr::V4(std::net::SocketAddrV4::new(ip, port)))
        }
        libc::AF_INET6 if len >= std::mem::size_of::<libc::sockaddr_in6>() => {
            let sa = unsafe {
                std::ptr::read_unaligned(
                    (storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>(),
                )
            };
            let ip = Ipv6Addr::from(sa.sin6_addr.s6_addr);
            let port = u16::from_be(sa.sin6_port);
            Some(SocketAddr::V6(std::net::SocketAddrV6::new(
                ip,
                port,
                u32::from_be(sa.sin6_flowinfo),
                sa.sin6_scope_id,
            )))
        }
        _ => None,
    }
}

/// Allocates a zero-initialized heap `Vec` of length `WG_BATCH_SIZE` directly (holding a `NonNull`
/// pointer rather than `Box<[T; N]>` so `&mut` reborrows of the owning struct do not invalidate
/// cached raw pointers into the allocation while `need_prepare == false`).
///
/// # Safety
/// `T` must be valid when all-bytes-zeroed (e.g. `libc` POD structs `sockaddr_storage`, `iovec`,
/// `mmsghdr`).
#[cfg(target_os = "linux")]
unsafe fn alloc_zeroed_batch_vec<T>() -> Vec<T> {
    let mut v: Vec<T> = Vec::with_capacity(WG_BATCH_SIZE);
    for _ in 0..WG_BATCH_SIZE {
        // SAFETY: Caller guarantees all-zero bit pattern is valid for `T`.
        v.push(unsafe { std::mem::zeroed() });
    }
    v
}

/// Allocates a zero-initialized heap array directly via `Vec` to avoid materializing multi-KiB
/// temporaries on 128 KiB MIPS32 stacks.
///
/// # Safety
/// `T` must be valid when all-bytes-zeroed (e.g. `libc` POD structs `sockaddr_storage`, `iovec`,
/// `mmsghdr`).
#[cfg(target_os = "linux")]
unsafe fn alloc_zeroed_batch<T>() -> Box<[T; WG_BATCH_SIZE]> {
    unsafe { alloc_zeroed_batch_vec() }
        .into_boxed_slice()
        .try_into()
        .unwrap_or_else(|_| unreachable!())
}

/// Lock-free coarse monotonic clock (100ms resolution, ~13.6-year span in `AtomicU32`)
/// shared between `run_wg_control` (writer on 500ms tick) and TX/RX hot paths (zero-syscall readers).
struct CoarseClock {
    start: Instant,
    elapsed_100ms: AtomicU32,
}

impl CoarseClock {
    fn new(start: Instant) -> Self {
        Self {
            start,
            elapsed_100ms: AtomicU32::new(0),
        }
    }

    #[inline]
    fn refresh(&self) -> Instant {
        let now = Instant::now();
        let ticks = (now.saturating_duration_since(self.start).as_millis() / 100)
            .min(u128::from(u32::MAX)) as u32;
        self.elapsed_100ms.fetch_max(ticks, Ordering::Relaxed);
        now
    }

    #[inline]
    fn now(&self) -> Instant {
        let ticks = u64::from(self.elapsed_100ms.load(Ordering::Relaxed));
        self.start + Duration::from_millis(ticks.saturating_mul(100))
    }

    #[inline]
    fn now_sec_nonzero(&self) -> u32 {
        // Matches `elapsed_sec_nonzero(start)` (`elapsed_secs + 1`): 0s -> 1, 1s -> 2, ...
        // Since `u32::MAX / 10 < u32::MAX`, `+ 1` cannot overflow.
        (self.elapsed_100ms.load(Ordering::Relaxed) / 10) + 1
    }
}

/// Linux kernel ABI `struct user_msghdr` (matching `<linux/socket.h>` directly so we can invoke
/// `SYS_sendmmsg` without musl's 64-bit fallback loop that downgrades `sendmmsg` to per-packet `sendmsg`).
#[cfg(target_os = "linux")]
#[repr(C)]
struct KernelMsghdr {
    msg_name: *mut libc::c_void,
    msg_namelen: libc::c_int,
    #[cfg(target_pointer_width = "64")]
    _pad0: u32,
    msg_iov: *mut libc::iovec,
    msg_iovlen: usize,
    msg_control: *mut libc::c_void,
    msg_controllen: usize,
    msg_flags: libc::c_uint,
    #[cfg(target_pointer_width = "64")]
    _pad1: u32,
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct KernelMmsghdr {
    msg_hdr: KernelMsghdr,
    msg_len: libc::c_uint,
    #[cfg(target_pointer_width = "64")]
    _pad: u32,
}

#[cfg(all(target_os = "linux", target_pointer_width = "64"))]
const _: () = {
    assert!(std::mem::size_of::<KernelMsghdr>() == 56);
    assert!(std::mem::size_of::<KernelMmsghdr>() == 64);
};

#[cfg(all(target_os = "linux", target_pointer_width = "32"))]
const _: () = {
    assert!(std::mem::size_of::<KernelMsghdr>() == 28);
    assert!(std::mem::size_of::<KernelMmsghdr>() == 32);
};

#[cfg(target_os = "linux")]
struct TxMmsgScratch {
    addrs: Box<[libc::sockaddr_storage; WG_BATCH_SIZE]>,
    iovs: Box<[libc::iovec; WG_BATCH_SIZE]>,
    hdrs: Box<[KernelMmsghdr; WG_BATCH_SIZE]>,
    slens: Box<[libc::socklen_t; WG_BATCH_SIZE]>,
}

// SAFETY: `TxMmsgScratch` is exclusively owned by a single TX task; raw pointers stored inside
// `iovs`/`hdrs` are rewritten synchronously inside `sendmmsg_raw` before each `SYS_sendmmsg`
// call and are never dereferenced across `.await` points.
#[cfg(target_os = "linux")]
unsafe impl Send for TxMmsgScratch {}

#[cfg(target_os = "linux")]
impl TxMmsgScratch {
    fn new() -> Self {
        Self {
            // SAFETY: `libc::sockaddr_storage`, `libc::iovec`, and `KernelMmsghdr` are C POD
            // structs whose all-zero bit pattern is valid.
            addrs: unsafe { alloc_zeroed_batch() },
            iovs: unsafe { alloc_zeroed_batch() },
            hdrs: unsafe { alloc_zeroed_batch() },
            slens: Box::new([0 as libc::socklen_t; WG_BATCH_SIZE]),
        }
    }
}

#[cfg(target_os = "linux")]
fn sendmmsg_raw(
    fd: libc::c_int,
    bufs: &[Vec<u8>],
    addrs: &[SocketAddr],
    scratch: &mut TxMmsgScratch,
) -> std::io::Result<usize> {
    let count = bufs.len().min(addrs.len()).min(WG_BATCH_SIZE);
    if count == 0 {
        return Ok(0);
    }
    if count == 1 {
        let (st, slen) = socket_addr_to_storage(addrs[0]);
        loop {
            let n = unsafe {
                libc::sendto(
                    fd,
                    bufs[0].as_ptr().cast::<libc::c_void>(),
                    bufs[0].len(),
                    libc::MSG_DONTWAIT,
                    (&st as *const libc::sockaddr_storage).cast::<libc::sockaddr>(),
                    slen,
                )
            };
            if n >= 0 {
                return Ok(1);
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    }
    for i in 0..count {
        let (st, slen) = socket_addr_to_storage(addrs[i]);
        scratch.addrs[i] = st;
        scratch.slens[i] = slen;
        scratch.iovs[i].iov_base = bufs[i].as_ptr() as *mut libc::c_void;
        scratch.iovs[i].iov_len = bufs[i].len();
    }
    // Derive base raw pointers once after all slice writes complete so prior pointers
    // are never invalidated by subsequent `&mut slice[i]` reborrows (Stacked Borrows).
    let addrs_ptr = scratch.addrs.as_mut_ptr();
    let iovs_ptr = scratch.iovs.as_mut_ptr();
    for (i, hdr) in scratch.hdrs.iter_mut().enumerate().take(count) {
        hdr.msg_hdr.msg_name = unsafe { addrs_ptr.add(i) }.cast();
        hdr.msg_hdr.msg_namelen = scratch.slens[i] as libc::c_int;
        hdr.msg_hdr.msg_iov = unsafe { iovs_ptr.add(i) };
        hdr.msg_hdr.msg_iovlen = 1;
        hdr.msg_hdr.msg_control = std::ptr::null_mut();
        hdr.msg_hdr.msg_controllen = 0;
        hdr.msg_hdr.msg_flags = 0;
        hdr.msg_len = 0;
    }
    loop {
        let n = unsafe {
            libc::syscall(
                libc::SYS_sendmmsg,
                fd as libc::c_long,
                scratch.hdrs.as_mut_ptr(),
                count as libc::c_long,
                libc::MSG_DONTWAIT as libc::c_long,
            )
        };
        if n >= 0 {
            return Ok(n as usize);
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

#[cfg(target_os = "linux")]
async fn send_batch_on_socket(
    sock: &UdpSocket,
    bufs: &[Vec<u8>],
    addrs: &[SocketAddr],
    scratch: &mut TxMmsgScratch,
) {
    let total = bufs.len().min(addrs.len()).min(WG_BATCH_SIZE);
    let mut offset = 0;
    while offset < total {
        let remaining = total - offset;
        match sock.try_io(Interest::WRITABLE, || {
            sendmmsg_raw(
                sock.as_raw_fd(),
                &bufs[offset..offset + remaining],
                &addrs[offset..offset + remaining],
                scratch,
            )
        }) {
            Ok(0) => break,
            Ok(sent) => offset += sent,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if sock.writable().await.is_err() {
                    break;
                }
            }
            Err(_) => {
                offset += 1;
            }
        }
    }
}

#[cfg(target_os = "linux")]
async fn send_udp_batch(
    udp: &UdpPair,
    bufs: &[Vec<u8>],
    addrs: &[SocketAddr],
    scratch: &mut TxMmsgScratch,
) {
    let total = bufs.len().min(addrs.len());
    let mut i = 0;
    while i < total {
        let is_v6 = addrs[i].is_ipv6();
        let mut end = i + 1;
        while end < total && end - i < WG_BATCH_SIZE && addrs[end].is_ipv6() == is_v6 {
            end += 1;
        }
        let sock = if is_v6 {
            udp.v6.as_deref()
        } else {
            udp.v4.as_deref()
        };
        if let Some(s) = sock {
            send_batch_on_socket(s, &bufs[i..end], &addrs[i..end], scratch).await;
        }
        i = end;
    }
}

#[cfg(not(target_os = "linux"))]
async fn send_udp_batch(udp: &UdpPair, bufs: &[Vec<u8>], addrs: &[SocketAddr]) {
    for (buf, &addr) in bufs.iter().zip(addrs.iter()) {
        let _ = udp.send_to(buf, addr).await;
    }
}

#[cfg(target_os = "linux")]
struct RxBatchBuffers {
    head_pad: usize,
    pkt_cap: usize,
    need_prepare: bool,
    pkts: Vec<Vec<u8>>,
    lens: [usize; WG_BATCH_SIZE],
    src_addrs: [Option<SocketAddr>; WG_BATCH_SIZE],
    results: Vec<RxSlotResult>,
    dispatch_batch: Vec<L3RxPacket>,
    taken_slots: Vec<usize>,
    refill_bufs: Vec<Vec<u8>>,
    raw_addrs: Vec<libc::sockaddr_storage>,
    iovs: Vec<libc::iovec>,
    hdrs: Vec<libc::mmsghdr>,
}

// SAFETY: `RxBatchBuffers` is exclusively owned by a single RX task. `pkts`, `raw_addrs`, `iovs`,
// and `hdrs` are heap-allocated `Vec` buffers whose addresses remain stable across moves; cached
// raw pointers inside `iovs`/`hdrs` are only reused across a `WouldBlock` retry while no code
// mutably accesses `pkts`/`raw_addrs`/`iovs`, and `need_prepare` is reset to `true` before any
// mutation, `Detour` borrow, non-`WouldBlock` error, or batch processing.
#[cfg(target_os = "linux")]
unsafe impl Send for RxBatchBuffers {}

#[cfg(target_os = "linux")]
impl RxBatchBuffers {
    fn new(pkt_cap: usize, s4: usize) -> Self {
        let head_pad = (4 - (s4 & 3)) & 3;
        let mut pkts = Vec::with_capacity(WG_BATCH_SIZE);
        for _ in 0..WG_BATCH_SIZE {
            pkts.push(awgm_proto::take_l3_rx_buf(pkt_cap));
        }
        let mut results = Vec::with_capacity(WG_BATCH_SIZE);
        for _ in 0..WG_BATCH_SIZE {
            results.push(RxSlotResult::empty());
        }
        Self {
            head_pad,
            pkt_cap,
            need_prepare: true,
            pkts,
            lens: [0; WG_BATCH_SIZE],
            src_addrs: [None; WG_BATCH_SIZE],
            results,
            dispatch_batch: Vec::with_capacity(WG_BATCH_SIZE),
            taken_slots: Vec::with_capacity(WG_BATCH_SIZE),
            refill_bufs: Vec::with_capacity(WG_BATCH_SIZE),
            // SAFETY: `libc::sockaddr_storage`, `libc::iovec`, and `libc::mmsghdr` are C POD
            // structs whose all-zero bit pattern is valid.
            raw_addrs: unsafe { alloc_zeroed_batch_vec() },
            iovs: unsafe { alloc_zeroed_batch_vec() },
            hdrs: unsafe { alloc_zeroed_batch_vec() },
        }
    }
}

#[cfg(target_os = "linux")]
fn recvmmsg_raw(fd: libc::c_int, rx: &mut RxBatchBuffers) -> std::io::Result<usize> {
    let count = rx
        .pkts
        .len()
        .min(rx.raw_addrs.len())
        .min(rx.iovs.len())
        .min(rx.hdrs.len())
        .min(WG_BATCH_SIZE);
    let head_pad = rx.head_pad;
    if rx.need_prepare {
        let storage_len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        for (iov, pkt) in rx.iovs[..count].iter_mut().zip(rx.pkts[..count].iter_mut()) {
            debug_assert!(pkt.len() > head_pad);
            // SAFETY: `pkt.len() > head_pad`, so `add(head_pad)` stays within `pkt`'s allocation.
            iov.iov_base = unsafe { pkt.as_mut_ptr().add(head_pad) }.cast();
            iov.iov_len = pkt.len() - head_pad;
        }
        // Derive base raw pointers once so `hdrs[0..count]` share one provenance without
        // per-iteration `&mut` reborrows invalidating earlier pointers.
        let addrs_ptr = rx.raw_addrs.as_mut_ptr();
        let iovs_ptr = rx.iovs.as_mut_ptr();
        for (i, hdr) in rx.hdrs.iter_mut().enumerate().take(count) {
            hdr.msg_hdr.msg_name = unsafe { addrs_ptr.add(i) }.cast();
            hdr.msg_hdr.msg_namelen = storage_len;
            hdr.msg_hdr.msg_iov = unsafe { iovs_ptr.add(i) };
            hdr.msg_hdr.msg_iovlen = 1 as _;
            hdr.msg_hdr.msg_control = std::ptr::null_mut();
            hdr.msg_hdr.msg_controllen = 0 as _;
            hdr.msg_hdr.msg_flags = 0;
            hdr.msg_len = 0;
        }
        rx.need_prepare = false;
    }
    loop {
        let n = unsafe {
            libc::recvmmsg(
                fd,
                rx.hdrs.as_mut_ptr(),
                count as libc::c_uint,
                libc::MSG_DONTWAIT as _,
                std::ptr::null_mut(),
            )
        };
        if n >= 0 {
            rx.need_prepare = true;
            let got = (n as usize).min(count);
            for (i, hdr) in rx.hdrs.iter().enumerate().take(got) {
                if (hdr.msg_hdr.msg_flags & libc::MSG_TRUNC) != 0 {
                    rx.lens[i] = 0;
                    rx.src_addrs[i] = None;
                } else {
                    rx.lens[i] =
                        (hdr.msg_len as usize).min(rx.pkts[i].len().saturating_sub(head_pad));
                    rx.src_addrs[i] =
                        storage_to_socket_addr(&rx.raw_addrs[i], hdr.msg_hdr.msg_namelen);
                }
            }
            return Ok(got);
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        if err.kind() != std::io::ErrorKind::WouldBlock {
            rx.need_prepare = true;
        }
        return Err(err);
    }
}

#[cfg(target_os = "linux")]
async fn wait_readable_opt(sock: Option<&UdpSocket>) -> std::io::Result<()> {
    match sock {
        Some(s) => s.readable().await,
        None => std::future::pending().await,
    }
}

#[cfg(not(target_os = "linux"))]
async fn recv_udp_opt(
    sock: Option<&UdpSocket>,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr)> {
    match sock {
        Some(s) => s.recv_from(buf).await,
        None => std::future::pending().await,
    }
}

struct PeerFastEntry {
    allowed_ips: Vec<IpNet>,
    reserved: Option<[u8; 3]>,
    active_addr: Option<SocketAddr>,
    roam_notified: AtomicBool,
    current: Option<Arc<SessionKeypair>>,
    previous: Option<Arc<SessionKeypair>>,
    activity: Arc<PeerActivity>,
}

impl PeerFastEntry {
    fn matches_allowed_ip(&self, ip: IpAddr) -> Option<u8> {
        let mut best: Option<u8> = None;
        for net in &self.allowed_ips {
            if net.contains(&ip) {
                let pfx = net.prefix_len();
                if best.is_none_or(|b| pfx > b) {
                    best = Some(pfx);
                }
            }
        }
        best
    }
}

#[derive(Clone)]
struct DetourUdpState {
    stream: Option<Arc<dyn PacketStream>>,
    stream_id: u64,
    bound_target: Option<SocketAddr>,
    multiplexes: bool,
    allow_v4: bool,
    allow_v6: bool,
}

#[derive(Clone)]
enum WgTransport {
    Direct(UdpPair),
    Detour(DetourUdpState),
}

impl WgTransport {
    fn disconnected_detour(opts: &DialOptions) -> Self {
        let (multiplexes, allow_v4, allow_v6) = opts
            .detour
            .as_ref()
            .and_then(|d| d.resolve().ok())
            .map(|ob| {
                let (v4, v6) = ob.udp_families();
                (ob.udp_multiplexes_targets(), v4, v6)
            })
            .unwrap_or((true, true, true));
        Self::Detour(DetourUdpState {
            stream: None,
            stream_id: 1,
            bound_target: None,
            multiplexes,
            allow_v4,
            allow_v6,
        })
    }

    fn is_detour(&self) -> bool {
        matches!(self, Self::Detour(_))
    }

    fn detour_stream_id(&self) -> Option<u64> {
        match self {
            Self::Detour(det) if det.stream.is_some() => Some(det.stream_id),
            _ => None,
        }
    }

    fn supports_addr_family(&self, addr: SocketAddr) -> bool {
        match self {
            Self::Direct(udp) => udp.supports_addr(addr),
            Self::Detour(det) => {
                if addr.is_ipv6() {
                    det.allow_v6
                } else {
                    det.allow_v4
                }
            }
        }
    }

    fn can_roam_to(&self, addr: SocketAddr) -> bool {
        match self {
            Self::Direct(udp) => udp.supports_addr(addr),
            Self::Detour(det) => {
                self.supports_addr_family(addr)
                    && (det.multiplexes || det.bound_target == Some(addr))
            }
        }
    }

    fn is_ready_for(&self, addr: SocketAddr) -> bool {
        match self {
            Self::Direct(udp) => udp.supports_addr(addr),
            Self::Detour(det) => self.can_roam_to(addr) && det.stream.is_some(),
        }
    }

    /// Re-query dynamic detour capabilities (`multiplexes`, `allow_v4`, `allow_v6`) when no
    /// detour stream is currently connected so `Selector`/`UrlTest`/`Fallback` switches while
    /// disconnected immediately update target selection and address-family filtering.
    fn refresh_disconnected_detour_caps(&mut self, opts: &DialOptions) -> bool {
        let Self::Detour(det) = self else {
            return false;
        };
        if det.stream.is_some() {
            return false;
        }
        let Some(detour) = opts.detour.as_ref() else {
            return false;
        };
        let Ok(ob) = detour.resolve() else {
            return false;
        };
        let multiplexes = ob.udp_multiplexes_targets();
        let (allow_v4, allow_v6) = ob.udp_families();
        let changed =
            det.multiplexes != multiplexes || det.allow_v4 != allow_v4 || det.allow_v6 != allow_v6;
        det.multiplexes = multiplexes;
        det.allow_v4 = allow_v4;
        det.allow_v6 = allow_v6;
        changed
    }

    async fn send_to(&self, data: &[u8], addr: SocketAddr) -> std::io::Result<usize> {
        match self {
            Self::Direct(udp) => udp.send_to(data, addr).await,
            Self::Detour(det) => {
                if !self.is_ready_for(addr) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::NotConnected,
                        "detour UDP stream not ready",
                    ));
                }
                let Some(stream) = det.stream.as_ref() else {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::NotConnected,
                        "detour UDP stream disconnected",
                    ));
                };
                let target = TargetAddr::Ip(addr);
                stream.send_to(data, &target).await
            }
        }
    }
}

fn is_fatal_detour_io_err(err: &std::io::Error) -> bool {
    if matches!(
        err.kind(),
        std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::InvalidInput
            | std::io::ErrorKind::AddrNotAvailable
    ) {
        return false;
    }
    #[cfg(unix)]
    if err.raw_os_error() == Some(libc::EMSGSIZE) {
        return false;
    }
    true
}

fn resolve_detour_src_addr(src: TargetAddr, snap: &DataPlaneSnapshot) -> Option<SocketAddr> {
    match src {
        TargetAddr::Ip(sa) => Some(sa),
        TargetAddr::Domain(host, port) => {
            let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
            if let Ok(ip) = clean.parse::<IpAddr>() {
                return Some(SocketAddr::new(ip, port));
            }
            if let WgTransport::Detour(det) = &snap.transport
                && !det.multiplexes
                && let Some(bound) = det.bound_target
            {
                return Some(bound);
            }
            snap.peers
                .iter()
                .filter_map(|p| p.active_addr)
                .find(|sa| sa.port() == port)
                .or_else(|| snap.peers.first().and_then(|p| p.active_addr))
        }
    }
}

#[cfg(target_os = "linux")]
async fn send_transport_batch(
    transport: &WgTransport,
    bufs: &[Vec<u8>],
    addrs: &[SocketAddr],
    scratch_tx: &mut Option<TxMmsgScratch>,
) -> Option<u64> {
    match transport {
        WgTransport::Direct(udp) => {
            let scratch = scratch_tx.get_or_insert_with(TxMmsgScratch::new);
            send_udp_batch(udp, bufs, addrs, scratch).await;
            None
        }
        WgTransport::Detour(det) => send_detour_batch(det, bufs, addrs).await,
    }
}

#[cfg(not(target_os = "linux"))]
async fn send_transport_batch(
    transport: &WgTransport,
    bufs: &[Vec<u8>],
    addrs: &[SocketAddr],
) -> Option<u64> {
    match transport {
        WgTransport::Direct(udp) => {
            send_udp_batch(udp, bufs, addrs).await;
            None
        }
        WgTransport::Detour(det) => send_detour_batch(det, bufs, addrs).await,
    }
}

async fn send_detour_batch(
    det: &DetourUdpState,
    bufs: &[Vec<u8>],
    addrs: &[SocketAddr],
) -> Option<u64> {
    let stream = det.stream.as_ref()?;
    for (buf, &addr) in bufs.iter().zip(addrs.iter()) {
        let family_ok = if addr.is_ipv6() {
            det.allow_v6
        } else {
            det.allow_v4
        };
        if !family_ok || (!det.multiplexes && det.bound_target != Some(addr)) {
            continue;
        }
        let target = TargetAddr::Ip(addr);
        let res = match stream.try_send_to(buf, &target) {
            Some(r) => r,
            None => stream.send_to(buf, &target).await,
        };
        if let Err(e) = res
            && is_fatal_detour_io_err(&e)
        {
            return Some(det.stream_id);
        }
    }
    None
}

struct DataPlaneSnapshot {
    transport: WgTransport,
    has_reserved: bool,
    any_pending_hs: bool,
    peers: Vec<PeerFastEntry>,
}

fn build_snapshot(
    transport: &WgTransport,
    peers: &[PeerState],
    obf: &AwgObfConfig,
) -> Arc<DataPlaneSnapshot> {
    let has_reserved = obf.reserved.is_some() || peers.iter().any(|p| p.cfg.reserved.is_some());
    let any_pending_hs = peers.iter().any(|p| p.pending_hs.is_some());
    let fast_peers = peers
        .iter()
        .map(|p| PeerFastEntry {
            allowed_ips: p.cfg.allowed_ips.clone(),
            reserved: p.cfg.reserved,
            active_addr: p.current_addr(transport),
            roam_notified: AtomicBool::new(false),
            current: p.current.as_ref().map(Arc::clone),
            previous: p.previous.as_ref().map(Arc::clone),
            activity: Arc::clone(&p.activity),
        })
        .collect();
    Arc::new(DataPlaneSnapshot {
        transport: transport.clone(),
        has_reserved,
        any_pending_hs,
        peers: fast_peers,
    })
}

fn publish_snapshot(
    snap_tx: &watch::Sender<Arc<DataPlaneSnapshot>>,
    transport: &WgTransport,
    peers: &[PeerState],
    obf: &AwgObfConfig,
) {
    let _ = snap_tx.send(build_snapshot(transport, peers, obf));
}

enum CtrlEvent {
    HandshakePacket {
        raw: Vec<u8>,
        src_addr: SocketAddr,
    },
    NeedRekey(usize),
    PeerRoamed {
        peer_idx: usize,
        src_addr: SocketAddr,
        local_index: u32,
    },
    DetourClosed {
        stream_id: u64,
    },
}

fn lookup_peer_by_ip_fast(peers: &[PeerFastEntry], ip: IpAddr) -> Option<usize> {
    let mut best: Option<(usize, u8)> = None;
    for (idx, p) in peers.iter().enumerate() {
        if let Some(pfx) = p.matches_allowed_ip(ip)
            && best.is_none_or(|(_, best_pfx)| pfx > best_pfx)
        {
            best = Some((idx, pfx));
        }
    }
    best.map(|(idx, _)| idx)
}

fn route_ip_to_peer_fast(peers: &[PeerFastEntry], pkt: &[u8]) -> Option<usize> {
    if pkt.is_empty() {
        return None;
    }
    let dst_ip = match pkt[0] >> 4 {
        4 if pkt.len() >= 20 => IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19])),
        6 if pkt.len() >= 40 => {
            let mut b = [0u8; 16];
            b.copy_from_slice(&pkt[24..40]);
            IpAddr::V6(Ipv6Addr::from(b))
        }
        _ => return None,
    };
    lookup_peer_by_ip_fast(peers, dst_ip)
}

#[cfg(any(not(target_os = "linux"), test))]
fn route_src_ip_to_peer_fast(peers: &[PeerFastEntry], pkt: &[u8]) -> Option<usize> {
    if pkt.is_empty() {
        return None;
    }
    let src_ip = match pkt[0] >> 4 {
        4 if pkt.len() >= 20 => IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15])),
        6 if pkt.len() >= 40 => {
            let mut b = [0u8; 16];
            b.copy_from_slice(&pkt[8..24]);
            IpAddr::V6(Ipv6Addr::from(b))
        }
        _ => return None,
    };
    lookup_peer_by_ip_fast(peers, src_ip)
}

/// Shared lazy-initialized lock-free work-stealing thread pool for parallel WireGuard/AWG 3.x
/// AEAD crypto (userspace analogue of Linux kernel WireGuard `padata`).
///
/// Spawns at most `available_parallelism().clamp(1, 4) - 1` lightweight helper threads
/// (128 KiB stack each, MIPS32-safe) across the entire process. Uses zero heap allocations per
/// batch and spins briefly (~256 iterations) before parking on a `Condvar` (Dekker/SeqCst wakeup
/// protocol -> zero lost wakeups, zero `futex` syscalls during active bursts, 0% CPU when idle).
#[derive(Clone, Copy)]
struct ActiveJob {
    trampoline: fn(*const (), usize, usize),
    ctx: *const (),
    total: usize,
    stride: usize,
}

fn noop_trampoline(_ctx: *const (), _start: usize, _end: usize) {}

struct PoolShared {
    dispatch_lock: StdMutex<()>,
    job: UnsafeCell<ActiveJob>,
    next_idx: AtomicUsize,
    epoch: AtomicU32,
    pending_helpers: AtomicUsize,
    sleeping_helpers: AtomicUsize,
    worker_panicked: AtomicBool,
    #[cfg(not(target_os = "linux"))]
    wake_mu: StdMutex<()>,
    #[cfg(not(target_os = "linux"))]
    wake_cv: Condvar,
}

#[cfg(target_os = "linux")]
#[inline]
fn futex_wait_u32(atom: &AtomicU32, expected: u32) {
    // SAFETY: `AtomicU32` has the exact 4-byte aligned `u32` layout required by Linux `SYS_futex`.
    // Passing a NULL `timespec` avoids any 32-bit/64-bit `time_t` ABI dependency.
    unsafe {
        libc::syscall(
            libc::SYS_futex,
            atom as *const AtomicU32,
            (libc::FUTEX_WAIT | libc::FUTEX_PRIVATE_FLAG) as libc::c_long,
            expected as libc::c_long,
            std::ptr::null::<libc::timespec>(),
            std::ptr::null::<u32>(),
            0 as libc::c_long,
        );
    }
}

#[cfg(target_os = "linux")]
#[inline]
fn futex_wake_all_u32(atom: &AtomicU32) {
    // SAFETY: `AtomicU32` has the exact 4-byte aligned `u32` layout required by Linux `SYS_futex`.
    unsafe {
        libc::syscall(
            libc::SYS_futex,
            atom as *const AtomicU32,
            (libc::FUTEX_WAKE | libc::FUTEX_PRIVATE_FLAG) as libc::c_long,
            libc::c_int::MAX as libc::c_long,
            std::ptr::null::<libc::timespec>(),
            std::ptr::null::<u32>(),
            0 as libc::c_long,
        );
    }
}

// SAFETY: `job` is written exclusively by the holder of `dispatch_lock` while
// `pending_helpers == 0` (before publishing `epoch` with `SeqCst`) and read by helpers only after
// observing the new `epoch` (`Acquire`/`SeqCst`) and before decrementing `pending_helpers`
// (`AcqRel`). `ctx` always points to a `Sync` closure `&F` on the leader's stack kept alive by
// `WaitHelpersGuard` until `pending_helpers == 0`.
unsafe impl Send for PoolShared {}
unsafe impl Sync for PoolShared {}

/// Scoped disjoint-index mutable slice wrapper for parallel work-stealing ranges.
struct SyncSliceMut<T> {
    ptr: *mut T,
    len: usize,
}

// SAFETY: Callers only access disjoint index ranges `start..end` handed out by atomic
// work-stealing, and `T: Send` permits moving/mutating elements across threads.
unsafe impl<T: Send> Sync for SyncSliceMut<T> {}

impl<T> SyncSliceMut<T> {
    #[inline]
    fn new(slice: &mut [T]) -> Self {
        Self {
            ptr: slice.as_mut_ptr(),
            len: slice.len(),
        }
    }

    /// # Safety
    /// `idx < self.len` and no other thread concurrently accesses index `idx`.
    #[inline]
    #[allow(clippy::mut_from_ref)]
    unsafe fn get_mut(&self, idx: usize) -> &mut T {
        debug_assert!(idx < self.len);
        // SAFETY: Caller guarantees `idx < self.len` and exclusive access to slot `idx`.
        unsafe { &mut *self.ptr.add(idx) }
    }
}

struct WgCryptoPool {
    shared: Arc<PoolShared>,
    num_helpers: usize,
    total_workers: usize,
}

static WG_CRYPTO_POOL: OnceLock<WgCryptoPool> = OnceLock::new();

thread_local! {
    static WG_TLS_RNG: RefCell<FastCsprng> = RefCell::new(FastCsprng::new());
}

impl WgCryptoPool {
    fn global() -> &'static Self {
        WG_CRYPTO_POOL.get_or_init(|| {
            let total_workers = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
                .clamp(1, WG_CRYPTO_MAX_WORKERS);
            let shared = Arc::new(PoolShared {
                dispatch_lock: StdMutex::new(()),
                job: UnsafeCell::new(ActiveJob {
                    trampoline: noop_trampoline,
                    ctx: std::ptr::null(),
                    total: 0,
                    stride: 1,
                }),
                next_idx: AtomicUsize::new(0),
                epoch: AtomicU32::new(0),
                pending_helpers: AtomicUsize::new(0),
                sleeping_helpers: AtomicUsize::new(0),
                worker_panicked: AtomicBool::new(false),
                #[cfg(not(target_os = "linux"))]
                wake_mu: StdMutex::new(()),
                #[cfg(not(target_os = "linux"))]
                wake_cv: Condvar::new(),
            });
            let mut spawned = 0usize;
            for idx in 1..total_workers {
                let s = Arc::clone(&shared);
                let res = std::thread::Builder::new()
                    .name(format!("awgm-wg-crypto-{idx}"))
                    .stack_size(WG_CRYPTO_WORKER_STACK)
                    .spawn(move || Self::helper_loop(s));
                if res.is_ok() {
                    spawned += 1;
                }
            }
            Self {
                shared,
                num_helpers: spawned,
                total_workers: 1 + spawned,
            }
        })
    }

    fn helper_loop(shared: Arc<PoolShared>) {
        #[cfg(target_os = "linux")]
        pin_crypto_helper_off_cpu0();

        struct HelperDoneGuard<'a>(&'a PoolShared);
        impl Drop for HelperDoneGuard<'_> {
            fn drop(&mut self) {
                self.0.pending_helpers.fetch_sub(1, Ordering::AcqRel);
            }
        }

        let mut my_epoch = 0u32;
        loop {
            let mut cur_epoch = shared.epoch.load(Ordering::Relaxed);
            if cur_epoch == my_epoch {
                for _ in 0..WG_CRYPTO_HELPER_SPINS {
                    std::hint::spin_loop();
                    cur_epoch = shared.epoch.load(Ordering::Relaxed);
                    if cur_epoch != my_epoch {
                        break;
                    }
                }
            }
            if cur_epoch != my_epoch {
                fence(Ordering::Acquire);
            } else {
                shared.sleeping_helpers.fetch_add(1, Ordering::SeqCst);
                #[cfg(target_os = "linux")]
                {
                    loop {
                        cur_epoch = shared.epoch.load(Ordering::SeqCst);
                        if cur_epoch != my_epoch {
                            break;
                        }
                        futex_wait_u32(&shared.epoch, my_epoch);
                    }
                }
                #[cfg(not(target_os = "linux"))]
                {
                    cur_epoch = shared.epoch.load(Ordering::SeqCst);
                    if cur_epoch == my_epoch {
                        let mut g = shared.wake_mu.lock().unwrap_or_else(|e| e.into_inner());
                        loop {
                            cur_epoch = shared.epoch.load(Ordering::Acquire);
                            if cur_epoch != my_epoch {
                                break;
                            }
                            g = shared.wake_cv.wait(g).unwrap_or_else(|e| e.into_inner());
                        }
                    }
                }
                shared.sleeping_helpers.fetch_sub(1, Ordering::SeqCst);
            }
            my_epoch = cur_epoch;
            // SAFETY: Observing `cur_epoch != my_epoch` synchronizes with the leader's `SeqCst`
            // store after initializing `job`, and `job` remains immutable until every helper
            // decrements `pending_helpers` in `HelperDoneGuard::drop`.
            let job = unsafe { *shared.job.get() };
            let _done = HelperDoneGuard(&shared);
            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                loop {
                    let start = shared.next_idx.fetch_add(job.stride, Ordering::Relaxed);
                    if start >= job.total {
                        break;
                    }
                    let end = (start + job.stride).min(job.total);
                    (job.trampoline)(job.ctx, start, end);
                }
            }));
            if res.is_err() {
                shared.worker_panicked.store(true, Ordering::Release);
            }
        }
    }

    /// Executes `f(start, end)` over disjoint subranges covering `0..total_items` across the
    /// caller and helper threads with zero heap allocations. If another task currently owns the
    /// helper pool (e.g. concurrent TX+RX on separate cores), falls back immediately to inline
    /// execution without blocking.
    fn execute_in_place<F: Fn(usize, usize) + Sync>(
        &self,
        total_items: usize,
        stride: usize,
        f: &F,
    ) {
        let stride = stride.max(1);
        if total_items == 0 {
            return;
        }
        if total_items <= stride || self.num_helpers == 0 {
            f(0, total_items);
            return;
        }
        let _dispatch_guard = match self.shared.dispatch_lock.try_lock() {
            Ok(g) => g,
            Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => {
                f(0, total_items);
                return;
            }
        };

        fn trampoline<F: Fn(usize, usize) + Sync>(ctx: *const (), start: usize, end: usize) {
            // SAFETY: `ctx` points to `f: &F` on the leader's stack, kept alive by
            // `WaitHelpersGuard` until `pending_helpers == 0`.
            let func = unsafe { &*(ctx as *const F) };
            func(start, end);
        }

        // SAFETY: `_dispatch_guard` is held and the previous call ensured `pending_helpers == 0`,
        // so no helper can read `job` until `epoch` advances below.
        unsafe {
            *self.shared.job.get() = ActiveJob {
                trampoline: trampoline::<F>,
                ctx: (f as *const F).cast::<()>(),
                total: total_items,
                stride,
            };
        }
        self.shared.next_idx.store(0, Ordering::Relaxed);
        self.shared.worker_panicked.store(false, Ordering::Relaxed);
        self.shared
            .pending_helpers
            .store(self.num_helpers, Ordering::Relaxed);

        struct WaitHelpersGuard<'a> {
            shared: &'a PoolShared,
        }
        impl Drop for WaitHelpersGuard<'_> {
            fn drop(&mut self) {
                let mut spins = 0u32;
                while self.shared.pending_helpers.load(Ordering::Relaxed) != 0 {
                    if spins < WG_CRYPTO_LEADER_SPINS {
                        std::hint::spin_loop();
                        spins += 1;
                    } else {
                        std::thread::yield_now();
                    }
                }
                fence(Ordering::Acquire);
            }
        }
        let _wait_guard = WaitHelpersGuard {
            shared: &self.shared,
        };

        let new_epoch = self.shared.epoch.load(Ordering::Relaxed).wrapping_add(1);
        self.shared.epoch.store(new_epoch, Ordering::SeqCst);
        if self.shared.sleeping_helpers.load(Ordering::SeqCst) > 0 {
            #[cfg(target_os = "linux")]
            futex_wake_all_u32(&self.shared.epoch);
            #[cfg(not(target_os = "linux"))]
            {
                let _g = self
                    .shared
                    .wake_mu
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                self.shared.wake_cv.notify_all();
            }
        }

        // Leader participates in work-stealing alongside helpers.
        loop {
            let start = self.shared.next_idx.fetch_add(stride, Ordering::Relaxed);
            if start >= total_items {
                break;
            }
            let end = (start + stride).min(total_items);
            f(start, end);
        }

        drop(_wait_guard);
        if self.shared.worker_panicked.swap(false, Ordering::AcqRel) {
            panic!("WgCryptoPool helper thread panicked");
        }
    }
}

#[cfg(target_os = "linux")]
fn pin_crypto_helper_off_cpu0() {
    // On 4+ logical CPU router SoCs (e.g. MT7621 2C/4T) NIC softirqs heavily load cpu0.
    // Exclude cpu0 only when at least 4 CPUs are allowed so 3+ CPUs (cpu1..) remain for
    // `leader + 2 helpers` without forcing 3 crypto threads onto 2 cores on 3-CPU SoCs.
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        if libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &mut set) != 0 {
            return;
        }
        if !libc::CPU_ISSET(0, &set) {
            return;
        }
        let mut allowed = 0usize;
        for cpu in 0..libc::CPU_SETSIZE as usize {
            if libc::CPU_ISSET(cpu, &set) {
                allowed += 1;
                if allowed >= 4 {
                    break;
                }
            }
        }
        if allowed >= 4 {
            libc::CPU_CLR(0, &mut set);
            let _ = libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set);
        }
    }
}

struct TxSlot {
    kp: Option<Arc<SessionKeypair>>,
    plaintext: Vec<u8>,
    nonce_val: u64,
    msg_type: u32,
    pad_len: usize,
    addr: SocketAddr,
    ok: bool,
}

impl TxSlot {
    fn empty() -> Self {
        Self {
            kp: None,
            plaintext: Vec::new(),
            nonce_val: 0,
            msg_type: 0,
            pad_len: 0,
            addr: SocketAddr::from(([0, 0, 0, 0], 0)),
            ok: false,
        }
    }
}

/// Encrypts `slots[start..end]` in-place into `wire_bufs[start..end]` with zero per-batch
/// allocations. Uses 4-way ARMv8 NEON HPK batching on `aarch64` and single-block MIPS32r2 ASM
/// HPK on `mipsel`.
///
/// # Safety
/// The caller must guarantee exclusive access to indices `start..end` in both `slots` and
/// `wire_bufs`.
unsafe fn encrypt_tx_range(
    start: usize,
    end: usize,
    slots: &SyncSliceMut<TxSlot>,
    wire_bufs: &SyncSliceMut<Vec<u8>>,
    obf: &AwgObfConfig,
) {
    let has_hpk = obf.header_protection_key.is_some();
    let s4 = obf.s4;
    WG_TLS_RNG.with(|cell| {
        let mut rng = cell.borrow_mut();
        for i in start..end {
            // SAFETY: Caller guarantees exclusive access to index `i`.
            let slot = unsafe { slots.get_mut(i) };
            // SAFETY: Caller guarantees exclusive access to index `i`.
            let wire = unsafe { wire_bufs.get_mut(i) };
            let Some(kp) = slot.kp.take() else {
                slot.ok = false;
                continue;
            };
            let plaintext = &slot.plaintext;
            let padded_plain_len = plaintext.len() + slot.pad_len;
            let total_len = s4 + MSG_TRANSPORT_HEADER_SIZE + padded_plain_len + AEAD_TAG_SIZE;
            wire.clear();
            wire.reserve(total_len);
            if s4 > 0 {
                wire.resize(s4, 0);
                rng.fill_bytes(&mut wire[..s4]);
            }
            #[cfg(not(target_arch = "aarch64"))]
            let hdr_start = s4;
            wire.extend_from_slice(&slot.msg_type.to_le_bytes());
            wire.extend_from_slice(&kp.remote_index.to_le_bytes());
            wire.extend_from_slice(&slot.nonce_val.to_le_bytes());
            let hdr_end = wire.len();

            let content_start = hdr_end;
            wire.extend_from_slice(plaintext);
            if slot.pad_len > 0 {
                wire.resize(content_start + padded_plain_len, 0);
            }
            let content_end = wire.len();

            let mut aead_nonce = [0u8; 12];
            aead_nonce[4..12].copy_from_slice(&slot.nonce_val.to_le_bytes());
            slot.ok = match kp.send_cipher.seal_in_place_detached(
                &aead_nonce,
                &[],
                &mut wire[content_start..content_end],
            ) {
                Ok(tag) => {
                    wire.extend_from_slice(&tag);
                    #[cfg(not(target_arch = "aarch64"))]
                    if has_hpk && wire.len() >= HEADER_CIPHER_NONCE_SIZE {
                        let nonce: [u8; HEADER_CIPHER_NONCE_SIZE] =
                            wire[..HEADER_CIPHER_NONCE_SIZE].try_into().unwrap();
                        if let Some(mask) = obf.header_mask16(&nonce) {
                            let hdr = &mut wire[hdr_start..hdr_end];
                            for k in 0..MSG_TRANSPORT_HEADER_SIZE {
                                hdr[k] ^= mask[k];
                            }
                        }
                    }
                    true
                }
                Err(_) => false,
            };
        }
    });

    #[cfg(target_arch = "aarch64")]
    if has_hpk {
        let hdr_start = s4;
        let hdr_end = s4 + MSG_TRANSPORT_HEADER_SIZE;
        let mut i = start;
        while i < end {
            if i + 4 <= end {
                let mut all_ready = true;
                let mut nonces = [[0u8; HEADER_CIPHER_NONCE_SIZE]; 4];
                for k in 0..4 {
                    // SAFETY: Exclusive access to `i + k`.
                    let slot = unsafe { slots.get_mut(i + k) };
                    // SAFETY: Exclusive access to `i + k`.
                    let wire = unsafe { wire_bufs.get_mut(i + k) };
                    if !slot.ok || wire.len() < hdr_end.max(HEADER_CIPHER_NONCE_SIZE) {
                        all_ready = false;
                        break;
                    }
                    nonces[k].copy_from_slice(&wire[..HEADER_CIPHER_NONCE_SIZE]);
                }
                if all_ready && let Some(masks) = obf.header_mask16_x4(&nonces) {
                    for (k, mask) in masks.iter().enumerate() {
                        // SAFETY: Exclusive access to `i + k`.
                        let wire = unsafe { wire_bufs.get_mut(i + k) };
                        let hdr = &mut wire[hdr_start..hdr_end];
                        for b in 0..MSG_TRANSPORT_HEADER_SIZE {
                            hdr[b] ^= mask[b];
                        }
                    }
                    i += 4;
                    continue;
                }
            }
            // SAFETY: Exclusive access to `i`.
            let slot = unsafe { slots.get_mut(i) };
            // SAFETY: Exclusive access to `i`.
            let wire = unsafe { wire_bufs.get_mut(i) };
            if slot.ok && wire.len() >= hdr_end.max(HEADER_CIPHER_NONCE_SIZE) {
                let nonce: [u8; HEADER_CIPHER_NONCE_SIZE] =
                    wire[..HEADER_CIPHER_NONCE_SIZE].try_into().unwrap();
                if let Some(mask) = obf.header_mask16(&nonce) {
                    let hdr = &mut wire[hdr_start..hdr_end];
                    for b in 0..MSG_TRANSPORT_HEADER_SIZE {
                        hdr[b] ^= mask[b];
                    }
                }
            }
            i += 1;
        }
    }
}

#[cfg(any(target_os = "linux", test))]
#[derive(Clone, Copy)]
struct DecryptedRxMeta {
    peer_idx: usize,
    is_current: bool,
    counter: u64,
    plain_start: usize,
    plain_end: usize,
    trimmed_end: usize,
    src_ip: Option<IpAddr>,
    tcp_csum_verified: bool,
}

#[cfg(any(target_os = "linux", test))]
struct RxSlotResult {
    handshake_copy: Option<Vec<u8>>,
    decrypted: Option<DecryptedRxMeta>,
}

#[cfg(any(target_os = "linux", test))]
impl RxSlotResult {
    fn empty() -> Self {
        Self {
            handshake_copy: None,
            decrypted: None,
        }
    }
}

/// Extracts IPv4/IPv6 trimmed length, source IP, and (when TCP) verifies the IP+TCP checksum
/// while the decrypted payload is still hot in L1 cache.
#[cfg(any(target_os = "linux", test))]
#[inline]
fn parse_and_verify_decrypted_ip(plain: &[u8]) -> Option<(usize, IpAddr, bool)> {
    if plain.is_empty() || plain[0] == 0 {
        return None;
    }
    match plain[0] >> 4 {
        4 => {
            if plain.len() < 20 {
                return None;
            }
            let total_len = u16::from_be_bytes([plain[2], plain[3]]) as usize;
            if total_len < 20 || total_len > plain.len() {
                return None;
            }
            let src = IpAddr::V4(Ipv4Addr::new(plain[12], plain[13], plain[14], plain[15]));
            let tcp_ok = plain[9] == 6 && awgm_proto::verify_l3_tcp_checksum(&plain[..total_len]);
            Some((total_len, src, tcp_ok))
        }
        6 => {
            if plain.len() < 40 {
                return None;
            }
            let payload_len = u16::from_be_bytes([plain[4], plain[5]]) as usize;
            let total_len = 40 + payload_len;
            if total_len > plain.len() {
                return None;
            }
            let mut src_b = [0u8; 16];
            src_b.copy_from_slice(&plain[8..24]);
            let src = IpAddr::V6(Ipv6Addr::from(src_b));
            let tcp_ok = plain[6] == 6 && awgm_proto::verify_l3_tcp_checksum(&plain[..total_len]);
            Some((total_len, src, tcp_ok))
        }
        _ => None,
    }
}

#[cfg(any(target_os = "linux", test))]
#[allow(clippy::too_many_arguments)]
#[inline]
fn decrypt_rx_slot(
    pkt: &mut [u8],
    head_pad: usize,
    len: usize,
    snap: &DataPlaneSnapshot,
    obf: &AwgObfConfig,
    batch_now: Instant,
    has_hpk: bool,
    hdr_mask: [u8; MSG_TRANSPORT_HEADER_SIZE],
) -> RxSlotResult {
    let mut handshake_copy = None;
    let mut decrypted = None;
    let raw = &mut pkt[head_pad..head_pad + len];
    let padding = obf.s4;
    let type_hash = [hdr_mask[0], hdr_mask[1], hdr_mask[2], hdr_mask[3]];

    if snap.any_pending_hs {
        let maybe_resp = obf.probe_type(raw, WgMsgKind::Response, type_hash, snap.has_reserved);
        let maybe_cookie = !obf.disable_cookies
            && obf.probe_type(raw, WgMsgKind::Cookie, type_hash, snap.has_reserved);
        if maybe_resp || maybe_cookie {
            handshake_copy = Some(raw.to_vec());
        }
    }

    if obf.probe_type(raw, WgMsgKind::Transport, type_hash, snap.has_reserved) {
        if has_hpk {
            let hdr = &mut raw[padding..padding + MSG_TRANSPORT_HEADER_SIZE];
            for k in 0..MSG_TRANSPORT_HEADER_SIZE {
                hdr[k] ^= hdr_mask[k];
            }
        }
        let msg = &mut raw[padding..];
        if msg.len() >= MSG_TRANSPORT_MIN_SIZE {
            let receiver_index = u32::from_le_bytes([msg[4], msg[5], msg[6], msg[7]]);
            let counter = u64::from_le_bytes([
                msg[8], msg[9], msg[10], msg[11], msg[12], msg[13], msg[14], msg[15],
            ]);
            let content_end = msg.len() - AEAD_TAG_SIZE;
            let mut tag = [0u8; AEAD_TAG_SIZE];
            tag.copy_from_slice(&msg[content_end..]);
            let mut aead_nonce = [0u8; 12];
            aead_nonce[4..12].copy_from_slice(&counter.to_le_bytes());

            for (peer_idx, peer) in snap.peers.iter().enumerate() {
                let Some((kp, is_current)) = (if let Some(cur) = peer.current.as_ref()
                    && cur.local_index == receiver_index
                {
                    Some((cur, true))
                } else if let Some(prev) = peer.previous.as_ref()
                    && prev.local_index == receiver_index
                {
                    Some((prev, false))
                } else {
                    None
                }) else {
                    continue;
                };
                if batch_now.saturating_duration_since(kp.created) >= kp.reject_after {
                    continue;
                }
                if kp
                    .recv_cipher
                    .open_in_place_detached(
                        &aead_nonce,
                        &[],
                        &mut msg[MSG_TRANSPORT_HEADER_SIZE..content_end],
                        &tag,
                    )
                    .is_ok()
                {
                    let plain = &msg[MSG_TRANSPORT_HEADER_SIZE..content_end];
                    let plain_start = head_pad + padding + MSG_TRANSPORT_HEADER_SIZE;
                    let plain_end = head_pad + padding + content_end;
                    let (trimmed_end, src_ip, tcp_csum_verified) =
                        match parse_and_verify_decrypted_ip(plain) {
                            Some((tlen, src, tcp_ok)) => (plain_start + tlen, Some(src), tcp_ok),
                            None => (0, None, false),
                        };
                    decrypted = Some(DecryptedRxMeta {
                        peer_idx,
                        is_current,
                        counter,
                        plain_start,
                        plain_end,
                        trimmed_end,
                        src_ip,
                        tcp_csum_verified,
                    });
                    break;
                }
            }
        }
    }

    RxSlotResult {
        handshake_copy,
        decrypted,
    }
}

/// Decrypts `pkts[start..end]` in-place and writes per-slot metadata into `results[start..end]`.
///
/// # Safety
/// The caller must guarantee exclusive access to indices `start..end` in both `pkts` and `results`.
#[cfg(any(target_os = "linux", test))]
#[allow(clippy::too_many_arguments)]
unsafe fn decrypt_rx_range(
    start: usize,
    end: usize,
    pkts: &SyncSliceMut<Vec<u8>>,
    results: &SyncSliceMut<RxSlotResult>,
    lens: &[usize],
    src_addrs: &[Option<SocketAddr>],
    head_pad: usize,
    snap: &DataPlaneSnapshot,
    obf: &AwgObfConfig,
    batch_now: Instant,
) {
    let has_hpk = obf.header_protection_key.is_some();
    let mut i = start;
    while i < end {
        #[cfg(target_arch = "aarch64")]
        if has_hpk && i + 4 <= end {
            let mut all_valid = true;
            let mut nonces = [[0u8; HEADER_CIPHER_NONCE_SIZE]; 4];
            for k in 0..4 {
                let idx = i + k;
                let len = lens[idx];
                if src_addrs[idx].is_none() || len < MSG_TRANSPORT_MIN_SIZE {
                    all_valid = false;
                    break;
                }
                // SAFETY: Exclusive access to `idx`.
                let pkt = unsafe { pkts.get_mut(idx) };
                nonces[k].copy_from_slice(&pkt[head_pad..head_pad + HEADER_CIPHER_NONCE_SIZE]);
            }
            if all_valid && let Some(masks) = obf.header_mask16_x4(&nonces) {
                for (k, mask) in masks.into_iter().enumerate() {
                    let idx = i + k;
                    // SAFETY: Exclusive access to `idx`.
                    let pkt = unsafe { pkts.get_mut(idx) };
                    // SAFETY: Exclusive access to `idx`.
                    let res = unsafe { results.get_mut(idx) };
                    *res =
                        decrypt_rx_slot(pkt, head_pad, lens[idx], snap, obf, batch_now, true, mask);
                }
                i += 4;
                continue;
            }
        }

        let len = lens[i];
        // SAFETY: Exclusive access to `i`.
        let res = unsafe { results.get_mut(i) };
        if src_addrs[i].is_some() && len >= MSG_TRANSPORT_MIN_SIZE {
            // SAFETY: Exclusive access to `i`.
            let pkt = unsafe { pkts.get_mut(i) };
            let hdr_mask = if has_hpk {
                let nonce: [u8; HEADER_CIPHER_NONCE_SIZE] = pkt
                    [head_pad..head_pad + HEADER_CIPHER_NONCE_SIZE]
                    .try_into()
                    .unwrap();
                obf.header_mask16(&nonce).unwrap_or([0u8; 16])
            } else {
                [0u8; MSG_TRANSPORT_HEADER_SIZE]
            };
            *res = decrypt_rx_slot(pkt, head_pad, len, snap, obf, batch_now, has_hpk, hdr_mask);
        } else {
            res.handshake_copy = None;
            res.decrypted = None;
        }
        i += 1;
    }
}

/// Completes replay-window validation (holding `kp.replay` once across consecutive packets of the
/// same peer/keypair), AllowedIPs/RPF enforcement, rekey signaling, and zero-copy batched L3
/// dispatch strictly in original packet order.
#[cfg(any(target_os = "linux", test))]
#[allow(clippy::too_many_arguments)]
fn finalize_rx_slots(
    pkts: &mut [Vec<u8>],
    results: &mut [RxSlotResult],
    src_addrs: &[Option<SocketAddr>],
    n: usize,
    pkt_cap: usize,
    snap: &DataPlaneSnapshot,
    padding: usize,
    inbound_disp: &L3Dispatcher,
    ctrl_tx: &mpsc::Sender<CtrlEvent>,
    dispatch_batch: &mut Vec<L3RxPacket>,
    taken_slots: &mut Vec<usize>,
    refill_bufs: &mut Vec<Vec<u8>>,
    now: Instant,
) {
    dispatch_batch.clear();
    taken_slots.clear();
    let single_peer = snap.peers.len() == 1;
    let mut active_replay: Option<(usize, bool, std::sync::MutexGuard<'_, ReplayFilter>)> = None;

    for i in 0..n {
        let Some(src_addr) = src_addrs[i] else {
            results[i].handshake_copy = None;
            results[i].decrypted = None;
            continue;
        };
        if let Some(hs) = results[i].handshake_copy.take() {
            let _ = ctrl_tx.try_send(CtrlEvent::HandshakePacket { raw: hs, src_addr });
        }
        let Some(meta) = results[i].decrypted.take() else {
            continue;
        };
        let Some(peer) = snap.peers.get(meta.peer_idx) else {
            continue;
        };
        let kp = if meta.is_current {
            peer.current.as_ref()
        } else {
            peer.previous.as_ref()
        };
        let Some(kp) = kp else {
            continue;
        };

        let same_lock = active_replay
            .as_ref()
            .is_some_and(|(p, cur, _)| *p == meta.peer_idx && *cur == meta.is_current);
        if !same_lock {
            drop(active_replay.take());
            active_replay = Some((
                meta.peer_idx,
                meta.is_current,
                kp.replay.lock().unwrap_or_else(|e| e.into_inner()),
            ));
        }
        let replay = &mut active_replay.as_mut().unwrap().2;
        if !replay.validate_and_record(meta.counter) {
            continue;
        }

        let obs_window = padding + MSG_TRANSPORT_MIN_SIZE + (meta.plain_end - meta.plain_start);
        peer.activity.observe_udp_window(obs_window);

        let need_rekey = if meta.is_current && kp.should_rekey_at(now) {
            kp.rekey_needed.store(true, Ordering::Relaxed);
            !kp.rekey_notified.swap(true, Ordering::Relaxed)
        } else {
            false
        };

        if peer.active_addr != Some(src_addr)
            && !peer.roam_notified.swap(true, Ordering::Relaxed)
            && ctrl_tx
                .try_send(CtrlEvent::PeerRoamed {
                    peer_idx: meta.peer_idx,
                    src_addr,
                    local_index: kp.local_index,
                })
                .is_err()
        {
            peer.roam_notified.store(false, Ordering::Relaxed);
        }

        if let Some(src_ip) = meta.src_ip
            && meta.trimmed_end > meta.plain_start
            && peer.matches_allowed_ip(src_ip).is_some()
        {
            peer.activity.note_recv(true);
            let rpf_ok =
                single_peer || lookup_peer_by_ip_fast(&snap.peers, src_ip) == Some(meta.peer_idx);
            if rpf_ok {
                let buf = std::mem::take(&mut pkts[i]);
                taken_slots.push(i);
                dispatch_batch.push(L3RxPacket {
                    buf,
                    start: meta.plain_start,
                    end: meta.trimmed_end,
                    tcp_csum_verified: meta.tcp_csum_verified,
                });
            }
        } else {
            peer.activity.note_recv(false);
        }

        if need_rekey
            && ctrl_tx
                .try_send(CtrlEvent::NeedRekey(meta.peer_idx))
                .is_err()
            && let Some(cur) = peer.current.as_ref()
        {
            cur.rekey_notified.store(false, Ordering::Relaxed);
        }
    }

    // Drop replay lock before dispatching into channels and refilling pooled RX buffers.
    drop(active_replay);

    if !dispatch_batch.is_empty() {
        inbound_disp.dispatch_batch(dispatch_batch);
    }
    if !taken_slots.is_empty() {
        awgm_proto::take_l3_rx_bufs(refill_bufs, taken_slots.len(), pkt_cap);
        for (&slot, buf) in taken_slots.iter().zip(refill_bufs.drain(..)) {
            pkts[slot] = buf;
        }
        taken_slots.clear();
    }
}

#[cfg(target_os = "linux")]
fn process_rx_batch_at(
    rx_bufs: &mut RxBatchBuffers,
    n: usize,
    snap: &Arc<DataPlaneSnapshot>,
    obf: &Arc<AwgObfConfig>,
    inbound_disp: &L3Dispatcher,
    ctrl_tx: &mpsc::Sender<CtrlEvent>,
    batch_now: Instant,
) {
    rx_bufs.need_prepare = true;
    let pool = WgCryptoPool::global();

    let mut valid_count = 0usize;
    for i in 0..n {
        if rx_bufs.src_addrs[i].is_some() && rx_bufs.lens[i] >= MSG_TRANSPORT_MIN_SIZE {
            valid_count += 1;
        }
    }
    if valid_count == 0 {
        return;
    }

    let head_pad = rx_bufs.head_pad;
    let pkts_sync = SyncSliceMut::new(&mut rx_bufs.pkts[..n]);
    let results_sync = SyncSliceMut::new(&mut rx_bufs.results[..n]);
    let lens = &rx_bufs.lens[..n];
    let src_addrs = &rx_bufs.src_addrs[..n];

    if valid_count >= WG_PARALLEL_MIN_BATCH && pool.total_workers > 1 {
        pool.execute_in_place(n, WG_CRYPTO_STRIDE, &|start, end| {
            // SAFETY: `execute_in_place` hands out strictly disjoint `start..end` ranges.
            unsafe {
                decrypt_rx_range(
                    start,
                    end,
                    &pkts_sync,
                    &results_sync,
                    lens,
                    src_addrs,
                    head_pad,
                    snap,
                    obf,
                    batch_now,
                );
            }
        });
    } else {
        // SAFETY: Single-threaded access over `0..n`.
        unsafe {
            decrypt_rx_range(
                0,
                n,
                &pkts_sync,
                &results_sync,
                lens,
                src_addrs,
                head_pad,
                snap,
                obf,
                batch_now,
            );
        }
    }

    finalize_rx_slots(
        &mut rx_bufs.pkts,
        &mut rx_bufs.results,
        &rx_bufs.src_addrs,
        n,
        rx_bufs.pkt_cap,
        snap,
        obf.s4,
        inbound_disp,
        ctrl_tx,
        &mut rx_bufs.dispatch_batch,
        &mut rx_bufs.taken_slots,
        &mut rx_bufs.refill_bufs,
        batch_now,
    );
}

/// Dedicated TX worker task: drains IP packets from `rx_from_stack` in batches of up to 64,
/// encrypts in-place (parallelized across `WgCryptoPool` on multi-core hosts with zero per-batch
/// allocations) into reusable slab buffers using lock-free `FastCsprng` + `AtomicU64` nonces,
/// and transmits via Linux `sendmmsg`. Runs concurrently with `run_rx_worker`.
async fn run_tx_worker(
    mut rx_from_stack: mpsc::Receiver<Vec<u8>>,
    mut snap_rx: watch::Receiver<Arc<DataPlaneSnapshot>>,
    stage_tx: mpsc::Sender<(usize, Vec<u8>)>,
    ctrl_tx: mpsc::Sender<CtrlEvent>,
    mut obf: AwgObfConfig,
    mtu: usize,
    coarse_clock: Arc<CoarseClock>,
) {
    obf.ensure_header_cipher();
    let obf = Arc::new(obf);
    let mut snap = snap_rx.borrow_and_update().clone();
    let mut rng = FastCsprng::new();
    let mut ip_batch: Vec<Vec<u8>> = Vec::with_capacity(WG_BATCH_SIZE);
    let slab_cap = (mtu + obf.s4 + 256).max(2048);
    let mut wire_bufs: Vec<Vec<u8>> = (0..WG_BATCH_SIZE)
        .map(|_| Vec::with_capacity(slab_cap))
        .collect();
    let mut tx_slots: Vec<TxSlot> = (0..WG_BATCH_SIZE).map(|_| TxSlot::empty()).collect();
    let mut wire_addrs: Vec<SocketAddr> = Vec::with_capacity(WG_BATCH_SIZE);
    let mut recycle_plaintexts: Vec<Vec<u8>> = Vec::with_capacity(WG_BATCH_SIZE);
    #[cfg(target_os = "linux")]
    let mut scratch_tx: Option<TxMmsgScratch> = None;
    let pool = WgCryptoPool::global();

    loop {
        let first_pkt = tokio::select! {
            biased;
            changed = snap_rx.changed() => {
                if changed.is_err() {
                    break;
                }
                snap = snap_rx.borrow_and_update().clone();
                coarse_clock.refresh();
                continue;
            }
            maybe_pkt = rx_from_stack.recv() => match maybe_pkt {
                Some(p) => p,
                None => break,
            },
        };
        ip_batch.clear();
        ip_batch.push(first_pkt);
        while ip_batch.len() < WG_BATCH_SIZE {
            match rx_from_stack.try_recv() {
                Ok(p) => ip_batch.push(p),
                Err(_) => break,
            }
        }

        if snap_rx.has_changed().unwrap_or(false) {
            snap = snap_rx.borrow_and_update().clone();
            coarse_clock.refresh();
        }

        let batch_now = coarse_clock.now();
        let now_sec = coarse_clock.now_sec_nonzero();
        wire_addrs.clear();
        let mut job_count = 0usize;

        for pkt in ip_batch.drain(..) {
            let Some(peer_idx) = route_ip_to_peer_fast(&snap.peers, &pkt) else {
                continue;
            };
            let peer = &snap.peers[peer_idx];
            if let Some(kp) = peer.current.as_ref()
                && !kp.is_expired_at(batch_now)
                && let Some(addr) = peer.active_addr
                && snap.transport.is_ready_for(addr)
            {
                let Some(nonce_val) = kp.next_send_nonce_at(batch_now) else {
                    let _ = stage_tx.try_send((peer_idx, pkt));
                    continue;
                };
                let obs_window = obf.s4 + MSG_TRANSPORT_MIN_SIZE + pkt.len();
                let udp_window = peer.activity.observe_udp_window(obs_window);
                let pad_len =
                    obf.transport_padding_len_with_rng(pkt.len(), mtu, udp_window, &mut rng);
                let msg_type =
                    obf.pick_msg_type_with_rng(MSG_TRANSPORT_TYPE, obf.h4, peer.reserved, &mut rng);
                peer.activity.note_sent(now_sec);
                if kp.should_rekey_at(batch_now) {
                    kp.rekey_needed.store(true, Ordering::Relaxed);
                    if !kp.rekey_notified.swap(true, Ordering::Relaxed)
                        && ctrl_tx.try_send(CtrlEvent::NeedRekey(peer_idx)).is_err()
                    {
                        kp.rekey_notified.store(false, Ordering::Relaxed);
                    }
                }
                let slot = &mut tx_slots[job_count];
                slot.kp = Some(Arc::clone(kp));
                slot.plaintext = pkt;
                slot.nonce_val = nonce_val;
                slot.msg_type = msg_type;
                slot.pad_len = pad_len;
                slot.addr = addr;
                slot.ok = false;
                job_count += 1;
            } else {
                let _ = stage_tx.try_send((peer_idx, pkt));
            }
        }

        if job_count == 0 {
            continue;
        }

        {
            let slots_sync = SyncSliceMut::new(&mut tx_slots[..job_count]);
            let wires_sync = SyncSliceMut::new(&mut wire_bufs[..job_count]);
            if job_count >= WG_PARALLEL_MIN_BATCH && pool.total_workers > 1 {
                pool.execute_in_place(job_count, WG_CRYPTO_STRIDE, &|start, end| {
                    // SAFETY: `execute_in_place` hands out strictly disjoint `start..end` ranges.
                    unsafe {
                        encrypt_tx_range(start, end, &slots_sync, &wires_sync, &obf);
                    }
                });
            } else {
                // SAFETY: Single-threaded access over `0..job_count`.
                unsafe {
                    encrypt_tx_range(0, job_count, &slots_sync, &wires_sync, &obf);
                }
            }
        }

        let mut wire_count = 0usize;
        recycle_plaintexts.clear();
        for (i, slot) in tx_slots.iter_mut().enumerate().take(job_count) {
            recycle_plaintexts.push(std::mem::take(&mut slot.plaintext));
            if slot.ok {
                if wire_count != i {
                    wire_bufs.swap(wire_count, i);
                }
                wire_addrs.push(slot.addr);
                wire_count += 1;
            }
        }
        awgm_proto::recycle_l3_pkt_bufs(recycle_plaintexts.drain(..));

        if wire_count > 0 {
            #[cfg(target_os = "linux")]
            let failed_sid = send_transport_batch(
                &snap.transport,
                &wire_bufs[..wire_count],
                &wire_addrs[..wire_count],
                &mut scratch_tx,
            )
            .await;
            #[cfg(not(target_os = "linux"))]
            let failed_sid = send_transport_batch(
                &snap.transport,
                &wire_bufs[..wire_count],
                &wire_addrs[..wire_count],
            )
            .await;
            if let Some(stream_id) = failed_sid {
                let _ = ctrl_tx.try_send(CtrlEvent::DetourClosed { stream_id });
            }
        }
    }
}

/// Processes one incoming UDP datagram on the RX fast path:
/// - Computes AWG 3.x HPK ChaCha20 header keystream ONCE (`hdr_mask[16]`) instead of twice.
/// - Forwards candidate Response/Cookie packets to Control when `any_pending_hs` is active
///   without blocking Transport fallthrough (preserving `random_trailers = true` collision safety).
/// - Decrypts Transport in-place, enforces RFC 6479 replay + global RPF, and dispatches to L3/stack.
#[cfg(test)]
fn handle_rx_datagram(
    raw: &mut [u8],
    src_addr: SocketAddr,
    snap: &DataPlaneSnapshot,
    obf: &AwgObfConfig,
    inbound_disp: &L3Dispatcher,
    ctrl_tx: &mpsc::Sender<CtrlEvent>,
) {
    handle_rx_datagram_at(
        raw,
        src_addr,
        snap,
        obf,
        inbound_disp,
        ctrl_tx,
        Instant::now(),
    );
}

#[cfg(any(not(target_os = "linux"), test))]
fn handle_rx_datagram_at(
    raw: &mut [u8],
    src_addr: SocketAddr,
    snap: &DataPlaneSnapshot,
    obf: &AwgObfConfig,
    inbound_disp: &L3Dispatcher,
    ctrl_tx: &mpsc::Sender<CtrlEvent>,
    now: Instant,
) {
    if raw.len() < MSG_TRANSPORT_MIN_SIZE {
        return;
    }

    let mut hdr_mask = [0u8; MSG_TRANSPORT_HEADER_SIZE];
    let has_hpk = obf.header_protection_key.is_some();
    if has_hpk {
        obf.apply_header_mask(raw, &mut hdr_mask);
    }
    let type_hash = [hdr_mask[0], hdr_mask[1], hdr_mask[2], hdr_mask[3]];

    if snap.any_pending_hs {
        let maybe_resp = obf.probe_type(raw, WgMsgKind::Response, type_hash, snap.has_reserved);
        let maybe_cookie = !obf.disable_cookies
            && obf.probe_type(raw, WgMsgKind::Cookie, type_hash, snap.has_reserved);
        if maybe_resp || maybe_cookie {
            let _ = ctrl_tx.try_send(CtrlEvent::HandshakePacket {
                raw: raw.to_vec(),
                src_addr,
            });
        }
    }

    if !obf.probe_type(raw, WgMsgKind::Transport, type_hash, snap.has_reserved) {
        return;
    }

    let padding = obf.s4;
    if has_hpk {
        let hdr = &mut raw[padding..padding + MSG_TRANSPORT_HEADER_SIZE];
        for i in 0..MSG_TRANSPORT_HEADER_SIZE {
            hdr[i] ^= hdr_mask[i];
        }
    }
    let msg = &mut raw[padding..];

    for (peer_idx, peer) in snap.peers.iter().enumerate() {
        if let Some((maybe_ip, need_rekey, local_index)) =
            decrypt_transport_with_entry_at(peer, msg, padding, now)
        {
            if peer.active_addr != Some(src_addr)
                && !peer.roam_notified.swap(true, Ordering::Relaxed)
                && ctrl_tx
                    .try_send(CtrlEvent::PeerRoamed {
                        peer_idx,
                        src_addr,
                        local_index,
                    })
                    .is_err()
            {
                peer.roam_notified.store(false, Ordering::Relaxed);
            }
            if let Some(ip_pkt) = maybe_ip
                && route_src_ip_to_peer_fast(&snap.peers, &ip_pkt) == Some(peer_idx)
            {
                inbound_disp.dispatch(ip_pkt);
            }
            if need_rekey
                && ctrl_tx.try_send(CtrlEvent::NeedRekey(peer_idx)).is_err()
                && let Some(cur) = peer.current.as_ref()
            {
                cur.rekey_notified.store(false, Ordering::Relaxed);
            }
            return;
        }
    }
}

#[cfg(test)]
async fn run_rx_worker(
    snap_rx: watch::Receiver<Arc<DataPlaneSnapshot>>,
    ctrl_tx: mpsc::Sender<CtrlEvent>,
    inbound_disp: L3Dispatcher,
    obf: AwgObfConfig,
    mtu: usize,
) {
    run_rx_worker_with_clock(snap_rx, ctrl_tx, inbound_disp, obf, mtu, None).await;
}

/// Dedicated RX worker task: drains incoming UDP packets in batches of up to 64 via Linux
/// `recvmmsg` and runs Transport AEAD decryption (parallelized across `WgCryptoPool` on
/// multi-core hosts) + ordered replay/L3 dispatch in parallel with `run_tx_worker`.
async fn run_rx_worker_with_clock(
    mut snap_rx: watch::Receiver<Arc<DataPlaneSnapshot>>,
    ctrl_tx: mpsc::Sender<CtrlEvent>,
    inbound_disp: L3Dispatcher,
    mut obf: AwgObfConfig,
    mtu: usize,
    coarse_clock: Option<Arc<CoarseClock>>,
) {
    obf.ensure_header_cipher();
    let obf = Arc::new(obf);
    let mut snap = snap_rx.borrow_and_update().clone();
    let max_pad = obf.s4.max(obf.s2).max(obf.s3);
    let head_pad = (4 - (obf.s4 & 3)) & 3;
    let rx_pkt_cap = (mtu + max_pad + head_pad + 512).clamp(2560, 65_536);
    #[cfg(not(target_os = "linux"))]
    let mut detour_buf: Option<Vec<u8>> = None;
    let mut closed_stream_id: Option<u64> = None;
    #[cfg(target_os = "linux")]
    let mut rx_bufs: Option<Box<RxBatchBuffers>> = None;
    #[cfg(not(target_os = "linux"))]
    let mut udp_buf_v4: Option<Vec<u8>> = None;
    #[cfg(not(target_os = "linux"))]
    let mut udp_buf_v6: Option<Vec<u8>> = None;

    loop {
        match &snap.transport {
            WgTransport::Detour(det) => {
                let active_stream = det
                    .stream
                    .as_ref()
                    .filter(|_| closed_stream_id != Some(det.stream_id))
                    .cloned();
                if let Some(stream) = active_stream {
                    let sid = det.stream_id;
                    #[cfg(target_os = "linux")]
                    let rx_res = {
                        let bufs = rx_bufs.get_or_insert_with(|| {
                            Box::new(RxBatchBuffers::new(rx_pkt_cap, obf.s4))
                        });
                        // Detour mutably borrows `bufs.pkts[0]` below; force re-preparation before
                        // any subsequent Direct `recvmmsg_raw` call even if `recv_from` is cancelled.
                        bufs.need_prepare = true;
                        let hp = bufs.head_pad;
                        tokio::select! {
                            changed = snap_rx.changed() => {
                                if changed.is_err() {
                                    break;
                                }
                                snap = snap_rx.borrow_and_update().clone();
                                if let Some(ref c) = coarse_clock {
                                    c.refresh();
                                }
                                continue;
                            }
                            recv_res = stream.recv_from(&mut bufs.pkts[0][hp..]) => recv_res,
                        }
                    };
                    #[cfg(not(target_os = "linux"))]
                    let rx_res = {
                        let buf = detour_buf.get_or_insert_with(|| vec![0u8; rx_pkt_cap]);
                        tokio::select! {
                            changed = snap_rx.changed() => {
                                if changed.is_err() {
                                    break;
                                }
                                snap = snap_rx.borrow_and_update().clone();
                                if let Some(ref c) = coarse_clock {
                                    c.refresh();
                                }
                                continue;
                            }
                            recv_res = stream.recv_from(buf) => recv_res,
                        }
                    };
                    let mut detour_err: Option<std::io::Error> = None;
                    match rx_res {
                        Ok((n, src_target)) => {
                            if snap_rx.has_changed().unwrap_or(false) {
                                snap = snap_rx.borrow_and_update().clone();
                                if let Some(ref c) = coarse_clock {
                                    c.refresh();
                                }
                            }
                            #[cfg(target_os = "linux")]
                            {
                                let bufs = rx_bufs.get_or_insert_with(|| {
                                    Box::new(RxBatchBuffers::new(rx_pkt_cap, obf.s4))
                                });
                                let hp = bufs.head_pad;
                                bufs.lens[0] = n;
                                bufs.src_addrs[0] = resolve_detour_src_addr(src_target, &snap);
                                let mut batch_n = 1usize;
                                while batch_n < WG_BATCH_SIZE {
                                    match stream.try_recv_from(&mut bufs.pkts[batch_n][hp..]) {
                                        Ok(Some((m, st))) => {
                                            bufs.lens[batch_n] = m;
                                            bufs.src_addrs[batch_n] =
                                                resolve_detour_src_addr(st, &snap);
                                            batch_n += 1;
                                        }
                                        Ok(None) => break,
                                        Err(e) => {
                                            detour_err = Some(e);
                                            break;
                                        }
                                    }
                                }
                                let batch_now = coarse_clock
                                    .as_deref()
                                    .map_or_else(Instant::now, CoarseClock::now);
                                process_rx_batch_at(
                                    bufs,
                                    batch_n,
                                    &snap,
                                    &obf,
                                    &inbound_disp,
                                    &ctrl_tx,
                                    batch_now,
                                );
                            }
                            #[cfg(not(target_os = "linux"))]
                            {
                                let buf = detour_buf.get_or_insert_with(|| vec![0u8; rx_pkt_cap]);
                                if let Some(src_addr) = resolve_detour_src_addr(src_target, &snap) {
                                    let batch_now = coarse_clock
                                        .as_deref()
                                        .map_or_else(Instant::now, CoarseClock::now);
                                    handle_rx_datagram_at(
                                        &mut buf[..n],
                                        src_addr,
                                        &snap,
                                        &obf,
                                        &inbound_disp,
                                        &ctrl_tx,
                                        batch_now,
                                    );
                                }
                            }
                        }
                        Err(e) => {
                            detour_err = Some(e);
                        }
                    }
                    if let Some(e) = detour_err {
                        if snap_rx.has_changed().unwrap_or(false) {
                            snap = snap_rx.borrow_and_update().clone();
                            if let Some(ref c) = coarse_clock {
                                c.refresh();
                            }
                        }
                        let still_same_stream = matches!(
                            &snap.transport,
                            WgTransport::Detour(d)
                                if d.stream_id == sid && d.stream.is_some()
                        );
                        if still_same_stream {
                            if is_fatal_detour_io_err(&e) {
                                let mut notify_sent = false;
                                loop {
                                    tokio::select! {
                                        res = ctrl_tx.send(CtrlEvent::DetourClosed { stream_id: sid }) => {
                                            let _ = res;
                                            notify_sent = true;
                                            break;
                                        }
                                        changed = snap_rx.changed() => {
                                            if changed.is_err() {
                                                return;
                                            }
                                            snap = snap_rx.borrow_and_update().clone();
                                            if let Some(ref c) = coarse_clock {
                                                c.refresh();
                                            }
                                            let still_same = matches!(
                                                &snap.transport,
                                                WgTransport::Detour(d)
                                                    if d.stream_id == sid && d.stream.is_some()
                                            );
                                            if !still_same {
                                                break;
                                            }
                                        }
                                    }
                                }
                                if notify_sent {
                                    closed_stream_id = Some(sid);
                                }
                            } else {
                                tokio::time::sleep(Duration::from_millis(10)).await;
                            }
                        }
                    }
                } else {
                    if snap_rx.changed().await.is_err() {
                        break;
                    }
                    snap = snap_rx.borrow_and_update().clone();
                    if let Some(ref c) = coarse_clock {
                        c.refresh();
                    }
                }
            }
            WgTransport::Direct(udp) => {
                #[cfg(target_os = "linux")]
                {
                    let v4 = udp.v4.clone();
                    let v6 = udp.v6.clone();
                    tokio::select! {
                        changed = snap_rx.changed() => {
                            if changed.is_err() {
                                break;
                            }
                            snap = snap_rx.borrow_and_update().clone();
                            if let Some(ref c) = coarse_clock {
                                c.refresh();
                            }
                        }
                        res = wait_readable_opt(v4.as_deref()) => {
                            if res.is_err() {
                                tokio::time::sleep(Duration::from_millis(50)).await;
                                continue;
                            }
                            if snap_rx.has_changed().unwrap_or(false) {
                                snap = snap_rx.borrow_and_update().clone();
                                if let Some(ref c) = coarse_clock {
                                    c.refresh();
                                }
                            }
                            if let WgTransport::Direct(cur_udp) = &snap.transport
                                && let Some(sock) = cur_udp.v4.clone()
                            {
                                let bufs = rx_bufs.get_or_insert_with(|| {
                                    Box::new(RxBatchBuffers::new(rx_pkt_cap, obf.s4))
                                });
                                for _ in 0..8 {
                                    match sock.try_io(Interest::READABLE, || recvmmsg_raw(sock.as_raw_fd(), bufs)) {
                                        Ok(0) => break,
                                        Ok(n) => {
                                            if snap_rx.has_changed().unwrap_or(false) {
                                                snap = snap_rx.borrow_and_update().clone();
                                                if let Some(ref c) = coarse_clock {
                                                    c.refresh();
                                                }
                                            }
                                            let batch_now = coarse_clock
                                                .as_deref()
                                                .map_or_else(Instant::now, CoarseClock::now);
                                            process_rx_batch_at(
                                                bufs,
                                                n,
                                                &snap,
                                                &obf,
                                                &inbound_disp,
                                                &ctrl_tx,
                                                batch_now,
                                            );
                                            let still_same = matches!(
                                                &snap.transport,
                                                WgTransport::Direct(u) if u.v4.as_ref().is_some_and(|s| Arc::ptr_eq(s, &sock))
                                            );
                                            if !still_same {
                                                break;
                                            }
                                        }
                                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                                        Err(_) => {
                                            tokio::time::sleep(Duration::from_millis(50)).await;
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                        res = wait_readable_opt(v6.as_deref()) => {
                            if res.is_err() {
                                tokio::time::sleep(Duration::from_millis(50)).await;
                                continue;
                            }
                            if snap_rx.has_changed().unwrap_or(false) {
                                snap = snap_rx.borrow_and_update().clone();
                                if let Some(ref c) = coarse_clock {
                                    c.refresh();
                                }
                            }
                            if let WgTransport::Direct(cur_udp) = &snap.transport
                                && let Some(sock) = cur_udp.v6.clone()
                            {
                                let bufs = rx_bufs.get_or_insert_with(|| {
                                    Box::new(RxBatchBuffers::new(rx_pkt_cap, obf.s4))
                                });
                                for _ in 0..8 {
                                    match sock.try_io(Interest::READABLE, || recvmmsg_raw(sock.as_raw_fd(), bufs)) {
                                        Ok(0) => break,
                                        Ok(n) => {
                                            if snap_rx.has_changed().unwrap_or(false) {
                                                snap = snap_rx.borrow_and_update().clone();
                                                if let Some(ref c) = coarse_clock {
                                                    c.refresh();
                                                }
                                            }
                                            let batch_now = coarse_clock
                                                .as_deref()
                                                .map_or_else(Instant::now, CoarseClock::now);
                                            process_rx_batch_at(
                                                bufs,
                                                n,
                                                &snap,
                                                &obf,
                                                &inbound_disp,
                                                &ctrl_tx,
                                                batch_now,
                                            );
                                            let still_same = matches!(
                                                &snap.transport,
                                                WgTransport::Direct(u) if u.v6.as_ref().is_some_and(|s| Arc::ptr_eq(s, &sock))
                                            );
                                            if !still_same {
                                                break;
                                            }
                                        }
                                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                                        Err(_) => {
                                            tokio::time::sleep(Duration::from_millis(50)).await;
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let v4 = udp.v4.clone();
                    let v6 = udp.v6.clone();
                    let buf_v4 = udp_buf_v4.get_or_insert_with(|| vec![0u8; rx_pkt_cap]);
                    let buf_v6 = udp_buf_v6.get_or_insert_with(|| vec![0u8; rx_pkt_cap]);
                    tokio::select! {
                        changed = snap_rx.changed() => {
                            if changed.is_err() {
                                break;
                            }
                            snap = snap_rx.borrow_and_update().clone();
                            if let Some(ref c) = coarse_clock {
                                c.refresh();
                            }
                        }
                        recv_res = recv_udp_opt(v4.as_deref(), buf_v4) => {
                            match recv_res {
                                Ok((n, src_addr)) => {
                                    if snap_rx.has_changed().unwrap_or(false) {
                                        snap = snap_rx.borrow_and_update().clone();
                                        if let Some(ref c) = coarse_clock {
                                            c.refresh();
                                        }
                                    }
                                    let batch_now = coarse_clock
                                        .as_deref()
                                        .map_or_else(Instant::now, CoarseClock::now);
                                    handle_rx_datagram_at(
                                        &mut buf_v4[..n],
                                        src_addr,
                                        &snap,
                                        &obf,
                                        &inbound_disp,
                                        &ctrl_tx,
                                        batch_now,
                                    );
                                }
                                Err(_) => {
                                    tokio::time::sleep(Duration::from_millis(50)).await;
                                }
                            }
                        }
                        recv_res = recv_udp_opt(v6.as_deref(), buf_v6) => {
                            match recv_res {
                                Ok((n, src_addr)) => {
                                    if snap_rx.has_changed().unwrap_or(false) {
                                        snap = snap_rx.borrow_and_update().clone();
                                        if let Some(ref c) = coarse_clock {
                                            c.refresh();
                                        }
                                    }
                                    let batch_now = coarse_clock
                                        .as_deref()
                                        .map_or_else(Instant::now, CoarseClock::now);
                                    handle_rx_datagram_at(
                                        &mut buf_v6[..n],
                                        src_addr,
                                        &snap,
                                        &obf,
                                        &inbound_disp,
                                        &ctrl_tx,
                                        batch_now,
                                    );
                                }
                                Err(_) => {
                                    tokio::time::sleep(Duration::from_millis(50)).await;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

struct DetourDialResult {
    dial_epoch: u64,
    outcome: Result<(Box<dyn PacketStream>, bool, bool, bool)>,
    bound_target: Option<SocketAddr>,
}

struct DetourCtrlState {
    dial_tasks: tokio::task::JoinSet<DetourDialResult>,
    dial_epoch: u64,
    in_flight: bool,
    backoff: Duration,
    next_retry: Option<Instant>,
    connected_at: Option<Instant>,
}

impl DetourCtrlState {
    fn new() -> Self {
        Self {
            dial_tasks: tokio::task::JoinSet::new(),
            dial_epoch: 0,
            in_flight: false,
            backoff: DETOUR_INITIAL_BACKOFF,
            next_retry: None,
            connected_at: None,
        }
    }

    fn reset_for_redial(&mut self) {
        // Replace the JoinSet instead of only calling `abort_all()` so aborted prior-epoch tasks
        // are detached immediately on drop and can never share `dial_tasks` with a newly spawned
        // current-epoch dial.
        self.dial_tasks = tokio::task::JoinSet::new();
        self.dial_epoch = self.dial_epoch.wrapping_add(1);
        self.in_flight = false;
        self.backoff = DETOUR_INITIAL_BACKOFF;
        self.next_retry = None;
        self.connected_at = None;
    }
}

fn has_active_or_waiting_peer(peers: &[PeerState], now: Instant) -> bool {
    peers.iter().any(|p| p.is_active_or_waiting(now))
}

/// Select the endpoint address of a peer that urgently needs the detour transport
/// (`staged`, `rehandshake_on_transport`, or `rekey_requested`). When `allow_keepalive_only`
/// is true (only when no non-mux stream is currently connected), also consider peers with a
/// due `persistent_keepalive`.
fn select_waiting_detour_dial_target(
    transport: &WgTransport,
    peers: &[PeerState],
    allow_keepalive_only: bool,
    now: Instant,
) -> Option<SocketAddr> {
    peers
        .iter()
        .filter(|p| !p.staged.is_empty() || p.rehandshake_on_transport || p.rekey_requested())
        .find_map(|p| p.current_addr(transport))
        .or_else(|| {
            if !allow_keepalive_only {
                return None;
            }
            peers
                .iter()
                .filter(|p| p.next_persistent_keepalive.is_some_and(|t| now >= t))
                .find_map(|p| p.current_addr(transport))
        })
}

/// Record that a peer whose `current_addr(transport)` is currently `None` (either an unresolved
/// domain or an endpoint whose address family is unsupported by the current transport) needs a
/// rehandshake once resolvable or once the transport supports its address family.
///
/// Never sets `rehandshake_on_dns` for `TargetAddr::Ip` peers because they have no DNS task to
/// consume that flag.
fn queue_rehandshake_for_unavailable_addr(
    peer_idx: usize,
    peer: &mut PeerState,
    want_rehs: bool,
    has_work: bool,
    dial_opts: &DialOptions,
    dns_tasks: &mut tokio::task::JoinSet<(usize, Result<Vec<SocketAddr>>)>,
    trigger_dns_now: bool,
) {
    if matches!(peer.cfg.endpoint_target, TargetAddr::Domain(_, _)) {
        if want_rehs || has_work {
            peer.rehandshake_on_dns = true;
            if trigger_dns_now {
                schedule_peer_dns(peer_idx, peer, dial_opts, dns_tasks);
            }
        }
    } else if want_rehs {
        peer.rehandshake_on_transport = true;
    }
}

/// Select the detour dial target when disconnected (`det.stream.is_none()`):
/// urgent waiting peers -> due keepalive peers -> established/handshaking active peers.
/// Never falls back to idle peers (even on multiplexing detours), so an idle IPv4 peer cannot
/// eagerly dial or latch an IPv4-only detour while only an unresolved or IPv6-only peer is active.
fn select_detour_dial_target(
    transport: &WgTransport,
    peers: &[PeerState],
    now: Instant,
) -> Option<SocketAddr> {
    select_waiting_detour_dial_target(transport, peers, true, now).or_else(|| {
        peers
            .iter()
            .filter(|p| p.current.is_some() || p.pending_hs.is_some())
            .find_map(|p| p.current_addr(transport))
    })
}

/// When a non-multiplexing detour stream is live (`det.stream.is_some() && !det.multiplexes`),
/// select a different target address to switch to ONLY if no peer targeting `det.bound_target`
/// is currently handshaking, awaiting transport rehandshake, or rekeying, and another peer has
/// urgent work (`staged`, `rehandshake_on_transport`, or `rekey_requested`) for a different IP.
fn select_non_mux_switch_target(
    transport: &WgTransport,
    peers: &[PeerState],
    _now: Instant,
) -> Option<SocketAddr> {
    let WgTransport::Detour(det) = transport else {
        return None;
    };
    if det.stream.is_none() || det.multiplexes {
        return None;
    }
    if det.bound_target.is_some()
        && peers.iter().any(|p| {
            (p.pending_hs.is_some() || p.rehandshake_on_transport || p.rekey_requested())
                && p.current_addr(transport) == det.bound_target
        })
    {
        return None;
    }
    // Filter `det.bound_target` inside the peer scan so a peer on `bound_target` with leftover
    // staged packets cannot mask a secondary peer urgently waiting for another address.
    peers
        .iter()
        .filter(|p| !p.staged.is_empty() || p.rehandshake_on_transport || p.rekey_requested())
        .find_map(|p| {
            p.current_addr(transport)
                .filter(|&addr| det.bound_target != Some(addr))
        })
}

fn peer_addr_for_families(peer: &PeerState, allow_v4: bool, allow_v6: bool) -> Option<SocketAddr> {
    if peer.resolved_addrs.is_empty() {
        return None;
    }
    for offset in 0..peer.resolved_addrs.len() {
        let idx = (peer.addr_idx + offset) % peer.resolved_addrs.len();
        let sa = peer.resolved_addrs[idx];
        if if sa.is_ipv6() { allow_v6 } else { allow_v4 } {
            return Some(sa);
        }
    }
    None
}

/// Validate that a newly completed detour UDP stream is still wanted and address-family compatible
/// before installing it into `transport`, preventing both stale non-mux switch dials from tearing
/// down a healthy live stream and family-incompatible mux streams from latching permanently.
fn should_install_detour_stream(
    transport: &WgTransport,
    peers: &[PeerState],
    multiplexes: bool,
    allow_v4: bool,
    allow_v6: bool,
    new_bound_target: Option<SocketAddr>,
    now: Instant,
) -> bool {
    let WgTransport::Detour(det) = transport else {
        return false;
    };
    let addr_fits = |sa: SocketAddr| if sa.is_ipv6() { allow_v6 } else { allow_v4 };
    if det.stream.is_none() {
        if multiplexes {
            // Never latch a multiplexing detour stream onto an address family usable by zero
            // active/waiting peers (otherwise an idle IPv4 peer could latch an IPv4-only mux
            // stream while only an unresolved/IPv6-only peer is active, blocking Selector failover).
            return peers.iter().any(|p| {
                p.is_active_or_waiting(now)
                    && peer_addr_for_families(p, allow_v4, allow_v6).is_some()
            });
        }
        let Some(target) = new_bound_target else {
            return false;
        };
        return addr_fits(target)
            && peers.iter().any(|p| {
                p.is_active_or_waiting(now)
                    && (peer_addr_for_families(p, allow_v4, allow_v6) == Some(target)
                        || p.current_addr(transport) == Some(target))
            });
    }
    if det.multiplexes {
        return false;
    }
    if multiplexes {
        if det.bound_target.is_some_and(|b| !addr_fits(b)) {
            if peers
                .iter()
                .any(|p| p.pending_hs.is_some() && p.current_addr(transport) == det.bound_target)
            {
                return false;
            }
            return peers.iter().any(|p| {
                (!p.staged.is_empty() || p.rehandshake_on_transport || p.rekey_requested())
                    && peer_addr_for_families(p, allow_v4, allow_v6).is_some()
            });
        }
        return peers.iter().any(|p| {
            p.is_active_or_waiting(now) && peer_addr_for_families(p, allow_v4, allow_v6).is_some()
        });
    }
    let Some(target) = new_bound_target else {
        return false;
    };
    if det.bound_target == Some(target) || !addr_fits(target) {
        return false;
    }
    if det.bound_target.is_some()
        && peers
            .iter()
            .any(|p| p.pending_hs.is_some() && p.current_addr(transport) == det.bound_target)
    {
        return false;
    }
    peers.iter().any(|p| {
        (peer_addr_for_families(p, allow_v4, allow_v6) == Some(target)
            || p.current_addr(transport) == Some(target))
            && (!p.staged.is_empty() || p.rehandshake_on_transport || p.rekey_requested())
    })
}

fn schedule_detour_dial(
    transport: &mut WgTransport,
    detour_ctrl: &mut DetourCtrlState,
    peers: &mut [PeerState],
    dial_opts: &DialOptions,
    dns_tasks: &mut tokio::task::JoinSet<(usize, Result<Vec<SocketAddr>>)>,
    force_now: bool,
) {
    if !transport.is_detour() || detour_ctrl.in_flight {
        return;
    }
    let now = Instant::now();
    if !force_now && detour_ctrl.next_retry.is_some_and(|t| now < t) {
        return;
    }
    if dial_opts.detour.is_none() {
        return;
    }
    transport.refresh_disconnected_detour_caps(dial_opts);
    let resolved_addr = match transport {
        WgTransport::Detour(det) if det.stream.is_some() => {
            if det.multiplexes {
                return;
            }
            let Some(switch_addr) = select_non_mux_switch_target(transport, peers, now) else {
                return;
            };
            Some(switch_addr)
        }
        _ => select_detour_dial_target(transport, peers, now),
    };
    let Some(dial_addr) = resolved_addr else {
        for (peer_idx, peer) in peers.iter_mut().enumerate() {
            if peer.is_active_or_waiting(now)
                && matches!(peer.cfg.endpoint_target, TargetAddr::Domain(_, _))
            {
                schedule_peer_dns(peer_idx, peer, dial_opts, dns_tasks);
            }
        }
        return;
    };
    let dial_target = TargetAddr::Ip(dial_addr);
    detour_ctrl.in_flight = true;
    detour_ctrl.next_retry = None;
    let dial_epoch = detour_ctrl.dial_epoch;
    let opts = dial_opts.clone();
    detour_ctrl.dial_tasks.spawn(async move {
        let outcome = async {
            let Some(det) = opts.detour.as_ref() else {
                bail!("missing detour target");
            };
            let ob = det.resolve()?;
            if !ob.supports_udp() {
                bail!("detour '{}' ({}) does not support UDP", ob.tag(), ob.kind());
            }
            let mux_before = ob.udp_multiplexes_targets();
            let (v4_before, v6_before) = ob.udp_families();
            let fits_before = if dial_addr.is_ipv6() {
                v6_before
            } else {
                v4_before
            };
            if !fits_before {
                bail!(
                    "detour '{}' does not support address family of {dial_addr}",
                    ob.tag()
                );
            }
            let stream = dial_udp_via_detour(&dial_target, &opts).await?;
            // Re-check dynamic group capabilities AND the returned stream's ground-truth address
            // families after dialing so a concurrent Selector/AutoGroup switch or reactive UDP
            // failover cannot misclassify or latch a family-incompatible stream.
            let ob_after = det.resolve()?;
            let multiplexes = mux_before && ob_after.udp_multiplexes_targets();
            let (v4_after, v6_after) = ob_after.udp_families();
            let (stream_v4, stream_v6) = stream.addr_families();
            let allow_v4 = v4_before && v4_after && stream_v4;
            let allow_v6 = v6_before && v6_after && stream_v6;
            let fits_after = if dial_addr.is_ipv6() {
                allow_v6
            } else {
                allow_v4
            };
            if !fits_after {
                bail!(
                    "detour '{}' returned stream incompatible with address family of {dial_addr}",
                    ob_after.tag()
                );
            }
            Ok((stream, multiplexes, allow_v4, allow_v6))
        }
        .await;
        DetourDialResult {
            dial_epoch,
            outcome,
            bound_target: Some(dial_addr),
        }
    });
}

#[allow(clippy::too_many_arguments)]
fn record_detour_dial_failure(
    tag: &str,
    transport: &mut WgTransport,
    detour_ctrl: &mut DetourCtrlState,
    peers: &mut [PeerState],
    dial_opts: &DialOptions,
    dns_tasks: &mut tokio::task::JoinSet<(usize, Result<Vec<SocketAddr>>)>,
    snap_tx: &watch::Sender<Arc<DataPlaneSnapshot>>,
    obf: &AwgObfConfig,
    failed_target: Option<SocketAddr>,
) {
    transport.refresh_disconnected_detour_caps(dial_opts);
    let is_non_mux = matches!(transport, WgTransport::Detour(det) if !det.multiplexes);
    let mut snap_dirty = false;
    for (peer_idx, peer) in peers.iter_mut().enumerate() {
        let waiting_urgently =
            peer.rehandshake_on_transport || !peer.staged.is_empty() || peer.rekey_requested();
        if !waiting_urgently {
            continue;
        }
        // On non-multiplexing detours with a known `failed_target`, strictly charge only peers
        // currently targeting `failed_target` (never fall back to penalizing unrelated peers).
        // On multiplexing detours, never charge peers without a compatible resolved address
        // (either unresolved DNS or address-family incompatible with the current detour).
        if is_non_mux && failed_target.is_some() && peer.current_addr(transport) != failed_target {
            continue;
        }
        if !is_non_mux && peer.current_addr(transport).is_none() {
            continue;
        }
        if peer.hs_attempts >= peer.max_hs_attempts {
            peer.exhaust_handshake(tag);
            snap_dirty = true;
        } else {
            peer.hs_attempts += 1;
            if is_non_mux {
                peer.rotate_addr();
                snap_dirty = true;
                if matches!(peer.cfg.endpoint_target, TargetAddr::Domain(_, _))
                    && peer.hs_attempts.is_multiple_of(3)
                {
                    schedule_peer_dns(peer_idx, peer, dial_opts, dns_tasks);
                }
            }
        }
    }
    if snap_dirty {
        publish_snapshot(snap_tx, transport, peers, obf);
    }
    let now = Instant::now();
    if has_active_or_waiting_peer(peers, now) {
        detour_ctrl.next_retry = Some(now + detour_ctrl.backoff);
        detour_ctrl.backoff = (detour_ctrl.backoff * 2).min(DETOUR_MAX_BACKOFF);
    } else {
        detour_ctrl.next_retry = None;
    }
}

fn handle_detour_closed(
    tag: &str,
    transport: &mut WgTransport,
    detour_ctrl: &mut DetourCtrlState,
    peers: &mut [PeerState],
    snap_tx: &watch::Sender<Arc<DataPlaneSnapshot>>,
    obf: &AwgObfConfig,
    stream_id: u64,
) {
    let (closed, was_mux, old_bound_target) = match transport {
        WgTransport::Detour(det) if det.stream.is_some() && det.stream_id == stream_id => {
            let mux = det.multiplexes;
            let prev_target = det.bound_target;
            det.stream = None;
            det.bound_target = None;
            det.stream_id = det.stream_id.wrapping_add(1);
            (true, mux, prev_target)
        }
        _ => (false, true, None),
    };
    if !closed {
        return;
    }
    // Abort any async `<wt N>` handshake emitters referencing the closed detour stream,
    // and advance retry budget strictly for peers whose handshake was active on that stream.
    for peer in peers.iter_mut() {
        if let Some(h) = peer.hs_emit_abort.take() {
            h.abort();
        }
        let active_hs_on_closed_stream = peer.pending_hs.is_some()
            && !peer.rehandshake_on_transport
            && (was_mux
                || old_bound_target.is_none()
                || peer.current_addr(transport) == old_bound_target);
        if active_hs_on_closed_stream {
            if peer.hs_attempts >= peer.max_hs_attempts {
                peer.exhaust_handshake(tag);
            } else {
                peer.hs_attempts += 1;
                peer.rehandshake_on_transport = true;
                if !was_mux {
                    peer.rotate_addr();
                }
            }
        }
    }
    if detour_ctrl
        .connected_at
        .is_some_and(|t| t.elapsed() >= Duration::from_secs(DETOUR_HEALTHY_RESET_SECS))
    {
        detour_ctrl.backoff = DETOUR_INITIAL_BACKOFF;
    }
    detour_ctrl.connected_at = None;
    publish_snapshot(snap_tx, transport, peers, obf);
    log::debug!("WG '{tag}': detour UDP stream #{stream_id} closed");
    let now = Instant::now();
    let active_or_waiting = has_active_or_waiting_peer(peers, now);
    if active_or_waiting && !detour_ctrl.in_flight {
        detour_ctrl.next_retry = Some(now + detour_ctrl.backoff);
        detour_ctrl.backoff = (detour_ctrl.backoff * 2).min(DETOUR_MAX_BACKOFF);
    } else if !active_or_waiting {
        detour_ctrl.next_retry = None;
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_control_packet(
    tag: &str,
    transport: &mut WgTransport,
    detour_ctrl: &mut DetourCtrlState,
    peers: &mut [PeerState],
    snap_tx: &watch::Sender<Arc<DataPlaneSnapshot>>,
    obf: &AwgObfConfig,
    data: &[u8],
    addr: SocketAddr,
) -> bool {
    if !transport.is_ready_for(addr) {
        return false;
    }
    match transport.send_to(data, addr).await {
        Ok(_) => true,
        Err(e) => {
            if is_fatal_detour_io_err(&e)
                && let Some(sid) = transport.detour_stream_id()
            {
                handle_detour_closed(tag, transport, detour_ctrl, peers, snap_tx, obf, sid);
            }
            false
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_wg_control(
    tag: String,
    local_priv: Zeroizing<[u8; 32]>,
    local_pub: [u8; 32],
    mtu: usize,
    obf: AwgObfConfig,
    dial_opts: DialOptions,
    mut transport: WgTransport,
    mut peers: Vec<PeerState>,
    shared_peers: Arc<StdRwLock<Vec<PeerConfig>>>,
    snap_tx: watch::Sender<Arc<DataPlaneSnapshot>>,
    mut stage_rx: mpsc::Receiver<(usize, Vec<u8>)>,
    mut ctrl_rx: mpsc::Receiver<CtrlEvent>,
    net_epoch: Arc<AtomicU32>,
    swap_epoch: Arc<AtomicU32>,
    net_change: Arc<Notify>,
    mut seen_epoch: u32,
    mut seen_swap_epoch: u32,
    start_instant: Instant,
    coarse_clock: Arc<CoarseClock>,
) {
    let local_mac1_key = blake2s256_pair(WG_LABEL_MAC1, &local_pub);
    let mut has_reserved = obf.reserved.is_some() || peers.iter().any(|p| p.cfg.reserved.is_some());
    let mut clock = Tai64nClock::new();
    let mut rng = FastCsprng::new();
    let cps_counter = AtomicU32::new(0);
    let mut dns_tasks: tokio::task::JoinSet<(usize, Result<Vec<SocketAddr>>)> =
        tokio::task::JoinSet::new();
    let mut hs_emit_tasks: tokio::task::JoinSet<Option<u64>> = tokio::task::JoinSet::new();
    let mut detour_ctrl = DetourCtrlState::new();
    let mut tick = tokio::time::interval(Duration::from_millis(500));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    // Pin and enable the Notify waiter ONCE outside the control loop (zero lock churn).
    let mut net_notified = Box::pin(net_change.notified());
    net_notified.as_mut().enable();

    loop {
        while let Some(res) = hs_emit_tasks.try_join_next() {
            if let Ok(Some(failed_sid)) = res {
                handle_detour_closed(
                    &tag,
                    &mut transport,
                    &mut detour_ctrl,
                    &mut peers,
                    &snap_tx,
                    &obf,
                    failed_sid,
                );
            }
        }

        let cur_epoch = net_epoch.load(Ordering::Acquire);
        let cur_swap_epoch = swap_epoch.load(Ordering::Acquire);
        if cur_epoch != seen_epoch || cur_swap_epoch != seen_swap_epoch {
            net_notified.set(net_change.notified());
            net_notified.as_mut().enable();
            let cur_epoch = net_epoch.load(Ordering::Acquire);
            let cur_swap_epoch = swap_epoch.load(Ordering::Acquire);
            let net_changed = cur_epoch != seen_epoch;
            let swapped = cur_swap_epoch != seen_swap_epoch;
            seen_epoch = cur_epoch;
            seen_swap_epoch = cur_swap_epoch;
            if net_changed {
                hs_emit_tasks.abort_all();
                for p in &mut peers {
                    p.hs_emit_abort = None;
                }
            }
            dns_tasks = tokio::task::JoinSet::new();
            let mut peer0_was_active_before_swap = false;
            let mut old_peer0_addr: Option<SocketAddr> = None;

            if swapped {
                let (updated, fresh_swap_epoch) = {
                    let guard = shared_peers.read().unwrap_or_else(|e| e.into_inner());
                    (guard.clone(), swap_epoch.load(Ordering::Acquire))
                };
                seen_swap_epoch = fresh_swap_epoch;
                if let (Some(new_cfg), Some(peer)) = (updated.first(), peers.first_mut()) {
                    old_peer0_addr = peer.current_addr(&transport);
                    if let Some(h) = peer.hs_emit_abort.take() {
                        h.abort();
                    }
                    let was_active = peer.current.is_some()
                        || peer.pending_hs.is_some()
                        || peer.rehandshake_on_dns
                        || peer.rehandshake_on_transport
                        || !peer.staged.is_empty()
                        || peer.next_persistent_keepalive.is_some();
                    peer0_was_active_before_swap = was_active;
                    let pub_changed = peer.cfg.public_key != new_cfg.public_key;
                    peer.cfg = new_cfg.clone();
                    if pub_changed && let Ok(ss) = x25519_shared(&local_priv, &peer.cfg.public_key)
                    {
                        peer.precomputed_ss = ss;
                        peer.mac1_key = blake2s256_pair(WG_LABEL_MAC1, &peer.cfg.public_key);
                        peer.cookie_key = blake2s256_pair(WG_LABEL_COOKIE, &peer.cfg.public_key);
                    }
                    peer.resolved_addrs = match &peer.cfg.endpoint_target {
                        TargetAddr::Ip(sa) => vec![*sa],
                        TargetAddr::Domain(h, p) => h
                            .trim()
                            .trim_start_matches('[')
                            .trim_end_matches(']')
                            .parse::<IpAddr>()
                            .ok()
                            .map(|ip| vec![SocketAddr::new(ip, *p)])
                            .unwrap_or_default(),
                    };
                    peer.addr_idx = 0;
                    peer.dns_in_flight = false;
                    peer.rehandshake_on_dns = false;
                    peer.rehandshake_on_transport = false;
                    peer.dns_backoff = Duration::from_secs(1);
                    peer.next_dns_retry = None;
                    peer.current = None;
                    peer.previous = None;
                    peer.pending_hs = None;
                    peer.cookie = None;
                    peer.hs_attempts = 0;
                    peer.max_hs_attempts = rng.pick_range(obf.max_handshake_attempts).max(1);
                    peer.activity
                        .udp_window
                        .store(DEFAULT_UDP_WINDOW, Ordering::Relaxed);
                    peer.activity
                        .needs_passive_ka
                        .store(false, Ordering::Relaxed);
                    peer.activity.last_any_sent_sec.store(0, Ordering::Relaxed);
                    peer.keepalive_deadline = None;
                }
                has_reserved =
                    obf.reserved.is_some() || peers.iter().any(|p| p.cfg.reserved.is_some());

                if !net_changed {
                    transport.refresh_disconnected_detour_caps(&dial_opts);
                    let peer0_addr = peers.first().and_then(|p| p.current_addr(&transport));
                    let mut torn_down_bound_target: Option<SocketAddr> = None;
                    if let WgTransport::Detour(det) = &mut transport
                        && !det.multiplexes
                    {
                        let stream_belonged_to_peer0 = det.stream.is_some()
                            && old_peer0_addr.is_some()
                            && det.bound_target == old_peer0_addr;
                        let need_stream_teardown = det.stream.is_some()
                            && det.bound_target != peer0_addr
                            && (peer0_was_active_before_swap || stream_belonged_to_peer0);
                        if need_stream_teardown {
                            torn_down_bound_target = det.bound_target;
                            det.stream = None;
                            det.bound_target = None;
                            det.stream_id = det.stream_id.wrapping_add(1);
                            detour_ctrl.reset_for_redial();
                        } else if detour_ctrl.in_flight && peer0_was_active_before_swap {
                            detour_ctrl.reset_for_redial();
                        }
                    }
                    if torn_down_bound_target.is_some() {
                        for peer in peers.iter_mut() {
                            if let Some(h) = peer.hs_emit_abort.take() {
                                h.abort();
                            }
                        }
                        for peer in peers.iter_mut().skip(1) {
                            if peer.pending_hs.is_some()
                                && peer.current_addr(&transport) == torn_down_bound_target
                            {
                                peer.rehandshake_on_transport = true;
                            }
                        }
                    }
                    publish_snapshot(&snap_tx, &transport, &peers, &obf);

                    if let Some(peer) = peers.first_mut() {
                        if matches!(peer.cfg.endpoint_target, TargetAddr::Domain(_, _)) {
                            schedule_peer_dns(0, peer, &dial_opts, &mut dns_tasks);
                        }
                        if peer0_was_active_before_swap {
                            if let Some(addr) = peer.current_addr(&transport) {
                                if transport.is_ready_for(addr) {
                                    let _ = initiate_peer_handshake(
                                        &tag,
                                        &mut transport,
                                        &mut detour_ctrl,
                                        0,
                                        &mut peers,
                                        &local_pub,
                                        &obf,
                                        &dial_opts,
                                        &mut clock,
                                        &cps_counter,
                                        &mut dns_tasks,
                                        &mut hs_emit_tasks,
                                        &snap_tx,
                                    )
                                    .await;
                                } else {
                                    peer.rehandshake_on_transport = true;
                                    schedule_detour_dial(
                                        &mut transport,
                                        &mut detour_ctrl,
                                        &mut peers,
                                        &dial_opts,
                                        &mut dns_tasks,
                                        true,
                                    );
                                }
                            } else {
                                queue_rehandshake_for_unavailable_addr(
                                    0,
                                    peer,
                                    true,
                                    false,
                                    &dial_opts,
                                    &mut dns_tasks,
                                    false,
                                );
                            }
                        }
                    }
                    for (peer_idx, peer) in peers.iter_mut().enumerate().skip(1) {
                        if peer.dns_in_flight {
                            peer.dns_in_flight = false;
                            if matches!(peer.cfg.endpoint_target, TargetAddr::Domain(_, _)) {
                                schedule_peer_dns(peer_idx, peer, &dial_opts, &mut dns_tasks);
                            }
                        }
                    }
                } else {
                    publish_snapshot(&snap_tx, &transport, &peers, &obf);
                }
            }

            if net_changed {
                match &mut transport {
                    WgTransport::Direct(udp) => match UdpPair::bind(&dial_opts) {
                        Ok(fresh_udp) => {
                            *udp = fresh_udp;
                            log::info!("WG '{tag}': rebound UDP sockets after network change");
                        }
                        Err(e) => {
                            log::warn!(
                                "WG '{tag}': UDP rebind after network change failed: {e:#}; keeping existing sockets"
                            );
                        }
                    },
                    WgTransport::Detour(det) => {
                        det.stream = None;
                        det.bound_target = None;
                        det.stream_id = det.stream_id.wrapping_add(1);
                        detour_ctrl.reset_for_redial();
                        log::info!("WG '{tag}': resetting detour UDP stream after network change");
                    }
                }
                transport.refresh_disconnected_detour_caps(&dial_opts);
                publish_snapshot(&snap_tx, &transport, &peers, &obf);
                let mut need_detour_redial = false;
                let peer_count = peers.len();
                for peer_idx in 0..peer_count {
                    let was_active = {
                        let peer = &mut peers[peer_idx];
                        peer.activity
                            .udp_window
                            .store(DEFAULT_UDP_WINDOW, Ordering::Relaxed);
                        peer.dns_in_flight = false;
                        peer.dns_backoff = Duration::from_secs(1);
                        peer.next_dns_retry = None;
                        let active = (peer_idx == 0 && peer0_was_active_before_swap)
                            || peer.current.is_some()
                            || peer.pending_hs.is_some()
                            || peer.rehandshake_on_dns
                            || peer.rehandshake_on_transport
                            || !peer.staged.is_empty()
                            || peer.next_persistent_keepalive.is_some();
                        if matches!(peer.cfg.endpoint_target, TargetAddr::Domain(_, _)) {
                            schedule_peer_dns(peer_idx, peer, &dial_opts, &mut dns_tasks);
                        }
                        if active {
                            peer.pending_hs = None;
                            peer.hs_attempts = 0;
                            peer.max_hs_attempts =
                                rng.pick_range(obf.max_handshake_attempts).max(1);
                        }
                        active
                    };
                    if was_active {
                        if let Some(addr) = peers[peer_idx].current_addr(&transport) {
                            if transport.is_ready_for(addr) {
                                let _ = initiate_peer_handshake(
                                    &tag,
                                    &mut transport,
                                    &mut detour_ctrl,
                                    peer_idx,
                                    &mut peers,
                                    &local_pub,
                                    &obf,
                                    &dial_opts,
                                    &mut clock,
                                    &cps_counter,
                                    &mut dns_tasks,
                                    &mut hs_emit_tasks,
                                    &snap_tx,
                                )
                                .await;
                            } else {
                                peers[peer_idx].rehandshake_on_transport = true;
                                need_detour_redial = true;
                            }
                        } else {
                            queue_rehandshake_for_unavailable_addr(
                                peer_idx,
                                &mut peers[peer_idx],
                                true,
                                false,
                                &dial_opts,
                                &mut dns_tasks,
                                false,
                            );
                        }
                    }
                }
                if need_detour_redial {
                    schedule_detour_dial(
                        &mut transport,
                        &mut detour_ctrl,
                        &mut peers,
                        &dial_opts,
                        &mut dns_tasks,
                        true,
                    );
                }
                publish_snapshot(&snap_tx, &transport, &peers, &obf);
            }
            continue;
        }

        tokio::select! {
            _ = &mut net_notified => {
                net_notified.set(net_change.notified());
                net_notified.as_mut().enable();
            }
            Some(hs_res) = hs_emit_tasks.join_next(), if !hs_emit_tasks.is_empty() => {
                if let Ok(Some(failed_sid)) = hs_res {
                    handle_detour_closed(
                        &tag,
                        &mut transport,
                        &mut detour_ctrl,
                        &mut peers,
                        &snap_tx,
                        &obf,
                        failed_sid,
                    );
                }
            }
            Some(dial_join) = detour_ctrl.dial_tasks.join_next(), if !detour_ctrl.dial_tasks.is_empty() => {
                match dial_join {
                    Ok(res) if res.dial_epoch == detour_ctrl.dial_epoch => {
                        detour_ctrl.in_flight = false;
                        match res.outcome {
                            Ok((stream, multiplexes, allow_v4, allow_v6)) => {
                                let now = Instant::now();
                                if !should_install_detour_stream(
                                    &transport,
                                    &peers,
                                    multiplexes,
                                    allow_v4,
                                    allow_v6,
                                    res.bound_target,
                                    now,
                                ) {
                                    drop(stream);
                                    log::debug!(
                                        "WG '{tag}': dropping stale detour UDP stream for {:?}",
                                        res.bound_target
                                    );
                                    if let WgTransport::Detour(det) = &mut transport
                                        && det.stream.is_none()
                                    {
                                        det.multiplexes = multiplexes;
                                        det.allow_v4 = allow_v4;
                                        det.allow_v6 = allow_v6;
                                    }
                                    transport.refresh_disconnected_detour_caps(&dial_opts);
                                    let follow_up_target = match &transport {
                                        WgTransport::Detour(det) if det.stream.is_none() => {
                                            if has_active_or_waiting_peer(&peers, now) {
                                                select_detour_dial_target(&transport, &peers, now)
                                            } else {
                                                None
                                            }
                                        }
                                        WgTransport::Detour(_) => {
                                            select_non_mux_switch_target(&transport, &peers, now)
                                        }
                                        WgTransport::Direct(_) => None,
                                    };
                                    if let Some(next_target) = follow_up_target {
                                        if Some(next_target) != res.bound_target {
                                            schedule_detour_dial(
                                                &mut transport,
                                                &mut detour_ctrl,
                                                &mut peers,
                                                &dial_opts,
                                                &mut dns_tasks,
                                                true,
                                            );
                                        } else {
                                            record_detour_dial_failure(
                                                &tag,
                                                &mut transport,
                                                &mut detour_ctrl,
                                                &mut peers,
                                                &dial_opts,
                                                &mut dns_tasks,
                                                &snap_tx,
                                                &obf,
                                                res.bound_target,
                                            );
                                        }
                                    } else if matches!(
                                        &transport,
                                        WgTransport::Detour(det) if det.stream.is_none()
                                    ) && has_active_or_waiting_peer(&peers, now)
                                    {
                                        // Trigger DNS resolution for unresolved waiting peers if any.
                                        schedule_detour_dial(
                                            &mut transport,
                                            &mut detour_ctrl,
                                            &mut peers,
                                            &dial_opts,
                                            &mut dns_tasks,
                                            false,
                                        );
                                    }
                                    continue;
                                }
                                let replaced_live_stream =
                                    if let WgTransport::Detour(det) = &mut transport {
                                        let had_stream = det.stream.is_some();
                                        det.stream = Some(Arc::from(stream));
                                        det.stream_id = det.stream_id.wrapping_add(1);
                                        det.bound_target = res.bound_target;
                                        det.multiplexes = multiplexes;
                                        det.allow_v4 = allow_v4;
                                        det.allow_v6 = allow_v6;
                                        had_stream
                                    } else {
                                        false
                                    };
                                if replaced_live_stream {
                                    // Abort any lingering `<wt N>` handshake emitters targeting the
                                    // replaced stream, and re-emit any pending handshake once its
                                    // target is served by an active stream rather than waiting 5s.
                                    for peer in peers.iter_mut() {
                                        if let Some(h) = peer.hs_emit_abort.take() {
                                            h.abort();
                                        }
                                        if peer.pending_hs.is_some() {
                                            peer.rehandshake_on_transport = true;
                                        }
                                    }
                                }
                                if !multiplexes
                                    && let Some(target) = res.bound_target
                                {
                                    // When a non-mux stream widens address families (e.g. v6-only
                                    // -> dual-stack) for a dual-stack peer whose `addr_idx` points
                                    // at the other family, align active address to `bound_target`
                                    // so `is_ready_for(addr)` holds and the handshake sends at once.
                                    for peer in peers.iter_mut() {
                                        if peer.is_active_or_waiting(now)
                                            && peer.resolved_addrs.contains(&target)
                                            && peer.current_addr(&transport) != Some(target)
                                        {
                                            peer.set_active_addr(target);
                                        }
                                    }
                                }
                                detour_ctrl.connected_at = Some(now);
                                detour_ctrl.next_retry = None;
                                publish_snapshot(&snap_tx, &transport, &peers, &obf);
                                log::debug!(
                                    "WG '{tag}': detour UDP stream connected (mux={multiplexes}, v4={allow_v4}, v6={allow_v6})"
                                );

                                let peer_count = peers.len();
                                for peer_idx in 0..peer_count {
                                    let want_rehs =
                                        std::mem::take(&mut peers[peer_idx].rehandshake_on_transport);
                                    let needs_hs = peers[peer_idx].needs_handshake();
                                    let has_work = !peers[peer_idx].staged.is_empty()
                                        || peers[peer_idx]
                                            .next_persistent_keepalive
                                            .is_some_and(|t| now >= t)
                                        || peers[peer_idx].rekey_requested();
                                    let Some(addr) = peers[peer_idx].current_addr(&transport) else {
                                        queue_rehandshake_for_unavailable_addr(
                                            peer_idx,
                                            &mut peers[peer_idx],
                                            want_rehs,
                                            has_work,
                                            &dial_opts,
                                            &mut dns_tasks,
                                            true,
                                        );
                                        continue;
                                    };
                                    if !transport.is_ready_for(addr) {
                                        if want_rehs {
                                            peers[peer_idx].rehandshake_on_transport = true;
                                        }
                                        continue;
                                    }
                                    if want_rehs || (has_work && needs_hs) {
                                        if want_rehs || peers[peer_idx].pending_hs.is_none() {
                                            peers[peer_idx].prepare_transport_handshake(
                                                want_rehs,
                                                &obf,
                                                &mut rng,
                                            );
                                            let _ = initiate_peer_handshake(
                                                &tag,
                                                &mut transport,
                                                &mut detour_ctrl,
                                                peer_idx,
                                                &mut peers,
                                                &local_pub,
                                                &obf,
                                                &dial_opts,
                                                &mut clock,
                                                &cps_counter,
                                                &mut dns_tasks,
                                                &mut hs_emit_tasks,
                                                &snap_tx,
                                            )
                                            .await;
                                        }
                                    } else if !peers[peer_idx].staged.is_empty() {
                                        let now_sec = elapsed_sec_nonzero(start_instant);
                                        while let Some(staged_pkt) =
                                            peers[peer_idx].staged.pop_front()
                                        {
                                            if let Ok(Some(wire)) = peers[peer_idx]
                                                .encrypt_transport_with_rng(
                                                    &staged_pkt,
                                                    mtu,
                                                    &obf,
                                                    &mut rng,
                                                    now_sec,
                                                )
                                                && !send_control_packet(
                                                    &tag,
                                                    &mut transport,
                                                    &mut detour_ctrl,
                                                    &mut peers,
                                                    &snap_tx,
                                                    &obf,
                                                    &wire,
                                                    addr,
                                                )
                                                .await
                                                && !transport.is_ready_for(addr)
                                            {
                                                break;
                                            }
                                        }
                                        if peers[peer_idx].staged.is_empty() {
                                            peers[peer_idx].hs_attempts = 0;
                                        }
                                    }
                                }
                            }
                            Err(e) => {
                                log::warn!("WG '{tag}': detour UDP dial failed: {e:#}");
                                record_detour_dial_failure(
                                    &tag,
                                    &mut transport,
                                    &mut detour_ctrl,
                                    &mut peers,
                                    &dial_opts,
                                    &mut dns_tasks,
                                    &snap_tx,
                                    &obf,
                                    res.bound_target,
                                );
                            }
                        }
                    }
                    Ok(_) => {
                        if detour_ctrl.dial_tasks.is_empty() {
                            detour_ctrl.in_flight = false;
                        }
                    }
                    Err(join_err) => {
                        if detour_ctrl.dial_tasks.is_empty() {
                            detour_ctrl.in_flight = false;
                            if !join_err.is_cancelled() {
                                log::warn!("WG '{tag}': detour UDP dial task panicked: {join_err}");
                                record_detour_dial_failure(
                                    &tag,
                                    &mut transport,
                                    &mut detour_ctrl,
                                    &mut peers,
                                    &dial_opts,
                                    &mut dns_tasks,
                                    &snap_tx,
                                    &obf,
                                    None,
                                );
                            }
                        }
                    }
                }
            }
            maybe_staged = stage_rx.recv() => {
                let Some((peer_idx, pkt)) = maybe_staged else {
                    break;
                };
                if peer_idx < peers.len() {
                    let now_sec = elapsed_sec_nonzero(start_instant);
                    handle_staged_outbound_packet(
                        &tag,
                        &mut transport,
                        &mut detour_ctrl,
                        peer_idx,
                        &mut peers,
                        pkt,
                        &local_pub,
                        mtu,
                        &obf,
                        &dial_opts,
                        &mut clock,
                        &mut rng,
                        &cps_counter,
                        &mut dns_tasks,
                        &mut hs_emit_tasks,
                        &snap_tx,
                        now_sec,
                    )
                    .await;
                }
            }
            maybe_ctrl = ctrl_rx.recv() => {
                let Some(ev) = maybe_ctrl else {
                    break;
                };
                let now_sec = elapsed_sec_nonzero(start_instant);
                match ev {
                    CtrlEvent::HandshakePacket { raw, src_addr } => {
                        let established = process_handshake_udp_packet(
                            &tag,
                            &mut transport,
                            &mut detour_ctrl,
                            &raw,
                            src_addr,
                            &local_priv,
                            &local_mac1_key,
                            mtu,
                            &obf,
                            has_reserved,
                            &mut peers,
                            &mut rng,
                            &snap_tx,
                            now_sec,
                        )
                        .await;
                        if established && transport.is_detour() {
                            detour_ctrl.backoff = DETOUR_INITIAL_BACKOFF;
                        }
                    }
                    CtrlEvent::NeedRekey(peer_idx) => {
                        if peer_idx < peers.len() {
                            trigger_rekey_if_needed(
                                &tag,
                                &mut transport,
                                &mut detour_ctrl,
                                peer_idx,
                                &mut peers,
                                &local_pub,
                                &obf,
                                &dial_opts,
                                &mut clock,
                                &cps_counter,
                                &mut dns_tasks,
                                &mut hs_emit_tasks,
                                &snap_tx,
                            )
                            .await;
                            if peers[peer_idx].pending_hs.is_none()
                                && !peers[peer_idx].rehandshake_on_transport
                                && let Some(kp) = peers[peer_idx].current.as_ref()
                            {
                                kp.rekey_notified.store(false, Ordering::Relaxed);
                            }
                        }
                    }
                    CtrlEvent::PeerRoamed {
                        peer_idx,
                        src_addr,
                        local_index,
                    } => {
                        if let Some(peer) = peers.get_mut(peer_idx)
                            && transport.can_roam_to(src_addr)
                            && peer.matches_session_index(local_index)
                            && peer.current_addr(&transport) != Some(src_addr)
                        {
                            peer.set_active_addr(src_addr);
                            publish_snapshot(&snap_tx, &transport, &peers, &obf);
                        }
                    }
                    CtrlEvent::DetourClosed { stream_id } => {
                        handle_detour_closed(
                            &tag,
                            &mut transport,
                            &mut detour_ctrl,
                            &mut peers,
                            &snap_tx,
                            &obf,
                            stream_id,
                        );
                    }
                }
            }
            Some(Ok((peer_idx, dns_res))) = dns_tasks.join_next(), if !dns_tasks.is_empty() => {
                if peer_idx < peers.len() {
                    peers[peer_idx].dns_in_flight = false;
                    match dns_res {
                        Ok(addrs) => {
                            transport.refresh_disconnected_detour_caps(&dial_opts);
                            let compat: Vec<SocketAddr> = addrs
                                .into_iter()
                                .filter(|&a| transport.supports_addr_family(a))
                                .collect();
                            if !compat.is_empty() {
                                let now = Instant::now();
                                let (want_rehs, addr_obsolete, needs_hs, has_work) = {
                                    let peer = &mut peers[peer_idx];
                                    let prev_addr = peer.current_addr(&transport);
                                    peer.resolved_addrs = compat;
                                    peer.addr_idx = 0;
                                    peer.dns_backoff = Duration::from_secs(1);
                                    peer.next_dns_retry = None;
                                    let want_rehs = std::mem::take(&mut peer.rehandshake_on_dns);
                                    let addr_obsolete = peer.pending_hs.is_some()
                                        && prev_addr.is_none_or(|a| !peer.resolved_addrs.contains(&a));
                                    let needs_hs = peer.needs_handshake();
                                    if let Some(active) = prev_addr
                                        && transport.supports_addr_family(active)
                                    {
                                        if let Some(pos) =
                                            peer.resolved_addrs.iter().position(|&a| a == active)
                                        {
                                            peer.addr_idx = pos;
                                        } else if !needs_hs
                                            && peer.pending_hs.is_none()
                                            && !want_rehs
                                        {
                                            peer.set_active_addr(active);
                                        }
                                    }
                                    let has_work = !peer.staged.is_empty()
                                        || peer.next_persistent_keepalive.is_some_and(|t| now >= t);
                                    (want_rehs, addr_obsolete, needs_hs, has_work)
                                };
                                publish_snapshot(&snap_tx, &transport, &peers, &obf);

                                if addr_obsolete {
                                    if let Some(h) = peers[peer_idx].hs_emit_abort.take() {
                                        h.abort();
                                    }
                                    peers[peer_idx].pending_hs = None;
                                    peers[peer_idx].hs_attempts = 0;
                                    peers[peer_idx].max_hs_attempts =
                                        rng.pick_range(obf.max_handshake_attempts).max(1);
                                    let _ = initiate_peer_handshake(
                                        &tag,
                                        &mut transport,
                                        &mut detour_ctrl,
                                        peer_idx,
                                        &mut peers,
                                        &local_pub,
                                        &obf,
                                        &dial_opts,
                                        &mut clock,
                                        &cps_counter,
                                        &mut dns_tasks,
                                        &mut hs_emit_tasks,
                                        &snap_tx,
                                    )
                                    .await;
                                } else if want_rehs || has_work {
                                    if want_rehs || needs_hs {
                                        let keepalive_only_hijacks_non_mux = !want_rehs
                                            && peers[peer_idx].staged.is_empty()
                                            && matches!(
                                                &transport,
                                                WgTransport::Detour(det)
                                                    if det.stream.is_some() && !det.multiplexes
                                            )
                                            && peers[peer_idx]
                                                .current_addr(&transport)
                                                .is_some_and(|a| !transport.is_ready_for(a));
                                        if keepalive_only_hijacks_non_mux {
                                            if !peers[peer_idx].cfg.persistent_keepalive.is_zero() {
                                                let secs = u64::from(
                                                    rng.pick_range(
                                                        peers[peer_idx].cfg.persistent_keepalive,
                                                    )
                                                    .max(1),
                                                );
                                                peers[peer_idx].persistent_ka_interval_secs = secs;
                                                peers[peer_idx].next_persistent_keepalive =
                                                    Some(now + Duration::from_secs(secs));
                                            }
                                        } else if peers[peer_idx].pending_hs.is_none()
                                            && !peers[peer_idx].rehandshake_on_transport
                                        {
                                            peers[peer_idx].hs_attempts = 0;
                                            peers[peer_idx].max_hs_attempts =
                                                rng.pick_range(obf.max_handshake_attempts).max(1);
                                            let _ = initiate_peer_handshake(
                                                &tag,
                                                &mut transport,
                                                &mut detour_ctrl,
                                                peer_idx,
                                                &mut peers,
                                                &local_pub,
                                                &obf,
                                                &dial_opts,
                                                &mut clock,
                                                &cps_counter,
                                                &mut dns_tasks,
                                                &mut hs_emit_tasks,
                                                &snap_tx,
                                            )
                                            .await;
                                        }
                                    } else if let Some(addr) = peers[peer_idx].current_addr(&transport) {
                                        if !transport.is_ready_for(addr) {
                                            if !peers[peer_idx].staged.is_empty()
                                                || matches!(
                                                    &transport,
                                                    WgTransport::Detour(det) if det.stream.is_none()
                                                )
                                            {
                                                schedule_detour_dial(
                                                    &mut transport,
                                                    &mut detour_ctrl,
                                                    &mut peers,
                                                    &dial_opts,
                                                    &mut dns_tasks,
                                                    false,
                                                );
                                            }
                                        } else {
                                            let now_sec = elapsed_sec_nonzero(start_instant);
                                            while let Some(staged_pkt) = peers[peer_idx].staged.pop_front() {
                                                if let Ok(Some(wire)) = peers[peer_idx]
                                                    .encrypt_transport_with_rng(
                                                        &staged_pkt,
                                                        mtu,
                                                        &obf,
                                                        &mut rng,
                                                        now_sec,
                                                    )
                                                    && !send_control_packet(
                                                        &tag,
                                                        &mut transport,
                                                        &mut detour_ctrl,
                                                        &mut peers,
                                                        &snap_tx,
                                                        &obf,
                                                        &wire,
                                                        addr,
                                                    )
                                                    .await
                                                    && !transport.is_ready_for(addr)
                                                {
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                }
                            } else {
                                let peer = &mut peers[peer_idx];
                                log::warn!("WG '{tag}': DNS returned no compatible addresses for {}", peer.cfg.endpoint_target);
                                peer.next_dns_retry = Some(Instant::now() + peer.dns_backoff);
                                peer.dns_backoff = (peer.dns_backoff * 2).min(Duration::from_secs(15));
                            }
                        }
                        Err(e) => {
                            let peer = &mut peers[peer_idx];
                            log::warn!("WG '{tag}': DNS resolve failed for {}: {e:#}", peer.cfg.endpoint_target);
                            peer.next_dns_retry = Some(Instant::now() + peer.dns_backoff);
                            peer.dns_backoff = (peer.dns_backoff * 2).min(Duration::from_secs(15));
                        }
                    }
                }
            }
            _ = tick.tick() => {
                let now = coarse_clock.refresh();
                let now_sec = coarse_clock.now_sec_nonzero();
                let mut snap_dirty = false;

                if transport.is_detour() && !detour_ctrl.in_flight {
                    if transport.refresh_disconnected_detour_caps(&dial_opts) {
                        snap_dirty = true;
                    }
                    if has_active_or_waiting_peer(&peers, now)
                        && detour_ctrl.next_retry.is_none_or(|t| now >= t)
                    {
                        let need_dial = match &transport {
                            WgTransport::Detour(det) => {
                                det.stream.is_none()
                                    || select_non_mux_switch_target(&transport, &peers, now)
                                        .is_some()
                            }
                            WgTransport::Direct(_) => false,
                        };
                        if need_dial {
                            schedule_detour_dial(
                                &mut transport,
                                &mut detour_ctrl,
                                &mut peers,
                                &dial_opts,
                                &mut dns_tasks,
                                false,
                            );
                        }
                    }
                }

                let peer_count = peers.len();
                for peer_idx in 0..peer_count {
                    // 1. Handshake retransmission while waiting for response
                    let hs_action = peers[peer_idx].tick_hs_action(&transport, now);
                    match hs_action {
                        1 => {
                            peers[peer_idx].exhaust_handshake(&tag);
                            snap_dirty = true;
                        }
                        2 => {
                            peers[peer_idx].hs_attempts += 1;
                            peers[peer_idx].rotate_addr();
                            if matches!(
                                peers[peer_idx].cfg.endpoint_target,
                                TargetAddr::Domain(_, _)
                            ) && peers[peer_idx].hs_attempts.is_multiple_of(3)
                            {
                                schedule_peer_dns(
                                    peer_idx,
                                    &mut peers[peer_idx],
                                    &dial_opts,
                                    &mut dns_tasks,
                                );
                            }
                            let _ = initiate_peer_handshake(
                                &tag,
                                &mut transport,
                                &mut detour_ctrl,
                                peer_idx,
                                &mut peers,
                                &local_pub,
                                &obf,
                                &dial_opts,
                                &mut clock,
                                &cps_counter,
                                &mut dns_tasks,
                                &mut hs_emit_tasks,
                                &snap_tx,
                            )
                            .await;
                        }
                        3 => {
                            schedule_peer_dns(peer_idx, &mut peers[peer_idx], &dial_opts, &mut dns_tasks);
                        }
                        4 => {
                            trigger_rekey_if_needed(
                                &tag,
                                &mut transport,
                                &mut detour_ctrl,
                                peer_idx,
                                &mut peers,
                                &local_pub,
                                &obf,
                                &dial_opts,
                                &mut clock,
                                &cps_counter,
                                &mut dns_tasks,
                                &mut hs_emit_tasks,
                                &snap_tx,
                            )
                            .await;
                        }
                        5 => {
                            peers[peer_idx].hs_attempts = 0;
                            peers[peer_idx].max_hs_attempts =
                                rng.pick_range(obf.max_handshake_attempts).max(1);
                            let _ = initiate_peer_handshake(
                                &tag,
                                &mut transport,
                                &mut detour_ctrl,
                                peer_idx,
                                &mut peers,
                                &local_pub,
                                &obf,
                                &dial_opts,
                                &mut clock,
                                &cps_counter,
                                &mut dns_tasks,
                                &mut hs_emit_tasks,
                                &snap_tx,
                            )
                            .await;
                        }
                        6 => {
                            peers[peer_idx].rehandshake_on_transport = false;
                            peers[peer_idx].prepare_transport_handshake(true, &obf, &mut rng);
                            let _ = initiate_peer_handshake(
                                &tag,
                                &mut transport,
                                &mut detour_ctrl,
                                peer_idx,
                                &mut peers,
                                &local_pub,
                                &obf,
                                &dial_opts,
                                &mut clock,
                                &cps_counter,
                                &mut dns_tasks,
                                &mut hs_emit_tasks,
                                &snap_tx,
                            )
                            .await;
                        }
                        _ => {}
                    }

                    // 1b. Poll due post-flap DNS retries even while `pending_hs` is active
                    {
                        let peer = &mut peers[peer_idx];
                        if matches!(peer.cfg.endpoint_target, TargetAddr::Domain(_, _))
                            && !peer.dns_in_flight
                            && peer.next_dns_retry.is_some_and(|t| now >= t)
                            && (peer.pending_hs.is_some()
                                || peer.rehandshake_on_dns
                                || peer.current_addr(&transport).is_none())
                        {
                            schedule_peer_dns(peer_idx, peer, &dial_opts, &mut dns_tasks);
                        }
                    }

                    // 2. Passive keepalive after receiving data without sending a reply
                    let passive_ka_wire = {
                        let peer = &mut peers[peer_idx];
                        if peer.activity.needs_passive_ka.load(Ordering::Relaxed) {
                            if let Some(deadline) = peer.keepalive_deadline {
                                if now >= deadline {
                                    let last_sent =
                                        peer.activity.last_any_sent_sec.load(Ordering::Relaxed);
                                    let ka_secs = peer.passive_ka_interval_secs.max(1);
                                    let idle_secs = if last_sent == 0 {
                                        u64::MAX
                                    } else {
                                        u64::from(now_sec.saturating_sub(last_sent))
                                    };
                                    if last_sent != 0 && idle_secs < ka_secs {
                                        let rem = ka_secs.saturating_sub(idle_secs).max(1);
                                        peer.keepalive_deadline =
                                            Some(now + Duration::from_secs(rem));
                                        None
                                    } else {
                                        peer.keepalive_deadline = None;
                                        peer.activity
                                            .needs_passive_ka
                                            .store(false, Ordering::Relaxed);
                                        if let Some(addr) = peer.current_addr(&transport)
                                            && transport.is_ready_for(addr)
                                            && let Ok(Some(ka)) = peer.encrypt_transport_with_rng(
                                                &[],
                                                mtu,
                                                &obf,
                                                &mut rng,
                                                now_sec,
                                            )
                                        {
                                            Some((ka, addr))
                                        } else {
                                            None
                                        }
                                    }
                                } else {
                                    None
                                }
                            } else {
                                let ka_secs = u64::from(rng.pick_range(obf.keepalive_timeout).max(1));
                                peer.passive_ka_interval_secs = ka_secs;
                                peer.keepalive_deadline = Some(now + Duration::from_secs(ka_secs));
                                None
                            }
                        } else {
                            peer.keepalive_deadline = None;
                            None
                        }
                    };
                    if let Some((ka, addr)) = passive_ka_wire {
                        let _ = send_control_packet(
                            &tag,
                            &mut transport,
                            &mut detour_ctrl,
                            &mut peers,
                            &snap_tx,
                            &obf,
                            &ka,
                            addr,
                        )
                        .await;
                    }

                    // 3. Persistent keepalive (and proactive rekey while idle)
                    let pk_due = peers[peer_idx]
                        .next_persistent_keepalive
                        .is_some_and(|deadline| now >= deadline);
                    if pk_due {
                        let last_sent = peers[peer_idx]
                            .activity
                            .last_any_sent_sec
                            .load(Ordering::Relaxed);
                        let idle_secs = if last_sent == 0 {
                            u64::MAX
                        } else {
                            u64::from(now_sec.saturating_sub(last_sent))
                        };
                        let interval_secs = peers[peer_idx].persistent_ka_interval_secs.max(1);
                        if last_sent != 0 && idle_secs < interval_secs {
                            let rem = interval_secs.saturating_sub(idle_secs).max(1);
                            peers[peer_idx].next_persistent_keepalive =
                                Some(now + Duration::from_secs(rem));
                        } else if peers[peer_idx].needs_handshake() {
                            let hijacks_other_non_mux = matches!(
                                &transport,
                                WgTransport::Detour(det) if det.stream.is_some() && !det.multiplexes
                            ) && peers[peer_idx]
                                .current_addr(&transport)
                                .is_some_and(|a| !transport.is_ready_for(a));
                            if !hijacks_other_non_mux
                                && peers[peer_idx].pending_hs.is_none()
                                && !peers[peer_idx].rehandshake_on_transport
                            {
                                peers[peer_idx].hs_attempts = 0;
                                peers[peer_idx].max_hs_attempts =
                                    rng.pick_range(obf.max_handshake_attempts).max(1);
                                let _ = initiate_peer_handshake(
                                    &tag,
                                    &mut transport,
                                    &mut detour_ctrl,
                                    peer_idx,
                                    &mut peers,
                                    &local_pub,
                                    &obf,
                                    &dial_opts,
                                    &mut clock,
                                    &cps_counter,
                                    &mut dns_tasks,
                                    &mut hs_emit_tasks,
                                    &snap_tx,
                                )
                                .await;
                            }
                            let secs = u64::from(
                                rng.pick_range(peers[peer_idx].cfg.persistent_keepalive).max(1),
                            );
                            peers[peer_idx].persistent_ka_interval_secs = secs;
                            peers[peer_idx].next_persistent_keepalive =
                                Some(now + Duration::from_secs(secs));
                        } else if let Some(addr) = peers[peer_idx].current_addr(&transport) {
                            if !transport.is_ready_for(addr) {
                                if matches!(
                                    &transport,
                                    WgTransport::Detour(det) if det.stream.is_some() && !det.multiplexes
                                ) {
                                    // Do not hijack another peer's active non-mux detour stream
                                    // just to send an idle keepalive; reschedule for next interval.
                                    let secs = u64::from(
                                        rng.pick_range(peers[peer_idx].cfg.persistent_keepalive)
                                            .max(1),
                                    );
                                    peers[peer_idx].persistent_ka_interval_secs = secs;
                                    peers[peer_idx].next_persistent_keepalive =
                                        Some(now + Duration::from_secs(secs));
                                } else {
                                    schedule_detour_dial(
                                        &mut transport,
                                        &mut detour_ctrl,
                                        &mut peers,
                                        &dial_opts,
                                        &mut dns_tasks,
                                        false,
                                    );
                                }
                            } else {
                                if let Ok(Some(ka)) = peers[peer_idx]
                                    .encrypt_transport_with_rng(&[], mtu, &obf, &mut rng, now_sec)
                                {
                                    let _ = send_control_packet(
                                        &tag,
                                        &mut transport,
                                        &mut detour_ctrl,
                                        &mut peers,
                                        &snap_tx,
                                        &obf,
                                        &ka,
                                        addr,
                                    )
                                    .await;
                                }
                                if peers[peer_idx].should_rekey() {
                                    trigger_rekey_if_needed(
                                        &tag,
                                        &mut transport,
                                        &mut detour_ctrl,
                                        peer_idx,
                                        &mut peers,
                                        &local_pub,
                                        &obf,
                                        &dial_opts,
                                        &mut clock,
                                        &cps_counter,
                                        &mut dns_tasks,
                                        &mut hs_emit_tasks,
                                        &snap_tx,
                                    )
                                    .await;
                                }
                            }
                        } else {
                            schedule_peer_dns(peer_idx, &mut peers[peer_idx], &dial_opts, &mut dns_tasks);
                            let secs = u64::from(
                                rng.pick_range(peers[peer_idx].cfg.persistent_keepalive).max(1),
                            );
                            peers[peer_idx].persistent_ka_interval_secs = secs;
                            peers[peer_idx].next_persistent_keepalive =
                                Some(now + Duration::from_secs(secs));
                        }
                    }

                    // 4. Expire stale previous and expired current keypairs so dead idle peers
                    // do not loop handshakes or look active on future WAN flaps.
                    if let Some(prev) = &peers[peer_idx].previous
                        && prev.created.elapsed() >= prev.reject_after
                    {
                        peers[peer_idx].previous = None;
                        snap_dirty = true;
                    }
                    if let Some(cur) = &peers[peer_idx].current
                        && cur.is_expired()
                    {
                        peers[peer_idx].current = None;
                        snap_dirty = true;
                        if !peers[peer_idx].staged.is_empty()
                            && peers[peer_idx].pending_hs.is_none()
                            && !peers[peer_idx].rehandshake_on_transport
                        {
                            peers[peer_idx].hs_attempts = 0;
                            peers[peer_idx].max_hs_attempts =
                                rng.pick_range(obf.max_handshake_attempts).max(1);
                            let _ = initiate_peer_handshake(
                                &tag,
                                &mut transport,
                                &mut detour_ctrl,
                                peer_idx,
                                &mut peers,
                                &local_pub,
                                &obf,
                                &dial_opts,
                                &mut clock,
                                &cps_counter,
                                &mut dns_tasks,
                                &mut hs_emit_tasks,
                                &snap_tx,
                            )
                            .await;
                        }
                    }
                }
                if snap_dirty {
                    publish_snapshot(&snap_tx, &transport, &peers, &obf);
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn process_handshake_udp_packet(
    tag: &str,
    transport: &mut WgTransport,
    detour_ctrl: &mut DetourCtrlState,
    raw: &[u8],
    src_addr: SocketAddr,
    local_priv: &[u8; 32],
    local_mac1_key: &[u8; 32],
    mtu: usize,
    obf: &AwgObfConfig,
    has_reserved: bool,
    peers: &mut [PeerState],
    rng: &mut FastCsprng,
    snap_tx: &watch::Sender<Arc<DataPlaneSnapshot>>,
    now_sec: u32,
) -> bool {
    if raw.len() < MSG_TRANSPORT_MIN_SIZE {
        return false;
    }
    let mut type_hash = [0u8; 4];
    if let Some(mut c) = obf.init_header_cipher(raw) {
        c.apply_keystream(&mut type_hash);
    }

    if obf.probe_type(raw, WgMsgKind::Response, type_hash, has_reserved) {
        let mut resp_copy = [0u8; MSG_RESPONSE_SIZE];
        obf.decrypt_fixed_copy(raw, obf.s2, &mut resp_copy);
        for peer_idx in 0..peers.len() {
            if peers[peer_idx].consume_handshake_response(
                local_priv,
                local_mac1_key,
                &resp_copy,
                obf,
            ) {
                if transport.can_roam_to(src_addr) {
                    peers[peer_idx].set_active_addr(src_addr);
                }
                peers[peer_idx].activity.note_recv(false);
                // Publish new session keypair BEFORE sending staged packets or initial keepalive
                // so the RX worker is guaranteed to recognize immediate peer replies.
                publish_snapshot(snap_tx, transport, peers, obf);
                let send_addr = peers[peer_idx].current_addr(transport);
                log::debug!(
                    "{} '{}': handshake established with {} (from {src_addr})",
                    if obf.header_protection_key.is_some() {
                        "AWG3"
                    } else {
                        "WG"
                    },
                    tag,
                    send_addr
                        .map(|a| a.to_string())
                        .unwrap_or_else(|| src_addr.to_string())
                );
                if let Some(target_addr) = send_addr
                    && transport.is_ready_for(target_addr)
                {
                    let mut to_send = Vec::new();
                    {
                        let peer = &mut peers[peer_idx];
                        if peer.staged.is_empty() {
                            if let Ok(Some(ka)) =
                                peer.encrypt_transport_with_rng(&[], mtu, obf, rng, now_sec)
                            {
                                to_send.push(ka);
                            }
                        } else {
                            while let Some(staged_pkt) = peer.staged.pop_front() {
                                if let Ok(Some(wire)) = peer.encrypt_transport_with_rng(
                                    &staged_pkt,
                                    mtu,
                                    obf,
                                    rng,
                                    now_sec,
                                ) {
                                    to_send.push(wire);
                                }
                            }
                        }
                    }
                    for wire in to_send {
                        if !send_control_packet(
                            tag,
                            transport,
                            detour_ctrl,
                            peers,
                            snap_tx,
                            obf,
                            &wire,
                            target_addr,
                        )
                        .await
                            && !transport.is_ready_for(target_addr)
                        {
                            break;
                        }
                    }
                }
                return true;
            }
        }
    }

    if !obf.disable_cookies && obf.probe_type(raw, WgMsgKind::Cookie, type_hash, has_reserved) {
        let mut cookie_copy = [0u8; MSG_COOKIE_REPLY_SIZE];
        obf.decrypt_fixed_copy(raw, obf.s3, &mut cookie_copy);
        for peer in peers.iter_mut() {
            if peer.consume_cookie_reply(&cookie_copy, obf.disable_cookies) {
                log::debug!("WG '{tag}': received cookie reply from {src_addr}");
                return true;
            }
        }
    }

    false
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn process_incoming_udp_packet(
    tag: &str,
    udp: &UdpPair,
    raw: &mut [u8],
    src_addr: SocketAddr,
    local_priv: &[u8; 32],
    local_pub: &[u8; 32],
    local_mac1_key: &[u8; 32],
    mtu: usize,
    obf: &AwgObfConfig,
    has_reserved: bool,
    dial_opts: &DialOptions,
    peers: &mut [PeerState],
    clock: &mut Tai64nClock,
    cps_counter: &AtomicU32,
    inbound_disp: &L3Dispatcher,
    dns_tasks: &mut tokio::task::JoinSet<(usize, Result<Vec<SocketAddr>>)>,
    hs_emit_tasks: &mut tokio::task::JoinSet<Option<u64>>,
) {
    let start_instant = Instant::now();
    let mut transport = WgTransport::Direct(udp.clone());
    let mut detour_ctrl = DetourCtrlState::new();
    let snap = build_snapshot(&transport, peers, obf);
    let (snap_tx, _snap_rx) = watch::channel(Arc::clone(&snap));
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel(16);
    handle_rx_datagram(raw, src_addr, &snap, obf, inbound_disp, &ctrl_tx);
    let mut rng = FastCsprng::new();
    let now_sec = elapsed_sec_nonzero(start_instant);
    while let Ok(ev) = ctrl_rx.try_recv() {
        match ev {
            CtrlEvent::HandshakePacket {
                raw: hs_raw,
                src_addr: sa,
            } => {
                let _ = process_handshake_udp_packet(
                    tag,
                    &mut transport,
                    &mut detour_ctrl,
                    &hs_raw,
                    sa,
                    local_priv,
                    local_mac1_key,
                    mtu,
                    obf,
                    has_reserved,
                    peers,
                    &mut rng,
                    &snap_tx,
                    now_sec,
                )
                .await;
            }
            CtrlEvent::PeerRoamed {
                peer_idx,
                src_addr: sa,
                local_index,
            } => {
                if let Some(p) = peers.get_mut(peer_idx)
                    && transport.supports_addr_family(sa)
                    && p.matches_session_index(local_index)
                {
                    p.set_active_addr(sa);
                }
            }
            CtrlEvent::NeedRekey(peer_idx) => {
                if peer_idx < peers.len() {
                    trigger_rekey_if_needed(
                        tag,
                        &mut transport,
                        &mut detour_ctrl,
                        peer_idx,
                        peers,
                        local_pub,
                        obf,
                        dial_opts,
                        clock,
                        cps_counter,
                        dns_tasks,
                        hs_emit_tasks,
                        &snap_tx,
                    )
                    .await;
                }
            }
            CtrlEvent::DetourClosed { .. } => {}
        }
    }
}

fn schedule_peer_dns(
    peer_idx: usize,
    peer: &mut PeerState,
    dial_opts: &DialOptions,
    dns_tasks: &mut tokio::task::JoinSet<(usize, Result<Vec<SocketAddr>>)>,
) {
    if !matches!(peer.cfg.endpoint_target, TargetAddr::Domain(_, _)) || peer.dns_in_flight {
        return;
    }
    if let Some(next_try) = peer.next_dns_retry
        && Instant::now() < next_try
    {
        return;
    }
    peer.dns_in_flight = true;
    let target = peer.cfg.endpoint_target.clone();
    let opts = dial_opts.clone();
    dns_tasks.spawn(async move {
        let res = resolve_target_with_opts(&target, &opts).await;
        (peer_idx, res)
    });
}

#[allow(clippy::too_many_arguments)]
async fn trigger_rekey_if_needed(
    tag: &str,
    transport: &mut WgTransport,
    detour_ctrl: &mut DetourCtrlState,
    peer_idx: usize,
    peers: &mut [PeerState],
    local_pub: &[u8; 32],
    obf: &AwgObfConfig,
    dial_opts: &DialOptions,
    clock: &mut Tai64nClock,
    cps_counter: &AtomicU32,
    dns_tasks: &mut tokio::task::JoinSet<(usize, Result<Vec<SocketAddr>>)>,
    hs_emit_tasks: &mut tokio::task::JoinSet<Option<u64>>,
    snap_tx: &watch::Sender<Arc<DataPlaneSnapshot>>,
) {
    if !peers[peer_idx].should_rekey() || peers[peer_idx].pending_hs.is_some() {
        return;
    }
    if initiate_peer_handshake(
        tag,
        transport,
        detour_ctrl,
        peer_idx,
        peers,
        local_pub,
        obf,
        dial_opts,
        clock,
        cps_counter,
        dns_tasks,
        hs_emit_tasks,
        snap_tx,
    )
    .await
    .is_ok()
        && peers[peer_idx].pending_hs.is_some()
        && let Some(kp) = peers[peer_idx].current.as_ref()
    {
        kp.rekey_triggered.store(true, Ordering::Relaxed);
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_staged_outbound_packet(
    tag: &str,
    transport: &mut WgTransport,
    detour_ctrl: &mut DetourCtrlState,
    peer_idx: usize,
    peers: &mut [PeerState],
    pkt: Vec<u8>,
    local_pub: &[u8; 32],
    mtu: usize,
    obf: &AwgObfConfig,
    dial_opts: &DialOptions,
    clock: &mut Tai64nClock,
    rng: &mut FastCsprng,
    cps_counter: &AtomicU32,
    dns_tasks: &mut tokio::task::JoinSet<(usize, Result<Vec<SocketAddr>>)>,
    hs_emit_tasks: &mut tokio::task::JoinSet<Option<u64>>,
    snap_tx: &watch::Sender<Arc<DataPlaneSnapshot>>,
    now_sec: u32,
) {
    if peers[peer_idx].needs_handshake() {
        let peer = &mut peers[peer_idx];
        if peer.staged.len() >= MAX_STAGED_PACKETS {
            peer.staged.pop_front();
        }
        peer.staged.push_back(pkt);
        if peer.pending_hs.is_none() && !peer.rehandshake_on_transport {
            peer.hs_attempts = 0;
            peer.max_hs_attempts = rng.pick_range(obf.max_handshake_attempts).max(1);
            let _ = initiate_peer_handshake(
                tag,
                transport,
                detour_ctrl,
                peer_idx,
                peers,
                local_pub,
                obf,
                dial_opts,
                clock,
                cps_counter,
                dns_tasks,
                hs_emit_tasks,
                snap_tx,
            )
            .await;
        }
        return;
    }

    let Some(addr) = peers[peer_idx].current_addr(transport) else {
        let peer = &mut peers[peer_idx];
        if peer.staged.len() >= MAX_STAGED_PACKETS {
            peer.staged.pop_front();
        }
        peer.staged.push_back(pkt);
        schedule_peer_dns(peer_idx, peer, dial_opts, dns_tasks);
        return;
    };

    if !transport.is_ready_for(addr) {
        let peer = &mut peers[peer_idx];
        if peer.staged.len() >= MAX_STAGED_PACKETS {
            peer.staged.pop_front();
        }
        peer.staged.push_back(pkt);
        schedule_detour_dial(transport, detour_ctrl, peers, dial_opts, dns_tasks, false);
        return;
    }

    if let Ok(Some(wire)) = peers[peer_idx].encrypt_transport_with_rng(&pkt, mtu, obf, rng, now_sec)
    {
        let _ = send_control_packet(
            tag,
            transport,
            detour_ctrl,
            peers,
            snap_tx,
            obf,
            &wire,
            addr,
        )
        .await;
    }

    if peers[peer_idx].should_rekey() {
        trigger_rekey_if_needed(
            tag,
            transport,
            detour_ctrl,
            peer_idx,
            peers,
            local_pub,
            obf,
            dial_opts,
            clock,
            cps_counter,
            dns_tasks,
            hs_emit_tasks,
            snap_tx,
        )
        .await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn initiate_peer_handshake(
    tag: &str,
    transport: &mut WgTransport,
    detour_ctrl: &mut DetourCtrlState,
    peer_idx: usize,
    peers: &mut [PeerState],
    local_pub: &[u8; 32],
    obf: &AwgObfConfig,
    dial_opts: &DialOptions,
    clock: &mut Tai64nClock,
    cps_counter: &AtomicU32,
    dns_tasks: &mut tokio::task::JoinSet<(usize, Result<Vec<SocketAddr>>)>,
    hs_emit_tasks: &mut tokio::task::JoinSet<Option<u64>>,
    snap_tx: &watch::Sender<Arc<DataPlaneSnapshot>>,
) -> Result<()> {
    if let Some(prev_h) = peers[peer_idx].hs_emit_abort.take() {
        prev_h.abort();
    }

    let Some(addr) = peers[peer_idx].current_addr(transport) else {
        schedule_peer_dns(peer_idx, &mut peers[peer_idx], dial_opts, dns_tasks);
        return Ok(());
    };

    if !transport.is_ready_for(addr) {
        peers[peer_idx].rehandshake_on_transport = true;
        schedule_detour_dial(transport, detour_ctrl, peers, dial_opts, dns_tasks, false);
        return Ok(());
    }

    let mut cps_steps = Vec::new();
    let mut total_wait = Duration::ZERO;
    for chain in &obf.ipackets {
        for step in chain.materialize(cps_counter) {
            if let CpsStep::Sleep(d) = step {
                total_wait = total_wait.saturating_add(d);
            }
            cps_steps.push(step);
        }
    }
    let junks = obf.build_junk_packets();
    let init_pkt = peers[peer_idx].build_handshake_initiation(local_pub, clock, obf)?;
    peers[peer_idx].rehandshake_on_transport = false;
    if !total_wait.is_zero() {
        // Account for `<wt N>` delays so retransmit timer does not fire before init leaves.
        peers[peer_idx].hs_retry_delay = peers[peer_idx].hs_retry_delay.saturating_add(total_wait);
    }
    // Publish `any_pending_hs = true` BEFORE sending initiation onto the wire so the RX
    // worker never misses a sub-millisecond loopback/LAN handshake response.
    publish_snapshot(snap_tx, transport, peers, obf);

    if !total_wait.is_zero() {
        let transport_c = transport.clone();
        let tag_c = tag.to_string();
        let abort_handle = hs_emit_tasks.spawn(async move {
            let sid = transport_c.detour_stream_id();
            for step in cps_steps {
                match step {
                    CpsStep::SendPacket(data) => {
                        if let Err(e) = transport_c.send_to(&data, addr).await
                            && is_fatal_detour_io_err(&e)
                        {
                            return sid;
                        }
                    }
                    CpsStep::Sleep(dur) => tokio::time::sleep(dur).await,
                }
            }
            for junk in junks {
                if let Err(e) = transport_c.send_to(&junk, addr).await
                    && is_fatal_detour_io_err(&e)
                {
                    return sid;
                }
            }
            if let Err(e) = transport_c.send_to(&init_pkt, addr).await {
                log::warn!("WG '{tag_c}' async handshake send to {addr} failed: {e}");
                if is_fatal_detour_io_err(&e) {
                    return sid;
                }
            }
            None
        });
        peers[peer_idx].hs_emit_abort = Some(abort_handle);
        return Ok(());
    }

    for step in cps_steps {
        if let CpsStep::SendPacket(data) = step
            && !send_control_packet(
                tag,
                transport,
                detour_ctrl,
                peers,
                snap_tx,
                obf,
                &data,
                addr,
            )
            .await
            && !transport.is_ready_for(addr)
        {
            return Ok(());
        }
    }
    for junk in junks {
        if !send_control_packet(
            tag,
            transport,
            detour_ctrl,
            peers,
            snap_tx,
            obf,
            &junk,
            addr,
        )
        .await
            && !transport.is_ready_for(addr)
        {
            return Ok(());
        }
    }
    if let Err(e) = transport.send_to(&init_pkt, addr).await {
        if is_fatal_detour_io_err(&e)
            && let Some(sid) = transport.detour_stream_id()
        {
            handle_detour_closed(tag, transport, detour_ctrl, peers, snap_tx, obf, sid);
        }
        return Err(e)
            .with_context(|| format!("WG '{tag}' failed to send handshake initiation to {addr}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chacha20poly1305::ChaCha20Poly1305;

    use crate::ip_stack::{build_ipv4_udp_packet, ipv4_header_checksum};

    /// Minimal AWG 3.1 responder implementing the exact server side of `amneziawg-go` v3.1
    /// (Noise_IKpsk2 + HeaderProtectionKey ChaCha20 + S1..S4 + H1..H4 ranges + RandomTrailers
    /// + ContentPaddingAddition + PSK) to verify byte-for-byte wire interoperability.
    struct MockAwg31Server {
        server_priv: [u8; 32],
        server_pub: [u8; 32],
        client_pub: [u8; 32],
        psk: [u8; 32],
        obf: AwgObfConfig,
    }

    impl MockAwg31Server {
        fn handle_initiation(
            &self,
            raw_pkt: &mut [u8],
        ) -> Option<(Vec<u8>, ChaCha20Poly1305, ChaCha20Poly1305, u32)> {
            let mut cip = self.obf.init_header_cipher(raw_pkt);
            let mut type_hash = [0u8; 4];
            if let Some(c) = cip.as_mut() {
                c.apply_keystream(&mut type_hash);
            }
            let (msg_size, msg_type, padding) =
                self.obf.classify_incoming(raw_pkt, type_hash, false)?;
            if msg_type != MSG_INITIATION_TYPE {
                return None;
            }
            let msg = &mut raw_pkt[padding..padding + msg_size];
            if let Some(mut c) = cip {
                for i in 0..4 {
                    msg[i] ^= type_hash[i];
                }
                c.apply_keystream(&mut msg[4..msg_size]);
            }

            // Verify MAC1
            let mac1_key = blake2s256_pair(WG_LABEL_MAC1, &self.server_pub);
            let expected_mac1 = blake2s128_mac(&mac1_key, &msg[..116]);
            assert_eq!(&msg[116..132], &expected_mac1);

            let sender_idx = u32::from_le_bytes([msg[4], msg[5], msg[6], msg[7]]);
            let mut client_ephem = [0u8; 32];
            client_ephem.copy_from_slice(&msg[8..40]);

            // Noise_IKpsk2 responder consumption
            let (ck_init, mut hash) = initial_noise_state();
            let mut ck = Zeroizing::new(ck_init);
            hash = blake2s256_pair(&hash, &self.server_pub);
            hash = blake2s256_pair(&hash, &client_ephem);
            ck = kdf1(&ck, &client_ephem);

            let ss_es = x25519_shared(&self.server_priv, &client_ephem).unwrap();
            let (ck_next, k1) = kdf2(&ck, &ss_es[..]);
            ck = ck_next;

            let mut static_pt = [0u8; 32];
            static_pt.copy_from_slice(&msg[40..72]);
            let mut tag1 = [0u8; 16];
            tag1.copy_from_slice(&msg[72..88]);
            ChaCha20Poly1305::new((&*k1).into())
                .decrypt_in_place_detached(
                    (&[0u8; 12]).into(),
                    &hash,
                    &mut static_pt,
                    (&tag1).into(),
                )
                .unwrap();
            assert_eq!(static_pt, self.client_pub);
            hash = blake2s256_pair(&hash, &msg[40..88]);

            let ss_ss = x25519_shared(&self.server_priv, &self.client_pub).unwrap();
            let (ck_next, k2) = kdf2(&ck, &ss_ss[..]);
            ck = ck_next;

            let mut ts_pt = [0u8; 12];
            ts_pt.copy_from_slice(&msg[88..100]);
            let mut tag2 = [0u8; 16];
            tag2.copy_from_slice(&msg[100..116]);
            ChaCha20Poly1305::new((&*k2).into())
                .decrypt_in_place_detached((&[0u8; 12]).into(), &hash, &mut ts_pt, (&tag2).into())
                .unwrap();
            hash = blake2s256_pair(&hash, &msg[88..116]);

            // Create MessageResponse
            let srv_ephem = StaticSecret::random_from_rng(OsRng);
            let srv_ephem_pub = PublicKey::from(&srv_ephem).to_bytes();
            let srv_ephem_bytes = srv_ephem.to_bytes();
            hash = blake2s256_pair(&hash, &srv_ephem_pub);
            ck = kdf1(&ck, &srv_ephem_pub);
            ck = kdf1(
                &ck,
                &x25519_shared(&srv_ephem_bytes, &client_ephem).unwrap()[..],
            );
            ck = kdf1(
                &ck,
                &x25519_shared(&srv_ephem_bytes, &self.client_pub).unwrap()[..],
            );
            let (ck_next, tau, k3) = kdf3(&ck, &self.psk);
            ck = ck_next;
            hash = blake2s256_pair(&hash, &tau[..]);

            let mut empty = [];
            let empty_tag = ChaCha20Poly1305::new((&*k3).into())
                .encrypt_in_place_detached((&[0u8; 12]).into(), &hash, &mut empty)
                .unwrap();
            let _ = blake2s256_pair(&hash, empty_tag.as_slice());

            // Responder derives (recv_key, send_key) = KDF2(ck, "")
            let (recv_key, send_key) = kdf2(&ck, &[]);
            let srv_index: u32 = 0x55aa_1234;
            let trailer_len = if self.obf.random_trailers { 37 } else { 0 };
            let mut wire = vec![0u8; self.obf.s2 + MSG_RESPONSE_SIZE + trailer_len];
            random_bytes(&mut wire[..self.obf.s2]).unwrap();
            let resp = &mut wire[self.obf.s2..self.obf.s2 + MSG_RESPONSE_SIZE];
            let resp_type = pick_range(self.obf.h2);
            resp[0..4].copy_from_slice(&resp_type.to_le_bytes());
            resp[4..8].copy_from_slice(&srv_index.to_le_bytes());
            resp[8..12].copy_from_slice(&sender_idx.to_le_bytes());
            resp[12..44].copy_from_slice(&srv_ephem_pub);
            resp[44..60].copy_from_slice(empty_tag.as_slice());
            let client_mac1_key = blake2s256_pair(WG_LABEL_MAC1, &self.client_pub);
            let resp_mac1 = blake2s128_mac(&client_mac1_key, &resp[..60]);
            resp[60..76].copy_from_slice(&resp_mac1);

            if let Some(mut c) = self.obf.init_header_cipher(&wire) {
                c.apply_keystream(&mut wire[self.obf.s2..self.obf.s2 + MSG_RESPONSE_SIZE]);
            }
            if trailer_len > 0 {
                random_bytes(&mut wire[self.obf.s2 + MSG_RESPONSE_SIZE..]).unwrap();
            }

            Some((
                wire,
                ChaCha20Poly1305::new((&*send_key).into()),
                ChaCha20Poly1305::new((&*recv_key).into()),
                sender_idx,
            ))
        }
    }

    #[tokio::test]
    async fn awg31_full_handshake_and_udp_echo_with_hpk_trailers_and_padding() {
        use base64::Engine;

        let (cli_priv_b64, cli_pub_b64) = awgm_crypto::generate_wg_keypair();
        let (srv_priv_b64, srv_pub_b64) = awgm_crypto::generate_wg_keypair();
        let psk = [0x42u8; 32];
        let psk_b64 = base64::engine::general_purpose::STANDARD.encode(psk);
        let hpk = [0x99u8; 32];
        let hpk_b64 = base64::engine::general_purpose::STANDARD.encode(hpk);

        let srv_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_sock.local_addr().unwrap();

        let cfg_json = format!(
            r#"{{
            "endpoints": [{{
                "type": "awg",
                "tag": "awg31-test",
                "address": ["10.99.0.2/32"],
                "private_key": "{cli_priv_b64}",
                "mtu": 1408,
                "jc": 3, "jmin": 30, "jmax": 60,
                "s1": 16, "s2": 20, "s3": 14, "s4": 18,
                "h1": "1000-1050", "h2": "2000-2050", "h3": "3000-3050", "h4": "4000-4050",
                "i1": "<b 0xdeadbeef><r 8>", "i2": "<rc 6><rd 4><c><t>", "i3": "<wt 10>",
                "header_protection_key": "{hpk_b64}",
                "content_padding_addition": "16-48",
                "random_trailers": true,
                "disable_cookies": true,
                "peers": [{{
                    "address": "127.0.0.1",
                    "port": {},
                    "public_key": "{srv_pub_b64}",
                    "preshared_key": "{psk_b64}",
                    "allowed_ips": ["0.0.0.0/0"]
                }}]
            }}]
        }}"#,
            srv_addr.port()
        );
        let cfg = awgm_proto::Config::from_json_str(&cfg_json).unwrap();
        let ep = &cfg.endpoints[0];
        let obf = AwgObfConfig::from_endpoint(ep).unwrap();

        let mock = MockAwg31Server {
            server_priv: decode_wg_key(&srv_priv_b64).unwrap(),
            server_pub: decode_wg_key(&srv_pub_b64).unwrap(),
            client_pub: decode_wg_key(&cli_pub_b64).unwrap(),
            psk,
            obf: obf.clone(),
        };

        let srv_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let mut seen_i1 = false;
            let mut junk_and_cps = 0usize;
            let mut session: Option<(ChaCha20Poly1305, ChaCha20Poly1305, u32, u64)> = None;
            for _ in 0..32 {
                let (n, peer_addr) = srv_sock.recv_from(&mut buf).await.unwrap();
                if n >= 4 && buf[..4] == [0xde, 0xad, 0xbe, 0xef] {
                    seen_i1 = true;
                    junk_and_cps += 1;
                    continue;
                }
                if session.is_none() {
                    if let Some((resp_wire, send_c, recv_c, cli_idx)) =
                        mock.handle_initiation(&mut buf[..n])
                    {
                        srv_sock.send_to(&resp_wire, peer_addr).await.unwrap();
                        session = Some((send_c, recv_c, cli_idx, 0));
                    } else {
                        junk_and_cps += 1;
                    }
                    continue;
                }

                // Handle AWG 3.1 transport packet with HPK + S4 + content_padding_addition
                let (send_c, recv_c, cli_idx, tx_ctr) = session.as_mut().unwrap();
                let mut cip = mock.obf.init_header_cipher(&buf[..n]);
                let mut th = [0u8; 4];
                if let Some(c) = cip.as_mut() {
                    c.apply_keystream(&mut th);
                }
                let Some((_, MSG_TRANSPORT_TYPE, pad)) =
                    mock.obf.classify_incoming(&buf[..n], th, false)
                else {
                    continue;
                };
                let msg = &mut buf[pad..n];
                if let Some(mut c) = cip {
                    for i in 0..4 {
                        msg[i] ^= th[i];
                    }
                    c.apply_keystream(&mut msg[4..MSG_TRANSPORT_HEADER_SIZE]);
                }
                let ctr = u64::from_le_bytes(msg[8..16].try_into().unwrap());
                let mut nonce = [0u8; 12];
                nonce[4..12].copy_from_slice(&ctr.to_le_bytes());
                let ct_end = msg.len() - AEAD_TAG_SIZE;
                let mut tag = [0u8; 16];
                tag.copy_from_slice(&msg[ct_end..]);
                recv_c
                    .decrypt_in_place_detached(
                        (&nonce).into(),
                        &[],
                        &mut msg[16..ct_end],
                        (&tag).into(),
                    )
                    .unwrap();
                let plain = &msg[16..ct_end];
                if plain.is_empty() || plain[0] == 0 {
                    continue; // keepalive
                }
                assert!(seen_i1, "server must observe AWG I1 CPS packet before data");
                assert!(
                    junk_and_cps >= 4,
                    "server must observe I1/I2 + Jc junk packets"
                );
                let ip_len = u16::from_be_bytes([plain[2], plain[3]]) as usize;
                // Verify AWG 3.0 content_padding_addition appended trailing zeroes
                assert!(
                    plain.len() > ip_len,
                    "expected AWG 3.0 content padding zeroes"
                );
                let src_ip = Ipv4Addr::new(plain[12], plain[13], plain[14], plain[15]);
                let dst_ip = Ipv4Addr::new(plain[16], plain[17], plain[18], plain[19]);
                let src_port = u16::from_be_bytes([plain[20], plain[21]]);
                let dst_port = u16::from_be_bytes([plain[22], plain[23]]);
                let udp_len = u16::from_be_bytes([plain[24], plain[25]]) as usize;
                let payload = &plain[28..20 + udp_len];
                assert_eq!(payload, b"PING-AWG31");

                // Reply with an AWG 3.1 encrypted UDP echo + trailing zero padding
                let reply_ip =
                    build_ipv4_udp_packet(dst_ip, dst_port, src_ip, src_port, b"PONG-AWG31", 7)
                        .unwrap();
                let _ = ipv4_header_checksum(&reply_ip[..20]);
                let extra_zeroes = 24;
                let mut wire = vec![0u8; mock.obf.s4 + 16 + reply_ip.len() + extra_zeroes + 16];
                random_bytes(&mut wire[..mock.obf.s4]).unwrap();
                let h = mock.obf.s4;
                wire[h..h + 4].copy_from_slice(&pick_range(mock.obf.h4).to_le_bytes());
                wire[h + 4..h + 8].copy_from_slice(&cli_idx.to_le_bytes());
                wire[h + 8..h + 16].copy_from_slice(&tx_ctr.to_le_bytes());
                wire[h + 16..h + 16 + reply_ip.len()].copy_from_slice(&reply_ip);
                let mut tx_nonce = [0u8; 12];
                tx_nonce[4..12].copy_from_slice(&tx_ctr.to_le_bytes());
                *tx_ctr += 1;
                let end = h + 16 + reply_ip.len() + extra_zeroes;
                let t = send_c
                    .encrypt_in_place_detached((&tx_nonce).into(), &[], &mut wire[h + 16..end])
                    .unwrap();
                wire[end..end + 16].copy_from_slice(t.as_slice());
                if let Some(mut c) = mock.obf.init_header_cipher(&wire) {
                    c.apply_keystream(&mut wire[h..h + 16]);
                }
                srv_sock.send_to(&wire, peer_addr).await.unwrap();
                break;
            }
        });

        let ob = WireGuardOutbound::from_endpoint(ep, DialOptions::default()).unwrap();
        let udp = ob
            .dial_udp(&TargetAddr::Ip(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                5353,
            )))
            .await
            .unwrap();
        let target = TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 5353));
        udp.send_to(b"PING-AWG31", &target).await.unwrap();

        let mut resp = [0u8; 64];
        let (n, from) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut resp))
            .await
            .expect("AWG 3.1 echo timed out")
            .unwrap();
        assert_eq!(&resp[..n], b"PONG-AWG31");
        assert_eq!(from, target);
        srv_task.await.unwrap();
    }

    #[test]
    fn replay_filter_accepts_out_of_order_and_rejects_duplicates() {
        let mut rf = ReplayFilter::new();
        assert!(rf.validate_and_record(0));
        assert!(!rf.validate_and_record(0));
        assert!(rf.validate_and_record(10));
        assert!(rf.validate_and_record(5));
        assert!(!rf.validate_and_record(5));
        assert!(rf.validate_and_record(2050));
        // Regression test (H1): counter 5 is still within 2048 of 2050 and MUST remain
        // rejected as a replay, and MUST NOT alias counter 2053 in block 32.
        assert!(!rf.validate_and_record(5));
        assert!(rf.validate_and_record(2055));
        assert!(rf.validate_and_record(2053));
        assert!(!rf.validate_and_record(2053));
        assert!(!rf.validate_and_record(1)); // outside 2048 window
        assert!(rf.validate_and_record(2049));
        // Large 64-bit counter jump (>= 2^38, catches 32-bit MIPS usize truncation)
        let big = (1u64 << 40) + 5;
        assert!(rf.validate_and_record(big));
        assert!(!rf.validate_and_record(big));
        assert!(rf.validate_and_record(big - 100));
        assert!(!rf.validate_and_record(big - 100));
        assert!(!rf.validate_and_record(2055));
        assert!(!rf.validate_and_record(REJECT_AFTER_MESSAGES));
    }

    #[tokio::test]
    async fn awg31_transport_falls_through_when_random_trailers_h2_collides() {
        // Regression test (M7): a valid transport packet whose random bytes at offset s2
        // happen to decrypt to h2 while a rekey handshake is pending must fail MAC1 on the
        // stack copy and still decrypt cleanly as Transport at offset s4.
        let (cli_priv_b64, cli_pub_b64) = awgm_crypto::generate_wg_keypair();
        let (_, srv_pub_b64) = awgm_crypto::generate_wg_keypair();
        let cli_priv = decode_wg_key(&cli_priv_b64).unwrap();
        let cli_pub = decode_wg_key(&cli_pub_b64).unwrap();
        let srv_pub = decode_wg_key(&srv_pub_b64).unwrap();
        let hpk = [0x77u8; 32];

        let obf = AwgObfConfig {
            s1: 12,
            s2: 14,
            s3: 12,
            s4: 24,
            h1: UintRangeField::range(100, 200),
            h2: UintRangeField::range(0x1000, 0x2000),
            h3: UintRangeField::range(300, 400),
            h4: UintRangeField::single(0x5555),
            header_protection_key: Some(Zeroizing::new(hpk)),
            random_trailers: true,
            ..Default::default()
        };

        let pcfg = PeerConfig {
            endpoint_target: TargetAddr::Ip("127.0.0.1:51820".parse().unwrap()),
            public_key: srv_pub,
            preshared_key: [0u8; 32],
            allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
            persistent_keepalive: UintRangeField::single(0),
            reserved: None,
        };
        let mut peer = PeerState::new(&cli_priv, pcfg, &obf).unwrap();
        let session_key = [0x33u8; 32];
        let local_idx = 0x1122_3344;
        peer.current = Some(Arc::new(SessionKeypair {
            local_index: local_idx,
            remote_index: 0x5566_7788,
            send_cipher: AeadCipher::new_chacha20_poly1305(&session_key),
            recv_cipher: AeadCipher::new_chacha20_poly1305(&session_key),
            send_nonce: PortableAtomicU64::new(0),
            replay: StdMutex::new(ReplayFilter::new()),
            created: Instant::now(),
            rekey_after: Duration::from_secs(120),
            reject_after: Duration::from_secs(180),
            rekey_triggered: AtomicBool::new(false),
            rekey_notified: AtomicBool::new(false),
            rekey_needed: AtomicBool::new(false),
        }));
        // Simulate an in-flight rekey handshake so the H2 probe path is active
        peer.pending_hs = Some(PendingHandshake {
            local_index: 0x9999_8888,
            local_ephemeral: [1u8; 32],
            chain_key: [2u8; 32],
            hash: [3u8; 32],
            last_mac1: [4u8; 16],
        });

        let payload_ip = build_ipv4_udp_packet(
            Ipv4Addr::new(1, 1, 1, 1),
            53,
            Ipv4Addr::new(10, 0, 0, 2),
            12345,
            &[0xaa; 100],
            1,
        )
        .unwrap();
        let mut wire =
            vec![0u8; obf.s4 + MSG_TRANSPORT_HEADER_SIZE + payload_ip.len() + AEAD_TAG_SIZE];
        random_bytes(&mut wire[..obf.s4]).unwrap();

        // Force bytes at offset `s2` (`14..18`) to XOR with `type_hash` into `0x1500` (inside H2!)
        let mut th = [0u8; 4];
        obf.init_header_cipher(&wire)
            .unwrap()
            .apply_keystream(&mut th);
        let colliding_h2 = 0x1500u32.to_le_bytes();
        for i in 0..4 {
            wire[obf.s2 + i] = colliding_h2[i] ^ th[i];
        }

        // Write valid transport header + ciphertext at offset `s4 = 24`
        let h = obf.s4;
        wire[h..h + 4].copy_from_slice(&0x5555u32.to_le_bytes());
        wire[h + 4..h + 8].copy_from_slice(&local_idx.to_le_bytes());
        wire[h + 8..h + 16].copy_from_slice(&1u64.to_le_bytes());
        wire[h + 16..h + 16 + payload_ip.len()].copy_from_slice(&payload_ip);
        let mut nonce = [0u8; 12];
        nonce[4..12].copy_from_slice(&1u64.to_le_bytes());
        let end = h + 16 + payload_ip.len();
        let tag = ChaCha20Poly1305::new((&session_key).into())
            .encrypt_in_place_detached((&nonce).into(), &[], &mut wire[h + 16..end])
            .unwrap();
        wire[end..end + 16].copy_from_slice(tag.as_slice());
        obf.init_header_cipher(&wire)
            .unwrap()
            .apply_keystream(&mut wire[h..h + 16]);

        let udp = UdpPair::bind(&DialOptions::default()).unwrap();
        let (tx_stack, mut rx_stack) = mpsc::channel(4);
        let disp = L3Dispatcher::standalone(tx_stack);
        let mut peers = vec![peer];
        let mut clock = Tai64nClock::new();
        let cps_ctr = AtomicU32::new(0);
        let mut dns_tasks = tokio::task::JoinSet::new();
        let mut hs_tasks = tokio::task::JoinSet::new();
        let local_mac1 = blake2s256_pair(WG_LABEL_MAC1, &cli_pub);

        process_incoming_udp_packet(
            "test",
            &udp,
            &mut wire,
            "127.0.0.1:51820".parse().unwrap(),
            &cli_priv,
            &cli_pub,
            &local_mac1,
            1408,
            &obf,
            false,
            &DialOptions::default(),
            &mut peers,
            &mut clock,
            &cps_ctr,
            &disp,
            &mut dns_tasks,
            &mut hs_tasks,
        )
        .await;

        let delivered = rx_stack
            .try_recv()
            .expect("transport packet must survive H2 collision");
        assert_eq!(delivered, payload_ip);
    }

    #[test]
    fn warp_reserved_bytes_applied_after_mac1_mac2_and_response_verified() {
        let (cli_priv_b64, cli_pub_b64) = awgm_crypto::generate_wg_keypair();
        let (srv_priv_b64, srv_pub_b64) = awgm_crypto::generate_wg_keypair();
        let cli_priv = decode_wg_key(&cli_priv_b64).unwrap();
        let cli_pub = decode_wg_key(&cli_pub_b64).unwrap();
        let srv_priv = decode_wg_key(&srv_priv_b64).unwrap();
        let srv_pub = decode_wg_key(&srv_pub_b64).unwrap();
        let reserved = [0xAA, 0xBB, 0xCC];
        let obf = AwgObfConfig::default();

        let mut peer = PeerState::new(
            &cli_priv,
            PeerConfig {
                public_key: srv_pub,
                preshared_key: [0u8; 32],
                endpoint_target: TargetAddr::Ip("127.0.0.1:2408".parse().unwrap()),
                allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
                persistent_keepalive: UintRangeField::single(0),
                reserved: Some(reserved),
            },
            &obf,
        )
        .unwrap();
        let cookie = [0x42u8; 16];
        peer.cookie = Some((cookie, Instant::now()));

        let mut clock = Tai64nClock::new();
        let init = peer
            .build_handshake_initiation(&cli_pub, &mut clock, &obf)
            .unwrap();
        assert_eq!(init.len(), MSG_INITIATION_SIZE);
        // Wire bytes [0..4] carry [1, r0, r1, r2]
        assert_eq!(&init[0..4], &[1, 0xAA, 0xBB, 0xCC]);

        // MAC1 & MAC2 must verify after zeroing bytes [1..4] (Cloudflare WARP wire behavior)
        let mut zeroed = init.clone();
        zeroed[1..4].fill(0);
        let srv_mac1_key = blake2s256_pair(WG_LABEL_MAC1, &srv_pub);
        let expected_mac1 = blake2s128_mac(&srv_mac1_key, &zeroed[..116]);
        assert_eq!(&init[116..132], &expected_mac1);
        let expected_mac2 = blake2s128_mac(&cookie, &zeroed[..132]);
        assert_eq!(&init[132..148], &expected_mac2);
        // Must NOT equal MAC over non-zero reserved bytes
        let wrong_mac1 = blake2s128_mac(&srv_mac1_key, &init[..116]);
        assert_ne!(&init[116..132], &wrong_mac1);

        // Now synthesize a valid server response carrying non-zero WARP reserved bytes [2, 0xAA, 0xBB, 0xCC]
        // whose MAC1 was computed over standard [2, 0, 0, 0]
        let cli_idx = u32::from_le_bytes(init[4..8].try_into().unwrap());
        let mut cli_ephem = [0u8; 32];
        cli_ephem.copy_from_slice(&init[8..40]);

        let (ck_init, mut h) = initial_noise_state();
        let mut ck = Zeroizing::new(ck_init);
        h = blake2s256_pair(&h, &srv_pub);
        h = blake2s256_pair(&h, &cli_ephem);
        ck = kdf1(&ck, &cli_ephem);
        let ss_es = x25519_shared(&srv_priv, &cli_ephem).unwrap();
        let (ck_next, k1) = kdf2(&ck, &ss_es[..]);
        ck = ck_next;
        let mut static_plain = [0u8; 32];
        static_plain.copy_from_slice(&init[40..72]);
        let tag1 = &init[72..88];
        ChaCha20Poly1305::new((&*k1).into())
            .decrypt_in_place_detached((&[0u8; 12]).into(), &h, &mut static_plain, tag1.into())
            .unwrap();
        assert_eq!(static_plain, cli_pub);
        h = blake2s256_pair(&h, &init[40..88]);
        let ss_ss = x25519_shared(&srv_priv, &cli_pub).unwrap();
        let (ck_next, _k2) = kdf2(&ck, &ss_ss[..]);
        ck = ck_next;
        h = blake2s256_pair(&h, &init[88..116]);

        let (srv_e_priv_b64, srv_e_pub_b64) = awgm_crypto::generate_wg_keypair();
        let srv_e_priv = decode_wg_key(&srv_e_priv_b64).unwrap();
        let srv_e_pub = decode_wg_key(&srv_e_pub_b64).unwrap();
        h = blake2s256_pair(&h, &srv_e_pub);
        ck = kdf1(&ck, &srv_e_pub);
        ck = kdf1(&ck, &x25519_shared(&srv_e_priv, &cli_ephem).unwrap()[..]);
        ck = kdf1(&ck, &x25519_shared(&srv_e_priv, &cli_pub).unwrap()[..]);
        let (_ck_final, tau, key) = kdf3(&ck, &[0u8; 32]);
        h = blake2s256_pair(&h, &tau[..]);
        let empty_tag = ChaCha20Poly1305::new((&*key).into())
            .encrypt_in_place_detached((&[0u8; 12]).into(), &h, &mut [])
            .unwrap();

        let mut resp = [0u8; MSG_RESPONSE_SIZE];
        resp[0..4].copy_from_slice(&MSG_RESPONSE_TYPE.to_le_bytes());
        resp[4..8].copy_from_slice(&77u32.to_le_bytes());
        resp[8..12].copy_from_slice(&cli_idx.to_le_bytes());
        resp[12..44].copy_from_slice(&srv_e_pub);
        resp[44..60].copy_from_slice(empty_tag.as_slice());
        let cli_mac1_key = blake2s256_pair(WG_LABEL_MAC1, &cli_pub);
        let resp_mac1 = blake2s128_mac(&cli_mac1_key, &resp[..60]);
        resp[60..76].copy_from_slice(&resp_mac1);
        // Overlay WARP reserved bytes AFTER MAC1
        resp[1..4].copy_from_slice(&reserved);

        assert!(
            peer.consume_handshake_response(&cli_priv, &cli_mac1_key, &resp, &obf),
            "WARP response with non-zero reserved bytes after MAC1 must be accepted"
        );
        assert!(peer.current.is_some());
    }

    #[tokio::test]
    async fn multi_peer_cryptokey_routing_rejects_spoofed_more_specific_source_ip() {
        let (cli_priv_b64, cli_pub_b64) = awgm_crypto::generate_wg_keypair();
        let (_, peer_a_pub_b64) = awgm_crypto::generate_wg_keypair();
        let (_, peer_b_pub_b64) = awgm_crypto::generate_wg_keypair();
        let cli_priv = decode_wg_key(&cli_priv_b64).unwrap();
        let cli_pub = decode_wg_key(&cli_pub_b64).unwrap();
        let peer_a_pub = decode_wg_key(&peer_a_pub_b64).unwrap();
        let peer_b_pub = decode_wg_key(&peer_b_pub_b64).unwrap();
        let obf = AwgObfConfig::default();

        // Peer A has 0.0.0.0/0, Peer B owns the more-specific 10.50.0.0/24 subnet.
        let mut peer_a = PeerState::new(
            &cli_priv,
            PeerConfig {
                endpoint_target: TargetAddr::Ip("127.0.0.1:51821".parse().unwrap()),
                public_key: peer_a_pub,
                preshared_key: [0u8; 32],
                allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
                persistent_keepalive: UintRangeField::single(0),
                reserved: None,
            },
            &obf,
        )
        .unwrap();
        let mut peer_b = PeerState::new(
            &cli_priv,
            PeerConfig {
                endpoint_target: TargetAddr::Ip("127.0.0.1:51822".parse().unwrap()),
                public_key: peer_b_pub,
                preshared_key: [0u8; 32],
                allowed_ips: vec!["10.50.0.0/24".parse().unwrap()],
                persistent_keepalive: UintRangeField::single(0),
                reserved: None,
            },
            &obf,
        )
        .unwrap();

        let key_a = [0x11u8; 32];
        let key_b = [0x22u8; 32];
        let idx_a = 0x1001u32;
        let idx_b = 0x2002u32;
        peer_a.current = Some(Arc::new(SessionKeypair {
            local_index: idx_a,
            remote_index: 1,
            send_cipher: AeadCipher::new_chacha20_poly1305(&key_a),
            recv_cipher: AeadCipher::new_chacha20_poly1305(&key_a),
            send_nonce: PortableAtomicU64::new(0),
            replay: StdMutex::new(ReplayFilter::new()),
            created: Instant::now(),
            rekey_after: Duration::from_secs(120),
            reject_after: Duration::from_secs(180),
            rekey_triggered: AtomicBool::new(false),
            rekey_notified: AtomicBool::new(false),
            rekey_needed: AtomicBool::new(false),
        }));
        peer_b.current = Some(Arc::new(SessionKeypair {
            local_index: idx_b,
            remote_index: 2,
            send_cipher: AeadCipher::new_chacha20_poly1305(&key_b),
            recv_cipher: AeadCipher::new_chacha20_poly1305(&key_b),
            send_nonce: PortableAtomicU64::new(0),
            replay: StdMutex::new(ReplayFilter::new()),
            created: Instant::now(),
            rekey_after: Duration::from_secs(120),
            reject_after: Duration::from_secs(180),
            rekey_triggered: AtomicBool::new(false),
            rekey_notified: AtomicBool::new(false),
            rekey_needed: AtomicBool::new(false),
        }));

        let seal_transport = |local_idx: u32, key: &[u8; 32], nonce_val: u64, ip: &[u8]| {
            let mut wire = vec![0u8; MSG_TRANSPORT_HEADER_SIZE + ip.len() + AEAD_TAG_SIZE];
            wire[0..4].copy_from_slice(&MSG_TRANSPORT_TYPE.to_le_bytes());
            wire[4..8].copy_from_slice(&local_idx.to_le_bytes());
            wire[8..16].copy_from_slice(&nonce_val.to_le_bytes());
            wire[16..16 + ip.len()].copy_from_slice(ip);
            let mut nonce = [0u8; 12];
            nonce[4..12].copy_from_slice(&nonce_val.to_le_bytes());
            let tag = ChaCha20Poly1305::new(key.into())
                .encrypt_in_place_detached((&nonce).into(), &[], &mut wire[16..16 + ip.len()])
                .unwrap();
            wire[16 + ip.len()..].copy_from_slice(tag.as_slice());
            wire
        };

        let udp = UdpPair::bind(&DialOptions::default()).unwrap();
        let (tx_stack, mut rx_stack) = mpsc::channel(4);
        let disp = L3Dispatcher::standalone(tx_stack);
        let mut peers = vec![peer_a, peer_b];
        let mut clock = Tai64nClock::new();
        let cps_ctr = AtomicU32::new(0);
        let mut dns_tasks = tokio::task::JoinSet::new();
        let mut hs_tasks = tokio::task::JoinSet::new();
        let local_mac1 = blake2s256_pair(WG_LABEL_MAC1, &cli_pub);

        // 1. Peer A (0.0.0.0/0) spoofs source IP 10.50.0.1 owned by Peer B -> MUST BE DROPPED
        let spoofed_ip = crate::ip_stack::build_ipv4_udp_packet(
            Ipv4Addr::new(10, 50, 0, 1),
            53,
            Ipv4Addr::new(10, 0, 0, 2),
            12345,
            b"spoof",
            1,
        )
        .unwrap();
        let mut wire_spoof = seal_transport(idx_a, &key_a, 1, &spoofed_ip);
        process_incoming_udp_packet(
            "test",
            &udp,
            &mut wire_spoof,
            "127.0.0.1:51821".parse().unwrap(),
            &cli_priv,
            &cli_pub,
            &local_mac1,
            1408,
            &obf,
            false,
            &DialOptions::default(),
            &mut peers,
            &mut clock,
            &cps_ctr,
            &disp,
            &mut dns_tasks,
            &mut hs_tasks,
        )
        .await;
        assert!(
            rx_stack.try_recv().is_err(),
            "Peer A (0.0.0.0/0) must not inject packets with source IP owned by Peer B (10.50.0.0/24)"
        );

        // 2. Peer B legitimately sends source IP 10.50.0.1 -> MUST BE DELIVERED
        let mut wire_legit_b = seal_transport(idx_b, &key_b, 1, &spoofed_ip);
        process_incoming_udp_packet(
            "test",
            &udp,
            &mut wire_legit_b,
            "127.0.0.1:51822".parse().unwrap(),
            &cli_priv,
            &cli_pub,
            &local_mac1,
            1408,
            &obf,
            false,
            &DialOptions::default(),
            &mut peers,
            &mut clock,
            &cps_ctr,
            &disp,
            &mut dns_tasks,
            &mut hs_tasks,
        )
        .await;
        assert_eq!(rx_stack.try_recv().unwrap(), spoofed_ip);

        // 3. Peer A legitimately sends source IP 1.1.1.1 -> MUST BE DELIVERED
        let legit_a_ip = crate::ip_stack::build_ipv4_udp_packet(
            Ipv4Addr::new(1, 1, 1, 1),
            53,
            Ipv4Addr::new(10, 0, 0, 2),
            12345,
            b"ok-a",
            2,
        )
        .unwrap();
        let mut wire_legit_a = seal_transport(idx_a, &key_a, 2, &legit_a_ip);
        process_incoming_udp_packet(
            "test",
            &udp,
            &mut wire_legit_a,
            "127.0.0.1:51821".parse().unwrap(),
            &cli_priv,
            &cli_pub,
            &local_mac1,
            1408,
            &obf,
            false,
            &DialOptions::default(),
            &mut peers,
            &mut clock,
            &cps_ctr,
            &disp,
            &mut dns_tasks,
            &mut hs_tasks,
        )
        .await;
        assert_eq!(rx_stack.try_recv().unwrap(), legit_a_ip);
    }

    #[test]
    fn wireguard_swap_endpoint_updates_peer_and_rejects_degenerate_key() {
        let (priv_k, _) = awgm_crypto::generate_wg_keypair();
        let (_, peer1_pub) = awgm_crypto::generate_wg_keypair();
        let (_, peer2_pub) = awgm_crypto::generate_wg_keypair();
        let cfg_json = serde_json::json!({
            "endpoints": [{
                "type": "awg",
                "tag": "warp-awg",
                "address": ["172.16.0.2/32"],
                "private_key": priv_k,
                "peers": [{
                    "address": "162.159.192.1",
                    "port": 2408,
                    "public_key": peer1_pub,
                    "allowed_ips": ["0.0.0.0/0"]
                }]
            }]
        })
        .to_string();
        let cfg = awgm_proto::Config::from_json_str(&cfg_json).unwrap();
        let ob =
            WireGuardOutbound::from_endpoint(&cfg.endpoints[0], DialOptions::default()).unwrap();

        // Reject port 0, control chars in host, and all-zero (low-order) public key without mutating state
        assert!(
            ob.swap_endpoint(&EndpointSwapSpec {
                endpoint: "162.159.193.2".into(),
                ..Default::default()
            })
            .is_err()
        );
        assert!(
            ob.swap_endpoint(&EndpointSwapSpec {
                endpoint: "evil\nfake:443".into(),
                ..Default::default()
            })
            .is_err()
        );
        assert!(
            ob.swap_endpoint(&EndpointSwapSpec {
                endpoint: "bad host:51820".into(),
                ..Default::default()
            })
            .is_err()
        );
        for bad_bracket in ["]:443", "]]:51820", "foo[bar]:443", "example.com]:443"] {
            assert!(
                ob.swap_endpoint(&EndpointSwapSpec {
                    endpoint: bad_bracket.into(),
                    ..Default::default()
                })
                .is_err(),
                "expected malformed bracketed endpoint '{bad_bracket}' to be rejected"
            );
        }
        let zero_key =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [0u8; 32]);
        assert!(
            ob.swap_endpoint(&EndpointSwapSpec {
                endpoint: "162.159.193.2:500".into(),
                peer_public_key: Some(zero_key),
                ..Default::default()
            })
            .is_err()
        );
        assert_eq!(ob.swap_epoch.load(Ordering::Acquire), 0);

        // Valid swap updates endpoint, peer public key, reserved bytes, and bumps swap_epoch
        let res = ob
            .swap_endpoint(&EndpointSwapSpec {
                endpoint: "188.114.96.5:4500".into(),
                peer_public_key: Some(peer2_pub.clone()),
                reserved: Some([7, 8, 9]),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(res.tag, "warp-awg");
        assert_eq!(res.kind, "AmneziaWG");
        assert_eq!(res.endpoint, "188.114.96.5:4500");
        assert_eq!(ob.swap_epoch.load(Ordering::Acquire), 1);

        let peers = ob.peers.read().unwrap();
        assert_eq!(peers[0].endpoint_target.to_string(), "188.114.96.5:4500");
        assert_eq!(peers[0].public_key, decode_wg_key(&peer2_pub).unwrap());
        assert_eq!(peers[0].reserved, Some([7, 8, 9]));
    }

    #[tokio::test]
    async fn wireguard_live_swap_endpoint_switches_peer_without_dropping_stack() {
        use base64::Engine;

        let (cli_priv_b64, cli_pub_b64) = awgm_crypto::generate_wg_keypair();
        let (srv_a_priv_b64, srv_a_pub_b64) = awgm_crypto::generate_wg_keypair();
        let (srv_b_priv_b64, srv_b_pub_b64) = awgm_crypto::generate_wg_keypair();
        let psk_a = [0x11u8; 32];
        let psk_b = [0x22u8; 32];
        let psk_a_b64 = base64::engine::general_purpose::STANDARD.encode(psk_a);
        let psk_b_b64 = base64::engine::general_purpose::STANDARD.encode(psk_b);

        let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_a = sock_a.local_addr().unwrap();
        let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_b = sock_b.local_addr().unwrap();

        let cfg_json = format!(
            r#"{{
            "endpoints": [{{
                "type": "wireguard",
                "tag": "wg-live-swap",
                "address": ["10.98.0.2/32"],
                "private_key": "{cli_priv_b64}",
                "mtu": 1408,
                "peers": [{{
                    "address": "127.0.0.1",
                    "port": {},
                    "public_key": "{srv_a_pub_b64}",
                    "preshared_key": "{psk_a_b64}",
                    "allowed_ips": ["0.0.0.0/0"]
                }}]
            }}]
        }}"#,
            addr_a.port()
        );
        let cfg = awgm_proto::Config::from_json_str(&cfg_json).unwrap();
        let ob =
            WireGuardOutbound::from_endpoint(&cfg.endpoints[0], DialOptions::default()).unwrap();

        let spawn_mock_peer = |sock: UdpSocket,
                               srv_priv: [u8; 32],
                               srv_pub: [u8; 32],
                               cli_pub: [u8; 32],
                               psk: [u8; 32],
                               expected_ping: &'static [u8],
                               reply_pong: &'static [u8]| {
            tokio::spawn(async move {
                let mock = MockAwg31Server {
                    server_priv: srv_priv,
                    server_pub: srv_pub,
                    client_pub: cli_pub,
                    psk,
                    obf: AwgObfConfig::default(),
                };
                let mut buf = vec![0u8; 4096];
                let mut session: Option<(ChaCha20Poly1305, ChaCha20Poly1305, u32, u64)> = None;
                loop {
                    let (n, peer_addr) = sock.recv_from(&mut buf).await.unwrap();
                    if let Some((resp_wire, send_c, recv_c, cli_idx)) =
                        mock.handle_initiation(&mut buf[..n])
                    {
                        sock.send_to(&resp_wire, peer_addr).await.unwrap();
                        session = Some((send_c, recv_c, cli_idx, 0));
                        continue;
                    }
                    let Some((send_c, recv_c, cli_idx, tx_ctr)) = session.as_mut() else {
                        continue;
                    };
                    if n < 32 {
                        continue;
                    }
                    let ctr = u64::from_le_bytes(buf[8..16].try_into().unwrap());
                    let mut nonce = [0u8; 12];
                    nonce[4..12].copy_from_slice(&ctr.to_le_bytes());
                    let mut plain = buf[16..n - 16].to_vec();
                    let tag = chacha20poly1305::Tag::from_slice(&buf[n - 16..n]);
                    if recv_c
                        .decrypt_in_place_detached((&nonce).into(), &[], &mut plain, tag)
                        .is_err()
                    {
                        continue;
                    }
                    if plain.len() < 28 || (plain[0] >> 4) != 4 || plain[9] != 17 {
                        continue;
                    }
                    let src_ip = Ipv4Addr::new(plain[12], plain[13], plain[14], plain[15]);
                    let dst_ip = Ipv4Addr::new(plain[16], plain[17], plain[18], plain[19]);
                    let src_port = u16::from_be_bytes([plain[20], plain[21]]);
                    let dst_port = u16::from_be_bytes([plain[22], plain[23]]);
                    let udp_len = u16::from_be_bytes([plain[24], plain[25]]) as usize;
                    if &plain[28..20 + udp_len] != expected_ping {
                        continue;
                    }
                    let reply_ip =
                        build_ipv4_udp_packet(dst_ip, dst_port, src_ip, src_port, reply_pong, 1)
                            .unwrap();
                    let mut wire = vec![0u8; 16 + reply_ip.len() + 16];
                    wire[0..4].copy_from_slice(&MSG_TRANSPORT_TYPE.to_le_bytes());
                    wire[4..8].copy_from_slice(&cli_idx.to_le_bytes());
                    wire[8..16].copy_from_slice(&tx_ctr.to_le_bytes());
                    wire[16..16 + reply_ip.len()].copy_from_slice(&reply_ip);
                    let mut tx_nonce = [0u8; 12];
                    tx_nonce[4..12].copy_from_slice(&tx_ctr.to_le_bytes());
                    *tx_ctr += 1;
                    let end = 16 + reply_ip.len();
                    let t = send_c
                        .encrypt_in_place_detached((&tx_nonce).into(), &[], &mut wire[16..end])
                        .unwrap();
                    wire[end..end + 16].copy_from_slice(t.as_slice());
                    sock.send_to(&wire, peer_addr).await.unwrap();
                    break;
                }
            })
        };

        let task_a = spawn_mock_peer(
            sock_a,
            decode_wg_key(&srv_a_priv_b64).unwrap(),
            decode_wg_key(&srv_a_pub_b64).unwrap(),
            decode_wg_key(&cli_pub_b64).unwrap(),
            psk_a,
            b"PING-A",
            b"PONG-A",
        );
        let task_b = spawn_mock_peer(
            sock_b,
            decode_wg_key(&srv_b_priv_b64).unwrap(),
            decode_wg_key(&srv_b_pub_b64).unwrap(),
            decode_wg_key(&cli_pub_b64).unwrap(),
            psk_b,
            b"PING-B",
            b"PONG-B",
        );

        let target = TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 5353));
        let udp = ob.dial_udp(&target).await.unwrap();
        udp.send_to(b"PING-A", &target).await.unwrap();
        let mut resp = [0u8; 64];
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut resp))
            .await
            .expect("peer A echo timed out")
            .unwrap();
        assert_eq!(&resp[..n], b"PONG-A");
        task_a.await.unwrap();

        // Live hot-swap to Peer B (new endpoint, new peer key, new PSK) without re-dialing `udp`!
        let swap_res = ob
            .swap_endpoint(&EndpointSwapSpec {
                endpoint: addr_b.to_string(),
                peer_public_key: Some(srv_b_pub_b64),
                preshared_key: Some(psk_b_b64.into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(swap_res.endpoint, addr_b.to_string());

        // Give run_wg_control a brief moment to complete proactive handshake with Peer B,
        // then send over the SAME existing VirtualIpStack UDP socket.
        tokio::time::sleep(Duration::from_millis(80)).await;
        udp.send_to(b"PING-B", &target).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut resp))
            .await
            .expect("peer B echo after live swap timed out")
            .unwrap();
        assert_eq!(&resp[..n], b"PONG-B");
        task_b.await.unwrap();
    }

    #[test]
    fn fast_csprng_produces_unique_nonces_and_respects_ranges() {
        let mut rng = FastCsprng::new();
        let mut seen = std::collections::HashSet::new();
        for _ in 0..512 {
            let mut nonce = [0u8; 12];
            rng.fill_bytes(&mut nonce);
            assert!(seen.insert(nonce), "duplicate 12-byte HPK nonce generated");
        }
        // Force an immediate refill at the rekey boundary and verify rekey executes.
        rng.pos = CSPRNG_BUF_LEN;
        rng.refills = CSPRNG_REKEY_REFILLS;
        let mut after_rekey = [0u8; 64];
        rng.fill_bytes(&mut after_rekey);
        assert_eq!(rng.refills, 1);
        assert!(after_rekey.iter().any(|&b| b != 0));

        let r = UintRangeField::range(100, 110);
        for _ in 0..100 {
            let v = rng.pick_range(r);
            assert!((100..=110).contains(&v));
        }
        assert_eq!(rng.rand_below(0), 0);
        assert_eq!(rng.rand_below(1), 0);
        for _ in 0..50 {
            assert!(rng.rand_below(17) < 17);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_sockaddr_storage_roundtrip_v4_and_v6() {
        let v4: SocketAddr = "203.0.113.10:51831".parse().unwrap();
        let (st4, len4) = socket_addr_to_storage(v4);
        assert_eq!(storage_to_socket_addr(&st4, len4), Some(v4));

        let v6 = SocketAddr::V6(std::net::SocketAddrV6::new(
            "2001:db8::cafe".parse().unwrap(),
            51830,
            0x0001_2345,
            7,
        ));
        let (st6, len6) = socket_addr_to_storage(v6);
        let raw_sa6 = unsafe {
            std::ptr::read_unaligned(
                (&st6 as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>(),
            )
        };
        assert_eq!(raw_sa6.sin6_flowinfo, 0x0001_2345u32.to_be());
        assert_eq!(storage_to_socket_addr(&st6, len6), Some(v6));
    }

    #[tokio::test]
    async fn rekey_notified_resets_when_ctrl_channel_full() {
        let key = [0x42u8; 32];
        let kp = Arc::new(SessionKeypair {
            local_index: 7,
            remote_index: 9,
            send_cipher: AeadCipher::new_chacha20_poly1305(&key),
            recv_cipher: AeadCipher::new_chacha20_poly1305(&key),
            send_nonce: PortableAtomicU64::new(0),
            replay: StdMutex::new(ReplayFilter::new()),
            created: Instant::now() - Duration::from_secs(125),
            rekey_after: Duration::from_secs(120),
            reject_after: Duration::from_secs(180),
            rekey_triggered: AtomicBool::new(false),
            rekey_notified: AtomicBool::new(false),
            rekey_needed: AtomicBool::new(false),
        });
        let peer_addr: SocketAddr = "127.0.0.1:51820".parse().unwrap();
        let udp = UdpPair {
            v4: Some(Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap())),
            v6: None,
        };
        let snap = DataPlaneSnapshot {
            transport: WgTransport::Direct(udp),
            has_reserved: false,
            any_pending_hs: false,
            peers: vec![PeerFastEntry {
                allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
                reserved: None,
                active_addr: Some(peer_addr),
                roam_notified: AtomicBool::new(false),
                current: Some(Arc::clone(&kp)),
                previous: None,
                activity: Arc::new(PeerActivity::new()),
            }],
        };
        let obf = AwgObfConfig::default();
        let (stack_tx, _stack_rx) = mpsc::channel(4);
        let (tun_tx, _tun_rx) = mpsc::channel(4);
        let l3_hub = L3Hub::new(
            VirtualIpConfig {
                local_v4: Some((Ipv4Addr::new(10, 99, 0, 2), 32)),
                local_v6: None,
                mtu: 1420,
            },
            tun_tx,
        );
        let disp = L3Dispatcher::new(stack_tx, l3_hub);
        let (ctrl_tx, mut ctrl_rx) = mpsc::channel(1);
        // Saturate ctrl_tx so try_send returns TrySendError::Full.
        ctrl_tx.try_send(CtrlEvent::NeedRekey(99)).unwrap();

        let make_keepalive = |ctr: u64| {
            let mut pkt = vec![0u8; MSG_TRANSPORT_MIN_SIZE];
            pkt[0..4].copy_from_slice(&MSG_TRANSPORT_TYPE.to_le_bytes());
            pkt[4..8].copy_from_slice(&7u32.to_le_bytes());
            pkt[8..16].copy_from_slice(&ctr.to_le_bytes());
            let mut nonce = [0u8; 12];
            nonce[4..12].copy_from_slice(&ctr.to_le_bytes());
            let tag = AeadCipher::new_chacha20_poly1305(&key)
                .seal_in_place_detached(&nonce, &[], &mut [])
                .unwrap();
            pkt[16..32].copy_from_slice(&tag);
            pkt
        };

        // Idle aged keypair without data activity must NOT trigger tick-driven rekey.
        assert!(!kp.rekey_needed.load(Ordering::Relaxed));

        let mut pkt0 = make_keepalive(0);
        handle_rx_datagram(&mut pkt0, peer_addr, &snap, &obf, &disp, &ctrl_tx);
        // Must NOT stay permanently latched after ctrl_tx overflow, while rekey_needed
        // stays armed so the 500ms control tick still fires rekey even if traffic pauses.
        assert!(!kp.rekey_notified.load(Ordering::Relaxed));
        assert!(kp.rekey_needed.load(Ordering::Relaxed));

        // Drain saturation item, then feed next packet -> NeedRekey(0) must now be delivered.
        assert!(matches!(ctrl_rx.try_recv(), Ok(CtrlEvent::NeedRekey(99))));
        let mut pkt1 = make_keepalive(1);
        handle_rx_datagram(&mut pkt1, peer_addr, &snap, &obf, &disp, &ctrl_tx);
        assert!(kp.rekey_notified.load(Ordering::Relaxed));
        assert!(matches!(ctrl_rx.try_recv(), Ok(CtrlEvent::NeedRekey(0))));
    }

    #[tokio::test]
    async fn awg31_batched_l3_burst_and_network_rebind() {
        use base64::Engine;

        let (cli_priv_b64, cli_pub_b64) = awgm_crypto::generate_wg_keypair();
        let (srv_priv_b64, srv_pub_b64) = awgm_crypto::generate_wg_keypair();
        let hpk_raw = [0x5Au8; 32];
        let hpk_b64 = base64::engine::general_purpose::STANDARD.encode(hpk_raw);

        let srv_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_sock.local_addr().unwrap();

        let cfg_json = format!(
            r#"{{
            "endpoints": [{{
                "type": "awg",
                "tag": "awg31-burst",
                "address": ["10.99.0.2/32"],
                "private_key": "{cli_priv_b64}",
                "mtu": 1408,
                "s1": 14,
                "s2": 16,
                "s3": 14,
                "s4": 24,
                "h1": "1000-2000",
                "h2": "3000-4000",
                "h3": "5000-6000",
                "h4": "7000-8000",
                "header_protection_key": "{hpk_b64}",
                "content_padding_addition": "8-32",
                "random_trailers": true,
                "peers": [{{
                    "address": "127.0.0.1",
                    "port": {},
                    "public_key": "{srv_pub_b64}",
                    "allowed_ips": ["0.0.0.0/0"]
                }}]
            }}]
        }}"#,
            srv_addr.port()
        );
        let cfg = awgm_proto::Config::from_json_str(&cfg_json).unwrap();
        let ep = &cfg.endpoints[0];
        let mock_obf = AwgObfConfig::from_endpoint(ep).unwrap();

        let cli_pub = decode_wg_key(&cli_pub_b64).unwrap();
        let srv_priv = decode_wg_key(&srv_priv_b64).unwrap();
        let srv_pub = decode_wg_key(&srv_pub_b64).unwrap();

        let srv_task = tokio::spawn(async move {
            let mock = MockAwg31Server {
                server_priv: srv_priv,
                server_pub: srv_pub,
                client_pub: cli_pub,
                psk: [0u8; 32],
                obf: mock_obf,
            };
            let mut buf = vec![0u8; 4096];
            let mut session: Option<(ChaCha20Poly1305, ChaCha20Poly1305, u32, u64)> = None;
            let mut echoed = 0usize;
            let target_echoes = 64 + 16;
            while echoed < target_echoes {
                let (n, peer_addr) = srv_sock.recv_from(&mut buf).await.unwrap();
                if let Some((resp_wire, send_c, recv_c, cli_idx)) =
                    mock.handle_initiation(&mut buf[..n])
                {
                    srv_sock.send_to(&resp_wire, peer_addr).await.unwrap();
                    session = Some((send_c, recv_c, cli_idx, 0));
                    continue;
                }
                let Some((send_c, recv_c, cli_idx, tx_ctr)) = session.as_mut() else {
                    continue;
                };
                if n < mock.obf.s4 + MSG_TRANSPORT_MIN_SIZE {
                    continue;
                }
                let mut hdr_mask = [0u8; MSG_TRANSPORT_HEADER_SIZE];
                if let Some(mut c) = mock.obf.init_header_cipher(&buf[..n]) {
                    c.apply_keystream(&mut hdr_mask);
                }
                let h = mock.obf.s4;
                for i in 0..MSG_TRANSPORT_HEADER_SIZE {
                    buf[h + i] ^= hdr_mask[i];
                }
                let wire_type = u32::from_le_bytes(buf[h..h + 4].try_into().unwrap());
                if !mock.obf.h4.contains(wire_type) {
                    continue;
                }
                let ctr = u64::from_le_bytes(buf[h + 8..h + 16].try_into().unwrap());
                let mut nonce = [0u8; 12];
                nonce[4..12].copy_from_slice(&ctr.to_le_bytes());
                let mut plain = buf[h + 16..n - 16].to_vec();
                let tag = chacha20poly1305::Tag::from_slice(&buf[n - 16..n]);
                if recv_c
                    .decrypt_in_place_detached((&nonce).into(), &[], &mut plain, tag)
                    .is_err()
                {
                    continue;
                }
                if plain.len() < 28 || (plain[0] >> 4) != 4 || plain[9] != 17 {
                    continue;
                }
                let src_ip = Ipv4Addr::new(plain[12], plain[13], plain[14], plain[15]);
                let dst_ip = Ipv4Addr::new(plain[16], plain[17], plain[18], plain[19]);
                let src_port = u16::from_be_bytes([plain[20], plain[21]]);
                let dst_port = u16::from_be_bytes([plain[22], plain[23]]);
                let udp_len = u16::from_be_bytes([plain[24], plain[25]]) as usize;
                let payload = &plain[28..20 + udp_len];

                let reply_ip =
                    build_ipv4_udp_packet(dst_ip, dst_port, src_ip, src_port, payload, 1).unwrap();
                let mut wire = vec![0u8; mock.obf.s4 + 16 + reply_ip.len() + 16];
                random_bytes(&mut wire[..mock.obf.s4]).unwrap();
                wire[h..h + 4].copy_from_slice(&pick_range(mock.obf.h4).to_le_bytes());
                wire[h + 4..h + 8].copy_from_slice(&cli_idx.to_le_bytes());
                wire[h + 8..h + 16].copy_from_slice(&tx_ctr.to_le_bytes());
                wire[h + 16..h + 16 + reply_ip.len()].copy_from_slice(&reply_ip);
                let mut tx_nonce = [0u8; 12];
                tx_nonce[4..12].copy_from_slice(&tx_ctr.to_le_bytes());
                *tx_ctr += 1;
                let end = h + 16 + reply_ip.len();
                let t = send_c
                    .encrypt_in_place_detached((&tx_nonce).into(), &[], &mut wire[h + 16..end])
                    .unwrap();
                wire[end..end + 16].copy_from_slice(t.as_slice());
                if let Some(mut c) = mock.obf.init_header_cipher(&wire) {
                    c.apply_keystream(&mut wire[h..h + 16]);
                }
                srv_sock.send_to(&wire, peer_addr).await.unwrap();
                echoed += 1;
            }
        });

        let ob = WireGuardOutbound::from_endpoint(ep, DialOptions::default()).unwrap();
        let mut l3 = ob.open_l3().await.unwrap();
        let nat_port = l3.info.nat_port_min;
        let local_v4 = l3.info.local_v4.unwrap();

        // Warm up handshake with packet 0, then blast 63 more packets (> WG_BATCH_SIZE=32)
        let pkt0 = build_ipv4_udp_packet(
            local_v4,
            nat_port,
            Ipv4Addr::new(1, 1, 1, 1),
            5353,
            &0u32.to_be_bytes(),
            1,
        )
        .unwrap();
        l3.tx.send(pkt0).await.unwrap();
        let r0_batch = tokio::time::timeout(Duration::from_secs(5), l3.rx.recv())
            .await
            .expect("initial AWG 3.1 L3 echo timed out")
            .unwrap();
        assert_eq!(r0_batch.len(), 1);
        assert_eq!(&r0_batch[0].as_slice()[28..32], &0u32.to_be_bytes());

        for seq in 1u32..64 {
            let p = build_ipv4_udp_packet(
                local_v4,
                nat_port,
                Ipv4Addr::new(1, 1, 1, 1),
                5353,
                &seq.to_be_bytes(),
                1,
            )
            .unwrap();
            l3.tx.send(p).await.unwrap();
        }
        let mut received = std::collections::HashSet::new();
        while received.len() < 63 {
            let batch = tokio::time::timeout(Duration::from_secs(5), l3.rx.recv())
                .await
                .expect("batched AWG 3.1 L3 echo timed out")
                .unwrap();
            for r in batch {
                let seq = u32::from_be_bytes(r.as_slice()[28..32].try_into().unwrap());
                received.insert(seq);
            }
        }
        assert_eq!(received.len(), 63);

        // Trigger WAN flap / UDP socket rebind and confirm RX worker switches immediately to new socket.
        ob.on_network_change();
        tokio::time::sleep(Duration::from_millis(80)).await;
        for seq in 100u32..116 {
            let p = build_ipv4_udp_packet(
                local_v4,
                nat_port,
                Ipv4Addr::new(1, 1, 1, 1),
                5353,
                &seq.to_be_bytes(),
                1,
            )
            .unwrap();
            l3.tx.send(p).await.unwrap();
        }
        let mut after_rebind = std::collections::HashSet::new();
        while after_rebind.len() < 16 {
            let batch = tokio::time::timeout(Duration::from_secs(5), l3.rx.recv())
                .await
                .expect("post-rebind AWG 3.1 L3 echo timed out")
                .unwrap();
            for r in batch {
                let seq = u32::from_be_bytes(r.as_slice()[28..32].try_into().unwrap());
                after_rebind.insert(seq);
            }
        }
        assert_eq!(after_rebind.len(), 16);
        srv_task.await.unwrap();
    }

    #[test]
    fn wg_crypto_pool_preserves_chunk_order_and_handles_replays() {
        let pool = WgCryptoPool::global();
        let mut data: Vec<u32> = (0u32..64).collect();
        let sync = SyncSliceMut::new(&mut data);
        pool.execute_in_place(64, 4, &|start, end| {
            for i in start..end {
                // SAFETY: `execute_in_place` grants disjoint `start..end` ranges.
                let slot = unsafe { sync.get_mut(i) };
                *slot = (*slot) * 3 + 1;
            }
        });
        let expected: Vec<u32> = (0u32..64).map(|x| x * 3 + 1).collect();
        assert_eq!(data, expected);
    }

    #[tokio::test]
    async fn wg_crypto_pool_parallel_awg31_tx_rx_and_replay_rejection() {
        let mut obf = AwgObfConfig {
            s4: 29, // intentionally unaligned mod 4 to verify head_pad alignment handling
            h4: UintRangeField::range(5000, 5099),
            header_protection_key: Some(Zeroizing::new([0x5a; 32])),
            ..AwgObfConfig::default()
        };
        obf.ensure_header_cipher();
        let obf = Arc::new(obf);
        let key = [0x33u8; 32];
        let kp = Arc::new(SessionKeypair {
            local_index: 0x1122_3344,
            remote_index: 0x1122_3344,
            send_cipher: AeadCipher::new_chacha20_poly1305(&key),
            recv_cipher: AeadCipher::new_chacha20_poly1305(&key),
            send_nonce: PortableAtomicU64::new(0),
            replay: StdMutex::new(ReplayFilter::new()),
            created: Instant::now(),
            rekey_after: Duration::from_secs(120),
            reject_after: Duration::from_secs(180),
            rekey_triggered: AtomicBool::new(false),
            rekey_notified: AtomicBool::new(false),
            rekey_needed: AtomicBool::new(false),
        });
        let peer_addr: SocketAddr = "127.0.0.1:51820".parse().unwrap();
        let src_ip = Ipv4Addr::new(10, 66, 0, 2);
        let dst_ip = Ipv4Addr::new(10, 66, 0, 1);

        let mut tx_slots: Vec<TxSlot> = (0..24).map(|_| TxSlot::empty()).collect();
        let mut wire_bufs: Vec<Vec<u8>> = (0..24).map(|_| Vec::with_capacity(256)).collect();
        for seq in 0u32..24 {
            let pkt =
                build_ipv4_udp_packet(src_ip, 40000, dst_ip, 50000, &seq.to_be_bytes(), 1).unwrap();
            let nonce_val = kp.next_send_nonce().unwrap();
            let slot = &mut tx_slots[seq as usize];
            slot.kp = Some(Arc::clone(&kp));
            slot.plaintext = pkt;
            slot.nonce_val = nonce_val;
            slot.msg_type = 5000 + (seq % 100);
            slot.pad_len = 16;
            slot.addr = peer_addr;
            slot.ok = false;
        }

        let pool = WgCryptoPool::global();
        {
            let slots_sync = SyncSliceMut::new(&mut tx_slots);
            let wires_sync = SyncSliceMut::new(&mut wire_bufs);
            pool.execute_in_place(24, 4, &|start, end| {
                // SAFETY: `execute_in_place` grants disjoint `start..end` ranges.
                unsafe {
                    encrypt_tx_range(start, end, &slots_sync, &wires_sync, &obf);
                }
            });
        }
        assert!(tx_slots.iter().all(|s| s.ok));

        // Build RX batch: 24 valid + 4 duplicate replays + 1 corrupted AEAD tag.
        let head_pad = (4 - (obf.s4 & 3)) & 3;
        assert_eq!(head_pad, 3);
        let rx_pkt_cap = 2048usize;
        let total_rx = 29usize;
        let mut rx_pkts: Vec<Vec<u8>> = (0..total_rx).map(|_| vec![0u8; rx_pkt_cap]).collect();
        let mut rx_lens = vec![0usize; total_rx];
        let rx_addrs = vec![Some(peer_addr); total_rx];
        for (slot, wire) in wire_bufs.iter().enumerate() {
            rx_pkts[slot][head_pad..head_pad + wire.len()].copy_from_slice(wire);
            rx_lens[slot] = wire.len();
        }
        for dup in 0..4 {
            let wire = &wire_bufs[dup * 5];
            let slot = 24 + dup;
            rx_pkts[slot][head_pad..head_pad + wire.len()].copy_from_slice(wire);
            rx_lens[slot] = wire.len();
        }
        let mut bad = wire_bufs[3].clone();
        let last = bad.len() - 1;
        bad[last] ^= 0xff;
        rx_pkts[28][head_pad..head_pad + bad.len()].copy_from_slice(&bad);
        rx_lens[28] = bad.len();
        let mut rx_results: Vec<RxSlotResult> =
            (0..total_rx).map(|_| RxSlotResult::empty()).collect();

        let udp = UdpPair::bind(&DialOptions::default()).unwrap();
        let snap = Arc::new(DataPlaneSnapshot {
            transport: WgTransport::Direct(udp),
            has_reserved: false,
            any_pending_hs: false,
            peers: vec![PeerFastEntry {
                allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
                reserved: None,
                active_addr: Some(peer_addr),
                roam_notified: AtomicBool::new(false),
                current: Some(Arc::clone(&kp)),
                previous: None,
                activity: Arc::new(PeerActivity::new()),
            }],
        });

        let batch_now = Instant::now();
        {
            let pkts_sync = SyncSliceMut::new(&mut rx_pkts);
            let res_sync = SyncSliceMut::new(&mut rx_results);
            pool.execute_in_place(total_rx, 4, &|start, end| {
                // SAFETY: `execute_in_place` grants disjoint `start..end` ranges.
                unsafe {
                    decrypt_rx_range(
                        start, end, &pkts_sync, &res_sync, &rx_lens, &rx_addrs, head_pad, &snap,
                        &obf, batch_now,
                    );
                }
            });
        }

        let (stack_tx, mut stack_rx) = mpsc::channel::<Vec<u8>>(64);
        let (tx_to_tunnel, _rx_from_hub) = mpsc::channel::<Vec<u8>>(64);
        let hub = L3Hub::new(
            VirtualIpConfig {
                local_v4: Some((dst_ip, 32)),
                local_v6: None,
                mtu: 1280,
            },
            tx_to_tunnel,
        );
        let disp = L3Dispatcher::new(stack_tx, hub);
        let (ctrl_tx, _ctrl_rx) = mpsc::channel(8);

        let mut dispatch_batch = Vec::with_capacity(total_rx);
        let mut taken_slots = Vec::with_capacity(total_rx);
        let mut refill_bufs = Vec::with_capacity(total_rx);
        finalize_rx_slots(
            &mut rx_pkts,
            &mut rx_results,
            &rx_addrs,
            total_rx,
            rx_pkt_cap,
            &snap,
            obf.s4,
            &disp,
            &ctrl_tx,
            &mut dispatch_batch,
            &mut taken_slots,
            &mut refill_bufs,
            batch_now,
        );

        let mut got_seqs = Vec::new();
        while let Ok(pkt) = stack_rx.try_recv() {
            got_seqs.push(u32::from_be_bytes(pkt[28..32].try_into().unwrap()));
        }
        let expected_seqs: Vec<u32> = (0u32..24).collect();
        assert_eq!(got_seqs, expected_seqs);
        assert!(rx_pkts.iter().all(|b| b.len() >= rx_pkt_cap));
    }

    #[test]
    fn cps_chain_parse_rejects_oversized_tags_and_waits() {
        assert!(CpsChain::parse("<r 200000000>").is_err());
        assert!(CpsChain::parse("<rc 5000>").is_err());
        assert!(CpsChain::parse("<rd 5000>").is_err());
        assert!(CpsChain::parse("<dz 5000>").is_err());
        assert!(CpsChain::parse("<wt 30001>").is_err());
        assert!(CpsChain::parse("<wt 20000><wt 20000>").is_err());
        let wt0_bomb = "<r 4096><wt 0>".repeat(80);
        assert!(CpsChain::parse(&wt0_bomb).is_err());
        assert!(CpsChain::parse("<r 64><wt 500><b 0xdeadbeef>").is_ok());
    }

    #[test]
    fn expired_keypair_suppresses_rekey_and_roam_caps_resolved_addrs() {
        let local_priv = [0x11u8; 32];
        let peer_pub = PublicKey::from(&StaticSecret::from([0x22u8; 32])).to_bytes();
        let orig_sa: SocketAddr = "198.51.100.10:51820".parse().unwrap();
        let peer_cfg = PeerConfig {
            endpoint_target: TargetAddr::Ip(orig_sa),
            public_key: peer_pub,
            preshared_key: [0u8; 32],
            allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
            persistent_keepalive: UintRangeField::single(0),
            reserved: None,
        };
        let mut ps = PeerState::new(&local_priv, peer_cfg, &AwgObfConfig::default()).unwrap();

        // 1. Expired keypair must NOT trigger should_rekey() (prevents infinite dead-peer loop)
        let expired_kp = Arc::new(SessionKeypair {
            local_index: 42,
            remote_index: 99,
            send_cipher: AeadCipher::new_chacha20_poly1305(&[0xAAu8; 32]),
            recv_cipher: AeadCipher::new_chacha20_poly1305(&[0xBBu8; 32]),
            send_nonce: PortableAtomicU64::new(REJECT_AFTER_MESSAGES),
            replay: StdMutex::new(ReplayFilter::new()),
            created: Instant::now(),
            rekey_after: Duration::from_secs(120),
            reject_after: Duration::from_secs(180),
            rekey_triggered: AtomicBool::new(false),
            rekey_notified: AtomicBool::new(false),
            rekey_needed: AtomicBool::new(true),
        });
        assert!(expired_kp.is_expired());
        assert!(!expired_kp.should_rekey());
        ps.current = Some(expired_kp);
        assert!(!ps.rekey_requested());
        assert!(ps.matches_session_index(42));
        assert!(!ps.matches_session_index(777));
        ps.current = None;
        assert!(!ps.matches_session_index(42));

        // 2. Repeated roaming caps `resolved_addrs` and retains the original static endpoint
        for port in 40_000u16..40_032u16 {
            let roamed: SocketAddr = format!("198.51.100.10:{port}").parse().unwrap();
            ps.set_active_addr(roamed);
        }
        assert!(ps.resolved_addrs.len() <= 8);
        assert!(
            ps.resolved_addrs.contains(&orig_sa),
            "configured static endpoint must remain reachable after roaming"
        );
    }

    type MockInboundItem = std::io::Result<(Vec<u8>, TargetAddr)>;
    type MockInboundTx = mpsc::UnboundedSender<MockInboundItem>;
    type MockInboundRx = mpsc::UnboundedReceiver<MockInboundItem>;
    type MockServerPacket = (usize, Vec<u8>, TargetAddr);
    type MockStreamSenderList = Arc<StdMutex<Vec<(MockInboundTx, Arc<AtomicBool>)>>>;

    struct MockDetourPacketStream {
        peer_tx: mpsc::UnboundedSender<(Vec<u8>, TargetAddr)>,
        inbound_rx: Mutex<MockInboundRx>,
        closed: Arc<AtomicBool>,
    }

    impl PacketStream for MockDetourPacketStream {
        fn send_to<'a>(
            &'a self,
            data: &'a [u8],
            target: &'a TargetAddr,
        ) -> BoxFuture<'a, std::io::Result<usize>> {
            let payload = data.to_vec();
            let dst = target.clone();
            Box::pin(async move {
                if self.closed.load(Ordering::Acquire) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "mock detour stream closed",
                    ));
                }
                self.peer_tx.send((payload, dst)).map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::BrokenPipe, "mock peer dropped")
                })?;
                Ok(data.len())
            })
        }

        fn recv_from<'a>(
            &'a self,
            buf: &'a mut [u8],
        ) -> BoxFuture<'a, std::io::Result<(usize, TargetAddr)>> {
            Box::pin(async move {
                let mut rx = self.inbound_rx.lock().await;
                match rx.recv().await {
                    Some(Ok((pkt, src))) => {
                        let n = pkt.len().min(buf.len());
                        buf[..n].copy_from_slice(&pkt[..n]);
                        Ok((n, src))
                    }
                    Some(Err(e)) => Err(e),
                    None => Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "mock detour EOF",
                    )),
                }
            })
        }
    }

    struct MockUdpDetourOutbound {
        tag: String,
        multiplexes: bool,
        dial_count: Arc<AtomicUsize>,
        dialed_targets: Arc<StdMutex<Vec<TargetAddr>>>,
        to_server: mpsc::UnboundedSender<MockServerPacket>,
        stream_senders: MockStreamSenderList,
    }

    impl MockUdpDetourOutbound {
        fn new(
            tag: &str,
            multiplexes: bool,
        ) -> (Arc<Self>, mpsc::UnboundedReceiver<MockServerPacket>) {
            let (tx, rx) = mpsc::unbounded_channel();
            let ob = Arc::new(Self {
                tag: tag.to_string(),
                multiplexes,
                dial_count: Arc::new(AtomicUsize::new(0)),
                dialed_targets: Arc::new(StdMutex::new(Vec::new())),
                to_server: tx,
                stream_senders: Arc::new(StdMutex::new(Vec::new())),
            });
            (ob, rx)
        }

        fn inject_from_server(&self, stream_idx: usize, pkt: Vec<u8>, src: SocketAddr) {
            let guard = self.stream_senders.lock().unwrap();
            if let Some((tx, _)) = guard.get(stream_idx) {
                let _ = tx.send(Ok((pkt, TargetAddr::Ip(src))));
            }
        }

        fn break_stream(&self, stream_idx: usize) {
            let guard = self.stream_senders.lock().unwrap();
            if let Some((tx, closed)) = guard.get(stream_idx) {
                closed.store(true, Ordering::Release);
                let _ = tx.send(Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "simulated detour drop",
                )));
            }
        }
    }

    impl Outbound for MockUdpDetourOutbound {
        fn tag(&self) -> &str {
            &self.tag
        }

        fn kind(&self) -> &'static str {
            "MockDetour"
        }

        fn supports_udp(&self) -> bool {
            true
        }

        fn udp_multiplexes_targets(&self) -> bool {
            self.multiplexes
        }

        fn dial_tcp<'a>(&'a self, _target: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
            Box::pin(async { bail!("mock detour TCP unused") })
        }

        fn dial_udp<'a>(
            &'a self,
            target: &'a TargetAddr,
        ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
            let target = target.clone();
            Box::pin(async move {
                let idx = self.dial_count.fetch_add(1, Ordering::AcqRel);
                self.dialed_targets.lock().unwrap().push(target);
                let (in_tx, in_rx) = mpsc::unbounded_channel();
                let closed = Arc::new(AtomicBool::new(false));
                self.stream_senders
                    .lock()
                    .unwrap()
                    .push((in_tx, Arc::clone(&closed)));
                let (out_tx, mut out_rx) = mpsc::unbounded_channel::<(Vec<u8>, TargetAddr)>();
                let srv_tx = self.to_server.clone();
                tokio::spawn(async move {
                    while let Some((pkt, dst)) = out_rx.recv().await {
                        if srv_tx.send((idx, pkt, dst)).is_err() {
                            break;
                        }
                    }
                });
                Ok(Box::new(MockDetourPacketStream {
                    peer_tx: out_tx,
                    inbound_rx: Mutex::new(in_rx),
                    closed,
                }) as Box<dyn PacketStream>)
            })
        }
    }

    fn build_test_wg_endpoint(
        tag: &str,
        cli_priv_b64: &str,
        srv_pub_b64: &str,
        peer_addr: SocketAddr,
        mtu: Option<u32>,
    ) -> EndpointConfig {
        EndpointConfig {
            endpoint_type: "wireguard".to_string(),
            tag: tag.to_string(),
            address: awgm_proto::config::StringOrVec(vec!["10.2.0.2/32".to_string()]),
            mtu,
            private_key: Some(cli_priv_b64.to_string()),
            peers: vec![awgm_proto::config::EndpointPeerConfig {
                address: Some(peer_addr.ip().to_string()),
                port: Some(peer_addr.port()),
                endpoint: None,
                public_key: srv_pub_b64.to_string(),
                preshared_key: None,
                allowed_ips: awgm_proto::config::StringOrVec(vec!["0.0.0.0/0".to_string()]),
                persistent_keepalive_interval: None,
                reserved: None,
            }],
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn wireguard_over_detour_defaults_mtu_to_1220_and_completes_handshake_and_reconnect() {
        let (cli_priv_b64, cli_pub_b64) = awgm_crypto::generate_wg_keypair();
        let (srv_priv_b64, srv_pub_b64) = awgm_crypto::generate_wg_keypair();
        let cli_pub = decode_wg_key(&cli_pub_b64).unwrap();
        let srv_priv = decode_wg_key(&srv_priv_b64).unwrap();
        let srv_pub = decode_wg_key(&srv_pub_b64).unwrap();
        let peer_addr: SocketAddr = "198.51.100.10:51820".parse().unwrap();

        let (detour_ob, mut srv_rx) = MockUdpDetourOutbound::new("warp-mock", true);
        let mut reg_map = std::collections::HashMap::new();
        reg_map.insert(
            "warp-mock".to_string(),
            Arc::clone(&detour_ob) as awgm_proto::OutboundRef,
        );
        let dial_opts = DialOptions {
            detour: Some(crate::direct::DetourTarget {
                tag: "warp-mock".to_string(),
                registry: Arc::new(StdRwLock::new(reg_map)),
            }),
            ..Default::default()
        };

        // 1. Default MTU with detour must be 1220 (and explicit MTU still overrides)
        let ep_default = build_test_wg_endpoint(
            "proton-detour",
            &cli_priv_b64,
            &srv_pub_b64,
            peer_addr,
            None,
        );
        let wg = WireGuardOutbound::from_endpoint(&ep_default, dial_opts.clone()).unwrap();
        assert_eq!(wg.ip_cfg.mtu, DEFAULT_DETOUR_WG_MTU as usize);
        assert_eq!(wg.detour_tag(), Some("warp-mock"));

        let ep_direct = build_test_wg_endpoint(
            "proton-direct",
            &cli_priv_b64,
            &srv_pub_b64,
            peer_addr,
            None,
        );
        let wg_direct =
            WireGuardOutbound::from_endpoint(&ep_direct, DialOptions::default()).unwrap();
        assert_eq!(wg_direct.ip_cfg.mtu, DEFAULT_DIRECT_WG_MTU as usize);

        let ep_explicit = build_test_wg_endpoint(
            "proton-custom",
            &cli_priv_b64,
            &srv_pub_b64,
            peer_addr,
            Some(1280),
        );
        let wg_custom = WireGuardOutbound::from_endpoint(&ep_explicit, dial_opts).unwrap();
        assert_eq!(wg_custom.ip_cfg.mtu, 1280);

        // 2. Full Noise handshake + L3 IPv4 packet roundtrip over detour PacketStream
        let mut l3 = wg.open_l3().await.unwrap();
        assert_eq!(l3.info.mtu, DEFAULT_DETOUR_WG_MTU as usize);

        let req_ip = build_ipv4_udp_packet(
            Ipv4Addr::new(10, 2, 0, 2),
            40000,
            Ipv4Addr::new(1, 1, 1, 1),
            53,
            b"hello-detour",
            1,
        )
        .unwrap();
        l3.tx.send(req_ip.clone()).await.unwrap();

        let mock_srv = MockAwg31Server {
            server_priv: srv_priv,
            server_pub: srv_pub,
            client_pub: cli_pub,
            psk: [0u8; 32],
            obf: AwgObfConfig::default(),
        };

        // Receive WG initiation on mock detour stream #0 and respond
        let (sid0, mut init_pkt, init_dst) =
            tokio::time::timeout(Duration::from_secs(3), srv_rx.recv())
                .await
                .unwrap()
                .unwrap();
        assert_eq!(sid0, 0);
        assert_eq!(init_dst, TargetAddr::Ip(peer_addr));
        let (resp_pkt, srv_send, srv_recv, cli_idx) =
            mock_srv.handle_initiation(&mut init_pkt).unwrap();
        detour_ob.inject_from_server(0, resp_pkt, peer_addr);

        // Receive encrypted transport packet containing `req_ip`
        let (sid_data, mut wire_data, data_dst) =
            tokio::time::timeout(Duration::from_secs(3), srv_rx.recv())
                .await
                .unwrap()
                .unwrap();
        assert_eq!(sid_data, 0);
        assert_eq!(data_dst, TargetAddr::Ip(peer_addr));
        let counter = u64::from_le_bytes(wire_data[8..16].try_into().unwrap());
        let mut nonce = [0u8; 12];
        nonce[4..12].copy_from_slice(&counter.to_le_bytes());
        let end = wire_data.len() - AEAD_TAG_SIZE;
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&wire_data[end..]);
        srv_recv
            .decrypt_in_place_detached((&nonce).into(), &[], &mut wire_data[16..end], (&tag).into())
            .unwrap();
        assert!(wire_data[16..end].starts_with(&req_ip));

        // Server sends encrypted IPv4 reply back through detour -> must arrive on L3 rx
        let reply_ip = build_ipv4_udp_packet(
            Ipv4Addr::new(1, 1, 1, 1),
            53,
            Ipv4Addr::new(10, 2, 0, 2),
            40000,
            b"pong-detour",
            2,
        )
        .unwrap();
        let seal_reply = |ctr: u64, plain: &[u8]| -> Vec<u8> {
            let mut out = vec![0u8; 16 + plain.len() + 16];
            out[0..4].copy_from_slice(&MSG_TRANSPORT_TYPE.to_le_bytes());
            out[4..8].copy_from_slice(&cli_idx.to_le_bytes());
            out[8..16].copy_from_slice(&ctr.to_le_bytes());
            out[16..16 + plain.len()].copy_from_slice(plain);
            let mut n = [0u8; 12];
            n[4..12].copy_from_slice(&ctr.to_le_bytes());
            let t = srv_send
                .encrypt_in_place_detached((&n).into(), &[], &mut out[16..16 + plain.len()])
                .unwrap();
            out[16 + plain.len()..].copy_from_slice(t.as_slice());
            out
        };
        detour_ob.inject_from_server(0, seal_reply(0, &reply_ip), peer_addr);
        let got_reply = tokio::time::timeout(Duration::from_secs(3), l3.rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got_reply.len(), 1);
        assert_eq!(got_reply[0].as_slice(), reply_ip.as_slice());

        // 3. Simulate detour stream drop -> WG must auto-redial stream #1 and resume traffic
        detour_ob.break_stream(0);
        let req_ip2 = build_ipv4_udp_packet(
            Ipv4Addr::new(10, 2, 0, 2),
            40001,
            Ipv4Addr::new(1, 1, 1, 1),
            53,
            b"after-reconnect",
            3,
        )
        .unwrap();
        // Send packet after drop; allow backoff (500ms) + redial
        tokio::time::sleep(Duration::from_millis(100)).await;
        l3.tx.send(req_ip2.clone()).await.unwrap();

        let (sid_reconn, mut wire_data2, _) = tokio::time::timeout(Duration::from_secs(4), async {
            loop {
                let item = srv_rx.recv().await.unwrap();
                if item.0 >= 1 {
                    return item;
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(sid_reconn, 1, "expected fresh redialed detour stream #1");
        let counter2 = u64::from_le_bytes(wire_data2[8..16].try_into().unwrap());
        let mut nonce2 = [0u8; 12];
        nonce2[4..12].copy_from_slice(&counter2.to_le_bytes());
        let end2 = wire_data2.len() - AEAD_TAG_SIZE;
        let mut tag2 = [0u8; 16];
        tag2.copy_from_slice(&wire_data2[end2..]);
        srv_recv
            .decrypt_in_place_detached(
                (&nonce2).into(),
                &[],
                &mut wire_data2[16..end2],
                (&tag2).into(),
            )
            .unwrap();
        assert!(wire_data2[16..end2].starts_with(&req_ip2));
    }

    #[tokio::test]
    async fn wireguard_swap_endpoint_over_non_mux_detour_redials_to_new_target() {
        let (cli_priv_b64, _cli_pub_b64) = awgm_crypto::generate_wg_keypair();
        let (_srv_priv_b64, srv_pub_b64) = awgm_crypto::generate_wg_keypair();
        let peer1: SocketAddr = "198.51.100.11:51820".parse().unwrap();
        let peer2: SocketAddr = "198.51.100.22:51820".parse().unwrap();

        let (detour_ob, mut srv_rx) = MockUdpDetourOutbound::new("vless-mock", false);
        let mut reg_map = std::collections::HashMap::new();
        reg_map.insert(
            "vless-mock".to_string(),
            Arc::clone(&detour_ob) as awgm_proto::OutboundRef,
        );
        let dial_opts = DialOptions {
            detour: Some(crate::direct::DetourTarget {
                tag: "vless-mock".to_string(),
                registry: Arc::new(StdRwLock::new(reg_map)),
            }),
            ..Default::default()
        };

        let ep = build_test_wg_endpoint("wg-nomux", &cli_priv_b64, &srv_pub_b64, peer1, None);
        let wg = WireGuardOutbound::from_endpoint(&ep, dial_opts).unwrap();
        let l3 = wg.open_l3().await.unwrap();

        let pkt = build_ipv4_udp_packet(
            Ipv4Addr::new(10, 2, 0, 2),
            40000,
            Ipv4Addr::new(1, 1, 1, 1),
            53,
            b"trigger",
            1,
        )
        .unwrap();
        l3.tx.send(pkt).await.unwrap();

        let (sid0, _, dst0) = tokio::time::timeout(Duration::from_secs(3), srv_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sid0, 0);
        assert_eq!(dst0, TargetAddr::Ip(peer1));

        // Swap endpoint while active: non-multiplexing detour MUST redial to peer2
        wg.swap_endpoint(&EndpointSwapSpec {
            endpoint: peer2.to_string(),
            ..Default::default()
        })
        .unwrap();

        let (sid1, _, dst1) = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let item = srv_rx.recv().await.unwrap();
                if item.0 >= 1 {
                    return item;
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(sid1, 1);
        assert_eq!(dst1, TargetAddr::Ip(peer2));
        let dialed = detour_ob.dialed_targets.lock().unwrap().clone();
        assert_eq!(dialed, vec![TargetAddr::Ip(peer1), TargetAddr::Ip(peer2)]);
    }

    #[tokio::test]
    async fn detour_rx_worker_delivers_detour_closed_despite_concurrent_snapshot_update() {
        struct ImmediateEofPacketStream;
        impl PacketStream for ImmediateEofPacketStream {
            fn send_to<'a>(
                &'a self,
                _data: &'a [u8],
                _target: &'a TargetAddr,
            ) -> awgm_proto::BoxFuture<'a, std::io::Result<usize>> {
                Box::pin(async { Ok(0) })
            }
            fn recv_from<'a>(
                &'a self,
                _buf: &'a mut [u8],
            ) -> awgm_proto::BoxFuture<'a, std::io::Result<(usize, TargetAddr)>> {
                Box::pin(async {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "mock detour stream closed",
                    ))
                })
            }
        }

        let stream: Arc<dyn PacketStream> = Arc::new(ImmediateEofPacketStream);
        let init_snap = Arc::new(DataPlaneSnapshot {
            transport: WgTransport::Detour(DetourUdpState {
                stream: Some(Arc::clone(&stream)),
                stream_id: 7,
                multiplexes: true,
                bound_target: None,
                allow_v4: true,
                allow_v6: false,
            }),
            has_reserved: false,
            any_pending_hs: false,
            peers: Vec::new(),
        });
        let (snap_tx, snap_rx) = watch::channel(Arc::clone(&init_snap));
        let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<CtrlEvent>(1);
        // Fill ctrl_tx temporarily so the first select! sees snap_rx.changed() ready simultaneously.
        ctrl_tx.try_send(CtrlEvent::NeedRekey(0)).unwrap();

        let ip_cfg = VirtualIpConfig {
            local_v4: Some((Ipv4Addr::new(10, 2, 0, 2), 32)),
            local_v6: None,
            mtu: 1220,
        };
        let (tx_to_tun, _rx_to_tun) = mpsc::channel::<Vec<u8>>(4);
        let (tx_to_stack, _rx_to_stack) = mpsc::channel::<Vec<u8>>(4);
        let l3_hub = L3Hub::new(ip_cfg, tx_to_tun);
        let inbound_disp = L3Dispatcher::new(tx_to_stack, l3_hub);

        let worker = tokio::spawn(run_rx_worker(
            snap_rx,
            ctrl_tx,
            inbound_disp,
            AwgObfConfig::default(),
            1220,
        ));

        // Publish an unrelated snapshot update carrying the SAME stream_id=7 before draining ctrl_rx.
        let updated = Arc::new(DataPlaneSnapshot {
            transport: WgTransport::Detour(DetourUdpState {
                stream: Some(Arc::clone(&stream)),
                stream_id: 7,
                multiplexes: true,
                bound_target: None,
                allow_v4: true,
                allow_v6: false,
            }),
            has_reserved: false,
            any_pending_hs: true,
            peers: Vec::new(),
        });
        snap_tx.send(updated).unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Drain the filler event and assert DetourClosed { stream_id: 7 } is still delivered!
        assert!(matches!(
            ctrl_rx.recv().await,
            Some(CtrlEvent::NeedRekey(0))
        ));
        let ev = tokio::time::timeout(Duration::from_secs(2), ctrl_rx.recv())
            .await
            .expect("DetourClosed must not be dropped on racing snapshot update")
            .expect("ctrl_rx unexpectedly closed");
        assert!(
            matches!(ev, CtrlEvent::DetourClosed { stream_id: 7 }),
            "expected DetourClosed(7)"
        );

        drop(snap_tx);
        let _ = worker.await;
    }

    #[test]
    fn reconnect_rehandshake_preserves_hs_attempts_while_handshake_pending() {
        let local_priv = [5u8; 32];
        let local_pub = PublicKey::from(&StaticSecret::from(local_priv)).to_bytes();
        let peer_pub = PublicKey::from(&StaticSecret::from([9u8; 32])).to_bytes();
        let peer_addr: SocketAddr = "198.51.100.88:51820".parse().unwrap();
        let obf = AwgObfConfig::default();
        let mut peer = PeerState::new(
            &local_priv,
            PeerConfig {
                endpoint_target: TargetAddr::Ip(peer_addr),
                public_key: peer_pub,
                preshared_key: [0u8; 32],
                allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
                persistent_keepalive: UintRangeField::single(0),
                reserved: None,
            },
            &obf,
        )
        .unwrap();

        // Simulate an in-flight handshake at attempt 2 that rotates onto a new non-mux detour stream.
        let mut clock = Tai64nClock::new();
        let mut rng = FastCsprng::new();
        let _ = peer
            .build_handshake_initiation(&local_pub, &mut clock, &obf)
            .unwrap();
        peer.hs_attempts = 2;
        peer.max_hs_attempts = 4;

        peer.prepare_transport_handshake(true, &obf, &mut rng);
        assert!(peer.pending_hs.is_none());
        assert_eq!(peer.hs_attempts, 2);
        assert_eq!(peer.max_hs_attempts, 4);

        // Even when `pending_hs` was never set (e.g., failed detour dials before first send),
        // `want_rehs = true` preserves the accumulated `hs_attempts` budget.
        peer.prepare_transport_handshake(true, &obf, &mut rng);
        assert_eq!(peer.hs_attempts, 2);
        assert_eq!(peer.max_hs_attempts, 4);

        // Starting a fresh sequence (`want_rehs = false` and `pending_hs.is_none()`) resets `hs_attempts` to 0.
        peer.prepare_transport_handshake(false, &obf, &mut rng);
        assert_eq!(peer.hs_attempts, 0);
        assert!(peer.max_hs_attempts >= 1);
    }

    #[test]
    fn tick_hs_action_skips_retransmit_and_exhaustion_while_rehandshake_on_transport() {
        let local_priv = [6u8; 32];
        let local_pub = PublicKey::from(&StaticSecret::from(local_priv)).to_bytes();
        let peer_pub = PublicKey::from(&StaticSecret::from([10u8; 32])).to_bytes();
        let ip1: SocketAddr = "198.51.100.88:51820".parse().unwrap();
        let ip2: SocketAddr = "198.51.100.89:51820".parse().unwrap();
        let obf = AwgObfConfig::default();
        let mut peer = PeerState::new(
            &local_priv,
            PeerConfig {
                endpoint_target: TargetAddr::Ip(ip1),
                public_key: peer_pub,
                preshared_key: [0u8; 32],
                allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
                persistent_keepalive: UintRangeField::single(0),
                reserved: None,
            },
            &obf,
        )
        .unwrap();
        peer.resolved_addrs = vec![ip1, ip2];

        let mut clock = Tai64nClock::new();
        let _ = peer
            .build_handshake_initiation(&local_pub, &mut clock, &obf)
            .unwrap();
        peer.hs_attempts = 1;
        peer.max_hs_attempts = 3;
        let expired_now = peer.last_hs_sent.unwrap() + peer.hs_retry_delay + Duration::from_secs(1);

        let detour_transport = WgTransport::Detour(DetourUdpState {
            stream: None,
            stream_id: 1,
            multiplexes: false,
            bound_target: None,
            allow_v4: true,
            allow_v6: false,
        });

        // Case A: Non-mux detour dial in flight (>500ms) or mux reconnect backoff (>rekey_timeout)
        // sets `rehandshake_on_transport = true`: tick MUST NOT retransmit/rotate or burn attempts.
        peer.rehandshake_on_transport = true;
        assert_eq!(peer.tick_hs_action(&detour_transport, expired_now), 0);

        // Even if hs_attempts already reached max_hs_attempts while waiting on transport, do not
        // exhaust/wipe staged packets while the detour transport is reconnecting.
        peer.hs_attempts = peer.max_hs_attempts;
        assert_eq!(peer.tick_hs_action(&detour_transport, expired_now), 0);

        // Once the transport finishes connecting and initiates the handshake (`rehandshake_on_transport = false`),
        // normal retry (2) and exhaustion (1) resume once the retry delay elapses.
        peer.rehandshake_on_transport = false;
        assert_eq!(peer.tick_hs_action(&detour_transport, expired_now), 1);
        peer.hs_attempts = 1;
        assert_eq!(peer.tick_hs_action(&detour_transport, expired_now), 2);
    }

    #[tokio::test]
    async fn handshake_response_from_mismatched_non_mux_src_does_not_roam_or_teardown_detour() {
        let local_priv = [11u8; 32];
        let local_pub = PublicKey::from(&StaticSecret::from(local_priv)).to_bytes();
        let local_mac1_key = blake2s256_pair(WG_LABEL_MAC1, &local_pub);
        let srv_priv = [22u8; 32];
        let srv_pub = PublicKey::from(&StaticSecret::from(srv_priv)).to_bytes();
        let bound_addr: SocketAddr = "198.51.100.11:51820".parse().unwrap();
        let mismatched_src: SocketAddr = "203.0.113.99:44444".parse().unwrap();
        let v6_addr: SocketAddr = "[2001:db8::1]:51820".parse().unwrap();
        let obf = AwgObfConfig::default();

        let (tx_sent, mut rx_sent) = mpsc::unbounded_channel::<(Vec<u8>, TargetAddr)>();
        let (_in_tx, in_rx) = mpsc::unbounded_channel::<std::io::Result<(Vec<u8>, TargetAddr)>>();
        let stream: Arc<dyn PacketStream> = Arc::new(MockDetourPacketStream {
            peer_tx: tx_sent,
            inbound_rx: Mutex::new(in_rx),
            closed: Arc::new(AtomicBool::new(false)),
        });

        let mut transport = WgTransport::Detour(DetourUdpState {
            stream: Some(stream),
            stream_id: 42,
            multiplexes: false,
            bound_target: Some(bound_addr),
            allow_v4: true,
            allow_v6: false,
        });
        let mut detour_ctrl = DetourCtrlState::new();

        let mut peer = PeerState::new(
            &local_priv,
            PeerConfig {
                endpoint_target: TargetAddr::Ip(bound_addr),
                public_key: srv_pub,
                preshared_key: [0u8; 32],
                allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
                persistent_keepalive: UintRangeField::single(0),
                reserved: None,
            },
            &obf,
        )
        .unwrap();
        let mut clock = Tai64nClock::new();
        let mut init_pkt = peer
            .build_handshake_initiation(&local_pub, &mut clock, &obf)
            .unwrap();
        let mock_srv = MockAwg31Server {
            server_priv: srv_priv,
            server_pub: srv_pub,
            client_pub: local_pub,
            psk: [0u8; 32],
            obf: AwgObfConfig::default(),
        };
        let (resp_pkt, _, _, _) = mock_srv.handle_initiation(&mut init_pkt).unwrap();
        let staged_ip = build_ipv4_udp_packet(
            Ipv4Addr::new(10, 2, 0, 2),
            40000,
            Ipv4Addr::new(1, 1, 1, 1),
            53,
            b"post-hs",
            1,
        )
        .unwrap();
        peer.staged.push_back(staged_ip);

        let mut peers = vec![peer];
        let (snap_tx, _snap_rx) = watch::channel(Arc::new(DataPlaneSnapshot {
            transport: transport.clone(),
            has_reserved: false,
            any_pending_hs: true,
            peers: Vec::new(),
        }));
        let mut rng = FastCsprng::new();

        // Direct `send_control_packet` with mismatched non-mux target or unsupported family must
        // return false WITHOUT closing the healthy detour stream.
        assert!(
            !send_control_packet(
                "wg-nomux",
                &mut transport,
                &mut detour_ctrl,
                &mut peers,
                &snap_tx,
                &obf,
                b"dummy",
                mismatched_src,
            )
            .await
        );
        assert!(
            !send_control_packet(
                "wg-nomux",
                &mut transport,
                &mut detour_ctrl,
                &mut peers,
                &snap_tx,
                &obf,
                b"dummy",
                v6_addr,
            )
            .await
        );
        assert_eq!(transport.detour_stream_id(), Some(42));
        assert!(transport.is_ready_for(bound_addr));

        // Handshake response from a different reply address on non-mux detour establishes the
        // session without poisoning `active_addr` or tearing down the bound detour stream.
        let handled = process_handshake_udp_packet(
            "wg-nomux",
            &mut transport,
            &mut detour_ctrl,
            &resp_pkt,
            mismatched_src,
            &local_priv,
            &local_mac1_key,
            1220,
            &obf,
            false,
            &mut peers,
            &mut rng,
            &snap_tx,
            1,
        )
        .await;
        assert!(handled);
        assert_eq!(peers[0].current_addr(&transport), Some(bound_addr));
        assert_eq!(transport.detour_stream_id(), Some(42));
        assert!(transport.is_ready_for(bound_addr));
        assert!(peers[0].staged.is_empty());

        let (_, sent_target) = rx_sent
            .try_recv()
            .expect("staged packet must be flushed to bound_addr");
        assert_eq!(sent_target, TargetAddr::Ip(bound_addr));
    }

    #[tokio::test]
    async fn detour_dial_failure_rotates_non_mux_addr_and_exhausts_without_idle_redial() {
        let local_priv = [13u8; 32];
        let srv_pub = PublicKey::from(&StaticSecret::from([24u8; 32])).to_bytes();
        let ip1: SocketAddr = "198.51.100.11:51820".parse().unwrap();
        let ip2: SocketAddr = "198.51.100.22:51820".parse().unwrap();
        let obf = AwgObfConfig::default();

        let mut transport = WgTransport::Detour(DetourUdpState {
            stream: None,
            stream_id: 1,
            multiplexes: false,
            bound_target: None,
            allow_v4: true,
            allow_v6: false,
        });
        let mut detour_ctrl = DetourCtrlState::new();
        let mut peer = PeerState::new(
            &local_priv,
            PeerConfig {
                endpoint_target: TargetAddr::Domain("vpn.example.test".to_string(), 51820),
                public_key: srv_pub,
                preshared_key: [0u8; 32],
                allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
                persistent_keepalive: UintRangeField::single(0),
                reserved: None,
            },
            &obf,
        )
        .unwrap();
        peer.resolved_addrs = vec![ip1, ip2];
        peer.addr_idx = 0;
        peer.rehandshake_on_transport = true;
        peer.hs_attempts = 0;
        peer.max_hs_attempts = 2;
        peer.staged.push_back(vec![0x45; 40]);

        let mut peers = vec![peer];
        let mut dns_tasks = tokio::task::JoinSet::new();
        let dial_opts = DialOptions::default();
        let (snap_tx, _snap_rx) = watch::channel(Arc::new(DataPlaneSnapshot {
            transport: transport.clone(),
            has_reserved: false,
            any_pending_hs: false,
            peers: Vec::new(),
        }));

        // Dial fail #1 on ip1 -> increments hs_attempts to 1, rotates non-mux addr to ip2, schedules retry
        record_detour_dial_failure(
            "wg-nomux",
            &mut transport,
            &mut detour_ctrl,
            &mut peers,
            &dial_opts,
            &mut dns_tasks,
            &snap_tx,
            &obf,
            Some(ip1),
        );
        assert_eq!(peers[0].hs_attempts, 1);
        assert_eq!(peers[0].current_addr(&transport), Some(ip2));
        assert!(peers[0].rehandshake_on_transport);
        assert!(detour_ctrl.next_retry.is_some());

        // Dial fail #2 on ip2 -> increments hs_attempts to 2, rotates back to ip1, schedules retry
        record_detour_dial_failure(
            "wg-nomux",
            &mut transport,
            &mut detour_ctrl,
            &mut peers,
            &dial_opts,
            &mut dns_tasks,
            &snap_tx,
            &obf,
            Some(ip2),
        );
        assert_eq!(peers[0].hs_attempts, 2);
        assert_eq!(peers[0].current_addr(&transport), Some(ip1));
        assert!(peers[0].rehandshake_on_transport);
        assert!(detour_ctrl.next_retry.is_some());

        // Dial fail #3 hits max_hs_attempts -> exhausts cleanly, clears domain addrs & staged,
        // and stops scheduling idle retries on the dead detour.
        record_detour_dial_failure(
            "wg-nomux",
            &mut transport,
            &mut detour_ctrl,
            &mut peers,
            &dial_opts,
            &mut dns_tasks,
            &snap_tx,
            &obf,
            Some(ip1),
        );
        assert!(!peers[0].rehandshake_on_transport);
        assert!(peers[0].pending_hs.is_none());
        assert!(peers[0].staged.is_empty());
        assert!(peers[0].resolved_addrs.is_empty());
        assert_eq!(peers[0].hs_attempts, 0);
        assert!(detour_ctrl.next_retry.is_none());
    }

    #[test]
    fn handle_detour_closed_advances_pending_handshake_attempts_to_exhaustion() {
        let local_priv = [15u8; 32];
        let local_pub = PublicKey::from(&StaticSecret::from(local_priv)).to_bytes();
        let srv_pub = PublicKey::from(&StaticSecret::from([26u8; 32])).to_bytes();
        let ip1: SocketAddr = "198.51.100.31:51820".parse().unwrap();
        let ip2: SocketAddr = "198.51.100.32:51820".parse().unwrap();
        let obf = AwgObfConfig::default();

        let make_stream = || -> Arc<dyn PacketStream> {
            let (tx, _rx) = mpsc::unbounded_channel();
            let (_in_tx, in_rx) = mpsc::unbounded_channel();
            Arc::new(MockDetourPacketStream {
                peer_tx: tx,
                inbound_rx: Mutex::new(in_rx),
                closed: Arc::new(AtomicBool::new(false)),
            })
        };

        let mut transport = WgTransport::Detour(DetourUdpState {
            stream: Some(make_stream()),
            stream_id: 1,
            multiplexes: false,
            bound_target: Some(ip1),
            allow_v4: true,
            allow_v6: false,
        });
        let mut detour_ctrl = DetourCtrlState::new();
        let mut peer = PeerState::new(
            &local_priv,
            PeerConfig {
                endpoint_target: TargetAddr::Ip(ip1),
                public_key: srv_pub,
                preshared_key: [0u8; 32],
                allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
                persistent_keepalive: UintRangeField::single(0),
                reserved: None,
            },
            &obf,
        )
        .unwrap();
        peer.resolved_addrs = vec![ip1, ip2];
        peer.max_hs_attempts = 1;
        peer.staged.push_back(vec![0x45; 40]);

        let mut clock = Tai64nClock::new();
        let _ = peer
            .build_handshake_initiation(&local_pub, &mut clock, &obf)
            .unwrap();
        let mut peers = vec![peer];
        let (snap_tx, _snap_rx) = watch::channel(Arc::new(DataPlaneSnapshot {
            transport: transport.clone(),
            has_reserved: false,
            any_pending_hs: true,
            peers: Vec::new(),
        }));

        // First fatal send/stream close mid-handshake increments hs_attempts to 1, rotates to ip2,
        // and arms rehandshake_on_transport.
        handle_detour_closed(
            "wg-nomux",
            &mut transport,
            &mut detour_ctrl,
            &mut peers,
            &snap_tx,
            &obf,
            1,
        );
        assert_eq!(peers[0].hs_attempts, 1);
        assert!(peers[0].rehandshake_on_transport);
        assert_eq!(peers[0].current_addr(&transport), Some(ip2));
        assert!(detour_ctrl.next_retry.is_some());

        // Simulate reconnect to ip2 followed by an immediate second fatal close mid-handshake:
        // hs_attempts (1) >= max_hs_attempts (1) -> exhausts cleanly and stops idle redials.
        if let WgTransport::Detour(det) = &mut transport {
            det.stream = Some(make_stream());
            det.bound_target = Some(ip2);
        }
        let sid2 = transport.detour_stream_id().unwrap();
        peers[0].rehandshake_on_transport = false;
        let _ = peers[0]
            .build_handshake_initiation(&local_pub, &mut clock, &obf)
            .unwrap();
        handle_detour_closed(
            "wg-nomux",
            &mut transport,
            &mut detour_ctrl,
            &mut peers,
            &snap_tx,
            &obf,
            sid2,
        );
        assert!(!peers[0].rehandshake_on_transport);
        assert!(peers[0].pending_hs.is_none());
        assert!(peers[0].staged.is_empty());
        assert_eq!(peers[0].hs_attempts, 0);
        assert!(detour_ctrl.next_retry.is_none());
    }

    #[tokio::test]
    async fn tick_hs_action_triggers_handshake_for_staged_packets_after_session_expiry_and_exhausts_on_dial_fail()
     {
        let local_priv = [17u8; 32];
        let local_pub = PublicKey::from(&StaticSecret::from(local_priv)).to_bytes();
        let srv_pub = PublicKey::from(&StaticSecret::from([28u8; 32])).to_bytes();
        let ip1: SocketAddr = "198.51.100.41:51820".parse().unwrap();
        let obf = AwgObfConfig::default();

        let mut transport = WgTransport::Detour(DetourUdpState {
            stream: None,
            stream_id: 1,
            multiplexes: true,
            bound_target: None,
            allow_v4: true,
            allow_v6: false,
        });
        let mut detour_ctrl = DetourCtrlState::new();
        let mut peer = PeerState::new(
            &local_priv,
            PeerConfig {
                endpoint_target: TargetAddr::Ip(ip1),
                public_key: srv_pub,
                preshared_key: [0u8; 32],
                allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
                persistent_keepalive: UintRangeField::single(0),
                reserved: None,
            },
            &obf,
        )
        .unwrap();
        // Simulate pre-expiry staged packet left behind after `current` expired while detour was down.
        peer.current = None;
        peer.pending_hs = None;
        peer.rehandshake_on_transport = false;
        peer.staged.push_back(vec![0x45; 40]);
        peer.max_hs_attempts = 1;

        // `tick_hs_action` must NOT return 0 (which previously wedged an infinite 15s redial loop);
        // it must return 5 to initiate a handshake so `rehandshake_on_transport` is armed.
        assert_eq!(peer.tick_hs_action(&transport, Instant::now()), 5);

        let mut peers = vec![peer];
        let dial_opts = DialOptions::default();
        let mut clock = Tai64nClock::new();
        let cps_counter = AtomicU32::new(0);
        let mut dns_tasks = tokio::task::JoinSet::new();
        let mut hs_emit_tasks = tokio::task::JoinSet::new();
        let (snap_tx, _snap_rx) = watch::channel(Arc::new(DataPlaneSnapshot {
            transport: transport.clone(),
            has_reserved: false,
            any_pending_hs: false,
            peers: Vec::new(),
        }));

        initiate_peer_handshake(
            "wg-expired-staged",
            &mut transport,
            &mut detour_ctrl,
            0,
            &mut peers,
            &local_pub,
            &obf,
            &dial_opts,
            &mut clock,
            &cps_counter,
            &mut dns_tasks,
            &mut hs_emit_tasks,
            &snap_tx,
        )
        .await
        .unwrap();
        assert!(peers[0].rehandshake_on_transport);

        // Two failed detour dials exhaust `max_hs_attempts = 1` cleanly, clearing `staged` & `next_retry`.
        record_detour_dial_failure(
            "wg-expired-staged",
            &mut transport,
            &mut detour_ctrl,
            &mut peers,
            &dial_opts,
            &mut dns_tasks,
            &snap_tx,
            &obf,
            Some(ip1),
        );
        assert_eq!(peers[0].hs_attempts, 1);
        assert!(peers[0].rehandshake_on_transport);
        assert!(detour_ctrl.next_retry.is_some());

        record_detour_dial_failure(
            "wg-expired-staged",
            &mut transport,
            &mut detour_ctrl,
            &mut peers,
            &dial_opts,
            &mut dns_tasks,
            &snap_tx,
            &obf,
            Some(ip1),
        );
        assert!(!peers[0].rehandshake_on_transport);
        assert!(peers[0].staged.is_empty());
        assert!(detour_ctrl.next_retry.is_none());
    }

    #[test]
    fn select_detour_dial_target_skips_unresolved_waiting_peer_for_resolved_waiting_peer() {
        let local_priv = [19u8; 32];
        let obf = AwgObfConfig::default();
        let ip_idle: SocketAddr = "198.51.100.1:51820".parse().unwrap();
        let ip_waiting_v6_only: SocketAddr = "[2001:db8::2]:51820".parse().unwrap();
        let ip_waiting_v4: SocketAddr = "198.51.100.3:51820".parse().unwrap();

        let make_peer = |seed: u8, target: TargetAddr| {
            let pub_k = PublicKey::from(&StaticSecret::from([seed; 32])).to_bytes();
            PeerState::new(
                &local_priv,
                PeerConfig {
                    endpoint_target: target,
                    public_key: pub_k,
                    preshared_key: [0u8; 32],
                    allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
                    persistent_keepalive: UintRangeField::single(0),
                    reserved: None,
                },
                &obf,
            )
            .unwrap()
        };

        let peer0_idle = make_peer(31, TargetAddr::Ip(ip_idle));
        let mut peer1_waiting_unusable = make_peer(32, TargetAddr::Ip(ip_waiting_v6_only));
        peer1_waiting_unusable.rehandshake_on_transport = true;
        let mut peer2_waiting_ready = make_peer(33, TargetAddr::Ip(ip_waiting_v4));
        peer2_waiting_ready.staged.push_back(vec![0x45; 40]);

        let transport_v4_only = WgTransport::Detour(DetourUdpState {
            stream: None,
            stream_id: 1,
            multiplexes: false,
            bound_target: None,
            allow_v4: true,
            allow_v6: false,
        });

        let peers = vec![peer0_idle, peer1_waiting_unusable, peer2_waiting_ready];
        let now = Instant::now();
        assert_eq!(
            select_detour_dial_target(&transport_v4_only, &peers, now),
            Some(ip_waiting_v4)
        );
    }

    #[test]
    fn multi_peer_non_mux_selection_preserves_active_peer_and_respects_keepalive_deadline() {
        let local_priv = [23u8; 32];
        let local_pub = PublicKey::from(&StaticSecret::from(local_priv)).to_bytes();
        let obf = AwgObfConfig::default();
        let ip0: SocketAddr = "198.51.100.10:51820".parse().unwrap();
        let ip1: SocketAddr = "198.51.100.20:51820".parse().unwrap();

        let make_peer = |seed: u8, addr: SocketAddr, ka: u32| {
            let pub_k = PublicKey::from(&StaticSecret::from([seed; 32])).to_bytes();
            PeerState::new(
                &local_priv,
                PeerConfig {
                    endpoint_target: TargetAddr::Ip(addr),
                    public_key: pub_k,
                    preshared_key: [0u8; 32],
                    allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
                    persistent_keepalive: UintRangeField::single(ka),
                    reserved: None,
                },
                &obf,
            )
            .unwrap()
        };

        let now = Instant::now();
        let peer0_idle = make_peer(51, ip0, 0);
        let mut peer1_active = make_peer(52, ip1, 0);
        // Simulate an active handshaking/established secondary peer on a non-mux detour.
        let mut clock = Tai64nClock::new();
        let _ = peer1_active
            .build_handshake_initiation(&local_pub, &mut clock, &obf)
            .unwrap();

        let transport_disconnected = WgTransport::Detour(DetourUdpState {
            stream: None,
            stream_id: 1,
            multiplexes: false,
            bound_target: None,
            allow_v4: true,
            allow_v6: false,
        });
        let peers = vec![peer0_idle, peer1_active];

        // 1. When already connected to peer1 (`bound_target == Some(ip1)`), waiting-target selection
        // must return `None` instead of falling back to idle peer0 (no 500ms hijack thrash).
        assert_eq!(
            select_waiting_detour_dial_target(&transport_disconnected, &peers, false, now),
            None
        );

        // 2. When disconnected, reconnect must prefer active peer1 over idle peer0.
        assert_eq!(
            select_detour_dial_target(&transport_disconnected, &peers, now),
            Some(ip1)
        );

        // 3. A secondary peer with a future keepalive deadline (e.g. post-exhaustion) must NOT
        // make `has_active_or_waiting_peer` true or preempt a connected non-mux stream.
        let mut peer_ka = make_peer(53, ip1, 25);
        peer_ka.next_persistent_keepalive = Some(now + Duration::from_secs(25));
        assert!(!has_active_or_waiting_peer(
            std::slice::from_ref(&peer_ka),
            now
        ));
        assert_eq!(
            select_waiting_detour_dial_target(
                &transport_disconnected,
                std::slice::from_ref(&peer_ka),
                true,
                now,
            ),
            None
        );

        // Once the keepalive deadline is due (`now + 26s`), disconnected selection picks it,
        // while connected non-mux (`allow_keepalive_only = false`) still refuses to hijack.
        let due_now = now + Duration::from_secs(26);
        assert!(has_active_or_waiting_peer(
            std::slice::from_ref(&peer_ka),
            due_now
        ));
        assert_eq!(
            select_waiting_detour_dial_target(
                &transport_disconnected,
                std::slice::from_ref(&peer_ka),
                true,
                due_now,
            ),
            Some(ip1)
        );
        assert_eq!(
            select_waiting_detour_dial_target(
                &transport_disconnected,
                std::slice::from_ref(&peer_ka),
                false,
                due_now,
            ),
            None
        );
    }

    #[tokio::test]
    async fn schedule_detour_dial_skips_redundant_redial_and_reset_replaces_joinset() {
        let local_priv = [21u8; 32];
        let obf = AwgObfConfig::default();
        let ip_a: SocketAddr = "198.51.100.10:51820".parse().unwrap();
        let ip_b: SocketAddr = "198.51.100.20:51820".parse().unwrap();

        let (detour_ob, _srv_rx) = MockUdpDetourOutbound::new("nomux-mock", false);
        let mut reg_map = std::collections::HashMap::new();
        reg_map.insert(
            "nomux-mock".to_string(),
            Arc::clone(&detour_ob) as awgm_proto::OutboundRef,
        );
        let dial_opts = DialOptions {
            detour: Some(crate::direct::DetourTarget {
                tag: "nomux-mock".to_string(),
                registry: Arc::new(StdRwLock::new(reg_map)),
            }),
            ..Default::default()
        };

        let make_peer = |seed: u8, addr: SocketAddr| {
            let pub_k = PublicKey::from(&StaticSecret::from([seed; 32])).to_bytes();
            PeerState::new(
                &local_priv,
                PeerConfig {
                    endpoint_target: TargetAddr::Ip(addr),
                    public_key: pub_k,
                    preshared_key: [0u8; 32],
                    allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
                    persistent_keepalive: UintRangeField::single(25),
                    reserved: None,
                },
                &obf,
            )
            .unwrap()
        };

        let (tx, _rx) = mpsc::unbounded_channel();
        let (_in_tx, in_rx) = mpsc::unbounded_channel();
        let live_stream: Arc<dyn PacketStream> = Arc::new(MockDetourPacketStream {
            peer_tx: tx,
            inbound_rx: Mutex::new(in_rx),
            closed: Arc::new(AtomicBool::new(false)),
        });

        // Non-mux stream already bound to Peer 0 (ip_a), neither peer needs handshake/staged:
        // calling `schedule_detour_dial` must NOT spawn a redundant dial tearing down Peer 0's stream.
        let mut transport_non_mux = WgTransport::Detour(DetourUdpState {
            stream: Some(Arc::clone(&live_stream)),
            stream_id: 1,
            multiplexes: false,
            bound_target: Some(ip_a),
            allow_v4: true,
            allow_v6: false,
        });
        let mut peers = vec![make_peer(41, ip_a), make_peer(42, ip_b)];
        peers[0].next_persistent_keepalive = None;
        peers[1].next_persistent_keepalive = None;
        let mut detour_ctrl = DetourCtrlState::new();
        let mut dns_tasks = tokio::task::JoinSet::new();

        schedule_detour_dial(
            &mut transport_non_mux,
            &mut detour_ctrl,
            &mut peers,
            &dial_opts,
            &mut dns_tasks,
            false,
        );
        assert!(!detour_ctrl.in_flight);
        assert!(detour_ctrl.dial_tasks.is_empty());

        // Mux detour stream already connected must also skip redundant redials.
        let mut transport_mux = WgTransport::Detour(DetourUdpState {
            stream: Some(live_stream),
            stream_id: 1,
            multiplexes: true,
            bound_target: None,
            allow_v4: true,
            allow_v6: false,
        });
        schedule_detour_dial(
            &mut transport_mux,
            &mut detour_ctrl,
            &mut peers,
            &dial_opts,
            &mut dns_tasks,
            false,
        );
        assert!(!detour_ctrl.in_flight);
        assert!(detour_ctrl.dial_tasks.is_empty());

        // `reset_for_redial` must replace `dial_tasks` immediately so prior-epoch aborted tasks
        // never remain queued alongside newly spawned current-epoch dials.
        detour_ctrl.dial_tasks.spawn(async {
            std::future::pending::<()>().await;
            DetourDialResult {
                dial_epoch: 0,
                outcome: Err(anyhow::anyhow!("unreachable")),
                bound_target: None,
            }
        });
        detour_ctrl.in_flight = true;
        assert_eq!(detour_ctrl.dial_tasks.len(), 1);

        detour_ctrl.reset_for_redial();
        assert!(!detour_ctrl.in_flight);
        assert!(detour_ctrl.dial_tasks.is_empty());
        assert_eq!(detour_ctrl.dial_epoch, 1);
    }

    #[tokio::test]
    async fn non_mux_secondary_packet_preserves_active_stream_and_failure_only_charges_dialed_target()
     {
        let local_priv = [25u8; 32];
        let local_pub = PublicKey::from(&StaticSecret::from(local_priv)).to_bytes();
        let obf = AwgObfConfig::default();
        let ip_a: SocketAddr = "198.51.100.60:51820".parse().unwrap();
        let ip_b: SocketAddr = "198.51.100.61:51820".parse().unwrap();

        let (detour_ob, _srv_rx) = MockUdpDetourOutbound::new("nomux-r13", false);
        let mut reg_map = std::collections::HashMap::new();
        reg_map.insert(
            "nomux-r13".to_string(),
            Arc::clone(&detour_ob) as awgm_proto::OutboundRef,
        );
        let dial_opts = DialOptions {
            detour: Some(crate::direct::DetourTarget {
                tag: "nomux-r13".to_string(),
                registry: Arc::new(StdRwLock::new(reg_map)),
            }),
            ..Default::default()
        };

        let make_peer = |seed: u8, addr: SocketAddr| {
            let pub_k = PublicKey::from(&StaticSecret::from([seed; 32])).to_bytes();
            PeerState::new(
                &local_priv,
                PeerConfig {
                    endpoint_target: TargetAddr::Ip(addr),
                    public_key: pub_k,
                    preshared_key: [0u8; 32],
                    allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
                    persistent_keepalive: UintRangeField::single(0),
                    reserved: None,
                },
                &obf,
            )
            .unwrap()
        };

        let (tx, _rx) = mpsc::unbounded_channel();
        let (_in_tx, in_rx) = mpsc::unbounded_channel();
        let live_stream: Arc<dyn PacketStream> = Arc::new(MockDetourPacketStream {
            peer_tx: tx,
            inbound_rx: Mutex::new(in_rx),
            closed: Arc::new(AtomicBool::new(false)),
        });

        let mut transport = WgTransport::Detour(DetourUdpState {
            stream: Some(live_stream),
            stream_id: 9,
            multiplexes: false,
            bound_target: Some(ip_a),
            allow_v4: true,
            allow_v6: false,
        });
        let mut peer0 = make_peer(61, ip_a);
        let mut clock = Tai64nClock::new();
        let _ = peer0
            .build_handshake_initiation(&local_pub, &mut clock, &obf)
            .unwrap();
        peer0.staged.push_back(vec![0x45; 40]);

        let peer1 = make_peer(62, ip_b);
        let mut peers = vec![peer0, peer1];
        let mut detour_ctrl = DetourCtrlState::new();
        let cps_counter = AtomicU32::new(0);
        let mut dns_tasks = tokio::task::JoinSet::new();
        let mut hs_emit_tasks = tokio::task::JoinSet::new();
        let (snap_tx, _snap_rx) = watch::channel(Arc::new(DataPlaneSnapshot {
            transport: transport.clone(),
            has_reserved: false,
            any_pending_hs: true,
            peers: Vec::new(),
        }));
        let mut rng = FastCsprng::new();

        // 1. Outbound packet for peer1 while peer0 owns stream #9 (ip_a) with staged work MUST NOT
        // tear down peer0's live stream or spawn a self-defeating redial to ip_a.
        handle_staged_outbound_packet(
            "wg-nomux-r13",
            &mut transport,
            &mut detour_ctrl,
            1,
            &mut peers,
            vec![0x45; 40],
            &local_pub,
            1220,
            &obf,
            &dial_opts,
            &mut clock,
            &mut rng,
            &cps_counter,
            &mut dns_tasks,
            &mut hs_emit_tasks,
            &snap_tx,
            1,
        )
        .await;
        assert_eq!(transport.detour_stream_id(), Some(9));
        assert!(transport.is_ready_for(ip_a));
        assert!(!detour_ctrl.in_flight);
        assert!(peers[1].rehandshake_on_transport);

        // 2. If `rehandshake_on_transport` peer rotates back onto an already-connected `bound_target`,
        // `tick_hs_action` returns 6 (re-emit immediately) instead of stalling at 0.
        peers[0].rehandshake_on_transport = true;
        assert_eq!(peers[0].tick_hs_action(&transport, Instant::now()), 6);
        assert_eq!(peers[1].tick_hs_action(&transport, Instant::now()), 0);

        // 3. A failed non-mux dial to `ip_a` must only charge peer0's `hs_attempts` and leave
        // secondary peer1 (`ip_b`) untouched so peer1 is never starved without being dialed.
        peers[0].hs_attempts = 0;
        peers[0].max_hs_attempts = 1;
        peers[1].hs_attempts = 0;
        peers[1].max_hs_attempts = 1;
        let mut disconnected = WgTransport::Detour(DetourUdpState {
            stream: None,
            stream_id: 10,
            multiplexes: false,
            bound_target: None,
            allow_v4: true,
            allow_v6: false,
        });
        record_detour_dial_failure(
            "wg-nomux-r13",
            &mut disconnected,
            &mut detour_ctrl,
            &mut peers,
            &dial_opts,
            &mut dns_tasks,
            &snap_tx,
            &obf,
            Some(ip_a),
        );
        assert_eq!(peers[0].hs_attempts, 1);
        assert_eq!(peers[1].hs_attempts, 0);
        assert!(peers[1].rehandshake_on_transport);

        record_detour_dial_failure(
            "wg-nomux-r13",
            &mut disconnected,
            &mut detour_ctrl,
            &mut peers,
            &dial_opts,
            &mut dns_tasks,
            &snap_tx,
            &obf,
            Some(ip_a),
        );
        // Peer 0 exhausted, peer 1 still ready to be dialed with its staged packet intact.
        assert!(!peers[0].rehandshake_on_transport);
        assert!(peers[0].staged.is_empty());
        assert!(peers[1].rehandshake_on_transport);
        assert_eq!(peers[1].hs_attempts, 0);
        assert!(!peers[1].staged.is_empty());
        assert_eq!(
            select_detour_dial_target(&disconnected, &peers, Instant::now()),
            Some(ip_b)
        );
    }

    #[test]
    fn non_mux_switch_protects_in_flight_handshake_and_response_clears_rehandshake_flags() {
        let local_priv = [29u8; 32];
        let local_pub = PublicKey::from(&StaticSecret::from(local_priv)).to_bytes();
        let local_mac1_key = blake2s256_pair(WG_LABEL_MAC1, &local_pub);
        let srv0_priv = [30u8; 32];
        let srv0_pub = PublicKey::from(&StaticSecret::from(srv0_priv)).to_bytes();
        let srv1_pub = PublicKey::from(&StaticSecret::from([31u8; 32])).to_bytes();
        let ip0: SocketAddr = "198.51.100.70:51820".parse().unwrap();
        let ip1: SocketAddr = "198.51.100.71:51820".parse().unwrap();
        let obf = AwgObfConfig::default();

        let (tx, _rx) = mpsc::unbounded_channel();
        let (_in_tx, in_rx) = mpsc::unbounded_channel();
        let live_stream: Arc<dyn PacketStream> = Arc::new(MockDetourPacketStream {
            peer_tx: tx,
            inbound_rx: Mutex::new(in_rx),
            closed: Arc::new(AtomicBool::new(false)),
        });

        let transport_on_ip0 = WgTransport::Detour(DetourUdpState {
            stream: Some(Arc::clone(&live_stream)),
            stream_id: 1,
            multiplexes: false,
            bound_target: Some(ip0),
            allow_v4: true,
            allow_v6: false,
        });

        let mut peer0 = PeerState::new(
            &local_priv,
            PeerConfig {
                endpoint_target: TargetAddr::Ip(ip0),
                public_key: srv0_pub,
                preshared_key: [0u8; 32],
                allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
                persistent_keepalive: UintRangeField::single(0),
                reserved: None,
            },
            &obf,
        )
        .unwrap();
        let mut peer1 = PeerState::new(
            &local_priv,
            PeerConfig {
                endpoint_target: TargetAddr::Ip(ip1),
                public_key: srv1_pub,
                preshared_key: [0u8; 32],
                allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
                persistent_keepalive: UintRangeField::single(0),
                reserved: None,
            },
            &obf,
        )
        .unwrap();

        let mut clock = Tai64nClock::new();
        let mut init0 = peer0
            .build_handshake_initiation(&local_pub, &mut clock, &obf)
            .unwrap();
        // Peer 0 has an in-flight handshake on bound ip0 with empty staged (e.g. keepalive/rekey);
        // Peer 1 is urgently waiting with staged traffic + rehandshake_on_transport.
        peer1.rehandshake_on_transport = true;
        peer1.staged.push_back(vec![0x45; 40]);

        let now = Instant::now();
        // 1. Live non-mux stream MUST NOT preempt peer0's in-flight handshake (prevents 500ms ping-pong).
        let mut peers = vec![peer0, peer1];
        assert_eq!(
            select_non_mux_switch_target(&transport_on_ip0, &peers, now),
            None
        );

        // Also symmetric: when bound to ip1 and peer1 is handshaking, peer0 (index 0) cannot preempt peer1.
        let transport_on_ip1 = WgTransport::Detour(DetourUdpState {
            stream: Some(live_stream),
            stream_id: 2,
            multiplexes: false,
            bound_target: Some(ip1),
            allow_v4: true,
            allow_v6: false,
        });
        let _ = peers[1]
            .build_handshake_initiation(&local_pub, &mut clock, &obf)
            .unwrap();
        peers[1].rehandshake_on_transport = false;
        peers[0].rehandshake_on_transport = true;
        peers[0].rehandshake_on_dns = true;
        assert_eq!(
            select_non_mux_switch_target(&transport_on_ip1, &peers, now),
            None
        );

        // 2. When peer0's queued Handshake Response arrives after stale `rehandshake_on_transport`/
        // `rehandshake_on_dns` flags were set, `consume_handshake_response` MUST clear both flags.
        let mock_srv0 = MockAwg31Server {
            server_priv: srv0_priv,
            server_pub: srv0_pub,
            client_pub: local_pub,
            psk: [0u8; 32],
            obf: AwgObfConfig::default(),
        };
        let (resp0, _, _, _) = mock_srv0.handle_initiation(&mut init0).unwrap();
        assert!(peers[0].consume_handshake_response(&local_priv, &local_mac1_key, &resp0, &obf));
        assert!(!peers[0].rehandshake_on_transport);
        assert!(!peers[0].rehandshake_on_dns);
        assert_eq!(peers[0].tick_hs_action(&transport_on_ip0, now), 0);

        // 3. Once peer0's handshake completes (`pending_hs == None`), waiting peer1 can switch cleanly!
        peers[1].pending_hs = None;
        peers[1].rehandshake_on_transport = true;
        assert_eq!(
            select_non_mux_switch_target(&transport_on_ip0, &peers, now),
            Some(ip1)
        );
    }

    #[tokio::test]
    async fn dial_failure_and_detour_close_strictly_scope_retry_budget_to_affected_peer() {
        let local_priv = [33u8; 32];
        let local_pub = PublicKey::from(&StaticSecret::from(local_priv)).to_bytes();
        let local_mac1_key = blake2s256_pair(WG_LABEL_MAC1, &local_pub);
        let srv0_priv = [34u8; 32];
        let srv0_pub = PublicKey::from(&StaticSecret::from(srv0_priv)).to_bytes();
        let srv1_pub = PublicKey::from(&StaticSecret::from([35u8; 32])).to_bytes();
        let ip_a: SocketAddr = "198.51.100.80:51820".parse().unwrap();
        let ip_a_old: SocketAddr = "198.51.100.82:51820".parse().unwrap();
        let ip_b: SocketAddr = "198.51.100.81:51820".parse().unwrap();
        let obf = AwgObfConfig::default();

        let make_peer = |pub_k: [u8; 32], addr: SocketAddr| {
            PeerState::new(
                &local_priv,
                PeerConfig {
                    endpoint_target: TargetAddr::Ip(addr),
                    public_key: pub_k,
                    preshared_key: [0u8; 32],
                    allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
                    persistent_keepalive: UintRangeField::single(0),
                    reserved: None,
                },
                &obf,
            )
            .unwrap()
        };

        // Establish a live non-expired `current` session on peer0 (rehandshake_on_transport == false)
        // and queue staged traffic on it while peer1 (`ip_b`) waits with `rehandshake_on_transport = true`.
        let mut peer0 = make_peer(srv0_pub, ip_a);
        let mut clock = Tai64nClock::new();
        let mut init0 = peer0
            .build_handshake_initiation(&local_pub, &mut clock, &obf)
            .unwrap();
        let mock_srv0 = MockAwg31Server {
            server_priv: srv0_priv,
            server_pub: srv0_pub,
            client_pub: local_pub,
            psk: [0u8; 32],
            obf: AwgObfConfig::default(),
        };
        let (resp0, _, _, _) = mock_srv0.handle_initiation(&mut init0).unwrap();
        assert!(peer0.consume_handshake_response(&local_priv, &local_mac1_key, &resp0, &obf));
        assert!(peer0.current.is_some());
        assert!(!peer0.rehandshake_on_transport);
        peer0.staged.push_back(vec![0x45; 40]);
        peer0.max_hs_attempts = 1;

        let mut peer1 = make_peer(srv1_pub, ip_b);
        peer1.rehandshake_on_transport = true;
        peer1.staged.push_back(vec![0x45; 40]);
        peer1.max_hs_attempts = 1;

        let mut peers = vec![peer0, peer1];
        let mut disconnected = WgTransport::Detour(DetourUdpState {
            stream: None,
            stream_id: 1,
            multiplexes: false,
            bound_target: None,
            allow_v4: true,
            allow_v6: false,
        });
        let mut detour_ctrl = DetourCtrlState::new();
        let dial_opts = DialOptions::default();
        let mut dns_tasks = tokio::task::JoinSet::new();
        let (snap_tx, _snap_rx) = watch::channel(Arc::new(DataPlaneSnapshot {
            transport: disconnected.clone(),
            has_reserved: false,
            any_pending_hs: false,
            peers: Vec::new(),
        }));

        // 1. Mid-dial DNS refresh: stale `ip_a_old` failure must NOT penalize either peer0 (`ip_a`)
        // or peer1 (`ip_b`).
        record_detour_dial_failure(
            "wg-scope",
            &mut disconnected,
            &mut detour_ctrl,
            &mut peers,
            &dial_opts,
            &mut dns_tasks,
            &snap_tx,
            &obf,
            Some(ip_a_old),
        );
        assert_eq!(peers[0].hs_attempts, 0);
        assert_eq!(peers[1].hs_attempts, 0);

        // 2. Failing `ip_a` charges peer0 (even though `rehandshake_on_transport == false`, since
        // `!staged.is_empty()`), exhausts peer0's staged queue while preserving its non-expired
        // `current`, and NEVER touches peer1 (`ip_b`), immediately unblocking peer1.
        record_detour_dial_failure(
            "wg-scope",
            &mut disconnected,
            &mut detour_ctrl,
            &mut peers,
            &dial_opts,
            &mut dns_tasks,
            &snap_tx,
            &obf,
            Some(ip_a),
        );
        assert_eq!(peers[0].hs_attempts, 1);
        assert_eq!(peers[1].hs_attempts, 0);

        record_detour_dial_failure(
            "wg-scope",
            &mut disconnected,
            &mut detour_ctrl,
            &mut peers,
            &dial_opts,
            &mut dns_tasks,
            &snap_tx,
            &obf,
            Some(ip_a),
        );
        assert!(peers[0].current.is_some());
        assert!(peers[0].staged.is_empty());
        assert_eq!(peers[0].hs_attempts, 0);
        assert!(peers[1].rehandshake_on_transport);
        assert_eq!(peers[1].hs_attempts, 0);
        assert_eq!(
            select_detour_dial_target(&disconnected, &peers, Instant::now()),
            Some(ip_b)
        );

        // 3. `handle_detour_closed` on stream bound to `ip_a` must NOT double-charge or cross-charge
        // peer1 (which has `pending_hs.is_some()` + `rehandshake_on_transport == true` on `ip_b`).
        let _ = peers[1]
            .build_handshake_initiation(&local_pub, &mut clock, &obf)
            .unwrap();
        peers[1].rehandshake_on_transport = true;
        peers[1].hs_attempts = 1;
        peers[1].max_hs_attempts = 1;

        let (tx, _rx) = mpsc::unbounded_channel();
        let (_in_tx, in_rx) = mpsc::unbounded_channel();
        let stream_a: Arc<dyn PacketStream> = Arc::new(MockDetourPacketStream {
            peer_tx: tx,
            inbound_rx: Mutex::new(in_rx),
            closed: Arc::new(AtomicBool::new(false)),
        });
        let mut transport_a = WgTransport::Detour(DetourUdpState {
            stream: Some(stream_a),
            stream_id: 3,
            multiplexes: false,
            bound_target: Some(ip_a),
            allow_v4: true,
            allow_v6: false,
        });
        handle_detour_closed(
            "wg-scope",
            &mut transport_a,
            &mut detour_ctrl,
            &mut peers,
            &snap_tx,
            &obf,
            3,
        );
        assert!(peers[1].pending_hs.is_some());
        assert!(peers[1].rehandshake_on_transport);
        assert_eq!(peers[1].hs_attempts, 1);
    }

    #[test]
    fn should_install_detour_stream_rejects_stale_non_mux_switch_dials() {
        let local_priv = [37u8; 32];
        let local_pub = PublicKey::from(&StaticSecret::from(local_priv)).to_bytes();
        let obf = AwgObfConfig::default();
        let a1: SocketAddr = "198.51.100.90:51820".parse().unwrap();
        let a2: SocketAddr = "198.51.100.91:51820".parse().unwrap();
        let b1: SocketAddr = "198.51.100.92:51820".parse().unwrap();
        let b2: SocketAddr = "198.51.100.93:51820".parse().unwrap();

        let make_peer = |seed: u8, addr: SocketAddr| {
            let pub_k = PublicKey::from(&StaticSecret::from([seed; 32])).to_bytes();
            PeerState::new(
                &local_priv,
                PeerConfig {
                    endpoint_target: TargetAddr::Ip(addr),
                    public_key: pub_k,
                    preshared_key: [0u8; 32],
                    allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
                    persistent_keepalive: UintRangeField::single(0),
                    reserved: None,
                },
                &obf,
            )
            .unwrap()
        };

        let (tx, _rx) = mpsc::unbounded_channel();
        let (_in_tx, in_rx) = mpsc::unbounded_channel();
        let live_stream: Arc<dyn PacketStream> = Arc::new(MockDetourPacketStream {
            peer_tx: tx,
            inbound_rx: Mutex::new(in_rx),
            closed: Arc::new(AtomicBool::new(false)),
        });
        let transport_live_a1 = WgTransport::Detour(DetourUdpState {
            stream: Some(live_stream),
            stream_id: 5,
            multiplexes: false,
            bound_target: Some(a1),
            allow_v4: true,
            allow_v6: false,
        });
        let now = Instant::now();

        // 1. Delayed handshake response on A1 established peer0 (cleared pending_hs/staged/rehandshake
        // and roamed back to A1) before stale in-flight dial to A2 finished: MUST NOT replace stream_A1.
        let mut peer0 = make_peer(71, a1);
        peer0.resolved_addrs = vec![a1, a2];
        peer0.addr_idx = 0;
        assert!(!should_install_detour_stream(
            &transport_live_a1,
            std::slice::from_ref(&peer0),
            false,
            true,
            false,
            Some(a2),
            now,
        ));

        // 2. Multi-peer DNS refresh B1 -> B2 during in-flight switch dial to B1: MUST NOT replace
        // live stream_A1 with obsolete B1, and follow-up selection picks B2.
        let mut peer1 = make_peer(72, b2);
        peer1.staged.push_back(vec![0x45; 40]);
        let peers = vec![peer0, peer1];
        assert!(!should_install_detour_stream(
            &transport_live_a1,
            &peers,
            false,
            true,
            false,
            Some(b1),
            now,
        ));
        assert_eq!(
            select_non_mux_switch_target(&transport_live_a1, &peers, now),
            Some(b2)
        );
        // A valid completed switch dial to B2 IS accepted.
        assert!(should_install_detour_stream(
            &transport_live_a1,
            &peers,
            false,
            true,
            false,
            Some(b2),
            now,
        ));

        // 3. While peer0 has an in-flight handshake on live A1, even a switch dial to B2 is deferred.
        let mut peers_hs = peers;
        let mut clock = Tai64nClock::new();
        let _ = peers_hs[0]
            .build_handshake_initiation(&local_pub, &mut clock, &obf)
            .unwrap();
        assert!(!should_install_detour_stream(
            &transport_live_a1,
            &peers_hs,
            false,
            true,
            false,
            Some(b2),
            now,
        ));

        // 4. Disconnected non-mux detour with DNS moving B1 -> B2 rejects obsolete B1 stream too.
        let disconnected = WgTransport::Detour(DetourUdpState {
            stream: None,
            stream_id: 6,
            multiplexes: false,
            bound_target: None,
            allow_v4: true,
            allow_v6: false,
        });
        assert!(!should_install_detour_stream(
            &disconnected,
            &peers_hs,
            false,
            true,
            false,
            Some(b1),
            now,
        ));
        assert!(should_install_detour_stream(
            &disconnected,
            &peers_hs,
            false,
            true,
            false,
            Some(b2),
            now,
        ));
    }

    #[test]
    fn non_mux_disconnected_target_selection_never_falls_back_to_idle_peer() {
        let local_priv = [39u8; 32];
        let obf = AwgObfConfig::default();
        let idle_ip: SocketAddr = "198.51.100.99:51820".parse().unwrap();

        let make_peer = |seed: u8, target: TargetAddr| {
            let pub_k = PublicKey::from(&StaticSecret::from([seed; 32])).to_bytes();
            PeerState::new(
                &local_priv,
                PeerConfig {
                    endpoint_target: target,
                    public_key: pub_k,
                    preshared_key: [0u8; 32],
                    allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
                    persistent_keepalive: UintRangeField::single(0),
                    reserved: None,
                },
                &obf,
            )
            .unwrap()
        };

        // Peer 0 is waiting on an unresolved domain; Peer 1 is completely idle with a resolved IPv4.
        let mut peer0_waiting_unresolved = make_peer(
            81,
            TargetAddr::Domain("unresolved.example.test".into(), 51820),
        );
        peer0_waiting_unresolved.staged.push_back(vec![0x45; 40]);
        let peer1_idle_v4 = make_peer(82, TargetAddr::Ip(idle_ip));
        let peers = vec![peer0_waiting_unresolved, peer1_idle_v4];
        let now = Instant::now();

        let disconnected_non_mux = WgTransport::Detour(DetourUdpState {
            stream: None,
            stream_id: 1,
            multiplexes: false,
            bound_target: None,
            allow_v4: true,
            allow_v6: false,
        });
        assert_eq!(
            select_detour_dial_target(&disconnected_non_mux, &peers, now),
            None
        );
        assert!(!should_install_detour_stream(
            &disconnected_non_mux,
            &peers,
            false,
            true,
            false,
            Some(idle_ip),
            now,
        ));

        // Multiplexing detour also MUST NOT fall back to an idle IPv4 peer while only an
        // unresolved (or IPv6-only) domain peer is waiting, otherwise it would eagerly dial and
        // latch an IPv4-only mux stream before DNS resolves or before Selector switches to IPv6.
        let disconnected_mux = WgTransport::Detour(DetourUdpState {
            stream: None,
            stream_id: 1,
            multiplexes: true,
            bound_target: None,
            allow_v4: true,
            allow_v6: false,
        });
        assert_eq!(
            select_detour_dial_target(&disconnected_mux, &peers, now),
            None
        );
        assert!(!should_install_detour_stream(
            &disconnected_mux,
            &peers,
            true,
            true,
            false,
            Some(idle_ip),
            now,
        ));
    }

    #[test]
    fn disconnected_detour_refreshes_dynamic_caps_and_non_mux_switch_scans_past_bound_peer() {
        let local_priv = [41u8; 32];
        let obf = AwgObfConfig::default();
        let ip0: SocketAddr = "198.51.100.101:51820".parse().unwrap();
        let ip1: SocketAddr = "198.51.100.102:51820".parse().unwrap();
        let ip_v6: SocketAddr = "[2001:db8::55]:51820".parse().unwrap();

        let make_peer = |seed: u8, addr: SocketAddr| {
            let pub_k = PublicKey::from(&StaticSecret::from([seed; 32])).to_bytes();
            PeerState::new(
                &local_priv,
                PeerConfig {
                    endpoint_target: TargetAddr::Ip(addr),
                    public_key: pub_k,
                    preshared_key: [0u8; 32],
                    allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
                    persistent_keepalive: UintRangeField::single(0),
                    reserved: None,
                },
                &obf,
            )
            .unwrap()
        };

        // 1. Disconnected detour initially cached stale `(multiplexes=true, allow_v6=false)` from a
        // selector's prior member; after switching to a non-mux dual-stack outbound, refreshing
        // capabilities updates `multiplexes=false, allow_v6=true` so IPv6 peer becomes selectable.
        let (nomux_ob, _srv_rx) = MockUdpDetourOutbound::new("sel-member", false);
        let mut reg_map = std::collections::HashMap::new();
        reg_map.insert(
            "sel-member".to_string(),
            Arc::clone(&nomux_ob) as awgm_proto::OutboundRef,
        );
        let dial_opts = DialOptions {
            detour: Some(crate::direct::DetourTarget {
                tag: "sel-member".to_string(),
                registry: Arc::new(StdRwLock::new(reg_map)),
            }),
            ..Default::default()
        };
        let mut transport = WgTransport::Detour(DetourUdpState {
            stream: None,
            stream_id: 1,
            multiplexes: true,
            bound_target: None,
            allow_v4: true,
            allow_v6: false,
        });
        let mut peer_v6 = make_peer(91, ip_v6);
        peer_v6.staged.push_back(vec![0x60; 48]);
        assert_eq!(peer_v6.current_addr(&transport), None);

        assert!(transport.refresh_disconnected_detour_caps(&dial_opts));
        assert_eq!(peer_v6.current_addr(&transport), Some(ip_v6));
        assert_eq!(
            select_detour_dial_target(&transport, std::slice::from_ref(&peer_v6), Instant::now()),
            Some(ip_v6)
        );

        // 2. Non-mux switch target scan skips Peer 0 on `bound_target` (even if `staged` is non-empty
        // without an active handshake/rekey) and finds secondary Peer 1 waiting on `ip1`.
        let (tx, _rx) = mpsc::unbounded_channel();
        let (_in_tx, in_rx) = mpsc::unbounded_channel();
        let live_stream: Arc<dyn PacketStream> = Arc::new(MockDetourPacketStream {
            peer_tx: tx,
            inbound_rx: Mutex::new(in_rx),
            closed: Arc::new(AtomicBool::new(false)),
        });
        let live_non_mux = WgTransport::Detour(DetourUdpState {
            stream: Some(live_stream),
            stream_id: 4,
            multiplexes: false,
            bound_target: Some(ip0),
            allow_v4: true,
            allow_v6: true,
        });
        let mut peer0 = make_peer(92, ip0);
        peer0.staged.push_back(vec![0x45; 40]);
        let mut peer1 = make_peer(93, ip1);
        peer1.staged.push_back(vec![0x45; 40]);
        let peers = vec![peer0, peer1];
        assert_eq!(
            select_non_mux_switch_target(&live_non_mux, &peers, Instant::now()),
            Some(ip1)
        );

        // 3. `resolve_detour_src_addr` prefers non-mux `bound_target` for domain replies.
        let snap = DataPlaneSnapshot {
            transport: live_non_mux,
            has_reserved: false,
            any_pending_hs: false,
            peers: Vec::new(),
        };
        assert_eq!(
            resolve_detour_src_addr(TargetAddr::Domain("relay.example".into(), 51820), &snap),
            Some(ip0)
        );
    }

    #[tokio::test]
    async fn sync_junk_non_fatal_send_error_still_emits_handshake_initiation() {
        struct OversizeRejectPacketStream {
            sent: Arc<StdMutex<Vec<Vec<u8>>>>,
        }
        impl PacketStream for OversizeRejectPacketStream {
            fn send_to<'a>(
                &'a self,
                data: &'a [u8],
                _target: &'a TargetAddr,
            ) -> awgm_proto::BoxFuture<'a, std::io::Result<usize>> {
                let data = data.to_vec();
                let sent = Arc::clone(&self.sent);
                Box::pin(async move {
                    if data.len() > 200 {
                        // Non-fatal per-packet oversize error (like EMSGSIZE / InvalidInput)
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "junk packet exceeds path MTU",
                        ));
                    }
                    let n = data.len();
                    sent.lock().unwrap().push(data);
                    Ok(n)
                })
            }
            fn recv_from<'a>(
                &'a self,
                _buf: &'a mut [u8],
            ) -> awgm_proto::BoxFuture<'a, std::io::Result<(usize, TargetAddr)>> {
                Box::pin(std::future::pending())
            }
        }

        let local_priv = [43u8; 32];
        let local_pub = PublicKey::from(&StaticSecret::from(local_priv)).to_bytes();
        let srv_pub = PublicKey::from(&StaticSecret::from([44u8; 32])).to_bytes();
        let peer_addr: SocketAddr = "198.51.100.120:51820".parse().unwrap();
        let obf = AwgObfConfig {
            jc: 2,
            jmin: 400,
            jmax: 400,
            ..Default::default()
        };

        let sent = Arc::new(StdMutex::new(Vec::new()));
        let stream: Arc<dyn PacketStream> = Arc::new(OversizeRejectPacketStream {
            sent: Arc::clone(&sent),
        });
        let mut transport = WgTransport::Detour(DetourUdpState {
            stream: Some(stream),
            stream_id: 1,
            multiplexes: true,
            bound_target: None,
            allow_v4: true,
            allow_v6: false,
        });
        let mut detour_ctrl = DetourCtrlState::new();
        let peer = PeerState::new(
            &local_priv,
            PeerConfig {
                endpoint_target: TargetAddr::Ip(peer_addr),
                public_key: srv_pub,
                preshared_key: [0u8; 32],
                allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
                persistent_keepalive: UintRangeField::single(0),
                reserved: None,
            },
            &obf,
        )
        .unwrap();
        let mut peers = vec![peer];
        let dial_opts = DialOptions::default();
        let mut clock = Tai64nClock::new();
        let cps_counter = AtomicU32::new(0);
        let mut dns_tasks = tokio::task::JoinSet::new();
        let mut hs_emit_tasks = tokio::task::JoinSet::new();
        let (snap_tx, _snap_rx) = watch::channel(Arc::new(DataPlaneSnapshot {
            transport: transport.clone(),
            has_reserved: false,
            any_pending_hs: false,
            peers: Vec::new(),
        }));

        initiate_peer_handshake(
            "awg-junk-mtu",
            &mut transport,
            &mut detour_ctrl,
            0,
            &mut peers,
            &local_pub,
            &obf,
            &dial_opts,
            &mut clock,
            &cps_counter,
            &mut dns_tasks,
            &mut hs_emit_tasks,
            &snap_tx,
        )
        .await
        .unwrap();

        // Both 400-byte junk packets failed non-fatally, yet the 148-byte handshake initiation
        // MUST still be transmitted and the detour stream MUST remain open.
        assert!(transport.is_ready_for(peer_addr));
        let sent_pkts = sent.lock().unwrap();
        assert_eq!(sent_pkts.len(), 1);
        assert_eq!(sent_pkts[0].len(), MSG_INITIATION_SIZE);
    }

    #[tokio::test]
    async fn mux_detour_refuses_incompatible_address_family_dial_and_install() {
        let local_priv = [45u8; 32];
        let obf = AwgObfConfig::default();
        let ip_v6: SocketAddr = "[2001:db8::99]:51820".parse().unwrap();
        let ip_v4: SocketAddr = "198.51.100.130:51820".parse().unwrap();
        let pub_v6 = PublicKey::from(&StaticSecret::from([46u8; 32])).to_bytes();

        let (mux_ob, _srv_rx) = MockUdpDetourOutbound::new("warp-v4", true);
        let mut reg_map = std::collections::HashMap::new();
        reg_map.insert(
            "warp-v4".to_string(),
            Arc::clone(&mux_ob) as awgm_proto::OutboundRef,
        );
        // Simulate an IPv4-only L3 detour (note: MockUdpDetourOutbound is non-L3, so set transport
        // explicitly for `should_install_detour_stream` and check `schedule_detour_dial` with
        // no resolved compatible address).
        let mut peer_v6 = PeerState::new(
            &local_priv,
            PeerConfig {
                endpoint_target: TargetAddr::Ip(ip_v6),
                public_key: pub_v6,
                preshared_key: [0u8; 32],
                allowed_ips: vec!["::/0".parse().unwrap()],
                persistent_keepalive: UintRangeField::single(0),
                reserved: None,
            },
            &obf,
        )
        .unwrap();
        peer_v6.staged.push_back(vec![0x60; 48]);
        let mut peers = vec![peer_v6];
        let now = Instant::now();

        let mut transport_v4_only = WgTransport::Detour(DetourUdpState {
            stream: None,
            stream_id: 1,
            multiplexes: true,
            bound_target: None,
            allow_v4: true,
            allow_v6: false,
        });

        // 1. Disconnected mux stream that only supports IPv4 MUST NOT install when only IPv6 peers exist.
        assert!(!should_install_detour_stream(
            &transport_v4_only,
            &peers,
            true,
            true,
            false,
            None,
            now,
        ));
        // Once the detour provides IPv6 (`allow_v6 = true`), installation succeeds.
        assert!(should_install_detour_stream(
            &transport_v4_only,
            &peers,
            true,
            true,
            true,
            None,
            now,
        ));

        // 2. `schedule_detour_dial` with `resolved_addr == None` on mux MUST NOT dial an
        // incompatible detour (no `detour` in dial_opts keeps transport caps untouched; check
        // also with a real L3 IPv4-only wrapper!).
        struct V4OnlyL3Detour(Arc<MockUdpDetourOutbound>);
        impl awgm_proto::Outbound for V4OnlyL3Detour {
            fn tag(&self) -> &str {
                self.0.tag()
            }
            fn kind(&self) -> &'static str {
                "MASQUE-H3"
            }
            fn supports_udp(&self) -> bool {
                true
            }
            fn supports_l3(&self) -> bool {
                true
            }
            fn l3_families(&self) -> (bool, bool) {
                (true, false)
            }
            fn udp_multiplexes_targets(&self) -> bool {
                true
            }
            fn dial_tcp<'a>(&'a self, t: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
                self.0.dial_tcp(t)
            }
            fn dial_udp<'a>(
                &'a self,
                t: &'a TargetAddr,
            ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
                self.0.dial_udp(t)
            }
        }
        let mut reg_v4 = std::collections::HashMap::new();
        reg_v4.insert(
            "warp-v4".to_string(),
            Arc::new(V4OnlyL3Detour(mux_ob)) as awgm_proto::OutboundRef,
        );
        let dial_opts = DialOptions {
            detour: Some(crate::direct::DetourTarget {
                tag: "warp-v4".to_string(),
                registry: Arc::new(StdRwLock::new(reg_v4)),
            }),
            ..Default::default()
        };
        let mut detour_ctrl = DetourCtrlState::new();
        let mut dns_tasks = tokio::task::JoinSet::new();
        schedule_detour_dial(
            &mut transport_v4_only,
            &mut detour_ctrl,
            &mut peers,
            &dial_opts,
            &mut dns_tasks,
            false,
        );
        assert!(
            !detour_ctrl.in_flight,
            "mux IPv4-only detour must not dial when only IPv6 peers exist"
        );

        // 3. Switching a live IPv4 non-mux stream to an IPv6-only mux stream is rejected while
        // a peer on `det.bound_target` is actively handshaking, and accepted once no peer is
        // handshaking on `bound_target` and an IPv6 peer urgently needs the new detour.
        let (tx, _rx) = mpsc::unbounded_channel();
        let (_in_tx, in_rx) = mpsc::unbounded_channel();
        let live_v4_stream: Arc<dyn PacketStream> = Arc::new(MockDetourPacketStream {
            peer_tx: tx,
            inbound_rx: Mutex::new(in_rx),
            closed: Arc::new(AtomicBool::new(false)),
        });
        let live_non_mux_v4 = WgTransport::Detour(DetourUdpState {
            stream: Some(live_v4_stream),
            stream_id: 2,
            multiplexes: false,
            bound_target: Some(ip_v4),
            allow_v4: true,
            allow_v6: false,
        });
        let mut peer_v4_hs = PeerState::new(
            &local_priv,
            PeerConfig {
                endpoint_target: TargetAddr::Ip(ip_v4),
                public_key: PublicKey::from(&StaticSecret::from([47u8; 32])).to_bytes(),
                preshared_key: [0u8; 32],
                allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
                persistent_keepalive: UintRangeField::single(0),
                reserved: None,
            },
            &obf,
        )
        .unwrap();
        let local_pub = PublicKey::from(&StaticSecret::from(local_priv)).to_bytes();
        let mut clock = Tai64nClock::new();
        let _ = peer_v4_hs
            .build_handshake_initiation(&local_pub, &mut clock, &obf)
            .unwrap();
        peers.insert(0, peer_v4_hs);
        assert!(!should_install_detour_stream(
            &live_non_mux_v4,
            &peers,
            true,
            false,
            true,
            Some(ip_v6),
            now,
        ));
        peers.remove(0);
        assert!(should_install_detour_stream(
            &live_non_mux_v4,
            &peers,
            true,
            false,
            true,
            Some(ip_v6),
            now,
        ));
    }

    #[tokio::test]
    async fn idle_v4_peer_never_latches_v4_only_mux_detour_for_active_v6_peer() {
        let local_priv = [47u8; 32];
        let obf = AwgObfConfig::default();
        let ip_v4: SocketAddr = "198.51.100.140:51820".parse().unwrap();
        let ip_v6: SocketAddr = "[2001:db8::140]:51820".parse().unwrap();
        let pub_v4 = PublicKey::from(&StaticSecret::from([48u8; 32])).to_bytes();
        let pub_v6 = PublicKey::from(&StaticSecret::from([49u8; 32])).to_bytes();

        let peer0_idle_v4 = PeerState::new(
            &local_priv,
            PeerConfig {
                endpoint_target: TargetAddr::Ip(ip_v4),
                public_key: pub_v4,
                preshared_key: [0u8; 32],
                allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
                persistent_keepalive: UintRangeField::single(0),
                reserved: None,
            },
            &obf,
        )
        .unwrap();
        let mut peer1_active_v6 = PeerState::new(
            &local_priv,
            PeerConfig {
                endpoint_target: TargetAddr::Ip(ip_v6),
                public_key: pub_v6,
                preshared_key: [0u8; 32],
                allowed_ips: vec!["::/0".parse().unwrap()],
                persistent_keepalive: UintRangeField::single(0),
                reserved: None,
            },
            &obf,
        )
        .unwrap();
        peer1_active_v6.staged.push_back(vec![0x60; 48]);
        peer1_active_v6.rehandshake_on_transport = true;
        peer1_active_v6.max_hs_attempts = 1;
        let mut peers = vec![peer0_idle_v4, peer1_active_v6];
        let now = Instant::now();

        let mut transport_v4_mux = WgTransport::Detour(DetourUdpState {
            stream: None,
            stream_id: 1,
            multiplexes: true,
            bound_target: None,
            allow_v4: true,
            allow_v6: false,
        });

        // 1. Idle IPv4 peer must NOT be chosen to dial or install an IPv4-only mux detour
        // when only an IPv6 peer is active/waiting.
        assert_eq!(
            select_detour_dial_target(&transport_v4_mux, &peers, now),
            None
        );
        assert!(!should_install_detour_stream(
            &transport_v4_mux,
            &peers,
            true,
            true,
            false,
            Some(ip_v4),
            now,
        ));

        let (tx, _rx) = mpsc::unbounded_channel();
        let (_in_tx, in_rx) = mpsc::unbounded_channel();
        let live_v4_stream: Arc<dyn PacketStream> = Arc::new(MockDetourPacketStream {
            peer_tx: tx,
            inbound_rx: Mutex::new(in_rx),
            closed: Arc::new(AtomicBool::new(false)),
        });
        let live_non_mux_v4 = WgTransport::Detour(DetourUdpState {
            stream: Some(live_v4_stream),
            stream_id: 2,
            multiplexes: false,
            bound_target: Some(ip_v4),
            allow_v4: true,
            allow_v6: false,
        });
        assert!(!should_install_detour_stream(
            &live_non_mux_v4,
            &peers,
            true,
            true,
            false,
            Some(ip_v4),
            now,
        ));

        // 2. `schedule_detour_dial` with a real IPv4-only mux L3 detour must not dial, and
        // IPv4 mux dial failures must not charge/exhaust the family-incompatible IPv6 peer.
        let (mux_ob, _srv_rx) = MockUdpDetourOutbound::new("warp-sel", true);
        let allow_v6 = Arc::new(AtomicBool::new(false));
        struct SwitchableL3Detour {
            inner: Arc<MockUdpDetourOutbound>,
            allow_v6: Arc<AtomicBool>,
        }
        impl awgm_proto::Outbound for SwitchableL3Detour {
            fn tag(&self) -> &str {
                self.inner.tag()
            }
            fn kind(&self) -> &'static str {
                "MASQUE-H3"
            }
            fn supports_udp(&self) -> bool {
                true
            }
            fn supports_l3(&self) -> bool {
                true
            }
            fn l3_families(&self) -> (bool, bool) {
                (true, self.allow_v6.load(Ordering::Acquire))
            }
            fn udp_multiplexes_targets(&self) -> bool {
                self.inner.multiplexes
            }
            fn dial_tcp<'a>(&'a self, t: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
                self.inner.dial_tcp(t)
            }
            fn dial_udp<'a>(
                &'a self,
                t: &'a TargetAddr,
            ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
                self.inner.dial_udp(t)
            }
        }
        let mut reg = std::collections::HashMap::new();
        reg.insert(
            "warp-sel".to_string(),
            Arc::new(SwitchableL3Detour {
                inner: Arc::clone(&mux_ob),
                allow_v6: Arc::clone(&allow_v6),
            }) as awgm_proto::OutboundRef,
        );
        let dial_opts = DialOptions {
            detour: Some(crate::direct::DetourTarget {
                tag: "warp-sel".to_string(),
                registry: Arc::new(StdRwLock::new(reg)),
            }),
            ..Default::default()
        };
        let mut detour_ctrl = DetourCtrlState::new();
        let mut dns_tasks = tokio::task::JoinSet::new();
        schedule_detour_dial(
            &mut transport_v4_mux,
            &mut detour_ctrl,
            &mut peers,
            &dial_opts,
            &mut dns_tasks,
            false,
        );
        assert!(
            !detour_ctrl.in_flight,
            "idle IPv4 peer must not trigger dial of IPv4-only mux detour"
        );

        let (snap_tx, _snap_rx) = watch::channel(Arc::new(DataPlaneSnapshot {
            transport: transport_v4_mux.clone(),
            has_reserved: false,
            any_pending_hs: false,
            peers: Vec::new(),
        }));
        for _ in 0..3 {
            record_detour_dial_failure(
                "wg-mux-v4",
                &mut transport_v4_mux,
                &mut detour_ctrl,
                &mut peers,
                &dial_opts,
                &mut dns_tasks,
                &snap_tx,
                &obf,
                Some(ip_v4),
            );
        }
        assert_eq!(peers[1].hs_attempts, 0);
        assert!(peers[1].rehandshake_on_transport);
        assert_eq!(peers[1].staged.len(), 1);

        // 3. Once the Selector switches to a dual-stack member (`allow_v6 = true`), the IPv6 peer
        // is immediately selectable and installable.
        allow_v6.store(true, Ordering::Release);
        assert!(transport_v4_mux.refresh_disconnected_detour_caps(&dial_opts));
        assert_eq!(
            select_detour_dial_target(&transport_v4_mux, &peers, now),
            Some(ip_v6)
        );
        assert!(should_install_detour_stream(
            &transport_v4_mux,
            &peers,
            true,
            true,
            true,
            Some(ip_v6),
            now,
        ));
    }

    #[tokio::test]
    async fn incompatible_ip_literal_rehandshake_recovers_after_selector_family_switch() {
        let local_priv = [51u8; 32];
        let local_pub = PublicKey::from(&StaticSecret::from(local_priv)).to_bytes();
        let srv_pub = PublicKey::from(&StaticSecret::from([52u8; 32])).to_bytes();
        let ip_v4: SocketAddr = "198.51.100.141:51820".parse().unwrap();
        let ip_v6: SocketAddr = "[2001:db8::141]:51820".parse().unwrap();
        let obf = AwgObfConfig::default();

        // 1. Unit check: `queue_rehandshake_for_unavailable_addr` routes `TargetAddr::Ip` to
        // `rehandshake_on_transport` (never `rehandshake_on_dns`) and spawns zero DNS tasks.
        let mut ip_peer = PeerState::new(
            &local_priv,
            PeerConfig {
                endpoint_target: TargetAddr::Ip(ip_v6),
                public_key: srv_pub,
                preshared_key: [0u8; 32],
                allowed_ips: vec!["::/0".parse().unwrap()],
                persistent_keepalive: UintRangeField::single(0),
                reserved: None,
            },
            &obf,
        )
        .unwrap();
        let mut dom_peer = PeerState::new(
            &local_priv,
            PeerConfig {
                endpoint_target: TargetAddr::Domain("wg-v6.example.test".into(), 51820),
                public_key: srv_pub,
                preshared_key: [0u8; 32],
                allowed_ips: vec!["::/0".parse().unwrap()],
                persistent_keepalive: UintRangeField::single(0),
                reserved: None,
            },
            &obf,
        )
        .unwrap();
        let mut dns_tasks = tokio::task::JoinSet::new();
        let empty_opts = DialOptions::default();
        queue_rehandshake_for_unavailable_addr(
            0,
            &mut ip_peer,
            true,
            true,
            &empty_opts,
            &mut dns_tasks,
            true,
        );
        assert!(ip_peer.rehandshake_on_transport);
        assert!(!ip_peer.rehandshake_on_dns);
        assert!(dns_tasks.is_empty());

        schedule_peer_dns(0, &mut ip_peer, &empty_opts, &mut dns_tasks);
        assert!(dns_tasks.is_empty());

        queue_rehandshake_for_unavailable_addr(
            1,
            &mut dom_peer,
            true,
            false,
            &empty_opts,
            &mut dns_tasks,
            false,
        );
        assert!(dom_peer.rehandshake_on_dns);
        assert!(!dom_peer.rehandshake_on_transport);

        // 2. End-to-end `run_wg_control`: active IPv4 peer swapped to an IPv6 literal while the
        // Selector is on an IPv4-only non-mux detour, followed by a `net_change` while IPv4-only;
        // both MUST automatically dial and emit Handshake Initiation once IPv6 is enabled.
        let (mock_ob, mut srv_rx) = MockUdpDetourOutbound::new("sel-family", false);
        let allow_v6 = Arc::new(AtomicBool::new(false));
        struct SwitchableNonMuxL3 {
            inner: Arc<MockUdpDetourOutbound>,
            allow_v6: Arc<AtomicBool>,
        }
        impl awgm_proto::Outbound for SwitchableNonMuxL3 {
            fn tag(&self) -> &str {
                self.inner.tag()
            }
            fn kind(&self) -> &'static str {
                "MASQUE-H3"
            }
            fn supports_udp(&self) -> bool {
                true
            }
            fn supports_l3(&self) -> bool {
                true
            }
            fn l3_families(&self) -> (bool, bool) {
                (true, self.allow_v6.load(Ordering::Acquire))
            }
            fn udp_multiplexes_targets(&self) -> bool {
                false
            }
            fn dial_tcp<'a>(&'a self, t: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
                self.inner.dial_tcp(t)
            }
            fn dial_udp<'a>(
                &'a self,
                t: &'a TargetAddr,
            ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
                self.inner.dial_udp(t)
            }
        }
        let mut reg = std::collections::HashMap::new();
        reg.insert(
            "sel-family".to_string(),
            Arc::new(SwitchableNonMuxL3 {
                inner: Arc::clone(&mock_ob),
                allow_v6: Arc::clone(&allow_v6),
            }) as awgm_proto::OutboundRef,
        );
        let dial_opts = DialOptions {
            detour: Some(crate::direct::DetourTarget {
                tag: "sel-family".to_string(),
                registry: Arc::new(StdRwLock::new(reg)),
            }),
            ..Default::default()
        };

        let peer0_v4_cfg = PeerConfig {
            endpoint_target: TargetAddr::Ip(ip_v4),
            public_key: srv_pub,
            preshared_key: [0u8; 32],
            allowed_ips: vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()],
            persistent_keepalive: UintRangeField::single(0),
            reserved: None,
        };
        let mut peer0 = PeerState::new(&local_priv, peer0_v4_cfg.clone(), &obf).unwrap();
        // Mark Peer 0 active before swap without triggering an immediate IPv4 dial.
        peer0.rehandshake_on_transport = true;
        let shared_peers = Arc::new(StdRwLock::new(vec![peer0_v4_cfg]));
        let transport = WgTransport::disconnected_detour(&dial_opts);
        let (snap_tx, _snap_rx) = watch::channel(Arc::new(DataPlaneSnapshot {
            transport: transport.clone(),
            has_reserved: false,
            any_pending_hs: false,
            peers: Vec::new(),
        }));
        let (_stage_tx, stage_rx) = mpsc::channel(16);
        let (_ctrl_tx, ctrl_rx) = mpsc::channel(16);
        let net_epoch = Arc::new(AtomicU32::new(0));
        let swap_epoch = Arc::new(AtomicU32::new(1));
        let net_change = Arc::new(Notify::new());

        // Swap Peer 0 to IPv6 literal BEFORE starting control loop so the very first wake hits
        // the `swapped && !net_changed` branch while `allow_v6 == false`.
        {
            let mut guard = shared_peers.write().unwrap();
            guard[0].endpoint_target = TargetAddr::Ip(ip_v6);
        }

        let ctrl_handle = tokio::spawn(run_wg_control(
            "wg-swap-v6".to_string(),
            Zeroizing::new(local_priv),
            local_pub,
            1220,
            obf,
            dial_opts,
            transport,
            vec![peer0],
            Arc::clone(&shared_peers),
            snap_tx,
            stage_rx,
            ctrl_rx,
            Arc::clone(&net_epoch),
            Arc::clone(&swap_epoch),
            Arc::clone(&net_change),
            0,
            0,
            Instant::now(),
            Arc::new(CoarseClock::new(Instant::now())),
        ));

        // Give the control loop time to process the swap while IPv6 is disabled.
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(mock_ob.dial_count.load(Ordering::Acquire), 0);

        // Switch Selector to dual-stack -> control loop must automatically dial & handshake to IPv6.
        allow_v6.store(true, Ordering::Release);
        let (_, pkt1, dst1) = tokio::time::timeout(Duration::from_secs(3), srv_rx.recv())
            .await
            .expect("timed out waiting for swap-triggered IPv6 handshake after Selector switch")
            .expect("server channel closed");
        assert_eq!(dst1, TargetAddr::Ip(ip_v6));
        assert_eq!(pkt1.len(), MSG_INITIATION_SIZE);
        let dials_after_swap = mock_ob.dial_count.load(Ordering::Acquire);
        assert!(dials_after_swap >= 1);

        // Now switch Selector back to IPv4-only and trigger a `net_change` while peer is active.
        allow_v6.store(false, Ordering::Release);
        net_epoch.fetch_add(1, Ordering::Release);
        net_change.notify_waiters();
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(mock_ob.dial_count.load(Ordering::Acquire), dials_after_swap);

        // Switch Selector back to dual-stack -> control loop must automatically redial & rehandshake.
        allow_v6.store(true, Ordering::Release);
        let (_, pkt2, dst2) = tokio::time::timeout(Duration::from_secs(3), srv_rx.recv())
            .await
            .expect("timed out waiting for net_change IPv6 rehandshake after Selector switch")
            .expect("server channel closed");
        assert_eq!(dst2, TargetAddr::Ip(ip_v6));
        assert_eq!(pkt2.len(), MSG_INITIATION_SIZE);
        assert!(mock_ob.dial_count.load(Ordering::Acquire) > dials_after_swap);

        ctrl_handle.abort();
    }

    #[tokio::test]
    async fn active_v6_domain_peer_and_idle_v4_peer_never_latch_v4_only_mux_detour() {
        let local_priv = [53u8; 32];
        let obf = AwgObfConfig::default();
        let ip_v4: SocketAddr = "198.51.100.142:51820".parse().unwrap();
        let ip_v6: SocketAddr = "[2001:db8::142]:51820".parse().unwrap();
        let pub_v4 = PublicKey::from(&StaticSecret::from([54u8; 32])).to_bytes();
        let pub_v6 = PublicKey::from(&StaticSecret::from([55u8; 32])).to_bytes();

        // Peer 0: idle IPv4 literal; Peer 1: active IPv6-only domain peer (unresolved because
        // IPv4-only detour filters out AAAA records, leaving `resolved_addrs` empty).
        let peer0_idle_v4 = PeerState::new(
            &local_priv,
            PeerConfig {
                endpoint_target: TargetAddr::Ip(ip_v4),
                public_key: pub_v4,
                preshared_key: [0u8; 32],
                allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
                persistent_keepalive: UintRangeField::single(0),
                reserved: None,
            },
            &obf,
        )
        .unwrap();
        let mut peer1_v6_domain = PeerState::new(
            &local_priv,
            PeerConfig {
                endpoint_target: TargetAddr::Domain("v6only.example.test".into(), 51820),
                public_key: pub_v6,
                preshared_key: [0u8; 32],
                allowed_ips: vec!["::/0".parse().unwrap()],
                persistent_keepalive: UintRangeField::single(0),
                reserved: None,
            },
            &obf,
        )
        .unwrap();
        peer1_v6_domain.staged.push_back(vec![0x60; 48]);
        peer1_v6_domain.max_hs_attempts = 1;
        let mut peers = vec![peer0_idle_v4, peer1_v6_domain];
        let now = Instant::now();

        let mut transport_v4_mux = WgTransport::Detour(DetourUdpState {
            stream: None,
            stream_id: 1,
            multiplexes: true,
            bound_target: None,
            allow_v4: true,
            allow_v6: false,
        });

        // Must NOT dial or install via idle IPv4 Peer 0 while Peer 1 is an unresolved domain.
        assert_eq!(
            select_detour_dial_target(&transport_v4_mux, &peers, now),
            None
        );
        assert!(!should_install_detour_stream(
            &transport_v4_mux,
            &peers,
            true,
            true,
            false,
            Some(ip_v4),
            now,
        ));

        // Mux dial failures while Peer 1 has no compatible resolved address must not charge it.
        let mut detour_ctrl = DetourCtrlState::new();
        let mut dns_tasks = tokio::task::JoinSet::new();
        let dial_opts = DialOptions::default();
        let (snap_tx, _snap_rx) = watch::channel(Arc::new(DataPlaneSnapshot {
            transport: transport_v4_mux.clone(),
            has_reserved: false,
            any_pending_hs: false,
            peers: Vec::new(),
        }));
        for _ in 0..3 {
            record_detour_dial_failure(
                "wg-dom-v6",
                &mut transport_v4_mux,
                &mut detour_ctrl,
                &mut peers,
                &dial_opts,
                &mut dns_tasks,
                &snap_tx,
                &obf,
                Some(ip_v4),
            );
        }
        assert_eq!(peers[1].hs_attempts, 0);
        assert_eq!(peers[1].staged.len(), 1);

        // Once Selector exposes IPv6 (`allow_v6 = true`) and DNS populates AAAA, Peer 1 is
        // immediately selected and installable.
        if let WgTransport::Detour(det) = &mut transport_v4_mux {
            det.allow_v6 = true;
        }
        peers[1].resolved_addrs = vec![ip_v6];
        assert_eq!(
            select_detour_dial_target(&transport_v4_mux, &peers, now),
            Some(ip_v6)
        );
        assert!(should_install_detour_stream(
            &transport_v4_mux,
            &peers,
            true,
            true,
            true,
            Some(ip_v6),
            now,
        ));
    }

    #[tokio::test]
    async fn detour_udp_families_handles_autogroup_direct_selector_and_reactive_failover() {
        struct V4OnlyPacketStream;
        impl PacketStream for V4OnlyPacketStream {
            fn addr_families(&self) -> (bool, bool) {
                (true, false)
            }
            fn send_to<'a>(
                &'a self,
                _data: &'a [u8],
                _target: &'a TargetAddr,
            ) -> BoxFuture<'a, std::io::Result<usize>> {
                Box::pin(async { Ok(0) })
            }
            fn recv_from<'a>(
                &'a self,
                _buf: &'a mut [u8],
            ) -> BoxFuture<'a, std::io::Result<(usize, TargetAddr)>> {
                Box::pin(std::future::pending())
            }
        }

        struct TcpOnlyL4Stub(&'static str);
        impl awgm_proto::Outbound for TcpOnlyL4Stub {
            fn tag(&self) -> &str {
                self.0
            }
            fn kind(&self) -> &'static str {
                "MASQUE-L4"
            }
            fn supports_udp(&self) -> bool {
                false
            }
            fn dial_tcp<'a>(&'a self, _t: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
                Box::pin(async { bail!("stub tcp") })
            }
        }

        struct V4OnlyL3Stub(&'static str);
        impl awgm_proto::Outbound for V4OnlyL3Stub {
            fn tag(&self) -> &str {
                self.0
            }
            fn kind(&self) -> &'static str {
                "MASQUE-H3"
            }
            fn supports_udp(&self) -> bool {
                true
            }
            fn supports_l3(&self) -> bool {
                true
            }
            fn l3_families(&self) -> (bool, bool) {
                (true, false)
            }
            fn udp_multiplexes_targets(&self) -> bool {
                true
            }
            fn dial_tcp<'a>(&'a self, _t: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
                Box::pin(async { bail!("stub tcp") })
            }
            fn dial_udp<'a>(
                &'a self,
                _t: &'a TargetAddr,
            ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
                Box::pin(async { Ok(Box::new(V4OnlyPacketStream) as Box<dyn PacketStream>) })
            }
        }

        struct FailingDualStackL3Stub(&'static str);
        impl awgm_proto::Outbound for FailingDualStackL3Stub {
            fn tag(&self) -> &str {
                self.0
            }
            fn kind(&self) -> &'static str {
                "MASQUE-H3"
            }
            fn supports_udp(&self) -> bool {
                true
            }
            fn supports_l3(&self) -> bool {
                true
            }
            fn l3_families(&self) -> (bool, bool) {
                (true, true)
            }
            fn udp_multiplexes_targets(&self) -> bool {
                true
            }
            fn dial_tcp<'a>(&'a self, _t: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
                Box::pin(async { bail!("stub tcp") })
            }
            fn dial_udp<'a>(
                &'a self,
                _t: &'a TargetAddr,
            ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
                Box::pin(async { bail!("transient dual-stack UDP dial failure") })
            }
        }

        let reg: Arc<StdRwLock<std::collections::HashMap<String, awgm_proto::OutboundRef>>> =
            Arc::new(StdRwLock::new(std::collections::HashMap::new()));
        let history = Arc::new(StdRwLock::new(std::collections::HashMap::new()));
        {
            let mut m = reg.write().unwrap();
            m.insert(
                "warp-l4".to_string(),
                Arc::new(TcpOnlyL4Stub("warp-l4")) as awgm_proto::OutboundRef,
            );
            m.insert(
                "warp-h3-v4".to_string(),
                Arc::new(V4OnlyL3Stub("warp-h3-v4")) as awgm_proto::OutboundRef,
            );
            m.insert(
                "warp-h3-dual-fail".to_string(),
                Arc::new(FailingDualStackL3Stub("warp-h3-dual-fail")) as awgm_proto::OutboundRef,
            );
        }

        // 1. AutoGroupOutbound([MASQUE-L4, MASQUE-H3 v4-only]): supports_l3() is false while
        // primary is TCP-only MASQUE-L4, yet udp_families() MUST report (true, false).
        let fb_l4_v4 = Arc::new(
            crate::group::AutoGroupOutbound::new(
                "fb-l4-v4".to_string(),
                crate::group::AutoGroupMode::Fallback,
                vec!["warp-l4".to_string(), "warp-h3-v4".to_string()],
                None,
                Duration::from_secs(300),
                1000,
                Arc::clone(&reg),
                Arc::clone(&history),
            )
            .unwrap(),
        );
        assert!(fb_l4_v4.supports_udp());
        assert!(!fb_l4_v4.supports_l3());
        assert_eq!(fb_l4_v4.udp_families(), (true, false));

        // 2. DirectOutbound with detour to v4-only MASQUE-H3 MUST report (true, false), and
        // SelectorOutbound switching between MASQUE-L4 and MASQUE-H3 v4-only reports (false, false) -> (true, false).
        let direct_via_v4 = Arc::new(crate::direct::DirectOutbound::new(
            "direct-v4".to_string(),
            DialOptions {
                detour: Some(crate::direct::DetourTarget {
                    tag: "warp-h3-v4".to_string(),
                    registry: Arc::clone(&reg),
                }),
                ..Default::default()
            },
        ));
        assert_eq!(direct_via_v4.udp_families(), (true, false));

        let selector = Arc::new(
            crate::group::SelectorOutbound::new(
                "sel".to_string(),
                "Selector",
                vec!["warp-l4".to_string(), "warp-h3-v4".to_string()],
                Some("warp-l4".to_string()),
                Arc::clone(&reg),
            )
            .unwrap(),
        );
        assert_eq!(selector.udp_families(), (false, false));
        selector.select("warp-h3-v4").unwrap();
        assert_eq!(selector.udp_families(), (true, false));

        // 3. Reactive UDP failover in AutoGroupOutbound([failing-dual-stack, warp-h3-v4]):
        // `udp_families()` reports (true, true), yet `dial_udp` returns V4OnlyPacketStream.
        // `schedule_detour_dial` MUST reject it for an IPv6 peer and classify it as `(true, false)`
        // for an IPv4 peer.
        let fb_reactive = Arc::new(
            crate::group::AutoGroupOutbound::new(
                "fb-reactive".to_string(),
                crate::group::AutoGroupMode::Fallback,
                vec!["warp-h3-dual-fail".to_string(), "warp-h3-v4".to_string()],
                None,
                Duration::from_secs(300),
                1000,
                Arc::clone(&reg),
                Arc::clone(&history),
            )
            .unwrap(),
        );
        assert_eq!(fb_reactive.udp_families(), (true, true));
        {
            let mut m = reg.write().unwrap();
            m.insert(
                "fb-l4-v4".to_string(),
                Arc::clone(&fb_l4_v4) as awgm_proto::OutboundRef,
            );
            m.insert(
                "fb-reactive".to_string(),
                Arc::clone(&fb_reactive) as awgm_proto::OutboundRef,
            );
        }

        let local_priv = [56u8; 32];
        let pub_k = PublicKey::from(&StaticSecret::from([57u8; 32])).to_bytes();
        let obf = AwgObfConfig::default();
        let ip_v6: SocketAddr = "[2001:db8::150]:51820".parse().unwrap();
        let ip_v4: SocketAddr = "198.51.100.150:51820".parse().unwrap();

        let dial_opts_l4 = DialOptions {
            detour: Some(crate::direct::DetourTarget {
                tag: "fb-l4-v4".to_string(),
                registry: Arc::clone(&reg),
            }),
            ..Default::default()
        };
        let mut tr_l4 = WgTransport::disconnected_detour(&dial_opts_l4);
        assert!(tr_l4.supports_addr_family(ip_v4));
        assert!(!tr_l4.supports_addr_family(ip_v6));
        let mut peer_v6 = PeerState::new(
            &local_priv,
            PeerConfig {
                endpoint_target: TargetAddr::Ip(ip_v6),
                public_key: pub_k,
                preshared_key: [0u8; 32],
                allowed_ips: vec!["::/0".parse().unwrap()],
                persistent_keepalive: UintRangeField::single(0),
                reserved: None,
            },
            &obf,
        )
        .unwrap();
        peer_v6.staged.push_back(vec![0x60; 48]);
        let mut detour_ctrl = DetourCtrlState::new();
        let mut dns_tasks = tokio::task::JoinSet::new();
        schedule_detour_dial(
            &mut tr_l4,
            &mut detour_ctrl,
            std::slice::from_mut(&mut peer_v6),
            &dial_opts_l4,
            &mut dns_tasks,
            true,
        );
        assert!(
            !detour_ctrl.in_flight,
            "IPv6 peer must not dial AutoGroup([MASQUE-L4, MASQUE-H3 v4-only])"
        );

        let dial_opts_reactive = DialOptions {
            detour: Some(crate::direct::DetourTarget {
                tag: "fb-reactive".to_string(),
                registry: Arc::clone(&reg),
            }),
            ..Default::default()
        };
        let mut tr_reactive = WgTransport::disconnected_detour(&dial_opts_reactive);
        schedule_detour_dial(
            &mut tr_reactive,
            &mut detour_ctrl,
            std::slice::from_mut(&mut peer_v6),
            &dial_opts_reactive,
            &mut dns_tasks,
            true,
        );
        assert!(detour_ctrl.in_flight);
        let res_v6 = detour_ctrl.dial_tasks.join_next().await.unwrap().unwrap();
        assert!(
            res_v6.outcome.is_err(),
            "reactive failover to v4-only stream MUST be rejected for IPv6 dial"
        );

        let mut peer_v4 = PeerState::new(
            &local_priv,
            PeerConfig {
                endpoint_target: TargetAddr::Ip(ip_v4),
                public_key: pub_k,
                preshared_key: [0u8; 32],
                allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
                persistent_keepalive: UintRangeField::single(0),
                reserved: None,
            },
            &obf,
        )
        .unwrap();
        peer_v4.staged.push_back(vec![0x45; 40]);
        detour_ctrl.in_flight = false;
        schedule_detour_dial(
            &mut tr_reactive,
            &mut detour_ctrl,
            std::slice::from_mut(&mut peer_v4),
            &dial_opts_reactive,
            &mut dns_tasks,
            true,
        );
        let res_v4 = detour_ctrl.dial_tasks.join_next().await.unwrap().unwrap();
        let (_, mux, allow_v4, allow_v6) = res_v4.outcome.expect("IPv4 dial must succeed");
        assert!(mux);
        assert!(allow_v4);
        assert!(
            !allow_v6,
            "reactive failover to v4-only stream MUST record allow_v6 = false"
        );
    }

    #[tokio::test]
    async fn non_mux_switch_to_narrower_mux_and_widening_dual_stack_non_mux_succeed_and_handshake()
    {
        let local_priv = [58u8; 32];
        let local_pub = PublicKey::from(&StaticSecret::from(local_priv)).to_bytes();
        let pub0 = PublicKey::from(&StaticSecret::from([59u8; 32])).to_bytes();
        let pub1 = PublicKey::from(&StaticSecret::from([60u8; 32])).to_bytes();
        let obf = AwgObfConfig::default();

        // --- Case 1: Live dual-stack non-mux bound to v4_0 switching to IPv6-only mux for v6_1 ---
        let v4_0: SocketAddr = "198.51.100.160:51820".parse().unwrap();
        let v6_1: SocketAddr = "[2001:db8::161]:51820".parse().unwrap();

        struct V6OnlyMuxDetour(Arc<MockUdpDetourOutbound>);
        impl awgm_proto::Outbound for V6OnlyMuxDetour {
            fn tag(&self) -> &str {
                self.0.tag()
            }
            fn kind(&self) -> &'static str {
                "MASQUE-H3"
            }
            fn supports_udp(&self) -> bool {
                true
            }
            fn supports_l3(&self) -> bool {
                true
            }
            fn l3_families(&self) -> (bool, bool) {
                (false, true)
            }
            fn udp_multiplexes_targets(&self) -> bool {
                true
            }
            fn dial_tcp<'a>(&'a self, t: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
                self.0.dial_tcp(t)
            }
            fn dial_udp<'a>(
                &'a self,
                t: &'a TargetAddr,
            ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
                self.0.dial_udp(t)
            }
        }

        let (v6_mux_ob, mut v6_srv_rx) = MockUdpDetourOutbound::new("v6-mux", true);
        let mut reg1 = std::collections::HashMap::new();
        reg1.insert(
            "v6-mux".to_string(),
            Arc::new(V6OnlyMuxDetour(Arc::clone(&v6_mux_ob))) as awgm_proto::OutboundRef,
        );
        let dial_opts1 = DialOptions {
            detour: Some(crate::direct::DetourTarget {
                tag: "v6-mux".to_string(),
                registry: Arc::new(StdRwLock::new(reg1)),
            }),
            ..Default::default()
        };

        let (tx_old, _rx_old) = mpsc::unbounded_channel();
        let (_in_tx_old, in_rx_old) = mpsc::unbounded_channel();
        let live_old_non_mux: Arc<dyn PacketStream> = Arc::new(MockDetourPacketStream {
            peer_tx: tx_old,
            inbound_rx: Mutex::new(in_rx_old),
            closed: Arc::new(AtomicBool::new(false)),
        });
        let transport1 = WgTransport::Detour(DetourUdpState {
            stream: Some(live_old_non_mux),
            stream_id: 1,
            multiplexes: false,
            bound_target: Some(v4_0),
            allow_v4: true,
            allow_v6: true,
        });
        let peer0_cfg = PeerConfig {
            endpoint_target: TargetAddr::Ip(v4_0),
            public_key: pub0,
            preshared_key: [0u8; 32],
            allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
            persistent_keepalive: UintRangeField::single(0),
            reserved: None,
        };
        let peer1_cfg = PeerConfig {
            endpoint_target: TargetAddr::Ip(v6_1),
            public_key: pub1,
            preshared_key: [0u8; 32],
            allowed_ips: vec!["::/0".parse().unwrap()],
            persistent_keepalive: UintRangeField::single(0),
            reserved: None,
        };
        let p0 = PeerState::new(&local_priv, peer0_cfg.clone(), &obf).unwrap();
        let p1 = PeerState::new(&local_priv, peer1_cfg.clone(), &obf).unwrap();
        let (snap_tx1, _snap_rx1) = watch::channel(Arc::new(DataPlaneSnapshot {
            transport: transport1.clone(),
            has_reserved: false,
            any_pending_hs: false,
            peers: Vec::new(),
        }));
        let (stage_tx1, stage_rx1) = mpsc::channel(16);
        let (_ctrl_tx1, ctrl_rx1) = mpsc::channel(16);
        let ctrl1 = tokio::spawn(run_wg_control(
            "wg-narrow-mux".to_string(),
            Zeroizing::new(local_priv),
            local_pub,
            1220,
            obf.clone(),
            dial_opts1,
            transport1,
            vec![p0, p1],
            Arc::new(StdRwLock::new(vec![peer0_cfg, peer1_cfg])),
            snap_tx1,
            stage_rx1,
            ctrl_rx1,
            Arc::new(AtomicU32::new(0)),
            Arc::new(AtomicU32::new(0)),
            Arc::new(Notify::new()),
            0,
            0,
            Instant::now(),
            Arc::new(CoarseClock::new(Instant::now())),
        ));
        stage_tx1.send((1, vec![0x60; 48])).await.unwrap();
        let (_, pkt_mux, dst_mux) = tokio::time::timeout(Duration::from_secs(3), v6_srv_rx.recv())
            .await
            .expect("timed out waiting for switch to narrower IPv6-only mux detour")
            .expect("server channel closed");
        assert_eq!(dst_mux, TargetAddr::Ip(v6_1));
        assert_eq!(pkt_mux.len(), MSG_INITIATION_SIZE);
        assert_eq!(v6_mux_ob.dial_count.load(Ordering::Acquire), 1);
        ctrl1.abort();

        // --- Case 2: Live IPv6-only non-mux bound to v6_0 switching to dual-stack non-mux ---
        // Peer 1 has `resolved_addrs = [v4_1, v6_1]` with `addr_idx = 0`.
        let v6_0: SocketAddr = "[2001:db8::160]:51820".parse().unwrap();
        let v4_1: SocketAddr = "198.51.100.161:51820".parse().unwrap();

        let (dual_nomux_ob, mut dual_srv_rx) = MockUdpDetourOutbound::new("dual-nomux", false);
        let mut reg2 = std::collections::HashMap::new();
        reg2.insert(
            "dual-nomux".to_string(),
            Arc::clone(&dual_nomux_ob) as awgm_proto::OutboundRef,
        );
        let dial_opts2 = DialOptions {
            detour: Some(crate::direct::DetourTarget {
                tag: "dual-nomux".to_string(),
                registry: Arc::new(StdRwLock::new(reg2)),
            }),
            ..Default::default()
        };

        let (tx_old2, _rx_old2) = mpsc::unbounded_channel();
        let (_in_tx_old2, in_rx_old2) = mpsc::unbounded_channel();
        let live_v6_non_mux: Arc<dyn PacketStream> = Arc::new(MockDetourPacketStream {
            peer_tx: tx_old2,
            inbound_rx: Mutex::new(in_rx_old2),
            closed: Arc::new(AtomicBool::new(false)),
        });
        let transport2 = WgTransport::Detour(DetourUdpState {
            stream: Some(live_v6_non_mux),
            stream_id: 1,
            multiplexes: false,
            bound_target: Some(v6_0),
            allow_v4: false,
            allow_v6: true,
        });
        let p0_v6_cfg = PeerConfig {
            endpoint_target: TargetAddr::Ip(v6_0),
            public_key: pub0,
            preshared_key: [0u8; 32],
            allowed_ips: vec!["::/0".parse().unwrap()],
            persistent_keepalive: UintRangeField::single(0),
            reserved: None,
        };
        let p1_dual_cfg = PeerConfig {
            endpoint_target: TargetAddr::Domain("dual.example.test".into(), 51820),
            public_key: pub1,
            preshared_key: [0u8; 32],
            allowed_ips: vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()],
            persistent_keepalive: UintRangeField::single(0),
            reserved: None,
        };
        let p0_v6 = PeerState::new(&local_priv, p0_v6_cfg.clone(), &obf).unwrap();
        let mut p1_dual = PeerState::new(&local_priv, p1_dual_cfg.clone(), &obf).unwrap();
        p1_dual.resolved_addrs = vec![v4_1, v6_1];
        p1_dual.addr_idx = 0;

        let (snap_tx2, _snap_rx2) = watch::channel(Arc::new(DataPlaneSnapshot {
            transport: transport2.clone(),
            has_reserved: false,
            any_pending_hs: false,
            peers: Vec::new(),
        }));
        let (stage_tx2, stage_rx2) = mpsc::channel(16);
        let (_ctrl_tx2, ctrl_rx2) = mpsc::channel(16);
        let ctrl2 = tokio::spawn(run_wg_control(
            "wg-widen-nomux".to_string(),
            Zeroizing::new(local_priv),
            local_pub,
            1220,
            obf,
            dial_opts2,
            transport2,
            vec![p0_v6, p1_dual],
            Arc::new(StdRwLock::new(vec![p0_v6_cfg, p1_dual_cfg])),
            snap_tx2,
            stage_rx2,
            ctrl_rx2,
            Arc::new(AtomicU32::new(0)),
            Arc::new(AtomicU32::new(0)),
            Arc::new(Notify::new()),
            0,
            0,
            Instant::now(),
            Arc::new(CoarseClock::new(Instant::now())),
        ));
        stage_tx2.send((1, vec![0x60; 48])).await.unwrap();
        let (_, pkt_dual, dst_dual) =
            tokio::time::timeout(Duration::from_secs(3), dual_srv_rx.recv())
                .await
                .expect("timed out waiting for dual-stack non-mux switch + addr_idx alignment")
                .expect("server channel closed");
        assert_eq!(dst_dual, TargetAddr::Ip(v6_1));
        assert_eq!(pkt_dual.len(), MSG_INITIATION_SIZE);
        assert_eq!(dual_nomux_ob.dial_count.load(Ordering::Acquire), 1);
        ctrl2.abort();
    }

    #[tokio::test]
    async fn detour_hs_emit_abort_cancelled_on_non_ready_initiate_and_detour_close() {
        let local_priv = [61u8; 32];
        let local_pub = PublicKey::from(&StaticSecret::from(local_priv)).to_bytes();
        let pub0 = PublicKey::from(&StaticSecret::from([62u8; 32])).to_bytes();
        let ip_a: SocketAddr = "198.51.100.170:51820".parse().unwrap();
        let ip_b: SocketAddr = "198.51.100.171:51820".parse().unwrap();
        let obf = AwgObfConfig::default();

        let (tx, _rx) = mpsc::unbounded_channel();
        let (_in_tx, in_rx) = mpsc::unbounded_channel();
        let stream: Arc<dyn PacketStream> = Arc::new(MockDetourPacketStream {
            peer_tx: tx,
            inbound_rx: Mutex::new(in_rx),
            closed: Arc::new(AtomicBool::new(false)),
        });
        let mut transport = WgTransport::Detour(DetourUdpState {
            stream: Some(stream),
            stream_id: 7,
            multiplexes: false,
            bound_target: Some(ip_a),
            allow_v4: true,
            allow_v6: false,
        });
        let mut peer = PeerState::new(
            &local_priv,
            PeerConfig {
                endpoint_target: TargetAddr::Ip(ip_b),
                public_key: pub0,
                preshared_key: [0u8; 32],
                allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
                persistent_keepalive: UintRangeField::single(0),
                reserved: None,
            },
            &obf,
        )
        .unwrap();

        let mut hs_emit_tasks: tokio::task::JoinSet<Option<u64>> = tokio::task::JoinSet::new();
        peer.hs_emit_abort = Some(hs_emit_tasks.spawn(async {
            tokio::time::sleep(Duration::from_secs(60)).await;
            None
        }));
        let mut peers = vec![peer];
        let mut detour_ctrl = DetourCtrlState::new();
        let dial_opts = DialOptions::default();
        let mut clock = Tai64nClock::new();
        let cps_counter = AtomicU32::new(0);
        let mut dns_tasks = tokio::task::JoinSet::new();
        let (snap_tx, _snap_rx) = watch::channel(Arc::new(DataPlaneSnapshot {
            transport: transport.clone(),
            has_reserved: false,
            any_pending_hs: false,
            peers: Vec::new(),
        }));

        // 1. `initiate_peer_handshake` returning early on `!is_ready_for(ip_b)` MUST abort `hs_emit_abort`.
        initiate_peer_handshake(
            "wg-abort",
            &mut transport,
            &mut detour_ctrl,
            0,
            &mut peers,
            &local_pub,
            &obf,
            &dial_opts,
            &mut clock,
            &cps_counter,
            &mut dns_tasks,
            &mut hs_emit_tasks,
            &snap_tx,
        )
        .await
        .unwrap();
        assert!(peers[0].hs_emit_abort.is_none());
        let join1 = tokio::time::timeout(Duration::from_secs(1), hs_emit_tasks.join_next())
            .await
            .expect("aborted emitter must complete immediately")
            .unwrap();
        assert!(join1.unwrap_err().is_cancelled());

        // 2. `handle_detour_closed` MUST abort `hs_emit_abort` even when `rehandshake_on_transport == true`
        // and `current_addr != old_bound_target`.
        peers[0].rehandshake_on_transport = true;
        peers[0].hs_emit_abort = Some(hs_emit_tasks.spawn(async {
            tokio::time::sleep(Duration::from_secs(60)).await;
            None
        }));
        handle_detour_closed(
            "wg-abort",
            &mut transport,
            &mut detour_ctrl,
            &mut peers,
            &snap_tx,
            &obf,
            7,
        );
        assert!(peers[0].hs_emit_abort.is_none());
        let join2 = tokio::time::timeout(Duration::from_secs(1), hs_emit_tasks.join_next())
            .await
            .expect("aborted emitter on detour close must complete immediately")
            .unwrap();
        assert!(join2.unwrap_err().is_cancelled());
    }

    #[tokio::test]
    async fn send_detour_batch_uses_try_send_to_fallback_and_reports_fatal_errors() {
        struct MockBatchStream {
            try_calls: AtomicUsize,
            async_calls: AtomicUsize,
            mode: StdMutex<VecDeque<Option<std::io::Result<usize>>>>,
        }
        impl PacketStream for MockBatchStream {
            fn try_send_to(
                &self,
                data: &[u8],
                _target: &TargetAddr,
            ) -> Option<std::io::Result<usize>> {
                self.try_calls.fetch_add(1, Ordering::Relaxed);
                let mut q = self.mode.lock().unwrap();
                match q.pop_front() {
                    Some(Some(res)) => Some(res),
                    Some(None) => None,
                    None => Some(Ok(data.len())),
                }
            }
            fn send_to<'a>(
                &'a self,
                data: &'a [u8],
                _target: &'a TargetAddr,
            ) -> BoxFuture<'a, std::io::Result<usize>> {
                self.async_calls.fetch_add(1, Ordering::Relaxed);
                let n = data.len();
                Box::pin(async move { Ok(n) })
            }
            fn recv_from<'a>(
                &'a self,
                _buf: &'a mut [u8],
            ) -> BoxFuture<'a, std::io::Result<(usize, TargetAddr)>> {
                Box::pin(async {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "unused",
                    ))
                })
            }
        }

        let peer_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), 51820);
        // 1. Fast path (Ok), fallback (None -> async send_to), non-fatal error (WouldBlock -> continues).
        let stream1 = Arc::new(MockBatchStream {
            try_calls: AtomicUsize::new(0),
            async_calls: AtomicUsize::new(0),
            mode: StdMutex::new(VecDeque::from([
                Some(Ok(4)),
                None,
                Some(Err(std::io::Error::from(std::io::ErrorKind::WouldBlock))),
            ])),
        });
        let det1 = DetourUdpState {
            stream: Some(stream1.clone()),
            stream_id: 11,
            multiplexes: true,
            allow_v4: true,
            allow_v6: false,
            bound_target: None,
        };
        let bufs = vec![vec![1; 4], vec![2; 4], vec![3; 4]];
        let addrs = vec![peer_addr, peer_addr, peer_addr];
        assert_eq!(send_detour_batch(&det1, &bufs, &addrs).await, None);
        assert_eq!(stream1.try_calls.load(Ordering::Relaxed), 3);
        assert_eq!(stream1.async_calls.load(Ordering::Relaxed), 1);

        // 2. Fatal error from try_send_to (BrokenPipe) returns Some(stream_id) immediately.
        let stream2 = Arc::new(MockBatchStream {
            try_calls: AtomicUsize::new(0),
            async_calls: AtomicUsize::new(0),
            mode: StdMutex::new(VecDeque::from([Some(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "closed",
            )))])),
        });
        let det2 = DetourUdpState {
            stream: Some(stream2.clone()),
            stream_id: 42,
            multiplexes: true,
            allow_v4: true,
            allow_v6: false,
            bound_target: None,
        };
        assert_eq!(send_detour_batch(&det2, &bufs, &addrs).await, Some(42));
        assert_eq!(stream2.try_calls.load(Ordering::Relaxed), 1);
        assert_eq!(stream2.async_calls.load(Ordering::Relaxed), 0);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn detour_rx_batch_processes_buffered_packets_and_propagates_try_recv_error() {
        struct BurstThenEofStream {
            src: SocketAddr,
            queued: StdMutex<VecDeque<std::io::Result<Vec<u8>>>>,
        }
        impl PacketStream for BurstThenEofStream {
            fn send_to<'a>(
                &'a self,
                data: &'a [u8],
                _target: &'a TargetAddr,
            ) -> BoxFuture<'a, std::io::Result<usize>> {
                let n = data.len();
                Box::pin(async move { Ok(n) })
            }
            fn try_recv_from(
                &self,
                buf: &mut [u8],
            ) -> std::io::Result<Option<(usize, TargetAddr)>> {
                let mut q = self.queued.lock().unwrap();
                match q.pop_front() {
                    Some(Ok(pkt)) => {
                        let n = pkt.len().min(buf.len());
                        buf[..n].copy_from_slice(&pkt[..n]);
                        Ok(Some((n, TargetAddr::Ip(self.src))))
                    }
                    Some(Err(e)) => Err(e),
                    None => Ok(None),
                }
            }
            fn recv_from<'a>(
                &'a self,
                buf: &'a mut [u8],
            ) -> BoxFuture<'a, std::io::Result<(usize, TargetAddr)>> {
                let next = self.queued.lock().unwrap().pop_front();
                let src = self.src;
                Box::pin(async move {
                    match next {
                        Some(Ok(pkt)) => {
                            let n = pkt.len().min(buf.len());
                            buf[..n].copy_from_slice(&pkt[..n]);
                            Ok((n, TargetAddr::Ip(src)))
                        }
                        Some(Err(e)) => Err(e),
                        None => std::future::pending().await,
                    }
                })
            }
        }

        let peer_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)), 51820);
        // Queue 2 valid-sized WG handshake responses (92 bytes, type 2) followed by a non-sticky
        // BrokenPipe error returned from `try_recv_from` (simulating EOF mid-batch).
        let mut resp1 = vec![0u8; MSG_RESPONSE_SIZE];
        resp1[0] = MSG_RESPONSE_TYPE as u8;
        let mut resp2 = vec![0u8; MSG_RESPONSE_SIZE];
        resp2[0] = MSG_RESPONSE_TYPE as u8;
        resp2[4] = 9;
        let stream: Arc<dyn PacketStream> = Arc::new(BurstThenEofStream {
            src: peer_addr,
            queued: StdMutex::new(VecDeque::from([
                Ok(resp1),
                Ok(resp2),
                Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "mid-batch close",
                )),
            ])),
        });

        let (snap_tx, snap_rx) = watch::channel(Arc::new(DataPlaneSnapshot {
            transport: WgTransport::Detour(DetourUdpState {
                stream: Some(stream),
                stream_id: 77,
                multiplexes: true,
                allow_v4: true,
                allow_v6: false,
                bound_target: None,
            }),
            has_reserved: false,
            any_pending_hs: true,
            peers: Vec::new(),
        }));
        let (ctrl_tx, mut ctrl_rx) = mpsc::channel(8);
        let (tx_to_tun, _rx_from_tun) = mpsc::channel(4);
        let (tx_to_stack, _rx_to_stack) = mpsc::channel(4);
        let l3_hub = L3Hub::new(
            VirtualIpConfig {
                local_v4: Some((Ipv4Addr::new(10, 2, 0, 2), 32)),
                local_v6: None,
                mtu: 1220,
            },
            tx_to_tun,
        );
        let disp = L3Dispatcher::new(tx_to_stack, l3_hub);
        let worker = tokio::spawn(run_rx_worker(
            snap_rx,
            ctrl_tx,
            disp,
            AwgObfConfig::default(),
            1220,
        ));

        let mut hs_count = 0usize;
        let mut saw_closed = false;
        for _ in 0..3 {
            let ev = tokio::time::timeout(Duration::from_secs(1), ctrl_rx.recv())
                .await
                .expect("expected CtrlEvent from detour batch worker")
                .unwrap();
            match ev {
                CtrlEvent::HandshakePacket { .. } => hs_count += 1,
                CtrlEvent::DetourClosed { stream_id: 77 } => saw_closed = true,
                other => panic!("unexpected CtrlEvent: {:?}", std::mem::discriminant(&other)),
            }
        }
        assert_eq!(
            hs_count, 2,
            "both buffered packets in batch must be processed before EOF"
        );
        assert!(
            saw_closed,
            "fatal error from try_recv_from must emit DetourClosed"
        );
        drop(snap_tx);
        let _ = tokio::time::timeout(Duration::from_secs(1), worker).await;
    }

    #[test]
    fn coarse_clock_monotonic_and_nonzero_sec() {
        let start = Instant::now();
        let clock = CoarseClock::new(start);
        assert_eq!(clock.now(), start);
        assert_eq!(clock.now_sec_nonzero(), 1);
        let t1 = clock.refresh();
        assert!(t1 >= start);
        assert!(clock.now() >= start);
        assert!(clock.now_sec_nonzero() >= 1);
        // Refreshing never moves elapsed_100ms backwards.
        let prev = clock.elapsed_100ms.load(Ordering::Relaxed);
        let _ = clock.refresh();
        assert!(clock.elapsed_100ms.load(Ordering::Relaxed) >= prev);
        // Verify exact parity with `elapsed_sec_nonzero` (0s -> 1, 1s -> 2, 10s -> 11).
        clock.elapsed_100ms.store(0, Ordering::Relaxed);
        assert_eq!(clock.now_sec_nonzero(), 1);
        clock.elapsed_100ms.store(9, Ordering::Relaxed);
        assert_eq!(clock.now_sec_nonzero(), 1);
        clock.elapsed_100ms.store(10, Ordering::Relaxed);
        assert_eq!(clock.now_sec_nonzero(), 2);
        clock.elapsed_100ms.store(105, Ordering::Relaxed);
        assert_eq!(clock.now_sec_nonzero(), 11);
        clock.elapsed_100ms.store(u32::MAX, Ordering::Relaxed);
        assert_eq!(clock.now_sec_nonzero(), (u32::MAX / 10) + 1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sendmmsg_raw_direct_syscall_delivers_single_and_batch_datagrams() {
        let recv_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        recv_sock
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let dst = recv_sock.local_addr().unwrap();

        let send_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut scratch = TxMmsgScratch::new();

        // 1. Single-packet path (libc::sendto)
        let single = vec![b"one-pkt".to_vec()];
        let single_addrs = vec![dst];
        let sent = sendmmsg_raw(send_sock.as_raw_fd(), &single, &single_addrs, &mut scratch)
            .expect("single sendmmsg_raw must succeed");
        assert_eq!(sent, 1);
        let mut rbuf = [0u8; 64];
        let (n, _) = recv_sock.recv_from(&mut rbuf).unwrap();
        assert_eq!(&rbuf[..n], b"one-pkt");

        // 2. Multi-packet batch path (direct SYS_sendmmsg with KernelMmsghdr)
        let batch: Vec<Vec<u8>> = (0..5)
            .map(|i| format!("batch-pkt-{i}-payload").into_bytes())
            .collect();
        let addrs = vec![dst; batch.len()];
        let mut offset = 0usize;
        while offset < batch.len() {
            let n = sendmmsg_raw(
                send_sock.as_raw_fd(),
                &batch[offset..],
                &addrs[offset..],
                &mut scratch,
            )
            .expect("batch SYS_sendmmsg must succeed");
            assert!(n >= 1);
            offset += n;
        }
        for expected in &batch {
            let (n, _) = recv_sock.recv_from(&mut rbuf).unwrap();
            assert_eq!(&rbuf[..n], expected.as_slice());
        }
    }

    #[test]
    fn wg_crypto_pool_futex_wake_and_parallel_execution() {
        let pool = WgCryptoPool::global();
        for round in 0..3u32 {
            if round == 1 {
                // Allow helper threads to exhaust spin budget and park on futex/condvar,
                // verifying lossless wakeup on the subsequent batch.
                std::thread::sleep(Duration::from_millis(20));
            }
            let mut out = vec![0usize; 64];
            let sync_out = SyncSliceMut::new(&mut out);
            pool.execute_in_place(64, 4, &|start, end| {
                for idx in start..end {
                    // SAFETY: Disjoint index ranges handed out by `execute_in_place`.
                    unsafe {
                        *sync_out.get_mut(idx) = idx * 3 + (round as usize);
                    }
                }
            });
            for (i, &val) in out.iter().enumerate() {
                assert_eq!(val, i * 3 + (round as usize));
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn recvmmsg_raw_wouldblock_then_receive_reuses_prepared_headers() {
        let recv_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        recv_sock.set_nonblocking(true).unwrap();
        let dst = recv_sock.local_addr().unwrap();
        let send_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let src = send_sock.local_addr().unwrap();

        let mut rx = RxBatchBuffers::new(2560, 12);
        assert!(rx.need_prepare);
        let err = recvmmsg_raw(recv_sock.as_raw_fd(), &mut rx).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);
        assert!(!rx.need_prepare);

        // Second call hits the fast path (`need_prepare == false`) and delivers packets cleanly.
        send_sock.send_to(b"hello-recvmmsg", dst).unwrap();
        let mut got = 0usize;
        for _ in 0..20 {
            match recvmmsg_raw(recv_sock.as_raw_fd(), &mut rx) {
                Ok(n) if n > 0 => {
                    got = n;
                    break;
                }
                _ => std::thread::sleep(Duration::from_millis(5)),
            }
        }
        assert_eq!(got, 1);
        assert!(rx.need_prepare);
        let hp = rx.head_pad;
        assert_eq!(&rx.pkts[0][hp..hp + rx.lens[0]], b"hello-recvmmsg");
        assert_eq!(rx.src_addrs[0], Some(src));
    }
}
