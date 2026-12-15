use std::collections::{HashSet, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context as TaskContext, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use portable_atomic::AtomicU64;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;
use zeroize::Zeroizing;

use awgm_crypto::aead::{
    AEAD_NONCE_LEN, AEAD_TAG_LEN, AeadCipher, Ss2022AesEcb, SsCipherKind, increment_nonce_le,
};
use awgm_crypto::random_bytes;
use awgm_proto::{BoxFuture, Outbound, PacketStream, ProxyStream, TargetAddr};

use crate::direct::{DialOptions, connect_udp_with_fallback, dial_tcp_stream, dial_udp_via_detour};
use crate::multiplex::{MuxOptions, MuxPool, sing_mux_target};

const MAX_SS_PAYLOAD: usize = 0x3FFF; // 16383 bytes (Shadowsocks AEAD spec max chunk)
const SS2022_MAX_TIME_DIFF_SECS: u64 = 30;
const SS2022_MAX_REPLAY_SESSIONS: usize = 8;
#[cfg(target_pointer_width = "64")]
const LEGACY_UDP_SALT_RING_CAP: usize = 1024;
#[cfg(not(target_pointer_width = "64"))]
const LEGACY_UDP_SALT_RING_CAP: usize = 256;
const SS_RETAIN_BUF_CAP: usize = 32 * 1024;

/// Compact inline salt key (Shadowsocks AEAD salts are 16 or 32 bytes; zero heap alloc per salt).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct SaltKey {
    bytes: [u8; 32],
    len: u8,
}

impl SaltKey {
    #[inline]
    fn from_slice(salt: &[u8]) -> Self {
        let mut bytes = [0u8; 32];
        let len = salt.len().min(32);
        bytes[..len].copy_from_slice(&salt[..len]);
        Self {
            bytes,
            len: len as u8,
        }
    }
}

#[derive(Default)]
struct LegacySaltRing {
    order: VecDeque<SaltKey>,
    set: HashSet<SaltKey>,
}

impl LegacySaltRing {
    fn contains(&self, salt: &[u8]) -> bool {
        self.set.contains(&SaltKey::from_slice(salt))
    }

    fn insert(&mut self, salt: &[u8]) {
        let key = SaltKey::from_slice(salt);
        if self.set.contains(&key) {
            return;
        }
        if self.order.len() >= LEGACY_UDP_SALT_RING_CAP
            && let Some(old) = self.order.pop_front()
        {
            self.set.remove(&old);
        }
        self.order.push_back(key);
        self.set.insert(key);
    }
}

#[derive(Default)]
struct LegacyUdpSaltFilter {
    sent: LegacySaltRing,
    recv: LegacySaltRing,
}

impl LegacyUdpSaltFilter {
    fn record_sent(&mut self, salt: &[u8]) {
        self.sent.insert(salt);
    }

    fn is_reflected_or_replayed(&self, salt: &[u8]) -> bool {
        self.sent.contains(salt) || self.recv.contains(salt)
    }

    /// Atomically checks and records a verified incoming salt (MUST only be called after AEAD auth succeeds).
    fn check_and_record_verified_rx(&mut self, salt: &[u8]) -> bool {
        if self.is_reflected_or_replayed(salt) {
            return false;
        }
        self.recv.insert(salt);
        true
    }
}

#[derive(Default)]
struct Ss2022ReplayWindow {
    /// Bounded `(server_session_id, max_packet_id, seen_bitmap)` entries.
    sessions: Vec<(u64, u64, u64)>,
}

impl Ss2022ReplayWindow {
    fn check_and_accept(&mut self, server_session_id: u64, pkt_id: u64) -> bool {
        if let Some(idx) = self
            .sessions
            .iter()
            .position(|(sid, _, _)| *sid == server_session_id)
        {
            let (_, max_id, bitmap) = &mut self.sessions[idx];
            if pkt_id > *max_id {
                let shift = pkt_id - *max_id;
                if shift >= 64 {
                    *bitmap = 1;
                } else {
                    *bitmap = (*bitmap << shift) | 1;
                }
                *max_id = pkt_id;
                true
            } else {
                let diff = *max_id - pkt_id;
                if diff >= 64 {
                    return false;
                }
                let mask = 1u64 << diff;
                if (*bitmap & mask) != 0 {
                    return false;
                }
                *bitmap |= mask;
                true
            }
        } else {
            if self.sessions.len() >= SS2022_MAX_REPLAY_SESSIONS {
                self.sessions.remove(0);
            }
            self.sessions.push((server_session_id, pkt_id, 1));
            true
        }
    }
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub struct ShadowsocksOutbound {
    tag: String,
    server: TargetAddr,
    cipher_kind: SsCipherKind,
    master_key: Arc<Zeroizing<Vec<u8>>>,
    dial_opts: DialOptions,
    mux: Option<Arc<MuxPool>>,
}

impl ShadowsocksOutbound {
    pub fn from_config(
        cfg: &awgm_proto::config::OutboundConfig,
        dial_opts: DialOptions,
    ) -> Result<Self> {
        let host = cfg
            .server
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("shadowsocks '{}' missing server", cfg.tag))?;
        let port = cfg
            .server_port
            .ok_or_else(|| anyhow::anyhow!("shadowsocks '{}' missing server_port", cfg.tag))?;
        let method = cfg
            .method
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("shadowsocks '{}' missing method", cfg.tag))?;
        let password = cfg
            .password
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("shadowsocks '{}' missing password", cfg.tag))?;
        let mut s = Self::new(
            cfg.tag.clone(),
            TargetAddr::from_host_port(host, port),
            method,
            password,
            dial_opts,
        )?;
        s.mux = match &cfg.multiplex {
            Some(m) => MuxOptions::from_config(m)?.map(|o| Arc::new(MuxPool::new(o))),
            None => None,
        };
        Ok(s)
    }

    pub fn new(
        tag: String,
        server: TargetAddr,
        method: &str,
        password: &str,
        dial_opts: DialOptions,
    ) -> Result<Self> {
        let cipher_kind = SsCipherKind::parse(method)?;
        let master_key = Arc::new(Zeroizing::new(cipher_kind.derive_master_key(password)?));
        Ok(Self {
            tag,
            server,
            cipher_kind,
            master_key,
            dial_opts,
            mux: None,
        })
    }

    async fn dial_raw_ss_tcp(&self, target: &TargetAddr) -> Result<ProxyStream> {
        let tcp = dial_tcp_stream(&self.server, &self.dial_opts)
            .await
            .with_context(|| format!("shadowsocks '{}' dial server {}", self.tag, self.server))?;
        let stream = ShadowsocksTcpStream::new(
            tcp,
            self.cipher_kind,
            Arc::clone(&self.master_key),
            target.clone(),
        )?;
        Ok(Box::new(stream) as ProxyStream)
    }
}

impl Outbound for ShadowsocksOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "Shadowsocks"
    }

    fn supports_udp(&self) -> bool {
        if self.mux.is_some() {
            return true;
        }
        if self.cipher_kind == SsCipherKind::Blake3ChaCha20Poly1305 {
            return false;
        }
        if let Some(detour) = &self.dial_opts.detour {
            return detour.supports_udp();
        }
        true
    }

    fn detour_tag(&self) -> Option<&str> {
        self.dial_opts.detour_tag()
    }

    fn on_network_change(&self) {
        if let Some(mux) = &self.mux {
            mux.on_network_change();
        }
    }

    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
        Box::pin(async move {
            if let Some(mux) = &self.mux {
                let mux_dst = sing_mux_target();
                return mux
                    .dial_tcp(target, || self.dial_raw_ss_tcp(&mux_dst))
                    .await;
            }
            self.dial_raw_ss_tcp(target).await
        })
    }

    fn dial_udp<'a>(
        &'a self,
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
        Box::pin(async move {
            if let Some(mux) = &self.mux {
                let mux_dst = sing_mux_target();
                return mux
                    .dial_udp(target, true, || self.dial_raw_ss_tcp(&mux_dst))
                    .await;
            }
            if self.cipher_kind == SsCipherKind::Blake3ChaCha20Poly1305 {
                anyhow::bail!(
                    "shadowsocks '{}' (2022-blake3-chacha20-poly1305) UDP is not supported",
                    self.tag
                );
            }
            let backend = if self.dial_opts.detour.is_some() {
                let ps = dial_udp_via_detour(&self.server, &self.dial_opts).await?;
                SsUdpBackend::Detour(ps, self.server.clone())
            } else {
                let (sock, _server_sa) =
                    connect_udp_with_fallback(&self.server, &self.dial_opts).await?;
                SsUdpBackend::Direct(sock)
            };
            let mut session_id = [0u8; 8];
            random_bytes(&mut session_id)?;
            let (ss2022_ecb, ss2022_tx_cipher) = if self.cipher_kind.is_2022() {
                let ecb = Ss2022AesEcb::new(&self.master_key)?;
                let subkey = Zeroizing::new(awgm_crypto::aead::ss2022_session_subkey(
                    &self.master_key,
                    &session_id,
                    self.cipher_kind.key_len(),
                ));
                let cipher = AeadCipher::new(self.cipher_kind, &subkey)?;
                (Some(ecb), Some(cipher))
            } else {
                (None, None)
            };
            Ok(Box::new(ShadowsocksUdpStream {
                backend,
                cipher_kind: self.cipher_kind,
                master_key: Arc::clone(&self.master_key),
                session_id: u64::from_be_bytes(session_id),
                packet_id: AtomicU64::new(0),
                ss2022_ecb,
                ss2022_tx_cipher,
                ss2022_rx_cache: std::sync::Mutex::new(None),
                replay: std::sync::Mutex::new(Ss2022ReplayWindow::default()),
                legacy_salts: std::sync::Mutex::new(LegacyUdpSaltFilter::default()),
            }) as Box<dyn PacketStream>)
        })
    }
}

enum RxPhase {
    ReadSalt,
    Read2022FixedHeader,
    Read2022FirstChunk(usize),
    ReadChunkLen,
    ReadChunkPayload(usize),
    Failed,
}

struct ShadowsocksTcpStream {
    io: ProxyStream,
    kind: SsCipherKind,
    master_key: Arc<Zeroizing<Vec<u8>>>,
    target: TargetAddr,

    // Write state
    tx_cipher: AeadCipher,
    tx_nonce: [u8; AEAD_NONCE_LEN],
    tx_salt: Vec<u8>,
    tx_header_sent: bool,
    tx_buf: Vec<u8>,
    tx_pos: usize,
    write_failed: bool,

    // Read state
    rx_phase: RxPhase,
    rx_cipher: Option<AeadCipher>,
    rx_nonce: [u8; AEAD_NONCE_LEN],
    /// Lazily allocated initialized receive buffer; valid received bytes live in `raw_pos..raw_end`.
    raw_in: Vec<u8>,
    raw_pos: usize,
    raw_end: usize,
    plain_in: Vec<u8>,
    plain_pos: usize,
    read_eof: bool,
}

impl ShadowsocksTcpStream {
    fn new(
        io: ProxyStream,
        kind: SsCipherKind,
        master_key: Arc<Zeroizing<Vec<u8>>>,
        target: TargetAddr,
    ) -> Result<Self> {
        let mut salt = vec![0u8; kind.salt_len()];
        random_bytes(&mut salt)?;
        let tx_cipher = kind.derive_session_cipher(&master_key, &salt)?;
        Ok(Self {
            io,
            kind,
            master_key,
            target,
            tx_cipher,
            tx_nonce: [0u8; AEAD_NONCE_LEN],
            tx_salt: salt,
            tx_header_sent: false,
            tx_buf: Vec::new(),
            tx_pos: 0,
            write_failed: false,
            rx_phase: RxPhase::ReadSalt,
            rx_cipher: None,
            rx_nonce: [0u8; AEAD_NONCE_LEN],
            raw_in: Vec::new(),
            raw_pos: 0,
            raw_end: 0,
            plain_in: Vec::new(),
            plain_pos: 0,
            read_eof: false,
        })
    }

    fn encrypt_aead_chunk(&mut self, payload: &[u8]) -> io::Result<()> {
        self.tx_buf
            .reserve(2 + AEAD_TAG_LEN + payload.len() + AEAD_TAG_LEN);
        let len_u16 = payload.len() as u16;
        let mut len_bytes = len_u16.to_be_bytes();
        let len_tag = self
            .tx_cipher
            .seal_in_place_detached(&self.tx_nonce, &[], &mut len_bytes)
            .map_err(|e| io::Error::other(e.to_string()))?;
        increment_nonce_le(&mut self.tx_nonce);

        self.tx_buf.extend_from_slice(&len_bytes);
        self.tx_buf.extend_from_slice(&len_tag);

        let pstart = self.tx_buf.len();
        self.tx_buf.extend_from_slice(payload);
        let ptag = self
            .tx_cipher
            .seal_in_place_detached(&self.tx_nonce, &[], &mut self.tx_buf[pstart..])
            .map_err(|e| io::Error::other(e.to_string()))?;
        increment_nonce_le(&mut self.tx_nonce);
        self.tx_buf.extend_from_slice(&ptag);
        Ok(())
    }

    fn encode_initial_tx(&mut self, first_payload: &[u8]) -> io::Result<usize> {
        if self.kind.is_2022() {
            // SS-2022 TCP client request stream:
            // [salt][fixed_hdr: type(0) + ts(8B) + var_len(2B) + tag(16B)]
            // [var_hdr: addr + pad_len(2B) + pad + initial_payload + tag(16B)]
            let mut addr_buf = Vec::with_capacity(64);
            self.target.encode_socks5(&mut addr_buf)?;
            // SIP022 requires non-zero random padding (1..=900) when initial payload is empty.
            let pad_len = if first_payload.is_empty() {
                16usize
            } else {
                0usize
            };
            let max_init = MAX_SS_PAYLOAD.saturating_sub(addr_buf.len() + 2 + pad_len);
            let take = first_payload.len().min(max_init);

            let mut var_hdr = Vec::with_capacity(addr_buf.len() + 2 + pad_len + take);
            var_hdr.extend_from_slice(&addr_buf);
            var_hdr.extend_from_slice(&(pad_len as u16).to_be_bytes());
            if pad_len > 0 {
                let mut pad = vec![0u8; pad_len];
                let _ = random_bytes(&mut pad);
                var_hdr.extend_from_slice(&pad);
            }
            var_hdr.extend_from_slice(&first_payload[..take]);

            self.tx_buf
                .reserve(self.tx_salt.len() + 11 + AEAD_TAG_LEN + var_hdr.len() + AEAD_TAG_LEN);
            self.tx_buf.extend_from_slice(&self.tx_salt);

            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let mut fixed = [0u8; 11];
            fixed[0] = 0; // HeaderTypeClientStream
            fixed[1..9].copy_from_slice(&now.to_be_bytes());
            fixed[9..11].copy_from_slice(&(var_hdr.len() as u16).to_be_bytes());

            let ftag = self
                .tx_cipher
                .seal_in_place_detached(&self.tx_nonce, &[], &mut fixed)
                .map_err(|e| io::Error::other(e.to_string()))?;
            increment_nonce_le(&mut self.tx_nonce);
            self.tx_buf.extend_from_slice(&fixed);
            self.tx_buf.extend_from_slice(&ftag);

            let vtag = self
                .tx_cipher
                .seal_in_place_detached(&self.tx_nonce, &[], &mut var_hdr)
                .map_err(|e| io::Error::other(e.to_string()))?;
            increment_nonce_le(&mut self.tx_nonce);
            self.tx_buf.extend_from_slice(&var_hdr);
            self.tx_buf.extend_from_slice(&vtag);

            self.tx_header_sent = true;
            Ok(take)
        } else {
            // Legacy SS AEAD: bundle target address + initial payload into first AEAD chunk!
            let mut first_chunk = Vec::with_capacity(64 + first_payload.len().min(MAX_SS_PAYLOAD));
            self.target.encode_socks5(&mut first_chunk)?;
            let max_init = MAX_SS_PAYLOAD.saturating_sub(first_chunk.len());
            let take = first_payload.len().min(max_init);
            first_chunk.extend_from_slice(&first_payload[..take]);
            self.tx_buf
                .reserve(self.tx_salt.len() + 2 + AEAD_TAG_LEN + first_chunk.len() + AEAD_TAG_LEN);
            self.tx_buf.extend_from_slice(&self.tx_salt);
            self.encrypt_aead_chunk(&first_chunk)?;
            self.tx_header_sent = true;
            Ok(take)
        }
    }

    fn compact_raw_in(&mut self) {
        if self.raw_pos > 0 {
            if self.raw_pos >= self.raw_end {
                self.reset_raw_in();
            } else {
                self.raw_in.copy_within(self.raw_pos..self.raw_end, 0);
                self.raw_end -= self.raw_pos;
                self.raw_pos = 0;
            }
        }
    }

    fn reset_raw_in(&mut self) {
        if self.raw_in.capacity() > SS_RETAIN_BUF_CAP {
            self.raw_in = Vec::new();
        }
        self.raw_pos = 0;
        self.raw_end = 0;
    }

    fn clear_tx_buf(&mut self) {
        if self.tx_buf.capacity() > SS_RETAIN_BUF_CAP {
            self.tx_buf = Vec::new();
        } else {
            self.tx_buf.clear();
        }
        self.tx_pos = 0;
    }

    fn mark_read_failed(&mut self) {
        self.rx_phase = RxPhase::Failed;
        self.raw_in = Vec::new();
        self.raw_pos = 0;
        self.raw_end = 0;
        self.plain_in = Vec::new();
        self.plain_pos = 0;
    }

    fn mark_write_failed(&mut self) {
        self.write_failed = true;
        self.tx_buf = Vec::new();
        self.tx_pos = 0;
    }
}

impl AsyncRead for ShadowsocksTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.as_mut().get_mut();

        if this.plain_pos < this.plain_in.len() {
            let avail = &this.plain_in[this.plain_pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            this.plain_pos += n;
            if this.plain_pos == this.plain_in.len() {
                if this.plain_in.capacity() > SS_RETAIN_BUF_CAP {
                    this.plain_in = Vec::new();
                } else {
                    this.plain_in.clear();
                }
                this.plain_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }

        if this.read_eof {
            return Poll::Ready(Ok(()));
        }

        loop {
            let avail = this.raw_end - this.raw_pos;
            match this.rx_phase {
                RxPhase::Failed => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Shadowsocks TCP read stream failed",
                    )));
                }
                RxPhase::ReadSalt => {
                    let salt_len = this.kind.salt_len();
                    if avail >= salt_len {
                        let salt = this.raw_in[this.raw_pos..this.raw_pos + salt_len].to_vec();
                        this.raw_pos += salt_len;
                        // Reject reflected client salt (prevents Shadowsocks AEAD reflection attacks).
                        if salt == this.tx_salt {
                            this.mark_read_failed();
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "Shadowsocks server reflected client TCP salt",
                            )));
                        }
                        let cipher = match this.kind.derive_session_cipher(&this.master_key, &salt)
                        {
                            Ok(c) => c,
                            Err(e) => {
                                this.mark_read_failed();
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    e.to_string(),
                                )));
                            }
                        };
                        this.rx_cipher = Some(cipher);
                        this.rx_nonce = [0u8; AEAD_NONCE_LEN];
                        this.rx_phase = if this.kind.is_2022() {
                            RxPhase::Read2022FixedHeader
                        } else {
                            RxPhase::ReadChunkLen
                        };
                        continue;
                    }
                }
                RxPhase::Read2022FixedHeader => {
                    let hdr_len = 1 + 8 + this.kind.salt_len() + 2;
                    let need = hdr_len + AEAD_TAG_LEN;
                    if avail >= need {
                        let mut hdr = this.raw_in[this.raw_pos..this.raw_pos + hdr_len].to_vec();
                        let mut tag = [0u8; AEAD_TAG_LEN];
                        tag.copy_from_slice(
                            &this.raw_in[this.raw_pos + hdr_len..this.raw_pos + need],
                        );
                        this.raw_pos += need;
                        let cipher = this.rx_cipher.as_ref().unwrap();
                        if let Err(e) =
                            cipher.open_in_place_detached(&this.rx_nonce, &[], &mut hdr, &tag)
                        {
                            this.mark_read_failed();
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                e.to_string(),
                            )));
                        }
                        increment_nonce_le(&mut this.rx_nonce);
                        if hdr[0] != 1 {
                            this.mark_read_failed();
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("SS-2022 invalid server header type {}", hdr[0]),
                            )));
                        }
                        let srv_ts = u64::from_be_bytes([
                            hdr[1], hdr[2], hdr[3], hdr[4], hdr[5], hdr[6], hdr[7], hdr[8],
                        ]);
                        if unix_now_secs().abs_diff(srv_ts) > SS2022_MAX_TIME_DIFF_SECS {
                            this.mark_read_failed();
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "SS-2022 server response timestamp drift exceeds 30s",
                            )));
                        }
                        let req_salt_start = 9;
                        let req_salt_end = 9 + this.kind.salt_len();
                        if hdr[req_salt_start..req_salt_end] != this.tx_salt[..] {
                            this.mark_read_failed();
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "SS-2022 server echoed mismatched request salt",
                            )));
                        }
                        let first_len =
                            u16::from_be_bytes([hdr[req_salt_end], hdr[req_salt_end + 1]]) as usize;
                        this.rx_phase = if first_len > 0 {
                            RxPhase::Read2022FirstChunk(first_len)
                        } else {
                            RxPhase::ReadChunkLen
                        };
                        continue;
                    }
                }
                RxPhase::Read2022FirstChunk(plen) | RxPhase::ReadChunkPayload(plen) => {
                    let need = plen + AEAD_TAG_LEN;
                    if avail >= need {
                        let start = this.raw_pos;
                        let mut tag = [0u8; AEAD_TAG_LEN];
                        tag.copy_from_slice(&this.raw_in[start + plen..start + need]);
                        this.raw_pos += need;
                        let reset_raw = this.raw_pos == this.raw_end;
                        let cipher = this.rx_cipher.as_ref().unwrap();
                        let data = &mut this.raw_in[start..start + plen];
                        if let Err(e) =
                            cipher.open_in_place_detached(&this.rx_nonce, &[], data, &tag)
                        {
                            this.mark_read_failed();
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                e.to_string(),
                            )));
                        }
                        increment_nonce_le(&mut this.rx_nonce);
                        this.rx_phase = RxPhase::ReadChunkLen;

                        if data.is_empty() {
                            if reset_raw {
                                this.reset_raw_in();
                            }
                            continue;
                        }
                        let n = data.len().min(buf.remaining());
                        buf.put_slice(&data[..n]);
                        if n < data.len() {
                            this.plain_in.extend_from_slice(&data[n..]);
                            this.plain_pos = 0;
                        }
                        if reset_raw {
                            this.reset_raw_in();
                        }
                        return Poll::Ready(Ok(()));
                    }
                }
                RxPhase::ReadChunkLen => {
                    let need = 2 + AEAD_TAG_LEN;
                    if avail >= need {
                        let mut len_b = [this.raw_in[this.raw_pos], this.raw_in[this.raw_pos + 1]];
                        let mut tag = [0u8; AEAD_TAG_LEN];
                        tag.copy_from_slice(&this.raw_in[this.raw_pos + 2..this.raw_pos + need]);
                        this.raw_pos += need;
                        let cipher = this.rx_cipher.as_ref().unwrap();
                        if let Err(e) =
                            cipher.open_in_place_detached(&this.rx_nonce, &[], &mut len_b, &tag)
                        {
                            this.mark_read_failed();
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                e.to_string(),
                            )));
                        }
                        increment_nonce_le(&mut this.rx_nonce);
                        let raw_len = u16::from_be_bytes(len_b);
                        let plen = if this.kind.is_2022() {
                            raw_len as usize
                        } else {
                            if raw_len as usize > MAX_SS_PAYLOAD {
                                this.mark_read_failed();
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!(
                                        "legacy Shadowsocks chunk length {raw_len:#06x} exceeds 0x3FFF"
                                    ),
                                )));
                            }
                            raw_len as usize
                        };
                        this.rx_phase = RxPhase::ReadChunkPayload(plen);
                        continue;
                    }
                }
            }

            if this.raw_pos >= this.raw_end {
                this.reset_raw_in();
            } else if this.raw_pos >= 16_384 {
                this.compact_raw_in();
            }
            let min_buf_len = this.raw_end + 16_384;
            if this.raw_in.len() < min_buf_len {
                this.raw_in.resize(min_buf_len, 0);
            }
            let read_end = (this.raw_end + 16_384).min(this.raw_in.len());
            let mut rbuf = ReadBuf::new(&mut this.raw_in[this.raw_end..read_end]);
            match Pin::new(&mut this.io).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
                Poll::Ready(Err(e)) => {
                    this.mark_read_failed();
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(())) => {
                    let n = rbuf.filled().len();
                    this.raw_end += n;
                    if n == 0 {
                        let truncated = this.raw_pos < this.raw_end
                            || matches!(
                                this.rx_phase,
                                RxPhase::Read2022FixedHeader
                                    | RxPhase::Read2022FirstChunk(_)
                                    | RxPhase::ReadChunkPayload(_)
                            );
                        if truncated {
                            this.mark_read_failed();
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated Shadowsocks TCP stream at EOF",
                            )));
                        }
                        this.raw_in = Vec::new();
                        this.raw_pos = 0;
                        this.raw_end = 0;
                        this.read_eof = true;
                        return Poll::Ready(Ok(()));
                    }
                }
            }
        }
    }
}

impl AsyncWrite for ShadowsocksTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if this.write_failed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Shadowsocks TCP write stream closed after fatal error",
            )));
        }

        while this.tx_pos < this.tx_buf.len() {
            match Pin::new(&mut this.io).poll_write(cx, &this.tx_buf[this.tx_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Err(e)) => {
                    this.mark_write_failed();
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(0)) => {
                    this.mark_write_failed();
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "shadowsocks TCP closed",
                    )));
                }
                Poll::Ready(Ok(n)) => this.tx_pos += n,
            }
        }
        this.clear_tx_buf();

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let consumed = if !this.tx_header_sent {
            match this.encode_initial_tx(buf) {
                Ok(n) => n,
                Err(e) => {
                    this.mark_write_failed();
                    return Poll::Ready(Err(e));
                }
            }
        } else {
            let take = buf.len().min(MAX_SS_PAYLOAD);
            if let Err(e) = this.encrypt_aead_chunk(&buf[..take]) {
                this.mark_write_failed();
                return Poll::Ready(Err(e));
            }
            take
        };

        while this.tx_pos < this.tx_buf.len() {
            match Pin::new(&mut this.io).poll_write(cx, &this.tx_buf[this.tx_pos..]) {
                Poll::Pending => break,
                Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::Interrupted => break,
                Poll::Ready(Err(e)) => {
                    this.mark_write_failed();
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(0)) => {
                    this.mark_write_failed();
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "shadowsocks TCP closed",
                    )));
                }
                Poll::Ready(Ok(n)) => this.tx_pos += n,
            }
        }
        if this.tx_pos == this.tx_buf.len() {
            this.clear_tx_buf();
        }
        Poll::Ready(Ok(consumed))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.write_failed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Shadowsocks TCP write stream closed after fatal error",
            )));
        }
        // Allow server-speaks-first protocols (SSH/SMTP) to flush the SS request header alone
        // when the client does not send initial payload bytes.
        if !this.tx_header_sent
            && let Err(e) = this.encode_initial_tx(&[])
        {
            this.mark_write_failed();
            return Poll::Ready(Err(e));
        }
        while this.tx_pos < this.tx_buf.len() {
            match Pin::new(&mut this.io).poll_write(cx, &this.tx_buf[this.tx_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Err(e)) => {
                    this.mark_write_failed();
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(0)) => {
                    this.mark_write_failed();
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "shadowsocks TCP closed during flush",
                    )));
                }
                Poll::Ready(Ok(n)) => this.tx_pos += n,
            }
        }
        this.clear_tx_buf();
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.as_mut().get_mut().io).poll_shutdown(cx)
    }
}

#[cfg(target_pointer_width = "64")]
const SS_RX_SCRATCH_POOL_MAX: usize = 8;
#[cfg(not(target_pointer_width = "64"))]
const SS_RX_SCRATCH_POOL_MAX: usize = 4;

static SS_RX_SCRATCH_POOL: std::sync::Mutex<Vec<Vec<u8>>> = std::sync::Mutex::new(Vec::new());

struct SsRxScratchGuard(Vec<u8>);

impl SsRxScratchGuard {
    fn acquire() -> Self {
        let mut buf = SS_RX_SCRATCH_POOL
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pop()
            .unwrap_or_else(|| vec![0u8; 65_535]);
        if buf.len() != 65_535 {
            buf.resize(65_535, 0);
        }
        Self(buf)
    }
}

impl Drop for SsRxScratchGuard {
    fn drop(&mut self) {
        let buf = std::mem::take(&mut self.0);
        if buf.capacity() >= 65_535 {
            let mut pool = SS_RX_SCRATCH_POOL.lock().unwrap_or_else(|e| e.into_inner());
            if pool.len() < SS_RX_SCRATCH_POOL_MAX {
                pool.push(buf);
            }
        }
    }
}

enum SsUdpBackend {
    Direct(UdpSocket),
    Detour(Box<dyn PacketStream>, TargetAddr),
}

struct ShadowsocksUdpStream {
    backend: SsUdpBackend,
    cipher_kind: SsCipherKind,
    master_key: Arc<Zeroizing<Vec<u8>>>,
    session_id: u64,
    packet_id: AtomicU64,
    /// Pre-expanded AES-ECB key schedule & TX session cipher for SS-2022 (zero per-packet KDF).
    ss2022_ecb: Option<Ss2022AesEcb>,
    ss2022_tx_cipher: Option<AeadCipher>,
    /// Cached `(server_session_id, rx_cipher)` avoiding per-packet BLAKE3 + AES-GCM init on RX.
    /// Only updated AFTER AEAD authentication + session_id verification succeed.
    ss2022_rx_cache: std::sync::Mutex<Option<(u64, Arc<AeadCipher>)>>,
    replay: std::sync::Mutex<Ss2022ReplayWindow>,
    legacy_salts: std::sync::Mutex<LegacyUdpSaltFilter>,
}

impl ShadowsocksUdpStream {
    fn encode_udp_packet(&self, data: &[u8], target: &TargetAddr) -> io::Result<Vec<u8>> {
        let mut pkt = Vec::with_capacity(64 + data.len());
        if self.cipher_kind.is_2022() {
            if self.cipher_kind == SsCipherKind::Blake3ChaCha20Poly1305 {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "SS-2022 ChaCha20 XChaCha20 UDP not yet enabled; use AES-GCM SS-2022 or legacy ChaCha20",
                ));
            }
            let pkt_id = self.packet_id.fetch_add(1, Ordering::Relaxed);
            let mut hdr = [0u8; 16];
            hdr[0..8].copy_from_slice(&self.session_id.to_be_bytes());
            hdr[8..16].copy_from_slice(&pkt_id.to_be_bytes());

            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&hdr[4..16]);
            let cipher = self
                .ss2022_tx_cipher
                .as_ref()
                .ok_or_else(|| io::Error::other("missing SS-2022 TX cipher"))?;
            let ecb = self
                .ss2022_ecb
                .as_ref()
                .ok_or_else(|| io::Error::other("missing SS-2022 AES-ECB cipher"))?;

            ecb.encrypt_block(&mut hdr);
            pkt.extend_from_slice(&hdr);

            let now = unix_now_secs();
            let body_start = pkt.len();
            pkt.push(0); // client packet type
            pkt.extend_from_slice(&now.to_be_bytes());
            pkt.extend_from_slice(&0u16.to_be_bytes()); // padding_len
            target.encode_socks5(&mut pkt)?;
            pkt.extend_from_slice(data);

            let tag = cipher
                .seal_in_place_detached(&nonce, &[], &mut pkt[body_start..])
                .map_err(|e| io::Error::other(e.to_string()))?;
            pkt.extend_from_slice(&tag);
        } else {
            let mut salt = [0u8; 32];
            let slen = self.cipher_kind.salt_len();
            random_bytes(&mut salt[..slen]).map_err(|e| io::Error::other(e.to_string()))?;
            let cipher = self
                .cipher_kind
                .derive_session_cipher(&self.master_key, &salt[..slen])
                .map_err(|e| io::Error::other(e.to_string()))?;
            {
                let mut filt = self.legacy_salts.lock().unwrap_or_else(|e| e.into_inner());
                filt.record_sent(&salt[..slen]);
            }
            pkt.extend_from_slice(&salt[..slen]);
            let body_start = pkt.len();
            target.encode_socks5(&mut pkt)?;
            pkt.extend_from_slice(data);
            let tag = cipher
                .seal_in_place_detached(&[0u8; AEAD_NONCE_LEN], &[], &mut pkt[body_start..])
                .map_err(|e| io::Error::other(e.to_string()))?;
            pkt.extend_from_slice(&tag);
        }
        Ok(pkt)
    }

    fn lookup_or_derive_ss2022_rx_cipher(
        &self,
        srv_sid: u64,
        sid_bytes: &[u8],
    ) -> Option<(Arc<AeadCipher>, bool)> {
        if let Some((cached_sid, ref c)) = *self
            .ss2022_rx_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            && cached_sid == srv_sid
        {
            return Some((Arc::clone(c), true));
        }
        let subkey = Zeroizing::new(awgm_crypto::aead::ss2022_session_subkey(
            &self.master_key,
            sid_bytes,
            self.cipher_kind.key_len(),
        ));
        let cipher = Arc::new(AeadCipher::new(self.cipher_kind, &subkey).ok()?);
        Some((cipher, false))
    }

    fn decode_udp_packet(&self, raw: &mut [u8], buf: &mut [u8]) -> Option<(usize, TargetAddr)> {
        if self.cipher_kind.is_2022() {
            if raw.len() < 16 + AEAD_TAG_LEN + 19 {
                return None;
            }
            let ecb = self.ss2022_ecb.as_ref()?;
            let mut hdr = [0u8; 16];
            hdr.copy_from_slice(&raw[..16]);
            ecb.decrypt_block(&mut hdr);
            let srv_sid = u64::from_be_bytes(hdr[0..8].try_into().unwrap());
            let pkt_id = u64::from_be_bytes(hdr[8..16].try_into().unwrap());
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&hdr[4..16]);
            let (cipher, from_cache) =
                self.lookup_or_derive_ss2022_rx_cipher(srv_sid, &hdr[0..8])?;
            let tag_start = raw.len() - AEAD_TAG_LEN;
            let mut tag = [0u8; AEAD_TAG_LEN];
            tag.copy_from_slice(&raw[tag_start..]);
            let body = &mut raw[16..tag_start];
            if cipher
                .open_in_place_detached(&nonce, &[], body, &tag)
                .is_err()
            {
                return None;
            }
            if body.len() < 19 || body[0] != 1 {
                return None;
            }
            let srv_ts = u64::from_be_bytes([
                body[1], body[2], body[3], body[4], body[5], body[6], body[7], body[8],
            ]);
            if unix_now_secs().abs_diff(srv_ts) > SS2022_MAX_TIME_DIFF_SECS {
                return None;
            }
            if body[9..17] != self.session_id.to_be_bytes() {
                return None;
            }
            {
                let mut win = self.replay.lock().unwrap_or_else(|e| e.into_inner());
                if !win.check_and_accept(srv_sid, pkt_id) {
                    return None;
                }
            }
            if !from_cache {
                *self
                    .ss2022_rx_cache
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = Some((srv_sid, cipher));
            }
            let pad_len = u16::from_be_bytes([body[17], body[18]]) as usize;
            let addr_start = 19 + pad_len;
            if addr_start >= body.len() {
                return None;
            }
            let (addr, consumed) = TargetAddr::decode_socks5_slice(&body[addr_start..]).ok()?;
            let payload = &body[addr_start + consumed..];
            let copy_n = payload.len().min(buf.len());
            buf[..copy_n].copy_from_slice(&payload[..copy_n]);
            Some((copy_n, addr))
        } else {
            let slen = self.cipher_kind.salt_len();
            if raw.len() < slen + AEAD_TAG_LEN + 1 {
                return None;
            }
            let salt = &raw[..slen];
            {
                let filt = self.legacy_salts.lock().unwrap_or_else(|e| e.into_inner());
                if filt.is_reflected_or_replayed(salt) {
                    return None;
                }
            }
            let cipher = self
                .cipher_kind
                .derive_session_cipher(&self.master_key, salt)
                .ok()?;
            let tag_start = raw.len() - AEAD_TAG_LEN;
            let mut tag = [0u8; AEAD_TAG_LEN];
            tag.copy_from_slice(&raw[tag_start..]);
            let body = &mut raw[slen..tag_start];
            if cipher
                .open_in_place_detached(&[0u8; AEAD_NONCE_LEN], &[], body, &tag)
                .is_err()
            {
                return None;
            }
            {
                let mut filt = self.legacy_salts.lock().unwrap_or_else(|e| e.into_inner());
                if !filt.check_and_record_verified_rx(&raw[..slen]) {
                    return None;
                }
            }
            let body = &raw[slen..tag_start];
            let (addr, consumed) = TargetAddr::decode_socks5_slice(body).ok()?;
            let payload = &body[consumed..];
            let copy_n = payload.len().min(buf.len());
            buf[..copy_n].copy_from_slice(&payload[..copy_n]);
            Some((copy_n, addr))
        }
    }
}

impl PacketStream for ShadowsocksUdpStream {
    fn try_send_to(&self, data: &[u8], target: &TargetAddr) -> Option<io::Result<usize>> {
        // Avoid encrypting before knowing whether a detoured inner PacketStream supports sync send.
        let SsUdpBackend::Direct(sock) = &self.backend else {
            return None;
        };
        let pkt = match self.encode_udp_packet(data, target) {
            Ok(p) => p,
            Err(e) => return Some(Err(e)),
        };
        match sock.try_send(&pkt) {
            Ok(_) => Some(Ok(data.len())),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                None
            }
            Err(e) => Some(Err(e)),
        }
    }

    fn try_recv_from(&self, buf: &mut [u8]) -> io::Result<Option<(usize, TargetAddr)>> {
        if self.cipher_kind == SsCipherKind::Blake3ChaCha20Poly1305 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "SS-2022 ChaCha20 UDP is not supported",
            ));
        }
        let mut raw = SsRxScratchGuard::acquire();
        for _ in 0..8 {
            let n = match &self.backend {
                SsUdpBackend::Direct(sock) => match sock.try_recv(&mut raw.0) {
                    Ok(n) => n,
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) =>
                    {
                        break;
                    }
                    Err(e) => return Err(e),
                },
                SsUdpBackend::Detour(ps, _) => match ps.try_recv_from(&mut raw.0) {
                    Ok(Some((n, _))) => n,
                    Ok(None) => break,
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) =>
                    {
                        break;
                    }
                    Err(e) => return Err(e),
                },
            };
            if let Some(decoded) = self.decode_udp_packet(&mut raw.0[..n], buf) {
                return Ok(Some(decoded));
            }
        }
        Ok(None)
    }

    fn send_to<'a>(
        &'a self,
        data: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            let pkt = self.encode_udp_packet(data, target)?;
            match &self.backend {
                SsUdpBackend::Direct(sock) => {
                    sock.send(&pkt).await?;
                }
                SsUdpBackend::Detour(ps, srv) => {
                    ps.send_to(&pkt, srv).await?;
                }
            }
            Ok(data.len())
        })
    }

    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, TargetAddr)>> {
        Box::pin(async move {
            if self.cipher_kind == SsCipherKind::Blake3ChaCha20Poly1305 {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "SS-2022 ChaCha20 UDP is not supported",
                ));
            }
            let mut detour_sync_misses: u8 = 0;
            loop {
                // Acquire pooled 65 KiB scratch ONLY after readiness for direct sockets so idle
                // flows pin 0 bytes on 64 MiB routers while full-size UDP datagrams never truncate
                // before AEAD verification and active flows allocate 0 bytes/pkt.
                let (mut raw, n) = match &self.backend {
                    SsUdpBackend::Direct(sock) => {
                        sock.readable().await?;
                        let mut tmp = SsRxScratchGuard::acquire();
                        match sock.try_recv(&mut tmp.0) {
                            Ok(n) => (tmp, n),
                            Err(e)
                                if matches!(
                                    e.kind(),
                                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                                ) =>
                            {
                                continue;
                            }
                            Err(e) => return Err(e),
                        }
                    }
                    SsUdpBackend::Detour(ps, _) => {
                        // Try a non-blocking full-64 KiB pooled read first (zero bytes pinned across
                        // `.await`), falling back to a bounded `cap`-sized buffer across `.await` so
                        // idle detoured TUN flows pin ~2–2.7 KiB instead of 64 KiB on MIPS routers.
                        let mut sync_hit: Option<(SsRxScratchGuard, usize)> = None;
                        {
                            let mut tmp = SsRxScratchGuard::acquire();
                            match ps.try_recv_from(&mut tmp.0) {
                                Ok(Some((n, _))) => sync_hit = Some((tmp, n)),
                                Ok(None) => {}
                                Err(e)
                                    if matches!(
                                        e.kind(),
                                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                                    ) => {}
                                Err(e) => return Err(e),
                            }
                        }
                        if let Some((mut raw, n)) = sync_hit {
                            if let Some(res) = self.decode_udp_packet(&mut raw.0[..n], buf) {
                                return Ok(res);
                            }
                            // Drop pooled 64 KiB scratch BEFORE any cooperative yield so a flood
                            // of spoofed/replayed UDP datagrams cannot starve the Tokio worker or
                            // pin a scratch buffer across `.await`.
                            drop(raw);
                            detour_sync_misses = detour_sync_misses.saturating_add(1);
                            if detour_sync_misses >= 8 {
                                detour_sync_misses = 0;
                                tokio::task::yield_now().await;
                            }
                            continue;
                        }
                        detour_sync_misses = 0;
                        let overhead = if self.cipher_kind.is_2022() {
                            1280
                        } else {
                            512
                        };
                        let cap = buf.len().saturating_add(overhead).clamp(2048, 65_535);
                        let mut tmp = vec![0u8; cap];
                        let (n, _) = ps.recv_from(&mut tmp).await?;
                        if let Some(res) = self.decode_udp_packet(&mut tmp[..n], buf) {
                            return Ok(res);
                        }
                        continue;
                    }
                };
                if let Some(res) = self.decode_udp_packet(&mut raw.0[..n], buf) {
                    return Ok(res);
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ss2022_replay_window_blocks_duplicates_and_stale_packets() {
        let mut w = Ss2022ReplayWindow::default();
        assert!(w.check_and_accept(1, 0));
        assert!(!w.check_and_accept(1, 0)); // duplicate
        assert!(w.check_and_accept(1, 5));
        assert!(w.check_and_accept(1, 3)); // out-of-order within window
        assert!(!w.check_and_accept(1, 3)); // duplicate out-of-order
        assert!(w.check_and_accept(1, 100));
        assert!(!w.check_and_accept(1, 36)); // 100 - 36 == 64 -> outside window
        assert!(w.check_and_accept(1, 37)); // 100 - 37 == 63 -> inside window
        assert!(w.check_and_accept(2, 0)); // independent server session
    }

    #[tokio::test]
    async fn shadowsocks_legacy_rejects_tcp_salt_reflection_and_udp_salt_replay() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let kind = SsCipherKind::Aes128Gcm;
        let master_key = Arc::new(Zeroizing::new(kind.derive_master_key("pw").unwrap()));
        let (cli, mut srv) = tokio::io::duplex(4096);
        let mut ss = ShadowsocksTcpStream::new(
            Box::new(cli),
            kind,
            Arc::clone(&master_key),
            TargetAddr::from_host_port("example.com", 443),
        )
        .unwrap();
        // Lazy TCP buffers start at 0 capacity.
        assert_eq!(ss.tx_buf.capacity(), 0);
        assert_eq!(ss.raw_in.capacity(), 0);
        assert_eq!(ss.plain_in.capacity(), 0);

        let reflected_salt = ss.tx_salt.clone();
        srv.write_all(&reflected_salt).await.unwrap();
        srv.flush().await.unwrap();
        let mut out = [0u8; 16];
        let err = ss.read(&mut out).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // Legacy UDP salt filter rejects reflected sent salts and replayed verified RX salts.
        let mut filt = LegacyUdpSaltFilter::default();
        let sent_salt = [0x11u8; 16];
        let rx_salt = [0x22u8; 16];
        filt.record_sent(&sent_salt);
        assert!(filt.is_reflected_or_replayed(&sent_salt));
        assert!(!filt.check_and_record_verified_rx(&sent_salt));
        assert!(filt.check_and_record_verified_rx(&rx_salt));
        assert!(!filt.check_and_record_verified_rx(&rx_salt));
    }

    #[tokio::test]
    async fn ss2022_rx_cache_ignores_unauthenticated_packets() {
        let kind = SsCipherKind::Blake3Aes128Gcm;
        let master_key = Arc::new(Zeroizing::new(vec![0x33u8; 16]));
        let ecb = Ss2022AesEcb::new(&master_key).unwrap();
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stream = ShadowsocksUdpStream {
            backend: SsUdpBackend::Direct(sock),
            cipher_kind: kind,
            master_key: Arc::clone(&master_key),
            session_id: 0x1122_3344_5566_7788,
            packet_id: AtomicU64::new(0),
            ss2022_ecb: Some(ecb),
            ss2022_tx_cipher: None,
            ss2022_rx_cache: std::sync::Mutex::new(None),
            replay: std::sync::Mutex::new(Ss2022ReplayWindow::default()),
            legacy_salts: std::sync::Mutex::new(LegacyUdpSaltFilter::default()),
        };

        // Pre-seed a legitimate cached server session cipher.
        let valid_sid: u64 = 0xAABB_CCDD_EEFF_0011;
        let subkey =
            awgm_crypto::aead::ss2022_session_subkey(&master_key, &valid_sid.to_be_bytes(), 16);
        let valid_cipher = Arc::new(AeadCipher::new(kind, &subkey).unwrap());
        *stream.ss2022_rx_cache.lock().unwrap() = Some((valid_sid, Arc::clone(&valid_cipher)));

        // Feed a spoofed/corrupted packet decoding to a random server session ID -> must fail
        // AEAD verification AND leave the legitimate cached session intact.
        let mut bogus = vec![0x99u8; 64];
        let mut out = [0u8; 64];
        assert!(stream.decode_udp_packet(&mut bogus, &mut out).is_none());
        let cached = stream.ss2022_rx_cache.lock().unwrap();
        assert_eq!(cached.as_ref().map(|(s, _)| *s), Some(valid_sid));
        assert!(Arc::ptr_eq(&cached.as_ref().unwrap().1, &valid_cipher));
        drop(cached);

        // Replay of an old-session authentic packet already recorded in replay window must be
        // rejected BEFORE touching `ss2022_rx_cache` so active `valid_sid` is never evicted.
        let old_sid: u64 = 0x1020_3040_5060_7080;
        let old_pkt_id: u64 = 7;
        assert!(
            stream
                .replay
                .lock()
                .unwrap()
                .check_and_accept(old_sid, old_pkt_id)
        );
        let old_subkey =
            awgm_crypto::aead::ss2022_session_subkey(&master_key, &old_sid.to_be_bytes(), 16);
        let old_cipher = AeadCipher::new(kind, &old_subkey).unwrap();
        let mut hdr = [0u8; 16];
        hdr[0..8].copy_from_slice(&old_sid.to_be_bytes());
        hdr[8..16].copy_from_slice(&old_pkt_id.to_be_bytes());
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&hdr[4..16]);
        let mut body = Vec::new();
        body.push(1u8);
        body.extend_from_slice(&unix_now_secs().to_be_bytes());
        body.extend_from_slice(&stream.session_id.to_be_bytes());
        body.extend_from_slice(&0u16.to_be_bytes());
        TargetAddr::Ip("1.1.1.1:53".parse().unwrap())
            .encode_socks5(&mut body)
            .unwrap();
        body.extend_from_slice(b"replay");
        let tag = old_cipher
            .seal_in_place_detached(&nonce, &[], &mut body)
            .unwrap();
        stream.ss2022_ecb.as_ref().unwrap().encrypt_block(&mut hdr);
        let mut replayed = Vec::with_capacity(16 + body.len() + 16);
        replayed.extend_from_slice(&hdr);
        replayed.extend_from_slice(&body);
        replayed.extend_from_slice(&tag);
        assert!(stream.decode_udp_packet(&mut replayed, &mut out).is_none());
        let cached2 = stream.ss2022_rx_cache.lock().unwrap();
        assert_eq!(cached2.as_ref().map(|(s, _)| *s), Some(valid_sid));
        assert!(Arc::ptr_eq(&cached2.as_ref().unwrap().1, &valid_cipher));
    }

    #[tokio::test]
    async fn detour_udp_recv_from_yields_cooperatively_during_invalid_sync_burst() {
        use std::collections::VecDeque;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        struct BurstPacketStream {
            pkts: std::sync::Mutex<VecDeque<Vec<u8>>>,
            src: TargetAddr,
        }
        impl PacketStream for BurstPacketStream {
            fn send_to<'a>(
                &'a self,
                _data: &'a [u8],
                _target: &'a TargetAddr,
            ) -> awgm_proto::BoxFuture<'a, io::Result<usize>> {
                Box::pin(async { Ok(0) })
            }
            fn recv_from<'a>(
                &'a self,
                buf: &'a mut [u8],
            ) -> awgm_proto::BoxFuture<'a, io::Result<(usize, TargetAddr)>> {
                Box::pin(async move {
                    if let Some(p) = self.pkts.lock().unwrap().pop_front() {
                        let n = p.len().min(buf.len());
                        buf[..n].copy_from_slice(&p[..n]);
                        return Ok((n, self.src.clone()));
                    }
                    Err(io::Error::new(io::ErrorKind::UnexpectedEof, "empty"))
                })
            }
            fn try_recv_from(&self, buf: &mut [u8]) -> io::Result<Option<(usize, TargetAddr)>> {
                if let Some(p) = self.pkts.lock().unwrap().pop_front() {
                    let n = p.len().min(buf.len());
                    buf[..n].copy_from_slice(&p[..n]);
                    return Ok(Some((n, self.src.clone())));
                }
                Ok(None)
            }
        }

        let kind = SsCipherKind::Blake3Aes128Gcm;
        let master_key = vec![0x42u8; 16];
        let ecb = Ss2022AesEcb::new(&master_key).unwrap();
        let client_sid: u64 = 0x1122_3344_5566_7788;
        let srv_sid: u64 = 0x8877_6655_4433_2211;
        let subkey =
            awgm_crypto::aead::ss2022_session_subkey(&master_key, &srv_sid.to_be_bytes(), 16);
        let srv_cipher = AeadCipher::new(kind, &subkey).unwrap();

        let mut hdr = [0u8; 16];
        hdr[0..8].copy_from_slice(&srv_sid.to_be_bytes());
        hdr[8..16].copy_from_slice(&1u64.to_be_bytes());
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&hdr[4..16]);
        let mut body = Vec::new();
        body.push(1u8);
        body.extend_from_slice(&unix_now_secs().to_be_bytes());
        body.extend_from_slice(&client_sid.to_be_bytes());
        body.extend_from_slice(&0u16.to_be_bytes());
        TargetAddr::Ip("8.8.8.8:53".parse().unwrap())
            .encode_socks5(&mut body)
            .unwrap();
        body.extend_from_slice(b"good-pkt");
        let tag = srv_cipher
            .seal_in_place_detached(&nonce, &[], &mut body)
            .unwrap();
        ecb.encrypt_block(&mut hdr);
        let mut valid_pkt = Vec::with_capacity(16 + body.len() + 16);
        valid_pkt.extend_from_slice(&hdr);
        valid_pkt.extend_from_slice(&body);
        valid_pkt.extend_from_slice(&tag);

        let mut pkts = VecDeque::new();
        for _ in 0..24 {
            pkts.push_back(vec![0xDEu8; 48]); // malformed datagrams
        }
        pkts.push_back(valid_pkt);

        let srv_addr = TargetAddr::Ip("127.0.0.1:8388".parse().unwrap());
        let stream = ShadowsocksUdpStream {
            backend: SsUdpBackend::Detour(
                Box::new(BurstPacketStream {
                    pkts: std::sync::Mutex::new(pkts),
                    src: srv_addr.clone(),
                }),
                srv_addr,
            ),
            cipher_kind: kind,
            master_key: Arc::new(Zeroizing::new(master_key)),
            ss2022_ecb: Some(ecb),
            session_id: client_sid,
            packet_id: AtomicU64::new(1),
            ss2022_tx_cipher: None,
            ss2022_rx_cache: std::sync::Mutex::new(None),
            replay: std::sync::Mutex::new(Ss2022ReplayWindow::default()),
            legacy_salts: std::sync::Mutex::new(LegacyUdpSaltFilter::default()),
        };

        // Run sibling task on the same current-thread runtime: `recv_from` MUST yield during the
        // 24 invalid sync packets so sibling runs before `recv_from` completes.
        let done = Arc::new(AtomicBool::new(false));
        let sibling_ticks = Arc::new(AtomicUsize::new(0));
        let done_c = Arc::clone(&done);
        let ticks_c = Arc::clone(&sibling_ticks);
        let sibling = tokio::spawn(async move {
            while !done_c.load(Ordering::Acquire) {
                ticks_c.fetch_add(1, Ordering::AcqRel);
                tokio::task::yield_now().await;
            }
        });

        let mut out = [0u8; 128];
        let (n, target) = stream.recv_from(&mut out).await.unwrap();
        done.store(true, Ordering::Release);
        sibling.await.unwrap();

        assert_eq!(&out[..n], b"good-pkt");
        assert_eq!(target, TargetAddr::Ip("8.8.8.8:53".parse().unwrap()));
        assert!(
            sibling_ticks.load(Ordering::Acquire) >= 2,
            "detour sync decode miss loop must cooperatively yield to sibling tasks"
        );
    }
}
