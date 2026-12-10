use std::net::SocketAddr;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use socket2::{SockAddr, Socket};

use crate::error::{DesyncError, Result};
use crate::parser::{
    HostAnchors, QuicCryptoFrame, QuicCryptoReassembler, QuicInitialDecrypted, QuicVersion,
    SplitMarker, decrypt_quic_initial, parse_split_markers, resolve_split_positions,
    seal_quic_initial, seal_quic_initial_with_keys, write_varint,
};
use crate::sock::{TtlGuard, is_native_ipv6};
use crate::wire::{
    build_fake_tls_handshake, is_stun_packet, pad_stun_packet, replace_tls_handshake_sni,
};

/// Minimum RFC 9000 UDP datagram size for a QUIC Initial packet (1200 bytes).
pub const QUIC_MIN_INITIAL_SIZE: usize = 1200;

/// Default path MTU cap used for QUIC padding and fake datagrams.
pub const DEFAULT_QUIC_MTU: usize = 1492;

/// Maximum number of QUIC fake repeats allowed in a single plan.
pub const MAX_QUIC_REPEATS: u8 = 16;

/// Default decoy SNI used for fake QUIC Initial and SNI-decoy packets.
pub const DEFAULT_QUIC_DECOY_SNI: &str = "www.google.com";

/// Kind of fake QUIC Initial packet injected before real Initial datagram(s).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuicFakeKind {
    #[default]
    None,
    /// Synthetic wire-valid QUIC Initial packet with fresh random DCID/SCID and decoy SNI.
    Generic,
    /// Cloned real QUIC Initial with the SNI replaced by a decoy and sealed with the **same**
    /// DCID/keys/PN so DPI correlates it with the real flow (sent with low TTL).
    SniDecoy,
}

/// Ordering of QUIC `CRYPTO` frames (and multi-packet Initial datagrams).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuicFrameOrder {
    #[default]
    Forward,
    Reverse,
    /// Move the CRYPTO frame / datagram carrying the SNI hostname last.
    HostLast,
}

/// Configuration for UDP / QUIC Initial desync.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuicDesyncConfig {
    /// Fake QUIC Initial injection mode.
    #[serde(default)]
    pub fake_kind: QuicFakeKind,
    /// Temporary IP TTL / IPv6 hop limit for fake packets (`None` = socket default TTL).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fake_ttl: Option<u8>,
    /// Number of fake packets sent (`0..=16`).
    #[serde(default)]
    pub repeats: u8,
    /// How many real Initial datagrams in a multi-packet flight receive generic fakes (`1..=4`).
    #[serde(default = "default_out_range")]
    pub out_range: u8,
    /// Extra QUIC `PADDING` bytes added to each real Initial packet (`length_offset` / resize,
    /// clamped to `mtu - ip_udp_overhead`).
    #[serde(default)]
    pub pad_extra_bytes: u16,
    /// Optional explicit target datagram length offset (alias/delta added on top of `pad_extra_bytes`,
    /// also applied to STUN packets when `stun_pad` is enabled).
    #[serde(default)]
    pub length_offset: u16,
    /// Markers for splitting QUIC `CRYPTO` frames inside Initial packets (e.g. `sni+1`, `midsld`).
    #[serde(default)]
    pub split_markers: Vec<SplitMarker>,
    /// Ordering of split `CRYPTO` frames / held Initial datagrams.
    #[serde(default)]
    pub order: QuicFrameOrder,
    /// Decoy SNI used in synthetic fake QUIC Initial or SNI-decoy packets.
    #[serde(default = "default_decoy_sni")]
    pub decoy_sni: String,
    /// Path MTU in bytes (default `1492`).
    #[serde(default = "default_mtu")]
    pub mtu: usize,
    /// Delay between emitted datagrams in milliseconds (capped at 100 ms).
    #[serde(default)]
    pub delay_ms: u16,
    /// Also apply RFC 5389 STUN PADDING + FINGERPRINT recalculation if payload is STUN.
    #[serde(default)]
    pub stun_pad: bool,
}

const fn default_out_range() -> u8 {
    1
}

fn default_decoy_sni() -> String {
    DEFAULT_QUIC_DECOY_SNI.to_string()
}

const fn default_mtu() -> usize {
    DEFAULT_QUIC_MTU
}

impl Default for QuicDesyncConfig {
    fn default() -> Self {
        Self {
            fake_kind: QuicFakeKind::None,
            fake_ttl: None,
            repeats: 0,
            out_range: 1,
            pad_extra_bytes: 0,
            length_offset: 0,
            split_markers: Vec::new(),
            order: QuicFrameOrder::Forward,
            decoy_sni: DEFAULT_QUIC_DECOY_SNI.to_string(),
            mtu: DEFAULT_QUIC_MTU,
            delay_ms: 0,
            stun_pad: false,
        }
    }
}

impl QuicDesyncConfig {
    pub fn validate(&self) -> Result<()> {
        if let Some(ttl) = self.fake_ttl
            && ttl == 0
        {
            return Err(DesyncError::InvalidProfile(
                "QUIC fake_ttl must be in 1..=255".into(),
            ));
        }
        if self.repeats > MAX_QUIC_REPEATS {
            return Err(DesyncError::InvalidProfile(format!(
                "QUIC repeats {} exceeds maximum {MAX_QUIC_REPEATS}",
                self.repeats
            )));
        }
        if self.delay_ms > 100 {
            return Err(DesyncError::InvalidProfile(
                "QUIC inter-datagram delay must be <= 100ms".into(),
            ));
        }
        if self.fake_kind == QuicFakeKind::SniDecoy && self.repeats > 0 && self.fake_ttl.is_none() {
            return Err(DesyncError::InvalidProfile(
                "QUIC SniDecoy fake requires explicit fake_ttl so it expires before the real server"
                    .into(),
            ));
        }
        if self.mtu < 576 || self.mtu > u16::MAX as usize {
            return Err(DesyncError::InvalidProfile(format!(
                "QUIC MTU {} must be in 576..={}",
                self.mtu,
                u16::MAX
            )));
        }
        let sni = self.decoy_sni.trim();
        if !sni.is_empty() && !crate::parser::is_valid_hostname_bytes(sni.as_bytes()) {
            return Err(DesyncError::InvalidProfile(format!(
                "invalid QUIC decoy_sni hostname '{}'",
                self.decoy_sni
            )));
        }
        Ok(())
    }

    pub fn with_split_spec(mut self, spec: &str) -> Result<Self> {
        self.split_markers = parse_split_markers(spec)?;
        Ok(self)
    }

    pub const fn total_pad_extra(&self) -> usize {
        (self.pad_extra_bytes as usize).saturating_add(self.length_offset as usize)
    }
}

/// One planned outgoing UDP datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedDatagram {
    pub payload: Vec<u8>,
    /// Temporary IP TTL / IPv6 hop limit for this datagram (`None` = normal socket TTL).
    pub ttl_override: Option<u8>,
    /// True if this datagram is a synthetic/decoy fake rather than real traffic.
    pub is_fake: bool,
}

/// Deterministic UDP / QUIC desync plan ready to transmit or assert in tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuicDesyncPlan {
    pub datagrams: Vec<PlannedDatagram>,
    pub delay: Duration,
}

/// Builds a syntactically valid, AES-128-GCM + header-protected fake QUIC Initial datagram
/// carrying a synthetic TLS 1.3 ClientHello with `decoy_sni`.
pub fn build_fake_quic_initial(
    version: QuicVersion,
    decoy_sni: &str,
    pad_to: usize,
) -> Result<Vec<u8>> {
    let sni = if decoy_sni.trim().is_empty() {
        DEFAULT_QUIC_DECOY_SNI
    } else {
        decoy_sni.trim()
    };
    let hs = build_fake_tls_handshake(sni, 0)?;
    let mut plain = Vec::with_capacity(hs.len() + 8);
    plain.push(0x06); // CRYPTO frame
    write_varint(&mut plain, 0)?;
    write_varint(&mut plain, hs.len() as u64)?;
    plain.extend_from_slice(&hs);

    let mut dcid = [0u8; 8];
    let mut scid = [0u8; 8];
    let _ = getrandom::getrandom(&mut dcid);
    let _ = getrandom::getrandom(&mut scid);
    if dcid == [0u8; 8] {
        dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
    }

    let target = pad_to.max(QUIC_MIN_INITIAL_SIZE);
    seal_quic_initial(version, &dcid, &scid, &[], 0, &plain, target)
}

/// Plans UDP / QUIC Initial desync datagrams for one or more held QUIC Initial datagrams
/// (or a single STUN packet if `cfg.stun_pad` is enabled).
pub fn plan_quic_desync(
    held_datagrams: &[&[u8]],
    cfg: &QuicDesyncConfig,
    is_v6: bool,
) -> Result<QuicDesyncPlan> {
    cfg.validate()?;
    if held_datagrams.is_empty() {
        return Ok(QuicDesyncPlan {
            datagrams: Vec::new(),
            delay: Duration::from_millis(u64::from(cfg.delay_ms)),
        });
    }

    let hdr_ovh = if is_v6 { 48usize } else { 28usize };
    let max_udp_payload = if is_v6 { 65_527usize } else { 65_507usize };
    let mtu_cap = cfg
        .mtu
        .saturating_sub(hdr_ovh)
        .clamp(QUIC_MIN_INITIAL_SIZE, max_udp_payload);
    let extra_pad = cfg.total_pad_extra();

    // Fast path for STUN length-offset padding if payload is STUN, clamped to MTU.
    if cfg.stun_pad && held_datagrams.len() == 1 && is_stun_packet(held_datagrams[0]) {
        let orig = held_datagrams[0];
        let stun_mtu_cap = cfg.mtu.saturating_sub(hdr_ovh).min(max_udp_payload);
        let max_add = stun_mtu_cap.saturating_sub(orig.len()) & !3usize;
        let eff_pad = if extra_pad > 0 {
            (extra_pad.saturating_add(3) & !3usize).min(max_add)
        } else {
            0
        };
        let payload = if eff_pad >= 4 {
            pad_stun_packet(orig, eff_pad)?
        } else {
            orig.to_vec()
        };
        return Ok(QuicDesyncPlan {
            datagrams: vec![PlannedDatagram {
                payload,
                ttl_override: None,
                is_fake: false,
            }],
            delay: Duration::from_millis(u64::from(cfg.delay_ms)),
        });
    }

    let has_split = !cfg.split_markers.is_empty();
    let needs_rewrite = has_split || cfg.order != QuicFrameOrder::Forward || extra_pad > 0;
    let needs_decrypt = needs_rewrite || cfg.fake_kind == QuicFakeKind::SniDecoy;

    let mut decrypted: Vec<QuicInitialDecrypted> = Vec::new();
    let mut anchors = HostAnchors::default();
    let mut decoy_ch: Option<Vec<u8>> = None;

    if needs_decrypt {
        let mut reasm = QuicCryptoReassembler::new();
        for &d in held_datagrams {
            let dec = decrypt_quic_initial(d)?;
            let _ = reasm.add_decrypted_initial(&dec)?;
            decrypted.push(dec);
        }
        if reasm.is_complete()
            && let Ok(ch_info) = reasm.parse_client_hello()
        {
            anchors = HostAnchors::from_tls(&ch_info);
            if cfg.fake_kind == QuicFakeKind::SniDecoy
                && let Some(hs) = reasm.handshake_bytes()
            {
                let decoy_sni = if cfg.decoy_sni.trim().is_empty() {
                    DEFAULT_QUIC_DECOY_SNI
                } else {
                    cfg.decoy_sni.trim()
                };
                if let Ok(replaced) = replace_tls_handshake_sni(hs, decoy_sni) {
                    decoy_ch = Some(replaced);
                }
            }
        }
    }

    let mut out = Vec::new();
    let nheld = held_datagrams.len();

    // 1. Emit fake QUIC Initial datagrams.
    if cfg.fake_kind != QuicFakeKind::None && cfg.repeats > 0 {
        match cfg.fake_kind {
            QuicFakeKind::None => {}
            QuicFakeKind::Generic => {
                let version = decrypted
                    .first()
                    .map(|d| d.header.version)
                    .or_else(|| {
                        crate::parser::parse_quic_initial_header(held_datagrams[0])
                            .ok()
                            .map(|h| h.version)
                    })
                    .unwrap_or(QuicVersion::V1);
                let target_range = usize::from(cfg.out_range.max(1)).min(nheld);
                let fake_size = held_datagrams[0]
                    .len()
                    .clamp(QUIC_MIN_INITIAL_SIZE, mtu_cap);
                let total_fakes = usize::from(cfg.repeats).min(MAX_QUIC_REPEATS as usize);
                for idx in 0..total_fakes {
                    let sz = held_datagrams[idx % target_range]
                        .len()
                        .clamp(QUIC_MIN_INITIAL_SIZE, mtu_cap)
                        .min(fake_size.max(QUIC_MIN_INITIAL_SIZE));
                    let fake = build_fake_quic_initial(version, &cfg.decoy_sni, sz)?;
                    out.push(PlannedDatagram {
                        payload: fake,
                        ttl_override: cfg.fake_ttl,
                        is_fake: true,
                    });
                }
            }
            QuicFakeKind::SniDecoy => {
                let host_start = anchors.host_start.unwrap_or(0);
                let host_pkt_idx = decrypted
                    .iter()
                    .position(|d| {
                        d.crypto_frames.iter().any(|f| {
                            f.offset <= host_start
                                && host_start < f.offset.saturating_add(f.data.len())
                        })
                    })
                    .unwrap_or(0);

                let decoy_built = if let (Some(dec), Some(decoy_hs)) =
                    (decrypted.get(host_pkt_idx), decoy_ch.as_ref())
                {
                    build_sni_decoy_packet(
                        dec,
                        decoy_hs,
                        held_datagrams[host_pkt_idx].len().min(mtu_cap),
                        nheld == 1,
                        mtu_cap,
                    )
                    .ok()
                } else {
                    None
                };

                if let Some(decoy_pkt) = decoy_built {
                    for _ in 0..cfg.repeats {
                        out.push(PlannedDatagram {
                            payload: decoy_pkt.clone(),
                            ttl_override: cfg.fake_ttl,
                            is_fake: true,
                        });
                    }
                } else {
                    // Fallback to generic fake when SNI decoy could not be constructed within MTU.
                    let version = decrypted
                        .first()
                        .map(|d| d.header.version)
                        .unwrap_or(QuicVersion::V1);
                    for _ in 0..cfg.repeats {
                        let fake = build_fake_quic_initial(
                            version,
                            &cfg.decoy_sni,
                            held_datagrams[0]
                                .len()
                                .clamp(QUIC_MIN_INITIAL_SIZE, mtu_cap),
                        )?;
                        out.push(PlannedDatagram {
                            payload: fake,
                            ttl_override: cfg.fake_ttl,
                            is_fake: true,
                        });
                    }
                }
            }
        }
    }

    // 2. Determine datagram emission order.
    let mut order_indices: Vec<usize> = (0..nheld).collect();
    if nheld > 1 {
        match cfg.order {
            QuicFrameOrder::Forward => {}
            QuicFrameOrder::Reverse => order_indices.reverse(),
            QuicFrameOrder::HostLast => {
                let host_start = anchors.host_start.unwrap_or(0);
                if let Some(hj) = decrypted.iter().position(|d| {
                    d.crypto_frames.iter().any(|f| {
                        f.offset <= host_start && host_start < f.offset.saturating_add(f.data.len())
                    })
                }) && hj < nheld - 1
                {
                    order_indices[hj..].rotate_left(1);
                }
            }
        }
    }

    // 3. Resolve CRYPTO split positions if splitting is configured.
    let cuts = if has_split {
        let ch_total = decrypted
            .iter()
            .flat_map(|d| d.crypto_frames.iter())
            .map(|f| f.offset.saturating_add(f.data.len()))
            .max()
            .unwrap_or(0);
        resolve_split_positions(&cfg.split_markers, &anchors, ch_total)
    } else {
        Vec::new()
    };

    // 4. Emit real (optionally rewritten/split/reordered/padded) Initial datagrams.
    for j in order_indices {
        let orig = held_datagrams[j];
        let target_len = if extra_pad > 0 {
            orig.len()
                .saturating_add(extra_pad)
                .min(mtu_cap)
                .max(orig.len())
        } else {
            orig.len()
        };

        if !needs_rewrite {
            out.push(PlannedDatagram {
                payload: orig.to_vec(),
                ttl_override: None,
                is_fake: false,
            });
            continue;
        }

        let dec = &decrypted[j];
        if dec.has_unknown_frames {
            // Preserve unknown frame types verbatim instead of dropping them on rewrite.
            out.push(PlannedDatagram {
                payload: orig.to_vec(),
                ttl_override: None,
                is_fake: false,
            });
            continue;
        }
        let pkt_has_cut = cuts.iter().any(|&c| {
            dec.crypto_frames
                .iter()
                .any(|f| c > f.offset && c < f.offset.saturating_add(f.data.len()))
        });
        let multi_frame_reorder =
            cfg.order != QuicFrameOrder::Forward && dec.crypto_frames.len() > 1;
        let needs_pkt_rewrite = pkt_has_cut || multi_frame_reorder || target_len > orig.len();

        if !needs_pkt_rewrite {
            out.push(PlannedDatagram {
                payload: orig.to_vec(),
                ttl_override: None,
                is_fake: false,
            });
            continue;
        }

        let frames = arrange_crypto_frames(
            &dec.crypto_frames,
            &cuts,
            cfg.order,
            anchors.host_start.unwrap_or(0),
        );
        let plain = encode_quic_frames(&dec.other_frames, &frames)?;
        let tail = orig.get(dec.header.packet_len..).unwrap_or(&[]);
        let whole_target = target_len.max(QUIC_MIN_INITIAL_SIZE);
        let initial_pad_to = whole_target.saturating_sub(tail.len());
        let mut sealed = seal_quic_initial_with_keys(
            dec.header.version,
            &dec.header.dcid,
            &dec.header.scid,
            &dec.header.token,
            &dec.header.keys,
            dec.packet_number,
            &plain,
            initial_pad_to,
        )?;
        if !tail.is_empty() {
            sealed.extend_from_slice(tail);
        }
        // Guard against CRYPTO split overhead pushing a previously MTU-safe datagram over PMTU.
        if sealed.len() > mtu_cap && orig.len() <= mtu_cap {
            out.push(PlannedDatagram {
                payload: orig.to_vec(),
                ttl_override: None,
                is_fake: false,
            });
        } else {
            out.push(PlannedDatagram {
                payload: sealed,
                ttl_override: None,
                is_fake: false,
            });
        }
    }

    Ok(QuicDesyncPlan {
        datagrams: out,
        delay: Duration::from_millis(u64::from(cfg.delay_ms)),
    })
}

fn build_sni_decoy_packet(
    dec: &QuicInitialDecrypted,
    decoy_hs: &[u8],
    target_len: usize,
    single_packet: bool,
    mtu_cap: usize,
) -> Result<Vec<u8>> {
    let mut frames = Vec::with_capacity(dec.crypto_frames.len() + 1);
    let mut covered = 0usize;
    for f in &dec.crypto_frames {
        let end = f.offset.saturating_add(f.data.len());
        if end > covered {
            covered = end;
        }
        if f.offset >= decoy_hs.len() {
            continue;
        }
        let slice_end = end.min(decoy_hs.len());
        frames.push(QuicCryptoFrame {
            offset: f.offset,
            data: decoy_hs[f.offset..slice_end].to_vec(),
        });
    }
    if single_packet && decoy_hs.len() > covered {
        frames.push(QuicCryptoFrame {
            offset: covered,
            data: decoy_hs[covered..].to_vec(),
        });
    }
    let plain = encode_quic_frames(&dec.other_frames, &frames)?;
    let pad_to = target_len.max(QUIC_MIN_INITIAL_SIZE);
    let sealed = seal_quic_initial_with_keys(
        dec.header.version,
        &dec.header.dcid,
        &dec.header.scid,
        &dec.header.token,
        &dec.header.keys,
        dec.packet_number,
        &plain,
        pad_to,
    )?;
    if sealed.len() > mtu_cap {
        return Err(DesyncError::InvalidProfile(format!(
            "SNI decoy QUIC datagram {}B exceeds MTU cap {}B",
            sealed.len(),
            mtu_cap
        )));
    }
    Ok(sealed)
}

fn arrange_crypto_frames(
    orig: &[QuicCryptoFrame],
    cuts: &[usize],
    order: QuicFrameOrder,
    host_offset: usize,
) -> Vec<QuicCryptoFrame> {
    let mut out = Vec::with_capacity(orig.len() + cuts.len());
    for f in orig {
        let mut a = f.offset;
        let end = f.offset.saturating_add(f.data.len());
        for &c in cuts {
            if c > a && c < end {
                let rel_a = a - f.offset;
                let rel_c = c - f.offset;
                out.push(QuicCryptoFrame {
                    offset: a,
                    data: f.data[rel_a..rel_c].to_vec(),
                });
                a = c;
            }
        }
        if a < end {
            let rel_a = a - f.offset;
            out.push(QuicCryptoFrame {
                offset: a,
                data: f.data[rel_a..].to_vec(),
            });
        }
    }
    out.sort_by_key(|f| f.offset);
    match order {
        QuicFrameOrder::Forward => {}
        QuicFrameOrder::Reverse => out.reverse(),
        QuicFrameOrder::HostLast => {
            if let Some(pos) = out.iter().position(|f| {
                f.offset <= host_offset && host_offset < f.offset.saturating_add(f.data.len())
            }) {
                let last = out.len() - 1;
                if pos < last {
                    out[pos..=last].rotate_left(1);
                }
            }
        }
    }
    out
}

fn encode_quic_frames(other_frames: &[u8], crypto_frames: &[QuicCryptoFrame]) -> Result<Vec<u8>> {
    let cap = other_frames.len()
        + crypto_frames
            .iter()
            .map(|f| f.data.len() + 9)
            .sum::<usize>();
    let mut plain = Vec::with_capacity(cap);
    plain.extend_from_slice(other_frames);
    for f in crypto_frames {
        plain.push(0x06);
        write_varint(&mut plain, f.offset as u64)?;
        write_varint(&mut plain, f.data.len() as u64)?;
        plain.extend_from_slice(&f.data);
    }
    Ok(plain)
}

/* -------------------------------------------------------------------------- */
/*  Safe UDP Socket Executors (sync socket2 + async tokio::net::UdpSocket)    */
/* -------------------------------------------------------------------------- */

/// Sends all datagrams in `plan` over `sock` to `dst`, using [`TtlGuard`] to isolate fake TTLs
/// and always restoring the socket's original `IP_TTL` / `IPV6_UNICAST_HOPS`.
pub fn execute_quic_plan_on_socket(
    sock: &Socket,
    dst: SocketAddr,
    plan: &QuicDesyncPlan,
) -> Result<usize> {
    let is_v6 = is_native_ipv6(dst);
    let sock_dst = SockAddr::from(dst);
    let mut total_bytes = 0usize;
    for (idx, dgram) in plan.datagrams.iter().enumerate() {
        if idx > 0 && !plan.delay.is_zero() {
            std::thread::sleep(plan.delay);
        }
        let sent = if let Some(ttl) = dgram.ttl_override {
            let _guard = TtlGuard::enter(sock, is_v6, ttl)?;
            send_to_retry_eintr(sock, &dgram.payload, &sock_dst)?
        } else {
            send_to_retry_eintr(sock, &dgram.payload, &sock_dst)?
        };
        total_bytes += sent;
    }
    Ok(total_bytes)
}

fn send_to_retry_eintr(sock: &Socket, payload: &[u8], dst: &SockAddr) -> Result<usize> {
    loop {
        match sock.send_to(payload, dst) {
            Ok(n) => return Ok(n),
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(DesyncError::Io(e)),
        }
    }
}

/// Async version of [`execute_quic_plan_on_socket`] for [`tokio::net::UdpSocket`].
///
/// Requires `&mut tokio::net::UdpSocket` for compile-time exclusivity around `IP_TTL` /
/// `IPV6_UNICAST_HOPS` overrides (compatible with Keenetic Linux 4.9 where `IP_TTL` `cmsg` is
/// unavailable), and never holds [`TtlGuard`] across `.await` points so cancellation is safe.
#[cfg(unix)]
pub async fn execute_quic_plan_tokio(
    sock: &mut tokio::net::UdpSocket,
    dst: SocketAddr,
    plan: &QuicDesyncPlan,
) -> Result<usize> {
    use std::os::fd::AsFd;

    let is_v6 = is_native_ipv6(dst);
    let needs_ttl = plan.datagrams.iter().any(|d| d.ttl_override.is_some());
    let dup_sock = if needs_ttl {
        let fd = sock.as_fd();
        let sock_ref = socket2::SockRef::from(&fd);
        Some(sock_ref.try_clone()?)
    } else {
        None
    };

    let mut total_bytes = 0usize;
    for (idx, dgram) in plan.datagrams.iter().enumerate() {
        if idx > 0 && !plan.delay.is_zero() {
            tokio::time::sleep(plan.delay).await;
        }
        let sent = if let Some(ttl) = dgram.ttl_override {
            let sock_ref = dup_sock
                .as_ref()
                .expect("dup_sock initialized when ttl_override is present");
            loop {
                sock.writable().await?;
                // Keep TtlGuard strictly synchronous so cancellation at `.await` never leaks TTL.
                let res = {
                    let _guard = TtlGuard::enter(sock_ref, is_v6, ttl)?;
                    sock.try_send_to(&dgram.payload, dst)
                };
                match res {
                    Ok(n) => break n,
                    Err(ref e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                        ) =>
                    {
                        continue;
                    }
                    Err(e) => return Err(DesyncError::Io(e)),
                }
            }
        } else {
            loop {
                match sock.send_to(&dgram.payload, dst).await {
                    Ok(n) => break n,
                    Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(DesyncError::Io(e)),
                }
            }
        };
        total_bytes += sent;
    }
    Ok(total_bytes)
}
