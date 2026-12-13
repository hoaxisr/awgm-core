use std::collections::HashMap;

use super::options::{Rec, packet_range};
use super::quic::{self, QuicState};
use crate::v2::fake::Rng;
use crate::v2::options::b64;

pub const MAX_DESTINATIONS: usize = 1024;
pub const MAX_QUIC_CONNECTIONS: usize = 1024;

type Connection = (String, Vec<u8>);

pub struct UdpState {
    counts: HashMap<String, u64>,
    quic: HashMap<Connection, QuicState>,
    first: u64,
    last: u64,
    fake: Vec<u8>,
}

#[derive(Debug, Default)]
pub struct Datagram {
    pub fake: Vec<u8>,
    pub repeats: usize,
    pub ttl: u32,
    pub raw_fake: bool,
    pub wire: Vec<u8>,
    commit: Option<(Connection, QuicState)>,
}

pub fn stun_message(b: &[u8]) -> bool {
    b.len() >= 20
        && b[4..8] == [0x21, 0x12, 0xa4, 0x42]
        && b.len() >= 20 + usize::from(u16::from_be_bytes([b[2], b[3]]))
}

pub fn pad_stun(b: &[u8], n: i64) -> Result<Vec<u8>, String> {
    if n < 4 || n % 4 != 0 {
        return Err("desync: STUN udplen must add at least 4 bytes in 4-byte units".into());
    }
    let n = n as usize;
    let size = usize::from(u16::from_be_bytes([b[2], b[3]]));
    if b.len() != 20 + size {
        return Err("desync: STUN udplen requires exactly one complete message".into());
    }
    if b.len() + n > 65507 {
        return Err("desync: padded STUN exceeds UDP size".into());
    }
    let mut fingerprint = None;
    let mut p = 20;
    while p < b.len() {
        if p + 4 > b.len() {
            return Err("desync: truncated STUN attribute".into());
        }
        let typ = u16::from_be_bytes([b[p], b[p + 1]]);
        let l = usize::from(u16::from_be_bytes([b[p + 2], b[p + 3]]));
        let next = p + 4 + ((l + 3) & !3);
        if next > b.len() {
            return Err("desync: malformed STUN attribute".into());
        }
        if typ == 0x8028 {
            if l != 4 || next != b.len() {
                return Err("desync: STUN FINGERPRINT must be last and 4 bytes".into());
            }
            fingerprint = Some(p);
        }
        p = next;
    }
    let insert = fingerprint.unwrap_or(b.len());
    let mut out = b[..insert].to_vec();
    out.resize(insert + n, 0);
    out.extend_from_slice(&b[insert..]);
    out[2..4].copy_from_slice(&((size + n) as u16).to_be_bytes());
    out[insert..insert + 2].copy_from_slice(&0x0026u16.to_be_bytes());
    out[insert + 2..insert + 4].copy_from_slice(&((n - 4) as u16).to_be_bytes());
    if let Some(f) = fingerprint {
        let at = f + n;
        let crc = crate::wire::crc32_ieee(&out[..at]) ^ 0x5354_554e;
        out[at + 4..at + 8].copy_from_slice(&crc.to_be_bytes());
    }
    Ok(out)
}

impl UdpState {
    pub fn new(o: &Rec) -> Result<Self, String> {
        let (first, last) = packet_range(o.s("udp_out_range"))?;
        Ok(Self {
            counts: HashMap::new(),
            quic: HashMap::new(),
            first,
            last,
            fake: b64(o.s("udp_fake_payload")).unwrap_or_default(),
        })
    }

    pub fn plan(&mut self, o: &Rec, b: &[u8], key: &str, rng: Rng) -> Result<Datagram, String> {
        let mode = o.s("udp_mode");
        if mode.is_empty() || mode == "none" {
            return Ok(Datagram {
                wire: b.to_vec(),
                ..Datagram::default()
            });
        }
        if !self.counts.contains_key(key) && self.counts.len() >= MAX_DESTINATIONS {
            return Err(format!(
                "desync: UDP destination limit ({MAX_DESTINATIONS}) reached"
            ));
        }
        let count = self.counts.entry(key.to_string()).or_default();
        *count += 1;
        let count = *count;
        let mut kind = "";
        if matches!(mode, "stun" | "auto") && stun_message(b) {
            kind = "stun";
        }
        let mut header = None;
        if kind.is_empty()
            && o.ob("quic_desync") != Some(false)
            && matches!(mode, "quic" | "auto")
            && let Ok(h) = quic::initial_packet(b)
        {
            kind = "quic";
            header = Some(h);
        }
        let udplen = o.i("udplen");
        let mut d = Datagram {
            wire: b.to_vec(),
            ..Datagram::default()
        };
        if kind == "stun" && udplen != 0 {
            d.wire = pad_stun(b, udplen)?;
        } else if let Some(h) = header.as_ref().filter(|_| {
            udplen != 0 || !o.s("quic_split_pos").is_empty() || !o.s("quic_order").is_empty()
        }) {
            let connection = (key.to_string(), h.scid.clone());
            let state = self.quic.get(&connection);
            if state.is_none() && self.quic.len() >= MAX_QUIC_CONNECTIONS {
                return Err(format!(
                    "desync: QUIC connection limit ({MAX_QUIC_CONNECTIONS}) reached"
                ));
            }
            let (wire, next) = quic::transform(
                b,
                udplen,
                o.s("quic_split_pos"),
                o.s("quic_order"),
                &state.cloned().unwrap_or_default(),
            )?;
            d.wire = wire;
            d.commit = Some((connection, next));
        }
        if !kind.is_empty() && count >= self.first && count <= self.last {
            d.fake = if !self.fake.is_empty() {
                self.fake.clone()
            } else if kind == "stun" {
                let mut f = b.to_vec();
                f[0] = 0x01;
                f[1] = 0x11;
                rng(&mut f[8..20]);
                f
            } else {
                quic::fake_initial(b)
            };
            let mut repeats = o.i("udp_repeats");
            if kind == "quic" && o.i("quic_repeats") > 0 {
                repeats = o.i("quic_repeats");
            }
            d.repeats = repeats.max(1) as usize;
            d.ttl = o.i("udp_ttl") as u32;
            d.raw_fake = !o.b("udp_keep_socket") && o.explicit("udp_keep_socket");
        }
        Ok(d)
    }

    pub fn commit(&mut self, d: &mut Datagram) {
        if let Some((k, s)) = d.commit.take() {
            self.quic.insert(k, s);
        }
    }
}
