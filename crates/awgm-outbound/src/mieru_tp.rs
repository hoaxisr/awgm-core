// SPDX-License-Identifier: GPL-3.0-or-later
// Ported from github.com/enfein/mieru apis/trafficpattern and pkg/rng, Copyright (C) 2026 mieru authors.

use base64::Engine;
use sha2::{Digest, Sha256};

const MIERU_VERSION: &str = "3.39.0";
const MAX_PADDING: i32 = 255;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Pattern {
    pub seed: Option<i32>,
    pub unlock_all: Option<bool>,
    pub frag_enable: Option<bool>,
    pub frag_sleep_ms: Option<i32>,
    pub nonce_type: Option<i32>,
    pub nonce_all_udp: Option<bool>,
    pub nonce_min: Option<i32>,
    pub nonce_max: Option<i32>,
    pub nonce_hex: Vec<String>,
    pub pad_middle: Option<i32>,
    pub pad_end: Option<i32>,
    pub le_mode: Option<i32>,
    pub le_rotation: Option<i32>,
}

pub const NONCE_RANDOM: i32 = 0;
pub const NONCE_PRINTABLE: i32 = 1;
pub const NONCE_PRINTABLE_SUBSET: i32 = 2;
pub const NONCE_FIXED: i32 = 3;

pub fn fixed_int(n: i64, hint: &str) -> i64 {
    if n <= 0 {
        return 0;
    }
    let mut b = Sha256::digest(hint.as_bytes());
    b[0] &= 0x7f;
    u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as i64 % n
}

pub fn fixed_int_v(n: i64, hint: &str) -> i64 {
    fixed_int(n, &format!("{hint} {MIERU_VERSION}"))
}

pub fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim_end_matches('\n').to_string())
        .unwrap_or_default()
}

pub fn fixed_int_vh(n: i64) -> i64 {
    fixed_int_v(n, &hostname())
}

struct Reader<'a> {
    b: &'a [u8],
    i: usize,
}

const BAD_WIRE: &str = "proto.Unmarshal() failed: proto: cannot parse invalid wire-format data";

impl Reader<'_> {
    fn varint(&mut self) -> Result<u64, String> {
        let mut v = 0u64;
        for k in 0..10 {
            let c = *self.b.get(self.i).ok_or(BAD_WIRE)?;
            self.i += 1;
            v |= ((c & 0x7f) as u64) << (7 * k);
            if c < 0x80 {
                return Ok(v);
            }
        }
        Err(BAD_WIRE.to_string())
    }

    fn bytes(&mut self) -> Result<&[u8], String> {
        let n = self.varint()? as usize;
        let end = self
            .i
            .checked_add(n)
            .filter(|e| *e <= self.b.len())
            .ok_or(BAD_WIRE)?;
        let s = &self.b[self.i..end];
        self.i = end;
        Ok(s)
    }

    fn fields(mut self, mut f: impl FnMut(u64, Field) -> Result<(), String>) -> Result<(), String> {
        while self.i < self.b.len() {
            let key = self.varint()?;
            let (num, wt) = (key >> 3, key & 7);
            if num == 0 {
                return Err(BAD_WIRE.to_string());
            }
            let field = match wt {
                0 => Field::Varint(self.varint()?),
                2 => Field::Bytes(self.bytes()?.to_vec()),
                1 | 5 => {
                    let n = if wt == 1 { 8 } else { 4 };
                    if self.i + n > self.b.len() {
                        return Err(BAD_WIRE.to_string());
                    }
                    self.i += n;
                    continue;
                }
                _ => return Err(BAD_WIRE.to_string()),
            };
            f(num, field)?;
        }
        Ok(())
    }
}

enum Field {
    Varint(u64),
    Bytes(Vec<u8>),
}

fn sub(v: Vec<u8>, f: impl FnMut(u64, Field) -> Result<(), String>) -> Result<(), String> {
    Reader { b: &v, i: 0 }.fields(f)
}

pub fn decode(encoded: &str) -> Result<Pattern, String> {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|e| {
            let at = match e {
                base64::DecodeError::InvalidByte(i, _)
                | base64::DecodeError::InvalidLastSymbol(i, _) => i,
                _ => encoded.len(),
            };
            format!("decode base64 string failed: illegal base64 data at input byte {at}")
        })?;
    let mut p = Pattern::default();
    Reader { b: &raw, i: 0 }.fields(|num, f| {
        match (num, f) {
            (1, Field::Varint(v)) => p.seed = Some(v as i32),
            (2, Field::Varint(v)) => p.unlock_all = Some(v != 0),
            (3, Field::Bytes(m)) => sub(m, |n, f| {
                match (n, f) {
                    (1, Field::Varint(v)) => p.frag_enable = Some(v != 0),
                    (2, Field::Varint(v)) => p.frag_sleep_ms = Some(v as i32),
                    _ => {}
                }
                Ok(())
            })?,
            (4, Field::Bytes(m)) => sub(m, |n, f| {
                match (n, f) {
                    (1, Field::Varint(v)) => p.nonce_type = Some(v as i32),
                    (2, Field::Varint(v)) => p.nonce_all_udp = Some(v != 0),
                    (3, Field::Varint(v)) => p.nonce_min = Some(v as i32),
                    (4, Field::Varint(v)) => p.nonce_max = Some(v as i32),
                    (5, Field::Bytes(s)) => {
                        p.nonce_hex.push(String::from_utf8(s).map_err(|_| {
                            "proto.Unmarshal() failed: string field contains invalid UTF-8"
                                .to_string()
                        })?)
                    }
                    _ => {}
                }
                Ok(())
            })?,
            (5, Field::Bytes(m)) => sub(m, |n, f| {
                match (n, f) {
                    (1, Field::Varint(v)) => p.pad_middle = Some(v as i32),
                    (2, Field::Varint(v)) => p.pad_end = Some(v as i32),
                    _ => {}
                }
                Ok(())
            })?,
            (6, Field::Bytes(m)) => sub(m, |n, f| {
                match (n, f) {
                    (1, Field::Varint(v)) => p.le_mode = Some(v as i32),
                    (2, Field::Varint(v)) => p.le_rotation = Some(v as i32),
                    _ => {}
                }
                Ok(())
            })?,
            _ => {}
        }
        Ok(())
    })?;
    Ok(p)
}

fn hex_err(s: &str) -> Option<String> {
    if let Some((_, c)) = s.char_indices().find(|(_, c)| !c.is_ascii_hexdigit()) {
        return Some(format!(
            "encoding/hex: invalid byte: U+{:04X} {c:?}",
            c as u32
        ));
    }
    (s.len() % 2 == 1).then(|| "encoding/hex: odd length hex string".to_string())
}

fn rotation_known(r: i32) -> bool {
    (0..=15).contains(&r) || (r % 16 == 0 && (16..=240).contains(&r))
}

pub fn validate(p: &Pattern) -> Result<(), String> {
    if let Some(v) = p.frag_sleep_ms {
        if v < 0 {
            return Err(format!("TCPFragment maxSleepMs {v} is negative"));
        }
        if v > 100 {
            return Err(format!(
                "TCPFragment maxSleepMs {v} exceeds maximum value 100"
            ));
        }
    }
    for (name, v) in [("minLen", p.nonce_min), ("maxLen", p.nonce_max)] {
        if let Some(v) = v {
            if v < 0 {
                return Err(format!("NoncePattern {name} {v} is negative"));
            }
            if v > 12 {
                return Err(format!("NoncePattern {name} {v} exceeds maximum value 12"));
            }
        }
    }
    if let (Some(a), Some(b)) = (p.nonce_min, p.nonce_max)
        && a > b
    {
        return Err(format!(
            "NoncePattern minLen {a} is greater than maxLen {b}"
        ));
    }
    for (i, h) in p.nonce_hex.iter().enumerate() {
        if let Some(e) = hex_err(h) {
            return Err(format!(
                "NoncePattern customHexStrings[{i}] {h:?} is not a valid hex string: {e}"
            ));
        }
        if h.len() / 2 > 12 {
            return Err(format!(
                "NoncePattern customHexStrings[{i}] decoded length {} exceeds maximum 12 bytes",
                h.len() / 2
            ));
        }
    }
    for (name, v) in [
        ("maxMiddlePaddingLen", p.pad_middle),
        ("maxEndPaddingLen", p.pad_end),
    ] {
        if let Some(v) = v {
            if v < 0 {
                return Err(format!("PaddingPattern {name} {v} is negative"));
            }
            if v > MAX_PADDING {
                return Err(format!(
                    "PaddingPattern {name} {v} exceeds maximum value {MAX_PADDING}"
                ));
            }
        }
    }
    if let Some(m) = p.le_mode
        && !(0..=4).contains(&m)
    {
        return Err(format!("LowEntropyPattern mode {m} is invalid"));
    }
    if let Some(r) = p.le_rotation
        && !rotation_known(r)
    {
        return Err(format!("LowEntropyPattern maskRotation {r} is invalid"));
    }
    Ok(())
}

pub fn effective(original: &Pattern, host_seed: i64) -> Pattern {
    let mut e = original.clone();
    let seed = original.seed.map_or(host_seed, i64::from);
    let unlock = original.unlock_all.unwrap_or(false);
    let fx = |n: i64, key: &str| fixed_int(n, &format!("{seed}:{key}"));

    e.frag_enable
        .get_or_insert_with(|| unlock && fx(2, "tcpFragment.enable") == 1);
    e.frag_sleep_ms.get_or_insert_with(|| {
        if unlock {
            fx(100, "tcpFragment.maxSleepMs") as i32 + 1
        } else {
            0
        }
    });
    e.nonce_type.get_or_insert_with(|| {
        if unlock {
            fx(3, "nonce.type") as i32
        } else {
            fx(2, "nonce.type") as i32 + 1
        }
    });
    e.nonce_all_udp
        .get_or_insert_with(|| fx(2, "nonce.applyToAllUDPPacket") == 1);
    let min = *e.nonce_min.get_or_insert_with(|| {
        if unlock {
            fx(13, "nonce.minLen") as i32
        } else {
            fx(7, "nonce.minLen") as i32 + 6
        }
    });
    e.nonce_max
        .get_or_insert_with(|| min + fx((13 - min) as i64, "nonce.maxLen") as i32);
    e.pad_middle.get_or_insert_with(|| {
        (fx(MAX_PADDING as i64 + 1, "padding.maxMiddlePaddingLen") as i32 - 128).max(0)
    });
    e.pad_end.get_or_insert_with(|| {
        if unlock {
            fx(MAX_PADDING as i64 + 1, "padding.maxEndPaddingLen") as i32
        } else {
            MAX_PADDING
        }
    });
    e.le_mode.get_or_insert_with(|| {
        if unlock {
            fx(5, "lowEntropy.mode") as i32
        } else {
            0
        }
    });
    e.le_rotation.get_or_insert_with(|| {
        let i = fx(31, "lowEntropy.maskRotation") as i32;
        if i <= 15 { i } else { (i - 15) * 16 }
    });
    e
}

const PRINTABLE_SUB: u8 = 0x20;
const PRINTABLE_SUP: u8 = 0x7e;
const PRINTABLE_LEN: u32 = (PRINTABLE_SUP - PRINTABLE_SUB + 1) as u32;
const PRINTABLE_U16_LIMIT: u32 = 65536 - 65536 % PRINTABLE_LEN;
pub const COMMON64: &[u8; 64] = b"CCOzB3KKr9NDAgVnJcCn9ib37T1JH6vRSVx8YaNnXbfo6yFU1EHPy2r3D5LM1Qi4";
const TARGET_PROBABILITY: f64 = 0.325;

fn rand_u64() -> u64 {
    use rand_core::RngCore;
    rand_core::OsRng.next_u64()
}

fn fill(b: &mut [u8]) {
    use rand_core::RngCore;
    rand_core::OsRng.fill_bytes(b);
}

pub fn uniform(n: usize) -> usize {
    if n == 0 {
        0
    } else {
        (rand_u64() % n as u64) as usize
    }
}

fn scaled(n: usize) -> usize {
    let u = (rand_u64() >> 11) as f64 / (1u64 << 53) as f64;
    (uniform(n + 1) as f64 * (u * u * u).sqrt()) as usize
}

pub fn to_printable(b: &mut [u8], begin: usize, end: usize) {
    let mut count = 0;
    for c in &mut b[begin..end] {
        if !(PRINTABLE_SUB..=PRINTABLE_SUP).contains(c) {
            let low = *c & 0x7f;
            if *c & 0x80 != 0 && (PRINTABLE_SUB..=PRINTABLE_SUP).contains(&low) {
                *c = low;
                continue;
            }
            count += 1;
        }
    }
    let mut next = begin;
    let mut r = [0u8; 2];
    while count > 0 {
        fill(&mut r);
        let v = (r[0] as u32) << 8 | r[1] as u32;
        if v >= PRINTABLE_U16_LIMIT {
            continue;
        }
        while (PRINTABLE_SUB..=PRINTABLE_SUP).contains(&b[next]) {
            next += 1;
        }
        b[next] = (v % PRINTABLE_LEN) as u8 + PRINTABLE_SUB;
        next += 1;
        count -= 1;
    }
}

pub fn to_common64(b: &mut [u8], begin: usize, end: usize) {
    for c in &mut b[begin..end] {
        *c = COMMON64[(*c & 0x3f) as usize];
    }
}

pub fn ascii_padding(max_len: usize, min_ascii: usize) -> Vec<u8> {
    let len = scaled(max_len - min_ascii + 1) + min_ascii;
    let mut p = vec![0u8; len];
    fill(&mut p);
    let begin = if len > min_ascii {
        uniform(len - min_ascii)
    } else {
        0
    };
    to_printable(&mut p, begin, begin + min_ascii);
    p
}

pub fn entropy_padding(max_len: usize, existing: &[u8]) -> Vec<u8> {
    let ones: usize = existing.iter().map(|b| b.count_ones() as usize).sum();
    let bits = existing.len() * 8;
    let zeros = bits - ones;
    let (lower_is_one, lower) = if existing.is_empty() || ones >= zeros {
        (false, zeros)
    } else {
        (true, ones)
    };
    let min_bits = ((lower as f64 / TARGET_PROBABILITY - bits as f64) as i64).max(0) as usize;
    let min_bytes = min_bits.div_ceil(8);
    let len = if min_bytes >= max_len {
        max_len
    } else {
        scaled(max_len - min_bytes + 1) + min_bytes
    };
    let flip = ((((bits + len * 8) as f64 * TARGET_PROBABILITY) as i64 - lower as i64).max(0)
        as usize)
        .min(len * 8);
    let mut p = vec![if lower_is_one { 0x00 } else { 0xff }; len];
    for _ in 0..flip {
        let j = uniform(len * 8);
        if lower_is_one {
            p[j / 8] |= 1 << (j % 8);
        } else {
            p[j / 8] &= !(1 << (j % 8));
        }
    }
    p
}

#[derive(Clone, Copy)]
pub enum Position {
    Middle,
    End,
}

pub struct Shape {
    pub pattern: Pattern,
    hook: Option<awgm_crypto::mieru_crypto::NonceHook>,
    ascii_session: bool,
    le_pad_bit: u8,
    ascii_min: usize,
}

impl Shape {
    pub fn new(pattern: Pattern, username: &str) -> Self {
        Self {
            hook: Self::build_hook(&pattern),
            pattern,
            ascii_session: fixed_int_v(2, username) == 0,
            ascii_min: 24 + fixed_int_vh(17) as usize,
            le_pad_bit: fixed_int_vh(2) as u8,
        }
    }

    pub fn low_entropy(&self) -> Option<LowEntropy> {
        let mode = self.pattern.le_mode.unwrap_or(0);
        let bytes = match mode {
            1..=4 => mode as usize + 3,
            _ => return None,
        };
        Some(LowEntropy {
            mode: mode as u8,
            rotation: self.pattern.le_rotation.unwrap_or(0) as u8,
            bytes,
            pad_bit: self.le_pad_bit,
        })
    }

    pub fn tcp_chunk(&self, pdu: usize) -> usize {
        match self.low_entropy() {
            Some(le) => pdu.min(u16::MAX as usize / 8 * le.bytes),
            None => pdu,
        }
    }

    pub fn udp_chunk(&self, mtu: usize) -> Option<usize> {
        self.low_entropy()
            .map(|le| mtu.saturating_sub(PACKET_OVERHEAD) / 8 * le.bytes)
    }

    pub fn max_padding(
        &self,
        mtu: Option<usize>,
        payload: usize,
        existing: usize,
        pos: Position,
    ) -> usize {
        let base = match mtu {
            None => 255,
            Some(mtu) => {
                let res = mtu as i64 - payload as i64 - PACKET_OVERHEAD as i64;
                if res <= existing as i64 {
                    0
                } else {
                    ((res - existing as i64) as usize).min(255)
                }
            }
        };
        let configured = match pos {
            Position::Middle => self.pattern.pad_middle,
            Position::End => self.pattern.pad_end,
        };
        match configured {
            None => base,
            Some(c) if c < 0 => 0,
            Some(c) => base.min(c as usize),
        }
    }

    pub fn nonce_all_udp(&self) -> bool {
        self.pattern.nonce_all_udp.unwrap_or(false)
    }

    pub fn nonce_hook(&self) -> Option<awgm_crypto::mieru_crypto::NonceHook> {
        self.hook.clone()
    }

    fn build_hook(p: &Pattern) -> Option<awgm_crypto::mieru_crypto::NonceHook> {
        let max = p.nonce_max.unwrap_or(0).clamp(0, 24) as usize;
        let min = (p.nonce_min.unwrap_or(0).max(0) as usize).min(max);
        let span = move || min + uniform(max - min + 1);
        match p.nonce_type.unwrap_or(NONCE_RANDOM) {
            NONCE_PRINTABLE => Some(std::sync::Arc::new(move |n: &mut [u8; 24]| {
                let len = span();
                to_printable(n, 0, len)
            })),
            NONCE_PRINTABLE_SUBSET => Some(std::sync::Arc::new(move |n: &mut [u8; 24]| {
                let len = span();
                to_common64(n, 0, len)
            })),
            NONCE_FIXED if !p.nonce_hex.is_empty() => {
                let prefixes: Vec<Vec<u8>> = p.nonce_hex.iter().map(|h| decode_hex(h)).collect();
                Some(std::sync::Arc::new(move |n: &mut [u8; 24]| {
                    let pre = &prefixes[uniform(prefixes.len())];
                    let k = pre.len().min(n.len());
                    n[..k].copy_from_slice(&pre[..k]);
                }))
            }
            _ => None,
        }
    }

    pub fn session_padding(&self, mtu: Option<usize>, payload: usize) -> Vec<u8> {
        let max = self.max_padding(mtu, payload, 0, Position::End);
        if self.ascii_session {
            ascii_padding(max, max.min(self.ascii_min))
        } else {
            let overhead = if mtu.is_some() {
                PACKET_OVERHEAD
            } else {
                STREAM_OVERHEAD
            };
            let mut existing = vec![0u8; overhead + payload];
            fill(&mut existing);
            entropy_padding(max, &existing)
        }
    }

    pub fn data_padding(&self, mtu: Option<usize>, payload: usize) -> (Vec<u8>, Vec<u8>) {
        let p1 = ascii_padding(self.max_padding(mtu, payload, 0, Position::Middle), 0);
        let p2 = ascii_padding(self.max_padding(mtu, payload, p1.len(), Position::End), 0);
        (p1, p2)
    }
}

#[derive(Clone, Copy)]
pub struct LowEntropy {
    pub mode: u8,
    pub rotation: u8,
    pub bytes: usize,
    pub pad_bit: u8,
}

impl LowEntropy {
    pub fn half_mask(&self) -> u32 {
        let mut pos: [u32; 32] = std::array::from_fn(|i| i as u32);
        let mut r = 0u32;
        for i in 0..self.bytes * 4 {
            let j = i + uniform(32 - i);
            pos.swap(i, j);
            r |= 1 << pos[i];
        }
        r
    }
}

fn decode_hex(h: &str) -> Vec<u8> {
    (0..h.len() / 2)
        .filter_map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).ok())
        .collect()
}

const STREAM_OVERHEAD: usize = 32 + 16 * 2;
const PACKET_OVERHEAD: usize = 24 + 32 + 16 * 2;

#[cfg(test)]
mod tests {
    use super::*;

    fn summary(p: &Pattern) -> String {
        format!(
            "frag={},{} nonce={},{},{},{} hex={:?} pad={},{} le={},{}",
            p.frag_enable.unwrap(),
            p.frag_sleep_ms.unwrap(),
            p.nonce_type.unwrap(),
            p.nonce_all_udp.unwrap(),
            p.nonce_min.unwrap(),
            p.nonce_max.unwrap(),
            p.nonce_hex,
            p.pad_middle.unwrap(),
            p.pad_end.unwrap(),
            p.le_mode.unwrap(),
            p.le_rotation.unwrap()
        )
    }

    #[test]
    fn fixed_ints_match_mieru_rng() {
        assert_eq!(fixed_int(2147483647, "a"), 1251442962);
        assert_eq!(fixed_int(3, "a"), 0);
        assert_eq!(fixed_int(256, "a"), 18);
        assert_eq!(fixed_int(2147483647, "1:nonce.type"), 565158058);
        assert_eq!(fixed_int(3, "1:nonce.type"), 1);
        assert_eq!(fixed_int(256, "12345:padding.maxMiddlePaddingLen"), 135);
        assert_eq!(fixed_int(0, "a"), 0);
        assert_eq!(fixed_int_v(2147483647, "testhost"), 1153490964);
        assert_eq!(fixed_int_v(17, "testhost"), 11);
        assert_eq!(fixed_int_v(2147483647, "Keenetic-0000"), 1405500825);
    }

    #[test]
    fn effective_patterns_match_mieru_config() {
        let cases = [
            (
                "CAA=",
                "frag=false,0 nonce=1,true,9,11 hex=[] pad=77,255 le=0,160",
            ),
            (
                "CAAQAQ==",
                "frag=false,37 nonce=1,true,6,10 hex=[] pad=77,213 le=0,160",
            ),
            (
                "CLlgEAE=",
                "frag=true,1 nonce=1,false,1,5 hex=[] pad=7,242 le=3,12",
            ),
            (
                "CP////8HEAE=",
                "frag=true,20 nonce=0,false,9,11 hex=[] pad=0,42 le=0,8",
            ),
            (
                "CPv//////////wEQAQ==",
                "frag=true,94 nonce=1,false,12,12 hex=[] pad=0,200 le=1,80",
            ),
            (
                "CAkaAggBIhAIAyoIMDAwMTAyMDMqAmZmKgIQADICCAM=",
                "frag=true,0 nonce=3,false,6,8 hex=[\"00010203\", \"ff\"] pad=116,0 le=3,9",
            ),
            (
                "CAMiAhgK",
                "frag=false,0 nonce=1,true,10,12 hex=[] pad=0,255 le=0,12",
            ),
        ];
        for (b64, want) in cases {
            let p = decode(b64).unwrap();
            validate(&p).unwrap();
            assert_eq!(summary(&effective(&p, 0)), want, "{b64}");
        }
    }

    #[test]
    fn unset_seed_takes_the_host_seed() {
        let host = fixed_int_v(2147483647, "testhost");
        let with_host = effective(&Pattern::default(), host);
        let explicit = effective(
            &Pattern {
                seed: Some(host as i32),
                ..Default::default()
            },
            0,
        );
        assert_eq!(summary(&with_host), summary(&explicit));
        assert_ne!(
            summary(&with_host),
            summary(&effective(&Pattern::default(), 0))
        );
    }

    #[test]
    fn validation_and_decode_errors_match_mieru() {
        let cases = [
            (
                "GgIQZQ==",
                "TCPFragment maxSleepMs 101 exceeds maximum value 100",
            ),
            (
                "GgsQ////////////AQ==",
                "TCPFragment maxSleepMs -1 is negative",
            ),
            (
                "IgIYDQ==",
                "NoncePattern minLen 13 exceeds maximum value 12",
            ),
            ("IgQYCCAE", "NoncePattern minLen 8 is greater than maxLen 4"),
            (
                "IgQqAnp6",
                "NoncePattern customHexStrings[0] \"zz\" is not a valid hex string: encoding/hex: invalid byte: U+007A 'z'",
            ),
            (
                "IhwqGjAwMTEyMjMzNDQ1NTY2Nzc4ODk5YWFiYmNj",
                "NoncePattern customHexStrings[0] decoded length 13 exceeds maximum 12 bytes",
            ),
            (
                "KgMIgAI=",
                "PaddingPattern maxMiddlePaddingLen 256 exceeds maximum value 255",
            ),
            ("MgIICQ==", "LowEntropyPattern mode 9 is invalid"),
            ("MgIQEQ==", "LowEntropyPattern maskRotation 17 is invalid"),
        ];
        for (b64, want) in cases {
            assert_eq!(
                validate(&decode(b64).unwrap()).err().as_deref(),
                Some(want),
                "{b64}"
            );
        }
        assert_eq!(
            decode("!!!").err().as_deref(),
            Some("decode base64 string failed: illegal base64 data at input byte 0")
        );
        assert_eq!(decode("CgE=").err().as_deref(), Some(BAD_WIRE));
        assert_eq!(decode("").unwrap(), Pattern::default());
        assert_eq!(decode("KAE=").unwrap(), Pattern::default());
        assert!(
            rotation_known(160)
                && rotation_known(240)
                && !rotation_known(256)
                && !rotation_known(17)
        );
    }

    fn printable(c: u8) -> bool {
        (0x20..=0x7e).contains(&c)
    }

    #[test]
    fn printable_rewrite_keeps_printables_folds_high_bit_and_stays_in_range() {
        let mut b = vec![0x00, 0x41, 0xc1, 0x80, 0x7f, 0x20, 0xff, 0x05];
        to_printable(&mut b, 1, 7);
        assert_eq!(b[0], 0x00);
        assert_eq!(b[7], 0x05);
        assert_eq!(&b[1..3], &[0x41, 0x41]);
        assert_eq!(b[5], 0x20);
        assert!(b[1..7].iter().all(|&c| printable(c)), "{b:?}");
    }

    #[test]
    fn common64_maps_the_low_six_bits() {
        let mut b = vec![0, 63, 64, 0xc5];
        to_common64(&mut b, 0, 3);
        assert_eq!(b, vec![b'C', b'4', b'C', 0xc5]);
    }

    #[test]
    fn ascii_padding_respects_bounds_and_carries_a_printable_run() {
        for _ in 0..200 {
            let p = ascii_padding(60, 30);
            assert!((30..=60).contains(&p.len()));
            let run = p.split(|c| !printable(*c)).map(<[u8]>::len).max().unwrap();
            assert!(run >= 30, "{p:?}");
        }
        assert_eq!(ascii_padding(25, 25).len(), 25);
        assert!(ascii_padding(0, 0).is_empty());
        let lens: Vec<usize> = (0..2000).map(|_| ascii_padding(255, 0).len()).collect();
        assert!(lens.iter().all(|&l| l <= 255));
        let low = lens.iter().filter(|&&l| l < 128).count();
        assert!(low > 1400, "scaled lengths lean to zero: {low}");
    }

    #[test]
    fn entropy_padding_follows_the_target_probability() {
        assert_eq!(entropy_padding(10, &[0x0f; 100]), vec![0xff; 10]);
        assert!(entropy_padding(0, &[0; 8]).is_empty());
        let mut any_ones = false;
        for _ in 0..100 {
            let p = entropy_padding(200, &[0; 100]);
            assert!(p.len() <= 200);
            let ones: u32 = p.iter().map(|b| b.count_ones()).sum();
            let flip = (((800 + p.len() * 8) as f64 * 0.325) as usize).min(p.len() * 8);
            assert!(ones as usize <= flip, "{ones} {flip}");
            any_ones |= ones > 0;
        }
        assert!(any_ones);
    }

    #[test]
    fn padding_limits_follow_transport_mtu_and_pattern() {
        let shape = |mid: Option<i32>, end: Option<i32>| {
            Shape::new(
                Pattern {
                    pad_middle: mid,
                    pad_end: end,
                    ..Default::default()
                },
                "testhost",
            )
        };
        let s = shape(None, None);
        assert_eq!(s.max_padding(None, 5000, 0, Position::End), 255);
        assert_eq!(s.max_padding(Some(1400), 1300, 0, Position::End), 12);
        assert_eq!(s.max_padding(Some(1400), 1300, 5, Position::End), 7);
        assert_eq!(s.max_padding(Some(1400), 1300, 12, Position::End), 0);
        assert_eq!(s.max_padding(Some(1400), 1000, 0, Position::Middle), 255);
        let s = shape(Some(7), Some(0));
        assert_eq!(s.max_padding(None, 10, 0, Position::Middle), 7);
        assert_eq!(s.max_padding(None, 10, 0, Position::End), 0);
        assert!(s.session_padding(None, 10).is_empty());
        assert!(s.data_padding(Some(1400), 10).1.is_empty());
        assert!(s.data_padding(None, 10).0.len() <= 7);
    }

    #[test]
    fn session_padding_strategy_comes_from_the_username() {
        assert!(Shape::new(Pattern::default(), "testhost").ascii_session);
        assert!(!Shape::new(Pattern::default(), "alice").ascii_session);
        let s = Shape::new(Pattern::default(), "testhost");
        assert!((24..=40).contains(&s.ascii_min));
        for _ in 0..50 {
            let p = s.session_padding(None, 100);
            let run = p.split(|c| !printable(*c)).map(<[u8]>::len).max().unwrap();
            assert!(p.len() >= s.ascii_min && run >= s.ascii_min);
        }
    }
}
