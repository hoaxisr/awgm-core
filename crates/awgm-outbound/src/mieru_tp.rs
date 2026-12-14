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
}
