use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit};
use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes128Gcm, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;

use crate::v2::flight::{HelloView, HostPositions, tls_positions};
use crate::v2::options::go_quote;

const EOF: &str = "unexpected EOF";

#[derive(Debug, Clone, Default, PartialEq)]
pub struct QuicState {
    dcid: Vec<u8>,
    largest: u64,
    seen: bool,
}

#[derive(Debug, Clone)]
pub struct Header {
    version: u32,
    pub dcid: Vec<u8>,
    pub scid: Vec<u8>,
    length_at: usize,
    length_bytes: usize,
    pn_at: usize,
    end: usize,
    length: u64,
}

fn varint(b: &[u8], p: usize) -> Option<(u64, usize)> {
    let first = *b.get(p)?;
    let n = 1usize << (first >> 6);
    if n > b.len() - p {
        return None;
    }
    let v = b[p + 1..p + n]
        .iter()
        .fold(u64::from(first & 63), |v, x| v << 8 | u64::from(*x));
    Some((v, n))
}

pub fn initial_packet(b: &[u8]) -> Result<Header, String> {
    let bad = || "desync: invalid QUIC Initial".to_string();
    if b.len() < 7 || b[0] & 0xc0 != 0xc0 {
        return Err(bad());
    }
    let version = u32::from_be_bytes([b[1], b[2], b[3], b[4]]);
    let typ = (b[0] >> 4) & 3;
    if !((version == 1 || version == 0xff00001d) && typ == 0 || version == 0x6b3343cf && typ == 1) {
        return Err(bad());
    }
    let mut p = 5;
    let n = usize::from(b[p]);
    p += 1;
    if n == 0 || n > 20 || p + n >= b.len() {
        return Err(bad());
    }
    let dcid = b[p..p + n].to_vec();
    p += n;
    let n = usize::from(b[p]);
    p += 1;
    if n > 20 || p + n >= b.len() {
        return Err(bad());
    }
    let scid = b[p..p + n].to_vec();
    p += n;
    let (token, k) = varint(b, p).ok_or_else(bad)?;
    p += k;
    if token > (b.len() - p) as u64 {
        return Err(bad());
    }
    p += token as usize;
    let length_at = p;
    let (length, length_bytes) = varint(b, p).ok_or_else(bad)?;
    p += length_bytes;
    if length > (b.len() - p) as u64 || length < 20 {
        return Err(bad());
    }
    Ok(Header {
        version,
        dcid,
        scid,
        length_at,
        length_bytes,
        pn_at: p,
        end: p + length as usize,
        length,
    })
}

pub fn quic_initial(b: &[u8]) -> bool {
    initial_packet(b).is_ok()
}

struct Keys {
    aead: Aes128Gcm,
    hp: Aes128,
    iv: [u8; 12],
}

fn expand(secret: &[u8], label: &str, n: usize) -> Vec<u8> {
    let label = format!("tls13 {label}");
    let mut info = vec![(n >> 8) as u8, n as u8, label.len() as u8];
    info.extend_from_slice(label.as_bytes());
    info.push(0);
    let mut out = vec![0u8; n];
    if let Ok(h) = Hkdf::<Sha256>::from_prk(secret) {
        let _ = h.expand(&info, &mut out);
    }
    out
}

fn secrets(version: u32, dcid: &[u8]) -> Keys {
    let (salt, prefix): (&[u8], &str) = match version {
        0x6b3343cf => (
            &[
                0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26,
                0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
            ],
            "quicv2",
        ),
        0xff00001d => (
            &[
                0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97, 0x86, 0xf1, 0x9c, 0x61,
                0x11, 0xe0, 0x43, 0x90, 0xa8, 0x99,
            ],
            "quic",
        ),
        _ => (
            &[
                0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8,
                0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
            ],
            "quic",
        ),
    };
    let (secret, _) = Hkdf::<Sha256>::extract(Some(salt), dcid);
    let client = expand(&secret, "client in", 32);
    let key = expand(&client, &format!("{prefix} key"), 16);
    let iv = expand(&client, &format!("{prefix} iv"), 12);
    let hp = expand(&client, &format!("{prefix} hp"), 16);
    Keys {
        aead: Aes128Gcm::new_from_slice(&key).expect("16-byte key"),
        hp: Aes128::new_from_slice(&hp).expect("16-byte key"),
        iv: iv.try_into().unwrap_or_default(),
    }
}

fn mask(hp: &Aes128, sample: &[u8]) -> [u8; 16] {
    let mut block = aes::Block::clone_from_slice(&sample[..16]);
    hp.encrypt_block(&mut block);
    block.into()
}

fn number(truncated: u64, n: usize, largest: u64, seen: bool) -> u64 {
    if !seen {
        return truncated;
    }
    let expected = largest.wrapping_add(1);
    let window = 1u64 << (n * 8);
    let half = window / 2;
    let mut candidate = (expected & !(window - 1)) | truncated;
    if candidate.wrapping_add(half) <= expected && candidate < (1u64 << 62) - window {
        candidate += window;
    } else if candidate > expected.wrapping_add(half) && candidate >= window {
        candidate -= window;
    }
    candidate
}

struct Opened {
    header: Vec<u8>,
    plain: Vec<u8>,
    nonce: [u8; 12],
    pn: u64,
    keys: Keys,
}

fn unprotect(b: &[u8], h: &Header, state: &QuicState) -> Result<Opened, String> {
    let dcid = if state.seen { &state.dcid } else { &h.dcid };
    let keys = secrets(h.version, dcid);
    let m = mask(&keys.hp, &b[h.pn_at + 4..h.pn_at + 20]);
    let first = b[0] ^ (m[0] & 15);
    let pn_len = usize::from(first & 3) + 1;
    if h.length < (pn_len + 16) as u64 {
        return Err("desync: truncated protected Initial".into());
    }
    let mut header = b[..h.pn_at + pn_len].to_vec();
    header[0] = first;
    let mut truncated = 0u64;
    for i in 0..pn_len {
        header[h.pn_at + i] ^= m[i + 1];
        truncated = truncated << 8 | u64::from(header[h.pn_at + i]);
    }
    let pn = number(truncated, pn_len, state.largest, state.seen);
    let mut nonce = keys.iv;
    for (i, x) in pn.to_be_bytes().iter().enumerate() {
        nonce[4 + i] ^= x;
    }
    let mut plain = b[h.pn_at + pn_len..h.end].to_vec();
    keys.aead
        .decrypt_in_place(Nonce::from_slice(&nonce), &header, &mut plain)
        .map_err(|_| {
            "desync: cannot authenticate QUIC Initial: cipher: message authentication failed"
                .to_string()
        })?;
    Ok(Opened {
        header,
        plain,
        nonce,
        pn,
        keys,
    })
}

fn put_varint_width(b: &mut Vec<u8>, value: u64, width: usize) {
    let at = b.len();
    b.extend_from_slice(&value.to_be_bytes()[8 - width..]);
    b[at] |= match width {
        2 => 0x40,
        4 => 0x80,
        8 => 0xc0,
        _ => 0,
    };
}

fn put_varint(b: &mut Vec<u8>, value: u64) {
    let mut width = 1;
    while value >= 1u64 << (width * 8 - 2) {
        width *= 2;
    }
    put_varint_width(b, value, width);
}

pub fn transform(
    b: &[u8],
    extra: i64,
    split: &str,
    order: &str,
    state: &QuicState,
) -> Result<(Vec<u8>, QuicState), String> {
    if !(0..=65507).contains(&extra) || b.len() as i64 > 65507 - extra {
        return Err("desync: padded QUIC exceeds UDP size".into());
    }
    let h = initial_packet(b)?;
    let mut state = state.clone();
    let mut opened = unprotect(b, &h, &state);
    if opened.is_err() && state.seen && state.dcid != h.dcid {
        state.dcid = h.dcid.clone();
        opened = unprotect(b, &h, &state);
        if opened.is_err() && h.scid.is_empty() {
            state = QuicState::default();
            opened = unprotect(b, &h, &state);
        }
    }
    let Opened {
        header,
        mut plain,
        nonce,
        pn,
        keys,
    } = opened?;
    if !state.seen {
        state.dcid = h.dcid.clone();
    }
    if !state.seen || pn > state.largest {
        state.largest = pn;
    }
    state.seen = true;
    let mut changed = false;
    if !split.is_empty() || !order.is_empty() {
        (plain, changed) = rewrite_crypto(plain, split, order)?;
    }
    if !changed && extra == 0 {
        return Ok((b.to_vec(), state));
    }
    let pn_len = header.len() - h.pn_at;
    let tail = &b[h.end..];
    let mut target = b.len() + extra as usize;
    let limit = 65507.min(target.max(1200));
    let mut width = h.length_bytes;
    loop {
        let minimum = h.length_at + width + pn_len + plain.len() + 16 + tail.len();
        if minimum > target {
            if !changed {
                return Err("desync: udplen too small for QUIC length-field growth".into());
            }
            if minimum > limit {
                return Err(
                    "desync: insufficient QUIC padding for CRYPTO split within datagram size budget"
                        .into(),
                );
            }
            target = minimum;
        }
        let length = target as i64 - tail.len() as i64 - h.length_at as i64 - width as i64;
        if (length as u64) < 1u64 << (width * 8 - 2) {
            break;
        }
        width *= 2;
        if width > 8 {
            return Err("desync: QUIC length overflow".into());
        }
    }
    let length = target - tail.len() - h.length_at - width;
    let padding = length as i64 - pn_len as i64 - 16 - plain.len() as i64;
    if padding < 0 {
        return Err("desync: udplen too small for QUIC length-field growth".into());
    }
    let mut new_header = header[..h.length_at].to_vec();
    put_varint_width(&mut new_header, length as u64, width);
    let pn_at = new_header.len();
    new_header.extend_from_slice(&header[h.pn_at..]);
    plain.resize(plain.len() + padding as usize, 0);
    keys.aead
        .encrypt_in_place(Nonce::from_slice(&nonce), &new_header, &mut plain)
        .map_err(|_| "desync: QUIC Initial seal failed".to_string())?;
    let mut out = new_header.clone();
    out.extend_from_slice(&plain);
    let m = mask(&keys.hp, &out[pn_at + 4..pn_at + 20]);
    out[0] ^= m[0] & 15;
    for i in pn_at..new_header.len() {
        out[i] ^= m[i - pn_at + 1];
    }
    out.extend_from_slice(tail);
    Ok((out, state))
}

pub fn fake_initial(b: &[u8]) -> Vec<u8> {
    let Ok(h) = initial_packet(b) else {
        return Vec::new();
    };
    let mut fake = b[..h.end].to_vec();
    if let Some(last) = fake.last_mut() {
        *last ^= 0xff;
    }
    if fake.len() < 1200 {
        fake.resize(1200, 0);
    }
    fake
}

#[derive(Debug, Clone)]
struct Frame {
    typ: u64,
    raw: Vec<u8>,
    offset: u64,
    data: Vec<u8>,
}

fn frames(plain: &[u8]) -> Result<Option<Vec<Frame>>, String> {
    let mut out = Vec::new();
    let mut p = 0usize;
    let read = |p: &mut usize| -> Result<u64, String> {
        let (v, n) = varint(plain, *p).ok_or(EOF)?;
        *p += n;
        Ok(v)
    };
    while p < plain.len() {
        let start = p;
        let typ = read(&mut p).map_err(|e| format!("desync: malformed Initial frame: {e}"))?;
        let mut f = Frame {
            typ,
            raw: Vec::new(),
            offset: 0,
            data: Vec::new(),
        };
        let r: Result<(), String> = (|| {
            match typ {
                0 => {
                    while p < plain.len() && plain[p] == 0 {
                        p += 1;
                    }
                }
                1 => {}
                2 | 3 => {
                    let largest = read(&mut p)?;
                    read(&mut p)?;
                    let ranges = read(&mut p)?;
                    let first = read(&mut p)?;
                    if first > largest || ranges > ((plain.len() - p) / 2) as u64 {
                        return Err("invalid ACK ranges".into());
                    }
                    let mut low = largest - first;
                    for _ in 0..ranges {
                        let gap = read(&mut p)?;
                        let size = read(&mut p)?;
                        if low < 2 || gap > low - 2 || size > low - gap - 2 {
                            return Err("invalid ACK range".into());
                        }
                        low -= gap + 2 + size;
                    }
                    if typ == 3 {
                        for _ in 0..3 {
                            read(&mut p)?;
                        }
                    }
                }
                6 => {
                    f.offset = read(&mut p)?;
                    let size = read(&mut p)?;
                    if size > (1u64 << 62) - 1 - f.offset {
                        return Err("CRYPTO offset overflow".into());
                    }
                    if size > (plain.len() - p) as u64 {
                        return Err(EOF.into());
                    }
                    f.data = plain[p..p + size as usize].to_vec();
                    p += size as usize;
                }
                0x1c => {
                    read(&mut p)?;
                    read(&mut p)?;
                    let size = read(&mut p)?;
                    if size > (plain.len() - p) as u64 {
                        return Err(EOF.into());
                    }
                    p += size as usize;
                }
                _ => return Err(String::new()),
            }
            Ok(())
        })();
        match r {
            Err(e) if e.is_empty() => return Ok(None),
            Err(e) => return Err(format!("desync: malformed Initial frame {typ:#x}: {e}")),
            Ok(()) => {}
        }
        f.raw = plain[start..p].to_vec();
        out.push(f);
    }
    Ok(Some(out))
}

fn crypto_hello(frames: &[Frame]) -> Vec<u8> {
    let mut crypto: Vec<&Frame> = frames
        .iter()
        .filter(|f| f.typ == 6 && !f.data.is_empty())
        .collect();
    crypto.sort_by_key(|f| f.offset);
    let mut hello: Vec<u8> = Vec::new();
    for f in crypto {
        if f.offset > hello.len() as u64 {
            break;
        }
        let offset = f.offset as usize;
        let overlap = f.data.len().min(hello.len() - offset);
        if hello[offset..offset + overlap] != f.data[..overlap] {
            return Vec::new();
        }
        let n = f.data.len().min(65535 - offset);
        hello.extend_from_slice(&f.data[overlap..n]);
        if hello.len() == 65535 {
            break;
        }
    }
    if hello.len() < 4 || hello[0] != 1 {
        return Vec::new();
    }
    let size =
        4 + (usize::from(hello[1]) << 16) + (usize::from(hello[2]) << 8) + usize::from(hello[3]);
    if size > hello.len() {
        return Vec::new();
    }
    hello.truncate(size);
    hello
}

type Cuts = (Vec<usize>, Option<HostPositions>, bool);

fn crypto_cuts(frames: &[Frame], spec: &str, order: &str) -> Result<Cuts, String> {
    let hello = crypto_hello(frames);
    let hp = (!hello.is_empty())
        .then(|| {
            tls_positions(&HelloView {
                wire: (0..hello.len()).collect(),
                handshake: hello.clone(),
                end: 0,
            })
        })
        .flatten();
    if order == "sni_last" && hp.is_none() {
        return Ok((Vec::new(), hp, false));
    }
    if spec.is_empty() {
        return Ok((Vec::new(), hp, true));
    }
    let mut cuts = Vec::new();
    for token in spec.split(',') {
        let token = token.trim();
        if let Ok(n) = token.parse::<i64>() {
            if n <= 0 {
                return Err("desync: QUIC split offsets must be positive".into());
            }
            cuts.push(n as usize);
            continue;
        }
        let Some(h) = hp.filter(|_| !hello.is_empty()) else {
            return Ok((Vec::new(), hp, false));
        };
        let (base, delta) = match token.find(['+', '-']) {
            Some(i) => (
                &token[..i],
                token[i..].parse::<i64>().map_err(|_| {
                    format!("desync: invalid QUIC split offset {}", go_quote(token))
                })?,
            ),
            None => (token, 0),
        };
        let cut = match base {
            "sni" | "host" => h.start,
            "endhost" => h.end,
            "sniext" => h.extension,
            "extlen" => h.extlen,
            "midsld" => h.mid,
            _ => {
                return Err(format!(
                    "desync: invalid QUIC split marker {}",
                    go_quote(token)
                ));
            }
        } as i64
            + delta;
        if cut <= 0 || cut >= hello.len() as i64 {
            return Err(format!(
                "desync: QUIC split {} outside ClientHello",
                go_quote(token)
            ));
        }
        cuts.push(cut as usize);
    }
    cuts.sort_unstable();
    cuts.dedup();
    Ok((cuts, hp, true))
}

fn crypto_order(
    frames: &[Frame],
    spec: &str,
    hp: Option<HostPositions>,
) -> Result<Vec<usize>, String> {
    let mut order: Vec<usize> = (0..frames.len()).collect();
    order.sort_by_key(|&i| frames[i].offset);
    match spec {
        "" | "forward" => {}
        "reverse" => order.reverse(),
        "sni_last" => {
            let (start, end) = hp.map_or((0, 0), |h| (h.start as u64, h.end as u64));
            order.sort_by_key(|&i| {
                let f = &frames[i];
                f.offset < end && f.offset + f.data.len() as u64 > start
            });
        }
        _ => {
            let tokens: Vec<&str> = spec.split(',').collect();
            if tokens.len() != order.len() {
                return Err(format!(
                    "desync: quic_order requires a permutation of {} CRYPTO frames",
                    order.len()
                ));
            }
            let mut seen = vec![false; order.len()];
            let mut permutation = Vec::with_capacity(order.len());
            for t in tokens {
                match t.trim().parse::<usize>() {
                    Ok(n) if n >= 1 && n <= order.len() && !seen[n - 1] => {
                        seen[n - 1] = true;
                        permutation.push(order[n - 1]);
                    }
                    _ => return Err("desync: invalid quic_order permutation".into()),
                }
            }
            order = permutation;
        }
    }
    Ok(order)
}

pub fn rewrite_crypto(plain: Vec<u8>, split: &str, order: &str) -> Result<(Vec<u8>, bool), String> {
    let Some(frames) = frames(&plain)? else {
        return Ok((plain, false));
    };
    let (cuts, hp, resolved) = crypto_cuts(&frames, split, order)?;
    if !resolved {
        return Ok((plain, false));
    }
    let mut crypto = Vec::new();
    let mut counts = vec![0usize; frames.len()];
    for (i, f) in frames.iter().enumerate() {
        if f.typ != 6 {
            continue;
        }
        let mut start = f.offset;
        let end = start + f.data.len() as u64;
        for &cut in &cuts {
            let cut = cut as u64;
            if cut <= start || cut >= end {
                continue;
            }
            crypto.push(Frame {
                typ: 6,
                raw: Vec::new(),
                offset: start,
                data: f.data[(start - f.offset) as usize..(cut - f.offset) as usize].to_vec(),
            });
            counts[i] += 1;
            start = cut;
        }
        crypto.push(Frame {
            typ: 6,
            raw: Vec::new(),
            offset: start,
            data: f.data[(start - f.offset) as usize..].to_vec(),
        });
        counts[i] += 1;
    }
    if crypto.is_empty() {
        return Ok((plain, false));
    }
    let indices = crypto_order(&crypto, order, hp)?;
    let mut out = Vec::new();
    let mut at = 0;
    for (i, f) in frames.iter().enumerate() {
        match f.typ {
            0 => {}
            6 => {
                for _ in 0..counts[i] {
                    let part = &crypto[indices[at]];
                    at += 1;
                    out.push(6);
                    put_varint(&mut out, part.offset);
                    put_varint(&mut out, part.data.len() as u64);
                    out.extend_from_slice(&part.data);
                }
            }
            _ => out.extend_from_slice(&f.raw),
        }
    }
    Ok((out, true))
}
