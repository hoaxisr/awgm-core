use aes::cipher::{BlockEncrypt, KeyInit, generic_array::GenericArray};
use aes_gcm::aead::{AeadInPlace, Nonce};
use aes_gcm::{Aes128Gcm, Key};
use base64::Engine as _;
use hkdf::Hkdf;
use sha2::Sha256;

use super::flight::{HelloView, client_hello, initial_tls_record, tls_positions};
use super::options::{Stage, go_quote};

pub type Rng<'a> = &'a mut dyn FnMut(&mut [u8]);

pub fn os_rng(buf: &mut [u8]) {
    if getrandom::getrandom(buf).is_err() {
        buf.fill(0);
    }
}

const DEFAULT_TLS: &str = concat!(
    "FgMBAqMBAAKfAwNBiIItT/2BSJ7nkGUfugV7/6da+VuKj0WLQfA9G93j+CCbI6XSIR6f54Vs/GGA",
    "Oj+6uWC6sw6YJ2z3OChlgF1AOAAiEwETAxMCwCvAL8ypzKjALMAwwArACcATwBQAnACdAC8ANQEA",
    "AjQAAAAWABQAABF3d3cubWljcm9zb2Z0LmNvbQAXAAD/AQABAAAKAA4ADAAdABcAGAAZAQABAQAL",
    "AAIBAAAjAAAAEAAOAAwCaDIIaHR0cC8xLjEABQAFAQAAAAAAIgAKAAgEAwUDBgMCAwASAAAAMwBr",
    "AGkAHQAgaRUWKW2t1WiIJy/er6w8TKTk2Mj7QYf0dk4O+mTE6SkAFwBBBP5iuQjIwyq5hzeEQmtc",
    "zcnKYjjT2ZmKxC3G0KNgshJUQY5SXuOr+cIHgdz48mqRQC/LpP9vJMdNd3ctb+B3qpIAKwAFBAME",
    "AwMADQAYABYEAwUDBgMIBAgFCAYEAQUBBgECAwIBAC0AAgEBABwAAkABABsABwYAAQACAAP+DQEZ",
    "AAABAAMhACBi6IPYlwWKvqHyY07Ok4SOz+fdsuSHBqwRGb4OcYfxpgDv2GsnXsCnXUJOjNzznxxR",
    "Yu//W+3I/e5vu4ibsTCcZkKrD2aJGIsRwW3nKuuWO39SeNv4bQT3lRqo8GRSBznwqB0NFja3GA7I",
    "RCf+8zHw3ox09aHYj29Fl2l5Xi7UsCwMGm/MzpDH3cZglfPCGd5QgL/e8iVjFSZjCR/F3zL16pzS",
    "/5lOZ6LlGpSF4982pYNLChyv10jJS4on3Vh/lfJr3isS0+xNaTecE5sWsEVSOHdp76plGbzCk02w",
    "G39bQf+vulBRw/EnCSX1YJAJseXAx0J4VDsjGX2OchO0081jtsRKKD1FPovbhE94ZDBp4hs="
);

fn be16(b: &[u8], p: usize) -> usize {
    usize::from(u16::from_be_bytes([b[p], b[p + 1]]))
}

fn put16(b: &mut [u8], p: usize, v: usize) {
    b[p..p + 2].copy_from_slice(&(v as u16).to_be_bytes());
}

pub(crate) struct Ext {
    pub(crate) id: u16,
    pub(crate) data: Vec<u8>,
}

pub(crate) struct Hello {
    pub(crate) handshake: Vec<u8>,
    pub(crate) session_end: usize,
    pub(crate) ext_start: usize,
    pub(crate) exts: Vec<Ext>,
}

fn valid_ext(id: u16, b: &[u8]) -> bool {
    match id {
        0 | 10 | 13 | 50 | 51 => {
            if b.len() < 2 || be16(b, 0) != b.len() - 2 {
                return false;
            }
            match id {
                0 => {
                    if b.len() == 2 {
                        return false;
                    }
                    let mut seen = [false; 256];
                    let mut p = 2;
                    while p < b.len() {
                        if b.len() - p < 3 || seen[usize::from(b[p])] {
                            return false;
                        }
                        seen[usize::from(b[p])] = true;
                        let n = be16(b, p + 1);
                        p += 3;
                        if n == 0 || n > b.len() - p {
                            return false;
                        }
                        p += n;
                    }
                    true
                }
                51 => {
                    let mut seen = Vec::new();
                    let mut p = 2;
                    while p < b.len() {
                        if b.len() - p < 4 {
                            return false;
                        }
                        let group = be16(b, p);
                        let n = be16(b, p + 2);
                        p += 4;
                        if n == 0 || n > b.len() - p || seen.contains(&group) {
                            return false;
                        }
                        seen.push(group);
                        p += n;
                    }
                    true
                }
                _ => b.len() >= 4 && b.len().is_multiple_of(2),
            }
        }
        43 | 45 => {
            b.len() >= 2
                && usize::from(b[0]) == b.len() - 1
                && !(id == 43 && (b[0] < 2 || !b[0].is_multiple_of(2)))
        }
        21 => b.iter().all(|v| *v == 0),
        42 => b.is_empty(),
        41 => {
            if b.len() < 2 {
                return false;
            }
            let end = 2 + be16(b, 0);
            if end + 2 > b.len() || end == 2 {
                return false;
            }
            let mut identities = 0;
            let mut p = 2;
            while p < end {
                if end - p < 2 {
                    return false;
                }
                let n = be16(b, p);
                p += 2;
                if n == 0 || n + 4 > end - p {
                    return false;
                }
                p += n + 4;
                identities += 1;
            }
            if be16(b, end) != b.len() - end - 2 {
                return false;
            }
            let mut binders = 0;
            let mut p = end + 2;
            while p < b.len() {
                let n = usize::from(b[p]);
                p += 1;
                if n < 32 || n > b.len() - p {
                    return false;
                }
                p += n;
                binders += 1;
            }
            identities == binders
        }
        _ => true,
    }
}

pub(crate) fn parse_hello(handshake: &[u8]) -> Result<Hello, String> {
    let fail = |d: &str| Err(format!("desync: malformed fake TLS ClientHello: {d}"));
    let b = handshake;
    if b.len() < 39 || b[4] != 3 || b[38] > 32 {
        return fail("invalid version, Random or SessionID");
    }
    let session_end = 39 + usize::from(b[38]);
    let mut p = session_end;
    if b.len() - p < 2 {
        return fail("truncated cipher suites");
    }
    let n = be16(b, p);
    p += 2;
    if n == 0 || !n.is_multiple_of(2) || n > b.len() - p {
        return fail("invalid cipher suites vector");
    }
    p += n;
    if p >= b.len() || b[p] == 0 || usize::from(b[p]) > b.len() - p - 1 {
        return fail("invalid compression methods vector");
    }
    p += 1 + usize::from(b[p]);
    let mut h = Hello {
        handshake: b.to_vec(),
        session_end,
        ext_start: p,
        exts: Vec::new(),
    };
    if p == b.len() {
        return Ok(h);
    }
    if b.len() - p < 2 || be16(b, p) != b.len() - p - 2 {
        return fail("invalid extensions length");
    }
    p += 2;
    let mut seen: Vec<u16> = Vec::new();
    while p < b.len() {
        if b.len() - p < 4 {
            return fail("truncated extension header");
        }
        let id = be16(b, p) as u16;
        let n = be16(b, p + 2);
        p += 4;
        if n > b.len() - p || seen.contains(&id) {
            return fail("truncated or duplicate extension");
        }
        seen.push(id);
        let data = &b[p..p + n];
        if !valid_ext(id, data) {
            return fail(&format!("invalid extension {id}"));
        }
        p += n;
        if id == 41 && p != b.len() {
            return fail("pre_shared_key must be the last extension");
        }
        h.exts.push(Ext {
            id,
            data: data.to_vec(),
        });
    }
    if seen.contains(&41) && !seen.contains(&45) {
        return fail("pre_shared_key requires PSK key exchange modes");
    }
    Ok(h)
}

#[derive(Default)]
struct Mods {
    random: bool,
    dupsid: bool,
    encapsulate: bool,
    delete_sni: bool,
    sni: String,
}

fn complete_hello(b: &[u8], what: &str) -> Result<HelloView, String> {
    client_hello(b)?.ok_or_else(|| format!("desync: chain TLS {what} a complete ClientHello"))
}

fn first_hello(real: &[u8]) -> Result<Vec<u8>, String> {
    let v = complete_hello(real, "blob requires")?;
    parse_hello(&v.handshake)?;
    let end = v.wire[v.wire.len() - 1] + 1;
    let mut out = real[..end].to_vec();
    let mut p = 0;
    while p < out.len() {
        let n = be16(&out, p + 3);
        if p + 5 + n >= out.len() {
            let len = out.len() - p - 5;
            put16(&mut out, p + 3, len);
            break;
        }
        p += 5 + n;
    }
    Ok(out)
}

fn real_session(real: &[u8]) -> Option<Vec<u8>> {
    let mut prefix = [0u8; 71];
    let mut used = 0;
    let mut p = 0;
    while p < real.len() {
        if real.len() - p < 5 || real[p] != 22 || real[p + 1] != 3 || real[p + 2] > 3 {
            return None;
        }
        let n = be16(real, p + 3);
        if n == 0 || n > 18432 {
            return None;
        }
        let available = n.min(real.len() - p - 5);
        let take = available.min(prefix.len() - used);
        prefix[used..used + take].copy_from_slice(&real[p + 5..p + 5 + take]);
        used += take;
        if used >= 39 {
            let size = usize::from(prefix[38]);
            if prefix[0] != 1 || prefix[4] != 3 || prefix[5] > 3 || size > 32 {
                return None;
            }
            if used >= 39 + size {
                return Some(prefix[39..39 + size].to_vec());
            }
        }
        p += 5 + n;
    }
    None
}

fn records(source: &[u8], handshake: &[u8]) -> (Vec<u8>, usize) {
    let mut out = Vec::with_capacity(handshake.len() + 10);
    let mut header = [0u8; 3];
    let mut last = 0;
    let mut p = 0;
    let mut rest = handshake;
    while !rest.is_empty() {
        let mut n = rest.len().min(16384);
        if p + 5 <= source.len() {
            header.copy_from_slice(&source[p..p + 3]);
            let size = be16(source, p + 3);
            p += 5 + size;
            if p < source.len() {
                n = rest.len().min(size);
            }
        }
        last = out.len();
        out.extend_from_slice(&header);
        out.extend_from_slice(&(n as u16).to_be_bytes());
        out.extend_from_slice(&rest[..n]);
        rest = &rest[n..];
    }
    (out, last)
}

fn modify(real: Option<&[u8]>, fake: &[u8], m: &Mods, rng: Rng) -> Result<Vec<u8>, String> {
    let v = complete_hello(fake, "mods require")?;
    let mut h = parse_hello(&v.handshake)?;
    let has_exts = h.ext_start < h.handshake.len();
    if m.delete_sni
        && let Some(i) = h.exts.iter().position(|e| e.id == 0)
    {
        h.exts.remove(i);
    }
    if (!m.sni.is_empty() || m.encapsulate) && !has_exts {
        return Err("desync: chain TLS mods require an extensions vector".into());
    }
    if !m.sni.is_empty() {
        let Some(ext) = h.exts.iter_mut().find(|e| e.id == 0) else {
            return Err("desync: chain TLS SNI mod requires SNI".into());
        };
        if ext.data.len() < 5 || ext.data[2] != 0 {
            return Err("desync: chain TLS SNI extension has no host_name".into());
        }
        let n = be16(&ext.data, 3);
        let mut data = ext.data[..5].to_vec();
        data.extend_from_slice(m.sni.as_bytes());
        data.extend_from_slice(ext.data.get(5 + n..).unwrap_or_default());
        let len = data.len() - 2;
        put16(&mut data, 0, len);
        put16(&mut data, 3, m.sni.len());
        ext.data = data;
    }
    if m.random {
        rng(&mut h.handshake[6..38]);
        let end = h.session_end;
        rng(&mut h.handshake[39..end]);
    }
    if m.dupsid
        && let Some(sid) = real.and_then(real_session)
        && sid.len() == h.session_end - 39
    {
        let end = h.session_end;
        h.handshake[39..end].copy_from_slice(&sid);
    }
    let encapsulate = m.encapsulate && real.is_some();
    if encapsulate {
        match h.exts.iter().position(|e| e.id == 21) {
            Some(i) if i != h.exts.len() - 1 => {
                return Err("desync: chain TLS padencap requires padding at the end".into());
            }
            Some(_) => {}
            None => h.exts.push(Ext {
                id: 21,
                data: Vec::new(),
            }),
        }
    }
    let ext_start = h.ext_start;
    let mut hs = h.handshake[..ext_start].to_vec();
    if has_exts {
        hs.extend_from_slice(&[0, 0]);
        for e in &h.exts {
            hs.extend_from_slice(&e.id.to_be_bytes());
            hs.extend_from_slice(&(e.data.len() as u16).to_be_bytes());
            hs.extend_from_slice(&e.data);
        }
        if hs.len() - ext_start - 2 > 65535 {
            return Err("desync: chain TLS extensions exceed 65535 bytes".into());
        }
        let len = hs.len() - ext_start - 2;
        put16(&mut hs, ext_start, len);
    }
    let mut n = hs.len() - 4;
    let set_len = |hs: &mut Vec<u8>, n: usize| {
        hs[1] = (n >> 16) as u8;
        hs[2] = (n >> 8) as u8;
        hs[3] = n as u8;
    };
    set_len(&mut hs, n);
    let (mut out, mut last) = records(fake, &hs);
    if encapsulate {
        let real = real.unwrap_or_default();
        let pad = hs.len() - h.exts[h.exts.len() - 1].data.len() - 2;
        let record_len = be16(&out, last + 3);
        let ext_len = be16(&hs, ext_start);
        let pad_len = be16(&hs, pad);
        let r = real.len();
        if r <= 65535 - record_len
            && r <= 0xff_ffff - n
            && r <= 65535 - ext_len
            && r <= 65535 - pad_len
        {
            n += r;
            set_len(&mut hs, n);
            put16(&mut hs, ext_start, ext_len + r);
            put16(&mut hs, pad, pad_len + r);
            (out, last) = records(fake, &hs);
            put16(&mut out, last + 3, record_len + r);
        }
    }
    Ok(out)
}

pub fn modify_tls(
    real: Option<&[u8]>,
    fake: Vec<u8>,
    mods: &str,
    rng: Rng,
) -> Result<Vec<u8>, String> {
    if mods.is_empty() {
        return Ok(fake);
    }
    let mut m = Mods::default();
    for mod_ in mods.split(',') {
        match mod_ {
            "rnd" => m.random = true,
            "dupsid" => m.dupsid = true,
            "padencap" => m.encapsulate = true,
            "sni_del" => m.delete_sni = true,
            _ => {
                let Some(sni) = mod_.strip_prefix("sni=") else {
                    return Err(format!("desync: unknown chain TLS mod {}", go_quote(mod_)));
                };
                if sni.is_empty() || sni.len() > 253 || sni.contains(['\0', '\r', '\n', ' ', '\t'])
                {
                    return Err("desync: invalid chain TLS SNI".into());
                }
                m.sni = sni.into();
            }
        }
    }
    if !m.sni.is_empty()
        && let Ok(Some(v)) = client_hello(&fake)
        && tls_positions(&v).is_none()
    {
        return Ok(fake);
    }
    modify(real, &fake, &m, rng)
}

pub fn tls_blob(real: Option<&[u8]>, blob: &str, mods: &str, rng: Rng) -> Result<Vec<u8>, String> {
    let fake = match blob {
        "fake_default_tls" => base64::engine::general_purpose::STANDARD
            .decode(DEFAULT_TLS)
            .map_err(|e| e.to_string())?,
        "reasm_data" => first_hello(real.unwrap_or_default())?,
        "0x00000000" => vec![0; 4],
        _ => return Err(format!("desync: unknown chain TLS blob {}", go_quote(blob))),
    };
    modify_tls(real, fake, mods, rng)
}

fn expand(secret: &[u8], label: &str, len: usize) -> Vec<u8> {
    let hk = Hkdf::<Sha256>::from_prk(secret).expect("prk length");
    let full = format!("tls13 {label}");
    let mut info = (len as u16).to_be_bytes().to_vec();
    info.push(full.len() as u8);
    info.extend_from_slice(full.as_bytes());
    info.push(0);
    let mut out = vec![0u8; len];
    hk.expand(&info, &mut out).expect("hkdf length");
    out
}

fn push_varint(b: &mut Vec<u8>, n: u64) {
    if n < 64 {
        b.push(n as u8);
    } else if n < 16384 {
        b.extend_from_slice(&[(n >> 8) as u8 | 0x40, n as u8]);
    } else {
        b.extend_from_slice(&(n as u32 | 0x8000_0000).to_be_bytes());
    }
}

pub fn quic_initial(host: &str, v2: bool, rng: Rng) -> Result<Vec<u8>, String> {
    let hello = tls_blob(None, "fake_default_tls", &format!("rnd,sni={host}"), rng)?;
    let view = client_hello(&hello)?.ok_or("desync: invalid generated ClientHello")?;
    let mut frames = vec![6, 0];
    push_varint(&mut frames, view.handshake.len() as u64);
    frames.extend_from_slice(&view.handshake);
    let mut cid = [0u8; 8];
    rng(&mut cid);
    let mut scid = [0u8; 8];
    rng(&mut scid);
    let (salt, key_l, iv_l, hp_l, version, first): (&[u8], _, _, _, u32, u8) = if v2 {
        (
            &hex_lit("0dede3def700a6db819381be6e269dcbf9bd2ed9"),
            "quicv2 key",
            "quicv2 iv",
            "quicv2 hp",
            0x6b33_43cf,
            0xd0,
        )
    } else {
        (
            &hex_lit("38762cf7f55934b34d179ae6a4c80cadccbb7f0a"),
            "quic key",
            "quic iv",
            "quic hp",
            1,
            0xc0,
        )
    };
    let (initial, _) = Hkdf::<Sha256>::extract(Some(salt), &cid);
    let secret = expand(&initial, "client in", 32);
    let key = expand(&secret, key_l, 16);
    let iv = expand(&secret, iv_l, 12);
    let hp = expand(&secret, hp_l, 16);
    let size = 1200.max(26 + 1 + frames.len() + 16);
    frames.resize(size - 26 - 1 - 16, 0);
    let mut header = vec![first];
    header.extend_from_slice(&version.to_be_bytes());
    header.push(8);
    header.extend_from_slice(&cid);
    header.push(8);
    header.extend_from_slice(&scid);
    header.push(0);
    push_varint(&mut header, (1 + frames.len() + 16) as u64);
    let pn = header.len();
    header.push(0);
    let aead = Aes128Gcm::new(Key::<Aes128Gcm>::from_slice(&key));
    let mut body = frames;
    let tag = aead
        .encrypt_in_place_detached(Nonce::<Aes128Gcm>::from_slice(&iv), &header, &mut body)
        .map_err(|_| "desync: seal QUIC Initial".to_string())?;
    let mut packet = header;
    packet.extend_from_slice(&body);
    packet.extend_from_slice(&tag);
    let block = aes::Aes128::new(GenericArray::from_slice(&hp));
    let mut mask = GenericArray::clone_from_slice(&packet[pn + 4..pn + 20]);
    block.encrypt_block(&mut mask);
    packet[0] ^= mask[0] & 15;
    packet[pn] ^= mask[1];
    Ok(packet)
}

fn hex_lit(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap_or_default()
}

pub fn embedded(name: &str) -> Option<&'static [u8]> {
    Some(match name {
        "tls_google" => include_bytes!("../../blobs/tls_google.bin"),
        "tls_4pda" => include_bytes!("../../blobs/tls_4pda.bin"),
        "tls_sferum" => include_bytes!("../../blobs/tls_sferum.bin"),
        "quic_google" => include_bytes!("../../blobs/quic_google.bin"),
        "quic_google2" => include_bytes!("../../blobs/quic_google2.bin"),
        "quic_google3" => include_bytes!("../../blobs/quic_google3.bin"),
        "discord" => include_bytes!("../../blobs/discord.bin"),
        "stun" => include_bytes!("../../blobs/stun.bin"),
        _ => return None,
    })
}

pub fn resolve_blob(real: &[u8], name: &str, mods: &str, rng: Rng) -> Result<Vec<u8>, String> {
    match name {
        "quic_initial" | "quic_initial_v2" => {
            return quic_initial("www.google.com", name == "quic_initial_v2", rng);
        }
        "udp_opaque" => {
            let mut data = vec![0u8; 24];
            rng(&mut data);
            return Ok(data);
        }
        "reasm_data" if !initial_tls_record(real) => return Ok(real.to_vec()),
        "zero4" => return Ok(vec![0; 4]),
        "fake_default_tls" | "reasm_data" | "0x00000000" => {
            return tls_blob(Some(real), name, mods, rng);
        }
        _ => {}
    }
    if let Some(h) = name.strip_prefix("hex:") {
        return hex::decode(h).map_err(|e| e.to_string());
    }
    if let Some(b) = name.strip_prefix("base64:") {
        return super::options::b64(b).map_err(|e| e.to_string());
    }
    let data = embedded(name)
        .ok_or_else(|| format!("desync: unknown blob {}", go_quote(name)))?
        .to_vec();
    modify_tls(Some(real), data, mods, rng)
}

pub fn resolve_stage_blob(real: &[u8], stage: &Stage, rng: Rng) -> Result<Vec<u8>, String> {
    let mut mods = stage.tls_mod.clone();
    let mut host = "www.google.com".to_string();
    if let Some(pool) = stage.sni_pool.as_ref().filter(|p| !p.is_empty()) {
        let mut r = [0u8; 8];
        rng(&mut r);
        host = pool[(u64::from_be_bytes(r) % pool.len() as u64) as usize].clone();
        if !mods.is_empty() {
            mods.push(',');
        }
        mods.push_str("sni=");
        mods.push_str(&host);
    }
    match stage.blob.as_str() {
        "udp_opaque" => {
            let mut data = vec![0u8; 24];
            rng(&mut data);
            Ok(data)
        }
        "quic_initial" | "quic_initial_v2" => {
            quic_initial(&host, stage.blob == "quic_initial_v2", rng)
        }
        _ => resolve_blob(real, &stage.blob, &mods, rng),
    }
}

pub fn stage_pattern(real: &[u8], name: &str) -> Result<Vec<u8>, String> {
    if name.is_empty() {
        return Ok(vec![0]);
    }
    resolve_blob(real, name, "", &mut os_rng)
}

pub fn repeat_pattern(pattern: &[u8], length: usize) -> Vec<u8> {
    if pattern.is_empty() {
        return vec![0; length];
    }
    pattern.iter().copied().cycle().take(length).collect()
}
