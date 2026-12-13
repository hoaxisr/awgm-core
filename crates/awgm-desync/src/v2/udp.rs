use super::options::Stage;

const MAX_UDP: usize = 65507;

pub struct Fake {
    pub data: Vec<u8>,
    pub ttl: u8,
    pub ipv6_ext: String,
    pub repeats: usize,
}

fn varint(b: &[u8], p: usize) -> Option<(u64, usize)> {
    let first = *b.get(p)?;
    let n = 1usize << (first >> 6);
    let bytes = b.get(p..p + n)?;
    let v = bytes[1..]
        .iter()
        .fold(u64::from(first & 63), |v, x| v << 8 | u64::from(*x));
    Some((v, n))
}

pub fn quic_initial(b: &[u8]) -> bool {
    quic_initial_header(b).is_some()
}

fn quic_initial_header(b: &[u8]) -> Option<()> {
    if b.len() < 7 || b[0] & 0xc0 != 0xc0 {
        return None;
    }
    let version = u32::from_be_bytes([b[1], b[2], b[3], b[4]]);
    let typ = (b[0] >> 4) & 3;
    if !((version == 1 || version == 0xff00_001d) && typ == 0 || version == 0x6b33_43cf && typ == 1)
    {
        return None;
    }
    let mut p = 5;
    let n = usize::from(b[p]);
    p += 1;
    if n == 0 || n > 20 || p + n >= b.len() {
        return None;
    }
    p += n;
    let n = usize::from(b[p]);
    p += 1;
    if n > 20 || p + n >= b.len() {
        return None;
    }
    p += n;
    let (token, k) = varint(b, p)?;
    p += k;
    if token > (b.len() - p) as u64 {
        return None;
    }
    p += token as usize;
    let (length, k) = varint(b, p)?;
    p += k;
    (length <= (b.len() - p) as u64 && length >= 20).then_some(())
}

pub fn udp_payload_type(b: &[u8]) -> &'static str {
    if quic_initial(b) {
        return "quic_initial";
    }
    if b.len() >= 20
        && b[0] & 0xc0 == 0
        && b[4..8] == [0x21, 0x12, 0xa4, 0x42]
        && usize::from(u16::from_be_bytes([b[2], b[3]])) + 20 == b.len()
    {
        return "stun";
    }
    if b.len() == 74 && b[..4] == [0, 1, 0, 70] {
        return "discord_ip_discovery";
    }
    "unknown"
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

pub fn resolve_blob(real: &[u8], name: &str) -> Result<Vec<u8>, String> {
    if name == "udp_opaque" {
        let mut data = vec![0u8; 24];
        getrandom::getrandom(&mut data).map_err(|e| e.to_string())?;
        return Ok(data);
    }
    if name == "reasm_data" && !super::flight::initial_tls_record(real) {
        return Ok(real.to_vec());
    }
    if name == "zero4" {
        return Ok(vec![0; 4]);
    }
    if let Some(h) = name.strip_prefix("hex:") {
        return hex::decode(h).map_err(|e| e.to_string());
    }
    if let Some(b) = name.strip_prefix("base64:") {
        return super::options::b64(b).map_err(|e| e.to_string());
    }
    if let Some(data) = embedded(name) {
        return Ok(data.to_vec());
    }
    if matches!(
        name,
        "quic_initial" | "quic_initial_v2" | "fake_default_tls" | "reasm_data" | "0x00000000"
    ) {
        return Err(format!(
            "desync: blob {name} is not supported by this build"
        ));
    }
    Err(format!(
        "desync: unknown blob {}",
        super::options::go_quote(name)
    ))
}

pub fn repeat_pattern(pattern: &[u8], length: usize) -> Vec<u8> {
    if pattern.is_empty() {
        return vec![0; length];
    }
    pattern.iter().copied().cycle().take(length).collect()
}

pub fn stage_pattern(real: &[u8], name: &str) -> Result<Vec<u8>, String> {
    if name.is_empty() {
        return Ok(vec![0]);
    }
    resolve_blob(real, name)
}

pub fn pad_stun(b: &[u8], stage: &Stage) -> Result<Vec<u8>, String> {
    if udp_payload_type(b) != "stun" || !b.len().is_multiple_of(4) {
        return Ok(b.to_vec());
    }
    let mtype = u16::from_be_bytes([b[0], b[1]]);
    if mtype & 0x3eef != 1 || mtype & 0x0110 == 0x0010 {
        return Ok(b.to_vec());
    }
    let mut fingerprint = b.len();
    let mut p = 20;
    while p < b.len() {
        if b.len() - p < 4 {
            return Ok(b.to_vec());
        }
        let kind = u16::from_be_bytes([b[p], b[p + 1]]);
        let size = usize::from(u16::from_be_bytes([b[p + 2], b[p + 3]]));
        let end = p + 4 + ((size + 3) & !3);
        if end > b.len() {
            return Ok(b.to_vec());
        }
        match kind {
            0x0008 | 0x001c | 0x0027 => return Ok(b.to_vec()),
            0x8028 => {
                if size != 4
                    || end != b.len()
                    || u32::from_be_bytes([b[p + 4], b[p + 5], b[p + 6], b[p + 7]])
                        != crate::wire::crc32_ieee(&b[..p]) ^ 0x5354_554e
                {
                    return Ok(b.to_vec());
                }
                fingerprint = p;
            }
            _ => {}
        }
        p = end;
    }
    if !(1..=64000).contains(&stage.increment) {
        return Err("desync: invalid STUN padding size".into());
    }
    let inc = stage.increment as usize;
    let extra = 4 + ((inc + 3) & !3);
    if b.len() + extra > MAX_UDP {
        return Err("desync: STUN padding exceeds UDP payload size".into());
    }
    let pattern = stage_pattern(b, &stage.pattern)?;
    let mut out = vec![0u8; b.len() + extra];
    out[..fingerprint].copy_from_slice(&b[..fingerprint]);
    out[fingerprint..fingerprint + 2].copy_from_slice(&0x0026u16.to_be_bytes());
    out[fingerprint + 2..fingerprint + 4].copy_from_slice(&(inc as u16).to_be_bytes());
    out[fingerprint + 4..fingerprint + 4 + inc].copy_from_slice(&repeat_pattern(&pattern, inc));
    out[fingerprint + extra..].copy_from_slice(&b[fingerprint..]);
    let body = (out.len() - 20) as u16;
    out[2..4].copy_from_slice(&body.to_be_bytes());
    if fingerprint < b.len() {
        let at = fingerprint + extra;
        let crc = crate::wire::crc32_ieee(&out[..at]) ^ 0x5354_554e;
        out[at + 4..at + 8].copy_from_slice(&crc.to_be_bytes());
    }
    Ok(out)
}

pub fn plan(b: &[u8], stages: &[&Stage]) -> Result<(Vec<Fake>, Vec<u8>), String> {
    let mut fakes = Vec::new();
    let mut wire = b.to_vec();
    for stage in stages {
        let inside =
            |len: usize| (len as i64) >= stage.min && (stage.max <= 0 || (len as i64) <= stage.max);
        match stage.kind.as_str() {
            "fake" => {
                let data = if stage.blob == "reasm_data" {
                    wire.clone()
                } else {
                    resolve_blob(&wire, &stage.blob)?
                };
                if data.len() > MAX_UDP {
                    return Err("desync: fake exceeds UDP payload size".into());
                }
                fakes.push(Fake {
                    data,
                    ttl: stage.ip_ttl as u8,
                    ipv6_ext: stage.ipv6_ext.clone(),
                    repeats: stage.repeats.max(1) as usize,
                });
            }
            "udplen" if inside(wire.len()) => {
                let size = wire.len() as i64 + stage.increment;
                if size < 1 {
                    continue;
                }
                if size > MAX_UDP as i64 {
                    return Err("desync: udplen exceeds UDP payload size".into());
                }
                if stage.increment < 0 {
                    wire.truncate(size as usize);
                    continue;
                }
                let pattern = stage_pattern(&wire, &stage.pattern)?;
                wire.extend(repeat_pattern(&pattern, stage.increment as usize));
            }
            "stunpad" if inside(wire.len()) => wire = pad_stun(&wire, stage)?,
            _ => {}
        }
    }
    Ok((fakes, wire))
}
