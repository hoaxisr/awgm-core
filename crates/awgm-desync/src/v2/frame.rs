use std::net::{IpAddr, SocketAddr};

use super::fake::Rng;
use super::tcp::Mods;
use crate::wire::inet_checksum;

#[derive(Debug, Clone, Copy, Default)]
pub struct Seq {
    pub send_next: u32,
    pub receive_next: u32,
    pub timestamp: u32,
    pub timestamps: bool,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct RawPacket {
    pub payload: Vec<u8>,
    pub offset: i64,
    pub ttl: u8,
    pub mods: Option<Mods>,
    pub fragment: usize,
    pub ipv6_ext: String,
    pub urgent: bool,
    pub urgent_pointer: usize,
    pub application: bool,
    pub fake: bool,
    pub fake_length: usize,
    pub decoy: bool,
    pub fooling: String,
    pub window: u16,
}

struct Info {
    seq: u32,
    ack: u32,
    corrupt: bool,
    options: Vec<u8>,
}

fn option_at(options: &[u8], kind: u8) -> Option<usize> {
    let mut i = 0;
    while i < options.len() {
        match options[i] {
            0 => return None,
            1 => {
                i += 1;
                continue;
            }
            _ => {}
        }
        let n = usize::from(*options.get(i + 1)?);
        if n < 2 || i + n > options.len() {
            return None;
        }
        if options[i] == kind {
            return Some(i);
        }
        i += n;
    }
    None
}

fn md5_option() -> [u8; 20] {
    let mut o = [0u8; 20];
    o[0] = 19;
    o[1] = 18;
    o
}

fn packet_info(p: &RawPacket, s: &Seq, rng: Rng) -> Result<Info, String> {
    let mut info = Info {
        seq: s.send_next.wrapping_add(p.offset as u32),
        ack: s.receive_next,
        corrupt: false,
        options: Vec::new(),
    };
    if s.timestamps {
        info.options = vec![1, 1, 8, 10];
        info.options.extend_from_slice(&s.timestamp.to_be_bytes());
        info.options.extend_from_slice(&[0; 4]);
    }
    if p.decoy {
        if p.fake || p.offset < 0 {
            return Err("desync: invalid host decoy sequence range".into());
        }
        info.corrupt = true;
    }
    if p.fake {
        let len = if p.fake_length == 0 {
            p.payload.len()
        } else {
            p.fake_length
        };
        let n = p.payload.len();
        if len > 60000 || p.offset < 0 || len < n || p.offset as usize > len - n {
            return Err("desync: fake sequence range would overlap server stream".into());
        }
        if p.mods.is_some_and(|m| m.seq != 0) {
            return Err("desync: exact sequence modifiers require Fake=false".into());
        }
        info.seq = s
            .send_next
            .wrapping_sub(len as u32)
            .wrapping_add(p.offset as u32);
    }
    for f in p.fooling.split(['_', ',', '+']).filter(|f| !f.is_empty()) {
        match f {
            "none" | "badseq" | "datanoack" | "hopbyhop" | "destopt" | "ipfrag" => {}
            "badsum" => info.corrupt = true,
            "badack" => info.ack = info.ack.wrapping_sub(0x7fffffff),
            "md5" => info.options.extend_from_slice(&md5_option()),
            "ts" | "badtimestamp" => {
                if !s.timestamps {
                    return Err(
                        "desync: timestamp fooling requires negotiated TCP timestamps".into(),
                    );
                }
                if let Some(i) = option_at(&info.options, 8) {
                    info.options[i + 2..i + 6].fill(0);
                }
            }
            other => {
                return Err(format!(
                    "desync: unknown fooling {}",
                    super::options::go_quote(other)
                ));
            }
        }
    }
    if let Some(m) = p.mods {
        info.seq = info.seq.wrapping_add(m.seq as i32 as u32);
        info.ack = info.ack.wrapping_add(m.ack as i32 as u32);
        info.corrupt |= m.badsum;
        if let Some(i) = option_at(&info.options, 8)
            && info.options[i + 1] == 10
        {
            let ts = u32::from_be_bytes(info.options[i + 2..i + 6].try_into().unwrap_or_default());
            let ts = ts.wrapping_add(m.ts as i32 as u32);
            info.options[i + 2..i + 6].copy_from_slice(&ts.to_be_bytes());
            if m.ts_first && i > 0 {
                let ts_opt: [u8; 10] = info.options[i..i + 10].try_into().unwrap_or_default();
                info.options.copy_within(0..i, 10);
                info.options[..10].copy_from_slice(&ts_opt);
            }
        }
        if m.md5 {
            if option_at(&info.options, 19).is_none() {
                info.options.extend_from_slice(&md5_option());
            }
            if let Some(i) = option_at(&info.options, 19) {
                rng(&mut info.options[i + 2..i + 18]);
            }
        }
    }
    if info.options.len() > 40 {
        return Err("desync: combined TCP options exceed 40 bytes".into());
    }
    Ok(info)
}

fn tcp_checksum(src: IpAddr, dst: IpAddr, tcp: &[u8], corrupt: bool) -> u16 {
    let mut pseudo = Vec::with_capacity(40);
    match (src, dst) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            pseudo.extend_from_slice(&a.octets());
            pseudo.extend_from_slice(&b.octets());
        }
        (a, b) => {
            pseudo.extend_from_slice(&canonical16(a));
            pseudo.extend_from_slice(&canonical16(b));
        }
    }
    pseudo.extend_from_slice(&[0, 6]);
    pseudo.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
    let pseudo_sum: u32 = pseudo
        .chunks(2)
        .map(|c| u32::from(u16::from_be_bytes([c[0], c[1]])))
        .sum();
    let mut sum = inet_checksum(tcp, pseudo_sum);
    if corrupt {
        sum = if sum == 0 || sum == 0xffff {
            sum ^ 1
        } else {
            sum ^ 0xffff
        };
    }
    sum
}

fn canonical16(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v) => v.to_ipv6_mapped().octets(),
        IpAddr::V6(v) => v.octets(),
    }
}

fn ipv4_checksum(frame: &mut [u8]) {
    frame[10] = 0;
    frame[11] = 0;
    let c = inet_checksum(&frame[..20], 0);
    frame[10..12].copy_from_slice(&c.to_be_bytes());
}

fn build(src: SocketAddr, dst: SocketAddr, info: &Info, p: &RawPacket, rng: Rng) -> Vec<u8> {
    let v4 = src.is_ipv4();
    let iplen = if v4 { 20 } else { 40 };
    let tcp_len = 20 + info.options.len() + p.payload.len();
    let mut f = vec![0u8; iplen + tcp_len];
    match (src.ip(), dst.ip()) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            f[0] = 0x45;
            let total = f.len() as u16;
            f[2..4].copy_from_slice(&total.to_be_bytes());
            f[8] = 64;
            f[9] = 6;
            f[12..16].copy_from_slice(&s.octets());
            f[16..20].copy_from_slice(&d.octets());
        }
        (s, d) => {
            f[0] = 0x60;
            f[4..6].copy_from_slice(&(tcp_len as u16).to_be_bytes());
            f[6] = 6;
            f[7] = 64;
            f[8..24].copy_from_slice(&canonical16(s));
            f[24..40].copy_from_slice(&canonical16(d));
        }
    }
    let t = iplen;
    f[t..t + 2].copy_from_slice(&src.port().to_be_bytes());
    f[t + 2..t + 4].copy_from_slice(&dst.port().to_be_bytes());
    f[t + 4..t + 8].copy_from_slice(&info.seq.to_be_bytes());
    f[t + 8..t + 12].copy_from_slice(&info.ack.to_be_bytes());
    f[t + 12] = (((20 + info.options.len()) / 4) as u8) << 4;
    f[t + 13] = 0x18;
    f[t + 14..t + 16].copy_from_slice(&0xffffu16.to_be_bytes());
    f[t + 20..t + 20 + info.options.len()].copy_from_slice(&info.options);
    f[t + 20 + info.options.len()..].copy_from_slice(&p.payload);
    if p.ttl > 0 {
        f[if v4 { 8 } else { 7 }] = p.ttl;
    }
    if p.window > 0 {
        f[t + 14..t + 16].copy_from_slice(&p.window.to_be_bytes());
    }
    if p.fooling.contains("datanoack") {
        f[t + 13] &= !0x10;
    }
    if p.urgent {
        f[t + 13] |= 0x20;
        let pointer = if p.urgent_pointer == 0 {
            p.payload.len()
        } else {
            p.urgent_pointer
        };
        f[t + 18..t + 20].copy_from_slice(&(pointer as u16).to_be_bytes());
    }
    if let Some(m) = p.mods {
        f[t + 13] &= !m.flags_unset;
        f[t + 13] |= m.flags_set;
        if m.zero_ipid && v4 {
            f[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        }
        if m.random_ipid && v4 {
            let mut id = [0u8; 2];
            while id == [0, 0] {
                rng(&mut id);
            }
            f[4..6].copy_from_slice(&id);
        }
    }
    f[t + 16] = 0;
    f[t + 17] = 0;
    let c = tcp_checksum(src.ip(), dst.ip(), &f[t..], info.corrupt);
    f[t + 16..t + 18].copy_from_slice(&c.to_be_bytes());
    if v4 {
        ipv4_checksum(&mut f);
    }
    f
}

pub fn add_ipv6_ext(frame: &[u8], kind: &str) -> Result<Vec<u8>, String> {
    if frame.len() < 40 || frame[0] >> 4 != 6 {
        return Err("desync: IPv6 extensions require an IPv6 destination".into());
    }
    let (proto, count) = match kind {
        "hopbyhop" => (0u8, 1),
        "hopbyhop2" => (0, 2),
        "destopt" => (60, 1),
        "destopt2" => (60, 2),
        "ah" => (51, 1),
        _ => {
            return Err(format!(
                "desync: unknown IPv6 extension {}",
                super::options::go_quote(kind)
            ));
        }
    };
    let next = frame[6];
    let mut ext = vec![next, 0, 1, 4, 0, 0, 0, 0];
    if proto == 51 {
        ext = vec![0; 24];
        ext[0] = next;
        ext[1] = 4;
    } else if count == 2 {
        let mut two = vec![proto, 0, 1, 4, 0, 0, 0, 0];
        two.extend_from_slice(&ext);
        ext = two;
    }
    if frame.len() - 40 + ext.len() > 65535 {
        return Err("desync: IPv6 extensions exceed payload length limit".into());
    }
    let mut out = frame[..40].to_vec();
    out.extend_from_slice(&ext);
    out.extend_from_slice(&frame[40..]);
    out[6] = proto;
    let len = (out.len() - 40) as u16;
    out[4..6].copy_from_slice(&len.to_be_bytes());
    Ok(out)
}

pub fn fragment(
    frame: &[u8],
    size: usize,
    next_id: &mut dyn FnMut() -> u32,
) -> Result<Vec<Vec<u8>>, String> {
    if size == 0 {
        return Ok(vec![frame.to_vec()]);
    }
    let size = size & !7;
    if size < 8 {
        return Err("desync: ipfrag must be at least 8 bytes".into());
    }
    let v6 = frame[0] >> 4 == 6;
    let (mut iplen, mut next_at) = if v6 { (40, 6) } else { (20, 9) };
    if v6 && frame[6] == 0 {
        if frame.len() < 48 {
            return Err("desync: truncated Hop-by-Hop header".into());
        }
        iplen = 40 + 8 * (usize::from(frame[41]) + 1);
        if iplen > frame.len() {
            return Err("desync: truncated Hop-by-Hop header".into());
        }
        next_at = 40;
    }
    let data = &frame[iplen..];
    if data.len() <= size {
        return Ok(vec![frame.to_vec()]);
    }
    let mut first = size;
    if v6 {
        let mut transport = 0;
        let mut proto = frame[next_at];
        while proto == 60 && transport + 8 <= data.len() {
            let next = data[transport];
            transport += 8 * (usize::from(data[transport + 1]) + 1);
            proto = next;
        }
        if proto == 6 && transport + 20 <= data.len() {
            let header_end = transport + usize::from(data[transport + 12] >> 4) * 4;
            first = first.max((header_end + 7) & !7);
        }
        if first >= data.len() {
            return Ok(vec![frame.to_vec()]);
        }
    }
    let mut id = next_id();
    if !v6 && frame[4..6] != [0, 0] {
        id = u32::from(u16::from_be_bytes([frame[4], frame[5]]));
    }
    let mut out = Vec::new();
    let mut off = 0;
    while off < data.len() {
        let chunk = if off == 0 { first } else { size };
        let n = chunk.min(data.len() - off);
        let more = off + n < data.len();
        let mut h = frame[..iplen].to_vec();
        if !v6 {
            h[2..4].copy_from_slice(&((iplen + n) as u16).to_be_bytes());
            h[4..6].copy_from_slice(&(id as u16).to_be_bytes());
            let flags = (off / 8) as u16 | if more { 0x2000 } else { 0 };
            h[6..8].copy_from_slice(&flags.to_be_bytes());
            ipv4_checksum(&mut h);
        } else {
            let mut ext = [0u8; 8];
            ext[0] = h[next_at];
            let flags = off as u16 | u16::from(more);
            ext[2..4].copy_from_slice(&flags.to_be_bytes());
            ext[4..8].copy_from_slice(&id.to_be_bytes());
            h[next_at] = 44;
            let plen = (h.len() - 40 + 8 + n) as u16;
            h[4..6].copy_from_slice(&plen.to_be_bytes());
            h.extend_from_slice(&ext);
        }
        h.extend_from_slice(&data[off..off + n]);
        out.push(h);
        off += n;
    }
    Ok(out)
}

pub struct Path {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub mtu: usize,
    pub hop_limit: u8,
}

pub fn frames(
    p: &RawPacket,
    path: &Path,
    seq: &Seq,
    rng: Rng,
    next_id: &mut dyn FnMut() -> u32,
) -> Result<Vec<Vec<u8>>, String> {
    if p.payload.is_empty() {
        return Err("desync: empty raw payload".into());
    }
    let ip_size = if path.src.is_ipv4() { 20 } else { 40 };
    let ext_fooling = p.fooling.contains("hopbyhop") || p.fooling.contains("destopt");
    let mut max_payload: i64 = 1120;
    if path.mtu > 0 {
        let ext = if !p.ipv6_ext.is_empty() {
            24
        } else if ext_fooling && ip_size == 40 {
            8
        } else {
            0
        };
        max_payload = max_payload.min(path.mtu as i64 - ip_size - 60 - ext);
    }
    if max_payload < 1 {
        return Err("desync: route MTU too small for TCP".into());
    }
    let max_payload = max_payload as usize;
    if p.fake && p.fake_length == 0 {
        let mut p = p.clone();
        p.fake_length = p.payload.len();
        return frames(&p, path, seq, rng, next_id);
    }
    if p.fragment == 0 && !p.fooling.contains("ipfrag") && p.payload.len() > max_payload {
        let urgent = if p.urgent && p.urgent_pointer == 0 {
            p.payload.len()
        } else {
            p.urgent_pointer
        };
        let mut out = Vec::new();
        for off in (0..p.payload.len()).step_by(max_payload) {
            let part = RawPacket {
                payload: p.payload[off..(off + max_payload).min(p.payload.len())].to_vec(),
                offset: p.offset + off as i64,
                urgent: urgent > off,
                urgent_pointer: urgent.saturating_sub(off),
                ..p.clone()
            };
            out.extend(frames(&part, path, seq, rng, next_id)?);
        }
        return Ok(out);
    }
    if p.payload.len() > 60000 {
        return Err("desync: raw payload exceeds 60000 bytes".into());
    }
    let info = packet_info(p, seq, rng)?;
    let mut p = p.clone();
    if p.ttl == 0 && path.hop_limit > 0 {
        p.ttl = path.hop_limit;
    }
    let mut frame = build(path.src, path.dst, &info, &p, rng);
    if !p.ipv6_ext.is_empty() {
        frame = add_ipv6_ext(&frame, &p.ipv6_ext)?;
    }
    if ext_fooling {
        if ip_size != 40 {
            return Err("desync: IPv6 extension fooling needs IPv6 destination".into());
        }
        let kind = if p.fooling.contains("destopt") {
            "destopt"
        } else {
            "hopbyhop"
        };
        frame = add_ipv6_ext(&frame, kind)?;
    }
    let mut size = p.fragment;
    if size == 0 && p.fooling.contains("ipfrag") {
        size = 48;
    }
    if size > 0 && path.mtu > 0 {
        let mut overhead = ip_size as usize;
        if overhead == 40 {
            overhead += 8;
            if frame[6] == 0 {
                overhead += 8 * (usize::from(frame[41]) + 1);
            }
        }
        size = size.min(path.mtu.saturating_sub(overhead) & !7);
    }
    fragment(&frame, size, next_id)
}

pub fn syn_frame(src: SocketAddr, dst: SocketAddr, payload: &[u8], ttl: u8, seq: u32) -> Vec<u8> {
    let info = Info {
        seq,
        ack: 0,
        corrupt: true,
        options: Vec::new(),
    };
    let p = RawPacket {
        payload: payload.to_vec(),
        ttl: if ttl == 0 { 3 } else { ttl },
        ..RawPacket::default()
    };
    let mut f = build(src, dst, &info, &p, &mut |_| {});
    let t = if src.is_ipv4() { 20 } else { 40 };
    f[t + 13] = 0x02;
    f[t + 16] = 0;
    f[t + 17] = 0;
    let c = tcp_checksum(src.ip(), dst.ip(), &f[t..], true);
    f[t + 16..t + 18].copy_from_slice(&c.to_be_bytes());
    f
}
