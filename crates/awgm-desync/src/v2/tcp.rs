use std::time::Duration;

use super::fake::{Rng, os_rng, repeat_pattern, resolve_stage_blob, stage_pattern};
use super::flight::{
    HelloView, HostPositions, client_hello, cuts, flight_hostname, initial_tls_record,
    matching_stages, payload_type, position, raw_stage, record_split, select_profile,
    tls_positions,
};
use super::frame::RawPacket;
use super::options::{Options, Profile, Stage, validate_chain};

#[derive(Debug, Clone, PartialEq)]
pub enum Step {
    Write(Vec<u8>),
    Urgent,
    Pause(Duration),
    Prepare(bool),
    Queue(Vec<u8>, Option<usize>),
    Raw(RawPacket),
    Covered(Vec<u8>),
    Rest(Vec<u8>),
}

pub fn plan(
    profiles: &[Profile],
    port: u16,
    ipv6: bool,
    incoming_ttl: i32,
    b: Vec<u8>,
    transform: bool,
) -> Result<Vec<Step>, String> {
    if b.is_empty() {
        return Ok(Vec::new());
    }
    if !transform {
        return Ok(vec![Step::Write(b)]);
    }
    let kind = payload_type(&b);
    let Some(profile) = select_profile(profiles, "tcp", port, kind) else {
        return Ok(vec![Step::Write(b)]);
    };
    let mut stages = matching_stages(profile.stages.as_deref().unwrap_or(&[]), kind);
    let mut b = b;
    if stages.first().is_some_and(|s| s.kind == "tlsrec") {
        let at = cuts(&b, &stages[0].pos);
        if initial_tls_record(&b) && !at.is_empty() {
            b = record_split(&b, &at)?;
        }
        stages.remove(0);
    }
    let [stage] = stages[..] else {
        if stages.is_empty() {
            return Ok(vec![Step::Write(b)]);
        }
        return flush_stages(b, &stages, ipv6, incoming_ttl);
    };
    let delay = Duration::from_nanos(stage.delay.max(0) as u64);
    match stage.kind.as_str() {
        "oob" => {
            let Some(&cut) = cuts(&b, &stage.pos).first() else {
                return Ok(vec![Step::Write(b)]);
            };
            let tail = b.split_off(cut);
            Ok(vec![
                Step::Write(b),
                Step::Urgent,
                Step::Pause(delay),
                Step::Write(tail),
            ])
        }
        "split" => {
            let mut steps = Vec::new();
            let mut start = 0;
            for end in cuts(&b, &stage.pos).into_iter().chain([b.len()]) {
                steps.push(Step::Write(b[start..end].to_vec()));
                start = end;
                if end < b.len() {
                    steps.push(Step::Pause(delay));
                }
            }
            Ok(steps)
        }
        "disoob" => {
            let Some(&cut) = cuts(&b, &stage.pos).first() else {
                return Ok(vec![Step::Write(b)]);
            };
            if cut > 65534 {
                return Err(
                    "desync: urgent disorder position exceeds the TCP urgent pointer".into(),
                );
            }
            let mut wire = b[..cut].to_vec();
            wire.push(0);
            wire.extend_from_slice(&b[cut..]);
            let tail = RawPacket {
                payload: wire[cut + 1..].to_vec(),
                offset: cut as i64 + 1,
                application: true,
                ..RawPacket::default()
            };
            let head = RawPacket {
                payload: wire[..=cut].to_vec(),
                urgent: true,
                application: true,
                ..RawPacket::default()
            };
            let mut steps = vec![Step::Prepare(false), Step::Queue(wire, Some(cut))];
            for p in [tail, head] {
                if !p.payload.is_empty() {
                    steps.push(Step::Raw(p));
                }
                steps.push(Step::Pause(delay));
            }
            Ok(steps)
        }
        _ => flush_stages(b, &stages, ipv6, incoming_ttl),
    }
}

fn flush_stages(
    b: Vec<u8>,
    stages: &[&Stage],
    ipv6: bool,
    incoming_ttl: i32,
) -> Result<Vec<Step>, String> {
    let (packets, consumed) = chain_plan(&b, stages, incoming_ttl, &mut os_rng)?;
    if !ipv6 && packets.iter().any(|p| !p.ipv6_ext.is_empty()) {
        return Err("desync: IPv6 extensions require an IPv6 destination".into());
    }
    let mut steps = Vec::new();
    if !packets.is_empty() {
        steps.push(Step::Prepare(packets.iter().any(|p| p.mods.ts != 0)));
    }
    if consumed > 0 {
        steps.push(Step::Queue(b[..consumed].to_vec(), None));
    }
    for p in packets {
        let delay = p.delay;
        steps.push(Step::Raw(RawPacket {
            payload: p.payload,
            offset: p.offset,
            ttl: p.ttl,
            mods: Some(p.mods),
            fragment: p.fragment,
            ipv6_ext: p.ipv6_ext,
            application: !p.fake,
            ..RawPacket::default()
        }));
        if !delay.is_zero() {
            steps.push(Step::Pause(delay));
        }
    }
    if consumed < b.len() {
        steps.push(Step::Write(b[consumed..].to_vec()));
    }
    Ok(steps)
}

pub fn needs_raw(o: &Options) -> bool {
    o.profiles
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .any(|p| p.network == "tcp" && p.stages.as_deref().unwrap_or(&[]).iter().any(raw_stage))
}

pub fn unsupported(o: &Options) -> Option<String> {
    let profiles = o.profiles.as_deref().unwrap_or(&[]);
    for p in profiles {
        for s in p.stages.as_deref().unwrap_or(&[]) {
            if p.network == "udp" && !s.ipv6_ext.is_empty() {
                return Some("UDP ipv6_ext".into());
            }
        }
    }
    None
}

pub fn needs_ttl(o: &Options) -> bool {
    o.socket.as_ref().is_some_and(|s| s.observe_ttl)
        || o.profiles.as_deref().unwrap_or(&[]).iter().any(|p| {
            p.stages
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .any(|s| !s.ip_autottl.is_empty())
        })
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Mods {
    pub seq: i64,
    pub ack: i64,
    pub ts: i64,
    pub ts_first: bool,
    pub md5: bool,
    pub badsum: bool,
    pub random_ipid: bool,
    pub zero_ipid: bool,
    pub flags_set: u8,
    pub flags_unset: u8,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Packet {
    pub payload: Vec<u8>,
    pub offset: i64,
    pub ttl: u8,
    pub mods: Mods,
    pub fragment: usize,
    pub ipv6_ext: String,
    pub delay: Duration,
    pub fake: bool,
}

pub fn chain_ttl(stage: &Stage, incoming: i32) -> i64 {
    if stage.ip_autottl.is_empty() || incoming == 0 {
        return stage.ip_ttl;
    }
    let initial = match incoming {
        224.. => 255,
        97..=128 => 128,
        33..=64 => 64,
        _ => return stage.ip_ttl,
    };
    let parsed = (|| {
        let (d, rest) = stage.ip_autottl.split_once(',')?;
        let (lo, hi) = rest.split_once('-')?;
        Some((
            d.parse::<i64>().ok()?,
            lo.parse::<i64>().ok()?,
            hi.parse::<i64>().ok()?,
        ))
    })();
    let Some((delta, low, high)) = parsed else {
        return stage.ip_ttl;
    };
    let hops = i64::from(initial - incoming);
    let ttl = low.max(high.min(hops + delta));
    if (delta < 0 && ttl >= hops) || (delta >= 0 && ttl < hops) {
        return stage.ip_ttl;
    }
    ttl
}

fn chain_host(n: usize, template: &str, rng: Rng) -> Vec<u8> {
    if !template.is_empty() && n <= template.len() {
        return template.as_bytes()[template.len() - n..].to_vec();
    }
    if !template.is_empty() && n == template.len() + 1 {
        return format!(".{template}").into_bytes();
    }
    let mut template = template.to_string();
    if template.is_empty() && n >= 7 {
        let mut c = [0u8];
        rng(&mut c);
        template = ["com", "org", "net", "edu", "gov", "biz"][usize::from(c[0]) % 6].into();
    }
    let prefix = if template.is_empty() {
        n
    } else {
        n.saturating_sub(template.len() + 1)
    };
    let mut value = vec![0u8; prefix];
    rng(&mut value);
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    for (i, v) in value.iter_mut().enumerate() {
        let alphabet = if i == 0 { &ALPHABET[..26] } else { ALPHABET };
        *v = alphabet[usize::from(*v) % alphabet.len()];
    }
    if !template.is_empty() {
        value.push(b'.');
        value.extend_from_slice(template.as_bytes());
    }
    value
}

pub(crate) fn chain_host_part(
    data: &[u8],
    hp: HostPositions,
    template: &str,
    rng: Rng,
) -> Result<Vec<u8>, String> {
    if !initial_tls_record(data) {
        return Ok(chain_host(hp.end - hp.start, template, rng));
    }
    let v = client_hello(data)
        .ok()
        .flatten()
        .ok_or("desync: incomplete host fake ClientHello")?;
    let logical = tls_positions(&HelloView {
        wire: (0..v.handshake.len()).collect(),
        handshake: v.handshake.clone(),
        end: 0,
    })
    .ok_or("desync: malformed ClientHello or missing SNI")?;
    let host = chain_host(logical.end - logical.start, template, rng);
    let mut part = data[hp.start..hp.end].to_vec();
    for (i, c) in host.iter().enumerate() {
        if let Some(slot) = v
            .wire
            .get(logical.start + i)
            .and_then(|w| part.get_mut(w - hp.start))
        {
            *slot = *c;
        }
    }
    Ok(part)
}

pub(crate) fn chain_flags(spec: &str) -> u8 {
    spec.split(',').fold(0, |f, x| {
        f | match x {
            "FIN" => 1,
            "SYN" => 2,
            "RST" => 4,
            "PSH" => 8,
            "ACK" => 16,
            "URG" => 32,
            "ECE" => 64,
            "CWR" => 128,
            _ => 0,
        }
    })
}

fn overlap_part(
    b: &[u8],
    stage: &Stage,
    part: &[u8],
    offset: usize,
    len: i64,
) -> Result<(Vec<u8>, i64), String> {
    if len <= 0 {
        return Ok((part.to_vec(), offset as i64));
    }
    let pattern = stage_pattern(b, &stage.seqovl_pattern)?;
    let mut out = repeat_pattern(&pattern, len as usize);
    out.extend_from_slice(part);
    Ok((out, offset as i64 - len))
}

pub fn chain_plan(
    full: &[u8],
    stages: &[&Stage],
    incoming_ttl: i32,
    rng: Rng,
) -> Result<(Vec<Packet>, usize), String> {
    let owned: Vec<Stage> = stages.iter().map(|s| (*s).clone()).collect();
    validate_chain(&owned).map_err(|e| e.to_string())?;
    let mut end = full.len();
    if initial_tls_record(full) {
        match client_hello(full)? {
            Some(v) => end = v.end,
            None => return Ok((Vec::new(), 0)),
        }
    } else if let Some(at) = full.windows(4).position(|w| w == b"\r\n\r\n") {
        end = at + 4;
    }
    let b = &full[..end];
    let mut packets = Vec::new();
    let mut consumed = 0;
    for stage in stages {
        let blob;
        let data: &[u8] = if stage.blob.is_empty() {
            b
        } else {
            blob = resolve_stage_blob(b, stage, rng)?;
            &blob
        };
        let mods = Mods {
            seq: stage.tcp_seq,
            ack: stage.tcp_ack,
            ts: stage.tcp_ts,
            ts_first: stage.tcp_ts_up,
            md5: stage.tcp_md5,
            badsum: stage.badsum,
            random_ipid: stage.ip_id == "rnd",
            zero_ipid: stage.ip_id == "zero",
            flags_set: chain_flags(&stage.tcp_flags_set),
            flags_unset: chain_flags(&stage.tcp_flags_unset),
        };
        let real_mods = Mods {
            ts_first: stage.tcp_ts_up,
            random_ipid: stage.ip_id == "rnd",
            zero_ipid: stage.ip_id == "zero",
            ..Mods::default()
        };
        let ttl = chain_ttl(stage, incoming_ttl);
        let delay = Duration::from_nanos(stage.delay.max(0) as u64);
        let mut add = |payload: &[u8], offset: i64, fake: bool| {
            if payload.is_empty() {
                return;
            }
            let (m, hop, repeats) = if !fake
                && matches!(
                    stage.kind.as_str(),
                    "hostfakesplit" | "fakedsplit" | "fakeddisorder"
                ) {
                (real_mods, 0, 1)
            } else {
                (mods, ttl, stage.repeats.max(1))
            };
            for (i, part) in payload.chunks(60000).enumerate() {
                for _ in 0..repeats {
                    packets.push(Packet {
                        payload: part.to_vec(),
                        offset: offset + (i * 60000) as i64,
                        ttl: hop as u8,
                        mods: m,
                        fragment: stage.ip_fragment as usize,
                        ipv6_ext: stage.ipv6_ext.clone(),
                        delay,
                        fake,
                    });
                }
            }
        };
        let mut handled = false;
        match stage.kind.as_str() {
            "fake" => add(data, 0, true),
            "split" | "multisplit" | "multidisorder" => {
                let at = cuts(data, &stage.pos);
                if at.is_empty() {
                    continue;
                }
                let mut bounds = vec![0];
                bounds.extend_from_slice(&at);
                bounds.push(data.len());
                for step in 0..bounds.len() - 1 {
                    let idx = if stage.kind == "multidisorder" {
                        bounds.len() - 2 - step
                    } else {
                        step
                    };
                    let (start, stop) = (bounds[idx], bounds[idx + 1]);
                    let splits = stage.kind == "multisplit" || stage.kind == "split";
                    let overlaps = (splits && idx == 0)
                        || (stage.kind == "multidisorder"
                            && idx == 1
                            && stage.seqovl < at[0] as i64);
                    let overlap = if overlaps { stage.seqovl } else { 0 };
                    let (part, offset) =
                        overlap_part(b, stage, &data[start..stop], start, overlap)?;
                    add(&part, offset, !stage.blob.is_empty());
                }
                handled = true;
            }
            "fakedsplit" | "fakeddisorder" => {
                let first = stage.pos.split(',').next().unwrap_or_default();
                let Some(pos) = position(data, first).filter(|p| *p != 0) else {
                    continue;
                };
                let bounds = [0, pos, data.len()];
                let order: &[usize] = if stage.kind == "fakeddisorder" {
                    &[1, 0]
                } else {
                    &[0, 1]
                };
                for (step, &idx) in order.iter().enumerate() {
                    let (start, stop) = (bounds[idx], bounds[idx + 1]);
                    let zero = vec![0u8; stop - start];
                    add(&zero, start as i64, true);
                    let ovl = stage.seqovl > 0
                        && ((stage.kind == "fakedsplit" && idx == 0)
                            || (stage.kind == "fakeddisorder"
                                && idx == 1
                                && stage.seqovl < pos as i64));
                    let (part, offset) = overlap_part(
                        b,
                        stage,
                        &data[start..stop],
                        start,
                        if ovl { stage.seqovl } else { 0 },
                    )?;
                    add(&part, offset, false);
                    if step != 0 || !stage.nofake2 {
                        add(&zero, start as i64, true);
                    }
                }
                handled = true;
            }
            "hostfakesplit" => {
                let Some(hp) = flight_hostname(data) else {
                    continue;
                };
                let host = chain_host_part(data, hp, &stage.host, rng)?;
                add(&data[..hp.start], 0, false);
                add(&host, hp.start as i64, true);
                match position(data, &stage.midhost) {
                    Some(mid) if !stage.midhost.is_empty() && mid > hp.start && mid < hp.end => {
                        add(&data[hp.start..mid], hp.start as i64, false);
                        add(&data[mid..hp.end], mid as i64, false);
                    }
                    _ => add(&data[hp.start..hp.end], hp.start as i64, false),
                }
                if !stage.nofake2 {
                    add(&host, hp.start as i64, true);
                }
                if stage.disorder_after && data.len() - 1 > hp.end {
                    add(&data[data.len() - 1..], data.len() as i64 - 1, false);
                    add(&data[hp.end..data.len() - 1], hp.end as i64, false);
                } else {
                    add(&data[hp.end..], hp.end as i64, false);
                }
                handled = true;
            }
            "tcpseg" => {
                let mut parts = stage.pos.split(',');
                let a = position(data, parts.next().unwrap_or_default());
                let z = position(data, parts.next().unwrap_or_default());
                if a.is_none() && z.is_none() {
                    continue;
                }
                let start = a.unwrap_or(0);
                let stop = z.unwrap_or(data.len().saturating_sub(1));
                if start <= stop {
                    let (part, offset) =
                        overlap_part(b, stage, &data[start..=stop], start, stage.seqovl)?;
                    add(&part, offset, !stage.blob.is_empty());
                }
            }
            _ => {}
        }
        if handled && !stage.nodrop {
            consumed = b.len();
            break;
        }
    }
    Ok((packets, consumed))
}
