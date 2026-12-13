use std::time::Duration;

use super::flight::{
    cuts, initial_tls_record, matching_stages, payload_type, raw_stage, record_split,
    select_profile,
};
use super::options::{Options, Profile};

#[derive(Debug, Clone, PartialEq)]
pub enum Step {
    Write(Vec<u8>),
    Urgent,
    Pause(Duration),
}

pub fn plan(
    profiles: &[Profile],
    port: u16,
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
        return Err("desync: raw TCP stages are not supported by this build".into());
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
        _ => Err("desync: raw TCP stages are not supported by this build".into()),
    }
}

pub fn unsupported(o: &Options) -> Option<String> {
    let profiles = o.profiles.as_deref().unwrap_or(&[]);
    for p in profiles {
        for s in p.stages.as_deref().unwrap_or(&[]) {
            if p.network == "tcp" && raw_stage(s) {
                return Some(format!("TCP stage {}", s.kind));
            }
            if !s.ip_autottl.is_empty() {
                return Some("ip_autottl".into());
            }
            if !s.ipv6_ext.is_empty() {
                return Some("ipv6_ext".into());
            }
            if matches!(s.blob.as_str(), "quic_initial" | "quic_initial_v2") {
                return Some(format!("blob {}", s.blob));
            }
            if s.sni_pool.as_ref().is_some_and(|p| !p.is_empty()) {
                return Some("sni_pool".into());
            }
        }
    }
    let s = o.socket.as_ref()?;
    if !s.syndata.is_empty() {
        return Some("socket syndata".into());
    }
    if s.observe_ttl {
        return Some("socket observe_ttl".into());
    }
    None
}
