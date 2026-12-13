use std::fmt;

use base64::Engine as _;

use super::godur;
use super::gojson::J;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Stage {
    pub kind: String,
    pub delay: i64,
    pub payload: Option<Vec<String>>,
    pub seqovl_pattern: String,
    pub increment: i64,
    pub min: i64,
    pub max: i64,
    pub pattern: String,
    pub blob: String,
    pub pos: String,
    pub tls_mod: String,
    pub host: String,
    pub midhost: String,
    pub disorder_after: bool,
    pub nofake2: bool,
    pub nodrop: bool,
    pub seqovl: i64,
    pub repeats: i64,
    pub tcp_seq: i64,
    pub tcp_ack: i64,
    pub tcp_ts: i64,
    pub tcp_ts_up: bool,
    pub tcp_md5: bool,
    pub tcp_flags_set: String,
    pub tcp_flags_unset: String,
    pub badsum: bool,
    pub ip_ttl: i64,
    pub ip_autottl: String,
    pub ip_id: String,
    pub ip_fragment: i64,
    pub ipv6_ext: String,
    pub sni_pool: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Profile {
    pub name: String,
    pub network: String,
    pub ports: Option<Vec<String>>,
    pub payload: Option<Vec<String>>,
    pub out_range: String,
    pub stages: Option<Vec<Stage>>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Socket {
    pub observe_ttl: bool,
    pub wsize: i64,
    pub wscale: Option<i64>,
    pub syndata: String,
    pub syn_ttl: i64,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Program {
    pub name: String,
    pub profiles: Option<Vec<Profile>>,
    pub socket: Option<Socket>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Adaptive {
    pub max_attempts: i64,
    pub max_concurrent: i64,
    pub max_entries: i64,
    pub ttl: i64,
    pub timeout: i64,
    pub max_buffer: i64,
    pub network_id: String,
    pub candidates: Option<Vec<String>>,
    pub programs: Option<Vec<Program>>,
    pub verify_bytes: i64,
    pub udp: Option<bool>,
    pub quic_fallback: bool,
    pub relearn: Option<bool>,
    pub present: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Options {
    pub detour: String,
    pub preset: String,
    pub profiles: Option<Vec<Profile>>,
    pub auto_tune: Option<bool>,
    pub adaptive: Option<Adaptive>,
    pub socket: Option<Socket>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum DErr {
    Type {
        value: String,
        ty: String,
        st: String,
        field: String,
    },
    Msg(String),
}

impl fmt::Display for DErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DErr::Type {
                value,
                ty,
                st,
                field,
            } if st.is_empty() && field.is_empty() => {
                write!(
                    f,
                    "json: cannot unmarshal {value} into Go value of type {ty}"
                )
            }
            DErr::Type {
                value,
                ty,
                st,
                field,
            } => write!(
                f,
                "json: cannot unmarshal {value} into Go struct field {st}.{field} of type {ty}"
            ),
            DErr::Msg(m) => f.write_str(m),
        }
    }
}

pub(crate) fn msg(s: impl Into<String>) -> DErr {
    DErr::Msg(s.into())
}

pub(crate) fn wrap(e: DErr, st: &str, field: &str) -> DErr {
    match e {
        DErr::Type {
            value,
            ty,
            field: inner,
            ..
        } => DErr::Type {
            value,
            ty,
            st: st.to_string(),
            field: if inner.is_empty() {
                field.to_string()
            } else {
                format!("{field}.{inner}")
            },
        },
        other => other,
    }
}

pub(crate) struct Ctx {
    pub(crate) st: &'static str,
    saved: Option<DErr>,
}

impl Ctx {
    pub(crate) fn new(st: &'static str) -> Self {
        Ctx { st, saved: None }
    }

    pub(crate) fn save(&mut self, value: &str, ty: &str, field: &str) {
        if self.saved.is_none() {
            self.saved = Some(DErr::Type {
                value: value.to_string(),
                ty: ty.to_string(),
                st: self.st.to_string(),
                field: field.to_string(),
            });
        }
    }

    pub(crate) fn unknown(&mut self, key: &str) {
        if self.saved.is_none() {
            self.saved = Some(msg(format!("json: unknown field \"{key}\"")));
        }
    }

    pub(crate) fn string(&mut self, v: &J, field: &str, out: &mut String) {
        match v {
            J::Str(s) => *out = s.clone(),
            J::Null => {}
            other => self.save(other.kind(), "string", field),
        }
    }

    pub(crate) fn int(&mut self, v: &J, field: &str, bits: u32, out: &mut i64) {
        let ty = if bits == 32 { "int32" } else { "int" };
        match v {
            J::Num(t) => match t.parse::<i64>() {
                Ok(n) if bits == 64 || i32::try_from(n).is_ok() => *out = n,
                _ => self.save(&format!("number {t}"), ty, field),
            },
            J::Null => {}
            other => self.save(other.kind(), ty, field),
        }
    }

    pub(crate) fn opt_int(&mut self, v: &J, field: &str, out: &mut Option<i64>) {
        match v {
            J::Null => *out = None,
            J::Num(t) => match t.parse::<i64>() {
                Ok(n) => *out = Some(n),
                Err(_) => self.save(&format!("number {t}"), "int", field),
            },
            other => self.save(other.kind(), "int", field),
        }
    }

    pub(crate) fn boolean(&mut self, v: &J, field: &str, out: &mut bool) {
        match v {
            J::Bool(b) => *out = *b,
            J::Null => {}
            other => self.save(other.kind(), "bool", field),
        }
    }

    pub(crate) fn opt_bool(&mut self, v: &J, field: &str, out: &mut Option<bool>) {
        match v {
            J::Bool(b) => *out = Some(*b),
            J::Null => *out = None,
            other => self.save(other.kind(), "bool", field),
        }
    }

    pub(crate) fn strings(&mut self, v: &J, field: &str, out: &mut Option<Vec<String>>) {
        match v {
            J::Arr(items) => {
                let mut list = Vec::with_capacity(items.len());
                for item in items {
                    let mut s = String::new();
                    self.string(item, field, &mut s);
                    list.push(s);
                }
                *out = Some(list);
            }
            J::Null => *out = None,
            other => self.save(other.kind(), "[]string", field),
        }
    }

    pub(crate) fn duration(&mut self, v: &J, out: &mut i64) -> Result<(), DErr> {
        let raw = match v {
            J::Str(s) => s.as_str(),
            J::Null => "",
            other => {
                return Err(msg(format!(
                    "json: cannot unmarshal {} into Go value of type string",
                    other.kind()
                )));
            }
        };
        *out = godur::parse(raw).map_err(DErr::Msg)?;
        Ok(())
    }

    pub(crate) fn list<T>(
        &mut self,
        v: &J,
        field: &str,
        ty: &str,
        out: &mut Option<Vec<T>>,
        decode: impl Fn(&J) -> Result<T, DErr>,
    ) -> Result<(), DErr> {
        match v {
            J::Arr(items) => {
                let mut list = Vec::with_capacity(items.len());
                for item in items {
                    list.push(decode(item).map_err(|e| wrap(e, self.st, field))?);
                }
                *out = Some(list);
            }
            J::Null => *out = None,
            other => self.save(other.kind(), ty, field),
        }
        Ok(())
    }

    pub(crate) fn finish(self) -> Result<(), DErr> {
        match self.saved {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

pub(crate) fn find<'a>(names: &[&'a str], key: &str) -> Option<&'a str> {
    names
        .iter()
        .find(|n| **n == key)
        .or_else(|| names.iter().find(|n| n.eq_ignore_ascii_case(key)))
        .copied()
}

pub(crate) fn object<'a>(v: &'a J, go_type: &str) -> Result<Option<&'a [(String, J)]>, DErr> {
    match v {
        J::Obj(items) => Ok(Some(items)),
        J::Null => Ok(None),
        other => Err(DErr::Type {
            value: other.kind().to_string(),
            ty: go_type.to_string(),
            st: String::new(),
            field: String::new(),
        }),
    }
}

fn reject_nulls(v: &J, prefix: &str) -> Result<(), DErr> {
    match v {
        J::Obj(items) => {
            for (k, x) in items {
                if *x == J::Null {
                    return Err(msg(format!("{prefix}{k} cannot be null")));
                }
            }
            Ok(())
        }
        _ => Err(msg("desync requires an object")),
    }
}

const STAGE_FIELDS: &[&str] = &[
    "kind",
    "delay",
    "payload",
    "seqovl_pattern",
    "increment",
    "min",
    "max",
    "pattern",
    "blob",
    "pos",
    "tls_mod",
    "host",
    "midhost",
    "disorder_after",
    "nofake2",
    "nodrop",
    "seqovl",
    "repeats",
    "tcp_seq",
    "tcp_ack",
    "tcp_ts",
    "tcp_ts_up",
    "tcp_md5",
    "tcp_flags_set",
    "tcp_flags_unset",
    "badsum",
    "ip_ttl",
    "ip_autottl",
    "ip_id",
    "ip_fragment",
    "ipv6_ext",
    "sni_pool",
];

pub fn decode_stage(v: &J) -> Result<Stage, DErr> {
    let mut s = Stage::default();
    let mut c = Ctx::new("desync2StageJSON");
    if let Some(items) = object(v, "option.desync2StageJSON")? {
        for (k, x) in items {
            let Some(f) = find(STAGE_FIELDS, k) else {
                c.unknown(k);
                continue;
            };
            match f {
                "kind" => c.string(x, f, &mut s.kind),
                "delay" => c.duration(x, &mut s.delay)?,
                "payload" => c.strings(x, f, &mut s.payload),
                "seqovl_pattern" => c.string(x, f, &mut s.seqovl_pattern),
                "increment" => c.int(x, f, 64, &mut s.increment),
                "min" => c.int(x, f, 64, &mut s.min),
                "max" => c.int(x, f, 64, &mut s.max),
                "pattern" => c.string(x, f, &mut s.pattern),
                "blob" => c.string(x, f, &mut s.blob),
                "pos" => c.string(x, f, &mut s.pos),
                "tls_mod" => c.string(x, f, &mut s.tls_mod),
                "host" => c.string(x, f, &mut s.host),
                "midhost" => c.string(x, f, &mut s.midhost),
                "disorder_after" => c.boolean(x, f, &mut s.disorder_after),
                "nofake2" => c.boolean(x, f, &mut s.nofake2),
                "nodrop" => c.boolean(x, f, &mut s.nodrop),
                "seqovl" => c.int(x, f, 64, &mut s.seqovl),
                "repeats" => c.int(x, f, 64, &mut s.repeats),
                "tcp_seq" => c.int(x, f, 32, &mut s.tcp_seq),
                "tcp_ack" => c.int(x, f, 32, &mut s.tcp_ack),
                "tcp_ts" => c.int(x, f, 32, &mut s.tcp_ts),
                "tcp_ts_up" => c.boolean(x, f, &mut s.tcp_ts_up),
                "tcp_md5" => c.boolean(x, f, &mut s.tcp_md5),
                "tcp_flags_set" => c.string(x, f, &mut s.tcp_flags_set),
                "tcp_flags_unset" => c.string(x, f, &mut s.tcp_flags_unset),
                "badsum" => c.boolean(x, f, &mut s.badsum),
                "ip_ttl" => c.int(x, f, 64, &mut s.ip_ttl),
                "ip_autottl" => c.string(x, f, &mut s.ip_autottl),
                "ip_id" => c.string(x, f, &mut s.ip_id),
                "ip_fragment" => c.int(x, f, 64, &mut s.ip_fragment),
                "ipv6_ext" => c.string(x, f, &mut s.ipv6_ext),
                _ => c.strings(x, f, &mut s.sni_pool),
            }
        }
    }
    c.finish()?;
    let J::Obj(items) = v else {
        return Err(msg("desync stage must be an object"));
    };
    for (k, x) in items {
        if *x == J::Null {
            return Err(msg(format!("stage {k} cannot be null")));
        }
        if !stage_argument(&s.kind, k) {
            return Err(msg(format!("{} does not support {k}", s.kind)));
        }
    }
    validate_chain(std::slice::from_ref(&s))?;
    Ok(s)
}

pub fn decode_profile(v: &J) -> Result<Profile, DErr> {
    const F: &[&str] = &["name", "network", "ports", "payload", "out_range", "stages"];
    let mut p = Profile::default();
    let mut c = Ctx::new("desync2ProfileJSON");
    if let Some(items) = object(v, "option.desync2ProfileJSON")? {
        for (k, x) in items {
            let Some(f) = find(F, k) else {
                c.unknown(k);
                continue;
            };
            match f {
                "name" => c.string(x, f, &mut p.name),
                "network" => c.string(x, f, &mut p.network),
                "ports" => c.strings(x, f, &mut p.ports),
                "payload" => c.strings(x, f, &mut p.payload),
                "out_range" => c.string(x, f, &mut p.out_range),
                _ => c.list(x, f, "[]option.Desync2Stage", &mut p.stages, decode_stage)?,
            }
        }
    }
    c.finish()?;
    reject_nulls(v, "")?;
    Ok(p)
}

pub fn decode_socket(v: &J) -> Result<Socket, DErr> {
    const F: &[&str] = &["observe_ttl", "wsize", "wscale", "syndata", "syn_ttl"];
    let mut s = Socket::default();
    let mut c = Ctx::new("socketJSON");
    if let Some(items) = object(v, "option.socketJSON")? {
        for (k, x) in items {
            let Some(f) = find(F, k) else {
                c.unknown(k);
                continue;
            };
            match f {
                "observe_ttl" => c.boolean(x, f, &mut s.observe_ttl),
                "wsize" => c.int(x, f, 64, &mut s.wsize),
                "wscale" => c.opt_int(x, f, &mut s.wscale),
                "syndata" => c.string(x, f, &mut s.syndata),
                _ => c.int(x, f, 64, &mut s.syn_ttl),
            }
        }
    }
    c.finish()?;
    reject_nulls(v, "")?;
    validate_socket(Some(&s))?;
    Ok(s)
}

pub fn decode_program(v: &J) -> Result<Program, DErr> {
    const F: &[&str] = &["name", "profiles", "socket"];
    let mut p = Program::default();
    let mut c = Ctx::new("candidateJSON");
    if let Some(items) = object(v, "option.candidateJSON")? {
        for (k, x) in items {
            let Some(f) = find(F, k) else {
                c.unknown(k);
                continue;
            };
            match f {
                "name" => c.string(x, f, &mut p.name),
                "profiles" => c.list(
                    x,
                    f,
                    "[]option.Desync2Profile",
                    &mut p.profiles,
                    decode_profile,
                )?,
                _ => {
                    if *x != J::Null {
                        p.socket = Some(decode_socket(x).map_err(|e| wrap(e, c.st, f))?);
                    } else {
                        p.socket = None;
                    }
                }
            }
        }
    }
    c.finish()?;
    reject_nulls(v, "")?;
    if p.profiles.is_none() {
        return Err(msg(
            "adaptive program requires profiles (use [] for direct)",
        ));
    }
    Ok(p)
}

pub fn decode_adaptive(v: &J) -> Result<Adaptive, DErr> {
    const F: &[&str] = &[
        "max_attempts",
        "max_concurrent",
        "max_entries",
        "ttl",
        "timeout",
        "max_buffer",
        "network_id",
        "candidates",
        "programs",
        "verify_bytes",
        "udp",
        "quic_fallback",
        "relearn",
    ];
    let mut a = Adaptive::default();
    let mut c = Ctx::new("desync2AdaptiveJSON");
    if let Some(items) = object(v, "option.desync2AdaptiveJSON")? {
        for (k, x) in items {
            let Some(f) = find(F, k) else {
                c.unknown(k);
                continue;
            };
            match f {
                "max_attempts" => c.int(x, f, 64, &mut a.max_attempts),
                "max_concurrent" => c.int(x, f, 64, &mut a.max_concurrent),
                "max_entries" => c.int(x, f, 64, &mut a.max_entries),
                "ttl" => c.duration(x, &mut a.ttl)?,
                "timeout" => c.duration(x, &mut a.timeout)?,
                "max_buffer" => c.int(x, f, 64, &mut a.max_buffer),
                "network_id" => c.string(x, f, &mut a.network_id),
                "candidates" => c.strings(x, f, &mut a.candidates),
                "programs" => c.list(
                    x,
                    f,
                    "[]option.Desync2Candidate",
                    &mut a.programs,
                    decode_program,
                )?,
                "verify_bytes" => c.int(x, f, 64, &mut a.verify_bytes),
                "udp" => c.opt_bool(x, f, &mut a.udp),
                "quic_fallback" => c.boolean(x, f, &mut a.quic_fallback),
                _ => c.opt_bool(x, f, &mut a.relearn),
            }
        }
    }
    c.finish()?;
    if let J::Obj(items) = v {
        for (k, x) in items {
            if *x == J::Null {
                return Err(msg(format!("adaptive {k} cannot be null")));
            }
            if !a.present.contains(k) {
                a.present.push(k.clone());
            }
        }
    }
    Ok(a)
}

pub const STRATEGY_FIELDS: &[&str] = &["preset", "profiles", "auto_tune", "adaptive", "socket"];

pub fn decode_options(v: &J) -> Result<Options, DErr> {
    let mut o = Options::default();
    let mut c = Ctx::new("desync2OptionsJSON");
    if let Some(items) = object(v, "option.desync2OptionsJSON")? {
        for (k, x) in items {
            let Some(f) = find(STRATEGY_FIELDS, k) else {
                c.unknown(k);
                continue;
            };
            match f {
                "preset" => c.string(x, f, &mut o.preset),
                "profiles" => c.list(
                    x,
                    f,
                    "[]option.Desync2Profile",
                    &mut o.profiles,
                    decode_profile,
                )?,
                "auto_tune" => c.opt_bool(x, f, &mut o.auto_tune),
                "adaptive" => {
                    o.adaptive = match x {
                        J::Null => None,
                        _ => Some(decode_adaptive(x).map_err(|e| wrap(e, c.st, f))?),
                    }
                }
                _ => {
                    o.socket = match x {
                        J::Null => None,
                        _ => Some(decode_socket(x).map_err(|e| wrap(e, c.st, f))?),
                    }
                }
            }
        }
    }
    c.finish()?;
    reject_nulls(v, "")?;
    Ok(o)
}

pub const CHAIN_KINDS: &[&str] = &[
    "fake",
    "multisplit",
    "multidisorder",
    "hostfakesplit",
    "fakeddisorder",
    "fakedsplit",
    "tcpseg",
    "split",
    "tlsrec",
    "udplen",
    "oob",
    "disoob",
    "stunpad",
];

pub const PAYLOADS: &[&str] = &[
    "all",
    "tls_client_hello",
    "http_req",
    "quic_initial",
    "stun",
    "discord_ip_discovery",
    "unknown",
];

pub const BLOBS: &[&str] = &[
    "fake_default_tls",
    "reasm_data",
    "0x00000000",
    "zero4",
    "tls_google",
    "tls_4pda",
    "tls_sferum",
    "quic_google",
    "quic_google2",
    "quic_google3",
    "quic_initial",
    "quic_initial_v2",
    "udp_opaque",
    "discord",
    "stun",
];

pub fn stage_argument(kind: &str, key: &str) -> bool {
    if !CHAIN_KINDS.contains(&kind) {
        return false;
    }
    if kind == "oob" || kind == "disoob" {
        return matches!(key, "kind" | "pos" | "delay" | "payload");
    }
    if kind == "stunpad" {
        return matches!(
            key,
            "kind" | "payload" | "increment" | "min" | "max" | "pattern"
        );
    }
    match key {
        "sni_pool" => kind == "fake" || kind == "multisplit",
        "ip_fragment" | "ipv6_ext" => !matches!(kind, "split" | "tlsrec" | "udplen" | "oob"),
        "delay" => kind != "udplen" && kind != "tlsrec",
        "payload" | "kind" => true,
        "seqovl_pattern" => matches!(
            kind,
            "multisplit" | "multidisorder" | "fakedsplit" | "fakeddisorder" | "tcpseg"
        ),
        "increment" | "min" | "max" | "pattern" => kind == "udplen",
        "blob" | "repeats" | "tcp_seq" | "tcp_ack" | "tcp_ts" | "tcp_ts_up" | "tcp_md5"
        | "tcp_flags_set" | "tcp_flags_unset" | "badsum" | "ip_ttl" | "ip_autottl" | "ip_id" => {
            !matches!(kind, "split" | "tlsrec" | "udplen")
        }
        "tls_mod" => kind == "fake" || kind == "multisplit",
        "pos" => !matches!(kind, "fake" | "hostfakesplit" | "udplen"),
        "seqovl" => !matches!(
            kind,
            "split" | "tlsrec" | "fake" | "hostfakesplit" | "udplen"
        ),
        "host" | "midhost" | "disorder_after" => kind == "hostfakesplit",
        "nofake2" => matches!(kind, "hostfakesplit" | "fakedsplit" | "fakeddisorder"),
        "nodrop" => !matches!(kind, "fake" | "tcpseg" | "split" | "tlsrec" | "udplen"),
        _ => false,
    }
}

fn set_fields(s: &Stage) -> Vec<&'static str> {
    let mut out = Vec::new();
    let mut put = |on: bool, k: &'static str| {
        if on {
            out.push(k);
        }
    };
    put(s.delay != 0, "delay");
    put(s.payload.is_some(), "payload");
    put(!s.seqovl_pattern.is_empty(), "seqovl_pattern");
    put(s.increment != 0, "increment");
    put(s.min != 0, "min");
    put(s.max != 0, "max");
    put(!s.pattern.is_empty(), "pattern");
    put(!s.blob.is_empty(), "blob");
    put(!s.pos.is_empty(), "pos");
    put(!s.tls_mod.is_empty(), "tls_mod");
    put(!s.host.is_empty(), "host");
    put(!s.midhost.is_empty(), "midhost");
    put(s.disorder_after, "disorder_after");
    put(s.nofake2, "nofake2");
    put(s.nodrop, "nodrop");
    put(s.seqovl != 0, "seqovl");
    put(s.repeats != 0, "repeats");
    put(s.tcp_seq != 0, "tcp_seq");
    put(s.tcp_ack != 0, "tcp_ack");
    put(s.tcp_ts != 0, "tcp_ts");
    put(s.tcp_ts_up, "tcp_ts_up");
    put(s.tcp_md5, "tcp_md5");
    put(!s.tcp_flags_set.is_empty(), "tcp_flags_set");
    put(!s.tcp_flags_unset.is_empty(), "tcp_flags_unset");
    put(s.badsum, "badsum");
    put(s.ip_ttl != 0, "ip_ttl");
    put(!s.ip_autottl.is_empty(), "ip_autottl");
    put(!s.ip_id.is_empty(), "ip_id");
    put(s.ip_fragment != 0, "ip_fragment");
    put(!s.ipv6_ext.is_empty(), "ipv6_ext");
    put(s.sni_pool.is_some(), "sni_pool");
    out
}

pub fn valid_blob(name: &str) -> bool {
    if BLOBS.contains(&name) {
        return true;
    }
    let data = if let Some(h) = name.strip_prefix("hex:") {
        hex::decode(h).ok()
    } else if let Some(b) = name.strip_prefix("base64:") {
        b64(b).ok()
    } else {
        return false;
    };
    data.is_some_and(|d| !d.is_empty() && d.len() <= 60000)
}

pub(crate) fn b64(s: &str) -> Result<Vec<u8>, base64::DecodeError> {
    let clean: String = s.chars().filter(|c| *c != '\r' && *c != '\n').collect();
    base64::engine::general_purpose::STANDARD.decode(clean)
}

pub(crate) fn valid_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    host.split('.').all(|l| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

fn go_atoi(s: &str) -> Option<i64> {
    if s.is_empty() {
        return None;
    }
    s.parse::<i64>().ok()
}

fn position_shape(part: &str) -> bool {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if digits(part.strip_prefix('-').unwrap_or(part)) {
        return true;
    }
    for m in ["sniext", "sni", "host", "midsld", "endhost", "extlen"] {
        if let Some(rest) = part.strip_prefix(m) {
            if rest.is_empty() {
                return true;
            }
            if let Some(n) = rest.strip_prefix('+').or_else(|| rest.strip_prefix('-'))
                && digits(n)
            {
                return true;
            }
        }
    }
    false
}

fn validate_positions(spec: &str, tcp_range: bool) -> Result<(), String> {
    let parts: Vec<&str> = spec.split(',').collect();
    if spec.len() > 1024 || parts.len() > 16 || (tcp_range && parts.len() != 2) {
        return Err("invalid pos list or tcpseg range".into());
    }
    for (i, part) in parts.iter().enumerate() {
        if tcp_range && i == 0 && *part == "0" {
            continue;
        }
        if !position_shape(part) {
            return Err(format!("unsupported pos {}", go_quote(part)));
        }
        if let Some(n) = go_atoi(part) {
            if n == 0 || !(-65535..=65535).contains(&n) {
                return Err("pos outside payload bounds".into());
            }
        } else if let Some(off) = part.find(['+', '-']) {
            match go_atoi(&part[off..]) {
                Some(n) if (-65535..=65535).contains(&n) => {}
                _ => return Err("pos offset outside payload bounds".into()),
            }
        } else if part.as_bytes()[0].is_ascii_digit() {
            return Err("pos outside payload bounds".into());
        }
    }
    Ok(())
}

pub fn go_quote(s: &str) -> String {
    let mut out = String::from("\"");
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{7}' => out.push_str("\\a"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\u{b}' => out.push_str("\\v"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\x{:02x}", c as u32))
            }
            c if c.is_control() || c == '\u{ad}' || c == '\u{a0}' => {
                out.push_str(&format!("\\u{:04x}", c as u32))
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn validate_payloads(values: Option<&Vec<String>>) -> Result<(), String> {
    let Some(values) = values else {
        return Ok(());
    };
    if values.len() > PAYLOADS.len() {
        return Err("too many payload filters".into());
    }
    let mut seen: Vec<&str> = Vec::new();
    for v in values {
        if !PAYLOADS.contains(&v.as_str()) || seen.contains(&v.as_str()) {
            return Err(format!("invalid or duplicate payload {}", go_quote(v)));
        }
        seen.push(v);
    }
    Ok(())
}

fn auto_ttl(spec: &str) -> Option<(String, String, String)> {
    let (delta, rest) = spec.split_once(',')?;
    let (lo, hi) = rest.split_once('-')?;
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if !digits(delta.strip_prefix('-').unwrap_or(delta)) || !digits(lo) || !digits(hi) {
        return None;
    }
    Some((delta.into(), lo.into(), hi.into()))
}

fn validate_stage(s: &Stage) -> Result<(), String> {
    if !CHAIN_KINDS.contains(&s.kind.as_str()) {
        return Err(format!("unsupported kind {}", go_quote(&s.kind)));
    }
    for k in set_fields(s) {
        if !stage_argument(&s.kind, k) {
            return Err(format!("{} does not support {k}", s.kind));
        }
    }
    if !s.blob.is_empty() && !valid_blob(&s.blob) {
        return Err(format!("unsupported blob {}", go_quote(&s.blob)));
    }
    if s.kind == "fake" && s.blob.is_empty() {
        return Err("fake requires blob".into());
    }
    if !matches!(
        s.kind.as_str(),
        "fake" | "hostfakesplit" | "udplen" | "stunpad"
    ) && s.pos.is_empty()
    {
        return Err(format!("{} requires pos", s.kind));
    }
    if !s.pos.is_empty() {
        validate_positions(&s.pos, s.kind == "tcpseg")?;
    }
    if !s.midhost.is_empty() {
        if s.midhost.contains(',') {
            return Err("midhost requires one marker".into());
        }
        validate_positions(&s.midhost, false)?;
    }
    if !s.host.is_empty() && !valid_host(&s.host) {
        return Err(format!("invalid host {}", go_quote(&s.host)));
    }
    let pool = s.sni_pool.as_deref().unwrap_or(&[]);
    if !s.tls_mod.is_empty() {
        if !s.blob.starts_with("tls_") && s.blob != "fake_default_tls" && s.blob != "reasm_data" {
            return Err("tls_mod requires a TLS blob".into());
        }
        let mut seen: Vec<&str> = Vec::new();
        for m in s.tls_mod.split(',') {
            let key = if let Some(h) = m.strip_prefix("sni=") {
                if !valid_host(h) {
                    return Err("invalid tls_mod SNI".into());
                }
                "sni"
            } else if ["rnd", "dupsid", "padencap", "sni_del"].contains(&m) {
                m
            } else {
                return Err(format!("unsupported tls_mod {}", go_quote(m)));
            };
            if seen.contains(&key) {
                return Err(format!("duplicate tls_mod {}", go_quote(key)));
            }
            seen.push(key);
        }
        let has = |k: &str| seen.contains(&k);
        if (has("sni_del") && (has("sni") || !pool.is_empty())) || (has("sni") && !pool.is_empty())
        {
            return Err("sni_del cannot be combined with SNI replacement".into());
        }
    }
    if pool.len() > 32 {
        return Err("sni_pool supports at most 32 hosts".into());
    }
    for h in pool {
        if !valid_host(h) {
            return Err(format!("invalid sni_pool host {}", go_quote(h)));
        }
    }
    if !pool.is_empty()
        && !s.blob.starts_with("tls_")
        && !matches!(
            s.blob.as_str(),
            "reasm_data" | "fake_default_tls" | "quic_initial" | "quic_initial_v2"
        )
    {
        return Err("sni_pool requires a TLS or generated QUIC blob".into());
    }
    if s.ip_fragment != 0 && (s.ip_fragment < 8 || s.ip_fragment > 65528 || s.ip_fragment % 8 != 0)
    {
        return Err("ip_fragment must be a multiple of 8 in 8..65528".into());
    }
    if !["", "hopbyhop", "hopbyhop2", "destopt", "destopt2", "ah"].contains(&s.ipv6_ext.as_str()) {
        return Err(format!("unsupported ipv6_ext {}", go_quote(&s.ipv6_ext)));
    }
    validate_payloads(s.payload.as_ref())?;
    for name in [&s.seqovl_pattern, &s.pattern] {
        if !name.is_empty() && !valid_blob(name) {
            return Err(format!("unknown pattern {}", go_quote(name)));
        }
    }
    if !s.seqovl_pattern.is_empty() && s.seqovl == 0 {
        return Err("seqovl_pattern requires seqovl".into());
    }
    let bounds = |lo_inc: i64| {
        s.increment < lo_inc
            || s.increment > 64000
            || s.min < 0
            || s.max < 0
            || s.min > 65507
            || s.max > 65507
            || (s.max != 0 && s.min > s.max)
    };
    if s.kind == "udplen" && (bounds(-64000) || s.increment == 0) {
        return Err("invalid udplen bounds".into());
    }
    if s.kind == "stunpad" && bounds(1) {
        return Err("invalid stunpad bounds".into());
    }
    if s.delay < 0 || s.delay > 10_000_000_000 {
        return Err("stage delay must be 0..10s".into());
    }
    if !(0..=65535).contains(&s.seqovl)
        || !(0..=16).contains(&s.repeats)
        || !(0..=255).contains(&s.ip_ttl)
    {
        return Err("stage numeric parameter outside bounds".into());
    }
    if !s.ip_autottl.is_empty() {
        let Some((d, lo, hi)) = auto_ttl(&s.ip_autottl) else {
            return Err("ip_autottl must be delta,min-max".into());
        };
        match (go_atoi(&d), go_atoi(&lo), go_atoi(&hi)) {
            (Some(d), Some(lo), Some(hi))
                if (-255..=255).contains(&d) && lo >= 1 && hi <= 255 && lo <= hi => {}
            _ => return Err("ip_autottl outside TTL bounds".into()),
        }
    }
    if !["", "rnd", "zero"].contains(&s.ip_id.as_str()) {
        return Err(format!("unsupported ip_id {}", go_quote(&s.ip_id)));
    }
    let mut flags: Vec<&str> = Vec::new();
    for list in [&s.tcp_flags_set, &s.tcp_flags_unset] {
        if list.is_empty() {
            continue;
        }
        for f in list.split(',') {
            if !["FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"].contains(&f)
                || flags.contains(&f)
            {
                return Err(format!(
                    "invalid, duplicate or conflicting TCP flag {}",
                    go_quote(f)
                ));
            }
            flags.push(f);
        }
    }
    Ok(())
}

pub fn validate_chain(chain: &[Stage]) -> Result<(), DErr> {
    if chain.is_empty() || chain.len() > 16 {
        return Err(msg("chain must contain 1..16 stages"));
    }
    for (i, s) in chain.iter().enumerate() {
        validate_stage(s).map_err(|e| msg(format!("chain stage {}: {e}", i + 1)))?;
    }
    Ok(())
}

pub fn parse_ports(spec: &str) -> Result<(i64, i64), String> {
    let (a, b) = spec.split_once('-').unwrap_or((spec, spec));
    match (go_atoi(a), go_atoi(b)) {
        (Some(first), Some(last)) if first >= 1 && last >= first && last <= 65535 => {
            Ok((first, last))
        }
        _ => Err(format!("invalid port range {}", go_quote(spec))),
    }
}

pub fn parse_out_range(spec: &str) -> Result<(i64, i64), String> {
    if spec.is_empty() {
        return Ok((1, 1));
    }
    let err = || "out_range requires 1 <= start <= end <= 1024".to_string();
    let (a, b) = spec.split_once(':').ok_or_else(err)?;
    match (go_atoi(a), go_atoi(b)) {
        (Some(first), Some(last)) if first >= 1 && last >= first && last <= 1024 => {
            Ok((first, last))
        }
        _ => Err(err()),
    }
}

pub fn validate_profile(p: &Profile) -> Result<(), String> {
    if p.name.len() > 128 {
        return Err("profile name exceeds 128 bytes".into());
    }
    if p.network != "tcp" && p.network != "udp" {
        return Err("network must be tcp or udp".into());
    }
    let ports = p.ports.as_deref().unwrap_or(&[]);
    if ports.len() > 64 {
        return Err("too many port ranges".into());
    }
    for port in ports {
        parse_ports(port)?;
    }
    validate_payloads(p.payload.as_ref())?;
    if !p.out_range.is_empty() {
        parse_out_range(&p.out_range)?;
    }
    if p.network == "tcp" && !p.out_range.is_empty() {
        return Err("out_range is only supported for UDP datagrams".into());
    }
    let stages = p.stages.as_deref().unwrap_or(&[]);
    validate_chain(stages).map_err(|e| e.to_string())?;
    for (i, s) in stages.iter().enumerate() {
        let k = s.kind.as_str();
        if k == "tlsrec" && i != 0 {
            return Err("tlsrec must be the first stage".into());
        }
        if k == "split" && i != stages.len() - 1 {
            return Err("split must be the last stage".into());
        }
        if (k == "oob" || k == "disoob") && i != stages.len() - 1 {
            return Err(format!("{k} must be the last stage"));
        }
        if (k == "oob" || k == "disoob") && i > 0 && (i != 1 || stages[0].kind != "tlsrec") {
            return Err(format!("{k} can only follow tlsrec"));
        }
        if p.network == "udp" && s.ip_fragment != 0 {
            return Err("ip_fragment requires TCP".into());
        }
        if p.network == "udp" && !matches!(k, "fake" | "udplen" | "stunpad") {
            return Err(format!("{k} requires TCP"));
        }
        if p.network == "tcp" && (k == "udplen" || k == "stunpad") {
            return Err(format!("{k} requires UDP"));
        }
        if p.network == "udp"
            && (s.tcp_seq != 0
                || s.tcp_ack != 0
                || s.tcp_ts != 0
                || s.tcp_ts_up
                || s.tcp_md5
                || s.badsum
                || !s.tcp_flags_set.is_empty()
                || !s.tcp_flags_unset.is_empty()
                || !s.ip_id.is_empty()
                || !s.tls_mod.is_empty()
                || !s.ip_autottl.is_empty()
                || s.delay != 0)
        {
            return Err("TCP packet modifiers are not supported for UDP".into());
        }
    }
    Ok(())
}

pub fn validate_socket(s: Option<&Socket>) -> Result<(), DErr> {
    let Some(s) = s else {
        return Ok(());
    };
    if !(0..=65535).contains(&s.wsize) || !(0..=255).contains(&s.syn_ttl) {
        return Err(msg("desync socket numeric parameter outside bounds"));
    }
    if s.wscale.is_some_and(|w| !(0..=14).contains(&w)) {
        return Err(msg("wscale must be 0..14"));
    }
    if !s.syndata.is_empty()
        && (!valid_blob(&s.syndata)
            || matches!(
                s.syndata.as_str(),
                "reasm_data" | "udp_opaque" | "quic_initial" | "quic_initial_v2"
            ))
    {
        return Err(msg("syndata requires a fixed blob"));
    }
    if s.syn_ttl > 0 && s.syndata.is_empty() {
        return Err(msg("syn_ttl requires syndata"));
    }
    let size = if s.syndata == "quic_google2" {
        1250
    } else if let Some(h) = s.syndata.strip_prefix("hex:") {
        h.len() / 2
    } else if let Some(b) = s.syndata.strip_prefix("base64:") {
        b64(b).map_err(|_| msg("illegal base64 data"))?.len()
    } else {
        0
    };
    if size > 1200 {
        return Err(msg("syndata exceeds 1200 bytes"));
    }
    Ok(())
}

fn validate_socket_dialer(s: Option<&Socket>, detour: &str) -> Result<(), DErr> {
    if s.is_some() && !detour.is_empty() {
        return Err(msg(
            "desync socket controls do not support detour; configure them on the outbound that owns the socket",
        ));
    }
    validate_socket(s)
}

pub fn normalize(mut o: Options) -> Result<Options, DErr> {
    validate_socket_dialer(o.socket.as_ref(), &o.detour)?;
    let default_auto = o.profiles.is_none() && (o.preset.is_empty() || o.preset == "auto");
    if o.profiles.is_none() {
        let name = if o.preset.is_empty() {
            "auto"
        } else {
            &o.preset
        };
        o.profiles = Some(
            super::presets::preset(name)
                .ok_or_else(|| msg(format!("unknown desync preset {}", go_quote(name))))?,
        );
    } else if !o.preset.is_empty() && !super::presets::PRESETS.contains(&o.preset.as_str()) {
        return Err(msg(format!(
            "unknown desync preset {}",
            go_quote(&o.preset)
        )));
    }
    let auto = *o.auto_tune.get_or_insert(default_auto);
    let profiles = o.profiles.as_deref().unwrap_or(&[]);
    if profiles.len() > 32 {
        return Err(msg("desync supports at most 32 profiles"));
    }
    for (i, p) in profiles.iter().enumerate() {
        validate_profile(p).map_err(|e| msg(format!("profile {}: {e}", i + 1)))?;
    }
    if o.adaptive.is_some() && !auto {
        return Err(msg("adaptive requires auto_tune=true"));
    }
    if !auto {
        return Ok(o);
    }
    let mut a = o.adaptive.take().unwrap_or_default();
    for (key, zero) in [
        ("max_attempts", a.max_attempts == 0),
        ("max_concurrent", a.max_concurrent == 0),
        ("max_entries", a.max_entries == 0),
        ("ttl", a.ttl == 0),
        ("timeout", a.timeout == 0),
        ("max_buffer", a.max_buffer == 0),
    ] {
        if zero && a.present.iter().any(|k| k == key) {
            return Err(msg(format!("adaptive {key} must be positive")));
        }
    }
    let fill = |v: &mut i64, d: i64| {
        if *v == 0 {
            *v = d;
        }
    };
    fill(&mut a.max_attempts, 3);
    fill(&mut a.max_concurrent, 2);
    fill(&mut a.max_entries, 1024);
    fill(&mut a.ttl, 86_400_000_000_000);
    fill(&mut a.timeout, 10_000_000_000);
    fill(&mut a.max_buffer, 32768);
    fill(&mut a.verify_bytes, 32768);
    if !(1024..=1_048_576).contains(&a.verify_bytes) {
        return Err(msg("adaptive verify_bytes must be 1024..1048576"));
    }
    if a.quic_fallback {
        return Err(msg("adaptive quic_fallback is not supported by awgm-box"));
    }
    let programs = a.programs.as_deref().unwrap_or(&[]);
    if programs.len() > 32 {
        return Err(msg("adaptive supports at most 32 programs"));
    }
    for (i, p) in programs.iter().enumerate() {
        let n = i + 1;
        let Some(list) = &p.profiles else {
            return Err(msg(format!(
                "adaptive program {n} requires profiles (use [] for direct)"
            )));
        };
        if p.name.len() > 128 || list.len() > 32 {
            return Err(msg(format!("adaptive program {n} exceeds limits")));
        }
        validate_socket_dialer(p.socket.as_ref(), &o.detour)
            .map_err(|e| msg(format!("adaptive program {n}: {e}")))?;
        for profile in list {
            validate_profile(profile).map_err(|e| msg(format!("adaptive program {n}: {e}")))?;
        }
    }
    const MIN: i64 = 60_000_000_000;
    const SEC: i64 = 1_000_000_000;
    if !(1..=8).contains(&a.max_attempts)
        || !(1..=16).contains(&a.max_concurrent)
        || !(16..=16384).contains(&a.max_entries)
        || a.ttl < MIN
        || a.ttl > 7 * 24 * 60 * MIN
        || a.timeout < SEC
        || a.timeout > MIN
        || !(512..=65536).contains(&a.max_buffer)
        || a.network_id.len() > 256
    {
        return Err(msg("adaptive limits out of bounds"));
    }
    let candidates = a.candidates.as_deref().unwrap_or(&[]);
    if candidates.len() > 32 {
        return Err(msg("adaptive supports at most 32 candidates"));
    }
    for name in candidates {
        let profiles = match super::presets::preset(name) {
            Some(p) if name != "auto" => p,
            _ => {
                return Err(msg(format!(
                    "invalid adaptive candidate {}",
                    go_quote(name)
                )));
            }
        };
        if !profiles.is_empty() && !profiles.iter().any(|p| p.network == "tcp") {
            return Err(msg(format!(
                "adaptive candidate {} is UDP-only; use adaptive.programs for UDP profiles",
                go_quote(name)
            )));
        }
    }
    o.adaptive = Some(a);
    Ok(o)
}

#[cfg(target_os = "linux")]
fn validate_window(s: Option<&Socket>) -> Result<(), String> {
    let Some(s) = s else {
        return Ok(());
    };
    if s.wsize == 0 && s.wscale.is_none() {
        return Ok(());
    }
    let sock = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)
        .map_err(|e| format!("desync: validate TCP window clamp: {}", go_errno(&e)))?;
    set_socket_window(std::os::fd::AsRawFd::as_raw_fd(&sock), s)
}

#[cfg(target_os = "linux")]
pub fn set_socket_window(fd: std::os::fd::RawFd, s: &Socket) -> Result<(), String> {
    let mut clamp = s.wsize;
    if let Some(scale) = s.wscale {
        let limit = 65535i64 << scale;
        if clamp == 0 || clamp > limit {
            clamp = limit.min(i64::from(i32::MAX));
        }
    }
    if clamp == 0 {
        return Ok(());
    }
    let want = clamp as libc::c_int;
    // SAFETY: the caller passes a live socket; the option value points at a c_int on the stack.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_WINDOW_CLAMP,
            (&want as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(format!(
            "desync: set TCP window clamp {clamp}: {}",
            go_errno(&std::io::Error::last_os_error())
        ));
    }
    let mut got: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: the caller passes a live socket; `got` and `len` are valid out-pointers sized for a c_int.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_WINDOW_CLAMP,
            (&mut got as *mut libc::c_int).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(format!(
            "desync: read effective TCP window clamp: {}",
            go_errno(&std::io::Error::last_os_error())
        ));
    }
    if i64::from(got) != clamp {
        return Err(format!(
            "desync: requested TCP window clamp {clamp}, effective {got}: unsupported operation"
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn go_errno(e: &std::io::Error) -> String {
    let s = e.to_string();
    let base = s.split(" (os error").next().unwrap_or(&s);
    let mut c = base.chars();
    match c.next() {
        Some(f) => f.to_lowercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

fn validate_platform(profiles: &[Profile], socket: Option<&Socket>) -> Result<(), String> {
    validate_socket(socket).map_err(|e| e.to_string())?;
    #[cfg(target_os = "linux")]
    validate_window(socket)?;
    #[cfg(not(target_os = "linux"))]
    if socket.is_some() {
        return Err("desync: socket window and SYN controls require Linux".into());
    }
    for (i, p) in profiles.iter().enumerate() {
        validate_profile(p).map_err(|e| format!("desync profile {}: {e}", i + 1))?;
    }
    Ok(())
}

pub fn validate_engine(o: &Options) -> Result<(), String> {
    validate_platform(o.profiles.as_deref().unwrap_or(&[]), o.socket.as_ref())?;
    if let Some(a) = &o.adaptive {
        for (i, p) in a.programs.as_deref().unwrap_or(&[]).iter().enumerate() {
            let socket = p.socket.as_ref().or(o.socket.as_ref());
            validate_platform(p.profiles.as_deref().unwrap_or(&[]), socket)
                .map_err(|e| format!("desync adaptive program {}: {e}", i + 1))?;
        }
    }
    Ok(())
}

fn push(out: &mut Vec<(String, J)>, on: bool, k: &str, v: impl FnOnce() -> J) {
    if on {
        out.push((k.to_string(), v()));
    }
}

fn strs(v: &[String]) -> J {
    J::Arr(v.iter().map(|s| J::str(s)).collect())
}

pub fn stage_json(s: &Stage) -> J {
    let mut o = vec![("kind".to_string(), J::str(&s.kind))];
    push(&mut o, s.delay != 0, "delay", || {
        J::Str(godur::format(s.delay))
    });
    let some = |v: &Option<Vec<String>>| v.as_ref().is_some_and(|x| !x.is_empty());
    push(&mut o, some(&s.payload), "payload", || {
        strs(s.payload.as_deref().unwrap_or(&[]))
    });
    let st = |o: &mut Vec<(String, J)>, k: &str, v: &str| push(o, !v.is_empty(), k, || J::str(v));
    let it = |o: &mut Vec<(String, J)>, k: &str, v: i64| push(o, v != 0, k, || J::int(v));
    let bo = |o: &mut Vec<(String, J)>, k: &str, v: bool| push(o, v, k, || J::Bool(true));
    st(&mut o, "seqovl_pattern", &s.seqovl_pattern);
    it(&mut o, "increment", s.increment);
    it(&mut o, "min", s.min);
    it(&mut o, "max", s.max);
    st(&mut o, "pattern", &s.pattern);
    st(&mut o, "blob", &s.blob);
    st(&mut o, "pos", &s.pos);
    st(&mut o, "tls_mod", &s.tls_mod);
    st(&mut o, "host", &s.host);
    st(&mut o, "midhost", &s.midhost);
    bo(&mut o, "disorder_after", s.disorder_after);
    bo(&mut o, "nofake2", s.nofake2);
    bo(&mut o, "nodrop", s.nodrop);
    it(&mut o, "seqovl", s.seqovl);
    it(&mut o, "repeats", s.repeats);
    it(&mut o, "tcp_seq", s.tcp_seq);
    it(&mut o, "tcp_ack", s.tcp_ack);
    it(&mut o, "tcp_ts", s.tcp_ts);
    bo(&mut o, "tcp_ts_up", s.tcp_ts_up);
    bo(&mut o, "tcp_md5", s.tcp_md5);
    st(&mut o, "tcp_flags_set", &s.tcp_flags_set);
    st(&mut o, "tcp_flags_unset", &s.tcp_flags_unset);
    bo(&mut o, "badsum", s.badsum);
    it(&mut o, "ip_ttl", s.ip_ttl);
    st(&mut o, "ip_autottl", &s.ip_autottl);
    st(&mut o, "ip_id", &s.ip_id);
    it(&mut o, "ip_fragment", s.ip_fragment);
    st(&mut o, "ipv6_ext", &s.ipv6_ext);
    push(&mut o, some(&s.sni_pool), "sni_pool", || {
        strs(s.sni_pool.as_deref().unwrap_or(&[]))
    });
    J::Obj(o)
}

pub fn profile_json(p: &Profile) -> J {
    let mut o = Vec::new();
    push(&mut o, !p.name.is_empty(), "name", || J::str(&p.name));
    o.push(("network".into(), J::str(&p.network)));
    let some = |v: &Option<Vec<String>>| v.as_ref().is_some_and(|x| !x.is_empty());
    push(&mut o, some(&p.ports), "ports", || {
        strs(p.ports.as_deref().unwrap_or(&[]))
    });
    push(&mut o, some(&p.payload), "payload", || {
        strs(p.payload.as_deref().unwrap_or(&[]))
    });
    push(&mut o, !p.out_range.is_empty(), "out_range", || {
        J::str(&p.out_range)
    });
    o.push((
        "stages".into(),
        match &p.stages {
            Some(s) => J::Arr(s.iter().map(stage_json).collect()),
            None => J::Null,
        },
    ));
    J::Obj(o)
}

pub fn profiles_json(list: &Option<Vec<Profile>>) -> J {
    match list {
        Some(l) => J::Arr(l.iter().map(profile_json).collect()),
        None => J::Null,
    }
}

pub fn socket_json(s: &Socket) -> J {
    let mut o = Vec::new();
    push(&mut o, s.observe_ttl, "observe_ttl", || J::Bool(true));
    push(&mut o, s.wsize != 0, "wsize", || J::int(s.wsize));
    if let Some(w) = s.wscale {
        o.push(("wscale".into(), J::int(w)));
    }
    push(&mut o, !s.syndata.is_empty(), "syndata", || {
        J::str(&s.syndata)
    });
    push(&mut o, s.syn_ttl != 0, "syn_ttl", || J::int(s.syn_ttl));
    J::Obj(o)
}

fn sorted_with(mut o: Vec<(String, J)>, key: &str, v: J) -> J {
    o.push((key.to_string(), v));
    o.sort_by(|a, b| a.0.cmp(&b.0));
    J::Obj(o)
}

fn adaptive_json(a: &Adaptive) -> J {
    let mut o = Vec::new();
    push(&mut o, a.max_attempts != 0, "max_attempts", || {
        J::int(a.max_attempts)
    });
    push(&mut o, a.max_concurrent != 0, "max_concurrent", || {
        J::int(a.max_concurrent)
    });
    push(&mut o, a.max_entries != 0, "max_entries", || {
        J::int(a.max_entries)
    });
    push(&mut o, a.ttl != 0, "ttl", || J::Str(godur::format(a.ttl)));
    push(&mut o, a.timeout != 0, "timeout", || {
        J::Str(godur::format(a.timeout))
    });
    push(&mut o, a.max_buffer != 0, "max_buffer", || {
        J::int(a.max_buffer)
    });
    push(&mut o, !a.network_id.is_empty(), "network_id", || {
        J::str(&a.network_id)
    });
    let cands = a.candidates.as_deref();
    push(
        &mut o,
        cands.is_some_and(|c| !c.is_empty()),
        "candidates",
        || strs(cands.unwrap_or(&[])),
    );
    let progs = a.programs.as_deref();
    push(
        &mut o,
        progs.is_some_and(|p| !p.is_empty()),
        "programs",
        || {
            J::Arr(
                progs
                    .unwrap_or(&[])
                    .iter()
                    .map(|p| {
                        let mut x = Vec::new();
                        push(&mut x, !p.name.is_empty(), "name", || J::str(&p.name));
                        x.push(("profiles".into(), profiles_json(&p.profiles)));
                        if let Some(s) = &p.socket {
                            x.push(("socket".into(), socket_json(s)));
                        }
                        J::Obj(x)
                    })
                    .collect(),
            )
        },
    );
    push(&mut o, a.verify_bytes != 0, "verify_bytes", || {
        J::int(a.verify_bytes)
    });
    if let Some(u) = a.udp {
        o.push(("udp".into(), J::Bool(u)));
    }
    push(&mut o, a.quic_fallback, "quic_fallback", || J::Bool(true));
    if let Some(r) = a.relearn {
        o.push(("relearn".into(), J::Bool(r)));
    }
    if cands.is_some_and(|c| c.is_empty()) {
        return sorted_with(o, "candidates", J::Arr(vec![]));
    }
    J::Obj(o)
}

pub fn options_json(o: &Options) -> J {
    let mut out = Vec::new();
    push(&mut out, !o.detour.is_empty(), "detour", || {
        J::str(&o.detour)
    });
    push(&mut out, !o.preset.is_empty(), "preset", || {
        J::str(&o.preset)
    });
    let profiles = o.profiles.as_deref();
    push(
        &mut out,
        profiles.is_some_and(|p| !p.is_empty()),
        "profiles",
        || profiles_json(&o.profiles),
    );
    if let Some(a) = o.auto_tune {
        out.push(("auto_tune".into(), J::Bool(a)));
    }
    if let Some(a) = &o.adaptive {
        out.push(("adaptive".into(), adaptive_json(a)));
    }
    if let Some(s) = &o.socket {
        out.push(("socket".into(), socket_json(s)));
    }
    if profiles.is_some_and(|p| p.is_empty()) {
        return sorted_with(out, "profiles", J::Arr(vec![]));
    }
    J::Obj(out)
}
