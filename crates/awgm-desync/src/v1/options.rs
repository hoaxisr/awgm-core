use crate::v2::godur;
use crate::v2::gojson::J;
use crate::v2::options::{Ctx, DErr, b64, find, go_quote, msg, object, valid_host, wrap};

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum K {
    Str,
    Int,
    Int32,
    Bool,
    Dur,
    OptBool,
    Strs,
    Rec,
    Recs,
}

#[derive(Debug, PartialEq)]
pub struct Schema {
    st: &'static str,
    go_type: &'static str,
    pub fields: &'static [(&'static str, K)],
}

#[derive(Debug, Clone, PartialEq)]
pub enum V {
    Str(String),
    Int(i64),
    Bool(bool),
    OptBool(Option<bool>),
    Strs(Option<Vec<String>>),
    Rec(Option<Box<Rec>>),
    Recs(Option<Vec<Rec>>),
}

impl V {
    fn zero(k: K) -> V {
        match k {
            K::Str => V::Str(String::new()),
            K::Int | K::Int32 | K::Dur => V::Int(0),
            K::Bool => V::Bool(false),
            K::OptBool => V::OptBool(None),
            K::Strs => V::Strs(None),
            K::Rec => V::Rec(None),
            K::Recs => V::Recs(None),
        }
    }

    fn is_zero(&self) -> bool {
        match self {
            V::Str(s) => s.is_empty(),
            V::Int(n) => *n == 0,
            V::Bool(b) => !b,
            V::OptBool(b) => b.is_none(),
            V::Strs(v) => v.is_none(),
            V::Rec(v) => v.is_none(),
            V::Recs(v) => v.is_none(),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Rec {
    schema: &'static Schema,
    v: Vec<V>,
    pub present: Vec<(String, J)>,
}

pub static OPTIONS: Schema = Schema {
    st: "desyncOptionsJSON",
    go_type: "option.desyncOptionsJSON",
    fields: &[
        ("preset", K::Str),
        ("mode", K::Str),
        ("split_pos", K::Str),
        ("tlsrec_pos", K::Str),
        ("segment_order", K::Str),
        ("fake_placement", K::Str),
        ("fake_delay", K::Dur),
        ("fake_tls_random", K::Bool),
        ("fake_tls_size", K::Int),
        ("fake_tls_template", K::Str),
        ("http_mod", K::Str),
        ("hostfake_mode", K::Str),
        ("fake_sni", K::Str),
        ("fake_host", K::Str),
        ("fake_payload", K::Str),
        ("fake_sni_pool", K::Strs),
        ("repeats", K::Int),
        ("delay", K::Dur),
        ("ttl", K::Int),
        ("fooling", K::Str),
        ("tlsrec_first", K::Bool),
        ("seqovl", K::Int),
        ("autottl", K::Bool),
        ("ipfrag", K::Int),
        ("syndata", K::Str),
        ("wsize", K::Int),
        ("wscale", K::Int),
        ("udp_mode", K::Str),
        ("udp_fake_payload", K::Str),
        ("udp_ttl", K::Int),
        ("udp_repeats", K::Int),
        ("udp_out_range", K::Str),
        ("udp_keep_socket", K::Bool),
        ("udplen", K::Int),
        ("quic_desync", K::OptBool),
        ("quic_repeats", K::Int),
        ("quic_split_pos", K::Str),
        ("quic_order", K::Str),
        ("auto_tune", K::OptBool),
        ("adaptive", K::Rec),
        ("chain", K::Recs),
        ("strategy", K::Str),
    ],
};

pub static ADAPTIVE: Schema = Schema {
    st: "desyncAdaptiveJSON",
    go_type: "option.desyncAdaptiveJSON",
    fields: &[
        ("max_attempts", K::Int),
        ("max_concurrent", K::Int),
        ("max_entries", K::Int),
        ("ttl", K::Dur),
        ("timeout", K::Dur),
        ("max_buffer", K::Int),
        ("network_id", K::Str),
    ],
};

pub static STAGE: Schema = Schema {
    st: "desyncStageJSON",
    go_type: "option.desyncStageJSON",
    fields: &[
        ("kind", K::Str),
        ("blob", K::Str),
        ("pos", K::Str),
        ("tls_mod", K::Str),
        ("host", K::Str),
        ("midhost", K::Str),
        ("disorder_after", K::Bool),
        ("nofake2", K::Bool),
        ("nodrop", K::Bool),
        ("seqovl", K::Int),
        ("repeats", K::Int),
        ("tcp_seq", K::Int32),
        ("tcp_ack", K::Int32),
        ("tcp_ts", K::Int32),
        ("tcp_ts_up", K::Bool),
        ("tcp_md5", K::Bool),
        ("tcp_flags_set", K::Str),
        ("tcp_flags_unset", K::Str),
        ("badsum", K::Bool),
        ("ip_ttl", K::Int),
        ("ip_autottl", K::Str),
        ("ip_id", K::Str),
    ],
};

pub const MODES: &[&str] = &[
    "none",
    "split",
    "disorder",
    "tlsrec",
    "fake",
    "fake_split",
    "oob",
    "multi_split",
    "fake_disorder",
    "multi_disorder",
    "disoob",
    "hostfakesplit",
    "chain",
];

pub const FOOLING: &[&str] = &[
    "",
    "none",
    "badseq",
    "badack",
    "badsum",
    "md5",
    "md5_badack",
    "badseq_badack_badsum",
    "datanoack",
    "hopbyhop",
    "destopt",
    "ipfrag",
    "ts",
    "badtimestamp",
];

pub const CHAIN_KINDS: &[&str] = &[
    "fake",
    "multisplit",
    "multidisorder",
    "hostfakesplit",
    "fakeddisorder",
    "fakedsplit",
    "tcpseg",
];

const FAKE_MODES: &[&str] = &[
    "fake",
    "fake_split",
    "fake_disorder",
    "hostfakesplit",
    "oob",
    "disoob",
];

const SECOND: i64 = 1_000_000_000;

impl Rec {
    pub fn new(schema: &'static Schema) -> Rec {
        Rec {
            schema,
            v: schema.fields.iter().map(|(_, k)| V::zero(*k)).collect(),
            present: Vec::new(),
        }
    }

    fn idx(&self, key: &str) -> Option<usize> {
        self.schema.fields.iter().position(|(n, _)| *n == key)
    }

    fn get(&self, key: &str) -> Option<&V> {
        self.idx(key).and_then(|i| self.v.get(i))
    }

    pub fn s(&self, key: &str) -> &str {
        match self.get(key) {
            Some(V::Str(s)) => s,
            _ => "",
        }
    }

    pub fn i(&self, key: &str) -> i64 {
        match self.get(key) {
            Some(V::Int(n)) => *n,
            _ => 0,
        }
    }

    pub fn b(&self, key: &str) -> bool {
        matches!(self.get(key), Some(V::Bool(true)))
    }

    pub fn ob(&self, key: &str) -> Option<bool> {
        match self.get(key) {
            Some(V::OptBool(b)) => *b,
            _ => None,
        }
    }

    pub fn strs(&self, key: &str) -> Option<&[String]> {
        match self.get(key) {
            Some(V::Strs(Some(v))) => Some(v),
            _ => None,
        }
    }

    pub fn rec(&self, key: &str) -> Option<&Rec> {
        match self.get(key) {
            Some(V::Rec(Some(r))) => Some(r),
            _ => None,
        }
    }

    pub fn recs(&self, key: &str) -> Option<&[Rec]> {
        match self.get(key) {
            Some(V::Recs(Some(v))) => Some(v),
            _ => None,
        }
    }

    pub fn set(&mut self, key: &str, val: V) {
        if let Some(i) = self.idx(key) {
            self.v[i] = val;
        }
    }

    pub fn set_s(&mut self, key: &str, val: &str) {
        self.set(key, V::Str(val.to_string()));
    }

    pub fn explicit(&self, key: &str) -> bool {
        self.present.iter().any(|(k, _)| k == key)
    }

    fn nonzero(&self, key: &str) -> bool {
        self.get(key).is_some_and(|v| !v.is_zero())
    }

    pub fn to_json(&self, raw: Option<&J>, sorted: bool) -> J {
        let mut out: Vec<(String, J)> = Vec::new();
        for ((name, k), v) in self.schema.fields.iter().zip(&self.v) {
            if !v.is_zero() || *name == "kind" {
                out.push((name.to_string(), value_json(*k, v, None)));
            }
        }
        let original = match raw {
            Some(J::Obj(o)) => Some(o),
            _ => None,
        };
        if let Some(original) = original {
            for ((name, k), v) in self.schema.fields.iter().zip(&self.v) {
                if let Some((_, prev)) = original.iter().rev().find(|(key, _)| key == name) {
                    let j = value_json(*k, v, Some(prev));
                    match out.iter_mut().find(|(key, _)| key == name) {
                        Some(slot) => slot.1 = j,
                        None => out.push((name.to_string(), j)),
                    }
                }
            }
        }
        if sorted || original.is_some() {
            out.sort_by(|a, b| a.0.cmp(&b.0));
        }
        J::Obj(out)
    }
}

fn value_json(k: K, v: &V, raw: Option<&J>) -> J {
    match v {
        V::Str(s) => J::Str(s.clone()),
        V::Int(n) if k == K::Dur => J::Str(godur::format(*n)),
        V::Int(n) => J::int(*n),
        V::Bool(b) => J::Bool(*b),
        V::OptBool(b) => b.map_or(J::Null, J::Bool),
        V::Strs(v) => v
            .as_ref()
            .map_or(J::Null, |v| J::Arr(v.iter().map(|s| J::str(s)).collect())),
        V::Rec(r) => r.as_ref().map_or(J::Null, |r| r.to_json(raw, false)),
        V::Recs(list) => list.as_ref().map_or(J::Null, |list| {
            let original = match raw {
                Some(J::Arr(a)) => Some(a),
                _ => None,
            };
            J::Arr(
                list.iter()
                    .enumerate()
                    .map(|(i, r)| r.to_json(original.and_then(|a| a.get(i)), false))
                    .collect(),
            )
        }),
    }
}

pub fn options_json(o: &Rec) -> J {
    o.to_json(Some(&J::Obj(o.present.clone())), true)
}

fn decode_rec(v: &J, schema: &'static Schema) -> Result<Rec, DErr> {
    let names: Vec<&str> = schema.fields.iter().map(|(n, _)| *n).collect();
    let mut r = Rec::new(schema);
    let mut c = Ctx::new(schema.st);
    if let Some(items) = object(v, schema.go_type)? {
        for (key, x) in items {
            let Some(f) = find(&names, key) else {
                c.unknown(key);
                continue;
            };
            let Some(i) = r.idx(f) else { continue };
            let k = schema.fields[i].1;
            let mut val = r.v[i].clone();
            match (&mut val, k) {
                (V::Str(s), _) => c.string(x, f, s),
                (V::Int(n), K::Dur) => c.duration(x, n)?,
                (V::Int(n), K::Int32) => c.int(x, f, 32, n),
                (V::Int(n), _) => c.int(x, f, 64, n),
                (V::Bool(b), _) => c.boolean(x, f, b),
                (V::OptBool(b), _) => c.opt_bool(x, f, b),
                (V::Strs(s), _) => c.strings(x, f, s),
                (V::Rec(slot), _) => {
                    *slot = match x {
                        J::Null => None,
                        _ => Some(Box::new(
                            decode_adaptive(x).map_err(|e| wrap(e, schema.st, f))?,
                        )),
                    }
                }
                (V::Recs(slot), _) => c.list(x, f, "[]option.DesyncStage", slot, decode_stage)?,
            }
            r.v[i] = val;
        }
    }
    c.finish()?;
    if let J::Obj(items) = v {
        for (k, x) in items {
            r.present.retain(|(p, _)| p != k);
            r.present.push((k.clone(), x.clone()));
        }
    }
    Ok(r)
}

fn first_null(r: &Rec) -> Option<&str> {
    r.present
        .iter()
        .find(|(_, x)| *x == J::Null)
        .map(|(k, _)| k.as_str())
}

pub fn decode_options(v: &J) -> Result<Rec, DErr> {
    let r = decode_rec(v, &OPTIONS)?;
    if !matches!(v, J::Obj(_)) {
        return Err(msg("desync options must be a JSON object"));
    }
    if let Some(k) = first_null(&r) {
        return Err(msg(format!("desync {k} cannot be null")));
    }
    Ok(r)
}

fn decode_adaptive(v: &J) -> Result<Rec, DErr> {
    let r = decode_rec(v, &ADAPTIVE)?;
    if let Some(k) = first_null(&r) {
        return Err(msg(format!("adaptive {k} cannot be null")));
    }
    Ok(r)
}

pub fn decode_stage(v: &J) -> Result<Rec, DErr> {
    let r = decode_rec(v, &STAGE)?;
    let J::Obj(items) = v else {
        return Err(msg("desync stage must be an object"));
    };
    let kind = r.s("kind");
    for (key, x) in items {
        if *x == J::Null {
            return Err(msg(format!("stage {key} cannot be null")));
        }
        if !stage_argument(kind, key) {
            return Err(msg(format!("{kind} does not support {key}")));
        }
    }
    validate_chain(std::slice::from_ref(&r)).map_err(DErr::Msg)?;
    Ok(r)
}

pub fn stage_argument(kind: &str, key: &str) -> bool {
    if !CHAIN_KINDS.contains(&kind) {
        return false;
    }
    match key {
        "kind" | "blob" | "repeats" | "tcp_seq" | "tcp_ack" | "tcp_ts" | "tcp_ts_up"
        | "tcp_md5" | "tcp_flags_set" | "tcp_flags_unset" | "badsum" | "ip_ttl" | "ip_autottl"
        | "ip_id" => true,
        "tls_mod" => kind == "fake" || kind == "multisplit",
        "pos" | "seqovl" => kind != "fake" && kind != "hostfakesplit",
        "host" | "midhost" | "disorder_after" => kind == "hostfakesplit",
        "nofake2" => matches!(kind, "hostfakesplit" | "fakedsplit" | "fakeddisorder"),
        "nodrop" => kind != "fake" && kind != "tcpseg",
        _ => false,
    }
}

fn atoi(s: &str) -> Option<i64> {
    s.parse::<i64>().ok()
}

fn digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

pub fn position(p: &str) -> bool {
    if p.as_bytes()
        .first()
        .is_some_and(|c| (b'1'..=b'9').contains(c))
        && digits(p)
    {
        return true;
    }
    ["sniext", "sni", "host", "midsld", "endhost", "extlen"]
        .iter()
        .any(|m| match p.strip_prefix(m) {
            Some("") => true,
            Some(rest) => rest.strip_prefix(['+', '-']).is_some_and(digits),
            None => false,
        })
}

fn stage_positions(spec: &str, tcp_range: bool) -> Result<(), String> {
    let parts: Vec<&str> = spec.split(',').collect();
    if spec.len() > 1024 || parts.len() > 16 || (tcp_range && parts.len() != 2) {
        return Err("invalid pos list or tcpseg range".into());
    }
    for (i, part) in parts.iter().enumerate() {
        if tcp_range && i == 0 && *part == "0" {
            continue;
        }
        if !position(part) {
            return Err(format!("unsupported pos {}", go_quote(part)));
        }
        if let Some(n) = atoi(part) {
            if !(1..=65535).contains(&n) {
                return Err("pos outside payload bounds".into());
            }
        } else if let Some(off) = part.find(['+', '-']) {
            if !atoi(&part[off..]).is_some_and(|n| (-65535..=65535).contains(&n)) {
                return Err("pos offset outside payload bounds".into());
            }
        } else if part.as_bytes()[0].is_ascii_digit() {
            return Err("pos outside payload bounds".into());
        }
    }
    Ok(())
}

fn auto_ttl(spec: &str) -> Result<(), String> {
    let shape = || {
        let (delta, range) = spec.split_once(',')?;
        let (min, max) = range.split_once('-')?;
        let ok = digits(delta.strip_prefix('-').unwrap_or(delta)) && digits(min) && digits(max);
        ok.then_some((delta, min, max))
    };
    let Some((delta, min, max)) = shape() else {
        return Err("ip_autottl must be delta,min-max".into());
    };
    match (atoi(delta), atoi(min), atoi(max)) {
        (Some(d), Some(lo), Some(hi))
            if (-255..=255).contains(&d) && lo >= 1 && hi <= 255 && lo <= hi =>
        {
            Ok(())
        }
        _ => Err("ip_autottl outside TTL bounds".into()),
    }
}

fn validate_stage(s: &Rec) -> Result<(), String> {
    let kind = s.s("kind");
    if !CHAIN_KINDS.contains(&kind) {
        return Err(format!("unsupported kind {}", go_quote(kind)));
    }
    for ((name, _), v) in s.schema.fields.iter().zip(&s.v).skip(1) {
        if !v.is_zero() && !stage_argument(kind, name) {
            return Err(format!("{kind} does not support {name}"));
        }
    }
    let blob = s.s("blob");
    if !["", "fake_default_tls", "reasm_data", "0x00000000"].contains(&blob) {
        return Err(format!("unsupported blob {}", go_quote(blob)));
    }
    if kind == "fake" && blob.is_empty() {
        return Err("fake requires blob".into());
    }
    let pos = s.s("pos");
    if kind != "fake" && kind != "hostfakesplit" && pos.is_empty() {
        return Err(format!("{kind} requires pos"));
    }
    if !pos.is_empty() {
        stage_positions(pos, kind == "tcpseg")?;
    }
    let midhost = s.s("midhost");
    if !midhost.is_empty() {
        if midhost.contains(',') {
            return Err("midhost requires one marker".into());
        }
        stage_positions(midhost, false)?;
    }
    let host = s.s("host");
    if !host.is_empty() && !valid_host(host) {
        return Err(format!("invalid host {}", go_quote(host)));
    }
    let tls_mod = s.s("tls_mod");
    if !tls_mod.is_empty() {
        if blob != "fake_default_tls" && blob != "reasm_data" {
            return Err("tls_mod requires a TLS blob".into());
        }
        let mut seen: Vec<&str> = Vec::new();
        for m in tls_mod.split(',') {
            let key = if let Some(sni) = m.strip_prefix("sni=") {
                if !valid_host(sni) {
                    return Err("invalid tls_mod SNI".into());
                }
                "sni"
            } else if ["rnd", "dupsid", "padencap"].contains(&m) {
                m
            } else {
                return Err(format!("unsupported tls_mod {}", go_quote(m)));
            };
            if seen.contains(&key) {
                return Err(format!("duplicate tls_mod {}", go_quote(key)));
            }
            seen.push(key);
        }
    }
    if !(0..=65535).contains(&s.i("seqovl"))
        || !(0..=16).contains(&s.i("repeats"))
        || !(0..=255).contains(&s.i("ip_ttl"))
    {
        return Err("stage numeric parameter outside bounds".into());
    }
    if !s.s("ip_autottl").is_empty() {
        auto_ttl(s.s("ip_autottl"))?;
    }
    let ip_id = s.s("ip_id");
    if !ip_id.is_empty() && ip_id != "rnd" {
        return Err(format!("unsupported ip_id {}", go_quote(ip_id)));
    }
    let mut flags: Vec<&str> = Vec::new();
    for list in [s.s("tcp_flags_set"), s.s("tcp_flags_unset")] {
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

pub fn validate_chain(chain: &[Rec]) -> Result<(), String> {
    if chain.is_empty() || chain.len() > 8 {
        return Err("chain must contain 1..8 stages".into());
    }
    for (i, s) in chain.iter().enumerate() {
        validate_stage(s).map_err(|e| format!("chain stage {}: {e}", i + 1))?;
    }
    Ok(())
}

pub fn parse_udp_range(s: &str) -> Result<(i64, i64), String> {
    let p: Vec<&str> = s.split(':').collect();
    if p.len() != 2 {
        return Err("udp_out_range must be start:end (inclusive, 1-based)".into());
    }
    match (atoi(p[0]), atoi(p[1])) {
        (Some(a), Some(b)) if a >= 1 && b >= a && b <= 1024 => Ok((a, b)),
        _ => Err("udp_out_range requires 1 <= start <= end <= 1024".into()),
    }
}

fn merge(base: &mut Rec, src: &Rec) {
    for (i, (name, _)) in src.schema.fields.iter().enumerate() {
        if src.explicit(name) || !src.v[i].is_zero() {
            base.v[i] = src.v[i].clone();
        }
    }
}

pub fn normalize(o: Rec, zapret: impl Fn(&str) -> Option<Vec<Rec>>) -> Result<Rec, String> {
    let imported = if o.s("strategy").is_empty() {
        None
    } else {
        Some(super::parse_strategy(o.s("strategy")).map_err(|e| e.to_string())?)
    };
    let mut preset = o.s("preset").to_string();
    if !o.explicit("preset") && preset.is_empty() {
        preset = imported
            .as_ref()
            .map(|i| i.s("preset").to_string())
            .unwrap_or_default();
    }
    let mut base = Rec::new(&OPTIONS);
    base.set_s("mode", "split");
    base.set_s("split_pos", "midsld");
    base.set_s("udp_mode", "none");
    match preset.as_str() {
        "" | "custom" => {}
        "auto" => base.set("auto_tune", V::OptBool(Some(true))),
        "split" | "disorder" | "tlsrec" | "fake" | "fake_split" | "oob" => {
            base.set_s("mode", &preset)
        }
        "GT1" | "GT2" | "GT3" | "GT4" => {
            let n = i64::from(preset.as_bytes()[2] - b'0');
            base.set_s("mode", "none");
            base.set_s("udp_mode", "auto");
            base.set("udp_repeats", V::Int(n));
            base.set_s("udp_out_range", &format!("1:{n}"));
        }
        name => {
            let Some(chain) = zapret(name) else {
                return Err(format!("unknown desync preset {}", go_quote(name)));
            };
            base.set_s("mode", "chain");
            base.set_s("split_pos", "");
            base.set("chain", V::Recs(Some(chain)));
        }
    }
    let mut presence: Vec<(String, J)> = Vec::new();
    let mut absorb = |src: &[(String, J)]| {
        for (k, v) in src {
            presence.retain(|(p, _)| p != k);
            presence.push((k.clone(), v.clone()));
        }
    };
    if let Some(imp) = &imported {
        merge(&mut base, imp);
        absorb(&imp.present);
    }
    merge(&mut base, &o);
    absorb(&o.present);
    base.set_s("strategy", "");
    base.present = presence;
    let has = |base: &Rec, k: &str| base.explicit(k);
    let imported_split = imported
        .as_ref()
        .is_some_and(|i| !i.s("split_pos").is_empty());
    if base.s("mode") == "chain"
        && !has(&base, "split_pos")
        && o.s("split_pos").is_empty()
        && !imported_split
    {
        base.set_s("split_pos", "");
    }
    let mode = base.s("mode").to_string();
    let fake = FAKE_MODES.contains(&mode.as_str());
    let fake_or_oob = mode == "fake" || mode == "oob";
    if has(&base, "split_pos")
        && !base.s("split_pos").is_empty()
        && (mode == "none"
            || (fake_or_oob
                && base.i("ipfrag") == 0
                && base.i("seqovl") == 0
                && base.i("wsize") == 0
                && !base.b("tlsrec_first")))
    {
        return Err(format!(
            "split_pos has no effect in mode {mode} without real-segment transformation"
        ));
    }
    if (mode == "none" || (fake_or_oob && !base.b("tlsrec_first"))) && !has(&base, "split_pos") {
        base.set_s("split_pos", "");
    }
    if fake {
        if base.i("fake_delay") == 0 && !has(&base, "fake_delay") {
            base.set("fake_delay", V::Int(base.i("delay")));
        }
        if base.i("repeats") == 0 && !has(&base, "repeats") {
            base.set("repeats", V::Int(1));
        }
        if base.i("ttl") == 0 && !has(&base, "ttl") {
            base.set("ttl", V::Int(3));
        }
        if base.s("fooling").is_empty() && !has(&base, "fooling") {
            base.set_s("fooling", "badseq");
        }
    }
    let udp = base.s("udp_mode") != "none";
    if udp {
        if base.i("udp_ttl") == 0 && !has(&base, "udp_ttl") {
            base.set("udp_ttl", V::Int(3));
        }
        if base.i("udp_repeats") == 0 && !has(&base, "udp_repeats") {
            base.set("udp_repeats", V::Int(1));
        }
        if base.s("udp_out_range").is_empty() {
            base.set_s("udp_out_range", "1:1");
        }
        if !has(&base, "udp_keep_socket") {
            base.set("udp_keep_socket", V::Bool(true));
        }
    }
    if !MODES.contains(&mode.as_str()) {
        return Err(format!("unknown desync mode {}", go_quote(&mode)));
    }
    let split_pos = base.s("split_pos").to_string();
    let positions: Vec<&str> = split_pos.split(',').collect();
    if positions.len() > 16 {
        return Err("split_pos: at most 16 positions".into());
    }
    let empty_ok = mode == "chain" || mode == "none" || (fake_or_oob && !base.b("tlsrec_first"));
    for p in &positions {
        if !(position(p) || p.is_empty() && empty_ok) {
            return Err(format!("invalid split_pos {}", go_quote(p)));
        }
    }
    let (repeats, udp_repeats) = (base.i("repeats"), base.i("udp_repeats"));
    if !(0..=16).contains(&repeats)
        || (fake && repeats == 0)
        || !(0..=16).contains(&udp_repeats)
        || (udp && udp_repeats == 0)
    {
        return Err("repeats and udp_repeats must be 1..16".into());
    }
    let (ttl, udp_ttl) = (base.i("ttl"), base.i("udp_ttl"));
    if (has(&base, "ttl") && ttl == 0)
        || (has(&base, "udp_ttl") && udp_ttl == 0)
        || !(0..=255).contains(&ttl)
        || !(0..=255).contains(&udp_ttl)
        || (fake && ttl == 0)
        || (udp && udp_ttl == 0)
    {
        return Err("ttl and udp_ttl must be 1..255".into());
    }
    if !(0..=SECOND).contains(&base.i("delay")) {
        return Err("delay must be 0..1s".into());
    }
    let quic_repeats = base.i("quic_repeats");
    if !(0..=16).contains(&quic_repeats) {
        return Err("quic_repeats must be 0..16 (0 inherits udp_repeats)".into());
    }
    let udp_mode = base.s("udp_mode").to_string();
    if udp_mode == "quic" || udp_mode == "auto" {
        let on = base.ob("quic_desync").unwrap_or(true);
        base.set("quic_desync", V::OptBool(Some(on)));
        if !on && quic_repeats > 0 {
            return Err("quic_repeats requires quic_desync=true".into());
        }
        if !on && udp_mode == "quic" && base.i("udplen") > 0 {
            return Err("udplen requires quic_desync=true for udp_mode=quic".into());
        }
    } else if base.ob("quic_desync").is_some() || quic_repeats != 0 {
        return Err("QUIC options require udp_mode=quic or auto".into());
    }
    if !["none", "quic", "stun", "auto"].contains(&udp_mode.as_str()) {
        return Err(format!("unknown udp_mode {}", go_quote(&udp_mode)));
    }
    for key in ["fake_payload", "udp_fake_payload", "syndata"] {
        let value = base.s(key);
        if !value.is_empty() && !b64(value).is_ok_and(|b| !b.is_empty() && b.len() <= 65507) {
            return Err(format!("{key}: expected base64 payload of 1..65507 bytes"));
        }
    }
    let pool = base.strs("fake_sni_pool").unwrap_or(&[]);
    if pool.len() > 64 {
        return Err("fake_sni_pool: at most 64 names".into());
    }
    let names = [base.s("fake_sni"), base.s("fake_host")]
        .into_iter()
        .chain(pool.iter().map(String::as_str));
    for s in names {
        if s.len() > 253 || s.contains(['\r', '\n', '\0', ' ', '\t']) {
            return Err(format!("invalid fake hostname {}", go_quote(s)));
        }
    }
    let range = base.s("udp_out_range");
    if !range.is_empty() {
        parse_udp_range(range)?;
    }
    let within = |k: &str, hi: i64| (0..=hi).contains(&base.i(k));
    if !within("seqovl", 65535)
        || !within("ipfrag", 65535)
        || !within("wsize", 65535)
        || !within("wscale", 14)
        || !within("udplen", 65507)
    {
        return Err("desync numeric parameter outside bounds".into());
    }
    if !FOOLING.contains(&base.s("fooling")) {
        return Err(format!("unknown fooling {}", go_quote(base.s("fooling"))));
    }
    let auto_tune = base.ob("auto_tune");
    if auto_tune == Some(false) && base.rec("adaptive").is_some() {
        return Err("adaptive conflicts with auto_tune=false".into());
    }
    if base.rec("adaptive").is_some() && auto_tune != Some(true) {
        return Err("adaptive requires auto_tune=true or preset=auto".into());
    }
    if auto_tune == Some(true) {
        let a = adaptive_defaults(
            base.rec("adaptive")
                .cloned()
                .unwrap_or_else(|| Rec::new(&ADAPTIVE)),
        )?;
        base.set("adaptive", V::Rec(Some(Box::new(a))));
    }
    validate_extensions(&base)?;
    Ok(base)
}

fn adaptive_defaults(mut a: Rec) -> Result<Rec, String> {
    for key in [
        "max_attempts",
        "max_concurrent",
        "max_entries",
        "ttl",
        "timeout",
        "max_buffer",
    ] {
        if a.explicit(key) && a.i(key) == 0 {
            return Err(format!("adaptive {key} must be positive"));
        }
    }
    for (key, d) in [
        ("max_attempts", 3),
        ("max_concurrent", 2),
        ("max_entries", 1024),
        ("ttl", 24 * 3600 * SECOND),
        ("timeout", 10 * SECOND),
        ("max_buffer", 32768),
    ] {
        if a.i(key) == 0 {
            a.set(key, V::Int(d));
        }
    }
    let ok = (1..=8).contains(&a.i("max_attempts"))
        && (1..=16).contains(&a.i("max_concurrent"))
        && (16..=16384).contains(&a.i("max_entries"))
        && (60 * SECOND..=7 * 24 * 3600 * SECOND).contains(&a.i("ttl"))
        && (SECOND..=60 * SECOND).contains(&a.i("timeout"))
        && (512..=65536).contains(&a.i("max_buffer"))
        && a.s("network_id").len() <= 256;
    if !ok {
        return Err("adaptive limits out of bounds".into());
    }
    Ok(a)
}

pub fn validate_extensions(o: &Rec) -> Result<(), String> {
    let mode = o.s("mode");
    if mode == "chain" {
        validate_chain(o.recs("chain").unwrap_or(&[]))?;
        let standalone = [
            "split_pos",
            "tlsrec_pos",
            "segment_order",
            "http_mod",
            "hostfake_mode",
            "fake_placement",
            "fake_delay",
            "fake_tls_random",
            "fake_tls_size",
            "fake_tls_template",
            "fake_sni",
            "fake_host",
            "fake_payload",
            "repeats",
            "ttl",
            "fooling",
            "tlsrec_first",
            "seqovl",
            "autottl",
            "ipfrag",
            "syndata",
            "wsize",
            "wscale",
        ];
        if standalone.iter().any(|k| o.nonzero(k))
            || !o.strs("fake_sni_pool").unwrap_or(&[]).is_empty()
            || o.explicit("wscale")
        {
            return Err(
                "chain conflicts with standalone TCP transformations; configure them per stage"
                    .into(),
            );
        }
    } else if o.recs("chain").is_some() || o.explicit("chain") {
        return Err("chain requires mode=chain".into());
    }
    let tlsrec_first = o.b("tlsrec_first");
    let mut record = o.s("tlsrec_pos");
    if record.is_empty() && (mode == "tlsrec" || tlsrec_first) {
        record = o.s("split_pos");
    }
    for p in record.split(',') {
        if atoi(p).is_some_and(|n| n <= 5) {
            return Err(format!(
                "TLS record split {} is inside the first record header or at its payload boundary",
                go_quote(p)
            ));
        }
    }
    for key in ["tlsrec_pos", "quic_split_pos"] {
        let spec = o.s(key);
        if spec.is_empty() {
            continue;
        }
        if spec.len() > 1024 || spec.matches(',').count() >= 16 {
            return Err(format!("{key} supports at most 16 bounded markers"));
        }
        if let Some(p) = spec.split(',').find(|p| !position(p)) {
            return Err(format!("invalid {key} {}", go_quote(p)));
        }
    }
    if !o.s("tlsrec_pos").is_empty() && mode != "tlsrec" && !tlsrec_first {
        return Err("tlsrec_pos requires mode=tlsrec or tlsrec_first=true".into());
    }
    for key in ["segment_order", "quic_order"] {
        let spec = o.s(key);
        if ["", "forward", "reverse", "sni_last"].contains(&spec) {
            continue;
        }
        let parts: Vec<&str> = spec.split(',').collect();
        if parts.len() > 17 {
            return Err(format!("{key} supports at most 17 segments"));
        }
        let mut seen = Vec::new();
        for p in &parts {
            match atoi(p) {
                Some(n) if n >= 1 && n as usize <= parts.len() && !seen.contains(&n) => {
                    seen.push(n)
                }
                _ => {
                    return Err(format!(
                        "{key} must be forward, reverse, sni_last, or a one-based permutation"
                    ));
                }
            }
        }
    }
    if !o.s("segment_order").is_empty() && ["none", "", "fake", "oob", "tlsrec"].contains(&mode) {
        return Err("segment_order requires a TCP segmentation mode".into());
    }
    let fake = FAKE_MODES.contains(&mode);
    let placement = o.s("fake_placement");
    if !["", "before", "between", "before_between"].contains(&placement) {
        return Err("fake_placement must be before, between, or before_between".into());
    }
    if !(0..=SECOND).contains(&o.i("fake_delay")) {
        return Err("fake_delay must be 0..1s".into());
    }
    let template = o.s("fake_tls_template");
    if !["", "original", "compact"].contains(&template) {
        return Err("fake_tls_template must be original or compact".into());
    }
    if !(0..=60000).contains(&o.i("fake_tls_size")) {
        return Err("fake_tls_size must be 0..60000".into());
    }
    let fake_tls = o.b("fake_tls_random") || o.i("fake_tls_size") != 0 || !template.is_empty();
    if !fake && (!placement.is_empty() || o.i("fake_delay") != 0 || fake_tls) {
        return Err("fake placement, delay and TLS transformations require a fake mode".into());
    }
    if (placement == "between" || placement == "before_between")
        && (mode == "fake" || mode == "oob")
    {
        return Err("interleaved fake placement requires a TCP segmentation mode".into());
    }
    let hostfake = o.s("hostfake_mode");
    if !["", "legacy", "replace"].contains(&hostfake)
        || (!hostfake.is_empty() && mode != "hostfakesplit")
    {
        return Err("hostfake_mode requires hostfakesplit and must be legacy or replace".into());
    }
    if hostfake == "replace" && (!o.s("fake_payload").is_empty() || fake_tls) {
        return Err(
            "hostfake_mode=replace requires a length-preserving generated host decoy".into(),
        );
    }
    let http_mod = o.s("http_mod");
    if !http_mod.is_empty() {
        let mut seen = Vec::new();
        for m in http_mod.split(',') {
            if !["hcsmix", "dcsmix", "rmspace"].contains(&m) || seen.contains(&m) {
                return Err("http_mod requires unique hcsmix, dcsmix, rmspace tokens".into());
            }
            seen.push(m);
        }
    }
    if !o.s("quic_split_pos").is_empty() || !o.s("quic_order").is_empty() {
        let udp_mode = o.s("udp_mode");
        if udp_mode != "quic" && udp_mode != "auto" {
            return Err("QUIC CRYPTO transformations require udp_mode=quic or auto".into());
        }
        if o.ob("quic_desync") == Some(false) {
            return Err("QUIC CRYPTO transformations require quic_desync=true".into());
        }
        if !o.s("quic_order").is_empty() && o.s("quic_split_pos").is_empty() {
            return Err("quic_order requires quic_split_pos".into());
        }
    }
    Ok(())
}

pub fn raw_mode(mode: &str) -> bool {
    matches!(
        mode,
        "disorder"
            | "fake"
            | "fake_split"
            | "oob"
            | "fake_disorder"
            | "multi_disorder"
            | "disoob"
            | "hostfakesplit"
            | "chain"
    )
}

fn split_markers(spec: &str) -> Result<(), String> {
    if spec.len() > 1024 || spec.matches(',').count() >= 16 {
        return Err("desync: split_pos supports at most16 bounded markers".into());
    }
    if spec.is_empty() {
        return Ok(());
    }
    for s in spec.split(',') {
        let s = s.trim();
        if let Some(n) = atoi(s) {
            if n <= 0 {
                return Err("desync: numeric split positions must be positive".into());
            }
            continue;
        }
        let mut base = s;
        if let Some(i) = s
            .char_indices()
            .skip(1)
            .find(|(_, c)| *c == '+' || *c == '-')
            .map(|(i, _)| i)
        {
            base = &s[..i];
            if atoi(&s[i..]).is_none() {
                return Err(format!("desync: invalid split offset {}", go_quote(s)));
            }
        }
        if !["sni", "host", "midsld", "endhost", "sniext", "extlen"].contains(&base) {
            return Err(format!("desync: invalid split marker {}", go_quote(s)));
        }
    }
    Ok(())
}

pub fn validate_engine(o: &Rec) -> Result<(), String> {
    validate_extensions(o)?;
    let mode = o.s("mode");
    if !MODES.contains(&mode) && !mode.is_empty() {
        return Err(format!("desync: unknown mode {}", go_quote(mode)));
    }
    let wscale = o.i("wscale");
    if !(0..=14).contains(&wscale) {
        return Err("desync: wscale must be 0..14".into());
    }
    if o.i("wsize") > 0 && wscale > 0 {
        return Err("desync: an exact small wsize and a positive wscale cannot share Linux TCP_WINDOW_CLAMP; use either parameter".into());
    }
    let syndata = o.s("syndata");
    if !syndata.is_empty() && !b64(syndata).is_ok_and(|p| (1..=1200).contains(&p.len())) {
        return Err("desync: syndata requires a base64 fake SYN payload of 1..1200 bytes".into());
    }
    let linux = cfg!(target_os = "linux");
    if !o.b("udp_keep_socket") && o.explicit("udp_keep_socket") && !linux {
        return Err("desync: udp_keep_socket=false requires Linux raw UDP with CAP_NET_RAW".into());
    }
    let fake = FAKE_MODES.contains(&mode);
    let none = mode == "none" || mode.is_empty();
    if !fake && o.i("repeats") > 1 {
        return Err("desync: repeats>1 requires a fake mode".into());
    }
    if none && o.i("delay") > 0 {
        return Err("desync: delay requires an enabled TCP mode".into());
    }
    if !(0..=64).contains(&o.i("repeats")) || !(0..=64).contains(&o.i("udp_repeats")) {
        return Err("desync: repeats must be between 0 and 64".into());
    }
    if !(0..=255).contains(&o.i("ttl")) || !(0..=255).contains(&o.i("udp_ttl")) {
        return Err("desync: TTL must be between 0 and 255".into());
    }
    if !(0..=65535).contains(&o.i("wsize")) {
        return Err("desync: wsize must be between 0 and 65535".into());
    }
    if !(0..=4096).contains(&o.i("seqovl")) {
        return Err("desync: seqovl must be between 0 and 4096".into());
    }
    let ipfrag = o.i("ipfrag");
    if ipfrag != 0 && (!(8..=65512).contains(&ipfrag) || ipfrag % 8 != 0) {
        return Err("desync: ipfrag must be a multiple of 8 between 8 and 65512".into());
    }
    if !(0..=10 * SECOND).contains(&o.i("delay")) {
        return Err("desync: delay must be between 0 and 10s".into());
    }
    let raw_tcp = ["segment_order", "ipfrag", "seqovl", "wsize", "autottl"]
        .iter()
        .any(|k| o.nonzero(k));
    if (raw_mode(mode) || raw_tcp) && !linux {
        return Err(format!(
            "desync: mode {mode} and raw TCP options require Linux with CAP_NET_RAW and CAP_NET_ADMIN"
        ));
    }
    if none && (ipfrag != 0 || o.i("seqovl") != 0 || o.i("wsize") != 0 || o.b("tlsrec_first")) {
        return Err("desync: TCP transformation options require an enabled TCP mode".into());
    }
    let pool = o.strs("fake_sni_pool").unwrap_or(&[]);
    if !fake
        && (!o.s("fake_sni").is_empty()
            || !o.s("fake_host").is_empty()
            || !o.s("fake_payload").is_empty()
            || !pool.is_empty()
            || !o.s("fooling").is_empty()
            || (o.i("ttl") != 0 && syndata.is_empty())
            || o.b("autottl"))
    {
        return Err("desync: fake payload, fooling and TTL options require a fake mode".into());
    }
    if pool.len() > 64 {
        return Err("desync: fake_sni_pool supports at most64 names".into());
    }
    if pool.iter().any(String::is_empty) {
        return Err("desync: fake_sni_pool contains empty hostname".into());
    }
    let names = pool
        .iter()
        .map(String::as_str)
        .chain([o.s("fake_sni"), o.s("fake_host")]);
    for s in names {
        if s.len() > 253 || s.contains(['\0', '\r', '\n']) {
            return Err("desync: invalid fake hostname".into());
        }
    }
    for (name, limit) in [("fake_payload", 60000usize), ("udp_fake_payload", 65507)] {
        let value = o.s(name);
        if value.is_empty() {
            continue;
        }
        if value.len() > limit.div_ceil(3) * 4 {
            return Err(format!("desync: {name} exceeds {limit} bytes"));
        }
        if !b64(value).is_ok_and(|d| !d.is_empty() && d.len() <= limit) {
            return Err(format!("desync: {name} must contain 1..{limit} bytes"));
        }
    }
    let fooling = o.s("fooling");
    if !FOOLING.contains(&fooling) {
        return Err(format!("desync: unsupported fooling {}", go_quote(fooling)));
    }
    split_markers(o.s("split_pos"))?;
    let udp_mode = o.s("udp_mode");
    if !["", "none", "quic", "stun", "auto"].contains(&udp_mode) {
        return Err(format!(
            "desync: unsupported udp_mode {}",
            go_quote(udp_mode)
        ));
    }
    let udplen = o.i("udplen");
    if (udp_mode.is_empty() || udp_mode == "none")
        && (!o.s("udp_fake_payload").is_empty()
            || o.i("udp_ttl") != 0
            || o.i("udp_repeats") != 0
            || !o.s("udp_out_range").is_empty()
            || udplen != 0)
    {
        return Err("desync: UDP options require udp_mode".into());
    }
    let quic_repeats = o.i("quic_repeats");
    if !(0..=16).contains(&quic_repeats) {
        return Err("desync: quic_repeats must be 0..16".into());
    }
    let quic = udp_mode == "quic" || udp_mode == "auto";
    if (o.ob("quic_desync").is_some() || quic_repeats != 0) && !quic {
        return Err("desync: QUIC options require udp_mode quic or auto".into());
    }
    if o.ob("quic_desync") == Some(false) {
        if quic_repeats > 0 {
            return Err("desync: quic_repeats conflicts with quic_desync=false".into());
        }
        if udp_mode == "quic" && udplen > 0 {
            return Err("desync: udplen conflicts with quic_desync=false in quic-only mode".into());
        }
    }
    if !(0..=64000).contains(&udplen) {
        return Err("desync: udplen must be 0..64000".into());
    }
    if udplen != 0 && udp_mode == "stun" && (udplen < 4 || udplen % 4 != 0) {
        return Err("desync: STUN udplen must be a positive multiple of4".into());
    }
    packet_range(o.s("udp_out_range")).map(|_| ())
}

pub fn packet_range(spec: &str) -> Result<(u64, u64), String> {
    if spec.is_empty() {
        return Ok((1, 1));
    }
    let Some((a, b)) = spec.split_once(':') else {
        return Err("desync: udp_out_range must be start:end inclusive".into());
    };
    let unsigned = |s: &str| digits(s).then(|| s.parse::<u64>().ok()).flatten();
    match (unsigned(a), unsigned(b)) {
        (Some(start), Some(end)) if start >= 1 && end >= start && end <= 1_000_000 => {
            Ok((start, end))
        }
        _ => Err(format!("desync: invalid udp_out_range {}", go_quote(spec))),
    }
}
