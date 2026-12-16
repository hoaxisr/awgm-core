use std::collections::HashMap;

use anyhow::{Result, bail};
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Value};

use crate::config::{StringOrVec, TlsConfig, TransportConfig};

pub const MAX_XHTTP_PADDING_BYTES: i32 = 65_536;
pub const MAX_XHTTP_SESSION_ID_LEN: i32 = 256;
pub const MAX_XHTTP_SESSION_ID_TABLE_LEN: usize = 256;
pub const MAX_XHTTP_XMUX_CONNECTIONS: i32 = 64;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct XrayRange {
    pub from: i32,
    pub to: i32,
}

impl XrayRange {
    fn from_value(v: &Value) -> Result<Self, String> {
        match v {
            Value::Null => Ok(Self::default()),
            Value::Number(n) => {
                let Some(i) = n.as_i64().and_then(|x| i32::try_from(x).ok()) else {
                    return Err(format!("invalid range number: {v}"));
                };
                Ok(Self { from: i, to: i })
            }
            Value::String(s) => {
                let s = s.trim();
                if s.is_empty() {
                    return Ok(Self::default());
                }
                if let Ok(i) = s.parse::<i32>() {
                    return Ok(Self { from: i, to: i });
                }
                let Some(dash) = s.get(1..).and_then(|rest| rest.find('-')).map(|i| i + 1) else {
                    return Err(format!("invalid range: {s}"));
                };
                let from: i32 = s[..dash]
                    .trim()
                    .parse()
                    .map_err(|e| format!("invalid range '{s}': {e}"))?;
                let to: i32 = s[dash + 1..]
                    .trim()
                    .parse()
                    .map_err(|e| format!("invalid range '{s}': {e}"))?;
                if from > to {
                    return Err(format!("invalid range '{s}': from > to"));
                }
                Ok(Self { from, to })
            }
            Value::Object(m) => {
                let get_i32 = |k: &str| -> Result<i32, String> {
                    match m.get(k) {
                        None | Some(Value::Null) => Ok(0),
                        Some(val) => val
                            .as_i64()
                            .and_then(|x| i32::try_from(x).ok())
                            .ok_or_else(|| format!("invalid range.{k}: {val}")),
                    }
                };
                let from = get_i32("from")?;
                let to = get_i32("to")?;
                if from > to {
                    return Err(format!("invalid range: from ({from}) > to ({to})"));
                }
                Ok(Self { from, to })
            }
            _ => Err(format!("invalid range: {v}")),
        }
    }
}

impl<'de> Deserialize<'de> for XrayRange {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Self::from_value(&Value::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct XhttpXmux {
    pub max_concurrency: XrayRange,
    pub max_connections: XrayRange,
    pub c_max_reuse_times: XrayRange,
    pub h_max_request_times: XrayRange,
    pub h_max_reusable_secs: XrayRange,
    pub h_keep_alive_period: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct XhttpBase {
    pub host: String,
    pub path: String,
    pub headers: HashMap<String, String>,
    pub domain_strategy: String,
    pub x_padding_bytes: XrayRange,
    pub no_grpc_header: bool,
    pub no_sse_header: bool,
    pub sc_max_each_post_bytes: Option<XrayRange>,
    pub sc_min_posts_interval_ms: Option<XrayRange>,
    pub sc_max_buffered_posts: i64,
    pub sc_stream_up_server_secs: Option<XrayRange>,
    pub server_max_header_bytes: i64,
    pub trusted_x_forwarded_for: StringOrVec,
    pub xmux: Option<XhttpXmux>,
    pub x_padding_obfs_mode: bool,
    pub x_padding_key: String,
    pub x_padding_header: String,
    pub x_padding_placement: String,
    pub x_padding_method: String,
    pub uplink_http_method: String,
    pub session_placement: String,
    pub session_key: String,
    pub seq_placement: String,
    pub seq_key: String,
    pub uplink_data_placement: String,
    pub uplink_data_key: String,
    pub uplink_chunk_size: Option<XrayRange>,
    pub session_id_table: String,
    pub session_id_length: XrayRange,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct XhttpDownloadTarget {
    pub server: Option<String>,
    pub server_port: Option<u16>,
    pub tls: Option<TlsConfig>,
    pub detour: Option<String>,
}

#[derive(Debug, Clone)]
pub struct XhttpDownload {
    pub base: XhttpBase,
    pub target: XhttpDownloadTarget,
}

#[derive(Debug, Clone)]
pub struct XhttpOptions {
    pub mode: String,
    pub base: XhttpBase,
    pub download: Option<XhttpDownload>,
}

const SESSION_ID_TABLES: &[(&str, &str)] = &[
    ("ALPHABET", "ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
    (
        "Alphabet",
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
    ),
    ("BASE36", "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
    (
        "Base62",
        "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
    ),
    ("HEX", "0123456789ABCDEF"),
    ("alphabet", "abcdefghijklmnopqrstuvwxyz"),
    ("base36", "0123456789abcdefghijklmnopqrstuvwxyz"),
    ("hex", "0123456789abcdef"),
    ("number", "0123456789"),
];

fn parse<T: for<'de> Deserialize<'de>>(v: &Value) -> Result<T> {
    Ok(T::deserialize(v)?)
}

fn transport_object(tr: &TransportConfig) -> Result<Value> {
    let mut m: Map<String, Value> = tr.rest.clone();
    if let Some(h) = tr.host.0.first() {
        m.insert("host".into(), Value::String(h.clone()));
    }
    if let Some(p) = &tr.path {
        m.insert("path".into(), Value::String(p.clone()));
    }
    if !tr.headers.is_empty() {
        let mut h = Map::new();
        for (k, v) in &tr.headers {
            let [one] = v.0.as_slice() else {
                bail!("headers.{k}: cannot unmarshal array into a string");
            };
            h.insert(k.clone(), Value::String(one.clone()));
        }
        m.insert("headers".into(), Value::Object(h));
    }
    Ok(Value::Object(m))
}

impl XhttpOptions {
    pub fn from_transport(tr: &TransportConfig) -> Result<Self> {
        let mode = match tr.mode.as_deref().unwrap_or("") {
            "" => "auto".to_string(),
            m @ ("auto" | "packet-up" | "stream-up" | "stream-one") => m.to_string(),
            m => bail!("unsupported mode: {m}"),
        };
        let mut base: XhttpBase = parse(&transport_object(tr)?)?;
        check_base(&mode, &mut base)?;
        let download = match tr.rest.get("download") {
            None | Some(Value::Null) => None,
            Some(Value::Object(m)) if m.is_empty() => None,
            Some(v) => {
                if mode == "stream-one" {
                    bail!(r#"can not use "download" in "stream-one" mode"#);
                }
                let mut base: XhttpBase = parse(v)?;
                check_base(&mode, &mut base)?;
                Some(XhttpDownload {
                    base,
                    target: parse(v)?,
                })
            }
        };
        Ok(Self {
            mode,
            base,
            download,
        })
    }
}

fn one_of(field: &mut String, default: &str, allowed: &[&str], what: &str) -> Result<()> {
    if field.is_empty() {
        *field = default.to_string();
    } else if !allowed.contains(&field.as_str()) {
        bail!("unsupported {what}: {field}");
    }
    Ok(())
}

fn default_key(key: &mut String, placement: &str, cookie_query: &str, header: &str) {
    if placement != "path" && key.is_empty() {
        match placement {
            "cookie" | "query" => *key = cookie_query.to_string(),
            "header" => *key = header.to_string(),
            _ => {}
        }
    }
}

fn check_base(mode: &str, o: &mut XhttpBase) -> Result<()> {
    if o.headers.keys().any(|k| k.eq_ignore_ascii_case("host")) {
        bail!(r#""headers" can't contain "host""#);
    }
    if o.x_padding_bytes != XrayRange::default()
        && (o.x_padding_bytes.from <= 0 || o.x_padding_bytes.to <= 0)
    {
        bail!("x_padding_bytes cannot be disabled");
    }
    if o.x_padding_bytes.to > MAX_XHTTP_PADDING_BYTES {
        bail!("x_padding_bytes exceeds maximum ({MAX_XHTTP_PADDING_BYTES})");
    }
    if o.x_padding_key.is_empty() {
        o.x_padding_key = "x_padding".into();
    }
    if o.x_padding_header.is_empty() {
        o.x_padding_header = "X-Padding".into();
    }
    one_of(
        &mut o.x_padding_placement,
        "queryInHeader",
        &["cookie", "header", "query", "queryInHeader"],
        "padding placement",
    )?;
    one_of(
        &mut o.x_padding_method,
        "repeat-x",
        &["repeat-x", "tokenish"],
        "padding method",
    )?;
    match o.uplink_data_placement.as_str() {
        "" => o.uplink_data_placement = "auto".into(),
        "auto" | "body" => {}
        "cookie" | "header" => {
            if mode != "packet-up" {
                bail!(
                    "UplinkDataPlacement can be {} only in packet-up mode",
                    o.uplink_data_placement
                );
            }
        }
        p => bail!("unsupported uplink data placement: {p}"),
    }
    if o.uplink_http_method.is_empty() {
        o.uplink_http_method = "POST".into();
    }
    o.uplink_http_method = o.uplink_http_method.to_uppercase();
    if o.uplink_http_method == "GET" && mode != "packet-up" {
        bail!("uplink_http_method can be GET only in packet-up mode");
    }
    let places = ["path", "cookie", "header", "query"];
    one_of(
        &mut o.session_placement,
        "path",
        &places,
        "session placement",
    )?;
    one_of(&mut o.seq_placement, "path", &places, "seq placement")?;
    default_key(
        &mut o.session_key,
        &o.session_placement,
        "x_session",
        "X-Session",
    );
    default_key(&mut o.seq_key, &o.seq_placement, "x_seq", "X-Seq");
    if o.uplink_data_placement != "body" && o.uplink_data_key.is_empty() {
        match o.uplink_data_placement.as_str() {
            "cookie" => o.uplink_data_key = "x_data".into(),
            "auto" | "header" => o.uplink_data_key = "X-Data".into(),
            _ => {}
        }
    }
    if o.server_max_header_bytes < 0 {
        bail!("invalid negative value of maxHeaderBytes");
    }
    if !o.session_id_table.is_empty() {
        if let Some((_, t)) = SESSION_ID_TABLES
            .iter()
            .find(|(k, _)| *k == o.session_id_table)
        {
            o.session_id_table = t.to_string();
        }
        if o.session_id_length.from <= 0 {
            bail!("session_id_length.from must be greater than 0");
        }
        if o.session_id_length.to > MAX_XHTTP_SESSION_ID_LEN {
            bail!("session_id_length exceeds maximum ({MAX_XHTTP_SESSION_ID_LEN})");
        }
        if !o.session_id_table.is_ascii() {
            bail!("session_id_table must contain only ASCII characters");
        }
        if o.session_id_table.len() > MAX_XHTTP_SESSION_ID_TABLE_LEN {
            bail!("session_id_table exceeds maximum length ({MAX_XHTTP_SESSION_ID_TABLE_LEN})");
        }
        if !o.session_id_table.bytes().all(|b| b.is_ascii_graphic()) {
            bail!("session_id_table must contain only printable ASCII characters");
        }
        if session_room(&o.session_id_table, o.session_id_length) < 1 << 31 {
            bail!("session_id_table or session_id_length is too small");
        }
    }
    match &o.xmux {
        None => o.xmux = Some(default_xmux()),
        Some(x) if *x == XhttpXmux::default() => o.xmux = Some(default_xmux()),
        Some(x) if x.max_connections.to > 0 && x.max_concurrency.to > 0 => {
            bail!("max_connections cannot be specified together with max_concurrency")
        }
        Some(x) if x.max_connections.to > MAX_XHTTP_XMUX_CONNECTIONS => {
            bail!("xmux.max_connections exceeds maximum ({MAX_XHTTP_XMUX_CONNECTIONS})")
        }
        _ => {}
    }
    Ok(())
}

fn session_room(table: &str, len: XrayRange) -> u128 {
    let base = table.len() as u128;
    if base <= 1 {
        return 0;
    }
    let mut room = 0u128;
    for k in len.from..=len.to {
        room = room.saturating_add(base.saturating_pow(k.max(0) as u32));
        if room >= 1 << 31 {
            break;
        }
    }
    room
}

const EXTRA_FIELDS: &[(&str, &str, Kind)] = &[
    ("headers", "headers", Kind::Headers),
    ("xPaddingBytes", "x_padding_bytes", Kind::PositiveRange),
    ("noGRPCHeader", "no_grpc_header", Kind::Bool),
    ("noSSEHeader", "no_sse_header", Kind::Bool),
    ("xPaddingObfsMode", "x_padding_obfs_mode", Kind::Bool),
    ("xPaddingKey", "x_padding_key", Kind::Str),
    ("xPaddingHeader", "x_padding_header", Kind::Str),
    (
        "xPaddingPlacement",
        "x_padding_placement",
        Kind::Enum(&["cookie", "header", "query", "queryInHeader"]),
    ),
    (
        "xPaddingMethod",
        "x_padding_method",
        Kind::Enum(&["repeat-x", "tokenish"]),
    ),
    ("uplinkHTTPMethod", "uplink_http_method", Kind::Str),
    (
        "sessionIDPlacement",
        "session_placement",
        Kind::Enum(&["path", "cookie", "header", "query"]),
    ),
    ("sessionIDKey", "session_key", Kind::Str),
    (
        "seqPlacement",
        "seq_placement",
        Kind::Enum(&["path", "cookie", "header", "query"]),
    ),
    ("seqKey", "seq_key", Kind::Str),
    (
        "uplinkDataPlacement",
        "uplink_data_placement",
        Kind::Enum(&["auto", "body", "cookie", "header"]),
    ),
    ("uplinkDataKey", "uplink_data_key", Kind::Str),
    ("uplinkChunkSize", "uplink_chunk_size", Kind::Range),
    (
        "scMaxEachPostBytes",
        "sc_max_each_post_bytes",
        Kind::PositiveRange,
    ),
    (
        "scMinPostsIntervalMs",
        "sc_min_posts_interval_ms",
        Kind::PositiveRange,
    ),
    ("scMaxBufferedPosts", "sc_max_buffered_posts", Kind::Int),
    (
        "scStreamUpServerSecs",
        "sc_stream_up_server_secs",
        Kind::PositiveRange,
    ),
    ("sessionIDTable", "session_id_table", Kind::Str),
    ("sessionIDLength", "session_id_length", Kind::Range),
];

const XMUX_FIELDS: &[(&str, &str, bool)] = &[
    ("maxConcurrency", "max_concurrency", true),
    ("maxConnections", "max_connections", true),
    ("cMaxReuseTimes", "c_max_reuse_times", true),
    ("hMaxRequestTimes", "h_max_request_times", true),
    ("hMaxReusableSecs", "h_max_reusable_secs", true),
    ("hKeepAlivePeriod", "h_keep_alive_period", false),
];

#[derive(Clone, Copy)]
enum Kind {
    Range,
    PositiveRange,
    Bool,
    Int,
    Headers,
    Str,
    Enum(&'static [&'static str]),
}

fn whole(v: &Value) -> Option<i64> {
    let n = v.as_f64()?;
    (n.fract() == 0.0 && (0.0..=i32::MAX as f64).contains(&n)).then_some(n as i64)
}

fn whole_signed(v: &Value) -> Option<i64> {
    let n = v.as_f64()?;
    (n.fract() == 0.0 && (i32::MIN as f64..=i32::MAX as f64).contains(&n)).then_some(n as i64)
}

fn bounds(v: &Value) -> Option<(i64, i64)> {
    match v {
        Value::Number(_) => whole(v).map(|n| (n, n)),
        Value::String(s) => {
            let (lo, hi) = s
                .split_once('-')
                .map_or((s.as_str(), None), |(a, b)| (a, Some(b)));
            let lo: i64 = lo.parse::<i32>().ok()?.into();
            if lo < 0 {
                return None;
            }
            let Some(hi) = hi else {
                return Some((lo, lo));
            };
            let hi: i64 = hi.parse::<i32>().ok()?.into();
            (hi >= lo).then_some((lo, hi))
        }
        _ => None,
    }
}

pub fn from_xray_extra(raw: &str, mode: &str) -> Map<String, Value> {
    let mut out = Map::new();
    let Ok(Value::Object(mut extra)) = serde_json::from_str::<Value>(raw.trim()) else {
        return out;
    };
    for (old, cur) in [
        ("sessionPlacement", "sessionIDPlacement"),
        ("sessionKey", "sessionIDKey"),
    ] {
        if let Some(v) = extra.remove(old) {
            extra.entry(cur).or_insert(v);
        }
    }
    for (camel, key, kind) in EXTRA_FIELDS {
        let Some(v) = extra.get(*camel) else { continue };
        let normalized = match kind {
            Kind::Range => match v {
                Value::Number(_) => whole(v).map(Value::from),
                Value::String(_) => bounds(v).map(|_| v.clone()),
                _ => None,
            },
            Kind::PositiveRange => match v {
                Value::Number(_) => whole(v).filter(|&n| n > 0).map(Value::from),
                Value::String(_) => bounds(v).filter(|(lo, _)| *lo > 0).map(|_| v.clone()),
                _ => None,
            },
            Kind::Bool => v.is_boolean().then(|| v.clone()),
            Kind::Int => whole(v).map(Value::from),
            Kind::Str => v.as_str().filter(|s| !s.is_empty()).map(|_| v.clone()),
            Kind::Enum(allowed) => v
                .as_str()
                .filter(|s| allowed.contains(s))
                .map(|_| v.clone()),
            Kind::Headers => {
                let h: Map<String, Value> = v
                    .as_object()
                    .into_iter()
                    .flatten()
                    .filter(|(k, val)| val.is_string() && !k.eq_ignore_ascii_case("host"))
                    .map(|(k, val)| (k.clone(), val.clone()))
                    .collect();
                if !h.is_empty() {
                    out.insert((*key).into(), Value::Object(h));
                }
                None
            }
        };
        if let Some(val) = normalized {
            out.insert((*key).into(), val);
        }
    }
    if out
        .get("x_padding_bytes")
        .and_then(bounds)
        .is_some_and(|(_, hi)| hi > i64::from(MAX_XHTTP_PADDING_BYTES))
    {
        out.remove("x_padding_bytes");
    }
    let table_ok = out
        .get("session_id_table")
        .and_then(Value::as_str)
        .is_some_and(|t| {
            let t = SESSION_ID_TABLES
                .iter()
                .find(|(k, _)| *k == t)
                .map_or(t, |(_, v)| *v);
            out.get("session_id_length")
                .and_then(bounds)
                .is_some_and(|(lo, hi)| {
                    lo > 0
                        && hi <= i64::from(MAX_XHTTP_SESSION_ID_LEN)
                        && t.len() <= MAX_XHTTP_SESSION_ID_TABLE_LEN
                        && t.is_ascii()
                        && t.bytes().all(|b| b.is_ascii_graphic())
                        && session_room(
                            t,
                            XrayRange {
                                from: lo as i32,
                                to: hi as i32,
                            },
                        ) >= 1 << 31
                })
        });
    if !table_ok {
        out.remove("session_id_table");
        out.remove("session_id_length");
    }
    if mode != "packet-up" {
        if out
            .get("uplink_http_method")
            .and_then(Value::as_str)
            .is_some_and(|m| m.eq_ignore_ascii_case("GET"))
        {
            out.remove("uplink_http_method");
        }
        if matches!(
            out.get("uplink_data_placement").and_then(Value::as_str),
            Some("cookie" | "header")
        ) {
            out.remove("uplink_data_placement");
        }
    }
    if let Some(Value::Object(raw)) = extra.get("xmux") {
        let mut xmux = Map::new();
        for (camel, key, is_range) in XMUX_FIELDS {
            if let Some(v) = raw.get(*camel) {
                let normalized = if *is_range {
                    match v {
                        Value::Number(_) => whole(v).map(Value::from),
                        Value::String(_) => bounds(v).map(|_| v.clone()),
                        _ => None,
                    }
                } else {
                    whole_signed(v).map(Value::from)
                };
                if let Some(val) = normalized {
                    xmux.insert((*key).into(), val);
                }
            }
        }
        let upper = |m: &Map<String, Value>, k: &str| m.get(k).and_then(bounds).map_or(0, |b| b.1);
        if upper(&xmux, "max_connections") > i64::from(MAX_XHTTP_XMUX_CONNECTIONS)
            || (upper(&xmux, "max_concurrency") > 0 && upper(&xmux, "max_connections") > 0)
        {
            xmux.remove("max_connections");
        }
        if !xmux.is_empty() {
            out.insert("xmux".into(), Value::Object(xmux));
        }
    }
    out
}

fn default_xmux() -> XhttpXmux {
    XhttpXmux {
        max_connections: XrayRange { from: 3, to: 3 },
        h_max_request_times: XrayRange { from: 600, to: 900 },
        h_max_reusable_secs: XrayRange {
            from: 1800,
            to: 3000,
        },
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts(v: Value) -> Result<XhttpOptions> {
        let mut v = v;
        v["type"] = "xhttp".into();
        XhttpOptions::from_transport(&serde_json::from_value(v).unwrap())
    }

    fn err(v: Value) -> String {
        opts(v).unwrap_err().to_string()
    }

    #[test]
    fn defaults_follow_the_reference() {
        let o = opts(serde_json::json!({})).unwrap();
        assert_eq!(o.mode, "auto");
        let b = &o.base;
        assert_eq!(b.x_padding_key, "x_padding");
        assert_eq!(b.x_padding_header, "X-Padding");
        assert_eq!(b.x_padding_placement, "queryInHeader");
        assert_eq!(b.x_padding_method, "repeat-x");
        assert_eq!(b.uplink_data_placement, "auto");
        assert_eq!(b.uplink_data_key, "X-Data");
        assert_eq!(b.uplink_http_method, "POST");
        assert_eq!(b.session_placement, "path");
        assert_eq!(b.session_key, "");
        assert_eq!(b.seq_placement, "path");
        assert_eq!(b.xmux, Some(default_xmux()));
        assert!(o.download.is_none());
    }

    #[test]
    fn placement_keys_get_their_defaults() {
        let o = opts(serde_json::json!({"mode": "packet-up", "session_placement": "cookie", "seq_placement": "header", "uplink_data_placement": "cookie", "uplink_http_method": "get"})).unwrap();
        let b = &o.base;
        assert_eq!(b.session_key, "x_session");
        assert_eq!(b.seq_key, "X-Seq");
        assert_eq!(b.uplink_data_key, "x_data");
        assert_eq!(b.uplink_http_method, "GET");
        let b = opts(serde_json::json!({"session_placement": "query", "seq_placement": "query", "uplink_data_placement": "body"})).unwrap().base;
        assert_eq!(
            (
                b.session_key.as_str(),
                b.seq_key.as_str(),
                b.uplink_data_key.as_str()
            ),
            ("x_session", "x_seq", "")
        );
    }

    #[test]
    fn invalid_options_fail_with_reference_text() {
        use serde_json::json;
        assert_eq!(err(json!({"mode": "grpc"})), "unsupported mode: grpc");
        assert_eq!(
            err(json!({"headers": {"HOST": "a"}})),
            r#""headers" can't contain "host""#
        );
        assert_eq!(
            err(json!({"x_padding_bytes": "0-10"})),
            "x_padding_bytes cannot be disabled"
        );
        assert_eq!(
            err(json!({"x_padding_placement": "body"})),
            "unsupported padding placement: body"
        );
        assert_eq!(
            err(json!({"x_padding_method": "zero"})),
            "unsupported padding method: zero"
        );
        assert_eq!(
            err(json!({"uplink_data_placement": "header"})),
            "UplinkDataPlacement can be header only in packet-up mode"
        );
        assert_eq!(
            err(json!({"uplink_data_placement": "path"})),
            "unsupported uplink data placement: path"
        );
        assert_eq!(
            err(json!({"mode": "stream-up", "uplink_http_method": "get"})),
            "uplink_http_method can be GET only in packet-up mode"
        );
        assert_eq!(
            err(json!({"session_placement": "body"})),
            "unsupported session placement: body"
        );
        assert_eq!(
            err(json!({"seq_placement": "body"})),
            "unsupported seq placement: body"
        );
        assert_eq!(
            err(json!({"server_max_header_bytes": -1})),
            "invalid negative value of maxHeaderBytes"
        );
        assert_eq!(
            err(json!({"session_id_table": "hex"})),
            "session_id_length.from must be greater than 0"
        );
        assert_eq!(
            err(json!({"session_id_table": "ab\u{e9}", "session_id_length": 40})),
            "session_id_table must contain only ASCII characters"
        );
        assert_eq!(
            err(json!({"session_id_table": "hex", "session_id_length": "1-7"})),
            "session_id_table or session_id_length is too small"
        );
        assert_eq!(
            err(json!({"xmux": {"max_connections": 2, "max_concurrency": 4}})),
            "max_connections cannot be specified together with max_concurrency"
        );
        assert_eq!(
            err(json!({"mode": "stream-one", "download": {"path": "/d"}})),
            r#"can not use "download" in "stream-one" mode"#
        );
        assert_eq!(
            err(json!({"download": {"seq_placement": "x"}})),
            "unsupported seq placement: x"
        );
    }

    #[test]
    fn an_empty_download_object_is_dropped_like_the_reference_does() {
        let o = opts(serde_json::json!({"mode": "stream-one", "download": {}})).unwrap();
        assert!(o.download.is_none());
    }

    #[test]
    fn xray_extra_maps_to_reference_keys_and_drops_what_it_would_reject() {
        let m = from_xray_extra(
            r#"{"xPaddingBytes":"10-20","noGRPCHeader":true,"sessionPlacement":"cookie","sessionKey":"sk","seqPlacement":"bogus","uplinkDataPlacement":"header","uplinkHTTPMethod":"GET","scMaxEachPostBytes":"0-100","scMinPostsIntervalMs":5,"headers":{"Host":"x","A":"1","B":2},"sessionIDTable":"hex","sessionIDLength":"1-7","xmux":{"maxConcurrency":"4-8","maxConnections":2,"hKeepAlivePeriod":1.5,"cMaxReuseTimes":"3"},"unknownKey":1}"#,
            "stream-up",
        );
        let want = serde_json::json!({
            "x_padding_bytes": "10-20",
            "no_grpc_header": true,
            "session_placement": "cookie",
            "session_key": "sk",
            "sc_min_posts_interval_ms": 5,
            "headers": {"A": "1"},
            "xmux": {"max_concurrency": "4-8", "c_max_reuse_times": "3"}
        });
        assert_eq!(Value::Object(m), want);
        let m = from_xray_extra(
            r#"{"uplinkDataPlacement":"header","uplinkHTTPMethod":"get","sessionIDTable":"hex","sessionIDLength":8}"#,
            "packet-up",
        );
        assert_eq!(
            Value::Object(m),
            serde_json::json!({"uplink_data_placement": "header", "uplink_http_method": "get", "session_id_table": "hex", "session_id_length": 8})
        );
        assert!(from_xray_extra("not json", "auto").is_empty());
        assert!(
            from_xray_extra(
                r#"{"sessionIDPlacement":"query","sessionPlacement":"cookie"}"#,
                "auto"
            )
            .get("session_placement")
                == Some(&Value::from("query"))
        );
    }

    #[test]
    fn session_id_room_and_named_tables() {
        let b = opts(serde_json::json!({"session_id_table": "hex", "session_id_length": "1-8"}))
            .unwrap()
            .base;
        assert_eq!(b.session_id_table, "0123456789abcdef");
        assert!(
            opts(serde_json::json!({"session_id_table": "hex", "session_id_length": 8})).is_ok()
        );
        assert!(
            opts(serde_json::json!({"session_id_table": "number", "session_id_length": 9}))
                .is_err()
        );
        assert!(
            opts(serde_json::json!({"session_id_table": "number", "session_id_length": 10}))
                .is_ok()
        );
    }

    #[test]
    fn explicit_xmux_and_download_are_kept() {
        let o = opts(serde_json::json!({"mode": "packet-up", "xmux": {"max_concurrency": "16-32"}, "download": {"server": "d.test", "server_port": 8443, "tls": {"enabled": true, "server_name": "d.test"}, "path": "/dl", "x_padding_bytes": 50}})).unwrap();
        assert_eq!(
            o.base.xmux.unwrap().max_concurrency,
            XrayRange { from: 16, to: 32 }
        );
        let d = o.download.unwrap();
        assert_eq!(d.target.server.as_deref(), Some("d.test"));
        assert_eq!(d.target.server_port, Some(8443));
        assert_eq!(d.base.path, "/dl");
        assert_eq!(d.base.x_padding_bytes, XrayRange { from: 50, to: 50 });
        assert_eq!(d.base.xmux, Some(default_xmux()));
    }

    #[test]
    fn single_char_table_does_not_spin_and_negative_keepalive_is_preserved() {
        assert_eq!(
            session_room(
                "a",
                XrayRange {
                    from: 1,
                    to: i32::MAX,
                }
            ),
            0
        );
        let m = from_xray_extra(
            r#"{"sessionIDTable":"a","sessionIDLength":"1-2147483647","xmux":{"hKeepAlivePeriod":-1}}"#,
            "auto",
        );
        assert!(!m.contains_key("session_id_table"));
        assert!(!m.contains_key("session_id_length"));
        assert_eq!(m["xmux"]["h_keep_alive_period"], serde_json::json!(-1));

        // Whole JSON floats are normalized to integers so XhttpOptions::from_transport accepts them.
        let mf = from_xray_extra(
            r#"{"xPaddingBytes":100.0,"scMaxBufferedPosts":30.0,"xmux":{"maxConcurrency":16.0,"hKeepAlivePeriod":-1.0}}"#,
            "auto",
        );
        let parsed = opts(Value::Object(mf)).unwrap();
        assert_eq!(
            parsed.base.x_padding_bytes,
            XrayRange { from: 100, to: 100 }
        );
        assert_eq!(parsed.base.sc_max_buffered_posts, 30);
        assert_eq!(parsed.base.xmux.as_ref().unwrap().h_keep_alive_period, -1);
    }

    #[test]
    fn oversized_xhttp_padding_session_table_and_xmux_are_rejected() {
        use serde_json::json;
        let long_table = "a".repeat(257);
        assert!(opts(json!({"session_id_table": long_table, "session_id_length": 4})).is_err());
        assert!(opts(json!({"session_id_table": "abc def", "session_id_length": 16})).is_err());
        assert!(opts(json!({"session_id_table": "hex", "session_id_length": 257})).is_err());
        assert!(opts(json!({"x_padding_bytes": 2_000_000_000})).is_err());
        assert!(opts(json!({"xmux": {"max_connections": 100_000}})).is_err());

        let m = from_xray_extra(
            &format!(
                r#"{{"xPaddingBytes":2000000000,"sessionIDTable":"{}","sessionIDLength":4,"xmux":{{"maxConnections":100000}}}}"#,
                "a".repeat(257)
            ),
            "packet-up",
        );
        assert!(!m.contains_key("x_padding_bytes"));
        assert!(!m.contains_key("session_id_table"));
        assert!(!m.contains_key("session_id_length"));
        assert!(!m.contains_key("xmux"));
    }
}
