use std::collections::HashMap;

use anyhow::{Result, bail};
use serde::Deserialize;
use serde_json::{Map, Value};

use crate::config::{StringOrVec, TlsConfig, TransportConfig};
use crate::finalmask::XrayRange;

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
        if !o.session_id_table.is_ascii() {
            bail!("session_id_table must contain only ASCII characters");
        }
        let base = o.session_id_table.len() as u128;
        let mut room: u128 = 0;
        for k in o.session_id_length.from..=o.session_id_length.to {
            room = room.saturating_add(base.saturating_pow(k as u32));
        }
        if room < 1 << 31 {
            bail!("session_id_table or session_id_length is too small");
        }
    }
    match &o.xmux {
        None => o.xmux = Some(default_xmux()),
        Some(x) if *x == XhttpXmux::default() => o.xmux = Some(default_xmux()),
        Some(x) if x.max_connections.to > 0 && x.max_concurrency.to > 0 => {
            bail!("max_connections cannot be specified together with max_concurrency")
        }
        _ => {}
    }
    Ok(())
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
}
