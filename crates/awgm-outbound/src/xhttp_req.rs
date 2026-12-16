use std::collections::BTreeMap;
use std::sync::OnceLock;

use anyhow::Result;
use awgm_crypto::random_bytes;
use awgm_proto::xhttp::{XhttpBase, XrayRange};
use base64::Engine;
use bytes::Bytes;
use http::header::{HeaderMap, HeaderName, HeaderValue};
use http::{Method, Request};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct XhttpUrl {
    pub scheme: &'static str,
    pub host: String,
    pub path: String,
    pub query: String,
}

impl XhttpUrl {
    pub(crate) fn new(tls: bool, host: &str, o: &XhttpBase) -> Self {
        let (raw, query) = o.path.split_once('?').unwrap_or((o.path.as_str(), ""));
        let mut path = if raw.starts_with('/') {
            raw.to_string()
        } else {
            format!("/{raw}")
        };
        if (o.session_placement == "path" || o.seq_placement == "path") && !path.ends_with('/') {
            path.push('/');
        }
        Self {
            scheme: if tls { "https" } else { "http" },
            host: host.to_string(),
            path,
            query: query.to_string(),
        }
    }

    fn render(&self) -> String {
        let mut s = format!("{}://{}{}", self.scheme, self.host, self.path);
        if !self.query.is_empty() {
            s.push('?');
            s.push_str(&self.query);
        }
        s
    }
}

fn rand_u64() -> u64 {
    let mut b = [0u8; 8];
    let _ = random_bytes(&mut b);
    u64::from_le_bytes(b)
}

pub(crate) fn rand_between(r: XrayRange) -> i64 {
    let (from, to) = (r.from.min(r.to) as i64, r.from.max(r.to) as i64);
    if from == to {
        return from;
    }
    from + (rand_u64() % (to - from) as u64) as i64
}

fn rand_unit() -> f64 {
    (rand_u64() >> 11) as f64 / (1u64 << 53) as f64
}

fn days_since(y: i32, m: u32, d: u32) -> i64 {
    let epoch_day = |y: i32, m: u32, d: u32| -> i64 {
        let (y, m) = if m <= 2 { (y - 1, m + 9) } else { (y, m - 3) };
        let era = y.div_euclid(400) as i64;
        let yoe = y.rem_euclid(400) as i64;
        let doy = (153 * m as i64 + 2) / 5 + d as i64 - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        era * 146_097 + doe - 719_468
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64 / 86_400);
    now - epoch_day(y, m, d)
}

pub(crate) fn chrome_version(days: i64, r: f64) -> i64 {
    144 + (days - 35 - (r * r * 105.0).floor() as i64) / 35
}

fn chrome() -> &'static (String, String) {
    static UA: OnceLock<(String, String)> = OnceLock::new();
    UA.get_or_init(|| {
        let v = chrome_version(days_since(2026, 1, 13), rand_unit()).max(120);
        let ua = format!(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{v}.0.0.0 Safari/537.36"
        );
        (ua, chrome_ch_ua(v))
    })
}

pub(crate) fn chrome_ch_ua(v: i64) -> String {
    const NA: [&str; 11] = [" ", "(", ":", "-", ".", "/", ")", ";", "=", "?", "_"];
    const VER: [&str; 3] = ["8", "99", "24"];
    const SHUF: [[usize; 3]; 6] = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    let s = v.max(0) as usize;
    let brands = [
        format!(
            "\"Not{}A{}Brand\";v=\"{}\"",
            NA[s % 11],
            NA[(s + 1) % 11],
            VER[s % 3]
        ),
        format!("\"Chromium\";v=\"{v}\""),
        format!("\"Google Chrome\";v=\"{v}\""),
    ];
    let mut out = vec![String::new(); 3];
    for (i, &e) in SHUF[s % 6].iter().enumerate() {
        out[e] = brands[i].clone();
    }
    out.join(", ")
}

fn set(h: &mut HeaderMap, k: &str, v: &str) -> Result<()> {
    h.insert(
        HeaderName::from_bytes(k.as_bytes())?,
        HeaderValue::from_str(v)?,
    );
    Ok(())
}

fn set_default(h: &mut HeaderMap, k: &'static str, v: &'static str) {
    if !h.contains_key(k) {
        h.insert(k, HeaderValue::from_static(v));
    }
}

pub(crate) fn fetch_headers(user: &std::collections::HashMap<String, String>) -> Result<HeaderMap> {
    let mut h = HeaderMap::new();
    for (k, v) in user {
        h.append(
            HeaderName::from_bytes(k.as_bytes())?,
            HeaderValue::from_str(v)?,
        );
    }
    let ua = h
        .get("user-agent")
        .map(|v| v.to_str().unwrap_or("").to_string());
    match ua.as_deref() {
        None | Some("chrome") => {
            let (ua, ch) = chrome();
            set(&mut h, "sec-ch-ua", ch)?;
            set(&mut h, "sec-ch-ua-mobile", "?0")?;
            set(&mut h, "sec-ch-ua-platform", "\"Windows\"")?;
            set(&mut h, "dnt", "1")?;
            set(&mut h, "user-agent", ua)?;
            set(&mut h, "accept-language", "en-US,en;q=0.9")?;
            set(&mut h, "sec-fetch-mode", "cors")?;
            set(&mut h, "sec-fetch-dest", "empty")?;
            set(&mut h, "sec-fetch-site", "same-origin")?;
            set_default(&mut h, "priority", "u=1, i");
            set_default(&mut h, "cache-control", "no-cache");
            set_default(&mut h, "pragma", "no-cache");
            set_default(&mut h, "accept", "*/*");
        }
        Some("golang") => {
            h.remove("user-agent");
        }
        _ => {}
    }
    Ok(h)
}

const HUFFMAN_LEN_PRINTABLE: [u8; 96] = [
    6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15,
    6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8,
    13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7,
    7, 7, 15, 11, 14, 13, 28,
];

pub(crate) fn huffman_len(s: &str) -> usize {
    let bits: usize = s
        .bytes()
        .map(|b| match b {
            0x20..=0x7f => HUFFMAN_LEN_PRINTABLE[(b - 0x20) as usize] as usize,
            _ => 30,
        })
        .sum();
    bits.div_ceil(8)
}

const BASE62: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

fn rand_from(n: usize, charset: &[u8]) -> String {
    if n == 0 || charset.is_empty() {
        return String::new();
    }
    let n = n.min((awgm_proto::xhttp::MAX_XHTTP_PADDING_BYTES as usize).saturating_mul(2));
    let charset = &charset[..charset.len().min(u32::MAX as usize)];
    let len = charset.len() as u64;
    // Uniform rejection sampling in u32 space guarantees `limit > 0` for any charset length.
    let space = u64::from(u32::MAX) + 1;
    let limit = space - (space % len);
    let mut out = String::with_capacity(n);
    let mut produced = 0usize;
    let mut buf = [0u8; 256];
    while produced < n {
        let _ = random_bytes(&mut buf);
        for chunk in buf.as_chunks::<4>().0 {
            let v = u64::from(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
            if v < limit {
                out.push(charset[(v % len) as usize] as char);
                produced += 1;
                if produced == n {
                    break;
                }
            }
        }
    }
    out
}

pub(crate) fn tokenish(target: usize) -> String {
    let target = target.min(awgm_proto::xhttp::MAX_XHTTP_PADDING_BYTES as usize);
    let n = ((target as f64) / 0.8).ceil().max(1.0) as usize;
    let mut s = rand_from(n, BASE62);
    let mut adjust = 'X';
    for _ in 0..150 {
        let diff = huffman_len(&s) as i64 - target as i64;
        if diff.abs() <= 2 {
            return s;
        }
        if diff < 0 {
            s.push(adjust);
            adjust = if adjust == 'X' { 'Z' } else { 'X' };
        } else {
            if s.len() <= 1 {
                return s;
            }
            s.pop();
        }
    }
    s
}

fn padding(o: &XhttpBase) -> String {
    let len = rand_between(if o.x_padding_bytes.to == 0 {
        XrayRange {
            from: 100,
            to: 1000,
        }
    } else {
        o.x_padding_bytes
    })
    .min(i64::from(awgm_proto::xhttp::MAX_XHTTP_PADDING_BYTES));
    if len <= 0 {
        return String::new();
    }
    if o.x_padding_obfs_mode && o.x_padding_method == "tokenish" {
        tokenish(len as usize)
    } else {
        "X".repeat(len as usize)
    }
}

fn query_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn query_unescape(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                let hex = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

pub(crate) fn query_set(raw: &str, key: &str, value: &str) -> String {
    let mut m: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for part in raw.split('&') {
        if part.is_empty() || part.contains(';') {
            continue;
        }
        let (k, v) = part.split_once('=').unwrap_or((part, ""));
        if let (Some(k), Some(v)) = (query_unescape(k), query_unescape(v)) {
            m.entry(k).or_default().push(v);
        }
    }
    m.insert(key.to_string(), vec![value.to_string()]);
    let mut out = Vec::new();
    for (k, vs) in &m {
        for v in vs {
            out.push(format!("{}={}", query_escape(k), query_escape(v)));
        }
    }
    out.join("&")
}

fn cookie_value(v: &str) -> String {
    let clean: String = v
        .chars()
        .filter(|&c| (' '..'\x7f').contains(&c) && c != '"' && c != ';' && c != '\\')
        .collect();
    if clean.contains([' ', ',']) {
        format!("\"{clean}\"")
    } else {
        clean
    }
}

struct Draft {
    url: XhttpUrl,
    headers: HeaderMap,
    cookies: Vec<String>,
}

impl Draft {
    fn new(url: &XhttpUrl, o: &XhttpBase) -> Result<Self> {
        Ok(Self {
            url: url.clone(),
            headers: fetch_headers(&o.headers)?,
            cookies: Vec::new(),
        })
    }

    fn cookie(&mut self, name: &str, value: &str) {
        let name: String = name.replace(['\n', '\r'], "-");
        self.cookies.push(format!("{name}={}", cookie_value(value)));
    }

    fn place(&mut self, placement: &str, key: &str, value: &str) -> Result<()> {
        match placement {
            "path" => {
                if !self.url.path.ends_with('/') {
                    self.url.path.push('/');
                }
                self.url.path.push_str(value);
            }
            "query" => self.url.query = query_set(&self.url.query, key, value),
            "header" => set(&mut self.headers, key, value)?,
            "cookie" => self.cookie(key, value),
            _ => {}
        }
        Ok(())
    }

    fn pad(&mut self, o: &XhttpBase) -> Result<()> {
        let value = padding(o);
        let (placement, key, header) = if o.x_padding_obfs_mode {
            (
                o.x_padding_placement.as_str(),
                o.x_padding_key.as_str(),
                o.x_padding_header.as_str(),
            )
        } else {
            ("queryInHeader", "x_padding", "Referer")
        };
        match placement {
            "header" => set(&mut self.headers, header, &value)?,
            "queryInHeader" => {
                let mut u = self.url.clone();
                u.query = format!("{key}={value}");
                set(&mut self.headers, header, &u.render())?;
            }
            "cookie" if !key.is_empty() && !value.is_empty() => self.cookie(key, &value),
            "query" if !key.is_empty() && !value.is_empty() => {
                self.url.query = query_set(&self.url.query, key, &value)
            }
            _ => {}
        }
        Ok(())
    }

    fn meta(&mut self, o: &XhttpBase, session: &str, seq: &str) -> Result<()> {
        if !session.is_empty() {
            self.place(&o.session_placement, &o.session_key, session)?;
        }
        if !seq.is_empty() {
            self.place(&o.seq_placement, &o.seq_key, seq)?;
        }
        Ok(())
    }

    fn finish(mut self, method: Method) -> Result<Request<()>> {
        if !self.cookies.is_empty() {
            let mut merged: Vec<String> = self
                .headers
                .get_all("cookie")
                .iter()
                .filter_map(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            merged.extend(self.cookies);
            set(&mut self.headers, "cookie", &merged.join("; "))?;
        }
        let mut req = Request::builder()
            .method(method)
            .uri(self.url.render())
            .body(())?;
        *req.headers_mut() = self.headers;
        Ok(req)
    }
}

pub(crate) fn stream_request(
    o: &XhttpBase,
    url: &XhttpUrl,
    session: &str,
    has_body: bool,
) -> Result<Request<()>> {
    let mut d = Draft::new(url, o)?;
    d.pad(o)?;
    d.meta(o, session, "")?;
    if has_body && !o.no_grpc_header {
        set(&mut d.headers, "content-type", "application/grpc")?;
    }
    let method = if has_body {
        Method::from_bytes(o.uplink_http_method.as_bytes())?
    } else {
        Method::GET
    };
    d.finish(method)
}

fn chunk_size(o: &XhttpBase) -> XrayRange {
    match o.uplink_chunk_size {
        Some(r) if r.to != 0 && r.from < 64 => XrayRange {
            from: 64,
            to: r.to.max(64),
        },
        Some(r) if r.to != 0 => r,
        _ => match o.uplink_data_placement.as_str() {
            "cookie" => XrayRange {
                from: 2048,
                to: 3072,
            },
            "header" => XrayRange {
                from: 3000,
                to: 4000,
            },
            _ => max_each_post(o),
        },
    }
}

pub(crate) fn post_interval(o: &XhttpBase) -> XrayRange {
    match o.sc_min_posts_interval_ms {
        Some(r) if r.to != 0 => r,
        _ => XrayRange { from: 30, to: 30 },
    }
}

pub(crate) fn max_each_post(o: &XhttpBase) -> XrayRange {
    match o.sc_max_each_post_bytes {
        Some(r) if r.to != 0 => r,
        _ => XrayRange {
            from: 1_000_000,
            to: 1_000_000,
        },
    }
}

fn chunks(o: &XhttpBase, data: &[u8]) -> Vec<String> {
    let mut enc = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data);
    let mut out = Vec::new();
    while !enc.is_empty() {
        let n = (rand_between(chunk_size(o)).max(1) as usize).min(enc.len());
        let rest = enc.split_off(n);
        out.push(std::mem::replace(&mut enc, rest));
    }
    out
}

pub(crate) fn packet_request(
    o: &XhttpBase,
    url: &XhttpUrl,
    session: &str,
    seq: &str,
    data: Bytes,
) -> Result<(Request<()>, Option<Bytes>)> {
    let mut d = Draft::new(url, o)?;
    let mut body = None;
    match o.uplink_data_placement.as_str() {
        "header" => {
            for (i, c) in chunks(o, &data).iter().enumerate() {
                set(&mut d.headers, &format!("{}-{i}", o.uplink_data_key), c)?;
            }
        }
        "cookie" => {
            for (i, c) in chunks(o, &data).iter().enumerate() {
                d.cookie(&format!("{}_{i}", o.uplink_data_key), c);
            }
        }
        _ => body = Some(data),
    }
    d.pad(o)?;
    d.meta(o, session, seq)?;
    let len = body.as_ref().map_or(0, Bytes::len);
    set(&mut d.headers, "content-length", &len.to_string())?;
    let method = Method::from_bytes(o.uplink_http_method.as_bytes())?;
    Ok((d.finish(method)?, body.filter(|b| !b.is_empty())))
}

pub(crate) fn header_list_size(r: &Request<()>) -> usize {
    let pq = r.uri().path_and_query().map_or("/", |p| p.as_str());
    let auth = r.uri().authority().map_or("", |a| a.as_str());
    let scheme = r.uri().scheme_str().unwrap_or("");
    let pseudo = [
        (7, r.method().as_str().len()),
        (7, scheme.len()),
        (10, auth.len()),
        (5, pq.len()),
    ];
    pseudo.iter().map(|(n, v)| n + v + 32).sum::<usize>()
        + r.headers()
            .iter()
            .map(|(k, v)| k.as_str().len() + v.len() + 32)
            .sum::<usize>()
}

pub(crate) fn packet_cap(
    o: &XhttpBase,
    url: &XhttpUrl,
    session: &str,
    seq: &str,
    budget: usize,
) -> Result<usize> {
    let per_chunk = match o.uplink_data_placement.as_str() {
        "header" => o.uplink_data_key.len() + 4 + 32,
        "cookie" => o.uplink_data_key.len() + 7,
        _ => return Ok(usize::MAX),
    };
    let pad_max = if o.x_padding_bytes.to == 0 {
        1000
    } else {
        o.x_padding_bytes
            .to
            .min(awgm_proto::xhttp::MAX_XHTTP_PADDING_BYTES)
    };
    let mut worst = o.clone();
    worst.x_padding_bytes = XrayRange {
        from: pad_max,
        to: pad_max,
    };
    let (r, _) = packet_request(&worst, url, session, seq, Bytes::new())?;
    let base = header_list_size(&r) + 64;
    let avail = budget.saturating_sub(base);
    let cmin = (chunk_size(o).from.max(1)) as usize;
    let fits = |l: usize| {
        let chunks = l.div_ceil(cmin);
        l.saturating_add(chunks.saturating_mul(per_chunk)) <= avail
    };
    let mut l = ((avail as u128 * cmin as u128) / (cmin as u128 + per_chunk as u128)) as usize;
    while l > 0 && !fits(l) {
        l -= 1;
    }
    Ok((((l as u128 * 3) / 4) as usize).max(1))
}

pub(crate) fn session_id(o: &XhttpBase) -> String {
    let len = rand_between(o.session_id_length)
        .min(i64::from(awgm_proto::xhttp::MAX_XHTTP_SESSION_ID_LEN));
    if o.session_id_table.is_empty() || !o.session_id_table.is_ascii() || len <= 0 {
        return uuid::Uuid::new_v4().to_string();
    }
    rand_from(len as usize, o.session_id_table.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base(v: serde_json::Value) -> XhttpBase {
        let mut v = v;
        v["type"] = "xhttp".into();
        awgm_proto::xhttp::XhttpOptions::from_transport(&serde_json::from_value(v).unwrap())
            .unwrap()
            .base
    }

    fn hdr<'a>(r: &'a Request<()>, k: &str) -> &'a str {
        r.headers().get(k).map_or("", |v| v.to_str().unwrap())
    }

    #[test]
    fn stream_request_carries_chrome_fetch_headers_and_referer_padding() {
        let o = base(serde_json::json!({"path": "/p?b=2&a=1"}));
        let url = XhttpUrl::new(true, "a.test", &o);
        let r = stream_request(&o, &url, "", true).unwrap();
        assert_eq!(r.method(), Method::POST);
        assert_eq!(r.uri().to_string(), "https://a.test/p/?b=2&a=1");
        assert_eq!(hdr(&r, "content-type"), "application/grpc");
        let referer = hdr(&r, "referer");
        let pad = referer
            .strip_prefix("https://a.test/p/?x_padding=")
            .unwrap();
        assert!(
            (100..1000).contains(&pad.len()) && pad.bytes().all(|b| b == b'X'),
            "{referer}"
        );
        assert!(hdr(&r, "user-agent").starts_with("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/"));
        for (k, v) in [
            ("sec-fetch-mode", "cors"),
            ("sec-fetch-dest", "empty"),
            ("sec-fetch-site", "same-origin"),
            ("priority", "u=1, i"),
            ("cache-control", "no-cache"),
            ("pragma", "no-cache"),
            ("accept", "*/*"),
            ("accept-language", "en-US,en;q=0.9"),
            ("sec-ch-ua-mobile", "?0"),
            ("sec-ch-ua-platform", "\"Windows\""),
            ("dnt", "1"),
        ] {
            assert_eq!(hdr(&r, k), v, "{k}");
        }
        let down = stream_request(&o, &url, "sid", false).unwrap();
        assert_eq!(down.method(), Method::GET);
        assert_eq!(down.uri().to_string(), "https://a.test/p/sid?b=2&a=1");
        assert_eq!(hdr(&down, "content-type"), "");
    }

    #[test]
    fn user_headers_win_and_golang_drops_the_user_agent() {
        let o = base(
            serde_json::json!({"headers": {"Accept": "text/x", "User-Agent": "golang"}, "no_grpc_header": true}),
        );
        let r = stream_request(&o, &XhttpUrl::new(false, "h", &o), "", true).unwrap();
        assert_eq!(r.uri().to_string(), "http://h/");
        assert_eq!(hdr(&r, "accept"), "text/x");
        assert_eq!(hdr(&r, "user-agent"), "");
        assert_eq!(hdr(&r, "sec-fetch-mode"), "");
        assert_eq!(hdr(&r, "content-type"), "");
        let o = base(serde_json::json!({"headers": {"Priority": "u=0"}}));
        let r = stream_request(&o, &XhttpUrl::new(true, "h", &o), "", false).unwrap();
        assert_eq!(hdr(&r, "priority"), "u=0");
    }

    #[test]
    fn packet_request_places_padding_session_and_seq_where_configured() {
        let o = base(
            serde_json::json!({"mode": "packet-up", "path": "/p?b=2&a=1", "x_padding_obfs_mode": true, "x_padding_placement": "query", "x_padding_key": "pad", "x_padding_bytes": 10, "session_placement": "query", "seq_placement": "header", "uplink_http_method": "put"}),
        );
        let url = XhttpUrl::new(true, "a.test", &o);
        let (r, body) = packet_request(&o, &url, "sid", "7", Bytes::from_static(b"data")).unwrap();
        assert_eq!(r.method(), Method::PUT);
        assert_eq!(
            r.uri().to_string(),
            "https://a.test/p?a=1&b=2&pad=XXXXXXXXXX&x_session=sid"
        );
        assert_eq!(hdr(&r, "x-seq"), "7");
        assert_eq!(hdr(&r, "referer"), "");
        assert_eq!(hdr(&r, "content-length"), "4");
        assert_eq!(body.as_deref(), Some(&b"data"[..]));
    }

    #[test]
    fn packet_request_path_placement_appends_session_then_seq() {
        let o = base(serde_json::json!({"mode": "packet-up", "path": "p"}));
        let (r, _) = packet_request(
            &o,
            &XhttpUrl::new(true, "a.test", &o),
            "sid",
            "0",
            Bytes::from_static(b"x"),
        )
        .unwrap();
        assert_eq!(r.method(), Method::POST);
        assert_eq!(r.uri().to_string(), "https://a.test/p/sid/0");
        assert!(hdr(&r, "referer").starts_with("https://a.test/p/?x_padding=X"));
        assert_eq!(hdr(&r, "content-type"), "");
    }

    #[test]
    fn uplink_data_in_headers_is_base64url_split_by_chunk_size() {
        let o = base(
            serde_json::json!({"mode": "packet-up", "uplink_data_placement": "header", "uplink_chunk_size": 10}),
        );
        let (r, body) = packet_request(
            &o,
            &XhttpUrl::new(true, "h", &o),
            "s",
            "1",
            Bytes::from(vec![0u8; 100]),
        )
        .unwrap();
        assert!(body.is_none());
        assert_eq!(hdr(&r, "content-length"), "0");
        assert_eq!(hdr(&r, "x-data-0"), "A".repeat(64));
        assert_eq!(hdr(&r, "x-data-1"), "A".repeat(64));
        assert_eq!(hdr(&r, "x-data-2"), "A".repeat(6));
        assert_eq!(hdr(&r, "x-data-3"), "");
    }

    #[test]
    fn uplink_data_in_cookies_comes_before_the_session_cookie() {
        let o = base(
            serde_json::json!({"mode": "packet-up", "uplink_data_placement": "cookie", "session_placement": "cookie", "seq_placement": "cookie"}),
        );
        let (r, _) = packet_request(
            &o,
            &XhttpUrl::new(true, "h", &o),
            "sid",
            "3",
            Bytes::from_static(b"hello world"),
        )
        .unwrap();
        assert_eq!(
            hdr(&r, "cookie"),
            "x_data_0=aGVsbG8gd29ybGQ; x_session=sid; x_seq=3"
        );
        assert_eq!(r.uri().to_string(), "https://h/");
    }

    #[test]
    fn padding_in_a_custom_header_and_in_a_cookie() {
        let o = base(
            serde_json::json!({"x_padding_obfs_mode": true, "x_padding_placement": "header", "x_padding_header": "X-Pad", "x_padding_bytes": 5}),
        );
        let r = stream_request(&o, &XhttpUrl::new(true, "h", &o), "", false).unwrap();
        assert_eq!(hdr(&r, "x-pad"), "XXXXX");
        let o = base(
            serde_json::json!({"x_padding_obfs_mode": true, "x_padding_placement": "cookie", "x_padding_bytes": 3}),
        );
        let r = stream_request(&o, &XhttpUrl::new(true, "h", &o), "", false).unwrap();
        assert_eq!(hdr(&r, "cookie"), "x_padding=XXX");
        let o = base(
            serde_json::json!({"x_padding_obfs_mode": true, "x_padding_header": "X-Ref", "x_padding_key": "k", "x_padding_bytes": 2, "path": "/a?q=1"}),
        );
        let r = stream_request(&o, &XhttpUrl::new(true, "h", &o), "", false).unwrap();
        assert_eq!(hdr(&r, "x-ref"), "https://h/a/?k=XX");
    }

    #[test]
    fn tokenish_padding_hits_the_huffman_target() {
        assert_eq!(huffman_len("0"), 1);
        assert_eq!(huffman_len("abc"), 2);
        assert_eq!(huffman_len("XZ"), 2);
        for target in [1usize, 37, 100, 500] {
            let t = tokenish(target);
            assert!(huffman_len(&t).abs_diff(target) <= 2, "{target} {t}");
            assert!(t.bytes().all(|b| b.is_ascii_alphanumeric()));
        }
    }

    #[test]
    fn query_set_reencodes_and_sorts_like_go() {
        assert_eq!(
            query_set("b=2&a=1&c=x%20y", "k", "v w"),
            "a=1&b=2&c=x+y&k=v+w"
        );
        assert_eq!(query_set("k=1&k=2&bad;x=1", "k", "3"), "k=3");
        assert_eq!(query_set("", "a/b", "é"), "a%2Fb=%C3%A9");
    }

    #[test]
    fn chrome_version_and_client_hints_follow_the_reference() {
        assert_eq!(chrome_version(332, 0.0), 152);
        assert_eq!(chrome_version(332, 0.99), 149);
        assert_eq!(chrome_version(0, 0.0), 143);
        assert_eq!(
            chrome_ch_ua(150),
            "\"Not;A=Brand\";v=\"8\", \"Chromium\";v=\"150\", \"Google Chrome\";v=\"150\""
        );
        assert_eq!(
            chrome_ch_ua(151),
            "\"Not=A?Brand\";v=\"99\", \"Google Chrome\";v=\"151\", \"Chromium\";v=\"151\""
        );
    }

    #[test]
    fn session_ids_come_from_the_table_or_are_uuids() {
        let o = base(serde_json::json!({"session_id_table": "ab", "session_id_length": 40}));
        let id = session_id(&o);
        assert_eq!(id.len(), 40);
        assert!(id.bytes().all(|b| b == b'a' || b == b'b'));
        let id = session_id(&base(serde_json::json!({})));
        assert!(uuid::Uuid::parse_str(&id).is_ok());
    }

    #[test]
    fn header_list_size_counts_rfc7541_overhead() {
        let r = Request::builder()
            .method(Method::POST)
            .uri("https://h/p")
            .header("a", "bc")
            .body(())
            .unwrap();
        assert_eq!(
            header_list_size(&r),
            (7 + 4 + 32) + (7 + 5 + 32) + (10 + 1 + 32) + (5 + 2 + 32) + (1 + 2 + 32)
        );
    }

    #[test]
    fn packets_in_headers_or_cookies_fit_the_header_budget() {
        for placement in ["header", "cookie"] {
            let o =
                base(serde_json::json!({"mode": "packet-up", "uplink_data_placement": placement}));
            let url = XhttpUrl::new(true, "a.test", &o);
            for budget in [4416usize, 8192] {
                let cap = packet_cap(
                    &o,
                    &url,
                    "0c6f4cbd-6a43-4e5b-9cd6-1d8e5c3f6b01",
                    "999999",
                    budget,
                )
                .unwrap();
                assert!(cap > budget / 3, "{placement} {budget} {cap}");
                for _ in 0..20 {
                    let (r, _) = packet_request(
                        &o,
                        &url,
                        "0c6f4cbd-6a43-4e5b-9cd6-1d8e5c3f6b01",
                        "999999",
                        Bytes::from(vec![7u8; cap]),
                    )
                    .unwrap();
                    assert!(
                        header_list_size(&r) <= budget,
                        "{placement} {budget} {}",
                        header_list_size(&r)
                    );
                }
            }
        }
        let o = base(serde_json::json!({"mode": "packet-up"}));
        assert_eq!(
            packet_cap(&o, &XhttpUrl::new(true, "h", &o), "s", "1", 8192).unwrap(),
            usize::MAX
        );
    }

    #[test]
    fn post_size_and_interval_defaults_follow_the_reference() {
        let o = base(serde_json::json!({"mode": "packet-up"}));
        assert_eq!(post_interval(&o), XrayRange { from: 30, to: 30 });
        assert_eq!(
            max_each_post(&o),
            XrayRange {
                from: 1_000_000,
                to: 1_000_000
            }
        );
        let o = base(
            serde_json::json!({"mode": "packet-up", "sc_min_posts_interval_ms": "10-50", "sc_max_each_post_bytes": 4096}),
        );
        assert_eq!(post_interval(&o), XrayRange { from: 10, to: 50 });
        assert_eq!(
            max_each_post(&o),
            XrayRange {
                from: 4096,
                to: 4096
            }
        );
    }

    #[test]
    fn rand_between_excludes_the_upper_bound_like_xray() {
        assert_eq!(rand_between(XrayRange { from: 5, to: 5 }), 5);
        for _ in 0..200 {
            assert_eq!(rand_between(XrayRange { from: 3, to: 4 }), 3);
        }
    }

    #[test]
    fn cookie_placement_preserves_user_cookie_header() {
        let o = base(serde_json::json!({
            "mode": "packet-up",
            "headers": { "Cookie": "user=1" },
            "session_placement": "cookie",
            "session_key": "sid",
            "x_padding_bytes": 4
        }));
        let req = stream_request(&o, &XhttpUrl::new(true, "h", &o), "abc", false).unwrap();
        let cookie = req.headers().get("cookie").unwrap().to_str().unwrap();
        assert!(cookie.contains("user=1"), "{cookie}");
        assert!(cookie.contains("sid=abc"), "{cookie}");
    }

    #[test]
    fn rand_from_and_padding_stay_bounded_on_adversarial_inputs() {
        // Charset > 256 bytes previously triggered an infinite synchronous loop (`limit == 0`).
        let wide = vec![b'x'; 300];
        let s = rand_from(16, &wide);
        assert_eq!(s.len(), 16);
        assert!(rand_from(16, &[]).is_empty());
        // Non-ASCII byte in charset must still stop at exact `n` characters, never overshooting.
        assert_eq!(rand_from(1, &[0x80]).chars().count(), 1);
        assert_eq!(rand_from(5, &[0x80, 0xff]).chars().count(), 5);

        let mut o = base(serde_json::json!({}));
        o.x_padding_bytes = XrayRange {
            from: i32::MAX,
            to: i32::MAX,
        };
        assert_eq!(
            padding(&o).len(),
            awgm_proto::xhttp::MAX_XHTTP_PADDING_BYTES as usize
        );
        o.session_id_table = "0123456789abcdef".into();
        o.session_id_length = XrayRange {
            from: i32::MAX,
            to: i32::MAX,
        };
        assert_eq!(
            session_id(&o).len(),
            awgm_proto::xhttp::MAX_XHTTP_SESSION_ID_LEN as usize
        );
        o.session_id_table = "ab\u{00e9}".into();
        assert_eq!(session_id(&o).len(), 36);
    }
}
