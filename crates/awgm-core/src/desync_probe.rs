use std::collections::HashMap;
use std::io::{self, Read};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow, bail};
use awgm_desync::v1;
use awgm_desync::v1::adaptive::strategy_id;
use awgm_desync::v1::options::{self, Rec};
use awgm_desync::v2::gojson::{J, to_indented};
use awgm_outbound::desync_v1::DesyncV1Outbound;
use awgm_outbound::direct::{DialOptions, DirectOutbound};
use awgm_proto::config::{DnsConfig, DnsServerConfig};
use awgm_proto::duration::parse_go_duration_strict;
use awgm_proto::{DomainResolver, Outbound, OutboundLookup, OutboundRef, ProxyStream, TargetAddr};
use awgm_router::DnsServer;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt,
};
use tokio_rustls::rustls;

const FLAGS: &[&str] = &[
    "options",
    "strategy",
    "target",
    "protocol",
    "timeout",
    "max-bytes",
    "dns-server",
    "interface",
    "routing-mark",
    "sni",
    "http-host",
];

struct Flags {
    options: String,
    strategy: String,
    target: Option<String>,
    protocol: Option<String>,
    timeout: Duration,
    max_bytes: i64,
    dns: Vec<String>,
    iface: Option<String>,
    mark: Option<u32>,
    sni: String,
    http_host: String,
}

fn flags(args: &[String]) -> Result<Flags> {
    let mut f = Flags {
        options: String::new(),
        strategy: String::new(),
        target: None,
        protocol: None,
        timeout: Duration::from_secs(10),
        max_bytes: 65536,
        dns: Vec::new(),
        iface: None,
        mark: None,
        sni: String::new(),
        http_host: String::new(),
    };
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let Some(body) = arg.strip_prefix("--") else {
            bail!("unknown command {arg:?} for \"awgm-core desync probe\"");
        };
        let (name, inline) = match body.split_once('=') {
            Some((n, v)) => (n, Some(v.to_string())),
            None => (body, None),
        };
        if !FLAGS.contains(&name) {
            bail!("unknown flag: --{name}");
        }
        let v = match inline {
            Some(v) => v,
            None => it
                .next()
                .cloned()
                .ok_or_else(|| anyhow!("flag needs an argument: --{name}"))?,
        };
        let bad = |why: &str| anyhow!("invalid argument {v:?} for \"--{name}\" flag: {why}");
        match name {
            "options" => f.options = v,
            "strategy" => f.strategy = v,
            "target" => f.target = Some(v),
            "protocol" => f.protocol = Some(v),
            "timeout" => {
                f.timeout = parse_go_duration_strict(&v, "--timeout")
                    .map_err(|_| bad(&format!("time: invalid duration {v:?}")))?
            }
            "max-bytes" => {
                f.max_bytes = v
                    .parse()
                    .map_err(|_| bad(&format!("strconv.ParseInt: parsing {v:?}: invalid syntax")))?
            }
            "dns-server" => f.dns.push(v),
            "interface" => f.iface = Some(v),
            "routing-mark" => {
                f.mark = Some(v.parse().map_err(|_| {
                    bad(&format!("strconv.ParseUint: parsing {v:?}: invalid syntax"))
                })?)
            }
            "sni" => f.sni = v,
            _ => f.http_host = v,
        }
    }
    Ok(f)
}

struct Url {
    scheme: String,
    host: String,
    hostname: String,
    port: String,
    path: String,
    query: Option<String>,
    user: bool,
    fragment: bool,
}

fn parse_url(s: &str) -> Option<Url> {
    let (scheme, rest) = s.split_once("://")?;
    if !scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
    {
        return None;
    }
    let (rest, fragment) = rest
        .split_once('#')
        .map_or((rest, false), |(r, _)| (r, true));
    let (rest, query) = rest
        .split_once('?')
        .map_or((rest, None), |(r, q)| (r, Some(q.to_string())));
    let (auth, path) = rest.find('/').map_or((rest, ""), |i| rest.split_at(i));
    let (user, host) = auth
        .rsplit_once('@')
        .map_or((false, auth), |(_, h)| (true, h));
    let (hostname, port) = match host.strip_prefix('[') {
        Some(r) => {
            let (h, tail) = r.split_once(']')?;
            (
                h,
                if tail.is_empty() {
                    ""
                } else {
                    tail.strip_prefix(':')?
                },
            )
        }
        None => host.rsplit_once(':').unwrap_or((host, "")),
    };
    if !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(Url {
        scheme: scheme.to_ascii_lowercase(),
        host: host.to_string(),
        hostname: hostname.to_string(),
        port: port.to_string(),
        path: path.to_string(),
        query,
        user,
        fragment,
    })
}

fn split_host_port(s: &str) -> Option<(&str, &str)> {
    if let Some(r) = s.strip_prefix('[') {
        let (h, tail) = r.split_once(']')?;
        return Some((h, tail.strip_prefix(':')?));
    }
    let (h, p) = s.rsplit_once(':')?;
    (!h.contains(':')).then_some((h, p))
}

fn join_host_port(h: &str, p: &str) -> String {
    if h.contains(':') {
        format!("[{h}]:{p}")
    } else {
        format!("{h}:{p}")
    }
}

fn probe_address(target: &str, protocol: &str) -> Result<(String, String, u16)> {
    let mut address = target.to_string();
    if protocol == "http" {
        let u = parse_url(target)
            .filter(|u| !u.hostname.is_empty() && !u.user)
            .filter(|u| u.scheme == "http" || u.scheme == "https")
            .ok_or_else(|| anyhow!("http target must be an http(s) URL without credentials"))?;
        address = if u.port.is_empty() {
            join_host_port(&u.hostname, if u.scheme == "https" { "443" } else { "80" })
        } else {
            u.host
        };
    }
    if let Some((h, p)) = split_host_port(&address)
        && !h.is_empty()
        && p.bytes().all(|b| b.is_ascii_digit())
        && let Ok(port @ 1..) = p.parse::<u16>()
    {
        let host = h.to_string();
        return Ok((address, host, port));
    }
    bail!("target must contain a host and a numeric port (1..65535)")
}

fn read_options(path: &str) -> Result<String> {
    let f = std::fs::File::open(path).map_err(|e| anyhow!("open {path}: {}", io_text(&e)))?;
    let mut data = Vec::new();
    f.take(131_073).read_to_end(&mut data)?;
    if data.len() > 131_072 {
        bail!("options exceeds 128 KiB");
    }
    Ok(String::from_utf8_lossy(&data).into_owned())
}

fn dns_servers(uris: &[String]) -> Result<Vec<DnsServerConfig>> {
    let fallback = ["udp://1.1.1.1".to_string()];
    let uris = if uris.is_empty() { &fallback[..] } else { uris };
    if uris.len() > 8 {
        bail!("at most 8 probe DNS servers");
    }
    let mut parsed = Vec::new();
    let mut bootstrap = None;
    for (i, input) in uris.iter().enumerate() {
        let input = match input.parse::<IpAddr>() {
            _ if input.contains("://") => input.clone(),
            Ok(IpAddr::V6(ip)) => format!("udp://[{ip}]"),
            Ok(ip) => format!("udp://{ip}"),
            Err(_) => format!("udp://{input}"),
        };
        let u = parse_url(&input)
            .filter(|u| !u.hostname.is_empty() && !u.user && !u.fragment && u.query.is_none())
            .ok_or_else(|| anyhow!("invalid probe DNS URI {input:?}"))?;
        if !["udp", "tcp", "tls", "https", "quic", "h3"].contains(&u.scheme.as_str()) {
            bail!("unsupported probe DNS scheme {:?}", u.scheme);
        }
        let web = u.scheme == "https" || u.scheme == "h3";
        if !web && !u.path.is_empty() && u.path != "/" {
            bail!("DNS URI path requires HTTPS");
        }
        let numeric = u.hostname.parse::<IpAddr>().is_ok();
        if numeric && bootstrap.is_none() {
            bootstrap = Some(format!("probe-dns-{i}"));
        }
        parsed.push((u, numeric, web));
    }
    let mut servers = Vec::new();
    for (i, (u, numeric, web)) in parsed.into_iter().enumerate() {
        let port = match u.scheme.as_str() {
            _ if !u.port.is_empty() => u
                .port
                .parse::<u16>()
                .ok()
                .filter(|p| *p != 0)
                .ok_or_else(|| anyhow!("invalid DNS port"))?,
            "tls" | "quic" => 853,
            "https" | "h3" => 443,
            _ => 53,
        };
        if !numeric && bootstrap.is_none() {
            bail!("named probe DNS endpoint requires a numeric --dns-server bootstrap");
        }
        let path = web.then(|| match u.path.as_str() {
            "" => "/dns-query".to_string(),
            p => p.to_string(),
        });
        servers.push((
            numeric,
            DnsServerConfig {
                tag: format!("probe-dns-{i}"),
                server_type: Some(u.scheme),
                server: Some(u.hostname),
                server_port: Some(port),
                path,
                address_resolver: if numeric { None } else { bootstrap.clone() },
                ..Default::default()
            },
        ));
    }
    servers.sort_by_key(|(numeric, _)| !numeric);
    Ok(servers.into_iter().map(|(_, s)| s).collect())
}

struct Plan {
    protocol: String,
    target: String,
    host: String,
    port: u16,
    url: Option<Url>,
    sni: String,
    http_host: String,
    opts: Rec,
    iface: Option<String>,
    mark: Option<u32>,
    dns: Vec<DnsServerConfig>,
    timeout: Duration,
    max_bytes: u64,
}

fn plan(args: &[String]) -> Result<Plan> {
    let f = flags(args)?;
    let target = f
        .target
        .ok_or_else(|| anyhow!("required flag(s) \"target\" not set"))?;
    let lower = target.to_ascii_lowercase();
    let protocol = f.protocol.unwrap_or_else(|| {
        let web = lower.starts_with("https://") || lower.starts_with("http://");
        if web { "http" } else { "tls" }.to_string()
    });
    if f.timeout < Duration::from_secs(1)
        || f.timeout > Duration::from_secs(15)
        || !(1024..=1_048_576).contains(&f.max_bytes)
    {
        bail!("timeout must be 1s..15s and max-bytes 1024..1048576");
    }
    if protocol != "tls" && protocol != "http" {
        bail!("desync: protocol {protocol:?} unavailable; QUIC requires with_quic build");
    }
    let (_, host, port) = probe_address(&target, &protocol)?;
    let (mut sni, mut http_host) = (f.sni, f.http_host);
    if !http_host.is_empty() && protocol != "http" {
        bail!("--http-host requires an HTTP(S) URL");
    }
    let url = if protocol == "http" {
        parse_url(&target)
    } else {
        None
    };
    if let Some(u) = &url {
        if http_host.is_empty() && !sni.is_empty() {
            http_host = match u.port.as_str() {
                "" => sni.clone(),
                p => join_host_port(&sni, p),
            };
        }
        if !http_host.is_empty() {
            let h = parse_url(&format!("http://{http_host}"))
                .filter(|h| !h.hostname.is_empty() && h.host == http_host && !h.user)
                .filter(|h| h.path.is_empty() && h.query.is_none() && !h.fragment)
                .filter(|_| !http_host.contains([' ', '\t', '\r', '\n']))
                .ok_or_else(|| anyhow!("--http-host must be a hostname with an optional port"))?;
            if sni.is_empty() {
                sni = h.hostname;
            }
        }
    }
    if !f.options.is_empty() && !f.strategy.is_empty() {
        bail!("use either --options or --strategy");
    }
    let input = match f.options.as_str() {
        "" => f.strategy,
        path => read_options(path)?,
    };
    let opts = v1::decode_strategy(&input).map_err(|e| anyhow!(e))?;
    let dns = dns_servers(&f.dns)?;
    let opts = v1::normalize(opts).map_err(|e| anyhow!(e))?;
    options::validate_engine(&opts).map_err(|e| anyhow!(e))?;
    if sni.is_empty() {
        sni = host.clone();
    }
    Ok(Plan {
        protocol,
        target,
        host,
        port,
        url,
        sni,
        http_host,
        opts,
        iface: f.iface.filter(|i| !i.is_empty()),
        mark: f.mark.filter(|m| *m != 0),
        dns,
        timeout: f.timeout,
        max_bytes: f.max_bytes as u64,
    })
}

struct Report {
    success: bool,
    protocol: String,
    target: String,
    options: J,
    latency: f64,
    duration: f64,
    bytes: u64,
    throughput: f64,
    status: u16,
    tls_version: u16,
    error: String,
    error_kind: String,
    stage: String,
    attempts: Vec<(String, J)>,
    selected: String,
    outbound: Option<J>,
    server_name: String,
    http_host: String,
    redirect_url: String,
    dialed: Option<SocketAddr>,
}

fn num(x: f64) -> J {
    J::Num(format!("{x}"))
}

fn put(o: &mut Vec<(String, J)>, k: &str, v: &str) {
    if !v.is_empty() {
        o.push((k.to_string(), J::Str(v.to_string())));
    }
}

impl Report {
    fn json(&self) -> J {
        let mut o = vec![
            ("success".to_string(), J::Bool(self.success)),
            ("protocol".to_string(), J::Str(self.protocol.clone())),
            ("target".to_string(), J::Str(self.target.clone())),
            ("options".to_string(), self.options.clone()),
            ("latency_ms".to_string(), num(self.latency)),
            ("duration_ms".to_string(), num(self.duration)),
            ("bytes".to_string(), J::Num(self.bytes.to_string())),
        ];
        if self.throughput != 0.0 {
            o.push(("throughput_bps".to_string(), num(self.throughput)));
        }
        for (k, v) in [("status", self.status), ("tls_version", self.tls_version)] {
            if v != 0 {
                o.push((k.to_string(), J::Num(v.to_string())));
            }
        }
        put(&mut o, "error", &self.error);
        put(&mut o, "error_kind", &self.error_kind);
        put(&mut o, "stage", &self.stage);
        if !self.attempts.is_empty() {
            let list = self.attempts.iter().map(|(id, opts)| {
                J::Obj(vec![
                    ("strategy".to_string(), J::Str(id.clone())),
                    ("options".to_string(), opts.clone()),
                ])
            });
            o.push(("attempts".to_string(), J::Arr(list.collect())));
        }
        put(&mut o, "selected_strategy", &self.selected);
        if let Some(ob) = &self.outbound {
            o.push(("outbound".to_string(), ob.clone()));
        }
        put(&mut o, "server_name", &self.server_name);
        put(&mut o, "http_host", &self.http_host);
        put(&mut o, "redirect_url", &self.redirect_url);
        J::Obj(o)
    }
}

fn effective(p: &Plan) -> J {
    let mut items = match options::options_json(&p.opts) {
        J::Obj(items) => items,
        _ => Vec::new(),
    };
    if let Some(i) = &p.iface {
        items.push(("bind_interface".to_string(), J::Str(i.clone())));
    }
    if let Some(m) = p.mark {
        items.push(("routing_mark".to_string(), J::Str(format!("0x{m:x}"))));
    }
    items.sort_by(|a, b| a.0.cmp(&b.0));
    J::Obj(items)
}

fn outbound(o: &J) -> J {
    let mut items: Vec<(String, J)> = match o {
        J::Obj(items) => items
            .iter()
            .filter(|(k, _)| !["preset", "strategy", "adaptive", "auto_tune"].contains(&k.as_str()))
            .cloned()
            .collect(),
        _ => Vec::new(),
    };
    items.push(("type".to_string(), J::Str("desync".to_string())));
    items.push(("tag".to_string(), J::Str("dpi".to_string())));
    items.push(("auto_tune".to_string(), J::Bool(false)));
    items.sort_by(|a, b| a.0.cmp(&b.0));
    J::Obj(items)
}

type Fail = (String, Option<&'static str>);

fn ms(d: Duration) -> f64 {
    d.as_micros() as f64 / 1000.0
}

fn rustls_err(e: &io::Error) -> Option<&rustls::Error> {
    e.get_ref()?.downcast_ref()
}

fn io_text(e: &io::Error) -> String {
    match rustls_err(e) {
        Some(t @ rustls::Error::InvalidCertificate(_)) => {
            return format!("tls: failed to verify certificate: {t}");
        }
        Some(t) => return t.to_string(),
        None => {}
    }
    if e.kind() == io::ErrorKind::UnexpectedEof {
        return "EOF".to_string();
    }
    let s = e.to_string();
    s.split(" (os error").next().unwrap_or(&s).to_lowercase()
}

fn io_kind(e: &io::Error) -> Option<&'static str> {
    if let Some(rustls::Error::InvalidCertificate(_)) = rustls_err(e) {
        return Some("certificate");
    }
    match e.kind() {
        io::ErrorKind::TimedOut => Some("timeout"),
        io::ErrorKind::ConnectionReset => Some("connection_reset"),
        io::ErrorKind::ConnectionRefused => Some("connection_refused"),
        _ => None,
    }
}

fn io_fail(e: io::Error) -> Fail {
    (io_text(&e), io_kind(&e))
}

fn stage_kind(stage: &str) -> &'static str {
    match stage {
        "http_status" => "http_status",
        "redirect" => "redirect",
        "dns" => "dns",
        "setup" => "setup",
        "body" => "response_body",
        _ => "transport",
    }
}

struct ProbeDirect(OutboundRef);

impl OutboundLookup for ProbeDirect {
    fn get_outbound(&self, tag: &str) -> Option<OutboundRef> {
        (tag == "probe-direct").then(|| Arc::clone(&self.0))
    }
}

struct Resolver {
    server: DnsServer,
    tags: Vec<String>,
    _lookup: Option<Arc<dyn OutboundLookup>>,
}

fn resolver(p: &Plan) -> Result<Resolver> {
    let mut servers = p.dns.clone();
    let lookup = (p.iface.is_some() || p.mark.is_some()).then(|| {
        for s in &mut servers {
            s.detour = Some("probe-direct".to_string());
        }
        let dial = DialOptions {
            routing_mark: p.mark,
            bind_interface: p.iface.clone(),
            connect_timeout: Duration::from_secs(3),
            ..Default::default()
        };
        let direct: OutboundRef = Arc::new(DirectOutbound::new("probe-direct".to_string(), dial));
        Arc::new(ProbeDirect(direct)) as Arc<dyn OutboundLookup>
    });
    let tags: Vec<String> = servers.iter().map(|s| s.tag.clone()).collect();
    let cfg = DnsConfig {
        final_server: tags.first().cloned(),
        servers,
        ..Default::default()
    };
    let server = DnsServer::from_config_with_deps(
        &cfg,
        None,
        p.mark,
        Arc::new(HashMap::new()),
        lookup.as_ref().map(Arc::downgrade),
    )?;
    Ok(Resolver {
        server,
        tags,
        _lookup: lookup,
    })
}

async fn lookup(d: &Resolver, host: &str) -> Result<Vec<IpAddr>, Fail> {
    let mut last = format!("no addresses for {host}");
    for tag in &d.tags {
        let query = d.server.resolve_host(host, Some(tag), Some("prefer_ipv4"));
        match tokio::time::timeout(Duration::from_secs(2), query).await {
            Ok(Ok(mut ips)) if !ips.is_empty() => {
                ips.sort_by_key(|ip| ip.is_ipv6());
                return Ok(ips);
            }
            Ok(Ok(_)) => last = format!("no addresses for {host}"),
            Ok(Err(e)) => last = format!("lookup {host}: {e:#}"),
            Err(_) => last = format!("lookup {host}: i/o timeout"),
        }
    }
    Err((last, None))
}

fn dial_fail(e: &anyhow::Error, dst: SocketAddr) -> Fail {
    let top = e.to_string();
    if top.starts_with("TCP connect timeout") {
        return (format!("dial tcp {dst}: i/o timeout"), Some("timeout"));
    }
    match e.downcast_ref::<io::Error>() {
        Some(io) if top.starts_with("TCP connect failed") => (
            format!("dial tcp {dst}: connect: {}", io_text(io)),
            io_kind(io),
        ),
        _ => {
            let io = e.chain().find_map(|c| c.downcast_ref::<io::Error>());
            (format!("{e:#}"), io.and_then(io_kind))
        }
    }
}

async fn dial(
    out: &DesyncV1Outbound,
    p: &Plan,
    r: &mut Report,
    ips: &[IpAddr],
) -> Result<ProxyStream, Fail> {
    r.attempts.push((strategy_id(&p.opts), effective(p)));
    let mut last = ("no addresses".to_string(), None);
    for ip in ips {
        let dst = SocketAddr::new(*ip, p.port);
        r.dialed = Some(dst);
        match out.dial_tcp(&TargetAddr::Ip(dst)).await {
            Ok(s) => return Ok(s),
            Err(e) => last = dial_fail(&e, dst),
        }
    }
    Err(last)
}

async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
    s: S,
    sni: &str,
) -> Result<tokio_rustls::client::TlsStream<S>, Fail> {
    let cfg = awgm_crypto::tls::build_tls_client_config(&[], false)
        .map_err(|e| (format!("{e:#}"), None))?;
    let name = rustls::pki_types::ServerName::try_from(sni.to_string())
        .map_err(|e| (format!("tls: {e}"), None))?;
    tokio_rustls::TlsConnector::from(cfg)
        .connect(name, s)
        .await
        .map_err(io_fail)
}

async fn line<R: AsyncBufRead + Unpin>(rd: &mut R, budget: &mut u64) -> Result<String, Fail> {
    let mut buf = Vec::new();
    let n = (&mut *rd)
        .take(*budget)
        .read_until(b'\n', &mut buf)
        .await
        .map_err(io_fail)?;
    if !buf.ends_with(b"\n") {
        let msg = match n {
            0 => "EOF",
            _ if n as u64 == *budget => {
                "net/http: server response headers exceeded 32768 bytes; aborted"
            }
            _ => "unexpected EOF",
        };
        return Err((msg.to_string(), None));
    }
    *budget -= n as u64;
    Ok(String::from_utf8_lossy(&buf)
        .trim_end_matches(['\r', '\n'])
        .to_string())
}

async fn head<R: AsyncBufRead + Unpin>(rd: &mut R) -> Result<(u16, Vec<(String, String)>), Fail> {
    let mut budget = 32768u64;
    loop {
        let status = line(rd, &mut budget).await?;
        let code = status
            .strip_prefix("HTTP/1.")
            .and_then(|l| l.get(2..5))
            .and_then(|c| c.parse::<u16>().ok())
            .filter(|c| *c >= 100)
            .ok_or_else(|| (format!("malformed HTTP response {status:?}"), None))?;
        let mut headers = Vec::new();
        loop {
            let l = line(rd, &mut budget).await?;
            if l.is_empty() {
                break;
            }
            if let Some((k, v)) = l.split_once(':') {
                headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
            }
        }
        if code >= 200 || code == 101 {
            return Ok((code, headers));
        }
    }
}

fn header<'a>(hs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    hs.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
}

async fn skip<R: AsyncBufRead + Unpin>(rd: &mut R, want: u64) -> io::Result<u64> {
    tokio::io::copy(&mut (&mut *rd).take(want), &mut tokio::io::sink()).await
}

async fn body<R: AsyncBufRead + Unpin>(
    rd: &mut R,
    hs: &[(String, String)],
    status: u16,
    max: u64,
) -> Result<u64, (u64, Fail)> {
    let eof = |n| (n, ("unexpected EOF".to_string(), None));
    if status == 204 || status == 304 {
        return Ok(0);
    }
    let chunked =
        header(hs, "transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    if !chunked {
        let len = header(hs, "content-length").and_then(|v| v.parse::<u64>().ok());
        let want = len.map_or(max, |l| l.min(max));
        let n = skip(rd, want).await.map_err(|e| (0, io_fail(e)))?;
        return if len.is_some() && n < want {
            Err(eof(n))
        } else {
            Ok(n)
        };
    }
    let mut n = 0;
    while n < max {
        let mut size = String::new();
        if rd.read_line(&mut size).await.map_err(|e| (n, io_fail(e)))? == 0 {
            return Err(eof(n));
        }
        let hex = size.split(';').next().unwrap_or("").trim();
        let size = u64::from_str_radix(hex, 16)
            .map_err(|_| (n, ("malformed chunked encoding".to_string(), None)))?;
        if size == 0 {
            break;
        }
        let want = size.min(max - n);
        let got = skip(rd, want).await.map_err(|e| (n, io_fail(e)))?;
        n += got;
        if got < want {
            return Err(eof(n));
        }
        let mut crlf = String::new();
        rd.read_line(&mut crlf).await.map_err(|e| (n, io_fail(e)))?;
    }
    Ok(n)
}

fn request_uri(u: &Url) -> String {
    let path = if u.path.is_empty() { "/" } else { &u.path };
    match &u.query {
        Some(q) if !q.is_empty() => format!("{path}?{q}"),
        _ => path.to_string(),
    }
}

fn resolve(u: &Url, loc: &str) -> String {
    if parse_url(loc).is_some() {
        return loc.to_string();
    }
    if let Some(rest) = loc.strip_prefix("//") {
        return format!("{}://{rest}", u.scheme);
    }
    let base = format!("{}://{}", u.scheme, u.host);
    if loc.starts_with('/') {
        return base + loc;
    }
    let dir = u.path.rfind('/').map_or("/", |i| &u.path[..=i]);
    format!("{base}{dir}{loc}")
}

async fn http<S: AsyncRead + AsyncWrite + Unpin>(
    s: S,
    p: &Plan,
    u: &Url,
    r: &mut Report,
    stage: &mut &'static str,
    start: Instant,
) -> Result<(), Fail> {
    let get = |(m, k): Fail| (format!("Get {:?}: {m}", p.target), k);
    let mut rd = tokio::io::BufReader::new(s);
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Go-http-client/1.1\r\nConnection: close\r\n\r\n",
        request_uri(u),
        r.http_host
    );
    let w = rd.get_mut();
    w.write_all(req.as_bytes())
        .await
        .map_err(|e| get(io_fail(e)))?;
    w.flush().await.map_err(|e| get(io_fail(e)))?;
    let (status, headers) = head(&mut rd).await.map_err(get)?;
    r.status = status;
    r.latency = ms(start.elapsed());
    if (300..400).contains(&status) {
        *stage = "redirect";
        r.redirect_url = header(&headers, "location")
            .filter(|l| !l.is_empty())
            .map(|l| resolve(u, l))
            .unwrap_or_default();
        let msg = format!(
            "HTTP redirect {status}; probe the final URL explicitly: {}",
            r.redirect_url
        );
        return Err((msg, None));
    }
    if !(200..400).contains(&status) {
        *stage = "http_status";
        return Err((format!("HTTP status {status}"), None));
    }
    let begin = Instant::now();
    *stage = "body";
    let (n, err) = match body(&mut rd, &headers, status, p.max_bytes).await {
        Ok(n) => (n, None),
        Err((n, f)) => (n, Some(f)),
    };
    r.bytes = n;
    if let Some(f) = err {
        return Err(f);
    }
    let secs = begin.elapsed().as_secs_f64();
    if n > 0 && secs > 0.0 {
        r.throughput = n as f64 / secs;
    }
    Ok(())
}

async fn exchange(
    p: &Plan,
    r: &mut Report,
    stage: &mut &'static str,
    start: Instant,
) -> Result<(), Fail> {
    let dns = resolver(p).map_err(|e| (format!("{e:#}"), None))?;
    let ips = match p.host.parse::<IpAddr>() {
        Ok(ip) => vec![ip],
        Err(_) => {
            *stage = "dns";
            lookup(&dns, &p.host).await?
        }
    };
    let dial_opts = DialOptions {
        routing_mark: p.mark,
        bind_interface: p.iface.clone(),
        connect_timeout: p.timeout,
        ..Default::default()
    };
    let out = DesyncV1Outbound::new("desync-probe", p.opts.clone(), dial_opts);
    *stage = "connect";
    let Some(u) = &p.url else {
        let s = dial(&out, p, r, &ips).await?;
        *stage = "tls";
        let tls = handshake(s, &p.sni).await?;
        r.latency = ms(start.elapsed());
        r.tls_version = tls.get_ref().1.protocol_version().map_or(0, u16::from);
        return Ok(());
    };
    r.http_host = match p.http_host.as_str() {
        "" => u.host.clone(),
        h => h.to_string(),
    };
    *stage = "http";
    let get = |(m, k): Fail| (format!("Get {:?}: {m}", p.target), k);
    let s = dial(&out, p, r, &ips).await.map_err(get)?;
    if u.scheme == "https" {
        let tls = handshake(s, &p.sni).await.map_err(get)?;
        http(tls, p, u, r, stage, start).await
    } else {
        http(s, p, u, r, stage, start).await
    }
}

fn deadline(p: &Plan, stage: &str, dialed: Option<SocketAddr>) -> Fail {
    let msg = match (stage, dialed) {
        ("connect", Some(dst)) => format!("dial tcp {dst}: i/o timeout"),
        ("http", _) => format!("Get {:?}: context deadline exceeded", p.target),
        _ => "context deadline exceeded".to_string(),
    };
    (msg, Some("timeout"))
}

async fn run(p: &Plan) -> Report {
    let start = Instant::now();
    let mut r = Report {
        success: false,
        protocol: p.protocol.clone(),
        target: p.target.clone(),
        options: effective(p),
        latency: 0.0,
        duration: 0.0,
        bytes: 0,
        throughput: 0.0,
        status: 0,
        tls_version: 0,
        error: String::new(),
        error_kind: String::new(),
        stage: String::new(),
        attempts: Vec::new(),
        selected: String::new(),
        outbound: None,
        server_name: p.sni.clone(),
        http_host: String::new(),
        redirect_url: String::new(),
        dialed: None,
    };
    let mut stage = "setup";
    let res = tokio::time::timeout(p.timeout, exchange(p, &mut r, &mut stage, start)).await;
    let err = match res {
        Ok(res) => res.err(),
        Err(_) => Some(deadline(p, stage, r.dialed)),
    };
    r.duration = ms(start.elapsed());
    r.success = err.is_none();
    match err {
        Some((msg, kind)) => {
            r.error = msg;
            r.error_kind = kind.unwrap_or_else(|| stage_kind(stage)).to_string();
            r.stage = stage.to_string();
        }
        None => {
            if let Some((id, opts)) = r.attempts.last() {
                r.selected = id.clone();
                r.outbound = Some(outbound(opts));
            }
        }
    }
    r
}

pub fn probe(args: &[String]) -> Result<()> {
    let p = plan(args)?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let r = rt.block_on(run(&p));
    print!("{}", to_indented(&r.json()));
    if !r.success {
        bail!("desync probe failed");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use awgm_desync::v2::gojson::to_compact;
    use std::io::Write as _;
    use std::net::TcpListener;

    const SPLIT: &str =
        r#"{"auto_tune":false,"mode":"split","split_pos":"midsld","udp_mode":"none"}"#;
    const SPLIT_ID: &str = "split:793dcfe048e1c5e13dc1c473994fc54c";

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    fn error(a: &[&str]) -> String {
        match plan(&args(a)) {
            Ok(_) => String::new(),
            Err(e) => format!("{e:#}"),
        }
    }

    fn serve(response: &'static [u8]) -> (u16, std::thread::JoinHandle<String>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let h = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            let mut req = Vec::new();
            let mut b = [0u8; 1024];
            while !req.ends_with(b"\r\n\r\n") {
                let n = c.read(&mut b).unwrap();
                if n == 0 {
                    break;
                }
                req.extend_from_slice(&b[..n]);
            }
            c.write_all(response).unwrap();
            String::from_utf8(req).unwrap()
        });
        (port, h)
    }

    fn go(a: &[&str]) -> Report {
        let mut full = args(&["--strategy", SPLIT, "--timeout", "3s"]);
        full.extend(args(a));
        let p = plan(&full).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(run(&p))
    }

    fn fixed(mut r: Report) -> String {
        r.latency = 0.0;
        r.duration = 0.0;
        r.throughput = 0.0;
        to_compact(&r.json())
    }

    #[test]
    fn input_errors_match_the_reference() {
        let cases: &[(&[&str], &str)] = &[
            (
                &["--strategy", "mode=split"],
                "required flag(s) \"target\" not set",
            ),
            (
                &["--target", "x:1", "--timeout", "0.5s"],
                "timeout must be 1s..15s and max-bytes 1024..1048576",
            ),
            (
                &["--target", "x:1", "--timeout", "16s"],
                "timeout must be 1s..15s and max-bytes 1024..1048576",
            ),
            (
                &["--target", "x:1", "--max-bytes", "1023"],
                "timeout must be 1s..15s and max-bytes 1024..1048576",
            ),
            (
                &["--target", "example.com"],
                "target must contain a host and a numeric port (1..65535)",
            ),
            (
                &["--target", "x:0"],
                "target must contain a host and a numeric port (1..65535)",
            ),
            (
                &["--target", "x:+1"],
                "target must contain a host and a numeric port (1..65535)",
            ),
            (
                &["--target", "a:b:1"],
                "target must contain a host and a numeric port (1..65535)",
            ),
            (
                &["--target", "ftp://x", "--protocol", "http"],
                "http target must be an http(s) URL without credentials",
            ),
            (
                &["--target", "http://u@x/"],
                "http target must be an http(s) URL without credentials",
            ),
            (
                &["--target", "x:1", "--protocol", "foo"],
                "desync: protocol \"foo\" unavailable; QUIC requires with_quic build",
            ),
            (
                &["--target", "x:1", "--http-host", "h"],
                "--http-host requires an HTTP(S) URL",
            ),
            (
                &["--target", "http://x/", "--http-host", "a/b"],
                "--http-host must be a hostname with an optional port",
            ),
            (
                &[
                    "--target",
                    "x:1",
                    "--options",
                    "o.json",
                    "--strategy",
                    "mode=split",
                ],
                "use either --options or --strategy",
            ),
            (
                &["--target", "x:1", "--strategy", "mode=bogus"],
                "unknown desync mode \"bogus\"",
            ),
            (
                &[
                    "--target",
                    "x:1",
                    "--strategy",
                    r#"{"bind_interface":"eth0"}"#,
                ],
                "bind_interface is not a strategy parameter",
            ),
            (
                &["--target", "x:1", "--dns-server", "ftp://1.1.1.1"],
                "unsupported probe DNS scheme \"ftp\"",
            ),
            (
                &["--target", "x:1", "--dns-server", "dns.google"],
                "named probe DNS endpoint requires a numeric --dns-server bootstrap",
            ),
            (
                &["--target", "x:1", "--dns-server", "udp://1.1.1.1/x"],
                "DNS URI path requires HTTPS",
            ),
            (
                &["--target", "x:1", "--dns-server", "1.1.1.1:0"],
                "invalid DNS port",
            ),
            (
                &["--target", "x:1", "--bogus", "1"],
                "unknown flag: --bogus",
            ),
            (
                &["--target", "x:1", "--timeout", "abc"],
                "invalid argument \"abc\" for \"--timeout\" flag: time: invalid duration \"abc\"",
            ),
        ];
        for (a, want) in cases {
            assert_eq!(error(a), *want, "{a:?}");
        }
        assert!(error(&["--target", "[::1]:443"]).is_empty());
    }

    #[test]
    fn http_flags_derive_host_and_server_name() {
        let p = plan(&args(&[
            "--target",
            "http://127.0.0.1:18765",
            "--sni",
            "foo.test",
        ]))
        .unwrap();
        assert_eq!(
            (p.protocol.as_str(), p.sni.as_str(), p.http_host.as_str()),
            ("http", "foo.test", "foo.test:18765")
        );
        let p = plan(&args(&[
            "--target",
            "http://127.0.0.1:18765",
            "--http-host",
            "bar.test:99",
        ]))
        .unwrap();
        assert_eq!(
            (p.sni.as_str(), p.http_host.as_str()),
            ("bar.test", "bar.test:99")
        );
        let p = plan(&args(&["--target", "HTTPS://Example.com/x"])).unwrap();
        assert_eq!(
            (p.protocol.as_str(), p.host.as_str(), p.port, p.sni.as_str()),
            ("http", "Example.com", 443, "Example.com")
        );
        let p = plan(&args(&["--target", "example.com:8443"])).unwrap();
        assert_eq!(
            (p.protocol.as_str(), p.port, p.sni.as_str()),
            ("tls", 8443, "example.com")
        );
        let p = plan(&args(&[
            "--target",
            "x:1",
            "--dns-server",
            "https://dns.google",
            "--dns-server",
            "8.8.8.8",
        ]))
        .unwrap();
        let order: Vec<_> = p
            .dns
            .iter()
            .map(|s| (s.tag.as_str(), s.server_port, s.address_resolver.as_deref()))
            .collect();
        assert_eq!(
            order,
            [
                ("probe-dns-1", Some(53), None),
                ("probe-dns-0", Some(443), Some("probe-dns-1"))
            ]
        );
        assert_eq!(p.dns[1].path.as_deref(), Some("/dns-query"));
    }

    #[test]
    fn a_204_reports_the_reference_fields_and_request() {
        let (port, h) = serve(b"HTTP/1.1 204 No Content\r\n\r\n");
        let r = go(&["--target", &format!("http://127.0.0.1:{port}/204")]);
        assert!(r.latency > 0.0 && r.duration >= r.latency);
        let want = format!(
            r#"{{"success":true,"protocol":"http","target":"http://127.0.0.1:{port}/204","options":{SPLIT},"latency_ms":0,"duration_ms":0,"bytes":0,"status":204,"attempts":[{{"strategy":"{SPLIT_ID}","options":{SPLIT}}}],"selected_strategy":"{SPLIT_ID}","outbound":{{"auto_tune":false,"mode":"split","split_pos":"midsld","tag":"dpi","type":"desync","udp_mode":"none"}},"server_name":"127.0.0.1","http_host":"127.0.0.1:{port}"}}"#
        );
        assert_eq!(fixed(r), want);
        assert_eq!(
            h.join().unwrap(),
            format!(
                "GET /204 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUser-Agent: Go-http-client/1.1\r\nConnection: close\r\n\r\n"
            )
        );
    }

    #[test]
    fn a_relative_redirect_fails_with_the_resolved_url() {
        let (port, h) =
            serve(b"HTTP/1.1 302 Found\r\nLocation: next?a=1\r\nContent-Length: 0\r\n\r\n");
        let r = go(&["--target", &format!("http://127.0.0.1:{port}/rel/a/b?z=9")]);
        let url = format!("http://127.0.0.1:{port}/rel/a/next?a=1");
        assert_eq!(r.redirect_url, url);
        assert_eq!(
            r.error,
            format!("HTTP redirect 302; probe the final URL explicitly: {url}")
        );
        assert_eq!(
            (r.status, r.error_kind.as_str(), r.stage.as_str()),
            (302, "redirect", "redirect")
        );
        assert!(r.selected.is_empty() && r.outbound.is_none() && r.latency > 0.0);
        assert!(
            h.join()
                .unwrap()
                .starts_with("GET /rel/a/b?z=9 HTTP/1.1\r\n")
        );
        let (port, _) = serve(b"HTTP/1.1 301 Moved\r\nLocation: /x/y\r\nContent-Length: 0\r\n\r\n");
        let r = go(&["--target", &format!("http://127.0.0.1:{port}/abs")]);
        assert_eq!(r.redirect_url, format!("http://127.0.0.1:{port}/x/y"));
    }

    #[test]
    fn a_404_is_an_http_status_failure() {
        let (port, _) = serve(b"HTTP/1.1 404 Not Found\r\nContent-Length: 3\r\n\r\nno\n");
        let r = go(&["--target", &format!("http://127.0.0.1:{port}/404")]);
        assert_eq!(
            (
                r.status,
                r.error.as_str(),
                r.error_kind.as_str(),
                r.stage.as_str(),
                r.bytes
            ),
            (404, "HTTP status 404", "http_status", "http_status", 0)
        );
    }

    #[test]
    fn body_bytes_follow_chunks_and_the_cap() {
        const CHUNKED: &[u8] = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3e8;x=1\r\n";
        fn chunked() -> &'static [u8] {
            let mut v = CHUNKED.to_vec();
            v.extend([b'a'; 1000]);
            v.extend_from_slice(b"\r\n7d0\r\n");
            v.extend([b'a'; 2000]);
            v.extend_from_slice(b"\r\n1f4\r\n");
            v.extend([b'a'; 500]);
            v.extend_from_slice(b"\r\n0\r\n\r\n");
            v.leak()
        }
        let (port, _) = serve(chunked());
        let r = go(&["--target", &format!("http://127.0.0.1:{port}/chunk")]);
        assert_eq!((r.success, r.bytes, r.status), (true, 3500, 200));
        assert!(r.throughput > 0.0);
        let (port, _) = serve(chunked());
        let r = go(&[
            "--target",
            &format!("http://127.0.0.1:{port}/chunk"),
            "--max-bytes",
            "1024",
        ]);
        assert_eq!((r.success, r.bytes), (true, 1024));
        let mut big = b"HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n".to_vec();
        big.extend([b'b'; 5000]);
        let (port, _) = serve(big.leak());
        let r = go(&[
            "--target",
            &format!("http://127.0.0.1:{port}/big"),
            "--max-bytes",
            "1024",
        ]);
        assert_eq!((r.success, r.bytes), (true, 1024));
        let (port, _) = serve(b"HTTP/1.1 200 OK\r\n\r\nuntil-close");
        let r = go(&["--target", &format!("http://127.0.0.1:{port}/")]);
        assert_eq!((r.success, r.bytes), (true, 11));
    }

    #[test]
    fn a_short_body_keeps_its_bytes_and_fails_in_body() {
        let mut short = b"HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n".to_vec();
        short.extend([b'b'; 100]);
        let (port, _) = serve(short.leak());
        let r = go(&["--target", &format!("http://127.0.0.1:{port}/short")]);
        assert_eq!(
            (
                r.success,
                r.bytes,
                r.error.as_str(),
                r.error_kind.as_str(),
                r.stage.as_str()
            ),
            (false, 100, "unexpected EOF", "response_body", "body")
        );
    }

    #[test]
    fn a_refused_dial_reads_like_go() {
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let r = go(&["--target", &format!("http://127.0.0.1:{port}/")]);
        assert_eq!(
            r.error,
            format!(
                "Get \"http://127.0.0.1:{port}/\": dial tcp 127.0.0.1:{port}: connect: connection refused"
            )
        );
        assert_eq!(
            (r.error_kind.as_str(), r.stage.as_str(), r.http_host.clone()),
            ("connection_refused", "http", format!("127.0.0.1:{port}"))
        );
        assert_eq!(r.attempts.len(), 1);
        let r = go(&["--target", &format!("127.0.0.1:{port}")]);
        assert_eq!(
            r.error,
            format!("dial tcp 127.0.0.1:{port}: connect: connection refused")
        );
        assert_eq!(
            (r.error_kind.as_str(), r.stage.as_str()),
            ("connection_refused", "connect")
        );
        assert!(r.http_host.is_empty());
    }

    #[test]
    fn a_silent_peer_times_out_in_its_stage() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let mut full = args(&["--strategy", SPLIT, "--timeout", "1s", "--target"]);
        full.push(format!("127.0.0.1:{port}"));
        let p = plan(&full).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let r = rt.block_on(run(&p));
        assert_eq!(
            (r.error_kind.as_str(), r.stage.as_str()),
            ("timeout", "tls")
        );
        assert!(r.duration >= 1000.0);
        full[5] = format!("http://127.0.0.1:{port}/");
        let r = rt.block_on(run(&plan(&full).unwrap()));
        assert_eq!(
            r.error,
            format!("Get \"http://127.0.0.1:{port}/\": context deadline exceeded")
        );
        assert_eq!(
            (r.error_kind.as_str(), r.stage.as_str()),
            ("timeout", "http")
        );
        drop(l);
    }

    #[test]
    fn a_plain_server_fails_the_tls_stage_as_transport() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            let _ = c.read(&mut [0u8; 4096]);
            let _ = c.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
        });
        let r = go(&["--target", &format!("127.0.0.1:{port}")]);
        assert_eq!(
            (
                r.success,
                r.error_kind.as_str(),
                r.stage.as_str(),
                r.tls_version
            ),
            (false, "transport", "tls", 0)
        );
        assert!(!r.error.is_empty());
    }

    #[test]
    fn dialer_flags_join_the_reported_options() {
        let p = plan(&args(&[
            "--target",
            "x:1",
            "--strategy",
            SPLIT,
            "--interface",
            "lo",
            "--routing-mark",
            "77",
        ]))
        .unwrap();
        assert_eq!(
            to_compact(&effective(&p)),
            r#"{"auto_tune":false,"bind_interface":"lo","mode":"split","routing_mark":"0x4d","split_pos":"midsld","udp_mode":"none"}"#
        );
        let fake = r#"{"auto_tune":false,"fooling":"badseq","mode":"fake_split","preset":"fake_split","repeats":1,"split_pos":"midsld","ttl":3,"udp_mode":"none"}"#;
        assert_eq!(
            to_compact(&outbound(
                &awgm_desync::v2::gojson::parse(fake.as_bytes()).unwrap()
            )),
            r#"{"auto_tune":false,"fooling":"badseq","mode":"fake_split","repeats":1,"split_pos":"midsld","tag":"dpi","ttl":3,"type":"desync","udp_mode":"none"}"#
        );
    }
}
