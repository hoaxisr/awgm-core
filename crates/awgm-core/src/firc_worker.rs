use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::io::{BufRead, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use ipnet::Ipv4Net;
use portable_atomic::AtomicU64;
use tokio::net::TcpListener;
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::task::{JoinHandle, JoinSet};

use awgm_api::FircEmitter;
use awgm_inbound::http_proxy::serve_http_or_mixed_listener;
use awgm_inbound::redirect::get_original_dst;
use awgm_inbound::relay::{InboundRuntime, normalize_sockaddr, relay_tcp_forced};
use awgm_inbound::run_tun_channel_with_ready;
use awgm_outbound::block::BlockOutbound;
use awgm_outbound::direct::DialOptions;
use awgm_outbound::{OutboundRegistry, build_leaf_outbound, probe_builtin_targets};
use awgm_proto::config::{
    Config, InboundConfig, InboundUser, OutboundConfig, RouteConfig, StringOrVec, TunChannelConfig,
};
use awgm_proto::link::{ParsedLink, is_supported_link_scheme, parse_proxy_link, percent_decode};
use awgm_proto::{
    BoxFuture, FircEvent, Outbound, OutboundRef, PacketStream, ProxyStream, StatsRegistry,
    TargetAddr,
};
use awgm_router::Router;

const CTL_STDIN_MAX: usize = 1024 * 1024;
const CMD_MAX_LINES: usize = 4096;
const CTL_ACTIVE_MAX: usize = 8;
const STANDALONE_ACTIVE_MAX: usize = 64;
const CTL_MAP_MAX: usize = 65_536;
const CTL_ASK_MAX: usize = 256;
const FIRC_LINE_MAX_BYTES: usize = 1023; // `fircd` `FIRC_TUN_LINE_MAX = 1024` including '\n'
const MISS_WAIT_TIMEOUT: Duration = Duration::from_millis(1500);
const NO_NODE_RETRY_SECS: u32 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpreadMode {
    Connection,
    Site,
    SiteClient,
}

impl SpreadMode {
    fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "connection" => Ok(Self::Connection),
            "site" => Ok(Self::Site),
            "site-client" => Ok(Self::SiteClient),
            other => bail!("invalid --by mode '{other}' (expected connection|site|site-client)"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct FircArgs {
    pub control: bool,
    pub dev: String,
    pub addr: String,
    pub routes: Vec<String>,
    pub table: Option<u32>,
    pub active: usize,
    pub by: SpreadMode,
    pub interval_s: u64,
    pub silence_s: u64,
    pub failback: bool,
    pub timeout_s: u64,
    pub mark: Option<u32>,
    pub bind_dev: Option<String>,
    pub tcp_port: Option<u16>,
    pub tcp_pool: Option<Ipv4Net>,
    pub insecure: bool,
    pub ca_path: Option<String>,
    pub fp: Option<String>,
    pub no_probe: bool,
    pub no_retry: bool,
    pub list: bool,
    pub probe: bool,
    pub jobs: usize,
    pub want_nodes: Vec<usize>,
    pub show_version: bool,
    pub show_help: bool,
    pub sources: Vec<String>,
}

impl Default for FircArgs {
    fn default() -> Self {
        Self {
            control: false,
            dev: "tunvless0".to_string(),
            addr: "203.0.113.1/32".to_string(),
            routes: Vec::new(),
            table: None,
            active: 1,
            by: SpreadMode::Connection,
            interval_s: 60,
            silence_s: 20,
            failback: false,
            timeout_s: 8,
            mark: None,
            bind_dev: None,
            tcp_port: None,
            tcp_pool: None,
            insecure: false,
            ca_path: None,
            fp: None,
            no_probe: false,
            no_retry: false,
            list: false,
            probe: false,
            jobs: 1,
            want_nodes: Vec::new(),
            show_version: false,
            show_help: false,
            sources: Vec::new(),
        }
    }
}

fn parse_u32_radix(s: &str) -> Result<u32> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).with_context(|| format!("invalid hex uint '{s}'"))
    } else {
        t.parse::<u32>()
            .with_context(|| format!("invalid uint '{s}'"))
    }
}

impl FircArgs {
    pub fn parse(args: &[String]) -> Result<Self> {
        let mut cfg = Self::default();
        let mut i = 0usize;
        let next_val = |idx: &mut usize, flag: &str| -> Result<String> {
            let val = args
                .get(*idx + 1)
                .ok_or_else(|| anyhow::anyhow!("flag '{flag}' requires a value"))?;
            *idx += 2;
            Ok(val.clone())
        };

        while i < args.len() {
            let arg = args[i].as_str();
            if arg == "--" {
                cfg.sources.extend(args[i + 1..].iter().cloned());
                break;
            }
            match arg {
                "--control" => {
                    cfg.control = true;
                    i += 1;
                }
                "-d" | "--dev" => {
                    let v = next_val(&mut i, arg)?;
                    if v.is_empty() || v.len() >= 16 {
                        bail!("device name must be 1..15 characters");
                    }
                    cfg.dev = v;
                }
                "-a" | "--addr" => {
                    let v = next_val(&mut i, arg)?;
                    v.parse::<Ipv4Net>()
                        .with_context(|| format!("invalid --addr CIDR '{v}'"))?;
                    cfg.addr = v;
                }
                "-r" | "--route" => {
                    let v = next_val(&mut i, arg)?;
                    let mut pushed = 0usize;
                    for tok in v.split(',') {
                        let t = tok.trim();
                        if t.is_empty() {
                            continue;
                        }
                        // Validate syntax immediately so invalid CIDRs fail fast at CLI parse time.
                        crate::netlink::parse_route_spec(t, crate::netlink::RT_TABLE_MAIN)
                            .with_context(|| format!("invalid {arg} specification '{t}'"))?;
                        cfg.routes.push(t.to_string());
                        pushed += 1;
                    }
                    if pushed == 0 {
                        bail!("flag '{arg}' requires at least one route (e.g. default or CIDR)");
                    }
                }
                "-T" | "--table" => {
                    let v = next_val(&mut i, arg)?;
                    cfg.table = Some(
                        crate::netlink::parse_table_id(&v)
                            .with_context(|| format!("invalid {arg} value '{v}'"))?,
                    );
                }
                "-m" | "--mark" => {
                    let v = next_val(&mut i, arg)?;
                    cfg.mark = Some(parse_u32_radix(&v)?);
                }
                "-b" | "--bind-dev" => {
                    let v = next_val(&mut i, arg)?;
                    if v.is_empty() || v.len() >= 16 {
                        bail!("--bind-dev must be 1..15 characters");
                    }
                    cfg.bind_dev = Some(v);
                }
                "-A" | "--active" => {
                    let v = next_val(&mut i, arg)?;
                    let n = parse_u32_radix(&v)? as usize;
                    if n == 0 || n > STANDALONE_ACTIVE_MAX {
                        bail!("--active must be in 1..={STANDALONE_ACTIVE_MAX}");
                    }
                    cfg.active = n;
                }
                "--by" => {
                    let v = next_val(&mut i, arg)?;
                    cfg.by = SpreadMode::parse(&v)?;
                }
                "--interval" => {
                    let v = next_val(&mut i, arg)?;
                    let n = parse_u32_radix(&v)? as u64;
                    if !(5..=86_400).contains(&n) {
                        bail!("--interval must be in 5..=86400");
                    }
                    cfg.interval_s = n;
                }
                "--silence" => {
                    let v = next_val(&mut i, arg)?;
                    let n = parse_u32_radix(&v)? as u64;
                    if n > 3600 {
                        bail!("--silence must be in 0..=3600");
                    }
                    cfg.silence_s = n;
                }
                "--failback" => {
                    cfg.failback = true;
                    i += 1;
                }
                "-t" | "--timeout" => {
                    let v = next_val(&mut i, arg)?;
                    let n = parse_u32_radix(&v)? as u64;
                    if !(1..=600).contains(&n) {
                        bail!("--timeout must be in 1..=600");
                    }
                    cfg.timeout_s = n;
                }
                "--tcp-port" => {
                    let v = next_val(&mut i, arg)?;
                    let p = parse_u32_radix(&v)?;
                    if p == 0 || p > 65535 {
                        bail!("--tcp-port must be in 1..=65535");
                    }
                    cfg.tcp_port = Some(p as u16);
                }
                "--tcp-pool" => {
                    let v = next_val(&mut i, arg)?;
                    let net: Ipv4Net = v
                        .parse()
                        .with_context(|| format!("invalid --tcp-pool CIDR '{v}'"))?;
                    if net.prefix_len() == 0 {
                        bail!("--tcp-pool prefix length must be >= 1");
                    }
                    cfg.tcp_pool = Some(net);
                }
                "--insecure" => {
                    cfg.insecure = true;
                    i += 1;
                }
                "--ca" => {
                    cfg.ca_path = Some(next_val(&mut i, arg)?);
                }
                "--fp" => {
                    let v = next_val(&mut i, arg)?;
                    let low = v.to_ascii_lowercase();
                    if low != "chrome" && low != "firefox" {
                        bail!("--fp must be 'chrome' or 'firefox'");
                    }
                    cfg.fp = Some(low);
                }
                "--no-probe" => {
                    cfg.no_probe = true;
                    i += 1;
                }
                "--no-retry" => {
                    cfg.no_retry = true;
                    i += 1;
                }
                "-l" | "--list" => {
                    cfg.list = true;
                    i += 1;
                }
                "-p" | "--probe" => {
                    cfg.probe = true;
                    i += 1;
                }
                "-j" | "--jobs" => {
                    let v = next_val(&mut i, arg)?;
                    let n = parse_u32_radix(&v)? as usize;
                    if n == 0 || n > 64 {
                        bail!("--jobs must be in 1..=64");
                    }
                    cfg.jobs = n;
                }
                "-n" | "--node" => {
                    let v = next_val(&mut i, arg)?;
                    for tok in v.split(',') {
                        let idx: usize = tok
                            .trim()
                            .parse()
                            .with_context(|| format!("invalid --node index '{tok}'"))?;
                        if !cfg.want_nodes.contains(&idx) {
                            cfg.want_nodes.push(idx);
                        }
                    }
                }
                "-V" | "--version" => {
                    cfg.show_version = true;
                    i += 1;
                }
                "-h" | "--help" => {
                    cfg.show_help = true;
                    i += 1;
                }
                other if other.starts_with('-') && other != "-" => {
                    bail!("unknown firc-worker option '{other}'");
                }
                _ => {
                    cfg.sources.push(args[i].clone());
                    i += 1;
                }
            }
        }

        if cfg.show_version || cfg.show_help {
            return Ok(cfg);
        }
        if cfg.control {
            if !cfg.sources.is_empty() {
                bail!("--control reads nodes from stdin, not positional arguments");
            }
            if cfg.list || cfg.probe {
                bail!("--control cannot be combined with --list or --probe");
            }
            if cfg.active > CTL_ACTIVE_MAX {
                bail!("--control allows at most {CTL_ACTIVE_MAX} active nodes");
            }
        } else if cfg.sources.is_empty() {
            bail!("missing proxy node links or file sources (or pass --control)");
        }
        Ok(cfg)
    }
}

pub fn print_firc_usage(version: &str) {
    println!(
        "awgm-core {version} (firc-worker / tunvless-compatible mode)\n\n\
         USAGE:\n\
         \tawgm-core firc-worker --control [options]\n\
         \tawgm-core firc-worker [options] <link | file | ->...\n\n\
         Supported links: vless://, hy2://, hysteria2://, tt://, https://...?d=, trojan://, ss://, anytls://, tuic://, naive://, socks5://, http://\n\
         Options: -d/--dev, -a/--addr, -r/--route, -T/--table, -A/--active, --by, --interval, --silence, --failback,\n\
                  -t/--timeout, -m/--mark, -b/--bind-dev, --tcp-port, --tcp-pool, --insecure, --ca, --fp,\n\
                  --no-probe, --no-retry, -l/--list, -p/--probe, -j/--jobs, -n/--node"
    );
}

#[derive(Clone)]
struct PoolNode {
    index: i32,
    key: String,
    name: String,
    kind: &'static str,
    server: String,
    hosts: Vec<String>,
    outbound: OutboundRef,
    v6: bool,
    fresh: Option<Fresh>,
}

type Fresh = Arc<dyn Fn() -> Option<OutboundRef> + Send + Sync>;

impl PoolNode {
    fn prober(&self) -> OutboundRef {
        self.fresh
            .as_ref()
            .and_then(|f| f())
            .unwrap_or_else(|| Arc::clone(&self.outbound))
    }
}

fn fresh_of(conf: &awgm_proto::config::OutboundConfig, opts: &DialOptions) -> Fresh {
    let conf = conf.clone();
    let opts = opts.clone();
    Arc::new(move || build_leaf_outbound(&conf, opts.clone()).ok().flatten())
}

fn node_hosts(ob: &awgm_proto::config::OutboundConfig) -> Vec<String> {
    if ob.outbound_type == "desync" {
        return Vec::new();
    }
    let mut hosts: Vec<String> = ob
        .server
        .iter()
        .filter(|h| !h.is_empty())
        .cloned()
        .collect();
    if let Some(dl) = ob
        .transport
        .as_ref()
        .and_then(|t| t.as_config())
        .and_then(|t| t.rest.get("download"))
        .and_then(|d| d.get("server"))
        .and_then(|v| v.as_str())
        .filter(|h| !h.is_empty())
    {
        hosts.push(dl.to_string());
    }
    hosts
}

fn node_is_pinned(n: &PoolNode) -> bool {
    n.hosts
        .iter()
        .all(|h| !awgm_outbound::direct::pinned_addrs(h).is_empty())
}

struct Dropped {
    name: String,
    host: String,
    full: bool,
}

async fn pin_nodes(nodes: &[PoolNode], opts: &DialOptions) -> Vec<Dropped> {
    use awgm_outbound::direct::{Pin, pin_host};
    let mut dropped = Vec::new();
    for n in nodes {
        for h in &n.hosts {
            match pin_host(h, opts).await {
                Pin::Addrs(_) => continue,
                r => {
                    dropped.push(Dropped {
                        name: n.name.clone(),
                        host: h.clone(),
                        full: r == Pin::Full,
                    });
                    break;
                }
            }
        }
    }
    dropped
}

fn warn_dropped(dropped: &[Dropped]) {
    for d in dropped {
        if d.full {
            log::warn!(
                "node {}: the pin table is full — left out of the candidates",
                d.name
            );
        } else {
            log::warn!(
                "node {}: {} does not resolve — left out of the candidates",
                d.name,
                d.host
            );
        }
    }
}

struct PoolState {
    candidates: Vec<PoolNode>,
    active: Vec<usize>,
    v6: HashSet<NodeId>,
    skip6: HashMap<NodeId, i32>,
    inflight6: HashSet<NodeId>,
}

type NodeId = (String, String);

const PROBE6_GAP: i32 = 10;
const LOST_GAP: Duration = Duration::from_secs(5);
const PROBE6_TIMEOUT_MS: u64 = 4000;

fn node_id(n: &PoolNode) -> NodeId {
    (n.key.clone(), n.server.clone())
}

impl PoolState {
    fn sync_v6(&mut self) {
        let active: HashSet<NodeId> = self
            .active
            .iter()
            .filter_map(|&i| self.candidates.get(i))
            .map(node_id)
            .collect();
        self.v6.retain(|id| active.contains(id));
        for (i, n) in self.candidates.iter_mut().enumerate() {
            n.v6 = self.active.contains(&i) && self.v6.contains(&node_id(n));
        }
    }
}

/// Dynamic failover/load-balanced outbound pool driven by `fircd` stdin `nodes` commands.
pub struct FircPoolOutbound {
    state: RwLock<PoolState>,
    spread: SpreadMode,
    rr: AtomicUsize,
    lost: StdMutex<Option<mpsc::UnboundedSender<NodeId>>>,
}

struct Watched {
    inner: ProxyStream,
    id: Option<NodeId>,
    tx: Option<mpsc::UnboundedSender<NodeId>>,
}

impl Watched {
    fn note<T>(&mut self, r: std::io::Result<T>) -> std::io::Result<T> {
        if let Err(e) = &r
            && matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::TimedOut
            )
            && let (Some(id), Some(tx)) = (self.id.take(), self.tx.as_ref())
        {
            let _ = tx.send(id);
        }
        r
    }
}

impl tokio::io::AsyncRead for Watched {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let r = std::task::ready!(std::pin::Pin::new(&mut self.inner).poll_read(cx, buf));
        std::task::Poll::Ready(self.note(r))
    }
}

impl tokio::io::AsyncWrite for Watched {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let r = std::task::ready!(std::pin::Pin::new(&mut self.inner).poll_write(cx, buf));
        std::task::Poll::Ready(self.note(r))
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let r = std::task::ready!(std::pin::Pin::new(&mut self.inner).poll_flush(cx));
        std::task::Poll::Ready(self.note(r))
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl FircPoolOutbound {
    fn new(spread: SpreadMode) -> Arc<Self> {
        Arc::new(Self {
            state: RwLock::new(PoolState {
                candidates: Vec::new(),
                active: Vec::new(),
                v6: HashSet::new(),
                skip6: HashMap::new(),
                inflight6: HashSet::new(),
            }),
            spread,
            rr: AtomicUsize::new(0),
            lost: StdMutex::new(None),
        })
    }

    fn set_candidates_and_active(&self, candidates: Vec<PoolNode>, active: Vec<usize>) {
        let mut g = self.state.write().unwrap_or_else(|e| e.into_inner());
        g.candidates = candidates;
        g.active = active;
        g.sync_v6();
    }

    fn set_active(&self, active: Vec<usize>) {
        let mut g = self.state.write().unwrap_or_else(|e| e.into_inner());
        g.active = active;
        g.sync_v6();
    }

    fn v6_due(&self) -> Vec<(NodeId, PoolNode)> {
        let mut g = self.state.write().unwrap_or_else(|e| e.into_inner());
        let mut due = Vec::new();
        for i in g.active.clone() {
            let Some(n) = g.candidates.get(i) else {
                continue;
            };
            let id = node_id(n);
            let node = n.clone();
            if g.inflight6.contains(&id) {
                continue;
            }
            let skip = g.skip6.get(&id).copied().unwrap_or(0);
            if !g.v6.contains(&id) && skip > 0 {
                g.skip6.insert(id, skip - 1);
                continue;
            }
            g.inflight6.insert(id.clone());
            due.push((id, node));
        }
        due
    }

    fn set_v6(&self, id: &NodeId, ok: bool) -> Option<(bool, bool)> {
        let mut g = self.state.write().unwrap_or_else(|e| e.into_inner());
        g.inflight6.remove(id);
        let active = g
            .active
            .iter()
            .filter_map(|&i| g.candidates.get(i))
            .any(|n| &node_id(n) == id);
        if !active {
            return None;
        }
        let was = g.v6.contains(id);
        if ok {
            g.v6.insert(id.clone());
        } else {
            g.v6.remove(id);
        }
        g.skip6.insert(id.clone(), PROBE6_GAP - 1);
        g.sync_v6();
        Some((was, ok))
    }

    fn any_v6(&self) -> bool {
        !self
            .state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .v6
            .is_empty()
    }

    fn snapshot_candidates(&self) -> (Vec<PoolNode>, Vec<usize>) {
        let g = self.state.read().unwrap_or_else(|e| e.into_inner());
        (g.candidates.clone(), g.active.clone())
    }

    fn counts(&self) -> (usize, usize) {
        let g = self.state.read().unwrap_or_else(|e| e.into_inner());
        (g.candidates.len(), g.active.len())
    }

    /// Replaces the candidate list while keeping exact previously active `(key, server)` endpoints
    /// active (capped to `max_active`) until the asynchronous selection probe finishes, avoiding
    /// both transient blackholes and activating untested sibling endpoints of multi-address links.
    fn replace_candidates_preserving_active(&self, candidates: Vec<PoolNode>, max_active: usize) {
        let mut g = self.state.write().unwrap_or_else(|e| e.into_inner());
        let prev_endpoints: HashSet<(String, String)> = g
            .active
            .iter()
            .filter_map(|&idx| g.candidates.get(idx))
            .map(|n| (n.key.clone(), n.server.clone()))
            .collect();
        let mut preserved: Vec<usize> = candidates
            .iter()
            .enumerate()
            .filter_map(|(i, n)| {
                prev_endpoints
                    .contains(&(n.key.clone(), n.server.clone()))
                    .then_some(i)
            })
            .collect();
        preserved.truncate(max_active);
        g.candidates = candidates;
        g.active = preserved;
        g.sync_v6();
    }

    fn pick_node(&self, target: &TargetAddr, client_ip: Option<IpAddr>) -> Option<OutboundRef> {
        self.pick(target, client_ip).map(|(_, ob)| ob)
    }

    fn pick(
        &self,
        target: &TargetAddr,
        client_ip: Option<IpAddr>,
    ) -> Option<(NodeId, OutboundRef)> {
        let g = self.state.read().unwrap_or_else(|e| e.into_inner());
        let want6 = matches!(target, TargetAddr::Ip(sa) if sa.is_ipv6());
        let active: Vec<usize> = g
            .active
            .iter()
            .copied()
            .filter(|&i| !want6 || g.candidates.get(i).is_some_and(|n| n.v6))
            .collect();
        if active.is_empty() {
            return None;
        }
        let slot = if active.len() == 1 {
            0
        } else {
            match self.spread {
                SpreadMode::Connection => self.rr.fetch_add(1, Ordering::Relaxed) % active.len(),
                SpreadMode::Site => {
                    let mut h = std::collections::hash_map::DefaultHasher::new();
                    match target {
                        TargetAddr::Ip(sa) => sa.ip().hash(&mut h),
                        TargetAddr::Domain(d, _) => d.to_ascii_lowercase().hash(&mut h),
                    }
                    (h.finish() as usize) % active.len()
                }
                SpreadMode::SiteClient => {
                    let mut h = std::collections::hash_map::DefaultHasher::new();
                    client_ip.hash(&mut h);
                    match target {
                        TargetAddr::Ip(sa) => sa.ip().hash(&mut h),
                        TargetAddr::Domain(d, _) => d.to_ascii_lowercase().hash(&mut h),
                    }
                    (h.finish() as usize) % active.len()
                }
            }
        };
        let idx = active[slot];
        g.candidates
            .get(idx)
            .map(|n| (node_id(n), Arc::clone(&n.outbound)))
    }
}

impl Outbound for FircPoolOutbound {
    fn tag(&self) -> &str {
        "firc-pool"
    }

    fn kind(&self) -> &'static str {
        "FircPool"
    }

    fn supports_udp(&self) -> bool {
        let g = self.state.read().unwrap_or_else(|e| e.into_inner());
        g.active
            .iter()
            .filter_map(|&idx| g.candidates.get(idx))
            .any(|n| n.outbound.supports_udp())
    }

    fn udp_multiplexes_targets(&self) -> bool {
        let g = self.state.read().unwrap_or_else(|e| e.into_inner());
        if g.active.len() != 1 {
            return false;
        }
        g.candidates
            .get(g.active[0])
            .is_some_and(|n| n.outbound.udp_multiplexes_targets())
    }

    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
        Box::pin(async move {
            let client_ip = awgm_proto::current_client_ip();
            let (id, ob) = self
                .pick(target, client_ip)
                .ok_or_else(|| anyhow::anyhow!("firc-pool has no active healthy node"))?;
            let inner = ob.dial_tcp(target).await?;
            let tx = self.lost.lock().unwrap_or_else(|e| e.into_inner()).clone();
            Ok(Box::new(Watched {
                inner,
                id: Some(id),
                tx,
            }) as ProxyStream)
        })
    }

    fn dial_udp<'a>(
        &'a self,
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
        Box::pin(async move {
            let client_ip = awgm_proto::current_client_ip();
            let ob = self
                .pick_node(target, client_ip)
                .ok_or_else(|| anyhow::anyhow!("firc-pool has no active healthy node"))?;
            ob.dial_udp(target).await
        })
    }

    fn on_network_change(&self) {
        let obs: Vec<OutboundRef> = {
            let g = self.state.read().unwrap_or_else(|e| e.into_inner());
            g.candidates
                .iter()
                .map(|n| Arc::clone(&n.outbound))
                .collect()
        };
        for ob in obs {
            ob.on_network_change();
        }
    }
}

/// Fake-IP -> real IPv4/IPv6 mapping table driven by `fircd` `map` / `mapall` commands (`ctlmap.c`).
/// Enforces bounded entries (`<= 65536`), coalesced in-flight misses (`<= 256`), and non-sticky
/// `<fake> -` eviction so recycled FakeIPs can resolve cleanly on future connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AskStatus {
    Pending,
    Resolved(IpAddr),
    Denied,
}

struct AskEntry {
    ip: Ipv4Addr,
    waiters: usize,
    status: AskStatus,
}

struct CtlMapState {
    pool: Option<Ipv4Net>,
    next_ask_id: u64,
    entries: HashMap<Ipv4Addr, IpAddr>,
    pending_by_ip: HashMap<Ipv4Addr, u64>,
    asks: HashMap<u64, AskEntry>,
}

pub struct CtlMap {
    state: RwLock<CtlMapState>,
    notify: Notify,
}

struct AskGuard<'a> {
    map: &'a CtlMap,
    ask_id: u64,
}

impl Drop for AskGuard<'_> {
    fn drop(&mut self) {
        let mut g = self.map.state.write().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = g.asks.get_mut(&self.ask_id) {
            entry.waiters = entry.waiters.saturating_sub(1);
            if entry.waiters == 0 {
                let ip = entry.ip;
                g.asks.remove(&self.ask_id);
                if g.pending_by_ip.get(&ip) == Some(&self.ask_id) {
                    g.pending_by_ip.remove(&ip);
                }
            }
        }
    }
}

impl CtlMap {
    fn new(pool: Option<Ipv4Net>) -> Arc<Self> {
        Arc::new(Self {
            state: RwLock::new(CtlMapState {
                pool,
                next_ask_id: 1,
                entries: HashMap::new(),
                pending_by_ip: HashMap::new(),
                asks: HashMap::new(),
            }),
            notify: Notify::new(),
        })
    }

    fn in_pool(&self, ip: Ipv4Addr) -> bool {
        self.state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .pool
            .is_some_and(|net| net.contains(&ip))
    }

    fn apply_lines(&self, lines: &[String], replace_all: bool) -> usize {
        let mut g = self.state.write().unwrap_or_else(|e| e.into_inner());
        if replace_all {
            g.entries.clear();
        }
        let pool = g.pool;
        let mut applied = 0usize;
        for line in lines {
            let Some((fake_s, real_s)) = line.split_once(' ') else {
                continue;
            };
            let Ok(fake_v4) = fake_s.trim().parse::<Ipv4Addr>() else {
                continue;
            };
            if fake_v4.is_unspecified() || pool.is_none_or(|p| !p.contains(&fake_v4)) {
                continue;
            }
            let rhs = real_s.trim();
            if rhs == "-" {
                g.entries.remove(&fake_v4);
                if let Some(ask_id) = g.pending_by_ip.remove(&fake_v4)
                    && let Some(entry) = g.asks.get_mut(&ask_id)
                {
                    entry.status = AskStatus::Denied;
                }
                applied += 1;
            } else if let Ok(real_ip) = rhs.parse::<IpAddr>() {
                if !g.entries.contains_key(&fake_v4)
                    && g.entries.len() >= CTL_MAP_MAX
                    && let Some(&victim) = g.entries.keys().next()
                {
                    g.entries.remove(&victim);
                }
                g.entries.insert(fake_v4, real_ip);
                if let Some(ask_id) = g.pending_by_ip.remove(&fake_v4)
                    && let Some(entry) = g.asks.get_mut(&ask_id)
                {
                    entry.status = AskStatus::Resolved(real_ip);
                }
                applied += 1;
            }
        }
        if replace_all {
            // Any in-flight ask not satisfied by the full snapshot must wake and fail closed.
            let stale_ids: Vec<u64> = g.pending_by_ip.drain().map(|(_, id)| id).collect();
            for ask_id in stale_ids {
                if let Some(entry) = g.asks.get_mut(&ask_id) {
                    entry.status = AskStatus::Denied;
                }
            }
        }
        drop(g);
        self.notify.notify_waiters();
        applied
    }

    fn cancel_cidrs(&self, nets: &[Ipv4Net]) {
        if nets.is_empty() {
            return;
        }
        let mut g = self.state.write().unwrap_or_else(|e| e.into_inner());
        let matched: Vec<Ipv4Addr> = g
            .pending_by_ip
            .keys()
            .copied()
            .filter(|ip| nets.iter().any(|net| net.contains(ip)))
            .collect();
        if matched.is_empty() {
            return;
        }
        for ip in matched {
            if let Some(ask_id) = g.pending_by_ip.remove(&ip)
                && let Some(entry) = g.asks.get_mut(&ask_id)
            {
                entry.status = AskStatus::Denied;
            }
        }
        drop(g);
        self.notify.notify_waiters();
    }

    async fn resolve(&self, ip: IpAddr, emitter: &FircEmitter) -> Option<IpAddr> {
        let IpAddr::V4(v4) = ip else {
            return Some(ip);
        };
        if !self.in_pool(v4) {
            return Some(ip);
        }
        let (ask_id, emit_miss) = {
            let mut g = self.state.write().unwrap_or_else(|e| e.into_inner());
            if let Some(&real) = g.entries.get(&v4) {
                return Some(real);
            }
            if let Some(&existing_id) = g.pending_by_ip.get(&v4) {
                if let Some(entry) = g.asks.get_mut(&existing_id) {
                    entry.waiters += 1;
                }
                (existing_id, false)
            } else {
                if g.pending_by_ip.len() >= CTL_ASK_MAX {
                    return None;
                }
                let id = g.next_ask_id;
                g.next_ask_id = g.next_ask_id.wrapping_add(1).max(1);
                g.pending_by_ip.insert(v4, id);
                g.asks.insert(
                    id,
                    AskEntry {
                        ip: v4,
                        waiters: 1,
                        status: AskStatus::Pending,
                    },
                );
                (id, true)
            }
        };
        let _guard = AskGuard { map: self, ask_id };
        if emit_miss {
            emitter.emit(&FircEvent::Miss {
                fake: v4.to_string(),
            });
        }

        let deadline = tokio::time::Instant::now() + MISS_WAIT_TIMEOUT;
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let g = self.state.read().unwrap_or_else(|e| e.into_inner());
                match g.asks.get(&ask_id).map(|e| e.status) {
                    Some(AskStatus::Resolved(real)) => return Some(real),
                    Some(AskStatus::Denied) | None => return None,
                    Some(AskStatus::Pending) => {
                        if let Some(&real) = g.entries.get(&v4) {
                            return Some(real);
                        }
                    }
                }
            }
            let rem = deadline.checked_duration_since(tokio::time::Instant::now())?;
            if tokio::time::timeout(rem, notified).await.is_err() {
                return None;
            }
        }
    }
}

/// Tracks redirected `--tcp-port` flows by their **pre-map** original destination IP so
/// `close <cidr>` cancels both parked `CtlMap::resolve` waiters and active relays accurately.
struct TcpFlowHandle {
    orig_ip: IpAddr,
    cancelled: AtomicBool,
    notify: Notify,
}

impl TcpFlowHandle {
    fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }

    async fn wait_cancelled(&self) {
        let notified = self.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if self.cancelled.load(Ordering::Acquire) {
            return;
        }
        notified.await;
    }
}

struct TcpFlowRegistry {
    next_id: AtomicU64,
    flows: StdMutex<HashMap<u64, Arc<TcpFlowHandle>>>,
}

struct TcpFlowGuard {
    reg: Arc<TcpFlowRegistry>,
    id: u64,
}

impl Drop for TcpFlowGuard {
    fn drop(&mut self) {
        self.reg
            .flows
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.id);
    }
}

impl TcpFlowRegistry {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            next_id: AtomicU64::new(1),
            flows: StdMutex::new(HashMap::new()),
        })
    }

    fn register(self: &Arc<Self>, orig_ip: IpAddr) -> (Arc<TcpFlowHandle>, TcpFlowGuard) {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let handle = Arc::new(TcpFlowHandle {
            orig_ip,
            cancelled: AtomicBool::new(false),
            notify: Notify::new(),
        });
        self.flows
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, Arc::clone(&handle));
        (
            handle,
            TcpFlowGuard {
                reg: Arc::clone(self),
                id,
            },
        )
    }

    fn close_matching(&self, nets: &[Ipv4Net]) -> usize {
        if nets.is_empty() {
            return 0;
        }
        let handles: Vec<Arc<TcpFlowHandle>> = self
            .flows
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        let mut closed = 0usize;
        for h in handles {
            let v4 = match h.orig_ip {
                IpAddr::V4(v4) => v4,
                IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                    Some(v4) => v4,
                    None => continue,
                },
            };
            if nets.iter().any(|net| net.contains(&v4)) {
                h.cancel();
                closed += 1;
            }
        }
        closed
    }

    fn close_all(&self) {
        let handles: Vec<Arc<TcpFlowHandle>> = self
            .flows
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        for h in handles {
            h.cancel();
        }
    }
}

/// Append-only persistent link -> index table matching `fircd`'s `tunsup.c` node index map.
#[derive(Default)]
struct NodeIndexTable {
    link_to_idx: HashMap<String, i32>,
    next_idx: i32,
}

impl NodeIndexTable {
    fn index_for(&mut self, link: &str) -> i32 {
        if let Some(&idx) = self.link_to_idx.get(link) {
            return idx;
        }
        let idx = self.next_idx;
        self.next_idx = self.next_idx.saturating_add(1);
        self.link_to_idx.insert(link.to_string(), idx);
        idx
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedInboundSpec {
    bind_addr: SocketAddr,
    user: Option<String>,
    pass: Option<String>,
    target: InboundTargetSpec,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum InboundTargetSpec {
    /// Target `"-"` means the pinned node was removed; port stays bound and fails closed (`no-node`).
    NoNode,
    Pool,
    Link(String),
}

fn parse_inbound_line(line: &str) -> Result<ParsedInboundSpec> {
    let mut parts = line.splitn(4, ' ');
    let ep = parts
        .next()
        .ok_or_else(|| anyhow::anyhow!("missing endpoint"))?;
    let user_raw = parts
        .next()
        .ok_or_else(|| anyhow::anyhow!("missing user field"))?;
    let pass_raw = parts
        .next()
        .ok_or_else(|| anyhow::anyhow!("missing pass field"))?;
    let target_raw = parts
        .next()
        .ok_or_else(|| anyhow::anyhow!("missing node field"))?;

    let (ip_s, port_s) = ep
        .rsplit_once(':')
        .ok_or_else(|| anyhow::anyhow!("invalid endpoint '{ep}'"))?;
    let ip: Ipv4Addr = ip_s
        .parse()
        .with_context(|| format!("invalid inbound IP '{ip_s}'"))?;
    if ip.is_unspecified() {
        bail!("inbound IP cannot be 0.0.0.0");
    }
    let port: u16 = port_s
        .parse()
        .with_context(|| format!("invalid inbound port '{port_s}'"))?;
    if port == 0 {
        bail!("inbound port cannot be 0");
    }

    let user = if user_raw == "-" {
        None
    } else {
        Some(percent_decode(user_raw))
    };
    let pass = if pass_raw == "-" {
        None
    } else {
        Some(percent_decode(pass_raw))
    };

    let target = match target_raw {
        "-" => InboundTargetSpec::NoNode,
        "*" => InboundTargetSpec::Pool,
        link => InboundTargetSpec::Link(link.to_string()),
    };

    Ok(ParsedInboundSpec {
        bind_addr: SocketAddr::new(IpAddr::V4(ip), port),
        user,
        pass,
        target,
    })
}

struct RunningInbound {
    spec: ParsedInboundSpec,
    state: &'static str,
    why: Option<String>,
    stats: Arc<StatsRegistry>,
    last_tx: u64,
    last_rx: u64,
    handle: JoinHandle<()>,
}

#[derive(Debug)]
enum CtlCmd {
    Nodes(Vec<String>),
    Map { lines: Vec<String>, all: bool },
    Close(Vec<String>),
    Inbounds(Vec<String>),
    Wake(Vec<String>),
    Eof,
}

fn spawn_stdin_reader(initial_done_rx: std::sync::mpsc::Receiver<()>) -> mpsc::Receiver<CtlCmd> {
    let (tx, rx) = mpsc::channel::<CtlCmd>(64);
    std::thread::spawn(move || {
        // Wait until initial startup links have been read from stdin before entering command loop.
        if initial_done_rx.recv().is_err() {
            return;
        }
        let stdin = std::io::stdin();
        let mut reader = stdin.lock();
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => {
                    let _ = tx.blocking_send(CtlCmd::Eof);
                    break;
                }
                Ok(_) => {
                    let cmd = line.trim_end_matches(['\r', '\n']);
                    if cmd.is_empty() {
                        continue;
                    }
                    let block_res = match cmd {
                        "nodes" => {
                            read_block(&mut reader, CTL_STDIN_MAX, usize::MAX).map(CtlCmd::Nodes)
                        }
                        "map" => read_block(&mut reader, usize::MAX, CMD_MAX_LINES)
                            .map(|lines| CtlCmd::Map { lines, all: false }),
                        "mapall" => read_block(&mut reader, usize::MAX, CMD_MAX_LINES)
                            .map(|lines| CtlCmd::Map { lines, all: true }),
                        "close" => {
                            read_block(&mut reader, usize::MAX, CMD_MAX_LINES).map(CtlCmd::Close)
                        }
                        "inbounds" => {
                            read_block(&mut reader, usize::MAX, CMD_MAX_LINES).map(CtlCmd::Inbounds)
                        }
                        "wake" => {
                            read_block(&mut reader, CTL_STDIN_MAX, usize::MAX).map(CtlCmd::Wake)
                        }
                        other => {
                            log::warn!("firc-worker stdin: unknown command '{other}' — ignored");
                            continue;
                        }
                    };
                    match block_res {
                        ReadBlock::Ok(c) => {
                            if tx.blocking_send(c).is_err() {
                                break;
                            }
                        }
                        ReadBlock::Eof => {
                            log::warn!(
                                "firc-worker stdin closed mid-command '{cmd}' — shutting down"
                            );
                            let _ = tx.blocking_send(CtlCmd::Eof);
                            break;
                        }
                        ReadBlock::Oversized => {
                            log::warn!(
                                "firc-worker stdin command '{cmd}' exceeded max block size — shutting down"
                            );
                            let _ = tx.blocking_send(CtlCmd::Eof);
                            break;
                        }
                    }
                }
            }
        }
    });
    rx
}

#[derive(Debug, PartialEq, Eq)]
enum ReadBlock<T> {
    Ok(T),
    Eof,
    Oversized,
}

impl<T> ReadBlock<T> {
    fn map<U>(self, f: impl FnOnce(T) -> U) -> ReadBlock<U> {
        match self {
            Self::Ok(v) => ReadBlock::Ok(f(v)),
            Self::Eof => ReadBlock::Eof,
            Self::Oversized => ReadBlock::Oversized,
        }
    }
}

fn read_block<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
    max_lines: usize,
) -> ReadBlock<Vec<String>> {
    let mut lines = Vec::new();
    let mut total_bytes = 0usize;
    let mut buf = String::new();
    loop {
        buf.clear();
        match reader.read_line(&mut buf) {
            Ok(0) | Err(_) => return ReadBlock::Eof,
            Ok(n) => {
                total_bytes = total_bytes.saturating_add(n);
                if total_bytes > max_bytes {
                    return ReadBlock::Oversized;
                }
                let trimmed = buf.trim_end_matches(['\r', '\n']);
                if trimmed.is_empty() {
                    return ReadBlock::Ok(lines);
                }
                if lines.len() < max_lines {
                    lines.push(trimmed.to_string());
                }
            }
        }
    }
}

fn apply_worker_overrides(ob: &mut OutboundConfig, args: &FircArgs) -> Result<()> {
    let kind = ob.outbound_type.clone();
    if let Some(tls) = ob.tls.as_mut() {
        apply_worker_tls(tls, &kind, args)?;
    }
    if let Some(awgm_proto::config::TransportField::Config(t)) = ob.transport.as_mut()
        && let Some(dl) = t.rest.get_mut("download")
        && let Some(raw) = dl.get("tls").cloned()
    {
        let mut tls: awgm_proto::config::TlsConfig = serde_json::from_value(raw)?;
        apply_worker_tls(&mut tls, &kind, args)?;
        dl["tls"] = serde_json::to_value(tls)?;
    }
    Ok(())
}

fn apply_worker_tls(
    tls: &mut awgm_proto::config::TlsConfig,
    kind: &str,
    args: &FircArgs,
) -> Result<()> {
    if tls.enabled {
        // Match C `tunvless` security policy (`sublink.c:1008-1017`): untrusted subscription
        // share links must not disable TLS certificate verification unless `--insecure` was
        // explicitly passed (TrustTunnel and AnyTLS follow their own link policy).
        if tls.insecure
            && !args.insecure
            && !tls.reality.as_ref().is_some_and(|r| r.enabled)
            && !matches!(kind, "trusttunnel" | "anytls")
        {
            bail!("allowInsecure/insecure link requires --insecure");
        }
        if args.insecure {
            tls.insecure = true;
        }
        if let Some(ca) = &args.ca_path
            && tls.certificate.0.is_empty()
            && tls.certificate_path.is_none()
        {
            tls.certificate_path = Some(ca.clone());
        }
    }
    Ok(())
}

fn make_dial_opts(args: &FircArgs) -> DialOptions {
    DialOptions {
        routing_mark: args.mark,
        bind_interface: args.bind_dev.clone(),
        connect_timeout: Duration::from_secs(args.timeout_s),
        tcp_user_timeout: (args.silence_s > 0).then(|| Duration::from_secs(args.silence_s)),
        detour: None,
        domain_resolver: None,
        domain_resolver_tag: None,
        domain_strategy: None,
        tcp_fast_open: false,
        finalmask: None,
    }
}

fn build_nodes_from_lines(
    lines: &[String],
    args: &FircArgs,
    index_table: &mut NodeIndexTable,
    dedup: bool,
) -> (Vec<PoolNode>, usize) {
    let dial_opts = make_dial_opts(args);
    let mut nodes = Vec::new();
    let mut seen_links = HashSet::new();
    let mut accepted_links = 0usize;
    let mut seq_idx: i32 = 0;
    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if dedup && !seen_links.insert(trimmed.to_string()) {
            continue;
        }
        let parsed: Vec<ParsedLink> = match parse_proxy_link(trimmed, args.fp.as_deref()) {
            Ok(v) => v,
            Err(e) => {
                log::warn!("firc-worker skipping unusable link: {e:#}");
                continue;
            }
        };
        let mut built_for_link = Vec::new();
        for mut item in parsed {
            if let Err(e) = apply_worker_overrides(&mut item.outbound, args) {
                log::warn!("firc-worker skipping node '{}': {e:#}", item.name);
                continue;
            }
            let server_str = if item.outbound.outbound_type == "desync" {
                let label = item
                    .outbound
                    .preset
                    .as_deref()
                    .or(item.outbound.mode.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("split");
                format!("desync:{label}")
            } else {
                let host = item.outbound.server.as_deref().unwrap_or("");
                if let Some(port) = item.outbound.server_port {
                    format!("{host}:{port}")
                } else if let Some(range) = item.outbound.server_ports.0.first() {
                    format!("{host}:{range}")
                } else {
                    format!("{host}:0")
                }
            };
            let is_v6 = false;
            let hosts = node_hosts(&item.outbound);
            match build_leaf_outbound(&item.outbound, dial_opts.clone()) {
                Ok(Some(ob)) => {
                    let kind = ob.kind();
                    built_for_link.push((
                        truncate_utf8_bytes(&item.name, 96),
                        kind,
                        server_str,
                        hosts,
                        ob,
                        is_v6,
                        fresh_of(&item.outbound, &dial_opts),
                    ));
                }
                Ok(None) => {}
                Err(e) => {
                    log::warn!("firc-worker failed to build node '{}': {e:#}", item.name);
                }
            }
        }
        if !built_for_link.is_empty() {
            let idx = if dedup {
                index_table.index_for(trimmed)
            } else {
                let i = seq_idx;
                seq_idx = seq_idx.saturating_add(1);
                i
            };
            accepted_links += 1;
            for (name, kind, server, hosts, outbound, v6, fresh) in built_for_link {
                nodes.push(PoolNode {
                    index: idx,
                    key: trimmed.to_string(),
                    name,
                    kind,
                    server,
                    hosts,
                    outbound,
                    v6,
                    fresh: Some(fresh),
                });
            }
        }
    }
    (nodes, accepted_links)
}

enum ProbeEntry {
    Ready { idx: i32, nodes: Vec<PoolNode> },
    Skipped { idx: i32, name: String, why: String },
}

impl ProbeEntry {
    fn index(&self) -> i32 {
        match self {
            Self::Ready { idx, .. } | Self::Skipped { idx, .. } => *idx,
        }
    }
}

fn fallback_link_name(link: &str) -> String {
    if let Some((_, frag)) = link.rsplit_once('#') {
        let dec = percent_decode(frag);
        if !dec.trim().is_empty() {
            return truncate_utf8_bytes(&dec, 96);
        }
    }
    truncate_utf8_bytes(link, 48)
}

/// Builds 1-to-1 positional probe entries preserving exact 0-based input row indices even when
/// an input link fails parsing, `--insecure` policy, or outbound construction (`tunprobe.c`).
fn build_probe_entries(lines: &[String], args: &FircArgs) -> Vec<ProbeEntry> {
    let dial_opts = make_dial_opts(args);
    let mut entries = Vec::new();
    let mut seq_idx: i32 = 0;
    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let idx = seq_idx;
        seq_idx = seq_idx.saturating_add(1);
        let parsed = match parse_proxy_link(trimmed, args.fp.as_deref()) {
            Ok(v) => v,
            Err(e) => {
                entries.push(ProbeEntry::Skipped {
                    idx,
                    name: fallback_link_name(trimmed),
                    why: format!("{e:#}"),
                });
                continue;
            }
        };
        let mut built = Vec::new();
        let mut last_err: Option<String> = None;
        let first_name = parsed
            .first()
            .map(|p| truncate_utf8_bytes(&p.name, 96))
            .unwrap_or_else(|| fallback_link_name(trimmed));
        for mut item in parsed {
            if let Err(e) = apply_worker_overrides(&mut item.outbound, args) {
                last_err = Some(format!("{e:#}"));
                continue;
            }
            let server_str = if item.outbound.outbound_type == "desync" {
                let label = item
                    .outbound
                    .preset
                    .as_deref()
                    .or(item.outbound.mode.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("split");
                format!("desync:{label}")
            } else {
                let host = item.outbound.server.as_deref().unwrap_or("");
                if let Some(port) = item.outbound.server_port {
                    format!("{host}:{port}")
                } else if let Some(range) = item.outbound.server_ports.0.first() {
                    format!("{host}:{range}")
                } else {
                    format!("{host}:0")
                }
            };
            match build_leaf_outbound(&item.outbound, dial_opts.clone()) {
                Ok(Some(ob)) => {
                    let kind = ob.kind();
                    built.push(PoolNode {
                        index: idx,
                        key: trimmed.to_string(),
                        name: truncate_utf8_bytes(&item.name, 96),
                        kind,
                        server: server_str,
                        hosts: node_hosts(&item.outbound),
                        outbound: ob,
                        v6: false,
                        fresh: None,
                    });
                }
                Ok(None) => last_err = Some("unsupported group outbound".to_string()),
                Err(e) => last_err = Some(format!("{e:#}")),
            }
        }
        if built.is_empty() {
            entries.push(ProbeEntry::Skipped {
                idx,
                name: first_name,
                why: last_err.unwrap_or_else(|| "unusable node link".to_string()),
            });
        } else {
            entries.push(ProbeEntry::Ready { idx, nodes: built });
        }
    }
    entries
}

async fn probe_node(ob: awgm_proto::OutboundRef, timeout_ms: u64) -> Result<u32> {
    probe_builtin_targets(ob, timeout_ms)
        .await
        .map(|(_, ttfb)| ttfb)
}

/// Probes all expanded endpoints for a single input node index and returns exactly ONE result:
/// fastest succeeding endpoint if any answers, or the last error if all fail.
async fn probe_node_group(
    nodes: Vec<PoolNode>,
    timeout_ms: u64,
) -> (i32, String, Result<(u32, u32)>) {
    let idx = nodes[0].index;
    let name = nodes[0].name.clone();
    if nodes.len() == 1 {
        let res = probe_builtin_targets(Arc::clone(&nodes[0].outbound), timeout_ms).await;
        return (idx, name, res);
    }
    let mut inner = JoinSet::new();
    for n in nodes {
        inner.spawn(async move {
            let r = probe_builtin_targets(n.outbound, timeout_ms).await;
            (n.name, r)
        });
    }
    let mut last_err: Option<anyhow::Error> = None;
    while let Some(joined) = inner.join_next().await {
        if let Ok((ep_name, res)) = joined {
            match res {
                Ok(timing) => {
                    inner.abort_all();
                    return (idx, ep_name, Ok(timing));
                }
                Err(e) => last_err = Some(e),
            }
        }
    }
    (
        idx,
        name,
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("all endpoints failed"))),
    )
}

/// Formats one `--probe` output line matching `fircd`'s `tunprobe.c:102-140` 4-column parser.
fn format_probe_line(idx: i32, name: &str, res: &Result<(u32, u32)>) -> String {
    let clean_name = truncate_utf8_bytes(name, 96);
    match res {
        Ok((hs_ms, ttfb_ms)) => {
            format!("{idx}\t{clean_name}\tok\thandshake {hs_ms} ms, first byte {ttfb_ms} ms")
        }
        Err(e) => {
            let why = truncate_utf8_bytes(&format!("{e:#}"), 240);
            format!("{idx}\t{clean_name}\tfailed\t{why}")
        }
    }
}

/// Sanitizes control characters and truncates `s` to at most `max_bytes` valid UTF-8 bytes.
fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    let mut out = String::new();
    for ch in s.chars() {
        let clean = if ch.is_control() { ' ' } else { ch };
        let needed = clean.len_utf8();
        if out.len() + needed > max_bytes {
            break;
        }
        out.push(clean);
    }
    out
}

fn build_bounded_active_event(candidates: &[PoolNode], active: &[usize]) -> FircEvent {
    let mut names = Vec::with_capacity(active.len());
    let mut indices = Vec::with_capacity(active.len());
    let mut v6s = Vec::with_capacity(active.len());
    for &i in active.iter().take(CTL_ACTIVE_MAX) {
        if let Some(n) = candidates.get(i) {
            names.push(truncate_utf8_bytes(&n.name, 96));
            indices.push(n.index);
            v6s.push(n.v6);
        }
    }
    let mut ev = FircEvent::Active {
        nodes: names,
        index: indices,
        v6: v6s,
    };
    // Enforce `fircd`'s `FIRC_TUN_LINE_MAX = 1024` bytes (including trailing '\n') even with
    // worst-case multibyte UTF-8 / JSON-escaped names across up to 8 active slots.
    let mut budget = 64usize;
    while ev.to_json_line().len() > FIRC_LINE_MAX_BYTES && budget > 0 {
        if let FircEvent::Active { nodes, .. } = &mut ev {
            for name in nodes.iter_mut() {
                *name = truncate_utf8_bytes(name, budget);
            }
        }
        budget /= 2;
    }
    if ev.to_json_line().len() > FIRC_LINE_MAX_BYTES
        && let FircEvent::Active { nodes, .. } = &mut ev
    {
        for name in nodes.iter_mut() {
            name.clear();
        }
    }
    ev
}

fn build_bounded_node_down_event(node: &str, index: i32, why: &str) -> FircEvent {
    let mut node_s = truncate_utf8_bytes(node, 128);
    let mut why_s = truncate_utf8_bytes(why, 256);
    let mut ev = FircEvent::NodeDown {
        node: node_s.clone(),
        index,
        why: why_s.clone(),
    };
    let mut budget = 128usize;
    while ev.to_json_line().len() > FIRC_LINE_MAX_BYTES && budget > 0 {
        why_s = truncate_utf8_bytes(&why_s, budget);
        node_s = truncate_utf8_bytes(&node_s, budget.min(64));
        ev = FircEvent::NodeDown {
            node: node_s.clone(),
            index,
            why: why_s.clone(),
        };
        budget /= 2;
    }
    ev
}

fn build_bounded_node_up_event(node: &str, index: i32) -> FircEvent {
    let mut node_s = truncate_utf8_bytes(node, 128);
    let mut ev = FircEvent::NodeUp {
        node: node_s.clone(),
        index,
    };
    let mut budget = 64usize;
    while ev.to_json_line().len() > FIRC_LINE_MAX_BYTES && budget > 0 {
        node_s = truncate_utf8_bytes(&node_s, budget);
        ev = FircEvent::NodeUp {
            node: node_s.clone(),
            index,
        };
        budget /= 2;
    }
    ev
}

fn build_bounded_inbound_event(port: u16, state: &str, why: Option<&str>) -> FircEvent {
    let mut why_s = why.map(|w| truncate_utf8_bytes(w, 256));
    let mut ev = FircEvent::Inbound {
        port,
        state: state.to_string(),
        why: why_s.clone(),
    };
    let mut budget = 128usize;
    while ev.to_json_line().len() > FIRC_LINE_MAX_BYTES && budget > 0 {
        why_s = why_s.map(|w| truncate_utf8_bytes(&w, budget));
        ev = FircEvent::Inbound {
            port,
            state: state.to_string(),
            why: why_s.clone(),
        };
        budget /= 2;
    }
    ev
}

fn load_standalone_lines(args: &FircArgs) -> Result<Vec<String>> {
    let mut lines = Vec::new();
    for src in &args.sources {
        if src == "-" {
            let stdin = std::io::stdin();
            let mut reader = stdin.lock();
            let mut buf = String::new();
            let mut total_bytes = 0usize;
            loop {
                buf.clear();
                match reader.read_line(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        total_bytes = total_bytes.saturating_add(n);
                        if total_bytes > CTL_STDIN_MAX {
                            break;
                        }
                        let t = buf.trim();
                        if !t.is_empty() && !t.starts_with('#') {
                            lines.push(t.to_string());
                        }
                    }
                    Err(e) => return Err(e).context("failed to read node links from stdin"),
                }
            }
        } else if is_supported_link_scheme(src) {
            lines.push(src.clone());
        } else {
            let content = std::fs::read_to_string(src)
                .with_context(|| format!("failed to read node source '{src}'"))?;
            for l in content.lines() {
                let t = l.trim();
                if !t.is_empty() && !t.starts_with('#') {
                    lines.push(t.to_string());
                }
            }
        }
    }
    Ok(lines)
}

/// Selects up to `max_active` candidate positions while guaranteeing at most ONE active slot per
/// distinct `node.index` (so multi-address `tt://` siblings act as failover, never consuming extra slots).
fn select_unique_index_prefix(candidates: &[PoolNode], max_active: usize) -> Vec<usize> {
    let mut active = Vec::new();
    let mut seen_idx = HashSet::new();
    for (pos, node) in candidates.iter().enumerate() {
        if seen_idx.insert(node.index) {
            active.push(pos);
            if active.len() >= max_active {
                break;
            }
        }
    }
    active
}

async fn select_active_nodes(
    candidates: &[PoolNode],
    max_active: usize,
    timeout_s: u64,
    skip_probe: bool,
) -> Vec<usize> {
    if candidates.is_empty() {
        return Vec::new();
    }
    if skip_probe {
        return select_unique_index_prefix(candidates, max_active);
    }
    let timeout_ms = timeout_s * 1000;
    let mut active = Vec::new();
    let mut active_indices = HashSet::new();
    for (idx, node) in candidates.iter().enumerate() {
        if active_indices.contains(&node.index) {
            continue;
        }
        if probe_node(node.prober(), timeout_ms).await.is_ok() {
            active_indices.insert(node.index);
            active.push(idx);
            if active.len() >= max_active {
                break;
            }
        }
    }
    active
}

fn emit_active_event(emitter: &FircEmitter, candidates: &[PoolNode], active: &[usize]) {
    if active.is_empty() {
        emitter.emit(&FircEvent::NoNode {
            retry: NO_NODE_RETRY_SECS,
        });
        return;
    }
    emitter.emit(&build_bounded_active_event(candidates, active));
}

fn build_empty_router(final_outbound: &str) -> Result<Arc<Router>> {
    let cfg = Config {
        log: None,
        dns: None,
        inbounds: Vec::new(),
        outbounds: vec![OutboundConfig {
            outbound_type: "direct".to_string(),
            tag: final_outbound.to_string(),
            ..Default::default()
        }],
        endpoints: Vec::new(),
        route: Some(RouteConfig {
            final_outbound: Some(final_outbound.to_string()),
            ..Default::default()
        }),
        experimental: None,
        tun_mux: None,
    };
    Ok(Arc::new(Router::from_config(&cfg, None)?))
}

async fn reconcile_inbounds(
    running: &mut HashMap<u16, RunningInbound>,
    pinned_outbounds: &Arc<RwLock<HashMap<u16, OutboundRef>>>,
    lines: &[String],
    pool: &Arc<FircPoolOutbound>,
    index_table: &mut NodeIndexTable,
    args: &FircArgs,
    emitter: &FircEmitter,
) {
    let mut desired: Vec<ParsedInboundSpec> = Vec::new();
    let mut desired_ports = HashSet::new();
    for line in lines {
        match parse_inbound_line(line) {
            Ok(spec) => {
                if desired_ports.insert(spec.bind_addr.port()) {
                    desired.push(spec);
                }
            }
            Err(e) => {
                log::warn!("firc-worker malformed inbound line: {e:#}");
            }
        }
    }

    // Stop removed, modified, or unexpectedly exited inbounds and wait for their listener tasks
    // to drop fds BEFORE re-binding the same port, preventing spurious EADDRINUSE / "busy" states.
    let to_remove: Vec<u16> = running
        .iter()
        .filter_map(|(&port, r)| {
            let keep = !r.handle.is_finished()
                && desired
                    .iter()
                    .any(|d| d.bind_addr.port() == port && d == &r.spec);
            (!keep).then_some(port)
        })
        .collect();
    for port in to_remove {
        pinned_outbounds
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&port);
        if let Some(old) = running.remove(&port) {
            old.stats.close_all();
            old.handle.abort();
            let _ = old.handle.await;
        }
    }

    let dial_opts = make_dial_opts(args);
    let mut accepted_count = 0usize;
    for spec in desired {
        let port = spec.bind_addr.port();
        if let Some(existing) = running.get(&port) {
            // `fircd` resets all inbound states to "starting" on every `inbounds` push,
            // so unchanged running inbounds MUST re-emit their current state.
            emitter.emit(&build_bounded_inbound_event(
                port,
                existing.state,
                existing.why.as_deref(),
            ));
            accepted_count += 1;
            continue;
        }

        let (target_ob, ib_state, ib_why): (OutboundRef, &'static str, Option<String>) =
            match &spec.target {
                InboundTargetSpec::NoNode => (
                    Arc::new(BlockOutbound::new(format!("no-node-{port}"))) as OutboundRef,
                    "no-node",
                    None,
                ),
                InboundTargetSpec::Pool => (Arc::clone(pool) as OutboundRef, "up", None),
                InboundTargetSpec::Link(link) => {
                    match parse_proxy_link(link, args.fp.as_deref())
                        .ok()
                        .and_then(|v| v.into_iter().next())
                        .and_then(|mut p| {
                            apply_worker_overrides(&mut p.outbound, args).ok()?;
                            build_leaf_outbound(&p.outbound, dial_opts.clone())
                                .ok()
                                .flatten()
                        }) {
                        Some(ob) => {
                            // Keep `NodeIndexTable` synchronized with `fircd`'s `index_inbound_links`
                            // (`tunsup.c:1825` / `ctlinb.c:130`).
                            let _ = index_table.index_for(link.trim());
                            (ob, "up", None)
                        }
                        None => {
                            // Match `ctlinb.c:128-158`: skip unusable pinned link without
                            // incrementing `accepted_count` so `fircd` detects `count < inb_sent`
                            // and enables `drift` instead of silently desynchronizing indices.
                            log::warn!(
                                "firc-worker skipping unusable pinned inbound link on port {port}"
                            );
                            emitter.emit(&build_bounded_inbound_event(
                                port,
                                "no-node",
                                Some("unusable node link"),
                            ));
                            continue;
                        }
                    }
                }
            };

        accepted_count += 1;
        let listener = match TcpListener::bind(spec.bind_addr).await {
            Ok(l) => l,
            Err(e) => {
                let why = e.to_string();
                emitter.emit(&build_bounded_inbound_event(port, "busy", Some(&why)));
                continue;
            }
        };

        let ob_tag = format!("ib-{port}");
        let Ok(router) = build_empty_router(&ob_tag) else {
            continue;
        };
        if matches!(spec.target, InboundTargetSpec::Link(_)) {
            pinned_outbounds
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .insert(port, Arc::clone(&target_ob));
        }
        let outbounds = OutboundRegistry::from_entries(vec![(ob_tag.clone(), target_ob)]);
        let stats = StatsRegistry::new();
        let rt = Arc::new(InboundRuntime {
            router,
            outbounds,
            stats: Arc::clone(&stats),
            dns: None,
        });
        let users = if spec.user.is_some() || spec.pass.is_some() {
            vec![InboundUser {
                username: spec.user.clone().unwrap_or_default(),
                password: spec.pass.clone().unwrap_or_default(),
            }]
        } else {
            Vec::new()
        };
        let ib_cfg = InboundConfig {
            inbound_type: "mixed".to_string(),
            tag: ob_tag,
            listen: Some(spec.bind_addr.ip().to_string()),
            listen_port: Some(port),
            users,
            ..Default::default()
        };
        let handle = tokio::spawn(async move {
            if let Err(e) = serve_http_or_mixed_listener(listener, ib_cfg, rt, true).await {
                log::debug!("firc inbound :{port} stopped: {e:#}");
            }
        });
        running.insert(
            port,
            RunningInbound {
                spec,
                state: ib_state,
                why: ib_why.clone(),
                stats,
                last_tx: 0,
                last_rx: 0,
                handle,
            },
        );
        emitter.emit(&build_bounded_inbound_event(
            port,
            ib_state,
            ib_why.as_deref(),
        ));
    }

    emitter.emit(&FircEvent::Inbounds {
        count: accepted_count,
    });
}

fn parse_ipv4_cidrs(cidrs: &[String]) -> Vec<Ipv4Net> {
    cidrs
        .iter()
        .filter_map(|s| s.trim().parse::<Ipv4Net>().ok())
        .collect()
}

fn close_matching_flows(stats: &StatsRegistry, nets: &[Ipv4Net]) -> usize {
    if nets.is_empty() {
        return 0;
    }
    stats.close_where(|conn| {
        let Ok(ip) = conn.metadata.destination_ip.parse::<IpAddr>() else {
            return false;
        };
        let v4 = match ip {
            IpAddr::V4(v4) => v4,
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => v4,
                None => return false,
            },
        };
        nets.iter().any(|net| net.contains(&v4))
    })
}

fn server_addrs(nodes: &[PoolNode]) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    for n in nodes {
        for h in &n.hosts {
            for ip in awgm_outbound::direct::pinned_addrs(h) {
                if let IpAddr::V4(a) = ip
                    && !out.contains(&a)
                {
                    out.push(a);
                }
            }
        }
    }
    out
}

fn covered(a: Ipv4Addr, r: &crate::netlink::RouteSpec) -> bool {
    match r.dst {
        IpAddr::V4(net) => {
            let mask = u32::MAX
                .checked_shl(32 - u32::from(r.prefix_len))
                .unwrap_or(0);
            u32::from(a) & mask == u32::from(net) & mask
        }
        IpAddr::V6(_) => false,
    }
}

fn keep_server_out(
    kept: &mut crate::netlink::KeptRoutes,
    nodes: &[PoolNode],
    routes: &[crate::netlink::RouteSpec],
    table: u32,
) {
    use crate::netlink::{HostVia, RouteLookup, route_get_v4};
    for a in server_addrs(nodes) {
        if !routes.iter().any(|r| covered(a, r)) {
            continue;
        }
        let rc = match route_get_v4(a) {
            Ok(RouteLookup::Local) => continue,
            Ok(RouteLookup::Via { gw, oif }) => kept.add(HostVia {
                dst: a,
                gw,
                oif,
                table,
            }),
            Err(e) => e,
        };
        if rc == -libc::EEXIST {
            log::info!("server {a} already has a host route — left as it is");
        } else if rc != 0 {
            log::warn!(
                "server {a} is covered by --route, and its own route was not kept ({}) — use --bind-dev or --mark",
                std::io::Error::from_raw_os_error(-rc)
            );
        } else {
            log::info!("server {a} keeps its route outside the tunnel");
        }
    }
}

type V6Result = (NodeId, String, Option<String>);

fn spawn_probe6(pool: &FircPoolOutbound, tx: &tokio::sync::mpsc::UnboundedSender<V6Result>) {
    for (id, node) in pool.v6_due() {
        let tx = tx.clone();
        tokio::spawn(async move {
            let r = awgm_outbound::probe6_builtin_targets(node.prober(), PROBE6_TIMEOUT_MS).await;
            let _ = tx.send((id, node.name, r.err().map(|e| format!("{e:#}"))));
        });
    }
}

fn sync_addr6(pool: &FircPoolOutbound, dev: &str, v4: Option<Ipv4Addr>, on: &mut bool) {
    let Some(v4) = v4 else {
        return;
    };
    let want = pool.any_v6();
    if want == *on {
        return;
    }
    let a = crate::netlink::tun_addr6_of(v4);
    match crate::netlink::addr6_set(dev, a, want) {
        Ok(()) => {
            *on = want;
            log::info!(
                "{dev}: IPv6 address {a}/128 {}",
                if want { "added" } else { "removed" }
            );
        }
        Err(rc) => log::warn!(
            "{dev}: IPv6 address {a}/128 not {}: {}",
            if want { "added" } else { "removed" },
            std::io::Error::from_raw_os_error(-rc)
        ),
    }
}

struct ActiveProbe {
    is_select: bool,
    handle: JoinHandle<ProbeOutcome>,
}

fn apply_nodes(
    pool: &Arc<FircPoolOutbound>,
    emitter: &FircEmitter,
    cfg: &FircArgs,
    probe_task: &mut Option<ActiveProbe>,
    probe_gen: &mut u64,
    new_nodes: Vec<PoolNode>,
) {
    if let Some(old) = probe_task.take() {
        old.handle.abort();
    }
    *probe_gen = probe_gen.wrapping_add(1).max(1);
    if cfg.no_probe || new_nodes.len() <= 1 {
        let new_active = select_unique_index_prefix(&new_nodes, cfg.active);
        pool.set_candidates_and_active(new_nodes.clone(), new_active.clone());
        let (cands, _) = pool.snapshot_candidates();
        emit_active_event(emitter, &cands, &new_active);
    } else {
        pool.replace_candidates_preserving_active(new_nodes.clone(), cfg.active);
        let max_act = cfg.active;
        let timeout_s = cfg.timeout_s;
        let generation = *probe_gen;
        *probe_task = Some(ActiveProbe {
            is_select: true,
            handle: tokio::spawn(async move {
                let active =
                    select_active_nodes(&new_nodes, max_act, timeout_s, new_nodes.len() == 1).await;
                ProbeOutcome::Select { generation, active }
            }),
        });
    }
}

const CTL_RESOLVE: Duration = Duration::from_secs(5);

enum ProbeOutcome {
    Select {
        generation: u64,
        active: Vec<usize>,
    },
    Health {
        generation: u64,
        changed: bool,
        is_retry: bool,
        active: Vec<usize>,
        events: Vec<FircEvent>,
    },
}

/// Entry point for `awgm-core firc-worker` / `tunvless --control` drop-in mode.
pub async fn run_firc_worker(args: &[String], version: &str) -> Result<()> {
    let cfg = FircArgs::parse(args)?;
    if cfg.show_version {
        println!("tunvless {version}-awgm-core");
        return Ok(());
    }
    if cfg.show_help {
        print_firc_usage(version);
        return Ok(());
    }

    // Read initial nodes (blocking stdin before control loop, or positional sources)
    let (init_done_tx, init_done_rx) = std::sync::mpsc::channel::<()>();
    let initial_lines = if cfg.control {
        let stdin = std::io::stdin();
        let mut reader = stdin.lock();
        match read_block(&mut reader, CTL_STDIN_MAX, usize::MAX) {
            ReadBlock::Ok(lines) => lines,
            ReadBlock::Eof => return Ok(()),
            ReadBlock::Oversized => {
                bail!("initial --control node block exceeded {CTL_STDIN_MAX} bytes")
            }
        }
    } else {
        load_standalone_lines(&cfg)?
    };
    // Standalone `--probe` (preserves 1-to-1 positional row indices even when links are skipped)
    if cfg.probe {
        let mut entries = build_probe_entries(&initial_lines, &cfg);
        if !cfg.want_nodes.is_empty() {
            let mut filtered = Vec::new();
            for &want in &cfg.want_nodes {
                let want_i32 = i32::try_from(want).unwrap_or(-1);
                let pos = entries
                    .iter()
                    .position(|e| e.index() == want_i32)
                    .ok_or_else(|| anyhow::anyhow!("node index {want} out of range"))?;
                filtered.push(entries.remove(pos));
            }
            entries = filtered;
        }
        let timeout_ms = cfg.timeout_s * 1000;
        let sem = Arc::new(tokio::sync::Semaphore::new(cfg.jobs));
        let mut set = JoinSet::new();
        let stdout = std::io::stdout();
        let mut out = stdout.lock();
        for entry in entries {
            match entry {
                ProbeEntry::Skipped { idx, name, why } => {
                    let line = format_probe_line(idx, &name, &Err(anyhow::anyhow!(why)));
                    let _ = writeln!(out, "{line}");
                    let _ = out.flush();
                }
                ProbeEntry::Ready { nodes, .. } => {
                    let sem_c = Arc::clone(&sem);
                    set.spawn(async move {
                        let _p = sem_c.acquire().await.ok();
                        probe_node_group(nodes, timeout_ms).await
                    });
                }
            }
        }
        let mut ok_any = false;
        while let Some(joined) = set.join_next().await {
            if let Ok((idx, name, res)) = joined {
                if res.is_ok() {
                    ok_any = true;
                }
                let line = format_probe_line(idx, &name, &res);
                let _ = writeln!(out, "{line}");
                let _ = out.flush();
            }
        }
        if !ok_any {
            bail!("no probe candidate answered");
        }
        return Ok(());
    }

    let mut index_table = NodeIndexTable::default();
    let (mut all_nodes, _initial_link_count) =
        build_nodes_from_lines(&initial_lines, &cfg, &mut index_table, cfg.control);
    if !cfg.want_nodes.is_empty() {
        let mut filtered = Vec::new();
        for &want in &cfg.want_nodes {
            let want_i32 = i32::try_from(want).unwrap_or(-1);
            let matched: Vec<PoolNode> = all_nodes
                .iter()
                .filter(|n| n.index == want_i32)
                .cloned()
                .collect();
            if matched.is_empty() {
                bail!("node index {want} out of range");
            }
            filtered.extend(matched);
        }
        all_nodes = filtered;
    }

    // Standalone `--list`
    if cfg.list {
        for n in &all_nodes {
            println!("{}\t{}\t{}\t{}", n.index, n.name, n.server, n.kind);
        }
        return Ok(());
    }

    if !cfg.control && all_nodes.is_empty() {
        bail!("no usable proxy nodes loaded");
    }

    let emitter = Arc::new(FircEmitter::new(cfg.control));
    if !all_nodes.is_empty() {
        let opts = make_dial_opts(&cfg);
        let mut step: u64 = 5;
        loop {
            let dropped = pin_nodes(&all_nodes, &opts).await;
            if all_nodes.iter().any(node_is_pinned) {
                warn_dropped(&dropped);
                all_nodes.retain(node_is_pinned);
                break;
            }
            let failed = dropped.first().map_or("", |d| d.host.as_str());
            let what = if all_nodes.len() == 1 {
                format!("{failed} does not resolve")
            } else {
                format!("no candidate's name resolves ({failed}, ...)")
            };
            if cfg.no_retry {
                emitter.emit(&FircEvent::NoNode { retry: 0 });
                bail!("{what}");
            }
            log::info!("{what} — next attempt in {step} s");
            emitter.emit(&FircEvent::NoNode { retry: step as u32 });
            tokio::time::sleep(Duration::from_secs(step)).await;
            step = (step * 2).min(60);
        }
    }
    let pool = FircPoolOutbound::new(cfg.by);
    let ctl_map = CtlMap::new(cfg.tcp_pool);
    let tcp_flows = TcpFlowRegistry::new();

    // In standalone `--no-retry` mode, probe synchronously before opening TUN so we exit cleanly if none answer.
    let mut probe_gen: u64 = 1;
    let mut probe_task: Option<ActiveProbe> = None;
    let mut initial_emitted_sync = false;
    if cfg.no_retry || cfg.no_probe || all_nodes.len() <= 1 {
        let initial_active = select_active_nodes(
            &all_nodes,
            cfg.active,
            cfg.timeout_s,
            cfg.no_probe || (!cfg.no_retry && all_nodes.len() <= 1),
        )
        .await;
        if cfg.no_retry && initial_active.is_empty() {
            bail!("no proxy candidate answered at startup (--no-retry)");
        }
        pool.set_candidates_and_active(all_nodes.clone(), initial_active);
        initial_emitted_sync = true;
    } else {
        pool.set_candidates_and_active(all_nodes.clone(), Vec::new());
    }

    // Build separate StatsRegistry instances for TUN vs `--tcp-port` so byte deltas never double-count.
    let router = build_empty_router("firc-pool")?;
    let outbounds = OutboundRegistry::from_entries(vec![(
        "firc-pool".to_string(),
        Arc::clone(&pool) as OutboundRef,
    )]);
    let tun_stats = StatsRegistry::new();
    let tun_rt = Arc::new(InboundRuntime {
        router: Arc::clone(&router),
        outbounds: Arc::clone(&outbounds),
        stats: Arc::clone(&tun_stats),
        dns: None,
    });
    let tcp_stats = StatsRegistry::new();
    let tcp_rt = Arc::new(InboundRuntime {
        router,
        outbounds,
        stats: Arc::clone(&tcp_stats),
        dns: None,
    });

    // Optional `--tcp-port` redirected TCP listener (binds first so `tcpPort` is known for Ready).
    // In `--control` mode, degrade gracefully to `tcpPort=0` if bind fails.
    let mut bg_handles: Vec<JoinHandle<()>> = Vec::new();
    let bound_tcp_port = if let Some(port) = cfg.tcp_port {
        match TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)).await {
            Ok(listener) => {
                let actual_port = listener.local_addr()?.port();
                let rt_c = Arc::clone(&tcp_rt);
                let map_c = Arc::clone(&ctl_map);
                let flows_c = Arc::clone(&tcp_flows);
                let emit_c = Arc::clone(&emitter);
                bg_handles.push(tokio::spawn(async move {
                    loop {
                        let (stream, peer) = match listener.accept().await {
                            Ok(pair) => pair,
                            Err(e) => match e.kind() {
                                std::io::ErrorKind::Interrupted
                                | std::io::ErrorKind::ConnectionAborted
                                | std::io::ErrorKind::ConnectionReset => continue,
                                _ => {
                                    log::warn!(
                                        "firc-worker --tcp-port accept error: {e}; retrying"
                                    );
                                    tokio::time::sleep(Duration::from_millis(50)).await;
                                    continue;
                                }
                            },
                        };
                        let peer = normalize_sockaddr(peer);
                        let _ = stream.set_nodelay(true);
                        let rt_t = Arc::clone(&rt_c);
                        let map_t = Arc::clone(&map_c);
                        let flows_t = Arc::clone(&flows_c);
                        let emit_t = Arc::clone(&emit_c);
                        tokio::spawn(async move {
                            let Ok(local_raw) = stream.local_addr() else {
                                return;
                            };
                            let Ok(orig_raw) = get_original_dst(&stream) else {
                                return;
                            };
                            let orig = normalize_sockaddr(orig_raw);
                            // Self-loop guard: drop connections whose original destination is this listener socket.
                            if orig == normalize_sockaddr(local_raw) {
                                log::debug!(
                                    "firc-worker ignoring self-looped tcp-port connection to {orig}"
                                );
                                return;
                            }
                            let (flow_handle, _flow_guard) = flows_t.register(orig.ip());
                            tokio::select! {
                                _ = flow_handle.wait_cancelled() => {}
                                _ = async {
                                    let Some(real_ip) = map_t.resolve(orig.ip(), &emit_t).await else {
                                        return;
                                    };
                                    let target = TargetAddr::Ip(SocketAddr::new(real_ip, orig.port()));
                                    let _ = relay_tcp_forced(
                                        rt_t,
                                        "firc-tcp",
                                        peer,
                                        stream,
                                        target,
                                        "firc-pool",
                                    )
                                    .await;
                                } => {}
                            }
                        });
                    }
                }));
                actual_port
            }
            Err(e) if cfg.control => {
                log::warn!(
                    "firc-worker failed to bind --tcp-port {port}: {e:#}; continuing with tcpPort=0"
                );
                0
            }
            Err(e) => return Err(e).with_context(|| format!("bind --tcp-port {port}")),
        }
    } else {
        0
    };

    // Start TUN channel and await startup result BEFORE emitting Active/NoNode or entering loop.
    let tun_ch = TunChannelConfig {
        name: cfg.dev.clone(),
        interface_name: cfg.dev.clone(),
        address: StringOrVec(vec![cfg.addr.clone()]),
        mtu: 1400,
        outbound: "firc-pool".to_string(),
        routing_mark: cfg.mark,
    };
    let emit_tun = Arc::clone(&emitter);
    let emit_cb: Arc<dyn Fn(&FircEvent) + Send + Sync> = Arc::new(move |ev: &FircEvent| match ev {
        // Defer `Ready` until `NetlinkRouteGuard::install` succeeds in `run_firc_worker`.
        FircEvent::Ready { .. } => {}
        // `fircd` reads TUN interface byte counters directly from `/sys/class/net/<dev>`
        // and adds `FircEvent::Bytes` exclusively for `--tcp-port` (`ktcp`) traffic (`api/tunnels.c:922`).
        FircEvent::Bytes { .. } => {}
        other => emit_tun.emit(other),
    });
    let (ready_tx, ready_rx) = oneshot::channel::<Result<String>>();
    let mut tun_handle: JoinHandle<Result<()>> = tokio::spawn(run_tun_channel_with_ready(
        tun_ch,
        Arc::clone(&tun_rt),
        Some(emit_cb),
        Some(ready_tx),
    ));

    let actual_dev = match ready_rx.await {
        Ok(Ok(dev)) => dev,
        Ok(Err(e)) => {
            for h in bg_handles {
                h.abort();
            }
            tun_handle.abort();
            return Err(e).context("TUN startup failed");
        }
        Err(_) => {
            for h in bg_handles {
                h.abort();
            }
            let exit_res = tun_handle.await;
            match exit_res {
                Ok(Err(e)) => return Err(e).context("TUN startup failed"),
                _ => bail!("TUN task exited unexpectedly during startup"),
            }
        }
    };

    // Install requested kernel routes via pure-Rust Linux rtnetlink (RAII cleanup on exit/failure).
    let route_table = cfg.table.unwrap_or(crate::netlink::RT_TABLE_MAIN);
    let mut route_specs = Vec::with_capacity(cfg.routes.len());
    for raw in &cfg.routes {
        route_specs.push(crate::netlink::parse_route_spec(raw, route_table)?);
    }
    let mut kept_routes = crate::netlink::KeptRoutes::default();
    if !route_specs.is_empty() && cfg.mark.is_none() && cfg.bind_dev.is_none() {
        let (cands, _) = pool.snapshot_candidates();
        keep_server_out(&mut kept_routes, &cands, &route_specs, route_table);
    }
    let route_guard = match crate::netlink::NetlinkRouteGuard::install(
        &actual_dev,
        &route_specs,
        cfg.table.is_some(),
    ) {
        Ok(g) => g,
        Err(e) => {
            for h in bg_handles {
                h.abort();
            }
            tun_handle.abort();
            return Err(e).context("install kernel routes failed");
        }
    };
    emitter.emit(&FircEvent::Ready {
        dev: actual_dev.clone(),
        tcp_port: bound_tcp_port,
    });

    let pinned_outbounds: Arc<RwLock<HashMap<u16, OutboundRef>>> =
        Arc::new(RwLock::new(HashMap::new()));

    // Start zero-idle-CPU rtnetlink WAN monitor so both pooled and pinned inbound nodes refresh on WAN flaps.
    let pool_wan = Arc::clone(&pool);
    let pinned_wan = Arc::clone(&pinned_outbounds);
    if let Some(wan_handle) = crate::netlink::spawn_netlink_wan_monitor(
        vec![actual_dev.clone()],
        Arc::new(move || {
            pool_wan.on_network_change();
            let pinned: Vec<OutboundRef> = pinned_wan
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .values()
                .cloned()
                .collect();
            for ob in pinned {
                ob.on_network_change();
            }
        }),
    ) {
        bg_handles.push(wan_handle);
    }

    // Emit initial active state (or launch non-blocking startup selection probe)
    if initial_emitted_sync {
        let (cands, act) = pool.snapshot_candidates();
        emit_active_event(&emitter, &cands, &act);
    } else {
        let cands = all_nodes.clone();
        let max_act = cfg.active;
        let timeout_s = cfg.timeout_s;
        let generation = probe_gen;
        probe_task = Some(ActiveProbe {
            is_select: true,
            handle: tokio::spawn(async move {
                let active =
                    select_active_nodes(&cands, max_act, timeout_s, cands.len() == 1).await;
                ProbeOutcome::Select { generation, active }
            }),
        });
    }

    // Start stdin control reader if `--control`
    let mut ctl_rx = if cfg.control {
        let rx = spawn_stdin_reader(init_done_rx);
        let _ = init_done_tx.send(());
        Some(rx)
    } else {
        drop(init_done_tx);
        drop(init_done_rx);
        None
    };

    let mut running_inbounds: HashMap<u16, RunningInbound> = HashMap::new();
    let mut nodes_gen: u64 = 0;
    let (v6_tx, mut v6_rx) = tokio::sync::mpsc::unbounded_channel::<V6Result>();
    let tun_v4: Option<Ipv4Addr> = cfg.addr.split('/').next().and_then(|a| a.parse().ok());
    let mut addr6_on = false;
    let (lost_tx, mut lost_rx) = mpsc::unbounded_channel::<NodeId>();
    *pool.lost.lock().unwrap_or_else(|e| e.into_inner()) = Some(lost_tx);
    let mut last_check = tokio::time::Instant::now();
    spawn_probe6(&pool, &v6_tx);
    let (pin_tx, mut pin_rx) =
        tokio::sync::mpsc::unbounded_channel::<(u64, Vec<PoolNode>, usize, bool)>();
    let mut last_tcp_tx: u64 = 0;
    let mut last_tcp_rx: u64 = 0;

    let mut health_tick = tokio::time::interval(Duration::from_secs(cfg.interval_s));
    health_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    health_tick.tick().await;

    let mut retry_tick = tokio::time::interval(Duration::from_secs(u64::from(NO_NODE_RETRY_SECS)));
    retry_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    retry_tick.tick().await;

    let mut stats_tick = tokio::time::interval(Duration::from_secs(2));
    stats_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    stats_tick.tick().await;

    let shutdown = crate::wait_for_shutdown_signal();
    tokio::pin!(shutdown);

    let mut exit_err: Option<anyhow::Error> = None;
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            tun_res = &mut tun_handle => {
                match tun_res {
                    Ok(Ok(())) => log::warn!("firc-worker TUN loop stopped unexpectedly"),
                    Ok(Err(e)) => {
                        log::error!("firc-worker TUN loop failed: {e:#}");
                        exit_err = Some(e);
                    }
                    Err(e) => {
                        log::error!("firc-worker TUN task panicked: {e}");
                        exit_err = Some(anyhow::anyhow!("TUN task panicked: {e}"));
                    }
                }
                break;
            }
            outcome_res = async {
                match probe_task.as_mut() {
                    Some(p) => (&mut p.handle).await,
                    None => std::future::pending().await,
                }
            } => {
                probe_task = None;
                if let Ok(outcome) = outcome_res {
                    match outcome {
                        ProbeOutcome::Select { generation, active } => {
                            if generation == probe_gen {
                                pool.set_active(active.clone());
                                let (cands, _) = pool.snapshot_candidates();
                                emit_active_event(&emitter, &cands, &active);
                            }
                        }
                        ProbeOutcome::Health { generation, changed, is_retry, active, events } => {
                            if generation == probe_gen {
                                for ev in &events {
                                    emitter.emit(ev);
                                }
                                if changed {
                                    pool.set_active(active.clone());
                                    let (cands, _) = pool.snapshot_candidates();
                                    emit_active_event(&emitter, &cands, &active);
                                } else if is_retry && active.is_empty() {
                                    emitter.emit(&FircEvent::NoNode {
                                        retry: NO_NODE_RETRY_SECS,
                                    });
                                }
                            }
                        }
                    }
                }
                sync_addr6(&pool, &actual_dev, tun_v4, &mut addr6_on);
                spawn_probe6(&pool, &v6_tx);
            }
            Some((id, name, err)) = v6_rx.recv() => {
                if let Some((was, now)) = pool.set_v6(&id, err.is_none()) {
                    if now && !was {
                        log::info!("node {name} carries IPv6");
                    } else if !now && was {
                        log::info!(
                            "node {name} no longer carries IPv6: {}",
                            err.as_deref().unwrap_or("")
                        );
                    }
                    if now != was {
                        let (cands, act) = pool.snapshot_candidates();
                        emit_active_event(&emitter, &cands, &act);
                    }
                }
                sync_addr6(&pool, &actual_dev, tun_v4, &mut addr6_on);
            }
            _ = stats_tick.tick() => {
                if cfg.control {
                    // Report `--tcp-port` byte deltas separately from TUN's internal counter.
                    let (tcp_up, tcp_down) = tcp_stats.totals();
                    let tcp_tx_d = tcp_up.saturating_sub(last_tcp_tx).min(u32::MAX as u64) as u32;
                    let tcp_rx_d = tcp_down.saturating_sub(last_tcp_rx).min(u32::MAX as u64) as u32;
                    last_tcp_tx = tcp_up;
                    last_tcp_rx = tcp_down;
                    if tcp_rx_d > 0 || tcp_tx_d > 0 {
                        emitter.emit(&FircEvent::Bytes {
                            rx: tcp_rx_d,
                            tx: tcp_tx_d,
                        });
                    }

                    for (&port, ib) in running_inbounds.iter_mut() {
                        let (up, down) = ib.stats.totals();
                        let tx_d = up.saturating_sub(ib.last_tx).min(u32::MAX as u64) as u32;
                        let rx_d = down.saturating_sub(ib.last_rx).min(u32::MAX as u64) as u32;
                        ib.last_tx = up;
                        ib.last_rx = down;
                        if rx_d > 0 || tx_d > 0 {
                            emitter.emit(&FircEvent::Ibytes { port, rx: rx_d, tx: tx_d });
                        }
                    }
                }
            }
            _ = retry_tick.tick() => {
                let (cand_len, active_len) = pool.counts();
                if cand_len > 0 && active_len == 0 && probe_task.is_none() {
                    let (cands, act) = pool.snapshot_candidates();
                    let cfg_c = cfg.clone();
                    let generation = probe_gen;
                    probe_task = Some(ActiveProbe {
                        is_select: false,
                        handle: tokio::spawn(async move {
                            run_health_check_bg(cands, act, &cfg_c, None, generation, true).await
                        }),
                    });
                }
            }
            _ = health_tick.tick() => {
                spawn_probe6(&pool, &v6_tx);
                let (cand_len, _) = pool.counts();
                if cand_len > 0 && probe_task.is_none() {
                    last_check = tokio::time::Instant::now();
                    let (cands, act) = pool.snapshot_candidates();
                    let cfg_c = cfg.clone();
                    let generation = probe_gen;
                    probe_task = Some(ActiveProbe {
                        is_select: false,
                        handle: tokio::spawn(async move {
                            run_health_check_bg(cands, act, &cfg_c, None, generation, false).await
                        }),
                    });
                }
            }
            Some(id) = lost_rx.recv() => {
                let (cands, act) = pool.snapshot_candidates();
                let live = act.iter().filter_map(|&i| cands.get(i)).any(|n| node_id(n) == id);
                if live && probe_task.is_none() && last_check.elapsed() >= LOST_GAP {
                    last_check = tokio::time::Instant::now();
                    let cfg_c = cfg.clone();
                    let generation = probe_gen;
                    probe_task = Some(ActiveProbe {
                        is_select: false,
                        handle: tokio::spawn(async move {
                            run_health_check_bg(cands, act, &cfg_c, None, generation, false).await
                        }),
                    });
                }
            }
            Some((generation, all, ready_n, published)) = pin_rx.recv() => {
                if generation == nodes_gen {
                    let now: Vec<PoolNode> = all.into_iter().filter(node_is_pinned).collect();
                    if now.len() > ready_n || !published {
                        apply_nodes(&pool, &emitter, &cfg, &mut probe_task, &mut probe_gen, now);
                        sync_addr6(&pool, &actual_dev, tun_v4, &mut addr6_on);
                        spawn_probe6(&pool, &v6_tx);
                    }
                }
            }
            cmd = async {
                match ctl_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                match cmd {
                    None | Some(CtlCmd::Eof) => break,
                    Some(CtlCmd::Nodes(lines)) => {
                        let (new_nodes, accepted_links) =
                            build_nodes_from_lines(&lines, &cfg, &mut index_table, true);
                        emitter.emit(&FircEvent::Nodes { count: accepted_links });
                        nodes_gen = nodes_gen.wrapping_add(1);
                        let ready: Vec<PoolNode> =
                            new_nodes.iter().filter(|n| node_is_pinned(n)).cloned().collect();
                        let todo: Vec<PoolNode> =
                            new_nodes.iter().filter(|n| !node_is_pinned(n)).cloned().collect();
                        let published = !ready.is_empty() || todo.is_empty();
                        let ready_n = ready.len();
                        if published {
                            apply_nodes(&pool, &emitter, &cfg, &mut probe_task, &mut probe_gen, ready);
                            sync_addr6(&pool, &actual_dev, tun_v4, &mut addr6_on);
                            spawn_probe6(&pool, &v6_tx);
                        }
                        if !todo.is_empty() {
                            let tx = pin_tx.clone();
                            let generation = nodes_gen;
                            let mut opts = make_dial_opts(&cfg);
                            opts.connect_timeout = CTL_RESOLVE;
                            tokio::spawn(async move {
                                let mut set = JoinSet::new();
                                for n in &todo {
                                    let one = std::slice::from_ref(n).to_vec();
                                    let opts = opts.clone();
                                    set.spawn(async move { pin_nodes(&one, &opts).await });
                                }
                                let mut dropped = Vec::new();
                                let _ = tokio::time::timeout(CTL_RESOLVE, async {
                                    while let Some(Ok(d)) = set.join_next().await {
                                        dropped.extend(d);
                                    }
                                })
                                .await;
                                warn_dropped(&dropped);
                                let _ = tx.send((generation, new_nodes, ready_n, published));
                            });
                        }
                    }
                    Some(CtlCmd::Map { lines, all }) => {
                        let applied = ctl_map.apply_lines(&lines, all);
                        emitter.emit(&FircEvent::Map { count: applied });
                    }
                    Some(CtlCmd::Close(cidrs)) => {
                        let nets = parse_ipv4_cidrs(&cidrs);
                        let closed_tun = close_matching_flows(&tun_stats, &nets);
                        let closed_tcp = tcp_flows.close_matching(&nets);
                        ctl_map.cancel_cidrs(&nets);
                        emitter.emit(&FircEvent::Close {
                            count: closed_tun + closed_tcp,
                        });
                    }
                    Some(CtlCmd::Inbounds(lines)) => {
                        reconcile_inbounds(
                            &mut running_inbounds,
                            &pinned_outbounds,
                            &lines,
                            &pool,
                            &mut index_table,
                            &cfg,
                            &emitter,
                        )
                        .await;
                    }
                    Some(CtlCmd::Wake(keys)) => {
                        let (cand_len, _) = pool.counts();
                        if cand_len > 0 {
                            let was_select = probe_task.as_ref().is_some_and(|p| p.is_select);
                            if let Some(old) = probe_task.take() {
                                old.handle.abort();
                            }
                            let (cands, act) = pool.snapshot_candidates();
                            let generation = probe_gen;
                            if was_select {
                                // Never downgrade a pending full `Select` probe into a partial
                                // `Health` probe; restart `Select` so priority order and guaranteed
                                // `Active`/`NoNode` emission are preserved.
                                let max_act = cfg.active;
                                let timeout_s = cfg.timeout_s;
                                probe_task = Some(ActiveProbe {
                                    is_select: true,
                                    handle: tokio::spawn(async move {
                                        let active =
                                            select_active_nodes(&cands, max_act, timeout_s, cands.len() == 1)
                                                .await;
                                        ProbeOutcome::Select { generation, active }
                                    }),
                                });
                            } else {
                                let cfg_c = cfg.clone();
                                probe_task = Some(ActiveProbe {
                                    is_select: false,
                                    handle: tokio::spawn(async move {
                                        run_health_check_bg(
                                            cands,
                                            act,
                                            &cfg_c,
                                            Some(keys),
                                            generation,
                                            false,
                                        )
                                        .await
                                    }),
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    if let Some(p) = probe_task.take() {
        p.handle.abort();
    }
    tcp_flows.close_all();
    tun_stats.close_all();
    tcp_stats.close_all();
    pinned_outbounds
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
    for (_, ib) in running_inbounds {
        ib.stats.close_all();
        ib.handle.abort();
    }
    drop(route_guard);
    tun_handle.abort();
    for h in bg_handles {
        h.abort();
    }
    match exit_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

async fn run_health_check_bg(
    candidates: Vec<PoolNode>,
    mut active: Vec<usize>,
    cfg: &FircArgs,
    wake_keys: Option<Vec<String>>,
    generation: u64,
    is_retry: bool,
) -> ProbeOutcome {
    if candidates.is_empty() {
        return ProbeOutcome::Health {
            generation,
            changed: false,
            is_retry,
            active: Vec::new(),
            events: Vec::new(),
        };
    }
    let timeout_ms = cfg.timeout_s * 1000;
    let mut changed = false;
    let mut events = Vec::new();

    // 1. Verify currently active nodes
    let mut surviving = Vec::with_capacity(active.len());
    let mut failed_active = HashSet::new();
    for idx in active.drain(..) {
        let Some(node) = candidates.get(idx) else {
            changed = true;
            continue;
        };
        match probe_node(node.prober(), timeout_ms).await {
            Ok(_) => surviving.push(idx),
            Err(e) => {
                changed = true;
                failed_active.insert(idx);
                events.push(build_bounded_node_down_event(
                    &node.name,
                    node.index,
                    &format!("{e:#}"),
                ));
            }
        }
    }

    let mut active_indices: HashSet<i32> = surviving
        .iter()
        .filter_map(|&pos| candidates.get(pos).map(|n| n.index))
        .collect();

    // 1b. If explicit `wake` keys were provided, probe those nodes first (skipping just-failed
    // actives and keeping at most one active slot per distinct `node.index`).
    if let Some(keys) = wake_keys.as_deref()
        && surviving.len() < cfg.active
    {
        for (idx, node) in candidates.iter().enumerate() {
            if surviving.contains(&idx)
                || failed_active.contains(&idx)
                || active_indices.contains(&node.index)
                || !keys.iter().any(|k| k == &node.key || k == &node.name)
            {
                continue;
            }
            if probe_node(node.prober(), timeout_ms).await.is_ok() {
                active_indices.insert(node.index);
                surviving.push(idx);
                changed = true;
                events.push(build_bounded_node_up_event(&node.name, node.index));
                if surviving.len() >= cfg.active {
                    break;
                }
            }
        }
    }

    // 2. If `--failback`, probe higher-priority standby candidates before current active ones
    if cfg.failback && !surviving.is_empty() {
        let worst_active = *surviving.iter().max().unwrap_or(&0);
        for idx in 0..worst_active {
            if surviving.contains(&idx) || failed_active.contains(&idx) {
                continue;
            }
            let Some(node) = candidates.get(idx) else {
                continue;
            };
            // Never downgrade a surviving higher-priority sibling of the same multi-address link.
            if surviving
                .iter()
                .any(|&s| s <= idx && candidates.get(s).is_some_and(|c| c.index == node.index))
            {
                continue;
            }
            if probe_node(node.prober(), timeout_ms).await.is_ok() {
                // If a lower-priority sibling endpoint (`s > idx`) of the same multi-address link
                // is active, replace that sibling rather than duplicating `node.index`.
                if let Some(sib_pos) = surviving
                    .iter()
                    .position(|&s| candidates.get(s).is_some_and(|c| c.index == node.index))
                {
                    surviving[sib_pos] = idx;
                    surviving.sort_unstable();
                } else {
                    surviving.push(idx);
                    surviving.sort_unstable();
                    surviving.truncate(cfg.active);
                }
                active_indices = surviving
                    .iter()
                    .filter_map(|&pos| candidates.get(pos).map(|n| n.index))
                    .collect();
                changed = true;
                events.push(build_bounded_node_up_event(&node.name, node.index));
                break;
            }
        }
    }

    // 3. Refill missing active slots from healthy standbys (skipping just-failed actives and
    // duplicate `node.index` siblings of already-active links).
    if surviving.len() < cfg.active {
        for (idx, node) in candidates.iter().enumerate() {
            if surviving.contains(&idx)
                || failed_active.contains(&idx)
                || active_indices.contains(&node.index)
            {
                continue;
            }
            if probe_node(node.prober(), timeout_ms).await.is_ok() {
                active_indices.insert(node.index);
                surviving.push(idx);
                changed = true;
                events.push(build_bounded_node_up_event(&node.name, node.index));
                if surviving.len() >= cfg.active {
                    break;
                }
            }
        }
    }

    surviving.sort_unstable();
    ProbeOutcome::Health {
        generation,
        changed,
        is_retry,
        active: surviving,
        events,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_live_keenetic_tunvless_command_lines() {
        // Exact CLI arguments captured from a live Keenetic MIPS32 `tunvless0`
        let argv: Vec<String> = [
            "--control",
            "-d",
            "tunvless0",
            "-a",
            "203.0.113.1/32",
            "-A",
            "1",
            "--by",
            "connection",
            "--interval",
            "60",
            "--silence",
            "20",
            "--failback",
            "-t",
            "8",
            "-m",
            "0x80000000",
            "--tcp-port",
            "12345",
            "--tcp-pool",
            "198.18.0.0/15",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();

        let parsed = FircArgs::parse(&argv).unwrap();
        assert!(parsed.control);
        assert_eq!(parsed.dev, "tunvless0");
        assert_eq!(parsed.addr, "203.0.113.1/32");
        assert_eq!(parsed.active, 1);
        assert_eq!(parsed.by, SpreadMode::Connection);
        assert_eq!(parsed.interval_s, 60);
        assert_eq!(parsed.silence_s, 20);
        assert!(parsed.failback);
        assert_eq!(parsed.timeout_s, 8);
        assert_eq!(parsed.mark, Some(0x8000_0000));
        assert_eq!(parsed.tcp_port, Some(12345));
        assert_eq!(parsed.tcp_pool.unwrap().to_string(), "198.18.0.0/15");
    }

    #[test]
    fn parses_firc_inbound_lines_and_percent_decodes_auth() {
        let a = parse_inbound_line("192.168.90.1:1099 user%20name p%40ss *").unwrap();
        assert_eq!(a.bind_addr, "192.168.90.1:1099".parse().unwrap());
        assert_eq!(a.user.as_deref(), Some("user name"));
        assert_eq!(a.pass.as_deref(), Some("p@ss"));
        assert_eq!(a.target, InboundTargetSpec::Pool);

        let b = parse_inbound_line("127.0.0.1:1100 - - -").unwrap();
        assert_eq!(b.user, None);
        assert_eq!(b.pass, None);
        assert_eq!(b.target, InboundTargetSpec::NoNode);

        let c = parse_inbound_line("127.0.0.1:1101 - secret *").unwrap();
        assert_eq!(c.user, None);
        assert_eq!(c.pass.as_deref(), Some("secret"));
        assert_eq!(c.target, InboundTargetSpec::Pool);

        assert!(parse_inbound_line("0.0.0.0:1080 - - *").is_err());
        assert!(parse_inbound_line("127.0.0.1:0 - - *").is_err());
    }

    #[tokio::test]
    async fn ctl_map_resolves_v4_v6_coalesces_misses_and_allows_reuse_after_eviction() {
        let map = CtlMap::new(Some("198.18.0.0/15".parse().unwrap()));
        let emitter = FircEmitter::new(false);

        let applied = map.apply_lines(
            &[
                "198.18.0.10 93.184.216.34".to_string(),
                "198.18.0.11 2606:2800:220:1:248:1893:25c8:1946".to_string(),
                "10.0.0.1 1.1.1.1".to_string(), // outside pool -> ignored
            ],
            false,
        );
        assert_eq!(applied, 2);

        assert_eq!(
            map.resolve("198.18.0.10".parse().unwrap(), &emitter).await,
            Some("93.184.216.34".parse().unwrap())
        );
        assert_eq!(
            map.resolve("198.18.0.11".parse().unwrap(), &emitter).await,
            Some("2606:2800:220:1:248:1893:25c8:1946".parse().unwrap())
        );
        // Non-pool IP passes through unchanged
        assert_eq!(
            map.resolve("1.1.1.1".parse().unwrap(), &emitter).await,
            Some("1.1.1.1".parse().unwrap())
        );

        // Two concurrent misses coalesce into ONE pending ask and both wake when `map` arrives.
        let map_a = Arc::clone(&map);
        let map_b = Arc::clone(&map);
        let map_w = Arc::clone(&map);
        let h1 = tokio::spawn(async move {
            let em = FircEmitter::new(false);
            map_a.resolve("198.18.0.55".parse().unwrap(), &em).await
        });
        let h2 = tokio::spawn(async move {
            let em = FircEmitter::new(false);
            map_b.resolve("198.18.0.55".parse().unwrap(), &em).await
        });
        tokio::time::sleep(Duration::from_millis(25)).await;
        {
            let g = map.state.read().unwrap();
            assert_eq!(g.pending_by_ip.len(), 1);
            let ask_id = *g
                .pending_by_ip
                .get(&"198.18.0.55".parse().unwrap())
                .unwrap();
            assert_eq!(g.asks.get(&ask_id).unwrap().waiters, 2);
        }
        map_w.apply_lines(&["198.18.0.55 8.8.8.8".to_string()], false);
        assert_eq!(h1.await.unwrap(), Some("8.8.8.8".parse().unwrap()));
        assert_eq!(h2.await.unwrap(), Some("8.8.8.8".parse().unwrap()));

        // `<fake> -` evicts entry and wakes ONLY active waiters with None, WITHOUT permanently
        // blacklisting the FakeIP when fircd reuses it later!
        map.apply_lines(&["198.18.0.10 -".to_string()], false);
        let map_deny = Arc::clone(&map);
        let waiter_denied = tokio::spawn(async move {
            let em = FircEmitter::new(false);
            map_deny.resolve("198.18.0.10".parse().unwrap(), &em).await
        });
        tokio::time::sleep(Duration::from_millis(25)).await;
        map.apply_lines(&["198.18.0.10 -".to_string()], false);
        assert_eq!(waiter_denied.await.unwrap(), None);

        // Reuse the previously evicted FakeIP with a brand-new mapping.
        let map_reuse = Arc::clone(&map);
        let waiter_reuse = tokio::spawn(async move {
            let em = FircEmitter::new(false);
            map_reuse.resolve("198.18.0.10".parse().unwrap(), &em).await
        });
        tokio::time::sleep(Duration::from_millis(25)).await;
        map.apply_lines(&["198.18.0.10 1.1.1.1".to_string()], false);
        assert_eq!(
            waiter_reuse.await.unwrap(),
            Some("1.1.1.1".parse().unwrap())
        );
    }

    #[test]
    fn builds_multi_protocol_nodes_with_persistent_indices_and_bounded_active_line() {
        let cfg = FircArgs::default();
        let tt = "tt://?AAEBAQ92cG4uZXhhbXBsZS5jb20CCzEuMi4zLjQ6NDQzAhJbMjAwMTpkYjg6OjFdOjg0NDMDD2Nkbi5leGFtcGxlLm9yZwUHcHJlbWl1bQYKczNjcmV0UGFzcwcBAQkBAgoBAQsNYWFiYmNjL2ZmZmZmZgwFTXVsdGkqBmZ1dHVyZQ0IBzEuMS4xLjE".to_string();
        let ss = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@9.9.9.9:8388#MySS".to_string();
        let tr = "trojan://secret@t.example:443?sni=t.example#MyTrojan".to_string();

        let mut table = NodeIndexTable::default();
        let (nodes, accepted) = build_nodes_from_lines(
            &[tt.clone(), ss.clone(), tr.clone()],
            &cfg,
            &mut table,
            true,
        );
        assert_eq!(accepted, 3); // 3 distinct input links
        assert_eq!(nodes.len(), 4); // 2 TrustTunnel endpoints + 1 SS + 1 Trojan
        assert_eq!(nodes[0].index, 0);
        assert_eq!(nodes[1].index, 0); // same input link index for multi-address tt://
        assert_eq!(nodes[2].index, 1);
        assert_eq!(nodes[3].index, 2);
        assert_eq!(nodes[0].kind, "TrustTunnel");
        assert_eq!(nodes[1].server, "2001:db8::1:8443");
        assert!(!nodes[1].v6);

        // Reordered update preserves original persistent indices and appends new link at index 3
        let new_ss = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@8.8.4.4:8388#NewSS".to_string();
        let (nodes2, accepted2) =
            build_nodes_from_lines(&[tr.clone(), new_ss, ss.clone()], &cfg, &mut table, true);
        assert_eq!(accepted2, 3);
        assert_eq!(nodes2[0].index, 2); // tr kept index 2
        assert_eq!(nodes2[1].index, 3); // brand-new link got index 3
        assert_eq!(nodes2[2].index, 1); // ss kept index 1

        // Standalone (`dedup = false`) preserves duplicate links with distinct sequential indices
        let mut standalone_tbl = NodeIndexTable::default();
        let (dup_nodes, dup_cnt) =
            build_nodes_from_lines(&[ss.clone(), ss.clone()], &cfg, &mut standalone_tbl, false);
        assert_eq!(dup_cnt, 2);
        assert_eq!(dup_nodes[0].index, 0);
        assert_eq!(dup_nodes[1].index, 1);

        // Range-only mierus:// formats `<host>:<port-range>` instead of `<host>:0`.
        let mieru_range =
            "mierus://alice:secret@203.0.113.10?profile=udp&port=10072-10074&protocol=UDP#MieruUDP"
                .to_string();
        let (m_nodes, m_cnt) =
            build_nodes_from_lines(&[mieru_range], &cfg, &mut standalone_tbl, true);
        assert_eq!(m_cnt, 1);
        assert_eq!(m_nodes.len(), 1);
        assert_eq!(m_nodes[0].server, "203.0.113.10:10072-10074");

        // Bounded JSON line length stays strictly < 1024 bytes even with 8 long multibyte names
        let emoji_name = "🚀Привет".repeat(40);
        let dummy_ob: OutboundRef = Arc::new(BlockOutbound::new("b".to_string()));
        let long_cands: Vec<PoolNode> = (0..8)
            .map(|i| PoolNode {
                index: i,
                key: format!("k{i}"),
                name: emoji_name.clone(),
                kind: "Reject",
                server: "1.1.1.1:443".to_string(),
                hosts: Vec::new(),
                outbound: Arc::clone(&dummy_ob),
                v6: false,
                fresh: None,
            })
            .collect();
        let ev = build_bounded_active_event(&long_cands, &[0, 1, 2, 3, 4, 5, 6, 7]);
        let line = ev.to_json_line();
        assert!(
            line.len() <= FIRC_LINE_MAX_BYTES,
            "Active line {} bytes exceeded {FIRC_LINE_MAX_BYTES}",
            line.len()
        );
    }

    #[tokio::test]
    async fn tcp_flow_registry_cancels_pre_map_fake_ip_flows() {
        let reg = TcpFlowRegistry::new();
        let (h_fake, _g1) = reg.register("198.18.0.42".parse().unwrap());
        let (h_other, _g2) = reg.register("1.1.1.1".parse().unwrap());
        let nets = parse_ipv4_cidrs(&["198.18.0.0/16".to_string()]);
        assert_eq!(reg.close_matching(&nets), 1);
        assert!(h_fake.cancelled.load(Ordering::Acquire));
        assert!(!h_other.cancelled.load(Ordering::Acquire));
    }

    #[test]
    fn parses_route_and_table_flags_and_rejects_invalid() {
        let parsed = FircArgs::parse(&[
            "-r".to_string(),
            "default,10.20.0.0/16".to_string(),
            "--route".to_string(),
            "default6".to_string(),
            "-T".to_string(),
            "1000".to_string(),
            "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@9.9.9.9:8388#S".to_string(),
        ])
        .unwrap();
        assert_eq!(
            parsed.routes,
            vec![
                "default".to_string(),
                "10.20.0.0/16".to_string(),
                "default6".to_string()
            ]
        );
        assert_eq!(parsed.table, Some(1000));

        let parsed_main = FircArgs::parse(&[
            "--table".to_string(),
            "main".to_string(),
            "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@9.9.9.9:8388#S".to_string(),
        ])
        .unwrap();
        assert_eq!(parsed_main.table, Some(254));

        // Reject invalid CIDR, empty route, and reserved tables 0 / 255 / local
        assert!(
            FircArgs::parse(&[
                "-r".to_string(),
                "not-a-cidr".to_string(),
                "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@9.9.9.9:8388#S".to_string(),
            ])
            .is_err()
        );
        assert!(
            FircArgs::parse(&[
                "-r".to_string(),
                " , ".to_string(),
                "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@9.9.9.9:8388#S".to_string(),
            ])
            .is_err()
        );
        assert!(
            FircArgs::parse(&[
                "-T".to_string(),
                "0".to_string(),
                "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@9.9.9.9:8388#S".to_string(),
            ])
            .is_err()
        );
        assert!(
            FircArgs::parse(&[
                "-T".to_string(),
                "255".to_string(),
                "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@9.9.9.9:8388#S".to_string(),
            ])
            .is_err()
        );
        assert!(
            FircArgs::parse(&[
                "-T".to_string(),
                "local".to_string(),
                "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@9.9.9.9:8388#S".to_string(),
            ])
            .is_err()
        );
    }

    #[tokio::test]
    async fn replace_candidates_preserves_exact_endpoint_and_reconcile_syncs_node_index() {
        let cfg = FircArgs::default();
        let tt = "tt://?AAEBAQ92cG4uZXhhbXBsZS5jb20CCzEuMi4zLjQ6NDQzAhJbMjAwMTpkYjg6OjFdOjg0NDMDD2Nkbi5leGFtcGxlLm9yZwUHcHJlbWl1bQYKczNjcmV0UGFzcwcBAQkBAgoBAQsNYWFiYmNjL2ZmZmZmZgwFTXVsdGkqBmZ1dHVyZQ0IBzEuMS4xLjE".to_string();
        let mut table = NodeIndexTable::default();
        let (nodes, _) = build_nodes_from_lines(&[tt], &cfg, &mut table, true);
        assert_eq!(nodes.len(), 2);

        // Only IPv4 endpoint (index 0) is active; reloading must NOT activate dead IPv6 sibling (index 1).
        let pool = FircPoolOutbound::new(SpreadMode::Connection);
        pool.set_candidates_and_active(nodes.clone(), vec![0]);
        pool.replace_candidates_preserving_active(nodes.clone(), 1);
        let (_, preserved_active) = pool.snapshot_candidates();
        assert_eq!(preserved_active, vec![0]);

        // Reconciling a pinned inbound registers its link in `index_table` just like fircd `tunsup.c`
        // and registers its outbound for WAN-change notifications.
        let mut running = HashMap::new();
        let pinned_obs: Arc<RwLock<HashMap<u16, OutboundRef>>> =
            Arc::new(RwLock::new(HashMap::new()));
        let emitter = FircEmitter::new(false);
        let pinned_link = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@9.9.9.9:8388#Pinned";
        let probe_sock = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let free_port = probe_sock.local_addr().unwrap().port();
        drop(probe_sock);
        let ib_line = format!("127.0.0.1:{free_port} - - {pinned_link}");
        reconcile_inbounds(
            &mut running,
            &pinned_obs,
            &[ib_line],
            &pool,
            &mut table,
            &cfg,
            &emitter,
        )
        .await;
        assert_eq!(table.index_for(pinned_link), 1);
        assert!(pinned_obs.read().unwrap().contains_key(&free_port));

        // Subsequent new node link receives index 2 (staying in lockstep with fircd).
        let next_link = "trojan://pw@t.example:443?sni=t.example#Next".to_string();
        let (nodes_after, _) = build_nodes_from_lines(&[next_link], &cfg, &mut table, true);
        assert_eq!(nodes_after[0].index, 2);

        for (_, ib) in running {
            ib.stats.close_all();
            ib.handle.abort();
        }
    }

    #[test]
    fn node_hosts_are_the_server_then_the_download_server() {
        let extra = r#"%7B%22downloadSettings%22%3A%7B%22address%22%3A%22dl.test%22%2C%22port%22%3A443%2C%22network%22%3A%22xhttp%22%7D%7D"#;
        let link = format!(
            "vless://b831381d-6324-4d53-ad4f-8cda48b30811@up.test:443?type=xhttp&security=tls&mode=packet-up&extra={extra}#V"
        );
        let (nodes, _) = build_nodes_from_lines(
            &[
                link,
                "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@9.9.9.9:8388#S".to_string(),
            ],
            &FircArgs::default(),
            &mut NodeIndexTable::default(),
            true,
        );
        assert_eq!(nodes[0].hosts, ["up.test", "dl.test"]);
        assert_eq!(nodes[1].hosts, ["9.9.9.9"]);
    }

    #[tokio::test]
    async fn nodes_whose_names_do_not_resolve_are_dropped_and_named() {
        let (mut nodes, _) = build_nodes_from_lines(
            &[
                "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@192.0.2.44:8388#A".to_string(),
                "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@nowhere.invalid:8388#B".to_string(),
            ],
            &FircArgs::default(),
            &mut NodeIndexTable::default(),
            true,
        );
        let dropped = pin_nodes(&nodes, &make_dial_opts(&FircArgs::default())).await;
        assert_eq!(dropped.len(), 1);
        assert_eq!(
            (dropped[0].name.as_str(), dropped[0].host.as_str()),
            ("B", "nowhere.invalid")
        );
        assert!(!dropped[0].full);
        nodes.retain(node_is_pinned);
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].name, "A");
        assert_eq!(server_addrs(&nodes), [Ipv4Addr::new(192, 0, 2, 44)]);
    }

    #[test]
    fn a_server_is_covered_by_the_routes_that_contain_it() {
        let r = |s: &str| crate::netlink::parse_route_spec(s, 254).unwrap();
        let a = Ipv4Addr::new(10, 93, 0, 3);
        assert!(covered(a, &r("10.93.0.2/31")));
        assert!(!covered(Ipv4Addr::new(10, 93, 0, 1), &r("10.93.0.2/31")));
        assert!(covered(a, &r("0.0.0.0/0")));
        assert!(covered(a, &r("10.93.0.3/32")));
        assert!(!covered(Ipv4Addr::new(10, 93, 0, 4), &r("10.93.0.3/32")));
        assert!(!covered(a, &r("::/0")));
    }

    struct Fails(Option<std::io::ErrorKind>);

    impl tokio::io::AsyncRead for Fails {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(match self.0 {
                Some(k) => Err(k.into()),
                None => Ok(()),
            })
        }
    }

    impl tokio::io::AsyncWrite for Fails {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(match self.0 {
                Some(k) => Err(k.into()),
                None => Ok(0),
            })
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn checks_dial_a_freshly_built_outbound_not_the_flows_one() {
        let (nodes, _) = build_nodes_from_lines(
            &["ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@192.0.2.44:8388#A".to_string()],
            &FircArgs::default(),
            &mut NodeIndexTable::default(),
            true,
        );
        let n = &nodes[0];
        let a = n.prober();
        let b = n.prober();
        assert!(!Arc::ptr_eq(&a, &n.outbound));
        assert!(!Arc::ptr_eq(&a, &b));
        assert_eq!(a.kind(), n.outbound.kind());
        let bare = PoolNode {
            fresh: None,
            ..n.clone()
        };
        assert!(Arc::ptr_eq(&bare.prober(), &n.outbound));
    }

    #[tokio::test]
    async fn a_cut_node_stream_reports_its_node_once() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let id: NodeId = ("k".into(), "s".into());
        let watch = |kind| {
            let (tx, rx) = mpsc::unbounded_channel();
            (
                Watched {
                    inner: Box::new(Fails(kind)),
                    id: Some(id.clone()),
                    tx: Some(tx),
                },
                rx,
            )
        };
        let mut b = [0u8; 4];
        let (mut w, mut rx) = watch(Some(std::io::ErrorKind::ConnectionReset));
        assert!(w.read(&mut b).await.is_err());
        assert!(w.write(b"x").await.is_err());
        assert_eq!(rx.try_recv().unwrap(), id);
        assert!(rx.try_recv().is_err());
        let (mut w, mut rx) = watch(Some(std::io::ErrorKind::BrokenPipe));
        assert!(w.write(b"x").await.is_err());
        assert_eq!(rx.try_recv().unwrap(), id);
        let (mut w, mut rx) = watch(None);
        assert_eq!(w.read(&mut b).await.unwrap(), 0);
        assert!(rx.try_recv().is_err());
        let (mut w, mut rx) = watch(Some(std::io::ErrorKind::PermissionDenied));
        assert!(w.read(&mut b).await.is_err());
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn ipv6_flows_go_only_to_active_nodes_that_carry_ipv6() {
        let ob: OutboundRef = Arc::new(BlockOutbound::new("b".to_string()));
        let mk = |index: i32| PoolNode {
            index,
            key: format!("k{index}"),
            name: format!("n{index}"),
            kind: "Reject",
            server: format!("192.0.2.{index}:443"),
            hosts: Vec::new(),
            outbound: Arc::clone(&ob),
            v6: false,
            fresh: None,
        };
        let pool = FircPoolOutbound::new(SpreadMode::Connection);
        pool.set_candidates_and_active(vec![mk(0), mk(1), mk(2)], vec![0, 1]);
        let t6 = TargetAddr::from_host_port("[2001:db8::9]", 80);
        let t4 = TargetAddr::from_host_port("192.0.2.9", 80);
        assert!(pool.pick_node(&t6, None).is_none());
        assert!(pool.pick_node(&t4, None).is_some());

        let due: Vec<NodeId> = pool.v6_due().into_iter().map(|d| d.0).collect();
        assert_eq!(due, [node_id(&mk(0)), node_id(&mk(1))]);
        assert!(pool.v6_due().is_empty());
        assert_eq!(pool.set_v6(&node_id(&mk(1)), true), Some((false, true)));
        assert_eq!(pool.set_v6(&node_id(&mk(0)), false), Some((false, false)));
        assert_eq!(pool.set_v6(&node_id(&mk(2)), true), None);
        assert!(pool.any_v6());
        let (c, _) = pool.snapshot_candidates();
        assert_eq!(
            c.iter().map(|n| n.v6).collect::<Vec<_>>(),
            [false, true, false]
        );
        for _ in 0..20 {
            assert!(pool.pick_node(&t6, None).is_some());
        }

        for _ in 0..(PROBE6_GAP - 1) {
            let due: Vec<NodeId> = pool.v6_due().into_iter().map(|d| d.0).collect();
            assert_eq!(due, [node_id(&mk(1))]);
            pool.set_v6(&node_id(&mk(1)), true);
        }
        let due: Vec<NodeId> = pool.v6_due().into_iter().map(|d| d.0).collect();
        assert_eq!(due, [node_id(&mk(0)), node_id(&mk(1))]);

        pool.set_active(vec![0]);
        assert!(!pool.any_v6());
        assert!(pool.pick_node(&t6, None).is_none());
    }

    #[test]
    fn download_tls_gets_the_same_ca_and_insecure_policy_as_the_node() {
        let ob = |ds: serde_json::Value| {
            let extra = serde_json::json!({"downloadSettings": ds}).to_string();
            let enc: String = extra
                .bytes()
                .map(|b| {
                    if b.is_ascii_alphanumeric() {
                        (b as char).to_string()
                    } else {
                        format!("%{b:02X}")
                    }
                })
                .collect();
            awgm_proto::link::parse_proxy_link(
                &format!("vless://b831381d-6324-4d53-ad4f-8cda48b30811@up.test:443?type=xhttp&security=tls&mode=packet-up&extra={enc}#V"),
                None,
            )
            .unwrap()
            .remove(0)
            .outbound
        };
        let dl_tls = |ob: &OutboundConfig| -> awgm_proto::config::TlsConfig {
            let t = ob.transport.as_ref().unwrap().as_config().unwrap();
            serde_json::from_value(t.rest["download"]["tls"].clone()).unwrap()
        };
        let tls_ds = serde_json::json!({"address": "dl.test", "port": 443, "network": "xhttp", "security": "tls", "tlsSettings": {"serverName": "dl.test"}});
        let args = FircArgs {
            ca_path: Some("/ca.pem".into()),
            ..FircArgs::default()
        };
        let mut o = ob(tls_ds.clone());
        apply_worker_overrides(&mut o, &args).unwrap();
        assert_eq!(dl_tls(&o).certificate_path.as_deref(), Some("/ca.pem"));
        assert_eq!(o.tls.unwrap().certificate_path.as_deref(), Some("/ca.pem"));

        let mut ins = tls_ds.clone();
        ins["tlsSettings"]["allowInsecure"] = true.into();
        let mut o = ob(ins.clone());
        let e = apply_worker_overrides(&mut o, &FircArgs::default()).unwrap_err();
        assert!(e.to_string().contains("requires --insecure"), "{e}");
        let mut o = ob(ins);
        let args = FircArgs {
            insecure: true,
            ..FircArgs::default()
        };
        apply_worker_overrides(&mut o, &args).unwrap();
        assert!(dl_tls(&o).insecure);
    }

    #[tokio::test]
    async fn probe_line_format_insecure_policy_and_site_client_spread() {
        // 1. `tunprobe.c` exact 4-column stdout contract
        let ok_line = format_probe_line(0, "Node\t1\n", &Ok((12, 45)));
        assert_eq!(ok_line, "0\tNode 1 \tok\thandshake 12 ms, first byte 45 ms");
        let err_line = format_probe_line(1, "Node2", &Err(anyhow::anyhow!("dial\nfailed\there")));
        assert_eq!(err_line, "1\tNode2\tfailed\tdial failed here");

        // 2. Untrusted share links with allowInsecure=1 are skipped unless `--insecure` is passed
        let insecure_trojan =
            "trojan://pw@t.example:443?sni=t.example&allowInsecure=1#UnsafeTr".to_string();
        let mut table = NodeIndexTable::default();
        let (rejected, n_rej) = build_nodes_from_lines(
            std::slice::from_ref(&insecure_trojan),
            &FircArgs::default(),
            &mut table,
            true,
        );
        assert_eq!(n_rej, 0);
        assert!(rejected.is_empty());

        let cfg_ins = FircArgs {
            insecure: true,
            ..Default::default()
        };
        let (accepted, n_acc) =
            build_nodes_from_lines(&[insecure_trojan], &cfg_ins, &mut table, true);
        assert_eq!(n_acc, 1);
        assert_eq!(accepted.len(), 1);

        // 3. `--by site-client` reads client IP from `awgm_proto::scope_client_ip`
        let pool = FircPoolOutbound::new(SpreadMode::SiteClient);
        let cands: Vec<PoolNode> = (0..4)
            .map(|i| PoolNode {
                index: i,
                key: format!("k{i}"),
                name: format!("n{i}"),
                kind: "Reject",
                server: format!("1.1.1.{i}:443"),
                hosts: Vec::new(),
                outbound: Arc::new(BlockOutbound::new(format!("b{i}"))) as OutboundRef,
                v6: false,
                fresh: None,
            })
            .collect();
        pool.set_candidates_and_active(cands, vec![0, 1, 2, 3]);
        let dst = TargetAddr::from_host_port("example.com", 443);
        let mut seen = HashSet::new();
        for last_octet in 1u8..=32 {
            let cli: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 90, last_octet));
            let tag = awgm_proto::scope_client_ip(cli, async {
                pool.pick_node(&dst, awgm_proto::current_client_ip())
                    .unwrap()
                    .tag()
                    .to_string()
            })
            .await;
            seen.insert(tag);
        }
        assert!(
            seen.len() > 1,
            "site-client spread must vary across distinct client IPs"
        );

        // 4. VLESS+REALITY links carrying panel `allowInsecure=1` must remain accepted without `--insecure`
        let reality_with_allow_insecure = "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=reality&pbk=MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY&sid=01&sni=vk.com&allowInsecure=1#RealOK".to_string();
        let mut rtbl = NodeIndexTable::default();
        let (rnodes, rcnt) = build_nodes_from_lines(
            &[reality_with_allow_insecure],
            &FircArgs::default(),
            &mut rtbl,
            true,
        );
        assert_eq!(rcnt, 1);
        assert_eq!(rnodes.len(), 1);

        // 5. `select_unique_index_prefix` takes at most one active slot per distinct `node.index`
        let tt_multi = "tt://?AAEBAQ92cG4uZXhhbXBsZS5jb20CCzEuMi4zLjQ6NDQzAhJbMjAwMTpkYjg6OjFdOjg0NDMDD2Nkbi5leGFtcGxlLm9yZwUHcHJlbWl1bQYKczNjcmV0UGFzcwcBAQkBAgoBAQsNYWFiYmNjL2ZmZmZmZgwFTXVsdGkqBmZ1dHVyZQ0IBzEuMS4xLjE".to_string();
        let ss_ok = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@9.9.9.9:8388#SS2".to_string();
        let mut mtbl = NodeIndexTable::default();
        let (mcands, _) = build_nodes_from_lines(
            &[tt_multi, ss_ok.clone()],
            &FircArgs::default(),
            &mut mtbl,
            true,
        );
        assert_eq!(mcands.len(), 3); // 2 tt endpoints (index 0) + 1 ss (index 1)
        assert_eq!(select_unique_index_prefix(&mcands, 2), vec![0, 2]);

        // 6. `build_probe_entries` keeps 1-to-1 positional indices even when an earlier line fails
        let probe_entries = build_probe_entries(
            &["not-a-valid-link".to_string(), ss_ok],
            &FircArgs::default(),
        );
        assert_eq!(probe_entries.len(), 2);
        assert!(matches!(
            probe_entries[0],
            ProbeEntry::Skipped { idx: 0, .. }
        ));
        assert!(matches!(probe_entries[1], ProbeEntry::Ready { idx: 1, .. }));
    }

    #[tokio::test]
    async fn a_lone_dead_node_is_probed_unless_probing_is_skipped() {
        struct Dead;
        impl Outbound for Dead {
            fn tag(&self) -> &str {
                "dead"
            }
            fn kind(&self) -> &'static str {
                "Mock"
            }
            fn dial_tcp<'a>(
                &'a self,
                _target: &'a TargetAddr,
            ) -> BoxFuture<'a, Result<ProxyStream>> {
                Box::pin(async move { bail!("refused") })
            }
            fn dial_udp<'a>(
                &'a self,
                _target: &'a TargetAddr,
            ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
                Box::pin(async move { bail!("refused") })
            }
        }
        let node = PoolNode {
            index: 0,
            key: "k0".to_string(),
            name: "X".to_string(),
            kind: "Mock",
            server: "s".to_string(),
            hosts: Vec::new(),
            outbound: Arc::new(Dead),
            v6: false,
            fresh: None,
        };
        let nodes = [node];
        assert!(select_active_nodes(&nodes, 1, 1, false).await.is_empty());
        assert_eq!(select_active_nodes(&nodes, 1, 1, true).await, vec![0]);
    }

    #[tokio::test]
    async fn failback_does_not_downgrade_multi_address_sibling_or_starve_other_links() {
        use tokio::io::AsyncWriteExt;

        struct MockHealthyOutbound;
        impl Outbound for MockHealthyOutbound {
            fn tag(&self) -> &str {
                "mock-ok"
            }
            fn kind(&self) -> &'static str {
                "Mock"
            }
            fn dial_tcp<'a>(
                &'a self,
                _target: &'a TargetAddr,
            ) -> BoxFuture<'a, Result<ProxyStream>> {
                Box::pin(async move {
                    let (cli, mut srv) = tokio::io::duplex(256);
                    tokio::spawn(async move {
                        let _ = srv.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await;
                        let _ = srv.shutdown().await;
                    });
                    Ok(Box::new(cli) as ProxyStream)
                })
            }
            fn dial_udp<'a>(
                &'a self,
                _target: &'a TargetAddr,
            ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
                Box::pin(async move { bail!("no udp") })
            }
        }

        let ok_ob: OutboundRef = Arc::new(MockHealthyOutbound);
        let mk = |index: i32, name: &str, srv: &str| PoolNode {
            index,
            key: format!("k{index}"),
            name: name.to_string(),
            kind: "Mock",
            server: srv.to_string(),
            hosts: Vec::new(),
            outbound: Arc::clone(&ok_ob),
            v6: false,
            fresh: None,
        };
        let cfg = FircArgs {
            active: 2,
            failback: true,
            timeout_s: 2,
            ..Default::default()
        };

        // Case 1: [A_ep0(0), A_ep1(0), B(1)] with active=[0, 2] -> must NOT flap to [1, 2].
        let cands1 = vec![
            mk(0, "A-1", "1.1.1.1:443"),
            mk(0, "A-2", "1.1.1.2:443"),
            mk(1, "B", "2.2.2.2:443"),
        ];
        match run_health_check_bg(cands1, vec![0, 2], &cfg, None, 1, false).await {
            ProbeOutcome::Health {
                changed, active, ..
            } => {
                assert!(!changed, "healthy [0, 2] must not flap to sibling [1, 2]");
                assert_eq!(active, vec![0, 2]);
            }
            _ => panic!("expected Health outcome"),
        }

        // Case 2: [A_ep0(0), A_ep1(0), B(1), C(2)] with active=[0, 3] -> must fail back to [0, 2].
        let cands2 = vec![
            mk(0, "A-1", "1.1.1.1:443"),
            mk(0, "A-2", "1.1.1.2:443"),
            mk(1, "B", "2.2.2.2:443"),
            mk(2, "C", "3.3.3.3:443"),
        ];
        match run_health_check_bg(cands2, vec![0, 3], &cfg, None, 1, false).await {
            ProbeOutcome::Health {
                changed, active, ..
            } => {
                assert!(changed);
                assert_eq!(active, vec![0, 2]);
            }
            _ => panic!("expected Health outcome"),
        }

        // Case 3: [A_ep0(0), A_ep1(0), B(1)] with active=[1, 2] -> recovering A_ep0 replaces sibling 1 -> [0, 2].
        let cands3 = vec![
            mk(0, "A-1", "1.1.1.1:443"),
            mk(0, "A-2", "1.1.1.2:443"),
            mk(1, "B", "2.2.2.2:443"),
        ];
        match run_health_check_bg(cands3, vec![1, 2], &cfg, None, 1, false).await {
            ProbeOutcome::Health {
                changed, active, ..
            } => {
                assert!(changed);
                assert_eq!(active, vec![0, 2]);
            }
            _ => panic!("expected Health outcome"),
        }
    }
}
