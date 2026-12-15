use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinHandle;

use awgm_proto::TargetAddr;
use awgm_proto::cache_file::CacheFile;
use awgm_proto::config::{Config, EndpointConfig, OutboundConfig};
use awgm_proto::traits::{
    DomainResolver, EndpointSwapResult, EndpointSwapSpec, OutboundLookup, OutboundRef,
};

use crate::anytls::AnytlsOutbound;
use crate::block::BlockOutbound;
use crate::direct::{
    DetourTarget, DialOptions, DirectOutbound, DomainResolverSlot, parse_duration_opt,
};
use crate::group::{
    AutoGroupMode, AutoGroupOutbound, DEFAULT_PROBE_INTERVAL, DEFAULT_PROBE_TIMEOUT_MS,
    DEFAULT_TOLERANCE_MS, SelectorOutbound,
};
use crate::hysteria2::Hysteria2Outbound;
use crate::masque::MasqueOutbound;
use crate::mieru::MieruOutbound;
use crate::naive::NaiveOutbound;
use crate::shadowsocks::ShadowsocksOutbound;
use crate::socks_out::{HttpOutbound, SocksOutbound};
use crate::trojan::TrojanOutbound;
use crate::trusttunnel::TrustTunnelOutbound;
use crate::tuic::TuicOutbound;
use crate::vless::VlessOutbound;
use crate::vmess::VmessOutbound;
use crate::wireguard::WireGuardOutbound;

#[derive(Debug, Clone, Serialize)]
pub struct DelayHistoryEntry {
    pub time: String,
    pub delay: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProxySnapshot {
    pub name: String,
    #[serde(rename = "type")]
    pub proxy_type: String,
    pub udp: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub now: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub all: Option<Vec<String>>,
    pub history: Vec<DelayHistoryEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProxyDelayResult {
    pub delay: u32,
}

pub struct OutboundRegistry {
    map: Arc<RwLock<HashMap<String, OutboundRef>>>,
    order: Vec<String>,
    history: Arc<RwLock<HashMap<String, Vec<DelayHistoryEntry>>>>,
    auto_groups: Vec<Arc<AutoGroupOutbound>>,
    domain_resolver: DomainResolverSlot,
    cache: Option<Arc<CacheFile>>,
}

const SELECTED_BUCKET: &str = "selected";

impl Drop for OutboundRegistry {
    fn drop(&mut self) {
        self.map.write().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

impl OutboundLookup for OutboundRegistry {
    fn get_outbound(&self, tag: &str) -> Option<OutboundRef> {
        self.get(tag)
    }
}

impl OutboundRegistry {
    /// Builds a lightweight registry directly from pre-instantiated `(tag, outbound)` entries
    /// (used by `firc-worker` / `tunvless --control` mode).
    pub fn from_entries(entries: Vec<(String, OutboundRef)>) -> Arc<Self> {
        let mut map = HashMap::with_capacity(entries.len());
        let mut order = Vec::with_capacity(entries.len());
        for (tag, ob) in entries {
            order.push(tag.clone());
            map.insert(tag, ob);
        }
        Arc::new(Self {
            map: Arc::new(RwLock::new(map)),
            order,
            history: Arc::new(RwLock::new(HashMap::new())),
            auto_groups: Vec::new(),
            domain_resolver: Arc::new(RwLock::new(None)),
            cache: None,
        })
    }

    pub fn from_config(cfg: &Config) -> Result<Arc<Self>> {
        let map: Arc<RwLock<HashMap<String, OutboundRef>>> = Arc::new(RwLock::new(HashMap::new()));
        Self::build(cfg, Arc::clone(&map)).inspect_err(|_| {
            map.write().unwrap_or_else(|e| e.into_inner()).clear();
        })
    }

    fn build(cfg: &Config, map: Arc<RwLock<HashMap<String, OutboundRef>>>) -> Result<Arc<Self>> {
        let default_mark = cfg.route.as_ref().and_then(|r| r.default_mark);
        let default_interface = cfg.route.as_ref().and_then(|r| r.default_bind_interface());
        let default_resolver_ref = cfg
            .route
            .as_ref()
            .and_then(|r| r.default_domain_resolver.as_ref());
        let dns_default_strategy = cfg
            .dns
            .as_ref()
            .and_then(|d| d.strategy.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let history: Arc<RwLock<HashMap<String, Vec<DelayHistoryEntry>>>> =
            Arc::new(RwLock::new(HashMap::new()));
        let domain_resolver: DomainResolverSlot = Arc::new(RwLock::new(None));
        let mut order = Vec::with_capacity(cfg.outbounds.len() + cfg.endpoints.len());
        let mut auto_groups = Vec::new();

        // Pass 1a: instantiate top-level sing-box 1.11+ endpoints (`wireguard`, `awg`, `masque`)
        for (i, ep) in cfg.endpoints.iter().enumerate() {
            order.push(ep.tag.clone());
            let detour = ep
                .detour
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|tag| DetourTarget {
                    tag: tag.to_string(),
                    registry: Arc::clone(&map),
                });
            let domain_resolver_tag = ep
                .domain_resolver
                .as_ref()
                .and_then(|r| r.server())
                .or_else(|| default_resolver_ref.and_then(|r| r.server()))
                .map(str::to_string);
            let domain_strategy = ep
                .domain_resolver
                .as_ref()
                .and_then(|r| r.strategy())
                .or_else(|| default_resolver_ref.and_then(|r| r.strategy()))
                .map(str::to_string)
                .or_else(|| dns_default_strategy.clone());
            let dial_opts = DialOptions {
                routing_mark: ep.routing_mark.or(default_mark),
                bind_interface: bind_for(&ep.bind_interface, &default_interface),
                connect_timeout: parse_duration_opt(
                    ep.connect_timeout.as_deref(),
                    crate::direct::CONNECT_TIMEOUT,
                    "connect_timeout",
                )?,
                tcp_fast_open: ep.tcp_fast_open,
                detour,
                domain_resolver: Some(Arc::clone(&domain_resolver)),
                domain_resolver_tag,
                domain_strategy,
                finalmask: None,
            };
            let built = build_endpoint_outbound(ep, dial_opts)
                .with_context(|| format!("initialize endpoint[{i}]"))?;
            map.write().unwrap().insert(ep.tag.clone(), built);
        }

        // Pass 1b: instantiate leaf outbounds
        for (i, ob) in cfg.outbounds.iter().enumerate() {
            order.push(ob.tag.clone());
            let detour = ob
                .detour
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|tag| DetourTarget {
                    tag: tag.to_string(),
                    registry: Arc::clone(&map),
                });
            let domain_resolver_tag = ob
                .domain_resolver
                .as_ref()
                .and_then(|r| r.server())
                .or_else(|| default_resolver_ref.and_then(|r| r.server()))
                .map(str::to_string);
            let domain_strategy = ob
                .domain_resolver
                .as_ref()
                .and_then(|r| r.strategy())
                .or_else(|| default_resolver_ref.and_then(|r| r.strategy()))
                .map(str::to_string)
                .or_else(|| dns_default_strategy.clone());
            let dial_opts = DialOptions {
                routing_mark: ob.routing_mark.or(default_mark),
                bind_interface: bind_for(&ob.bind_interface, &default_interface),
                connect_timeout: parse_duration_opt(
                    ob.connect_timeout.as_deref(),
                    crate::direct::CONNECT_TIMEOUT,
                    "connect_timeout",
                )?,
                tcp_fast_open: ob.tcp_fast_open,
                detour,
                domain_resolver: Some(Arc::clone(&domain_resolver)),
                domain_resolver_tag,
                domain_strategy,
                finalmask: None,
            };
            let built = check_like_reference(ob)
                .and_then(|()| build_leaf_outbound(ob, dial_opts))
                .with_context(|| format!("initialize outbound[{i}]"))?;
            if let Some(b) = built {
                map.write().unwrap().insert(ob.tag.clone(), b);
            }
        }

        // Pass 2: instantiate selector, urltest, and fallback groups
        for ob in &cfg.outbounds {
            match ob.outbound_type.as_str() {
                "selector" => {
                    let grp: OutboundRef = Arc::new(SelectorOutbound::new(
                        ob.tag.clone(),
                        "Selector",
                        ob.outbounds.clone(),
                        ob.default.clone(),
                        Arc::clone(&map),
                    )?);
                    map.write().unwrap().insert(ob.tag.clone(), grp);
                }
                "urltest" | "fallback" => {
                    let mode = if ob.outbound_type == "fallback" {
                        AutoGroupMode::Fallback
                    } else {
                        AutoGroupMode::UrlTest {
                            tolerance_ms: ob
                                .tolerance
                                .map(u32::from)
                                .unwrap_or(DEFAULT_TOLERANCE_MS),
                        }
                    };
                    let interval = parse_duration_opt(
                        ob.interval.as_deref(),
                        DEFAULT_PROBE_INTERVAL,
                        "interval",
                    )?;
                    let grp = Arc::new(
                        AutoGroupOutbound::new(
                            ob.tag.clone(),
                            mode,
                            ob.outbounds.clone(),
                            ob.url.clone(),
                            interval,
                            DEFAULT_PROBE_TIMEOUT_MS,
                            Arc::clone(&map),
                            Arc::clone(&history),
                        )?
                        .with_bandwidth(
                            ob.bandwidth_test
                                .as_ref()
                                .map(crate::group::BandwidthTest::from_config)
                                .transpose()?,
                        ),
                    );
                    auto_groups.push(Arc::clone(&grp));
                    map.write()
                        .unwrap()
                        .insert(ob.tag.clone(), grp as OutboundRef);
                }
                _ => {}
            }
        }

        let cache = CacheFile::from_config(cfg).map(Arc::new);
        if let Some(cache) = &cache {
            for ob in cfg
                .outbounds
                .iter()
                .filter(|o| o.outbound_type == "selector")
            {
                if let Some(member) = cache.get(SELECTED_BUCKET, &ob.tag)
                    && let Ok(member) = String::from_utf8(member)
                    && let Some(grp) = map.read().unwrap_or_else(|e| e.into_inner()).get(&ob.tag)
                {
                    let _ = grp.select(&member);
                }
            }
        }
        Ok(Arc::new(Self {
            map,
            order,
            history,
            auto_groups,
            domain_resolver,
            cache,
        }))
    }

    /// Attaches the built-in pure-Rust `DomainResolver` (`DnsServer`) so all outbounds
    /// honor `domain_resolver` / `default_domain_resolver` / `dns.strategy`.
    pub fn set_domain_resolver(&self, resolver: Arc<dyn DomainResolver>) {
        *self
            .domain_resolver
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(resolver);
    }

    /// Starts periodic health-check tasks for all `urltest` and `fallback` groups
    /// and boots any adaptive `desync` `BackgroundLearner` worker pools.
    pub fn start_background_tasks(&self) -> Vec<JoinHandle<()>> {
        self.auto_groups
            .iter()
            .map(|g| g.spawn_background())
            .collect()
    }

    /// Broadcasts a host network change event (WAN/PPPoE/LTE reconnect or address change)
    /// to every registered outbound and endpoint so persistent tunnels and pools recover immediately.
    pub fn notify_network_change(&self) {
        let obs: Vec<OutboundRef> = self
            .map
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        for ob in obs {
            ob.on_network_change();
        }
    }

    pub fn get(&self, tag: &str) -> Option<OutboundRef> {
        self.map
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(tag)
            .cloned()
    }

    pub fn resolve_chain(&self, tag: &str) -> Vec<String> {
        let mut chain = Vec::new();
        let mut seen = HashSet::new();
        let mut cur = tag.to_string();
        for _ in 0..8 {
            if !seen.insert(cur.clone()) {
                break;
            }
            chain.push(cur.clone());
            let Some(ob) = self.get(&cur) else {
                break;
            };
            if let Some(next) = ob.selected() {
                cur = next;
            } else if let Some(detour) = ob.detour_tag() {
                cur = detour.to_string();
            } else {
                break;
            }
        }
        chain
    }

    pub fn select(&self, group_tag: &str, member: &str) -> Result<()> {
        let ob = self
            .get(group_tag)
            .ok_or_else(|| anyhow::anyhow!("proxy '{group_tag}' not found"))?;
        let before = ob.selected();
        ob.select(member)?;
        if let Some(cache) = &self.cache
            && before.as_deref() != Some(member)
            && let Err(e) = cache.put(SELECTED_BUCKET, group_tag, member.as_bytes())
        {
            log::error!("store selected: {e}");
        }
        Ok(())
    }

    pub fn cache_file(&self) -> Option<Arc<CacheFile>> {
        self.cache.clone()
    }

    /// Hot-swaps the upstream endpoint on a running tunnel outbound (`wireguard`, `awg`, `masque`)
    /// without restarting the process or dropping attached TUN / L3 streams.
    pub fn swap_endpoint(&self, tag: &str, spec: &EndpointSwapSpec) -> Result<EndpointSwapResult> {
        let ob = self
            .get(tag)
            .ok_or_else(|| anyhow::anyhow!("outbound '{tag}' not found"))?;
        ob.swap_endpoint(spec)
    }

    pub fn snapshot_one(&self, tag: &str) -> Option<ProxySnapshot> {
        let ob = self.get(tag)?;
        let hist = self
            .history
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(tag)
            .cloned()
            .unwrap_or_default();
        Some(ProxySnapshot {
            name: ob.tag().to_string(),
            proxy_type: ob.kind().to_string(),
            udp: ob.supports_udp(),
            now: ob.selected(),
            all: ob.all_members(),
            history: hist,
        })
    }

    pub fn snapshot_all(&self) -> HashMap<String, ProxySnapshot> {
        let mut out = HashMap::with_capacity(self.order.len());
        for tag in &self.order {
            if let Some(snap) = self.snapshot_one(tag) {
                out.insert(tag.clone(), snap);
            }
        }
        out
    }

    pub fn desync2_stats(&self, tag: Option<&str>, clear: bool) -> Option<String> {
        self.desync_family(
            "desync2",
            tag,
            clear,
            |ob| ob.is_desync2(),
            |ob| ob.desync2_clear(),
            |ob, budget| ob.desync2_stats(budget),
        )
    }

    pub fn desync_stats(&self, tag: Option<&str>, clear: bool) -> Option<String> {
        self.desync_family(
            "forkop-desync-v1",
            tag,
            clear,
            |ob| ob.is_desync(),
            |ob| ob.desync_clear(),
            |ob, budget| ob.desync_stats(budget),
        )
    }

    fn desync_family(
        &self,
        capability: &str,
        tag: Option<&str>,
        clear: bool,
        member: impl Fn(&dyn awgm_proto::Outbound) -> bool,
        wipe: impl Fn(&dyn awgm_proto::Outbound),
        stats: impl Fn(&dyn awgm_proto::Outbound, usize) -> Option<(String, usize)>,
    ) -> Option<String> {
        let mut parts: Vec<(String, String)> = Vec::new();
        let mut found = false;
        let mut count = 0usize;
        let mut remaining = 60 * 1024usize;
        for name in &self.order {
            if tag.is_some_and(|t| t != name) {
                continue;
            }
            let Some(ob) = self.get(name) else { continue };
            if !member(ob.as_ref()) {
                continue;
            }
            found = true;
            count += 1;
            if clear {
                wipe(ob.as_ref());
            }
            if count > 32 {
                continue;
            }
            let key = serde_json::to_string(name).unwrap_or_default();
            let budget = remaining.saturating_sub(key.len() + 2);
            if let Some((json, size)) = stats(ob.as_ref(), budget)
                && size + key.len() + 2 <= remaining
            {
                remaining -= size + key.len() + 2;
                parts.push((key, json));
            }
        }
        if tag.is_some() && !found {
            return None;
        }
        parts.sort();
        let body: Vec<String> = parts.iter().map(|(k, v)| format!("{k}:{v}")).collect();
        Some(format!(
            "{{\"capability\":\"{capability}\",\"outbound_count\":{count},\"outbounds\":{{{}}},\"outbounds_truncated\":{}}}",
            body.join(","),
            parts.len() < count
        ))
    }

    /// Performs an HTTP GET latency probe through outbound `tag` (for Clash API `/proxies/:name/delay`).
    pub async fn test_bandwidth(
        &self,
        tag: &str,
    ) -> Option<std::result::Result<i64, crate::download::DownloadError>> {
        let ob = self.get(tag)?;
        Some(
            crate::download::try_download(
                ob.as_ref(),
                crate::download::MANUAL_URL,
                crate::download::MANUAL_BYTES,
                crate::download::MANUAL_TIMEOUT,
            )
            .await,
        )
    }

    pub async fn test_group_delay(
        &self,
        tag: &str,
        url: &str,
        timeout_ms: u64,
    ) -> Option<HashMap<String, u32>> {
        let members = self.get(tag)?.all_members()?;
        let budget = Duration::from_millis(timeout_ms);
        if let Some(g) = self
            .auto_groups
            .iter()
            .find(|g| awgm_proto::traits::Outbound::tag(g.as_ref()) == tag)
        {
            let _ = tokio::time::timeout(budget, g.probe_once()).await;
            return Some(g.member_delays());
        }
        let sem = Arc::new(tokio::sync::Semaphore::new(10));
        let mut probes = tokio::task::JoinSet::new();
        for m in members {
            let Some(ob) = self.get(&m) else { continue };
            let (sem, url) = (Arc::clone(&sem), url.to_string());
            probes.spawn(async move {
                let _permit = sem.acquire_owned().await;
                (m, probe_outbound_delay(ob, &url, timeout_ms).await)
            });
        }
        let mut out = HashMap::new();
        let _ = tokio::time::timeout(budget, async {
            while let Some(r) = probes.join_next().await {
                if let Ok((m, Ok(ms))) = r {
                    record_delay_history(&self.history, &m, ms);
                    out.insert(m, ms);
                }
            }
        })
        .await;
        Some(out)
    }

    pub async fn test_delay(&self, tag: &str, url: &str, timeout_ms: u64) -> Result<u32> {
        let ob = self
            .get(tag)
            .ok_or_else(|| anyhow::anyhow!("proxy '{tag}' not found"))?;
        let ms = probe_outbound_delay(ob, url, timeout_ms).await?;
        record_delay_history(&self.history, tag, ms);
        Ok(ms)
    }
}

pub fn bind_for(own: &Option<String>, default_interface: &Option<String>) -> Option<String> {
    own.clone()
        .filter(|i| !i.is_empty())
        .or_else(|| default_interface.clone())
}

pub(crate) fn record_delay_history(
    history: &RwLock<HashMap<String, Vec<DelayHistoryEntry>>>,
    tag: &str,
    ms: u32,
) {
    if let Ok(mut h) = history.write() {
        let entry = h.entry(tag.to_string()).or_default();
        entry.push(DelayHistoryEntry {
            time: format_rfc3339_utc_now(),
            delay: ms,
        });
        if entry.len() > 10 {
            entry.remove(0);
        }
    }
}

/// Builds any single leaf outbound (returns `None` for group types `selector`/`urltest`/`fallback`).
const UTLS_FINGERPRINTS: &[&str] = &[
    "",
    "chrome",
    "chrome_psk",
    "chrome_psk_shuffle",
    "chrome_padding_psk_shuffle",
    "chrome_pq",
    "chrome_pq_psk",
    "firefox",
    "edge",
    "safari",
    "360",
    "qq",
    "ios",
    "android",
    "random",
    "randomized",
];

fn check_like_reference(ob: &OutboundConfig) -> Result<()> {
    let tls = ob.tls.as_ref().filter(|t| t.enabled);
    if tls.is_none() && matches!(ob.outbound_type.as_str(), "hysteria2" | "tuic" | "anytls") {
        bail!("TLS required");
    }
    if ob.outbound_type == "vless"
        && let Some(flow) = ob.flow.as_deref()
        && !matches!(flow, "" | "xtls-rprx-vision")
    {
        bail!("unsupported flow: {flow}");
    }
    if let Some(utls) = tls.and_then(|t| t.utls.as_ref()).filter(|u| u.enabled)
        && !UTLS_FINGERPRINTS.contains(&utls.fingerprint.as_str())
    {
        bail!("unknown uTLS fingerprint: {}", utls.fingerprint);
    }
    Ok(())
}

pub fn build_leaf_outbound(
    ob: &OutboundConfig,
    mut dial_opts: DialOptions,
) -> Result<Option<OutboundRef>> {
    dial_opts.finalmask =
        crate::finalmask::compile(ob.finalmask.as_ref(), dial_opts.tcp_fast_open)?;
    match ob.outbound_type.as_str() {
        "direct" | "dns" => Ok(Some(Arc::new(DirectOutbound::new(
            ob.tag.clone(),
            dial_opts,
        )))),
        "block" => Ok(Some(Arc::new(BlockOutbound::new(ob.tag.clone())))),
        "shadowsocks" => Ok(Some(Arc::new(ShadowsocksOutbound::from_config(
            ob, dial_opts,
        )?))),
        "vless" => Ok(Some(Arc::new(VlessOutbound::from_config(ob, dial_opts)?))),
        "vmess" => Ok(Some(Arc::new(VmessOutbound::from_config(ob, dial_opts)?))),
        "trojan" => Ok(Some(Arc::new(TrojanOutbound::from_config(ob, dial_opts)?))),
        "anytls" => Ok(Some(Arc::new(AnytlsOutbound::from_config(ob, dial_opts)?))),
        "socks" | "socks5" => Ok(Some(Arc::new(SocksOutbound::from_config(ob, dial_opts)?))),
        "http" => Ok(Some(Arc::new(HttpOutbound::from_config(ob, dial_opts)?))),
        "hysteria2" => Ok(Some(Arc::new(Hysteria2Outbound::from_config(
            ob, dial_opts,
        )?))),
        "tuic" => Ok(Some(Arc::new(TuicOutbound::from_config(ob, dial_opts)?))),
        "naive" => Ok(Some(Arc::new(NaiveOutbound::from_config(ob, dial_opts)?))),
        "mieru" => Ok(Some(Arc::new(MieruOutbound::from_config(ob, dial_opts)?))),
        "trusttunnel" => Ok(Some(Arc::new(TrustTunnelOutbound::from_config(
            ob, dial_opts,
        )?))),
        "wireguard" | "awg" | "masque" => Ok(Some(build_endpoint_outbound(
            &ob.to_endpoint_config(),
            dial_opts,
        )?)),
        #[cfg(all(feature = "desync", target_os = "linux"))]
        "desync" => Ok(Some(Arc::new(
            crate::desync_v1::DesyncV1Outbound::from_config(ob, dial_opts)?,
        ))),
        #[cfg(not(all(feature = "desync", target_os = "linux")))]
        "desync" => bail!(
            "desync outbound '{}' is disabled in this 'lite' build of awgm-core",
            ob.tag
        ),
        #[cfg(all(feature = "desync", target_os = "linux"))]
        "desync2" => Ok(Some(Arc::new(
            crate::desync2::Desync2Outbound::from_config(ob, dial_opts)?,
        ))),
        #[cfg(not(all(feature = "desync", target_os = "linux")))]
        "desync2" => bail!(
            "desync2 outbound '{}' is disabled in this build of awgm-core",
            ob.tag
        ),
        "selector" | "urltest" | "fallback" => Ok(None),
        other => bail!("unknown outbound type: {other}"),
    }
}

/// Builds a sing-box `endpoints` entry (`wireguard`, `awg`, or `masque`) as an `OutboundRef`.
pub fn build_endpoint_outbound(ep: &EndpointConfig, dial_opts: DialOptions) -> Result<OutboundRef> {
    match ep.endpoint_type.as_str() {
        "wireguard" | "awg" => Ok(Arc::new(WireGuardOutbound::from_endpoint(ep, dial_opts)?)),
        "masque" => Ok(Arc::new(MasqueOutbound::from_endpoint(ep, dial_opts)?)),
        other => bail!("unsupported endpoint type '{}' (tag '{}')", other, ep.tag),
    }
}

/// Performs an HTTP/HTTPS GET probe through `ob` and returns `(handshake_ms, first_byte_ms)`.
pub async fn probe_outbound_delay_timed(
    ob: OutboundRef,
    url: &str,
    timeout_ms: u64,
) -> Result<(u32, u32)> {
    let (is_https, host, port, path) = parse_probe_url(url)?;
    let default_port = if is_https { 443 } else { 80 };
    let target = TargetAddr::from_host_port(&host, port);
    let timeout = Duration::from_millis(timeout_ms.clamp(100, 60_000));
    let start = Instant::now();

    let probe_fut = async {
        let mut stream = ob.dial_tcp(&target).await?;
        let hs_ms = start.elapsed().as_millis().max(1) as u32;
        let base_host = if host.parse::<std::net::Ipv6Addr>().is_ok() {
            format!("[{host}]")
        } else {
            host.clone()
        };
        let host_hdr = if port == default_port {
            base_host
        } else {
            format!("{base_host}:{port}")
        };
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: awgm-core\r\nConnection: close\r\n\r\n"
        );
        if is_https {
            let tls_cfg =
                awgm_crypto::tls::build_tls_client_config(&["http/1.1".to_string()], false)?;
            let connector = tokio_rustls::TlsConnector::from(tls_cfg);
            let sni_clean = host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_string();
            let sni = rustls::pki_types::ServerName::try_from(sni_clean)
                .map_err(|_| anyhow::anyhow!("invalid SNI '{host}'"))?;
            let mut tls = connector.connect(sni, stream).await?;
            tls.write_all(req.as_bytes()).await?;
            tls.flush().await?;
            let mut resp = [0u8; 5];
            tls.read_exact(&mut resp)
                .await
                .context("short or empty HTTPS delay probe response")?;
            if &resp != b"HTTP/" {
                bail!("invalid HTTPS delay probe response");
            }
        } else {
            stream.write_all(req.as_bytes()).await?;
            stream.flush().await?;
            let mut resp = [0u8; 5];
            stream
                .read_exact(&mut resp)
                .await
                .context("short or empty HTTP delay probe response")?;
            if &resp != b"HTTP/" {
                bail!("invalid HTTP delay probe response");
            }
        }
        let ttfb_ms = start.elapsed().as_millis().max(u128::from(hs_ms)) as u32;
        Ok::<(u32, u32), anyhow::Error>((hs_ms, ttfb_ms))
    };

    tokio::time::timeout(timeout, probe_fut)
        .await
        .context("delay test timed out")?
}

const PROBE_TARGETS: [&str; 2] = ["1.1.1.1", "8.8.8.8"];
const PROBE6_TARGETS: [&str; 2] = ["[2606:4700:4700::1111]", "[2001:4860:4860::8888]"];

pub async fn probe_builtin_targets(ob: OutboundRef, timeout_ms: u64) -> Result<(u32, u32)> {
    probe_targets(ob, timeout_ms, &PROBE_TARGETS).await
}

pub async fn probe6_builtin_targets(ob: OutboundRef, timeout_ms: u64) -> Result<(u32, u32)> {
    probe_targets(ob, timeout_ms, &PROBE6_TARGETS).await
}

async fn probe_targets(ob: OutboundRef, timeout_ms: u64, targets: &[&str]) -> Result<(u32, u32)> {
    let until = Instant::now() + Duration::from_millis(timeout_ms.clamp(100, 60_000));
    let mut last = anyhow::anyhow!("no probe target");
    for (i, host) in targets.iter().enumerate() {
        let left = until.saturating_duration_since(Instant::now());
        let budget = left / (targets.len() - i) as u32;
        match probe_target_once(&ob, host, budget).await {
            Ok(t) => return Ok(t),
            Err((connected, e)) => {
                last = e;
                if !connected {
                    break;
                }
            }
        }
    }
    Err(last)
}

async fn probe_target_once(
    ob: &OutboundRef,
    host: &str,
    budget: Duration,
) -> std::result::Result<(u32, u32), (bool, anyhow::Error)> {
    let start = Instant::now();
    let elapsed_ms = |s: Instant| s.elapsed().as_millis().clamp(1, u32::MAX as u128) as u32;
    let target = TargetAddr::from_host_port(host, 80);
    let mut stream = match tokio::time::timeout(budget, ob.dial_tcp(&target)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Err((false, e)),
        Err(_) => return Err((false, anyhow::anyhow!("{host}: connect timed out"))),
    };
    let hs_ms = elapsed_ms(start);
    let req = format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    let io = async {
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await?;
        let mut b = [0u8; 1];
        stream.read(&mut b).await
    };
    match tokio::time::timeout(budget.saturating_sub(start.elapsed()), io).await {
        Ok(Ok(n)) if n > 0 => Ok((hs_ms, elapsed_ms(start))),
        Ok(Ok(_)) => Err((true, anyhow::anyhow!("{host}: the target sent no data"))),
        Ok(Err(e)) => Err((true, anyhow::anyhow!("{host}: {e}"))),
        Err(_) => Err((true, anyhow::anyhow!("{host}: no answer in time"))),
    }
}

pub async fn probe_outbound_delay(ob: OutboundRef, url: &str, timeout_ms: u64) -> Result<u32> {
    probe_outbound_delay_timed(ob, url, timeout_ms)
        .await
        .map(|(_, ttfb_ms)| ttfb_ms)
}

pub(crate) fn format_rfc3339_utc_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_rfc3339_utc(secs)
}

pub(crate) fn format_rfc3339_utc(secs_since_epoch: u64) -> String {
    let days = (secs_since_epoch / 86_400) as i64;
    let rem = secs_since_epoch % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    // Howard Hinnant's civil_from_days algorithm (exact Gregorian calendar conversion)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

pub(crate) fn parse_probe_url(url: &str) -> Result<(bool, String, u16, String)> {
    if url.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        bail!("invalid control or whitespace character in probe URL");
    }
    let (is_https, rest) = if let Some((scheme, after)) = url.split_once("://")
        && !scheme.contains(['/', '?', '#'])
    {
        if scheme.eq_ignore_ascii_case("https") {
            (true, after)
        } else if scheme.eq_ignore_ascii_case("http") {
            (false, after)
        } else {
            bail!("unsupported probe URL scheme '{scheme}': {url}");
        }
    } else {
        (false, url)
    };
    let rest = rest.split('#').next().unwrap_or(rest);
    let (authority, path) = match rest.find(['/', '?']) {
        Some(idx) if rest.as_bytes()[idx] == b'?' => (&rest[..idx], format!("/{}", &rest[idx..])),
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };
    let default_port = if is_https { 443 } else { 80 };
    let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6, tail)) = after_open.split_once(']') else {
            bail!("unterminated IPv6 bracket in probe URL: {url}");
        };
        ipv6.parse::<std::net::Ipv6Addr>()
            .with_context(|| format!("invalid IPv6 address in probe URL: {url}"))?;
        let port = if let Some(p_str) = tail.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .with_context(|| format!("invalid port in probe URL: {url}"))?
        } else if tail.is_empty() {
            default_port
        } else {
            bail!("invalid authority in probe URL: {url}");
        };
        (ipv6.to_string(), port)
    } else if authority.parse::<std::net::Ipv6Addr>().is_ok() {
        (authority.to_string(), default_port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if h.contains(':') {
            bail!("invalid unbracketed host with ':' in probe URL: {url}");
        }
        let port_num = p
            .parse::<u16>()
            .with_context(|| format!("invalid port in probe URL: {url}"))?;
        (h.to_string(), port_num)
    } else {
        (authority.to_string(), default_port)
    };
    if host.is_empty() || port == 0 {
        bail!("invalid probe URL: {url}");
    }
    Ok((is_https, host, port, path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use awgm_proto::{BoxFuture, Outbound, PacketStream, ProxyStream};

    enum Step {
        DialErr,
        Silent,
        Answer(&'static [u8]),
    }

    type Seen = Arc<std::sync::Mutex<Vec<(String, Vec<u8>)>>>;

    struct ScriptedOutbound {
        steps: std::sync::Mutex<std::collections::VecDeque<Step>>,
        seen: Seen,
    }

    impl Outbound for ScriptedOutbound {
        fn tag(&self) -> &str {
            "scripted"
        }

        fn kind(&self) -> &'static str {
            "Scripted"
        }

        fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
            Box::pin(async move {
                let step = self
                    .steps
                    .lock()
                    .unwrap()
                    .pop_front()
                    .expect("unexpected dial");
                let answer: Option<&'static [u8]> = match step {
                    Step::DialErr => bail!("dial refused"),
                    Step::Silent => None,
                    Step::Answer(b) => Some(b),
                };
                let (client, mut server) = tokio::io::duplex(4096);
                let seen = Arc::clone(&self.seen);
                let to = target.to_string();
                tokio::spawn(async move {
                    let mut req = Vec::new();
                    let mut buf = [0u8; 512];
                    while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                        match server.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => req.extend_from_slice(&buf[..n]),
                        }
                    }
                    seen.lock().unwrap().push((to, req));
                    if let Some(b) = answer {
                        let _ = server.write_all(b).await;
                    }
                });
                Ok(Box::new(client) as ProxyStream)
            })
        }

        fn dial_udp<'a>(
            &'a self,
            _target: &'a TargetAddr,
        ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
            Box::pin(async move { bail!("no udp") })
        }
    }

    async fn probe_with(steps: Vec<Step>) -> (Result<(u32, u32)>, Vec<(String, Vec<u8>)>) {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let ob: OutboundRef = Arc::new(ScriptedOutbound {
            steps: std::sync::Mutex::new(steps.into()),
            seen: Arc::clone(&seen),
        });
        let r = probe_builtin_targets(ob, 2000).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        let seen = seen.lock().unwrap().clone();
        (r, seen)
    }

    #[tokio::test]
    async fn ipv6_probe_asks_the_v6_targets_with_bracketed_hosts_in_order() {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let ob: OutboundRef = Arc::new(ScriptedOutbound {
            steps: std::sync::Mutex::new(vec![Step::Silent, Step::Answer(b"HTTP/1.1 200")].into()),
            seen: Arc::clone(&seen),
        });
        let r = probe6_builtin_targets(ob, 2000).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(r.is_ok(), "{r:?}");
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0].0, "[2606:4700:4700::1111]:80");
        assert_eq!(
            seen[0].1,
            b"GET / HTTP/1.1\r\nHost: [2606:4700:4700::1111]\r\nConnection: close\r\n\r\n"
        );
        assert_eq!(seen[1].0, "[2001:4860:4860::8888]:80");
        assert_eq!(
            seen[1].1,
            b"GET / HTTP/1.1\r\nHost: [2001:4860:4860::8888]\r\nConnection: close\r\n\r\n"
        );
    }

    #[tokio::test]
    async fn builtin_probe_accepts_any_answer_from_first_target() {
        let (r, seen) = probe_with(vec![Step::Answer(b"HTTP/1.1 301 Moved")]).await;
        assert!(r.is_ok(), "{r:?}");
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].0, "1.1.1.1:80");
        assert_eq!(
            seen[0].1,
            b"GET / HTTP/1.1\r\nHost: 1.1.1.1\r\nConnection: close\r\n\r\n"
        );
    }

    #[tokio::test]
    async fn builtin_probe_moves_to_second_target_when_first_is_silent() {
        let (r, seen) = probe_with(vec![Step::Silent, Step::Answer(b"x")]).await;
        assert!(r.is_ok(), "{r:?}");
        let targets: Vec<&str> = seen.iter().map(|(t, _)| t.as_str()).collect();
        assert_eq!(targets, ["1.1.1.1:80", "8.8.8.8:80"]);
        assert_eq!(
            seen[1].1,
            b"GET / HTTP/1.1\r\nHost: 8.8.8.8\r\nConnection: close\r\n\r\n"
        );
    }

    #[tokio::test]
    async fn builtin_probe_does_not_retry_a_node_that_failed_to_connect() {
        let (r, seen) = probe_with(vec![Step::DialErr]).await;
        assert!(r.is_err());
        assert!(seen.is_empty());
    }

    #[tokio::test]
    async fn route_default_interface_binds_outbounds_without_their_own() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move { while l.accept().await.is_ok() {} });
        let reg = |route: &str| {
            let cfg: Config = serde_json::from_str(&format!(
                r#"{{"outbounds":[
                    {{"type":"direct","tag":"plain"}},
                    {{"type":"direct","tag":"own","bind_interface":"lo"}}
                ],"route":{route}}}"#
            ))
            .unwrap();
            OutboundRegistry::from_config(&cfg).unwrap()
        };
        let dial = |reg: Arc<OutboundRegistry>, tag: &'static str| async move {
            let ob = reg.get(tag).unwrap();
            ob.dial_tcp(&TargetAddr::from_host_port("127.0.0.1", port))
                .await
                .map(|_| ())
                .map_err(|e| format!("{e:#}"))
        };
        let pinned = reg(r#"{"default_interface":"awgm-nope0"}"#);
        assert!(dial(Arc::clone(&pinned), "plain").await.is_err());
        assert_eq!(dial(pinned, "own").await, Ok(()));
        assert_eq!(dial(reg("{}"), "plain").await, Ok(()));
        assert_eq!(
            dial(reg(r#"{"default_interface":"lo"}"#), "plain").await,
            Ok(())
        );
        assert_eq!(
            dial(
                reg(r#"{"auto_detect_interface":true,"default_interface":"awgm-nope0"}"#),
                "plain"
            )
            .await,
            Ok(())
        );
    }

    #[test]
    fn selector_choice_survives_a_rebuild_through_the_cache_file() {
        let dir = std::env::temp_dir().join(format!("awgm-sel-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("cache.db");
        let cfg = |cache: bool| -> Config {
            serde_json::from_str(&format!(
                r#"{{"outbounds":[
                    {{"type":"direct","tag":"a"}},{{"type":"direct","tag":"b"}},
                    {{"type":"selector","tag":"sel","outbounds":["a","b"],"default":"a"}}
                ],"experimental":{{"cache_file":{{"enabled":{cache},"path":"{}"}}}}}}"#,
                path.display()
            ))
            .unwrap()
        };
        let selected = |reg: &OutboundRegistry| reg.get("sel").unwrap().selected();
        let reg = OutboundRegistry::from_config(&cfg(true)).unwrap();
        assert_eq!(selected(&reg).as_deref(), Some("a"));
        reg.select("sel", "b").unwrap();
        drop(reg);
        let reg = OutboundRegistry::from_config(&cfg(true)).unwrap();
        assert_eq!(selected(&reg).as_deref(), Some("b"));
        drop(reg);
        let reg = OutboundRegistry::from_config(&cfg(false)).unwrap();
        assert_eq!(selected(&reg).as_deref(), Some("a"));
        reg.select("sel", "b").unwrap();
        drop(reg);
        awgm_proto::cache_file::CacheFile::new(&path)
            .put("selected", "sel", b"gone")
            .unwrap();
        let reg = OutboundRegistry::from_config(&cfg(true)).unwrap();
        assert_eq!(selected(&reg).as_deref(), Some("a"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dropping_the_registry_frees_grouped_and_detoured_outbounds() {
        let cfg: Config = serde_json::from_str(
            r#"{"outbounds":[
                {"type":"direct","tag":"leaf"},
                {"type":"direct","tag":"hop","detour":"leaf"},
                {"type":"selector","tag":"sel","outbounds":["leaf","hop"]},
                {"type":"urltest","tag":"auto","outbounds":["leaf"]}
            ]}"#,
        )
        .unwrap();
        let reg = OutboundRegistry::from_config(&cfg).unwrap();
        let weak: Vec<_> = ["leaf", "hop", "sel", "auto"]
            .map(|t| Arc::downgrade(&reg.get(t).unwrap()))
            .into();
        drop(reg);
        assert!(weak.iter().all(|w| w.upgrade().is_none()));
    }

    #[tokio::test]
    async fn durations_parse_like_the_reference() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move { while l.accept().await.is_ok() {} });
        let reg = |extra: &str| {
            let cfg: Config = serde_json::from_str(&format!(
                r#"{{"outbounds":[{{"type":"direct","tag":"d"{extra}}}]}}"#
            ))
            .unwrap();
            OutboundRegistry::from_config(&cfg).map_err(|e| format!("{e:#}"))
        };
        let ob = reg(r#","connect_timeout":"0s""#).unwrap().get("d").unwrap();
        assert!(
            ob.dial_tcp(&TargetAddr::from_host_port("localhost", port))
                .await
                .is_ok()
        );
        for bad in ["99999999999999s", "bogus", "5"] {
            let err = reg(&format!(r#","connect_timeout":"{bad}""#))
                .err()
                .unwrap_or_default();
            assert!(err.contains("connect_timeout"), "{bad}: {err}");
        }
        assert!(reg(r#","connect_timeout":"1m30s""#).is_ok());
        let cfg: Config = serde_json::from_str(
            r#"{"outbounds":[{"type":"direct","tag":"d"},
                {"type":"urltest","tag":"g","outbounds":["d"],"interval":"bogus"}]}"#,
        )
        .unwrap();
        let err = OutboundRegistry::from_config(&cfg)
            .err()
            .map(|e| format!("{e:#}"));
        assert!(err.unwrap_or_default().contains("interval"));
    }

    #[tokio::test]
    async fn group_delay_maps_only_the_members_that_answered() {
        let web = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let web_port = web.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = web.accept().await {
                tokio::spawn(async move {
                    let mut b = [0u8; 1024];
                    let _ = s.read(&mut b).await;
                    let _ = s
                        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                        .await;
                });
            }
        });
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_port = closed.local_addr().unwrap().port();
        drop(closed);
        let cfg: Config = serde_json::from_str(&format!(
            r#"{{"outbounds":[
                {{"type":"direct","tag":"a"}},
                {{"type":"direct","tag":"b"}},
                {{"type":"socks","tag":"dead","server":"127.0.0.1","server_port":{dead_port}}},
                {{"type":"selector","tag":"g","outbounds":["a","b","dead"]}}
            ]}}"#
        ))
        .unwrap();
        let reg = OutboundRegistry::from_config(&cfg).unwrap();
        let url = format!("http://127.0.0.1:{web_port}/generate_204");
        let got = reg.test_group_delay("g", &url, 3000).await.unwrap();
        let mut keys: Vec<&str> = got.keys().map(String::as_str).collect();
        keys.sort();
        assert_eq!(keys, ["a", "b"]);
        assert!(reg.test_group_delay("a", &url, 3000).await.is_none());
        assert!(reg.test_group_delay("nope", &url, 3000).await.is_none());
    }

    #[tokio::test]
    async fn builtin_probe_fails_when_both_targets_are_silent() {
        let (r, seen) = probe_with(vec![Step::Silent, Step::Silent]).await;
        assert!(r.is_err());
        assert_eq!(seen.len(), 2);
    }

    #[test]
    fn formats_rfc3339_utc_correctly() {
        assert_eq!(format_rfc3339_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_rfc3339_utc(1_709_164_800), "2024-02-29T00:00:00Z");
        assert_eq!(format_rfc3339_utc(1_735_689_599), "2024-12-31T23:59:59Z");
    }

    #[test]
    fn parses_probe_url_schemes_queries_and_rejects_invalid() {
        assert_eq!(
            parse_probe_url("HTTPS://www.gstatic.com?q=1#frag").unwrap(),
            (
                true,
                "www.gstatic.com".to_string(),
                443,
                "/?q=1".to_string()
            )
        );
        assert_eq!(
            parse_probe_url("http://[::1]:8080/generate_204#top").unwrap(),
            (false, "::1".to_string(), 8080, "/generate_204".to_string())
        );
        assert_eq!(
            parse_probe_url("example.com/check?next=https://other.com#https://frag").unwrap(),
            (
                false,
                "example.com".to_string(),
                80,
                "/check?next=https://other.com".to_string()
            )
        );
        assert!(parse_probe_url("ftp://example.com/a").is_err());
        assert!(parse_probe_url("https://example.com:0/").is_err());
        assert!(parse_probe_url("http://example.com:99999/").is_err());
        assert!(parse_probe_url("https://example.com:abc/").is_err());
        assert!(parse_probe_url("http://example.com:/").is_err());
        assert!(parse_probe_url("http://a:b:80/").is_err());
        assert!(parse_probe_url("http://[not-ipv6]/").is_err());
    }

    #[tokio::test]
    async fn detour_chains_http_outbound_through_socks5_outbound() {
        use tokio::net::TcpListener;

        // Mock HTTP CONNECT hop (target reached via SOCKS5 entry)
        let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_addr = http_listener.local_addr().unwrap();
        let http_task = tokio::spawn(async move {
            let (mut s, _) = http_listener.accept().await.unwrap();
            let mut buf = vec![0u8; 512];
            let n = s.read(&mut buf).await.unwrap();
            let req = std::str::from_utf8(&buf[..n]).unwrap();
            assert!(req.starts_with("CONNECT final.test:443 HTTP/1.1\r\n"));
            s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            let mut msg = [0u8; 6];
            s.read_exact(&mut msg).await.unwrap();
            assert_eq!(&msg, b"DETOUR");
            s.write_all(b"CHAIN!").await.unwrap();
        });

        // Mock SOCKS5 entry hop forwarding to `http_addr`
        let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_addr = socks_listener.local_addr().unwrap();
        let socks_task = tokio::spawn(async move {
            let (mut cli, _) = socks_listener.accept().await.unwrap();
            let mut g = [0u8; 3];
            cli.read_exact(&mut g).await.unwrap();
            assert_eq!(g, [0x05, 0x01, 0x00]);
            cli.write_all(&[0x05, 0x00]).await.unwrap();

            let mut hdr = [0u8; 3];
            cli.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr, [0x05, 0x01, 0x00]);
            let dst = TargetAddr::decode_socks5_async(&mut cli).await.unwrap();
            assert_eq!(dst, TargetAddr::Ip(http_addr));
            cli.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();

            let mut upstream = tokio::net::TcpStream::connect(http_addr).await.unwrap();
            let _ = tokio::io::copy_bidirectional(&mut cli, &mut upstream).await;
        });

        let raw_cfg = format!(
            r#"{{
                "outbounds": [
                    {{"type": "socks", "tag": "entry-socks", "server": "{}", "server_port": {}}},
                    {{"type": "http", "tag": "exit-http", "server": "{}", "server_port": {}, "detour": "entry-socks"}}
                ]
            }}"#,
            socks_addr.ip(),
            socks_addr.port(),
            http_addr.ip(),
            http_addr.port(),
        );
        let cfg = Config::from_json_str(&raw_cfg).unwrap();
        let reg = OutboundRegistry::from_config(&cfg).unwrap();
        assert_eq!(
            reg.resolve_chain("exit-http"),
            vec!["exit-http".to_string(), "entry-socks".to_string()]
        );

        let ob = reg.get("exit-http").unwrap();
        let mut stream = ob
            .dial_tcp(&TargetAddr::from_host_port("final.test", 443))
            .await
            .unwrap();
        stream.write_all(b"DETOUR").await.unwrap();
        stream.flush().await.unwrap();
        let mut reply = [0u8; 6];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"CHAIN!");

        drop(stream);
        http_task.await.unwrap();
        socks_task.await.unwrap();
    }

    #[test]
    fn registry_notify_network_change_broadcasts_to_all_entries() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingOutbound {
            tag: String,
            hits: Arc<AtomicUsize>,
        }
        impl awgm_proto::Outbound for CountingOutbound {
            fn tag(&self) -> &str {
                &self.tag
            }
            fn kind(&self) -> &'static str {
                "Counting"
            }
            fn dial_tcp<'a>(
                &'a self,
                _t: &'a TargetAddr,
            ) -> awgm_proto::BoxFuture<'a, Result<awgm_proto::ProxyStream>> {
                Box::pin(async { bail!("unused") })
            }
            fn on_network_change(&self) {
                self.hits.fetch_add(1, Ordering::AcqRel);
            }
        }

        let hits = Arc::new(AtomicUsize::new(0));
        let reg = OutboundRegistry::from_entries(vec![
            (
                "ob1".to_string(),
                Arc::new(CountingOutbound {
                    tag: "ob1".to_string(),
                    hits: Arc::clone(&hits),
                }),
            ),
            (
                "ob2".to_string(),
                Arc::new(CountingOutbound {
                    tag: "ob2".to_string(),
                    hits: Arc::clone(&hits),
                }),
            ),
        ]);
        reg.notify_network_change();
        assert_eq!(hits.load(Ordering::Acquire), 2);
    }
}
