use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use ipnet::IpNet;
use regex_lite::Regex;
use serde::Serialize;

use awgm_proto::config::{Config, RouteConfig, RouteRuleConfig};
use awgm_proto::{Network, TargetAddr};

use crate::autolist::{AutolistEngine, unwrap_v4_mapped};
use crate::fakeip::FakeIpPool;
use crate::ruleset::{
    RuleSetData, RuleSetMap, RuleSets, matches_suffix_set, normalize_host, parse_ip_or_cidr,
    parse_port_range, suffix_key,
};

#[derive(Debug, Clone)]
pub struct MatchContext {
    pub inbound: String,
    pub network: Network,
    pub source_ip: Option<IpAddr>,
    pub target: TargetAddr,
    pub protocol: Option<String>,
    /// Domain sniffed from TLS SNI / HTTP Host even when `sniff_override_destination` is false.
    pub sniffed_domain: Option<String>,
    pub client: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteAction {
    Route,
    Reject,
    HijackDns,
}

#[derive(Debug, Clone)]
pub struct RouteDecision {
    pub outbound: String,
    pub action: RouteAction,
    pub rule_name: String,
    pub rule_payload: String,
    /// Resolved domain if destination IP was a FakeIP.
    pub resolved_domain: Option<String>,
    pub udp_timeout: Option<Duration>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sniffer {
    Tls,
    Http,
    Quic,
    Dns,
    Stun,
    BitTorrent,
    Dtls,
    Ssh,
    Rdp,
    Ntp,
}

impl Sniffer {
    fn parse(name: &str) -> Result<Self> {
        Ok(match name {
            "tls" => Self::Tls,
            "http" => Self::Http,
            "quic" => Self::Quic,
            "dns" => Self::Dns,
            "stun" => Self::Stun,
            "bittorrent" => Self::BitTorrent,
            "dtls" => Self::Dtls,
            "ssh" => Self::Ssh,
            "rdp" => Self::Rdp,
            "ntp" => Self::Ntp,
            other => bail!("unknown sniffer: {other}"),
        })
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Resume {
    pub index: usize,
    pub udp_timeout: Option<Duration>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SniffRequest {
    pub resume: Resume,
    pub sniffers: Vec<Sniffer>,
    pub timeout: Option<Duration>,
}

#[derive(Debug, Clone)]
pub enum RouteStep {
    Done(RouteDecision),
    Sniff(SniffRequest),
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleInfo {
    #[serde(rename = "type")]
    pub rule_type: String,
    pub payload: String,
    pub proxy: String,
}

const MAX_LOGICAL_RULE_DEPTH: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LogicalMode {
    And,
    Or,
}

enum RulePredicate {
    Simple(Box<SimplePredicate>),
    Logical {
        mode: LogicalMode,
        rules: Vec<CompiledRule>,
    },
}

struct SimplePredicate {
    inbounds: HashSet<String>,
    networks: HashSet<String>,
    protocols: HashSet<String>,
    clients: HashSet<String>,
    domains: HashSet<String>,
    domain_suffixes: HashSet<String>,
    domain_keywords: Vec<String>,
    domain_regexes: Vec<Regex>,
    ip_cidrs: Vec<IpNet>,
    source_ip_cidrs: Vec<IpNet>,
    ip_is_private: bool,
    ip_version: Option<u8>,
    ports: HashSet<u16>,
    port_ranges: Vec<(u16, u16)>,
    rule_sets: Vec<String>,
}

struct CompiledRule {
    predicate: RulePredicate,
    unmodelled: bool,
    invert: bool,
    sniff: Option<(Vec<Sniffer>, Option<Duration>)>,
    options: bool,
    udp_timeout: Option<Duration>,
    action: RouteAction,
    outbound: String,
    summary_type: String,
    summary_payload: String,
}

fn is_non_terminating_action(action: Option<&str>) -> bool {
    matches!(
        action.map(|s| s.trim().to_ascii_lowercase()).as_deref(),
        Some("sniff" | "route-options" | "resolve")
    )
}

fn protocol_udp_timeout(ctx: &MatchContext) -> Option<Duration> {
    let protocol = ctx.protocol.as_deref().or(match ctx.target.port() {
        53 => Some("dns"),
        123 => Some("ntp"),
        3478 => Some("stun"),
        443 => Some("quic"),
        _ => None,
    })?;
    match protocol {
        "dns" | "ntp" | "stun" => Some(Duration::from_secs(10)),
        "quic" | "dtls" => Some(Duration::from_secs(30)),
        _ => None,
    }
}

fn is_private_ip(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 0
                || o[0] >= 240
                || v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || (o[0] == 100 && (o[1] & 0xC0) == 64) // RFC 6598 CGNAT 100.64.0.0/10
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private_ip(IpAddr::V4(v4));
            }
            let segs = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (segs[0] & 0xFE00) == 0xFC00 // ULA fc00::/7
                || (segs[0] & 0xFFC0) == 0xFE80 // Link-local fe80::/10
        }
    }
}

impl CompiledRule {
    fn compile(r: &RouteRuleConfig, default_outbound: &str, depth: usize) -> Result<Option<Self>> {
        if depth > MAX_LOGICAL_RULE_DEPTH {
            bail!("logical route rule exceeded maximum nesting depth ({MAX_LOGICAL_RULE_DEPTH})");
        }
        // Top-level sing-box 1.11+ modifier actions (`sniff`, `route-options`, `resolve`) do not
        // select an outbound; skipping them prevents short-circuiting subsequent route rules.
        let is_action = |name: &str| {
            depth == 0
                && r.action
                    .as_deref()
                    .is_some_and(|a| a.trim().eq_ignore_ascii_case(name))
        };
        let is_sniff = is_action("sniff");
        let options = is_action("route-options");
        if depth == 0 && !is_sniff && !options && is_non_terminating_action(r.action.as_deref()) {
            return Ok(None);
        }
        let sniff = if is_sniff {
            let sniffers = r
                .sniffer
                .0
                .iter()
                .map(|n| Sniffer::parse(n))
                .collect::<Result<Vec<_>>>()
                .context("action")?;
            let timeout = r
                .timeout
                .as_deref()
                .map(|t| awgm_proto::duration::parse_go_duration_strict(t, "timeout"))
                .transpose()?
                .filter(|d| !d.is_zero());
            Some((sniffers, timeout))
        } else {
            None
        };
        let udp_timeout = r
            .udp_timeout
            .as_deref()
            .map(|t| awgm_proto::duration::parse_go_duration_strict(t, "udp_timeout"))
            .transpose()?
            .filter(|d| !d.is_zero());

        let rule_type_norm = r
            .rule_type
            .as_deref()
            .map(|t| t.trim().to_ascii_lowercase())
            .filter(|t| !t.is_empty());
        let is_logical = match rule_type_norm.as_deref() {
            None | Some("default") => false,
            Some("logical") => true,
            Some(other) => {
                bail!("unsupported route rule type '{other}' (expected 'default' or 'logical')")
            }
        };

        let predicate = if is_logical {
            if !r.inbound.0.is_empty()
                || !r.network.0.is_empty()
                || !r.protocol.0.is_empty()
                || !r.client.0.is_empty()
                || !r.domain.0.is_empty()
                || !r.domain_suffix.0.is_empty()
                || !r.domain_keyword.0.is_empty()
                || !r.domain_regex.0.is_empty()
                || !r.ip_cidr.0.is_empty()
                || !r.source_ip_cidr.0.is_empty()
                || r.ip_is_private
                || r.ip_version.is_some()
                || !r.port.0.is_empty()
                || !r.port_range.0.is_empty()
                || !r.rule_set.0.is_empty()
            {
                bail!("logical route rule cannot combine leaf match fields with 'rules'");
            }
            let mode = match r
                .mode
                .as_deref()
                .map(|m| m.trim().to_ascii_lowercase())
                .as_deref()
            {
                Some("and") => LogicalMode::And,
                Some("or") => LogicalMode::Or,
                other => bail!(
                    "logical route rule requires mode 'and' or 'or' (got {:?})",
                    other
                ),
            };
            if r.rules.is_empty() {
                bail!("logical route rule must contain at least one sub-rule");
            }
            let mut sub_rules = Vec::with_capacity(r.rules.len());
            for (j, sub) in r.rules.iter().enumerate() {
                if let Some(compiled) = Self::compile(sub, default_outbound, depth + 1)
                    .with_context(|| format!("sub rule[{j}]"))?
                {
                    sub_rules.push(compiled);
                }
            }
            RulePredicate::Logical {
                mode,
                rules: sub_rules,
            }
        } else {
            if !r.rules.is_empty() || r.mode.as_deref().is_some_and(|m| !m.trim().is_empty()) {
                bail!("route rule sets 'rules' or 'mode' without type='logical'");
            }
            for (name, items) in [("domain", &r.domain), ("domain_suffix", &r.domain_suffix)] {
                if items.0.iter().any(String::is_empty) {
                    bail!("{name}: empty item is not allowed");
                }
            }
            let mut domains = HashSet::new();
            for d in &r.domain.0 {
                domains.insert(normalize_host(d));
            }
            let mut domain_suffixes = HashSet::new();
            for s in &r.domain_suffix.0 {
                domain_suffixes.insert(suffix_key(s));
            }
            let domain_keywords: Vec<String> = r
                .domain_keyword
                .0
                .iter()
                .map(|k| k.trim().to_ascii_lowercase())
                .filter(|k| !k.is_empty())
                .collect();
            let domain_regexes = r
                .domain_regex
                .0
                .iter()
                .map(|p| crate::ruleset::compile_domain_regex(p))
                .collect::<Result<Vec<_>>>()?;

            let mut ip_cidrs = Vec::new();
            for c in &r.ip_cidr.0 {
                ip_cidrs.push(parse_ip_or_cidr(c)?);
            }
            let mut source_ip_cidrs = Vec::new();
            for c in &r.source_ip_cidr.0 {
                source_ip_cidrs.push(parse_ip_or_cidr(c)?);
            }
            if let Some(ver) = r.ip_version
                && ver != 4
                && ver != 6
            {
                bail!("invalid route ip_version {ver} (expected 4 or 6)");
            }

            let ports: HashSet<u16> = r.port.0.iter().copied().collect();
            let mut port_ranges = Vec::new();
            for pr in &r.port_range.0 {
                port_ranges.push(parse_port_range(pr)?);
            }

            let inbounds: HashSet<String> = r.inbound.0.iter().cloned().collect();
            let networks: HashSet<String> =
                r.network.0.iter().map(|s| s.to_ascii_lowercase()).collect();
            let protocols: HashSet<String> = r
                .protocol
                .0
                .iter()
                .map(|s| s.to_ascii_lowercase())
                .collect();

            RulePredicate::Simple(Box::new(SimplePredicate {
                inbounds,
                networks,
                protocols,
                clients: r.client.0.iter().cloned().collect(),
                domains,
                domain_suffixes,
                domain_keywords,
                domain_regexes,
                ip_cidrs,
                source_ip_cidrs,
                ip_is_private: r.ip_is_private,
                ip_version: r.ip_version,
                ports,
                port_ranges,
                rule_sets: r.rule_set.0.clone(),
            }))
        };

        let action = match r
            .action
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref()
        {
            Some("reject") => RouteAction::Reject,
            Some("hijack-dns") => RouteAction::HijackDns,
            _ => RouteAction::Route,
        };
        let outbound = r
            .outbound
            .clone()
            .unwrap_or_else(|| default_outbound.to_string());

        let (summary_type, summary_payload) = build_rule_summary(r);

        Ok(Some(Self {
            predicate,
            unmodelled: r.unmodelled.is_some(),
            invert: r.invert,
            sniff,
            options,
            udp_timeout,
            action,
            outbound,
            summary_type,
            summary_payload,
        }))
    }

    fn matches(
        &self,
        ctx: &MatchContext,
        domain: Option<&str>,
        route_ip: Option<IpAddr>,
        socket_ip: Option<IpAddr>,
        rule_sets: &RuleSetMap,
    ) -> bool {
        let matched = !self.unmodelled
            && match &self.predicate {
                RulePredicate::Logical { mode, rules } => match mode {
                    LogicalMode::And => rules
                        .iter()
                        .all(|sr| sr.matches(ctx, domain, route_ip, socket_ip, rule_sets)),
                    LogicalMode::Or => rules
                        .iter()
                        .any(|sr| sr.matches(ctx, domain, route_ip, socket_ip, rule_sets)),
                },
                RulePredicate::Simple(p) => {
                    let mut ok = true;

                    if !p.inbounds.is_empty() && !p.inbounds.contains(&ctx.inbound) {
                        ok = false;
                    }
                    if ok && !p.networks.is_empty() && !p.networks.contains(ctx.network.as_str()) {
                        ok = false;
                    }
                    if ok && !p.protocols.is_empty() {
                        match ctx.protocol.as_deref() {
                            Some(pr) if p.protocols.contains(pr) => {}
                            _ => ok = false,
                        }
                    }
                    if ok
                        && !p.clients.is_empty()
                        && !ctx.client.as_deref().is_some_and(|c| p.clients.contains(c))
                    {
                        ok = false;
                    }

                    // Domain criteria (OR across domain, domain_suffix, domain_keyword, domain_regex)
                    let has_domain_cond = !p.domains.is_empty()
                        || !p.domain_suffixes.is_empty()
                        || !p.domain_keywords.is_empty()
                        || !p.domain_regexes.is_empty();
                    if ok && has_domain_cond {
                        let d_ok = match domain {
                            Some(d) => {
                                p.domains.contains(d)
                                    || (!p.domain_suffixes.is_empty()
                                        && matches_suffix_set(&p.domain_suffixes, d))
                                    || p.domain_keywords.iter().any(|kw| d.contains(kw.as_str()))
                                    || p.domain_regexes.iter().any(|re| re.is_match(d))
                            }
                            None => false,
                        };
                        if !d_ok {
                            ok = false;
                        }
                    }

                    if ok && !p.ip_cidrs.is_empty() {
                        let ip_ok = match route_ip {
                            Some(addr) => p.ip_cidrs.iter().any(|net| net.contains(&addr)),
                            None => false,
                        };
                        if !ip_ok {
                            ok = false;
                        }
                    }

                    if ok && p.ip_is_private {
                        let priv_ok = route_ip.is_some_and(is_private_ip);
                        if !priv_ok {
                            ok = false;
                        }
                    }

                    if ok && let Some(ver) = p.ip_version {
                        let ver_ok = matches!(
                            (ver, socket_ip),
                            (4, Some(IpAddr::V4(_))) | (6, Some(IpAddr::V6(_)))
                        );
                        if !ver_ok {
                            ok = false;
                        }
                    }

                    if ok && !p.source_ip_cidrs.is_empty() {
                        let src_ok = match ctx.source_ip.map(unwrap_v4_mapped) {
                            Some(addr) => p.source_ip_cidrs.iter().any(|net| net.contains(&addr)),
                            None => false,
                        };
                        if !src_ok {
                            ok = false;
                        }
                    }

                    let has_port_cond = !p.ports.is_empty() || !p.port_ranges.is_empty();
                    if ok && has_port_cond {
                        let port = ctx.target.port();
                        let p_ok = p.ports.contains(&port)
                            || p.port_ranges
                                .iter()
                                .any(|&(lo, hi)| port >= lo && port <= hi);
                        if !p_ok {
                            ok = false;
                        }
                    }

                    if ok && !p.rule_sets.is_empty() {
                        let rs_ok = p.rule_sets.iter().any(|tag| {
                            rule_sets
                                .get(tag)
                                .map(|rs| rs.matches(domain, route_ip, ctx.target.port()))
                                .unwrap_or(false)
                        });
                        if !rs_ok {
                            ok = false;
                        }
                    }

                    ok
                }
            };

        if self.invert { !matched } else { matched }
    }
}

fn build_rule_summary(r: &RouteRuleConfig) -> (String, String) {
    if r.rule_type
        .as_deref()
        .map(str::trim)
        .is_some_and(|t| t.eq_ignore_ascii_case("logical"))
    {
        (
            "Logical".to_string(),
            r.mode.clone().unwrap_or_else(|| "or".to_string()),
        )
    } else if !r.domain.0.is_empty() {
        ("Domain".to_string(), r.domain.0.join(","))
    } else if !r.domain_suffix.0.is_empty() {
        ("DomainSuffix".to_string(), r.domain_suffix.0.join(","))
    } else if !r.domain_keyword.0.is_empty() {
        ("DomainKeyword".to_string(), r.domain_keyword.0.join(","))
    } else if !r.domain_regex.0.is_empty() {
        ("DomainRegex".to_string(), r.domain_regex.0.join(","))
    } else if !r.ip_cidr.0.is_empty() {
        ("IPCIDR".to_string(), r.ip_cidr.0.join(","))
    } else if r.ip_is_private {
        ("IPIsPrivate".to_string(), "true".to_string())
    } else if let Some(v) = r.ip_version {
        ("IPVersion".to_string(), v.to_string())
    } else if !r.rule_set.0.is_empty() {
        ("RuleSet".to_string(), r.rule_set.0.join(","))
    } else if !r.port.0.is_empty() {
        (
            "DstPort".to_string(),
            r.port
                .0
                .iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(","),
        )
    } else if !r.inbound.0.is_empty() {
        ("Inbound".to_string(), r.inbound.0.join(","))
    } else {
        ("Match".to_string(), String::new())
    }
}

fn infer_autolist_outbound(cfg: &Config, fallback_outbound: &str) -> String {
    if let Some(ob) = cfg.outbounds.iter().find(|o| {
        matches!(
            o.outbound_type.trim().to_ascii_lowercase().as_str(),
            "selector" | "urltest" | "fallback"
        )
    }) {
        return ob.tag.clone();
    }
    if let Some(ob) = cfg.outbounds.iter().find(|o| {
        !matches!(
            o.outbound_type.trim().to_ascii_lowercase().as_str(),
            "direct" | "block" | "dns"
        )
    }) {
        return ob.tag.clone();
    }
    if let Some(ep) = cfg.endpoints.first() {
        return ep.tag.clone();
    }
    fallback_outbound.to_string()
}

pub struct Router {
    rules: Vec<CompiledRule>,
    rule_sets: Arc<RuleSets>,
    block_outbounds: HashSet<String>,
    final_outbound: String,
    default_mark: Option<u32>,
    fakeip: Option<Arc<FakeIpPool>>,
    autolist: RwLock<Arc<AutolistEngine>>,
    rules_info: Vec<RuleInfo>,
}

impl Router {
    pub fn from_config(cfg: &Config, fakeip: Option<Arc<FakeIpPool>>) -> Result<Self> {
        let fallback_outbound = cfg
            .route
            .as_ref()
            .and_then(|r| r.final_outbound.clone())
            .or_else(|| cfg.outbounds.first().map(|o| o.tag.clone()))
            .or_else(|| cfg.endpoints.first().map(|e| e.tag.clone()))
            .unwrap_or_else(|| "direct".to_string());

        let route_cfg: RouteConfig = cfg.route.clone().unwrap_or_default();
        let mut rule_sets = HashMap::new();
        for (i, rs_cfg) in route_cfg.rule_set.iter().enumerate() {
            let data = RuleSetData::from_config(rs_cfg)
                .with_context(|| format!("initialize router: parse rule-set[{i}]"))?;
            rule_sets.insert(rs_cfg.tag.clone(), Arc::new(data));
        }

        fn missing_set<'a>(
            r: &'a RouteRuleConfig,
            sets: &HashMap<String, Arc<RuleSetData>>,
        ) -> Option<&'a str> {
            r.rule_set
                .0
                .iter()
                .find(|t| !sets.contains_key(*t))
                .map(String::as_str)
                .or_else(|| r.rules.iter().find_map(|c| missing_set(c, sets)))
        }
        for (i, r) in route_cfg.rules.iter().enumerate() {
            if let Some(tag) = missing_set(r, &rule_sets) {
                bail!("initialize rule[{i}]: rule-set not found: {tag}");
            }
        }
        let mut rules = Vec::with_capacity(route_cfg.rules.len());
        for (i, r) in route_cfg.rules.iter().enumerate() {
            if let Some(compiled) = CompiledRule::compile(r, &fallback_outbound, 0)
                .with_context(|| format!("initialize router: parse rule[{i}]"))?
            {
                rules.push(compiled);
            }
        }

        let block_outbounds: HashSet<String> = cfg
            .outbounds
            .iter()
            .filter(|o| o.outbound_type.trim().eq_ignore_ascii_case("block"))
            .map(|o| o.tag.clone())
            .collect();

        let autolist_outbound = infer_autolist_outbound(cfg, &fallback_outbound);
        let autolist = Arc::new(AutolistEngine::with_target_outbound(autolist_outbound));

        let rules_info = route_cfg
            .rules
            .iter()
            .map(|r| RuleInfo {
                rule_type: if is_logical_rule(r) {
                    "logical"
                } else {
                    "default"
                }
                .to_string(),
                payload: rule_payload(r),
                proxy: rule_action_text(r, &fallback_outbound),
            })
            .collect();

        Ok(Self {
            rules_info,
            rules,
            rule_sets: Arc::new(RuleSets::new(rule_sets)),
            block_outbounds,
            final_outbound: fallback_outbound,
            default_mark: route_cfg.default_mark,
            fakeip,
            autolist: RwLock::new(autolist),
        })
    }

    /// Builder-style attachment of a custom [`AutolistEngine`] before wrapping `Router` in `Arc`.
    pub fn with_autolist(self, engine: Arc<AutolistEngine>) -> Self {
        *self.autolist.write().unwrap_or_else(|e| e.into_inner()) = engine;
        self
    }

    /// Replaces the runtime [`AutolistEngine`] live (even when `Router` is already shared behind `Arc`).
    pub fn attach_autolist(&self, engine: Arc<AutolistEngine>) {
        *self.autolist.write().unwrap_or_else(|e| e.into_inner()) = engine;
    }

    /// Returns a handle to the active runtime [`AutolistEngine`].
    pub fn autolist(&self) -> Arc<AutolistEngine> {
        Arc::clone(&self.autolist.read().unwrap_or_else(|e| e.into_inner()))
    }

    pub fn default_mark(&self) -> Option<u32> {
        self.default_mark
    }

    pub fn rule_sets(&self) -> Arc<RuleSets> {
        Arc::clone(&self.rule_sets)
    }

    pub fn fakeip(&self) -> Option<&Arc<FakeIpPool>> {
        self.fakeip.as_ref()
    }

    pub fn final_outbound(&self) -> &str {
        &self.final_outbound
    }

    pub fn route(&self, ctx: &MatchContext) -> RouteDecision {
        self.route_inner(ctx)
    }

    pub fn route_from(&self, ctx: &MatchContext, start: Resume) -> RouteStep {
        self.evaluate(ctx, start, true)
    }

    fn route_inner(&self, ctx: &MatchContext) -> RouteDecision {
        match self.evaluate(ctx, Resume::default(), false) {
            RouteStep::Done(d) => d,
            RouteStep::Sniff(_) => unreachable!(),
        }
    }

    fn evaluate(&self, ctx: &MatchContext, start: Resume, stop_at_sniff: bool) -> RouteStep {
        let mut step = self.decide(ctx, start, stop_at_sniff);
        if let RouteStep::Done(d) = &mut step {
            d.udp_timeout = match ctx.network {
                Network::Udp => d.udp_timeout.or_else(|| protocol_udp_timeout(ctx)),
                _ => None,
            };
        }
        step
    }

    fn decide(&self, ctx: &MatchContext, start: Resume, stop_at_sniff: bool) -> RouteStep {
        let socket_ip = ctx.target.ip().map(unwrap_v4_mapped);
        let mut resolved_domain: Option<String> = None;
        let domain_owned: Option<String> = match &ctx.target {
            TargetAddr::Domain(d, _) => Some(normalize_host(d)).filter(|s| !s.is_empty()),
            TargetAddr::Ip(_) => {
                if let (Some(pool), Some(raw_ip)) = (&self.fakeip, socket_ip)
                    && let Some(d) = pool.lookup_domain(raw_ip)
                {
                    resolved_domain = Some(d.clone());
                    Some(d)
                } else {
                    ctx.sniffed_domain
                        .as_deref()
                        .map(normalize_host)
                        .filter(|s| !s.is_empty())
                }
            }
        };
        // Synthetic FakeIPs (e.g., `fc00::/18` inside ULA `fc00::/7`) are domain placeholders,
        // NOT real destination IPs; omit them from `ip_is_private` / `ip_cidr` / IP `rule_set`
        // matching even if the LRU entry was evicted or the daemon restarted.
        let is_fakeip = match (&self.fakeip, socket_ip) {
            (Some(pool), Some(ip)) => pool.contains(ip),
            _ => false,
        };
        let route_ip = if is_fakeip { None } else { socket_ip };

        let mut udp_timeout = start.udp_timeout;
        let mut static_decision: Option<RouteDecision> = None;
        let sets = self.rule_sets.snapshot();
        for (index, rule) in self.rules.iter().enumerate().skip(start.index) {
            if let Some((sniffers, timeout)) = &rule.sniff {
                if stop_at_sniff
                    && ctx.protocol.is_none()
                    && rule.matches(ctx, domain_owned.as_deref(), route_ip, socket_ip, &sets)
                {
                    return RouteStep::Sniff(SniffRequest {
                        resume: Resume {
                            index: index + 1,
                            udp_timeout,
                        },
                        sniffers: sniffers.clone(),
                        timeout: *timeout,
                    });
                }
                continue;
            }
            let matched = rule.matches(ctx, domain_owned.as_deref(), route_ip, socket_ip, &sets);
            if rule.options {
                if matched && rule.udp_timeout.is_some() {
                    udp_timeout = rule.udp_timeout;
                }
                continue;
            }
            if matched {
                if matches!(rule.action, RouteAction::HijackDns | RouteAction::Reject)
                    || self.block_outbounds.contains(&rule.outbound)
                {
                    return RouteStep::Done(RouteDecision {
                        outbound: rule.outbound.clone(),
                        action: rule.action,
                        rule_name: rule.summary_type.clone(),
                        rule_payload: rule.summary_payload.clone(),
                        resolved_domain,
                        udp_timeout: rule.udp_timeout.or(udp_timeout),
                    });
                }
                static_decision = Some(RouteDecision {
                    outbound: rule.outbound.clone(),
                    action: rule.action,
                    rule_name: rule.summary_type.clone(),
                    rule_payload: rule.summary_payload.clone(),
                    resolved_domain: resolved_domain.clone(),
                    udp_timeout: rule.udp_timeout.or(udp_timeout),
                });
                break;
            }
        }

        // Dynamic runtime Autolist check (takes effect immediately without restarting the process).
        let hit = self
            .autolist()
            .check_route(domain_owned.as_deref(), route_ip);
        RouteStep::Done(match (hit, static_decision) {
            (Some(hit), _) => RouteDecision {
                outbound: if hit.outbound.is_empty() {
                    self.final_outbound.clone()
                } else {
                    hit.outbound
                },
                action: RouteAction::Route,
                rule_name: "Autolist".to_string(),
                rule_payload: hit.matched_key,
                resolved_domain,
                udp_timeout,
            },
            (None, Some(dec)) => dec,
            (None, None) => RouteDecision {
                outbound: self.final_outbound.clone(),
                action: RouteAction::Route,
                rule_name: "Match".to_string(),
                rule_payload: String::new(),
                resolved_domain,
                udp_timeout,
            },
        })
    }

    pub fn rules_info(&self) -> Vec<RuleInfo> {
        self.rules_info.clone()
    }
}

fn is_logical_rule(r: &RouteRuleConfig) -> bool {
    r.rule_type
        .as_deref()
        .map(str::trim)
        .is_some_and(|t| t.eq_ignore_ascii_case("logical"))
}

fn list_item(name: &str, values: &[String], cap: Option<&str>) -> Option<String> {
    match values {
        [] => None,
        [one] => Some(format!("{name}={one}")),
        _ => Some(match cap {
            Some(more) if values.len() > 3 => format!("{name}=[{}{more}]", values[..3].join(" ")),
            _ => format!("{name}=[{}]", values.join(" ")),
        }),
    }
}

fn prefix_text(raw: &str) -> String {
    let (addr, bits) = raw.trim().split_once('/').unwrap_or((raw.trim(), ""));
    match addr.parse::<IpAddr>() {
        Ok(ip) if bits.is_empty() => format!("{ip}/{}", if ip.is_ipv4() { 32 } else { 128 }),
        Ok(ip) => format!("{ip}/{bits}"),
        Err(_) => raw.to_string(),
    }
}

fn rule_payload(r: &RouteRuleConfig) -> String {
    let body = if is_logical_rule(r) {
        let op = if r.mode.as_deref().map(str::trim) == Some("and") {
            " && "
        } else {
            " || "
        };
        r.rules
            .iter()
            .map(rule_payload)
            .collect::<Vec<_>>()
            .join(op)
    } else {
        let cidrs = |v: &[String]| v.iter().map(|c| prefix_text(c)).collect::<Vec<_>>();
        let ports: Vec<String> = r.port.0.iter().map(u16::to_string).collect();
        [
            list_item("inbound", &r.inbound.0, None),
            r.ip_version.map(|v| format!("ip_version={v}")),
            list_item("network", &r.network.0, None),
            list_item("protocol", &r.protocol.0, None),
            list_item("client", &r.client.0, None),
            list_item("domain", &r.domain.0, Some("...")),
            list_item("domain_suffix", &r.domain_suffix.0, Some("...")),
            list_item("domain_keyword", &r.domain_keyword.0, Some("...")),
            list_item("domain_regex", &r.domain_regex.0, Some("")),
            list_item("source_ip_cidr", &cidrs(&r.source_ip_cidr.0), Some("...")),
            list_item("ip_cidr", &cidrs(&r.ip_cidr.0), Some("...")),
            r.ip_is_private.then(|| "ip_is_private=true".to_string()),
            list_item("port", &ports, None),
            list_item("port_range", &r.port_range.0, None),
            list_item("rule_set", &r.rule_set.0, None),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" ")
    };
    if r.invert { format!("!({body})") } else { body }
}

fn rule_action_text(r: &RouteRuleConfig, default_outbound: &str) -> String {
    let parse = |raw: Option<&str>| {
        raw.and_then(|t| awgm_proto::duration::parse_go_duration_strict(t, "").ok())
            .filter(|d| !d.is_zero())
    };
    let mut options = Vec::new();
    if parse(r.udp_timeout.as_deref()).is_some() {
        options.push("udp-timeout".to_string());
    }
    let outbound = r.outbound.as_deref().unwrap_or(default_outbound);
    let action = r
        .action
        .as_deref()
        .map(|a| a.trim().to_ascii_lowercase())
        .unwrap_or_default();
    match action.as_str() {
        "reject" => match r.method.as_deref().map(str::trim) {
            None | Some("" | "default") => "reject".to_string(),
            Some(m) => format!("reject({m})"),
        },
        "hijack-dns" | "resolve" => action,
        "sniff" => {
            let mut parts = r.sniffer.0.clone();
            parts.extend(parse(r.timeout.as_deref()).map(go_duration_text));
            if parts.is_empty() {
                "sniff".to_string()
            } else {
                format!("sniff({})", parts.join(","))
            }
        }
        "route-options" => format!("route-options({})", options.join(",")),
        "bypass" => match r.outbound.as_deref() {
            None | Some("") => "bypass()".to_string(),
            Some(o) => format!(
                "bypass({})",
                [vec![o.to_string()], options].concat().join(",")
            ),
        },
        _ => format!(
            "route({})",
            [vec![outbound.to_string()], options].concat().join(",")
        ),
    }
}

fn go_duration_text(d: Duration) -> String {
    fn frac(v: u128, unit: u128, suffix: &str) -> String {
        let (whole, rest) = (v / unit, v % unit);
        if rest == 0 {
            return format!("{whole}{suffix}");
        }
        let width = unit.ilog10() as usize;
        let digits = format!("{rest:0width$}");
        format!("{whole}.{}{suffix}", digits.trim_end_matches('0'))
    }
    let ns = d.as_nanos();
    match ns {
        0 => "0s".to_string(),
        1..=999 => format!("{ns}ns"),
        1_000..=999_999 => frac(ns, 1_000, "µs"),
        1_000_000..=999_999_999 => frac(ns, 1_000_000, "ms"),
        _ => {
            let (h, rest) = (ns / 3_600_000_000_000, ns % 3_600_000_000_000);
            let (m, s) = (rest / 60_000_000_000, rest % 60_000_000_000);
            let mut out = String::new();
            if h > 0 {
                out.push_str(&format!("{h}h"));
            }
            if h > 0 || m > 0 {
                out.push_str(&format!("{m}m"));
            }
            out.push_str(&frac(s, 1_000_000_000, "s"));
            out
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_info_matches_the_reference_clash_rules() {
        let cfg = Config::from_json_str(r#"{"outbounds": [{"type": "direct", "tag": "direct"}, {"type": "direct", "tag": "alt"}], "route": {"rules": [{"action": "sniff"}, {"action": "sniff", "sniffer": ["tls", "http"], "timeout": "300ms"}, {"inbound": "in", "action": "route-options", "udp_timeout": "30s"}, {"action": "resolve"}, {"protocol": "dns", "action": "hijack-dns"}, {"domain": ["a.example", "b.example"], "outbound": "alt"}, {"domain_suffix": [".ex"], "action": "route", "outbound": "alt", "udp_timeout": "1m"}, {"ip_cidr": ["10.0.0.0/8"], "action": "reject"}, {"port": [25], "action": "reject", "method": "drop"}, {"type": "logical", "mode": "and", "rules": [{"port": [1]}, {"network": "udp"}], "outbound": "alt"}, {"inbound": ["in", "in2"], "network": ["tcp"], "port": [80, 443], "port_range": ["1000:2000"], "invert": true, "outbound": "alt"}, {"ip_cidr": ["1.1.1.1", "10.0.0.0/8", "fd00::/8", "192.168.0.0/16"], "source_ip_cidr": ["192.168.1.0/24"], "outbound": "alt"}, {"domain_keyword": ["a", "b", "c", "d"], "domain_regex": ["^x$", "^y$", "^z$", "^w$"], "outbound": "alt"}, {"ip_version": 6, "protocol": ["tls", "quic"], "outbound": "alt"}, {"action": "sniff", "timeout": "1m"}, {"domain_suffix": ["x.com"], "domain": ["a.com", "b.com", "c.com", "d.com"], "outbound": "alt"}, {"type": "logical", "mode": "or", "invert": true, "rules": [{"domain": ["q.com"], "invert": true}, {"ip_cidr": ["2001:db8::1"]}], "outbound": "alt"}, {"ip_is_private": true, "outbound": "direct"}, {"action": "bypass", "outbound": "alt", "udp_timeout": "5s"}, {"action": "bypass"}, {"action": "sniff", "timeout": "1500us"}, {"action": "sniff", "timeout": "90m"}, {"action": "sniff", "timeout": "1.5s"}], "final": "direct"}}"#).unwrap();
        let router = Router::from_config(&cfg, None).unwrap();
        let got = serde_json::to_value(router.rules_info()).unwrap();
        let want: serde_json::Value = serde_json::from_str(r#"[{"type": "default", "payload": "", "proxy": "sniff"}, {"type": "default", "payload": "", "proxy": "sniff(tls,http,300ms)"}, {"type": "default", "payload": "inbound=in", "proxy": "route-options(udp-timeout)"}, {"type": "default", "payload": "", "proxy": "resolve"}, {"type": "default", "payload": "protocol=dns", "proxy": "hijack-dns"}, {"type": "default", "payload": "domain=[a.example b.example]", "proxy": "route(alt)"}, {"type": "default", "payload": "domain_suffix=.ex", "proxy": "route(alt,udp-timeout)"}, {"type": "default", "payload": "ip_cidr=10.0.0.0/8", "proxy": "reject"}, {"type": "default", "payload": "port=25", "proxy": "reject(drop)"}, {"type": "logical", "payload": "port=1 && network=udp", "proxy": "route(alt)"}, {"type": "default", "payload": "!(inbound=[in in2] network=tcp port=[80 443] port_range=1000:2000)", "proxy": "route(alt)"}, {"type": "default", "payload": "source_ip_cidr=192.168.1.0/24 ip_cidr=[1.1.1.1/32 10.0.0.0/8 fd00::/8...]", "proxy": "route(alt)"}, {"type": "default", "payload": "domain_keyword=[a b c...] domain_regex=[^x$ ^y$ ^z$]", "proxy": "route(alt)"}, {"type": "default", "payload": "ip_version=6 protocol=[tls quic]", "proxy": "route(alt)"}, {"type": "default", "payload": "", "proxy": "sniff(1m0s)"}, {"type": "default", "payload": "domain=[a.com b.com c.com...] domain_suffix=x.com", "proxy": "route(alt)"}, {"type": "logical", "payload": "!(!(domain=q.com) || ip_cidr=2001:db8::1/128)", "proxy": "route(alt)"}, {"type": "default", "payload": "ip_is_private=true", "proxy": "route(direct)"}, {"type": "default", "payload": "", "proxy": "bypass(alt,udp-timeout)"}, {"type": "default", "payload": "", "proxy": "bypass()"}, {"type": "default", "payload": "", "proxy": "sniff(1.5ms)"}, {"type": "default", "payload": "", "proxy": "sniff(1h30m0s)"}, {"type": "default", "payload": "", "proxy": "sniff(1.5s)"}]"#).unwrap();
        assert_eq!(got, want);
    }

    #[test]
    fn empty_domain_items_fail_like_sing_box() {
        let err = |rules: serde_json::Value| {
            let cfg = Config::from_json_str(
                &serde_json::json!({
                    "outbounds": [{"type": "direct", "tag": "d"}],
                    "route": {"rules": rules}
                })
                .to_string(),
            )
            .unwrap();
            Router::from_config(&cfg, None)
                .err()
                .map(|e| format!("{e:#}"))
        };
        assert_eq!(
            err(serde_json::json!([{"domain": ["x"], "outbound": "d"}, {"domain": [""], "outbound": "d"}])).as_deref(),
            Some("initialize router: parse rule[1]: domain: empty item is not allowed")
        );
        assert_eq!(
            err(serde_json::json!([{"domain_suffix": ["a", ""], "outbound": "d"}])).as_deref(),
            Some("initialize router: parse rule[0]: domain_suffix: empty item is not allowed")
        );
        assert_eq!(
            err(
                serde_json::json!([{"type": "logical", "mode": "and", "outbound": "d",
                "rules": [{"domain": ["a"]}, {"domain": [""]}]}])
            )
            .as_deref(),
            Some(
                "initialize router: parse rule[0]: sub rule[1]: domain: empty item is not allowed"
            )
        );
        assert_eq!(
            err(serde_json::json!([{"domain_keyword": [""], "outbound": "d"}])),
            None
        );
    }
    use awgm_proto::config::FakeIpConfig;

    #[test]
    fn routes_domain_suffix_cidr_and_fakeip_reverse() {
        let raw = r#"{
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {"type": "block", "tag": "block"}
            ],
            "route": {
                "rules": [
                    {"domain_suffix": ".blocked.org", "outbound": "block"},
                    {"ip_cidr": "10.0.0.0/8", "outbound": "direct"}
                ],
                "final": "direct"
            }
        }"#;
        let cfg = Config::from_json_str(raw).unwrap();
        let pool = Arc::new(
            FakeIpPool::from_config(&FakeIpConfig {
                enabled: true,
                inet4_range: "198.18.0.0/15".to_string(),
                inet6_range: "fc00::/18".to_string(),
            })
            .unwrap(),
        );
        let router = Router::from_config(&cfg, Some(Arc::clone(&pool))).unwrap();

        let fake_ip = pool.allocate_v4("sub.blocked.org");
        let decision = router.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::from_host_port(&fake_ip.to_string(), 443),
            protocol: None,
            sniffed_domain: None,
            client: None,
        });
        assert_eq!(decision.outbound, "block");
        assert_eq!(decision.resolved_domain.as_deref(), Some("sub.blocked.org"));

        // M7: sniffed_domain matches domain rules without overriding target when FakeIP wasn't used
        let sniff_dec = router.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::from_host_port("93.184.216.34", 443),
            protocol: Some("tls".to_string()),
            sniffed_domain: Some("www.blocked.org".to_string()),
            client: None,
        });
        assert_eq!(sniff_dec.outbound, "block");
        assert!(sniff_dec.resolved_domain.is_none());
    }

    #[test]
    fn rules_with_unmodelled_matchers_never_match() {
        let mut v: serde_json::Value = serde_json::from_str(
            r#"{"outbounds":[{"type":"direct","tag":"direct"},{"type":"direct","tag":"or"},{"type":"block","tag":"block"},{"type":"direct","tag":"inv"}],
            "route":{"rules":[{"type":"logical","mode":"or","rules":[{"process_name":["x"]},{"domain":["or.test"]}],"outbound":"or"},
            {"process_name":["x"],"outbound":"block"},{"source_port":[1],"invert":true,"outbound":"inv"}],"final":"direct"}}"#,
        )
        .unwrap();
        awgm_proto::keys::mark_unmodelled_rules(&mut v);
        let router =
            Router::from_config(&Config::from_json_str(&v.to_string()).unwrap(), None).unwrap();
        let route = |host: &str| {
            router
                .route(&MatchContext {
                    inbound: "in".to_string(),
                    network: Network::Tcp,
                    source_ip: None,
                    target: TargetAddr::from_host_port(host, 443),
                    protocol: None,
                    sniffed_domain: None,
                    client: None,
                })
                .outbound
        };
        assert_eq!(route("or.test"), "or");
        assert_eq!(route("a.test"), "inv");
    }

    #[test]
    fn dotted_suffixes_match_only_subdomains() {
        let cfg = Config::from_json_str(
            r#"{"outbounds":[{"type":"direct","tag":"direct"},{"type":"block","tag":"block"},{"type":"direct","tag":"set"}],
            "route":{"rule_set":[{"type":"inline","tag":"s","rules":[{"domain_suffix":[".inl.test"]}]}],
            "rules":[{"domain_suffix":[".strict.test"],"outbound":"block"},{"rule_set":["s"],"outbound":"set"},
            {"domain_suffix":["plain.test"],"outbound":"block"}],"final":"direct"}}"#,
        )
        .unwrap();
        let router = Router::from_config(&cfg, None).unwrap();
        let route = |host: &str| {
            router
                .route(&MatchContext {
                    inbound: "in".to_string(),
                    network: Network::Tcp,
                    source_ip: None,
                    target: TargetAddr::from_host_port(host, 443),
                    protocol: None,
                    sniffed_domain: None,
                    client: None,
                })
                .outbound
        };
        assert_eq!(route("strict.test"), "direct");
        assert_eq!(route("a.strict.test"), "block");
        assert_eq!(route("inl.test"), "direct");
        assert_eq!(route("a.inl.test"), "set");
        assert_eq!(route("plain.test"), "block");
        assert_eq!(route("b.plain.test"), "block");
    }

    #[test]
    fn unknown_rule_set_tags_fail_the_config() {
        let err = |rules: &str| {
            let cfg = Config::from_json_str(&format!(
                r#"{{"outbounds":[{{"type":"direct","tag":"direct"}}],"route":{{
                    "rule_set":[{{"type":"inline","tag":"known","rules":[{{"domain":["a.test"]}}]}}],
                    "rules":{rules}}}}}"#
            ))
            .unwrap();
            Router::from_config(&cfg, None)
                .err()
                .map(|e| format!("{e:#}"))
        };
        assert_eq!(err(r#"[{"rule_set":["known"],"outbound":"direct"}]"#), None);
        assert_eq!(
            err(r#"[{"domain":["x"],"outbound":"direct"},{"rule_set":["typo"],"invert":true,"outbound":"direct"}]"#)
                .as_deref(),
            Some("initialize rule[1]: rule-set not found: typo")
        );
        assert_eq!(
            err(r#"[{"type":"logical","mode":"or","rules":[{"rule_set":["known"]},{"rule_set":["nested"]}],"outbound":"direct"}]"#)
                .as_deref(),
            Some("initialize rule[0]: rule-set not found: nested")
        );
    }

    #[test]
    fn routes_logical_regex_private_ip_version_and_skips_modifiers() {
        let raw = r#"{
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {"type": "direct", "tag": "lan"},
                {"type": "block", "tag": "block"}
            ],
            "route": {
                "rules": [
                    {"action": "sniff", "inbound": ["in-1"]},
                    {"action": "route-options", "network": "udp"},
                    {
                        "type": "logical",
                        "mode": "or",
                        "rules": [
                            {"protocol": "dns"},
                            {"port": [53]}
                        ],
                        "action": "hijack-dns"
                    },
                    {"action": "reject", "inbound": ["in-1"], "ip_version": 6},
                    {"domain_regex": ["^[^.]+$"], "outbound": "lan"},
                    {"ip_is_private": true, "outbound": "lan"}
                ],
                "final": "direct"
            }
        }"#;
        let cfg = Config::from_json_str(raw).unwrap();
        let router = Router::from_config(&cfg, None).unwrap();

        // 1. Modifier rules (`sniff`, `route-options`) must NOT short-circuit to `direct`
        let dns_port = router.route(&MatchContext {
            inbound: "in-1".to_string(),
            network: Network::Udp,
            source_ip: None,
            target: TargetAddr::from_host_port("8.8.8.8", 53),
            protocol: None,
            sniffed_domain: None,
            client: None,
        });
        assert_eq!(dns_port.action, RouteAction::HijackDns);

        // 2. IPv6 rejected by `ip_version: 6`
        let v6_dec = router.route(&MatchContext {
            inbound: "in-1".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::from_host_port("2606:4700::1111", 443),
            protocol: None,
            sniffed_domain: None,
            client: None,
        });
        assert_eq!(v6_dec.action, RouteAction::Reject);

        // 3. Single-label hostname matched by `domain_regex: ["^[^.]+$"]`
        let single_label = router.route(&MatchContext {
            inbound: "in-1".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::from_host_port("keenetic", 80),
            protocol: None,
            sniffed_domain: None,
            client: None,
        });
        assert_eq!(single_label.outbound, "lan");

        // 4. Private IPv4 matched by `ip_is_private: true`
        let priv_dec = router.route(&MatchContext {
            inbound: "in-1".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::from_host_port("192.168.90.1", 80),
            protocol: None,
            sniffed_domain: None,
            client: None,
        });
        assert_eq!(priv_dec.outbound, "lan");

        // 5. Public IPv4 falls through to `final`
        let pub_dec = router.route(&MatchContext {
            inbound: "in-1".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::from_host_port("1.1.1.1", 443),
            protocol: None,
            sniffed_domain: None,
            client: None,
        });
        assert_eq!(pub_dec.outbound, "direct");

        // 6. IPv4-mapped IPv6 `::ffff:1.1.1.1` must be treated as IPv4 (NOT rejected by ip_version: 6)
        let mapped_dec = router.route(&MatchContext {
            inbound: "in-1".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::from_host_port("::ffff:1.1.1.1", 443),
            protocol: None,
            sniffed_domain: None,
            client: None,
        });
        assert_eq!(mapped_dec.action, RouteAction::Route);
        assert_eq!(mapped_dec.outbound, "direct");

        // 7. FakeIPv6 (`fc00::/18`) must NOT match `ip_is_private: true` (no VPN bypass),
        // and IPv4-mapped FakeIP (`::ffff:198.18.x.x`) must still reverse-resolve its domain.
        let pool = Arc::new(
            FakeIpPool::from_config(&FakeIpConfig {
                enabled: true,
                inet4_range: "198.18.0.0/15".to_string(),
                inet6_range: "fc00::/18".to_string(),
            })
            .unwrap(),
        );
        let raw_fip = r#"{
            "outbounds": [
                {"type": "direct", "tag": "lan"},
                {"type": "direct", "tag": "proxy"}
            ],
            "route": {
                "rules": [
                    {"ip_is_private": true, "outbound": "lan"},
                    {"domain_suffix": [".public.test"], "outbound": "proxy"}
                ],
                "final": "lan"
            }
        }"#;
        let fip_router = Router::from_config(
            &Config::from_json_str(raw_fip).unwrap(),
            Some(Arc::clone(&pool)),
        )
        .unwrap();
        let fake_v6 = pool.allocate_v6("app.public.test");
        let fip_v6_dec = fip_router.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::Ip(std::net::SocketAddr::new(IpAddr::V6(fake_v6), 443)),
            protocol: None,
            sniffed_domain: None,
            client: None,
        });
        assert_eq!(fip_v6_dec.outbound, "proxy");
        assert_eq!(
            fip_v6_dec.resolved_domain.as_deref(),
            Some("app.public.test")
        );

        let fake_v4 = pool.allocate_v4("v4.public.test");
        let mapped_fake_v4 = fake_v4.to_ipv6_mapped();
        let fip_v4_mapped_dec = fip_router.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::Ip(std::net::SocketAddr::new(IpAddr::V6(mapped_fake_v4), 443)),
            protocol: None,
            sniffed_domain: None,
            client: None,
        });
        assert_eq!(fip_v4_mapped_dec.outbound, "proxy");
        assert_eq!(
            fip_v4_mapped_dec.resolved_domain.as_deref(),
            Some("v4.public.test")
        );

        // Stale/evicted FakeIPv6 (`fc00::dead` inside `fc00::/18`) with sniffed domain
        // must STILL bypass `ip_is_private: true` and match domain rules.
        let stale_fake_v6: std::net::Ipv6Addr = "fc00::dead".parse().unwrap();
        let stale_dec = fip_router.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::Ip(std::net::SocketAddr::new(IpAddr::V6(stale_fake_v6), 443)),
            protocol: Some("tls".to_string()),
            sniffed_domain: Some("evicted.public.test".to_string()),
            client: None,
        });
        assert_eq!(stale_dec.outbound, "proxy");

        // 8. Reject unknown rule_type, non-logical rule with `rules`, and logical rule with leaf fields
        let bad_type = Config::from_json_str(
            r#"{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rules":[{"type":"logcial","outbound":"direct"}]}}"#,
        )
        .unwrap();
        assert!(Router::from_config(&bad_type, None).is_err());

        let bad_nested = Config::from_json_str(
            r#"{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rules":[{"mode":"or","rules":[{"port":[53]}],"outbound":"direct"}]}}"#,
        )
        .unwrap();
        assert!(Router::from_config(&bad_nested, None).is_err());

        let bad_logical_leaf = Config::from_json_str(
            r#"{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rules":[{"type":"logical","mode":"and","domain":["a.test"],"rules":[{"port":[443]}],"outbound":"direct"}]}}"#,
        )
        .unwrap();
        assert!(Router::from_config(&bad_logical_leaf, None).is_err());
    }

    #[test]
    fn an_inverted_inline_rule_set_matches_until_a_domain_is_known() {
        // 3. Non-inverted rule referencing inline rule_set with inverted domain rule MUST match
        //    on unsniffed IP traffic AND set needs_sniff=true, then flip to final when domain matches .ru
        let cfg3 = Config::from_json_str(
            r#"{
                "outbounds": [
                    {"type": "direct", "tag": "direct"},
                    {"type": "direct", "tag": "proxy"}
                ],
                "route": {
                    "rule_set": [{
                        "tag": "not-ru",
                        "type": "inline",
                        "rules": [{"domain_suffix": ["ru"], "invert": true}]
                    }],
                    "rules": [{"rule_set": ["not-ru"], "outbound": "proxy"}],
                    "final": "direct"
                }
            }"#,
        )
        .unwrap();
        let r3 = Router::from_config(&cfg3, None).unwrap();
        let d3 = r3.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::Ip("1.1.1.1:443".parse().unwrap()),
            protocol: None,
            sniffed_domain: None,
            client: None,
        });
        assert_eq!(d3.outbound, "proxy");
        assert_eq!(d3.rule_name, "RuleSet");
        let d3_ru = r3.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::Ip("1.1.1.1:443".parse().unwrap()),
            protocol: None,
            sniffed_domain: Some("ya.ru".to_string()),
            client: None,
        });
        assert_eq!(
            d3_ru.outbound, "direct",
            "inverted inline rule_set must stop matching once sniffed domain is ya.ru"
        );
    }

    #[test]
    fn autolist_runtime_routing_respects_hijack_reject_and_fakeip() {
        use crate::autolist::DpiFailureKind;

        let raw = r#"{
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {"type": "block", "tag": "block"},
                {"type": "selector", "tag": "vpn-main", "outbounds": ["direct"]}
            ],
            "route": {
                "rules": [
                    {"protocol": ["dns"], "action": "hijack-dns"},
                    {"network": ["udp"], "protocol": ["quic"], "action": "reject"},
                    {"domain_suffix": [".ads.blocked.example.com"], "outbound": "block"},
                    {"domain_suffix": [".ru"], "outbound": "direct"}
                ],
                "final": "direct"
            }
        }"#;
        let cfg = Config::from_json_str(raw).unwrap();
        let pool = Arc::new(
            FakeIpPool::from_config(&FakeIpConfig {
                enabled: true,
                inet4_range: "198.18.0.0/15".to_string(),
                inet6_range: "fc00::/18".to_string(),
            })
            .unwrap(),
        );
        let router = Arc::new(Router::from_config(&cfg, Some(Arc::clone(&pool))).unwrap());
        assert_eq!(router.autolist().target_outbound(), "vpn-main");

        // Before autolist promotion: unsniffed TCP to public IP does NOT need sniff for autolist
        // (note: static `.ru` rule sets needs_sniff=true here, so verify separately below).
        let before = router.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::Domain("blocked.example.com".to_string(), 443),
            protocol: None,
            sniffed_domain: None,
            client: None,
        });
        assert_eq!(before.outbound, "direct");
        assert_eq!(before.rule_name, "Match");

        // Promote via DPI failures -> IMMEDIATELY routes through vpn-main without restart
        let autolist = router.autolist();
        for _ in 0..3 {
            autolist.record_failure(
                Some("blocked.example.com"),
                Some("93.184.216.34".parse().unwrap()),
                DpiFailureKind::TcpRstAfterClientHello,
            );
        }
        let after = router.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::Domain("sub.blocked.example.com".to_string(), 443),
            protocol: None,
            sniffed_domain: None,
            client: None,
        });
        assert_eq!(after.outbound, "vpn-main");
        assert_eq!(after.rule_name, "Autolist");
        assert_eq!(after.rule_payload, "blocked.example.com");

        // FakeIP reverse-resolved domain also hits autolist and preserves resolved_domain
        let fip = pool.allocate_v4("cdn.blocked.example.com");
        let fip_dec = router.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::Ip(std::net::SocketAddr::new(IpAddr::V4(fip), 443)),
            protocol: None,
            sniffed_domain: None,
            client: None,
        });
        assert_eq!(fip_dec.outbound, "vpn-main");
        assert_eq!(fip_dec.rule_name, "Autolist");
        assert_eq!(
            fip_dec.resolved_domain.as_deref(),
            Some("cdn.blocked.example.com")
        );

        // Static HijackDns & Reject rules STILL take precedence over Autolist!
        let quic_dec = router.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Udp,
            source_ip: None,
            target: TargetAddr::Domain("blocked.example.com".to_string(), 443),
            protocol: Some("quic".to_string()),
            sniffed_domain: None,
            client: None,
        });
        assert_eq!(quic_dec.action, RouteAction::Reject);

        let dns_dec = router.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Udp,
            source_ip: None,
            target: TargetAddr::Domain("blocked.example.com".to_string(), 53),
            protocol: Some("dns".to_string()),
            sniffed_domain: None,
            client: None,
        });
        assert_eq!(dns_dec.action, RouteAction::HijackDns);

        // Explicit static `"type": "block"` outbound rule STILL takes precedence over Autolist!
        let block_sub = router.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::Domain("tracker.ads.blocked.example.com".to_string(), 443),
            protocol: None,
            sniffed_domain: None,
            client: None,
        });
        assert_eq!(block_sub.outbound, "block");
        assert_eq!(block_sub.rule_name, "DomainSuffix");

        // Manual add of a `.ru` domain overrides static direct rule immediately
        autolist.add_domain("special.ru", Some(600), None).unwrap();
        let ru_dec = router.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::Domain("special.ru".to_string(), 443),
            protocol: None,
            sniffed_domain: None,
            client: None,
        });
        assert_eq!(ru_dec.outbound, "vpn-main");
        assert_eq!(ru_dec.rule_name, "Autolist");

        // Legacy `"type": "dns"` outbound (DirectOutbound) must NOT be chosen over real proxy/endpoint
        let dns_cfg = Config::from_json_str(
            r#"{
                "outbounds": [
                    {"type": "direct", "tag": "direct"},
                    {"type": "block", "tag": "block"},
                    {"type": "dns", "tag": "dns-out"}
                ],
                "endpoints": [
                    {"type": "masque", "tag": "warp-h3", "endpoint_v4": "162.159.198.1", "ipv4": "172.16.0.2"}
                ],
                "route": {"final": "direct"}
            }"#,
        )
        .unwrap();
        let r_dns = Router::from_config(&dns_cfg, None).unwrap();
        assert_eq!(r_dns.autolist().target_outbound(), "warp-h3");
    }

    fn sniff_router(rules: &str) -> Result<Router> {
        let raw = format!(
            r#"{{"outbounds":[{{"type":"direct","tag":"direct"}},{{"type":"direct","tag":"a"}},{{"type":"direct","tag":"b"}}],
            "route":{{"rules":{rules},"final":"direct"}}}}"#
        );
        Router::from_config(&Config::from_json_str(&raw).unwrap(), None)
    }

    fn tcp_ctx(inbound: &str, protocol: Option<&str>, domain: Option<&str>) -> MatchContext {
        MatchContext {
            inbound: inbound.to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::from_host_port("93.184.216.34", 443),
            protocol: protocol.map(str::to_string),
            sniffed_domain: domain.map(str::to_string),
            client: None,
        }
    }

    fn udp_ctx(port: u16, protocol: Option<&str>) -> MatchContext {
        MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Udp,
            source_ip: None,
            target: TargetAddr::from_host_port("93.184.216.34", port),
            protocol: protocol.map(str::to_string),
            sniffed_domain: None,
            client: None,
        }
    }

    fn secs(n: u64) -> Option<Duration> {
        Some(Duration::from_secs(n))
    }

    #[test]
    fn a_client_rule_matches_only_the_named_clients() {
        let r = sniff_router(
            r#"[{"client":["chromium","OpenSSH_9.6"],"outbound":"a"},
                {"client":"firefox","network":"tcp","outbound":"b"}]"#,
        )
        .unwrap();
        let with = |client: Option<&str>, network| {
            let ctx = MatchContext {
                network,
                client: client.map(str::to_string),
                ..udp_ctx(443, Some("quic"))
            };
            r.route(&ctx).outbound
        };
        assert_eq!(with(None, Network::Udp), "direct");
        assert_eq!(with(Some("chromium"), Network::Udp), "a");
        assert_eq!(with(Some("OpenSSH_9.6"), Network::Tcp), "a");
        assert_eq!(with(Some("Chromium"), Network::Udp), "direct");
        assert_eq!(with(Some("firefox"), Network::Udp), "direct");
        assert_eq!(with(Some("firefox"), Network::Tcp), "b");
    }

    #[test]
    fn udp_flows_get_the_reference_protocol_timeouts() {
        let r = sniff_router("[]").unwrap();
        for (port, proto, want) in [
            (5000, Some("dns"), secs(10)),
            (5000, Some("ntp"), secs(10)),
            (5000, Some("stun"), secs(10)),
            (5000, Some("quic"), secs(30)),
            (5000, Some("dtls"), secs(30)),
            (5000, Some("bittorrent"), None),
            (53, None, secs(10)),
            (123, None, secs(10)),
            (3478, None, secs(10)),
            (443, None, secs(30)),
            (443, Some("dns"), secs(10)),
            (8080, None, None),
        ] {
            assert_eq!(
                r.route(&udp_ctx(port, proto)).udp_timeout,
                want,
                "{port} {proto:?}"
            );
        }
        let tcp = MatchContext {
            network: Network::Tcp,
            ..udp_ctx(53, None)
        };
        assert_eq!(r.route(&tcp).udp_timeout, None);
    }

    #[test]
    fn route_options_udp_timeout_overrides_and_the_last_match_wins() {
        let r = sniff_router(
            r#"[{"action":"route-options","network":"udp","udp_timeout":"10m"},
                {"action":"route-options","port":[9999],"udp_timeout":"1m"},
                {"action":"route-options","network":"tcp","udp_timeout":"7s"}]"#,
        )
        .unwrap();
        assert_eq!(r.route(&udp_ctx(53, Some("dns"))).udp_timeout, secs(600));
        assert_eq!(r.route(&udp_ctx(9999, None)).udp_timeout, secs(60));
    }

    #[test]
    fn a_route_rule_may_carry_its_own_udp_timeout() {
        let r = sniff_router(
            r#"[{"action":"route-options","udp_timeout":"10m"},
                {"port":[5000],"outbound":"a","udp_timeout":"2m"},
                {"port":[5001],"outbound":"a"}]"#,
        )
        .unwrap();
        assert_eq!(r.route(&udp_ctx(5000, None)).udp_timeout, secs(120));
        assert_eq!(r.route(&udp_ctx(5001, None)).udp_timeout, secs(600));
    }

    #[test]
    fn route_options_before_a_sniff_pause_survive_the_resume() {
        let r = sniff_router(
            r#"[{"action":"route-options","network":"udp","udp_timeout":"10m"},
                {"action":"sniff"},{"protocol":"dns","outbound":"a"}]"#,
        )
        .unwrap();
        let RouteStep::Sniff(req) = r.route_from(&udp_ctx(5000, None), Resume::default()) else {
            panic!("expected sniff");
        };
        let d = done(r.route_from(&udp_ctx(5000, Some("dns")), req.resume));
        assert_eq!((d.outbound.as_str(), d.udp_timeout), ("a", secs(600)));
    }

    #[test]
    fn a_bad_udp_timeout_is_refused() {
        assert!(sniff_router(r#"[{"action":"route-options","udp_timeout":"soon"}]"#).is_err());
    }

    fn done(step: RouteStep) -> RouteDecision {
        match step {
            RouteStep::Done(d) => d,
            RouteStep::Sniff(s) => panic!("expected a decision, got sniff {s:?}"),
        }
    }

    #[test]
    fn a_sniff_rule_pauses_routing_and_resumes_after_it() {
        let router = sniff_router(
            r#"[{"inbound":["x"],"outbound":"a"},
                {"action":"sniff"},
                {"protocol":"tls","domain_suffix":["example.com"],"outbound":"b"}]"#,
        )
        .unwrap();
        assert_eq!(
            done(router.route_from(&tcp_ctx("x", None, None), Resume::default())).outbound,
            "a"
        );
        let RouteStep::Sniff(req) = router.route_from(&tcp_ctx("y", None, None), Resume::default())
        else {
            panic!("expected sniff");
        };
        assert_eq!(req.resume.index, 2);
        assert!(req.sniffers.is_empty());
        assert_eq!(req.timeout, None);
        let sniffed = tcp_ctx("y", Some("tls"), Some("www.example.com"));
        assert_eq!(done(router.route_from(&sniffed, req.resume)).outbound, "b");
        let nothing = tcp_ctx("y", None, None);
        assert_eq!(
            done(router.route_from(&nothing, req.resume)).outbound,
            "direct"
        );
    }

    #[test]
    fn rules_before_the_sniff_rule_do_not_see_the_sniffed_protocol() {
        let router = sniff_router(
            r#"[{"protocol":"tls","outbound":"a"},{"action":"sniff"},{"protocol":"tls","outbound":"b"}]"#,
        )
        .unwrap();
        let RouteStep::Sniff(req) = router.route_from(&tcp_ctx("y", None, None), Resume::default())
        else {
            panic!("expected sniff");
        };
        let sniffed = tcp_ctx("y", Some("tls"), Some("www.example.com"));
        assert_eq!(done(router.route_from(&sniffed, req.resume)).outbound, "b");
    }

    #[test]
    fn a_flow_with_a_protocol_already_known_skips_further_sniffing() {
        let router = sniff_router(
            r#"[{"action":"sniff"},{"action":"sniff"},{"protocol":"http","outbound":"a"}]"#,
        )
        .unwrap();
        let RouteStep::Sniff(req) = router.route_from(&tcp_ctx("y", None, None), Resume::default())
        else {
            panic!("expected sniff");
        };
        assert_eq!(req.resume.index, 1);
        let sniffed = tcp_ctx("y", Some("http"), Some("example.com"));
        assert_eq!(done(router.route_from(&sniffed, req.resume)).outbound, "a");
    }

    #[test]
    fn the_sniffer_list_and_timeout_are_carried_to_the_caller() {
        let router = sniff_router(
            r#"[{"action":"sniff","network":"tcp","sniffer":["tls","bittorrent"],"timeout":"1s"}]"#,
        )
        .unwrap();
        let RouteStep::Sniff(req) = router.route_from(&tcp_ctx("y", None, None), Resume::default())
        else {
            panic!("expected sniff");
        };
        assert_eq!(req.sniffers, vec![Sniffer::Tls, Sniffer::BitTorrent]);
        assert_eq!(req.timeout, Some(Duration::from_secs(1)));
        let mut udp = tcp_ctx("y", None, None);
        udp.network = Network::Udp;
        assert_eq!(
            done(router.route_from(&udp, Resume::default())).outbound,
            "direct"
        );
    }

    #[test]
    fn an_unknown_sniffer_name_is_refused() {
        let err = sniff_router(r#"[{"action":"sniff","sniffer":["tls","bogus"]}]"#)
            .err()
            .unwrap();
        assert!(
            format!("{err:#}").contains("unknown sniffer: bogus"),
            "{err:#}"
        );
    }

    #[test]
    fn plain_route_steps_over_sniff_rules() {
        let router =
            sniff_router(r#"[{"action":"sniff"},{"inbound":["y"],"outbound":"a"}]"#).unwrap();
        assert_eq!(router.route(&tcp_ctx("y", None, None)).outbound, "a");
    }
}
