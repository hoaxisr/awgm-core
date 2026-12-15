use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, RwLock};

use anyhow::{Context, Result, bail};
use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use ipnet::IpNet;
use serde::Deserialize;
use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};

use awgm_proto::config::{InlineRuleSetEntry, PortOrVec, RuleSetConfig, StringOrVec};

#[cfg(target_pointer_width = "64")]
const MAX_SRS_UNCOMPRESSED_BYTES: u64 = 16 * 1024 * 1024; // 16 MiB cap against zlib bombs
#[cfg(not(target_pointer_width = "64"))]
const MAX_SRS_UNCOMPRESSED_BYTES: u64 = 8 * 1024 * 1024; // 8 MiB cap on 32-bit routers
#[cfg(target_pointer_width = "64")]
const MAX_SRS_ITEMS: usize = 500_000;
#[cfg(not(target_pointer_width = "64"))]
const MAX_SRS_ITEMS: usize = 200_000;
const MAX_RULESET_RULES: usize = 65_536;
#[cfg(target_pointer_width = "64")]
const MAX_SRS_IP_CIDRS: usize = 500_000;
#[cfg(not(target_pointer_width = "64"))]
const MAX_SRS_IP_CIDRS: usize = 131_072;
#[cfg(target_pointer_width = "64")]
const MAX_SRS_TRIE_LABELS: usize = 2_000_000;
#[cfg(not(target_pointer_width = "64"))]
const MAX_SRS_TRIE_LABELS: usize = 600_000;
#[cfg(target_pointer_width = "64")]
const MAX_SRS_TRIE_NODES: usize = 1_000_000;
#[cfg(not(target_pointer_width = "64"))]
const MAX_SRS_TRIE_NODES: usize = 300_000;
const MAX_SRS_DEPTH: usize = 16;
const MAX_SRS_DOMAIN_BYTES: usize = 253;
const MAX_RULE_REGEX_SIZE: usize = 64 * 1024;
#[cfg(target_pointer_width = "64")]
const MAX_RULESET_REGEX_COUNT: usize = 512;
#[cfg(not(target_pointer_width = "64"))]
const MAX_RULESET_REGEX_COUNT: usize = 128;
#[cfg(target_pointer_width = "64")]
const MAX_RULESET_STRING_BYTES: usize = 32 * 1024 * 1024;
#[cfg(not(target_pointer_width = "64"))]
const MAX_RULESET_STRING_BYTES: usize = 12 * 1024 * 1024;
const STRING_ENTRY_OVERHEAD_BYTES: usize = 24;

#[derive(Default)]
struct RuleSetBudget {
    total_rules: usize,
    total_cidrs: usize,
    total_items: usize,
    total_string_bytes: usize,
    total_regexes: usize,
}

impl RuleSetBudget {
    fn charge_rule(&mut self) -> Result<()> {
        self.total_rules = self.total_rules.saturating_add(1);
        if self.total_rules > MAX_RULESET_RULES {
            bail!("rule-set rule count exceeds {MAX_RULESET_RULES} limit");
        }
        self.charge_item(128)
    }

    fn charge_item(&mut self, approx_bytes: usize) -> Result<()> {
        self.total_items = self.total_items.saturating_add(1);
        if self.total_items > MAX_SRS_ITEMS {
            bail!("rule-set item count exceeds {MAX_SRS_ITEMS} limit");
        }
        self.charge_bytes(approx_bytes.max(8))
    }

    fn charge_bytes(&mut self, bytes: usize) -> Result<()> {
        self.total_string_bytes = self.total_string_bytes.saturating_add(bytes);
        if self.total_string_bytes > MAX_RULESET_STRING_BYTES {
            bail!(
                "rule-set memory budget exceeds {} MiB limit",
                MAX_RULESET_STRING_BYTES / (1024 * 1024)
            );
        }
        Ok(())
    }

    fn charge_string(&mut self, bytes: usize) -> Result<()> {
        self.charge_item(bytes.saturating_add(STRING_ENTRY_OVERHEAD_BYTES))
    }

    fn charge_json_value(&mut self, payload_bytes: usize) -> Result<()> {
        self.charge_item(payload_bytes.saturating_add(std::mem::size_of::<serde_json::Value>()))
    }

    fn charge_cidr(&mut self) -> Result<()> {
        self.total_cidrs = self.total_cidrs.saturating_add(1);
        if self.total_cidrs > MAX_SRS_IP_CIDRS {
            bail!("rule-set CIDR count exceeds {MAX_SRS_IP_CIDRS} limit");
        }
        self.charge_item(std::mem::size_of::<IpNet>())
    }

    fn charge_regex(&mut self) -> Result<()> {
        self.total_regexes = self.total_regexes.saturating_add(1);
        if self.total_regexes > MAX_RULESET_REGEX_COUNT {
            bail!("rule-set regex count exceeds {MAX_RULESET_REGEX_COUNT} limit");
        }
        self.charge_bytes(MAX_RULE_REGEX_SIZE)
    }
}

fn read_ruleset_file_bounded(path: &str) -> std::io::Result<Vec<u8>> {
    let file = fs::File::open(path)?;
    let mut limited = file.take(MAX_SRS_UNCOMPRESSED_BYTES + 1);
    let mut bytes = Vec::new();
    limited.read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_SRS_UNCOMPRESSED_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "rule-set file exceeds {} MiB limit",
                MAX_SRS_UNCOMPRESSED_BYTES / (1024 * 1024)
            ),
        ));
    }
    Ok(bytes)
}

pub type RuleSetMap = Arc<RwLock<HashMap<String, RuleSetData>>>;

/// Compact sorted, merged, disjoint IPv4/IPv6 range set.
///
/// Stores IPv4 ranges as `(u32, u32)` (8 bytes/entry vs 24–32 bytes for `IpNet`) and IPv6
/// ranges as `(u128, u128)` with `O(log N)` binary-search lookup and lossless canonical CIDR
/// decomposition for `rule-set decompile`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IpRangeSet {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
    sorted: bool,
}

impl IpRangeSet {
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }

    pub fn push_net(&mut self, net: IpNet) {
        match normalize_ip_net(net) {
            IpNet::V4(v4) => {
                self.v4
                    .push((u32::from(v4.network()), u32::from(v4.broadcast())));
            }
            IpNet::V6(v6) => {
                self.v6
                    .push((u128::from(v6.network()), u128::from(v6.broadcast())));
            }
        }
        self.sorted = false;
    }

    pub fn push_range(&mut self, from: IpAddr, to: IpAddr) -> Result<()> {
        const V4_MAPPED_SUPER95_LO: u128 = 0x0000_0000_0000_0000_0000_fffe_0000_0000;
        const V4_MAPPED_LO: u128 = 0x0000_0000_0000_0000_0000_ffff_0000_0000;
        const V4_MAPPED_HI: u128 = 0x0000_0000_0000_0000_0000_ffff_ffff_ffff;
        match (from, to) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                let start = u32::from(a);
                let end = u32::from(b);
                if start > end {
                    bail!("invalid SRS IPv4 range: start {a} > end {b}");
                }
                self.v4.push((start, end));
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                let start = u128::from(a);
                let end = u128::from(b);
                if start > end {
                    bail!("invalid SRS IPv6 range: start {a} > end {b}");
                }
                // Any range intersecting `::ffff:0:0/96` without covering its aligned `/95`
                // supernet (`::fffe:0:0/95`) decomposes into `/96+` sub-CIDRs inside
                // `::ffff:0:0/96`, which normalize to IPv4 (while `::/0`, `::/64`, and
                // `::fffe:0:0/95` stay pure IPv6).
                if start <= V4_MAPPED_HI
                    && end >= V4_MAPPED_LO
                    && !(start <= V4_MAPPED_SUPER95_LO && end >= V4_MAPPED_HI)
                {
                    if start < V4_MAPPED_LO {
                        self.v6.push((start, V4_MAPPED_LO - 1));
                    }
                    let v4_lo = (start.max(V4_MAPPED_LO) - V4_MAPPED_LO) as u32;
                    let v4_hi = (end.min(V4_MAPPED_HI) - V4_MAPPED_LO) as u32;
                    self.v4.push((v4_lo, v4_hi));
                    if end > V4_MAPPED_HI {
                        self.v6.push((V4_MAPPED_HI + 1, end));
                    }
                } else {
                    self.v6.push((start, end));
                }
            }
            _ => bail!("mismatched IP address families in SRS range: {from}..={to}"),
        }
        self.sorted = false;
        Ok(())
    }

    /// Sorts and merges overlapping or adjacent intervals, then releases spare Vec capacity.
    pub fn finalize(&mut self) {
        if self.v4.len() > 1 {
            self.v4.sort_unstable();
            let mut w = 0usize;
            for r in 1..self.v4.len() {
                let (lo, hi) = self.v4[r];
                let prev_hi = self.v4[w].1;
                if lo <= prev_hi || (prev_hi != u32::MAX && lo == prev_hi + 1) {
                    if hi > prev_hi {
                        self.v4[w].1 = hi;
                    }
                } else {
                    w += 1;
                    self.v4[w] = (lo, hi);
                }
            }
            self.v4.truncate(w + 1);
        }
        if self.v6.len() > 1 {
            self.v6.sort_unstable();
            let mut w = 0usize;
            for r in 1..self.v6.len() {
                let (lo, hi) = self.v6[r];
                let prev_hi = self.v6[w].1;
                if lo <= prev_hi || (prev_hi != u128::MAX && lo == prev_hi + 1) {
                    if hi > prev_hi {
                        self.v6[w].1 = hi;
                    }
                } else {
                    w += 1;
                    self.v6[w] = (lo, hi);
                }
            }
            self.v6.truncate(w + 1);
        }
        self.v4.shrink_to_fit();
        self.v6.shrink_to_fit();
        self.sorted = true;
    }

    #[inline]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match crate::autolist::unwrap_v4_mapped(ip) {
            IpAddr::V4(v4) => {
                if self.v4.is_empty() {
                    return false;
                }
                let x = u32::from(v4);
                if self.sorted {
                    let idx = self.v4.partition_point(|&(lo, _)| lo <= x);
                    idx > 0 && x <= self.v4[idx - 1].1
                } else {
                    self.v4.iter().any(|&(lo, hi)| x >= lo && x <= hi)
                }
            }
            IpAddr::V6(v6) => {
                if self.v6.is_empty() {
                    return false;
                }
                let x = u128::from(v6);
                if self.sorted {
                    let idx = self.v6.partition_point(|&(lo, _)| lo <= x);
                    idx > 0 && x <= self.v6[idx - 1].1
                } else {
                    self.v6.iter().any(|&(lo, hi)| x >= lo && x <= hi)
                }
            }
        }
    }

    /// Decomposes all stored IPv4 and IPv6 ranges back into minimal canonical `IpNet` CIDRs.
    pub fn to_cidrs(&self) -> Vec<IpNet> {
        let scratch;
        let canonical = if self.sorted || (self.v4.len() <= 1 && self.v6.len() <= 1) {
            self
        } else {
            let mut c = self.clone();
            c.finalize();
            scratch = c;
            &scratch
        };
        let mut out = Vec::with_capacity(canonical.len());
        canonical.emit_cidrs_into(&mut out, None).unwrap();
        out
    }

    /// Like [`Self::to_cidrs`], but charges each emitted CIDR against `budget` so decompiling
    /// a crafted non-aligned range-expansion `.srs` fails closed before exhausting router RAM.
    fn to_cidrs_bounded(&self, budget: &mut RuleSetBudget) -> Result<Vec<IpNet>> {
        let scratch;
        let canonical = if self.sorted || (self.v4.len() <= 1 && self.v6.len() <= 1) {
            self
        } else {
            let mut c = self.clone();
            c.finalize();
            scratch = c;
            &scratch
        };
        let mut out = Vec::with_capacity(canonical.len().min(4096));
        canonical.emit_cidrs_into(&mut out, Some(budget))?;
        Ok(out)
    }

    fn emit_cidrs_into(
        &self,
        out: &mut Vec<IpNet>,
        mut budget: Option<&mut RuleSetBudget>,
    ) -> Result<()> {
        for &(mut start, end) in &self.v4 {
            while start <= end {
                let mut max_bits = start.trailing_zeros().min(32);
                while max_bits > 0 {
                    let size = 1u64 << max_bits;
                    if (start as u64) + size - 1 <= end as u64 {
                        break;
                    }
                    max_bits -= 1;
                }
                let prefix = (32 - max_bits) as u8;
                if let Ok(net) = ipnet::Ipv4Net::new(Ipv4Addr::from(start), prefix) {
                    if let Some(b) = budget.as_deref_mut() {
                        b.charge_cidr()?;
                    }
                    out.push(IpNet::V4(net));
                }
                let step = 1u64 << max_bits;
                if (start as u64) + step > u32::MAX as u64 {
                    break;
                }
                start = ((start as u64) + step) as u32;
            }
        }
        for &(mut start, end) in &self.v6 {
            while start <= end {
                if start == 0 && end == u128::MAX {
                    if let Ok(net) = ipnet::Ipv6Net::new(Ipv6Addr::UNSPECIFIED, 0) {
                        if let Some(b) = budget.as_deref_mut() {
                            b.charge_cidr()?;
                        }
                        out.push(IpNet::V6(net));
                    }
                    break;
                }
                let mut max_bits = start.trailing_zeros().min(127);
                while max_bits > 0 {
                    let size_minus_1 = (1u128 << max_bits) - 1;
                    if start.checked_add(size_minus_1).is_some_and(|hi| hi <= end) {
                        break;
                    }
                    max_bits -= 1;
                }
                let prefix = (128 - max_bits) as u8;
                if let Ok(net) = ipnet::Ipv6Net::new(Ipv6Addr::from(start), prefix) {
                    if let Some(b) = budget.as_deref_mut() {
                        b.charge_cidr()?;
                    }
                    out.push(IpNet::V6(net));
                }
                let step = 1u128 << max_bits;
                let Some(next) = start.checked_add(step) else {
                    break;
                };
                start = next;
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default)]
pub struct DefaultRuleSet {
    pub domains: HashSet<String>,
    pub domain_suffixes: HashSet<String>,
    /// Strict subdomain-only suffixes (`\r.foo` from sing-box `domain.Matcher`, matching `*.foo`
    /// but not bare `foo`).
    pub domain_subdomains: HashSet<String>,
    pub domain_keywords: Vec<String>,
    pub domain_regexes: Vec<String>,
    compiled_regexes: Vec<regex_lite::Regex>,
    pub ip_cidrs: IpRangeSet,
    pub ports: HashSet<u16>,
    pub port_ranges: Vec<(u16, u16)>,
    pub invert: bool,
    /// Set when a non-inverted SRS default rule contained an unsupported AND-constraint
    /// (e.g., `network`, `source_ip_cidr`, `process_name`) so it fails closed instead of widening.
    pub unsatisfiable: bool,
    /// Preserves non-runtime-matched AND-constraint fields (e.g. `network`, `source_ip_cidr`,
    /// `default_interface_address`) verbatim for lossless `rule-set decompile` so mixed rules
    /// never shrink into pure `ip_cidr`-only rules.
    pub extra_source_fields: BTreeMap<String, serde_json::Value>,
}

impl DefaultRuleSet {
    pub fn shrink_to_fit(&mut self) {
        self.domains.shrink_to_fit();
        self.domain_suffixes.shrink_to_fit();
        self.domain_subdomains.shrink_to_fit();
        self.domain_keywords.shrink_to_fit();
        self.domain_regexes.shrink_to_fit();
        self.compiled_regexes.shrink_to_fit();
        self.ports.shrink_to_fit();
        self.port_ranges.shrink_to_fit();
    }

    pub fn matches_domain(&self, domain: &str) -> bool {
        if domain.is_empty() {
            return false;
        }
        if self.domains.contains(domain) {
            return true;
        }
        if !self.domain_suffixes.is_empty() && matches_suffix_set(&self.domain_suffixes, domain) {
            return true;
        }
        if !self.domain_subdomains.is_empty()
            && matches_strict_subdomain_set(&self.domain_subdomains, domain)
        {
            return true;
        }
        for kw in &self.domain_keywords {
            if domain.contains(kw.as_str()) {
                return true;
            }
        }
        for re in &self.compiled_regexes {
            if re.is_match(domain) {
                return true;
            }
        }
        false
    }

    pub fn matches_ip(&self, ip: IpAddr) -> bool {
        self.ip_cidrs.contains(ip)
    }

    pub fn matches_port(&self, port: u16) -> bool {
        if self.ports.contains(&port) {
            return true;
        }
        self.port_ranges
            .iter()
            .any(|&(lo, hi)| port >= lo && port <= hi)
    }

    pub fn has_domain_rules(&self) -> bool {
        !self.domains.is_empty()
            || !self.domain_suffixes.is_empty()
            || !self.domain_subdomains.is_empty()
            || !self.domain_keywords.is_empty()
            || !self.domain_regexes.is_empty()
    }

    pub fn has_inverted_domain_rules(&self) -> bool {
        self.invert && self.has_domain_rules()
    }

    pub fn matches(&self, domain: Option<&str>, ip: Option<IpAddr>, port: u16) -> bool {
        self.matches_inner(domain, ip, Some(port), true)
    }

    fn matches_inner(
        &self,
        domain: Option<&str>,
        ip: Option<IpAddr>,
        port: Option<u16>,
        allow_ip_cidr: bool,
    ) -> bool {
        if self.unsatisfiable {
            return false;
        }
        let has_domain = self.has_domain_rules();
        let has_ip = !self.ip_cidrs.is_empty();
        let has_dest = has_domain || has_ip;
        let has_port = !self.ports.is_empty() || !self.port_ranges.is_empty();
        // Never invert unevaluable predicates (e.g., port or post-resolution ip_cidr during DNS
        // evaluation) from `false` into a fail-open catch-all `true`.
        if self.invert && ((port.is_none() && has_port) || (!allow_ip_cidr && has_ip)) {
            return false;
        }

        // Upstream sing-box `route/rule/rule_headless.go` places all domain matchers and
        // `ip_cidr` in the same `destinationAddress` OR-group, then ANDs distinct groups
        // (destination address AND destination port).
        let matched = if !has_dest && !has_port {
            false
        } else {
            let mut ok = true;
            if has_dest {
                let dom_ok = has_domain && domain.is_some_and(|d| self.matches_domain(d));
                let ip_ok = allow_ip_cidr && has_ip && ip.is_some_and(|a| self.matches_ip(a));
                ok &= dom_ok || ip_ok;
            }
            if ok && has_port {
                ok &= port.is_some_and(|p| self.matches_port(p));
            }
            ok
        };
        if self.invert { !matched } else { matched }
    }
}

#[derive(Debug, Clone)]
pub enum RuleSetRule {
    Default(Box<DefaultRuleSet>),
    Logical {
        is_and: bool,
        rules: Vec<RuleSetRule>,
        invert: bool,
    },
}

impl RuleSetRule {
    pub fn shrink_to_fit(&mut self) {
        match self {
            RuleSetRule::Default(d) => d.shrink_to_fit(),
            RuleSetRule::Logical { rules, .. } => {
                rules.shrink_to_fit();
                for r in rules {
                    r.shrink_to_fit();
                }
            }
        }
    }

    pub fn has_domain_rules(&self) -> bool {
        match self {
            RuleSetRule::Default(d) => d.has_domain_rules(),
            RuleSetRule::Logical { rules, .. } => rules.iter().any(RuleSetRule::has_domain_rules),
        }
    }

    pub fn has_inverted_domain_rules(&self) -> bool {
        match self {
            RuleSetRule::Default(d) => d.has_inverted_domain_rules(),
            RuleSetRule::Logical { rules, invert, .. } => {
                (*invert && self.has_domain_rules())
                    || rules.iter().any(RuleSetRule::has_inverted_domain_rules)
            }
        }
    }

    pub fn has_skipped_matchers(&self) -> bool {
        match self {
            RuleSetRule::Default(d) => {
                d.unsatisfiable || d.compiled_regexes.len() < d.domain_regexes.len()
            }
            RuleSetRule::Logical { rules, .. } => {
                rules.iter().any(RuleSetRule::has_skipped_matchers)
            }
        }
    }

    pub fn has_ip_rules(&self) -> bool {
        match self {
            RuleSetRule::Default(d) => !d.ip_cidrs.is_empty(),
            RuleSetRule::Logical { rules, .. } => rules.iter().any(RuleSetRule::has_ip_rules),
        }
    }

    pub fn has_port_rules(&self) -> bool {
        match self {
            RuleSetRule::Default(d) => !d.ports.is_empty() || !d.port_ranges.is_empty(),
            RuleSetRule::Logical { rules, .. } => rules.iter().any(RuleSetRule::has_port_rules),
        }
    }

    pub fn matches(&self, domain: Option<&str>, ip: Option<IpAddr>, port: u16) -> bool {
        self.matches_inner(domain, ip, Some(port), true)
    }

    fn matches_inner(
        &self,
        domain: Option<&str>,
        ip: Option<IpAddr>,
        port: Option<u16>,
        allow_ip_cidr: bool,
    ) -> bool {
        match self {
            RuleSetRule::Default(d) => d.matches_inner(domain, ip, port, allow_ip_cidr),
            RuleSetRule::Logical {
                is_and,
                rules,
                invert,
            } => {
                if *invert
                    && ((port.is_none() && self.has_port_rules())
                        || (!allow_ip_cidr && self.has_ip_rules()))
                {
                    return false;
                }
                let matched = if *is_and {
                    !rules.is_empty()
                        && rules
                            .iter()
                            .all(|r| r.matches_inner(domain, ip, port, allow_ip_cidr))
                } else {
                    rules
                        .iter()
                        .any(|r| r.matches_inner(domain, ip, port, allow_ip_cidr))
                };
                if *invert { !matched } else { matched }
            }
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct RuleSetData {
    pub rules: Vec<RuleSetRule>,
    /// True when a `type: "remote"` rule-set could not be loaded from local cache at startup;
    /// inverted rules referencing an unloaded remote rule-set fail closed until `update_rule_set`.
    pub(crate) unloaded: bool,
}

#[derive(Default)]
struct SourceRuleSetFile {
    rules: Vec<SourceRuleEntry>,
}

#[derive(Default)]
struct SourceRuleEntry {
    rule_type: Option<String>,
    mode: Option<String>,
    rules: Vec<SourceRuleEntry>,
    network: StringOrVec,
    domain: StringOrVec,
    domain_suffix: StringOrVec,
    domain_keyword: StringOrVec,
    domain_regex: StringOrVec,
    source_ip_cidr: StringOrVec,
    ip_cidr: StringOrVec,
    source_port: PortOrVec,
    source_port_range: StringOrVec,
    port: PortOrVec,
    port_range: StringOrVec,
    process_name: StringOrVec,
    process_path: StringOrVec,
    package_name: StringOrVec,
    invert: bool,
}

struct BoundedStringOrVecSeed<'a> {
    budget: &'a mut RuleSetBudget,
}

impl<'de> DeserializeSeed<'de> for BoundedStringOrVecSeed<'_> {
    type Value = StringOrVec;

    fn deserialize<D: Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        struct V<'a>(&'a mut RuleSetBudget);
        impl<'de> Visitor<'de> for V<'_> {
            type Value = StringOrVec;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a string or array of strings")
            }

            fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> {
                Ok(StringOrVec(Vec::new()))
            }

            fn visit_none<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> {
                Ok(StringOrVec(Vec::new()))
            }

            fn visit_str<E: serde::de::Error>(
                self,
                v: &str,
            ) -> std::result::Result<Self::Value, E> {
                self.0.charge_string(v.len()).map_err(E::custom)?;
                Ok(StringOrVec(vec![v.to_string()]))
            }

            fn visit_string<E: serde::de::Error>(
                self,
                v: String,
            ) -> std::result::Result<Self::Value, E> {
                self.0.charge_string(v.len()).map_err(E::custom)?;
                Ok(StringOrVec(vec![v]))
            }

            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut out = Vec::new();
                while let Some(s) = seq.next_element::<String>()? {
                    self.0
                        .charge_string(s.len())
                        .map_err(serde::de::Error::custom)?;
                    out.push(s);
                }
                Ok(StringOrVec(out))
            }
        }
        deserializer.deserialize_any(V(self.budget))
    }
}

struct BoundedPortOrVecSeed<'a> {
    budget: &'a mut RuleSetBudget,
}

impl<'de> DeserializeSeed<'de> for BoundedPortOrVecSeed<'_> {
    type Value = PortOrVec;

    fn deserialize<D: Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        struct V<'a>(&'a mut RuleSetBudget);
        impl<'de> Visitor<'de> for V<'_> {
            type Value = PortOrVec;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a port number or array of port numbers")
            }

            fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> {
                Ok(PortOrVec(Vec::new()))
            }

            fn visit_none<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> {
                Ok(PortOrVec(Vec::new()))
            }

            fn visit_u64<E: serde::de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
                let p = u16::try_from(v).map_err(|_| E::custom(format!("invalid port {v}")))?;
                self.0.charge_item(8).map_err(E::custom)?;
                Ok(PortOrVec(vec![p]))
            }

            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut out = Vec::new();
                while let Some(p) = seq.next_element::<u16>()? {
                    self.0.charge_item(8).map_err(serde::de::Error::custom)?;
                    out.push(p);
                }
                Ok(PortOrVec(out))
            }
        }
        deserializer.deserialize_any(V(self.budget))
    }
}

struct SourceRuleEntrySeed<'a> {
    depth: usize,
    budget: &'a mut RuleSetBudget,
}

impl<'de> DeserializeSeed<'de> for SourceRuleEntrySeed<'_> {
    type Value = SourceRuleEntry;

    fn deserialize<D: Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        if self.depth > MAX_SRS_DEPTH {
            return Err(serde::de::Error::custom(format!(
                "rule-set logical nesting exceeds maximum depth {MAX_SRS_DEPTH}"
            )));
        }
        self.budget
            .charge_rule()
            .map_err(serde::de::Error::custom)?;
        self.budget
            .charge_bytes(std::mem::size_of::<SourceRuleEntry>())
            .map_err(serde::de::Error::custom)?;

        struct V<'a> {
            depth: usize,
            budget: &'a mut RuleSetBudget,
        }

        impl<'de> Visitor<'de> for V<'_> {
            type Value = SourceRuleEntry;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a source rule-set entry object")
            }

            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut entry = SourceRuleEntry::default();
                while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
                    match key.as_ref() {
                        "type" => {
                            let v: Option<String> = map.next_value()?;
                            if let Some(ref s) = v {
                                self.budget
                                    .charge_bytes(s.len())
                                    .map_err(serde::de::Error::custom)?;
                            }
                            entry.rule_type = v;
                        }
                        "mode" => {
                            let v: Option<String> = map.next_value()?;
                            if let Some(ref s) = v {
                                self.budget
                                    .charge_bytes(s.len())
                                    .map_err(serde::de::Error::custom)?;
                            }
                            entry.mode = v;
                        }
                        "rules" => {
                            entry.rules = map.next_value_seed(SourceRuleSeqSeed {
                                depth: self.depth + 1,
                                budget: self.budget,
                            })?;
                        }
                        "network" => {
                            entry.network = map.next_value_seed(BoundedStringOrVecSeed {
                                budget: self.budget,
                            })?;
                        }
                        "domain" => {
                            entry.domain = map.next_value_seed(BoundedStringOrVecSeed {
                                budget: self.budget,
                            })?;
                        }
                        "domain_suffix" => {
                            entry.domain_suffix = map.next_value_seed(BoundedStringOrVecSeed {
                                budget: self.budget,
                            })?;
                        }
                        "domain_keyword" => {
                            entry.domain_keyword = map.next_value_seed(BoundedStringOrVecSeed {
                                budget: self.budget,
                            })?;
                        }
                        "domain_regex" => {
                            entry.domain_regex = map.next_value_seed(BoundedStringOrVecSeed {
                                budget: self.budget,
                            })?;
                        }
                        "source_ip_cidr" => {
                            entry.source_ip_cidr = map.next_value_seed(BoundedStringOrVecSeed {
                                budget: self.budget,
                            })?;
                        }
                        "ip_cidr" => {
                            entry.ip_cidr = map.next_value_seed(BoundedStringOrVecSeed {
                                budget: self.budget,
                            })?;
                        }
                        "source_port" => {
                            entry.source_port = map.next_value_seed(BoundedPortOrVecSeed {
                                budget: self.budget,
                            })?;
                        }
                        "source_port_range" => {
                            entry.source_port_range =
                                map.next_value_seed(BoundedStringOrVecSeed {
                                    budget: self.budget,
                                })?;
                        }
                        "port" => {
                            entry.port = map.next_value_seed(BoundedPortOrVecSeed {
                                budget: self.budget,
                            })?;
                        }
                        "port_range" => {
                            entry.port_range = map.next_value_seed(BoundedStringOrVecSeed {
                                budget: self.budget,
                            })?;
                        }
                        "process_name" => {
                            entry.process_name = map.next_value_seed(BoundedStringOrVecSeed {
                                budget: self.budget,
                            })?;
                        }
                        "process_path" => {
                            entry.process_path = map.next_value_seed(BoundedStringOrVecSeed {
                                budget: self.budget,
                            })?;
                        }
                        "package_name" => {
                            entry.package_name = map.next_value_seed(BoundedStringOrVecSeed {
                                budget: self.budget,
                            })?;
                        }
                        "invert" => {
                            entry.invert = map.next_value()?;
                        }
                        other => {
                            return Err(serde::de::Error::custom(format!(
                                "unsupported rule-set field '{other}'"
                            )));
                        }
                    }
                }
                Ok(entry)
            }
        }

        deserializer.deserialize_map(V {
            depth: self.depth,
            budget: self.budget,
        })
    }
}

struct SourceRuleSeqSeed<'a> {
    depth: usize,
    budget: &'a mut RuleSetBudget,
}

impl<'de> DeserializeSeed<'de> for SourceRuleSeqSeed<'_> {
    type Value = Vec<SourceRuleEntry>;

    fn deserialize<D: Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        struct V<'a> {
            depth: usize,
            budget: &'a mut RuleSetBudget,
        }

        impl<'de> Visitor<'de> for V<'_> {
            type Value = Vec<SourceRuleEntry>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an array of source rule-set entries")
            }

            fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> {
                Ok(Vec::new())
            }

            fn visit_none<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> {
                Ok(Vec::new())
            }

            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut out = Vec::new();
                while let Some(entry) = seq.next_element_seed(SourceRuleEntrySeed {
                    depth: self.depth,
                    budget: self.budget,
                })? {
                    out.push(entry);
                }
                Ok(out)
            }
        }

        deserializer.deserialize_any(V {
            depth: self.depth,
            budget: self.budget,
        })
    }
}

impl<'de> Deserialize<'de> for SourceRuleSetFile {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct FileVisitor;

        impl<'de> Visitor<'de> for FileVisitor {
            type Value = SourceRuleSetFile;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a source rule-set JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut budget = RuleSetBudget::default();
                let mut rules = Vec::new();
                while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
                    if key == "rules" {
                        rules = map.next_value_seed(SourceRuleSeqSeed {
                            depth: 0,
                            budget: &mut budget,
                        })?;
                    } else {
                        let _ = map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(SourceRuleSetFile { rules })
            }
        }

        deserializer.deserialize_map(FileVisitor)
    }
}

impl SourceRuleEntry {
    fn has_unsupported_runtime_and_constraints(&self) -> bool {
        !self.network.0.is_empty()
            || !self.source_ip_cidr.0.is_empty()
            || !self.source_port.0.is_empty()
            || !self.source_port_range.0.is_empty()
            || !self.process_name.0.is_empty()
            || !self.process_path.0.is_empty()
            || !self.package_name.0.is_empty()
    }

    fn has_leaf_match_fields(&self) -> bool {
        self.has_unsupported_runtime_and_constraints()
            || !self.domain.0.is_empty()
            || !self.domain_suffix.0.is_empty()
            || !self.domain_keyword.0.is_empty()
            || !self.domain_regex.0.is_empty()
            || !self.ip_cidr.0.is_empty()
            || !self.port.0.is_empty()
            || !self.port_range.0.is_empty()
    }

    fn to_rule(&self, depth: usize, budget: &mut RuleSetBudget) -> Result<(RuleSetRule, bool)> {
        if depth > MAX_SRS_DEPTH {
            bail!("rule-set logical nesting exceeds maximum depth {MAX_SRS_DEPTH}");
        }
        budget.charge_rule()?;
        let is_logical = match self
            .rule_type
            .as_deref()
            .map(|t| t.trim().to_ascii_lowercase())
            .as_deref()
        {
            None | Some("") | Some("default") => false,
            Some("logical") => true,
            Some(other) => bail!("unsupported rule type '{other}' in rule-set"),
        };
        if is_logical {
            if self.has_leaf_match_fields() {
                bail!("logical rule-set entry cannot combine leaf match fields with 'rules'");
            }
            let is_and = match self
                .mode
                .as_deref()
                .map(|m| m.trim().to_ascii_lowercase())
                .as_deref()
            {
                Some("and") | None => true,
                Some("or") => false,
                Some(other) => bail!("unsupported logical mode '{other}' in rule-set"),
            };
            let mut sub = Vec::with_capacity(self.rules.len().min(64));
            let mut any_skipped = false;
            for child in &self.rules {
                let (child_rule, child_skipped) = child.to_rule(depth + 1, budget)?;
                any_skipped |= child_skipped;
                sub.push(child_rule);
            }
            if self.invert && any_skipped {
                bail!("inverted logical source rule-set entry contains unsupported match items");
            }
            return Ok((
                RuleSetRule::Logical {
                    is_and,
                    rules: sub,
                    invert: self.invert,
                },
                any_skipped,
            ));
        }
        if !self.rules.is_empty() || self.mode.as_deref().is_some_and(|m| !m.trim().is_empty()) {
            bail!("rule-set entry sets 'rules' or 'mode' without type='logical'");
        }
        let mut rule = DefaultRuleSet::default();
        let mut had_skipped_and = false;
        let mut had_skipped_or = false;
        if self.has_unsupported_runtime_and_constraints() {
            had_skipped_and = true;
            if !self.network.0.is_empty() {
                let mut vals = Vec::with_capacity(self.network.0.len().min(64));
                for s in &self.network.0 {
                    budget.charge_json_value(s.len())?;
                    vals.push(serde_json::Value::String(s.clone()));
                }
                rule.extra_source_fields
                    .insert("network".into(), serde_json::Value::Array(vals));
            }
            if !self.source_ip_cidr.0.is_empty() {
                let mut normalized = Vec::with_capacity(self.source_ip_cidr.0.len().min(64));
                for c in &self.source_ip_cidr.0 {
                    budget.charge_cidr()?;
                    let s = parse_ip_or_cidr(c)?.to_string();
                    budget.charge_bytes(
                        s.len()
                            .saturating_add(std::mem::size_of::<serde_json::Value>()),
                    )?;
                    normalized.push(serde_json::Value::String(s));
                }
                rule.extra_source_fields.insert(
                    "source_ip_cidr".into(),
                    serde_json::Value::Array(normalized),
                );
            }
            if !self.source_port.0.is_empty() {
                let mut vals = Vec::with_capacity(self.source_port.0.len().min(64));
                for &p in &self.source_port.0 {
                    budget.charge_json_value(0)?;
                    vals.push(serde_json::Value::from(p));
                }
                rule.extra_source_fields
                    .insert("source_port".into(), serde_json::Value::Array(vals));
            }
            if !self.source_port_range.0.is_empty() {
                let mut normalized = Vec::with_capacity(self.source_port_range.0.len().min(64));
                for r in &self.source_port_range.0 {
                    let (lo, hi) = parse_port_range(r)?;
                    let s = format!("{lo}:{hi}");
                    budget.charge_json_value(s.len())?;
                    normalized.push(serde_json::Value::String(s));
                }
                rule.extra_source_fields.insert(
                    "source_port_range".into(),
                    serde_json::Value::Array(normalized),
                );
            }
            if !self.process_name.0.is_empty() {
                let mut vals = Vec::with_capacity(self.process_name.0.len().min(64));
                for s in &self.process_name.0 {
                    budget.charge_json_value(s.len())?;
                    vals.push(serde_json::Value::String(s.clone()));
                }
                rule.extra_source_fields
                    .insert("process_name".into(), serde_json::Value::Array(vals));
            }
            if !self.process_path.0.is_empty() {
                let mut vals = Vec::with_capacity(self.process_path.0.len().min(64));
                for s in &self.process_path.0 {
                    budget.charge_json_value(s.len())?;
                    vals.push(serde_json::Value::String(s.clone()));
                }
                rule.extra_source_fields
                    .insert("process_path".into(), serde_json::Value::Array(vals));
            }
            if !self.package_name.0.is_empty() {
                let mut vals = Vec::with_capacity(self.package_name.0.len().min(64));
                for s in &self.package_name.0 {
                    budget.charge_json_value(s.len())?;
                    vals.push(serde_json::Value::String(s.clone()));
                }
                rule.extra_source_fields
                    .insert("package_name".into(), serde_json::Value::Array(vals));
            }
        }
        for d in &self.domain.0 {
            let n = normalize_host(d);
            if n.is_empty() {
                bail!("empty domain matcher '{d}' in source rule-set");
            }
            budget.charge_string(n.len())?;
            rule.domains.insert(n);
        }
        for s in &self.domain_suffix.0 {
            let trimmed = s.trim();
            if let Some(sub) = trimmed.strip_prefix('.') {
                let n = normalize_suffix(sub);
                if n.is_empty() {
                    bail!("empty domain_suffix matcher '{s}' in source rule-set");
                }
                budget.charge_string(n.len())?;
                rule.domain_subdomains.insert(n);
            } else {
                let n = normalize_suffix(trimmed);
                if n.is_empty() {
                    bail!("empty domain_suffix matcher '{s}' in source rule-set");
                }
                budget.charge_string(n.len())?;
                rule.domain_suffixes.insert(n);
            }
        }
        for k in &self.domain_keyword.0 {
            let low = k.trim().to_ascii_lowercase();
            if low.is_empty() {
                bail!("empty domain_keyword matcher in source rule-set");
            }
            budget.charge_string(low.len())?;
            rule.domain_keywords.push(low);
        }
        for pat in &self.domain_regex.0 {
            let trimmed = pat.trim();
            if trimmed.is_empty() {
                bail!("empty domain_regex matcher in source rule-set");
            }
            budget.charge_string(trimmed.len())?;
            budget.charge_regex()?;
            rule.domain_regexes.push(trimmed.to_string());
            if let Ok(re) = regex_lite::RegexBuilder::new(trimmed)
                .case_insensitive(true)
                .size_limit(MAX_RULE_REGEX_SIZE)
                .build()
            {
                rule.compiled_regexes.push(re);
            } else {
                had_skipped_or = true;
            }
        }
        for c in &self.ip_cidr.0 {
            budget.charge_cidr()?;
            rule.ip_cidrs.push_net(parse_ip_or_cidr(c)?);
        }
        rule.ip_cidrs.finalize();
        for &p in &self.port.0 {
            budget.charge_item(8)?;
            rule.ports.insert(p);
        }
        for r in &self.port_range.0 {
            budget.charge_item(8)?;
            rule.port_ranges.push(parse_port_range(r)?);
        }
        rule.invert = self.invert;
        let had_skipped_any = had_skipped_and || had_skipped_or;
        if rule.invert && had_skipped_any {
            bail!("inverted source rule-set entry contains unsupported match items");
        }
        if had_skipped_and {
            rule.unsatisfiable = true;
        }
        Ok((RuleSetRule::Default(Box::new(rule)), had_skipped_any))
    }
}

impl RuleSetData {
    pub fn has_domain_rules(&self) -> bool {
        self.rules.iter().any(RuleSetRule::has_domain_rules)
    }

    pub fn has_inverted_domain_rules(&self) -> bool {
        self.rules
            .iter()
            .any(RuleSetRule::has_inverted_domain_rules)
    }

    pub fn has_skipped_matchers(&self) -> bool {
        self.unloaded || self.rules.iter().any(RuleSetRule::has_skipped_matchers)
    }

    /// True if evaluating this rule-set inside a pre-resolution inverted DNS rule cannot be done
    /// faithfully (missing/unloaded/unsatisfiable/skipped regex, any `port`/`port_range` matcher,
    /// or `ip_cidr` matchers when `allow_ip_cidr` is false).
    pub fn has_unsupported_dns_matchers(&self, allow_ip_cidr: bool) -> bool {
        self.has_skipped_matchers()
            || self.rules.iter().any(RuleSetRule::has_port_rules)
            || (!allow_ip_cidr && self.rules.iter().any(RuleSetRule::has_ip_rules))
    }

    pub fn from_config(cfg: &RuleSetConfig) -> Result<Self> {
        let mut data = Self::default();
        match cfg.source_type.as_str() {
            "inline" => {
                let mut budget = RuleSetBudget::default();
                for entry in &cfg.rules {
                    data.merge_entry_with_budget(entry, &mut budget)?;
                }
            }
            "local" => {
                let path = cfg
                    .path
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("local rule_set '{}' missing path", cfg.tag))?;
                let bytes = read_ruleset_file_bounded(path).with_context(|| {
                    format!("failed to read rule_set '{}' at '{}'", cfg.tag, path)
                })?;
                if cfg.format == "binary" || path.ends_with(".srs") || bytes.starts_with(b"SRS") {
                    data.parse_srs(&bytes)
                        .with_context(|| format!("failed to parse .srs rule_set '{}'", cfg.tag))?;
                } else {
                    let parsed: SourceRuleSetFile = serde_json::from_slice(&bytes)
                        .with_context(|| format!("failed to parse JSON rule_set '{}'", cfg.tag))?;
                    let mut budget = RuleSetBudget::default();
                    for entry in &parsed.rules {
                        let (r, _) = entry.to_rule(0, &mut budget)?;
                        data.rules.push(r);
                    }
                }
            }
            "remote" => {
                if let Some(path) = cfg.path.as_deref() {
                    match read_ruleset_file_bounded(path) {
                        Ok(bytes) => {
                            if cfg.format == "binary"
                                || path.ends_with(".srs")
                                || bytes.starts_with(b"SRS")
                            {
                                data.parse_srs(&bytes).with_context(|| {
                                    format!(
                                        "failed to parse cached remote .srs rule_set '{}'",
                                        cfg.tag
                                    )
                                })?;
                            } else {
                                let parsed: SourceRuleSetFile = serde_json::from_slice(&bytes)
                                    .with_context(|| {
                                        format!(
                                            "failed to parse cached remote JSON rule_set '{}'",
                                            cfg.tag
                                        )
                                    })?;
                                let mut budget = RuleSetBudget::default();
                                for entry in &parsed.rules {
                                    let (r, _) = entry.to_rule(0, &mut budget)?;
                                    data.rules.push(r);
                                }
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                            data.unloaded = true;
                            log::warn!(
                                "remote rule_set '{}' cache '{}' not present; skipping offline",
                                cfg.tag,
                                path
                            );
                        }
                        Err(e) => {
                            return Err(e).with_context(|| {
                                format!(
                                    "failed to read remote rule_set '{}' at '{}'",
                                    cfg.tag, path
                                )
                            });
                        }
                    }
                } else {
                    data.unloaded = true;
                    log::warn!(
                        "remote rule_set '{}' has no local cache path; skipping offline",
                        cfg.tag
                    );
                }
            }
            other => bail!("unsupported rule_set type '{}' for '{}'", other, cfg.tag),
        }
        data.rules.shrink_to_fit();
        for r in &mut data.rules {
            r.shrink_to_fit();
        }
        Ok(data)
    }

    /// Parses raw `.srs` binary or `.json` source rule-set bytes into a [`RuleSetData`].
    pub fn from_bytes(
        bytes: &[u8],
        format: &str,
        path_hint: Option<&str>,
        tag: &str,
    ) -> Result<Self> {
        if bytes.len() as u64 > MAX_SRS_UNCOMPRESSED_BYTES {
            bail!(
                "rule_set '{tag}' size exceeds {} MiB limit",
                MAX_SRS_UNCOMPRESSED_BYTES / (1024 * 1024)
            );
        }
        let mut data = Self::default();
        let is_binary = format.eq_ignore_ascii_case("binary")
            || path_hint.is_some_and(|p| p.ends_with(".srs"))
            || bytes.starts_with(b"SRS");
        if is_binary {
            data.parse_srs(bytes)
                .with_context(|| format!("failed to parse .srs rule_set '{tag}'"))?;
        } else {
            let parsed: SourceRuleSetFile = serde_json::from_slice(bytes)
                .with_context(|| format!("failed to parse JSON rule_set '{tag}'"))?;
            let mut budget = RuleSetBudget::default();
            for entry in &parsed.rules {
                let (r, _) = entry.to_rule(0, &mut budget)?;
                data.rules.push(r);
            }
        }
        data.rules.shrink_to_fit();
        for r in &mut data.rules {
            r.shrink_to_fit();
        }
        Ok(data)
    }

    pub fn merge_entry(&mut self, entry: &InlineRuleSetEntry) -> Result<()> {
        let mut budget = self.current_budget();
        self.merge_entry_with_budget(entry, &mut budget)
    }

    fn current_budget(&self) -> RuleSetBudget {
        fn accum_value(v: &serde_json::Value, b: &mut RuleSetBudget) {
            match v {
                serde_json::Value::String(s) => {
                    b.total_items = b.total_items.saturating_add(1);
                    b.total_string_bytes = b.total_string_bytes.saturating_add(
                        s.len()
                            .saturating_add(std::mem::size_of::<serde_json::Value>()),
                    );
                }
                serde_json::Value::Array(arr) => {
                    for el in arr {
                        accum_value(el, b);
                    }
                }
                serde_json::Value::Object(map) => {
                    for (k, val) in map {
                        b.total_items = b.total_items.saturating_add(1);
                        b.total_string_bytes = b
                            .total_string_bytes
                            .saturating_add(k.len().saturating_add(STRING_ENTRY_OVERHEAD_BYTES));
                        accum_value(val, b);
                    }
                }
                _ => {
                    b.total_items = b.total_items.saturating_add(1);
                    b.total_string_bytes = b
                        .total_string_bytes
                        .saturating_add(std::mem::size_of::<serde_json::Value>());
                }
            }
        }
        fn accum(rule: &RuleSetRule, b: &mut RuleSetBudget) {
            b.total_rules = b.total_rules.saturating_add(1);
            b.total_items = b.total_items.saturating_add(1);
            b.total_string_bytes = b.total_string_bytes.saturating_add(128);
            match rule {
                RuleSetRule::Default(r) => {
                    for s in r
                        .domains
                        .iter()
                        .chain(r.domain_suffixes.iter())
                        .chain(r.domain_subdomains.iter())
                        .chain(r.domain_keywords.iter())
                        .chain(r.domain_regexes.iter())
                    {
                        b.total_items = b.total_items.saturating_add(1);
                        b.total_string_bytes = b
                            .total_string_bytes
                            .saturating_add(s.len().saturating_add(STRING_ENTRY_OVERHEAD_BYTES));
                    }
                    let port_items = r.ports.len().saturating_add(r.port_ranges.len());
                    b.total_items = b.total_items.saturating_add(port_items);
                    b.total_string_bytes = b
                        .total_string_bytes
                        .saturating_add(port_items.saturating_mul(8));
                    b.total_regexes = b.total_regexes.saturating_add(r.domain_regexes.len());
                    b.total_string_bytes = b
                        .total_string_bytes
                        .saturating_add(r.domain_regexes.len().saturating_mul(MAX_RULE_REGEX_SIZE));
                    b.total_cidrs = b.total_cidrs.saturating_add(r.ip_cidrs.len());
                    b.total_items = b.total_items.saturating_add(r.ip_cidrs.len());
                    b.total_string_bytes = b.total_string_bytes.saturating_add(
                        r.ip_cidrs
                            .len()
                            .saturating_mul(std::mem::size_of::<IpNet>()),
                    );
                    for val in r.extra_source_fields.values() {
                        accum_value(val, b);
                    }
                }
                RuleSetRule::Logical { rules, .. } => {
                    for sub in rules {
                        accum(sub, b);
                    }
                }
            }
        }
        let mut b = RuleSetBudget::default();
        for r in &self.rules {
            accum(r, &mut b);
        }
        b
    }

    fn merge_entry_with_budget(
        &mut self,
        entry: &InlineRuleSetEntry,
        budget: &mut RuleSetBudget,
    ) -> Result<()> {
        budget.charge_rule()?;
        let mut rule = DefaultRuleSet::default();
        for d in &entry.domain.0 {
            let n = normalize_host(d);
            if n.is_empty() {
                bail!("empty domain matcher '{d}' in inline rule_set");
            }
            budget.charge_string(n.len())?;
            rule.domains.insert(n);
        }
        for s in &entry.domain_suffix.0 {
            let trimmed = s.trim();
            if let Some(sub) = trimmed.strip_prefix('.') {
                let n = normalize_suffix(sub);
                if n.is_empty() {
                    bail!("empty domain_suffix matcher '{s}' in inline rule_set");
                }
                budget.charge_string(n.len())?;
                rule.domain_subdomains.insert(n);
            } else {
                let n = normalize_suffix(trimmed);
                if n.is_empty() {
                    bail!("empty domain_suffix matcher '{s}' in inline rule_set");
                }
                budget.charge_string(n.len())?;
                rule.domain_suffixes.insert(n);
            }
        }
        for k in &entry.domain_keyword.0 {
            let low = k.trim().to_ascii_lowercase();
            if low.is_empty() {
                bail!("empty domain_keyword matcher in inline rule_set");
            }
            budget.charge_string(low.len())?;
            rule.domain_keywords.push(low);
        }
        for pat in &entry.domain_regex.0 {
            let trimmed = pat.trim();
            if trimmed.is_empty() {
                bail!("empty domain_regex matcher in inline rule_set");
            }
            budget.charge_string(trimmed.len())?;
            budget.charge_regex()?;
            let re = regex_lite::RegexBuilder::new(trimmed)
                .case_insensitive(true)
                .size_limit(MAX_RULE_REGEX_SIZE)
                .build()
                .with_context(|| format!("invalid inline rule_set domain_regex '{trimmed}'"))?;
            rule.domain_regexes.push(trimmed.to_string());
            rule.compiled_regexes.push(re);
        }
        for c in &entry.ip_cidr.0 {
            budget.charge_cidr()?;
            let net: IpNet = parse_ip_or_cidr(c)?;
            rule.ip_cidrs.push_net(net);
        }
        rule.ip_cidrs.finalize();
        for &p in &entry.port.0 {
            budget.charge_item(8)?;
            rule.ports.insert(p);
        }
        for r in &entry.port_range.0 {
            budget.charge_item(8)?;
            rule.port_ranges.push(parse_port_range(r)?);
        }
        rule.invert = entry.invert;
        self.rules.push(RuleSetRule::Default(Box::new(rule)));
        Ok(())
    }

    pub fn matches(&self, domain: Option<&str>, ip: Option<IpAddr>, port: u16) -> bool {
        self.rules
            .iter()
            .any(|r| r.matches_inner(domain, ip, Some(port), true))
    }

    /// Evaluates the rule-set in pre-resolution DNS context (no destination port; `ip_cidr` is
    /// only active when `allow_ip_cidr` is true with a known client source IP). Internal inverted
    /// rules referencing unevaluable port/IP predicates fail closed instead of widening.
    pub fn matches_dns(&self, qname: &str, source_ip: Option<IpAddr>, allow_ip_cidr: bool) -> bool {
        self.rules
            .iter()
            .any(|r| r.matches_inner(Some(qname), source_ip, None, allow_ip_cidr))
    }

    pub fn shrink_to_fit(&mut self) {
        self.rules.shrink_to_fit();
        for r in &mut self.rules {
            r.shrink_to_fit();
        }
    }

    pub fn matches_domain(&self, domain: &str) -> bool {
        self.rules
            .iter()
            .any(|r| r.matches_inner(Some(domain), None, None, false))
    }

    pub fn matches_ip(&self, ip: IpAddr) -> bool {
        self.rules
            .iter()
            .any(|r| r.matches_inner(None, Some(ip), None, true))
    }

    pub fn matches_port(&self, port: u16) -> bool {
        self.rules
            .iter()
            .any(|r| r.matches_inner(None, None, Some(port), false))
    }

    /// Loads a sing-box rule-set file from disk (`.srs` binary or `.json` source).
    pub fn from_file(path: &str, format: Option<&str>) -> Result<Self> {
        let bytes = read_ruleset_file_bounded(path)
            .with_context(|| format!("failed to read rule-set file '{path}'"))?;
        let is_binary = match format.map(|f| f.trim().to_ascii_lowercase()).as_deref() {
            Some("binary") => true,
            Some("source") => false,
            Some(other) if !other.is_empty() => {
                bail!("unsupported rule-set format '{other}' (expected binary or source)")
            }
            _ => path.to_ascii_lowercase().ends_with(".srs") || bytes.starts_with(b"SRS"),
        };
        let mut data = Self::default();
        if is_binary {
            data.parse_srs(&bytes)
                .with_context(|| format!("failed to parse binary .srs '{path}'"))?;
        } else {
            let parsed: SourceRuleSetFile = serde_json::from_slice(&bytes)
                .with_context(|| format!("failed to parse source JSON rule-set '{path}'"))?;
            let mut budget = RuleSetBudget::default();
            for entry in &parsed.rules {
                let (r, _) = entry.to_rule(0, &mut budget)?;
                data.rules.push(r);
            }
        }
        data.rules.shrink_to_fit();
        for r in &mut data.rules {
            r.shrink_to_fit();
        }
        Ok(data)
    }

    /// Exports this rule-set into sing-box source JSON (`{"version": 2, "rules": [...]}`).
    /// Preserves non-runtime-matched AND-constraints verbatim and fails closed if an
    /// unsatisfiable rule somehow lacks preserved constraints so mixed rules never widen.
    pub fn to_source_json(&self) -> Result<serde_json::Value> {
        let mut budget = RuleSetBudget::default();
        let mut rules = Vec::with_capacity(self.rules.len());
        for rule in &self.rules {
            rules.push(rule_to_source_json(rule, &mut budget)?);
        }
        Ok(serde_json::json!({
            "version": 2,
            "rules": rules,
        }))
    }

    /// Compiles a sing-box JSON source rule-set into binary `.srs` format (v1, zlib-compressed)
    /// compatible with both `awgm-core` and upstream `sing-box`.
    pub fn compile_source_json_to_srs(source_bytes: &[u8]) -> Result<Vec<u8>> {
        if source_bytes.len() as u64 > MAX_SRS_UNCOMPRESSED_BYTES {
            bail!(
                "source rule-set JSON exceeds {} MiB limit",
                MAX_SRS_UNCOMPRESSED_BYTES / (1024 * 1024)
            );
        }
        let parsed: SourceRuleSetFile =
            serde_json::from_slice(source_bytes).context("parse source rule-set JSON")?;
        let mut budget = RuleSetBudget::default();
        let mut payload = Vec::with_capacity(256);
        write_uvarint(&mut payload, parsed.rules.len() as u64);
        for entry in &parsed.rules {
            encode_srs_entry(&mut payload, entry, 0, &mut budget)?;
            if payload.len() as u64 > MAX_SRS_UNCOMPRESSED_BYTES {
                bail!(
                    "compiled SRS payload exceeds {} MiB limit",
                    MAX_SRS_UNCOMPRESSED_BYTES / (1024 * 1024)
                );
            }
        }
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&payload)
            .context("zlib compress SRS payload")?;
        let compressed = enc.finish().context("finish zlib SRS payload")?;
        let mut out = Vec::with_capacity(4 + compressed.len());
        out.extend_from_slice(b"SRS");
        out.push(1); // SRS v1 (supported by all sing-box 1.8+ & awgm-core)
        out.extend_from_slice(&compressed);
        Ok(out)
    }

    /// Parses sing-box `.srs` binary rule-set (magic `SRS`, version 1..=5, bounded zlib payload)
    /// aligned with upstream `common/srs/binary.go` item tags, preserving per-rule `invert` and
    /// logical `AND`/`OR` semantics.
    fn parse_srs(&mut self, raw: &[u8]) -> Result<()> {
        if raw.len() < 4 || &raw[..3] != b"SRS" {
            bail!("invalid SRS magic");
        }
        let version = raw[3];
        if version == 0 || version > 5 {
            bail!("unsupported SRS version {version}");
        }
        let decoder = ZlibDecoder::new(&raw[4..]);
        let mut limited = decoder.take(MAX_SRS_UNCOMPRESSED_BYTES + 1);
        let mut data = Vec::new();
        limited
            .read_to_end(&mut data)
            .context("zlib decompress SRS")?;
        if data.len() as u64 > MAX_SRS_UNCOMPRESSED_BYTES {
            bail!(
                "SRS uncompressed size exceeds {} MiB limit",
                MAX_SRS_UNCOMPRESSED_BYTES / (1024 * 1024)
            );
        }

        let mut cur = SrsCursor::new(&data);
        let rule_count = cur.read_count(MAX_SRS_ITEMS)?;
        let mut budget = RuleSetBudget::default();
        for _ in 0..rule_count {
            let (rule, _) = parse_srs_rule(&mut cur, 0, &mut budget)?;
            self.rules.push(rule);
        }
        Ok(())
    }
}

fn parse_srs_rule(
    cur: &mut SrsCursor<'_>,
    depth: usize,
    budget: &mut RuleSetBudget,
) -> Result<(RuleSetRule, bool)> {
    if depth > MAX_SRS_DEPTH {
        bail!("SRS logical rule nesting exceeds maximum depth {MAX_SRS_DEPTH}");
    }
    budget.charge_rule()?;
    let mode = cur.read_u8()?;
    match mode {
        0 => {
            let (rule, skipped) = parse_srs_default_rule(cur, budget)?;
            Ok((RuleSetRule::Default(Box::new(rule)), skipped))
        }
        1 => {
            // sing-box `common/srs/binary.go`: 0 = LogicalTypeAnd, 1 = LogicalTypeOr
            let op = cur.read_u8()?;
            let is_and = match op {
                0 => true,
                1 => false,
                other => bail!("unsupported SRS logical operator {other}"),
            };
            let sub_n = cur.read_count(MAX_SRS_ITEMS)?;
            let mut rules = Vec::with_capacity(sub_n.min(64));
            let mut any_skipped = false;
            for _ in 0..sub_n {
                let (sub_rule, sub_skipped) = parse_srs_rule(cur, depth + 1, budget)?;
                any_skipped |= sub_skipped;
                rules.push(sub_rule);
            }
            let invert = cur.read_u8()? != 0;
            // M6: Reject outer inverted logical rules when any descendant skipped unsupported
            // match items, preventing fail-open negation of unsatisfiable sub-rules.
            if invert && any_skipped {
                bail!("SRS inverted logical rule contains unsupported match items");
            }
            Ok((
                RuleSetRule::Logical {
                    is_and,
                    rules,
                    invert,
                },
                any_skipped,
            ))
        }
        other => bail!("unsupported SRS rule mode {other}"),
    }
}

/// Item tags per sing-box `common/srs/binary.go`:
/// 0x00=QueryType, 0x01=Network, 0x02=Domain (succinct trie), 0x03=DomainKeyword,
/// 0x04=DomainRegex, 0x05=SourceIPCIDR, 0x06=IPCIDR, 0x07=SourcePort,
/// 0x08=SourcePortRange, 0x09=Port, 0x0A=PortRange, 0x0B=ProcessName,
/// 0x0C=ProcessPath, 0x0D=PackageName, 0x0E=WIFISSID, 0x0F=WIFIBSSID,
/// 0x10=AdGuardDomain, 0x11=ProcessPathRegex, 0x12=NetworkType,
/// 0x13=NetworkIsExpensive, 0x14=NetworkIsConstrained, 0xFF=Final.
fn parse_srs_default_rule(
    cur: &mut SrsCursor<'_>,
    budget: &mut RuleSetBudget,
) -> Result<(DefaultRuleSet, bool)> {
    let mut rule = DefaultRuleSet::default();
    let mut had_skipped_and = false;
    let mut had_skipped_or = false;
    loop {
        let item = cur.read_u8()?;
        match item {
            0xFF => {
                // sing-box default rule always ends with 1-byte `invert` boolean after 0xFF.
                rule.invert = cur.read_u8()? != 0;
                let had_skipped_any = had_skipped_and || had_skipped_or;
                if rule.invert && had_skipped_any {
                    bail!("SRS inverted rule contains unsupported match items");
                }
                // M6: A non-inverted default rule with omitted AND-constraints fails closed
                // instead of widening to match traffic violating the omitted constraint.
                if had_skipped_and {
                    rule.unsatisfiable = true;
                }
                rule.ip_cidrs.finalize();
                return Ok((rule, had_skipped_any));
            }
            0x00 => {
                had_skipped_and = true;
                let n = cur.read_count(MAX_SRS_ITEMS)?;
                let mut qtypes = Vec::with_capacity(n.min(64));
                for _ in 0..n {
                    budget.charge_json_value(0)?;
                    qtypes.push(serde_json::Value::from(cur.read_u16_be()?));
                }
                if !qtypes.is_empty() {
                    rule.extra_source_fields
                        .insert("query_type".into(), serde_json::Value::Array(qtypes));
                }
            }
            0x04 => {
                // DomainRegex is OR'd within the domain matcher. Preserve raw patterns for
                // decompile and compile valid regex-lite patterns; unsupported patterns (e.g.
                // lookaround) set `had_skipped_or` so inverted rules stay fail-closed.
                for pat in cur.read_string_list(budget)? {
                    let trimmed = pat.trim();
                    if trimmed.is_empty() {
                        bail!("empty domain_regex in SRS rule-set");
                    }
                    budget.charge_regex()?;
                    match regex_lite::RegexBuilder::new(trimmed)
                        .case_insensitive(true)
                        .size_limit(MAX_RULE_REGEX_SIZE)
                        .build()
                    {
                        Ok(re) => rule.compiled_regexes.push(re),
                        Err(_) => had_skipped_or = true,
                    }
                    rule.domain_regexes.push(trimmed.to_string());
                }
            }
            0x01 | 0x0B | 0x0C | 0x0D | 0x0E | 0x0F | 0x11 | 0x17 => {
                had_skipped_and = true;
                let vals = cur.read_string_values(budget)?;
                let field_name = match item {
                    0x01 => "network",
                    0x0B => "process_name",
                    0x0C => "process_path",
                    0x0D => "package_name",
                    0x0E => "wifi_ssid",
                    0x0F => "wifi_bssid",
                    0x11 => "process_path_regex",
                    0x17 => "package_name_regex",
                    _ => unreachable!(),
                };
                if !vals.is_empty() {
                    rule.extra_source_fields
                        .insert(field_name.into(), serde_json::Value::Array(vals));
                }
            }
            0x02 => {
                parse_srs_domain_matcher(&mut rule, cur, budget)?;
            }
            0x10 => {
                had_skipped_and = true;
                parse_srs_adguard_matcher(&mut rule, cur, budget)?;
            }
            0x03 => {
                for s in cur.read_string_list(budget)? {
                    let low = s.trim().to_ascii_lowercase();
                    if low.is_empty() {
                        bail!("empty domain_keyword in SRS rule-set");
                    }
                    rule.domain_keywords.push(low);
                }
            }
            0x05 | 0x06 => {
                if item == 0x05 {
                    had_skipped_and = true;
                }
                let ip_ver = cur.read_u8()?;
                if ip_ver != 1 {
                    bail!("unsupported SRS ipset version {ip_ver}");
                }
                let ranges = cur.read_u64_be()?;
                let ranges_n = usize::try_from(ranges)
                    .ok()
                    .filter(|&n| n <= MAX_SRS_ITEMS)
                    .ok_or_else(|| {
                        anyhow::anyhow!("SRS ipset range count {ranges} out of bounds")
                    })?;
                let mut src_values: Vec<serde_json::Value> = Vec::new();
                let mut tmp_cidrs: Vec<IpNet> = Vec::new();
                for _ in 0..ranges_n {
                    let from = cur.read_ip_bytes()?;
                    let to = cur.read_ip_bytes()?;
                    if item == 0x06 {
                        budget.charge_cidr()?;
                        rule.ip_cidrs.push_range(from, to)?;
                    } else {
                        tmp_cidrs.clear();
                        push_ip_range_as_cidrs(from, to, &mut tmp_cidrs, budget)?;
                        for cidr in tmp_cidrs.drain(..) {
                            let s = cidr.to_string();
                            budget.charge_bytes(
                                s.len()
                                    .saturating_add(std::mem::size_of::<serde_json::Value>()),
                            )?;
                            src_values.push(serde_json::Value::String(s));
                        }
                    }
                }
                if item == 0x05 && !src_values.is_empty() {
                    rule.extra_source_fields.insert(
                        "source_ip_cidr".into(),
                        serde_json::Value::Array(src_values),
                    );
                }
            }
            0x07 | 0x09 => {
                if item == 0x07 {
                    had_skipped_and = true;
                }
                let n = cur.read_count(MAX_SRS_ITEMS)?;
                let mut src_ports = Vec::with_capacity(if item == 0x07 { n.min(64) } else { 0 });
                for _ in 0..n {
                    let p = cur.read_u16_be()?;
                    if item == 0x09 {
                        budget.charge_item(8)?;
                        rule.ports.insert(p);
                    } else {
                        budget.charge_json_value(0)?;
                        src_ports.push(serde_json::Value::from(p));
                    }
                }
                if item == 0x07 && !src_ports.is_empty() {
                    rule.extra_source_fields
                        .insert("source_port".into(), serde_json::Value::Array(src_ports));
                }
            }
            0x08 | 0x0A => {
                if item == 0x08 {
                    had_skipped_and = true;
                }
                let list = cur.read_string_list(budget)?;
                if item == 0x0A {
                    for r in list {
                        rule.port_ranges.push(parse_port_range(&r)?);
                    }
                } else if !list.is_empty() {
                    let mut normalized = Vec::with_capacity(list.len().min(64));
                    for r in list {
                        let (lo, hi) = parse_port_range(&r)?;
                        budget.charge_bytes(std::mem::size_of::<serde_json::Value>())?;
                        normalized.push(serde_json::Value::String(format!("{lo}:{hi}")));
                    }
                    rule.extra_source_fields.insert(
                        "source_port_range".into(),
                        serde_json::Value::Array(normalized),
                    );
                }
            }
            0x12 => {
                had_skipped_and = true;
                let n = cur.read_count(MAX_SRS_ITEMS)?;
                let bytes = cur.read_bytes(n)?;
                if !bytes.is_empty() {
                    let mut names = Vec::with_capacity(bytes.len().min(64));
                    for &b in bytes {
                        let name = srs_interface_type_name(b);
                        budget.charge_json_value(name.len())?;
                        names.push(serde_json::Value::String(name));
                    }
                    rule.extra_source_fields
                        .insert("network_type".into(), serde_json::Value::Array(names));
                }
            }
            0x13 => {
                had_skipped_and = true;
                budget.charge_item(32)?;
                rule.extra_source_fields
                    .insert("network_is_expensive".into(), serde_json::json!(true));
            }
            0x14 => {
                had_skipped_and = true;
                budget.charge_item(32)?;
                rule.extra_source_fields
                    .insert("network_is_constrained".into(), serde_json::json!(true));
            }
            0x15 => {
                // SRS v4+ (`common/srs/binary.go` ruleItemNetworkInterfaceAddress):
                // TypedMap<InterfaceType(u8), []netip.Prefix> encoded via ReadPrefix.
                had_skipped_and = true;
                let entries = cur.read_count(MAX_SRS_ITEMS)?;
                let mut map = serde_json::Map::new();
                for _ in 0..entries {
                    let iface_type = cur.read_u8()?;
                    let key = srs_interface_type_name(iface_type);
                    budget.charge_string(key.len())?;
                    let prefix_count = cur.read_count(MAX_SRS_ITEMS)?;
                    let mut prefixes = Vec::with_capacity(prefix_count.min(64));
                    for _ in 0..prefix_count {
                        budget.charge_cidr()?;
                        let s = read_srs_prefix(cur)?.to_string();
                        budget.charge_bytes(
                            s.len()
                                .saturating_add(std::mem::size_of::<serde_json::Value>()),
                        )?;
                        prefixes.push(serde_json::Value::String(s));
                    }
                    map.insert(key, serde_json::Value::Array(prefixes));
                }
                if !map.is_empty() {
                    rule.extra_source_fields.insert(
                        "network_interface_address".into(),
                        serde_json::Value::Object(map),
                    );
                }
            }
            0x16 => {
                // SRS v4+ (`common/srs/binary.go` ruleItemDefaultInterfaceAddress):
                // []netip.Prefix encoded via ReadPrefix.
                had_skipped_and = true;
                let prefix_count = cur.read_count(MAX_SRS_ITEMS)?;
                let mut prefixes = Vec::with_capacity(prefix_count.min(64));
                for _ in 0..prefix_count {
                    budget.charge_cidr()?;
                    let s = read_srs_prefix(cur)?.to_string();
                    budget.charge_bytes(
                        s.len()
                            .saturating_add(std::mem::size_of::<serde_json::Value>()),
                    )?;
                    prefixes.push(serde_json::Value::String(s));
                }
                if !prefixes.is_empty() {
                    rule.extra_source_fields.insert(
                        "default_interface_address".into(),
                        serde_json::Value::Array(prefixes),
                    );
                }
            }
            other => {
                bail!("unsupported SRS rule item tag {other:#04x}");
            }
        }
    }
}

fn srs_interface_type_name(code: u8) -> String {
    match code {
        0 => "wifi".to_string(),
        1 => "cellular".to_string(),
        2 => "ethernet".to_string(),
        3 => "other".to_string(),
        other => format!("unknown_{other}"),
    }
}

/// Reads an upstream sing-box `srs.ReadPrefix`: `[uvarint addrLen (4|16)][addrBytes][u8 bits]`.
fn read_srs_prefix(cur: &mut SrsCursor<'_>) -> Result<IpNet> {
    let ip = cur.read_ip_bytes()?;
    let bits = cur.read_u8()?;
    IpNet::new(ip, bits).map_err(|e| anyhow::anyhow!("invalid SRS prefix {ip}/{bits}: {e}"))
}

/// Zero-copy bit lookup inside a big-endian `u64` bitmap slice (`&[u8]` of `words * 8` bytes).
#[inline]
fn get_be_u64_bit(bytes: &[u8], idx: usize) -> bool {
    let w = idx / 64;
    let b = idx % 64;
    let off = w * 8 + 7 - (b / 8);
    off < bytes.len() && ((bytes[off] >> (b % 8)) & 1) != 0
}

/// Parses sing-box `domain.Matcher` succinct trie (`version=0` or `1`, `leaves` u64 slice,
/// `label_bitmap` u64 slice, `labels` byte slice) using a compact O(N) parent-pointer arena
/// (8 bytes/node, zero path-Vec cloning, zero-copy bitmaps) to prevent OOM on embedded routers.
fn parse_srs_domain_matcher(
    rule: &mut DefaultRuleSet,
    cur: &mut SrsCursor<'_>,
    budget: &mut RuleSetBudget,
) -> Result<()> {
    let ver = cur.read_u8()?;
    if ver > 1 {
        bail!("unsupported SRS domain.Matcher version {ver}");
    }
    let leaf_words_n = cur.read_count(MAX_SRS_ITEMS)?;
    let leaf_bytes_n = leaf_words_n
        .checked_mul(8)
        .filter(|&n| n <= cur.remaining())
        .ok_or_else(|| {
            anyhow::anyhow!("SRS domain.Matcher leaves word count exceeds remaining bytes")
        })?;
    let leaves = cur.read_bytes(leaf_bytes_n)?;
    let lbm_words_n = cur.read_count(MAX_SRS_ITEMS)?;
    let lbm_bytes_n = lbm_words_n
        .checked_mul(8)
        .filter(|&n| n <= cur.remaining())
        .ok_or_else(|| {
            anyhow::anyhow!("SRS domain.Matcher label_bitmap word count exceeds remaining bytes")
        })?;
    let label_bitmap = cur.read_bytes(lbm_bytes_n)?;
    let label_bitmap_bits = lbm_words_n.saturating_mul(64);
    let labels_len = cur.read_count(MAX_SRS_TRIE_LABELS)?;
    let labels = cur.read_bytes(labels_len)?;

    const PREFIX_LABEL: u8 = 0x01;
    const ROOT_LABEL: u8 = 0x02;
    if labels.is_empty() {
        return Ok(());
    }

    #[derive(Clone, Copy)]
    struct TrieNode {
        parent: u32,
        ch: u8,
        /// `u16::MAX` marks terminal/overlong sentinel nodes whose subtrees are not emitted.
        depth: u16,
    }

    let mut nodes: Vec<TrieNode> = Vec::with_capacity(labels.len().min(4096).saturating_add(1));
    nodes.push(TrieNode {
        parent: 0,
        ch: 0,
        depth: 0,
    });
    let mut fwd = Vec::with_capacity(256);
    let reconstruct = |nodes: &[TrieNode], mut idx: usize, out: &mut Vec<u8>| {
        out.clear();
        while idx != 0 {
            let n = nodes[idx];
            out.push(n.ch);
            idx = n.parent as usize;
        }
    };

    let mut bm_idx = 0usize;
    let mut label_idx = 0usize;
    let mut node_id = 0usize;

    while node_id < nodes.len() {
        let cur_depth = nodes[node_id].depth;
        if cur_depth > 0 && cur_depth != u16::MAX && get_be_u64_bit(leaves, node_id) {
            reconstruct(&nodes, node_id, &mut fwd);
            if let Ok(s) = std::str::from_utf8(&fwd) {
                if let Some(after_lf) = s.strip_prefix('\n') {
                    // sagernet/sing `common/domain/matcher.go` (SRS v2+): `rootLabel = '\n'` (0x0a)
                    // encodes non-dotted `domain_suffix` matching both apex and subdomains.
                    let norm = normalize_suffix(after_lf);
                    if !norm.is_empty() {
                        budget.charge_string(norm.len())?;
                        rule.domain_suffixes.insert(norm);
                    }
                } else if let Some(after_cr) = s.strip_prefix('\r') {
                    // sagernet/sing `common/domain/matcher.go`: `prefixLabel = '\r'` (0x0d)
                    // `\r.example.com` matches strict subdomains (`*.example.com`), while
                    // bare `example.com` is emitted as a separate exact leaf node.
                    if let Some(sub) = after_cr.strip_prefix('.') {
                        let norm = normalize_suffix(sub);
                        if !norm.is_empty() {
                            budget.charge_string(norm.len())?;
                            rule.domain_subdomains.insert(norm);
                        }
                    } else {
                        let norm = normalize_suffix(after_cr);
                        if !norm.is_empty() {
                            budget.charge_string(norm.len())?;
                            rule.domain_suffixes.insert(norm);
                        }
                    }
                } else if let Some(suf) = s.strip_prefix('.') {
                    let norm = normalize_suffix(suf);
                    if !norm.is_empty() {
                        budget.charge_string(norm.len())?;
                        rule.domain_subdomains.insert(norm);
                    }
                } else {
                    let norm = normalize_host(s);
                    if !norm.is_empty() {
                        budget.charge_string(norm.len())?;
                        rule.domains.insert(norm);
                    }
                }
            }
        }
        // Iterate outgoing edges of `node_id` in label_bitmap until a 1-bit terminates its edge list
        while bm_idx < label_bitmap_bits && !get_be_u64_bit(label_bitmap, bm_idx) {
            bm_idx += 1;
            if label_idx >= labels.len() {
                bail!(
                    "malformed SRS domain trie: label_bitmap references label past end of labels"
                );
            }
            if nodes.len() >= MAX_SRS_TRIE_NODES {
                bail!("SRS domain.Matcher trie node count exceeds {MAX_SRS_TRIE_NODES} limit");
            }
            let ch = labels[label_idx];
            label_idx += 1;
            if ch == PREFIX_LABEL || ch == ROOT_LABEL {
                // PREFIX_LABEL (0x01) on `.example.com` matches strict subdomains (`*.example.com`)
                // while ROOT_LABEL (0x02) or bare prefix matches domain + subdomains.
                if cur_depth > 0 && cur_depth != u16::MAX {
                    reconstruct(&nodes, node_id, &mut fwd);
                    if let Ok(s) = std::str::from_utf8(&fwd) {
                        if ch == PREFIX_LABEL
                            && let Some(sub) = s.strip_prefix('.')
                        {
                            let norm = normalize_suffix(sub);
                            if !norm.is_empty() {
                                budget.charge_string(norm.len())?;
                                rule.domain_subdomains.insert(norm);
                            }
                        } else {
                            let norm = normalize_suffix(s);
                            if !norm.is_empty() {
                                budget.charge_string(norm.len())?;
                                rule.domain_suffixes.insert(norm);
                            }
                        }
                    }
                }
                nodes.push(TrieNode {
                    parent: node_id as u32,
                    ch: 0,
                    depth: u16::MAX,
                });
            } else if cur_depth < 256 {
                nodes.push(TrieNode {
                    parent: node_id as u32,
                    ch,
                    depth: cur_depth + 1,
                });
            } else {
                nodes.push(TrieNode {
                    parent: node_id as u32,
                    ch: 0,
                    depth: u16::MAX,
                });
            }
        }
        if bm_idx >= label_bitmap_bits {
            bail!("malformed SRS domain trie: truncated label_bitmap");
        }
        bm_idx += 1; // consume terminating 1-bit
        node_id += 1;
    }
    if label_idx != labels.len() {
        bail!("malformed SRS domain trie: trailing unconsumed labels");
    }
    Ok(())
}

/// Parses sing-box `domain.AdGuardMatcher` succinct trie (`tag 0x10`) and recovers the
/// original AdGuard rule lines per `sagernet/sing/common/domain/adguard_matcher.go` (`Dump()`).
/// Stored in `extra_source_fields["adguard_domain"]` while the rule stays fail-closed at runtime.
fn parse_srs_adguard_matcher(
    rule: &mut DefaultRuleSet,
    cur: &mut SrsCursor<'_>,
    budget: &mut RuleSetBudget,
) -> Result<()> {
    let ver = cur.read_u8()?;
    if ver > 1 {
        bail!("unsupported SRS domain.AdGuardMatcher version {ver}");
    }
    let leaf_words_n = cur.read_count(MAX_SRS_ITEMS)?;
    let leaf_bytes_n = leaf_words_n
        .checked_mul(8)
        .filter(|&n| n <= cur.remaining())
        .ok_or_else(|| {
            anyhow::anyhow!("SRS AdGuardMatcher leaves word count exceeds remaining bytes")
        })?;
    let leaves = cur.read_bytes(leaf_bytes_n)?;
    let lbm_words_n = cur.read_count(MAX_SRS_ITEMS)?;
    let lbm_bytes_n = lbm_words_n
        .checked_mul(8)
        .filter(|&n| n <= cur.remaining())
        .ok_or_else(|| {
            anyhow::anyhow!("SRS AdGuardMatcher label_bitmap word count exceeds remaining bytes")
        })?;
    let label_bitmap = cur.read_bytes(lbm_bytes_n)?;
    let label_bitmap_bits = lbm_words_n.saturating_mul(64);
    let labels_len = cur.read_count(MAX_SRS_TRIE_LABELS)?;
    let labels = cur.read_bytes(labels_len)?;
    if labels.is_empty() {
        return Ok(());
    }

    #[derive(Clone, Copy)]
    struct AgNode {
        parent: u32,
        ch: u8,
        depth: u16,
    }
    let mut nodes: Vec<AgNode> = Vec::with_capacity(labels.len().min(4096).saturating_add(1));
    nodes.push(AgNode {
        parent: 0,
        ch: 0,
        depth: 0,
    });
    let mut fwd = Vec::with_capacity(256);
    let mut lines: Vec<String> = Vec::new();
    let mut bm_idx = 0usize;
    let mut label_idx = 0usize;
    let mut node_id = 0usize;

    while node_id < nodes.len() {
        let cur_depth = nodes[node_id].depth;
        if cur_depth > 0 && cur_depth != u16::MAX && get_be_u64_bit(leaves, node_id) {
            if lines.len() >= MAX_SRS_ITEMS {
                bail!("SRS AdGuardMatcher item count exceeds {MAX_SRS_ITEMS} limit");
            }
            fwd.clear();
            let mut idx = node_id;
            while idx != 0 {
                let n = nodes[idx];
                fwd.push(n.ch);
                idx = n.parent as usize;
            }
            if let Ok(s) = std::str::from_utf8(&fwd)
                && !s.is_empty()
            {
                let (is_suffix, has_start, mut body) = if let Some(rest) = s.strip_prefix('\r') {
                    (false, false, rest)
                } else if let Some(rest) = s.strip_prefix('\n') {
                    (true, false, rest)
                } else {
                    (false, true, s)
                };
                let has_end = if let Some(rest) = body.strip_suffix('\x08') {
                    body = rest;
                    false
                } else {
                    true
                };
                let mut line = String::with_capacity(body.len() + 3);
                if is_suffix {
                    line.push_str("||");
                } else if has_start {
                    line.push('|');
                }
                line.push_str(body);
                if has_end {
                    line.push('^');
                }
                budget.charge_json_value(line.len())?;
                lines.push(line);
            }
        }
        while bm_idx < label_bitmap_bits && !get_be_u64_bit(label_bitmap, bm_idx) {
            bm_idx += 1;
            if label_idx >= labels.len() {
                bail!(
                    "malformed SRS AdGuard trie: label_bitmap references label past end of labels"
                );
            }
            if nodes.len() >= MAX_SRS_TRIE_NODES {
                bail!("SRS AdGuardMatcher trie node count exceeds {MAX_SRS_TRIE_NODES} limit");
            }
            let ch = labels[label_idx];
            label_idx += 1;
            if cur_depth < 256 {
                nodes.push(AgNode {
                    parent: node_id as u32,
                    ch,
                    depth: cur_depth + 1,
                });
            } else {
                nodes.push(AgNode {
                    parent: node_id as u32,
                    ch: 0,
                    depth: u16::MAX,
                });
            }
        }
        if bm_idx >= label_bitmap_bits {
            bail!("malformed SRS AdGuard trie: truncated label_bitmap");
        }
        bm_idx += 1;
        node_id += 1;
    }
    if label_idx != labels.len() {
        bail!("malformed SRS AdGuard trie: trailing unconsumed labels");
    }
    if !lines.is_empty() {
        lines.sort();
        lines.dedup();
        let vals = lines.into_iter().map(serde_json::Value::String).collect();
        rule.extra_source_fields
            .insert("adguard_domain".into(), serde_json::Value::Array(vals));
    }
    Ok(())
}

struct SrsCursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> SrsCursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn read_u8(&mut self) -> Result<u8> {
        if self.pos >= self.data.len() {
            bail!("unexpected EOF in SRS");
        }
        let b = self.data[self.pos];
        self.pos += 1;
        Ok(b)
    }

    fn read_u16_be(&mut self) -> Result<u16> {
        let b = self.read_bytes(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn read_u64_be(&mut self) -> Result<u64> {
        let b = self.read_bytes(8)?;
        Ok(u64::from_be_bytes(b.try_into().unwrap()))
    }

    fn read_bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| anyhow::anyhow!("SRS length overflow reading {n} bytes"))?;
        if end > self.data.len() {
            bail!("unexpected EOF reading {n} bytes in SRS");
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_uvarint(&mut self) -> Result<u64> {
        let mut x = 0u64;
        let mut s = 0u32;
        for i in 0..10 {
            let b = self.read_u8()?;
            if b < 0x80 {
                if i == 9 && b > 1 {
                    bail!("uvarint overflow on 10th byte in SRS");
                }
                return Ok(x | ((b as u64) << s));
            }
            x |= ((b & 0x7f) as u64) << s;
            s += 7;
        }
        bail!("uvarint overflow in SRS")
    }

    fn read_count(&mut self, max: usize) -> Result<usize> {
        let v = self.read_uvarint()?;
        let n = usize::try_from(v).map_err(|_| anyhow::anyhow!("SRS count {v} overflows usize"))?;
        if n > max {
            bail!("SRS count {n} exceeds limit {max}");
        }
        Ok(n)
    }

    fn read_string_list(&mut self, budget: &mut RuleSetBudget) -> Result<Vec<String>> {
        let n = self.read_count(MAX_SRS_ITEMS)?;
        let mut out = Vec::with_capacity(n.min(4096));
        for _ in 0..n {
            let len = self.read_count(65_536)?;
            let bytes = self.read_bytes(len)?;
            let s = String::from_utf8_lossy(bytes).into_owned();
            budget.charge_string(s.len())?;
            out.push(s);
        }
        Ok(out)
    }

    fn read_string_values(&mut self, budget: &mut RuleSetBudget) -> Result<Vec<serde_json::Value>> {
        let n = self.read_count(MAX_SRS_ITEMS)?;
        let mut out = Vec::with_capacity(n.min(4096));
        for _ in 0..n {
            let len = self.read_count(65_536)?;
            let bytes = self.read_bytes(len)?;
            let s = String::from_utf8_lossy(bytes).into_owned();
            budget.charge_json_value(s.len())?;
            out.push(serde_json::Value::String(s));
        }
        Ok(out)
    }

    fn read_ip_bytes(&mut self) -> Result<IpAddr> {
        let len = self.read_count(16)?;
        let b = self.read_bytes(len)?;
        match len {
            4 => Ok(IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3]))),
            16 => {
                let mut a = [0u8; 16];
                a.copy_from_slice(b);
                Ok(IpAddr::V6(Ipv6Addr::from(a)))
            }
            _ => bail!("invalid IP length {len} in SRS"),
        }
    }
}

fn push_ip_range_as_cidrs(
    from: IpAddr,
    to: IpAddr,
    out: &mut Vec<IpNet>,
    budget: &mut RuleSetBudget,
) -> Result<()> {
    match (from, to) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let mut start = u32::from(a);
            let end = u32::from(b);
            if start > end {
                bail!("invalid SRS IPv4 range: start {a} > end {b}");
            }
            while start <= end {
                let mut max_bits = start.trailing_zeros().min(32);
                while max_bits > 0 {
                    let size = 1u64 << max_bits;
                    if (start as u64) + size - 1 <= end as u64 {
                        break;
                    }
                    max_bits -= 1;
                }
                let prefix = (32 - max_bits) as u8;
                if let Ok(net) = ipnet::Ipv4Net::new(Ipv4Addr::from(start), prefix) {
                    budget.charge_cidr()?;
                    out.push(IpNet::V4(net));
                }
                let step = 1u64 << max_bits;
                if (start as u64) + step > u32::MAX as u64 {
                    break;
                }
                start = ((start as u64) + step) as u32;
            }
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let mut start = u128::from(a);
            let end = u128::from(b);
            if start > end {
                bail!("invalid SRS IPv6 range: start {a} > end {b}");
            }
            while start <= end {
                let mut max_bits = start.trailing_zeros().min(127);
                if start == 0 && end == u128::MAX {
                    if let Ok(net) = ipnet::Ipv6Net::new(Ipv6Addr::UNSPECIFIED, 0) {
                        budget.charge_cidr()?;
                        out.push(IpNet::V6(net));
                    }
                    break;
                }
                while max_bits > 0 {
                    let size_minus_1 = (1u128 << max_bits) - 1;
                    if start.checked_add(size_minus_1).is_some_and(|hi| hi <= end) {
                        break;
                    }
                    max_bits -= 1;
                }
                let prefix = (128 - max_bits) as u8;
                if let Ok(net) = ipnet::Ipv6Net::new(Ipv6Addr::from(start), prefix) {
                    budget.charge_cidr()?;
                    out.push(normalize_ip_net(IpNet::V6(net)));
                }
                let step = 1u128 << max_bits;
                let Some(next) = start.checked_add(step) else {
                    break;
                };
                start = next;
            }
        }
        _ => bail!("mismatched IP address families in SRS range: {from}..={to}"),
    }
    Ok(())
}

pub fn normalize_host(s: &str) -> String {
    s.trim().trim_end_matches('.').to_ascii_lowercase()
}

pub fn normalize_suffix(s: &str) -> String {
    s.trim()
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

pub fn matches_suffix_set(suffixes: &HashSet<String>, domain: &str) -> bool {
    if suffixes.contains(domain) {
        return true;
    }
    matches_strict_subdomain_set(suffixes, domain)
}

pub fn matches_strict_subdomain_set(suffixes: &HashSet<String>, domain: &str) -> bool {
    let mut rem = domain;
    while let Some(dot) = rem.find('.') {
        rem = &rem[dot + 1..];
        if suffixes.contains(rem) {
            return true;
        }
    }
    false
}

fn normalize_ip_net(net: IpNet) -> IpNet {
    if let IpNet::V6(v6net) = net
        && v6net.prefix_len() >= 96
        && let Some(v4) = v6net.network().to_ipv4_mapped()
        && let Ok(v4net) = ipnet::Ipv4Net::new(v4, v6net.prefix_len() - 96)
    {
        return IpNet::V4(v4net);
    }
    net
}

pub fn parse_ip_or_cidr(s: &str) -> Result<IpNet> {
    let trimmed = s.trim();
    if let Ok(net) = trimmed.parse::<IpNet>() {
        return Ok(normalize_ip_net(net));
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(IpNet::from(crate::autolist::unwrap_v4_mapped(ip)));
    }
    bail!("invalid ip or cidr: '{trimmed}'")
}

pub fn parse_port_range(s: &str) -> Result<(u16, u16)> {
    let trimmed = s.trim();
    let (a, b) = trimmed
        .split_once(':')
        .or_else(|| trimmed.split_once('-'))
        .ok_or_else(|| anyhow::anyhow!("invalid port_range '{trimmed}'"))?;
    let lo: u16 = if a.is_empty() { 0 } else { a.parse()? };
    let hi: u16 = if b.is_empty() { 65535 } else { b.parse()? };
    if lo > hi {
        bail!("invalid port_range '{trimmed}': start > end");
    }
    Ok((lo, hi))
}

fn rule_to_source_json(
    rule: &RuleSetRule,
    budget: &mut RuleSetBudget,
) -> Result<serde_json::Value> {
    match rule {
        RuleSetRule::Default(d) => {
            if d.unsatisfiable && d.extra_source_fields.is_empty() {
                bail!("cannot decompile unsatisfiable rule with omitted AND-constraints");
            }
            let mut obj = serde_json::Map::new();
            for (k, v) in &d.extra_source_fields {
                obj.insert(k.clone(), v.clone());
            }
            // Fold exact + strict-subdomain pairs (`example.com` + `.example.com`) back into
            // canonical `domain_suffix: ["example.com"]` so decompile matches sing-box output.
            let mut folded_suffixes: HashSet<String> = d.domain_suffixes.clone();
            let mut remaining_domains: Vec<&str> = Vec::new();
            let mut remaining_subdomains: Vec<&str> = Vec::new();
            for dom in &d.domains {
                if d.domain_subdomains.contains(dom) {
                    folded_suffixes.insert(dom.clone());
                } else if !folded_suffixes.contains(dom) {
                    remaining_domains.push(dom.as_str());
                }
            }
            for sub in &d.domain_subdomains {
                if !folded_suffixes.contains(sub) {
                    remaining_subdomains.push(sub.as_str());
                }
            }
            if !remaining_domains.is_empty() {
                remaining_domains.sort_unstable();
                obj.insert("domain".into(), serde_json::json!(remaining_domains));
            }
            if !folded_suffixes.is_empty() || !remaining_subdomains.is_empty() {
                let mut v: Vec<String> =
                    Vec::with_capacity(folded_suffixes.len() + remaining_subdomains.len());
                v.extend(folded_suffixes);
                v.extend(remaining_subdomains.into_iter().map(|s| format!(".{s}")));
                v.sort();
                v.dedup();
                obj.insert("domain_suffix".into(), serde_json::json!(v));
            }
            if !d.domain_keywords.is_empty() {
                let mut v = d.domain_keywords.clone();
                v.sort();
                v.dedup();
                obj.insert("domain_keyword".into(), serde_json::json!(v));
            }
            if !d.domain_regexes.is_empty() {
                let mut v = d.domain_regexes.clone();
                v.sort();
                v.dedup();
                obj.insert("domain_regex".into(), serde_json::json!(v));
            }
            if !d.ip_cidrs.is_empty() {
                let v: Vec<String> = d
                    .ip_cidrs
                    .to_cidrs_bounded(budget)?
                    .into_iter()
                    .map(|net| net.to_string())
                    .collect();
                obj.insert("ip_cidr".into(), serde_json::json!(v));
            }
            if !d.ports.is_empty() {
                let mut v: Vec<u16> = d.ports.iter().copied().collect();
                v.sort_unstable();
                obj.insert("port".into(), serde_json::json!(v));
            }
            if !d.port_ranges.is_empty() {
                let v: Vec<String> = d
                    .port_ranges
                    .iter()
                    .map(|(lo, hi)| format!("{lo}:{hi}"))
                    .collect();
                obj.insert("port_range".into(), serde_json::json!(v));
            }
            if d.invert {
                obj.insert("invert".into(), serde_json::json!(true));
            }
            Ok(serde_json::Value::Object(obj))
        }
        RuleSetRule::Logical {
            is_and,
            rules,
            invert,
        } => {
            let mut obj = serde_json::Map::new();
            obj.insert("type".into(), serde_json::json!("logical"));
            obj.insert(
                "mode".into(),
                serde_json::json!(if *is_and { "and" } else { "or" }),
            );
            let mut rendered = Vec::with_capacity(rules.len());
            for sub in rules {
                rendered.push(rule_to_source_json(sub, budget)?);
            }
            obj.insert("rules".into(), serde_json::Value::Array(rendered));
            if *invert {
                obj.insert("invert".into(), serde_json::json!(true));
            }
            Ok(serde_json::Value::Object(obj))
        }
    }
}

fn write_uvarint(out: &mut Vec<u8>, mut x: u64) {
    while x >= 0x80 {
        out.push(((x as u8) & 0x7f) | 0x80);
        x >>= 7;
    }
    out.push(x as u8);
}

fn write_string_list(out: &mut Vec<u8>, items: &[String]) {
    write_uvarint(out, items.len() as u64);
    for s in items {
        let b = s.as_bytes();
        write_uvarint(out, b.len() as u64);
        out.extend_from_slice(b);
    }
}

#[derive(Clone, Copy, Default)]
struct TrieBuildNode {
    ch: u8,
    leaf: bool,
    /// Index of first child in sorted ascending `ch` order (`0` = none; root is always index `0`).
    first_child: u32,
    /// Index of next sibling in sorted ascending `ch` order (`0` = none).
    next_sibling: u32,
}

/// Zero-per-node-allocation flat-arena reverse-byte trie builder (12 bytes/node, O(1) stack depth
/// on Drop, safe for 64 MiB RAM / 128 KiB stacks on 32-bit MIPS32 routers).
struct TrieBuilder {
    nodes: Vec<TrieBuildNode>,
}

impl TrieBuilder {
    fn new() -> Self {
        Self {
            nodes: vec![TrieBuildNode::default()],
        }
    }

    fn insert_rev(&mut self, bytes: &[u8], budget: &mut RuleSetBudget) -> Result<()> {
        let mut cur = 0usize;
        for &b in bytes.iter().rev() {
            let mut prev = 0usize;
            let mut child = self.nodes[cur].first_child as usize;
            let mut found = None;
            while child != 0 {
                let c_ch = self.nodes[child].ch;
                if c_ch == b {
                    found = Some(child);
                    break;
                }
                if c_ch > b {
                    break;
                }
                prev = child;
                child = self.nodes[child].next_sibling as usize;
            }
            cur = if let Some(existing) = found {
                existing
            } else {
                if self.nodes.len() >= MAX_SRS_TRIE_NODES {
                    bail!("SRS domain.Matcher trie node count exceeds {MAX_SRS_TRIE_NODES} limit");
                }
                budget.charge_bytes(std::mem::size_of::<TrieBuildNode>())?;
                let next = self.nodes.len();
                self.nodes.push(TrieBuildNode {
                    ch: b,
                    leaf: false,
                    first_child: 0,
                    next_sibling: child as u32,
                });
                if prev == 0 {
                    self.nodes[cur].first_child = next as u32;
                } else {
                    self.nodes[prev].next_sibling = next as u32;
                }
                next
            };
        }
        self.nodes[cur].leaf = true;
        Ok(())
    }

    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut leaf_bits: Vec<bool> = Vec::with_capacity(self.nodes.len());
        let mut lbm_bits: Vec<bool> = Vec::with_capacity(self.nodes.len().saturating_mul(2));
        let mut labels: Vec<u8> = Vec::with_capacity(self.nodes.len());
        let mut queue: VecDeque<usize> = VecDeque::new();
        queue.push_back(0);

        while let Some(node_idx) = queue.pop_front() {
            let node = self.nodes[node_idx];
            leaf_bits.push(node.leaf);
            let mut child_idx = node.first_child as usize;
            while child_idx != 0 {
                let child = self.nodes[child_idx];
                lbm_bits.push(false);
                if labels.len() >= MAX_SRS_TRIE_LABELS {
                    bail!(
                        "SRS domain.Matcher trie label count exceeds {MAX_SRS_TRIE_LABELS} limit"
                    );
                }
                labels.push(child.ch);
                queue.push_back(child_idx);
                child_idx = child.next_sibling as usize;
            }
            lbm_bits.push(true);
        }

        let pack_words = |bits: &[bool]| -> Vec<u64> {
            let mut words = vec![0u64; bits.len().div_ceil(64)];
            for (idx, &bit) in bits.iter().enumerate() {
                if bit {
                    words[idx / 64] |= 1u64 << (idx % 64);
                }
            }
            words
        };
        let leaf_words = pack_words(&leaf_bits);
        let lbm_words = pack_words(&lbm_bits);

        out.push(0); // domain.Matcher version 0
        write_uvarint(out, leaf_words.len() as u64);
        for w in leaf_words {
            out.extend_from_slice(&w.to_be_bytes());
        }
        write_uvarint(out, lbm_words.len() as u64);
        for w in lbm_words {
            out.extend_from_slice(&w.to_be_bytes());
        }
        write_uvarint(out, labels.len() as u64);
        out.extend_from_slice(&labels);
        Ok(())
    }
}

/// Encodes domains & domain suffixes into sing-box `domain.Matcher` v0 succinct trie bytes
/// (matching `sagernet/sing` `common/domain/matcher.go`).
fn encode_srs_domain_matcher(
    out: &mut Vec<u8>,
    domains: &[String],
    suffixes: &[String],
    budget: &mut RuleSetBudget,
) -> Result<()> {
    let mut trie = TrieBuilder::new();
    for d in domains {
        let norm = normalize_host(d);
        if norm.is_empty() || norm.starts_with('.') || norm.bytes().any(|b| b <= 0x20 || b == 0x7f)
        {
            bail!("invalid domain matcher '{d}' in source rule-set");
        }
        if norm.len() > MAX_SRS_DOMAIN_BYTES {
            bail!("domain '{d}' exceeds {MAX_SRS_DOMAIN_BYTES}-byte SRS limit");
        }
        budget.charge_string(norm.len())?;
        trie.insert_rev(norm.as_bytes(), budget)?;
    }
    for s in suffixes {
        let trimmed = s.trim();
        if let Some(sub) = trimmed.strip_prefix('.') {
            let norm = normalize_suffix(sub);
            if norm.is_empty() || norm.bytes().any(|b| b <= 0x20 || b == 0x7f) {
                bail!("invalid domain_suffix matcher '{s}' in source rule-set");
            }
            if norm.len() > MAX_SRS_DOMAIN_BYTES {
                bail!("domain_suffix '{s}' exceeds {MAX_SRS_DOMAIN_BYTES}-byte SRS limit");
            }
            budget.charge_string(norm.len())?;
            let mut key = Vec::with_capacity(norm.len() + 2);
            key.push(b'\r');
            key.push(b'.');
            key.extend_from_slice(norm.as_bytes());
            trie.insert_rev(&key, budget)?;
        } else {
            let norm = normalize_suffix(trimmed);
            if norm.is_empty() || norm.bytes().any(|b| b <= 0x20 || b == 0x7f) {
                bail!("invalid domain_suffix matcher '{s}' in source rule-set");
            }
            if norm.len() > MAX_SRS_DOMAIN_BYTES {
                bail!("domain_suffix '{s}' exceeds {MAX_SRS_DOMAIN_BYTES}-byte SRS limit");
            }
            budget.charge_string(norm.len())?;
            trie.insert_rev(norm.as_bytes(), budget)?;
            let mut key = Vec::with_capacity(norm.len() + 2);
            key.push(b'\r');
            key.push(b'.');
            key.extend_from_slice(norm.as_bytes());
            trie.insert_rev(&key, budget)?;
        }
    }

    trie.encode_into(out)
}

/// Normalizes IP/CIDR entries into strictly sorted, disjoint, coalesced `(from, to)`
/// ranges with IPv4 preceding IPv6 — required by `go4.org/netipx.IPSet` in upstream `sing-box`.
fn normalize_srs_ip_ranges(cidrs: &[String]) -> Result<Vec<(IpAddr, IpAddr)>> {
    let mut v4: Vec<(u32, u32)> = Vec::new();
    let mut v6: Vec<(u128, u128)> = Vec::new();
    for c in cidrs {
        match parse_ip_or_cidr(c)? {
            IpNet::V4(net) => v4.push((u32::from(net.network()), u32::from(net.broadcast()))),
            IpNet::V6(net) => v6.push((u128::from(net.network()), u128::from(net.broadcast()))),
        }
    }
    v4.sort_unstable();
    let mut merged_v4: Vec<(u32, u32)> = Vec::with_capacity(v4.len());
    for (lo, hi) in v4 {
        if let Some(last) = merged_v4.last_mut()
            && lo <= last.1.saturating_add(1)
        {
            if hi > last.1 {
                last.1 = hi;
            }
        } else {
            merged_v4.push((lo, hi));
        }
    }
    v6.sort_unstable();
    let mut merged_v6: Vec<(u128, u128)> = Vec::with_capacity(v6.len());
    for (lo, hi) in v6 {
        if let Some(last) = merged_v6.last_mut()
            && lo <= last.1.saturating_add(1)
        {
            if hi > last.1 {
                last.1 = hi;
            }
        } else {
            merged_v6.push((lo, hi));
        }
    }
    let mut out = Vec::with_capacity(merged_v4.len() + merged_v6.len());
    for (lo, hi) in merged_v4 {
        out.push((
            IpAddr::V4(Ipv4Addr::from(lo)),
            IpAddr::V4(Ipv4Addr::from(hi)),
        ));
    }
    for (lo, hi) in merged_v6 {
        out.push((
            IpAddr::V6(Ipv6Addr::from(lo)),
            IpAddr::V6(Ipv6Addr::from(hi)),
        ));
    }
    Ok(out)
}

fn write_srs_ipset(out: &mut Vec<u8>, tag: u8, cidrs: &[String]) -> Result<()> {
    let ranges = normalize_srs_ip_ranges(cidrs)?;
    out.push(tag);
    out.push(1); // ipset version 1
    out.extend_from_slice(&(ranges.len() as u64).to_be_bytes());
    for (from, to) in ranges {
        write_ip_bytes(out, from);
        write_ip_bytes(out, to);
    }
    Ok(())
}

fn write_ip_bytes(out: &mut Vec<u8>, ip: IpAddr) {
    match ip {
        IpAddr::V4(v4) => {
            write_uvarint(out, 4);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            write_uvarint(out, 16);
            out.extend_from_slice(&v6.octets());
        }
    }
}

fn encode_srs_entry(
    out: &mut Vec<u8>,
    entry: &SourceRuleEntry,
    depth: usize,
    budget: &mut RuleSetBudget,
) -> Result<()> {
    if depth > MAX_SRS_DEPTH {
        bail!("rule-set logical nesting exceeds maximum depth {MAX_SRS_DEPTH}");
    }
    budget.charge_rule()?;
    let is_logical = match entry
        .rule_type
        .as_deref()
        .map(|t| t.trim().to_ascii_lowercase())
        .as_deref()
    {
        None | Some("") | Some("default") => false,
        Some("logical") => true,
        Some(other) => bail!("unsupported rule type '{other}' in rule-set"),
    };
    if is_logical {
        if entry.has_leaf_match_fields() {
            bail!("logical rule-set entry cannot combine leaf match fields with 'rules'");
        }
        let op: u8 = match entry
            .mode
            .as_deref()
            .map(|m| m.trim().to_ascii_lowercase())
            .as_deref()
        {
            Some("and") | None => 0,
            Some("or") => 1,
            Some(other) => bail!("unsupported logical mode '{other}'"),
        };
        out.push(1); // logical mode
        out.push(op);
        write_uvarint(out, entry.rules.len() as u64);
        for sub in &entry.rules {
            encode_srs_entry(out, sub, depth + 1, budget)?;
        }
        out.push(u8::from(entry.invert));
        return Ok(());
    }
    if !entry.rules.is_empty() || entry.mode.as_deref().is_some_and(|m| !m.trim().is_empty()) {
        bail!("rule-set entry sets 'rules' or 'mode' without type='logical'");
    }

    out.push(0); // default rule mode
    if !entry.network.0.is_empty() {
        for s in &entry.network.0 {
            budget.charge_string(s.len())?;
        }
        out.push(0x01);
        write_string_list(out, &entry.network.0);
    }
    if !entry.domain.0.is_empty() || !entry.domain_suffix.0.is_empty() {
        out.push(0x02);
        encode_srs_domain_matcher(out, &entry.domain.0, &entry.domain_suffix.0, budget)?;
    }
    if !entry.domain_keyword.0.is_empty() {
        let mut normalized = Vec::with_capacity(entry.domain_keyword.0.len().min(64));
        for k in &entry.domain_keyword.0 {
            let low = k.trim().to_ascii_lowercase();
            if low.is_empty() {
                bail!("empty domain_keyword matcher in source rule-set");
            }
            budget.charge_string(low.len())?;
            normalized.push(low);
        }
        out.push(0x03);
        write_string_list(out, &normalized);
    }
    if !entry.domain_regex.0.is_empty() {
        let mut normalized = Vec::with_capacity(entry.domain_regex.0.len().min(64));
        for pat in &entry.domain_regex.0 {
            let trimmed = pat.trim();
            if trimmed.is_empty() {
                bail!("empty domain_regex matcher in source rule-set");
            }
            budget.charge_string(trimmed.len())?;
            budget.charge_regex()?;
            regex_lite::RegexBuilder::new(trimmed)
                .case_insensitive(true)
                .size_limit(MAX_RULE_REGEX_SIZE)
                .build()
                .with_context(|| format!("invalid domain_regex '{pat}' in rule-set"))?;
            normalized.push(trimmed.to_string());
        }
        out.push(0x04);
        write_string_list(out, &normalized);
    }
    if !entry.source_ip_cidr.0.is_empty() {
        for _ in &entry.source_ip_cidr.0 {
            budget.charge_cidr()?;
        }
        write_srs_ipset(out, 0x05, &entry.source_ip_cidr.0)?;
    }
    if !entry.ip_cidr.0.is_empty() {
        for _ in &entry.ip_cidr.0 {
            budget.charge_cidr()?;
        }
        write_srs_ipset(out, 0x06, &entry.ip_cidr.0)?;
    }
    if !entry.source_port.0.is_empty() {
        for _ in &entry.source_port.0 {
            budget.charge_item(8)?;
        }
        out.push(0x07);
        write_uvarint(out, entry.source_port.0.len() as u64);
        for &p in &entry.source_port.0 {
            out.extend_from_slice(&p.to_be_bytes());
        }
    }
    if !entry.source_port_range.0.is_empty() {
        let mut normalized = Vec::with_capacity(entry.source_port_range.0.len().min(64));
        for r in &entry.source_port_range.0 {
            let (lo, hi) = parse_port_range(r)?;
            let s = format!("{lo}:{hi}");
            budget.charge_string(s.len())?;
            normalized.push(s);
        }
        out.push(0x08);
        write_string_list(out, &normalized);
    }
    if !entry.port.0.is_empty() {
        for _ in &entry.port.0 {
            budget.charge_item(8)?;
        }
        out.push(0x09);
        write_uvarint(out, entry.port.0.len() as u64);
        for &p in &entry.port.0 {
            out.extend_from_slice(&p.to_be_bytes());
        }
    }
    if !entry.port_range.0.is_empty() {
        let mut normalized = Vec::with_capacity(entry.port_range.0.len().min(64));
        for r in &entry.port_range.0 {
            let (lo, hi) = parse_port_range(r)?;
            let s = format!("{lo}:{hi}");
            budget.charge_string(s.len())?;
            normalized.push(s);
        }
        out.push(0x0A);
        write_string_list(out, &normalized);
    }
    if !entry.process_name.0.is_empty() {
        for s in &entry.process_name.0 {
            budget.charge_string(s.len())?;
        }
        out.push(0x0B);
        write_string_list(out, &entry.process_name.0);
    }
    if !entry.process_path.0.is_empty() {
        for s in &entry.process_path.0 {
            budget.charge_string(s.len())?;
        }
        out.push(0x0C);
        write_string_list(out, &entry.process_path.0);
    }
    if !entry.package_name.0.is_empty() {
        for s in &entry.package_name.0 {
            budget.charge_string(s.len())?;
        }
        out.push(0x0D);
        write_string_list(out, &entry.package_name.0);
    }
    out.push(0xFF);
    out.push(u8::from(entry.invert));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_range_decomposes_exactly() {
        let from: IpAddr = "2001:db8::0".parse().unwrap();
        let to: IpAddr = "2001:db8::3".parse().unwrap();
        let mut out = Vec::new();
        let mut budget = RuleSetBudget::default();
        push_ip_range_as_cidrs(from, to, &mut out, &mut budget).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].to_string(), "2001:db8::/126");
    }

    #[test]
    fn srs_cursor_rejects_uvarint_overflow() {
        // 10th byte = 0x02 overflows u64
        let bad = [0x80u8, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02];
        let mut c = SrsCursor::new(&bad);
        assert!(c.read_uvarint().is_err());
    }

    #[test]
    fn srs_parses_multi_rule_with_invert_byte() {
        use flate2::Compression;
        use flate2::write::ZlibEncoder;
        use std::io::Write;

        // Build a valid 2-rule SRS v1 payload:
        // Rule 1: port 443, 0xFF, invert=0
        // Rule 2: domain_keyword "youtube", 0xFF, invert=0
        let mut payload = vec![
            2, // rule_count = 2
            // Rule 1 (default mode=0)
            0, 0x09, // Port
            1,    // count=1
        ];
        payload.extend_from_slice(&443u16.to_be_bytes());
        payload.push(0xFF); // Final
        payload.push(0x00); // invert=false
        // Rule 2 (default mode=0)
        payload.push(0);
        payload.push(0x03); // DomainKeyword
        payload.push(1); // count=1
        payload.push(7); // len("youtube")
        payload.extend_from_slice(b"youtube");
        payload.push(0xFF); // Final
        payload.push(0x00); // invert=false

        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&payload).unwrap();
        let compressed = enc.finish().unwrap();

        let mut srs = Vec::from(&b"SRS"[..]);
        srs.push(1); // version 1
        srs.extend_from_slice(&compressed);

        let mut rs = RuleSetData::default();
        rs.parse_srs(&srs).unwrap();
        assert!(rs.matches_port(443));
        assert!(rs.matches_domain("m.youtube.com"));
    }

    #[test]
    fn srs_respects_logical_and_invert_and_root_label_suffix() {
        use flate2::Compression;
        use flate2::write::ZlibEncoder;
        use std::io::Write;

        // Logical AND rule: port 443 AND (NOT domain_keyword "exempt")
        let mut payload = vec![
            1, // rule_count = 1
            1, // mode = 1 (logical)
            0, // op = 0 (AND)
            2, // sub_n = 2
            // Sub-rule 1: port 443, invert=0
            0, 0x09, 1,
        ];
        payload.extend_from_slice(&443u16.to_be_bytes());
        payload.push(0xFF);
        payload.push(0x00);
        // Sub-rule 2: domain_keyword "exempt", invert=1
        payload.push(0);
        payload.push(0x03);
        payload.push(1);
        payload.push(6);
        payload.extend_from_slice(b"exempt");
        payload.push(0xFF);
        payload.push(0x01); // invert = true
        // Logical rule invert = false
        payload.push(0x00);

        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&payload).unwrap();
        let compressed = enc.finish().unwrap();
        let mut srs = Vec::from(&b"SRS"[..]);
        srs.push(1);
        srs.extend_from_slice(&compressed);

        let mut rs = RuleSetData::default();
        rs.parse_srs(&srs).unwrap();
        assert!(rs.matches(Some("example.com"), None, 443));
        assert!(!rs.matches(Some("exempt.example.com"), None, 443));
        assert!(!rs.matches(Some("example.com"), None, 80));

        // Verify ROOT_LABEL (0x02) in domain.Matcher matches both apex and subdomains ("a.b")
        // Trie for reverse("a.b") = ['b', '.', 'a', 0x02]
        // Nodes: 0 ->(b) 1 ->(.) 2 ->(a) 3 ->(0x02) 4
        // label_bitmap per node: 0: 01, 1: 01, 2: 01, 3: 01, 4: 1 -> bits 0b1_10_10_10_10 = 0x1AA
        let mut dm_payload = vec![
            1,    // rule_count = 1
            0,    // mode = 0
            0x02, // Domain matcher
            1,    // version = 1
            0,    // leaves words = 0
            1,    // label_bitmap words = 1
        ];
        dm_payload.extend_from_slice(&0x01AAu64.to_be_bytes());
        dm_payload.push(4); // labels len = 4
        dm_payload.extend_from_slice(&[b'b', b'.', b'a', 0x02]);
        dm_payload.push(0xFF);
        dm_payload.push(0x00);

        let mut enc2 = ZlibEncoder::new(Vec::new(), Compression::default());
        enc2.write_all(&dm_payload).unwrap();
        let c2 = enc2.finish().unwrap();
        let mut srs2 = Vec::from(&b"SRS"[..]);
        srs2.push(1);
        srs2.extend_from_slice(&c2);

        let mut rs2 = RuleSetData::default();
        rs2.parse_srs(&srs2).unwrap();
        assert!(rs2.matches_domain("a.b"));
        assert!(rs2.matches_domain("sub.a.b"));
        assert!(!rs2.matches_domain("notab.b"));

        // M6: Outer inverted logical rule containing a skipped item must be rejected
        let inv_skip = vec![
            1, // rule_count = 1
            1, // mode = logical
            1, // OR
            1, // sub_n = 1
            0, 0x01, 1, 3, b'u', b'd', b'p', 0xFF, 0x00, // default with Network=udp, invert=0
            0x01, // outer invert = 1
        ];
        let mut enc3 = ZlibEncoder::new(Vec::new(), Compression::default());
        enc3.write_all(&inv_skip).unwrap();
        let mut srs3 = Vec::from(&b"SRS"[..]);
        srs3.push(1);
        srs3.extend_from_slice(&enc3.finish().unwrap());
        let mut rs3 = RuleSetData::default();
        assert!(rs3.parse_srs(&srs3).is_err());

        // M6: Non-inverted default rule with skipped AND-item (Network) + Port 443 fails closed
        let mut and_skip = vec![
            1, // rule_count = 1
            0, // default
            0x01, 1, 3, b'u', b'd', b'p', // Network = udp (skipped AND-constraint)
            0x09, 1, // Port 443
        ];
        and_skip.extend_from_slice(&443u16.to_be_bytes());
        and_skip.push(0xFF);
        and_skip.push(0x00);
        let mut enc4 = ZlibEncoder::new(Vec::new(), Compression::default());
        enc4.write_all(&and_skip).unwrap();
        let mut srs4 = Vec::from(&b"SRS"[..]);
        srs4.push(1);
        srs4.extend_from_slice(&enc4.finish().unwrap());
        let mut rs4 = RuleSetData::default();
        rs4.parse_srs(&srs4).unwrap();
        assert!(!rs4.matches(None, None, 443));
    }

    #[test]
    fn srs_parses_real_singbox_compiled_ruleset() {
        use flate2::Compression;
        use flate2::write::ZlibEncoder;
        use std::io::Write;

        // Exact decompressed payload emitted by `sing-box rule-set compile` for:
        // Rule 1: domain=["exact.test"], domain_suffix=["blocked-test.example", ".dot-suf.example"]
        // Rule 2: logical AND [domain_keyword=["secret-and"], NOT domain_keyword=["exempt"]]
        // Rule 3: logical OR [port=[443], port=[8443]]
        let hex_payload = concat!(
            "030002000100000288004000000255556aaa55555554000000000006aad529",
            "65746c7370656d74612e787465632e6166747875736573652d74742d6f6464",
            "652e6b0d636f6c622e0dff000100020003010a7365637265742d616e64ff00",
            "000301066578656d7074ff010001010200090101bbff0000090120fbff0000"
        );
        let payload: Vec<u8> = (0..hex_payload.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex_payload[i..i + 2], 16).unwrap())
            .collect();

        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&payload).unwrap();
        let mut srs = Vec::from(&b"SRS"[..]);
        srs.push(1);
        srs.extend_from_slice(&enc.finish().unwrap());

        let mut rs = RuleSetData::default();
        rs.parse_srs(&srs).unwrap();

        assert!(rs.matches_domain("exact.test"));
        assert!(!rs.matches_domain("sub.exact.test"));
        assert!(rs.matches_domain("blocked-test.example"));
        assert!(rs.matches_domain("sub.blocked-test.example"));
        assert!(rs.matches_domain("a.dot-suf.example"));
        assert!(!rs.matches_domain("dot-suf.example"));
        assert!(rs.matches_domain("my-secret-and.net"));
        assert!(!rs.matches_domain("exempt-secret-and.net"));
        assert!(rs.matches_port(443));
        assert!(rs.matches_port(8443));
        assert!(!rs.matches_port(80));
    }

    #[test]
    fn srs_compile_and_decompile_roundtrip() {
        let src = br#"{
            "version": 2,
            "rules": [
                {
                    "domain": ["exact.example.org"],
                    "domain_suffix": ["google.com", ".subonly.net"],
                    "domain_keyword": ["tracker"],
                    "domain_regex": ["^cdn[0-9]+\\.media\\.test$"]
                },
                {
                    "ip_cidr": ["10.20.0.0/16", "2001:db8::/32"]
                },
                {
                    "port": [443, 8443],
                    "port_range": ["1000:2000"]
                },
                {
                    "type": "logical",
                    "mode": "or",
                    "rules": [
                        {"domain_suffix": ["alpha.test"]},
                        {"ip_cidr": ["192.0.2.0/24"]}
                    ]
                }
            ]
        }"#;

        let srs = RuleSetData::compile_source_json_to_srs(src).unwrap();
        assert_eq!(&srs[..4], b"SRS\x01");

        let mut parsed = RuleSetData::default();
        parsed.parse_srs(&srs).unwrap();
        assert!(parsed.matches_domain("exact.example.org"));
        assert!(!parsed.matches_domain("a.exact.example.org"));
        assert!(parsed.matches_domain("google.com"));
        assert!(parsed.matches_domain("mail.google.com"));
        assert!(parsed.matches_domain("a.subonly.net"));
        assert!(!parsed.matches_domain("subonly.net"));
        assert!(parsed.matches_domain("my-tracker-host.io"));
        assert!(parsed.matches_domain("cdn42.media.test"));
        assert!(!parsed.matches_domain("cdn.media.test"));
        assert!(parsed.matches_ip("10.20.1.5".parse().unwrap()));
        assert!(parsed.matches_ip("2001:db8::1".parse().unwrap()));
        assert!(parsed.matches_ip("192.0.2.9".parse().unwrap()));
        assert!(!parsed.matches_ip("8.8.8.8".parse().unwrap()));
        assert!(parsed.matches_port(443));
        assert!(parsed.matches_port(1500));

        let exported = parsed.to_source_json().unwrap();
        let recompiled =
            RuleSetData::compile_source_json_to_srs(&serde_json::to_vec(&exported).unwrap())
                .unwrap();
        let mut parsed2 = RuleSetData::default();
        parsed2.parse_srs(&recompiled).unwrap();
        assert!(parsed2.matches_domain("exact.example.org"));
        assert!(!parsed2.matches_domain("a.exact.example.org"));
        assert!(parsed2.matches_domain("google.com"));
        assert!(parsed2.matches_domain("mail.google.com"));
        assert!(parsed2.matches_domain("a.subonly.net"));
        assert!(!parsed2.matches_domain("subonly.net"));
        assert!(parsed2.matches_domain("cdn7.media.test"));
        assert!(parsed2.matches_ip("10.20.5.5".parse().unwrap()));
        assert!(parsed2.matches_ip("192.0.2.9".parse().unwrap()));
        assert!(parsed2.matches_port(8443));
    }

    #[test]
    fn srs_preserves_extra_and_constraints_v4_prefixes_logical_invert_and_colon_port_ranges() {
        // H1: Decompiling a mixed rule with unsupported AND-constraints must preserve those
        // fields so downstream callers (like FakeIP loop-safety checks) never see a bare ip_cidr.
        let mixed_src = br#"{
            "version": 2,
            "rules": [{
                "network": ["tcp"],
                "ip_cidr": ["198.51.100.0/24"],
                "source_port_range": ["1000-2000"],
                "port_range": ["3000-4000"]
            }]
        }"#;
        let mixed_srs = RuleSetData::compile_source_json_to_srs(mixed_src).unwrap();
        let mut mixed_parsed = RuleSetData::default();
        mixed_parsed.parse_srs(&mixed_srs).unwrap();
        assert!(!mixed_parsed.matches_ip("198.51.100.1".parse().unwrap()));
        let exported = mixed_parsed.to_source_json().unwrap();
        let rule_obj = exported["rules"][0].as_object().unwrap();
        assert!(
            rule_obj.len() > 1,
            "mixed rule must not collapse to bare ip_cidr"
        );
        assert_eq!(rule_obj["network"], serde_json::json!(["tcp"]));
        // L5: Hyphenated port ranges are normalized to upstream sing-box colon syntax.
        assert_eq!(
            rule_obj["source_port_range"],
            serde_json::json!(["1000:2000"])
        );
        assert_eq!(rule_obj["port_range"], serde_json::json!(["3000:4000"]));

        // H2: SRS v4 tags 0x15 (TypedMap<InterfaceType, []Prefix>) and 0x16 ([]Prefix)
        // + v5 tag 0x17 (package_name_regex) parse with exact upstream ReadPrefix wire layout.
        let mut payload = Vec::new();
        write_uvarint(&mut payload, 2); // 2 rules
        // Rule 0: 0x15 (wifi -> [192.168.1.0/24]) + 0x16 ([10.0.0.0/8]) + 0x17 (["^com\\.example"]) + 0x06 (ip_cidr)
        payload.push(0); // default rule
        payload.push(0x15);
        write_uvarint(&mut payload, 1); // 1 interface entry
        payload.push(0); // InterfaceTypeWIFI = 0
        write_uvarint(&mut payload, 1); // 1 prefix
        write_uvarint(&mut payload, 4);
        payload.extend_from_slice(&[192, 168, 1, 0]);
        payload.push(24);
        payload.push(0x16);
        write_uvarint(&mut payload, 1); // 1 prefix
        write_uvarint(&mut payload, 4);
        payload.extend_from_slice(&[10, 0, 0, 0]);
        payload.push(8);
        payload.push(0x17);
        write_string_list(&mut payload, &["^com\\.example".to_string()]);
        write_srs_ipset(&mut payload, 0x06, &["203.0.113.0/24".to_string()]).unwrap();
        payload.push(0xFF);
        payload.push(0); // invert = false
        // Rule 1: normal domain rule right after v4/v5 items to verify cursor stays aligned
        payload.push(0);
        payload.push(0x02);
        encode_srs_domain_matcher(
            &mut payload,
            &["after-v4.test".to_string()],
            &[],
            &mut RuleSetBudget::default(),
        )
        .unwrap();
        payload.push(0xFF);
        payload.push(0);

        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&payload).unwrap();
        let compressed = enc.finish().unwrap();
        let mut v5_bytes = Vec::from(&b"SRS\x05"[..]);
        v5_bytes.extend_from_slice(&compressed);

        let mut v5_parsed = RuleSetData::default();
        v5_parsed.parse_srs(&v5_bytes).unwrap();
        assert!(!v5_parsed.matches_ip("203.0.113.5".parse().unwrap())); // unsatisfiable fails closed
        assert!(v5_parsed.matches_domain("after-v4.test")); // cursor aligned!
        let v5_json = v5_parsed.to_source_json().unwrap();
        let r0 = v5_json["rules"][0].as_object().unwrap();
        assert_eq!(
            r0["network_interface_address"],
            serde_json::json!({"wifi": ["192.168.1.0/24"]})
        );
        assert_eq!(
            r0["default_interface_address"],
            serde_json::json!(["10.0.0.0/8"])
        );
        assert_eq!(
            r0["package_name_regex"],
            serde_json::json!(["^com\\.example"])
        );

        // H3: Inverted logical JSON source rule with unsupported child AND-constraint or
        // uncompilable domain_regex must fail closed instead of inverting false -> true.
        let inverted_logical_and = br#"{
            "version": 2,
            "rules": [{
                "type": "logical",
                "mode": "and",
                "invert": true,
                "rules": [{"network": ["udp"], "domain": ["example.com"]}]
            }]
        }"#;
        let parsed_inv_and: SourceRuleSetFile =
            serde_json::from_slice(inverted_logical_and).unwrap();
        assert!(
            parsed_inv_and.rules[0]
                .to_rule(0, &mut RuleSetBudget::default())
                .is_err()
        );

        let inverted_logical_regex = br#"{
            "version": 2,
            "rules": [{
                "type": "logical",
                "mode": "or",
                "invert": true,
                "rules": [{"domain_regex": ["(?=lookahead)foo"]}]
            }]
        }"#;
        let parsed_inv_re: SourceRuleSetFile =
            serde_json::from_slice(inverted_logical_regex).unwrap();
        assert!(
            parsed_inv_re.rules[0]
                .to_rule(0, &mut RuleSetBudget::default())
                .is_err()
        );

        // Unknown rule type must be rejected in both source load and compile.
        let bad_type = br#"{"version": 2, "rules": [{"type": "bogus", "domain": ["a.com"]}]}"#;
        let parsed_bad: SourceRuleSetFile = serde_json::from_slice(bad_type).unwrap();
        assert!(
            parsed_bad.rules[0]
                .to_rule(0, &mut RuleSetBudget::default())
                .is_err()
        );
        assert!(RuleSetData::compile_source_json_to_srs(bad_type).is_err());
    }

    #[test]
    fn srs_v2_root_label_lf_domain_suffix_and_adguard_0x10_fail_closed() {
        let pack_trie = |entries: &[&[u8]]| -> Vec<u8> {
            let mut trie = TrieBuilder::new();
            let mut budget = RuleSetBudget::default();
            for e in entries {
                trie.insert_rev(e, &mut budget).unwrap();
            }
            let mut out = Vec::new();
            trie.encode_into(&mut out).unwrap();
            out
        };
        let wrap_srs = |ver: u8, payload: &[u8]| -> Vec<u8> {
            let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
            enc.write_all(payload).unwrap();
            let compressed = enc.finish().unwrap();
            let mut srs = Vec::from(&b"SRS"[..]);
            srs.push(ver);
            srs.extend_from_slice(&compressed);
            srs
        };

        // H3: Upstream SRS v2-v5 encodes non-dotted domain_suffix with rootLabel = '\n' (0x0A).
        let mut p_v2 = Vec::new();
        write_uvarint(&mut p_v2, 1);
        p_v2.push(0); // default rule
        p_v2.push(0x02); // domain.Matcher
        p_v2.extend_from_slice(&pack_trie(&[b"\nyoutube.com", b"exact.test"]));
        p_v2.push(0xFF);
        p_v2.push(0); // invert=false

        let mut rs = RuleSetData::default();
        rs.parse_srs(&wrap_srs(2, &p_v2)).unwrap();
        assert!(rs.matches_domain("youtube.com"));
        assert!(rs.matches_domain("www.youtube.com"));
        assert!(rs.matches_domain("m.youtube.com"));
        assert!(!rs.matches_domain("notyoutube.com"));
        assert!(rs.matches_domain("exact.test"));
        assert!(!rs.matches_domain("sub.exact.test"));
        let json = rs.to_source_json().unwrap();
        assert_eq!(
            json["rules"][0]["domain_suffix"],
            serde_json::json!(["youtube.com"])
        );
        assert_eq!(
            json["rules"][0]["domain"],
            serde_json::json!(["exact.test"])
        );

        // M1: Tag 0x10 (AdGuardMatcher) must decompile to `adguard_domain`, fail closed on
        // non-inverted rules (no garbage in `domains`), and reject inverted rules fail-closed.
        let mut p_ag = Vec::new();
        write_uvarint(&mut p_ag, 1);
        p_ag.push(0); // default rule
        p_ag.push(0x10); // AdGuardDomain
        p_ag.extend_from_slice(&pack_trie(&[
            b"\nads.example.com",   // ||ads.example.com^
            b"exact.ad.test",       // |exact.ad.test^
            b"\rwild*.tracker\x08", // wild*.tracker
        ]));
        p_ag.push(0xFF);
        p_ag.push(0); // invert=false

        let mut rs_ag = RuleSetData::default();
        rs_ag.parse_srs(&wrap_srs(2, &p_ag)).unwrap();
        assert!(!rs_ag.matches_domain("ads.example.com")); // unsatisfiable fails closed
        let ag_json = rs_ag.to_source_json().unwrap();
        let ag_obj = ag_json["rules"][0].as_object().unwrap();
        assert!(ag_obj.get("domain").is_none());
        assert!(ag_obj.get("domain_suffix").is_none());
        assert_eq!(
            ag_obj["adguard_domain"],
            serde_json::json!(["wild*.tracker", "|exact.ad.test^", "||ads.example.com^"])
        );

        // Inverted 0x10 rule must be rejected fail-closed.
        let mut p_ag_inv = p_ag.clone();
        *p_ag_inv.last_mut().unwrap() = 1; // invert=true
        let mut rs_ag_inv = RuleSetData::default();
        assert!(rs_ag_inv.parse_srs(&wrap_srs(2, &p_ag_inv)).is_err());

        // L1: Truncated labels in succinct trie must fail closed (both 0x02 and 0x10).
        // Build a trie with two 0-bits in label_bitmap referencing 2 labels, but only 1 label byte.
        let mut bad_trie = vec![0u8, 0]; // version=0, leaves_words=0
        write_uvarint(&mut bad_trie, 1); // lbm_words=1
        // node 0 has two 0-bits then a 1-bit -> needs 2 labels, but provide only 1 label
        bad_trie.extend_from_slice(&0b100u64.to_be_bytes());
        write_uvarint(&mut bad_trie, 1); // labels_len=1 (< 2 referenced)
        bad_trie.push(b'a');

        let mut bad_dom_payload = vec![1, 0, 0x02];
        bad_dom_payload.extend_from_slice(&bad_trie);
        bad_dom_payload.extend_from_slice(&[0xFF, 0]);
        assert!(
            RuleSetData::default()
                .parse_srs(&wrap_srs(2, &bad_dom_payload))
                .is_err()
        );

        let mut bad_ag_payload = vec![1, 0, 0x10];
        bad_ag_payload.extend_from_slice(&bad_trie);
        bad_ag_payload.extend_from_slice(&[0xFF, 0]);
        assert!(
            RuleSetData::default()
                .parse_srs(&wrap_srs(2, &bad_ag_payload))
                .is_err()
        );

        // Truncated label_bitmap on word boundary (all labels consumed, missing trailing 1-bit):
        // 64 zero-bits in 1 word -> node 0 has 64 children, consuming all 64 labels, then hits end of bitmap without 1-bit.
        let mut trunc_bm_trie = vec![0u8, 0]; // version=0, leaves_words=0
        write_uvarint(&mut trunc_bm_trie, 1); // lbm_words=1 (64 bits, all zeros)
        trunc_bm_trie.extend_from_slice(&0u64.to_be_bytes());
        write_uvarint(&mut trunc_bm_trie, 64); // labels_len=64
        trunc_bm_trie.extend_from_slice(&[b'a'; 64]);

        let mut bad_bm_dom = vec![1, 0, 0x02];
        bad_bm_dom.extend_from_slice(&trunc_bm_trie);
        bad_bm_dom.extend_from_slice(&[0xFF, 0]);
        assert!(
            RuleSetData::default()
                .parse_srs(&wrap_srs(2, &bad_bm_dom))
                .is_err()
        );

        let mut bad_bm_ag = vec![1, 0, 0x10];
        bad_bm_ag.extend_from_slice(&trunc_bm_trie);
        bad_bm_ag.extend_from_slice(&[0xFF, 0]);
        assert!(
            RuleSetData::default()
                .parse_srs(&wrap_srs(2, &bad_bm_ag))
                .is_err()
        );

        // Remote cached JSON rule-set with invalid/malformed rule must fail closed (not drop silently),
        // while a missing cache file still succeeds offline.
        let bad_remote_path = std::env::temp_dir().join("awgm_bad_remote_ruleset.json");
        std::fs::write(
            &bad_remote_path,
            br#"{"version":2,"rules":[{"invert":true,"network":["tcp"],"domain":["a.com"]}]}"#,
        )
        .unwrap();
        let cfg_bad = RuleSetConfig {
            tag: "remote-bad".into(),
            source_type: "remote".into(),
            format: "source".into(),
            path: Some(bad_remote_path.to_string_lossy().into_owned()),
            url: None,
            rules: vec![],
            ..Default::default()
        };
        assert!(RuleSetData::from_config(&cfg_bad).is_err());
        let _ = std::fs::remove_file(&bad_remote_path);

        let cfg_missing = RuleSetConfig {
            tag: "remote-missing".into(),
            source_type: "remote".into(),
            format: "source".into(),
            path: Some(bad_remote_path.to_string_lossy().into_owned()),
            url: None,
            rules: vec![],
            ..Default::default()
        };
        assert!(RuleSetData::from_config(&cfg_missing).is_ok());
    }

    #[test]
    fn mixed_domain_and_ip_cidr_rule_ors_destination_address_and_ands_port() {
        // H1: Single default rule containing both domain_suffix and ip_cidr must OR them
        // (matching upstream sing-box destinationAddress semantics), while AND-ing with port.
        let src = br#"{
            "version": 2,
            "rules": [{
                "domain_suffix": ["telegram.org"],
                "ip_cidr": ["149.154.160.0/20"]
            }]
        }"#;
        let srs = RuleSetData::compile_source_json_to_srs(src).unwrap();
        let mut rs = RuleSetData::default();
        rs.parse_srs(&srs).unwrap();
        assert!(rs.matches(Some("web.telegram.org"), None, 0));
        assert!(rs.matches(None, Some("149.154.167.50".parse().unwrap()), 0));
        assert!(rs.matches(
            Some("example.com"),
            Some("149.154.167.50".parse().unwrap()),
            0
        ));
        assert!(!rs.matches(Some("example.com"), Some("1.1.1.1".parse().unwrap()), 0));
        assert!(!rs.matches(None, None, 443));

        // Inverted mixed rule must NOT fail open when either domain or ip_cidr matches.
        let src_inv = br#"{
            "version": 2,
            "rules": [{
                "domain_suffix": ["telegram.org"],
                "ip_cidr": ["149.154.160.0/20"],
                "invert": true
            }]
        }"#;
        let mut rs_inv = RuleSetData::default();
        rs_inv
            .parse_srs(&RuleSetData::compile_source_json_to_srs(src_inv).unwrap())
            .unwrap();
        assert!(!rs_inv.matches(Some("web.telegram.org"), None, 0));
        assert!(!rs_inv.matches(None, Some("149.154.167.50".parse().unwrap()), 0));
        assert!(rs_inv.matches(Some("example.com"), Some("1.1.1.1".parse().unwrap()), 0));

        // Combined with port: (domain OR ip_cidr) AND port.
        let src_port = br#"{
            "version": 2,
            "rules": [{
                "domain_suffix": ["telegram.org"],
                "ip_cidr": ["149.154.160.0/20"],
                "port": [443]
            }]
        }"#;
        let mut rs_port = RuleSetData::default();
        rs_port
            .parse_srs(&RuleSetData::compile_source_json_to_srs(src_port).unwrap())
            .unwrap();
        assert!(rs_port.matches(Some("web.telegram.org"), None, 443));
        assert!(!rs_port.matches(Some("web.telegram.org"), None, 80));
        assert!(rs_port.matches(None, Some("149.154.167.50".parse().unwrap()), 443));
        assert!(!rs_port.matches(None, Some("149.154.167.50".parse().unwrap()), 80));
        assert!(!rs_port.matches(Some("example.com"), Some("1.1.1.1".parse().unwrap()), 443));
    }

    #[test]
    fn srs_accepts_v5_normalizes_unsorted_overlapping_cidrs_and_rejects_unknown_fields() {
        // 1. Unsorted, overlapping, adjacent IPv4 + IPv6 CIDRs must sort IPv4-before-IPv6 and coalesce.
        let ranges = normalize_srs_ip_ranges(&[
            "2001:db8:1::/48".into(),
            "10.0.1.0/24".into(),
            "10.0.0.0/24".into(),
            "10.0.0.128/25".into(),
            "2001:db8::/48".into(),
        ])
        .unwrap();
        assert_eq!(ranges.len(), 2);
        assert_eq!(ranges[0].0, "10.0.0.0".parse::<IpAddr>().unwrap());
        assert_eq!(ranges[0].1, "10.0.1.255".parse::<IpAddr>().unwrap());
        assert_eq!(ranges[1].0, "2001:db8::".parse::<IpAddr>().unwrap());
        assert_eq!(
            ranges[1].1,
            "2001:db8:1:ffff:ffff:ffff:ffff:ffff"
                .parse::<IpAddr>()
                .unwrap()
        );

        // 2. SRS version 5 (written by awg-manager + awgm-box 1.15) parses cleanly.
        let mut srs_v5 = RuleSetData::compile_source_json_to_srs(
            br#"{"version":5,"rules":[{"domain_suffix":["v5.example.com"]}]}"#,
        )
        .unwrap();
        srs_v5[3] = 5;
        let mut parsed = RuleSetData::default();
        parsed.parse_srs(&srs_v5).unwrap();
        assert!(parsed.matches_domain("sub.v5.example.com"));

        // 3. Unknown rule field must be rejected fail-closed instead of silently widening.
        assert!(
            RuleSetData::compile_source_json_to_srs(
                br#"{"version":5,"rules":[{"domain_suffix":["a.com"],"protocol":"tls"}]}"#,
            )
            .is_err()
        );

        // 4. Invalid domain_regex must be rejected at compile time.
        assert!(
            RuleSetData::compile_source_json_to_srs(
                br#"{"version":5,"rules":[{"domain_regex":["[unterminated"]}]}"#,
            )
            .is_err()
        );
    }

    #[test]
    fn ruleset_hardening_budget_logical_validation_blank_matchers_ip_ranges_and_v4_mapped() {
        // 1. Source/compile rejects non-logical rules with `rules`/`mode` and logical rules with leaf fields.
        let bad_non_logical =
            br#"{"version":2,"rules":[{"mode":"or","rules":[{"domain":["a.test"]}]}]}"#;
        assert!(RuleSetData::from_bytes(bad_non_logical, "source", None, "t").is_err());
        assert!(RuleSetData::compile_source_json_to_srs(bad_non_logical).is_err());

        let bad_logical_leaf =
            br#"{"version":2,"rules":[{"type":"logical","mode":"and","domain":["a.test"],"rules":[{"port":[443]}]}]}"#;
        assert!(RuleSetData::from_bytes(bad_logical_leaf, "source", None, "t").is_err());
        assert!(RuleSetData::compile_source_json_to_srs(bad_logical_leaf).is_err());

        // 2. Blank normalized matchers rejected (especially important when inverted).
        for bad_json in [
            r#"{"version":2,"rules":[{"domain":["."],"invert":true}]}"#,
            r#"{"version":2,"rules":[{"domain_suffix":["."],"invert":true}]}"#,
            r#"{"version":2,"rules":[{"domain_keyword":["  "],"invert":true}]}"#,
            r#"{"version":2,"rules":[{"domain_regex":[" "],"invert":true}]}"#,
        ] {
            assert!(
                RuleSetData::from_bytes(bad_json.as_bytes(), "source", None, "t").is_err(),
                "expected blank matcher {bad_json} to fail"
            );
            assert!(
                RuleSetData::compile_source_json_to_srs(bad_json.as_bytes()).is_err(),
                "expected compile of blank matcher {bad_json} to fail"
            );
        }

        // 3. Overlong domain (>253 bytes) rejected by SRS compiler (prevents deep trie / stack overflow).
        let huge_domain = format!("{}.test", "a".repeat(260));
        let huge_json = format!(r#"{{"version":2,"rules":[{{"domain":["{huge_domain}"]}}]}}"#);
        assert!(RuleSetData::compile_source_json_to_srs(huge_json.as_bytes()).is_err());

        // 4. Malformed SRS IP ranges (`start > end` or mixed IPv4/IPv6 families) rejected.
        let mut out = Vec::new();
        let mut budget = RuleSetBudget::default();
        assert!(
            push_ip_range_as_cidrs(
                "10.0.0.5".parse().unwrap(),
                "10.0.0.1".parse().unwrap(),
                &mut out,
                &mut budget
            )
            .is_err()
        );
        assert!(
            push_ip_range_as_cidrs(
                "2001:db8::5".parse().unwrap(),
                "2001:db8::1".parse().unwrap(),
                &mut out,
                &mut budget
            )
            .is_err()
        );
        assert!(
            push_ip_range_as_cidrs(
                "10.0.0.1".parse().unwrap(),
                "2001:db8::1".parse().unwrap(),
                &mut out,
                &mut budget
            )
            .is_err()
        );

        // 5. IPv4-mapped IPv6 normalization in `parse_ip_or_cidr` and `DefaultRuleSet::matches_ip`.
        assert_eq!(
            parse_ip_or_cidr("::ffff:192.0.2.0/120")
                .unwrap()
                .to_string(),
            "192.0.2.0/24"
        );
        assert_eq!(
            parse_ip_or_cidr("::ffff:192.0.2.5").unwrap().to_string(),
            "192.0.2.5/32"
        );
        let rs = RuleSetData::from_bytes(
            br#"{"version":2,"rules":[{"ip_cidr":["192.0.2.0/24"]}]}"#,
            "source",
            None,
            "t",
        )
        .unwrap();
        assert!(rs.matches_ip("::ffff:192.0.2.42".parse().unwrap()));

        // Binary SRS IPv4-mapped IPv6 range (`::ffff:192.0.2.0..=::ffff:192.0.2.255`) must
        // normalize to IPv4 CIDR so `DefaultRuleSet::matches_ip` matches both IPv4 & IPv4-mapped.
        let mut mapped_payload = vec![1, 0, 0x06, 1]; // 1 rule, default, IPCIDR, ipset v1
        mapped_payload.extend_from_slice(&1u64.to_be_bytes()); // 1 range
        write_ip_bytes(
            &mut mapped_payload,
            "::ffff:192.0.2.0".parse::<IpAddr>().unwrap(),
        );
        write_ip_bytes(
            &mut mapped_payload,
            "::ffff:192.0.2.255".parse::<IpAddr>().unwrap(),
        );
        mapped_payload.extend_from_slice(&[0xFF, 0x00]);
        let mut enc_mapped = ZlibEncoder::new(Vec::new(), Compression::default());
        enc_mapped.write_all(&mapped_payload).unwrap();
        let mut srs_mapped = Vec::from(&b"SRS\x01"[..]);
        srs_mapped.extend_from_slice(&enc_mapped.finish().unwrap());
        let mut rs_mapped = RuleSetData::default();
        rs_mapped.parse_srs(&srs_mapped).unwrap();
        assert!(rs_mapped.matches_ip("192.0.2.99".parse().unwrap()));
        assert!(rs_mapped.matches_ip("::ffff:192.0.2.99".parse().unwrap()));

        // 6. Invalid UTF-8 3x replacement expansion is charged on actual String byte length.
        let mut utf8_budget = RuleSetBudget {
            total_string_bytes: MAX_RULESET_STRING_BYTES - 100,
            ..RuleSetBudget::default()
        };
        let mut raw_invalid = Vec::new();
        write_uvarint(&mut raw_invalid, 1); // 1 string
        write_uvarint(&mut raw_invalid, 50); // 50 raw 0xFF bytes -> 150 UTF-8 bytes (> 100 remaining)
        raw_invalid.extend_from_slice(&[0xFFu8; 50]);
        let mut cur_utf8 = SrsCursor::new(&raw_invalid);
        assert!(cur_utf8.read_string_list(&mut utf8_budget).is_err());

        // 7. TrieBuilder charges trie node memory against RuleSetBudget (prevents MIPS32 OOM).
        let mut trie_budget = RuleSetBudget {
            total_string_bytes: MAX_RULESET_STRING_BYTES - 24,
            ..RuleSetBudget::default()
        };
        let mut trie = TrieBuilder::new();
        assert!(trie.insert_rev(b"abcdef.test", &mut trie_budget).is_err());

        // 8. RuleSetBudget caps rule-node count (prevents empty-rule OOM amplification).
        let mut payload = Vec::new();
        let many_rules = MAX_RULESET_RULES + 1;
        write_uvarint(&mut payload, many_rules as u64);
        for _ in 0..many_rules {
            payload.extend_from_slice(&[0x00, 0xFF, 0x00]); // empty default rule
        }
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&payload).unwrap();
        let mut srs_bomb = Vec::from(&b"SRS\x01"[..]);
        srs_bomb.extend_from_slice(&enc.finish().unwrap());
        assert!(RuleSetData::default().parse_srs(&srs_bomb).is_err());

        // 9. Regex compilation charges worst-case NFA budget (`MAX_RULE_REGEX_SIZE`), and
        //    IP range-to-CIDR expansion charges `RuleSetBudget`.
        let mut regex_budget = RuleSetBudget {
            total_string_bytes: MAX_RULESET_STRING_BYTES - 1024,
            ..RuleSetBudget::default()
        };
        assert!(regex_budget.charge_regex().is_err());

        let mut cidr_budget = RuleSetBudget {
            total_string_bytes: MAX_RULESET_STRING_BYTES - 8,
            ..RuleSetBudget::default()
        };
        let mut out_cidrs = Vec::new();
        assert!(
            push_ip_range_as_cidrs(
                "192.0.2.0".parse().unwrap(),
                "192.0.2.255".parse().unwrap(),
                &mut out_cidrs,
                &mut cidr_budget,
            )
            .is_err()
        );

        // 10. `encode_srs_domain_matcher` rejects leading-dot `domain` and in-band control bytes.
        let mut enc_buf = Vec::new();
        let mut enc_budget = RuleSetBudget::default();
        assert!(
            encode_srs_domain_matcher(
                &mut enc_buf,
                &[".example.com".to_string()],
                &[],
                &mut enc_budget,
            )
            .is_err()
        );
        assert!(
            encode_srs_domain_matcher(
                &mut enc_buf,
                &["foo\x01bar.com".to_string()],
                &[],
                &mut enc_budget,
            )
            .is_err()
        );
        assert!(
            encode_srs_domain_matcher(
                &mut enc_buf,
                &[],
                &["bad\r.example.com".to_string()],
                &mut enc_budget,
            )
            .is_err()
        );

        // 11. `current_budget()` accounts for regex NFA bytes & CIDR items/bytes.
        let rs_budgeted = RuleSetData::from_bytes(
            br#"{"version":2,"rules":[{"domain_regex":["^foo\\d+\\.example$"],"ip_cidr":["192.0.2.0/24","198.51.100.0/24"]}]}"#,
            "source",
            None,
            "b",
        )
        .unwrap();
        let b = rs_budgeted.current_budget();
        assert_eq!(b.total_regexes, 1);
        assert_eq!(b.total_cidrs, 2);
        assert!(b.total_string_bytes >= MAX_RULE_REGEX_SIZE + 2 * std::mem::size_of::<IpNet>());

        // 12. `matches_dns` / `matches_domain` / `matches_ip` must never match open-lower-bound
        //     `port_range: ":1024"` via a dummy port 0, and internal inverted IP/port rules must
        //     fail closed in DNS context.
        let rs_port0 = RuleSetData::from_bytes(
            br#"{"version":2,"rules":[{"port_range":[":1024"]},{"port":[0]}]}"#,
            "source",
            None,
            "p0",
        )
        .unwrap();
        assert!(!rs_port0.matches_dns("example.com", None, false));
        assert!(!rs_port0.matches_domain("example.com"));
        assert!(!rs_port0.matches_ip("192.0.2.1".parse().unwrap()));
        assert!(rs_port0.matches(Some("example.com"), None, 80));

        let rs_inv_ip = RuleSetData::from_bytes(
            br#"{"version":2,"rules":[{"ip_cidr":["192.168.0.0/16"],"invert":true},{"type":"logical","mode":"or","invert":true,"rules":[{"port":[443]}]}]}"#,
            "source",
            None,
            "inv-ip",
        )
        .unwrap();
        assert!(!rs_inv_ip.matches_dns("local.lan", None, false));

        // 13. Bounded streaming JSON deserialization rejects empty-rule `{}` OOM bombs and
        //     unknown rule fields immediately during parsing without building `serde_json::Value`.
        let mut json_bomb = String::from(r#"{"version":2,"rules":["#);
        let bomb_count = MAX_RULESET_RULES + 1;
        for i in 0..bomb_count {
            if i > 0 {
                json_bomb.push(',');
            }
            json_bomb.push_str("{}");
        }
        json_bomb.push_str("]}");
        assert!(RuleSetData::from_bytes(json_bomb.as_bytes(), "source", None, "bomb").is_err());

        let unknown_field_bomb =
            br#"{"version":2,"rules":[{"bogus_nested":[0,0,0,0,0,0,0,0,0,0]}]}"#;
        let err = RuleSetData::from_bytes(unknown_field_bomb, "source", None, "unk").unwrap_err();
        assert!(format!("{err:#}").contains("unsupported rule-set field 'bogus_nested'"));
    }

    #[test]
    fn ip_range_set_coalesces_boundaries_and_roundtrips_cidrs() {
        let mut set = IpRangeSet::default();
        // Overlapping + adjacent IPv4 ranges + upper boundary 255.255.255.255/32
        for c in [
            "10.0.1.0/24",
            "10.0.0.0/24",
            "10.0.0.128/25",
            "255.255.255.255/32",
            "255.255.255.254/32",
            "0.0.0.0/32",
            "::ffff:192.0.2.0/120",
            "2001:db8::/33",
            "2001:db8:8000::/33",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128",
        ] {
            set.push_net(parse_ip_or_cidr(c).unwrap());
        }
        set.finalize();

        // 10.0.0.0/24 + 10.0.1.0/24 coalesced into 10.0.0.0/23; 255.255.255.254..=255 into /31;
        // ::ffff:192.0.2.0/120 normalized to v4; 0.0.0.0/32 kept separate => 4 v4 intervals.
        assert_eq!(set.v4.len(), 4);
        // 2001:db8::/33 + 2001:db8:8000::/33 coalesced into /32; ffff::/128 separate => 2 v6 intervals.
        assert_eq!(set.v6.len(), 2);

        assert!(set.contains("0.0.0.0".parse().unwrap()));
        assert!(!set.contains("0.0.0.1".parse().unwrap()));
        assert!(set.contains("10.0.0.1".parse().unwrap()));
        assert!(set.contains("10.0.1.254".parse().unwrap()));
        assert!(!set.contains("10.0.2.0".parse().unwrap()));
        assert!(set.contains("192.0.2.42".parse().unwrap()));
        assert!(set.contains("::ffff:192.0.2.42".parse().unwrap()));
        assert!(set.contains("255.255.255.254".parse().unwrap()));
        assert!(set.contains("255.255.255.255".parse().unwrap()));
        assert!(!set.contains("255.255.255.253".parse().unwrap()));
        assert!(set.contains("2001:db8:ffff::1".parse().unwrap()));
        assert!(!set.contains("2001:db9::1".parse().unwrap()));
        assert!(set.contains("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap()));
        assert!(!set.contains("ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe".parse().unwrap()));

        // Canonical decompile roundtrip reproduces identical membership.
        let mut roundtrip = IpRangeSet::default();
        for net in set.to_cidrs() {
            roundtrip.push_net(net);
        }
        roundtrip.finalize();
        assert_eq!(roundtrip, set);

        // Full-space 0.0.0.0/0 and ::/0 boundaries never overflow on finalize or to_cidrs.
        let mut full = IpRangeSet::default();
        full.push_net(parse_ip_or_cidr("0.0.0.0/0").unwrap());
        full.push_net(parse_ip_or_cidr("1.2.3.4/32").unwrap());
        full.push_net(parse_ip_or_cidr("::/0").unwrap());
        full.push_net(parse_ip_or_cidr("2001:db8::1/128").unwrap());
        full.finalize();
        assert_eq!(full.to_cidrs().len(), 2);
        assert!(full.contains("127.0.0.1".parse().unwrap()));
        assert!(full.contains("2001:db8::1".parse().unwrap()));

        // Partial IPv6 overlaps with `::ffff:0:0/96` split cleanly into IPv4 + IPv6 and
        // roundtrip identically through `to_cidrs()`, while `::/0` never matches IPv4.
        for (from, to, hit_v4, hit_v6) in [
            (
                "::fffe:0:0",
                "::ffff:192.0.2.255",
                "192.0.2.1",
                "::fffe:0:5",
            ),
            ("::ffff:192.0.2.0", "::1:0:0:0", "192.0.2.1", "::1:0:0:0"),
            ("::ffff:0:0", "::1:0:0:0", "8.8.8.8", "::1:0:0:0"),
        ] {
            let mut partial = IpRangeSet::default();
            partial
                .push_range(from.parse().unwrap(), to.parse().unwrap())
                .unwrap();
            partial.finalize();
            assert!(partial.contains(hit_v4.parse().unwrap()));
            assert!(partial.contains(format!("::ffff:{hit_v4}").parse().unwrap()));
            assert!(partial.contains(hit_v6.parse().unwrap()));

            let mut rt = IpRangeSet::default();
            for net in partial.to_cidrs() {
                rt.push_net(net);
            }
            rt.finalize();
            assert_eq!(rt, partial, "roundtrip failed for {from}..={to}");
        }
        let mut v6_all = IpRangeSet::default();
        v6_all
            .push_range(
                "::".parse().unwrap(),
                "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap(),
            )
            .unwrap();
        v6_all.finalize();
        assert!(!v6_all.contains("192.0.2.1".parse().unwrap()));
        assert!(v6_all.contains("2001:db8::1".parse().unwrap()));

        // Calling `to_cidrs()` without `finalize()` still emits canonical merged CIDRs.
        let mut unfinalized = IpRangeSet::default();
        unfinalized.push_net(parse_ip_or_cidr("10.0.1.0/24").unwrap());
        unfinalized.push_net(parse_ip_or_cidr("10.0.0.0/24").unwrap());
        assert_eq!(
            unfinalized.to_cidrs(),
            vec![parse_ip_or_cidr("10.0.0.0/23").unwrap()]
        );

        // `to_cidrs_bounded()` enforces `RuleSetBudget` against non-aligned range-expansion bombs.
        let mut big = IpRangeSet::default();
        big.push_range(
            "2001:db8::1".parse().unwrap(),
            "2001:db8:ffff:ffff:ffff:ffff:ffff:fffe".parse().unwrap(),
        )
        .unwrap();
        big.finalize();
        let mut tight_budget = RuleSetBudget {
            total_cidrs: MAX_SRS_IP_CIDRS - 10,
            ..RuleSetBudget::default()
        };
        assert!(big.to_cidrs_bounded(&mut tight_budget).is_err());
    }
}
