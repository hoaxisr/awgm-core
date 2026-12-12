use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use ipnet::IpNet;
use tokio::task::JoinHandle;

// ---- Linux rtnetlink ABI constants (identical across x86_64, aarch64, mips, mipsel) ----

pub const RT_TABLE_UNSPEC: u8 = 0;
pub const RT_TABLE_DEFAULT: u32 = 253;
pub const RT_TABLE_MAIN: u32 = 254;
pub const RT_TABLE_LOCAL: u32 = 255;

const NLMSG_HDRLEN: usize = 16;
const RTMSG_LEN: usize = 12;
const IFINFOMSG_LEN: usize = 16;
const IFADDRMSG_LEN: usize = 8;
const NLMSG_ERROR: u16 = 2;
#[cfg(target_os = "linux")]
const NLMSG_DONE: u16 = 3;

const RTM_NEWLINK: u16 = 16;
const RTM_DELLINK: u16 = 17;
#[cfg(target_os = "linux")]
const RTM_GETLINK: u16 = 18;
const RTM_NEWADDR: u16 = 20;
const RTM_DELADDR: u16 = 21;
#[cfg(target_os = "linux")]
const RTM_GETADDR: u16 = 22;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_GETROUTE: u16 = 26;
const RTA_GATEWAY: u16 = 5;
const RTN_LOCAL: u8 = 2;
const RTPROT_BOOT: u8 = 3;

const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_ACK: u16 = 0x0004;
#[cfg(target_os = "linux")]
const NLM_F_ROOT: u16 = 0x0100;
#[cfg(target_os = "linux")]
const NLM_F_MATCH: u16 = 0x0200;
#[cfg(target_os = "linux")]
const NLM_F_DUMP: u16 = NLM_F_ROOT | NLM_F_MATCH;
const NLM_F_EXCL: u16 = 0x0200;
const NLM_F_CREATE: u16 = 0x0400;
const NLM_F_REPLACE: u16 = 0x0100;

const RTPROT_STATIC: u8 = 4;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RT_SCOPE_LINK: u8 = 253;
const RT_SCOPE_HOST: u8 = 254;
const RT_SCOPE_NOWHERE: u8 = 255;
const RTN_UNICAST: u8 = 1;

const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_TABLE: u16 = 15;
const IFLA_IFNAME: u16 = 3;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFA_FLAGS: u16 = 8;
const IFA_F_TENTATIVE: u32 = 0x40;
const IFA_F_NODAD: u8 = 0x02;
const IFA_F_NOPREFIXROUTE: u32 = 0x200;

const AF_INET_U8: u8 = 2;
const AF_INET6_U8: u8 = 10;

const IFF_UP: u32 = 0x0001;
const IFF_RUNNING: u32 = 0x0040;
const IFF_LOWER_UP: u32 = 0x10000;
const LINK_STATE_MASK: u32 = IFF_UP | IFF_RUNNING | IFF_LOWER_UP;

#[cfg(target_os = "linux")]
const RTMGRP_LINK: u32 = 0x0001;
#[cfg(target_os = "linux")]
const RTMGRP_IPV4_IFADDR: u32 = 0x0010;
#[cfg(target_os = "linux")]
const RTMGRP_IPV6_IFADDR: u32 = 0x0100;
#[cfg(target_os = "linux")]
const WAN_DEBOUNCE_MS: u64 = 500;

/// Validated kernel route specification (`dst/prefix_len` in `table`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RouteSpec {
    pub dst: IpAddr,
    pub prefix_len: u8,
    pub table: u32,
}

/// Parses a routing table identifier (`"main"`, `"default"`, decimal, or `0x` hex).
/// Rejects reserved tables `0` (`unspec`) and `255` (`local`).
pub fn parse_table_id(raw: &str) -> Result<u32> {
    let t = raw.trim();
    if t.is_empty() {
        bail!("routing table cannot be empty");
    }
    if t.eq_ignore_ascii_case("main") {
        return Ok(RT_TABLE_MAIN);
    }
    if t.eq_ignore_ascii_case("default") {
        return Ok(RT_TABLE_DEFAULT);
    }
    if t.eq_ignore_ascii_case("local") || t.eq_ignore_ascii_case("unspec") {
        bail!("routing table '{t}' is reserved and cannot be managed automatically");
    }
    let id = if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).with_context(|| format!("invalid hex routing table '{t}'"))?
    } else {
        t.parse::<u32>()
            .with_context(|| format!("invalid routing table '{t}'"))?
    };
    if id == 0 || id == RT_TABLE_LOCAL {
        bail!("routing table {id} is reserved (must be >= 1 and != 255)");
    }
    Ok(id)
}

/// Parses a route target (`default`, `default6`, IPv4/IPv6 CIDR, or bare IP address) into a
/// normalized `RouteSpec` with host bits masked (required by Linux `RTM_NEWROUTE`).
pub fn parse_route_spec(raw: &str, table: u32) -> Result<RouteSpec> {
    if table == 0 || table == RT_TABLE_LOCAL {
        bail!("routing table {table} is reserved (must be >= 1 and != 255)");
    }
    let t = raw.trim();
    if t.is_empty() {
        bail!("empty route specification");
    }
    if t.eq_ignore_ascii_case("default") {
        return Ok(RouteSpec {
            dst: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            prefix_len: 0,
            table,
        });
    }
    if t.eq_ignore_ascii_case("default6") {
        return Ok(RouteSpec {
            dst: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            prefix_len: 0,
            table,
        });
    }
    if t.contains('/') {
        let net: IpNet = t
            .parse()
            .with_context(|| format!("invalid route CIDR '{t}'"))?;
        Ok(RouteSpec {
            dst: net.network(),
            prefix_len: net.prefix_len(),
            table,
        })
    } else {
        let ip: IpAddr = t
            .parse()
            .with_context(|| format!("invalid route IP/CIDR '{t}'"))?;
        let prefix_len = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        Ok(RouteSpec {
            dst: ip,
            prefix_len,
            table,
        })
    }
}

#[inline]
const fn nlmsg_align(len: usize) -> usize {
    (len + 3) & !3
}

fn push_rtattr(buf: &mut Vec<u8>, rta_type: u16, payload: &[u8]) {
    let rta_len = (4 + payload.len()) as u16;
    buf.extend_from_slice(&rta_len.to_ne_bytes());
    buf.extend_from_slice(&rta_type.to_ne_bytes());
    buf.extend_from_slice(payload);
    let pad = nlmsg_align(payload.len()) - payload.len();
    buf.resize(buf.len() + pad, 0);
}

/// Encodes a Linux `RTM_NEWROUTE` or `RTM_DELROUTE` message using native-endian netlink headers
/// and network-order destination IP bytes (`RTA_DST`), supporting both standard (`<= 255`) and
/// extended (`> 255`) routing table IDs via `RTA_TABLE`.
pub fn encode_rtm_route_msg(
    nlmsg_type: u16,
    nlmsg_flags: u16,
    seq: u32,
    pid: u32,
    spec: &RouteSpec,
    oif_index: u32,
) -> Vec<u8> {
    let (family, scope) = match spec.dst {
        IpAddr::V4(_) => (AF_INET_U8, RT_SCOPE_LINK),
        IpAddr::V6(_) => (AF_INET6_U8, RT_SCOPE_UNIVERSE),
    };
    let rtm_table = if spec.table <= 255 {
        spec.table as u8
    } else {
        RT_TABLE_UNSPEC
    };

    let mut buf = Vec::with_capacity(NLMSG_HDRLEN + RTMSG_LEN + 40);
    // nlmsghdr (16 bytes): len placeholder, type, flags, seq, pid
    buf.extend_from_slice(&0u32.to_ne_bytes());
    buf.extend_from_slice(&nlmsg_type.to_ne_bytes());
    buf.extend_from_slice(&nlmsg_flags.to_ne_bytes());
    buf.extend_from_slice(&seq.to_ne_bytes());
    buf.extend_from_slice(&pid.to_ne_bytes());

    // rtmsg (12 bytes): family, dst_len, src_len, tos, table, protocol, scope, type, flags
    buf.push(family);
    buf.push(spec.prefix_len);
    buf.push(0); // rtm_src_len
    buf.push(0); // rtm_tos
    buf.push(rtm_table);
    buf.push(RTPROT_STATIC);
    buf.push(scope);
    buf.push(RTN_UNICAST);
    buf.extend_from_slice(&0u32.to_ne_bytes()); // rtm_flags

    if spec.prefix_len > 0 {
        match spec.dst {
            IpAddr::V4(v4) => push_rtattr(&mut buf, RTA_DST, &v4.octets()),
            IpAddr::V6(v6) => push_rtattr(&mut buf, RTA_DST, &v6.octets()),
        }
    }
    push_rtattr(&mut buf, RTA_OIF, &oif_index.to_ne_bytes());
    push_rtattr(&mut buf, RTA_TABLE, &spec.table.to_ne_bytes());

    let total_len = buf.len() as u32;
    buf[0..4].copy_from_slice(&total_len.to_ne_bytes());
    buf
}

pub fn install_each(
    dev: &str,
    routes: &[RouteSpec],
    table_set: bool,
    mut add: impl FnMut(&RouteSpec) -> std::result::Result<(), String>,
) -> Vec<RouteSpec> {
    let mut installed = Vec::new();
    for r in routes {
        match add(r) {
            Ok(()) => installed.push(r.clone()),
            Err(why) => log::warn!(
                "route {}/{} into {dev} not added: {why}",
                r.dst,
                r.prefix_len
            ),
        }
    }
    if !routes.is_empty() {
        log::info!(
            "{dev}: {} of {} routes added{}",
            installed.len(),
            routes.len(),
            if table_set {
                " (table set with --table)"
            } else {
                ""
            }
        );
    }
    installed
}

pub fn tun_addr6_of(v4: Ipv4Addr) -> Ipv6Addr {
    let o = v4.octets();
    Ipv6Addr::from([
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, o[0], o[1], o[2], o[3],
    ])
}

pub fn encode_addr6(on: bool, seq: u32, pid: u32, ifindex: u32, addr: Ipv6Addr) -> Vec<u8> {
    let mut buf = Vec::with_capacity(NLMSG_HDRLEN + IFADDRMSG_LEN + 48);
    buf.extend_from_slice(&0u32.to_ne_bytes());
    buf.extend_from_slice(&(if on { RTM_NEWADDR } else { RTM_DELADDR }).to_ne_bytes());
    let flags = NLM_F_REQUEST | NLM_F_ACK | if on { NLM_F_CREATE | NLM_F_REPLACE } else { 0 };
    buf.extend_from_slice(&flags.to_ne_bytes());
    buf.extend_from_slice(&seq.to_ne_bytes());
    buf.extend_from_slice(&pid.to_ne_bytes());
    buf.extend_from_slice(&[
        AF_INET6_U8,
        128,
        if on { IFA_F_NODAD } else { 0 },
        RT_SCOPE_UNIVERSE,
    ]);
    buf.extend_from_slice(&ifindex.to_ne_bytes());
    push_rtattr(&mut buf, IFA_LOCAL, &addr.octets());
    push_rtattr(&mut buf, IFA_ADDRESS, &addr.octets());
    if on {
        push_rtattr(
            &mut buf,
            IFA_FLAGS,
            &(u32::from(IFA_F_NODAD) | IFA_F_NOPREFIXROUTE).to_ne_bytes(),
        );
    }
    let total_len = buf.len() as u32;
    buf[0..4].copy_from_slice(&total_len.to_ne_bytes());
    buf
}

pub fn encode_host_via(
    nlmsg_type: u16,
    nlmsg_flags: u16,
    seq: u32,
    pid: u32,
    via: &HostVia,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(NLMSG_HDRLEN + RTMSG_LEN + 40);
    buf.extend_from_slice(&0u32.to_ne_bytes());
    buf.extend_from_slice(&nlmsg_type.to_ne_bytes());
    buf.extend_from_slice(&nlmsg_flags.to_ne_bytes());
    buf.extend_from_slice(&seq.to_ne_bytes());
    buf.extend_from_slice(&pid.to_ne_bytes());
    let table = if via.table == 0 {
        RT_TABLE_MAIN
    } else {
        via.table
    };
    buf.extend_from_slice(&[
        AF_INET_U8,
        32,
        0,
        0,
        if table < 256 {
            table as u8
        } else {
            RT_TABLE_UNSPEC
        },
        RTPROT_BOOT,
        if via.gw.is_some() {
            RT_SCOPE_UNIVERSE
        } else {
            RT_SCOPE_LINK
        },
        RTN_UNICAST,
    ]);
    buf.extend_from_slice(&0u32.to_ne_bytes());
    if table >= 256 {
        push_rtattr(&mut buf, RTA_TABLE, &table.to_ne_bytes());
    }
    push_rtattr(&mut buf, RTA_DST, &via.dst.octets());
    if let Some(gw) = via.gw {
        push_rtattr(&mut buf, RTA_GATEWAY, &gw.octets());
    }
    push_rtattr(&mut buf, RTA_OIF, &via.oif.to_ne_bytes());
    let total_len = buf.len() as u32;
    buf[0..4].copy_from_slice(&total_len.to_ne_bytes());
    buf
}

pub fn encode_route_get(seq: u32, pid: u32, dst: Ipv4Addr) -> Vec<u8> {
    let mut buf = Vec::with_capacity(NLMSG_HDRLEN + RTMSG_LEN + 8);
    buf.extend_from_slice(&0u32.to_ne_bytes());
    buf.extend_from_slice(&RTM_GETROUTE.to_ne_bytes());
    buf.extend_from_slice(&NLM_F_REQUEST.to_ne_bytes());
    buf.extend_from_slice(&seq.to_ne_bytes());
    buf.extend_from_slice(&pid.to_ne_bytes());
    buf.extend_from_slice(&[AF_INET_U8, 32, 0, 0, 0, 0, 0, 0]);
    buf.extend_from_slice(&0u32.to_ne_bytes());
    push_rtattr(&mut buf, RTA_DST, &dst.octets());
    let total_len = buf.len() as u32;
    buf[0..4].copy_from_slice(&total_len.to_ne_bytes());
    buf
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostVia {
    pub dst: Ipv4Addr,
    pub gw: Option<Ipv4Addr>,
    pub oif: u32,
    pub table: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteLookup {
    Local,
    Via { gw: Option<Ipv4Addr>, oif: u32 },
}

pub fn parse_route_reply(buf: &[u8]) -> std::result::Result<RouteLookup, i32> {
    if buf.len() < NLMSG_HDRLEN {
        return Err(-libc::EIO);
    }
    let len = (u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize).min(buf.len());
    let ty = u16::from_ne_bytes([buf[4], buf[5]]);
    if ty == NLMSG_ERROR && len >= NLMSG_HDRLEN + 4 {
        let e = i32::from_ne_bytes([buf[16], buf[17], buf[18], buf[19]]);
        return Err(if e == 0 { -libc::ENOENT } else { e });
    }
    if ty != RTM_NEWROUTE || len < NLMSG_HDRLEN + RTMSG_LEN {
        return Err(-libc::ENOENT);
    }
    if buf[NLMSG_HDRLEN + 7] == RTN_LOCAL {
        return Ok(RouteLookup::Local);
    }
    let mut gw = None;
    let mut oif = 0u32;
    let mut off = NLMSG_HDRLEN + RTMSG_LEN;
    while off + 4 <= len {
        let alen = u16::from_ne_bytes([buf[off], buf[off + 1]]) as usize;
        let aty = u16::from_ne_bytes([buf[off + 2], buf[off + 3]]);
        if alen < 4 || off + alen > len {
            break;
        }
        let data = &buf[off + 4..off + alen];
        match (aty, data.len()) {
            (RTA_GATEWAY, 4) => gw = Some(Ipv4Addr::new(data[0], data[1], data[2], data[3])),
            (RTA_OIF, 4) => oif = u32::from_ne_bytes([data[0], data[1], data[2], data[3]]),
            _ => {}
        }
        off += nlmsg_align(alen);
    }
    if oif == 0 {
        return Err(-libc::ENETUNREACH);
    }
    Ok(RouteLookup::Via { gw, oif })
}

/// Scans a netlink datagram for an `NLMSG_ERROR` ACK matching `expected_seq`.
/// Returns `Ok(Some(0))` on success, `Ok(Some(neg_errno))` on kernel rejection,
/// or `Ok(None)` if no matching ACK was present in `buf`.
pub fn parse_netlink_ack(buf: &[u8], expected_seq: u32) -> Result<Option<i32>> {
    let mut off = 0usize;
    while off + NLMSG_HDRLEN <= buf.len() {
        let nlmsg_len =
            u32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as usize;
        if nlmsg_len < NLMSG_HDRLEN || off.saturating_add(nlmsg_len) > buf.len() {
            bail!("malformed netlink message length {nlmsg_len}");
        }
        let nlmsg_type = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
        let nlmsg_seq =
            u32::from_ne_bytes([buf[off + 8], buf[off + 9], buf[off + 10], buf[off + 11]]);

        if nlmsg_type == NLMSG_ERROR && nlmsg_seq == expected_seq {
            if nlmsg_len < NLMSG_HDRLEN + 4 {
                bail!("truncated NLMSG_ERROR payload");
            }
            let err =
                i32::from_ne_bytes([buf[off + 16], buf[off + 17], buf[off + 18], buf[off + 19]]);
            return Ok(Some(err));
        }

        let step = nlmsg_align(nlmsg_len);
        if step == 0 || off.saturating_add(step) > buf.len() {
            break;
        }
        off += step;
    }
    Ok(None)
}

fn extract_ifla_ifname(attrs: &[u8]) -> Option<String> {
    let mut off = 0usize;
    while off + 4 <= attrs.len() {
        let rta_len = u16::from_ne_bytes([attrs[off], attrs[off + 1]]) as usize;
        let rta_type = u16::from_ne_bytes([attrs[off + 2], attrs[off + 3]]) & 0x3fff;
        if rta_len < 4 || off.saturating_add(rta_len) > attrs.len() {
            break;
        }
        if rta_type == IFLA_IFNAME {
            let raw = &attrs[off + 4..off + rta_len];
            let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
            return std::str::from_utf8(&raw[..end]).ok().map(str::to_string);
        }
        let step = nlmsg_align(rta_len);
        if step == 0 || off.saturating_add(step) > attrs.len() {
            break;
        }
        off += step;
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct AddrKey {
    ifindex: u32,
    family: u8,
    prefix_len: u8,
    local: Vec<u8>,
    peer: Option<Vec<u8>>,
}

fn parse_ifaddr_attrs(attrs: &[u8], base_flags: u8) -> (u32, Option<Vec<u8>>, Option<Vec<u8>>) {
    let mut flags = u32::from(base_flags);
    let mut ifa_addr: Option<Vec<u8>> = None;
    let mut ifa_local: Option<Vec<u8>> = None;
    let mut off = 0usize;
    while off + 4 <= attrs.len() {
        let rta_len = u16::from_ne_bytes([attrs[off], attrs[off + 1]]) as usize;
        let rta_type = u16::from_ne_bytes([attrs[off + 2], attrs[off + 3]]) & 0x3fff;
        if rta_len < 4 || off.saturating_add(rta_len) > attrs.len() {
            break;
        }
        let val = &attrs[off + 4..off + rta_len];
        match rta_type {
            IFA_ADDRESS if !val.is_empty() => ifa_addr = Some(val.to_vec()),
            IFA_LOCAL if !val.is_empty() => ifa_local = Some(val.to_vec()),
            IFA_FLAGS if val.len() == 4 => {
                flags |= u32::from_ne_bytes([val[0], val[1], val[2], val[3]]);
            }
            _ => {}
        }
        let step = nlmsg_align(rta_len);
        if step == 0 || off.saturating_add(step) > attrs.len() {
            break;
        }
        off += step;
    }
    match (ifa_local, ifa_addr) {
        (Some(loc), Some(addr)) => {
            let peer = if addr != loc { Some(addr) } else { None };
            (flags, Some(loc), peer)
        }
        (Some(loc), None) => (flags, Some(loc), None),
        (None, Some(addr)) => (flags, Some(addr), None),
        (None, None) => (flags, None, None),
    }
}

/// Stateful filter for `RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR` multicast datagrams.
/// Suppresses loopback (`ifindex == 1`), our own TUN interfaces (by name & cached ifindex),
/// host-scope addresses, tentative IPv6 DAD addresses, unchanged DHCPv4/IPv6 RA lifetime renewals,
/// and noisy `RTM_NEWLINK` updates where UP/RUNNING/LOWER_UP did not change.
pub struct WanEventFilter {
    ignored_names: HashSet<String>,
    ignored_ifindices: HashSet<u32>,
    link_states: HashMap<u32, u32>,
    known_addrs: HashSet<AddrKey>,
    addrs_seeded: bool,
}

impl WanEventFilter {
    pub fn new(ignored_ifnames: Vec<String>) -> Self {
        let ignored_names: HashSet<String> = ignored_ifnames
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let mut ignored_ifindices = HashSet::new();
        ignored_ifindices.insert(1); // loopback `lo`
        Self {
            ignored_names,
            ignored_ifindices,
            link_states: HashMap::new(),
            known_addrs: HashSet::new(),
            addrs_seeded: false,
        }
    }

    /// Seeds initial interface link flags, active IPv4/IPv6 addresses, and ignored TUN indices
    /// from `RTM_GETLINK` / `RTM_GETADDR` dumps without firing spurious startup change events.
    pub fn seed_from_dump(&mut self, buf: &[u8]) {
        let mut off = 0usize;
        while off + NLMSG_HDRLEN <= buf.len() {
            let nlmsg_len =
                u32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as usize;
            if nlmsg_len < NLMSG_HDRLEN || off.saturating_add(nlmsg_len) > buf.len() {
                break;
            }
            let nlmsg_type = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
            let payload = &buf[off + NLMSG_HDRLEN..off + nlmsg_len];
            match nlmsg_type {
                RTM_NEWLINK if payload.len() >= IFINFOMSG_LEN => {
                    let ifi_index =
                        i32::from_ne_bytes([payload[4], payload[5], payload[6], payload[7]]);
                    let ifi_flags =
                        u32::from_ne_bytes([payload[8], payload[9], payload[10], payload[11]]);
                    if ifi_index > 0 {
                        let idx = ifi_index as u32;
                        let attrs = &payload[IFINFOMSG_LEN..];
                        if let Some(ifname) = extract_ifla_ifname(attrs)
                            && self.ignored_names.contains(&ifname)
                        {
                            self.ignored_ifindices.insert(idx);
                        }
                        self.link_states.insert(idx, ifi_flags & LINK_STATE_MASK);
                    }
                }
                RTM_NEWADDR if payload.len() >= IFADDRMSG_LEN => {
                    let ifa_family = payload[0];
                    let ifa_prefixlen = payload[1];
                    let ifa_flags = payload[2];
                    let ifa_scope = payload[3];
                    let ifa_index =
                        u32::from_ne_bytes([payload[4], payload[5], payload[6], payload[7]]);
                    let v6_link_local = ifa_family == AF_INET6_U8 && ifa_scope == RT_SCOPE_LINK;
                    if ifa_index != 0
                        && ifa_scope != RT_SCOPE_HOST
                        && ifa_scope != RT_SCOPE_NOWHERE
                        && !v6_link_local
                    {
                        let (flags, local_opt, peer_opt) =
                            parse_ifaddr_attrs(&payload[IFADDRMSG_LEN..], ifa_flags);
                        if (flags & IFA_F_TENTATIVE) == 0
                            && let Some(local) = local_opt
                        {
                            self.known_addrs.insert(AddrKey {
                                ifindex: ifa_index,
                                family: ifa_family,
                                prefix_len: ifa_prefixlen,
                                local,
                                peer: peer_opt,
                            });
                        }
                    }
                }
                _ => {}
            }
            let step = nlmsg_align(nlmsg_len);
            if step == 0 || off.saturating_add(step) > buf.len() {
                break;
            }
            off += step;
        }
    }

    #[cfg(target_os = "linux")]
    fn reset_state(&mut self) {
        self.ignored_ifindices.clear();
        self.ignored_ifindices.insert(1); // loopback `lo`
        self.link_states.clear();
        self.known_addrs.clear();
        self.addrs_seeded = false;
    }

    #[cfg(any(target_os = "linux", test))]
    pub fn mark_addrs_seeded(&mut self) {
        self.addrs_seeded = true;
    }

    #[cfg(target_os = "linux")]
    fn refresh_ignored_indices(&mut self) {
        for name in &self.ignored_names {
            if let Ok(idx) = lookup_ifindex(name) {
                self.ignored_ifindices.insert(idx);
            }
        }
    }

    /// Processes a raw netlink datagram and returns `true` iff a genuine non-ignored WAN/host
    /// link or IP address change occurred.
    pub fn process_datagram(&mut self, buf: &[u8]) -> bool {
        let mut changed = false;
        let mut off = 0usize;
        while off + NLMSG_HDRLEN <= buf.len() {
            let nlmsg_len =
                u32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as usize;
            if nlmsg_len < NLMSG_HDRLEN || off.saturating_add(nlmsg_len) > buf.len() {
                break;
            }
            let nlmsg_type = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
            let payload = &buf[off + NLMSG_HDRLEN..off + nlmsg_len];

            match nlmsg_type {
                RTM_NEWLINK | RTM_DELLINK if payload.len() >= IFINFOMSG_LEN => {
                    let ifi_index =
                        i32::from_ne_bytes([payload[4], payload[5], payload[6], payload[7]]);
                    let ifi_flags =
                        u32::from_ne_bytes([payload[8], payload[9], payload[10], payload[11]]);
                    let ifi_change =
                        u32::from_ne_bytes([payload[12], payload[13], payload[14], payload[15]]);
                    if ifi_index > 0 {
                        let idx = ifi_index as u32;
                        let attrs = &payload[IFINFOMSG_LEN..];
                        if let Some(ifname) = extract_ifla_ifname(attrs) {
                            if self.ignored_names.contains(&ifname) {
                                self.ignored_ifindices.insert(idx);
                            } else if idx != 1 {
                                // If the kernel reused an old TUN ifindex for a different interface, un-ignore it.
                                self.ignored_ifindices.remove(&idx);
                            }
                        }
                        if !self.ignored_ifindices.contains(&idx) {
                            if nlmsg_type == RTM_DELLINK {
                                self.link_states.remove(&idx);
                                self.known_addrs.retain(|a| a.ifindex != idx);
                                changed = true;
                            } else {
                                let state = ifi_flags & LINK_STATE_MASK;
                                match self.link_states.insert(idx, state) {
                                    Some(prev) if prev != state => {
                                        changed = true;
                                    }
                                    Some(_) => {
                                        // Flags unchanged (e.g. stats/multicast/qdisc update): ignore.
                                    }
                                    None => {
                                        if state != 0 || (ifi_change & LINK_STATE_MASK) != 0 {
                                            changed = true;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                RTM_NEWADDR | RTM_DELADDR if payload.len() >= IFADDRMSG_LEN => {
                    let ifa_family = payload[0];
                    let ifa_prefixlen = payload[1];
                    let ifa_flags = payload[2];
                    let ifa_scope = payload[3];
                    let ifa_index =
                        u32::from_ne_bytes([payload[4], payload[5], payload[6], payload[7]]);
                    let v6_link_local = ifa_family == AF_INET6_U8 && ifa_scope == RT_SCOPE_LINK;
                    if ifa_index != 0
                        && ifa_scope != RT_SCOPE_HOST
                        && ifa_scope != RT_SCOPE_NOWHERE
                        && !v6_link_local
                    {
                        #[cfg(target_os = "linux")]
                        if !self.ignored_ifindices.contains(&ifa_index) {
                            self.refresh_ignored_indices();
                        }
                        if !self.ignored_ifindices.contains(&ifa_index) {
                            let (flags, local_opt, peer_opt) =
                                parse_ifaddr_attrs(&payload[IFADDRMSG_LEN..], ifa_flags);
                            if nlmsg_type == RTM_NEWADDR {
                                // Ignore tentative IPv6 DAD addresses until DAD finishes.
                                if (flags & IFA_F_TENTATIVE) == 0 {
                                    if let Some(local) = local_opt {
                                        let key = AddrKey {
                                            ifindex: ifa_index,
                                            family: ifa_family,
                                            prefix_len: ifa_prefixlen,
                                            local,
                                            peer: peer_opt,
                                        };
                                        // Only trigger when a genuinely new address/prefix/peer appears,
                                        // suppressing periodic IPv6 RA lifetime & DHCPv4 lease renewals.
                                        if self.known_addrs.insert(key) {
                                            changed = true;
                                        }
                                    } else {
                                        changed = true;
                                    }
                                }
                            } else if let Some(local) = local_opt {
                                let key = AddrKey {
                                    ifindex: ifa_index,
                                    family: ifa_family,
                                    prefix_len: ifa_prefixlen,
                                    local,
                                    peer: peer_opt,
                                };
                                if self.known_addrs.remove(&key) || !self.addrs_seeded {
                                    changed = true;
                                }
                            } else {
                                changed = true;
                            }
                        }
                    }
                }
                _ => {}
            }

            let step = nlmsg_align(nlmsg_len);
            if step == 0 || off.saturating_add(step) > buf.len() {
                break;
            }
            off += step;
        }
        changed
    }
}

// ---- Linux-only rtnetlink socket implementation ----

#[cfg(target_os = "linux")]
fn lookup_ifindex(dev: &str) -> Result<u32> {
    let cname = std::ffi::CString::new(dev)
        .with_context(|| format!("interface name '{dev}' contains NUL byte"))?;
    let idx = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    if idx == 0 {
        bail!(
            "interface '{dev}' not found via if_nametoindex: {}",
            std::io::Error::last_os_error()
        );
    }
    Ok(idx)
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use super::*;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::time::Duration;
    use tokio::io::unix::AsyncFd;

    fn open_rtnetlink_socket(groups: u32, nonblocking: bool) -> Result<(OwnedFd, u32)> {
        let mut sock_type = libc::SOCK_RAW | libc::SOCK_CLOEXEC;
        if nonblocking {
            sock_type |= libc::SOCK_NONBLOCK;
        }
        let raw_fd = unsafe { libc::socket(libc::AF_NETLINK, sock_type, libc::NETLINK_ROUTE) };
        if raw_fd < 0 {
            return Err(std::io::Error::last_os_error())
                .context("open AF_NETLINK NETLINK_ROUTE socket");
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        if !nonblocking {
            let tv = libc::timeval {
                tv_sec: 2,
                tv_usec: 0,
            };
            unsafe {
                libc::setsockopt(
                    fd.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_RCVTIMEO,
                    (&tv as *const libc::timeval).cast(),
                    std::mem::size_of::<libc::timeval>() as libc::socklen_t,
                );
                libc::setsockopt(
                    fd.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_SNDTIMEO,
                    (&tv as *const libc::timeval).cast(),
                    std::mem::size_of::<libc::timeval>() as libc::socklen_t,
                );
            }
        }

        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        addr.nl_pid = 0;
        addr.nl_groups = groups;
        let bind_rc = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&addr as *const libc::sockaddr_nl).cast(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if bind_rc < 0 {
            return Err(std::io::Error::last_os_error()).context("bind AF_NETLINK socket");
        }

        let mut assigned: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        let mut alen = std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
        let gsn_rc = unsafe {
            libc::getsockname(
                fd.as_raw_fd(),
                (&mut assigned as *mut libc::sockaddr_nl).cast(),
                &mut alen,
            )
        };
        let pid = if gsn_rc == 0 { assigned.nl_pid } else { 0 };
        Ok((fd, pid))
    }

    fn send_and_await_ack(fd: &OwnedFd, msg: &[u8], seq: u32) -> Result<i32> {
        let mut dst: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        dst.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        dst.nl_pid = 0; // kernel

        loop {
            let sent = unsafe {
                libc::sendto(
                    fd.as_raw_fd(),
                    msg.as_ptr().cast(),
                    msg.len(),
                    0,
                    (&dst as *const libc::sockaddr_nl).cast(),
                    std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                )
            };
            if sent < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err).context("rtnetlink sendto failed");
            }
            if (sent as usize) != msg.len() {
                bail!("rtnetlink short send ({sent}/{} bytes)", msg.len());
            }
            break;
        }

        let mut rbuf = [0u8; 4096];
        for _ in 0..16 {
            let mut src: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
            let mut srclen = std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
            let n = unsafe {
                libc::recvfrom(
                    fd.as_raw_fd(),
                    rbuf.as_mut_ptr().cast(),
                    rbuf.len(),
                    0,
                    (&mut src as *mut libc::sockaddr_nl).cast(),
                    &mut srclen,
                )
            };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err).context("rtnetlink recvfrom ACK failed");
            }
            if src.nl_pid != 0 {
                // Ignore packets not originating from the kernel.
                continue;
            }
            if let Some(code) = parse_netlink_ack(&rbuf[..n as usize], seq)? {
                return Ok(code);
            }
        }
        bail!("rtnetlink ACK not received for seq={seq}")
    }

    fn delete_routes_best_effort(
        fd: &OwnedFd,
        pid: u32,
        seq: &mut u32,
        oif_index: u32,
        routes: &[RouteSpec],
    ) {
        for spec in routes.iter().rev() {
            *seq = seq.wrapping_add(1).max(1);
            let msg = encode_rtm_route_msg(
                RTM_DELROUTE,
                NLM_F_REQUEST | NLM_F_ACK,
                *seq,
                pid,
                spec,
                oif_index,
            );
            match send_and_await_ack(fd, &msg, *seq) {
                Ok(0) => {}
                Ok(neg_errno) => {
                    let errno = neg_errno.saturating_neg();
                    if errno != libc::ESRCH && errno != libc::ENODEV {
                        log::debug!(
                            "rtnetlink RTM_DELROUTE {}/{} table {} returned {}",
                            spec.dst,
                            spec.prefix_len,
                            spec.table,
                            std::io::Error::from_raw_os_error(errno)
                        );
                    }
                }
                Err(e) => {
                    log::debug!(
                        "rtnetlink RTM_DELROUTE {}/{} table {} error: {e:#}",
                        spec.dst,
                        spec.prefix_len,
                        spec.table
                    );
                }
            }
        }
    }

    /// RAII guard for kernel routes installed via pure-Rust Linux `rtnetlink`.
    /// Tracks ONLY routes installed by this guard and removes them automatically on `Drop`
    /// or partial installation failure without ever touching pre-existing system routes.
    pub struct NetlinkRouteGuard {
        dev: String,
        oif_index: u32,
        fd: Option<OwnedFd>,
        pid: u32,
        seq: u32,
        installed: Vec<RouteSpec>,
    }

    impl NetlinkRouteGuard {
        pub fn install(dev: &str, routes: &[RouteSpec], table_set: bool) -> Result<Self> {
            let mut guard = Self {
                dev: dev.to_string(),
                oif_index: 0,
                fd: None,
                pid: 0,
                seq: 0,
                installed: Vec::new(),
            };
            if routes.is_empty() {
                return Ok(guard);
            }
            let setup = lookup_ifindex(dev)
                .and_then(|oif| open_rtnetlink_socket(0, false).map(|(fd, pid)| (oif, fd, pid)));
            let (oif_index, fd, pid) = match setup {
                Ok(v) => v,
                Err(e) => {
                    let why = format!("{e:#}");
                    install_each(dev, routes, table_set, |_| Err(why.clone()));
                    return Ok(guard);
                }
            };
            let mut seq = 0u32;
            let installed = install_each(dev, routes, table_set, |spec| {
                seq = seq.wrapping_add(1).max(1);
                let msg = encode_rtm_route_msg(
                    RTM_NEWROUTE,
                    NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
                    seq,
                    pid,
                    spec,
                    oif_index,
                );
                match send_and_await_ack(&fd, &msg, seq) {
                    Ok(0) => Ok(()),
                    Ok(code) => {
                        Err(std::io::Error::from_raw_os_error(code.saturating_neg()).to_string())
                    }
                    Err(e) => Err(format!("{e:#}")),
                }
            });
            guard.oif_index = oif_index;
            guard.fd = Some(fd);
            guard.pid = pid;
            guard.seq = seq;
            guard.installed = installed;
            Ok(guard)
        }
    }

    pub fn route_get_v4(dst: Ipv4Addr) -> std::result::Result<RouteLookup, i32> {
        let (fd, pid) = open_rtnetlink_socket(0, false).map_err(|_| -libc::EIO)?;
        let msg = encode_route_get(1, pid, dst);
        // SAFETY: msg is a valid buffer of msg.len() bytes and fd is an open netlink socket.
        let sent = unsafe { libc::send(fd.as_raw_fd(), msg.as_ptr().cast(), msg.len(), 0) };
        if sent < 0 {
            return Err(-std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO));
        }
        let mut rbuf = [0u8; 1024];
        // SAFETY: rbuf is valid for writes of rbuf.len() bytes.
        let n = unsafe { libc::recv(fd.as_raw_fd(), rbuf.as_mut_ptr().cast(), rbuf.len(), 0) };
        if n < 0 {
            return Err(-std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO));
        }
        parse_route_reply(&rbuf[..n as usize])
    }

    fn ipv6_enable(dev: &str) -> std::result::Result<(), i32> {
        let path = format!("/proc/sys/net/ipv6/conf/{dev}/disable_ipv6");
        let errno = |e: std::io::Error| -e.raw_os_error().unwrap_or(libc::EIO);
        let cur = std::fs::read(&path).map_err(errno)?;
        if cur.first() != Some(&b'1') {
            return Ok(());
        }
        std::fs::write(&path, b"0\n").map_err(errno)
    }

    pub fn addr6_set(dev: &str, addr: Ipv6Addr, on: bool) -> std::result::Result<(), i32> {
        let ifindex = lookup_ifindex(dev).map_err(|_| -libc::ENODEV)?;
        if on {
            ipv6_enable(dev)?;
        }
        let (fd, pid) = open_rtnetlink_socket(0, false).map_err(|_| -libc::EIO)?;
        let msg = encode_addr6(on, 1, pid, ifindex, addr);
        match send_and_await_ack(&fd, &msg, 1) {
            Ok(0) => Ok(()),
            Ok(rc) if !on && (rc == -libc::ENOENT || rc == -libc::EADDRNOTAVAIL) => Ok(()),
            Ok(rc) => Err(rc),
            Err(_) => Err(-libc::EIO),
        }
    }

    #[derive(Default)]
    pub struct KeptRoutes {
        sock: Option<(OwnedFd, u32)>,
        seq: u32,
        kept: Vec<HostVia>,
    }

    impl KeptRoutes {
        fn talk(&mut self, ty: u16, flags: u16, via: &HostVia) -> i32 {
            if self.sock.is_none() {
                match open_rtnetlink_socket(0, false) {
                    Ok(s) => self.sock = Some(s),
                    Err(_) => return -libc::EIO,
                }
            }
            let Some((fd, pid)) = self.sock.as_ref() else {
                return -libc::EIO;
            };
            self.seq = self.seq.wrapping_add(1).max(1);
            let msg = encode_host_via(ty, NLM_F_REQUEST | NLM_F_ACK | flags, self.seq, *pid, via);
            send_and_await_ack(fd, &msg, self.seq).unwrap_or(-libc::EIO)
        }

        pub fn add(&mut self, via: HostVia) -> i32 {
            let rc = self.talk(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, &via);
            if rc == 0 {
                self.kept.push(via);
            }
            rc
        }
    }

    impl Drop for KeptRoutes {
        fn drop(&mut self) {
            for via in std::mem::take(&mut self.kept) {
                let _ = self.talk(RTM_DELROUTE, 0, &via);
            }
        }
    }

    impl Drop for NetlinkRouteGuard {
        fn drop(&mut self) {
            if let Some(fd) = self.fd.as_ref()
                && !self.installed.is_empty()
            {
                log::info!(
                    "rtnetlink: cleaning up {} route(s) on dev {}",
                    self.installed.len(),
                    self.dev
                );
                delete_routes_best_effort(
                    fd,
                    self.pid,
                    &mut self.seq,
                    self.oif_index,
                    &self.installed,
                );
                self.installed.clear();
            }
        }
    }

    fn run_rtnetlink_dump(
        seq: u32,
        nlmsg_type: u16,
        body_len: usize,
        filter: &mut WanEventFilter,
    ) -> bool {
        let Ok((fd, pid)) = open_rtnetlink_socket(0, false) else {
            return false;
        };
        let mut req = Vec::with_capacity(NLMSG_HDRLEN + body_len);
        let total_len = (NLMSG_HDRLEN + body_len) as u32;
        req.extend_from_slice(&total_len.to_ne_bytes());
        req.extend_from_slice(&nlmsg_type.to_ne_bytes());
        req.extend_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
        req.extend_from_slice(&seq.to_ne_bytes());
        req.extend_from_slice(&pid.to_ne_bytes());
        req.resize(NLMSG_HDRLEN + body_len, 0);

        let mut dst: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        dst.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        dst.nl_pid = 0;
        loop {
            let sent = unsafe {
                libc::sendto(
                    fd.as_raw_fd(),
                    req.as_ptr().cast(),
                    req.len(),
                    0,
                    (&dst as *const libc::sockaddr_nl).cast(),
                    std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                )
            };
            if sent < 0 {
                if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return false;
            }
            if sent != req.len() as isize {
                return false;
            }
            break;
        }

        let mut buf = vec![0u8; 16_384];
        for _ in 0..64 {
            let mut src: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
            let mut srclen = std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
            let n = unsafe {
                libc::recvfrom(
                    fd.as_raw_fd(),
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    0,
                    (&mut src as *mut libc::sockaddr_nl).cast(),
                    &mut srclen,
                )
            };
            if n < 0 {
                if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return false;
            }
            if n == 0 {
                return false;
            }
            if src.nl_pid != 0 {
                continue;
            }
            let slice = &buf[..n as usize];
            let mut off = 0usize;
            while off + NLMSG_HDRLEN <= slice.len() {
                let mlen = u32::from_ne_bytes([
                    slice[off],
                    slice[off + 1],
                    slice[off + 2],
                    slice[off + 3],
                ]) as usize;
                if mlen < NLMSG_HDRLEN || off.saturating_add(mlen) > slice.len() {
                    return false;
                }
                let mtype = u16::from_ne_bytes([slice[off + 4], slice[off + 5]]);
                let mseq = u32::from_ne_bytes([
                    slice[off + 8],
                    slice[off + 9],
                    slice[off + 10],
                    slice[off + 11],
                ]);
                if mseq == seq {
                    if mtype == NLMSG_DONE {
                        return true;
                    }
                    if mtype == NLMSG_ERROR {
                        return false;
                    }
                    filter.seed_from_dump(&slice[off..off + mlen]);
                }
                let step = nlmsg_align(mlen);
                if step == 0 || off.saturating_add(step) > slice.len() {
                    break;
                }
                off += step;
            }
        }
        false
    }

    fn seed_initial_state(filter: &mut WanEventFilter) {
        let _ = run_rtnetlink_dump(1, RTM_GETLINK, IFINFOMSG_LEN, filter);
        if run_rtnetlink_dump(2, RTM_GETADDR, IFADDRMSG_LEN, filter) {
            filter.mark_addrs_seeded();
        }
    }

    /// Spawns a zero-idle-CPU async `rtnetlink` monitor subscribed to link & IPv4/IPv6 address
    /// notifications (`RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR`). Applies a 500ms
    /// trailing debounce before calling `on_change` so PPPoE/DHCP/LTE bursts coalesce cleanly.
    pub fn spawn_netlink_wan_monitor(
        ignored_ifnames: Vec<String>,
        on_change: Arc<dyn Fn() + Send + Sync>,
    ) -> Option<JoinHandle<()>> {
        let groups = RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR;
        let (fd, _) = match open_rtnetlink_socket(groups, true) {
            Ok(pair) => pair,
            Err(e) => {
                log::warn!("rtnetlink WAN monitor disabled (socket bind failed): {e:#}");
                return None;
            }
        };
        // SAFETY: `fd` is a freshly created, uniquely owned non-blocking `OwnedFd` moved into
        // `AsyncFd`; nothing can close or alias the descriptor while `async_fd` owns it.
        let async_fd = match unsafe { AsyncFd::register(fd) } {
            Ok(afd) => afd,
            Err(e) => {
                log::warn!("rtnetlink WAN monitor disabled (AsyncFd failed): {e}");
                return None;
            }
        };

        let mut filter = WanEventFilter::new(ignored_ifnames);
        filter.refresh_ignored_indices();
        seed_initial_state(&mut filter);

        Some(tokio::spawn(async move {
            let mut buf = vec![0u8; 16_384];
            let mut debounce_deadline: Option<tokio::time::Instant> = None;
            loop {
                tokio::select! {
                    _ = async {
                        match debounce_deadline {
                            Some(dl) => tokio::time::sleep_until(dl).await,
                            None => std::future::pending().await,
                        }
                    } => {
                        debounce_deadline = None;
                        log::info!(
                            "rtnetlink: host network change detected; refreshing persistent tunnels and pools"
                        );
                        on_change();
                    }
                    ready = async_fd.readable() => {
                        let Ok(mut guard) = ready else {
                            break;
                        };
                        let mut saw_change = false;
                        let mut saw_enobufs = false;
                        loop {
                            let mut src: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
                            let mut srclen = std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
                            let n = unsafe {
                                libc::recvfrom(
                                    async_fd.get_ref().as_raw_fd(),
                                    buf.as_mut_ptr().cast(),
                                    buf.len(),
                                    0,
                                    (&mut src as *mut libc::sockaddr_nl).cast(),
                                    &mut srclen,
                                )
                            };
                            if n > 0 {
                                if src.nl_pid == 0 && filter.process_datagram(&buf[..n as usize]) {
                                    saw_change = true;
                                }
                                continue;
                            }
                            if n == 0 {
                                guard.clear_ready();
                                break;
                            }
                            let err = std::io::Error::last_os_error();
                            match err.raw_os_error() {
                                Some(libc::EAGAIN) => {
                                    guard.clear_ready();
                                    break;
                                }
                                Some(libc::EINTR) => continue,
                                Some(libc::ENOBUFS) => {
                                    // Kernel dropped burst events; schedule refresh and re-sync link states.
                                    saw_change = true;
                                    saw_enobufs = true;
                                    continue;
                                }
                                _ => {
                                    log::warn!("rtnetlink WAN monitor recv error: {err}; stopping monitor");
                                    return;
                                }
                            }
                        }
                        if saw_enobufs {
                            filter.reset_state();
                            filter.refresh_ignored_indices();
                            seed_initial_state(&mut filter);
                        }
                        if saw_change {
                            debounce_deadline = Some(
                                tokio::time::Instant::now() + Duration::from_millis(WAN_DEBOUNCE_MS),
                            );
                        }
                    }
                }
            }
        }))
    }
}

#[cfg(target_os = "linux")]
pub use linux_impl::{
    KeptRoutes, NetlinkRouteGuard, addr6_set, route_get_v4, spawn_netlink_wan_monitor,
};

#[cfg(not(target_os = "linux"))]
mod non_linux_stub {
    use super::*;

    pub struct NetlinkRouteGuard;

    impl NetlinkRouteGuard {
        pub fn install(dev: &str, routes: &[RouteSpec], _table_set: bool) -> Result<Self> {
            if routes.is_empty() {
                return Ok(Self);
            }
            bail!("automatic kernel route installation on '{dev}' requires Linux rtnetlink");
        }
    }

    pub fn spawn_netlink_wan_monitor(
        _ignored_ifnames: Vec<String>,
        _on_change: Arc<dyn Fn() + Send + Sync>,
    ) -> Option<JoinHandle<()>> {
        None
    }

    pub fn route_get_v4(_dst: Ipv4Addr) -> std::result::Result<RouteLookup, i32> {
        Err(-libc::ENOSYS)
    }

    pub fn addr6_set(_dev: &str, _addr: Ipv6Addr, _on: bool) -> std::result::Result<(), i32> {
        Err(-libc::ENOSYS)
    }

    #[derive(Default)]
    pub struct KeptRoutes;

    impl KeptRoutes {
        pub fn add(&mut self, _via: HostVia) -> i32 {
            -libc::ENOSYS
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub use non_linux_stub::{
    KeptRoutes, NetlinkRouteGuard, addr6_set, route_get_v4, spawn_netlink_wan_monitor,
};

#[cfg(test)]
mod tests {
    use super::*;

    fn ne32(v: u32) -> [u8; 4] {
        v.to_ne_bytes()
    }

    #[test]
    fn a_route_that_fails_is_skipped_and_the_rest_are_added() {
        let r = |s: &str| parse_route_spec(s, 254).unwrap();
        let routes = [r("10.0.0.0/8"), r("192.0.2.0/24"), r("198.51.100.0/24")];
        let mut tried = Vec::new();
        let got = install_each("tun0", &routes, false, |spec| {
            tried.push(spec.clone());
            if spec.prefix_len == 8 {
                Ok(())
            } else if spec.dst == "192.0.2.0".parse::<IpAddr>().unwrap() {
                Err("File exists".into())
            } else {
                Ok(())
            }
        });
        assert_eq!(tried, routes);
        assert_eq!(got, [routes[0].clone(), routes[2].clone()]);
        assert!(install_each("tun0", &[], true, |_| unreachable!()).is_empty());
    }

    #[test]
    fn the_tun_ipv6_address_is_the_doc_prefix_with_the_v4_address() {
        assert_eq!(
            tun_addr6_of(Ipv4Addr::new(10, 7, 0, 2)),
            "2001:db8::a07:2".parse::<Ipv6Addr>().unwrap()
        );
        let a = tun_addr6_of(Ipv4Addr::new(10, 7, 0, 2));
        let on = encode_addr6(true, 3, 9, 5, a);
        assert_eq!(&on[0..4], &ne32(72));
        assert_eq!(&on[4..6], &20u16.to_ne_bytes());
        assert_eq!(&on[6..8], &0x0505u16.to_ne_bytes());
        assert_eq!(&on[16..20], &[10, 128, 2, 0]);
        assert_eq!(&on[20..24], &ne32(5));
        assert_eq!(&on[24..26], &20u16.to_ne_bytes());
        assert_eq!(&on[26..28], &2u16.to_ne_bytes());
        assert_eq!(&on[28..44], &a.octets());
        assert_eq!(&on[44..46], &20u16.to_ne_bytes());
        assert_eq!(&on[46..48], &1u16.to_ne_bytes());
        assert_eq!(&on[48..64], &a.octets());
        assert_eq!(&on[64..66], &8u16.to_ne_bytes());
        assert_eq!(&on[66..68], &8u16.to_ne_bytes());
        assert_eq!(&on[68..72], &ne32(0x202));
        let off = encode_addr6(false, 4, 9, 5, a);
        assert_eq!(&off[0..4], &ne32(64));
        assert_eq!(&off[4..6], &21u16.to_ne_bytes());
        assert_eq!(&off[6..8], &0x0005u16.to_ne_bytes());
        assert_eq!(&off[16..20], &[10, 128, 0, 0]);
    }

    #[test]
    fn host_via_messages_match_the_reference_route_request() {
        let mut want = Vec::new();
        want.extend_from_slice(&ne32(52));
        want.extend_from_slice(&24u16.to_ne_bytes());
        want.extend_from_slice(&0x0605u16.to_ne_bytes());
        want.extend_from_slice(&ne32(7));
        want.extend_from_slice(&ne32(9));
        want.extend_from_slice(&[2, 32, 0, 0, 254, 3, 0, 1, 0, 0, 0, 0]);
        want.extend_from_slice(&8u16.to_ne_bytes());
        want.extend_from_slice(&1u16.to_ne_bytes());
        want.extend_from_slice(&[10, 93, 0, 3]);
        want.extend_from_slice(&8u16.to_ne_bytes());
        want.extend_from_slice(&5u16.to_ne_bytes());
        want.extend_from_slice(&[10, 0, 0, 1]);
        want.extend_from_slice(&8u16.to_ne_bytes());
        want.extend_from_slice(&4u16.to_ne_bytes());
        want.extend_from_slice(&ne32(3));
        let via = HostVia {
            dst: Ipv4Addr::new(10, 93, 0, 3),
            gw: Some(Ipv4Addr::new(10, 0, 0, 1)),
            oif: 3,
            table: 0,
        };
        assert_eq!(encode_host_via(24, 0x0605, 7, 9, &via), want);

        let via = HostVia {
            gw: None,
            table: 1000,
            ..via
        };
        let got = encode_host_via(25, 0x0005, 8, 9, &via);
        assert_eq!(&got[16..28], &[2, 32, 0, 0, 0, 3, 253, 1, 0, 0, 0, 0]);
        let mut attrs = Vec::new();
        attrs.extend_from_slice(&8u16.to_ne_bytes());
        attrs.extend_from_slice(&15u16.to_ne_bytes());
        attrs.extend_from_slice(&ne32(1000));
        attrs.extend_from_slice(&8u16.to_ne_bytes());
        attrs.extend_from_slice(&1u16.to_ne_bytes());
        attrs.extend_from_slice(&[10, 93, 0, 3]);
        attrs.extend_from_slice(&8u16.to_ne_bytes());
        attrs.extend_from_slice(&4u16.to_ne_bytes());
        attrs.extend_from_slice(&ne32(3));
        assert_eq!(&got[28..], &attrs[..]);
        assert_eq!(&got[0..4], &ne32(52));

        let q = encode_route_get(1, 9, Ipv4Addr::new(10, 93, 0, 3));
        assert_eq!(
            &q[4..8],
            &[26u16.to_ne_bytes(), 1u16.to_ne_bytes()].concat()[..]
        );
        assert_eq!(&q[16..28], &[2, 32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&q[32..36], &[10, 93, 0, 3]);
    }

    #[test]
    fn route_replies_give_gateway_and_device_or_local_or_errors() {
        let reply = |rtype: u8, attrs: &[(u16, &[u8])]| {
            let mut b = Vec::new();
            b.extend_from_slice(&ne32(0));
            b.extend_from_slice(&24u16.to_ne_bytes());
            b.extend_from_slice(&[0; 10]);
            b.extend_from_slice(&[2, 32, 0, 0, 254, 0, 0, rtype, 0, 0, 0, 0]);
            for (t, d) in attrs {
                b.extend_from_slice(&((4 + d.len()) as u16).to_ne_bytes());
                b.extend_from_slice(&t.to_ne_bytes());
                b.extend_from_slice(d);
            }
            let n = b.len() as u32;
            b[0..4].copy_from_slice(&n.to_ne_bytes());
            b
        };
        assert_eq!(
            parse_route_reply(&reply(
                1,
                &[(1, &[10, 93, 0, 3]), (5, &[10, 0, 0, 1]), (4, &ne32(3))]
            )),
            Ok(RouteLookup::Via {
                gw: Some(Ipv4Addr::new(10, 0, 0, 1)),
                oif: 3
            })
        );
        assert_eq!(
            parse_route_reply(&reply(1, &[(4, &ne32(5))])),
            Ok(RouteLookup::Via { gw: None, oif: 5 })
        );
        assert_eq!(
            parse_route_reply(&reply(2, &[(4, &ne32(1))])),
            Ok(RouteLookup::Local)
        );
        assert_eq!(
            parse_route_reply(&reply(1, &[(5, &[10, 0, 0, 1])])),
            Err(-libc::ENETUNREACH)
        );
        let mut err = Vec::new();
        err.extend_from_slice(&ne32(36));
        err.extend_from_slice(&2u16.to_ne_bytes());
        err.extend_from_slice(&[0; 10]);
        err.extend_from_slice(&(-101i32).to_ne_bytes());
        err.extend_from_slice(&[0; 16]);
        assert_eq!(parse_route_reply(&err), Err(-101));
    }

    fn build_ifinfo_msg(
        nlmsg_type: u16,
        ifindex: i32,
        flags: u32,
        change: u32,
        ifname: Option<&str>,
    ) -> Vec<u8> {
        let mut msg = Vec::new();
        msg.extend_from_slice(&0u32.to_ne_bytes());
        msg.extend_from_slice(&nlmsg_type.to_ne_bytes());
        msg.extend_from_slice(&0u16.to_ne_bytes());
        msg.extend_from_slice(&0u32.to_ne_bytes());
        msg.extend_from_slice(&0u32.to_ne_bytes());
        // ifinfomsg (16 bytes)
        msg.push(0); // ifi_family
        msg.push(0); // pad
        msg.extend_from_slice(&0u16.to_ne_bytes()); // ifi_type
        msg.extend_from_slice(&ifindex.to_ne_bytes());
        msg.extend_from_slice(&flags.to_ne_bytes());
        msg.extend_from_slice(&change.to_ne_bytes());
        if let Some(name) = ifname {
            let mut raw = name.as_bytes().to_vec();
            raw.push(0);
            push_rtattr(&mut msg, IFLA_IFNAME, &raw);
        }
        let len = msg.len() as u32;
        msg[0..4].copy_from_slice(&len.to_ne_bytes());
        msg
    }

    #[allow(clippy::too_many_arguments)]
    fn build_ifaddr_msg_ext(
        nlmsg_type: u16,
        family: u8,
        prefix_len: u8,
        base_flags: u8,
        scope: u8,
        ifindex: u32,
        local: Option<&[u8]>,
        addr: Option<&[u8]>,
        ext_flags: Option<u32>,
    ) -> Vec<u8> {
        let mut msg = Vec::new();
        msg.extend_from_slice(&0u32.to_ne_bytes());
        msg.extend_from_slice(&nlmsg_type.to_ne_bytes());
        msg.extend_from_slice(&0u16.to_ne_bytes());
        msg.extend_from_slice(&0u32.to_ne_bytes());
        msg.extend_from_slice(&0u32.to_ne_bytes());
        // ifaddrmsg (8 bytes)
        msg.push(family);
        msg.push(prefix_len);
        msg.push(base_flags);
        msg.push(scope);
        msg.extend_from_slice(&ifindex.to_ne_bytes());
        if let Some(a) = addr {
            push_rtattr(&mut msg, IFA_ADDRESS, a);
        }
        if let Some(l) = local {
            push_rtattr(&mut msg, IFA_LOCAL, l);
        }
        if let Some(ef) = ext_flags {
            push_rtattr(&mut msg, IFA_FLAGS, &ef.to_ne_bytes());
        }
        let len = msg.len() as u32;
        msg[0..4].copy_from_slice(&len.to_ne_bytes());
        msg
    }

    fn build_ifaddr_msg(nlmsg_type: u16, ifindex: u32, scope: u8) -> Vec<u8> {
        build_ifaddr_msg_ext(
            nlmsg_type, AF_INET_U8, 24, 0, scope, ifindex, None, None, None,
        )
    }

    fn build_ack_msg(seq: u32, err: i32) -> Vec<u8> {
        let mut msg = Vec::new();
        let total = (NLMSG_HDRLEN + 20) as u32;
        msg.extend_from_slice(&total.to_ne_bytes());
        msg.extend_from_slice(&NLMSG_ERROR.to_ne_bytes());
        msg.extend_from_slice(&0u16.to_ne_bytes());
        msg.extend_from_slice(&seq.to_ne_bytes());
        msg.extend_from_slice(&0u32.to_ne_bytes());
        msg.extend_from_slice(&err.to_ne_bytes());
        msg.extend_from_slice(&[0u8; 16]);
        msg
    }

    #[test]
    fn parses_tables_and_routes_masking_host_bits() {
        assert_eq!(parse_table_id("main").unwrap(), 254);
        assert_eq!(parse_table_id("default").unwrap(), 253);
        assert_eq!(parse_table_id("1000").unwrap(), 1000);
        assert_eq!(parse_table_id("0x100").unwrap(), 256);
        assert!(parse_table_id("0").is_err());
        assert!(parse_table_id("255").is_err());
        assert!(parse_table_id("local").is_err());

        let r_def = parse_route_spec("default", 254).unwrap();
        assert_eq!(r_def.dst, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        assert_eq!(r_def.prefix_len, 0);

        let r_def6 = parse_route_spec("default6", 1000).unwrap();
        assert_eq!(r_def6.dst, IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        assert_eq!(r_def6.prefix_len, 0);
        assert_eq!(r_def6.table, 1000);

        // Host bits MUST be masked so Linux RTM_NEWROUTE does not reject with EINVAL
        let r_masked = parse_route_spec("192.168.1.55/24", 100).unwrap();
        assert_eq!(r_masked.dst, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 0)));
        assert_eq!(r_masked.prefix_len, 24);

        let r_bare_v4 = parse_route_spec("1.1.1.1", 100).unwrap();
        assert_eq!(r_bare_v4.prefix_len, 32);

        let r_bare_v6 = parse_route_spec("2606:4700:4700::1111", 100).unwrap();
        assert_eq!(r_bare_v6.prefix_len, 128);

        assert!(parse_route_spec("not-a-route", 254).is_err());
        assert!(parse_route_spec("10.0.0.0/8", 0).is_err());
        assert!(parse_route_spec("10.0.0.0/8", 255).is_err());
    }

    #[test]
    fn encodes_rtm_route_messages_with_extended_table_and_v4_v6_attrs() {
        // 1. Default IPv4 route in main table (254): no RTA_DST, RTA_OIF + RTA_TABLE
        let spec_def = parse_route_spec("default", 254).unwrap();
        let raw_def = encode_rtm_route_msg(
            RTM_NEWROUTE,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
            7,
            42,
            &spec_def,
            9,
        );
        assert_eq!(
            u32::from_ne_bytes(raw_def[0..4].try_into().unwrap()) as usize,
            raw_def.len()
        );
        assert_eq!(
            u16::from_ne_bytes(raw_def[4..6].try_into().unwrap()),
            RTM_NEWROUTE
        );
        assert_eq!(u32::from_ne_bytes(raw_def[8..12].try_into().unwrap()), 7);
        assert_eq!(raw_def[16], AF_INET_U8);
        assert_eq!(raw_def[17], 0); // dst_len
        assert_eq!(raw_def[20], 254); // rtm_table
        assert_eq!(raw_def[21], RTPROT_STATIC);
        assert_eq!(raw_def[22], RT_SCOPE_LINK);
        assert_eq!(raw_def[23], RTN_UNICAST);
        // Attrs start at offset 28: RTA_OIF (8B) + RTA_TABLE (8B) = 16B -> total 44B
        assert_eq!(raw_def.len(), 28 + 8 + 8);
        assert_eq!(
            u16::from_ne_bytes(raw_def[30..32].try_into().unwrap()),
            RTA_OIF
        );
        assert_eq!(u32::from_ne_bytes(raw_def[32..36].try_into().unwrap()), 9);
        assert_eq!(
            u16::from_ne_bytes(raw_def[38..40].try_into().unwrap()),
            RTA_TABLE
        );
        assert_eq!(u32::from_ne_bytes(raw_def[40..44].try_into().unwrap()), 254);

        // 2. IPv4 CIDR in extended table 1000: rtm_table=0 + RTA_DST (network order) + RTA_OIF + RTA_TABLE=1000
        let spec_ext = parse_route_spec("10.20.30.0/24", 1000).unwrap();
        let raw_ext =
            encode_rtm_route_msg(RTM_DELROUTE, NLM_F_REQUEST | NLM_F_ACK, 8, 42, &spec_ext, 5);
        assert_eq!(raw_ext[17], 24);
        assert_eq!(raw_ext[20], RT_TABLE_UNSPEC);
        assert_eq!(
            u16::from_ne_bytes(raw_ext[30..32].try_into().unwrap()),
            RTA_DST
        );
        assert_eq!(&raw_ext[32..36], &[10, 20, 30, 0]);
        assert_eq!(
            u32::from_ne_bytes(raw_ext[48..52].try_into().unwrap()),
            1000
        );

        // 3. IPv6 CIDR: AF_INET6, RT_SCOPE_UNIVERSE, 16-byte RTA_DST
        let spec_v6 = parse_route_spec("2001:db8::/32", 500).unwrap();
        let raw_v6 =
            encode_rtm_route_msg(RTM_NEWROUTE, NLM_F_REQUEST | NLM_F_ACK, 9, 42, &spec_v6, 11);
        assert_eq!(raw_v6[16], AF_INET6_U8);
        assert_eq!(raw_v6[17], 32);
        assert_eq!(raw_v6[22], RT_SCOPE_UNIVERSE);
        assert_eq!(
            u16::from_ne_bytes(raw_v6[28..30].try_into().unwrap()),
            20 // 4 + 16
        );
        assert_eq!(&raw_v6[32..36], &[0x20, 0x01, 0x0d, 0xb8]);
    }

    #[test]
    fn parses_netlink_acks_and_rejects_malformed() {
        let mut combined = build_ack_msg(1, -17);
        combined.extend_from_slice(&build_ack_msg(2, 0));
        assert_eq!(parse_netlink_ack(&combined, 1).unwrap(), Some(-17));
        assert_eq!(parse_netlink_ack(&combined, 2).unwrap(), Some(0));
        assert_eq!(parse_netlink_ack(&combined, 99).unwrap(), None);

        // Zero-length header must fail cleanly without infinite loop
        assert!(parse_netlink_ack(&[0u8; 16], 1).is_err());
    }

    #[test]
    fn wan_event_filter_ignores_self_tun_loopback_and_noisy_link_updates() {
        let mut filter = WanEventFilter::new(vec!["tun0".to_string(), "tunvless0".to_string()]);

        // Loopback link & addr must be ignored
        assert!(!filter.process_datagram(&build_ifinfo_msg(
            RTM_NEWLINK,
            1,
            IFF_UP | IFF_RUNNING,
            u32::MAX,
            Some("lo"),
        )));
        assert!(!filter.process_datagram(&build_ifaddr_msg(RTM_NEWADDR, 1, RT_SCOPE_UNIVERSE,)));

        // Own TUN interface creation + address assignment must be ignored (and ifindex cached!)
        assert!(!filter.process_datagram(&build_ifinfo_msg(
            RTM_NEWLINK,
            7,
            IFF_UP | IFF_RUNNING,
            u32::MAX,
            Some("tun0"),
        )));
        assert!(!filter.process_datagram(&build_ifaddr_msg(RTM_NEWADDR, 7, RT_SCOPE_UNIVERSE,)));

        // Seed baseline link state from initial RTM_GETLINK dump (e.g. eth3 already UP)
        filter.seed_from_dump(&build_ifinfo_msg(
            RTM_NEWLINK,
            2,
            IFF_UP | IFF_RUNNING | IFF_LOWER_UP,
            0,
            Some("eth3"),
        ));
        // Repeated identical flags update (e.g. stats/multicast) is ignored
        assert!(!filter.process_datagram(&build_ifinfo_msg(
            RTM_NEWLINK,
            2,
            IFF_UP | IFF_RUNNING | IFF_LOWER_UP,
            0,
            Some("eth3"),
        )));
        // Very first carrier loss with ifi_change=0 triggers immediately!
        assert!(filter.process_datagram(&build_ifinfo_msg(
            RTM_NEWLINK,
            2,
            IFF_UP,
            0,
            Some("eth3"),
        )));
        // Carrier restored -> triggers!
        assert!(filter.process_datagram(&build_ifinfo_msg(
            RTM_NEWLINK,
            2,
            IFF_UP | IFF_RUNNING | IFF_LOWER_UP,
            0,
            Some("eth3"),
        )));
        // New PPPoE interface coming up -> triggers!
        assert!(filter.process_datagram(&build_ifinfo_msg(
            RTM_NEWLINK,
            15,
            IFF_UP | IFF_RUNNING,
            u32::MAX,
            Some("ppp0"),
        )));
        // WAN DHCP address update -> triggers!
        assert!(filter.process_datagram(&build_ifaddr_msg(RTM_NEWADDR, 2, RT_SCOPE_UNIVERSE,)));
        // Host-scope address -> ignored!
        assert!(!filter.process_datagram(&build_ifaddr_msg(RTM_NEWADDR, 2, RT_SCOPE_HOST,)));
        // Link deleted -> triggers!
        assert!(filter.process_datagram(&build_ifinfo_msg(RTM_DELLINK, 15, 0, 0, Some("ppp0"),)));
        // Truncated/corrupt buffer does not panic
        assert!(!filter.process_datagram(&[0u8; 20]));
    }

    #[test]
    fn wan_event_filter_ignores_ipv6_link_local_addresses() {
        let mut filter = WanEventFilter::new(vec!["vl".to_string()]);
        filter.mark_addrs_seeded();
        let ll: [u8; 16] = "fe80::1".parse::<Ipv6Addr>().unwrap().octets();
        let global: [u8; 16] = "2001:db8::1".parse::<Ipv6Addr>().unwrap().octets();
        let msg = |scope, addr: &[u8]| {
            build_ifaddr_msg_ext(
                RTM_NEWADDR,
                AF_INET6_U8,
                64,
                0,
                scope,
                2,
                None,
                Some(addr),
                None,
            )
        };
        assert!(!filter.process_datagram(&msg(RT_SCOPE_LINK, &ll)));
        assert!(filter.process_datagram(&msg(RT_SCOPE_UNIVERSE, &global)));
    }

    #[test]
    fn wan_event_filter_suppresses_ra_dhcp_renewals_and_tentative_dad_addrs() {
        let mut filter = WanEventFilter::new(vec!["awgm0".to_string()]);
        let wan_v4 = [203, 0, 113, 10];
        let wan_v4_new = [203, 0, 113, 25];
        let ppp_peer1 = [10, 0, 0, 1];
        let ppp_peer2 = [10, 0, 0, 2];
        let wan_v6: [u8; 16] = "2001:db8::10".parse::<Ipv6Addr>().unwrap().octets();
        let dad_v6: [u8; 16] = "2001:db8::99".parse::<Ipv6Addr>().unwrap().octets();

        // Seed existing active WAN IPv4 + IPv6 from initial RTM_GETADDR dump
        filter.seed_from_dump(&build_ifaddr_msg_ext(
            RTM_NEWADDR,
            AF_INET_U8,
            24,
            0,
            RT_SCOPE_UNIVERSE,
            2,
            Some(&wan_v4),
            Some(&wan_v4),
            None,
        ));
        filter.seed_from_dump(&build_ifaddr_msg_ext(
            RTM_NEWADDR,
            AF_INET6_U8,
            64,
            0,
            RT_SCOPE_UNIVERSE,
            2,
            None,
            Some(&wan_v6),
            None,
        ));
        filter.mark_addrs_seeded();

        // 1. Periodic DHCPv4 lease renewal with identical IP -> ignored!
        assert!(!filter.process_datagram(&build_ifaddr_msg_ext(
            RTM_NEWADDR,
            AF_INET_U8,
            24,
            0,
            RT_SCOPE_UNIVERSE,
            2,
            Some(&wan_v4),
            Some(&wan_v4),
            None,
        )));

        // 2. Periodic IPv6 RA lifetime refresh with identical IP -> ignored!
        assert!(!filter.process_datagram(&build_ifaddr_msg_ext(
            RTM_NEWADDR,
            AF_INET6_U8,
            64,
            0,
            RT_SCOPE_UNIVERSE,
            2,
            None,
            Some(&wan_v6),
            None,
        )));

        // 3. Tentative IPv6 DAD address (via IFA_FLAGS) -> ignored, and its failed-DAD DELADDR -> ignored!
        assert!(!filter.process_datagram(&build_ifaddr_msg_ext(
            RTM_NEWADDR,
            AF_INET6_U8,
            64,
            0,
            RT_SCOPE_UNIVERSE,
            2,
            None,
            Some(&dad_v6),
            Some(IFA_F_TENTATIVE),
        )));
        assert!(!filter.process_datagram(&build_ifaddr_msg_ext(
            RTM_DELADDR,
            AF_INET6_U8,
            64,
            0,
            RT_SCOPE_UNIVERSE,
            2,
            None,
            Some(&dad_v6),
            None,
        )));

        // 4. Genuine new WAN IPv4 -> triggers! Repeat of same new IP -> ignored!
        assert!(filter.process_datagram(&build_ifaddr_msg_ext(
            RTM_NEWADDR,
            AF_INET_U8,
            24,
            0,
            RT_SCOPE_UNIVERSE,
            2,
            Some(&wan_v4_new),
            Some(&wan_v4_new),
            None,
        )));
        assert!(!filter.process_datagram(&build_ifaddr_msg_ext(
            RTM_NEWADDR,
            AF_INET_U8,
            24,
            0,
            RT_SCOPE_UNIVERSE,
            2,
            Some(&wan_v4_new),
            Some(&wan_v4_new),
            None,
        )));

        // 5. PPPoE peer IP change (same local IP, different IFA_ADDRESS peer) -> triggers!
        assert!(filter.process_datagram(&build_ifaddr_msg_ext(
            RTM_NEWADDR,
            AF_INET_U8,
            32,
            0,
            RT_SCOPE_UNIVERSE,
            9,
            Some(&wan_v4),
            Some(&ppp_peer1),
            None,
        )));
        assert!(filter.process_datagram(&build_ifaddr_msg_ext(
            RTM_NEWADDR,
            AF_INET_U8,
            32,
            0,
            RT_SCOPE_UNIVERSE,
            9,
            Some(&wan_v4),
            Some(&ppp_peer2),
            None,
        )));

        // 6. Removal of active IP triggers once; duplicate removal is ignored.
        assert!(filter.process_datagram(&build_ifaddr_msg_ext(
            RTM_DELADDR,
            AF_INET_U8,
            24,
            0,
            RT_SCOPE_UNIVERSE,
            2,
            Some(&wan_v4),
            Some(&wan_v4),
            None,
        )));
        assert!(!filter.process_datagram(&build_ifaddr_msg_ext(
            RTM_DELADDR,
            AF_INET_U8,
            24,
            0,
            RT_SCOPE_UNIVERSE,
            2,
            Some(&wan_v4),
            Some(&wan_v4),
            None,
        )));
    }
}
