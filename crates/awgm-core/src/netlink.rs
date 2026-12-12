use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use tokio::task::JoinHandle;

// ---- Linux rtnetlink ABI constants (identical across x86_64, aarch64, mips, mipsel) ----

const NLMSG_HDRLEN: usize = 16;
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

const NLM_F_REQUEST: u16 = 0x0001;
#[cfg(target_os = "linux")]
const NLM_F_ROOT: u16 = 0x0100;
#[cfg(target_os = "linux")]
const NLM_F_MATCH: u16 = 0x0200;
#[cfg(target_os = "linux")]
const NLM_F_DUMP: u16 = NLM_F_ROOT | NLM_F_MATCH;

const RT_SCOPE_LINK: u8 = 253;
const RT_SCOPE_HOST: u8 = 254;
const RT_SCOPE_NOWHERE: u8 = 255;

const IFLA_IFNAME: u16 = 3;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFA_FLAGS: u16 = 8;
const IFA_F_TENTATIVE: u32 = 0x40;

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

#[inline]
const fn nlmsg_align(len: usize) -> usize {
    (len + 3) & !3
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
pub use linux_impl::spawn_netlink_wan_monitor;

#[cfg(not(target_os = "linux"))]
mod non_linux_stub {
    use super::*;

    pub fn spawn_netlink_wan_monitor(
        _ignored_ifnames: Vec<String>,
        _on_change: Arc<dyn Fn() + Send + Sync>,
    ) -> Option<JoinHandle<()>> {
        None
    }
}

#[cfg(not(target_os = "linux"))]
pub use non_linux_stub::{
    KeptRoutes, NetlinkRouteGuard, addr6_set, route_get_v4, spawn_netlink_wan_monitor,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    const AF_INET_U8: u8 = 2;
    const RT_SCOPE_UNIVERSE: u8 = 0;

    fn push_rtattr(buf: &mut Vec<u8>, rta_type: u16, payload: &[u8]) {
        let rta_len = (4 + payload.len()) as u16;
        buf.extend_from_slice(&rta_len.to_ne_bytes());
        buf.extend_from_slice(&rta_type.to_ne_bytes());
        buf.extend_from_slice(payload);
        let pad = nlmsg_align(payload.len()) - payload.len();
        buf.resize(buf.len() + pad, 0);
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
