pub mod anytls;
pub mod block;
#[cfg(feature = "desync")]
#[cfg(all(feature = "desync", target_os = "linux"))]
pub mod desync2;
#[cfg(all(feature = "desync", target_os = "linux"))]
pub mod desync_v1;
pub mod direct;
pub mod download;
pub mod finalmask;
pub mod group;
mod hy2_cc;
mod hy2_socket;
pub mod hysteria2;
pub mod ip_stack;
pub mod masque;
pub mod mieru;
pub mod mieru_tp;
pub mod multiplex;
pub mod naive;
pub mod registry;
pub mod shadowsocks;
pub mod socks_out;
pub mod transport;
pub mod trojan;
pub mod trusttunnel;
pub mod tuic;
pub mod uot;
pub mod vless;
pub mod vmess;
pub mod wireguard;
pub mod xhttp;
mod xhttp_h1;
mod xhttp_req;

pub use registry::{
    DelayHistoryEntry, OutboundRegistry, ProxyDelayResult, ProxySnapshot, build_endpoint_outbound,
    build_leaf_outbound, probe_builtin_targets, probe_outbound_delay, probe_outbound_delay_timed,
    probe6_builtin_targets,
};
