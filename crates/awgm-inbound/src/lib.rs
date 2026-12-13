pub mod http_proxy;
pub mod l3_nat;
pub mod manager;
pub mod redirect;
pub mod relay;
pub mod socks;
pub mod tproxy;
pub mod tun;

pub use manager::start_inbounds;
pub use relay::InboundRuntime;
pub use tun::{DEFAULT_TUN_INTERFACE_NAME, run_tun_channel_with_ready, run_tun_mux};

/// Returns `true` for non-fatal per-datagram oversize errors (`EMSGSIZE` / MTU rejection)
/// that must drop only the offending datagram (e.g., QUIC DPLPMTUD probes) without tearing
/// down the underlying UDP flow or multiplexed upstream session.
pub(crate) fn is_oversize_udp_err(e: &std::io::Error) -> bool {
    #[cfg(unix)]
    if e.raw_os_error() == Some(libc::EMSGSIZE) {
        return true;
    }
    #[cfg(not(unix))]
    if e.raw_os_error() == Some(10040) || e.kind() == std::io::ErrorKind::InvalidInput {
        return true;
    }
    false
}
