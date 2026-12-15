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

/// Applies low-latency socket options (`TCP_NODELAY` + Linux `TCP_QUICKACK`) on accepted TCP streams.
pub fn tune_accepted_tcp(stream: &tokio::net::TcpStream) {
    let _ = stream.set_nodelay(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let one: libc::c_int = 1;
        unsafe {
            libc::setsockopt(
                stream.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_QUICKACK,
                (&one as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
}

/// Returns `true` for transient non-blocking `try_send_to` / `try_recv_from` errors that
/// require falling back to async readiness or ending the current burst without tearing down
/// the UDP session.
#[inline]
pub(crate) fn is_retryable_try_io_err(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
    )
}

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
