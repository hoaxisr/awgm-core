pub mod addr;
pub mod bytes;
pub mod config;
pub mod finalmask;
pub mod firc;
pub mod link;
pub mod stats;
pub mod traits;
pub mod xhttp;

pub use addr::{Network, TargetAddr};
pub use config::Config;
pub use firc::FircEvent;
pub use link::{ParsedLink, is_supported_link_scheme, parse_proxy_link};
pub use stats::{
    ActiveConnection, ConnectionMeta, LogBroadcaster, LogEntry, MemoryInfo, StatsRegistry,
};
pub use traits::{
    AsyncReadWrite, BoxFuture, DomainResolver, EndpointSwapResult, EndpointSwapSpec, L3Channel,
    L3TunnelInfo, Outbound, OutboundLookup, OutboundRef, PacketStream, ProxyStream, SecretString,
};

tokio::task_local! {
    static CLIENT_SOURCE_IP: std::net::IpAddr;
}

/// Runs `fut` with `ip` bound as the current client source IP (used by `firc-worker --by site-client`).
pub fn scope_client_ip<F: std::future::Future>(
    ip: std::net::IpAddr,
    fut: F,
) -> tokio::task::futures::TaskLocalFuture<std::net::IpAddr, F> {
    CLIENT_SOURCE_IP.scope(ip, fut)
}

/// Returns the client source IP scoped to the current dial task, if any.
pub fn current_client_ip() -> Option<std::net::IpAddr> {
    CLIENT_SOURCE_IP.try_with(|&ip| ip).ok()
}
