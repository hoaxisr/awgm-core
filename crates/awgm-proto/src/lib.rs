pub mod addr;
pub mod bytes;
pub mod config;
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

#[cfg(target_pointer_width = "64")]
const L3_PKT_POOL_MAX: usize = 256;
#[cfg(not(target_pointer_width = "64"))]
const L3_PKT_POOL_MAX: usize = 128;

const L3_PKT_POOL_MIN_CAP: usize = 1500;
const L3_PKT_POOL_MAX_CAP: usize = 4096;

static L3_PKT_POOL: std::sync::Mutex<Vec<Vec<u8>>> = std::sync::Mutex::new(Vec::new());

/// Acquires a recycled L3 packet buffer from the bounded pool and copies `src` into it,
/// avoiding per-packet `malloc`/`free` churn across TUN <-> WireGuard/AWG/MASQUE L3 channels.
#[inline]
pub fn take_l3_pkt_buf(src: &[u8]) -> Vec<u8> {
    let pooled = if src.len() <= L3_PKT_POOL_MAX_CAP {
        L3_PKT_POOL.lock().ok().and_then(|mut pool| pool.pop())
    } else {
        None
    };
    let mut v = match pooled {
        Some(mut v) => {
            v.clear();
            if v.capacity() < src.len() {
                v.reserve_exact(src.len());
            }
            v
        }
        None => Vec::with_capacity(src.len().max(L3_PKT_POOL_MIN_CAP)),
    };
    v.extend_from_slice(src);
    v
}

/// Returns an L3 packet buffer to the bounded pool if its capacity is within the standard MTU range.
#[inline]
pub fn recycle_l3_pkt_buf(mut buf: Vec<u8>) {
    let cap = buf.capacity();
    if (L3_PKT_POOL_MIN_CAP..=L3_PKT_POOL_MAX_CAP).contains(&cap)
        && let Ok(mut pool) = L3_PKT_POOL.lock()
        && pool.len() < L3_PKT_POOL_MAX
    {
        buf.clear();
        pool.push(buf);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn l3_pkt_buf_pool_reuses_normal_and_drops_oversized() {
        let mut b = take_l3_pkt_buf(&[1, 2, 3, 4]);
        assert_eq!(b.as_slice(), &[1, 2, 3, 4]);
        assert!(b.capacity() >= L3_PKT_POOL_MIN_CAP);
        b.push(5);
        recycle_l3_pkt_buf(b);

        let b2 = take_l3_pkt_buf(&[9, 8]);
        assert_eq!(b2.as_slice(), &[9, 8]);
        recycle_l3_pkt_buf(b2);

        // Growing a recycled 1500B buffer to 2800B must use reserve_exact so it stays <= 4096 and recyclable
        let grown = take_l3_pkt_buf(&vec![7u8; 2800]);
        assert_eq!(grown.len(), 2800);
        assert!(grown.capacity() <= L3_PKT_POOL_MAX_CAP);
        recycle_l3_pkt_buf(grown);

        // Oversized buffer (> 4096) must not pollute the pool
        let huge = Vec::with_capacity(L3_PKT_POOL_MAX_CAP + 1024);
        recycle_l3_pkt_buf(huge);
        let after_huge = take_l3_pkt_buf(&[1]);
        assert!(after_huge.capacity() <= L3_PKT_POOL_MAX_CAP);
        recycle_l3_pkt_buf(after_huge);
    }
}
