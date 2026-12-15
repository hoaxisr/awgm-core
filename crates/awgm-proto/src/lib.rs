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
    L3RxPacket, L3TunnelInfo, Outbound, OutboundLookup, OutboundRef, PacketStream, ProxyStream,
    SecretString,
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

#[cfg(target_pointer_width = "64")]
const L3_RX_POOL_MAX: usize = 512;
#[cfg(not(target_pointer_width = "64"))]
const L3_RX_POOL_MAX: usize = 256;

const L3_PKT_POOL_MIN_CAP: usize = 1500;
const L3_PKT_POOL_MAX_CAP: usize = 4096;

static L3_PKT_POOL: std::sync::Mutex<Vec<Vec<u8>>> = std::sync::Mutex::new(Vec::new());
static L3_RX_POOL: std::sync::Mutex<Vec<Vec<u8>>> = std::sync::Mutex::new(Vec::new());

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

/// Acquires a recycled zero-initialized L3 packet buffer of length `len` from `L3_PKT_POOL`,
/// avoiding per-packet heap allocation in smoltcp `TxToken::consume`.
#[inline]
pub fn take_l3_pkt_buf_zeroed(len: usize) -> Vec<u8> {
    let pooled = if len <= L3_PKT_POOL_MAX_CAP {
        L3_PKT_POOL.lock().ok().and_then(|mut pool| pool.pop())
    } else {
        None
    };
    let mut v = match pooled {
        Some(mut v) => {
            v.clear();
            if v.capacity() < len {
                v.reserve_exact(len);
            }
            v
        }
        None => Vec::with_capacity(len.max(L3_PKT_POOL_MIN_CAP)),
    };
    v.resize(len, 0);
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

/// Acquires a pre-sized `Vec<u8>` (length >= `len`) for zero-copy `recvmmsg` + in-place
/// decryption without re-zeroing recycled buffers on every packet.
#[inline]
pub fn take_l3_rx_buf(len: usize) -> Vec<u8> {
    let pooled = if len <= L3_PKT_POOL_MAX_CAP {
        L3_RX_POOL.lock().ok().and_then(|mut pool| pool.pop())
    } else {
        None
    };
    match pooled {
        Some(mut v) => {
            if v.len() < len {
                if v.capacity() < len {
                    v.reserve_exact(len - v.len());
                }
                v.resize(len, 0);
            }
            v
        }
        None => vec![0u8; len],
    }
}

/// Recycles an RX packet buffer into `L3_RX_POOL` preserving its initialized length so the next
/// `take_l3_rx_buf` skips `memset(0)`.
#[inline]
pub fn recycle_l3_rx_buf(buf: Vec<u8>) {
    let cap = buf.capacity();
    if buf.len() >= L3_PKT_POOL_MIN_CAP
        && cap <= L3_PKT_POOL_MAX_CAP
        && let Ok(mut pool) = L3_RX_POOL.lock()
        && pool.len() < L3_RX_POOL_MAX
    {
        pool.push(buf);
    }
}

/// Acquires up to `count` pre-sized RX buffers into `out` under a single pool lock.
#[inline]
pub fn take_l3_rx_bufs(out: &mut Vec<Vec<u8>>, count: usize, len: usize) {
    out.clear();
    if count == 0 {
        return;
    }
    if len <= L3_PKT_POOL_MAX_CAP
        && let Ok(mut pool) = L3_RX_POOL.lock()
    {
        while out.len() < count {
            let Some(mut v) = pool.pop() else {
                break;
            };
            if v.len() < len {
                if v.capacity() < len {
                    v.reserve_exact(len - v.len());
                }
                v.resize(len, 0);
            }
            out.push(v);
        }
    }
    while out.len() < count {
        out.push(vec![0u8; len]);
    }
}

/// Recycles a batch of RX packet buffers under a single pool lock.
#[inline]
pub fn recycle_l3_rx_bufs(bufs: impl IntoIterator<Item = Vec<u8>>) {
    let Ok(mut pool) = L3_RX_POOL.lock() else {
        return;
    };
    for buf in bufs {
        if pool.len() >= L3_RX_POOL_MAX {
            break;
        }
        let cap = buf.capacity();
        if buf.len() >= L3_PKT_POOL_MIN_CAP && cap <= L3_PKT_POOL_MAX_CAP {
            pool.push(buf);
        }
    }
}

/// Fast 32-bit word-at-a-time one's-complement checksum accumulator (endian-neutral).
#[inline]
fn l3_checksum_part(data: &[u8]) -> u32 {
    let mut sum: u64 = 0;
    let (chunks4, rem4) = data.as_chunks::<4>();
    for c in chunks4 {
        sum += u32::from_ne_bytes(*c) as u64;
    }
    let (chunks2, rem1) = rem4.as_chunks::<2>();
    for c in chunks2 {
        sum += u16::from_ne_bytes(*c) as u64;
    }
    if let Some(&b) = rem1.first() {
        sum += u16::from_ne_bytes([b, 0]) as u64;
    }
    while (sum >> 32) != 0 {
        sum = (sum & 0xffff_ffff) + (sum >> 32);
    }
    let mut s = sum as u32;
    while (s >> 16) != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    u16::from_be(s as u16) as u32
}

#[inline]
fn l3_fold_checksum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Verifies IPv4 header + TCP checksum (or IPv6 TCP checksum) for a coalesceable TCP segment.
/// Designed to run on parallel WireGuard/AWG crypto workers while the decrypted plaintext is
/// still hot in L1 cache, offloading checksum verification from the single-threaded TUN loop.
#[inline]
pub fn verify_l3_tcp_checksum(pkt: &[u8]) -> bool {
    if pkt.len() < 40 {
        return false;
    }
    match pkt[0] >> 4 {
        4 => {
            if (pkt[0] & 0x0f) != 5 || pkt[9] != 6 {
                return false;
            }
            let tot_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
            let frag = u16::from_be_bytes([pkt[6], pkt[7]]);
            if tot_len != pkt.len() || (frag & 0x3fff) != 0 {
                return false;
            }
            if l3_fold_checksum(l3_checksum_part(&pkt[..20])) != 0 {
                return false;
            }
            let tcp_len = pkt.len() - 20;
            if tcp_len < 20 {
                return false;
            }
            let sum = l3_checksum_part(&pkt[12..16])
                + l3_checksum_part(&pkt[16..20])
                + 6u32
                + (tcp_len as u32)
                + l3_checksum_part(&pkt[20..]);
            l3_fold_checksum(sum) == 0
        }
        6 => {
            if pkt.len() < 60 || pkt[6] != 6 {
                return false;
            }
            let plen = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
            if 40 + plen != pkt.len() || plen < 20 {
                return false;
            }
            let sum = l3_checksum_part(&pkt[8..24])
                + l3_checksum_part(&pkt[24..40])
                + (plen as u32)
                + 6u32
                + l3_checksum_part(&pkt[40..]);
            l3_fold_checksum(sum) == 0
        }
        _ => false,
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

    #[test]
    fn l3_rx_buf_pool_growth_stays_recyclable() {
        let small = vec![0xabu8; 2560];
        recycle_l3_rx_buf(small);

        // Growing a recycled 2560B buffer up to 4096B must use reserve_exact so capacity stays <= 4096.
        let grown = take_l3_rx_buf(4096);
        assert_eq!(grown.len(), 4096);
        assert!(grown.capacity() <= L3_PKT_POOL_MAX_CAP);
        recycle_l3_rx_buf(grown);

        // Same invariant via batch acquisition
        recycle_l3_rx_bufs([vec![0xcdu8; 2560]]);
        let mut batch = Vec::new();
        take_l3_rx_bufs(&mut batch, 1, 4096);
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0].len(), 4096);
        assert!(batch[0].capacity() <= L3_PKT_POOL_MAX_CAP);
        recycle_l3_rx_bufs(batch);
    }
}
