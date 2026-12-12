use std::collections::HashMap;
use std::time::{Duration, Instant};

const TTL: Duration = Duration::from_secs(30);
const MAX_PENDING: usize = 64;

pub(crate) fn is_v4_fragment(pkt: &[u8]) -> bool {
    pkt.len() >= 20 && pkt[0] >> 4 == 4 && u16::from_be_bytes([pkt[6], pkt[7]]) & 0x3fff != 0
}

struct Partial {
    born: Instant,
    head: Option<Vec<u8>>,
    total: Option<usize>,
    parts: Vec<(usize, Vec<u8>)>,
}

#[derive(Default)]
pub(crate) struct Defrag {
    pending: HashMap<[u8; 11], Partial>,
}

impl Defrag {
    pub(crate) fn push(&mut self, pkt: &[u8], now: Instant) -> Option<Vec<u8>> {
        let ihl = ((pkt[0] & 0x0f) as usize) * 4;
        let len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
        if ihl < 20 || len < ihl || len > pkt.len() {
            return None;
        }
        let field = u16::from_be_bytes([pkt[6], pkt[7]]);
        let off = (field & 0x1fff) as usize * 8;
        let more = field & 0x2000 != 0;
        let data = &pkt[ihl..len];
        let mut key = [0u8; 11];
        key[..8].copy_from_slice(&pkt[12..20]);
        key[8] = pkt[9];
        key[9..].copy_from_slice(&pkt[4..6]);
        self.pending
            .retain(|_, p| now.saturating_duration_since(p.born) < TTL);
        if ihl + off + data.len() > 65535 || (more && !data.len().is_multiple_of(8)) {
            self.pending.remove(&key);
            return None;
        }
        if !self.pending.contains_key(&key) && self.pending.len() >= MAX_PENDING {
            let oldest = self
                .pending
                .iter()
                .min_by_key(|(_, p)| p.born)
                .map(|(k, _)| *k)?;
            self.pending.remove(&oldest);
        }
        let p = self.pending.entry(key).or_insert_with(|| Partial {
            born: now,
            head: None,
            total: None,
            parts: Vec::new(),
        });
        if off == 0 {
            p.head = Some(pkt[..ihl].to_vec());
        }
        if !more {
            p.total = Some(off + data.len());
        }
        p.parts.push((off, data.to_vec()));
        let (Some(head), Some(total)) = (&p.head, p.total) else {
            return None;
        };
        p.parts.sort_by_key(|(o, _)| *o);
        let mut reach = 0;
        for (o, d) in &p.parts {
            if *o > reach {
                return None;
            }
            reach = reach.max(o + d.len());
        }
        if reach < total {
            return None;
        }
        let mut out = head.clone();
        out.resize(head.len() + total, 0);
        for (o, d) in &p.parts {
            let end = (o + d.len()).min(total);
            if *o < end {
                out[head.len() + o..head.len() + end].copy_from_slice(&d[..end - o]);
            }
        }
        self.pending.remove(&key);
        let n = out.len() as u16;
        out[2..4].copy_from_slice(&n.to_be_bytes());
        out[6] &= 0x40;
        out[7] = 0;
        out[10..12].fill(0);
        let ihl = ((out[0] & 0x0f) as usize) * 4;
        let c = crate::tun::internet_checksum(&out[..ihl]);
        out[10..12].copy_from_slice(&c.to_be_bytes());
        Some(out)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.pending.len()
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }
}

pub(crate) fn split(pkt: Vec<u8>, mtu: usize) -> Vec<Vec<u8>> {
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    let step = mtu.saturating_sub(ihl) & !7;
    if pkt.len() <= mtu || pkt[0] >> 4 != 4 || step == 0 {
        return vec![pkt];
    }
    let body = &pkt[ihl..];
    (0..body.len())
        .step_by(step)
        .map(|off| {
            let end = (off + step).min(body.len());
            let mut f = [&pkt[..ihl], &body[off..end]].concat();
            let n = f.len() as u16;
            f[2..4].copy_from_slice(&n.to_be_bytes());
            let more = if end < body.len() { 0x2000 } else { 0 };
            f[6..8].copy_from_slice(&(more | (off / 8) as u16).to_be_bytes());
            f[10..12].fill(0);
            let c = crate::tun::internet_checksum(&f[..ihl]);
            f[10..12].copy_from_slice(&c.to_be_bytes());
            f
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn whole(len: usize) -> Vec<u8> {
        let data: Vec<u8> = (0..len).map(|i| (i * 7) as u8).collect();
        crate::tun::build_ip_udp_packet(
            "10.0.0.2".parse().unwrap(),
            4000,
            "192.0.2.9".parse().unwrap(),
            53,
            &data,
        )
        .unwrap()
    }

    fn cut(pkt: &[u8], from: usize, to: usize) -> Vec<u8> {
        let body = &pkt[20..];
        let to = to.min(body.len());
        let mut f = [&pkt[..20], &body[from..to]].concat();
        let n = f.len() as u16;
        f[2..4].copy_from_slice(&n.to_be_bytes());
        let mf = if to < body.len() { 0x2000 } else { 0 };
        f[6..8].copy_from_slice(&(mf | (from / 8) as u16).to_be_bytes());
        f[10..12].fill(0);
        let c = crate::tun::internet_checksum(&f[..20]);
        f[10..12].copy_from_slice(&c.to_be_bytes());
        f
    }

    #[test]
    fn a_packet_over_the_mtu_splits_into_fragments_that_join_back() {
        let p = whole(3000);
        let parts = split(p.clone(), 1500);
        assert_eq!(parts.len(), 3);
        assert!(parts.iter().all(|f| f.len() <= 1500 && is_v4_fragment(f)));
        assert_eq!(
            parts.iter().map(|f| f.len() - 20).sum::<usize>(),
            p.len() - 20
        );
        assert!(
            parts
                .iter()
                .all(|f| crate::tun::internet_checksum(&f[..20]) == 0)
        );
        let mut d = Defrag::default();
        let now = Instant::now();
        assert_eq!(d.push(&parts[0], now), None);
        assert_eq!(d.push(&parts[1], now), None);
        assert_eq!(d.push(&parts[2], now), Some(p));
        let small = whole(1472);
        assert_eq!(split(small.clone(), 1500), vec![small]);
        assert_eq!(split(whole(1000), 1000).len(), 2);
    }

    #[test]
    fn fragments_in_any_order_give_back_the_whole_packet() {
        let p = whole(3000);
        let parts = [cut(&p, 0, 1480), cut(&p, 1480, 2960), cut(&p, 2960, 9999)];
        assert!(parts.iter().all(|f| is_v4_fragment(f)));
        assert!(!is_v4_fragment(&p));
        let now = Instant::now();
        let mut d = Defrag::default();
        assert_eq!(d.push(&parts[2], now), None);
        assert_eq!(d.push(&parts[0], now), None);
        assert_eq!(d.push(&parts[1], now), Some(p.clone()));
        assert_eq!(d.push(&parts[1], now), None);
    }

    #[test]
    fn overlapping_and_repeated_fragments_still_join() {
        let p = whole(2000);
        let mut d = Defrag::default();
        let now = Instant::now();
        assert_eq!(d.push(&cut(&p, 0, 1000), now), None);
        assert_eq!(d.push(&cut(&p, 0, 1000), now), None);
        assert_eq!(d.push(&cut(&p, 1600, 9999), now), None);
        assert_eq!(d.push(&cut(&p, 800, 1608), now), Some(p));
    }

    #[test]
    fn a_hole_or_a_stale_first_part_never_joins() {
        let p = whole(3000);
        let mut d = Defrag::default();
        let now = Instant::now();
        d.push(&cut(&p, 0, 1480), now);
        assert_eq!(d.push(&cut(&p, 2960, 9999), now), None);
        d.push(&cut(&p, 1480, 2960), now + Duration::from_secs(31));
        assert_eq!(
            d.push(&cut(&p, 0, 1480), now + Duration::from_secs(31)),
            None
        );
        assert_eq!(
            d.push(&cut(&p, 2960, 9999), now + Duration::from_secs(31)),
            Some(p)
        );
    }

    #[test]
    fn fragments_of_different_datagrams_do_not_mix() {
        let mut a = whole(2000);
        a[4..6].copy_from_slice(&[0, 8]);
        a[10..12].fill(0);
        let c = crate::tun::internet_checksum(&a[..20]);
        a[10..12].copy_from_slice(&c.to_be_bytes());
        let mut b = whole(2000);
        b[4..6].copy_from_slice(&[0, 9]);
        let b = {
            let mut h = b.clone();
            h[10..12].fill(0);
            let c = crate::tun::internet_checksum(&h[..20]);
            h[10..12].copy_from_slice(&c.to_be_bytes());
            h
        };
        let mut d = Defrag::default();
        let now = Instant::now();
        d.push(&cut(&a, 0, 1480), now);
        assert_eq!(d.push(&cut(&b, 1480, 9999), now), None);
        assert_eq!(d.push(&cut(&b, 0, 1480), now), Some(b));
        assert_eq!(d.push(&cut(&a, 1480, 9999), now), Some(a));
    }

    #[test]
    fn a_datagram_past_64k_is_dropped() {
        let p = whole(100);
        let mut last = cut(&p, 0, 9999);
        last[6..8].copy_from_slice(&(8184u16).to_be_bytes());
        let mut d = Defrag::default();
        assert_eq!(d.push(&last, Instant::now()), None);
        assert!(d.is_empty());
    }

    #[test]
    fn pending_datagrams_are_capped() {
        let p = whole(2000);
        let mut d = Defrag::default();
        let now = Instant::now();
        for id in 0..200u16 {
            let mut f = cut(&p, 0, 1480);
            f[4..6].copy_from_slice(&id.to_be_bytes());
            d.push(&f, now);
        }
        assert!(d.len() <= 64);
    }
}
