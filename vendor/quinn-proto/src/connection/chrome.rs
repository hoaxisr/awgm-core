use bytes::Bytes;
use rand::{RngExt, rngs::StdRng};

use crate::{
    VarInt,
    frame::{self, Frame},
};

fn varint_len(v: u64) -> usize {
    VarInt::from_u64(v).map_or(8, VarInt::size)
}

fn crypto_header_len(offset: u64, len: u64) -> usize {
    1 + varint_len(offset) + varint_len(len)
}

pub(super) fn crypto_split(
    pending: usize,
    available: usize,
    rng: &mut StdRng,
) -> Option<(usize, usize)> {
    if pending == 0 || available == 0 {
        return None;
    }
    let min_frame = crypto_header_len(pending as u64 - 1, pending as u64);
    if available < 2 * min_frame {
        return None;
    }
    let max_first = available - 2 * min_frame;
    let max_other = available - min_frame;
    if pending <= max_first {
        return None;
    }
    let occupied = max_other - max_first;
    let packets = (pending + occupied).div_ceil(max_other);
    let data_other = (pending + occupied).div_ceil(packets);
    if data_other < occupied {
        return None;
    }
    let data_first = data_other - occupied;
    let first = 55 + rng.random_range(0..32);
    if pending <= first || data_first <= first {
        return None;
    }
    Some((first, data_first - first))
}

enum Item {
    Raw(Vec<u8>),
    Crypto(frame::Crypto),
    Ping,
    Pad(usize),
}

pub(super) fn chaos(payload: &[u8], target: usize, rng: &mut StdRng) -> Option<Vec<u8>> {
    if target <= payload.len() {
        return None;
    }
    let mut iter = frame::Iter::new(Bytes::copy_from_slice(payload)).ok()?;
    let mut head = Vec::new();
    let mut crypto = Vec::new();
    let mut others = Vec::new();
    let mut pos = 0;
    while let Some(f) = iter.next() {
        let end = payload.len() - iter.remaining();
        let raw = payload[pos..end].to_vec();
        pos = end;
        match f.ok()? {
            Frame::Ack(_) => head.extend_from_slice(&raw),
            Frame::Crypto(c) => crypto.push(c),
            Frame::Padding => return None,
            _ => others.push(raw),
        }
    }
    if crypto.is_empty() {
        return None;
    }
    let mut budget = (target - payload.len()) as i64;

    let lo = crypto.iter().map(|c| c.offset).min()?;
    let hi = crypto
        .iter()
        .map(|c| c.offset + c.data.len() as u64)
        .max()?;
    let max_overhead = crypto_header_len(hi, hi - lo) as i64;
    let attempts = 2 + rng.random_range(0..9);
    for _ in 0..attempts {
        if budget < max_overhead {
            break;
        }
        let idx = rng.random_range(0..crypto.len() + others.len());
        if idx >= crypto.len() || crypto[idx].data.len() <= 1 {
            continue;
        }
        let cf = &crypto[idx];
        let cut = 1 + rng.random_range(0..cf.data.len() - 1);
        let a = frame::Crypto {
            offset: cf.offset,
            data: cf.data.slice(..cut),
        };
        let b = frame::Crypto {
            offset: cf.offset + cut as u64,
            data: cf.data.slice(cut..),
        };
        budget += crypto_header_len(cf.offset, cf.data.len() as u64) as i64;
        budget -= crypto_header_len(a.offset, a.data.len() as u64) as i64;
        budget -= crypto_header_len(b.offset, b.data.len() as u64) as i64;
        crypto[idx] = a;
        crypto.push(b);
    }

    let mut items: Vec<Item> = crypto.into_iter().map(Item::Crypto).collect();
    items.extend(others.into_iter().map(Item::Raw));
    let pings = (2 + rng.random_range(0..9)).min(budget.max(0) as usize);
    items.extend((0..pings).map(|_| Item::Ping));
    budget -= pings as i64;

    for _ in 0..items.len() {
        if budget <= 0 {
            break;
        }
        let n = rng.random_range(0..=budget);
        if n > 0 {
            items.push(Item::Pad(n as usize));
            budget -= n;
        }
    }
    if budget > 0 {
        items.push(Item::Pad(budget as usize));
    }

    for i in (1..items.len()).rev() {
        let j = rng.random_range(0..=i);
        items.swap(i, j);
    }

    let mut out = head;
    for item in items {
        match item {
            Item::Raw(raw) => out.extend_from_slice(&raw),
            Item::Crypto(c) => c.encode(&mut out),
            Item::Ping => out.push(0x01),
            Item::Pad(n) => out.resize(out.len() + n, 0),
        }
    }
    (out.len() == target).then_some(out)
}
