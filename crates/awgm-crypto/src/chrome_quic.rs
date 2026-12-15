const KEPT: [u64; 10] = [0x1, 0x3, 0x4, 0x5, 0x6, 0x7, 0x8, 0x9, 0xf, 0x20];

fn put_varint(out: &mut Vec<u8>, v: u64) {
    match v {
        0..=63 => out.push(v as u8),
        64..=16383 => out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes()),
        16384..=1_073_741_823 => out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes()),
        _ => out.extend_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes()),
    }
}

fn get_varint(b: &[u8], at: &mut usize) -> Option<u64> {
    let first = *b.get(*at)?;
    let len = 1usize << (first >> 6);
    let end = at.checked_add(len)?;
    let bytes = b.get(*at..end)?;
    let v = bytes[1..]
        .iter()
        .fold((first & 0x3f) as u64, |v, &x| (v << 8) | x as u64);
    *at = end;
    Some(v)
}

fn random_u64() -> u64 {
    let mut b = [0u8; 8];
    let _ = crate::random_bytes(&mut b);
    u64::from_be_bytes(b)
}

fn below(n: u64) -> u64 {
    random_u64() % n
}

pub fn chrome_transport_params(quinn_tp: &[u8], version: u32) -> Vec<u8> {
    let mut params: Vec<Vec<u8>> = Vec::with_capacity(13);
    let mut at = 0;
    while at < quinn_tp.len() {
        let start = at;
        let (Some(id), Some(n)) = (get_varint(quinn_tp, &mut at), get_varint(quinn_tp, &mut at))
        else {
            break;
        };
        let Some(end) = usize::try_from(n).ok().and_then(|len| at.checked_add(len)) else {
            break;
        };
        if end > quinn_tp.len() {
            break;
        }
        at = end;
        if id == 0x20 {
            let mut p = Vec::new();
            put_varint(&mut p, 0x20);
            put_varint(&mut p, 4);
            put_varint(&mut p, 65536);
            params.push(p);
        } else if KEPT.contains(&id) {
            params.push(quinn_tp[start..at].to_vec());
        }
    }
    let mut vi = Vec::with_capacity(14);
    put_varint(&mut vi, 0x11);
    put_varint(&mut vi, 12);
    vi.extend_from_slice(&version.to_be_bytes());
    let grease = (random_u64() as u32 & 0xf0f0_f0f0) | 0x0a0a_0a0a;
    let pair = if below(2) == 0 {
        [version, grease]
    } else {
        [grease, version]
    };
    for v in pair {
        vi.extend_from_slice(&v.to_be_bytes());
    }
    params.push(vi);
    let mut orig = Vec::new();
    put_varint(&mut orig, 0x3128);
    put_varint(&mut orig, 4);
    orig.extend_from_slice(b"ORIG");
    params.push(orig);
    const N_MIN: u64 = ((1u64 << 30) - 27).div_ceil(31);
    const N_MAX: u64 = ((1 << 62) - 1 - 27) / 31;
    let mut g = Vec::new();
    put_varint(&mut g, 31 * (N_MIN + below(N_MAX - N_MIN)) + 27);
    let mut val = vec![0u8; below(16) as usize];
    let _ = crate::random_bytes(&mut val);
    put_varint(&mut g, val.len() as u64);
    g.extend_from_slice(&val);
    params.push(g);
    for i in (1..params.len()).rev() {
        params.swap(i, below(i as u64 + 1) as usize);
    }
    params.concat()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn varint(v: u64) -> Vec<u8> {
        match v {
            0..=63 => vec![v as u8],
            64..=16383 => ((v as u16) | 0x4000).to_be_bytes().to_vec(),
            16384..=1_073_741_823 => ((v as u32) | 0x8000_0000).to_be_bytes().to_vec(),
            _ => (v | 0xc000_0000_0000_0000).to_be_bytes().to_vec(),
        }
    }

    fn param(id: u64, val: &[u8]) -> Vec<u8> {
        [varint(id), varint(val.len() as u64), val.to_vec()].concat()
    }

    fn vparam(id: u64, v: u64) -> Vec<u8> {
        param(id, &varint(v))
    }

    fn read(b: &[u8], at: &mut usize) -> u64 {
        let first = b[*at];
        let len = 1usize << (first >> 6);
        let mut v = (first & 0x3f) as u64;
        for i in 1..len {
            v = (v << 8) | b[*at + i] as u64;
        }
        *at += len;
        v
    }

    fn parse(b: &[u8]) -> Vec<(u64, usize, Vec<u8>)> {
        let mut out = Vec::new();
        let mut at = 0;
        while at < b.len() {
            let id_at = at;
            let id = read(b, &mut at);
            let id_len = at - id_at;
            let n = read(b, &mut at) as usize;
            out.push((id, id_len, b[at..at + n].to_vec()));
            at += n;
        }
        out
    }

    fn quinn_like() -> Vec<u8> {
        [
            param(0xff04de1b, &varint(1000)),
            param(0x2ab2, &[]),
            vparam(0x5, 6291456),
            vparam(0x9, 103),
            vparam(0x1, 30000),
            vparam(0x4, 15728640),
            vparam(0x8, 100),
            vparam(0x6, 6291456),
            vparam(0x3, 1472),
            vparam(0x20, 65535),
            param(0x390c44500af50168, &[0xac, 0xaf]),
            param(0xf, &[]),
            vparam(0x7, 6291456),
            vparam(0xe, 5),
            vparam(0xa, 3),
            vparam(0xb, 25),
            param(0xc, &[]),
        ]
        .concat()
    }

    #[test]
    fn chrome_params_keep_the_values_and_drop_what_chrome_omits() {
        let out = parse(&chrome_transport_params(&quinn_like(), 1));
        let get = |id: u64| out.iter().find(|p| p.0 == id).map(|p| p.2.clone());
        for (id, v) in [
            (0x1, 30000),
            (0x3, 1472),
            (0x4, 15728640),
            (0x5, 6291456),
            (0x6, 6291456),
            (0x7, 6291456),
            (0x8, 100),
            (0x9, 103),
            (0x20, 65536),
        ] {
            assert_eq!(get(id), Some(varint(v)), "{id:#x}");
        }
        assert_eq!(get(0xf), Some(Vec::new()));
        assert_eq!(get(0x3128), Some(b"ORIG".to_vec()));
        for gone in [0xe, 0xa, 0xb, 0xc, 0xff04de1b, 0x2ab2, 0x390c44500af50168] {
            assert_eq!(get(gone), None, "{gone:#x}");
        }
        assert_eq!(out.len(), 13);
    }

    #[test]
    fn version_information_names_the_version_and_one_grease_version() {
        for _ in 0..20 {
            let out = parse(&chrome_transport_params(&quinn_like(), 1));
            let vi = out.iter().find(|p| p.0 == 0x11).unwrap().2.clone();
            assert_eq!(vi.len(), 12);
            let v: Vec<u32> = vi
                .as_chunks::<4>()
                .0
                .iter()
                .map(|c| u32::from_be_bytes(*c))
                .collect();
            assert_eq!(v[0], 1);
            assert!(v[1] == 1 || v[2] == 1);
            let g = if v[1] == 1 { v[2] } else { v[1] };
            assert_eq!(g & 0x0f0f_0f0f, 0x0a0a_0a0a);
        }
    }

    #[test]
    fn the_grease_parameter_is_a_long_reserved_id_with_a_short_value() {
        let mut lens = std::collections::HashSet::new();
        for _ in 0..200 {
            let out = parse(&chrome_transport_params(&quinn_like(), 1));
            let known = [
                0x1, 0x3, 0x4, 0x5, 0x6, 0x7, 0x8, 0x9, 0xf, 0x11, 0x20, 0x3128,
            ];
            let g: Vec<_> = out.iter().filter(|p| !known.contains(&p.0)).collect();
            assert_eq!(g.len(), 1);
            assert_eq!(g[0].0 % 31, 27);
            assert_eq!(g[0].1, 8);
            assert!(g[0].2.len() <= 15);
            lens.insert(g[0].2.len());
        }
        assert!(lens.len() > 5);
    }

    #[test]
    fn the_parameter_order_changes_between_connections() {
        let order = || {
            parse(&chrome_transport_params(&quinn_like(), 1))
                .iter()
                .map(|p| p.0)
                .filter(|&id| id < 0x10000)
                .collect::<Vec<_>>()
        };
        let first = order();
        assert!((0..10).any(|_| order() != first));
    }
}
