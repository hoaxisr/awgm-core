use awgm_desync::v2::frame::{self, Path, RawPacket, Seq};
use awgm_desync::v2::tcp::Mods;

fn v4() -> Path {
    Path {
        src: "192.168.1.10:40000".parse().unwrap(),
        dst: "1.2.3.4:443".parse().unwrap(),
        mtu: 1500,
        hop_limit: 64,
    }
}

fn v6() -> Path {
    Path {
        src: "[2001:db8::1]:40000".parse().unwrap(),
        dst: "[2001:db8::2]:443".parse().unwrap(),
        mtu: 1500,
        hop_limit: 64,
    }
}

fn seq(timestamps: bool) -> Seq {
    Seq {
        send_next: 1000,
        receive_next: 5000,
        timestamp: 0x01020304,
        timestamps,
    }
}

fn packet(n: usize, f: impl FnOnce(&mut RawPacket)) -> RawPacket {
    let mut p = RawPacket {
        payload: (0..n).map(|i| i as u8).collect(),
        ..RawPacket::default()
    };
    f(&mut p);
    p
}

fn build(p: &RawPacket, path: &Path, s: &Seq) -> Result<Vec<Vec<u8>>, String> {
    frame::frames(p, path, s, &mut |b| b.fill(7), &mut || 1)
}

fn one(p: &RawPacket) -> Vec<u8> {
    let mut f = build(p, &v4(), &seq(true)).unwrap();
    assert_eq!(f.len(), 1);
    f.remove(0)
}

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes(b[..4].try_into().unwrap())
}

fn tcp_checksum_ok(f: &[u8]) -> bool {
    let tcp = &f[20..];
    let mut sum: u32 = 0;
    let mut add = |b: &[u8]| {
        for c in b.chunks(2) {
            sum += u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]));
        }
    };
    add(&f[12..20]);
    add(&[0, 6]);
    add(&(tcp.len() as u16).to_be_bytes());
    add(tcp);
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum == 0xffff
}

fn options(f: &[u8]) -> &[u8] {
    let data = usize::from(f[32] >> 4) * 4;
    &f[40..20 + data]
}

#[test]
fn a_fake_ends_at_the_initial_send_sequence() {
    assert_eq!(be32(&one(&packet(10, |p| p.fake = true))[24..]), 990);
    let f = one(&packet(10, |p| {
        p.fake = true;
        p.fake_length = 20;
        p.offset = 4;
    }));
    assert_eq!(be32(&f[24..]), 984);
    assert!(tcp_checksum_ok(&f));
}

#[test]
fn a_split_fake_keeps_its_whole_range_before_the_stream() {
    let f = build(&packet(1500, |p| p.fake = true), &v4(), &seq(false)).unwrap();
    assert_eq!(f.len(), 2);
    assert_eq!(be32(&f[0][24..]), 1000u32.wrapping_sub(1500));
    assert_eq!(
        be32(&f[1][24..]),
        1000u32.wrapping_sub(1500).wrapping_add(1120)
    );
}

#[test]
fn a_fake_cannot_reach_into_the_stream() {
    let over = packet(10, |p| {
        p.fake = true;
        p.fake_length = 20;
        p.offset = 11;
    });
    assert_eq!(
        build(&over, &v4(), &seq(true)).unwrap_err(),
        "desync: fake sequence range would overlap server stream"
    );
    let moved = packet(10, |p| {
        p.fake = true;
        p.mods = Some(Mods {
            seq: 1,
            ..Mods::default()
        });
    });
    assert_eq!(
        build(&moved, &v4(), &seq(true)).unwrap_err(),
        "desync: exact sequence modifiers require Fake=false"
    );
}

#[test]
fn a_decoy_sits_at_its_real_offset_with_a_bad_checksum() {
    let f = one(&packet(10, |p| {
        p.decoy = true;
        p.offset = 3;
    }));
    assert_eq!(be32(&f[24..]), 1003);
    assert!(!tcp_checksum_ok(&f));
    let behind = packet(10, |p| {
        p.decoy = true;
        p.offset = -1;
    });
    assert_eq!(
        build(&behind, &v4(), &seq(true)).unwrap_err(),
        "desync: invalid host decoy sequence range"
    );
}

#[test]
fn fooling_tokens_change_the_segment() {
    let f = one(&packet(10, |p| p.fooling = "badack_md5".into()));
    assert_eq!(be32(&f[28..]), 5000u32.wrapping_sub(0x7fffffff));
    assert!(options(&f).windows(2).any(|w| w == [19, 18]));
    assert!(tcp_checksum_ok(&f));

    assert!(!tcp_checksum_ok(&one(
        &packet(10, |p| p.fooling = "badsum".into())
    )));
    assert_eq!(
        one(&packet(10, |p| p.fooling = "datanoack".into()))[33],
        0x08
    );
    assert_eq!(
        one(&packet(10, |p| p.fooling = "badseq,none".into()))[33],
        0x18
    );

    let ts = one(&packet(10, |p| p.fooling = "ts".into()));
    assert_eq!(&options(&ts)[..6], &[1, 1, 8, 10, 0, 0]);
    assert_eq!(be32(&options(&ts)[4..]), 0);
    let plain = one(&packet(10, |_| {}));
    assert_eq!(be32(&options(&plain)[4..]), 0x01020304);

    assert_eq!(
        build(
            &packet(10, |p| p.fooling = "badtimestamp".into()),
            &v4(),
            &seq(false)
        )
        .unwrap_err(),
        "desync: timestamp fooling requires negotiated TCP timestamps"
    );
    assert_eq!(
        build(
            &packet(10, |p| p.fooling = "md5+bogus".into()),
            &v4(),
            &seq(true)
        )
        .unwrap_err(),
        "desync: unknown fooling \"bogus\""
    );
}

#[test]
fn window_overrides_the_advertised_window() {
    let f = one(&packet(10, |p| p.window = 777));
    assert_eq!(&f[34..36], &777u16.to_be_bytes());
}

#[test]
fn ipfrag_fooling_fragments_at_48_bytes() {
    let f = build(
        &packet(200, |p| p.fooling = "ipfrag".into()),
        &v4(),
        &seq(true),
    )
    .unwrap();
    assert!(f.len() > 1);
    assert_eq!(usize::from(u16::from_be_bytes([f[0][2], f[0][3]])) - 20, 48);
}

#[test]
fn extension_fooling_inserts_an_ipv6_header() {
    assert_eq!(
        build(
            &packet(10, |p| p.fooling = "hopbyhop".into()),
            &v4(),
            &seq(true)
        )
        .unwrap_err(),
        "desync: IPv6 extension fooling needs IPv6 destination"
    );
    let f = build(
        &packet(10, |p| p.fooling = "destopt".into()),
        &v6(),
        &seq(true),
    )
    .unwrap();
    assert_eq!(f[0][6], 60);
    assert_eq!(&f[0][40..48], &[6, 0, 1, 4, 0, 0, 0, 0]);
    assert_eq!(
        usize::from(u16::from_be_bytes([f[0][4], f[0][5]])),
        f[0].len() - 40
    );
}
