use awgm_desync::v2::fake;
use awgm_desync::v2::flight;
use awgm_desync::v2::options::Stage;
use awgm_desync::v2::tcp;
use awgm_desync::v2::udp;
use serde_json::Value;

fn reference() -> Value {
    serde_json::from_str(include_str!("data/desync2_engine.json")).unwrap()
}

#[test]
fn flight_markers_and_record_splits_match_the_reference() {
    let all = reference();
    for (name, case) in all.as_object().unwrap() {
        if name == "udp" {
            continue;
        }
        let b = hex::decode(case["hex"].as_str().unwrap()).unwrap();
        assert_eq!(flight::payload_type(&b), case["type"], "{name} type");
        let complete = match flight::flight_complete(&b) {
            Ok(ok) => format!("{ok} <nil>"),
            Err(e) => format!("false {}", e),
        };
        assert_eq!(complete, case["complete"], "{name} complete");
        for (spec, want) in case["cuts"].as_object().unwrap() {
            let want: Vec<usize> = serde_json::from_value(want.clone()).unwrap_or_default();
            assert_eq!(flight::cuts(&b, spec), want, "{name} cuts {spec}");
        }
        for (key, cuts) in [
            ("rs[1]", vec![1]),
            ("rs[100]", vec![100]),
            ("rs[5]", vec![5]),
            ("rs[3]", vec![3]),
            ("rs[200 400]", vec![200, 400]),
        ] {
            let got = match flight::record_split(&b, &cuts) {
                Ok(r) => format!("{}<nil>", hex::encode(r)),
                Err(e) => e,
            };
            assert_eq!(got, case[key], "{name} {key}");
        }
    }
}

fn stage(kind: &str, f: impl FnOnce(&mut Stage)) -> Stage {
    let mut s = Stage {
        kind: kind.into(),
        ..Stage::default()
    };
    f(&mut s);
    s
}

#[test]
fn udp_plans_match_the_reference() {
    let all = reference();
    let want = &all["udp"];
    let stun = fake::embedded("stun").unwrap().to_vec();
    let quic = fake::embedded("quic_google").unwrap().to_vec();
    let mut discord = vec![0, 1, 0, 70];
    discord.extend([0u8; 70]);
    let programs = [
        vec![stage("stunpad", |s| s.increment = 13)],
        vec![stage("stunpad", |s| {
            s.increment = 8;
            s.pattern = "hex:abcd".into();
        })],
        vec![stage("udplen", |s| {
            s.increment = 7;
            s.pattern = "hex:0102".into();
        })],
        vec![stage("udplen", |s| s.increment = -5)],
        vec![stage("udplen", |s| {
            s.increment = 3;
            s.min = 50;
            s.max = 1300;
        })],
        vec![
            stage("fake", |s| {
                s.blob = "hex:aa".into();
                s.repeats = 3;
                s.ip_ttl = 4;
            }),
            stage("fake", |s| s.blob = "reasm_data".into()),
            stage("udplen", |s| s.increment = 2),
        ],
    ];
    for (name, b) in [
        ("stun", stun),
        ("quic", quic),
        ("discord", discord),
        ("short", b"hi".to_vec()),
    ] {
        assert_eq!(
            udp::udp_payload_type(&b),
            want[format!("{name}.type")],
            "{name}"
        );
        for (i, program) in programs.iter().enumerate() {
            let refs: Vec<&Stage> = program.iter().collect();
            let got = match udp::plan(&b, &refs) {
                Ok((fakes, wire)) => {
                    let fakes: Vec<String> = fakes
                        .iter()
                        .map(|f| format!("{}/{}/{}", hex::encode(&f.data), f.ttl, f.repeats))
                        .collect();
                    format!("[{}] {} <nil>", fakes.join(" "), hex::encode(wire))
                }
                Err(e) => format!("[]  {e}"),
            };
            assert_eq!(got, want[format!("{name}.{i}")], "{name}.{i}");
        }
    }
}

fn counter() -> impl FnMut(&mut [u8]) {
    let mut n = 0usize;
    move |buf: &mut [u8]| {
        for b in buf {
            *b = (n % 251) as u8;
            n += 1;
        }
    }
}

fn chain_reference() -> Value {
    serde_json::from_str(include_str!("data/desync2_chain.json")).unwrap()
}

fn chains() -> Vec<(&'static str, Vec<Stage>)> {
    vec![
        (
            "fake",
            vec![stage("fake", |s| {
                s.blob = "tls_google".into();
                s.repeats = 2;
                s.tcp_md5 = true;
                s.ip_ttl = 5;
                s.tcp_ack = -66000;
                s.tcp_seq = -10000;
                s.tcp_ts = -600000;
                s.ip_id = "zero".into();
                s.tcp_flags_set = "FIN,RST".into();
                s.tcp_flags_unset = "ACK".into();
                s.badsum = true;
                s.ip_fragment = 48;
            })],
        ),
        (
            "fake-tls",
            vec![
                stage("fake", |s| {
                    s.blob = "fake_default_tls".into();
                    s.tls_mod = "rnd,dupsid,sni=www.google.com".into();
                }),
                stage("multidisorder", |s| s.pos = "1,midsld".into()),
            ],
        ),
        (
            "fake-reasm",
            vec![
                stage("fake", |s| {
                    s.blob = "reasm_data".into();
                    s.tls_mod = "rnd,sni=www.google.com".into();
                    s.tcp_md5 = true;
                }),
                stage("multidisorder", |s| s.pos = "1,midsld".into()),
            ],
        ),
        (
            "padencap",
            vec![stage("fake", |s| {
                s.blob = "fake_default_tls".into();
                s.tls_mod = "padencap".into();
            })],
        ),
        (
            "snidel",
            vec![stage("fake", |s| {
                s.blob = "reasm_data".into();
                s.tls_mod = "rnd,sni_del".into();
            })],
        ),
        (
            "multisplit",
            vec![stage("multisplit", |s| {
                s.pos = "1,midsld".into();
                s.seqovl = 8;
                s.seqovl_pattern = "tls_google".into();
            })],
        ),
        (
            "multidisorder",
            vec![stage("multidisorder", |s| {
                s.pos = "1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1".into();
                s.seqovl = 1;
            })],
        ),
        (
            "fakedsplit",
            vec![stage("fakedsplit", |s| {
                s.pos = "midsld,1".into();
                s.seqovl = 3;
                s.repeats = 2;
                s.tcp_md5 = true;
            })],
        ),
        (
            "fakeddisorder",
            vec![stage("fakeddisorder", |s| {
                s.pos = "midsld".into();
                s.seqovl = 3;
                s.nofake2 = true;
            })],
        ),
        (
            "hostfake",
            vec![stage("hostfakesplit", |s| {
                s.host = "www.google.com".into();
                s.midhost = "midsld".into();
                s.tcp_ack = -66000;
                s.disorder_after = true;
            })],
        ),
        (
            "hostfake-nodrop",
            vec![
                stage("hostfakesplit", |s| {
                    s.host = "x.ru".into();
                    s.nofake2 = true;
                    s.nodrop = true;
                }),
                stage("split", |s| s.pos = "2".into()),
            ],
        ),
        (
            "tcpseg",
            vec![
                stage("tcpseg", |s| {
                    s.pos = "0,midsld".into();
                    s.seqovl = 2;
                }),
                stage("multisplit", |s| {
                    s.pos = "5".into();
                    s.delay = 5_000_000;
                }),
            ],
        ),
        (
            "autottl",
            vec![
                stage("fake", |s| {
                    s.blob = "zero4".into();
                    s.ip_ttl = 3;
                    s.ip_autottl = "-1,2-10".into();
                }),
                stage("split", |s| s.pos = "sni".into()),
            ],
        ),
        (
            "tcpseg-open",
            vec![stage("tcpseg", |s| s.pos = "5,sniext+9999".into())],
        ),
        (
            "seqovl-pattern-hex",
            vec![stage("multisplit", |s| {
                s.pos = "3".into();
                s.seqovl = 5;
                s.seqovl_pattern = "hex:0102".into();
            })],
        ),
    ]
}

fn go_packet(p: &tcp::Packet) -> String {
    let m = p.mods;
    format!(
        "{}|{}|{}|{{Sequence:{} Ack:{} Timestamp:{} TimestampFirst:{} MD5:{} FlagsSet:{} FlagsUnset:{} BadSum:{} RandomIPID:{} ZeroIPID:{}}}|{}|{}|{}|{}",
        hex::encode(&p.payload),
        p.offset,
        p.ttl,
        m.seq,
        m.ack,
        m.ts,
        m.ts_first,
        m.md5,
        m.flags_set,
        m.flags_unset,
        m.badsum,
        m.random_ipid,
        m.zero_ipid,
        p.fragment,
        p.ipv6_ext,
        p.delay.as_nanos(),
        p.fake
    )
}

#[test]
fn chain_plans_match_the_reference() {
    let all = chain_reference();
    let google = fake::embedded("tls_google").unwrap().to_vec();
    let two = flight::record_split(&google, &[100]).unwrap();
    let http = b"GET / HTTP/1.1\r\nHost: www.a.example.com\r\nAccept: */*\r\n\r\nBODY".to_vec();
    let mut checked = 0;
    let partial = google[..100].to_vec();
    for (input, b) in [
        ("google", &google),
        ("two", &two),
        ("http", &http),
        ("partial", &partial),
    ] {
        for (name, chain) in chains() {
            for ttl in [0, 50] {
                let key = format!("{input}/{name}/{ttl}");
                let want = &all["plans"][&key];
                let refs: Vec<&Stage> = chain.iter().collect();
                let (packets, consumed) = tcp::chain_plan(b, &refs, ttl, &mut counter()).unwrap();
                let got: Vec<String> = packets.iter().map(go_packet).collect();
                let want_p: Vec<String> =
                    serde_json::from_value(want["p"].clone()).unwrap_or_default();
                assert_eq!(got, want_p, "{key}");
                assert_eq!(consumed, want["c"].as_u64().unwrap() as usize, "{key}");
                checked += 1;
            }
        }
    }
    assert_eq!(checked, 120);
}

#[test]
fn generated_quic_initials_match_the_reference() {
    let all = chain_reference();
    for (i, v2) in [false, true].into_iter().enumerate() {
        let q = fake::quic_initial("example.org", v2, &mut counter()).unwrap();
        assert_eq!(format!("{}<nil>", hex::encode(q)), all[format!("quic{i}")]);
    }
}

#[test]
fn autottl_matches_the_reference() {
    let all = chain_reference();
    for (key, want) in all["ttl"].as_object().unwrap() {
        let (spec, incoming) = key.split_once('@').unwrap();
        let s = stage("fake", |s| {
            s.ip_ttl = 9;
            s.ip_autottl = spec.into();
        });
        assert_eq!(
            tcp::chain_ttl(&s, incoming.parse().unwrap()),
            want.as_i64().unwrap(),
            "{key}"
        );
    }
}

#[test]
fn raw_frames_match_the_reference() {
    use awgm_desync::v2::frame::{self, Path, RawPacket, Seq};
    let all: Value = serde_json::from_str(include_str!("data/desync2_frames.json")).unwrap();
    let payload: Vec<u8> = (0..1500).map(|i| (i * 7) as u8).collect();
    let mods = |f: &dyn Fn(&mut tcp::Mods)| {
        let mut m = tcp::Mods::default();
        f(&mut m);
        Some(m)
    };
    let packet = |n: usize, f: &dyn Fn(&mut RawPacket)| {
        let mut p = RawPacket {
            payload: payload[..n].to_vec(),
            ..RawPacket::default()
        };
        f(&mut p);
        p
    };
    let packets = vec![
        ("plain", packet(100, &|p| p.offset = 3)),
        (
            "mods",
            packet(50, &|p| {
                p.offset = -8;
                p.ttl = 5;
                p.mods = mods(&|m| {
                    m.seq = -10000;
                    m.ack = -66000;
                    m.ts = -600000;
                    m.ts_first = true;
                    m.md5 = true;
                    m.flags_set = 5;
                    m.flags_unset = 16;
                    m.badsum = true;
                    m.zero_ipid = true;
                });
            }),
        ),
        (
            "rndid",
            packet(10, &|p| p.mods = mods(&|m| m.random_ipid = true)),
        ),
        ("big", packet(1500, &|p| p.offset = 1)),
        (
            "urgent",
            packet(1300, &|p| {
                p.urgent = true;
                p.urgent_pointer = 1200;
            }),
        ),
        ("urg0", packet(20, &|p| p.urgent = true)),
        (
            "frag",
            packet(200, &|p| {
                p.fragment = 48;
                p.mods = mods(&|m| m.md5 = true);
            }),
        ),
        (
            "hbh",
            packet(200, &|p| {
                p.ipv6_ext = "hopbyhop2".into();
                p.fragment = 64;
            }),
        ),
        ("dst", packet(30, &|p| p.ipv6_ext = "destopt".into())),
        ("ah", packet(30, &|p| p.ipv6_ext = "ah".into())),
        (
            "dst2frag",
            packet(300, &|p| {
                p.ipv6_ext = "destopt2".into();
                p.fragment = 16;
            }),
        ),
        (
            "rndfrag",
            packet(100, &|p| {
                p.fragment = 48;
                p.mods = mods(&|m| {
                    m.random_ipid = true;
                    m.md5 = true;
                });
            }),
        ),
        ("bigfrag", packet(280, &|p| p.fragment = 1000)),
        ("ext1090", packet(1090, &|p| p.ipv6_ext = "destopt".into())),
    ];
    let v4 = (
        Path {
            src: "192.168.1.10:40000".parse().unwrap(),
            dst: "1.2.3.4:443".parse().unwrap(),
            mtu: 1500,
            hop_limit: 63,
        },
        Seq {
            send_next: 0xffff_fff0,
            receive_next: 1000,
            timestamp: 777,
            timestamps: true,
        },
    );
    let v6 = (
        Path {
            src: "[2001:db8::1]:40000".parse().unwrap(),
            dst: "[2001:db8::2]:443".parse().unwrap(),
            mtu: 1280,
            hop_limit: 0,
        },
        Seq {
            send_next: 5,
            receive_next: 6,
            ..Seq::default()
        },
    );
    let small = (
        Path {
            mtu: 300,
            ..Path { ..v4.0 }
        },
        Seq {
            timestamps: false,
            ..v4.1
        },
    );
    let small6 = (
        Path {
            mtu: 1200,
            ..Path { ..v6.0 }
        },
        v6.1,
    );
    let mut checked = 0;
    for (env, (path, seq)) in [
        ("v4", &v4),
        ("v6", &v6),
        ("small", &small),
        ("small6", &small6),
    ] {
        for (name, p) in &packets {
            let mut id = 0u32;
            let got = match frame::frames(p, path, seq, &mut counter(), &mut || {
                id += 1;
                id
            }) {
                Ok(fs) => {
                    let hs: Vec<String> = fs.iter().map(hex::encode).collect();
                    format!("{}|<nil>", hs.join(" "))
                }
                Err(e) => format!("|{e}"),
            };
            assert_eq!(got, all[format!("{env}/{name}")], "{env}/{name}");
            checked += 1;
        }
    }
    assert_eq!(checked, 56);
}

#[test]
fn fake_syn_frames_match_the_reference() {
    use awgm_desync::v2::frame::syn_frame;
    let payload: Vec<u8> = (0..300).map(|i| (i * 13 + 1) as u8).collect();
    let v4 = (
        "10.0.0.2:51000".parse().unwrap(),
        "8.8.8.8:443".parse().unwrap(),
    );
    let v6 = (
        "[2001:db8::1]:51000".parse().unwrap(),
        "[2001:db8::2]:443".parse().unwrap(),
    );
    assert_eq!(
        hex::encode(syn_frame(v4.0, v4.1, &payload, 0, 0xdead_beef)),
        "450001540000000003069c930a00000208080808c73801bbdeadbeef000000005002ffffa85f0000010e1b2835424f5c697683909daab7c4d1deebf805121f2c394653606d7a8794a1aebbc8d5e2effc091623303d4a5764717e8b98a5b2bfccd9e6f3000d1a2734414e5b6875828f9ca9b6c3d0ddeaf704111e2b3845525f6c798693a0adbac7d4e1eefb0815222f3c495663707d8a97a4b1becbd8e5f2ff0c192633404d5a6774818e9ba8b5c2cfdce9f603101d2a3744515e6b7885929facb9c6d3e0edfa0714212e3b4855626f7c8996a3b0bdcad7e4f1fe0b1825323f4c596673808d9aa7b4c1cedbe8f5020f1c293643505d6a7784919eabb8c5d2dfecf90613202d3a4754616e7b8895a2afbcc9d6e3f0fd0a1724313e4b5865727f8c99a6b3c0cddae7f4010e1b2835424f5c697683909daab7c4d1deebf805121f2c394653606d7a8794a1aebbc8d5e2effc09162330"
    );
    assert_eq!(
        hex::encode(syn_frame(v4.0, v4.1, &payload[..7], 9, 1)),
        "4500002f00000000090697b80a00000208080808c73801bb00000001000000005002ffffd3a20000010e1b2835424f"
    );
    assert_eq!(
        hex::encode(syn_frame(v6.0, v6.1, &payload[..33], 200, 77)),
        "60000000003506c820010db800000000000000000000000120010db8000000000000000000000002c73801bb0000004d000000005002ffff5d0a0000010e1b2835424f5c697683909daab7c4d1deebf805121f2c394653606d7a8794a1"
    );
}

#[test]
fn observed_incoming_ttl_reaches_the_fake_packets() {
    let profiles = awgm_desync::v2::presets::preset("fake-autottl").unwrap();
    let hello = fake::embedded("tls_google").unwrap().to_vec();
    let ttls = |incoming: i32| -> Vec<u8> {
        tcp::plan(&profiles, 443, false, incoming, hello.clone(), true)
            .unwrap()
            .into_iter()
            .filter_map(|s| match s {
                tcp::Step::Raw(p) if p.ttl != 0 => Some(p.ttl),
                _ => None,
            })
            .collect()
    };
    let near = ttls(40);
    assert!(!near.is_empty());
    assert!(near.iter().all(|&t| t == 10), "{near:?}");
    assert!(ttls(120).iter().all(|&t| t == 7));
    assert!(ttls(0).iter().all(|&t| t == 3));
}
