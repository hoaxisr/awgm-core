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
