use awgm_desync::v2::flight;
use awgm_desync::v2::options::Stage;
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
    let stun = udp::embedded("stun").unwrap().to_vec();
    let quic = udp::embedded("quic_google").unwrap().to_vec();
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
