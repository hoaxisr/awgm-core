use awgm_desync::v1::{self, options, udp};
use serde_json::{Value, json};

fn reference() -> Value {
    serde_json::from_str(include_str!("data/desync_v1_udp.json")).unwrap()
}

fn state(strategy: &str) -> Result<(options::Rec, udp::UdpState), String> {
    let o = v1::normalize(v1::decode_strategy(strategy)?)?;
    options::validate_engine(&o)?;
    let s = udp::UdpState::new(&o)?;
    Ok((o, s))
}

#[test]
fn udp_writes_match_the_reference() {
    let all = reference();
    for case in all["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let (o, mut s) = match state(case["strategy"].as_str().unwrap()) {
            Ok(x) => x,
            Err(e) => {
                assert_eq!(json!(e), case["err"], "{name}");
                continue;
            }
        };
        assert!(case.get("err").is_none(), "{name}");
        for (i, input) in case["seq"].as_array().unwrap().iter().enumerate() {
            let (input, key) = input
                .as_str()
                .unwrap()
                .split_once('@')
                .unwrap_or((input.as_str().unwrap(), "peer"));
            let b = hex::decode(all["inputs"][input].as_str().unwrap()).unwrap();
            let mut got = serde_json::Map::new();
            match s.plan(&o, &b, key, &mut |x| x.fill(0)) {
                Err(e) => {
                    got.insert("err".into(), json!(e));
                }
                Ok(mut d) => {
                    let mut sent = Vec::new();
                    if !d.fake.is_empty() {
                        got.insert("ttl".into(), json!([d.ttl]));
                        sent.extend(std::iter::repeat_n(hex::encode(&d.fake), d.repeats));
                    }
                    sent.push(hex::encode(&d.wire));
                    got.insert("sent".into(), json!(sent));
                    s.commit(&mut d);
                }
            }
            assert_eq!(Value::Object(got), case["steps"][i], "{name} step {i}");
        }
    }
}

#[test]
fn stun_padding_matches_the_reference() {
    let all = reference();
    let stun = hex::decode(all["inputs"]["STUN"].as_str().unwrap()).unwrap();
    let fp = hex::decode(all["inputs"]["STUNFP"].as_str().unwrap()).unwrap();
    let bad = [stun.clone(), vec![0, 1]].concat();
    for (key, want) in all["pad"].as_object().unwrap() {
        let (name, n) = key.split_once('|').unwrap();
        let b = match name {
            "STUN" => &stun,
            "STUNFP" => &fp,
            "SHORT" => &stun[..20],
            _ => &bad,
        };
        let got = match udp::pad_stun(b, n.parse().unwrap()) {
            Ok(v) => hex::encode(v),
            Err(e) => format!("err:{e}"),
        };
        assert_eq!(&json!(got), want, "{key}");
    }
}
