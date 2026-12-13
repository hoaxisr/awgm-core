use awgm_desync::v1::{self, engine};
use awgm_desync::v2::tcp::Step;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn reference() -> Value {
    serde_json::from_str(include_str!("data/desync_v1_engine.json")).unwrap()
}

fn flight(all: &Value, name: &str) -> Vec<u8> {
    hex::decode(all["flights"][name].as_str().unwrap()).unwrap()
}

fn verdict<T>(r: Result<T, String>, f: impl Fn(T) -> Value) -> Value {
    match r {
        Ok(v) => json!({ "out": f(v) }),
        Err(e) => json!({ "err": e }),
    }
}

fn bytes(b: Vec<u8>) -> Value {
    if b.len() > 1500 {
        return json!(format!("sha256:{}", hex::encode(Sha256::digest(&b))));
    }
    json!(hex::encode(b))
}

#[test]
fn split_positions_match_the_reference() {
    let all = reference();
    for (key, want) in all["positions"].as_object().unwrap() {
        let (name, spec) = key.split_once('|').unwrap();
        let got = verdict(engine::positions(&flight(&all, name), spec), |v| json!(v));
        assert_eq!(&got, want, "{key}");
    }
}

#[test]
fn segment_orders_match_the_reference() {
    let all = reference();
    for (key, want) in all["order"].as_object().unwrap() {
        let bounds = [0, 10, 20, 30];
        let got = if key == "nohost" {
            engine::segment_order("sni_last", &bounds, None)
        } else {
            engine::segment_order(key, &bounds, Some((12, 25)))
        };
        assert_eq!(&verdict(got, |v| json!(v)), want, "{key}");
    }
}

#[test]
fn host_decoys_and_fake_payloads_match_the_reference() {
    let all = reference();
    for (key, want) in all["decoy"].as_object().unwrap() {
        let (name, host) = key.split_once('|').unwrap();
        let got = verdict(engine::host_decoy(&flight(&all, name), host), bytes);
        assert_eq!(&got, want, "{key}");
    }
    let tls = flight(&all, "tls");
    let http = flight(&all, "http");
    let cases = [
        ("tls|", &tls, "", "", vec![]),
        ("tls|evil.example", &tls, "evil.example", "", vec![]),
        ("tls|x", &tls, "x", "", vec![]),
        ("http|", &http, "", "", vec![]),
        ("http|h.example", &http, "", "h.example", vec![]),
        ("custom", &http, "", "", vec![1, 2, 3]),
    ];
    for (key, real, sni, host, custom) in cases {
        let got = verdict(engine::fake_payload(real, sni, host, &custom), bytes);
        assert_eq!(&got, &all["fake"][key], "{key}");
    }
}

#[test]
fn fake_tls_transformations_match_the_reference() {
    let all = reference();
    let tls = flight(&all, "tls");
    let http = flight(&all, "http");
    for (key, want) in all["faketls"].as_object().unwrap() {
        let (tpl, size) = key.split_once('|').unwrap();
        let got = match key.as_str() {
            "nontls|compact" => engine::transform_fake_tls(&http, false, 0, "compact", &mut |_| {}),
            "nontls|plain" => engine::transform_fake_tls(&http, false, 0, "", &mut |_| {}),
            _ => engine::transform_fake_tls(&tls, false, size.parse().unwrap(), tpl, &mut |_| {}),
        };
        assert_eq!(&verdict(got, bytes), want, "{key}");
    }
}

#[test]
fn http_modifications_match_the_reference() {
    let all = reference();
    for (key, want) in all["http"].as_object().unwrap() {
        let (name, mods) = key.split_once('|').unwrap();
        let req = all["http_reqs"][name].as_str().unwrap();
        let got = verdict(engine::transform_http(req.as_bytes(), mods), bytes);
        assert_eq!(&got, want, "{key}");
    }
}

fn chain_strategy(stages: &str) -> v1::options::Rec {
    v1::decode_strategy(&format!(r#"{{"mode":"chain","chain":{stages}}}"#)).unwrap()
}

#[test]
fn chain_packets_match_the_reference() {
    let all = reference();
    let mut b = flight(&all, "tls");
    b.extend_from_slice(&[9, 9]);
    for (key, want) in all["chain"].as_object().unwrap() {
        let (name, ttl) = key.split_once('|').unwrap();
        let o = chain_strategy(all["chains"][name].as_str().unwrap());
        let got = engine::plan(&o, b.clone(), true, true, ttl.parse().unwrap(), &mut |_| {});
        let got = verdict(got, |steps| {
            let packets: Vec<Value> = steps
                .into_iter()
                .filter_map(|s| match s {
                    Step::Raw(p) => Some(p),
                    _ => None,
                })
                .map(|p| {
                    let m = p.mods.unwrap();
                    json!({
                        "payload": hex::encode(&p.payload),
                        "offset": p.offset,
                        "ttl": p.ttl,
                        "mods": {
                            "seq": m.seq, "ack": m.ack, "ts": m.ts, "ts_first": m.ts_first,
                            "md5": m.md5, "badsum": m.badsum, "random_ipid": m.random_ipid,
                            "flags_set": m.flags_set, "flags_unset": m.flags_unset,
                        },
                    })
                })
                .collect();
            if packets.is_empty() {
                Value::Null
            } else {
                json!(packets)
            }
        });
        let want = if want["out"].is_null() && want.get("err").is_none() {
            json!({ "out": null })
        } else {
            want.clone()
        };
        assert_eq!(got, want, "{key}");
    }
}

const HTTP: &[u8] = b"GET / HTTP/1.1\r\nHost: www.example.org\r\n\r\n";

fn steps(strategy: &str, b: &[u8], raw: bool) -> Result<Vec<String>, String> {
    let o = v1::decode_strategy(strategy).unwrap();
    let plan = engine::plan(&o, b.to_vec(), true, raw, 0, &mut |_| {})?;
    Ok(plan
        .into_iter()
        .map(|s| match s {
            Step::Write(d) => format!("w{}", d.len()),
            Step::Raw(p) => format!(
                "r{}+{}{}{}{}{}",
                p.offset,
                p.payload.len(),
                if p.fake { "f" } else { "" },
                if p.decoy { "d" } else { "" },
                if p.urgent { "u" } else { "" },
                if p.ttl > 0 {
                    format!("t{}", p.ttl)
                } else {
                    String::new()
                },
            ),
            Step::Covered(d) => format!("c{}", d.len()),
            Step::Rest(d) => format!("rest{}", d.len()),
            Step::Pause(d) => format!("p{}", d.as_millis()),
            Step::Prepare(ts) => format!("prep{ts}"),
            Step::Queue(..) | Step::Urgent => "?".into(),
        })
        .collect())
}

#[test]
fn split_writes_each_cut_with_the_delay_between() {
    assert_eq!(
        steps(
            r#"{"mode":"split","split_pos":"5,host","delay":"3ms"}"#,
            HTTP,
            false
        )
        .unwrap(),
        ["w5", "p3", "w17", "p3", "w19"]
    );
}

#[test]
fn disorder_sends_reversed_segments_and_queues_before_the_covering_one() {
    assert_eq!(
        steps(r#"{"mode":"disorder","split_pos":"5"}"#, HTTP, true).unwrap(),
        ["r5+36", "c41", "r0+5", "rest41", "w5", "w36"]
    );
}

#[test]
fn a_flight_over_twenty_kib_is_never_queued() {
    let mut big = vec![b'x'; 25000];
    big[..4].copy_from_slice(b"abcd");
    let s = steps(r#"{"mode":"disorder","split_pos":"5"}"#, &big, true).unwrap();
    assert!(!s.iter().any(|x| x.starts_with('c')));
    assert_eq!(
        s.iter()
            .filter(|x| x.starts_with('r') && !x.starts_with("rest"))
            .count(),
        22
    );
    assert_eq!(s[0], "r5+1200");
    assert_eq!(s[s.len() - 4..], ["r0+5", "rest25000", "w5", "w24995"]);
}

#[test]
fn fake_sends_the_fake_then_the_whole_flight() {
    let base = r#""mode":"fake","fake_host":"evil.example.com","ttl":4,"repeats":2,"delay":"5ms""#;
    assert_eq!(
        steps(&format!("{{{base}}}"), HTTP, true).unwrap(),
        ["r0+42ft4", "p5", "r0+42ft4", "p5", "rest41", "w41"]
    );
    assert_eq!(
        steps(&format!(r#"{{{base},"fake_delay":"0s"}}"#), HTTP, true).unwrap(),
        ["r0+42ft4", "r0+42ft4", "rest41", "w41"]
    );
    assert_eq!(
        steps(r#"{"mode":"oob","ttl":3}"#, HTTP, true).unwrap(),
        ["r0+41fut3", "rest41", "w41"]
    );
}

#[test]
fn hostfakesplit_replace_sends_a_decoy_and_the_real_host_segments() {
    assert_eq!(
        steps(
            r#"{"mode":"hostfakesplit","hostfake_mode":"replace","split_pos":"1","ttl":2,"fake_host":"x.org"}"#,
            HTTP,
            true
        )
        .unwrap(),
        ["r0+41dt2", "r0+1", "r1+21", "r22+15", "c41", "r37+4", "rest41", "w1", "w21", "w15", "w4"]
    );
}

#[test]
fn flights_the_strategy_cannot_address_pass_through() {
    let no_host = b"GET / HTTP/1.1\r\nX: y\r\n\r\n";
    assert_eq!(
        steps(r#"{"mode":"split","split_pos":"host"}"#, no_host, false).unwrap(),
        ["w24"]
    );
    assert_eq!(steps(r#"{"mode":"tlsrec"}"#, HTTP, false).unwrap(), ["w41"]);
    assert_eq!(steps(r#"{"mode":"none"}"#, HTTP, true).unwrap(), ["w41"]);
    let o = v1::decode_strategy(r#"{"mode":"disorder"}"#).unwrap();
    let plan = engine::plan(&o, HTTP.to_vec(), false, true, 0, &mut |_| {}).unwrap();
    assert!(matches!(&plan[..], [Step::Write(d)] if d == HTTP));
}

#[test]
fn interleaved_fakes_need_two_segments() {
    assert_eq!(
        steps(
            r#"{"mode":"fake","fake_placement":"between","split_pos":"999"}"#,
            HTTP,
            true
        )
        .unwrap_err(),
        "desync: interleaved fake placement needs at least two segments"
    );
    assert_eq!(
        steps(
            r#"{"mode":"fake_split","fake_placement":"between","split_pos":"5","ttl":1}"#,
            HTTP,
            true
        )
        .unwrap(),
        ["r0+5", "r0+41ft1", "c41", "r5+36", "rest41", "w5", "w36"]
    );
}

#[test]
fn a_chain_waits_the_global_delay_and_writes_what_was_not_queued() {
    let mut b = flight(&reference(), "tls");
    let n = b.len();
    let o = v1::decode_strategy(
        r#"{"mode":"chain","delay":"2ms","chain":[{"kind":"multisplit","pos":"1"}]}"#,
    )
    .unwrap();
    let plan = engine::plan(&o, b.clone(), true, true, 0, &mut |_| {}).unwrap();
    let kinds: Vec<String> = plan
        .iter()
        .map(|s| match s {
            Step::Prepare(ts) => format!("prep{ts}"),
            Step::Raw(p) => format!("r{}+{}", p.offset, p.payload.len()),
            Step::Pause(d) => format!("p{}", d.as_millis()),
            Step::Covered(d) => format!("c{}", d.len()),
            Step::Rest(d) => format!("rest{}", d.len()),
            Step::Write(d) => format!("w{}", d.len()),
            _ => "?".into(),
        })
        .collect();
    assert_eq!(
        kinds,
        [
            "prepfalse".to_string(),
            "r0+1".into(),
            "p2".into(),
            format!("c{n}"),
            format!("r1+{}", n - 1),
            "p2".into(),
            format!("rest{n}"),
            format!("w{n}")
        ]
    );
    b.extend_from_slice(b"app");
    let plan = engine::plan(&o, b, true, true, 0, &mut |_| {}).unwrap();
    assert!(!plan.iter().any(|s| matches!(s, Step::Covered(_))));
}

#[test]
fn segments_with_their_own_ttl_never_cover_the_flight() {
    let b = flight(&reference(), "tls");
    let o = v1::decode_strategy(
        r#"{"mode":"chain","chain":[{"kind":"multisplit","pos":"1","ip_ttl":5}]}"#,
    )
    .unwrap();
    let plan = engine::plan(&o, b, true, true, 0, &mut |_| {}).unwrap();
    assert_eq!(plan.iter().filter(|s| matches!(s, Step::Raw(_))).count(), 2);
    assert!(!plan.iter().any(|s| matches!(s, Step::Covered(_))));
}
