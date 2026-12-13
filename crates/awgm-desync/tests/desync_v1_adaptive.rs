use std::time::{Duration, SystemTime};

use awgm_desync::v1::adaptive::{self, Dest, Learner, destination_keys};
use awgm_desync::v1::{self, options};
use awgm_desync::v2::gojson::{J, to_compact};
use serde_json::{Value, json};

fn reference() -> Value {
    serde_json::from_str(include_str!("data/desync_v1_adaptive.json")).unwrap()
}

fn decode(s: &str) -> Result<options::Rec, String> {
    let o = v1::normalize(v1::decode_strategy(s)?)?;
    options::validate_engine(&o)?;
    Ok(o)
}

fn value(j: &J) -> Value {
    serde_json::from_str(&to_compact(j)).unwrap()
}

fn params(o: &options::Rec) -> Value {
    value(&J::Obj(adaptive::strategy_params(o)))
}

#[test]
fn strategy_ids_and_catalogues_match_the_reference() {
    let all = reference();
    for c in all["catalog"].as_array().unwrap() {
        let input = c["input"].as_str().unwrap();
        let o = match decode(input) {
            Ok(o) => o,
            Err(e) => {
                assert_eq!(json!(e), c["err"], "{input}");
                continue;
            }
        };
        assert_eq!(json!(adaptive::strategy_id(&o)), c["id"], "{input}");
        assert_eq!(params(&o), c["params"], "{input}");
        let explicit_mode = o.explicit("mode");
        let cat: Vec<options::Rec> = adaptive::catalog(&o)
            .into_iter()
            .enumerate()
            .filter(|(i, r)| explicit_mode || *i == 0 || r.s("mode") != "chain")
            .map(|(_, r)| r)
            .collect();
        let ids: Vec<String> = cat.iter().map(adaptive::strategy_id).collect();
        let modes: Vec<&str> = cat.iter().map(|r| r.s("mode")).collect();
        assert_eq!(json!(ids), c["catalog"], "{input}");
        assert_eq!(json!(modes), c["modes"], "{input}");
    }
}

#[test]
fn mode_defaults_match_the_reference() {
    for (mode, want) in reference()["defaults"].as_object().unwrap() {
        let mut o = options::Rec::new(&options::OPTIONS);
        o.set_s("mode", mode);
        match v1::normalize(o) {
            Ok(d) => assert_eq!(params(&d), want["params"], "{mode}"),
            Err(e) => assert_eq!(json!(e), want["err"], "{mode}"),
        }
    }
}

#[test]
fn destination_keys_match_the_reference() {
    let all = reference();
    let cases: [(&str, Dest, u16); 5] = [
        (
            "www.Example.co.uk.:443",
            Dest::Domain("www.Example.co.uk."),
            443,
        ),
        ("example.com:443", Dest::Domain("example.com"), 443),
        ("localhost:80", Dest::Domain("localhost"), 80),
        ("1.2.3.4:443", Dest::Ip("1.2.3.4".parse().unwrap()), 443),
        (
            "[2001:db8:1:2:3:4:5:6]:443",
            Dest::Ip("2001:db8:1:2:3:4:5:6".parse().unwrap()),
            443,
        ),
    ];
    for (name, d, port) in cases {
        assert_eq!(
            json!(destination_keys(d, port, 7)),
            all["keys"][name],
            "{name}"
        );
    }
}

fn host(h: &str) -> Vec<String> {
    destination_keys(Dest::Domain(h), 443, 0)
}

fn rank(l: &Learner, keys: &[String], now: SystemTime) -> Value {
    json!(l.ranked(keys, l.ids.len(), now))
}

fn snapshot(l: &Learner, now: SystemTime) -> Value {
    let mut v = value(&l.stats(now).to_json());
    for e in v["entries"].as_object_mut().unwrap().values_mut() {
        e["updated"] = json!("0001-01-01T00:00:00Z");
    }
    v
}

#[test]
fn learning_steps_match_the_reference() {
    let all = reference();
    let o = decode(r#"{"mode":"split","auto_tune":true,"adaptive":{"max_entries":16}}"#).unwrap();
    let l = Learner::new("tag", &o);
    assert_eq!(json!(l.partition), all["partition"]);
    assert_eq!(json!(l.ids), all["ids"]);
    let now = SystemTime::now();
    let ms = Duration::from_millis;
    let (www, cdn, img) = (
        host("www.example.com"),
        host("cdn.example.com"),
        host("img.example.com"),
    );
    let fresh = host("new.example.com");
    let steps = all["steps"].as_array().unwrap();
    let check = |i: usize| {
        let s = &steps[i];
        let name = s["name"].as_str().unwrap();
        assert_eq!(rank(&l, &www, now), s["host"], "{name}");
        assert_eq!(rank(&l, &cdn, now), s["other"], "{name}");
        assert_eq!(rank(&l, &fresh, now), s["fresh"], "{name}");
        assert_eq!(snapshot(&l, now), s["snapshot"], "{name}");
    };
    check(0);
    l.observe(&www, 0, "connect: refused", false, ms(30), now);
    check(1);
    l.observe(
        &www,
        2,
        "server response",
        true,
        Duration::from_micros(12345),
        now,
    );
    l.observe(&www, 2, "server response", true, ms(20), now);
    check(2);
    for _ in 0..8 {
        l.observe(&cdn, 3, "server response", true, Duration::ZERO, now);
        l.observe(&img, 3, "server response", true, Duration::ZERO, now);
    }
    check(3);
    l.observe(&www, 1, "TLS alert", false, Duration::ZERO, now);
    check(4);
    l.interface_updated();
    check(5);
    l.clear();
    check(6);
    let mut acq: Vec<bool> = (0..6).map(|_| l.acquire("k")).collect();
    l.release("k");
    acq.push(l.acquire("k"));
    acq.push(l.acquire("j"));
    assert_eq!(json!(acq), all["acquire"]);
}

#[test]
fn a_parent_domain_counts_only_with_three_hosts() {
    let o = decode(r#"{"mode":"split","auto_tune":true}"#).unwrap();
    let l = Learner::new("tag", &o);
    let now = SystemTime::now();
    for _ in 0..8 {
        for h in ["cdn.example.com", "img.example.com"] {
            l.observe(&host(h), 3, "ok", true, Duration::ZERO, now);
        }
    }
    let global = vec!["global|route:0".to_string()];
    for _ in 0..30 {
        l.observe(&global, 4, "ok", true, Duration::ZERO, now);
    }
    let www = host("www.example.com");
    assert_eq!(l.ranked(&www, 2, now), [4, 3]);
    l.observe(
        &host("img2.example.com"),
        3,
        "ok",
        true,
        Duration::ZERO,
        now,
    );
    assert_eq!(l.ranked(&www, 2, now), [3, 4]);
}

#[test]
fn default_limits_keep_learning_for_a_day() {
    let o = decode(r#"{"preset":"auto"}"#).unwrap();
    let l = Learner::new("tag", &o);
    assert_eq!(l.timeout, Duration::from_secs(10));
    assert_eq!((l.max_attempts, l.max_buffer), (3, 32768));
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
    l.observe(&host("www.youtube.com"), 1, "ok", true, Duration::ZERO, t0);
    let later = t0 + Duration::from_secs(23 * 3600);
    l.observe(
        &host("www.google.com"),
        0,
        "ok",
        true,
        Duration::ZERO,
        later,
    );
    assert_eq!(l.stats(later).entries.len(), 5);
    assert_eq!(
        l.stats(t0 + Duration::from_secs(25 * 3600)).entries.len(),
        3
    );
}

#[test]
fn stale_and_excess_entries_are_pruned() {
    let o = decode(r#"{"mode":"split","auto_tune":true,"adaptive":{"max_entries":16,"ttl":"1m"}}"#)
        .unwrap();
    let l = Learner::new("tag", &o);
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
    for i in 0..20 {
        let keys = vec![format!("host:h{i}:443|route:0")];
        l.observe(
            &keys,
            0,
            "r",
            true,
            Duration::ZERO,
            t0 + Duration::from_secs(i),
        );
    }
    let names: Vec<String> = l
        .stats(t0 + Duration::from_secs(20))
        .entries
        .into_iter()
        .map(|e| e.0)
        .collect();
    assert_eq!(names.len(), 16);
    assert!(!names.contains(&"host:h3:443|route:0".to_string()));
    assert!(names.contains(&"host:h4:443|route:0".to_string()));
    assert!(
        l.stats(t0 + Duration::from_secs(19 + 61))
            .entries
            .is_empty()
    );
}

#[test]
fn diagnostics_keep_newest_entries_within_budget() {
    let o = decode(r#"{"mode":"split","auto_tune":true}"#).unwrap();
    let l = Learner::new("t", &o);
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(2_000_000_000);
    for i in 0..70 {
        let keys = vec![format!("host:h{i:02}:443|route:0")];
        l.observe(
            &keys,
            0,
            "r",
            true,
            Duration::ZERO,
            t0 + Duration::from_secs(i),
        );
    }
    let now = t0 + Duration::from_secs(80);
    let (j, used) = l.stats(now).diagnostic(60 * 1024);
    let v = value(&j);
    assert_eq!(v["entry_count"], json!(70));
    assert_eq!(v["entries_truncated"], json!(true));
    let names: Vec<&String> = v["entries"].as_object().unwrap().keys().collect();
    assert_eq!(names.len(), 64);
    assert!(!names.iter().any(|n| n.starts_with("host:h05")));
    assert!(names.iter().any(|n| n.starts_with("host:h06")));
    assert_eq!(used, to_compact(&j).len() + 1);
    let (small, _) = l.stats(now).diagnostic(10);
    assert!(value(&small)["entries"].as_object().unwrap().is_empty());
}
