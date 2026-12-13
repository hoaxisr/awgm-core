use std::time::{Duration, SystemTime};

use awgm_desync::v2::adaptive::{
    Dest, Learner, Outcome, destination_keys, possible_client_hello, replayable_client_hello,
};
use awgm_desync::v2::{decode_strategy, fake, options};
use serde_json::Value;

fn reference() -> Value {
    serde_json::from_str(include_str!("data/desync2_adaptive.json")).unwrap()
}

fn learner(s: &str) -> Learner {
    Learner::new(&options::normalize(decode_strategy(s).unwrap()).unwrap())
}

fn host(h: &str) -> Vec<String> {
    destination_keys(Dest::Domain(h), 443, 0)
}

#[test]
fn catalogues_match_the_reference_ids() {
    let all = reference();
    let cats = all["catalogs"].as_object().unwrap();
    assert_eq!(cats.len(), 5);
    for (cfg, want) in cats {
        let want: Vec<String> = serde_json::from_value(want.clone()).unwrap();
        assert_eq!(learner(cfg).ids, want, "{cfg}");
    }
}

#[test]
fn destination_keys_match_the_reference() {
    let all = reference();
    let k = &all["keys"];
    let cases: Vec<(&str, Vec<String>)> = vec![
        (
            "WWW.Example.co.uk.:443",
            destination_keys(Dest::Domain("WWW.Example.co.uk."), 443, 5),
        ),
        (
            "example.com:80",
            destination_keys(Dest::Domain("example.com"), 80, 5),
        ),
        (
            "localhost:80",
            destination_keys(Dest::Domain("localhost"), 80, 5),
        ),
        (
            "1.2.3.4:443",
            destination_keys(Dest::Ip("1.2.3.4".parse().unwrap()), 443, 5),
        ),
        (
            "[2001:db8::1]:443",
            destination_keys(Dest::Ip("2001:db8::1".parse().unwrap()), 443, 5),
        ),
    ];
    for (name, got) in cases {
        let want: Vec<String> = serde_json::from_value(k[name].clone()).unwrap();
        assert_eq!(got, want, "{name}");
    }
}

#[test]
fn ranking_follows_the_reference_through_failures_bans_and_successes() {
    let all = reference();
    let a = learner(r#"{"preset":"auto"}"#);
    let k = host("www.google.com");
    let now = SystemTime::now();
    let id = a.ids.clone();
    let ms = Duration::from_millis;
    let steps = all["steps"].as_array().unwrap();
    let check = |i: usize| {
        let want = &steps[i];
        let got: Vec<&str> = a
            .ranked(&k, 3, now)
            .into_iter()
            .map(|i| a.ids[i].as_str())
            .collect();
        let want_ids: Vec<&str> = want["ranked"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(got, want_ids, "{}", want["label"]);
        let s = a.state.lock().unwrap();
        assert_eq!(s.current, want["current"], "{}", want["label"]);
        assert_eq!(s.reason, want["reason"], "{}", want["label"]);
        assert_eq!(s.last_switch, want["last_switch"], "{}", want["label"]);
        assert_eq!(s.entries.len() as u64, want["entries"], "{}", want["label"]);
        let hosts = s
            .entries
            .get(&k[0])
            .map(|e| e.hosts.clone())
            .unwrap_or_default();
        assert_eq!(
            serde_json::to_value(hosts).unwrap(),
            if want["hosts"].is_null() {
                Value::Array(vec![])
            } else {
                want["hosts"].clone()
            },
            "{}",
            want["label"]
        );
    };
    check(0);
    a.record(&k, &id[0], "connect: x", Outcome::Failure, ms(10), now);
    check(1);
    a.record(&k, &id[0], "connect: y", Outcome::Failure, ms(0), now);
    check(2);
    a.record(
        &k,
        &id[2],
        "server response; transfer unverified",
        Outcome::Handshake,
        ms(1),
        now,
    );
    check(3);
    a.record(
        &k,
        &id[4],
        "verified transfer",
        Outcome::Verified,
        ms(20),
        now,
    );
    check(4);
    a.record(&k, &id[4], "TLS alert", Outcome::Failure, ms(0), now);
    check(5);
    a.record(
        &k,
        &id[5],
        "verified transfer",
        Outcome::Verified,
        ms(0),
        now,
    );
    check(6);
    for i in &id {
        a.record(&k, i, "connect: z", Outcome::Failure, ms(0), now);
        a.record(&k, i, "connect: z", Outcome::Failure, ms(0), now);
    }
    check(7);
    assert_eq!(steps.len(), 8);
}

fn ranked_ids(a: &Learner, k: &[String]) -> Vec<String> {
    a.ranked(k, 3, SystemTime::now())
        .into_iter()
        .map(|i| a.ids[i].clone())
        .collect()
}

#[test]
fn parent_and_global_aggregates_match_the_reference() {
    let all = reference();
    let now = SystemTime::now();
    let b = learner(r#"{"preset":"auto"}"#);
    for h in 0..3 {
        let kk = host(&format!("h{h}.google.com"));
        for _ in 0..3 {
            b.record(
                &kk,
                &b.ids[7].clone(),
                "verified transfer",
                Outcome::Verified,
                Duration::ZERO,
                now,
            );
        }
    }
    let want: Vec<String> = serde_json::from_value(all["parent"].clone()).unwrap();
    assert_eq!(ranked_ids(&b, &host("a.google.com")), want);
    let g = learner(r#"{"preset":"auto"}"#);
    g.record(
        &host("y.other"),
        &g.ids[9].clone(),
        "verified transfer",
        Outcome::Verified,
        Duration::ZERO,
        now,
    );
    let want: Vec<String> = serde_json::from_value(all["global"].clone()).unwrap();
    assert_eq!(ranked_ids(&g, &host("x.example")), want);
}

#[test]
fn permits_match_the_reference() {
    let all = reference();
    let p = learner(r#"{"preset":"auto","adaptive":{"max_concurrent":1}}"#);
    let got = vec![p.acquire("a"), p.acquire("a"), p.acquire("b")];
    assert_eq!(serde_json::to_value(got).unwrap(), all["permits"]);
    p.release("a");
    assert!(p.acquire("a"));
}

#[test]
fn client_hello_checks_match_the_reference() {
    let all = reference();
    let hello = fake::embedded("tls_google").unwrap().to_vec();
    let mut split = hello[..5].to_vec();
    split[3] = 0;
    split[4] = 50;
    split.extend_from_slice(&hello[5..55]);
    let rest = hello.len() - 55;
    split.extend_from_slice(&[22, 3, 1, (rest >> 8) as u8, rest as u8]);
    split.extend_from_slice(&hello[55..]);
    let mut trail = hello.clone();
    trail.extend_from_slice(&[23, 3, 3, 0, 1, 0]);
    let mut badlen = hello.clone();
    badlen.extend_from_slice(&[0, 42, 0, 0]);
    let inputs: Vec<(&str, Vec<u8>)> = vec![
        ("hello", hello.clone()),
        ("empty", vec![]),
        ("http", b"GET / HTTP/1.1\r\n".to_vec()),
        ("partial", hello[..100].to_vec()),
        ("hdr", hello[..3].to_vec()),
        ("split", split),
        ("trail", trail),
        ("badlen", badlen),
    ];
    for (name, b) in inputs {
        let got = vec![possible_client_hello(&b), replayable_client_hello(&b)];
        assert_eq!(
            serde_json::to_value(got).unwrap(),
            all["hello"][name],
            "{name}"
        );
    }
}

fn close(a: f64, b: f64) -> bool {
    (a - b).abs() < 1e-9
}

#[test]
fn aggregate_weights_follow_the_evidence_gates() {
    let now = SystemTime::now();
    let feed = |hosts: usize, each: usize| {
        let a = learner(r#"{"preset":"auto"}"#);
        for h in 0..hosts {
            let kk = host(&format!("h{h}.google.com"));
            for _ in 0..each {
                a.record(
                    &kk,
                    &a.ids[7].clone(),
                    "verified transfer",
                    Outcome::Verified,
                    Duration::ZERO,
                    now,
                );
            }
        }
        a.weights(&host("a.google.com"), now).unwrap()[7]
    };
    assert!(close(feed(3, 3), 10.0 / 11.0 - 0.03));
    assert!(close(feed(2, 4), 9.0 / 10.0 - 0.06));
    assert!(close(feed(3, 2), 7.0 / 8.0 - 0.06));
    assert!(close(feed(0, 0), 0.5));
}

#[test]
fn the_latest_verified_strategy_beats_a_longer_record() {
    let a = learner(r#"{"preset":"auto"}"#);
    let k = host("www.google.com");
    let t0 = SystemTime::now();
    for _ in 0..20 {
        a.record(
            &k,
            &a.ids[1].clone(),
            "verified transfer",
            Outcome::Verified,
            Duration::ZERO,
            t0,
        );
    }
    a.record(
        &k,
        &a.ids[2].clone(),
        "verified transfer",
        Outcome::Verified,
        Duration::ZERO,
        t0 + Duration::from_secs(1),
    );
    let w = a.weights(&k, t0 + Duration::from_secs(2)).unwrap();
    assert!(close(w[2], 2.0));
    assert!(close(w[1], 21.0 / 22.0));
    assert_eq!(a.ranked(&k, 2, t0 + Duration::from_secs(2)), vec![2, 1]);
}

#[test]
fn ipv6_subnet_keys_mask_to_56_bits() {
    let k = destination_keys(Dest::Ip("2001:db8:0:ff::1".parse().unwrap()), 443, 0);
    assert_eq!(k[1], "subnet:2001:db8::/56:443|route:0");
}

#[test]
fn catalogue_entries_carry_no_learning_settings() {
    let a = learner(r#"{"preset":"auto"}"#);
    assert!(
        a.catalog
            .iter()
            .all(|c| c.adaptive.is_none() && c.auto_tune.is_none() && c.preset.is_empty())
    );
}

#[test]
fn an_early_data_offer_is_never_replayed() {
    let hello = fake::embedded("tls_google").unwrap().to_vec();
    let mut h = hello.clone();
    h.extend_from_slice(&[0, 42, 0, 0]);
    let bump = |b: &mut [u8], at: usize, width: usize| {
        let mut v = 0usize;
        for i in 0..width {
            v = v << 8 | usize::from(b[at + i]);
        }
        v += 4;
        for i in 0..width {
            b[at + width - 1 - i] = (v >> (8 * i)) as u8;
        }
    };
    bump(&mut h, 3, 2);
    bump(&mut h, 6, 3);
    let sid = usize::from(h[5 + 4 + 34]);
    let at = 5 + 4 + 34 + 1 + sid;
    let suites = usize::from(u16::from_be_bytes([h[at], h[at + 1]]));
    let comp = at + 2 + suites;
    let ext = comp + 1 + usize::from(h[comp]);
    bump(&mut h, ext, 2);
    let mut renamed = h.clone();
    let n = renamed.len();
    renamed[n - 3] = 41;
    assert!(replayable_client_hello(&hello));
    assert!(replayable_client_hello(&renamed));
    assert!(!replayable_client_hello(&h));
}

fn fail(a: &Learner, k: &[String], i: usize, now: SystemTime) -> bool {
    a.record(k, &a.ids[i], "x", Outcome::Failure, Duration::ZERO, now)
}

#[test]
fn a_second_consecutive_failure_asks_for_relearn() {
    let a = learner(r#"{"preset":"auto"}"#);
    let k = host("example.com");
    let now = SystemTime::now();
    assert!(!fail(&a, &k, 0, now));
    assert!(fail(&a, &k, 0, now));
    assert!(!fail(&a, &k, 1, now));
    assert!(!a.record(&k, &a.ids[2], "x", Outcome::Verified, Duration::ZERO, now));
    assert!(a.record(&k, &a.ids[2], "x", Outcome::Suspected, Duration::ZERO, now));
    a.state
        .lock()
        .unwrap()
        .entries
        .get_mut(&k[0])
        .unwrap()
        .pinned = a.ids[0].clone();
    assert!(!fail(&a, &k, 0, now));
}

#[test]
fn relearn_walks_the_catalogue_from_its_cursor() {
    let a = learner(r#"{"preset":"auto","adaptive":{"max_attempts":3}}"#);
    let n = a.ids.len();
    assert!(n > 4);
    let k = host("example.com");
    let now = SystemTime::now();
    assert_eq!(a.relearn_begin(&k[0], false, now), Ok(Some(vec![0, 1, 2])));
    assert_eq!(a.relearn_begin(&k[0], true, now), Ok(None));
    assert!(a.relearn_attempt(&k[0], 1, now));
    assert_eq!(a.state.lock().unwrap().entries[&k[0]].relearn_next, 2);
    a.relearn_end(&k[0]);
    assert_eq!(
        a.relearn_begin(&k[0], false, now + Duration::from_secs(44)),
        Ok(None)
    );
    assert_eq!(
        a.relearn_begin(&k[0], false, now + Duration::from_secs(45)),
        Ok(Some(vec![2, 3, 4]))
    );
    a.relearn_end(&k[0]);
    assert!(a.relearn_attempt(&k[0], n - 1, now));
    assert_eq!(a.state.lock().unwrap().entries[&k[0]].relearn_next, 0);
    assert_eq!(a.relearn_begin(&k[0], true, now), Ok(Some(vec![0, 1, 2])));
}

#[test]
fn the_last_candidate_on_a_fresh_key_creates_no_entry() {
    let a = learner(r#"{"preset":"auto"}"#);
    let k = host("example.com");
    let n = a.ids.len();
    assert!(a.relearn_attempt(&k[0], n - 1, SystemTime::now()));
    assert!(a.state.lock().unwrap().entries.is_empty());
}

#[test]
fn a_pinned_key_relearns_only_its_pin() {
    let a = learner(r#"{"preset":"auto"}"#);
    let k = host("example.com");
    let now = SystemTime::now();
    fail(&a, &k, 0, now);
    a.state
        .lock()
        .unwrap()
        .entries
        .get_mut(&k[0])
        .unwrap()
        .pinned = a.ids[3].clone();
    assert_eq!(a.relearn_begin(&k[0], true, now), Ok(Some(vec![3])));
    assert!(a.pin_changed(&k[0], 2));
    assert!(!a.pin_changed(&k[0], 3));
    assert!(!a.relearn_attempt(&k[0], 2, now));
    assert!(a.relearn_attempt(&k[0], 3, now));
    assert_eq!(a.state.lock().unwrap().entries[&k[0]].relearn_next, 0);
}

#[test]
fn background_relearn_respects_the_concurrency_limit() {
    let a = learner(r#"{"preset":"auto","adaptive":{"max_concurrent":1}}"#);
    let now = SystemTime::now();
    assert!(matches!(
        a.relearn_begin("host:a.com:443|0", false, now),
        Ok(Some(_))
    ));
    assert_eq!(
        a.relearn_begin("host:b.com:443|0", false, now),
        Err("background verification limit reached".into())
    );
    a.relearn_end("host:a.com:443|0");
    assert!(matches!(
        a.relearn_begin("host:b.com:443|0", false, now),
        Ok(Some(_))
    ));
}
