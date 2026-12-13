use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use awgm_desync::v2::adaptive::{
    Dest, Learner, Outcome, destination_keys, established_quic_packet, expects_reply, request_key,
};
use awgm_desync::v2::udp_learn::UdpLearning;
use awgm_desync::v2::{decode_strategy, options};
use serde_json::Value;

fn reference() -> Value {
    serde_json::from_str(include_str!("data/desync2_udp.json")).unwrap()
}

fn learner(s: &str) -> Arc<Learner> {
    Arc::new(Learner::new_udp(
        &options::normalize(decode_strategy(s).unwrap()).unwrap(),
    ))
}

fn packet(name: &str) -> Vec<u8> {
    let hex = reference()["packets"][name].as_str().unwrap().to_owned();
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn addr() -> SocketAddr {
    "1.2.3.4:443".parse().unwrap()
}

fn keys() -> Vec<String> {
    destination_keys(Dest::Ip(addr().ip()), 443, 0)
}

fn score(a: &Learner, id: usize) -> (u64, u64, String) {
    let s = a.state.lock().unwrap();
    s.entries
        .get(&keys()[0])
        .and_then(|e| e.strategies.get(&a.ids[id]))
        .map_or((0, 0, String::new()), |s| {
            (s.success, s.failure, s.last_reason.clone())
        })
}

#[test]
fn udp_catalogues_match_the_reference_ids() {
    let all = reference();
    let cats = all["catalogs"].as_object().unwrap();
    assert_eq!(cats.len(), 2);
    for (cfg, want) in cats {
        let want: Vec<String> = serde_json::from_value(want.clone()).unwrap();
        assert_eq!(learner(cfg).ids, want, "{cfg}");
    }
}

#[test]
fn reply_keys_match_the_reference() {
    let all = reference();
    let names: Vec<String> = all["packets"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    assert_eq!(names.len(), 10);
    for name in &names {
        let want = &all["keys"][name];
        let p = packet(name);
        let key = request_key(&p);
        assert_eq!(key.is_some(), want["ok"].as_bool().unwrap(), "{name}");
        assert_eq!(established_quic_packet(&p), want["established"], "{name}");
        assert_eq!(expects_reply(&p), want["expects"], "{name}");
        let Some(key) = key else { continue };
        assert_eq!(key.kind, want["kind"], "{name}");
        assert_eq!(
            key.method,
            u16::try_from(want["method"].as_u64().unwrap()).unwrap()
        );
        let id: String = key.id.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(id, want["id"], "{name}");
        for other in &names {
            let hit = want["matches"].get(other).is_some();
            assert_eq!(key.matches(&packet(other)), hit, "{name} vs {other}");
        }
        let err = all["packets"].get(format!("{name}_err")).is_some();
        if err {
            assert_eq!(
                key.error_response(&packet(&format!("{name}_err"))),
                want["err"].as_bool().unwrap()
            );
        }
    }
}

#[test]
fn protocol_scores_rank_like_the_reference() {
    let a = learner(r#"{"preset":"auto"}"#);
    let k = keys();
    let now = SystemTime::now();
    let id = a.ids.clone();
    for _ in 0..2 {
        a.record_for(
            &k,
            &id[0],
            "UDP response timeout",
            Outcome::Failure,
            Duration::ZERO,
            now,
            "quic",
        );
    }
    a.record_for(
        &k,
        &id[1],
        "verified UDP transfer",
        Outcome::Verified,
        Duration::from_millis(5),
        now,
        "stun",
    );
    a.record_for(
        &k,
        &id[2],
        "QUIC response observed; transfer unverified",
        Outcome::Handshake,
        Duration::ZERO,
        now,
        "quic",
    );
    let all = reference();
    for (protocol, want) in all["rank"].as_object().unwrap() {
        let want: Vec<String> = serde_json::from_value(want.clone()).unwrap();
        let got: Vec<String> = a
            .ranked_for(&k, 3, now, protocol)
            .into_iter()
            .map(|i| a.ids[i].clone())
            .collect();
        assert_eq!(got, want, "{protocol:?}");
    }
    let s = a.state.lock().unwrap();
    let s0 = &s.entries[&k[0]].strategies[&id[0]];
    let quic = s0.quic.as_ref().unwrap();
    assert_eq!((s0.failure, s0.consecutive_failures), (2, 2));
    assert_eq!((quic.failure, quic.consecutive_failures), (2, 2));
    assert!(s0.stun.is_none());
    assert!(s0.quic_last_failure.is_some());
}

#[test]
fn replies_record_like_the_reference_trace() {
    let a = learner(r#"{"preset":"auto"}"#);
    let t = Instant::now();
    let mut l = UdpLearning::new(a.clone(), 0, None, t);
    let first = a
        .ids
        .iter()
        .position(|i| *i == reference()["trace"][0])
        .unwrap();
    assert_eq!(l.select(&packet("quic"), addr(), t), Ok(first));
    l.sent(&packet("quic"), addr(), true, t);
    l.receive(&packet("quic_reply"), addr(), t);
    assert_eq!(score(&a, first), (0, 0, String::new()));
    assert_eq!(l.select(&packet("stun"), addr(), t), Ok(first));
    l.sent(&packet("stun"), addr(), true, t);
    l.receive(&packet("stun_ok"), addr(), t);
    assert_eq!(score(&a, first), (1, 0, "verified UDP transfer".into()));
    assert_eq!(l.select(&packet("discord"), addr(), t), Ok(first));
    l.receive(&packet("discord_ok"), addr(), t);
    assert_eq!(score(&a, first).0, 1);
    l.sent(&packet("discord"), addr(), true, t);
    assert_eq!(score(&a, first).0, 2);
    assert_eq!(l.select(&packet("quic_short"), addr(), t), Ok(first));
}

fn stun_flow(a: &Arc<Learner>, t: Instant) -> UdpLearning {
    let mut l = UdpLearning::new(a.clone(), 0, None, t);
    l.select(&packet("stun"), addr(), t).unwrap();
    l.sent(&packet("stun"), addr(), true, t);
    l
}

#[test]
fn silence_while_reading_fails_the_strategy_at_the_timeout() {
    let a = learner(r#"{"preset":"auto"}"#);
    let t = Instant::now();
    let timeout = a.limits.timeout;
    let mut l = stun_flow(&a, t);
    assert_eq!(l.next_deadline(), None);
    l.begin_read(t);
    assert_eq!(l.next_deadline(), Some(t + timeout));
    l.tick(t + timeout - Duration::from_millis(1));
    assert_eq!(score(&a, 0).1, 0);
    l.tick(t + timeout);
    assert_eq!(score(&a, 0), (0, 1, "UDP response timeout".into()));
    l.tick(t + timeout * 3);
    assert_eq!(score(&a, 0).1, 1);
}

#[test]
fn idle_time_between_reads_does_not_spend_the_budget() {
    let a = learner(r#"{"preset":"auto"}"#);
    let t = Instant::now();
    let timeout = a.limits.timeout;
    let half = timeout / 2;
    let mut l = stun_flow(&a, t);
    l.begin_read(t);
    l.end_read(None, false, t + half);
    l.tick(t + timeout);
    assert_eq!(score(&a, 0).1, 0);
    l.begin_read(t + timeout * 4);
    l.tick(t + timeout * 4 + half - Duration::from_millis(1));
    assert_eq!(score(&a, 0).1, 0);
    l.tick(t + timeout * 4 + half);
    assert_eq!(score(&a, 0).1, 1);
}

#[test]
fn a_caller_abort_records_nothing() {
    let a = learner(r#"{"preset":"auto"}"#);
    let t = Instant::now();
    let mut l = stun_flow(&a, t);
    l.begin_read(t);
    l.end_read(None, true, t);
    l.begin_read(t);
    l.tick(t + a.limits.timeout * 2);
    assert_eq!(score(&a, 0), (0, 0, String::new()));
}

#[test]
fn a_reply_to_our_own_fake_makes_silence_inconclusive() {
    let a = learner(r#"{"preset":"auto"}"#);
    let t = Instant::now();
    let mut l = UdpLearning::new(a.clone(), 0, None, t);
    l.select(&packet("stun"), addr(), t).unwrap();
    l.fake(&packet("stun"), addr());
    l.sent(&packet("stun"), addr(), true, t);
    l.begin_read(t);
    l.receive(&packet("stun_ok"), addr(), t);
    l.tick(t + a.limits.timeout * 2);
    assert_eq!(score(&a, 0), (0, 0, String::new()));
    assert_eq!(l.next_deadline(), None);
}

#[test]
fn a_stun_error_reply_counts_only_as_a_handshake() {
    let a = learner(r#"{"preset":"auto"}"#);
    let t = Instant::now();
    let mut l = stun_flow(&a, t);
    l.receive(&packet("stun_err"), addr(), t);
    let (success, failure, reason) = score(&a, 0);
    assert_eq!((success, failure), (0, 0));
    assert_eq!(reason, "STUN error response observed; transfer unverified");
    let s = a.state.lock().unwrap();
    assert_eq!(s.entries[&keys()[0]].strategies[&a.ids[0]].handshakes, 1);
}

#[test]
fn a_domain_learns_under_its_own_name() {
    let a = learner(r#"{"preset":"auto"}"#);
    let t = Instant::now();
    let mut l = UdpLearning::new(a.clone(), 0, Some(("example.com".into(), addr())), t);
    l.select(&packet("stun"), addr(), t).unwrap();
    l.sent(&packet("stun"), addr(), true, t);
    l.receive(&packet("stun_ok"), addr(), t);
    let s = a.state.lock().unwrap();
    let k = destination_keys(Dest::Domain("example.com"), 443, 0);
    assert_eq!(s.entries[&k[0]].strategies[&a.ids[0]].success, 1);
    assert!(!s.entries.contains_key(&keys()[0]));
}

fn quic_with_cid() -> Vec<u8> {
    let mut p = packet("quic");
    let at = 6 + usize::from(p[5]);
    assert_eq!(p[at], 0);
    p[at] = 4;
    p.splice(at + 1..at + 1, [0xaa, 0xbb, 0xcc, 0xdd]);
    p
}

#[test]
fn a_quic_reply_counts_only_as_a_handshake() {
    let a = learner(r#"{"preset":"auto"}"#);
    let t = Instant::now();
    let q = quic_with_cid();
    assert_eq!(request_key(&q).unwrap().id, [0xaa, 0xbb, 0xcc, 0xdd]);
    let mut l = UdpLearning::new(a.clone(), 0, None, t);
    l.select(&q, addr(), t).unwrap();
    l.sent(&q, addr(), true, t);
    let mut short = vec![0x41, 0xaa, 0xbb, 0xcc, 0xdd];
    short.extend([0; 17]);
    l.receive(&short[..short.len() - 1], addr(), t);
    assert_eq!(score(&a, 0), (0, 0, String::new()));
    l.receive(&short, addr(), t);
    let (success, failure, reason) = score(&a, 0);
    assert_eq!((success, failure), (0, 0));
    assert_eq!(reason, "QUIC response observed; transfer unverified");
    assert_eq!(l.select(&[0x40, 1, 2], addr(), t), Ok(0));
}

fn quic_with(cid: &[u8]) -> Vec<u8> {
    let mut p = packet("quic");
    let at = 6 + usize::from(p[5]);
    p[at] = u8::try_from(cid.len()).unwrap();
    p.splice(at + 1..at + 1, cid.iter().copied());
    p
}

#[test]
fn a_reply_that_also_matches_a_fake_is_inconclusive() {
    let a = learner(r#"{"preset":"auto"}"#);
    let t = Instant::now();
    let real = quic_with(&[0xaa, 0xbb, 0xcc, 0xdd]);
    let mut l = UdpLearning::new(a.clone(), 0, None, t);
    l.select(&real, addr(), t).unwrap();
    l.fake(&quic_with(&[0xaa, 0xbb]), addr());
    l.sent(&real, addr(), true, t);
    l.begin_read(t);
    let mut short = vec![0x41, 0xaa, 0xbb, 0xcc, 0xdd];
    short.extend([0; 17]);
    l.receive(&short, addr(), t);
    l.tick(t + a.limits.timeout * 2);
    assert_eq!(score(&a, 0), (0, 0, String::new()));
}

#[test]
fn a_request_sent_mid_read_gets_a_full_budget() {
    let a = learner(r#"{"preset":"auto"}"#);
    let t = Instant::now();
    let timeout = a.limits.timeout;
    let half = timeout / 2;
    let mut l = UdpLearning::new(a.clone(), 0, None, t);
    l.begin_read(t);
    l.select(&packet("stun"), addr(), t + half).unwrap();
    l.sent(&packet("stun"), addr(), true, t + half);
    l.tick(t + half + timeout - Duration::from_millis(1));
    assert_eq!(score(&a, 0).1, 0);
    l.tick(t + half + timeout);
    assert_eq!(score(&a, 0).1, 1);
}

#[test]
fn an_idle_reader_returns_its_probe_permit() {
    let a = learner(r#"{"preset":"auto","adaptive":{"max_concurrent":1}}"#);
    let t = Instant::now();
    let timeout = a.limits.timeout;
    let mut l = stun_flow(&a, t);
    l.begin_read(t);
    assert!(!a.acquire(&keys()[0]));
    l.end_read(None, false, t + timeout / 2);
    l.tick(t + timeout);
    assert!(a.acquire(&keys()[0]));
}

#[test]
fn a_ninth_open_request_stops_learning_on_the_flow() {
    let a = learner(r#"{"preset":"auto"}"#);
    let t = Instant::now();
    let mut l = UdpLearning::new(a.clone(), 0, None, t);
    for n in 0..9u8 {
        let mut p = packet("stun");
        p[19] = n;
        l.select(&p, addr(), t).unwrap();
        l.sent(&p, addr(), true, t);
    }
    l.begin_read(t);
    l.tick(t + a.limits.timeout * 2);
    assert_eq!(score(&a, 0), (0, 0, String::new()));
}
