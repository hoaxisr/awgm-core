use std::process::Command;

fn check(name: &str, body: &str) -> std::process::Output {
    let dir = std::env::temp_dir().join(format!("awgm-check-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("00-base.json"), body).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_awgm-core"))
        .args(["check", "-C"])
        .arg(&dir)
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    out
}

#[test]
fn valid_config_check_is_silent() {
    let out = check("ok", r#"{"outbounds":[{"type":"direct","tag":"direct"}]}"#);
    assert!(out.status.success());
    assert!(
        out.stdout.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        out.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn invalid_config_check_prints_one_fatal_line_and_exits_1() {
    let out = check("bad", r#"{"outbounds":[{"type":"nosuch","tag":"x"}]}"#);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(err.starts_with("FATAL[0000] decode config at "), "{err}");
    assert!(
        err.contains("00-base.json: outbounds[0]: unknown outbound type: nosuch"),
        "{err}"
    );
}

const VLESS: &str = r#""type":"vless","tag":"v","server":"10.0.0.1","server_port":443,"uuid":"8f7d3b1a-2c4e-4f60-9a81-b5d7e6c30124""#;

#[test]
fn fragment_finalmask_passes_check() {
    let fm = r#""finalmask":{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","length":"10-20"}}],"quicParams":{"x":1}}"#;
    let out = check("fm-ok", &format!(r#"{{"outbounds":[{{{VLESS},{fm}}}]}}"#));
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stderr.is_empty());
}

#[test]
fn udp_finalmask_fails_check_at_its_outbound() {
    let fm = r#""finalmask":{"udp":[{"type":"fragment","settings":{"length":3}}]}"#;
    let out = check("fm-udp", &format!(r#"{{"outbounds":[{{{VLESS},{fm}}}]}}"#));
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(err.starts_with("FATAL[0000] decode config at "), "{err}");
    assert!(err.contains("00-base.json: outbounds[0]"), "{err}");
    assert!(
        err.contains("finalmask: udp masks are not supported"),
        "{err}"
    );
}

#[test]
fn finalmask_with_tcp_fast_open_fails_check() {
    let fm =
        r#""tcp_fast_open":true,"finalmask":{"tcp":[{"type":"fragment","settings":{"length":3}}]}"#;
    let out = check("fm-tfo", &format!(r#"{{"outbounds":[{{{VLESS},{fm}}}]}}"#));
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(
        err.contains("finalmask is not compatible with tcp_fast_open"),
        "{err}"
    );
}

#[cfg(feature = "desync")]
#[test]
fn desync2_strategy_errors_carry_the_decode_prefix() {
    let out = check(
        "d2-bad",
        r#"{"outbounds":[{"type":"desync2","tag":"d","preset":"split","adaptive":{"bogus":1}}]}"#,
    );
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(
        err.contains("00-base.json: outbounds[0]: json: unknown field \"bogus\""),
        "{err}"
    );
}

#[cfg(feature = "desync")]
#[test]
fn desync2_portable_strategy_passes_check() {
    let out = check(
        "d2-ok",
        r#"{"outbounds":[{"type":"desync2","tag":"d","auto_tune":false,"profiles":[{"network":"tcp","stages":[{"kind":"oob","pos":"midsld"}]}]}]}"#,
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}
