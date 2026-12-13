pub mod adaptive;
pub mod catalogue;
pub mod engine;
pub mod options;
pub mod quic;
pub mod udp;

use crate::v2::gojson::{self, J};
use crate::v2::options::{DErr, go_quote};
use crate::v2::{is_ws, json_prefix};
use options::{K, OPTIONS, Rec};

pub fn presets() -> Vec<String> {
    let fixed = [
        "auto",
        "custom",
        "split",
        "disorder",
        "tlsrec",
        "fake",
        "fake_split",
        "oob",
        "GT1",
        "GT2",
        "GT3",
        "GT4",
    ];
    fixed
        .iter()
        .map(|s| s.to_string())
        .chain(catalogue::profiles().iter().map(catalogue::Profile::preset))
        .collect()
}

fn kind(key: &str) -> Option<K> {
    OPTIONS
        .fields
        .iter()
        .find(|(n, _)| *n == key)
        .map(|(_, k)| *k)
}

pub(crate) fn parse_strategy(input: &str) -> Result<Rec, DErr> {
    let err = |m: String| DErr::Msg(m);
    let mut s = input.trim_matches(is_ws);
    if s.len() > 131072 {
        return Err(err("strategy exceeds 128 KiB".into()));
    }
    let mut values: Vec<(String, J)> = Vec::new();
    let mut broken = false;
    while !s.is_empty() {
        let eq = s.find('=').unwrap_or(0);
        if eq == 0 || s[..eq].contains(is_ws) {
            return Err(err("expected key=value".into()));
        }
        let key = s[..eq].to_string();
        s = &s[eq + 1..];
        if values.iter().any(|(k, _)| *k == key) {
            return Err(err(format!("duplicate strategy key {}", go_quote(&key))));
        }
        let k = match kind(&key) {
            Some(k) if key != "strategy" => k,
            _ => return Err(err(format!("{key} is not a strategy token"))),
        };
        let structured = k == K::Rec || (matches!(k, K::Recs | K::Strs) && s.starts_with('['));
        if structured {
            let (raw, used) = json_prefix(s).map_err(|e| err(format!("{key}: {e}")))?;
            s = &s[used..];
            if s.chars().next().is_some_and(|c| !is_ws(c)) {
                return Err(err(format!("expected whitespace after {key} JSON")));
            }
            values.push((key, raw));
            s = s.trim_matches(is_ws);
            continue;
        }
        let token = if s.starts_with('"') {
            let (raw, used) = json_prefix(s).map_err(err)?;
            s = &s[used..];
            if s.chars().next().is_some_and(|c| !is_ws(c)) {
                return Err(err("expected space after quoted value".into()));
            }
            match raw {
                J::Str(t) => t,
                other => {
                    return Err(err(format!(
                        "json: cannot unmarshal {} into Go value of type string",
                        other.kind()
                    )));
                }
            }
        } else {
            let end = s.find(is_ws).unwrap_or(s.len());
            let t = s[..end].to_string();
            s = &s[end..];
            t
        };
        let value = match k {
            K::Int | K::Int32 => {
                if token.parse::<i64>().is_err() {
                    return Err(err(format!("{key} must be an integer")));
                }
                match gojson::parse(token.as_bytes()) {
                    Ok(v @ J::Num(_)) => v,
                    _ => {
                        broken = true;
                        J::Null
                    }
                }
            }
            K::Bool | K::OptBool => match token.as_str() {
                "true" => J::Bool(true),
                "false" => J::Bool(false),
                _ => return Err(err(format!("{key} must be true or false"))),
            },
            K::Strs => J::Arr(token.split(',').map(J::str).collect()),
            _ => J::Str(token),
        };
        values.push((key, value));
        s = s.trim_matches(is_ws);
    }
    if broken {
        return Err(err("unexpected end of JSON input".into()));
    }
    values.sort_by(|a, b| a.0.cmp(&b.0));
    options::decode_options(&J::Obj(values))
}

pub fn decode_strategy(input: &str) -> Result<Rec, String> {
    if !input.trim_start_matches(is_ws).starts_with('{') {
        return parse_strategy(input).map_err(|e| e.to_string());
    }
    let v = gojson::parse(input.as_bytes())?;
    if let J::Obj(items) = &v
        && let Some((k, _)) = items.iter().find(|(k, _)| kind(k).is_none())
    {
        return Err(format!("{k} is not a strategy parameter"));
    }
    options::decode_options(&v).map_err(|e| e.to_string())
}

pub fn normalize(o: Rec) -> Result<Rec, String> {
    options::normalize(o, catalogue::zapret)
}

pub fn check(input: &str) -> Result<String, String> {
    let o = normalize(decode_strategy(input)?)?;
    options::validate_engine(&o)?;
    Ok(gojson::to_indented(&options::options_json(&o)))
}

pub fn import(input: &str) -> Result<String, String> {
    Ok(gojson::to_indented(&options::options_json(
        &decode_strategy(input)?,
    )))
}

fn canonical(v: J) -> J {
    match v {
        J::Obj(mut items) => {
            items.sort_by(|a, b| a.0.cmp(&b.0));
            J::Obj(items.into_iter().map(|(k, v)| (k, canonical(v))).collect())
        }
        J::Arr(items) => J::Arr(items.into_iter().map(canonical).collect()),
        other => other,
    }
}

pub fn export_line(o: &Rec) -> String {
    let mut o = o.clone();
    o.set_s("strategy", "");
    o.present.retain(|(k, _)| k != "strategy");
    let J::Obj(items) = options::options_json(&o) else {
        return String::new();
    };
    let tokens: Vec<String> = items
        .into_iter()
        .map(|(k, v)| {
            let v = match canonical(v) {
                J::Str(s) if s.is_empty() || s.contains([' ', '\r', '\n', '\t', '"']) => {
                    go_quote(&s)
                }
                J::Str(s) => s,
                other => gojson::to_compact(&other),
            };
            format!("{k}={v}")
        })
        .collect();
    tokens.join(" ")
}

pub fn export(input: &str) -> Result<String, String> {
    let o = normalize(decode_strategy(input)?)?;
    Ok(export_line(&o) + "\n")
}

pub fn describe() -> Result<String, String> {
    let mut list = Vec::new();
    for name in presets() {
        let mut o = Rec::new(&OPTIONS);
        o.set_s("preset", &name);
        let o = normalize(o).map_err(|e| format!("describe preset {name}: {e}"))?;
        let profile = catalogue::profiles().iter().find(|p| p.preset() == name);
        let mut entry = vec![
            ("name".to_string(), J::Str(name.clone())),
            (
                "title".to_string(),
                J::Str(profile.map_or(name.clone(), |p| p.name.clone())),
            ),
        ];
        if let Some(p) = profile.filter(|p| p.family != 0) {
            entry.push(("family".into(), J::int(p.family)));
        }
        entry.push(("options".into(), options::options_json(&o)));
        list.push(J::Obj(entry));
    }
    Ok(gojson::to_indented(&J::Obj(vec![
        ("presets".into(), J::Arr(list)),
        ("version".into(), J::int(1)),
    ])))
}

pub fn profiles(arg: Option<&str>) -> Result<String, String> {
    let all = catalogue::profiles();
    let Some(arg) = arg else {
        return Ok(gojson::to_indented(&J::Arr(
            all.iter().map(catalogue::Profile::json).collect(),
        )));
    };
    match arg.parse::<usize>() {
        Ok(n) if n >= 1 && n <= all.len() => Ok(gojson::to_indented(&all[n - 1].json())),
        _ => Err(format!("profile number must be 1..{}", all.len())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CATALOGUE: &str = r#"{
        "CatalogueInfo": {"ProfileCount": 2, "FamilyCount": 2},
        "ProfileRows": [
            {"Number": 1, "Family": 1, "Name": "first",
             "Args": ["--payload=tls_client_hello",
                      "--lua-desync=fake:blob=public_tls_pattern:tls_mod=rnd:repeats=2:tcp_seq=-5",
                      "--lua-desync=fakedsplit:pos=midsld:nofake2"],
             "Init": "public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=a.example'),'experimental TLS SNI failed')"},
            {"Number": 2, "Family": 2, "Name": "second",
             "Args": ["--payload=tls_client_hello", "--lua-desync=tcpseg:pos=0,1"], "Init": null}
        ]
    }"#;

    fn with_catalogue(input: &str) -> Result<String, String> {
        let list = catalogue::parse(CATALOGUE.as_bytes())?;
        let lookup = |name: &str| {
            list.iter()
                .find(|p| p.preset() == name)
                .map(|p| p.chain.clone())
        };
        let o = options::normalize(decode_strategy(input)?, lookup)?;
        options::validate_engine(&o)?;
        Ok(gojson::to_indented(&options::options_json(&o)))
    }

    #[test]
    fn an_empty_strategy_gets_the_split_defaults() {
        assert_eq!(
            check("").unwrap(),
            "{\n  \"mode\": \"split\",\n  \"split_pos\": \"midsld\",\n  \"udp_mode\": \"none\"\n}\n"
        );
    }

    #[test]
    fn explicit_adaptive_keys_come_out_sorted_with_defaults_filled() {
        assert_eq!(
            check(r#"{"preset":"auto","adaptive":{"max_attempts":4}}"#).unwrap(),
            "{\n  \"adaptive\": {\n    \"max_attempts\": 4,\n    \"max_buffer\": 32768,\n    \"max_concurrent\": 2,\n    \"max_entries\": 1024,\n    \"timeout\": \"10s\",\n    \"ttl\": \"24h0m0s\"\n  },\n  \"auto_tune\": true,\n  \"mode\": \"split\",\n  \"preset\": \"auto\",\n  \"split_pos\": \"midsld\",\n  \"udp_mode\": \"none\"\n}\n"
        );
    }

    #[test]
    fn preset_adaptive_keeps_field_order() {
        let out = check(r#"{"preset":"auto"}"#).unwrap();
        assert!(out.starts_with("{\n  \"adaptive\": {\n    \"max_attempts\": 3,\n    \"max_concurrent\": 2,\n    \"max_entries\": 1024,\n    \"ttl\": \"24h0m0s\",\n    \"timeout\": \"10s\",\n    \"max_buffer\": 32768\n  },"));
    }

    #[test]
    fn fake_and_udp_modes_fill_their_defaults() {
        assert_eq!(
            check(r#"{"mode":"fake","delay":"5ms","udp_mode":"quic"}"#).unwrap(),
            "{\n  \"delay\": \"5ms\",\n  \"fake_delay\": \"5ms\",\n  \"fooling\": \"badseq\",\n  \"mode\": \"fake\",\n  \"quic_desync\": true,\n  \"repeats\": 1,\n  \"ttl\": 3,\n  \"udp_keep_socket\": true,\n  \"udp_mode\": \"quic\",\n  \"udp_out_range\": \"1:1\",\n  \"udp_repeats\": 1,\n  \"udp_ttl\": 3\n}\n"
        );
    }

    #[test]
    fn an_explicit_empty_preset_beats_the_strategy_preset() {
        assert!(
            check(r#"{"strategy":"preset=fake"}"#)
                .unwrap()
                .contains("\"mode\": \"fake\"")
        );
        assert!(
            check(r#"{"preset":"","strategy":"preset=fake"}"#)
                .unwrap()
                .contains("\"mode\": \"split\"")
        );
    }

    #[test]
    fn export_keeps_an_explicit_empty_fooling() {
        assert_eq!(
            export(r#"mode=fake ttl=4 fooling="""#).unwrap(),
            "fooling=\"\" mode=fake repeats=1 ttl=4 udp_mode=none\n"
        );
    }

    #[test]
    fn export_writes_nested_values_as_sorted_escaped_json() {
        assert_eq!(
            export(r#"{"auto_tune":true,"adaptive":{"network_id":"<a&b>","ttl":"1h"}}"#).unwrap(),
            "adaptive={\"max_attempts\":3,\"max_buffer\":32768,\"max_concurrent\":2,\"max_entries\":1024,\"network_id\":\"\\u003ca\\u0026b\\u003e\",\"timeout\":\"10s\",\"ttl\":\"1h0m0s\"} auto_tune=true mode=split split_pos=midsld udp_mode=none\n"
        );
    }

    #[test]
    fn import_keeps_explicit_zeros_inside_stages() {
        assert_eq!(
            import(r#"{"chain":[{"kind":"fake","blob":"fake_default_tls","repeats":0}],"mode":"chain","wscale":0}"#).unwrap(),
            "{\n  \"chain\": [\n    {\n      \"blob\": \"fake_default_tls\",\n      \"kind\": \"fake\",\n      \"repeats\": 0\n    }\n  ],\n  \"mode\": \"chain\",\n  \"wscale\": 0\n}\n"
        );
    }

    #[test]
    fn errors_carry_the_reference_text() {
        let cases: &[(&str, &str)] = &[
            (
                r#"{"mode":1}"#,
                "json: cannot unmarshal number into Go struct field desyncOptionsJSON.mode of type string",
            ),
            (
                r#"{"chain":[{"kind":"multisplit","pos":"1","tcp_seq":2147483648}],"mode":"chain"}"#,
                "json: cannot unmarshal number 2147483648 into Go struct field desyncOptionsJSON.chain.tcp_seq of type int32",
            ),
            (
                r#"{"chain":[1],"mode":"chain"}"#,
                "json: cannot unmarshal number into Go struct field desyncOptionsJSON.chain of type option.desyncStageJSON",
            ),
            (
                r#"{"adaptive":{"ttl":5}}"#,
                "json: cannot unmarshal number into Go value of type string",
            ),
            (
                r#"{"chain":[{"kind":null}],"mode":"chain"}"#,
                "stage kind cannot be null",
            ),
            (
                r#"{"chain":[{"kind":"bogus"}],"mode":"chain"}"#,
                "bogus does not support kind",
            ),
            (
                r#"{"chain":[{"kind":"fake","blob":"fake_default_tls"},{"kind":"fake","blob":"0x00000000","tls_mod":"rnd"}],"mode":"chain"}"#,
                "chain stage 1: tls_mod requires a TLS blob",
            ),
            (r#"{"mode":null}"#, "desync mode cannot be null"),
            (r#"{"detour":"x"}"#, "detour is not a strategy parameter"),
            ("ttl=x", "ttl must be an integer"),
            ("ttl=007", "unexpected end of JSON input"),
            ("mode=a mode=b", "duplicate strategy key \"mode\""),
            ("strategy=x", "strategy is not a strategy token"),
            (
                r#"{"preset":"zapret-1"}"#,
                "unknown desync preset \"zapret-1\"",
            ),
            (
                r#"{"mode":"none","split_pos":"1"}"#,
                "split_pos has no effect in mode none without real-segment transformation",
            ),
            (r#"{"split_pos":"1, 2"}"#, "invalid split_pos \" 2\""),
            (r#"{"delay":"2s"}"#, "delay must be 0..1s"),
            (
                r#"{"preset":"GT1","udp_repeats":0}"#,
                "repeats and udp_repeats must be 1..16",
            ),
            (
                r#"{"chain":[{"kind":"fake","blob":"fake_default_tls"}],"mode":"chain","wscale":0}"#,
                "chain conflicts with standalone TCP transformations; configure them per stage",
            ),
            (r#"{"split_pos":"0"}"#, "invalid split_pos \"0\""),
            (
                r#"{"mode":"split","segment_order":"1,1"}"#,
                "segment_order must be forward, reverse, sni_last, or a one-based permutation",
            ),
            (
                r#"{"udp_mode":"quic","quic_order":"reverse"}"#,
                "quic_order requires quic_split_pos",
            ),
            (
                r#"{"mode":"fake","ttl":0}"#,
                "ttl and udp_ttl must be 1..255",
            ),
            (
                r#"{"auto_tune":true,"adaptive":{"max_attempts":0}}"#,
                "adaptive max_attempts must be positive",
            ),
            (
                r#"{"auto_tune":true,"adaptive":{"ttl":"30s"}}"#,
                "adaptive limits out of bounds",
            ),
            (
                r#"{"udp_mode":"auto","udp_out_range":"3:2"}"#,
                "udp_out_range requires 1 <= start <= end <= 1024",
            ),
            (
                r#"{"mode":"split","split_pos":"1","tlsrec_first":true}"#,
                "TLS record split \"1\" is inside the first record header or at its payload boundary",
            ),
            (
                r#"{"mode":"hostfakesplit","hostfake_mode":"replace","fake_tls_random":true}"#,
                "hostfake_mode=replace requires a length-preserving generated host decoy",
            ),
            (
                r#"{"mode":"split","repeats":2}"#,
                "desync: repeats>1 requires a fake mode",
            ),
            (
                r#"{"mode":"split","seqovl":5000}"#,
                "desync: seqovl must be between 0 and 4096",
            ),
            (
                r#"{"udp_mode":"stun","udplen":6}"#,
                "desync: STUN udplen must be a positive multiple of4",
            ),
            (
                r#"{"fooling":"badsum"}"#,
                "desync: fake payload, fooling and TTL options require a fake mode",
            ),
        ];
        for (input, want) in cases {
            assert_eq!(check(input).unwrap_err(), *want, "{input}");
        }
    }

    #[test]
    fn a_catalogue_preset_expands_to_its_chain_in_field_order() {
        assert_eq!(
            with_catalogue(r#"{"preset":"zapret-1"}"#).unwrap(),
            "{\n  \"chain\": [\n    {\n      \"kind\": \"fake\",\n      \"blob\": \"fake_default_tls\",\n      \"tls_mod\": \"sni=a.example,rnd\",\n      \"repeats\": 2,\n      \"tcp_seq\": -5\n    },\n    {\n      \"kind\": \"fakedsplit\",\n      \"pos\": \"midsld\",\n      \"nofake2\": true\n    }\n  ],\n  \"mode\": \"chain\",\n  \"preset\": \"zapret-1\",\n  \"udp_mode\": \"none\"\n}\n"
        );
        assert!(
            with_catalogue(r#"{"preset":"zapret-2"}"#)
                .unwrap()
                .contains("\"pos\": \"0,1\"")
        );
        assert_eq!(
            with_catalogue(r#"{"preset":"zapret-01"}"#).unwrap_err(),
            "unknown desync preset \"zapret-01\""
        );
        assert_eq!(
            with_catalogue(r#"{"preset":"zapret-1","split_pos":"1"}"#).unwrap_err(),
            "chain conflicts with standalone TCP transformations; configure them per stage"
        );
    }

    #[test]
    fn a_profile_lists_number_family_name_preset_and_chain() {
        let list = catalogue::parse(CATALOGUE.as_bytes()).unwrap();
        assert_eq!(
            gojson::to_compact(&list[1].json()),
            r#"{"number":2,"family":2,"name":"second","preset":"zapret-2","chain":[{"kind":"tcpseg","pos":"0,1"}]}"#
        );
    }

    #[test]
    fn a_malformed_catalogue_is_rejected() {
        let bad = [
            CATALOGUE.replace("\"ProfileCount\": 2", "\"ProfileCount\": 3"),
            CATALOGUE.replace("\"Number\": 2", "\"Number\": 3"),
            CATALOGUE.replace("\"Family\": 2,", "\"Family\": 9,"),
            CATALOGUE.replace("blob=public_tls_pattern:", "blob=fake_default_tls:"),
            CATALOGUE.replace(
                "--payload=tls_client_hello\", \"--lua-desync=tcpseg",
                "--payload=quic\", \"--lua-desync=tcpseg",
            ),
            CATALOGUE.replace("tcpseg:pos=0,1", "tcpseg:pos=0,1:nofake2"),
        ];
        for c in &bad {
            assert!(catalogue::parse(c.as_bytes()).is_err(), "{c}");
        }
    }

    #[test]
    fn profile_numbers_outside_the_catalogue_are_refused() {
        assert_eq!(
            profiles(Some("1")).unwrap_err(),
            "profile number must be 1..0"
        );
    }
}
