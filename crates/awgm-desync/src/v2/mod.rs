pub mod adaptive;
pub mod fake;
pub mod flight;
pub mod frame;
pub mod godur;
pub mod gojson;
pub mod options;
pub mod presets;
#[cfg(target_os = "linux")]
pub mod raw;
pub mod snapshot;
pub mod tcp;
pub mod udp;
pub mod udp_learn;

use gojson::J;
use options::{DErr, Options};

pub(crate) fn is_ws(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

pub(crate) fn json_prefix(s: &str) -> Result<(J, usize), String> {
    let lead = s.len() - s.trim_start_matches(is_ws).len();
    let body = &s[lead..];
    if body.is_empty() {
        return Err("EOF".into());
    }
    let (v, used) = gojson::parse_prefix(body.as_bytes()).map_err(|e| {
        if e == "unexpected end of JSON input" {
            "unexpected EOF".to_string()
        } else {
            e
        }
    })?;
    if matches!(v, J::Num(_) | J::Bool(_) | J::Null)
        && let Some(c) = body[used..].bytes().next()
        && !matches!(c, b' ' | b'\t' | b'\r' | b'\n')
    {
        return Err(format!(
            "invalid character {} after top-level value",
            gojson::quote_char(c)
        ));
    }
    Ok((v, lead + used))
}

fn parse_strategy(input: &str) -> Result<Options, DErr> {
    let err = |m: String| DErr::Msg(m);
    let mut s = input.trim_matches(is_ws);
    let mut values: Vec<(String, J)> = Vec::new();
    while !s.is_empty() {
        let eq = s.find('=').unwrap_or(0);
        if eq == 0 || s[..eq].contains(is_ws) {
            return Err(err("expected key=value".into()));
        }
        let key = s[..eq].to_string();
        s = &s[eq + 1..];
        if values.iter().any(|(k, _)| *k == key) {
            return Err(err(format!(
                "duplicate strategy key {}",
                options::go_quote(&key)
            )));
        }
        if !options::STRATEGY_FIELDS.contains(&key.as_str()) {
            return Err(err(format!("{key} is not a strategy token")));
        }
        let structured = matches!(key.as_str(), "adaptive" | "socket")
            || (key == "profiles" && s.starts_with('['));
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
        let value = if key == "auto_tune" {
            match token.as_str() {
                "true" => J::Bool(true),
                "false" => J::Bool(false),
                _ => return Err(err(format!("{key} must be true or false"))),
            }
        } else {
            J::Str(token)
        };
        values.push((key, value));
        s = s.trim_matches(is_ws);
    }
    values.sort_by(|a, b| a.0.cmp(&b.0));
    options::decode_options(&J::Obj(values))
}

pub fn decode_strategy(input: &str) -> Result<Options, String> {
    if !input.trim_start_matches(is_ws).starts_with('{') {
        return parse_strategy(input).map_err(|e| e.to_string());
    }
    let v = gojson::parse(input.as_bytes())?;
    if let J::Obj(items) = &v {
        for (k, _) in items {
            if !options::STRATEGY_FIELDS.contains(&k.as_str()) {
                return Err(format!("{k} is not a strategy parameter"));
            }
        }
    }
    options::decode_options(&v).map_err(|e| e.to_string())
}

pub fn check(input: &str) -> Result<String, String> {
    let o = options::normalize(decode_strategy(input)?).map_err(|e| e.to_string())?;
    options::validate_engine(&o)?;
    Ok(gojson::to_indented(&options::options_json(&o)))
}

pub fn import(input: &str) -> Result<String, String> {
    Ok(gojson::to_indented(&options::options_json(
        &decode_strategy(input)?,
    )))
}

pub fn export(input: &str) -> Result<String, String> {
    let o = options::normalize(decode_strategy(input)?).map_err(|e| e.to_string())?;
    Ok(gojson::to_compact(&options::options_json(&o)) + "\n")
}

fn descriptions() -> Result<J, String> {
    let mut list = Vec::new();
    for name in presets::PRESETS {
        let o = options::normalize(Options {
            preset: (*name).into(),
            ..Options::default()
        })
        .map_err(|e| format!("describe preset {name}: {e}"))?;
        list.push(J::Obj(vec![
            ("name".into(), J::str(name)),
            ("title".into(), J::str(name)),
            ("options".into(), options::options_json(&o)),
        ]));
    }
    Ok(J::Arr(list))
}

pub fn profiles(preset: Option<&str>) -> Result<String, String> {
    let Some(name) = preset else {
        return Ok(gojson::to_indented(&descriptions()?));
    };
    let o = options::normalize(Options {
        preset: name.into(),
        auto_tune: Some(false),
        ..Options::default()
    })
    .map_err(|e| e.to_string())?;
    Ok(gojson::to_indented(&options::profiles_json(&o.profiles)))
}

pub fn describe() -> Result<String, String> {
    Ok(gojson::to_indented(&J::Obj(vec![
        ("presets".into(), descriptions()?),
        ("version".into(), J::int(2)),
    ])))
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    fn sha(s: &str) -> String {
        hex::encode(Sha256::digest(s.as_bytes()))
    }

    #[test]
    fn the_profiles_list_is_the_reference_byte_for_byte() {
        assert_eq!(
            sha(&super::profiles(None).unwrap()),
            "82f1ba3dfcda3b3289eb81c076e6e8c6283c51cd4e97f935f6936bda6077c339"
        );
    }

    #[test]
    fn check_rejects_with_the_reference_error_text() {
        let cases: &[(&str, &str)] = &[
            (r#"{"preset":"nope"}"#, r#"unknown desync preset "nope""#),
            (
                r#"{"preset":"auto"} x"#,
                r#"invalid character 'x' after top-level value"#,
            ),
            (
                r#"{"profiles":"x"}"#,
                r#"json: cannot unmarshal string into Go struct field desync2OptionsJSON.profiles of type []option.Desync2Profile"#,
            ),
            (r#"{"tag":"a"}"#, r#"tag is not a strategy parameter"#),
            (r#"{"preset":null}"#, r#"preset cannot be null"#),
            (
                r#"{"adaptive":{"max_attempts":0}}"#,
                r#"adaptive max_attempts must be positive"#,
            ),
            (
                r#"{"adaptive":{"max_attempts":9}}"#,
                r#"adaptive limits out of bounds"#,
            ),
            (
                r#"{"preset":"split","adaptive":{}}"#,
                r#"adaptive requires auto_tune=true"#,
            ),
            (
                r#"{"adaptive":{"quic_fallback":true}}"#,
                r#"adaptive quic_fallback is not supported by awgm-box"#,
            ),
            (
                r#"{"adaptive":{"verify_bytes":10}}"#,
                r#"adaptive verify_bytes must be 1024..1048576"#,
            ),
            (
                r#"{"adaptive":{"candidates":["bogus"]}}"#,
                r#"invalid adaptive candidate "bogus""#,
            ),
            (r#"{"adaptive":{"foo":1}}"#, r#"json: unknown field "foo""#),
            (
                r#"{"profiles":[{"network":"tcp","stages":[{"kind":"split"}]}]}"#,
                r#"chain stage 1: split requires pos"#,
            ),
            (
                r#"{"profiles":[{"network":"icmp","stages":[{"kind":"split","pos":"1"}]}]}"#,
                r#"profile 1: network must be tcp or udp"#,
            ),
            (
                r#"{"profiles":[{"network":"udp","stages":[{"kind":"split","pos":"1"}]}]}"#,
                r#"profile 1: split requires TCP"#,
            ),
            (
                r#"{"profiles":[{"network":"tcp","ports":["443","1-2","0"],"stages":[{"kind":"split","pos":"1"}]}]}"#,
                r#"profile 1: invalid port range "0""#,
            ),
            (
                r#"{"profiles":[{"network":"tcp","payload":["tls_client_hello","tls_client_hello"],"stages":[{"kind":"split","pos":"1"}]}]}"#,
                r#"profile 1: invalid or duplicate payload "tls_client_hello""#,
            ),
            (
                r#"{"profiles":[{"network":"tcp","stages":[{"kind":"split","pos":"1"},{"kind":"tlsrec","pos":"2"}]}]}"#,
                r#"profile 1: split must be the last stage"#,
            ),
            (
                r#"{"profiles":[{"network":"tcp","stages":[{"kind":"fake"}]}]}"#,
                r#"chain stage 1: fake requires blob"#,
            ),
            (
                r#"{"profiles":[{"network":"tcp","stages":[{"kind":"fake","blob":"tls_google","tls_mod":"rnd,rnd"}]}]}"#,
                r#"chain stage 1: duplicate tls_mod "rnd""#,
            ),
            (
                r#"{"profiles":[{"network":"tcp","stages":[{"kind":"fake","blob":"hex:zz"}]}]}"#,
                r#"chain stage 1: unsupported blob "hex:zz""#,
            ),
            (
                r#"{"profiles":[{"network":"tcp","stages":[{"kind":"fake","blob":"tls_google","repeats":17}]}]}"#,
                r#"chain stage 1: stage numeric parameter outside bounds"#,
            ),
            (
                r#"{"profiles":[{"network":"tcp","stages":[{"kind":"fake","blob":"tls_google","delay":"11s"}]}]}"#,
                r#"chain stage 1: stage delay must be 0..10s"#,
            ),
            (
                r#"{"profiles":[{"network":"tcp","stages":[{"kind":"split","pos":"0"}]}]}"#,
                r#"chain stage 1: pos outside payload bounds"#,
            ),
            (
                r#"{"profiles":[{"network":"tcp","out_range":"1:3","stages":[{"kind":"split","pos":"1"}]}]}"#,
                r#"profile 1: out_range is only supported for UDP datagrams"#,
            ),
            (
                r#"{"profiles":[{"network":"udp","stages":[{"kind":"stunpad","increment":0}]}]}"#,
                r#"chain stage 1: invalid stunpad bounds"#,
            ),
            (r#"{"socket":{"wscale":15}}"#, r#"wscale must be 0..14"#),
            (r#"{"socket":{"syn_ttl":3}}"#, r#"syn_ttl requires syndata"#),
            (
                r#"{"profiles":[{"network":"tcp","stages":[{"kind":"fake","blob":"tls_google","tcp_flags_set":"syn","tcp_flags_unset":"syn"}]}]}"#,
                r#"chain stage 1: invalid, duplicate or conflicting TCP flag "syn""#,
            ),
            (
                r#"{"socket":5}"#,
                r#"json: cannot unmarshal number into Go struct field desync2OptionsJSON.socket of type option.socketJSON"#,
            ),
            (
                r#"{"adaptive":[1]}"#,
                r#"json: cannot unmarshal array into Go struct field desync2OptionsJSON.adaptive of type option.desync2AdaptiveJSON"#,
            ),
            (
                r#"{"adaptive":{"ttl":5}}"#,
                r#"json: cannot unmarshal number into Go value of type string"#,
            ),
            (
                r#"{"adaptive":{"ttl":"5x"}}"#,
                r#"time: unknown unit "x" in duration "5x""#,
            ),
            (
                r#"{"adaptive":{"ttl":null}}"#,
                r#"time: invalid duration """#,
            ),
            (
                r#"{"adaptive":{"timeout":"2"}}"#,
                r#"time: missing unit in duration "2""#,
            ),
            (
                r#"{"adaptive":{"max_attempts":"3"}}"#,
                r#"json: cannot unmarshal string into Go struct field desync2OptionsJSON.adaptive.max_attempts of type int"#,
            ),
            (
                r#"{"adaptive":{"max_attempts":1.5}}"#,
                r#"json: cannot unmarshal number 1.5 into Go struct field desync2OptionsJSON.adaptive.max_attempts of type int"#,
            ),
            (
                r#"{"adaptive":{"programs":[{"name":"x"}]}}"#,
                r#"adaptive program requires profiles (use [] for direct)"#,
            ),
            (
                r#"{"adaptive":{"programs":[null]}}"#,
                r#"desync requires an object"#,
            ),
            (
                r#"{"adaptive":{"programs":[{"profiles":[{"network":"tcp","stages":[{"kind":"split","pos":"1"}]}],"socket":{"wsize":70000}}]}}"#,
                r#"desync socket numeric parameter outside bounds"#,
            ),
            (
                r#"{"profiles":[5]}"#,
                r#"json: cannot unmarshal number into Go struct field desync2OptionsJSON.profiles of type option.desync2ProfileJSON"#,
            ),
            (r#"{"profiles":[null]}"#, r#"desync requires an object"#),
            (
                r#"{"profiles":[{"network":"tcp","ports":5,"stages":[{"kind":"split","pos":"1"}]}]}"#,
                r#"json: cannot unmarshal number into Go struct field desync2OptionsJSON.profiles.ports of type []string"#,
            ),
            (
                r#"{"profiles":[{"network":"tcp","ports":[5],"stages":[{"kind":"split","pos":"1"}]}]}"#,
                r#"json: cannot unmarshal number into Go struct field desync2OptionsJSON.profiles.ports of type string"#,
            ),
            (
                r#"{"profiles":[{"network":"tcp","stages":[{"kind":"fake","blob":"tls_google","repeats":"2"}]}]}"#,
                r#"json: cannot unmarshal string into Go struct field desync2OptionsJSON.profiles.stages.repeats of type int"#,
            ),
            (
                r#"{"profiles":[{"network":"tcp","stages":[{"kind":"fake","blob":"tls_google","tcp_seq":3000000000}]}]}"#,
                r#"json: cannot unmarshal number 3000000000 into Go struct field desync2OptionsJSON.profiles.stages.tcp_seq of type int32"#,
            ),
            (
                r#"{"profiles":[{"network":"tcp","stages":[{"kind":"fake","blob":"tls_google","delay":5}]}]}"#,
                r#"json: cannot unmarshal number into Go value of type string"#,
            ),
            (
                r#"{"profiles":[{"network":"tcp","stages":[null]}]}"#,
                r#"desync stage must be an object"#,
            ),
            (
                r#"{"profiles":[{"network":"tcp","stages":[{"kind":"fake","blob":null}]}]}"#,
                r#"stage blob cannot be null"#,
            ),
            (
                r#"{"profiles":[{"network":"tcp","stages":[{"kind":"split","Pos":"1"}]}]}"#,
                r#"split does not support Pos"#,
            ),
            (
                r#"{"profiles":[{"network":"tcp","stages":[{"kind":"split","pos":"1","blob":"tls_google"}]}]}"#,
                r#"split does not support blob"#,
            ),
            (
                r#"{"profiles":[{"network":"tcp","stages":[{"kind":"split","pos":"1","bogus":1}]}]}"#,
                r#"json: unknown field "bogus""#,
            ),
            (
                r#"{"profiles":[{"network":"tcp","bogus":1,"stages":[{"kind":"split","pos":"1"}]}]}"#,
                r#"json: unknown field "bogus""#,
            ),
            (
                r#"{"profiles":[{"network":"tcp","stages":[]}]}"#,
                r#"profile 1: chain must contain 1..16 stages"#,
            ),
            (
                r#"{"profiles":[{"network":"tcp"}]}"#,
                r#"profile 1: chain must contain 1..16 stages"#,
            ),
            (
                r#"{"profiles":[{"network":null,"stages":[{"kind":"split","pos":"1"}]}]}"#,
                r#"network cannot be null"#,
            ),
            (
                r#"{"profiles":[{"network":"tcp","stages":[{"kind":"fake","blob":"tls_google","sni_pool":["a.com"],"tls_mod":"sni=b.com"}]}]}"#,
                r#"chain stage 1: sni_del cannot be combined with SNI replacement"#,
            ),
            (
                r#"{"profiles":[{"network":"tcp","stages":[{"kind":"fake","blob":"base64:AAA"}]}]}"#,
                r#"chain stage 1: unsupported blob "base64:AAA""#,
            ),
            (
                r#"{"profiles":[{"network":"tcp","stages":[{"kind":"tcpseg","pos":"1"}]}]}"#,
                r#"chain stage 1: invalid pos list or tcpseg range"#,
            ),
            (
                r#"{"profiles":[{"network":"tcp","stages":[{"kind":"split","pos":"sni+99999999999999999999"}]}]}"#,
                r#"chain stage 1: pos offset outside payload bounds"#,
            ),
            (
                r#"{"profiles":[{"network":"tcp","stages":[{"kind":"split","pos":"99999999999999999999"}]}]}"#,
                r#"chain stage 1: pos outside payload bounds"#,
            ),
            (
                r#"{"profiles":[{"network":"tcp","stages":[{"kind":"split","pos":"bad"}]}]}"#,
                r#"chain stage 1: unsupported pos "bad""#,
            ),
            (
                r#"{"profiles":[{"network":"tcp","stages":[{"kind":"hostfakesplit","host":"-a.com"}]}]}"#,
                r#"chain stage 1: invalid host "-a.com""#,
            ),
            (
                r#"{"profiles":[{"network":"tcp","stages":[{"kind":"hostfakesplit","host":"a.com","midhost":"1,2"}]}]}"#,
                r#"chain stage 1: midhost requires one marker"#,
            ),
            (
                r#"{"profiles":[{"network":"tcp","stages":[{"kind":"fake","blob":"tls_google","ip_fragment":12}]}]}"#,
                r#"chain stage 1: ip_fragment must be a multiple of 8 in 8..65528"#,
            ),
            (
                r#"{"profiles":[{"network":"tcp","stages":[{"kind":"fake","blob":"tls_google","ipv6_ext":"x"}]}]}"#,
                r#"chain stage 1: unsupported ipv6_ext "x""#,
            ),
            (
                r#"{"profiles":[{"network":"tcp","stages":[{"kind":"fake","blob":"tls_google","ip_id":"seq"}]}]}"#,
                r#"chain stage 1: unsupported ip_id "seq""#,
            ),
            (
                r#"{"profiles":[{"network":"tcp","stages":[{"kind":"fake","blob":"tls_google","ip_autottl":"x"}]}]}"#,
                r#"chain stage 1: ip_autottl must be delta,min-max"#,
            ),
            (
                r#"{"profiles":[{"network":"tcp","stages":[{"kind":"fake","blob":"tls_google","ip_autottl":"1,9-3"}]}]}"#,
                r#"chain stage 1: ip_autottl outside TTL bounds"#,
            ),
            (
                r#"{"profiles":[{"network":"udp","stages":[{"kind":"fake","blob":"quic_google","tcp_md5":true}]}]}"#,
                r#"profile 1: TCP packet modifiers are not supported for UDP"#,
            ),
            (
                r#"{"profiles":[{"network":"udp","stages":[{"kind":"fake","blob":"quic_google","ip_fragment":8}]}]}"#,
                r#"profile 1: ip_fragment requires TCP"#,
            ),
            (
                r#"{"profiles":[{"network":"tcp","stages":[{"kind":"fake","blob":"tls_google"},{"kind":"oob","pos":"2"}]}]}"#,
                r#"profile 1: oob can only follow tlsrec"#,
            ),
            (
                r#"{"profiles":[{"network":"udp","out_range":"0:3","stages":[{"kind":"fake","blob":"quic_google"}]}]}"#,
                r#"profile 1: out_range requires 1 <= start <= end <= 1024"#,
            ),
            (
                r#"{"preset":"bad","profiles":[]}"#,
                r#"unknown desync preset "bad""#,
            ),
            (
                r#"{"auto_tune":"yes"}"#,
                r#"json: cannot unmarshal string into Go struct field desync2OptionsJSON.auto_tune of type bool"#,
            ),
            (r#"{"auto_tune":null}"#, r#"auto_tune cannot be null"#),
            (
                r#"{"Preset":"auto"}"#,
                r#"Preset is not a strategy parameter"#,
            ),
            (r#"[]"#, r#"expected key=value"#),
            (r#"{"#, r#"unexpected end of JSON input"#),
            (
                r#"{"a":tru}"#,
                r#"invalid character '}' in literal true (expecting 'e')"#,
            ),
            (r#"{"preset":"auto""#, r#"unexpected end of JSON input"#),
            (
                r#"{"preset":"\q"}"#,
                r#"invalid character 'q' in string escape code"#,
            ),
            (
                r#"preset=split preset=none"#,
                r#"duplicate strategy key "preset""#,
            ),
            (r#"bogus=1"#, r#"bogus is not a strategy token"#),
            (r#"=x"#, r#"expected key=value"#),
            (r#"auto_tune=maybe"#, r#"auto_tune must be true or false"#),
            (
                r#"socket={"wscale":3}x"#,
                r#"expected whitespace after socket JSON"#,
            ),
            (r#"adaptive={"ttl":"1h""#, r#"adaptive: unexpected EOF"#),
            (
                r#"profiles=x"#,
                r#"json: cannot unmarshal string into Go struct field desync2OptionsJSON.profiles of type []option.Desync2Profile"#,
            ),
            (r#"preset="a"x"#, r#"expected space after quoted value"#),
            (r#"tag=x"#, r#"tag is not a strategy token"#),
            (
                r#"{"socket":{"syndata":"quic_google2"}}"#,
                r#"syndata exceeds 1200 bytes"#,
            ),
            (
                r#"{"socket":{"syndata":"reasm_data"}}"#,
                r#"syndata requires a fixed blob"#,
            ),
            (
                r#"{"adaptive":{"ttl":"8d"}}"#,
                r#"adaptive limits out of bounds"#,
            ),
            (
                r#"{"adaptive":{"candidates":["stun-padding"]}}"#,
                r#"adaptive candidate "stun-padding" is UDP-only; use adaptive.programs for UDP profiles"#,
            ),
            (
                r#"{"adaptive":{"candidates":["auto"]}}"#,
                r#"invalid adaptive candidate "auto""#,
            ),
        ];
        for (input, want) in cases {
            assert_eq!(super::check(input).unwrap_err(), *want, "input {input}");
        }
    }

    #[test]
    fn check_normalises_to_the_reference_output() {
        let cases: &[(&str, &str)] = &[
            (
                r#""#,
                "b6bf0c2c4464df5093ed58e404977f6588ec3aa1bdf5acf0f58fc1afbc9426b0",
            ),
            (
                r#"{}"#,
                "b6bf0c2c4464df5093ed58e404977f6588ec3aa1bdf5acf0f58fc1afbc9426b0",
            ),
            (
                r#"{"preset":"auto"}"#,
                "d74310042eec279baf6a4e2a846953e84d9c063f5277006e9c998baad9c11ba8",
            ),
            (
                r#"{"preset":"none"}"#,
                "ac5764c1183f30be89b07af8be87aa819340d4a60a382226df1c11e14c3d7f52",
            ),
            (
                r#"{"preset":"split"}"#,
                "f9adc7e84c1cec2d1ad89371bb1026004385bf8df32d64c94470d9a3b7b396cd",
            ),
            (
                r#"{"preset":"flowseal-general"}"#,
                "2468be119de9549fd9f1818945856e4e13335c3ac1ad8fb5817eeaeb3185c00e",
            ),
            (
                r#"{"auto_tune":false}"#,
                "3ea1070bba27692a945ac37d9cf8e8030f72eb678df945c9cf4712267a4ade88",
            ),
            (
                r#"{"preset":"split","auto_tune":true}"#,
                "170a79e44aa2b01f6236e83a1f736b2c460d4713e173a89727eb90abad47b638",
            ),
            (
                r#"{"adaptive":{"ttl":"1h","timeout":"5s","max_buffer":4096,"network_id":"home"}}"#,
                "e3e24cd42ebf38f1c3b81ed9b909411864f39e2795d704807e13e13f4dbfdec1",
            ),
            (
                r#"{"adaptive":{"candidates":["split","flowseal-general"]}}"#,
                "a57e417c4887281aa15c70e4933c60a4e6dd7fdb69f702a424491fffc802936e",
            ),
            (
                r#"{"profiles":[]}"#,
                "c15ff76fb2b81d59ca5ddf5a845c9287bb3236be55d242458e411dd330c25081",
            ),
            (
                r#"{"profiles":[{"network":"tcp","stages":[{"kind":"split","pos":"1,midsld"}]}]}"#,
                "407d1e53ce96ba3cc1bc18dd3534cc6f34b98eaabf061e4720d245ec8efe80fd",
            ),
            (
                r#"{"profiles":[{"network":"tcp","stages":[{"kind":"split","pos":"sni+2,host-1,midsld,sniext,endhost,extlen"}]}]}"#,
                "f0f26b0e0813ef74dba1183a3522050a82da8863355d74246b31abbe08d73355",
            ),
            (
                r#"{"profiles":[{"network":"udp","out_range":"1:3","stages":[{"kind":"fake","blob":"quic_google","repeats":6}]}]}"#,
                "4b6afb409ec2356cf162b86bab7644b9d2b3901fbfda5bf2dfe70099774f3966",
            ),
            (
                r#"{"profiles":[{"network":"udp","stages":[{"kind":"udplen","increment":2}]}]}"#,
                "a056b26194f6d84d2983b751dcf02078d3e983cd220662b3c9db3610780e5a01",
            ),
            (
                r#"{"socket":{"syndata":"tls_google","syn_ttl":3}}"#,
                "88c97f47b4ece264c6074564376a4e68f9c041fd47132417af66bf0f7a2167c9",
            ),
            (
                r#"{"socket":{"observe_ttl":true}}"#,
                "ea588a5f88c687119dc1976752770626bff515776df786276840ff8177530997",
            ),
            (
                r#"{"profiles":[{"network":"tcp","stages":[{"kind":"fake","blob":"tls_google","ip_autottl":"-1,3-64"}]}]}"#,
                "092f8be4f56a75ecfb8ab3745eba7aee7a63781cd524b61646dffa16d07eaa15",
            ),
            (
                r#"{"profiles":[{"network":"tcp","stages":[{"kind":"multisplit","pos":"1","seqovl":10,"seqovl_pattern":"tls_google"}]}]}"#,
                "2f6d73fe5736fa31d7f3cd73c7e8772051b2db9be478606486cc7facc7736f62",
            ),
            (
                r#"{"adaptive":{"Max_Attempts":0}}"#,
                "b6bf0c2c4464df5093ed58e404977f6588ec3aa1bdf5acf0f58fc1afbc9426b0",
            ),
            (
                r#"{"adaptive":{"candidates":[]}}"#,
                "fd20d46fe23515f5e7d90629345639884a35358e83d45dd1945478663144c486",
            ),
            (
                r#"{"adaptive":{"programs":[{"profiles":[]}]}}"#,
                "1469b3a57cd205086ab4c9624620a476e10013fdb06f61d9120568cffed96e07",
            ),
            (
                r#"{"adaptive":{"udp":false,"relearn":true,"network_id":"a<b&c"}}"#,
                "efbb4a7dde72b6787eaf61aedbe6d2c50e60a647c47daf5539bcb56c6b7beafa",
            ),
            (
                r#"{"profiles":[{"Network":"tcp","stages":[{"kind":"split","pos":"1"}]}]}"#,
                "7cf73e8aa88cd71d9aa178128fca6b838ad6e0d6c58c4958392cfd83c6a90df8",
            ),
            (
                r#"{"profiles":[{"network":"tcp","stages":[{"kind":"fake","blob":"base64:AAAA"}]}]}"#,
                "09df600d4800e181f787315b302ccb6fd77207d32e58616e38d2f682ee11e21a",
            ),
            (
                r#"{"profiles":[{"network":"tcp","stages":[{"kind":"fake","blob":"hex:00ff"}]}]}"#,
                "4a24f0b3c787a44c1e4e5fbd51712366726db96e97febc87683053b895ef9065",
            ),
            (
                r#"{"profiles":[{"network":"tcp","stages":[{"kind":"tcpseg","pos":"0,100"}]}]}"#,
                "2e983c730b84aa2b8a53b06f11c6cd6836995048952180431df83d72e9b9acfe",
            ),
            (
                r#"{"profiles":[{"network":"tcp","stages":[{"kind":"tlsrec","pos":"1"},{"kind":"oob","pos":"2"}]}]}"#,
                "017aa128d709956254942333fef93dcbce36a284339a65a52848884f95c53d45",
            ),
            (
                r#"{"profiles":[{"network":"tcp","ports":["+443"],"stages":[{"kind":"split","pos":"1"}]}]}"#,
                "8eb426a320018a1e694dbbd9b701413457ff1c40e3ff736308d7fe7d98729850",
            ),
            (
                r#"{"preset":"tlsrec","profiles":[]}"#,
                "f9a9d44a49bf3668b452adfbd652767d4c5128e4c989c4f81431aaa400888d7b",
            ),
            (
                r#"{"preset":"auto","preset":"split"}"#,
                "f9adc7e84c1cec2d1ad89371bb1026004385bf8df32d64c94470d9a3b7b396cd",
            ),
            (
                r#"preset=split"#,
                "f9adc7e84c1cec2d1ad89371bb1026004385bf8df32d64c94470d9a3b7b396cd",
            ),
            (
                r#"preset=split auto_tune=false"#,
                "f9adc7e84c1cec2d1ad89371bb1026004385bf8df32d64c94470d9a3b7b396cd",
            ),
            (
                r#"socket={"wscale":3} preset=none"#,
                "94ff6eae77d3260154ded377f4d36c46c575812f0899a0b3748162764a827ee2",
            ),
            (
                r#"profiles=[]"#,
                "c15ff76fb2b81d59ca5ddf5a845c9287bb3236be55d242458e411dd330c25081",
            ),
            (
                r#"preset="flowseal-general""#,
                "2468be119de9549fd9f1818945856e4e13335c3ac1ad8fb5817eeaeb3185c00e",
            ),
            (
                r#"{"socket":{"wsize":65535}}"#,
                "c86a7f5ad1d99d5661c07991a874cd6af91aa74429cfa9c9507f06e599d96f35",
            ),
            (
                r#"{"socket":{"wscale":0}}"#,
                "47184a720b08bc226e640b003c8361e21e4d2b46901549b11b8c25b012266611",
            ),
            (
                r#"{"adaptive":{"verify_bytes":2000,"max_buffer":512,"max_entries":16,"ttl":"1m","timeout":"1s"}}"#,
                "93a63dc1c1812d84e02a3aa54aba5a48edc0cafd6dc7bbc3e858ebd4d11ece2d",
            ),
            (
                r#"{"adaptive":{"candidates":["none","split"]}}"#,
                "12beafa531c0a0f1166372e8afebf42982f5b5083bd10a2fabfe36966aed61a0",
            ),
        ];
        for (input, want) in cases {
            assert_eq!(sha(&super::check(input).unwrap()), *want, "input {input}");
        }
    }
}
