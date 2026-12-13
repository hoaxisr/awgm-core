use std::path::PathBuf;
use std::sync::OnceLock;

use serde_json::Value;

use super::options::{Rec, decode_stage, stage_argument, validate_chain};
use crate::v2::gojson::J;
use crate::v2::options::valid_host;

#[derive(Debug, Clone)]
pub struct Profile {
    pub number: i64,
    pub family: i64,
    pub name: String,
    pub chain: Vec<Rec>,
}

impl Profile {
    pub fn preset(&self) -> String {
        format!("zapret-{}", self.number)
    }

    pub fn json(&self) -> J {
        J::Obj(vec![
            ("number".into(), J::int(self.number)),
            ("family".into(), J::int(self.family)),
            ("name".into(), J::str(&self.name)),
            ("preset".into(), J::Str(self.preset())),
            (
                "chain".into(),
                J::Arr(self.chain.iter().map(|s| s.to_json(None, false)).collect()),
            ),
        ])
    }
}

pub const ENV: &str = "AWGM_ZAPRET_CATALOGUE";

fn path() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os(ENV) {
        return Some(p.into());
    }
    Some(
        std::env::current_exe()
            .ok()?
            .parent()?
            .join("zapret_catalogue.json"),
    )
}

pub fn profiles() -> &'static [Profile] {
    static CATALOGUE: OnceLock<Vec<Profile>> = OnceLock::new();
    CATALOGUE.get_or_init(|| {
        let Some(path) = path() else {
            return Vec::new();
        };
        let Ok(data) = std::fs::read(&path) else {
            return Vec::new();
        };
        parse(&data).unwrap_or_else(|e| {
            log::warn!("zapret catalogue {}: {e}", path.display());
            Vec::new()
        })
    })
}

pub fn zapret(name: &str) -> Option<Vec<Rec>> {
    if !name.starts_with("zapret-") {
        return None;
    }
    profiles()
        .iter()
        .find(|p| p.preset() == name)
        .map(|p| p.chain.clone())
}

fn field<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.as_object()?
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v)
}

fn int(v: &Value, key: &str) -> i64 {
    field(v, key).and_then(Value::as_i64).unwrap_or(0)
}

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    field(v, key).and_then(Value::as_str).unwrap_or("")
}

pub fn parse(data: &[u8]) -> Result<Vec<Profile>, String> {
    let root: Value = serde_json::from_slice(data).map_err(|e| e.to_string())?;
    let info = field(&root, "CatalogueInfo").unwrap_or(&Value::Null);
    let (count, families) = (int(info, "ProfileCount"), int(info, "FamilyCount"));
    let rows = field(&root, "ProfileRows")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    if count < 1 || families < 1 || rows.len() as i64 != count {
        return Err("catalogue does not match its declared profile/family counts".into());
    }
    let mut out = Vec::with_capacity(rows.len());
    for (i, row) in rows.iter().enumerate() {
        let number = int(row, "Number");
        let family = int(row, "Family");
        let name = text(row, "Name");
        let args: Vec<&str> = field(row, "Args")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let chain = compile(&args, text(row, "Init"))
            .map_err(|e| format!("invalid profile {number}: {e}"))?;
        if number != i as i64 + 1 || !(1..=families).contains(&family) || name.is_empty() {
            return Err(format!("invalid profile {number}"));
        }
        out.push(Profile {
            number,
            family,
            name: name.to_string(),
            chain,
        });
    }
    Ok(out)
}

fn initializer(init: &str) -> Option<String> {
    let host = init
        .strip_prefix("public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=")?
        .strip_suffix("'),'experimental TLS SNI failed')")?;
    (!host.is_empty() && !host.contains('\'') && valid_host(host)).then(|| format!("sni={host}"))
}

pub fn compile(args: &[&str], init: &str) -> Result<Vec<Rec>, String> {
    let initializer = if init.is_empty() {
        None
    } else {
        Some(initializer(init).ok_or_else(|| format!("unsupported initializer {init:?}"))?)
    };
    if args.len() < 2 || args[0] != "--payload=tls_client_hello" {
        return Err("expected TLS ClientHello payload selector".into());
    }
    let mut chain = Vec::new();
    let mut used = false;
    for arg in &args[1..] {
        let spec = arg
            .strip_prefix("--lua-desync=")
            .ok_or_else(|| format!("unsupported catalogue argument {arg:?}"))?;
        let mut parts = spec.split(':');
        let kind = parts.next().unwrap_or_default();
        let mut values: Vec<(String, J)> = vec![("kind".into(), J::str(kind))];
        for token in parts {
            let (key, value) = match token.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (token, None),
            };
            if !stage_argument(kind, key) || key == "kind" {
                return Err(format!("unsupported stage argument {token:?}"));
            }
            if values.iter().any(|(k, _)| k == key) {
                return Err(format!("duplicate stage argument {key:?}"));
            }
            let j = match key {
                "disorder_after" | "nofake2" | "nodrop" | "tcp_ts_up" | "tcp_md5" | "badsum" => {
                    if value.is_some() {
                        return Err(format!("{key} must be a flag"));
                    }
                    J::Bool(true)
                }
                "seqovl" | "repeats" | "tcp_seq" | "tcp_ack" | "tcp_ts" | "ip_ttl" => {
                    let n = value
                        .and_then(|v| v.parse::<i32>().ok())
                        .ok_or_else(|| format!("{key} requires an integer"))?;
                    J::int(i64::from(n))
                }
                _ => match value {
                    Some(v) if !v.is_empty() => J::str(v),
                    _ => return Err(format!("{key} requires a value")),
                },
            };
            values.push((key.to_string(), j));
        }
        if values
            .iter()
            .any(|(k, v)| k == "blob" && *v == J::str("public_tls_pattern"))
        {
            let init = initializer
                .clone()
                .ok_or("public_tls_pattern requires initializer")?;
            let mods = values
                .iter()
                .find(|(k, _)| k == "tls_mod")
                .and_then(|(_, v)| match v {
                    J::Str(s) => Some(s.clone()),
                    _ => None,
                })
                .unwrap_or_default();
            values.retain(|(k, _)| k != "blob" && k != "tls_mod");
            values.push(("blob".into(), J::str("fake_default_tls")));
            let joined = if mods.is_empty() {
                init
            } else {
                format!("{init},{mods}")
            };
            values.push(("tls_mod".into(), J::Str(joined)));
            used = true;
        }
        values.sort_by(|a, b| a.0.cmp(&b.0));
        chain.push(decode_stage(&J::Obj(values)).map_err(|e| e.to_string())?);
    }
    if initializer.is_some() && !used {
        return Err("unused catalogue initializer".into());
    }
    validate_chain(&chain)?;
    Ok(chain)
}
