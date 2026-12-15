use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MemoryBytes(pub u64);

impl MemoryBytes {
    fn parse(v: &Value) -> Result<Self, String> {
        if let Some(n) = v.as_u64() {
            return Ok(Self(n));
        }
        let Some(s) = v.as_str() else {
            return Err(format!("invalid memory size: {v}"));
        };
        let unit_at = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(0);
        if unit_at == 0 {
            return Err(format!("invalid format: {s}"));
        }
        let value: u64 = s[..unit_at]
            .parse()
            .map_err(|e| format!("parse {}: {e}", &s[..unit_at]))?;
        let unit = s[unit_at..].trim().to_ascii_lowercase();
        let mul: u64 = match unit.as_str() {
            "b" => 1,
            "k" | "kb" => 1 << 10,
            "m" | "mb" => 1 << 20,
            "g" | "gb" => 1 << 30,
            "t" | "tb" => 1 << 40,
            "p" | "pb" => 1 << 50,
            "e" | "eb" => 1 << 60,
            _ => return Err(format!("unsupported unit: {}", &s[unit_at..])),
        };
        let bytes = value
            .checked_mul(mul)
            .ok_or_else(|| format!("memory size overflow: {s}"))?;
        Ok(Self(bytes))
    }
}

impl<'de> Deserialize<'de> for MemoryBytes {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Self::parse(&Value::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

impl Serialize for MemoryBytes {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(j: &str) -> Result<u64, String> {
        serde_json::from_str::<MemoryBytes>(j)
            .map(|m| m.0)
            .map_err(|e| e.to_string())
    }

    #[test]
    fn plain_integer_is_bytes() {
        assert_eq!(parse("8388608"), Ok(8_388_608));
    }

    #[test]
    fn units_are_binary_and_case_insensitive() {
        assert_eq!(parse(r#""8MB""#), Ok(8 << 20));
        assert_eq!(parse(r#""20m""#), Ok(20 << 20));
        assert_eq!(parse(r#""512 KiB""#).unwrap_err(), "unsupported unit:  KiB");
        assert_eq!(parse(r#""1g""#), Ok(1 << 30));
        assert_eq!(parse(r#""64b""#), Ok(64));
        assert_eq!(parse(r#""3 kb""#), Ok(3 << 10));
    }

    #[test]
    fn digit_only_or_unitless_strings_are_invalid_format() {
        assert_eq!(parse(r#""1024""#).unwrap_err(), "invalid format: 1024");
        assert_eq!(parse(r#""MB""#).unwrap_err(), "invalid format: MB");
        assert_eq!(parse(r#""""#).unwrap_err(), "invalid format: ");
    }

    #[test]
    fn negative_and_overflowing_sizes_are_rejected() {
        assert!(parse("-1").is_err());
        assert!(parse(r#""99999999999999999999eb""#).is_err());
        assert!(parse(r#""16EB""#).is_err());
    }
}
