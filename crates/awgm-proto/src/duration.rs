use anyhow::{Result, anyhow, bail};
use std::time::Duration;

/// Parses a Go/sing-box duration string (`"10s"`, `"1.5s"`, `"500ms"`, `"250us"`, `"24h"`, `"1m30s"`, `"5"`).
pub fn parse_go_duration_strict(raw: &str, field: &str) -> Result<Duration> {
    let mut s = raw.trim();
    if s.is_empty() {
        bail!("{field}: empty duration");
    }
    if s.starts_with('-') {
        bail!("{field}: negative duration '{raw}' is not allowed");
    }
    if let Some(stripped) = s.strip_prefix('+') {
        s = stripped;
        if s.is_empty() {
            bail!("{field}: invalid duration '{raw}'");
        }
    }
    if s.bytes().all(|b| b.is_ascii_digit()) {
        let secs: u64 = s
            .parse()
            .map_err(|_| anyhow!("{field}: duration overflow in '{raw}'"))?;
        return Ok(Duration::from_secs(secs));
    }

    let mut total_ns: u128 = 0;
    let mut rest = s;
    while !rest.is_empty() {
        let mut idx = 0usize;
        let bytes = rest.as_bytes();
        let mut int_val: u128 = 0;
        let mut saw_int = false;
        while idx < bytes.len() && bytes[idx].is_ascii_digit() {
            saw_int = true;
            int_val = int_val
                .checked_mul(10)
                .and_then(|v| v.checked_add((bytes[idx] - b'0') as u128))
                .ok_or_else(|| anyhow!("{field}: duration overflow in '{raw}'"))?;
            idx += 1;
        }
        let mut frac_val: u128 = 0;
        let mut frac_scale: u128 = 1;
        let mut saw_frac = false;
        if idx < bytes.len() && bytes[idx] == b'.' {
            idx += 1;
            let mut frac_digits = 0u32;
            while idx < bytes.len() && bytes[idx].is_ascii_digit() {
                saw_frac = true;
                if frac_digits < 9 {
                    frac_val = frac_val * 10 + (bytes[idx] - b'0') as u128;
                    frac_scale *= 10;
                    frac_digits += 1;
                }
                idx += 1;
            }
            if idx < bytes.len() && bytes[idx] == b'.' {
                bail!("{field}: invalid duration '{raw}'");
            }
        }
        if !saw_int && !saw_frac {
            bail!("{field}: invalid duration '{raw}'");
        }
        rest = &rest[idx..];
        let unit_end = rest
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(rest.len());
        let unit = &rest[..unit_end];
        rest = &rest[unit_end..];
        let unit_ns: u128 = match unit {
            "ns" => 1,
            "us" | "\u{00b5}s" | "\u{03bc}s" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60_000_000_000,
            "h" => 3_600_000_000_000,
            "d" => 86_400_000_000_000,
            other => bail!("{field}: unsupported duration unit '{other}' in '{raw}'"),
        };
        let int_ns = int_val
            .checked_mul(unit_ns)
            .ok_or_else(|| anyhow!("{field}: duration overflow in '{raw}'"))?;
        let frac_ns = if frac_scale > 1 {
            frac_val
                .checked_mul(unit_ns)
                .map(|v| v / frac_scale)
                .ok_or_else(|| anyhow!("{field}: duration overflow in '{raw}'"))?
        } else {
            0
        };
        total_ns = total_ns
            .checked_add(int_ns)
            .and_then(|v| v.checked_add(frac_ns))
            .ok_or_else(|| anyhow!("{field}: duration overflow in '{raw}'"))?;
    }
    let secs = u64::try_from(total_ns / 1_000_000_000)
        .map_err(|_| anyhow!("{field}: duration overflow in '{raw}'"))?;
    let subsec_ns = (total_ns % 1_000_000_000) as u32;
    Ok(Duration::new(secs, subsec_ns))
}
