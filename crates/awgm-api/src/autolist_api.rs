use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use awgm_outbound::OutboundRegistry;
use awgm_router::{
    AutolistClearResult, AutolistEngine, AutolistEntryView, AutolistIpEntryView, AutolistSnapshot,
    normalize_and_validate_domain,
};

#[derive(Debug, Deserialize)]
pub struct AutolistAddRequest {
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub ip: Option<IpAddr>,
    #[serde(default, alias = "ttl")]
    pub ttl_secs: Option<u64>,
    #[serde(default)]
    pub outbound: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct AutolistAddResponse {
    pub added: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry: Option<AutolistEntryView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip_entry: Option<AutolistIpEntryView>,
}

#[derive(Debug, Serialize)]
pub struct AutolistRemoveResponse {
    pub removed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip: Option<IpAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct AutolistClearResponse {
    pub cleared: bool,
    pub cleared_domains: usize,
    pub cleared_ips: usize,
    pub cleared_suspects: usize,
    pub cleared_cooldowns: usize,
}

impl From<AutolistClearResult> for AutolistClearResponse {
    fn from(res: AutolistClearResult) -> Self {
        Self {
            cleared: true,
            cleared_domains: res.cleared_domains,
            cleared_ips: res.cleared_ips,
            cleared_suspects: res.cleared_suspects,
            cleared_cooldowns: res.cleared_cooldowns,
        }
    }
}

pub fn handle_get_autolist(engine: &AutolistEngine) -> AutolistSnapshot {
    engine.snapshot()
}

pub fn handle_add_autolist(
    engine: &AutolistEngine,
    outbounds: &OutboundRegistry,
    raw_body: &[u8],
) -> Result<AutolistAddResponse, String> {
    let slice = raw_body
        .strip_prefix(&[0xEF, 0xBB, 0xBF])
        .unwrap_or(raw_body);
    let req: AutolistAddRequest =
        serde_json::from_slice(slice).map_err(|e| format!("invalid JSON body: {e}"))?;

    let outbound_opt = req
        .outbound
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(tag) = outbound_opt
        && outbounds.get(tag).is_none()
    {
        return Err(format!("outbound '{tag}' not found"));
    }

    match (req.domain.as_deref(), req.ip) {
        (Some(dom), None) => {
            let entry = engine
                .add_domain(dom, req.ttl_secs, outbound_opt)
                .map_err(|e| e.to_string())?;
            Ok(AutolistAddResponse {
                added: true,
                entry: Some(entry),
                ip_entry: None,
            })
        }
        (None, Some(ip)) => {
            let ip_entry = engine
                .add_ip(ip, req.ttl_secs, outbound_opt)
                .map_err(|e| e.to_string())?;
            Ok(AutolistAddResponse {
                added: true,
                entry: None,
                ip_entry: Some(ip_entry),
            })
        }
        (None, None) => Err("either 'domain' or 'ip' is required".to_string()),
        (Some(_), Some(_)) => Err("specify only one of 'domain' or 'ip'".to_string()),
    }
}

pub fn handle_delete_autolist(
    engine: &AutolistEngine,
    raw_target: &str,
) -> Result<(u16, AutolistRemoveResponse), String> {
    let trimmed = raw_target.trim();
    let parsed_ip = if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
    {
        inner.parse::<std::net::Ipv6Addr>().ok().map(IpAddr::V6)
    } else {
        trimmed.parse::<IpAddr>().ok()
    };
    if let Some(ip) = parsed_ip {
        let norm_ip = awgm_router::autolist::unwrap_v4_mapped(ip);
        let removed = engine.remove_ip(norm_ip);
        if removed {
            return Ok((
                200,
                AutolistRemoveResponse {
                    removed: true,
                    domain: None,
                    ip: Some(norm_ip),
                    message: None,
                },
            ));
        }
        return Ok((
            404,
            AutolistRemoveResponse {
                removed: false,
                domain: None,
                ip: Some(norm_ip),
                message: Some("entry not found in autolist".to_string()),
            },
        ));
    }

    let norm = normalize_and_validate_domain(trimmed).map_err(|e| e.to_string())?;
    let removed = engine.remove_domain(&norm).map_err(|e| e.to_string())?;
    if removed {
        Ok((
            200,
            AutolistRemoveResponse {
                removed: true,
                domain: Some(norm),
                ip: None,
                message: None,
            },
        ))
    } else {
        Ok((
            404,
            AutolistRemoveResponse {
                removed: false,
                domain: Some(norm),
                ip: None,
                message: Some("entry not found in autolist".to_string()),
            },
        ))
    }
}

pub fn handle_clear_autolist(engine: &AutolistEngine) -> AutolistClearResponse {
    engine.clear().into()
}
