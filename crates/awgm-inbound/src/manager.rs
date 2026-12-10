use std::sync::Arc;

use anyhow::Result;
use tokio::task::JoinHandle;

use awgm_proto::config::InboundConfig;

use crate::http_proxy::run_http_or_mixed_inbound;
use crate::redirect::run_redirect_inbound;
use crate::relay::InboundRuntime;
use crate::socks::run_socks_inbound;
use crate::tproxy::run_tproxy_inbound;
use crate::tun::run_tun_inbound;

pub fn start_inbounds(
    inbounds: &[InboundConfig],
    rt: Arc<InboundRuntime>,
) -> Result<Vec<JoinHandle<()>>> {
    let mut handles = Vec::with_capacity(inbounds.len());
    for ib in inbounds {
        let cfg = ib.clone();
        let rt_c = Arc::clone(&rt);
        let tag = cfg.tag.clone();
        let kind = cfg.inbound_type.clone();
        let h = tokio::spawn(async move {
            let res = match cfg.inbound_type.as_str() {
                "socks" | "socks5" => run_socks_inbound(cfg, rt_c).await,
                "http" => run_http_or_mixed_inbound(cfg, rt_c, false).await,
                "mixed" => run_http_or_mixed_inbound(cfg, rt_c, true).await,
                "redirect" => run_redirect_inbound(cfg, rt_c).await,
                "tproxy" => run_tproxy_inbound(cfg, rt_c).await,
                "tun" => run_tun_inbound(cfg, rt_c).await,
                other => Err(anyhow::anyhow!("unsupported inbound type '{other}'")),
            };
            if let Err(e) = res {
                log::error!("inbound '{}' ({}) stopped with error: {e:#}", tag, kind);
            }
        });
        handles.push(h);
    }
    Ok(handles)
}
