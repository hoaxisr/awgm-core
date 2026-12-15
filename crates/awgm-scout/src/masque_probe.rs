use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinSet;
use tokio::time::{Instant as TokioInstant, sleep_until, timeout};
use tokio_util::sync::CancellationToken;

use awgm_outbound::direct::DialOptions;
use awgm_outbound::masque::MasqueOutbound;
use awgm_proto::config::EndpointConfig;
use awgm_proto::{Outbound, TargetAddr};

use crate::ScoutExitCode;
use crate::config::{
    MASQUE_DEFAULT_H3_ENDPOINT, MASQUE_DEFAULT_PORT, MASQUE_DEFAULT_SNI, MasqueCandidate,
    MasqueConfig, MasqueTransport, ScoutConfig,
};
use crate::crypto::zeroize_string;
use crate::events::{ScoutEvent, ScoutEventWriter};
use crate::netpkt::{RBUF_SIZE, TraceFields, parse_cf_trace_http};
use crate::wg_probe::validate_socket_options;

fn build_masque_outbound(
    mcfg: &MasqueConfig,
    cand: &MasqueCandidate,
    idx: usize,
    dial_opts: DialOptions,
) -> Result<MasqueOutbound> {
    let (transport_str, masque_mode) = match cand.transport {
        MasqueTransport::H3 => ("h3", None),
        MasqueTransport::H2 => ("h2", None),
        MasqueTransport::H3L4 => ("h3", Some("l4".to_string())),
    };
    let mut ep_cfg = EndpointConfig {
        endpoint_type: "masque".to_string(),
        tag: format!("scout-masque-{idx}"),
        transport: Some(transport_str.to_string()),
        masque_mode,
        server: Some(cand.endpoint.clone()),
        server_port: Some(cand.port),
        sni: Some(cand.sni.clone()),
        ipv4: Some(mcfg.ipv4.to_string()),
        mtu: Some(mcfg.mtu),
        private_key: mcfg.private_key.clone(),
        endpoint_pub_key: mcfg.endpoint_pub_key.clone(),
        ipv6: mcfg.ipv6.clone(),
        connect_uri: mcfg.connect_uri.clone(),
        ..Default::default()
    };
    let ob_res = MasqueOutbound::from_endpoint(&ep_cfg, dial_opts);
    if let Some(pk) = ep_cfg.private_key.take() {
        zeroize_string(pk);
    }
    ob_res
}

struct MasqueProbeCtx {
    ping_ip: std::net::Ipv4Addr,
    probe_trace: bool,
    trace_ip: std::net::Ipv4Addr,
    trace_req: Vec<u8>,
    probe_tg: bool,
    tg_ip: std::net::Ipv4Addr,
    exclude_colos: Vec<String>,
    allowed_countries: Vec<String>,
    max_rtt_ms: u64,
    require_trace: bool,
    require_tg: bool,
    timeout_ms: u64,
}

impl MasqueProbeCtx {
    fn from_config(cfg: &ScoutConfig) -> Self {
        let trace_req = format!(
            "GET /cdn-cgi/trace HTTP/1.1\r\nHost: {}\r\nUser-Agent: awgm-warpscout\r\nConnection: close\r\n\r\n",
            cfg.trace_host
        )
        .into_bytes();
        Self {
            ping_ip: cfg.ping_ip,
            probe_trace: cfg.probe_trace,
            trace_ip: cfg.trace_ip,
            trace_req,
            probe_tg: cfg.probe_tg,
            tg_ip: cfg.tg_ip,
            exclude_colos: cfg.exclude_colos.clone(),
            allowed_countries: cfg.allowed_countries.clone(),
            max_rtt_ms: cfg.max_rtt_ms,
            require_trace: cfg.require_trace,
            require_tg: cfg.require_tg,
            timeout_ms: cfg.timeout_ms,
        }
    }

    fn is_colo_excluded(&self, colo: &str) -> bool {
        let up = colo.to_ascii_uppercase();
        self.exclude_colos.iter().any(|c| c == &up)
    }

    fn is_country_allowed(&self, loc: &str) -> bool {
        if self.allowed_countries.is_empty() {
            return true;
        }
        if loc.is_empty() {
            return false;
        }
        let up = loc.to_ascii_uppercase();
        self.allowed_countries.iter().any(|c| c == &up)
    }

    fn evaluate(
        &self,
        connected: bool,
        ping_ms: i64,
        trace_ok: bool,
        trace: &TraceFields,
        tg_ok: bool,
    ) -> Option<&'static str> {
        if !connected {
            return Some("no_ping");
        }
        if self.probe_trace && !trace_ok && self.require_trace {
            return Some("no_trace");
        }
        if self.max_rtt_ms > 0 && ping_ms >= 0 && ping_ms > self.max_rtt_ms as i64 {
            return Some("rtt");
        }
        if !trace.colo.is_empty() && self.is_colo_excluded(&trace.colo) {
            return Some("colo_excluded");
        }
        if !self.allowed_countries.is_empty()
            && (trace.loc.is_empty() || !self.is_country_allowed(&trace.loc))
        {
            return Some("country");
        }
        if self.require_tg && !tg_ok {
            return Some("no_tg");
        }
        None
    }
}

enum MasqueOutcome {
    Cancelled,
    ConnectFailed {
        cand: MasqueCandidate,
        handshake_ms: i64,
    },
    Hit {
        cand: MasqueCandidate,
        handshake_ms: i64,
        ping_ms: i64,
        trace: TraceFields,
        tg_ok: bool,
    },
    Reject {
        cand: MasqueCandidate,
        reason: &'static str,
        handshake_ms: i64,
        ping_ms: i64,
        trace: TraceFields,
    },
}

async fn read_bounded_http<R: AsyncRead + Unpin>(
    stream: &mut R,
    out: &mut Vec<u8>,
    limit: usize,
) -> std::io::Result<()> {
    let mut chunk = vec![0u8; 1024];
    while out.len() < limit {
        let max_read = (limit - out.len()).min(chunk.len());
        let n = stream.read(&mut chunk[..max_read]).await?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&chunk[..n]);
        if let Some(parsed) = parse_cf_trace_http(out)
            && parsed.has_all()
        {
            break;
        }
    }
    Ok(())
}

async fn probe_single_masque(
    outbound: MasqueOutbound,
    cand: MasqueCandidate,
    ctx: Arc<MasqueProbeCtx>,
    cancel: CancellationToken,
) -> MasqueOutcome {
    let dial_timeout = Duration::from_millis(ctx.timeout_ms);
    let t0 = Instant::now();

    let mut trace = TraceFields::default();
    let mut trace_ok = false;
    let handshake_ms: i64;

    let ping_ms: i64 = if ctx.probe_trace {
        let target = TargetAddr::Ip(SocketAddr::new(IpAddr::V4(ctx.trace_ip), 80));
        let dial_res = tokio::select! {
            biased;
            _ = cancel.cancelled() => return MasqueOutcome::Cancelled,
            r = timeout(dial_timeout, outbound.dial_tcp(&target)) => r,
        };
        handshake_ms = t0.elapsed().as_millis() as i64;
        let Ok(Ok(mut stream)) = dial_res else {
            return MasqueOutcome::ConnectFailed { cand, handshake_ms };
        };

        let t_http = Instant::now();
        let mut raw = Vec::with_capacity(RBUF_SIZE.min(2048));
        let io_res = tokio::select! {
            biased;
            _ = cancel.cancelled() => return MasqueOutcome::Cancelled,
            r = timeout(dial_timeout, async {
                stream.write_all(&ctx.trace_req).await?;
                stream.flush().await?;
                read_bounded_http(&mut stream, &mut raw, RBUF_SIZE).await
            }) => r,
        };
        if !raw.is_empty()
            && let Some(parsed) = parse_cf_trace_http(&raw)
        {
            trace_ok = !parsed.colo.is_empty();
            trace = parsed;
        }
        if matches!(io_res, Ok(Ok(()))) || trace_ok {
            t_http.elapsed().as_millis() as i64
        } else if ctx.require_trace {
            -1
        } else {
            handshake_ms
        }
    } else {
        let target = TargetAddr::Ip(SocketAddr::new(IpAddr::V4(ctx.ping_ip), 443));
        let dial_res = tokio::select! {
            biased;
            _ = cancel.cancelled() => return MasqueOutcome::Cancelled,
            r = timeout(dial_timeout, outbound.dial_tcp(&target)) => r,
        };
        handshake_ms = t0.elapsed().as_millis() as i64;
        let Ok(Ok(_stream)) = dial_res else {
            return MasqueOutcome::ConnectFailed { cand, handshake_ms };
        };
        handshake_ms
    };

    // Fast-fail before running optional Telegram DC probe.
    if let Some(reason) = ctx.evaluate(true, ping_ms, trace_ok, &trace, true) {
        return MasqueOutcome::Reject {
            cand,
            reason,
            handshake_ms,
            ping_ms,
            trace,
        };
    }

    let mut tg_ok = false;
    if ctx.probe_tg {
        let tg_target = TargetAddr::Ip(SocketAddr::new(IpAddr::V4(ctx.tg_ip), 443));
        let tg_timeout = Duration::from_millis(ctx.timeout_ms.min(3500));
        let tg_res = tokio::select! {
            biased;
            _ = cancel.cancelled() => return MasqueOutcome::Cancelled,
            r = timeout(tg_timeout, outbound.dial_tcp(&tg_target)) => r,
        };
        tg_ok = matches!(tg_res, Ok(Ok(_)));
    }

    if let Some(reason) = ctx.evaluate(true, ping_ms, trace_ok, &trace, tg_ok) {
        return MasqueOutcome::Reject {
            cand,
            reason,
            handshake_ms,
            ping_ms,
            trace,
        };
    }

    MasqueOutcome::Hit {
        cand,
        handshake_ms,
        ping_ms,
        trace,
        tg_ok,
    }
}

/// Run the native in-process MASQUE H3/H2 scanner using `awgm-outbound::masque::MasqueOutbound`.
pub async fn run_masque_scan(
    cfg: &ScoutConfig,
    writer: &ScoutEventWriter,
    cancel: CancellationToken,
) -> ScoutExitCode {
    let Some(mcfg) = cfg.masque.as_ref() else {
        if writer.emit_error("missing masque config").is_err() {
            return ScoutExitCode::StdoutErr;
        }
        return ScoutExitCode::ConfigErr;
    };

    let dial_opts = DialOptions {
        routing_mark: (cfg.fwmark != 0).then_some(cfg.fwmark),
        bind_interface: (!cfg.ifname.is_empty()).then(|| cfg.ifname.clone()),
        connect_timeout: Duration::from_millis(cfg.timeout_ms),
        ..Default::default()
    };

    // Validate shared MASQUE credentials / SPKI pin / URI / IPv6 once up-front before emitting
    // `start`, then instantiate per-candidate `MasqueOutbound`s lazily so at most `concurrency`
    // outbounds reside in memory on 128 MiB routers.
    let probe_check_cand = mcfg.candidates.first().cloned().unwrap_or(MasqueCandidate {
        transport: MasqueTransport::H3,
        endpoint: MASQUE_DEFAULT_H3_ENDPOINT.to_string(),
        port: MASQUE_DEFAULT_PORT,
        sni: MASQUE_DEFAULT_SNI.to_string(),
        label: None,
    });
    if let Err(e) = build_masque_outbound(mcfg, &probe_check_cand, 0, dial_opts.clone()) {
        if writer.emit_error(&e.to_string()).is_err() {
            return ScoutExitCode::StdoutErr;
        }
        return ScoutExitCode::ConfigErr;
    }

    if let Err(msg) = validate_socket_options(&cfg.ifname, cfg.fwmark) {
        if writer.emit_error(&msg).is_err() {
            return ScoutExitCode::StdoutErr;
        }
        return ScoutExitCode::RuntimeErr;
    }

    if cancel.is_cancelled() {
        return ScoutExitCode::Ok;
    }

    let total = mcfg.candidates.len() as u64;
    if writer.emit_start(total).is_err() {
        return ScoutExitCode::StdoutErr;
    }

    let ctx = Arc::new(MasqueProbeCtx::from_config(cfg));
    let scan_cancel = cancel.child_token();
    let t0 = Instant::now();
    let deadline_at = if cfg.deadline_ms > 0 {
        Some(TokioInstant::now() + Duration::from_millis(cfg.deadline_ms))
    } else {
        None
    };

    let mut next_idx: usize = 0;
    let mut join_set: JoinSet<MasqueOutcome> = JoinSet::new();
    let mut scanned: u64 = 0;
    let mut hits: u64 = 0;
    let mut last_done_reported: u64 = u64::MAX;
    let mut last_progress: Option<Instant> = None;
    let mut aborted = false;
    let mut stdout_err = false;

    loop {
        if cancel.is_cancelled() {
            aborted = true;
            break;
        }
        if let Some(dl) = deadline_at
            && TokioInstant::now() >= dl
        {
            break;
        }
        if hits >= cfg.max_hits as u64 {
            break;
        }

        while join_set.len() < cfg.concurrency && next_idx < mcfg.candidates.len() {
            let idx = next_idx;
            next_idx += 1;
            let cand = mcfg.candidates[idx].clone();
            let outbound = match build_masque_outbound(mcfg, &cand, idx, dial_opts.clone()) {
                Ok(o) => o,
                Err(_) => {
                    scanned += 1;
                    if cfg.emit_rejects {
                        let ep_s = cand.endpoint_with_port();
                        if writer
                            .emit(&ScoutEvent::Reject {
                                endpoint: &ep_s,
                                reason: "socket_error",
                                colo: "",
                                loc: "",
                                ping_ms: -1,
                                handshake_ms: 0,
                                label: cand.label.as_deref(),
                                transport: Some(cand.transport.as_str()),
                                sni: Some(&cand.sni),
                            })
                            .is_err()
                        {
                            stdout_err = true;
                            break;
                        }
                    }
                    continue;
                }
            };
            let c_ctx = Arc::clone(&ctx);
            let c_cancel = scan_cancel.child_token();
            join_set
                .spawn(async move { probe_single_masque(outbound, cand, c_ctx, c_cancel).await });
        }

        if stdout_err {
            break;
        }
        if join_set.is_empty() && next_idx >= mcfg.candidates.len() {
            break;
        }

        let now_t = TokioInstant::now();
        let mut wake = now_t + Duration::from_millis(200);
        if let Some(dl) = deadline_at
            && dl < wake
        {
            wake = dl;
        }

        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                aborted = true;
                break;
            }
            res = join_set.join_next() => {
                if let Some(Ok(outcome)) = res {
                    match outcome {
                        MasqueOutcome::Cancelled => {}
                        MasqueOutcome::ConnectFailed { cand, handshake_ms } => {
                            scanned += 1;
                            if cfg.emit_rejects {
                                let ep_s = cand.endpoint_with_port();
                                if writer.emit(&ScoutEvent::Reject {
                                    endpoint: &ep_s,
                                    reason: "no_ping",
                                    colo: "",
                                    loc: "",
                                    ping_ms: -1,
                                    handshake_ms,
                                    label: cand.label.as_deref(),
                                    transport: Some(cand.transport.as_str()),
                                    sni: Some(&cand.sni),
                                }).is_err() {
                                    stdout_err = true;
                                    break;
                                }
                            }
                        }
                        MasqueOutcome::Hit { cand, handshake_ms, ping_ms, trace, tg_ok } => {
                            scanned += 1;
                            if hits < cfg.max_hits as u64 {
                                hits += 1;
                                let ep_s = cand.endpoint_with_port();
                                if writer.emit(&ScoutEvent::Hit {
                                    endpoint: &ep_s,
                                    handshake_ms,
                                    ping_ms,
                                    colo: &trace.colo,
                                    loc: &trace.loc,
                                    warp: &trace.warp,
                                    tg_ok,
                                    label: cand.label.as_deref(),
                                    transport: Some(cand.transport.as_str()),
                                    sni: Some(&cand.sni),
                                }).is_err() {
                                    stdout_err = true;
                                    break;
                                }
                            }
                        }
                        MasqueOutcome::Reject { cand, reason, handshake_ms, ping_ms, trace } => {
                            scanned += 1;
                            if cfg.emit_rejects {
                                let ep_s = cand.endpoint_with_port();
                                if writer.emit(&ScoutEvent::Reject {
                                    endpoint: &ep_s,
                                    reason,
                                    colo: &trace.colo,
                                    loc: &trace.loc,
                                    ping_ms,
                                    handshake_ms,
                                    label: cand.label.as_deref(),
                                    transport: Some(cand.transport.as_str()),
                                    sni: Some(&cand.sni),
                                }).is_err() {
                                    stdout_err = true;
                                    break;
                                }
                            }
                        }
                    }
                }
            }
            _ = sleep_until(wake) => {}
        }

        if scanned != last_done_reported
            && last_progress.is_none_or(|t| t.elapsed() >= Duration::from_millis(200))
        {
            if writer.emit_progress(scanned, total, hits).is_err() {
                stdout_err = true;
                break;
            }
            last_done_reported = scanned;
            last_progress = Some(Instant::now());
        }
    }

    scan_cancel.cancel();
    while join_set.join_next().await.is_some() {}

    if stdout_err {
        return ScoutExitCode::StdoutErr;
    }
    let elapsed_ms = t0.elapsed().as_millis() as u64;
    if writer
        .emit_done(scanned, hits, elapsed_ms, aborted)
        .is_err()
    {
        return ScoutExitCode::StdoutErr;
    }
    ScoutExitCode::Ok
}

#[cfg(test)]
mod tests {
    use std::io::{self, Write};
    use std::sync::Mutex;

    use super::*;
    use crate::config::parse_config_bytes;

    struct SharedSink(Arc<Mutex<Vec<u8>>>);
    impl Write for SharedSink {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn masque_invalid_private_key_returns_config_err_before_start() {
        let cfg = parse_config_bytes(
            br#"{
                "mode": "masque",
                "masque": {
                    "private_key": "not-a-valid-ec-p256-key",
                    "candidates": [{"transport": "h3", "endpoint": "162.159.198.1", "port": 443, "sni": "consumer-masque.cloudflareclient.com"}]
                }
            }"#,
        )
        .unwrap();
        let buf = Arc::new(Mutex::new(Vec::new()));
        let writer = ScoutEventWriter::new(Box::new(SharedSink(Arc::clone(&buf))));
        let code = run_masque_scan(&cfg, &writer, CancellationToken::new()).await;
        assert_eq!(code, ScoutExitCode::ConfigErr);
        let text = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
        let ev: serde_json::Value = serde_json::from_str(text.trim()).unwrap();
        assert_eq!(ev["type"], "error");
    }

    #[test]
    fn masque_builds_valid_h3_and_h2_outbounds_without_keys() {
        let cfg = parse_config_bytes(
            br#"{
                "mode": "masque",
                "masque": {
                    "candidates": [
                        {"transport": "http3", "endpoint": "162.159.198.1", "port": 443, "sni": "consumer-masque.cloudflareclient.com", "label": "h3-cf"},
                        {"transport": "http2", "endpoint": "162.159.198.2", "port": 443, "sni": "yandex.ru", "label": "h2-ya"}
                    ]
                }
            }"#,
        )
        .unwrap();
        let mcfg = cfg.masque.as_ref().unwrap();
        let ob0 =
            build_masque_outbound(mcfg, &mcfg.candidates[0], 0, DialOptions::default()).unwrap();
        assert_eq!(ob0.kind(), "MASQUE-H3");

        let ob1 =
            build_masque_outbound(mcfg, &mcfg.candidates[1], 1, DialOptions::default()).unwrap();
        assert_eq!(ob1.kind(), "MASQUE-H2");
    }

    #[test]
    fn masque_evaluate_prefers_no_trace_over_rtt_on_http_timeout() {
        let cfg = parse_config_bytes(
            br#"{
                "mode": "masque",
                "max_rtt_ms": 500,
                "probe_trace": true,
                "require_trace": true
            }"#,
        )
        .unwrap();
        let ctx = MasqueProbeCtx::from_config(&cfg);
        assert_eq!(
            ctx.evaluate(true, -1, false, &TraceFields::default(), true),
            Some("no_trace")
        );
        assert_eq!(
            ctx.evaluate(true, 6000, false, &TraceFields::default(), true),
            Some("no_trace")
        );
        assert_eq!(
            ctx.evaluate(
                true,
                600,
                true,
                &TraceFields {
                    colo: "FRA".into(),
                    loc: "DE".into(),
                    warp: "on".into()
                },
                true
            ),
            Some("rtt")
        );
    }

    #[tokio::test]
    async fn read_bounded_http_retains_partial_bytes_on_trailing_rst() {
        use std::pin::Pin;
        use std::task::{Context, Poll};

        struct PartialThenRst {
            payload: &'static [u8],
            sent: bool,
        }
        impl AsyncRead for PartialThenRst {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                if !self.sent {
                    self.sent = true;
                    buf.put_slice(self.payload);
                    Poll::Ready(Ok(()))
                } else {
                    Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "simulated RST",
                    )))
                }
            }
        }

        let mut reader = PartialThenRst {
            payload: b"HTTP/1.1 200 OK\r\n\r\ncolo=FRA\nloc=DE\n",
            sent: false,
        };
        let mut raw = Vec::new();
        assert!(
            read_bounded_http(&mut reader, &mut raw, RBUF_SIZE)
                .await
                .is_err()
        );
        let parsed = parse_cf_trace_http(&raw).unwrap();
        assert_eq!(parsed.colo, "FRA");
        assert_eq!(parsed.loc, "DE");
    }

    struct FailingSink;
    impl Write for FailingSink {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
        }
    }

    #[tokio::test]
    async fn run_masque_scan_empty_candidates_and_stdout_err() {
        let cfg = parse_config_bytes(br#"{"mode":"masque","masque":{"candidates":[]}}"#).unwrap();

        let broken_writer = ScoutEventWriter::new(Box::new(FailingSink));
        assert_eq!(
            run_masque_scan(&cfg, &broken_writer, CancellationToken::new()).await,
            ScoutExitCode::StdoutErr
        );

        let buf = Arc::new(Mutex::new(Vec::new()));
        let writer = ScoutEventWriter::new(Box::new(SharedSink(Arc::clone(&buf))));
        assert_eq!(
            run_masque_scan(&cfg, &writer, CancellationToken::new()).await,
            ScoutExitCode::Ok
        );
        let raw = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
        let events: Vec<serde_json::Value> = raw
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["type"], "start");
        assert_eq!(events[0]["total"], 0);
        assert_eq!(events[1]["type"], "done");
        assert_eq!(events[1]["scanned"], 0);
        assert_eq!(events[1]["hits"], 0);
        assert_eq!(events[1]["aborted"], false);
    }

    #[tokio::test]
    async fn run_masque_scan_cancellation_sets_aborted_true_and_excludes_in_flight() {
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = silent.local_addr().unwrap().port();
        let cfg = parse_config_bytes(
            format!(
                r#"{{
                    "mode": "masque",
                    "timeout_ms": 5000,
                    "masque": {{
                        "candidates": [
                            {{"transport": "h3", "endpoint": "127.0.0.1", "port": {port}, "sni": "consumer-masque.cloudflareclient.com"}}
                        ]
                    }}
                }}"#
            )
            .as_bytes(),
        )
        .unwrap();

        let buf = Arc::new(Mutex::new(Vec::new()));
        let writer = ScoutEventWriter::new(Box::new(SharedSink(Arc::clone(&buf))));
        let cancel = CancellationToken::new();
        let cancel_bg = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(60)).await;
            cancel_bg.cancel();
        });

        assert_eq!(
            run_masque_scan(&cfg, &writer, cancel).await,
            ScoutExitCode::Ok
        );
        drop(silent);

        let raw = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
        let events: Vec<serde_json::Value> = raw
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(events.first().unwrap()["type"], "start");
        assert_eq!(events.first().unwrap()["total"], 1);
        let done = events.last().unwrap();
        assert_eq!(done["type"], "done");
        assert_eq!(done["aborted"], true);
        assert_eq!(done["scanned"], 0);
    }
}
