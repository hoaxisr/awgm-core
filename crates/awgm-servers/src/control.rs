use std::collections::HashMap;
use std::io;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::Result;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncBufRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use crate::guard::{ClientStatsSnapshot, ServerClientGuard};
use crate::util::{
    cancel_or_timeout, is_http_token, parse_ascii_u64, read_bounded_line, strip_http_line_ending,
};

const MAX_CTRL_LINE_BYTES: usize = 2048;
const MAX_CTRL_HEADERS: usize = 8 * 1024;
const MAX_CTRL_HEADER_COUNT: usize = 64;
const MAX_CTRL_BODY: usize = 64 * 1024;
const MAX_CTRL_CONNS: usize = 64;
const CTRL_IO_TIMEOUT: Duration = Duration::from_secs(5);
const ACCEPT_ERR_BACKOFF: Duration = Duration::from_millis(50);

#[derive(Debug, Serialize)]
pub struct ServersHealthResponse {
    pub status: &'static str,
    pub engine: &'static str,
    pub version: &'static str,
    pub pid: u32,
    pub servers: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct ServersStatsResponse {
    pub servers: HashMap<String, Vec<ClientStatsSnapshot>>,
}

#[derive(Debug, Deserialize)]
pub struct KickClientRequest {
    pub server: String,
    pub client_id: String,
    #[serde(default)]
    pub reset_counters: bool,
    #[serde(default)]
    pub block: Option<bool>,
}

#[derive(Debug, Serialize)]
struct ErrorResponse {
    error: String,
}

pub type ReloadCallback = Arc<dyn Fn() -> Result<()> + Send + Sync>;
pub type ClientIdCanonicalizer = Arc<dyn Fn(&str) -> Result<String> + Send + Sync>;

struct RegisteredGuard {
    guard: Arc<ServerClientGuard>,
    canonicalizer: Option<ClientIdCanonicalizer>,
}

#[derive(Debug)]
enum CtrlHeadError {
    BadRequest,
    UnsupportedTransferEncoding,
}

/// Authenticated loopback HTTP control API for `awg-manager`
/// (`/v1/servers/health`, `/v1/servers/stats`, `/v1/servers/kick`, `/v1/servers/reload`).
pub struct ServersControlApi {
    token: Arc<RwLock<String>>,
    guards: HashMap<String, RegisteredGuard>,
    reload_cb: Option<ReloadCallback>,
    reload_mu: Arc<tokio::sync::Mutex<()>>,
    conn_sem: Arc<Semaphore>,
}

impl ServersControlApi {
    pub fn new(token: String) -> Self {
        Self {
            token: Arc::new(RwLock::new(token)),
            guards: HashMap::new(),
            reload_cb: None,
            reload_mu: Arc::new(tokio::sync::Mutex::new(())),
            conn_sem: Arc::new(Semaphore::new(MAX_CTRL_CONNS)),
        }
    }

    pub fn register_guard(&mut self, name: impl Into<String>, guard: Arc<ServerClientGuard>) {
        self.guards.insert(
            name.into(),
            RegisteredGuard {
                guard,
                canonicalizer: None,
            },
        );
    }

    pub fn register_guard_with_canonicalizer(
        &mut self,
        name: impl Into<String>,
        guard: Arc<ServerClientGuard>,
        canonicalizer: ClientIdCanonicalizer,
    ) {
        self.guards.insert(
            name.into(),
            RegisteredGuard {
                guard,
                canonicalizer: Some(canonicalizer),
            },
        );
    }

    pub fn set_reload_callback(&mut self, cb: ReloadCallback) {
        self.reload_cb = Some(cb);
    }

    /// Share the async reload/block serialization mutex with external reload triggers (e.g. `SIGHUP`).
    pub fn set_reload_lock(&mut self, mu: Arc<tokio::sync::Mutex<()>>) {
        self.reload_mu = mu;
    }

    /// Returns a weak-cycle-free handle for updating the control API auth token on hot-reload.
    pub fn token_handle(&self) -> Arc<RwLock<String>> {
        Arc::clone(&self.token)
    }

    pub fn health_snapshot(&self) -> ServersHealthResponse {
        let mut servers: Vec<String> = self.guards.keys().cloned().collect();
        servers.sort();
        ServersHealthResponse {
            status: "ok",
            engine: "awgm-core",
            version: env!("CARGO_PKG_VERSION"),
            pid: std::process::id(),
            servers,
        }
    }

    pub fn snapshot_all(&self) -> ServersStatsResponse {
        let mut servers = HashMap::with_capacity(self.guards.len());
        for (name, reg) in &self.guards {
            servers.insert(name.clone(), reg.guard.snapshot_stats());
        }
        ServersStatsResponse { servers }
    }

    fn verify_token(&self, provided: Option<&str>) -> bool {
        let Some(p) = provided else {
            return false;
        };
        let current = self.token.read().unwrap_or_else(|e| e.into_inner());
        if current.is_empty() {
            return false;
        }
        let a = current.as_bytes();
        let b = p.as_bytes();
        a.len() == b.len() && bool::from(a.ct_eq(b))
    }

    pub async fn serve_listener(
        self: &Arc<Self>,
        listener: TcpListener,
        shutdown: CancellationToken,
    ) -> Result<()> {
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => return Ok(()),
                res = listener.accept() => match res {
                    Ok((stream, _)) => {
                        let Ok(permit) = self.conn_sem.clone().try_acquire_owned() else {
                            drop(stream);
                            continue;
                        };
                        let _ = stream.set_nodelay(true);
                        let api = Arc::clone(self);
                        let conn_shutdown = shutdown.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let _ = api.handle_conn(stream, conn_shutdown).await;
                        });
                    }
                    Err(_) => {
                        tokio::select! {
                            _ = shutdown.cancelled() => return Ok(()),
                            _ = tokio::time::sleep(ACCEPT_ERR_BACKOFF) => {}
                        }
                    }
                }
            }
        }
    }

    async fn handle_conn(&self, stream: TcpStream, shutdown: CancellationToken) -> Result<()> {
        let mut reader = BufReader::with_capacity(4096, stream);
        let (method, path, headers, content_len) = match tokio::select! {
            biased;
            _ = shutdown.cancelled() => return Ok(()),
            res = timeout(CTRL_IO_TIMEOUT, read_ctrl_head(&mut reader)) => res,
        } {
            Ok(Ok(v)) => v,
            Ok(Err(CtrlHeadError::UnsupportedTransferEncoding)) => {
                let mut s = reader.into_inner();
                let _ = cancel_or_timeout(
                    CTRL_IO_TIMEOUT,
                    &shutdown,
                    write_json(
                        &mut s,
                        501,
                        "Not Implemented",
                        r#"{"error":"transfer-encoding not supported"}"#,
                    ),
                )
                .await;
                return Ok(());
            }
            Ok(Err(CtrlHeadError::BadRequest)) => {
                let mut s = reader.into_inner();
                let _ = cancel_or_timeout(
                    CTRL_IO_TIMEOUT,
                    &shutdown,
                    write_json(&mut s, 400, "Bad Request", r#"{"error":"bad request"}"#),
                )
                .await;
                return Ok(());
            }
            Err(_) => return Ok(()),
        };

        let provided_token = headers
            .get("x-awgm-token")
            .or_else(|| headers.get("x-awgm-reload-token"))
            .map(String::as_str);

        if path == "/v1/servers/health" && method == "GET" {
            let mut s = reader.into_inner();
            let is_loopback_listener = s.local_addr().map_or(true, |a| is_loopback_ip(a.ip()));
            if is_loopback_listener && !is_safe_loopback_health_request(&headers) {
                let _ = cancel_or_timeout(
                    CTRL_IO_TIMEOUT,
                    &shutdown,
                    write_json(&mut s, 403, "Forbidden", r#"{"error":"forbidden"}"#),
                )
                .await;
                return Ok(());
            }
            let body = serde_json::to_string(&self.health_snapshot())?;
            let _ = cancel_or_timeout(
                CTRL_IO_TIMEOUT,
                &shutdown,
                write_json(&mut s, 200, "OK", &body),
            )
            .await;
            return Ok(());
        }

        if !self.verify_token(provided_token) {
            let mut s = reader.into_inner();
            let _ = cancel_or_timeout(
                CTRL_IO_TIMEOUT,
                &shutdown,
                write_json(&mut s, 401, "Unauthorized", r#"{"error":"unauthorized"}"#),
            )
            .await;
            return Ok(());
        }

        match (method.as_str(), path.as_str()) {
            ("GET", "/v1/servers/stats") => {
                let body = serde_json::to_string(&self.snapshot_all())?;
                let mut s = reader.into_inner();
                let _ = cancel_or_timeout(
                    CTRL_IO_TIMEOUT,
                    &shutdown,
                    write_json(&mut s, 200, "OK", &body),
                )
                .await;
                Ok(())
            }
            ("POST", "/v1/servers/kick") => {
                if content_len > MAX_CTRL_BODY {
                    let mut s = reader.into_inner();
                    let _ = cancel_or_timeout(
                        CTRL_IO_TIMEOUT,
                        &shutdown,
                        write_json(
                            &mut s,
                            413,
                            "Payload Too Large",
                            r#"{"error":"body too large"}"#,
                        ),
                    )
                    .await;
                    return Ok(());
                }
                let mut body = vec![0u8; content_len];
                if !matches!(
                    cancel_or_timeout(CTRL_IO_TIMEOUT, &shutdown, async {
                        reader.read_exact(&mut body).await?;
                        Ok(())
                    })
                    .await,
                    Some(Ok(()))
                ) {
                    return Ok(());
                }
                let req: KickClientRequest = match serde_json::from_slice(&body) {
                    Ok(r) => r,
                    Err(_) => {
                        let mut s = reader.into_inner();
                        let _ = cancel_or_timeout(
                            CTRL_IO_TIMEOUT,
                            &shutdown,
                            write_json(&mut s, 400, "Bad Request", r#"{"error":"invalid json"}"#),
                        )
                        .await;
                        return Ok(());
                    }
                };
                let mut s = reader.into_inner();
                let Some(reg) = self.guards.get(&req.server) else {
                    let _ = cancel_or_timeout(
                        CTRL_IO_TIMEOUT,
                        &shutdown,
                        write_json(&mut s, 404, "Not Found", r#"{"error":"unknown server"}"#),
                    )
                    .await;
                    return Ok(());
                };
                let trimmed_id = req.client_id.trim();
                if trimmed_id.is_empty() {
                    let _ = cancel_or_timeout(
                        CTRL_IO_TIMEOUT,
                        &shutdown,
                        write_json(
                            &mut s,
                            400,
                            "Bad Request",
                            r#"{"error":"client_id must not be empty"}"#,
                        ),
                    )
                    .await;
                    return Ok(());
                }
                let canonical_id = match &reg.canonicalizer {
                    Some(canon) => match canon(trimmed_id) {
                        Ok(id) => id,
                        Err(e) => {
                            let body = serde_json::to_string(&ErrorResponse {
                                error: format!("{e:#}"),
                            })
                            .unwrap_or_else(|_| r#"{"error":"invalid client_id"}"#.to_string());
                            let _ = cancel_or_timeout(
                                CTRL_IO_TIMEOUT,
                                &shutdown,
                                write_json(&mut s, 400, "Bad Request", &body),
                            )
                            .await;
                            return Ok(());
                        }
                    },
                    None => trimmed_id.to_string(),
                };
                let guard = &reg.guard;
                match req.block {
                    Some(blocked) => {
                        // Serialize block mutations with concurrent config reloads so an in-flight
                        // reload cannot overwrite an acknowledged block with stale on-disk state.
                        let block_guard = match tokio::select! {
                            biased;
                            _ = shutdown.cancelled() => return Ok(()),
                            res = timeout(CTRL_IO_TIMEOUT, self.reload_mu.clone().lock_owned()) => res,
                        } {
                            Ok(g) => g,
                            Err(_) => {
                                let _ = cancel_or_timeout(
                                    CTRL_IO_TIMEOUT,
                                    &shutdown,
                                    write_json(
                                        &mut s,
                                        504,
                                        "Gateway Timeout",
                                        r#"{"error":"reload lock timeout"}"#,
                                    ),
                                )
                                .await;
                                return Ok(());
                            }
                        };
                        guard.set_client_blocked(&canonical_id, blocked);
                        if req.reset_counters {
                            guard.reset_client_counters(&canonical_id);
                        }
                        drop(block_guard);
                    }
                    None => {
                        guard.kick_client(&canonical_id, req.reset_counters);
                    }
                }
                let _ = cancel_or_timeout(
                    CTRL_IO_TIMEOUT,
                    &shutdown,
                    write_json(&mut s, 200, "OK", r#"{"ok":true}"#),
                )
                .await;
                Ok(())
            }
            ("POST", "/v1/servers/reload") => {
                if content_len > MAX_CTRL_BODY {
                    let mut s = reader.into_inner();
                    let _ = cancel_or_timeout(
                        CTRL_IO_TIMEOUT,
                        &shutdown,
                        write_json(
                            &mut s,
                            413,
                            "Payload Too Large",
                            r#"{"error":"body too large"}"#,
                        ),
                    )
                    .await;
                    return Ok(());
                }
                if content_len > 0 {
                    let mut drain = vec![0u8; content_len];
                    if !matches!(
                        cancel_or_timeout(CTRL_IO_TIMEOUT, &shutdown, async {
                            reader.read_exact(&mut drain).await?;
                            Ok(())
                        })
                        .await,
                        Some(Ok(()))
                    ) {
                        return Ok(());
                    }
                }
                let mut s = reader.into_inner();
                let Some(cb) = self.reload_cb.as_ref().map(Arc::clone) else {
                    let _ = cancel_or_timeout(
                        CTRL_IO_TIMEOUT,
                        &shutdown,
                        write_json(
                            &mut s,
                            501,
                            "Not Implemented",
                            r#"{"error":"reload not configured"}"#,
                        ),
                    )
                    .await;
                    return Ok(());
                };
                // Move the owned reload lock INTO `spawn_blocking` so:
                // 1) It is released immediately when `cb()` returns (before `write_json` client I/O).
                // 2) If timeout fires while `cb()` is still running, retries cannot pile up extra threads.
                let reload_guard = match tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => return Ok(()),
                    res = timeout(CTRL_IO_TIMEOUT, self.reload_mu.clone().lock_owned()) => res,
                } {
                    Ok(g) => g,
                    Err(_) => {
                        let _ = cancel_or_timeout(
                            CTRL_IO_TIMEOUT,
                            &shutdown,
                            write_json(
                                &mut s,
                                504,
                                "Gateway Timeout",
                                r#"{"error":"reload timeout"}"#,
                            ),
                        )
                        .await;
                        return Ok(());
                    }
                };
                let reload_res = tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => return Ok(()),
                    res = timeout(
                        CTRL_IO_TIMEOUT,
                        tokio::task::spawn_blocking(move || {
                            let _guard = reload_guard;
                            cb()
                        }),
                    ) => res,
                };
                match reload_res {
                    Ok(Ok(Ok(()))) => {
                        let _ = cancel_or_timeout(
                            CTRL_IO_TIMEOUT,
                            &shutdown,
                            write_json(&mut s, 200, "OK", r#"{"ok":true}"#),
                        )
                        .await;
                    }
                    Ok(Ok(Err(e))) => {
                        let body = serde_json::to_string(&ErrorResponse {
                            error: format!("{e:#}"),
                        })
                        .unwrap_or_else(|_| r#"{"error":"reload failed"}"#.to_string());
                        let _ = cancel_or_timeout(
                            CTRL_IO_TIMEOUT,
                            &shutdown,
                            write_json(&mut s, 400, "Bad Request", &body),
                        )
                        .await;
                    }
                    Ok(Err(_)) => {
                        let _ = cancel_or_timeout(
                            CTRL_IO_TIMEOUT,
                            &shutdown,
                            write_json(
                                &mut s,
                                500,
                                "Internal Server Error",
                                r#"{"error":"reload task failed"}"#,
                            ),
                        )
                        .await;
                    }
                    Err(_) => {
                        let _ = cancel_or_timeout(
                            CTRL_IO_TIMEOUT,
                            &shutdown,
                            write_json(
                                &mut s,
                                504,
                                "Gateway Timeout",
                                r#"{"error":"reload timeout"}"#,
                            ),
                        )
                        .await;
                    }
                }
                Ok(())
            }
            _ => {
                let mut s = reader.into_inner();
                let _ = cancel_or_timeout(
                    CTRL_IO_TIMEOUT,
                    &shutdown,
                    write_json(&mut s, 404, "Not Found", r#"{"error":"not found"}"#),
                )
                .await;
                Ok(())
            }
        }
    }
}

async fn read_ctrl_head<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> std::result::Result<(String, String, HashMap<String, String>, usize), CtrlHeadError> {
    let mut total = 0usize;
    let first = read_bounded_line(reader, MAX_CTRL_LINE_BYTES)
        .await
        .map_err(|_| CtrlHeadError::BadRequest)?
        .ok_or(CtrlHeadError::BadRequest)?;
    total += first.len();
    let first_clean = strip_http_line_ending(&first, false).ok_or(CtrlHeadError::BadRequest)?;
    let first_str = std::str::from_utf8(first_clean).map_err(|_| CtrlHeadError::BadRequest)?;

    let mut parts = first_str.split(' ');
    let method = parts
        .next()
        .filter(|m| is_http_token(m))
        .ok_or(CtrlHeadError::BadRequest)?
        .to_string();
    let target = parts
        .next()
        .filter(|t| t.starts_with('/') && !t.bytes().any(|b| b <= 0x20 || b == 0x7f))
        .ok_or(CtrlHeadError::BadRequest)?
        .split('?')
        .next()
        .unwrap_or("")
        .to_string();
    let _version = parts
        .next()
        .filter(|v| *v == "HTTP/1.1" || *v == "HTTP/1.0")
        .ok_or(CtrlHeadError::BadRequest)?;
    if parts.next().is_some() {
        return Err(CtrlHeadError::BadRequest);
    }

    let mut headers = HashMap::new();
    let mut header_count = 0usize;
    let mut content_len: Option<usize> = None;

    loop {
        let budget = MAX_CTRL_HEADERS
            .saturating_sub(total)
            .min(MAX_CTRL_LINE_BYTES);
        if budget == 0 {
            return Err(CtrlHeadError::BadRequest);
        }
        let line = read_bounded_line(reader, budget)
            .await
            .map_err(|_| CtrlHeadError::BadRequest)?
            .ok_or(CtrlHeadError::BadRequest)?;
        total += line.len();
        let clean = strip_http_line_ending(&line, false).ok_or(CtrlHeadError::BadRequest)?;
        if clean.is_empty() {
            break;
        }
        header_count += 1;
        if header_count > MAX_CTRL_HEADER_COUNT {
            return Err(CtrlHeadError::BadRequest);
        }
        let line_str = std::str::from_utf8(clean).map_err(|_| CtrlHeadError::BadRequest)?;
        let Some((name, raw_val)) = line_str.split_once(':') else {
            return Err(CtrlHeadError::BadRequest);
        };
        if !is_http_token(name) {
            return Err(CtrlHeadError::BadRequest);
        }
        let val = raw_val.trim_matches([' ', '\t']);
        if val.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            return Err(CtrlHeadError::BadRequest);
        }

        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(CtrlHeadError::UnsupportedTransferEncoding);
        }
        if name.eq_ignore_ascii_case("content-length") {
            if content_len.is_some() {
                return Err(CtrlHeadError::BadRequest);
            }
            let parsed_u64 = parse_ascii_u64(val).ok_or(CtrlHeadError::BadRequest)?;
            let parsed = usize::try_from(parsed_u64).map_err(|_| CtrlHeadError::BadRequest)?;
            content_len = Some(parsed);
        } else if name.eq_ignore_ascii_case("host") {
            if headers.contains_key("host") {
                return Err(CtrlHeadError::BadRequest);
            }
            headers.insert("host".to_string(), val.to_string());
        } else if name.eq_ignore_ascii_case("origin") {
            headers.insert("origin".to_string(), val.to_string());
        } else if name.eq_ignore_ascii_case("sec-fetch-site") {
            if headers.contains_key("sec-fetch-site") {
                return Err(CtrlHeadError::BadRequest);
            }
            headers.insert("sec-fetch-site".to_string(), val.to_string());
        } else if name.eq_ignore_ascii_case("x-awgm-token") {
            headers.insert("x-awgm-token".to_string(), val.to_string());
        } else if name.eq_ignore_ascii_case("x-awgm-reload-token") {
            headers.insert("x-awgm-reload-token".to_string(), val.to_string());
        }
    }

    Ok((method, target, headers, content_len.unwrap_or(0)))
}

fn is_loopback_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => v4.is_loopback(),
        std::net::IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map_or(v6.is_loopback(), |v4| v4.is_loopback()),
    }
}

fn is_loopback_host_header(raw: &str) -> bool {
    let h = raw.trim();
    if h.is_empty() || h.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return false;
    }
    if let Some(rest) = h.strip_prefix('[') {
        let Some((inner, after)) = rest.split_once(']') else {
            return false;
        };
        if !after.is_empty() {
            let Some(port) = after.strip_prefix(':') else {
                return false;
            };
            if !port.parse::<u16>().is_ok_and(|p| p > 0) {
                return false;
            }
        }
        return inner
            .parse::<std::net::Ipv6Addr>()
            .is_ok_and(|v6| is_loopback_ip(std::net::IpAddr::V6(v6)));
    }
    let host_only = if let Some((host, port)) = h.rsplit_once(':') {
        if !port.parse::<u16>().is_ok_and(|p| p > 0) {
            return false;
        }
        host
    } else {
        h
    };
    if host_only
        .strip_suffix('.')
        .unwrap_or(host_only)
        .eq_ignore_ascii_case("localhost")
    {
        return true;
    }
    host_only
        .parse::<std::net::Ipv4Addr>()
        .is_ok_and(|v4| v4.is_loopback())
}

fn is_safe_loopback_health_request(headers: &HashMap<String, String>) -> bool {
    if headers.contains_key("origin") {
        return false;
    }
    if let Some(sfs) = headers.get("sec-fetch-site") {
        let s = sfs.trim();
        if !s.eq_ignore_ascii_case("none") && !s.eq_ignore_ascii_case("same-origin") {
            return false;
        }
    }
    headers
        .get("host")
        .is_some_and(|h| is_loopback_host_header(h))
}

async fn write_json(s: &mut TcpStream, code: u16, reason: &str, body: &str) -> io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(resp.as_bytes()).await?;
    s.flush().await?;
    let _ = s.shutdown().await;
    // Drain already-queued request bytes (bounded, non-blocking) so close() does not send TCP RST.
    let mut drain = [0u8; 2048];
    for _ in 0..8 {
        match s.try_read(&mut drain) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::{ClientSpec, ConnKind, DEFAULT_EVICT_COOLDOWN};

    async fn send_raw_http(addr: std::net::SocketAddr, raw: &str) -> String {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(raw.as_bytes()).await.unwrap();
        s.flush().await.unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        out
    }

    #[tokio::test]
    async fn control_api_auth_stats_kick_and_strict_http_validation() {
        let vless_guard = ServerClientGuard::new(DEFAULT_EVICT_COOLDOWN);
        vless_guard.sync_clients(&[ClientSpec {
            id: "11111111-1111-1111-1111-111111111111".to_string(),
            max_ips: 2,
        }]);
        let lease = vless_guard
            .acquire(
                "11111111-1111-1111-1111-111111111111",
                "1.2.3.4",
                ConnKind::Direct,
            )
            .unwrap();
        lease.add_traffic(1024, 2048);

        let mut api = ServersControlApi::new("secret-token-xyz".to_string());
        api.register_guard("vless", Arc::clone(&vless_guard));
        let api = Arc::new(api);

        let lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = lis.local_addr().unwrap();
        let shutdown = CancellationToken::new();
        let api_run = Arc::clone(&api);
        let sd = shutdown.clone();
        tokio::spawn(async move {
            let _ = api_run.serve_listener(lis, sd).await;
        });

        // Unauthenticated -> 401
        let unauth = send_raw_http(
            addr,
            "GET /v1/servers/stats HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        )
        .await;
        assert!(unauth.starts_with("HTTP/1.1 401 Unauthorized"));

        // Duplicate Content-Length -> 400
        let dup_cl = send_raw_http(
            addr,
            "POST /v1/servers/kick HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Awgm-Token: secret-token-xyz\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
        )
        .await;
        assert!(
            dup_cl.starts_with("HTTP/1.1 400 Bad Request"),
            "got: {dup_cl}"
        );

        // Leading '+' Content-Length -> 400
        let plus_cl = send_raw_http(
            addr,
            "POST /v1/servers/kick HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Awgm-Token: secret-token-xyz\r\nContent-Length: +2\r\n\r\n{}",
        )
        .await;
        assert!(
            plus_cl.starts_with("HTTP/1.1 400 Bad Request"),
            "got: {plus_cl}"
        );

        // Header name with whitespace -> 400
        let bad_hdr = send_raw_http(
            addr,
            "GET /v1/servers/stats HTTP/1.1\r\nHost : 127.0.0.1\r\n\r\n",
        )
        .await;
        assert!(
            bad_hdr.starts_with("HTTP/1.1 400 Bad Request"),
            "got: {bad_hdr}"
        );

        // Transfer-Encoding: chunked -> 501 Not Implemented
        let chunked = send_raw_http(
            addr,
            "POST /v1/servers/kick HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Awgm-Token: secret-token-xyz\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        )
        .await;
        assert!(
            chunked.starts_with("HTTP/1.1 501 Not Implemented"),
            "got: {chunked}"
        );

        // Oversized single header line (no newline) -> 400 immediately without unbounded allocation
        let giant = format!(
            "GET /v1/servers/stats HTTP/1.1\r\nX-Big: {}",
            "A".repeat(4096)
        );
        let giant_resp = send_raw_http(addr, &giant).await;
        assert!(
            giant_resp.starts_with("HTTP/1.1 400 Bad Request"),
            "got: {giant_resp}"
        );

        // Authenticated stats -> 200 with client bytes
        let ok = send_raw_http(
            addr,
            "GET /v1/servers/stats HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Awgm-Token: secret-token-xyz\r\n\r\n",
        )
        .await;
        assert!(ok.starts_with("HTTP/1.1 200 OK"), "got: {ok}");
        assert!(ok.contains("\"up_bytes\":1024"));
        assert!(ok.contains("\"down_bytes\":2048"));

        // Kick client via POST /v1/servers/kick
        let kick_body = r#"{"server":"vless","client_id":"11111111-1111-1111-1111-111111111111","reset_counters":true}"#;
        let kick_req = format!(
            "POST /v1/servers/kick HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Awgm-Token: secret-token-xyz\r\nContent-Length: {}\r\n\r\n{}",
            kick_body.len(),
            kick_body
        );
        let kick_resp = send_raw_http(addr, &kick_req).await;
        assert!(kick_resp.starts_with("HTTP/1.1 200 OK"), "got: {kick_resp}");
        assert!(lease.cancel_token().is_cancelled());

        let snap = &vless_guard.snapshot_stats()[0];
        assert_eq!(snap.up_bytes, 0);
        assert_eq!(snap.down_bytes, 0);

        // Health endpoint reports pid, version, engine, and registered servers without auth
        let health = send_raw_http(
            addr,
            "GET /v1/servers/health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        )
        .await;
        assert!(health.starts_with("HTTP/1.1 200 OK"), "got: {health}");
        assert!(health.contains("\"engine\":\"awgm-core\""));
        assert!(health.contains(&format!("\"pid\":{}", std::process::id())));
        assert!(health.contains("\"servers\":[\"vless\"]"));

        // Block and unblock via POST /v1/servers/kick
        let block_body =
            r#"{"server":"vless","client_id":"11111111-1111-1111-1111-111111111111","block":true}"#;
        let block_resp = send_raw_http(
            addr,
            &format!(
                "POST /v1/servers/kick HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Awgm-Token: secret-token-xyz\r\nContent-Length: {}\r\n\r\n{}",
                block_body.len(),
                block_body
            ),
        )
        .await;
        assert!(
            block_resp.starts_with("HTTP/1.1 200 OK"),
            "got: {block_resp}"
        );
        assert!(vless_guard.snapshot_stats()[0].blocked);

        let unblock_body = r#"{"server":"vless","client_id":"11111111-1111-1111-1111-111111111111","block":false}"#;
        let unblock_resp = send_raw_http(
            addr,
            &format!(
                "POST /v1/servers/kick HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Awgm-Token: secret-token-xyz\r\nContent-Length: {}\r\n\r\n{}",
                unblock_body.len(),
                unblock_body
            ),
        )
        .await;
        assert!(
            unblock_resp.starts_with("HTTP/1.1 200 OK"),
            "got: {unblock_resp}"
        );
        assert!(!vless_guard.snapshot_stats()[0].blocked);

        // Empty/whitespace client_id rejected with 400
        let empty_id_body = r#"{"server":"vless","client_id":"   ","block":true}"#;
        let empty_id_resp = send_raw_http(
            addr,
            &format!(
                "POST /v1/servers/kick HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Awgm-Token: secret-token-xyz\r\nContent-Length: {}\r\n\r\n{}",
                empty_id_body.len(),
                empty_id_body
            ),
        )
        .await;
        assert!(
            empty_id_resp.starts_with("HTTP/1.1 400 Bad Request"),
            "got: {empty_id_resp}"
        );

        // Reload without callback -> 501
        let no_reload = send_raw_http(
            addr,
            "POST /v1/servers/reload HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Awgm-Token: secret-token-xyz\r\nContent-Length: 0\r\n\r\n",
        )
        .await;
        assert!(
            no_reload.starts_with("HTTP/1.1 501 Not Implemented"),
            "got: {no_reload}"
        );

        shutdown.cancel();

        // Reload with callback -> 200 on Ok, 400 on Err
        let reload_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let reload_calls_cb = Arc::clone(&reload_calls);
        let mut api2 = ServersControlApi::new("tok2".to_string());
        api2.set_reload_callback(Arc::new(move || {
            let n = reload_calls_cb.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if n == 0 {
                Ok(())
            } else {
                anyhow::bail!("bad config on second reload")
            }
        }));
        let api2 = Arc::new(api2);
        let lis2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = lis2.local_addr().unwrap();
        let sd2 = CancellationToken::new();
        let api2_run = Arc::clone(&api2);
        let sd2_run = sd2.clone();
        tokio::spawn(async move {
            let _ = api2_run.serve_listener(lis2, sd2_run).await;
        });

        let ok_reload = send_raw_http(
            addr2,
            "POST /v1/servers/reload HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Awgm-Reload-Token: tok2\r\nContent-Length: 2\r\n\r\n{}",
        )
        .await;
        assert!(ok_reload.starts_with("HTTP/1.1 200 OK"), "got: {ok_reload}");

        let bad_reload = send_raw_http(
            addr2,
            "POST /v1/servers/reload HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Awgm-Token: tok2\r\nContent-Length: 0\r\n\r\n",
        )
        .await;
        assert!(
            bad_reload.starts_with("HTTP/1.1 400 Bad Request"),
            "got: {bad_reload}"
        );
        assert!(bad_reload.contains("bad config on second reload"));
        assert_eq!(reload_calls.load(std::sync::atomic::Ordering::SeqCst), 2);

        // Unauthenticated loopback /v1/servers/health must reject DNS-rebinding Host,
        // cross-origin Origin, cross-site Sec-Fetch-Site, and duplicate Host headers.
        for bad_req in [
            "GET /v1/servers/health HTTP/1.1\r\nHost: attacker.example:9090\r\n\r\n",
            "GET /v1/servers/health HTTP/1.1\r\nHost: [localhost]:9090\r\n\r\n",
            "GET /v1/servers/health HTTP/1.1\r\nHost: [127.0.0.1]:9090\r\n\r\n",
            "GET /v1/servers/health HTTP/1.1\r\nHost: 127.0.0.1:0\r\n\r\n",
            "GET /v1/servers/health HTTP/1.1\r\nHost: 127.0.0.1:99999\r\n\r\n",
            "GET /v1/servers/health HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://evil.example\r\n\r\n",
            "GET /v1/servers/health HTTP/1.1\r\nHost: 127.0.0.1\r\nSec-Fetch-Site: cross-site\r\n\r\n",
            "GET /v1/servers/health HTTP/1.1\r\n\r\n",
        ] {
            let r = send_raw_http(addr2, bad_req).await;
            assert!(
                r.starts_with("HTTP/1.1 403 Forbidden"),
                "expected 403 for {bad_req:?}, got: {r}"
            );
        }
        for ok_req in [
            "GET /v1/servers/health HTTP/1.1\r\nHost: [::ffff:127.0.0.1]:9090\r\n\r\n",
            "GET /v1/servers/health HTTP/1.1\r\nHost: localhost.:9090\r\n\r\n",
        ] {
            let r = send_raw_http(addr2, ok_req).await;
            assert!(
                r.starts_with("HTTP/1.1 200 OK"),
                "expected 200 for {ok_req:?}, got: {r}"
            );
        }
        for dup_req in [
            "GET /v1/servers/health HTTP/1.1\r\nHost: 127.0.0.1\r\nHost: 127.0.0.1\r\n\r\n",
            "GET /v1/servers/health HTTP/1.1\r\nHost: 127.0.0.1\r\nSec-Fetch-Site: cross-site\r\nSec-Fetch-Site: none\r\n\r\n",
        ] {
            let dup = send_raw_http(addr2, dup_req).await;
            assert!(
                dup.starts_with("HTTP/1.1 400 Bad Request"),
                "duplicate Host/Sec-Fetch-Site must return 400, got: {dup}"
            );
        }
        assert!(is_loopback_ip("::ffff:127.0.0.1".parse().unwrap()));

        sd2.cancel();
    }
}
