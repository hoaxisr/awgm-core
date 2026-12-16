//! Minimal pure-Rust HTTPS (HTTP/1.1 + TLS) client routed over any `awgm_proto::Outbound`.
//!
//! Avoids pulling in `reqwest`/`hyper` and lets Proton API calls traverse `direct`,
//! `masque`, `wireguard`, `vless`, `socks5`, or `desync` outbounds transparently.

use std::collections::HashMap;
use std::io::Read as _;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use flate2::read::GzDecoder;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use awgm_proto::{OutboundRef, TargetAddr};

const MAX_RESPONSE_HEADERS: usize = 32 * 1024;
#[cfg(target_pointer_width = "32")]
const DEFAULT_MAX_RESPONSE_BODY: usize = 8 * 1024 * 1024;
#[cfg(not(target_pointer_width = "32"))]
const DEFAULT_MAX_RESPONSE_BODY: usize = 16 * 1024 * 1024;
/// Streaming decompression cap for `RawHttpResponse` (e.g., `/vpn/v2/logicals` decoded through an
/// 8 KiB `BufReader` without buffering uncompressed JSON in RAM; kept at 16 MiB even on 32-bit).
const DEFAULT_MAX_STREAM_DECOMPRESSED_BODY: usize = 16 * 1024 * 1024;

#[derive(Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for HttpResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpResponse")
            .field("status", &self.status)
            .field(
                "headers",
                &format_args!("<redacted:{}>", self.headers.len()),
            )
            .field("body", &format_args!("<redacted:{}>", self.body.len()))
            .finish()
    }
}

/// Raw HTTP response preserving optional gzip compression so large payloads (e.g. `/vpn/v2/logicals`)
/// can be stream-decoded directly without holding a full decompressed buffer in RAM.
#[derive(Clone)]
pub struct RawHttpResponse {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub raw_body: Zeroizing<Vec<u8>>,
    pub is_gzip: bool,
    pub max_decompressed_bytes: usize,
}

impl std::fmt::Debug for RawHttpResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RawHttpResponse")
            .field("status", &self.status)
            .field(
                "headers",
                &format_args!("<redacted:{}>", self.headers.len()),
            )
            .field(
                "raw_body",
                &format_args!("<redacted:{}>", self.raw_body.len()),
            )
            .field("is_gzip", &self.is_gzip)
            .field("max_decompressed_bytes", &self.max_decompressed_bytes)
            .finish()
    }
}

/// Configuration for `OutboundHttpsClient`.
#[derive(Clone)]
pub struct HttpsClientConfig {
    pub timeout: Duration,
    pub max_body_bytes: usize,
    pub max_decompressed_bytes: usize,
    pub tls_config: Arc<rustls::ClientConfig>,
    pub allow_plaintext_http: bool,
}

impl HttpsClientConfig {
    /// Builds a strict TLS 1.2/1.3 client config verified against `webpki-roots`.
    pub fn strict(timeout: Duration) -> Result<Self> {
        let tls_config =
            awgm_crypto::tls::build_tls_client_config(&["http/1.1".to_string()], false)?;
        Ok(Self {
            timeout,
            max_body_bytes: DEFAULT_MAX_RESPONSE_BODY,
            max_decompressed_bytes: DEFAULT_MAX_STREAM_DECOMPRESSED_BODY,
            tls_config,
            allow_plaintext_http: false,
        })
    }

    #[cfg(test)]
    pub(crate) fn insecure_http_for_test(timeout: Duration) -> Result<Self> {
        let mut cfg = Self::strict(timeout)?;
        cfg.allow_plaintext_http = true;
        Ok(cfg)
    }
}

/// Pure-Rust HTTP/1.1 over TLS client executing requests via an arbitrary `OutboundRef`.
#[derive(Clone)]
pub struct OutboundHttpsClient {
    outbound: OutboundRef,
    cfg: HttpsClientConfig,
}

impl OutboundHttpsClient {
    pub fn new(outbound: OutboundRef, cfg: HttpsClientConfig) -> Self {
        Self { outbound, cfg }
    }

    pub async fn request(
        &self,
        method: &str,
        base_url: &str,
        path_and_query: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> Result<HttpResponse> {
        let raw = self
            .request_raw(method, base_url, path_and_query, headers, body)
            .await?;
        let max_body = self.cfg.max_body_bytes.min(raw.max_decompressed_bytes);
        let body = if raw.is_gzip && !raw.raw_body.is_empty() {
            let mut decoder = GzDecoder::new(raw.raw_body.as_slice());
            let mut out = Zeroizing::new(Vec::with_capacity(raw.raw_body.len().min(max_body)));
            let mut chunk = Zeroizing::new(vec![0u8; 4096]);
            loop {
                let n = decoder
                    .read(&mut chunk)
                    .context("gzip decode HTTP response body")?;
                if n == 0 {
                    break;
                }
                if out.len().saturating_add(n) > max_body {
                    bail!("decompressed gzip HTTP response exceeds limit ({max_body} bytes)");
                }
                out.extend_from_slice(&chunk[..n]);
            }
            out
        } else {
            raw.raw_body
        };
        Ok(HttpResponse {
            status: raw.status,
            headers: raw.headers,
            body,
        })
    }

    pub async fn request_raw(
        &self,
        method: &str,
        base_url: &str,
        path_and_query: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> Result<RawHttpResponse> {
        if !is_http_token(method) {
            bail!("invalid HTTP request method '{method}'");
        }
        let (is_https, host, port, base_prefix) = parse_base_url(base_url)?;
        if !is_https && !self.cfg.allow_plaintext_http {
            bail!("plaintext http:// is disabled for Proton API requests");
        }
        let full_path = join_url_path(&base_prefix, path_and_query);
        if full_path.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            bail!("HTTP request path contains forbidden control or whitespace bytes");
        }
        let target = TargetAddr::from_host_port(&host, port);
        let default_port = if is_https { 443 } else { 80 };
        let host_hdr = if port == default_port {
            if host.contains(':') && !host.starts_with('[') {
                format!("[{host}]")
            } else {
                host.clone()
            }
        } else if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };

        let mut req_bytes = Zeroizing::new(Vec::with_capacity(512 + body.map_or(0, <[u8]>::len)));
        req_bytes.extend_from_slice(format!("{method} {full_path} HTTP/1.1\r\n").as_bytes());
        req_bytes.extend_from_slice(format!("Host: {host_hdr}\r\n").as_bytes());
        req_bytes.extend_from_slice(b"Accept-Encoding: gzip\r\n");
        req_bytes.extend_from_slice(b"Connection: close\r\n");
        for (k, v) in headers {
            if k.is_empty()
                || k.bytes().any(|b| b <= 0x20 || b == b':' || b == 0x7f)
                || v.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
            {
                bail!("invalid HTTP header '{k}'");
            }
            req_bytes.extend_from_slice(k.as_bytes());
            req_bytes.extend_from_slice(b": ");
            req_bytes.extend_from_slice(v.as_bytes());
            req_bytes.extend_from_slice(b"\r\n");
        }
        if let Some(payload) = body {
            req_bytes
                .extend_from_slice(format!("Content-Length: {}\r\n", payload.len()).as_bytes());
            req_bytes.extend_from_slice(b"\r\n");
            req_bytes.extend_from_slice(payload);
        } else {
            req_bytes.extend_from_slice(b"\r\n");
        }

        let max_body = self.cfg.max_body_bytes;
        let max_decompressed = self.cfg.max_decompressed_bytes;
        let fut = async {
            let mut tcp = self
                .outbound
                .dial_tcp(&target)
                .await
                .with_context(|| format!("dial {host}:{port} via '{}'", self.outbound.tag()))?;
            if is_https {
                let sni_clean = host
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .to_string();
                let sni = ServerName::try_from(sni_clean)
                    .map_err(|_| anyhow::anyhow!("invalid TLS SNI '{host}'"))?;
                let connector = TlsConnector::from(Arc::clone(&self.cfg.tls_config));
                let mut tls = connector
                    .connect(sni, tcp)
                    .await
                    .with_context(|| format!("TLS handshake to {host}:{port} failed"))?;
                tls.write_all(&req_bytes).await?;
                tls.flush().await?;
                read_raw_http_response(&mut tls, max_body, max_decompressed).await
            } else {
                tcp.write_all(&req_bytes).await?;
                tcp.flush().await?;
                read_raw_http_response(&mut tcp, max_body, max_decompressed).await
            }
        };

        tokio::time::timeout(self.cfg.timeout, fut)
            .await
            .with_context(|| format!("HTTP {method} {full_path} timed out"))?
    }
}

fn parse_base_url(raw: &str) -> Result<(bool, String, u16, String)> {
    let trimmed = raw.trim().trim_end_matches('/');
    let (is_https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        bail!("unsupported base URL scheme (expected https:// or http://): '{raw}'");
    };
    let (authority, prefix) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, String::new()),
    };
    let default_port = if is_https { 443 } else { 80 };
    if authority.is_empty()
        || authority.contains('@')
        || authority
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'\\')
    {
        bail!("invalid HTTP authority in base URL '{raw}'");
    }
    let (host, port) = awgm_proto::config::split_host_port_default(authority, default_port)?;
    if host.is_empty()
        || host
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'/' || b == b'\\' || b == b'@')
    {
        bail!("invalid HTTP host '{host}' in base URL");
    }
    Ok((is_https, host, port, prefix))
}

fn is_http_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn join_url_path(prefix: &str, path: &str) -> String {
    let p = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    if prefix.is_empty() {
        p
    } else {
        format!("{}{}", prefix.trim_end_matches('/'), p)
    }
}

async fn read_raw_http_response<R: AsyncRead + Unpin>(
    stream: &mut R,
    max_body: usize,
    max_decompressed: usize,
) -> Result<RawHttpResponse> {
    let mut raw = Zeroizing::new(Vec::with_capacity(4096));
    let mut tmp = Zeroizing::new(vec![0u8; 4096]);
    let mut scan_off = 0usize;
    let header_end = loop {
        if let Some(rel) = raw[scan_off..].windows(4).position(|w| w == b"\r\n\r\n") {
            break scan_off + rel;
        }
        if raw.len() > MAX_RESPONSE_HEADERS {
            bail!("HTTP response headers exceed {MAX_RESPONSE_HEADERS} bytes");
        }
        scan_off = raw.len().saturating_sub(3);
        let n = stream.read(&mut tmp).await.context("read HTTP headers")?;
        if n == 0 {
            bail!("unexpected EOF reading HTTP response headers");
        }
        raw.extend_from_slice(&tmp[..n]);
    };

    if header_end > MAX_RESPONSE_HEADERS {
        bail!("HTTP response headers exceed {MAX_RESPONSE_HEADERS} bytes");
    }

    let head = std::str::from_utf8(&raw[..header_end]).context("non-UTF8 HTTP response headers")?;
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| anyhow::anyhow!("empty HTTP status line"))?;
    let mut parts = status_line.split_whitespace();
    let _ver = parts
        .next()
        .filter(|v| v.starts_with("HTTP/1."))
        .ok_or_else(|| anyhow::anyhow!("malformed HTTP version in '{status_line}'"))?;
    let status: u16 = parts
        .next()
        .ok_or_else(|| anyhow::anyhow!("missing HTTP status code in '{status_line}'"))?
        .parse()
        .context("invalid HTTP status code")?;

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    if status == 204 || status == 304 {
        return Ok(RawHttpResponse {
            status,
            headers,
            raw_body: Zeroizing::new(Vec::new()),
            is_gzip: false,
            max_decompressed_bytes: max_decompressed,
        });
    }

    let mut body_buf = Zeroizing::new(raw[header_end + 4..].to_vec());
    drop(raw);
    let is_chunked = headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    let content_len = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok());

    let raw_body = if is_chunked {
        read_chunked_response_body(stream, body_buf, &mut tmp, max_body).await?
    } else if let Some(expected) = content_len {
        if expected > max_body {
            bail!("HTTP response body ({expected} bytes) exceeds limit ({max_body})");
        }
        while body_buf.len() < expected {
            let want = (expected - body_buf.len()).min(tmp.len());
            let n = stream.read(&mut tmp[..want]).await?;
            if n == 0 {
                bail!(
                    "truncated HTTP response body ({} < {expected} bytes)",
                    body_buf.len()
                );
            }
            body_buf.extend_from_slice(&tmp[..n]);
        }
        body_buf.truncate(expected);
        body_buf
    } else {
        if body_buf.len() > max_body {
            bail!("HTTP response body exceeds limit ({max_body} bytes)");
        }
        loop {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            if body_buf.len().saturating_add(n) > max_body {
                bail!("HTTP response body exceeds limit ({max_body} bytes)");
            }
            body_buf.extend_from_slice(&tmp[..n]);
        }
        body_buf
    };

    let is_gzip = headers
        .get("content-encoding")
        .is_some_and(|v| v.eq_ignore_ascii_case("gzip"));
    Ok(RawHttpResponse {
        status,
        headers,
        raw_body,
        is_gzip,
        max_decompressed_bytes: max_decompressed,
    })
}

async fn read_chunked_response_body<R: AsyncRead + Unpin>(
    stream: &mut R,
    mut raw: Zeroizing<Vec<u8>>,
    tmp: &mut [u8],
    max_body: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::new());
    let mut pos = 0usize;

    loop {
        let line_end = loop {
            if let Some(rel) = raw[pos..].windows(2).position(|w| w == b"\r\n") {
                if rel > 1024 {
                    bail!("chunked size line too long");
                }
                break pos + rel;
            }
            if raw.len() - pos > 1024 {
                bail!("chunked size line too long");
            }
            let n = stream.read(tmp).await?;
            if n == 0 {
                bail!("unexpected EOF reading chunked size line");
            }
            raw.extend_from_slice(&tmp[..n]);
        };
        let size_line = std::str::from_utf8(&raw[pos..line_end]).context("non-UTF8 chunk size")?;
        let hex_str = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_str, 16)
            .with_context(|| format!("invalid chunked hex length '{hex_str}'"))?;
        pos = line_end + 2;
        if chunk_len == 0 {
            return Ok(out);
        }
        if out.len().saturating_add(chunk_len) > max_body {
            bail!("chunked HTTP response body exceeds limit ({max_body} bytes)");
        }
        // Stream chunk payload directly into `out` as bytes arrive to avoid holding 2x chunk size
        // in RAM simultaneously on 64 MiB MIPS routers.
        let mut remaining = chunk_len;
        while remaining > 0 {
            let avail = raw.len() - pos;
            if avail > 0 {
                let take = avail.min(remaining);
                out.extend_from_slice(&raw[pos..pos + take]);
                pos += take;
                remaining -= take;
                if pos == raw.len() {
                    zeroize::Zeroize::zeroize(&mut *raw);
                    pos = 0;
                }
            } else {
                let want = remaining.min(tmp.len());
                let n = stream.read(&mut tmp[..want]).await?;
                if n == 0 {
                    bail!("unexpected EOF inside chunked response payload");
                }
                out.extend_from_slice(&tmp[..n]);
                remaining -= n;
            }
        }
        while raw.len() - pos < 2 {
            let n = stream.read(tmp).await?;
            if n == 0 {
                bail!("unexpected EOF reading CRLF after chunked payload");
            }
            raw.extend_from_slice(&tmp[..n]);
        }
        if &raw[pos..pos + 2] != b"\r\n" {
            bail!("missing CRLF after chunked payload");
        }
        pos += 2;
        if pos >= 8192 {
            let rem_len = raw.len() - pos;
            raw.copy_within(pos.., 0);
            zeroize::Zeroize::zeroize(&mut raw[rem_len..]);
            raw.truncate(rem_len);
            pos = 0;
        }
    }
}
