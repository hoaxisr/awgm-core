use std::time::Duration;

use anyhow::{Result, bail};
use awgm_proto::{Outbound, TargetAddr};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::Semaphore;
use tokio::time::Instant;

static SLOT: Semaphore = Semaphore::const_new(1);

#[cfg(test)]
pub(crate) static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub const MANUAL_URL: &str = "https://speed.cloudflare.com/__down?bytes=131072";
pub const MANUAL_BYTES: u64 = 128 * 1024;
pub const MANUAL_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Debug)]
pub enum DownloadError {
    Busy,
    Failed(anyhow::Error),
}

pub async fn download(ob: &dyn Outbound, url: &str, max: u64, timeout: Duration) -> Result<i64> {
    let _slot = SLOT.acquire().await?;
    measure(ob, url, max, timeout).await
}

pub async fn try_download(
    ob: &dyn Outbound,
    url: &str,
    max: u64,
    timeout: Duration,
) -> std::result::Result<i64, DownloadError> {
    let Ok(_slot) = SLOT.try_acquire() else {
        return Err(DownloadError::Busy);
    };
    measure(ob, url, max, timeout)
        .await
        .map_err(DownloadError::Failed)
}

async fn measure(ob: &dyn Outbound, url: &str, max: u64, timeout: Duration) -> Result<i64> {
    let start = Instant::now();
    let n = tokio::time::timeout(timeout, fetch(ob, url, max))
        .await
        .map_err(|_| anyhow::anyhow!("download timed out"))??;
    Ok((n as f64 * 8.0 / start.elapsed().as_secs_f64() / 1000.0) as i64)
}

async fn fetch(ob: &dyn Outbound, url: &str, max: u64) -> Result<u64> {
    let (https, host, port, path) = crate::registry::parse_probe_url(url)?;
    let bracketed = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.clone()
    };
    let host_hdr = if port == if https { 443 } else { 80 } {
        bracketed
    } else {
        format!("{bracketed}:{port}")
    };
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: Go-http-client/1.1\r\nConnection: close\r\nAccept-Encoding: identity\r\nRange: bytes=0-{}\r\n\r\n",
        max - 1
    );
    let ok = |c: u16| c == 200 || c == 206;
    let conn = ob
        .dial_tcp(&TargetAddr::from_host_port(&host, port))
        .await?;
    let got = if https {
        let cfg = awgm_crypto::tls::build_tls_client_config(&[], false)?;
        let name = rustls::pki_types::ServerName::try_from(host.clone())?;
        let tls = tokio_rustls::TlsConnector::from(cfg)
            .connect(name, conn)
            .await?;
        read_body(tls, &req, ok, max).await?
    } else {
        read_body(conn, &req, ok, max).await?
    };
    if got < max {
        bail!("unexpected EOF");
    }
    Ok(got)
}

pub(crate) async fn read_body<S: AsyncRead + AsyncWrite + Unpin>(
    mut s: S,
    req: &str,
    accept: impl Fn(u16) -> bool,
    want: u64,
) -> Result<u64> {
    s.write_all(req.as_bytes()).await?;
    s.flush().await?;
    let mut r = BufReader::new(s);
    let head = read_head(&mut r).await?;
    if !accept(head.status) {
        bail!("HTTP status {}", head.status);
    }
    read_payload(&mut r, &head, want, |_| Ok(())).await
}

struct Head {
    status: u16,
    chunked: bool,
    length: Option<u64>,
    headers: Vec<(String, String)>,
}

impl Head {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

async fn read_head<R: AsyncBufReadExt + Unpin>(r: &mut R) -> Result<Head> {
    let mut head = Head {
        status: 0,
        chunked: false,
        length: None,
        headers: Vec::new(),
    };
    let mut size = 0usize;
    let mut line = String::new();
    loop {
        line.clear();
        match r.read_line(&mut line).await? {
            0 => bail!("unexpected EOF"),
            n => size += n,
        }
        if size > 32768 {
            bail!("response headers too large");
        }
        let l = line.trim_end();
        if head.status == 0 {
            let Some(code) = l
                .strip_prefix("HTTP/1.")
                .and_then(|v| v.get(2..5))
                .and_then(|c| c.parse().ok())
            else {
                bail!("malformed HTTP response");
            };
            head.status = code;
            continue;
        }
        if l.is_empty() {
            if (100..200).contains(&head.status) {
                head.status = 0;
                head.headers.clear();
                continue;
            }
            return Ok(head);
        }
        if let Some((k, v)) = l.split_once(':') {
            let v = v.trim();
            if k.eq_ignore_ascii_case("transfer-encoding") {
                head.chunked = v.eq_ignore_ascii_case("chunked");
            } else if k.eq_ignore_ascii_case("content-length") {
                head.length = v.parse().ok();
            }
            head.headers.push((k.trim().to_string(), v.to_string()));
        }
    }
}

async fn read_payload<R: AsyncBufReadExt + Unpin>(
    r: &mut R,
    head: &Head,
    want: u64,
    mut sink: impl FnMut(&[u8]) -> Result<()>,
) -> Result<u64> {
    let mut got = 0u64;
    let mut buf = [0u8; 8192];
    let mut line = String::new();
    if !head.chunked {
        let limit = head.length.map_or(want, |n| n.min(want));
        while got < limit {
            let take = usize::try_from((limit - got).min(buf.len() as u64)).unwrap_or(buf.len());
            match r.read(&mut buf[..take]).await? {
                0 => break,
                n => {
                    sink(&buf[..n])?;
                    got += n as u64;
                }
            }
        }
        return Ok(got);
    }
    while got < want {
        line.clear();
        r.read_line(&mut line).await?;
        let size = line.trim_end().split(';').next().unwrap_or_default();
        let Ok(mut left) = u64::from_str_radix(size.trim(), 16) else {
            bail!("malformed chunk");
        };
        if left == 0 {
            break;
        }
        while left > 0 && got < want {
            let take = usize::try_from(left.min(buf.len() as u64)).unwrap_or(buf.len());
            match r.read(&mut buf[..take]).await? {
                0 => bail!("unexpected EOF"),
                n => {
                    sink(&buf[..n])?;
                    got += n as u64;
                    left -= n as u64;
                }
            }
        }
        if left == 0 {
            line.clear();
            r.read_line(&mut line).await?;
        }
    }
    Ok(got)
}

pub struct Fetched {
    pub status: u16,
    pub etag: Option<String>,
    pub body: Vec<u8>,
}

pub async fn get(
    ob: &dyn Outbound,
    url: &str,
    if_none_match: Option<&str>,
    max: usize,
) -> Result<Fetched> {
    let mut url = url.to_string();
    for _ in 0..=10 {
        let (https, host, port, path) = crate::registry::parse_probe_url(&url)?;
        let bracketed = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        };
        let host_hdr = if port == if https { 443 } else { 80 } {
            bracketed
        } else {
            format!("{bracketed}:{port}")
        };
        let etag = if_none_match
            .map(|e| format!("If-None-Match: {e}\r\n"))
            .unwrap_or_default();
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: Go-http-client/1.1\r\n{etag}Accept-Encoding: identity\r\nConnection: close\r\n\r\n"
        );
        let conn = ob
            .dial_tcp(&TargetAddr::from_host_port(&host, port))
            .await?;
        let fetched = if https {
            let cfg = awgm_crypto::tls::build_tls_client_config(&[], false)?;
            let name = rustls::pki_types::ServerName::try_from(host.clone())?;
            let tls = tokio_rustls::TlsConnector::from(cfg)
                .connect(name, conn)
                .await?;
            exchange(tls, &req, max).await?
        } else {
            exchange(conn, &req, max).await?
        };
        match fetched {
            Exchange::Done(f) => return Ok(f),
            Exchange::Redirect(to) => url = resolve_location(&url, https, &host_hdr, &to),
        }
    }
    bail!("stopped after 10 redirects")
}

enum Exchange {
    Done(Fetched),
    Redirect(String),
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    mut s: S,
    req: &str,
    max: usize,
) -> Result<Exchange> {
    s.write_all(req.as_bytes()).await?;
    s.flush().await?;
    let mut r = BufReader::new(s);
    let head = read_head(&mut r).await?;
    if matches!(head.status, 301 | 302 | 303 | 307 | 308)
        && let Some(to) = head.header("location")
    {
        return Ok(Exchange::Redirect(to.to_string()));
    }
    let etag = head.header("etag").map(str::to_string);
    let mut body = Vec::new();
    if head.status == 200 {
        let limit = max as u64 + 1;
        read_payload(&mut r, &head, limit, |b| {
            body.extend_from_slice(b);
            Ok(())
        })
        .await?;
        if body.len() > max {
            bail!("response body exceeds {max} bytes");
        }
        if head.length.is_some_and(|n| n > body.len() as u64) {
            bail!("unexpected EOF");
        }
    }
    Ok(Exchange::Done(Fetched {
        status: head.status,
        etag,
        body,
    }))
}

fn resolve_location(base: &str, https: bool, host_hdr: &str, to: &str) -> String {
    if to.contains("://") {
        return to.to_string();
    }
    let scheme = if https { "https" } else { "http" };
    if let Some(rest) = to.strip_prefix("//") {
        return format!("{scheme}://{rest}");
    }
    if to.starts_with('/') {
        return format!("{scheme}://{host_hdr}{to}");
    }
    let dir = base.rsplit_once('/').map_or(base, |(d, _)| d);
    format!("{dir}/{to}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::direct::DirectOutbound;
    use tokio::net::TcpListener;

    async fn server(reply: Vec<u8>, hold: bool) -> (String, tokio::task::JoinHandle<String>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/__down?bytes=9", l.local_addr().unwrap());
        let task = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut req = vec![0u8; 4096];
            let n = s.read(&mut req).await.unwrap();
            if hold {
                tokio::time::sleep(Duration::from_secs(3600)).await;
            }
            s.write_all(&reply).await.unwrap();
            String::from_utf8(req[..n].to_vec()).unwrap()
        });
        (url, task)
    }

    fn direct() -> DirectOutbound {
        DirectOutbound::new("direct".into(), Default::default())
    }

    async fn serve_seq(replies: Vec<Vec<u8>>) -> (String, tokio::task::JoinHandle<Vec<String>>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        let task = tokio::spawn(async move {
            let mut seen = Vec::new();
            for reply in replies {
                let (mut s, _) = l.accept().await.unwrap();
                let mut req = vec![0u8; 4096];
                let n = s.read(&mut req).await.unwrap();
                seen.push(String::from_utf8(req[..n].to_vec()).unwrap());
                s.write_all(&reply).await.unwrap();
            }
            seen
        });
        (base, task)
    }

    #[tokio::test]
    async fn get_returns_body_and_etag_and_sends_if_none_match() {
        let (base, task) = serve_seq(vec![
            b"HTTP/1.1 200 OK\r\nETag: \"v2\"\r\nContent-Length: 5\r\n\r\nhello".to_vec(),
        ])
        .await;
        let f = get(&direct(), &format!("{base}/a.srs"), Some("\"v1\""), 1024)
            .await
            .unwrap();
        assert_eq!(
            (f.status, f.etag.as_deref(), &f.body[..]),
            (200, Some("\"v2\""), &b"hello"[..])
        );
        let host = base.trim_start_matches("http://");
        assert_eq!(
            task.await.unwrap(),
            [format!(
                "GET /a.srs HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Go-http-client/1.1\r\nIf-None-Match: \"v1\"\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
            )]
        );
    }

    #[tokio::test]
    async fn get_follows_redirects_and_passes_other_statuses_through() {
        let (base, task) = serve_seq(vec![
            b"HTTP/1.1 302 Found\r\nLocation: /next\r\n\r\n".to_vec(),
            b"HTTP/1.1 301 Moved\r\nLocation: final.srs\r\n\r\n".to_vec(),
            b"HTTP/1.1 304 Not Modified\r\nETag: x\r\n\r\n".to_vec(),
        ])
        .await;
        let f = get(&direct(), &format!("{base}/dir/start"), None, 1024)
            .await
            .unwrap();
        assert_eq!((f.status, f.body.len()), (304, 0));
        let paths: Vec<String> = task
            .await
            .unwrap()
            .iter()
            .map(|r| r.split(' ').nth(1).unwrap().to_string())
            .collect();
        assert_eq!(paths, ["/dir/start", "/next", "/final.srs"]);
    }

    #[tokio::test]
    async fn get_refuses_oversized_bodies_truncation_and_redirect_loops() {
        let (base, _) = serve_seq(vec![
            b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n123456789".to_vec(),
        ])
        .await;
        let e = get(&direct(), &format!("{base}/"), None, 8)
            .await
            .err()
            .unwrap();
        assert_eq!(e.to_string(), "response body exceeds 8 bytes");
        let (base, _) = serve_seq(vec![
            b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n1234".to_vec(),
        ])
        .await;
        let e = get(&direct(), &format!("{base}/"), None, 64)
            .await
            .err()
            .unwrap();
        assert_eq!(e.to_string(), "unexpected EOF");
        let (base, _) =
            serve_seq(vec![b"HTTP/1.1 307 T\r\nLocation: /\r\n\r\n".to_vec(); 11]).await;
        let e = get(&direct(), &format!("{base}/"), None, 64)
            .await
            .err()
            .unwrap();
        assert_eq!(e.to_string(), "stopped after 10 redirects");
    }

    #[tokio::test]
    async fn a_partial_content_reply_measures_the_requested_range() {
        let _serial = SERIAL.lock().await;
        let mut reply = b"HTTP/1.1 206 Partial Content\r\nContent-Length: 16384\r\n\r\n".to_vec();
        reply.extend(vec![7u8; 16384]);
        let (url, task) = server(reply, false).await;
        let kbps = try_download(&direct(), &url, 16384, Duration::from_secs(5))
            .await
            .unwrap();
        assert!(kbps > 0);
        let req = task.await.unwrap();
        let host = url.trim_start_matches("http://").split('/').next().unwrap();
        assert_eq!(
            req,
            format!(
                "GET /__down?bytes=9 HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Go-http-client/1.1\r\nConnection: close\r\nAccept-Encoding: identity\r\nRange: bytes=0-16383\r\n\r\n"
            )
        );
    }

    #[tokio::test]
    async fn a_server_ignoring_range_is_cut_at_the_limit() {
        let _serial = SERIAL.lock().await;
        let mut reply = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n8000\r\n".to_vec();
        reply.extend(vec![7u8; 0x8000]);
        reply.extend(b"\r\n0\r\n\r\n");
        let (url, _) = server(reply, false).await;
        assert!(
            download(&direct(), &url, 16384, Duration::from_secs(5))
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn short_bodies_and_other_statuses_fail() {
        let _serial = SERIAL.lock().await;
        let fail = |reply: &'static [u8]| async move {
            let (url, _) = server(reply.to_vec(), false).await;
            download(&direct(), &url, 16, Duration::from_secs(5))
                .await
                .unwrap_err()
                .to_string()
        };
        assert_eq!(
            fail(b"HTTP/1.1 200 OK\r\n\r\n0123456789abcde").await,
            "unexpected EOF"
        );
        assert_eq!(
            fail(b"HTTP/1.1 204 No Content\r\n\r\n0123456789abcdef").await,
            "HTTP status 204"
        );
        assert_eq!(
            fail(b"HTTP/1.1 302 Found\r\n\r\n0123456789abcdef").await,
            "HTTP status 302"
        );
    }

    #[tokio::test]
    async fn a_second_manual_check_is_refused_while_one_runs() {
        let _serial = SERIAL.lock().await;
        let (url, _) = server(Vec::new(), true).await;
        let first =
            tokio::spawn(
                async move { download(&direct(), &url, 16, Duration::from_millis(500)).await },
            );
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(matches!(
            try_download(&direct(), "http://127.0.0.1:1/", 16, Duration::from_secs(1)).await,
            Err(DownloadError::Busy)
        ));
        assert_eq!(
            first.await.unwrap().unwrap_err().to_string(),
            "download timed out"
        );
        assert!(matches!(
            try_download(&direct(), "http://127.0.0.1:1/", 16, Duration::from_secs(1)).await,
            Err(DownloadError::Failed(_))
        ));
    }
}
