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
    let mut status = 0u16;
    let mut chunked = false;
    let mut length: Option<u64> = None;
    let mut head = 0usize;
    let mut line = String::new();
    loop {
        line.clear();
        match r.read_line(&mut line).await? {
            0 => bail!("unexpected EOF"),
            n => head += n,
        }
        if head > 32768 {
            bail!("response headers too large");
        }
        let l = line.trim_end();
        if status == 0 {
            let Some(code) = l
                .strip_prefix("HTTP/1.")
                .and_then(|v| v.get(2..5))
                .and_then(|c| c.parse().ok())
            else {
                bail!("malformed HTTP response");
            };
            status = code;
            continue;
        }
        if l.is_empty() {
            if (100..200).contains(&status) {
                status = 0;
                continue;
            }
            break;
        }
        if let Some((k, v)) = l.split_once(':') {
            let v = v.trim();
            if k.eq_ignore_ascii_case("transfer-encoding") {
                chunked = v.eq_ignore_ascii_case("chunked");
            } else if k.eq_ignore_ascii_case("content-length") {
                length = v.parse().ok();
            }
        }
    }
    if !accept(status) {
        bail!("HTTP status {status}");
    }
    let mut got = 0u64;
    let mut buf = [0u8; 8192];
    if !chunked {
        let limit = length.map_or(want, |n| n.min(want));
        while got < limit {
            let take = usize::try_from((limit - got).min(buf.len() as u64)).unwrap_or(buf.len());
            match r.read(&mut buf[..take]).await? {
                0 => break,
                n => got += n as u64,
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
