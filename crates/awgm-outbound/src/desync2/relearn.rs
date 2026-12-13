use std::sync::Arc;
use std::time::SystemTime;

use awgm_desync::v2::adaptive::Outcome;
use awgm_proto::TargetAddr;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::Instant;

use super::dial_once;
use super::learn::{Learning, keys_now};

pub(super) fn schedule(l: &Arc<Learning>, keys: &[String], force: bool) -> Result<(), String> {
    if !force && !l.relearn {
        return Ok(());
    }
    let Some(hostport) = keys.first().and_then(|k| k.strip_prefix("host:")) else {
        return Err("missing learning destination".into());
    };
    let hostport = hostport.split('|').next().unwrap_or_default();
    let target = match hostport.rsplit_once(':') {
        Some((h, p)) if h.parse::<std::net::IpAddr>().is_err() && !h.starts_with('[') => {
            TargetAddr::Domain(
                h.into(),
                p.parse().map_err(|_| "missing learning destination")?,
            )
        }
        _ => return Err("background verification requires a hostname".into()),
    };
    let key = keys[0].clone();
    let Some(order) = l.learner.relearn_begin(&key, force, SystemTime::now())? else {
        return Ok(());
    };
    let l = Arc::clone(l);
    let keys = keys.to_vec();
    tokio::spawn(async move {
        let deadline = Instant::now() + l.learner.limits.timeout;
        let n = order.len();
        for (i, idx) in order.into_iter().enumerate() {
            let now = Instant::now();
            if now >= deadline
                || keys_now(&l, &target)[0] != key
                || l.learner.pin_changed(&key, idx)
            {
                break;
            }
            let trial = now + (deadline - now) / u32::try_from(n - i).unwrap_or(1);
            let verified = tokio::time::timeout_at(trial, attempt(&l, &key, idx, &target))
                .await
                .unwrap_or(false);
            if verified && Instant::now() < deadline && keys_now(&l, &target)[0] == key {
                l.learner.record(
                    &keys,
                    &l.learner.ids[idx],
                    "background verified transfer",
                    Outcome::Verified,
                    std::time::Duration::ZERO,
                    SystemTime::now(),
                );
                break;
            }
        }
        l.learner.relearn_end(&key);
    });
    Ok(())
}

async fn attempt(l: &Learning, key: &str, idx: usize, target: &TargetAddr) -> bool {
    if !l.learner.relearn_attempt(key, idx, SystemTime::now()) {
        return false;
    }
    let Ok(conn) = dial_once(&l.dial, target, Arc::clone(&l.candidates[idx])).await else {
        return false;
    };
    let TargetAddr::Domain(host, port) = target else {
        return false;
    };
    let verify = l.learner.limits.verify_bytes;
    let conn = conn.into_stream();
    if *port == 80 {
        return get(conn, host, *port, verify).await;
    }
    let cfg = match awgm_crypto::tls::build_tls_client_config(&[], false) {
        Ok(c) => c,
        Err(_) => return false,
    };
    let Ok(name) = rustls::pki_types::ServerName::try_from(host.clone()) else {
        return false;
    };
    match tokio_rustls::TlsConnector::from(cfg)
        .connect(name, conn)
        .await
    {
        Ok(tls) => get(tls, host, *port, verify).await,
        Err(_) => false,
    }
}

pub(super) async fn get<S: AsyncRead + AsyncWrite + Unpin>(
    s: S,
    host: &str,
    port: u16,
    verify: u64,
) -> bool {
    let req = format!(
        "GET / HTTP/1.1\r\nHost: {host}:{port}\r\nUser-Agent: Go-http-client/1.1\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    );
    matches!(
        crate::download::read_body(s, &req, |c| (200..300).contains(&c), verify).await,
        Ok(n) if n >= verify
    )
}

#[cfg(test)]
mod tests {
    use super::get;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn serve(reply: Vec<u8>) -> (bool, String) {
        let (client, mut server) = tokio::io::duplex(1 << 16);
        let task = tokio::spawn(async move {
            let mut req = vec![0u8; 4096];
            let n = server.read(&mut req).await.unwrap();
            server.write_all(&reply).await.unwrap();
            drop(server);
            String::from_utf8(req[..n].to_vec()).unwrap()
        });
        let ok = get(client, "example.com", 80, 10).await;
        (ok, task.await.unwrap())
    }

    #[tokio::test]
    async fn the_request_asks_for_an_identity_body_and_closes() {
        let (_, req) = serve(b"HTTP/1.1 204 No Content\r\n\r\n".to_vec()).await;
        assert_eq!(
            req,
            "GET / HTTP/1.1\r\nHost: example.com:80\r\nUser-Agent: Go-http-client/1.1\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
        );
    }

    #[tokio::test]
    async fn a_large_enough_body_verifies() {
        let ok = |r: &str| {
            let r = r.as_bytes().to_vec();
            async move { serve(r).await.0 }
        };
        assert!(ok("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123456789").await);
        assert!(ok("HTTP/1.1 200 OK\r\n\r\n0123456789abc").await);
        assert!(!ok("HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n012345678").await);
        assert!(!ok("HTTP/1.1 200 OK\r\n\r\n012345678").await);
        assert!(!ok("HTTP/1.1 302 Found\r\nContent-Length: 10\r\n\r\n0123456789").await);
        assert!(!ok("HTTP/1.1 404 Not Found\r\n\r\n0123456789").await);
        assert!(ok("HTTP/1.1 299 X\r\n\r\n0123456789").await);
        assert!(!ok("SSH-2.0-x\r\n\r\n0123456789").await);
        assert!(ok("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n\r\n0123456789").await);
        assert!(ok(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n0123\r\n6;x=y\r\n456789\r\n0\r\n\r\n"
        )
        .await);
        assert!(!ok(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n0123\r\n5\r\n45678\r\n0\r\n\r\n"
        )
        .await);
    }

    #[tokio::test]
    async fn an_oversized_header_block_is_refused() {
        let mut r = b"HTTP/1.1 200 OK\r\n".to_vec();
        for _ in 0..1100 {
            r.extend_from_slice(b"X-Pad: aaaaaaaaaaaaaaaaaaaaaaa\r\n");
        }
        r.extend_from_slice(b"\r\n0123456789");
        assert!(!serve(r).await.0);
    }
}
