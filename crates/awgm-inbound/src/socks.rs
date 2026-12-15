use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use portable_atomic::AtomicU64;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

use awgm_proto::config::{InboundConfig, InboundUser};
use awgm_proto::{Network, TargetAddr};
use awgm_router::{MatchContext, Resume, RouteAction, RouteStep};

use crate::relay::{InboundRuntime, normalize_sockaddr, parse_listen_addr, relay_tcp, route_udp};

const SOCKS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_UDP_ASSOC_UPSTREAMS: usize = 64;

pub async fn run_socks_inbound(
    cfg: InboundConfig,
    rt: Arc<InboundRuntime>,
    ready: crate::manager::Ready,
) -> Result<()> {
    let host = cfg.listen.as_deref().unwrap_or("127.0.0.1");
    let port = cfg
        .listen_port
        .ok_or_else(|| anyhow::anyhow!("socks inbound '{}' missing listen_port", cfg.tag))?;
    let bind_addr = parse_listen_addr(host, port)?;

    let listener = crate::manager::listen_tcp(bind_addr)
        .await
        .with_context(|| format!("bind socks inbound {} on {}", cfg.tag, bind_addr))?;
    ready.done();
    log::info!("SOCKS5 inbound '{}' listening on {}", cfg.tag, bind_addr);

    let cfg = Arc::new(cfg);
    loop {
        let (stream, peer) =
            crate::manager::accept_with_backoff(&cfg.tag, || listener.accept()).await;
        let peer = normalize_sockaddr(peer);
        let _ = stream.set_nodelay(true);
        let cfg_c = Arc::clone(&cfg);
        let rt_c = Arc::clone(&rt);
        tokio::spawn(async move {
            if let Err(e) = handle_socks5_stream(stream, peer, &cfg_c, rt_c, false).await {
                log::debug!("socks5 {} error: {e:#}", peer);
            }
        });
    }
}

pub async fn handle_socks5_stream(
    mut stream: TcpStream,
    peer: SocketAddr,
    cfg: &InboundConfig,
    rt: Arc<InboundRuntime>,
    version_already_read: bool,
) -> Result<()> {
    // L4: Bound the entire SOCKS5 greeting/auth/request handshake by timeout.
    let (cmd, target) = tokio::time::timeout(SOCKS_HANDSHAKE_TIMEOUT, async {
        if !version_already_read {
            let ver = stream.read_u8().await?;
            if ver != 0x05 {
                bail!("unsupported socks version {ver}");
            }
        }
        let nmethods = stream.read_u8().await? as usize;
        let mut methods = vec![0u8; nmethods];
        stream.read_exact(&mut methods).await?;

        let need_auth = !cfg.users.is_empty();
        if need_auth {
            if !methods.contains(&0x02) {
                stream.write_all(&[0x05, 0xFF]).await?;
                bail!("socks5 client does not support username/password auth");
            }
            stream.write_all(&[0x05, 0x02]).await?;
            verify_socks5_auth(&mut stream, &cfg.users).await?;
        } else {
            if !methods.contains(&0x00) {
                stream.write_all(&[0x05, 0xFF]).await?;
                bail!("socks5 client does not support no-auth");
            }
            stream.write_all(&[0x05, 0x00]).await?;
        }

        let mut hdr = [0u8; 3];
        stream.read_exact(&mut hdr).await?;
        if hdr[0] != 0x05 {
            bail!("invalid socks5 request version {}", hdr[0]);
        }
        let cmd = hdr[1];
        let target = TargetAddr::decode_socks5_async(&mut stream).await?;
        Ok::<(u8, TargetAddr), anyhow::Error>((cmd, target))
    })
    .await
    .context("socks5 handshake timeout")??;

    match cmd {
        0x01 => {
            let step = rt.router.route_from(
                &MatchContext {
                    inbound: cfg.tag.clone(),
                    network: Network::Tcp,
                    source_ip: Some(peer.ip()),
                    target: target.clone(),
                    protocol: None,
                    sniffed_domain: None,
                    client: None,
                },
                Resume::default(),
            );
            if matches!(step, RouteStep::Done(d) if d.action == RouteAction::Reject) {
                let _ = stream
                    .write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                return Ok(());
            }
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            relay_tcp(rt, &cfg.tag, "socks", peer, stream, target, None).await
        }
        0x03 => handle_socks5_udp_associate(stream, peer, cfg, rt).await,
        other => {
            let _ = stream
                .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            bail!("unsupported socks5 command {other:#x}");
        }
    }
}

async fn verify_socks5_auth(stream: &mut TcpStream, users: &[InboundUser]) -> Result<()> {
    let ver = stream.read_u8().await?;
    if ver != 0x01 {
        bail!("unsupported socks5 auth subnegotiation version {ver}");
    }
    let ulen = stream.read_u8().await? as usize;
    let mut ubuf = vec![0u8; ulen];
    stream.read_exact(&mut ubuf).await?;
    let plen = stream.read_u8().await? as usize;
    let mut pbuf = vec![0u8; plen];
    stream.read_exact(&mut pbuf).await?;

    let ok = users.iter().any(|u| {
        let eu = u.username.as_bytes();
        let ep = u.password.as_bytes();
        ubuf.len() == eu.len()
            && pbuf.len() == ep.len()
            && bool::from(ubuf.as_slice().ct_eq(eu) & pbuf.as_slice().ct_eq(ep))
    });
    if ok {
        stream.write_all(&[0x01, 0x00]).await?;
        Ok(())
    } else {
        let _ = stream.write_all(&[0x01, 0x01]).await;
        bail!("socks5 auth rejected");
    }
}

fn udp_relay_bind(local: SocketAddr) -> SocketAddr {
    let mut bind = normalize_sockaddr(local);
    bind.set_port(0);
    bind
}

async fn handle_socks5_udp_associate(
    mut tcp_ctrl: TcpStream,
    peer: SocketAddr,
    cfg: &InboundConfig,
    rt: Arc<InboundRuntime>,
) -> Result<()> {
    let peer = normalize_sockaddr(peer);
    let udp_bind = udp_relay_bind(tcp_ctrl.local_addr()?);
    let udp_sock = Arc::new(UdpSocket::bind(udp_bind).await?);
    let bound = udp_sock.local_addr()?;

    let mut reply = Vec::with_capacity(22);
    reply.extend_from_slice(&[0x05, 0x00, 0x00]);
    match bound.ip() {
        IpAddr::V4(v4) => {
            reply.push(0x01);
            reply.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            reply.push(0x04);
            reply.extend_from_slice(&v6.octets());
        }
    }
    reply.extend_from_slice(&bound.port().to_be_bytes());
    tcp_ctrl.write_all(&reply).await?;

    let mut buf = vec![0u8; 65_535];
    let mut ctrl_buf = [0u8; 16];
    let mut client_udp: Option<SocketAddr> = None;

    struct UdpUpstreamEntry {
        tx: tokio::sync::mpsc::Sender<(Vec<u8>, TargetAddr)>,
        recv_task: tokio::task::JoinHandle<()>,
        last_used: Instant,
        last_ms: Arc<AtomicU64>,
        idle: Duration,
    }
    let born = Instant::now();
    let inbound_idle = cfg.udp_timeout.unwrap_or(Duration::from_secs(300));

    // M6: Couple upstream streams with their receiver tasks so errors and LRU eviction abort
    // tasks immediately without leaking memory or locking out new VLESS UDP destinations.
    let mut upstreams: HashMap<String, UdpUpstreamEntry> = HashMap::new();

    loop {
        tokio::select! {
            ctrl_res = tcp_ctrl.read(&mut ctrl_buf) => {
                match ctrl_res {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            udp_res = udp_sock.recv_from(&mut buf) => {
                let Ok((n, src)) = udp_res else {
                    break;
                };
                let src = normalize_sockaddr(src);
                // Reject packets from any IP other than the authenticated TCP peer IP.
                if src.ip() != peer.ip() {
                    continue;
                }
                if let Some(bound_client) = client_udp {
                    if src != bound_client {
                        continue;
                    }
                } else {
                    client_udp = Some(src);
                }

                if n < 4 || buf[0] != 0 || buf[1] != 0 || buf[2] != 0 {
                    continue;
                }
                let Ok((target, consumed)) = TargetAddr::decode_socks5_slice(&buf[3..n]) else {
                    continue;
                };
                let payload = &buf[3 + consumed..n];

                let Ok(decision) =
                    route_udp(&rt.router, &cfg.tag, peer.ip(), &target, &[payload], false)
                else {
                    continue;
                };
                if decision.action == RouteAction::Reject {
                    continue;
                }
                if decision.action == RouteAction::HijackDns {
                    if let Some(dns) = rt.dns.clone() {
                        let query = payload.to_vec();
                        let reply_target = target.clone();
                        let sock_tx = Arc::clone(&udp_sock);
                        tokio::spawn(async move {
                            if let Some(reply) = dns.handle_udp_query(&query, Some(peer.ip())).await {
                                let mut frame = Vec::with_capacity(32 + reply.len());
                                frame.extend_from_slice(&[0x00, 0x00, 0x00]);
                                if reply_target.encode_socks5(&mut frame).is_ok() {
                                    frame.extend_from_slice(&reply);
                                    let _ = sock_tx.send_to(&frame, src).await;
                                }
                            }
                        });
                    }
                    continue;
                }
                let reply_as = decision.resolved_domain.is_some().then(|| target.clone());
                let dial_target = if let Some(d) = decision.resolved_domain {
                    TargetAddr::Domain(d, target.port())
                } else {
                    target
                };
                let Some(ob) = rt.outbounds.get(&decision.outbound) else {
                    continue;
                };

                let now_ms = born.elapsed().as_millis() as u64;
                let idle = decision.udp_timeout.unwrap_or(inbound_idle);
                upstreams.retain(|_, v| {
                    let quiet = now_ms.saturating_sub(v.last_ms.load(Ordering::Relaxed));
                    let alive = !v.recv_task.is_finished() && u128::from(quiet) < v.idle.as_millis();
                    if !alive {
                        v.recv_task.abort();
                    }
                    alive
                });

                // Resolve leaf outbound (through Selector/URLTest) to check whether UDP
                // multiplexes targets (false for VLESS; DirectPacketStream is dual-stack).
                // When the selected leaf is TCP-only (UDP routed to a dynamic backup), key per
                // target so health-check failover is never pinned to a stale shared backup entry.
                let chain = rt.outbounds.resolve_chain(&decision.outbound);
                let leaf_tag = chain
                    .last()
                    .map(|s| s.as_str())
                    .unwrap_or(decision.outbound.as_str());
                let leaf_supports_udp = rt
                    .outbounds
                    .get(leaf_tag)
                    .is_some_and(|leaf| leaf.supports_udp());
                let can_mux =
                    leaf_supports_udp && ob.udp_multiplexes_targets() && reply_as.is_none();
                let cache_key = if !can_mux {
                    format!("{}|{}|{}", decision.outbound, leaf_tag, dial_target.to_host_port())
                } else {
                    format!("{}|{}", decision.outbound, leaf_tag)
                };

                if let Some(existing) = upstreams.get_mut(&cache_key) {
                    existing.last_used = Instant::now();
                    existing.last_ms.store(now_ms, Ordering::Relaxed);
                    existing.idle = idle;
                } else {
                    if upstreams.len() >= MAX_UDP_ASSOC_UPSTREAMS
                        && let Some(oldest_key) = upstreams
                            .iter()
                            .min_by_key(|(_, v)| v.last_used)
                            .map(|(k, _)| k.clone())
                        && let Some(evicted) = upstreams.remove(&oldest_key)
                    {
                        evicted.recv_task.abort();
                    }
                    let (tx, mut rx) = tokio::sync::mpsc::channel::<(Vec<u8>, TargetAddr)>(64);
                    let first = dial_target.clone();
                    let sock_tx = Arc::clone(&udp_sock);
                    let c_addr = src;
                    let last_ms = Arc::new(AtomicU64::new(now_ms));
                    let down_ms = Arc::clone(&last_ms);
                    let recv_task = tokio::spawn(async move {
                        let Ok(stream) = ob.dial_udp(&first).await else {
                            return;
                        };
                        if can_mux && !ob.udp_multiplexes_targets() {
                            return;
                        }
                        let up = async {
                            while let Some((p, t)) = rx.recv().await {
                                if stream.send_to(&p, &t).await.is_err() {
                                    break;
                                }
                            }
                        };
                        let down = async {
                            let mut rbuf = vec![0u8; 65_535];
                            let mut frame = Vec::with_capacity(65_535);
                            while let Ok((rn, from_addr)) = stream.recv_from(&mut rbuf).await {
                                frame.clear();
                                frame.extend_from_slice(&[0x00, 0x00, 0x00]);
                                if reply_as.as_ref().unwrap_or(&from_addr).encode_socks5(&mut frame).is_ok() {
                                    down_ms.store(born.elapsed().as_millis() as u64, Ordering::Relaxed);
                                    frame.extend_from_slice(&rbuf[..rn]);
                                    let _ = sock_tx.send_to(&frame, c_addr).await;
                                }
                            }
                        };
                        tokio::select! {
                            _ = up => {}
                            _ = down => {}
                        }
                    });
                    upstreams.insert(
                        cache_key.clone(),
                        UdpUpstreamEntry {
                            tx,
                            recv_task,
                            last_used: Instant::now(),
                            last_ms,
                            idle,
                        },
                    );
                }

                if let Some(entry) = upstreams.get(&cache_key) {
                    let _ = entry.tx.try_send((payload.to_vec(), dial_target));
                }
            }
        }
    }

    for (_, entry) in upstreams {
        entry.recv_task.abort();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_relay_binds_where_the_control_connection_landed() {
        let ll: SocketAddr = "[fe80::1%7]:1080".parse().unwrap();
        let SocketAddr::V6(b) = udp_relay_bind(ll) else {
            panic!()
        };
        assert_eq!(
            (*b.ip(), b.port(), b.scope_id()),
            ("fe80::1".parse().unwrap(), 0, 7)
        );
        assert_eq!(
            udp_relay_bind("[::ffff:10.0.0.1]:1080".parse().unwrap()),
            "10.0.0.1:0".parse::<SocketAddr>().unwrap()
        );
    }

    async fn associate(udp_timeout: &str) -> (TcpStream, UdpSocket, SocketAddr) {
        associate_with(udp_timeout, None).await
    }

    async fn associate_with(
        udp_timeout: &str,
        fakeip: Option<Arc<awgm_router::FakeIpPool>>,
    ) -> (TcpStream, UdpSocket, SocketAddr) {
        associate_cfg(
            udp_timeout,
            r#"{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}"#,
            fakeip,
        )
        .await
    }

    async fn associate_cfg(
        udp_timeout: &str,
        config: &str,
        fakeip: Option<Arc<awgm_router::FakeIpPool>>,
    ) -> (TcpStream, UdpSocket, SocketAddr) {
        let cfg: InboundConfig = serde_json::from_str(&format!(
            r#"{{"type":"socks","tag":"s","listen_port":1,"udp_timeout":{udp_timeout}}}"#
        ))
        .unwrap();
        let ac = awgm_proto::Config::from_json_str(config).unwrap();
        let rt = Arc::new(InboundRuntime {
            router: Arc::new(awgm_router::Router::from_config(&ac, fakeip).unwrap()),
            outbounds: awgm_outbound::OutboundRegistry::from_config(&ac).unwrap(),
            dns: None,
            stats: awgm_proto::StatsRegistry::new(),
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (s, peer) = listener.accept().await.unwrap();
            let _ = handle_socks5_stream(s, peer, &cfg, rt, false).await;
        });
        let mut ctrl = TcpStream::connect(addr).await.unwrap();
        ctrl.write_all(&[5, 1, 0]).await.unwrap();
        let mut b = [0u8; 2];
        ctrl.read_exact(&mut b).await.unwrap();
        ctrl.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut r = [0u8; 10];
        ctrl.read_exact(&mut r).await.unwrap();
        let relay = SocketAddr::from(([r[4], r[5], r[6], r[7]], u16::from_be_bytes([r[8], r[9]])));
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        (ctrl, client, relay)
    }

    async fn send(client: &UdpSocket, relay: SocketAddr, to: SocketAddr, data: &[u8]) {
        let mut f = vec![0, 0, 0];
        TargetAddr::Ip(to).encode_socks5(&mut f).unwrap();
        f.extend_from_slice(data);
        client.send_to(&f, relay).await.unwrap();
    }

    async fn sender(echo: &UdpSocket) -> SocketAddr {
        let mut b = [0u8; 64];
        tokio::time::timeout(Duration::from_secs(5), echo.recv_from(&mut b))
            .await
            .unwrap()
            .unwrap()
            .1
    }

    async fn connect_reply(rules: &str) -> u8 {
        let cfg: InboundConfig =
            serde_json::from_str(r#"{"type":"socks","tag":"s","listen_port":1}"#).unwrap();
        let ac = awgm_proto::Config::from_json_str(&format!(
            r#"{{"outbounds":[{{"type":"direct","tag":"direct"}}],"route":{{"rules":[{rules}{{"domain_suffix":["allowed.test"],"outbound":"direct"}},{{"action":"reject"}}]}}}}"#
        ))
        .unwrap();
        let rt = Arc::new(InboundRuntime {
            router: Arc::new(awgm_router::Router::from_config(&ac, None).unwrap()),
            outbounds: awgm_outbound::OutboundRegistry::from_config(&ac).unwrap(),
            dns: None,
            stats: awgm_proto::StatsRegistry::new(),
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (s, peer) = listener.accept().await.unwrap();
            let _ = handle_socks5_stream(s, peer, &cfg, rt, false).await;
        });
        let mut ctrl = TcpStream::connect(addr).await.unwrap();
        ctrl.write_all(&[5, 1, 0]).await.unwrap();
        let mut b = [0u8; 2];
        ctrl.read_exact(&mut b).await.unwrap();
        ctrl.write_all(&[5, 1, 0, 1, 127, 0, 0, 1, 0, 9])
            .await
            .unwrap();
        let mut r = [0u8; 10];
        ctrl.read_exact(&mut r).await.unwrap();
        r[1]
    }

    #[tokio::test]
    async fn connect_is_answered_before_a_sniff_can_change_a_reject() {
        assert_eq!(connect_reply(r#"{"action":"sniff"},"#).await, 0x00);
        assert_eq!(connect_reply("").await, 0x02);
    }

    #[tokio::test]
    async fn fakeip_udp_replies_come_back_from_the_fake_address() {
        let pool = Arc::new(
            awgm_router::FakeIpPool::from_config(&awgm_proto::config::FakeIpConfig {
                enabled: true,
                inet4_range: "198.18.0.0/15".to_string(),
                inet6_range: "fc00::/18".to_string(),
            })
            .unwrap(),
        );
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = echo.local_addr().unwrap().port();
        let fake = SocketAddr::new(IpAddr::V4(pool.allocate_v4("localhost")), port);
        let real = SocketAddr::new(IpAddr::V4(pool.allocate_v4("127.0.0.1")), port);
        let (_ctrl, client, relay) = associate_with("300", Some(pool)).await;
        tokio::spawn(async move {
            let mut b = [0u8; 64];
            while let Ok((n, from)) = echo.recv_from(&mut b).await {
                let _ = echo.send_to(&b[..n], from).await;
            }
        });
        for to in [fake, real] {
            send(&client, relay, to, b"ping").await;
            let mut b = [0u8; 64];
            let n = tokio::time::timeout(Duration::from_secs(5), client.recv(&mut b))
                .await
                .unwrap()
                .unwrap();
            let mut want = vec![0, 0, 0];
            TargetAddr::Ip(to).encode_socks5(&mut want).unwrap();
            want.extend_from_slice(b"ping");
            assert_eq!(&b[..n], &want[..], "{to}");
        }
    }

    #[tokio::test]
    async fn a_stuck_udp_dial_does_not_hold_up_other_destinations() {
        let dead = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_port = dead.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((s, _)) = dead.accept().await {
                held.push(s);
            }
        });
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let to = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut b = [0u8; 64];
            while let Ok((n, from)) = echo.recv_from(&mut b).await {
                let _ = echo.send_to(&b[..n], from).await;
            }
        });
        let config = format!(
            r#"{{"outbounds":[{{"type":"direct","tag":"direct"}},{{"type":"socks","tag":"stuck","server":"127.0.0.1","server_port":{dead_port}}}],"route":{{"rules":[{{"ip_cidr":["192.0.2.1/32"],"outbound":"stuck"}}],"final":"direct"}}}}"#
        );
        let (ctrl, client, relay) = associate_cfg("300", &config, None).await;
        send(&client, relay, "192.0.2.1:9".parse().unwrap(), b"lost").await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        send(&client, relay, to, b"ping").await;
        let mut b = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_millis(500), client.recv(&mut b))
            .await
            .expect("echo held up by the stuck dial")
            .unwrap();
        assert_eq!(&b[n - 4..n], b"ping");
        drop(ctrl);
    }

    #[tokio::test]
    async fn one_direct_upstream_serves_every_destination() {
        let (_ctrl, client, relay) = associate("300").await;
        for i in 0..3u8 {
            let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let to = echo.local_addr().unwrap();
            send(&client, relay, to, &[i]).await;
            let mut b = [0u8; 8];
            let (n, from) = tokio::time::timeout(Duration::from_secs(5), echo.recv_from(&mut b))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&b[..n], &[i]);
            echo.send_to(&[i, i], from).await.unwrap();
            let mut r = [0u8; 64];
            let n = tokio::time::timeout(Duration::from_secs(5), client.recv(&mut r))
                .await
                .unwrap()
                .unwrap();
            let mut want = vec![0, 0, 0];
            TargetAddr::Ip(to).encode_socks5(&mut want).unwrap();
            want.extend_from_slice(&[i, i]);
            assert_eq!(&r[..n], &want[..]);
        }
    }

    #[tokio::test]
    async fn an_upstream_idle_past_udp_timeout_is_dialed_again() {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let to = echo.local_addr().unwrap();
        let (_ctrl, client, relay) = associate("1").await;
        send(&client, relay, to, b"one").await;
        let first = sender(&echo).await;
        send(&client, relay, to, b"two").await;
        assert_eq!(sender(&echo).await, first);
        tokio::time::sleep(Duration::from_millis(1500)).await;
        send(&client, relay, to, b"three").await;
        assert_ne!(sender(&echo).await, first);
    }

    #[tokio::test]
    async fn replies_alone_keep_a_socks_upstream_alive() {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let to = echo.local_addr().unwrap();
        let (_ctrl, client, relay) = associate(r#""1s""#).await;
        send(&client, relay, to, b"one").await;
        let first = sender(&echo).await;
        for _ in 0..8 {
            tokio::time::sleep(Duration::from_millis(250)).await;
            echo.send_to(b"tick", first).await.unwrap();
        }
        send(&client, relay, to, b"two").await;
        assert_eq!(sender(&echo).await, first);
    }
}
