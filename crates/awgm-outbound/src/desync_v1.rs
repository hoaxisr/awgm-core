use std::io;
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, RawFd};
use std::sync::{Arc, Mutex};

use anyhow::{Result, anyhow, bail};
use awgm_desync::v1::engine;
use awgm_desync::v1::options::{self, Rec, V};
use awgm_desync::v2::fake::os_rng;
use awgm_desync::v2::gojson::J;
use awgm_desync::v2::raw::{self, Session};
use awgm_proto::config::OutboundConfig;
use awgm_proto::{BoxFuture, Outbound, PacketStream, ProxyStream, TargetAddr};
use base64::Engine;

use crate::desync2::{FlightStream, Inner, Planner, observed_ttl, ttl_get, ttl_set};
use crate::direct::{
    DialOptions, DirectPacketStream, bind_direct_udp, dial_tcp_stream, dial_tcp_with_hook,
};
use awgm_desync::v1::adaptive::{Learner, Snapshot, strategy_id};
use awgm_desync::v1::udp::{Datagram, UdpState};
use awgm_desync::v2::gojson::to_compact;

mod learn;

pub struct DesyncV1Outbound {
    tag: String,
    opts: Arc<Rec>,
    dial: DialOptions,
    learning: Option<Arc<learn::Learning>>,
}

impl DesyncV1Outbound {
    pub fn from_config(ob: &OutboundConfig, dial: DialOptions) -> Result<Self> {
        let raw = ob
            .desync
            .clone()
            .unwrap_or_else(|| serde_json::Value::Object(Default::default()));
        let o = options::decode_options(&J::from(&raw)).map_err(|e| anyhow!("{e}"))?;
        let o = awgm_desync::v1::normalize(o).map_err(|e| anyhow!(e))?;
        options::validate_engine(&o).map_err(|e| anyhow!(e))?;
        Ok(Self::new(&ob.tag, o, dial))
    }

    pub fn new(tag: &str, o: Rec, dial: DialOptions) -> Self {
        let learning = (o.ob("auto_tune") == Some(true))
            .then(|| learn::Learning::new(Learner::new(tag, &o), dial.clone()));
        Self {
            tag: tag.to_string(),
            opts: Arc::new(o),
            dial,
            learning,
        }
    }
}

fn setopt(fd: RawFd, level: libc::c_int, name: libc::c_int, v: libc::c_int) -> io::Result<()> {
    // SAFETY: fd is a live socket; the value is a c_int on the stack.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            (&v as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn getopt(fd: RawFd, level: libc::c_int, name: libc::c_int) -> io::Result<libc::c_int> {
    let mut v: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: fd is a live socket; v and len outlive the call.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            level,
            name,
            (&mut v as *mut libc::c_int).cast(),
            &mut len,
        )
    };
    if rc == 0 {
        Ok(v)
    } else {
        Err(io::Error::last_os_error())
    }
}

fn os_text(e: io::Error) -> String {
    let s = e.to_string();
    s.split(" (os error").next().unwrap_or(&s).to_lowercase()
}

fn pre_syn(o: &Rec, fd: RawFd, dst: SocketAddr, saved: &Mutex<Option<i32>>) -> Result<(), String> {
    let wscale = o.i("wscale");
    if wscale != 0 || o.explicit("wscale") {
        let clamp = (65535i64 << wscale) as libc::c_int;
        setopt(fd, libc::IPPROTO_TCP, libc::TCP_WINDOW_CLAMP, clamp).map_err(os_text)?;
        if wscale > 0 {
            let buffer = getopt(fd, libc::SOL_SOCKET, libc::SO_RCVBUF).map_err(os_text)?;
            if buffer < clamp {
                *saved.lock().unwrap_or_else(|e| e.into_inner()) = Some(buffer);
                let raised = setopt(fd, libc::SOL_SOCKET, libc::SO_RCVBUF, clamp)
                    .and_then(|()| getopt(fd, libc::SOL_SOCKET, libc::SO_RCVBUF))
                    .and_then(|b| {
                        if b < clamp {
                            setopt(fd, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, clamp)
                        } else {
                            Ok(())
                        }
                    });
                if let Err(e) = raised {
                    return Err(format!(
                        "desync: wscale={wscale} needs more receive space (CAP_NET_ADMIN for SO_RCVBUFFORCE): {}",
                        os_text(e)
                    ));
                }
            }
        }
    }
    if o.b("autottl") || engine::needs_ttl(o) {
        raw::observe_syn_ack(dst)?;
    }
    let syndata = o.s("syndata");
    if !syndata.is_empty() {
        let payload = base64::engine::general_purpose::STANDARD
            .decode(syndata)
            .map_err(|e| e.to_string())?;
        raw::inject_syn(fd, dst, None, &payload, o.i("ttl") as u8)?;
    }
    Ok(())
}

fn rcv_wscale(fd: RawFd) -> io::Result<i64> {
    let mut info = [0u8; 256];
    let mut len = info.len() as libc::socklen_t;
    // SAFETY: fd is a live socket; info and len outlive the call.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            info.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(i64::from(if cfg!(target_endian = "big") {
        info[6] & 15
    } else {
        info[6] >> 4
    }))
}

fn after_connect(o: &Rec, fd: RawFd, saved: &Mutex<Option<i32>>) -> Result<()> {
    let want = o.i("wscale");
    if want != 0 || o.explicit("wscale") {
        let got = rcv_wscale(fd).map_err(|e| anyhow!(os_text(e)))?;
        if got != want {
            bail!(
                "desync: requested wscale={want}, negotiated {got}; peer/kernel window scaling unavailable or pre-SYN hook was not installed"
            );
        }
        if let Some(size) = saved.lock().unwrap_or_else(|e| e.into_inner()).take() {
            setopt(fd, libc::SOL_SOCKET, libc::SO_RCVBUF, size / 2)
                .map_err(|e| anyhow!("desync: restore initial receive buffer: {}", os_text(e)))?;
        }
    }
    Ok(())
}

fn autottl(incoming: i32) -> i64 {
    let initial = match incoming {
        ..=64 => 64,
        65..=128 => 128,
        _ => 255,
    };
    i64::from((initial - incoming - 1).clamp(1, 32))
}

async fn dial(dial: &DialOptions, target: &TargetAddr, opts: Arc<Rec>) -> Result<ProxyStream> {
    let saved = Arc::new(Mutex::new(None));
    let inner = if dial.detour.is_some() {
        Inner::Other(dial_tcp_stream(target, dial).await?)
    } else {
        let (o, s) = (Arc::clone(&opts), Arc::clone(&saved));
        let hook = move |sock: &socket2::Socket, dst: SocketAddr| -> io::Result<()> {
            pre_syn(&o, sock.as_raw_fd(), dst, &s).map_err(io::Error::other)
        };
        Inner::Tcp(dial_tcp_with_hook(target, dial, &hook).await?)
    };
    let Inner::Tcp(t) = &inner else {
        if opts.i("wscale") != 0 || opts.explicit("wscale") {
            bail!("desync: wscale requires owned TCP socket");
        }
        if !engine::wraps(&opts) {
            return Ok(inner.into_stream());
        }
        if engine::needs_raw(&opts) {
            bail!("tls_spoof: underlying conn is not *net.TCPConn");
        }
        let o = Arc::clone(&opts);
        let planner: Planner =
            Box::new(move |b, transform| engine::plan(&o, b, transform, false, 0, &mut os_rng));
        return Ok(Box::new(FlightStream::new(inner, None, planner)));
    };
    after_connect(&opts, t.as_raw_fd(), &saved)?;
    if !engine::wraps(&opts) {
        return Ok(inner.into_stream());
    }
    let (peer, local) = (t.peer_addr()?, t.local_addr()?);
    let session = if engine::needs_raw(&opts) {
        Some(Session::new(t.as_raw_fd(), local, peer).map_err(|e| anyhow!(e))?)
    } else {
        None
    };
    let incoming = if engine::needs_ttl(&opts) {
        observed_ttl(peer, local).await
    } else {
        0
    };
    let mut o = (*opts).clone();
    if o.b("autottl") {
        match observed_ttl(peer, local).await {
            0 if o.i("ttl") == 0 => {
                bail!("desync: autottl has no route observation and no fallback TTL")
            }
            0 => {}
            seen => o.set("ttl", V::Int(autottl(seen))),
        }
    }
    let raw = session.is_some();
    let planner: Planner =
        Box::new(move |b, transform| engine::plan(&o, b, transform, raw, incoming, &mut os_rng));
    Ok(Box::new(FlightStream::new(inner, session, planner)))
}

struct V1Packets {
    inner: DirectPacketStream,
    opts: Arc<Rec>,
    state: tokio::sync::Mutex<UdpState>,
}

async fn burst(sock: &tokio::net::UdpSocket, sa: SocketAddr, d: &Datagram) -> io::Result<()> {
    for _ in 0..d.repeats {
        if sock.send_to(&d.fake, sa).await? != d.fake.len() {
            return Err(io::Error::other("desync: partial fake UDP datagram"));
        }
    }
    Ok(())
}

impl V1Packets {
    async fn send(&self, data: &[u8], sa: SocketAddr) -> io::Result<usize> {
        let sock = self
            .inner
            .socket(&sa)
            .ok_or_else(|| io::Error::from(io::ErrorKind::AddrNotAvailable))?;
        let mut state = self.state.lock().await;
        let mut d = state
            .plan(&self.opts, data, &sa.to_string(), &mut os_rng)
            .map_err(io::Error::other)?;
        if !d.fake.is_empty() {
            if d.raw_fake {
                return Err(io::Error::other(
                    "desync: udp_keep_socket=false raw UDP fakes are not supported by this build yet",
                ));
            }
            if d.ttl == 0 {
                burst(sock, sa, &d).await?;
            } else {
                let v6 = sa.is_ipv6();
                let original = ttl_get(sock, v6)
                    .map_err(|e| io::Error::other(format!("desync: set UDP TTL: {e}")))?;
                ttl_set(sock, v6, d.ttl)
                    .map_err(|e| io::Error::other(format!("desync: set UDP TTL: {e}")))?;
                let sent = burst(sock, sa, &d).await;
                let restored = ttl_set(sock, v6, original);
                sent?;
                restored.map_err(|e| io::Error::other(format!("desync: restore UDP TTL: {e}")))?;
            }
        }
        if sock.send_to(&d.wire, sa).await? != d.wire.len() {
            return Err(io::Error::other("desync: partial UDP datagram"));
        }
        state.commit(&mut d);
        Ok(data.len())
    }
}

impl PacketStream for V1Packets {
    fn send_to<'a>(
        &'a self,
        data: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            let sa = self.inner.resolve(target).await?;
            self.send(data, SocketAddr::new(sa.ip().to_canonical(), sa.port()))
                .await
        })
    }

    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, TargetAddr)>> {
        self.inner.recv_from(buf)
    }
}

impl Outbound for DesyncV1Outbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "desync"
    }

    fn supports_udp(&self) -> bool {
        true
    }

    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
        match &self.learning {
            Some(l) => Box::pin(learn::adaptive_dial(l, target)),
            None => Box::pin(dial(&self.dial, target, Arc::clone(&self.opts))),
        }
    }

    fn is_desync(&self) -> bool {
        true
    }

    fn desync_stats(&self, budget: usize) -> Option<(String, usize)> {
        let snap = match &self.learning {
            Some(l) => l.learner.stats(std::time::SystemTime::now()),
            None => Snapshot::manual(strategy_id(&self.opts)),
        };
        let (j, used) = snap.diagnostic(budget);
        Some((to_compact(&j), used))
    }

    fn desync_clear(&self) {
        if let Some(l) = &self.learning {
            l.learner.clear();
        }
    }

    fn on_network_change(&self) {
        if let Some(l) = &self.learning {
            l.learner.interface_updated();
        }
    }

    fn dial_udp<'a>(
        &'a self,
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
        Box::pin(async move {
            if self.dial.detour.is_some() {
                return crate::direct::dial_udp_via_detour(target, &self.dial).await;
            }
            let state = UdpState::new(&self.opts).map_err(|e| anyhow!(e))?;
            Ok(Box::new(V1Packets {
                inner: bind_direct_udp(target, &self.dial)?,
                opts: Arc::clone(&self.opts),
                state: tokio::sync::Mutex::new(state),
            }) as Box<dyn PacketStream>)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: www.example.org\r\n\r\n";

    fn outbound(strategy: serde_json::Value) -> Result<DesyncV1Outbound> {
        let ob = OutboundConfig {
            outbound_type: "desync".into(),
            tag: "d".into(),
            desync: Some(strategy),
            ..Default::default()
        };
        DesyncV1Outbound::from_config(&ob, DialOptions::default())
    }

    async fn reads(strategy: serde_json::Value, flight: &[u8]) -> Vec<Vec<u8>> {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = TargetAddr::Ip(l.local_addr().unwrap());
        let ob = outbound(strategy).unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut parts = Vec::new();
            let mut buf = [0u8; 65536];
            loop {
                let n = s.read(&mut buf).await.unwrap();
                if n == 0 {
                    return parts;
                }
                parts.push(buf[..n].to_vec());
            }
        });
        let mut c = ob.dial_tcp(&target).await.unwrap();
        c.write_all(flight).await.unwrap();
        c.shutdown().await.unwrap();
        server.await.unwrap()
    }

    #[tokio::test]
    async fn split_sends_the_cut_after_the_delay() {
        let parts = reads(
            json!({"mode": "split", "split_pos": "1", "delay": "300ms"}),
            REQUEST,
        )
        .await;
        assert_eq!(parts, [b"G".to_vec(), REQUEST[1..].to_vec()]);
    }

    #[tokio::test]
    async fn http_mod_rewrites_the_host_header() {
        let parts = reads(json!({"http_mod": "hcsmix"}), REQUEST).await;
        assert_eq!(
            parts.concat(),
            b"GET / HTTP/1.1\r\nhOsT: www.example.org\r\n\r\n".to_vec()
        );
    }

    #[tokio::test]
    async fn tlsrec_splits_the_hello_into_two_records() {
        let hello = awgm_desync::v2::fake::embedded("tls_google")
            .unwrap()
            .to_vec();
        let got = reads(json!({"mode": "tlsrec", "tlsrec_pos": "10"}), &hello)
            .await
            .concat();
        assert_eq!(got.len(), hello.len() + 5);
        assert_eq!(&got[..3], &hello[..3]);
        assert_eq!(&got[3..5], &5u16.to_be_bytes());
        assert_eq!(&got[5..10], &hello[5..10]);
        assert_eq!(&got[10..13], &hello[..3]);
        let rest = u16::from_be_bytes([hello[3], hello[4]]) - 5;
        assert_eq!(&got[13..15], &rest.to_be_bytes());
        assert_eq!(&got[15..], &hello[10..]);
    }

    #[tokio::test]
    async fn stun_fakes_precede_the_first_request_only() {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = TargetAddr::Ip(server.local_addr().unwrap());
        let ob = outbound(json!({"udp_mode": "stun", "udp_repeats": 2})).unwrap();
        let mut stun = vec![0u8; 20];
        stun[1] = 1;
        stun[4..8].copy_from_slice(&[0x21, 0x12, 0xa4, 0x42]);
        stun[8..20].copy_from_slice(b"transaction1");
        let c = ob.dial_udp(&target).await.unwrap();
        c.send_to(&stun, &target).await.unwrap();
        c.send_to(&stun, &target).await.unwrap();
        let mut got = Vec::new();
        let mut buf = [0u8; 2048];
        for _ in 0..4 {
            let (n, _) = server.recv_from(&mut buf).await.unwrap();
            got.push(buf[..n].to_vec());
        }
        for fake in &got[..2] {
            assert_eq!(fake[..8], [0x01, 0x11, 0, 0, 0x21, 0x12, 0xa4, 0x42]);
            assert_ne!(fake[8..20], stun[8..20]);
        }
        assert_eq!(got[2..], [stun.clone(), stun]);
    }

    fn hello() -> Vec<u8> {
        awgm_desync::v2::fake::embedded("tls_google")
            .unwrap()
            .to_vec()
    }

    async fn take(s: &mut tokio::net::TcpStream, n: usize) -> Vec<u8> {
        let mut got = vec![0u8; n];
        s.read_exact(&mut got).await.unwrap();
        got
    }

    fn learned(ob: &DesyncV1Outbound) -> serde_json::Value {
        serde_json::from_str(&ob.desync_stats(1 << 20).unwrap().0).unwrap()
    }

    #[tokio::test]
    async fn adaptive_replays_the_hello_on_the_next_candidate() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let ob =
            outbound(json!({"mode": "split", "auto_tune": true, "adaptive": {"max_attempts": 2}}))
                .unwrap();
        let ids = ob.learning.as_ref().unwrap().learner.ids.clone();
        let hello = hello();
        let n = hello.len();
        let server = tokio::spawn(async move {
            let (mut first, _) = l.accept().await.unwrap();
            let one = take(&mut first, n).await;
            drop(first);
            let (mut second, _) = l.accept().await.unwrap();
            let two = take(&mut second, n).await;
            second.write_all(&[22, 3, 3, 0, 1, 2]).await.unwrap();
            let mut rest = Vec::new();
            second.read_to_end(&mut rest).await.unwrap();
            (one, two)
        });
        let mut c = ob.dial_tcp(&TargetAddr::Ip(addr)).await.unwrap();
        c.write_all(&hello).await.unwrap();
        let mut reply = [0u8; 6];
        c.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [22, 3, 3, 0, 1, 2]);
        drop(c);
        let (one, two) = server.await.unwrap();
        assert_eq!((one.clone(), two), (hello.clone(), hello));
        let v = learned(&ob);
        let key = format!("host:{addr}|route:0");
        let scores = &v["entries"][&key]["strategies"];
        assert_eq!(scores[&ids[0]]["failure"], 1);
        assert_eq!(scores[&ids[0]]["last_reason"], "early read: EOF");
        assert_eq!(scores[&ids[1]]["success"], 1);
        assert_eq!(scores[&ids[1]]["last_reason"], "server response");
        assert_eq!(v["current"], json!(ids[1]));
        assert_eq!(
            v["last_switch"],
            json!(format!("{} -> {}: server response", ids[0], ids[1]))
        );
        assert_eq!(v["active"], 0);
        assert_eq!(v["entries"]["global|route:0"]["hosts"], json!([key]));
    }

    #[tokio::test]
    async fn a_tls_alert_counts_against_the_strategy_without_replay() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let ob = outbound(json!({"mode": "split", "auto_tune": true})).unwrap();
        let ids = ob.learning.as_ref().unwrap().learner.ids.clone();
        let n = hello().len();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            take(&mut s, n).await;
            s.write_all(&[21, 3, 3, 0, 2, 2, 40]).await.unwrap();
            drop(s);
            tokio::time::timeout(std::time::Duration::from_millis(300), l.accept())
                .await
                .is_ok()
        });
        let mut c = ob.dial_tcp(&TargetAddr::Ip(addr)).await.unwrap();
        c.write_all(&hello()).await.unwrap();
        let mut got = Vec::new();
        c.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, [21, 3, 3, 0, 2, 2, 40]);
        assert!(!server.await.unwrap());
        let v = learned(&ob);
        let s = &v["entries"][format!("host:{addr}|route:0")]["strategies"][&ids[0]];
        assert_eq!(
            (s["success"].clone(), s["failure"].clone()),
            (json!(0), json!(1))
        );
        assert_eq!(s["last_reason"], "TLS alert");
    }

    #[tokio::test]
    async fn an_incomplete_hello_is_never_replayed() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let ob = outbound(json!({"mode": "split", "auto_tune": true})).unwrap();
        let server = tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            drop(s);
            tokio::time::timeout(std::time::Duration::from_millis(300), l.accept())
                .await
                .is_ok()
        });
        let mut c = ob.dial_tcp(&TargetAddr::Ip(addr)).await.unwrap();
        c.write_all(&hello()[..100]).await.unwrap();
        let mut got = Vec::new();
        let _ = c.read_to_end(&mut got).await;
        assert!(got.is_empty());
        assert!(!server.await.unwrap());
    }

    #[tokio::test]
    async fn plain_http_is_never_replayed() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let ob = outbound(json!({"mode": "split", "auto_tune": true})).unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            take(&mut s, REQUEST.len()).await;
            drop(s);
            tokio::time::timeout(std::time::Duration::from_millis(300), l.accept())
                .await
                .is_ok()
        });
        let mut c = ob.dial_tcp(&TargetAddr::Ip(addr)).await.unwrap();
        c.write_all(REQUEST).await.unwrap();
        let mut got = Vec::new();
        c.read_to_end(&mut got).await.unwrap();
        assert!(got.is_empty());
        assert!(!server.await.unwrap());
    }

    #[test]
    fn the_registry_answers_desync_with_the_v1_capability() {
        use crate::registry::OutboundRegistry;
        let manual = outbound(json!({"mode": "split"})).unwrap();
        let id = awgm_desync::v1::adaptive::strategy_id(&manual.opts);
        let learn = outbound(json!({"auto_tune": true})).unwrap();
        learn.learning.as_ref().unwrap().learner.observe(
            &["global|route:0".to_string()],
            0,
            "r",
            true,
            std::time::Duration::ZERO,
            std::time::SystemTime::now(),
        );
        let reg = OutboundRegistry::from_entries(vec![
            ("zz".into(), Arc::new(learn) as awgm_proto::OutboundRef),
            ("aa".into(), Arc::new(manual) as awgm_proto::OutboundRef),
        ]);
        let all: serde_json::Value =
            serde_json::from_str(&reg.desync_stats(None, false).unwrap()).unwrap();
        assert_eq!(all["capability"], "forkop-desync-v1");
        assert_eq!(all["outbound_count"], 2);
        assert_eq!(all["outbounds"]["aa"]["current"], json!(id));
        assert_eq!(all["outbounds"]["aa"]["reason"], "manual strategy");
        assert_eq!(all["outbounds"]["aa"]["entries"], json!({}));
        assert_eq!(all["outbounds"]["zz"]["entry_count"], 1);
        assert!(
            reg.desync2_stats(None, false)
                .unwrap()
                .contains("\"outbound_count\":0")
        );
        assert!(reg.desync_stats(Some("nope"), false).is_none());
        let one: serde_json::Value =
            serde_json::from_str(&reg.desync_stats(Some("zz"), true).unwrap()).unwrap();
        assert_eq!(one["outbounds"]["zz"]["entry_count"], 0);
        assert_eq!(one["outbounds"]["zz"]["reason"], "cleared");
    }

    #[test]
    fn an_invalid_strategy_is_refused_with_the_reference_text() {
        let err = outbound(json!({"mode": "split", "delay": "2s"}))
            .err()
            .unwrap();
        assert_eq!(err.to_string(), "delay must be 0..1s");
    }

    #[test]
    fn autottl_estimates_the_hops_to_the_server() {
        assert_eq!(autottl(60), 3);
        assert_eq!(autottl(64), 1);
        assert_eq!(autottl(20), 32);
        assert_eq!(autottl(120), 7);
        assert_eq!(autottl(65), 32);
        assert_eq!(autottl(250), 4);
        assert_eq!(autottl(255), 1);
    }
}
