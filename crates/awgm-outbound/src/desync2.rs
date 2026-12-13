use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use awgm_desync::v2::adaptive::{Learner, strategy_id};
use awgm_desync::v2::fake::os_rng;
use awgm_desync::v2::flight::{
    MAX_FLIGHT, flight_complete, initial_tls_record, matching_stages, select_profile,
};
use awgm_desync::v2::gojson::{J, to_compact};
use awgm_desync::v2::options::{self, Options};
use awgm_desync::v2::raw::{self, Session};
use awgm_desync::v2::snapshot::{self, Snapshot};
use awgm_desync::v2::tcp::{self, Step};
use awgm_desync::v2::udp;
use awgm_desync::v2::udp_learn::UdpLearning;
use awgm_proto::config::OutboundConfig;
use awgm_proto::{BoxFuture, Outbound, PacketStream, ProxyStream, TargetAddr};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::Sleep;

use crate::direct::{
    DialOptions, DirectPacketStream, bind_direct_udp, dial_tcp_stream, dial_tcp_with_hook,
};

mod learn;
mod relearn;
use learn::{Learning, adaptive_dial};

const ASSEMBLY: Duration = Duration::from_millis(250);
const MAX_DESTINATIONS: usize = 1024;

pub struct Desync2Outbound {
    tag: String,
    opts: Arc<Options>,
    dial: DialOptions,
    learner: Option<Arc<Learning>>,
    udp: Option<Arc<Learning>>,
}

fn learning(learner: Learner, dial: &DialOptions, relearn: bool) -> Arc<Learning> {
    Arc::new(Learning {
        candidates: learner.catalog.iter().cloned().map(Arc::new).collect(),
        learner: Arc::new(learner),
        dial: dial.clone(),
        relearn,
    })
}

impl Desync2Outbound {
    pub fn from_config(ob: &OutboundConfig, dial: DialOptions) -> Result<Self> {
        let raw = ob
            .desync2
            .clone()
            .unwrap_or_else(|| serde_json::Value::Object(Default::default()));
        let mut o = options::decode_options(&J::from(&raw)).map_err(|e| anyhow!("{e}"))?;
        o.detour = ob.detour.clone().unwrap_or_default();
        let o = options::normalize(o).map_err(|e| anyhow!("{e}"))?;
        options::validate_engine(&o).map_err(|e| anyhow!(e))?;
        if let Some(what) = tcp::unsupported(&o) {
            bail!("desync2: {what} is not supported by this build yet");
        }
        let tune = o.auto_tune == Some(true);
        let switch = |f: fn(&options::Adaptive) -> Option<bool>| {
            o.adaptive.as_ref().and_then(f) != Some(false)
        };
        let relearn = switch(|a| a.relearn);
        let learner = tune.then(|| learning(Learner::new(&o), &dial, relearn));
        let udp = (tune && switch(|a| a.udp)).then(|| learning(Learner::new_udp(&o), &dial, false));
        Ok(Self {
            tag: ob.tag.clone(),
            opts: Arc::new(o),
            dial,
            learner,
            udp,
        })
    }
}

impl Desync2Outbound {
    fn control(
        &self,
        action: &str,
        host: &str,
        strategy: &str,
        network: &str,
    ) -> std::result::Result<(), String> {
        let generation = self
            .learner
            .as_ref()
            .map_or(0, |l| learn::partition(l.learner.route_generation()));
        let keys = snapshot::control_keys(host, generation)?;
        let l = match network {
            "" | "tcp" => &self.learner,
            "udp" => &self.udp,
            _ => return Err("network must be tcp or udp".into()),
        };
        let l = l
            .as_ref()
            .ok_or("adaptive learning is disabled for this network")?;
        let now = std::time::SystemTime::now();
        match (action, network) {
            ("relearn", "udp") => l.learner.control(&keys[0], "unban", "", now),
            ("relearn", _) => relearn::schedule(l, &keys, true),
            _ => l.learner.control(&keys[0], action, strategy, now),
        }
    }
}

impl Outbound for Desync2Outbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "Desync2"
    }

    fn supports_udp(&self) -> bool {
        true
    }

    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
        Box::pin(async move {
            match &self.learner {
                Some(l) => adaptive_dial(l, &self.dial, target).await,
                None => Ok(dial_once(&self.dial, target, Arc::clone(&self.opts))
                    .await?
                    .into_stream()),
            }
        })
    }

    fn is_desync2(&self) -> bool {
        true
    }

    fn desync2_stats(&self, budget: usize) -> Option<(String, usize)> {
        let snap = match &self.learner {
            None => Snapshot::manual(strategy_id(&self.opts)),
            Some(l) => {
                let now = std::time::SystemTime::now();
                let p = snapshot::partition(&self.tag, &self.opts);
                let mut s = l.learner.stats(p.clone(), now);
                if let Some(u) = &self.udp {
                    s.udp = Some(Box::new(u.learner.stats(format!("udp:{p}"), now)));
                }
                s
            }
        };
        let (b, used) = snap.bounded(budget);
        Some((to_compact(&b.to_json()), used))
    }

    fn desync2_clear(&self) {
        for l in [&self.learner, &self.udp].into_iter().flatten() {
            l.learner.clear();
        }
    }

    fn desync2_control(
        &self,
        action: &str,
        host: &str,
        strategy: &str,
        network: &str,
    ) -> Option<std::result::Result<(), String>> {
        Some(self.control(action, host, strategy, network))
    }

    fn on_network_change(&self) {
        for l in [&self.learner, &self.udp].into_iter().flatten() {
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
            let inner = bind_direct_udp(target, &self.dial)?;
            let learning = match &self.udp {
                Some(u) => {
                    let logical = match target {
                        TargetAddr::Domain(h, _) => Some((h.clone(), inner.resolve(target).await?)),
                        TargetAddr::Ip(_) => None,
                    };
                    let generation = self
                        .learner
                        .as_ref()
                        .map_or(0, |l| learn::partition(l.learner.route_generation()));
                    let state = UdpLearning::new(
                        Arc::clone(&u.learner),
                        generation,
                        logical,
                        std::time::Instant::now(),
                    );
                    Some((Arc::clone(u), std::sync::Mutex::new(state)))
                }
                None => None,
            };
            Ok(Box::new(Desync2Packets {
                inner,
                opts: Arc::clone(&self.opts),
                counts: tokio::sync::Mutex::new(HashMap::new()),
                learning,
            }) as Box<dyn PacketStream>)
        })
    }
}

enum Dialed {
    Flight(Box<FlightStream>),
    Plain(ProxyStream),
}

impl Dialed {
    fn into_stream(self) -> ProxyStream {
        match self {
            Dialed::Flight(f) => f,
            Dialed::Plain(s) => s,
        }
    }

    fn sent(&self) -> Option<bool> {
        match self {
            Dialed::Flight(f) => Some(f.sent),
            Dialed::Plain(_) => None,
        }
    }

    fn io(&mut self) -> Pin<&mut dyn AsyncReadWriteDyn> {
        match self {
            Dialed::Flight(f) => Pin::new(f.as_mut()),
            Dialed::Plain(s) => Pin::new(s),
        }
    }
}

async fn dial_once(dial: &DialOptions, target: &TargetAddr, opts: Arc<Options>) -> Result<Dialed> {
    let inner = if dial.detour.is_some() {
        Inner::Other(dial_tcp_stream(target, dial).await?)
    } else {
        let hook_opts = Arc::clone(&opts);
        let hook = move |s: &socket2::Socket, dst: SocketAddr| -> io::Result<()> {
            pre_syn(&hook_opts, std::os::fd::AsRawFd::as_raw_fd(s), dst).map_err(io::Error::other)
        };
        Inner::Tcp(dial_tcp_with_hook(target, dial, &hook).await?)
    };
    if !opts
        .profiles
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .any(|p| p.network == "tcp")
    {
        return Ok(Dialed::Plain(inner.into_stream()));
    }
    let mut ipv6 = matches!(target, TargetAddr::Ip(SocketAddr::V6(_)));
    let mut session = None;
    let mut incoming_ttl = 0;
    if let Inner::Tcp(t) = &inner {
        let peer = t.peer_addr()?;
        if tcp::needs_ttl(&opts) {
            incoming_ttl = observed_ttl(peer, t.local_addr()?).await;
        }
        ipv6 = peer.ip().to_canonical().is_ipv6();
        if tcp::needs_raw(&opts) {
            session = Some(
                Session::new(std::os::fd::AsRawFd::as_raw_fd(t), t.local_addr()?, peer)
                    .map_err(|e| anyhow!(e))?,
            );
        }
    } else if tcp::needs_raw(&opts) {
        bail!(
            "tls_spoof: no established TCP connection of its own under this one (it does not work with tcp_fast_open, nor over a multiplexed transport)"
        );
    }
    let port = target.port();
    let planner: Planner = Box::new(move |b, transform| {
        let profiles = opts.profiles.as_deref().unwrap_or(&[]);
        tcp::plan(profiles, port, ipv6, incoming_ttl, b, transform)
    });
    Ok(Dialed::Flight(Box::new(FlightStream::new(
        inner, session, planner,
    ))))
}

pub(crate) enum Inner {
    Tcp(TcpStream),
    Other(ProxyStream),
}

impl Inner {
    pub(crate) fn into_stream(self) -> ProxyStream {
        match self {
            Inner::Tcp(t) => Box::new(t),
            Inner::Other(s) => s,
        }
    }

    fn io(&mut self) -> Pin<&mut dyn AsyncReadWriteDyn> {
        match self {
            Inner::Tcp(t) => Pin::new(t),
            Inner::Other(s) => Pin::new(s),
        }
    }

    fn push(&self) {
        if let Inner::Tcp(t) = self {
            let _ = t.set_nodelay(true);
        }
    }

    fn poll_urgent(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Inner::Tcp(t) = self else {
            return Poll::Ready(Err(io::Error::other(
                "desync: OOB requires an owned TCP socket",
            )));
        };
        loop {
            ready!(t.poll_write_ready(cx))?;
            let sent = t.try_io(tokio::io::Interest::WRITABLE, || {
                let fd = std::os::fd::AsRawFd::as_raw_fd(t);
                let byte = [0u8];
                // SAFETY: fd is the live socket owned by `t`; the buffer is a valid one-byte array.
                let n = unsafe {
                    libc::send(
                        fd,
                        byte.as_ptr().cast(),
                        1,
                        libc::MSG_OOB | libc::MSG_DONTWAIT,
                    )
                };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(n)
                }
            });
            return Poll::Ready(match sent {
                Ok(1) => Ok(()),
                Ok(_) => Err(io::Error::other("desync: short urgent write")),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(e) => Err(e),
            });
        }
    }
}

trait AsyncReadWriteDyn: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin + ?Sized> AsyncReadWriteDyn for T {}

enum State {
    Buffering {
        buf: Vec<u8>,
        timer: Option<Pin<Box<Sleep>>>,
    },
    Flushing {
        steps: VecDeque<Step>,
        at: usize,
        sleep: Option<Pin<Box<Sleep>>>,
    },
    Done,
    Failed(io::ErrorKind, String),
}

fn pre_syn(opts: &Options, fd: std::os::fd::RawFd, dst: SocketAddr) -> Result<(), String> {
    if let Some(cfg) = &opts.socket {
        options::set_socket_window(fd, cfg)?;
        if !cfg.syndata.is_empty() {
            let payload = awgm_desync::v2::fake::resolve_blob(&[], &cfg.syndata, "", &mut os_rng)?;
            raw::inject_syn(fd, dst, None, &payload, cfg.syn_ttl as u8)?;
        }
    }
    if tcp::needs_ttl(opts) {
        raw::observe_syn_ack(dst)?;
    }
    Ok(())
}

pub(crate) async fn observed_ttl(remote: SocketAddr, local: SocketAddr) -> i32 {
    for attempt in 0..5 {
        if let Some(ttl) = raw::observed_ttl(remote, local) {
            return i32::from(ttl);
        }
        if attempt != 4 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }
    0
}

pub(crate) type Planner = Box<dyn Fn(Vec<u8>, bool) -> Result<Vec<Step>, String> + Send + Sync>;

pub(crate) struct FlightStream {
    inner: Inner,
    session: Option<Session>,
    planner: Planner,
    state: State,
    sent: bool,
    queued: usize,
}

impl FlightStream {
    pub(crate) fn new(inner: Inner, session: Option<Session>, planner: Planner) -> Self {
        Self {
            inner,
            session,
            planner,
            state: State::Buffering {
                buf: Vec::new(),
                timer: None,
            },
            sent: false,
            queued: 0,
        }
    }

    fn pass(&mut self, cx: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> {
        let r = ready!(self.inner.io().poll_write(cx, b));
        if matches!(r, Ok(n) if n > 0) {
            self.sent = true;
        }
        Poll::Ready(r)
    }

    fn fail(&mut self, e: io::Error) -> io::Error {
        self.state = State::Failed(e.kind(), e.to_string());
        e
    }

    fn start(&mut self, transform: bool) -> io::Result<()> {
        let State::Buffering { buf, .. } = &mut self.state else {
            return Ok(());
        };
        let buf = std::mem::take(buf);
        match (self.planner)(buf, transform) {
            Ok(steps) => {
                self.state = State::Flushing {
                    steps: steps.into(),
                    at: 0,
                    sleep: None,
                };
                Ok(())
            }
            Err(e) => Err(self.fail(io::Error::other(e))),
        }
    }

    fn drive(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            match &mut self.state {
                State::Buffering { timer, .. } => {
                    let Some(t) = timer else {
                        return Poll::Pending;
                    };
                    ready!(t.as_mut().poll(cx));
                    self.start(false)?;
                }
                State::Flushing { steps, at, sleep } => {
                    if let Some(s) = sleep {
                        ready!(s.as_mut().poll(cx));
                        *sleep = None;
                    }
                    let Some(step) = steps.front() else {
                        if let Some(session) = &mut self.session {
                            session.close();
                        }
                        self.state = State::Done;
                        continue;
                    };
                    match step {
                        Step::Write(data) => {
                            let r = match self.inner.io().poll_write(cx, &data[*at..]) {
                                Poll::Ready(r) => r,
                                Poll::Pending => return Poll::Pending,
                            };
                            match r {
                                Ok(0) => {
                                    return Poll::Ready(Err(
                                        self.fail(io::ErrorKind::WriteZero.into())
                                    ));
                                }
                                Ok(n) => {
                                    self.sent = true;
                                    let State::Flushing { steps, at, .. } = &mut self.state else {
                                        unreachable!()
                                    };
                                    *at += n;
                                    if steps.front().is_some_and(
                                        |s| matches!(s, Step::Write(d) if *at == d.len()),
                                    ) {
                                        steps.pop_front();
                                        *at = 0;
                                        self.inner.push();
                                    }
                                }
                                Err(e) => return Poll::Ready(Err(self.fail(e))),
                            }
                        }
                        Step::Urgent => {
                            if let Err(e) = ready!(self.inner.poll_urgent(cx)) {
                                return Poll::Ready(Err(self.fail(e)));
                            }
                            self.inner.push();
                            if let State::Flushing { steps, .. } = &mut self.state {
                                steps.pop_front();
                            }
                        }
                        Step::Prepare(_) | Step::Queue(..) | Step::Raw(_) => {
                            let Some(step) = steps.pop_front() else {
                                continue;
                            };
                            let Some(session) = &mut self.session else {
                                return Poll::Ready(Err(self.fail(io::Error::other(
                                    "desync: raw TCP session is unavailable",
                                ))));
                            };
                            let r = match step {
                                Step::Prepare(ts) => session.prepare(ts),
                                Step::Queue(data, urgent) => session.queue(&data, urgent),
                                Step::Raw(p) => session.send(&p).map(|()| {
                                    self.sent |= p.application;
                                }),
                                _ => Ok(()),
                            };
                            if let Err(e) = r {
                                session.close();
                                return Poll::Ready(Err(self.fail(io::Error::other(e))));
                            }
                        }
                        Step::Rest(_) => {
                            let Some(Step::Rest(b)) = steps.pop_front() else {
                                continue;
                            };
                            if self.queued > 0 {
                                steps.clear();
                                if self.queued < b.len() {
                                    steps.push_back(Step::Write(b[self.queued..].to_vec()));
                                }
                            }
                        }
                        Step::Covered(_) => {
                            let Some(Step::Covered(b)) = steps.pop_front() else {
                                continue;
                            };
                            if self.queued == 0 {
                                let Some(session) = &mut self.session else {
                                    return Poll::Ready(Err(self.fail(io::Error::other(
                                        "desync: raw TCP session is unavailable",
                                    ))));
                                };
                                match session.queue_prefix(&b) {
                                    Ok(n) => self.queued = n,
                                    Err(e) => {
                                        session.close();
                                        return Poll::Ready(Err(self.fail(io::Error::other(e))));
                                    }
                                }
                            }
                        }
                        Step::Pause(d) => {
                            let d = *d;
                            steps.pop_front();
                            if !d.is_zero() {
                                *sleep = Some(Box::pin(tokio::time::sleep(d)));
                            }
                        }
                    }
                }
                State::Done => return Poll::Ready(Ok(())),
                State::Failed(kind, msg) => {
                    return Poll::Ready(Err(io::Error::new(*kind, msg.clone())));
                }
            }
        }
    }
}

impl AsyncRead for FlightStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Poll::Ready(Err(e)) = this.drive(cx) {
            return Poll::Ready(Err(e));
        }
        this.inner.io().poll_read(cx, buf)
    }
}

impl AsyncWrite for FlightStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let State::Buffering { buf, timer } = &mut this.state else {
            ready!(this.drive(cx))?;
            return this.pass(cx, b);
        };
        if b.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if buf.len() + b.len() > MAX_FLIGHT {
            this.start(false)?;
            ready!(this.drive(cx))?;
            return this.pass(cx, b);
        }
        if timer.is_none() {
            *timer = Some(Box::pin(tokio::time::sleep(ASSEMBLY)));
        }
        buf.extend_from_slice(b);
        let complete = if buf[0] != 22 || initial_tls_record(buf) {
            flight_complete(buf)
        } else {
            Ok(true)
        };
        match complete {
            Err(e) => return Poll::Ready(Err(this.fail(io::Error::other(e)))),
            Ok(false) => {
                let _ = this.drive(cx);
                return Poll::Ready(Ok(b.len()));
            }
            Ok(true) => this.start(true)?,
        }
        match this.drive(cx) {
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            _ => Poll::Ready(Ok(b.len())),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.drive(cx) {
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending if !matches!(this.state, State::Buffering { .. }) => {
                return Poll::Pending;
            }
            _ => {}
        }
        this.inner.io().poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.start(false)?;
        ready!(this.drive(cx))?;
        this.inner.io().poll_shutdown(cx)
    }
}

struct Desync2Packets {
    inner: DirectPacketStream,
    opts: Arc<Options>,
    counts: tokio::sync::Mutex<HashMap<SocketAddr, u64>>,
    learning: Option<(Arc<Learning>, std::sync::Mutex<UdpLearning>)>,
}

impl Desync2Packets {
    fn learn(&self) -> Option<std::sync::MutexGuard<'_, UdpLearning>> {
        self.learning
            .as_ref()
            .map(|(_, m)| m.lock().unwrap_or_else(|e| e.into_inner()))
    }

    async fn send(&self, data: &[u8], sa: SocketAddr, opts: &Options) -> io::Result<usize> {
        let sock = self
            .inner
            .socket(&sa)
            .ok_or_else(|| io::Error::from(io::ErrorKind::AddrNotAvailable))?;
        let profiles = opts.profiles.as_deref().unwrap_or(&[]);
        let mut counts = self.counts.lock().await;
        if select_profile(profiles, "udp", sa.port(), "").is_none() {
            return sock.send_to(data, sa).await;
        }
        if !counts.contains_key(&sa) && counts.len() >= MAX_DESTINATIONS {
            return Err(io::Error::other(format!(
                "desync: UDP destination limit ({MAX_DESTINATIONS}) reached"
            )));
        }
        let count = counts.entry(sa).or_default();
        *count += 1;
        let count = *count;
        let kind = udp::udp_payload_type(data);
        let Some(p) = select_profile(profiles, "udp", sa.port(), kind) else {
            return sock.send_to(data, sa).await;
        };
        let (first, last) = options::parse_out_range(&p.out_range).unwrap_or((1, 1));
        if (count as i64) < first || (count as i64) > last {
            return sock.send_to(data, sa).await;
        }
        let stages = matching_stages(p.stages.as_deref().unwrap_or(&[]), kind);
        let (fakes, wire) = udp::plan(data, &stages).map_err(io::Error::other)?;
        let v6 = sa.is_ipv6();
        for fake in &fakes {
            if let Some(mut l) = self.learn() {
                l.fake(&fake.data, sa);
            }
            if fake.ttl == 0 {
                send_fake(sock, sa, fake).await?;
                continue;
            }
            let original = ttl_get(sock, v6)
                .map_err(|e| io::Error::other(format!("desync: set UDP TTL: {e}")))?;
            ttl_set(sock, v6, u32::from(fake.ttl))
                .map_err(|e| io::Error::other(format!("desync: set UDP TTL: {e}")))?;
            let sent = send_fake(sock, sa, fake).await;
            let restored = ttl_set(sock, v6, original);
            sent?;
            restored.map_err(|e| io::Error::other(format!("desync: restore UDP TTL: {e}")))?;
        }
        if sock.send_to(&wire, sa).await? != wire.len() {
            return Err(io::Error::other("desync: partial UDP datagram"));
        }
        Ok(data.len())
    }
}

struct ReadGuard<'a>(&'a Desync2Packets, bool);

impl Drop for ReadGuard<'_> {
    fn drop(&mut self) {
        if self.1
            && let Some(mut l) = self.0.learn()
        {
            l.end_read(None, true, std::time::Instant::now());
        }
    }
}

pub(crate) fn ttl_get(sock: &UdpSocket, v6: bool) -> io::Result<u32> {
    let s = socket2::SockRef::from(sock);
    if v6 { s.unicast_hops_v6() } else { s.ttl() }
}

pub(crate) fn ttl_set(sock: &UdpSocket, v6: bool, ttl: u32) -> io::Result<()> {
    let s = socket2::SockRef::from(sock);
    if v6 {
        s.set_unicast_hops_v6(ttl)
    } else {
        s.set_ttl(ttl)
    }
}

async fn send_fake(sock: &UdpSocket, sa: SocketAddr, fake: &udp::Fake) -> io::Result<()> {
    for _ in 0..fake.repeats {
        if sock.send_to(&fake.data, sa).await? != fake.data.len() {
            return Err(io::Error::other("desync: partial fake UDP datagram"));
        }
    }
    Ok(())
}

impl PacketStream for Desync2Packets {
    fn send_to<'a>(
        &'a self,
        data: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            let sa = self.inner.resolve(target).await?;
            let sa = SocketAddr::new(sa.ip().to_canonical(), sa.port());
            let Some((shared, _)) = &self.learning else {
                return self.send(data, sa, &self.opts).await;
            };
            let picked = self
                .learn()
                .map(|mut l| l.select(data, sa, std::time::Instant::now()));
            let idx = picked.unwrap_or(Ok(0)).map_err(io::Error::other)?;
            let opts = Arc::clone(&shared.candidates[idx]);
            let res = self.send(data, sa, &opts).await;
            if let Some(mut l) = self.learn() {
                let ok = res.as_ref().is_ok_and(|n| *n == data.len());
                l.sent(data, sa, ok, std::time::Instant::now());
            }
            res
        })
    }

    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, TargetAddr)>> {
        Box::pin(async move {
            if self.learning.is_none() {
                return self.inner.recv_from(buf).await;
            }
            if let Some(mut l) = self.learn() {
                l.begin_read(std::time::Instant::now());
            }
            let mut guard = ReadGuard(self, true);
            let res = {
                let recv = self.inner.recv_from(buf);
                tokio::pin!(recv);
                loop {
                    let next = self.learn().and_then(|l| l.next_deadline());
                    let Some(at) = next else { break recv.await };
                    tokio::select! {
                        r = &mut recv => break r,
                        _ = tokio::time::sleep_until(tokio::time::Instant::from_std(at)) => {
                            if let Some(mut l) = self.learn() {
                                l.tick(std::time::Instant::now());
                            }
                        }
                    }
                }
            };
            guard.1 = false;
            if let Some(mut l) = self.learn() {
                let now = std::time::Instant::now();
                match &res {
                    Ok((n, TargetAddr::Ip(from))) => {
                        l.end_read(Some((&buf[..*n], *from)), false, now)
                    }
                    Ok(_) => l.end_read(None, false, now),
                    Err(_) => l.end_read(None, true, now),
                }
            }
            res
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn outbound(strategy: serde_json::Value) -> Result<Desync2Outbound> {
        let ob = OutboundConfig {
            outbound_type: "desync2".into(),
            tag: "d".into(),
            desync2: Some(strategy),
            ..Default::default()
        };
        Desync2Outbound::from_config(&ob, DialOptions::default())
    }

    fn tcp_profile(stage: serde_json::Value) -> serde_json::Value {
        json!({"auto_tune": false, "profiles": [{"network": "tcp", "stages": [stage]}]})
    }

    fn hello() -> Vec<u8> {
        awgm_desync::v2::fake::embedded("tls_google")
            .unwrap()
            .to_vec()
    }

    async fn listener(oob_inline: bool) -> (TcpListener, TargetAddr) {
        let std = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        socket2::SockRef::from(&std)
            .set_out_of_band_inline(oob_inline)
            .unwrap();
        std.set_nonblocking(true).unwrap();
        let l = TcpListener::from_std(std).unwrap();
        let target = TargetAddr::Ip(l.local_addr().unwrap());
        (l, target)
    }

    async fn received(strategy: serde_json::Value, oob_inline: bool) -> Vec<u8> {
        let (l, target) = listener(oob_inline).await;
        let ob = outbound(strategy).unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut got = Vec::new();
            s.read_to_end(&mut got).await.unwrap();
            got
        });
        let mut c = ob.dial_tcp(&target).await.unwrap();
        c.write_all(&hello()).await.unwrap();
        c.shutdown().await.unwrap();
        server.await.unwrap()
    }

    #[tokio::test]
    async fn split_with_delay_sends_the_first_byte_alone() {
        let (l, target) = listener(false).await;
        let ob = outbound(tcp_profile(
            json!({"kind": "split", "pos": "1", "delay": "300ms"}),
        ))
        .unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut first = [0u8; 4096];
            let n = s.read(&mut first).await.unwrap();
            let mut rest = Vec::new();
            s.read_to_end(&mut rest).await.unwrap();
            (first[..n].to_vec(), rest)
        });
        let mut c = ob.dial_tcp(&target).await.unwrap();
        c.write_all(&hello()).await.unwrap();
        c.shutdown().await.unwrap();
        let (first, rest) = server.await.unwrap();
        assert_eq!(first, vec![0x16]);
        assert_eq!(rest, hello()[1..]);
    }

    #[tokio::test]
    async fn tlsrec_cuts_the_record_at_midsld() {
        let h = hello();
        let mut want = vec![0x16, 0x03, 0x01, 0x00, 0x7f];
        want.extend_from_slice(&h[5..132]);
        want.extend_from_slice(&[h[0], h[1], h[2], 0x02, 0x25]);
        want.extend_from_slice(&h[132..]);
        let got = received(
            tcp_profile(json!({"kind": "tlsrec", "pos": "midsld"})),
            false,
        )
        .await;
        assert_eq!(got, want);
    }

    #[tokio::test]
    async fn oob_sends_an_urgent_byte_after_the_cut() {
        let h = hello();
        let mut want = h[..1].to_vec();
        want.push(0);
        want.extend_from_slice(&h[1..]);
        let got = received(tcp_profile(json!({"kind": "oob", "pos": "1"})), true).await;
        assert_eq!(got, want);
    }

    #[tokio::test]
    async fn an_unfinished_flight_goes_out_unchanged_after_the_assembly_timeout() {
        let (l, target) = listener(false).await;
        let ob = outbound(tcp_profile(json!({"kind": "tlsrec", "pos": "1"}))).unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut got = vec![0u8; 100];
            s.read_exact(&mut got).await.unwrap();
            s.write_all(b"ok").await.unwrap();
            got
        });
        let mut c = ob.dial_tcp(&target).await.unwrap();
        let start = tokio::time::Instant::now();
        c.write_all(&hello()[..100]).await.unwrap();
        let mut reply = [0u8; 2];
        tokio::time::timeout(Duration::from_secs(3), c.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert!(start.elapsed() >= ASSEMBLY);
        assert_eq!(&reply, b"ok");
        assert_eq!(server.await.unwrap(), hello()[..100]);
    }

    #[test]
    fn udp_ipv6_ext_is_refused_until_the_udp_injector_lands() {
        let e = outbound(json!({"profiles": [{"network": "udp", "stages": [{"kind": "fake", "blob": "hex:00", "ipv6_ext": "hopbyhop"}]}]}))
            .err()
            .unwrap();
        assert_eq!(
            e.to_string(),
            "desync2: UDP ipv6_ext is not supported by this build yet"
        );
        assert!(outbound(json!({"preset": "fake-autottl"})).is_ok());
    }

    #[tokio::test]
    async fn raw_stages_over_a_detour_fail_at_dial() {
        let ob = OutboundConfig {
            outbound_type: "desync2".into(),
            tag: "d".into(),
            desync2: Some(json!({"preset": "fake-md5"})),
            ..Default::default()
        };
        let registry: Arc<std::sync::RwLock<HashMap<String, awgm_proto::OutboundRef>>> =
            Default::default();
        registry.write().unwrap().insert(
            "x".into(),
            Arc::new(crate::direct::DirectOutbound::new(
                "x".into(),
                DialOptions::default(),
            )),
        );
        let dial = DialOptions {
            detour: Some(crate::direct::DetourTarget {
                tag: "x".into(),
                registry,
            }),
            ..DialOptions::default()
        };
        let d = Desync2Outbound::from_config(&ob, dial).unwrap();
        let (_l, target) = listener(false).await;
        let e = d.dial_tcp(&target).await.err().unwrap();
        assert!(
            e.to_string()
                .starts_with("tls_spoof: no established TCP connection"),
            "{e}"
        );
    }

    fn recv_ttl(sock: &std::net::UdpSocket, buf: &mut [u8]) -> (usize, i32) {
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        let mut space = [0u8; 64];
        // SAFETY: msghdr is plain data; every pointer set below outlives the recvmsg call.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = space.as_mut_ptr().cast();
        msg.msg_controllen = space.len() as _;
        let fd = std::os::fd::AsRawFd::as_raw_fd(sock);
        // SAFETY: fd is a live UDP socket and msg points at valid buffers.
        let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
        assert!(n >= 0);
        // SAFETY: msg was filled by recvmsg; the CMSG macros walk its control buffer.
        let ttl = unsafe {
            let c = libc::CMSG_FIRSTHDR(&msg);
            assert!(!c.is_null() && (*c).cmsg_type == libc::IP_TTL);
            *(libc::CMSG_DATA(c) as *const i32)
        };
        (n as usize, ttl)
    }

    #[tokio::test]
    async fn udp_fakes_and_udplen_apply_only_inside_out_range() {
        let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let on: libc::c_int = 1;
        // SAFETY: server is a live UDP socket; the option value is a c_int on the stack.
        let rc = unsafe {
            libc::setsockopt(
                std::os::fd::AsRawFd::as_raw_fd(&server),
                libc::IPPROTO_IP,
                libc::IP_RECVTTL,
                (&on as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        assert_eq!(rc, 0);
        server
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let target = TargetAddr::Ip(server.local_addr().unwrap());
        let ob = outbound(json!({"auto_tune": false, "profiles": [{
            "network": "udp",
            "out_range": "2:3",
            "stages": [
                {"kind": "fake", "blob": "hex:aa", "repeats": 2, "ip_ttl": 7},
                {"kind": "udplen", "increment": 3}
            ]
        }]}))
        .unwrap();
        let ps = ob.dial_udp(&target).await.unwrap();
        for d in [b"a", b"b", b"c", b"d"] {
            assert_eq!(ps.send_to(d, &target).await.unwrap(), 1);
        }
        let mut got = Vec::new();
        for _ in 0..8 {
            let mut buf = [0u8; 64];
            let (n, ttl) = recv_ttl(&server, &mut buf);
            got.push((buf[..n].to_vec(), ttl));
        }
        let fake = (vec![0xaa], 7);
        let plain = |d: &[u8]| (d.to_vec(), 64);
        assert_eq!(
            got,
            vec![
                plain(b"a"),
                fake.clone(),
                fake.clone(),
                plain(b"b\0\0\0"),
                fake.clone(),
                fake,
                plain(b"c\0\0\0"),
                plain(b"d"),
            ]
        );
    }

    enum Serve {
        Close,
        Hold,
        Reply(Vec<u8>),
    }

    async fn serve(l: TcpListener, plan: Vec<Serve>, need: usize) -> Vec<Vec<u8>> {
        let mut seen = Vec::new();
        let mut held = Vec::new();
        for step in plan {
            let (mut s, _) = l.accept().await.unwrap();
            let mut got = Vec::new();
            let mut chunk = [0u8; 8192];
            while got.len() < need {
                let n = s.read(&mut chunk).await.unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&chunk[..n]);
            }
            seen.push(got);
            match step {
                Serve::Close => drop(s),
                Serve::Hold => held.push(s),
                Serve::Reply(r) => {
                    s.write_all(&r).await.unwrap();
                    held.push(s);
                }
            }
        }
        std::mem::forget(held);
        seen
    }

    fn adaptive(extra: serde_json::Value) -> Desync2Outbound {
        let mut v =
            json!({"preset": "split", "auto_tune": true, "adaptive": {"candidates": ["tlsrec"]}});
        if let (Some(a), Some(e)) = (v["adaptive"].as_object_mut(), extra.as_object()) {
            a.extend(e.clone());
        }
        outbound(v).unwrap()
    }

    fn score(
        ob: &Desync2Outbound,
        target: &TargetAddr,
        i: usize,
    ) -> awgm_desync::v2::adaptive::Score {
        let l = ob.learner.as_ref().unwrap();
        let key = learn::keys_for_test(target);
        let s = l.learner.state.lock().unwrap();
        s.entries
            .get(&key)
            .and_then(|e| e.strategies.get(&l.learner.ids[i]))
            .cloned()
            .unwrap_or_default()
    }

    #[tokio::test]
    async fn a_reset_client_hello_is_replayed_on_the_next_strategy() {
        let (l, target) = listener(false).await;
        let ob = adaptive(json!({}));
        let reply = vec![22, 3, 3, 0, 1, 2];
        let server = tokio::spawn(serve(
            l,
            vec![Serve::Close, Serve::Reply(reply.clone())],
            hello().len(),
        ));
        let mut c = ob.dial_tcp(&target).await.unwrap();
        c.write_all(&hello()).await.unwrap();
        let mut got = vec![0u8; reply.len()];
        c.read_exact(&mut got).await.unwrap();
        assert_eq!(got, reply);
        let seen = server.await.unwrap();
        assert_eq!(seen[0], hello());
        assert_eq!(seen.len(), 2);
        assert!(seen[1].len() >= hello().len());
        let first = score(&ob, &target, 0);
        assert_eq!(first.failure, 1);
        assert!(
            first.last_reason.starts_with("early read: "),
            "{}",
            first.last_reason
        );
        let second = score(&ob, &target, 1);
        assert_eq!((second.handshakes, second.failure), (1, 0));
    }

    #[tokio::test]
    async fn a_silent_server_costs_one_budget_share_then_the_next_strategy_answers() {
        let (l, target) = listener(false).await;
        let ob = adaptive(json!({"timeout": "2s"}));
        let reply = vec![22, 3, 3, 0, 1, 9];
        let server = tokio::spawn(serve(
            l,
            vec![Serve::Hold, Serve::Reply(reply.clone())],
            hello().len(),
        ));
        let mut c = ob.dial_tcp(&target).await.unwrap();
        let begin = std::time::Instant::now();
        c.write_all(&hello()).await.unwrap();
        let mut got = vec![0u8; reply.len()];
        c.read_exact(&mut got).await.unwrap();
        let took = begin.elapsed();
        assert_eq!(got, reply);
        assert!(
            took >= Duration::from_millis(900) && took < Duration::from_millis(1800),
            "{took:?}"
        );
        assert_eq!(
            score(&ob, &target, 0).last_reason,
            "early read: i/o timeout"
        );
        assert_eq!(score(&ob, &target, 1).handshakes, 1);
        drop(server);
    }

    #[tokio::test]
    async fn plain_http_is_never_replayed() {
        let (l, target) = listener(false).await;
        let ob = adaptive(json!({}));
        let req = b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n".to_vec();
        let server = tokio::spawn(serve(l, vec![Serve::Close], req.len()));
        let mut c = ob.dial_tcp(&target).await.unwrap();
        c.write_all(&req).await.unwrap();
        let mut rest = Vec::new();
        let r = c.read_to_end(&mut rest).await;
        assert!(r.is_err() || rest.is_empty());
        assert_eq!(server.await.unwrap().len(), 1);
        let first = score(&ob, &target, 0);
        assert_eq!(first.failure, 1);
        assert_eq!(score(&ob, &target, 1), Default::default());
    }

    #[tokio::test]
    async fn a_tls_alert_counts_as_a_failure_without_replay() {
        let (l, target) = listener(false).await;
        let ob = adaptive(json!({}));
        let alert = vec![21, 3, 3, 0, 2, 2, 40];
        let server = tokio::spawn(serve(l, vec![Serve::Reply(alert.clone())], hello().len()));
        let mut c = ob.dial_tcp(&target).await.unwrap();
        c.write_all(&hello()).await.unwrap();
        let mut got = vec![0u8; alert.len()];
        c.read_exact(&mut got).await.unwrap();
        assert_eq!(got, alert);
        let first = score(&ob, &target, 0);
        assert_eq!(
            (first.failure, first.last_reason.as_str()),
            (1, "TLS alert")
        );
        assert_eq!(server.await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_large_plain_response_verifies_the_strategy() {
        let (l, target) = listener(false).await;
        let ob = adaptive(json!({}));
        let req = b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n".to_vec();
        let body = vec![b'x'; 40000];
        let server = tokio::spawn(serve(l, vec![Serve::Reply(body.clone())], req.len()));
        let mut c = ob.dial_tcp(&target).await.unwrap();
        c.write_all(&req).await.unwrap();
        let mut got = vec![0u8; body.len()];
        c.read_exact(&mut got).await.unwrap();
        let first = score(&ob, &target, 0);
        assert_eq!((first.success, first.verified, first.handshakes), (1, 1, 1));
        assert_eq!(first.last_reason, "verified transfer");
        drop(server);
    }

    #[tokio::test]
    async fn when_every_strategy_is_silent_the_read_times_out_at_the_budget() {
        let (l, target) = listener(false).await;
        let ob = adaptive(json!({"timeout": "2s"}));
        let server = tokio::spawn(serve(l, vec![Serve::Hold, Serve::Hold], hello().len()));
        let mut c = ob.dial_tcp(&target).await.unwrap();
        let begin = std::time::Instant::now();
        c.write_all(&hello()).await.unwrap();
        let mut got = [0u8; 1];
        let r = tokio::time::timeout(Duration::from_secs(5), c.read(&mut got))
            .await
            .expect("read must not outlive the adaptive budget");
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(
            begin.elapsed() < Duration::from_millis(2500),
            "{:?}",
            begin.elapsed()
        );
        assert_eq!(
            score(&ob, &target, 0).last_reason,
            "early read: i/o timeout"
        );
        assert_eq!(
            score(&ob, &target, 1).last_reason,
            "initial probe budget exhausted"
        );
        drop(server);
    }

    #[tokio::test]
    async fn plain_traffic_returns_its_probe_permit_at_once() {
        let (l, target) = listener(false).await;
        let ob = adaptive(json!({"max_concurrent": 1}));
        let req = b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n".to_vec();
        let server = tokio::spawn(serve(l, vec![Serve::Hold], req.len()));
        let mut c = ob.dial_tcp(&target).await.unwrap();
        let key = learn::keys_for_test(&target);
        let learner = &ob.learner.as_ref().unwrap().learner;
        assert!(!learner.acquire(&key));
        c.write_all(&req).await.unwrap();
        assert!(learner.acquire(&key));
        drop(server);
    }

    #[tokio::test]
    async fn a_partial_client_hello_is_never_replayed() {
        let (l, target) = listener(false).await;
        let ob = adaptive(json!({}));
        let half = hello()[..100].to_vec();
        let server = tokio::spawn(serve(l, vec![Serve::Close, Serve::Hold], half.len()));
        let mut c = ob.dial_tcp(&target).await.unwrap();
        c.write_all(&half).await.unwrap();
        let mut got = [0u8; 1];
        let r = tokio::time::timeout(Duration::from_secs(3), c.read(&mut got))
            .await
            .unwrap();
        assert!(matches!(r, Ok(0) | Err(_)));
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!server.is_finished());
        assert_eq!(score(&ob, &target, 1), Default::default());
    }

    fn udp_score(ob: &Desync2Outbound, target: &TargetAddr) -> (u64, u64, u64, String) {
        let l = ob.udp.as_ref().unwrap();
        let key = learn::keys_for_test(target);
        let s = l.learner.state.lock().unwrap();
        s.entries
            .get(&key)
            .and_then(|e| e.strategies.get(&l.learner.ids[0]))
            .map_or((0, 0, 0, String::new()), |s| {
                (s.success, s.verified, s.failure, s.last_reason.clone())
            })
    }

    fn stun() -> Vec<u8> {
        let mut p = vec![0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42];
        p.extend(1..=12u8);
        p
    }

    async fn udp_server(reply: bool) -> SocketAddr {
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = s.local_addr().unwrap();
        tokio::spawn(async move {
            let mut b = [0u8; 2048];
            loop {
                let Ok((n, from)) = s.recv_from(&mut b).await else {
                    return;
                };
                if reply && n == 20 && b[0..2] == [0, 1] {
                    let mut r = b[..20].to_vec();
                    r[0] = 1;
                    r[1] = 1;
                    let _ = s.send_to(&r, from).await;
                }
            }
        });
        addr
    }

    #[tokio::test]
    async fn a_stun_reply_verifies_the_udp_strategy() {
        let ob = adaptive(json!({}));
        let target = TargetAddr::Ip(udp_server(true).await);
        let p = ob.dial_udp(&target).await.unwrap();
        p.send_to(&stun(), &target).await.unwrap();
        let mut b = [0u8; 64];
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), p.recv_from(&mut b))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 20);
        assert_eq!(
            udp_score(&ob, &target),
            (1, 1, 0, "verified UDP transfer".into())
        );
    }

    #[tokio::test]
    async fn a_silent_udp_server_fails_the_strategy_after_the_timeout() {
        let ob = adaptive(json!({"timeout": "1s"}));
        let target = TargetAddr::Ip(udp_server(false).await);
        let p = ob.dial_udp(&target).await.unwrap();
        p.send_to(&stun(), &target).await.unwrap();
        let mut b = [0u8; 64];
        let r = tokio::time::timeout(Duration::from_millis(700), p.recv_from(&mut b)).await;
        assert!(r.is_err());
        assert_eq!(udp_score(&ob, &target), (0, 0, 0, String::new()));
        p.send_to(&stun(), &target).await.unwrap();
        let r = tokio::time::timeout(Duration::from_millis(700), p.recv_from(&mut b)).await;
        assert!(r.is_err());
        assert_eq!(udp_score(&ob, &target).3, "");
        let mut fresh = stun();
        fresh[19] = 99;
        p.send_to(&fresh, &target).await.unwrap();
        let r = tokio::time::timeout(Duration::from_millis(1500), p.recv_from(&mut b)).await;
        assert!(r.is_err());
        assert_eq!(
            udp_score(&ob, &target),
            (0, 0, 1, "UDP response timeout".into())
        );
    }

    #[tokio::test]
    async fn a_reply_to_a_request_shaped_fake_teaches_nothing() {
        let ob = outbound(json!({"auto_tune": true, "profiles": [
            {"network": "udp", "stages": [{"kind": "fake", "blob": "reasm_data"}]}
        ]}))
        .unwrap();
        let target = TargetAddr::Ip(udp_server(true).await);
        let p = ob.dial_udp(&target).await.unwrap();
        p.send_to(&stun(), &target).await.unwrap();
        let mut b = [0u8; 64];
        tokio::time::timeout(Duration::from_secs(5), p.recv_from(&mut b))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(udp_score(&ob, &target), (0, 0, 0, String::new()));
    }

    #[test]
    fn relearn_needs_a_hostname() {
        let ob = adaptive(json!({}));
        let l = ob.learner.as_ref().unwrap();
        let k = |s: &str| vec![s.to_string()];
        assert_eq!(
            relearn::schedule(l, &k("host:1.2.3.4:443|route:0"), true),
            Err("background verification requires a hostname".into())
        );
        assert_eq!(
            relearn::schedule(l, &k("host:[::1]:443|route:0"), true),
            Err("background verification requires a hostname".into())
        );
        assert_eq!(
            relearn::schedule(l, &k("global|route:0"), true),
            Err("missing learning destination".into())
        );
        let off = adaptive(json!({"relearn": false}));
        let off = off.learner.as_ref().unwrap();
        assert_eq!(
            relearn::schedule(off, &k("host:1.2.3.4:443|route:0"), false),
            Ok(())
        );
    }

    #[tokio::test]
    async fn a_relearn_that_reaches_nothing_advances_the_cursor_and_ends() {
        let ob = adaptive(json!({"timeout": "2s"}));
        let l = ob.learner.as_ref().unwrap();
        let port = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let key = format!("host:localhost:{port}|route:0");
        let keys = std::slice::from_ref(&key);
        assert_eq!(relearn::schedule(l, keys, false), Ok(()));
        assert_eq!(relearn::schedule(l, keys, true), Ok(()));
        let n = l.learner.ids.len().min(l.learner.limits.max_attempts);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while l.learner.state.lock().unwrap().relearn_active != 0 {
            assert!(tokio::time::Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let s = l.learner.state.lock().unwrap();
        assert!(!s.relearning[&key].1);
        assert_eq!(s.entries[&key].relearn_next, n % l.learner.ids.len());
        assert!(s.entries[&key].strategies.is_empty());
    }

    #[tokio::test]
    async fn two_connect_failures_start_a_background_relearn() {
        let ob = adaptive(json!({"timeout": "2s"}));
        let port = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let target = TargetAddr::Domain("localhost".into(), port);
        let key = learn::keys_for_test(&target);
        let l = ob.learner.as_ref().unwrap();
        let relearning = || {
            l.learner
                .state
                .lock()
                .unwrap()
                .relearning
                .contains_key(&key)
        };
        assert!(ob.dial_tcp(&target).await.is_err());
        assert!(!relearning());
        assert!(ob.dial_tcp(&target).await.is_err());
        assert!(relearning());
    }

    #[test]
    fn udp_learning_follows_the_udp_switch() {
        assert!(adaptive(json!({})).udp.is_some());
        assert!(adaptive(json!({"udp": false})).udp.is_none());
        let plain = outbound(json!({"preset": "split", "auto_tune": false})).unwrap();
        assert!(plain.udp.is_none());
    }

    fn stats(ob: &Desync2Outbound) -> serde_json::Value {
        serde_json::from_str(&ob.desync2_stats(1 << 20).unwrap().0).unwrap()
    }

    #[test]
    fn a_manual_strategy_reports_its_id() {
        let ob = outbound(tcp_profile(json!({"kind": "split", "pos": "1"}))).unwrap();
        let (json, used) = ob.desync2_stats(1 << 20).unwrap();
        assert_eq!(
            json,
            format!(
                r#"{{"entry_count":0,"entries_truncated":false,"version":1,"partition":"","entries":{{}},"active":0,"current":"{}","reason":"manual strategy"}}"#,
                strategy_id(&ob.opts)
            )
        );
        assert_eq!(used, json.len());
        assert_eq!(
            ob.desync2_control("pin", "example.com", "", ""),
            Some(Err("adaptive learning is disabled for this network".into()))
        );
    }

    #[test]
    fn control_validates_before_acting() {
        let ob = adaptive(json!({"udp": false}));
        let c = |a: &str, h: &str, s: &str, n: &str| ob.desync2_control(a, h, s, n).unwrap();
        assert_eq!(c("pin", "a b", "", ""), Err("invalid desync host".into()));
        assert_eq!(
            c("pin", "example.com", "", "sctp"),
            Err("network must be tcp or udp".into())
        );
        assert_eq!(
            c("pin", "example.com", "", "udp"),
            Err("adaptive learning is disabled for this network".into())
        );
        assert_eq!(
            c("relearn", "1.2.3.4", "", ""),
            Err("background verification requires a hostname".into())
        );
        assert_eq!(
            c("pin", "example.com", "", "tcp"),
            Err("pin requires strategy".into())
        );
        assert_eq!(
            c("jump", "example.com", "", ""),
            Err("unknown desync control action \"jump\"".into())
        );
    }

    #[test]
    fn a_pin_shows_in_the_stats_and_clear_drops_it() {
        let ob = adaptive(json!({}));
        let id = ob.learner.as_ref().unwrap().learner.ids[1].clone();
        assert_eq!(
            ob.desync2_control("pin", "Example.COM:443", &id, "tcp"),
            Some(Ok(()))
        );
        let s = stats(&ob);
        assert_eq!(
            s["entries"]["host:example.com:443|route:0"]["pinned"],
            id.as_str()
        );
        assert_eq!(s["entry_count"], 1);
        assert_eq!(s["partition"].as_str().unwrap().len(), 32);
        assert_eq!(
            s["udp"]["partition"],
            format!("udp:{}", s["partition"].as_str().unwrap())
        );
        assert!(s["candidates"][&id].is_object());
        let udp = ob.udp.as_ref().unwrap().learner.ids[0].clone();
        assert_eq!(
            ob.desync2_control("pin", "1.2.3.4", &udp, "udp"),
            Some(Ok(()))
        );
        assert_eq!(
            stats(&ob)["udp"]["entries"]["host:1.2.3.4:443|route:0"]["pinned"],
            udp.as_str()
        );
        ob.desync2_clear();
        let s = stats(&ob);
        assert_eq!(s["entry_count"], 0);
        assert_eq!(s["reason"], "cleared");
        assert_eq!(s["udp"]["entry_count"], 0);
    }

    #[test]
    fn the_registry_composes_the_desync2_answer() {
        use crate::registry::OutboundRegistry;
        let manual = outbound(tcp_profile(json!({"kind": "split", "pos": "1"}))).unwrap();
        let learn = adaptive(json!({}));
        let id = learn.learner.as_ref().unwrap().learner.ids[0].clone();
        learn
            .desync2_control("pin", "example.com", &id, "")
            .unwrap()
            .unwrap();
        let reg = OutboundRegistry::from_entries(vec![
            ("zz".into(), Arc::new(learn) as awgm_proto::OutboundRef),
            ("aa".into(), Arc::new(manual) as awgm_proto::OutboundRef),
            (
                "direct".into(),
                Arc::new(crate::direct::DirectOutbound::new(
                    "direct".into(),
                    DialOptions::default(),
                )) as awgm_proto::OutboundRef,
            ),
        ]);
        let raw = reg.desync2_stats(None, false).unwrap();
        assert!(raw.find("\"aa\":").unwrap() < raw.find("\"zz\":").unwrap());
        let all: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(all["capability"], "desync2");
        assert_eq!(all["outbound_count"], 2);
        assert_eq!(all["outbounds_truncated"], false);
        let tags: Vec<&String> = all["outbounds"].as_object().unwrap().keys().collect();
        assert_eq!(tags, ["aa", "zz"]);
        assert_eq!(all["outbounds"]["zz"]["entry_count"], 1);
        assert!(reg.desync2_stats(Some("direct"), false).is_none());
        assert!(reg.desync2_stats(Some("nope"), false).is_none());
        let one: serde_json::Value =
            serde_json::from_str(&reg.desync2_stats(Some("zz"), true).unwrap()).unwrap();
        assert_eq!(one["outbound_count"], 1);
        assert_eq!(one["outbounds"]["zz"]["entry_count"], 0);
        assert_eq!(one["outbounds"]["zz"]["reason"], "cleared");
    }

    #[test]
    fn a_udp_relearn_lifts_the_ban() {
        let ob = adaptive(json!({}));
        let u = &ob.udp.as_ref().unwrap().learner;
        let k = awgm_desync::v2::snapshot::control_keys("1.2.3.4", 0).unwrap();
        let now = std::time::SystemTime::now();
        for _ in 0..2 {
            u.record_for(
                &k,
                &u.ids[0],
                "UDP response timeout",
                awgm_desync::v2::adaptive::Outcome::Failure,
                Duration::ZERO,
                now,
                "quic",
            );
        }
        let cf =
            || u.state.lock().unwrap().entries[&k[0]].strategies[&u.ids[0]].consecutive_failures;
        assert_eq!(cf(), 2);
        assert_eq!(
            ob.desync2_control("relearn", "1.2.3.4", "", "udp"),
            Some(Ok(()))
        );
        assert_eq!(cf(), 0);
    }

    #[tokio::test]
    async fn a_sniffed_domain_names_the_learning_key() {
        let ob = adaptive(json!({}));
        let port = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let target = TargetAddr::Ip(SocketAddr::from(([127, 0, 0, 1], port)));
        let dial =
            |id: &str| awgm_proto::with_learning_identity(Some(id.into()), ob.dial_tcp(&target));
        assert!(dial("Example.COM.").await.is_err());
        assert!(dial("1.2.3").await.is_err());
        let s = ob.learner.as_ref().unwrap().learner.state.lock().unwrap();
        assert!(
            s.entries
                .contains_key(&format!("host:example.com:{port}|route:0"))
        );
        assert!(
            s.entries
                .contains_key(&format!("host:127.0.0.1:{port}|route:0"))
        );
    }

    async fn plain_server(
        script: impl FnOnce(tokio::net::TcpStream) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send>>
        + Send
        + 'static,
    ) -> TargetAddr {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = TargetAddr::Ip(l.local_addr().unwrap());
        tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            script(s).await;
        });
        target
    }

    fn suspected(ob: &Desync2Outbound, target: &TargetAddr) -> (u64, String) {
        let s = score(ob, target, 0);
        (s.suspected, s.last_reason)
    }

    #[tokio::test]
    async fn a_reset_after_a_partial_response_is_suspected() {
        let ob = adaptive(json!({}));
        let target = plain_server(|mut s| {
            Box::pin(async move {
                let mut b = [0u8; 64];
                let _ = s.read(&mut b).await;
                s.write_all(&[b'x'; 100]).await.unwrap();
                tokio::time::sleep(Duration::from_millis(100)).await;
                socket2::SockRef::from(&s)
                    .set_linger(Some(Duration::ZERO))
                    .unwrap();
            })
        })
        .await;
        let mut c = ob.dial_tcp(&target).await.unwrap();
        c.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        let mut got = [0u8; 100];
        c.read_exact(&mut got).await.unwrap();
        let err = c.read(&mut got).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
        let (n, reason) = suspected(&ob, &target);
        assert_eq!(n, 1);
        assert!(
            reason.starts_with("unverified transport degradation: "),
            "{reason}"
        );
        let _ = c.read(&mut got).await;
        assert_eq!(suspected(&ob, &target).0, 1);
    }

    #[tokio::test]
    async fn a_clean_close_after_a_partial_response_is_not_suspected() {
        let ob = adaptive(json!({}));
        let target = plain_server(|mut s| {
            Box::pin(async move {
                let mut b = [0u8; 64];
                let _ = s.read(&mut b).await;
                s.write_all(&[b'x'; 100]).await.unwrap();
            })
        })
        .await;
        let mut c = ob.dial_tcp(&target).await.unwrap();
        c.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        let mut got = Vec::new();
        c.read_to_end(&mut got).await.unwrap();
        assert_eq!(got.len(), 100);
        assert_eq!(suspected(&ob, &target).0, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_long_silence_after_a_partial_transfer_is_suspected() {
        let ob = adaptive(json!({}));
        let target = plain_server(|mut s| {
            Box::pin(async move {
                let mut b = [0u8; 64];
                let _ = s.read(&mut b).await;
                s.write_all(&[b'x'; 15 * 1024]).await.unwrap();
                std::future::pending::<()>().await;
            })
        })
        .await;
        let mut c = ob.dial_tcp(&target).await.unwrap();
        c.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        let mut got = vec![0u8; 15 * 1024];
        c.read_exact(&mut got).await.unwrap();
        let mut one = [0u8; 1];
        let r = tokio::time::timeout(Duration::from_millis(14_990), c.read(&mut one)).await;
        assert!(r.is_err());
        assert_eq!(suspected(&ob, &target).0, 0);
        let r = tokio::time::timeout(Duration::from_secs(16), c.read(&mut one)).await;
        assert!(r.is_err());
        assert_eq!(
            suspected(&ob, &target),
            (
                1,
                "suspected transfer degradation after partial response".into()
            )
        );
    }

    #[tokio::test(start_paused = true)]
    async fn three_slow_answers_to_active_writes_are_suspected() {
        let ob = adaptive(json!({}));
        let target = plain_server(|mut s| {
            Box::pin(async move {
                let mut b = [0u8; 64];
                for _ in 0..4 {
                    if s.read(&mut b).await.unwrap_or(0) == 0 {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(2100)).await;
                    s.write_all(b"ok").await.unwrap();
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
                socket2::SockRef::from(&s)
                    .set_linger(Some(Duration::ZERO))
                    .unwrap();
            })
        })
        .await;
        let mut c = ob.dial_tcp(&target).await.unwrap();
        let mut got = [0u8; 2];
        for round in 1..=4u64 {
            c.write_all(b"ping").await.unwrap();
            c.read_exact(&mut got).await.unwrap();
            let want = u64::from(round >= 3);
            assert_eq!(suspected(&ob, &target).0, want, "round {round}");
        }
        assert_eq!(
            suspected(&ob, &target).1,
            "three active slow-read observations"
        );
        assert_eq!(
            c.read(&mut got).await.unwrap_err().kind(),
            io::ErrorKind::ConnectionReset
        );
        assert_eq!(
            suspected(&ob, &target),
            (1, "three active slow-read observations".into())
        );
    }

    async fn slow_rounds(reply: Vec<u8>, delay: u64, rounds: u64, write: bool) -> u64 {
        let ob = adaptive(json!({}));
        let len = reply.len();
        let target = plain_server(move |mut s| {
            Box::pin(async move {
                let mut b = [0u8; 64];
                let _ = s.read(&mut b).await;
                loop {
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                    if s.write_all(&reply).await.is_err() {
                        return;
                    }
                    if write && s.read(&mut b).await.unwrap_or(0) == 0 {
                        return;
                    }
                }
            })
        })
        .await;
        let mut c = ob.dial_tcp(&target).await.unwrap();
        c.write_all(b"ping").await.unwrap();
        let mut got = vec![0u8; len];
        for round in 0..rounds {
            c.read_exact(&mut got).await.unwrap();
            if write && round + 1 < rounds {
                c.write_all(b"ping").await.unwrap();
            }
        }
        suspected(&ob, &target).0
    }

    #[tokio::test(start_paused = true)]
    async fn only_slow_small_answers_to_fresh_writes_count() {
        assert_eq!(slow_rounds(b"ok".to_vec(), 2100, 3, true).await, 1);
        assert_eq!(slow_rounds(b"ok".to_vec(), 1900, 3, true).await, 0);
        assert_eq!(slow_rounds(vec![b'x'; 1024], 2100, 3, true).await, 0);
        assert_eq!(slow_rounds(b"ok".to_vec(), 2100, 3, false).await, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn writes_older_than_ten_seconds_are_not_active() {
        assert_eq!(slow_rounds(b"ok".to_vec(), 10_500, 3, true).await, 0);
    }

    #[tokio::test]
    async fn an_error_after_a_clean_eof_is_not_suspected() {
        let ob = adaptive(json!({}));
        let target = plain_server(|mut s| {
            Box::pin(async move {
                let mut b = [0u8; 64];
                let _ = s.read(&mut b).await;
                s.write_all(&[b'x'; 100]).await.unwrap();
                socket2::SockRef::from(&s)
                    .set_linger(Some(Duration::ZERO))
                    .unwrap();
                tokio::time::sleep(Duration::from_millis(50)).await;
                let _ = s.shutdown().await;
                tokio::time::sleep(Duration::from_millis(200)).await;
            })
        })
        .await;
        let mut c = ob.dial_tcp(&target).await.unwrap();
        c.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        let mut got = Vec::new();
        c.read_to_end(&mut got).await.unwrap();
        tokio::time::sleep(Duration::from_millis(400)).await;
        let mut failed = false;
        for _ in 0..20 {
            if c.write_all(b"more").await.is_err() {
                failed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(failed);
        assert_eq!(suspected(&ob, &target).0, 0);
    }

    #[tokio::test]
    async fn a_reset_seen_by_a_write_is_suspected_once() {
        let ob = adaptive(json!({}));
        let target = plain_server(|mut s| {
            Box::pin(async move {
                let mut b = [0u8; 64];
                let _ = s.read(&mut b).await;
                s.write_all(&[b'x'; 100]).await.unwrap();
                tokio::time::sleep(Duration::from_millis(100)).await;
                socket2::SockRef::from(&s)
                    .set_linger(Some(Duration::ZERO))
                    .unwrap();
            })
        })
        .await;
        let mut c = ob.dial_tcp(&target).await.unwrap();
        c.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        let mut got = [0u8; 100];
        c.read_exact(&mut got).await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut failed = false;
        for _ in 0..20 {
            if c.write_all(b"more").await.is_err() {
                failed = true;
                break;
            }
        }
        assert!(failed);
        let (n, reason) = suspected(&ob, &target);
        assert_eq!(n, 1);
        assert!(
            reason.starts_with("unverified transport degradation: "),
            "{reason}"
        );
        let _ = c.read(&mut got).await;
        let _ = c.write_all(b"again").await;
        assert_eq!(suspected(&ob, &target).0, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_short_response_then_silence_is_not_suspected() {
        let ob = adaptive(json!({}));
        let target = plain_server(|mut s| {
            Box::pin(async move {
                let mut b = [0u8; 64];
                let _ = s.read(&mut b).await;
                s.write_all(&[b'x'; 14 * 1024 - 1]).await.unwrap();
                std::future::pending::<()>().await;
            })
        })
        .await;
        let mut c = ob.dial_tcp(&target).await.unwrap();
        c.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        let mut got = vec![0u8; 14 * 1024 - 1];
        c.read_exact(&mut got).await.unwrap();
        let mut one = [0u8; 1];
        let r = tokio::time::timeout(Duration::from_secs(20), c.read(&mut one)).await;
        assert!(r.is_err());
        assert_eq!(suspected(&ob, &target).0, 0);
    }
}
