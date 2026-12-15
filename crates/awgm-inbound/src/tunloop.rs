use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

use anyhow::Result;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;

use awgm_proto::stats::ActiveConnection;
use awgm_proto::{BoxFuture, ProxyStream, TargetAddr};

use crate::relay::{
    ConnGuard, InboundRuntime, Planned, TcpPlan, handle_hijacked_tcp_dns, plan_tcp, track,
};

const RING_CAP: usize = 64 * 1024;
const UP_CAP: usize = 65535;
const RTO_MIN: Duration = Duration::from_millis(200);
const RTO_MAX: Duration = Duration::from_millis(1000);
const VNET_LEN: usize = 10;
const GSO_MAX: usize = 16384;
const IDLE: Duration = Duration::from_secs(120);
const PROBE_EVERY: Duration = Duration::from_secs(30);
const SHRINK_AFTER: Duration = Duration::from_secs(5);
const EARLY_DATA_WAIT: Duration = Duration::from_millis(50);
const FLOW_CAPACITY: usize = 16384;
pub(crate) const TICK: Duration = Duration::from_millis(50);
const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const PSH: u8 = 0x08;
const ACK: u8 = 0x10;

type Key = (SocketAddr, SocketAddr);

pub(crate) struct Ready {
    ids: Mutex<Vec<u32>>,
    pub(crate) notify: Notify,
}

struct FlowWaker {
    id: u32,
    ready: Arc<Ready>,
}

impl Wake for FlowWaker {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.ready
            .ids
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(self.id);
        self.ready.notify.notify_one();
    }
}

#[derive(Clone)]
pub(crate) struct Opts {
    pub tag: String,
    pub dns_hijack: Vec<IpAddr>,
    pub udp_timeout: Duration,
    pub udp_nat_max: usize,
}

enum Conn {
    Waiting(Pin<Box<tokio::time::Sleep>>),
    Dialing(BoxFuture<'static, Result<ProxyStream>>),
    Open(ProxyStream),
}

struct Flow {
    key: Key,
    conn: Conn,
    waker: Waker,
    rcv_nxt: u32,
    iss: u32,
    snd_una: u32,
    snd_nxt: u32,
    synack_acked: bool,
    client_win: u32,
    wscale: u8,
    ring: Vec<u8>,
    mss: usize,
    live: Liveness,
    probe_win: bool,
    start: usize,
    end: usize,
    up: Vec<u8>,
    out_eof: bool,
    fin_sent: bool,
    fin_acked: bool,
    client_fin: bool,
    shut: bool,
    dup_acks: u8,
    rto: Duration,
    rto_at: Option<Instant>,
    ack_due: bool,
    last_win: u16,
    dead: bool,
    stat: Option<(Arc<ActiveConnection>, ConnGuard)>,
    born: Instant,
    sniff_until: Option<Instant>,
}

impl Flow {
    fn our_win(&self) -> u16 {
        (UP_CAP - self.up.len().min(UP_CAP)) as u16
    }
}

struct Tx {
    fd: i32,
}

impl Tx {
    #[allow(clippy::too_many_arguments)]
    fn send(
        &mut self,
        key: &Key,
        seq: u32,
        ack: u32,
        flags: u8,
        win: u16,
        opts: &[u8],
        data: &[u8],
        mss: usize,
    ) {
        let mut h = [0u8; 80];
        let n = header(&mut h, key, seq, ack, flags, win, opts, data, true);
        let gso = data.len() > mss;
        let ipl = ip_len(key);
        let mut v = [0u8; VNET_LEN];
        v[0] = 1;
        v[1] = match (gso, ipl) {
            (false, _) => 0,
            (true, 20) => 1,
            (true, _) => 4,
        };
        v[2..4].copy_from_slice(&(n as u16).to_ne_bytes());
        v[4..6].copy_from_slice(&(if gso { mss as u16 } else { 0 }).to_ne_bytes());
        v[6..8].copy_from_slice(&(ipl as u16).to_ne_bytes());
        v[8..10].copy_from_slice(&16u16.to_ne_bytes());
        let iov = [
            libc::iovec {
                iov_base: v.as_mut_ptr().cast(),
                iov_len: VNET_LEN,
            },
            libc::iovec {
                iov_base: h.as_mut_ptr().cast(),
                iov_len: n,
            },
            libc::iovec {
                iov_base: data.as_ptr() as *mut libc::c_void,
                iov_len: data.len(),
            },
        ];
        // SAFETY: every iovec points at a live buffer of the stated length for the duration of the call.
        unsafe {
            libc::writev(self.fd, iov.as_ptr(), if data.is_empty() { 2 } else { 3 });
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn header(
    h: &mut [u8; 80],
    key: &Key,
    seq: u32,
    ack: u32,
    flags: u8,
    win: u16,
    opts: &[u8],
    data: &[u8],
    partial: bool,
) -> usize {
    let (client, remote) = (key.0, key.1);
    let thl = 20 + opts.len();
    let tcp_len = thl + data.len();
    let mut ph = [0u8; 40];
    let (ip_len, ph) = match (client.ip(), remote.ip()) {
        (IpAddr::V4(c), IpAddr::V4(r)) => {
            h[0] = 0x45;
            h[1] = 0;
            h[2..4].copy_from_slice(&((20 + tcp_len) as u16).to_be_bytes());
            h[4..6].fill(0);
            h[6] = 0x40;
            h[7] = 0;
            h[8] = 64;
            h[9] = 6;
            h[10..12].fill(0);
            h[12..16].copy_from_slice(&r.octets());
            h[16..20].copy_from_slice(&c.octets());
            let ipc = fold(sum(&h[..20], 0));
            h[10..12].copy_from_slice(&ipc.to_ne_bytes());
            ph[0..4].copy_from_slice(&r.octets());
            ph[4..8].copy_from_slice(&c.octets());
            ph[9] = 6;
            ph[10..12].copy_from_slice(&(tcp_len as u16).to_be_bytes());
            (20, &ph[..12])
        }
        (c, r) => {
            let c = ipv6(c);
            let r = ipv6(r);
            h[0..4].copy_from_slice(&[0x60, 0, 0, 0]);
            h[4..6].copy_from_slice(&(tcp_len as u16).to_be_bytes());
            h[6] = 6;
            h[7] = 64;
            h[8..24].copy_from_slice(&r.octets());
            h[24..40].copy_from_slice(&c.octets());
            ph[0..32].copy_from_slice(&h[8..40]);
            ph[32..36].copy_from_slice(&(tcp_len as u32).to_be_bytes());
            ph[39] = 6;
            (40, &ph[..])
        }
    };
    let t = &mut h[ip_len..ip_len + thl];
    t[0..2].copy_from_slice(&remote.port().to_be_bytes());
    t[2..4].copy_from_slice(&client.port().to_be_bytes());
    t[4..8].copy_from_slice(&seq.to_be_bytes());
    t[8..12].copy_from_slice(&ack.to_be_bytes());
    t[12] = ((thl / 4) as u8) << 4;
    t[13] = flags;
    t[14..16].copy_from_slice(&win.to_be_bytes());
    t[16..20].fill(0);
    t[20..thl].copy_from_slice(opts);
    let c = if partial {
        !fold(sum(ph, 0))
    } else {
        fold(sum(data, sum(t, sum(ph, 0))))
    };
    t[16..18].copy_from_slice(&c.to_ne_bytes());
    ip_len + thl
}

fn ipv6(ip: IpAddr) -> Ipv6Addr {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        IpAddr::V6(v6) => v6,
    }
}

fn our_mss(mtu: usize, key: &Key) -> usize {
    mtu.saturating_sub(ip_len(key) + 20).max(536)
}

fn ip_len(key: &Key) -> usize {
    if key.0.is_ipv6() { 40 } else { 20 }
}

fn sum(d: &[u8], mut s: u64) -> u64 {
    let mut w = d.chunks_exact(4);
    for c in &mut w {
        s += u64::from(u32::from_ne_bytes([c[0], c[1], c[2], c[3]]));
    }
    let r = w.remainder();
    if r.len() >= 2 {
        s += u64::from(u16::from_ne_bytes([r[0], r[1]]));
    }
    if r.len() % 2 == 1 {
        s += u64::from(u16::from_ne_bytes([r[r.len() - 1], 0]));
    }
    s
}

fn fold(mut s: u64) -> u16 {
    while s > 0xffff {
        s = (s & 0xffff) + (s >> 16);
    }
    !(s as u16)
}

fn after(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

struct Seg<'a> {
    key: Key,
    seq: u32,
    ack: u32,
    flags: u8,
    win: u16,
    wscale: Option<u8>,
    mss: Option<u16>,
    data: &'a [u8],
}

#[derive(Debug, PartialEq)]
enum Live {
    Ok,
    Probe,
    Dead,
}

struct Liveness {
    heard: Instant,
    probed: Option<Instant>,
    probes: u8,
}

impl Liveness {
    fn new(now: Instant) -> Self {
        Self {
            heard: now,
            probed: None,
            probes: 0,
        }
    }
    fn heard(&mut self, now: Instant) {
        *self = Self::new(now);
    }
    fn check(&mut self, now: Instant) -> Live {
        if now.duration_since(self.heard) < IDLE {
            return Live::Ok;
        }
        if self
            .probed
            .is_some_and(|p| now.duration_since(p) < PROBE_EVERY)
        {
            return Live::Ok;
        }
        if self.probes >= 3 {
            return Live::Dead;
        }
        self.probes += 1;
        self.probed = Some(now);
        Live::Probe
    }
}

fn parse(p: &[u8]) -> Option<Seg<'_>> {
    let (src, dst, t) = match p.first()? >> 4 {
        4 => {
            if p.len() < 40 || p[9] != 6 {
                return None;
            }
            let ihl = usize::from(p[0] & 0x0f) * 4;
            let total = usize::from(u16::from_be_bytes([p[2], p[3]])).min(p.len());
            if ihl < 20 || total < ihl + 20 {
                return None;
            }
            (
                IpAddr::V4(Ipv4Addr::new(p[12], p[13], p[14], p[15])),
                IpAddr::V4(Ipv4Addr::new(p[16], p[17], p[18], p[19])),
                &p[ihl..total],
            )
        }
        6 => {
            if p.len() < 60 || p[6] != 6 {
                return None;
            }
            let total = (40 + usize::from(u16::from_be_bytes([p[4], p[5]]))).min(p.len());
            if total < 60 {
                return None;
            }
            let a: [u8; 16] = p[8..24].try_into().ok()?;
            let b: [u8; 16] = p[24..40].try_into().ok()?;
            (
                IpAddr::V6(Ipv6Addr::from(a)),
                IpAddr::V6(Ipv6Addr::from(b)),
                &p[40..total],
            )
        }
        _ => return None,
    };
    let doff = usize::from(t[12] >> 4) * 4;
    if doff < 20 || doff > t.len() {
        return None;
    }
    let mut wscale = None;
    let mut mss = None;
    let mut o = 20;
    while o < doff {
        match t[o] {
            0 => break,
            1 => o += 1,
            k => {
                if o + 1 >= doff {
                    break;
                }
                let l = usize::from(t[o + 1]).max(2);
                if k == 3 && l == 3 && o + 2 < doff {
                    wscale = Some(t[o + 2].min(14));
                }
                if k == 2 && l == 4 && o + 3 < doff {
                    mss = Some(u16::from_be_bytes([t[o + 2], t[o + 3]]));
                }
                o += l;
            }
        }
    }
    Some(Seg {
        key: (
            SocketAddr::new(src, u16::from_be_bytes([t[0], t[1]])),
            SocketAddr::new(dst, u16::from_be_bytes([t[2], t[3]])),
        ),
        seq: u32::from_be_bytes([t[4], t[5], t[6], t[7]]),
        ack: u32::from_be_bytes([t[8], t[9], t[10], t[11]]),
        flags: t[13],
        win: u16::from_be_bytes([t[14], t[15]]),
        wscale,
        mss,
        data: &t[doff..],
    })
}

pub(crate) struct Engine {
    raw: i32,
    mtu: usize,
    opts: Opts,
    rt: Arc<InboundRuntime>,
    ready: Arc<Ready>,
    flows: HashMap<u32, Flow>,
    by_key: HashMap<Key, u32>,
    next_id: u32,
    iss_key: std::hash::RandomState,
    touched: Vec<u32>,
}

impl Engine {
    pub(crate) fn new(raw: i32, mtu: usize, opts: Opts, rt: Arc<InboundRuntime>) -> Self {
        Self {
            raw,
            mtu,
            opts,
            rt,
            ready: Arc::new(Ready {
                ids: Mutex::new(Vec::new()),
                notify: Notify::new(),
            }),
            flows: HashMap::new(),
            by_key: HashMap::new(),
            next_id: 1,
            iss_key: std::hash::RandomState::new(),
            touched: Vec::new(),
        }
    }

    pub(crate) fn existing(&mut self, ip: &[u8]) -> bool {
        let Some(s) = parse(ip) else { return false };
        let Some(&id) = self.by_key.get(&s.key) else {
            return false;
        };
        self.segment(id, &s);
        true
    }

    fn segment(&mut self, id: u32, s: &Seg<'_>) {
        if s.flags & SYN != 0 && s.flags & ACK == 0 {
            return;
        }
        let Some(f) = self.flows.get_mut(&id) else {
            return;
        };
        if s.flags & RST != 0 {
            self.by_key.remove(&s.key);
            self.flows.remove(&id);
            return;
        }
        f.live.heard(Instant::now());
        on_segment(f, s);
        self.touched.push(id);
    }

    pub(crate) fn busy(&self) -> bool {
        !self.flows.is_empty()
    }

    pub(crate) fn ready(&self) -> Arc<Ready> {
        Arc::clone(&self.ready)
    }

    pub(crate) fn woken(&mut self) {
        self.touched
            .append(&mut self.ready.ids.lock().unwrap_or_else(|e| e.into_inner()));
    }

    pub(crate) fn packet(&mut self, ip: &[u8]) {
        let Some(s) = parse(ip) else { return };
        let mss = our_mss(self.mtu, &s.key);
        let mut tx = Tx { fd: self.raw };
        if s.flags & SYN != 0 && s.flags & ACK == 0 {
            if self.by_key.contains_key(&s.key) {
                return;
            }
            if self.flows.len() >= FLOW_CAPACITY && !self.evict() {
                return;
            }
            let id = self.next_id;
            self.next_id = self.next_id.wrapping_add(1).max(1);
            let iss = std::hash::BuildHasher::hash_one(&self.iss_key, (s.key, id)) as u32;
            let waker = Waker::from(Arc::new(FlowWaker {
                id,
                ready: Arc::clone(&self.ready),
            }));
            self.flows.insert(
                id,
                Flow {
                    key: s.key,
                    conn: Conn::Waiting(Box::pin(tokio::time::sleep(EARLY_DATA_WAIT))),
                    born: Instant::now(),
                    sniff_until: None,
                    waker,
                    rcv_nxt: s.seq.wrapping_add(1),
                    iss,
                    snd_una: iss,
                    snd_nxt: iss.wrapping_add(1),
                    synack_acked: false,
                    client_win: u32::from(s.win),
                    wscale: s.wscale.unwrap_or(0),
                    ring: Vec::new(),
                    mss: s.mss.map_or(536, usize::from).clamp(64, mss),
                    live: Liveness::new(Instant::now()),
                    probe_win: false,
                    start: 0,
                    end: 0,
                    up: Vec::new(),
                    out_eof: false,
                    fin_sent: false,
                    fin_acked: false,
                    client_fin: false,
                    shut: false,
                    dup_acks: 0,
                    rto: RTO_MIN,
                    rto_at: None,
                    ack_due: false,
                    last_win: 0,
                    dead: false,
                    stat: None,
                },
            );
            self.by_key.insert(s.key, id);
            self.touched.push(id);
            return;
        }
        let Some(&id) = self.by_key.get(&s.key) else {
            if s.flags & RST == 0 {
                let seq = if s.flags & ACK != 0 { s.ack } else { 0 };
                let ack = s.seq.wrapping_add(s.data.len() as u32);
                tx.send(&s.key, seq, ack, RST | ACK, 0, &[], &[], mss);
            }
            return;
        };
        self.segment(id, &s);
    }

    fn evict(&mut self) -> bool {
        let victim = self
            .flows
            .iter()
            .take(64)
            .find(|(_, f)| f.dead)
            .or_else(|| self.flows.iter().take(64).find(|(_, f)| !f.synack_acked))
            .map(|(&id, _)| id);
        let Some(f) = victim.and_then(|id| self.flows.remove(&id)) else {
            return false;
        };
        self.by_key.remove(&f.key);
        true
    }

    pub(crate) fn tick(&mut self) {
        let now = Instant::now();
        let mtu = self.mtu;
        let mut gone = Vec::new();
        for (id, f) in self.flows.iter_mut() {
            if f.stat.as_ref().is_some_and(|(c, _)| c.is_closed()) {
                f.dead = true;
                self.touched.push(*id);
            }
            if f.rto_at.is_some_and(|t| t <= now) {
                f.snd_nxt = f.snd_una;
                if f.fin_sent && !f.fin_acked {
                    f.fin_sent = false;
                }
                f.rto = (f.rto * 2).min(RTO_MAX);
                f.rto_at = None;
                f.probe_win = true;
                self.touched.push(*id);
            }
            let mut tx = Tx { fd: self.raw };
            let mss = our_mss(mtu, &f.key);
            match f.live.check(now) {
                Live::Ok => {}
                Live::Probe => {
                    let win = f.our_win();
                    tx.send(
                        &f.key,
                        f.snd_una.wrapping_sub(1),
                        f.rcv_nxt,
                        ACK,
                        win,
                        &[],
                        &[],
                        mss,
                    )
                }
                Live::Dead => {
                    tx.send(&f.key, f.snd_nxt, f.rcv_nxt, RST | ACK, 0, &[], &[], mss);
                    gone.push(*id);
                }
            }
            if f.start == f.end
                && f.up.is_empty()
                && !f.ring.is_empty()
                && now.duration_since(f.live.heard) > SHRINK_AFTER
            {
                f.ring = Vec::new();
                f.start = 0;
                f.end = 0;
                f.up = Vec::new();
            }
        }
        for id in gone {
            if let Some(f) = self.flows.remove(&id) {
                self.by_key.remove(&f.key);
            }
        }
    }

    pub(crate) fn flush(&mut self) {
        self.touched.sort_unstable();
        self.touched.dedup();
        for id in std::mem::take(&mut self.touched) {
            let Some(f) = self.flows.get_mut(&id) else {
                continue;
            };
            let mut tx = Tx { fd: self.raw };
            drive(f, &mut tx, our_mss(self.mtu, &f.key), &self.rt, &self.opts);
            if f.dead || (f.fin_acked && f.client_fin && f.shut) {
                self.by_key.remove(&f.key);
                self.flows.remove(&id);
            }
        }
    }
}

fn on_segment(f: &mut Flow, s: &Seg<'_>) {
    if s.flags & ACK != 0 {
        if !f.synack_acked {
            if s.ack == f.iss.wrapping_add(1) {
                f.synack_acked = true;
                f.snd_una = s.ack;
                f.snd_nxt = s.ack;
                f.rto_at = None;
                f.rto = RTO_MIN;
            } else {
                return;
            }
        } else if after(s.ack, f.snd_una) && !after(s.ack, f.snd_nxt) {
            let mut acked = s.ack.wrapping_sub(f.snd_una) as usize;
            let data = f.end - f.start;
            if acked > data {
                f.fin_acked = true;
                acked = data;
            }
            f.start += acked;
            if f.start == f.end {
                f.start = 0;
                f.end = 0;
            }
            f.snd_una = s.ack;
            f.dup_acks = 0;
            f.rto = RTO_MIN;
            f.rto_at = if f.snd_una == f.snd_nxt {
                None
            } else {
                Some(Instant::now() + f.rto)
            };
        } else if s.ack == f.snd_una && s.data.is_empty() && f.snd_nxt != f.snd_una {
            f.dup_acks += 1;
            if f.dup_acks == 3 {
                f.snd_nxt = f.snd_una;
                if f.fin_sent && !f.fin_acked {
                    f.fin_sent = false;
                }
            }
        }
        f.client_win = u32::from(s.win) << f.wscale;
    }
    if !s.data.is_empty() {
        if s.seq == f.rcv_nxt && !f.client_fin {
            let take = s.data.len().min(UP_CAP - f.up.len());
            f.up.extend_from_slice(&s.data[..take]);
            f.rcv_nxt = f.rcv_nxt.wrapping_add(take as u32);
        }
        f.ack_due = true;
    }
    if s.flags & FIN != 0 && s.seq.wrapping_add(s.data.len() as u32) == f.rcv_nxt && !f.client_fin {
        f.rcv_nxt = f.rcv_nxt.wrapping_add(1);
        f.client_fin = true;
        f.ack_due = true;
    }
}

enum Dial {
    Go(Conn),
    Wait(Duration),
    Drop,
}

fn dial(f: &mut Flow, rt: &Arc<InboundRuntime>, o: &Opts, expired: bool) -> Dial {
    let peer = f.key.0;
    let target = TargetAddr::Ip(f.key.1);
    let dns = o.dns_hijack.contains(&f.key.1.ip()).then_some("dns");
    match plan_tcp(rt, &o.tag, peer, target, &f.up, expired, dns) {
        Err(e) => {
            log::debug!("tun tcp {} -> {} error: {e:#}", f.key.0, f.key.1);
            Dial::Drop
        }
        Ok(Planned::Wait(limit)) => Dial::Wait(limit),
        Ok(Planned::Ready(TcpPlan::Reject)) => Dial::Drop,
        Ok(Planned::Ready(TcpPlan::Dns(dns))) => {
            let (ours, theirs) = tokio::io::duplex(UP_CAP);
            tokio::spawn(async move {
                let _ = handle_hijacked_tcp_dns(theirs, Vec::new(), &dns, peer.ip()).await;
            });
            Dial::Go(Conn::Dialing(Box::pin(async move {
                Ok(Box::new(ours) as ProxyStream)
            })))
        }
        Ok(Planned::Ready(TcpPlan::Dial(d))) => {
            f.stat = Some(track(rt, &o.tag, "tun", peer, &d));
            Dial::Go(Conn::Dialing(Box::pin(async move {
                awgm_proto::with_learning_identity(
                    d.identity.clone(),
                    d.ob.dial_tcp(&d.dial_target),
                )
                .await
            })))
        }
    }
}

fn send_ack(f: &mut Flow, tx: &mut Tx, mss: usize) {
    let win = f.our_win();
    if f.ack_due || (win > f.last_win && win - f.last_win >= 4096) {
        tx.send(&f.key, f.snd_nxt, f.rcv_nxt, ACK, win, &[], &[], mss);
        f.ack_due = false;
        f.last_win = win;
    }
}

fn drive(f: &mut Flow, tx: &mut Tx, mss: usize, rt: &Arc<InboundRuntime>, o: &Opts) {
    if f.dead {
        tx.send(&f.key, f.snd_nxt, f.rcv_nxt, RST | ACK, 0, &[], &[], mss);
        return;
    }
    if !f.synack_acked {
        if f.rto_at.is_none() {
            let mss_opt = (mss as u16).to_be_bytes();
            let opts = [2, 4, mss_opt[0], mss_opt[1], 1, 3, 3, 0];
            tx.send(
                &f.key,
                f.iss,
                f.rcv_nxt,
                SYN | ACK,
                UP_CAP as u16,
                &opts,
                &[],
                mss,
            );
            f.rto_at = Some(Instant::now() + f.rto);
        }
        return;
    }
    let waker = f.waker.clone();
    let mut cx = Context::from_waker(&waker);
    if let Conn::Waiting(sleep) = &mut f.conn {
        let fired = sleep.as_mut().poll(&mut cx).is_ready();
        if f.up.is_empty() && !f.client_fin && !fired {
            return;
        }
        let now = Instant::now();
        let expired =
            f.client_fin || f.up.len() >= UP_CAP || f.sniff_until.is_some_and(|t| now >= t);
        match dial(f, rt, o, expired) {
            Dial::Go(c) => f.conn = c,
            Dial::Wait(limit) => {
                let until = f.born + limit;
                if f.sniff_until != Some(until) {
                    f.sniff_until = Some(until);
                    let mut s = Box::pin(tokio::time::sleep_until(until.into()));
                    let _ = s.as_mut().poll(&mut cx);
                    f.conn = Conn::Waiting(s);
                }
                send_ack(f, tx, mss);
                return;
            }
            Dial::Drop => {
                f.dead = true;
                tx.send(&f.key, f.snd_nxt, f.rcv_nxt, RST | ACK, 0, &[], &[], mss);
                return;
            }
        }
    }
    if let Conn::Dialing(fut) = &mut f.conn {
        match fut.as_mut().poll(&mut cx) {
            Poll::Pending => {
                send_ack(f, tx, mss);
                return;
            }
            Poll::Ready(Err(e)) => {
                log::debug!("tun tcp {} -> {} error: {e:#}", f.key.0, f.key.1);
                tx.send(&f.key, f.snd_nxt, f.rcv_nxt, RST | ACK, 0, &[], &[], mss);
                f.dead = true;
                return;
            }
            Poll::Ready(Ok(st)) => f.conn = Conn::Open(st),
        }
    }
    let Conn::Open(st) = &mut f.conn else { return };
    while !f.up.is_empty() {
        match Pin::new(&mut *st).poll_write(&mut cx, &f.up) {
            Poll::Ready(Ok(0)) | Poll::Ready(Err(_)) => {
                f.dead = true;
                return;
            }
            Poll::Ready(Ok(n)) => {
                f.up.drain(..n);
                if let Some((c, _)) = &f.stat {
                    rt.stats.add_upload(c, n as u64);
                }
            }
            Poll::Pending => break,
        }
    }
    if f.up.is_empty() && f.client_fin && !f.shut {
        match Pin::new(&mut *st).poll_shutdown(&mut cx) {
            Poll::Ready(_) => f.shut = true,
            Poll::Pending => {}
        }
    }
    let _ = Pin::new(&mut *st).poll_flush(&mut cx);
    if !f.out_eof && f.ring.is_empty() {
        f.ring = vec![0u8; RING_CAP];
    }
    while !f.out_eof {
        if f.end == RING_CAP && f.start > 0 {
            f.ring.copy_within(f.start..f.end, 0);
            f.end -= f.start;
            f.start = 0;
        }
        if f.end == RING_CAP {
            break;
        }
        let mut rb = ReadBuf::new(&mut f.ring[f.end..]);
        match Pin::new(&mut *st).poll_read(&mut cx, &mut rb) {
            Poll::Ready(Ok(())) => {
                let n = rb.filled().len();
                if n == 0 {
                    f.out_eof = true;
                } else {
                    f.end += n;
                    if let Some((c, _)) = &f.stat {
                        rt.stats.add_download(c, n as u64);
                    }
                }
            }
            Poll::Ready(Err(_)) => {
                f.dead = true;
                tx.send(&f.key, f.snd_nxt, f.rcv_nxt, RST | ACK, 0, &[], &[], mss);
                return;
            }
            Poll::Pending => break,
        }
    }
    let win = f.our_win();
    loop {
        let inflight = f.snd_nxt.wrapping_sub(f.snd_una) as usize;
        let unsent = (f.end - f.start).saturating_sub(inflight);
        let room = if f.client_win == 0 && f.probe_win {
            1
        } else {
            (f.client_win as usize).saturating_sub(inflight)
        };
        f.probe_win = false;
        let n = unsent.min(room).min(GSO_MAX);
        if n == 0 {
            break;
        }
        let off = f.start + inflight;
        let flags = if n == unsent { ACK | PSH } else { ACK };
        tx.send(
            &f.key,
            f.snd_nxt,
            f.rcv_nxt,
            flags,
            win,
            &[],
            &f.ring[off..off + n],
            f.mss,
        );
        f.snd_nxt = f.snd_nxt.wrapping_add(n as u32);
        f.ack_due = false;
        f.last_win = win;
        if f.rto_at.is_none() {
            f.rto_at = Some(Instant::now() + f.rto);
        }
    }
    let inflight = f.snd_nxt.wrapping_sub(f.snd_una) as usize;
    if f.client_win == 0 && inflight == 0 && f.end > f.start && f.rto_at.is_none() {
        f.rto_at = Some(Instant::now() + f.rto);
    }
    let all_sent = inflight == f.end - f.start;
    if f.out_eof && all_sent && !f.fin_sent {
        tx.send(&f.key, f.snd_nxt, f.rcv_nxt, FIN | ACK, win, &[], &[], mss);
        f.snd_nxt = f.snd_nxt.wrapping_add(1);
        f.fin_sent = true;
        f.ack_due = false;
        f.last_win = win;
        if f.rto_at.is_none() {
            f.rto_at = Some(Instant::now() + f.rto);
        }
    }
    send_ack(f, tx, mss);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn be_sum(d: &[u8]) -> u32 {
        d.chunks(2)
            .map(|c| u32::from(c[0]) << 8 | u32::from(*c.get(1).unwrap_or(&0)))
            .sum()
    }

    fn be_ok(s: u32) -> bool {
        let mut s = s;
        while s > 0xffff {
            s = (s & 0xffff) + (s >> 16);
        }
        s == 0xffff
    }

    #[test]
    fn built_segments_carry_valid_ip_and_tcp_checksums() {
        let key = (
            "192.0.2.201:40000".parse().unwrap(),
            "198.51.100.7:9000".parse().unwrap(),
        );
        for len in [0usize, 1, 2, 3, 5, 1460] {
            let data: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
            let opts = if len == 0 {
                vec![2, 4, 5, 0xb4, 1, 3, 3, 0]
            } else {
                vec![]
            };
            let mut h = [0u8; 80];
            let n = header(
                &mut h,
                &key,
                0xfedc_ba98,
                0x0123_4567,
                ACK | PSH,
                4321,
                &opts,
                &data,
                false,
            );
            assert_eq!(n, 40 + opts.len());
            assert!(be_ok(be_sum(&h[..20])));
            let mut seg = h[20..n].to_vec();
            seg.extend_from_slice(&data);
            let pseudo = be_sum(&[198, 51, 100, 7, 192, 0, 2, 201]) + 6 + seg.len() as u32;
            assert!(be_ok(pseudo + be_sum(&seg)), "len {len}");
            let mut hp = [0u8; 80];
            header(
                &mut hp,
                &key,
                0xfedc_ba98,
                0x0123_4567,
                ACK | PSH,
                4321,
                &opts,
                &data,
                true,
            );
            let mut done = hp[20..n].to_vec();
            done.extend_from_slice(&data);
            let fin = fold(sum(&done, 0));
            done[16..18].copy_from_slice(&fin.to_ne_bytes());
            assert_eq!(done, seg, "partial len {len}");
            let pkt = [&h[..n], &data[..]].concat();
            let p = parse(&pkt).unwrap();
            assert_eq!(
                (p.key, p.seq, p.ack, p.win, p.data),
                ((key.1, key.0), 0xfedc_ba98, 0x0123_4567, 4321, &data[..])
            );
        }
    }

    #[tokio::test]
    async fn syn_ack_isns_are_unpredictable_across_engines_and_flows() {
        let cfg = awgm_proto::Config::from_json_str(
            r#"{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}"#,
        )
        .unwrap();
        let engine = || {
            let rt = Arc::new(InboundRuntime {
                router: Arc::new(awgm_router::Router::from_config(&cfg, None).unwrap()),
                outbounds: awgm_outbound::OutboundRegistry::from_config(&cfg).unwrap(),
                dns: None,
                stats: awgm_proto::StatsRegistry::new(),
            });
            let opts = Opts {
                tag: "tun-in".into(),
                dns_hijack: Vec::new(),
                udp_timeout: Duration::from_secs(300),
                udp_nat_max: 1024,
            };
            Engine::new(-1, 1500, opts, rt)
        };
        let dst: SocketAddr = "198.51.100.7:443".parse().unwrap();
        let iss = |e: &mut Engine, port: u16| {
            let src = SocketAddr::new(IpAddr::from([10, 0, 0, 2]), port);
            let mut h = [0u8; 80];
            let len = header(&mut h, &(dst, src), 1000, 0, SYN, 65535, &[], &[], false);
            e.packet(&h[..len]);
            e.flows[&e.by_key[&(src, dst)]].iss
        };
        let (mut a, mut b) = (engine(), engine());
        let first = [iss(&mut a, 40000), iss(&mut b, 40000)];
        assert_ne!(first[0], first[1]);
        let mut seen: Vec<u32> = (40001..40009).map(|p| iss(&mut a, p)).collect();
        seen.push(first[0]);
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(seen.len(), 9);
        let src = SocketAddr::new(IpAddr::from([10, 0, 0, 2]), 40000);
        let old = a.by_key.remove(&(src, dst)).unwrap();
        a.flows.remove(&old);
        assert_ne!(iss(&mut a, 40000), first[0]);
    }

    #[tokio::test]
    async fn the_flow_table_is_capped_like_the_reference() {
        let cfg = awgm_proto::Config::from_json_str(
            r#"{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}"#,
        )
        .unwrap();
        let rt = Arc::new(InboundRuntime {
            router: Arc::new(awgm_router::Router::from_config(&cfg, None).unwrap()),
            outbounds: awgm_outbound::OutboundRegistry::from_config(&cfg).unwrap(),
            dns: None,
            stats: awgm_proto::StatsRegistry::new(),
        });
        let opts = Opts {
            tag: "tun-in".into(),
            dns_hijack: Vec::new(),
            udp_timeout: Duration::from_secs(300),
            udp_nat_max: 1024,
        };
        let mut e = Engine::new(-1, 1500, opts, rt);
        let dst: SocketAddr = "198.51.100.7:443".parse().unwrap();
        let syn = |e: &mut Engine, n: u32| {
            let src = SocketAddr::new(
                IpAddr::from((0x0a00_0000u32 | (n >> 16)).to_be_bytes()),
                n as u16,
            );
            let mut h = [0u8; 80];
            let len = header(&mut h, &(dst, src), 1000, 0, SYN, 65535, &[], &[], false);
            e.packet(&h[..len]);
            e.by_key.contains_key(&(src, dst))
        };
        for n in 0..FLOW_CAPACITY as u32 + 100 {
            assert!(syn(&mut e, n));
        }
        assert_eq!(e.flows.len(), FLOW_CAPACITY);
        assert_eq!(e.by_key.len(), FLOW_CAPACITY);
        for f in e.flows.values_mut() {
            f.synack_acked = true;
        }
        assert!(!syn(&mut e, 900_000));
        assert_eq!(e.flows.len(), FLOW_CAPACITY);
        let victim = *e.flows.keys().next().unwrap();
        e.flows.get_mut(&victim).unwrap().dead = true;
        assert!(syn(&mut e, 900_001));
        assert!(!e.flows.contains_key(&victim));
        assert_eq!(e.flows.len(), FLOW_CAPACITY);
        assert_eq!(e.by_key.len(), FLOW_CAPACITY);
    }

    use std::os::fd::{FromRawFd, OwnedFd};
    use std::os::unix::io::AsRawFd;
    use tokio::io::unix::AsyncFd;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct Peer {
        fd: AsyncFd<OwnedFd>,
        key: Key,
    }

    struct Got {
        vnet: [u8; VNET_LEN],
        seq: u32,
        ack: u32,
        flags: u8,
        mss: Option<u16>,
        data: Vec<u8>,
    }

    impl Peer {
        async fn send(&self, seq: u32, ack: u32, flags: u8, win: u16, opts: &[u8], data: &[u8]) {
            let mut h = [0u8; 80];
            let n = header(
                &mut h,
                &(self.key.1, self.key.0),
                seq,
                ack,
                flags,
                win,
                opts,
                data,
                false,
            );
            let pkt = [&[0u8; VNET_LEN][..], &h[..n], data].concat();
            let w = unsafe { libc::write(self.fd.as_raw_fd(), pkt.as_ptr().cast(), pkt.len()) };
            assert_eq!(w as usize, pkt.len());
        }

        async fn recv(&self, wait: Duration) -> Option<Got> {
            let mut b = vec![0u8; 70000];
            let n = tokio::time::timeout(wait, async {
                loop {
                    let mut g = self.fd.readable().await.unwrap();
                    let n =
                        unsafe { libc::read(self.fd.as_raw_fd(), b.as_mut_ptr().cast(), b.len()) };
                    if n > 0 {
                        return n as usize;
                    }
                    g.clear_ready();
                }
            })
            .await
            .ok()?;
            let s = parse(&b[VNET_LEN..n]).unwrap();
            assert_eq!(s.key, (self.key.1, self.key.0));
            Some(Got {
                vnet: b[..VNET_LEN].try_into().unwrap(),
                seq: s.seq,
                ack: s.ack,
                flags: s.flags,
                mss: s.mss,
                data: s.data.to_vec(),
            })
        }

        async fn until(&self, what: impl Fn(&Got) -> bool) -> Got {
            let end = tokio::time::Instant::now() + Duration::from_secs(5);
            loop {
                let left = end.saturating_duration_since(tokio::time::Instant::now());
                let g = self
                    .recv(left)
                    .await
                    .expect("no matching segment from the loop");
                if what(&g) {
                    return g;
                }
            }
        }
    }

    async fn start(listen: SocketAddr) -> Peer {
        start_with(
            r#"{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}"#,
            listen,
        )
        .await
        .0
    }

    async fn start_with(cfg: &str, listen: SocketAddr) -> (Peer, Arc<InboundRuntime>) {
        let cfg = awgm_proto::Config::from_json_str(cfg).unwrap();
        let rt = Arc::new(InboundRuntime {
            router: Arc::new(awgm_router::Router::from_config(&cfg, None).unwrap()),
            outbounds: awgm_outbound::OutboundRegistry::from_config(&cfg).unwrap(),
            dns: cfg
                .dns
                .as_ref()
                .map(|d| Arc::new(awgm_router::DnsServer::from_config(d, None, None).unwrap())),
            stats: awgm_proto::StatsRegistry::new(),
        });
        (spawn(Arc::clone(&rt), listen), rt)
    }

    fn spawn(rt: Arc<InboundRuntime>, listen: SocketAddr) -> Peer {
        spawn_with(rt, listen, Vec::new())
    }

    fn spawn_with(rt: Arc<InboundRuntime>, listen: SocketAddr, dns_hijack: Vec<IpAddr>) -> Peer {
        spawn_opts(
            rt,
            listen,
            Opts {
                tag: "tun-in".into(),
                dns_hijack,
                udp_timeout: Duration::from_secs(300),
                udp_nat_max: 1024,
            },
        )
    }

    fn spawn_opts(rt: Arc<InboundRuntime>, listen: SocketAddr, opts: Opts) -> Peer {
        let mut fds = [0; 2];
        assert_eq!(
            unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_DGRAM | libc::SOCK_NONBLOCK,
                    0,
                    fds.as_mut_ptr(),
                )
            },
            0
        );
        // SAFETY: fds[0] is a fresh socketpair end owned only by this AsyncFd.
        let ours = unsafe { AsyncFd::register(OwnedFd::from_raw_fd(fds[0])) }.unwrap();
        tokio::spawn(crate::tun::serve(ours, 1500, opts, rt));
        Peer {
            // SAFETY: fds[1] is a fresh socketpair end owned only by this AsyncFd.
            fd: unsafe { AsyncFd::register(OwnedFd::from_raw_fd(fds[1])) }.unwrap(),
            key: (
                if listen.is_ipv6() {
                    "[fd00::1]:40000"
                } else {
                    "192.0.2.1:40000"
                }
                .parse()
                .unwrap(),
                listen,
            ),
        }
    }

    struct Fixed {
        to: SocketAddr,
        seen: Mutex<Vec<TargetAddr>>,
    }

    impl awgm_proto::Outbound for Fixed {
        fn tag(&self) -> &str {
            "fixed"
        }
        fn kind(&self) -> &'static str {
            "fixed"
        }
        fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
            self.seen.lock().unwrap().push(target.clone());
            Box::pin(async move {
                Ok(Box::new(tokio::net::TcpStream::connect(self.to).await?) as ProxyStream)
            })
        }
    }

    fn fixed_rt(to: SocketAddr) -> (Arc<InboundRuntime>, Arc<Fixed>) {
        let cfg = awgm_proto::Config::from_json_str(
            r#"{"outbounds":[{"type":"direct","tag":"fixed"}],"route":{"final":"fixed"}}"#,
        )
        .unwrap();
        let fixed = Arc::new(Fixed {
            to,
            seen: Mutex::new(Vec::new()),
        });
        let ob: awgm_proto::OutboundRef = fixed.clone();
        let rt = Arc::new(InboundRuntime {
            router: Arc::new(awgm_router::Router::from_config(&cfg, None).unwrap()),
            outbounds: awgm_outbound::OutboundRegistry::from_entries(vec![("fixed".into(), ob)]),
            dns: None,
            stats: awgm_proto::StatsRegistry::new(),
        });
        (rt, fixed)
    }

    async fn within<T>(f: impl std::future::Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(5), f)
            .await
            .expect("timed out")
    }

    async fn open(peer: &Peer, opts: &[u8], win: u16) -> (u32, u32) {
        peer.send(1000, 0, SYN, 65535, opts, &[]).await;
        let sa = peer.until(|g| g.flags & SYN != 0).await;
        let ours = if peer.key.0.is_ipv6() { 1440 } else { 1460 };
        assert_eq!((sa.ack, sa.mss), (1001, Some(ours)));
        peer.send(1001, sa.seq.wrapping_add(1), ACK, win, &[], &[])
            .await;
        (1001, sa.seq.wrapping_add(1))
    }

    #[tokio::test]
    async fn segments_are_cut_to_the_mss_the_client_announced() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = start(l.local_addr().unwrap()).await;
        let srv = tokio::spawn(async move {
            let (mut c, _) = l.accept().await.unwrap();
            c.write_all(&[7u8; 8000]).await.unwrap();
            c
        });
        open(&peer, &[2, 4, 0x02, 0x18], 65535).await;
        let _c = within(srv).await.unwrap();
        let d = peer.until(|g| !g.data.is_empty()).await;
        assert!(d.data.len() > 536);
        assert_eq!(d.vnet[1], 1);
        assert_eq!(u16::from_ne_bytes([d.vnet[4], d.vnet[5]]), 536);
    }

    #[tokio::test]
    async fn without_an_mss_option_the_rfc_default_is_used() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = start(l.local_addr().unwrap()).await;
        let srv = tokio::spawn(async move {
            let (mut c, _) = l.accept().await.unwrap();
            c.write_all(&[7u8; 8000]).await.unwrap();
            c
        });
        open(&peer, &[], 65535).await;
        let _c = within(srv).await.unwrap();
        let d = peer.until(|g| !g.data.is_empty()).await;
        assert_eq!(u16::from_ne_bytes([d.vnet[4], d.vnet[5]]), 536);
    }

    #[tokio::test]
    async fn a_closed_window_is_probed_until_it_opens() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = start(l.local_addr().unwrap()).await;
        let srv = tokio::spawn(async move {
            let (mut c, _) = l.accept().await.unwrap();
            c.write_all(b"hello").await.unwrap();
            c
        });
        let (cseq, sseq) = open(&peer, &[2, 4, 0x05, 0xb4], 0).await;
        let _c = within(srv).await.unwrap();
        let p = peer.until(|g| !g.data.is_empty()).await;
        assert_eq!((p.seq, p.data.as_slice()), (sseq, &b"h"[..]));
        peer.send(cseq, sseq, ACK, 65535, &[], &[]).await;
        let mut got = Vec::new();
        while got.len() < 5 {
            let d = peer.until(|g| !g.data.is_empty()).await;
            if d.seq == sseq.wrapping_add(got.len() as u32) {
                got.extend_from_slice(&d.data);
            }
        }
        assert_eq!(got, b"hello");
    }

    #[tokio::test]
    async fn upload_reaches_the_server_in_order() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = start(l.local_addr().unwrap()).await;
        let srv = tokio::spawn(async move {
            let (mut c, _) = l.accept().await.unwrap();
            let mut b = vec![0u8; 3];
            c.read_exact(&mut b).await.unwrap();
            b
        });
        let (cseq, sseq) = open(&peer, &[2, 4, 0x05, 0xb4], 65535).await;
        peer.send(cseq, sseq, ACK | PSH, 65535, &[], b"abc").await;
        let a = peer.until(|g| g.ack == cseq.wrapping_add(3)).await;
        assert_eq!(a.flags & ACK, ACK);
        assert_eq!(within(srv).await.unwrap(), b"abc");
    }

    #[test]
    fn a_silent_flow_is_probed_then_dropped_and_an_answer_keeps_it() {
        let t0 = Instant::now();
        let mut l = Liveness::new(t0);
        assert_eq!(l.check(t0 + IDLE - Duration::from_secs(1)), Live::Ok);
        assert_eq!(l.check(t0 + IDLE), Live::Probe);
        assert_eq!(l.check(t0 + IDLE + Duration::from_secs(1)), Live::Ok);
        assert_eq!(l.check(t0 + IDLE + PROBE_EVERY), Live::Probe);
        l.heard(t0 + IDLE + PROBE_EVERY + Duration::from_secs(1));
        assert_eq!(l.check(t0 + IDLE + PROBE_EVERY * 2), Live::Ok);
        let t1 = t0 + IDLE + PROBE_EVERY + Duration::from_secs(1);
        assert_eq!(l.check(t1 + IDLE), Live::Probe);
        assert_eq!(l.check(t1 + IDLE + PROBE_EVERY), Live::Probe);
        assert_eq!(l.check(t1 + IDLE + PROBE_EVERY * 2), Live::Probe);
        assert_eq!(l.check(t1 + IDLE + PROBE_EVERY * 3), Live::Dead);
    }

    #[tokio::test]
    async fn the_sniffed_http_host_decides_the_route() {
        let cfg = r#"{"outbounds":[{"type":"direct","tag":"direct"}],
            "route":{"rules":[{"action":"sniff"},{"domain":["blocked.test"],"action":"reject"}],"final":"direct"}}"#;
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (peer, _rt) = start_with(cfg, l.local_addr().unwrap()).await;
        let (cseq, sseq) = open(&peer, &[2, 4, 0x05, 0xb4], 65535).await;
        peer.send(
            cseq,
            sseq,
            ACK | PSH,
            65535,
            &[],
            b"GET / HTTP/1.1\r\nHost: blocked.test\r\n\r\n",
        )
        .await;
        peer.until(|g| g.flags & RST != 0).await;
        assert!(
            tokio::time::timeout(Duration::from_millis(300), l.accept())
                .await
                .is_err()
        );

        let peer = Peer {
            fd: peer.fd,
            key: ("192.0.2.1:40001".parse().unwrap(), peer.key.1),
        };
        let (cseq, sseq) = open(&peer, &[2, 4, 0x05, 0xb4], 65535).await;
        let req = b"GET / HTTP/1.1\r\nHost: fine.test\r\n\r\n";
        peer.send(cseq, sseq, ACK | PSH, 65535, &[], req).await;
        let (mut c, _) = within(l.accept()).await.unwrap();
        let mut b = vec![0u8; req.len()];
        c.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, req);
    }

    #[tokio::test]
    async fn a_client_hello_split_over_two_segments_is_sniffed_whole() {
        let cfg = r#"{"outbounds":[{"type":"direct","tag":"direct"}],
            "route":{"rules":[{"action":"sniff"},{"domain":["blocked.test"],"action":"reject"}],"final":"direct"}}"#;
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (peer, _rt) = start_with(cfg, l.local_addr().unwrap()).await;
        let (cseq, sseq) = open(&peer, &[2, 4, 0x05, 0xb4], 65535).await;
        let ch = crate::sniff::client_hello(Some("blocked.test"));
        peer.send(cseq, sseq, ACK | PSH, 65535, &[], &ch[..20])
            .await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        peer.send(cseq + 20, sseq, ACK | PSH, 65535, &[], &ch[20..])
            .await;
        peer.until(|g| g.flags & RST != 0).await;
        assert!(
            tokio::time::timeout(Duration::from_millis(300), l.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn a_silent_client_is_dialed_once_the_sniff_timeout_passes() {
        let cfg = r#"{"outbounds":[{"type":"direct","tag":"direct"}],
            "route":{"rules":[{"action":"sniff","timeout":"400ms"}],"final":"direct"}}"#;
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (peer, _rt) = start_with(cfg, l.local_addr().unwrap()).await;
        let t0 = Instant::now();
        open(&peer, &[2, 4, 0x05, 0xb4], 65535).await;
        within(l.accept()).await.unwrap();
        let waited = t0.elapsed();
        assert!(waited >= Duration::from_millis(350), "{waited:?}");
    }

    #[tokio::test]
    async fn a_server_that_speaks_first_is_reached_without_client_data() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = start(l.local_addr().unwrap()).await;
        let srv = tokio::spawn(async move {
            let (mut c, _) = l.accept().await.unwrap();
            c.write_all(b"220 hi").await.unwrap();
            c
        });
        let (_, sseq) = open(&peer, &[2, 4, 0x05, 0xb4], 65535).await;
        let d = peer.until(|g| !g.data.is_empty()).await;
        assert_eq!((d.seq, d.data.as_slice()), (sseq, &b"220 hi"[..]));
        drop(srv);
    }

    #[tokio::test]
    async fn a_flow_is_listed_with_its_bytes_and_the_api_can_close_it() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (peer, rt) = start_with(
            r#"{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}"#,
            l.local_addr().unwrap(),
        )
        .await;
        let srv = tokio::spawn(async move {
            let (mut c, _) = l.accept().await.unwrap();
            let mut b = [0u8; 3];
            c.read_exact(&mut b).await.unwrap();
            c.write_all(b"hello").await.unwrap();
            c
        });
        let (cseq, sseq) = open(&peer, &[2, 4, 0x05, 0xb4], 65535).await;
        peer.send(cseq, sseq, ACK | PSH, 65535, &[], b"abc").await;
        let d = peer.until(|g| !g.data.is_empty()).await;
        assert_eq!(d.data, b"hello");
        peer.send(
            cseq.wrapping_add(3),
            sseq.wrapping_add(5),
            ACK,
            65535,
            &[],
            &[],
        )
        .await;
        let _c = within(srv).await.unwrap();
        let snap = rt.stats.snapshot();
        assert_eq!(snap.connections.len(), 1);
        let c = &snap.connections[0];
        assert_eq!(
            (
                c.metadata.conn_type.as_str(),
                c.metadata.source_port.as_str(),
                c.upload,
                c.download
            ),
            ("tun/tun-in", "40000", 3, 5)
        );
        assert_eq!(c.chains, vec!["direct".to_string()]);
        rt.stats.close_all();
        peer.until(|g| g.flags & RST != 0).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(rt.stats.snapshot().connections.is_empty());
    }

    #[tokio::test]
    async fn hijacked_dns_over_tcp_is_answered_by_the_dns_server() {
        let cfg = r#"{"dns":{"servers":[{"tag":"local","address":"udp://127.0.0.1:9"}],
                "rules":[{"domain":["ads.blocked"],"action":"reject"}],"final":"local"},
            "outbounds":[{"type":"direct","tag":"direct"}],
            "route":{"rules":[{"port":53,"action":"hijack-dns"}],"final":"direct"}}"#;
        let (peer, _rt) = start_with(cfg, "127.0.0.1:53".parse().unwrap()).await;
        let (cseq, sseq) = open(&peer, &[2, 4, 0x05, 0xb4], 65535).await;
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        q.extend_from_slice(b"\x03ads\x07blocked\x00\x00\x01\x00\x01");
        let mut msg = (q.len() as u16).to_be_bytes().to_vec();
        msg.extend_from_slice(&q);
        peer.send(cseq, sseq, ACK | PSH, 65535, &[], &msg).await;
        let d = peer.until(|g| !g.data.is_empty()).await;
        assert_eq!(
            usize::from(u16::from_be_bytes([d.data[0], d.data[1]])),
            d.data.len() - 2
        );
        assert_eq!((&d.data[2..4], d.data[5] & 0x0f), (&[0x12, 0x34][..], 5));
    }

    fn dns_rt() -> Arc<InboundRuntime> {
        let cfg = awgm_proto::Config::from_json_str(
            r#"{"dns":{"servers":[{"tag":"local","address":"udp://127.0.0.1:9"}],
                "rules":[{"domain":["ads.blocked"],"action":"reject"}],"final":"local"},
            "outbounds":[{"type":"direct","tag":"direct"}],
            "route":{"rules":[{"protocol":"dns","action":"hijack-dns"}],"final":"direct"}}"#,
        )
        .unwrap();
        Arc::new(InboundRuntime {
            router: Arc::new(awgm_router::Router::from_config(&cfg, None).unwrap()),
            outbounds: awgm_outbound::OutboundRegistry::from_config(&cfg).unwrap(),
            dns: Some(Arc::new(
                awgm_router::DnsServer::from_config(cfg.dns.as_ref().unwrap(), None, None).unwrap(),
            )),
            stats: awgm_proto::StatsRegistry::new(),
        })
    }

    fn ads_query() -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        q.extend_from_slice(b"\x03ads\x07blocked\x00\x00\x01\x00\x01");
        q
    }

    #[tokio::test]
    async fn udp_to_the_tun_dns_address_is_answered_without_any_route_rule() {
        let cfg = awgm_proto::Config::from_json_str(
            r#"{"dns":{"servers":[{"tag":"local","address":"udp://127.0.0.1:9"}],
                "rules":[{"domain":["ads.blocked"],"action":"reject"}],"final":"local"},
            "outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}"#,
        )
        .unwrap();
        let rt = Arc::new(InboundRuntime {
            router: Arc::new(awgm_router::Router::from_config(&cfg, None).unwrap()),
            outbounds: awgm_outbound::OutboundRegistry::from_config(&cfg).unwrap(),
            dns: Some(Arc::new(
                awgm_router::DnsServer::from_config(cfg.dns.as_ref().unwrap(), None, None).unwrap(),
            )),
            stats: awgm_proto::StatsRegistry::new(),
        });
        let dns_ip: IpAddr = "192.0.2.202".parse().unwrap();
        let peer = spawn_with(rt, SocketAddr::new(dns_ip, 5353), vec![dns_ip]);
        let client = peer.key.0;
        let pkt =
            crate::tun::build_ip_udp_packet(client.ip(), client.port(), dns_ip, 5353, &ads_query())
                .unwrap();
        let framed = [&[0u8; VNET_LEN][..], &pkt].concat();
        let w = unsafe { libc::write(peer.fd.as_raw_fd(), framed.as_ptr().cast(), framed.len()) };
        assert_eq!(w as usize, framed.len());
        let mut b = vec![0u8; 2000];
        let n = within(async {
            loop {
                let mut g = peer.fd.readable().await.unwrap();
                let n = unsafe { libc::read(peer.fd.as_raw_fd(), b.as_mut_ptr().cast(), b.len()) };
                if n > 0 {
                    return n as usize;
                }
                g.clear_ready();
            }
        })
        .await;
        let ip = &b[VNET_LEN..n];
        assert_eq!((&ip[12..16], ip[9]), (&[192, 0, 2, 202][..], 17));
        let dns = &ip[28..];
        assert_eq!((&dns[..2], dns[3] & 0x0f), (&[0x12, 0x34][..], 5));
    }

    #[tokio::test]
    async fn tcp_to_the_tun_dns_address_is_dns_for_the_route_rules() {
        let dns_ip: IpAddr = "192.0.2.202".parse().unwrap();
        let peer = spawn_with(dns_rt(), SocketAddr::new(dns_ip, 5353), vec![dns_ip]);
        let (cseq, sseq) = open(&peer, &[2, 4, 0x05, 0xb4], 65535).await;
        let q = ads_query();
        let mut msg = (q.len() as u16).to_be_bytes().to_vec();
        msg.extend_from_slice(&q);
        peer.send(cseq, sseq, ACK | PSH, 65535, &[], &msg).await;
        let d = peer.until(|g| !g.data.is_empty()).await;
        assert_eq!((&d.data[2..4], d.data[5] & 0x0f), (&[0x12, 0x34][..], 5));
    }

    #[tokio::test]
    async fn a_sniffed_dns_datagram_to_any_port_is_hijacked_by_protocol() {
        let cfg = awgm_proto::Config::from_json_str(
            r#"{"dns":{"servers":[{"tag":"local","address":"udp://127.0.0.1:9"}],
                "rules":[{"domain":["ads.blocked"],"action":"reject"}],"final":"local"},
            "outbounds":[{"type":"direct","tag":"direct"}],
            "route":{"rules":[{"action":"sniff"},{"protocol":"dns","action":"hijack-dns"}],
                "final":"direct"}}"#,
        )
        .unwrap();
        let rt = Arc::new(InboundRuntime {
            router: Arc::new(awgm_router::Router::from_config(&cfg, None).unwrap()),
            outbounds: awgm_outbound::OutboundRegistry::from_config(&cfg).unwrap(),
            dns: Some(Arc::new(
                awgm_router::DnsServer::from_config(cfg.dns.as_ref().unwrap(), None, None).unwrap(),
            )),
            stats: awgm_proto::StatsRegistry::new(),
        });
        let dst: SocketAddr = "192.0.2.77:5300".parse().unwrap();
        let peer = spawn(rt, dst);
        let client = peer.key.0;
        let pkt = crate::tun::build_ip_udp_packet(
            client.ip(),
            client.port(),
            dst.ip(),
            dst.port(),
            &ads_query(),
        )
        .unwrap();
        let framed = [&[0u8; VNET_LEN][..], &pkt].concat();
        let w = unsafe { libc::write(peer.fd.as_raw_fd(), framed.as_ptr().cast(), framed.len()) };
        assert_eq!(w as usize, framed.len());
        let mut b = vec![0u8; 2000];
        let n = within(async {
            loop {
                let mut g = peer.fd.readable().await.unwrap();
                let n = unsafe { libc::read(peer.fd.as_raw_fd(), b.as_mut_ptr().cast(), b.len()) };
                if n > 0 {
                    return n as usize;
                }
                g.clear_ready();
            }
        })
        .await;
        let dns = &b[VNET_LEN + 28..n];
        assert_eq!((&dns[..2], dns[3] & 0x0f), (&[0x12, 0x34][..], 5));
    }

    #[tokio::test]
    async fn a_quic_hello_over_two_datagrams_routes_by_its_server_name() {
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = echo.local_addr().unwrap();
        let cfg = awgm_proto::Config::from_json_str(
            r#"{"outbounds":[{"type":"direct","tag":"direct"},{"type":"block","tag":"block"}],
            "route":{"rules":[{"action":"sniff"},
                {"protocol":"quic","domain":["split.example.com"],"outbound":"direct"}],
                "final":"block"}}"#,
        )
        .unwrap();
        let rt = Arc::new(InboundRuntime {
            router: Arc::new(awgm_router::Router::from_config(&cfg, None).unwrap()),
            outbounds: awgm_outbound::OutboundRegistry::from_config(&cfg).unwrap(),
            dns: None,
            stats: awgm_proto::StatsRegistry::new(),
        });
        let peer = spawn(rt, addr);
        let hs = crate::sniff::tests::quic_hello("split.example.com");
        let (a, b) = hs.split_at(40);
        let p1 = crate::sniff::tests::initial(
            awgm_desync::parser::QuicVersion::V1,
            0,
            &crate::sniff::tests::crypto(0, a),
        );
        let p2 = crate::sniff::tests::initial(
            awgm_desync::parser::QuicVersion::V1,
            1,
            &crate::sniff::tests::crypto(40, b),
        );
        let client = peer.key.0;
        for d in [&p1, &p2] {
            let pkt = crate::tun::build_ip_udp_packet(
                client.ip(),
                client.port(),
                addr.ip(),
                addr.port(),
                d,
            )
            .unwrap();
            let framed = [&[0u8; VNET_LEN][..], &pkt].concat();
            let w =
                unsafe { libc::write(peer.fd.as_raw_fd(), framed.as_ptr().cast(), framed.len()) };
            assert_eq!(w as usize, framed.len());
        }
        let got = within(async {
            let mut b = vec![0u8; 2000];
            let mut got = Vec::new();
            for _ in 0..2 {
                let n = echo.recv(&mut b).await.unwrap();
                got.push(b[..n].to_vec());
            }
            got
        })
        .await;
        assert_eq!(got, vec![p1, p2]);
    }

    fn udp_rt(rules: &str) -> Arc<InboundRuntime> {
        let cfg = awgm_proto::Config::from_json_str(&format!(
            r#"{{"outbounds":[{{"type":"direct","tag":"direct"}}],
            "route":{{"rules":{rules},"final":"direct"}}}}"#
        ))
        .unwrap();
        Arc::new(InboundRuntime {
            router: Arc::new(awgm_router::Router::from_config(&cfg, None).unwrap()),
            outbounds: awgm_outbound::OutboundRegistry::from_config(&cfg).unwrap(),
            dns: None,
            stats: awgm_proto::StatsRegistry::new(),
        })
    }

    fn udp_opts(timeout_ms: u64, nat_max: usize) -> Opts {
        Opts {
            tag: "tun-in".into(),
            dns_hijack: Vec::new(),
            udp_timeout: Duration::from_millis(timeout_ms),
            udp_nat_max: nat_max,
        }
    }

    fn send_udp(peer: &Peer, from: SocketAddr, to: SocketAddr, data: &[u8]) {
        let pkt = crate::tun::build_ip_udp_packet(from.ip(), from.port(), to.ip(), to.port(), data)
            .unwrap();
        let framed = [&[0u8; VNET_LEN][..], &pkt].concat();
        let w = unsafe { libc::write(peer.fd.as_raw_fd(), framed.as_ptr().cast(), framed.len()) };
        assert_eq!(w as usize, framed.len());
    }

    async fn sender(echo: &tokio::net::UdpSocket) -> SocketAddr {
        let mut b = [0u8; 64];
        within(echo.recv_from(&mut b)).await.unwrap().1
    }

    #[tokio::test]
    async fn a_fragmented_udp_datagram_reaches_the_upstream_whole() {
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = echo.local_addr().unwrap();
        let peer = spawn_opts(udp_rt("[]"), addr, udp_opts(300_000, 1024));
        let data: Vec<u8> = (0..3000).map(|i| (i * 7) as u8).collect();
        let pkt = crate::tun::build_ip_udp_packet(
            peer.key.0.ip(),
            peer.key.0.port(),
            addr.ip(),
            addr.port(),
            &data,
        )
        .unwrap();
        let body = &pkt[20..];
        for from in [1480, 0, 2960] {
            let to = (from + 1480).min(body.len());
            let mut f = [&pkt[..20], &body[from..to]].concat();
            let n = f.len() as u16;
            f[2..4].copy_from_slice(&n.to_be_bytes());
            let mf = if to < body.len() { 0x2000u16 } else { 0 };
            f[6..8].copy_from_slice(&(mf | (from / 8) as u16).to_be_bytes());
            let framed = [&[0u8; VNET_LEN][..], &f].concat();
            let w =
                unsafe { libc::write(peer.fd.as_raw_fd(), framed.as_ptr().cast(), framed.len()) };
            assert_eq!(w as usize, framed.len());
        }
        let mut b = vec![0u8; 4096];
        let (n, from) = within(echo.recv_from(&mut b)).await.unwrap();
        assert_eq!(&b[..n], &data[..]);
        echo.send_to(&data, from).await.unwrap();
        let mut d = crate::frag::Defrag::default();
        let joined = within(async {
            loop {
                let mut g = peer.fd.readable().await.unwrap();
                let n = unsafe { libc::read(peer.fd.as_raw_fd(), b.as_mut_ptr().cast(), b.len()) };
                if n <= 0 {
                    g.clear_ready();
                    continue;
                }
                let f = &b[VNET_LEN..n as usize];
                assert!(f.len() <= 1500);
                if let Some(w) = d.push(f, Instant::now()) {
                    return w;
                }
            }
        })
        .await;
        assert_eq!(&joined[28..], &data[..]);
        assert_eq!(&joined[12..16], &[127, 0, 0, 1]);
    }

    #[tokio::test]
    async fn a_udp_flow_idle_past_the_route_options_timeout_is_dialed_again() {
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = echo.local_addr().unwrap();
        let rt = udp_rt(r#"[{"action":"route-options","network":"udp","udp_timeout":"1s"}]"#);
        let peer = spawn_opts(rt, addr, udp_opts(300_000, 1024));
        let client = peer.key.0;
        send_udp(&peer, client, addr, b"one");
        let first = sender(&echo).await;
        send_udp(&peer, client, addr, b"two");
        assert_eq!(sender(&echo).await, first);
        tokio::time::sleep(Duration::from_millis(1600)).await;
        send_udp(&peer, client, addr, b"three");
        assert_ne!(sender(&echo).await, first);
    }

    #[tokio::test]
    async fn the_inbound_udp_timeout_applies_without_a_route_option() {
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = echo.local_addr().unwrap();
        let peer = spawn_opts(udp_rt("[]"), addr, udp_opts(800, 1024));
        let client = peer.key.0;
        send_udp(&peer, client, addr, b"one");
        let first = sender(&echo).await;
        tokio::time::sleep(Duration::from_millis(1300)).await;
        send_udp(&peer, client, addr, b"two");
        assert_ne!(sender(&echo).await, first);
    }

    #[tokio::test]
    async fn replies_alone_keep_a_udp_flow_alive() {
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = echo.local_addr().unwrap();
        let peer = spawn_opts(udp_rt("[]"), addr, udp_opts(800, 1024));
        let client = peer.key.0;
        send_udp(&peer, client, addr, b"one");
        let first = sender(&echo).await;
        for _ in 0..8 {
            tokio::time::sleep(Duration::from_millis(200)).await;
            echo.send_to(b"tick", first).await.unwrap();
        }
        send_udp(&peer, client, addr, b"two");
        assert_eq!(sender(&echo).await, first);
    }

    #[tokio::test]
    async fn a_full_udp_table_evicts_the_oldest_flow() {
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = echo.local_addr().unwrap();
        let peer = spawn_opts(udp_rt("[]"), addr, udp_opts(300_000, 1));
        let a = peer.key.0;
        let b = SocketAddr::new(a.ip(), a.port() + 1);
        send_udp(&peer, a, addr, b"a1");
        let first = sender(&echo).await;
        send_udp(&peer, b, addr, b"b1");
        sender(&echo).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        send_udp(&peer, a, addr, b"a2");
        assert_ne!(sender(&echo).await, first);
    }

    #[tokio::test]
    async fn a_udp_datagram_is_relayed_and_answered_through_the_same_tun() {
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = echo.local_addr().unwrap();
        let peer = start(addr).await;
        let srv = tokio::spawn(async move {
            let mut b = [0u8; 64];
            let (n, from) = echo.recv_from(&mut b).await.unwrap();
            echo.send_to(&[&b"re:"[..], &b[..n]].concat(), from)
                .await
                .unwrap();
            b[..n].to_vec()
        });
        let client = peer.key.0;
        let pkt = crate::tun::build_ip_udp_packet(
            client.ip(),
            client.port(),
            addr.ip(),
            addr.port(),
            b"ping",
        )
        .unwrap();
        let framed = [&[0u8; VNET_LEN][..], &pkt].concat();
        let w = unsafe { libc::write(peer.fd.as_raw_fd(), framed.as_ptr().cast(), framed.len()) };
        assert_eq!(w as usize, framed.len());
        assert_eq!(within(srv).await.unwrap(), b"ping");
        let mut b = vec![0u8; 2000];
        let n = within(async {
            loop {
                let mut g = peer.fd.readable().await.unwrap();
                let n = unsafe { libc::read(peer.fd.as_raw_fd(), b.as_mut_ptr().cast(), b.len()) };
                if n > 0 {
                    return n as usize;
                }
                g.clear_ready();
            }
        })
        .await;
        let ip = &b[VNET_LEN..n];
        assert_eq!((ip[0] >> 4, ip[9]), (4, 17));
        assert_eq!(
            (&ip[12..16], &ip[16..20]),
            (&[127, 0, 0, 1][..], &[192, 0, 2, 1][..])
        );
        assert_eq!(u16::from_be_bytes([ip[20], ip[21]]), addr.port());
        assert_eq!(u16::from_be_bytes([ip[22], ip[23]]), 40000);
        assert_eq!(&ip[28..], b"re:ping");
    }

    #[test]
    fn built_ipv6_segments_carry_a_valid_tcp_checksum() {
        let key: Key = (
            "[fd00::1]:40000".parse().unwrap(),
            "[2001:db8::7]:443".parse().unwrap(),
        );
        for len in [0usize, 1, 3, 1220] {
            let data: Vec<u8> = (0..len).map(|i| (i * 5 + 1) as u8).collect();
            let mut h = [0u8; 80];
            let n = header(&mut h, &key, 7, 9, ACK | PSH, 512, &[], &data, false);
            assert_eq!(n, 60);
            assert_eq!((h[0] >> 4, h[6], h[7]), (6, 6, 64));
            assert_eq!(usize::from(u16::from_be_bytes([h[4], h[5]])), 20 + len);
            assert_eq!(
                &h[8..24],
                &"2001:db8::7"
                    .parse::<std::net::Ipv6Addr>()
                    .unwrap()
                    .octets()
            );
            assert_eq!(
                &h[24..40],
                &"fd00::1".parse::<std::net::Ipv6Addr>().unwrap().octets()
            );
            let mut seg = h[40..n].to_vec();
            seg.extend_from_slice(&data);
            let pseudo = be_sum(&h[8..40]) + 6 + seg.len() as u32;
            assert!(be_ok(pseudo + be_sum(&seg)), "len {len}");
            let pkt = [&h[..n], &data[..]].concat();
            let p = parse(&pkt).unwrap();
            assert_eq!(
                (p.key, p.seq, p.ack, p.data),
                ((key.1, key.0), 7, 9, &data[..])
            );
        }
    }

    #[tokio::test]
    async fn ipv6_flows_are_terminated_with_tcpv6_offload() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (rt, fixed) = fixed_rt(l.local_addr().unwrap());
        let target: SocketAddr = "[2001:db8::7]:443".parse().unwrap();
        let peer = spawn(rt, target);
        let srv = tokio::spawn(async move {
            let (mut c, _) = l.accept().await.unwrap();
            let mut b = [0u8; 3];
            c.read_exact(&mut b).await.unwrap();
            c.write_all(&[9u8; 8000]).await.unwrap();
            (c, b)
        });
        let (cseq, sseq) = open(&peer, &[2, 4, 0x04, 0xc4], 65535).await;
        peer.send(cseq, sseq, ACK | PSH, 65535, &[], b"abc").await;
        let d = peer.until(|g| !g.data.is_empty()).await;
        let (_c, got) = within(srv).await.unwrap();
        assert_eq!(&got, b"abc");
        assert_eq!(d.data.len(), 8000);
        assert_eq!(d.vnet[1], 4);
        assert_eq!(u16::from_ne_bytes([d.vnet[4], d.vnet[5]]), 1220);
        assert_eq!(u16::from_ne_bytes([d.vnet[6], d.vnet[7]]), 40);
        assert_eq!(*fixed.seen.lock().unwrap(), vec![TargetAddr::Ip(target)]);
    }
}
