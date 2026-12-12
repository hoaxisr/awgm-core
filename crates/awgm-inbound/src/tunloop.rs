use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::unix::io::AsRawFd;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

use anyhow::Result;
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;

use awgm_proto::{BoxFuture, Network, ProxyStream, TargetAddr};
use awgm_router::{MatchContext, RouteAction};

use crate::relay::InboundRuntime;

const RING_CAP: usize = 64 * 1024;
const UP_CAP: usize = 65535;
const RTO_MIN: Duration = Duration::from_millis(200);
const RTO_MAX: Duration = Duration::from_millis(1000);
const VNET_LEN: usize = 10;
const GSO_MAX: usize = 16384;
const TICK: Duration = Duration::from_millis(50);
const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const PSH: u8 = 0x08;
const ACK: u8 = 0x10;

type Key = (SocketAddrV4, SocketAddrV4);

struct Ready {
    ids: Mutex<Vec<u32>>,
    notify: Notify,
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

enum Conn {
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
    ring: Box<[u8]>,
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
        let mut h = [0u8; 60];
        let n = header(&mut h, key, seq, ack, flags, win, opts, data, true);
        let gso = data.len() > mss;
        let mut v = [0u8; VNET_LEN];
        v[0] = 1;
        v[1] = if gso { 1 } else { 0 };
        v[2..4].copy_from_slice(&(n as u16).to_ne_bytes());
        v[4..6].copy_from_slice(&(if gso { mss as u16 } else { 0 }).to_ne_bytes());
        v[6..8].copy_from_slice(&20u16.to_ne_bytes());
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
    h: &mut [u8; 60],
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
    let total = 20 + thl + data.len();
    h[0] = 0x45;
    h[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    h[6] = 0x40;
    h[8] = 64;
    h[9] = 6;
    h[12..16].copy_from_slice(&remote.ip().octets());
    h[16..20].copy_from_slice(&client.ip().octets());
    let ipc = fold(sum(&h[..20], 0));
    h[10..12].copy_from_slice(&ipc.to_ne_bytes());
    let t = &mut h[20..20 + thl];
    t[0..2].copy_from_slice(&remote.port().to_be_bytes());
    t[2..4].copy_from_slice(&client.port().to_be_bytes());
    t[4..8].copy_from_slice(&seq.to_be_bytes());
    t[8..12].copy_from_slice(&ack.to_be_bytes());
    t[12] = ((thl / 4) as u8) << 4;
    t[13] = flags;
    t[14..16].copy_from_slice(&win.to_be_bytes());
    t[20..thl].copy_from_slice(opts);
    let mut ph = [0u8; 12];
    ph[0..4].copy_from_slice(&remote.ip().octets());
    ph[4..8].copy_from_slice(&client.ip().octets());
    ph[9] = 6;
    ph[10..12].copy_from_slice(&((thl + data.len()) as u16).to_be_bytes());
    let c = if partial {
        !fold(sum(&ph, 0))
    } else {
        fold(sum(data, sum(t, sum(&ph, 0))))
    };
    t[16..18].copy_from_slice(&c.to_ne_bytes());
    20 + thl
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
    data: &'a [u8],
}

fn parse(p: &[u8]) -> Option<Seg<'_>> {
    if p.len() < 40 || p[0] >> 4 != 4 || p[9] != 6 {
        return None;
    }
    let ihl = usize::from(p[0] & 0x0f) * 4;
    let total = usize::from(u16::from_be_bytes([p[2], p[3]])).min(p.len());
    if total < ihl + 20 {
        return None;
    }
    let src = Ipv4Addr::new(p[12], p[13], p[14], p[15]);
    let dst = Ipv4Addr::new(p[16], p[17], p[18], p[19]);
    let t = &p[ihl..total];
    let doff = usize::from(t[12] >> 4) * 4;
    if doff < 20 || doff > t.len() {
        return None;
    }
    let mut wscale = None;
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
                o += l;
            }
        }
    }
    Some(Seg {
        key: (
            SocketAddrV4::new(src, u16::from_be_bytes([t[0], t[1]])),
            SocketAddrV4::new(dst, u16::from_be_bytes([t[2], t[3]])),
        ),
        seq: u32::from_be_bytes([t[4], t[5], t[6], t[7]]),
        ack: u32::from_be_bytes([t[8], t[9], t[10], t[11]]),
        flags: t[13],
        win: u16::from_be_bytes([t[14], t[15]]),
        wscale,
        data: &t[doff..],
    })
}

pub(crate) async fn run(
    fd: AsyncFd<std::os::fd::OwnedFd>,
    mtu: usize,
    tag: String,
    rt: Arc<InboundRuntime>,
) -> Result<()> {
    let raw = fd.as_raw_fd();
    let mss = mtu.saturating_sub(40).max(536);
    let ready = Arc::new(Ready {
        ids: Mutex::new(Vec::new()),
        notify: Notify::new(),
    });
    let mut flows: HashMap<u32, Flow> = HashMap::new();
    let mut by_key: HashMap<Key, u32> = HashMap::new();
    let mut next_id: u32 = 1;
    let mut iss_seed: u32 = 0x5a17_9b23;
    let mut rx = vec![0u8; mtu + 128 + VNET_LEN];
    let mut tick = tokio::time::interval(TICK);
    let mut touched: Vec<u32> = Vec::new();
    loop {
        tokio::select! {
            r = fd.readable() => {
                let mut g = r?;
                loop {
                    let n = unsafe { libc::read(raw, rx.as_mut_ptr().cast(), rx.len()) };
                    if n < 0 {
                        let e = io::Error::last_os_error();
                        if e.kind() == io::ErrorKind::WouldBlock {
                            g.clear_ready();
                            break;
                        }
                        if e.kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        return Err(e.into());
                    }
                    if (n as usize) <= VNET_LEN {
                        continue;
                    }
                    let Some(s) = parse(&rx[VNET_LEN..n as usize]) else { continue };
                    let mut tx = Tx { fd: raw };
                    if s.flags & SYN != 0 && s.flags & ACK == 0 {
                        if by_key.contains_key(&s.key) {
                            continue;
                        }
                        let target = TargetAddr::Ip(SocketAddr::V4(s.key.1));
                        let decision = rt.router.route(&MatchContext {
                            inbound: tag.clone(),
                            network: Network::Tcp,
                            source_ip: Some(IpAddr::V4(*s.key.0.ip())),
                            target: target.clone(),
                            protocol: None,
                            sniffed_domain: None,
                        });
                        let ob = match (decision.action, rt.outbounds.get(&decision.outbound)) {
                            (RouteAction::Route, Some(ob)) => ob,
                            _ => {
                                tx.send(&s.key, 0, s.seq.wrapping_add(1), RST | ACK, 0, &[], &[], mss);
                                continue;
                            }
                        };
                        let dial = match decision.resolved_domain {
                            Some(d) => TargetAddr::Domain(d, s.key.1.port()),
                            None => target,
                        };
                        let id = next_id;
                        next_id = next_id.wrapping_add(1).max(1);
                        iss_seed = iss_seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
                        let waker = Waker::from(Arc::new(FlowWaker { id, ready: Arc::clone(&ready) }));
                        let fut: BoxFuture<'static, Result<ProxyStream>> = Box::pin(async move { ob.dial_tcp(&dial).await });
                        flows.insert(id, Flow {
                            key: s.key,
                            conn: Conn::Dialing(fut),
                            waker,
                            rcv_nxt: s.seq.wrapping_add(1),
                            iss: iss_seed,
                            snd_una: iss_seed,
                            snd_nxt: iss_seed,
                            synack_acked: false,
                            client_win: u32::from(s.win),
                            wscale: s.wscale.unwrap_or(0),
                            ring: vec![0u8; RING_CAP].into_boxed_slice(),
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
                        });
                        by_key.insert(s.key, id);
                        touched.push(id);
                        continue;
                    }
                    let Some(&id) = by_key.get(&s.key) else {
                        if s.flags & RST == 0 {
                            let seq = if s.flags & ACK != 0 { s.ack } else { 0 };
                            tx.send(&s.key, seq, s.seq.wrapping_add(s.data.len() as u32), RST | ACK, 0, &[], &[], mss);
                        }
                        continue;
                    };
                    let Some(f) = flows.get_mut(&id) else { continue };
                    if s.flags & RST != 0 {
                        by_key.remove(&s.key);
                        flows.remove(&id);
                        continue;
                    }
                    on_segment(f, &s);
                    touched.push(id);
                }
            }
            _ = ready.notify.notified() => {
                touched.append(&mut ready.ids.lock().unwrap_or_else(|e| e.into_inner()));
            }
            _ = tick.tick() => {
                let now = Instant::now();
                for (id, f) in flows.iter_mut() {
                    if f.rto_at.is_some_and(|t| t <= now) {
                        f.snd_nxt = f.snd_una;
                        if f.fin_sent && !f.fin_acked {
                            f.fin_sent = false;
                        }
                        f.rto = (f.rto * 2).min(RTO_MAX);
                        f.rto_at = None;
                        touched.push(*id);
                    }
                }
            }
        }
        touched.sort_unstable();
        touched.dedup();
        for id in touched.drain(..) {
            let Some(f) = flows.get_mut(&id) else {
                continue;
            };
            let mut tx = Tx { fd: raw };
            drive(f, &mut tx, mss);
            if f.dead || (f.fin_acked && f.client_fin && f.shut) {
                by_key.remove(&f.key);
                flows.remove(&id);
            }
        }
    }
}

fn on_segment(f: &mut Flow, s: &Seg<'_>) {
    if matches!(f.conn, Conn::Dialing(_)) {
        return;
    }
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

fn drive(f: &mut Flow, tx: &mut Tx, mss: usize) {
    if f.dead {
        tx.send(&f.key, f.snd_nxt, f.rcv_nxt, RST | ACK, 0, &[], &[], mss);
        return;
    }
    let mut cx = Context::from_waker(&f.waker);
    if let Conn::Dialing(fut) = &mut f.conn {
        match fut.as_mut().poll(&mut cx) {
            Poll::Pending => return,
            Poll::Ready(Err(e)) => {
                log::debug!("tun loop dial {} failed: {e:#}", f.key.1);
                tx.send(&f.key, 0, f.rcv_nxt, RST | ACK, 0, &[], &[], mss);
                f.dead = true;
                return;
            }
            Poll::Ready(Ok(st)) => {
                f.conn = Conn::Open(st);
                f.snd_nxt = f.iss.wrapping_add(1);
            }
        }
    }
    let Conn::Open(st) = &mut f.conn else { return };
    if !f.synack_acked {
        if f.rto_at.is_none() {
            let mss_opt = (mss as u16).to_be_bytes();
            let opts = [2, 4, mss_opt[0], mss_opt[1], 1, 3, 3, 0];
            tx.send(
                &f.key,
                f.iss,
                f.rcv_nxt,
                SYN | ACK,
                (UP_CAP) as u16,
                &opts,
                &[],
                mss,
            );
            f.rto_at = Some(Instant::now() + f.rto);
        }
        return;
    }
    while !f.up.is_empty() {
        match Pin::new(&mut *st).poll_write(&mut cx, &f.up) {
            Poll::Ready(Ok(0)) | Poll::Ready(Err(_)) => {
                f.dead = true;
                return;
            }
            Poll::Ready(Ok(n)) => {
                f.up.drain(..n);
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
        let room = (f.client_win as usize).saturating_sub(inflight);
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
            mss,
        );
        f.snd_nxt = f.snd_nxt.wrapping_add(n as u32);
        f.ack_due = false;
        f.last_win = win;
        if f.rto_at.is_none() {
            f.rto_at = Some(Instant::now() + f.rto);
        }
    }
    let all_sent = f.snd_nxt.wrapping_sub(f.snd_una) as usize == f.end - f.start;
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
    if f.ack_due || (win > f.last_win && win - f.last_win >= 4096) {
        tx.send(&f.key, f.snd_nxt, f.rcv_nxt, ACK, win, &[], &[], mss);
        f.ack_due = false;
        f.last_win = win;
    }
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
            let mut h = [0u8; 60];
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
            let mut hp = [0u8; 60];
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
}
