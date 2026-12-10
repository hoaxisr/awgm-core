use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use anyhow::{Result, bail};
use awgm_proto::ProxyStream;
use awgm_proto::finalmask::FinalMaskConfig;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Sleep;

#[derive(Debug)]
pub struct Fragment {
    packets: (u64, u64),
    lengths: Vec<(i64, i64)>,
    delays: Vec<(i64, i64)>,
    max_split: (i64, i64),
}

pub type Masks = Arc<[Fragment]>;

pub fn compile(cfg: Option<&FinalMaskConfig>, tcp_fast_open: bool) -> Result<Option<Masks>> {
    let Some(cfg) = cfg else { return Ok(None) };
    if cfg.tcp.is_empty() && cfg.quic_params.as_ref().is_none_or(hollow) {
        return Ok(None);
    }
    if tcp_fast_open {
        bail!("finalmask is not compatible with tcp_fast_open");
    }
    if cfg.tcp.is_empty() {
        return Ok(None);
    }
    let mut out = Vec::with_capacity(cfg.tcp.len());
    for m in &cfg.tcp {
        let s = &m.settings;
        let (from, to) = s
            .packets_range()
            .map_err(|e| anyhow::anyhow!("finalmask: {e}"))?;
        let pair = |r: &awgm_proto::finalmask::XrayRange| (i64::from(r.from), i64::from(r.to));
        out.push(Fragment {
            packets: (from as u64, to as u64),
            lengths: s.length_ranges().iter().map(pair).collect(),
            delays: s.delay_ranges().iter().map(pair).collect(),
            max_split: pair(&s.max_split),
        });
    }
    Ok(Some(out.into()))
}

fn hollow(v: &serde_json::Value) -> bool {
    match v {
        serde_json::Value::Object(m) => m.values().all(hollow),
        serde_json::Value::Array(a) => a.iter().all(hollow),
        _ => false,
    }
}

pub fn wrap(mut stream: ProxyStream, masks: &Masks) -> ProxyStream {
    for i in (0..masks.len()).rev() {
        stream = Box::new(FragmentStream::new(stream, Arc::clone(masks), i));
    }
    stream
}

fn rand_between(from: i64, to: i64) -> i64 {
    if from == to {
        return from;
    }
    let (lo, hi) = if from > to { (to, from) } else { (from, to) };
    let mut b = [0u8; 8];
    let _ = getrandom::getrandom(&mut b);
    lo + (u64::from_le_bytes(b) % (hi - lo) as u64) as i64
}

impl Fragment {
    fn pick(list: &[(i64, i64)], i: usize) -> (i64, i64) {
        list[i.min(list.len() - 1)]
    }

    fn length(&self, i: usize) -> usize {
        let (a, b) = Self::pick(&self.lengths, i);
        rand_between(a, b) as usize
    }

    fn delay(&self, i: usize) -> u64 {
        let (a, b) = Self::pick(&self.delays, i);
        if b > 0 { rand_between(a, b) as u64 } else { 0 }
    }

    fn merge_hello(&self) -> bool {
        self.delays.len() == 1 && self.delays[0].1 == 0
    }

    fn hello_mode(&self) -> bool {
        self.packets == (0, 1)
    }

    fn last_split_write(&self) -> u64 {
        match self.packets {
            (0, 1) => 1,
            (0, _) => u64::MAX,
            (_, to) => to,
        }
    }
}

struct FragmentStream {
    inner: ProxyStream,
    masks: Masks,
    idx: usize,
    count: u64,
    buf: Vec<u8>,
    chunks: VecDeque<(usize, u64)>,
    pos: usize,
    sleep: Option<Pin<Box<Sleep>>>,
}

impl FragmentStream {
    fn new(inner: ProxyStream, masks: Masks, idx: usize) -> Self {
        Self {
            inner,
            masks,
            idx,
            count: 0,
            buf: Vec::new(),
            chunks: VecDeque::new(),
            pos: 0,
            sleep: None,
        }
    }

    fn plan(&mut self, p: &[u8]) {
        let cfg = &self.masks[self.idx];
        self.buf.clear();
        self.chunks.clear();
        self.pos = 0;
        if cfg.hello_mode() {
            self.plan_hello(p);
            return;
        }
        self.buf.extend_from_slice(p);
        let (from, to) = cfg.packets;
        if from != 0 && (self.count < from || self.count > to) {
            self.chunks.push_back((p.len(), 0));
            return;
        }
        let max_split = rand_between(cfg.max_split.0, cfg.max_split.1);
        let mut at = 0usize;
        let mut split = 0usize;
        loop {
            let mut end = at.saturating_add(cfg.length(split));
            if end > p.len() || (max_split > 0 && split as i64 + 1 >= max_split) {
                end = p.len();
            }
            self.chunks.push_back((end, cfg.delay(split)));
            at = end;
            split += 1;
            if at >= p.len() {
                return;
            }
        }
    }

    fn plan_hello(&mut self, p: &[u8]) {
        let cfg = &self.masks[self.idx];
        let record_len = if p.len() > 5 && p[0] == 22 {
            5 + (usize::from(p[3]) << 8 | usize::from(p[4]))
        } else {
            usize::MAX
        };
        if p.len() < record_len {
            self.buf.extend_from_slice(p);
            self.chunks.push_back((p.len(), 0));
            return;
        }
        let data = &p[5..record_len];
        let merge = cfg.merge_hello();
        let max_split = rand_between(cfg.max_split.0, cfg.max_split.1);
        let mut at = 0usize;
        let mut split = 0usize;
        loop {
            let mut end = at.saturating_add(cfg.length(split));
            if end > data.len() || (max_split > 0 && split as i64 + 1 >= max_split) {
                end = data.len();
            }
            let l = end - at;
            self.buf.extend_from_slice(&p[..3]);
            self.buf.extend_from_slice(&(l as u16).to_be_bytes());
            self.buf.extend_from_slice(&data[at..end]);
            if !merge {
                self.chunks.push_back((self.buf.len(), cfg.delay(split)));
            }
            at = end;
            split += 1;
            if at == data.len() {
                break;
            }
        }
        if merge {
            self.chunks.push_back((self.buf.len(), 0));
        }
        if p.len() > record_len {
            self.buf.extend_from_slice(&p[record_len..]);
            self.chunks.push_back((self.buf.len(), 0));
        }
    }

    fn drive(&mut self, cx: &mut Context<'_>, wait_tail: bool) -> Poll<io::Result<()>> {
        loop {
            if self.chunks.is_empty() && !wait_tail {
                return Poll::Ready(Ok(()));
            }
            if let Some(s) = self.sleep.as_mut() {
                ready!(s.as_mut().poll(cx));
                self.sleep = None;
            }
            let Some(&(end, delay)) = self.chunks.front() else {
                return Poll::Ready(Ok(()));
            };
            while self.pos < end {
                let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.buf[self.pos..end]))?;
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                self.pos += n;
            }
            ready!(Pin::new(&mut self.inner).poll_flush(cx))?;
            self.chunks.pop_front();
            if delay > 0 {
                self.sleep = Some(Box::pin(tokio::time::sleep(Duration::from_millis(delay))));
            }
        }
    }
}

impl AsyncRead for FragmentStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for FragmentStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        ready!(this.drive(cx, true))?;
        if this.count >= this.masks[this.idx].last_split_write() {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }
        this.count += 1;
        this.plan(buf);
        if let Poll::Ready(Err(e)) = this.drive(cx, false) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drive(cx, false))?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drive(cx, false))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tokio::io::AsyncWriteExt;
    use tokio::time::Instant;

    type Log = Arc<Mutex<Vec<(Vec<u8>, Instant, bool)>>>;

    struct Recorder {
        log: Log,
        max: usize,
    }

    impl AsyncRead for Recorder {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Recorder {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let n = buf.len().min(self.max);
            self.log
                .lock()
                .unwrap()
                .push((buf[..n].to_vec(), Instant::now(), false));
            Poll::Ready(Ok(n))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.log
                .lock()
                .unwrap()
                .push((Vec::new(), Instant::now(), true));
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn masked(fragments: serde_json::Value, max: usize) -> (ProxyStream, Log) {
        let cfg: FinalMaskConfig =
            serde_json::from_value(serde_json::json!({ "tcp": fragments })).unwrap();
        let masks = compile(Some(&cfg), false).unwrap().unwrap();
        let log: Log = Arc::default();
        let inner: ProxyStream = Box::new(Recorder {
            log: Arc::clone(&log),
            max,
        });
        (wrap(inner, &masks), log)
    }

    fn frag(settings: serde_json::Value) -> serde_json::Value {
        serde_json::json!([{ "type": "fragment", "settings": settings }])
    }

    fn writes(log: &Log) -> Vec<Vec<u8>> {
        log.lock()
            .unwrap()
            .iter()
            .filter(|(_, _, flush)| !flush)
            .map(|(b, _, _)| b.clone())
            .collect()
    }

    fn hello(body: &[u8], tail: &[u8]) -> Vec<u8> {
        let mut v = vec![22, 3, 1, 0, body.len() as u8];
        v.extend_from_slice(body);
        v.extend_from_slice(tail);
        v
    }

    #[tokio::test]
    async fn splits_only_writes_inside_the_packets_window() {
        let (mut s, log) = masked(
            frag(serde_json::json!({"packets": "2-3", "length": 3})),
            usize::MAX,
        );
        for w in [&b"abcdefgh"[..], b"ijklmnop", b"qrstu", b"vwxyz123"] {
            s.write_all(w).await.unwrap();
        }
        let got = writes(&log);
        let want: Vec<&[u8]> = vec![
            b"abcdefgh",
            b"ijk",
            b"lmn",
            b"op",
            b"qrs",
            b"tu",
            b"vwxyz123",
        ];
        assert_eq!(got, want);
    }

    #[tokio::test]
    async fn empty_packets_splits_every_write() {
        let (mut s, log) = masked(frag(serde_json::json!({"length": 4})), usize::MAX);
        s.write_all(b"abcdef").await.unwrap();
        s.write_all(b"ghijkl").await.unwrap();
        let want: Vec<&[u8]> = vec![b"abcd", b"ef", b"ghij", b"kl"];
        assert_eq!(writes(&log), want);
    }

    #[tokio::test]
    async fn per_segment_lengths_clamp_to_the_last_entry() {
        let (mut s, log) = masked(
            frag(serde_json::json!({"packets": "1", "lengths": [2, 4]})),
            usize::MAX,
        );
        s.write_all(b"abcdefghij").await.unwrap();
        let want: Vec<&[u8]> = vec![b"ab", b"cdef", b"ghij"];
        assert_eq!(writes(&log), want);
    }

    #[tokio::test]
    async fn max_split_sends_the_rest_in_the_last_piece() {
        let (mut s, log) = masked(
            frag(serde_json::json!({"packets": "1", "length": 3, "maxSplit": 2})),
            usize::MAX,
        );
        s.write_all(b"abcdefgh").await.unwrap();
        let want: Vec<&[u8]> = vec![b"abc", b"defgh"];
        assert_eq!(writes(&log), want);
    }

    #[tokio::test]
    async fn length_range_upper_bound_is_exclusive() {
        let (mut s, log) = masked(
            frag(serde_json::json!({"packets": "1", "length": "1-2"})),
            usize::MAX,
        );
        s.write_all(&[7u8; 64]).await.unwrap();
        let got = writes(&log);
        assert_eq!(got.len(), 64);
        assert!(got.iter().all(|w| w.len() == 1));
    }

    #[tokio::test]
    async fn tlshello_cuts_the_first_record_into_records_with_own_headers() {
        let (mut s, log) = masked(
            frag(serde_json::json!({"packets": "tlshello", "length": 4, "delay": 1})),
            usize::MAX,
        );
        let body: Vec<u8> = (0xd0..0xda).collect();
        s.write_all(&hello(&body, b"XY")).await.unwrap();
        s.write_all(&hello(&body, b"")).await.unwrap();
        let got = writes(&log);
        assert_eq!(got.len(), 5);
        assert_eq!(got[0], [22, 3, 1, 0, 4, 0xd0, 0xd1, 0xd2, 0xd3]);
        assert_eq!(got[1], [22, 3, 1, 0, 4, 0xd4, 0xd5, 0xd6, 0xd7]);
        assert_eq!(got[2], [22, 3, 1, 0, 2, 0xd8, 0xd9]);
        assert_eq!(got[3], b"XY");
        assert_eq!(got[4], hello(&body, b""));
    }

    #[tokio::test]
    async fn tlshello_with_single_zero_delay_sends_all_records_in_one_write() {
        let (mut s, log) = masked(
            frag(serde_json::json!({"packets": "tlshello", "length": 4})),
            usize::MAX,
        );
        let body: Vec<u8> = (0xd0..0xda).collect();
        s.write_all(&hello(&body, b"XY")).await.unwrap();
        let mut merged = vec![
            22, 3, 1, 0, 4, 0xd0, 0xd1, 0xd2, 0xd3, 22, 3, 1, 0, 4, 0xd4, 0xd5, 0xd6, 0xd7,
        ];
        merged.extend_from_slice(&[22, 3, 1, 0, 2, 0xd8, 0xd9]);
        assert_eq!(writes(&log), vec![merged, b"XY".to_vec()]);
    }

    #[tokio::test]
    async fn tlshello_leaves_a_non_handshake_first_write_and_everything_after_it_alone() {
        let (mut s, log) = masked(
            frag(serde_json::json!({"packets": "tlshello", "length": 2})),
            usize::MAX,
        );
        let body: Vec<u8> = (0xd0..0xda).collect();
        s.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
        s.write_all(&hello(&body, b"")).await.unwrap();
        assert_eq!(
            writes(&log),
            vec![b"GET / HTTP/1.1\r\n".to_vec(), hello(&body, b"")]
        );
    }

    #[tokio::test]
    async fn tlshello_ignores_a_record_longer_than_the_write() {
        let (mut s, log) = masked(
            frag(serde_json::json!({"packets": "tlshello", "length": 2})),
            usize::MAX,
        );
        let mut short = hello(&[1, 2, 3, 4], b"");
        short[4] = 9;
        s.write_all(&short).await.unwrap();
        assert_eq!(writes(&log), vec![short]);
    }

    #[tokio::test]
    async fn trailing_delay_holds_the_next_write_but_not_flush() {
        let (mut s, log) = masked(
            frag(serde_json::json!({"packets": "1", "length": 2, "delay": 100})),
            usize::MAX,
        );
        let t0 = Instant::now();
        s.write_all(b"abcd").await.unwrap();
        s.flush().await.unwrap();
        let flushed = t0.elapsed();
        s.write_all(b"ef").await.unwrap();
        let log: Vec<_> = log
            .lock()
            .unwrap()
            .iter()
            .filter(|e| !e.2)
            .cloned()
            .collect();
        assert_eq!(log.len(), 3);
        assert!(log[1].1 - log[0].1 >= Duration::from_millis(100));
        assert!(flushed >= Duration::from_millis(100));
        assert!(flushed < Duration::from_millis(190), "{flushed:?}");
        assert!(log[2].1 - t0 >= Duration::from_millis(200));
    }

    #[tokio::test]
    async fn short_inner_writes_finish_each_piece_before_the_next() {
        let (mut s, log) = masked(frag(serde_json::json!({"packets": "1", "length": 5})), 3);
        s.write_all(b"abcdefgh").await.unwrap();
        let want: Vec<&[u8]> = vec![b"abc", b"de", b"fgh"];
        assert_eq!(writes(&log), want);
    }

    #[tokio::test]
    async fn first_mask_in_the_list_is_nearest_the_application() {
        let masks = serde_json::json!([
            { "type": "fragment", "settings": { "packets": "1", "length": 4 } },
            { "type": "fragment", "settings": { "packets": "1-3", "length": 3 } }
        ]);
        let (mut s, log) = masked(masks, usize::MAX);
        s.write_all(b"abcdefgh").await.unwrap();
        let want: Vec<&[u8]> = vec![b"abc", b"d", b"efg", b"h"];
        assert_eq!(writes(&log), want);
    }

    #[tokio::test]
    async fn each_piece_is_flushed_before_the_next_one_is_written() {
        let (mut s, log) = masked(
            frag(serde_json::json!({"packets": "1", "length": 2})),
            usize::MAX,
        );
        s.write_all(b"abcd").await.unwrap();
        let kinds: Vec<bool> = log.lock().unwrap().iter().map(|e| e.2).collect();
        assert_eq!(kinds, [false, true, false, true]);
    }

    fn fm(v: serde_json::Value) -> FinalMaskConfig {
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn finalmask_with_tcp_fast_open_is_refused() {
        let cfg = fm(serde_json::json!({"tcp": [{"type": "fragment", "settings": {"length": 3}}]}));
        let e = compile(Some(&cfg), true).unwrap_err().to_string();
        assert_eq!(e, "finalmask is not compatible with tcp_fast_open");
        let opaque = fm(serde_json::json!({"quicParams": {"a": 1}}));
        assert!(compile(Some(&opaque), true).is_err());
        assert!(compile(Some(&opaque), false).unwrap().is_none());
    }

    #[test]
    fn hollow_finalmask_counts_as_absent_even_with_tcp_fast_open() {
        for v in [
            serde_json::json!({}),
            serde_json::json!({"tcp": []}),
            serde_json::json!({"udp": []}),
            serde_json::json!({"quicParams": {}}),
            serde_json::json!({"quicParams": {"a": {}, "b": []}}),
        ] {
            assert!(
                compile(Some(&fm(v.clone())), true).unwrap().is_none(),
                "{v}"
            );
        }
        assert!(compile(None, true).unwrap().is_none());
    }
}
