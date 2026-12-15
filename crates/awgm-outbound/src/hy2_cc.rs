use portable_atomic::AtomicU64;
use std::any::Any;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use quinn::congestion::{BbrConfig, Controller, ControllerFactory};

const SLOTS: usize = 5;
const MIN_SAMPLES: u64 = 50;
const MIN_ACK_RATE: f64 = 0.8;
const NO_RTT_WINDOW: u64 = 10240;

#[derive(Debug, Clone, Copy, Default)]
struct Slot {
    ts: i64,
    acks: u64,
    losses: u64,
}

#[derive(Debug, Clone)]
pub(crate) struct Brutal {
    epoch: Instant,
    slots: [Slot; SLOTS],
    ack_rate: f64,
    srtt: Duration,
    mtu: u16,
}

impl Brutal {
    pub(crate) fn new(now: Instant, mtu: u16) -> Self {
        Self {
            epoch: now,
            slots: [Slot {
                ts: -1,
                ..Slot::default()
            }; SLOTS],
            ack_rate: 1.0,
            srtt: Duration::ZERO,
            mtu,
        }
    }

    pub(crate) fn on_ack(&mut self, now: Instant, srtt: Duration) {
        self.srtt = srtt;
        self.record(now, 1, 0);
    }

    pub(crate) fn on_loss(&mut self, now: Instant, lost_bytes: u64) {
        let mtu = u64::from(self.mtu.max(1));
        let packets = lost_bytes.div_ceil(mtu);
        if packets > 0 {
            self.record(now, 0, packets);
        }
    }

    pub(crate) fn window(&self, bps: u64) -> u64 {
        if self.srtt.is_zero() {
            return NO_RTT_WINDOW;
        }
        let raw = bps as f64 * self.srtt.as_secs_f64() / self.ack_rate;
        let w = if !raw.is_finite() || raw < 0.0 {
            u64::from(self.mtu)
        } else if raw >= u64::MAX as f64 {
            u64::MAX
        } else {
            raw as u64
        };
        w.max(u64::from(self.mtu))
    }

    fn record(&mut self, now: Instant, acks: u64, losses: u64) {
        let ts = now.saturating_duration_since(self.epoch).as_secs() as i64;
        let slot = &mut self.slots[(ts as usize) % SLOTS];
        if slot.ts == ts {
            slot.acks = slot.acks.saturating_add(acks);
            slot.losses = slot.losses.saturating_add(losses);
        } else {
            *slot = Slot { ts, acks, losses };
        }
        self.update_ack_rate(ts);
    }

    fn update_ack_rate(&mut self, ts: i64) {
        let min_ts = ts - SLOTS as i64;
        let (acks, losses) = self
            .slots
            .iter()
            .filter(|s| s.ts >= min_ts)
            .fold((0u64, 0u64), |(a, l), s| {
                (a.saturating_add(s.acks), l.saturating_add(s.losses))
            });
        let total = acks.saturating_add(losses);
        if total < MIN_SAMPLES {
            self.ack_rate = 1.0;
            return;
        }
        let rate = acks as f64 / total as f64;
        self.ack_rate = rate.max(MIN_ACK_RATE);
    }
}

pub(crate) type BrutalRate = Arc<AtomicU64>;

pub(crate) struct Hy2CcFactory {
    pub(crate) rate: BrutalRate,
}

impl ControllerFactory for Hy2CcFactory {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(Hy2Cc {
            rate: Arc::clone(&self.rate),
            bbr: Arc::new(BbrConfig::default()).build(now, current_mtu),
            brutal: Brutal::new(now, current_mtu),
        })
    }
}

struct Hy2Cc {
    rate: BrutalRate,
    bbr: Box<dyn Controller>,
    brutal: Brutal,
}

impl Hy2Cc {
    fn bps(&self) -> u64 {
        self.rate.load(Ordering::Relaxed)
    }
}

impl Controller for Hy2Cc {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        if self.bps() == 0 {
            self.bbr.on_sent(now, bytes, last_packet_number);
        }
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &quinn_proto::RttEstimator,
    ) {
        if self.bps() == 0 {
            self.bbr.on_ack(now, sent, bytes, app_limited, rtt);
        } else {
            self.brutal.on_ack(now, rtt.get());
        }
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        if self.bps() == 0 {
            self.bbr
                .on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
        }
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        if self.bps() == 0 {
            self.bbr
                .on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
        } else {
            self.brutal.on_loss(now, lost_bytes);
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.bbr.on_mtu_update(new_mtu);
        self.brutal.mtu = new_mtu;
    }

    fn window(&self) -> u64 {
        match self.bps() {
            0 => self.bbr.window(),
            bps => self.brutal.window(bps),
        }
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Hy2Cc {
            rate: Arc::clone(&self.rate),
            bbr: self.bbr.clone_box(),
            brutal: self.brutal.clone(),
        })
    }

    fn initial_window(&self) -> u64 {
        self.bbr.initial_window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BPS: u64 = 1_250_000;

    fn brutal_with(acks: u64, losses: u64) -> Brutal {
        let t0 = Instant::now();
        let mut b = Brutal::new(t0, 1200);
        for _ in 0..acks {
            b.on_ack(t0, Duration::from_millis(100));
        }
        b.on_loss(t0, losses * 1200);
        b
    }

    #[test]
    fn window_without_rtt_is_10240() {
        assert_eq!(Brutal::new(Instant::now(), 1200).window(BPS), 10240);
    }

    #[test]
    fn window_is_one_bdp_while_samples_are_few() {
        assert_eq!(brutal_with(30, 19).window(BPS), 125_000);
    }

    #[test]
    fn window_grows_by_the_ack_rate() {
        assert_eq!(brutal_with(45, 5).window(BPS), 138_888);
    }

    #[test]
    fn ack_rate_is_clamped_at_0_8() {
        assert_eq!(brutal_with(40, 20).window(BPS), 156_250);
    }

    #[test]
    fn lost_bytes_round_up_to_packets() {
        let t0 = Instant::now();
        let mut b = Brutal::new(t0, 1200);
        for _ in 0..45 {
            b.on_ack(t0, Duration::from_millis(100));
        }
        b.on_loss(t0, 4 * 1200 + 1);
        assert_eq!(b.window(BPS), 138_888);
    }

    #[test]
    fn samples_older_than_five_seconds_are_dropped() {
        let t0 = Instant::now();
        let mut b = Brutal::new(t0, 1200);
        b.on_loss(t0, 40 * 1200);
        let later = t0 + Duration::from_secs(6);
        for _ in 0..50 {
            b.on_ack(later, Duration::from_millis(100));
        }
        assert_eq!(b.window(BPS), 125_000);
    }

    #[test]
    fn tiny_window_is_raised_to_one_packet() {
        let t0 = Instant::now();
        let mut b = Brutal::new(t0, 1200);
        b.on_ack(t0, Duration::from_millis(1));
        assert_eq!(b.window(125_000), 1200);
    }
}
