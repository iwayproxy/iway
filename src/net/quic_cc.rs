//! Loss-tolerant BBRv2-inspired QUIC congestion controller for TUIC v5.
//!
//! Why a custom `quinn::congestion::Controller` instead of Quinn's built-in controllers:
//! - **CUBIC (`CubicConfig`)** is purely loss-based: on real Internet WANs with 0.2–2% random
//!   packet loss or ISP UDP policing, CUBIC ramps up quickly in slow start, overflows router
//!   queues, and then repeatedly slashes `cwnd` by `0.7x`, causing speed to gradually collapse
//!   and oscillate.
//! - **Quinn's built-in `BbrConfig`** is marked experimental and suffers from a startup
//!   `ProbeRtt` stall (`probe_rtt_last_started_at = None` + `min_rtt = 0`), single-packet
//!   bandwidth sampling that breaks under GSO/`sendmsg_x` bursts, and `4 * MTU` `ProbeRtt`
//!   collapses every 10 seconds.
//!
//! `TuicBbrController` fixes all of the above:
//! - Measures delivery rate over full RTT/millisecond windows (immune to GSO burst timestamp
//!   artifacts) into a 10-round sliding max filter (`BtlBw`).
//! - Tracks `min_rtt` cleanly without a startup `ProbeRtt` stall and uses BBRv2's `0.5 * BDP`
//!   floor during brief periodic `ProbeRtt` windows.
//! - Ignores isolated/random WAN packet drops (< 2% loss per round) so throughput stays flat
//!   and stable instead of collapsing, while applying gentle BBRv2 `inflight_hi` backoff
//!   (`0.85x`) only under sustained congestion (> 2% loss per round) and probing back up once
//!   congestion clears.

use std::any::Any;
use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn::congestion::{Controller, ControllerFactory, ControllerMetrics};
use quinn_proto::RttEstimator;

const BTLBW_FILTER_ROUNDS: u64 = 10;
const MIN_RTT_FILTER_WINDOW: Duration = Duration::from_secs(10);
const PROBE_RTT_DURATION: Duration = Duration::from_millis(80);
const STARTUP_CWND_GAIN: f64 = 2.5;
const STARTUP_GROWTH_TARGET: f64 = 1.25;
const STARTUP_ROUNDS_WITHOUT_GROWTH: u32 = 3;
const STARTUP_EXIT_LOSS_RATE: f64 = 0.05;
const CONGESTION_LOSS_RATE_THRESHOLD: f64 = 0.02;
const INFLIGHT_HI_BETA: f64 = 0.85;
/// Standard BBRv2 ProbeBw `cwnd_gain` cycle: 2.0x BDP keeps the pipe 100% full across ACK
/// jitter without starving the bandwidth estimator into a decay spiral; gently probes to 2.25x
/// and drains to 1.5x to keep router queues bounded.
const PROBE_BW_CWND_GAINS: [f64; 8] = [2.25, 1.50, 2.0, 2.0, 2.0, 2.0, 2.0, 2.0];
/// Floor used for BDP math on ultra-low-RTT loopback/LAN links so `cwnd` never collapses to tiny
/// values when `min_rtt` is tens of microseconds.
const MIN_EFFECTIVE_RTT: Duration = Duration::from_micros(500);
/// Floor for bandwidth sampling intervals so batched GSO/`sendmsg_x` bursts are averaged cleanly.
const MIN_BW_SAMPLE_WINDOW: Duration = Duration::from_millis(2);
const DEFAULT_INITIAL_WINDOW: u64 = 256 * 1024;
const MAX_CWND_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Startup,
    Drain,
    ProbeBw,
    ProbeRtt,
}

/// Sliding-window maximum filter over `window_rounds` rounds (standard BBR `BtlBwFilter`).
#[derive(Debug, Clone)]
struct WindowedMax {
    window_rounds: u64,
    samples: [(u64, u64); 3],
}

impl WindowedMax {
    fn new(window_rounds: u64) -> Self {
        Self {
            window_rounds,
            samples: [(0, 0); 3],
        }
    }

    #[inline]
    fn get(&self) -> u64 {
        self.samples[0].1
    }

    fn update(&mut self, round: u64, value: u64) {
        if value == 0 {
            return;
        }
        let sample = (round, value);
        if self.samples[0].1 == 0
            || value >= self.samples[0].1
            || round.saturating_sub(self.samples[2].0) > self.window_rounds
        {
            self.samples = [sample; 3];
            return;
        }
        if value >= self.samples[1].1 {
            self.samples[1] = sample;
            self.samples[2] = sample;
        } else if value >= self.samples[2].1 {
            self.samples[2] = sample;
        }
        self.subwin_update(round, sample);
    }

    fn subwin_update(&mut self, round: u64, sample: (u64, u64)) {
        let dt = round.saturating_sub(self.samples[0].0);
        if dt > self.window_rounds {
            self.samples[0] = self.samples[1];
            self.samples[1] = self.samples[2];
            self.samples[2] = sample;
            if round.saturating_sub(self.samples[0].0) > self.window_rounds {
                self.samples[0] = self.samples[1];
                self.samples[1] = self.samples[2];
                self.samples[2] = sample;
            }
        } else if self.samples[1].0 == self.samples[0].0 && dt > self.window_rounds / 4 {
            self.samples[1] = sample;
            self.samples[2] = sample;
        } else if self.samples[2].0 == self.samples[1].0 && dt > self.window_rounds / 2 {
            self.samples[2] = sample;
        }
    }
}

#[derive(Debug, Clone)]
pub struct TuicBbrConfig {
    initial_window: u64,
}

impl Default for TuicBbrConfig {
    fn default() -> Self {
        Self {
            initial_window: DEFAULT_INITIAL_WINDOW,
        }
    }
}

impl TuicBbrConfig {
    pub fn initial_window(&mut self, bytes: u64) -> &mut Self {
        self.initial_window = bytes.max(32 * 1024);
        self
    }
}

impl ControllerFactory for TuicBbrConfig {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(TuicBbrController::new(self, now, current_mtu))
    }
}

#[derive(Debug, Clone)]
pub struct TuicBbrController {
    config: Arc<TuicBbrConfig>,
    current_mtu: u64,
    mode: Mode,
    cwnd: u64,
    min_cwnd: u64,
    /// Optional BBRv2 congestion ceiling set only when sustained loss (> 2%/round) occurs.
    inflight_hi: Option<u64>,
    /// Windowed bottleneck bandwidth estimate in bytes/second.
    btl_bw: WindowedMax,
    /// Minimum observed RTT and timestamp of last refresh.
    min_rtt: Option<Duration>,
    min_rtt_stamp: Instant,
    probe_rtt_done_at: Option<Instant>,
    /// Round-trip counter driven by acknowledged packet numbers.
    round_count: u64,
    max_sent_pn: u64,
    max_acked_pn: u64,
    round_end_pn: u64,
    /// Startup plateau tracking.
    startup_best_bw: u64,
    startup_rounds_wo_growth: u32,
    drain_rounds: u32,
    /// ProbeBw gain cycle state.
    cycle_index: usize,
    cycle_stamp: Instant,
    /// Delivery-rate sampling window (averaged over >= max(min_rtt, 2ms)).
    bw_window_start: Instant,
    bw_window_acked: u64,
    bw_window_app_limited: bool,
    last_ack_time: Option<Instant>,
    /// Per-ACK-batch & per-round delivery/loss accumulators.
    batch_acked: u64,
    batch_lost: u64,
    round_acked: u64,
    round_lost: u64,
    clean_rounds_since_loss: u32,
    /// Recent ACK aggregation allowance to absorb Wi-Fi / GRO / cellular ACK bursts.
    ack_agg_bytes: WindowedMax,
    ack_agg_epoch_start: Instant,
    ack_agg_epoch_acked: u64,
}

impl TuicBbrController {
    fn new(config: Arc<TuicBbrConfig>, now: Instant, current_mtu: u16) -> Self {
        let mtu = u64::from(current_mtu).max(1200);
        let min_cwnd = calc_min_cwnd(mtu);
        let cwnd = config.initial_window.max(min_cwnd);
        Self {
            config,
            current_mtu: mtu,
            mode: Mode::Startup,
            cwnd,
            min_cwnd,
            inflight_hi: None,
            btl_bw: WindowedMax::new(BTLBW_FILTER_ROUNDS),
            min_rtt: None,
            min_rtt_stamp: now,
            probe_rtt_done_at: None,
            round_count: 0,
            max_sent_pn: 0,
            max_acked_pn: 0,
            round_end_pn: 0,
            startup_best_bw: 0,
            startup_rounds_wo_growth: 0,
            drain_rounds: 0,
            cycle_index: 0,
            cycle_stamp: now,
            bw_window_start: now,
            bw_window_acked: 0,
            bw_window_app_limited: false,
            last_ack_time: None,
            batch_acked: 0,
            batch_lost: 0,
            round_acked: 0,
            round_lost: 0,
            clean_rounds_since_loss: 0,
            ack_agg_bytes: WindowedMax::new(BTLBW_FILTER_ROUNDS),
            ack_agg_epoch_start: now,
            ack_agg_epoch_acked: 0,
        }
    }

    #[inline]
    fn effective_rtt(&self) -> Duration {
        self.min_rtt
            .unwrap_or(Duration::from_millis(50))
            .max(MIN_EFFECTIVE_RTT)
    }

    #[inline]
    fn bdp_bytes(&self) -> u64 {
        let bw = self.btl_bw.get();
        if bw == 0 {
            return 0;
        }
        let rtt_ns = self.effective_rtt().as_nanos();
        ((u128::from(bw) * rtt_ns) / 1_000_000_000) as u64
    }

    #[inline]
    fn target_cwnd(&self, gain: f64) -> u64 {
        let bdp = self.bdp_bytes();
        if bdp == 0 {
            return self.config.initial_window.max(self.min_cwnd);
        }
        // Extra 2*MTU + bounded ACK-aggregation headroom prevents bursty Wi-Fi / GRO ACKs from
        // starving the pipe while keeping standing queues shallow.
        let agg = self.ack_agg_bytes.get().min(bdp.max(self.min_cwnd));
        let scaled = (bdp as f64 * gain) as u64;
        scaled
            .saturating_add(agg)
            .saturating_add(2 * self.current_mtu)
            .clamp(self.min_cwnd, MAX_CWND_BYTES)
    }

    fn update_bw_sample(&mut self, now: Instant, bytes: u64, app_limited: bool) {
        let sample_min = self
            .min_rtt
            .unwrap_or(MIN_BW_SAMPLE_WINDOW)
            .clamp(MIN_BW_SAMPLE_WINDOW, Duration::from_millis(200));

        // Reset the sampling window across idle gaps so quiescent pauses never dilute
        // the measured bottleneck bandwidth.
        if let Some(prev_ack) = self.last_ack_time
            && now.saturating_duration_since(prev_ack) > sample_min.saturating_mul(2)
        {
            self.bw_window_start = now;
            self.bw_window_acked = 0;
            self.bw_window_app_limited = false;
        }
        self.last_ack_time = Some(now);

        self.bw_window_acked = self.bw_window_acked.saturating_add(bytes);
        self.bw_window_app_limited |= app_limited;

        let elapsed = now.saturating_duration_since(self.bw_window_start);
        if elapsed < sample_min {
            return;
        }

        let elapsed_ns = elapsed.as_nanos().max(1);
        let rate = ((u128::from(self.bw_window_acked) * 1_000_000_000) / elapsed_ns) as u64;
        if !self.bw_window_app_limited || rate > self.btl_bw.get() {
            self.btl_bw.update(self.round_count, rate);
        }
        self.bw_window_start = now;
        self.bw_window_acked = 0;
        self.bw_window_app_limited = false;
    }

    fn update_ack_aggregation(&mut self, now: Instant, bytes_acked: u64) {
        let bw = self.btl_bw.get();
        if bw == 0 || bytes_acked == 0 {
            return;
        }
        let elapsed = now.saturating_duration_since(self.ack_agg_epoch_start);
        let expected = ((u128::from(bw) * elapsed.as_nanos()) / 1_000_000_000) as u64;
        if self.ack_agg_epoch_acked <= expected || elapsed > Duration::from_secs(1) {
            self.ack_agg_epoch_start = now;
            self.ack_agg_epoch_acked = bytes_acked;
        } else {
            self.ack_agg_epoch_acked = self.ack_agg_epoch_acked.saturating_add(bytes_acked);
            let excess = self.ack_agg_epoch_acked.saturating_sub(expected);
            self.ack_agg_bytes.update(self.round_count, excess);
        }
    }

    fn enter_probe_bw(&mut self, now: Instant) {
        self.mode = Mode::ProbeBw;
        self.cycle_index = 2; // Start cruising smoothly at 1.0x after Drain/ProbeRtt.
        self.cycle_stamp = now;
    }

    fn evaluate_round_loss(&mut self, in_flight: u64) {
        let total = self.round_acked.saturating_add(self.round_lost);
        if total == 0 {
            return;
        }
        let loss_rate = self.round_lost as f64 / total as f64;
        if self.mode == Mode::Startup && loss_rate >= STARTUP_EXIT_LOSS_RATE {
            let cap = ((in_flight.max(self.cwnd) as f64) * INFLIGHT_HI_BETA) as u64;
            self.inflight_hi = Some(cap.max(self.min_cwnd));
            self.clean_rounds_since_loss = 0;
            self.drain_rounds = 0;
            self.mode = Mode::Drain;
        } else if loss_rate > CONGESTION_LOSS_RATE_THRESHOLD
            && self.round_lost >= 2 * self.current_mtu
        {
            // Sustained congestion (> 2% loss over a full round): apply a gentle BBRv2 ceiling
            // rather than CUBIC's repeated 0.7x exponential collapse.
            let basis = in_flight.max(self.bdp_bytes()).max(self.min_cwnd);
            let next_hi = ((basis as f64) * INFLIGHT_HI_BETA) as u64;
            self.inflight_hi = Some(match self.inflight_hi {
                Some(prev) => prev.min(next_hi).max(self.min_cwnd),
                None => next_hi.max(self.min_cwnd),
            });
            self.clean_rounds_since_loss = 0;
        } else {
            self.clean_rounds_since_loss = self.clean_rounds_since_loss.saturating_add(1);
            if loss_rate <= CONGESTION_LOSS_RATE_THRESHOLD / 2.0
                && self.mode == Mode::ProbeBw
                && (PROBE_BW_CWND_GAINS[self.cycle_index] > 2.0
                    || self.clean_rounds_since_loss >= 3)
                && let Some(hi) = self.inflight_hi
            {
                // Low-loss rounds succeeded: lift `inflight_hi` so speed recovers cleanly
                // after transient ISP congestion clears.
                let raised = hi.saturating_add(hi / 4).max(self.cwnd);
                if raised >= self.target_cwnd(2.25) {
                    self.inflight_hi = None;
                } else {
                    self.inflight_hi = Some(raised);
                }
            }
        }
        self.round_acked = 0;
        self.round_lost = 0;
    }
    fn on_ack_with_min_rtt(
        &mut self,
        now: Instant,
        bytes: u64,
        app_limited: bool,
        sample_rtt: Duration,
    ) {
        self.batch_acked = self.batch_acked.saturating_add(bytes);
        self.round_acked = self.round_acked.saturating_add(bytes);
        self.update_bw_sample(now, bytes, app_limited);

        if !sample_rtt.is_zero() {
            match self.min_rtt {
                None => {
                    self.min_rtt = Some(sample_rtt);
                    self.min_rtt_stamp = now;
                }
                Some(prev) if sample_rtt <= prev => {
                    self.min_rtt = Some(sample_rtt);
                    self.min_rtt_stamp = now;
                }
                Some(_) => {}
            }
        }
    }
}

#[inline]
fn calc_min_cwnd(mtu: u64) -> u64 {
    (8 * mtu).max(64 * 1024)
}

impl Controller for TuicBbrController {
    fn on_sent(&mut self, _now: Instant, _bytes: u64, last_packet_number: u64) {
        self.max_sent_pn = self.max_sent_pn.max(last_packet_number);
    }

    fn on_ack(
        &mut self,
        now: Instant,
        _sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.on_ack_with_min_rtt(now, bytes, app_limited, rtt.min());
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        let acked = self.batch_acked;
        let lost = self.batch_lost;
        self.batch_acked = 0;
        self.batch_lost = 0;

        if acked == 0 && lost == 0 {
            return;
        }

        self.update_ack_aggregation(now, acked);

        let mut is_round_start = false;
        if let Some(largest) = largest_packet_num_acked {
            self.max_acked_pn = self.max_acked_pn.max(largest);
            if self.max_acked_pn > self.round_end_pn {
                self.round_end_pn = self.max_sent_pn;
                self.round_count = self.round_count.saturating_add(1);
                is_round_start = true;
            }
        }

        if is_round_start {
            self.evaluate_round_loss(in_flight);
        }

        // Mode transitions.
        match self.mode {
            Mode::Startup => {
                if is_round_start && !app_limited {
                    let bw = self.btl_bw.get();
                    if bw as f64 >= self.startup_best_bw as f64 * STARTUP_GROWTH_TARGET {
                        self.startup_best_bw = bw;
                        self.startup_rounds_wo_growth = 0;
                    } else if bw > 0 {
                        self.startup_rounds_wo_growth += 1;
                        if self.startup_rounds_wo_growth >= STARTUP_ROUNDS_WITHOUT_GROWTH {
                            self.drain_rounds = 0;
                            self.mode = Mode::Drain;
                        }
                    }
                }
            }
            Mode::Drain => {
                if is_round_start {
                    self.drain_rounds = self.drain_rounds.saturating_add(1);
                }
                let drain_target = self.target_cwnd(1.0);
                if in_flight <= drain_target || self.drain_rounds >= 2 {
                    self.enter_probe_bw(now);
                }
            }
            Mode::ProbeBw => {
                let cycle_period = self.effective_rtt().max(Duration::from_millis(20));
                if now.saturating_duration_since(self.cycle_stamp) >= cycle_period {
                    self.cycle_index = (self.cycle_index + 1) % PROBE_BW_CWND_GAINS.len();
                    self.cycle_stamp = now;
                }
                // Enter a brief, shallow ProbeRtt only if min_rtt has aged >10s during active traffic.
                if self.min_rtt.is_some()
                    && !app_limited
                    && now.saturating_duration_since(self.min_rtt_stamp) > MIN_RTT_FILTER_WINDOW
                {
                    self.mode = Mode::ProbeRtt;
                    self.probe_rtt_done_at = Some(now + PROBE_RTT_DURATION);
                    self.min_rtt_stamp = now;
                }
            }
            Mode::ProbeRtt => {
                if self.probe_rtt_done_at.is_some_and(|done| now >= done) {
                    self.probe_rtt_done_at = None;
                    self.enter_probe_bw(now);
                }
            }
        }

        // Update congestion window smoothly according to current mode.
        match self.mode {
            Mode::Startup => {
                let target = self.target_cwnd(STARTUP_CWND_GAIN);
                self.cwnd = self
                    .cwnd
                    .saturating_add(acked)
                    .min(target.max(self.cwnd))
                    .clamp(self.min_cwnd, MAX_CWND_BYTES);
            }
            Mode::Drain => {
                let target = self.target_cwnd(1.0);
                self.cwnd = target.clamp(self.min_cwnd, MAX_CWND_BYTES);
            }
            Mode::ProbeBw => {
                let gain = PROBE_BW_CWND_GAINS[self.cycle_index];
                let mut target = self.target_cwnd(gain);
                if let Some(hi) = self.inflight_hi {
                    // During upward probe (gain > 2.0), allow probing slightly above `inflight_hi`
                    // so transient congestion doesn't permanently pin speed down.
                    let cap = if gain > 2.0 {
                        hi.saturating_add(hi / 8)
                    } else {
                        hi
                    };
                    target = target.min(cap.max(self.min_cwnd));
                }
                if target > self.cwnd {
                    self.cwnd = self.cwnd.saturating_add(acked).min(target);
                } else {
                    // Smooth downward adjustment avoids sudden stalls.
                    let step = (self.cwnd - target).min(acked.max(self.current_mtu));
                    self.cwnd = self.cwnd.saturating_sub(step).max(target);
                }
                self.cwnd = self.cwnd.clamp(self.min_cwnd, MAX_CWND_BYTES);
            }
            Mode::ProbeRtt => {
                // BBRv2 moderate ProbeRtt floor (0.75 * BDP) probes queue drain briefly without
                // noticeable speed dips or 4-packet collapses.
                let shallow = ((self.bdp_bytes() * 3) / 4).max(self.min_cwnd);
                self.cwnd = shallow.min(self.cwnd).max(self.min_cwnd);
            }
        }
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        _sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.batch_lost = self.batch_lost.saturating_add(lost_bytes);
        self.round_lost = self.round_lost.saturating_add(lost_bytes);
        if is_persistent_congestion {
            // Complete path stall / blackout: reset cleanly to min_cwnd and re-probe.
            self.cwnd = self.min_cwnd;
            self.inflight_hi = None;
            self.mode = Mode::Startup;
            self.startup_best_bw = 0;
            self.startup_rounds_wo_growth = 0;
            self.bw_window_start = now;
            self.bw_window_acked = 0;
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.current_mtu = u64::from(new_mtu).max(1200);
        self.min_cwnd = calc_min_cwnd(self.current_mtu);
        self.cwnd = self.cwnd.max(self.min_cwnd);
    }

    fn window(&self) -> u64 {
        self.cwnd
    }

    fn metrics(&self) -> ControllerMetrics {
        let bw = self.btl_bw.get();
        let mut metrics = ControllerMetrics::default();
        metrics.congestion_window = self.cwnd;
        metrics.ssthresh = self.inflight_hi;
        metrics.pacing_rate = (bw > 0).then_some(bw.saturating_mul(8));
        metrics
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.config.initial_window
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tuic_bbr_maintains_stable_high_cwnd_under_random_wan_loss() {
        // Simulate a 200 Mbps, 100 ms RTT WAN (BDP = 2.5 MiB) with 1% random packet loss over
        // 40 RTTs (4 seconds). TuicBbr must stay flat near BDP instead of collapsing on random loss.
        let rtt_dur = Duration::from_millis(100);
        let start = Instant::now();
        let mtu = 1452u16;
        let mut bbr = TuicBbrController::new(Arc::new(TuicBbrConfig::default()), start, mtu);

        let mut now = start;
        let mut pn = 0u64;
        // 200 Mbps = 25 MB/s -> ~2.5 MB delivered per 100 ms RTT.
        let max_delivery_per_rtt: u64 = 2_500_000;

        for round in 0..40u64 {
            now += rtt_dur;
            let sent_at = now - rtt_dur;

            let cwnd = bbr.window();
            let delivered = cwnd.min(max_delivery_per_rtt);
            let pkts = (delivered / u64::from(mtu)).max(1);
            let mut lost_bytes = 0u64;
            let mut acked_bytes = 0u64;
            for i in 0..pkts {
                pn += 1;
                bbr.on_sent(sent_at, u64::from(mtu), pn);
                // 1% deterministic random-like packet loss after round 3.
                if round >= 3 && (round * 131 + i) % 100 == 0 {
                    lost_bytes += u64::from(mtu);
                } else {
                    acked_bytes += u64::from(mtu);
                }
            }
            if lost_bytes > 0 {
                bbr.on_congestion_event(now, sent_at, false, lost_bytes);
            }
            bbr.on_ack_with_min_rtt(now, acked_bytes, false, rtt_dur);
            bbr.on_end_acks(now, delivered, false, Some(pn));
        }

        let bbr_final = bbr.window();
        assert!(
            bbr_final >= 2_500_000,
            "TuicBbr must sustain >= BDP cwnd under 1% WAN loss (got {bbr_final} B)"
        );
    }

    #[test]
    fn tuic_bbr_backs_off_on_heavy_congestion_and_recovers_when_loss_clears() {
        let rtt_dur = Duration::from_millis(80);
        let start = Instant::now();
        let mtu = 1452u16;
        let mut bbr = TuicBbrController::new(Arc::new(TuicBbrConfig::default()), start, mtu);

        let mut now = start;
        let mut pn = 0u64;
        // Phase 1: 15 lossless rounds at 100 Mbps (BDP = 1 MB).
        for _ in 0..15 {
            now += rtt_dur;
            let sent_at = now - rtt_dur;
            let delivered = bbr.window().min(1_000_000);
            pn += (delivered / u64::from(mtu)).max(1);
            bbr.on_sent(sent_at, delivered, pn);
            bbr.on_ack_with_min_rtt(now, delivered, false, rtt_dur);
            bbr.on_end_acks(now, delivered, false, Some(pn));
        }
        let peak_cwnd = bbr.window();
        assert!(peak_cwnd >= 1_000_000, "expected ramp-up, got {peak_cwnd}");

        // Phase 2: 4 heavy-congestion rounds (10% packet loss) -> gentle inflight_hi backoff.
        for _ in 0..4 {
            now += rtt_dur;
            let sent_at = now - rtt_dur;
            let cwnd = bbr.window();
            let lost = cwnd / 10;
            let acked = cwnd - lost;
            pn += 20;
            bbr.on_sent(sent_at, cwnd, pn);
            bbr.on_congestion_event(now, sent_at, false, lost);
            bbr.on_ack_with_min_rtt(now, acked, false, rtt_dur);
            bbr.on_end_acks(now, cwnd, false, Some(pn));
        }
        let congested_cwnd = bbr.window();
        assert!(
            congested_cwnd < peak_cwnd,
            "expected backoff under 10% loss: congested={congested_cwnd} >= peak={peak_cwnd}"
        );

        // Phase 3: Congestion clears (25 clean rounds) -> cwnd recovers cleanly.
        for _ in 0..25 {
            now += rtt_dur;
            let sent_at = now - rtt_dur;
            let delivered = bbr.window().min(1_000_000);
            pn += (delivered / u64::from(mtu)).max(1);
            bbr.on_sent(sent_at, delivered, pn);
            bbr.on_ack_with_min_rtt(now, delivered, false, rtt_dur);
            bbr.on_end_acks(now, delivered, false, Some(pn));
        }
        let recovered_cwnd = bbr.window();
        assert!(
            recovered_cwnd >= 1_000_000,
            "expected full recovery once loss clears: recovered={recovered_cwnd}"
        );
    }

    #[test]
    fn tuic_bbr_has_no_startup_probe_rtt_collapse_on_first_ack() {
        let rtt_dur = Duration::from_millis(50);
        let start = Instant::now();
        let mut bbr = TuicBbrController::new(Arc::new(TuicBbrConfig::default()), start, 1452);
        let initial = bbr.window();

        let now = start + rtt_dur;
        bbr.on_sent(start, 14520, 10);
        bbr.on_ack_with_min_rtt(now, 14520, false, rtt_dur);
        bbr.on_end_acks(now, 14520, false, Some(10));

        assert!(
            bbr.window() >= initial,
            "first ACK must never collapse cwnd into ProbeRtt: got {} < {}",
            bbr.window(),
            initial
        );
    }

    #[test]
    fn tuic_bbr_never_decays_over_long_200_round_sustained_transfer() {
        let rtt_dur = Duration::from_millis(100);
        let start = Instant::now();
        let mtu = 1452u16;
        let mut bbr = TuicBbrController::new(Arc::new(TuicBbrConfig::default()), start, mtu);

        let mut now = start;
        let mut pn = 0u64;
        // 300 Mbps, 100 ms RTT -> BDP = 3.75 MB/RTT, with 0.8% random WAN loss over 20 seconds.
        let link_cap: u64 = 3_750_000;
        let mut samples_after_warmup = Vec::new();

        for round in 0..200u64 {
            now += rtt_dur;
            let sent_at = now - rtt_dur;
            let cwnd = bbr.window();
            let delivered = cwnd.min(link_cap);
            let pkts = (delivered / u64::from(mtu)).max(1);
            let mut lost = 0u64;
            let mut acked = 0u64;
            for i in 0..pkts {
                pn += 1;
                bbr.on_sent(sent_at, u64::from(mtu), pn);
                if round >= 5 && (round * 97 + i) % 125 == 0 {
                    lost += u64::from(mtu);
                } else {
                    acked += u64::from(mtu);
                }
            }
            if lost > 0 {
                bbr.on_congestion_event(now, sent_at, false, lost);
            }
            bbr.on_ack_with_min_rtt(now, acked, false, rtt_dur);
            bbr.on_end_acks(now, delivered, false, Some(pn));
            if round >= 20 {
                samples_after_warmup.push(delivered);
            }
        }

        let avg_delivered: u64 =
            samples_after_warmup.iter().sum::<u64>() / samples_after_warmup.len() as u64;
        let last_10_avg: u64 = samples_after_warmup[samples_after_warmup.len() - 10..]
            .iter()
            .sum::<u64>()
            / 10;
        // Must sustain > 90% of link capacity both on average and at the end (zero gradual slowdown).
        assert!(
            avg_delivered >= (link_cap * 90) / 100,
            "average delivery {avg_delivered} fell below 90% of {link_cap}"
        );
        assert!(
            last_10_avg >= (link_cap * 90) / 100,
            "tail delivery {last_10_avg} decayed below 90% of {link_cap}"
        );
    }
}
