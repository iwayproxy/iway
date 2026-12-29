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
//! - Tracks `min_rtt` cleanly without a startup `ProbeRtt` stall and uses a `1.0 * BDP`
//!   floor during brief periodic `ProbeRtt` windows so Quinn's pacer does not starve.
//! - Ignores isolated/random WAN packet drops (< 5% loss per round) so throughput stays flat
//!   and stable instead of collapsing, while applying gentle BBRv2 `inflight_hi` backoff
//!   (`0.85x`) only under sustained congestion (> 5% loss per round) and probing back up once
//!   congestion clears.

use std::any::Any;
use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn::congestion::{Controller, ControllerFactory, ControllerMetrics};
use quinn_proto::RttEstimator;

const BTLBW_FILTER_ROUNDS: u64 = 10;
const MIN_RTT_FILTER_WINDOW: Duration = Duration::from_secs(20);
const PROBE_RTT_MIN_DURATION: Duration = Duration::from_millis(80);
const PROBE_RTT_MAX_DURATION: Duration = Duration::from_millis(500);
const STARTUP_CWND_GAIN: f64 = 2.89;
const STARTUP_GROWTH_TARGET: f64 = 1.25;
const STARTUP_ROUNDS_WITHOUT_GROWTH: u32 = 3;
const STARTUP_EXIT_LOSS_RATE: f64 = 0.08;
const CONGESTION_LOSS_RATE_THRESHOLD: f64 = 0.05;
const INFLIGHT_HI_BETA: f64 = 0.85;
/// Cruise gain at 1.35x BDP keeps Quinn's hardcoded `1.25 * cwnd / smoothed_rtt` pacer above
/// `1.0 * BtlBw` across jittery Wi-Fi / WAN links (`srtt` up to `1.69 * min_rtt`), sustaining
/// full link speed while keeping steady-state standing queues shallow (~0.35 RTT).
const PROBE_BW_CRUISE_GAIN: f64 = 1.35;
/// BBRv2-inspired ProbeBw `cwnd_gain` cycle adapted for Quinn's `1.25 * cwnd / smoothed_rtt`
/// pacer: probes up to 1.65x BDP to discover additional bandwidth promptly without 2.50x
/// multi-RTT bufferbloat, drains at 1.00x BDP (with zero ACK-aggregation headroom) so standing
/// queues flush back toward `min_rtt`, then cruises flat at 1.35x BDP.
const PROBE_BW_CWND_GAINS: [f64; 8] = [1.65, 1.00, 1.35, 1.35, 1.35, 1.35, 1.35, 1.35];
/// Floor used for BDP math on ultra-low-RTT loopback/LAN links so `cwnd` never collapses to tiny
/// values when `min_rtt` is tens of microseconds and OS scheduling / ACK batching leaves Quinn's
/// `1.25 * cwnd / smoothed_rtt` pacer starved, while having zero effect on >= 6 ms WAN links.
const MIN_EFFECTIVE_RTT: Duration = Duration::from_millis(6);
/// Floor for bandwidth sampling intervals so batched GSO/`sendmsg_x` bursts are averaged cleanly.
const MIN_BW_SAMPLE_WINDOW: Duration = Duration::from_millis(2);
/// Tolerance above `min_rtt` for raw unadjusted `now - sent` samples (absorbs QUIC peer
/// `ack_delay` without misclassifying a clean path as stale or migrated).
const MIN_RTT_REFRESH_TOLERANCE: Duration = Duration::from_millis(15);
/// Upper bound on ACK-aggregation cwnd headroom so Wi-Fi / GRO ACK bursts do not stall pacing
/// while preventing full-RTT queue bloat on high-BDP WAN links.
const MAX_ACK_AGG_BYTES: u64 = 256 * 1024;
const DEFAULT_INITIAL_WINDOW: u64 = 512 * 1024;
const MAX_CWND_BYTES: u64 = 128 * 1024 * 1024;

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

    fn shift_left(&mut self, sample: (u64, u64)) {
        self.samples.rotate_left(1);
        self.samples[2] = sample;
    }

    fn subwin_update(&mut self, round: u64, sample: (u64, u64)) {
        let dt = round.saturating_sub(self.samples[0].0);
        if dt > self.window_rounds {
            self.shift_left(sample);
            if round.saturating_sub(self.samples[0].0) > self.window_rounds {
                self.shift_left(sample);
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
    /// Minimum observed RTT, latest Quinn EWMA smoothed RTT, and timestamp of last `min_rtt` refresh.
    min_rtt: Option<Duration>,
    smoothed_rtt: Option<Duration>,
    min_rtt_stamp: Instant,
    probe_rtt_entered_at: Option<Instant>,
    probe_rtt_drained_at: Option<Instant>,
    probe_rtt_done_at: Option<Instant>,
    /// Minimum per-ACK RTT sample observed strictly for packets sent AFTER `in_flight` drained
    /// inside `Mode::ProbeRtt`, preventing pre-drain queued packets from inflating `min_rtt`.
    probe_rtt_min_rtt: Option<Duration>,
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
    probe_up_start_bw: u64,
    probe_up_start_round: u64,
    /// Delivery-rate sampling window (averaged over >= max(min_rtt, 2ms)).
    bw_window_start: Instant,
    bw_window_acked: u64,
    bw_window_max_in_flight: u64,
    bw_window_app_limited: bool,
    last_ack_time: Option<Instant>,
    /// Per-ACK-batch & per-round delivery/loss accumulators.
    batch_acked: u64,
    batch_lost: u64,
    batch_first_sent: Option<Instant>,
    round_acked: u64,
    round_lost: u64,
    round_saturated: bool,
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
            smoothed_rtt: None,
            min_rtt_stamp: now,
            probe_rtt_entered_at: None,
            probe_rtt_drained_at: None,
            probe_rtt_done_at: None,
            probe_rtt_min_rtt: None,
            round_count: 0,
            max_sent_pn: 0,
            max_acked_pn: 0,
            round_end_pn: 0,
            startup_best_bw: 0,
            startup_rounds_wo_growth: 0,
            drain_rounds: 0,
            cycle_index: 0,
            cycle_stamp: now,
            probe_up_start_bw: 0,
            probe_up_start_round: 0,
            bw_window_start: now,
            bw_window_acked: 0,
            bw_window_max_in_flight: 0,
            bw_window_app_limited: false,
            last_ack_time: None,
            batch_acked: 0,
            batch_lost: 0,
            batch_first_sent: None,
            round_acked: 0,
            round_lost: 0,
            round_saturated: false,
            clean_rounds_since_loss: 0,
            ack_agg_bytes: WindowedMax::new(BTLBW_FILTER_ROUNDS),
            ack_agg_epoch_start: now,
            ack_agg_epoch_acked: 0,
        }
    }

    #[inline]
    fn effective_rtt(&self) -> Duration {
        self.min_rtt
            .unwrap_or(Duration::from_millis(100))
            .max(MIN_EFFECTIVE_RTT)
    }

    #[inline]
    fn bdp_bytes(&self) -> u64 {
        bytes_in_duration(self.btl_bw.get(), self.effective_rtt())
    }

    #[inline]
    fn target_cwnd(&self, gain: f64) -> u64 {
        let bw = self.btl_bw.get();
        let eff_rtt = self.effective_rtt();
        let bdp = bytes_in_duration(bw, eff_rtt);
        if bdp == 0 {
            return self.config.initial_window.max(self.min_cwnd);
        }
        // Only add bounded ACK-aggregation headroom during Startup and non-draining ProbeBw
        // (`gain >= PROBE_BW_CRUISE_GAIN`); Drain and ProbeRtt must stay strictly anchored to
        // `min_rtt` with zero extra headroom so standing queues actually flush and RTT stays low.
        let agg = if self.mode == Mode::Drain
            || self.mode == Mode::ProbeRtt
            || gain < PROBE_BW_CRUISE_GAIN
        {
            0
        } else {
            self.ack_agg_bytes.get().min(bdp / 4).min(MAX_ACK_AGG_BYTES)
        };
        let mut scaled = (bdp as f64 * gain) as u64;
        // Quinn's pacer hardcodes `rate = 1.25 * cwnd / smoothed_rtt`. During `Startup`, a
        // post-quantum handshake spike can temporarily leave `smoothed_rtt` well above `min_rtt`
        // and choke initial ramp-up. Compensate ONLY in `Startup` (capped at `2 * eff_rtt`),
        // and NEVER chase queuing-induced `smoothed_rtt` in `ProbeBw` — chasing `srtt` in steady
        // state creates a positive-feedback bufferbloat loop that balloons RTT and jitter.
        if self.mode == Mode::Startup
            && let Some(srtt) = self.smoothed_rtt
            && srtt > eff_rtt
        {
            let capped_srtt = srtt.min(eff_rtt.saturating_mul(2));
            let pacer_bdp = bytes_in_duration(bw, capped_srtt);
            let pacer_needed = (pacer_bdp as f64 * 1.5) as u64;
            scaled = scaled.max(pacer_needed);
        }
        scaled
            .saturating_add(agg)
            .saturating_add(2 * self.current_mtu)
            .clamp(self.min_cwnd, MAX_CWND_BYTES)
    }

    fn update_bw_sample(
        &mut self,
        now: Instant,
        batch_first_sent: Instant,
        bytes: u64,
        in_flight_before_ack: u64,
        app_limited: bool,
    ) {
        let sample_min = self
            .min_rtt
            .unwrap_or(MIN_BW_SAMPLE_WINDOW)
            .clamp(MIN_BW_SAMPLE_WINDOW, Duration::from_millis(200));

        // Reset the sampling window across genuine idle gaps (> 2x max(srtt, min_rtt, 25ms)) so
        // quiescent pauses never dilute bottleneck bandwidth, while normal QUIC `max_ack_delay`
        // (25ms) or RTT increases on low-RTT links never discard paced ACK trains. Before resetting
        // across an idle gap, flush any accumulated window spanning `>= sample_min` up to `prev_ack`.
        let idle_base = self
            .smoothed_rtt
            .unwrap_or(sample_min)
            .max(sample_min)
            .max(Duration::from_millis(25));
        let idle_threshold = idle_base.saturating_mul(2);
        let idle_gap = match self.last_ack_time {
            Some(prev_ack) => now.saturating_duration_since(prev_ack) > idle_threshold,
            None => now.saturating_duration_since(self.bw_window_start) > idle_threshold,
        };
        if idle_gap {
            if let Some(prev_ack) = self.last_ack_time
                && self.bw_window_acked > 0
            {
                let prior_elapsed = prev_ack.saturating_duration_since(self.bw_window_start);
                if prior_elapsed >= sample_min {
                    let prior_ns = prior_elapsed.as_nanos().max(1);
                    let prior_rate =
                        ((u128::from(self.bw_window_acked) * 1_000_000_000) / prior_ns) as u64;
                    let prior_underfilled = self.bw_window_max_in_flight < self.cwnd / 2;
                    let prior_app_limited = self.bw_window_app_limited
                        || prior_underfilled
                        || self.mode == Mode::ProbeRtt;
                    if !prior_app_limited || prior_rate > self.btl_bw.get() {
                        self.btl_bw.update(self.round_count, prior_rate);
                    }
                }
            }
            self.bw_window_start = if bytes >= self.min_cwnd / 2 {
                batch_first_sent
            } else {
                now
            };
            self.bw_window_acked = 0;
            self.bw_window_max_in_flight = 0;
            self.bw_window_app_limited = false;
        }
        self.last_ack_time = Some(now);

        self.bw_window_acked = self.bw_window_acked.saturating_add(bytes);
        self.bw_window_max_in_flight = self.bw_window_max_in_flight.max(in_flight_before_ack);
        self.bw_window_app_limited |= app_limited;

        // Measure delivery rate strictly over the ACK window (`now - bw_window_start`), which
        // is guaranteed `>= sample_min` (at least 1 min_rtt). Avoid `max_sent - min_sent` across
        // the window because a single delayed or reordered packet from an earlier RTT stretches
        // `send_elapsed` to 2-3x RTT and halves `btl_bw`.
        let elapsed = now.saturating_duration_since(self.bw_window_start);
        if elapsed < sample_min {
            return;
        }

        let elapsed_ns = elapsed.as_nanos().max(1);
        let rate = ((u128::from(self.bw_window_acked) * 1_000_000_000) / elapsed_ns) as u64;

        // `quinn-proto` clears `app_limited = false` on every non-empty transmit, so small or
        // medium browsing responses look non-app-limited even when `in_flight << cwnd`. Check the
        // true peak in-flight bytes during this window against `cwnd / 2`, and treat `Mode::ProbeRtt`
        // (which intentionally caps cwnd to 0.5*BDP) as app-limited so it cannot halve `btl_bw`.
        let underfilled_pipe = self.bw_window_max_in_flight < self.cwnd / 2;
        let effectively_app_limited =
            self.bw_window_app_limited || underfilled_pipe || self.mode == Mode::ProbeRtt;
        if !effectively_app_limited || rate > self.btl_bw.get() {
            self.btl_bw.update(self.round_count, rate);
        }
        self.bw_window_start = now;
        self.bw_window_acked = 0;
        self.bw_window_max_in_flight = 0;
        self.bw_window_app_limited = false;
    }

    fn update_ack_aggregation(&mut self, now: Instant, bytes_acked: u64) {
        let bw = self.btl_bw.get();
        if bw == 0 || bytes_acked == 0 {
            return;
        }
        let elapsed = now.saturating_duration_since(self.ack_agg_epoch_start);
        let expected = bytes_in_duration(bw, elapsed);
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
        self.cycle_index = 2; // Start cruising smoothly at 1.25x after Drain/ProbeRtt.
        self.cycle_stamp = now;
        self.probe_up_start_bw = self.btl_bw.get();
        self.probe_up_start_round = self.round_count;
    }

    fn evaluate_round_loss(&mut self, in_flight: u64) {
        let total = self.round_acked.saturating_add(self.round_lost);
        if total == 0 {
            return;
        }
        let loss_rate = self.round_lost as f64 / total as f64;
        let significant_loss_bytes = self.round_lost >= 3 * self.current_mtu;
        if self.mode == Mode::Startup
            && loss_rate >= STARTUP_EXIT_LOSS_RATE
            && significant_loss_bytes
        {
            let delivered_bdp = self.bdp_bytes().max(self.min_cwnd);
            let cap = ((in_flight.max(self.cwnd) as f64) * INFLIGHT_HI_BETA) as u64;
            self.inflight_hi = Some(cap.max(delivered_bdp));
            self.clean_rounds_since_loss = 0;
            self.drain_rounds = 0;
            self.mode = Mode::Drain;
        } else if loss_rate > CONGESTION_LOSS_RATE_THRESHOLD && significant_loss_bytes {
            // Sustained congestion (> 5% loss over a full round): apply a gentle BBRv2 ceiling
            // floored at `delivered_bdp` so random WAN / ISP UDP loss never compounds `0.85^N`
            // down into a `min_cwnd` death spiral while real queue overflow still drains cleanly.
            let delivered_bdp = self.bdp_bytes().max(self.min_cwnd);
            let basis = in_flight.max(self.cwnd).max(delivered_bdp);
            let next_hi = ((basis as f64) * INFLIGHT_HI_BETA) as u64;
            self.inflight_hi = Some(
                self.inflight_hi
                    .map_or(next_hi, |prev| prev.min(next_hi))
                    .max(delivered_bdp),
            );
            self.clean_rounds_since_loss = 0;
        } else {
            self.clean_rounds_since_loss = self.clean_rounds_since_loss.saturating_add(1);
            if loss_rate <= CONGESTION_LOSS_RATE_THRESHOLD
                && self.mode == Mode::ProbeBw
                && (PROBE_BW_CWND_GAINS[self.cycle_index] > PROBE_BW_CRUISE_GAIN
                    || self.clean_rounds_since_loss >= 2)
                && let Some(hi) = self.inflight_hi
            {
                // Acceptable-loss rounds succeeded: lift `inflight_hi` promptly so speed recovers
                // cleanly after transient ISP congestion clears.
                let step = (hi / 4).max(2 * self.current_mtu);
                let raised = hi.saturating_add(step).max(self.cwnd);
                if raised >= self.target_cwnd(PROBE_BW_CWND_GAINS[0]) {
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
        sent: Instant,
        bytes: u64,
        _app_limited: bool,
        pkt_rtt: Duration,
    ) {
        self.batch_acked = self.batch_acked.saturating_add(bytes);
        self.round_acked = self.round_acked.saturating_add(bytes);
        self.batch_first_sent = Some(self.batch_first_sent.map_or(sent, |prev| prev.min(sent)));

        // Derive `min_rtt` solely from actual per-ACK `pkt_rtt` (`now - sent`), NEVER from
        // `quinn-proto`'s `rtt.min()`: on the first ACK `quinn-proto` invokes `on_ack` BEFORE
        // `RttEstimator::update`, so `rtt.min()` is still the fake `initial_rtt = 100ms` (which
        // would poison `min_rtt` on every >100ms WAN link and undo `ProbeRtt` re-seeds).
        if !pkt_rtt.is_zero() {
            if self.min_rtt.is_none_or(|prev| pkt_rtt < prev) {
                self.min_rtt = Some(pkt_rtt);
                self.min_rtt_stamp = now;
            } else if self
                .min_rtt
                .is_some_and(|prev| pkt_rtt <= prev.saturating_add(MIN_RTT_REFRESH_TOLERANCE))
            {
                self.min_rtt_stamp = now;
            }
            // Only measure drained `ProbeRtt` samples from packets sent STRICTLY AFTER
            // `in_flight` finished draining; pre-drain packets still carry standing-queue delay.
            if self.mode == Mode::ProbeRtt
                && self
                    .probe_rtt_drained_at
                    .is_some_and(|drained_at| sent >= drained_at)
            {
                self.probe_rtt_min_rtt = Some(
                    self.probe_rtt_min_rtt
                        .map_or(pkt_rtt, |prev| prev.min(pkt_rtt)),
                );
            }
        }
    }

    fn advance_mode(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        is_round_start: bool,
        round_saturated: bool,
    ) {
        match self.mode {
            Mode::Startup => {
                // Only count plateau rounds when the link was actually saturated, so sparse
                // web-browsing traffic on a persistent TUIC connection never kicks `Startup`
                // prematurely into `ProbeBw`.
                if is_round_start && !app_limited && round_saturated {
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
                // Wait up to 2 rounds for Startup's ~1.89*BDP standing queue to drain down to
                // 1.0*BDP before entering ProbeBw cruising (exiting immediately once drained).
                if in_flight <= self.target_cwnd(1.0) || self.drain_rounds >= 2 {
                    self.enter_probe_bw(now);
                }
            }
            Mode::ProbeBw => {
                let cycle_period = self.effective_rtt().max(Duration::from_millis(20));
                let is_probing_up = self.cycle_index == 0;
                // Hold the upward probe phase (`gain = 1.50`) for at least 2 full RTTs so packets
                // sent at the elevated `cwnd` are actually ACKed and measured before draining.
                let probe_elapsed = now.saturating_duration_since(self.cycle_stamp);
                let ready_to_advance = if is_probing_up {
                    probe_elapsed >= cycle_period.saturating_mul(2)
                        && self.round_count >= self.probe_up_start_round.saturating_add(2)
                } else {
                    probe_elapsed >= cycle_period
                };
                if is_probing_up
                    && self.probe_up_start_bw > 0
                    && self.btl_bw.get() as f64
                        >= self.probe_up_start_bw as f64 * STARTUP_GROWTH_TARGET
                {
                    // Probing discovered >= 25% more available bandwidth (e.g. download started
                    // after browsing or competing traffic left): re-enter `Startup` to ramp
                    // exponentially to full link rate instead of crawling across ProbeBw cycles.
                    self.mode = Mode::Startup;
                    self.startup_best_bw = self.btl_bw.get();
                    self.startup_rounds_wo_growth = 0;
                    return;
                }
                if ready_to_advance {
                    self.cycle_index = (self.cycle_index + 1) % PROBE_BW_CWND_GAINS.len();
                    self.cycle_stamp = now;
                    if self.cycle_index == 0 {
                        self.probe_up_start_bw = self.btl_bw.get();
                        self.probe_up_start_round = self.round_count;
                    }
                }
                // Enter a true draining ProbeRtt only when `min_rtt` has aged >20s AND
                // `smoothed_rtt` is persistently elevated above `min_rtt` (standing queue or
                // path migration). If `smoothed_rtt` is already near `min_rtt`, simply refresh
                // `min_rtt_stamp` so clean links suffer zero periodic stalls.
                if let Some(min_rtt) = self.min_rtt
                    && !app_limited
                    && round_saturated
                    && now.saturating_duration_since(self.min_rtt_stamp) > MIN_RTT_FILTER_WINDOW
                {
                    let elevated_rtt = self.smoothed_rtt.is_none_or(|srtt| {
                        srtt > min_rtt
                            .saturating_mul(5)
                            .checked_div(4)
                            .unwrap_or(min_rtt)
                            .saturating_add(Duration::from_millis(10))
                    });
                    if elevated_rtt {
                        self.mode = Mode::ProbeRtt;
                        self.probe_rtt_entered_at = Some(now);
                        self.probe_rtt_drained_at = None;
                        self.probe_rtt_done_at = None;
                        self.probe_rtt_min_rtt = None;
                    } else {
                        self.min_rtt_stamp = now;
                    }
                }
            }
            Mode::ProbeRtt => {
                let probe_cwnd = self.probe_rtt_cwnd();
                let srtt = self.smoothed_rtt.unwrap_or_else(|| self.effective_rtt());
                if self.probe_rtt_drained_at.is_none() {
                    let drain_wait_limit = srtt
                        .saturating_mul(2)
                        .clamp(Duration::from_millis(100), Duration::from_millis(500));
                    let timed_out_draining = self
                        .probe_rtt_entered_at
                        .is_some_and(|t| now.saturating_duration_since(t) >= drain_wait_limit);
                    if in_flight <= probe_cwnd.saturating_add(2 * self.current_mtu)
                        || timed_out_draining
                    {
                        let probe_dur = srtt.clamp(PROBE_RTT_MIN_DURATION, PROBE_RTT_MAX_DURATION);
                        self.probe_rtt_drained_at = Some(now);
                        self.probe_rtt_done_at = Some(now + probe_dur);
                        self.probe_rtt_min_rtt = None;
                    }
                }
                let probe_ready_to_exit = self.probe_rtt_done_at.is_some_and(|done| now >= done)
                    && (self.probe_rtt_min_rtt.is_some()
                        || self.probe_rtt_drained_at.is_some_and(|d| {
                            now.saturating_duration_since(d)
                                >= srtt.saturating_mul(2).max(PROBE_RTT_MAX_DURATION)
                        }));
                if probe_ready_to_exit {
                    self.probe_rtt_entered_at = None;
                    self.probe_rtt_drained_at = None;
                    self.probe_rtt_done_at = None;
                    // Only raise `min_rtt` if the genuinely drained post-drain measurement is
                    // >= 1.5x higher (real path migration such as 20ms Wi-Fi -> 120ms cellular).
                    // Never ratchet `min_rtt` upward from 15-25ms QUIC `ack_delay` or mild jitter,
                    // which would otherwise cause a runaway bufferbloat spiral.
                    if let Some(measured) = self.probe_rtt_min_rtt.take() {
                        match self.min_rtt {
                            None => self.min_rtt = Some(measured),
                            Some(prev) if measured < prev => self.min_rtt = Some(measured),
                            Some(prev)
                                if measured
                                    >= prev.saturating_mul(3).checked_div(2).unwrap_or(prev) =>
                            {
                                self.min_rtt = Some(measured);
                            }
                            Some(_) => {}
                        }
                    }
                    self.min_rtt_stamp = now;
                    self.enter_probe_bw(now);
                }
            }
        }
    }

    #[inline]
    fn probe_rtt_cwnd(&self) -> u64 {
        (self.bdp_bytes() / 2).max(4 * self.current_mtu)
    }

    fn update_cwnd(&mut self, acked: u64) {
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
                self.cwnd = self.target_cwnd(1.0).clamp(self.min_cwnd, MAX_CWND_BYTES);
            }
            Mode::ProbeBw => {
                let gain = PROBE_BW_CWND_GAINS[self.cycle_index];
                let mut target = self.target_cwnd(gain);
                if let Some(hi) = self.inflight_hi {
                    // During upward probe (gain > cruise), allow probing above `inflight_hi` so
                    // transient congestion doesn't permanently pin speed down.
                    let cap = if gain > PROBE_BW_CRUISE_GAIN {
                        hi.saturating_add(hi / 4)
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
                // Drain to 0.50 * BDP (floored at 4*MTU) so standing bottleneck queues genuinely
                // empty before sampling post-drain RTT.
                let target = self.probe_rtt_cwnd();
                self.cwnd = target.min(self.cwnd).max(4 * self.current_mtu);
            }
        }
    }
}

#[inline]
fn bytes_in_duration(bytes_per_sec: u64, dur: Duration) -> u64 {
    if bytes_per_sec == 0 {
        return 0;
    }
    ((u128::from(bytes_per_sec) * dur.as_nanos()) / 1_000_000_000) as u64
}

#[inline]
fn calc_min_cwnd(mtu: u64) -> u64 {
    (16 * mtu).max(32 * 1024)
}

impl Controller for TuicBbrController {
    fn on_sent(&mut self, _now: Instant, _bytes: u64, last_packet_number: u64) {
        self.max_sent_pn = self.max_sent_pn.max(last_packet_number);
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.smoothed_rtt = Some(rtt.get());
        let pkt_rtt = now.saturating_duration_since(sent);
        let sample_rtt = if !pkt_rtt.is_zero() {
            pkt_rtt
        } else {
            rtt.get()
        };
        self.on_ack_with_min_rtt(now, sent, bytes, app_limited, sample_rtt);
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
        let batch_first_sent = self.batch_first_sent.take();
        self.batch_acked = 0;
        self.batch_lost = 0;

        if acked == 0 && lost == 0 {
            return;
        }

        let in_flight_before_ack = in_flight.saturating_add(acked);
        if acked > 0 {
            let first = batch_first_sent.unwrap_or(now);
            self.update_bw_sample(now, first, acked, in_flight_before_ack, app_limited);
        }

        if in_flight_before_ack >= self.cwnd / 2 {
            self.round_saturated = true;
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

        let round_saturated = self.round_saturated
            || self.round_acked >= self.cwnd / 2
            || in_flight_before_ack >= self.cwnd / 2;

        let prev_mode = self.mode;
        if is_round_start {
            self.evaluate_round_loss(in_flight);
            self.round_saturated = false;
        }
        // If `evaluate_round_loss` just transitioned `Startup -> Drain` on this round boundary,
        // do not immediately count the entry round as a completed `Mode::Drain` round.
        let mode_round_start = is_round_start && self.mode == prev_mode;
        self.advance_mode(
            now,
            in_flight,
            app_limited,
            mode_round_start,
            round_saturated,
        );
        self.update_cwnd(acked);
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
            // Complete path stall / blackout: reset cleanly to min_cwnd and re-probe without
            // stale pre-blackout `btl_bw` or ACK aggregation inflating Startup cwnd.
            self.cwnd = self.min_cwnd;
            self.inflight_hi = None;
            self.mode = Mode::Startup;
            self.startup_best_bw = 0;
            self.startup_rounds_wo_growth = 0;
            self.btl_bw = WindowedMax::new(BTLBW_FILTER_ROUNDS);
            self.ack_agg_bytes = WindowedMax::new(BTLBW_FILTER_ROUNDS);
            self.ack_agg_epoch_acked = 0;
            self.ack_agg_epoch_start = now;
            self.bw_window_start = now;
            self.bw_window_acked = 0;
            self.bw_window_max_in_flight = 0;
            self.bw_window_app_limited = false;
            self.round_acked = 0;
            self.round_lost = 0;
            self.round_saturated = false;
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

    struct SimLink {
        bbr: TuicBbrController,
        rtt: Duration,
        mtu: u64,
        now: Instant,
        pn: u64,
    }

    impl SimLink {
        fn new(rtt_ms: u64) -> Self {
            let start = Instant::now();
            let mtu = 1452u16;
            Self {
                bbr: TuicBbrController::new(Arc::new(TuicBbrConfig::default()), start, mtu),
                rtt: Duration::from_millis(rtt_ms),
                mtu: u64::from(mtu),
                now: start,
                pn: 0,
            }
        }

        fn step_packets(&mut self, cap_bytes: u64, mut is_lost: impl FnMut(u64) -> bool) -> u64 {
            self.now += self.rtt;
            let sent_at = self.now - self.rtt;
            let delivered = self.bbr.window().min(cap_bytes);
            let pkts = (delivered / self.mtu).max(1);
            let (mut lost, mut acked) = (0u64, 0u64);
            for i in 0..pkts {
                self.pn += 1;
                self.bbr.on_sent(sent_at, self.mtu, self.pn);
                if is_lost(i) {
                    lost += self.mtu;
                } else {
                    acked += self.mtu;
                }
            }
            if lost > 0 {
                self.bbr.on_congestion_event(self.now, sent_at, false, lost);
            }
            self.bbr
                .on_ack_with_min_rtt(self.now, sent_at, acked, false, self.rtt);
            self.bbr
                .on_end_acks(self.now, delivered, false, Some(self.pn));
            delivered
        }

        fn step_bulk(&mut self, in_flight: u64, lost: u64, pkts: u64) {
            self.now += self.rtt;
            let sent_at = self.now - self.rtt;
            self.pn += pkts;
            self.bbr.on_sent(sent_at, in_flight, self.pn);
            if lost > 0 {
                self.bbr.on_congestion_event(self.now, sent_at, false, lost);
            }
            self.bbr
                .on_ack_with_min_rtt(self.now, sent_at, in_flight - lost, false, self.rtt);
            self.bbr
                .on_end_acks(self.now, in_flight, false, Some(self.pn));
        }
    }

    #[test]
    fn tuic_bbr_maintains_stable_high_cwnd_under_random_wan_loss() {
        // Simulate a 200 Mbps, 100 ms RTT WAN (BDP = 2.5 MiB) with 1% random packet loss over
        // 40 RTTs (4 seconds). TuicBbr must stay flat near BDP instead of collapsing on random loss.
        let mut sim = SimLink::new(100);
        for round in 0..40u64 {
            sim.step_packets(2_500_000, |i| round >= 3 && (round * 131 + i) % 100 == 0);
        }

        let bbr_final = sim.bbr.window();
        assert!(
            bbr_final >= 2_500_000,
            "TuicBbr must sustain >= BDP cwnd under 1% WAN loss (got {bbr_final} B)"
        );
    }

    #[test]
    fn tuic_bbr_backs_off_on_heavy_congestion_and_recovers_when_loss_clears() {
        let mut sim = SimLink::new(80);
        // Phase 1: 15 lossless rounds at 100 Mbps (BDP = 1 MB).
        for _ in 0..15 {
            let delivered = sim.bbr.window().min(1_000_000);
            let pkts = (delivered / sim.mtu).max(1);
            sim.step_bulk(delivered, 0, pkts);
        }
        let peak_cwnd = sim.bbr.window();
        assert!(peak_cwnd >= 1_000_000, "expected ramp-up, got {peak_cwnd}");

        // Phase 2: 4 heavy-congestion rounds (10% packet loss) -> gentle inflight_hi backoff.
        for _ in 0..4 {
            let cwnd = sim.bbr.window();
            sim.step_bulk(cwnd, cwnd / 10, 20);
        }
        let congested_cwnd = sim.bbr.window();
        assert!(
            congested_cwnd < peak_cwnd,
            "expected backoff under 10% loss: congested={congested_cwnd} >= peak={peak_cwnd}"
        );

        // Phase 3: Congestion clears (25 clean rounds) -> cwnd recovers cleanly.
        for _ in 0..25 {
            let delivered = sim.bbr.window().min(1_000_000);
            let pkts = (delivered / sim.mtu).max(1);
            sim.step_bulk(delivered, 0, pkts);
        }
        let recovered_cwnd = sim.bbr.window();
        assert!(
            recovered_cwnd >= 1_000_000,
            "expected full recovery once loss clears: recovered={recovered_cwnd}"
        );
    }

    #[test]
    fn tuic_bbr_has_no_startup_probe_rtt_collapse_on_first_ack() {
        let mut sim = SimLink::new(50);
        let initial = sim.bbr.window();
        sim.step_bulk(14520, 0, 10);

        assert!(
            sim.bbr.window() >= initial,
            "first ACK must never collapse cwnd into ProbeRtt: got {} < {}",
            sim.bbr.window(),
            initial
        );
    }

    #[test]
    fn tuic_bbr_never_decays_over_long_200_round_sustained_transfer() {
        // 300 Mbps, 100 ms RTT -> BDP = 3.75 MB/RTT, with 0.8% random WAN loss over 20 seconds.
        let mut sim = SimLink::new(100);
        let link_cap: u64 = 3_750_000;
        let mut samples_after_warmup = Vec::new();

        for round in 0..200u64 {
            let delivered =
                sim.step_packets(link_cap, |i| round >= 5 && (round * 97 + i) % 125 == 0);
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

    #[test]
    fn tuic_bbr_browsing_then_download_ramps_to_full_wan_speed() {
        // Real proxy usage: persistent TUIC connection starts with 20 small browsing/API replies
        // (12 KiB every 250 ms on a 160 ms RTT WAN, with `app_limited = false` as quinn-proto
        // reports on non-empty transmits), followed by a 200 Mbps download (BDP = 4 MB).
        let mut sim = SimLink::new(160);
        for _ in 0..20 {
            sim.now += Duration::from_millis(250);
            let sent_at = sim.now - sim.rtt;
            sim.pn += 9;
            sim.bbr.on_sent(sent_at, 12 * 1024, sim.pn);
            sim.bbr
                .on_ack_with_min_rtt(sim.now, sent_at, 12 * 1024, false, sim.rtt);
            sim.bbr.on_end_acks(sim.now, 12 * 1024, false, Some(sim.pn));
        }

        // Now start a 200 Mbps download (4 MB/RTT): must ramp quickly without stalling at min_cwnd.
        let link_cap = 4_000_000u64;
        for _ in 0..12 {
            sim.step_packets(link_cap, |_| false);
        }
        let final_cwnd = sim.bbr.window();
        assert!(
            final_cwnd >= link_cap,
            "download after browsing must ramp to >= BDP ({link_cap}), got {final_cwnd}"
        );
    }

    #[test]
    fn tuic_bbr_sustains_full_speed_under_3_5_percent_wan_loss() {
        // 150 ms RTT, 200 Mbps WAN (BDP = 3.75 MB) with 3.5% sustained random ISP UDP loss
        // (7 drops every 200 packets) over 60 RTTs. Previously this compounded 0.85^N down to
        // min_cwnd (~320 KB/s); it must now sustain full BDP.
        let mut sim = SimLink::new(150);
        let link_cap = 3_750_000u64;
        for round in 0..60u64 {
            sim.step_packets(link_cap, |i| round >= 3 && (round * 73 + i) % 200 < 7);
        }

        let final_cwnd = sim.bbr.window();
        assert!(
            final_cwnd >= link_cap,
            "TuicBbr must sustain >= BDP ({link_cap}) under 3.5% WAN loss, got {final_cwnd}"
        );
    }

    #[test]
    fn tuic_bbr_recovers_after_idle_gap_without_bw_dilution() {
        let mut sim = SimLink::new(120);
        let link_cap = 3_000_000u64;
        for _ in 0..15 {
            sim.step_packets(link_cap, |_| false);
        }
        assert!(sim.bbr.window() >= link_cap);

        // 5-second idle gap before resuming bulk download.
        sim.now += Duration::from_secs(5);
        for _ in 0..15 {
            sim.step_packets(link_cap, |_| false);
        }
        let resumed_cwnd = sim.bbr.window();
        assert!(
            resumed_cwnd >= link_cap,
            "idle gap must not dilute btl_bw or collapse cwnd: got {resumed_cwnd} < {link_cap}"
        );
    }

    #[test]
    fn tuic_bbr_preserves_bw_across_medium_browsing_bursts_after_download() {
        // After reaching 200 Mbps (BDP = 3.75 MB on 150 ms WAN), 15 rounds of medium 200 KiB
        // web-page asset loads (which exceed `min_cwnd` but are far below `cwnd / 2`) must NOT
        // overwrite `btl_bw` down to 1.3 MB/s.
        let mut sim = SimLink::new(150);
        let link_cap = 3_750_000u64;
        for _ in 0..15 {
            sim.step_packets(link_cap, |_| false);
        }
        assert!(sim.bbr.window() >= link_cap);

        for _ in 0..15 {
            sim.now += sim.rtt;
            let sent_at = sim.now - sim.rtt;
            let burst = 200 * 1024u64;
            sim.pn += 140;
            sim.bbr.on_sent(sent_at, burst, sim.pn);
            sim.bbr
                .on_ack_with_min_rtt(sim.now, sent_at, burst, false, sim.rtt);
            // Remaining `in_flight` after ACK is 0 (burst finished).
            sim.bbr.on_end_acks(sim.now, 0, false, Some(sim.pn));
        }

        let after_browsing = sim.bbr.window();
        assert!(
            after_browsing >= link_cap,
            "medium app-limited bursts must not collapse cwnd: got {after_browsing} < {link_cap}"
        );
    }

    #[test]
    fn tuic_bbr_reordered_packet_does_not_halve_bw_estimate() {
        // On a 100 ms WAN link at 200 Mbps (BDP = 2.5 MB), an occasional delayed/reordered
        // packet sent 2 RTTs earlier must NOT stretch `elapsed` to 2x RTT and halve `btl_bw`.
        let mut sim = SimLink::new(100);
        let link_cap = 2_500_000u64;
        for round in 0..30 {
            sim.now += sim.rtt;
            let sent_normal = sim.now - sim.rtt;
            let sent_delayed = sim.now - sim.rtt.saturating_mul(2);
            let delivered = sim.bbr.window().min(link_cap);
            let pkt = 1400u64;
            sim.pn += 1;
            sim.bbr.on_sent(sent_normal, delivered, sim.pn);
            // Acknowledge 1 delayed/reordered packet from 2 RTTs ago plus the normal round flight.
            if round >= 2 {
                sim.bbr
                    .on_ack_with_min_rtt(sim.now, sent_delayed, pkt, false, sim.rtt);
            }
            sim.bbr.on_ack_with_min_rtt(
                sim.now,
                sent_normal,
                delivered.saturating_sub(pkt),
                false,
                sim.rtt,
            );
            sim.bbr.on_end_acks(sim.now, 0, false, Some(sim.pn));
        }

        let final_cwnd = sim.bbr.window();
        assert!(
            final_cwnd >= link_cap,
            "reordered packet from 2 RTTs ago must not halve BBR cwnd: got {final_cwnd} (BDP={link_cap})"
        );
    }

    #[test]
    fn tuic_bbr_inflated_handshake_smoothed_rtt_does_not_choke_startup() {
        // Simulate a 25 ms link (1 Gbps => BDP = 3.125 MB) where post-quantum handshake
        // left Quinn's EWMA `smoothed_rtt` temporarily inflated at 75 ms (3x min_rtt).
        // `target_cwnd` must give Quinn's `1.25 * cwnd / smoothed_rtt` pacer enough headroom
        // to achieve > 1.25x growth per RTT and reach full link capacity.
        let mut sim = SimLink::new(25);
        let link_cap = 3_125_000u64;
        sim.bbr.smoothed_rtt = Some(Duration::from_millis(75));
        for round in 0..12 {
            // Simulate Quinn's pacer rate `1.25 * cwnd / smoothed_rtt` limiting what can be sent.
            let srtt = sim.bbr.smoothed_rtt.unwrap();
            let pacer_rate = ((u128::from(sim.bbr.window()) * 5 / 4) * 1_000_000_000
                / srtt.as_nanos().max(1)) as u64;
            let paced_per_rtt = bytes_in_duration(pacer_rate, sim.rtt).min(link_cap);
            sim.step_packets(paced_per_rtt, |_| false);
            // EWMA decay of smoothed_rtt toward 25 ms.
            let next_srtt_ns = (srtt.as_nanos() * 7 + sim.rtt.as_nanos()) / 8;
            if round >= 1 {
                sim.bbr.smoothed_rtt = Some(Duration::from_nanos(next_srtt_ns as u64));
            }
        }
        let final_cwnd = sim.bbr.window();
        assert!(
            final_cwnd >= link_cap,
            "inflated initial smoothed_rtt must not choke Startup below BDP ({link_cap}): got {final_cwnd}"
        );
    }

    #[test]
    fn tuic_bbr_probebw_cruising_does_not_chase_standing_queue_srtt() {
        // 30 ms base RTT at 400 Mbps (BDP = 1.5 MB). Reach ProbeBw cruising, then simulate
        // multi-flow standing queue raising `smoothed_rtt` to 120 ms (4x min_rtt).
        // Steady-state cruising (`gain == 1.25`) must stay tightly anchored to `min_rtt`
        // (`1.25 * BDP ..= 1.6 * BDP` including bounded ACK-aggregation headroom) instead of
        // chasing standing-queue RTT into bufferbloat.
        let mut sim = SimLink::new(30);
        let link_cap = 1_500_000u64;
        for _ in 0..15 {
            sim.step_packets(link_cap, |_| false);
        }
        sim.bbr.smoothed_rtt = Some(Duration::from_millis(120));
        // Advance to a cruising slot (`gain == 1.25`).
        sim.bbr.mode = Mode::ProbeBw;
        sim.bbr.cycle_index = 2;
        let cruising_cwnd = sim.bbr.target_cwnd(PROBE_BW_CWND_GAINS[2]);
        assert!(
            cruising_cwnd >= link_cap * 135 / 100 && cruising_cwnd <= link_cap * 17 / 10,
            "ProbeBw cruising cwnd must stay bounded around 1.35*BDP without chasing 4x srtt: got {cruising_cwnd}"
        );
    }

    #[test]
    fn tuic_bbr_keeps_steady_state_queueing_jitter_low_at_line_rate() {
        // Simulate a 200 Mbps (25 MB/s), 50 ms base RTT bottleneck link (BDP = 1.25 MB) with an
        // explicit router FIFO queue whose queueing delay feeds back into both `sample_rtt` and
        // `smoothed_rtt`. Steady-state ProbeBw must sustain >= 95% line rate while keeping both
        // average standing queue delay and peak RTT jitter tightly bounded.
        let base_rtt = Duration::from_millis(50);
        let link_bytes_per_sec: u64 = 25_000_000;
        let bdp = bytes_in_duration(link_bytes_per_sec, base_rtt);
        let mut sim = SimLink::new(50);
        let mut srtt = base_rtt;
        let mut delivered_steady = Vec::new();
        let mut queue_delays_ms = Vec::new();

        for round in 0..120u64 {
            let in_flight = sim.bbr.window();
            let queue_bytes = in_flight.saturating_sub(bdp);
            let queue_delay = Duration::from_nanos(
                ((u128::from(queue_bytes) * 1_000_000_000) / u128::from(link_bytes_per_sec)) as u64,
            );
            let sample_rtt = base_rtt + queue_delay;
            srtt = Duration::from_nanos(((srtt.as_nanos() * 7 + sample_rtt.as_nanos()) / 8) as u64);
            sim.bbr.smoothed_rtt = Some(srtt);

            let delivered = in_flight.min(bdp);
            sim.now += sample_rtt;
            let sent_at = sim.now - sample_rtt;
            let pkts = (delivered / sim.mtu).max(1);
            sim.pn += pkts;
            sim.bbr.on_sent(sent_at, in_flight, sim.pn);
            sim.bbr
                .on_ack_with_min_rtt(sim.now, sent_at, delivered, false, sample_rtt);
            sim.bbr.on_end_acks(
                sim.now,
                in_flight.saturating_sub(delivered),
                false,
                Some(sim.pn),
            );

            if round >= 25 {
                delivered_steady.push(delivered);
                queue_delays_ms.push(queue_delay.as_secs_f64() * 1000.0);
            }
        }

        let avg_delivered = delivered_steady.iter().sum::<u64>() / delivered_steady.len() as u64;
        let avg_queue_ms = queue_delays_ms.iter().sum::<f64>() / queue_delays_ms.len() as f64;
        let max_queue_ms = queue_delays_ms.iter().copied().fold(0.0_f64, f64::max);

        assert!(
            avg_delivered >= (bdp * 95) / 100,
            "steady-state throughput must remain >= 95% of link capacity: avg={avg_delivered}, bdp={bdp}"
        );
        assert!(
            avg_queue_ms <= 30.0,
            "average standing queue delay must stay low (<= 30 ms on 50 ms RTT link): got {avg_queue_ms:.1} ms"
        );
        assert!(
            max_queue_ms <= 55.0,
            "peak ProbeBw queueing jitter must stay bounded (<= 55 ms on 50 ms RTT link): got {max_queue_ms:.1} ms"
        );
    }

    #[test]
    fn tuic_bbr_long_flow_with_ack_delay_never_ratchets_min_rtt_or_jitter() {
        // Reproduces the 60-second persistent-tunnel scenario: 50 ms base RTT, 200 Mbps link,
        // 15 ms QUIC peer ack_delay, and router FIFO queueing. Even across 3x MIN_RTT_FILTER_WINDOW
        // (60 s), `min_rtt` must NEVER ratchet upward from queued/ack-delayed packets, and both
        // throughput and queueing jitter must remain stable.
        let base_rtt = Duration::from_millis(50);
        let ack_delay = Duration::from_millis(15);
        let link_bytes_per_sec: u64 = 25_000_000;
        let bdp = bytes_in_duration(link_bytes_per_sec, base_rtt);
        let mut sim = SimLink::new(50);
        let mut srtt = base_rtt + ack_delay;
        let mut delivered_steady = Vec::new();
        let mut queue_delays_ms = Vec::new();

        for round in 0..1100u64 {
            let in_flight = sim.bbr.window();
            let queue_bytes = in_flight.saturating_sub(bdp);
            let queue_delay = Duration::from_nanos(
                ((u128::from(queue_bytes) * 1_000_000_000) / u128::from(link_bytes_per_sec)) as u64,
            );
            let pkt_rtt = base_rtt + queue_delay + ack_delay;
            srtt = Duration::from_nanos(((srtt.as_nanos() * 7 + pkt_rtt.as_nanos()) / 8) as u64);
            sim.bbr.smoothed_rtt = Some(srtt);

            let delivered = in_flight.min(bdp);
            sim.now += pkt_rtt;
            let sent_at = sim.now - pkt_rtt;
            let pkts = (delivered / sim.mtu).max(1);
            sim.pn += pkts;
            sim.bbr.on_sent(sent_at, in_flight, sim.pn);
            sim.bbr
                .on_ack_with_min_rtt(sim.now, sent_at, delivered, false, pkt_rtt);
            sim.bbr.on_end_acks(
                sim.now,
                in_flight.saturating_sub(delivered),
                false,
                Some(sim.pn),
            );

            if round >= 30 {
                delivered_steady.push(delivered);
                queue_delays_ms.push(queue_delay.as_secs_f64() * 1000.0);
            }
        }

        let avg_delivered = delivered_steady.iter().sum::<u64>() / delivered_steady.len() as u64;
        let avg_queue_ms = queue_delays_ms.iter().sum::<f64>() / queue_delays_ms.len() as f64;
        let max_queue_ms = queue_delays_ms.iter().copied().fold(0.0_f64, f64::max);

        assert!(
            sim.bbr.min_rtt.is_some_and(|m| m <= base_rtt + ack_delay),
            "min_rtt must never ratchet upward from ack_delay/queueing over a 60s flow: {:?}",
            sim.bbr.min_rtt
        );
        assert!(
            avg_delivered >= (bdp * 95) / 100,
            "60s flow throughput must remain >= 95% of link capacity: avg={avg_delivered}, bdp={bdp}"
        );
        assert!(
            avg_queue_ms <= 35.0,
            "60s flow average standing queue delay must stay <= 35 ms: got {avg_queue_ms:.1} ms"
        );
        assert!(
            max_queue_ms <= 65.0,
            "60s flow peak queueing jitter must stay <= 65 ms: got {max_queue_ms:.1} ms"
        );
    }

    #[test]
    fn tuic_bbr_high_rtt_probe_rtt_reseeds_and_startup_loss_enters_drain() {
        // Trigger >= 8% loss in Startup on a round boundary while `in_flight > target_cwnd(1.0)`
        // and confirm Mode::Drain is entered and NOT bypassed on the same round boundary.
        let mut sim = SimLink::new(50);
        let link_cap = 1_000_000u64;
        for _ in 0..3 {
            sim.step_packets(link_cap, |_| false);
        }
        assert_eq!(sim.bbr.mode, Mode::Startup);
        let sent_at = sim.now;
        sim.now += sim.rtt;
        let acked = 800_000u64;
        let lost = 200_000u64; // 20% loss
        sim.pn += 100;
        sim.bbr.on_sent(sent_at, acked + lost, sim.pn);
        sim.bbr
            .on_ack_with_min_rtt(sim.now, sent_at, acked, false, sim.rtt);
        sim.bbr.on_congestion_event(sim.now, sent_at, false, lost);
        // Simulate remaining in-flight > target_cwnd(1.0) at round boundary.
        let high_in_flight = sim.bbr.target_cwnd(1.0).saturating_mul(2);
        sim.bbr
            .on_end_acks(sim.now, high_in_flight, false, Some(sim.pn));
        assert_eq!(
            sim.bbr.mode,
            Mode::Drain,
            "Startup loss exit with in_flight > BDP must stay in Mode::Drain instead of skipping straight to ProbeBw"
        );

        // Migrate from 50 ms to a 300 ms transpacific path (> 200 ms) and verify ProbeRtt waits
        // long enough to observe a post-drain ACK and re-seed `min_rtt` to 300 ms.
        sim.rtt = Duration::from_millis(300);
        let wan_bdp = bytes_in_duration(10_000_000, Duration::from_millis(300));
        for _ in 0..100 {
            sim.step_packets(wan_bdp, |_| false);
        }
        assert_eq!(
            sim.bbr.min_rtt,
            Some(Duration::from_millis(300)),
            "ProbeRtt must wait for post-drain ACK and re-seed min_rtt on >200 ms WAN paths"
        );
    }

    #[test]
    fn tuic_bbr_enters_probe_rtt_and_reseeds_min_rtt_after_path_migration() {
        // Start on a 20 ms Wi-Fi link at 100 Mbps (BDP = 250 KB), then migrate onto a 120 ms
        // cellular link at 100 Mbps (BDP = 1.5 MB). Because `on_ack` uses per-ACK `now - sent`
        // samples rather than `quinn-proto`'s non-expiring `rtt.min()`, `min_rtt_stamp` ages
        // past `MIN_RTT_FILTER_WINDOW` (20 s), enters `ProbeRtt`, and re-seeds `min_rtt` to 120 ms.
        let mut sim = SimLink::new(20);
        let link_bytes_per_sec: u64 = 12_500_000;
        let wifi_bdp = bytes_in_duration(link_bytes_per_sec, Duration::from_millis(20));
        for _ in 0..20 {
            sim.step_packets(wifi_bdp, |_| false);
        }
        assert_eq!(sim.bbr.min_rtt, Some(Duration::from_millis(20)));

        // Migrate to 120 ms RTT path and run > 20 seconds of traffic.
        sim.rtt = Duration::from_millis(120);
        let cell_bdp = bytes_in_duration(link_bytes_per_sec, Duration::from_millis(120));
        let mut saw_probe_rtt = false;
        for _ in 0..220 {
            sim.step_packets(cell_bdp, |_| false);
            if sim.bbr.mode == Mode::ProbeRtt {
                saw_probe_rtt = true;
            }
        }
        assert!(
            saw_probe_rtt,
            "TuicBbr must enter Mode::ProbeRtt after MIN_RTT_FILTER_WINDOW when RTT rises"
        );
        assert_eq!(
            sim.bbr.min_rtt,
            Some(Duration::from_millis(120)),
            "ProbeRtt must re-seed min_rtt to the new 120 ms path RTT"
        );
        assert!(
            sim.bbr.window() >= cell_bdp,
            "cwnd must recover to >= new cellular BDP ({cell_bdp}), got {}",
            sim.bbr.window()
        );
    }

    #[test]
    fn tuic_bbr_samples_btl_bw_on_low_rtt_paced_ack_trains_and_resets_on_persistent_congestion() {
        // 5 ms link with 20 ms paced ACK spacing (4x min_rtt, still < 25 ms QUIC max_ack_delay):
        // previously `idle_gap (> 1.5 * min_rtt = 7.5 ms)` cleared `bw_window_acked` on every
        // small (<64 KiB) ACK batch and starved `btl_bw` at 0.
        let mut sim = SimLink::new(5);
        let chunk = 8 * 1452u64; // 11.6 KiB < min_cwnd / 2
        for _ in 0..10 {
            let sent_at = sim.now;
            sim.pn += 1;
            sim.bbr.on_sent(sent_at, chunk, sim.pn);
            sim.now += Duration::from_millis(20);
            sim.bbr
                .on_ack_with_min_rtt(sim.now, sent_at, chunk, false, sim.rtt);
            sim.bbr.on_end_acks(sim.now, chunk, false, Some(sim.pn));
        }
        assert!(
            sim.bbr.btl_bw.get() > 0,
            "btl_bw must update on low-RTT links with normal 20 ms ACK spacing"
        );

        // Persistent congestion must clear stale btl_bw & ack_agg_bytes so Startup re-probes cleanly.
        sim.bbr
            .on_congestion_event(sim.now, sim.now, true, 3 * 1452);
        assert_eq!(sim.bbr.mode, Mode::Startup);
        assert_eq!(sim.bbr.btl_bw.get(), 0);
        assert_eq!(sim.bbr.ack_agg_bytes.get(), 0);
        assert_eq!(sim.bbr.window(), sim.bbr.min_cwnd);
    }
}
