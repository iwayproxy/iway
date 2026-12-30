use std::collections::VecDeque;
use std::time::Instant;

#[cfg(feature = "monitor")]
use serde::Deserialize;
use serde::Serialize;

pub const HISTORY_CAPACITY: usize = 900;
pub const HISTORY_10S_CAPACITY: usize = 360;
pub const HISTORY_1M_CAPACITY: usize = 1_440;
pub const HISTORY_15M_CAPACITY: usize = 672;

#[derive(Debug, Clone, Copy, Serialize)]
pub struct HistoryPoint {
    pub timestamp_secs: u64,
    pub uptime_secs: u64,
    pub active_connections: usize,
    pub active_relays: usize,
    pub active_udp_sessions: usize,
    pub tx_bps: u64,
    pub rx_bps: u64,
    pub samples: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryRange {
    FiveMin,
    FifteenMin,
    OneHour,
    SixHours,
    TwentyFourHours,
    SevenDays,
}

impl HistoryRange {
    pub fn parse(raw: Option<&str>) -> Self {
        match raw.map(str::trim) {
            Some("5m") => Self::FiveMin,
            Some("15m") => Self::FifteenMin,
            Some("1h") => Self::OneHour,
            Some("6h") => Self::SixHours,
            Some("24h") => Self::TwentyFourHours,
            Some("7d") => Self::SevenDays,
            _ => Self::OneHour,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::FiveMin => "5m",
            Self::FifteenMin => "15m",
            Self::OneHour => "1h",
            Self::SixHours => "6h",
            Self::TwentyFourHours => "24h",
            Self::SevenDays => "7d",
        }
    }

    pub fn window_secs(self) -> u64 {
        match self {
            Self::FiveMin => 300,
            Self::FifteenMin => 900,
            Self::OneHour => 3_600,
            Self::SixHours => 21_600,
            Self::TwentyFourHours => 86_400,
            Self::SevenDays => 604_800,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct HistoryPayload {
    pub range: &'static str,
    pub window_secs: u64,
    pub bucket_secs: u64,
    pub points: Vec<HistoryPoint>,
}

#[cfg(feature = "monitor")]
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct RollupBucketSnapshot {
    pub bucket_id: u64,
    pub timestamp_secs: u64,
    pub uptime_secs: u64,
    pub samples: u64,
    pub tx_bps_sum: u128,
    pub rx_bps_sum: u128,
    pub max_connections: usize,
    pub max_relays: usize,
    pub max_udp_sessions: usize,
}

#[derive(Clone, Copy)]
struct RollupBucket {
    bucket_id: u64,
    timestamp_secs: u64,
    uptime_secs: u64,
    samples: u64,
    tx_bps_sum: u128,
    rx_bps_sum: u128,
    max_connections: usize,
    max_relays: usize,
    max_udp_sessions: usize,
}

#[cfg(feature = "monitor")]
impl From<RollupBucket> for RollupBucketSnapshot {
    fn from(b: RollupBucket) -> Self {
        Self {
            bucket_id: b.bucket_id,
            timestamp_secs: b.timestamp_secs,
            uptime_secs: b.uptime_secs,
            samples: b.samples,
            tx_bps_sum: b.tx_bps_sum,
            rx_bps_sum: b.rx_bps_sum,
            max_connections: b.max_connections,
            max_relays: b.max_relays,
            max_udp_sessions: b.max_udp_sessions,
        }
    }
}

#[cfg(feature = "monitor")]
impl From<RollupBucketSnapshot> for RollupBucket {
    fn from(b: RollupBucketSnapshot) -> Self {
        Self {
            bucket_id: b.bucket_id,
            timestamp_secs: b.timestamp_secs,
            uptime_secs: b.uptime_secs,
            samples: b.samples.max(1),
            tx_bps_sum: b.tx_bps_sum,
            rx_bps_sum: b.rx_bps_sum,
            max_connections: b.max_connections,
            max_relays: b.max_relays,
            max_udp_sessions: b.max_udp_sessions,
        }
    }
}

impl RollupBucket {
    fn new(bucket_id: u64, pt: HistoryPoint) -> Self {
        Self {
            bucket_id,
            timestamp_secs: pt.timestamp_secs,
            uptime_secs: pt.uptime_secs,
            samples: 1,
            tx_bps_sum: u128::from(pt.tx_bps),
            rx_bps_sum: u128::from(pt.rx_bps),
            max_connections: pt.active_connections,
            max_relays: pt.active_relays,
            max_udp_sessions: pt.active_udp_sessions,
        }
    }

    fn merge(&mut self, pt: HistoryPoint) {
        self.merge_bucket(&Self::new(self.bucket_id, pt));
    }

    fn merge_bucket(&mut self, other: &RollupBucket) {
        self.timestamp_secs = other.timestamp_secs;
        self.uptime_secs = other.uptime_secs;
        self.samples = self.samples.saturating_add(other.samples);
        self.tx_bps_sum = self.tx_bps_sum.saturating_add(other.tx_bps_sum);
        self.rx_bps_sum = self.rx_bps_sum.saturating_add(other.rx_bps_sum);
        self.max_connections = self.max_connections.max(other.max_connections);
        self.max_relays = self.max_relays.max(other.max_relays);
        self.max_udp_sessions = self.max_udp_sessions.max(other.max_udp_sessions);
    }

    fn to_point(self) -> HistoryPoint {
        let samples = self.samples.max(1);
        let count = u128::from(samples);
        HistoryPoint {
            timestamp_secs: self.timestamp_secs,
            uptime_secs: self.uptime_secs,
            active_connections: self.max_connections,
            active_relays: self.max_relays,
            active_udp_sessions: self.max_udp_sessions,
            tx_bps: (self.tx_bps_sum / count) as u64,
            rx_bps: (self.rx_bps_sum / count) as u64,
            samples,
        }
    }
}

struct RollupRing {
    bucket_secs: u64,
    capacity: usize,
    buckets: VecDeque<RollupBucket>,
}

impl RollupRing {
    fn new(bucket_secs: u64, capacity: usize) -> Self {
        Self {
            bucket_secs: bucket_secs.max(1),
            capacity: capacity.max(1),
            buckets: VecDeque::with_capacity(capacity.min(256)),
        }
    }

    fn push(&mut self, pt: HistoryPoint) {
        let bucket_id = pt.uptime_secs / self.bucket_secs;
        if let Some(last) = self.buckets.back_mut() {
            if last.bucket_id == bucket_id {
                last.merge(pt);
                return;
            }
            if bucket_id < last.bucket_id {
                return;
            }
        }
        if self.buckets.len() == self.capacity {
            self.buckets.pop_front();
        }
        self.buckets.push_back(RollupBucket::new(bucket_id, pt));
    }

    #[cfg(feature = "monitor")]
    fn export_buckets(&self) -> Vec<RollupBucketSnapshot> {
        self.buckets.iter().copied().map(Into::into).collect()
    }

    #[cfg(feature = "monitor")]
    fn import_buckets(&mut self, incoming: Vec<RollupBucketSnapshot>) {
        if incoming.is_empty() {
            return;
        }
        let existing: Vec<RollupBucket> = self.buckets.drain(..).collect();
        for b in incoming {
            if self.buckets.len() == self.capacity {
                self.buckets.pop_front();
            }
            self.buckets.push_back(b.into());
        }
        for b in existing {
            if let Some(last) = self.buckets.back_mut()
                && last.bucket_id == b.bucket_id
            {
                last.merge_bucket(&b);
            } else if self
                .buckets
                .back()
                .is_none_or(|last| b.bucket_id > last.bucket_id)
            {
                if self.buckets.len() == self.capacity {
                    self.buckets.pop_front();
                }
                self.buckets.push_back(b);
            }
        }
    }

    fn len(&self) -> usize {
        self.buckets.len()
    }

    fn collect_window(&self, window_secs: u64, group_size: usize) -> (u64, Vec<HistoryPoint>) {
        let Some(latest) = self.buckets.back() else {
            return (self.bucket_secs, Vec::new());
        };
        let cutoff = latest.uptime_secs.saturating_sub(window_secs);
        let start = self.buckets.partition_point(|b| b.uptime_secs < cutoff);
        let count = self.buckets.len() - start;
        if group_size <= 1 || count <= 360 {
            return (
                self.bucket_secs,
                self.buckets
                    .range(start..)
                    .copied()
                    .map(RollupBucket::to_point)
                    .collect(),
            );
        }

        // Group by aligned bucket index (`bucket_id / group_size`) so bucket boundaries remain
        // deterministic as the sliding window advances and match the browser's live bucketing.
        // Weight throughput averages by exact raw sample sums to avoid partial-bucket distortion.
        let group_u64 = group_size as u64;
        let grouped_secs = self.bucket_secs.saturating_mul(group_u64);
        let mut out = Vec::with_capacity(count.div_ceil(group_size));
        let mut iter = self.buckets.range(start..).peekable();
        while let Some(&first) = iter.next() {
            let group_id = first.bucket_id / group_u64;
            let mut acc = RollupBucket {
                bucket_id: group_id,
                ..first
            };
            while let Some(&&next) = iter.peek() {
                if (next.bucket_id / group_u64) != group_id {
                    break;
                }
                acc.merge_bucket(&next);
                iter.next();
            }
            out.push(acc.to_point());
        }
        (grouped_secs, out)
    }
}

pub(super) struct HistoryState {
    rollup_1s: RollupRing,
    rollup_10s: RollupRing,
    rollup_1m: RollupRing,
    rollup_15m: RollupRing,
    last_tx: u64,
    last_rx: u64,
    last_sampled: Instant,
    last_tx_bps: u64,
    last_rx_bps: u64,
}

impl HistoryState {
    pub(super) fn new(now: Instant) -> Self {
        Self {
            rollup_1s: RollupRing::new(1, HISTORY_CAPACITY),
            rollup_10s: RollupRing::new(10, HISTORY_10S_CAPACITY),
            rollup_1m: RollupRing::new(60, HISTORY_1M_CAPACITY),
            rollup_15m: RollupRing::new(900, HISTORY_15M_CAPACITY),
            last_tx: 0,
            last_rx: 0,
            last_sampled: now,
            last_tx_bps: 0,
            last_rx_bps: 0,
        }
    }

    #[cfg(feature = "monitor")]
    pub(super) fn export_handoff(&self) -> super::handoff::HistoryHandoff {
        super::handoff::HistoryHandoff {
            rollup_1s: self.rollup_1s.export_buckets(),
            rollup_10s: self.rollup_10s.export_buckets(),
            rollup_1m: self.rollup_1m.export_buckets(),
            rollup_15m: self.rollup_15m.export_buckets(),
            last_tx_bps: self.last_tx_bps,
            last_rx_bps: self.last_rx_bps,
        }
    }

    #[cfg(feature = "monitor")]
    pub(super) fn import_handoff(
        &mut self,
        handoff: super::handoff::HistoryHandoff,
        post_import_total_tx: u64,
        post_import_total_rx: u64,
    ) {
        self.rollup_1s.import_buckets(handoff.rollup_1s);
        self.rollup_10s.import_buckets(handoff.rollup_10s);
        self.rollup_1m.import_buckets(handoff.rollup_1m);
        self.rollup_15m.import_buckets(handoff.rollup_15m);
        // Anchor baseline totals to post-import counters so the next sample computes real
        // incremental throughput rather than a fake spike equal to historical lifetime bytes.
        self.last_tx = post_import_total_tx;
        self.last_rx = post_import_total_rx;
        self.last_tx_bps = handoff.last_tx_bps;
        self.last_rx_bps = handoff.last_rx_bps;
        self.last_sampled = Instant::now();
    }

    pub(super) fn points_vec(&self) -> Vec<HistoryPoint> {
        self.rollup_1s
            .buckets
            .iter()
            .copied()
            .map(RollupBucket::to_point)
            .collect()
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn record_sample(
        &mut self,
        now: Instant,
        timestamp_secs: u64,
        uptime_secs: u64,
        total_tx: u64,
        total_rx: u64,
        active_connections: usize,
        active_relays: usize,
        active_udp_sessions: usize,
    ) -> (u64, u64) {
        let elapsed = now
            .saturating_duration_since(self.last_sampled)
            .as_secs_f64();
        let (tx_bps, rx_bps) = if elapsed > 0.05 {
            let tx_rate = (total_tx.saturating_sub(self.last_tx) as f64 / elapsed).round() as u64;
            let rx_rate = (total_rx.saturating_sub(self.last_rx) as f64 / elapsed).round() as u64;
            self.last_tx = total_tx;
            self.last_rx = total_rx;
            self.last_sampled = now;
            self.last_tx_bps = tx_rate;
            self.last_rx_bps = rx_rate;
            (tx_rate, rx_rate)
        } else {
            (self.last_tx_bps, self.last_rx_bps)
        };

        self.record_point(HistoryPoint {
            timestamp_secs,
            uptime_secs,
            active_connections,
            active_relays,
            active_udp_sessions,
            tx_bps,
            rx_bps,
            samples: 1,
        });
        (tx_bps, rx_bps)
    }

    fn record_point(&mut self, pt: HistoryPoint) {
        self.rollup_1s.push(pt);
        self.rollup_10s.push(pt);
        self.rollup_1m.push(pt);
        self.rollup_15m.push(pt);
    }

    fn collect_raw_window(&self, window_secs: u64) -> Vec<HistoryPoint> {
        self.rollup_1s.collect_window(window_secs, 1).1
    }

    fn select_short_or_10s(&self, window_secs: u64) -> (u64, Vec<HistoryPoint>) {
        if self.rollup_10s.len() < 12 && self.rollup_1s.len() >= self.rollup_10s.len() {
            (1, self.collect_raw_window(window_secs))
        } else {
            self.rollup_10s.collect_window(window_secs, 1)
        }
    }

    pub(super) fn select_range(&self, range: HistoryRange) -> HistoryPayload {
        let window_secs = range.window_secs();
        let (bucket_secs, points) = match range {
            HistoryRange::FiveMin | HistoryRange::FifteenMin => {
                (1, self.collect_raw_window(window_secs))
            }
            HistoryRange::OneHour => self.select_short_or_10s(window_secs),
            HistoryRange::SixHours | HistoryRange::TwentyFourHours => {
                if self.rollup_1m.len() < 12 {
                    self.select_short_or_10s(window_secs)
                } else {
                    let group = if range == HistoryRange::TwentyFourHours {
                        4
                    } else {
                        1
                    };
                    self.rollup_1m.collect_window(window_secs, group)
                }
            }
            HistoryRange::SevenDays => {
                if self.rollup_15m.len() >= 12 {
                    self.rollup_15m.collect_window(window_secs, 2)
                } else if self.rollup_1m.len() >= 12 {
                    self.rollup_1m.collect_window(window_secs, 4)
                } else {
                    self.select_short_or_10s(window_secs)
                }
            }
        };

        HistoryPayload {
            range: range.as_str(),
            window_secs,
            bucket_secs,
            points,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE_TS: u64 = 1_700_000_000;

    fn make_point(
        uptime_secs: u64,
        conns: usize,
        relays: usize,
        udp: usize,
        tx: u64,
        rx: u64,
    ) -> HistoryPoint {
        HistoryPoint {
            timestamp_secs: BASE_TS + uptime_secs,
            uptime_secs,
            active_connections: conns,
            active_relays: relays,
            active_udp_sessions: udp,
            tx_bps: tx,
            rx_bps: rx,
            samples: 1,
        }
    }

    #[test]
    fn history_ring_buffer_caps_at_capacity() {
        let mut history = HistoryState::new(Instant::now());
        for i in 0..(HISTORY_CAPACITY + 25) as u64 {
            history.record_point(make_point(i, 0, 0, 0, 0, 0));
        }
        assert_eq!(history.points_vec().len(), HISTORY_CAPACITY);
    }

    #[test]
    fn tiered_history_aggregates_and_serves_long_ranges() {
        let mut h = HistoryState::new(Instant::now());
        // Simulate 8 hours (28_800s) sampled every 10 seconds (2,880 samples).
        for i in 0..=2_880u64 {
            h.record_point(make_point(
                i * 10,
                (i % 20) as usize,
                (i % 30) as usize,
                (i % 5) as usize,
                1_000 + (i % 500),
                2_000 + (i % 700),
            ));
        }

        let r5m = h.select_range(HistoryRange::FiveMin);
        assert_eq!(r5m.range, "5m");
        assert_eq!(r5m.bucket_secs, 1);
        assert_eq!(r5m.points.len(), 31); // 0..=300s at 10s step

        let r1h = h.select_range(HistoryRange::OneHour);
        assert_eq!(r1h.range, "1h");
        assert_eq!(r1h.bucket_secs, 10);
        assert_eq!(r1h.points.len(), HISTORY_10S_CAPACITY);

        let r6h = h.select_range(HistoryRange::SixHours);
        assert_eq!(r6h.range, "6h");
        assert_eq!(r6h.bucket_secs, 60);
        assert_eq!(r6h.points.len(), 361); // 360m inclusive window

        let r24h = h.select_range(HistoryRange::TwentyFourHours);
        assert_eq!(r24h.range, "24h");
        assert_eq!(r24h.bucket_secs, 240);
        assert!(r24h.points.len() <= 360);
        assert!(r24h.points.len() >= 100);

        let r7d = h.select_range(HistoryRange::SevenDays);
        assert_eq!(r7d.range, "7d");
        assert_eq!(r7d.bucket_secs, 900);
        assert_eq!(r7d.points.len(), 33); // 8h = 32 intervals + bucket 0
    }

    #[test]
    fn rollup_grouping_aligns_buckets_and_weights_partial_buckets_by_samples() {
        let mut h = HistoryState::new(Instant::now());
        // Buckets 364 and 365 share aligned 4m group `364 / 4 = 91`: 10 samples at tx=100
        // plus 1 sample at tx=1_200 must produce exact sample-weighted tx_bps = 200.
        for minute in 0..364u64 {
            for s in 0..10u64 {
                h.record_point(make_point(minute * 60 + s, 1, 1, 0, 100, 50));
            }
        }
        for s in 0..10u64 {
            h.record_point(make_point(364 * 60 + s, 2, 2, 0, 100, 50));
        }
        h.record_point(make_point(365 * 60, 3, 4, 1, 1_200, 50));

        let r24h = h.select_range(HistoryRange::TwentyFourHours);
        assert_eq!(r24h.bucket_secs, 240);
        let last = r24h.points.last().unwrap();
        assert_eq!(last.uptime_secs / r24h.bucket_secs, 91);
        assert_eq!(last.samples, 11);
        assert_eq!(last.tx_bps, 200);
        assert_eq!(last.active_connections, 3);
        assert_eq!(last.active_relays, 4);
        for pair in r24h.points.windows(2) {
            assert!(
                pair[0].uptime_secs / r24h.bucket_secs < pair[1].uptime_secs / r24h.bucket_secs
            );
        }
    }
}
