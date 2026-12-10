use std::collections::VecDeque;
use std::time::Instant;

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
        self.timestamp_secs = pt.timestamp_secs;
        self.uptime_secs = pt.uptime_secs;
        self.samples = self.samples.saturating_add(1);
        self.tx_bps_sum = self.tx_bps_sum.saturating_add(u128::from(pt.tx_bps));
        self.rx_bps_sum = self.rx_bps_sum.saturating_add(u128::from(pt.rx_bps));
        self.max_connections = self.max_connections.max(pt.active_connections);
        self.max_relays = self.max_relays.max(pt.active_relays);
        self.max_udp_sessions = self.max_udp_sessions.max(pt.active_udp_sessions);
    }

    fn to_point(&self) -> HistoryPoint {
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
        if let Some(last) = self.buckets.back_mut()
            && last.bucket_id == bucket_id
        {
            last.merge(pt);
            return;
        }
        if self.buckets.len() == self.capacity {
            self.buckets.pop_front();
        }
        self.buckets.push_back(RollupBucket::new(bucket_id, pt));
    }

    fn len(&self) -> usize {
        self.buckets.len()
    }

    fn collect_window(&self, window_secs: u64, group_size: usize) -> (u64, Vec<HistoryPoint>) {
        let Some(latest) = self.buckets.back() else {
            return (self.bucket_secs, Vec::new());
        };
        let cutoff = latest.uptime_secs.saturating_sub(window_secs);
        let filtered: Vec<&RollupBucket> = self
            .buckets
            .iter()
            .filter(|b| b.uptime_secs >= cutoff)
            .collect();
        if group_size <= 1 || filtered.len() <= 360 {
            return (
                self.bucket_secs,
                filtered.into_iter().map(RollupBucket::to_point).collect(),
            );
        }

        // Group by aligned bucket index (`bucket_id / group_size`) so bucket boundaries remain
        // deterministic as the sliding window advances and match the browser's live bucketing.
        // Weight throughput averages by exact raw sample sums to avoid partial-bucket distortion.
        let group_u64 = group_size as u64;
        let grouped_secs = self.bucket_secs.saturating_mul(group_u64);
        let mut out = Vec::with_capacity(filtered.len().div_ceil(group_size));
        let mut i = 0;
        while i < filtered.len() {
            let group_id = filtered[i].bucket_id / group_u64;
            let mut last = filtered[i];
            let mut samples: u64 = 0;
            let mut tx_sum: u128 = 0;
            let mut rx_sum: u128 = 0;
            let mut max_connections = 0usize;
            let mut max_relays = 0usize;
            let mut max_udp_sessions = 0usize;
            while i < filtered.len() && (filtered[i].bucket_id / group_u64) == group_id {
                let b = filtered[i];
                last = b;
                samples = samples.saturating_add(b.samples);
                tx_sum = tx_sum.saturating_add(b.tx_bps_sum);
                rx_sum = rx_sum.saturating_add(b.rx_bps_sum);
                max_connections = max_connections.max(b.max_connections);
                max_relays = max_relays.max(b.max_relays);
                max_udp_sessions = max_udp_sessions.max(b.max_udp_sessions);
                i += 1;
            }
            let samples = samples.max(1);
            let denom = u128::from(samples);
            out.push(HistoryPoint {
                timestamp_secs: last.timestamp_secs,
                uptime_secs: last.uptime_secs,
                active_connections: max_connections,
                active_relays: max_relays,
                active_udp_sessions: max_udp_sessions,
                tx_bps: (tx_sum / denom) as u64,
                rx_bps: (rx_sum / denom) as u64,
                samples,
            });
        }
        (grouped_secs, out)
    }
}

pub(super) struct HistoryState {
    pub(super) points: VecDeque<HistoryPoint>,
    rollup_1s: RollupRing,
    rollup_10s: RollupRing,
    rollup_1m: RollupRing,
    rollup_15m: RollupRing,
    pub(super) last_tx: u64,
    pub(super) last_rx: u64,
    pub(super) last_sampled: Instant,
    pub(super) last_tx_bps: u64,
    pub(super) last_rx_bps: u64,
}

impl HistoryState {
    pub(super) fn new(now: Instant) -> Self {
        Self {
            points: VecDeque::with_capacity(HISTORY_CAPACITY),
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

    pub(super) fn record_point(&mut self, pt: HistoryPoint) {
        if self.points.len() == HISTORY_CAPACITY {
            self.points.pop_front();
        }
        self.points.push_back(pt);
        self.rollup_1s.push(pt);
        self.rollup_10s.push(pt);
        self.rollup_1m.push(pt);
        self.rollup_15m.push(pt);
    }

    fn collect_raw_window(&self, window_secs: u64) -> Vec<HistoryPoint> {
        if self.rollup_1s.len() >= 2 {
            return self.rollup_1s.collect_window(window_secs, 1).1;
        }
        let Some(latest) = self.points.back() else {
            return Vec::new();
        };
        let cutoff = latest.uptime_secs.saturating_sub(window_secs);
        self.points
            .iter()
            .copied()
            .filter(|p| p.uptime_secs >= cutoff)
            .collect()
    }

    fn select_short_or_10s(&self, window_secs: u64) -> (u64, Vec<HistoryPoint>) {
        if self.rollup_10s.len() < 12 && self.rollup_1s.len() > self.rollup_10s.len() {
            (1, self.collect_raw_window(window_secs))
        } else {
            self.rollup_10s.collect_window(window_secs, 1)
        }
    }

    fn select_1m_grouped(&self, window_secs: u64, allow_group: bool) -> (u64, Vec<HistoryPoint>) {
        let group = if allow_group { 4 } else { 1 };
        self.rollup_1m.collect_window(window_secs, group)
    }

    pub(super) fn select_range(&self, range: HistoryRange) -> HistoryPayload {
        let window_secs = range.window_secs();
        let (bucket_secs, points) = match range {
            HistoryRange::FiveMin | HistoryRange::FifteenMin => {
                (1, self.collect_raw_window(window_secs))
            }
            HistoryRange::OneHour => self.select_short_or_10s(window_secs),
            HistoryRange::SixHours => {
                if self.rollup_1m.len() < 12 {
                    self.select_short_or_10s(window_secs)
                } else {
                    self.select_1m_grouped(window_secs, false)
                }
            }
            HistoryRange::TwentyFourHours => {
                if self.rollup_1m.len() < 12 {
                    self.select_short_or_10s(window_secs)
                } else {
                    self.select_1m_grouped(window_secs, true)
                }
            }
            HistoryRange::SevenDays => {
                if self.rollup_15m.len() >= 12 {
                    self.rollup_15m.collect_window(window_secs, 2)
                } else if self.rollup_1m.len() >= 12 {
                    self.select_1m_grouped(window_secs, true)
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
