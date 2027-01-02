use std::net::SocketAddr;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TransportKind {
    Quic,
    Tcp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AddressFamily {
    V4,
    V6,
}

impl AddressFamily {
    pub fn from_addr(addr: SocketAddr) -> Self {
        match addr {
            SocketAddr::V4(_) => Self::V4,
            SocketAddr::V6(_) => Self::V6,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PathIdentity {
    pub transport: TransportKind,
    pub family: AddressFamily,
    pub local_addr: Option<SocketAddr>,
    pub remote_addr: SocketAddr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PathState {
    Probing,
    Healthy,
    Degraded,
    Down,
}

/// Minimum assumed effective rate (64 KiB/s) to prevent division by zero on cold/throttled paths.
pub const MIN_EFFECTIVE_RATE_BPS: f64 = 64.0 * 1024.0;
/// Initial optimistic probe rate (25 MiB/s = 200 Mbit/s) so fast links don't stall on cold start.
pub const INITIAL_RATE_BPS: f64 = 25.0 * 1024.0 * 1024.0;
/// Upper sanity cap (10 GiB/s = 80 Gbit/s) so multi-lane high-speed links are not artificially clamped.
pub const MAX_EFFECTIVE_RATE_BPS: f64 = 10.0 * 1024.0 * 1024.0 * 1024.0;
pub const PROBE_FAILURES_FOR_DOWN: u32 = 3;
/// Expire measured congestion bandwidth after 3 minutes of inactivity so recovered paths are not permanently penalized.
pub const BANDWIDTH_MEASUREMENT_TTL: Duration = Duration::from_secs(180);

#[derive(Debug, Clone)]
pub struct PathStats {
    pub(crate) standby: bool,
    pub path_id: u64,
    pub identity: PathIdentity,
    pub state: PathState,
    pub max_inner_payload: usize,
    pub srtt_us: f64,
    pub min_rtt_us: f64,
    pub(crate) has_rtt_sample: bool,
    pub probe_ok_count: u32,
    pub topo_rtt_us: f64,
    pub topo_jitter_us: f64,
    pub topo_loss_rate: f64,
    pub bandwidth_measured: bool,
    pub bandwidth_measured_at: Option<Instant>,
    pub rtt_var_us: f64,
    pub effective_rate_bps: f64,
    pub loss_rate: f64,
    pub reserved_until: Instant,
    pub writable_at: Instant,
    pub last_probe_ok: Instant,
    pub last_rx_at: Instant,
    pub down_since: Option<Instant>,
    pub last_delivery_report: Option<Instant>,
    pub last_congestion_at: Option<Instant>,
    pub consecutive_probe_failures: u32,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub tx_bytes_at_last_report: u64,
    pub tx_packets_at_last_report: u64,
    pub backpressure_events: u64,
    pub recent_backpressure: bool,
    pub(crate) pacing_gain: f64,
    pub(crate) queue_until: Instant,
    pub(crate) recent_queued_bytes: usize,
    pub(crate) queue_sample_bytes: u64,
    pub(crate) last_queue_probe: Option<Instant>,
    queue_saturated: bool,
    pub(crate) tcp_gso: bool,
    pub(crate) tcp_gso_v6: bool,
    pub(crate) fast_tcp_tx_until: Option<Instant>,
    pub(crate) fast_tcp_rx_until: Option<Instant>,
    pub(crate) restart_until: Instant,
    drain_sample: Option<(Instant, u64, usize)>,
    slow_window: bool,
    pub(crate) shared_underlay: bool,
    /// Last power state (`CAP_PEER_IDLE`) this peer advertised on *this* path.
    pub(crate) peer_idle: bool,
}

impl PathStats {
    pub fn new(
        path_id: u64,
        identity: PathIdentity,
        max_inner_payload: usize,
        now: Instant,
    ) -> Self {
        Self {
            path_id,
            identity,
            standby: false,
            state: PathState::Probing,
            max_inner_payload,
            srtt_us: 10_000.0,
            min_rtt_us: 10_000.0,
            has_rtt_sample: false,
            probe_ok_count: 0,
            topo_rtt_us: 0.,
            topo_jitter_us: 0.,
            topo_loss_rate: 0.,
            bandwidth_measured: false,
            bandwidth_measured_at: None,
            rtt_var_us: 2_000.0,
            effective_rate_bps: INITIAL_RATE_BPS,
            loss_rate: 0.0,
            reserved_until: now,
            writable_at: now,
            last_probe_ok: now,
            last_rx_at: now,
            down_since: None,
            last_delivery_report: None,
            last_congestion_at: None,
            consecutive_probe_failures: 0,
            tx_bytes: 0,
            rx_bytes: 0,
            tx_packets: 0,
            rx_packets: 0,
            tx_bytes_at_last_report: 0,
            tx_packets_at_last_report: 0,
            backpressure_events: 0,
            recent_backpressure: false,
            pacing_gain: 1.,
            queue_until: now,
            recent_queued_bytes: 0,
            queue_sample_bytes: 0,
            last_queue_probe: None,
            queue_saturated: false,
            tcp_gso: false,
            tcp_gso_v6: false,
            fast_tcp_tx_until: None,
            fast_tcp_rx_until: None,
            restart_until: now,
            drain_sample: None,
            slow_window: false,
            shared_underlay: false,
            peer_idle: false,
        }
    }

    pub(crate) fn same_underlay(&self, other: &Self) -> bool {
        self.identity.remote_addr.ip() == other.identity.remote_addr.ip()
            && self.identity.local_addr.map(|a| a.ip()) == other.identity.local_addr.map(|a| a.ip())
    }

    pub(crate) fn shares_weak_link(&self, other: &Self) -> bool {
        self.same_underlay(other)
            && (self.srtt_us.max(other.srtt_us) > 35_000.
                || self.rtt_var_us.max(other.rtt_var_us) > 10_000.
                || self.loss_rate.max(other.loss_rate) > 0.01
                || (self.srtt_us - other.srtt_us).abs() > 20_000.)
    }

    pub(crate) fn queue_saturated(&self, now: Instant) -> bool {
        self.queue_saturated && self.writable_at > now
    }

    pub(crate) fn low_latency(&self) -> bool {
        !self.shared_underlay && self.min_rtt_us < 1_000. && self.srtt_us < 35_000.
    }

    /// Clean low-latency underlay suitable for fast-TCP GSO pinning, pure-ACK affinity, and burst
    /// coalescing — including single-NIC `shared_underlay` peers whose link is verified healthy
    /// and jitter-free (always false on weak-net / lossy / bufferbloated shared underlays).
    #[inline]
    pub(crate) fn clean_low_latency(&self) -> bool {
        (self.low_latency() || self.gso_underlay_eligible())
            && self.min_rtt_us < 1_000.
            && self.srtt_us < 35_000.
    }

    #[inline]
    pub(crate) fn gso_underlay_eligible(&self) -> bool {
        !self.shared_underlay
            || (self.state == PathState::Healthy
                && self.srtt_us < 10_000.
                && self.rtt_var_us < 5_000.
                && self.loss_rate < 0.005
                && self.consecutive_probe_failures == 0)
    }

    pub(crate) fn include_inflight(&self) -> bool {
        cfg!(target_os = "linux")
            && self.identity.transport == TransportKind::Tcp
            && self.clean_low_latency()
    }

    pub(crate) fn observe_tcp_drain(&mut self, queued: usize, now: Instant) {
        if !self.include_inflight() {
            return;
        }
        let interval = if now < self.restart_until { 4 } else { 8 };
        if self
            .drain_sample
            .is_some_and(|(at, _, _)| now.duration_since(at) < Duration::from_millis(interval))
        {
            return;
        }
        let Some((at, bytes, previous)) = self.drain_sample.replace((now, self.tx_bytes, queued))
        else {
            return;
        };
        let dt = now.duration_since(at);
        if dt > Duration::from_millis(32) || previous < 32 * 1024 {
            return;
        }
        let sent = self.tx_bytes.saturating_sub(bytes);
        let drained = (sent + previous as u64).saturating_sub(queued as u64);
        let rate = drained as f64 / dt.as_secs_f64();
        if queued >= 96 * 1024
            && self.effective_rate_bps > 32_000_000.
            && rate < self.effective_rate_bps * 0.25
        {
            self.effective_rate_bps = rate
                .max(self.effective_rate_bps * 0.05)
                .max(MIN_EFFECTIVE_RATE_BPS);
            self.last_congestion_at = Some(now);
        } else if queued < previous / 2 && rate > self.effective_rate_bps * 2. && sent > 64 * 1024 {
            self.effective_rate_bps = rate.min(MAX_EFFECTIVE_RATE_BPS);
        }
    }

    pub(crate) fn observe_queue(&mut self, queued: usize, congested: bool, now: Instant) {
        self.queue_sample_bytes = self.tx_bytes;
        self.queue_saturated = congested;
        self.recent_queued_bytes = self.recent_queued_bytes.max(queued);
        let delay = Duration::from_secs_f64(
            queued as f64 / self.effective_rate_bps.max(MIN_EFFECTIVE_RATE_BPS),
        );
        let horizon = now + delay;
        self.queue_until = horizon;
        self.reserved_until = if self.include_inflight() {
            horizon
        } else {
            let budget = if self.low_latency() && self.effective_rate_bps < 32_000_000. {
                32
            } else {
                6
            };
            self.reserved_until
                .min(now + Duration::from_millis(budget))
                .max(horizon)
        };
        if delay >= Duration::from_millis(15) {
            self.recent_backpressure = true;
        }
        if congested {
            self.writable_at = self.writable_at.max(horizon + Duration::from_millis(2));
            self.recent_backpressure = true;
        }
    }

    pub(crate) fn observe_quic(
        &mut self,
        prev: mesh_transport::QuicPathStats,
        sample: mesh_transport::QuicPathStats,
    ) {
        let sent = sample.sent_packets.saturating_sub(prev.sent_packets);
        let lost = sample.lost_packets.saturating_sub(prev.lost_packets);
        if sent == 0 && lost == 0 {
            return;
        }
        self.update_rtt(sample.rtt);
        let loss = lost as f64 / sent.max(lost).max(32) as f64;
        self.update_loss(loss);
        if loss > 0.015 {
            self.recent_backpressure = true;
        }
    }

    fn update_rtt(&mut self, rtt: Duration) {
        let sample_us = (rtt.as_secs_f64() * 1_000_000.0).max(50.0);
        if !self.has_rtt_sample {
            self.has_rtt_sample = true;
            self.topo_rtt_us = sample_us;
            self.srtt_us = sample_us;
            self.min_rtt_us = sample_us;
            self.rtt_var_us = sample_us * 0.25;
            self.topo_jitter_us = self.rtt_var_us;
            if self.state == PathState::Probing {
                self.state = PathState::Healthy;
            }
        } else {
            self.topo_rtt_us = 0.9 * self.topo_rtt_us + 0.1 * sample_us;
            if sample_us < self.min_rtt_us {
                self.min_rtt_us = sample_us;
            }
            let err = (sample_us - self.srtt_us).abs();
            self.rtt_var_us = 0.75 * self.rtt_var_us + 0.25 * err;
            self.topo_jitter_us = 0.95 * self.topo_jitter_us + 0.05 * self.rtt_var_us;
            self.srtt_us = 0.875 * self.srtt_us + 0.125 * sample_us;
        }
    }

    pub fn record_probe_rtt(&mut self, rtt: Duration, now: Instant) {
        self.update_rtt(rtt);
        self.probe_ok_count = self.probe_ok_count.saturating_add(1);
        self.consecutive_probe_failures = 0;
        self.last_probe_ok = now;
        self.last_rx_at = now;
        if self.state == PathState::Degraded && self.loss_rate < 0.04 {
            self.state = PathState::Healthy;
        }
    }

    pub fn probe_timeout(&self) -> Duration {
        Duration::from_micros((6.0 * self.srtt_us).clamp(4_000_000., 10_000_000.) as u64)
    }

    pub fn record_rx(&mut self, now: Instant) {
        self.last_rx_at = now;
        self.consecutive_probe_failures = 0;
    }

    pub fn record_probe_failure(&mut self) {
        self.record_probe_failure_at(Instant::now());
    }

    pub fn record_probe_failure_at(&mut self, now: Instant) {
        self.consecutive_probe_failures = self.consecutive_probe_failures.saturating_add(1);
        if self.consecutive_probe_failures >= PROBE_FAILURES_FOR_DOWN
            && now.saturating_duration_since(self.last_rx_at) >= Duration::from_secs(30)
        {
            self.mark_down_at(now);
        } else if self.consecutive_probe_failures >= 2 && self.state == PathState::Healthy {
            self.state = PathState::Degraded;
        }
    }

    pub fn mark_down(&mut self) {
        self.mark_down_at(Instant::now());
    }

    pub fn mark_down_at(&mut self, now: Instant) {
        self.state = PathState::Down;
        self.probe_ok_count = 0;
        self.bandwidth_measured = false;
        self.bandwidth_measured_at = None;
        self.down_since.get_or_insert(now);
    }

    pub fn record_backpressure(&mut self, backoff: Duration, now: Instant) {
        self.backpressure_events += 1;
        self.bandwidth_measured = true;
        self.bandwidth_measured_at = Some(now);
        self.recent_backpressure = true;
        self.last_congestion_at = Some(now);
        self.effective_rate_bps = (self.effective_rate_bps * 0.85).max(MIN_EFFECTIVE_RATE_BPS);
        let next = now + backoff;
        if next > self.writable_at {
            self.writable_at = next;
        }
    }

    fn update_loss(&mut self, sample_loss: f64) {
        self.topo_loss_rate = 0.9 * self.topo_loss_rate + 0.1 * sample_loss;
        self.loss_rate = 0.6 * self.loss_rate + 0.4 * sample_loss;
        if self.loss_rate >= 0.12 && self.state == PathState::Healthy {
            self.state = PathState::Degraded;
        } else if self.loss_rate < 0.04
            && self.state == PathState::Degraded
            && self.consecutive_probe_failures == 0
        {
            self.state = PathState::Healthy;
        }
    }

    /// Update effective rate and loss rate from receiver-reported `delivered_bytes`.
    /// Key invariants:
    /// 1. Never lower `effective_rate_bps` just because offered load was low (no congestion).
    /// 2. Immediately snap down to delivered goodput on real loss/backpressure/queueing delay.
    /// 3. Anti-oscillation cooldown (600 ms) after congestion prevents overdriving shaped QUIC links.
    pub fn apply_delivery_report(
        &mut self,
        window_us: u64,
        delivered_bytes: u64,
        delivered_packets: u64,
        reported_lost_packets: u64,
        now: Instant,
    ) {
        let offered = self.tx_bytes.saturating_sub(self.tx_bytes_at_last_report);
        self.tx_bytes_at_last_report = self.tx_bytes;
        self.tx_packets_at_last_report = self.tx_packets;
        let sample_loss = reported_lost_packets as f64
            / (delivered_packets
                .saturating_add(reported_lost_packets)
                .max(1) as f64);
        if self.identity.transport != TransportKind::Quic || reported_lost_packets > 0 {
            self.update_loss(sample_loss);
        }

        let idle_tail = now.saturating_duration_since(self.reserved_until.max(self.queue_until))
            > Duration::from_micros(window_us / 8);
        let was_slow = std::mem::take(&mut self.slow_window);
        if window_us > 0 && delivered_bytes > 0 && !idle_tail {
            let measured_bps = (delivered_bytes as f64) / (window_us as f64 / 1_000_000.0);
            let clamped = measured_bps.clamp(MIN_EFFECTIVE_RATE_BPS, MAX_EFFECTIVE_RATE_BPS);
            let rtt_bloated = self.srtt_us > self.min_rtt_us * 3.0 + 4_000.0;
            self.slow_window = self.include_inflight()
                && self.recent_queued_bytes >= 64 * 1024
                && clamped < self.effective_rate_bps * 0.25;
            let quic_backlog = self.identity.transport == TransportKind::Quic
                && self.low_latency()
                && rtt_bloated
                && offered >= delivered_bytes.saturating_sub(delivered_bytes / 4)
                && clamped >= self.effective_rate_bps * 0.25
                && delivered_packets >= 32
                && clamped < self.effective_rate_bps * 0.75;
            self.slow_window |= quic_backlog;
            let transition = self.include_inflight()
                && was_slow
                && self.slow_window
                && self.recent_queued_bytes >= 128 * 1024
                && self.effective_rate_bps > 32_000_000.;
            let queued = (was_slow && self.slow_window)
                || self.recent_queued_bytes >= 256 * 1024
                || (self.recent_queued_bytes >= 64 * 1024
                    && self.srtt_us > self.min_rtt_us * 1.5 + 1_000.0);
            let app_limited = self.identity.transport == TransportKind::Quic
                && !(was_slow && quic_backlog)
                && self.low_latency()
                && self.effective_rate_bps < 32_000_000.
                && offered <= delivered_bytes.saturating_add(delivered_bytes / 8)
                && !self.recent_backpressure
                && self.loss_rate < 0.01;
            let stale = !app_limited
                && (delivered_packets >= 32 || delivered_bytes >= 64 * 1024)
                && (queued
                    || (rtt_bloated
                        && (!self.low_latency()
                            || self.identity.transport == TransportKind::Quic)))
                && clamped < self.effective_rate_bps * 0.75;
            let in_cooldown = self
                .last_congestion_at
                .is_some_and(|t| now.saturating_duration_since(t) < Duration::from_millis(600));
            let congested =
                sample_loss > 0.02 || (delivered_packets >= 32 && self.recent_backpressure);
            let partial_window = self.last_delivery_report.is_some_and(|prev| {
                now.duration_since(prev) > Duration::from_micros(window_us.saturating_mul(3) / 2)
            });
            if (stale || congested) && !(partial_window && self.low_latency() && sample_loss == 0.)
            {
                self.bandwidth_measured = true;
                self.bandwidth_measured_at = Some(now);
                let target = clamped * if sample_loss > 0.02 { 0.92 } else { 0.95 };
                self.effective_rate_bps = if sample_loss <= 0.02
                    && clamped < self.effective_rate_bps
                    && !transition
                    && (in_cooldown
                        || (self.low_latency() && clamped > self.effective_rate_bps * 0.5))
                {
                    0.75 * self.effective_rate_bps + 0.25 * target
                } else {
                    self.last_congestion_at = Some(now);
                    target
                }
                .max(MIN_EFFECTIVE_RATE_BPS);
            } else {
                let mult = if rtt_bloated {
                    1.04
                } else if in_cooldown {
                    1.05
                } else {
                    1.25
                };
                let target = (clamped * mult).min(MAX_EFFECTIVE_RATE_BPS);
                if target > self.effective_rate_bps {
                    self.effective_rate_bps = 0.4 * self.effective_rate_bps + 0.6 * target;
                }
                // Note: if uncongested and offered load was lower than effective_rate_bps,
                // keep effective_rate_bps intact (offered load is NOT a capacity ceiling!).
            }
        }
        self.recent_backpressure = false;
        self.recent_queued_bytes = 0;
        self.last_delivery_report = Some(now);
    }

    #[inline]
    pub fn is_bandwidth_measured(&self, now: Instant) -> bool {
        self.bandwidth_measured
            && self
                .bandwidth_measured_at
                .is_some_and(|t| now.saturating_duration_since(t) < BANDWIDTH_MEASUREMENT_TTL)
    }

    #[inline]
    pub fn queue_delay_ms(&self, now: Instant) -> f64 {
        let ready = self.reserved_until.max(self.writable_at);
        if ready > now {
            (ready - now).as_secs_f64() * 1000.0
        } else {
            0.0
        }
    }
}

/// Read-only snapshot of path diagnostics for `mesh path show` and metrics.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PathDiagnostic {
    pub path_id: u64,
    pub identity: PathIdentity,
    pub state: PathState,
    pub rtt_ms: f64,
    pub jitter_ms: f64,
    pub effective_mbps: f64,
    pub loss_rate: f64,
    pub queue_delay_ms: f64,
    pub max_inner_payload: usize,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub tx_packets: u64,
    pub rx_packets: u64,
}

#[cfg(target_os = "linux")]
#[test]
fn persistent_backlog_replaces_stale_gigabit_rate() {
    let now = Instant::now();
    let mut path = PathStats::new(
        1,
        PathIdentity {
            transport: TransportKind::Tcp,
            family: AddressFamily::V4,
            local_addr: None,
            remote_addr: "127.0.0.1:1".parse().unwrap(),
        },
        1120,
        now,
    );
    path.record_probe_rtt(Duration::from_micros(200), now);
    path.effective_rate_bps = 125_000_000.;
    path.observe_tcp_drain(195_000, now);
    path.tx_bytes += 60_000;
    path.observe_tcp_drain(195_000, now + Duration::from_millis(8));
    assert_eq!(path.effective_rate_bps, 7_500_000.);
}

#[test]
fn underfed_quic_does_not_treat_lingering_rtt_as_capacity() {
    let now = Instant::now();
    let mut path = PathStats::new(
        1,
        PathIdentity {
            transport: TransportKind::Quic,
            family: AddressFamily::V4,
            local_addr: None,
            remote_addr: "127.0.0.1:1".parse().unwrap(),
        },
        1120,
        now,
    );
    path.record_probe_rtt(Duration::from_micros(200), now);
    path.srtt_us = 8_000.;
    path.effective_rate_bps = 5_000_000.;
    path.tx_bytes = 200_000;
    path.apply_delivery_report(200_000, 200_000, 200, 0, now);
    assert_eq!(path.effective_rate_bps, 5_000_000.);
}

#[test]
fn sustained_quic_backlog_corrects_stale_capacity() {
    let now = Instant::now();
    let mut path = PathStats::new(
        1,
        PathIdentity {
            transport: TransportKind::Quic,
            family: AddressFamily::V4,
            local_addr: None,
            remote_addr: "127.0.0.1:1".parse().unwrap(),
        },
        1120,
        now,
    );
    path.record_probe_rtt(Duration::from_micros(200), now);
    path.srtt_us = 9_000.;
    path.effective_rate_bps = 9_000_000.;
    for i in 1..=2 {
        let at = now + Duration::from_millis(i * 200);
        path.reserved_until = at + Duration::from_millis(4);
        path.tx_bytes += 900_000;
        path.apply_delivery_report(200_000, 900_000, 800, 0, at);
    }
    assert!(path.effective_rate_bps < 9_000_000.);
}

#[test]
fn partial_report_after_idle_does_not_collapse_fast_link_rate() {
    let now = Instant::now();
    let mut path = PathStats::new(
        1,
        PathIdentity {
            transport: TransportKind::Tcp,
            family: AddressFamily::V4,
            local_addr: None,
            remote_addr: "127.0.0.1:1".parse().unwrap(),
        },
        1120,
        now,
    );
    path.record_probe_rtt(Duration::from_micros(200), now);
    path.last_delivery_report = Some(now);
    let resume = now + Duration::from_secs(1);
    path.observe_queue(300_000, false, resume);
    path.apply_delivery_report(200_000, 50_000, 50, 0, resume);
    assert_eq!(path.effective_rate_bps, INITIAL_RATE_BPS);

    let full = resume + Duration::from_millis(200);
    path.observe_queue(300_000, false, full);
    path.apply_delivery_report(200_000, 1_500_000, 1500, 0, full);
    assert_eq!(path.effective_rate_bps, 57_000_000. / 8.);
}

#[test]
fn probe_failures_require_sustained_silence_before_down() {
    let now = Instant::now();
    let mut path = PathStats::new(
        1,
        PathIdentity {
            transport: TransportKind::Quic,
            family: AddressFamily::V4,
            local_addr: None,
            remote_addr: "127.0.0.1:1".parse().unwrap(),
        },
        1280,
        now,
    );
    path.record_probe_rtt(Duration::from_millis(80), now);
    path.record_probe_failure_at(now + Duration::from_secs(2));
    assert_eq!(path.state, PathState::Healthy);
    path.record_probe_failure_at(now + Duration::from_secs(3));
    assert_eq!(path.state, PathState::Degraded);
    for second in 4..=20 {
        path.record_probe_failure_at(now + Duration::from_secs(second));
    }
    assert_eq!(path.state, PathState::Degraded);
    let resumed = now + Duration::from_secs(21);
    path.record_rx(resumed);
    for second in 4..30 {
        path.record_probe_failure_at(resumed + Duration::from_secs(second));
    }
    assert_eq!(path.state, PathState::Degraded);
    path.record_probe_failure_at(resumed + Duration::from_secs(30));
    assert_eq!(path.state, PathState::Down);
}

#[test]
fn topology_smoothing_and_measurement_require_real_samples() {
    let now = Instant::now();
    let mut p = PathStats::new(
        1,
        PathIdentity {
            transport: TransportKind::Tcp,
            family: crate::path::AddressFamily::V4,
            local_addr: None,
            remote_addr: "127.0.0.1:1".parse().unwrap(),
        },
        1280,
        now,
    );
    p.record_probe_rtt(Duration::from_millis(20), now);
    p.apply_delivery_report(100000, 10000, 10, 0, now);
    assert!(!p.bandwidth_measured);
    p.record_probe_rtt(Duration::from_millis(120), now);
    assert_eq!(p.topo_rtt_us, 30000.);
    assert_eq!(p.topo_jitter_us, 6187.5);
    p.apply_delivery_report(100000, 10000, 90, 10, now);
    assert!((p.topo_loss_rate - 0.01).abs() < 1e-6);
    assert!(p.bandwidth_measured);
    assert!(p.is_bandwidth_measured(now));
    assert!(!p.is_bandwidth_measured(now + BANDWIDTH_MEASUREMENT_TTL));
    assert_eq!(p.probe_ok_count, 2);
    p.mark_down_at(now);
    assert_eq!(p.probe_ok_count, 0);
    assert!(!p.is_bandwidth_measured(now));
}
