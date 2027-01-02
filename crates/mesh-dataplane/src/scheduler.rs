use mesh_protocol::packet_map::PacketMap;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::path::{MIN_EFFECTIVE_RATE_BPS, PathState, PathStats};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SchedulingMode {
    /// Default v0.1 mode: per-packet Earliest Estimated Delivery across all eligible paths.
    PerPacket,
    /// Manual fallback / baseline mode: pin each flow_id to a single healthy path.
    PerFlowFallback,
}

#[derive(Debug, Clone)]
pub struct SchedulerConfig {
    pub mode: SchedulingMode,
    /// Maximum tolerable reorder skew before preferring the flow's previous path for inner TCP.
    pub reorder_budget: Duration,
    /// Maximum virtual reservation horizon ahead of `now` so bursts don't self-throttle fast links.
    pub max_queue_delay: Duration,
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        Self {
            mode: SchedulingMode::PerPacket,
            reorder_budget: Duration::from_millis(15),
            max_queue_delay: Duration::from_millis(150),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct FlowAffinity {
    last_path_id: u64,
    last_est_arrival: Instant,
    last_sent: Instant,
    other_path_sent: Option<Instant>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScheduleDecision {
    pub path_id: u64,
    pub path_idx: usize,
    pub est_arrival_us_from_now: u64,
    pub switched_from_prev: bool,
    pub recent_multipath: bool,
}

/// Cross-transport (QUIC/TCP/Relay, IPv4/IPv6 equal-footing) Earliest Estimated Delivery scheduler.
pub struct EedScheduler {
    cfg: SchedulerConfig,
    rr_cursor: usize,
    flow_state: PacketMap<u32, FlowAffinity>,
    pub total_switches: u64,
}

impl EedScheduler {
    pub fn new(cfg: SchedulerConfig) -> Self {
        Self {
            cfg,
            rr_cursor: 0,
            flow_state: PacketMap::with_capacity_and_hasher(256, Default::default()),
            total_switches: 0,
        }
    }

    pub(crate) fn interactive_path(&self, paths: &[PathStats]) -> Option<usize> {
        self.pinned_path(paths, 64, 0).or_else(|| {
            self.best_path(paths, 64, true, Instant::now(), |_| true)
                .map(|(i, _)| i)
        })
    }

    #[inline]
    fn pinned_path(&self, paths: &[PathStats], wire_bytes: usize, flow_id: u32) -> Option<usize> {
        if self.cfg.mode != SchedulingMode::PerFlowFallback {
            return None;
        }
        let aff = self.flow_state.get(&flow_id)?;
        paths
            .iter()
            .position(|p| p.path_id == aff.last_path_id && is_path_usable(p, wire_bytes))
    }

    #[inline]
    fn best_path(
        &self,
        paths: &[PathStats],
        wire_bytes: usize,
        is_interactive: bool,
        now: Instant,
        eligible: impl Fn(&PathStats) -> bool,
    ) -> Option<(usize, Instant)> {
        let n = paths.len();
        if n == 0 {
            return None;
        }
        let start = self.rr_cursor % n;
        let mut best_idx: Option<usize> = None;
        let mut best_arrival: Option<Instant> = None;
        let mut best_ready: Option<Instant> = None;

        for offset in 0..n {
            let idx = (start + offset) % n;
            let p = &paths[idx];
            if !is_path_usable(p, wire_bytes) || !eligible(p) {
                continue;
            }
            let ready = p.reserved_until.max(p.writable_at).max(now);
            let arrival = estimate_arrival(p, wire_bytes, is_interactive, now);

            let is_better = match (best_arrival, best_ready) {
                _ if best_idx
                    .is_some_and(|i| paths[i].queue_saturated(now) != p.queue_saturated(now)) =>
                {
                    !p.queue_saturated(now)
                }
                (None, _) => true,
                (Some(ba), Some(br)) => {
                    if arrival + Duration::from_micros(50) < ba {
                        true
                    } else if ba + Duration::from_micros(50) < arrival {
                        false
                    } else {
                        ready < br
                    }
                }
                _ => false,
            };

            if is_better {
                best_idx = Some(idx);
                best_arrival = Some(arrival);
                best_ready = Some(ready);
            }
        }

        best_idx.zip(best_arrival)
    }

    pub(crate) fn extend_run(
        &mut self,
        path: &mut PathStats,
        flow_id: u32,
        bytes: usize,
        count: usize,
        now: Instant,
    ) {
        let before = path.reserved_until;
        reserve_slot(path, bytes, self.cfg.max_queue_delay, now);
        path.tx_packets += count.saturating_sub(1) as u64;
        if let Some(affinity) = self.flow_state.get_mut(&flow_id) {
            affinity.last_est_arrival += path.reserved_until.saturating_duration_since(before);
        }
    }

    pub fn mode(&self) -> SchedulingMode {
        self.cfg.mode
    }

    pub fn set_mode(&mut self, mode: SchedulingMode) {
        self.cfg.mode = mode;
    }

    /// Select the best eligible path for a single packet in-place and immediately reserve its send slot.
    #[inline]
    fn choose(
        &self,
        paths: &[PathStats],
        wire_bytes: usize,
        flow_id: u32,
        is_interactive: bool,
        is_reorder_eligible: bool,
        is_pure_tcp_ack: bool,
        now: Instant,
    ) -> Option<(usize, Instant)> {
        if let Some(idx) = self.pinned_path(paths, wire_bytes, flow_id) {
            return Some((
                idx,
                estimate_arrival(&paths[idx], wire_bytes, is_interactive, now),
            ));
        }
        let prev_aff = self.flow_state.get(&flow_id).copied();
        // Keep pure reverse TCP ACKs (`is_pure_tcp_ack`) on an uncongested sub-ms high-speed
        // (>500 Mbps, time-qualified at scheduling time) TCP path instead of spraying 60k small
        // datagrams/sec over QUIC for a sub-ms nominal RTT delta. Non-ACK TCP interactive packets
        // (SSH/PSH/SYN/FIN/RST), ICMP/UDP probes, asymmetric low-upload links, and congested/shaped
        // links stay on full EED.
        if is_pure_tcp_ack
            && is_reorder_eligible
            && let Some((idx, arrival)) = paths
                .iter()
                .enumerate()
                .filter(|(_, p)| {
                    let outbound_ok =
                        !p.is_bandwidth_measured(now) || p.effective_rate_bps > 32_000_000.;
                    let fresh_rx =
                        p.fast_tcp_rx_until.is_some_and(|until| now < until) && outbound_ok;
                    let fresh_tx = p.fast_tcp_tx_until.is_some_and(|until| now < until)
                        && p.effective_rate_bps > 32_000_000.;
                    (fresh_rx || fresh_tx)
                        && p.identity.transport == crate::path::TransportKind::Tcp
                        && p.state == PathState::Healthy
                        && p.clean_low_latency()
                        && p.srtt_us < 2_500.0
                        && p.srtt_us <= p.min_rtt_us * 4.0 + 1_500.0
                        && !p.recent_backpressure
                        && p.loss_rate < 0.01
                        && p.last_congestion_at
                            .is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_millis(600))
                        && p.recent_queued_bytes < 64 * 1024
                        && p.writable_at <= now
                        && p.reserved_until <= now + Duration::from_millis(2)
                        && is_path_usable(p, wire_bytes)
                })
                .map(|(i, p)| (i, estimate_arrival(p, wire_bytes, true, now)))
                .min_by_key(|(_, arr)| *arr)
        {
            return Some((idx, arrival));
        }
        if is_reorder_eligible
            && !is_interactive
            && let Some(previous) = prev_aff
            && let Some(idx) = paths.iter().position(|p| {
                p.fast_tcp_tx_until.is_some_and(|until| now < until)
                    && p.path_id == previous.last_path_id
                    && p.state == PathState::Healthy
                    && p.clean_low_latency()
                    && p.effective_rate_bps > 62_500_000.
                    && p.writable_at <= now
                    && p.reserved_until <= now + Duration::from_millis(4)
                    && is_path_usable(p, wire_bytes)
            })
        {
            return Some((idx, estimate_arrival(&paths[idx], wire_bytes, false, now)));
        }
        let eligible = |p: &PathStats| {
            !is_reorder_eligible
                || self.cfg.mode != SchedulingMode::PerPacket
                || paths.len() <= 1
                || {
                    let mut p_rank = None;
                    !paths.iter().any(|other| {
                        other.path_id != p.path_id
                            && is_path_usable(other, wire_bytes)
                            && p.shares_weak_link(other)
                            && link_rank(other, prev_aff, now)
                                < *p_rank.get_or_insert_with(|| link_rank(p, prev_aff, now))
                    })
                }
        };
        let (mut chosen_idx, mut chosen_arrival) =
            self.best_path(paths, wire_bytes, is_interactive, now, eligible)?;

        // Order protection for inner TCP (reorder-eligible):
        // If choosing a much faster path would jump ahead of this flow's already-in-flight packet
        // by more than reorder_budget, prefer the previous path if it is still Healthy and usable.
        if is_reorder_eligible
            && let Some(aff) = prev_aff
            && paths[chosen_idx].path_id != aff.last_path_id
            && aff.last_est_arrival > chosen_arrival + self.cfg.reorder_budget
            && let Some(prev_idx) = paths.iter().position(|p| {
                p.path_id == aff.last_path_id
                    && p.state == PathState::Healthy
                    && eligible(p)
                    && p.reserved_until.max(p.writable_at)
                        <= chosen_arrival + self.cfg.reorder_budget
                    && is_path_usable(p, wire_bytes)
            })
        {
            chosen_idx = prev_idx;
            chosen_arrival = estimate_arrival(&paths[prev_idx], wire_bytes, is_interactive, now);
        }

        Some((chosen_idx, chosen_arrival))
    }

    pub fn select_path(
        &mut self,
        paths: &mut [PathStats],
        wire_bytes: usize,
        flow_id: u32,
        is_interactive: bool,
        is_reorder_eligible: bool,
        now: Instant,
    ) -> Option<ScheduleDecision> {
        self.select_path_with_ack(
            paths,
            wire_bytes,
            flow_id,
            is_interactive,
            is_reorder_eligible,
            false,
            now,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn select_path_with_ack(
        &mut self,
        paths: &mut [PathStats],
        wire_bytes: usize,
        flow_id: u32,
        is_interactive: bool,
        is_reorder_eligible: bool,
        is_pure_tcp_ack: bool,
        now: Instant,
    ) -> Option<ScheduleDecision> {
        let (idx, arrival) = self.choose(
            paths,
            wire_bytes,
            flow_id,
            is_interactive,
            is_reorder_eligible,
            is_pure_tcp_ack,
            now,
        )?;
        Some(self.commit(paths, idx, arrival, wire_bytes, flow_id, now))
    }

    pub(crate) fn bulk_pause_eligible(paths: &[PathStats]) -> bool {
        let active = paths.iter().filter(|p| p.state != PathState::Down);
        active.clone().nth(1).is_some()
            && !active.clone().any(|p| {
                p.shared_underlay || p.min_rtt_us >= 1_000. || p.effective_rate_bps > 32_000_000.
            })
    }

    pub(crate) fn bulk_pause(paths: &[PathStats], now: Instant) -> Option<Duration> {
        if !Self::bulk_pause_eligible(paths) {
            return None;
        }
        let active = paths.iter().filter(|p| p.state != PathState::Down);
        let earliest = active.map(|p| p.reserved_until).min()?;
        let backlog = earliest.saturating_duration_since(now);
        (backlog > Duration::from_millis(6))
            .then(|| (backlog - Duration::from_millis(4)).min(Duration::from_millis(8)))
    }

    pub(crate) fn select_gso(
        &mut self,
        paths: &mut [PathStats],
        segment: usize,
        wire_bytes: usize,
        flow_id: u32,
        is_v6: bool,
        now: Instant,
    ) -> Option<ScheduleDecision> {
        let (idx, _) = self.choose(paths, segment, flow_id, false, true, false, now)?;
        let path = &paths[idx];
        if !path.tcp_gso
            || (is_v6 && !path.tcp_gso_v6)
            || (paths.len() > 1
                && (!path.gso_underlay_eligible()
                    || wire_bytes as f64 > path.effective_rate_bps * 0.010))
        {
            return None;
        }
        let arrival = estimate_arrival(path, wire_bytes, false, now);
        Some(self.commit(paths, idx, arrival, wire_bytes, flow_id, now))
    }

    fn commit(
        &mut self,
        paths: &mut [PathStats],
        chosen_idx: usize,
        chosen_arrival: Instant,
        wire_bytes: usize,
        flow_id: u32,
        now: Instant,
    ) -> ScheduleDecision {
        let n = paths.len();
        let prev_aff = self.flow_state.get(&flow_id).copied();
        let recent = |at: Option<Instant>| {
            at.is_some_and(|t| now.saturating_duration_since(t) < Duration::from_secs(2))
        };
        let chosen_id = paths[chosen_idx].path_id;
        reserve_slot(
            &mut paths[chosen_idx],
            wire_bytes,
            self.cfg.max_queue_delay,
            now,
        );
        self.rr_cursor = (chosen_idx + 1) % n;

        let switched = prev_aff
            .map(|a| a.last_path_id != chosen_id)
            .unwrap_or(false);
        if switched {
            self.total_switches += 1;
        }

        let other_path_sent = prev_aff.and_then(|a| {
            if switched {
                Some(a.last_sent)
            } else {
                a.other_path_sent
            }
        });
        self.flow_state.insert(
            flow_id,
            FlowAffinity {
                last_path_id: chosen_id,
                last_est_arrival: chosen_arrival,
                last_sent: now,
                other_path_sent,
            },
        );
        if self.flow_state.len() > 4096 {
            self.flow_state
                .retain(|_, v| now.saturating_duration_since(v.last_sent) < Duration::from_secs(30));
            if self.flow_state.len() > 4096 {
                // Evict older entries without wiping out active flow affinities.
                let mut entries: Vec<(u32, Instant)> = self
                    .flow_state
                    .iter()
                    .map(|(&fid, v)| (fid, v.last_sent))
                    .collect();
                entries.sort_unstable_by_key(|&(_, at)| at);
                for (fid, _) in entries.into_iter().take(self.flow_state.len() / 2) {
                    self.flow_state.remove(&fid);
                }
            }
        }

        ScheduleDecision {
            path_id: chosen_id,
            path_idx: chosen_idx,
            est_arrival_us_from_now: chosen_arrival.saturating_duration_since(now).as_micros()
                as u64,
            switched_from_prev: switched,
            recent_multipath: recent(other_path_sent),
        }
    }
}

fn link_rank(p: &PathStats, prev: Option<FlowAffinity>, now: Instant) -> (Duration, u64) {
    let queue = p
        .queue_until
        .max(p.writable_at)
        .saturating_duration_since(now);
    let switch = if prev.is_some_and(|a| a.last_path_id != p.path_id) {
        18_000.
    } else {
        0.
    };
    let risk = if p.consecutive_probe_failures > 0 {
        80_000.
    } else if p.state == PathState::Degraded {
        20_000.
    } else {
        0.
    };
    let transport = match p.identity.transport {
        crate::path::TransportKind::Tcp => {
            let head_of_line_penalty = p.srtt_us.min(150_000.);
            6_000. + head_of_line_penalty + (p.srtt_us - p.min_rtt_us).max(0.) * 0.25
        }
        crate::path::TransportKind::Quic => loss_cost(p.loss_rate),
    };
    let cost = p.srtt_us * 0.5 + p.rtt_var_us * 0.25 + transport + switch + risk;
    (queue + Duration::from_micros(cost as u64), p.path_id)
}

fn loss_cost(loss: f64) -> f64 {
    loss.min(0.1) * 16_000. + (loss - 0.1).max(0.) * 160_000.
}

#[inline]
fn is_path_usable(p: &PathStats, wire_bytes: usize) -> bool {
    !p.standby
        && matches!(p.state, PathState::Healthy | PathState::Degraded)
        && wire_bytes <= p.max_inner_payload + mesh_protocol::DATA_HEADER_LEN
}

/// Core Earliest Estimated Delivery formula:
/// `ready_at = max(now, writable_at, reserved_until)`
/// `arrival  = ready_at + wire_bytes / effective_rate + forward_delay + risk_penalty`
#[inline]
pub fn estimate_arrival(
    p: &PathStats,
    wire_bytes: usize,
    is_interactive: bool,
    now: Instant,
) -> Instant {
    let ready_at = now.max(p.writable_at).max(p.reserved_until);
    let rate = p.effective_rate_bps.max(MIN_EFFECTIVE_RATE_BPS);
    let tx_secs = (wire_bytes as f64) / rate;

    let excess_rtt = (p.srtt_us - p.min_rtt_us).max(0.0);
    let include_inflight = !is_interactive && p.include_inflight();
    let forward_delay_us = if include_inflight {
        p.min_rtt_us * 0.5
    } else if !is_interactive
        && p.low_latency()
        && p.identity.transport == crate::path::TransportKind::Quic
    {
        p.min_rtt_us * 0.5 + excess_rtt
    } else if is_interactive {
        p.srtt_us * 0.5
    } else {
        p.min_rtt_us * 0.5 + excess_rtt.min(12_000.0) * 0.25
    };

    let stale_secs = now.saturating_duration_since(p.last_probe_ok).as_secs_f64();
    let stale_penalty_us = if stale_secs > 3.0 {
        (stale_secs - 3.0) * 5_000.0
    } else {
        0.0
    };
    let bulk_recovery = !is_interactive && p.consecutive_probe_failures == 0 && p.loss_rate < 0.15;
    let loss_penalty_us = loss_cost(p.loss_rate);
    let degraded_penalty_us = if p.state == PathState::Degraded {
        if bulk_recovery { 4_000.0 } else { 25_000.0 }
    } else {
        0.0
    };
    let interactive_mult = if is_interactive { 2.0 } else { 1.0 };
    let jitter = if include_inflight {
        0.
    } else if is_interactive {
        p.rtt_var_us
    } else {
        p.rtt_var_us.min(2_000.0)
    };
    let risk_penalty_us = (jitter * 0.5 + loss_penalty_us + degraded_penalty_us + stale_penalty_us)
        * interactive_mult;

    let coalescing_cost = if !is_interactive
        && p.identity.transport == crate::path::TransportKind::Quic
        && p.clean_low_latency()
        && rate > 12_500_000.
    {
        (4_000. - p.srtt_us * 0.5).max(0.)
    } else {
        0.
    };
    let total_us = (tx_secs * 1_000_000.0) + forward_delay_us + risk_penalty_us + coalescing_cost;
    ready_at + Duration::from_micros(total_us.max(0.0) as u64)
}

#[inline]
fn reserve_slot(p: &mut PathStats, wire_bytes: usize, max_horizon: Duration, now: Instant) {
    let ready_at = now.max(p.writable_at).max(p.reserved_until);
    let rate = p.effective_rate_bps.max(MIN_EFFECTIVE_RATE_BPS);
    let tx_dur = Duration::from_secs_f64((wire_bytes as f64) * p.pacing_gain / rate);
    let next_reserved = ready_at + tx_dur;
    // Clamp virtual reservation horizon so a fast link can ramp above its old estimate
    // when the actual underlying transport has free buffer space.
    let cap = now + max_horizon;
    p.reserved_until = next_reserved.min(cap);
    p.tx_bytes += wire_bytes as u64;
    p.tx_packets += 1;
}
