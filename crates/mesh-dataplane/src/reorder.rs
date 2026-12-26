use mesh_protocol::packet_map::PacketMap;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use bytes::Bytes;

pub const DEFAULT_REORDER_MAX_HOLD: Duration = Duration::from_millis(15);
pub const DEFAULT_REORDER_MAX_PACKETS: usize = 512;
pub const DEFAULT_REORDER_MAX_SESSION_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_TRACKED_FLOWS: usize = 4096;

#[derive(Debug)]
struct FlowBuffer {
    next_seq: u64,
    buffered: BTreeMap<u64, (Bytes, Instant)>,
    last_active: Option<Instant>,
    arrivals: usize,
    packet_limit: usize,
}

/// Bounded per-flow reorder buffer for inner TCP packets (`FLAG_REORDER_ELIGIBLE`).
/// Releases in-order packets immediately; skips gaps after `max_hold` (15ms) or `max_packets` (32)
/// so a slow path never stalls a fast path indefinitely.
pub struct ReorderBuffer {
    max_hold: Duration,
    max_packets_per_flow: usize,
    max_session_bytes: usize,
    current_bytes: usize,
    flows: PacketMap<u32, FlowBuffer>,
    pub late_deliveries: u64,
    pub gap_skips: u64,
}

impl Default for ReorderBuffer {
    fn default() -> Self {
        Self::new(
            DEFAULT_REORDER_MAX_HOLD,
            DEFAULT_REORDER_MAX_PACKETS,
            DEFAULT_REORDER_MAX_SESSION_BYTES,
        )
    }
}

impl ReorderBuffer {
    pub fn new(max_hold: Duration, max_packets_per_flow: usize, max_session_bytes: usize) -> Self {
        Self {
            max_hold,
            max_packets_per_flow,
            max_session_bytes,
            current_bytes: 0,
            flows: PacketMap::default(),
            late_deliveries: 0,
            gap_skips: 0,
        }
    }

    /// Push a reorder-eligible packet and return all packets ready for immediate delivery to TUN.
    pub fn push(
        &mut self,
        flow_id: u32,
        flow_seq: u64,
        payload: Bytes,
        now: Instant,
    ) -> Vec<Bytes> {
        let mut ready = Vec::new();
        self.push_into(flow_id, flow_seq, payload, Some(now), &mut ready);
        ready
    }

    pub(crate) fn push_into(
        &mut self,
        flow_id: u32,
        flow_seq: u64,
        payload: Bytes,
        now: Option<Instant>,
        ready: &mut Vec<Bytes>,
    ) {
        if !self.flows.contains_key(&flow_id) && self.flows.len() >= MAX_TRACKED_FLOWS {
            ready.push(payload);
            return;
        }
        let entry = self.flows.entry(flow_id).or_insert_with(|| FlowBuffer {
            next_seq: flow_seq,
            buffered: BTreeMap::new(),
            last_active: now,
            arrivals: 0,
            packet_limit: self.max_packets_per_flow,
        });
        entry.last_active = now;
        if now.is_none() {
            entry.arrivals = entry.arrivals.saturating_add(1);
        }

        if flow_seq < entry.next_seq {
            self.late_deliveries += 1;
            ready.push(payload);
            return;
        }

        if flow_seq == entry.next_seq {
            ready.push(payload);
            entry.next_seq += 1;
            if entry.buffered.is_empty() {
                return;
            }
            while let Some((pkt, _)) = entry.buffered.remove(&entry.next_seq) {
                self.current_bytes = self.current_bytes.saturating_sub(pkt.len());
                ready.push(pkt);
                entry.next_seq += 1;
            }
            return;
        }

        // Out-of-order future packet: buffer if within global memory cap.
        if entry.buffered.contains_key(&flow_seq) {
            return;
        }
        if self.current_bytes + payload.len() <= self.max_session_bytes {
            let len = payload.len();
            entry
                .buffered
                .insert(flow_seq, (payload, now.unwrap_or_else(Instant::now)));
            self.current_bytes += len;
        } else {
            // Session memory cap hit: deliver immediately rather than allocating unbounded memory.
            ready.push(payload);
            return;
        }

        // If per-flow buffer exceeded max_packets_per_flow, advance next_seq to oldest buffered.
        if entry.buffered.len() >= entry.packet_limit {
            if let Some((&first_seq, _)) = entry.buffered.first_key_value() {
                self.gap_skips += first_seq.saturating_sub(entry.next_seq);
                entry.next_seq = first_seq;
                while let Some((pkt, _)) = entry.buffered.remove(&entry.next_seq) {
                    self.current_bytes = self.current_bytes.saturating_sub(pkt.len());
                    ready.push(pkt);
                    entry.next_seq += 1;
                }
            }
        }
    }

    /// Flush any flows whose oldest buffered packet has exceeded `max_hold`.
    pub(crate) fn set_path_jitter(&mut self, jitter: Duration) {
        self.max_hold = DEFAULT_REORDER_MAX_HOLD + jitter.min(Duration::from_millis(60));
    }

    pub(crate) fn has_pending_work(&self) -> bool {
        !self.flows.is_empty()
    }

    pub(crate) fn has_buffered_or_arrivals(&self) -> bool {
        self.current_bytes > 0 || self.flows.values().any(|fb| fb.arrivals > 0)
    }

    /// Returns how long the background flusher should sleep before calling `flush_expired`,
    /// or `None` when the reorder buffer has no tracked flows and can sleep until notified.
    pub(crate) fn next_flush_delay(&self, now: Instant) -> Option<Duration> {
        if self.flows.is_empty() {
            return None;
        }
        const ACTIVE_TICK: Duration = Duration::from_millis(5);
        const STALE_FLOW_TTL: Duration = Duration::from_millis(250);
        let mut soonest: Option<Duration> = None;
        for fb in self.flows.values() {
            let delay = if let Some((_, inserted_at)) = fb.buffered.values().next() {
                let remaining = self
                    .max_hold
                    .saturating_sub(now.saturating_duration_since(*inserted_at));
                remaining.min(ACTIVE_TICK)
            } else if fb.arrivals > 0 {
                ACTIVE_TICK
            } else if let Some(last) = fb.last_active {
                STALE_FLOW_TTL.saturating_sub(now.saturating_duration_since(last))
            } else {
                STALE_FLOW_TTL
            };
            soonest = Some(match soonest {
                Some(cur) => cur.min(delay),
                None => delay,
            });
            if soonest == Some(Duration::ZERO) {
                break;
            }
        }
        soonest
    }

    pub fn flush_expired(&mut self, now: Instant) -> Vec<Bytes> {
        let mut ready = Vec::new();
        let max_packets_per_flow = self.max_packets_per_flow;
        let max_hold = self.max_hold;
        let current_bytes = &mut self.current_bytes;
        let gap_skips = &mut self.gap_skips;

        self.flows.retain(|_, fb| {
            if max_packets_per_flow == DEFAULT_REORDER_MAX_PACKETS {
                fb.packet_limit = fb.arrivals.clamp(DEFAULT_REORDER_MAX_PACKETS, 2048);
                fb.arrivals = 0;
            }
            while let Some((&first_seq, &(_, inserted_at))) = fb.buffered.first_key_value() {
                if now.saturating_duration_since(inserted_at) >= max_hold {
                    *gap_skips += first_seq.saturating_sub(fb.next_seq);
                    fb.next_seq = first_seq;
                    while let Some((pkt, _)) = fb.buffered.remove(&fb.next_seq) {
                        *current_bytes = current_bytes.saturating_sub(pkt.len());
                        ready.push(pkt);
                        fb.next_seq += 1;
                    }
                } else {
                    break;
                }
            }
            !(fb.buffered.is_empty()
                && now.saturating_duration_since(*fb.last_active.get_or_insert(now))
                    >= Duration::from_millis(250))
        });

        ready
    }
}

#[test]
fn fast_flow_holds_one_burst_across_a_gap() {
    let mut buffer = ReorderBuffer::default();
    let mut ready = Vec::new();
    let packet = Bytes::from_static(b"x");
    for seq in 0..1024 {
        buffer.push_into(1, seq, packet.clone(), None, &mut ready);
    }
    ready.clear();
    buffer.flush_expired(Instant::now());
    for seq in 1025..1600 {
        buffer.push_into(1, seq, packet.clone(), None, &mut ready);
    }
    assert!(ready.is_empty());
    buffer.push_into(1, 1024, packet, None, &mut ready);
    assert_eq!(ready.len(), 576);
    assert_eq!(buffer.gap_skips, 0);
}

#[test]
fn stale_flow_is_evicted_exactly_at_ttl_without_zero_delay_spin() {
    let mut buffer = ReorderBuffer::default();
    let t0 = Instant::now();
    let mut ready = Vec::new();
    buffer.push_into(1, 0, Bytes::from_static(b"a"), Some(t0), &mut ready);
    let at_ttl = t0 + Duration::from_millis(250);
    assert_eq!(buffer.next_flush_delay(at_ttl), Some(Duration::ZERO));
    buffer.flush_expired(at_ttl);
    // The flow must be gone after the flush at the exact TTL, so the flusher goes back to sleep.
    assert_eq!(buffer.next_flush_delay(at_ttl), None);
}

#[test]
fn next_flush_delay_sleeps_indefinitely_when_idle() {
    let mut buffer = ReorderBuffer::default();
    let t0 = Instant::now();
    assert_eq!(buffer.next_flush_delay(t0), None);
    assert!(!buffer.has_pending_work());

    let mut ready = Vec::new();
    buffer.push_into(1, 0, Bytes::from_static(b"a"), Some(t0), &mut ready);
    assert_eq!(ready.len(), 1);
    assert!(buffer.has_pending_work());
    let stale_delay = buffer.next_flush_delay(t0).expect("active flow tracked");
    assert!(stale_delay <= Duration::from_millis(250));

    // Out-of-order packet tightens delay to <= 5ms
    buffer.push_into(1, 2, Bytes::from_static(b"c"), Some(t0), &mut ready);
    let ooo_delay = buffer.next_flush_delay(t0).expect("buffered packet");
    assert!(ooo_delay <= Duration::from_millis(5));

    // After max_hold + stale TTL, flushing evicts flow and returns None
    let t1 = t0 + Duration::from_millis(300);
    let flushed = buffer.flush_expired(t1);
    assert_eq!(flushed.len(), 1);
    assert_eq!(buffer.next_flush_delay(t1), None);
    assert!(!buffer.has_pending_work());
}
