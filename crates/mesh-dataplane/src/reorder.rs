use mesh_protocol::packet_map::PacketMap;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use bytes::Bytes;

pub const DEFAULT_REORDER_MAX_HOLD: Duration = Duration::from_millis(15);
pub const DEFAULT_REORDER_MAX_PACKETS: usize = 512;
pub const DEFAULT_REORDER_MAX_SESSION_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug)]
struct FlowBuffer {
    next_seq: u64,
    buffered: BTreeMap<u64, (Bytes, Instant)>,
    last_active: Option<Instant>,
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
    pub late_drops: u64,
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
            late_drops: 0,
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
        let entry = self.flows.entry(flow_id).or_insert_with(|| FlowBuffer {
            next_seq: flow_seq,
            buffered: BTreeMap::new(),
            last_active: now,
        });
        entry.last_active = now;

        if flow_seq < entry.next_seq {
            // Very late packet after gap was already skipped: drop & count.
            self.late_drops += 1;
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
        if self.current_bytes + payload.len() <= self.max_session_bytes {
            let len = payload.len();
            if let Some((old, _)) = entry
                .buffered
                .insert(flow_seq, (payload, now.unwrap_or_else(Instant::now)))
            {
                self.current_bytes = self.current_bytes.saturating_sub(old.len());
            }
            self.current_bytes += len;
        } else {
            // Session memory cap hit: deliver immediately rather than allocating unbounded memory.
            ready.push(payload);
            return;
        }

        // If per-flow buffer exceeded max_packets_per_flow, advance next_seq to oldest buffered.
        if entry.buffered.len() >= self.max_packets_per_flow {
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
        self.max_hold = DEFAULT_REORDER_MAX_HOLD + jitter.min(Duration::from_millis(30));
    }

    pub fn flush_expired(&mut self, now: Instant) -> Vec<Bytes> {
        let mut ready = Vec::new();
        let mut stale_flows = Vec::new();

        for (&flow_id, fb) in self.flows.iter_mut() {
            while let Some((&first_seq, &(_, inserted_at))) = fb.buffered.first_key_value() {
                if now.saturating_duration_since(inserted_at) >= self.max_hold {
                    self.gap_skips += first_seq.saturating_sub(fb.next_seq);
                    fb.next_seq = first_seq;
                    while let Some((pkt, _)) = fb.buffered.remove(&fb.next_seq) {
                        self.current_bytes = self.current_bytes.saturating_sub(pkt.len());
                        ready.push(pkt);
                        fb.next_seq += 1;
                    }
                } else {
                    break;
                }
            }
            if fb.buffered.is_empty()
                && now.saturating_duration_since(*fb.last_active.get_or_insert(now))
                    > Duration::from_secs(60)
            {
                stale_flows.push(flow_id);
            }
        }

        for fid in stale_flows {
            self.flows.remove(&fid);
        }
        ready
    }
}
