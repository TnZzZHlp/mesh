use super::{PathSender, PathState, PathStats, TransportKind, TxState};
use bytes::Bytes;
use std::collections::VecDeque;
use std::time::{Duration, Instant};

const SILENCE: Duration = Duration::from_millis(1200);
const TTL: Duration = Duration::from_secs(30);
const MAX_FLOWS: usize = 64;
const HISTORY_FRAMES: usize = 64;
const RECOVERY_FRAMES: usize = 16;

#[derive(Default)]
pub(super) struct Tails {
    pending: VecDeque<(u32, VecDeque<(Instant, u64, Bytes)>)>,
    history: VecDeque<(Instant, u64, u32, Bytes)>,
}

fn segment(frame: &[u8]) -> Option<(u32, u32)> {
    let ip = frame.get(mesh_protocol::DATA_HEADER_LEN..)?;
    if ip.first().is_none_or(|b| b >> 4 != 4) || ip.get(9) != Some(&mesh_protocol::IPPROTO_TCP) {
        return None;
    }
    let ihl = usize::from(ip[0] & 15) * 4;
    let tcp = ip.get(ihl..)?;
    let header = usize::from(*tcp.get(12)? >> 4) * 4;
    if ihl < 20 || header < 20 || ip[6] & 0x3f != 0 || ip[7] != 0 {
        return None;
    }
    let len = tcp.len().checked_sub(header)?;
    let seq = u32::from_be_bytes(tcp.get(4..8)?.try_into().ok()?);
    (len > 0).then_some((seq, seq.wrapping_add(len as u32)))
}

fn pure_ack(ip: &[u8]) -> bool {
    if ip.len() < 40 || (ip[0] >> 4) != 4 || ip[9] != mesh_protocol::IPPROTO_TCP {
        return false;
    }
    let ihl = usize::from(ip[0] & 15) * 4;
    let Some(tcp) = ip.get(ihl..) else {
        return false;
    };
    tcp.len() >= 20 && tcp[13] == 0x10 && usize::from(tcp[12] >> 4) * 4 == tcp.len()
}

impl Tails {
    pub(super) fn protect(
        &mut self,
        path: &PathStats,
        flow: u32,
        frame: &Bytes,
        interactive: bool,
        now: Instant,
    ) -> bool {
        self.protect_inner(path, flow, frame, interactive, now, true)
    }

    pub(super) fn protect_owned(
        &mut self,
        path: &PathStats,
        flow: u32,
        frame: Bytes,
        interactive: bool,
        now: Instant,
    ) -> bool {
        self.protect_inner(path, flow, &frame, interactive, now, false)
    }

    fn protect_inner(
        &mut self,
        path: &PathStats,
        flow: u32,
        frame: &Bytes,
        interactive: bool,
        now: Instant,
        detach_slab: bool,
    ) -> bool {
        if path.identity.transport != TransportKind::Quic
            || frame.first() != Some(&(mesh_protocol::FrameKind::Data as u8))
        {
            return false;
        }
        if frame
            .get(mesh_protocol::DATA_HEADER_LEN..)
            .is_some_and(pure_ack)
        {
            return false;
        }
        let silent = now.saturating_duration_since(path.last_rx_at) >= SILENCE;
        let mut owned: Option<Bytes> = None;
        let mut take_stored = || -> Bytes {
            if !detach_slab {
                return frame.clone();
            }
            owned
                .get_or_insert_with(|| Bytes::copy_from_slice(frame))
                .clone()
        };
        if path.shared_underlay && flow != 0 && !silent && segment(frame).is_some() {
            if self.history.len() == HISTORY_FRAMES {
                self.history.pop_front();
            }
            self.history
                .push_back((now, path.path_id, flow, take_stored()));
        }
        if path.state == PathState::Degraded || silent {
            let mut tail = self
                .pending
                .iter()
                .position(|(id, _)| *id == flow)
                .and_then(|i| self.pending.remove(i))
                .map(|(_, frames)| frames)
                .unwrap_or_else(|| VecDeque::with_capacity(2));
            if let Some((seq, _)) = segment(frame) {
                tail.retain(|(_, _, old)| segment(old).is_none_or(|(s, _)| s != seq));
            }
            if tail.len() == 2 {
                tail.pop_front();
            }
            tail.push_back((now, path.path_id, take_stored()));
            if self.pending.len() == MAX_FLOWS {
                self.pending.pop_front();
            }
            self.pending.push_back((flow, tail));
        }
        interactive && frame.len() <= mesh_protocol::DATA_HEADER_LEN + 160 && path.loss_rate >= 0.02
    }

    pub(super) fn probing(path: &PathStats, now: Instant) -> bool {
        path.identity.transport == TransportKind::Quic
            && path.shared_underlay
            && path.state != PathState::Down
            && path.tx_packets > 0
            && (SILENCE..TTL).contains(&now.saturating_duration_since(path.last_rx_at))
    }

    fn recovery_head(&self, path: &PathStats, now: Instant) -> Option<(u32, &Bytes, u32)> {
        if path.identity.transport != TransportKind::Quic
            || now.saturating_duration_since(path.last_rx_at) < SILENCE
        {
            return None;
        }
        self.pending.iter().rev().find_map(|(flow, tail)| {
            tail.iter().rev().find_map(|(at, id, frame)| {
                if *id != path.path_id
                    || *at < path.last_rx_at
                    || now.saturating_duration_since(*at) >= TTL
                {
                    return None;
                }
                Some((*flow, frame, segment(frame)?.1))
            })
        })
    }

    pub(super) fn recovery_burst(
        &self,
        path: &PathStats,
        now: Instant,
    ) -> Option<(Bytes, Vec<Bytes>)> {
        let (flow, head, mut next) = self.recovery_head(path, now)?;
        let mut burst = Vec::with_capacity(RECOVERY_FRAMES);
        burst.push(head.clone());
        while burst.len() < RECOVERY_FRAMES {
            let Some((frame, end)) = self.history.iter().find_map(|(at, id, fid, frame)| {
                if *id != path.path_id || *fid != flow || now.saturating_duration_since(*at) >= TTL
                {
                    return None;
                }
                let (seq, end) = segment(frame)?;
                (next.wrapping_sub(seq) < end.wrapping_sub(seq)).then_some((frame, end))
            }) else {
                break;
            };
            burst.push(frame.clone());
            next = end;
        }
        Some((head.clone(), burst))
    }

    fn drain(&mut self, now: Instant) -> Vec<Bytes> {
        self.pending
            .drain(..)
            .flat_map(|(_, frames)| frames)
            .filter(|(at, _, _)| now.saturating_duration_since(*at) < TTL)
            .map(|(_, _, frame)| frame)
            .collect()
    }
}

impl TxState {
    pub(super) fn protect_shared_stream(
        &mut self,
        idx: usize,
        header: &mesh_protocol::DataHeader,
        payload: &[u8],
        now: Instant,
    ) {
        let tcp = &self.path_stats[idx];
        if !tcp.shared_underlay
            || (tcp.srtt_us < 1_000. && now.saturating_duration_since(tcp.last_rx_at) < SILENCE)
            || payload.first().is_none_or(|b| b >> 4 != 4)
            || payload.get(9) != Some(&mesh_protocol::IPPROTO_TCP)
            || pure_ack(payload)
        {
            return;
        }
        if let Some(path) = self.path_stats.iter().find(|p| {
            p.identity.transport == TransportKind::Quic
                && p.state != PathState::Down
                && tcp.same_underlay(p)
                && (now.saturating_duration_since(p.last_rx_at) < SILENCE
                    || now.saturating_duration_since(tcp.last_rx_at) >= SILENCE)
                && p.max_inner_payload >= payload.len()
        }) && let Ok(frame) =
            mesh_protocol::encode_data_datagram(header, payload, self.inner_mtu)
        {
            self.tails
                .protect_owned(path, header.flow_id, frame, false, now);
        }
    }

    pub(super) fn protection_path(
        &self,
        exclude: Option<usize>,
        wire_bytes: usize,
        now: Instant,
    ) -> Option<&PathSender> {
        self.path_stats
            .iter()
            .enumerate()
            .filter(|(i, p)| {
                Some(*i) != exclude
                    && p.state == PathState::Healthy
                    && now.saturating_duration_since(p.last_rx_at) < SILENCE
                    && p.max_inner_payload + mesh_protocol::DATA_HEADER_LEN >= wire_bytes
                    && !self.path_senders[*i].sender.is_congested()
            })
            .min_by_key(|(_, p)| crate::scheduler::estimate_arrival(p, wire_bytes, true, now))
            .map(|(i, _)| &self.path_senders[i].sender)
    }

    pub(super) fn receive(
        &mut self,
        id: u64,
        now: Instant,
        rtt: Option<Duration>,
    ) -> Option<(PathSender, Vec<Bytes>)> {
        let p = self
            .path_stats
            .iter_mut()
            .find(|p| p.path_id == id && p.state != PathState::Down)?;
        let silent = now.saturating_duration_since(p.last_rx_at) >= SILENCE;
        let degraded = p.state == PathState::Degraded;
        let shared_tcp = p.shared_underlay && p.identity.transport == TransportKind::Tcp;
        let burst = self.tails.recovery_burst(p, now);
        if let Some(rtt) = rtt {
            p.record_probe_rtt(rtt, now);
        } else {
            p.record_rx(now);
        }
        if self.tails.pending.is_empty() || !(silent || degraded && p.state == PathState::Healthy) {
            return None;
        }
        let burst = burst.or_else(|| {
            if !shared_tcp {
                return None;
            }
            let tcp = self.path_stats.iter().find(|p| p.path_id == id)?;
            self.path_stats
                .iter()
                .filter(|p| p.state != PathState::Down && tcp.same_underlay(p))
                .find_map(|p| self.tails.recovery_burst(p, now))
        });
        let sender = self
            .protection_path(
                None,
                usize::from(self.inner_mtu) + mesh_protocol::DATA_HEADER_LEN,
                now,
            )
            .or_else(|| {
                self.path_stats
                    .iter()
                    .position(|p| p.path_id == id)
                    .map(|idx| &self.path_senders[idx].sender)
            })?
            .clone();
        let pending = self.tails.drain(now);
        if let Some((head, mut frames)) = burst {
            frames.extend(pending.into_iter().filter(|frame| frame != &head));
            Some((sender, frames))
        } else {
            Some((sender, pending))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::path::{AddressFamily, PathIdentity};

    #[test]
    fn lossy_quic_protects_only_small_interactive_frames() {
        let now = Instant::now();
        let mut path = PathStats::new(
            1,
            PathIdentity {
                transport: TransportKind::Quic,
                family: AddressFamily::V4,
                local_addr: None,
                remote_addr: "192.0.2.1:443".parse().unwrap(),
            },
            1400,
            now,
        );
        path.state = PathState::Healthy;
        let mut tails = Tails::default();
        let frame = Bytes::from(vec![
            mesh_protocol::FrameKind::Data as u8;
            mesh_protocol::DATA_HEADER_LEN + 160
        ]);
        assert!(!tails.protect(&path, 1, &frame, true, now));
        path.loss_rate = 0.02;
        assert!(tails.protect(&path, 1, &frame, true, now));
        assert!(!tails.protect(&path, 1, &frame, false, now));
        let large = Bytes::from(vec![mesh_protocol::FrameKind::Data as u8; frame.len() + 1]);
        assert!(!tails.protect(&path, 1, &large, true, now));
        assert!(tails.drain(now).is_empty());
        path.identity.transport = TransportKind::Tcp;
        assert!(!tails.protect(&path, 1, &frame, true, now));
    }

    #[test]
    fn recovery_probe_stops_on_new_inbound_traffic() {
        let now = Instant::now();
        let mut path = PathStats::new(
            1,
            PathIdentity {
                transport: TransportKind::Quic,
                family: AddressFamily::V4,
                local_addr: None,
                remote_addr: "192.0.2.1:443".parse().unwrap(),
            },
            1400,
            now,
        );
        let mut tails = Tails::default();
        let mut data = vec![0; mesh_protocol::DATA_HEADER_LEN + 41];
        data[0] = mesh_protocol::FrameKind::Data as u8;
        let ip = &mut data[mesh_protocol::DATA_HEADER_LEN..];
        ip[0] = 0x45;
        ip[9] = mesh_protocol::IPPROTO_TCP;
        ip[32] = 0x50;
        ip[33] = 0x10;
        path.shared_underlay = true;
        let frame = Bytes::from(data);
        let mut next = frame.to_vec();
        next[mesh_protocol::DATA_HEADER_LEN + 27] = 1;
        let mut last = next.clone();
        last[mesh_protocol::DATA_HEADER_LEN + 27] = 2;
        let last = Bytes::from(last);
        let next = Bytes::from(next);
        tails.protect(&path, 1, &last, false, now);
        tails.protect(&path, 1, &next, false, now);
        let sent = now + SILENCE;
        tails.protect(&path, 1, &frame, true, sent);
        for _ in 0..2 {
            tails.protect(&path, 1, &frame.slice(..frame.len() - 1), true, sent);
        }
        assert_eq!(
            tails.recovery_burst(&path, sent),
            Some((frame.clone(), vec![frame, next, last]))
        );
        path.record_rx(sent + Duration::from_millis(1));
        assert!(tails.recovery_burst(&path, sent + SILENCE * 2).is_none());
    }

    #[test]
    fn blackout_tail_is_bounded_expires_and_drains_once() {
        let now = Instant::now();
        let path = PathStats::new(
            1,
            PathIdentity {
                transport: TransportKind::Quic,
                family: AddressFamily::V4,
                local_addr: None,
                remote_addr: "192.0.2.1:443".parse().unwrap(),
            },
            1400,
            now,
        );
        let mut tails = Tails::default();
        for flow in 0..65 {
            for seq in 0..3 {
                let frame =
                    Bytes::from(vec![mesh_protocol::FrameKind::Data as u8, flow as u8, seq]);
                tails.protect(&path, flow, &frame, false, now + SILENCE);
            }
        }
        let mut copy = Tails {
            pending: tails.pending.clone(),
            ..Default::default()
        };
        assert!(copy.drain(now + SILENCE + TTL).is_empty());
        let frames = tails.drain(now + Duration::from_secs(12));
        assert_eq!(frames.len(), 128);
        assert_eq!(&frames[0][1..], &[1, 1]);
        assert_eq!(&frames[127][1..], &[64, 2]);
        assert!(tails.drain(now + Duration::from_secs(12)).is_empty());
    }
}
