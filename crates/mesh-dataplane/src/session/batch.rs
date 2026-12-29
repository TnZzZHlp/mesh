use super::{PathSender, PeerSession, Prepared, TxState};
use bytes::Bytes;
use mesh_protocol::{DataHeader, ParsedIp};
use mesh_transport::{QuicPeerConn, TcpPeerSender, TransportError};
use std::sync::Arc;
use std::time::Instant;

enum Burst<'a> {
    Tcp(TcpPeerSender, Vec<(DataHeader, &'a [u8])>),
    Quic(Arc<QuicPeerConn>, Vec<Bytes>),
}

impl Burst<'_> {
    fn new(sender: &PathSender, count: usize) -> Self {
        match sender {
            PathSender::Tcp(t) => Self::Tcp(t.clone(), Vec::with_capacity(count)),
            PathSender::Quic(q) => Self::Quic(q.clone(), Vec::with_capacity(count)),
        }
    }

    fn send(self, sent: &mut usize) -> Result<(), TransportError> {
        match self {
            Self::Tcp(t, packets) => {
                t.try_send_ip_batch(&packets)?;
                *sent += packets.len();
            }
            Self::Quic(q, frames) => {
                for frame in frames {
                    q.send_data(frame)?;
                    *sent += 1;
                }
            }
        }
        Ok(())
    }
}

impl TxState {
    fn extend_tcp_run<'a>(
        &mut self,
        idx: usize,
        now: Instant,
        parsed: &ParsedIp,
        packets: &mut Vec<(DataHeader, &'a [u8])>,
        remaining: &[(&'a [u8], ParsedIp)],
    ) -> usize {
        let &(header, payload) = packets.last().unwrap();
        let path = &self.path_stats[idx];
        if remaining.is_empty()
            || header.is_interactive()
            || header.flow_id == 0
            || !path.low_latency()
        {
            return 0;
        }
        let wire = mesh_protocol::DATA_HEADER_LEN + payload.len();
        let quota = ((path.effective_rate_bps * 0.0001) as usize / wire).min(32);
        let extra = remaining
            .iter()
            .take(quota.saturating_sub(1))
            .take_while(|(p, ip)| {
                p.len() == payload.len()
                    && !ip.is_fragment
                    && !ip.is_interactive_hint
                    && ip.flow_key == parsed.flow_key
                    && ip.proto == parsed.proto
            })
            .count();
        if extra == 0 {
            return 0;
        }
        self.scheduler.extend_run(
            &mut self.path_stats[idx],
            header.flow_id,
            extra * wire,
            extra,
            now,
        );
        for (offset, (p, _)) in remaining[..extra].iter().enumerate() {
            let mut next = header;
            next.packet_seq = self.next_packet_seq + offset as u64;
            next.flow_seq += offset as u64 + 1;
            packets.push((next, p));
        }
        self.next_packet_seq += extra as u64;
        let flow_entry = self.flow_ids.get_mut(&parsed.flow_key.unwrap()).unwrap();
        flow_entry.1 += extra as u64;
        flow_entry.2 = now;
        extra
    }
}

impl PeerSession {
    pub async fn pace_bulk(&self) {
        let delay =
            super::EedScheduler::bulk_pause(&self.tx.lock().unwrap().path_stats, Instant::now());
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
        }
    }

    pub fn try_send_gso(&self, buffer: &mut Vec<u8>, n: usize, parsed: &ParsedIp) -> bool {
        let mut st = self.tx.lock().unwrap();
        let mtu = usize::from(st.inner_mtu);
        let Some(key) = parsed.flow_key else {
            return false;
        };
        let is_v6 = buffer
            .get(mesh_protocol::gso::HEADROOM..)
            .and_then(|b| b.get(..n))
            .is_some_and(mesh_protocol::gso::is_gso_v6);
        if n <= mtu
            || parsed.is_interactive_hint
            || !st
                .path_stats
                .iter()
                .any(|p| p.tcp_gso && (!is_v6 || p.tcp_gso_v6) && p.gso_underlay_eligible())
        {
            return false;
        }
        let Some(validated) =
            mesh_protocol::gso::ValidatedGso::new_with_v6(buffer, n, st.inner_mtu, is_v6)
        else {
            return false;
        };
        let fid = st.flow_ids.get(&key).map_or(st.next_flow_id, |p| p.0);
        let now = Instant::now();
        Self::sample_queues(&mut st, now, 64, false);
        let wire = mtu + mesh_protocol::DATA_HEADER_LEN;
        let TxState {
            scheduler,
            path_stats,
            ..
        } = &mut *st;
        let Some(decision) = scheduler.select_gso(
            path_stats,
            wire,
            n + mesh_protocol::DATA_HEADER_LEN,
            fid,
            is_v6,
            now,
        ) else {
            return false;
        };
        let mut header = Self::next_ip_header(&mut st, parsed, now);
        if decision.recent_multipath {
            header.flags |= mesh_protocol::FLAG_REORDER_ELIGIBLE;
        }
        let io = &mut st.path_senders[decision.path_idx];
        if let Some(lanes) = &mut io.lanes {
            lanes.bulk_flow(fid);
        }
        let (lane, sender) = io.lane(fid);
        let PathSender::Tcp(sender) = sender else {
            unreachable!()
        };
        if let Err(err) = sender.try_send_gso_validated(header, validated) {
            Self::record_failure(&mut st, decision.path_id, lane, &err, now);
            st.flow_ids.get_mut(&key).unwrap().1 -= 1;
            return false;
        }
        drop(st);
        self.note_data_activity();
        true
    }

    pub fn send_ip_batch(&self, packets: &[(&[u8], ParsedIp)]) -> usize {
        if !packets.is_empty() {
            self.note_data_activity();
        }
        let mut sent = 0;
        for chunk in packets.chunks(64) {
            let mut groups: Vec<((u64, usize), Burst<'_>)> = Vec::new();
            let mut copies = Vec::new();
            let now = Instant::now();
            {
                let mut st = self.tx.lock().unwrap();
                let mut sample = chunk.len() as u8;
                let mut remaining = chunk;
                while let Some(((pkt, parsed), rest)) = remaining.split_first() {
                    remaining = rest;
                    let Ok(mut prepared) = Self::prepare_ip(&mut st, pkt, parsed, now) else {
                        continue;
                    };
                    let Some(decision) = Self::schedule(&mut st, &mut prepared, now, sample) else {
                        continue;
                    };
                    sample = 0;
                    let idx = decision.path_idx;
                    let (lane, sender) = st.path_senders[idx].route(&prepared);
                    let id = (decision.path_id, lane);
                    let group = groups.iter().position(|g| g.0 == id).unwrap_or_else(|| {
                        groups.push((id, Burst::new(sender, chunk.len())));
                        groups.len() - 1
                    });
                    match &mut groups[group].1 {
                        Burst::Tcp(_, packets) => {
                            let Prepared::Ip(header, payload, _) = prepared else {
                                unreachable!()
                            };
                            st.protect_shared_stream(idx, &header, payload, now);
                            packets.push((header, payload));
                            let count = st.extend_tcp_run(idx, now, parsed, packets, remaining);
                            remaining = &remaining[count..];
                        }
                        Burst::Quic(_, frames) => {
                            let (frame, backup) = Self::datagram(&mut st, prepared, idx, now);
                            if let Some(backup) = backup {
                                copies.push((backup, frame.clone()));
                            }
                            frames.push(frame);
                        }
                    }
                }
                for ((id, lane), burst) in
                    groups.extract_if(.., |(_, burst)| matches!(burst, Burst::Tcp(..)))
                {
                    if let Err(err) = burst.send(&mut sent) {
                        Self::record_failure(&mut st, id, lane, &err, now);
                    }
                }
            }
            for ((id, lane), burst) in groups {
                if let Err(err) = burst.send(&mut sent) {
                    Self::record_failure(&mut self.tx.lock().unwrap(), id, lane, &err, now);
                }
            }
            for (backup, frame) in copies {
                let _ = backup.send_data(frame);
            }
        }
        sent
    }
}

#[tokio::test]
async fn run_stops_at_flow_boundary_and_preserves_sequence_spaces() {
    use super::*;
    let peer = PeerSession::new(
        NodeId([1; 32]),
        1,
        NodeId([2; 32]),
        [0; 16],
        RootKeyFingerprint([1; 32]),
        1120,
        default_scheduler_config(),
        mpsc::channel(1).0,
    );
    let now = Instant::now();
    let mut path = PathStats::new(
        1,
        PathIdentity {
            transport: TransportKind::Tcp,
            family: crate::path::AddressFamily::V4,
            local_addr: None,
            remote_addr: "127.0.0.1:1".parse().unwrap(),
        },
        1120,
        now,
    );
    path.record_probe_rtt(Duration::from_micros(100), now);
    path.effective_rate_bps = 100_000_000.;
    let mut st = peer.tx.lock().unwrap();
    st.path_stats.push(path);
    let mut ip = [0u8; 512];
    ip[0] = 0x45;
    ip[2] = 2;
    ip[9] = IPPROTO_TCP;
    let parsed = mesh_protocol::parse_ip(&ip).unwrap();
    let mut other = parsed;
    other.flow_key.as_mut().unwrap().dst_port = 1;
    let Prepared::Ip(first, _, _) = PeerSession::prepare_ip(&mut st, &ip, &parsed, now).unwrap()
    else {
        unreachable!()
    };
    let mut packets = vec![(first, ip.as_slice())];
    let rest = [
        (ip.as_slice(), parsed),
        (ip.as_slice(), parsed),
        (ip.as_slice(), other),
    ];
    assert_eq!(st.extend_tcp_run(0, now, &parsed, &mut packets, &rest), 2);
    assert_eq!((packets[2].0.packet_seq, packets[2].0.flow_seq), (3, 2));
    let Prepared::Ip(next, _, _) = PeerSession::prepare_ip(&mut st, &ip, &parsed, now).unwrap()
    else {
        unreachable!()
    };
    assert_eq!((next.packet_seq, next.flow_seq), (4, 3));
}
