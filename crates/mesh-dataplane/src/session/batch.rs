use super::{PathSender, PeerSession, Prepared};
use bytes::Bytes;
use mesh_protocol::{DataHeader, ParsedIpv4};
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

impl PeerSession {
    pub fn send_ip_batch(&self, packets: &[(&[u8], ParsedIpv4)]) -> usize {
        let mut sent = 0;
        for chunk in packets.chunks(64) {
            let mut groups: Vec<(u64, Burst<'_>)> = Vec::new();
            let mut copies = Vec::new();
            let now = Instant::now();
            {
                let mut st = self.tx.lock().unwrap();
                let mut sample = chunk.len() as u8;
                for (pkt, parsed) in chunk {
                    let Ok(mut prepared) = Self::prepare_ip(&mut st, pkt, parsed) else {
                        continue;
                    };
                    let Some(decision) = Self::schedule(&mut st, &mut prepared, now, sample) else {
                        continue;
                    };
                    sample = 0;
                    let idx = decision.path_idx;
                    let id = decision.path_id;
                    let group = groups.iter().position(|g| g.0 == id).unwrap_or_else(|| {
                        groups.push((id, Burst::new(&st.path_senders[idx].sender, chunk.len())));
                        groups.len() - 1
                    });
                    match &mut groups[group].1 {
                        Burst::Tcp(_, packets) => {
                            let Prepared::Ip(header, payload, _) = prepared else {
                                unreachable!()
                            };
                            packets.push((header, payload));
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
            }
            for (id, burst) in groups {
                if let Err(err) = burst.send(&mut sent) {
                    Self::record_failure(&mut self.tx.lock().unwrap(), id, &err, now);
                }
            }
            for (backup, frame) in copies {
                let _ = backup.send_data(frame);
            }
        }
        sent
    }
}
