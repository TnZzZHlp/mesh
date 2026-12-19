use super::Forwarder;
use crate::ping::PingRequest;
use anyhow::{Context, Result, ensure};
use mesh_dataplane::{PathDiagnostic, PeerSession};
use mesh_protocol::{HopTrace, MAX_FORWARD_HOPS, NodeId, PingFrame, encode_ping_frame};
use std::{
    collections::HashMap,
    net::Ipv4Addr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::oneshot;

pub(crate) fn trace(from_vip: Ipv4Addr, to_vip: Ipv4Addr, p: &PathDiagnostic) -> HopTrace {
    HopTrace {
        from_vip,
        to_vip,
        transport: format!("{:?}", p.identity.transport).to_lowercase(),
        family: format!("{:?}", p.identity.family).to_lowercase(),
        local_addr: p.identity.local_addr.map(|a| a.to_string()),
        remote_addr: Some(p.identity.remote_addr.to_string()),
        link_rtt_ms: Some(p.rtt_ms as f32),
        loss_rate: Some(p.loss_rate as f32),
        effective_mbps: Some(p.effective_mbps as f32),
        hop_overhead_us: None,
    }
}

struct Pending {
    source: Ipv4Addr,
    seq: u32,
    tx: oneshot::Sender<PingFrame>,
}

#[derive(Clone, Default)]
pub(crate) struct PingWaiters(Arc<Mutex<HashMap<u64, Pending>>>);

struct Registration<'a> {
    waiters: &'a PingWaiters,
    id: u64,
}
impl Drop for Registration<'_> {
    fn drop(&mut self) {
        self.waiters.0.lock().unwrap().remove(&self.id);
    }
}

async fn send(session: &PeerSession, mut frame: PingFrame, mtu: u16) -> Result<()> {
    ensure!(
        session.peer_supports_mesh_ping(),
        "peer does not support mesh ping"
    );
    let i = frame.hop_idx as usize;
    let from = if i == 0 {
        frame.src_vip
    } else {
        frame.hops[i - 1]
    };
    let path = session
        .selected_path_diagnostic()
        .context("unreachable: no active next hop")?;
    let hop = trace(from, frame.hops[i], &path);
    if frame.is_reply {
        frame.return_trace.push(hop)
    } else {
        frame.forward_trace.push(hop)
    }
    session
        .send_raw_frame(encode_ping_frame(&frame, mtu)?, true)
        .await?;
    Ok(())
}

impl PingWaiters {
    pub(crate) async fn exchange(
        &self,
        req: &PingRequest,
        local: Ipv4Addr,
        hops: Vec<Ipv4Addr>,
        session: &PeerSession,
        mtu: u16,
    ) -> Result<(PingFrame, f64)> {
        let ping_id = rand::random();
        let dst_vip = *hops.last().context("empty route")?;
        let frame = PingFrame {
            ping_id,
            seq: req.seq,
            is_reply: false,
            src_vip: local,
            dst_vip,
            hop_idx: 0,
            hop_count: hops.len() as u8,
            ttl: MAX_FORWARD_HOPS as u8,
            hops,
            forward_trace: vec![],
            return_trace: vec![],
        };
        let (tx, rx) = oneshot::channel();
        self.0.lock().unwrap().insert(
            ping_id,
            Pending {
                source: dst_vip,
                seq: req.seq,
                tx,
            },
        );
        let _registration = Registration {
            waiters: self,
            id: ping_id,
        };
        let start = Instant::now();
        let reply = tokio::time::timeout(Duration::from_millis(req.timeout_ms), async {
            send(session, frame, mtu).await?;
            rx.await.context("ping cancelled")
        })
        .await
        .context("timeout")??;
        Ok((reply, start.elapsed().as_secs_f64() * 1000.))
    }
}

impl Forwarder {
    pub(crate) async fn receive_ping(&self, peer: NodeId, mut frame: PingFrame) -> Result<()> {
        let local_vip = *self.local.read().await;
        let i = frame.hop_idx as usize;
        ensure!(frame.hops[i] == local_vip, "wrong hop");
        let previous = if i == 0 {
            frame.src_vip
        } else {
            frame.hops[i - 1]
        };
        let src = {
            let members = self.members.read().await;
            ensure!(members.get(&previous) == Some(&peer), "wrong previous hop");
            *members.get(&frame.src_vip).context("unknown source")?
        };
        let current = if frame.is_reply {
            &frame.return_trace
        } else {
            &frame.forward_trace
        };
        ensure!(
            current.len() == i + 1
                && current
                    .iter()
                    .enumerate()
                    .all(|(j, h)| h.to_vip == frame.hops[j]
                        && h.from_vip
                            == if j == 0 {
                                frame.src_vip
                            } else {
                                frame.hops[j - 1]
                            }),
            "invalid trace"
        );
        let sessions = self.sessions.upgrade().context("node stopped")?;
        if i + 1 == frame.hops.len() {
            if frame.is_reply {
                let mut map = self.pings.0.lock().unwrap();
                if map
                    .get(&frame.ping_id)
                    .is_some_and(|p| p.source == frame.src_vip && p.seq == frame.seq)
                    && let Some(p) = map.remove(&frame.ping_id)
                {
                    let _ = p.tx.send(frame);
                }
                return Ok(());
            }
            let direct = sessions.read().await.get(&src).cloned();
            let hops = {
                let router = self.topology.read().await;
                let route = router.routes().get(&src);
                ensure!(
                    route.is_none_or(|r| r.available),
                    "unreachable: manual return path unavailable"
                );
                if route.is_none_or(|r| r.mode != mesh_dataplane::RouteMode::Manual)
                    && direct.and_then(|s| s.selected_path_diagnostic()).is_some()
                {
                    vec![frame.src_vip]
                } else {
                    route.context("no return route")?.hops_vip.clone()
                }
            };
            frame = PingFrame {
                is_reply: true,
                src_vip: local_vip,
                dst_vip: frame.src_vip,
                hop_idx: 0,
                hop_count: hops.len() as u8,
                ttl: MAX_FORWARD_HOPS as u8,
                hops,
                return_trace: vec![],
                ..frame
            };
        } else {
            ensure!(self.allow_relay && frame.ttl > 1, "relay denied");
            frame.hop_idx += 1;
            frame.ttl -= 1;
        }
        let next = *self
            .members
            .read()
            .await
            .get(&frame.hops[frame.hop_idx as usize])
            .context("unknown next hop")?;
        let session = sessions
            .read()
            .await
            .get(&next)
            .cloned()
            .context("missing next session")?;
        send(
            &session,
            frame,
            self.mtu.load(std::sync::atomic::Ordering::Acquire),
        )
        .await
    }
}
