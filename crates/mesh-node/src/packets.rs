use crate::{InterceptOutcome, PacketInterceptor, TunInjector, diagnostics::Diagnostics};
use anyhow::Result;
use mesh_dataplane::PeerSession;
use mesh_protocol::{NodeId, parse_ipv4};
use mesh_tun::{MeshTun, RoutingTable};
use std::{
    net::Ipv4Addr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};
use tokio::sync::{RwLock, mpsc, watch};
use tracing::warn;

pub(crate) async fn inbound(
    mut tun_in: watch::Receiver<Option<Arc<MeshTun>>>,
    mut inbound_rx: mpsc::Receiver<(NodeId, bytes::Bytes)>,
    rt_in: &RwLock<RoutingTable>,
    diag: &Diagnostics,
) {
    let exp_in = &diag.policy_expired;
    let drops_in = &diag.datagram_drops;
    while let Some((from_peer, pkt)) = inbound_rx.recv().await {
        if exp_in.load(Ordering::Relaxed) {
            drops_in.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        match parse_ipv4(&pkt) {
            Ok(parsed) => {
                let authorized = rt_in
                    .read()
                    .await
                    .is_source_authorized(&from_peer, parsed.src_ip);
                if !authorized {
                    drops_in.fetch_add(1, Ordering::Relaxed);
                    warn!(%from_peer, src_ip = %parsed.src_ip, "dropped unauthorized source IP");
                    continue;
                }
                loop {
                    let Some(current) = tun_in.borrow_and_update().clone() else {
                        drops_in.fetch_add(1, Ordering::Relaxed);
                        break;
                    };
                    tokio::select! {
                        _ = current.send(&pkt) => break,
                        _ = tun_in.changed() => continue,
                    }
                }
            }
            Err(_) => {
                drops_in.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

pub(crate) async fn inject(
    mut tun: watch::Receiver<Option<Arc<MeshTun>>>,
    mut packets: mpsc::Receiver<bytes::Bytes>,
    diag: &Diagnostics,
) {
    while let Some(packet) = packets.recv().await {
        loop {
            if diag.policy_expired.load(Ordering::Relaxed) {
                break;
            }
            let Some(current) = tun.borrow_and_update().clone() else {
                diag.datagram_drops.fetch_add(1, Ordering::Relaxed);
                break;
            };
            tokio::select! {
                biased;
                _ = tun.changed() => continue,
                result = current.send(&packet) => {
                    if result.is_err() {
                        diag.datagram_drops.fetch_add(1, Ordering::Relaxed);
                    }
                    break;
                }
            }
        }
    }
}

pub(crate) async fn outbound(
    mut tun_rx: watch::Receiver<Option<Arc<MeshTun>>>,
    routing_table: &RwLock<RoutingTable>,
    policy_revision: &AtomicU64,
    diag: &Diagnostics,
    interceptor: Option<&dyn PacketInterceptor>,
    injector: &TunInjector,
) -> Result<()> {
    let local_node_id = diag.local_node_id;
    let virtual_ip = diag.local_ip;
    let inner_mtu = diag.mtu;
    let topology_router = &diag.topology;
    let sessions = &diag.sessions;
    let policy_expired = &diag.policy_expired;
    let datagram_drops = &diag.datagram_drops;
    let mut cached_route: Option<(
        u64,
        Ipv4Addr,
        Arc<PeerSession>,
        Option<mesh_protocol::ForwardHeader>,
    )> = None;
    loop {
        let Some(tun) = tun_rx.borrow_and_update().clone() else {
            if tun_rx.changed().await.is_err() {
                return Ok(());
            }
            continue;
        };
        if let Some((_, _, peer, None)) = &cached_route {
            peer.pace_bulk().await;
        }
        let mut received = tokio::select! {
            biased;
            _ = tun_rx.changed() => continue,
            result = tun.recv_with_gso(|buffer, n| {
                let raw = &buffer[mesh_protocol::gso::HEADROOM..][..n];
                if interceptor.is_some() || policy_expired.load(Ordering::Relaxed) {return false;}
                let Some((rev,dst,sess,None))=&cached_route else{return false};
                if *rev!=policy_revision.load(Ordering::Acquire){return false;}
                parse_ipv4(mesh_protocol::gso::ip_payload(raw)).is_ok_and(|ip|ip.dst_ip==*dst && sess.try_send_gso(buffer, n,&ip))
            }) => result?,
        };
        let packets = received.packets();
        let batch_count = packets.len();
        let mut batch = mesh_dataplane::IpBatch::with_capacity(batch_count);
        for buf in packets {
            if policy_expired.load(Ordering::Relaxed) {
                datagram_drops.fetch_add(1, Ordering::Relaxed);
            } else if let Some(outcome) = interceptor.map(|hook| hook.intercept(buf, injector))
                && !matches!(outcome, InterceptOutcome::PassThrough)
            {
                if let InterceptOutcome::Reply(reply) = outcome
                    && injector.try_inject(reply).is_err()
                {
                    datagram_drops.fetch_add(1, Ordering::Relaxed);
                }
            } else if let Ok(parsed) = parse_ipv4(buf) {
                let cur_rev = policy_revision.load(Ordering::Acquire);
                let hit = match &cached_route {
                    Some((r, ip, ..)) if *r == cur_rev && *ip == parsed.dst_ip => true,
                    _ => false,
                };
                if !hit {
                    let next_hop = routing_table.read().await.lookup_with_kind(parsed.dst_ip);
                    cached_route = if let Some((nh, via_exit)) = next_hop
                        && nh != local_node_id
                    {
                        let (nh, header) = if via_exit {
                            // Exit-node traffic must use end-to-end mTLS PeerSession directly
                            // (including mTLS RelayTcp), never unauthenticated multi-hop forwarding.
                            (nh, None)
                        } else {
                            match topology_router.read().await.resolve_forward(nh, virtual_ip) {
                                mesh_dataplane::RouteDecision::Direct => (nh, None),
                                mesh_dataplane::RouteDecision::Forward { next_hop, header } => {
                                    (next_hop, Some(header))
                                }
                                mesh_dataplane::RouteDecision::Blocked => {
                                    cached_route = None;
                                    datagram_drops.fetch_add(1, Ordering::Relaxed);
                                    continue;
                                }
                            }
                        };
                        sessions
                            .read()
                            .await
                            .get(&nh)
                            .cloned()
                            .map(|s| (cur_rev, parsed.dst_ip, s, header))
                    } else {
                        None
                    };
                }
                if let Some((_, _, sess, header)) = &cached_route {
                    let dropped = if let Some(h) = header {
                        let pending = batch.flush();
                        let failed = match mesh_protocol::encode_forward_frame(h, buf, inner_mtu) {
                            Ok(frame) => sess
                                .send_raw_frame(frame, parsed.is_interactive_hint)
                                .await
                                .is_err(),
                            Err(_) => true,
                        };
                        pending + usize::from(failed)
                    } else {
                        batch.push(sess, buf, parsed)
                    };
                    if dropped != 0 {
                        datagram_drops.fetch_add(dropped as u64, Ordering::Relaxed);
                    }
                }
            }
        }
        let dropped = batch.flush();
        if dropped != 0 {
            datagram_drops.fetch_add(dropped as u64, Ordering::Relaxed);
        }

        if batch_count >= 64 {
            tokio::task::yield_now().await;
        }
    }
}

pub(crate) fn make_dynamic_fast_sink(
    tun: std::sync::Weak<watch::Sender<Option<Arc<MeshTun>>>>,
    rt: Arc<RwLock<RoutingTable>>,
    policy_expired: Arc<AtomicBool>,
    datagram_drops: Arc<AtomicU64>,
) -> (
    mesh_dataplane::FastRxSink,
    mesh_dataplane::FastRxBatchSink,
    bool,
) {
    let offload = tun.upgrade().is_some_and(|tx| {
        tx.borrow()
            .as_ref()
            .is_some_and(|dev| dev.offload_enabled())
    });
    let batch_sink: mesh_dataplane::FastRxBatchSink = {
        let tun = tun.clone();
        let rt = rt.clone();
        let expired = policy_expired.clone();
        let drops = datagram_drops.clone();
        Arc::new(move |peer, packets| {
            let device = tun.upgrade()?.borrow().clone()?;
            if !device.offload_enabled() {
                return None;
            }
            let rt = rt.clone();
            let expired = expired.clone();
            let drops = drops.clone();
            Some(Box::pin(async move {
                let guard = rt.read().await;
                let count = packets.len();
                packets.retain(|pkt| {
                    !expired.load(Ordering::Relaxed)
                        && mesh_protocol::parse_ipv4_source(mesh_protocol::gso::ip_payload(pkt))
                            .is_ok_and(|ip| guard.is_source_authorized(&peer, ip))
                });
                if packets.len() < count {
                    drops.fetch_add((count - packets.len()) as u64, Ordering::Relaxed);
                }
                drop(guard);
                if device.send_batch(packets).await.is_err() {
                    drops.fetch_add(1, Ordering::Relaxed);
                }
            }))
        })
    };
    let single: mesh_dataplane::FastRxSink = Arc::new(move |from_peer, pkt| {
        if policy_expired.load(Ordering::Relaxed) {
            datagram_drops.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        let Ok(src_ip) = mesh_protocol::parse_ipv4_source(pkt) else {
            datagram_drops.fetch_add(1, Ordering::Relaxed);
            return true;
        };
        let Ok(guard) = rt.try_read() else {
            return false; // fall back to async channel if routing table is mid-update
        };
        if !guard.is_source_authorized(&from_peer, src_ip) {
            datagram_drops.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        drop(guard);
        let Some(tx) = tun.upgrade() else {
            return false;
        };
        let Some(device) = tx.borrow().clone() else {
            datagram_drops.fetch_add(1, Ordering::Relaxed);
            return true;
        };
        device.try_send(pkt).is_ok()
    });
    (single, batch_sink, offload)
}
