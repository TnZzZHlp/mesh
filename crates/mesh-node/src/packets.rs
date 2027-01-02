use crate::{InterceptOutcome, PacketInterceptor, TunInjector, diagnostics::Diagnostics};
use anyhow::Result;
use ipnet::IpNet;
use mesh_dataplane::PeerSession;
use mesh_protocol::{NodeId, parse_ip, parse_ip_source};
use mesh_tun::{MeshTun, RoutingTable};
use std::{
    net::{IpAddr, Ipv4Addr},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};
use tokio::sync::{RwLock, mpsc, watch};
use tracing::warn;

#[derive(Clone, Copy)]
enum ForwardHeaderChoice {
    V2(mesh_protocol::ForwardHeaderV2, [u8; 32]),
}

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
        match parse_ip(&pkt) {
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
                        result = current.send(&pkt) => {
                            if result.is_err() {
                                drops_in.fetch_add(1, Ordering::Relaxed);
                            }
                            break;
                        }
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

#[derive(Clone, Default)]
pub(crate) struct OutboundDrain {
    active: Arc<std::sync::atomic::AtomicUsize>,
    idle: Arc<tokio::sync::Notify>,
}

impl OutboundDrain {
    pub(crate) async fn wait_idle(&self) {
        loop {
            let notified = self.idle.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.active.load(Ordering::Acquire) == 0 {
                return;
            }
            notified.await;
        }
    }

    fn enter(&self) -> OutboundActiveGuard<'_> {
        self.active.fetch_add(1, Ordering::AcqRel);
        OutboundActiveGuard(self)
    }
}

struct OutboundActiveGuard<'a>(&'a OutboundDrain);

impl Drop for OutboundActiveGuard<'_> {
    fn drop(&mut self) {
        if self.0.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.0.idle.notify_waiters();
        }
    }
}

pub(crate) async fn outbound(
    tun_rx: watch::Receiver<Option<Arc<MeshTun>>>,
    routing_table: &Arc<RwLock<RoutingTable>>,
    policy_revision: &Arc<AtomicU64>,
    diag: &Diagnostics,
    interceptor: Option<&dyn PacketInterceptor>,
    injector: &TunInjector,
    drain: &OutboundDrain,
) -> Result<()> {
    if interceptor.is_some() {
        let q0 = outbound_queue(0, tun_rx.clone(), routing_table, policy_revision, diag, interceptor, injector, drain);
        let q1 = outbound_queue(1, tun_rx.clone(), routing_table, policy_revision, diag, interceptor, injector, drain);
        let q2 = outbound_queue(2, tun_rx.clone(), routing_table, policy_revision, diag, interceptor, injector, drain);
        let q3 = outbound_queue(3, tun_rx, routing_table, policy_revision, diag, interceptor, injector, drain);
        tokio::try_join!(q0, q1, q2, q3)?;
        return Ok(());
    }
    let mut workers = tokio::task::JoinSet::new();
    for q in 1..4 {
        let tun_q = tun_rx.clone();
        let rt_q = routing_table.clone();
        let rev_q = policy_revision.clone();
        let diag_q = diag.clone();
        let inj_q = injector.clone();
        let drain_q = drain.clone();
        workers.spawn(async move {
            outbound_queue(q, tun_q, &rt_q, &rev_q, &diag_q, None, &inj_q, &drain_q).await
        });
    }
    let res = tokio::select! {
        r = outbound_queue(0, tun_rx, routing_table, policy_revision, diag, None, injector, drain) => r,
        Some(joined) = workers.join_next() => {
            match joined {
                Ok(r) => r,
                Err(e) => Err(anyhow::anyhow!("outbound queue worker panicked: {e}")),
            }
        }
    };
    workers.abort_all();
    while workers.join_next().await.is_some() {}
    res
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn outbound_queue(
    queue: usize,
    mut tun_rx: watch::Receiver<Option<Arc<MeshTun>>>,
    routing_table: &RwLock<RoutingTable>,
    policy_revision: &AtomicU64,
    diag: &Diagnostics,
    interceptor: Option<&dyn PacketInterceptor>,
    injector: &TunInjector,
    drain: &OutboundDrain,
) -> Result<()> {
    let local_node_id = diag.local_node_id;
    let inner_mtu = &diag.mtu;
    let topology_router = &diag.topology;
    let sessions = &diag.sessions;
    let policy_expired = &diag.policy_expired;
    let datagram_drops = &diag.datagram_drops;
    const ROUTE_CACHE_CAP: usize = 32;
    let mut cache_rev = u64::MAX;
    let mut cached_local_v4 = Ipv4Addr::UNSPECIFIED;
    let mut route_cache: Vec<(IpAddr, Arc<PeerSession>, Option<ForwardHeaderChoice>)> =
        Vec::with_capacity(ROUTE_CACHE_CAP);
    // Cache only a `Weak<MeshTun>` across iterations so NO strong `Arc<MeshTun>` can ever outlive
    // `_active_guard` (preserving the exact `OutboundDrain::wait_idle()` TUN-swap lifetime barrier
    // while still avoiding Tokio `watch` RwLock acquisitions on the steady-state hot path).
    // Invariant: `cached_tun` ALWAYS reflects the value at `tun_rx`'s last seen version; every
    // successful `tun_rx.changed().await` clears `cached_tun` so the next iteration reloads from
    // `tun_rx.borrow_and_update()` even if another worker still holds a strong `Arc` to the old TUN.
    let mut cached_tun: std::sync::Weak<MeshTun> = std::sync::Weak::new();
    loop {
        let _active_guard = drain.enter();
        let tun = if tun_rx.has_changed().unwrap_or(true) {
            let next = tun_rx.borrow_and_update().clone();
            cached_tun = next.as_ref().map(Arc::downgrade).unwrap_or_default();
            next
        } else {
            match cached_tun.upgrade() {
                Some(t) => Some(t),
                None => {
                    let next = tun_rx.borrow_and_update().clone();
                    cached_tun = next.as_ref().map(Arc::downgrade).unwrap_or_default();
                    next
                }
            }
        };
        let Some(tun) = tun else {
            drop(_active_guard);
            if tun_rx.changed().await.is_err() {
                return Ok(());
            }
            cached_tun = std::sync::Weak::new();
            continue;
        };
        if queue >= tun.queue_count() {
            drop(tun);
            drop(_active_guard);
            if tun_rx.changed().await.is_err() {
                return Ok(());
            }
            cached_tun = std::sync::Weak::new();
            continue;
        }
        if let Some((_, peer, None)) = route_cache.first() {
            peer.pace_bulk().await;
        }
        let mut gso_activity_peer: Option<Arc<PeerSession>> = None;
        let mut received = tokio::select! {
            biased;
            res = tun_rx.changed() => {
                if let Some(peer) = gso_activity_peer.take() {
                    peer.finish_tx_activity();
                }
                cached_tun = std::sync::Weak::new();
                if res.is_err() {
                    return Ok(());
                }
                continue;
            }
            result = tun.recv_with_gso_on(queue, |buffer, n| {
                let raw = &buffer[mesh_protocol::gso::HEADROOM..][..n];
                if interceptor.is_some() || policy_expired.load(Ordering::Relaxed) {return false;}
                if cache_rev != policy_revision.load(Ordering::Acquire) {return false;}
                let Ok(ip) = mesh_protocol::gso::parse_ip_gso(raw) else {return false};
                route_cache
                    .iter()
                    .find(|(dst, _, hdr)| *dst == ip.dst_ip && hdr.is_none())
                    .is_some_and(|(_, sess, _)| {
                        if sess.try_send_gso_deferred_activity(buffer, n, &ip) {
                            match &gso_activity_peer {
                                Some(prev) if Arc::ptr_eq(prev, sess) => {}
                                Some(prev) => {
                                    prev.finish_tx_activity();
                                    gso_activity_peer = Some(sess.clone());
                                }
                                None => gso_activity_peer = Some(sess.clone()),
                            }
                            true
                        } else {
                            false
                        }
                    })
            }) => result?,
        };
        if let Some(peer) = gso_activity_peer.take() {
            peer.finish_tx_activity();
        }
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
            } else if let Ok(parsed) = parse_ip(buf) {
                let cur_rev = policy_revision.load(Ordering::Acquire);
                if cache_rev != cur_rev {
                    route_cache.clear();
                    cache_rev = cur_rev;
                    cached_local_v4 = diag
                        .local_ips
                        .read()
                        .await
                        .iter()
                        .find_map(|n| match n {
                            IpNet::V4(v4) => Some(v4.addr()),
                            IpNet::V6(_) => None,
                        })
                        .unwrap_or(Ipv4Addr::UNSPECIFIED);
                }
                let idx = if let Some(pos) =
                    route_cache.iter().position(|(ip, ..)| *ip == parsed.dst_ip)
                {
                    if pos != 0 {
                        let entry = route_cache.remove(pos);
                        route_cache.insert(0, entry);
                    }
                    Some(0)
                } else {
                    let next_hop = routing_table.read().await.lookup_with_kind(parsed.dst_ip);
                    let resolved = if let Some((nh, via_exit)) = next_hop
                        && nh != local_node_id
                    {
                        if via_exit {
                            // Exit-node traffic must use end-to-end mTLS PeerSession directly
                            // (including mTLS RelayTcp), never unauthenticated multi-hop forwarding.
                            sessions
                                .read()
                                .await
                                .get(&nh)
                                .cloned()
                                .map(|s| (parsed.dst_ip, s, None))
                        } else {
                            match topology_router
                                .read()
                                .await
                                .resolve_forward_v2(nh, cached_local_v4)
                            {
                                mesh_dataplane::RouteDecisionV2::Direct => sessions
                                    .read()
                                    .await
                                    .get(&nh)
                                    .cloned()
                                    .map(|s| (parsed.dst_ip, s, None)),
                                mesh_dataplane::RouteDecisionV2::Forward {
                                    next_hop,
                                    header_v2,
                                    ..
                                } => {
                                    if let Some(sess) =
                                        sessions.read().await.get(&next_hop).cloned()
                                    {
                                        let pair_key =
                                            diag.pair_keys.read().await.get(&nh).copied();
                                        let choice = if sess.peer_supports_forward_v2()
                                            && let (Some(h2), Some(key)) = (header_v2, pair_key)
                                        {
                                            Some(ForwardHeaderChoice::V2(h2, key))
                                        } else {
                                            None
                                        };
                                        if let Some(hdr) = choice {
                                            Some((parsed.dst_ip, sess, Some(hdr)))
                                        } else {
                                            datagram_drops.fetch_add(1, Ordering::Relaxed);
                                            continue;
                                        }
                                    } else {
                                        None
                                    }
                                }
                                mesh_dataplane::RouteDecisionV2::Blocked => {
                                    datagram_drops.fetch_add(1, Ordering::Relaxed);
                                    continue;
                                }
                            }
                        }
                    } else {
                        None
                    };
                    if let Some(entry) = resolved {
                        if route_cache.len() >= ROUTE_CACHE_CAP {
                            route_cache.pop();
                        }
                        route_cache.insert(0, entry);
                        Some(0)
                    } else {
                        None
                    }
                };
                if let Some((_, sess, header)) = idx.and_then(|i| route_cache.get(i)) {
                    let dropped = if let Some(h) = header {
                        let pending = batch.flush();
                        let cur_mtu = inner_mtu.load(Ordering::Acquire);
                        let encoded = match h {
                            ForwardHeaderChoice::V2(h2, key) => {
                                let mut signed = *h2;
                                let dst_tag = signed.hops[signed.hop_count as usize - 1];
                                signed.auth_tag = mesh_protocol::compute_forward_v2_mac(
                                    key,
                                    &signed.src_tag,
                                    &dst_tag,
                                    buf,
                                );
                                mesh_protocol::encode_forward_v2_frame(&signed, buf, cur_mtu)
                            }
                        };
                        let failed = match encoded {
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
        // Release the `RecvBatch` guard and `Arc<MeshTun>` before yielding or dropping `_active_guard`.
        drop(received);
        drop(tun);
        drop(_active_guard);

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
            if let Ok(guard) = rt.try_read() {
                let count = packets.len();
                let mut last_ok: Option<IpAddr> = None;
                packets.retain(|pkt| {
                    !expired.load(Ordering::Relaxed)
                        && parse_ip_source(mesh_protocol::gso::ip_payload(pkt)).is_ok_and(|ip| {
                            if last_ok == Some(ip) {
                                true
                            } else if guard.is_source_authorized(&peer, ip) {
                                last_ok = Some(ip);
                                true
                            } else {
                                false
                            }
                        })
                });
                if packets.len() < count {
                    drops.fetch_add((count - packets.len()) as u64, Ordering::Relaxed);
                }
                drop(guard);
                if packets.is_empty() {
                    return None;
                }
                let (sent, err) = device.try_send_gso_batch(packets);
                if sent > 0 {
                    packets.drain(..sent);
                }
                if err.is_some() {
                    drops.fetch_add(packets.len() as u64, Ordering::Relaxed);
                    packets.clear();
                    return None;
                }
                if packets.is_empty() {
                    return None;
                }
                let drops = drops.clone();
                return Some(Box::pin(async move {
                    let (delivered, err) = device.send_batch_counted(packets).await;
                    if err.is_some() {
                        drops.fetch_add(
                            packets.len().saturating_sub(delivered) as u64,
                            Ordering::Relaxed,
                        );
                    }
                }));
            }
            let rt = rt.clone();
            let expired = expired.clone();
            let drops = drops.clone();
            Some(Box::pin(async move {
                let guard = rt.read().await;
                let count = packets.len();
                packets.retain(|pkt| {
                    !expired.load(Ordering::Relaxed)
                        && parse_ip_source(mesh_protocol::gso::ip_payload(pkt))
                            .is_ok_and(|ip| guard.is_source_authorized(&peer, ip))
                });
                if packets.len() < count {
                    drops.fetch_add((count - packets.len()) as u64, Ordering::Relaxed);
                }
                drop(guard);
                let (delivered, err) = device.send_batch_counted(packets).await;
                if err.is_some() {
                    drops.fetch_add(
                        packets.len().saturating_sub(delivered) as u64,
                        Ordering::Relaxed,
                    );
                }
            }))
        })
    };
    let single: mesh_dataplane::FastRxSink = Arc::new(move |from_peer, pkt| {
        if policy_expired.load(Ordering::Relaxed) {
            datagram_drops.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        let Ok(src_ip) = parse_ip_source(pkt) else {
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
