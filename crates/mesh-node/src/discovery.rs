use crate::forwarding::Sessions;
use mesh_control::ControlClient;
use mesh_dataplane::{AddressFamily, PathIdentity, TransportKind};
use mesh_protocol::{CandidateTransport, DeviceIdentity, NetworkSnapshot, NodeId};
use mesh_transport::{QuicTransport, TcpPeerListener, connect_tcp_peer_from};
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{sync::RwLock, task::JoinSet};
use tracing::{debug, warn};
pub(crate) async fn accept(
    quic_ep: &Arc<QuicTransport>,
    tcp_listener: &TcpPeerListener,
    sessions: &Sessions,
    inner_mtu: u16,
) {
    // QUIC accept loop
    let quic_accept = async {
        let q = quic_ep.clone();
        let sessions_q = sessions;
        let mut pending = JoinSet::new();
        loop {
            match q.accept(inner_mtu).await {
                Ok(conn) => {
                    let peer_id = conn.peer_node_id();
                    let remote = conn.remote_addr();
                    if let Some(sess) = sessions_q.read().await.get(&peer_id).cloned() {
                        while pending.try_join_next().is_some() {}
                        pending.spawn(async move {
                            let _ = sess
                                .attach_quic_path(
                                    conn,
                                    PathIdentity {
                                        transport: TransportKind::Quic,
                                        family: AddressFamily::from_addr(remote),
                                        local_addr: None,
                                        remote_addr: remote,
                                        relay_node_id: None,
                                    },
                                )
                                .await;
                        });
                    } else {
                        warn!(%peer_id, "rejected QUIC connection from unauthorized/revoked peer");
                        conn.close("unauthorized");
                    }
                }
                Err(e) => debug!(error = %e, "quic accept error"),
            }
        }
    };

    let tcp_accept = async {
        let sessions_t = sessions;
        let mut pending = JoinSet::new();
        loop {
            match tcp_listener.accept().await {
                Ok((conn, remote)) => {
                    let peer_id = conn.peer_node_id();
                    if let Some(sess) = sessions_t.read().await.get(&peer_id).cloned() {
                        while pending.try_join_next().is_some() {}
                        pending.spawn(async move {
                            let _ = sess
                                .attach_tcp_path(
                                    conn,
                                    PathIdentity {
                                        transport: TransportKind::Tcp,
                                        family: AddressFamily::from_addr(remote),
                                        local_addr: None,
                                        remote_addr: remote,
                                        relay_node_id: None,
                                    },
                                )
                                .await;
                        });
                    } else {
                        warn!(%peer_id, "rejected TCP connection from unauthorized/revoked peer");
                    }
                }
                Err(e) => debug!(error = %e, "tcp accept error"),
            }
        }
    };

    tokio::select! {
        _ = quic_accept => {},
        _ = tcp_accept => {},
    }
}

pub(crate) struct Discovery<'a> {
    pub sessions: &'a Sessions,
    pub local_node_id: NodeId,
    pub inner_mtu: u16,
    pub client: &'a ControlClient,
    pub uuid: &'a str,
    pub tls: &'a Arc<rustls::ClientConfig>,
    pub server_tls: &'a Arc<rustls::ServerConfig>,
    pub relay_outer: &'a Arc<rustls::ClientConfig>,
    pub relay_client: &'a Arc<rustls::ClientConfig>,
    pub relay_server: &'a Arc<rustls::ServerConfig>,
}
impl Discovery<'_> {
    pub async fn direct(
        &self,
        pending: &mut JoinSet<()>,
        quic: &Arc<QuicTransport>,
        local_phys_ips: &[IpAddr],
    ) {
        let local_node_id = self.local_node_id;
        let inner_mtu = self.inner_mtu;
        if let Ok(all_cands) = self.client.get_endpoints(self.uuid).await {
            for (peer_id, cands) in all_cands {
                if peer_id == local_node_id {
                    continue;
                }
                let Some(sess) = self.sessions.read().await.get(&peer_id).cloned() else {
                    continue;
                };
                if sess.active_path_count().await >= 6 {
                    continue;
                }
                for cand in cands {
                    let kind = match cand.transport {
                        CandidateTransport::Quic => TransportKind::Quic,
                        CandidateTransport::Tcp => TransportKind::Tcp,
                        CandidateTransport::RelayTcp => continue,
                    };
                    let matching_locals: Vec<Option<IpAddr>> = {
                        let same_fam: Vec<IpAddr> = local_phys_ips
                            .iter()
                            .copied()
                            .filter(|ip| ip.is_ipv4() == cand.addr.is_ipv4())
                            .collect();
                        if same_fam.len() > 1 {
                            same_fam.into_iter().map(Some).collect()
                        } else {
                            vec![None]
                        }
                    };

                    for local_ip in matching_locals {
                        if sess
                            .has_active_path_matching(local_ip, cand.addr.ip(), kind, None)
                            .await
                        {
                            continue;
                        }
                        let s = sess.clone();
                        let q = quic.clone();
                        let tls = self.tls.clone();
                        let srv_tls = self.server_tls.clone();
                        let stagger = if local_node_id > peer_id {
                            Duration::from_millis(1200)
                        } else {
                            Duration::ZERO
                        };
                        pending.spawn(async move {
                            if !stagger.is_zero() {
                                tokio::time::sleep(stagger).await;
                                if s.has_active_path_matching(local_ip, cand.addr.ip(), kind, None)
                                    .await
                                {
                                    return;
                                }
                            }
                            match kind {
                                TransportKind::Quic => {
                                    let conn_res = if let Some(lip) = local_ip {
                                        // Secondary NIC source-bound ephemeral QUIC endpoint
                                        match QuicTransport::bind(
                                            SocketAddr::new(lip, 0),
                                            srv_tls,
                                            tls,
                                        ) {
                                            Ok(ep) => {
                                                ep.connect(cand.addr, peer_id, inner_mtu).await
                                            }
                                            Err(e) => Err(e),
                                        }
                                    } else {
                                        q.connect(cand.addr, peer_id, inner_mtu).await
                                    };
                                    if let Ok(conn) = conn_res {
                                        let _ = s
                                            .attach_quic_path(
                                                conn,
                                                PathIdentity {
                                                    transport: TransportKind::Quic,
                                                    family: AddressFamily::from_addr(cand.addr),
                                                    local_addr: local_ip
                                                        .map(|ip| SocketAddr::new(ip, 0)),
                                                    remote_addr: cand.addr,
                                                    relay_node_id: None,
                                                },
                                            )
                                            .await;
                                    }
                                }
                                TransportKind::Tcp => {
                                    if let Ok(conn) = connect_tcp_peer_from(
                                        local_ip, cand.addr, peer_id, tls, inner_mtu,
                                    )
                                    .await
                                    {
                                        let _ = s
                                            .attach_tcp_path(
                                                conn,
                                                PathIdentity {
                                                    transport: TransportKind::Tcp,
                                                    family: AddressFamily::from_addr(cand.addr),
                                                    local_addr: local_ip
                                                        .map(|ip| SocketAddr::new(ip, 0)),
                                                    remote_addr: cand.addr,
                                                    relay_node_id: None,
                                                },
                                            )
                                            .await;
                                    }
                                }
                                TransportKind::RelayTcp => {}
                            }
                        });
                    }
                }
            }
        }
    }
    pub async fn relays(
        &self,
        pending: &mut JoinSet<()>,
        snapshot: &RwLock<NetworkSnapshot>,
        identity: &DeviceIdentity,
    ) {
        let local_node_id = self.local_node_id;
        let inner_mtu = self.inner_mtu;
        if let Ok(offers) = self
            .client
            .poll_relay_offers(self.uuid, local_node_id)
            .await
        {
            for offer in offers {
                if let Some(sess) = self
                    .sessions
                    .read()
                    .await
                    .get(&offer.initiator_node_id)
                    .cloned()
                {
                    if sess
                        .has_active_path_matching(
                            None,
                            offer.relay_addr.ip(),
                            TransportKind::RelayTcp,
                            Some(offer.relay_node_id),
                        )
                        .await
                    {
                        continue;
                    }
                    let ro = self.relay_outer.clone();
                    let ric = self.relay_client.clone();
                    let ris = self.relay_server.clone();
                    pending.spawn(async move {
                        if let Ok(conn) = mesh_relay::connect_via_relay(
                            offer.relay_addr,
                            offer.relay_node_id,
                            offer.initiator_node_id,
                            offer.ticket,
                            ro,
                            ric,
                            ris,
                            false,
                            inner_mtu,
                        )
                        .await
                        {
                            let _ = sess
                                .attach_tcp_path(
                                    conn,
                                    PathIdentity {
                                        transport: TransportKind::RelayTcp,
                                        family: AddressFamily::from_addr(offer.relay_addr),
                                        local_addr: None,
                                        remote_addr: offer.relay_addr,
                                        relay_node_id: Some(offer.relay_node_id),
                                    },
                                )
                                .await;
                        }
                    });
                }
            }
        }

        let relays_list = snapshot.read().await.relays.clone();
        if !relays_list.is_empty() {
            let peer_ids: Vec<NodeId> = self.sessions.read().await.keys().copied().collect();
            for peer_id in peer_ids {
                if local_node_id >= peer_id {
                    continue; // deterministic initiator
                }
                let Some(sess) = self.sessions.read().await.get(&peer_id).cloned() else {
                    continue;
                };
                for relay in &relays_list {
                    if relay.node_id == local_node_id || relay.node_id == peer_id {
                        continue;
                    }
                    let Some(&relay_addr) = relay.data_addrs.first() else {
                        continue;
                    };
                    if sess
                        .has_active_path_matching(
                            None,
                            relay_addr.ip(),
                            TransportKind::RelayTcp,
                            Some(relay.node_id),
                        )
                        .await
                    {
                        continue;
                    }
                    if let Ok(ticket) = self
                        .client
                        .request_relay_ticket(self.uuid, identity, relay.node_id, peer_id)
                        .await
                    {
                        let s = sess.clone();
                        let relay_id = relay.node_id;
                        let ro = self.relay_outer.clone();
                        let ric = self.relay_client.clone();
                        let ris = self.relay_server.clone();
                        pending.spawn(async move {
                            if let Ok(conn) = mesh_relay::connect_via_relay(
                                relay_addr, relay_id, peer_id, ticket, ro, ric, ris, true,
                                inner_mtu,
                            )
                            .await
                            {
                                let _ = s
                                    .attach_tcp_path(
                                        conn,
                                        PathIdentity {
                                            transport: TransportKind::RelayTcp,
                                            family: AddressFamily::from_addr(relay_addr),
                                            local_addr: None,
                                            remote_addr: relay_addr,
                                            relay_node_id: Some(relay_id),
                                        },
                                    )
                                    .await;
                            }
                        });
                    }
                }
            }
        }
    }
}
