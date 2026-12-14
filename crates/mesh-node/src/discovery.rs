use crate::forwarding::Sessions;
use crate::path_filter::PathFilter;
use mesh_control::ControlClient;
use mesh_dataplane::{AddressFamily, PathIdentity, TransportKind};
use mesh_protocol::{CandidateTransport, NodeId};
use mesh_transport::{QuicTransport, TcpPeerListener, connect_tcp_peer_from};
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::task::JoinSet;
use tracing::{debug, warn};
pub(crate) async fn accept(
    quic_ep: &Arc<QuicTransport>,
    tcp_listener: &TcpPeerListener,
    sessions: &Sessions,
    inner_mtu: u16,
    filter: PathFilter<'_>,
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
                    if !filter.allows(remote.ip()) || conn.local_ip().is_some_and(|ip| !filter.allows(ip)) {
                        continue;
                    }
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
            match tcp_listener.accept_with_addresses().await {
                Ok((conn, local, remote)) => {
                    if !filter.allows(local.ip()) || !filter.allows(remote.ip()) {
                        continue;
                    }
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
    pub filter: PathFilter<'a>,
    pub sessions: &'a Sessions,
    pub local_node_id: NodeId,
    pub inner_mtu: u16,
    pub client: &'a ControlClient,
    pub uuid: &'a str,
    pub tls: &'a Arc<rustls::ClientConfig>,
    pub server_tls: &'a Arc<rustls::ServerConfig>,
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
                    };
                    let matching_locals = self.filter.sources(local_phys_ips, cand.addr.ip());
                    for local_ip in matching_locals {
                        if sess
                            .has_active_path_matching(local_ip, cand.addr.ip(), kind)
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
                                if s.has_active_path_matching(local_ip, cand.addr.ip(), kind)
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
                                                },
                                            )
                                            .await;
                                    }
                                }
                            }
                        });
                    }
                }
            }
        }
    }
}
