mod dial;
pub mod error;
pub mod rpc;
pub mod store;

pub use error::ControlError;
pub use rpc::{ControlClient, ControlRpcRequest, ControlRpcResponse, serve_control_rpc};
pub use store::{ControlStore, CreatedNetwork, JoinRequestRecord, NetworkSummary};

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_protocol::{
        CandidateTransport, DeviceIdentity, EndpointCandidate, MemberRole, SnapshotVerifierState,
        snapshot::JOIN_REQUEST_DOMAIN,
    };
    use std::net::Ipv4Addr;

    #[test]
    fn topology_requires_active_membership_and_expires() {
        let store = ControlStore::open_in_memory().unwrap();
        let net = store.create_network("10.1.0.0/24", None, [1; 32]).unwrap();
        let uuid = &net.network_uuid_hex;
        let id = DeviceIdentity::from_secret_bytes([3; 32]);
        assert!(
            store
                .report_links(uuid, id.node_id(), true, None, None, vec![], 30)
                .is_err()
        );
        store
            .ensure_member_approved(uuid, &id, None, vec![MemberRole::Member])
            .unwrap();
        store
            .report_links(
                uuid,
                id.node_id(),
                false,
                Some(-1.),
                Some(12.),
                [-1., f32::NAN]
                    .map(|jitter_ms| mesh_protocol::LinkMetric {
                        neighbor_node_id: mesh_protocol::NodeId([9; 32]),
                        rtt_ms: 1.,
                        loss_rate: 0.,
                        effective_mbps: 200.,
                        jitter_ms,
                        degraded: false,
                        bandwidth_measured: false,
                    })
                    .to_vec(),
                30,
            )
            .unwrap();
        let reports = store.get_topology(uuid).unwrap();
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].node_id, id.node_id());
        assert_eq!(reports[0].virtual_ip, Ipv4Addr::new(10, 1, 0, 2));
        assert!(!reports[0].allow_relay);
        assert!(reports[0].links.is_empty());
        assert_eq!(reports[0].relay_up_mbps, None);
        assert_eq!(reports[0].relay_down_mbps, Some(12.));
        assert!(store.get_topology("other").unwrap().is_empty());
        store
            .report_links(uuid, id.node_id(), true, None, None, vec![], 0)
            .unwrap();
        assert!(store.get_topology(uuid).unwrap().is_empty());
    }

    #[test]
    fn member_changes_are_scoped_and_revisioned() {
        let store = ControlStore::open_in_memory().unwrap();
        let first = store.create_network("10.1.0.0/24", None, [1; 32]).unwrap();
        let second = store.create_network("10.2.0.0/24", None, [2; 32]).unwrap();
        let id = DeviceIdentity::from_secret_bytes([3; 32]);
        let uuid = &second.network_uuid_hex;
        store
            .ensure_member_approved(uuid, &id, None, vec![MemberRole::Member])
            .unwrap();
        assert!(
            store
                .update_member(
                    &first.network_uuid_hex,
                    &id.node_id(),
                    Some("wrong".into()),
                    None
                )
                .is_err()
        );
        let roles = vec![MemberRole::Admin, MemberRole::Admin];
        assert_eq!(
            store
                .update_member(uuid, &id.node_id(), Some("router".into()), Some(roles))
                .unwrap(),
            3
        );
        let networks = store.list_networks().unwrap();
        assert_eq!(networks[0].network_id, first.network_id.encode());
        assert_eq!((networks[0].revision, networks[0].active_members), (1, 0));
        assert_eq!((networks[1].revision, networks[1].active_members), (3, 1));
        let snapshot = store
            .build_signed_snapshot(uuid)
            .unwrap()
            .verify(
                &second.network_id.key(),
                chrono::Utc::now().timestamp(),
                None,
            )
            .unwrap();
        assert_eq!(snapshot.members[0].nickname.as_deref(), Some("router"));
        assert_eq!(
            snapshot.members[0].roles,
            [MemberRole::Member, MemberRole::Admin]
        );
        store.revoke_member(uuid, &id.node_id()).unwrap();
        assert!(
            store
                .update_member(uuid, &id.node_id(), None, Some(vec![]))
                .is_err()
        );
    }

    #[test]
    fn route_changes_commit_once_or_roll_back() {
        let store = ControlStore::open_in_memory().unwrap();
        let net = store.create_network("10.1.0.0/24", None, [1; 32]).unwrap();
        let uuid = &net.network_uuid_hex;
        let id = DeviceIdentity::from_secret_bytes([3; 32]);
        let node = id.node_id();
        store
            .ensure_member_approved(uuid, &id, None, vec![MemberRole::Member])
            .unwrap();
        let old = "192.168.1.0/24";
        let new = "192.168.2.0/24";
        store.approve_route(uuid, old, &node, false).unwrap();
        store
            .approve_route(uuid, "192.168.3.0/24", &node, false)
            .unwrap();
        for invalid in ["bad", "10.1.0.0/16", "192.168.3.0/24", "192.168.3.0/25"] {
            assert!(store.update_route(uuid, old, invalid, &node, true).is_err());
        }
        let unknown = DeviceIdentity::from_secret_bytes([4; 32]).node_id();
        assert!(store.update_route(uuid, old, new, &unknown, true).is_err());
        assert_eq!(store.update_route(uuid, old, new, &node, true).unwrap(), 5);
        let snapshot = store
            .build_signed_snapshot(uuid)
            .unwrap()
            .verify(&net.network_id.key(), chrono::Utc::now().timestamp(), None)
            .unwrap();
        assert!(
            snapshot
                .routes
                .iter()
                .any(|r| r.cidr == new && r.snat_enabled)
        );
        assert!(store.delete_route(uuid, old).is_err());
        assert_eq!(store.delete_route(uuid, new).unwrap(), 6);
    }

    #[test]
    fn join_approve_ipam_revoke_cooldown_and_snapshot_flow() {
        let store = ControlStore::open_in_memory().unwrap();
        let net = store
            .create_network("10.203.0.0/24", None, [0u8; 32])
            .unwrap();
        let a = DeviceIdentity::from_secret_bytes([1u8; 32]);
        let b = DeviceIdentity::from_secret_bytes([2u8; 32]);

        assert!(store.issue_member_cert(&net.network_uuid_hex, &a).is_err());

        let ch_a = store.issue_challenge(&net.network_uuid_hex).unwrap();
        let msg_a = format!("{}:{ch_a}", net.network_uuid_hex);
        let sig_a = a.sign_domain(JOIN_REQUEST_DOMAIN, msg_a.as_bytes());
        let req_a = store
            .submit_join_request(
                &net.network_uuid_hex,
                a.public_key_bytes(),
                &ch_a,
                sig_a,
                Some("A".into()),
            )
            .unwrap();
        assert_eq!(req_a.status, "pending");

        assert!(
            store
                .submit_join_request(
                    &net.network_uuid_hex,
                    a.public_key_bytes(),
                    &ch_a,
                    sig_a,
                    None
                )
                .is_err()
        );

        let (ip_a, rev1) = store
            .approve_member(
                &net.network_uuid_hex,
                &a.node_id(),
                vec![MemberRole::Member],
                None,
            )
            .unwrap();
        assert_eq!(ip_a, Ipv4Addr::new(10, 203, 0, 2));
        assert_eq!(rev1, 2);

        let cert_a = store.issue_member_cert(&net.network_uuid_hex, &a).unwrap();
        assert_eq!(cert_a.node_id, a.node_id());

        let signed = store.build_signed_snapshot(&net.network_uuid_hex).unwrap();
        let mut verifier = SnapshotVerifierState::default();
        let now = chrono::Utc::now().timestamp();
        let verified = signed
            .verify(&net.network_id.key(), now, Some(&mut verifier))
            .unwrap();
        assert_eq!(verified.members.len(), 1);
        assert_eq!(verified.members[0].virtual_ip, ip_a);

        let rev2 = store
            .revoke_member(&net.network_uuid_hex, &a.node_id())
            .unwrap();
        assert_eq!(rev2, 3);
        assert!(store.issue_member_cert(&net.network_uuid_hex, &a).is_err());

        let ch_b = store.issue_challenge(&net.network_uuid_hex).unwrap();
        let msg_b = format!("{}:{ch_b}", net.network_uuid_hex);
        let sig_b = b.sign_domain(JOIN_REQUEST_DOMAIN, msg_b.as_bytes());
        store
            .submit_join_request(
                &net.network_uuid_hex,
                b.public_key_bytes(),
                &ch_b,
                sig_b,
                Some("B".into()),
            )
            .unwrap();
        let (ip_b, _) = store
            .approve_member(
                &net.network_uuid_hex,
                &b.node_id(),
                vec![MemberRole::Member],
                None,
            )
            .unwrap();
        assert_eq!(ip_b, Ipv4Addr::new(10, 203, 0, 3));
    }

    #[tokio::test]
    async fn binary_cbor_tls_control_plane_csr_and_relay_ticket_e2e() {
        let store = ControlStore::open_in_memory().unwrap();
        let net = store
            .create_network("10.203.0.0/24", None, [0u8; 32])
            .unwrap();
        let (srv_tls, spki) = store.build_controller_tls(&net.network_uuid_hex).unwrap();
        let (addr, _handle) =
            serve_control_rpc("127.0.0.1:0".parse().unwrap(), srv_tls, store.clone())
                .await
                .unwrap();

        let a = DeviceIdentity::from_secret_bytes([11u8; 32]);
        let b = DeviceIdentity::from_secret_bytes([12u8; 32]);
        let r = DeviceIdentity::from_secret_bytes([69u8; 32]);

        // Wrong SPKI pin MUST be rejected!
        let bad_client = ControlClient::new(addr, [0xFF; 32]).unwrap();
        assert!(
            bad_client
                .request_challenge(&net.network_uuid_hex)
                .await
                .is_err()
        );

        // Pinned SPKI client succeeds over direct CBOR + TLS 1.3 + X25519MLKEM768 (ALPN mesh-control/1)
        let client = ControlClient::new("127.0.0.1:0".parse().unwrap(), spki)
            .unwrap()
            .with_alternatives(&[addr]);
        client
            .submit_join(&net.network_uuid_hex, &a, Some("A".into()))
            .await
            .unwrap();
        assert_eq!(client.server_addr(), addr);
        client
            .submit_join(&net.network_uuid_hex, &b, Some("B".into()))
            .await
            .unwrap();
        client
            .submit_join(&net.network_uuid_hex, &r, Some("69".into()))
            .await
            .unwrap();

        assert!(
            client
                .issue_or_renew_credentials(&net.network_uuid_hex, &a)
                .await
                .is_err()
        );

        let (ip_a, _) = store
            .approve_member(
                &net.network_uuid_hex,
                &a.node_id(),
                vec![MemberRole::Member],
                None,
            )
            .unwrap();
        let (ip_b, _) = store
            .approve_member(
                &net.network_uuid_hex,
                &b.node_id(),
                vec![MemberRole::Member],
                None,
            )
            .unwrap();
        let (ip_r, _) = store
            .approve_member(
                &net.network_uuid_hex,
                &r.node_id(),
                vec![MemberRole::Member],
                None,
            )
            .unwrap();
        assert_ne!(ip_a, ip_b);
        assert_ne!(ip_b, ip_r);

        let (bundle_a, leased_ip) = client
            .issue_or_renew_credentials(&net.network_uuid_hex, &a)
            .await
            .unwrap();
        assert_eq!(leased_ip, ip_a);
        assert_eq!(
            mesh_transport::extract_node_id_from_cert_der(bundle_a.leaf_cert_der.as_ref()).unwrap(),
            a.node_id()
        );

        client
            .put_endpoints(
                &net.network_uuid_hex,
                a.node_id(),
                vec![EndpointCandidate {
                    addr: "192.168.2.10:4433".parse().unwrap(),
                    transport: CandidateTransport::Quic,
                    ttl_secs: 60,
                    observed_at: chrono::Utc::now().timestamp(),
                }],
                60,
            )
            .await
            .unwrap();
        let cands = client.get_endpoints(&net.network_uuid_hex).await.unwrap();
        assert_eq!(cands.len(), 1);

        client
            .report_links(
                &net.network_uuid_hex,
                a.node_id(),
                true,
                Some(5.),
                Some(f32::INFINITY),
                vec![mesh_protocol::LinkMetric {
                    neighbor_node_id: r.node_id(),
                    rtt_ms: 12.5,
                    loss_rate: 0.01,
                    effective_mbps: 20.0,
                    jitter_ms: 0.,
                    degraded: false,
                    bandwidth_measured: false,
                }],
                30,
            )
            .await
            .unwrap();
        let reports = client.get_topology(&net.network_uuid_hex).await.unwrap();
        assert_eq!(reports[0].virtual_ip, ip_a);
        assert_eq!(reports[0].relay_up_mbps, Some(5.));
        assert_eq!(reports[0].relay_down_mbps, None);
        assert_eq!(reports[0].links[0].neighbor_node_id, r.node_id());
        assert_eq!(reports[0].links[0].rtt_ms, 12.5);

        store
            .revoke_member(&net.network_uuid_hex, &a.node_id())
            .unwrap();
        assert!(
            client
                .issue_or_renew_credentials(&net.network_uuid_hex, &a)
                .await
                .is_err()
        );
    }

    #[test]
    fn snapshot_cache_returns_identical_bytes_for_same_revision() {
        let store = ControlStore::open_in_memory().unwrap();
        let net = store
            .create_network("10.203.0.0/24", None, [0u8; 32])
            .unwrap();
        let s1 = store.build_signed_snapshot(&net.network_uuid_hex).unwrap();
        let mut verifier = SnapshotVerifierState::default();
        let now = chrono::Utc::now().timestamp();
        let v1 = s1
            .verify(&net.network_id.key(), now, Some(&mut verifier))
            .unwrap();

        // Subsequent polls at the same revision must return byte-identical CBOR and pass verification.
        let s2 = store.build_signed_snapshot(&net.network_uuid_hex).unwrap();
        assert_eq!(s1.payload_cbor, s2.payload_cbor);
        let v2 = s2
            .verify(&net.network_id.key(), now + 5, Some(&mut verifier))
            .unwrap();
        assert_eq!(v1.revision, v2.revision);
    }
}
