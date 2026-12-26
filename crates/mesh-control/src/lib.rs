mod dial;
pub mod error;
pub mod ipam;
pub mod rpc;
pub mod store;
pub mod upgrade;

pub use error::ControlError;
pub use rpc::{ControlClient, ControlRpcRequest, ControlRpcResponse, RpcAuth, serve_control_rpc};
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
        assert!(
            "10.1.0.0/24"
                .parse::<ipnet::Ipv4Net>()
                .unwrap()
                .contains(&reports[0].virtual_ip)
        );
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
                    None,
                    None
                )
                .is_err()
        );
        let roles = vec![MemberRole::Admin, MemberRole::Admin];
        assert_eq!(
            store
                .update_member(
                    uuid,
                    &id.node_id(),
                    Some("router".into()),
                    Some(roles),
                    None
                )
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
                .update_member(uuid, &id.node_id(), None, Some(vec![]), None)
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
        let net_v4: ipnet::Ipv4Net = "10.203.0.0/24".parse().unwrap();
        assert!(net_v4.contains(&ip_a) && ip_a != net_v4.network() && ip_a != net_v4.broadcast());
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
        assert!(net_v4.contains(&ip_b) && ip_b != ip_a);
    }

    #[test]
    fn dynamic_pools_ipv6_rfc4193_and_member_ip_management() {
        use mesh_protocol::{IpAssignmentConfig, Ipv4Pool, Ipv6Pool, rfc4193_address};
        let store = ControlStore::open_in_memory().unwrap();
        let cfg = IpAssignmentConfig {
            ipv4_auto_assign: true,
            ipv4_pools: vec![Ipv4Pool {
                cidr: "10.50.0.0/24".into(),
                start: Some(Ipv4Addr::new(10, 50, 0, 10)),
                end: Some(Ipv4Addr::new(10, 50, 0, 20)),
            }],
            ipv6_rfc4193: true,
            ipv6_auto_assign: true,
            ipv6_pools: vec![Ipv6Pool {
                cidr: "fd00:50::/64".into(),
                start: None,
                end: None,
            }],
        };
        let net = store
            .create_network_with_config(cfg.clone(), Some(1280), [5u8; 32])
            .unwrap();
        let uuid = &net.network_uuid_hex;

        let a = DeviceIdentity::from_secret_bytes([21u8; 32]);
        let b = DeviceIdentity::from_secret_bytes([22u8; 32]);
        let ch_a = store.issue_challenge(uuid).unwrap();
        let sig_a = a.sign_domain(JOIN_REQUEST_DOMAIN, format!("{uuid}:{ch_a}").as_bytes());
        store
            .submit_join_request(uuid, a.public_key_bytes(), &ch_a, sig_a, Some("A".into()))
            .unwrap();
        let (ips_a, _) = store
            .approve_member_with_ips(uuid, &a.node_id(), vec![MemberRole::Member], None)
            .unwrap();
        // Expect 1 IPv4 in [10..=20], 1 RFC4193 /88, and 1 IPv6 from fd00:50::/64
        assert_eq!(ips_a.len(), 3);
        let expected_rfc =
            ipnet::IpNet::V6(rfc4193_address(&net.network_id.network_uuid, &a.node_id()));
        assert!(ips_a.contains(&expected_rfc));

        // Update network pool to a brand new IPv4 CIDR; existing member A keeps its old IPs!
        let new_cfg = IpAssignmentConfig {
            ipv4_auto_assign: true,
            ipv4_pools: vec![Ipv4Pool {
                cidr: "10.60.0.0/24".into(),
                start: None,
                end: None,
            }],
            ipv6_rfc4193: true,
            ipv6_auto_assign: false,
            ipv6_pools: vec![],
        };
        store
            .update_network_ip_config(uuid, new_cfg, Some(1280))
            .unwrap();

        let ch_b = store.issue_challenge(uuid).unwrap();
        let sig_b = b.sign_domain(JOIN_REQUEST_DOMAIN, format!("{uuid}:{ch_b}").as_bytes());
        store
            .submit_join_request(uuid, b.public_key_bytes(), &ch_b, sig_b, Some("B".into()))
            .unwrap();
        let (ips_b, _) = store
            .approve_member_with_ips(uuid, &b.node_id(), vec![MemberRole::Member], None)
            .unwrap();
        assert_eq!(ips_b.len(), 2);
        assert!(ips_b.iter().any(|n| matches!(n, ipnet::IpNet::V4(v4) if "10.60.0.0/24".parse::<ipnet::Ipv4Net>().unwrap().contains(&v4.addr()))));

        // Manually edit member B's IPs to include a custom static IPv4 + IPv6
        store
            .update_member(
                uuid,
                &b.node_id(),
                None,
                None,
                Some(vec!["10.60.0.99/24".into(), "fd00:99::99/64".into()]),
            )
            .unwrap();
        // Conflict with B's IP must be rejected when editing A
        assert!(
            store
                .update_member(
                    uuid,
                    &a.node_id(),
                    None,
                    None,
                    Some(vec!["10.60.0.99/24".into()]),
                )
                .is_err()
        );
        // IPv6 subnet route works
        store
            .approve_route(uuid, "fd00:dead::/48", &a.node_id(), false)
            .unwrap();
        let snap = store
            .build_signed_snapshot(uuid)
            .unwrap()
            .verify(&net.network_id.key(), chrono::Utc::now().timestamp(), None)
            .unwrap();
        assert!(snap.routes.iter().any(|r| r.cidr == "fd00:dead::/48"));
        let mb = snap.member_by_node_id(&b.node_id()).unwrap();
        assert_eq!(mb.managed_ips, vec!["10.60.0.99/24", "fd00:99::99/64"]);
        // A's original IPs were preserved across pool change
        let ma = snap.member_by_node_id(&a.node_id()).unwrap();
        assert_eq!(ma.managed_ips.len(), 3);
    }

    #[test]
    fn update_network_mtu_is_atomic_idempotent_and_enforces_ipv6() {
        let store = ControlStore::open_in_memory().unwrap();
        let net = store
            .create_network("10.70.0.0/24", Some(1200), [6u8; 32])
            .unwrap();
        let uuid = &net.network_uuid_hex;

        // Idempotent update MUST NOT bump revision.
        let (old_mtu, rev1) = store.update_network_mtu(uuid, 1200).unwrap();
        assert_eq!(old_mtu, 1200);
        assert_eq!(rev1, 1);

        // Raising MTU to 1280 bumps revision and preserves IP pools.
        let (old_mtu, rev2) = store.update_network_mtu(uuid, 1280).unwrap();
        assert_eq!(old_mtu, 1200);
        assert_eq!(rev2, 2);
        let (cfg, mtu) = store.get_network_ip_config(uuid).unwrap();
        assert_eq!(mtu, 1280);
        assert_eq!(cfg.ipv4_pools[0].cidr, "10.70.0.0/24");

        // Enable IPv6 RFC4193 -> lowering MTU below 1280 MUST fail.
        let mut v6_cfg = cfg.clone();
        v6_cfg.ipv6_rfc4193 = true;
        let rev3 = store
            .update_network_ip_config(uuid, v6_cfg.clone(), None)
            .unwrap();
        assert_eq!(rev3, 3);
        // Re-saving identical IP config + MTU MUST be idempotent and not bump revision.
        let rev3_again = store
            .update_network_ip_config(uuid, v6_cfg, Some(1280))
            .unwrap();
        assert_eq!(rev3_again, 3);
        assert!(store.update_network_mtu(uuid, 1279).is_err());

        // Out-of-range MTU MUST fail.
        assert!(store.update_network_mtu(uuid, 575).is_err());
        assert!(store.update_network_mtu(uuid, 1501).is_err());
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

        let a = std::sync::Arc::new(DeviceIdentity::from_secret_bytes([11u8; 32]));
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

        // Unauthenticated client MUST be rejected on member-only RPCs
        assert!(client.get_endpoints(&net.network_uuid_hex).await.is_err());
        assert!(client.get_topology(&net.network_uuid_hex).await.is_err());
        assert!(client.get_snapshot(&net.network_uuid_hex).await.is_err());

        let authed_a = client.clone().with_identity(a.clone());
        // Impersonation: member A signing for member B MUST be rejected
        assert!(
            authed_a
                .put_endpoints(&net.network_uuid_hex, b.node_id(), vec![], 60)
                .await
                .is_err()
        );
        assert!(
            authed_a
                .report_links(&net.network_uuid_hex, b.node_id(), true, None, None, vec![], 30)
                .await
                .is_err()
        );

        authed_a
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
        let cands = authed_a.get_endpoints(&net.network_uuid_hex).await.unwrap();
        assert_eq!(cands.len(), 1);

        authed_a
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
        let reports = authed_a.get_topology(&net.network_uuid_hex).await.unwrap();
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
        // Revoked member MUST receive explicit MemberRevoked (410) without leaking active snapshots/endpoints
        assert!(matches!(
            authed_a.get_snapshot(&net.network_uuid_hex).await,
            Err(ControlError::MemberRevoked(_))
        ));
        assert!(matches!(
            authed_a.get_endpoints(&net.network_uuid_hex).await,
            Err(ControlError::MemberRevoked(_))
        ));
        assert!(matches!(
            authed_a.get_topology(&net.network_uuid_hex).await,
            Err(ControlError::MemberRevoked(_))
        ));

        // Replay & out-of-order nonce protection on active member B
        let now = chrono::Utc::now().timestamp();
        let payload_b = mesh_protocol::cbor::to_deterministic_cbor(&(
            &net.network_uuid_hex,
            b.node_id(),
            now,
            100u64,
            &("put_endpoints", Vec::<EndpointCandidate>::new(), 60u32),
        ))
        .unwrap();
        let sig_b = b.sign_domain(b"mesh-rpc-auth-v1", &payload_b);
        store
            .verify_active_member_rpc_auth(
                &net.network_uuid_hex,
                &b.node_id(),
                now,
                100,
                "put_endpoints",
                true,
                &sig_b,
                &payload_b,
            )
            .unwrap();
        // Exact replay (nonce == 100) MUST fail
        assert!(
            store
                .verify_active_member_rpc_auth(
                    &net.network_uuid_hex,
                    &b.node_id(),
                    now,
                    100,
                    "put_endpoints",
                    true,
                    &sig_b,
                    &payload_b,
                )
                .is_err()
        );
        // Out-of-order older nonce (nonce == 99) MUST fail
        let older_payload = mesh_protocol::cbor::to_deterministic_cbor(&(
            &net.network_uuid_hex,
            b.node_id(),
            now,
            99u64,
            &("put_endpoints", Vec::<EndpointCandidate>::new(), 60u32),
        ))
        .unwrap();
        let older_sig = b.sign_domain(b"mesh-rpc-auth-v1", &older_payload);
        assert!(
            store
                .verify_active_member_rpc_auth(
                    &net.network_uuid_hex,
                    &b.node_id(),
                    now,
                    99,
                    "put_endpoints",
                    true,
                    &older_sig,
                    &older_payload,
                )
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

    #[test]
    fn persistent_atomic_rpc_nonces_survive_store_reopen_and_reject_stale_writes() {
        let now = chrono::Utc::now().timestamp();
        let dir = std::env::temp_dir().join(format!(
            "mesh-nonce-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("control.db");
        let a = DeviceIdentity::generate();

        let net_uuid = {
            let store = ControlStore::open(&db_path).unwrap();
            let net = store
                .create_network("10.204.0.0/24", None, [0u8; 32])
                .unwrap();
            store
                .ensure_member_approved(&net.network_uuid_hex, &a, Some("a".into()), vec![])
                .unwrap();

            let cands_new = vec![EndpointCandidate {
                addr: "198.51.100.10:51820".parse().unwrap(),
                transport: mesh_protocol::CandidateTransport::Quic,
                observed_at: now,
                ttl_secs: 60,
            }];
            let payload_101 = mesh_protocol::cbor::to_deterministic_cbor(&(
                &net.network_uuid_hex,
                a.node_id(),
                now,
                101u64,
                &("put_endpoints", &cands_new, 60u32),
            ))
            .unwrap();
            let sig_101 = a.sign_domain(b"mesh-rpc-auth-v1", &payload_101);
            store
                .put_candidates_authed(
                    &net.network_uuid_hex,
                    &a.node_id(),
                    now,
                    101,
                    &sig_101,
                    &payload_101,
                    cands_new,
                    60,
                )
                .unwrap();
            net.network_uuid_hex
        };

        // Reopen DB from disk (simulating controller restart): older nonce 100 MUST still fail
        // and MUST NOT overwrite the newer candidates committed under nonce 101.
        let reopened = ControlStore::open(&db_path).unwrap();
        let cands_old = vec![EndpointCandidate {
            addr: "198.51.100.99:51820".parse().unwrap(),
            transport: mesh_protocol::CandidateTransport::Quic,
            observed_at: now,
            ttl_secs: 60,
        }];
        let payload_100 = mesh_protocol::cbor::to_deterministic_cbor(&(
            &net_uuid,
            a.node_id(),
            now,
            100u64,
            &("put_endpoints", &cands_old, 60u32),
        ))
        .unwrap();
        let sig_100 = a.sign_domain(b"mesh-rpc-auth-v1", &payload_100);
        assert!(
            reopened
                .put_candidates_authed(
                    &net_uuid,
                    &a.node_id(),
                    now,
                    100,
                    &sig_100,
                    &payload_100,
                    cands_old,
                    60,
                )
                .is_err()
        );
        let stored = reopened.get_candidates(&net_uuid).unwrap();
        assert_eq!(stored.len(), 1);
        assert_eq!(
            stored[0].1[0].addr,
            "198.51.100.10:51820".parse::<std::net::SocketAddr>().unwrap()
        );
        drop(reopened);
        let _ = std::fs::remove_dir_all(dir);
    }
}
