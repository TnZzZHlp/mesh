pub mod cbor;
pub mod upgrade;
pub use control::CAP_GRACEFUL_UPGRADE;
pub use upgrade::*;
pub mod control;
pub mod error;
pub mod frame;
pub mod gso;
pub mod identity;
pub mod ip;
pub mod ipv4;
pub mod network_id;
pub mod packet_map;
pub mod snapshot;
mod topology;
pub use topology::{LinkMetric, NodeLinkReport};

pub use control::{
    CAP_FORWARD_V2, CAP_MESH_PING, CAP_PEER_IDLE, CAP_PER_PACKET_SCHED, CAP_QUIC_DATAGRAM,
    CAP_TCP_DATA_LANE, CAP_TCP_FRAMED, CAP_TCP_MULTI_LANE, ControlMessage, DeliveryReport,
    PeerHello, ProbePing, ProbePong,
};
pub use error::ProtocolError;
pub use frame::{
    CONTROL_HEADER_LEN, DATA_HEADER_LEN, DEFAULT_INNER_MTU, DataHeader, FLAG_INTERACTIVE,
    FLAG_REORDER_ELIGIBLE, FORWARD_BASE_HEADER_LEN, FORWARD_V2_AUTH_TAG_LEN,
    FORWARD_V2_BASE_HEADER_LEN, ForwardHeader, ForwardHeaderV2, FrameKind, HopTrace, IPV6_MIN_MTU,
    MAX_CONTROL_FRAME_LEN, MAX_FORWARD_HEADER_LEN, MAX_FORWARD_HOPS, MAX_FORWARD_V2_HEADER_LEN,
    NodeTag, PROTOCOL_VERSION, PingFrame, advance_forward_frame, advance_forward_v2_frame,
    compute_forward_v2_mac, decode_control_frame, decode_data_frame, decode_forward_frame,
    decode_forward_v2_frame, decode_ping_frame, derive_forward_pair_key, encode_control_frame,
    encode_data_datagram, encode_forward_frame, encode_forward_v2_frame, encode_ping_frame,
    validate_tcp_frame_len, verify_forward_v2_mac, wrap_tcp_frame,
};
pub use identity::{
    DeviceIdentity, NodeId, RootKeyFingerprint, sign_with_domain, verify_with_domain,
};
pub use ip::{
    FlowKey, IPPROTO_ICMP, IPPROTO_ICMPV6, IPPROTO_TCP, IPPROTO_UDP, IpVersion, ParsedIp, parse_ip,
    parse_ip_source,
};
pub use ipv4::{ParsedIpv4, parse_ipv4, parse_ipv4_source};
pub use network_id::{NETWORK_ID_VERSION, NetworkId, NetworkKey};
pub use snapshot::{
    BootstrapManifest, CandidateTransport, EndpointCandidate, IpAssignmentConfig, Ipv4Pool,
    Ipv6Pool, MemberRecord, MemberRole, NetworkSnapshot, PeerPathOverride, RouteRecord,
    SignedBootstrapManifest, SignedSnapshot, SignerDelegation, SnapshotVerifierState,
    rfc4193_address, rfc4193_prefix, validate_relay_path,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn relay_path_bounds() {
        let [a, b, c, d, e, f] = [1, 2, 3, 4, 5, 6].map(|i| NodeId([i; 32]));
        assert!(validate_relay_path(a, b, &[]).is_ok());
        assert!(validate_relay_path(a, b, &[c, d, e]).is_ok());
        assert!(validate_relay_path(a, a, &[]).is_err());
        for path in [vec![a], vec![b], vec![c, d, c], vec![c, d, e, f]] {
            assert!(validate_relay_path(a, b, &path).is_err());
        }
    }

    #[test]
    fn ping_frame_limits_and_roundtrip() {
        let [src, relay, dst] = [1, 2, 3].map(|n| Ipv4Addr::new(10, 0, 0, n));
        let frame = PingFrame {
            ping_id: u64::MAX,
            seq: 9,
            is_reply: false,
            src_vip: src,
            dst_vip: dst,
            hop_idx: 0,
            hop_count: 2,
            ttl: 4,
            hops: vec![relay, dst],
            forward_trace: vec![HopTrace {
                from_vip: src,
                to_vip: relay,
                transport: "tcp".into(),
                family: "v6".into(),
                local_addr: None,
                remote_addr: Some("[::1]:9000".into()),
                link_rtt_ms: Some(1.5),
                loss_rate: Some(0.),
                effective_mbps: Some(90.),
                hop_overhead_us: None,
            }],
            return_trace: vec![],
        };
        let encoded = encode_ping_frame(&frame, DEFAULT_INNER_MTU).unwrap();
        assert_eq!(FrameKind::try_from(encoded[0]).unwrap(), FrameKind::Ping);
        assert_eq!(
            decode_ping_frame(&encoded, DEFAULT_INNER_MTU).unwrap(),
            frame
        );
        assert_eq!(
            encoded,
            encode_ping_frame(&frame, DEFAULT_INNER_MTU).unwrap()
        );
        assert!(encode_ping_frame(&frame, 20).is_err());
        assert!(decode_ping_frame(&encoded, 20).is_err());
        let mut trailing = encoded.to_vec();
        trailing.push(0);
        assert!(decode_ping_frame(&trailing, DEFAULT_INNER_MTU).is_err());
        for invalid in [
            PingFrame {
                hop_idx: 2,
                ..frame.clone()
            },
            PingFrame {
                ttl: 0,
                ..frame.clone()
            },
            PingFrame {
                hop_count: 0,
                hops: vec![],
                ..frame.clone()
            },
            PingFrame {
                hop_count: 1,
                ..frame.clone()
            },
            PingFrame {
                hops: vec![dst; 5],
                hop_count: 5,
                ..frame.clone()
            },
            PingFrame {
                forward_trace: vec![frame.forward_trace[0].clone(); 5],
                ..frame.clone()
            },
        ] {
            assert!(encode_ping_frame(&invalid, DEFAULT_INNER_MTU).is_err());
            let mut raw = vec![4];
            ciborium::into_writer(&invalid, &mut raw).unwrap();
            assert!(decode_ping_frame(&raw, DEFAULT_INNER_MTU).is_err());
        }
    }

    #[test]
    fn node_id_deterministic_and_debug_redacts_key() {
        let id = DeviceIdentity::from_secret_bytes([7u8; 32]);
        let id2 = DeviceIdentity::from_secret_bytes([7u8; 32]);
        assert_eq!(id.node_id(), id2.node_id());
        let dbg = format!("{id:?}");
        assert!(dbg.contains("REDACTED"));
        let parsed: NodeId = id.node_id().to_string().parse().unwrap();
        assert_eq!(parsed, id.node_id());
    }

    #[test]
    fn network_id_crockford_roundtrip_and_checksum() {
        let root = DeviceIdentity::from_secret_bytes([1u8; 32]);
        let fp = RootKeyFingerprint::from_verifying_key(&root.verifying_key());
        let net_id = NetworkId::new_random(fp, [0xAB; 32]);
        let encoded = net_id.encode();
        assert!(encoded.starts_with("mesh1-"));
        let decoded = NetworkId::decode(&encoded).unwrap();
        assert_eq!(decoded, net_id);

        // Case-insensitive and Crockford O->0, I/L->1 normalization
        let lower = encoded.to_lowercase();
        assert_eq!(NetworkId::decode(&lower).unwrap(), net_id);

        // Corrupted character must fail checksum
        let mut bad = encoded.clone();
        let last = bad.pop().unwrap();
        bad.push(if last == '0' { '2' } else { '0' });
        assert!(NetworkId::decode(&bad).is_err());

        // Changing bootstrap endpoint preserves NetworkKey
        let rotated = net_id.with_bootstrap_endpoint([0xCD; 32]);
        assert_eq!(net_id.key(), rotated.key());
        assert_ne!(net_id, rotated);
    }

    #[test]
    fn forward_wire_limits_and_advancement() {
        let h = ForwardHeader {
            kind: FrameKind::Forward,
            hop_idx: 0,
            hop_count: 4,
            ttl: 4,
            src_vip: Ipv4Addr::LOCALHOST,
            hops: [1, 2, 3, 4].map(Ipv4Addr::from),
        };
        let mut frame = encode_forward_frame(&h, b"ip", 2).unwrap();
        assert_eq!(MAX_FORWARD_HEADER_LEN, DATA_HEADER_LEN);
        assert_eq!(frame.len(), 26);
        assert_eq!(&frame[..8], &[3, 0, 4, 4, 127, 0, 0, 1]);
        assert_eq!(decode_forward_frame(&frame, 2).unwrap(), (h, &b"ip"[..]));
        for (idx, value) in [(0, 1), (1, 4), (2, 0), (2, 5), (3, 0)] {
            let mut bad = frame.to_vec();
            bad[idx] = value;
            assert!(decode_forward_frame(&bad, 2).is_err());
        }
        for n in 0..=24 {
            assert!(decode_forward_frame(&frame[..n], 2).is_err());
        }
        assert!(encode_forward_frame(&h, b"", 2).is_err());
        assert!(encode_forward_frame(&h, b"ip", 1).is_err());
        assert!(decode_forward_frame(&frame, 1).is_err());
        let short = encode_forward_frame(&ForwardHeader { ttl: 1, ..h }, b"ip", 2).unwrap();
        assert!(advance_forward_frame(&short, 2).is_err());
        for i in 1..4 {
            let (vip, next) = advance_forward_frame(&frame, 2).unwrap();
            assert_eq!(vip, h.hops[i]);
            let (header, payload) = decode_forward_frame(&next, 2).unwrap();
            assert_eq!((header.hop_idx, header.ttl), (i as u8, 4 - i as u8));
            assert_eq!(payload, b"ip");
            frame = next;
        }
        assert!(advance_forward_frame(&frame, 2).is_err());
    }

    #[test]
    fn data_header_framing_and_strict_rejection() {
        let hdr = DataHeader::new(FLAG_INTERACTIVE | FLAG_REORDER_ELIGIBLE, 42, 7, 99);
        let payload = vec![0x45u8; 64];
        let dgram = encode_data_datagram(&hdr, &payload, DEFAULT_INNER_MTU).unwrap();
        assert_eq!(dgram.len(), DATA_HEADER_LEN + 64);
        let (decoded_hdr, decoded_payload) = decode_data_frame(&dgram, DEFAULT_INNER_MTU).unwrap();
        assert_eq!(decoded_hdr, hdr);
        assert_eq!(decoded_payload, payload.as_slice());

        // Non-zero reserved bytes must be rejected
        let mut bad = dgram.to_vec();
        bad[2] = 1;
        assert!(matches!(
            decode_data_frame(&bad, DEFAULT_INNER_MTU),
            Err(ProtocolError::NonZeroReserved(_))
        ));

        // Reserved flag bits must be rejected
        let mut bad_flags = dgram.to_vec();
        bad_flags[1] = 0b1000_0000;
        assert!(matches!(
            decode_data_frame(&bad_flags, DEFAULT_INNER_MTU),
            Err(ProtocolError::NonZeroReserved(_))
        ));

        // Oversized payload must be rejected
        let too_big = vec![0u8; usize::from(DEFAULT_INNER_MTU) + 1];
        assert!(matches!(
            encode_data_datagram(&hdr, &too_big, DEFAULT_INNER_MTU),
            Err(ProtocolError::FrameTooLarge { .. })
        ));
    }

    #[test]
    fn snapshot_signing_anti_rollback_and_conflict() {
        let root = DeviceIdentity::from_secret_bytes([10u8; 32]);
        let signer = DeviceIdentity::from_secret_bytes([20u8; 32]);
        let member = DeviceIdentity::from_secret_bytes([30u8; 32]);
        let root_fp = RootKeyFingerprint::from_verifying_key(&root.verifying_key());
        let net_id = NetworkId::new_random(root_fp, [0u8; 32]);
        let now = 1_700_000_000;

        let delegation = SignerDelegation::create(
            root.signing_key(),
            net_id.network_uuid,
            signer.public_key_bytes(),
            "snapshot-signer",
            now,
            now + 86400,
        )
        .unwrap();

        let snap1 = NetworkSnapshot {
            version: 1,
            network_uuid: net_id.network_uuid,
            root_fingerprint: root_fp,
            revision: 5,
            issued_at: now,
            expires_at: now + 3600,
            inner_mtu: DEFAULT_INNER_MTU,
            network_cidr: "10.203.0.0/24".into(),
            members: vec![MemberRecord {
                node_id: member.node_id(),
                ed25519_pubkey: member.public_key_bytes(),
                virtual_ip: Ipv4Addr::new(10, 203, 0, 11),
                roles: vec![MemberRole::Member],
                nickname: Some("A".into()),
                managed_ips: vec![],
            }],
            routes: vec![],
            peer_path_overrides: vec![],
            ip_config: None,
        };

        let bytes = crate::cbor::to_deterministic_cbor(&snap1).unwrap();
        assert!(
            !bytes
                .windows(b"peer_path_overrides".len())
                .any(|w| w == b"peer_path_overrides")
        );
        assert_eq!(
            crate::cbor::from_cbor::<NetworkSnapshot>(&bytes).unwrap(),
            snap1
        );
        let mut configured = snap1.clone();
        configured.peer_path_overrides.push(PeerPathOverride {
            src_node_id: member.node_id(),
            dst_node_id: NodeId([1; 32]),
            relays: vec![NodeId([2; 32])],
        });
        assert_eq!(
            SignedSnapshot::sign(&configured, signer.signing_key(), delegation.clone())
                .unwrap()
                .verify(&net_id.key(), now, None)
                .unwrap(),
            configured
        );
        let signed1 =
            SignedSnapshot::sign(&snap1, signer.signing_key(), delegation.clone()).unwrap();
        let mut verifier = SnapshotVerifierState::default();
        let verified = signed1
            .verify(&net_id.key(), now + 10, Some(&mut verifier))
            .unwrap();
        assert_eq!(verified.revision, 5);

        // Identical revision + identical bytes is accepted
        signed1
            .verify(&net_id.key(), now + 11, Some(&mut verifier))
            .unwrap();

        // Older revision must be rejected (rollback protection)
        let mut old_snap = snap1.clone();
        old_snap.revision = 4;
        let signed_old =
            SignedSnapshot::sign(&old_snap, signer.signing_key(), delegation.clone()).unwrap();
        assert!(matches!(
            signed_old.verify(&net_id.key(), now + 12, Some(&mut verifier)),
            Err(ProtocolError::RevisionRollback { got: 4, seen: 5 })
        ));

        // Same revision with different bytes must be rejected
        let mut conflict_snap = snap1.clone();
        conflict_snap.inner_mtu = 1000;
        let signed_conflict =
            SignedSnapshot::sign(&conflict_snap, signer.signing_key(), delegation.clone()).unwrap();
        assert!(matches!(
            signed_conflict.verify(&net_id.key(), now + 12, Some(&mut verifier)),
            Err(ProtocolError::ConflictingRevision(5))
        ));

        // Expired snapshot must be rejected
        assert!(matches!(
            signed1.verify(&net_id.key(), now + 4000, None),
            Err(ProtocolError::Expired { .. })
        ));
    }

    #[test]
    fn ipv6_parsing_extension_headers_and_fragments() {
        use std::net::{IpAddr, Ipv6Addr};
        // Minimal IPv6 TCP packet (40B header + 4B ports)
        let mut pkt = vec![0u8; 44];
        pkt[0] = 0x60; // version 6
        pkt[4..6].copy_from_slice(&4u16.to_be_bytes()); // payload len
        pkt[6] = IPPROTO_TCP;
        let src = Ipv6Addr::new(0xfd12, 0x3456, 0, 0, 0, 0, 0, 1);
        let dst = Ipv6Addr::new(0xfd12, 0x3456, 0, 0, 0, 0, 0, 2);
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&dst.octets());
        pkt[40..42].copy_from_slice(&50000u16.to_be_bytes());
        pkt[42..44].copy_from_slice(&22u16.to_be_bytes());

        let parsed = parse_ip(&pkt).unwrap();
        assert_eq!(parsed.version, IpVersion::V6);
        assert_eq!(parsed.src_ip, IpAddr::V6(src));
        assert_eq!(parsed.dst_ip, IpAddr::V6(dst));
        assert_eq!(parsed.proto, IPPROTO_TCP);
        assert!(!parsed.is_fragment);
        assert!(parsed.is_interactive_hint);
        let fk = parsed.flow_key.unwrap();
        assert_eq!((fk.src_port, fk.dst_port), (50000, 22));
        assert_eq!(parse_ip_source(&pkt).unwrap(), IpAddr::V6(src));

        // IPv6 with Hop-by-Hop (0) -> Fragment (44, MF=1) -> UDP
        let mut frag = vec![0u8; 40 + 8 + 8 + 8];
        frag[0] = 0x60;
        frag[4..6].copy_from_slice(&24u16.to_be_bytes());
        frag[6] = 0; // Hop-by-Hop
        frag[8..24].copy_from_slice(&src.octets());
        frag[24..40].copy_from_slice(&dst.octets());
        frag[40] = 44; // next = Fragment
        frag[41] = 0; // 8 bytes
        frag[48] = IPPROTO_UDP; // next = UDP
        frag[50..52].copy_from_slice(&1u16.to_be_bytes()); // MF=1
        let parsed_frag = parse_ip(&frag).unwrap();
        assert!(parsed_frag.is_fragment);
        assert!(parsed_frag.flow_key.is_none());
    }

    #[test]
    fn forward_v2_wire_and_rfc4193() {
        let id_a = DeviceIdentity::from_secret_bytes([1; 32]);
        let id_b = DeviceIdentity::from_secret_bytes([2; 32]);
        let id_c = DeviceIdentity::from_secret_bytes([3; 32]);
        let uuid = [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        let k_ac =
            derive_forward_pair_key(id_a.signing_key(), &id_c.public_key_bytes(), &uuid).unwrap();
        let k_ca =
            derive_forward_pair_key(id_c.signing_key(), &id_a.public_key_bytes(), &uuid).unwrap();
        assert_eq!(k_ac, k_ca);
        let a = id_a.node_id().tag();
        let b = id_b.node_id().tag();
        let c = id_c.node_id().tag();
        let mac = compute_forward_v2_mac(&k_ac, &a, &c, b"ipv6-pkt");
        assert!(verify_forward_v2_mac(&k_ca, &a, &c, b"ipv6-pkt", &mac));
        assert!(!verify_forward_v2_mac(&k_ca, &a, &c, b"tampered", &mac));
        let h = ForwardHeaderV2 {
            kind: FrameKind::ForwardV2,
            hop_idx: 0,
            hop_count: 2,
            ttl: 4,
            src_tag: a,
            auth_tag: mac,
            hops: [b, c, [0; 8], [0; 8]],
        };
        let frame = encode_forward_v2_frame(&h, b"ipv6-pkt", DEFAULT_INNER_MTU).unwrap();
        let (dec, payload) = decode_forward_v2_frame(&frame, DEFAULT_INNER_MTU).unwrap();
        assert_eq!(dec, h);
        assert_eq!(payload, b"ipv6-pkt");
        let (next_tag, next_frame) = advance_forward_v2_frame(&frame, DEFAULT_INNER_MTU).unwrap();
        assert_eq!(next_tag, c);
        let (dec2, _) = decode_forward_v2_frame(&next_frame, DEFAULT_INNER_MTU).unwrap();
        assert_eq!((dec2.hop_idx, dec2.ttl, dec2.auth_tag), (1, 3, mac));

        let pfx = rfc4193_prefix(&uuid);
        let addr = rfc4193_address(&uuid, &NodeId([0xaa; 32]));
        assert_eq!(pfx.prefix_len(), 88);
        assert_eq!(addr.prefix_len(), 88);
        assert!(pfx.contains(&addr.addr()));
        assert_eq!(addr.addr().octets()[0], 0xfd);
    }

    #[test]
    fn ipv6_edge_cases_total_len_tail_padding_and_ext_limit() {
        use std::net::Ipv6Addr;
        let src = Ipv6Addr::new(0xfd12, 0, 0, 0, 0, 0, 0, 1);
        let dst = Ipv6Addr::new(0xfd12, 0, 0, 0, 0, 0, 0, 2);

        // L1: payload_len = 65535 -> total_len = 65575 (no u16 truncation)
        let mut jumbo = vec![0u8; 40 + 65535];
        jumbo[0] = 0x60;
        jumbo[4..6].copy_from_slice(&65535u16.to_be_bytes());
        jumbo[6] = IPPROTO_UDP;
        jumbo[8..24].copy_from_slice(&src.octets());
        jumbo[24..40].copy_from_slice(&dst.octets());
        assert_eq!(parse_ip(&jumbo).unwrap().total_len, 65575);

        // L2: tail padding past declared payload_len must not produce a FlowKey
        let mut padded = vec![0u8; 48];
        padded[0] = 0x60;
        padded[4..6].copy_from_slice(&2u16.to_be_bytes()); // only 2 bytes payload (< 4 bytes ports)
        padded[6] = IPPROTO_TCP;
        padded[8..24].copy_from_slice(&src.octets());
        padded[24..40].copy_from_slice(&dst.octets());
        assert!(parse_ip(&padded).unwrap().flow_key.is_none());

        // L3: > 8 extension headers must be rejected
        let mut many_ext = vec![0u8; 40 + 9 * 8];
        many_ext[0] = 0x60;
        many_ext[4..6].copy_from_slice(&((9 * 8) as u16).to_be_bytes());
        many_ext[6] = 0; // Hop-by-Hop
        for i in 0..9 {
            many_ext[40 + i * 8] = if i < 8 { 60 } else { IPPROTO_UDP };
        }
        assert!(parse_ip(&many_ext).is_err());
    }
}
