pub mod cbor;
pub mod control;
pub mod error;
pub mod frame;
pub mod identity;
pub mod ipv4;
pub mod network_id;
pub mod packet_map;
pub mod snapshot;
mod topology;
pub use topology::{LinkMetric, NodeLinkReport};

pub use control::{
    CAP_PER_PACKET_SCHED, CAP_QUIC_DATAGRAM, CAP_RELAY_CLIENT, CAP_TCP_FRAMED, ControlMessage,
    DeliveryReport, PeerHello, ProbePing, ProbePong,
};
pub use error::ProtocolError;
pub use frame::{
    CONTROL_HEADER_LEN, DATA_HEADER_LEN, DEFAULT_INNER_MTU, DataHeader, FLAG_INTERACTIVE,
    FLAG_REORDER_ELIGIBLE, FORWARD_BASE_HEADER_LEN, ForwardHeader, FrameKind,
    MAX_CONTROL_FRAME_LEN, MAX_FORWARD_HEADER_LEN, MAX_FORWARD_HOPS, PROTOCOL_VERSION,
    advance_forward_frame, decode_control_frame, decode_data_frame, decode_forward_frame,
    encode_control_frame, encode_data_datagram, encode_forward_frame, validate_tcp_frame_len,
    wrap_tcp_frame,
};
pub use identity::{
    DeviceIdentity, NodeId, RootKeyFingerprint, sign_with_domain, verify_with_domain,
};
pub use ipv4::{
    FlowKey, IPPROTO_ICMP, IPPROTO_TCP, IPPROTO_UDP, ParsedIpv4, parse_ipv4, parse_ipv4_source,
};
pub use network_id::{NETWORK_ID_VERSION, NetworkId, NetworkKey};
pub use snapshot::{
    BootstrapManifest, CandidateTransport, EndpointCandidate, MemberRecord, MemberRole,
    NetworkSnapshot, RelayRecord, RelayTicket, RouteRecord, SignedBootstrapManifest,
    SignedRelayTicket, SignedSnapshot, SignerDelegation, SnapshotVerifierState,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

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
            }],
            routes: vec![],
            relays: vec![],
        };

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
    fn relay_ticket_cross_network_rejected() {
        let signer = DeviceIdentity::from_secret_bytes([40u8; 32]);
        let relay = DeviceIdentity::from_secret_bytes([41u8; 32]);
        let a = DeviceIdentity::from_secret_bytes([42u8; 32]);
        let b = DeviceIdentity::from_secret_bytes([43u8; 32]);
        let now = 1_700_000_000;

        let ticket = RelayTicket {
            version: 1,
            network_uuid: [1u8; 16],
            ticket_id: [9u8; 16],
            relay_node_id: relay.node_id(),
            initiator_node_id: a.node_id(),
            responder_node_id: b.node_id(),
            issued_at: now,
            expires_at: now + 60,
        };
        let signed = SignedRelayTicket::sign(&ticket, signer.signing_key()).unwrap();
        assert!(
            signed
                .verify(
                    &signer.public_key_bytes(),
                    &[1u8; 16],
                    &relay.node_id(),
                    now + 10
                )
                .is_ok()
        );
        // Cross-network must fail
        assert!(
            signed
                .verify(
                    &signer.public_key_bytes(),
                    &[2u8; 16],
                    &relay.node_id(),
                    now + 10
                )
                .is_err()
        );
    }
}
