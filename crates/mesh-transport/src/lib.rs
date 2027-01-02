pub mod error;
pub(crate) mod fast_tls;
pub mod pki;
pub mod quic;
#[cfg(target_os = "linux")]
pub mod rights;
pub mod tcp;
pub mod underlay;

pub use error::TransportError;
pub use pki::{
    ALPN_MESH_CONTROL, ALPN_MESH_DATA, MemberCertBundle, NetworkCa, build_client_config,
    build_client_config_with_provider, build_control_client_config_pinned,
    build_control_server_config, build_server_config, build_server_config_with_provider,
    cert_spki_sha256, classic_only_crypto_provider_for_test, create_member_csr_pem,
    extract_node_id_from_cert_der, extract_pkcs8_der, hybrid_pq_crypto_provider, node_dns_name,
    server_name_for_node,
};
pub use quic::{QUIC_DGRAM_BUF_BYTES, QuicPathStats, QuicPeerConn, QuicTransport};
pub use tcp::{
    TcpDirectReceiver, TcpPeerConn, TcpPeerListener, TcpPeerReceiver, TcpPeerSender, TcpRxEvent,
    accept_tls_stream, connect_tcp_peer, connect_tcp_peer_from, connect_tls_stream,
    normalize_socket_addr,
};
pub use underlay::{
    protect_underlay_socket, set_windows_underlay_if_index, set_windows_underlay_if_indices,
};

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use mesh_protocol::{
        ControlMessage, DEFAULT_INNER_MTU, DataHeader, DeviceIdentity, FLAG_INTERACTIVE, ProbePing,
        decode_data_frame, encode_data_datagram,
    };

    #[tokio::test]
    async fn tcp_hybrid_pq_handshake_and_classic_rejection() {
        let ca = NetworkCa::generate("test").unwrap();
        let a_id = DeviceIdentity::from_secret_bytes([1u8; 32]);
        let b_id = DeviceIdentity::from_secret_bytes([2u8; 32]);
        let a_bundle = ca.issue_member_cert(&a_id).unwrap();
        let b_bundle = ca.issue_member_cert(&b_id).unwrap();

        let server_cfg = build_server_config(&b_bundle, ALPN_MESH_DATA).unwrap();
        let client_cfg = build_client_config(&a_bundle, ALPN_MESH_DATA).unwrap();

        let listener = TcpPeerListener::bind(
            "127.0.0.1:0".parse().unwrap(),
            server_cfg.clone(),
            DEFAULT_INNER_MTU,
        )
        .await
        .unwrap();
        let addr = listener.local_addr().unwrap();

        let accept_task = tokio::spawn(async move {
            let (mut srv, _) = listener.accept().await.unwrap();
            assert_eq!(srv.peer_node_id(), a_id.node_id());
            assert_eq!(srv.negotiated_kx(), Some("X25519MLKEM768"));
            let data = srv.recv_data().await.unwrap();
            let (hdr, payload) = decode_data_frame(&data, DEFAULT_INNER_MTU).unwrap();
            assert_eq!(hdr.packet_seq, 77);
            assert_eq!(payload, b"hello-over-hybrid-tcp");
            let ctrl = srv.recv_control().await.unwrap();
            assert!(matches!(ctrl, ControlMessage::ProbePing(_)));
        });

        let cli = connect_tcp_peer(addr, b_id.node_id(), client_cfg, DEFAULT_INNER_MTU)
            .await
            .unwrap();
        assert_eq!(cli.peer_node_id(), b_id.node_id());
        assert_eq!(cli.negotiated_kx(), Some("X25519MLKEM768"));

        let hdr = DataHeader::new(FLAG_INTERACTIVE, 77, 1, 0);
        let frame =
            encode_data_datagram(&hdr, b"hello-over-hybrid-tcp", DEFAULT_INNER_MTU).unwrap();
        cli.send_data(frame).await.unwrap();
        cli.send_control(&ControlMessage::ProbePing(ProbePing {
            probe_id: 1,
            tx_mono_us: 1234,
        }))
        .await
        .unwrap();
        accept_task.await.unwrap();

        // Security regression: classic-only X25519 peer MUST be rejected!
        let listener2 = TcpPeerListener::bind(
            "127.0.0.1:0".parse().unwrap(),
            server_cfg,
            DEFAULT_INNER_MTU,
        )
        .await
        .unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let srv_reject = tokio::spawn(async move { listener2.accept().await });

        let classic_client_cfg = build_client_config_with_provider(
            &a_bundle,
            ALPN_MESH_DATA,
            classic_only_crypto_provider_for_test(),
        )
        .unwrap();
        let res =
            connect_tcp_peer(addr2, b_id.node_id(), classic_client_cfg, DEFAULT_INNER_MTU).await;
        assert!(res.is_err(), "classic X25519-only client must be rejected");
        let srv_res = srv_reject.await.unwrap();
        assert!(
            srv_res.is_err(),
            "server must reject classic X25519-only client"
        );
    }

    #[tokio::test]
    async fn quic_hybrid_pq_datagram_and_classic_rejection() {
        let ca = NetworkCa::generate("test-quic").unwrap();
        let a_id = DeviceIdentity::from_secret_bytes([3u8; 32]);
        let b_id = DeviceIdentity::from_secret_bytes([4u8; 32]);
        let a_bundle = ca.issue_member_cert(&a_id).unwrap();
        let b_bundle = ca.issue_member_cert(&b_id).unwrap();

        let b_srv_tls = build_server_config(&b_bundle, ALPN_MESH_DATA).unwrap();
        let b_cli_tls = build_client_config(&b_bundle, ALPN_MESH_DATA).unwrap();
        let a_srv_tls = build_server_config(&a_bundle, ALPN_MESH_DATA).unwrap();
        let a_cli_tls = build_client_config(&a_bundle, ALPN_MESH_DATA).unwrap();

        let b_ep =
            QuicTransport::bind("127.0.0.1:0".parse().unwrap(), b_srv_tls, b_cli_tls).unwrap();
        let a_ep =
            QuicTransport::bind("127.0.0.1:0".parse().unwrap(), a_srv_tls, a_cli_tls).unwrap();
        let b_addr = b_ep.local_addr().unwrap();

        let accept_task = tokio::spawn(async move {
            let conn = b_ep.accept(DEFAULT_INNER_MTU).await.unwrap();
            assert_eq!(conn.peer_node_id(), a_id.node_id());
            assert!(conn.max_inner_payload() >= 1000);
            let ctrl = conn.recv_control().await.unwrap();
            assert!(matches!(ctrl, ControlMessage::ProbePing(_)));
            let dg = conn.recv_data().await.unwrap();
            let (hdr, payload) = decode_data_frame(&dg, DEFAULT_INNER_MTU).unwrap();
            assert_eq!(hdr.packet_seq, 99);
            assert!(payload.len() >= 1000 && payload.len() <= usize::from(DEFAULT_INNER_MTU));
        });

        let a_conn = a_ep
            .connect(b_addr, b_id.node_id(), DEFAULT_INNER_MTU)
            .await
            .unwrap();
        a_conn
            .send_control(&ControlMessage::ProbePing(ProbePing {
                probe_id: 2,
                tx_mono_us: 5678,
            }))
            .await
            .unwrap();
        let payload_len = a_conn
            .max_inner_payload()
            .min(usize::from(DEFAULT_INNER_MTU));
        let full_mtu_payload = Bytes::from(vec![0x45u8; payload_len]);
        let hdr = DataHeader::new(0, 99, 2, 0);
        let dg = encode_data_datagram(&hdr, &full_mtu_payload, DEFAULT_INNER_MTU).unwrap();
        a_conn.send_data(dg).unwrap();
        accept_task.await.unwrap();

        // Security regression: classic-only X25519 QUIC client must be rejected
        let b_srv_tls2 = build_server_config(&b_bundle, ALPN_MESH_DATA).unwrap();
        let b_cli_tls2 = build_client_config(&b_bundle, ALPN_MESH_DATA).unwrap();
        let b_ep2 =
            QuicTransport::bind("127.0.0.1:0".parse().unwrap(), b_srv_tls2, b_cli_tls2).unwrap();
        let b_addr2 = b_ep2.local_addr().unwrap();

        let classic_a_cli = build_client_config_with_provider(
            &a_bundle,
            ALPN_MESH_DATA,
            classic_only_crypto_provider_for_test(),
        )
        .unwrap();
        let classic_a_srv = build_server_config(&a_bundle, ALPN_MESH_DATA).unwrap();
        let a_classic_ep =
            QuicTransport::bind("127.0.0.1:0".parse().unwrap(), classic_a_srv, classic_a_cli)
                .unwrap();

        let srv_task = tokio::spawn(async move { b_ep2.accept(DEFAULT_INNER_MTU).await });
        let cli_res = a_classic_ep
            .connect(b_addr2, b_id.node_id(), DEFAULT_INNER_MTU)
            .await;
        assert!(
            cli_res.is_err(),
            "classic X25519-only QUIC client must be rejected"
        );
        assert!(srv_task.await.unwrap().is_err());
    }
}
