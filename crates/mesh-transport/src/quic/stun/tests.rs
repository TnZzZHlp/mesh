use super::*;
use crate::{ALPN_MESH_DATA, NetworkCa, QuicTransport, build_client_config, build_server_config};
use mesh_protocol::{ControlMessage, DeviceIdentity, ProbePing};
use std::time::Duration;
use tokio::net::UdpSocket;

const XOR: [u8; 12] = [0, 32, 0, 8, 0, 1, 0x33, 0x26, 0x29, 0x1a, 0xa0, 0x46];
const PLAIN: [u8; 12] = [0, 1, 0, 8, 0, 1, 0x12, 0x34, 1, 1, 1, 1];

fn response(id: &[u8], attrs: &[u8]) -> Vec<u8> {
    let mut packet = vec![1, 1, 0, attrs.len() as u8, 0x21, 0x12, 0xa4, 0x42];
    packet.extend_from_slice(id);
    packet.extend_from_slice(attrs);
    packet
}

#[test]
fn binding_codec() {
    let id = [9; 12];
    let request = binding_request(id);
    assert_eq!(&request[..8], &[0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42]);
    assert_eq!(request[8..], id);
    assert_eq!(
        mapped_address(&response(&id, &PLAIN)),
        Some("1.1.1.1:4660".parse().unwrap())
    );
    let attrs = [PLAIN, XOR].concat();
    assert_eq!(
        mapped_address(&response(&id, &attrs)),
        Some("8.8.4.4:4660".parse().unwrap())
    );
    assert_eq!(mapped_address(&response(&id, &XOR[..11])), None);
}

#[test]
fn rejects_non_public_mappings() {
    for ip in [
        "0.1.2.3",
        "10.1.12.11",
        "172.16.34.84",
        "192.168.0.1",
        "100.64.0.1",
        "100.127.255.255",
        "127.0.0.1",
        "169.254.1.1",
        "192.0.2.1",
        "198.18.0.1",
        "224.0.0.1",
        "255.255.255.255",
    ] {
        let mut attr = PLAIN;
        attr[8..].copy_from_slice(&ip.parse::<Ipv4Addr>().unwrap().octets());
        assert_eq!(mapped_address(&response(&[0; 12], &attr)), None, "{ip}");
    }
}

#[tokio::test]
async fn dual_stack_probe_and_quic_share_port() {
    let ca = NetworkCa::generate("stun").unwrap();
    let bind = |addr: &str, secret| {
        let id = DeviceIdentity::from_secret_bytes([secret; 32]);
        let bundle = ca.issue_member_cert(&id).unwrap();
        let ep = QuicTransport::bind(
            addr.parse().unwrap(),
            build_server_config(&bundle, ALPN_MESH_DATA).unwrap(),
            build_client_config(&bundle, ALPN_MESH_DATA).unwrap(),
        )
        .unwrap();
        (ep, id.node_id())
    };
    let (client, _) = bind("[::]:0", 5);
    let (server, peer) = bind("127.0.0.1:0", 6);
    let responder = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let servers = [responder.local_addr().unwrap()];
    let port = client.local_addr().unwrap().port();
    let stun = async {
        let mut buf = [0; 64];
        let (n, source) = responder.recv_from(&mut buf).await.unwrap();
        assert_eq!(n, 20);
        assert_eq!(source.port(), port);
        let mut wrong = response(&buf[8..20], &PLAIN);
        wrong[8] ^= 1;
        responder.send_to(&wrong, source).await.unwrap();
        responder
            .send_to(&response(&buf[8..20], &XOR), source)
            .await
            .unwrap();
    };
    let dial = async {
        let conn = client
            .connect(server.local_addr().unwrap(), peer, 0)
            .await
            .unwrap();
        conn.send_control(&ControlMessage::ProbePing(ProbePing {
            probe_id: 1,
            tx_mono_us: 2,
        }))
        .await
        .unwrap();
        conn.send_data(bytes::Bytes::from_static(b"data")).unwrap();
        conn
    };
    let accept = async {
        let conn = server.accept(0).await.unwrap();
        assert_eq!(conn.remote_addr().port(), port);
        assert!(matches!(
            conn.recv_control().await.unwrap(),
            ControlMessage::ProbePing(_)
        ));
        assert_eq!(&conn.recv_data().await.unwrap()[..], b"data");
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        let (mapped, _, _, _) = tokio::join!(
            client.probe_stun_ipv4(&servers, Duration::from_secs(2)),
            stun,
            dial,
            accept
        );
        assert_eq!(mapped, Some("8.8.4.4:4660".parse().unwrap()));
    })
    .await
    .unwrap();
}
