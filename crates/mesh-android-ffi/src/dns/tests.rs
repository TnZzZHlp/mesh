use super::*;
use InterceptOutcome::*;
use mesh_protocol::NodeId;

const CLIENT: Endpoint = Endpoint {
    ip: Ipv4Addr::new(10, 203, 0, 1),
    port: 52001,
};

fn member(id: u8, name: &str) -> MemberRecord {
    MemberRecord {
        node_id: NodeId([id; 32]),
        ed25519_pubkey: [0; 32],
        roles: vec![],
        nickname: Some(name.into()),
        virtual_ip: Ipv4Addr::new(10, 203, 0, id),
        managed_ips: vec![],
    }
}

fn query(name: &str, kind: u16) -> Vec<u8> {
    let mut msg = vec![0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        msg.push(label.len() as u8);
        msg.extend(label.as_bytes());
    }
    msg.push(0);
    msg.extend(kind.to_be_bytes());
    msg.extend([0, 1]);
    msg
}

fn valid_sum(bytes: &[u8]) -> bool {
    let mut sum = 0u32;
    for (i, b) in bytes.iter().enumerate() {
        sum += u32::from(*b) << if i % 2 == 0 { 8 } else { 0 };
    }
    sum != 0 && sum % 65535 == 0
}

fn verify(packet: &[u8]) {
    assert_eq!(&packet[12..16], &DNS_IP.octets());
    assert_eq!(&packet[16..20], &CLIENT.ip.octets());
    assert_eq!(&packet[20..22], &53u16.to_be_bytes());
    assert_eq!(&packet[22..24], &CLIENT.port.to_be_bytes());
    assert_eq!(&packet[2..4], &(packet.len() as u16).to_be_bytes());
    assert_eq!(&packet[24..26], &((packet.len() - 20) as u16).to_be_bytes());
    assert!(valid_sum(&packet[..20]));
    let pseudo = [&packet[12..20], &[0, 17], &packet[24..26], &packet[20..]].concat();
    assert!(valid_sum(&pseudo));
}

#[test]
fn names_are_stable_and_aliases_reserved() {
    let mut members = [
        member(3, "010101010101"),
        member(2, "-A  Desk..."),
        member(1, "A_desk"),
        member(4, "汉字"),
    ];
    let names = records(&members);
    members.reverse();
    assert_eq!(names, records(&members));
    assert_eq!(names["a-desk"], member(1, "").virtual_ip);
    assert_eq!(names["a-desk-2"], member(2, "").virtual_ip);
    assert_eq!(names["010101010101"], member(1, "").virtual_ip);
    assert!(!names.contains_key(""));
    assert_eq!(sanitize(&"x".repeat(80)).len(), 63);
}

#[test]
fn mesh_answers_and_snapshot_replacement() {
    let dns = LocalDns::new(true, vec![]).unwrap();
    dns.update_members(&[member(1, "A Desk")]);
    let (injector, _) = TunInjector::channel(1);
    let ask = |name, kind| {
        let mut msg = query(name, kind);
        msg[11] = 1;
        msg.extend([0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]);
        let Reply(packet) = dns.intercept(&CLIENT.send_to(DNS, &msg), &injector) else {
            panic!()
        };
        verify(&packet);
        assert_eq!(&packet[28..30], &[0xab, 0xcd]);
        assert_eq!(&packet[38..40], &[0, 0]);
        packet.slice(28..)
    };
    for name in ["a-Desk.MeSH", "010101010101.mesh"] {
        let answer = ask(name, 1);
        assert_eq!(answer[3] & 15, 0);
        assert_eq!(answer[7], 1);
        assert!(answer.ends_with(&CLIENT.ip.octets()));
        assert_eq!(
            &answer[answer.len() - 16..answer.len() - 4],
            &[192, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4]
        );
    }
    let empty = ask("a-desk.mesh", 28);
    assert_eq!(empty[3] & 15, 0);
    assert_eq!(empty[7], 0);
    for name in ["missing.mesh", "x.a-desk.mesh", "mesh"] {
        assert_eq!(ask(name, 1)[3] & 15, 3);
    }
    dns.update_members(&[]);
    assert_eq!(ask("a-desk.mesh", 1)[3] & 15, 3);
}

#[test]
fn ignores_unrelated_packets_and_rejects_malformed_queries() {
    let dns = LocalDns::new(true, vec![]).unwrap();
    let (injector, _) = TunInjector::channel(1);
    let mut msg = query("a.mesh", 1);
    let packet = CLIENT.send_to(DNS, &msg);
    for n in 0..packet.len() {
        assert!(matches!(
            dns.intercept(&packet[..n], &injector),
            PassThrough
        ));
    }
    for n in 0..msg.len() {
        assert!(Question::parse(&msg[..n]).is_none());
    }
    for index in [0, 6, 9, 16, 23, 25] {
        let mut altered = packet.to_vec();
        altered[index] ^= 1;
        assert!(matches!(dns.intercept(&altered, &injector), PassThrough));
    }
    msg[12] = 0xc0;
    msg[13] = 12;
    assert!(matches!(
        dns.intercept(&CLIENT.send_to(DNS, &msg), &injector),
        Consumed
    ));
    dns.configure(false, vec![]).unwrap();
    assert!(matches!(dns.intercept(&packet, &injector), PassThrough));
}

#[tokio::test]
async fn upstream_timeout_failover_and_reinjection() {
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dns = LocalDns::new(
        true,
        vec![
            silent.local_addr().unwrap().to_string(),
            server.local_addr().unwrap().to_string(),
        ],
    )
    .unwrap();
    let (injector, mut replies) = TunInjector::channel(1);
    let raw = query("example.org", 1);
    let request = CLIENT.send_to(DNS, &raw);
    assert!(matches!(dns.intercept(&request, &injector), Consumed));
    assert!(matches!(
        dns.intercept(&CLIENT.send_to(DNS, &query("missing.mesh", 1)), &injector),
        Reply(_)
    ));
    timeout(Duration::from_secs(4), async {
        let mut buf = [0; 512];
        silent.recv_from(&mut buf).await.unwrap();
        let (n, peer) = server.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], raw);
        let answer = Question::parse(&raw)
            .unwrap()
            .answer(0, Some(Ipv4Addr::LOCALHOST));
        let mut wrong = answer.clone();
        wrong[1] ^= 1;
        server.send_to(&wrong, peer).await.unwrap();
        server.send_to(&answer, peer).await.unwrap();
        let packet = replies.recv().await.unwrap();
        verify(&packet);
        assert_eq!(&packet[28..], answer);
    })
    .await
    .unwrap();
    dns.configure(true, vec![]).unwrap();
    let Reply(packet) = dns.intercept(&request, &injector) else {
        panic!()
    };
    assert_eq!(packet[31] & 15, 2);
}

#[test]
fn clamp_edns_udp_size_reduces_large_opt_payload_and_preserves_small() {
    let mut raw = query("example.com", 1);
    // Set ARCOUNT = 1 and append an EDNS0 OPT RR (root name 0, type 41, class=4096, ttl=0, rdlen=0)
    raw[10..12].copy_from_slice(&1u16.to_be_bytes());
    let opt_start = raw.len();
    raw.extend_from_slice(&[0x00, 0x00, 41, 0x10, 0x00, 0, 0, 0, 0, 0, 0]);

    let q = super::wire::Question::parse(&raw).expect("valid query");
    let clamped = q.clamp_edns_udp_size(1252);
    assert_eq!(
        u16::from_be_bytes([clamped[opt_start + 3], clamped[opt_start + 4]]),
        1252
    );

    // Already smaller OPT payload size must not be enlarged
    let mut small = raw.clone();
    small[opt_start + 3..opt_start + 5].copy_from_slice(&512u16.to_be_bytes());
    let q_small = super::wire::Question::parse(&small).expect("valid small query");
    let preserved = q_small.clamp_edns_udp_size(1252);
    assert_eq!(
        u16::from_be_bytes([preserved[opt_start + 3], preserved[opt_start + 4]]),
        512
    );
}

#[tokio::test]
async fn tcp_dns_forwards_large_multi_segment_response_within_mtu() {
    use super::wire::{Endpoint, TCP_ACK, TCP_FIN, TCP_PSH, TCP_SYN, TcpSegment};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let req_query = query("large.example.com", 16);
    let mut big_answer = req_query.clone();
    big_answer[2] = 0x81;
    big_answer[3] = 0x80;
    big_answer[7] = 1; // ANCOUNT = 1
    // Append a ~2200-byte TXT RR so the framed TCP response exceeds 1280-byte MTU
    let txt_payload = vec![b'A'; 2200];
    big_answer.extend_from_slice(&[0xc0, 12, 0, 16, 0, 1, 0, 0, 0, 60]);
    let mut rdata = Vec::new();
    for chunk in txt_payload.chunks(250) {
        rdata.push(chunk.len() as u8);
        rdata.extend_from_slice(chunk);
    }
    big_answer.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    big_answer.extend_from_slice(&rdata);
    let expected_answer = big_answer.clone();

    tokio::spawn(async move {
        let (mut sock, _) = upstream.accept().await.unwrap();
        let mut len_buf = [0u8; 2];
        sock.read_exact(&mut len_buf).await.unwrap();
        let qlen = usize::from(u16::from_be_bytes(len_buf));
        let mut qbuf = vec![0u8; qlen];
        sock.read_exact(&mut qbuf).await.unwrap();
        let alen = (big_answer.len() as u16).to_be_bytes();
        sock.write_all(&alen).await.unwrap();
        sock.write_all(&big_answer).await.unwrap();
        sock.flush().await.unwrap();
    });

    let dns = LocalDns::new(true, vec![upstream_addr.to_string()]).unwrap();
    dns.set_mtu(1280);
    let (injector, mut rx) = TunInjector::channel(32);
    let client = Endpoint {
        ip: Ipv4Addr::new(10, 0, 0, 5),
        port: 44321,
    };
    let server = Endpoint {
        ip: DNS_IP,
        port: 53,
    };

    // 1. Client SYN -> Server SYN|ACK
    let syn = client.send_tcp(server, 1000, 0, TCP_SYN, 65535, Some(1240), &[]);
    let InterceptOutcome::Reply(syn_ack) = dns.intercept(&syn, &injector) else {
        panic!("expected SYN|ACK");
    };
    assert!(syn_ack.len() <= 1280);
    assert_eq!(syn_ack[9], 6);
    assert_eq!(syn_ack[33], TCP_SYN | TCP_ACK);
    let server_isn = u32::from_be_bytes([syn_ack[24], syn_ack[25], syn_ack[26], syn_ack[27]]);

    // 2. Client sends [u16 len][DNS query] with FIN (half-close after single query)
    let mut framed_q = Vec::with_capacity(2 + req_query.len());
    framed_q.extend_from_slice(&(req_query.len() as u16).to_be_bytes());
    framed_q.extend_from_slice(&req_query);
    let data_pkt = client.send_tcp(
        server,
        1001,
        server_isn.wrapping_add(1),
        TCP_ACK | TCP_PSH | TCP_FIN,
        65535,
        None,
        &framed_q,
    );
    let InterceptOutcome::Reply(ack_pkt) = dns.intercept(&data_pkt, &injector) else {
        panic!("expected ACK for query");
    };
    assert_eq!(ack_pkt[33], TCP_ACK);

    // 3. Collect segmented response packets from injector until FIN, ACKing each segment
    let mut reassembled = Vec::new();
    let mut expected_seq = server_isn.wrapping_add(1);
    let mut segments = 0usize;
    let mut saw_fin = false;
    let client_seq_after_fin = 1001 + framed_q.len() as u32 + 1;
    while !saw_fin {
        let pkt = timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(pkt.len() <= 1280, "TCP DNS segment exceeded MTU 1280: {}", pkt.len());
        assert_eq!(pkt[9], 6);
        let tcp_hdr_len = usize::from(pkt[32] >> 4) * 4;
        let seq = u32::from_be_bytes([pkt[24], pkt[25], pkt[26], pkt[27]]);
        assert_eq!(seq, expected_seq);
        let flags = pkt[33];
        let payload = &pkt[20 + tcp_hdr_len..];
        reassembled.extend_from_slice(payload);
        expected_seq = expected_seq.wrapping_add(payload.len() as u32);
        segments += 1;
        if flags & TCP_FIN != 0 {
            expected_seq = expected_seq.wrapping_add(1);
            saw_fin = true;
        }
        let ack = client.send_tcp(server, client_seq_after_fin, expected_seq, TCP_ACK, 65535, None, &[]);
        let _ = dns.intercept(&ack, &injector);
    }
    assert!(segments >= 2, "expected multi-segment TCP response, got {segments}");
    let resp_len = usize::from(u16::from_be_bytes([reassembled[0], reassembled[1]]));
    assert_eq!(resp_len, expected_answer.len());
    assert_eq!(&reassembled[2..2 + resp_len], expected_answer.as_slice());
    let _ = TcpSegment::parse(&syn, DNS_IP).unwrap();
}

#[tokio::test]
async fn tcp_dns_handles_backpressure_retransmits_unacked_and_processes_pipelined_queries() {
    use super::wire::{Endpoint, TCP_ACK, TCP_FIN, TCP_PSH, TCP_SYN};

    let dns = LocalDns::new(true, vec![]).unwrap();
    dns.set_mtu(1280);
    // Register two local .mesh records so pipelined queries resolve deterministically without network.
    dns.update_members(&[member(11, "alpha"), member(22, "beta")]);

    // Tiny channel capacity = 1 exercises async injector backpressure!
    let (injector, mut rx) = TunInjector::channel(1);
    let client = Endpoint {
        ip: Ipv4Addr::new(10, 0, 0, 6),
        port: 44322,
    };
    let server = Endpoint {
        ip: DNS_IP,
        port: 53,
    };

    let syn = client.send_tcp(server, 2000, 0, TCP_SYN, 65535, Some(1240), &[]);
    let InterceptOutcome::Reply(syn_ack) = dns.intercept(&syn, &injector) else {
        panic!("expected SYN|ACK");
    };
    let server_isn = u32::from_be_bytes([syn_ack[24], syn_ack[25], syn_ack[26], syn_ack[27]]);

    // Concatenate TWO complete length-prefixed DNS queries in a SINGLE pipelined TCP packet!
    let q1 = query("alpha.mesh", 1);
    let q2 = query("beta.mesh", 1);
    let mut pipelined = Vec::new();
    pipelined.extend_from_slice(&(q1.len() as u16).to_be_bytes());
    pipelined.extend_from_slice(&q1);
    pipelined.extend_from_slice(&(q2.len() as u16).to_be_bytes());
    pipelined.extend_from_slice(&q2);

    let data_pkt = client.send_tcp(
        server,
        2001,
        server_isn.wrapping_add(1),
        TCP_ACK | TCP_PSH | TCP_FIN,
        65535,
        None,
        &pipelined,
    );
    assert!(matches!(
        dns.intercept(&data_pkt, &injector),
        InterceptOutcome::Reply(_)
    ));

    // Simulate loss of the very first injected segment (do NOT ACK it) and verify retransmission!
    let dropped_first = timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    let first_seq = u32::from_be_bytes([
        dropped_first[24],
        dropped_first[25],
        dropped_first[26],
        dropped_first[27],
    ]);
    assert_eq!(first_seq, server_isn.wrapping_add(1));

    // Wait for retransmission of `first_seq` (ignoring any second unsent segment that arrived before RTO).
    let mut reassembled = Vec::new();
    let mut expected_seq = server_isn.wrapping_add(1);
    let mut saw_retransmit = false;
    let mut saw_fin = false;
    let client_seq_end = 2001 + pipelined.len() as u32 + 1;
    while !saw_fin {
        let pkt = timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        let tcp_hdr_len = usize::from(pkt[32] >> 4) * 4;
        let seq = u32::from_be_bytes([pkt[24], pkt[25], pkt[26], pkt[27]]);
        let flags = pkt[33];
        let payload = &pkt[20 + tcp_hdr_len..];
        if seq == first_seq && !saw_retransmit {
            saw_retransmit = true;
        }
        if seq == expected_seq {
            reassembled.extend_from_slice(payload);
            expected_seq = expected_seq.wrapping_add(payload.len() as u32);
            if flags & TCP_FIN != 0 {
                expected_seq = expected_seq.wrapping_add(1);
                saw_fin = true;
            }
            let ack = client.send_tcp(server, client_seq_end, expected_seq, TCP_ACK, 65535, None, &[]);
            let _ = dns.intercept(&ack, &injector);
        }
    }
    assert!(saw_retransmit, "responder must retransmit unacked segment");

    // Verify BOTH pipelined responses were delivered in order (alpha -> 10.203.0.11, beta -> 10.203.0.22)
    let len1 = usize::from(u16::from_be_bytes([reassembled[0], reassembled[1]]));
    let resp1 = &reassembled[2..2 + len1];
    assert_eq!(&resp1[resp1.len() - 4..], &[10, 203, 0, 11]);
    let off2 = 2 + len1;
    let len2 = usize::from(u16::from_be_bytes([reassembled[off2], reassembled[off2 + 1]]));
    let resp2 = &reassembled[off2 + 2..off2 + 2 + len2];
    assert_eq!(&resp2[resp2.len() - 4..], &[10, 203, 0, 22]);
}

#[tokio::test]
async fn tcp_dns_honors_peer_receive_window_and_resumes_on_window_update() {
    use super::wire::{Endpoint, TCP_ACK, TCP_FIN, TCP_PSH, TCP_SYN};

    let dns = LocalDns::new(true, vec![]).unwrap();
    dns.set_mtu(1280);
    dns.update_members(&[member(11, "alpha")]);

    let (injector, mut rx) = TunInjector::channel(8);
    let client = Endpoint {
        ip: Ipv4Addr::new(10, 0, 0, 7),
        port: 44323,
    };
    let server = Endpoint {
        ip: DNS_IP,
        port: 53,
    };

    // Advertise tiny 16-byte receive window on SYN so the ~46-byte response must pause at 16 bytes
    let syn = client.send_tcp(server, 3000, 0, TCP_SYN, 16, Some(1240), &[]);
    let InterceptOutcome::Reply(syn_ack) = dns.intercept(&syn, &injector) else {
        panic!("expected SYN|ACK");
    };
    let server_isn = u32::from_be_bytes([syn_ack[24], syn_ack[25], syn_ack[26], syn_ack[27]]);

    let q1 = query("alpha.mesh", 1);
    let mut framed = Vec::new();
    framed.extend_from_slice(&(q1.len() as u16).to_be_bytes());
    framed.extend_from_slice(&q1);
    let data_pkt = client.send_tcp(
        server,
        3001,
        server_isn.wrapping_add(1),
        TCP_ACK | TCP_PSH | TCP_FIN,
        16,
        None,
        &framed,
    );
    assert!(matches!(
        dns.intercept(&data_pkt, &injector),
        InterceptOutcome::Reply(_)
    ));

    // First segment MUST respect peer_window == 16
    let seg1 = timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    let hdr1 = usize::from(seg1[32] >> 4) * 4;
    let payload1 = &seg1[20 + hdr1..];
    assert_eq!(payload1.len(), 16, "must not exceed peer receive window");

    // Open receive window to 4096 with ACK; remaining bytes + FIN must immediately flow
    let mut reassembled = payload1.to_vec();
    let mut expected_seq = server_isn.wrapping_add(1).wrapping_add(16);
    let client_end = 3001 + framed.len() as u32 + 1;
    let ack1 = client.send_tcp(server, client_end, expected_seq, TCP_ACK, 4096, None, &[]);
    let _ = dns.intercept(&ack1, &injector);

    let mut saw_fin = false;
    while !saw_fin {
        let pkt = timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        let hdr = usize::from(pkt[32] >> 4) * 4;
        let seq = u32::from_be_bytes([pkt[24], pkt[25], pkt[26], pkt[27]]);
        if seq == expected_seq {
            let payload = &pkt[20 + hdr..];
            reassembled.extend_from_slice(payload);
            expected_seq = expected_seq.wrapping_add(payload.len() as u32);
            if pkt[33] & TCP_FIN != 0 {
                expected_seq = expected_seq.wrapping_add(1);
                saw_fin = true;
            }
            let ack = client.send_tcp(server, client_end, expected_seq, TCP_ACK, 4096, None, &[]);
            let _ = dns.intercept(&ack, &injector);
        }
    }
    let resp_len = usize::from(u16::from_be_bytes([reassembled[0], reassembled[1]]));
    let resp = &reassembled[2..2 + resp_len];
    assert_eq!(&resp[resp.len() - 4..], &[10, 203, 0, 11]);
}

#[test]
fn tcp_segment_parses_syn_mss_option() {
    use super::wire::{Endpoint, TCP_SYN, TcpSegment};
    let client = Endpoint {
        ip: Ipv4Addr::new(10, 0, 0, 9),
        port: 44329,
    };
    let server = Endpoint {
        ip: DNS_IP,
        port: 53,
    };
    let syn_with_mss = client.send_tcp(server, 1, 0, TCP_SYN, 4096, Some(256), &[]);
    let parsed = TcpSegment::parse(&syn_with_mss, DNS_IP).unwrap();
    assert_eq!(parsed.mss, Some(256));
    assert_eq!(parsed.window, 4096);

    let syn_without_mss = client.send_tcp(server, 1, 0, TCP_SYN, 4096, None, &[]);
    let parsed_no_mss = TcpSegment::parse(&syn_without_mss, DNS_IP).unwrap();
    assert_eq!(parsed_no_mss.mss, None);
}
