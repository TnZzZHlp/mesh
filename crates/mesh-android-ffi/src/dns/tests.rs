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
