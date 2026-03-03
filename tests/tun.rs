use std::net::{Ipv4Addr, Ipv6Addr};
use mesh::tun::device::{summarize_packet, TunQueue};

fn should_skip_tun_test(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::PermissionDenied)
    })
}

#[test]
fn summarize_ipv4_packet() {
    let mut packet = [0_u8; 20];
    packet[0] = 0x45;
    packet[9] = 1;
    packet[12..16].copy_from_slice(&[10, 0, 0, 1]);
    packet[16..20].copy_from_slice(&[10, 0, 0, 2]);
    let summary = summarize_packet(&packet);
    assert!(summary.contains("IPv4"));
    assert!(summary.contains("src=10.0.0.1"));
    assert!(summary.contains("dst=10.0.0.2"));
    assert!(summary.contains("proto=1"));
}

#[test]
fn summarize_ipv6_packet() {
    let mut packet = [0_u8; 40];
    packet[0] = 0x60;
    packet[6] = 58;
    packet[8..24].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
    packet[24..40].copy_from_slice(&Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2).octets());
    let summary = summarize_packet(&packet);
    assert!(summary.contains("IPv6"));
    assert!(summary.contains("src=::1"));
    assert!(summary.contains("dst=fd00::2"));
    assert!(summary.contains("next_header=58"));
}

#[test]
fn tun_send_ipv4_packet() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let _guard = rt.enter();

    let tun = TunQueue::open(
        "tun_test0",
        Ipv4Addr::new(10, 200, 0, 1),
        Ipv4Addr::new(255, 255, 255, 0),
        None,
        1400,
    );

    let tun = match tun {
        Ok(tun) => tun,
        Err(err) => {
            if should_skip_tun_test(&err) {
                eprintln!("跳过测试：TUN 打开权限被拒绝");
                return;
            }
            panic!("failed to open tun: {err}");
        }
    };

    rt.block_on(async {
        let mut packet = [0u8; 64];
        packet[0] = 0x45;
        packet[9] = 1;
        packet[12..16].copy_from_slice(&[10, 200, 0, 1]);
        packet[16..20].copy_from_slice(&[10, 200, 0, 2]);

        let n = tun.send(&packet).await.expect("send failed");
        assert_eq!(n, 64);
    });
}
