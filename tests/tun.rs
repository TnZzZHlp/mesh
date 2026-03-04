use mesh::tun::device::{
    TunQueue, ipv4_netmask_to_prefix_len, summarize_packet, validate_ipv6_prefix_len, validate_mtu,
    validate_recv_batch_args,
};
use std::net::{Ipv4Addr, Ipv6Addr};

fn should_skip_tun_test(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::PermissionDenied)
    })
}

#[test]
fn validate_mtu_accepts_valid_value() {
    let mtu = validate_mtu(1400).unwrap();
    assert_eq!(mtu, 1400);
}

#[test]
fn validate_mtu_rejects_too_small() {
    let err = validate_mtu(0).unwrap_err();
    assert!(err.to_string().contains("mtu must be > 0"));
}

#[test]
fn validate_mtu_rejects_too_large() {
    let err = validate_mtu(70_000).unwrap_err();
    assert!(err.to_string().contains("mtu must be <= 65535"));
}

#[test]
fn validate_ipv6_prefix_len_rejects_too_large() {
    let err = validate_ipv6_prefix_len(129).unwrap_err();
    assert!(
        err.to_string()
            .contains("ipv6 prefix length must be <= 128")
    );
}

#[test]
fn ipv4_netmask_to_prefix_len_accepts_contiguous_mask() {
    let prefix = ipv4_netmask_to_prefix_len(Ipv4Addr::new(255, 255, 255, 0)).unwrap();
    assert_eq!(prefix, 24);
}

#[test]
fn ipv4_netmask_to_prefix_len_rejects_non_contiguous_mask() {
    let err = ipv4_netmask_to_prefix_len(Ipv4Addr::new(255, 0, 255, 0)).unwrap_err();
    assert!(err.to_string().contains("non-contiguous netmask"));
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
fn recv_batch_args_reject_empty_buffers() {
    let bufs: Vec<Vec<u8>> = Vec::new();
    let sizes = vec![0usize; 1];
    let err = validate_recv_batch_args(&bufs, &sizes, 0).unwrap_err();
    assert!(err.to_string().contains("bufs error"));
}

#[test]
fn recv_batch_args_reject_mismatched_sizes() {
    let bufs = vec![vec![0u8; 256], vec![0u8; 256]];
    let sizes = vec![0usize; 1];
    let err = validate_recv_batch_args(&bufs, &sizes, 0).unwrap_err();
    assert!(err.to_string().contains("bufs error"));
}

#[test]
fn recv_batch_args_reject_offset_out_of_bounds() {
    let bufs = vec![vec![0u8; 8]];
    let sizes = vec![0usize; 1];
    let err = validate_recv_batch_args(&bufs, &sizes, 16).unwrap_err();
    assert!(err.to_string().contains("offset out of bounds"));
}

#[test]
fn recv_batch_args_accept_valid_inputs() {
    let bufs = vec![vec![0u8; 32], vec![0u8; 32]];
    let sizes = vec![0usize; 2];
    validate_recv_batch_args(&bufs, &sizes, 8).unwrap();
}

#[test]
#[cfg(target_os = "freebsd")]
fn compute_destination_calculates_broadcast() {
    let addr = Ipv4Addr::new(10, 0, 0, 1);
    let netmask = Ipv4Addr::new(255, 255, 255, 0);
    let dest = compute_destination(addr, netmask).unwrap();
    assert_eq!(dest, Ipv4Addr::new(10, 0, 0, 255));
}

#[test]
#[cfg(target_os = "freebsd")]
fn compute_destination_handles_class_c() {
    let addr = Ipv4Addr::new(192, 168, 1, 100);
    let netmask = Ipv4Addr::new(255, 255, 255, 0);
    let dest = compute_destination(addr, netmask).unwrap();
    assert_eq!(dest, Ipv4Addr::new(192, 168, 1, 255));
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
