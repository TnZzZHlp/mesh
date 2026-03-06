use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use mesh::TunDevice;

#[test]
#[ignore]
fn test_tun_create() {
    let result = TunDevice::create(None);
    assert!(result.is_ok());
    let device = result.unwrap();
    assert!(!device.name().is_empty());
}

#[test]
#[ignore]
fn test_tun_create_with_name() {
    let result = TunDevice::create(Some("mesh0"));
    assert!(result.is_ok());
    let device = result.unwrap();
    assert!(device.name().contains("mesh"));
}

#[test]
#[ignore]
fn test_tun_set_ipv4() {
    let device = TunDevice::create(None).unwrap();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let result = device.set_ip(addr, 24);
    assert!(result.is_ok());
}

#[test]
#[ignore]
fn test_tun_set_ipv6() {
    let device = TunDevice::create(None).unwrap();
    let addr = IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1));
    let result = device.set_ip(addr, 64);
    assert!(result.is_ok());
}

#[test]
#[ignore]
fn test_tun_name_assignment() {
    let device = TunDevice::create(None).unwrap();
    let name = device.name();
    assert!(!name.is_empty());
    assert!(name.starts_with("tun") || name.starts_with("mesh"));
}

#[tokio::test]
#[ignore]
async fn test_tun_send_recv_packet() {
    let device = TunDevice::create(None).unwrap();

    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    device.set_ip(addr, 24).unwrap();

    let packet = bytes::Bytes::from(vec![
        0x45, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x40, 0x11, 0x00, 0x00, 10, 0, 0, 1, 10, 0,
        0, 2,
    ]);

    let result = device.send(packet).await;
    assert!(result.is_ok());
}
