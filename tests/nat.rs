use mesh::nat::{collect_private_addrs, is_public_routable_addr};

#[test]
fn keeps_private_configured_addrs() {
    let listen = "0.0.0.0:11000".parse().unwrap();
    let configured = vec![
        "192.168.1.20:12000".parse().unwrap(),
        "203.0.113.20:12001".parse().unwrap(),
    ];

    let addrs = collect_private_addrs(listen, &configured);
    assert!(addrs.contains(&"192.168.1.20:12000".parse().unwrap()));
    assert!(!addrs.contains(&"203.0.113.20:12001".parse().unwrap()));
}

#[test]
fn is_public_routable_addr_keeps_only_global_addresses() {
    assert!(is_public_routable_addr("8.8.8.8:53".parse().unwrap()));
    assert!(is_public_routable_addr(
        "[2001:4860:4860::8888]:53".parse().unwrap()
    ));
    assert!(!is_public_routable_addr(
        "192.168.1.20:12000".parse().unwrap()
    ));
    assert!(!is_public_routable_addr(
        "203.0.113.20:12001".parse().unwrap()
    ));
}
