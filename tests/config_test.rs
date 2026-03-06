use mesh::config::{Config, InterfaceConfig, PeerConfig};

#[test]
fn test_parse_valid_config() {
    let json = r#"{
        "interface": {
            "private_key": "abc123",
            "address": "10.0.0.1/24",
            "listen_port": 9000
        },
        "peers": [
            {
                "public_key": "peer1",
                "endpoint": "192.168.1.2:9000",
                "virtual_ip": "10.0.0.2",
                "allowed_ips": ["10.0.0.2/32"]
            }
        ]
    }"#;

    let config = Config::parse(json).unwrap();
    assert_eq!(config.interface.private_key, "abc123");
    assert_eq!(config.interface.address, "10.0.0.1/24");
    assert_eq!(config.interface.listen_port, 9000);
    assert_eq!(config.peers.len(), 1);
    assert_eq!(config.peers[0].public_key, "peer1");
    assert_eq!(
        config.peers[0].endpoint,
        Some("192.168.1.2:9000".to_string())
    );
    assert_eq!(config.peers[0].allowed_ips, vec!["10.0.0.2/32"]);
}

#[test]
fn test_parse_invalid_json() {
    let json = r#"{ invalid json }"#;
    let result = Config::parse(json);
    assert!(result.is_err());
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("parse config JSON")
    );
}

#[test]
fn test_parse_missing_required_field() {
    let json = r#"{
        "interface": {
            "address": "10.0.0.1/24"
        }
    }"#;
    let result = Config::parse(json);
    assert!(result.is_err());
}

#[test]
fn test_parse_ipv4_address() {
    let iface = InterfaceConfig {
        private_key: "test".to_string(),
        address: "10.0.0.1/24".to_string(),
        listen_port: 30003,
    };
    let (ip, prefix) = iface.parse_address().unwrap();
    assert_eq!(ip.to_string(), "10.0.0.1");
    assert_eq!(prefix, 24);
}

#[test]
fn test_parse_ipv6_address() {
    let iface = InterfaceConfig {
        private_key: "test".to_string(),
        address: "fd00::1/64".to_string(),
        listen_port: 30003,
    };
    let (ip, prefix) = iface.parse_address().unwrap();
    assert_eq!(ip.to_string(), "fd00::1");
    assert_eq!(prefix, 64);
}

#[test]
fn test_parse_allowed_ips() {
    let peer = PeerConfig {
        public_key: "test".to_string(),
        endpoint: Some("127.0.0.1:9000".to_string()),
        virtual_ip: "10.0.0.2".to_string(),
        allowed_ips: vec!["10.0.0.0/24".to_string(), "192.168.1.0/24".to_string()],
    };
    let ips = peer.parse_allowed_ips().unwrap();
    assert_eq!(ips.len(), 2);
    assert_eq!(ips[0].to_string(), "10.0.0.0/24");
    assert_eq!(ips[1].to_string(), "192.168.1.0/24");
}

#[test]
fn test_empty_peers_list() {
    let json = r#"{
        "interface": {
            "private_key": "abc123",
            "address": "10.0.0.1/24"
        }
    }"#;
    let config = Config::parse(json).unwrap();
    assert!(config.peers.is_empty());
}

#[test]
fn test_multiple_peers() {
    let json = r#"{
        "interface": {
            "private_key": "abc123",
            "address": "10.0.0.1/24"
        },
        "peers": [
            {
                "public_key": "peer1",
                "endpoint": "192.168.1.2:9000",
                "virtual_ip": "10.0.0.2",
                "allowed_ips": ["10.0.0.2/32"]
            },
            {
                "public_key": "peer2",
                "endpoint": "192.168.1.3:9000",
                "virtual_ip": "10.0.0.3",
                "allowed_ips": ["10.0.0.3/32", "10.0.1.0/24"]
            }
        ]
    }"#;
    let config = Config::parse(json).unwrap();
    assert_eq!(config.peers.len(), 2);
    assert_eq!(config.peers[0].public_key, "peer1");
    assert_eq!(config.peers[1].public_key, "peer2");
    assert_eq!(config.peers[1].allowed_ips.len(), 2);
}

#[test]
fn test_default_listen_port() {
    let json = r#"{
        "interface": {
            "private_key": "abc123",
            "address": "10.0.0.1/24"
        }
    }"#;
    let config = Config::parse(json).unwrap();
    assert_eq!(config.interface.listen_port, 30003);
}

#[test]
fn test_address_missing_prefix() {
    let iface = InterfaceConfig {
        private_key: "test".to_string(),
        address: "10.0.0.1".to_string(),
        listen_port: 30003,
    };
    let result = iface.parse_address();
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("CIDR notation"));
}

#[test]
fn test_address_invalid_prefix() {
    let iface = InterfaceConfig {
        private_key: "test".to_string(),
        address: "10.0.0.1/33".to_string(),
        listen_port: 30003,
    };
    let result = iface.parse_address();
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("exceeds maximum"));
}

#[test]
fn test_allowed_ips_invalid_entry() {
    let peer = PeerConfig {
        public_key: "test".to_string(),
        endpoint: Some("127.0.0.1:9000".to_string()),
        virtual_ip: "10.0.0.2".to_string(),
        allowed_ips: vec!["invalid".to_string()],
    };
    let result = peer.parse_allowed_ips();
    assert!(result.is_err());
}
