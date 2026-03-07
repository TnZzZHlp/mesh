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
    assert!(config.interface.auto_add_routes);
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
        interface_name: "mesh0".to_string(),
        ipc_socket_path: "/tmp/mesh.sock".to_string(),
        auto_add_routes: true,
        listen_port: 30003,
        reconnect_interval_ms: 5000,
        max_reconnect_attempts: 0,
        reconnect_backoff_multiplier: 2.0,
        max_reconnect_interval_ms: 60000,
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
        interface_name: "mesh0".to_string(),
        ipc_socket_path: "/tmp/mesh.sock".to_string(),
        auto_add_routes: true,
        listen_port: 30003,
        reconnect_interval_ms: 5000,
        max_reconnect_attempts: 0,
        reconnect_backoff_multiplier: 2.0,
        max_reconnect_interval_ms: 60000,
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
fn test_config_preserves_comma_separated_endpoints_string() {
    let json = r#"{
        "interface": {
            "private_key": "abc123",
            "address": "10.0.0.1/24"
        },
        "peers": [
            {
                "public_key": "peer1",
                "endpoint": "192.168.1.2:9000, [::1]:9001",
                "virtual_ip": "10.0.0.2",
                "allowed_ips": ["10.0.0.2/32"]
            }
        ]
    }"#;

    let config = Config::parse(json).unwrap();

    assert_eq!(
        config.peers[0].endpoint,
        Some("192.168.1.2:9000, [::1]:9001".to_string())
    );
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
    assert!(config.interface.auto_add_routes);
    assert_eq!(config.interface.listen_port, 0);
    assert_eq!(config.interface.ipc_socket_path, "/tmp/mesh.sock");
}

#[test]
fn test_config_custom_listen_port() {
    let json = r#"{
        "interface": {
            "private_key": "abc123",
            "address": "10.0.0.1/24",
            "listen_port": 30003
        }
    }"#;

    let config = Config::parse(json).unwrap();

    assert_eq!(config.interface.listen_port, 30003);
}

#[test]
fn test_auto_add_routes_can_be_disabled() {
    let json = r#"{
        "interface": {
            "private_key": "abc123",
            "address": "10.0.0.1/24",
            "auto_add_routes": false
        }
    }"#;

    let config = Config::parse(json).unwrap();

    assert!(!config.interface.auto_add_routes);
}

#[test]
fn test_address_missing_prefix() {
    let iface = InterfaceConfig {
        private_key: "test".to_string(),
        address: "10.0.0.1".to_string(),
        interface_name: "mesh0".to_string(),
        ipc_socket_path: "/tmp/mesh.sock".to_string(),
        auto_add_routes: true,
        listen_port: 30003,
        reconnect_interval_ms: 5000,
        max_reconnect_attempts: 0,
        reconnect_backoff_multiplier: 2.0,
        max_reconnect_interval_ms: 60000,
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
        interface_name: "mesh0".to_string(),
        ipc_socket_path: "/tmp/mesh.sock".to_string(),
        auto_add_routes: true,
        listen_port: 30003,
        reconnect_interval_ms: 5000,
        max_reconnect_attempts: 0,
        reconnect_backoff_multiplier: 2.0,
        max_reconnect_interval_ms: 60000,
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

#[test]
fn test_config_default_reconnect_settings() {
    let json = r#"{
        "interface": {
            "private_key": "abc123",
            "address": "10.0.0.1/24"
        }
    }"#;
    let config = Config::parse(json).unwrap();
    assert_eq!(config.interface.reconnect_interval_ms, 5000);
    assert_eq!(config.interface.max_reconnect_attempts, 0);
    assert_eq!(config.interface.reconnect_backoff_multiplier, 2.0);
    assert_eq!(config.interface.max_reconnect_interval_ms, 60000);
}

#[test]
fn test_config_custom_reconnect_settings() {
    let json = r#"{
        "interface": {
            "private_key": "abc123",
            "address": "10.0.0.1/24",
            "reconnect_interval_ms": 3000,
            "max_reconnect_attempts": 10,
            "reconnect_backoff_multiplier": 1.5,
            "max_reconnect_interval_ms": 30000
        }
    }"#;
    let config = Config::parse(json).unwrap();
    assert_eq!(config.interface.reconnect_interval_ms, 3000);
    assert_eq!(config.interface.max_reconnect_attempts, 10);
    assert_eq!(config.interface.reconnect_backoff_multiplier, 1.5);
    assert_eq!(config.interface.max_reconnect_interval_ms, 30000);
}

#[test]
fn test_config_validate_zero_interval() {
    let iface = InterfaceConfig {
        private_key: "test".to_string(),
        address: "10.0.0.1/24".to_string(),
        interface_name: "mesh0".to_string(),
        ipc_socket_path: "/tmp/mesh.sock".to_string(),
        auto_add_routes: true,
        listen_port: 30003,
        reconnect_interval_ms: 5000,
        max_reconnect_attempts: 10,
        reconnect_backoff_multiplier: 2.0,
        max_reconnect_interval_ms: 60000,
    };
    assert!(iface.validate().is_ok());
}

#[test]
fn test_config_validate_backoff_multiplier() {
    let iface = InterfaceConfig {
        private_key: "test".to_string(),
        address: "10.0.0.1/24".to_string(),
        interface_name: "mesh0".to_string(),
        ipc_socket_path: "/tmp/mesh.sock".to_string(),
        auto_add_routes: true,
        listen_port: 30003,
        reconnect_interval_ms: 5000,
        max_reconnect_attempts: 0,
        reconnect_backoff_multiplier: 0.5,
        max_reconnect_interval_ms: 60000,
    };
    let result = iface.validate();
    assert!(result.is_err());
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("reconnect_backoff_multiplier must be at least 1.0")
    );
}

#[test]
fn test_config_validate_interval_ordering() {
    let iface = InterfaceConfig {
        private_key: "test".to_string(),
        address: "10.0.0.1/24".to_string(),
        interface_name: "mesh0".to_string(),
        ipc_socket_path: "/tmp/mesh.sock".to_string(),
        auto_add_routes: true,
        listen_port: 30003,
        reconnect_interval_ms: 5000,
        max_reconnect_attempts: 0,
        reconnect_backoff_multiplier: 2.0,
        max_reconnect_interval_ms: 1000,
    };
    let result = iface.validate();
    assert!(result.is_err());
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("max_reconnect_interval_ms")
    );
}

#[test]
fn test_config_validate_success() {
    let iface = InterfaceConfig {
        private_key: "test".to_string(),
        address: "10.0.0.1/24".to_string(),
        interface_name: "mesh0".to_string(),
        ipc_socket_path: "/tmp/mesh.sock".to_string(),
        auto_add_routes: true,
        listen_port: 30003,
        reconnect_interval_ms: 0,
        max_reconnect_attempts: 0,
        reconnect_backoff_multiplier: 2.0,
        max_reconnect_interval_ms: 60000,
    };
    let result = iface.validate();
    assert!(result.is_err());
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("reconnect_interval_ms must be greater than 0")
    );
}
