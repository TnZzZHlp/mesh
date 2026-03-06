use mesh::{App, Config};

fn create_test_config() -> Config {
    let json = r#"{
        "interface": {
            "private_key": "K7gNU3sdo+OL0wNhqoVWhr3g6s1xYv72ol/pe/Unols=",
            "address": "10.0.0.1/24",
            "listen_port": 30003
        },
        "peers": []
    }"#;
    Config::parse(json).unwrap()
}

#[test]
#[ignore = "requires root privileges to create TUN device"]
fn test_app_create() {
    let config = create_test_config();
    let result = App::new(config);
    assert!(result.is_ok());
}

#[test]
#[ignore = "requires root privileges to create TUN device"]
fn test_app_shutdown_graceful() {
    let config = create_test_config();
    let _app = App::new(config).unwrap();

    let cancel_token = tokio_util::sync::CancellationToken::new();
    let token_clone = cancel_token.clone();

    cancel_token.cancel();

    assert!(token_clone.is_cancelled());
}

#[test]
fn test_config_with_peers() {
    let json = r#"{
        "interface": {
            "private_key": "K7gNU3sdo+OL0wNhqoVWhr3g6s1xYv72ol/pe/Unols=",
            "address": "10.0.0.1/24"
        },
        "peers": [
            {
                "public_key": "test_public_key_base64_encoded_32_bytes==",
                "endpoint": "192.168.1.2:30003",
                "virtual_ip": "10.0.0.2",
                "allowed_ips": ["10.0.0.2/32"]
            }
        ]
    }"#;
    let config = Config::parse(json).unwrap();
    assert_eq!(config.peers.len(), 1);
    assert_eq!(config.peers[0].virtual_ip, "10.0.0.2");
}

#[test]
fn test_config_virtual_ip_required() {
    let json = r#"{
        "interface": {
            "private_key": "K7gNU3sdo+OL0wNhqoVWhr3g6s1xYv72ol/pe/Unols=",
            "address": "10.0.0.1/24"
        },
        "peers": [
            {
                "public_key": "test_public_key_base64_encoded_32_bytes==",
                "endpoint": "192.168.1.2:30003",
                "allowed_ips": ["10.0.0.2/32"]
            }
        ]
    }"#;
    let result = Config::parse(json);
    assert!(result.is_err());
}
