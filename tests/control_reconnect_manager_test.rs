use std::time::Duration;

use mesh::crypto::KeyPair;
use mesh::{ReconnectConfig, ReconnectManager};

fn create_test_config() -> ReconnectConfig {
    ReconnectConfig {
        initial_interval: Duration::from_secs(1),
        max_interval: Duration::from_secs(60),
        backoff_multiplier: 2.0,
        max_attempts: 0,
    }
}

fn create_test_config_with_max_attempts(max_attempts: u32) -> ReconnectConfig {
    ReconnectConfig {
        initial_interval: Duration::from_secs(1),
        max_interval: Duration::from_secs(60),
        backoff_multiplier: 2.0,
        max_attempts,
    }
}

#[test]
fn test_reconnect_initial_state() {
    let manager = ReconnectManager::new(create_test_config());
    let keypair = KeyPair::generate();
    let peer = keypair.public;

    assert!(manager.should_attempt(&peer));
    assert_eq!(manager.get_backoff(&peer), Some(Duration::ZERO));
}

#[test]
fn test_reconnect_backoff_doubles_on_failure() {
    let manager = ReconnectManager::new(create_test_config());
    let keypair = KeyPair::generate();
    let peer = keypair.public;

    manager.record_failure(&peer);
    assert_eq!(manager.get_backoff(&peer), Some(Duration::from_secs(1)));

    manager.record_failure(&peer);
    assert_eq!(manager.get_backoff(&peer), Some(Duration::from_secs(2)));

    manager.record_failure(&peer);
    assert_eq!(manager.get_backoff(&peer), Some(Duration::from_secs(4)));
}

#[test]
fn test_reconnect_backoff_capped_at_max() {
    let config = ReconnectConfig {
        initial_interval: Duration::from_secs(30),
        max_interval: Duration::from_secs(60),
        backoff_multiplier: 2.0,
        max_attempts: 0,
    };
    let manager = ReconnectManager::new(config);
    let keypair = KeyPair::generate();
    let peer = keypair.public;

    manager.record_failure(&peer);
    assert_eq!(manager.get_backoff(&peer), Some(Duration::from_secs(30)));

    manager.record_failure(&peer);
    assert_eq!(manager.get_backoff(&peer), Some(Duration::from_secs(60)));

    manager.record_failure(&peer);
    assert_eq!(manager.get_backoff(&peer), Some(Duration::from_secs(60)));
}

#[test]
fn test_reconnect_reset_on_success() {
    let manager = ReconnectManager::new(create_test_config());
    let keypair = KeyPair::generate();
    let peer = keypair.public;

    manager.record_failure(&peer);
    manager.record_failure(&peer);
    assert_eq!(manager.get_backoff(&peer), Some(Duration::from_secs(2)));

    manager.record_success(&peer);
    assert_eq!(manager.get_backoff(&peer), Some(Duration::ZERO));
    assert!(manager.should_attempt(&peer));
}

#[test]
fn test_reconnect_max_attempts_limit() {
    let config = create_test_config_with_max_attempts(3);
    let manager = ReconnectManager::new(config);
    let keypair = KeyPair::generate();
    let peer = keypair.public;

    assert!(manager.should_attempt(&peer));

    manager.record_failure(&peer);
    assert!(manager.should_attempt(&peer));

    manager.record_failure(&peer);
    assert!(manager.should_attempt(&peer));

    manager.record_failure(&peer);
    assert!(!manager.should_attempt(&peer));
}

#[test]
fn test_reconnect_unlimited_attempts() {
    let manager = ReconnectManager::new(create_test_config());
    let keypair = KeyPair::generate();
    let peer = keypair.public;

    for _ in 0..100 {
        manager.record_failure(&peer);
        assert!(manager.should_attempt(&peer));
    }
}

#[test]
fn test_reconnect_backoff_zero_on_first_attempt() {
    let manager = ReconnectManager::new(create_test_config());
    let keypair = KeyPair::generate();
    let peer = keypair.public;

    let backoff = manager.get_backoff(&peer);
    assert_eq!(backoff, Some(Duration::ZERO));

    manager.record_failure(&peer);
    assert_eq!(manager.get_backoff(&peer), Some(Duration::from_secs(1)));
}

#[test]
fn test_reconnect_multiple_peers_independent() {
    let manager = ReconnectManager::new(create_test_config());
    let keypair1 = KeyPair::generate();
    let keypair2 = KeyPair::generate();
    let peer1 = keypair1.public;
    let peer2 = keypair2.public;

    manager.record_failure(&peer1);
    manager.record_failure(&peer1);
    manager.record_failure(&peer2);

    assert_eq!(manager.get_backoff(&peer1), Some(Duration::from_secs(2)));
    assert_eq!(manager.get_backoff(&peer2), Some(Duration::from_secs(1)));

    manager.record_success(&peer1);
    assert_eq!(manager.get_backoff(&peer1), Some(Duration::ZERO));
    assert_eq!(manager.get_backoff(&peer2), Some(Duration::from_secs(1)));
}
