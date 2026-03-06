use std::time::Duration;

use mesh::transport::LinkState;

#[test]
fn test_link_state_initial() {
    let state = LinkState::new();
    assert!(state.is_healthy());
    assert!(!state.should_reconnect());
}

#[test]
fn test_link_state_quic_ok() {
    let mut state = LinkState::new();

    state.quic_timeout();
    state.quic_timeout();
    assert!(state.is_healthy());

    state.quic_ok();
    assert!(state.is_healthy());
    assert!(!state.should_reconnect());
}

#[test]
fn test_link_state_heartbeat_ok() {
    let mut state = LinkState::new();

    state.heartbeat_timeout();
    state.heartbeat_timeout();

    state.heartbeat_ok();
    assert!(state.is_healthy());
}

#[test]
fn test_link_state_timeout_counts() {
    let mut state = LinkState::new();

    state.quic_timeout();
    assert!(state.is_healthy());

    state.quic_timeout();
    assert!(state.is_healthy());

    state.quic_timeout();
    assert!(!state.is_healthy());
    assert!(state.should_reconnect());
}

#[test]
fn test_link_state_healthy_check() {
    let mut state = LinkState::new();
    assert!(state.is_healthy());

    state.heartbeat_timeout();
    state.heartbeat_timeout();
    state.heartbeat_timeout();
    assert!(!state.is_healthy());

    state.quic_timeout();
    state.quic_timeout();
    state.quic_timeout();
    assert!(!state.is_healthy());
    assert!(state.should_reconnect());
}

#[test]
fn test_link_state_reconnect_threshold() {
    let mut state = LinkState::new();

    state.quic_timeout();
    assert!(!state.should_reconnect());

    state.quic_timeout();
    assert!(!state.should_reconnect());

    state.quic_timeout();
    assert!(state.should_reconnect());
    assert!(!state.is_healthy());
}

#[test]
fn test_link_state_last_seen_updated() {
    let mut state = LinkState::new();
    let initial = state.last_seen();

    std::thread::sleep(Duration::from_millis(10));
    state.quic_ok();
    assert!(state.last_seen() > initial);

    let after_quic = state.last_seen();
    std::thread::sleep(Duration::from_millis(10));
    state.heartbeat_ok();
    assert!(state.last_seen() > after_quic);
}

#[test]
fn test_link_state_recovery() {
    let mut state = LinkState::new();

    for _ in 0..3 {
        state.quic_timeout();
    }
    assert!(!state.is_healthy());
    assert!(state.should_reconnect());

    state.quic_ok();
    assert!(state.is_healthy());
    assert!(!state.should_reconnect());
}
