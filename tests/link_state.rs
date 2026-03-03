use mesh::transport::link_state::{LinkState, LinkPath, LinkEvent};

#[test]
fn link_state_starts_with_quic_direct() {
    let state = LinkState::new();
    assert_eq!(state.active_path(), LinkPath::QuicDirect);
}

#[test]
fn quic_ok_resets_timeout_count() {
    let mut state = LinkState::new();
    state.apply(LinkEvent::QuicTimeout, 1);
    assert_eq!(state.quic_timeout_count, 1);
    state.apply(LinkEvent::QuicOk, 2);
    assert_eq!(state.quic_timeout_count, 0);
}

#[test]
fn heartbeat_ok_resets_timeout_count() {
    let mut state = LinkState::new();
    state.apply(LinkEvent::HeartbeatTimeout, 1);
    assert_eq!(state.heartbeat_timeout_count, 1);
    state.apply(LinkEvent::HeartbeatOk, 2);
    assert_eq!(state.heartbeat_timeout_count, 0);
}

#[test]
fn no_transitions_without_relay() {
    let mut state = LinkState::new();
    assert_eq!(state.apply(LinkEvent::QuicTimeout, 1), None);
    assert_eq!(state.apply(LinkEvent::QuicTimeout, 2), None);
    assert_eq!(state.apply(LinkEvent::HeartbeatTimeout, 3), None);
    assert_eq!(state.apply(LinkEvent::HeartbeatTimeout, 4), None);
    assert_eq!(state.active_path(), LinkPath::QuicDirect);
}
