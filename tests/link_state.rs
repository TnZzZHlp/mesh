use mesh::transport::link_state::{LinkEvent, LinkState};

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
fn timeout_counts_accumulate() {
    let mut state = LinkState::new();
    state.apply(LinkEvent::QuicTimeout, 1);
    state.apply(LinkEvent::QuicTimeout, 2);
    assert_eq!(state.quic_timeout_count, 2);

    state.apply(LinkEvent::HeartbeatTimeout, 3);
    state.apply(LinkEvent::HeartbeatTimeout, 4);
    assert_eq!(state.heartbeat_timeout_count, 2);
}
