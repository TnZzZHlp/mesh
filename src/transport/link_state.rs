#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinkPath {
    QuicDirect,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinkEvent {
    QuicOk,
    QuicTimeout,
    HeartbeatOk,
    HeartbeatTimeout,
    ProbeTick,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Transition {
    pub from: LinkPath,
    pub to: LinkPath,
    pub event: LinkEvent,
}

#[derive(Clone, Debug)]
pub struct LinkState {
    active: LinkPath,
    pub(crate) quic_timeout_count: u8,
    pub(crate) heartbeat_timeout_count: u8,
}

impl Default for LinkState {
    fn default() -> Self {
        Self::new()
    }
}

impl LinkState {
    pub fn new() -> Self {
        Self {
            active: LinkPath::QuicDirect,
            quic_timeout_count: 0,
            heartbeat_timeout_count: 0,
        }
    }

    pub fn active_path(&self) -> LinkPath {
        self.active
    }

    pub fn apply(&mut self, event: LinkEvent, _now_ms: u64) -> Option<Transition> {
        match event {
            LinkEvent::QuicOk => self.on_quic_ok(),
            LinkEvent::QuicTimeout => self.on_quic_timeout(),
            LinkEvent::HeartbeatOk => self.on_heartbeat_ok(),
            LinkEvent::HeartbeatTimeout => self.on_heartbeat_timeout(),
            LinkEvent::ProbeTick => None,
        }
    }

    fn on_heartbeat_ok(&mut self) -> Option<Transition> {
        self.heartbeat_timeout_count = 0;
        None
    }

    fn on_heartbeat_timeout(&mut self) -> Option<Transition> {
        self.heartbeat_timeout_count = self.heartbeat_timeout_count.saturating_add(1);
        None
    }

    fn on_quic_ok(&mut self) -> Option<Transition> {
        self.quic_timeout_count = 0;
        None
    }

    fn on_quic_timeout(&mut self) -> Option<Transition> {
        self.quic_timeout_count = self.quic_timeout_count.saturating_add(1);
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
