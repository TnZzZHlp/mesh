#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinkPath {
    QuicDirect,
    QuicRelay,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinkEvent {
    QuicOk,
    QuicTimeout,
    RelayOk,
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
    quic_timeout_count: u8,
    quic_recovery_success: u8,
    heartbeat_timeout_count: u8,
    last_transition_ms: u64,
    quic_timeout_threshold: u8,
    quic_recovery_success_threshold: u8,
    heartbeat_timeout_threshold: u8,
    quic_recovery_window_ms: u64,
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
            quic_recovery_success: 0,
            heartbeat_timeout_count: 0,
            last_transition_ms: 0,
            quic_timeout_threshold: 2,
            quic_recovery_success_threshold: 2,
            heartbeat_timeout_threshold: 2,
            quic_recovery_window_ms: 3_000,
        }
    }

    pub fn active_path(&self) -> LinkPath {
        self.active
    }

    pub fn apply(&mut self, event: LinkEvent, now_ms: u64) -> Option<Transition> {
        match event {
            LinkEvent::QuicOk => self.on_quic_ok(now_ms, event),
            LinkEvent::QuicTimeout => self.on_quic_timeout(now_ms, event),
            LinkEvent::RelayOk => None,
            LinkEvent::HeartbeatOk => self.on_heartbeat_ok(),
            LinkEvent::HeartbeatTimeout => self.on_heartbeat_timeout(now_ms, event),
            LinkEvent::ProbeTick => None,
        }
    }

    fn on_heartbeat_ok(&mut self) -> Option<Transition> {
        self.heartbeat_timeout_count = 0;
        None
    }

    fn on_heartbeat_timeout(&mut self, now_ms: u64, event: LinkEvent) -> Option<Transition> {
        self.heartbeat_timeout_count = self.heartbeat_timeout_count.saturating_add(1);

        if self.heartbeat_timeout_count < self.heartbeat_timeout_threshold {
            return None;
        }

        self.switch_to(LinkPath::QuicRelay, now_ms, event)
    }

    fn on_quic_ok(&mut self, now_ms: u64, event: LinkEvent) -> Option<Transition> {
        if self.active == LinkPath::QuicDirect {
            self.quic_timeout_count = 0;
            self.quic_recovery_success = 0;
            return None;
        }

        if now_ms.saturating_sub(self.last_transition_ms) < self.quic_recovery_window_ms {
            return None;
        }

        self.quic_recovery_success = self.quic_recovery_success.saturating_add(1);
        if self.quic_recovery_success >= self.quic_recovery_success_threshold {
            return self.switch_to(LinkPath::QuicDirect, now_ms, event);
        }

        None
    }

    fn on_quic_timeout(&mut self, now_ms: u64, event: LinkEvent) -> Option<Transition> {
        if self.active == LinkPath::QuicRelay {
            return None;
        }

        self.quic_timeout_count = self.quic_timeout_count.saturating_add(1);
        if self.quic_timeout_count < self.quic_timeout_threshold {
            return None;
        }

        self.switch_to(LinkPath::QuicRelay, now_ms, event)
    }

    fn switch_to(&mut self, target: LinkPath, now_ms: u64, event: LinkEvent) -> Option<Transition> {
        if self.active == target {
            return None;
        }

        let old = self.active;
        self.active = target;
        self.last_transition_ms = now_ms;
        self.quic_timeout_count = 0;
        self.quic_recovery_success = 0;
        self.heartbeat_timeout_count = 0;
        Some(Transition {
            from: old,
            to: target,
            event,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quic_direct_falls_back_to_quic_relay_after_two_timeouts() {
        let mut state = LinkState::new();
        assert_eq!(state.apply(LinkEvent::QuicTimeout, 1), None);
        let transition = state.apply(LinkEvent::QuicTimeout, 2).unwrap();
        assert_eq!(transition.from, LinkPath::QuicDirect);
        assert_eq!(transition.to, LinkPath::QuicRelay);
        assert_eq!(state.active_path(), LinkPath::QuicRelay);
    }

    #[test]
    fn quic_relay_keeps_state_on_more_quic_timeouts() {
        let mut state = LinkState::new();
        state.apply(LinkEvent::QuicTimeout, 1);
        state.apply(LinkEvent::QuicTimeout, 2);

        assert_eq!(state.apply(LinkEvent::QuicTimeout, 3), None);
        assert_eq!(state.apply(LinkEvent::QuicTimeout, 4), None);
        assert_eq!(state.active_path(), LinkPath::QuicRelay);
    }

    #[test]
    fn recover_to_quic_direct_after_window_and_success_threshold() {
        let mut state = LinkState::new();
        state.apply(LinkEvent::QuicTimeout, 1);
        state.apply(LinkEvent::QuicTimeout, 2);
        assert_eq!(state.active_path(), LinkPath::QuicRelay);

        // Recovery attempts before cooldown window are ignored.
        assert_eq!(state.apply(LinkEvent::QuicOk, 100), None);
        assert_eq!(state.active_path(), LinkPath::QuicRelay);

        assert_eq!(state.apply(LinkEvent::QuicOk, 3_003), None);
        let transition = state.apply(LinkEvent::QuicOk, 3_004).unwrap();
        assert_eq!(transition.from, LinkPath::QuicRelay);
        assert_eq!(transition.to, LinkPath::QuicDirect);
        assert_eq!(state.active_path(), LinkPath::QuicDirect);
    }

    #[test]
    fn heartbeat_failures_fallback_to_quic_relay() {
        let mut state = LinkState::new();
        assert_eq!(state.apply(LinkEvent::HeartbeatTimeout, 1), None);

        let transition = state.apply(LinkEvent::HeartbeatTimeout, 2).unwrap();
        assert_eq!(transition.from, LinkPath::QuicDirect);
        assert_eq!(transition.to, LinkPath::QuicRelay);
        assert_eq!(state.active_path(), LinkPath::QuicRelay);
    }

    #[test]
    fn heartbeat_ok_does_not_force_transition() {
        let mut state = LinkState::new();
        assert_eq!(state.apply(LinkEvent::HeartbeatOk, 1), None);
        assert_eq!(state.apply(LinkEvent::HeartbeatOk, 2), None);
        assert_eq!(state.active_path(), LinkPath::QuicDirect);
    }
}
