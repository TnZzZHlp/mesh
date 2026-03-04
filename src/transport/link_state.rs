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
    pub quic_timeout_count: u8,
    pub heartbeat_timeout_count: u8,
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
