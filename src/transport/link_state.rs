use tracing::{debug, warn};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinkEvent {
    QuicOk,
    QuicTimeout,
    HeartbeatOk,
    HeartbeatTimeout,
    ProbeTick,
}

#[derive(Clone, Debug)]
pub struct LinkState {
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
            quic_timeout_count: 0,
            heartbeat_timeout_count: 0,
        }
    }

    pub fn apply(&mut self, event: LinkEvent, _now_ms: u64) {
        debug!(
            ?event,
            quic_timeouts = self.quic_timeout_count,
            heartbeat_timeouts = self.heartbeat_timeout_count,
            "apply: 处理链接事件"
        );
        match event {
            LinkEvent::QuicOk => self.on_quic_ok(),
            LinkEvent::QuicTimeout => self.on_quic_timeout(),
            LinkEvent::HeartbeatOk => self.on_heartbeat_ok(),
            LinkEvent::HeartbeatTimeout => self.on_heartbeat_timeout(),
            LinkEvent::ProbeTick => {}
        }
    }

    fn on_heartbeat_ok(&mut self) {
        let prev = self.heartbeat_timeout_count;
        self.heartbeat_timeout_count = 0;
        if prev > 0 {
            debug!(heartbeat_timeouts = prev, "on_heartbeat_ok: 心跳恢复正常");
        }
    }

    fn on_heartbeat_timeout(&mut self) {
        self.heartbeat_timeout_count = self.heartbeat_timeout_count.saturating_add(1);
        warn!(
            heartbeat_timeouts = self.heartbeat_timeout_count,
            "on_heartbeat_timeout: 心跳超时"
        );
    }

    fn on_quic_ok(&mut self) {
        let prev = self.quic_timeout_count;
        self.quic_timeout_count = 0;
        if prev > 0 {
            debug!(quic_timeouts = prev, "on_quic_ok: QUIC恢复正常");
        }
    }

    fn on_quic_timeout(&mut self) {
        self.quic_timeout_count = self.quic_timeout_count.saturating_add(1);
        warn!(
            quic_timeouts = self.quic_timeout_count,
            "on_quic_timeout: QUIC超时"
        );
    }
}
