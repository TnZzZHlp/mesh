use std::time::Instant;

const MAX_QUIC_TIMEOUTS: u32 = 3;
const MAX_HEARTBEAT_TIMEOUTS: u32 = 3;

#[derive(Clone)]
pub struct LinkState {
    quic_ok: bool,
    quic_timeout_count: u32,
    heartbeat_ok: bool,
    heartbeat_timeout_count: u32,
    last_seen: Instant,
}

impl LinkState {
    pub fn new() -> Self {
        Self {
            quic_ok: true,
            quic_timeout_count: 0,
            heartbeat_ok: true,
            heartbeat_timeout_count: 0,
            last_seen: Instant::now(),
        }
    }

    pub fn quic_ok(&mut self) {
        self.quic_ok = true;
        self.quic_timeout_count = 0;
        self.last_seen = Instant::now();
    }

    pub fn heartbeat_ok(&mut self) {
        self.heartbeat_ok = true;
        self.heartbeat_timeout_count = 0;
        self.last_seen = Instant::now();
    }

    pub fn quic_timeout(&mut self) {
        self.quic_timeout_count += 1;
        if self.quic_timeout_count >= MAX_QUIC_TIMEOUTS {
            self.quic_ok = false;
        }
    }

    pub fn heartbeat_timeout(&mut self) {
        self.heartbeat_timeout_count += 1;
        if self.heartbeat_timeout_count >= MAX_HEARTBEAT_TIMEOUTS {
            self.heartbeat_ok = false;
        }
    }

    pub fn is_healthy(&self) -> bool {
        self.quic_ok && self.heartbeat_ok
    }

    pub fn should_reconnect(&self) -> bool {
        !self.quic_ok || self.quic_timeout_count >= MAX_QUIC_TIMEOUTS
    }

    pub fn last_seen(&self) -> Instant {
        self.last_seen
    }
}

impl Default for LinkState {
    fn default() -> Self {
        Self::new()
    }
}
