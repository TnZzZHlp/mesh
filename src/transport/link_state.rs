use std::sync::{Arc, Mutex};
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

#[derive(Clone, Default)]
pub struct SharedLinkState {
    inner: Arc<Mutex<LinkState>>,
}

impl SharedLinkState {
    pub fn new() -> Self {
        Self::from(LinkState::new())
    }

    pub fn snapshot(&self) -> LinkState {
        self.with_state(|state| state.clone())
    }

    pub fn replace(&self, state: LinkState) {
        self.with_state_mut(|current| *current = state);
    }

    pub fn quic_ok(&self) {
        self.with_state_mut(LinkState::quic_ok);
    }

    pub fn heartbeat_ok(&self) {
        self.with_state_mut(LinkState::heartbeat_ok);
    }

    pub fn quic_timeout(&self) {
        self.with_state_mut(LinkState::quic_timeout);
    }

    pub fn heartbeat_timeout(&self) {
        self.with_state_mut(LinkState::heartbeat_timeout);
    }

    pub fn record_inbound_message(&self) {
        self.with_state_mut(LinkState::quic_ok);
    }

    pub fn record_heartbeat_received(&self) {
        self.with_state_mut(|state| {
            state.quic_ok();
            state.heartbeat_ok();
        });
    }

    pub fn record_handshake_received(&self) {
        self.record_heartbeat_received();
    }

    pub fn is_healthy(&self) -> bool {
        self.with_state(LinkState::is_healthy)
    }

    pub fn should_reconnect(&self) -> bool {
        self.with_state(LinkState::should_reconnect)
    }

    pub fn last_seen(&self) -> Instant {
        self.with_state(LinkState::last_seen)
    }

    fn with_state<T>(&self, f: impl FnOnce(&LinkState) -> T) -> T {
        let state = self.inner.lock().expect("link state lock poisoned");
        f(&state)
    }

    fn with_state_mut<T>(&self, f: impl FnOnce(&mut LinkState) -> T) -> T {
        let mut state = self.inner.lock().expect("link state lock poisoned");
        f(&mut state)
    }
}

impl From<LinkState> for SharedLinkState {
    fn from(state: LinkState) -> Self {
        Self {
            inner: Arc::new(Mutex::new(state)),
        }
    }
}
