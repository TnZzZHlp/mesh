use std::time::{Duration, Instant};

use dashmap::DashMap;
use ed25519_dalek::VerifyingKey;

pub struct ReconnectConfig {
    pub initial_interval: Duration,
    pub max_interval: Duration,
    pub backoff_multiplier: f64,
    pub max_attempts: u32,
}

impl Default for ReconnectConfig {
    fn default() -> Self {
        Self {
            initial_interval: Duration::from_secs(1),
            max_interval: Duration::from_secs(60),
            backoff_multiplier: 2.0,
            max_attempts: 0,
        }
    }
}

struct ReconnectState {
    attempts: u32,
    next_interval: Duration,
    last_attempt: Option<Instant>,
}

pub struct ReconnectManager {
    config: ReconnectConfig,
    states: DashMap<VerifyingKey, ReconnectState>,
}

impl ReconnectManager {
    pub fn new(config: ReconnectConfig) -> Self {
        Self {
            config,
            states: DashMap::new(),
        }
    }

    pub fn should_attempt(&self, peer: &VerifyingKey) -> bool {
        if self.config.max_attempts == 0 {
            return true;
        }

        self.states
            .get(peer)
            .map(|state| state.attempts < self.config.max_attempts)
            .unwrap_or(true)
    }

    pub fn record_success(&self, peer: &VerifyingKey) {
        self.states.remove(peer);
    }

    pub fn record_failure(&self, peer: &VerifyingKey) {
        let new_state = if let Some(mut state) = self.states.get_mut(peer) {
            state.attempts += 1;
            state.next_interval = self.calculate_next_interval(&state);
            state.last_attempt = Some(Instant::now());
            return;
        } else {
            ReconnectState {
                attempts: 1,
                next_interval: self.config.initial_interval,
                last_attempt: Some(Instant::now()),
            }
        };

        self.states.insert(*peer, new_state);
    }

    pub fn get_backoff(&self, peer: &VerifyingKey) -> Option<Duration> {
        self.states
            .get(peer)
            .map(|state| state.next_interval)
            .or(Some(Duration::ZERO))
    }

    pub fn reset(&self, peer: &VerifyingKey) {
        self.states.remove(peer);
    }

    fn calculate_next_interval(&self, state: &ReconnectState) -> Duration {
        let new_interval = state.next_interval.mul_f64(self.config.backoff_multiplier);
        new_interval.min(self.config.max_interval)
    }
}
