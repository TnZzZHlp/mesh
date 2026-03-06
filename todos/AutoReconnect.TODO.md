# AutoReconnect Implementation Plan

## Overview

Implement automatic reconnection for mesh VPN peers. Currently, connections are attempted only once; if they fail or disconnect, there is no retry mechanism.

---

## Phase 1: Configuration Support

### Tasks

- [x] Add reconnect configuration fields to `InterfaceConfig` in `src/config.rs`
  - `reconnect_interval_ms: u64` (default: 5000)
  - `max_reconnect_attempts: u32` (default: 0 = unlimited)
  - `reconnect_backoff_multiplier: f64` (default: 2.0)
  - `max_reconnect_interval_ms: u64` (default: 60000)

- [x] Add serde defaults for new config fields

- [x] Add validation for reconnect fields in `InterfaceConfig::validate()`

- [x] Update `tests/config_test.rs`
  - `test_config_default_reconnect_settings`
  - `test_config_custom_reconnect_settings`
  - `test_config_validate_zero_interval`
  - `test_config_validate_backoff_multiplier`
  - `test_config_validate_interval_ordering`
  - `test_config_validate_success`

### Files Changed

- `src/config.rs` (modify) ✅
- `tests/config_test.rs` (modify) ✅

---

## Phase 2: Session State Tracking

### Tasks

- [x] Add disconnect reason enum to `src/control/session.rs`
  ```rust
  pub enum DisconnectReason {
      ConnectionError,
      RemoteClosed,
      Timeout,
      LocalShutdown,
  }
  ```

- [x] Add state tracking to `Session`
  - `is_connected() -> bool`
  - `disconnect_reason() -> Option<DisconnectReason>`
  - Internal state: `AtomicBool` for connected, `AtomicU8` for reason

- [x] Update `Session::close()` to set disconnect reason

- [x] Update packet receiving logic to detect and record disconnect

- [x] Add method `Session::wait_for_disconnect() -> impl Future<Output=DisconnectReason>`

- [x] Add tests to `tests/control_session_test.rs`
  - `test_session_disconnect_detection`
  - `test_session_state_after_close`
  - `test_session_state_after_connection_error`
  - `test_session_wait_for_disconnect`

### Files Changed

- `src/control/session.rs` (modify) ✅
- `tests/control_session_test.rs` (modify) ✅

---

## Phase 3: Reconnect Manager

### Tasks

- [x] Create `src/control/reconnect_manager.rs`

- [x] Define `ReconnectConfig` struct
  ```rust
  pub struct ReconnectConfig {
      pub initial_interval: Duration,
      pub max_interval: Duration,
      pub backoff_multiplier: f64,
      pub max_attempts: u32,
  }
  ```

- [x] Define `ReconnectState` struct
  ```rust
  struct ReconnectState {
      attempts: u32,
      next_interval: Duration,
      last_attempt: Instant,
  }
  ```

- [x] Implement `ReconnectManager`
  - `new(config: ReconnectConfig) -> Self`
  - `should_attempt(peer: &VerifyingKey) -> bool`
  - `record_success(peer: &VerifyingKey)`
  - `record_failure(peer: &VerifyingKey)`
  - `get_backoff(peer: &VerifyingKey) -> Option<Duration>`
  - `reset(peer: &VerifyingKey)`

- [x] Implement exponential backoff logic
  - Double interval on each failure (up to max)
  - Reset to initial on success
  - Cap at max_interval

- [x] Export module in `src/control/mod.rs`

- [x] Create `tests/control_reconnect_manager_test.rs`
  - `test_reconnect_initial_state`
  - `test_reconnect_backoff_doubles_on_failure`
  - `test_reconnect_backoff_capped_at_max`
  - `test_reconnect_reset_on_success`
  - `test_reconnect_max_attempts_limit`
  - `test_reconnect_unlimited_attempts`
  - `test_reconnect_backoff_zero_on_first_attempt`
  - `test_reconnect_multiple_peers_independent`

### Files Changed

- `src/control/reconnect_manager.rs` (create) ✅
- `src/control/mod.rs` (modify) ✅
- `tests/control_reconnect_manager_test.rs` (create) ✅

---

## Phase 4: Connection Loop Refactor

### Tasks

- [x] Refactor `src/app.rs` connect logic into per-peer connection tasks

- [x] Create `run_peer_connection()` async function
  - Loop: connect -> monitor -> reconnect on disconnect
  - Integrate ReconnectManager for backoff
  - Respect CancellationToken for shutdown

- [x] Add session monitoring helper
  - Wait for session disconnect
  - Clean up session on disconnect

- [x] Update `SessionManager` to support session replacement
  - `replace_session(peer: VerifyingKey, session: Session) -> Option<Session>`
  - Close old session if exists

- [x] Modify main run loop to spawn per-peer connection tasks

- [x] Add tests to `tests/app_test.rs` (may need mocking)
  - `test_app_creates_connection_task_per_peer`
  - `test_app_connection_task_uses_backoff`

### Files Changed

- `src/app.rs` (modify)
- `src/control/session_manager.rs` (modify)
- `tests/app_test.rs` (modify)

---

## Phase 5: Accept-Side Session Replacement

### Tasks

- [x] Update accept loop in `src/app.rs` to handle reconnecting peers

- [x] On accept, check if session already exists for peer
  - If yes, close old session and replace with new
  - Log the replacement

- [x] Ensure old session resources are cleaned up

- [x] Add test to `tests/control_session_manager_test.rs`
  - `test_session_manager_replace_session`

### Files Changed

- `src/app.rs` (modify) ✅
- `src/control/session_manager.rs` (modify) ✅
- `tests/control_session_manager_test.rs` (modify) ✅

---

## Phase 6: Integration Tests

### Tasks

- [x] Create `tests/reconnect_integration_test.rs`

- [x] Implement test: `test_reconnect_after_server_restart`
  - Start two endpoints, connect them
  - Stop server endpoint
  - Verify client detects disconnect
  - Restart server endpoint
  - Verify client reconnects automatically

- [x] Implement test: `test_reconnect_backoff_prevents_storm`
  - Fail connections repeatedly
  - Verify backoff increases
  - Verify no connection storm

- [x] Implement test: `test_session_replaced_on_peer_reconnect`
  - Establish connection from A to B
  - B already has session with A
  - Verify old session is replaced

- [x] Implement test: `test_multiple_peers_independent_reconnect`
  - Multiple peers with different endpoints
  - One peer disconnects
  - Verify only that peer's connection task reconnects

- [x] Implement test: `test_reconnect_respects_shutdown`
  - Cancel token triggered
  - Verify reconnection stops

### Files Changed

- `tests/reconnect_integration_test.rs` (create) ✅

---

## Phase 7: Documentation and Polish

### Tasks

- [x] Update `config.json` example with new reconnect fields

- [x] Add logging for reconnection events
  - Connection attempt start
  - Connection success/failure
  - Backoff wait
  - Session replacement

- [x] Ensure all new code follows project conventions
  - No comments unless requested
  - Imports sorted alphabetically in groups
  - Use `anyhow::Result` with `.context()`

- [x] Run full test suite: `cargo test`

- [x] Run linter: `cargo clippy -- -D warnings`

- [x] Format: `cargo fmt`

### Files Changed

- `config.json` (modify example) ✅
- `src/app.rs` (add peer identifier to logs) ✅

---

## Summary

| Phase | Description | Files |
|-------|-------------|-------|
| 1 | Configuration | config.rs, config_test.rs |
| 2 | Session State | session.rs, session_test.rs |
| 3 | Reconnect Manager | reconnect_manager.rs (new), mod.rs, reconnect_manager_test.rs (new) |
| 4 | Connection Loop | app.rs, session_manager.rs, app_test.rs |
| 5 | Accept-Side | app.rs, app_test.rs |
| 6 | Integration Tests | reconnect_integration_test.rs (new) |
| 7 | Polish | config.json, all files |

---

## Execution Order

```
Phase 1 ──→ Phase 3 ──→ Phase 4 ──→ Phase 5
               │
               ↓
           Phase 2
               │
               ↓
           Phase 6
               │
               ↓
           Phase 7
```

Recommended: Complete Phase 1 → 3 → 4 → 2 → 5 → 6 → 7

---

## Configuration Defaults

| Field | Default | Description |
|-------|---------|-------------|
| `reconnect_interval_ms` | 5000 | Initial retry interval |
| `max_reconnect_interval_ms` | 60000 | Maximum backoff interval |
| `reconnect_backoff_multiplier` | 2.0 | Backoff multiplier |
| `max_reconnect_attempts` | 0 | 0 = unlimited |