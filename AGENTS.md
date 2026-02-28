# AGENTS.md - Mesh VPN Engineering Guide

This file defines implementation and collaboration rules for this repository.

## 1. Project Positioning

Mesh is a Rust Layer 3 virtual network project with the following targets:

- Network size: <= 50 nodes
- Throughput target: per P2P path < 1 Gbps
- Preferred path: QUIC direct first, relay fallback
- Topology: bootstrap-assisted decentralized mesh (full gossip + direct P2P)

## 2. Code Layout

```text
src/
  app.rs                    # Runtime entry orchestration (args, task spawn)
  tun/
    device.rs               # TUN creation + async recv + packet summary
  proto/
    node_record.rs          # Node identity, signature, versioning
    gossip.rs               # Gossip digest/pull/push/sync data structures
    wire.rs                 # Wire protocol message types
  control/
    peer_manager.rs         # Peer/routing state store (DashMap)
    gossip_worker.rs        # Gossip sync orchestration
    session.rs              # Individual peer session
    session_manager.rs      # Session registry and routing
  transport/
    channel.rs              # Outbound packet + ack channel envelope
    link_state.rs           # QUIC/Relay/TCP path state machine
    quic.rs                 # QUIC direct datagram link (quinn-based)
    tcp.rs                  # TCP length-prefixed framed fallback
    dual_link.rs            # QUIC/TCP concurrent select policy
    crypto.rs               # TLS configuration for TCP
  core/
    router.rs               # IPv4/IPv6 dst extraction + route lookup
```

Layering: `proto` (wire schema) -> `control` (state/logic) -> `core` (routing decisions) -> `transport` (physical paths) -> `tun` (OS I/O).

## 3. Build/Test Commands

```bash
cargo fmt                              # Format code
cargo clippy -- -D warnings            # Lint (warnings as errors)
cargo test                             # Run all tests
cargo test test_name                   # Run single test by name
cargo test --test-threads=1            # Run tests sequentially
cargo test module_name::tests::test_fn # Run specific test with full path
cargo run -- --help                    # Run with CLI help
cargo build --release                  # Release build
```

## 4. Code Style Guidelines

### 4.1 Imports
Group imports in this order, separated by blank lines:
1. `std::` imports
2. External crates (`anyhow`, `tokio`, `serde`, `tracing`, etc.)
3. Internal modules (`crate::...`)

```rust
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use anyhow::{Context, Result};
use tokio::sync::mpsc;
use tracing::{debug, error, info, warn};

use crate::proto::node_record::NodeRecord;
```

### 4.2 Formatting
- Rust edition 2024
- Max line length: 100 characters
- Indent: 4 spaces
- Match arms: align with opening brace
- Struct/trait items: one field per line
- NO COMMENTS in code unless explicitly requested

### 4.3 Naming Conventions
- Types/traits: `PascalCase`
- Functions/variables: `snake_case`
- Constants: `SCREAMING_SNAKE_CASE`
- Modules: `snake_case`
- Type parameters: single uppercase letter (`T`, `K`, `V`) or short `PascalCase`

### 4.4 Error Handling
- Use `anyhow::Result` as return type
- Use `.context()` to add error context
- Use `anyhow::bail!` for early error returns
- Use `?` operator for propagation

```rust
pub fn do_thing(path: &Path) -> Result<Data> {
    let contents = fs::read(path)
        .with_context(|| format!("failed to read: {:?}", path))?;
    if contents.is_empty() {
        anyhow::bail!("file is empty");
    }
    Ok(parse(contents)?)
}
```

### 4.5 Logging
Use `tracing` macros with structured fields:
```rust
info!(node_id = %record.node_id, hostname, %local_addr, "node initialized");
debug!(%peer_addr, candidates = ?candidates, "connecting to peer");
error!(error = %e, "task failed");
```

Log levels: `error!` > `warn!` > `info!` > `debug!` > `trace!`

## 5. Testing Conventions

### 5.1 Test Structure
Place tests in `#[cfg(test)] mod tests` at file bottom:
```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn function_name_does_expected_thing() {
        // arrange
        let input = setup();
        // act
        let result = function_under_test(input);
        // assert
        assert_eq!(result, expected);
    }
}
```

### 5.2 Async Tests
Use `#[tokio::test]` for async:
```rust
#[tokio::test]
async fn async_operation_succeeds() {
    let result = async_function().await.unwrap();
    assert!(result.is_valid());
}
```

### 5.3 Test Helpers
Define helpers at module level within tests module. Use factory functions for test data.

## 6. Architecture Rules

1. Separate control plane and data plane.
2. `TunDevice` does no route/peer logic.
3. `Router` does not store global mutable state.
4. `PeerManager` is the only source of route/peer truth.
5. Link switching must go through `transport::link_state::LinkState`.
6. Every `NodeRecord` must be signed and verified before acceptance.
7. QUIC/TCP concurrent send/recv arbitration must be centralized in `transport::dual_link`.

## 7. Protocol Invariants

### NodeRecord
- `node_id = sha256(pubkey)`
- Freshness compare: `(epoch, ts_ms)` tuple
- New record replaces old only when strictly newer
- Invalid signatures always rejected

### Gossip
- Use `GossipSync` -> `GossipPull` -> `GossipPush` sequence
- Pull unknown or newer records only

### Link State
- Default active path: `QuicDirect`
- 3 consecutive `QuicTimeout` -> `QuicRelay`
- 3 consecutive timeouts on relay -> `TcpRelay`
- Recovery requires cooldown + consecutive `QuicOk`

## 8. Definition of Done

1. Correct module placement
2. Unit tests for new behavior and edge cases
3. `cargo fmt` clean
4. `cargo clippy -- -D warnings` clean
5. `cargo test` all pass
6. Update `RoadMap.md` if milestone changed

## 9. Known Constraints

- TUN crate is single-queue; `--queues` arg currently limited to 1
- IPv6 assignment uses `ip -6 addr replace` on Linux
- `ping` to local virtual IP may hit `lo` instead of TUN; ping a peer's virtual IP for validation
- QUIC socket tests require UDP bind permission