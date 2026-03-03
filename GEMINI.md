# Mesh - Project Context

## Project Overview
Mesh is a Rust-based Layer 3 virtual network (VPN) project. It is designed for networks of up to 50 nodes, aiming for a throughput of < 1 Gbps per P2P path. It employs a bootstrap-assisted decentralized mesh topology (full gossip + direct P2P). The preferred network path is QUIC direct, with a relay fallback mechanism.

## Architecture & Code Layout
The application is built on top of `tokio` (async runtime) and `quinn` (QUIC transport). The architecture follows a strict layering model: `proto` (wire schema) -> `control` (state/logic) -> `core` (routing decisions) -> `transport` (physical paths) -> `tun` (OS I/O).

### Key Directories & Modules
*   **`src/app.rs`**: Runtime entry orchestration (CLI arguments parsing, task spawning).
*   **`src/tun/`**: TUN device creation, async receiving, and packet summary logic.
*   **`src/proto/`**: Node identity (signatures, versioning), gossip data structures, and wire protocol message schemas.
*   **`src/control/`**: Peer and routing state store (`DashMap`), gossip sync orchestration, and session management.
*   **`src/transport/`**: QUIC direct datagram link management, QUIC/Relay path state machines, TLS configuration, and concurrent link selection policies.
*   **`src/core/`**: IPv4/IPv6 destination extraction and route lookup algorithms.

## Building and Running
The project uses standard Cargo commands:
*   **Format code:** `cargo fmt`
*   **Lint:** `cargo clippy -- -D warnings` (Warnings are treated as errors)
*   **Run all tests:** `cargo test`
*   **Run specific test:** `cargo test test_name` or `cargo test module_name::tests::test_fn`
*   **Build release:** `cargo build --release`
*   **Run with CLI help:** `cargo run -- --help`

## Development Conventions
*   **Rust Edition:** 2024
*   **Formatting:** Max line length of 100 characters, 4 spaces for indentation. Match arms should align with the opening brace. Do not leave explanatory comments in code unless explicitly requested.
*   **Imports:** Grouped in order: `std::` imports, external crates, and internal modules (`crate::...`), separated by blank lines.
*   **Error Handling:** Use `anyhow::Result` as the standard return type. Use `.context()` to attach context to errors, `anyhow::bail!` for early returns, and the `?` operator for propagation.
*   **Logging:** Use `tracing` macros (`error!`, `warn!`, `info!`, `debug!`, `trace!`) with structured fields (e.g., `info!(node_id = %record.node_id, ...)`).
*   **Testing:** Unit tests for private internal logic stay at the bottom of the source file in a `#[cfg(test)] mod tests` block. Integration tests and tests using only public APIs should be placed in the `tests/` directory at the project root. Use `#[tokio::test]` for asynchronous tests.

## Architectural Rules & Invariants
1.  **Separation of Concerns:** Strict separation between control plane and data plane. `TunDevice` performs no routing/peer logic, and `Router` does not store global mutable state.
2.  **Single Source of Truth:** `PeerManager` is the sole authority for route/peer state.
3.  **Security:** Every `NodeRecord` must be cryptographically signed and verified prior to acceptance. 
4.  **Transport:** Link switching is centralized through `transport::link_state::LinkState`. The default path is `QuicDirect`, falling back to `QuicRelay` after consecutive timeouts.