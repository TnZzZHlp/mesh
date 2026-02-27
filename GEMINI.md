# GEMINI.md - Mesh Project Context

This file provides instructional context for AI agents working on the `mesh` project.

## Project Overview

`mesh` is a decentralized Layer 3 virtual network (VPN/Mesh) implemented in Rust. It is designed to create a secure, peer-to-peer mesh network for up to 50 nodes.

### Key Features
- **Decentralized**: Bootstrap-assisted mesh with full gossip for peer discovery.
- **Dual-Stack**: Supports both IPv4 and IPv6 virtual networking.
- **Transport**: Uses QUIC (`quinn`) as the primary direct path, with TCP fallback.
- **Layer 3**: Operates at the IP layer using TUN interfaces.
- **Performance**: Target throughput < 1 Gbps per P2P path.

### Core Technologies
- **Rust (Edition 2024)**: High-performance, memory-safe systems programming.
- **Tokio**: Asynchronous runtime for I/O and task orchestration.
- **QUIC (quinn)**: Primary encrypted, multiplexed transport.
- **TUN**: OS-level virtual network interface.
- **rkyv**: Zero-copy serialization for gossip and node records.
- **ed25519-dalek**: Cryptographic signing and verification of node identities.

## Project Architecture

The codebase is organized into five distinct layers, as defined in `AGENTS.md`:

- **`proto`**: Wire/message schema and serialization (`NodeRecord`, `Gossip`).
- **`control`**: Peer/network state and consistency logic (`PeerManager`, `GossipWorker`).
- **`core`**: Packet routing decisions and IP header inspection (`Router`).
- **`transport`**: Physical path management, link state machines, and failover (`QuicLink`, `TcpLink`, `DualLink`).
- **`tun`**: OS interface I/O only (`TunQueue`).

### Non-Negotiable Architecture Rules
1. **Separation of Concerns**: Keep control plane (gossip, peer management) and data plane (packet routing, transport) separate.
2. **Immutable Router**: The `Router` should not store global mutable state; use `PeerManager` as the source of truth.
3. **Signed Records**: Every `NodeRecord` must be signed and verified before acceptance.
4. **Link Management**: All link switching must be handled through `transport::link_state::LinkState`.
5. **Centralized Arbitration**: QUIC/TCP concurrent send/recv must be centralized in `transport::dual_link`.

## Security

- **Encryption**: All transport communication (QUIC) is encrypted using TLS.
- **Certificates**: The `certs/` directory contains the necessary TLS certificates:
  - `mesh_ca.crt.pem`: Root Certificate Authority.
  - `mesh_shared.crt.pem` / `mesh_shared.key.pem`: Shared certificate/key for node authentication.
- **Node Signing**: Node records are signed with Ed25519 keys to prevent spoofing.

## Building and Running

### Prerequisites
- Rust (latest stable)
- Linux (for TUN device support)

### Key Commands
- **Build**: `cargo build`
- **Run**: `cargo run -- [ARGS]`
  - Example: `cargo run -- --name mesh0 --ipv4 10.10.0.1 --listen 0.0.0.0:11000 --server`
- **Test**: `cargo test`
- **Lint**: `cargo clippy -- -D warnings`
- **Format**: `cargo fmt`

## Development Conventions

- **Module Placement**: Adhere strictly to the layering described in the Architecture section.
- **Error Handling**: Use `anyhow` for application-level errors and `thiserror` (if needed) for library-level errors.
- **Logging**: Use the `tracing` crate for instrumentation.
- **Verification**: Any new feature must include unit tests and pass `clippy` and `fmt`.
- **Roadmap**: Refer to `RoadMap.md` for current development milestones.

## Important Files
- `AGENTS.md`: Detailed engineering guide and protocol invariants.
- `RoadMap.md`: Project status and upcoming milestones.
- `TODO.md`: Pending tasks and bug fixes.
- `Cargo.toml`: Project dependencies and metadata.
