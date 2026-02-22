# AGENTS.md - Mesh VPN Engineering Guide

This file defines implementation and collaboration rules for this repository.

## 1. Project Positioning

Mesh is a Rust Layer 3 virtual network project with the following targets:

- Network size: <= 50 nodes
- Throughput target: per P2P path < 1 Gbps
- Preferred path: QUIC direct first, relay fallback
- Topology: bootstrap-assisted decentralized mesh (full gossip + direct P2P)

## 2. Current Code Layout (Source of Truth)

```text
src/
  app.rs                    # Runtime entry orchestration (args, task spawn)
  tun/
    device.rs               # TUN creation + async recv + packet summary (+ Linux IPv6 addr setup)
  proto/
    node_record.rs          # Node identity card, signature, versioning
    gossip.rs               # Gossip digest/pull/push/sync data structures
  control/
    peer_manager.rs         # Peer/routing state store (DashMap)
    gossip_worker.rs        # Gossip sync orchestration helpers
  transport/
    channel.rs             # Shared outbound packet + ack channel envelope
    link_state.rs           # QUIC/Relay/TCP path state machine
    quic.rs                 # QUIC direct datagram link (quinn-based)
    tcp.rs                  # TCP length-prefixed framed fallback link
    dual_link.rs            # QUIC/TCP runtime wiring + concurrent select policy
  core/
    router.rs               # IPv4/IPv6 dst extraction + route lookup
  lib.rs
  main.rs
```

When adding features, keep this layering:

- `proto`: wire/message schema and serialization
- `control`: peer/network state and consistency logic
- `core`: packet routing decisions
- `transport`: physical path and failover state
- `tun`: OS interface I/O only

## 3. Non-Negotiable Architecture Rules

1. Separate control plane and data plane.
2. `TunDevice` does no route/peer logic.
3. `Router` does not store global mutable state.
4. `PeerManager` is the only source of route/peer truth.
5. Link switching must go through `transport::link_state::LinkState`.
6. Every `NodeRecord` must be signed and verified before acceptance.
7. QUIC/TCP concurrent send/recv arbitration must be centralized in `transport::dual_link`.

## 4. Protocol Invariants

### 4.1 NodeRecord

- `node_id = sha256(pubkey)`
- `virtual_ip` is `std::net::IpAddr` (dual stack)
- Record freshness compare: `(epoch, ts_ms)` tuple
- New record replaces old only when freshness is strictly newer
- Invalid signatures are always rejected

### 4.2 Gossip

- Use `GossipSync` (digest exchange) -> `GossipPull` -> `GossipPush`
- Pull unknown or newer records only
- Respect push size cap (`max_push_records`)

### 4.3 Link State

Default active path: `QuicDirect`

Fallback and recovery:

- 3 consecutive `QuicTimeout` from direct -> `QuicRelay`
- 3 consecutive `QuicTimeout` from relay -> `TcpRelay`
- Recovery to direct requires cooldown window + consecutive `QuicOk`

### 4.4 Dual-Link Select Policy

- `transport::dual_link::DualLinkTransport` handles QUIC/TCP concurrent send/recv.
- QUIC direct path implementation must use `quinn`.
- TCP fallback path implementation must use framed payload transport (`u32 length + bytes`).
- `tokio::select!` uses policy bias:
  - `PreferQuic`: QUIC first, fallback TCP.
  - `PreferTcp`: TCP first, fallback QUIC.
- Timeout/closed events are surfaced as typed `SendError`.

## 5. Build/Test Commands

```bash
cargo fmt
cargo clippy -- -D warnings
cargo test
cargo run -- --help
```

## 6. Definition of Done (for any feature PR)

1. Correct module placement (`proto/control/core/transport/tun`)
2. Unit tests for new behavior and edge cases
3. `cargo fmt` clean
4. `cargo clippy -- -D warnings` clean
5. `cargo test` all pass
6. Update `RoadMap.md` progress markers if milestone state changed

## 7. Known Constraints

- Current `tun` crate integration is single-queue in practice for this repo.
- TUN IPv6 assignment is implemented on Linux via `ip -6 addr replace`.
- `ping` to local virtual IP (e.g. local interface address itself) may hit `lo` and not TUN read path.
- For packet log validation, ping a non-local virtual IP in the same virtual subnet.
- `NodeRecord` currently carries one primary virtual IP (`IpAddr`) per node.
- QUIC socket tests may require UDP bind permission in restricted sandboxes.

## 8. Execution Order (High Level)

Follow `RoadMap.md` milestones strictly. Do not start NAT punching or dual relay before:

1. `TUN -> Router(IPv4/IPv6) -> QUIC/TCP -> Router -> TUN` is verified.
2. Peer state + gossip digest sync is stable.
