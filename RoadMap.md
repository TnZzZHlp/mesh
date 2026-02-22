# Mesh VPN RoadMap (Execution Version)

Last updated: 2026-02-22

## 0. Targets and Constraints

- Node scale: <= 50
- Per P2P bandwidth target: < 1 Gbps
- Preferred path: QUIC direct
- Fallback: QUIC Relay + TCP Relay
- Discovery strategy: Bootstrap + full gossip
- Delivery strategy: layered incremental delivery

## 1. Current Status Snapshot

### Completed

- Milestone 1.1 (TUN usable)
- Milestone 1.1b (Dual-stack base)
- Milestone 1.2 (real QUIC/TCP transport integration)
- Protocol core scaffolding:
  - `NodeRecord` + signature verification
  - Gossip digest/pull/push schema
  - `PeerManager` upsert/resolve core APIs
  - Link failover state machine (`QuicDirect/QuicRelay/TcpRelay`)
  - Router IPv4/IPv6 destination parsing and route lookup
- Runtime dual-link arbitration scaffold:
  - `transport::dual_link::DualLinkTransport`
  - QUIC/TCP concurrent send/recv with `tokio::select!`
  - policy-based preference (`PreferQuic` / `PreferTcp`)
  - `transport::quic::QuicLink` based on `quinn` datagram
  - `transport::tcp::TcpLink` length-prefixed framed channel
  - real socket runtime wiring through `DualLinkTransport::with_links`

### In Progress

- Milestone 1.3 (end-to-end forwarding)

## 2. Phase Plan

## Phase 1 - Data Plane Bring-up

### Milestone 1.1 - TUN usable (Done)

Scope:

- Create TUN
- Configure IPv4/netmask/MTU
- Async packet receive loop
- Packet summary logging

Acceptance:

- Non-local virtual IP ping request appears in TUN logs

### Milestone 1.1b - Dual-stack base (Done)

Scope:

- Promote virtual route key to `IpAddr`
- Support IPv6 destination parse in Router
- Add optional CLI IPv6 config and Linux TUN IPv6 assignment

Acceptance:

- IPv4/IPv6 packets are both parsed and routed by Router unit tests
- CLI exposes `--ipv6` and `--ipv6-prefix-len`

### Milestone 1.2 - Real QUIC/TCP direct path (Done)

Scope:

- Keep `transport::dual_link` as arbitration entry point
- Add `transport/quic.rs` for direct peer session
- Add `transport/tcp.rs` framed channel for fallback path
- Wire real sockets into dual-link send/recv APIs

Acceptance:

- Node A/B can exchange payloads with QUIC preferred and TCP fallback
- Forced QUIC failure auto-falls back through `select` policy path

### Milestone 1.3 - End-to-end forwarding

Path:

```text
TUN -> Router -> DualLink(QUIC/TCP) -> Router -> TUN
```

Scope:

- Wire `core::Router` to runtime packet loop
- Use `PeerManager::resolve_dst` for outbound path decision
- Write inbound payload back to TUN
- Validate both IPv4 and IPv6 packet forwarding paths

Acceptance:

- IPv4 virtual ping between two nodes succeeds
- IPv6 virtual ping between two nodes succeeds

## Phase 2 - Bootstrap + Full Gossip

### Milestone 2.1 - Bootstrap registration

Scope:

- Implement bootstrap client/server registration
- Server returns observed external address
- Heartbeat and stale cleanup

Acceptance:

- Multiple nodes visible with current endpoint on bootstrap server

### Milestone 2.2 - Gossip digest sync

Scope:

- `GossipSync -> GossipPull -> GossipPush`
- Default: interval 5s, fanout 2, max push records 64
- Apply freshness rule `(epoch, ts_ms)`

Acceptance:

- New node joins and receives full reachable peer records by gossip convergence

## Phase 3 - NAT Coordination + QUIC Direct Recovery

### Milestone 3.1 - Punch coordination protocol

Scope:

- `ConnectRequest` and `PunchInstruction`
- Coordinated `connect_at` scheduling

Acceptance:

- Direct QUIC success rate >= 80% in target NAT lab profiles

### Milestone 3.2 - Retry and fallback trigger

Scope:

- Retry window and timeout policy
- Feed timeout/success events into `LinkState`

Acceptance:

- Failed direct attempts enter relay path without manual intervention

## Phase 4 - Dual Relay Fallback

### Milestone 4.1 - QUIC Relay

Scope:

- Bootstrap node relay forwarding for QUIC path
- Peer path states: `QuicDirect -> QuicRelay`

Acceptance:

- Force direct failure still keeps connectivity via QUIC relay

### Milestone 4.2 - TCP Relay

Scope:

- Implement TCP framed relay channel
- Integrate with existing `LinkState` transition rules

Acceptance:

- When QUIC paths are unavailable, TCP relay remains functional

### Milestone 4.3 - Auto recovery

Scope:

- Periodic direct-path probes
- Stable-window based switch-back to direct

Acceptance:

- Relay mode can auto-return to direct when conditions recover

## Phase 5 - Performance Stabilization (<1Gbps target)

### Milestone 5.1 - Data path batching and allocation control

Scope:

- Packet batching where possible
- Reduce per-packet allocation churn

Acceptance:

- Throughput and CPU improve measurably vs baseline

### Milestone 5.2 - Socket/buffer tuning

Scope:

- Tune UDP/TCP buffer sizes and runtime backpressure thresholds

Acceptance:

- Sustained throughput under soak with no queue explosion

### Milestone 5.3 - Route snapshot optimization

Scope:

- Reduce lock contention for read-hot route lookups

Acceptance:

- Stable latency under multi-peer concurrent forwarding

## Phase 6 - Reliability and Operations

### Milestone 6.1 - Health monitoring

Scope:

- Link heartbeat/telemetry
- Dead/suspect peer lifecycle handling

### Milestone 6.2 - Observability

Scope:

- Structured metrics and key counters:
  - direct success rate
  - relay ratio
  - switch counts
  - gossip convergence delay

### Milestone 6.3 - Soak and failure drills

Scope:

- Long-run tests (24h/48h)
- Node restart, packet loss, and relay outage simulation

Acceptance:

- No critical crash, no unbounded memory growth, expected auto-recovery

## 3. Milestone Gates (Must Pass)

- Gate A: `cargo fmt && cargo clippy -- -D warnings && cargo test`
- Gate B: two-node functional verification for the current milestone
- Gate C: roadmap and docs updated with milestone status
- Gate D: dual-link fallback behavior verified by test (preferred path + fallback path)

## 4. Risks and Mitigations

- Risk: NAT diversity causes unstable direct connectivity
  - Mitigation: strict relay fallback and periodic direct re-probe
- Risk: gossip amplification under churn
  - Mitigation: digest-based pull and push caps
- Risk: path flapping between direct/relay
  - Mitigation: cooldown window + success threshold in `LinkState`
- Risk: false preference under asymmetric link quality
  - Mitigation: keep policy explicit + configurable timeout budgets in dual-link send path
