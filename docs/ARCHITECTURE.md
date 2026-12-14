# mesh v0.1 Architecture & Verification Notes

## System Architecture

```mermaid
flowchart TB
    subgraph Admin["本机运维与 Web 管理面板 (仅 127.0.0.1 回环)"]
        Browser["浏览器 Vue 3 SPA"]
        Web["mesh web :19480\nWebAuthn Passkey 首次强制绑定\nHttpOnly Session Cookie"]
        CLI["mesh CLI / Prometheus\npeer list · path show · doctor · /metrics"]
        Browser <-->|"HTTP + WebAuthn / JSON"| Web
    end

    subgraph Control["控制面与首次引导 (Controller)"]
        IrohBS["Iroh 1.7 引导器\nALPN mesh/bootstrap/1\n仅首次发现用，入网后即关闭"]
        CtrlRPC["mesh-control 二进制 RPC :19443\nTLS 1.3 + X25519MLKEM768\nALPN mesh-control/1 · 确定性 CBOR"]
        SQLite[("SQLite 状态库\nIPAM · 成员审批/撤销\n防回退快照 · TTL 候选 · 中继 Offer")]
        CtrlRPC <--> SQLite
        Web <-->|"本地读取/审批"| SQLite
    end

    subgraph NodeA["节点 A (Linux TUN / Windows Wintun · 10.203.0.2)"]
        AppA["上层应用 SSH / DB / HTTP"]
        TunA["MeshTun (mesh0 · MTU 1120)\n64包 try_recv 批排空 · 路由冲突检测"]
        DpA["PeerSession 数据面\nEED 逐包调度器 · 256KiB 零分配 tx_slab\n源 IP ACL · 512包/15ms 重排 · FastRxSink"]
        AppA <--> TunA
        TunA <--> DpA
        CLI -.->|"127.0.0.1:19400"| DpA
        Web -.->|"代理 /admin/peers"| DpA
    end

    subgraph NodeB["节点 B (Linux TUN / Windows Wintun · 10.203.0.3)"]
        DpB["PeerSession 数据面\nEED 逐包调度 · 源 IP ACL\n200ms DeliveryReport · 1s Probe"]
        TunB["MeshTun (mesh0 · MTU 1120)"]
        AppB["上层应用"]
        DpB <--> TunB
        TunB <--> AppB
    end

    subgraph Relay["授权单跳中继节点 (mesh relay :4435)"]
        RelaySrv["TCP Rendezvous 转发器\n校验单次 SignedRelayTicket\n仅透传密文 · 不见明文"]
    end

    NodeB -.->|"1. 首次 mesh join NetworkID\n拉取根签名引导清单后关闭"| IrohBS
    DpA <-->|"2. 控制面同步 (无 HTTP)\nCSR 领证 · CBOR 快照 · 候选 · 票据"| CtrlRPC
    DpB <-->|"2. 控制面同步 (无 HTTP)\nSPKI 指纹固定校验"| CtrlRPC

    DpA <==>|"3a. 直连 QUIC DATAGRAM (IPv4/IPv6)\nmTLS 1.3 + X25519MLKEM768 · BBR"| DpB
    DpA <==>|"3b. 直连 TCP/TLS 批写合并 (IPv4/IPv6)\nmTLS 1.3 + X25519MLKEM768 · 多网卡源绑定"| DpB
    DpA <==>|"3c. 外层 mTLS (mesh-relay/1)"| RelaySrv
    RelaySrv <==>|"内层端到端 mTLS 1.3 + X25519MLKEM768"| DpB
```

## Crate & Module Layout

| Component | Responsibility |
| --- | --- |
| `mesh-protocol` | Ed25519 identity & 256-bit `NodeId`, Crockford Base32 `NetworkId` (`mesh1-...`), 24-byte `DataHeader`, deterministic CBOR `SignedSnapshot`, `BootstrapManifest`, `RelayTicket`, IPv4 parser |
| `mesh-transport` | Mutual TLS 1.3 strictly pinned to `X25519MLKEM768` (`aws-lc-rs`, no 0-RTT/resumption, no classic downgrade), dual-stack IPv4/IPv6 Quinn QUIC DATAGRAM (BBR + 4 MiB buffers) + coalesced batched TCP/TLS with multi-NIC source binding |
| `mesh-tun` | Linux TUN & Windows Wintun (`tun-rs`), `try_recv`/`try_send` non-blocking fast path, local route conflict checker, single-owner subnet route validation, owned route tracker & LPM + source-IP ACL table |
| `mesh-dataplane` | `PeerSession` (split TX/RX locks, 256 KiB zero-malloc `tx_slab`, zero-hop `FastRxSink`), Earliest Estimated Delivery (`EedScheduler`) per-packet scheduler + per-flow fallback, bounded reorder buffer (15 ms / 512 pkts / 8 MiB cap), 200 ms receiver delivery reports & 1 s probes |
| `mesh-control` | HTTP-free binary CBOR-over-TLS RPC (`ALPN mesh-control/1`, SPKI pinned) + SQLite transactional IPAM (`UNIQUE(network_uuid, virtual_ip)`, revocation cooldown), challenge-response join, CSR cert signing, anti-rollback CBOR snapshots, TTL candidate endpoint store, relay offer queue |
| `mesh-bootstrap` | First-time bootstrap manifest fetch & cryptographic verification via Iroh 1.7 (`ALPN mesh/bootstrap/1`, zero IP/port needed) with manual TCP / file fallback; shut down immediately after join |
| `mesh-relay` | Single-hop TCP rendezvous relay enforcing peer-bound single-use `SignedRelayTicket`, outer mTLS (`mesh-relay/1`) + end-to-end inner mTLS (`mesh-relay-inner/1`, `X25519MLKEM768`) |
| `mesh-cli` | Unified `mesh` binary: turnkey `host`, `join <NetworkId>`, `web` (WebAuthn Passkey panel), `pending`, `approve`, `revoke`, plus `identity`, `network`, `member`, `route`, `controller`, `relay`, `daemon`, `doctor` |
| `web/` | Vue 3 + TypeScript + Vite admin SPA served by `mesh web` on loopback (`127.0.0.1:19480`), enforcing mandatory first-time Passkey (WebAuthn/FIDO2) binding |

## Protocol Summary

- **First-Time Bootstrap**: Iroh 1.7 QUIC (`mesh/bootstrap/1`) or fallback TCP carrying a root-signed `SignedBootstrapManifest` (CBOR + Ed25519).
- **Control Plane (Node ↔ Controller)**: Direct length-prefixed (`[u32 len][deterministic CBOR]`) binary RPC over TLS 1.3 + `X25519MLKEM768` (`ALPN mesh-control/1`, SPKI pinned) — zero HTTP dependency.
- **Data Plane (Peer ↔ Peer)**: Dual-stack IPv4/IPv6 QUIC DATAGRAM, batched TCP/TLS, and single-hop `RelayTcp` — all mTLS 1.3 + `X25519MLKEM768`, 24-byte binary `DataHeader` + raw IPv4 packet (default MTU `1120`), CBOR control messages.
- **Local Management & Web UI**: Loopback-only HTTP on `127.0.0.1:19400` (`/admin/*`, Prometheus `/metrics`) and `127.0.0.1:19480` (Vue 3 SPA + WebAuthn Passkey + `HttpOnly` cookie session).

## Security Invariants (v0.1)

- **Key Exchange**: TLS 1.3 + `X25519MLKEM768` only across control plane, TCP, QUIC, and relayed inner TLS. Classic X25519-only peers are rejected without silent downgrade.
- **Identity Binding**: Peer `NodeId` is always re-derived from the verified X.509 leaf certificate's Ed25519 public key — never trusted from peer self-reporting. Device private keys never leave the device (member certs are issued via local PKCS#10 CSR).
- **Anti-Rollback**: `SnapshotVerifierState` rejects any snapshot with `revision < max_revision` or conflicting bytes for the same `revision`.
- **Source-IP ACL**: Every inbound packet from a peer is checked against `RoutingTable::is_source_authorized(peer, src_ip)` before writing to TUN.
- **Web Panel Auth**: First-time access strictly requires hardware/platform Passkey binding (`webauthn-rs`); all `/api/*` management endpoints return `401` until bound and authenticated.
- **Inner MTU**: Default `1120` bytes IPv4 across QUIC DATAGRAM, TCP/TLS, and RelayTcp paths.
