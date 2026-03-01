# Mesh VPN 实现路线图

## 阶段 1：核心数据平面 (TUN ↔ Transport)

**目标**: 两个节点可以通过 QUIC 直连通信

### 1.1 WireMessage 协议 [x] 
- [x] 创建 `src/proto/wire.rs`
- [x] 定义 `WireMessage` enum: Data, NodeRecord, GossipSync, GossipPull, GossipPush
- [x] 实现 `encode()` / `decode()` 使用 rkyv 序列化
- [x] 添加单元测试

### 1.2 Session 会话管理 [x]
- [x] 创建 `src/control/session.rs`
- [x] 定义 `Session` struct 包含 node_id, send channel, recv channel
- [x] 实现 `Session::new()` 从 DualLinkTransport 创建
- [x] 实现 `Session::send()` / `Session::recv()`
- [x] 添加单元测试

### 1.3 TUN 设备增强 [x]
- [x] 在 `src/tun/device.rs` 添加 `send(&self, buf: &[u8])` 方法
- [x] 测试 TUN 双向读写

### 1.4 QUIC 监听器 [x]
- [x] 在 `src/transport/quic.rs` 添加 `QuicListener` struct
- [x] 实现 `QuicListener::bind(addr)` 创建服务端 endpoint
- [x] 实现 `QuicListener::accept()` 接受入站连接
- [x] 实现 `QuicLink::connect(endpoint, server_addr)` 主动连接
- [x] 添加集成测试

### 1.5 重构 app.rs [x]
- [x] 新增命令行参数: `--listen`, `--peer`, `--server`
- [x] 创建本地 `NodeRecord` 并签名
- [x] 初始化 `PeerManager` 并插入本地记录
- [x] 实现 `connect_to_peer()` 连接到已知节点
- [x] 实现 `accept_incoming()` 接受入站连接
- [x] 实现 `tun_to_transport()` 数据平面出站任务
- [x] 实现 `transport_to_tun()` 数据平面入站任务
- [x] 使用 `JoinSet` 管理所有任务

### 1.6 阶段 1 测试 [x]
- [x] 编译通过: `cargo build`
- [x] 单元测试通过: `cargo test`
- [x] 两节点直连测试:
  - 节点 A: `sudo ./mesh --ipv4 10.10.0.1 --listen 0.0.0.0:11000`
  - 节点 B: `sudo ./mesh --ipv4 10.10.0.2 --listen 0.0.0.0:11001 --peer 127.0.0.1:11000`
  - 在 A 上 `ping 10.10.0.2` 成功
  - 在 B 上 `ping 10.10.0.1` 成功

---

## 阶段 2：Gossip 控制平面

**目标**: 节点自动交换路由信息，发现新节点

### 2.1 Gossip 消息集成 [x]
- [x] 在 `WireMessage` 中确认 GossipSync/Pull/Push 已定义
- [x] 实现 `gossip_sync_loop()` 定时广播 GossipSync
- [x] 实现 `handle_gossip_message()` 处理入站 Gossip 消息

### 2.2 Session 管理 [x]
- [x] 创建 `src/control/session_manager.rs`
- [x] 使用 `Arc<DashMap<NodeId, Session>>` 管理所有会话
- [x] 实现 `broadcast()` 向所有节点发送消息
- [x] 实现 `get(node_id)` 获取特定节点会话

### 2.3 节点发现 [x]
- [x] 收到新 NodeRecord 时自动创建 Session 连接
- [x] 实现 `maybe_connect_new_peer()` 从 GossipPush 中发现新节点

### 2.4 阶段 2 测试 [x]
- [x] 三节点测试:
  - A-B 直连
  - B-C 直连
  - 验证 A 能通过 Gossip 发现 C
  - 验证 A-C 可以通信

---

## 阶段 3：初始节点辅助连接信息发现

**目标**: 通过初始节点交换公网/可达地址信息，不依赖 STUN/TURN 与 UDP 打洞

### 3.1 连接信息协议 [x]
- [x] 创建 `src/nat/mod.rs`（重命名为连接发现模块亦可）
- [x] 在 `WireMessage` 添加:
  - `EndpointReport { node_id: NodeId, observed_addrs: Vec<SocketAddr>, private_addrs: Vec<SocketAddr>, ts_ms: u64 }`
  - `EndpointQuery { target: NodeId }`
  - `EndpointInfo { target: NodeId, observed_addrs: Vec<SocketAddr>, private_addrs: Vec<SocketAddr>, ts_ms: u64 }`
- [x] 由初始节点（Bootstrap/已知入口节点）记录“对端观察到的源地址”并回传

### 3.2 地址学习与交换 [x]
- [x] 启动后向初始节点发送 `EndpointReport`
- [x] 收到 `EndpointInfo` 后更新本地 peer 候选地址池（public + private）
- [x] 定义地址优先级策略：`recent public > configured peer > private`
- [x] 增加地址过期机制（基于 `ts_ms`）避免脏地址长期污染

### 3.3 节点记录与路由集成 [x]
- [x] 在 `NodeRecord.Endpoint` 中存储 `observed_addrs` 与 `private_addrs`
- [x] 保留 `NatType` 字段但允许 `Unknown`（不再作为连接前置条件）
- [x] `PeerManager` 统一维护并去重地址集合，供 `connect_to_peer()` 迭代尝试

### 3.4 阶段 3 测试 [x]
- [x] 新增命令: `./mesh report-endpoint` 打印本地上报与回传结果
- [x] 两节点同 NAT + 一个公网初始节点，验证可获取对端公网映射地址
- [x] 节点重连后验证地址学习可复用（无需 STUN）

---

## 阶段 4：TCP 长连接与心跳保活

**目标**: 对 TCP 路径保持长连接，降低重连抖动并提升可达性

### 4.1 保活协议 [x]
- [x] 在 `WireMessage` 添加:
  - `HeartbeatPing { ts_ms: u64, seq: u64 }`
  - `HeartbeatPong { ts_ms: u64, seq: u64 }`
- [x] 约定心跳周期、超时阈值、最大连续丢失次数（默认：5s / 3s / 3）

### 4.2 长连接实现 [x]
- [x] 在 `transport/tcp.rs` 增加连接状态: `Connected/Degraded/Reconnecting`
- [x] 实现心跳发送任务与超时检测
- [x] 实现指数退避重连（带抖动）
- [x] 连接恢复后触发会话重绑定，避免上层感知抖动

### 4.3 链路策略集成 [x]
- [x] 在 `LinkState` 中把“心跳失败”纳入切换事件
- [x] QUIC 不可用时优先复用现存 TCP 长连接
- [x] 若 TCP 长连接稳定，允许延后 QUIC 重试频率（降低无效探测）

### 4.4 阶段 4 测试 [x]
- [x] 打印连接状态: `./mesh --show-link-state`
- [x] 人为断网 10-30 秒后恢复，验证 TCP 自动重连与会话连续性

---

## 阶段 5：Relay 中继服务

**目标**: 直连不可达时通过 Relay 转发

### 5.1 Relay 协议 [x]
- [x] 创建 `src/relay/mod.rs`
- [x] 定义 Relay 消息格式:
  - `RelayRegister { node_id: NodeId }`
  - `RelayForward { to: NodeId, data: Vec<u8> }`
  - `RelayData { from: NodeId, data: Vec<u8> }`

### 5.2 Relay 服务端 [x]
- [x] 创建 `src/relay/server.rs`
- [x] 实现 `RelayServer` 监听并转发数据
- [x] 维护 `node_id -> connection` 映射
- [x] 实现带宽限制和连接管理

### 5.3 Relay 客户端 [ ]
- [ ] 创建 `src/relay/client.rs`
- [ ] 实现 `RelayClient` 连接到 Relay 服务器
- [ ] 实现 `register()` 注册到服务器
- [ ] 实现 `send(to, data)` 通过 Relay 发送

### 5.4 Relay 集成 [ ]
- [ ] 在 `DualLinkTransport` 中添加 Relay 路径
- [ ] 在 `LinkState` 中处理 Relay 相关事件
- [ ] 新增命令行参数: `--relay <addr>` 指定 Relay 服务器

### 5.5 阶段 5 测试 [ ]
- [ ] 启动 Relay 服务器
- [ ] 无法直连的节点通过 Relay 通信
- [ ] 验证数据正确转发

---

## 阶段 6：持久化与 Bootstrap

**目标**: 节点重启后自动恢复

### 6.1 SQLite 持久化 [ ]
- [ ] 创建 `src/storage/mod.rs`
- [ ] 存储已知节点列表
- [ ] 存储本地密钥对
- [ ] 存储连接历史

### 6.2 Bootstrap 集成 [ ]
- [ ] 新增命令行参数: `--bootstrap <addr>` 指定 Bootstrap 服务器
- [ ] 启动时从 Bootstrap 获取初始 peer 列表
- [ ] 定期向 Bootstrap 报告在线状态

---

## 当前状态

- [x] TUN 设备创建和读取
- [x] IPv4/IPv6 路由解析
- [x] QUIC/TCP 双链路传输
- [x] NodeRecord 签名验证
- [x] Gossip 协议定义
- [x] LinkState 状态机
- [x] 阶段 1: WireMessage 协议
- [x] 阶段 1: Session 管理
- [x] 阶段 1: TUN 双向通信
- [x] 阶段 1: 两节点连通测试
- [x] 阶段 2: Gossip 消息集成
- [x] 阶段 2: Session 管理
- [x] 阶段 2: 节点发现
- [ ] **阶段 2: 三节点测试** ← 当前
