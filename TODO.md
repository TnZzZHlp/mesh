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

## 阶段 3：NAT 探测

**目标**: 探测本地 NAT 类型，获取公网地址

### 3.1 STUN 客户端 [ ]
- [ ] 创建 `src/nat/mod.rs`
- [ ] 创建 `src/nat/stun.rs`
- [ ] 实现 STUN Binding Request/Response 解析
- [ ] 实现 `StunClient::query_public_addr(stun_server)` 获取公网地址
- [ ] 测试: 查询 `stun.l.google.com:19302`

### 3.2 NAT 类型探测 [ ]
- [ ] 创建 `src/nat/probe.rs`
- [ ] 实现 RFC 3489 NAT 类型探测算法
- [ ] 定义 `NatType` enum: Cone, Symmetric, Unknown (已有在 node_record.rs)
- [ ] 实现 `probe_nat_type()` 返回完整 NAT 信息

### 3.3 NAT 信息存储 [ ]
- [ ] 在 `NodeRecord.Endpoint` 中填充正确的 NAT 类型
- [ ] 在启动时自动探测并更新本地记录

### 3.4 阶段 3 测试 [ ]
- [ ] 打印 NAT 类型: `./mesh --probe-nat`
- [ ] 在不同网络环境下验证探测结果

---

## 阶段 4：UDP 打洞

**目标**: NAT 后节点可以通过打洞直连

### 4.1 打洞协议 [ ]
- [ ] 在 `WireMessage` 添加:
  - `PunchRequest { local_public: SocketAddr, local_private: SocketAddr }`
  - `PunchResponse { remote_public: SocketAddr, remote_private: SocketAddr }`
  - `PunchReady`

### 4.2 打洞实现 [ ]
- [ ] 创建 `src/nat/punch.rs`
- [ ] 实现 `HolePuncher` struct
- [ ] 实现 `punch_cone_to_cone()` 双向打洞
- [ ] 实现 `punch_symmetric_to_cone()` 单侧打洞
- [ ] 处理 Symmetric-Symmetric 情况 (跳过打洞，使用 Relay)

### 4.3 打洞流程集成 [ ]
- [ ] 新连接建立前先尝试打洞
- [ ] 打洞成功后升级 QUIC 直连
- [ ] 打洞失败则使用 Relay 或 TCP fallback

### 4.4 阶段 4 测试 [ ]
- [ ] 在 NAT 环境下测试两节点打洞
- [ ] 验证 Cone-Cone 场景
- [ ] 验证 Cone-Symmetric 场景

---

## 阶段 5：Relay 中继服务

**目标**: 打洞失败时通过 Relay 转发

### 5.1 Relay 协议 [ ]
- [ ] 创建 `src/relay/mod.rs`
- [ ] 定义 Relay 消息格式:
  - `RelayRegister { node_id: NodeId }`
  - `RelayForward { to: NodeId, data: Vec<u8> }`
  - `RelayData { from: NodeId, data: Vec<u8> }`

### 5.2 Relay 服务端 [ ]
- [ ] 创建 `src/relay/server.rs`
- [ ] 实现 `RelayServer` 监听并转发数据
- [ ] 维护 `node_id -> connection` 映射
- [ ] 实现带宽限制和连接管理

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
- [ ] Symmetric-Symmetric NAT 节点通过 Relay 通信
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
