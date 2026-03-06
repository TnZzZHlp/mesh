# Mesh VPN Implementation TODO

## Phase 1: 基础设施

### 1.1 配置模块 `src/config.rs`

**实现内容**:
- [x] 定义配置结构体
  ```rust
  struct InterfaceConfig {
      private_key: String,      // Base64 Ed25519 私钥
      address: String,          // CIDR 格式，如 "10.0.0.1/24"
      listen_port: u16,         // 监听端口，默认 30003
  }
  
  struct PeerConfig {
      public_key: String,       // Base64 Ed25519 公钥
      endpoint: String,         // 对端地址，如 "192.168.1.2:9000"
      allowed_ips: Vec<String>, // 允许的 IP 列表，如 ["10.0.0.2/32"]
  }
  
  struct Config {
      interface: InterfaceConfig,
      peers: Vec<PeerConfig>,
  }
  ```
- [x] 实现 `Config::from_file(path: &Path) -> Result<Config>`
- [x] 实现 `Config::parse(json: &str) -> Result<Config>`
- [x] 实现 IP 地址解析：`address` 字段解析为 `(IpAddr, u8)` (IP + 前缀长度)
- [x] 实现 `allowed_ips` 解析为 `Vec<IpNet>`

**测试计划**:
- [x] `test_parse_valid_config` - 解析有效配置文件
- [x] `test_parse_invalid_json` - 无效 JSON 返回错误
- [x] `test_parse_missing_required_field` - 缺少必填字段返回错误
- [x] `test_parse_ipv4_address` - IPv4 地址解析正确
- [x] `test_parse_ipv6_address` - IPv6 地址解析正确
- [x] `test_parse_allowed_ips` - allowed_ips 解析为正确的 IP 网段
- [x] `test_empty_peers_list` - 空 peers 列表有效
- [x] `test_multiple_peers` - 多个 peer 解析正确

**验收标准**:
- 所有单元测试通过
- 配置文件解析无警告
- 错误信息清晰（使用 `.context()`）

---

### 1.2 密码学模块 `src/crypto.rs`

**实现内容**:
- [x] 定义密钥类型
  ```rust
  struct KeyPair {
      secret: ed25519_dalek::SigningKey,
      public: ed25519_dalek::VerifyingKey,
  }
  ```
- [x] 实现 `KeyPair::generate() -> KeyPair` - 生成新密钥对
- [x] 实现 `KeyPair::from_base64(secret_b64: &str) -> Result<KeyPair>`
- [x] 实现 `KeyPair::to_base64(&self) -> (String, String)` - 返回 (secret_b64, public_b64)
- [x] 实现 `KeyPair::sign(&self, message: &[u8]) -> Signature`
- [x] 实现 `verify(public_key: &VerifyingKey, message: &[u8], signature: &Signature) -> bool`
- [x] 实现 `generate_self_signed_cert(keypair: &KeyPair) -> Result<(Certificate, PrivateKey)>`
  - 使用 rcgen 或手写生成自签名证书
  - 公钥作为证书 Subject Alternative Name
- [x] 实现 `verify_peer_cert(cert: &Certificate, expected_public_key: &VerifyingKey) -> bool`

**测试计划**:
- [x] `test_keypair_generate` - 生成密钥对成功
- [x] `test_keypair_to_from_base64` - Base64 编解码往返正确
- [x] `test_keypair_from_invalid_base64` - 无效 Base64 返回错误
- [x] `test_sign_verify_success` - 签名验证成功
- [x] `test_sign_verify_wrong_key` - 错误公钥验证失败
- [x] `test_sign_verify_tampered_message` - 篡改消息验证失败
- [x] `test_generate_self_signed_cert` - 生成证书成功
- [x] `test_verify_peer_cert_success` - 证书验证成功
- [x] `test_verify_peer_cert_wrong_key` - 公钥不匹配验证失败

**验收标准**:
- 所有单元测试通过
- 使用常量时间比较（避免时序攻击）
- 错误处理使用 `anyhow`

---

### 1.3 CLI 和日志 `src/main.rs`

**实现内容**:
- [x] 定义 CLI 参数
  ```rust
  #[derive(Parser)]
  struct Args {
      /// 配置文件路径
      #[arg(short, long)]
      config: PathBuf,
      
      /// 日志级别，默认 info
      #[arg(short, long, default_value = "info")]
      log_level: String,
  }
  ```
- [x] 实现 `init_logging(level: &str) -> Result<()>`
  - 使用 tracing_subscriber
  - 输出到 stdout，格式化时间戳
- [x] 实现 `keygen` 子命令
  ```rust
  mesh keygen  # 输出 private_key 和 public_key
  ```
- [x] 主函数骨架：解析参数 -> 加载配置 -> 初始化日志

**测试计划**:
- [x] `test_cli_parse_config_arg` - 解析 --config 参数
- [x] `test_cli_default_log_level` - 默认日志级别为 info
- [x] `test_keygen_output_format` - keygen 输出正确格式
- [x] `test_keygen_keys_valid` - keygen 生成的密钥有效

**验收标准**:
- CLI 帮助信息清晰
- 日志格式统一
- `mesh --help` 正常工作

---

## Phase 2: 协议层

### 2.1 节点记录 `src/proto/node_record.rs`

**实现内容**:
- [x] 定义节点记录结构
  ```rust
  struct NodeRecord {
      public_key: VerifyingKey,     // 节点公钥
      virtual_ip: IpAddr,          // 虚拟 IP
      epoch: u64,                  // 时间戳 epoch
      ts_ms: u32,                  // 时间戳毫秒
      signature: Signature,        // 签名
  }
  ```
- [x] 实现 `NodeRecord::new(keypair: &KeyPair, virtual_ip: IpAddr) -> NodeRecord`
- [x] 实现 `NodeRecord::verify(&self) -> bool` - 验证签名
- [x] 实现 `NodeRecord::is_newer_than(&self, other: &NodeRecord) -> bool`
- [x] 实现 `NodeRecord` 的序列化/反序列化（rkyv 或 bincode）

**测试计划**:
- [x] `test_node_record_create` - 创建节点记录成功
- [x] `test_node_record_verify_valid` - 有效签名验证通过
- [x] `test_node_record_verify_invalid` - 无效签名验证失败
- [x] `test_node_record_newer_comparison` - 时间戳比较正确
- [x] `test_node_record_serialize_deserialize` - 序列化往返正确
- [x] `test_node_record_tampered_fails_verify` - 篡改数据验证失败

**验收标准**:
- 签名验证严格
- 时间戳比较正确处理溢出
- 序列化高效（考虑使用 rkyv 零拷贝）

---

### 2.2 Wire Protocol `src/proto/wire.rs`

**实现内容**:
- [x] 定义消息类型枚举
  ```rust
  enum MessageType: u8 {
      Data = 0x01,
      Handshake = 0x02,
      GossipDigest = 0x10,
      GossipPull = 0x11,
      GossipPush = 0x12,
      Heartbeat = 0x20,
  }
  ```
- [x] 定义数据消息
  ```rust
  struct DataMessage {
      src_ip: IpAddr,        // 源虚拟 IP
      dst_ip: IpAddr,        // 目标虚拟 IP
      payload: Bytes,        // 原始 IP 包
  }
  ```
- [x] 定义握手消息
  ```rust
  struct HandshakeMessage {
      node_record: NodeRecord,
      supported_versions: Vec<u32>,
  }
  ```
- [x] 实现 `WireMessage` 枚举和序列化
- [x] 实现消息编解码函数
  - `encode_message(msg: &WireMessage) -> Result<Bytes>`
  - `decode_message(data: &[u8]) -> Result<WireMessage>`

**测试计划**:
- [x] `test_encode_decode_data_message` - 数据消息编解码正确
- [x] `test_encode_decode_handshake_message` - 握手消息编解码正确
- [x] `test_encode_decode_gossip_messages` - Gossip 消息编解码正确
- [x] `test_message_type_discrimination` - 消息类型区分正确
- [x] `test_decode_invalid_message` - 无效数据返回错误
- [x] `test_decode_truncated_message` - 截断数据返回错误

**验收标准**:
- 消息类型区分明确
- 编解码无数据丢失
- 错误处理完善

---

### 2.3 Gossip 协议 `src/proto/gossip.rs`

**实现内容**:
- [x] 定义 Gossip Digest
  ```rust
  struct GossipDigest {
      entries: Vec<DigestEntry>,
  }
  
  struct DigestEntry {
      public_key: VerifyingKey,
      epoch: u64,
      ts_ms: u32,
  }
  ```
- [x] 定义 Gossip Pull 请求
  ```rust
  struct GossipPull {
      requested_keys: Vec<VerifyingKey>,
  }
  ```
- [x] 定义 Gossip Push 响应
  ```rust
  struct GossipPush {
      records: Vec<NodeRecord>,
  }
  ```
- [x] 实现 Digest 生成函数（从 NodeRecord 列表）
- [x] 实现差异检测函数
  ```rust
  fn diff_digests(local: &GossipDigest, remote: &GossipDigest) -> Vec<VerifyingKey>
  ```

**测试计划**:
- [x] `test_gossip_digest_creation` - Digest 创建正确
- [x] `test_gossip_digest_diff_empty` - 空 Digest 差异检测
- [x] `test_gossip_digest_diff_partial` - 部分差异检测正确
- [x] `test_gossip_pull_encode_decode` - Pull 请求编解码正确
- [x] `test_gossip_push_encode_decode` - Push 响应编解码正确
- [x] `test_gossip_digest_ordering` - Digest 排序不影响结果

**验收标准**:
- Gossip 协议状态机清晰
- 差异检测高效
- 避免全量同步

---

## Phase 3: TUN 层

### 3.1 TUN 设备 `src/tun/device.rs`

**实现内容**:
- [x] 定义 TUN 设备结构
  ```rust
  struct TunDevice {
      device: AsyncDevice,
      name: String,
  }
  ```
- [x] 实现 `TunDevice::create(name: Option<&str>) -> Result<TunDevice>`
  - 使用 tun-rs crate
  - 自动分配名称（如 mesh0）或指定名称
- [x] 实现 `TunDevice::set_ip(&self, addr: IpAddr, prefix: u8) -> Result<()>`
  - 设置虚拟 IP 地址
  - 支持 IPv4 和 IPv6
- [x] ~~实现 `TunDevice::up(&self) -> Result<()>` - 启用接口~~ (跳过：TUN 设备创建后默认启用)
- [x] 实现 `TunDevice::recv(&self) -> impl Stream<Item=Result<Bytes>>` - 异步接收
- [x] 实现 `TunDevice::send(&self, packet: Bytes) -> Result<()>` - 异步发送

**测试计划**:
- [x] `test_tun_create` - TUN 设备创建成功
- [x] `test_tun_set_ipv4` - IPv4 地址设置成功
- [x] `test_tun_set_ipv6` - IPv6 地址设置成功
- [x] `test_tun_name_assignment` - 接口名称正确
- [x] ~~`test_tun_up_down` - 接口启用/禁用~~ (跳过：无 up 方法)
- [x] `test_tun_send_recv_packet` - 数据包收发正确
  - 需要 root 权限，标记 `#[ignore]`

**验收标准**:
- 支持 Linux, FreeBSD 平台
- 异步 IO 正常工作
- 错误处理完善（权限不足、设备不存在等）

**注意**: 在 FreeBSD 上需要先使用tunX(X为u8类型数字)作为设备名称创建 TUN 设备，然后再使用 ifconfig 进行重命名接口，否则无法正常使用。

---

### 4.1 TLS 配置 `src/transport/crypto.rs`

**实现内容**:
- [x] 实现 `make_server_config(keypair: &KeyPair) -> Result<ServerConfig>`
  - 使用自签名证书
  - 配置证书验证回调：验证对端公钥
- [x] 实现 `make_client_config(keypair: &KeyPair, peer_public_keys: &[VerifyingKey]) -> Result<ClientConfig>`
  - 配置证书验证：只接受白名单公钥
- [x] 实现 `make_endpoint_config(keypair: &KeyPair) -> Result<Arc<ServerConfig>>`
  - 通用 endpoint 配置（同时作为 client 和 server）

**测试计划**:
- [x] `test_make_server_config` - 服务端配置生成成功
- [x] `test_make_client_config` - 客户端配置生成成功
- [x] `test_cert_verification_valid` - 有效证书验证通过
- [x] `test_cert_verification_unknown_key` - 未知公钥验证失败
- [x] `test_cert_verification_wrong_key` - 错误公钥验证失败
- [x] `test_mutual_tls_handshake` - 双向 TLS 握手成功
  - 需要 integration test

**验收标准**:
- TLS 1.3 强制
- 公钥白名单验证严格
- 无 CA 依赖

---

### 4.2 QUIC Endpoint `src/transport/quic.rs`

**设计决策**:
- 小包 (< 1000 字节) 使用 **datagram**：不可靠、无重传、低延迟
- 大包 (>= 1000 字节) 使用 **bidirectional stream**：可靠、流量控制、拥塞控制

**文件结构**:
```
src/transport/
├── mod.rs           # re-exports
├── crypto.rs        # 已完成
├── quic.rs          # QuicEndpoint
└── packet_io.rs     # PacketIO (stream/datagram 抽象)
```

**实现内容**:

`src/transport/quic.rs`:
- [x] 定义 QUIC Endpoint
  ```rust
  struct QuicEndpoint {
      endpoint: Endpoint,
      peer_keys: HashSet<VerifyingKey>,
  }
  ```
- [x] 实现 `QuicEndpoint::bind(addr: SocketAddr, keypair: KeyPair) -> Result<QuicEndpoint>`
- [x] 实现 `QuicEndpoint::connect(&self, peer_addr: SocketAddr) -> Result<Connection>`
- [x] 实现 `QuicEndpoint::accept(&self) -> impl Stream<Item=Result<Connection>>`

`src/transport/packet_io.rs`:
- [x] 定义 PacketIO
  ```rust
  const DATAGRAM_THRESHOLD: usize = 1000;
  
  struct PacketIO {
      connection: Connection,
  }
  ```
- [x] 实现 `PacketIO::new(connection: Connection) -> Self`
- [x] 实现 `PacketIO::send(&self, data: Bytes) -> Result<()>`
  - 小包：`connection.send_datagram(data)`
  - 大包：`connection.open_bi()` + `SendStream::write_chunk()`
- [x] 实现 `PacketIO::recv(&self) -> impl Stream<Item=Result<Bytes>>`
  - 同时监听 `read_datagram()` 和 `accept_bi()`
  - stream 消息格式：`[u32 BE length][payload]`
- [x] 实现 stream 消息编解码
  - `encode_stream_message(data: &Bytes) -> Bytes` - 添加 4 字节长度前缀
  - `decode_stream_message(recv: &mut RecvStream) -> Result<Bytes>`

**测试计划**:
- [x] `test_quic_endpoint_bind` - Endpoint 绑定成功
- [x] `test_quic_connect_self` - 自连接成功（同一进程）
- [x] `test_send_small_datagram` - < 1000 字节走 datagram
- [x] `test_send_large_stream` - >= 1000 字节走 bidirectional stream
- [x] `test_threshold_999` - 999 字节走 datagram
- [x] `test_threshold_1000` - 1000 字节走 stream
- [x] `test_recv_both_types` - 同时接收 datagram 和 stream
- [x] `test_stream_reliable` - stream 保证可靠送达
- [x] `test_concurrent_mixed` - 并发发送混合大小包
- [x] `test_quic_reject_unknown_peer` - 拒绝未知对端

**验收标准**:
- 使用 quinn crate
- 支持 IPv4 和 IPv6
- 连接建立快速（<100ms）
- 小包使用 datagram（不可靠）
- 大包使用 bidirectional stream（可靠）
- 阈值：1000 字节

---

### 4.3 链路状态 `src/transport/link_state.rs`

**实现内容**:
- [x] 定义链路状态
  ```rust
  struct LinkState {
      quic_ok: bool,
      quic_timeout_count: u32,
      heartbeat_ok: bool,
      heartbeat_timeout_count: u32,
      last_seen: Instant,
  }
  ```
- [x] 实现状态更新方法
  - `quic_ok()` - 重置 QUIC 超时计数
  - `heartbeat_ok()` - 重置心跳超时计数
  - `quic_timeout()` - 增加 QUIC 超时计数
  - `heartbeat_timeout()` - 增加心跳超时计数
- [x] 实现状态查询方法
  - `is_healthy(&self) -> bool` - 链路是否健康
  - `should_reconnect(&self) -> bool` - 是否需要重连

**测试计划**:
- [x] `test_link_state_initial` - 初始状态正确
- [x] `test_link_state_quic_ok` - QUIC OK 状态更新
- [x] `test_link_state_heartbeat_ok` - 心跳 OK 状态更新
- [x] `test_link_state_timeout_counts` - 超时计数正确
- [x] `test_link_state_healthy_check` - 健康检查正确
- [x] `test_link_state_reconnect_threshold` - 重连阈值正确

**验收标准**:
- 状态转换明确
- 避免状态泄漏
- 线程安全（如需要）

---

### 4.4 数据通道 `src/transport/channel.rs`

**实现内容**:
- [x] 定义出站通道
  ```rust
  struct OutboundChannel {
      sender: mpsc::Sender<OutboundPacket>,
  }
  
  struct OutboundPacket {
      dst_ip: IpAddr,
      data: Bytes,
  }
  ```
- [x] 定义入站通道
  ```rust
  struct InboundChannel {
      receiver: mpsc::Receiver<InboundPacket>,
  }
  
  struct InboundPacket {
      src_ip: IpAddr,
      dst_ip: IpAddr,
      data: Bytes,
  }
  ```
- [x] 实现通道创建函数
  ```rust
  fn create_channels(capacity: usize) -> (OutboundChannel, InboundChannel)
  ```

**测试计划**:
- [x] `test_channel_send_recv` - 通道收发正确
- [x] `test_channel_capacity` - 容量限制正确
- [x] `test_channel_backpressure` - 背压处理
- [x] `test_channel_closed` - 关闭通道处理

**验收标准**:
- 使用 tokio::sync::mpsc
- 背压处理合理
- 避免阻塞

---

## Phase 5: 控制层

### 5.1 Peer Manager `src/control/peer_manager.rs`

**实现内容**:
- [x] 定义 Peer 状态
  ```rust
  struct PeerInfo {
      public_key: VerifyingKey,
      endpoint: SocketAddr,
      virtual_ip: IpAddr,
      allowed_ips: Vec<IpNet>,
      link_state: LinkState,
  }
  ```
- [x] 实现 PeerManager
  ```rust
  struct PeerManager {
      peers: DashMap<VerifyingKey, PeerInfo>,
      route_table: DashMap<IpNet, VerifyingKey>,
  }
  ```
- [x] 实现方法
  - `add_peer(&self, info: PeerInfo)` - 添加 peer
  - `remove_peer(&self, public_key: &VerifyingKey)` - 移除 peer
  - `get_peer(&self, public_key: &VerifyingKey) -> Option<PeerInfo>`
  - `lookup_route(&self, dst_ip: IpAddr) -> Option<VerifyingKey>` - 路由查找
  - `update_link_state(&self, public_key: &VerifyingKey, state: LinkState)` - 更新链路状态

**测试计划**:
- [x] `test_peer_manager_add_peer` - 添加 peer 成功
- [x] `test_peer_manager_remove_peer` - 移除 peer 成功
- [x] `test_peer_manager_lookup_route` - 路由查找正确
- [x] `test_peer_manager_overlapping_routes` - 重叠路由匹配最长前缀
- [x] `test_peer_manager_concurrent_access` - 并发访问安全
- [x] `test_peer_manager_update_link_state` - 链路状态更新正确

**验收标准**:
- 线程安全（DashMap）
- 路由查找高效（最长前缀匹配）
- 支持 IPv4 和 IPv6

---

### 5.2 Session `src/control/session.rs`

**实现内容**:
- [x] 定义 Session 结构
  ```rust
  struct Session {
      peer_public_key: VerifyingKey,
      connection: Connection,
      link_state: LinkState,
      outbound_tx: mpsc::Sender<Bytes>,
  }
  ```
- [x] 实现 Session 方法
  - `new(connection: Connection, peer_public_key: VerifyingKey) -> Session`
  - `send(&self, data: Bytes) -> Result<()>` - 发送数据
  - `recv(&self) -> impl Stream<Item=Result<Bytes>>` - 接收数据流
  - `close(&self)` - 关闭会话

**测试计划**:
- [x] `test_session_create` - Session 创建成功
- [x] `test_session_send_recv` - 数据收发正确
- [x] `test_session_close` - 关闭会话正确
- [x] `test_session_connection_error` - 连接错误处理

**验收标准**:
- 封装 QUIC 连接
- 提供简单的收发接口
- 正确处理连接断开

---

### 5.3 Session Manager `src/control/session_manager.rs`

**实现内容**:
- [x] 定义 SessionManager
  ```rust
  struct SessionManager {
      sessions: DashMap<VerifyingKey, Session>,
      peer_manager: Arc<PeerManager>,
  }
  ```
- [x] 实现方法
  - `add_session(&self, public_key: VerifyingKey, session: Session)` - 添加会话
  - `remove_session(&self, public_key: &VerifyingKey)` - 移除会话
  - `get_session(&self, public_key: &VerifyingKey) -> Option<Session>`
  - `route_and_send(&self, packet: Bytes) -> Result<()>` - 路由并发送

**测试计划**:
- [x] `test_session_manager_add_session` - 添加会话成功
- [x] `test_session_manager_remove_session` - 移除会话成功
- [x] `test_session_manager_route_packet` - 数据包路由正确
- [x] `test_session_manager_route_unknown` - 未知目标处理
- [x] `test_session_manager_concurrent_sessions` - 并发会话处理

**验收标准**:
- 会话管理线程安全
- 路由决策高效
- 正确处理会话断开

---

### 5.4 Gossip Worker `src/control/gossip_worker.rs`

**实现内容**:
- [x] 定义 GossipWorker
  ```rust
  struct GossipWorker {
      records: Arc<DashMap<[u8; 32], NodeRecord>>,
      gossip_interval: Duration,
      command_tx: mpsc::Sender<GossipCommand>,
  }
  ```
- [x] 实现方法
  - `new()` - 创建 worker 和 handle
  - `run()` - 主循环（async，处理命令和定时广播）
  - `handle_digest()` - 处理 Digest 消息
  - `handle_pull()` - 处理 Pull 请求
  - `handle_push()` - 处理 Push 消息
  - `merge_record()` - 合并记录（验证签名，仅当更新时）

**测试计划**:
- [x] `test_gossip_worker_new` - Worker 创建成功
- [x] `test_gossip_worker_insert_record` - 插入记录成功
- [x] `test_gossip_worker_merge_record_newer` - 新记录合并成功
- [x] `test_gossip_worker_merge_record_older` - 旧记录被忽略
- [x] `test_gossip_handle_send_digest` - Handle 发送 Digest 正确
- [x] `test_gossip_handle_send_pull` - Handle 发送 Pull 正确
- [x] `test_gossip_handle_send_push` - Handle 发送 Push 正确
- [x] `test_gossip_worker_run_shutdown` - run 循环关闭正确
- [x] `test_gossip_worker_handle_push_integrates_records` - Push 集成测试
- [x] `test_gossip_propagation` - Gossip 传播测试（#[ignore]）

**验收标准**:
- Gossip 状态机正确
- 避免无限循环
- 最终一致性保证

---

## Phase 6: 核心路由

### 6.1 Router `src/core/router.rs`

**实现内容**:
- [x] 定义 Router
  ```rust
  struct Router {
      peer_manager: Arc<PeerManager>,
  }
  ```
- [x] 实现路由查找
  ```rust
  fn extract_dst(packet: &[u8]) -> Result<IpAddr>
  ```
  - 解析 IP 包头
  - 提取目标 IP 地址
  - 支持 IPv4 和 IPv6
- [x] 实现 `route(&self, packet: &[u8]) -> Result<Option<VerifyingKey>>`
  - 提取目标 IP
  - 在 PeerManager 中查找路由
- [x] 实现 `is_local(&self, ip: IpAddr) -> bool` - 检查是否本机虚拟 IP

**测试计划**:
- [x] `test_router_extract_dst_ipv4` - IPv4 目标提取正确
- [x] `test_router_extract_dst_ipv6` - IPv6 目标提取正确
- [x] `test_router_extract_dst_invalid` - 无效包处理
- [x] `test_router_route_found` - 路由查找成功
- [x] `test_router_route_not_found` - 路由查找失败
- [x] `test_router_is_local` - 本机 IP 检查正确

**验收标准**:
- IP 包解析正确
- 路由查找高效
- 支持最长前缀匹配

---

## Phase 7: 应用集成

### 7.1 应用运行时 `src/app.rs`

**实现内容**:
- [x] 定义 App 结构
  ```rust
  struct App {
      config: Config,
      tun: TunDevice,
      quic: QuicEndpoint,
      peer_manager: Arc<PeerManager>,
      session_manager: Arc<SessionManager>,
  }
  ```
- [x] 实现 `App::new(config: Config) -> Result<App>`
- [x] 实现 `App::run(&self) -> Result<()>`
  - 启动 TUN 读取任务
  - 启动 QUIC 接受任务
  - 启动 Gossip 任务
  - ~~启动心跳任务~~ (使用 QUIC 原生 keepalive 替代)
- [x] 实现数据流任务
  - TUN -> Router -> SessionManager -> QUIC
  - QUIC -> SessionManager -> TUN
- [x] 实现优雅关闭
  - 处理 SIGTERM/SIGINT
  - 关闭所有连接
  - 清理资源

**测试计划**:
- [x] `test_app_create` - App 创建成功
- [x] `test_app_shutdown_graceful` - 优雅关闭正确
- [ ] `test_app_data_flow` - 数据流正确（集成测试）
  - 需要 root 权限
- [ ] `test_app_peer_connection` - Peer 连接成功（集成测试）

**验收标准**:
- 所有任务正常运行
- 信号处理正确
- 资源清理完整

---

## Phase 8: 集成测试

### 8.1 端到端测试 `tests/e2e_test.rs`

**测试场景**:
- [ ] `test_two_nodes_ping` - 两节点互相 ping
- [ ] `test_three_nodes_gossip` - 三节点 Gossip 传播
- [ ] `test_node_reconnect` - 节点重连
- [ ] `test_packet_forwarding` - 数据包转发（多跳）
- [ ] `test_concurrent_traffic` - 并发流量

**测试环境**:
- 使用 network namespace 模拟多节点
- 或使用 Docker 容器

---

### 8.2 性能测试 `tests/bench_test.rs`

**测试场景**:
- [ ] `bench_throughput` - 吞吐量测试
- [ ] `bench_latency` - 延迟测试
- [ ] `bench_connection_time` - 连接建立时间
- [ ] `bench_concurrent_connections` - 并发连接数

**验收标准**:
- 单连接吞吐量 > 100 Mbps
- 延迟 < 5ms（本地网络）
- 连接建立 < 100ms
- 支持 50+ 并发连接

---

## Phase 9: 文档和工具

### 9.1 配置示例 `examples/`

- [ ] `examples/node1.conf` - 节点1配置示例
- [ ] `examples/node2.conf` - 节点2配置示例
- [ ] `examples/mesh.yaml` - 完整 mesh 配置示例（可选）

### 9.2 工具脚本 `scripts/`

- [ ] `scripts/keygen.sh` - 密钥生成脚本
- [ ] `scripts/setup-test-net.sh` - 测试网络设置脚本
- [ ] `scripts/benchmark.sh` - 性能测试脚本

### 9.3 文档 `docs/`

- [ ] `docs/CONFIGURATION.md` - 配置文件文档
- [ ] `docs/ARCHITECTURE.md` - 架构设计文档
- [ ] `docs/DEPLOYMENT.md` - 部署指南

---

## 实现顺序

1. **Phase 1** (基础设施) - 配置、密钥、CLI
2. **Phase 3** (TUN 层) - 便于早期测试
3. **Phase 4** (传输层) - QUIC 通信
4. **Phase 2** (协议层) - 在传输层基础上
5. **Phase 5** (控制层) - 状态管理
6. **Phase 6** (核心路由) - 数据转发
7. **Phase 7** (应用集成) - 整合所有模块
8. **Phase 8** (集成测试) - 验证功能
9. **Phase 9** (文档工具) - 完善生态

---

## 每日检查清单

运行以下命令确保代码质量：
```bash
cargo fmt                          # 格式化
cargo clippy -- -D warnings        # Lint 检查
cargo test                         # 运行测试
cargo test --test-threads=1        # 顺序运行（避免资源竞争）
```