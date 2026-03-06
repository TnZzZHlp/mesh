# 性能优化计划（修订版）

> 本计划按“先修语义正确性，再做低风险高收益优化，最后处理高风险探索项”排序。
> 对性能结论一律先补指标或基准，避免把 TODO 写成许愿池。

## 0. 前置修复：先消除现有语义问题

### 0.1 修复 `PeerManager` 状态读取语义 `src/control/peer_manager.rs`

**现状问题**:
- `get_peer()` 会返回新的 `PeerInfo`，其中 `link_state` 被重置为 `LinkState::new()`
- `get_link_state()` 当前并未返回真实状态，而是返回新的 `LinkState::new()`

**目标**:
- 保证读取到的 peer/link 状态与存储状态一致
- 避免后续所有性能优化建立在错误语义上

**实现内容**:
- [x] 修复 `get_peer()`，返回真实 `link_state` 而不是新建状态
- [x] 修复 `get_link_state()`，返回当前实际状态
- [x] 评估 `get_peer()` 是否应改为返回只读引用/共享所有权，避免额外复制

**测试计划**:
- [x] `test_peer_manager_get_peer_preserves_link_state`
- [x] `test_peer_manager_get_link_state_returns_actual_state`

### 0.2 明确重复路由前缀策略 `src/control/peer_manager.rs`

**现状问题**:
- 当前 `routes` 是 `IpNet -> VerifyingKey` 单值映射
- 若多个 peer 配置相同前缀，插入/删除语义不明确

**目标**:
- 在路由优化前明确重复前缀是否合法

**实现内容**:
- [x] 决定“重复前缀视为配置错误”还是“允许多 peer 共享前缀”
- [x] 如果不允许，给 `add_peer()` 增加冲突校验
- [ ] 如果允许，重新设计路由表存储结构

**测试计划**:
- [x] `test_peer_manager_reject_duplicate_route` 或等价测试

---

## 1. 路由查找优化 `src/control/peer_manager.rs`

**问题描述**:
- `lookup_route()` 当前对所有路由执行线性扫描并手动做最长前缀匹配
- 路由数增长时，查找开销线性增加

**优化目标**:
- 降低全表扫描成本
- 保持最长前缀匹配语义不变
- 保持并发访问安全

**实现内容**:
- [x] 评估使用 `iptrie` 替代线性扫描
- [x] 为路由索引增加并发保护（使用 `ArcSwap<IpRTrieMap<...>>` + 稀有写路径串行化）
- [x] 保留 `peers` 的并发读写能力，不把热点路径全塞回单锁里
- [x] 在 `add_peer()` / `remove_peer()` 中同步维护 trie
- [x] 验证 IPv4/IPv6 与最长前缀匹配行为

**注意事项**:
- 不直接把 `DashMap` 裸替换成非线程安全 trie
- 重复前缀策略需先在“前置修复”阶段明确

**测试计划**:
- [x] `test_route_longest_prefix_match`
- [x] `test_route_add_remove`
- [ ] 将性能对比放入 benchmark 或 `#[ignore]` 压测，而非普通单元测试

---

## 2. 证书验证查找优化 `src/transport/crypto.rs`

**问题描述**:
- `allowed_keys.contains()` 当前为 O(n) 线性查找
- TLS 握手路径上可低成本优化

**优化目标**:
- 将公钥白名单查找从线性查找降低为哈希查找

**实现内容**:
- [x] 将 `PublicKeyServerCertVerifier.allowed_keys` 从 `Vec<[u8; 32]>` 改为 `HashSet<[u8; 32]>`
- [x] 将 `PublicKeyClientCertVerifier.allowed_keys` 同步改为 `HashSet<[u8; 32]>`
- [x] 保持现有证书解析与错误语义不变

**注意事项**:
- 先确认 `QuicEndpoint.peer_keys` 是否真的参与动态验证路径；若未接入，单独优化其锁意义有限

**测试计划**:
- [x] `test_cert_verify_hashset`
- [x] `test_cert_verify_multiple_peers`

---

## 3. IPv4/IPv6 目标地址提取去重 `src/core/router.rs` / `src/control/session_manager.rs`

**问题描述**:
- `extract_dst_ip` 在 `session_manager.rs` 与 `router.rs` 存在重复实现
- 错误消息和边界处理容易漂移

**优化目标**:
- 收敛为单一实现，减少维护成本

**实现内容**:
- [x] 将目标地址提取逻辑统一到单一函数（`Router::extract_endpoints`）
- [x] `SessionManager` 与 `Router` 共用同一实现
- [x] 保持 IPv4/IPv6/非法包错误语义一致

**测试计划**:
- [x] `test_extract_dst_ipv4`（由 `test_router_extract_dst_ipv4` 覆盖）
- [x] `test_extract_dst_ipv6`（由 `test_router_extract_dst_ipv6` 覆盖）
- [x] `test_extract_dst_invalid`（由 `test_router_extract_dst_invalid` 覆盖）

---

## 4. LinkState 锁开销优化 `src/control/session.rs`

**问题描述**:
- `Session` 当前使用 `tokio::sync::Mutex<LinkState>`
- 这里锁区很短，且未跨 `await` 持有，异步锁可能偏重

**优化目标**:
- 在不改变语义的前提下降低锁开销

**实现内容**:
- [ ] 先评估 `std::sync::Mutex` 或 `parking_lot::Mutex` 是否已足够
- [ ] 仅在 profiling 证明必要时，再评估原子化重构
- [ ] 若做原子化，先设计 `last_seen` 的表示方式与一致性约束

**注意事项**:
- 不直接承诺“全无锁”
- `Instant -> AtomicU64` 不是零成本替换，需要明确定义时间基准和一致性语义

**测试计划**:
- [ ] `test_link_state_concurrent`
- [ ] `test_session_send_updates_link_state`
- [ ] 如引入新实现，增加健康状态回归测试

---

## 5. Gossip 差异计算优化 `src/proto/gossip.rs`

**问题描述**:
- `diff_digests()` 当前调用 `remote.get()`，整体为 O(n²)
- 但 `GossipDigest.entries` 目前对外及测试均以 `Vec` 形式使用

**优化目标**:
- 在不破坏公共结构与序列化兼容性的前提下降低差异计算复杂度

**实现内容**:
- [ ] 保持 `GossipDigest { entries: Vec<DigestEntry> }` 对外结构不变
- [ ] 在 `diff_digests()` 内部临时构建 `HashMap` / `BTreeMap` 索引
- [ ] 仅优化内部算法，不直接修改 wire/public data model

**注意事项**:
- 避免把公共结构改为 `BTreeMap`，否则会影响测试、序列化和潜在协议兼容性

**测试计划**:
- [ ] `test_gossip_diff_correctness`
- [ ] `test_gossip_digest_serialization_compat`
- [ ] 如需性能数据，使用 benchmark 而非普通测试

---

## 6. Channel 容量与背压可观测性 `src/app.rs`

**问题描述**:
- `app.rs` 中 TUN 与 session channel 容量固定为 256
- 当前缺少背压观测与调参依据

**优化目标**:
- 提升高吞吐场景缓冲弹性
- 增加可观测性，先测量再调参

**实现内容**:
- [ ] 将 channel 容量提炼为常量或配置项
- [ ] 先小步调大默认值并观察效果
- [ ] 为队列阻塞/积压增加指标或日志采样
- [ ] 如未来确需动态容量，单独立项设计可重建 channel 的机制

**注意事项**:
- `tokio::sync::mpsc` 不能原地动态扩容
- 有界 channel 本身已提供背压，当前问题主要是“缺观测”和“固定参数可能偏小”

**测试计划**:
- [ ] `test_channel_high_throughput`
- [ ] `test_backpressure_monitoring`

---

## 7. Datagram/Stream 分流阈值优化 `src/transport/packet_io.rs`

**问题描述**:
- 固定 1000 字节阈值未必适合所有链路
- 当前缺少分流统计数据

**优化目标**:
- 基于实际可发送 datagram 大小和业务包分布优化分流策略

**实现内容**:
- [ ] 将阈值提炼为可配置参数，而不是写死常量
- [ ] 添加 datagram/stream 发送计数与大小分布统计
- [ ] 优先基于实际 QUIC datagram 能力或保守估算确定阈值

**注意事项**:
- 不使用 `mtu - 40` 这类过度简化公式直接下结论
- 需要考虑 IPv4/IPv6、QUIC 帧开销、加密开销与实现细节

**测试计划**:
- [ ] `test_packet_send_routing`
- [ ] `test_packet_stats`

---

## 8. TUN 接收路径减少复制 `src/tun/device.rs`

**问题描述**:
- 当前 `recv()` 每次创建 stream 时分配一次大缓冲区，但每个包都会 `Bytes::copy_from_slice()`
- 真正的热点更可能是“每包复制”，而不是“每包重新分配 65535 字节 buffer”

**优化目标**:
- 减少每包复制与短生命周期分配
- 在收益明确前不承诺复杂 buffer pool

**实现内容**:
- [ ] 调研 `BytesMut` / `split` 方案是否能在当前 API 下减少复制
- [ ] 评估 `tun-rs` 是否提供更合适的零拷贝或低复制读取接口
- [ ] 仅在数据证明收益明显时，再设计 buffer pool

**注意事项**:
- “零拷贝”在当前读取模型下不一定成立，先避免过度承诺
- buffer pool 会引入生命周期和复用复杂度，需要单独评估

**测试计划**:
- [ ] `test_tun_recv_behavior`
- [ ] 将吞吐对比放入 benchmark / 手工压测

---

## 9. PeerInfo 读取复制优化 `src/control/peer_manager.rs`

**问题描述**:
- `get_peer()` 当前会复制 `PeerInfo`，`allowed_ips` 复制有额外成本
- 但在优化复制前，必须先修正 `link_state` 读取语义

**优化目标**:
- 在语义正确的前提下降低不必要复制

**实现内容**:
- [ ] 在修复 `get_peer()` 语义后，评估 `Arc<PeerInfo>` 或只读引用返回方式
- [ ] 如果主要调用方只需要少数字段，优先增加更窄的 getter 而不是整体返回对象

**测试计划**:
- [ ] `test_get_peer_arc` 或等价测试
- [ ] `test_peer_info_update_visibility`

---

## 10. QUIC 发送路径优化（谨慎探索） `src/transport/packet_io.rs`

**问题描述**:
- 当前大包路径每次调用 `open_bi()`，存在额外 stream 建立成本
- 但 `SendStream` 不是简单“放回池里复用”的对象

**优化目标**:
- 在不破坏 QUIC 语义的前提下减少大包发送开销

**实现内容**:
- [ ] 调研是否改为 `open_uni()` 更合适
- [ ] 调研单条长生命周期 framed stream 是否可替代“每包一个 stream”
- [ ] 评估批量发送是否会引入 head-of-line blocking 或延迟抖动

**注意事项**:
- 不采用“Stream Pool + 复用已完成的 `SendStream`”方案
- 若修改接收侧模型，需要同步重构 `recv()` 逻辑与测试

**测试计划**:
- [ ] `test_batch_send`（如引入 batching）
- [ ] 吞吐/延迟对比放入 benchmark 或专用压测

---

## 11. QUIC 传输参数调优（基于指标） `src/transport/quic.rs`

**问题描述**:
- 当前使用默认/轻量配置，未针对 VPN 场景验证最优值
- MTU、窗口、拥塞控制调优容易引入副作用

**优化目标**:
- 先实现参数可观测、可配置，再逐步调参

**实现内容**:
- [ ] 将关键 transport 参数提炼为配置项或内部常量
- [ ] 补充吞吐、重传、延迟、datagram 失败等观测信息
- [ ] 在 benchmark/真实链路验证后，再调整默认值

**注意事项**:
- 不在缺少基线数据时直接修改默认 MTU / 窗口 / 拥塞控制策略
- 需要考虑 IPv4/IPv6、路径 MTU 探测和隧道封装开销

**测试计划**:
- [ ] `test_quic_config_defaults`
- [ ] `test_quic_tuned_config`（如引入配置化）
- [ ] 吞吐/延迟验证放入专用压测

---

## 12. `rkyv` 反序列化零拷贝探索（高风险） `src/proto/wire.rs`

**问题描述**:
- `decode_message()` 当前会执行 `payload.to_vec()` 进行对齐复制
- 但函数最终仍返回拥有所有权的 `WireMessage`，零拷贝收益未必能直接拿到

**优化目标**:
- 评估 archived view / borrowed API 的可行性与改造成本

**实现内容**:
- [x] 调研 `rkyv` 对未对齐访问与 archived view 的支持方式（结论：旧版 1-byte 消息头会让 `payload` 天然处于潜在未对齐起点；仅靠旧帧布局无法为 `rkyv::access()` 提供稳定前提）
- [x] 评估 `decode_message()` 是否需要改为返回 borrowed/archived 视图（结论：当前仓库与公开 API 均围绕 owned `WireMessage` 工作，因此保留 owned 返回类型，仅在内部做“对齐则直读、未对齐则回退复制”）
- [x] 明确兼容性、生命周期与调用方改造成本后再决定是否实施（决定：已将 wire 编码升级为 16-byte 固定头的 `MSH2` 帧，编码端使用 `AlignedVec` + `Bytes::from_owner` 让 payload 在新帧中天然落到 16-byte 边界；解码端仅接受新帧格式，并在未对齐输入上安全回退复制）

**注意事项**:
- 这不是“删掉 `to_vec()` 一行代码”这么简单
- 由于接收侧缓冲区起始地址未必总是 16-byte 对齐，即使升级了新帧布局，也只能做到“对齐输入零拷贝、未对齐输入安全回退”

**测试计划**:
- [x] `test_wire_message_roundtrip`
- [x] `test_decode_unaligned_access`

---

## 13. `QuicEndpoint.peer_keys` 结构评估 `src/transport/quic.rs`

**问题描述**:
- 当前使用 `Arc<Mutex<HashSet<VerifyingKey>>>`
- 但需先确认该结构是否真正参与证书验证或运行时策略更新

**优化目标**:
- 先确认职责，再决定是否值得优化锁结构

**实现内容**:
- [ ] 追踪 `peer_keys` 的实际使用路径
- [ ] 若仅用于少量管理操作，维持简单实现即可
- [ ] 若确实进入热点读路径，再比较 `RwLock` / `DashMap` / 其他方案

**测试计划**:
- [ ] `test_quic_endpoint_add_remove`
- [ ] 如重构使用路径，再补并发测试

---

## 实施优先级（修订）

| 阶段 | 项目 | 预计收益 | 风险 | 说明 |
|------|------|----------|------|------|
| P0 | 0. 前置修复：`PeerManager` 语义问题 | 高 | 低 | 先修 correctness，再谈性能 |
| P0 | 1. 路由查找优化 | 高 | 中 | 收益明确，但需处理并发与前缀冲突 |
| P0 | 2. 证书验证查找优化 | 中 | 低 | 改动小、收益稳定 |
| P0 | 3. 地址提取去重 | 低 | 低 | 低风险收敛重复逻辑 |
| P1 | 4. LinkState 锁开销优化 | 中 | 中 | 先从轻量锁开始 |
| P1 | 5. Gossip 差异计算优化 | 中 | 低 | 优化内部算法，不动公共结构 |
| P1 | 6. Channel 容量与背压可观测性 | 中 | 低 | 先测量，再调参 |
| P1 | 7. Datagram/Stream 阈值优化 | 中 | 中 | 需要指标支撑 |
| P2 | 8. TUN 接收路径减少复制 | 中 | 中 | 先验证热点与收益 |
| P2 | 9. PeerInfo 读取复制优化 | 低 | 低 | 依赖前置语义修复 |
| P2 | 10. QUIC 发送路径优化 | 中 | 高 | 需避免错误 stream 复用设计 |
| P3 | 11. QUIC 传输参数调优 | 中 | 高 | 必须基于压测和链路数据 |
| P3 | 12. `rkyv` 零拷贝探索 | 中 | 高 | 涉及 API / 生命周期 / 兼容性 |
| P3 | 13. `peer_keys` 结构评估 | 低 | 低 | 先确认是否真是热点 |

## 验证原则

- 普通 `cargo test` 只覆盖功能正确性，不承载不稳定的性能断言
- 性能对比优先使用 benchmark、`#[ignore]` 压测或独立脚本
- 对“零拷贝”“无锁”“吞吐提升”这类描述，必须先有数据再写进结论