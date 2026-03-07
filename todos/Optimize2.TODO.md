# 性能优化 TODO（第二轮，基于当前实现校准）

> 这份计划基于当前代码状态重新整理，不重复已经完成的优化，也避免继续追逐已经被代码消灭的问题。目标是：先补观测，再做低风险高收益项，最后处理需要压测支撑的探索项。

## TODO 1. 已确认完成或暂不值得继续投入的旧项

- [x] `PeerManager::lookup_route()` 已从线性扫描切到 `IpRTrieMap` + `ArcSwap` 发布式读路径，旧版“全表扫描最长前缀匹配”问题已解决。
- [x] `transport/crypto.rs` 中证书允许列表已改为 `HashSet`，TLS 白名单查找不是当前优先级。
- [x] IPv4/IPv6 目标地址提取已统一，不需要再为重复解析逻辑单独立项。
- [x] `QuicEndpoint.peer_keys` 仍然只在 `add_peer_key()` / `remove_peer_key()` 管理路径使用，不在运行时握手热点读路径中，暂不优化锁结构。
- [x] 旧 TODO 里的“TUN 接收每包 `Bytes::copy_from_slice()`”已不成立；当前 `TunDevice::recv()` 使用 `DeviceFramedRead` + `BytesMut::freeze()`，这里不是那种明显的逐包复制热点。

## TODO 2. 先补基线和观测

### TODO 2.1 建立最小性能基线

**目标**：为后续每一项优化提供可复现的前后对比。

**实施内容**：
- [x] 增加 `#[ignore]` 压测或独立 benchmark 脚本，至少覆盖以下路径：
	- `PeerManager::lookup_route()` 大量路由查找
	- `diff_digests()` 大量节点差异计算
	- `PacketIO::send()` 混合大小包发送
	- `handle_session_message()` 入站数据转发链路
- [x] 把压测输入规模固定下来，例如：1k / 10k / 100k 路由，1k / 10k digest entries。
- [x] 记录本地回归基线格式，写清楚吞吐、耗时、队列积压、错误数。

**验收标准**：
- [x] 至少有一套可重复运行的性能基线工具
- [x] 输出能用于对比前后版本，而不是只有“感觉快了一点”

### TODO 2.2 为热点路径加轻量观测

**目标**：先看到哪里堵，再决定拧哪颗螺丝。

**实施内容**：
- [ ] 为 `app.rs` 的 TUN 入站队列、TUN 出站队列增加日志采样或计数器
- [ ] 为 `GossipWorker` 命令队列增加积压观测
- [ ] 为 `PacketIO` 增加 datagram / stream 包数量、字节数、失败次数统计
- [ ] 为连接路径增加“握手成功 / 失败 / 重连等待 / 连接寿命”指标

**验收标准**：
- [ ] 在 debug / trace 级别下能看到关键背压和失败分布
- [ ] 默认 info 级别不过度刷屏

---

## TODO 3. 低风险高收益项（优先做）

### TODO 3.1 优化 `diff_digests()` 的 O(n²) 差异计算

**涉及文件**：`src/proto/gossip.rs`

**现状**：
- `diff_digests()` 遍历 `local.entries` 时，对 `remote` 调 `get()`，而 `get()` 仍是线性查找。
- 当 gossip 记录变多时，这里会从“还能忍”变成“有点肉眼可见”。

**实施内容**：
- [x] 保持 `GossipDigest { entries: Vec<DigestEntry> }` 对外结构不变
- [x] 在 `diff_digests()` 内部为 `remote.entries` 构建临时 `HashMap<[u8; 32], &DigestEntry>`
- [x] benchmark 显示临时 `HashMap` 已足够显著，暂不为 `contains()` / `get()` 增加内部辅助索引接口，也不改 wire/public model

**验收标准**：
- [x] 功能语义不变
- [x] 大 digest 场景的耗时明显下降

### TODO 3.2 优化 `Session` 的 `LinkState` 更新路径

**涉及文件**：`src/control/session.rs`、`src/app.rs`、`src/control/peer_manager.rs`

**现状**：
- `Session` 里的 `link_state` 仍是 `tokio::sync::Mutex<LinkState>`
- 每条入站消息通常都会：
	- 更新一次 `Session.link_state`
	- 再 `clone()` 一份状态写回 `PeerManager`
- 这意味着热点路径上存在重复加锁、重复克隆和重复状态同步。

**实施内容**：
- [ ] 先把 `Session.link_state` 从异步锁评估为 `std::sync::Mutex` 或 `parking_lot::Mutex`
- [ ] 评估是否让 `PeerManager` 与 `Session` 共享同一份状态，而不是每次消息后整份回写
- [ ] 若不共享状态，至少改为“状态变化时再同步”，不要每个数据包都全量回写
- [ ] 保持 `LinkState` 语义不变，避免引入心跳 / 超时判定偏差

**验收标准**：
- [ ] 每包状态更新成本下降
- [ ] 健康检查、重连判定、测试语义保持一致

### TODO 3.3 让 channel 容量和背压从“写死”变成“可调且可观测”

**涉及文件**：`src/app.rs`、`src/control/gossip_worker.rs`、`src/transport/channel.rs`、`src/config.rs`

**现状**：
- `app.rs` 的 `tun_tx` / `session_tx` 仍固定为 `256`
- `GossipWorker` 的命令队列也固定为 `256`
- 目前没有积压、饱和、投递失败的观测依据

**实施内容**：
- [ ] 先把几个容量值提炼为常量
- [ ] 如观测确认确实是调参热点，再配置化到 `InterfaceConfig`
- [ ] 为队列满、发送等待时间、丢包/失败增加采样日志或计数器
- [ ] 按数据决定是扩大容量，还是拆分慢路径队列

**验收标准**：
- [ ] 队列容量不再散落硬编码
- [ ] 可以解释“为什么是这个容量”，而不是神秘的 256

### TODO 3.4 为 `PacketIO` 分流策略补指标，并让阈值可实验

**涉及文件**：`src/transport/packet_io.rs`、`src/transport/quic.rs`

**现状**：
- `DATAGRAM_THRESHOLD` 仍固定为 `1000`
- 大包路径每次 `open_bi()`，小包路径直接 datagram
- 当前没有统计数据告诉我们这条分流线是不是合适

**实施内容**：
- [ ] 将阈值提炼为可集中调整的常量或配置
- [ ] 记录不同大小包在 datagram / stream 两个路径上的分布
- [ ] 记录 datagram 发送失败和 stream 打开失败的频率
- [ ] 基于观测重新决定默认阈值，而不是直接拍脑袋改数

**验收标准**：
- [ ] 可以回答“多少包走 datagram，多少包走 stream”
- [ ] 阈值调整有数据依据

---

## TODO 4. 中风险项（需要先看数据）

### TODO 4.1 评估大包发送是否改为 `open_uni()` 或长生命周期 stream

**涉及文件**：`src/transport/packet_io.rs`

**现状**：
- 当前大包路径每次都 `open_bi()`，接收端再 `accept_bi()` 并丢弃发送半边
- 这是简单可靠的设计，但未必是最低开销设计

**实施内容**：
- [ ] 对比 `open_bi()` 与 `open_uni()` 在当前协议模型下的复杂度与收益
- [ ] 评估单条长生命周期 framed stream 方案是否值得做
- [ ] 明确接收侧如何避免 head-of-line blocking、如何保留当前消息边界

**验收标准**：
- [ ] 有明确对比数据再决定是否改协议路径
- [ ] 不做“先重构再祈祷性能更好”的冒险操作

### TODO 4.2 提炼 QUIC transport 参数并做场景化调优

**涉及文件**：`src/transport/quic.rs`、`src/config.rs`

**现状**：
- 当前只显式设置了 keepalive 和 idle timeout
- 对 VPN 场景可能重要的 transport 参数尚未做基线验证

**实施内容**：
- [ ] 先把现有 transport 参数提炼到单独构建函数，方便统一调优
- [ ] 增加 datagram 失败、连接建立耗时、重连成功率观测
- [ ] 在 benchmark 或真实链路验证后，再评估窗口、MTU、拥塞相关参数

**验收标准**：
- [ ] 参数入口集中
- [ ] 每次调参都能关联到具体测试结果

### TODO 4.3 降低 `PeerInfo` / `Session` 读取时的整体复制

**涉及文件**：`src/control/peer_manager.rs`、`src/control/session_manager.rs`、`src/app.rs`

**现状**：
- `get_peer()` 和 `get_session()` 都返回克隆对象
- 当前调用点不多，但如果后续管理面读取频繁，复制 `allowed_ips`、`Session` 包装体仍有成本

**实施内容**：
- [ ] 先统计 `get_peer()` / `get_session()` 的真实调用频率
- [ ] 若读路径变热，优先增加窄接口（例如只读 endpoint / link state）
- [ ] 只有在收益明确时，再考虑 `Arc<PeerInfo>` 之类的结构调整

**验收标准**：
- [ ] 不为了“理论上更优雅”而引入不必要的共享所有权复杂度

---

## TODO 5. 暂缓或降级优先级的项

### TODO 5.1 暂缓继续追 `peer_keys` 锁优化

- [ ] 仅在 `peer_keys` 真正进入证书校验或频繁读路径后再重启此项

### TODO 5.2 暂缓“TUN 零拷贝”宣传口号型优化

- [ ] 当前实现没有旧 TODO 所描述的明显 `copy_from_slice` 热点
- [ ] 如后续压测证明 TUN 路径仍是瓶颈，再结合 `tun-rs` 能力重新调研

### TODO 5.3 暂缓无基线的 QUIC 参数乱炖式调参

- [ ] 在没有 benchmark / 真实链路数据前，不直接改默认 MTU、窗口或拥塞策略

---

## 推荐执行顺序

1. [ ] 先做基线与观测（第 1、2 项）
2. [ ] 先落地 `diff_digests()` 优化（第 3 项）
3. [ ] 再处理 `LinkState` 更新路径（第 4 项）
4. [ ] 然后做队列容量与分流阈值的可观测化（第 5、6 项）
5. [ ] 最后再评估 stream 模型和 QUIC 调参（第 7、8 项）

## 这轮优化的判断原则

- 先做能量化验证的项，不做“看起来应该更快”的项
- 优先减少热点路径上的重复加锁、重复克隆、重复队列跳转
- 不为了追求零拷贝或无锁，把协议语义和维护复杂度一起献祭掉
