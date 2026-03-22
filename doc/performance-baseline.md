# 最小性能基线

当前仓库提供一组默认不执行的性能基线测试，便于在改动前后做同口径对比。

## 运行方式

使用下面这一条命令即可运行全部最小基线：

`cargo test perf_baseline -- --ignored --nocapture`

这会覆盖以下路径：

- `PeerManager::lookup_route()` 大量路由查找
- `diff_digests()` 大量节点差异计算
- `PacketIO::send()` 混合大小包发送
- `PacketIO` 大包路径 `legacy mutex` 与 `writer actor` 的并发发送对比
- `handle_session_message()` 入站数据转发链路

## 固定输入规模

- `lookup_route`: `1k / 10k / 100k` 路由，固定执行 `100k` 次查找
- `diff_digests`: `1k / 10k` digest entries
- `packet_io_send`: 固定 `2048` 个混合大小数据包，大小集合为 `64 / 256 / 768 / 999 / 1000 / 1400 / 2048` 字节
- `packet_io_stream_send_compare`: 并发发送者为 `1 / 4 / 8`，每个发送者固定发送 `512` 个 `2000` 字节大包，并输出 `legacy mutex` 与 `writer actor` 两组基线及速度比
- `handle_session_message`: 固定 `1k / 10k` 条入站数据消息

## 输出格式

所有基线测试都会打印统一的一行结果：

`PERF_BASELINE name=<path> scale=<input> iterations=<count> total_bytes=<bytes> elapsed_ms=<ms> throughput_ops_per_sec=<ops/s> throughput_mib_per_sec=<MiB/s> queue_backlog=<max backlog> errors=<count>`

对比基线还会额外打印：

`PERF_COMPARISON name=<path> scale=<input> legacy_elapsed_ms=<ms> current_elapsed_ms=<ms> speedup=<x>`

字段含义如下：

- `name`: 被测路径名称
- `scale`: 本次固定输入规模
- `iterations`: 本次执行次数或成功发送次数
- `total_bytes`: 本次处理的总字节数；纯计算路径为 `0`
- `elapsed_ms`: 总耗时，单位毫秒
- `throughput_ops_per_sec`: 吞吐，单位为每秒操作数
- `throughput_mib_per_sec`: 吞吐，单位为每秒 MiB；纯计算路径为 `0`
- `queue_backlog`: 本次运行观察到的最大积压值；没有队列语义的路径为 `0`
- `errors`: 发送失败、接收失败或处理失败次数
- `speedup`: 当前实现相对旧实现的加速比，数值越大越好

## 对比建议

建议在同一台机器、相同负载条件下，分别记录改动前后输出，然后按相同的 `name + scale` 进行对比。
