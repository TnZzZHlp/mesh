# Mesh Android

Android 8.0（API 26）起支持。Compose 管理入网和 Profile；前台 `MeshVpnService` 建立 TUN、配置路由与应用范围，监听网络和电源变化。Kotlin 通过 UniFFI/JNA 调用 `mesh-android-ffi`，复用 Rust 节点、传输和数据面，并在隧道内处理 DNS。Profile 使用 Android Keystore 中的 AES-GCM 密钥加密，存放在应用的 `noBackupFilesDir`。

## 本地构建

从仓库根目录执行。准备 JDK 17、稳定版 Rust、Android SDK 命令行工具，设置 `ANDROID_HOME` 并将 `sdkmanager` 加入 PATH。

```bash
sdkmanager 'platforms;android-35' 'build-tools;35.0.0' 'ndk;29.0.14206865'
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/29.0.14206865"
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
cargo install cargo-ndk --locked
android/scripts/build-rust.sh --debug
(cd android && ./gradlew :app:assembleDebug)
```

Gradle 不会自动编译 Rust。两种模式共用生成目录，切换时先重跑脚本。默认 `--release` 使用工作区优化并剥离符号；脚本分别从三个 ABI 生成 Kotlin，比较一致后才更新 `generated` 和 `jniLibs`。

签名发布前从安全环境导出 `MESH_KEYSTORE_PATH`（仓库外绝对路径）、`MESH_KEYSTORE_PASSWORD`、`MESH_KEY_ALIAS` 和 `MESH_KEY_PASSWORD`。未配置完整时 Gradle 只生成未签名 Release。发布包启用 R8。

```bash
cargo test --workspace
android/scripts/build-rust.sh --release
(cd android && ./gradlew :app:testDebugUnitTest :app:lintDebug :app:assembleRelease)
cd android/app/build/outputs/apk/release
"$ANDROID_HOME/build-tools/35.0.0/apksigner" verify --verbose --print-certs app-release.apk
unzip -l app-release.apk | grep 'libmesh_android_ffi.so'
sha256sum app-release.apk > app-release.apk.sha256
```

## GitHub Actions

在 Settings → Secrets and variables → Actions 添加四个 Repository secrets：`MESH_KEYSTORE_BASE64`（对 keystore 文件执行 `base64 -w 0` 的结果，非路径）、`MESH_KEYSTORE_PASSWORD`、`MESH_KEY_ALIAS`、`MESH_KEY_PASSWORD`。Base64 不是加密；不要提交密钥或在日志中输出。限制发布标签和手动运行的权限，只从可信版本签名。

推送 `v*`、`android-v*` 标签或手动运行 Android release，签名配置完整时校验 APK 签名及三 ABI，上传 `mesh-android-release` 工作流产物（APK 和 SHA-256），不自动创建 GitHub Release。下载后执行 `sha256sum -c app-release.apk.sha256`，并核对签名证书指纹。相关 PR 始终不读取签名密钥；PR 和缺少密钥的运行只验证 Debug APK，不发布。

## 入网

1. 扫描管理员提供的入网二维码，核对 NetworkId 与 Bootstrap；拒绝相机权限后可改用手动输入。
2. 手动输入 `mesh1-…` NetworkId 和可选的 Bootstrap `IP:端口`，或粘贴 `mesh://join?network_id=…&bootstrap=…`。
3. 导入离线签名清单，另从可信渠道获取并输入 NetworkId。清单替代 Bootstrap，不替代控制器审批。

填写昵称和 Profile 名称，提交申请，将请求 ID 和 Node ID 交给管理员核对。批准后连接并同意系统 VPN 授权。

## 全局流量转发（出口节点）

可在**网络设置**或**节点与路径**中选择任意在线成员作为全局出口节点（也可离线手动填入 64 位 Node ID）。开启后：

- Android `VpnService` 下发 `0.0.0.0/0` 路由，将分流范围内的全部 IPv4 流量转发至指定出口节点（Mesh 成员虚拟 IP 与已批准子网按最长前缀优先路由，未分配的 Overlay 网段地址会被丢弃而不会发往出口节点）；应用自身始终排除在 VPN 外以避免回环。
- 隧道仅转发 IPv4（不调用 `allowFamily(AF_INET6)`）；出口流量仅走与出口节点的端到端 mTLS 会话（含直连与 mTLS 中继），不经无端到端签名的多跳中继。
- 全局出口节点与本地 `.mesh` DNS 互斥，以防本地 DNS 代理通过底层物理网络泄露上游查询；开启出口节点时自动配置 `1.1.1.1` / `8.8.8.8` 经出口节点解析。
- 在线切换或关闭出口节点采用尽力回滚的热更新机制，不主动断开当前 VPN；若回滚期间发生系统级 TUN 异常会直接报错提示。出口节点离线或被移出成员列表时，公网 IPv4 流量保持阻断（fail-closed）并在首页与诊断页明确提示，可随时一键关闭。如需严格防泄露，建议同时开启 Android 系统级「始终开启 VPN」与「阻止未使用 VPN 的连接」。

目标出口节点需开启 IPv4 转发与出站 NAT（例如 Linux 执行 `sysctl -w net.ipv4.ip_forward=1` 及 `iptables -t nat -A POSTROUTING -s <overlay_cidr> -o <wan_iface> -j MASQUERADE`，或 OpenWrt 放行 Mesh 区域到 WAN 的转发与伪装）。

## 端到端验收（手动）

在隔离测试网络准备控制器、中继和昵称为 `peer1` 的已授权节点，在其虚拟 IP 上开放测试服务。用同一签名 Release 在 ARM 真机与 x86_64 模拟器上安装并冷启动；有条件时补测 32 位 ARM。记录 APK 哈希、设备/API、ABI、路径和结果；蜂窝及功耗项用真机。

- [ ] 三种方式分别申请；待审批或拒绝时不能访问测试服务，批准后诊断页显示正确节点、虚拟 IP 和路由，重启后身份不变。
- [ ] 同一局域网访问服务，确认直连路径与 RTT；在测试网络隔离两端直连、保留中继可达，确认 `Relay / TCP` 可通信；恢复后复查直连。
- [ ] 启用本地 DNS，用遵循系统 DNS 的应用查询 `peer1.mesh`，A 记录匹配虚拟 IP；未知 `.mesh` 不转发到上游，普通域名经配置的上游解析。关闭后确认本地解析撤销。
- [ ] 持续请求测试服务，Wi-Fi → 蜂窝 → Wi-Fi，记录中断及恢复时间；无需重新入网，无重复 VPN 或残留路由。
- [ ] 两个应用分别访问同一虚拟 IP，切换仅允许与排除模式，确认只有范围内的应用可达；空白允许列表被拒绝，Mesh 自身不进隧道。
- [ ] 对比亮屏、熄屏和 Doze 等时段的唤醒、流量和耗电（`adb shell dumpsys batterystats`）。用 `adb shell dumpsys deviceidle force-idle` 触发后务必执行 `adb shell dumpsys deviceidle unforce`；唤醒后验证恢复通信。
- [ ] 篡改清单或换用不匹配的 NetworkId 必须失败；核对日志无私钥、签名密码，受控设备上检查静态 Profile 非明文、加载后临时身份文件已清除。撤销 VPN 授权后隧道和 DNS 路由释放，切换 Profile 不串用身份。
