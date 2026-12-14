# Mesh

## 一键安装

在没有 `mesh` 子目录的位置复制执行对应命令，即可下载源码、构建并安装。需要先安装 Git、Rust（含 Cargo）、Node.js（含 npm）及系统编译工具。

### Linux

```bash
git clone --depth 1 https://github.com/TnZzZHlp/mesh.git mesh && bash mesh/install.sh
```

默认安装到 `/usr/local/bin/mesh`，需要时会调用 `sudo`。

### Windows x64

以管理员身份打开 64 位 PowerShell，运行：

```powershell
git clone --depth 1 https://github.com/TnZzZHlp/mesh.git mesh; if ($LASTEXITCODE -eq 0) { powershell -ExecutionPolicy Bypass -File .\mesh\install.ps1 }
```

脚本会下载并校验 Wintun，将 Mesh 安装到 `C:\Program Files\Mesh`，并添加到系统 `PATH`。安装后重新打开管理员终端。

## 创建或加入网络

安装脚本不会自动启动 Mesh。以下命令在 Windows 管理员终端中直接运行，Linux 下请在命令前加 `sudo`。

在主机上创建网络：

```bash
mesh host
```

保持主机运行，在另一台设备上将 `NETWORK_ID` 替换为主机输出的网络 ID：

```bash
mesh join NETWORK_ID
```

如需审批，在主机上另开终端，查看待审批设备并将 `NODE_ID` 替换为对应的节点 ID：

```bash
mesh pending
mesh approve NODE_ID
```
