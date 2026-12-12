# 测试指南

## 自动测试

```text
cargo test --workspace
```

在本机回环上运行多个节点，覆盖直连、转发、中断切换、陌生设备和多套接字，不需要管理员权限。

## NAT 模拟

```text
cargo build --release -p ofl-node
sudo python3 tests/netsim/netsim.py target/release/ofld
```

需要 Linux（WSL2 可用）、root 和 Python 3.12 以上。脚本在隔离的网络命名空间中运行真实的 `ofld` 和虚拟网卡，不改动主机网络，结束后自动清理。可在命令末尾指定场景名，只运行部分场景。

| 场景 | 验证内容 |
|---|---|
| `stable_stable` | 双方均为稳定映射，直接打通 |
| `varying_stable` | 一方为对称 NAT，通过端口碰撞打通 |
| `varying_varying` | 双方均为对称 NAT，经节点转发 |
| `lossy` | 5% 丢包下建立直连 |
| `steady` | 网络正常时，空闲和低流量下不误判中断，用时约 2 分钟 |
| `failover` | 直连中断后转发、恢复后切回，TCP 连接不断开 |

## 真实网络

需要一台有公网 IP 的机器，以及两台处于不同网络的设备，例如家庭宽带和手机热点。

> 目前协调内容尚未端到端加密，**只应使用自己的节点**。

在别的机器上编译 Linux 版时，应限定 glibc 版本，否则旧系统会提示 `GLIBC_2.xx not found`。使用 [cargo-zigbuild](https://github.com/rust-cross/cargo-zigbuild)：

```text
cargo zigbuild --release --target x86_64-unknown-linux-gnu.2.17 -p ofl-node
```

**1. 每台机器生成密钥**，记下显示的设备 ID。密钥不要放在网站目录等可被公开访问的位置：

```text
ofld keygen device.key
```

**2. 公网机器**运行节点，并在防火墙和云服务商的安全组中放行 UDP 7000 和 7001：

```text
ofld run --key device.key --listen 0.0.0.0:7000 --relay
```

**3. 两台设备**以管理员身份运行，互相填写对方的 ID 和虚拟 IP：

```text
ofld run --key device.key --home <节点 ID>@<公网 IP>:7000 --peer <对方 ID>=10.66.0.2 --address 10.66.0.1/24
ofld run --key device.key --home <节点 ID>@<公网 IP>:7000 --peer <对方 ID>=10.66.0.1 --address 10.66.0.2/24
```

**4. 检查结果**：日志显示“直连”或“转发”，然后 `ping` **对方的**虚拟 IP。往返时间应接近日志中打洞的往返时间，若小于 1 毫秒，多半是 ping 了本机。Windows 默认拦截入站 `ping`，需要在防火墙中允许。

请记录双方的网络类型、日志中的 NAT 行为、最终路径和建立用时。**日志含有公网 IP，公开前请先处理。**
