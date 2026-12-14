# OpenFarLink

把分布在各地的个人设备连成一个虚拟局域网。节点对等，没有账号，也没有必须依赖的中心服务器。

> **当前状态：早期开发，不可用于生产。** 桌面端（Windows、Linux）的主要功能已经实现，并通过了模拟网络测试和少量真实设备测试；项目方的四个种子节点已经上线。代码尚未经过安全审计，协议和数据格式可能变化。

*OpenFarLink is a peer-to-peer virtual LAN for personal devices, written in Rust and built on QUIC. It is in early development and has no usable release yet. Documentation is currently in Chinese.*

## 设计目标

- **优先直连**：设备之间通过打洞建立 QUIC 连接，依次尝试直连、经自己的设备转发、经公共节点转发。转发者只能看到密文。
- **无需账号**：设备密钥就是身份，通过邀请链接或二维码加入网络。
- **节点没有特权**：成员关系由网络管理员签名决定，协助连接的节点不能伪造成员，也看不到业务内容。
- **互相协助**：所有设备运行同一个程序。能从公网访问的设备默认会帮助其他设备建立连接和转发，首次启动时会告知，可随时关闭或限制流量。
- **没有单点**：设备在公共节点上只登记匿名标识；节点多起来以后，靠自建的 DHT 互相找到，不依赖任何一台服务器。

首批支持 Windows 和 Linux，移动端计划在桌面端稳定后开发。

## 功能

| 类别 | 已实现 |
|---|---|
| 连接 | NAT 打洞（含对称 NAT 的端口碰撞）、QUIC 多路径与自动切换、UDP 不通时改走 TCP、网络变化后自动恢复 |
| 转发 | 经同网络设备转发；经公共节点为陌生人转发，按延迟选节点，节点下线时自动更换，可设速率和每月流量上限，可只转发本地区 |
| 寻址 | 共同节点、成员发布的驻留信息、按匿名标识排序的节点、加密驻留信息的 DHT |
| 成员 | 邀请链接与指纹核对、管理员批准、多管理员、移除成员与密钥轮换、恢复短语 |
| 网络功能 | 虚拟网卡（IPv4 与 IPv6）、设备名解析、访问控制规则、子网路由、端口转发、mDNS 与 SSDP 等广播转发 |
| 程序 | 后台服务 `ofld`、命令行 `ofl`、图形界面（Tauri），公共节点可用 Docker 运行 |

## 文档

- [设计文档](docs/DESIGN.md)：架构、打洞、身份与成员管理、安全、里程碑
- [测试指南](docs/TESTING.md)：自动测试、NAT 模拟、真实网络测试

## 构建

需要 Rust 1.91 以上和 C 编译器。

```text
cargo build --release -p ofl-daemon -p ofl-cli
```

在 `target/release` 中生成后台服务 `ofld` 和命令行 `ofl`。

## 使用

先在每台设备上以管理员身份安装服务。之后登录的用户不需要管理员权限也能使用大多数命令，查看恢复短语、修改本机设置等操作除外（Linux 上需把用户加入 `openfarlink` 组）：

```text
ofld install
```

在第一台设备上创建网络并生成邀请：

```text
ofl create home
ofl invite
```

在另一台设备上加入，然后回到第一台核对指纹并批准：

```text
ofl join "<邀请链接>"
ofl approve <指纹>
```

用 `ofl status` 查看虚拟 IP 和连接情况。其他设备可以用名称访问，例如 `ssh nas.home.ofl.internal`。

常用的管理命令：

```text
ofl policy --default deny                         # 设备之间默认不能互访
ofl rule add --to nas --proto tcp --port 22,445   # 再放行需要的访问
ofl member set nas --subnet 192.168.1.0/24        # 批准 nas 发布其所在网段
ofl set subnet-routing on                         # 在 nas 上同意为其他成员转发（目前仅 Linux）
ofl forward add nas:3389 --local 13389            # 把本机端口转发到 nas，不经虚拟网卡
ofl policy --broadcast on                         # 转发 mDNS、SSDP 等局域网发现报文
```

程序预置了项目方运行的四个种子节点（洛杉矶、香港、浙江义乌、浙江杭州），无需自备公网机器即可组网。也可以用自己有公网 IP 的机器作为节点，只给自己的网络使用，设置方法见[测试指南](docs/TESTING.md#真实网络)。

## 运行公共节点

有公网 IP 的机器可以作为公共节点，帮助其他人的设备建立连接和转发：

```text
ofld install --public-only
```

公共节点默认使用端口 27272，需放行 UDP 27272、UDP 27273 和 TCP 27272。确认可从公网访问后，节点会自动加入名单并参与 DHT。转发默认不限流量，可以设置上限：

```text
ofl set relay-monthly-mb 100000      # 每月最多为陌生人转发约 100 GB
ofl set relay-total-kbps 50000       # 为陌生人转发的总速率
ofl set relay-strangers off          # 只协调，不为陌生人转发
```

在状态目录（Linux 为 `/var/lib/openfarlink`）放置 `region.txt` 后，只为其中网段的设备转发。也可以用 [Docker](docker/Dockerfile) 运行。

## 路线图

| 阶段 | 内容 | 状态 |
|---|---|---|
| M0 | 验证打洞、QUIC 多路径和转发切换 | 完成 |
| M1 | 使用自己的节点组网：身份、邀请、Windows 与 Linux 程序 | 完成 |
| M2 | 公共节点互助、同网络转发、网络切换 | 完成 |
| M3 | 设备名解析、访问控制、子网路由、端口转发、广播转发、TCP 备用通道、图形界面 | 完成 |
| M4 | 种子节点、为陌生人转发、自建 DHT、公共节点的容器镜像 | 已实现，DHT 正在真实网络上验证 |
| M5 | 移动端与 macOS | 计划中 |

## 参与

欢迎通过 Issue 讨论设计。协议尚未稳定，提交较大的改动前请先开 Issue 沟通。

## 许可证

可任选以下一种许可证使用本项目：

- [Apache License 2.0](LICENSE-APACHE)
- [MIT License](LICENSE-MIT)

除非你明确声明，否则你有意提交并被纳入本项目的贡献，均按上述双许可证授权，不附加其他条款。
