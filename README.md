# OpenFarLink

把分布在各地的个人设备连成一个虚拟局域网。节点对等，没有账号，也没有必须依赖的中心服务器。

> **当前状态：早期开发，不可用于生产。** 创建网络、邀请设备、直连、转发、公共节点互助、设备名解析、访问控制、子网路由和端口转发均已实现，并通过了模拟网络测试和少量真实设备测试。代码尚未经过安全审计，协议和数据格式可能变化。

*OpenFarLink is a peer-to-peer virtual LAN for personal devices, written in Rust and built on QUIC. It is in early development and has no usable release yet. Documentation is currently in Chinese.*

## 设计目标

- **优先直连**：设备之间通过打洞建立 QUIC 连接。直连失败时，可由自己的设备或志愿节点转发密文。
- **无需账号**：设备密钥就是身份，通过邀请链接或二维码加入网络。
- **节点没有特权**：成员关系由网络管理员签名决定，协助连接的节点不能伪造成员，也看不到业务内容。
- **互相协助**：所有设备运行同一个程序。公网可达的节点默认会帮助其他设备建立连接，首次启动时会告知，并可随时关闭。
- **一条连接承载所有业务**：虚拟网卡、端口转发和文件传输共用同一条加密连接。

首批支持 Windows 和 Linux，移动端计划在桌面端稳定后开发。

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

程序预置了项目方运行的四个种子节点（洛杉矶、香港、浙江义乌、浙江杭州），无需自备公网机器即可组网。也可以用自己有公网 IP 的机器作为节点，设置方法见[测试指南](docs/TESTING.md#真实网络)。

## 路线图

| 阶段 | 内容 |
|---|---|
| M0 | 验证打洞、QUIC 多路径和转发切换 |
| M1 | 使用自己的节点组网：身份、邀请、Windows 与 Linux 程序 |
| M2 | 公共节点互助、同网络转发、网络切换 |
| M3 | 设备名解析、访问控制、子网路由、端口转发、广播转发、TCP 备用通道、图形界面 |
| M4 | 为陌生人转发、自建 DHT |
| M5 | 移动端与 macOS |

## 参与

欢迎通过 Issue 讨论设计。协议尚未稳定，提交较大的改动前请先开 Issue 沟通。

## 许可证

可任选以下一种许可证使用本项目：

- [Apache License 2.0](LICENSE-APACHE)
- [MIT License](LICENSE-MIT)

除非你明确声明，否则你有意提交并被纳入本项目的贡献，均按上述双许可证授权，不附加其他条款。
