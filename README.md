# OpenFarLink

把分布在各地的个人设备连成一个虚拟局域网。节点对等，没有账号，也没有必须依赖的中心服务器。

> **当前状态：早期开发，不可用于生产。** 直连、转发和虚拟网卡已在模拟网络中跑通，并在一组真实网络中完成了直连测试。身份管理、邀请和协调内容加密还没有实现。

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

需要 Rust 1.89 以上和 C 编译器。

```text
cargo build --release -p ofl-node
```

生成的节点程序为 `target/release/ofld`，用法见 `ofld run --help`。

## 路线图

| 阶段 | 内容 |
|---|---|
| M0 | 验证打洞、QUIC 多路径和转发切换 |
| M1 | 使用自己的节点组网：身份、邀请、Windows 与 Linux 程序 |
| M2 | 公共节点互助、同网络转发、网络切换 |
| M3 | 公共转发、DHT、设备名解析、图形界面 |
| M4 | 移动端与 macOS |

## 参与

欢迎通过 Issue 讨论设计。协议尚未稳定，提交较大的改动前请先开 Issue 沟通。

## 许可证

可任选以下一种许可证使用本项目：

- [Apache License 2.0](LICENSE-APACHE)
- [MIT License](LICENSE-MIT)

除非你明确声明，否则你有意提交并被纳入本项目的贡献，均按上述双许可证授权，不附加其他条款。
