# 安全政策 / Security Policy

[中文](#中文) | [English](#english)

## 中文

OpenFarLink 是一个对等网络程序：公共节点要接受陌生设备的连接，设备之间转发加密数据。它**尚未经过安全审计**，我们非常重视漏洞报告。

### 如何报告

**请不要在公开的 Issue、讨论或 PR 中报告漏洞。**

1. 首选：在仓库的 [Security 页面私下报告](https://github.com/ksamwang/OpenFarLink/security/advisories/new)。只有维护者能看到报告内容。
2. 无法使用 GitHub 时，发邮件到 ethanwanglv@outlook.com，标题以 `[security]` 开头。

报告中请尽量包含：

- 受影响的组件和提交（`git rev-parse HEAD` 或 `ofl --version`）；
- 复现步骤，最好附上能复现的最小配置或 netsim 场景；
- 你认为的影响，例如能否冒充设备、读取流量或攻击第三方。

请抹掉报告中与问题无关的真实公网 IP、设备指纹、邀请链接和恢复短语。

### 我们会怎么做

- 7 天内确认收到，并告诉你是否能复现。
- 修复后在 Security Advisories 中公开说明，并在你同意时致谢。
- 默认在修复发布后公开细节；修复困难时，最迟在收到报告 90 天后与你商定公开时间。

### 受支持的版本

项目处于早期开发，尚无正式发布版。只修复 `main` 分支的最新代码。

### 我们特别关心的问题

- 不在网络中的设备或节点加入网络、冒充成员或管理员、伪造网络记录；
- 协调或转发的节点读取、篡改流量，或从匿名标识认出设备和网络；
- 借公共节点的回连、转发、敲门等功能，向任意第三方发包或放大流量；
- 用少量资源使节点崩溃、耗尽内存，或长期占满服务名额；
- 本地管理接口被非授权的本机用户使用，或私钥、恢复短语被泄露到日志等处。

### 不属于漏洞的情况

[设计文档第 10 节](docs/DESIGN.md#10-安全)列出了已知的剩余风险，例如公共节点能看到 IP 和在线时间、转发者可以丢弃数据、只用公共节点的网络可能被大量恶意节点干扰。除非你发现的问题比文档描述的更严重，否则不按漏洞处理，但欢迎在 Issue 中讨论改进。

### 测试时请注意

只对你自己的设备和节点做测试。项目方的种子节点为所有用户服务，请不要对它们做压力测试或攻击。

## English

OpenFarLink is peer-to-peer software: public nodes accept connections from strangers, and devices relay encrypted traffic for each other. It has **not been security-audited**, so vulnerability reports are very welcome.

### Reporting

**Please do not report vulnerabilities in public issues, discussions or pull requests.**

1. Preferred: [report privately on the Security page](https://github.com/ksamwang/OpenFarLink/security/advisories/new). Only maintainers can see the report.
2. If you cannot use GitHub, email ethanwanglv@outlook.com with a subject starting with `[security]`.

Please include, where possible:

- the affected component and commit (`git rev-parse HEAD` or `ofl --version`);
- steps to reproduce, ideally a minimal configuration or netsim scenario;
- the impact you see, for example impersonating a device, reading traffic or attacking third parties.

Remove real public IPs, device fingerprints, invite links and recovery phrases that are not needed to understand the issue.

### What we will do

- Acknowledge within 7 days and tell you whether we can reproduce it.
- Publish a Security Advisory once fixed, crediting you if you wish.
- By default, details are published when the fix is released; if a fix is hard, we will agree a disclosure date with you no later than 90 days after the report.

### Supported versions

The project is in early development and has no releases yet. Only the latest `main` branch receives fixes.

### What we care about most

- A device or node outside a network joining it, impersonating a member or admin, or forging network records;
- Coordinating or relaying nodes reading or modifying traffic, or recognising devices and networks from anonymous identifiers;
- Using a public node's callbacks, relaying or introductions to send packets to arbitrary third parties or to amplify traffic;
- Crashing a node, exhausting its memory, or holding its service slots with little effort;
- The local management API being usable by unauthorised local users, or private keys or recovery phrases leaking into logs or elsewhere.

### Not considered vulnerabilities

[Section 10 of the design document](docs/DESIGN.md#10-安全) lists known residual risks, such as public nodes seeing IPs and online times, relays being able to drop traffic, and networks that rely only on public nodes being disrupted by many malicious nodes. Unless you find something worse than described there, these are not treated as vulnerabilities, but improvements are welcome as issues.

### When testing

Only test against devices and nodes you own. The project's seed nodes serve every user; please do not load-test or attack them.
