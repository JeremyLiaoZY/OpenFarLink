# 更新说明 / Changelog

每个版本的说明分中英文两部分。发布流程取对应版本一节作为 GitHub Release 的说明。

## 未发布

- 配对短码：新设备在手边时，在管理员设备上生成 10 位数字，在新设备上输入即可加入，无需核对指纹。经种子节点或局域网交换消息，没有任何节点时也能在局域网中完成。
- Pairing codes: when the new device is at hand, create a 10-digit code on an administrator's device and enter it on the new one to join, with no fingerprint to check. Messages go through seed nodes or the local network, so it also works on a LAN with no nodes at all.
- 备份恢复短语：界面中可直接输入核对并确认备份，提醒可以暂时关闭；新增 `ofl backup`，显示恢复短语后清屏，再输入一遍核对。确认备份不再需要管理员权限，因为须提供恢复短语本身。
- Backing up the recovery phrase: the GUI can check and confirm the backup directly, and the reminder can be put off for now. New `ofl backup` shows the phrase, clears the screen and asks you to type it back. Confirming no longer needs administrator rights, since it requires the phrase itself.
- 重新设计桌面界面的布局。
- Redesigned the desktop interface layout.

## v0.1.0

首个公开版本，处于早期开发阶段：**未经安全审计，协议和数据格式在 1.0 之前可能不兼容地变化**，请不要用于重要场合。

**下载**：Windows 安装程序（含界面，中英文）、Windows 命令行压缩包、Linux x86_64 和 aarch64 压缩包（glibc 2.17 以上），以及公共节点的容器镜像 `ghcr.io/ksamwang/openfarlink`。各文件的 SHA-256 见 `SHA256SUMS`。

**主要功能**：

- 把自己的设备组成一个虚拟局域网，设备之间经 QUIC 端到端加密，能直连时直连。
- 不需要账号。网络由管理员设备签名的记录定义，用邀请链接加入，核对指纹后批准。
- 打洞、端口映射（UPnP、NAT-PMP、PCP）、IPv6；UDP 被封锁时经 TCP 连接节点。
- 无法直连时，经自己的设备、公共节点，或经介绍连入的 NAT 后设备转发。
- 寻址经自己的节点、公共节点或 DHT，节点只看到匿名标识。
- 按设备和端口的访问规则、共享所在局域网、端口转发、设备名解析。
- 有公网地址的设备默认协助其他用户，首次运行时告知，可一键关闭并设流量上限。

**已知限制**：只支持 Windows 和 Linux，还没有 macOS、Android 和 iOS 版本；没有自动更新。

---

First public release, in early development: **not security audited; the protocol and data formats may change incompatibly before 1.0**. Please don't rely on it for anything important.

**Downloads**: Windows installer (with the desktop app, English and Chinese), Windows command-line zip, Linux x86_64 and aarch64 tarballs (glibc 2.17 or later), and the public node container image `ghcr.io/ksamwang/openfarlink`. SHA-256 sums are in `SHA256SUMS`.

**Highlights**:

- Joins your own devices into one virtual LAN, end-to-end encrypted over QUIC, connecting directly whenever possible.
- No accounts. A network is defined by records signed by its administrator devices; devices join with an invitation link and are approved after comparing fingerprints.
- Hole punching, port mapping (UPnP, NAT-PMP, PCP) and IPv6; falls back to TCP to reach nodes when UDP is blocked.
- When a direct connection is impossible, traffic is relayed by your own devices, public nodes, or devices behind NAT that can be reached through an introduction.
- Peers are found through your own nodes, public nodes or a DHT; nodes only see anonymous tokens.
- Per-device and per-port access rules, LAN sharing, port forwarding and device name resolution.
- Devices with a public address help other users by default; this is explained on first run and can be turned off or capped.

**Known limitations**: Windows and Linux only, with no macOS, Android or iOS version yet; no automatic updates.
