<!-- 中英文均可 / Chinese or English is fine -->

## 改了什么，为什么 / What and why

<!-- 关联的 Issue / Related issue: Fixes #... -->

## 如何测试 / How it was tested

- [ ] `cargo fmt --all --check`
- [ ] `cargo clippy --workspace --all-targets --locked -- -D warnings`
- [ ] `cargo test --workspace --locked`
- [ ] 网络模拟 / netsim（改动连接相关逻辑时 / for connection logic）：
- [ ] 真实网络 / real networks：

## 兼容性 / Compatibility

- [ ] 改动了协议或存储格式 / Changes the protocol or stored formats（请说明能否与旧版本互通 / explain interoperability with older versions）
- [ ] 已更新相关文档（DESIGN、TESTING、README）/ Docs updated
