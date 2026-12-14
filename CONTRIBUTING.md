# 参与贡献 / Contributing

[中文](#中文) | [English](#english)

## 中文

感谢你愿意参与 OpenFarLink！参与本项目即表示你同意遵守[行为准则](CODE_OF_CONDUCT.md)。

### 先开 Issue

项目处于早期开发，协议和数据格式还在变化。修正错别字、改进文档、修复明显的错误，可以直接提交 PR；**新功能、协议或数据格式的改动、较大的重构，请先开 Issue 讨论**，以免你的工作与正在进行的设计冲突。

安全漏洞请不要开公开 Issue，见 [SECURITY.md](SECURITY.md)。

### 了解项目

- [docs/DESIGN.md](docs/DESIGN.md)：设计和理由。改动连接、协作、身份或安全相关的逻辑前，请先读对应章节；如果改动与设计不符，请在同一个 PR 中更新设计文档。
- [docs/TESTING.md](docs/TESTING.md)：如何测试，包括网络模拟和真实网络。
- README 中的“从源码构建”一节列出了每个 crate 的作用。

### 开发环境

- Rust 1.91 以上，以及 C 编译器；
- 网络模拟需要 Linux（WSL2 可用）、root 和 Python 3.12 以上；
- 桌面程序见 [gui/README.md](gui/README.md)。

### 提交前的检查

以下检查与 CI 相同，请在本地先通过：

```text
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

改动了打洞、转发、协助、寻址等连接相关的逻辑时，还请运行网络模拟，至少运行相关的场景：

```text
cargo build --release -p ofl-daemon -p ofl-cli
sudo python3 tests/netsim/netsim.py target/release [场景名…]
```

新功能请附上测试：能在本机回环上测的写成自动测试，与 NAT 行为有关的加一个 netsim 场景，并在 TESTING.md 的场景表中加一行。

### 代码风格

- 格式由 `rustfmt.toml` 决定，不要手动调整格式。
- 代码注释和日志用中文，写清楚“为什么”，不要复述代码做了什么。
- 用户能看到的文字（命令行输出、后台提示、界面）要同时提供中文和英文。界面的英文译文放在 `gui/ui/i18n.js`。
- 不引入不必要的依赖；新增依赖请在 PR 中说明理由。密码学只使用成熟的库和标准算法。
- 不要在代码、测试或文档中写入真实的公网 IP、密钥、邀请链接等个人信息。

### 提交信息

一行标题，格式为 `类型: 说明`，说明用中文，写清楚改动的效果：

```text
feat: 可介绍节点经介绍人为陌生人转发
fix: 第三方回连优先选普通设备
docs: README 顶部加入项目主页链接
```

常用类型：`feat`（新功能）、`fix`（修复）、`docs`（文档）、`test`（测试）、`refactor`（重构）、`chore`（构建、依赖等杂项）。需要时在空一行后写正文，说明原因和取舍。

### Pull Request

- 一个 PR 只做一件事，便于评审和回退；
- 按 PR 模板填写改了什么、为什么、如何测试；
- 改动协议或存储格式时，请明确说明，并说明与旧版本能否互通；
- CI 全部通过后才会合并。

### 许可

除非你另有声明，你提交的贡献将按 MIT 和 Apache-2.0 双许可授权，与项目本身相同，不附加任何其他条款或条件。

## English

Thank you for your interest in OpenFarLink! By participating you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

### Open an issue first

The project is in early development and the protocol and data formats are still changing. Typo fixes, documentation improvements and obvious bug fixes can go straight to a pull request. **For new features, protocol or data-format changes, or larger refactors, please open an issue first** so your work does not collide with ongoing design.

Do not report security vulnerabilities in public issues; see [SECURITY.md](SECURITY.md).

### Getting oriented

- [docs/DESIGN.md](docs/DESIGN.md): the design and its reasoning (in Chinese). Read the relevant section before changing connection, cooperation, identity or security logic; if your change departs from the design, update the design document in the same pull request.
- [docs/TESTING.md](docs/TESTING.md): how to test, including network simulation and real networks.
- The "Building from source" section of the README describes each crate.

### Development environment

- Rust 1.91 or later and a C compiler;
- network simulation needs Linux (WSL2 works), root and Python 3.12 or later;
- for the desktop app, see [gui/README.md](gui/README.md).

### Checks before submitting

These match CI; please make them pass locally first:

```text
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

If you change hole punching, relaying, assistance, addressing or other connection logic, also run the network simulation, at least the relevant scenarios:

```text
cargo build --release -p ofl-daemon -p ofl-cli
sudo python3 tests/netsim/netsim.py target/release [scenario…]
```

Please include tests with new features: automated tests for what can run on loopback, and a netsim scenario for anything that depends on NAT behaviour, with a row added to the scenario table in TESTING.md.

### Code style

- Formatting is defined by `rustfmt.toml`; do not format by hand.
- Code comments and log messages are written in Chinese. Explain why, not what the code does.
- Text users see (command-line output, service messages, the desktop app) must be available in both Chinese and English. English strings for the desktop app live in `gui/ui/i18n.js`.
- Avoid unnecessary dependencies, and justify new ones in the pull request. Use only established libraries and standard algorithms for cryptography.
- Never put real public IPs, keys, invite links or other personal information in code, tests or documentation.

### Commit messages

A single title line in the form `type: summary`, describing the effect of the change. The summary is usually written in Chinese; English is also fine for outside contributors.

```text
feat: 可介绍节点经介绍人为陌生人转发
fix: 第三方回连优先选普通设备
docs: README 顶部加入项目主页链接
```

Common types: `feat` (feature), `fix` (bug fix), `docs`, `test`, `refactor`, `chore` (build, dependencies and the like). Add a body after a blank line when the reasoning or trade-offs need explaining.

### Pull requests

- One change per pull request, so it is easy to review and revert;
- fill in the template: what changed, why, and how it was tested;
- call out any change to the protocol or stored formats, and whether it interoperates with older versions;
- pull requests are merged only after CI passes.

### License

Unless you explicitly state otherwise, any contribution you submit is dual-licensed under MIT and Apache-2.0, like the project itself, without any additional terms or conditions.
