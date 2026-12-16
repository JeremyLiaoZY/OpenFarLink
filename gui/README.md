# OpenFarLink 桌面界面

基于 Tauri 2 的图形界面。它不持有网卡和密钥，只经本地接口与后台服务 `ofld` 通信，请求格式与命令行 `ofl` 相同（设计文档 8.1）。界面以普通用户身份运行，查看恢复短语、修改本机设置等操作仍需在命令行中以管理员身份执行。

依赖系统的 WebView，因此不加入主工作区，单独构建：

```text
cd gui
cargo build --release
```

- Windows 需要 WebView2（Windows 10 以上通常已预装）。
- Linux 需要 `libwebkit2gtk-4.1-dev`、`libayatana-appindicator3-dev` 等，见 Tauri 文档。
- macOS 使用系统自带的 WebKit，只需安装 Xcode 命令行工具。
- 打包安装程序需要 Tauri CLI：`cargo install tauri-cli`。

## Windows 安装程序

安装程序同时包含界面、后台服务 `ofld.exe`、命令行 `ofl.exe` 和 Wintun。先在仓库根目录构建后两者，把 Wintun 放到同一目录，再打包：

```text
cargo build --release -p ofl-daemon -p ofl-cli
python scripts/wintun.py target/release
cd gui
cargo tauri build
```

得到 `target/gui/release/bundle/nsis/OpenFarLink_<版本>_x64-setup.exe`。它会：

- 安装到 `C:\Program Files\OpenFarLink`，并运行 `ofld install` 注册后台服务、添加防火墙规则；
- 在开始菜单添加快捷方式，登录后在托盘中启动界面；
- 升级时先停止服务再替换程序，密钥和网络数据不受影响；
- 卸载时删除服务和开机启动，并询问是否删除 `C:\ProgramData\OpenFarLink` 中的密钥和网络数据，默认保留。

附加步骤写在 `windows/hooks.nsh` 中。安装程序按系统语言显示简体中文或英文。

## macOS 安装包

提供两种安装包，都包含界面、后台服务 `ofld` 和命令行 `ofl`，都是同时支持 Apple 芯片和 Intel 芯片的通用程序：

- `.pkg`：一键安装。安装到“应用程序”，安装过程中注册后台服务，完成后打开界面。
- `.dmg`：把程序拖进“应用程序”。首次打开时弹出管理员授权，安装后台服务；以后换成新版本时，界面发现服务版本不同也会再次请求授权升级。

两者都会把 `ofld` 和 `ofl` 复制到只有 root 可写的 `/Library/PrivilegedHelperTools/OpenFarLink`，在 `/usr/local/bin` 中建立指向它们的链接，把当前用户加入 `openfarlink` 组，并添加登录启动项，登录后界面在菜单栏中运行。安装步骤写在 `macos/install.sh` 中。先构建通用版的后两者，再打包：

```text
rustup target add aarch64-apple-darwin x86_64-apple-darwin
cargo build --release -p ofl-daemon -p ofl-cli --target aarch64-apple-darwin
cargo build --release -p ofl-daemon -p ofl-cli --target x86_64-apple-darwin
lipo -create target/{aarch64,x86_64}-apple-darwin/release/ofld -output target/release/ofld
lipo -create target/{aarch64,x86_64}-apple-darwin/release/ofl -output target/release/ofl
cd gui
cargo tauri build --target universal-apple-darwin
macos/pkg.sh ../target/gui/universal-apple-darwin/release/bundle/macos/OpenFarLink.app OpenFarLink.pkg
```

`.dmg` 在 `target/gui/universal-apple-darwin/release/bundle/dmg/` 中。只给本机用时，可以省去 `lipo`，直接 `cargo build --release` 和 `cargo tauri build`。

安装包没有签名和公证。从网上下载后首次打开会被系统拦截，须在“系统设置 → 隐私与安全性”中点“仍要打开”。

卸载：`sudo /Applications/OpenFarLink.app/Contents/Resources/uninstall.sh`，再把程序移到废纸篓。密钥和网络数据保留在 `/Library/Application Support/OpenFarLink`。

## 语言

界面支持简体中文和英文，默认跟随系统，可在侧栏底部切换。`app.js` 中的文字写成中文并用 `T()` 包住，英文译文在 `ui/i18n.js` 中，以中文原文为键。新增或修改文字时，同时更新 `i18n.js`。

后台服务返回的错误和提示目前只有中文；连接状态、未连接原因和访问检查的结论由界面按代码翻译。

前端是 `ui/` 下的普通 HTML 和 JavaScript，没有构建步骤。直接用浏览器打开（经本地 HTTP 服务）会显示示例数据，便于调整界面。

设置环境变量 `OFL_SOCKET` 可以连接其他位置的后台服务，用于测试。
