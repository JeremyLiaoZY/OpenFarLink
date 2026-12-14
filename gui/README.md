# OpenFarLink 桌面界面

基于 Tauri 2 的图形界面。它不持有网卡和密钥，只经本地接口与后台服务 `ofld` 通信，请求格式与命令行 `ofl` 相同（设计文档 8.1）。界面以普通用户身份运行，查看恢复短语、修改本机设置等操作仍需在命令行中以管理员身份执行。

依赖系统的 WebView，因此不加入主工作区，单独构建：

```text
cd gui
cargo build --release
```

- Windows 需要 WebView2（Windows 10 以上通常已预装）。
- Linux 需要 `libwebkit2gtk-4.1-dev`、`libayatana-appindicator3-dev` 等，见 Tauri 文档。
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

## 语言

界面支持简体中文和英文，默认跟随系统，可在侧栏底部切换。`app.js` 中的文字写成中文并用 `T()` 包住，英文译文在 `ui/i18n.js` 中，以中文原文为键。新增或修改文字时，同时更新 `i18n.js`。

后台服务返回的错误和提示目前只有中文；连接状态、未连接原因和访问检查的结论由界面按代码翻译。

前端是 `ui/` 下的普通 HTML 和 JavaScript，没有构建步骤。直接用浏览器打开（经本地 HTTP 服务）会显示示例数据，便于调整界面。

设置环境变量 `OFL_SOCKET` 可以连接其他位置的后台服务，用于测试。
