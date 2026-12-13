# OpenFarLink 桌面界面

基于 Tauri 2 的图形界面。它不持有网卡和密钥，只经本地接口与后台服务 `ofld` 通信，请求格式与命令行 `ofl` 相同（设计文档 8.1）。界面以普通用户身份运行，查看恢复短语、修改本机设置等操作仍需在命令行中以管理员身份执行。

依赖系统的 WebView，因此不加入主工作区，单独构建：

```text
cd gui
cargo build --release
```

- Windows 需要 WebView2（Windows 10 以上通常已预装）。
- Linux 需要 `libwebkit2gtk-4.1-dev`、`libayatana-appindicator3-dev` 等，见 Tauri 文档。
- 打包安装程序需要 Tauri CLI：`cargo install tauri-cli`，然后运行 `cargo tauri build`。

前端是 `ui/` 下的普通 HTML 和 JavaScript，没有构建步骤。直接用浏览器打开（经本地 HTTP 服务）会显示示例数据，便于调整界面。

设置环境变量 `OFL_SOCKET` 可以连接其他位置的后台服务，用于测试。
