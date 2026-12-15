# 安卓端

设计见 [docs/ANDROID.md](../docs/ANDROID.md)。目前是验证版，只用于确认核心能在手机上工作。

## 构建

需要 JDK 17、Android SDK（平台 36、构建工具 36.0.0）、NDK 28.2.13676358 和 Rust：

```text
rustup target add aarch64-linux-android
cargo install cargo-ndk --locked
```

在本目录新建 `local.properties`，写入 SDK 的位置，例如 `sdk.dir=C\:/Users/me/Android/sdk`，然后运行：

```text
./gradlew assembleDebug
```

Rust 部分由 Gradle 自动构建。结果在 `app/build/outputs/apk/debug/app-debug.apk`。

## 日志

在应用中点击“导出日志”，或连接电脑后运行：

```text
adb shell run-as link.openfar.android.dev cat no_backup/ofl/ofl.log
```
