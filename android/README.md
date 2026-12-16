# 安卓端

设计见 [docs/ANDROID.md](../docs/ANDROID.md)。

## 构建

需要 JDK 17、Android SDK（平台 36、构建工具 36.0.0）、NDK 28.2.13676358 和 Rust：

```text
rustup target add aarch64-linux-android
cargo install cargo-ndk --locked
```

在本目录新建 `local.properties`，写入 SDK 的位置，例如 `sdk.dir=C\:/Users/me/Android/sdk`，然后运行：

| 命令 | 结果 |
|---|---|
| `./gradlew assembleDebug` | 调试版 |
| `./gradlew assemblePreview` | 试用版：内容与正式版相同，使用调试签名，包名带 `.dev` |
| `./gradlew assembleRelease` | 正式版，签名方法见下 |
| `./gradlew testDebugUnitTest` | 在电脑上运行界面测试，各页截图在 `app/build/screens` |

Rust 部分由 Gradle 自动构建。安装包在 `app/build/outputs/apk`。

## 正式签名

**密钥一旦丢失或更换，用户就无法升级，只能卸载重装并重新加入网络。** 由项目所有者生成一次，离线保存至少两份，不要放进仓库：

```text
keytool -genkeypair -keystore openfarlink-release.jks -alias openfarlink -keyalg RSA -keysize 4096 -validity 20000 -dname "CN=OpenFarLink"
```

- 本地签名：设置环境变量 `OFL_KEYSTORE`（密钥文件的完整路径）和 `OFL_KEYSTORE_PASSWORD`，再运行 `assembleRelease`。
- 自动发布：在 GitHub 仓库的 Actions secrets 中设置 `ANDROID_KEYSTORE`（密钥文件的 base64）和 `ANDROID_KEYSTORE_PASSWORD`。推送版本标签时使用；没有设置时发布会失败。手动触发发布流程可以检查密钥和密码是否匹配。

## 日志

在应用的“设置 → 导出日志”中导出。调试版也可连接电脑后运行：

```text
adb shell run-as link.openfar.android.dev cat no_backup/ofl/ofl.log
```
