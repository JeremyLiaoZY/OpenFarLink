#!/bin/sh
# 把 cargo tauri build 得到的 OpenFarLink.app 打成一键安装的 .pkg。在 gui 目录下运行：
# macos/pkg.sh <OpenFarLink.app 的路径> <输出文件>
set -e

app=${1:?用法：macos/pkg.sh <OpenFarLink.app 的路径> <输出文件>}
out=${2:?用法：macos/pkg.sh <OpenFarLink.app 的路径> <输出文件>}
version=$(/usr/libexec/PlistBuddy -c "Print CFBundleShortVersionString" "$app/Contents/Info.plist")

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/root/Applications" "$work/scripts"
ditto "$app" "$work/root/Applications/OpenFarLink.app"
cp macos/postinstall "$work/scripts/"

# 默认情况下，若其他位置已有同一程序，安装程序会改为覆盖那一份。固定安装到“应用程序”
pkgbuild --analyze --root "$work/root" "$work/component.plist"
plutil -replace 0.BundleIsRelocatable -bool false "$work/component.plist"

pkgbuild --root "$work/root" --component-plist "$work/component.plist" --scripts "$work/scripts" \
	--identifier org.openfarlink.pkg --version "$version" --install-location / "$out"
