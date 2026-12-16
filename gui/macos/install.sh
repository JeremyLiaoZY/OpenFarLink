#!/bin/sh
# 以 root 运行：安装或升级后台服务，并让界面在用户登录后于菜单栏启动。
# 由 .pkg 安装程序调用，或在 .dmg 版首次打开时经管理员授权调用。参数：OpenFarLink.app 的路径。
set -e

app=${1:-/Applications/OpenFarLink.app}
"$app/Contents/Resources/ofld" install

# plist 是 XML，路径中的 & < > 须转义
exe=$(printf '%s' "$app/Contents/MacOS/OpenFarLink" | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g')
agent=/Library/LaunchAgents/org.openfarlink.gui.plist
cat > "$agent" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>org.openfarlink.gui</string>
	<key>ProgramArguments</key>
	<array>
		<string>$exe</string>
		<string>--minimized</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>LimitLoadToSessionType</key>
	<string>Aqua</string>
</dict>
</plist>
EOF
chown root:wheel "$agent"
chmod 644 "$agent"
