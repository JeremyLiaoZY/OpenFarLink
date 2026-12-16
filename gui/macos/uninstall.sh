#!/bin/sh
# 卸载后台服务、命令行和登录启动项：sudo /Applications/OpenFarLink.app/Contents/Resources/uninstall.sh
# 之后把 OpenFarLink.app 移到废纸篓即可。密钥和网络数据保留，需要时手动删除提示的目录。
set -e

if [ "$(id -u)" -ne 0 ]; then
	echo "请使用 sudo 运行 / Run with sudo" >&2
	exit 1
fi
helper=/Library/PrivilegedHelperTools/OpenFarLink
if [ -x "$helper/ofld" ]; then
	"$helper/ofld" uninstall || true
fi
# 服务未安装时 ofld uninstall 不会清理以下内容。链接只删指向本程序的
for name in ofld ofl; do
	case $(readlink "/usr/local/bin/$name") in
	"$helper"/*) rm -f "/usr/local/bin/$name" ;;
	esac
done
rm -rf "$helper"
rm -f /Library/LaunchAgents/org.openfarlink.gui.plist
# 管理接口所在目录属于已删除的用户组
rm -rf /var/run/openfarlink
echo "已卸载。可以把 OpenFarLink.app 移到废纸篓 / Uninstalled. You can now move OpenFarLink.app to the Trash."
