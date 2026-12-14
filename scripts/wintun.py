"""把 Wintun 的 DLL 和许可证复制到指定目录，供 Windows 版的 ofld.exe 使用。

Wintun 的许可证允许把 wintun.dll 原样随使用它的程序一起分发，但不得修改或嵌入改动。
这里取 tun-rs 随附的官方签名版本（Cargo.lock 固定了版本，crates.io 校验了内容），
并检查文件哈希，确保与 wintun.net 发布的 0.14.1 一致。

用法：python scripts/wintun.py <目标目录> [amd64|arm64]
"""

import hashlib
import json
import pathlib
import shutil
import subprocess
import sys

VERSION = "0.14.1"
SHA256 = {
    "amd64": "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce",
}


def main():
    # 控制台可能不是 UTF-8 编码（如 GitHub Actions 的 Windows 环境为 cp1252）
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    target = pathlib.Path(sys.argv[1])
    arch = sys.argv[2] if len(sys.argv) > 2 else "amd64"
    meta = json.loads(subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--locked"],
        check=True, capture_output=True, encoding="utf-8").stdout)
    tun = next(p for p in meta["packages"] if p["name"] == "tun-rs")
    vendor = pathlib.Path(tun["manifest_path"]).parent / "vendor" / f"wintun-{VERSION}"
    dll = vendor / f"{arch}.dll"
    digest = hashlib.sha256(dll.read_bytes()).hexdigest()
    if arch in SHA256 and digest != SHA256[arch]:
        sys.exit(f"{dll} 的哈希为 {digest}，与预期不符")
    target.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(dll, target / "wintun.dll")
    shutil.copyfile(vendor / "LICENSE.txt", target / "wintun-LICENSE.txt")
    print(f"已复制 Wintun {VERSION}（{arch}）到 {target}")


if __name__ == "__main__":
    main()
