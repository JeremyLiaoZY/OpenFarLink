//! 操作系统相关的部分：目录、权限、防火墙。

use std::{net::Ipv4Addr, path::PathBuf};

/// 系统服务使用的状态目录。
#[cfg(windows)]
pub fn state_dir() -> PathBuf {
    let base = std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into());
    PathBuf::from(base).join("OpenFarLink")
}

#[cfg(target_os = "linux")]
pub fn state_dir() -> PathBuf {
    "/var/lib/openfarlink".into()
}

#[cfg(target_os = "macos")]
pub fn state_dir() -> PathBuf {
    "/Library/Application Support/OpenFarLink".into()
}

pub fn host_name() -> String {
    #[cfg(windows)]
    let name = std::env::var("COMPUTERNAME").ok();
    #[cfg(target_os = "linux")]
    let name = std::fs::read_to_string("/proc/sys/kernel/hostname").ok();
    // LocalHostName 只含字母、数字和连字符；ComputerName 是给人看的，可能含空格和中文
    #[cfg(target_os = "macos")]
    let name = std::process::Command::new("/usr/sbin/scutil")
        .args(["--get", "LocalHostName"])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok());
    name.map(|n| n.trim().to_string()).filter(|n| !n.is_empty()).unwrap_or_else(|| "device".into())
}

/// 用户按下 Ctrl+C，或系统要求结束进程。
pub async fn interrupted() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = term.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

/// 不宜为陌生人服务的原因：使用电池，或按流量计费的网络（设计文档第 9 节）。
#[cfg(windows)]
pub async fn should_pause() -> Option<String> {
    use windows::{
        Networking::Connectivity::{NetworkCostType, NetworkInformation},
        System::Power::{BatteryStatus, PowerManager},
    };
    if PowerManager::BatteryStatus().is_ok_and(|s| s == BatteryStatus::Discharging) {
        return Some("正在使用电池".into());
    }
    let cost = NetworkInformation::GetInternetConnectionProfile().and_then(|p| p.GetConnectionCost()).ok()?;
    let metered =
        cost.NetworkCostType().is_ok_and(|t| t == NetworkCostType::Fixed || t == NetworkCostType::Variable);
    (metered || cost.Roaming().unwrap_or(false)).then(|| "当前网络按流量计费".into())
}

#[cfg(target_os = "linux")]
pub async fn should_pause() -> Option<String> {
    let read = |p: &std::path::Path| std::fs::read_to_string(p).map(|s| s.trim().to_string()).ok();
    let supplies = std::fs::read_dir("/sys/class/power_supply").into_iter().flatten().flatten();
    for path in supplies.map(|e| e.path()) {
        // 鼠标、手柄等外设的电池范围为 Device
        let system = read(&path.join("scope")).as_deref() != Some("Device");
        let battery = read(&path.join("type")).as_deref() == Some("Battery");
        if system && battery && read(&path.join("status")).as_deref() == Some("Discharging") {
            return Some("正在使用电池".into());
        }
    }
    // NetworkManager 的 Metered：1 为是，3 为推测为是。未使用 NetworkManager 时视为不计费
    let query = [
        "--system",
        "get-property",
        "org.freedesktop.NetworkManager",
        "/org/freedesktop/NetworkManager",
        "org.freedesktop.NetworkManager",
        "Metered",
    ];
    let out = tokio::process::Command::new("busctl").args(query).output().await.ok()?;
    let value = String::from_utf8_lossy(&out.stdout).trim().to_string();
    matches!(&value[..], "u 1" | "u 3").then(|| "当前网络按流量计费".into())
}

/// macOS 没有简单的系统接口判断网络是否按流量计费，只判断电池。
#[cfg(target_os = "macos")]
pub async fn should_pause() -> Option<String> {
    let out = tokio::process::Command::new("/usr/bin/pmset").args(["-g", "batt"]).output().await.ok()?;
    // 第一行为 Now drawing from 'AC Power' 或 'Battery Power'
    String::from_utf8_lossy(&out.stdout).contains("'Battery Power'").then(|| "正在使用电池".into())
}

/// 系统目录中的程序，不受当前目录和 PATH 影响。
#[cfg(windows)]
pub fn system_tool(name: &str) -> PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    PathBuf::from(root).join("System32").join(name)
}

/// 允许同一网络的设备访问本机。
///
/// Windows 把新网卡归为“公用网络”，默认拦截入站 ping、共享和远程桌面（设计文档 8.2）。
/// 规则只适用于发往本机虚拟地址、来自该网段的连接。
#[cfg(windows)]
pub async fn firewall_allow(name: &str, ip: Ipv4Addr, prefix: u8) {
    firewall_remove(name).await;
    let mask = u32::MAX.checked_shl(32 - u32::from(prefix.min(32))).unwrap_or(0);
    let net = Ipv4Addr::from(u32::from(ip) & mask);
    let args = [
        "advfirewall".into(),
        "firewall".into(),
        "add".into(),
        "rule".into(),
        format!("name={name}"),
        "dir=in".into(),
        "action=allow".into(),
        format!("localip={ip}"),
        format!("remoteip={net}/{prefix}"),
    ];
    match tokio::process::Command::new(system_tool("netsh.exe")).args(args).output().await {
        Ok(o) if o.status.success() => {}
        Ok(_) => tracing::warn!("未能添加 Windows 防火墙规则，其他设备可能无法访问本机"),
        Err(e) => tracing::warn!("未能添加 Windows 防火墙规则：{e}"),
    }
}

#[cfg(windows)]
pub async fn firewall_remove(name: &str) {
    let args = ["advfirewall", "firewall", "delete", "rule", &format!("name={name}")];
    let _ = tokio::process::Command::new(system_tool("netsh.exe")).args(args).output().await;
}

/// Linux 发行版通常没有按网卡区分的默认规则；macOS 的防火墙按程序而不按网卡放行，默认关闭。
/// 都不改动用户的防火墙。
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub async fn firewall_allow(_name: &str, _ip: Ipv4Addr, _prefix: u8) {}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub async fn firewall_remove(_name: &str) {}

/// 让系统把 `domain` 下的查询交给 `server`（设计文档 8.3）。返回是否成功。
///
/// `domain` 由 [`ofl_net::dns::label`] 生成，只含字母、数字、连字符和点。
#[cfg(windows)]
pub async fn dns_configure(nic: &str, domain: &str, server: std::net::IpAddr) -> bool {
    let comment = format!("OpenFarLink {nic}");
    let script = format!(
        "Get-DnsClientNrptRule | Where-Object Comment -eq '{comment}' | Remove-DnsClientNrptRule -Force; \
         Add-DnsClientNrptRule -Namespace '.{domain}','{domain}' -NameServers '{server}' -Comment '{comment}'; \
         Clear-DnsClientCache"
    );
    powershell(&script).await
}

/// 删除本程序添加的全部解析规则，`nic` 为 `None` 时用于启动和卸载时清理。
#[cfg(windows)]
pub async fn dns_remove(nic: Option<&str>) {
    let filter = match nic {
        Some(nic) => format!("Comment -eq 'OpenFarLink {nic}'"),
        None => "{ $_.Comment -like 'OpenFarLink *' }".into(),
    };
    powershell(&format!("Get-DnsClientNrptRule | Where-Object {filter} | Remove-DnsClientNrptRule -Force"))
        .await;
}

#[cfg(windows)]
async fn powershell(script: &str) -> bool {
    let tool = system_tool(r"WindowsPowerShell\v1.0\powershell.exe");
    let args = ["-NoProfile", "-NonInteractive", "-Command", script];
    match tokio::process::Command::new(tool).args(args).output().await {
        Ok(o) if o.status.success() && o.stderr.is_empty() => true,
        Ok(o) => {
            tracing::debug!("PowerShell 出错：{}", String::from_utf8_lossy(&o.stderr).trim());
            false
        }
        Err(e) => {
            tracing::debug!("无法运行 PowerShell：{e}");
            false
        }
    }
}

/// Linux 通过 systemd-resolved 按网卡设置，网卡删除后自动失效。
#[cfg(target_os = "linux")]
pub async fn dns_configure(nic: &str, domain: &str, server: std::net::IpAddr) -> bool {
    let run = |args: Vec<String>| async move {
        tokio::process::Command::new("resolvectl").args(args).output().await.is_ok_and(|o| o.status.success())
    };
    run(vec!["dns".into(), nic.into(), server.to_string()]).await
        && run(vec!["domain".into(), nic.into(), format!("~{domain}")]).await
}

#[cfg(target_os = "linux")]
pub async fn dns_remove(_nic: Option<&str>) {}

/// macOS 把 `/etc/resolver/<域名>` 中列出的服务器用于该域名。文件不随网卡删除，须自行清理，
/// 首行的注释用来认出本程序写的文件。`dig` 和 `nslookup` 不读这些文件，验证时用
/// `dscacheutil -q host -a name <名字>` 或 `ping`。
#[cfg(target_os = "macos")]
const RESOLVER: &str = "/etc/resolver";

#[cfg(target_os = "macos")]
pub async fn dns_configure(nic: &str, domain: &str, server: std::net::IpAddr) -> bool {
    // 域名改变时，先删除同一网卡的旧文件
    dns_remove(Some(nic)).await;
    let dir = std::path::Path::new(RESOLVER);
    let text = format!("# OpenFarLink {nic}\nnameserver {server}\n");
    match std::fs::create_dir_all(dir).and_then(|_| std::fs::write(dir.join(domain), text)) {
        Ok(()) => true,
        Err(e) => {
            tracing::debug!("无法写入 {RESOLVER}/{domain}：{e}");
            false
        }
    }
}

#[cfg(target_os = "macos")]
pub async fn dns_remove(nic: Option<&str>) {
    let marker = match nic {
        Some(nic) => format!("# OpenFarLink {nic}\n"),
        None => "# OpenFarLink ".into(),
    };
    let Ok(entries) = std::fs::read_dir(RESOLVER) else { return };
    for path in entries.flatten().map(|e| e.path()) {
        if std::fs::read_to_string(&path).is_ok_and(|t| t.starts_with(&marker)) {
            let _ = std::fs::remove_file(&path);
        }
    }
}

/// 添加经虚拟网卡到达 `subnet` 的路由。返回是否成功。
#[cfg(windows)]
pub async fn route_add(nic: &str, subnet: ofl_identity::Subnet) -> bool {
    let args =
        ["interface", "ipv4", "add", "route", &format!("prefix={subnet}"), &format!("interface={nic}")];
    let ok = tokio::process::Command::new(system_tool("netsh.exe"))
        .args(args)
        .args(["store=active"])
        .output()
        .await;
    // 已存在时也视为成功
    ok.is_ok_and(|o| o.status.success() || String::from_utf8_lossy(&o.stdout).contains("exists"))
}

#[cfg(windows)]
pub async fn route_remove(nic: &str, subnet: ofl_identity::Subnet) {
    let args =
        ["interface", "ipv4", "delete", "route", &format!("prefix={subnet}"), &format!("interface={nic}")];
    let _ = tokio::process::Command::new(system_tool("netsh.exe")).args(args).output().await;
}

/// 本机作为网段发布者时的转发和源地址转换。空列表表示撤销。
#[cfg(windows)]
pub async fn router(rules: &[crate::routes::Nat]) -> Result<(), String> {
    if rules.is_empty() {
        Ok(())
    } else {
        Err("Windows 暂不支持发布网段，请在 Linux 设备上发布".into())
    }
}

#[cfg(target_os = "macos")]
pub async fn router(rules: &[crate::routes::Nat]) -> Result<(), String> {
    if rules.is_empty() {
        Ok(())
    } else {
        Err("macOS 暂不支持发布网段，请在 Linux 设备上发布".into())
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn command(program: &str, args: &[&str], input: Option<&str>) -> Result<(), String> {
    use tokio::io::AsyncWriteExt;
    let mut cmd = tokio::process::Command::new(program);
    cmd.args(args).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::null());
    cmd.stderr(std::process::Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| format!("无法运行 {program}：{e}"))?;
    if let (Some(text), Some(mut stdin)) = (input, child.stdin.take()) {
        let _ = stdin.write_all(text.as_bytes()).await;
    }
    let out = child.wait_with_output().await.map_err(|e| e.to_string())?;
    match out.status.success() {
        true => Ok(()),
        false => Err(format!("{program} 出错：{}", String::from_utf8_lossy(&out.stderr).trim())),
    }
}

#[cfg(target_os = "linux")]
pub async fn route_add(nic: &str, subnet: ofl_identity::Subnet) -> bool {
    command("ip", &["route", "replace", &subnet.to_string(), "dev", nic], None).await.is_ok()
}

#[cfg(target_os = "linux")]
pub async fn route_remove(nic: &str, subnet: ofl_identity::Subnet) {
    let _ = command("ip", &["route", "del", &subnet.to_string(), "dev", nic], None).await;
}

/// `route add` 在路由已存在时失败，此时改用 `route change`，与 Linux 的 `ip route replace` 一致。
#[cfg(target_os = "macos")]
pub async fn route_add(nic: &str, subnet: ofl_identity::Subnet) -> bool {
    let net = subnet.to_string();
    for action in ["add", "change"] {
        if command("/sbin/route", &["-n", action, "-net", &net, "-interface", nic], None).await.is_ok() {
            return true;
        }
    }
    false
}

#[cfg(target_os = "macos")]
pub async fn route_remove(nic: &str, subnet: ofl_identity::Subnet) {
    let net = subnet.to_string();
    let _ = command("/sbin/route", &["-n", "delete", "-net", &net, "-interface", nic], None).await;
}

/// 优先使用 nftables，规则放在独立的表中，撤销时整表删除；没有 nft 时使用 iptables 的独立链。
#[cfg(target_os = "linux")]
pub async fn router(rules: &[crate::routes::Nat]) -> Result<(), String> {
    let nft = command("nft", &["list", "tables"], None).await.is_ok();
    if nft {
        let _ = command("nft", &["delete", "table", "ip", "openfarlink"], None).await;
    } else {
        let _ = command("iptables", &["-t", "nat", "-F", "OPENFARLINK"], None).await;
        let _ = command("iptables", &["-F", "OPENFARLINK"], None).await;
    }
    if rules.is_empty() {
        return Ok(());
    }
    std::fs::write("/proc/sys/net/ipv4/ip_forward", "1").map_err(|e| format!("无法开启 IP 转发：{e}"))?;
    if nft {
        let mut nat = String::new();
        let mut forward = String::new();
        for r in rules {
            nat += &format!("    ip saddr {} ip daddr {} masquerade\n", r.from, r.to);
            forward += &format!("    ip saddr {} ip daddr {} accept\n", r.from, r.to);
            forward +=
                &format!("    ip saddr {} ip daddr {} ct state established,related accept\n", r.to, r.from);
        }
        let script = format!(
            "table ip openfarlink {{\n  chain post {{\n    type nat hook postrouting priority srcnat; policy accept;\n\
             {nat}  }}\n  chain forward {{\n    type filter hook forward priority filter; policy accept;\n\
             {forward}  }}\n}}\n"
        );
        return command("nft", &["-f", "-"], Some(&script)).await;
    }
    for (table, hook) in [("nat", "POSTROUTING"), ("filter", "FORWARD")] {
        let _ = command("iptables", &["-t", table, "-N", "OPENFARLINK"], None).await;
        if command("iptables", &["-t", table, "-C", hook, "-j", "OPENFARLINK"], None).await.is_err() {
            command("iptables", &["-t", table, "-I", hook, "-j", "OPENFARLINK"], None).await?;
        }
    }
    for r in rules {
        let (from, to) = (r.from.to_string(), r.to.to_string());
        let nat = ["-t", "nat", "-A", "OPENFARLINK", "-s", &from, "-d", &to, "-j", "MASQUERADE"];
        command("iptables", &nat, None).await?;
        command("iptables", &["-A", "OPENFARLINK", "-s", &from, "-d", &to, "-j", "ACCEPT"], None).await?;
        let back = [
            "-A",
            "OPENFARLINK",
            "-s",
            &to,
            "-d",
            &from,
            "-m",
            "conntrack",
            "--ctstate",
            "ESTABLISHED,RELATED",
            "-j",
            "ACCEPT",
        ];
        command("iptables", &back, None).await?;
    }
    Ok(())
}
