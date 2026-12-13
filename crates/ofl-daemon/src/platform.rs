//! 操作系统相关的部分：目录、权限、防火墙。

use std::{net::Ipv4Addr, path::PathBuf};

/// 系统服务使用的状态目录。
pub fn state_dir() -> PathBuf {
    if cfg!(windows) {
        let base = std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into());
        PathBuf::from(base).join("OpenFarLink")
    } else {
        "/var/lib/openfarlink".into()
    }
}

pub fn host_name() -> String {
    let name = match cfg!(windows) {
        true => std::env::var("COMPUTERNAME").ok(),
        false => std::fs::read_to_string("/proc/sys/kernel/hostname").ok(),
    };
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

#[cfg(not(windows))]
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

/// Linux 发行版通常没有按网卡区分的默认规则，不改动用户的防火墙。
#[cfg(not(windows))]
pub async fn firewall_allow(_name: &str, _ip: Ipv4Addr, _prefix: u8) {}

#[cfg(not(windows))]
pub async fn firewall_remove(_name: &str) {}
