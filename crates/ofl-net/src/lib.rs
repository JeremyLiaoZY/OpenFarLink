//! 虚拟网卡的平台适配。Windows 使用 Wintun，Linux 使用内核 TUN，macOS 使用 utun，都需要管理员权限。
//! Android 的虚拟网卡由系统的 VPN 服务建立，这里只负责收发。

pub mod dns;

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

/// IPv6 要求的最小 MTU，封装后仍能通过常见链路（设计文档 7.3）。
pub const MTU: u16 = 1280;

pub struct VirtualNic {
    dev: tun_rs::AsyncDevice,
}

impl VirtualNic {
    /// IPv4 和 IPv6 至少指定一个，均为地址和前缀长度。
    ///
    /// `guid` 固定时，Windows 会沿用之前的网络配置，而不是每次当作新网络。
    /// macOS 的网卡只能叫 `utunN`，忽略 `name`，由系统分配编号，实际名字用 [`Self::name`] 取得。
    #[cfg(not(target_os = "android"))]
    pub fn create(
        name: &str,
        guid: [u8; 16],
        ipv4: Option<(Ipv4Addr, u8)>,
        ipv6: Option<(Ipv6Addr, u8)>,
    ) -> io::Result<Self> {
        let mut b = tun_rs::DeviceBuilder::new().mtu(MTU);
        #[cfg(not(target_os = "macos"))]
        {
            b = b.name(name);
        }
        #[cfg(target_os = "macos")]
        let _ = name;
        if let Some((ip, prefix)) = ipv4 {
            b = b.ipv4(ip, prefix, None);
        }
        if let Some((ip, prefix)) = ipv6 {
            b = b.ipv6(ip, prefix);
        }
        // 同一台机器可能有其他默认路由，较高的跃点数避免影响它们
        #[cfg(windows)]
        let b = b.metric(50).device_guid(u128::from_be_bytes(guid)).wintun_file(wintun_path()?);
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let _ = guid;
        Ok(Self { dev: b.build_async()? })
    }

    /// 使用系统已建立的虚拟网卡，结束后关闭 `fd`。须在 tokio 运行时中调用。
    #[cfg(target_os = "android")]
    pub fn from_fd(fd: std::os::fd::OwnedFd) -> io::Result<Self> {
        use std::os::fd::IntoRawFd;
        // SAFETY: `fd` 的所有权随调用移交，失败时也由对方关闭。VPN 服务建立的网卡没有附加包头
        #[allow(unsafe_code)]
        let dev = unsafe { tun_rs::AsyncDevice::from_fd(fd.into_raw_fd())? };
        Ok(Self { dev })
    }

    #[cfg(not(target_os = "android"))]
    pub fn name(&self) -> io::Result<String> {
        self.dev.name()
    }

    /// 读取一个 IP 包。
    pub async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.dev.recv(buf).await
    }

    pub async fn send(&self, packet: &[u8]) -> io::Result<()> {
        self.dev.send(packet).await.map(|_| ())
    }
}

/// wintun.dll 与程序放在同一目录。使用完整路径，不按系统的搜索顺序查找，避免加载到他处的同名文件。
#[cfg(windows)]
fn wintun_path() -> io::Result<String> {
    let path = std::env::current_exe()?.with_file_name("wintun.dll");
    if !path.exists() {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("找不到 {}", path.display())));
    }
    path.into_os_string().into_string().map_err(|_| io::Error::other("路径无效"))
}

/// 读取 IP 包的源地址和目标地址。格式不完整时返回 `None`。
pub fn addresses(packet: &[u8]) -> Option<(IpAddr, IpAddr)> {
    match packet.first()? >> 4 {
        4 => {
            let h: &[u8; 20] = packet.first_chunk()?;
            let ip = |i: usize| IpAddr::from(Ipv4Addr::new(h[i], h[i + 1], h[i + 2], h[i + 3]));
            Some((ip(12), ip(16)))
        }
        6 => {
            let h: &[u8; 40] = packet.first_chunk()?;
            let ip = |i: usize| IpAddr::from(Ipv6Addr::from(<[u8; 16]>::try_from(&h[i..i + 16]).unwrap()));
            Some((ip(8), ip(24)))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_addresses() {
        let mut v4 = [0u8; 20];
        v4[0] = 0x45;
        v4[12..20].copy_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
        assert_eq!(addresses(&v4), Some(([10, 0, 0, 1].into(), [10, 0, 0, 2].into())));
        assert_eq!(addresses(&v4[..19]), None);
        let mut v6 = [0u8; 40];
        v6[0] = 0x60;
        v6[23] = 1;
        v6[39] = 2;
        assert_eq!(addresses(&v6), Some(("::1".parse().unwrap(), "::2".parse().unwrap())));
        assert_eq!(addresses(&[]), None);
    }
}
