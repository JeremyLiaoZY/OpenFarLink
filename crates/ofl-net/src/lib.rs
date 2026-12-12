//! 虚拟网卡的平台适配。Windows 使用 Wintun，Linux 使用内核 TUN，都需要管理员权限。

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
    pub fn create(name: &str, addr: Ipv4Addr, prefix: u8) -> io::Result<Self> {
        let dev = tun_rs::DeviceBuilder::new().name(name).ipv4(addr, prefix, None).mtu(MTU).build_async()?;
        Ok(Self { dev })
    }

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
