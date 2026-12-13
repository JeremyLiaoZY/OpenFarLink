//! 广播和组播转发（设计文档 8.6）：网络策略开启后，把本机发出的局域网发现类报文复制给
//! 同一网络中所有已连接的成员，用于局域网游戏、mDNS 和 SSDP。默认关闭。

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Mutex,
    time::Instant,
};

use ofl_identity::View;

use crate::acl::Packet;

const UDP: u8 = 17;
const MDNS: u16 = 5353;
const SSDP: u16 = 1900;
const MDNS_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const SSDP_V4: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);
const MDNS_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb);
const SSDP_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xc);
/// 每个网络每秒最多转发的报文数，防止广播风暴占满连接。
const PER_SECOND: u32 = 200;

/// 目标是否为广播或组播地址。
pub fn is_group(view: &View, ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_multicast()
                || v4.is_broadcast()
                || view.genesis.as_ref().is_some_and(|g| {
                    let host = u32::MAX.checked_shr(g.prefix.min(32)).unwrap_or(0);
                    host != 0 && u32::from(v4) == g.ipv4 | host
                })
        }
        IpAddr::V6(v6) => v6.is_multicast(),
    }
}

/// 网络策略是否允许转发该报文：mDNS、SSDP，以及策略中列出端口的 UDP 广播和组播。
pub fn eligible(view: &View, p: &Packet) -> bool {
    let policy = &view.policy;
    if !policy.broadcast || p.protocol != UDP || !is_group(view, p.dst) {
        return false;
    }
    let Some((_, port)) = p.ports else { return false };
    let known = match p.dst {
        IpAddr::V4(ip) => (ip == MDNS_V4 && port == MDNS) || (ip == SSDP_V4 && port == SSDP),
        IpAddr::V6(ip) => (ip == MDNS_V6 && port == MDNS) || (ip == SSDP_V6 && port == SSDP),
    };
    known || policy.broadcast_ports.contains(&u32::from(port))
}

/// 简单的每秒计数限速。
#[derive(Default)]
pub struct Limiter {
    window: Mutex<Option<(Instant, u32)>>,
}

impl Limiter {
    pub fn allow(&self) -> bool {
        let mut w = self.window.lock().unwrap();
        let now = Instant::now();
        match &mut *w {
            Some((start, n)) if now.duration_since(*start).as_secs() < 1 => {
                *n += 1;
                *n <= PER_SECOND
            }
            _ => {
                *w = Some((now, 1));
                true
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use ofl_identity::record::{Genesis, Policy};

    use super::*;

    fn udp(dst: [u8; 4], port: u16) -> Packet {
        Packet {
            protocol: UDP,
            src: IpAddr::from([10, 60, 0, 2]),
            dst: IpAddr::from(dst),
            ports: Some((40000, port)),
            icmp_error: false,
            fragment: false,
        }
    }

    #[test]
    fn selects_discovery_traffic() {
        let mut view = View::default();
        view.genesis =
            Some(Genesis { ipv4: u32::from(Ipv4Addr::new(10, 60, 0, 0)), prefix: 16, ..Default::default() });
        assert!(!eligible(&view, &udp([224, 0, 0, 251], MDNS)), "默认关闭");
        view.policy = Policy { broadcast: true, broadcast_ports: vec![27015], ..Default::default() };
        assert!(eligible(&view, &udp([224, 0, 0, 251], MDNS)));
        assert!(eligible(&view, &udp([239, 255, 255, 250], SSDP)));
        assert!(eligible(&view, &udp([10, 60, 255, 255], 27015)));
        assert!(eligible(&view, &udp([255, 255, 255, 255], 27015)));
        assert!(!eligible(&view, &udp([10, 60, 255, 255], 27016)), "未列出的端口");
        assert!(!eligible(&view, &udp([10, 60, 1, 255], 27015)), "不是广播地址");
        assert!(!eligible(&view, &udp([224, 0, 0, 252], MDNS)), "其他组播地址");
        let mut tcp = udp([224, 0, 0, 251], MDNS);
        tcp.protocol = 6;
        assert!(!eligible(&view, &tcp));
    }

    #[test]
    fn limits_rate() {
        let l = Limiter::default();
        assert_eq!((0..PER_SECOND + 50).filter(|_| l.allow()).count(), PER_SECOND as usize);
    }
}
