//! NAT 行为判断与打洞状态机（设计文档 6.5、6.6）。
//!
//! 不直接读写网络和时钟：调用方传入事件和当前时间，执行返回的动作。

mod puncher;

use std::net::{IpAddr, SocketAddr};

pub use ofl_proto::message::NatBehavior;
pub use puncher::{Action, Path, Puncher, Role, Side, Status};

/// 根据同一套接字在不同目标处看到的外部地址判断 NAT 行为。
///
/// 只有一个观测结果时无法判断。目标只有端口不同时，`Stable` 只是暂定结论。
pub fn classify(observed: &[SocketAddr]) -> NatBehavior {
    match observed {
        [] | [_] => NatBehavior::Unknown,
        [first, rest @ ..] if rest.iter().all(|a| a == first) => NatBehavior::Stable,
        _ => NatBehavior::Varying,
    }
}

/// 是否为可能经公网到达的地址。
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let cgnat = ip.octets()[0] == 100 && ip.octets()[1] & 0xc0 == 64;
            !(ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_unspecified() || cgnat)
        }
        IpAddr::V6(ip) => ip.segments()[0] & 0xe000 == 0x2000,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classification() {
        let a: SocketAddr = "1.1.1.1:1000".parse().unwrap();
        let b: SocketAddr = "1.1.1.1:1001".parse().unwrap();
        assert_eq!(classify(&[a]), NatBehavior::Unknown);
        assert_eq!(classify(&[a, a]), NatBehavior::Stable);
        assert_eq!(classify(&[a, b]), NatBehavior::Varying);
    }

    #[test]
    fn public_addresses() {
        for ip in ["10.0.0.1", "192.168.1.1", "100.64.0.1", "127.0.0.1", "169.254.1.1", "fe80::1", "fd00::1"]
        {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["8.8.8.8", "100.128.0.1", "2400:3200::1"] {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
    }
}
