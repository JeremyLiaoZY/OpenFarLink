//! 本机所在的局域网，以及可以经虚拟网卡访问的网段。

use std::net::Ipv4Addr;

use ofl_identity::Subnet;

/// 是否为私有地址或运营商级 NAT 地址。管理员可以批准任意网段，但成员的公网流量不应因此改道。
pub fn is_private(s: &Subnet) -> bool {
    let ranges = [([10, 0], 8), ([172, 16], 12), ([192, 168], 16), ([100, 64], 10)];
    ranges.iter().any(|&([a, b], prefix)| {
        let range = Subnet { ip: Ipv4Addr::new(a, b, 0, 0).into(), prefix };
        prefix <= s.prefix && range.contains(s.ip.into())
    })
}

/// 本机所在的 IPv4 网段，不含回环网卡和 `skip` 排除的网卡。
pub fn local_subnets(skip: impl Fn(&if_addrs::Interface) -> bool) -> Vec<Subnet> {
    let list = if_addrs::get_if_addrs().unwrap_or_default();
    list.iter()
        .filter(|i| !i.is_loopback() && !skip(i))
        .filter_map(|i| match &i.addr {
            if_addrs::IfAddr::V4(a) => {
                let mask = u32::from(a.netmask);
                Some(Subnet { ip: u32::from(a.ip) & mask, prefix: mask.count_ones() })
            }
            if_addrs::IfAddr::V6(_) => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_private_subnets() {
        for s in ["10.0.0.0/8", "172.16.5.0/24", "192.168.1.1/32", "100.64.0.0/10"] {
            assert!(is_private(&s.parse().unwrap()), "{s}");
        }
        for s in ["8.8.8.8/32", "172.32.0.0/16", "172.0.0.0/8", "0.0.0.0/1", "100.0.0.0/8"] {
            assert!(!is_private(&s.parse().unwrap()), "{s}");
        }
    }
}
