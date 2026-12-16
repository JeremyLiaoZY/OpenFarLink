//! 虚拟网卡应有的地址和路由，以及包所属网络的判断。
//!
//! 安卓只允许一张虚拟网卡，因此所有网络合用一张，按目标地址区分网络。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ofl_identity::{PublicKey, Standing, Subnet};
use ofl_node::Node;
use serde::Serialize;

/// 一个网络中与虚拟网卡有关的内容。
#[derive(Debug, Clone)]
struct Net {
    id: PublicKey,
    created: u64,
    name: String,
    range: Subnet,
    ipv4: Option<Ipv4Addr>,
    ipv6: Ipv6Addr,
    /// 其他成员共享的局域网。
    subnets: Vec<Subnet>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Cidr {
    pub ip: IpAddr,
    pub prefix: u8,
}

impl Cidr {
    fn v4(s: Subnet) -> Self {
        Self { ip: Ipv4Addr::from(s.ip).into(), prefix: s.prefix as u8 }
    }

    fn contains(&self, ip: IpAddr) -> bool {
        match (self.ip, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                Subnet { ip: net.into(), prefix: self.prefix.into() }.contains(ip)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = u128::MAX.checked_shl(128 - u32::from(self.prefix)).unwrap_or(0);
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

/// 交给系统的配置。内容不变时不需要重建虚拟网卡。
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Plan {
    /// 本机在各网络中的虚拟地址。为空时不建立虚拟网卡。
    pub addresses: Vec<IpAddr>,
    pub routes: Vec<Cidr>,
    pub mtu: u16,
    /// 需要用户留意的事项。
    #[serde(skip)]
    pub notices: Vec<String>,
    /// 路由所属的网络，与 `routes` 一一对应，虚拟网段在前。
    #[serde(skip)]
    owners: Vec<PublicKey>,
    /// 本机的虚拟地址所属的网络，与 `addresses` 一一对应。
    #[serde(skip)]
    homes: Vec<PublicKey>,
}

/// 是否为私有地址或运营商级 NAT 地址。管理员可以批准任意网段，但手机的公网流量不应因此改道。
fn is_private(s: &Subnet) -> bool {
    let ranges = [([10, 0], 8), ([172, 16], 12), ([192, 168], 16), ([100, 64], 10)];
    ranges.iter().any(|&([a, b], prefix)| {
        let range = Subnet { ip: Ipv4Addr::new(a, b, 0, 0).into(), prefix };
        prefix <= s.prefix && range.contains(s.ip.into())
    })
}

impl Plan {
    pub fn of(node: &Node) -> Self {
        let me = node.id();
        let nets = node.networks().each(|id, n| {
            let m = n.view.members.get(&me).filter(|_| n.view.standing(&me) == Standing::Member)?;
            let g = n.view.genesis.as_ref()?;
            let others = n.view.members.values().filter(|m| m.device != me);
            Some(Net {
                id: *id,
                created: g.created,
                name: g.name.clone(),
                range: Subnet { ip: g.ipv4, prefix: g.prefix },
                ipv4: m.ipv4.filter(|_| !m.ipv4_conflict),
                ipv6: m.ipv6,
                subnets: others.flat_map(|m| m.active_subnets.iter().copied()).collect(),
            })
        });
        let nets: Vec<_> = nets.into_iter().flatten().collect();
        let own: Vec<IpAddr> = nets.iter().filter_map(|n| n.ipv4).map(IpAddr::V4).collect();
        Self::build(nets, &local_subnets(&own))
    }

    fn build(mut nets: Vec<Net>, local: &[Subnet]) -> Self {
        nets.sort_by_key(|n| (n.created, n.id));
        let mut plan = Self { mtu: ofl_net::MTU, ..Self::default() };
        let mut used: Vec<Subnet> = Vec::new();
        for n in &nets {
            plan.add_address(n.ipv6.into(), n.id);
            plan.add_route(Cidr { ip: prefix64(n.ipv6).into(), prefix: 64 }, n.id);
            let Some(ip) = n.ipv4 else { continue };
            if local.iter().any(|l| l.overlaps(&n.range)) {
                plan.notices.push(format!(
                    "网络“{}”的网段 {} 与手机所在局域网重叠，只能使用 IPv6 地址访问",
                    n.name, n.range
                ));
            } else if used.iter().any(|u| u.overlaps(&n.range)) {
                plan.notices.push(format!(
                    "网络“{}”的网段 {} 与另一个网络重叠，只能使用 IPv6 地址访问",
                    n.name, n.range
                ));
            } else {
                used.push(n.range);
                plan.add_address(ip.into(), n.id);
                plan.add_route(Cidr::v4(n.range), n.id);
            }
        }
        for n in &nets {
            for s in &n.subnets {
                if !is_private(s) {
                    plan.notices.push(format!("其他成员共享的网段 {s} 不是私有地址，未添加路由"));
                } else if local.iter().any(|l| l.overlaps(s)) {
                    plan.notices.push(format!("其他成员共享的网段 {s} 与手机所在局域网重叠，未添加路由"));
                } else if used.iter().any(|u| u.overlaps(s)) {
                    plan.notices.push(format!("网络“{}”中共享的网段 {s} 与其他网段重叠，未生效", n.name));
                } else {
                    used.push(*s);
                    plan.add_route(Cidr::v4(*s), n.id);
                }
            }
        }
        plan
    }

    fn add_address(&mut self, ip: IpAddr, network: PublicKey) {
        self.addresses.push(ip);
        self.homes.push(network);
    }

    fn add_route(&mut self, route: Cidr, network: PublicKey) {
        self.routes.push(route);
        self.owners.push(network);
    }

    /// 发往该地址的包属于哪个网络。
    pub fn network_of(&self, to: IpAddr) -> Option<PublicKey> {
        let i = self.routes.iter().position(|r| r.contains(to))?;
        Some(self.owners[i])
    }

    /// 本机在该网络中的 IPv4 地址。
    pub fn home_v4(&self, network: &PublicKey) -> Option<Ipv4Addr> {
        self.addresses.iter().zip(&self.homes).find_map(|(ip, id)| match ip {
            IpAddr::V4(ip) if id == network => Some(*ip),
            _ => None,
        })
    }

    /// 源地址是否为本机在该网络中的地址。不是时，对方会当作伪造的包丢弃。
    pub fn is_home(&self, from: IpAddr, network: &PublicKey) -> bool {
        self.addresses.iter().zip(&self.homes).any(|(ip, id)| *ip == from && id == network)
    }
}

fn prefix64(ip: Ipv6Addr) -> Ipv6Addr {
    (u128::from(ip) & !u128::from(u64::MAX)).into()
}

/// 手机当前所在的局域网，不含自己的虚拟网卡。
fn local_subnets(own: &[IpAddr]) -> Vec<Subnet> {
    let list = if_addrs::get_if_addrs().unwrap_or_default().into_iter();
    list.filter(|i| !i.is_loopback() && !i.is_link_local() && !own.contains(&i.ip()))
        .filter_map(|i| match i.addr {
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

    fn key(n: u8) -> PublicKey {
        PublicKey::from_slice(&[n; 32]).unwrap()
    }

    fn net(n: u8, range: &str, subnets: &[&str]) -> Net {
        let range: Subnet = range.parse().unwrap();
        Net {
            id: key(n),
            created: n.into(),
            name: format!("net{n}"),
            range,
            ipv4: Some(Ipv4Addr::from(range.ip + 2)),
            ipv6: Ipv6Addr::new(0xfdaa, n.into(), 0, 0, 0, 0, 0, 2),
            subnets: subnets.iter().map(|s| s.parse().unwrap()).collect(),
        }
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn networks_share_one_interface() {
        let nets = vec![net(2, "10.2.2.0/24", &["192.168.5.0/24"]), net(1, "10.1.1.0/24", &[])];
        let p = Plan::build(nets, &["192.168.1.0/24".parse().unwrap()]);
        assert!(p.notices.is_empty());
        assert_eq!(p.network_of(ip("10.1.1.9")), Some(key(1)));
        assert_eq!(p.network_of(ip("10.2.2.9")), Some(key(2)));
        assert_eq!(p.network_of(ip("192.168.5.7")), Some(key(2)));
        assert_eq!(p.network_of(ip("fdaa:1::9")), Some(key(1)));
        assert_eq!(p.network_of(ip("fdaa:2::9")), Some(key(2)));
        assert_eq!(p.network_of(ip("8.8.8.8")), None);
        assert!(p.is_home(ip("10.2.2.2"), &key(2)) && !p.is_home(ip("10.1.1.2"), &key(2)));
    }

    #[test]
    fn overlaps_are_skipped() {
        // 第二个网络与第一个重叠，第三个与手机所在的局域网重叠，都只保留 IPv6
        let nets = vec![
            net(1, "10.1.1.0/24", &["192.168.1.0/24", "8.8.8.0/24", "10.1.0.0/16"]),
            net(2, "10.1.1.0/24", &[]),
            net(3, "192.168.1.0/24", &[]),
        ];
        let p = Plan::build(nets, &["192.168.1.0/24".parse().unwrap()]);
        let v4: Vec<_> = p.routes.iter().filter(|r| r.ip.is_ipv4()).map(|r| r.ip).collect();
        assert_eq!(v4, [ip("10.1.1.0")]);
        assert_eq!(p.addresses.iter().filter(|a| a.is_ipv6()).count(), 3);
        assert_eq!(p.notices.len(), 5);
        assert_eq!(p.network_of(ip("10.1.1.2")), Some(key(1)));
    }

    /// 交给系统的内容相同时不应重建虚拟网卡，顺序也须稳定。
    #[test]
    fn plan_is_stable() {
        let (a, b) = (net(1, "10.1.1.0/24", &[]), net(2, "10.2.2.0/24", &[]));
        assert_eq!(Plan::build(vec![a.clone(), b.clone()], &[]), Plan::build(vec![b, a], &[]));
        assert!(Plan::build(Vec::new(), &[]).addresses.is_empty());
    }
}
