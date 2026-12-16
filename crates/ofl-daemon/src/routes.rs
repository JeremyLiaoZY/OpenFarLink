//! 子网路由（设计文档 8.5）：为其他成员发布的网段添加经虚拟网卡的路由；本机发布网段时，
//! 开启转发并做源地址转换，无需改动家中路由器。

use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
};

use ofl_identity::{PublicKey, Standing, Subnet};
use ofl_node::Node;

use crate::platform;

/// 一条经虚拟网卡的路由。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Route {
    pub nic: String,
    pub subnet: Subnet,
}

/// 本机作为发布者时的转换规则：来自虚拟网段、去往发布网段的连接。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Nat {
    pub from: Subnet,
    pub to: Subnet,
}

#[derive(Default)]
pub struct Routes {
    routes: BTreeSet<Route>,
    nat: BTreeSet<Nat>,
    /// 未能添加的路由，稍后重试。
    pub failed: BTreeSet<Route>,
    /// 与本机局域网重叠而未添加的网段。
    pub skipped: Vec<Subnet>,
    /// 不是私有地址而未添加的网段。
    pub public: Vec<Subnet>,
    pub router_error: Option<String>,
}

/// 应有的路由和转换规则。
#[derive(Default)]
struct Wanted {
    routes: BTreeSet<Route>,
    nat: BTreeSet<Nat>,
    skipped: Vec<Subnet>,
    public: Vec<Subnet>,
}

/// 修改系统设置的操作，测试时替换。
trait System {
    async fn route_add(&self, r: &Route) -> bool;
    async fn route_remove(&self, r: &Route);
    async fn router(&self, rules: &[Nat]) -> Result<(), String>;
}

struct Platform;

impl System for Platform {
    async fn route_add(&self, r: &Route) -> bool {
        platform::route_add(&r.nic, r.subnet).await
    }

    async fn route_remove(&self, r: &Route) {
        platform::route_remove(&r.nic, r.subnet).await;
    }

    async fn router(&self, rules: &[Nat]) -> Result<(), String> {
        platform::router(rules).await
    }
}

/// 是否为私有地址或运营商级 NAT 地址。管理员可以批准任意网段，但成员的公网流量不应因此改道。
fn is_private(s: &Subnet) -> bool {
    let ranges = [([10, 0], 8), ([172, 16], 12), ([192, 168], 16), ([100, 64], 10)];
    ranges.iter().any(|&([a, b], prefix)| {
        let range = Subnet { ip: Ipv4Addr::new(a, b, 0, 0).into(), prefix };
        prefix <= s.prefix && range.contains(s.ip.into())
    })
}

/// 本机所在的 IPv4 网段，排除本程序的虚拟网卡。
///
/// `own` 为本程序持有的虚拟网卡名。只排除这些，不按名字前缀判断：macOS 上其他 VPN 和
/// iCloud 专用代理也使用 utun，用户可能正需要经它们访问某些网段。
pub fn local_subnets<'a>(own: impl IntoIterator<Item = &'a String>) -> Vec<Subnet> {
    let own: BTreeSet<_> = own.into_iter().collect();
    let list = if_addrs::get_if_addrs().unwrap_or_default();
    list.iter()
        .filter(|i| !own.contains(&i.name) && !i.is_loopback())
        .filter_map(|i| match &i.addr {
            if_addrs::IfAddr::V4(a) => {
                let prefix = u32::from(a.netmask).count_ones();
                let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
                Some(Subnet { ip: u32::from(a.ip) & mask, prefix })
            }
            _ => None,
        })
        .collect()
}

impl Routes {
    /// 使系统的路由和转换规则与各网络中已生效的网段一致。`nics` 为网络到网卡名。
    pub async fn apply(&mut self, node: &Node, nics: &BTreeMap<PublicKey, String>) {
        let me = node.id();
        let local = local_subnets(nics.values());
        let settings = node.settings();
        let mut wanted = Wanted::default();
        let per_network = node.networks().each(|id, n| {
            let v = &n.view;
            let nic = nics.get(id)?;
            if v.standing(&me) != Standing::Member {
                return None;
            }
            let range = v.genesis.as_ref().map(|g| Subnet { ip: g.ipv4, prefix: g.prefix });
            let theirs: Vec<_> = v
                .members
                .values()
                .filter(|m| m.device != me)
                .flat_map(|m| m.active_subnets.clone())
                .collect();
            // 只转发本机愿意共享的网段
            let mine = v.members.get(&me).map_or_else(Vec::new, |m| {
                let offered = settings.offered_subnets(id, &m.subnets);
                m.active_subnets.iter().filter(|s| offered.contains(s)).copied().collect()
            });
            Some((nic.clone(), range, theirs, mine))
        });
        for (nic, range, theirs, mine) in per_network.into_iter().flatten() {
            for subnet in theirs {
                // 覆盖本机所在局域网会使本地访问走进隧道
                if !is_private(&subnet) {
                    wanted.public.push(subnet);
                } else if local.iter().any(|l| l.overlaps(&subnet)) {
                    wanted.skipped.push(subnet);
                } else {
                    wanted.routes.insert(Route { nic: nic.clone(), subnet });
                }
            }
            if let Some(from) = range {
                wanted.nat.extend(mine.into_iter().map(|to| Nat { from, to }));
            }
        }
        self.sync(wanted, &Platform).await;
    }

    /// 只记录成功的部分，失败的在下次检查时重试。同样的失败只写一次日志。
    async fn sync(&mut self, wanted: Wanted, system: &impl System) {
        let Wanted { routes, nat, skipped, public } = wanted;
        for r in self.routes.difference(&routes) {
            system.route_remove(r).await;
        }
        let mut added: BTreeSet<_> = self.routes.intersection(&routes).cloned().collect();
        let mut failed = BTreeSet::new();
        for r in routes.difference(&self.routes) {
            if system.route_add(r).await {
                tracing::info!("已添加路由 {} → {}", r.subnet, r.nic);
                added.insert(r.clone());
            } else {
                if !self.failed.contains(r) {
                    tracing::warn!("未能添加路由 {} → {}，稍后重试", r.subnet, r.nic);
                }
                failed.insert(r.clone());
            }
        }
        if nat != self.nat || self.router_error.is_some() {
            let error = system.router(&nat.iter().copied().collect::<Vec<_>>()).await.err();
            match &error {
                Some(e) if self.router_error != error => {
                    tracing::warn!("未能为其他成员转发到本机网段：{e}");
                }
                None if !nat.is_empty() => tracing::info!("正在为其他成员转发到本机网段"),
                _ => {}
            }
            self.router_error = error;
        }
        if skipped != self.skipped {
            for s in &skipped {
                tracing::warn!("其他成员发布的网段 {s} 与本机所在局域网重叠，未添加路由");
            }
        }
        if public != self.public {
            for s in &public {
                tracing::warn!("其他成员发布的网段 {s} 不是私有地址，未添加路由");
            }
        }
        *self = Self { routes: added, nat, failed, skipped, public, router_error: self.router_error.take() };
    }

    /// 虚拟网卡已移除，系统随之删除了它的路由。以同名重建后需要重新添加。
    pub fn forget(&mut self, nic: &str) {
        self.routes.retain(|r| r.nic != nic);
    }

    /// 是否设置了转换规则。
    pub fn routing(&self) -> bool {
        !self.nat.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};

    use super::*;

    #[derive(Default)]
    struct Fake {
        broken: Cell<bool>,
        calls: RefCell<Vec<String>>,
    }

    impl System for Fake {
        async fn route_add(&self, r: &Route) -> bool {
            self.calls.borrow_mut().push(format!("+{}", r.subnet));
            !self.broken.get()
        }

        async fn route_remove(&self, r: &Route) {
            self.calls.borrow_mut().push(format!("-{}", r.subnet));
        }

        async fn router(&self, rules: &[Nat]) -> Result<(), String> {
            self.calls.borrow_mut().push(format!("nat {}", rules.len()));
            if self.broken.get() { Err("失败".into()) } else { Ok(()) }
        }
    }

    fn subnet(s: &str) -> Subnet {
        s.parse().unwrap()
    }

    fn wanted() -> Wanted {
        let lan = subnet("192.168.5.0/24");
        Wanted {
            routes: BTreeSet::from([Route { nic: "ofl-home".into(), subnet: lan }]),
            nat: BTreeSet::from([Nat { from: subnet("10.60.0.0/24"), to: subnet("192.168.1.0/24") }]),
            ..Wanted::default()
        }
    }

    #[tokio::test]
    async fn failures_are_retried_until_success() {
        let (mut r, system) = (Routes::default(), Fake::default());
        system.broken.set(true);
        for _ in 0..2 {
            r.sync(wanted(), &system).await;
            assert_eq!(system.calls.take(), ["+192.168.5.0/24", "nat 1"]);
            assert!(r.failed.len() == 1 && r.router_error.is_some());
        }
        system.broken.set(false);
        r.sync(wanted(), &system).await;
        assert_eq!(system.calls.take(), ["+192.168.5.0/24", "nat 1"]);
        assert!(r.failed.is_empty() && r.router_error.is_none() && r.routing());
        // 成功后不再重复
        r.sync(wanted(), &system).await;
        assert!(system.calls.take().is_empty());
        r.sync(Wanted::default(), &system).await;
        assert_eq!(system.calls.take(), ["-192.168.5.0/24", "nat 0"]);
    }

    /// 虚拟 IP 变化后，网卡以同名重建，原来的路由已随旧网卡消失。
    #[tokio::test]
    async fn routes_return_after_nic_is_recreated() {
        let (mut r, system) = (Routes::default(), Fake::default());
        r.sync(wanted(), &system).await;
        system.calls.take();
        r.forget("ofl-home");
        r.sync(wanted(), &system).await;
        assert_eq!(system.calls.take(), ["+192.168.5.0/24"]);
    }

    #[test]
    fn only_private_subnets() {
        for s in ["10.0.0.0/8", "172.16.5.0/24", "192.168.1.1/32", "100.64.0.0/10"] {
            assert!(is_private(&subnet(s)), "{s}");
        }
        for s in ["8.8.8.8/32", "172.32.0.0/16", "172.0.0.0/8", "0.0.0.0/1", "100.0.0.0/8"] {
            assert!(!is_private(&subnet(s)), "{s}");
        }
    }
}
