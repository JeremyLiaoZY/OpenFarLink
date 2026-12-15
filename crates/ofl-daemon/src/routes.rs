//! 子网路由（设计文档 8.5）：为其他成员发布的网段添加经虚拟网卡的路由；本机发布网段时，
//! 开启转发并做源地址转换，无需改动家中路由器。

use std::collections::{BTreeMap, BTreeSet};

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
    /// 与本机局域网重叠而未添加的网段。
    pub skipped: Vec<Subnet>,
    pub router_error: Option<String>,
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
        let mut routes = BTreeSet::new();
        let mut nat = BTreeSet::new();
        let mut skipped = Vec::new();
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
                if local.iter().any(|l| l.overlaps(&subnet)) {
                    skipped.push(subnet);
                } else {
                    routes.insert(Route { nic: nic.clone(), subnet });
                }
            }
            if let Some(from) = range {
                nat.extend(mine.into_iter().map(|to| Nat { from, to }));
            }
        }
        for r in self.routes.difference(&routes) {
            platform::route_remove(&r.nic, r.subnet).await;
        }
        for r in routes.difference(&self.routes) {
            if platform::route_add(&r.nic, r.subnet).await {
                tracing::info!("已添加路由 {} → {}", r.subnet, r.nic);
            } else {
                tracing::warn!("未能添加路由 {} → {}", r.subnet, r.nic);
            }
        }
        if nat != self.nat {
            self.router_error = platform::router(&nat.iter().copied().collect::<Vec<_>>()).await.err();
            match &self.router_error {
                Some(e) => tracing::warn!("未能为其他成员转发到本机网段：{e}"),
                None if !nat.is_empty() => tracing::info!("正在为其他成员转发到本机网段"),
                None => {}
            }
        }
        if skipped != self.skipped {
            for s in &skipped {
                tracing::warn!("其他成员发布的网段 {s} 与本机所在局域网重叠，未添加路由");
            }
        }
        (self.routes, self.nat, self.skipped) = (routes, nat, skipped);
    }

    /// 是否设置了转换规则。
    pub fn routing(&self) -> bool {
        !self.nat.is_empty()
    }
}
