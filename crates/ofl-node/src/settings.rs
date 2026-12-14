//! 本机设置，保存在 `settings.json`。

use std::{net::SocketAddr, sync::Arc};

use anyhow::{Context, bail};
use ofl_identity::{NodeRef, PublicKey, record};
use serde::{Deserialize, Serialize};

/// 允许自己的流量使用哪些转发。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RelayUse {
    #[default]
    Any,
    Members,
    None,
}

impl From<RelayUse> for record::RelayMode {
    fn from(r: RelayUse) -> Self {
        match r {
            RelayUse::Any => Self::Any,
            RelayUse::Members => Self::Members,
            RelayUse::None => Self::None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub device_name: String,
    /// 固定的 UDP 端口，对方可据此用缓存地址直接重连。0 表示随机。
    pub port: u16,
    /// 只对本机有效的节点，格式见 [`parse_node`]。
    pub nodes: Vec<String>,
    /// 首次启动或名单失效时使用的公共节点。
    pub seeds: Vec<String>,
    /// 使用公共节点协调自己的连接。
    pub use_public_nodes: bool,
    /// 自己的流量可使用的转发，与网络策略取更严格者。
    pub relay_mode: RelayUse,
    /// 为陌生人协调连接。
    pub assist_strangers: bool,
    /// 用户是否已得知上一项。告知之前不提供该协助。
    pub assist_notified: bool,
    /// 为同网络设备，以及持有口令的设备转发。
    pub relay_members: bool,
    /// 本机作为节点时的访问口令。
    pub node_password: String,
    /// 为陌生人服务的上限。
    pub strangers_max: usize,
    pub strangers_kbps: u64,
    pub strangers_monthly_mb: u64,
    /// 为陌生人转发（设计文档 6.9）。只有公网可达的设备会被选作转发节点。
    pub relay_strangers: bool,
    /// 为陌生人转发的单个会话速率、总速率（千比特每秒）和每月流量（MB）。0 表示不限。
    pub relay_session_kbps: u64,
    pub relay_total_kbps: u64,
    pub relay_monthly_mb: u64,
    /// 向路由器申请端口映射。
    pub port_mapping: bool,
    /// 在局域网中广播匿名标识，以便互相发现。
    pub lan_discovery: bool,
    /// 为其他成员转发到管理员批准的本机网段（设计文档 8.5）。
    pub subnet_routing: bool,
    /// 按网络 ID 记录本机申请共享的网段，开启转发时随在线信息发布，供管理员批准。
    pub shared_subnets: std::collections::BTreeMap<String, Vec<String>>,
}

/// 程序预置的种子节点，由项目方运行（设计文档 6.2）。
///
/// 只写域名，不写 IP：服务器换 IP 时改 DNS 即可。连接时核对节点 ID，劫持域名也无法冒充。
const BUILTIN_SEEDS: &[&str] = &[
    // 洛杉矶
    "8faf2f2a82879ea47edd952abbbef3898ba9c19ea2ef9efd7d5a4001b5308ea3@la.seed.openfar.link:27272,la.seed.ofl.tapai.top:27272",
    // 香港
    "533725d78dd23f39b868e35048523b4f8cb3bf780e22ebb3434e26c776d6e3d0@hk.seed.openfar.link:27272,hk.seed.ofl.tapai.top:27272",
    // 浙江义乌
    "a6e5308f54814024d305ab7cdf53f4a80a2cab69d1187fd0652c2341a0d978dd@yw.seed.openfar.link:27272,yw.seed.ofl.tapai.top:27272",
    // 浙江杭州
    "2d92f9c359802265d5c3a9018e7fa775f39af729e35e3eaf3511305c57629d48@hz.seed.openfar.link:27272,hz.seed.ofl.tapai.top:27272",
];

impl Default for Settings {
    fn default() -> Self {
        Self {
            device_name: String::new(),
            port: 0,
            nodes: Vec::new(),
            seeds: Vec::new(),
            use_public_nodes: true,
            relay_mode: RelayUse::Any,
            assist_strangers: true,
            assist_notified: false,
            relay_members: false,
            node_password: String::new(),
            strangers_max: 256,
            strangers_kbps: 1000,
            strangers_monthly_mb: 1000,
            relay_strangers: true,
            relay_session_kbps: 0,
            relay_total_kbps: 0,
            relay_monthly_mb: 0,
            port_mapping: true,
            lan_discovery: true,
            subnet_routing: false,
            shared_subnets: Default::default(),
        }
    }
}

impl Settings {
    pub fn validate(&self) -> anyhow::Result<()> {
        for n in self.nodes.iter().chain(&self.seeds) {
            parse_node(n)?;
        }
        if self.node_password.len() > 128 {
            bail!("访问口令过长");
        }
        Ok(())
    }

    /// 本机在该网络中愿意转发的网段。用界面或 `ofl share` 设置过的，以设置为准；
    /// 否则沿用 `subnet-routing` 的做法，转发管理员批准的全部网段。
    pub fn offered_subnets(&self, network: &PublicKey, approved: &[record::Subnet]) -> Vec<record::Subnet> {
        if !self.subnet_routing {
            return Vec::new();
        }
        let mut list = match self.shared_subnets.get(&network.to_string()) {
            Some(shared) => shared.iter().filter_map(|s| s.parse().ok()).collect(),
            None => approved.to_vec(),
        };
        list.sort();
        list.dedup();
        list
    }

    pub fn node_refs(&self) -> Vec<NodeRef> {
        self.nodes.iter().filter_map(|n| parse_node(n).ok()).collect()
    }

    pub fn seed_refs(&self, builtin: bool) -> Vec<NodeRef> {
        let own = self.seeds.iter().map(String::as_str);
        let builtin = BUILTIN_SEEDS.iter().copied().filter(|_| builtin);
        own.chain(builtin).filter_map(|n| parse_node(n).ok()).collect()
    }

    pub(crate) fn assist(
        &self,
        local_password: &str,
        allow_private: bool,
        region: Option<Arc<ofl_assist::Region>>,
    ) -> ofl_assist::Config {
        ofl_assist::Config {
            strangers: self.assist_strangers && self.assist_notified,
            password: self.node_password.clone(),
            local_password: local_password.to_string(),
            relay: self.relay_members,
            max_strangers: self.strangers_max,
            stranger_rate: self.strangers_kbps as f64 * 1000.0 / 8.0,
            stranger_monthly: self.strangers_monthly_mb.saturating_mul(1_000_000),
            stranger_relay: self.relay_strangers,
            relay_session_rate: self.relay_session_kbps as f64 * 1000.0 / 8.0,
            relay_total_rate: self.relay_total_kbps as f64 * 1000.0 / 8.0,
            relay_monthly: self.relay_monthly_mb.saturating_mul(1_000_000),
            region,
            allow_private,
            ..Default::default()
        }
    }
}

/// 解析 `<节点 ID>@<地址:端口>[,<地址:端口>…][#<口令>]`。
pub fn parse_node(s: &str) -> anyhow::Result<NodeRef> {
    let (node, password) = s.trim().split_once('#').unwrap_or((s.trim(), ""));
    let format = "节点格式应为 <节点 ID>@<地址:端口>，有口令时在末尾加 #<口令>";
    let (id, addrs) = node.split_once('@').context(format)?;
    let id: PublicKey = id.trim().parse().context(format)?;
    let addrs: Vec<_> = addrs.split(',').map(|a| a.trim().to_string()).collect();
    for a in &addrs {
        let valid = a.parse::<SocketAddr>().is_ok_and(|a| a.port() != 0)
            || a.rsplit_once(':').is_some_and(|(h, p)| {
                !h.is_empty() && !h.contains([':', '/', ' ']) && p.parse::<u16>().is_ok_and(|p| p != 0)
            });
        if !valid {
            bail!("地址“{a}”无效，应为 IP:端口 或 域名:端口");
        }
    }
    Ok(NodeRef::new(id, addrs, password.to_string()))
}

pub fn format_node(n: &NodeRef) -> String {
    let id = n.key().map(|k| k.to_string()).unwrap_or_default();
    let password = if n.password.is_empty() { String::new() } else { format!("#{}", n.password) };
    format!("{id}@{}{password}", n.addrs.join(","))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_format() {
        let id = "ab".repeat(32);
        for good in
            [format!("{id}@1.2.3.4:7000"), format!("{id}@[2001:db8::1]:7000,example.com:7000#p@ss#word")]
        {
            assert_eq!(format_node(&parse_node(&good).unwrap()), good);
        }
        for bad in ["1.2.3.4:7000", "xx@1.2.3.4:1", &format!("{id}@1.2.3.4"), &format!("{id}@http://a:1")] {
            assert!(parse_node(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn builtin_seeds() {
        let settings = Settings::default();
        assert_eq!(settings.seed_refs(true).len(), BUILTIN_SEEDS.len());
        assert!(settings.seed_refs(false).is_empty());
        for seed in settings.seed_refs(true) {
            assert_eq!(seed.addrs.len(), 2);
            assert!(seed.addrs.iter().all(|a| a.ends_with(":27272")));
        }
    }
}
