//! 本机设置，保存在 `settings.json`。

use std::net::SocketAddr;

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
    /// 向路由器申请端口映射。
    pub port_mapping: bool,
    /// 在局域网中广播匿名标识，以便互相发现。
    pub lan_discovery: bool,
    /// 为其他成员转发到管理员批准的本机网段（设计文档 8.5）。
    pub subnet_routing: bool,
    /// 除与 UDP 相同的端口外，另外监听的 TCP 端口，供封锁 UDP 的设备连接，例如 443。
    /// 0 表示不另外监听。
    pub tcp_port: u16,
}

/// 程序预置的种子节点。首批节点确定后填写（设计文档第 15 节）。
const BUILTIN_SEEDS: &[&str] = &[];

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
            port_mapping: true,
            lan_discovery: true,
            subnet_routing: false,
            tcp_port: 0,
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

    pub fn node_refs(&self) -> Vec<NodeRef> {
        self.nodes.iter().filter_map(|n| parse_node(n).ok()).collect()
    }

    pub fn seed_refs(&self) -> Vec<NodeRef> {
        let own = self.seeds.iter().map(String::as_str);
        own.chain(BUILTIN_SEEDS.iter().copied()).filter_map(|n| parse_node(n).ok()).collect()
    }

    pub(crate) fn assist(&self, local_password: &str, allow_private: bool) -> ofl_assist::Config {
        ofl_assist::Config {
            strangers: self.assist_strangers && self.assist_notified,
            password: self.node_password.clone(),
            local_password: local_password.to_string(),
            relay: self.relay_members,
            max_strangers: self.strangers_max,
            stranger_rate: self.strangers_kbps as f64 * 1000.0 / 8.0,
            stranger_monthly: self.strangers_monthly_mb.saturating_mul(1_000_000),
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
}
