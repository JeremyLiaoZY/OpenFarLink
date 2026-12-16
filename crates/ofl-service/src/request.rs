//! 处理 `ofl-api` 的请求。

use std::{net::Ipv4Addr, sync::Arc};

use anyhow::{Context, bail};
use ofl_api::{self as api, Request, Response};
use ofl_identity::{
    PortRange, Protocol, PublicKey, Rule, SecretKey, Selector, Subnet, record::RelayMode, state::View,
};
use ofl_node::{
    InviteOptions,
    acl::Verdict,
    network::MemberChange,
    settings::{format_node, parse_node},
};

use crate::{CAN_SHARE, Forward, Service};

fn parse_relay(s: &str) -> anyhow::Result<RelayMode> {
    Ok(match s {
        "any" => RelayMode::Any,
        "members" => RelayMode::Members,
        "none" => RelayMode::None,
        _ => bail!("转发限制应为 any、members 或 none"),
    })
}

/// 访问规则数量上限，策略记录不能过大。
const MAX_RULES: usize = 256;

fn parse_protocol(s: Option<&str>) -> anyhow::Result<Protocol> {
    Ok(match s.map(str::to_ascii_lowercase).as_deref() {
        None | Some("" | "any" | "*") => Protocol::Any,
        Some("tcp") => Protocol::Tcp,
        Some("udp") => Protocol::Udp,
        Some("icmp" | "ping") => Protocol::Icmp,
        Some(other) => bail!("未知协议 {other}，可用 tcp、udp、icmp"),
    })
}

/// 例如 `22,8000-8100`。
fn parse_ports(s: &str) -> anyhow::Result<Vec<PortRange>> {
    let mut out = Vec::new();
    for part in s.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let (first, last) = part.split_once('-').unwrap_or((part, part));
        let parse = |p: &str| p.trim().parse::<u16>().ok().filter(|p| *p != 0);
        match (parse(first), parse(last)) {
            (Some(f), Some(l)) if f <= l => out.push(PortRange { first: f.into(), last: l.into() }),
            _ => bail!("端口 {part} 无效，格式如 22 或 8000-8100"),
        }
    }
    Ok(out)
}

fn parse_ip(s: Option<String>) -> anyhow::Result<Option<Ipv4Addr>> {
    s.map(|s| s.parse().with_context(|| format!("“{s}”不是 IPv4 地址"))).transpose()
}

/// 按完整名称、ID 或 ID 的开头查找。
fn find<'a>(
    what: &str,
    key: &str,
    items: impl Iterator<Item = (PublicKey, &'a str)>,
) -> anyhow::Result<PublicKey> {
    let (key, items) = (key.trim(), items.collect::<Vec<_>>());
    let lower = key.to_lowercase();
    let by_id = |id: &PublicKey| {
        lower.len() >= 4 && id.to_string().starts_with(&lower) || lower == id.fingerprint().to_lowercase()
    };
    let mut found: Vec<_> = items.iter().filter(|(_, n)| *n == key).map(|i| i.0).collect();
    if found.is_empty() {
        found = items.iter().filter(|(id, _)| by_id(id)).map(|i| i.0).collect();
    }
    match found[..] {
        [id] => Ok(id),
        [] => bail!("没有找到{what}“{key}”"),
        _ => bail!("有多个{what}符合“{key}”，请改用 ID"),
    }
}

/// 按现有值的类型解析新值，返回修改后的设置。
fn with_value(current: &ofl_node::Settings, key: &str, value: &str) -> anyhow::Result<ofl_node::Settings> {
    use serde_json::{Value, json};
    let mut settings = serde_json::to_value(current)?;
    let name = key.replace('-', "_");
    let slot = settings
        .get_mut(&name)
        .filter(|_| !matches!(&name[..], "assist_notified" | "nodes" | "shared_subnets"));
    let Some(slot) = slot else { bail!("没有设置项“{key}”，可用 ofl settings 查看") };
    *slot = match slot {
        Value::Bool(_) => match value {
            "on" | "true" | "yes" => json!(true),
            "off" | "false" | "no" => json!(false),
            _ => bail!("该项应为 on 或 off"),
        },
        Value::Number(_) => json!(value.parse::<u64>().context("该项应为非负整数")?),
        Value::Array(_) => json!(value.split_whitespace().collect::<Vec<_>>()),
        _ => json!(value),
    };
    let mut new: ofl_node::Settings =
        serde_json::from_value(settings).with_context(|| format!("“{value}”不是有效的值"))?;
    new.device_name = ofl_identity::state::clean_name(&new.device_name);
    if new.device_name.is_empty() {
        bail!("设备名不能为空");
    }
    Ok(new)
}

fn remove_rule(p: &mut ofl_identity::record::Policy, index: usize) -> anyhow::Result<()> {
    let count = p.rules.len();
    if !(1..=count).contains(&index) {
        bail!("没有第 {index} 条规则，共 {count} 条");
    }
    p.rules.remove(index - 1);
    Ok(())
}

impl Service {
    fn network(&self, key: Option<&str>) -> anyhow::Result<PublicKey> {
        let names = self
            .node
            .networks()
            .each(|id, n| (*id, n.view.genesis.as_ref().map(|g| g.name.clone()).unwrap_or_default()));
        match (key, &names[..]) {
            (Some(key), _) => find("网络", key, names.iter().map(|(id, n)| (*id, n.as_str()))),
            (None, [(id, _)]) => Ok(*id),
            (None, []) => bail!("本机尚未加入任何网络"),
            (None, _) => bail!("本机加入了多个网络，请用 --network 指定"),
        }
    }

    fn view(&self, id: &PublicKey) -> anyhow::Result<Arc<View>> {
        self.node.networks().view(id).context("本机没有加入该网络")
    }

    /// 包括过期和暂停的设备。
    fn device(&self, network: &PublicKey, key: &str) -> anyhow::Result<PublicKey> {
        let view = self.view(network)?;
        let members = view.members.values().map(|m| (m.device, m.name.as_str()));
        let others = view.expired.iter().chain(&view.suspended).map(|d| (*d, ""));
        find("设备", key, members.chain(others))
    }

    /// `@标签` 表示归属标签，`*` 或省略表示任意设备，其余按设备名称或 ID 查找。
    fn selector(&self, network: &PublicKey, text: Option<&str>) -> anyhow::Result<Option<Selector>> {
        Ok(match text.map(str::trim) {
            None | Some("" | "*") => None,
            Some(t) if t.starts_with('@') => {
                Some(Selector { device: Vec::new(), owner: ofl_identity::state::clean_name(&t[1..]) })
            }
            Some(t) => {
                Some(Selector { device: self.device(network, t)?.as_bytes().to_vec(), owner: String::new() })
            }
        })
    }

    fn rule(&self, network: &PublicKey, spec: &api::RuleSpec) -> anyhow::Result<Rule> {
        let protocol = parse_protocol(spec.protocol.as_deref())?;
        let ports = spec.ports.as_deref().map(parse_ports).transpose()?.unwrap_or_default();
        if !ports.is_empty() && !matches!(protocol, Protocol::Tcp | Protocol::Udp) {
            bail!("指定端口时，协议须为 tcp 或 udp");
        }
        Ok(Rule {
            from: self.selector(network, spec.from.as_deref())?,
            to: self.selector(network, spec.to.as_deref())?,
            protocol: protocol as i32,
            ports,
        })
    }

    /// 查找待批准的申请。
    fn request(&self, key: &str) -> anyhow::Result<(PublicKey, PublicKey)> {
        let lists = self
            .node
            .networks()
            .each(|id, n| n.requests().map(|r| (*id, r.device, r.name.clone())).collect::<Vec<_>>());
        let all: Vec<_> = lists.into_iter().flatten().collect();
        let device = find("申请", key, all.iter().map(|r| (r.1, r.2.as_str())))?;
        match all.iter().filter(|r| r.1 == device).map(|r| r.0).collect::<Vec<_>>()[..] {
            [network] => Ok((network, device)),
            _ => bail!("该设备同时申请加入多个网络，请先拒绝其中一个"),
        }
    }

    /// 执行一条请求。是否有权执行由调用者事先判断。
    pub fn execute(&self, request: Request) -> anyhow::Result<Response> {
        let node = &self.node;
        if self.public_only
            && matches!(request, Request::Create { .. } | Request::Join { .. } | Request::PairJoin { .. })
        {
            bail!("本机只作为公共节点运行（--public-only），不能加入网络");
        }
        match request {
            Request::Status => return Ok(Response::Status(Box::new(self.status()))),
            Request::Create { name, range } => {
                let range = range
                    .map(|r| -> anyhow::Result<_> {
                        let (ip, prefix) = r.split_once('/').context("网段格式应为 10.66.0.0/24")?;
                        let ip: Ipv4Addr = ip.parse().context("网段格式应为 10.66.0.0/24")?;
                        if !ip.is_private() && !(ip.octets()[0] == 100 && ip.octets()[1] & 0xc0 == 64) {
                            bail!("请使用私有网段，例如 10.66.0.0/24");
                        }
                        Ok((ip, prefix.parse().context("网段格式应为 10.66.0.0/24")?))
                    })
                    .transpose()?;
                let id = node.create_network(&name, range)?;
                let phrase = self.phrase(&id)?;
                return Ok(Response::Created { network: id.to_string(), phrase });
            }
            Request::Phrase { network } => {
                return Ok(Response::Phrase { phrase: self.phrase(&self.network(network.as_deref())?)? });
            }
            Request::ConfirmBackup { network, phrase } => {
                let id = self.network(network.as_deref())?;
                if SecretKey::from_phrase(&phrase)?.public() != id {
                    bail!("恢复短语不属于该网络，请核对后重试");
                }
                node.networks().forget_root(&id)?;
            }
            Request::Invite { network, preauthorized, hours, name, owner, ipv4 } => {
                let options = InviteOptions {
                    preauthorized,
                    valid: hours.unwrap_or(0).saturating_mul(3600).min(365 * 86400),
                    name,
                    owner,
                    ipv4: parse_ip(ipv4)?,
                };
                let link = node.invite(&self.network(network.as_deref())?, options)?;
                return Ok(Response::Link { link });
            }
            Request::RevokeInvite { network, invite } => {
                let id = self.network(network.as_deref())?;
                let view = self.view(&id)?;
                node.revoke_invite(&id, &find("邀请", &invite, view.invites.keys().map(|i| (*i, "")))?)?;
            }
            Request::Join { link } => {
                let (network, joined) = node.join(link.trim())?;
                return Ok(Response::Joined {
                    network: network.to_string(),
                    waiting: !joined,
                    fingerprint: node.id().fingerprint(),
                });
            }
            Request::PairStart { network } => {
                let (code, expires) = node.pair_host(&self.network(network.as_deref())?)?;
                return Ok(Response::Pair { code, expires });
            }
            Request::PairJoin { code } => node.pair_join(&code)?,
            Request::PairCancel => node.cancel_pairing()?,
            Request::CancelJoin { network } => {
                let joins = node.joins();
                node.cancel_join(&find("申请", &network, joins.iter().map(|j| (j.0, j.1.as_str())))?)?;
            }
            Request::Leave { network } => node.leave(&self.network(Some(&network))?)?,
            Request::Approve { device, name } => {
                let (network, device) = self.request(&device)?;
                node.approve(&network, &device, name)?;
            }
            Request::Deny { device } => {
                let (network, device) = self.request(&device)?;
                node.deny(&network, &device)?;
            }
            Request::Remove { network, device } => {
                let id = self.network(network.as_deref())?;
                let device = self.device(&id, &device)?;
                if device == node.id() {
                    bail!("不能移除本机。退出网络请使用 ofl leave");
                }
                node.remove_member(&id, &device)?;
            }
            Request::Update { network, device, name, owner, ipv4, subnets } => {
                let id = self.network(network.as_deref())?;
                let device = self.device(&id, &device)?;
                let subnets = subnets
                    .map(|list| {
                        list.iter().map(|s| s.parse::<Subnet>().map_err(anyhow::Error::msg)).collect()
                    })
                    .transpose()?;
                let change = MemberChange { name, owner, ipv4: parse_ip(ipv4)?, subnets };
                node.update_member(&id, &device, change)?;
            }
            Request::AdminAdd { network, device, phrase } => {
                let id = self.network(network.as_deref())?;
                node.grant_admin(&id, &phrase, &self.device(&id, &device)?)?;
            }
            Request::AdminRevoke { network, device, phrase, compromised } => {
                let id = self.network(network.as_deref())?;
                node.revoke_admin(&id, &phrase, &self.device(&id, &device)?, compromised)?;
            }
            Request::NodeAdd { network, node: text, local } => {
                let parsed = parse_node(&text)?;
                if local {
                    node.update_settings(|s| {
                        s.nodes.retain(|n| parse_node(n).is_ok_and(|n| n.id != parsed.id));
                        s.nodes.push(format_node(&parsed));
                    })?;
                } else {
                    node.set_policy(&self.network(network.as_deref())?, |p| {
                        p.nodes.retain(|n| n.id != parsed.id);
                        p.nodes.push(parsed);
                    })?;
                }
            }
            Request::NodeRemove { network, id, local } => {
                if local {
                    let nodes = node.settings().node_refs();
                    let target = find("节点", &id, nodes.iter().filter_map(|n| Some((n.key()?, ""))))?;
                    node.update_settings(|s| {
                        s.nodes.retain(|n| parse_node(n).is_ok_and(|n| n.key() != Some(target)));
                    })?;
                } else {
                    let network = self.network(network.as_deref())?;
                    let view = self.view(&network)?;
                    let nodes = view.policy.nodes.iter().filter_map(|n| Some((n.key()?, "")));
                    let target = find("节点", &id, nodes)?;
                    node.set_policy(&network, |p| p.nodes.retain(|n| n.key() != Some(target)))?;
                }
            }
            Request::Policy {
                network,
                relay,
                own_nodes_only,
                cert_days,
                default_deny,
                broadcast,
                broadcast_ports,
            } => {
                let relay = relay.map(|r| parse_relay(&r)).transpose()?;
                if cert_days.is_some_and(|d| !(7..=3650).contains(&d)) {
                    bail!("证书有效期应为 7 到 3650 天");
                }
                let id = self.network(network.as_deref())?;
                if own_nodes_only == Some(true) && self.view(&id)?.policy.nodes.is_empty() {
                    bail!("请先用 ofl node add 添加网络自己的节点，否则设备之间将无法联系");
                }
                node.set_policy(&id, |p| {
                    p.relay = relay.map_or(p.relay, |r| r as i32);
                    p.own_nodes_only = own_nodes_only.unwrap_or(p.own_nodes_only);
                    p.cert_days = cert_days.unwrap_or(p.cert_days);
                    p.default_deny = default_deny.unwrap_or(p.default_deny);
                    p.broadcast = broadcast.unwrap_or(p.broadcast);
                    if let Some(ports) = broadcast_ports {
                        p.broadcast_ports = ports.into_iter().map(u32::from).collect();
                    }
                })?;
            }
            Request::RuleAdd { network, from, to, protocol, ports } => {
                let id = self.network(network.as_deref())?;
                let rule = self.rule(&id, &api::RuleSpec { from, to, protocol, ports })?;
                node.try_set_policy(&id, |p| {
                    if p.rules.len() >= MAX_RULES {
                        bail!("规则不能超过 {MAX_RULES} 条");
                    }
                    p.rules.push(rule);
                    Ok(())
                })?;
            }
            Request::RuleRemove { network, index } => {
                let id = self.network(network.as_deref())?;
                node.try_set_policy(&id, |p| remove_rule(p, index))?;
            }
            Request::Share { network, subnets } => {
                if !CAN_SHARE {
                    bail!("目前只有 Linux 设备能共享所在的局域网");
                }
                let id = self.network(network.as_deref())?;
                let view = self.view(&id)?;
                let range = view.genesis.as_ref().map(|g| Subnet { ip: g.ipv4, prefix: g.prefix });
                let mut list = Vec::new();
                for text in &subnets {
                    let s: Subnet = text.trim().parse().map_err(anyhow::Error::msg)?;
                    if !Ipv4Addr::from(s.ip).is_private() || s.prefix < 8 {
                        bail!("{s} 不是局域网网段，只能共享 10.x、172.16-31.x、192.168.x 等私有地址");
                    }
                    if range.is_some_and(|r| r.overlaps(&s)) {
                        bail!("{s} 与网络自身的地址段重叠");
                    }
                    list.push(s);
                }
                list.sort();
                list.dedup();
                if list.len() > 16 {
                    bail!("最多共享 16 个网段");
                }
                let texts: Vec<String> = list.iter().map(ToString::to_string).collect();
                let others = node.networks().each(|n, v| {
                    *n != id && v.view.members.get(&node.id()).is_some_and(|m| !m.subnets.is_empty())
                });
                let key = id.to_string();
                node.update_settings(|s| {
                    s.shared_subnets.insert(key.clone(), texts);
                    let sharing = s.shared_subnets.values().any(|l| !l.is_empty());
                    // 其他网络仍按旧方式转发已批准的网段时，保持开启
                    let legacy = others.iter().any(|o| *o) && s.subnet_routing;
                    s.subnet_routing = sharing || legacy;
                })?;
                if view.admins.contains(&node.id()) {
                    let change = MemberChange { subnets: Some(list), ..Default::default() };
                    node.update_member(&id, &node.id(), change)?;
                }
            }
            Request::Access { network, base, default_deny, rules } => {
                let id = self.network(network.as_deref())?;
                let rules = rules
                    .map(|list| {
                        if list.len() > MAX_RULES {
                            bail!("规则不能超过 {MAX_RULES} 条");
                        }
                        list.iter().map(|r| self.rule(&id, r)).collect::<anyhow::Result<Vec<_>>>()
                    })
                    .transpose()?;
                node.try_set_policy(&id, |p| {
                    if base.is_some_and(|b| b != p.version) {
                        bail!("访问规则刚被其他管理员修改过，请查看最新的规则后重试");
                    }
                    p.default_deny = default_deny.unwrap_or(p.default_deny);
                    if let Some(rules) = rules {
                        p.rules = rules;
                    }
                    Ok(())
                })?;
            }
            Request::Check { network, from, to, protocol, port } => {
                let id = self.network(network.as_deref())?;
                let view = self.view(&id)?;
                let (from, to) = (self.device(&id, &from)?, self.device(&id, &to)?);
                let protocol = match parse_protocol(Some(&protocol))? {
                    Protocol::Any => bail!("请指定协议 tcp、udp 或 icmp"),
                    p => p,
                };
                if protocol != Protocol::Icmp && port == 0 {
                    bail!("请指定端口");
                }
                let found = ofl_node::acl::verdict(&view, &from, &to, protocol, port);
                let rule = match found {
                    Some(Verdict::Rule(i)) => Some(i + 1),
                    _ => None,
                };
                let (allowed, verdict, reason) = match found {
                    None => (false, "inactive", "其中一台设备目前不是正式成员（可能已过期或被暂停）".into()),
                    Some(Verdict::Open) => (true, "open", "网络设为全部互通，设备之间可以互相访问".into()),
                    Some(Verdict::Rule(i)) => (true, "rule", format!("第 {} 条规则放行", i + 1)),
                    Some(Verdict::Denied) => {
                        (false, "denied", "网络设为按需开放，没有规则放行这项访问".into())
                    }
                };
                return Ok(Response::Check { allowed, reason, verdict: verdict.into(), rule });
            }
            Request::ForwardAdd { network, device, port, local, bind } => {
                let id = self.network(network.as_deref())?;
                let device = self.device(&id, &device)?;
                if device == node.id() {
                    bail!("不能转发到本机");
                }
                if port == 0 {
                    bail!("端口无效");
                }
                let ip: std::net::IpAddr = match bind.as_deref() {
                    None => Ipv4Addr::LOCALHOST.into(),
                    Some(b) => b.parse().with_context(|| format!("“{b}”不是 IP 地址"))?,
                };
                let listen = std::net::SocketAddr::new(ip, local.unwrap_or(port));
                let forward = Forward { listen, network: id.to_string(), device: device.to_string(), port };
                self.forwards.add(forward)?;
            }
            Request::ForwardRemove { listen } => {
                let listen = match listen.parse::<u16>() {
                    Ok(port) => {
                        let list = self.forwards.list();
                        let found: Vec<_> = list.iter().filter(|(f, _)| f.listen.port() == port).collect();
                        match found[..] {
                            [(f, _)] => f.listen,
                            [] => bail!("本机没有在端口 {port} 上转发"),
                            _ => bail!("有多个地址使用端口 {port}，请写成 地址:端口"),
                        }
                    }
                    Err(_) => listen.parse().with_context(|| format!("“{listen}”不是端口或 地址:端口"))?,
                };
                self.forwards.remove(listen)?;
            }
            Request::Settings => {
                return Ok(Response::Settings { settings: serde_json::to_value(node.settings())? });
            }
            Request::Set { key, value } => self.set(&key, &value)?,
            Request::Acknowledge => node.update_settings(|s| s.assist_notified = true)?,
        }
        Ok(Response::Done)
    }

    fn phrase(&self, id: &PublicKey) -> anyhow::Result<String> {
        let phrase = self.node.networks().with(id, |n| n.root().map(SecretKey::to_phrase));
        phrase.flatten().context("本机没有保存该网络的恢复短语，它只在创建网络的设备上、确认备份之前可以查看")
    }

    fn set(&self, key: &str, value: &str) -> anyhow::Result<()> {
        self.node.try_update_settings(|s| {
            *s = with_value(s, key, value)?;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 序号在执行时核对，规则已被他人删减也不会越界。
    #[test]
    fn stale_rule_index_is_an_error() {
        let mut p = ofl_identity::record::Policy { rules: vec![Default::default(); 2], ..Default::default() };
        remove_rule(&mut p, 2).unwrap();
        assert!(remove_rule(&mut p, 2).is_err() && remove_rule(&mut p, 0).is_err());
        assert_eq!(p.rules.len(), 1);
    }

    #[test]
    fn finds_by_name_or_id() {
        let ids = [SecretKey::generate().public(), SecretKey::generate().public()];
        let items = || [(ids[0], "nas"), (ids[1], "laptop")].into_iter();
        assert_eq!(find("设备", "nas", items()).unwrap(), ids[0]);
        assert_eq!(find("设备", &ids[1].to_string()[..8], items()).unwrap(), ids[1]);
        assert_eq!(find("设备", &ids[1].fingerprint(), items()).unwrap(), ids[1]);
        assert!(find("设备", "", items()).is_err());
        assert!(find("设备", "x", items()).is_err());
        assert!(find("设备", "nas", [(ids[0], "nas"), (ids[1], "nas")].into_iter()).is_err());
    }
}
