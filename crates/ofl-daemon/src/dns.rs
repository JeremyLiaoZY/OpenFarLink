//! 设备名解析（设计文档 8.3）：`<设备>.<网络>.ofl.internal`。
//!
//! 每个虚拟网卡的地址上运行一个只回答该后缀的 DNS 服务，再让系统把该后缀的查询交给它。

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    net::{IpAddr, SocketAddr},
    sync::{Arc, RwLock},
    time::Duration,
};

use ofl_identity::{PublicKey, Standing};
use ofl_net::dns::{Query, Rcode, SUFFIX, label};
use ofl_node::Node;

/// DNS 规定的单级名称长度上限。
const MAX_LABEL: usize = 63;

/// 一个网络中参与命名的内容。
struct Net {
    id: PublicKey,
    created: u64,
    name: String,
    members: Vec<(PublicKey, String, Vec<IpAddr>)>,
}

/// 各网络的域名和设备名。
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Names {
    /// 网络 ID 到域名，例如 `home.ofl.internal`。
    pub domains: BTreeMap<PublicKey, String>,
    /// (网络, 设备) 到完整的设备名。
    pub devices: BTreeMap<(PublicKey, PublicKey), String>,
    /// 完整名字到地址，含设备 ID 开头组成的别名。
    addrs: HashMap<String, Vec<IpAddr>>,
}

impl Names {
    pub fn build(node: &Node) -> Self {
        let nets = node
            .networks()
            .each(|id, n| {
                let g = n.view.genesis.as_ref()?;
                let members = n
                    .view
                    .members
                    .values()
                    .filter(|m| n.view.standing(&m.device) == Standing::Member)
                    .map(|m| {
                        let mut addrs: Vec<IpAddr> =
                            m.ipv4.filter(|_| !m.ipv4_conflict).map(IpAddr::from).into_iter().collect();
                        addrs.push(m.ipv6.into());
                        (m.device, m.name.clone(), addrs)
                    })
                    .collect();
                Some(Net { id: *id, created: g.created, name: g.name.clone(), members })
            })
            .into_iter()
            .flatten()
            .collect();
        Self::assign(nets)
    }

    fn assign(mut nets: Vec<Net>) -> Self {
        // 本机加入了同名网络时，较晚创建的网络加后缀
        nets.sort_by_key(|n| (n.created, n.id));
        let mut out = Self::default();
        let mut used = BTreeSet::new();
        for net in nets {
            let base = label(&net.name).unwrap_or_else(|| short(&net.id));
            let domain = format!("{}.{SUFFIX}", unique(&mut used, &base, &short(&net.id), ""));
            let mut members = net.members;
            // 每台设备都能用 ID 开头访问，这些名称不能被其他设备的名称占用
            let mut taken: BTreeSet<_> = members.iter().map(|m| short(&m.0)).collect();
            // 设备同名时，按设备 ID 排序，第一个使用原名，其余加上 ID 开头
            members.sort_by_key(|m| m.0);
            for (device, name, addrs) in members {
                let id = short(&device);
                out.addrs.insert(format!("{id}.{domain}"), addrs.clone());
                let name = match label(&name) {
                    Some(l) => unique(&mut taken, &l, &id, &id[..4]),
                    None => id,
                };
                let full = format!("{name}.{domain}");
                out.addrs.insert(full.clone(), addrs);
                out.devices.insert((net.id, device), full);
            }
            out.domains.insert(net.id, domain);
        }
        out
    }

    fn resolve(&self, query: &Query) -> (Rcode, &[IpAddr]) {
        match self.addrs.get(&query.name) {
            Some(addrs) => (Rcode::NoError, addrs),
            None if !query.ours() => (Rcode::Refused, &[]),
            // 网络域名本身存在，但没有地址
            None if self.domains.values().any(|d| *d == query.name) => (Rcode::NoError, &[]),
            None => (Rcode::NxDomain, &[]),
        }
    }
}

/// 取一个未被使用的名称：依次尝试原名、加上 `tag`（可为空）、加上序号。
/// 加后缀后超过 DNS 的长度上限时，改以 `id` 为前缀。
fn unique(used: &mut BTreeSet<String>, base: &str, id: &str, tag: &str) -> String {
    let tagged = (!tag.is_empty()).then(|| tag.to_string());
    let suffixes = tagged.into_iter().chain((2..).map(|n: u32| n.to_string()));
    let names = suffixes.map(|s| match format!("{base}-{s}") {
        name if name.len() <= MAX_LABEL => name,
        _ => format!("{id}-{s}"),
    });
    let name = std::iter::once(base.to_string()).chain(names).find(|n| !used.contains(n));
    let name = name.expect("序号没有上限");
    used.insert(name.clone());
    name
}

/// 设备 ID 的前 8 个十六进制字符，与日志中显示的一致。
fn short(id: &PublicKey) -> String {
    id.to_string()[..8].to_string()
}

/// 在 `addr` 的 53 端口回答查询，直到任务被取消。地址尚未生效时稍后重试。
pub async fn serve(names: Arc<RwLock<Names>>, addr: IpAddr) {
    let mut warned = false;
    let sock = loop {
        match tokio::net::UdpSocket::bind(SocketAddr::new(addr, 53)).await {
            Ok(s) => break s,
            Err(e) => {
                if !warned {
                    tracing::debug!("暂时无法在 {addr} 上提供设备名解析：{e}");
                    warned = true;
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    };
    tracing::debug!("设备名解析已在 {addr} 上运行");
    let mut buf = [0; 1500];
    loop {
        let Ok((n, from)) = sock.recv_from(&mut buf).await else { continue };
        let Some(query) = Query::parse(&buf[..n]) else { continue };
        let reply = {
            let names = names.read().unwrap();
            let (rcode, addrs) = names.resolve(&query);
            query.answer(rcode, addrs)
        };
        let _ = sock.send_to(&reply, from).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_names_are_unique() {
        let key = |n: u8| PublicKey::from_slice(&[n; 32]).unwrap();
        let ip = |n: u8| vec![IpAddr::from([10, 0, 0, n])];
        let net = |n: u8, name: &str, members: Vec<(u8, &str)>| Net {
            id: key(n),
            created: n.into(),
            name: name.into(),
            members: members.into_iter().map(|(m, name)| (key(m), name.to_string(), ip(m))).collect(),
        };
        let names = Names::assign(vec![
            net(1, "home", vec![]),
            net(2, "home", vec![(10, "nas")]),
            net(3, "home-2", vec![(11, "nas")]),
        ]);
        let domains: Vec<_> = names.domains.values().map(String::as_str).collect();
        assert_eq!(domains, ["home.ofl.internal", "home-2.ofl.internal", "home-2-2.ofl.internal"]);
        assert_eq!(names.addrs["nas.home-2.ofl.internal"], ip(10));
        assert_eq!(names.addrs["nas.home-2-2.ofl.internal"], ip(11));

        // 设备名与自动生成的名称、其他设备的 ID 别名相同，或加后缀后过长
        let long = "x".repeat(63);
        let members = vec![(1, "a"), (2, "a"), (3, "a-0202"), (4, "05050505"), (5, &long), (6, &long)];
        let names = Names::assign(vec![net(1, "home", members)]);
        let full: BTreeSet<_> = names.devices.values().collect();
        assert_eq!(full.len(), 6, "{full:?}");
        for ((_, device), name) in &names.devices {
            assert_eq!(names.addrs[name], ip(device.as_bytes()[0]));
            assert!(name.split('.').all(|l| l.len() <= MAX_LABEL));
        }
        assert_eq!(names.addrs["05050505.home.ofl.internal"], ip(5));
    }

    #[test]
    fn resolves() {
        let (net, dev) = (PublicKey::from_slice(&[1; 32]).unwrap(), PublicKey::from_slice(&[2; 32]).unwrap());
        let mut names = Names::default();
        names.domains.insert(net, "home.ofl.internal".into());
        names.addrs.insert("nas.home.ofl.internal".into(), vec!["10.0.0.2".parse().unwrap()]);
        names.devices.insert((net, dev), "nas.home.ofl.internal".into());
        let ask = |name: &str| {
            let mut q = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
            for p in name.split('.') {
                q.push(p.len() as u8);
                q.extend_from_slice(p.as_bytes());
            }
            q.extend_from_slice(&[0, 0, 1, 0, 1]);
            Query::parse(&q).unwrap()
        };
        assert_eq!(names.resolve(&ask("NAS.home.ofl.internal")).0, Rcode::NoError);
        assert_eq!(names.resolve(&ask("NAS.home.ofl.internal")).1.len(), 1);
        assert_eq!(names.resolve(&ask("home.ofl.internal")), (Rcode::NoError, &[][..]));
        assert_eq!(names.resolve(&ask("pc.home.ofl.internal")).0, Rcode::NxDomain);
        assert_eq!(names.resolve(&ask("example.com")).0, Rcode::Refused);
    }
}
