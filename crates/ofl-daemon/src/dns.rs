//! 设备名解析（设计文档 8.3）：`<设备>.<网络>.ofl.internal`。
//!
//! 每个虚拟网卡的地址上运行一个只回答该后缀的 DNS 服务，再让系统把该后缀的查询交给它。

use std::{
    collections::{BTreeMap, HashMap},
    net::{IpAddr, SocketAddr},
    sync::{Arc, RwLock},
    time::Duration,
};

use ofl_identity::{PublicKey, Standing};
use ofl_net::dns::{Query, Rcode, SUFFIX, label};
use ofl_node::Node;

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
        struct Net {
            id: PublicKey,
            created: u64,
            name: String,
            members: Vec<(PublicKey, String, Vec<IpAddr>)>,
        }
        let mut nets: Vec<Net> = node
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
        // 本机加入了同名网络时，较晚创建的网络加后缀
        nets.sort_by_key(|n| (n.created, n.id));
        let mut out = Self::default();
        let mut used = BTreeMap::<String, usize>::new();
        for net in nets {
            let base = label(&net.name).unwrap_or_else(|| short(&net.id));
            let count = used.entry(base.clone()).or_default();
            *count += 1;
            let domain = match *count {
                1 => format!("{base}.{SUFFIX}"),
                n => format!("{base}-{n}.{SUFFIX}"),
            };
            let mut taken = BTreeMap::<String, PublicKey>::new();
            let mut members = net.members;
            // 设备同名时，按设备 ID 排序，第一个使用原名，其余加上 ID 开头
            members.sort_by_key(|m| m.0);
            for (device, name, addrs) in members {
                let id = short(&device);
                out.addrs.insert(format!("{id}.{domain}"), addrs.clone());
                let name = match label(&name) {
                    Some(l) if !taken.contains_key(&l) && l != id => l,
                    Some(l) => format!("{l}-{}", &id[..4]),
                    None => id,
                };
                taken.insert(name.clone(), device);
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
