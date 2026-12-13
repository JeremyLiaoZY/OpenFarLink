//! 为每个网络维护一个虚拟网卡，并在网卡与节点之间传递 IP 包。

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    net::{Ipv4Addr, Ipv6Addr},
    sync::{Arc, Mutex},
    time::Duration,
};

use ofl_identity::{PublicKey, Standing};
use ofl_net::VirtualNic;
use ofl_node::{Incoming, Node};
use tokio::{sync::mpsc, task::AbortHandle};

use crate::platform;

/// 创建失败后的重试间隔。
const RETRY: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, PartialEq)]
struct Addresses {
    ipv4: Option<(Ipv4Addr, u8)>,
    ipv6: Ipv6Addr,
}

struct Active {
    addresses: Addresses,
    name: String,
    nic: Arc<VirtualNic>,
    task: AbortHandle,
}

impl Drop for Active {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub struct Nics {
    node: Arc<Node>,
    enabled: bool,
    active: Mutex<HashMap<PublicKey, Active>>,
    errors: Mutex<HashMap<PublicKey, String>>,
}

impl Nics {
    pub fn new(node: Arc<Node>, enabled: bool) -> Self {
        Self { node, enabled, active: Mutex::default(), errors: Mutex::default() }
    }

    pub fn name(&self, network: &PublicKey) -> Option<String> {
        self.active.lock().unwrap().get(network).map(|a| a.name.clone())
    }

    pub fn errors(&self) -> Vec<String> {
        self.errors.lock().unwrap().values().cloned().collect()
    }

    fn desired(&self) -> BTreeMap<PublicKey, Addresses> {
        let me = self.node.id();
        let list = self.node.networks().each(|id, n| {
            let m = n.view.members.get(&me).filter(|_| n.view.standing(&me) == Standing::Member)?;
            let prefix = n.view.genesis.as_ref().and_then(|g| u8::try_from(g.prefix).ok())?;
            let ipv4 = m.ipv4.filter(|_| !m.ipv4_conflict).map(|ip| (ip, prefix));
            Some((*id, Addresses { ipv4, ipv6: m.ipv6 }))
        });
        list.into_iter().flatten().collect()
    }

    /// 使虚拟网卡与本机加入的网络一致。
    pub async fn maintain(self: Arc<Self>) {
        if !self.enabled {
            return std::future::pending().await;
        }
        let mut changed = self.node.networks().changed.subscribe();
        let mut known = BTreeSet::new();
        loop {
            changed.borrow_and_update();
            let desired = self.desired();
            let removed: Vec<_> = {
                let mut active = self.active.lock().unwrap();
                let stale: Vec<_> = active
                    .iter()
                    .filter(|(id, a)| desired.get(id) != Some(&a.addresses))
                    .map(|(id, _)| *id)
                    .collect();
                stale.iter().filter_map(|id| active.remove(id)).collect()
            };
            if !removed.is_empty() {
                removed.iter().for_each(|a| tracing::info!("移除虚拟网卡 {}", a.name));
                drop(removed);
                // 等读取任务结束，网卡才真正释放
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            let left: Vec<_> = known.iter().filter(|id| !desired.contains_key(id)).copied().collect();
            for id in left {
                known.remove(&id);
                platform::firewall_remove(&interface_name(&id)).await;
            }
            self.errors.lock().unwrap().retain(|id, _| desired.contains_key(id));
            for (id, addresses) in desired {
                if self.active.lock().unwrap().contains_key(&id) {
                    continue;
                }
                let name = interface_name(&id);
                match VirtualNic::create(&name, guid(&id), addresses.ipv4, Some((addresses.ipv6, 64))) {
                    Ok(nic) => {
                        let nic = Arc::new(nic);
                        let name = nic.name().unwrap_or(name);
                        tracing::info!("虚拟网卡 {name} 已创建，地址 {addresses:?}");
                        if let Some((ip, prefix)) = addresses.ipv4 {
                            platform::firewall_allow(&interface_name(&id), ip, prefix).await;
                        }
                        let task = tokio::spawn(forward(self.node.clone(), id, nic.clone())).abort_handle();
                        self.errors.lock().unwrap().remove(&id);
                        self.active.lock().unwrap().insert(id, Active { addresses, name, nic, task });
                        known.insert(id);
                    }
                    Err(e) => {
                        let text = format!("创建虚拟网卡 {name} 失败，请确认以管理员身份运行：{e}");
                        if self.errors.lock().unwrap().insert(id, text.clone()).as_ref() != Some(&text) {
                            tracing::error!("{text}");
                        }
                    }
                }
            }
            tokio::select! {
                _ = changed.changed() => {}
                _ = tokio::time::sleep(RETRY) => {}
            }
        }
    }

    /// 把其他设备发来的包写入对应的网卡。
    pub async fn deliver(self: Arc<Self>, mut incoming: mpsc::Receiver<Incoming>) {
        while let Some(p) = incoming.recv().await {
            let nic = self.active.lock().unwrap().get(&p.network).map(|a| a.nic.clone());
            if let Some(nic) = nic {
                let _ = nic.send(&p.packet).await;
            }
        }
    }
}

/// Linux 的网卡名最多 15 个字符。
pub fn interface_name(network: &PublicKey) -> String {
    let id = network.to_string();
    if cfg!(windows) { format!("OpenFarLink-{}", &id[..8]) } else { format!("ofl-{}", &id[..8]) }
}

fn guid(network: &PublicKey) -> [u8; 16] {
    *network.as_bytes().first_chunk().expect("长度固定")
}

/// 把本机发出的包交给节点。
async fn forward(node: Arc<Node>, network: PublicKey, nic: Arc<VirtualNic>) {
    let mut buf = vec![0; 65536];
    loop {
        match nic.recv(&mut buf).await {
            // 对方未连接时丢弃，由上层协议重传
            Ok(n) => drop(node.send(&network, &buf[..n])),
            Err(e) => {
                tracing::warn!("读取虚拟网卡失败：{e}");
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
}
