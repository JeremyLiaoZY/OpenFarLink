//! 为每个网络维护一个虚拟网卡，并在网卡与节点之间传递 IP 包。

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};

use ofl_identity::{PublicKey, Standing, Subnet};
use ofl_net::VirtualNic;
use ofl_node::{Incoming, Node};
use ofl_service::{Host, Names};
use tokio::{sync::mpsc, task::AbortHandle};

use crate::{platform, routes::Routes};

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
    dns: AbortHandle,
    /// 已让系统交给本机解析的域名。
    domain: Option<String>,
}

impl Drop for Active {
    fn drop(&mut self) {
        self.task.abort();
        self.dns.abort();
    }
}

pub struct Nics {
    node: Arc<Node>,
    enabled: bool,
    /// 是否修改系统的 DNS 设置。
    dns_config: bool,
    active: Mutex<HashMap<PublicKey, Active>>,
    errors: Mutex<HashMap<PublicKey, String>>,
    names: Arc<RwLock<Names>>,
    /// 未能配置设备名解析的网络。
    dns_failed: Mutex<BTreeSet<PublicKey>>,
    /// 子网路由的问题。
    route_notices: Mutex<Vec<String>>,
    router: std::sync::atomic::AtomicBool,
}

impl Nics {
    pub fn new(node: Arc<Node>, enabled: bool, dns_config: bool) -> Self {
        Self {
            node,
            enabled,
            dns_config,
            active: Mutex::default(),
            errors: Mutex::default(),
            names: Arc::default(),
            dns_failed: Mutex::default(),
            route_notices: Mutex::default(),
            router: Default::default(),
        }
    }

    /// 本机是否可能设置过转发规则，停止时需要撤销。
    pub fn has_router(&self) -> bool {
        self.router.load(std::sync::atomic::Ordering::Relaxed)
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
        let mut settings = self.node.watch_settings();
        let mut known = BTreeSet::new();
        let mut routes = Routes::default();
        // 清理上次运行留下的解析规则
        if self.dns_config {
            platform::dns_remove(None).await;
        }
        loop {
            changed.borrow_and_update();
            let desired = self.desired();
            *self.names.write().unwrap() = Names::build(&self.node);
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
                for a in &removed {
                    tracing::info!("移除虚拟网卡 {}", a.name);
                    routes.forget(&a.name);
                    if self.dns_config {
                        platform::dns_remove(Some(&a.name)).await;
                    }
                }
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
            self.dns_failed.lock().unwrap().retain(|id| desired.contains_key(id));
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
                        let own = addresses
                            .ipv4
                            .map(|a| IpAddr::V4(a.0))
                            .into_iter()
                            .chain([addresses.ipv6.into()]);
                        let own = own.collect();
                        let task =
                            tokio::spawn(forward(self.node.clone(), id, nic.clone(), own)).abort_handle();
                        let server = addresses.ipv4.map_or(IpAddr::V6(addresses.ipv6), |a| a.0.into());
                        let dns = tokio::spawn(crate::dns::serve(self.names.clone(), server)).abort_handle();
                        self.errors.lock().unwrap().remove(&id);
                        let active = Active { addresses, name, nic, task, dns, domain: None };
                        self.active.lock().unwrap().insert(id, active);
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
            self.configure_dns().await;
            let nics = self.active.lock().unwrap().iter().map(|(id, a)| (*id, a.name.clone())).collect();
            routes.apply(&self.node, &nics).await;
            self.router.fetch_or(routes.routing(), std::sync::atomic::Ordering::Relaxed);
            let mut notices: Vec<_> = routes
                .skipped
                .iter()
                .map(|s| format!("其他成员发布的网段 {s} 与本机所在局域网重叠，无法访问"))
                .collect();
            notices.extend(
                routes.public.iter().map(|s| format!("其他成员发布的网段 {s} 不是私有地址，未添加路由")),
            );
            notices.extend(
                routes.failed.iter().map(|r| format!("未能添加到网段 {} 的路由，正在重试", r.subnet)),
            );
            notices.extend(routes.router_error.iter().map(|e| format!("未能为其他成员转发到本机网段：{e}")));
            *self.route_notices.lock().unwrap() = notices;
            settings.borrow_and_update();
            tokio::select! {
                _ = changed.changed() => {}
                _ = settings.changed() => {}
                _ = tokio::time::sleep(RETRY) => {}
            }
        }
    }

    /// 让系统把各网络域名的查询交给本机。域名变化时重新设置，失败时稍后重试。
    async fn configure_dns(&self) {
        if !self.dns_config {
            return;
        }
        let domains = self.names.read().unwrap().domains.clone();
        let todo: Vec<_> = self
            .active
            .lock()
            .unwrap()
            .iter()
            .filter_map(|(id, a)| {
                let domain = domains.get(id)?;
                let server = a.addresses.ipv4.map_or(IpAddr::V6(a.addresses.ipv6), |v| v.0.into());
                (a.domain.as_ref() != Some(domain)).then(|| (*id, a.name.clone(), domain.clone(), server))
            })
            .collect();
        for (id, nic, domain, server) in todo {
            if platform::dns_configure(&nic, &domain, server).await {
                tracing::info!("设备名解析已启用：*.{domain}");
                self.dns_failed.lock().unwrap().remove(&id);
                if let Some(a) = self.active.lock().unwrap().get_mut(&id) {
                    a.domain = Some(domain);
                }
            } else if self.dns_failed.lock().unwrap().insert(id) {
                tracing::warn!("未能配置 *.{domain} 的解析，只能用 IP 地址访问该网络的设备");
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

impl Host for Nics {
    fn notices(&self) -> Vec<String> {
        let mut out: Vec<_> = self.errors.lock().unwrap().values().cloned().collect();
        if !self.dns_failed.lock().unwrap().is_empty() {
            let hint = match () {
                _ if cfg!(windows) => "请检查 DNS Client 服务",
                _ if cfg!(target_os = "macos") => "无法写入 /etc/resolver",
                _ => "需要 systemd-resolved",
            };
            out.push(format!("未能配置设备名解析，只能用 IP 地址访问（{hint}）"));
        }
        out.extend(self.route_notices.lock().unwrap().iter().cloned());
        out
    }

    fn names(&self) -> Names {
        self.names.read().unwrap().clone()
    }

    fn interface(&self, network: &PublicKey) -> Option<String> {
        self.active.lock().unwrap().get(network).map(|a| a.name.clone())
    }

    fn local_subnets(&self) -> Vec<Subnet> {
        let own: Vec<_> = self.active.lock().unwrap().values().map(|a| a.name.clone()).collect();
        crate::routes::local_subnets(&own)
    }
}

/// Linux 的网卡名最多 15 个字符。macOS 不使用这个名字，由系统分配 `utunN`。
pub fn interface_name(network: &PublicKey) -> String {
    let id = network.to_string();
    if cfg!(windows) { format!("OpenFarLink-{}", &id[..8]) } else { format!("ofl-{}", &id[..8]) }
}

fn guid(network: &PublicKey) -> [u8; 16] {
    *network.as_bytes().first_chunk().expect("长度固定")
}

/// 把本机发出的包交给节点。
///
/// macOS 的 utun 是点对点网卡，发往本机虚拟地址的包也会从网卡发出，而不是由系统在本机处理，
/// 本机因此访问不到自己的设备名解析服务。这些包写回网卡，由系统当作收到的包处理。
async fn forward(node: Arc<Node>, network: PublicKey, nic: Arc<VirtualNic>, own: Vec<IpAddr>) {
    let mut buf = vec![0; 65536];
    loop {
        match nic.recv(&mut buf).await {
            Ok(n) if ofl_net::addresses(&buf[..n]).is_some_and(|(_, to)| own.contains(&to)) => {
                let _ = nic.send(&buf[..n]).await;
            }
            // 对方未连接时丢弃，由上层协议重传
            Ok(n) => drop(node.send(&network, &buf[..n])),
            Err(e) => {
                tracing::warn!("读取虚拟网卡失败：{e}");
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
}
