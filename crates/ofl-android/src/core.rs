//! 节点的启动、停止和请求处理。

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::Path,
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant},
};

use anyhow::{Context, bail};
use ofl_api::{self as api, Request, Response};
use ofl_identity::{MemberKind, Standing, View};
use ofl_net::VirtualNic;
use ofl_node::{Config, Incoming, JoinState, Node, PeerStatus, Settings, Store, pair::PairState};
use ofl_transport::Route;
use tokio::{
    runtime::Runtime,
    sync::{Notify, mpsc, watch},
};

use crate::{source::Flows, tun::Plan};

/// 通知 Kotlin 重新读取，不带内容。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// 虚拟网卡的配置有变化。
    Tun,
}

pub type Listener = Arc<dyn Fn(Event) + Send + Sync>;

/// 网络变化等通知可能遗漏，定期重新计算配置。
const RECHECK: Duration = Duration::from_secs(30);

struct Shared {
    node: Node,
    plan: RwLock<Plan>,
    nic: watch::Sender<Option<Arc<VirtualNic>>>,
    recheck: Notify,
    /// 更正过源地址的连接（设计 3.3）。
    flows: Mutex<Flows>,
    listener: Listener,
}

/// 运行中的节点。
pub struct Core {
    runtime: Runtime,
    shared: Arc<Shared>,
}

impl Core {
    /// `name` 为首次运行时的设备名。
    pub fn start(dir: &Path, name: &str, listener: Listener) -> anyhow::Result<Self> {
        let store = Store::open(dir)?;
        let mut settings: Settings = store.read("settings.json")?;
        if settings.device_name.is_empty() {
            settings.device_name = name.to_string();
        }
        // 手机只使用他人的协助，自己不提供（设计 4.5）
        settings.assist_strangers = false;
        settings.relay_strangers = false;
        settings.relay_members = false;
        settings.subnet_routing = false;
        let mut config = Config::new(store.key("device.key")?, store.key("node.key")?);
        config.store = Some(store);
        Self::run(config, settings, listener)
    }

    fn run(config: Config, mut settings: Settings, listener: Listener) -> anyhow::Result<Self> {
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?;
        let (node, incoming) = runtime.block_on(async {
            for attempt in 0.. {
                // 固定端口便于对方用缓存的地址直接重连，被占用时换一个
                if settings.port == 0 {
                    settings.port = fastrand::u16(20_000..60_000);
                }
                let listen = SocketAddr::new(config.listen.ip(), settings.port);
                let config = Config { listen, settings: settings.clone(), ..config.clone() };
                match Node::start(config).await {
                    Ok(started) => return Ok(started),
                    Err(e) if attempt == 9 => return Err(e).context("启动节点失败"),
                    Err(e) => {
                        tracing::warn!("无法使用 UDP 端口 {}：{e:#}", settings.port);
                        settings.port = 0;
                    }
                }
            }
            unreachable!("循环内必定返回")
        })?;
        // 保存端口等设置，供下次使用
        node.update_settings(|_| ())?;
        let plan = RwLock::new(Plan::of(&node));
        let shared = Arc::new(Shared {
            node,
            plan,
            nic: watch::Sender::new(None),
            recheck: Notify::new(),
            flows: Mutex::default(),
            listener,
        });
        runtime.spawn(maintain(shared.clone()));
        runtime.spawn(outbound(shared.clone()));
        runtime.spawn(inbound(shared.clone(), incoming));
        Ok(Self { runtime, shared })
    }

    /// 虚拟网卡应有的配置。
    pub fn plan(&self) -> Plan {
        self.shared.plan.read().unwrap().clone()
    }

    /// 换用新的虚拟网卡，旧的随即关闭。
    #[cfg(target_os = "android")]
    pub fn set_tun(&self, fd: Option<std::os::fd::OwnedFd>) -> anyhow::Result<()> {
        let _guard = self.runtime.enter();
        let nic = fd.map(VirtualNic::from_fd).transpose().context("无法使用虚拟网卡")?;
        self.shared.nic.send_replace(nic.map(Arc::new));
        Ok(())
    }

    pub fn network_changed(&self) {
        let _guard = self.runtime.enter();
        self.shared.node.network_changed();
        self.shared.recheck.notify_one();
    }

    pub fn request(&self, request: Request) -> Response {
        let _guard = self.runtime.enter();
        self.execute(request).unwrap_or_else(|e| Response::Error { message: format!("{e:#}") })
    }

    fn execute(&self, request: Request) -> anyhow::Result<Response> {
        let node = &self.shared.node;
        match request {
            Request::Status => return Ok(Response::Status(Box::new(self.status()))),
            Request::Join { link } => {
                let (network, joined) = node.join(link.trim())?;
                return Ok(Response::Joined {
                    network: network.to_string(),
                    waiting: !joined,
                    fingerprint: node.id().fingerprint(),
                });
            }
            Request::CancelJoin { network } => node.cancel_join(&parse_id(&network)?)?,
            Request::PairJoin { code } => node.pair_join(&code)?,
            Request::PairCancel => node.cancel_pairing()?,
            Request::Leave { network } => node.leave(&parse_id(&network)?)?,
            Request::Settings => {
                let s = node.settings();
                return Ok(Response::Settings {
                    settings: serde_json::json!({
                        "device_name": s.device_name,
                        "use_public_nodes": s.use_public_nodes,
                        "relay_mode": s.relay_mode,
                    }),
                });
            }
            Request::Set { key, value } => node.try_update_settings(|s| change(s, &key, &value))?,
            _ => bail!("手机端不支持该操作"),
        }
        Ok(Response::Done)
    }

    fn status(&self) -> api::Status {
        let node = &self.shared.node;
        let me = node.id();
        let peers = node.status();
        let networks = node.networks().each(|id, n| {
            let genesis = n.view.genesis.as_ref();
            api::Network {
                id: id.to_string(),
                name: genesis.map(|g| g.name.clone()).unwrap_or_default(),
                range: genesis
                    .map(|g| format!("{}/{}", Ipv4Addr::from(g.ipv4), g.prefix))
                    .unwrap_or_default(),
                standing: standing_name(n.view.standing(&me)).into(),
                members: n
                    .view
                    .members
                    .values()
                    .map(|m| member(&n.view, m, &me, peers.iter().find(|p| p.id == m.device)))
                    .collect(),
                ..Default::default()
            }
        });
        let notices = self.shared.plan.read().unwrap().notices.clone();
        api::Status {
            version: env!("CARGO_PKG_VERSION").into(),
            device: me.to_string(),
            name: node.settings().device_name,
            fingerprint: me.fingerprint(),
            networks,
            joins: node
                .joins()
                .into_iter()
                .map(|(id, name, state)| api::Join {
                    network: id.to_string(),
                    name,
                    error: match state {
                        JoinState::Waiting => None,
                        JoinState::Failed(e) => Some(e),
                    },
                })
                .collect(),
            pairing: node.pairing().map(|p| {
                let (state, detail) = match p.state {
                    PairState::Waiting => ("waiting", String::new()),
                    PairState::Done(d) => ("done", d),
                    PairState::Failed(e) => ("failed", e),
                };
                api::Pairing {
                    host: p.host,
                    code: p.code,
                    network: p.network.map(|n| n.to_string()),
                    expires: p.expires,
                    state: state.into(),
                    detail,
                }
            }),
            notices,
            ..Default::default()
        }
    }

    /// 通知各对端后停止。
    pub fn stop(self) {
        self.shared.nic.send_replace(None);
        self.runtime.block_on(self.shared.node.shutdown());
        self.runtime.shutdown_timeout(Duration::from_secs(2));
    }
}

fn parse_id(id: &str) -> anyhow::Result<ofl_identity::PublicKey> {
    id.parse().ok().context("网络 ID 无效")
}

/// 只允许修改手机端用得到的设置。
fn change(settings: &mut Settings, key: &str, value: &str) -> anyhow::Result<()> {
    match key {
        "device-name" => {
            let name = ofl_identity::state::clean_name(value);
            if name.is_empty() {
                bail!("设备名不能为空");
            }
            settings.device_name = name;
        }
        "use-public-nodes" => settings.use_public_nodes = value == "on",
        "relay-mode" => {
            settings.relay_mode =
                serde_json::from_value(value.into()).with_context(|| format!("“{value}”不是有效的值"))?;
        }
        _ => bail!("手机端不支持该操作"),
    }
    Ok(())
}

fn standing_name(s: Standing) -> &'static str {
    match s {
        Standing::Member => "member",
        Standing::Revoked => "revoked",
        Standing::Expired => "expired",
        Standing::Suspended => "suspended",
        _ => "none",
    }
}

fn route_info(view: &View, route: Route) -> api::RouteInfo {
    let (kind, detail) = match route {
        Route::Direct { addr, .. } => ("direct", addr.to_string()),
        Route::Tcp { addr, .. } => ("tcp", addr.to_string()),
        Route::Relay { via, member: true, .. } => {
            let name = view.members.get(&via).map(|m| m.name.clone()).filter(|n| !n.is_empty());
            ("member", name.unwrap_or_else(|| via.to_string()[..8].into()))
        }
        Route::Relay { via, member: false, .. } => ("node", via.to_string()[..8].into()),
    };
    api::RouteInfo { kind: kind.into(), detail }
}

fn member(
    view: &View,
    m: &ofl_identity::Member,
    me: &ofl_identity::PublicKey,
    peer: Option<&PeerStatus>,
) -> api::Member {
    let path = peer.and_then(|p| p.active);
    let rtt = peer.and_then(|p| p.paths.iter().find(|x| Some(x.0) == p.active)).map(|x| x.1);
    api::Member {
        id: m.device.to_string(),
        name: m.name.clone(),
        fingerprint: m.device.fingerprint(),
        ipv4: m.ipv4.filter(|_| !m.ipv4_conflict).map(|ip| ip.to_string()),
        ipv6: m.ipv6.to_string(),
        subnets: m.active_subnets.iter().map(ToString::to_string).collect(),
        me: m.device == *me,
        owner: m.owner.clone(),
        admin: m.admin,
        standing: if m.kind == MemberKind::Provisional { "provisional" } else { "member" }.into(),
        expires: m.expires,
        path: path.map(|r| match r {
            Route::Direct { addr, .. } => format!("直连 {addr}"),
            r => r.to_string(),
        }),
        rtt_ms: rtt.map(|d| d.as_secs_f64() * 1000.0),
        reason: peer.and_then(|p| p.reason).map(|r| r.to_string()),
        reason_code: peer.and_then(|p| p.reason).map(|r| r.code().into()),
        route: path.map(|r| route_info(view, r)),
        ..Default::default()
    }
}

/// 成员、网段或手机所在的局域网变化后，重新计算虚拟网卡的配置。
async fn maintain(shared: Arc<Shared>) {
    let mut changed = shared.node.networks().changed.subscribe();
    loop {
        changed.borrow_and_update();
        let new = Plan::of(&shared.node);
        // 写锁不能在通知时持有，对方会立即读取
        let differs = {
            let mut plan = shared.plan.write().unwrap();
            let differs = (&plan.addresses, &plan.routes) != (&new.addresses, &new.routes);
            *plan = new;
            differs
        };
        if differs {
            (shared.listener)(Event::Tun);
        }
        tokio::select! {
            _ = changed.changed() => {}
            _ = shared.recheck.notified() => {}
            _ = tokio::time::sleep(RECHECK) => {}
        }
    }
}

/// 把手机发出的包交给对应的网络。
async fn outbound(shared: Arc<Shared>) {
    let mut nics = shared.nic.subscribe();
    let mut buf = vec![0; 65536];
    loop {
        let nic = nics.borrow_and_update().clone();
        let Some(nic) = nic else {
            if nics.changed().await.is_err() {
                return;
            }
            continue;
        };
        let read = tokio::select! {
            r = nic.recv(&mut buf) => r,
            _ = nics.changed() => continue,
        };
        match read {
            Ok(len) => send(&shared, &mut buf[..len]),
            Err(e) => {
                tracing::warn!("读取虚拟网卡失败：{e}");
                drop(nic);
                // 系统可能已撤销网卡，等待换用新的
                if nics.changed().await.is_err() {
                    return;
                }
            }
        }
    }
}

fn send(shared: &Shared, packet: &mut [u8]) {
    let Some((from, to)) = ofl_net::addresses(packet) else { return };
    let (network, home) = {
        let plan = shared.plan.read().unwrap();
        let Some(network) = plan.network_of(to) else { return };
        let wrong = matches!(from, IpAddr::V4(_)) && !plan.is_home(from, &network);
        (network, wrong.then(|| plan.home_v4(&network)).flatten())
    };
    // IPv6 由系统按最长前缀选择，不会选错
    if let Some(home) = home {
        shared.flows.lock().unwrap().outbound(packet, home, Instant::now());
    }
    // 未连接时丢弃，由上层协议重发
    let _ = shared.node.send(&network, packet);
}

async fn inbound(shared: Arc<Shared>, mut incoming: mpsc::Receiver<Incoming>) {
    while let Some(p) = incoming.recv().await {
        let nic = shared.nic.borrow().clone();
        if let Some(nic) = nic {
            let restored = {
                let mut flows = shared.flows.lock().unwrap();
                (!flows.is_empty()).then(|| {
                    let mut packet = p.packet.to_vec();
                    flows.inbound(&mut packet, Instant::now());
                    packet
                })
            };
            let _ = nic.send(restored.as_deref().unwrap_or(&p.packet)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use ofl_node::InviteOptions;

    use super::*;

    struct TempDir(std::path::PathBuf);

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn config(dir: &TempDir) -> (Config, Settings) {
        let store = Store::open(&dir.0).unwrap();
        let mut c = Config::new(store.key("device.key").unwrap(), store.key("node.key").unwrap());
        c.listen = "127.0.0.1:0".parse().unwrap();
        (c.ipv6, c.builtin_seeds, c.store) = (false, false, Some(store));
        (c, Settings { port_mapping: false, ..Default::default() })
    }

    /// 加入网络后得到虚拟网卡的配置并通知界面，重启后仍在网络中。
    #[test]
    fn joins_and_keeps_network() {
        let dir = |n| TempDir(std::env::temp_dir().join(format!("ofl-android-{n}-{}", fastrand::u64(..))));
        let (admin_dir, dir) = (dir("a"), dir("b"));
        let events = Arc::new(AtomicUsize::new(0));
        let count = events.clone();
        let listener: Listener = Arc::new(move |_| {
            count.fetch_add(1, Ordering::Relaxed);
        });
        let (c, s) = config(&admin_dir);
        let admin = Core::run(c, s, Arc::new(|_| ())).unwrap();
        let range = ("10.77.1.0".parse().unwrap(), 24);
        let net = admin.shared.node.create_network("home", Some(range)).unwrap();
        let node = format!("{}@127.0.0.1:{}", admin.shared.node.node_id(), admin.shared.node.port());
        let nodes = vec![ofl_node::settings::parse_node(&node).unwrap()];
        admin.shared.node.set_policy(&net, |p| p.nodes = nodes).unwrap();
        let options = InviteOptions { preauthorized: true, ..Default::default() };
        let link = admin.shared.node.invite(&net, options).unwrap();

        let (c, s) = config(&dir);
        let phone = Core::run(c, s, listener.clone()).unwrap();
        assert!(phone.plan().addresses.is_empty());
        assert!(matches!(
            phone.request(Request::Create { name: "x".into(), range: None }),
            Response::Error { .. }
        ));
        let set =
            |key: &str, value: &str| phone.request(Request::Set { key: key.into(), value: value.into() });
        assert_eq!(set("device-name", "  手机 "), Response::Done);
        assert_eq!(set("relay-mode", "members"), Response::Done);
        for (key, value) in [("device-name", " "), ("relay-mode", "x"), ("assist-strangers", "on")] {
            assert!(matches!(set(key, value), Response::Error { .. }), "{key}");
        }
        let Response::Settings { settings } = phone.request(Request::Settings) else { panic!() };
        assert_eq!((&settings["device_name"], &settings["relay_mode"]), (&"手机".into(), &"members".into()));
        let joined = phone.request(Request::Join { link });
        assert!(matches!(joined, Response::Joined { waiting: false, .. }), "{joined:?}");
        let end = std::time::Instant::now() + Duration::from_secs(10);
        while phone.plan().addresses.is_empty() || events.load(Ordering::Relaxed) == 0 {
            assert!(std::time::Instant::now() < end, "应得到虚拟地址并通知界面");
            std::thread::sleep(Duration::from_millis(50));
        }
        let plan = phone.plan();
        assert_eq!(plan.network_of("10.77.1.1".parse().unwrap()), Some(net));
        phone.stop();

        let (c, s) = config(&dir);
        let phone = Core::run(c, s, listener).unwrap();
        let Response::Status(status) = phone.request(Request::Status) else { panic!() };
        assert_eq!((status.networks.len(), status.networks[0].name.as_str()), (1, "home"));
        assert!(!phone.plan().addresses.is_empty());
        phone.stop();
        admin.stop();
    }
}
