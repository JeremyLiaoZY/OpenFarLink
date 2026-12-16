//! 节点的启动、停止和请求处理。

use std::{
    net::IpAddr,
    path::Path,
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant},
};

use anyhow::bail;
use ofl_api::{Request, Response};
use ofl_net::VirtualNic;
use ofl_node::{Config, Incoming, Node, Settings, Store};
use ofl_service::{Forwards, Host, Service};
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
    node: Arc<Node>,
    plan: RwLock<Plan>,
    nic: watch::Sender<Option<Arc<VirtualNic>>>,
    recheck: Notify,
    /// 更正过源地址的连接（设计 3.3）。
    flows: Mutex<Flows>,
    listener: Listener,
}

/// 手机合用一张虚拟网卡，暂不支持设备名，也不共享局域网。
struct Phone;

impl Host for Phone {}

/// 运行中的节点。
pub struct Core {
    runtime: Runtime,
    service: Service,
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
        config.settings = settings;
        Self::run(config, listener)
    }

    fn run(config: Config, listener: Listener) -> anyhow::Result<Self> {
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?;
        let (node, incoming) = runtime.block_on(ofl_service::start(config, false))?;
        let node = Arc::new(node);
        let service = Service {
            node: node.clone(),
            host: Arc::new(Phone),
            forwards: Forwards::start(node.clone(), None),
            public_only: false,
        };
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
        Ok(Self { runtime, service, shared })
    }

    /// 虚拟网卡应有的配置。
    pub fn plan(&self) -> Plan {
        self.shared.plan.read().unwrap().clone()
    }

    /// 换用新的虚拟网卡，旧的随即关闭。
    #[cfg(target_os = "android")]
    pub fn set_tun(&self, fd: Option<std::os::fd::OwnedFd>) -> anyhow::Result<()> {
        use anyhow::Context;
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
        if !supported(&request) {
            bail!("手机端不支持该操作");
        }
        let mut response = self.service.execute(request)?;
        if let Response::Status(status) = &mut response {
            // 本机的证书状态由界面另行说明，这里只保留虚拟网卡的提示
            status.notices = self.shared.plan.read().unwrap().notices.clone();
        }
        Ok(response)
    }

    /// 通知各对端后停止。
    pub fn stop(self) {
        self.shared.nic.send_replace(None);
        self.runtime.block_on(self.shared.node.shutdown());
        self.runtime.shutdown_timeout(Duration::from_secs(2));
    }
}

/// 手机端用得到的请求和设置。
fn supported(request: &Request) -> bool {
    match request {
        Request::Status
        | Request::Join { .. }
        | Request::CancelJoin { .. }
        | Request::PairJoin { .. }
        | Request::PairCancel
        | Request::Leave { .. }
        | Request::Settings => true,
        Request::Set { key, .. } => matches!(&key[..], "device-name" | "use-public-nodes" | "relay-mode"),
        _ => false,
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

    fn config(dir: &TempDir) -> Config {
        let store = Store::open(&dir.0).unwrap();
        let mut c = Config::new(store.key("device.key").unwrap(), store.key("node.key").unwrap());
        c.listen = "127.0.0.1:0".parse().unwrap();
        (c.ipv6, c.builtin_seeds, c.store) = (false, false, Some(store));
        c.settings.port_mapping = false;
        c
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
        let admin = Core::run(config(&admin_dir), Arc::new(|_| ())).unwrap();
        let range = ("10.77.1.0".parse().unwrap(), 24);
        let net = admin.shared.node.create_network("home", Some(range)).unwrap();
        let node = format!("{}@127.0.0.1:{}", admin.shared.node.node_id(), admin.shared.node.port());
        let nodes = vec![ofl_node::settings::parse_node(&node).unwrap()];
        admin.shared.node.set_policy(&net, |p| p.nodes = nodes).unwrap();
        let options = InviteOptions { preauthorized: true, ..Default::default() };
        let link = admin.shared.node.invite(&net, options).unwrap();

        let phone = Core::run(config(&dir), listener.clone()).unwrap();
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

        let phone = Core::run(config(&dir), listener).unwrap();
        let Response::Status(status) = phone.request(Request::Status) else { panic!() };
        assert_eq!((status.networks.len(), status.networks[0].name.as_str()), (1, "home"));
        assert!(!phone.plan().addresses.is_empty());
        phone.stop();
        admin.stop();
    }
}
