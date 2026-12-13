//! 在本机回环上运行多个节点的公共部分。

#![allow(dead_code)]

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::Path,
    time::{Duration, Instant},
};

use ofl_identity::{PublicKey, SecretKey};
use ofl_node::{Config, Incoming, InviteOptions, Node, Settings, Store};
use ofl_transport::Route;
use tokio::sync::mpsc;

pub struct Device {
    pub node: Node,
    pub rx: mpsc::Receiver<Incoming>,
    pub key: SecretKey,
}

pub fn logging() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
}

/// 测试使用的设置：不访问真实网络环境。
pub fn settings(name: &str) -> Settings {
    Settings {
        device_name: name.into(),
        port_mapping: false,
        lan_discovery: false,
        assist_strangers: false,
        ..Settings::default()
    }
}

pub fn config(key: &SecretKey, settings: Settings) -> Config {
    Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        ipv6: false,
        settings,
        allow_private: true,
        builtin_seeds: false,
        ..Config::new(key.clone(), SecretKey::generate())
    }
}

pub async fn start(config: Config) -> Device {
    logging();
    let key = config.device.clone();
    let (node, rx) = Node::start(config).await.unwrap();
    Device { node, rx, key }
}

pub async fn device(name: &str) -> Device {
    start(config(&SecretKey::generate(), settings(name))).await
}

pub async fn device_at(name: &str, dir: &Path) -> Device {
    let store = Store::open(dir).unwrap();
    let key = store.key("device.key").unwrap();
    let node = store.key("node.key").unwrap();
    start(Config { store: Some(store), node, ..config(&key, settings(name)) }).await
}

/// 独立节点，凭口令使用。
pub async fn server(relay: bool) -> Device {
    let settings = Settings { node_password: "secret".into(), relay_members: relay, ..settings("server") };
    start(config(&SecretKey::generate(), settings)).await
}

pub fn addr(d: &Device) -> SocketAddr {
    d.node.transport().mux.socket_addr(0).unwrap()
}

pub fn node_ref(d: &Device) -> String {
    let password = d.node.settings().node_password;
    let password = if password.is_empty() { String::new() } else { format!("#{password}") };
    format!("{}@{}{password}", d.node.node_id(), addr(d))
}

pub async fn until(what: &str, limit: u64, ok: impl Fn() -> bool) -> Duration {
    let start = Instant::now();
    while !ok() {
        assert!(start.elapsed() < Duration::from_secs(limit), "等待“{what}”超时");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    start.elapsed()
}

/// 创建网络，并把 `server` 设为网络的节点。
pub fn create(admin: &Device, name: &str, server: &Device) -> PublicKey {
    let net = admin.node.create_network(name, None).unwrap();
    let nodes = vec![ofl_node::settings::parse_node(&node_ref(server)).unwrap()];
    admin.node.set_policy(&net, |p| p.nodes = nodes).unwrap();
    net
}

/// 经普通邀请加入，由管理员批准。
pub async fn invite(admin: &Device, net: &PublicKey, guest: &Device) {
    let link = admin.node.invite(net, InviteOptions::default()).unwrap();
    assert_eq!(guest.node.join(&link).unwrap(), (*net, false));
    let id = guest.node.id();
    let pending = || admin.node.networks().with(net, |n| n.requests().any(|r| r.device == id)) == Some(true);
    until("收到申请", 10, pending).await;
    assert!(guest.node.networks().view(net).is_none(), "批准前不能加入");
    admin.node.approve(net, &id, None).unwrap();
    until("加入网络", 10, || guest.node.networks().view(net).is_some()).await;
}

pub fn block(a: &Device, b: &Device, blocked: bool) {
    for (x, y) in [(a, b), (b, a)] {
        x.node.transport().mux.set_blocked(Route::Direct { sock: 0, addr: addr(y) }, blocked);
    }
}

pub fn route(a: &Device, b: &Device) -> Option<Route> {
    a.node.peer_status(&b.node.id()).and_then(|s| s.active)
}

/// 等待双方的当前路径都满足条件。
pub async fn connected(
    a: &Device,
    b: &Device,
    what: &str,
    limit: u64,
    ok: impl Fn(Route) -> bool,
) -> Duration {
    let both = || [route(a, b), route(b, a)].into_iter().all(|r| r.is_some_and(&ok));
    let start = Instant::now();
    while !both() {
        if start.elapsed() > Duration::from_secs(limit) {
            let status = [a.node.peer_status(&b.node.id()), b.node.peer_status(&a.node.id())];
            panic!("等待{what}超时：{status:#?}");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    start.elapsed()
}

pub fn direct(r: Route) -> bool {
    !r.is_relay()
}

pub fn ip(d: &Device, net: &PublicKey) -> Ipv4Addr {
    d.node.networks().view(net).unwrap().members[&d.node.id()].ipv4.unwrap()
}

/// 构造一个 IPv4 包。
pub fn packet(from: Ipv4Addr, to: Ipv4Addr, len: usize) -> Vec<u8> {
    let mut p = vec![0x45u8; len];
    p[12..16].copy_from_slice(&from.octets());
    p[16..20].copy_from_slice(&to.octets());
    p
}

pub fn send(from: &Device, to: &Device, net: &PublicKey, len: usize) -> anyhow::Result<()> {
    from.node.send(net, &packet(ip(from, net), ip(to, net), len))
}

/// 双向各发一个包，大小超过单个数据报，顺便验证分片。
pub async fn exchange(a: &mut Device, b: &mut Device, net: &PublicKey) {
    for swap in [false, true] {
        let (from, to) = if swap { (&mut *b, &mut *a) } else { (&mut *a, &mut *b) };
        while to.rx.try_recv().is_ok() {}
        send(from, to, net, 1280).unwrap();
        let got =
            tokio::time::timeout(Duration::from_secs(3), to.rx.recv()).await.expect("收包超时").unwrap();
        assert_eq!((got.network, got.from, got.packet.len()), (*net, from.node.id(), 1280));
        assert_eq!(ofl_net::addresses(&got.packet).unwrap().0, IpAddr::from(ip(from, net)));
    }
}

pub struct TempDir(pub std::path::PathBuf);

impl TempDir {
    pub fn new() -> Self {
        let name: String = ofl_identity::random::<8>().iter().map(|b| format!("{b:02x}")).collect();
        let dir = std::env::temp_dir().join(format!("ofl-test-{name}"));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
