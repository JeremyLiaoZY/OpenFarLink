//! 在本机回环上运行多个节点，验证连接、切换、转发和访问控制。

use std::{
    net::SocketAddr,
    time::{Duration, Instant},
};

use bytes::Bytes;
use ofl_identity::{PublicKey, SecretKey};
use ofl_node::{Config, Node};
use ofl_transport::Route;
use tokio::sync::mpsc;

type Packets = mpsc::Receiver<(PublicKey, Bytes)>;

struct Net {
    _helper: Node,
    a: Node,
    b: Node,
    a_rx: Packets,
    b_rx: Packets,
}

fn config(key: &SecretKey) -> Config {
    Config { listen: "127.0.0.1:0".parse().unwrap(), ipv6: false, ..Config::new(key.clone()) }
}

fn addr(node: &Node) -> SocketAddr {
    node.transport().mux.socket_addr(0).unwrap()
}

async fn helper(relay: bool) -> Node {
    let assist = Some(ofl_assist::Config { relay, ..Default::default() });
    Node::start(Config { assist, ..config(&SecretKey::generate()) }).await.unwrap().0
}

/// `block_direct` 为真时，从一开始就切断两台设备之间的直连。
async fn net(relay: bool, block_direct: bool) -> Net {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    let helper = helper(relay).await;
    let (ka, kb) = (SecretKey::generate(), SecretKey::generate());
    let home = Some((helper.id(), addr(&helper)));
    let (a, a_rx) = Node::start(Config { home, peers: vec![kb.public()], ..config(&ka) }).await.unwrap();
    let (b, b_rx) = Node::start(Config { home, peers: vec![ka.public()], ..config(&kb) }).await.unwrap();
    let net = Net { _helper: helper, a, b, a_rx, b_rx };
    net.block_direct(block_direct);
    net
}

impl Net {
    fn block_direct(&self, blocked: bool) {
        for (x, y) in [(&self.a, &self.b), (&self.b, &self.a)] {
            x.transport().mux.set_blocked(Route::Direct { sock: 0, addr: addr(y) }, blocked);
        }
    }

    fn active(&self) -> [Option<Route>; 2] {
        [&self.a, &self.b].map(|n| n.status()[0].active)
    }

    async fn wait(&self, what: &str, limit: u64, ok: impl Fn(Route) -> bool) -> Duration {
        let start = Instant::now();
        while !self.active().iter().all(|r| r.is_some_and(&ok)) {
            assert!(start.elapsed() < Duration::from_secs(limit), "等待{what}超时：{:?}", self.active());
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        start.elapsed()
    }

    /// 双向各发一个包，大小超过单个数据报，顺便验证分片。
    async fn exchange(&mut self) {
        let packet = [0x45u8; 1280];
        for (from, to, rx) in [(&self.a, &self.b, &mut self.b_rx), (&self.b, &self.a, &mut self.a_rx)] {
            while rx.try_recv().is_ok() {}
            from.send(&to.id(), &packet).unwrap();
            let (id, got) =
                tokio::time::timeout(Duration::from_secs(3), rx.recv()).await.expect("收包超时").unwrap();
            assert_eq!((id, &got[..]), (from.id(), &packet[..]));
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn connects_directly() {
    let mut net = net(false, false).await;
    let took = net.wait("直连", 10, |r| !r.is_relay()).await;
    println!("直连用时 {took:?}");
    net.exchange().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn relays_when_direct_is_impossible() {
    let mut net = net(true, true).await;
    let took = net.wait("转发", 15, |r| r.is_relay()).await;
    println!("转发用时 {took:?}");
    net.exchange().await;
}

/// 直连中断后改用转发，恢复后切回直连，期间始终是同一条 QUIC 连接。
#[tokio::test(flavor = "multi_thread")]
async fn fails_over_to_relay_and_back() {
    let mut net = net(true, false).await;
    net.wait("直连", 10, |r| !r.is_relay()).await;
    // 等备用转发路径就绪
    let start = Instant::now();
    while net.a.status()[0].paths.len() < 2 {
        assert!(start.elapsed() < Duration::from_secs(10), "没有备用转发路径");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    net.exchange().await;

    net.block_direct(true);
    let mut seq = 0u32;
    let (mut last, mut longest) = (Instant::now(), Duration::ZERO);
    let (mut sent, mut got) = (0, 0);
    let cut = Instant::now();
    let mut restored = None;
    while cut.elapsed() < Duration::from_secs(40) {
        seq += 1;
        // 连接若曾断开，这里会返回错误
        net.a.send(&net.b.id(), &seq.to_be_bytes()).expect("连接不应中断");
        sent += 1;
        tokio::time::sleep(Duration::from_millis(20)).await;
        while net.b_rx.try_recv().is_ok() {
            got += 1;
            longest = longest.max(last.elapsed());
            last = Instant::now();
        }
        let active = net.active();
        if restored.is_none() && active.iter().all(|r| r.is_some_and(|r| r.is_relay())) {
            println!("切换到转发用时 {:?}", cut.elapsed());
            net.block_direct(false);
            restored = Some(Instant::now());
        }
        if let Some(t) = restored
            && active.iter().all(|r| r.is_some_and(|r| !r.is_relay()))
        {
            println!("恢复直连用时 {:?}", t.elapsed());
            println!("最长中断 {longest:?}，发送 {sent}，收到 {got}");
            assert!(longest < Duration::from_secs(3), "中断过长：{longest:?}");
            net.exchange().await;
            return;
        }
    }
    panic!("未能恢复直连：{:?}", net.active());
}

#[tokio::test(flavor = "multi_thread")]
async fn rejects_unknown_device() {
    let key = SecretKey::generate();
    let peer = SecretKey::generate().public();
    let (node, _rx) = Node::start(Config { peers: vec![peer], ..config(&key) }).await.unwrap();
    let (stranger, _probes) =
        ofl_transport::Transport::bind(SecretKey::generate(), &["127.0.0.1:0".parse().unwrap()], &[])
            .unwrap();
    let route = Route::Direct { sock: 0, addr: addr(&node) };

    // 对方密钥与预期不符时，握手失败
    let wrong = SecretKey::generate().public();
    let error = stranger.connect(route, wrong, ofl_proto::ALPN_PEER).await.unwrap_err();
    assert!(format!("{error:#}").contains(&key.public().to_string()), "{error:#}");

    // 对方 ID 不能填成本机
    assert!(Node::start(Config { peers: vec![key.public()], ..config(&key) }).await.is_err());

    // 陌生设备能完成握手，但随即被关闭，不会建立业务连接
    let conn = stranger.connect(route, key.public(), ofl_proto::ALPN_PEER).await.unwrap();
    let reason = tokio::time::timeout(Duration::from_secs(3), conn.closed()).await.expect("应被关闭");
    assert!(reason.to_string().contains("not a member"), "{reason}");
    assert_eq!(node.status()[0].active, None);
}

/// 对方在运行中新增的套接字上发起连接，不经过主套接字。对应端口碰撞成功后的情形。
#[tokio::test(flavor = "multi_thread")]
async fn accepts_path_on_extra_socket() {
    let (ka, kb) = (SecretKey::generate(), SecretKey::generate());
    let local: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let (a, _pa) = ofl_transport::Transport::bind(ka, &[local], &[]).unwrap();
    let (b, _pb) = ofl_transport::Transport::bind(kb.clone(), &[local], &[ofl_proto::ALPN_PEER]).unwrap();
    let extra_a = a.mux.add_socket(local).unwrap();
    let extra_b = b.mux.add_socket(local).unwrap();
    let server = b.clone();
    let accepted = tokio::spawn(async move { server.accept().await.unwrap().await.unwrap() });
    let first = Route::Direct { sock: extra_a, addr: b.mux.socket_addr(extra_b).unwrap() };
    let conn = a.connect(first, kb.public(), ofl_proto::ALPN_PEER).await.unwrap();
    let remote = accepted.await.unwrap();

    let paths = ofl_transport::Paths::new(a.mux.clone(), &conn);
    let _remote_paths = ofl_transport::Paths::new(b.mux.clone(), &remote);
    let second = Route::Direct { sock: 0, addr: b.mux.socket_addr(0).unwrap() };
    paths.add(second).await.unwrap();
    a.mux.set_blocked(first, true);
    let start = Instant::now();
    while paths.list().len() != 1 {
        assert!(start.elapsed() < Duration::from_secs(10), "{:?}", paths.list());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(paths.active(), Some(second), "{:?}", paths.list());
    conn.send_datagram(Bytes::from_static(b"hi")).unwrap();
    let got = tokio::time::timeout(Duration::from_secs(3), remote.read_datagram()).await.unwrap().unwrap();
    assert_eq!(&got[..], b"hi");
}
