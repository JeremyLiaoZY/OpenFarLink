//! 转发不能被滥用：只有出示相同票据的两端才能互通，旁人无法插入，设定的速率上限确实生效
//! （设计文档 6.9、第 12 节）。

use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use bytes::{BufMut, BytesMut};
use noq::{Connection, RecvStream, SendStream};
use ofl_assist::{Assist, Config, Usage};
use ofl_discovery::Directory;
use ofl_identity::{PublicKey, SecretKey, random};
use ofl_proto::{
    ALPN_NODE, DATAGRAM_RELAY_IN, DATAGRAM_RELAY_OUT,
    message::{Event, Mail, Register, RelayOpen, Request, event, request},
};
use ofl_transport::{Route, Transport, recv_message, send_message};

struct Server {
    assist: Arc<Assist>,
    addr: SocketAddr,
    id: PublicKey,
}

async fn server(config: Config) -> Server {
    server_with(config, Usage::default()).await
}

async fn server_with(config: Config, usage: Usage) -> Server {
    let key = SecretKey::generate();
    let (transport, _probes) =
        Transport::bind(&["127.0.0.1:0".parse().unwrap()], &[(ALPN_NODE, &key)]).unwrap();
    let addr = transport.mux.socket_addr(0).unwrap();
    let directory = Arc::new(Mutex::new(Directory::default()));
    let assist = Assist::new(key.public(), transport.clone(), directory, 0, config, usage);
    let serving = assist.clone();
    tokio::spawn(async move {
        // 让探测通道保持打开
        let _probes = _probes;
        while let Some(handshake) = transport.accept().await {
            let assist = serving.clone();
            tokio::spawn(async move {
                if let Ok(conn) = handshake.complete().await {
                    let _ = assist.serve(conn).await;
                }
            });
        }
    });
    Server { assist, addr, id: key.public() }
}

/// 以陌生人身份登记的设备。
struct Client {
    conn: Connection,
    send: SendStream,
    recv: RecvStream,
    _transport: Transport,
}

impl Client {
    async fn new(s: &Server) -> Self {
        let (transport, _) = Transport::bind(&["127.0.0.1:0".parse().unwrap()], &[]).unwrap();
        let route = Route::Direct { sock: 0, addr: s.addr };
        let conn = transport.connect(&SecretKey::generate(), route, s.id, ALPN_NODE).await.unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let register = Register { version: ofl_proto::message::VERSION, ..Default::default() };
        send_message(&mut send, &Request::from(request::Kind::Register(register))).await.unwrap();
        let first: Event = recv_message(&mut recv).await.unwrap();
        let Some(event::Kind::Registered(r)) = first.kind else { panic!("没有登记成功") };
        assert!(r.relay, "节点应愿意为陌生人转发");
        Self { conn, send, recv, _transport: transport }
    }

    /// 出示票据，返回通道号。对方没有出示相同票据时得不到通道。
    async fn open(&mut self, ticket: [u8; 16]) -> Option<u32> {
        let open = RelayOpen { ticket: ticket.to_vec() };
        send_message(&mut self.send, &Request::from(request::Kind::RelayOpen(open))).await.unwrap();
        let wait = async {
            loop {
                let e: Event = recv_message(&mut self.recv).await.ok()?;
                match e.kind {
                    Some(event::Kind::RelayReady(r)) => return Some(r.channel),
                    Some(event::Kind::RelayRefused(_)) => return None,
                    _ => {}
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(2), wait).await.ok().flatten()
    }

    fn send(&self, channel: u32, len: usize) {
        let mut b = BytesMut::with_capacity(5 + len);
        b.put_u8(DATAGRAM_RELAY_OUT);
        b.put_u32(channel);
        b.put_bytes(7, len);
        let _ = self.conn.send_datagram(b.freeze());
    }

    /// 在限定时间内收到的转发数据报数量。
    async fn received(&self, within: Duration) -> usize {
        let mut n = 0;
        let counting = async {
            while let Ok(d) = self.conn.read_datagram().await {
                if d.first() == Some(&DATAGRAM_RELAY_IN) {
                    n += 1;
                }
            }
        };
        let _ = tokio::time::timeout(within, counting).await;
        n
    }
}

fn config() -> Config {
    Config { strangers: true, stranger_relay: true, allow_private: true, ..Config::default() }
}

#[tokio::test(flavor = "multi_thread")]
async fn only_matching_tickets_are_joined() {
    let s = server(config()).await;
    let (mut a, mut b, mut c) = (Client::new(&s).await, Client::new(&s).await, Client::new(&s).await);

    // 只有一方出示，或双方票据不同，都不会建立通道
    let (lone, other) = (random(), random());
    let (x, y) = tokio::join!(a.open(lone), b.open(other));
    assert_eq!((x, y), (None, None));
    assert_eq!(s.assist.stats().relays, 0);

    let ticket = random();
    let (x, y) = tokio::join!(a.open(ticket), b.open(ticket));
    let channel = x.expect("应建立通道");
    assert_eq!(y, Some(channel));
    assert_eq!(s.assist.stats().stranger_relays, 1);

    // 两端互通
    a.send(channel, 100);
    assert_eq!(b.received(Duration::from_millis(500)).await, 1);
    // 第三方知道通道号也无法插入，用过的票据不能再用
    c.send(channel, 100);
    let (to_a, to_b) =
        tokio::join!(a.received(Duration::from_millis(500)), b.received(Duration::from_millis(500)));
    assert_eq!((to_a, to_b), (0, 0));
    assert_eq!(c.open(ticket).await, None);
}

#[tokio::test(flavor = "multi_thread")]
async fn session_rate_is_enforced() {
    let rate = 100_000.0;
    let s = server(Config { relay_session_rate: rate, ..config() }).await;
    let (mut a, mut b) = (Client::new(&s).await, Client::new(&s).await);
    let ticket = random();
    let (x, _) = tokio::join!(a.open(ticket), b.open(ticket));
    let channel = x.unwrap();
    let receiving = b.received(Duration::from_millis(1500));
    let sending = async {
        // 0.5 秒内发出约 400 KB，远超每秒 100 KB
        for _ in 0..10 {
            (0..40).for_each(|_| a.send(channel, 1000));
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    let (got, _) = tokio::join!(receiving, sending);
    // 突发 64 KB 加上约 0.5 秒的配额，再留出余量
    assert!((60..=140).contains(&got), "收到 {got} 个包");
    assert!(s.assist.stats().relay_month_bytes < 200_000);
}

fn period() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() / (30 * 86_400)
}

/// 上个周期用完流量后，进入新周期即恢复服务，不需要有新的流量来触发。
#[tokio::test(flavor = "multi_thread")]
async fn exhausted_quota_resets_next_period() {
    let full = config().stranger_monthly;
    let s = server_with(config(), Usage { period: period() - 1, bytes: full, relay: 0 }).await;
    Client::new(&s).await;
    assert!(s.assist.stats().month_bytes < full);

    // 本周期已用完时仍然拒绝
    let s = server_with(config(), Usage { period: period(), bytes: full, relay: 0 }).await;
    let (t, _p) = Transport::bind(&["127.0.0.1:0".parse().unwrap()], &[]).unwrap();
    let route = Route::Direct { sock: 0, addr: s.addr };
    let conn = t.connect(&SecretKey::generate(), route, s.id, ALPN_NODE).await.unwrap();
    let (mut send, _recv) = conn.open_bi().await.unwrap();
    let register = Register { version: ofl_proto::message::VERSION, ..Default::default() };
    send_message(&mut send, &Request::from(request::Kind::Register(register))).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), conn.closed()).await.expect("应拒绝服务");
}

/// 一台陌生设备大量发送时，只用掉自己的份额，其他设备不受影响。
#[tokio::test(flavor = "multi_thread")]
async fn one_stranger_cannot_use_up_the_rate() {
    let s = server(config()).await;
    let mut a = Client::new(&s).await;
    for i in 0..60u8 {
        let mail = Mail { address: vec![i; 32], data: vec![i; 16_000] };
        send_message(&mut a.send, &Request::from(request::Kind::MailPut(mail))).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let used = s.assist.stats().month_bytes;
    assert!((100_000..200_000).contains(&used), "用掉 {used} 字节");
}

#[tokio::test(flavor = "multi_thread")]
async fn one_stranger_cannot_hold_all_relays() {
    let s = server(config()).await;
    let (mut a, mut b) = (Client::new(&s).await, Client::new(&s).await);
    let mut opened = 0;
    for _ in 0..40 {
        let ticket = random();
        let (x, _) = tokio::join!(a.open(ticket), b.open(ticket));
        match x {
            Some(_) => opened += 1,
            None => break,
        }
    }
    assert_eq!((opened, s.assist.stats().stranger_relays), (32, 32));
}
