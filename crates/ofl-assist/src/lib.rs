//! 为其他设备提供的协助：转交协调消息、地址探测、转发密文（设计文档 6.4、6.9）。
//!
//! 本 crate 处理来自陌生人的数据，不接触设备私钥和网络记录。

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Instant,
};

use anyhow::{Context, bail};
use noq::Connection;
use ofl_identity::PublicKey;
use ofl_proto::{
    DATAGRAM_RELAY,
    message::{
        Event, IntroduceFailed, Introduced, Registered, RelayReady, RelayRefused, Request, array, event,
        request,
    },
    probe::{self, Kind, Probe, ProbeKey, SessionId},
};
use ofl_transport::{MAX_RELAYED, Mux, ProbeIn, peer_key, recv_message, send_message};
use ring::rand::{SecureRandom, SystemRandom};
use tokio::sync::mpsc;

type Ticket = [u8; 16];

#[derive(Debug, Clone)]
pub struct Config {
    /// 同时协助的设备数上限。
    pub max_clients: usize,
    /// 是否转发。默认关闭，需设备主人主动开启。
    pub relay: bool,
    pub max_relays: usize,
    /// 第二个观测端口。0 表示没有。
    pub observe_port: u16,
}

impl Default for Config {
    fn default() -> Self {
        Self { max_clients: 256, relay: false, max_relays: 64, observe_port: 0 }
    }
}

struct Client {
    stable_id: usize,
    events: mpsc::Sender<Event>,
}

/// 单个设备未配对的票据数量上限。
const MAX_PENDING_TICKETS: usize = 16;
const TICKET_TTL: std::time::Duration = std::time::Duration::from_secs(30);

struct Pending {
    owner: PublicKey,
    conn: Connection,
    events: mpsc::Sender<Event>,
    since: Instant,
}

#[derive(Default)]
struct State {
    clients: HashMap<PublicKey, Client>,
    observers: HashMap<SessionId, ProbeKey>,
    pending: HashMap<Ticket, Pending>,
    /// 通道号到两端连接。
    channels: HashMap<u32, [Connection; 2]>,
}

pub struct Assist {
    mux: Arc<Mux>,
    config: Config,
    state: Mutex<State>,
}

fn random<const N: usize>() -> [u8; N] {
    let mut out = [0; N];
    SystemRandom::new().fill(&mut out).expect("系统随机数不可用");
    out
}

impl Assist {
    pub fn new(mux: Arc<Mux>, config: Config) -> Arc<Self> {
        Arc::new(Self { mux, config, state: Mutex::default() })
    }

    /// 处理地址查询。返回是否为发给本服务的包。
    pub fn handle_probe(&self, p: &ProbeIn) -> bool {
        let Some(session) = probe::peek_session(&p.data) else { return false };
        let Some(key) = self.state.lock().unwrap().observers.get(&session).copied() else { return false };
        if let Some(req) = Probe::decode(&p.data, &key)
            && req.kind == Kind::Observe
        {
            let reply = Probe { kind: Kind::Observed, session, txn: req.txn, addr: Some(p.from) };
            let _ = self.mux.send_probe(p.sock, p.from, &reply.encode(&key));
        }
        true
    }

    /// 服务一台设备，直到连接关闭。
    pub async fn serve(self: Arc<Self>, conn: Connection) -> anyhow::Result<()> {
        let id = peer_key(&conn).context("对方没有出示公钥")?;
        let (mut send, mut recv) = conn.accept_bi().await?;
        let first: Request = recv_message(&mut recv).await?;
        if !matches!(first.kind, Some(request::Kind::Register(_))) {
            bail!("首条消息必须是登记");
        }
        let session: SessionId = random();
        let key: ProbeKey = random();
        let (events, mut outbox) = mpsc::channel(64);
        {
            let mut state = self.state.lock().unwrap();
            if state.clients.len() >= self.config.max_clients && !state.clients.contains_key(&id) {
                conn.close(1u32.into(), b"busy");
                bail!("设备数已达上限");
            }
            // 同一设备重新连接时，新连接取代旧连接
            state.clients.insert(id, Client { stable_id: conn.stable_id(), events: events.clone() });
            state.observers.insert(session, key);
        }
        tracing::info!("设备 {id:?} 已登记");

        let observed = match ofl_transport::remote_route(&self.mux, &conn) {
            Some(ofl_transport::Route::Direct { addr, .. }) => addr.to_string(),
            _ => String::new(),
        };
        let registered = Registered {
            observed,
            observe_session: session.to_vec(),
            observe_key: key.to_vec(),
            observe_port: self.config.observe_port.into(),
            relay: self.config.relay,
        };
        let requests = async {
            send_message(&mut send, &Event::from(event::Kind::Registered(registered))).await?;
            while let Some(event) = outbox.recv().await {
                send_message(&mut send, &event).await?;
            }
            anyhow::Ok(())
        };
        let reading = async {
            loop {
                let req: Request = recv_message(&mut recv).await?;
                self.on_request(id, &conn, &events, req).await?;
            }
            #[allow(unreachable_code)]
            anyhow::Ok(())
        };
        let relaying = async {
            while let Ok(data) = conn.read_datagram().await {
                self.forward(&conn, data);
            }
            anyhow::Ok(())
        };
        let result = tokio::select! {
            r = requests => r,
            r = reading => r,
            r = relaying => r,
        };

        let mut state = self.state.lock().unwrap();
        if state.clients.get(&id).is_some_and(|c| c.stable_id == conn.stable_id()) {
            state.clients.remove(&id);
        }
        state.observers.remove(&session);
        state.pending.retain(|_, p| p.conn.stable_id() != conn.stable_id());
        state.channels.retain(|_, ends| ends.iter().all(|c| c.stable_id() != conn.stable_id()));
        tracing::info!("设备 {id:?} 已离开");
        if conn.close_reason().is_some() { Ok(()) } else { result }
    }

    async fn on_request(
        &self,
        id: PublicKey,
        conn: &Connection,
        events: &mpsc::Sender<Event>,
        req: Request,
    ) -> anyhow::Result<()> {
        match req.kind {
            Some(request::Kind::Introduce(m)) => {
                let to = PublicKey::from_bytes(array(&m.to, "to")?);
                let target = self.state.lock().unwrap().clients.get(&to).map(|c| c.events.clone());
                let event =
                    event::Kind::Introduced(Introduced { from: id.as_bytes().to_vec(), payload: m.payload });
                // 对方处理不过来时视为失败，由请求方重试
                if !target.is_some_and(|t| t.try_send(event.into()).is_ok()) {
                    events.send(event::Kind::IntroduceFailed(IntroduceFailed { to: m.to }).into()).await?;
                }
            }
            Some(request::Kind::RelayOpen(m)) => {
                let ticket: Ticket = array(&m.ticket, "ticket")?;
                for (to, event) in self.open_relay(id, conn, events, ticket) {
                    let _ = to.try_send(event.into());
                }
            }
            Some(request::Kind::Register(_)) | None => {}
        }
        Ok(())
    }

    fn open_relay(
        &self,
        id: PublicKey,
        conn: &Connection,
        events: &mpsc::Sender<Event>,
        ticket: Ticket,
    ) -> Vec<(mpsc::Sender<Event>, event::Kind)> {
        let refused =
            || vec![(events.clone(), event::Kind::RelayRefused(RelayRefused { ticket: ticket.to_vec() }))];
        let mut state = self.state.lock().unwrap();
        state.pending.retain(|_, p| p.since.elapsed() < TICKET_TTL);
        if !self.config.relay || state.channels.len() >= self.config.max_relays {
            return refused();
        }
        match state.pending.remove(&ticket) {
            // 同一设备重复出示，继续等待另一方
            Some(p) if p.owner == id => {
                state.pending.insert(ticket, Pending { conn: conn.clone(), events: events.clone(), ..p });
                Vec::new()
            }
            Some(p) => {
                // 随机编号：节点重启后，旧编号不会指向新通道
                let channel = loop {
                    let n = u32::from_be_bytes(random());
                    if !state.channels.contains_key(&n) {
                        break n;
                    }
                };
                state.channels.insert(channel, [p.conn, conn.clone()]);
                tracing::info!("开始转发：{:?} ↔ {id:?}，通道 {channel}", p.owner);
                let ready = event::Kind::RelayReady(RelayReady { ticket: ticket.to_vec(), channel });
                vec![(p.events, ready.clone()), (events.clone(), ready)]
            }
            None if state.pending.values().filter(|p| p.owner == id).count() >= MAX_PENDING_TICKETS => {
                refused()
            }
            None => {
                let (conn, events, since) = (conn.clone(), events.clone(), Instant::now());
                state.pending.insert(ticket, Pending { owner: id, conn, events, since });
                Vec::new()
            }
        }
    }

    /// 原样转给通道的另一端。只有通道两端的设备能使用该通道。
    fn forward(&self, from: &Connection, data: bytes::Bytes) {
        if data.len() < 5 || data.len() > MAX_RELAYED || data[0] != DATAGRAM_RELAY {
            return;
        }
        let channel = u32::from_be_bytes(data[1..5].try_into().unwrap());
        let to = {
            let state = self.state.lock().unwrap();
            let Some([a, b]) = state.channels.get(&channel) else { return };
            match from.stable_id() {
                id if id == a.stable_id() => b.clone(),
                id if id == b.stable_id() => a.clone(),
                _ => return,
            }
        };
        let _ = to.send_datagram(data);
    }
}
