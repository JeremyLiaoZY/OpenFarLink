//! 与驻留节点的连接：登记、协调、地址查询和转发通道。

use std::{
    collections::HashMap,
    net::{SocketAddr, UdpSocket},
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, bail};
use ofl_identity::PublicKey;
use ofl_nat::{NatBehavior, classify};
use ofl_proto::{
    ALPN_NODE,
    message::{
        Event, Introduce, Introduction, Register, Registered, RelayOpen, Request, array, event, request,
    },
    probe::{Kind, Probe},
};
use ofl_transport::{RelayPort, Route, recv_message, send_message};
use prost::Message;
use tokio::sync::{mpsc, oneshot};

use crate::{Inner, peer::Peer};

const RETRY: Duration = Duration::from_secs(3);
const OBSERVE_TIMEOUT: Duration = Duration::from_millis(500);
const RELAY_TIMEOUT: Duration = Duration::from_secs(10);

pub struct Home {
    requests: mpsc::Sender<Request>,
    relays: Arc<RelayPort>,
    waiting: Mutex<HashMap<Vec<u8>, oneshot::Sender<Option<u32>>>>,
    pub relay: bool,
    pub nat: NatBehavior,
    pub candidates: Vec<SocketAddr>,
}

impl Home {
    pub async fn introduce(&self, to: PublicKey, intro: &Introduction) -> anyhow::Result<()> {
        let m = Introduce { to: to.as_bytes().to_vec(), payload: intro.encode_to_vec() };
        Ok(self.requests.send(request::Kind::Introduce(m).into()).await?)
    }

    /// 出示票据并等待对方。被拒绝或对方未出现时返回 `None`。
    pub async fn open_relay(&self, ticket: Vec<u8>) -> Option<Route> {
        let (tx, rx) = oneshot::channel();
        self.waiting.lock().unwrap().insert(ticket.clone(), tx);
        let open = request::Kind::RelayOpen(RelayOpen { ticket: ticket.clone() });
        let _ = self.requests.send(open.into()).await;
        let result = tokio::time::timeout(RELAY_TIMEOUT, rx).await;
        self.waiting.lock().unwrap().remove(&ticket);
        Some(Route::Relay { id: result.ok()?.ok()?? })
    }

    fn on_event(&self, event: Event, peers: &HashMap<PublicKey, Arc<Peer>>) -> anyhow::Result<()> {
        match event.kind {
            Some(event::Kind::Introduced(m)) => {
                let from = PublicKey::from_bytes(array(&m.from, "from")?);
                // 只理会已知设备
                if let Some(peer) = peers.get(&from) {
                    peer.on_introduction(Introduction::decode(&m.payload[..])?);
                }
            }
            Some(event::Kind::IntroduceFailed(m)) => {
                let to = PublicKey::from_bytes(array(&m.to, "to")?);
                if let Some(peer) = peers.get(&to) {
                    peer.on_offline();
                }
            }
            Some(event::Kind::RelayReady(m)) => {
                if let Some(tx) = self.waiting.lock().unwrap().remove(&m.ticket) {
                    // 先开通再通知，避免对方的首个包到达时通道尚未就绪
                    self.relays.open(m.channel);
                    let _ = tx.send(Some(m.channel));
                }
            }
            Some(event::Kind::RelayRefused(m)) => {
                if let Some(tx) = self.waiting.lock().unwrap().remove(&m.ticket) {
                    let _ = tx.send(None);
                }
            }
            Some(event::Kind::Registered(_)) | None => {}
        }
        Ok(())
    }
}

/// 保持与驻留节点的连接，断开后自动重连。
pub async fn run(inner: Arc<Inner>, id: PublicKey, addr: SocketAddr, peers: HashMap<PublicKey, Arc<Peer>>) {
    loop {
        if let Err(e) = session(&inner, id, addr, &peers).await {
            tracing::warn!("与节点 {id:?}（{addr}）的连接中断：{e:#}");
        }
        inner.home.send_replace(None);
        tokio::time::sleep(RETRY).await;
    }
}

async fn session(
    inner: &Arc<Inner>,
    id: PublicKey,
    addr: SocketAddr,
    peers: &HashMap<PublicKey, Arc<Peer>>,
) -> anyhow::Result<()> {
    let sock = inner.mains.iter().find(|m| m.1 == addr.is_ipv6()).context("没有可用的套接字")?.0;
    let conn = inner.transport.connect(Route::Direct { sock, addr }, id, ALPN_NODE).await?;
    let (mut send, mut recv) = conn.open_bi().await?;
    send_message(&mut send, &Request::from(request::Kind::Register(Register {}))).await?;
    let first: Event = recv_message(&mut recv).await?;
    let Some(event::Kind::Registered(info)) = first.kind else { bail!("节点没有确认登记") };

    let mut observed: Vec<SocketAddr> = info.observed.parse().into_iter().collect();
    if info.observe_port != 0 {
        let target = SocketAddr::new(addr.ip(), info.observe_port as u16);
        match observe(inner, sock, target, &info).await {
            Ok(seen) => observed.push(seen),
            Err(e) => tracing::warn!("第二个端口的地址查询失败，无法判断 NAT：{e:#}"),
        }
    }
    let nat = classify(&observed);
    let mut candidates = local_candidates(inner, addr);
    candidates.extend(&observed);
    candidates.sort();
    candidates.dedup();
    tracing::info!("已驻留在节点 {id:?}，NAT 行为 {nat:?}，候选地址 {candidates:?}");

    let relays = RelayPort::new(inner.transport.mux.clone(), conn.clone());
    let (requests, mut outbox) = mpsc::channel(64);
    let home = Arc::new(Home {
        requests,
        relays: relays.clone(),
        waiting: Mutex::default(),
        relay: info.relay,
        nat,
        candidates,
    });
    inner.home.send_replace(Some(home.clone()));

    let writing = async {
        while let Some(req) = outbox.recv().await {
            send_message(&mut send, &req).await?;
        }
        anyhow::Ok(())
    };
    let reading = async {
        loop {
            let event: Event = recv_message(&mut recv).await?;
            if let Err(e) = home.on_event(event, peers) {
                tracing::debug!("忽略无效消息：{e:#}");
            }
        }
    };
    let relaying = async {
        loop {
            relays.deliver(conn.read_datagram().await?);
        }
    };
    let result = tokio::select! {
        r = writing => r,
        r = reading => r,
        r = relaying => r,
    };
    relays.close();
    result
}

/// 用主套接字查询节点另一个端口看到的地址。
async fn observe(
    inner: &Inner,
    sock: usize,
    target: SocketAddr,
    info: &Registered,
) -> anyhow::Result<SocketAddr> {
    let session = array(&info.observe_session, "observe_session")?;
    let key = array(&info.observe_key, "observe_key")?;
    let (tx, mut rx) = mpsc::channel(8);
    inner.sessions.lock().unwrap().insert(session, tx);
    let mut result = Err(anyhow::anyhow!("没有回复"));
    for txn in 0..4 {
        let req = Probe { kind: Kind::Observe, session, txn, addr: None };
        inner.transport.mux.send_probe(sock, target, &req.encode(&key))?;
        if let Ok(Some(p)) = tokio::time::timeout(OBSERVE_TIMEOUT, rx.recv()).await
            && let Some(Probe { kind: Kind::Observed, addr: Some(addr), .. }) = Probe::decode(&p.data, &key)
        {
            result = Ok(addr);
            break;
        }
    }
    inner.sessions.lock().unwrap().remove(&session);
    result
}

/// 本机用于访问外部的地址。对 UDP 套接字调用 `connect` 只查询路由，不发送数据。
fn local_candidates(inner: &Inner, home: SocketAddr) -> Vec<SocketAddr> {
    let probe_v6: SocketAddr = "[2001:4860:4860::8888]:53".parse().expect("常量有效");
    let source = |bind: &str, to: SocketAddr| {
        let s = UdpSocket::bind(bind).ok()?;
        s.connect(to).ok()?;
        Some(s.local_addr().ok()?.ip())
    };
    inner
        .mains
        .iter()
        .filter_map(|&(sock, v6)| {
            let port = inner.transport.mux.socket_addr(sock)?.port();
            let ip = match (v6, home.is_ipv6()) {
                (true, true) => source("[::]:0", home),
                (true, false) => source("[::]:0", probe_v6),
                (false, false) => source("0.0.0.0:0", home),
                (false, true) => source("0.0.0.0:0", "8.8.8.8:53".parse().expect("常量有效")),
            }?;
            Some(SocketAddr::new(ip, port))
        })
        .collect()
}
