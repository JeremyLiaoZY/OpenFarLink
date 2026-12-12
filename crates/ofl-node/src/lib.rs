//! 节点：组合传输、打洞、协助等模块，维持与其他设备的连接。

mod home;
mod peer;
mod punch;

use std::{
    collections::HashMap,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, anyhow};
use bytes::Bytes;
use noq::Connection;
use ofl_assist::Assist;
use ofl_identity::{PublicKey, SecretKey};
use ofl_proto::{
    ALPN_NODE, ALPN_PEER,
    probe::{self, SessionId},
};
use ofl_transport::{ProbeIn, Route, Transport, alpn, peer_key};
use tokio::sync::{mpsc, watch};

use crate::{home::Home, peer::Peer};

#[derive(Debug, Clone)]
pub struct Config {
    pub key: SecretKey,
    /// 监听的 IPv4 地址。端口为 0 时随机选择。
    pub listen: SocketAddr,
    /// 同时监听相同端口的 IPv6。系统不支持时自动跳过。
    pub ipv6: bool,
    /// 为其他设备提供协助。`observe_port` 由节点自行填写。
    pub assist: Option<ofl_assist::Config>,
    /// 驻留的节点：公钥和地址。
    pub home: Option<(PublicKey, SocketAddr)>,
    pub peers: Vec<PublicKey>,
    /// 直连可用时，仍保留一条转发路径备用，直连中断时可更快恢复。
    pub standby_relay: bool,
}

impl Config {
    pub fn new(key: SecretKey) -> Self {
        Self {
            key,
            listen: SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0),
            ipv6: true,
            assist: None,
            home: None,
            peers: Vec::new(),
            standby_relay: true,
        }
    }
}

/// 一条与其他设备的连接状况。
#[derive(Debug, Clone, PartialEq)]
pub struct PeerStatus {
    pub id: PublicKey,
    /// 当前使用的路径。`None` 表示未连接。
    pub active: Option<Route>,
    /// 所有可用路径及其往返时间。
    pub paths: Vec<(Route, Duration)>,
}

type Sessions = Mutex<HashMap<SessionId, mpsc::Sender<ProbeIn>>>;

struct Inner {
    transport: Transport,
    /// 主套接字：编号和是否为 IPv6。
    mains: Vec<(usize, bool)>,
    sessions: Sessions,
    home: watch::Sender<Option<Arc<Home>>>,
    packets: mpsc::Sender<(PublicKey, Bytes)>,
    standby_relay: bool,
}

pub struct Node {
    inner: Arc<Inner>,
    peers: HashMap<PublicKey, Arc<Peer>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for Node {
    fn drop(&mut self) {
        self.tasks.iter().for_each(|t| t.abort());
    }
}

impl Node {
    /// 启动节点。返回的接收端给出其他设备发来的 IP 包。
    pub async fn start(config: Config) -> anyhow::Result<(Self, mpsc::Receiver<(PublicKey, Bytes)>)> {
        let me = config.key.public();
        if config.peers.contains(&me) {
            anyhow::bail!("对方的设备 ID 不能是本机的 ID：{me}");
        }
        if config.home.is_some_and(|(id, _)| id == me) {
            anyhow::bail!("驻留节点的设备 ID 不能是本机的 ID：{me}");
        }
        let mut accept = Vec::new();
        if !config.peers.is_empty() {
            accept.push(ALPN_PEER);
        }
        if config.assist.is_some() {
            accept.push(ALPN_NODE);
        }
        let (transport, probes) = Transport::bind(config.key, &[config.listen], &accept)?;
        let mux = &transport.mux;
        let port = mux.socket_addr(0).context("读取监听端口失败")?.port();
        let mut mains = vec![(0, false)];
        if config.ipv6 {
            match mux.add_socket(SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), port)) {
                Ok(id) => mains.push((id, true)),
                Err(e) => tracing::info!("未启用 IPv6：{e}"),
            }
        }
        let assist = match config.assist {
            Some(mut cfg) => {
                let mut addr = config.listen;
                // 优先使用相邻端口，便于配置防火墙
                addr.set_port(port.wrapping_add(1));
                let id = match mux.add_socket(addr) {
                    Ok(id) => id,
                    Err(_) => {
                        addr.set_port(0);
                        mux.add_socket(addr).context("绑定第二个观测端口失败")?
                    }
                };
                cfg.observe_port = mux.socket_addr(id).context("读取观测端口失败")?.port();
                tracing::info!("为其他设备提供协助：端口 {port} 和 {}，转发 {}", cfg.observe_port, cfg.relay);
                Some(Assist::new(mux.clone(), cfg))
            }
            None => None,
        };
        tracing::info!("节点 {} 已启动，UDP 端口 {port}", transport.public_key());

        let (packets, packets_rx) = mpsc::channel(4096);
        let inner = Arc::new(Inner {
            transport,
            mains,
            sessions: Mutex::default(),
            home: watch::Sender::new(None),
            packets,
            standby_relay: config.standby_relay,
        });
        let peers: HashMap<_, _> =
            config.peers.into_iter().map(|id| (id, Peer::new(id, inner.clone()))).collect();
        let mut tasks = vec![
            tokio::spawn(dispatch_probes(inner.clone(), assist.clone(), probes)),
            tokio::spawn(accept_loop(inner.clone(), assist, peers.clone())),
        ];
        if let Some((id, addr)) = config.home {
            tasks.push(tokio::spawn(home::run(inner.clone(), id, addr, peers.clone())));
        }
        for peer in peers.values() {
            tasks.push(tokio::spawn(peer.clone().maintain()));
        }
        Ok((Self { inner, peers, tasks }, packets_rx))
    }

    pub fn id(&self) -> PublicKey {
        self.inner.transport.public_key()
    }

    pub fn transport(&self) -> &Transport {
        &self.inner.transport
    }

    /// 发送一个 IP 包。未连接时返回错误，包被丢弃。
    pub fn send(&self, to: &PublicKey, packet: &[u8]) -> anyhow::Result<()> {
        self.peers.get(to).ok_or_else(|| anyhow!("未知设备 {to:?}"))?.send(packet)
    }

    pub fn status(&self) -> Vec<PeerStatus> {
        self.peers.values().map(|p| p.status()).collect()
    }

    pub async fn shutdown(self) {
        self.tasks.iter().for_each(|t| t.abort());
        self.inner.transport.close().await;
    }
}

/// 把探测包分发给地址查询服务或对应的会话。
async fn dispatch_probes(
    inner: Arc<Inner>,
    assist: Option<Arc<Assist>>,
    mut probes: mpsc::Receiver<ProbeIn>,
) {
    while let Some(p) = probes.recv().await {
        if assist.as_ref().is_some_and(|a| a.handle_probe(&p)) {
            continue;
        }
        let Some(session) = probe::peek_session(&p.data) else { continue };
        if let Some(tx) = inner.sessions.lock().unwrap().get(&session) {
            let _ = tx.try_send(p);
        }
    }
}

async fn accept_loop(inner: Arc<Inner>, assist: Option<Arc<Assist>>, peers: HashMap<PublicKey, Arc<Peer>>) {
    while let Some(handshake) = inner.transport.accept().await {
        let (assist, peers) = (assist.clone(), peers.clone());
        tokio::spawn(async move {
            let result = async {
                let conn = handshake.await?;
                accept(conn, assist, &peers).await
            };
            if let Err(e) = result.await {
                tracing::debug!("传入连接结束：{e:#}");
            }
        });
    }
}

async fn accept(
    conn: Connection,
    assist: Option<Arc<Assist>>,
    peers: &HashMap<PublicKey, Arc<Peer>>,
) -> anyhow::Result<()> {
    let id = peer_key(&conn).context("对方没有出示公钥")?;
    match (alpn(&conn).as_deref(), assist) {
        (Some(ALPN_PEER), _) => match peers.get(&id) {
            Some(peer) => peer.set_link(conn),
            None => {
                tracing::warn!("拒绝未授权的设备 {id:?}");
                conn.close(2u32.into(), b"not a member");
            }
        },
        (Some(ALPN_NODE), Some(assist)) => assist.serve(conn).await?,
        _ => conn.close(3u32.into(), b"unsupported"),
    }
    Ok(())
}
