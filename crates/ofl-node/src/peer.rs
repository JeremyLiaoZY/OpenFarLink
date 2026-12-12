//! 与一台设备的连接：建立、选路、修复。

use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicU16, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, anyhow};
use bytes::Bytes;
use noq::Connection;
use ofl_identity::PublicKey;
use ofl_proto::{ALPN_PEER, DATAGRAM_IP, message::Introduction};
use ofl_transport::{Paths, Reassembler, Route, split};
use ring::rand::{SecureRandom, SystemRandom};
use tokio::sync::{Notify, mpsc, watch};

use crate::{Inner, PeerStatus, home::Home, punch::punch};

/// 直连在此时间内未成功，就先使用转发（设计文档 6.7）。
const PREFER_DIRECT: Duration = Duration::from_secs(5);
const REPLY_TIMEOUT: Duration = Duration::from_secs(3);
const RETRY_MIN: Duration = Duration::from_secs(2);
/// 未连接时的最长重试间隔。对方上线会主动通知，因此不必频繁尝试。
const RETRY_OFFLINE: Duration = Duration::from_secs(30);
/// 使用转发期间重试直连的间隔。
const RETRY_MAX: Duration = Duration::from_secs(300);

#[derive(Clone)]
struct Link {
    conn: Connection,
    paths: Arc<Paths>,
}

impl Link {
    fn alive(&self) -> bool {
        self.conn.close_reason().is_none()
    }
}

/// 协调请求的结果。
enum Reply {
    Introduction(Introduction),
    Offline,
}

pub struct Peer {
    id: PublicKey,
    inner: Arc<Inner>,
    link: watch::Sender<Option<Link>>,
    replies: (mpsc::Sender<Reply>, Mutex<Option<mpsc::Receiver<Reply>>>),
    /// 对方请求本机发起连接或修复。
    wake: Notify,
    next_packet: AtomicU16,
}

fn random(n: usize) -> Vec<u8> {
    let mut out = vec![0; n];
    SystemRandom::new().fill(&mut out).expect("系统随机数不可用");
    out
}

impl Peer {
    pub fn new(id: PublicKey, inner: Arc<Inner>) -> Arc<Self> {
        let (tx, rx) = mpsc::channel(4);
        Arc::new(Self {
            id,
            inner,
            link: watch::Sender::new(None),
            replies: (tx, Mutex::new(Some(rx))),
            wake: Notify::new(),
            next_packet: AtomicU16::new(0),
        })
    }

    fn live_link(&self) -> Option<Link> {
        self.link.borrow().clone().filter(Link::alive)
    }

    pub fn status(&self) -> PeerStatus {
        let paths = self.live_link().map(|l| l.paths.list()).unwrap_or_default();
        PeerStatus {
            id: self.id,
            active: paths.iter().find(|p| p.3).map(|p| p.1),
            paths: paths.iter().map(|p| (p.1, p.2)).collect(),
        }
    }

    pub fn send(&self, packet: &[u8]) -> anyhow::Result<()> {
        let link = self.live_link().ok_or_else(|| anyhow!("未连接"))?;
        let max = link.conn.max_datagram_size().context("对方不支持数据报")?;
        let id = self.next_packet.fetch_add(1, Ordering::Relaxed);
        for part in split(&[DATAGRAM_IP], id, packet, max).context("包过大")? {
            link.conn.send_datagram(part)?;
        }
        Ok(())
    }

    /// 启用一条已通过身份验证的连接，取代旧连接。
    pub fn set_link(self: &Arc<Self>, conn: Connection) {
        let paths = Paths::new(self.inner.transport.mux.clone(), &conn);
        tracing::info!("已连接设备 {:?}", self.id);
        let old = self.link.send_replace(Some(Link { conn: conn.clone(), paths }));
        if let Some(old) = old {
            old.conn.close(0u32.into(), b"replaced");
        }
        let me = Arc::downgrade(self);
        let (id, packets) = (self.id, self.inner.packets.clone());
        tokio::spawn(async move {
            let mut reassembler = Reassembler::default();
            let reason = loop {
                match conn.read_datagram().await {
                    Ok(mut data) if data.first() == Some(&DATAGRAM_IP) => {
                        let body: Bytes = data.split_off(1);
                        if let Some(packet) = reassembler.push(body)
                            && packets.send((id, packet)).await.is_err()
                        {
                            return;
                        }
                    }
                    Ok(_) => {}
                    Err(e) => break e,
                }
            };
            tracing::info!("与设备 {id:?} 的连接结束：{reason}");
            if let Some(me) = me.upgrade() {
                // 只唤醒等待者，是否仍是当前连接由 `live_link` 判断
                me.link.send_modify(|_| {});
            }
        });
    }

    /// 处理对方经驻留节点发来的协调内容。
    pub fn on_introduction(self: &Arc<Self>, remote: Introduction) {
        if remote.reply {
            let _ = self.replies.0.try_send(Reply::Introduction(remote));
            return;
        }
        if self.is_client() {
            // 服务端一侧不能新增路径，只能请本机来做（设计文档 3.3）
            self.wake.notify_one();
            return;
        }
        let Some(home) = self.inner.home.borrow().clone() else { return };
        let me = self.clone();
        tokio::spawn(async move {
            let reply = Introduction {
                session: remote.session.clone(),
                candidates: home.candidates.iter().map(ToString::to_string).collect(),
                nat: home.nat.into(),
                reply: true,
                ..Default::default()
            };
            if home.introduce(me.id, &reply).await.is_err() {
                return;
            }
            let relay = async {
                if home.relay && !remote.relay_ticket.is_empty() {
                    home.open_relay(remote.relay_ticket.clone()).await;
                }
            };
            tokio::join!(punch(me.inner.clone(), &remote, &remote, home.nat), relay);
        });
    }

    pub fn on_offline(&self) {
        let _ = self.replies.0.try_send(Reply::Offline);
    }

    /// 服务端一侧请对方发起连接。没有会话 ID，对方据此识别。
    async fn ask_client(&self, home: &Home) {
        let _ = home.introduce(self.id, &Introduction::default()).await;
    }

    /// 公钥较小的一方为 QUIC 客户端，负责发起连接和修复（设计文档 3.3）。
    fn is_client(&self) -> bool {
        self.inner.transport.public_key() < self.id
    }

    pub async fn maintain(self: Arc<Self>) {
        if !self.is_client() {
            return self.maintain_server().await;
        }
        let mut replies = self.replies.1.lock().unwrap().take().expect("只启动一次");
        let mut home_rx = self.inner.home.subscribe();
        let mut retry = RETRY_MIN;
        loop {
            let Ok(home) = home_rx.wait_for(Option::is_some).await.map(|h| h.clone().unwrap()) else {
                return;
            };
            let link = self.live_link();
            let direct = link.as_ref().is_some_and(|l| l.paths.has_direct());
            let relay = link.as_ref().is_some_and(|l| l.paths.has_relay());
            let want_relay = home.relay && !relay && (!direct || self.inner.standby_relay);
            if (!direct || want_relay)
                && let Err(e) = self.attempt(&home, !direct, want_relay, &mut replies).await
            {
                tracing::debug!("连接设备 {:?} 未成功：{e:#}", self.id);
            }
            let link = self.live_link();
            if link.as_ref().is_some_and(|l| l.paths.has_direct()) {
                retry = RETRY_MIN;
                self.wait_change(link, Duration::from_secs(30)).await;
            } else {
                // 变化会提前结束等待，例如转发也中断了
                let before = link.is_some();
                self.wait_change(link, retry).await;
                retry = (retry * 2).min(if before { RETRY_MAX } else { RETRY_OFFLINE });
            }
        }
    }

    /// 驻留成功或连接断开时，通知对方。
    async fn maintain_server(&self) {
        let mut home_rx = self.inner.home.subscribe();
        let mut links = self.link.subscribe();
        loop {
            let home = home_rx.borrow_and_update().clone();
            links.borrow_and_update();
            if let Some(home) = home
                && self.live_link().is_none()
            {
                self.ask_client(&home).await;
            }
            tokio::select! {
                r = home_rx.changed() => if r.is_err() { return },
                _ = links.changed() => {}
            }
        }
    }

    /// 等待连接或路径变化，最长 `limit`。
    async fn wait_change(&self, link: Option<Link>, limit: Duration) {
        let mut links = self.link.subscribe();
        let mut paths = link.map(|l| l.paths.subscribe());
        tokio::select! {
            _ = tokio::time::sleep(limit) => {}
            _ = links.changed() => {}
            _ = self.wake.notified() => {}
            _ = async {
                match &mut paths {
                    Some(p) => { let _ = p.changed().await; }
                    None => std::future::pending().await,
                }
            } => {}
        }
    }

    async fn attempt(
        self: &Arc<Self>,
        home: &Arc<Home>,
        want_direct: bool,
        want_relay: bool,
        replies: &mut mpsc::Receiver<Reply>,
    ) -> anyhow::Result<()> {
        let local = Introduction {
            session: random(16),
            probe_key: random(32),
            candidates: home.candidates.iter().map(ToString::to_string).collect(),
            nat: home.nat.into(),
            relay_ticket: if want_relay { random(16) } else { Vec::new() },
            reply: false,
        };
        while replies.try_recv().is_ok() {}
        home.introduce(self.id, &local).await?;
        let remote = tokio::time::timeout(REPLY_TIMEOUT, async {
            loop {
                match replies.recv().await {
                    Some(Reply::Introduction(r)) if r.session == local.session => return Some(r),
                    Some(Reply::Introduction(_)) => {}
                    Some(Reply::Offline) | None => return None,
                }
            }
        })
        .await
        .context("对方没有回应")?
        .context("对方不在线")?;

        let punching = async {
            match want_direct {
                true => punch(self.inner.clone(), &local, &remote, home.nat).await,
                false => None,
            }
        };
        let relaying = async {
            match want_relay {
                true => home.open_relay(local.relay_ticket.clone()).await,
                false => None,
            }
        };
        let prefer = tokio::time::sleep(PREFER_DIRECT);
        tokio::pin!(punching, relaying, prefer);
        let (mut punch_done, mut relay_done) = (false, false);
        // 等待直连结果期间，先保留已就绪的转发
        let mut held = None;
        while !(punch_done && relay_done) {
            let route = tokio::select! {
                r = &mut punching, if !punch_done => { punch_done = true; r }
                r = &mut relaying, if !relay_done => { relay_done = true; held = r; None }
                _ = &mut prefer, if held.is_some() && !prefer.is_elapsed() => None,
            };
            if let Some(route) = route {
                self.apply(route).await;
            }
            if (punch_done || prefer.is_elapsed() || self.live_link().is_some())
                && let Some(route) = held.take()
            {
                self.apply(route).await;
            }
        }
        Ok(())
    }

    /// 已有连接时新增路径，否则经该路由建立连接。
    async fn apply(self: &Arc<Self>, route: Route) {
        let result = match self.live_link() {
            Some(link) => link.paths.add(route).await,
            None => self.inner.transport.connect(route, self.id, ALPN_PEER).await.map(|c| self.set_link(c)),
        };
        if let Err(e) = result {
            tracing::warn!("启用路径失败（{route}）：{e:#}");
        }
    }
}
