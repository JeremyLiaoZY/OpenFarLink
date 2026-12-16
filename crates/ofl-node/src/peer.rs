//! 与一台设备的连接：建立、选路、修复。

use std::{
    fmt,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use ofl_identity::{PublicKey, random, record::RelayMode};
use ofl_nat::NatBehavior;
use ofl_proto::{
    ALPN_PEER,
    control::RefuseReason,
    introduction::{Introduction, Purpose},
};
use ofl_transport::Route;
use tokio::sync::{Notify, mpsc, watch};

use crate::{
    Inner,
    coordinate::{Local, Reply},
    helper::Helper,
    punch::punch,
    session::{self, Session},
};

/// 直连在此时间内未成功，就先使用转发（设计文档 6.7）。
const PREFER_DIRECT: Duration = Duration::from_secs(5);
const REPLY_TIMEOUT: Duration = Duration::from_secs(4);
const NODE_TIMEOUT: Duration = Duration::from_secs(3);
const RETRY_MIN: Duration = Duration::from_secs(2);
/// 未连接时的最长重试间隔。对方上线会主动通知，因此不必频繁尝试。
const RETRY_OFFLINE: Duration = Duration::from_secs(30);
/// 使用转发期间重试直连的间隔。
const RETRY_MAX: Duration = Duration::from_secs(300);
/// 对方声称没有连接时，本机的连接超过此时间才视为失效。
const STALE_AFTER: Duration = Duration::from_secs(3);
/// 每次最多临时连接的节点数。
const MAX_GUESTS: usize = 3;

/// 无法连接或无法直连的原因（设计文档 6.8）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    NoNode,
    PeerNotFound,
    BothNatHard,
    ProbeTimeout,
    NoRelay,
    RelayDisabled,
    CertExpired,
    NotMember,
    PeerLeft,
    AuthFailed,
    VersionMismatch,
}

impl Reason {
    pub fn code(self) -> &'static str {
        match self {
            Self::NoNode => "NO_NODE",
            Self::PeerNotFound => "PEER_NOT_FOUND",
            Self::BothNatHard => "BOTH_NAT_HARD",
            Self::ProbeTimeout => "PROBE_TIMEOUT",
            Self::NoRelay => "NO_RELAY",
            Self::RelayDisabled => "RELAY_DISABLED",
            Self::CertExpired => "CERT_EXPIRED",
            Self::NotMember => "NOT_MEMBER",
            Self::PeerLeft => "PEER_LEFT",
            Self::AuthFailed => "AUTH_FAILED",
            Self::VersionMismatch => "VERSION_MISMATCH",
        }
    }

    pub fn advice(self) -> &'static str {
        match self {
            Self::NoNode => "没有可达的节点。请检查网络，确认没有封锁 UDP，或添加节点",
            Self::PeerNotFound => "对方离线，或双方没有共同的节点",
            Self::BothNatHard => "双方的 NAT 都难以打洞。可在任意一方开启 IPv6 或路由器 UPnP，或开启转发",
            Self::ProbeTimeout => "探测没有回应，请检查双方的防火墙是否允许 UDP",
            Self::NoRelay => "没有可用的转发者。可在自己的公网设备上开启转发",
            Self::RelayDisabled => "网络策略或本机设置禁止转发",
            Self::CertExpired => "成员证书已过期。请让管理员恢复该设备，并检查系统时间",
            Self::NotMember => "对方或本机已不是网络成员，请联系管理员",
            Self::PeerLeft => "对方已自行退出网络，可由管理员移除",
            Self::AuthFailed => "对方的密钥与预期不符，可能有人冒充",
            Self::VersionMismatch => "双方的协议版本不同，请升级",
        }
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}（{}）", self.advice(), self.code())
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
    /// 已开放通道的网络。
    pub networks: Vec<PublicKey>,
    /// 未连接时为连接失败的原因，使用转发时为无法直连的原因。
    pub reason: Option<Reason>,
}

pub struct Peer {
    pub id: PublicKey,
    client: bool,
    link: watch::Sender<Option<Arc<Session>>>,
    /// 对方请求本机发起连接或修复，或网络环境有变化。
    wake: Notify,
    /// 即使已有直连，也重新寻找更好的路径。
    force: AtomicBool,
    /// 服务端一侧：即使已连接，也请对方重新寻找路径。
    ask: AtomicBool,
    /// 密钥不符等情况下不再自动重试。
    reason: Mutex<Option<Reason>>,
    /// 局域网发现等途径得到的直连地址。
    hints: Mutex<Vec<SocketAddr>>,
}

impl Peer {
    pub fn new(id: PublicKey, me: PublicKey) -> Arc<Self> {
        Arc::new(Self {
            id,
            // 公钥较小的一方为 QUIC 客户端，负责发起连接和修复（设计文档 3.3）
            client: me < id,
            link: watch::Sender::new(None),
            wake: Notify::new(),
            force: AtomicBool::new(false),
            ask: AtomicBool::new(false),
            reason: Mutex::default(),
            hints: Mutex::default(),
        })
    }

    pub fn is_client(&self) -> bool {
        self.client
    }

    pub fn live_link(&self) -> Option<Arc<Session>> {
        self.link.borrow().clone().filter(|s| s.alive())
    }

    pub fn status(&self) -> PeerStatus {
        let link = self.live_link();
        let networks = link.as_ref().map(|l| l.open_networks()).unwrap_or_default();
        let paths = link.map(|l| l.paths.list()).unwrap_or_default();
        let active = paths.iter().find(|p| p.3).map(|p| p.1).filter(|_| !networks.is_empty());
        let reason = match active {
            Some(Route::Direct { .. }) => None,
            _ => *self.reason.lock().unwrap(),
        };
        PeerStatus {
            id: self.id,
            active,
            paths: paths.iter().map(|p| (p.1, p.2)).collect(),
            networks,
            reason,
        }
    }

    /// 启用一条已通过身份验证的连接，取代旧连接。
    pub fn set_link(&self, session: Arc<Session>) {
        tracing::info!("已连接设备 {:?}", self.id);
        if let Some(old) = self.link.send_replace(Some(session)) {
            old.conn.close(0u32.into(), b"replaced");
        }
    }

    pub fn clear_link(&self, session: &Arc<Session>) {
        self.link.send_if_modified(|l| {
            let mine = l.as_ref().is_some_and(|l| Arc::ptr_eq(l, session));
            if mine {
                let reason = session.conn.close_reason().map(|r| r.to_string()).unwrap_or_default();
                tracing::info!("与设备 {:?} 的连接结束：{reason}", self.id);
                *l = None;
            }
            mine
        });
    }

    /// 对方请求本机来连接。
    pub fn on_ask(&self, connected: bool) {
        match self.live_link() {
            // 对方可能已重启，本机的连接其实已失效。刚建立的连接可能与请求交错，不受影响
            Some(l) if !connected && l.age() > STALE_AFTER => l.conn.close(0u32.into(), b"stale"),
            Some(_) if !connected => {}
            _ => self.wake(connected),
        }
    }

    pub fn wake(&self, force: bool) {
        self.force.fetch_or(force, Ordering::Relaxed);
        self.wake.notify_one();
    }

    /// 本机变得更容易从外部到达，尚未直连时立即重试。
    pub fn on_reachable(&self) {
        if !self.live_link().is_some_and(|l| l.paths.has_direct()) {
            self.ask.store(true, Ordering::Relaxed);
            self.wake(false);
        }
    }

    /// 得知对方的直连地址。返回是否为新地址。
    pub fn hint(&self, addr: SocketAddr) -> bool {
        let mut hints = self.hints.lock().unwrap();
        if hints.contains(&addr) {
            return false;
        }
        hints.insert(0, addr);
        hints.truncate(4);
        true
    }

    pub fn on_refused(&self, reason: RefuseReason) {
        self.set_reason(Some(match reason {
            RefuseReason::Expired => Reason::CertExpired,
            RefuseReason::Left => Reason::PeerLeft,
            _ => Reason::NotMember,
        }));
    }

    fn set_reason(&self, reason: Option<Reason>) {
        let old = std::mem::replace(&mut *self.reason.lock().unwrap(), reason);
        if let Some(r) = reason.filter(|_| old != reason) {
            tracing::info!("设备 {:?}：{r}", self.id);
        }
    }

    pub async fn maintain(self: Arc<Self>, inner: Arc<Inner>) {
        if self.client { self.maintain_client(&inner).await } else { self.maintain_server(&inner).await }
    }

    /// 服务端一侧不能主动连接，驻留成功或连接断开时请对方来连接。
    async fn maintain_server(&self, inner: &Arc<Inner>) {
        let mut links = self.link.subscribe();
        let mut helpers = inner.helpers_changed.subscribe();
        let mut env = inner.env.subscribe();
        let mut retry = RETRY_MIN;
        loop {
            links.borrow_and_update();
            helpers.borrow_and_update();
            let moved = env.has_changed().unwrap_or(false);
            env.borrow_and_update();
            let linked = self.live_link().is_some();
            if !linked || moved || self.ask.swap(false, Ordering::Relaxed) {
                self.ask_client(inner).await;
            }
            let wait = if linked { Duration::from_secs(3600) } else { retry };
            retry = if linked { RETRY_MIN } else { (retry * 2).min(RETRY_MAX) };
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = links.changed() => {}
                _ = self.wake.notified() => {}
                _ = helpers.changed(), if !linked => {}
                _ = env.changed() => retry = RETRY_MIN,
            }
        }
    }

    async fn ask_client(&self, inner: &Arc<Inner>) {
        let Some(network) = inner.networks.common(&self.id).first().copied() else { return };
        let local = Local { nat: NatBehavior::Unknown, candidates: vec![], step: 0, last_port: None };
        let session = random();
        let ask = Introduction {
            purpose: Purpose::Ask.into(),
            session: session.to_vec(),
            connected: self.live_link().is_some(),
            ..inner.introduction(&network, &local)
        };
        let Some(sealed) = inner.seal(&self.id, &network, &ask) else { return };
        let sent = inner.send_introduction(&self.id, &network, session, &sealed, &inner.helpers());
        let mut guests = self.guests(inner, false).await;
        guests.extend(self.guests(inner, true).await);
        let sent = sent + inner.send_introduction(&self.id, &network, session, &sealed, &guests);
        if self.live_link().is_none() {
            self.set_reason(Some(if sent == 0 { Reason::NoNode } else { Reason::PeerNotFound }));
        }
    }

    async fn maintain_client(self: &Arc<Self>, inner: &Arc<Inner>) {
        let mut retry = RETRY_MIN;
        let mut env = inner.env.subscribe();
        let mut helpers = inner.helpers_changed.subscribe();
        loop {
            helpers.borrow_and_update();
            let moved = env.has_changed().unwrap_or(false);
            env.borrow_and_update();
            if moved {
                // 等新的观测结果
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
            let force = self.force.swap(false, Ordering::Relaxed) | moved;
            if moved {
                retry = RETRY_MIN;
            }
            if self.live_link().is_none() {
                self.dial_known(inner).await;
            }
            let link = self.live_link();
            let mode = inner.relay_mode(&self.id);
            if let Some(l) = &link {
                l.paths.retain(|r| allowed(mode, r));
            }
            let direct = link.as_ref().is_some_and(|l| l.paths.has_direct());
            let relay = link.as_ref().is_some_and(|l| l.paths.has_relay());
            let want_relay = mode != RelayMode::None && !relay && (!direct || inner.config.standby_relay);
            if !direct || force || want_relay {
                let result = self.attempt(inner, !direct || force, want_relay).await;
                if result == Err(Reason::AuthFailed) {
                    // 不自动重试，直到网络环境或对方有变化
                    retry = RETRY_MAX;
                }
                if !self.live_link().is_some_and(|l| l.paths.has_direct()) {
                    self.set_reason(result.err());
                }
            }
            let link = self.live_link();
            let direct = link.as_ref().is_some_and(|l| l.paths.has_direct());
            if direct {
                retry = RETRY_MIN;
                self.set_reason(None);
            }
            let limit = if direct { Duration::from_secs(60) } else { retry };
            let connected = link.is_some();
            let mut links = self.link.subscribe();
            let mut paths = link.map(|l| l.paths.subscribe());
            tokio::select! {
                _ = tokio::time::sleep(limit) => {}
                _ = links.changed() => {}
                _ = self.wake.notified() => {}
                _ = env.changed() => env.mark_changed(),
                _ = helpers.changed(), if !direct => {}
                _ = async {
                    match &mut paths {
                        Some(p) => { let _ = p.changed().await; }
                        None => std::future::pending().await,
                    }
                } => {}
            }
            if !direct {
                retry = (retry * 2).min(if connected { RETRY_MAX } else { RETRY_OFFLINE });
            }
        }
    }

    /// 依次尝试已知的直连地址，成功时不需要任何协调者。
    async fn dial_known(self: &Arc<Self>, inner: &Arc<Inner>) {
        let mut addrs = self.hints.lock().unwrap().clone();
        addrs.extend(inner.cached_address(&self.id));
        addrs.dedup();
        let dials: Vec<_> = addrs
            .into_iter()
            .take(3)
            .filter_map(|addr| {
                let sock = inner.main_socket(addr.is_ipv6())?;
                let (me, inner) = (self.clone(), inner.clone());
                Some(inner.clone().spawn_task(async move {
                    let route = Route::Direct { sock, addr };
                    let dial = inner.transport.connect(&inner.device, route, me.id, ALPN_PEER);
                    (addr, tokio::time::timeout(Duration::from_millis(1500), dial).await)
                }))
            })
            .collect();
        for dial in dials {
            let Ok((addr, result)) = dial.await else { continue };
            match result {
                Ok(Ok(conn)) if self.live_link().is_none() => {
                    tracing::info!("使用已知地址 {addr} 直接连接设备 {:?}", self.id);
                    self.start_session(inner, conn).await;
                }
                Ok(Ok(conn)) => conn.close(0u32.into(), b"duplicate"),
                _ => {
                    self.hints.lock().unwrap().retain(|a| *a != addr);
                }
            }
        }
    }

    /// 启动控制流，等待成为当前连接后返回。
    async fn start_session(&self, inner: &Arc<Inner>, conn: noq::Connection) {
        let mut links = self.link.subscribe();
        links.borrow_and_update();
        let (id, inner2) = (self.id, inner.clone());
        inner.spawn(async move {
            if let Err(e) = session::run(inner2, conn, id, None).await {
                tracing::debug!("与设备 {id:?} 的会话结束：{e:#}");
            }
        });
        let _ = tokio::time::timeout(Duration::from_secs(2), links.changed()).await;
    }

    /// 临时连接对方可能驻留的节点（设计文档 6.3）。`dht` 为真时改用 DHT 查到的节点。
    async fn guests(&self, inner: &Arc<Inner>, dht: bool) -> Vec<Arc<Helper>> {
        let nodes = match dht {
            false => inner.nodes_of(&self.id),
            true => inner.dht_homes(&self.id).await,
        };
        let me = inner.node_id();
        let nodes =
            nodes.into_iter().filter(|n| n.key().is_some_and(|id| id != me && inner.helper(&id).is_none()));
        let nodes: Vec<_> = nodes.take(MAX_GUESTS).collect();
        let tasks: Vec<_> = nodes
            .into_iter()
            .map(|node| {
                let inner = inner.clone();
                inner.clone().spawn_task(async move { inner.guest(&node, NODE_TIMEOUT).await })
            })
            .collect();
        let mut out = Vec::new();
        for t in tasks {
            out.extend(t.await.ok().flatten());
        }
        out
    }

    async fn attempt(
        self: &Arc<Self>,
        inner: &Arc<Inner>,
        want_direct: bool,
        want_relay: bool,
    ) -> Result<(), Reason> {
        let network = *inner.networks.common(&self.id).first().ok_or(Reason::NotMember)?;
        let local = inner.local().await;
        let session = random();
        let offer = Introduction {
            purpose: Purpose::Offer.into(),
            session: session.to_vec(),
            probe_key: random::<32>().to_vec(),
            relay_only: !want_direct,
            relays: if want_relay { inner.relay_offers(&self.id) } else { Vec::new() },
            ..inner.introduction(&network, &local)
        };
        let sealed = inner.seal(&self.id, &network, &offer).ok_or(Reason::NotMember)?;
        let mut replies = inner.expect_answer(session, self.id);
        let sent = inner.send_introduction(&self.id, &network, session, &sealed, &inner.helpers());
        let mut answer = wait_answer(&mut replies, sent).await;
        let mut total = sent;
        // 先试对方可能驻留的节点，再查 DHT
        for dht in [false, true] {
            if answer.is_some() {
                break;
            }
            let guests = self.guests(inner, dht).await;
            let sent = inner.send_introduction(&self.id, &network, session, &sealed, &guests);
            answer = wait_answer(&mut replies, sent).await;
            total += sent;
        }
        inner.forget_offer(&session);
        let answer = answer.ok_or(if total == 0 { Reason::NoNode } else { Reason::PeerNotFound })?;

        // 对方选中的转发方案
        let relay = answer.relays.first().and_then(|r| {
            let ours = offer.relays.iter().find(|o| o.ticket == r.ticket)?;
            Some((ours.ticket.clone(), inner.helper(&ours.via.as_ref()?.key()?)?))
        });
        let punching = async {
            match want_direct {
                true => punch(inner.clone(), self.id, &offer, &answer, &local).await,
                false => None,
            }
        };
        let relaying = async {
            let (ticket, helper) = relay.clone()?;
            let route = helper.open_relay(ticket).await;
            if route.is_none() {
                inner.mark_relay_failed(helper.id);
            }
            route
        };
        let prefer = tokio::time::sleep(PREFER_DIRECT);
        tokio::pin!(punching, relaying, prefer);
        let (mut punch_done, mut relay_done) = (false, false);
        // 等待直连结果期间，先保留已就绪的转发
        let mut held = None;
        let mut wrong_key = false;
        while !(punch_done && relay_done) {
            let route = tokio::select! {
                r = &mut punching, if !punch_done => { punch_done = true; r }
                r = &mut relaying, if !relay_done => { relay_done = true; held = r; None }
                _ = &mut prefer, if held.is_some() && !prefer.is_elapsed() => None,
            };
            if let Some(route) = route {
                wrong_key |= self.apply(inner, route).await;
            }
            if (punch_done || prefer.is_elapsed() || self.live_link().is_some())
                && let Some(route) = held.take()
            {
                wrong_key |= self.apply(inner, route).await;
            }
        }
        if wrong_key {
            return Err(Reason::AuthFailed);
        }
        let link = self.live_link();
        if !want_direct || link.as_ref().is_some_and(|l| l.paths.has_direct()) {
            return Ok(());
        }
        if link.is_none() && relay.is_none() {
            let disabled = inner.relay_mode(&self.id) != RelayMode::Any;
            return Err(if disabled { Reason::RelayDisabled } else { Reason::NoRelay });
        }
        let hard = local.nat == NatBehavior::Varying && answer.nat() == NatBehavior::Varying;
        Err(if hard { Reason::BothNatHard } else { Reason::ProbeTimeout })
    }

    /// 已有连接时新增路径，否则经该路由建立连接。返回对方密钥是否不符。
    async fn apply(self: &Arc<Self>, inner: &Arc<Inner>, route: Route) -> bool {
        let result = match self.live_link() {
            Some(link) => link.paths.add(route).await,
            None => match inner.transport.connect(&inner.device, route, self.id, ALPN_PEER).await {
                Ok(conn) => {
                    self.start_session(inner, conn).await;
                    Ok(())
                }
                Err(e) => Err(e),
            },
        };
        if let Err(e) = result {
            let text = format!("{e:#}");
            tracing::warn!("启用路径失败（{route}）：{text}");
            return text.contains("设备 ID 不匹配");
        }
        if let Route::Direct { addr, sock } = route
            && inner.is_main(sock)
        {
            inner.cache_address(self.id, addr);
        }
        false
    }
}

fn allowed(mode: RelayMode, route: &Route) -> bool {
    match route {
        Route::Direct { .. } => true,
        Route::Relay { member: true, .. } => mode <= RelayMode::Members,
        Route::Relay { member: false, .. } => mode == RelayMode::Any,
        // 只用于连接节点
        Route::Tcp { .. } => false,
    }
}

/// 等待答复。所有途径都找不到对方时提前返回。
async fn wait_answer(replies: &mut mpsc::Receiver<Reply>, sent: usize) -> Option<Box<Introduction>> {
    let mut failed = 0;
    let wait = async {
        while failed < sent {
            match replies.recv().await? {
                Reply::Answer(a) => return Some(a),
                Reply::NotFound => failed += 1,
            }
        }
        None
    };
    tokio::time::timeout(REPLY_TIMEOUT, wait).await.ok().flatten()
}
