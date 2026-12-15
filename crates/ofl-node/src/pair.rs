//! 配对短码的设备一方（设计文档 5.4）：经种子节点的信箱和局域网组播交换消息。
//!
//! 两条通道同时使用，任一条能把消息送到即可。新设备还没有任何网络，只认得种子节点；
//! 网络只用自己的节点、或关闭了公共节点时，只能在同一局域网中配对。

use std::{
    net::{Ipv4Addr, SocketAddrV4},
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, bail};
use ofl_identity::{
    NodeRef, PublicKey,
    invite::MAX_MAIL,
    pair::{CODE_VALID, Guest, GuestEvent, Host, HostReply, PairCode},
    state::clean_name,
};
use tokio::net::UdpSocket;

use crate::{Inner, homes::GUEST_KEEP, lan, network::now_unix};

/// 局域网中的重发间隔。组播不可靠，消息又小，频繁重发即可。
const LAN_RESEND: Duration = Duration::from_secs(2);
/// 向信箱重新投递的间隔。信箱去重，重投只为新连上的节点。
const MAILBOX_RESEND: Duration = Duration::from_secs(10);
/// 管理员一方完成后继续重发答复的时间，以免对方没有收到。
const LINGER: Duration = Duration::from_secs(60);
const LAN_MAGIC: &[u8; 4] = b"OFP\x01";
/// 不使用的通道的下次发送时间。
const IDLE: Duration = Duration::from_secs(3600);

#[derive(Debug, Clone, PartialEq)]
pub enum PairState {
    Waiting,
    /// 管理员一方为对方的设备名，新设备一方为网络名。
    Done(String),
    Failed(String),
}

enum Role {
    Host { network: PublicKey, host: Box<Host>, grant: Option<Vec<u8>> },
    Guest(Guest),
}

pub struct Pairing {
    code: PairCode,
    role: Role,
    expires: u64,
    state: PairState,
    finished: Option<Instant>,
    seeds: bool,
    lan: bool,
}

/// 供界面显示的配对状态。
#[derive(Debug, Clone, PartialEq)]
pub struct PairStatus {
    /// 本机是显示短码的管理员设备。
    pub host: bool,
    /// 只在管理员设备上提供。
    pub code: Option<String>,
    pub network: Option<PublicKey>,
    pub expires: u64,
    pub state: PairState,
}

impl Pairing {
    fn host(&self) -> bool {
        matches!(self.role, Role::Host { .. })
    }

    /// 需要发出和重发的消息。
    fn outgoing(&self) -> Vec<Vec<u8>> {
        match &self.role {
            Role::Host { grant: Some(g), .. } => vec![g.clone()],
            Role::Host { host, .. } if host.waiting() => vec![host.offer().to_vec()],
            Role::Host { .. } => Vec::new(),
            Role::Guest(g) => g.replies().map(<[u8]>::to_vec).collect(),
        }
    }

    /// 过期后转为失败。
    fn expire(&mut self) {
        if self.state == PairState::Waiting && now_unix() >= self.expires {
            self.state = PairState::Failed(match self.host() {
                true => "短码已过期，没有设备使用".into(),
                false => "没有找到对方。请确认短码正确，且两台设备在同一局域网中，或都能连接公共节点".into(),
            });
        }
    }

    fn active(&self) -> bool {
        match self.state {
            PairState::Waiting => now_unix() < self.expires,
            PairState::Done(_) => self.host() && self.finished.is_some_and(|t| t.elapsed() < LINGER),
            PairState::Failed(_) => false,
        }
    }
}

impl Inner {
    /// 能否经种子节点的信箱配对。`network` 为管理员一方的网络。
    fn pair_via_seeds(&self, network: Option<&PublicKey>) -> bool {
        let settings = self.settings.borrow();
        let own_only = network.and_then(|n| self.networks.with(n, |n| n.view.policy.own_nodes_only));
        settings.use_public_nodes
            && own_only != Some(true)
            && !settings.seed_refs(self.config.builtin_seeds).is_empty()
    }

    fn pair_via_lan(&self) -> bool {
        self.settings.borrow().lan_discovery
            && self.transport.mux.socket_addr(0).is_some_and(|a| !a.ip().is_loopback())
    }

    fn start_pairing(&self, code: PairCode, role: Role, seeds: bool, lan: bool) {
        if !seeds && !lan {
            return;
        }
        let expires = now_unix() + CODE_VALID;
        let p = Pairing { code, role, expires, state: PairState::Waiting, finished: None, seeds, lan };
        *self.pairing.lock().unwrap() = Some(p);
        self.pairing_changed.notify_one();
        self.refresh_helpers();
    }

    /// 本机需要留意的配对信箱。
    pub(crate) fn pair_mailbox(&self) -> Option<[u8; 32]> {
        let p = self.pairing.lock().unwrap();
        p.as_ref().filter(|p| p.seeds && p.active()).map(|p| p.code.mailbox())
    }

    /// 种子节点：双方都认得，用作信箱。
    fn rendezvous(&self) -> Vec<NodeRef> {
        let refs = self.settings.borrow().seed_refs(self.config.builtin_seeds);
        let known = self.directory.lock().unwrap().list();
        let me = self.node_id();
        refs.into_iter()
            .filter_map(|r| {
                let id = r.key().filter(|id| *id != me)?;
                let addrs = &known.iter().find(|e| e.0 == id)?.1;
                Some(NodeRef::new(id, addrs.iter().map(ToString::to_string).collect(), String::new()))
            })
            .collect()
    }

    /// 保持与种子节点的连接，并把消息投入信箱。
    fn post_to_seeds(&self, address: &[u8; 32], messages: &[Vec<u8>]) {
        let seeds = self.rendezvous();
        let keep = Instant::now() + GUEST_KEEP;
        let mut added = false;
        {
            let mut guests = self.guests.lock().unwrap();
            for s in &seeds {
                let id = s.key().expect("已检查");
                if self.helper(&id).is_none() && !guests.contains_key(&id) {
                    guests.insert(id, (s.clone(), keep));
                    added = true;
                } else if let Some(g) = guests.get_mut(&id) {
                    g.1 = keep;
                }
            }
        }
        if added {
            self.directory_changed.notify_one();
        }
        for h in self.helpers().iter().filter(|h| seeds.iter().any(|s| s.key() == Some(h.id))) {
            for m in messages {
                h.put_mail(address, m.clone());
            }
        }
    }

    pub(crate) fn on_pair_message(self: &Arc<Self>, data: &[u8]) {
        let mut guard = self.pairing.lock().unwrap();
        let Some(p) = guard.as_mut().filter(|p| p.state == PairState::Waiting && p.active()) else { return };
        match &mut p.role {
            Role::Host { network, host, .. } => {
                let network = *network;
                match host.on_message(data) {
                    HostReply::Ignored => {}
                    HostReply::Wrong => {
                        tracing::warn!("有人用错误的短码尝试配对，短码已作废");
                        p.state = PairState::Failed("有设备输入了错误的短码，短码已作废，请重新生成".into());
                    }
                    HostReply::Accepted(a) => {
                        drop(guard);
                        let result = self.pair_grant(&network, &a);
                        let mut guard = self.pairing.lock().unwrap();
                        let Some(p) = guard.as_mut() else { return };
                        match result {
                            Ok(grant) => {
                                let name = clean_name(&a.name);
                                tracing::info!(
                                    "已用配对短码添加设备“{name}”，指纹 {}",
                                    a.device.fingerprint()
                                );
                                if let Role::Host { grant: g, .. } = &mut p.role {
                                    *g = Some(grant);
                                }
                                (p.state, p.finished) = (PairState::Done(name), Some(Instant::now()));
                            }
                            Err(e) => {
                                tracing::warn!("配对失败：{e:#}");
                                p.state = PairState::Failed(format!("{e:#}"));
                            }
                        }
                        drop(guard);
                        self.pairing_changed.notify_one();
                    }
                }
            }
            Role::Guest(guest) => match guest.on_message(data, now_unix()) {
                GuestEvent::Ignored => {}
                GuestEvent::Reply(_) => {
                    drop(guard);
                    // 立即发出，不等下一轮重发
                    self.pairing_changed.notify_one();
                }
                GuestEvent::Granted(g) => {
                    drop(guard);
                    let result = self.networks.adopt(g.network, &g.records, Vec::new());
                    let name = self
                        .networks
                        .view(&g.network)
                        .and_then(|v| v.genesis.as_ref().map(|g| g.name.clone()));
                    let mut guard = self.pairing.lock().unwrap();
                    let Some(p) = guard.as_mut() else { return };
                    p.state = match result {
                        Ok(()) => {
                            tracing::info!("已用配对短码加入网络 {:?}", g.network);
                            PairState::Done(name.unwrap_or_default())
                        }
                        Err(e) => {
                            tracing::warn!("用配对短码加入网络失败：{e:#}");
                            PairState::Failed(format!("{e:#}"))
                        }
                    };
                    drop(guard);
                    self.pairing_changed.notify_one();
                    self.refresh_helpers();
                }
            },
        }
    }

    /// 为对方签发证书，并加密加入所需的记录。
    fn pair_grant(&self, network: &PublicKey, a: &ofl_identity::pair::Accepted) -> anyhow::Result<Vec<u8>> {
        let issued = self.networks.pair_approve(network, &a.device, a.box_key, &a.name)?;
        self.networks.save();
        self.broadcast(network, &issued, None);
        self.refresh_helpers();
        let me = self.networks.me();
        // 内容超过信箱上限时，减少附带的管理员
        (0..crate::network::CONTACT_ADMINS)
            .rev()
            .find_map(|extra| {
                let records = self.networks.with(network, |n| {
                    let admins: Vec<_> =
                        n.admin_contacts(&me).iter().take(extra + 1).map(|m| m.device).collect();
                    n.view.starter(&n.set, &a.device, &admins)
                })?;
                Some(a.grant(network, records)).filter(|g| g.len() <= MAX_MAIL)
            })
            .context("答复过大，无法发出")
    }

    /// 生成短码，等待新设备输入。返回显示用的短码和过期时间。
    pub(crate) fn pair_host(&self, network: &PublicKey) -> anyhow::Result<(String, u64)> {
        let me = self.networks.me();
        let admin =
            self.networks.with(network, |n| n.view.admins.contains(&me)).context("本机没有加入该网络")?;
        if !admin {
            bail!("本机不是该网络的管理员");
        }
        let (seeds, lan) = (self.pair_via_seeds(Some(network)), self.pair_via_lan());
        if !seeds && !lan {
            bail!("配对短码需要公共节点或局域网发现，两者都已关闭。请改用邀请链接");
        }
        let code = PairCode::generate();
        let host = Box::new(Host::new(&code, now_unix()));
        self.start_pairing(code, Role::Host { network: *network, host, grant: None }, seeds, lan);
        if !seeds {
            tracing::info!("该网络不使用公共节点，只能在局域网中配对");
        }
        Ok((code.display(), now_unix() + CODE_VALID))
    }

    /// 输入其他设备显示的短码，加入它的网络。
    pub(crate) fn pair_join(&self, text: &str, name: &str) -> anyhow::Result<()> {
        let code = PairCode::parse(text).context("短码应为 10 位数字")?;
        let (seeds, lan) = (self.pair_via_seeds(None), self.pair_via_lan());
        if !seeds && !lan {
            bail!("配对短码需要公共节点或局域网发现，两者都已关闭。请改用邀请链接");
        }
        let guest =
            Guest::new(code, &self.networks.me(), &self.networks.secret().public(), &clean_name(name));
        self.start_pairing(code, Role::Guest(guest), seeds, lan);
        Ok(())
    }

    pub(crate) fn cancel_pairing(&self) -> anyhow::Result<()> {
        let mut p = self.pairing.lock().unwrap();
        let waiting = p.as_ref().is_some_and(|p| p.state == PairState::Waiting);
        if !waiting {
            bail!("没有进行中的配对");
        }
        *p = None;
        drop(p);
        self.pairing_changed.notify_one();
        self.refresh_helpers();
        Ok(())
    }

    pub(crate) fn pairing_status(&self) -> Option<PairStatus> {
        let mut p = self.pairing.lock().unwrap();
        let p = p.as_mut()?;
        p.expire();
        let (host, code, network) = match &p.role {
            Role::Host { network, .. } => (true, Some(p.code.display()), Some(*network)),
            Role::Guest(_) => (false, None, None),
        };
        Some(PairStatus { host, code, network, expires: p.expires, state: p.state.clone() })
    }
}

fn lan_packet(message: &[u8]) -> Vec<u8> {
    [&LAN_MAGIC[..], message].concat()
}

async fn send_lan(socket: &UdpSocket, interfaces: &[Ipv4Addr], messages: &[Vec<u8>]) {
    for ip in interfaces {
        if socket2::SockRef::from(socket).set_multicast_if_v4(ip).is_err() {
            continue;
        }
        for m in messages {
            let _ = socket.send_to(&lan_packet(m), SocketAddrV4::new(lan::GROUP, lan::PORT)).await;
        }
    }
}

/// 配对进行时收发消息。
pub(crate) async fn run(inner: Arc<Inner>) {
    let mut helpers = inner.helpers_changed.subscribe();
    loop {
        let channels =
            inner.pairing.lock().unwrap().as_ref().filter(|p| p.active()).map(|p| (p.seeds, p.lan));
        let Some((seeds, lan)) = channels else {
            inner.pairing_changed.notified().await;
            continue;
        };
        let interfaces = inner.lan_interfaces();
        let socket = match lan.then(|| lan::open(&interfaces)) {
            Some(Ok(s)) => Some(s),
            Some(Err(e)) => {
                tracing::warn!("无法在局域网中配对：{e}");
                None
            }
            None => None,
        };
        let mut buf = vec![0; 65_536];
        let mut lan_next = Instant::now();
        let mut mailbox_next = Instant::now();
        loop {
            let (messages, address) = {
                let mut p = inner.pairing.lock().unwrap();
                let Some(p) = p.as_mut().filter(|p| p.active()) else { break };
                (p.outgoing(), p.code.mailbox())
            };
            let now = Instant::now();
            if let Some(s) = &socket
                && now >= lan_next
            {
                send_lan(s, &interfaces, &messages).await;
                lan_next = now + LAN_RESEND;
            }
            if seeds && now >= mailbox_next {
                inner.post_to_seeds(&address, &messages);
                mailbox_next = now + MAILBOX_RESEND;
            }
            if socket.is_none() {
                lan_next = now + IDLE;
            }
            if !seeds {
                mailbox_next = now + IDLE;
            }
            let recv = async {
                match &socket {
                    Some(s) => s.recv_from(&mut buf).await.map(|(n, _)| buf[..n].to_vec()),
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                r = recv => match r {
                    Ok(data) => {
                        if let Some(m) = data.strip_prefix(LAN_MAGIC) {
                            inner.on_pair_message(m);
                        }
                    }
                    Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
                },
                _ = tokio::time::sleep_until(lan_next.min(mailbox_next).into()) => {}
                // 有新的消息要发，立即发出
                _ = inner.pairing_changed.notified() => (lan_next, mailbox_next) = (Instant::now(), Instant::now()),
                // 新连上的种子节点需要投递
                _ = helpers.changed() => mailbox_next = Instant::now(),
            }
        }
        if let Some(p) = inner.pairing.lock().unwrap().as_mut() {
            p.expire();
        }
        inner.refresh_helpers();
    }
}
