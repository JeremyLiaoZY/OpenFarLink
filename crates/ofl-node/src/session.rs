//! 与一台设备的连接上的控制流：确认共同网络、验证成员身份、同步记录，然后才开放通道
//! （设计文档 5.5、6.6、7.2）。

use std::{
    collections::{HashMap, HashSet, VecDeque},
    ops::Range,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, AtomicU16, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, anyhow, bail};
use bytes::Bytes;
use noq::{Connection, RecvStream, SendStream};
use ofl_identity::{PublicKey, RecordId, SignedRecord, Standing};
use ofl_proto::{
    DATAGRAM_IP, DATAGRAM_RELAY_IN, DATAGRAM_RELAY_OUT,
    control::{
        self, Common, Control, Digest, Have, Hello, IDS_PER_MESSAGE, Kind, MAX_NETWORKS, Records,
        RefuseReason, Refused, StreamKind, StreamOpen, StreamReply,
    },
};
use ofl_transport::{Paths, Reassembler, recv_message, send_message, split};
use ring::hmac;
use tokio::sync::{mpsc, watch};

use crate::{Incoming, Inner, Slot, acl, coordinate::Carrier, helper};

/// 端口转发：等待对方答复，以及对方连接本机端口的时间。
const FORWARD_TIMEOUT: Duration = Duration::from_secs(10);

/// 连接后必须在此时间内证明成员身份。
const VERIFY_TIMEOUT: Duration = Duration::from_secs(10);
/// 被拒绝的网络，隔多久再尝试。
const RETRY_REFUSED: Duration = Duration::from_secs(60);
/// 定期核对，补上可能遗漏的推送。
const DIGEST_INTERVAL: Duration = Duration::from_secs(300);
const QUEUE: usize = 4096;
/// 拒绝对方时附带的记录上限。
const MAX_PROOF: usize = 16;
/// 网络序号在数据报中占一个字节。
const MAX_INDEX: usize = 250;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Closed {
    ByMe,
    ByPeer,
}

#[derive(Debug, Default)]
struct Channel {
    /// 对方列出、但本机没有加入的网络为 `None`。
    network: Option<PublicKey>,
    /// 对方已证明成员身份。
    verified: bool,
    /// 对方已发来它有而本机没有的全部记录。
    synced: bool,
    closed: Option<Closed>,
    /// 尚未收齐的记录编号。
    have: Vec<RecordId>,
}

#[derive(Default)]
struct State {
    channels: Vec<Channel>,
    /// 客户端已发送、尚未得到答复的 `Hello` 所对应的序号范围。
    proposed: VecDeque<Range<usize>>,
    /// 被拒绝或已请求过的网络，避免反复尝试。
    waiting: HashMap<PublicKey, Instant>,
}

impl State {
    fn active(&self, network: &PublicKey) -> bool {
        self.channels.iter().any(|c| c.network == Some(*network) && c.closed.is_none())
    }
}

pub struct Session {
    pub peer: PublicKey,
    pub conn: Connection,
    pub paths: Arc<Paths>,
    client: bool,
    out: mpsc::Sender<Control>,
    state: Mutex<State>,
    /// 已开放的通道，下标为网络序号。
    open: RwLock<Vec<Option<PublicKey>>>,
    /// 是否至少有一个通道已开放。
    pub ready: watch::Sender<bool>,
    linked: AtomicBool,
    secret: [u8; 32],
    next_packet: AtomicU16,
    started: Instant,
}

impl Session {
    pub fn age(&self) -> Duration {
        self.started.elapsed()
    }

    pub fn alive(&self) -> bool {
        self.conn.close_reason().is_none()
    }

    pub fn open_networks(&self) -> Vec<PublicKey> {
        self.open.read().unwrap().iter().flatten().copied().collect()
    }

    /// 发送一个 IP 包。通道未开放时返回错误。
    pub fn send_packet(&self, network: &PublicKey, packet: &[u8]) -> anyhow::Result<()> {
        let index = self.open.read().unwrap().iter().position(|n| n.as_ref() == Some(network));
        let index = index.ok_or_else(|| anyhow!("通道尚未开放"))?;
        let max = self.conn.max_datagram_size().context("对方不支持数据报")?;
        let id = self.next_packet.fetch_add(1, Ordering::Relaxed);
        for part in split(&[DATAGRAM_IP, index as u8], id, packet, max).context("包过大")? {
            self.conn.send_datagram(part)?;
        }
        Ok(())
    }

    /// 打开到对方虚拟地址上 TCP 端口的流（端口转发）。
    pub async fn open_forward(
        &self,
        network: &PublicKey,
        port: u16,
    ) -> anyhow::Result<(SendStream, RecvStream)> {
        let index = self.open.read().unwrap().iter().position(|n| n.as_ref() == Some(network));
        let index = index.ok_or_else(|| anyhow!("通道尚未开放"))?;
        let (mut send, mut recv) = self.conn.open_bi().await?;
        let open = StreamOpen { kind: StreamKind::Forward.into(), network: index as u32, port: port.into() };
        send_message(&mut send, &open).await?;
        let reply: StreamReply = tokio::time::timeout(FORWARD_TIMEOUT * 2, recv_message(&mut recv))
            .await
            .context("对方没有响应")??;
        if !reply.error.is_empty() {
            bail!("对方未能连接端口 {port}：{}", reply.error);
        }
        Ok((send, recv))
    }

    /// 通过本连接直接传递协调内容。
    pub fn introduce(&self, payload: Vec<u8>) -> bool {
        self.linked.load(Ordering::Relaxed) && self.out.try_send(Kind::Introduction(payload).into()).is_ok()
    }

    fn post(&self, kind: Kind) {
        if self.out.try_send(kind.into()).is_err() {
            // 对方长时间不接收，断开后重新同步
            self.conn.close(0u32.into(), b"control backlog");
        }
    }

    fn token(&self, network: &PublicKey) -> Vec<u8> {
        hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &self.secret), network.as_bytes()).as_ref().to_vec()
    }

    /// 把新记录告知对方。只发给已证明身份的对方。
    pub fn push(&self, network: &PublicKey, records: &[SignedRecord]) {
        let index = self
            .state
            .lock()
            .unwrap()
            .channels
            .iter()
            .position(|c| c.network == Some(*network) && c.verified && c.closed.is_none());
        if let Some(i) = index {
            for records in control::batches(records.to_vec()) {
                self.post(Kind::Records(Records { network: i as u32, records }));
            }
        }
    }

    /// 为尚未开通的共同网络发起协商。服务端只能请客户端来做。
    fn propose(&self, inner: &Inner) {
        let mut s = self.state.lock().unwrap();
        s.waiting.retain(|_, t| t.elapsed() < RETRY_REFUSED);
        let networks: Vec<_> = inner
            .networks
            .common(&self.peer)
            .into_iter()
            .filter(|n| !s.active(n) && !s.waiting.contains_key(n))
            .take(MAX_NETWORKS)
            .collect();
        if !self.client {
            s.waiting.extend(networks.iter().map(|n| (*n, Instant::now())));
        }
        self.list(&mut s, networks);
    }

    fn list(&self, s: &mut State, networks: Vec<PublicKey>) {
        if networks.is_empty() {
            return;
        }
        let tokens = networks.iter().map(|n| self.token(n)).collect();
        if self.client {
            let first = s.channels.len();
            s.channels.extend(networks.iter().map(|n| Channel { network: Some(*n), ..Default::default() }));
            s.proposed.push_back(first..s.channels.len());
            if s.channels.len() > MAX_INDEX {
                self.conn.close(0u32.into(), b"renumber");
                return;
            }
        }
        self.post(Kind::Hello(Hello { version: control::VERSION, networks: tokens }));
    }

    fn send_credential(&self, inner: &Inner, index: usize, network: &PublicKey) {
        let me = inner.networks.me();
        let records = inner.networks.with(network, |n| n.view.credential(&n.set, &me)).unwrap_or_default();
        self.post(Kind::Credential(Records { network: index as u32, records }));
    }

    fn refuse(&self, index: usize, standing: Option<Standing>, proof: Vec<SignedRecord>) {
        let reason = match standing {
            Some(Standing::Revoked) => RefuseReason::Revoked,
            Some(Standing::Expired) => RefuseReason::Expired,
            Some(Standing::Suspended) => RefuseReason::Suspended,
            Some(_) => RefuseReason::NotMember,
            None => RefuseReason::Left,
        };
        let refused = Refused {
            network: index as u32,
            reason: reason.into(),
            records: proof.into_iter().take(MAX_PROOF).collect(),
        };
        self.post(Kind::Refused(refused));
    }

    /// 网络状态变化后重新检查：关闭不再合格的通道，开通新的共同网络。
    pub fn recheck(&self, inner: &Inner) {
        let mut refused = Vec::new();
        {
            let mut s = self.state.lock().unwrap();
            for (i, c) in s.channels.iter_mut().enumerate() {
                let Some(network) = c.network.filter(|_| c.verified && c.closed.is_none()) else { continue };
                let standing = inner.networks.with(&network, |n| n.view.standing(&self.peer));
                if standing != Some(Standing::Member) {
                    c.closed = Some(Closed::ByMe);
                    refused.push((i, network, standing));
                }
            }
        }
        for (i, network, standing) in refused {
            tracing::info!("关闭与设备 {:?} 在网络 {network:?} 中的通道：{standing:?}", self.peer);
            let proof = inner.networks.with(&network, |n| n.view.removal_proof(&n.set, &self.peer));
            self.refuse(i, standing, proof.unwrap_or_default());
        }
        self.propose(inner);
        self.update_open(inner);
    }

    /// 重新计算已开放的通道。没有任何可用网络时断开连接。
    fn update_open(&self, inner: &Inner) {
        let me = inner.networks.me();
        let s = self.state.lock().unwrap();
        let member = |n: &PublicKey| {
            let both = |v: &ofl_identity::View| {
                v.standing(&me) == Standing::Member && v.standing(&self.peer) == Standing::Member
            };
            inner.networks.view(n).is_some_and(|v| both(&v))
        };
        let open: Vec<_> = s
            .channels
            .iter()
            .map(|c| c.network.filter(|n| c.verified && c.synced && c.closed.is_none() && member(n)))
            .collect();
        let pending =
            s.channels.is_empty() || s.channels.iter().any(|c| c.network.is_some() && c.closed.is_none());
        drop(s);
        let any = open.iter().any(Option::is_some);
        *self.open.write().unwrap() = open;
        self.ready.send_if_modified(|r| std::mem::replace(r, any) != any);
        if !pending {
            let conn = self.conn.clone();
            // 稍等片刻，让拒绝原因先送达
            inner.spawn(async move {
                tokio::time::sleep(Duration::from_millis(300)).await;
                conn.close(2u32.into(), b"not a member");
            });
        }
    }

    fn send_digest(&self, inner: &Inner, index: usize, network: &PublicKey) {
        if let Some(digest) = inner.networks.with(network, |n| n.set.digest()) {
            self.post(Kind::Digest(Digest { network: index as u32, digest: digest.to_vec() }));
        }
    }

    fn verified(&self, index: u32) -> Option<PublicKey> {
        let s = self.state.lock().unwrap();
        s.channels.get(index as usize).filter(|c| c.verified && c.closed.is_none())?.network
    }

    /// 返回错误时断开连接。
    fn on_control(self: &Arc<Self>, inner: &Arc<Inner>, kind: Kind) -> anyhow::Result<()> {
        match kind {
            Kind::Hello(m) => self.on_hello(inner, m)?,
            Kind::Common(m) => {
                let range = self.state.lock().unwrap().proposed.pop_front().context("多余的答复")?;
                for i in range {
                    let known = m.networks.contains(&(i as u32));
                    let mut s = self.state.lock().unwrap();
                    let Some(network) = s.channels[i].network else { continue };
                    if !known {
                        s.channels[i].closed = Some(Closed::ByPeer);
                        s.waiting.insert(network, Instant::now());
                        continue;
                    }
                    drop(s);
                    self.send_credential(inner, i, &network);
                }
            }
            Kind::Credential(m) => {
                let i = m.network as usize;
                let network = {
                    let s = self.state.lock().unwrap();
                    s.channels.get(i).filter(|c| c.closed.is_none() && !c.verified).and_then(|c| c.network)
                };
                let Some(network) = network else { return Ok(()) };
                // 对方此时还是陌生人，只保存能证明其身份的记录
                let checked = inner.networks.check_credential(&network, &self.peer, &m.records);
                let (standing, proof) = match checked {
                    Some(c) => {
                        inner.broadcast(&network, &c.added, Some(self.peer));
                        (Some(c.standing), c.removal_proof)
                    }
                    None => (None, Vec::new()),
                };
                if standing == Some(Standing::Member) {
                    self.state.lock().unwrap().channels[i].verified = true;
                    if !self.client {
                        self.send_credential(inner, i, &network);
                    }
                    if !self.linked.swap(true, Ordering::Relaxed) {
                        inner.peer(self.peer).set_link(self.clone());
                    }
                    self.send_digest(inner, i, &network);
                } else {
                    tracing::warn!(
                        "设备 {:?} 不能证明自己是网络 {network:?} 的成员：{standing:?}",
                        self.peer
                    );
                    self.state.lock().unwrap().channels[i].closed = Some(Closed::ByMe);
                    self.refuse(i, standing, proof);
                }
            }
            Kind::Refused(m) => {
                let network = {
                    let mut s = self.state.lock().unwrap();
                    let Some(c) = s.channels.get_mut(m.network as usize) else { return Ok(()) };
                    c.closed.get_or_insert(Closed::ByPeer);
                    let network = c.network;
                    s.waiting.extend(network.map(|n| (n, Instant::now())));
                    network
                };
                let Some(network) = network else { return Ok(()) };
                // 附带的记录用来说明本机为何被拒绝，只有成员才会提供，不接受陌生人的
                let member = inner.networks.with(&network, |n| n.view.standing(&self.peer));
                if member == Some(Standing::Member) && m.records.len() <= MAX_PROOF {
                    inner.ingest(&network, &m.records, Some(self.peer));
                }
                tracing::warn!(
                    "设备 {:?} 拒绝了本机在网络 {network:?} 中的身份：{:?}",
                    self.peer,
                    m.reason()
                );
                if let Some(peer) = inner.existing_peer(&self.peer) {
                    peer.on_refused(m.reason());
                }
            }
            Kind::Digest(m) => {
                let Some(network) = self.verified(m.network) else { return Ok(()) };
                let Some((digest, ids)) = inner.networks.with(&network, |n| {
                    (n.set.digest(), n.set.iter().map(|(id, _)| id.0).collect::<Vec<_>>())
                }) else {
                    return Ok(());
                };
                if digest[..] == m.digest[..] {
                    self.post(Kind::Synced(m.network));
                } else {
                    let count = ids.len().div_ceil(IDS_PER_MESSAGE).max(1);
                    for n in 0..count {
                        let end = ids.len().min((n + 1) * IDS_PER_MESSAGE);
                        let part = ids[(n * IDS_PER_MESSAGE).min(end)..end].concat();
                        self.post(Kind::Have(Have { network: m.network, ids: part, last: n + 1 == count }));
                    }
                }
            }
            Kind::Have(m) => {
                let Some(network) = self.verified(m.network) else { return Ok(()) };
                let have = {
                    let mut s = self.state.lock().unwrap();
                    let c = &mut s.channels[m.network as usize];
                    c.have.extend(m.ids.as_chunks::<32>().0.iter().map(|b| RecordId(*b)));
                    if c.have.len() > ofl_identity::record::MAX_RECORDS {
                        bail!("记录编号过多");
                    }
                    if !m.last {
                        return Ok(());
                    }
                    std::mem::take(&mut c.have).into_iter().collect::<HashSet<_>>()
                };
                let missing = inner.networks.with(&network, |n| {
                    let lacks = n.set.iter().filter(|(id, _)| !have.contains(id));
                    lacks.map(|(_, e)| e.raw.clone()).collect::<Vec<_>>()
                });
                for records in control::batches(missing.unwrap_or_default()) {
                    self.post(Kind::Records(Records { network: m.network, records }));
                }
                self.post(Kind::Synced(m.network));
            }
            Kind::Records(m) => {
                if let Some(network) = self.verified(m.network) {
                    inner.ingest(&network, &m.records, Some(self.peer));
                }
            }
            Kind::Synced(i) => {
                if let Some(network) = self.verified(i) {
                    let c = &mut self.state.lock().unwrap().channels[i as usize];
                    if !std::mem::replace(&mut c.synced, true) {
                        tracing::info!("与设备 {:?} 在网络 {network:?} 中的通道已开放", self.peer);
                    }
                }
            }
            Kind::Introduction(payload) => {
                if self.linked.load(Ordering::Relaxed) {
                    inner.on_introduction(&payload, Carrier::Link(self.clone()));
                }
            }
        }
        self.update_open(inner);
        Ok(())
    }

    fn on_hello(&self, inner: &Inner, m: Hello) -> anyhow::Result<()> {
        if m.version != control::VERSION {
            self.conn.close(4u32.into(), b"version mismatch");
            bail!("对方的协议版本为 {}，本机为 {}", m.version, control::VERSION);
        }
        if m.networks.len() > MAX_NETWORKS {
            bail!("网络过多");
        }
        let mine: HashMap<_, _> = inner.networks.ids().into_iter().map(|n| (self.token(&n), n)).collect();
        let listed: Vec<_> = m.networks.iter().map(|t| mine.get(t).copied()).collect();
        let mut s = self.state.lock().unwrap();
        if self.client {
            let networks = listed.into_iter().flatten().filter(|n| !s.active(n)).collect();
            self.list(&mut s, networks);
            return Ok(());
        }
        let first = s.channels.len();
        if first + listed.len() > MAX_INDEX {
            bail!("网络序号已用完");
        }
        // 对方重新列出同一网络时，以新的序号为准
        for c in s.channels.iter_mut().filter(|c| listed.contains(&c.network)) {
            c.closed.get_or_insert(Closed::ByPeer);
        }
        s.channels.extend(listed.iter().map(|n| Channel { network: *n, ..Default::default() }));
        drop(s);
        let known = listed.iter().enumerate().filter(|(_, n)| n.is_some());
        let networks = known.map(|(i, _)| (first + i) as u32).collect();
        // 凭证含有设备名等内容，等对方先证明成员身份后再发出。客户端已知道本机是谁
        self.post(Kind::Common(Common { version: control::VERSION, networks }));
        Ok(())
    }

    fn on_datagram(&self, inner: &Inner, reassembler: &mut Reassembler, mut data: Bytes) {
        match data.first() {
            Some(&DATAGRAM_IP) if data.len() > 2 => {
                let index = data[1] as usize;
                let Some(packet) = reassembler.push(data.split_off(2)) else { return };
                let network = self.open.read().unwrap().get(index).copied().flatten();
                if let Some(network) = network
                    && inner.accepts(&network, &self.peer, &packet)
                {
                    // 处理不过来时丢弃，由内层协议重传
                    let _ = inner.packets.try_send(Incoming { network, from: self.peer, packet });
                }
            }
            Some(&DATAGRAM_RELAY_OUT) if *self.ready.borrow() => inner.assist.forward(&self.conn, data),
            Some(&DATAGRAM_RELAY_IN) => {
                if let Some(h) = inner.helper(&self.peer) {
                    h.deliver(data);
                }
            }
            _ => {}
        }
    }
}

/// 运行一条设备间连接，直到关闭。`peer` 为对方已在握手中证明的公钥。
/// 传入连接的 `slot` 在对方证明成员身份后归还。
pub async fn run(
    inner: Arc<Inner>,
    conn: Connection,
    peer: PublicKey,
    slot: Option<Slot>,
) -> anyhow::Result<()> {
    let client = conn.side().is_client();
    let (send, recv) = match client {
        true => conn.open_bi().await?,
        false => tokio::time::timeout(VERIFY_TIMEOUT, conn.accept_bi()).await.context("对方没有响应")??,
    };
    let mut secret = [0; 32];
    conn.export_keying_material(&mut secret, b"openfarlink network id", b"")
        .map_err(|_| anyhow!("无法导出会话密钥"))?;
    let (out, outbox) = mpsc::channel(QUEUE);
    let session = Arc::new(Session {
        peer,
        paths: Paths::new(inner.transport.mux.clone(), &conn),
        conn,
        client,
        out,
        state: Mutex::default(),
        open: RwLock::default(),
        ready: watch::Sender::new(false),
        linked: AtomicBool::new(client),
        secret,
        next_packet: AtomicU16::new(0),
        started: Instant::now(),
    });
    if client {
        inner.peer(peer).set_link(session.clone());
        session.propose(&inner);
    }
    let result = drive(&inner, &session, send, recv, outbox, slot).await;
    session.conn.close(0u32.into(), b"done");
    if let Some(p) = inner.existing_peer(&peer) {
        p.clear_link(&session);
    }
    result
}

async fn drive(
    inner: &Arc<Inner>,
    session: &Arc<Session>,
    mut send: SendStream,
    mut recv: RecvStream,
    mut outbox: mpsc::Receiver<Control>,
    slot: Option<Slot>,
) -> anyhow::Result<()> {
    let writing = async {
        while let Some(m) = outbox.recv().await {
            send_message(&mut send, &m).await?;
        }
        anyhow::Ok(())
    };
    let reading = async {
        loop {
            let m: Control = recv_message(&mut recv).await?;
            if let Some(kind) = m.kind {
                session.on_control(inner, kind)?;
            }
        }
    };
    let datagrams = async {
        let mut reassembler = Reassembler::default();
        loop {
            session.on_datagram(inner, &mut reassembler, session.conn.read_datagram().await?);
        }
    };
    let streams = async {
        loop {
            let (send, recv) = session.conn.accept_bi().await?;
            inner.spawn(accept_stream(inner.clone(), session.clone(), send, recv));
        }
    };
    let verifying = async {
        let mut ready = session.ready.subscribe();
        let _ = tokio::time::timeout(VERIFY_TIMEOUT, ready.wait_for(|r| *r)).await;
        if !session.state.lock().unwrap().channels.iter().any(|c| c.verified) {
            bail!("对方没有证明成员身份");
        }
        drop(slot);
        std::future::pending().await
    };
    // 通道开放后请对方协助。对方离开又回到网络时重新请求
    let assisting = async {
        let mut ready = session.ready.subscribe();
        loop {
            if ready.wait_for(|r| *r).await.is_err() {
                return std::future::pending().await;
            }
            if let Err(e) = helper::run_member(inner, session).await {
                tracing::debug!("设备 {:?} 的协助中断：{e:#}", session.peer);
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    };
    let checking = async {
        loop {
            tokio::time::sleep(DIGEST_INTERVAL).await;
            let channels: Vec<_> = {
                let s = session.state.lock().unwrap();
                let live = |c: &Channel| c.network.filter(|_| c.verified && c.closed.is_none());
                s.channels.iter().enumerate().filter_map(|(i, c)| Some((i, live(c)?))).collect()
            };
            for (i, network) in channels {
                session.send_digest(inner, i, &network);
            }
        }
    };
    tokio::select! {
        r = writing => r,
        r = reading => r,
        r = datagrams => r,
        r = streams => r,
        r = verifying => r,
        r = assisting => r,
        _ = checking => Ok(()),
    }
}

async fn accept_stream(inner: Arc<Inner>, session: Arc<Session>, send: SendStream, mut recv: RecvStream) {
    let mut ready = session.ready.subscribe();
    let served = async {
        // 业务流只在通道开放后处理
        ready.wait_for(|r| *r).await?;
        let open: StreamOpen = recv_message(&mut recv).await?;
        match open.kind() {
            StreamKind::Assist => {
                inner.assist.serve_stream(session.conn.clone(), send, recv, true).await?;
            }
            StreamKind::Forward => serve_forward(&inner, &session, &open, send, recv).await?,
            StreamKind::Unknown => tracing::debug!("不支持的流类型 {}", open.kind),
        }
        anyhow::Ok(())
    };
    let revoked = async {
        let mut ready = session.ready.subscribe();
        let _ = ready.wait_for(|r| *r).await;
        let _ = ready.wait_for(|r| !*r).await;
    };
    tokio::select! {
        r = served => if let Err(e) = r {
            tracing::debug!("与设备 {:?} 的流结束：{e:#}", session.peer);
        },
        // 失去成员身份后立即停止协助
        _ = revoked => {}
        // `ready` 由本任务持有的会话保存，连接断开后不会再变化，不能只等它
        _ = session.conn.closed() => {}
    }
}

/// 对方请求连接本机的 TCP 端口：按访问规则检查后，连接本机在该网络中的虚拟地址，
/// 因此能访问的服务与经虚拟网卡访问时相同。
async fn serve_forward(
    inner: &Inner,
    session: &Session,
    open: &StreamOpen,
    mut send: SendStream,
    recv: RecvStream,
) -> anyhow::Result<()> {
    let connect = async {
        let network = session.open.read().unwrap().get(open.network as usize).copied().flatten();
        let network = network.context("通道未开放")?;
        let port = u16::try_from(open.port).ok().filter(|p| *p != 0).context("端口无效")?;
        let view = inner.networks.view(&network).context("未知网络")?;
        let me = inner.networks.me();
        if !acl::allows_tcp(&view, &session.peer, &me, port) {
            bail!("访问规则不允许");
        }
        let m = view.members.get(&me).context("本机不是成员")?;
        let ip: std::net::IpAddr = m.ipv4.filter(|_| !m.ipv4_conflict).map_or(m.ipv6.into(), Into::into);
        let tcp = tokio::time::timeout(FORWARD_TIMEOUT, tokio::net::TcpStream::connect((ip, port))).await;
        tcp.context("连接超时")?.context("连接被拒绝")
    };
    match connect.await {
        Err(e) => {
            send_message(&mut send, &StreamReply { error: format!("{e:#}") }).await?;
            let _ = send.finish();
        }
        Ok(mut tcp) => {
            let _ = tcp.set_nodelay(true);
            send_message(&mut send, &StreamReply::default()).await?;
            let mut stream = tokio::io::join(recv, send);
            tokio::io::copy_bidirectional(&mut tcp, &mut stream).await?;
        }
    }
    Ok(())
}
