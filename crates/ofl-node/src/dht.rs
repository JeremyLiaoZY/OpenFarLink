//! 接入自建 DHT（设计文档 6.3），作为第 4 种寻址方式。
//!
//! - 能从公网直接连上、愿意为陌生人服务的节点参与 DHT：维护路由表、替他人保存记录。
//! - 每台设备把驻留节点用寻址密钥加密后发布在 DHT 中，键是只有成员能算出的匿名标识。
//! - 前三种方式都找不到对方时，查询 DHT 得到对方的驻留节点。

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};

use noq::Connection;
use ofl_dht::{Contact, Dht, K, Key, Lookup, MAX_VALUE, Request, Response};
use ofl_discovery::NodeInfo;
use ofl_identity::{DiscoveryKey, NodeRef, PublicKey, SecretKey};
use ofl_proto::{
    ALPN_DHT,
    dht::{DhtContact, DhtKind, DhtPresence, DhtRequest, DhtResponse},
};
use ofl_transport::{Route, recv_message, remote_route, send_message};
use prost::Message;
use tokio::{sync::Semaphore, task::JoinSet};

use crate::{Inner, network::now_unix};

const CONNECT_TIMEOUT: Duration = Duration::from_millis(1500);
/// 单个请求从连接到收到回复的总时限。
const REQUEST_TIMEOUT: Duration = Duration::from_secs(3);
/// 一条传入连接最多处理的请求数。一次查找只向每个节点发一两个请求。
const MAX_REQUESTS: usize = 64;
/// 连接空闲这么久后关闭。一次查找中的后续请求会很快到来。
const IDLE_TIMEOUT: Duration = Duration::from_secs(10);
/// 参与者重新查找自己附近的节点，保持路由表为最新。
const REFRESH: Duration = Duration::from_secs(900);
/// 路由表很空时更频繁地补充：从 5 秒开始逐次加倍，最长 1 分钟。刚加入时名单可能还很少。
const SPARSE_MIN: Duration = Duration::from_secs(5);
const SPARSE_MAX: Duration = Duration::from_secs(60);
/// 设备重新发布驻留信息的间隔，短于记录的有效期。
const REPUBLISH: Duration = Duration::from_secs(1800);
/// 驻留信息超过这么久就不再采用。
const PRESENCE_VALID: u64 = 2 * 3600;
/// 查到的结果在这段时间内直接复用。没有找到时也记住一段时间，避免对方离线时反复查询。
const CACHE: Duration = Duration::from_secs(120);
const CACHE_MISS: Duration = Duration::from_secs(30);
/// 同时验证的新参与者数，防止借本机向大量地址发起连接。
const MAX_VERIFYING: usize = 16;

/// 毫秒级的单调时间，供 `ofl-dht` 使用。
fn now_ms() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis() as u64
}

pub struct State {
    /// 本机参与 DHT 时存在。
    dht: Mutex<Option<Dht>>,
    /// 本机签名的节点信息，参与时附在请求中。
    info: Mutex<Vec<u8>>,
    verifying: Arc<Semaphore>,
    found: Mutex<HashMap<PublicKey, (Instant, Vec<NodeRef>)>>,
}

impl State {
    pub fn new() -> Self {
        Self {
            dht: Mutex::default(),
            info: Mutex::default(),
            verifying: Arc::new(Semaphore::new(MAX_VERIFYING)),
            found: Mutex::default(),
        }
    }
}

/// 参与情况，供状态显示。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DhtStatus {
    pub nodes: usize,
    pub records: usize,
}

fn encode(req: &Request, info: &[u8]) -> DhtRequest {
    let (kind, key, value) = match req {
        Request::Ping => (DhtKind::Ping, Vec::new(), Vec::new()),
        Request::FindNode(t) => (DhtKind::FindNode, t.to_vec(), Vec::new()),
        Request::FindValue(k) => (DhtKind::FindValue, k.to_vec(), Vec::new()),
        Request::Store { key, value } => (DhtKind::Store, key.to_vec(), value.clone()),
    };
    DhtRequest { kind: kind.into(), key, value, info: info.to_vec() }
}

fn decode(req: &DhtRequest) -> Option<Request> {
    let key = || Key::try_from(&req.key[..]).ok();
    Some(match DhtKind::try_from(req.kind).ok()? {
        DhtKind::Ping => Request::Ping,
        DhtKind::FindNode => Request::FindNode(key()?),
        DhtKind::FindValue => Request::FindValue(key()?),
        DhtKind::Store => Request::Store { key: key()?, value: req.value.clone() },
    })
}

fn contacts(list: &[Contact]) -> Vec<DhtContact> {
    list.iter().map(|c| DhtContact { id: c.id.to_vec(), addr: c.addr.to_string() }).collect()
}

impl Inner {
    pub fn dht_status(&self) -> Option<DhtStatus> {
        let dht = self.dht.dht.lock().unwrap();
        dht.as_ref().map(|d| DhtStatus { nodes: d.table().len(), records: d.store().len() })
    }

    /// 可以连接的地址：有对应的主套接字，且除测试外必须是公网地址，防止被引向内网。
    fn usable(&self, addr: SocketAddr) -> bool {
        let ip = addr.ip();
        addr.port() != 0
            && !ip.is_unspecified()
            && !ip.is_multicast()
            && (self.config.allow_private || ofl_nat::is_public(ip))
            && self.main_socket(addr.is_ipv6()).is_some()
    }

    fn contact(&self, id: &[u8], addrs: &[SocketAddr]) -> Option<Contact> {
        let id = Key::try_from(id).ok()?;
        let addr = addrs.iter().copied().find(|a| self.usable(*a))?;
        Some(Contact { id, addr })
    }

    /// 查找的起点：路由表中离目标最近的节点，加上名单中的公共节点。
    fn starting_points(&self, target: &Key) -> Vec<Contact> {
        let mut out = match &*self.dht.dht.lock().unwrap() {
            Some(d) => d.table().closest(target, K * ofl_dht::PATHS),
            None => Vec::new(),
        };
        let mut listed = self.directory.lock().unwrap().list();
        listed.sort_by_key(|(_, _, verified)| !verified);
        for (id, addrs, _) in listed {
            if let Some(c) = self.contact(id.as_bytes(), &addrs)
                && !out.iter().any(|o| o.id == c.id)
            {
                out.push(c);
            }
        }
        out
    }

    /// 联系某参与者的结果，用于维护路由表。
    fn dht_seen(&self, c: Contact, ok: bool) {
        if let Some(d) = &mut *self.dht.dht.lock().unwrap() {
            match ok {
                true => d.on_reply(c, now_ms()),
                false => d.on_timeout(&c.id),
            }
        }
    }

    /// 回答传入的请求。本机不参与时返回 `None`。
    fn dht_answer(self: &Arc<Self>, ip: IpAddr, req: &DhtRequest) -> Option<DhtResponse> {
        let mut guard = self.dht.dht.lock().unwrap();
        let dht = guard.as_mut()?;
        let Some(request) = decode(req) else { return Some(DhtResponse::default()) };
        // 请求者自称是参与者：签名有效时记下，确认能连上后才加入路由表
        let asking = NodeInfo::open(&req.info, now_unix())
            .and_then(|(id, info)| self.contact(id.as_bytes(), &info.addrs()))
            .filter(|c| c.id != dht.me().id);
        if let Some(c) = asking.filter(|c| !dht.knows(&c.id))
            && let Ok(permit) = self.dht.verifying.clone().try_acquire_owned()
        {
            let inner = self.clone();
            self.spawn(async move {
                let pool = Pool::new(&inner);
                pool.ask(c, Request::Ping).await;
                pool.close();
                drop(permit);
            });
        }
        let response = dht.answer(asking.as_ref().map(|c| &c.id), ip, request, now_ms());
        Some(match response {
            Response::Pong => DhtResponse::default(),
            Response::Nodes(nodes) => DhtResponse { nodes: contacts(&nodes), ..Default::default() },
            Response::Values { values, nodes } => {
                DhtResponse { nodes: contacts(&nodes), values, ..Default::default() }
            }
            Response::Stored(stored) => DhtResponse { stored, ..Default::default() },
        })
    }

    /// 查找对方在 DHT 中发布的驻留节点。
    pub async fn dht_homes(self: &Arc<Self>, peer: &PublicKey) -> Vec<NodeRef> {
        if let Some((at, nodes)) = self.dht.found.lock().unwrap().get(peer)
            && at.elapsed() < if nodes.is_empty() { CACHE_MISS } else { CACHE }
        {
            return nodes.clone();
        }
        if !self.settings.borrow().use_public_nodes {
            return Vec::new();
        }
        let now = now_unix();
        let keys: Vec<DiscoveryKey> = self
            .networks
            .common(peer)
            .iter()
            .filter_map(|id| {
                self.networks.with(id, |n| (!n.view.policy.own_nodes_only).then(|| n.keys.clone()))
            })
            .flatten()
            .flatten()
            .collect();
        let pool = Pool::new(self);
        let mut best: Option<DhtPresence> = None;
        for key in keys {
            let target = key.dht_key(peer, now);
            let open = |v: &[u8]| {
                let p = DhtPresence::decode(&key.open_value(&target, v)?[..]).ok()?;
                (p.time.abs_diff(now) < PRESENCE_VALID).then_some(p)
            };
            let l = pool.lookup(target, Some(&|v: &[u8]| open(v).is_some())).await;
            for p in l.values().iter().filter_map(|v| open(v)) {
                if best.as_ref().is_none_or(|b| p.time > b.time) {
                    best = Some(p);
                }
            }
            if best.is_some() {
                break;
            }
        }
        pool.close();
        let nodes: Vec<NodeRef> = best
            .map(|p| {
                p.nodes.into_iter().filter(|n| n.key().is_some() && n.password.is_empty()).take(4).collect()
            })
            .unwrap_or_default();
        if !nodes.is_empty() {
            tracing::debug!("经 DHT 找到设备 {peer:?} 的 {} 个驻留节点", nodes.len());
        }
        let mut found = self.dht.found.lock().unwrap();
        found.retain(|_, (at, _)| at.elapsed() < CACHE);
        found.insert(*peer, (Instant::now(), nodes.clone()));
        nodes
    }

    /// 本机要在 DHT 中发布的值：每个网络的驻留节点，按键加密。
    fn dht_values(&self) -> Vec<(Key, Vec<u8>)> {
        if !self.settings.borrow().use_public_nodes {
            return Vec::new();
        }
        let (me, now) = (self.networks.me(), now_unix());
        let mut out = Vec::new();
        for id in self.networks.ids() {
            let mut nodes: Vec<NodeRef> =
                self.published_nodes(&id).into_iter().filter(|n| n.password.is_empty()).collect();
            let keys = self.networks.with(&id, |n| match n.view.policy.own_nodes_only {
                true => Vec::new(),
                false => n.keys.clone(),
            });
            if nodes.is_empty() {
                continue;
            }
            let mut plain = DhtPresence { nodes: nodes.clone(), time: now }.encode_to_vec();
            // 加密后不能超过单个值的上限
            while plain.len() + 64 > MAX_VALUE && nodes.len() > 1 {
                nodes.pop();
                plain = DhtPresence { nodes: nodes.clone(), time: now }.encode_to_vec();
            }
            for key in keys.into_iter().flatten() {
                for k in key.dht_keys(&me, now) {
                    out.push((k, key.seal_value(&k, &plain)));
                }
            }
        }
        out
    }

    /// 把值保存到离键最近的参与者上。返回保存成功的数量。
    async fn dht_store(self: &Arc<Self>, values: Vec<(Key, Vec<u8>)>) -> usize {
        let pool = Pool::new(self);
        let mut tasks = JoinSet::new();
        for (key, value) in values {
            let pool = pool.clone();
            tasks.spawn(async move {
                let targets = pool.lookup(key, None).await.closest(K);
                let mut stores = JoinSet::new();
                for c in targets {
                    let (pool, value) = (pool.clone(), value.clone());
                    stores.spawn(async move { pool.ask(c, Request::Store { key, value }).await });
                }
                stores.join_all().await.into_iter().filter(|r| *r == Some(Response::Stored(true))).count()
            });
        }
        let stored = tasks.join_all().await.into_iter().sum();
        pool.close();
        stored
    }

    /// 本机作为参与者的身份：能从公网直接连上，且愿意为陌生人服务。
    fn dht_identity(&self) -> Option<(Contact, Vec<u8>)> {
        if *self.reachable.borrow() != Some(true) || !self.serving_strangers() {
            return None;
        }
        let addrs = self.public_addresses();
        let me = self.contact(self.node_id().as_bytes(), &addrs)?;
        let info = NodeInfo::new(self.node_id(), &addrs, now_unix()).sign(&self.config.node);
        Some((me, info))
    }
}

/// 检查查到的值是否有效。
type Validator<'a> = dyn Fn(&[u8]) -> bool + Sync + 'a;

/// 一次操作中使用的连接，结束后关闭。每条连接使用全新的临时密钥。
#[derive(Clone)]
struct Pool {
    inner: Arc<Inner>,
    conns: Arc<Mutex<HashMap<Key, Connection>>>,
    info: Vec<u8>,
    me: Key,
}

impl Pool {
    fn new(inner: &Arc<Inner>) -> Self {
        let info = inner.dht.info.lock().unwrap().clone();
        let me = *inner.node_id().as_bytes();
        Self { inner: inner.clone(), conns: Arc::default(), info, me }
    }

    fn close(&self) {
        for (_, c) in self.conns.lock().unwrap().drain() {
            c.close(0u32.into(), b"done");
        }
    }

    async fn ask(&self, to: Contact, req: Request) -> Option<Response> {
        let reply = tokio::time::timeout(REQUEST_TIMEOUT, self.send(to, &req)).await.ok().flatten();
        let response = reply.map(|r| match req {
            Request::Ping => Response::Pong,
            Request::FindNode(_) => Response::Nodes(self.parse(&r.nodes)),
            Request::FindValue(_) => Response::Values { values: r.values, nodes: self.parse(&r.nodes) },
            Request::Store { .. } => Response::Stored(r.stored),
        });
        self.inner.dht_seen(to, response.is_some());
        response
    }

    async fn send(&self, to: Contact, req: &Request) -> Option<DhtResponse> {
        let cached = self.conns.lock().unwrap().get(&to.id).filter(|c| c.close_reason().is_none()).cloned();
        let conn = match cached {
            Some(c) => c,
            None => {
                let id = PublicKey::from_slice(&to.id)?;
                let route = Route::Direct { sock: self.inner.main_socket(to.addr.is_ipv6())?, addr: to.addr };
                let key = SecretKey::generate();
                let connect = self.inner.transport.connect(&key, route, id, ALPN_DHT);
                let conn = tokio::time::timeout(CONNECT_TIMEOUT, connect).await.ok()?.ok()?;
                self.conns.lock().unwrap().insert(to.id, conn.clone());
                conn
            }
        };
        let (mut send, mut recv) = conn.open_bi().await.ok()?;
        send_message(&mut send, &encode(req, &self.info)).await.ok()?;
        let _ = send.finish();
        recv_message(&mut recv).await.ok()
    }

    fn parse(&self, list: &[DhtContact]) -> Vec<Contact> {
        let parsed = list.iter().take(K).filter_map(|c| {
            let addr: SocketAddr = c.addr.parse().ok()?;
            self.inner.contact(&c.id, &[addr])
        });
        parsed.collect()
    }

    /// 查找离 `target` 最近的参与者。给出 `valid` 时同时查找值，只采纳通过检查的值，
    /// 恶意节点返回的无效值不会让查找提前结束。
    async fn lookup(&self, target: Key, valid: Option<&Validator<'_>>) -> Lookup {
        let mut l = Lookup::new(target, self.me, self.inner.starting_points(&target), valid.is_some());
        let mut tasks = JoinSet::new();
        loop {
            for c in l.requests() {
                let pool = self.clone();
                let req =
                    if valid.is_some() { Request::FindValue(target) } else { Request::FindNode(target) };
                tasks.spawn(async move { (c, pool.ask(c, req).await) });
            }
            let Some(Ok((c, response))) = tasks.join_next().await else { break };
            match response {
                Some(Response::Nodes(nodes)) => l.on_reply(&c.id, nodes, Vec::new()),
                Some(Response::Values { mut values, nodes }) => {
                    values.retain(|v| valid.is_some_and(|f| f(v)));
                    l.on_reply(&c.id, nodes, values);
                }
                _ => l.on_failure(&c.id),
            }
            if l.is_done() {
                break;
            }
        }
        l
    }
}

/// 处理一条传入的 DHT 连接。
pub async fn serve(inner: Arc<Inner>, conn: Connection) -> anyhow::Result<()> {
    let Some(Route::Direct { addr, .. }) = remote_route(&inner.transport.mux, &conn) else {
        conn.close(3u32.into(), b"unsupported");
        return Ok(());
    };
    for _ in 0..MAX_REQUESTS {
        let (mut send, mut recv) = tokio::time::timeout(IDLE_TIMEOUT, conn.accept_bi()).await??;
        let req: DhtRequest = tokio::time::timeout(REQUEST_TIMEOUT, recv_message(&mut recv)).await??;
        let Some(response) = inner.dht_answer(addr.ip(), &req) else {
            conn.close(4u32.into(), b"not participating");
            return Ok(());
        };
        send_message(&mut send, &response).await?;
        let _ = send.finish();
    }
    conn.close(0u32.into(), b"done");
    Ok(())
}

/// 根据可达性加入或退出 DHT，并保持路由表为最新。
pub async fn participate(inner: Arc<Inner>) {
    let mut reachable = inner.reachable.subscribe();
    let mut settings = inner.settings.subscribe();
    let mut refreshed: Option<Instant> = None;
    let mut sparse_wait = SPARSE_MIN;
    loop {
        reachable.borrow_and_update();
        settings.borrow_and_update();
        let identity = inner.dht_identity();
        let joined = {
            let mut dht = inner.dht.dht.lock().unwrap();
            match &identity {
                None => {
                    if dht.take().is_some() {
                        tracing::info!("退出 DHT");
                    }
                    inner.dht.info.lock().unwrap().clear();
                    false
                }
                Some((me, info)) => {
                    *inner.dht.info.lock().unwrap() = info.clone();
                    // 地址变化后重新加入，路由表中的其他节点会逐渐得知新地址
                    if dht.as_ref().is_none_or(|d| d.me() != *me) {
                        tracing::info!("参与 DHT，地址 {}", me.addr);
                        *dht = Some(Dht::new(*me));
                        (refreshed, sparse_wait) = (None, SPARSE_MIN);
                    }
                    let d = dht.as_mut().expect("刚刚设置");
                    d.expire(now_ms());
                    true
                }
            }
        };
        if joined {
            let sparse = inner.dht_status().is_some_and(|s| s.nodes < K);
            let every = if sparse { sparse_wait } else { REFRESH };
            if refreshed.is_none_or(|t| t.elapsed() >= every) {
                if sparse && refreshed.is_some() {
                    sparse_wait = (sparse_wait * 2).min(SPARSE_MAX);
                }
                refreshed = Some(Instant::now());
                let pool = Pool::new(&inner);
                pool.lookup(*inner.node_id().as_bytes(), None).await;
                pool.close();
                if let Some(s) = inner.dht_status() {
                    tracing::debug!("DHT 路由表有 {} 个节点，保存 {} 条记录", s.nodes, s.records);
                }
            }
        }
        tokio::select! {
            _ = tokio::time::sleep(SPARSE_MIN) => {}
            _ = reachable.changed() => {}
            _ = settings.changed() => {}
        }
    }
}

/// 在 DHT 中发布本机的驻留节点，变化时立即更新，否则定期刷新。
pub async fn publish(inner: Arc<Inner>) {
    let mut helpers = inner.helpers_changed.subscribe();
    let mut networks = inner.networks.changed.subscribe();
    let mut last: Option<(Vec<NodeRef>, Instant)> = None;
    loop {
        // 等连接稳定后再发布
        tokio::time::sleep(Duration::from_secs(5)).await;
        helpers.borrow_and_update();
        networks.borrow_and_update();
        let values = inner.dht_values();
        let homes: Vec<NodeRef> = inner
            .networks
            .ids()
            .iter()
            .flat_map(|id| inner.published_nodes(id))
            .filter(|n| n.password.is_empty())
            .collect();
        let due = last.as_ref().is_none_or(|(h, t)| *h != homes || t.elapsed() >= REPUBLISH);
        if !values.is_empty() && due {
            let count = values.len();
            let stored = inner.dht_store(values).await;
            tracing::debug!("在 DHT 发布 {count} 份驻留信息，共保存 {stored} 份副本");
            if stored > 0 {
                last = Some((homes, Instant::now()));
            }
        }
        let wait = match &last {
            Some((_, t)) => REPUBLISH.saturating_sub(t.elapsed()),
            None => SPARSE_MAX,
        };
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            _ = helpers.changed() => {}
            _ = networks.changed() => {}
        }
    }
}
