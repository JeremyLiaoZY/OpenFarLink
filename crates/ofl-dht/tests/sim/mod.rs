//! DHT 的单进程模拟器（设计文档 6.3）：直接调用核心逻辑，按轮收发消息。
//!
//! - 每个节点有固定的单程延迟，两节点间的往返时间为两者之和；没有回应的请求按 1 秒超时计。
//! - 恶意节点相互勾结：不保存、不返回任何值，被询问时只推荐离目标最近的恶意节点，
//!   试图把查找引入自己的包围圈。它们照常加入网络，因而会进入诚实节点的路由表。
//! - 下线的节点不回应任何请求。

#![allow(dead_code)]

use std::{collections::HashMap, net::SocketAddr};

use fastrand::Rng;
use ofl_dht::{Contact, Dht, K, Key, Lookup, Request, Response, distance};

#[derive(Debug, Clone)]
pub struct Params {
    pub nodes: usize,
    /// 恶意节点的比例。
    pub malicious: f64,
    /// 恶意节点集中在 16 个 /24 网段中；否则各自使用不同网段，是最坏的情况。
    pub clustered: bool,
    /// 发布之后、查找之前下线的诚实节点比例。
    pub churn: f64,
    pub trials: usize,
    pub seed: u64,
}

#[derive(Debug, Clone, Default)]
pub struct Report {
    /// 查找成功的比例。
    pub success: f64,
    /// 每次查找的平均轮数、消息数和耗时（毫秒）。
    pub rounds: f64,
    pub messages: f64,
    pub time_ms: f64,
    /// 诚实节点路由表的平均大小，以及其中恶意节点的比例。
    pub table: f64,
    pub table_malicious: f64,
}

struct Node {
    dht: Dht,
    online: bool,
    evil: bool,
    /// 单程延迟（毫秒）。
    delay: u64,
}

const TIMEOUT: u64 = 1000;
const SEEDS: usize = 8;

pub struct Sim {
    nodes: Vec<Node>,
    index: HashMap<Key, usize>,
    /// 按 ID 排序的恶意节点，便于找到离目标近的。
    evil: Vec<Contact>,
    rng: Rng,
    now: u64,
}

struct Outcome {
    lookup: Lookup,
    rounds: usize,
    time: u64,
}

impl Sim {
    pub fn build(p: &Params) -> Self {
        let mut rng = Rng::with_seed(p.seed);
        let mut nodes = Vec::with_capacity(p.nodes);
        let mut index = HashMap::new();
        let mut evil = Vec::new();
        for i in 0..p.nodes {
            // 种子节点是诚实的
            let bad = i >= SEEDS && rng.f64() < p.malicious;
            let ip = match (bad, p.clustered) {
                (true, true) => [66, 66, rng.u8(..16), rng.u8(..)],
                _ => [rng.u8(1..224), rng.u8(..), rng.u8(..), rng.u8(1..)],
            };
            let id: Key = std::array::from_fn(|_| rng.u8(..));
            let me = Contact { id, addr: SocketAddr::from((ip, 27272)) };
            index.insert(id, i);
            if bad {
                evil.push(me);
            }
            nodes.push(Node { dht: Dht::new(me), online: true, evil: bad, delay: rng.u64(5..150) });
        }
        evil.sort_by_key(|c| c.id);
        let mut sim = Self { nodes, index, evil, rng, now: 0 };
        let seeds: Vec<Contact> = sim.nodes[..SEEDS.min(p.nodes)].iter().map(|n| n.dht.me()).collect();
        for i in 0..p.nodes {
            sim.nodes[i].dht.bootstrap(&seeds, 0);
            sim.join(i);
        }
        sim
    }

    /// 查找自己的 ID 以认识邻居，再查找几个随机 ID 充实路由表。
    fn join(&mut self, i: usize) {
        let me = self.nodes[i].dht.me().id;
        self.lookup(i, me, false);
        for _ in 0..3 {
            let target = self.random_key();
            self.lookup(i, target, false);
        }
    }

    fn random_key(&mut self) -> Key {
        std::array::from_fn(|_| self.rng.u8(..))
    }

    /// 恶意节点推荐的节点：离目标最近的恶意节点。
    fn evil_nodes(&self, target: &Key) -> Vec<Contact> {
        let at = self.evil.partition_point(|c| c.id < *target);
        let window = &self.evil[at.saturating_sub(64)..(at + 64).min(self.evil.len())];
        let mut near: Vec<Contact> =
            window.iter().filter(|c| self.nodes[self.index[&c.id]].online).copied().collect();
        near.sort_by_key(|c| distance(&c.id, target));
        near.truncate(K);
        near
    }

    fn deliver(&mut self, from: usize, to: &Contact, req: Request) -> Option<(Response, u64)> {
        let &j = self.index.get(&to.id)?;
        let n = &self.nodes[j];
        if !n.online || n.addr() != to.addr {
            return None;
        }
        let rtt = self.nodes[from].delay + n.delay;
        let response = if n.evil {
            match req {
                Request::Ping => Response::Pong,
                Request::FindNode(t) => Response::Nodes(self.evil_nodes(&t)),
                Request::FindValue(t) => Response::Values { values: vec![], nodes: self.evil_nodes(&t) },
                Request::Store { .. } => Response::Stored(true),
            }
        } else {
            let me = self.nodes[from].dht.me();
            self.nodes[j].dht.handle(me, req, self.now)
        };
        Some((response, rtt))
    }

    fn lookup(&mut self, from: usize, target: Key, want_value: bool) -> Outcome {
        let mut lookup = self.nodes[from].dht.lookup(target, want_value);
        let (mut rounds, mut time) = (0, 0);
        loop {
            let batch = lookup.requests();
            if batch.is_empty() {
                break;
            }
            rounds += 1;
            let mut slowest = 0;
            for c in batch {
                let req = if want_value { Request::FindValue(target) } else { Request::FindNode(target) };
                match self.deliver(from, &c, req) {
                    Some((Response::Nodes(nodes), rtt)) => {
                        self.nodes[from].dht.on_reply(c, self.now);
                        lookup.on_reply(&c.id, nodes, vec![]);
                        slowest = slowest.max(rtt);
                    }
                    Some((Response::Values { values, nodes }, rtt)) => {
                        self.nodes[from].dht.on_reply(c, self.now);
                        lookup.on_reply(&c.id, nodes, values);
                        slowest = slowest.max(rtt);
                    }
                    _ => {
                        self.nodes[from].dht.on_timeout(&c.id);
                        lookup.on_failure(&c.id);
                        slowest = TIMEOUT;
                    }
                }
            }
            time += slowest;
        }
        Outcome { lookup, rounds, time }
    }

    fn random_honest(&mut self) -> usize {
        loop {
            let i = self.rng.usize(..self.nodes.len());
            if !self.nodes[i].evil && self.nodes[i].online {
                return i;
            }
        }
    }

    /// 发布：找到离键最近的 K 个节点，请它们保存。
    fn publish(&mut self, from: usize, key: Key, value: &[u8]) {
        let found = self.lookup(from, key, false);
        for c in found.lookup.closest(K) {
            self.deliver(from, &c, Request::Store { key, value: value.to_vec() });
        }
    }

    pub fn run(p: &Params) -> Report {
        let mut sim = Self::build(p);
        let records: Vec<(Key, Vec<u8>)> = (0..p.trials)
            .map(|_| {
                let key = sim.random_key();
                let value = sim.random_key().to_vec();
                let from = sim.random_honest();
                sim.publish(from, key, &value);
                (key, value)
            })
            .collect();
        // 发布之后部分诚实节点下线，不再重新发布
        let n = sim.nodes.len();
        for i in SEEDS..n {
            if !sim.nodes[i].evil && sim.rng.f64() < p.churn {
                sim.nodes[i].online = false;
            }
        }
        sim.now += 60_000;
        let mut report = Report::default();
        for (key, value) in &records {
            let from = sim.random_honest();
            let o = sim.lookup(from, *key, true);
            report.success += f64::from(u8::from(o.lookup.values().contains(value)));
            report.rounds += o.rounds as f64;
            report.messages += o.lookup.sent() as f64;
            report.time_ms += o.time as f64;
        }
        let trials = p.trials.max(1) as f64;
        report.success /= trials;
        report.rounds /= trials;
        report.messages /= trials;
        report.time_ms /= trials;
        let honest: Vec<&Node> = sim.nodes.iter().filter(|n| !n.evil).collect();
        let (mut total, mut bad) = (0usize, 0usize);
        for n in &honest {
            let all = n.dht.table().closest(&[0; 32], usize::MAX);
            total += all.len();
            bad += all.iter().filter(|c| sim.nodes[sim.index[&c.id]].evil).count();
        }
        report.table = total as f64 / honest.len().max(1) as f64;
        report.table_malicious = bad as f64 / total.max(1) as f64;
        report
    }
}

impl Node {
    fn addr(&self) -> SocketAddr {
        self.dht.me().addr
    }
}
