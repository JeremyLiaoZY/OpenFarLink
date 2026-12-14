//! 自建 DHT 的核心逻辑（设计文档 6.3）：路由表、记录存储和查找过程。
//!
//! 不读写网络和时钟，由调用方收发消息、提供时间，因此可以在单进程模拟器中运行数万个节点。
//!
//! - 参与者只有能被直接连上、开启了协助的节点，其余设备只查询。
//! - 键是匿名标识，值是用寻址密钥加密并认证的驻留信息。节点无法解读，恶意节点只能丢弃，不能伪造，
//!   因此查找只需找到任意一份有效的值。
//! - 防包围：同一网段在每个桶中只占少量位置；查找沿几条互不相交的路径进行（S/Kademlia 的做法）。

mod lookup;
mod store;
mod table;

use std::net::{IpAddr, SocketAddr};

pub use crate::{
    lookup::Lookup,
    store::{MAX_VALUE, Store, TTL},
    table::Table,
};

/// 节点 ID 和记录的键，均为 32 字节。节点 ID 即节点公钥。
pub type Key = [u8; 32];

/// 每个桶的容量，也是每条记录保存的副本数。
pub const K: usize = 16;
/// 每条路径同时进行的请求数。
pub const ALPHA: usize = 3;
/// 查找时互不相交的路径数。
pub const PATHS: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Contact {
    pub id: Key,
    pub addr: SocketAddr,
}

pub fn distance(a: &Key, b: &Key) -> Key {
    std::array::from_fn(|i| a[i] ^ b[i])
}

/// 网段：IPv4 取 /24，IPv6 取 /48，大致对应同一使用者。
pub fn group(ip: IpAddr) -> [u8; 6] {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            let o = ip.octets();
            [4, o[0], o[1], o[2], 0, 0]
        }
        IpAddr::V6(ip) => ip.octets()[..6].try_into().expect("长度固定"),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    Ping,
    /// 返回离目标最近的节点。
    FindNode(Key),
    /// 返回保存的值，以及离键最近的节点。
    FindValue(Key),
    Store {
        key: Key,
        value: Vec<u8>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Response {
    Pong,
    Nodes(Vec<Contact>),
    Values { values: Vec<Vec<u8>>, nodes: Vec<Contact> },
    Stored(bool),
}

/// 一个参与 DHT 的节点。时间以毫秒计，由调用方提供。
pub struct Dht {
    me: Contact,
    table: Table,
    store: Store,
}

impl Dht {
    pub fn new(me: Contact) -> Self {
        Self { me, table: Table::new(me.id), store: Store::default() }
    }

    pub fn me(&self) -> Contact {
        self.me
    }

    pub fn table(&self) -> &Table {
        &self.table
    }

    pub fn store(&self) -> &Store {
        &self.store
    }

    /// 已知但尚未确认在线的节点，例如种子节点。
    pub fn bootstrap(&mut self, contacts: &[Contact], now: u64) {
        for c in contacts {
            self.table.insert(*c, now);
        }
    }

    /// 处理其他参与者的请求。对方发来请求说明它在线，加入路由表。
    pub fn handle(&mut self, from: Contact, req: Request, now: u64) -> Response {
        if from.id != self.me.id {
            self.table.insert(from, now);
        }
        self.answer(Some(&from.id), from.addr.ip(), req, now)
    }

    /// 回答请求，不改变路由表。`asking` 为请求者的节点 ID，只查询的设备没有；`ip` 为请求来源。
    pub fn answer(&mut self, asking: Option<&Key>, ip: IpAddr, req: Request, now: u64) -> Response {
        match req {
            Request::Ping => Response::Pong,
            Request::FindNode(target) => Response::Nodes(self.closest_for(&target, asking)),
            Request::FindValue(key) => {
                Response::Values { values: self.store.get(&key, now), nodes: self.closest_for(&key, asking) }
            }
            Request::Store { key, value } => Response::Stored(self.store.put(key, value, ip, now)),
        }
    }

    fn closest_for(&self, target: &Key, asking: Option<&Key>) -> Vec<Contact> {
        let mut out = self.table.closest(target, K + 1);
        out.retain(|c| Some(&c.id) != asking);
        out.truncate(K);
        out
    }

    /// 开始一次查找，从路由表中离目标最近的节点出发。
    pub fn lookup(&self, target: Key, want_value: bool) -> Lookup {
        Lookup::new(target, self.me.id, self.table.closest(&target, K * PATHS), want_value)
    }

    /// 对方回复了请求，说明在线。
    pub fn on_reply(&mut self, from: Contact, now: u64) {
        self.table.insert(from, now);
    }

    pub fn on_timeout(&mut self, id: &Key) {
        self.table.fail(id);
    }

    pub fn expire(&mut self, now: u64) {
        self.store.expire(now);
    }

    pub fn knows(&self, id: &Key) -> bool {
        self.table.contains(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups() {
        let g = |s: &str| group(s.parse().unwrap());
        assert_eq!(g("1.2.3.4"), g("1.2.3.200"));
        assert_ne!(g("1.2.3.4"), g("1.2.4.4"));
        assert_eq!(g("::ffff:1.2.3.9"), g("1.2.3.4"));
        assert_eq!(g("2001:db8:1::1"), g("2001:db8:1:ffff::1"));
        assert_ne!(g("2001:db8:1::1"), g("2001:db8:2::1"));
    }
}
