//! 公共节点名单（设计文档 6.1、6.2）。
//!
//! 不读写网络和时钟。只有亲自连通过的节点才会推荐给他人，防止虚假地址扩散。

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
};

use ofl_identity::{NodeRef, PublicKey, SecretKey};
use prost::Message;

const SIGN_DOMAIN: &[u8] = b"openfarlink/node-info/1";
/// 节点信息的有效期。节点在线时会不断更新。
pub const INFO_VALID: u64 = 24 * 3600;
const CLOCK_SKEW: u64 = 600;
const MAX_INFO: usize = 1024;
const MAX_ADDRS: usize = 4;
/// 名单总数、单个来源和单个网段的数量上限，限制恶意节点的占比。
const MAX_ENTRIES: usize = 256;
const MAX_PER_SOURCE: usize = 32;
const MAX_PER_GROUP: usize = 8;
/// 连续失败多次后移出名单。
const MAX_FAILURES: u32 = 4;
/// 单次推荐给他人的数量。
pub const MAX_RECOMMENDED: usize = 16;

#[derive(Clone, PartialEq, Message)]
pub struct NodeInfo {
    #[prost(bytes = "vec", tag = "1")]
    pub id: Vec<u8>,
    #[prost(string, repeated, tag = "2")]
    pub addrs: Vec<String>,
    #[prost(uint64, tag = "3")]
    pub issued: u64,
    /// 介绍人：本机在 NAT 之后、只按 IP 过滤，要先经介绍人通知，才能连入（设计文档 6.12）。
    /// 这样的节点只做转发，不做驻留节点。
    #[prost(message, optional, tag = "4")]
    pub via: Option<NodeRef>,
}

#[derive(Clone, PartialEq, Message)]
struct Signed {
    #[prost(bytes = "vec", tag = "1")]
    body: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    signature: Vec<u8>,
}

impl NodeInfo {
    pub fn new(id: PublicKey, addrs: &[SocketAddr], now: u64) -> Self {
        let addrs = addrs.iter().take(MAX_ADDRS).map(ToString::to_string).collect();
        Self { id: id.as_bytes().to_vec(), addrs, issued: now, via: None }
    }

    /// 介绍人的公钥。
    pub fn introducer(&self) -> Option<PublicKey> {
        self.via.as_ref()?.key()
    }

    pub fn sign(&self, key: &SecretKey) -> Vec<u8> {
        let body = self.encode_to_vec();
        let signature = key.sign(&[SIGN_DOMAIN, &body].concat()).to_vec();
        Signed { body, signature }.encode_to_vec()
    }

    /// 验证签名和时效。
    pub fn open(raw: &[u8], now: u64) -> Option<(PublicKey, Self)> {
        if raw.len() > MAX_INFO {
            return None;
        }
        let s = Signed::decode(raw).ok()?;
        let info = Self::decode(&s.body[..]).ok()?;
        let id = PublicKey::from_slice(&info.id)?;
        let fresh = info.issued <= now + CLOCK_SKEW && now < info.issued.saturating_add(INFO_VALID);
        let valid = fresh && id.verify(&[SIGN_DOMAIN, &s.body].concat(), &s.signature);
        (valid && !info.addrs().is_empty()).then_some((id, info))
    }

    pub fn addrs(&self) -> Vec<SocketAddr> {
        let usable = |a: &SocketAddr| a.port() != 0 && !a.ip().is_unspecified() && !a.ip().is_multicast();
        self.addrs.iter().filter_map(|a| a.parse().ok()).filter(usable).take(MAX_ADDRS).collect()
    }
}

#[derive(Debug, Clone)]
struct Entry {
    addrs: Vec<SocketAddr>,
    issued: u64,
    /// 原始签名信息。种子节点没有。
    raw: Vec<u8>,
    /// 由谁推荐。`None` 表示用户或程序指定，不受数量限制。
    source: Option<PublicKey>,
    verified: bool,
    failures: u32,
    /// 介绍人。有介绍人的节点只用于转发。
    via: Option<NodeRef>,
}

/// 大致代表同一运营者的网段：IPv4 取前 16 位，IPv6 取前 32 位。
fn group(ip: IpAddr) -> [u8; 4] {
    match ip {
        IpAddr::V4(ip) => [ip.octets()[0], ip.octets()[1], 0, 4],
        IpAddr::V6(ip) => ip.octets()[..4].try_into().expect("长度固定"),
    }
}

#[derive(Debug, Default)]
pub struct Directory {
    entries: HashMap<PublicKey, Entry>,
}

impl Directory {
    /// 用户指定或程序预置的节点，始终保留。
    pub fn add_seed(&mut self, node: &NodeRef) {
        let addrs: Vec<_> = node.addrs.iter().filter_map(|a| a.parse().ok()).collect();
        if let Some(id) = node.key()
            && !addrs.is_empty()
        {
            if let Some(e) = self.entries.get_mut(&id) {
                e.source = None;
                if addrs.iter().any(|a| !e.addrs.contains(a)) {
                    (e.addrs, e.issued, e.raw, e.verified) = (addrs, 0, vec![], false);
                }
                return;
            }
            let entry = Entry {
                addrs,
                issued: 0,
                raw: vec![],
                source: None,
                verified: false,
                failures: 0,
                via: None,
            };
            self.entries.insert(id, entry);
        }
    }

    pub fn remove(&mut self, id: &PublicKey) {
        self.entries.remove(id);
    }

    /// 收到他人推荐的节点。返回是否采纳。
    pub fn offer(&mut self, raw: &[u8], source: PublicKey, now: u64) -> bool {
        let Some((id, info)) = NodeInfo::open(raw, now) else { return false };
        let addrs = info.addrs();
        let via = info.via.clone().filter(|v| v.key().is_some_and(|k| k != id) && !v.addrs.is_empty());
        if info.via.is_some() && via.is_none() {
            return false;
        }
        if let Some(e) = self.entries.get_mut(&id) {
            if info.issued <= e.issued {
                return false;
            }
            // 地址变了就要重新确认
            e.verified &= e.addrs == addrs && e.via == via;
            (e.addrs, e.issued, e.raw, e.via) = (addrs, info.issued, raw.to_vec(), via);
            return true;
        }
        let from_source = self.entries.values().filter(|e| e.source == Some(source)).count();
        let g = group(addrs[0].ip());
        let in_group = self.entries.values().filter(|e| group(e.addrs[0].ip()) == g).count();
        if from_source >= MAX_PER_SOURCE || in_group >= MAX_PER_GROUP {
            return false;
        }
        if self.entries.len() >= MAX_ENTRIES {
            // 优先替换未确认的节点，其次替换节点最多的网段中的一个，使名单逐渐分散（设计文档 6.2）
            let unverified = self
                .entries
                .iter()
                .filter(|(_, e)| e.source.is_some() && !e.verified)
                .min_by_key(|(_, e)| e.issued)
                .map(|(id, _)| *id);
            let Some(old) = unverified.or_else(|| self.crowded(g)) else {
                return false;
            };
            self.entries.remove(&old);
        }
        let (issued, raw, source) = (info.issued, raw.to_vec(), Some(source));
        self.entries.insert(id, Entry { addrs, issued, raw, source, verified: false, failures: 0, via });
        true
    }

    /// 名单已满时可以让位的节点：所在网段的节点数比新节点所在网段至少多两个，从中随机选一个。
    /// 用户指定或程序预置的节点不会让位。
    fn crowded(&self, new: [u8; 4]) -> Option<PublicKey> {
        let mut counts: HashMap<[u8; 4], usize> = HashMap::new();
        for e in self.entries.values().filter(|e| e.source.is_some()) {
            *counts.entry(group(e.addrs[0].ip())).or_default() += 1;
        }
        let mine = counts.get(&new).copied().unwrap_or(0);
        let (&big, &n) = counts.iter().max_by_key(|(_, n)| **n)?;
        if n < mine + 2 {
            return None;
        }
        let candidates: Vec<_> = self
            .entries
            .iter()
            .filter(|(_, e)| e.source.is_some() && group(e.addrs[0].ip()) == big)
            .map(|(id, _)| *id)
            .collect();
        fastrand::choice(candidates)
    }

    /// 邀请或同网络成员提到的公共节点。没有节点自己的签名，因此不会推荐给他人。
    pub fn learn(&mut self, node: &NodeRef, source: PublicKey, now: u64) {
        let addrs: Vec<_> = node.addrs.iter().filter_map(|a| a.parse().ok()).take(MAX_ADDRS).collect();
        let (Some(id), false) = (node.key(), addrs.is_empty()) else { return };
        if let Some(e) = self.entries.get_mut(&id) {
            if e.raw.is_empty() && e.source.is_some() {
                e.issued = now;
            }
            return;
        }
        let from_source = self.entries.values().filter(|e| e.source == Some(source)).count();
        if from_source < MAX_PER_SOURCE && self.entries.len() < MAX_ENTRIES {
            let entry = Entry {
                addrs,
                issued: now,
                raw: vec![],
                source: Some(source),
                verified: false,
                failures: 0,
                via: None,
            };
            self.entries.insert(id, entry);
        }
    }

    /// 亲自连通后调用，此后才会推荐给他人。
    pub fn confirm(&mut self, id: &PublicKey) {
        if let Some(e) = self.entries.get_mut(id) {
            (e.verified, e.failures) = (true, 0);
        }
    }

    pub fn fail(&mut self, id: &PublicKey) {
        if let Some(e) = self.entries.get_mut(id) {
            e.failures += 1;
            e.verified = false;
            if e.failures >= MAX_FAILURES && e.source.is_some() {
                self.entries.remove(id);
            }
        }
    }

    pub fn expire(&mut self, now: u64) {
        self.entries.retain(|_, e| e.source.is_none() || now < e.issued.saturating_add(INFO_VALID));
    }

    /// 推荐给他人的节点：已亲自确认、仍在有效期内，随机选取。
    pub fn recommend(&self, now: u64) -> Vec<Vec<u8>> {
        let mut list: Vec<_> = self
            .entries
            .values()
            .filter(|e| e.verified && !e.raw.is_empty() && now < e.issued.saturating_add(INFO_VALID))
            .map(|e| e.raw.clone())
            .collect();
        fastrand::shuffle(&mut list);
        list.truncate(MAX_RECOMMENDED);
        list
    }

    /// 选出驻留节点。`current` 为已连接的节点，尽量保留，避免频繁更换。经介绍的节点不参与。
    ///
    /// 首选由 `rank` 决定，同网络成员据此能猜到彼此的驻留节点；其余分散在不同网段。
    pub fn choose(
        &self,
        count: usize,
        current: &HashSet<PublicKey>,
        exclude: &HashSet<PublicKey>,
        rank: impl Fn(&PublicKey) -> u64,
    ) -> Vec<NodeRef> {
        let mut pool: Vec<_> =
            self.entries.iter().filter(|(id, e)| !exclude.contains(id) && e.via.is_none()).collect();
        let mut out: Vec<(&PublicKey, &Entry)> = Vec::new();
        if count == 0 {
            return Vec::new();
        }
        if let Some(best) = pool.iter().filter(|(_, e)| e.verified).min_by_key(|(id, _)| rank(id)) {
            out.push(*best);
        }
        fastrand::shuffle(&mut pool);
        // 有其他节点可用时，少占用种子节点
        pool.sort_by_key(|(id, e)| (!current.contains(id), e.failures, !e.verified, e.source.is_none()));
        let mut groups: HashSet<_> = out.iter().map(|(_, e)| group(e.addrs[0].ip())).collect();
        // 先满足网段分散，不足时再放宽
        for strict in [true, false] {
            for (id, e) in &pool {
                if out.len() >= count {
                    break;
                }
                let fresh = !out.iter().any(|(o, _)| o == id);
                if fresh && (groups.insert(group(e.addrs[0].ip())) || !strict) {
                    out.push((id, e));
                }
            }
        }
        out.into_iter().map(|(id, e)| node_ref(id, e)).collect()
    }

    /// 经介绍才能连入的节点的介绍人。
    pub fn introducer(&self, id: &PublicKey) -> Option<NodeRef> {
        self.entries.get(id)?.via.clone()
    }

    /// 经介绍的转发者，随机排列，失败较少的在前。
    pub fn introduced(&self) -> Vec<NodeRef> {
        let mut list: Vec<_> = self.entries.iter().filter(|(_, e)| e.via.is_some()).collect();
        fastrand::shuffle(&mut list);
        list.sort_by_key(|(_, e)| e.failures);
        list.into_iter().map(|(id, e)| node_ref(id, e)).collect()
    }

    pub fn list(&self) -> Vec<(PublicKey, Vec<SocketAddr>, bool)> {
        self.entries.iter().map(|(id, e)| (*id, e.addrs.clone(), e.verified)).collect()
    }

    /// 供保存到磁盘。下次启动后需重新确认。
    pub fn export(&self) -> Vec<Vec<u8>> {
        self.entries.values().filter(|e| !e.raw.is_empty()).map(|e| e.raw.clone()).collect()
    }
}

fn node_ref(id: &PublicKey, e: &Entry) -> NodeRef {
    NodeRef::new(*id, e.addrs.iter().map(ToString::to_string).collect(), String::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn info(ip: [u8; 4], now: u64) -> (PublicKey, Vec<u8>) {
        let key = SecretKey::generate();
        (key.public(), NodeInfo::new(key.public(), &[(ip, 7000).into()], now).sign(&key))
    }

    #[test]
    fn signed_and_fresh() {
        let (id, raw) = info([1, 2, 3, 4], NOW);
        assert_eq!(NodeInfo::open(&raw, NOW).unwrap().0, id);
        assert!(NodeInfo::open(&raw, NOW + INFO_VALID).is_none());
        assert!(NodeInfo::open(&raw, NOW - 3600).is_none());
        for i in 0..raw.len() {
            let mut bad = raw.clone();
            bad[i] ^= 1;
            assert!(NodeInfo::open(&bad, NOW).is_none_or(|(k, _)| k != id), "字节 {i}");
        }
    }

    #[test]
    fn only_confirmed_nodes_are_recommended() {
        let mut d = Directory::default();
        let source = SecretKey::generate().public();
        let (id, raw) = info([1, 2, 3, 4], NOW);
        assert!(d.offer(&raw, source, NOW));
        assert!(!d.offer(&raw, source, NOW), "没有更新");
        assert!(d.recommend(NOW).is_empty());
        d.confirm(&id);
        assert_eq!(d.recommend(NOW), [raw]);
        d.fail(&id);
        assert!(d.recommend(NOW).is_empty());
        (0..3).for_each(|_| d.fail(&id));
        assert!(d.list().is_empty());
    }

    /// 一个恶意节点推送大量虚假节点，不能挤掉其他来源，也不能占满驻留名额。
    #[test]
    fn flooding_is_contained() {
        let mut d = Directory::default();
        let [evil, good] = [(); 2].map(|_| SecretKey::generate().public());
        for i in 0..200u8 {
            d.offer(&info([66, 66, i, 1], NOW).1, evil, NOW);
            d.offer(&info([i, 1, 1, 1], NOW).1, evil, NOW);
        }
        assert!(d.list().len() <= MAX_PER_SOURCE);
        let honest: Vec<_> = (0..10u8).map(|i| info([100 + i, 200, 0, 1], NOW)).collect();
        for (id, raw) in &honest {
            assert!(d.offer(raw, good, NOW));
            d.confirm(id);
        }
        let chosen = d.choose(3, &HashSet::new(), &HashSet::new(), |_| 0);
        assert_eq!(chosen.len(), 3);
        assert!(chosen.iter().all(|c| honest.iter().any(|h| c.key() == Some(h.0))));
    }

    /// 名单已满时，新网段的节点替换节点最多的网段中的节点，名单逐渐分散。
    #[test]
    fn full_directory_spreads_out() {
        let mut d = Directory::default();
        // 来自多个来源、已确认的节点，集中在少数网段
        let sources: Vec<_> =
            (0..MAX_ENTRIES / MAX_PER_SOURCE + 1).map(|_| SecretKey::generate().public()).collect();
        let mut n = 0;
        'fill: for g in 0..=255u8 {
            for i in 0..MAX_PER_GROUP as u8 {
                if d.list().len() >= MAX_ENTRIES {
                    break 'fill;
                }
                let (id, raw) = info([10 + g % 8, g, i, 1], NOW);
                assert!(d.offer(&raw, sources[n / MAX_PER_SOURCE], NOW));
                d.confirm(&id);
                n += 1;
            }
        }
        assert_eq!(d.list().len(), MAX_ENTRIES);
        let groups =
            |d: &Directory| d.list().iter().map(|(_, a, _)| group(a[0].ip())).collect::<HashSet<_>>().len();
        let before = groups(&d);
        let fresh = SecretKey::generate().public();
        for i in 0..20u8 {
            let (id, raw) = info([200, i, 0, 1], NOW);
            assert!(d.offer(&raw, fresh, NOW), "新网段应能进入");
            d.confirm(&id);
        }
        assert_eq!(d.list().len(), MAX_ENTRIES);
        assert_eq!(groups(&d), before + 20);
    }

    /// 经介绍的节点可以推荐和查询，但不会被选为驻留节点。
    #[test]
    fn introduced_nodes_only_relay() {
        let mut d = Directory::default();
        let (key, x) = (SecretKey::generate(), SecretKey::generate().public());
        let mut i = NodeInfo::new(key.public(), &[([1, 2, 3, 4], 7000).into()], NOW);
        i.via = Some(NodeRef::new(x, vec!["5.6.7.8:27272".into()], String::new()));
        assert!(d.offer(&i.sign(&key), x, NOW));
        d.confirm(&key.public());
        assert!(d.choose(3, &HashSet::new(), &HashSet::new(), |_| 0).is_empty());
        assert_eq!(d.introducer(&key.public()).and_then(|v| v.key()), Some(x));
        assert_eq!(d.introduced().len(), 1);
        assert_eq!(d.recommend(NOW).len(), 1);
        // 介绍人不能是自己，也必须有地址
        let other = SecretKey::generate();
        let mut bad = NodeInfo::new(other.public(), &[([1, 2, 3, 5], 7000).into()], NOW);
        bad.via = Some(NodeRef::new(other.public(), vec!["5.6.7.8:1".into()], String::new()));
        assert!(!d.offer(&bad.sign(&other), x, NOW));
        bad.via = Some(NodeRef::new(x, vec![], String::new()));
        assert!(!d.offer(&bad.sign(&other), x, NOW));
    }

    #[test]
    fn members_agree_on_first_choice() {
        let nodes: Vec<_> = (0..20u8).map(|i| info([50 + i, 1, 1, 1], NOW)).collect();
        let directory = || {
            let mut d = Directory::default();
            nodes.iter().for_each(|(id, raw)| {
                d.offer(raw, nodes[0].0, NOW);
                d.confirm(id);
            });
            d
        };
        let rank = |id: &PublicKey| u64::from_be_bytes(id.as_bytes()[..8].try_into().unwrap());
        let pick = || directory().choose(3, &HashSet::new(), &HashSet::new(), rank);
        let (a, b) = (pick(), pick());
        assert_eq!(a[0], b[0]);
        let groups: HashSet<_> = a.iter().map(|n| n.addrs[0].split('.').next().unwrap()).collect();
        assert_eq!(groups.len(), 3);
    }
}
