//! 替他人保存的记录。值对本节点不透明，按键、来源网段和总数限制，防止被耗尽。

use std::{collections::HashMap, net::IpAddr};

use crate::{Key, group};

/// 记录的有效期（毫秒）。发布者每 30 分钟刷新一次。
pub const TTL: u64 = 3600 * 1000;
/// 单个值的最大长度。
pub const MAX_VALUE: usize = 1024;
/// 同一键最多保存的值。同一匿名标识可能有多台设备登记（设计文档 6.3）。
const MAX_PER_KEY: usize = 8;
const MAX_RECORDS: usize = 65_536;
/// 同一网段最多占用的记录数。
const MAX_PER_GROUP: usize = 1024;

#[derive(Debug, Clone)]
struct Record {
    value: Vec<u8>,
    expires: u64,
    group: [u8; 6],
}

#[derive(Default)]
pub struct Store {
    records: HashMap<Key, Vec<Record>>,
    per_group: HashMap<[u8; 6], usize>,
    total: usize,
}

impl Store {
    pub fn put(&mut self, key: Key, value: Vec<u8>, from: IpAddr, now: u64) -> bool {
        if value.is_empty() || value.len() > MAX_VALUE {
            return false;
        }
        self.expire_key(&key, now);
        let expires = now + TTL;
        if let Some(r) = self.records.get_mut(&key).and_then(|l| l.iter_mut().find(|r| r.value == value)) {
            r.expires = expires;
            return true;
        }
        let g = group(from);
        if self.total >= MAX_RECORDS || self.per_group.get(&g).copied().unwrap_or(0) >= MAX_PER_GROUP {
            return false;
        }
        let list = self.records.entry(key).or_default();
        if list.len() >= MAX_PER_KEY {
            // 顶替最早到期的：真正的发布者会定期刷新
            let (i, _) = list.iter().enumerate().min_by_key(|(_, r)| r.expires).expect("非空");
            let old = list.remove(i);
            Self::release(&mut self.per_group, &mut self.total, old.group);
        }
        list.push(Record { value, expires, group: g });
        *self.per_group.entry(g).or_default() += 1;
        self.total += 1;
        true
    }

    pub fn get(&self, key: &Key, now: u64) -> Vec<Vec<u8>> {
        let list = self.records.get(key).map(Vec::as_slice).unwrap_or_default();
        list.iter().filter(|r| r.expires > now).map(|r| r.value.clone()).collect()
    }

    pub fn len(&self) -> usize {
        self.total
    }

    pub fn is_empty(&self) -> bool {
        self.total == 0
    }

    pub fn expire(&mut self, now: u64) {
        let keys: Vec<Key> = self.records.keys().copied().collect();
        keys.iter().for_each(|k| self.expire_key(k, now));
    }

    fn expire_key(&mut self, key: &Key, now: u64) {
        let Some(list) = self.records.get_mut(key) else { return };
        for r in list.extract_if(.., |r| r.expires <= now) {
            Self::release(&mut self.per_group, &mut self.total, r.group);
        }
        if list.is_empty() {
            self.records.remove(key);
        }
    }

    fn release(per_group: &mut HashMap<[u8; 6], usize>, total: &mut usize, g: [u8; 6]) {
        *total -= 1;
        if let Some(n) = per_group.get_mut(&g) {
            *n -= 1;
            if *n == 0 {
                per_group.remove(&g);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn bounded_and_expiring() {
        let mut s = Store::default();
        let key = [1; 32];
        assert!(s.put(key, b"a".to_vec(), ip("1.1.1.1"), 0));
        assert!(s.put(key, b"a".to_vec(), ip("1.1.1.1"), 10), "刷新");
        assert_eq!(s.len(), 1);
        assert!(!s.put(key, vec![0; MAX_VALUE + 1], ip("1.1.1.1"), 0));
        for i in 0..20u8 {
            s.put(key, vec![i + 1; 4], ip("2.2.2.2"), 100 + u64::from(i));
        }
        assert_eq!(s.get(&key, 200).len(), MAX_PER_KEY);
        assert_eq!(s.get(&key, TTL + 200), Vec::<Vec<u8>>::new());
        s.expire(TTL + 200);
        assert!(s.is_empty());
        // 同一网段占用有上限
        let stored = (0..MAX_PER_GROUP as u32 + 10)
            .filter(|i| s.put(std::array::from_fn(|j| (i >> (j % 4 * 8)) as u8), vec![1], ip("3.3.3.3"), 0))
            .count();
        assert_eq!(stored, MAX_PER_GROUP);
        assert!(s.put([9; 32], vec![1], ip("4.4.4.4"), 0));
    }
}
