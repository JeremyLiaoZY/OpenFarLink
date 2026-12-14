//! 路由表：按与本节点的距离分成 256 个桶，每个桶最多 [`K`] 个节点。

use crate::{Contact, K, Key, distance, group};

/// 同一网段在一个桶中最多占的位置。攻击者须掌握大量不同网段的地址，才能包围一个节点。
const MAX_PER_GROUP: usize = 2;
/// 连续这么多次没有回应后移出路由表。
const MAX_FAILURES: u32 = 2;

#[derive(Debug, Clone)]
struct Entry {
    contact: Contact,
    seen: u64,
    failures: u32,
}

pub struct Table {
    me: Key,
    buckets: Vec<Vec<Entry>>,
}

/// 共同前缀的位数，即桶的编号。与自己相同时为 `None`。
fn bucket(me: &Key, id: &Key) -> Option<usize> {
    let d = distance(me, id);
    let zeros = d.iter().position(|b| *b != 0).map(|i| i * 8 + d[i].leading_zeros() as usize)?;
    Some(zeros)
}

impl Table {
    pub fn new(me: Key) -> Self {
        Self { me, buckets: vec![Vec::new(); 256] }
    }

    /// 加入或更新一个确认在线的节点。返回是否在表中。
    ///
    /// 桶满时保留原有的在线节点：长期在线的节点更可能继续在线，攻击者也难以用新节点挤掉它们。
    pub fn insert(&mut self, c: Contact, now: u64) -> bool {
        let Some(i) = bucket(&self.me, &c.id) else { return false };
        let b = &mut self.buckets[i];
        if let Some(e) = b.iter_mut().find(|e| e.contact.id == c.id) {
            (e.contact, e.seen, e.failures) = (c, now, 0);
            return true;
        }
        let g = group(c.addr.ip());
        if b.iter().filter(|e| group(e.contact.addr.ip()) == g).count() >= MAX_PER_GROUP {
            return false;
        }
        let entry = Entry { contact: c, seen: now, failures: 0 };
        if b.len() < K {
            b.push(entry);
            return true;
        }
        // 替换没有回应过的节点
        match b.iter().enumerate().filter(|(_, e)| e.failures > 0).max_by_key(|(_, e)| e.failures) {
            Some((j, _)) => {
                b[j] = entry;
                true
            }
            None => false,
        }
    }

    pub fn fail(&mut self, id: &Key) {
        let Some(i) = bucket(&self.me, id) else { return };
        let b = &mut self.buckets[i];
        if let Some(j) = b.iter().position(|e| e.contact.id == *id) {
            b[j].failures += 1;
            if b[j].failures >= MAX_FAILURES {
                b.remove(j);
            }
        }
    }

    /// 离目标最近的 `n` 个节点，有过失败的排在后面。
    pub fn closest(&self, target: &Key, n: usize) -> Vec<Contact> {
        let mut all: Vec<&Entry> = self.buckets.iter().flatten().collect();
        all.sort_by_key(|e| (e.failures > 0, distance(&e.contact.id, target)));
        all.into_iter().take(n).map(|e| e.contact).collect()
    }

    pub fn contains(&self, id: &Key) -> bool {
        bucket(&self.me, id).is_some_and(|i| self.buckets[i].iter().any(|e| e.contact.id == *id))
    }

    pub fn len(&self) -> usize {
        self.buckets.iter().map(Vec::len).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// 超过 `age` 毫秒没有联系的节点，应探测是否仍在线。
    pub fn stale(&self, now: u64, age: u64) -> Vec<Contact> {
        self.buckets
            .iter()
            .flatten()
            .filter(|e| now.saturating_sub(e.seen) > age)
            .map(|e| e.contact)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contact(first: u8, ip: [u8; 4]) -> Contact {
        let mut id = [0; 32];
        id[0] = first;
        id[1..9].copy_from_slice(&fastrand::u64(..).to_be_bytes());
        Contact { id, addr: (ip, 7000).into() }
    }

    #[test]
    fn limits_each_network_and_keeps_live_nodes() {
        let mut t = Table::new([0; 32]);
        // 同一网段在一个桶中只占两个位置
        let same: Vec<_> = (0..5).map(|i| contact(0x80, [1, 1, 1, i])).collect();
        let added = same.iter().filter(|c| t.insert(**c, 0)).count();
        assert_eq!(added, 2);
        // 桶满后，新节点不能挤掉在线的节点
        for i in 0..40 {
            t.insert(contact(0x80, [2, i, 0, 1]), 0);
        }
        assert_eq!(t.len(), K);
        assert!(!t.insert(contact(0x80, [3, 0, 0, 1]), 1));
        // 失去回应的节点会被替换，连续失败后移出
        let victim = t.closest(&[0x80; 32], K)[0];
        t.fail(&victim.id);
        assert!(t.insert(contact(0x80, [3, 0, 0, 1]), 1));
        assert!(t.closest(&[0x80; 32], K).iter().all(|c| c.id != victim.id));
        let other = t.closest(&[0x80; 32], 1)[0];
        (0..MAX_FAILURES).for_each(|_| t.fail(&other.id));
        assert_eq!(t.len(), K - 1);
    }

    #[test]
    fn closest_by_xor_distance() {
        let mut t = Table::new([0; 32]);
        let cs: Vec<_> = (1..=8u8).map(|i| contact(i * 16, [i, 0, 0, 1])).collect();
        cs.iter().for_each(|c| assert!(t.insert(*c, 0)));
        let mut target = [0; 32];
        target[0] = 0x31;
        let got: Vec<u8> = t.closest(&target, 3).iter().map(|c| c.id[0]).collect();
        assert_eq!(got, [0x30, 0x20, 0x10]);
        assert!(t.stale(10, 5).len() == 8 && t.stale(10, 20).is_empty());
    }
}
