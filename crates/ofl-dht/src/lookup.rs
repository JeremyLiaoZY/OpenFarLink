//! 一次查找：沿几条互不相交的路径逐步逼近目标（S/Kademlia）。
//!
//! 每个节点只属于一条路径，一条路径即使被恶意节点完全带偏，也不会影响其他路径。

use std::collections::HashMap;

use crate::{ALPHA, Contact, K, Key, PATHS, distance};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    New,
    Waiting,
    Replied,
    Failed,
}

struct Path {
    /// 按与目标的距离排序。
    shortlist: Vec<(Contact, State)>,
    waiting: usize,
}

impl Path {
    /// 离目标最近、尚未失败的 K 个候选中，还没有询问的。
    fn next(&self) -> Option<usize> {
        self.shortlist
            .iter()
            .enumerate()
            .filter(|(_, (_, s))| *s != State::Failed)
            .take(K)
            .find(|(_, (_, s))| *s == State::New)
            .map(|(i, _)| i)
    }

    fn finished(&self) -> bool {
        self.waiting == 0 && self.next().is_none()
    }
}

pub struct Lookup {
    target: Key,
    want_value: bool,
    paths: Vec<Path>,
    /// 每个节点所属的路径。`usize::MAX` 表示不询问，例如自己。
    owner: HashMap<Key, usize>,
    values: Vec<Vec<u8>>,
    sent: usize,
}

const NOBODY: usize = usize::MAX;

impl Lookup {
    /// `initial` 中的节点按距离轮流分给各条路径。
    pub fn new(target: Key, me: Key, mut initial: Vec<Contact>, want_value: bool) -> Self {
        initial.sort_by_key(|c| distance(&c.id, &target));
        initial.dedup_by_key(|c| c.id);
        let n = PATHS.min(initial.len()).max(1);
        let mut paths: Vec<Path> = (0..n).map(|_| Path { shortlist: Vec::new(), waiting: 0 }).collect();
        let mut owner = HashMap::from([(me, NOBODY)]);
        for (i, c) in initial.into_iter().filter(|c| c.id != me).enumerate() {
            owner.insert(c.id, i % n);
            paths[i % n].shortlist.push((c, State::New));
        }
        Self { target, want_value, paths, owner, values: Vec::new(), sent: 0 }
    }

    pub fn target(&self) -> Key {
        self.target
    }

    /// 接下来要询问的节点。
    pub fn requests(&mut self) -> Vec<Contact> {
        if self.is_done() {
            return Vec::new();
        }
        let mut out = Vec::new();
        for p in &mut self.paths {
            while p.waiting < ALPHA {
                let Some(i) = p.next() else { break };
                p.shortlist[i].1 = State::Waiting;
                p.waiting += 1;
                out.push(p.shortlist[i].0);
            }
        }
        self.sent += out.len();
        out
    }

    fn find(&mut self, id: &Key) -> Option<(&mut Path, usize)> {
        let p = &mut self.paths[*self.owner.get(id).filter(|p| **p != NOBODY)?];
        let i = p.shortlist.iter().position(|(c, s)| c.id == *id && *s == State::Waiting)?;
        Some((p, i))
    }

    /// 收到回复。新节点归入回复者所在的路径；已属于其他路径的节点不再加入。
    pub fn on_reply(&mut self, from: &Key, nodes: Vec<Contact>, values: Vec<Vec<u8>>) {
        let target = self.target;
        let Some(&path) = self.owner.get(from) else { return };
        let Some((p, i)) = self.find(from) else { return };
        p.shortlist[i].1 = State::Replied;
        p.waiting -= 1;
        for v in values {
            if !self.values.contains(&v) {
                self.values.push(v);
            }
        }
        for c in nodes.into_iter().take(K) {
            if self.owner.contains_key(&c.id) {
                continue;
            }
            self.owner.insert(c.id, path);
            let p = &mut self.paths[path].shortlist;
            let d = distance(&c.id, &target);
            let at = p.partition_point(|(x, _)| distance(&x.id, &target) < d);
            p.insert(at, (c, State::New));
        }
        // 只需保留离目标较近的候选
        self.paths[path].shortlist.truncate(K * 4);
    }

    pub fn on_failure(&mut self, from: &Key) {
        if let Some((p, i)) = self.find(from) {
            p.shortlist[i].1 = State::Failed;
            p.waiting -= 1;
        }
    }

    /// 找到值，或各条路径都已无可询问的节点。
    pub fn is_done(&self) -> bool {
        (self.want_value && !self.values.is_empty()) || self.paths.iter().all(Path::finished)
    }

    pub fn values(&self) -> &[Vec<u8>] {
        &self.values
    }

    /// 已发出的请求数。
    pub fn sent(&self) -> usize {
        self.sent
    }

    /// 回复过的节点中离目标最近的 `n` 个，用于保存记录。
    pub fn closest(&self, n: usize) -> Vec<Contact> {
        let mut all: Vec<Contact> = self
            .paths
            .iter()
            .flat_map(|p| p.shortlist.iter())
            .filter(|(_, s)| *s == State::Replied)
            .map(|(c, _)| *c)
            .collect();
        all.sort_by_key(|c| distance(&c.id, &self.target));
        all.truncate(n);
        all
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(first: u8) -> Contact {
        let mut id = [0; 32];
        id[0] = first;
        Contact { id, addr: ([1, 1, first, 1], 7000).into() }
    }

    #[test]
    fn paths_stay_disjoint() {
        let me = [0xff; 32];
        let initial: Vec<_> = (1..=8).map(|i| c(i * 2)).collect();
        let mut l = Lookup::new([0; 32], me, initial, false);
        let first = l.requests();
        assert_eq!(first.len(), 8.min(PATHS * ALPHA));
        // 两条路径都推荐同一个新节点，只有先推荐的那条路径会询问它
        let (x, y) = (first[0], first[2]);
        assert_ne!(l.owner[&x.id], l.owner[&y.id]);
        l.on_reply(&x.id, vec![c(1)], vec![]);
        l.on_reply(&y.id, vec![c(1), c(3)], vec![]);
        let owners: Vec<_> = [c(1), c(3)].iter().map(|n| l.owner[&n.id]).collect();
        assert_eq!(owners, [l.owner[&x.id], l.owner[&y.id]]);
        // 自己不会被询问
        l.on_reply(&first[1].id, vec![Contact { id: me, addr: c(9).addr }], vec![]);
        first[3..].iter().for_each(|x| l.on_failure(&x.id));
        while !l.is_done() {
            for x in l.requests() {
                assert_ne!(x.id, me);
                l.on_failure(&x.id);
            }
        }
        assert_eq!(l.closest(2).iter().map(|x| x.id[0]).collect::<Vec<_>>(), [2, 4]);
    }

    #[test]
    fn stops_when_value_found() {
        let mut l = Lookup::new([0; 32], [0xff; 32], vec![c(1), c(2)], true);
        let asked = l.requests();
        l.on_reply(&asked[0].id, vec![c(3)], vec![b"v".to_vec()]);
        assert!(l.is_done());
        assert!(l.requests().is_empty());
        assert_eq!(l.values(), [b"v".to_vec()]);
    }
}
