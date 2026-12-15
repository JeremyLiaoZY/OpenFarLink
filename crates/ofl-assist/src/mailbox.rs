//! 加入流程使用的加密信箱。只保存在内存中，不保证可靠，双方会重复投递。

use std::{
    collections::HashMap,
    net::IpAddr,
    time::{Duration, Instant},
};

pub type Address = [u8; 32];

pub const MAX_MAIL: usize = 16 * 1024;
const TTL: Duration = Duration::from_secs(7 * 86_400);
const MAX_PER_BOX: usize = 16;
const MAX_TOTAL: usize = 32 * 1024 * 1024;

/// 每封信除内容外占用的空间，按上限估计。
const OVERHEAD: usize = 128;

#[derive(Debug)]
struct Letter {
    time: Instant,
    /// 投递者的来源，用于在空间不足时找出占用最多的一方。
    source: Option<IpAddr>,
    data: Vec<u8>,
}

impl Letter {
    fn size(&self) -> usize {
        self.data.len() + OVERHEAD
    }
}

#[derive(Debug, Default)]
pub struct Mailboxes {
    boxes: HashMap<Address, Vec<Letter>>,
    total: usize,
}

impl Mailboxes {
    /// 返回是否为新信件。信箱已满时丢弃最旧的一封。总空间不足时，丢弃占用最多的来源的旧信，
    /// 因此单个来源无法使他人的信件投递不了。
    pub fn put(&mut self, address: Address, data: &[u8], source: Option<IpAddr>, now: Instant) -> bool {
        if data.is_empty() || data.len() > MAX_MAIL {
            return false;
        }
        if self.boxes.get(&address).is_some_and(|mails| mails.iter().any(|m| m.data == data)) {
            return false;
        }
        let letter = Letter { time: now, source, data: data.to_vec() };
        if self.total + letter.size() > MAX_TOTAL {
            self.expire(now);
            while self.total + letter.size() > MAX_TOTAL {
                self.evict();
            }
        }
        let mails = self.boxes.entry(address).or_default();
        if mails.len() >= MAX_PER_BOX {
            self.total -= mails.remove(0).size();
        }
        self.total += letter.size();
        mails.push(letter);
        true
    }

    /// 丢弃占用最多的来源最旧的一批信件。每次腾出一定空间，避免每次投递都要整理。
    fn evict(&mut self) {
        let mut used: HashMap<Option<IpAddr>, usize> = HashMap::new();
        for m in self.boxes.values().flatten() {
            *used.entry(m.source).or_default() += m.size();
        }
        let Some((source, _)) = used.into_iter().max_by_key(|u| u.1) else { return };
        let mut mails: Vec<_> = self
            .boxes
            .values()
            .flatten()
            .filter(|m| m.source == source)
            .map(|m| (m.time, m.size()))
            .collect();
        mails.sort_unstable();
        let mut freed = 0;
        let last = mails.iter().find(|m| {
            freed += m.1;
            freed >= MAX_TOTAL / 16
        });
        let until = last.or(mails.last()).map(|m| m.0);
        self.retain(|m| m.source != source || Some(m.time) > until);
    }

    fn retain(&mut self, keep: impl Fn(&Letter) -> bool) {
        self.boxes.retain(|_, mails| {
            mails.retain(&keep);
            !mails.is_empty()
        });
        self.total = self.boxes.values().flatten().map(Letter::size).sum();
    }

    pub fn get(&self, address: &Address, now: Instant) -> Vec<Vec<u8>> {
        let fresh = |m: &&Letter| now.saturating_duration_since(m.time) < TTL;
        self.boxes.get(address).into_iter().flatten().filter(fresh).map(|m| m.data.clone()).collect()
    }

    pub fn expire(&mut self, now: Instant) {
        self.retain(|m| now.saturating_duration_since(m.time) < TTL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_and_expiring() {
        let now = Instant::now();
        let mut m = Mailboxes::default();
        assert!(m.put([1; 32], b"a", None, now));
        assert!(!m.put([1; 32], b"a", None, now), "重复投递不占空间");
        assert!(!m.put([1; 32], &vec![0; MAX_MAIL + 1], None, now));
        for i in 0..100u8 {
            m.put([2; 32], &[i, 1], None, now);
        }
        assert_eq!(m.get(&[2; 32], now).len(), MAX_PER_BOX);
        assert_eq!(m.get(&[2; 32], now).last().unwrap(), &[99, 1]);
        // 一个来源大量投递，只会挤掉它自己的信，别人的信仍能收到和投递
        let (flood, other) = (Some("192.0.2.1".parse().unwrap()), Some("192.0.2.2".parse().unwrap()));
        for i in 0..4000u32 {
            let mut address = [0; 32];
            address[..4].copy_from_slice(&i.to_be_bytes());
            let at = now + Duration::from_millis(i.into());
            assert!(m.put(address, &vec![3; MAX_MAIL], flood, at));
            assert!(m.total <= MAX_TOTAL);
        }
        assert_eq!(m.get(&[1; 32], now), [b"a"]);
        assert!(m.put([9; 32], b"new", other, now));
        let later = now + TTL + Duration::from_secs(60);
        assert!(m.get(&[1; 32], later).is_empty());
        m.expire(later);
        assert_eq!((m.boxes.len(), m.total), (0, 0));
    }
}
