//! 加入流程使用的加密信箱。只保存在内存中，不保证可靠，双方会重复投递。

use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

pub type Address = [u8; 32];

pub const MAX_MAIL: usize = 16 * 1024;
const TTL: Duration = Duration::from_secs(7 * 86_400);
const MAX_PER_BOX: usize = 16;
const MAX_TOTAL: usize = 32 * 1024 * 1024;

#[derive(Debug, Default)]
pub struct Mailboxes {
    boxes: HashMap<Address, Vec<(Instant, Vec<u8>)>>,
    total: usize,
}

impl Mailboxes {
    /// 返回是否为新信件。信箱已满时丢弃最旧的一封。
    pub fn put(&mut self, address: Address, data: &[u8], now: Instant) -> bool {
        if data.is_empty() || data.len() > MAX_MAIL {
            return false;
        }
        if self.total + data.len() > MAX_TOTAL {
            self.expire(now);
            if self.total + data.len() > MAX_TOTAL {
                return false;
            }
        }
        let mails = self.boxes.entry(address).or_default();
        if mails.iter().any(|m| m.1 == data) {
            return false;
        }
        if mails.len() >= MAX_PER_BOX {
            self.total -= mails.remove(0).1.len();
        }
        self.total += data.len();
        mails.push((now, data.to_vec()));
        true
    }

    pub fn get(&self, address: &Address, now: Instant) -> Vec<Vec<u8>> {
        let fresh = |m: &&(Instant, Vec<u8>)| now.saturating_duration_since(m.0) < TTL;
        self.boxes.get(address).into_iter().flatten().filter(fresh).map(|m| m.1.clone()).collect()
    }

    pub fn expire(&mut self, now: Instant) {
        self.boxes.retain(|_, mails| {
            mails.retain(|m| now.saturating_duration_since(m.0) < TTL);
            !mails.is_empty()
        });
        self.total = self.boxes.values().flatten().map(|m| m.1.len()).sum();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_and_expiring() {
        let now = Instant::now();
        let mut m = Mailboxes::default();
        assert!(m.put([1; 32], b"a", now));
        assert!(!m.put([1; 32], b"a", now), "重复投递不占空间");
        assert!(!m.put([1; 32], &vec![0; MAX_MAIL + 1], now));
        for i in 0..100u8 {
            m.put([2; 32], &[i, 1], now);
        }
        assert_eq!(m.get(&[2; 32], now).len(), MAX_PER_BOX);
        assert_eq!(m.get(&[2; 32], now).last().unwrap(), &[99, 1]);
        let mut accepted = 0;
        for i in 0..4000u32 {
            let mut address = [0; 32];
            address[..4].copy_from_slice(&i.to_be_bytes());
            accepted += usize::from(m.put(address, &vec![3; MAX_MAIL], now));
        }
        assert!(accepted * MAX_MAIL <= MAX_TOTAL);
        let later = now + TTL;
        assert!(m.get(&[1; 32], later).is_empty());
        m.expire(later);
        assert_eq!((m.boxes.len(), m.total), (0, 0));
    }
}
