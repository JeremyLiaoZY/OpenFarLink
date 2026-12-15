//! 按来源限制名额，防止一个来源占满公用的名额。

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
};

/// 计算名额时使用的来源。一个 IPv6 用户通常有整个 /64，因此归为同一来源。
pub fn source_ip(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(ip) => IpAddr::V6((u128::from(ip) & (u128::MAX << 64)).into()),
        ip => ip,
    }
}

/// 同一来源同时占用的名额上限。
#[derive(Debug, Clone)]
pub struct SourceLimit {
    max: usize,
    used: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

/// 占用的一个名额，丢弃时归还。
#[derive(Debug)]
pub struct SourcePermit {
    source: IpAddr,
    used: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

impl SourceLimit {
    pub fn new(max: usize) -> Self {
        Self { max, used: Arc::default() }
    }

    pub fn acquire(&self, ip: IpAddr) -> Option<SourcePermit> {
        let source = source_ip(ip);
        let mut used = self.used.lock().unwrap();
        let n = used.entry(source).or_default();
        if *n >= self.max {
            return None;
        }
        *n += 1;
        Some(SourcePermit { source, used: self.used.clone() })
    }
}

impl Drop for SourcePermit {
    fn drop(&mut self) {
        let mut used = self.used.lock().unwrap();
        if let Some(n) = used.get_mut(&self.source) {
            *n -= 1;
            if *n == 0 {
                used.remove(&self.source);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_each_source() {
        let limit = SourceLimit::new(2);
        let ip = |s: &str| s.parse().unwrap();
        let a = limit.acquire(ip("2001:db8::1")).unwrap();
        let _b = limit.acquire(ip("2001:db8::ffff:2")).unwrap();
        assert!(limit.acquire(ip("2001:db8::3")).is_none(), "同一 /64 视为同一来源");
        assert!(limit.acquire(ip("2001:db8:0:1::1")).is_some());
        let _c = limit.acquire(ip("192.0.2.1")).unwrap();
        let _d = limit.acquire(ip("::ffff:192.0.2.1")).unwrap();
        assert!(limit.acquire(ip("192.0.2.1")).is_none());
        assert!(limit.acquire(ip("192.0.2.2")).is_some());
        drop(a);
        assert!(limit.acquire(ip("2001:db8::3")).is_some());
        assert_eq!(limit.used.lock().unwrap().len(), 2, "没有占用的来源不保留");
    }
}
