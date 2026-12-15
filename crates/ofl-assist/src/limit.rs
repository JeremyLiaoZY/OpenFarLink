//! 为陌生人服务时的限速与流量统计（设计文档第 9 节）。

use std::time::Instant;

/// 令牌桶。
#[derive(Debug)]
pub struct Bucket {
    rate: f64,
    burst: f64,
    level: f64,
    last: Instant,
}

impl Bucket {
    pub fn new(rate: f64, burst: f64, now: Instant) -> Self {
        Self { rate, burst, level: burst, last: now }
    }

    pub fn take(&mut self, n: f64, now: Instant) -> bool {
        let gained = now.saturating_duration_since(self.last).as_secs_f64() * self.rate;
        self.level = (self.level + gained).min(self.burst);
        self.last = now;
        let ok = self.level >= n;
        if ok {
            self.level -= n;
        }
        ok
    }
}

/// 每月流量，按 30 天一个周期计算。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Usage {
    pub period: u64,
    /// 为陌生人协调的流量。
    pub bytes: u64,
    /// 为陌生人转发的流量。
    pub relay: u64,
}

impl Usage {
    /// 进入新的周期时清零。读取用量前也要调用：用量已满时不再有新的流量，不会经其他途径清零。
    /// 返回是否进入了新的周期。
    pub fn roll(&mut self, now: u64) -> bool {
        let period = now / (30 * 86_400);
        let new = period != self.period;
        if new {
            *self = Self { period, ..Self::default() };
        }
        new
    }

    pub fn add(&mut self, bytes: u64, now: u64) {
        self.roll(now);
        self.bytes = self.bytes.saturating_add(bytes);
    }

    pub fn add_relay(&mut self, bytes: u64, now: u64) {
        self.roll(now);
        self.relay = self.relay.saturating_add(bytes);
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn bucket_limits_rate() {
        let t = Instant::now();
        let mut b = Bucket::new(10.0, 5.0, t);
        assert_eq!((0..20).filter(|_| b.take(1.0, t)).count(), 5);
        let later = t + Duration::from_millis(300);
        assert_eq!((0..20).filter(|_| b.take(1.0, later)).count(), 3);
        assert_eq!((0..20).filter(|_| b.take(1.0, t + Duration::from_secs(100))).count(), 5);
    }

    #[test]
    fn usage_resets_each_period() {
        let mut u = Usage::default();
        u.add(5, 100);
        u.add(5, 200);
        assert_eq!(u.bytes, 10);
        u.add_relay(7, 300);
        assert_eq!(u.relay, 7);
        u.add(1, 31 * 86_400);
        assert_eq!((u.period, u.bytes, u.relay), (1, 1, 0));
    }
}
