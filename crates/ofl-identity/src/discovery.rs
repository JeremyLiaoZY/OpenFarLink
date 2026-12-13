//! 寻址密钥与由它推导的匿名标识（设计文档 6.3）。

use std::fmt;

use crate::{PublicKey, hmac256, random};

const DAY: u64 = 86_400;

/// 仅同网络成员持有，用于算出彼此的匿名标识。
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DiscoveryKey([u8; 32]);

impl fmt::Debug for DiscoveryKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DiscoveryKey")
    }
}

impl DiscoveryKey {
    pub fn generate() -> Self {
        Self(random())
    }

    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        bytes.try_into().ok().map(Self)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    fn token(&self, label: &[u8], device: &PublicKey, day: u64) -> [u8; 32] {
        hmac256(&self.0, &[label, device.as_bytes(), &day.to_be_bytes()])
    }

    /// 设备在节点上登记的标识，每天更换。
    pub fn node_token(&self, device: &PublicKey, now: u64) -> [u8; 32] {
        self.token(b"openfarlink/node-token", device, now / DAY)
    }

    /// 登记时使用：包含相邻日期，容忍时钟误差和日期交替。
    pub fn node_tokens(&self, device: &PublicKey, now: u64) -> [[u8; 32]; 2] {
        // 前半天与昨天相邻，后半天与明天相邻
        let other = if now % DAY < DAY / 2 { now.saturating_sub(DAY) } else { now + DAY };
        [self.node_token(device, now), self.node_token(device, other)]
    }

    /// 局域网广播使用，与节点上的标识互不关联。
    pub fn lan_token(&self, device: &PublicKey, now: u64) -> [u8; 32] {
        self.token(b"openfarlink/lan-token", device, now / DAY)
    }

    /// 寻找设备时给节点排序。不随日期变化，避免每天更换驻留节点。
    pub fn rank(&self, device: &PublicKey, node: &PublicKey) -> u64 {
        let h = hmac256(&self.0, &[b"openfarlink/rank", device.as_bytes(), node.as_bytes()]);
        u64::from_be_bytes(h[..8].try_into().expect("长度固定"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_overlap_across_days() {
        let (key, dev) = (DiscoveryKey::generate(), crate::SecretKey::generate().public());
        for now in [DAY * 100 + 60, DAY * 100 + DAY - 60] {
            let registered = key.node_tokens(&dev, now);
            // 对方时钟相差 10 分钟，跨越日期也能找到
            for skew in [now - 600, now, now + 600] {
                assert!(registered.contains(&key.node_token(&dev, skew)));
            }
        }
        assert_ne!(key.node_token(&dev, 0), key.lan_token(&dev, 0));
        assert_ne!(key.node_token(&dev, 0), DiscoveryKey::generate().node_token(&dev, 0));
    }
}
