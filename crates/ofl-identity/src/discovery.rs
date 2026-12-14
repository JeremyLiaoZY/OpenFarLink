//! 寻址密钥与由它推导的匿名标识（设计文档 6.3）。

use std::fmt;

use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};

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
        [self.node_token(device, now), self.node_token(device, adjacent(now))]
    }

    /// 设备在 DHT 中发布驻留信息使用的键，每天更换，与节点上的标识互不关联。
    pub fn dht_key(&self, device: &PublicKey, now: u64) -> [u8; 32] {
        self.token(b"openfarlink/dht-key", device, now / DAY)
    }

    /// 发布时使用：包含相邻日期。
    pub fn dht_keys(&self, device: &PublicKey, now: u64) -> [[u8; 32]; 2] {
        [self.dht_key(device, now), self.dht_key(device, adjacent(now))]
    }

    fn value_key(&self) -> LessSafeKey {
        let key = hmac256(&self.0, &[b"openfarlink/dht-value"]);
        LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, &key).expect("密钥长度固定"))
    }

    /// 加密并认证 DHT 中的值。值与键绑定，不能挪用到其他设备的键下。
    pub fn seal_value(&self, key: &[u8; 32], plain: &[u8]) -> Vec<u8> {
        let nonce = random::<NONCE_LEN>();
        let mut out = plain.to_vec();
        self.value_key()
            .seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(key), &mut out)
            .expect("长度不会超限");
        [&nonce[..], &out].concat()
    }

    pub fn open_value(&self, key: &[u8; 32], sealed: &[u8]) -> Option<Vec<u8>> {
        let nonce = Nonce::try_assume_unique_for_key(sealed.get(..NONCE_LEN)?).ok()?;
        let mut data = sealed[NONCE_LEN..].to_vec();
        let plain = self.value_key().open_in_place(nonce, Aad::from(key), &mut data).ok()?;
        Some(plain.to_vec())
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

/// 前半天与昨天相邻，后半天与明天相邻。
fn adjacent(now: u64) -> u64 {
    if now % DAY < DAY / 2 { now.saturating_sub(DAY) } else { now + DAY }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dht_values_are_bound_to_key() {
        let (key, dev) = (DiscoveryKey::generate(), crate::SecretKey::generate().public());
        let [k, other] = key.dht_keys(&dev, DAY * 100 + 60);
        assert_ne!(k, key.node_token(&dev, DAY * 100 + 60));
        let sealed = key.seal_value(&k, b"homes");
        assert_eq!(key.open_value(&k, &sealed).unwrap(), b"homes");
        assert!(key.open_value(&other, &sealed).is_none(), "换了键");
        assert!(DiscoveryKey::generate().open_value(&k, &sealed).is_none(), "其他网络");
        let mut bad = sealed.clone();
        bad[20] ^= 1;
        assert!(key.open_value(&k, &bad).is_none());
        assert!(key.open_value(&k, &sealed[..10]).is_none());
    }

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
