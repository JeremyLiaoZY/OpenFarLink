//! 探测协议编解码（设计文档 6.6）。
//!
//! ```text
//! 类型 (1) | 版本 (1) | 会话 ID (16) | 事务 ID (8) | 地址 (19) | MAC (16)
//! ```
//!
//! 所有类型的包等长，因此响应不会大于请求，不能用来放大流量。

use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use ring::hmac;

/// QUIC 包首字节的 fixed bit。探测包的该位必须为 0，两者据此区分。
pub const QUIC_FIXED_BIT: u8 = 0x40;
const VERSION: u8 = 0;
const HEADER: usize = 26;
const ADDR: usize = 19;
const TAG: usize = 16;
pub const PACKET_LEN: usize = HEADER + ADDR + TAG;

pub type SessionId = [u8; 16];
pub type ProbeKey = [u8; 32];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    Observe = 0x01,
    Observed = 0x02,
    Ping = 0x03,
    Pong = 0x04,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Probe {
    pub kind: Kind,
    pub session: SessionId,
    pub txn: u64,
    /// `Observed` 和 `Pong` 中为对方看到的源地址。
    pub addr: Option<SocketAddr>,
}

pub fn is_probe(first_byte: u8) -> bool {
    first_byte & QUIC_FIXED_BIT == 0
}

/// 仅读取会话 ID，用于查找密钥。此时内容尚未验证。
pub fn peek_session(data: &[u8]) -> Option<SessionId> {
    (data.len() == PACKET_LEN && data[1] == VERSION).then(|| data[2..18].try_into().unwrap())
}

/// 仅读取会话 ID 和事务 ID。此时内容尚未验证。
pub fn peek(data: &[u8]) -> Option<(SessionId, u64)> {
    Some((peek_session(data)?, u64::from_be_bytes(data[18..26].try_into().unwrap())))
}

impl Probe {
    pub fn encode(&self, key: &ProbeKey) -> [u8; PACKET_LEN] {
        let mut out = [0u8; PACKET_LEN];
        out[0] = self.kind as u8;
        out[1] = VERSION;
        out[2..18].copy_from_slice(&self.session);
        out[18..26].copy_from_slice(&self.txn.to_be_bytes());
        if let Some(addr) = self.addr {
            let (family, ip) = match addr.ip() {
                IpAddr::V4(ip) => (4, ip.to_ipv6_mapped()),
                IpAddr::V6(ip) => (6, ip),
            };
            out[26] = family;
            out[27..43].copy_from_slice(&ip.octets());
            out[43..45].copy_from_slice(&addr.port().to_be_bytes());
        }
        let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), &out[..HEADER + ADDR]);
        out[HEADER + ADDR..].copy_from_slice(&tag.as_ref()[..TAG]);
        out
    }

    /// MAC 不正确时返回 `None`，调用方应直接丢弃，不回复。
    pub fn decode(data: &[u8], key: &ProbeKey) -> Option<Self> {
        let session = peek_session(data)?;
        let (body, tag) = data.split_at(HEADER + ADDR);
        let want = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), body);
        let diff = want.as_ref()[..TAG].iter().zip(tag).fold(0u8, |acc, (a, b)| acc | (a ^ b));
        if diff != 0 {
            return None;
        }
        let kind = match data[0] {
            0x01 => Kind::Observe,
            0x02 => Kind::Observed,
            0x03 => Kind::Ping,
            0x04 => Kind::Pong,
            _ => return None,
        };
        let ip = Ipv6Addr::from(<[u8; 16]>::try_from(&data[27..43]).unwrap());
        let port = u16::from_be_bytes([data[43], data[44]]);
        let addr = match data[26] {
            0 => None,
            4 => Some(SocketAddr::new(ip.to_ipv4_mapped()?.into(), port)),
            6 => Some(SocketAddr::new(ip.into(), port)),
            _ => return None,
        };
        Some(Self { kind, session, txn: u64::from_be_bytes(data[18..26].try_into().unwrap()), addr })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_tamper() {
        let key = [7; 32];
        for addr in [None, Some("1.2.3.4:56"), Some("[2001:db8::1]:78")] {
            let p =
                Probe { kind: Kind::Pong, session: [9; 16], txn: 42, addr: addr.map(|a| a.parse().unwrap()) };
            let enc = p.encode(&key);
            assert!(is_probe(enc[0]));
            assert_eq!(Probe::decode(&enc, &key), Some(p));
            assert_eq!(Probe::decode(&enc, &[8; 32]), None);
            for i in 0..enc.len() {
                let mut bad = enc;
                bad[i] ^= 1;
                assert_eq!(Probe::decode(&bad, &key), None, "字节 {i} 被篡改");
            }
            assert_eq!(Probe::decode(&enc[..enc.len() - 1], &key), None);
        }
    }
}
