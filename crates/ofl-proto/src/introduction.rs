//! 设备之间经协助者交换的协调内容。端到端加密并签名，协助者看不到（设计文档 6.4）。

use std::net::SocketAddr;

use ofl_identity::{BoxPublic, BoxSecret, NodeRef, PublicKey, SecretKey, SignedRecord};
use prost::Message;

use crate::{
    message::{Error, MAX_PAYLOAD, NatBehavior, array},
    probe::{ProbeKey, SessionId},
};

const SIGN_DOMAIN: &[u8] = b"openfarlink/introduction/1";
const SEAL_INFO: &[u8] = b"openfarlink/introduction/1";
/// 单次协调携带的候选地址上限。
pub const MAX_CANDIDATES: usize = 16;
/// 单次协调携带的转发方案上限。
pub const MAX_RELAYS: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum Purpose {
    /// 发起连接或修复。
    Offer = 0,
    /// 对 `Offer` 的回复，会话 ID 相同。
    Answer = 1,
    /// 请对方来发起。只有 QUIC 客户端能新增路径，服务端一侧需要连接时使用。
    Ask = 2,
}

#[derive(Clone, PartialEq, Message)]
pub struct Introduction {
    #[prost(enumeration = "Purpose", tag = "1")]
    pub purpose: i32,
    #[prost(bytes = "vec", tag = "2")]
    pub session: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub probe_key: Vec<u8>,
    #[prost(string, repeated, tag = "4")]
    pub candidates: Vec<String>,
    #[prost(enumeration = "NatBehavior", tag = "5")]
    pub nat: i32,
    /// 变化映射每次新建时外部端口的增量。0 表示无规律。
    #[prost(sint32, tag = "6")]
    pub port_step: i32,
    /// 发起方可用的转发方案，按优先级排列。回复中只包含本机也能使用的。
    #[prost(message, repeated, tag = "7")]
    pub relays: Vec<RelayOffer>,
    /// 发送时间，过旧的内容会被丢弃。
    #[prost(uint64, tag = "8")]
    pub time: u64,
    /// 双方共同的网络，以及证明发送方成员身份的记录。对方可能还没有这些记录。
    #[prost(bytes = "vec", tag = "9")]
    pub network: Vec<u8>,
    #[prost(message, repeated, tag = "10")]
    pub credential: Vec<SignedRecord>,
    /// 端口有规律递增时，最近一次新建映射得到的外部地址。
    #[prost(string, tag = "11")]
    pub last_port: String,
    /// `Ask` 时使用：发送方认为双方仍有连接，只是想换用更好的路径。
    #[prost(bool, tag = "12")]
    pub connected: bool,
    /// `Offer` 时使用：已经直连，只准备备用的转发，不打洞。
    #[prost(bool, tag = "13")]
    pub relay_only: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct RelayOffer {
    #[prost(bytes = "vec", tag = "1")]
    pub ticket: Vec<u8>,
    /// 转发者：同网络设备只填公钥，节点还包含地址和口令。
    #[prost(message, optional, tag = "2")]
    pub via: Option<NodeRef>,
    #[prost(bool, tag = "3")]
    pub member: bool,
    /// 提出方到转发者的往返时间（毫秒），供对方按两端延迟之和选择。0 表示未知。
    #[prost(uint32, tag = "4")]
    pub rtt_ms: u32,
    /// 转发者在 NAT 之后时，经此介绍人通知它后才能连入（设计文档 6.12）。
    #[prost(message, optional, tag = "5")]
    pub introducer: Option<NodeRef>,
}

#[derive(Clone, PartialEq, Message)]
struct Signed {
    #[prost(bytes = "vec", tag = "1")]
    sender: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    signature: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    body: Vec<u8>,
}

impl Introduction {
    /// 签名并加密给 `to`。签名包含接收方，防止对方转交给别人冒用。
    pub fn seal(&self, from: &SecretKey, to: &PublicKey, to_box: &BoxPublic) -> Option<Vec<u8>> {
        let body = self.encode_to_vec();
        let signature = from.sign(&[SIGN_DOMAIN, to.as_bytes(), &body].concat()).to_vec();
        let signed = Signed { sender: from.public().as_bytes().to_vec(), signature, body };
        to_box.seal(SEAL_INFO, &signed.encode_to_vec()).filter(|p| p.len() <= MAX_PAYLOAD)
    }

    /// 解密并验证签名，返回发送方。是否为成员由调用方判断。
    pub fn open(me: &PublicKey, secret: &BoxSecret, sealed: &[u8]) -> Option<(PublicKey, Self)> {
        let s = Signed::decode(&secret.open(SEAL_INFO, sealed)?[..]).ok()?;
        let sender = PublicKey::from_slice(&s.sender)?;
        let valid = sender.verify(&[SIGN_DOMAIN, me.as_bytes(), &s.body].concat(), &s.signature);
        valid.then(|| Some((sender, Self::decode(&s.body[..]).ok()?)))?
    }

    pub fn session(&self) -> Result<SessionId, Error> {
        array(&self.session, "session")
    }

    pub fn probe_key(&self) -> Result<ProbeKey, Error> {
        array(&self.probe_key, "probe_key")
    }

    /// 忽略无法解析和明显不可用的地址，并限制数量。
    pub fn candidates(&self) -> Vec<SocketAddr> {
        usable(&self.candidates)
    }
}

/// 从对方提供的字符串中取出可用的地址。
pub fn usable(addrs: &[String]) -> Vec<SocketAddr> {
    addrs
        .iter()
        .filter_map(|s| s.parse().ok())
        .filter(|a: &SocketAddr| a.port() != 0 && !a.ip().is_unspecified() && !a.ip().is_multicast())
        .take(MAX_CANDIDATES)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unusable_candidates_are_dropped() {
        let list = ["1.2.3.4:5", "bad", "0.0.0.0:1", "1.2.3.4:0", "224.0.0.1:5", "[2001:db8::1]:7"];
        let mut intro = Introduction { candidates: list.map(String::from).to_vec(), ..Default::default() };
        assert_eq!(intro.candidates().len(), 2);
        intro.candidates = vec!["1.2.3.4:5".into(); 1000];
        assert_eq!(intro.candidates().len(), MAX_CANDIDATES);
        assert!(intro.session().is_err());
    }

    #[test]
    fn only_the_recipient_can_open() {
        let [a, b, c] = [(); 3].map(|_| SecretKey::generate());
        let (b_box, c_box) = (BoxSecret::derive(&b), BoxSecret::derive(&c));
        let intro = Introduction { candidates: vec!["1.2.3.4:5".into()], time: 7, ..Default::default() };
        let sealed = intro.seal(&a, &b.public(), &b_box.public()).unwrap();
        assert_eq!(Introduction::open(&b.public(), &b_box, &sealed), Some((a.public(), intro.clone())));
        assert!(Introduction::open(&c.public(), &c_box, &sealed).is_none());
        // 协助者能看到的密文中不含地址
        assert!(!sealed.windows(9).any(|w| w == b"1.2.3.4:5"));
        // B 把 A 的内容重新加密后转交 C，C 不会当作 A 发来的
        let plain = b_box.open(SEAL_INFO, &sealed).unwrap();
        let forwarded = c_box.public().seal(SEAL_INFO, &plain).unwrap();
        assert!(Introduction::open(&c.public(), &c_box, &forwarded).is_none());
    }
}
