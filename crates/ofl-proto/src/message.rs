//! 节点协议消息（设计文档 6.4）。使用 Protobuf 编码加 4 字节长度前缀，未知字段会被忽略。

use prost::Message;

/// 单条消息上限，防止对方让本机分配过多内存。
pub const MAX_LEN: usize = 64 * 1024;
/// 协调内容的上限。
pub const MAX_PAYLOAD: usize = 8 * 1024;
/// 单次登记的匿名标识上限。
pub const MAX_TOKENS: usize = 64;
/// 单个设备关注的信箱上限。
pub const MAX_MAILBOXES: usize = 64;
pub const VERSION: u32 = 1;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("消息过长：{0} 字节")]
    TooLong(usize),
    #[error("消息格式错误：{0}")]
    Malformed(#[from] prost::DecodeError),
    #[error("字段 {0} 无效")]
    Invalid(&'static str),
}

pub fn encode(msg: &impl Message) -> Vec<u8> {
    let mut out = (msg.encoded_len() as u32).to_be_bytes().to_vec();
    msg.encode(&mut out).expect("Vec 可自动扩容");
    out
}

/// 设备发给协助者。
#[derive(Clone, PartialEq, Message)]
pub struct Request {
    #[prost(oneof = "request::Kind", tags = "1, 2, 3, 4, 5, 6, 7")]
    pub kind: Option<request::Kind>,
}

pub mod request {
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Kind {
        #[prost(message, tag = "1")]
        Register(super::Register),
        #[prost(message, tag = "2")]
        Introduce(super::Introduce),
        #[prost(message, tag = "3")]
        RelayOpen(super::RelayOpen),
        #[prost(message, tag = "4")]
        MailPut(super::Mail),
        #[prost(message, tag = "5")]
        MailWatch(super::MailWatch),
        #[prost(message, tag = "6")]
        Announce(super::Announce),
        #[prost(message, tag = "7")]
        ListNodes(super::ListNodes),
    }
}

/// 协助者发给设备。
#[derive(Clone, PartialEq, Message)]
pub struct Event {
    #[prost(oneof = "event::Kind", tags = "1, 2, 3, 4, 5, 6, 7, 8")]
    pub kind: Option<event::Kind>,
}

pub mod event {
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Kind {
        #[prost(message, tag = "1")]
        Registered(super::Registered),
        #[prost(message, tag = "2")]
        Introduced(super::Introduced),
        #[prost(message, tag = "3")]
        IntroduceFailed(super::IntroduceFailed),
        #[prost(message, tag = "4")]
        RelayReady(super::RelayReady),
        #[prost(message, tag = "5")]
        RelayRefused(super::RelayRefused),
        #[prost(message, tag = "6")]
        Mail(super::Mail),
        #[prost(message, tag = "7")]
        Announced(super::Announced),
        #[prost(message, tag = "8")]
        Nodes(super::Nodes),
    }
}

impl From<request::Kind> for Request {
    fn from(kind: request::Kind) -> Self {
        Self { kind: Some(kind) }
    }
}

impl From<event::Kind> for Event {
    fn from(kind: event::Kind) -> Self {
        Self { kind: Some(kind) }
    }
}

/// 登记匿名标识，以便同网络的设备找到自己。可重复发送，以最后一次为准。
#[derive(Clone, PartialEq, Message)]
pub struct Register {
    #[prost(uint32, tag = "1")]
    pub version: u32,
    #[prost(bytes = "vec", repeated, tag = "2")]
    pub tokens: Vec<Vec<u8>>,
    /// 节点的访问口令。没有时按陌生人对待。
    #[prost(string, tag = "3")]
    pub password: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct Registered {
    /// 协助者看到的设备地址。
    #[prost(string, tag = "1")]
    pub observed: String,
    /// 地址查询使用的会话 ID 和密钥。
    #[prost(bytes = "vec", tag = "2")]
    pub observe_session: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub observe_key: Vec<u8>,
    /// 第二个端口，用于判断 NAT 行为。0 表示不支持。
    #[prost(uint32, tag = "4")]
    pub observe_port: u32,
    /// 愿意为该设备转发。
    #[prost(bool, tag = "5")]
    pub relay: bool,
    #[prost(uint32, tag = "6")]
    pub version: u32,
}

/// 请协助者转交 `payload`。协助者看不到其内容。
#[derive(Clone, PartialEq, Message)]
pub struct Introduce {
    /// 对方可能登记的匿名标识，转交给任一匹配者。
    #[prost(bytes = "vec", repeated, tag = "1")]
    pub to: Vec<Vec<u8>>,
    /// 回复某次 [`Introduced`] 时使用，此时忽略 `to`。
    #[prost(uint64, tag = "2")]
    pub reply_to: u64,
    #[prost(bytes = "vec", tag = "3")]
    pub payload: Vec<u8>,
    /// 失败时原样带回。
    #[prost(uint64, tag = "4")]
    pub id: u64,
}

#[derive(Clone, PartialEq, Message)]
pub struct Introduced {
    #[prost(uint64, tag = "1")]
    pub from: u64,
    #[prost(bytes = "vec", tag = "2")]
    pub payload: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct IntroduceFailed {
    #[prost(uint64, tag = "1")]
    pub id: u64,
}

/// 双方出示相同票据后，协助者才开始转发。
#[derive(Clone, PartialEq, Message)]
pub struct RelayOpen {
    #[prost(bytes = "vec", tag = "1")]
    pub ticket: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct RelayReady {
    #[prost(bytes = "vec", tag = "1")]
    pub ticket: Vec<u8>,
    #[prost(uint32, tag = "2")]
    pub channel: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct RelayRefused {
    #[prost(bytes = "vec", tag = "1")]
    pub ticket: Vec<u8>,
}

/// 加入流程使用的加密信箱。内容由设备加密，协助者只负责暂存。
#[derive(Clone, PartialEq, Message)]
pub struct Mail {
    #[prost(bytes = "vec", tag = "1")]
    pub address: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub data: Vec<u8>,
}

/// 关注这些信箱：立即收到已有信件，之后有新信件时收到通知。以最后一次为准。
#[derive(Clone, PartialEq, Message)]
pub struct MailWatch {
    #[prost(bytes = "vec", repeated, tag = "1")]
    pub addresses: Vec<Vec<u8>>,
}

/// 请对方检查本机是否公网可达。
#[derive(Clone, PartialEq, Message)]
pub struct Announce {
    /// 已签名的节点信息，见 `ofl-discovery`。
    #[prost(bytes = "vec", tag = "1")]
    pub info: Vec<u8>,
    /// 检查通过后，允许对方推荐给其他设备。
    #[prost(bool, tag = "2")]
    pub publish: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct Announced {
    #[prost(bool, tag = "1")]
    pub reachable: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct ListNodes {}

#[derive(Clone, PartialEq, Message)]
pub struct Nodes {
    #[prost(bytes = "vec", repeated, tag = "1")]
    pub infos: Vec<Vec<u8>>,
}

/// NAT 对外部端口的分配方式（设计文档 6.5）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum NatBehavior {
    Unknown = 0,
    /// 不同目标看到相同的外部端口。
    Stable = 1,
    /// 不同目标看到不同的外部端口，即对称 NAT。
    Varying = 2,
}

pub fn array<const N: usize>(bytes: &[u8], field: &'static str) -> Result<[u8; N], Error> {
    bytes.try_into().map_err(|_| Error::Invalid(field))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framing_roundtrip() {
        let msg = Request::from(request::Kind::RelayOpen(RelayOpen { ticket: vec![1; 16] }));
        let enc = encode(&msg);
        assert_eq!(enc.len() - 4, u32::from_be_bytes(enc[..4].try_into().unwrap()) as usize);
        assert_eq!(Request::decode(&enc[4..]).unwrap(), msg);
    }
}
