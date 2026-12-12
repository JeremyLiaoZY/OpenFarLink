//! 节点协议消息（设计文档 6.4）。使用 Protobuf 编码加 4 字节长度前缀，未知字段会被忽略。

use std::net::SocketAddr;

use prost::Message;

/// 单条消息上限，防止对方让本机分配过多内存。
pub const MAX_LEN: usize = 64 * 1024;
/// 单次协调携带的候选地址上限。
pub const MAX_CANDIDATES: usize = 16;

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

/// 设备发给协助节点。
#[derive(Clone, PartialEq, Message)]
pub struct Request {
    #[prost(oneof = "request::Kind", tags = "1, 2, 3")]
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
    }
}

/// 协助节点发给设备。
#[derive(Clone, PartialEq, Message)]
pub struct Event {
    #[prost(oneof = "event::Kind", tags = "1, 2, 3, 4, 5")]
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

/// 登记自己，以便被其他设备找到。身份取自 TLS 握手，不在消息中声明。
#[derive(Clone, PartialEq, Message)]
pub struct Register {}

#[derive(Clone, PartialEq, Message)]
pub struct Registered {
    /// 节点看到的设备地址。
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
    #[prost(bool, tag = "5")]
    pub relay: bool,
}

/// 请节点把 `payload` 转交给 `to`。节点不解析 `payload`。
#[derive(Clone, PartialEq, Message)]
pub struct Introduce {
    #[prost(bytes = "vec", tag = "1")]
    pub to: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub payload: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Introduced {
    #[prost(bytes = "vec", tag = "1")]
    pub from: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub payload: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct IntroduceFailed {
    #[prost(bytes = "vec", tag = "1")]
    pub to: Vec<u8>,
}

/// 双方出示相同票据后，节点才开始转发。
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

/// 设备之间经节点交换的内容，即 `Introduce` 的 `payload`。
///
/// 目前以明文交给协助节点。端到端加密（设计文档 6.4）实现之前，只应使用自己的节点。
#[derive(Clone, PartialEq, Message)]
pub struct Introduction {
    #[prost(bytes = "vec", tag = "1")]
    pub session: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub probe_key: Vec<u8>,
    #[prost(string, repeated, tag = "3")]
    pub candidates: Vec<String>,
    #[prost(enumeration = "NatBehavior", tag = "4")]
    pub nat: i32,
    /// 转发票据。空表示不需要新的转发通道。
    #[prost(bytes = "vec", tag = "5")]
    pub relay_ticket: Vec<u8>,
    #[prost(bool, tag = "6")]
    pub reply: bool,
}

impl Introduction {
    pub fn session(&self) -> Result<[u8; 16], Error> {
        array(&self.session, "session")
    }

    pub fn probe_key(&self) -> Result<[u8; 32], Error> {
        array(&self.probe_key, "probe_key")
    }

    /// 忽略无法解析和明显不可用的地址，并限制数量。
    pub fn candidates(&self) -> Vec<SocketAddr> {
        self.candidates
            .iter()
            .filter_map(|s| s.parse().ok())
            .filter(|a: &SocketAddr| a.port() != 0 && !a.ip().is_unspecified() && !a.ip().is_multicast())
            .take(MAX_CANDIDATES)
            .collect()
    }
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

    #[test]
    fn unusable_candidates_are_dropped() {
        let list = ["1.2.3.4:5", "bad", "0.0.0.0:1", "1.2.3.4:0", "224.0.0.1:5", "[2001:db8::1]:7"];
        let mut intro = Introduction { candidates: list.map(String::from).to_vec(), ..Default::default() };
        assert_eq!(intro.candidates().len(), 2);
        intro.candidates = vec!["1.2.3.4:5".into(); 1000];
        assert_eq!(intro.candidates().len(), MAX_CANDIDATES);
        assert!(intro.session().is_err());
    }
}
