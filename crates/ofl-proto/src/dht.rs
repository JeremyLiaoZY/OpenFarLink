//! DHT 消息（设计文档 6.3）。经 `ALPN_DHT` 连接收发，每个请求使用一条双向流。

use ofl_identity::NodeRef;
use prost::Message;

#[derive(Debug, Clone, Copy, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum DhtKind {
    Ping = 0,
    FindNode = 1,
    FindValue = 2,
    Store = 3,
}

#[derive(Clone, PartialEq, Message)]
pub struct DhtRequest {
    #[prost(enumeration = "DhtKind", tag = "1")]
    pub kind: i32,
    /// 查找的目标，或保存的键。
    #[prost(bytes = "vec", tag = "2")]
    pub key: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub value: Vec<u8>,
    /// 请求者参与 DHT 时附上自己签名的节点信息，见 `ofl-discovery`。只查询的设备不附。
    #[prost(bytes = "vec", tag = "4")]
    pub info: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct DhtContact {
    #[prost(bytes = "vec", tag = "1")]
    pub id: Vec<u8>,
    #[prost(string, tag = "2")]
    pub addr: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct DhtResponse {
    #[prost(message, repeated, tag = "1")]
    pub nodes: Vec<DhtContact>,
    #[prost(bytes = "vec", repeated, tag = "2")]
    pub values: Vec<Vec<u8>>,
    #[prost(bool, tag = "3")]
    pub stored: bool,
}

/// 设备在 DHT 中发布的驻留信息。用寻址密钥加密后作为值，节点无法解读。
#[derive(Clone, PartialEq, Message)]
pub struct DhtPresence {
    #[prost(message, repeated, tag = "1")]
    pub nodes: Vec<NodeRef>,
    /// 发布时间，Unix 秒。同一键下有多个值时取最新的。
    #[prost(uint64, tag = "2")]
    pub time: u64,
}
