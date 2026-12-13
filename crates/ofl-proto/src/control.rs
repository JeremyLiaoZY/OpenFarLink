//! 两台设备之间的控制流消息：确认共同网络、交换凭证、同步记录（设计文档 5.5、6.6、7.2）。
//!
//! 客户端打开第一条双向流作为控制流。双方确认同属某网络并完成同步后，才开放该网络的通道。

use ofl_identity::SignedRecord;
use prost::Message;

pub const VERSION: u32 = 1;
/// 一次携带的记录编号数量，以及记录的总字节数，使消息不超过上限。
pub const IDS_PER_MESSAGE: usize = 1024;
pub const RECORD_BYTES_PER_MESSAGE: usize = 12 * 1024;
/// 单个连接上的网络数量上限。
pub const MAX_NETWORKS: usize = 64;

#[derive(Clone, PartialEq, Message)]
pub struct Control {
    #[prost(oneof = "Kind", tags = "1, 2, 3, 4, 5, 6, 7, 8, 9")]
    pub kind: Option<Kind>,
}

#[derive(Clone, PartialEq, prost::Oneof)]
pub enum Kind {
    #[prost(message, tag = "1")]
    Hello(Hello),
    #[prost(message, tag = "2")]
    Common(Common),
    #[prost(message, tag = "3")]
    Credential(Records),
    #[prost(message, tag = "4")]
    Refused(Refused),
    #[prost(message, tag = "5")]
    Digest(Digest),
    #[prost(message, tag = "6")]
    Have(Have),
    #[prost(message, tag = "7")]
    Records(Records),
    #[prost(uint32, tag = "8")]
    Synced(u32),
    /// 加密的协调内容。已有连接时无需第三方转交。
    #[prost(bytes, tag = "9")]
    Introduction(Vec<u8>),
}

impl From<Kind> for Control {
    fn from(kind: Kind) -> Self {
        Self { kind: Some(kind) }
    }
}

/// 列出可能共同的网络。每项为网络 ID 与本次连接绑定的哈希，对方只能认出自己也加入的网络。
///
/// 客户端列出的网络按先后获得序号，之后用序号指代，可多次追加。
/// 服务端发送时，表示请客户端把这些网络也列出来。
#[derive(Clone, PartialEq, Message)]
pub struct Hello {
    #[prost(uint32, tag = "1")]
    pub version: u32,
    #[prost(bytes = "vec", repeated, tag = "2")]
    pub networks: Vec<Vec<u8>>,
}

/// 服务端回复共同网络的序号。
#[derive(Clone, PartialEq, Message)]
pub struct Common {
    #[prost(uint32, tag = "1")]
    pub version: u32,
    #[prost(uint32, repeated, tag = "2")]
    pub networks: Vec<u32>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Records {
    #[prost(uint32, tag = "1")]
    pub network: u32,
    #[prost(message, repeated, tag = "2")]
    pub records: Vec<SignedRecord>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum RefuseReason {
    NotMember = 0,
    Revoked = 1,
    Expired = 2,
    Suspended = 3,
    /// 本机已离开该网络。
    Left = 4,
}

/// 不接受对方在某网络中的成员身份。已被移除时附带吊销记录，让对方得知。
#[derive(Clone, PartialEq, Message)]
pub struct Refused {
    #[prost(uint32, tag = "1")]
    pub network: u32,
    #[prost(enumeration = "RefuseReason", tag = "2")]
    pub reason: i32,
    #[prost(message, repeated, tag = "3")]
    pub records: Vec<SignedRecord>,
}

/// 定期比对，发现遗漏时重新同步。
#[derive(Clone, PartialEq, Message)]
pub struct Digest {
    #[prost(uint32, tag = "1")]
    pub network: u32,
    #[prost(bytes = "vec", tag = "2")]
    pub digest: Vec<u8>,
}

/// 本机已有的记录编号。对方据此补齐缺少的部分。
#[derive(Clone, PartialEq, Message)]
pub struct Have {
    #[prost(uint32, tag = "1")]
    pub network: u32,
    /// 每 32 字节为一个编号。
    #[prost(bytes = "vec", tag = "2")]
    pub ids: Vec<u8>,
    #[prost(bool, tag = "3")]
    pub last: bool,
}

/// 把记录分批，使每条消息不超过上限。单条较大的记录独占一条消息。
pub fn batches(records: Vec<SignedRecord>) -> Vec<Vec<SignedRecord>> {
    let mut out: Vec<Vec<SignedRecord>> = Vec::new();
    let mut size = usize::MAX;
    for r in records {
        let n = r.encoded_len();
        if size.saturating_add(n) > RECORD_BYTES_PER_MESSAGE {
            out.push(Vec::new());
            size = 0;
        }
        size += n;
        out.last_mut().expect("刚刚加入").push(r);
    }
    out
}

/// 打开业务流时的首条消息。
#[derive(Clone, PartialEq, Message)]
pub struct StreamOpen {
    #[prost(enumeration = "StreamKind", tag = "1")]
    pub kind: i32,
    /// 端口转发：通道序号和目标端口。
    #[prost(uint32, tag = "2")]
    pub network: u32,
    #[prost(uint32, tag = "3")]
    pub port: u32,
}

/// 对端口转发请求的答复，之后流中是 TCP 连接的内容。
#[derive(Clone, PartialEq, Message)]
pub struct StreamReply {
    /// 为空表示成功。
    #[prost(string, tag = "1")]
    pub error: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum StreamKind {
    Unknown = 0,
    /// 请对方协助协调和转发，之后使用节点协议。
    Assist = 1,
    /// 连接对方虚拟地址上的 TCP 端口（设计文档 7.1）。
    Forward = 2,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batches_respect_limit() {
        let rec = |n| SignedRecord { body: vec![0; n], ..Default::default() };
        let list: Vec<_> = [100, 12_000, 300, 40_000, 5].map(rec).to_vec();
        let out = batches(list.clone());
        assert_eq!(out.concat(), list);
        assert_eq!(out.iter().map(Vec::len).collect::<Vec<_>>(), [2, 1, 1, 1]);
        assert!(batches(vec![]).is_empty());
    }
}
