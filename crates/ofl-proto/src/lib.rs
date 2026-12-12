//! 节点协议与探测协议的定义、编解码。不包含任何网络读写。

pub mod message;
pub mod probe;

/// 设备之间的连接。
pub const ALPN_PEER: &[u8] = b"ofl-peer/1";
/// 设备与协助节点之间的连接。
pub const ALPN_NODE: &[u8] = b"ofl-node/1";

/// 数据报首字节：虚拟网卡的 IP 包。
pub const DATAGRAM_IP: u8 = 0x00;
/// 数据报首字节：经节点转发的 QUIC 包，后跟 4 字节转发通道号。
pub const DATAGRAM_RELAY: u8 = 0x01;
