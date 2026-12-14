//! 节点协议、设备间控制协议与探测协议的定义、编解码。不包含任何网络读写。

pub mod control;
pub mod dht;
pub mod introduction;
pub mod message;
pub mod probe;

/// 设备之间的连接。
pub const ALPN_PEER: &[u8] = b"ofl-peer/1";
/// 设备与协助节点之间的连接。
pub const ALPN_NODE: &[u8] = b"ofl-node/1";
/// DHT 参与者之间，以及设备向参与者查询（设计文档 6.3）。
pub const ALPN_DHT: &[u8] = b"ofl-dht/1";

/// 数据报首字节：虚拟网卡的 IP 包，后跟 1 字节网络序号。
pub const DATAGRAM_IP: u8 = 0x00;
/// 数据报首字节：请对方转发的 QUIC 包，后跟 4 字节转发通道号。
pub const DATAGRAM_RELAY_OUT: u8 = 0x01;
/// 数据报首字节：对方转发来的 QUIC 包，后跟 4 字节转发通道号。
///
/// 两台设备可以互为转发者，因此两个方向必须区分。
pub const DATAGRAM_RELAY_IN: u8 = 0x02;
