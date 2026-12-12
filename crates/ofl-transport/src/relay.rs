//! 设备一侧的转发通道：把发往某通道的 QUIC 包封装进与转发节点的连接。

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use bytes::Bytes;
use noq::Connection;
use ofl_proto::DATAGRAM_RELAY;
use tokio::sync::mpsc;

use crate::{Mux, Reassembler, Route, split};

/// 转发数据报的最大长度。取值低于 1200 字节路径能承载的数据报上限，
/// 节点无需重新分片即可转给任意一方。
pub const MAX_RELAYED: usize = 1100;
const QUEUE: usize = 1024;

/// 一条与转发节点的连接上的所有通道。
#[derive(Debug)]
pub struct RelayPort {
    mux: Arc<Mux>,
    conn: Connection,
    channels: Mutex<HashMap<u32, Reassembler>>,
}

impl RelayPort {
    pub fn new(mux: Arc<Mux>, conn: Connection) -> Arc<Self> {
        Arc::new(Self { mux, conn, channels: Mutex::default() })
    }

    pub fn open(&self, channel: u32) -> Route {
        let (tx, mut rx) = mpsc::channel::<Bytes>(QUEUE);
        self.channels.lock().unwrap().insert(channel, Reassembler::default());
        self.mux.add_relay(channel, tx);
        let conn = self.conn.clone();
        let mut prefix = vec![DATAGRAM_RELAY];
        prefix.extend(channel.to_be_bytes());
        // 通道从 Mux 移除后，发送端被丢弃，任务随之结束
        tokio::spawn(async move {
            let mut id = 0u16;
            while let Some(packet) = rx.recv().await {
                id = id.wrapping_add(1);
                // 放不进两片的包会被丢弃，内层 QUIC 的 MTU 探测会据此停在可用的大小
                for part in split(&prefix, id, &packet, MAX_RELAYED).into_iter().flatten() {
                    if conn.send_datagram(part).is_err() && conn.close_reason().is_some() {
                        return;
                    }
                }
            }
        });
        Route::Relay { id: channel }
    }

    /// 处理从转发节点收到的数据报，非转发数据会被忽略。
    pub fn deliver(&self, mut data: Bytes) {
        if data.len() < 5 || data[0] != DATAGRAM_RELAY {
            return;
        }
        let head = data.split_to(5);
        let channel = u32::from_be_bytes(head[1..5].try_into().unwrap());
        let packet = match self.channels.lock().unwrap().get_mut(&channel) {
            Some(r) => r.push(data),
            None => None,
        };
        if let Some(packet) = packet {
            self.mux.inject(channel, packet);
        }
    }

    pub fn close(&self) {
        for (channel, _) in self.channels.lock().unwrap().drain() {
            self.mux.remove_relay(channel);
        }
    }
}

impl Drop for RelayPort {
    fn drop(&mut self) {
        self.close();
    }
}
