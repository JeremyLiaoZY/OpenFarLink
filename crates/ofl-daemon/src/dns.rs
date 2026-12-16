//! 设备名解析（设计文档 8.3）：每个虚拟网卡的地址上运行一个只回答 `ofl.internal` 的 DNS 服务，
//! 再让系统把该后缀的查询交给它。

use std::{
    net::{IpAddr, SocketAddr},
    sync::{Arc, RwLock},
    time::Duration,
};

use ofl_net::dns::Query;
use ofl_service::Names;

/// 在 `addr` 的 53 端口回答查询，直到任务被取消。地址尚未生效时稍后重试。
pub async fn serve(names: Arc<RwLock<Names>>, addr: IpAddr) {
    let mut warned = false;
    let sock = loop {
        match tokio::net::UdpSocket::bind(SocketAddr::new(addr, 53)).await {
            Ok(s) => break s,
            Err(e) => {
                if !warned {
                    tracing::debug!("暂时无法在 {addr} 上提供设备名解析：{e}");
                    warned = true;
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    };
    tracing::debug!("设备名解析已在 {addr} 上运行");
    let mut buf = [0; 1500];
    loop {
        let Ok((n, from)) = sock.recv_from(&mut buf).await else { continue };
        let Some(query) = Query::parse(&buf[..n]) else { continue };
        let reply = names.read().unwrap().answer(&query);
        let _ = sock.send_to(&reply, from).await;
    }
}
