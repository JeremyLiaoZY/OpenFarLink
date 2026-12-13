//! 向路由器申请端口映射（UPnP-IGD、NAT-PMP、PCP），使外部可以直接连入。

use std::{net::SocketAddr, num::NonZeroU16, sync::Arc, time::Duration};

use ofl_nat::is_public;

use crate::Inner;

const RETRY: Duration = Duration::from_secs(600);

pub async fn run(inner: Arc<Inner>) {
    let Some(port) = inner.transport.mux.socket_addr(0).and_then(|a| NonZeroU16::new(a.port())) else {
        return;
    };
    let mut settings = inner.settings.subscribe();
    let mut env = inner.env.subscribe();
    loop {
        env.borrow_and_update();
        let enabled = settings.borrow_and_update().port_mapping;
        // 网卡上就有公网 IPv4 地址时不需要映射
        let public = inner.interface_ips().iter().any(|ip| ip.is_ipv4() && is_public(*ip));
        if !enabled || public {
            set(&inner, None);
            tokio::select! {
                _ = settings.changed() => {}
                _ = env.changed() => {}
            }
            continue;
        }
        // 客户端在后台按租期续约，丢弃后停止
        let client = portmapper::Client::new(portmapper::Config::default());
        // 先得知路由器支持哪种协议，否则只会尝试 UPnP
        let _ = client.probe().await;
        client.update_local_port(port);
        client.procure_mapping();
        let mut external = client.watch_external_address();
        loop {
            let mapped = external.borrow_and_update().map(SocketAddr::V4);
            set(&inner, mapped);
            tokio::select! {
                r = external.changed() => if r.is_err() { break },
                // 路由器可能刚重启，或用户刚开启该功能
                _ = tokio::time::sleep(RETRY), if mapped.is_none() => break,
                _ = env.changed() => {
                    // 可能换了路由器
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    break;
                }
                _ = settings.changed() => {
                    if !settings.borrow_and_update().port_mapping {
                        client.deactivate();
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        break;
                    }
                }
            }
        }
    }
}

fn set(inner: &Inner, mapped: Option<SocketAddr>) {
    let changed = inner.mapped.send_if_modified(|m| std::mem::replace(m, mapped) != mapped);
    if !changed {
        return;
    }
    match mapped {
        Some(a) => {
            tracing::info!("路由器已映射端口 {}", a.port());
            // 尚未直连的设备可能因此能够直连
            let peers: Vec<_> = inner.peers.lock().unwrap().values().cloned().collect();
            peers.iter().for_each(|p| p.on_reachable());
        }
        None => tracing::info!("路由器上的端口映射已失效"),
    }
}
