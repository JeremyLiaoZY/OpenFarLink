//! 各平台共用的服务部分：启动节点、处理 `ofl-api` 的请求、汇总状态、计算设备名。
//!
//! 由 `ofld` 和安卓端使用，本身不修改系统设置。虚拟网卡等与系统有关的内容经 [`Host`] 取得。

mod forwards;
mod names;
mod request;
mod status;
mod subnets;

use std::sync::Arc;

use anyhow::Context;
use ofl_identity::{PublicKey, Subnet};
use ofl_node::{Config, Incoming, Node};
use tokio::sync::mpsc;

pub use forwards::{Forward, Forwards};
pub use names::Names;
pub use subnets::{is_private, local_subnets};

/// 目前只有 Linux 实现了转发到所在的局域网。
const CAN_SHARE: bool = cfg!(target_os = "linux");

/// 状态中与系统有关的内容。默认值表示该平台没有这项功能。
pub trait Host: Send + Sync {
    /// 虚拟网卡、路由等方面需要用户留意的事项。
    fn notices(&self) -> Vec<String> {
        Vec::new()
    }

    /// 可以用来访问设备的名字。
    fn names(&self) -> Names {
        Names::default()
    }

    /// 该网络使用的虚拟网卡名。
    fn interface(&self, _network: &PublicKey) -> Option<String> {
        None
    }

    /// 本机所在的局域网，不含自己的虚拟网卡。
    fn local_subnets(&self) -> Vec<Subnet> {
        Vec::new()
    }
}

pub struct Service {
    pub node: Arc<Node>,
    pub host: Arc<dyn Host>,
    pub forwards: Arc<Forwards>,
    /// 只作为公共节点运行，不能加入网络。
    pub public_only: bool,
}

/// 启动节点，使用设置中的端口，为 0 时随机选取。端口被占用时换一个；`fixed` 时不换，返回错误。
/// 固定端口便于对方用缓存的地址直接重连，因此把实际使用的端口写回设置。
pub async fn start(mut config: Config, fixed: bool) -> anyhow::Result<(Node, mpsc::Receiver<Incoming>)> {
    let mut retries = 9;
    loop {
        let port = match config.settings.port {
            0 => fastrand::u16(20_000..60_000),
            p => p,
        };
        config.listen.set_port(port);
        match Node::start(config.clone()).await {
            Ok((node, incoming)) => {
                let port = node.port();
                node.update_settings(|s| s.port = port)?;
                return Ok((node, incoming));
            }
            Err(e) if fixed => {
                return Err(e).with_context(|| format!("无法使用 UDP 端口 {port}，可能已被占用"));
            }
            Err(e) if retries == 0 => return Err(e).context("启动节点失败"),
            Err(e) => {
                tracing::warn!("无法使用 UDP 端口 {port}，改用其他端口：{e:#}");
                config.settings.port = 0;
                retries -= 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use ofl_identity::SecretKey;

    use super::*;

    /// 端口被占用时换一个并写回设置，明确指定的端口则报错。
    #[tokio::test]
    async fn busy_port() {
        let busy = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let _held = std::net::UdpSocket::bind(busy).unwrap();
        let mut config = Config::new(SecretKey::generate(), SecretKey::generate());
        config.listen = "127.0.0.1:0".parse().unwrap();
        (config.ipv6, config.builtin_seeds) = (false, false);
        (config.settings.port, config.settings.port_mapping) = (busy.port(), false);
        assert!(start(config.clone(), true).await.is_err());
        let (node, _incoming) = start(config, false).await.unwrap();
        assert_ne!(node.port(), busy.port());
        assert_eq!(node.settings().port, node.port());
        node.shutdown().await;
    }
}
