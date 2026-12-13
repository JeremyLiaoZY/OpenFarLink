//! 端口转发（设计文档 7.1）：在本机监听 TCP 端口，把每个连接经 QUIC 流交给对方设备，
//! 由对方连接自己虚拟地址上的端口。不需要虚拟网卡，也不受对方防火墙对虚拟网卡的限制。

use std::{
    collections::BTreeMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
};

use anyhow::{Context, bail};
use ofl_identity::PublicKey;
use ofl_node::{Node, Store};
use serde::{Deserialize, Serialize};
use tokio::{net::TcpListener, task::AbortHandle};

const FILE: &str = "forwards.json";
/// 每台设备最多的转发数。
pub const MAX_FORWARDS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Forward {
    pub listen: SocketAddr,
    pub network: String,
    pub device: String,
    pub port: u16,
}

struct Running {
    forward: Forward,
    task: Option<AbortHandle>,
    error: Arc<Mutex<Option<String>>>,
}

pub struct Forwards {
    node: Arc<Node>,
    store: Option<Store>,
    running: Mutex<BTreeMap<SocketAddr, Running>>,
}

impl Forwards {
    /// 读取保存的转发并开始监听。
    pub fn start(node: Arc<Node>, store: Option<Store>) -> Arc<Self> {
        let saved: Vec<Forward> = store.as_ref().and_then(|s| s.read(FILE).ok()).unwrap_or_default();
        let this = Arc::new(Self { node, store, running: Mutex::default() });
        for f in saved {
            this.launch(f);
        }
        this
    }

    pub fn list(&self) -> Vec<(Forward, Option<String>)> {
        let running = self.running.lock().unwrap();
        running.values().map(|r| (r.forward.clone(), r.error.lock().unwrap().clone())).collect()
    }

    pub fn add(&self, forward: Forward) -> anyhow::Result<()> {
        {
            let running = self.running.lock().unwrap();
            if running.contains_key(&forward.listen) {
                bail!("本机已在 {} 上转发，请先删除", forward.listen);
            }
            if running.len() >= MAX_FORWARDS {
                bail!("最多 {MAX_FORWARDS} 个端口转发");
            }
        }
        // 先同步占用端口，以便立即报告冲突
        let listener = std::net::TcpListener::bind(forward.listen)
            .with_context(|| format!("无法监听 {}，端口可能已被占用", forward.listen))?;
        listener.set_nonblocking(true)?;
        self.launch_with(forward, Some(listener));
        self.save()
    }

    pub fn remove(&self, listen: SocketAddr) -> anyhow::Result<()> {
        let removed = self.running.lock().unwrap().remove(&listen).context("没有这个端口转发")?;
        if let Some(task) = removed.task {
            task.abort();
        }
        self.save()
    }

    fn save(&self) -> anyhow::Result<()> {
        let list: Vec<_> = self.running.lock().unwrap().values().map(|r| r.forward.clone()).collect();
        match &self.store {
            Some(store) => store.write(FILE, &list),
            None => Ok(()),
        }
    }

    fn launch(&self, forward: Forward) {
        let listener = std::net::TcpListener::bind(forward.listen).and_then(|l| {
            l.set_nonblocking(true)?;
            Ok(l)
        });
        match listener {
            Ok(l) => self.launch_with(forward, Some(l)),
            Err(e) => {
                tracing::warn!("无法监听 {}：{e}", forward.listen);
                let error = Arc::new(Mutex::new(Some(format!("无法监听：{e}"))));
                self.running.lock().unwrap().insert(forward.listen, Running { forward, task: None, error });
            }
        }
    }

    fn launch_with(&self, forward: Forward, listener: Option<std::net::TcpListener>) {
        let error = Arc::new(Mutex::new(None));
        let task = listener.and_then(|l| {
            let listener = TcpListener::from_std(l).ok()?;
            let task = serve(self.node.clone(), forward.clone(), listener, error.clone());
            Some(tokio::spawn(task).abort_handle())
        });
        self.running.lock().unwrap().insert(forward.listen, Running { forward, task, error });
    }
}

impl Drop for Forwards {
    fn drop(&mut self) {
        for r in self.running.get_mut().unwrap().values() {
            if let Some(t) = &r.task {
                t.abort();
            }
        }
    }
}

async fn serve(node: Arc<Node>, f: Forward, listener: TcpListener, error: Arc<Mutex<Option<String>>>) {
    let (Ok(network), Ok(device)) = (f.network.parse::<PublicKey>(), f.device.parse::<PublicKey>()) else {
        *error.lock().unwrap() = Some("配置无效".into());
        return;
    };
    tracing::info!("在 {} 上转发到设备 {device:?} 的 {} 端口", f.listen, f.port);
    loop {
        let Ok((mut tcp, from)) = listener.accept().await else {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            continue;
        };
        let (node, error) = (node.clone(), error.clone());
        tokio::spawn(async move {
            let _ = tcp.set_nodelay(true);
            match node.open_tcp(&network, &device, f.port).await {
                Ok(mut remote) => {
                    *error.lock().unwrap() = None;
                    let _ = tokio::io::copy_bidirectional(&mut tcp, &mut remote).await;
                }
                Err(e) => {
                    tracing::debug!("来自 {from} 的转发连接失败：{e:#}");
                    *error.lock().unwrap() = Some(format!("{e:#}"));
                }
            }
        });
    }
}
