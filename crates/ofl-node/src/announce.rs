//! 确认本机能否从公网到达，并在条件满足时成为公共节点（设计文档 6.1、6.2）。

use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use ofl_discovery::NodeInfo;
use ofl_identity::NodeRef;
use ofl_nat::is_public;

use crate::{Inner, helper::Helper, network::now_unix};

/// 定期复查和更新公开信息的间隔。
const INTERVAL: Duration = Duration::from_secs(1800);
/// 没有得到任何检查结果时的重试间隔。
const RETRY: Duration = Duration::from_secs(120);

impl Inner {
    /// 是否愿意作为公共节点。
    pub(crate) fn serving_strangers(&self) -> bool {
        let s = self.settings.borrow();
        s.assist_strangers && s.assist_notified && self.paused.lock().unwrap().is_none()
    }

    /// 本机可能的公网地址，端口映射优先。
    pub fn public_addresses(&self) -> Vec<SocketAddr> {
        let me = self.node_id();
        let observed = self.helpers().into_iter().filter(|h| h.id != me);
        let observed = observed.flat_map(|h| h.observed.lock().unwrap().clone()).map(|o| o.seen);
        let mut out = Vec::new();
        for a in self.mapped.borrow().iter().copied().chain(observed) {
            let a = SocketAddr::new(a.ip().to_canonical(), a.port());
            if (is_public(a.ip()) || self.config.allow_private) && !out.contains(&a) {
                out.push(a);
            }
        }
        out
    }

    /// 能从外部检查本机的节点。同网络设备可能与本机在同一局域网，结果没有参考价值。
    fn checkers(&self) -> Vec<Arc<Helper>> {
        let me = self.node_id();
        self.helpers().into_iter().filter(|h| !h.is_member() && h.id != me).collect()
    }

    /// 请一个节点检查。返回是否得到了结果，以及结果。
    async fn check_reachable(&self) -> Option<bool> {
        let addrs = self.public_addresses();
        let info = NodeInfo::new(self.node_id(), &addrs, now_unix()).sign(&self.config.node);
        let mut result = None;
        for h in self.checkers() {
            match h.announce(info.clone(), false).await {
                Some(true) => return Some(true),
                Some(false) => result = Some(false),
                None => {}
            }
        }
        result
    }

    async fn publish(&self) {
        let addrs = self.public_addresses();
        let info = NodeInfo::new(self.node_id(), &addrs, now_unix()).sign(&self.config.node);
        for h in self.checkers() {
            if h.announce(info.clone(), true).await == Some(true) {
                tracing::debug!("节点 {:?} 已收录本机", h.id);
            }
        }
    }
}

pub async fn run(inner: Arc<Inner>) {
    let started = Instant::now();
    let mut helpers = inner.helpers_changed.subscribe();
    let mut env = inner.env.subscribe();
    let mut settings = inner.settings.subscribe();
    let mut mapped = inner.mapped.subscribe();
    loop {
        // 等连接和观测结果稳定
        tokio::time::sleep(inner.config.settle).await;
        helpers.borrow_and_update();
        env.borrow_and_update();
        settings.borrow_and_update();
        mapped.borrow_and_update();
        let result = inner.check_reachable().await;
        if result.is_some() {
            let changed = inner.reachable.send_replace(result) != result;
            if changed {
                let text = if result == Some(true) { "可以" } else { "不可以" };
                tracing::info!("本机{text}从公网访问");
            }
        }
        // 稳定运行一段时间后才公开，避免频繁上下线的设备进入名单
        let left = inner.config.publish_after.saturating_sub(started.elapsed());
        let willing = result == Some(true) && inner.serving_strangers();
        if willing && left.is_zero() {
            inner.publish().await;
        }
        let wait = match result {
            None => RETRY,
            Some(true) if willing && !left.is_zero() => left,
            _ => INTERVAL,
        };
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            _ = helpers.changed() => {}
            _ = env.changed() => {}
            _ = settings.changed() => {}
            _ = mapped.changed() => {}
        }
    }
}

/// 种子节点可以使用域名，定期解析后加入名单。
pub async fn resolve_seeds(inner: Arc<Inner>) {
    let mut settings = inner.settings.subscribe();
    loop {
        let seeds = settings.borrow_and_update().seed_refs(inner.config.builtin_seeds);
        for seed in seeds {
            let mut addrs = Vec::new();
            for a in &seed.addrs {
                match a.parse::<SocketAddr>() {
                    Ok(a) => addrs.push(a.to_string()),
                    Err(_) => match tokio::net::lookup_host(a).await {
                        Ok(list) => addrs.extend(list.take(4).map(|a| a.to_string())),
                        Err(e) => tracing::debug!("无法解析种子节点 {a}：{e}"),
                    },
                }
            }
            // 主备域名通常指向同一地址
            addrs.sort();
            addrs.dedup();
            if !addrs.is_empty() {
                inner.directory.lock().unwrap().add_seed(&NodeRef { addrs, ..seed });
                inner.directory_changed.notify_one();
            }
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(3600)) => {}
            _ = settings.changed() => {}
        }
    }
}
