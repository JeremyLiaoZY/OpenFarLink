//! 经介绍连入 NAT 之后的转发者（设计文档 6.12）。
//!
//! 只按 IP 过滤、端口映射稳定的设备，经它驻留的可达节点 X 介绍后可以为陌生人转发：
//! 它请 X 收录自己并注明“经 X 介绍”；其他设备要连它时先请 X 通知它，它向对方的 IP 发一个包，
//! 自己的 NAT 便放行该 IP，对方随后即可连入，即使对方在对称 NAT 之后、端口无法预测。

use std::{
    collections::HashSet,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, bail};
use ofl_discovery::NodeInfo;
use ofl_identity::{NodeRef, PublicKey, random};
use ofl_proto::probe::{Kind, Probe};

use crate::{Inner, announce::Class, homes::GUEST_KEEP, network::now_unix};

/// 连接介绍人的等待时间。
const CONNECT_INTRODUCER: Duration = Duration::from_secs(5);
/// 介绍人回复后，等被介绍的节点发出放行包再连接。
const SETTLE: Duration = Duration::from_millis(300);
/// 每分钟最多应几次介绍。
const MAX_KNOCKS: usize = 60;
const KNOCK_WINDOW: Duration = Duration::from_secs(60);
/// 从转发方案中得知的介绍人，最多记住这么多。
const MAX_INTRODUCERS: usize = 256;

impl Inner {
    /// 节点的介绍人：先查转发方案中得知的，再查名单。没有表示可以直接连接。
    pub(crate) fn introducer(&self, id: &PublicKey) -> Option<NodeRef> {
        let learned = self.introducers.lock().unwrap().get(id).cloned();
        learned.or_else(|| self.directory.lock().unwrap().introducer(id))
    }

    /// 记住对方转发方案中的介绍人。
    pub(crate) fn learn_introducer(&self, id: PublicKey, via: NodeRef) {
        let mut map = self.introducers.lock().unwrap();
        if map.len() >= MAX_INTRODUCERS {
            map.clear();
        }
        map.insert(id, via);
    }

    /// 请介绍人通知 `node`，以便本机连入。
    pub(crate) async fn knock(self: &Arc<Self>, via: &NodeRef, node: PublicKey) -> anyhow::Result<()> {
        let id = via.key().context("介绍人 ID 无效")?;
        let helper = match self.helper(&id) {
            Some(h) => h,
            None => self.guest(via, CONNECT_INTRODUCER).await.context("无法连接介绍人")?,
        };
        if !helper.knock(node).await {
            bail!("介绍人无法通知该节点");
        }
        tokio::time::sleep(SETTLE).await;
        Ok(())
    }

    /// 介绍人通知：`addr` 处的设备要连入。向它的 IP 发一个包，使本机的 NAT 放行该 IP。
    pub(crate) fn on_knock(&self, addr: &str) {
        let Ok(addr) = addr.parse::<SocketAddr>() else { return };
        let willing = self.reach.lock().unwrap().class == Class::Introducible
            && self.serving_strangers()
            && self.settings.borrow().relay_strangers;
        if !willing || !self.take_knock() {
            return;
        }
        let Some(sock) = self.main_socket(addr.is_ipv6()) else { return };
        // 对方无法解开，收到后直接丢弃
        let probe = Probe { kind: Kind::Observe, session: random(), txn: 0, addr: None };
        let _ = self.transport.mux.send_probe(sock, addr, &probe.encode(&random()));
    }

    fn take_knock(&self) -> bool {
        let mut list = self.knocks.lock().unwrap();
        while list.front().is_some_and(|t: &Instant| t.elapsed() >= KNOCK_WINDOW) {
            list.pop_front();
        }
        if list.len() >= MAX_KNOCKS {
            return false;
        }
        list.push_back(Instant::now());
        true
    }

    /// 需要转发时，保持与一个经介绍的转发者的临时连接，连上后与其他节点一起按延迟参与选择。
    /// 不等待连接完成，避免拖慢本次连接。
    pub(crate) fn keep_introduced_relay(&self) {
        let me = self.node_id();
        let keep = Instant::now() + GUEST_KEEP;
        let connected = self
            .helpers()
            .into_iter()
            .find(|h| !h.is_member() && h.relay && self.introducer(&h.id).is_some());
        let mut guests = self.guests.lock().unwrap();
        if let Some(h) = connected {
            if let Some(g) = guests.get_mut(&h.id) {
                g.1 = keep;
            }
            return;
        }
        // 已在连接中
        if guests.keys().any(|id| self.introducer(id).is_some()) {
            return;
        }
        let candidates = self.directory.lock().unwrap().introduced();
        let pick =
            candidates.into_iter().find(|n| n.key().is_some_and(|id| id != me && !self.relay_failed(&id)));
        if let Some(node) = pick {
            guests.insert(node.key().expect("已检查"), (node, keep));
            drop(guests);
            self.directory_changed.notify_one();
        }
    }

    /// 请一个可达节点收录本机为经它介绍的转发者。返回是否收录。
    pub(crate) async fn publish_introduced(&self) -> bool {
        let me = self.node_id();
        let guests: HashSet<_> = self.guests.lock().unwrap().keys().copied().collect();
        // 驻留节点会一直连着，介绍人须如此；按 ID 排序，使选择保持稳定
        let mut nodes: Vec<_> = self
            .helpers()
            .into_iter()
            .filter(|h| h.id != me && !guests.contains(&h.id) && self.introducer(&h.id).is_none())
            .filter_map(|h| Some((h.clone(), h.node.clone()?)))
            .filter(|(_, n)| n.password.is_empty())
            .collect();
        nodes.sort_by_key(|(h, _)| *h.id.as_bytes());
        for (h, node) in nodes {
            let mut info = NodeInfo::new(me, &self.public_addresses(), now_unix());
            info.via = Some(NodeRef::new(h.id, node.addrs.clone(), String::new()));
            let signed = info.sign(&self.config.node);
            if h.announce(signed, true, false).await.is_some_and(|m| m.reachable && !m.skipped) {
                tracing::info!("节点 {:?} 已收录本机为经它介绍的转发者", h.id);
                return true;
            }
        }
        false
    }
}
