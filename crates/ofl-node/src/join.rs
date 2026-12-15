//! 加入网络：投递申请、等待批准；以及管理员一侧接收申请、回复结果（设计文档 5.2、5.3）。

use std::{collections::HashSet, sync::Arc, time::Duration};

use anyhow::{Context, bail};
use ofl_identity::{
    BoxPublic, InviteLink, JoinResponse, PublicKey, Standing,
    invite::{open_request, request_mailbox, response_mailbox, seal_request},
    state::clean_name,
};
use serde::{Deserialize, Serialize};

use crate::{Inner, network::now_unix};

const RESEND: Duration = Duration::from_secs(60);
/// 邀请过期后，已提交的申请仍可能获批，继续等待的时间。
const KEEP_WAITING: u64 = 7 * 86_400;

#[derive(Debug, Clone, PartialEq)]
pub enum JoinState {
    Waiting,
    Failed(String),
}

/// 进行中的加入申请。
#[derive(Debug, Clone)]
pub struct Join {
    pub link: InviteLink,
    raw: String,
    name: String,
    /// 分别加密给每位管理员的申请。重发时内容不变，信箱据此去重。
    mails: Vec<Vec<u8>>,
    pub state: JoinState,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SavedJoin {
    link: String,
    name: String,
}

impl Join {
    fn new(inner: &Inner, raw: String, link: InviteLink, name: String) -> Self {
        let secret = inner.networks.secret();
        let claim = link.claim(inner.networks.me(), secret.public(), &name, now_unix());
        let mails = link.admins.iter().filter_map(|a| seal_request(&link, a, &claim)).collect();
        Self { link, raw, name, mails, state: JoinState::Waiting }
    }
}

impl Inner {
    pub fn restore_joins(&self, saved: Vec<SavedJoin>) {
        let mut joins = self.joins.lock().unwrap();
        for s in saved {
            if let Ok(link) = InviteLink::decode(&s.link)
                && now_unix() < link.expires + KEEP_WAITING
            {
                joins.push(Join::new(self, s.link, link, s.name));
            }
        }
    }

    fn save_joins(&self) {
        let Some(store) = &self.store else { return };
        let joins = self.joins.lock().unwrap();
        let waiting = joins.iter().filter(|j| j.state == JoinState::Waiting);
        let saved: Vec<_> =
            waiting.map(|j| SavedJoin { link: j.raw.clone(), name: j.name.clone() }).collect();
        if let Err(e) = store.write("joins.json", &saved) {
            tracing::error!("{e:#}");
        }
    }

    /// 使用邀请加入。返回网络 ID，以及是否已经加入（否则等待批准）。
    pub fn join(&self, raw: &str, name: &str) -> anyhow::Result<(PublicKey, bool)> {
        let link = InviteLink::decode(raw)?;
        let (me, now) = (self.networks.me(), now_unix());
        if now > link.expires + 600 {
            bail!("邀请已过期，请让对方重新生成。如果邀请刚刚生成，请检查系统时间");
        }
        let network = link.network;
        match self.networks.with(&network, |n| n.view.standing(&me)) {
            Some(Standing::Member) => bail!("本机已在该网络中"),
            Some(Standing::Revoked) => bail!("本机已被移出该网络，需更换设备密钥才能重新加入"),
            _ => {}
        }
        let name = clean_name(name);
        if let Some(p) = &link.preauthorized {
            let mut records = p.records.clone();
            records.push(link.claim(me, self.networks.secret().public(), &name, now));
            self.networks.adopt(network, &records, vec![p.discovery_key])?;
            return Ok((network, true));
        }
        if link.admins.is_empty() || link.nodes.is_empty() {
            bail!("邀请中没有可用的节点，无法提交申请。请让管理员先添加节点，再重新生成邀请");
        }
        let join = Join::new(self, raw.trim().to_string(), link, name);
        {
            let mut joins = self.joins.lock().unwrap();
            joins.retain(|j| j.link.network != network);
            joins.push(join);
        }
        self.save_joins();
        self.directory_changed.notify_one();
        self.joins_changed.notify_one();
        self.refresh_helpers();
        Ok((network, false))
    }

    pub fn cancel_join(&self, network: &PublicKey) -> anyhow::Result<()> {
        let mut joins = self.joins.lock().unwrap();
        let before = joins.len();
        joins.retain(|j| j.link.network != *network);
        if joins.len() == before {
            bail!("没有进行中的申请");
        }
        drop(joins);
        self.save_joins();
        Ok(())
    }

    /// 本机需要留意的信箱。
    pub fn mailboxes(&self) -> HashSet<[u8; 32]> {
        let (me, now) = (self.networks.me(), now_unix());
        let mut out: HashSet<_> = self
            .joins
            .lock()
            .unwrap()
            .iter()
            .filter(|j| j.state == JoinState::Waiting)
            .map(|j| response_mailbox(&j.link.network, &j.link.secret.public(), &me))
            .collect();
        out.extend(self.pair_mailbox());
        for boxes in self.networks.each(|id, n| {
            let open = n.view.invites.values().filter(|i| !i.grant.preauthorized);
            let open = open.filter(|i| n.view.admins.contains(&me) && now < i.grant.expires + 3600);
            open.map(|i| request_mailbox(id, &i.id)).collect::<Vec<_>>()
        }) {
            out.extend(boxes);
        }
        out
    }

    pub fn on_mail(self: &Arc<Self>, address: [u8; 32], data: &[u8]) {
        if self.pair_mailbox() == Some(address) {
            self.on_pair_message(data);
            return;
        }
        let me = self.networks.me();
        let join = self.joins.lock().unwrap().iter().find_map(|j| {
            let invite = j.link.secret.public();
            let mine = response_mailbox(&j.link.network, &invite, &me) == address;
            mine.then_some((j.link.network, invite))
        });
        if let Some((network, invite)) = join {
            if let Some(r) = JoinResponse::open(self.networks.secret(), &network, &invite, data) {
                self.on_response(network, r);
            }
            return;
        }
        let found = self.networks.each(|id, n| {
            let invite = n.view.invites.keys().find(|i| request_mailbox(id, i) == address)?;
            Some((*id, *invite))
        });
        let Some((network, invite)) = found.into_iter().flatten().next() else { return };
        let Some((claim, _)) = open_request(self.networks.secret(), &network, &invite, data) else { return };
        let (Some(device), Some(box_key)) =
            (PublicKey::from_slice(&claim.device), BoxPublic::from_slice(&claim.box_key))
        else {
            return;
        };
        let standing = self.networks.with(&network, |n| n.view.standing(&device));
        if standing == Some(Standing::Member) {
            // 上次的答复没有送达
            let _ = self.respond(&network, &invite, &device, &box_key, true);
        } else if self.networks.is_denied(&network, &device) {
            let _ = self.respond(&network, &invite, &device, &box_key, false);
        } else if self.networks.add_request(&network, invite, &claim) {
            tracing::info!("设备“{}”申请加入网络，指纹 {}", clean_name(&claim.name), device.fingerprint());
        }
    }

    fn on_response(&self, network: PublicKey, r: JoinResponse) {
        let result = match r.approved {
            true => self.networks.adopt(network, &r.records, Vec::new()),
            false => Err(anyhow::anyhow!("管理员拒绝了申请")),
        };
        let mut joins = self.joins.lock().unwrap();
        match result {
            Ok(()) => {
                joins.retain(|j| j.link.network != network);
                tracing::info!("已加入网络 {network:?}");
            }
            Err(e) => {
                tracing::warn!("加入网络 {network:?} 失败：{e:#}");
                if let Some(j) = joins.iter_mut().find(|j| j.link.network == network) {
                    j.state = JoinState::Failed(format!("{e:#}"));
                }
            }
        }
        drop(joins);
        self.save_joins();
    }

    /// 把审批结果放入对方的信箱。对方没有收到时会重新投递申请，本机据此重发。
    pub fn respond(
        &self,
        network: &PublicKey,
        invite: &PublicKey,
        device: &PublicKey,
        box_key: &BoxPublic,
        approved: bool,
    ) -> anyhow::Result<()> {
        let me = self.networks.me();
        // 内容超过信箱上限时，减少附带的管理员
        let mail = (0..crate::network::CONTACT_ADMINS).rev().find_map(|extra| {
            let records = self.networks.with(network, |n| match approved {
                true => {
                    let admins: Vec<_> =
                        n.admin_contacts(&me).iter().take(extra + 1).map(|m| m.device).collect();
                    n.view.starter(&n.set, device, &admins)
                }
                false => Vec::new(),
            })?;
            JoinResponse { approved, records }.seal(network, invite, box_key)
        });
        let mail = mail.context("答复过大，无法放入信箱")?;
        let address = response_mailbox(network, invite, device);
        for h in self.helpers() {
            h.put_mail(&address, mail.clone());
        }
        Ok(())
    }
}

/// 定期投递申请，直到得到答复。
pub async fn run(inner: Arc<Inner>) {
    let mut helpers = inner.helpers_changed.subscribe();
    loop {
        helpers.borrow_and_update();
        let now = now_unix();
        let mut expired = false;
        for j in inner.joins.lock().unwrap().iter_mut().filter(|j| j.state == JoinState::Waiting) {
            if now > j.link.expires + KEEP_WAITING {
                j.state = JoinState::Failed("长时间没有得到批准".into());
                expired = true;
                continue;
            }
            let address = request_mailbox(&j.link.network, &j.link.secret.public());
            for h in inner.helpers() {
                let listed = j.link.nodes.iter().any(|n| n.key() == Some(h.id));
                if listed {
                    j.mails.iter().for_each(|m| {
                        h.put_mail(&address, m.clone());
                    });
                }
            }
        }
        if expired {
            inner.save_joins();
        }
        tokio::select! {
            _ = tokio::time::sleep(RESEND) => {}
            _ = helpers.changed() => {}
            _ = inner.joins_changed.notified() => {}
        }
    }
}
