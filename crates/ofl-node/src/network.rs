//! 本机加入的网络：记录、推导出的状态，以及管理操作（设计文档第 4、5 节）。

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    net::{IpAddr, Ipv4Addr},
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, bail};
use ofl_identity::{
    AdminContact, BoxPublic, BoxSecret, DiscoveryKey, InviteLink, Member, MemberKind, NodeRef, Preauthorized,
    PublicKey, RecordId, RecordSet, SecretKey, SignedRecord, Standing, Subnet, View,
    record::{
        AdminGrant, AdminRevoke, Entry, Genesis, InviteClaim, InviteGrant, InviteRevoke, Kind, MemberRevoke,
        Policy, Presence, RelayMode,
    },
    state::clean_name,
};
use tokio::sync::watch;

use crate::store::{Saved, Store};

const HOUR: u64 = 3600;
/// 普通邀请和预授权邀请的默认有效期。
pub const INVITE_VALID: u64 = 24 * HOUR;
pub const PREAUTHORIZED_VALID: u64 = HOUR;
/// 新成员起步时附带的管理员数量。
pub const CONTACT_ADMINS: usize = 3;
/// 待批准申请的上限。
const MAX_REQUESTS: usize = 64;

pub fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// 等待管理员批准的申请。
#[derive(Debug, Clone, PartialEq)]
pub struct JoinRequest {
    pub network: PublicKey,
    pub invite: PublicKey,
    pub device: PublicKey,
    /// 由对方自填，不能单独作为依据。
    pub name: String,
    pub box_key: BoxPublic,
    pub received: u64,
}

#[derive(Debug, Clone, Default)]
pub struct InviteOptions {
    pub preauthorized: bool,
    /// 有效期，单位为秒。0 表示默认值。
    pub valid: u64,
    pub name: String,
    pub owner: String,
    pub ipv4: Option<Ipv4Addr>,
}

/// 管理员修改成员证书的内容，`None` 表示不变。
#[derive(Debug, Clone, Default)]
pub struct MemberChange {
    pub name: Option<String>,
    pub owner: Option<String>,
    pub ipv4: Option<Ipv4Addr>,
    /// 批准发布的网段，替换原有的全部网段。
    pub subnets: Option<Vec<ofl_identity::Subnet>>,
}

/// 每台设备可发布的网段数量上限。
const MAX_SUBNETS: usize = 16;
/// 证明成员身份最多需要的记录数，正常为 2 到 4 条。
const MAX_CREDENTIAL: usize = 8;
/// 同一邀请已有这么多份申请后，不再接受陌生人的申请。
const MAX_STRANGER_CLAIMS: usize = 8;

#[derive(Clone)]
pub struct Net {
    pub set: RecordSet,
    pub view: Arc<View>,
    /// 虚拟地址到设备。
    pub routes: Arc<HashMap<IpAddr, PublicKey>>,
    /// 由新到旧的寻址密钥。
    pub keys: Vec<DiscoveryKey>,
    /// 预授权邀请附带的寻址密钥，取得正式发放的密钥后清除。
    extra_keys: Vec<DiscoveryKey>,
    root: Option<SecretKey>,
    requests: BTreeMap<PublicKey, JoinRequest>,
    denied: BTreeSet<PublicKey>,
    dirty: bool,
}

impl Net {
    fn new(set: RecordSet, extra_keys: Vec<DiscoveryKey>, root: Option<SecretKey>) -> Self {
        Self {
            set,
            view: Arc::default(),
            routes: Arc::default(),
            keys: Vec::new(),
            extra_keys,
            root,
            requests: BTreeMap::new(),
            denied: BTreeSet::new(),
            dirty: true,
        }
    }

    fn refresh(&mut self, me: &PublicKey, secret: &BoxSecret, now: u64) {
        let view = View::compute(&self.set, now);
        self.keys = view.discovery_keys(me, secret);
        if self.keys.is_empty() {
            self.keys = self.extra_keys.clone();
        } else {
            self.extra_keys.clear();
        }
        let mut routes = HashMap::new();
        for m in view.members.values() {
            routes.insert(m.ipv6.into(), m.device);
            routes.extend(m.ipv4.map(|ip| (ip.into(), m.device)));
        }
        self.requests.retain(|d, r| {
            view.members.get(d).is_none_or(|m| m.kind == MemberKind::Provisional)
                && view.invites.get(&r.invite).is_some_and(|i| now < i.grant.expires + HOUR)
        });
        (self.view, self.routes) = (Arc::new(view), Arc::new(routes));
    }

    pub fn root(&self) -> Option<&SecretKey> {
        self.root.as_ref()
    }

    pub fn requests(&self) -> impl Iterator<Item = &JoinRequest> {
        self.requests.values()
    }

    /// 几位管理员，`first` 优先。
    pub fn admin_contacts(&self, first: &PublicKey) -> Vec<&Member> {
        let mut admins: Vec<_> = self.view.members.values().filter(|m| m.admin).collect();
        admins.sort_by_key(|m| m.device != *first);
        admins.truncate(CONTACT_ADMINS);
        admins
    }
}

pub struct Networks {
    me: SecretKey,
    secret: BoxSecret,
    map: Mutex<BTreeMap<PublicKey, Net>>,
    /// 任一网络的状态变化后加一。
    pub changed: watch::Sender<u64>,
    store: Option<Store>,
}

/// 管理操作的结果：需要告知其他成员的新记录。
pub type Issued = Vec<SignedRecord>;

impl Networks {
    pub fn new(me: SecretKey, store: Option<Store>, saved: Vec<Saved>) -> Self {
        let secret = BoxSecret::derive(&me);
        let now = now_unix();
        let mut map = BTreeMap::new();
        for s in saved {
            let mut set = RecordSet::new(s.id);
            let (_, rejected) = set.insert_all(&s.records);
            if rejected > 0 {
                tracing::warn!("网络 {:?} 有 {rejected} 条记录无效，已忽略", s.id);
            }
            let mut net = Net::new(set, s.keys, s.root);
            net.refresh(&me.public(), &secret, now);
            net.dirty = false;
            map.insert(s.id, net);
        }
        Self { me, secret, map: Mutex::new(map), changed: watch::Sender::new(0), store }
    }

    pub fn me(&self) -> PublicKey {
        self.me.public()
    }

    pub fn secret(&self) -> &BoxSecret {
        &self.secret
    }

    fn bump(&self) {
        self.changed.send_modify(|n| *n += 1);
    }

    pub fn ids(&self) -> Vec<PublicKey> {
        self.map.lock().unwrap().keys().copied().collect()
    }

    pub fn with<T>(&self, id: &PublicKey, f: impl FnOnce(&Net) -> T) -> Option<T> {
        self.map.lock().unwrap().get(id).map(f)
    }

    pub fn each<T>(&self, mut f: impl FnMut(&PublicKey, &Net) -> T) -> Vec<T> {
        self.map.lock().unwrap().iter().map(|(id, n)| f(id, n)).collect()
    }

    pub fn view(&self, id: &PublicKey) -> Option<Arc<View>> {
        self.with(id, |n| n.view.clone())
    }

    /// 修改一个网络，随后重新推导状态并通知。
    ///
    /// 先改副本，成功后才替换。`f` 返回错误时状态不变，也不发出通知，
    /// 否则会反复唤醒管理员的日常维护，失败时空转。
    fn modify<T>(
        &self,
        id: &PublicKey,
        f: impl FnOnce(&mut Net, &SecretKey) -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
        let mut map = self.map.lock().unwrap();
        let current = map.get_mut(id).context("本机没有加入该网络")?;
        let mut net = current.clone();
        let result = f(&mut net, &self.me)?;
        net.refresh(&self.me(), &self.secret, now_unix());
        net.dirty = true;
        *current = net;
        drop(map);
        self.bump();
        Ok(result)
    }

    /// 时间流逝会改变状态，例如证书过期。
    pub fn refresh(&self) {
        let now = now_unix();
        let mut changed = false;
        for net in self.map.lock().unwrap().values_mut() {
            let before = net.view.clone();
            net.refresh(&self.me(), &self.secret, now);
            changed |= before.members != net.view.members || before.expired != net.view.expired;
        }
        if changed {
            self.bump();
        }
    }

    /// 写入有变化的网络。
    pub fn save(&self) {
        let Some(store) = &self.store else { return };
        for (id, net) in self.map.lock().unwrap().iter_mut().filter(|(_, n)| n.dirty) {
            let records = net.set.iter().map(|(_, e)| e.raw.clone()).collect();
            match store.save_network(id, records, &net.extra_keys, net.root.as_ref()) {
                Ok(()) => net.dirty = false,
                Err(e) => tracing::error!("保存网络 {id:?} 失败：{e:#}"),
            }
        }
    }

    /// 加入他人传来的记录，返回新增的部分。
    pub fn ingest(&self, id: &PublicKey, records: &[SignedRecord]) -> Issued {
        let mut map = self.map.lock().unwrap();
        let Some(net) = map.get_mut(id) else { return Vec::new() };
        // 多数情况下没有新内容，先筛掉
        if records.iter().all(|r| net.set.contains(&r.id())) {
            return Vec::new();
        }
        let (added, _) = net.set.insert_all(records);
        if !added.is_empty() {
            net.refresh(&self.me(), &self.secret, now_unix());
            net.dirty = true;
            drop(map);
            self.bump();
        }
        added
    }

    /// 检查对方用来证明成员身份的记录。对方此时还是陌生人，因此只有证明了身份才保存这些记录。
    ///
    /// 例外是对方自己用有效邀请提出的申请：重复使用同一邀请时须让管理员看到。每个邀请的数量有限。
    pub fn check_credential(
        &self,
        id: &PublicKey,
        peer: &PublicKey,
        records: &[SignedRecord],
    ) -> Option<Checked> {
        let mut map = self.map.lock().unwrap();
        let net = map.get_mut(id)?;
        let mut added = Vec::new();
        // 在线信息会顶替旧的一份，加入后无法撤回，也不能证明身份
        let presence = |r: &SignedRecord| r.verify(id).is_ok_and(|e| matches!(e.kind, Kind::Presence(_)));
        if records.len() <= MAX_CREDENTIAL && !records.iter().any(presence) {
            (added, _) = net.set.insert_all(records);
        }
        if added.is_empty() {
            let removal_proof = net.view.removal_proof(&net.set, peer);
            return Some(Checked { standing: net.view.standing(peer), added, removal_proof });
        }
        let now = now_unix();
        let view = View::compute(&net.set, now);
        let standing = view.standing(peer);
        let removal_proof = view.removal_proof(&net.set, peer);
        if standing != Standing::Member {
            let (known, set) = (&net.view, &mut net.set);
            added.retain(|r| {
                let keep = may_claim(known, set, peer, &r.id(), now);
                if !keep {
                    set.retract(&r.id());
                }
                keep
            });
        }
        if !added.is_empty() {
            net.refresh(&self.me(), &self.secret, now);
            net.dirty = true;
            drop(map);
            self.bump();
        }
        Some(Checked { standing, added, removal_proof })
    }

    /// 对方是成员的共同网络。本机证书过期或暂停时仍计入，以便联系管理员取得新证书。
    pub fn common(&self, peer: &PublicKey) -> Vec<PublicKey> {
        let me = self.me();
        let both = |n: &Net| n.view.members.contains_key(peer) && may_connect(n, &me);
        self.map.lock().unwrap().iter().filter(|(_, n)| both(n)).map(|(id, _)| *id).collect()
    }

    /// 所有网络中的其他成员。本机已被移除的网络不计入。
    pub fn peers(&self) -> HashSet<PublicKey> {
        let me = self.me();
        let lists = self.each(|_, n| match may_connect(n, &me) {
            true => n.view.members.keys().copied().filter(|d| *d != me).collect(),
            false => Vec::new(),
        });
        lists.into_iter().flatten().collect()
    }

    pub fn member(&self, device: &PublicKey) -> Option<Member> {
        self.map.lock().unwrap().values().find_map(|n| n.view.members.get(device).cloned())
    }

    /// 双方共同网络中最严格的转发限制。
    pub fn relay_mode(&self, peer: &PublicKey) -> RelayMode {
        let common = self.common(peer);
        let modes = self.each(|id, n| match common.contains(id) {
            true => RelayMode::try_from(n.view.policy.relay).unwrap_or(RelayMode::None),
            false => RelayMode::Any,
        });
        modes.into_iter().fold(RelayMode::Any, RelayMode::stricter)
    }

    /// 创建网络并任命本机为首个管理员。
    pub fn create(&self, name: &str, device: &str, range: (Ipv4Addr, u8)) -> anyhow::Result<PublicKey> {
        let (name, now) = (clean_name(name), now_unix());
        if name.is_empty() {
            bail!("请填写网络名称");
        }
        let (base, prefix) = range;
        if !(8..=29).contains(&prefix) {
            bail!("网段的前缀长度应为 8 到 29");
        }
        let base = u32::from(base) & (u32::MAX << (32 - prefix));
        let root = SecretKey::generate();
        let id = root.public();
        let mut set = RecordSet::new(id);
        set.issue(&root, Kind::Genesis(Genesis { name, ipv4: base, prefix: prefix.into(), created: now }))?;
        let grant = AdminGrant { device: self.me().as_bytes().to_vec(), created: now };
        set.issue(&root, Kind::AdminGrant(grant))?;
        let name = clean_name(device);
        let cert = View::compute(&set, now).new_cert(self.me(), self.secret.public(), name, now, None);
        set.issue(&self.me, Kind::MemberCert(cert))?;
        let keys = View::compute(&set, now).rotate_key(now);
        set.issue(&self.me, Kind::DiscoveryKeys(keys))?;
        let mut net = Net::new(set, Vec::new(), Some(root));
        net.refresh(&self.me(), &self.secret, now);
        self.map.lock().unwrap().insert(id, net);
        self.save();
        self.bump();
        Ok(id)
    }

    /// 凭邀请获得的记录加入网络。记录不足以证明本机是成员时返回错误。
    pub fn adopt(
        &self,
        id: PublicKey,
        records: &[SignedRecord],
        keys: Vec<DiscoveryKey>,
    ) -> anyhow::Result<()> {
        let mut map = self.map.lock().unwrap();
        // 已在网络中时保留原有的内容：已知的记录中可能有吊销，网络密钥可能还没有备份
        let mut net = map.get(&id).cloned().unwrap_or_else(|| Net::new(RecordSet::new(id), Vec::new(), None));
        net.set.insert_all(records);
        if !keys.is_empty() {
            net.extra_keys = keys;
        }
        net.refresh(&self.me(), &self.secret, now_unix());
        match net.view.standing(&self.me()) {
            Standing::Member => {}
            Standing::Revoked => bail!("本机已被移出该网络，需更换设备密钥才能重新加入"),
            Standing::Expired => bail!("凭证已过期，请检查系统时间"),
            s => bail!("记录不能证明本机的成员身份（{s:?}）"),
        }
        net.dirty = true;
        map.insert(id, net);
        drop(map);
        self.save();
        self.bump();
        Ok(())
    }

    pub fn leave(&self, id: &PublicKey) -> anyhow::Result<()> {
        self.map.lock().unwrap().remove(id).context("本机没有加入该网络")?;
        self.bump();
        self.store.as_ref().map_or(Ok(()), |s| s.remove_network(id))
    }

    /// 用户确认已保存恢复短语后，删除网络密钥。文件未能删除时返回错误，密钥仍视为存在。
    pub fn forget_root(&self, id: &PublicKey) -> anyhow::Result<()> {
        let mut map = self.map.lock().unwrap();
        let net = map.get_mut(id).context("本机没有加入该网络")?;
        if net.root.is_none() {
            bail!("网络密钥已从本机删除");
        }
        if let Some(store) = &self.store {
            store.remove_root(id)?;
        }
        net.root = None;
        drop(map);
        self.bump();
        Ok(())
    }

    /// 签发邀请。`nodes` 为受邀设备投递申请的节点。
    pub fn invite(
        &self,
        id: &PublicKey,
        o: InviteOptions,
        nodes: Vec<NodeRef>,
    ) -> anyhow::Result<(String, Issued)> {
        self.modify(id, |n, me| {
            require_admin(n, me)?;
            let now = now_unix();
            if let Some(ip) = o.ipv4
                && (n.view.member_at(ip.into()).is_some() || !in_range(&n.view, ip))
            {
                bail!("{ip} 已被占用，或不在网络的网段内");
            }
            let default = if o.preauthorized { PREAUTHORIZED_VALID } else { INVITE_VALID };
            let ip = match o.preauthorized {
                // 预授权没有审批环节，地址须提前确定
                true => o.ipv4.or_else(|| n.view.free_ipv4()),
                false => o.ipv4,
            };
            let secret = SecretKey::generate();
            let expires = now + if o.valid == 0 { default } else { o.valid };
            let grant = InviteGrant {
                invite: secret.public().as_bytes().to_vec(),
                preauthorized: o.preauthorized,
                created: now,
                expires,
                name: clean_name(&o.name),
                owner: clean_name(&o.owner),
                ipv4: ip.map_or(0, u32::from),
                nodes: nodes.clone(),
            };
            let issued = vec![n.set.issue(me, Kind::InviteGrant(grant))?];
            n.refresh(&me.public(), &self.secret, now);
            let admins = n.admin_contacts(&me.public());
            let preauthorized = match o.preauthorized {
                false => None,
                true => {
                    let mut records = Vec::new();
                    for a in &admins {
                        records.extend(n.view.credential(&n.set, &a.device));
                    }
                    records.extend(n.view.policy_records(&n.set));
                    records.extend(issued.iter().cloned());
                    let mut seen = HashSet::new();
                    records.retain(|r| seen.insert(r.id()));
                    let discovery_key = *n.keys.first().context("本机没有寻址密钥")?;
                    Some(Preauthorized { discovery_key, records })
                }
            };
            let contacts = admins.iter().map(|m| AdminContact { device: m.device, box_key: m.box_key });
            let link = InviteLink {
                network: *id,
                secret,
                name: n.view.genesis.as_ref().map(|g| g.name.clone()).unwrap_or_default(),
                expires,
                admins: contacts.collect(),
                nodes,
                preauthorized,
            };
            Ok((link.encode(), issued))
        })
    }

    pub fn revoke_invite(&self, id: &PublicKey, invite: &PublicKey) -> anyhow::Result<Issued> {
        self.modify(id, |n, me| {
            require_admin(n, me)?;
            if !n.view.invites.contains_key(invite) {
                bail!("没有这个邀请");
            }
            let revoke = InviteRevoke { invite: invite.as_bytes().to_vec() };
            Ok(vec![n.set.issue(me, Kind::InviteRevoke(revoke))?])
        })
    }

    /// 记录一份申请。返回是否为新的申请。
    pub fn add_request(&self, id: &PublicKey, invite: PublicKey, claim: &InviteClaim) -> bool {
        let mut map = self.map.lock().unwrap();
        let Some(net) = map.get_mut(id) else { return false };
        let (Some(device), Some(box_key)) =
            (PublicKey::from_slice(&claim.device), BoxPublic::from_slice(&claim.box_key))
        else {
            return false;
        };
        let known = net.requests.contains_key(&device) || net.denied.contains(&device);
        if known || net.view.standing(&device) == Standing::Revoked || net.requests.len() >= MAX_REQUESTS {
            return false;
        }
        let name = clean_name(&claim.name);
        let request = JoinRequest { network: *id, invite, device, name, box_key, received: now_unix() };
        net.requests.insert(device, request);
        drop(map);
        self.bump();
        true
    }

    /// 批准申请，签发证书并发放寻址密钥。
    pub fn approve(
        &self,
        id: &PublicKey,
        device: &PublicKey,
        name: Option<String>,
    ) -> anyhow::Result<(JoinRequest, Issued)> {
        self.modify(id, |n, me| {
            require_admin(n, me)?;
            let Some(r) = n.requests.get(device).cloned() else { bail!("没有该设备的申请") };
            let now = now_unix();
            let granted = n.view.invites.get(&r.invite).map(|i| i.grant.name.clone()).unwrap_or_default();
            let name = name.map(|s| clean_name(&s)).filter(|s| !s.is_empty());
            let name = name.unwrap_or(if granted.is_empty() { r.name.clone() } else { granted });
            let cert = n.view.new_cert(*device, r.box_key, name, now, Some(r.invite));
            let mut issued = vec![n.set.issue(me, Kind::MemberCert(cert))?];
            n.requests.remove(device);
            n.refresh(&me.public(), &self.secret, now);
            issued.extend(share_key(n, me)?);
            Ok((r, issued))
        })
    }

    /// 经配对短码加入的设备：对方已证明知道短码，直接签发证书（设计文档 5.4）。
    pub fn pair_approve(
        &self,
        id: &PublicKey,
        device: &PublicKey,
        box_key: BoxPublic,
        name: &str,
    ) -> anyhow::Result<Issued> {
        self.modify(id, |n, me| {
            require_admin(n, me)?;
            if n.view.standing(device) == Standing::Revoked {
                bail!("该设备已被移出网络，需更换设备密钥才能重新加入");
            }
            let now = now_unix();
            let cert = n.view.new_cert(*device, box_key, clean_name(name), now, None);
            let mut issued = vec![n.set.issue(me, Kind::MemberCert(cert))?];
            n.requests.remove(device);
            n.denied.remove(device);
            n.refresh(&me.public(), &self.secret, now);
            issued.extend(share_key(n, me)?);
            Ok(issued)
        })
    }

    pub fn deny(&self, id: &PublicKey, device: &PublicKey) -> anyhow::Result<JoinRequest> {
        self.modify(id, |n, me| {
            require_admin(n, me)?;
            let r = n.requests.remove(device).context("没有该设备的申请")?;
            n.denied.insert(*device);
            Ok(r)
        })
    }

    pub fn is_denied(&self, id: &PublicKey, device: &PublicKey) -> bool {
        self.with(id, |n| n.denied.contains(device)).unwrap_or(false)
    }

    /// 修改成员的名称、归属或地址，也用于恢复已暂停、过期的设备。
    pub fn update_member(
        &self,
        id: &PublicKey,
        device: &PublicKey,
        change: MemberChange,
    ) -> anyhow::Result<Issued> {
        self.modify(id, |n, me| {
            require_admin(n, me)?;
            let now = now_unix();
            let mut c = n.view.reissued(&n.set, device, now).context("该设备不存在或已被移除")?;
            if let Some(name) = change.name {
                c.name = clean_name(&name);
            }
            if let Some(owner) = change.owner {
                c.owner = clean_name(&owner);
            }
            if let Some(subnets) = change.subnets {
                if subnets.len() > MAX_SUBNETS {
                    bail!("每台设备最多发布 {MAX_SUBNETS} 个网段");
                }
                c.subnets = subnets;
            }
            if let Some(ip) = change.ipv4 {
                let taken = n.view.member_at(ip.into()).is_some_and(|m| m.device != *device);
                if taken || !in_range(&n.view, ip) {
                    bail!("{ip} 已被占用，或不在网络的网段内");
                }
                (c.ipv4, c.assigned_at) = (ip.into(), now);
            }
            let mut issued = vec![n.set.issue(me, Kind::MemberCert(c))?];
            n.refresh(&me.public(), &self.secret, now);
            issued.extend(share_key(n, me)?);
            Ok(issued)
        })
    }

    /// 移除成员并更换寻址密钥。移除本身优先：密钥未能更换时仍然生效，并一并返回原因。
    pub fn remove_member(
        &self,
        id: &PublicKey,
        device: &PublicKey,
    ) -> anyhow::Result<(Issued, anyhow::Result<()>)> {
        self.modify(id, |n, me| {
            require_admin(n, me)?;
            if n.view.admins.contains(device) {
                bail!("对方是管理员，须先用恢复短语撤销其管理员身份");
            }
            if n.view.standing(device) == Standing::Unknown {
                bail!("该设备不在网络中");
            }
            let now = now_unix();
            let revoke = MemberRevoke { device: device.as_bytes().to_vec(), created: now };
            let mut issued = vec![n.set.issue(me, Kind::MemberRevoke(revoke))?];
            n.refresh(&me.public(), &self.secret, now);
            let rotated = n
                .set
                .issue(me, Kind::DiscoveryKeys(n.view.rotate_key(now)))
                .map(|r| issued.push(r))
                .context("已移除该设备，但未能更换寻址密钥");
            Ok((issued, rotated))
        })
    }

    /// `change` 在持有锁时执行，需要核对当前策略的检查应放在其中。返回错误时策略不变。
    pub fn set_policy(
        &self,
        id: &PublicKey,
        change: impl FnOnce(&mut Policy) -> anyhow::Result<()>,
    ) -> anyhow::Result<Issued> {
        self.modify(id, |n, me| {
            require_admin(n, me)?;
            let mut policy = n.view.policy.clone();
            change(&mut policy)?;
            policy.version += 1;
            Ok(vec![n.set.issue(me, Kind::Policy(policy))?])
        })
    }

    /// 用恢复短语任命管理员。
    pub fn grant_admin(
        &self,
        id: &PublicKey,
        root: &SecretKey,
        device: &PublicKey,
    ) -> anyhow::Result<Issued> {
        check_root(id, root)?;
        self.modify(id, |n, _| {
            if n.view.admins.contains(device) {
                bail!("对方已经是管理员");
            }
            let was = |e: &Kind| matches!(e, Kind::AdminRevoke(r) if r.device == device.as_bytes());
            if n.set.iter().any(|(_, e)| was(&e.kind)) {
                bail!("对方曾被撤销管理员身份，不能再次任命。请在该设备上更换密钥后重新加入");
            }
            let grant = AdminGrant { device: device.as_bytes().to_vec(), created: now_unix() };
            Ok(vec![n.set.issue(root, Kind::AdminGrant(grant))?])
        })
    }

    /// 用恢复短语撤销管理员。
    ///
    /// 正常更换时（`compromised` 为假），先由本机重新签发对方签发过的内容，其他成员不受影响。
    /// 对方失窃时不能信任其签发的内容，相关成员会暂停，由用户逐一恢复。
    ///
    /// 撤销本身优先：之后的步骤失败时撤销仍然生效，并一并返回原因。
    pub fn revoke_admin(
        &self,
        id: &PublicKey,
        root: &SecretKey,
        device: &PublicKey,
        compromised: bool,
    ) -> anyhow::Result<(Issued, anyhow::Result<()>)> {
        check_root(id, root)?;
        self.modify(id, |n, me| {
            if !n.view.admins.contains(device) {
                bail!("对方不是管理员");
            }
            let now = now_unix();
            let i_am_admin = n.view.admins.contains(&me.public()) && me.public() != *device;
            if !compromised && !i_am_admin {
                bail!(
                    "须在另一台管理员设备上操作，以便接管对方签发的内容。\
                     可先用恢复短语把本机设为管理员；若对方已失窃，请使用 --compromised"
                );
            }
            let mut issued = Vec::new();
            if !compromised {
                issued.extend(take_over(n, me, device, now)?);
                n.refresh(&me.public(), &self.secret, now);
            }
            let policy = n.view.policy.clone();
            // 已生效的移除继续有效，以免被移除的设备恢复权限
            let honored = n
                .set
                .iter()
                .filter(|(_, e)| e.signer == *device && matches!(e.kind, Kind::MemberRevoke(_)))
                .map(|(id, _)| id.0.to_vec())
                .collect();
            let revoke = AdminRevoke { device: device.as_bytes().to_vec(), created: now, honored };
            issued.push(n.set.issue(root, Kind::AdminRevoke(revoke))?);
            n.refresh(&me.public(), &self.secret, now);
            let mut renew = Vec::new();
            if i_am_admin && !n.view.has_key() {
                renew.push(Kind::DiscoveryKeys(n.view.rotate_key(now)));
            }
            // 策略可能由对方签发而失效，其中的节点是成员互相联系所必需的
            if i_am_admin && n.view.policy != policy {
                let version = policy.version + 1;
                renew.push(Kind::Policy(Policy { version, ..policy }));
            }
            let mut renewed = Ok(());
            for kind in renew {
                match n.set.issue(me, kind) {
                    Ok(r) => issued.push(r),
                    Err(e) => {
                        renewed = Err(e).context("已撤销该管理员，但未能重新签发寻址密钥或访问规则");
                    }
                }
            }
            Ok((issued, renewed))
        })
    }

    pub fn publish_presence(
        &self,
        id: &PublicKey,
        nodes: Vec<NodeRef>,
        relay: bool,
        subnets: Vec<Subnet>,
    ) -> Issued {
        let now = now_unix();
        self.modify(id, |n, me| {
            if n.view.standing(&me.public()) != Standing::Member {
                bail!("本机不是成员");
            }
            let time = n.view.presence.get(&me.public()).map_or(now, |p| now.max(p.time + 1));
            Ok(vec![n.set.issue(me, Kind::Presence(Presence { time, nodes, relay, subnets }))?])
        })
        .unwrap_or_default()
    }

    /// 管理员的日常工作：续签、为预授权设备签发正式证书、补发寻址密钥。
    pub fn upkeep(&self) -> Vec<(PublicKey, Issued)> {
        let mut out = Vec::new();
        for id in self.ids() {
            let now = now_unix();
            let due = self.with(&id, |n| {
                let keys = !n.view.members_without_key().is_empty()
                    && n.view.newest_key(&self.me(), &self.secret).is_some();
                n.view.admins.contains(&self.me())
                    && (!n.view.due_certs(now).is_empty() || !n.view.has_key() || keys)
            });
            if due != Some(true) {
                continue;
            }
            let issued = self.modify(&id, |n, me| {
                let mut issued = Vec::new();
                match self.upkeep_one(n, me, now, &mut issued) {
                    // 已签发的各自有效，不因后面的失败而作废
                    Err(e) if !issued.is_empty() => tracing::warn!("网络 {id:?} 的维护只完成了一部分：{e:#}"),
                    result => result?,
                }
                Ok(issued)
            });
            match issued {
                Ok(issued) if !issued.is_empty() => out.push((id, issued)),
                Ok(_) => {}
                Err(e) => tracing::warn!("网络 {id:?} 的维护未完成：{e:#}"),
            }
        }
        out
    }

    fn upkeep_one(&self, n: &mut Net, me: &SecretKey, now: u64, issued: &mut Issued) -> anyhow::Result<()> {
        let count = n.view.due_certs(now).len();
        for _ in 0..count {
            // 每次签发都会改变可用地址，因此逐个重新计算
            let Some(cert) = n.view.due_certs(now).into_iter().next() else { break };
            let name = clean_name(&cert.name);
            issued.push(n.set.issue(me, Kind::MemberCert(cert))?);
            tracing::info!("签发证书：{name}");
            n.refresh(&me.public(), &self.secret, now);
        }
        if n.view.has_key() {
            issued.extend(share_key(n, me)?);
        } else {
            issued.push(n.set.issue(me, Kind::DiscoveryKeys(n.view.rotate_key(now)))?);
        }
        Ok(())
    }
}

/// [`Networks::check_credential`] 的结果。
pub struct Checked {
    pub standing: Standing,
    /// 保存下来、需要告知其他成员的记录。
    pub added: Issued,
    /// 对方已被移除时，说明原因的记录。
    pub removal_proof: Vec<SignedRecord>,
}

/// 是否保存陌生人的这条记录：须是本人凭有效邀请提出的申请，且该邀请的申请不多。
fn may_claim(known: &View, set: &RecordSet, peer: &PublicKey, id: &RecordId, now: u64) -> bool {
    let Some(e) = set.get(id) else { return false };
    let Kind::InviteClaim(c) = &e.kind else { return false };
    let valid = known.invites.get(&e.signer).is_some_and(|i| now <= i.grant.expires + HOUR);
    let same = |x: &&Entry| x.signer == e.signer && matches!(x.kind, Kind::InviteClaim(_));
    c.device == peer.as_bytes()
        && valid
        && set.iter().map(|(_, x)| x).filter(same).count() <= MAX_STRANGER_CLAIMS
}

fn may_connect(n: &Net, me: &PublicKey) -> bool {
    matches!(n.view.standing(me), Standing::Member | Standing::Expired | Standing::Suspended)
}

fn check_root(id: &PublicKey, root: &SecretKey) -> anyhow::Result<()> {
    if root.public() != *id {
        bail!("恢复短语不属于该网络");
    }
    Ok(())
}

fn require_admin(n: &Net, me: &SecretKey) -> anyhow::Result<()> {
    if !n.view.admins.contains(&me.public()) {
        bail!("本机不是该网络的管理员");
    }
    Ok(())
}

fn in_range(view: &View, ip: Ipv4Addr) -> bool {
    view.genesis.as_ref().is_some_and(|g| {
        let mask = u32::MAX.checked_shl(32 - g.prefix.min(32)).unwrap_or(0);
        let raw = u32::from(ip);
        raw & mask == g.ipv4 & mask && raw & !mask != 0 && raw | mask != u32::MAX
    })
}

/// 把最新的寻址密钥发给尚未取得的成员。
fn share_key(n: &mut Net, me: &SecretKey) -> anyhow::Result<Issued> {
    let missing = n.view.members_without_key();
    // 本机尚未取得最新的密钥时，等其他管理员发放
    let key = n.view.newest_key(&me.public(), &BoxSecret::derive(me));
    let Some(key) = key.filter(|_| !missing.is_empty()) else {
        return Ok(Vec::new());
    };
    match n.view.share_key(&key, &missing) {
        Some(k) => Ok(vec![n.set.issue(me, Kind::DiscoveryKeys(k))?]),
        None => Ok(Vec::new()),
    }
}

/// 由本机重新签发 `device` 签发过且仍在使用的内容。
fn take_over(n: &mut Net, me: &SecretKey, device: &PublicKey, now: u64) -> anyhow::Result<Issued> {
    let mut kinds = Vec::new();
    for m in n.view.members.values() {
        if n.set.get(&m.proof).is_some_and(|e| e.signer == *device) || m.kind == MemberKind::Provisional {
            kinds.push(Kind::MemberCert(n.view.renewed(m, now)));
        }
    }
    let signed = |f: &dyn Fn(&Kind) -> bool| n.set.iter().any(|(_, e)| e.signer == *device && f(&e.kind));
    if signed(&|k| matches!(k, Kind::Policy(p) if *p == n.view.policy)) {
        let version = n.view.policy.version + 1;
        kinds.push(Kind::Policy(Policy { version, ..n.view.policy.clone() }));
    }
    for i in n.view.invites.values().filter(|i| i.used_by.is_none() && now < i.grant.expires) {
        if signed(&|k| matches!(k, Kind::InviteGrant(g) if g.invite == i.grant.invite)) {
            kinds.push(Kind::InviteGrant(i.grant.clone()));
        }
    }
    // 旧的寻址密钥随签发者失效，换成新的，所有成员同步后即可取得
    kinds.push(Kind::DiscoveryKeys(n.view.rotate_key(now)));
    kinds.into_iter().map(|k| Ok(n.set.issue(me, k)?)).collect()
}

#[cfg(test)]
mod tests;
