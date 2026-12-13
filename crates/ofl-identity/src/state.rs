//! 由记录推导网络的当前状态（设计文档 4.4）。
//!
//! 结果只取决于记录集合和当前时间，与收到记录的顺序无关，因此各节点必然一致。

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, HashMap},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use crate::{
    BoxPublic, BoxSecret, DiscoveryKey, PublicKey, RecordId, SignedRecord,
    record::{
        CLOCK_SKEW, DiscoveryKeys, Genesis, InviteGrant, Kind, MemberCert, Policy, Presence, RecordSet,
        SealedKey, Subnet, ipv4,
    },
    sha256,
};

const DAY: u64 = 86_400;
pub const DEFAULT_CERT_DAYS: u32 = 180;
/// 临时凭证的有效期。
const CLAIM_VALID: u64 = 7 * DAY;
/// 更换寻址密钥后，旧密钥继续并行使用的时间，让离线设备能找回网络。
const OLD_KEY_VALID: u64 = 30 * DAY;
/// 同时使用的寻址密钥上限。
const MAX_KEYS: usize = 4;
pub const MAX_NAME: usize = 63;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberKind {
    /// 持有管理员签发的证书。
    Certified,
    /// 使用预授权邀请加入，等待管理员签发证书。
    Provisional,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Member {
    pub device: PublicKey,
    pub box_key: BoxPublic,
    pub name: String,
    pub owner: String,
    pub ipv4: Option<Ipv4Addr>,
    /// 证书中的 IPv4 已被更早加入的设备占用，需要管理员重新分配。
    pub ipv4_conflict: bool,
    pub ipv6: Ipv6Addr,
    /// 证书中批准发布的网段。
    pub subnets: Vec<Subnet>,
    /// 实际生效的网段：与网络地址范围或更早发布的网段重叠的不生效。
    pub active_subnets: Vec<Subnet>,
    pub kind: MemberKind,
    pub admin: bool,
    pub expires: u64,
    /// 证明其身份的记录。
    pub proof: RecordId,
    version: u64,
    issued: u64,
    assigned_at: u64,
    invite: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Invite {
    pub id: PublicKey,
    pub grant: InviteGrant,
    /// 多台设备使用了同一个预授权邀请，均已暂停，需要管理员处理。
    pub contested: bool,
    /// 已签发证书的设备。
    pub used_by: Option<PublicKey>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    Member,
    Revoked,
    Expired,
    /// 证书的签发者已被撤销，或邀请被重复使用。
    Suspended,
    Unknown,
}

#[derive(Debug, Clone, Default)]
pub struct View {
    pub network: Option<PublicKey>,
    pub genesis: Option<Genesis>,
    pub admins: BTreeSet<PublicKey>,
    pub members: BTreeMap<PublicKey, Member>,
    pub revoked: BTreeSet<PublicKey>,
    pub expired: BTreeSet<PublicKey>,
    pub suspended: BTreeSet<PublicKey>,
    pub invites: BTreeMap<PublicKey, Invite>,
    pub policy: Policy,
    pub presence: BTreeMap<PublicKey, Presence>,
    /// 由新到旧的寻址密钥。
    keys: Vec<KeyInfo>,
    /// 寻址密钥是否由在任管理员签发。管理员被紧急撤销后为假，需要更换。
    key_valid: bool,
    used_ipv4: BTreeSet<Ipv4Addr>,
}

#[derive(Debug, Clone)]
struct KeyInfo {
    id: Vec<u8>,
    version: u64,
    created: u64,
    sealed: HashMap<PublicKey, Vec<u8>>,
}

fn key(bytes: &[u8]) -> Option<PublicKey> {
    PublicKey::from_slice(bytes)
}

/// 名称由他人填写，可能用于终端显示，因此去除控制字符并限制长度。
pub fn clean_name(name: &str) -> String {
    let s: String = name.chars().filter(|c| !c.is_control()).take(MAX_NAME).collect();
    s.trim().to_string()
}

/// 设备在网络中的 IPv6 地址，由公钥推导，无需分配。
pub fn member_ipv6(network: &PublicKey, device: &PublicKey) -> Ipv6Addr {
    let mut ip = ipv6_prefix(network).octets();
    ip[8..].copy_from_slice(&sha256(&[b"openfarlink/ipv6", network.as_bytes(), device.as_bytes()])[..8]);
    ip.into()
}

/// 网络的 IPv6 前缀，长度为 64 位。
pub fn ipv6_prefix(network: &PublicKey) -> Ipv6Addr {
    let mut ip = [0; 16];
    ip[0] = 0xfd;
    ip[1..8].copy_from_slice(&sha256(&[b"openfarlink/ipv6-prefix", network.as_bytes()])[..7]);
    ip.into()
}

fn seal_info(network: &PublicKey, key_id: &[u8]) -> Vec<u8> {
    [b"openfarlink/discovery-key", &network.as_bytes()[..], key_id].concat()
}

impl View {
    pub fn compute(set: &RecordSet, now: u64) -> Self {
        let mut v = View { network: Some(set.network()), ..Default::default() };

        let mut revoked_admins: HashMap<PublicKey, BTreeSet<Vec<u8>>> = HashMap::new();
        let mut granted = BTreeSet::new();
        let mut genesis: Option<(u64, RecordId, Genesis)> = None;
        for (id, e) in set.iter() {
            match &e.kind {
                Kind::Genesis(g) if genesis.as_ref().is_none_or(|o| (g.created, *id) < (o.0, o.1)) => {
                    genesis = Some((g.created, *id, g.clone()));
                }
                Kind::AdminGrant(g) => granted.extend(key(&g.device)),
                Kind::AdminRevoke(r) => {
                    if let Some(d) = key(&r.device) {
                        revoked_admins.entry(d).or_default().extend(r.honored.iter().cloned());
                    }
                }
                _ => {}
            }
        }
        v.genesis = genesis.map(|g| g.2);
        v.admins = granted.into_iter().filter(|a| !revoked_admins.contains_key(a)).collect();

        // 吊销永远优先，但不能用来移除在任管理员
        for (id, e) in set.iter() {
            if let Kind::MemberRevoke(r) = &e.kind
                && let Some(d) = key(&r.device)
                && !v.admins.contains(&d)
                && (v.admins.contains(&e.signer)
                    || revoked_admins.get(&e.signer).is_some_and(|h| h.contains(&id.0[..])))
            {
                v.revoked.insert(d);
            }
        }

        v.collect_invites(set);
        v.collect_certs(set, now);
        v.collect_claims(set, now);
        v.resolve_ipv4();
        v.resolve_subnets();
        v.collect_shared(set, now);
        v
    }

    fn collect_invites(&mut self, set: &RecordSet) {
        let mut cancelled = BTreeSet::new();
        for (_, e) in set.iter().filter(|(_, e)| self.admins.contains(&e.signer)) {
            match &e.kind {
                Kind::InviteGrant(g) => {
                    if let Some(id) = key(&g.invite) {
                        let invite = Invite { id, grant: g.clone(), contested: false, used_by: None };
                        self.invites.entry(id).or_insert(invite);
                    }
                }
                Kind::InviteRevoke(r) => cancelled.extend(key(&r.invite)),
                _ => {}
            }
        }
        self.invites.retain(|id, _| !cancelled.contains(id));
    }

    fn collect_certs(&mut self, set: &RecordSet, now: u64) {
        let mut best: BTreeMap<PublicKey, (u64, RecordId, &MemberCert)> = BTreeMap::new();
        let mut orphaned = BTreeSet::new();
        for (id, e) in set.iter() {
            let Kind::MemberCert(c) = &e.kind else { continue };
            let Some(device) = key(&c.device) else { continue };
            self.used_ipv4.extend(ipv4(c.ipv4));
            if !self.admins.contains(&e.signer) {
                orphaned.insert(device);
                continue;
            }
            if best.get(&device).is_none_or(|b| (c.version, *id) > (b.0, b.1)) {
                best.insert(device, (c.version, *id, c));
            }
        }
        for (device, (_, id, c)) in best {
            orphaned.remove(&device);
            if self.revoked.contains(&device) {
                continue;
            }
            if now > c.expires.saturating_add(CLOCK_SKEW) {
                self.expired.insert(device);
                continue;
            }
            let Some(box_key) = BoxPublic::from_slice(&c.box_key) else { continue };
            if let Some(i) = key(&c.invite).and_then(|i| self.invites.get_mut(&i)) {
                i.used_by = Some(device);
            }
            self.add_member(device, box_key, c, MemberKind::Certified, id);
        }
        self.suspended.extend(orphaned.difference(&self.revoked));
    }

    fn collect_claims(&mut self, set: &RecordSet, now: u64) {
        let mut claims: BTreeMap<PublicKey, BTreeMap<PublicKey, (RecordId, MemberCert)>> = BTreeMap::new();
        for (id, e) in set.iter() {
            let Kind::InviteClaim(c) = &e.kind else { continue };
            let (Some(device), Some(invite)) = (key(&c.device), self.invites.get(&e.signer)) else {
                continue;
            };
            let g = &invite.grant;
            let early = c.created.saturating_add(CLOCK_SKEW) < g.created;
            let late = c.created > g.expires.saturating_add(CLOCK_SKEW) || c.created > now + CLOCK_SKEW;
            if !g.preauthorized || early || late {
                continue;
            }
            let cert = MemberCert {
                device: c.device.clone(),
                box_key: c.box_key.clone(),
                name: if g.name.is_empty() { c.name.clone() } else { g.name.clone() },
                owner: g.owner.clone(),
                ipv4: g.ipv4,
                assigned_at: g.created,
                version: 0,
                issued: c.created,
                expires: c.created + CLAIM_VALID,
                invite: e.signer.as_bytes().to_vec(),
                subnets: Vec::new(),
            };
            // 同一设备的多份申请取编号最小的一份，保证结果固定
            let slot = claims.entry(e.signer).or_default();
            if slot.get(&device).is_none_or(|old| *id < old.0) {
                slot.insert(device, (*id, cert));
            }
        }
        for (invite, claims) in claims {
            let Some(entry) = self.invites.get_mut(&invite) else { continue };
            let used = entry.used_by.is_some();
            entry.contested = !used && claims.len() > 1;
            let blocked = used || entry.contested;
            for (device, (id, c)) in claims {
                if self.members.contains_key(&device) || self.revoked.contains(&device) {
                    continue;
                }
                let Some(box_key) = BoxPublic::from_slice(&c.box_key) else { continue };
                if blocked {
                    self.suspended.insert(device);
                } else if now > c.expires + CLOCK_SKEW {
                    self.expired.insert(device);
                } else {
                    self.suspended.remove(&device);
                    self.add_member(device, box_key, &c, MemberKind::Provisional, id);
                }
            }
        }
    }

    fn add_member(
        &mut self,
        device: PublicKey,
        box_key: BoxPublic,
        c: &MemberCert,
        kind: MemberKind,
        proof: RecordId,
    ) {
        let network = self.network.expect("推导时已设置");
        let in_range = |ip: &Ipv4Addr| self.genesis.as_ref().is_some_and(|g| in_network(g, *ip));
        let name = clean_name(&c.name);
        let member = Member {
            device,
            box_key,
            name: if name.is_empty() { format!("{device:?}") } else { name },
            owner: clean_name(&c.owner),
            ipv4: ipv4(c.ipv4).filter(in_range),
            ipv4_conflict: false,
            ipv6: member_ipv6(&network, &device),
            subnets: c.subnets.iter().filter(|s| s.valid() && routable(s)).copied().collect(),
            active_subnets: Vec::new(),
            kind,
            admin: self.admins.contains(&device),
            expires: c.expires,
            proof,
            version: c.version,
            issued: c.issued,
            assigned_at: c.assigned_at,
            invite: c.invite.clone(),
        };
        self.members.insert(device, member);
    }

    /// 签发较早者保留地址，相同则取公钥较小者。
    fn resolve_ipv4(&mut self) {
        let mut order: Vec<_> = self.members.values().map(|m| (m.assigned_at, m.device)).collect();
        order.sort();
        let mut taken = BTreeSet::new();
        for (_, device) in order {
            let m = self.members.get_mut(&device).expect("来自同一集合");
            if let Some(ip) = m.ipv4
                && !taken.insert(ip)
            {
                (m.ipv4, m.ipv4_conflict) = (None, true);
            }
        }
        self.used_ipv4.extend(taken);
    }

    /// 签发较早者的网段生效，与网络本身的地址范围重叠的一律不生效。
    fn resolve_subnets(&mut self) {
        let own = self.genesis.as_ref().map(|g| Subnet { ip: g.ipv4, prefix: g.prefix });
        let mut order: Vec<_> = self.members.values().map(|m| (m.assigned_at, m.device)).collect();
        order.sort();
        let mut taken: Vec<Subnet> = own.into_iter().collect();
        for (_, device) in order {
            let m = self.members.get_mut(&device).expect("来自同一集合");
            for s in m.subnets.clone() {
                if !taken.iter().any(|t| t.overlaps(&s)) {
                    taken.push(s);
                    m.active_subnets.push(s);
                }
            }
        }
    }

    /// 地址所属的已发布网段及发布者。
    pub fn subnet_owner(&self, ip: Ipv4Addr) -> Option<&Member> {
        self.members.values().find(|m| m.active_subnets.iter().any(|s| s.contains(ip)))
    }

    fn collect_shared(&mut self, set: &RecordSet, now: u64) {
        let mut policy: Option<(u64, RecordId, &Policy)> = None;
        // 第二项表示签发者是否在任
        let mut keys: BTreeMap<Vec<u8>, (KeyInfo, bool)> = BTreeMap::new();
        for (id, e) in set.iter() {
            match &e.kind {
                Kind::Policy(p) if self.admins.contains(&e.signer) => {
                    if policy.is_none_or(|o| (p.version, *id) > (o.0, o.1)) {
                        policy = Some((p.version, *id, p));
                    }
                }
                Kind::DiscoveryKeys(k) => {
                    let valid = self.admins.contains(&e.signer);
                    let empty = || KeyInfo {
                        id: k.key_id.clone(),
                        version: k.version,
                        created: k.created,
                        sealed: HashMap::new(),
                    };
                    let (info, any) = keys.entry(k.key_id.clone()).or_insert_with(|| (empty(), false));
                    *any |= valid;
                    info.version = info.version.max(k.version);
                    info.created = info.created.min(k.created);
                    for s in &k.sealed {
                        // 在任管理员加密的优先
                        if let Some(d) = key(&s.device)
                            && (valid || !info.sealed.contains_key(&d))
                        {
                            info.sealed.insert(d, s.data.clone());
                        }
                    }
                }
                Kind::Presence(p) if self.members.contains_key(&e.signer) => {
                    self.presence.insert(e.signer, p.clone());
                }
                _ => {}
            }
        }
        self.policy = policy.map(|p| p.2.clone()).unwrap_or_default();
        self.key_valid = keys.values().any(|k| k.1);
        // 管理员被紧急撤销后，部分成员可能只有它签发的旧密钥，过渡期内仍用于寻找他们
        let mut keys: Vec<_> = keys.into_values().collect();
        keys.sort_by_key(|(k, valid)| Reverse((*valid, k.version, k.id.clone())));
        let mut keys: Vec<_> = keys.into_iter().map(|k| k.0).collect();
        let mut successor: Option<u64> = None;
        keys.retain(|k| {
            let keep = successor.is_none_or(|t| now < t.saturating_add(OLD_KEY_VALID));
            successor = Some(successor.map_or(k.created, |t| t.min(k.created)));
            keep
        });
        keys.truncate(MAX_KEYS);
        self.keys = keys;
    }

    pub fn standing(&self, device: &PublicKey) -> Standing {
        match device {
            d if self.members.contains_key(d) => Standing::Member,
            d if self.revoked.contains(d) => Standing::Revoked,
            d if self.expired.contains(d) => Standing::Expired,
            d if self.suspended.contains(d) => Standing::Suspended,
            _ => Standing::Unknown,
        }
    }

    pub fn member_at(&self, ip: IpAddr) -> Option<&Member> {
        self.members.values().find(|m| match ip {
            IpAddr::V4(ip) => m.ipv4 == Some(ip),
            IpAddr::V6(ip) => m.ipv6 == ip,
        })
    }

    /// 本机能解开的寻址密钥，由新到旧。
    pub fn discovery_keys(&self, me: &PublicKey, secret: &BoxSecret) -> Vec<DiscoveryKey> {
        let Some(network) = self.network else { return Vec::new() };
        self.keys
            .iter()
            .filter_map(|k| secret.open(&seal_info(&network, &k.id), k.sealed.get(me)?))
            .filter_map(|k| DiscoveryKey::from_slice(&k))
            .collect()
    }

    /// 最新的寻址密钥。本机没有取得时返回 `None`，此时不能代为分发。
    pub fn newest_key(&self, me: &PublicKey, secret: &BoxSecret) -> Option<DiscoveryKey> {
        let k = self.keys.first()?;
        DiscoveryKey::from_slice(&secret.open(&seal_info(&self.network?, &k.id), k.sealed.get(me)?)?)
    }

    /// 最小的未使用过的地址。曾分配给其他设备的地址最后才会复用。
    pub fn free_ipv4(&self) -> Option<Ipv4Addr> {
        let g = self.genesis.as_ref()?;
        let reserved: BTreeSet<_> = self.invites.values().filter_map(|i| ipv4(i.grant.ipv4)).collect();
        let live: BTreeSet<_> = self.members.values().filter_map(|m| m.ipv4).collect();
        let size = 1u64 << (32 - g.prefix.min(32));
        let base = u64::from(g.ipv4);
        let hosts =
            || (1..size.saturating_sub(1)).map_while(|i| u32::try_from(base + i).ok()).map(Ipv4Addr::from);
        hosts()
            .find(|ip| !self.used_ipv4.contains(ip) && !reserved.contains(ip))
            .or_else(|| hosts().find(|ip| !live.contains(ip) && !reserved.contains(ip)))
    }

    /// 证书有效期，单位为秒。
    pub fn cert_lifetime(&self) -> u64 {
        let days = if self.policy.cert_days == 0 { DEFAULT_CERT_DAYS } else { self.policy.cert_days };
        u64::from(days) * DAY
    }

    /// 为设备生成新证书。已有证书时沿用其信息并提高版本号。
    pub fn new_cert(
        &self,
        device: PublicKey,
        box_key: BoxPublic,
        name: String,
        now: u64,
        invite: Option<PublicKey>,
    ) -> MemberCert {
        let old = self.members.get(&device);
        let grant = invite.and_then(|i| self.invites.get(&i)).map(|i| &i.grant);
        let wanted = grant.and_then(|g| ipv4(g.ipv4)).filter(|ip| self.member_at((*ip).into()).is_none());
        let (ip, assigned_at) = match old {
            Some(m) if m.ipv4.is_some() => (m.ipv4, m.assigned_at),
            _ => (wanted.or_else(|| self.free_ipv4()), now),
        };
        MemberCert {
            device: device.as_bytes().to_vec(),
            box_key: box_key.as_bytes().to_vec(),
            name,
            owner: old.map(|m| m.owner.clone()).or(grant.map(|g| g.owner.clone())).unwrap_or_default(),
            ipv4: ip.map(u32::from).unwrap_or(0),
            assigned_at,
            version: old.map_or(0, |m| m.version) + 1,
            issued: now,
            expires: now + self.cert_lifetime(),
            invite: invite
                .map(|i| i.as_bytes().to_vec())
                .or(old.map(|m| m.invite.clone()))
                .unwrap_or_default(),
            subnets: old.map(|m| m.subnets.clone()).unwrap_or_default(),
        }
    }

    /// 续签某成员时使用的证书。
    pub fn renewed(&self, m: &Member, now: u64) -> MemberCert {
        self.new_cert(m.device, m.box_key, m.name.clone(), now, None)
    }

    /// 管理员应自动签发的证书：剩余不足一半的续签、临时成员转正、地址冲突重新分配。
    pub fn due_certs(&self, now: u64) -> Vec<MemberCert> {
        self.members
            .values()
            .filter(|m| {
                let half = m.expires.saturating_sub(m.issued) / 2;
                m.kind == MemberKind::Provisional || m.ipv4_conflict || now > m.issued + half
            })
            .map(|m| self.renewed(m, now))
            .collect()
    }

    /// 尚未取得最新寻址密钥的成员。
    pub fn members_without_key(&self) -> Vec<&Member> {
        let Some(k) = self.keys.first() else { return Vec::new() };
        self.members.values().filter(|m| !k.sealed.contains_key(&m.device)).collect()
    }

    pub fn has_key(&self) -> bool {
        self.key_valid
    }

    /// 把现有的最新密钥加密给更多成员。
    pub fn share_key(&self, secret: &DiscoveryKey, to: &[&Member]) -> Option<DiscoveryKeys> {
        let k = self.keys.first()?;
        Some(self.seal_key(secret, k.id.clone(), k.version, k.created, to))
    }

    /// 更换寻址密钥，仅加密给当前成员。移除成员后使用。
    pub fn rotate_key(&self, now: u64) -> DiscoveryKeys {
        let members: Vec<_> = self.members.values().collect();
        let version = self.keys.first().map_or(0, |k| k.version) + 1;
        self.seal_key(&DiscoveryKey::generate(), crate::random::<16>().to_vec(), version, now, &members)
    }

    /// 证明某设备成员身份所需的最少记录，供尚未同步的对方验证。
    pub fn credential(&self, set: &RecordSet, device: &PublicKey) -> Vec<SignedRecord> {
        let Some(proof) = self.members.get(device).and_then(|m| set.get(&m.proof)) else { return Vec::new() };
        let mut out: Vec<SignedRecord> = Vec::new();
        out.extend(
            set.iter().filter(|(_, e)| matches!(e.kind, Kind::Genesis(_))).map(|(_, e)| e.raw.clone()),
        );
        if let Kind::InviteClaim(_) = proof.kind {
            let grant = set.iter().find(|(_, e)| {
                self.admins.contains(&e.signer)
                    && matches!(&e.kind, Kind::InviteGrant(g) if g.invite == proof.signer.as_bytes())
            });
            if let Some((_, g)) = grant {
                out.extend(admin_grant(set, &g.signer));
                out.push(g.raw.clone());
            }
        } else {
            out.extend(admin_grant(set, &proof.signer));
        }
        out.push(proof.raw.clone());
        out
    }

    /// 证明某设备已被移除的记录，让对方得知自己的状态。
    pub fn removal_proof(&self, set: &RecordSet, device: &PublicKey) -> Vec<SignedRecord> {
        let mut out = Vec::new();
        if self.suspended.contains(device) {
            // 签发其证书的管理员已被撤销：附上撤销记录，对方据此得知自己被暂停
            let signers: BTreeSet<_> = set
                .iter()
                .filter(|(_, e)| matches!(&e.kind, Kind::MemberCert(c) if c.device == device.as_bytes()))
                .map(|(_, e)| e.signer)
                .collect();
            for (_, e) in set.iter() {
                if let Kind::AdminRevoke(r) = &e.kind
                    && key(&r.device).is_some_and(|d| signers.contains(&d))
                {
                    out.push(e.raw.clone());
                }
            }
        }
        if !self.revoked.contains(device) {
            return out;
        }
        for (_, e) in set.iter() {
            if matches!(&e.kind, Kind::MemberRevoke(r) if r.device == device.as_bytes()) {
                out.extend(admin_grant(set, &e.signer));
                out.push(e.raw.clone());
            }
        }
        out
    }

    /// 当前策略，以及证明其签发者权限的记录。
    pub fn policy_records(&self, set: &RecordSet) -> Vec<SignedRecord> {
        let current = set.iter().find(
            |(_, e)| matches!(&e.kind, Kind::Policy(p) if *p == self.policy && self.admins.contains(&e.signer)),
        );
        let Some((_, e)) = current else { return Vec::new() };
        admin_grant(set, &e.signer).into_iter().chain([e.raw.clone()]).collect()
    }

    /// 新成员开始工作所需的记录：自己和几位管理员的证书、策略、寻址密钥。
    /// 其余记录在连上任一成员后同步。
    pub fn starter(&self, set: &RecordSet, device: &PublicKey, admins: &[PublicKey]) -> Vec<SignedRecord> {
        let mut out = self.credential(set, device);
        for a in admins {
            out.extend(self.credential(set, a));
        }
        out.extend(self.policy_records(set));
        let key = set.iter().find(|(_, e)| {
            matches!(&e.kind, Kind::DiscoveryKeys(k)
                if self.keys.first().is_some_and(|i| i.id == k.key_id)
                    && k.sealed.iter().any(|s| s.device == device.as_bytes()))
        });
        if let Some((_, e)) = key {
            out.extend(admin_grant(set, &e.signer));
            out.push(e.raw.clone());
        }
        let mut seen = BTreeSet::new();
        out.retain(|r| seen.insert(r.id()));
        out
    }

    /// 为暂停、过期的设备重新签发证书，沿用其最近一份证书或申请的内容。
    pub fn reissued(&self, set: &RecordSet, device: &PublicKey, now: u64) -> Option<MemberCert> {
        if self.revoked.contains(device) {
            return None;
        }
        if let Some(m) = self.members.get(device) {
            return Some(self.renewed(m, now));
        }
        let certs = set.iter().filter_map(|(id, e)| match &e.kind {
            Kind::MemberCert(c) if c.device == device.as_bytes() => Some((c.version, *id, c)),
            _ => None,
        });
        if let Some((version, _, old)) = certs.max_by_key(|c| (c.0, c.1)) {
            let mut c =
                self.new_cert(*device, BoxPublic::from_slice(&old.box_key)?, old.name.clone(), now, None);
            let free = ipv4(old.ipv4).filter(|ip| self.member_at((*ip).into()).is_none());
            if let Some(ip) = free {
                (c.ipv4, c.assigned_at) = (ip.into(), old.assigned_at);
            }
            (c.version, c.owner, c.invite) = (version + 1, old.owner.clone(), old.invite.clone());
            return Some(c);
        }
        set.iter().find_map(|(_, e)| match &e.kind {
            Kind::InviteClaim(c) if c.device == device.as_bytes() => {
                let box_key = BoxPublic::from_slice(&c.box_key)?;
                Some(self.new_cert(*device, box_key, clean_name(&c.name), now, Some(e.signer)))
            }
            _ => None,
        })
    }

    fn seal_key(
        &self,
        secret: &DiscoveryKey,
        key_id: Vec<u8>,
        version: u64,
        created: u64,
        to: &[&Member],
    ) -> DiscoveryKeys {
        let network = self.network.expect("推导时已设置");
        let info = seal_info(&network, &key_id);
        let sealed = to
            .iter()
            .filter_map(|m| {
                let data = m.box_key.seal(&info, secret.as_bytes())?;
                Some(SealedKey { device: m.device.as_bytes().to_vec(), data })
            })
            .collect();
        DiscoveryKeys { key_id, version, created, sealed }
    }
}

fn admin_grant(set: &RecordSet, admin: &PublicKey) -> Option<SignedRecord> {
    set.iter()
        .find(|(_, e)| matches!(&e.kind, Kind::AdminGrant(g) if g.device == admin.as_bytes()))
        .map(|(_, e)| e.raw.clone())
}

/// 可以发布的网段：排除本机、组播、保留和全网广播地址。
fn routable(s: &Subnet) -> bool {
    let reserved = ["0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/3"];
    s.prefix >= 8 && !reserved.iter().filter_map(|r| r.parse::<Subnet>().ok()).any(|r| r.overlaps(s))
}

fn in_network(g: &Genesis, ip: Ipv4Addr) -> bool {
    let mask = u32::MAX.checked_shl(32 - g.prefix.min(32)).unwrap_or(0);
    let raw = u32::from(ip);
    raw & mask == g.ipv4 & mask && raw & !mask != 0 && raw | mask != u32::MAX
}

#[cfg(test)]
mod tests;
