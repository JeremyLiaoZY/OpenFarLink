//! 已签名的网络记录及其集合（设计文档 4.3）。
//!
//! 签名覆盖网络 ID 和内容的原始字节，转发时不重新编码。

use std::{
    collections::{BTreeMap, HashSet},
    fmt,
    net::Ipv4Addr,
};

use prost::Message;

use crate::{PublicKey, SecretKey, sha256};

/// 单条记录上限。
pub const MAX_RECORD: usize = 48 * 1024;
/// 单个网络的记录数量和总大小上限，防止滥用。
pub const MAX_RECORDS: usize = 8192;
pub const MAX_TOTAL: usize = 8 * 1024 * 1024;
/// 判断时间时容忍的时钟误差。
pub const CLOCK_SKEW: u64 = 600;

const SIGN_DOMAIN: &[u8] = b"openfarlink/record/1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RecordError {
    #[error("记录格式错误")]
    Malformed,
    #[error("签名无效")]
    BadSignature,
    #[error("签发者没有权限")]
    Unauthorized,
    #[error("网络的记录已达上限")]
    Full,
}

#[derive(Clone, PartialEq, Message)]
pub struct SignedRecord {
    #[prost(bytes = "vec", tag = "1")]
    pub signer: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub signature: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub body: Vec<u8>,
}

/// 记录内容的哈希，用于去重、同步和冲突时的固定排序。
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RecordId(pub [u8; 32]);

impl fmt::Debug for RecordId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0[..4].iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct Body {
    /// 同一签发者的前一条记录，用于发现中间缺失的记录。
    #[prost(bytes = "vec", tag = "1")]
    pub prev: Vec<u8>,
    #[prost(oneof = "Kind", tags = "2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12")]
    pub kind: Option<Kind>,
}

#[derive(Clone, PartialEq, prost::Oneof)]
pub enum Kind {
    #[prost(message, tag = "2")]
    Genesis(Genesis),
    #[prost(message, tag = "3")]
    AdminGrant(AdminGrant),
    #[prost(message, tag = "4")]
    AdminRevoke(AdminRevoke),
    #[prost(message, tag = "5")]
    MemberCert(MemberCert),
    #[prost(message, tag = "6")]
    MemberRevoke(MemberRevoke),
    #[prost(message, tag = "7")]
    InviteGrant(InviteGrant),
    #[prost(message, tag = "8")]
    InviteRevoke(InviteRevoke),
    #[prost(message, tag = "9")]
    InviteClaim(InviteClaim),
    #[prost(message, tag = "10")]
    Policy(Policy),
    #[prost(message, tag = "11")]
    DiscoveryKeys(DiscoveryKeys),
    #[prost(message, tag = "12")]
    Presence(Presence),
}

#[derive(Clone, PartialEq, Eq, Message)]
pub struct Genesis {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(uint32, tag = "2")]
    pub ipv4: u32,
    #[prost(uint32, tag = "3")]
    pub prefix: u32,
    #[prost(uint64, tag = "4")]
    pub created: u64,
}

#[derive(Clone, PartialEq, Message)]
pub struct AdminGrant {
    #[prost(bytes = "vec", tag = "1")]
    pub device: Vec<u8>,
    #[prost(uint64, tag = "2")]
    pub created: u64,
}

#[derive(Clone, PartialEq, Message)]
pub struct AdminRevoke {
    #[prost(bytes = "vec", tag = "1")]
    pub device: Vec<u8>,
    #[prost(uint64, tag = "2")]
    pub created: u64,
    /// 仍然有效的 `MemberRevoke`。其余的一律失效，否则失窃的管理员密钥
    /// 在被撤销后仍可伪造时间、继续移除成员。
    #[prost(bytes = "vec", repeated, tag = "3")]
    pub honored: Vec<Vec<u8>>,
}

#[derive(Clone, PartialEq, Message)]
pub struct MemberCert {
    #[prost(bytes = "vec", tag = "1")]
    pub device: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub box_key: Vec<u8>,
    #[prost(string, tag = "3")]
    pub name: String,
    /// 归属标签，例如“小王”。
    #[prost(string, tag = "4")]
    pub owner: String,
    /// 0 表示只使用 IPv6。
    #[prost(uint32, tag = "5")]
    pub ipv4: u32,
    /// 分配该 IPv4 的时间，续签时保持不变，用于解决地址冲突。
    #[prost(uint64, tag = "6")]
    pub assigned_at: u64,
    #[prost(uint64, tag = "7")]
    pub version: u64,
    #[prost(uint64, tag = "8")]
    pub issued: u64,
    #[prost(uint64, tag = "9")]
    pub expires: u64,
    /// 该设备使用的邀请，用于判断邀请是否已被占用。
    #[prost(bytes = "vec", tag = "10")]
    pub invite: Vec<u8>,
    /// 管理员批准该设备发布的物理网段（设计文档 8.5）。
    #[prost(message, repeated, tag = "11")]
    pub subnets: Vec<Subnet>,
}

/// IPv4 网段。
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Message)]
pub struct Subnet {
    #[prost(uint32, tag = "1")]
    pub ip: u32,
    #[prost(uint32, tag = "2")]
    pub prefix: u32,
}

impl Subnet {
    fn mask(&self) -> u32 {
        u32::MAX.checked_shl(32 - self.prefix.min(32)).unwrap_or(0)
    }

    /// 网段地址与前缀长度一致，且不是整个地址空间。
    pub fn valid(&self) -> bool {
        (1..=32).contains(&self.prefix) && self.ip & !self.mask() == 0
    }

    pub fn contains(&self, ip: std::net::Ipv4Addr) -> bool {
        u32::from(ip) & self.mask() == self.ip
    }

    pub fn overlaps(&self, other: &Self) -> bool {
        let mask = self.mask() & other.mask();
        self.ip & mask == other.ip & mask
    }
}

impl std::fmt::Display for Subnet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", std::net::Ipv4Addr::from(self.ip), self.prefix)
    }
}

impl std::str::FromStr for Subnet {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (ip, prefix) = s.split_once('/').ok_or("格式应为 192.168.1.0/24")?;
        let ip: std::net::Ipv4Addr = ip.parse().map_err(|_| "IPv4 地址无效")?;
        let prefix: u32 = prefix.parse().map_err(|_| "前缀长度无效")?;
        let subnet = Self { ip: ip.into(), prefix };
        if !subnet.valid() {
            return Err(format!("{s} 不是网段地址，或前缀长度不在 1 到 32 之间"));
        }
        Ok(subnet)
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct MemberRevoke {
    #[prost(bytes = "vec", tag = "1")]
    pub device: Vec<u8>,
    #[prost(uint64, tag = "2")]
    pub created: u64,
}

#[derive(Clone, PartialEq, Message)]
pub struct InviteGrant {
    #[prost(bytes = "vec", tag = "1")]
    pub invite: Vec<u8>,
    /// 预授权：持有链接即可加入，无需批准。
    #[prost(bool, tag = "2")]
    pub preauthorized: bool,
    #[prost(uint64, tag = "3")]
    pub created: u64,
    #[prost(uint64, tag = "4")]
    pub expires: u64,
    #[prost(string, tag = "5")]
    pub name: String,
    #[prost(string, tag = "6")]
    pub owner: String,
    #[prost(uint32, tag = "7")]
    pub ipv4: u32,
    /// 受邀设备投递申请的节点，所有管理员都要留意。
    #[prost(message, repeated, tag = "8")]
    pub nodes: Vec<NodeRef>,
}

#[derive(Clone, PartialEq, Message)]
pub struct InviteRevoke {
    #[prost(bytes = "vec", tag = "1")]
    pub invite: Vec<u8>,
}

/// 受邀设备用邀请私钥签名的申请。预授权邀请下即为临时凭证。
#[derive(Clone, PartialEq, Message)]
pub struct InviteClaim {
    #[prost(bytes = "vec", tag = "1")]
    pub device: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub box_key: Vec<u8>,
    #[prost(string, tag = "3")]
    pub name: String,
    #[prost(uint64, tag = "4")]
    pub created: u64,
}

/// 一个可用的节点：公钥、地址和访问口令。
#[derive(Clone, PartialEq, Eq, Hash, Message)]
pub struct NodeRef {
    #[prost(bytes = "vec", tag = "1")]
    pub id: Vec<u8>,
    #[prost(string, repeated, tag = "2")]
    pub addrs: Vec<String>,
    #[prost(string, tag = "3")]
    pub password: String,
}

impl NodeRef {
    pub fn new(id: PublicKey, addrs: Vec<String>, password: String) -> Self {
        Self { id: id.as_bytes().to_vec(), addrs, password }
    }

    pub fn key(&self) -> Option<PublicKey> {
        PublicKey::from_slice(&self.id)
    }
}

/// 允许使用哪些转发。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum RelayMode {
    /// 直连、同网络设备和其他节点均可。
    Any = 0,
    /// 只允许同网络设备转发。
    Members = 1,
    /// 只允许直连。
    None = 2,
}

impl RelayMode {
    /// 两端设置不同时，取更严格的一个。
    pub fn stricter(self, other: Self) -> Self {
        self.max(other)
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct Policy {
    #[prost(uint64, tag = "1")]
    pub version: u64,
    #[prost(message, repeated, tag = "2")]
    pub nodes: Vec<NodeRef>,
    #[prost(enumeration = "RelayMode", tag = "3")]
    pub relay: i32,
    /// 只使用 `nodes` 和同网络设备，不使用公共节点。
    #[prost(bool, tag = "4")]
    pub own_nodes_only: bool,
    /// 成员证书有效天数，0 表示默认值。
    #[prost(uint32, tag = "5")]
    pub cert_days: u32,
    /// 默认拒绝，只放行 `rules` 允许的访问（设计文档 8.4）。
    #[prost(bool, tag = "6")]
    pub default_deny: bool,
    #[prost(message, repeated, tag = "7")]
    pub rules: Vec<Rule>,
    /// 转发广播和组播（设计文档 8.5）。
    #[prost(bool, tag = "8")]
    pub broadcast: bool,
    /// 除 mDNS 和 SSDP 外，另外转发的 UDP 广播端口。
    #[prost(uint32, repeated, tag = "9")]
    pub broadcast_ports: Vec<u32>,
}

/// 访问规则：允许 `from` 访问 `to` 的指定协议和端口。
#[derive(Clone, PartialEq, Message)]
pub struct Rule {
    #[prost(message, optional, tag = "1")]
    pub from: Option<Selector>,
    #[prost(message, optional, tag = "2")]
    pub to: Option<Selector>,
    #[prost(enumeration = "Protocol", tag = "3")]
    pub protocol: i32,
    /// 目标端口，为空表示全部。对 ICMP 无意义。
    #[prost(message, repeated, tag = "4")]
    pub ports: Vec<PortRange>,
}

/// 按设备或归属标签选择，均为空表示任意设备。
#[derive(Clone, PartialEq, Message)]
pub struct Selector {
    #[prost(bytes = "vec", tag = "1")]
    pub device: Vec<u8>,
    #[prost(string, tag = "2")]
    pub owner: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum Protocol {
    Any = 0,
    Tcp = 1,
    Udp = 2,
    Icmp = 3,
}

#[derive(Clone, Copy, PartialEq, Eq, Message)]
pub struct PortRange {
    #[prost(uint32, tag = "1")]
    pub first: u32,
    #[prost(uint32, tag = "2")]
    pub last: u32,
}

/// 寻址密钥，分别加密给每位成员。同一密钥可分多条记录发布。
#[derive(Clone, PartialEq, Message)]
pub struct DiscoveryKeys {
    #[prost(bytes = "vec", tag = "1")]
    pub key_id: Vec<u8>,
    #[prost(uint64, tag = "2")]
    pub version: u64,
    #[prost(uint64, tag = "3")]
    pub created: u64,
    #[prost(message, repeated, tag = "4")]
    pub sealed: Vec<SealedKey>,
}

#[derive(Clone, PartialEq, Message)]
pub struct SealedKey {
    #[prost(bytes = "vec", tag = "1")]
    pub device: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub data: Vec<u8>,
}

/// 设备自己发布的在线信息。每台设备只保留最新一条。
#[derive(Clone, PartialEq, Message)]
pub struct Presence {
    #[prost(uint64, tag = "1")]
    pub time: u64,
    /// 当前驻留的节点。
    #[prost(message, repeated, tag = "2")]
    pub nodes: Vec<NodeRef>,
    /// 愿意为同网络设备转发。
    #[prost(bool, tag = "3")]
    pub relay: bool,
    /// 本机已开启转发、愿意让其他成员访问的网段。须由管理员写入成员证书才生效，
    /// 未批准的即为申请。
    #[prost(message, repeated, tag = "4")]
    pub subnets: Vec<Subnet>,
}

fn signed_bytes(network: &PublicKey, body: &[u8]) -> Vec<u8> {
    [SIGN_DOMAIN, network.as_bytes(), body].concat()
}

impl SignedRecord {
    pub fn sign(network: &PublicKey, key: &SecretKey, prev: Option<RecordId>, kind: Kind) -> Self {
        let prev = prev.map(|p| p.0.to_vec()).unwrap_or_default();
        let body = Body { prev, kind: Some(kind) }.encode_to_vec();
        let signature = key.sign(&signed_bytes(network, &body)).to_vec();
        Self { signer: key.public().as_bytes().to_vec(), signature, body }
    }

    /// 验证签名并解析内容。是否有权签发由 [`RecordSet`] 判断。
    pub fn verify(&self, network: &PublicKey) -> Result<Entry, RecordError> {
        if self.body.len() > MAX_RECORD {
            return Err(RecordError::Malformed);
        }
        let signer = PublicKey::from_slice(&self.signer).ok_or(RecordError::Malformed)?;
        if !signer.verify(&signed_bytes(network, &self.body), &self.signature) {
            return Err(RecordError::BadSignature);
        }
        let body = Body::decode(&self.body[..]).map_err(|_| RecordError::Malformed)?;
        let prev = match body.prev.len() {
            0 => None,
            _ => Some(RecordId(body.prev.try_into().map_err(|_| RecordError::Malformed)?)),
        };
        let kind = body.kind.ok_or(RecordError::Malformed)?;
        Ok(Entry { signer, prev, kind, raw: self.clone() })
    }

    /// 不含签名，因此同一内容只有一个编号。
    pub fn id(&self) -> RecordId {
        RecordId(sha256(&[SIGN_DOMAIN, &self.signer, &self.body]))
    }
}

/// 签名有效的记录。
#[derive(Debug, Clone)]
pub struct Entry {
    pub signer: PublicKey,
    pub prev: Option<RecordId>,
    pub kind: Kind,
    pub raw: SignedRecord,
}

/// 一个网络的全部记录。内容相同的两个集合，推导出的状态必然相同。
#[derive(Debug, Clone)]
pub struct RecordSet {
    network: PublicKey,
    records: BTreeMap<RecordId, Entry>,
    total: usize,
}

impl RecordSet {
    pub fn new(network: PublicKey) -> Self {
        Self { network, records: BTreeMap::new(), total: 0 }
    }

    pub fn network(&self) -> PublicKey {
        self.network
    }

    pub fn iter(&self) -> impl Iterator<Item = (&RecordId, &Entry)> {
        self.records.iter()
    }

    pub fn contains(&self, id: &RecordId) -> bool {
        self.records.contains_key(id)
    }

    pub fn get(&self, id: &RecordId) -> Option<&Entry> {
        self.records.get(id)
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// 集合的摘要，相同则无需同步。
    pub fn digest(&self) -> [u8; 32] {
        let ids: Vec<&[u8]> = self.records.keys().map(|k| &k.0[..]).collect();
        sha256(&ids)
    }

    /// 曾经被网络密钥授权过的管理员，无论是否已撤销。
    fn ever_admin(&self, key: &PublicKey) -> bool {
        self.records.values().any(|e| matches!(&e.kind, Kind::AdminGrant(g) if g.device == key.as_bytes()))
    }

    /// 签发者是否属于能签发这类记录的角色。是否仍然有效由状态推导决定。
    fn authorized(&self, e: &Entry) -> bool {
        match &e.kind {
            Kind::Genesis(_) | Kind::AdminGrant(_) | Kind::AdminRevoke(_) => e.signer == self.network,
            Kind::InviteClaim(_) => self.records.values().any(
                |g| matches!(&g.kind, Kind::InviteGrant(g) if g.preauthorized && g.invite == e.signer.as_bytes()),
            ),
            Kind::Presence(_) => self.records.values().any(|r| match &r.kind {
                Kind::MemberCert(c) => c.device == e.signer.as_bytes(),
                Kind::InviteClaim(c) => c.device == e.signer.as_bytes(),
                _ => false,
            }),
            _ => self.ever_admin(&e.signer),
        }
    }

    /// 加入一条记录，返回是否为新内容。
    pub fn insert(&mut self, record: &SignedRecord) -> Result<bool, RecordError> {
        let id = record.id();
        if self.records.contains_key(&id) {
            return Ok(false);
        }
        let entry = record.verify(&self.network)?;
        if !self.authorized(&entry) {
            return Err(RecordError::Unauthorized);
        }
        let mut replaced = None;
        if let Kind::Presence(new) = &entry.kind {
            let old = self.records.iter().find_map(|(old_id, e)| match &e.kind {
                Kind::Presence(p) if e.signer == entry.signer => Some((*old_id, p.time)),
                _ => None,
            });
            if let Some((old_id, time)) = old {
                if (time, old_id) >= (new.time, id) {
                    return Ok(false);
                }
                replaced = Some(old_id);
            }
        }
        let size = record.body.len();
        if self.records.len() >= MAX_RECORDS || self.total + size > MAX_TOTAL {
            return Err(RecordError::Full);
        }
        if let Some(old) = replaced.and_then(|id| self.records.remove(&id)) {
            self.total -= old.raw.body.len();
        }
        self.total += size;
        self.records.insert(id, entry);
        Ok(true)
    }

    /// 加入一批顺序任意的记录，返回新增的部分和未能加入的数量。
    pub fn insert_all(&mut self, records: &[SignedRecord]) -> (Vec<SignedRecord>, usize) {
        let mut added = Vec::new();
        let mut left: Vec<&SignedRecord> = records.iter().collect();
        loop {
            let before = left.len();
            left.retain(|r| match self.insert(r) {
                Ok(true) => {
                    added.push((*r).clone());
                    false
                }
                Ok(false) => false,
                // 授权它的记录可能排在后面
                Err(RecordError::Unauthorized) => true,
                Err(_) => false,
            });
            if left.is_empty() || left.len() == before {
                return (added, left.len());
            }
        }
    }

    /// 撤回刚加入、尚未告知任何人的记录。已经公开的记录不能撤回，否则各设备的集合不一致。
    pub fn retract(&mut self, id: &RecordId) {
        if let Some(e) = self.records.remove(id) {
            self.total -= e.raw.body.len();
        }
    }

    /// 签发者的最新记录，作为下一条记录的 `prev`。
    pub fn head(&self, signer: &PublicKey) -> Option<RecordId> {
        let mine = || {
            self.records.iter().filter(|(_, e)| e.signer == *signer && !matches!(e.kind, Kind::Presence(_)))
        };
        let referenced: HashSet<_> = mine().filter_map(|(_, e)| e.prev).collect();
        mine().map(|(id, _)| *id).find(|id| !referenced.contains(id))
    }

    /// 已知存在但尚未收到的记录数量。
    pub fn missing(&self) -> usize {
        self.records.values().filter_map(|e| e.prev).filter(|p| !self.records.contains_key(p)).count()
    }

    /// 签发一条记录并加入集合。
    pub fn issue(&mut self, key: &SecretKey, kind: Kind) -> Result<SignedRecord, RecordError> {
        let prev = match kind {
            Kind::Presence(_) | Kind::InviteClaim(_) => None,
            _ => self.head(&key.public()),
        };
        let record = SignedRecord::sign(&self.network, key, prev, kind);
        self.insert(&record)?;
        Ok(record)
    }
}

pub fn ipv4(raw: u32) -> Option<Ipv4Addr> {
    (raw != 0).then(|| Ipv4Addr::from(raw))
}
