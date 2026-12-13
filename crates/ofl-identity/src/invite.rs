//! 邀请链接与加入流程中经信箱传递的内容（设计文档 5.1 至 5.3）。

use data_encoding::BASE64URL_NOPAD;
use prost::Message;

use crate::{
    BoxPublic, BoxSecret, DiscoveryKey, NodeRef, PublicKey, SecretKey, SignedRecord, hmac256,
    record::{InviteClaim, Kind},
};

/// 敏感内容放在 `#` 之后，以免被网页服务器或日志记录。
const PREFIX: &str = "openfarlink://join#";
/// 信箱单封上限。
pub const MAX_MAIL: usize = 16 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum InviteError {
    #[error("不是有效的邀请链接，请检查是否复制完整")]
    Malformed,
    #[error("邀请链接由更新版本的程序生成，请升级")]
    Version,
}

#[derive(Clone, PartialEq, Message)]
struct Wire {
    #[prost(uint32, tag = "1")]
    version: u32,
    #[prost(bytes = "vec", tag = "2")]
    network: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    secret: Vec<u8>,
    #[prost(string, tag = "4")]
    name: String,
    #[prost(uint64, tag = "5")]
    expires: u64,
    #[prost(message, repeated, tag = "6")]
    admins: Vec<WireAdmin>,
    #[prost(message, repeated, tag = "7")]
    nodes: Vec<NodeRef>,
    /// 以下仅预授权邀请包含。
    #[prost(bytes = "vec", tag = "8")]
    discovery_key: Vec<u8>,
    #[prost(message, repeated, tag = "9")]
    records: Vec<SignedRecord>,
}

#[derive(Clone, PartialEq, Message)]
struct WireAdmin {
    #[prost(bytes = "vec", tag = "1")]
    device: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    box_key: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdminContact {
    pub device: PublicKey,
    pub box_key: BoxPublic,
}

/// 预授权邀请附带的内容，使受邀设备不等管理员即可加入。
#[derive(Debug, Clone, PartialEq)]
pub struct Preauthorized {
    pub discovery_key: DiscoveryKey,
    /// 网络信息、管理员授权和邀请授权。
    pub records: Vec<SignedRecord>,
}

#[derive(Debug, Clone)]
pub struct InviteLink {
    pub network: PublicKey,
    pub secret: SecretKey,
    /// 仅供加入前显示。
    pub name: String,
    pub expires: u64,
    pub admins: Vec<AdminContact>,
    pub nodes: Vec<NodeRef>,
    pub preauthorized: Option<Preauthorized>,
}

impl InviteLink {
    pub fn encode(&self) -> String {
        let (key, records) = match &self.preauthorized {
            Some(p) => (p.discovery_key.as_bytes().to_vec(), p.records.clone()),
            None => Default::default(),
        };
        let admin = |a: &AdminContact| WireAdmin {
            device: a.device.as_bytes().to_vec(),
            box_key: a.box_key.as_bytes().to_vec(),
        };
        let wire = Wire {
            version: 1,
            network: self.network.as_bytes().to_vec(),
            secret: self.secret.seed().to_vec(),
            name: self.name.clone(),
            expires: self.expires,
            admins: self.admins.iter().map(admin).collect(),
            nodes: self.nodes.clone(),
            discovery_key: key,
            records,
        };
        format!("{PREFIX}{}", BASE64URL_NOPAD.encode(&wire.encode_to_vec()))
    }

    pub fn decode(link: &str) -> Result<Self, InviteError> {
        use InviteError::Malformed;
        let compact: String = link.split_whitespace().collect();
        let data = compact.strip_prefix(PREFIX).ok_or(Malformed)?;
        let raw = BASE64URL_NOPAD.decode(data.as_bytes()).map_err(|_| Malformed)?;
        let w = Wire::decode(&raw[..]).map_err(|_| Malformed)?;
        if w.version != 1 {
            return Err(if w.version == 0 { Malformed } else { InviteError::Version });
        }
        let admins = w
            .admins
            .iter()
            .filter_map(|a| {
                Some(AdminContact {
                    device: PublicKey::from_slice(&a.device)?,
                    box_key: BoxPublic::from_slice(&a.box_key)?,
                })
            })
            .collect();
        let preauthorized = match w.records.is_empty() {
            true => None,
            false => Some(Preauthorized {
                discovery_key: DiscoveryKey::from_slice(&w.discovery_key).ok_or(Malformed)?,
                records: w.records,
            }),
        };
        Ok(Self {
            network: PublicKey::from_slice(&w.network).ok_or(Malformed)?,
            secret: SecretKey::from_seed(w.secret.try_into().map_err(|_| Malformed)?),
            name: crate::state::clean_name(&w.name),
            expires: w.expires,
            admins,
            nodes: w.nodes,
            preauthorized,
        })
    }

    /// 用邀请私钥签名的申请。
    pub fn claim(&self, device: PublicKey, box_key: BoxPublic, name: &str, now: u64) -> SignedRecord {
        let claim = InviteClaim {
            device: device.as_bytes().to_vec(),
            box_key: box_key.as_bytes().to_vec(),
            name: name.to_string(),
            created: now,
        };
        SignedRecord::sign(&self.network, &self.secret, None, Kind::InviteClaim(claim))
    }
}

/// 信箱地址由邀请公钥推导。协助节点不知道该公钥，无法得知信箱用途。
pub fn request_mailbox(network: &PublicKey, invite: &PublicKey) -> [u8; 32] {
    hmac256(invite.as_bytes(), &[b"openfarlink/mailbox/request", network.as_bytes()])
}

/// 每台设备的回信使用单独的信箱。
pub fn response_mailbox(network: &PublicKey, invite: &PublicKey, device: &PublicKey) -> [u8; 32] {
    let parts: [&[u8]; 3] = [b"openfarlink/mailbox/response", network.as_bytes(), device.as_bytes()];
    hmac256(invite.as_bytes(), &parts)
}

fn mail_info(label: &[u8], network: &PublicKey, invite: &PublicKey) -> Vec<u8> {
    [label, network.as_bytes(), invite.as_bytes()].concat()
}

/// 把申请加密给一位管理员。
pub fn seal_request(link: &InviteLink, to: &AdminContact, claim: &SignedRecord) -> Option<Vec<u8>> {
    let info = mail_info(b"openfarlink/join-request", &link.network, &link.secret.public());
    to.box_key.seal(&info, &claim.encode_to_vec())
}

/// 解密申请并验证邀请签名。不是发给本机的申请返回 `None`。
pub fn open_request(
    secret: &BoxSecret,
    network: &PublicKey,
    invite: &PublicKey,
    mail: &[u8],
) -> Option<(InviteClaim, SignedRecord)> {
    let plain = secret.open(&mail_info(b"openfarlink/join-request", network, invite), mail)?;
    let record = SignedRecord::decode(&plain[..]).ok()?;
    let entry = record.verify(network).ok()?;
    match entry.kind {
        Kind::InviteClaim(c) if entry.signer == *invite => Some((c, record)),
        _ => None,
    }
}

/// 管理员对申请的答复。批准时附带验证成员身份所需的记录。
#[derive(Clone, PartialEq, Message)]
pub struct JoinResponse {
    #[prost(bool, tag = "1")]
    pub approved: bool,
    #[prost(message, repeated, tag = "2")]
    pub records: Vec<SignedRecord>,
}

impl JoinResponse {
    /// 超过信箱上限时返回 `None`。
    pub fn seal(&self, network: &PublicKey, invite: &PublicKey, to: &BoxPublic) -> Option<Vec<u8>> {
        to.seal(&mail_info(b"openfarlink/join-response", network, invite), &self.encode_to_vec())
            .filter(|m| m.len() <= MAX_MAIL)
    }

    pub fn open(secret: &BoxSecret, network: &PublicKey, invite: &PublicKey, mail: &[u8]) -> Option<Self> {
        let plain = secret.open(&mail_info(b"openfarlink/join-response", network, invite), mail)?;
        Self::decode(&plain[..]).ok()
    }
}
