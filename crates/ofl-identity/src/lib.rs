//! 密钥、成员记录、邀请与端到端加密（设计文档第 4、5 节）。
//!
//! 不读写网络和时钟。除密钥文件外也不读写磁盘，当前时间由调用方传入。

mod discovery;
pub mod invite;
mod key;
pub mod pair;
pub mod record;
mod seal;
pub mod state;

pub use discovery::DiscoveryKey;
pub use invite::{AdminContact, InviteLink, JoinResponse, Preauthorized};
pub use key::{Error, PublicKey, SecretKey};
pub use record::{NodeRef, PortRange, Protocol, RecordId, RecordSet, Rule, Selector, SignedRecord, Subnet};
pub use seal::{BoxPublic, BoxSecret};
pub use state::{Invite, Member, MemberKind, Standing, View};

use ring::{
    digest, hmac,
    rand::{SecureRandom, SystemRandom},
};

pub fn random<const N: usize>() -> [u8; N] {
    let mut out = [0; N];
    SystemRandom::new().fill(&mut out).expect("系统随机数不可用");
    out
}

pub(crate) fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut ctx = digest::Context::new(&digest::SHA256);
    parts.iter().for_each(|p| ctx.update(p));
    ctx.finish().as_ref().try_into().expect("哈希长度固定")
}

pub(crate) fn hmac256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut ctx = hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA256, key));
    parts.iter().for_each(|p| ctx.update(p));
    ctx.sign().as_ref().try_into().expect("MAC 长度固定")
}
