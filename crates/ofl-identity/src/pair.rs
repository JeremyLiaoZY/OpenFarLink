//! 配对短码（设计文档 5.4）：两台设备都在手边时，管理员设备显示 10 位数字，新设备输入即可加入。
//!
//! 前 4 位是信道号，决定双方在哪个信箱、哪个局域网信道交换消息，经手的节点能看到；
//! 后 6 位是口令，只作为 SPAKE2 的输入，不以任何形式发出。旁观者和节点只能在线猜口令：
//! 每猜一次都要真的与一方跑一轮协议。管理员一方只接受第一个回复，验证失败即作废短码；
//! 新设备一方最多回复 [`MAX_REPLIES`] 个邀约。
//!
//! 流程：
//! 1. 管理员设备发出邀约（SPAKE2 的第一条消息）。
//! 2. 新设备回复 SPAKE2 的第二条消息，并用协商出的密钥加密自己的设备公钥和设备名。
//!    管理员设备能解开，即证明对方知道口令。
//! 3. 管理员设备签发证书，把加入所需的记录加密后发回，新设备据此直接加入，不再经过申请和批准。

use prost::{Message, Oneof};
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use spake2::{Ed25519Group, Identity, Password, Spake2};

use crate::{BoxPublic, PublicKey, SignedRecord, hmac256, random, sha256};

/// 短码的有效期（秒）。
pub const CODE_VALID: u64 = 600;
/// 新设备最多回复的邀约数。信道中可能有过期的、他人的或伪造的邀约，每个回复都给发出者一次猜口令的机会。
pub const MAX_REPLIES: usize = 4;
/// 比这更早发出的邀约不予理会。发出时间未经认证，只用来跳过过期的邀约。
const OFFER_FRESH: u64 = CODE_VALID + 300;
const VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PairCode {
    channel: u16,
    password: u32,
}

impl PairCode {
    pub fn generate() -> Self {
        let n = u64::from_le_bytes(random()) % 10_000_000_000;
        Self { channel: (n / 1_000_000) as u16, password: (n % 1_000_000) as u32 }
    }

    /// 只接受 10 位数字，允许其间有空格和连字符。
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        if !text.chars().all(|c| c.is_ascii_digit() || c == ' ' || c == '-') {
            return None;
        }
        let digits: String = text.chars().filter(char::is_ascii_digit).collect();
        if digits.len() != 10 {
            return None;
        }
        let n: u64 = digits.parse().ok()?;
        Some(Self { channel: (n / 1_000_000) as u16, password: (n % 1_000_000) as u32 })
    }

    /// 按 4、3、3 分组显示，便于读出和输入。
    pub fn display(&self) -> String {
        let p = self.password;
        format!("{:04} {:03} {:03}", self.channel, p / 1000, p % 1000)
    }

    /// 双方交换消息的信箱地址，只由信道号决定。
    pub fn mailbox(&self) -> [u8; 32] {
        sha256(&[b"openfarlink/pair-mailbox", format!("{:04}", self.channel).as_bytes()])
    }

    fn password(&self) -> Password {
        Password::new(format!("{:04}{:06}", self.channel, self.password).as_bytes())
    }
}

fn ids() -> (Identity, Identity) {
    (Identity::new(b"openfarlink/pair-host"), Identity::new(b"openfarlink/pair-guest"))
}

#[derive(Clone, PartialEq, Message)]
struct Wire {
    #[prost(uint32, tag = "1")]
    version: u32,
    #[prost(oneof = "Body", tags = "2, 3, 4")]
    body: Option<Body>,
}

#[derive(Clone, PartialEq, Oneof)]
enum Body {
    #[prost(message, tag = "2")]
    Offer(Offer),
    #[prost(message, tag = "3")]
    Reply(Reply),
    #[prost(message, tag = "4")]
    Grant(Grant),
}

#[derive(Clone, PartialEq, Message)]
struct Offer {
    #[prost(bytes = "vec", tag = "1")]
    pake: Vec<u8>,
    /// 发出时间（Unix 秒）。
    #[prost(uint64, tag = "2")]
    created: u64,
}

#[derive(Clone, PartialEq, Message)]
struct Reply {
    /// 所回复邀约的 SPAKE2 消息的哈希。
    #[prost(bytes = "vec", tag = "1")]
    offer: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pake: Vec<u8>,
    /// 加密的 [`GuestInfo`]。
    #[prost(bytes = "vec", tag = "3")]
    sealed: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
struct Grant {
    /// 所答复回复的 SPAKE2 消息的哈希。
    #[prost(bytes = "vec", tag = "1")]
    reply: Vec<u8>,
    /// 加密的 [`GrantBody`]。
    #[prost(bytes = "vec", tag = "2")]
    sealed: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
struct GuestInfo {
    #[prost(bytes = "vec", tag = "1")]
    device: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    box_key: Vec<u8>,
    #[prost(string, tag = "3")]
    name: String,
}

#[derive(Clone, PartialEq, Message)]
struct GrantBody {
    #[prost(bytes = "vec", tag = "1")]
    network: Vec<u8>,
    #[prost(message, repeated, tag = "2")]
    records: Vec<SignedRecord>,
}

fn encode(body: Body) -> Vec<u8> {
    Wire { version: VERSION, body: Some(body) }.encode_to_vec()
}

fn decode(data: &[u8]) -> Option<Body> {
    Wire::decode(data).ok().filter(|w| w.version == VERSION)?.body
}

/// 由 SPAKE2 的结果推导出两个方向各自的密钥，每个密钥只加密一条消息，因此 nonce 可以固定。
fn subkey(key: &[u8], direction: &[u8]) -> LessSafeKey {
    let k = hmac256(key, &[b"openfarlink/pair", direction]);
    LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, &k).expect("密钥长度固定"))
}

fn seal(key: &LessSafeKey, aad: &[u8], plain: &[u8]) -> Vec<u8> {
    let mut buf = plain.to_vec();
    key.seal_in_place_append_tag(Nonce::assume_unique_for_key([0; 12]), Aad::from(aad), &mut buf)
        .expect("长度在限制之内");
    buf
}

fn open(key: &LessSafeKey, aad: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
    let mut buf = sealed.to_vec();
    let plain = key.open_in_place(Nonce::assume_unique_for_key([0; 12]), Aad::from(aad), &mut buf).ok()?;
    Some(plain.to_vec())
}

fn digest(pake: &[u8]) -> [u8; 32] {
    sha256(&[b"openfarlink/pair-message", pake])
}

/// 管理员设备一方。
pub struct Host {
    pake: Option<Spake2<Ed25519Group>>,
    offer: [u8; 32],
    message: Vec<u8>,
}

/// 管理员设备收到回复的结果。
pub enum HostReply {
    /// 不是给本机的回复，或格式不对，忽略。
    Ignored,
    /// 对方不知道口令。短码随即作废。
    Wrong,
    Accepted(Accepted),
}

/// 已证明知道口令的新设备。
pub struct Accepted {
    pub device: PublicKey,
    pub box_key: BoxPublic,
    pub name: String,
    key: Vec<u8>,
    reply: [u8; 32],
}

impl Host {
    pub fn new(code: &PairCode, now: u64) -> Self {
        let (host, guest) = ids();
        let (pake, first) = Spake2::<Ed25519Group>::start_a(&code.password(), &host, &guest);
        let offer = digest(&first);
        let message = encode(Body::Offer(Offer { pake: first, created: now }));
        Self { pake: Some(pake), offer, message }
    }

    /// 需要投递并重发的邀约。
    pub fn offer(&self) -> &[u8] {
        &self.message
    }

    /// 是否仍在等待回复。只接受一个回复，无论验证成败。
    pub fn waiting(&self) -> bool {
        self.pake.is_some()
    }

    pub fn on_message(&mut self, data: &[u8]) -> HostReply {
        let Some(Body::Reply(r)) = decode(data) else { return HostReply::Ignored };
        if r.offer != self.offer || self.pake.is_none() {
            return HostReply::Ignored;
        }
        let pake = self.pake.take().expect("已检查");
        let Ok(key) = pake.finish(&r.pake) else { return HostReply::Wrong };
        let reply = digest(&r.pake);
        let info =
            open(&subkey(&key, b"guest"), &reply, &r.sealed).and_then(|p| GuestInfo::decode(&p[..]).ok());
        let parsed = info.and_then(|i| {
            Some((PublicKey::from_slice(&i.device)?, BoxPublic::from_slice(&i.box_key)?, i.name))
        });
        match parsed {
            Some((device, box_key, name)) => {
                HostReply::Accepted(Accepted { device, box_key, name, key, reply })
            }
            None => HostReply::Wrong,
        }
    }
}

impl Accepted {
    /// 加密发给新设备的记录。
    pub fn grant(&self, network: &PublicKey, records: Vec<SignedRecord>) -> Vec<u8> {
        let body = GrantBody { network: network.as_bytes().to_vec(), records }.encode_to_vec();
        let sealed = seal(&subkey(&self.key, b"host"), &self.reply, &body);
        encode(Body::Grant(Grant { reply: self.reply.to_vec(), sealed }))
    }
}

/// 新设备一方。
pub struct Guest {
    code: PairCode,
    info: Vec<u8>,
    sessions: Vec<Session>,
}

/// 已回复的一个邀约。
struct Session {
    offer: [u8; 32],
    reply: [u8; 32],
    key: Vec<u8>,
    message: Vec<u8>,
}

/// 管理员设备发来的、加入网络所需的内容。
#[derive(Debug, Clone, PartialEq)]
pub struct Granted {
    pub network: PublicKey,
    pub records: Vec<SignedRecord>,
}

impl Guest {
    pub fn new(code: PairCode, device: &PublicKey, box_key: &BoxPublic, name: &str) -> Self {
        let info = GuestInfo {
            device: device.as_bytes().to_vec(),
            box_key: box_key.as_bytes().to_vec(),
            name: name.to_string(),
        };
        Self { code, info: info.encode_to_vec(), sessions: Vec::new() }
    }

    /// 已发出的回复，需要重发。
    pub fn replies(&self) -> impl Iterator<Item = &[u8]> {
        self.sessions.iter().map(|s| &s.message[..])
    }

    /// 是否已回复了所能回复的全部邀约。
    pub fn exhausted(&self) -> bool {
        self.sessions.len() >= MAX_REPLIES
    }

    /// 处理信道中的消息。新的邀约返回需要投递的回复；收到管理员的答复返回其内容。
    pub fn on_message(&mut self, data: &[u8], now: u64) -> GuestEvent {
        match decode(data) {
            Some(Body::Offer(o)) => self.on_offer(o, now).map_or(GuestEvent::Ignored, GuestEvent::Reply),
            Some(Body::Grant(g)) => self.on_grant(g).map_or(GuestEvent::Ignored, GuestEvent::Granted),
            _ => GuestEvent::Ignored,
        }
    }

    fn on_offer(&mut self, o: Offer, now: u64) -> Option<Vec<u8>> {
        let offer = digest(&o.pake);
        if self.exhausted() || self.sessions.iter().any(|s| s.offer == offer) || o.created + OFFER_FRESH < now
        {
            return None;
        }
        let (host, guest) = ids();
        let (pake, second) = Spake2::<Ed25519Group>::start_b(&self.code.password(), &host, &guest);
        let key = pake.finish(&o.pake).ok()?;
        let reply = digest(&second);
        let sealed = seal(&subkey(&key, b"guest"), &reply, &self.info);
        let message = encode(Body::Reply(Reply { offer: offer.to_vec(), pake: second, sealed }));
        self.sessions.push(Session { offer, reply, key, message: message.clone() });
        Some(message)
    }

    fn on_grant(&self, g: Grant) -> Option<Granted> {
        let s = self.sessions.iter().find(|s| s.reply[..] == g.reply[..])?;
        let body = open(&subkey(&s.key, b"host"), &s.reply, &g.sealed)?;
        let body = GrantBody::decode(&body[..]).ok()?;
        Some(Granted { network: PublicKey::from_slice(&body.network)?, records: body.records })
    }
}

pub enum GuestEvent {
    Ignored,
    Reply(Vec<u8>),
    Granted(Granted),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SecretKey;

    fn guest(code: PairCode) -> (Guest, PublicKey) {
        let device = SecretKey::generate();
        let box_key = BoxPublic::from_slice(&[7; 32]).unwrap();
        (Guest::new(code, &device.public(), &box_key, "新电脑"), device.public())
    }

    #[test]
    fn code_format() {
        for _ in 0..100 {
            let c = PairCode::generate();
            assert_eq!(PairCode::parse(&c.display()), Some(c));
        }
        let c = PairCode::parse("0012-345 678").unwrap();
        assert_eq!(c.display(), "0012 345 678");
        assert_eq!(PairCode::parse(" 0012345678 "), Some(c));
        for bad in ["001234567", "00123456789", "0012a45678", "", "openfarlink://join#0012345678"] {
            assert_eq!(PairCode::parse(bad), None, "{bad}");
        }
        assert_eq!(c.mailbox(), PairCode::parse("0012999999").unwrap().mailbox(), "信箱只由信道号决定");
        assert_ne!(c.mailbox(), PairCode::parse("0013345678").unwrap().mailbox());
    }

    #[test]
    fn pairing_succeeds() {
        let code = PairCode::generate();
        let mut host = Host::new(&code, 1000);
        let (mut g, device) = guest(code);
        let GuestEvent::Reply(reply) = g.on_message(host.offer(), 1000) else { panic!("应回复邀约") };
        assert!(matches!(g.on_message(host.offer(), 1000), GuestEvent::Ignored), "同一邀约只回复一次");
        let HostReply::Accepted(a) = host.on_message(&reply) else { panic!("应接受") };
        assert_eq!((a.device, a.name.as_str()), (device, "新电脑"));
        assert!(!host.waiting());
        let network = SecretKey::generate().public();
        let grant = a.grant(&network, Vec::new());
        let GuestEvent::Granted(got) = g.on_message(&grant, 1000) else { panic!("应收到记录") };
        assert_eq!(got, Granted { network, records: Vec::new() });
    }

    #[test]
    fn wrong_password_burns_code() {
        let code = PairCode::parse("1234 567 890").unwrap();
        let mut host = Host::new(&code, 1000);
        let (mut wrong, _) = guest(PairCode::parse("1234 567 891").unwrap());
        let GuestEvent::Reply(reply) = wrong.on_message(host.offer(), 1000) else { panic!() };
        assert!(matches!(host.on_message(&reply), HostReply::Wrong));
        // 之后即使口令正确也不再接受
        let (mut right, _) = guest(code);
        let GuestEvent::Reply(reply) = right.on_message(host.offer(), 1000) else { panic!() };
        assert!(matches!(host.on_message(&reply), HostReply::Ignored));
    }

    #[test]
    fn guest_rejects_forged_grant() {
        let code = PairCode::generate();
        let host = Host::new(&code, 1000);
        let (mut g, _) = guest(code);
        let GuestEvent::Reply(_) = g.on_message(host.offer(), 1000) else { panic!() };
        // 冒充者用猜错的口令发出邀约，即使得到回复，也无法让新设备接受它的记录
        let mut fake = Host::new(&PairCode::generate(), 1000);
        let GuestEvent::Reply(reply) = g.on_message(fake.offer(), 1000) else { panic!() };
        assert!(matches!(fake.on_message(&reply), HostReply::Ignored | HostReply::Wrong));
        let forged = encode(Body::Grant(Grant { reply: digest(b"x").to_vec(), sealed: vec![0; 40] }));
        assert!(matches!(g.on_message(&forged, 1000), GuestEvent::Ignored));
    }

    #[test]
    fn guest_limits_replies_and_skips_stale_offers() {
        let code = PairCode::generate();
        let (mut g, _) = guest(code);
        let stale = Host::new(&code, 1000);
        assert!(matches!(g.on_message(stale.offer(), 1000 + OFFER_FRESH + 1), GuestEvent::Ignored));
        for _ in 0..MAX_REPLIES {
            let h = Host::new(&PairCode::generate(), 5000);
            assert!(matches!(g.on_message(h.offer(), 5000), GuestEvent::Reply(_)));
        }
        let h = Host::new(&code, 5000);
        assert!(matches!(g.on_message(h.offer(), 5000), GuestEvent::Ignored));
        assert!(g.exhausted());
        assert_eq!(g.replies().count(), MAX_REPLIES);
    }
}
