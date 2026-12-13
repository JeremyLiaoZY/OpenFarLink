//! Ed25519 密钥。设备公钥就是设备身份，网络公钥就是网络 ID（设计文档 4.1）。

use std::{fmt, fs, io, path::Path, str::FromStr, sync::Arc};

use ring::{
    rand::{SecureRandom, SystemRandom},
    signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey},
};
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    sign::CertifiedKey,
};

/// Ed25519 公钥的 SubjectPublicKeyInfo 前缀，后接 32 字节公钥。
const SPKI_PREFIX: [u8; 12] = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
/// Ed25519 私钥的 PKCS#8 前缀，后接 32 字节种子。
const PKCS8_PREFIX: [u8; 16] =
    [0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("密钥格式错误，应为 64 个十六进制字符")]
    Format,
    #[error("读写密钥文件失败：{0}")]
    Io(#[from] io::Error),
    #[error("恢复短语无效，应为 24 个英文单词")]
    Phrase,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PublicKey([u8; 32]);

impl PublicKey {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        bytes.try_into().ok().map(Self)
    }

    pub fn verify(&self, msg: &[u8], signature: &[u8]) -> bool {
        UnparsedPublicKey::new(&ED25519, &self.0).verify(msg, signature).is_ok()
    }

    /// 供人工核对的简短指纹，例如 `1a2b-3c4d-5e6f-7081`。
    pub fn fingerprint(&self) -> String {
        let hash = crate::sha256(&[b"openfarlink/fingerprint", &self.0]);
        let groups: Vec<_> = hash[..8].chunks(2).map(|c| format!("{:02x}{:02x}", c[0], c[1])).collect();
        groups.join("-")
    }

    pub fn to_spki(&self) -> Vec<u8> {
        [&SPKI_PREFIX[..], &self.0].concat()
    }

    pub fn from_spki(der: &[u8]) -> Option<Self> {
        der.strip_prefix(&SPKI_PREFIX)?.try_into().ok().map(Self)
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

/// 日志中只显示前 8 位。
impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0[..4].iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

impl FromStr for PublicKey {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Error> {
        parse_hex(s).map(Self)
    }
}

#[derive(Clone)]
pub struct SecretKey {
    seed: [u8; 32],
    public: PublicKey,
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretKey({:?})", self.public)
    }
}

impl SecretKey {
    pub fn generate() -> Self {
        let mut seed = [0; 32];
        SystemRandom::new().fill(&mut seed).expect("系统随机数不可用");
        Self::from_seed(seed)
    }

    pub fn from_seed(seed: [u8; 32]) -> Self {
        let pair = Ed25519KeyPair::from_seed_unchecked(&seed).expect("种子长度固定");
        let public = PublicKey(pair.public_key().as_ref().try_into().expect("公钥长度固定"));
        Self { seed, public }
    }

    pub fn public(&self) -> PublicKey {
        self.public
    }

    pub fn seed(&self) -> &[u8; 32] {
        &self.seed
    }

    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        let pair = Ed25519KeyPair::from_seed_unchecked(&self.seed).expect("种子长度固定");
        pair.sign(msg).as_ref().try_into().expect("签名长度固定")
    }

    /// 24 个单词的恢复短语（BIP-39 英文词表）。
    pub fn to_phrase(&self) -> String {
        bip39::Mnemonic::from_entropy(&self.seed).expect("种子长度有效").to_string()
    }

    pub fn from_phrase(phrase: &str) -> Result<Self, Error> {
        let words: Vec<_> = phrase.split_whitespace().map(str::to_lowercase).collect();
        let m = bip39::Mnemonic::parse_normalized(&words.join(" ")).map_err(|_| Error::Phrase)?;
        m.to_entropy().try_into().map(Self::from_seed).map_err(|_| Error::Phrase)
    }

    pub fn load(path: &Path) -> Result<Self, Error> {
        parse_hex(fs::read_to_string(path)?.trim()).map(Self::from_seed)
    }

    /// 不覆盖已有文件。Unix 上仅所有者可读，Windows 上继承所在目录的权限。
    pub fn save(&self, path: &Path) -> Result<(), Error> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let hex: String = self.seed.iter().map(|b| format!("{b:02x}")).collect();
        io::Write::write_all(&mut opts.open(path)?, format!("{hex}\n").as_bytes())?;
        Ok(())
    }

    /// 供 TLS 原始公钥认证（RFC 7250）使用。
    pub fn certified_key(&self) -> Arc<CertifiedKey> {
        let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from([&PKCS8_PREFIX[..], &self.seed].concat()));
        let key = rustls::crypto::ring::sign::any_eddsa_type(&match der {
            PrivateKeyDer::Pkcs8(k) => k,
            _ => unreachable!(),
        })
        .expect("自行构造的 PKCS#8 有效");
        Arc::new(CertifiedKey::new(vec![CertificateDer::from(self.public.to_spki())], key))
    }
}

fn parse_hex(s: &str) -> Result<[u8; 32], Error> {
    if s.len() != 64 || !s.is_ascii() {
        return Err(Error::Format);
    }
    let mut out = [0; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|_| Error::Format)?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc8032_vector() {
        let seed = parse_hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60").unwrap();
        let public = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
        let key = SecretKey::from_seed(seed);
        assert_eq!(key.public().to_string(), public);
        let spki = key.certified_key().cert[0].to_vec();
        assert_eq!(PublicKey::from_spki(&spki), Some(key.public()));
        assert_eq!(key.certified_key().key.public_key().unwrap().as_ref(), spki);
    }

    #[test]
    fn phrase_roundtrip() {
        let key = SecretKey::generate();
        let phrase = key.to_phrase();
        assert_eq!(phrase.split(' ').count(), 24);
        let messy = format!("  {}\n", phrase.to_uppercase().replace(' ', "  "));
        assert_eq!(SecretKey::from_phrase(&messy).unwrap().public(), key.public());
        // 调换单词后校验和几乎必然不符，且绝不会得到同一密钥
        let mut words: Vec<_> = phrase.split(' ').collect();
        words.reverse();
        assert!(SecretKey::from_phrase(&words.join(" ")).map_or(true, |k| k.public() != key.public()));
        assert!(SecretKey::from_phrase("abandon abandon").is_err());
    }

    #[test]
    fn signatures() {
        let key = SecretKey::generate();
        let sig = key.sign(b"a");
        assert!(key.public().verify(b"a", &sig));
        assert!(!key.public().verify(b"b", &sig));
        assert!(!SecretKey::generate().public().verify(b"a", &sig));
    }

    #[test]
    fn save_never_overwrites() {
        let path = std::env::temp_dir().join(format!("ofl-key-{}", std::process::id()));
        let key = SecretKey::generate();
        key.save(&path).unwrap();
        assert_eq!(SecretKey::load(&path).unwrap().public(), key.public());
        assert!(SecretKey::generate().save(&path).is_err());
        fs::remove_file(path).unwrap();
        assert!("zz".repeat(32).parse::<PublicKey>().is_err());
    }
}
