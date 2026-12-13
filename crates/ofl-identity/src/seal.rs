//! 端到端加密：HPKE（RFC 9180），X25519 + HKDF-SHA256 + ChaCha20-Poly1305。

use std::fmt;

use hpke::{
    Deserializable, Kem as _, OpModeR, OpModeS, Serializable, aead::ChaCha20Poly1305, kdf::HkdfSha256,
    kem::X25519HkdfSha256 as Kem,
};

use crate::{SecretKey, hmac256};

const ENC: usize = 32;

/// 加密公钥。
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct BoxPublic([u8; 32]);

impl fmt::Debug for BoxPublic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BoxPublic")
    }
}

impl BoxPublic {
    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        bytes.try_into().ok().map(Self)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// 只有对应私钥的持有者能解密。`info` 区分用途和上下文，双方必须一致。
    pub fn seal(&self, info: &[u8], plain: &[u8]) -> Option<Vec<u8>> {
        let to = <Kem as hpke::Kem>::PublicKey::from_bytes(&self.0).ok()?;
        let (enc, body) = hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, Kem>(
            &OpModeS::Base,
            &to,
            info,
            plain,
            b"",
        )
        .ok()?;
        Some([&enc.to_bytes()[..], &body].concat())
    }
}

/// 加密私钥，由设备密钥推导，因此无需单独保存。
#[derive(Clone)]
pub struct BoxSecret {
    secret: <Kem as hpke::Kem>::PrivateKey,
    public: BoxPublic,
}

impl fmt::Debug for BoxSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BoxSecret")
    }
}

impl BoxSecret {
    pub fn derive(key: &SecretKey) -> Self {
        let (secret, public) = Kem::derive_keypair(&hmac256(key.seed(), &[b"openfarlink/box"]));
        Self { secret, public: BoxPublic(public.to_bytes().into()) }
    }

    pub fn public(&self) -> BoxPublic {
        self.public
    }

    pub fn open(&self, info: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
        let (enc, body) = sealed.split_at_checked(ENC)?;
        let enc = <Kem as hpke::Kem>::EncappedKey::from_bytes(enc).ok()?;
        hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, Kem>(
            &OpModeR::Base,
            &self.secret,
            &enc,
            info,
            body,
            b"",
        )
        .ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_and_open() {
        let key = SecretKey::generate();
        let me = BoxSecret::derive(&key);
        assert_eq!(BoxSecret::derive(&key).public(), me.public());
        let sealed = me.public().seal(b"ctx", b"hello").unwrap();
        assert_eq!(me.open(b"ctx", &sealed).unwrap(), b"hello");
        assert!(me.open(b"other", &sealed).is_none());
        assert!(BoxSecret::derive(&SecretKey::generate()).open(b"ctx", &sealed).is_none());
        for i in 0..sealed.len() {
            let mut bad = sealed.clone();
            bad[i] ^= 1;
            assert!(me.open(b"ctx", &bad).is_none());
        }
        assert!(me.open(b"ctx", &sealed[..10]).is_none());
        assert!(BoxPublic([0; 32]).seal(b"", b"").is_none(), "全零公钥不安全");
    }
}
