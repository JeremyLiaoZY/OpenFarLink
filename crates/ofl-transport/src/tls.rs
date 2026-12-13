//! 双向原始公钥认证（RFC 7250）。只支持 Ed25519，不使用证书和 CA。

use std::sync::Arc;

use noq::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use ofl_identity::{PublicKey, SecretKey};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, Error, SignatureScheme,
    client::{
        AlwaysResolvesClientRawPublicKeys, Resumption,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::{CryptoProvider, verify_tls13_signature_with_raw_key},
    pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime},
    server::{
        ClientHello, ResolvesServerCert,
        danger::{ClientCertVerified, ClientCertVerifier},
    },
    sign::CertifiedKey,
    version::TLS13,
};

/// 尚未启用后量子密钥交换，rustls 因此把它标为弃用。
#[allow(deprecated)]
fn provider() -> CryptoProvider {
    rustls::crypto::ring::default_provider()
}

fn check_key(cert: &CertificateDer<'_>, rest: &[CertificateDer<'_>]) -> Result<PublicKey, Error> {
    PublicKey::from_spki(cert).filter(|_| rest.is_empty()).ok_or_else(|| CertificateError::BadEncoding.into())
}

fn check_signature(
    msg: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
) -> Result<HandshakeSignatureValid, Error> {
    let spki = SubjectPublicKeyInfoDer::from(cert.as_ref());
    verify_tls13_signature_with_raw_key(msg, &spki, dss, &provider().signature_verification_algorithms)
}

/// 客户端侧：对方必须持有指定的密钥。
#[derive(Debug)]
struct ExpectServer(PublicKey);

impl ServerCertVerifier for ExpectServer {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let actual = check_key(end_entity, intermediates)?;
        if actual != self.0 {
            return Err(Error::General(format!("设备 ID 不匹配：应为 {}，对方实际为 {actual}", self.0)));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("仅支持 TLS 1.3".into()))
    }

    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        check_signature(msg, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

/// 服务端侧：只确认对方持有某个密钥。是否允许该密钥由上层在握手后决定，
/// 因为本机可能还没有对方的成员记录（设计文档 6.6）。
#[derive(Debug)]
struct AnyClient;

impl ClientCertVerifier for AnyClient {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        check_key(end_entity, intermediates).map(|_| ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("仅支持 TLS 1.3".into()))
    }

    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        check_signature(msg, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

pub fn client(key: &SecretKey, expected: PublicKey, alpn: &[u8]) -> anyhow::Result<QuicClientConfig> {
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_protocol_versions(&[&TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(ExpectServer(expected)))
        .with_client_cert_resolver(Arc::new(AlwaysResolvesClientRawPublicKeys::new(key.certified_key())));
    cfg.alpn_protocols = vec![alpn.to_vec()];
    // 每次都完整认证，不使用会话恢复
    cfg.resumption = Resumption::disabled();
    Ok(QuicClientConfig::try_from(cfg)?)
}

/// 按对方请求的协议出示不同的密钥，使协助节点的身份与设备身份互不关联（设计文档 6.1）。
#[derive(Debug)]
struct KeyByAlpn(Vec<(Vec<u8>, Arc<CertifiedKey>)>);

impl ResolvesServerCert for KeyByAlpn {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let wanted: Vec<_> = hello.alpn()?.collect();
        // 对方只能请求一种协议，防止用一次握手试探两种身份
        let [wanted] = wanted[..] else { return None };
        self.0.iter().find(|(alpn, _)| alpn == wanted).map(|(_, key)| key.clone())
    }

    fn only_raw_public_keys(&self) -> bool {
        true
    }
}

/// `keys` 为接受的协议及其使用的密钥。
pub fn server(keys: &[(&[u8], &SecretKey)]) -> anyhow::Result<QuicServerConfig> {
    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider()))
        .with_protocol_versions(&[&TLS13])?
        .with_client_cert_verifier(Arc::new(AnyClient))
        .with_cert_resolver(Arc::new(KeyByAlpn(
            keys.iter().map(|(alpn, key)| (alpn.to_vec(), key.certified_key())).collect(),
        )));
    cfg.alpn_protocols = keys.iter().map(|(alpn, _)| alpn.to_vec()).collect();
    cfg.send_tls13_tickets = 0;
    Ok(QuicServerConfig::try_from(cfg)?)
}
