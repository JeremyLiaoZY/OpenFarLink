use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use anyhow::Context;
use noq::{
    ClientConfig, Connection, Endpoint, EndpointConfig, PathId, ServerConfig, TokioRuntime, TransportConfig,
    crypto::rustls::HandshakeData,
};
use ofl_identity::{PublicKey, SecretKey};
use rustls::pki_types::CertificateDer;
use tokio::sync::mpsc;

use crate::{Mux, ProbeIn, Route, mux::MuxSocket, tls};

const MAX_PATHS: u32 = 8;
/// 路径静默多久后视为失效。越短切换越快，但弱网下误判越多。
const PATH_IDLE: Duration = Duration::from_secs(5);
const PATH_KEEP_ALIVE: Duration = Duration::from_millis(1500);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
/// 发送队列保持较短，让内层 TCP 尽早感知拥塞（设计文档 7.4）。
const DATAGRAM_SEND_BUFFER: usize = 256 * 1024;

/// 本机唯一的 QUIC 端点。所有连接共用同一组 UDP 端口。
#[derive(Debug, Clone)]
pub struct Transport {
    pub mux: Arc<Mux>,
    endpoint: Endpoint,
    config: Arc<TransportConfig>,
}

fn transport_config() -> TransportConfig {
    let mut t = TransportConfig::default();
    t.max_concurrent_multipath_paths(MAX_PATHS)
        .default_path_max_idle_timeout(Some(PATH_IDLE))
        .default_path_keep_alive_interval(Some(PATH_KEEP_ALIVE))
        .max_idle_timeout(Some(Duration::from_secs(30).try_into().expect("时长有效")))
        .datagram_send_buffer_size(DATAGRAM_SEND_BUFFER)
        .datagram_receive_buffer_size(Some(4 * 1024 * 1024));
    t
}

impl Transport {
    /// `accept` 为接受的协议及其使用的密钥，为空时不接受传入连接。
    pub fn bind(
        addrs: &[SocketAddr],
        accept: &[(&[u8], &SecretKey)],
    ) -> anyhow::Result<(Self, mpsc::Receiver<ProbeIn>)> {
        let (mux, probes) = Mux::bind(addrs).context("绑定 UDP 端口失败")?;
        let config = Arc::new(transport_config());
        let mut endpoint_config = EndpointConfig::default();
        // 否则 QUIC 包首字节的 fixed bit 会被随机化，无法与探测包区分（设计文档 3.3）
        endpoint_config.grease_quic_bit(false);
        let server = match accept {
            [] => None,
            _ => {
                let mut s = ServerConfig::with_crypto(Arc::new(tls::server(accept)?));
                s.transport_config(config.clone());
                Some(s)
            }
        };
        let endpoint = Endpoint::new_with_abstract_socket(
            endpoint_config,
            server,
            Box::new(MuxSocket::new(mux.clone())),
            Arc::new(TokioRuntime),
        )?;
        Ok((Self { mux, endpoint, config }, probes))
    }

    /// 经指定路由连接，出示 `key`，并确认对方持有 `expected` 密钥。
    pub async fn connect(
        &self,
        key: &SecretKey,
        route: Route,
        expected: PublicKey,
        alpn: &[u8],
    ) -> anyhow::Result<Connection> {
        let virt = self.mux.virt(route);
        let mut cfg = ClientConfig::new(Arc::new(tls::client(key, expected, alpn)?));
        cfg.transport_config(self.config.clone());
        let connecting = self.endpoint.connect_with(cfg, virt, "openfarlink")?;
        Ok(tokio::time::timeout(CONNECT_TIMEOUT, connecting).await.context("QUIC 握手超时")??)
    }

    /// 等待下一个传入连接的握手。端点关闭后返回 `None`。
    pub async fn accept(&self) -> Option<Handshake> {
        let incoming = self.endpoint.accept().await?;
        let source = match self.mux.route_of(incoming.remote_address()) {
            Some(Route::Direct { addr, .. } | Route::Tcp { addr, .. }) => Some(addr.ip()),
            _ => None,
        };
        Some(Handshake { incoming, source, mux: self.mux.clone() })
    }

    /// 通知所有对端后关闭。
    pub async fn close(&self) {
        self.endpoint.close(0u32.into(), b"shutdown");
        let _ = tokio::time::timeout(Duration::from_secs(2), self.endpoint.wait_idle()).await;
    }
}

/// 尚未完成握手的传入连接。丢弃时拒绝对方。
pub struct Handshake {
    incoming: noq::Incoming,
    source: Option<IpAddr>,
    mux: Arc<Mux>,
}

impl Handshake {
    /// 对方是否已证明能收到发往其来源地址的包。未证明时，来源可能是伪造的。
    pub fn validated(&self) -> bool {
        self.incoming.remote_address_validated()
    }

    /// 来源 IP。经转发连入时为 `None`。
    pub fn source(&self) -> Option<IpAddr> {
        self.source
    }

    /// 要求对方先证明来源地址。对方会自动重试，多用一个往返，本机不保留任何状态。
    pub fn retry(self) {
        let _ = self.incoming.retry();
    }

    pub async fn complete(self) -> anyhow::Result<Connection> {
        let virt = self.incoming.remote_address();
        let conn = tokio::time::timeout(CONNECT_TIMEOUT, self.incoming).await.context("QUIC 握手超时")??;
        self.mux.confirm(virt);
        Ok(conn)
    }
}

/// 对方在 TLS 握手中证明持有的公钥。
pub fn peer_key(conn: &Connection) -> Option<PublicKey> {
    let certs = conn.peer_identity()?.downcast::<Vec<CertificateDer<'static>>>().ok()?;
    PublicKey::from_spki(certs.first()?)
}

pub fn alpn(conn: &Connection) -> Option<Vec<u8>> {
    conn.handshake_data()?.downcast::<HandshakeData>().ok()?.protocol
}

/// 连接建立时使用的路由。
pub fn remote_route(mux: &Mux, conn: &Connection) -> Option<Route> {
    mux.route_of(conn.path(PathId::ZERO)?.remote_address().ok()?)
}

#[cfg(all(test, not(any(windows, target_os = "macos"))))]
mod tests {
    use super::*;

    /// 监听方有多个地址时，从对方所用的地址回应。Windows 不允许以 127.0.0.2 为来源，
    /// macOS 的回环网卡默认没有 127.0.0.2，因此都不测试。
    #[tokio::test]
    async fn replies_from_the_contacted_address() {
        let (server, client) = (SecretKey::generate(), SecretKey::generate());
        let any = ["0.0.0.0:0".parse().unwrap()];
        let (listener, _probes) = Transport::bind(&any, &[(b"test", &server)]).unwrap();
        let (dialer, _probes) = Transport::bind(&any, &[]).unwrap();
        let addr = (std::net::Ipv4Addr::new(127, 0, 0, 2), listener.mux.socket_addr(0).unwrap().port());
        let route = Route::Direct { sock: 0, addr: addr.into() };
        let connect = dialer.connect(&client, route, server.public(), b"test");
        let accept = async { listener.accept().await.unwrap().complete().await };
        let (connected, accepted) = tokio::join!(connect, accept);
        connected.unwrap();
        accepted.unwrap();
    }
}
