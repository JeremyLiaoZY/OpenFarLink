//! 局域网发现：用组播广播匿名标识，同一网络的设备不经任何节点就能找到彼此。
//!
//! 标识只有同网络成员能够识别（设计文档 6.3）。内容没有认证，因此只用来提示地址，
//! 对方身份仍由随后的握手确认。

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::Arc,
    time::{Duration, Instant},
};

use ofl_identity::PublicKey;
use tokio::net::UdpSocket;

use crate::{Inner, network::now_unix};

pub(crate) const GROUP: Ipv4Addr = Ipv4Addr::new(239, 255, 79, 70);
pub(crate) const PORT: u16 = 24_679;
const MAGIC: &[u8; 4] = b"OFL\x01";
const TOKEN: usize = 16;
const MAX_TOKENS: usize = 64;
const INTERVAL: Duration = Duration::from_secs(60);
/// 启动或网络变化后的几次快速广播。
const QUICK: Duration = Duration::from_secs(2);
const QUICK_COUNT: u32 = 3;
/// 回应他人广播的最短间隔。
const REPLY_GAP: Duration = Duration::from_secs(3);

/// 标识 | 端口 | 若干个标识的前 16 字节。
fn encode(port: u16, tokens: &[[u8; 32]]) -> Vec<u8> {
    let mut out = MAGIC.to_vec();
    out.extend(port.to_be_bytes());
    tokens.iter().take(MAX_TOKENS).for_each(|t| out.extend(&t[..TOKEN]));
    out
}

fn decode(data: &[u8]) -> Option<(u16, Vec<[u8; TOKEN]>)> {
    let rest = data.strip_prefix(MAGIC)?;
    let (port, tokens) = rest.split_first_chunk::<2>()?;
    let port = u16::from_be_bytes(*port);
    let (tokens, left) = tokens.as_chunks::<TOKEN>();
    (port != 0 && left.is_empty() && tokens.len() <= MAX_TOKENS).then(|| (port, tokens.to_vec()))
}

/// 在每块网卡上加入组播。网卡变化后重新创建。
pub(crate) fn open(interfaces: &[Ipv4Addr]) -> std::io::Result<UdpSocket> {
    let s = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    // 允许同一台机器上运行多个节点
    s.set_reuse_address(true)?;
    // macOS 上多个进程绑定同一组播端口时，SO_REUSEADDR 不够，还需要 SO_REUSEPORT
    #[cfg(target_os = "macos")]
    s.set_reuse_port(true)?;
    s.set_nonblocking(true)?;
    s.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, PORT)).into())?;
    for ip in interfaces {
        if let Err(e) = s.join_multicast_v4(&GROUP, ip) {
            tracing::debug!("无法在 {ip} 上加入组播：{e}");
        }
    }
    s.set_multicast_ttl_v4(1)?;
    UdpSocket::from_std(s.into())
}

impl Inner {
    pub(crate) fn lan_interfaces(&self) -> Vec<Ipv4Addr> {
        let ips = self.interface_ips().into_iter();
        ips.filter_map(|ip| if let IpAddr::V4(ip) = ip { Some(ip) } else { None }).collect()
    }

    /// 其他成员今天的标识。
    fn lan_tokens(&self, now: u64) -> HashMap<[u8; TOKEN], PublicKey> {
        let me = self.networks.me();
        let mut out = HashMap::new();
        self.networks.each(|_, n| {
            for key in &n.keys {
                for id in n.view.members.keys().filter(|id| **id != me) {
                    let t = key.lan_token(id, now);
                    out.insert(*t.first_chunk().expect("长度固定"), *id);
                }
            }
        });
        out
    }

    fn lan_announcement(&self, now: u64) -> Option<Vec<u8>> {
        let me = self.networks.me();
        let port = self.transport.mux.socket_addr(0)?.port();
        let tokens = self.networks.each(|_, n| n.keys.first().map(|k| k.lan_token(&me, now)));
        let tokens: Vec<_> = tokens.into_iter().flatten().collect();
        (!tokens.is_empty()).then(|| encode(port, &tokens))
    }
}

async fn announce(inner: &Inner, socket: &UdpSocket, interfaces: &[Ipv4Addr]) {
    let Some(data) = inner.lan_announcement(now_unix()) else { return };
    for ip in interfaces {
        let sent = socket2::SockRef::from(socket).set_multicast_if_v4(ip);
        if sent.is_ok() {
            let _ = socket.send_to(&data, SocketAddrV4::new(GROUP, PORT)).await;
        }
    }
}

/// 识别他人的广播。返回是否需要回应，让对方也得知本机的地址。
fn receive(inner: &Inner, data: &[u8], from: SocketAddr) -> bool {
    let Some((port, tokens)) = decode(data) else { return false };
    let known = inner.lan_tokens(now_unix());
    let mut reply = false;
    for id in tokens.iter().filter_map(|t| known.get(t)) {
        let Some(peer) = inner.existing_peer(id) else { continue };
        if peer.live_link().is_some_and(|l| l.paths.has_direct()) {
            continue;
        }
        reply = true;
        if peer.hint(SocketAddr::new(from.ip(), port)) {
            tracing::debug!("在局域网中发现设备 {id:?}");
            peer.wake(false);
        }
    }
    reply
}

pub async fn run(inner: Arc<Inner>) {
    let mut settings = inner.settings.subscribe();
    let mut env = inner.env.subscribe();
    let mut networks = inner.networks.changed.subscribe();
    loop {
        env.borrow_and_update();
        if !settings.borrow_and_update().lan_discovery {
            let _ = settings.changed().await;
            continue;
        }
        let interfaces = inner.lan_interfaces();
        let socket = match open(&interfaces) {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!("局域网发现不可用：{e}");
                tokio::select! {
                    _ = tokio::time::sleep(INTERVAL) => {}
                    _ = env.changed() => {}
                }
                continue;
            }
        };
        let mut quick = QUICK_COUNT;
        let mut replied = Instant::now() - REPLY_GAP;
        let mut next = Instant::now();
        let mut buf = [0; 2048];
        loop {
            if Instant::now() >= next {
                announce(&inner, &socket, &interfaces).await;
                quick = quick.saturating_sub(1);
                next = Instant::now() + if quick > 0 { QUICK } else { INTERVAL };
            }
            tokio::select! {
                r = socket.recv_from(&mut buf) => match r {
                    Ok((n, from)) if from.ip().is_ipv4() => {
                        if receive(&inner, &buf[..n], from) && replied.elapsed() >= REPLY_GAP {
                            replied = Instant::now();
                            announce(&inner, &socket, &interfaces).await;
                        }
                    }
                    Ok(_) => {}
                    Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
                },
                _ = tokio::time::sleep_until(next.into()) => {}
                // 刚加入网络或成员有变化时，尽快重新广播
                _ = networks.changed() => next = next.min(Instant::now() + QUICK),
                _ = env.changed() => break,
                _ = settings.changed() => break,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_format() {
        let tokens = [[1; 32], [2; 32]];
        let data = encode(7000, &tokens);
        assert_eq!(decode(&data), Some((7000, vec![[1; 16], [2; 16]])));
        for bad in [&data[..5], &data[..data.len() - 1], b"", &encode(0, &tokens)] {
            assert_eq!(decode(bad), None);
        }
    }

    #[test]
    fn socket_can_be_shared() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let _first = open(&[]).unwrap();
            let _second = open(&[]).unwrap();
        });
    }
}
