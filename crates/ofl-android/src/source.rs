//! 更正 IPv4 源地址。
//!
//! 所有网络合用一张虚拟网卡，而系统总是选用网卡上的第一个 IPv4 地址作为源地址。发往其他
//! 网络的包须换成本机在该网络中的地址，否则对方当作伪造的包丢弃；收到回包时再换回。

use std::{
    collections::HashMap,
    net::Ipv4Addr,
    time::{Duration, Instant},
};

const TCP: u8 = 6;
const UDP: u8 = 17;
const ICMP: u8 = 1;

/// 保留时间。TCP 连接可能长时间空闲，其余协议与常见的 NAT 相近。
const TCP_IDLE: Duration = Duration::from_secs(2 * 3600);
const IDLE: Duration = Duration::from_secs(300);
/// 同一个包的各分片几乎同时到达。
const FRAGMENT_IDLE: Duration = Duration::from_secs(30);
/// 超过该数量时清理过期的记录，仍然过多则全部丢弃，以免占用过多内存。
const MAX: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Key {
    remote: Ipv4Addr,
    /// 本机在该网络中的地址。
    home: Ipv4Addr,
    protocol: u8,
    /// 对方端口和本机端口。ICMP 为 0 和标识，其他协议均为 0。
    ports: (u16, u16),
    /// 分片按包的标识对应，此时端口为 0。
    fragment: Option<u16>,
}

struct Entry {
    original: Ipv4Addr,
    used: Instant,
    idle: Duration,
}

/// 已更正的连接，用于把回包的目标地址换回。
#[derive(Default)]
pub struct Flows {
    map: HashMap<Key, Entry>,
}

struct Header {
    len: usize,
    protocol: u8,
    /// 不是第一个分片，没有端口和校验和。
    later_fragment: bool,
    more_fragments: bool,
    id: u16,
}

fn header(p: &[u8]) -> Option<Header> {
    let len = usize::from(p.first()? & 15) * 4;
    if p[0] >> 4 != 4 || len < 20 || p.len() < len {
        return None;
    }
    let offset = word(p, 6);
    Some(Header {
        len,
        protocol: p[9],
        later_fragment: offset & 0x1fff != 0,
        more_fragments: offset & 0x2000 != 0,
        id: word(p, 4),
    })
}

fn word(p: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([p[i], p[i + 1]])
}

fn ip(p: &[u8], i: usize) -> Ipv4Addr {
    Ipv4Addr::new(p[i], p[i + 1], p[i + 2], p[i + 3])
}

/// 源端口和目标端口。ICMP 只处理回显，标识同时作为两者。
fn ports(p: &[u8], h: &Header) -> Option<(u16, u16)> {
    let body = &p[h.len..];
    match h.protocol {
        _ if h.later_fragment => None,
        TCP | UDP if body.len() >= 4 => Some((word(body, 0), word(body, 2))),
        ICMP if body.len() >= 8 && matches!(body[0], 0 | 8) => Some((word(body, 4), word(body, 4))),
        TCP | UDP | ICMP => None,
        _ => Some((0, 0)),
    }
}

/// 把 `at` 处的地址换成 `new`，并更新 IP 和传输层的校验和。
fn replace(p: &mut [u8], h: &Header, at: usize, new: Ipv4Addr) {
    let old = ip(p, at);
    p[at..at + 4].copy_from_slice(&new.octets());
    adjust(p, 10, old, new);
    if h.later_fragment {
        return;
    }
    match h.protocol {
        TCP if p.len() >= h.len + 18 => adjust(p, h.len + 16, old, new),
        UDP if p.len() >= h.len + 8 => {
            let at = h.len + 6;
            // 0 表示没有校验和；算得 0 时须写成全 1
            if word(p, at) != 0 {
                adjust(p, at, old, new);
                if word(p, at) == 0 {
                    p[at..at + 2].copy_from_slice(&[0xff, 0xff]);
                }
            }
        }
        _ => {}
    }
}

/// 增量更新校验和（RFC 1624）。
fn adjust(p: &mut [u8], at: usize, old: Ipv4Addr, new: Ipv4Addr) {
    let mut sum = u32::from(!word(p, at));
    for (a, b) in old.octets().chunks(2).zip(new.octets().chunks(2)) {
        sum += u32::from(!u16::from_be_bytes([a[0], a[1]])) + u32::from(u16::from_be_bytes([b[0], b[1]]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    p[at..at + 2].copy_from_slice(&(!(sum as u16)).to_be_bytes());
}

impl Flows {
    /// 只加入一个网络时始终为空，不需要检查回包。
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// 发出的包使用了其他网络的地址，换成本机在目标网络中的地址 `home`。
    pub fn outbound(&mut self, p: &mut [u8], home: Ipv4Addr, now: Instant) {
        let Some(h) = header(p) else { return };
        let (original, remote) = (ip(p, 12), ip(p, 16));
        if let Some((local, peer)) = ports(p, &h) {
            let idle = if h.protocol == TCP { TCP_IDLE } else { IDLE };
            let ports = if h.protocol == ICMP { (0, local) } else { (peer, local) };
            self.insert(
                Key { remote, home, protocol: h.protocol, ports, fragment: None },
                Entry { original, used: now, idle },
            );
        }
        replace(p, &h, 12, home);
    }

    /// 收到的包若属于更正过的连接，把目标地址换回原来的地址。
    pub fn inbound(&mut self, p: &mut [u8], now: Instant) {
        let Some(h) = header(p) else { return };
        let (remote, home) = (ip(p, 12), ip(p, 16));
        let whole = Key { remote, home, protocol: h.protocol, ports: (0, 0), fragment: Some(h.id) };
        let key = if h.later_fragment {
            whole
        } else {
            let Some((peer, local)) = ports(p, &h) else { return };
            let ports = if h.protocol == ICMP { (0, local) } else { (peer, local) };
            Key { ports, fragment: None, ..whole }
        };
        let Some(e) = self.map.get_mut(&key).filter(|e| now.duration_since(e.used) < e.idle) else { return };
        e.used = now;
        let original = e.original;
        if h.more_fragments && !h.later_fragment {
            self.insert(whole, Entry { original, used: now, idle: FRAGMENT_IDLE });
        }
        replace(p, &h, 16, original);
    }

    fn insert(&mut self, key: Key, entry: Entry) {
        if self.map.len() >= MAX && !self.map.contains_key(&key) {
            let now = entry.used;
            self.map.retain(|_, e| now.duration_since(e.used) < e.idle);
            if self.map.len() >= MAX {
                self.map.clear();
            }
        }
        self.map.insert(key, entry);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Ipv4Addr = Ipv4Addr::new(10, 1, 0, 2);
    const B: Ipv4Addr = Ipv4Addr::new(10, 2, 0, 9);
    const PEER: Ipv4Addr = Ipv4Addr::new(10, 2, 0, 1);

    fn sum(parts: &[&[u8]]) -> u16 {
        let mut s = 0u32;
        for p in parts {
            for c in p.chunks(2) {
                s += u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]));
            }
        }
        while s > 0xffff {
            s = (s & 0xffff) + (s >> 16);
        }
        !(s as u16)
    }

    fn body_sum(p: &[u8]) -> u16 {
        if p[9] == ICMP {
            return sum(&[&p[20..]]);
        }
        let len = (p.len() - 20) as u16;
        sum(&[&p[12..20], &[0, p[9]], &len.to_be_bytes(), &p[20..]])
    }

    fn packet(protocol: u8, from: Ipv4Addr, to: Ipv4Addr, ports: (u16, u16)) -> Vec<u8> {
        let mut p = vec![0u8; 20 + 24];
        p[0] = 0x45;
        p[3] = 44;
        (p[8], p[9]) = (64, protocol);
        p[12..16].copy_from_slice(&from.octets());
        p[16..20].copy_from_slice(&to.octets());
        let at = match protocol {
            ICMP => {
                p[20] = 8;
                p[24..26].copy_from_slice(&ports.0.to_be_bytes());
                22
            }
            _ => {
                p[20..22].copy_from_slice(&ports.0.to_be_bytes());
                p[22..24].copy_from_slice(&ports.1.to_be_bytes());
                if protocol == TCP { 36 } else { 26 }
            }
        };
        p[40..44].copy_from_slice(b"data");
        let s = body_sum(&p);
        p[at..at + 2].copy_from_slice(&s.to_be_bytes());
        let s = sum(&[&p[..20]]);
        p[10..12].copy_from_slice(&s.to_be_bytes());
        p
    }

    fn valid(p: &[u8]) -> bool {
        sum(&[&p[..20]]) == 0 && body_sum(p) == 0
    }

    #[test]
    fn rewrites_both_ways() {
        let now = Instant::now();
        for protocol in [TCP, UDP, ICMP] {
            let mut flows = Flows::default();
            let mut p = packet(protocol, A, PEER, (4000, 80));
            assert!(valid(&p));
            flows.outbound(&mut p, B, now);
            assert_eq!((ip(&p, 12), ip(&p, 16)), (B, PEER));
            assert!(valid(&p), "协议 {protocol} 的校验和应正确");

            let reply = if protocol == ICMP { (4000, 0) } else { (80, 4000) };
            let mut r = packet(protocol, PEER, B, reply);
            flows.inbound(&mut r, now);
            assert_eq!((ip(&r, 12), ip(&r, 16)), (PEER, A));
            assert!(valid(&r));
        }
    }

    /// 对方主动发来的包、过期的连接不改写。
    #[test]
    fn leaves_other_packets() {
        let now = Instant::now();
        let mut flows = Flows::default();
        flows.outbound(&mut packet(UDP, A, PEER, (4000, 80)), B, now);
        for (p, at) in [
            (packet(UDP, PEER, B, (80, 5000)), now),
            (packet(TCP, PEER, B, (80, 4000)), now),
            (packet(UDP, PEER, B, (80, 4000)), now + IDLE),
        ] {
            let mut q = p.clone();
            flows.inbound(&mut q, at);
            assert_eq!(p, q);
        }
    }

    #[test]
    fn follows_fragments() {
        let now = Instant::now();
        let mut flows = Flows::default();
        flows.outbound(&mut packet(UDP, A, PEER, (4000, 80)), B, now);
        let mut first = packet(UDP, PEER, B, (80, 4000));
        (first[5], first[6]) = (7, 0x20);
        flows.inbound(&mut first, now);
        assert_eq!(ip(&first, 16), A);
        let mut later = packet(UDP, PEER, B, (1, 1));
        (later[5], later[7]) = (7, 3);
        let body = later[20..].to_vec();
        flows.inbound(&mut later, now);
        assert_eq!(ip(&later, 16), A);
        assert_eq!(later[20..], body[..], "后续分片没有传输层头部，内容不应改动");
    }

    #[test]
    fn malformed_and_bounded() {
        let now = Instant::now();
        let mut flows = Flows::default();
        for len in 0..44 {
            let mut p = packet(TCP, A, PEER, (1, 2));
            p.truncate(len);
            flows.outbound(&mut p, B, now);
            flows.inbound(&mut p, now);
        }
        for i in 0..20_000u16 {
            flows.outbound(&mut packet(UDP, A, PEER, (i, 80)), B, now);
        }
        assert!(flows.map.len() <= MAX);
    }
}
