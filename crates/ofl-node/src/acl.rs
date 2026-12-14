//! 访问控制（设计文档 8.4）：规则写在管理员签名的策略中，由接收方执行。
//!
//! 默认拒绝时，本机发起的连接的回包也要放行，因此记录本机发出的流。

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::Mutex,
    time::{Duration, Instant},
};

use ofl_identity::{Member, Protocol, PublicKey, Rule, Selector, View};

const TCP: u8 = 6;
const UDP: u8 = 17;
const ICMP: u8 = 1;
const ICMPV6: u8 = 58;

/// 流的空闲超时。
const TCP_IDLE: Duration = Duration::from_secs(15 * 60);
const UDP_IDLE: Duration = Duration::from_secs(3 * 60);
const ICMP_IDLE: Duration = Duration::from_secs(30);
const MAX_FLOWS: usize = 65_536;

/// IP 包中与访问控制有关的信息。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Packet {
    pub protocol: u8,
    pub src: IpAddr,
    pub dst: IpAddr,
    /// TCP、UDP 的端口；ICMP 回显请求和回复的标识符同时作为两端的“端口”。
    pub ports: Option<(u16, u16)>,
    /// ICMP 差错报文，例如目标不可达、包过大。
    pub icmp_error: bool,
    /// 非首个分片，没有端口信息。内核须先收到首个分片才能重组。
    pub fragment: bool,
}

impl Packet {
    pub fn parse(packet: &[u8]) -> Option<Self> {
        let (src, dst) = ofl_net::addresses(packet)?;
        let (mut protocol, mut offset, mut fragment) = match packet[0] >> 4 {
            4 => {
                let ihl = usize::from(packet[0] & 0xf) * 4;
                let frag = u16::from_be_bytes([packet[6], packet[7]]) & 0x1fff;
                (packet[9], ihl, frag != 0)
            }
            _ => (packet[6], 40, false),
        };
        // 跳过 IPv6 扩展头
        while src.is_ipv6() && matches!(protocol, 0 | 43 | 44 | 60) {
            let h = packet.get(offset..offset + 8)?;
            if protocol == 44 {
                fragment |= u16::from_be_bytes([h[2], h[3]]) & 0xfff8 != 0;
                (protocol, offset) = (h[0], offset + 8);
            } else {
                (protocol, offset) = (h[0], offset + (usize::from(h[1]) + 1) * 8);
            }
        }
        let mut out = Self { protocol, src, dst, ports: None, icmp_error: false, fragment };
        if fragment {
            return Some(out);
        }
        let l4 = packet.get(offset..)?;
        let word = |i: usize| l4.get(i..i + 2).map(|b| u16::from_be_bytes([b[0], b[1]]));
        match protocol {
            TCP | UDP => out.ports = Some((word(0)?, word(2)?)),
            ICMP | ICMPV6 => {
                let kind = *l4.first()?;
                let echo = if protocol == ICMP { [8, 0] } else { [128, 129] };
                if echo.contains(&kind) {
                    let id = word(4)?;
                    out.ports = Some((id, id));
                }
                out.icmp_error =
                    if protocol == ICMP { matches!(kind, 3 | 11 | 12) } else { (1..=4).contains(&kind) };
            }
            _ => {}
        }
        Some(out)
    }

    fn idle(&self) -> Duration {
        match self.protocol {
            TCP => TCP_IDLE,
            UDP => UDP_IDLE,
            _ => ICMP_IDLE,
        }
    }
}

/// 一条流，从本机的角度描述。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Flow {
    network: PublicKey,
    protocol: u8,
    local: IpAddr,
    remote: IpAddr,
    ports: (u16, u16),
}

#[derive(Default)]
pub struct Firewall {
    flows: Mutex<HashMap<Flow, Instant>>,
}

impl Firewall {
    /// 记录本机发出的包，以便放行回包。
    pub fn outbound(&self, network: &PublicKey, p: &Packet) {
        let Some(ports) = p.ports else { return };
        let flow = Flow { network: *network, protocol: p.protocol, local: p.src, remote: p.dst, ports };
        let now = Instant::now();
        let mut flows = self.flows.lock().unwrap();
        if flows.len() >= MAX_FLOWS && !flows.contains_key(&flow) {
            flows.retain(|f, t| now.duration_since(*t) < idle(f.protocol));
            if flows.len() >= MAX_FLOWS {
                return;
            }
        }
        flows.insert(flow, now);
    }

    /// 是否放行 `from` 发给 `to` 的包。两者均已确认是该网络的成员。
    pub fn inbound(
        &self,
        network: &PublicKey,
        view: &View,
        from: &PublicKey,
        to: &PublicKey,
        p: &Packet,
    ) -> bool {
        if !view.policy.default_deny || p.fragment || p.icmp_error {
            return true;
        }
        if let Some((sport, dport)) = p.ports {
            let reply = Flow {
                network: *network,
                protocol: p.protocol,
                local: p.dst,
                remote: p.src,
                ports: (dport, sport),
            };
            let mut flows = self.flows.lock().unwrap();
            if let Some(seen) = flows.get_mut(&reply)
                && seen.elapsed() < p.idle()
            {
                *seen = Instant::now();
                return true;
            }
        }
        let (Some(from), Some(to)) = (view.members.get(from), view.members.get(to)) else { return false };
        view.policy.rules.iter().any(|r| allows(r, from, to, p))
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.flows.lock().unwrap().len()
    }
}

fn idle(protocol: u8) -> Duration {
    Packet {
        protocol,
        src: IpAddr::from([0; 4]),
        dst: IpAddr::from([0; 4]),
        ports: None,
        icmp_error: false,
        fragment: false,
    }
    .idle()
}

fn selects(s: Option<&Selector>, m: &Member) -> bool {
    selects_device(s, &m.device, &m.owner)
}

fn selects_device(s: Option<&Selector>, device: &PublicKey, owner: &str) -> bool {
    let Some(s) = s else { return true };
    (s.device.is_empty() || s.device == device.as_bytes()) && (s.owner.is_empty() || s.owner == owner)
}

/// 规则是否允许该包。端口只对 TCP 和 UDP 检查。
pub fn allows(rule: &Rule, from: &Member, to: &Member, p: &Packet) -> bool {
    let protocol = match rule.protocol() {
        Protocol::Any => true,
        Protocol::Tcp => p.protocol == TCP,
        Protocol::Udp => p.protocol == UDP,
        Protocol::Icmp => matches!(p.protocol, ICMP | ICMPV6),
    };
    let port = match (p.protocol, p.ports) {
        (TCP | UDP, Some((_, dport))) => {
            rule.ports.is_empty() || rule.ports.iter().any(|r| (r.first..=r.last).contains(&u32::from(dport)))
        }
        (TCP | UDP, None) => false,
        _ => true,
    };
    protocol && port && selects(rule.from.as_ref(), from) && selects(rule.to.as_ref(), to)
}

/// 访问检查的结论。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// 网络未设为默认拒绝。
    Open,
    /// 由该序号（从 0 开始）的规则放行。
    Rule(usize),
    Denied,
}

/// `from` 能否用该协议访问 `to` 的端口，供界面解释原因。两者须为成员，否则返回 `None`。
pub fn verdict(
    view: &View,
    from: &PublicKey,
    to: &PublicKey,
    protocol: Protocol,
    port: u16,
) -> Option<Verdict> {
    let (f, t) = (view.members.get(from)?, view.members.get(to)?);
    if !view.policy.default_deny {
        return Some(Verdict::Open);
    }
    let (protocol, ports) = match protocol {
        Protocol::Udp => (UDP, Some((0, port))),
        Protocol::Icmp => (ICMP, None),
        _ => (TCP, Some((0, port))),
    };
    let p = Packet {
        protocol,
        src: f.ipv6.into(),
        dst: t.ipv6.into(),
        ports,
        icmp_error: false,
        fragment: false,
    };
    let found = view.policy.rules.iter().position(|r| allows(r, f, t, &p));
    Some(found.map_or(Verdict::Denied, Verdict::Rule))
}

/// 端口转发等不经过 IP 包的访问，按一个 TCP 包检查。
pub fn allows_tcp(view: &View, from: &PublicKey, to: &PublicKey, port: u16) -> bool {
    if !view.policy.default_deny {
        return true;
    }
    let (Some(f), Some(t)) = (view.members.get(from), view.members.get(to)) else { return false };
    let p = Packet {
        protocol: TCP,
        src: f.ipv6.into(),
        dst: t.ipv6.into(),
        ports: Some((0, port)),
        icmp_error: false,
        fragment: false,
    };
    view.policy.rules.iter().any(|r| allows(r, f, t, &p))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4(protocol: u8, src: [u8; 4], dst: [u8; 4], l4: &[u8]) -> Vec<u8> {
        let mut p = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, protocol, 0, 0];
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        p.extend_from_slice(l4);
        p
    }

    fn tcp(sport: u16, dport: u16) -> Vec<u8> {
        [sport.to_be_bytes(), dport.to_be_bytes(), [0; 2], [0; 2]].concat()
    }

    #[test]
    fn parses() {
        let p = Packet::parse(&ipv4(TCP, [10, 0, 0, 1], [10, 0, 0, 2], &tcp(5000, 22))).unwrap();
        assert_eq!((p.protocol, p.ports, p.fragment), (TCP, Some((5000, 22)), false));
        let echo =
            Packet::parse(&ipv4(ICMP, [10, 0, 0, 1], [10, 0, 0, 2], &[8, 0, 0, 0, 0, 7, 0, 1])).unwrap();
        assert_eq!(echo.ports, Some((7, 7)));
        let unreachable =
            Packet::parse(&ipv4(ICMP, [10, 0, 0, 1], [10, 0, 0, 2], &[3, 4, 0, 0, 0, 0, 0, 0])).unwrap();
        assert!(unreachable.icmp_error && unreachable.ports.is_none());
        let mut frag = ipv4(UDP, [10, 0, 0, 1], [10, 0, 0, 2], &[1, 2, 3]);
        frag[7] = 10;
        assert!(Packet::parse(&frag).unwrap().fragment);
        // 被截断的 TCP 头
        assert!(Packet::parse(&ipv4(TCP, [10, 0, 0, 1], [10, 0, 0, 2], &[0, 1])).is_none());

        // IPv6，经过一个逐跳选项头
        let mut v6 = vec![0x60, 0, 0, 0, 0, 0, 0, 64];
        v6.extend_from_slice(&[0xfd; 16]);
        v6.extend_from_slice(&[0xfe; 16]);
        v6.extend_from_slice(&[UDP, 0, 0, 0, 0, 0, 0, 0]);
        v6.extend_from_slice(&tcp(53, 5353));
        let p = Packet::parse(&v6).unwrap();
        assert_eq!((p.protocol, p.ports), (UDP, Some((53, 5353))));
    }

    #[test]
    fn selectors() {
        let (a, b) = (PublicKey::from_slice(&[2; 32]).unwrap(), PublicKey::from_slice(&[3; 32]).unwrap());
        let device = Selector { device: a.as_bytes().to_vec(), owner: String::new() };
        let owner = Selector { device: Vec::new(), owner: "小王".into() };
        assert!(selects_device(None, &a, ""));
        assert!(selects_device(Some(&device), &a, "小李"));
        assert!(!selects_device(Some(&device), &b, "小王"));
        assert!(selects_device(Some(&owner), &b, "小王"));
        assert!(!selects_device(Some(&owner), &a, "小李"));
        assert!(!selects_device(Some(&owner), &a, ""));
    }

    #[test]
    fn tracks_replies() {
        let fw = Firewall::default();
        let mut view = View::default();
        view.policy.default_deny = true;
        let (net, a, b) = (
            PublicKey::from_slice(&[1; 32]).unwrap(),
            PublicKey::from_slice(&[2; 32]).unwrap(),
            PublicKey::from_slice(&[3; 32]).unwrap(),
        );
        let out = Packet::parse(&ipv4(TCP, [10, 0, 0, 1], [10, 0, 0, 2], &tcp(5000, 22))).unwrap();
        let back = Packet::parse(&ipv4(TCP, [10, 0, 0, 2], [10, 0, 0, 1], &tcp(22, 5000))).unwrap();
        let other = Packet::parse(&ipv4(TCP, [10, 0, 0, 2], [10, 0, 0, 1], &tcp(22, 5001))).unwrap();
        assert!(!fw.inbound(&net, &view, &b, &a, &back));
        fw.outbound(&net, &out);
        assert!(fw.inbound(&net, &view, &b, &a, &back));
        assert!(!fw.inbound(&net, &view, &b, &a, &other));
        // 其他网络中的同一地址不受影响
        assert!(!fw.inbound(&a, &view, &b, &a, &back));
        assert_eq!(fw.len(), 1);
        view.policy.default_deny = false;
        assert!(fw.inbound(&net, &view, &b, &a, &other));
    }
}
