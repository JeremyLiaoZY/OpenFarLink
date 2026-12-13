use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    time::{Duration, Instant},
};

use ofl_proto::{
    message::NatBehavior,
    probe::{Kind, PACKET_LEN, Probe, ProbeKey, SessionId},
};

use crate::is_public;

/// 直接探测的发送间隔。
const ROUND: Duration = Duration::from_millis(200);
/// 首个地址可达后，再等一会儿，看有没有更好的地址。
const SETTLE: Duration = Duration::from_millis(250);
/// 直接探测无果后开始端口碰撞的时间。
const COLLISION_AFTER: Duration = Duration::from_secs(2);
/// 变化映射一方打开的套接字数量。
const COLLISION_SOCKETS: usize = 256;
/// 碰撞期间的发包间隔，约每秒 100 个。
const COLLISION_INTERVAL: Duration = Duration::from_millis(10);
/// 端口预测：每次在预计位置附近的这个范围内随机选择，容忍双方进度不同步和其他流量。
const PREDICT_BEHIND: i32 = 8;
const PREDICT_AHEAD: i32 = 16;
const PREDICT_TIMEOUT: Duration = Duration::from_secs(8);
const DIRECT_TIMEOUT: Duration = Duration::from_secs(5);
const COLLISION_TIMEOUT: Duration = Duration::from_secs(25);
const MAX_OUTSTANDING: usize = 8192;

/// 打洞可用的一条路径：从哪个套接字发往哪个地址。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Path {
    pub sock: usize,
    pub addr: SocketAddr,
    pub rtt: Duration,
}

impl Path {
    /// 延迟相近时，依次优先本地、IPv6、IPv4。
    fn score(&self) -> Duration {
        let penalty = match self.addr {
            a if !is_public(a.ip()) => 0,
            SocketAddr::V6(_) => 2,
            SocketAddr::V4(_) => 4,
        };
        self.rtt + Duration::from_millis(penalty)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Send {
        sock: usize,
        to: SocketAddr,
        data: [u8; PACKET_LEN],
    },
    /// 打开指定数量的 IPv4 套接字，随后调用 [`Puncher::add_collision_sockets`]。
    OpenSockets(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Working,
    Reachable(Path),
    Failed,
}

/// 端口碰撞中承担的角色。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// 双方类型不适合碰撞。
    None,
    /// 本机是变化映射：打开大量套接字，等对方猜中其中一个外部端口。
    ManySockets,
    /// 本机是稳定映射：从主套接字随机探测对方端口。
    ManyPorts,
    /// 双方都是变化映射，但端口有规律：各自在预测的范围内探测，尽力而为。
    Predict,
}

/// 一方的 NAT 情况。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Side {
    pub nat: NatBehavior,
    /// 每次新建映射时外部端口的增量。0 表示无规律。
    pub step: i32,
    /// 最近一次新建映射得到的外部地址。
    pub last_port: Option<SocketAddr>,
}

impl Side {
    /// 此后第 `n` 次新建映射时，预计得到的外部地址。
    fn predict(&self, n: i32) -> Option<SocketAddr> {
        let last = self.last_port.filter(|a| self.step != 0 && a.is_ipv4() && is_public(a.ip()))?;
        let port = i32::from(last.port()).checked_add(self.step.checked_mul(n)?)?;
        Some(SocketAddr::new(last.ip(), u16::try_from(port).ok().filter(|p| *p >= 1024)?))
    }
}

impl From<NatBehavior> for Side {
    fn from(nat: NatBehavior) -> Self {
        Self { nat, step: 0, last_port: None }
    }
}

fn role(local: &Side, remote: &Side) -> Role {
    use NatBehavior::Varying;
    let regular = local.predict(1).is_some() && remote.predict(1).is_some();
    match (local.nat, remote.nat) {
        (Varying, Varying) if regular => Role::Predict,
        (Varying, Varying) => Role::None,
        (Varying, _) => Role::ManySockets,
        (_, Varying) => Role::ManyPorts,
        _ => Role::None,
    }
}

pub struct Puncher {
    session: SessionId,
    key: ProbeKey,
    role: Role,
    remote: Side,
    /// 端口预测已发出的包数，对应本机已消耗的映射数。
    predicted: i32,
    tried: HashSet<i32>,
    /// 主套接字：编号和是否为 IPv6。
    mains: Vec<(usize, bool)>,
    candidates: Vec<SocketAddr>,
    started: Instant,
    next_round: Instant,
    next_collision: Instant,
    opened: bool,
    collision_socks: Vec<usize>,
    cursor: usize,
    outstanding: HashMap<u64, (usize, SocketAddr, Instant)>,
    reachable: Vec<Path>,
    first_reachable: Option<Instant>,
    /// 收到过对方有效探测包的套接字，碰撞结束后不能关闭。
    touched: HashSet<usize>,
    rng: fastrand::Rng,
}

impl Puncher {
    pub fn new(
        session: SessionId,
        key: ProbeKey,
        mains: Vec<(usize, bool)>,
        candidates: Vec<SocketAddr>,
        local: impl Into<Side>,
        remote: impl Into<Side>,
        now: Instant,
    ) -> Self {
        let (local, remote) = (local.into(), remote.into());
        let role = role(&local, &remote);
        // 预测要趁端口尚未被其他流量推进，立即开始
        let wait = if role == Role::Predict { Duration::ZERO } else { COLLISION_AFTER };
        Self {
            session,
            key,
            role,
            remote,
            predicted: 0,
            tried: HashSet::new(),
            mains,
            candidates,
            started: now,
            next_round: now,
            next_collision: now + wait,
            opened: false,
            collision_socks: Vec::new(),
            cursor: 0,
            outstanding: HashMap::new(),
            reachable: Vec::new(),
            first_reachable: None,
            touched: HashSet::new(),
            rng: fastrand::Rng::new(),
        }
    }

    pub fn role(&self) -> Role {
        self.role
    }

    /// 放弃端口碰撞和预测，只探测已知地址。
    pub fn direct_only(&mut self) {
        self.role = Role::None;
    }

    pub fn status(&self, now: Instant) -> Status {
        if let Some(first) = self.first_reachable {
            return match self.reachable.iter().min_by_key(|p| p.score()) {
                Some(best) if now >= first + SETTLE => Status::Reachable(*best),
                _ => Status::Working,
            };
        }
        let timeout = match self.role {
            Role::None => DIRECT_TIMEOUT,
            Role::Predict => PREDICT_TIMEOUT,
            _ => COLLISION_TIMEOUT,
        };
        if now >= self.started + timeout { Status::Failed } else { Status::Working }
    }

    /// 下次需要调用 [`Puncher::tick`] 的时间。
    pub fn next_wakeup(&self) -> Instant {
        let settle = self.first_reachable.map(|t| t + SETTLE);
        let collision = (self.role != Role::None && settle.is_none()).then_some(self.next_collision);
        [Some(self.next_round), settle, collision].into_iter().flatten().min().unwrap()
    }

    pub fn tick(&mut self, now: Instant) -> Vec<Action> {
        let mut out = Vec::new();
        if now >= self.next_round {
            self.next_round = now + ROUND;
            for (sock, v6) in self.mains.clone() {
                for to in self.candidates.clone() {
                    if to.is_ipv6() == v6 {
                        out.push(self.ping(sock, to, now));
                    }
                }
            }
            // 对方端口有规律时，它发往本机的映射就在最近一次的后面几个
            if self.role == Role::ManyPorts
                && let Some(&(sock, _)) = self.mains.iter().find(|m| !m.1)
            {
                for to in (1..=PREDICT_AHEAD).filter_map(|n| self.remote.predict(n)).collect::<Vec<_>>() {
                    out.push(self.ping(sock, to, now));
                }
            }
        }
        if self.role != Role::None && self.first_reachable.is_none() && now >= self.next_collision {
            self.next_collision = now + COLLISION_INTERVAL;
            self.collide(now, &mut out);
        }
        out
    }

    fn collide(&mut self, now: Instant, out: &mut Vec<Action>) {
        if self.role == Role::Predict {
            // 从新套接字发出：主套接字以前发往过的目标会复用旧映射，端口不再递增
            if !self.opened {
                self.opened = true;
                out.push(Action::OpenSockets(1));
                return;
            }
            let main = self.mains.iter().find(|m| !m.1).map(|m| m.0);
            let Some(sock) = self.collision_socks.first().copied().or(main) else { return };
            self.predicted += 1;
            let window = self.predicted - PREDICT_BEHIND..=self.predicted + PREDICT_AHEAD;
            // 重复的目标不会新建映射，会使双方的进度不一致，因此每个只用一次
            let fresh: Vec<_> = window.filter(|n| *n > 0 && !self.tried.contains(n)).collect();
            let Some(n) = self.rng.choice(fresh) else { return };
            self.tried.insert(n);
            if let Some(to) = self.remote.predict(n) {
                out.push(self.ping(sock, to, now));
            }
            return;
        }
        let targets: Vec<_> =
            self.candidates.iter().filter(|a| a.is_ipv4() && is_public(a.ip())).copied().collect();
        if targets.is_empty() {
            return;
        }
        self.cursor += 1;
        let target = targets[self.cursor % targets.len()];
        match self.role {
            Role::ManySockets if !self.opened => {
                self.opened = true;
                out.push(Action::OpenSockets(COLLISION_SOCKETS));
            }
            Role::ManySockets if !self.collision_socks.is_empty() => {
                let sock = self.collision_socks[self.cursor % self.collision_socks.len()];
                out.push(self.ping(sock, target, now));
            }
            Role::ManyPorts => {
                let Some(&(sock, _)) = self.mains.iter().find(|m| !m.1) else { return };
                let to = SocketAddr::new(target.ip(), self.rng.u16(1024..));
                out.push(self.ping(sock, to, now));
            }
            _ => {}
        }
    }

    pub fn add_collision_sockets(&mut self, socks: &[usize]) {
        self.collision_socks.extend_from_slice(socks);
    }

    /// 碰撞结束后可以关闭的套接字。
    pub fn unused_sockets(&self) -> HashSet<usize> {
        self.collision_socks.iter().filter(|s| !self.touched.contains(s)).copied().collect()
    }

    fn ping(&mut self, sock: usize, to: SocketAddr, now: Instant) -> Action {
        if self.outstanding.len() >= MAX_OUTSTANDING {
            self.outstanding.retain(|_, v| now.duration_since(v.2) < Duration::from_secs(3));
        }
        let txn = self.rng.u64(..);
        self.outstanding.insert(txn, (sock, to, now));
        self.packet(Kind::Ping, txn, None, sock, to)
    }

    fn packet(&self, kind: Kind, txn: u64, addr: Option<SocketAddr>, sock: usize, to: SocketAddr) -> Action {
        Action::Send { sock, to, data: Probe { kind, session: self.session, txn, addr }.encode(&self.key) }
    }

    /// 处理收到的探测包。无效的包不产生任何动作。
    pub fn on_packet(&mut self, sock: usize, from: SocketAddr, data: &[u8], now: Instant) -> Vec<Action> {
        let Some(probe) = Probe::decode(data, &self.key).filter(|p| p.session == self.session) else {
            return Vec::new();
        };
        match probe.kind {
            Kind::Ping => {
                self.touched.insert(sock);
                let mut out = vec![self.packet(Kind::Pong, probe.txn, Some(from), sock, from)];
                // 对方能到达本机，立即反向探测，确认双向可达
                if !self.reachable.iter().any(|p| p.sock == sock && p.addr == from) {
                    out.push(self.ping(sock, from, now));
                }
                out
            }
            Kind::Pong => {
                // 只接受来自探测目标的回复，避免把流量引向别处
                if let Some((s, to, sent)) = self.outstanding.remove(&probe.txn)
                    && (s, to) == (sock, from)
                {
                    self.touched.insert(sock);
                    let path = Path { sock, addr: from, rtt: now.duration_since(sent) };
                    match self.reachable.iter_mut().find(|p| p.sock == sock && p.addr == from) {
                        Some(p) => p.rtt = p.rtt.min(path.rtt),
                        None => self.reachable.push(path),
                    }
                    self.first_reachable.get_or_insert(now);
                }
                Vec::new()
            }
            Kind::Observe | Kind::Observed => Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use super::*;

    /// 一台位于 NAT 后的设备。过滤规则为最严格的一种：只接收曾发送过的地址和端口。
    struct Host {
        puncher: Puncher,
        nat: NatBehavior,
        ip: &'static str,
        /// (套接字, 目标) 到外部端口。稳定映射时忽略目标。
        map: HashMap<(usize, Option<SocketAddr>), u16>,
        allowed: HashSet<(u16, SocketAddr)>,
        next_sock: usize,
        /// 有规律时的增量和下一个端口。
        step: i32,
        next_port: i32,
    }

    impl Host {
        fn new(
            ip: &'static str,
            nat: impl Into<Side>,
            remote: impl Into<Side>,
            cand: &str,
            now: Instant,
        ) -> Self {
            let (nat, remote) = (nat.into(), remote.into());
            let puncher = Puncher::new(
                [1; 16],
                [2; 32],
                vec![(0, false)],
                vec![cand.parse().unwrap()],
                nat,
                remote,
                now,
            );
            Self {
                puncher,
                nat: nat.nat,
                ip,
                map: HashMap::new(),
                allowed: HashSet::new(),
                next_sock: 1,
                step: nat.step,
                next_port: nat.last_port.map_or(0, |a| i32::from(a.port())),
            }
        }

        fn send(&mut self, sock: usize, to: SocketAddr) -> SocketAddr {
            let varying = self.nat == NatBehavior::Varying;
            let (step, next) = (self.step, &mut self.next_port);
            let port = *self.map.entry((sock, varying.then_some(to))).or_insert_with(|| match varying {
                true if step != 0 => {
                    // 偶尔有其他流量占用端口
                    *next += step * if fastrand::u8(..) < 25 { 2 } else { 1 };
                    *next as u16
                }
                true => fastrand::u16(1024..),
                false => 4000,
            });
            self.allowed.insert((port, to));
            SocketAddr::new(self.ip.parse().unwrap(), port)
        }

        fn receive(&self, from: SocketAddr, port: u16) -> Option<usize> {
            if !self.allowed.contains(&(port, from)) {
                return None;
            }
            self.map.iter().find(|(k, p)| **p == port && k.1.is_none_or(|t| t == from)).map(|(k, _)| k.0)
        }
    }

    fn run(a_nat: impl Into<Side>, b_nat: impl Into<Side>) -> (Status, Status, Duration) {
        let (a_nat, b_nat) = (a_nat.into(), b_nat.into());
        let start = Instant::now();
        let mut now = start;
        let mut hosts = [
            Host::new("198.51.100.1", a_nat, b_nat, "198.51.100.2:4000", now),
            Host::new("198.51.100.2", b_nat, a_nat, "198.51.100.1:4000", now),
        ];
        let mut wire = VecDeque::new();
        loop {
            for i in 0..2 {
                let mut actions = hosts[i].puncher.tick(now);
                while let Some((t, _, _, _)) = wire.front()
                    && *t <= now
                {
                    let (_, from, to, data): (Instant, SocketAddr, SocketAddr, [u8; PACKET_LEN]) =
                        wire.pop_front().unwrap();
                    let dst = usize::from(to.ip().to_string() == hosts[1].ip);
                    if let Some(sock) = hosts[dst].receive(from, to.port()) {
                        for act in hosts[dst].puncher.on_packet(sock, from, &data, now) {
                            if let Action::Send { sock, to, data } = act {
                                let src = hosts[dst].send(sock, to);
                                wire.push_back((now + Duration::from_millis(20), src, to, data));
                            }
                        }
                    }
                }
                for act in actions.drain(..) {
                    match act {
                        Action::Send { sock, to, data } => {
                            let src = hosts[i].send(sock, to);
                            wire.push_back((now + Duration::from_millis(20), src, to, data));
                        }
                        Action::OpenSockets(n) => {
                            let first = hosts[i].next_sock;
                            hosts[i].next_sock += n;
                            hosts[i].puncher.add_collision_sockets(&(first..first + n).collect::<Vec<_>>());
                        }
                    }
                }
            }
            let (a, b) = (hosts[0].puncher.status(now), hosts[1].puncher.status(now));
            if a != Status::Working && b != Status::Working {
                return (a, b, now - start);
            }
            now += Duration::from_millis(5);
        }
    }

    fn reachable(s: Status) -> bool {
        matches!(s, Status::Reachable(_))
    }

    #[test]
    fn stable_to_stable_is_fast() {
        let (a, b, took) = run(NatBehavior::Stable, NatBehavior::Stable);
        assert!(reachable(a) && reachable(b));
        assert!(took < Duration::from_secs(1), "{took:?}");
    }

    #[test]
    fn varying_to_stable_needs_collision() {
        let ok = (0..20)
            .filter(|_| {
                let (a, b, _) = run(NatBehavior::Varying, NatBehavior::Stable);
                assert_eq!(reachable(a), reachable(b));
                reachable(a)
            })
            .count();
        assert!(ok >= 17, "20 次中成功 {ok} 次");
    }

    #[test]
    fn varying_to_varying_fails_quickly() {
        let (a, b, took) = run(NatBehavior::Varying, NatBehavior::Varying);
        assert_eq!((a, b), (Status::Failed, Status::Failed));
        assert!(took <= DIRECT_TIMEOUT + Duration::from_millis(10));
    }

    fn regular(ip: &str, step: i32, behind: i32) -> Side {
        // `behind` 为观测之后又被其他流量占用的端口数
        let last_port = format!("{ip}:{}", 30_000 - step * behind).parse().ok();
        Side { nat: NatBehavior::Varying, step, last_port }
    }

    #[test]
    fn regular_ports_are_predicted() {
        let ok = (0..20)
            .filter(|i| {
                let a = regular("198.51.100.1", 1 + i % 2, i % 4);
                let b = regular("198.51.100.2", -1, i % 3);
                let (a, b, _) = run(a, b);
                assert_eq!(reachable(a), reachable(b));
                reachable(a)
            })
            .count();
        assert!(ok >= 17, "20 次中成功 {ok} 次");
        // 一方稳定时无需碰撞，很快就能猜中
        let (a, _, took) = run(regular("198.51.100.1", 2, 3), NatBehavior::Stable);
        assert!(reachable(a) && took < COLLISION_AFTER, "{took:?}");
    }

    #[test]
    fn predictions_use_a_fresh_socket() {
        let now = Instant::now();
        let a = regular("198.51.100.1", 1, 0);
        let mut p =
            Host::new("198.51.100.1", a, regular("198.51.100.2", 2, 0), "198.51.100.2:4000", now).puncher;
        assert!(p.tick(now).contains(&Action::OpenSockets(1)));
        p.add_collision_sockets(&[7]);
        let later = now + COLLISION_INTERVAL;
        let socks: Vec<_> = p
            .tick(later)
            .into_iter()
            .filter_map(|a| match a {
                Action::Send { sock, to, .. } if to.port() != 4000 => Some(sock),
                _ => None,
            })
            .collect();
        assert_eq!(socks, [7]);
    }

    #[test]
    fn forged_packets_are_ignored() {
        let now = Instant::now();
        let mut p =
            Host::new("198.51.100.1", NatBehavior::Stable, NatBehavior::Stable, "198.51.100.2:4000", now)
                .puncher;
        let from = "203.0.113.9:9".parse().unwrap();
        let forged = Probe { kind: Kind::Ping, session: [1; 16], txn: 1, addr: None }.encode(&[0; 32]);
        assert!(p.on_packet(0, from, &forged, now).is_empty());
        // 密钥正确但来源与探测目标不符的回复，不能视为可达
        let txn = match &p.tick(now)[0] {
            Action::Send { data, .. } => Probe::decode(data, &[2; 32]).unwrap().txn,
            a => panic!("{a:?}"),
        };
        let pong = Probe { kind: Kind::Pong, session: [1; 16], txn, addr: None }.encode(&[2; 32]);
        p.on_packet(0, from, &pong, now);
        assert!(p.first_reachable.is_none());
    }
}
