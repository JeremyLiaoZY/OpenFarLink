//! 成员管理、网络隔离与恶意设备。

mod common;

use std::{collections::HashSet, time::Duration};

use common::*;
use ofl_identity::{PublicKey, SecretKey, Standing, record::Kind};
use ofl_node::{InviteOptions, JoinState, Networks, Reason};
use ofl_proto::{
    ALPN_PEER,
    control::{self, Control, Hello, Records},
};
use ofl_transport::{Route, Transport, recv_message, send_message};

fn standing(at: &Device, net: &PublicKey, of: &Device) -> Standing {
    at.node.networks().view(net).unwrap().standing(&of.node.id())
}

fn digest(d: &Device, net: &PublicKey) -> [u8; 32] {
    d.node.networks().with(net, |n| n.set.digest()).unwrap()
}

/// 两个网络、四台设备，其中 A 同时加入两个网络。
#[tokio::test(flavor = "multi_thread")]
async fn networks_are_isolated() {
    let server = server(false).await;
    let mut a = device("a").await;
    let (mut b, mut c, d) = (device("b").await, device("c").await, device("d").await);
    let home = create(&a, "home", &server);
    let work = create(&c, "work", &server);
    invite(&a, &home, &b).await;
    invite(&c, &work, &a).await;
    invite(&c, &work, &d).await;
    connected(&a, &b, "A 与 B", 15, direct).await;
    connected(&a, &c, "A 与 C", 15, direct).await;
    connected(&a, &d, "A 与 D", 15, direct).await;
    connected(&c, &d, "C 与 D", 15, direct).await;
    exchange(&mut a, &mut b, &home).await;
    exchange(&mut a, &mut c, &work).await;

    // B 与 C、D 互不知晓
    let known = |x: &Device| x.node.status().iter().map(|s| s.id).collect::<HashSet<_>>();
    assert_eq!(known(&b), HashSet::from([a.node.id()]));
    assert_eq!(known(&d), HashSet::from([a.node.id(), c.node.id()]));
    assert!(b.node.networks().view(&work).is_none() && c.node.networks().view(&home).is_none());

    // 记录最终一致
    until("home 的记录一致", 10, || digest(&a, &home) == digest(&b, &home)).await;
    until("work 的记录一致", 10, || {
        digest(&a, &work) == digest(&c, &work) && digest(&d, &work) == digest(&c, &work)
    })
    .await;

    // 伪造源地址的包会被丢弃：B 冒充 A 在 home 中的地址，或使用 work 中的地址
    while a.rx.try_recv().is_ok() {}
    let (to, forged) = (ip(&a, &home), [ip(&a, &home), ip(&c, &work)]);
    for from in forged {
        b.node.send(&home, &packet(from, to, 100)).unwrap();
    }
    send(&b, &a, &home, 100).unwrap();
    let got = tokio::time::timeout(Duration::from_secs(3), a.rx.recv()).await.unwrap().unwrap();
    assert_eq!(ofl_net::addresses(&got.packet).unwrap().0, std::net::IpAddr::from(ip(&b, &home)));
    assert!(a.rx.try_recv().is_err());
}

/// 已连接的两台设备后来又共同加入一个新网络，无需重连即可开通。
#[tokio::test(flavor = "multi_thread")]
async fn new_common_network_reuses_connection() {
    let server = server(false).await;
    let (mut a, mut b) = (device("a").await, device("b").await);
    let first = create(&a, "first", &server);
    invite(&a, &first, &b).await;
    connected(&a, &b, "直连", 10, direct).await;
    for (admin, guest) in [(&a, &b), (&b, &a)] {
        let net = create(admin, "second", &server);
        invite(admin, &net, guest).await;
        until("新网络开通", 10, || {
            [admin, guest].iter().all(|d| d.node.status()[0].networks.contains(&net))
        })
        .await;
    }
    let nets = a.node.status()[0].networks.clone();
    assert_eq!(nets.len(), 3);
    for net in nets {
        exchange(&mut a, &mut b, &net).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn preauthorized_invite_needs_no_approval() {
    let server = server(false).await;
    let (a, b) = (device("a").await, device("b").await);
    let net = create(&a, "home", &server);
    let options = InviteOptions { preauthorized: true, name: "nas".into(), ..Default::default() };
    let link = a.node.invite(&net, options).unwrap();
    assert_eq!(b.node.join(&link).unwrap(), (net, true));
    connected(&a, &b, "直连", 15, direct).await;
    // 管理员自动签发正式证书，名称以邀请中指定的为准
    until("转为正式成员", 10, || {
        [&a, &b].iter().all(|d| {
            let m = d.node.networks().view(&net).unwrap().members[&b.node.id()].clone();
            m.kind == ofl_identity::MemberKind::Certified && m.name == "nas"
        })
    })
    .await;

    // 第二台设备不能再使用同一邀请
    let c = device("c").await;
    c.node.join(&link).unwrap();
    until("拒绝重复使用", 15, || standing(&a, &net, &c) == Standing::Suspended).await;
    assert_eq!(standing(&a, &net, &b), Standing::Member);
    assert!(route(&a, &c).is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn removed_member_is_cut_off() {
    let server = server(true).await;
    let (a, b, c) = (device("a").await, device("b").await, device("c").await);
    let net = create(&a, "home", &server);
    invite(&a, &net, &b).await;
    invite(&a, &net, &c).await;
    for (x, y) in [(&a, &b), (&a, &c), (&b, &c)] {
        connected(x, y, "直连", 15, direct).await;
    }
    a.node.remove_member(&net, &b.node.id()).unwrap();
    let took = until("B 被所有成员断开", 5, || {
        route(&a, &b).is_none() && route(&c, &b).is_none() && route(&b, &c).is_none()
    })
    .await;
    println!("移除后 {took:?} 内生效");
    until("B 得知自己被移除", 5, || standing(&b, &net, &b) == Standing::Revoked).await;
    assert!(send(&c, &a, &net, 100).is_ok(), "其余成员不受影响");
    // 剩余成员换用了新的寻址密钥，B 拿不到
    until("更换寻址密钥", 5, || {
        let key = |d: &Device| d.node.networks().with(&net, |n| n.keys.first().copied()).unwrap();
        key(&a) == key(&c) && key(&a) != key(&b)
    })
    .await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(route(&a, &b).is_none() && route(&c, &b).is_none());
    let again = a.node.invite(&net, InviteOptions::default()).unwrap();
    assert!(b.node.join(&again).unwrap_err().to_string().contains("移出"));
}

#[tokio::test(flavor = "multi_thread")]
async fn denied_request() {
    let server = server(false).await;
    let (a, b) = (device("a").await, device("b").await);
    let net = create(&a, "home", &server);
    let link = a.node.invite(&net, InviteOptions::default()).unwrap();
    b.node.join(&link).unwrap();
    let id = b.node.id();
    until("收到申请", 10, || a.node.networks().with(&net, |n| n.requests().count()) == Some(1)).await;
    a.node.deny(&net, &id).unwrap();
    until("得知被拒绝", 10, || matches!(&b.node.joins()[..], [(_, _, JoinState::Failed(_))])).await;
    assert!(b.node.networks().view(&net).is_none());
}

/// 重启后恢复身份、网络和进行中的申请，并重新连接。
#[tokio::test(flavor = "multi_thread")]
async fn state_survives_restart() {
    let server = server(false).await;
    let (dir_a, dir_b) = (TempDir::new(), TempDir::new());
    let mut a = device_at("a", &dir_a.0).await;
    let b = device_at("b", &dir_b.0).await;
    let net = create(&a, "home", &server);
    let link = a.node.invite(&net, InviteOptions::default()).unwrap();
    b.node.join(&link).unwrap();
    // B 提交申请后立即重启
    let id = b.node.id();
    b.node.shutdown().await;
    let b = device_at("b", &dir_b.0).await;
    assert_eq!(b.node.id(), id);
    until("收到申请", 15, || a.node.networks().with(&net, |n| n.requests().count()) == Some(1)).await;
    a.node.approve(&net, &id, Some("laptop".into())).unwrap();
    until("加入网络", 10, || b.node.networks().view(&net).is_some()).await;
    connected(&a, &b, "直连", 15, direct).await;

    assert!(a.node.networks().with(&net, |n| n.root().is_some()).unwrap());
    a.node.networks().forget_root(&net).unwrap();
    a.node.shutdown().await;
    b.node.shutdown().await;
    a = device_at("a", &dir_a.0).await;
    let mut b = device_at("b", &dir_b.0).await;
    assert!(a.node.networks().with(&net, |n| n.root().is_none()).unwrap(), "网络密钥应已删除");
    assert_eq!(a.node.networks().view(&net).unwrap().members[&id].name, "laptop");
    connected(&a, &b, "重启后直连", 15, direct).await;
    exchange(&mut a, &mut b, &net).await;
}

/// 用恢复短语任命第二管理员，再撤销第一个，其他成员不受影响。
#[tokio::test(flavor = "multi_thread")]
async fn administrators_can_be_replaced() {
    let server = server(false).await;
    let (a, b, c) = (device("a").await, device("b").await, device("c").await);
    let net = create(&a, "home", &server);
    let phrase = a.node.networks().with(&net, |n| n.root().unwrap().to_phrase()).unwrap();
    invite(&a, &net, &b).await;
    invite(&a, &net, &c).await;
    let wrong = SecretKey::generate().to_phrase();
    assert!(a.node.grant_admin(&net, &wrong, &b.node.id()).is_err());
    a.node.grant_admin(&net, &phrase, &b.node.id()).unwrap();
    let is_admin =
        |at: &Device, d: &Device| at.node.networks().view(&net).unwrap().admins.contains(&d.node.id());
    until("B 成为管理员", 15, || is_admin(&b, &b) && is_admin(&c, &b)).await;
    b.node.revoke_admin(&net, &phrase, &a.node.id(), false).unwrap();
    until("A 不再是管理员", 15, || !is_admin(&a, &a) && !is_admin(&c, &a)).await;
    for d in [&a, &b, &c] {
        assert_eq!(standing(d, &net, &a), Standing::Member);
        assert_eq!(standing(d, &net, &c), Standing::Member);
    }
    b.node.remove_member(&net, &a.node.id()).unwrap();
    until("A 被移除", 10, || standing(&c, &net, &a) == Standing::Revoked).await;
}

/// 管理员设备失窃后，由它签发的成员全部暂停，逐一恢复后重新连通。
#[tokio::test(flavor = "multi_thread")]
async fn suspended_members_can_be_restored() {
    let server = server(false).await;
    let (a, b, c) = (device("a").await, device("b").await, device("c").await);
    let net = create(&a, "home", &server);
    let phrase = a.node.networks().with(&net, |n| n.root().unwrap().to_phrase()).unwrap();
    invite(&a, &net, &b).await;
    invite(&a, &net, &c).await;
    connected(&b, &c, "直连", 15, direct).await;
    a.node.grant_admin(&net, &phrase, &b.node.id()).unwrap();
    let admin = |d: &Device| d.node.networks().view(&net).unwrap().admins.contains(&b.node.id());
    until("B 成为管理员", 15, || admin(&b) && admin(&c)).await;
    b.node.revoke_admin(&net, &phrase, &a.node.id(), true).unwrap();
    until("C 被暂停", 10, || standing(&c, &net, &c) == Standing::Suspended).await;
    for d in [&b, &c] {
        b.node.update_member(&net, &d.node.id(), Default::default()).unwrap();
    }
    until("C 恢复", 40, || standing(&c, &net, &c) == Standing::Member).await;
    assert_eq!(standing(&c, &net, &a), Standing::Suspended);
    connected(&b, &c, "恢复后的直连", 30, direct).await;
    until("通道开放", 10, || send(&b, &c, &net, 100).is_ok() && send(&c, &b, &net, 100).is_ok()).await;
}

/// 陌生设备用各种手段冒充成员，均被拒绝。
#[tokio::test(flavor = "multi_thread")]
async fn impostors_are_rejected() {
    let server = server(false).await;
    let (a, b) = (device("a").await, device("b").await);
    let net = create(&a, "home", &server);
    invite(&a, &net, &b).await;
    connected(&a, &b, "直连", 10, direct).await;

    let evil = SecretKey::generate();
    let (t, _probes) = Transport::bind(&["127.0.0.1:0".parse().unwrap()], &[]).unwrap();
    // 自建一个网络来伪造证书，以及重放 B 的真实凭证
    let forged = Networks::new(evil.clone(), None, Vec::new());
    let fake = forged.create("home", "b", ("10.1.1.0".parse().unwrap(), 24)).unwrap();
    let own: Vec<_> = forged.with(&fake, |n| n.set.iter().map(|(_, e)| e.raw.clone()).collect()).unwrap();
    let stolen = a.node.networks().with(&net, |n| n.view.credential(&n.set, &b.node.id())).unwrap();
    let mut mixed = stolen.clone();
    mixed.extend(own.clone());

    for credential in [vec![], own, stolen, mixed] {
        let route = Route::Direct { sock: 0, addr: addr(&a) };
        let conn = t.connect(&evil, route, a.node.id(), ALPN_PEER).await.unwrap();
        let (mut tx, mut rx) = conn.open_bi().await.unwrap();
        let mut secret = [0; 32];
        conn.export_keying_material(&mut secret, b"openfarlink network id", b"").unwrap();
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &secret);
        // 假设攻击者已经知道网络 ID
        let token = ring::hmac::sign(&key, net.as_bytes()).as_ref().to_vec();
        let hello = Hello { version: control::VERSION, networks: vec![token] };
        send_message(&mut tx, &Control::from(control::Kind::Hello(hello))).await.unwrap();
        let records = Records { network: 0, records: credential };
        send_message(&mut tx, &Control::from(control::Kind::Credential(records))).await.unwrap();
        // 即使抢先索取记录，也得不到任何内容
        let have = control::Have { network: 0, ids: vec![], last: true };
        send_message(&mut tx, &Control::from(control::Kind::Have(have))).await.unwrap();
        let _ = conn.send_datagram(bytes::Bytes::from(vec![0u8; 100]));
        let mut refused = false;
        while let Ok(Ok(m)) =
            tokio::time::timeout(Duration::from_secs(5), recv_message::<Control>(&mut rx)).await
        {
            match m.kind.unwrap() {
                control::Kind::Refused(r) => refused = r.records.is_empty(),
                // 凭证含有设备名和虚拟 IP，也不能发给未证明身份的对方
                control::Kind::Credential(_)
                | control::Kind::Records(_)
                | control::Kind::Digest(_)
                | control::Kind::Synced(_) => {
                    panic!("向非成员发送了网络内容")
                }
                _ => {}
            }
        }
        assert!(refused);
        assert!(conn.close_reason().is_some(), "应断开连接");
    }
    assert!(a.node.status().iter().all(|s| s.id != evil.public()));
    // 没有混入伪造的记录
    let kinds = a.node.networks().with(&net, |n| {
        n.set
            .iter()
            .filter(|(_, e)| {
                e.signer == evil.public()
                    || matches!(&e.kind, Kind::MemberCert(c) if c.device == evil.public().as_bytes())
            })
            .count()
    });
    assert_eq!(kinds, Some(0));
    assert!(route(&a, &b).is_some(), "正常成员不受影响");
}

/// 对方离线时说明原因。
#[tokio::test(flavor = "multi_thread")]
async fn offline_peer_is_explained() {
    let server = server(false).await;
    let (a, b) = (device("a").await, device("b").await);
    let net = create(&a, "home", &server);
    invite(&a, &net, &b).await;
    connected(&a, &b, "直连", 10, direct).await;
    b.node.shutdown().await;
    until("说明对方离线", 30, || a.node.status()[0].reason == Some(Reason::PeerNotFound)).await;
    server.node.shutdown().await;
    until("说明没有节点", 90, || a.node.status()[0].reason == Some(Reason::NoNode)).await;
}

/// 访问检查说明放行的原因，与实际执行的规则一致。
#[tokio::test(flavor = "multi_thread")]
async fn access_verdicts() {
    use ofl_identity::{PortRange, Protocol, Rule, Selector};
    use ofl_node::acl::{Verdict, verdict};

    let server = server(false).await;
    let (a, b) = (device("a").await, device("b").await);
    let net = create(&a, "home", &server);
    invite(&a, &net, &b).await;
    let (ia, ib) = (a.node.id(), b.node.id());
    let check = |p, port| verdict(&a.node.networks().view(&net).unwrap(), &ia, &ib, p, port);
    assert_eq!(check(Protocol::Tcp, 22), Some(Verdict::Open));

    let to_b = Selector { device: ib.as_bytes().to_vec(), owner: String::new() };
    let ssh = Rule {
        from: None,
        to: Some(to_b),
        protocol: Protocol::Tcp as i32,
        ports: vec![PortRange { first: 22, last: 22 }],
    };
    let ping = Rule { from: None, to: None, protocol: Protocol::Icmp as i32, ports: vec![] };
    a.node
        .set_policy(&net, |p| {
            p.default_deny = true;
            p.rules = vec![ping, ssh];
        })
        .unwrap();
    assert_eq!(check(Protocol::Tcp, 22), Some(Verdict::Rule(1)));
    assert_eq!(check(Protocol::Icmp, 0), Some(Verdict::Rule(0)));
    assert_eq!(check(Protocol::Tcp, 23), Some(Verdict::Denied));
    assert_eq!(check(Protocol::Udp, 22), Some(Verdict::Denied));
    // 方向相反时规则不适用
    let back = verdict(&a.node.networks().view(&net).unwrap(), &ib, &ia, Protocol::Tcp, 22);
    assert_eq!(back, Some(Verdict::Denied));
    let stranger = SecretKey::generate().public();
    assert_eq!(verdict(&a.node.networks().view(&net).unwrap(), &stranger, &ib, Protocol::Tcp, 22), None);
}

/// 成员经在线信息申请共享网段，管理员据此批准；关闭共享后不再提供。
#[tokio::test(flavor = "multi_thread")]
async fn subnet_requests() {
    use ofl_identity::Subnet;
    use ofl_node::network::MemberChange;

    let server = server(false).await;
    let (a, b) = (device("a").await, device("b").await);
    let net = create(&a, "home", &server);
    invite(&a, &net, &b).await;
    let lan: Subnet = "192.168.50.0/24".parse().unwrap();
    let offered = |subnets: &[Subnet]| {
        let view = a.node.networks().view(&net).unwrap();
        view.presence.get(&b.node.id()).is_some_and(|p| p.subnets == subnets)
    };
    b.node
        .update_settings(|s| {
            s.subnet_routing = true;
            s.shared_subnets.insert(net.to_string(), vec![lan.to_string()]);
        })
        .unwrap();
    until("管理员收到申请", 15, || offered(&[lan])).await;
    let change = MemberChange { subnets: Some(vec![lan]), ..Default::default() };
    a.node.update_member(&net, &b.node.id(), change).unwrap();
    until("批准生效", 10, || {
        b.node.networks().view(&net).unwrap().members[&b.node.id()].active_subnets == [lan]
    })
    .await;
    b.node.update_settings(|s| _ = s.shared_subnets.insert(net.to_string(), vec![])).unwrap();
    until("不再提供", 15, || offered(&[])).await;
    // 没有单独设置时，沿用 subnet-routing：转发已批准的全部网段
    b.node.update_settings(|s| _ = s.shared_subnets.remove(&net.to_string())).unwrap();
    until("沿用已批准的网段", 15, || offered(&[lan])).await;
}

fn dialer() -> Transport {
    Transport::bind(&["127.0.0.1:0".parse().unwrap()], &[]).unwrap().0
}

/// 没有通过验证的连接断开后，它打开的流不留下任何任务。
#[tokio::test(flavor = "multi_thread")]
async fn unverified_streams_do_not_leak() {
    let a = device("a").await;
    let tasks = || tokio::runtime::Handle::current().metrics().num_alive_tasks();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let before = tasks();
    for _ in 0..3 {
        let t = dialer();
        let route = Route::Direct { sock: 0, addr: addr(&a) };
        let conn = t.connect(&SecretKey::generate(), route, a.node.id(), ALPN_PEER).await.unwrap();
        for _ in 0..50 {
            let (mut tx, _rx) = conn.open_bi().await.unwrap();
            tx.write_all(&[0]).await.unwrap();
            std::mem::forget((tx, _rx));
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(tasks() > before + 40, "流应已被接受");
        conn.close(0u32.into(), b"");
        t.close().await;
    }
    until("任务全部结束", 10, || tasks() < before + 20).await;
}

/// 伪造来源的握手占满名额时，真实的设备仍能连入。
#[tokio::test(flavor = "multi_thread")]
async fn spoofed_handshakes_do_not_block_others() {
    let a = device("a").await;
    // 截取真实的首包，由不会回应的地址发出，与伪造来源的效果相同
    let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let fake = Route::Direct { sock: 0, addr: sink.local_addr().unwrap() };
    let mut dialers = Vec::new();
    for _ in 0..80 {
        let (t, id) = (dialer(), a.node.id());
        // 保持拨号，中止时会发出关闭连接的包，使对方提前释放名额
        dialers.push(tokio::spawn(async move {
            let _ = t.connect(&SecretKey::generate(), fake, id, ALPN_PEER).await;
        }));
    }
    // 首包第 6 字节起是目标连接 ID，同一连接的首包可能分为多个
    let (mut seen, mut buf) = (std::collections::HashSet::new(), vec![0; 2000]);
    while seen.len() < dialers.len() {
        let (n, _) = sink.recv_from(&mut buf).await.unwrap();
        seen.insert(buf[6..14].to_vec());
        sink.send_to(&buf[..n], addr(&a)).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let route = Route::Direct { sock: 0, addr: addr(&a) };
    let real = dialer();
    let key = SecretKey::generate();
    let connect = real.connect(&key, route, a.node.id(), ALPN_PEER);
    tokio::time::timeout(Duration::from_secs(3), connect).await.expect("应能连入").unwrap();
}

/// 同时修改不同的设置，互不覆盖。
#[test]
fn concurrent_settings_are_all_kept() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let dir = TempDir::new();
    let a = runtime.block_on(device_at("a", &dir.0));
    let before = a.node.settings().strangers_monthly_mb;
    let node = &a.node;
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| (0..50).for_each(|_| node.update_settings(|s| s.strangers_monthly_mb += 1).unwrap()));
        }
    });
    assert_eq!(a.node.settings().strangers_monthly_mb, before + 200);
    let saved: ofl_node::Settings = ofl_node::Store::open(&dir.0).unwrap().read("settings.json").unwrap();
    assert_eq!(saved.strangers_monthly_mb, before + 200);
}

/// 检查和修改规则之间不会插入其他修改；检查不通过时规则不变。
#[tokio::test(flavor = "multi_thread")]
async fn policy_checks_are_atomic() {
    let a = device("a").await;
    let net = a.node.create_network("home", None).unwrap();
    let version = || a.node.networks().view(&net).unwrap().policy.version;
    let start = version();
    let saved: usize = std::thread::scope(|s| {
        let save = || {
            let result = a.node.try_set_policy(&net, |p| {
                anyhow::ensure!(p.version == start, "已被修改");
                p.default_deny = true;
                Ok(())
            });
            usize::from(result.is_ok())
        };
        let threads: Vec<_> = (0..8).map(|_| s.spawn(save)).collect();
        threads.into_iter().map(|t| t.join().unwrap()).sum()
    });
    assert_eq!((saved, version()), (1, start + 1), "基于同一版本的修改只有一个成功");
}
