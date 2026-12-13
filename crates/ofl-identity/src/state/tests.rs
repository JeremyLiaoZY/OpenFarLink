use proptest::prelude::*;

use super::*;
use crate::{
    InviteLink, JoinResponse, NodeRef, Preauthorized, SecretKey, SignedRecord,
    invite::{open_request, seal_request},
    record::*,
};

const T0: u64 = 1_800_000_000;

struct Net {
    root: SecretKey,
    admin: SecretKey,
    set: RecordSet,
}

fn bytes(k: &SecretKey) -> Vec<u8> {
    k.public().as_bytes().to_vec()
}

fn box_of(k: &SecretKey) -> BoxPublic {
    BoxSecret::derive(k).public()
}

fn net() -> Net {
    let (root, admin) = (SecretKey::generate(), SecretKey::generate());
    let mut set = RecordSet::new(root.public());
    let ip = u32::from(Ipv4Addr::new(10, 77, 5, 0));
    set.issue(&root, Kind::Genesis(Genesis { name: "家".into(), ipv4: ip, prefix: 24, created: T0 }))
        .unwrap();
    set.issue(&root, Kind::AdminGrant(AdminGrant { device: bytes(&admin), created: T0 })).unwrap();
    let mut n = Net { root, admin, set };
    let admin = n.admin.clone();
    n.certify(&admin, "管理员", T0);
    n
}

impl Net {
    fn view(&self, now: u64) -> View {
        View::compute(&self.set, now)
    }

    fn by_admin(&mut self, kind: Kind) -> SignedRecord {
        self.set.issue(&self.admin.clone(), kind).unwrap()
    }

    fn by_root(&mut self, kind: Kind) -> SignedRecord {
        self.set.issue(&self.root.clone(), kind).unwrap()
    }

    fn certify(&mut self, dev: &SecretKey, name: &str, now: u64) -> SignedRecord {
        let cert = self.view(now).new_cert(dev.public(), box_of(dev), name.into(), now, None);
        self.by_admin(Kind::MemberCert(cert))
    }

    fn revoke(&mut self, dev: &SecretKey) -> SignedRecord {
        self.by_admin(Kind::MemberRevoke(MemberRevoke { device: bytes(dev), created: T0 }))
    }

    fn invite(&mut self, preauthorized: bool) -> SecretKey {
        let key = SecretKey::generate();
        self.by_admin(Kind::InviteGrant(InviteGrant {
            invite: bytes(&key),
            preauthorized,
            created: T0,
            expires: T0 + 3600,
            ..Default::default()
        }));
        key
    }

    fn claim(&self, invite: &SecretKey, dev: &SecretKey, now: u64) -> SignedRecord {
        let claim = InviteClaim {
            device: bytes(dev),
            box_key: box_of(dev).as_bytes().to_vec(),
            name: "NAS".into(),
            created: now,
        };
        SignedRecord::sign(&self.root.public(), invite, None, Kind::InviteClaim(claim))
    }
}

#[test]
fn membership_basics() {
    let mut n = net();
    let dev = SecretKey::generate();
    n.certify(&dev, "笔记本\u{1b}[31m", T0);
    let v = n.view(T0);
    let m = &v.members[&dev.public()];
    assert_eq!((m.name.as_str(), m.ipv4), ("笔记本[31m", Some(Ipv4Addr::new(10, 77, 5, 2))));
    assert!(!m.admin && v.members[&n.admin.public()].admin);
    assert_eq!(v.member_at(m.ipv6.into()).unwrap().device, dev.public());
    assert_eq!(m.ipv6.octets()[0], 0xfd);

    // 到期后失效，容许少量时钟误差
    let expires = m.expires;
    assert_eq!(n.view(expires + 300).standing(&dev.public()), Standing::Member);
    assert_eq!(n.view(expires + 700).standing(&dev.public()), Standing::Expired);

    // 吊销优先于任何证书，之后签发的也无效
    n.revoke(&dev);
    n.certify(&dev, "笔记本", T0 + 100);
    assert_eq!(n.view(T0 + 100).standing(&dev.public()), Standing::Revoked);
}

#[test]
fn unauthorized_records_are_rejected() {
    let mut n = net();
    let outsider = SecretKey::generate();
    let network = n.root.public();
    let cert = n.view(T0).new_cert(outsider.public(), box_of(&outsider), "坏人".into(), T0, None);
    let sign = |k: &SecretKey, kind| SignedRecord::sign(&network, k, None, kind);
    let grant = || Kind::AdminGrant(AdminGrant { device: bytes(&outsider), created: T0 });
    let forged = [
        sign(&outsider, Kind::MemberCert(cert.clone())),
        sign(&outsider, grant()),
        // 管理员不能任命其他管理员
        sign(&n.admin, grant()),
        sign(&outsider, Kind::Presence(Presence::default())),
        sign(&outsider, Kind::Policy(Policy { version: 99, ..Default::default() })),
    ];
    for r in &forged {
        assert_eq!(n.set.insert(r), Err(RecordError::Unauthorized));
    }
    assert_eq!(n.set.insert_all(&forged).0.len(), 0);
    // 其他网络的记录、篡改过的记录
    let other = SignedRecord::sign(&outsider.public(), &n.admin, None, Kind::MemberCert(cert.clone()));
    assert_eq!(n.set.insert(&other), Err(RecordError::BadSignature));
    let mut bad = sign(&n.admin, Kind::MemberCert(cert));
    bad.body[10] ^= 1;
    assert_eq!(n.set.insert(&bad), Err(RecordError::BadSignature));
}

#[test]
fn admin_revocation() {
    let mut n = net();
    let [second, dev, kicked, late] = [(); 4].map(|_| SecretKey::generate());
    n.by_root(Kind::AdminGrant(AdminGrant { device: bytes(&second), created: T0 }));
    n.certify(&second, "管理员二", T0);
    n.certify(&dev, "设备", T0);
    n.certify(&kicked, "已移除", T0);
    n.certify(&late, "后来", T0);
    let honored = n.revoke(&kicked).id();

    // 管理员不能移除其他管理员
    let kind = Kind::MemberRevoke(MemberRevoke { device: bytes(&n.admin), created: T0 });
    n.set.issue(&second, kind).unwrap();
    assert_eq!(n.view(T0).standing(&n.admin.public()), Standing::Member);

    let device = bytes(&n.admin);
    let revoke = n.by_root(Kind::AdminRevoke(AdminRevoke {
        device,
        created: T0 + 10,
        honored: vec![honored.0.to_vec()],
    }));
    // 失窃密钥在撤销后伪造的移除无效
    n.revoke(&late);
    let v = n.view(T0 + 10);
    assert_eq!(v.admins.iter().collect::<Vec<_>>(), [&second.public()]);
    // 其签发的证书全部失效，但此前认可的移除仍有效
    assert_eq!(v.standing(&dev.public()), Standing::Suspended);
    assert_eq!(v.standing(&late.public()), Standing::Suspended);
    assert_eq!(v.standing(&kicked.public()), Standing::Revoked);
    // 拒绝被暂停的设备时，附上的证明包含撤销记录
    assert!(v.removal_proof(&n.set, &dev.public()).contains(&revoke));
    // 第二位管理员补签后恢复
    let cert = v.new_cert(dev.public(), box_of(&dev), "设备".into(), T0 + 10, None);
    n.set.issue(&second, Kind::MemberCert(cert)).unwrap();
    assert_eq!(n.view(T0 + 10).standing(&dev.public()), Standing::Member);
}

#[test]
fn subnets() {
    let mut n = net();
    let [first, second] = [(); 2].map(|_| SecretKey::generate());
    fn cert(n: &mut Net, dev: &SecretKey, list: &[&str], now: u64) {
        let mut c = n.view(now).new_cert(dev.public(), box_of(dev), "路由".into(), now, None);
        c.subnets = list.iter().map(|s| s.parse().unwrap()).collect();
        n.by_admin(Kind::MemberCert(c));
    }
    // 与网络地址范围重叠、保留网段和格式错误的不生效
    let bad = Subnet { ip: u32::from(Ipv4Addr::new(192, 168, 1, 1)), prefix: 24 };
    cert(&mut n, &first, &["192.168.1.0/24", "10.77.0.0/16", "127.0.0.0/8"], T0);
    let mut c = n.view(T0).new_cert(first.public(), box_of(&first), "路由".into(), T0 + 1, None);
    c.subnets.push(bad);
    n.by_admin(Kind::MemberCert(c));
    cert(&mut n, &second, &["192.168.1.128/25", "172.16.0.0/12"], T0 + 2);
    let v = n.view(T0 + 2);
    let shown = |d: &SecretKey| {
        v.members[&d.public()].active_subnets.iter().map(|s| s.to_string()).collect::<Vec<_>>()
    };
    assert_eq!(shown(&first), ["192.168.1.0/24"]);
    // 与更早发布的网段重叠
    assert_eq!(shown(&second), ["172.16.0.0/12"]);
    assert_eq!(v.subnet_owner(Ipv4Addr::new(192, 168, 1, 200)).unwrap().device, first.public());
    assert_eq!(v.subnet_owner(Ipv4Addr::new(172, 20, 0, 1)).unwrap().device, second.public());
    assert!(v.subnet_owner(Ipv4Addr::new(8, 8, 8, 8)).is_none());
    // 续签时保留
    let renewed = v.renewed(&v.members[&first.public()], T0 + 3);
    assert_eq!(renewed.subnets.len(), 2);
    assert!("192.168.1.1/24".parse::<Subnet>().is_err());
}

#[test]
fn preauthorized_invite() {
    let mut n = net();
    let (nas, thief) = (SecretKey::generate(), SecretKey::generate());
    let normal = n.invite(false);
    let claim = n.claim(&normal, &nas, T0);
    assert_eq!(n.set.insert(&claim), Err(RecordError::Unauthorized));

    let invite = n.invite(true);
    let claim = n.claim(&invite, &nas, T0 + 10);
    n.set.insert(&claim).unwrap();
    let v = n.view(T0 + 10);
    assert_eq!(v.members[&nas.public()].kind, MemberKind::Provisional);
    assert_eq!(n.view(T0 + 10 + 8 * DAY).standing(&nas.public()), Standing::Expired);

    // 链接泄露，另一台设备抢用：双方都暂停
    let claim = n.claim(&invite, &thief, T0 + 20);
    n.set.insert(&claim).unwrap();
    let v = n.view(T0 + 20);
    assert!(v.invites[&invite.public()].contested);
    for d in [&nas, &thief] {
        assert_eq!(v.standing(&d.public()), Standing::Suspended);
    }
    // 管理员认定其中一台后，另一台仍被拒绝
    let cert = v.new_cert(nas.public(), box_of(&nas), "NAS".into(), T0 + 30, Some(invite.public()));
    n.by_admin(Kind::MemberCert(cert));
    let v = n.view(T0 + 30);
    assert_eq!(v.members[&nas.public()].kind, MemberKind::Certified);
    assert_eq!(v.standing(&thief.public()), Standing::Suspended);

    // 超过邀请期限的申请无效
    let expired = n.invite(true);
    let claim = n.claim(&expired, &thief, T0 + 5000);
    n.set.insert(&claim).unwrap();
    assert_ne!(n.view(T0 + 5000).standing(&thief.public()), Standing::Member);
}

#[test]
fn ipv4_conflict_is_resolved() {
    let mut n = net();
    let (a, b) = (SecretKey::generate(), SecretKey::generate());
    n.certify(&a, "a", T0 + 1);
    let ip = n.view(T0).members[&a.public()].ipv4.unwrap();
    let mut cert = n.view(T0).new_cert(b.public(), box_of(&b), "b".into(), T0 + 2, None);
    cert.ipv4 = ip.into();
    n.by_admin(Kind::MemberCert(cert));
    let v = n.view(T0 + 2);
    assert_eq!(v.members[&a.public()].ipv4, Some(ip));
    assert!(v.members[&b.public()].ipv4_conflict);
    // 管理员自动重新分配
    let due = v.due_certs(T0 + 2);
    assert_eq!(due.len(), 1);
    n.by_admin(Kind::MemberCert(due[0].clone()));
    let v = n.view(T0 + 2);
    assert!(v.members[&b.public()].ipv4.is_some() && !v.members[&b.public()].ipv4_conflict);
    assert_eq!(v.members[&a.public()].ipv4, Some(ip));
}

#[test]
fn renewal_keeps_address() {
    let mut n = net();
    let dev = SecretKey::generate();
    n.certify(&dev, "d", T0);
    let before = n.view(T0);
    assert!(before.due_certs(T0 + 80 * DAY).is_empty());
    let later = T0 + 91 * DAY;
    for c in n.view(later).due_certs(later) {
        n.by_admin(Kind::MemberCert(c));
    }
    let after = n.view(T0 + 200 * DAY);
    assert_eq!(after.members.len(), 2);
    assert_eq!(after.members[&dev.public()].ipv4, before.members[&dev.public()].ipv4);
}

#[test]
fn discovery_key_rotation() {
    let mut n = net();
    let (a, gone) = (SecretKey::generate(), SecretKey::generate());
    n.certify(&a, "a", T0);
    n.certify(&gone, "gone", T0);
    let keys = |n: &Net, d: &SecretKey, t| n.view(t).discovery_keys(&d.public(), &BoxSecret::derive(d));
    let k = n.view(T0).rotate_key(T0);
    n.by_admin(Kind::DiscoveryKeys(k));
    let first = keys(&n, &a, T0);
    assert_eq!((first.len(), &first), (1, &keys(&n, &gone, T0)));

    // 新成员可补发同一密钥
    let newcomer = SecretKey::generate();
    n.certify(&newcomer, "new", T0);
    let v = n.view(T0);
    let shared = v.share_key(&first[0], &v.members_without_key()).unwrap();
    n.by_admin(Kind::DiscoveryKeys(shared));
    assert_eq!(keys(&n, &newcomer, T0), first);

    // 移除成员后更换，旧密钥并行 30 天
    n.revoke(&gone);
    let t1 = T0 + 40 * DAY;
    let k = n.view(t1).rotate_key(t1);
    n.by_admin(Kind::DiscoveryKeys(k));
    let now = keys(&n, &a, t1);
    assert_eq!((now.len(), now[1]), (2, first[0]));
    assert_eq!(keys(&n, &gone, t1), first, "被移除的设备拿不到新密钥");
    assert_eq!(keys(&n, &a, t1 + 31 * DAY), [now[0]]);
}

#[test]
fn missing_records_are_noticed() {
    let mut n = net();
    let (a, b) = (SecretKey::generate(), SecretKey::generate());
    n.certify(&a, "a", T0);
    let hidden = n.revoke(&a);
    n.certify(&b, "b", T0);
    let all: Vec<_> = n.set.iter().map(|(_, e)| e.raw.clone()).collect();
    let mut partial = RecordSet::new(n.root.public());
    partial.insert_all(&all.iter().filter(|r| r.id() != hidden.id()).cloned().collect::<Vec<_>>());
    assert_eq!((n.set.missing(), partial.missing()), (0, 1));
}

#[test]
fn join_by_mail() {
    let mut n = net();
    let secret = n.invite(false);
    let admin_box = BoxSecret::derive(&n.admin);
    let network = n.root.public();
    let link = InviteLink {
        network,
        secret: secret.clone(),
        name: "家".into(),
        expires: T0 + 3600,
        admins: vec![crate::AdminContact { device: n.admin.public(), box_key: admin_box.public() }],
        nodes: vec![NodeRef::new(n.root.public(), vec!["1.2.3.4:5".into()], "口令".into())],
        preauthorized: Some(Preauthorized {
            discovery_key: DiscoveryKey::generate(),
            records: n.set.iter().map(|(_, e)| e.raw.clone()).collect(),
        }),
    };
    let decoded = InviteLink::decode(&format!(" {}\n", link.encode())).unwrap();
    assert_eq!(decoded.secret.public(), secret.public());
    assert_eq!((&decoded.nodes, &decoded.preauthorized), (&link.nodes, &link.preauthorized));
    assert!(InviteLink::decode(&link.encode()[..60]).is_err());
    assert!(InviteLink::decode("https://example.com").is_err());

    let dev = SecretKey::generate();
    let dev_box = BoxSecret::derive(&dev);
    let claim = decoded.claim(dev.public(), dev_box.public(), "新设备", T0);
    let mail = seal_request(&decoded, &decoded.admins[0], &claim).unwrap();
    let (c, _) = open_request(&admin_box, &network, &secret.public(), &mail).unwrap();
    assert_eq!(c.name, "新设备");
    assert!(open_request(&dev_box, &network, &secret.public(), &mail).is_none());
    // 没有邀请私钥，无法伪造申请
    let forged = SignedRecord::sign(&network, &dev, None, Kind::InviteClaim(c));
    let mail = seal_request(&decoded, &decoded.admins[0], &forged).unwrap();
    assert!(open_request(&admin_box, &network, &secret.public(), &mail).is_none());

    let reply = JoinResponse { approved: true, records: vec![claim] };
    let mail = reply.seal(&network, &secret.public(), &dev_box.public()).unwrap();
    assert_eq!(JoinResponse::open(&dev_box, &network, &secret.public(), &mail), Some(reply));
}

/// 随机生成一段管理历史，两位管理员交替操作。
fn history(ops: &[(u8, u8, bool)]) -> Net {
    let mut n = net();
    let second = SecretKey::generate();
    n.by_root(Kind::AdminGrant(AdminGrant { device: bytes(&second), created: T0 }));
    n.certify(&second, "二", T0);
    let devices: Vec<_> = (0..4).map(|_| SecretKey::generate()).collect();
    let invites: Vec<_> = (0..2).map(|_| n.invite(true)).collect();
    for (i, &(op, dev, use_second)) in ops.iter().enumerate() {
        let now = T0 + i as u64;
        let d = &devices[dev as usize % devices.len()];
        let by = if use_second { second.clone() } else { n.admin.clone() };
        let v = n.view(now);
        let kind = match op % 8 {
            0 | 1 => Kind::MemberCert(v.new_cert(d.public(), box_of(d), format!("d{i}"), now, None)),
            2 => Kind::MemberRevoke(MemberRevoke { device: bytes(d), created: now }),
            3 => {
                let claim = n.claim(&invites[dev as usize % 2], d, now);
                let _ = n.set.insert(&claim);
                continue;
            }
            4 => Kind::DiscoveryKeys(v.rotate_key(now)),
            5 => {
                let version = v.policy.version + 1;
                Kind::Policy(Policy { version, cert_days: dev as u32, ..Default::default() })
            }
            6 => {
                let _ = n.set.issue(d, Kind::Presence(Presence { time: now, ..Default::default() }));
                continue;
            }
            _ if use_second && dev < 64 => {
                n.by_root(Kind::AdminRevoke(AdminRevoke {
                    device: bytes(&second),
                    created: now,
                    honored: vec![],
                }));
                continue;
            }
            _ => continue,
        };
        n.set.issue(&by, kind).unwrap();
    }
    n
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// 以任意顺序、重复、分批收到同一组记录，推导出的状态必须一致。
    #[test]
    fn order_does_not_matter(
        ops in proptest::collection::vec((any::<u8>(), any::<u8>(), any::<bool>()), 0..30),
        seed in any::<u64>(),
        batch in 1usize..9,
    ) {
        let n = history(&ops);
        let mut records: Vec<_> = n.set.iter().map(|(_, e)| e.raw.clone()).collect();
        let mut rng = fastrand::Rng::with_seed(seed);
        records.extend(records.clone().into_iter().filter(|_| rng.bool()));
        rng.shuffle(&mut records);
        let mut set = RecordSet::new(n.root.public());
        // 未能加入的记录会在下次同步时重发，直到两边一致
        for _ in 0..records.len() {
            for chunk in records.chunks(batch) {
                set.insert_all(chunk);
            }
            if set.digest() == n.set.digest() { break }
        }
        prop_assert_eq!(set.digest(), n.set.digest());
        let now = T0 + 100;
        let (a, b) = (n.view(now), View::compute(&set, now));
        prop_assert_eq!(&a.members, &b.members);
        prop_assert_eq!(&a.revoked, &b.revoked);
        prop_assert_eq!(&a.suspended, &b.suspended);
        prop_assert_eq!(&a.invites, &b.invites);
        prop_assert_eq!(&a.policy, &b.policy);
        let ids = |v: &View| v.keys.iter().map(|k| k.id.clone()).collect::<Vec<_>>();
        prop_assert_eq!(ids(&a), ids(&b));
        let ips: Vec<_> = a.members.values().filter_map(|m| m.ipv4).collect();
        prop_assert_eq!(ips.len(), ips.iter().collect::<BTreeSet<_>>().len());
    }

    /// 任意输入都不能让解析崩溃。
    #[test]
    fn garbage_is_rejected(data in proptest::collection::vec(any::<u8>(), 0..300)) {
        use prost::Message;
        let net = SecretKey::from_seed([1; 32]).public();
        if let Ok(r) = SignedRecord::decode(&data[..]) {
            prop_assert!(r.verify(&net).is_err());
        }
        let key = SecretKey::from_seed([2; 32]);
        let r = SignedRecord { signer: bytes(&key), signature: key.sign(&data).to_vec(), body: data.clone() };
        prop_assert!(r.verify(&net).is_err());
        let link = format!("openfarlink://join#{}", data_encoding::BASE64URL_NOPAD.encode(&data));
        let _ = InviteLink::decode(&link);
    }
}
