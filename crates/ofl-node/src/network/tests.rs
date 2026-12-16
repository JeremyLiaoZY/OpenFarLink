use ofl_identity::record::MemberCert;

use super::*;

struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("ofl-network-{}", fastrand::u64(..)));
        Self(dir)
    }

    fn store(&self) -> Store {
        Store::open(&self.0).unwrap()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn admin(store: Option<Store>) -> (Networks, PublicKey) {
    let n = Networks::new(SecretKey::generate(), store, Vec::new());
    let id = n.create("home", "a", ("10.1.1.0".parse().unwrap(), 24)).unwrap();
    (n, id)
}

fn filler(len: usize) -> Kind {
    let invite = SecretKey::generate().public().as_bytes().to_vec();
    Kind::InviteGrant(InviteGrant { invite, name: "x".repeat(len), ..Default::default() })
}

/// 把记录占满，只留出大约 `free` 字节。
fn fill(n: &Networks, id: &PublicKey, free: usize) {
    let mut map = n.map.lock().unwrap();
    let net = map.get_mut(id).unwrap();
    let spare = net.set.issue(&n.me, filler(free)).unwrap();
    for len in [40_000, 1000, 1] {
        while net.set.issue(&n.me, filler(len)).is_ok() {}
    }
    net.set.retract(&spare.id());
    net.refresh(&n.me(), &n.secret, now_unix());
}

fn digest(n: &Networks, id: &PublicKey) -> [u8; 32] {
    n.with(id, |n| n.set.digest()).unwrap()
}

fn version(n: &Networks) -> u64 {
    *n.changed.borrow()
}

/// 签发证书成功、发放密钥失败时，整个操作不生效，申请仍在。
#[test]
fn failed_changes_leave_no_trace() {
    let (mut ok, mut failed) = (0, 0);
    for free in (0..700).step_by(50) {
        let (n, id) = admin(None);
        let (link, _) = n.invite(&id, InviteOptions::default(), Vec::new()).unwrap();
        let invite = InviteLink::decode(&link).unwrap().secret.public();
        let guest = SecretKey::generate();
        let claim = InviteClaim {
            device: guest.public().as_bytes().to_vec(),
            box_key: BoxSecret::derive(&guest).public().as_bytes().to_vec(),
            name: "b".into(),
            created: now_unix(),
        };
        fill(&n, &id, free);
        assert!(n.add_request(&id, invite, &claim));
        let before = (digest(&n, &id), version(&n));
        match n.approve(&id, &guest.public(), None) {
            Ok((_, issued)) => {
                assert_eq!(issued.len(), 2);
                ok += 1;
            }
            Err(_) => {
                assert_eq!((digest(&n, &id), version(&n)), before);
                assert_eq!(n.with(&id, |n| n.requests().count()), Some(1));
                failed += 1;
            }
        }
    }
    assert!(ok > 0 && failed > 2, "成功 {ok} 次，失败 {failed} 次");
}

/// 记录已满、无法续签时，日常维护不发出变化通知，否则会立即再次唤醒自己。
#[test]
fn failed_upkeep_does_not_wake_itself() {
    let (n, id) = admin(None);
    let options = InviteOptions { preauthorized: true, ..Default::default() };
    let (link, _) = n.invite(&id, options, Vec::new()).unwrap();
    let guest = SecretKey::generate();
    let box_key = BoxSecret::derive(&guest).public();
    let claim = InviteLink::decode(&link).unwrap().claim(guest.public(), box_key, "b", now_unix());
    n.ingest(&id, &[claim]);
    assert!(n.with(&id, |n| !n.view.due_certs(now_unix()).is_empty()).unwrap());
    fill(&n, &id, 0);
    let before = version(&n);
    for _ in 0..3 {
        assert!(n.upkeep().is_empty());
    }
    assert_eq!(version(&n), before);
}

/// 移除设备优先于更换密钥：空间不足以更换密钥时，移除仍然生效，并说明原因。
#[test]
fn removal_survives_failed_key_rotation() {
    let mut partial = 0;
    for free in (0..500).step_by(25) {
        let (n, id) = admin(None);
        let guest = SecretKey::generate();
        n.pair_approve(&id, &guest.public(), BoxSecret::derive(&guest).public(), "b").unwrap();
        fill(&n, &id, free);
        if let Ok((issued, rotated)) = n.remove_member(&id, &guest.public()) {
            assert_eq!(n.view(&id).unwrap().standing(&guest.public()), Standing::Revoked);
            assert_eq!(rotated.is_ok(), issued.len() == 2);
            partial += usize::from(rotated.is_err());
        }
    }
    assert!(partial > 0);
}

/// 已在网络中的设备再次加入时，尚未备份的网络密钥和待处理的申请都要保留。
#[test]
fn rejoining_keeps_local_state() {
    let dir = TempDir::new();
    let (n, id) = admin(Some(dir.store()));
    let (link, _) = n.invite(&id, InviteOptions::default(), Vec::new()).unwrap();
    let invite = InviteLink::decode(&link).unwrap().secret.public();
    let guest = SecretKey::generate();
    let claim = InviteClaim {
        device: guest.public().as_bytes().to_vec(),
        box_key: BoxSecret::derive(&guest).public().as_bytes().to_vec(),
        ..Default::default()
    };
    assert!(n.add_request(&id, invite, &claim));
    let records: Vec<_> = n.with(&id, |n| n.set.iter().map(|(_, e)| e.raw.clone()).collect()).unwrap();
    n.adopt(id, &records, Vec::new()).unwrap();
    assert_eq!(n.with(&id, |n| (n.root().is_some(), n.requests().count())), Some((true, 1)));
    assert!(dir.store().networks().unwrap()[0].root.is_some());
}

#[test]
fn undeletable_root_key_is_reported() {
    let dir = TempDir::new();
    let (n, id) = admin(Some(dir.store()));
    let path = dir.0.join("networks").join(id.to_string()).join("root.key");
    assert!(path.is_file());
    // 换成目录，使删除失败
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    assert!(n.forget_root(&id).is_err());
    assert!(n.with(&id, |n| n.root().is_some()).unwrap(), "仍应提示用户备份和删除");
    std::fs::remove_dir(&path).unwrap();
    n.forget_root(&id).unwrap();
    n.save();
    assert!(!path.exists() && n.with(&id, |n| n.root().is_none()).unwrap());
}

/// 陌生人不能借证明身份之机写入大量记录。
#[test]
fn strangers_cannot_fill_records() {
    let (n, id) = admin(None);
    let options = InviteOptions { preauthorized: true, ..Default::default() };
    let (link, _) = n.invite(&id, options, Vec::new()).unwrap();
    let link = InviteLink::decode(&link).unwrap();
    let start = n.with(&id, |n| n.set.len()).unwrap();
    let claim = |k: &SecretKey, t| link.claim(k.public(), BoxSecret::derive(k).public(), "x", now_unix() + t);
    // 一个旧邀请，大量设备，每台多份申请
    for _ in 0..30 {
        let k = SecretKey::generate();
        let records: Vec<_> = (0..MAX_CREDENTIAL as u64).map(|t| claim(&k, t)).collect();
        n.check_credential(&id, &k.public(), &records).unwrap();
    }
    let len = n.with(&id, |n| n.set.len()).unwrap();
    assert!(len <= start + MAX_CREDENTIAL + MAX_STRANGER_CLAIMS, "{start} → {len}");

    // 替别的设备提交的申请，以及单次过多的记录
    let (k, other) = (SecretKey::generate(), SecretKey::generate());
    let before = digest(&n, &id);
    let checked = n.check_credential(&id, &k.public(), &[claim(&other, 0)]).unwrap();
    assert!(checked.added.is_empty() && checked.standing != Standing::Member);
    let many: Vec<_> = (0..100).map(|t| claim(&k, t)).collect();
    assert!(n.check_credential(&id, &k.public(), &many).unwrap().added.is_empty());
    assert_eq!(digest(&n, &id), before);

    // 已撤销的管理员签发的证书
    let root = n.with(&id, |n| n.root().unwrap().clone()).unwrap();
    let old = SecretKey::generate();
    n.pair_approve(&id, &old.public(), BoxSecret::derive(&old).public(), "old").unwrap();
    n.grant_admin(&id, &root, &old.public()).unwrap();
    n.revoke_admin(&id, &root, &old.public(), true).unwrap().1.unwrap();
    let cert =
        MemberCert { device: k.public().as_bytes().to_vec(), name: "x".repeat(1000), ..Default::default() };
    let forged = SignedRecord::sign(&id, &old, None, Kind::MemberCert(cert));
    let before = digest(&n, &id);
    assert_ne!(n.check_credential(&id, &k.public(), &[forged]).unwrap().standing, Standing::Member);
    assert_eq!(digest(&n, &id), before);
}
