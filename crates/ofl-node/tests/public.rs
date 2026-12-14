//! 只依靠公共节点组网，以及成为公共节点的条件。

mod common;

use std::{sync::Arc, time::Duration};

use common::*;
use ofl_identity::SecretKey;
use ofl_node::{Config, InviteOptions, Region, Settings, settings::format_node, settings::parse_node};
use ofl_transport::Route;

/// 愿意为陌生人服务的节点。
async fn volunteer(name: &str, seeds: Vec<String>) -> Device {
    let settings = Settings { assist_strangers: true, assist_notified: true, seeds, ..settings(name) };
    start(quick(config(&SecretKey::generate(), settings))).await
}

fn quick(c: Config) -> Config {
    Config { publish_after: Duration::ZERO, settle: Duration::from_millis(300), ..c }
}

async fn newcomer(name: &str, seeds: Vec<String>) -> Device {
    start(quick(config(&SecretKey::generate(), Settings { seeds, ..settings(name) }))).await
}

/// 不指定自己的节点，只知道一个种子，也能完成组网。种子停掉后，凭交换得到的名单继续工作。
#[tokio::test(flavor = "multi_thread")]
async fn public_nodes_are_enough() {
    let seed = volunteer("seed", vec![]).await;
    let seeds = vec![node_ref(&seed)];
    let volunteers = [volunteer("v1", seeds.clone()).await, volunteer("v2", seeds.clone()).await];
    for v in &volunteers {
        until("确认可从公网访问", 15, || v.node.reachable() == Some(true)).await;
    }
    tokio::time::sleep(Duration::from_secs(1)).await;

    let (mut a, mut b) = (newcomer("a", seeds.clone()).await, newcomer("b", seeds).await);
    let connected_nodes =
        |d: &Device| d.node.helper_status().iter().filter(|h| !h.member && h.connected).count();
    until("连接三个公共节点", 15, || connected_nodes(&a) == 3 && connected_nodes(&b) == 3).await;
    let net = a.node.create_network("home", None).unwrap();
    invite(&a, &net, &b).await;
    connected(&a, &b, "直连", 15, direct).await;
    exchange(&mut a, &mut b, &net).await;

    seed.node.shutdown().await;
    let mut c = newcomer("c", vec![]).await;
    until("a 仍有可用的节点", 60, || connected_nodes(&a) == 2).await;
    invite(&a, &net, &c).await;
    connected(&a, &c, "直连", 20, direct).await;
    exchange(&mut a, &mut c, &net).await;
    // 公共节点默认也为陌生人转发
    assert!(a.node.helper_status().iter().filter(|h| !h.member && h.connected).all(|h| h.relay));
}

/// 公共节点组成 DHT，成员能查到彼此发布的驻留节点。
#[tokio::test(flavor = "multi_thread")]
async fn dht_finds_homes() {
    // 每个节点只知道先启动的节点，其余靠 DHT 自己找到
    let mut volunteers: Vec<Device> = Vec::new();
    let mut seeds = Vec::new();
    for i in 0..5 {
        let v = volunteer(&format!("v{i}"), seeds.iter().take(2).cloned().collect()).await;
        seeds.insert(0, node_ref(&v));
        volunteers.push(v);
    }
    // 都在 127.0.0.1，同一网段在每个桶中只占两个位置，路由表不会很满
    for v in &volunteers[1..] {
        until("参与 DHT", 30, || v.node.dht_status().is_some_and(|s| s.nodes >= 2)).await;
    }
    let (a, b) = (newcomer("a", seeds.clone()).await, newcomer("b", seeds).await);
    assert_eq!(a.node.dht_status(), None, "不为陌生人服务的设备只查询");
    // 邀请链接要带上已连接的节点，刚启动时可能还没连上（macOS 上连接较慢，总是如此）
    let connected = |d: &Device| d.node.helper_status().iter().any(|h| !h.member && h.connected);
    until("连接公共节点", 15, || connected(&a) && connected(&b)).await;
    let net = a.node.create_network("home", None).unwrap();
    invite(&a, &net, &b).await;
    let records = || volunteers.iter().filter_map(|v| v.node.dht_status()).map(|s| s.records).sum::<usize>();
    // 两台设备各发布相邻两天的键，每个键保存在多个节点上
    until("发布驻留信息", 30, || records() >= 8).await;
    let homes: Vec<_> =
        b.node.helper_status().into_iter().filter(|h| !h.member && h.connected).map(|h| h.id).collect();
    // 之前的连接尝试可能已查询过，没有找到的结果会缓存一段时间
    let mut found = Vec::new();
    for _ in 0..40 {
        found = a.node.dht_homes(&b.node.id()).await;
        if !found.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert!(!found.is_empty(), "应查到 b 的驻留节点");
    assert!(found.iter().all(|n| homes.contains(&n.key().unwrap())), "{found:?} 不在 {homes:?} 中");
}

/// 无法直连时经陌生人的节点转发；达到每月上限后停止。
#[tokio::test(flavor = "multi_thread")]
async fn strangers_relay() {
    let node = volunteer("node", vec![]).await;
    let seeds = vec![node_ref(&node)];
    let (mut a, mut b) = (newcomer("a", seeds.clone()).await, newcomer("b", seeds).await);
    block(&a, &b, true);
    let relays = |d: &Device| d.node.helper_status().iter().any(|h| !h.member && h.relay);
    until("节点愿意转发", 15, || relays(&a) && relays(&b)).await;
    let net = a.node.create_network("home", None).unwrap();
    invite(&a, &net, &b).await;
    let via_node = |r| matches!(r, Route::Relay { member: false, .. });
    connected(&a, &b, "经陌生人的节点转发", 20, via_node).await;
    exchange(&mut a, &mut b, &net).await;
    let stats = || node.node.assist_stats();
    until("计入陌生人转发", 5, || stats().stranger_relays == 1 && stats().relay_month_bytes > 0).await;

    node.node.update_settings(|s| s.relay_monthly_mb = 1).unwrap();
    // 部分包可能在途中丢弃，一直发到停止转发为止
    let start = std::time::Instant::now();
    while stats().stranger_relays > 0 {
        assert!(start.elapsed() < Duration::from_secs(20), "达到上限后应停止转发");
        for _ in 0..100 {
            let _ = send(&a, &b, &net, 1280);
            tokio::task::yield_now().await;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(stats().relay_month_bytes >= 1_000_000);
}

/// 正在使用的转发节点离线后，换到另一个节点。
#[tokio::test(flavor = "multi_thread")]
async fn relay_moves_when_node_leaves() {
    let first = volunteer("n1", vec![]).await;
    let second = volunteer("n2", vec![]).await;
    let seeds = vec![node_ref(&first), node_ref(&second)];
    let (mut a, mut b) = (newcomer("a", seeds.clone()).await, newcomer("b", seeds).await);
    block(&a, &b, true);
    let relays = |d: &Device| d.node.helper_status().iter().filter(|h| !h.member && h.relay).count();
    until("两个节点都愿意转发", 15, || relays(&a) == 2 && relays(&b) == 2).await;
    let net = a.node.create_network("home", None).unwrap();
    invite(&a, &net, &b).await;
    let via_node = |r| matches!(r, Route::Relay { member: false, .. });
    connected(&a, &b, "转发", 20, via_node).await;
    let used = |d: &Device| d.node.assist_stats().stranger_relays > 0;
    until("确定使用的节点", 5, || used(&first) || used(&second)).await;
    let (gone, other) = if used(&first) { (first, second) } else { (second, first) };
    gone.node.shutdown().await;
    until("另一个节点开始转发", 40, || used(&other)).await;
    let new = other.node.node_id();
    connected(&a, &b, "改经另一个节点转发", 30, |r| matches!(r, Route::Relay { via, .. } if via == new))
        .await;
    exchange(&mut a, &mut b, &net).await;
}

/// 只转发本地区时，本地区之外的设备得不到转发。
#[tokio::test(flavor = "multi_thread")]
async fn relays_only_within_region() {
    for (range, expected) in [("10.0.0.0/8", false), ("127.0.0.0/8", true)] {
        let region = Some(Arc::new(Region::parse(range).unwrap()));
        let settings = Settings { assist_strangers: true, assist_notified: true, ..settings("node") };
        let node =
            start(quick(Config { relay_region: region, ..config(&SecretKey::generate(), settings) })).await;
        let guest = newcomer("guest", vec![node_ref(&node)]).await;
        let served = || guest.node.helper_status().iter().find(|h| h.connected).map(|h| h.relay);
        until("连接节点", 10, || served().is_some()).await;
        assert_eq!(served(), Some(expected), "{range}");
    }
}

/// 没有告知用户、用户关闭或暂停时，都不为陌生人服务。
#[tokio::test(flavor = "multi_thread")]
async fn strangers_are_served_only_with_consent() {
    let node = volunteer("node", vec![]).await;
    let guest = newcomer("guest", vec![node_ref(&node)]).await;
    let served = || node.node.assist_stats().strangers == 1;
    until("为陌生人服务", 10, served).await;
    node.node.pause_public_assist(Some("正在使用电池".into()));
    until("暂停后断开", 5, || !served()).await;
    let refused = || guest.node.helper_status().iter().any(|h| h.error.is_some());
    until("说明原因", 10, refused).await;
    node.node.pause_public_assist(None);
    until("恢复服务", 30, served).await;
    node.node.update_settings(|s| s.assist_notified = false).unwrap();
    until("未告知时不服务", 5, || !served()).await;
    node.node.update_settings(|s| (s.assist_notified, s.assist_strangers) = (true, false)).unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!served());
    // 管理员指定的口令不受影响
    node.node.update_settings(|s| s.node_password = "pw".into()).unwrap();
    let reference = node_ref(&node);
    guest.node.update_settings(|s| s.nodes = vec![reference]).unwrap();
    until("凭口令使用", 70, || node.node.assist_stats().trusted == 1).await;
}

/// 网络要求只用自己的节点时，不连接公共节点。
#[tokio::test(flavor = "multi_thread")]
async fn own_nodes_only() {
    let public = volunteer("public", vec![]).await;
    let own = server(false).await;
    let a = newcomer("a", vec![node_ref(&public)]).await;
    until("使用公共节点", 10, || public.node.assist_stats().strangers == 1).await;
    let net = create(&a, "home", &own);
    a.node.set_policy(&net, |p| p.own_nodes_only = true).unwrap();
    until("断开公共节点", 10, || public.node.assist_stats().strangers == 0).await;
    until("使用自己的节点", 10, || own.node.assist_stats().trusted == 1).await;
    let link = a.node.invite(&net, InviteOptions::default()).unwrap();
    let nodes = ofl_identity::InviteLink::decode(&link).unwrap().nodes;
    let expected = format_node(&parse_node(&node_ref(&own)).unwrap());
    assert_eq!(nodes.iter().map(format_node).collect::<Vec<_>>(), [expected]);
}
