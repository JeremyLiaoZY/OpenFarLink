//! 只依靠公共节点组网，以及成为公共节点的条件。

mod common;

use std::time::Duration;

use common::*;
use ofl_identity::SecretKey;
use ofl_node::{Config, InviteOptions, Settings, settings::format_node, settings::parse_node};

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
    // 陌生人不能使用转发
    assert!(a.node.helper_status().iter().all(|h| !h.relay));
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
