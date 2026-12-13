//! 执行打洞状态机的动作。

use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use ofl_identity::PublicKey;
use ofl_nat::{Action, Puncher, Role, Side, Status};
use ofl_proto::{introduction::Introduction, probe::SessionId};
use ofl_transport::Route;
use tokio::sync::{mpsc, oneshot};

use crate::{Inner, coordinate::Local};

/// 得出结果后继续回应对方的时间，对方可能稍晚才确认。
const LINGER: Duration = Duration::from_secs(10);

/// 使用 `keys` 中的会话和密钥打洞，目标为 `remote` 的候选地址。
pub async fn punch(
    inner: Arc<Inner>,
    peer: PublicKey,
    keys: &Introduction,
    remote: &Introduction,
    local: &Local,
) -> Option<Route> {
    let (session, key) = (keys.session().ok()?, keys.probe_key().ok()?);
    let side = Side { nat: local.nat, step: local.step, last_port: local.last_port };
    let other = Side { nat: remote.nat(), step: remote.port_step, last_port: remote.last_port.parse().ok() };
    let mut puncher =
        Puncher::new(session, key, inner.mains.clone(), remote.candidates(), side, other, Instant::now());
    // 已有其他碰撞在进行时，只做直接探测
    let permit = match puncher.role() {
        Role::None => None,
        _ => {
            let permit = inner.collision.clone().try_acquire_owned().ok();
            if permit.is_none() {
                puncher.direct_only();
                inner.postponed.lock().unwrap().insert(peer);
            }
            permit
        }
    };
    tracing::debug!(
        "开始打洞，候选 {:?}，碰撞角色 {:?}，本机 {:?}，对方 {:?}",
        remote.candidates(),
        puncher.role(),
        (local.step, local.last_port),
        (remote.port_step, &remote.last_port)
    );
    let (tx, rx) = oneshot::channel();
    let me = inner.clone();
    inner.spawn(async move {
        drive(me, session, &mut puncher, tx, permit).await;
    });
    rx.await.ok()?
}

async fn drive(
    inner: Arc<Inner>,
    session: SessionId,
    puncher: &mut Puncher,
    done: oneshot::Sender<Option<Route>>,
    mut permit: Option<tokio::sync::OwnedSemaphorePermit>,
) {
    let (tx, mut packets) = mpsc::channel(256);
    inner.sessions.lock().unwrap().insert(session, tx);
    let mut done = Some(done);
    let mut linger_until = None;
    loop {
        let now = Instant::now();
        if linger_until.is_some_and(|t| now >= t) {
            break;
        }
        if linger_until.is_none() {
            let result = match puncher.status(now) {
                Status::Working => None,
                Status::Reachable(p) => {
                    tracing::info!("打洞成功：{}，往返 {:?}", p.addr, p.rtt);
                    Some(Some(Route::Direct { sock: p.sock, addr: p.addr }))
                }
                Status::Failed => {
                    tracing::info!("打洞失败");
                    Some(None)
                }
            };
            match result {
                Some(route) => {
                    let _ = done.take().expect("只完成一次").send(route);
                    linger_until = Some(now + LINGER);
                    if permit.take().is_some() {
                        let postponed = std::mem::take(&mut *inner.postponed.lock().unwrap());
                        let peers = postponed.iter().filter_map(|id| inner.existing_peer(id));
                        peers.for_each(|p| p.on_reachable());
                    }
                }
                None => {
                    let actions = puncher.tick(now);
                    run(&inner, puncher, actions);
                }
            }
        }
        let wake = linger_until.unwrap_or_else(|| puncher.next_wakeup());
        tokio::select! {
            Some(p) = packets.recv() => {
                let actions = puncher.on_packet(p.sock, p.from, &p.data, Instant::now());
                run(&inner, puncher, actions);
            }
            _ = tokio::time::sleep_until(wake.into()) => {}
        }
    }
    inner.sessions.lock().unwrap().remove(&session);
    inner.transport.mux.remove_sockets(&puncher.unused_sockets());
}

fn run(inner: &Inner, puncher: &mut Puncher, actions: Vec<Action>) {
    let mux = &inner.transport.mux;
    for action in actions {
        match action {
            // 某个候选不可达是正常情况
            Action::Send { sock, to, data } => {
                let _ = mux.send_probe(sock, to, &data);
            }
            Action::OpenSockets(n) => {
                let any = SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0);
                let socks: Vec<_> = (0..n).map_while(|_| mux.add_socket(any).ok()).collect();
                tracing::info!("直接探测无果，打开 {} 个套接字进行端口碰撞", socks.len());
                puncher.add_collision_sockets(&socks);
            }
        }
    }
}
