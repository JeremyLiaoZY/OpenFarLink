//! 执行打洞状态机的动作。

use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use ofl_nat::{Action, NatBehavior, Puncher, Status};
use ofl_proto::{message::Introduction, probe::SessionId};
use ofl_transport::Route;
use tokio::sync::{mpsc, oneshot};

use crate::Inner;

/// 得出结果后继续回应对方的时间，对方可能稍晚才确认。
const LINGER: Duration = Duration::from_secs(10);

/// 使用 `keys` 中的会话和密钥打洞，目标为 `remote` 的候选地址。
pub async fn punch(
    inner: Arc<Inner>,
    keys: &Introduction,
    remote: &Introduction,
    nat: NatBehavior,
) -> Option<Route> {
    let (session, key) = (keys.session().ok()?, keys.probe_key().ok()?);
    let mut puncher = Puncher::new(
        session,
        key,
        inner.mains.clone(),
        remote.candidates(),
        nat,
        remote.nat(),
        Instant::now(),
    );
    tracing::debug!("开始打洞，候选 {:?}，碰撞角色 {:?}", remote.candidates(), puncher.role());
    let (tx, rx) = oneshot::channel();
    tokio::spawn(async move { drive(inner, session, &mut puncher, tx).await });
    rx.await.ok()?
}

async fn drive(
    inner: Arc<Inner>,
    session: SessionId,
    puncher: &mut Puncher,
    done: oneshot::Sender<Option<Route>>,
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
