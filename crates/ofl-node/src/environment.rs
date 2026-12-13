//! 发现网络切换和休眠唤醒。
//!
//! 各平台的变化通知接口不同，且在休眠、虚拟机等情况下并不可靠，因此采用低频轮询。

use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};

use crate::Inner;

const INTERVAL: Duration = Duration::from_secs(2);
/// 两次轮询的实际间隔超出这么多，说明系统曾经休眠。
const SLEPT: Duration = Duration::from_secs(10);

impl Inner {
    pub fn network_changed(&self) {
        self.transport.mux.network_changed();
        self.env.send_modify(|n| *n += 1);
    }
}

pub async fn run(inner: Arc<Inner>) {
    let current = || {
        let mut ips = inner.interface_ips();
        ips.sort();
        ips
    };
    let mut ips = current();
    let mut last = SystemTime::now();
    loop {
        tokio::time::sleep(INTERVAL).await;
        let now = SystemTime::now();
        let slept = now.duration_since(last).is_ok_and(|d| d > INTERVAL + SLEPT);
        last = now;
        let new = current();
        if slept || new != ips {
            match slept {
                true => tracing::info!("系统刚从休眠中恢复，重新检查连接"),
                false => tracing::info!("网络环境有变化，重新检查连接"),
            }
            ips = new;
            inner.network_changed();
        }
    }
}
