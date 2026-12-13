//! 大规模 DHT 模拟（设计文档 6.3）。
//!
//! ```text
//! cargo run --release -p ofl-dht --example dhtsim -- [节点数] [恶意比例] [下线比例] [查找次数]
//! cargo run --release -p ofl-dht --example dhtsim -- 10000 0.3 0.1 1000
//! ```

#[path = "../tests/sim/mod.rs"]
mod sim;

use sim::{Params, Sim};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let arg = |i: usize, default: f64| args.get(i).and_then(|a| a.parse().ok()).unwrap_or(default);
    let base = Params {
        nodes: arg(0, 10_000.0) as usize,
        malicious: arg(1, 0.3),
        clustered: false,
        churn: arg(2, 0.1),
        trials: arg(3, 1000.0) as usize,
        seed: 1,
    };
    for clustered in [false, true] {
        let p = Params { clustered, ..base.clone() };
        let started = std::time::Instant::now();
        let r = Sim::run(&p);
        println!(
            "{} 个节点，恶意 {:.0}%（{}），下线 {:.0}%：成功率 {:.2}%，平均 {:.1} 轮、{:.1} 条消息、{:.0} ms；\
             路由表平均 {:.0} 个节点，其中恶意 {:.0}%（模拟用时 {:.1?}）",
            p.nodes,
            p.malicious * 100.0,
            if clustered { "集中在 16 个网段" } else { "各自不同网段" },
            p.churn * 100.0,
            r.success * 100.0,
            r.rounds,
            r.messages,
            r.time_ms,
            r.table,
            r.table_malicious * 100.0,
            started.elapsed(),
        );
    }
}
