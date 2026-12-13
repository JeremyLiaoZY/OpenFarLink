//! 在模拟网络中检验 DHT（设计文档 6.3）。规模较小以便在测试中运行，大规模结果用
//! `cargo run --release -p ofl-dht --example dhtsim` 得到。

mod sim;

use sim::{Params, Sim};

#[test]
fn finds_records_despite_malicious_nodes_and_churn() {
    for clustered in [false, true] {
        let p = Params { nodes: 600, malicious: 0.3, clustered, churn: 0.1, trials: 150, seed: 7 };
        let r = Sim::run(&p);
        println!("{p:?}\n{r:?}");
        assert!(r.success >= 0.99, "成功率 {:.1}%", r.success * 100.0);
        assert!(r.rounds < 6.0, "平均 {:.1} 轮", r.rounds);
    }
}
