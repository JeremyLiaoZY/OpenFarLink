//! 节点程序 `ofld`。

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    str::FromStr,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, bail};
use clap::{Args, Parser, Subcommand};
use ofl_identity::{PublicKey, SecretKey};
use ofl_net::VirtualNic;
use ofl_node::{Config, Node};

#[derive(Parser)]
#[command(name = "ofld", version, about = "OpenFarLink 节点程序")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// 生成设备密钥，并显示设备 ID
    Keygen {
        /// 密钥保存位置，不会覆盖已有文件
        path: PathBuf,
    },
    /// 显示密钥对应的设备 ID
    Id { path: PathBuf },
    /// 运行节点
    Run(RunArgs),
}

#[derive(Args)]
struct RunArgs {
    /// 设备密钥文件
    #[arg(long)]
    key: PathBuf,
    /// 监听的 IPv4 地址和 UDP 端口，端口为 0 时随机选择
    #[arg(long, default_value = "0.0.0.0:0")]
    listen: SocketAddr,
    /// 不监听 IPv6
    #[arg(long)]
    no_ipv6: bool,
    /// 为其他设备协调连接，需要公网可达
    #[arg(long)]
    assist: bool,
    /// 为其他设备转发密文，隐含 --assist
    #[arg(long)]
    relay: bool,
    /// 驻留的节点，格式为 <设备 ID>@<IP:端口>
    #[arg(long, value_parser = parse_home)]
    home: Option<(PublicKey, SocketAddr)>,
    /// 允许连接的设备及其虚拟 IP，格式为 <设备 ID>=<IP>，可重复
    #[arg(long = "peer", value_parser = parse_peer)]
    peers: Vec<(PublicKey, Ipv4Addr)>,
    /// 本机虚拟 IP，格式为 <IP>/<前缀长度>。需要管理员权限；省略则不创建虚拟网卡
    #[arg(long, value_parser = parse_cidr)]
    address: Option<(Ipv4Addr, u8)>,
    /// 虚拟网卡名称
    #[arg(long, default_value = "ofl0")]
    interface: String,
}

fn parse_home(s: &str) -> anyhow::Result<(PublicKey, SocketAddr)> {
    let (id, addr) = s.split_once('@').context("格式应为 <设备 ID>@<IP:端口>")?;
    Ok((id.parse()?, addr.parse()?))
}

fn parse_peer(s: &str) -> anyhow::Result<(PublicKey, Ipv4Addr)> {
    let (id, ip) = s.split_once('=').context("格式应为 <设备 ID>=<IP>")?;
    Ok((id.parse()?, ip.parse()?))
}

fn parse_cidr(s: &str) -> anyhow::Result<(Ipv4Addr, u8)> {
    let (ip, prefix) = s.split_once('/').context("格式应为 <IP>/<前缀长度>")?;
    let prefix = u8::from_str(prefix)?;
    if !(1..=32).contains(&prefix) {
        bail!("前缀长度应为 1 到 32");
    }
    Ok((ip.parse()?, prefix))
}

fn main() -> anyhow::Result<()> {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| "info,noq=warn,noq_proto=warn,noq_udp=warn".into());
    tracing_subscriber::fmt().with_env_filter(filter).with_target(false).init();
    match Cli::parse().command {
        Command::Keygen { path } => {
            let key = SecretKey::generate();
            key.save(&path).with_context(|| format!("无法写入 {}", path.display()))?;
            println!("{}", key.public());
            Ok(())
        }
        Command::Id { path } => {
            println!("{}", load(&path)?.public());
            Ok(())
        }
        Command::Run(args) => {
            tokio::runtime::Builder::new_multi_thread().enable_all().build()?.block_on(run(args))
        }
    }
}

fn load(path: &Path) -> anyhow::Result<SecretKey> {
    SecretKey::load(path).with_context(|| format!("无法读取密钥 {}", path.display()))
}

async fn run(args: RunArgs) -> anyhow::Result<()> {
    let routes: HashMap<Ipv4Addr, PublicKey> = args.peers.iter().map(|(id, ip)| (*ip, *id)).collect();
    let sources: HashMap<PublicKey, Ipv4Addr> = args.peers.iter().copied().collect();
    if routes.len() != args.peers.len() || sources.len() != args.peers.len() {
        bail!("--peer 中有重复的设备或 IP");
    }
    let config = Config {
        listen: args.listen,
        ipv6: !args.no_ipv6,
        assist: (args.assist || args.relay)
            .then(|| ofl_assist::Config { relay: args.relay, ..Default::default() }),
        home: args.home,
        peers: sources.keys().copied().collect(),
        ..Config::new(load(&args.key)?)
    };
    let nic = match args.address {
        Some((ip, prefix)) => {
            let nic = VirtualNic::create(&args.interface, ip, prefix)
                .context("创建虚拟网卡失败，请确认以管理员身份运行")?;
            tracing::info!("虚拟网卡 {} 已创建，地址 {ip}/{prefix}", nic.name()?);
            Some(Arc::new(nic))
        }
        None => None,
    };
    let (node, mut incoming) = Node::start(config).await?;

    let outbound = async {
        let Some(nic) = &nic else { return std::future::pending().await };
        let mut buf = vec![0; 65536];
        loop {
            let n = nic.recv(&mut buf).await.context("读取虚拟网卡失败")?;
            if let Some((_, IpAddr::V4(to))) = ofl_net::addresses(&buf[..n])
                && let Some(id) = routes.get(&to)
            {
                let _ = node.send(id, &buf[..n]);
            }
        }
        #[allow(unreachable_code)]
        anyhow::Ok(())
    };
    let inbound = async {
        while let Some((id, packet)) = incoming.recv().await {
            // 源地址必须属于该设备，防止伪造（设计文档 7.2）
            let allowed = ofl_net::addresses(&packet)
                .is_some_and(|(from, _)| sources.get(&id).is_some_and(|ip| from == *ip));
            if allowed && let Some(nic) = &nic {
                let _ = nic.send(&packet).await;
            }
        }
        anyhow::Ok(())
    };
    let report = async {
        let mut last = HashMap::new();
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            for s in node.status() {
                if last.insert(s.id, s.active) != Some(s.active) {
                    match s.active {
                        Some(route) => tracing::info!("设备 {:?}：{route}", s.id),
                        None => tracing::info!("设备 {:?}：未连接", s.id),
                    }
                }
            }
        }
    };
    let result = tokio::select! {
        r = outbound => r,
        r = inbound => r,
        _ = report => Ok(()),
        _ = tokio::signal::ctrl_c() => Ok(()),
    };
    node.shutdown().await;
    result
}
