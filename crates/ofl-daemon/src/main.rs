//! 后台服务 `ofld`：运行节点，管理虚拟网卡，并为命令行 `ofl` 提供本地接口。

mod api;
mod caller;
mod dns;
mod forwards;
mod log;
mod nics;
mod platform;
mod routes;
mod service;

use std::{
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::Arc,
};

use anyhow::{Context, bail};
use clap::{Args, Parser, Subcommand};
use ofl_node::{Config, Node, Settings, Store};

#[derive(Parser)]
#[command(name = "ofld", version, about = "OpenFarLink 后台服务")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// 在前台运行
    Run(RunArgs),
    /// 安装为开机自动运行的系统服务，或升级已安装的版本。需要管理员权限
    Install {
        /// 只作为公共节点运行，不加入网络，也不创建虚拟网卡
        #[arg(long)]
        public_only: bool,
        /// 固定的 UDP 端口。公共节点省略时使用 27272
        #[arg(long)]
        port: Option<u16>,
    },
    /// 停止并删除系统服务。密钥和网络数据会保留
    Uninstall,
    /// 更换设备身份，用于复制系统镜像后两台设备密钥相同的情况。须先停止服务
    ResetIdentity {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// 确认放弃本机现有的身份和全部网络
        #[arg(long)]
        yes: bool,
    },
    /// 由系统服务管理器调用
    #[command(hide = true)]
    Service(RunArgs),
}

#[derive(Args, Debug, Clone)]
pub struct RunArgs {
    /// 保存密钥、网络和设置的目录
    #[arg(long)]
    state_dir: Option<PathBuf>,
    /// 本地管理接口的位置
    #[arg(long)]
    socket: Option<PathBuf>,
    /// 固定的 UDP 端口，保存到设置中。省略时使用上次的端口；首次运行时公共节点使用 27272，其他设备随机选取
    #[arg(long)]
    port: Option<u16>,
    /// 监听的 IPv4 地址
    #[arg(long, default_value_t = Ipv4Addr::UNSPECIFIED)]
    bind: Ipv4Addr,
    /// 不监听 IPv6
    #[arg(long)]
    no_ipv6: bool,
    /// 只作为公共节点运行，不加入网络，也不创建虚拟网卡
    #[arg(long)]
    public_only: bool,
    /// 不创建虚拟网卡，用于测试
    #[arg(long, hide = true)]
    no_interface: bool,
    /// 不修改系统的 DNS 设置，用于在网络命名空间中测试
    #[arg(long, hide = true)]
    no_dns_config: bool,
    /// 允许把私有地址当作公网地址，用于测试
    #[arg(long, hide = true)]
    allow_private: bool,
    /// 运行多少秒后公开自己是公共节点，用于测试
    #[arg(long, hide = true, default_value_t = 3600)]
    publish_after: u64,
    /// 不使用程序预置的种子节点，用于测试
    #[arg(long, hide = true)]
    no_builtin_seeds: bool,
    /// 不因电池和流量计费暂停为陌生人服务，用于测试，避免结果受运行测试的电脑影响
    #[arg(long, hide = true)]
    ignore_power: bool,
}

fn main() -> anyhow::Result<()> {
    match Cli::parse().command {
        Command::Run(args) => {
            log::console();
            runtime()?.block_on(run(args, platform::interrupted()))
        }
        Command::Service(args) => service::run(args),
        Command::Install { public_only, port } => service::install(public_only, port),
        Command::Uninstall => service::uninstall(),
        Command::ResetIdentity { state_dir, yes } => reset_identity(state_dir, yes),
    }
}

fn runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread().enable_all().build()
}

/// 运行到 `stop` 完成为止。
async fn run(args: RunArgs, stop: impl Future<Output = ()>) -> anyhow::Result<()> {
    let dir = args.state_dir.clone().unwrap_or_else(platform::state_dir);
    // 先占用管理接口，防止同一台机器上运行两份
    let socket = args.socket.clone().unwrap_or_else(ofl_api::default_socket);
    let listener = api::Listener::bind(&socket)?;
    let store = Store::open(&dir)?;
    let region = load_region(&dir)?;
    let (node, incoming) = start_node(&args, store.clone(), region).await?;
    let node = Arc::new(node);
    let forwards = forwards::Forwards::start(node.clone(), Some(store));
    tracing::info!("设备 ID {}，状态目录 {}", node.id(), dir.display());
    let nics =
        Arc::new(nics::Nics::new(node.clone(), !args.no_interface && !args.public_only, !args.no_dns_config));
    let server = api::Server {
        node: node.clone(),
        nics: nics.clone(),
        forwards: forwards.clone(),
        public_only: args.public_only,
    };
    let watching = async {
        loop {
            // 明确以公共节点方式运行时，不受电源和计费影响
            if !args.public_only && !args.ignore_power {
                node.pause_public_assist(platform::should_pause().await);
            }
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        }
    };
    let result = tokio::select! {
        r = listener.serve(Arc::new(server)) => r,
        _ = nics.clone().maintain() => Ok(()),
        _ = nics.clone().deliver(incoming) => bail!("节点意外停止"),
        _ = watching => Ok(()),
        _ = stop => Ok(()),
    };
    tracing::info!("正在停止");
    if !args.no_dns_config {
        platform::dns_remove(None).await;
    }
    if nics.has_router() {
        let _ = platform::router(&[]).await;
    }
    node.shutdown().await;
    result
}

/// 公共节点默认使用的 UDP 和 TCP 端口，与种子节点相同。
const PUBLIC_PORT: u16 = 27272;

/// 状态目录中的 region.txt：只为两端都在其中网段内的陌生人转发（设计文档 6.9）。
fn load_region(dir: &std::path::Path) -> anyhow::Result<Option<Arc<ofl_node::Region>>> {
    let path = dir.join("region.txt");
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("无法读取 {}", path.display())),
    };
    let region = ofl_node::Region::parse(&text).with_context(|| format!("{} 格式有误", path.display()))?;
    tracing::info!("只为本地区的陌生人转发，共 {} 个网段", region.len());
    Ok(Some(Arc::new(region)))
}

async fn start_node(
    args: &RunArgs,
    store: Store,
    region: Option<Arc<ofl_node::Region>>,
) -> anyhow::Result<(Node, tokio::sync::mpsc::Receiver<ofl_node::Incoming>)> {
    let mut settings: Settings = store.read("settings.json")?;
    if settings.device_name.is_empty() {
        settings.device_name = platform::host_name();
    }
    if args.public_only {
        // 以此方式运行，即表明用户愿意提供公共协助
        (settings.assist_strangers, settings.assist_notified) = (true, true);
    }
    let fixed = args.port.filter(|p| *p != 0);
    // 公共节点使用约定的端口，便于他人配置防火墙（设计文档 6.2）
    let fixed = fixed.or((args.public_only && settings.port == 0).then_some(PUBLIC_PORT));
    settings.port = fixed.unwrap_or(settings.port);
    let (device, key) = (store.key("device.key")?, store.key("node.key")?);
    let mut result = None;
    for attempt in 0..10 {
        let port = match settings.port {
            0 => fastrand::u16(20_000..60_000),
            p => p,
        };
        let config = Config {
            listen: SocketAddr::new(args.bind.into(), port),
            ipv6: !args.no_ipv6,
            store: Some(store.clone()),
            settings: settings.clone(),
            allow_private: args.allow_private,
            publish_after: std::time::Duration::from_secs(args.publish_after),
            builtin_seeds: !args.no_builtin_seeds,
            relay_region: region.clone(),
            ..Config::new(device.clone(), key.clone())
        };
        match Node::start(config).await {
            Ok(started) => {
                result = Some(started);
                break;
            }
            Err(e) if fixed.is_some() => {
                return Err(e).with_context(|| format!("无法使用 UDP 端口 {port}，可能已被占用"));
            }
            Err(e) if attempt == 9 => return Err(e).context("启动节点失败"),
            Err(e) => {
                tracing::warn!("无法使用 UDP 端口 {port}，改用其他端口：{e:#}");
                settings.port = 0;
            }
        }
    }
    let (node, incoming) = result.context("启动节点失败")?;
    let port = node.port();
    node.update_settings(|s| s.port = port)?;
    Ok((node, incoming))
}

fn reset_identity(state_dir: Option<PathBuf>, yes: bool) -> anyhow::Result<()> {
    let dir = state_dir.unwrap_or_else(platform::state_dir);
    if ofl_api::call(&ofl_api::default_socket(), &ofl_api::Request::Status).is_ok() {
        bail!("请先停止后台服务");
    }
    if !yes {
        bail!(
            "更换后本机将退出所有网络，需重新加入；若本机是网络中唯一的管理员，\
             请先确认已备份恢复短语。确认后请加上 --yes"
        );
    }
    let backup = dir.join(format!("backup-{}", ofl_node::network::now_unix()));
    std::fs::create_dir_all(&backup)?;
    for name in ["device.key", "node.key", "networks", "joins.json", "cache.json"] {
        let path = dir.join(name);
        if path.exists() {
            std::fs::rename(&path, backup.join(name))?;
        }
    }
    println!("已更换身份，启动服务后生成新的密钥。旧数据保存在 {}，确认无用后请删除", backup.display());
    Ok(())
}
