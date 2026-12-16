//! 安装和运行系统服务：Windows 使用服务管理器，Linux 使用 systemd，macOS 使用 launchd。

#[cfg(windows)]
pub use windows::{install, run, uninstall};

#[cfg(target_os = "linux")]
pub use linux::{install, run, uninstall};

#[cfg(target_os = "macos")]
pub use macos::{install, run, uninstall};

/// 升级时先删除旧文件，正在运行的程序不受影响。
fn copy_program(from: &std::path::Path, to: &std::path::Path) -> anyhow::Result<()> {
    use anyhow::Context;
    // 安装程序已把程序放在目标位置时不必复制，路径的大小写可能不同
    let same = |a: &std::path::Path, b: &std::path::Path| match (a.canonicalize(), b.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    };
    if same(from, to) {
        return Ok(());
    }
    let temp = to.with_extension("new");
    std::fs::copy(from, &temp)
        .and_then(|_| std::fs::rename(&temp, to))
        .with_context(|| format!("无法写入 {}，请确认以管理员身份运行", to.display()))
}

#[cfg(windows)]
mod windows {
    use std::{
        ffi::OsString,
        path::{Path, PathBuf},
        process::Command,
        sync::Mutex,
        time::Duration,
    };

    use anyhow::{Context, bail};
    use tokio::sync::oneshot;
    use windows_service::{
        define_windows_service,
        service::{
            Service, ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept,
            ServiceErrorControl, ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod,
            ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
        },
        service_control_handler::{self, ServiceControlHandlerResult},
        service_dispatcher,
        service_manager::{ServiceManager, ServiceManagerAccess},
    };

    use super::copy_program;
    use crate::{RunArgs, nics::interface_name, platform};

    const NAME: &str = "OpenFarLink";
    static ARGS: Mutex<Option<RunArgs>> = Mutex::new(None);

    #[allow(unsafe_code)]
    mod entry {
        use super::*;
        define_windows_service!(ffi_main, service_main);

        pub fn dispatch() -> windows_service::Result<()> {
            service_dispatcher::start(NAME, ffi_main)
        }
    }

    /// 由服务管理器启动，直到服务停止才返回。
    pub fn run(args: RunArgs) -> anyhow::Result<()> {
        *ARGS.lock().unwrap() = Some(args);
        entry::dispatch().context("该命令只能由系统服务管理器调用，手动运行请使用 ofld run")
    }

    fn service_main(_: Vec<OsString>) {
        let Some(args) = ARGS.lock().unwrap().take() else { return };
        let dir = args.state_dir.clone().unwrap_or_else(platform::state_dir);
        let _ = std::fs::create_dir_all(&dir);
        let _ = crate::log::file(dir.join("ofld.log"));
        if let Err(e) = serve(args) {
            tracing::error!("服务异常停止：{e:#}");
        }
    }

    fn serve(args: RunArgs) -> anyhow::Result<()> {
        let (tx, rx) = oneshot::channel();
        let tx = Mutex::new(Some(tx));
        let handler = move |control| match control {
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            ServiceControl::Stop | ServiceControl::Shutdown => {
                if let Some(tx) = tx.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                ServiceControlHandlerResult::NoError
            }
            _ => ServiceControlHandlerResult::NotImplemented,
        };
        let handle = service_control_handler::register(NAME, handler)?;
        let report = |state, exit_code| {
            let accepted = match state {
                ServiceState::Running => ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
                _ => ServiceControlAccept::empty(),
            };
            handle.set_service_status(ServiceStatus {
                service_type: ServiceType::OWN_PROCESS,
                current_state: state,
                controls_accepted: accepted,
                exit_code,
                checkpoint: 0,
                wait_hint: Duration::from_secs(10),
                process_id: None,
            })
        };
        report(ServiceState::Running, ServiceExitCode::NO_ERROR)?;
        let result = crate::runtime()?.block_on(crate::run(args, async {
            let _ = rx.await;
        }));
        // 报告失败后，由服务管理器按恢复设置重新启动
        let code =
            if result.is_ok() { ServiceExitCode::NO_ERROR } else { ServiceExitCode::ServiceSpecific(1) };
        report(ServiceState::Stopped, code)?;
        result
    }

    fn program_dir() -> PathBuf {
        let base = std::env::var_os("ProgramFiles").unwrap_or_else(|| r"C:\Program Files".into());
        PathBuf::from(base).join(NAME)
    }

    fn tool(name: &str, args: &[&str]) -> anyhow::Result<()> {
        let out = Command::new(platform::system_tool(name)).args(args).output()?;
        if !out.status.success() {
            bail!("{name} {} 失败", args.join(" "));
        }
        Ok(())
    }

    /// 目录中有私钥，只允许系统和管理员访问。
    fn protect(dir: &Path) -> anyhow::Result<()> {
        std::fs::create_dir_all(dir)?;
        let path = dir.to_str().context("路径无效")?;
        // S-1-5-18 为 SYSTEM，S-1-5-32-544 为 Administrators
        tool("icacls.exe", &[path, "/setowner", "*S-1-5-32-544", "/Q"])?;
        let grants = ["*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"];
        tool("icacls.exe", &[path, "/inheritance:r", "/grant:r", grants[0], grants[1], "/Q"])
    }

    fn stop(service: &Service) -> anyhow::Result<()> {
        if service.query_status()?.current_state == ServiceState::Stopped {
            return Ok(());
        }
        let _ = service.stop();
        for _ in 0..100 {
            if service.query_status()?.current_state == ServiceState::Stopped {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        bail!("服务未能停止")
    }

    pub fn install(public_only: bool, port: Option<u16>) -> anyhow::Result<()> {
        let access = ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE;
        let manager = ServiceManager::local_computer(None::<&str>, access)
            .context("无法访问服务管理器，请以管理员身份运行")?;
        let access = ServiceAccess::QUERY_STATUS
            | ServiceAccess::START
            | ServiceAccess::STOP
            | ServiceAccess::CHANGE_CONFIG;
        let existing = manager.open_service(NAME, access).ok();
        if let Some(s) = &existing {
            stop(s)?;
        }
        // 服务以系统权限运行，程序须放在普通用户无法改写的位置
        let current = std::env::current_exe()?;
        let dir = program_dir();
        std::fs::create_dir_all(&dir)?;
        let program = dir.join("ofld.exe");
        copy_program(&current, &program)?;
        // 命令行和 Wintun 与服务程序放在一起
        for name in ["ofl.exe", "wintun.dll", "wintun-LICENSE.txt"] {
            let file = current.with_file_name(name);
            if file.exists() {
                copy_program(&file, &dir.join(name))?;
            }
        }
        protect(&platform::state_dir())?;

        let mut arguments: Vec<OsString> = vec!["service".into()];
        if public_only {
            arguments.push("--public-only".into());
        }
        if let Some(port) = port {
            arguments.extend(["--port".into(), port.to_string().into()]);
        }
        let info = ServiceInfo {
            name: NAME.into(),
            display_name: NAME.into(),
            service_type: ServiceType::OWN_PROCESS,
            start_type: ServiceStartType::AutoStart,
            error_control: ServiceErrorControl::Normal,
            executable_path: program.clone(),
            launch_arguments: arguments,
            dependencies: vec![],
            account_name: None,
            account_password: None,
        };
        let service = match existing {
            Some(s) => {
                s.change_config(&info)?;
                s
            }
            None => manager.create_service(&info, access).context("创建服务失败")?,
        };
        service.set_description("连接个人设备的虚拟局域网")?;
        let restart =
            |s| ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(s) };
        service.update_failure_actions(ServiceFailureActions {
            reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(3600)),
            reboot_msg: None,
            command: None,
            actions: Some(vec![restart(5), restart(30), restart(60)]),
        })?;
        service.set_failure_actions_on_non_crash_failures(true)?;

        // 允许其他设备主动连接本机
        let rule = format!("name={NAME}");
        let _ = tool("netsh.exe", &["advfirewall", "firewall", "delete", "rule", &rule]);
        let path = format!("program={}", program.display());
        let add = ["advfirewall", "firewall", "add", "rule", &rule, "dir=in", "action=allow", "protocol=udp"];
        tool("netsh.exe", &[&add[..], &[&path]].concat()).context("添加防火墙规则失败")?;

        service.start::<OsString>(&[]).context("启动服务失败")?;
        println!("服务 {NAME} 已安装并启动，程序位于 {}", dir.display());
        println!("日志：{}", platform::state_dir().join("ofld.log").display());
        println!("已添加 Windows 防火墙规则：允许 ofld 接收 UDP；加入网络后，允许同一网络的设备访问本机");
        Ok(())
    }

    pub fn uninstall() -> anyhow::Result<()> {
        let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
            .context("无法访问服务管理器，请以管理员身份运行")?;
        let access = ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE;
        let service = manager.open_service(NAME, access).context("没有安装服务")?;
        stop(&service)?;
        service.delete()?;
        let mut rules = vec![NAME.to_string()];
        if let Ok(entries) = std::fs::read_dir(platform::state_dir().join("networks")) {
            let ids = entries.flatten().filter_map(|e| e.file_name().to_str()?.parse().ok());
            rules.extend(ids.map(|id| interface_name(&id)));
        }
        for rule in rules {
            let name = format!("name={rule}");
            let _ = tool("netsh.exe", &["advfirewall", "firewall", "delete", "rule", &name]);
        }
        crate::runtime()?.block_on(platform::dns_remove(None));
        println!("服务已删除。密钥和网络数据保留在 {}", platform::state_dir().display());
        Ok(())
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::{path::Path, process::Command};

    use anyhow::{Context, bail};

    use crate::{RunArgs, platform};

    const UNIT: &str = "/etc/systemd/system/openfarlink.service";
    const BIN: &str = "/usr/local/bin";

    pub fn run(args: RunArgs) -> anyhow::Result<()> {
        crate::log::console();
        crate::runtime()?.block_on(crate::run(args, platform::interrupted()))
    }

    fn systemctl(args: &[&str]) -> anyhow::Result<()> {
        let status = Command::new("systemctl").args(args).status().context("未找到 systemd")?;
        if !status.success() {
            bail!("systemctl {} 失败", args.join(" "));
        }
        Ok(())
    }

    fn unit(public_only: bool, port: Option<u16>) -> String {
        let mut command = format!("{BIN}/ofld service");
        if public_only {
            command += " --public-only";
        }
        if let Some(port) = port {
            command += &format!(" --port {port}");
        }
        format!(
            "[Unit]\n\
             Description=OpenFarLink\n\
             Wants=network-online.target\n\
             After=network-online.target\n\n\
             [Service]\n\
             ExecStart={command}\n\
             Restart=on-failure\n\
             RestartSec=5\n\
             StateDirectory=openfarlink\n\
             StateDirectoryMode=0700\n\
             RuntimeDirectory=openfarlink\n\
             RuntimeDirectoryMode=0700\n\
             CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE\n\
             AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE\n\
             NoNewPrivileges=yes\n\
             ProtectSystem=strict\n\
             ProtectHome=yes\n\
             PrivateTmp=yes\n\n\
             [Install]\n\
             WantedBy=multi-user.target\n"
        )
    }

    pub fn install(public_only: bool, port: Option<u16>) -> anyhow::Result<()> {
        let current = std::env::current_exe()?;
        super::copy_program(&current, &Path::new(BIN).join("ofld"))?;
        let cli = current.with_file_name("ofl");
        if cli.exists() {
            super::copy_program(&cli, &Path::new(BIN).join("ofl"))?;
        }
        std::fs::write(UNIT, unit(public_only, port))
            .with_context(|| format!("无法写入 {UNIT}，请使用 sudo 运行"))?;
        systemctl(&["daemon-reload"])?;
        systemctl(&["enable", "openfarlink"])?;
        systemctl(&["restart", "openfarlink"])?;
        println!("服务 openfarlink 已安装并启动。日志：journalctl -u openfarlink");
        Ok(())
    }

    pub fn uninstall() -> anyhow::Result<()> {
        if !Path::new(UNIT).exists() {
            bail!("没有安装服务");
        }
        systemctl(&["disable", "--now", "openfarlink"])?;
        std::fs::remove_file(UNIT).context("无法删除服务文件，请使用 sudo 运行")?;
        systemctl(&["daemon-reload"])?;
        println!("服务已删除。密钥和网络数据保留在 {}", platform::state_dir().display());
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        #[test]
        fn unit_file() {
            let text = super::unit(true, Some(7000));
            assert!(text.contains("\nExecStart=/usr/local/bin/ofld service --public-only --port 7000\n"));
            assert!(text.lines().all(|l| !l.starts_with(' ')));
        }
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use std::{path::Path, process::Command, time::Duration};

    use anyhow::{Context, bail};

    use crate::{RunArgs, caller::GROUP, platform};

    const LABEL: &str = "org.openfarlink.ofld";
    const PLIST: &str = "/Library/LaunchDaemons/org.openfarlink.ofld.plist";
    /// 程序的实际位置。服务以 root 运行，程序及其所在目录都须只有 root 可写：装有 Homebrew 的
    /// Intel Mac 上 /usr/local/bin 通常归普通用户所有，即使文件属于 root，用户也能删除并替换它。
    const HELPER: &str = "/Library/PrivilegedHelperTools/OpenFarLink";
    /// 只放指向 [`HELPER`] 的符号链接，便于在终端中直接使用 ofl。
    const BIN: &str = "/usr/local/bin";

    /// 由 launchd 启动。launchd 不保存输出，日志写入状态目录；启动前出错时的信息见 ofld.err.log。
    pub fn run(args: RunArgs) -> anyhow::Result<()> {
        let dir = args.state_dir.clone().unwrap_or_else(platform::state_dir);
        std::fs::create_dir_all(&dir)?;
        crate::log::file(dir.join("ofld.log"))?;
        let result = crate::runtime()?.block_on(crate::run(args, platform::interrupted()));
        if let Err(e) = &result {
            tracing::error!("服务异常停止：{e:#}");
        }
        result
    }

    fn tool(program: &str, args: &[&str]) -> anyhow::Result<()> {
        let out = Command::new(program).args(args).output().with_context(|| format!("无法运行 {program}"))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            bail!("{program} {} 失败：{}", args.join(" "), err.trim());
        }
        Ok(())
    }

    /// 异常退出时由 launchd 重新启动，正常停止时不重启，与 Linux 的 Restart=on-failure 一致。
    fn plist(public_only: bool, port: Option<u16>) -> String {
        let mut args = vec![format!("{HELPER}/ofld"), "service".into()];
        if public_only {
            args.push("--public-only".into());
        }
        if let Some(port) = port {
            args.extend(["--port".into(), port.to_string()]);
        }
        let args: String = args.iter().map(|a| format!("\t\t<string>{a}</string>\n")).collect();
        let err = platform::state_dir().join("ofld.err.log");
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
             <plist version=\"1.0\">\n<dict>\n\
             \t<key>Label</key>\n\t<string>{LABEL}</string>\n\
             \t<key>ProgramArguments</key>\n\t<array>\n{args}\t</array>\n\
             \t<key>RunAtLoad</key>\n\t<true/>\n\
             \t<key>KeepAlive</key>\n\t<dict>\n\t\t<key>SuccessfulExit</key>\n\t\t<false/>\n\t</dict>\n\
             \t<key>ThrottleInterval</key>\n\t<integer>5</integer>\n\
             \t<key>StandardErrorPath</key>\n\t<string>{}</string>\n\
             </dict>\n</plist>\n",
            err.display()
        )
    }

    /// 执行安装的用户：经 sudo 时为 SUDO_USER，经安装包时为当前登录桌面的用户。
    fn installing_user() -> Option<String> {
        let console = || {
            let out = Command::new("/usr/bin/stat").args(["-f", "%Su", "/dev/console"]).output().ok()?;
            String::from_utf8(out.stdout).ok()
        };
        let user = std::env::var("SUDO_USER").ok().or_else(console)?;
        let user = user.trim();
        (!user.is_empty() && user != "root").then(|| user.to_string())
    }

    /// 创建 openfarlink 组并加入安装者，桌面程序和命令行不必以管理员身份运行（设计文档 8.1）。
    fn grant_group() -> anyhow::Result<Option<String>> {
        if crate::caller::group_id(GROUP).is_none() {
            tool("/usr/sbin/dseditgroup", &["-o", "create", "-r", "OpenFarLink", GROUP])
                .context("无法创建用户组")?;
        }
        let Some(user) = installing_user() else { return Ok(None) };
        tool("/usr/sbin/dseditgroup", &["-o", "edit", "-a", &user, "-t", "user", GROUP])
            .with_context(|| format!("无法把 {user} 加入用户组 {GROUP}"))?;
        // 系统会缓存组成员关系。卸载后重装时，旧缓存仍认为用户不在组内，须清除才能立即连接
        let _ = tool("/usr/bin/dsmemberutil", &["flushcache"]);
        Ok(Some(user))
    }

    /// 停止已加载的服务。没有加载时也视为成功。
    fn stop() {
        let _ = tool("/bin/launchctl", &["bootout", &format!("system/{LABEL}")]);
    }

    /// macOS 复制文件时保留原文件的所有者，经 sudo 复制用户编译的程序后，普通用户仍能改写它，
    /// 而服务以 root 运行。复制后改为 root 所有。
    fn copy_program(from: &Path, to: &Path) -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        super::copy_program(from, to)?;
        std::os::unix::fs::chown(to, Some(0), Some(0))
            .and_then(|_| std::fs::set_permissions(to, std::fs::Permissions::from_mode(0o755)))
            .with_context(|| format!("无法设置 {} 的权限，请使用 sudo 运行", to.display()))
    }

    /// 在 /usr/local/bin 中建立指向 [`HELPER`] 的链接。之前版本放在这里的程序文件一并替换。
    /// 新装的系统中可能没有 /usr/local/bin。
    fn link(name: &str) -> anyhow::Result<()> {
        let link = Path::new(BIN).join(name);
        std::fs::create_dir_all(BIN)
            .and_then(|_| match std::fs::remove_file(&link) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            })
            .and_then(|_| std::os::unix::fs::symlink(Path::new(HELPER).join(name), &link))
            .with_context(|| format!("无法创建 {}", link.display()))
    }

    /// 删除指向 [`HELPER`] 的链接，不动别的程序放在这里的同名文件。
    fn unlink(name: &str) {
        let link = Path::new(BIN).join(name);
        if std::fs::read_link(&link).is_ok_and(|target| target.starts_with(HELPER)) {
            let _ = std::fs::remove_file(link);
        }
    }

    pub fn install(public_only: bool, port: Option<u16>) -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(HELPER)
            .and_then(|_| std::os::unix::fs::chown(HELPER, Some(0), Some(0)))
            .and_then(|_| std::fs::set_permissions(HELPER, std::fs::Permissions::from_mode(0o755)))
            .with_context(|| format!("无法创建 {HELPER}，请使用 sudo 运行"))?;
        let current = std::env::current_exe()?;
        copy_program(&current, &Path::new(HELPER).join("ofld"))?;
        link("ofld")?;
        let cli = current.with_file_name("ofl");
        if cli.exists() {
            copy_program(&cli, &Path::new(HELPER).join("ofl"))?;
            link("ofl")?;
        }
        let dir = platform::state_dir();
        std::fs::create_dir_all(&dir)?;
        std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
        let user = grant_group()?;
        std::fs::write(PLIST, plist(public_only, port))
            .with_context(|| format!("无法写入 {PLIST}，请使用 sudo 运行"))?;
        stop();
        // 刚停止的服务可能还没有完全退出，此时 bootstrap 会失败
        let mut result = Ok(());
        for _ in 0..20 {
            result = tool("/bin/launchctl", &["bootstrap", "system", PLIST]);
            if result.is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        result.context("启动服务失败")?;
        println!("服务 {LABEL} 已安装并启动，程序位于 {HELPER}，{BIN} 中为指向它的链接");
        println!("日志：{}", dir.join("ofld.log").display());
        if let Some(user) = user {
            println!("已把 {user} 加入用户组 {GROUP}，无需 sudo 即可使用 ofl 和桌面程序");
        }
        Ok(())
    }

    pub fn uninstall() -> anyhow::Result<()> {
        if !Path::new(PLIST).exists() {
            bail!("没有安装服务");
        }
        stop();
        std::fs::remove_file(PLIST).context("无法删除服务文件，请使用 sudo 运行")?;
        let _ = tool("/usr/sbin/dseditgroup", &["-o", "delete", GROUP]);
        crate::runtime()?.block_on(platform::dns_remove(None));
        unlink("ofld");
        unlink("ofl");
        // 正在运行的本程序可能就在其中，删除不影响它继续执行
        let _ = std::fs::remove_dir_all(HELPER);
        println!("服务已删除。密钥和网络数据保留在 {}", platform::state_dir().display());
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        #[test]
        fn plist_file() {
            let text = super::plist(true, Some(7000));
            let args = "<string>/Library/PrivilegedHelperTools/OpenFarLink/ofld</string>\n\t\t<string>service</string>\n\
                        \t\t<string>--public-only</string>\n\t\t<string>--port</string>\n\t\t<string>7000</string>\n";
            assert!(text.contains(args), "{text}");
            assert!(text.starts_with("<?xml") && text.ends_with("</plist>\n"));
        }
    }
}
