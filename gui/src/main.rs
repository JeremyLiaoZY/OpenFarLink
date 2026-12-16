//! OpenFarLink 桌面图形界面（设计文档 8.1）。不持有网卡和密钥，经本地接口与 `ofld` 通信，
//! 与命令行 `ofl` 使用同一套请求。

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use ofl_api::{Request, Response};
use tauri::{
    AppHandle, Manager, WindowEvent,
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent},
};

/// 托盘提示的刷新间隔。
const TRAY_REFRESH: Duration = Duration::from_secs(5);

/// 界面语言是否为英文，由页面通过 [`set_lang`] 告知，用于托盘和本程序给出的提示。
static ENGLISH: AtomicBool = AtomicBool::new(false);

/// 按界面语言选择文字。
fn tr(zh: &str, en: &str) -> String {
    if ENGLISH.load(Ordering::Relaxed) { en } else { zh }.into()
}

fn explain(e: &std::io::Error) -> String {
    use std::io::ErrorKind::*;
    match e.kind() {
        NotFound | ConnectionRefused => tr(
            "无法连接后台服务。请确认已以管理员身份运行 ofld install",
            "Cannot reach the background service. Make sure ofld install was run as administrator",
        ),
        PermissionDenied if cfg!(windows) => {
            tr("没有权限连接后台服务", "No permission to reach the background service")
        }
        PermissionDenied => tr(
            "没有权限连接后台服务。请把当前用户加入 openfarlink 组后重新登录",
            "No permission to reach the background service. Add your user to the openfarlink group and log in again",
        ),
        _ => tr("与后台服务通信失败：", "Failed to talk to the background service: ") + &e.to_string(),
    }
}

fn send(request: &Request) -> Result<Response, String> {
    ofl_api::call(&ofl_api::default_socket(), request).map_err(|e| explain(&e))
}

/// 向后台服务发送一条请求。请求格式与命令行相同。
#[tauri::command]
async fn call(request: Request) -> Result<Response, String> {
    tauri::async_runtime::spawn_blocking(move || send(&request)).await.map_err(|e| e.to_string())?
}

/// 界面中可以修改的本机设置，与后台的 `ASSIST_SETTINGS` 一致。
const SETTINGS: &[&str] = &["assist_strangers", "relay_strangers", "relay_members", "relay_monthly_mb"];

/// 修改本机设置。Windows 上普通用户无权修改，此时弹出管理员确认，经命令行 ofl 完成。
#[tauri::command]
async fn set_setting(key: String, value: String) -> Result<(), String> {
    if !SETTINGS.contains(&key.as_str())
        || value.is_empty()
        || !value.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return Err(tr("无效的设置", "Invalid setting"));
    }
    tauri::async_runtime::spawn_blocking(move || {
        let request = Request::Set { key: key.clone(), value: value.clone() };
        match send(&request)? {
            Response::Error { message } if cfg!(windows) && message.contains("管理员") => {
                elevated(&["set", &key, &value], false)
            }
            Response::Error { message } => Err(message),
            _ => Ok(()),
        }
    })
    .await
    .map_err(|e| e.to_string())?
}

/// 在以管理员身份运行的新窗口中显示恢复短语，引导用户抄写并核对（`ofl backup`）。
#[tauri::command]
async fn backup_phrase(network: String) -> Result<(), String> {
    if network.is_empty() || !network.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(tr("无效的网络", "Invalid network"));
    }
    tauri::async_runtime::spawn_blocking(move || {
        elevated(&["--network", &network, "backup", "--pause"], true)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// 以管理员身份运行已安装的 ofl.exe。参数已检查只含字母、数字和连字符。
/// `window` 为真时在新窗口中运行，不等待结束；否则隐藏窗口并等待结果。
#[cfg(windows)]
fn elevated(args: &[&str], window: bool) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    // 使用 ofld install 安装到 Program Files 的副本，普通用户无法改写
    let base = std::env::var_os("ProgramFiles").unwrap_or_else(|| r"C:\Program Files".into());
    let cli = std::path::Path::new(&base).join("OpenFarLink").join("ofl.exe");
    if !cli.exists() {
        return Err(tr(
            "找不到 ofl.exe，请先以管理员身份运行 ofld install",
            "ofl.exe not found. Run ofld install as administrator first",
        ));
    }
    let path = cli.display().to_string().replace('\'', "''");
    let args: Vec<_> = args.iter().map(|a| format!("'{a}'")).collect();
    let args = args.join(",");
    let script = if window {
        format!(
            "try {{ Start-Process -FilePath '{path}' -ArgumentList {args} -Verb RunAs; exit 0 }} \
             catch {{ exit 1223 }}"
        )
    } else {
        format!(
            "try {{ $p = Start-Process -FilePath '{path}' -ArgumentList {args} -Verb RunAs \
             -WindowStyle Hidden -Wait -PassThru; exit $p.ExitCode }} catch {{ exit 1223 }}"
        )
    };
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let status = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map_err(|e| {
            tr("无法请求管理员确认：", "Cannot ask for administrator approval: ") + &e.to_string()
        })?;
    match status.code() {
        Some(0) => Ok(()),
        // 用户在管理员确认中选择了“否”，界面不提示
        Some(1223) => Err(CANCELLED.into()),
        _ => Err(tr("修改失败", "The change failed")),
    }
}

/// 在“终端”中以管理员身份运行已安装的 ofl，目前只用于查看恢复短语，需要交互。
/// 参数已检查只含字母、数字和连字符。修改本机设置在 macOS 上不需要管理员，不经过这里。
#[cfg(target_os = "macos")]
fn elevated(args: &[&str], _: bool) -> Result<(), String> {
    // 使用 ofld install 安装的副本，所在目录只有 root 可写。/usr/local/bin 中只是链接，
    // 其所在目录可能归普通用户所有，不能用于 sudo
    const CLI: &str = "/Library/PrivilegedHelperTools/OpenFarLink/ofl";
    if !std::path::Path::new(CLI).exists() {
        return Err(tr(
            "找不到 ofl，请重新打开 OpenFarLink 以安装后台服务",
            "ofl not found. Reopen OpenFarLink to install the background service",
        ));
    }
    let command = format!("{CLI} {}", args.join(" "));
    // 经 .command 文件在“终端”中打开，不需要控制“终端”的权限
    use std::os::unix::fs::PermissionsExt;
    let file = std::env::temp_dir().join("openfarlink.command");
    std::fs::write(&file, format!("#!/bin/sh\nsudo {command}\n"))
        .and_then(|_| std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o700)))
        .and_then(|_| {
            std::process::Command::new("/usr/bin/open").args(["-a", "Terminal"]).arg(&file).status()
        })
        .map_err(|e| tr("无法打开终端：", "Cannot open Terminal: ") + &e.to_string())?;
    Ok(())
}

/// 经 macOS 的管理员授权以 root 运行一条 shell 命令，`prompt` 显示在授权窗口中。
#[cfg(target_os = "macos")]
fn admin_shell(command: &str, prompt: &str) -> Result<(), String> {
    let quote = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
    let script = format!(
        "do shell script \"{}\" with prompt \"{}\" with administrator privileges",
        quote(command),
        quote(prompt)
    );
    let out =
        std::process::Command::new("/usr/bin/osascript").args(["-e", &script]).output().map_err(|e| {
            tr("无法请求管理员授权：", "Cannot ask for administrator approval: ") + &e.to_string()
        })?;
    if out.status.success() {
        return Ok(());
    }
    let error = String::from_utf8_lossy(&out.stderr);
    // 用户取消授权（错误 -128），界面不提示
    if error.contains("(-128)") {
        return Err(CANCELLED.into());
    }
    Err(tr("操作失败：", "The operation failed: ") + error.trim())
}

/// 把字符串放进 shell 单引号中。
#[cfg(target_os = "macos")]
fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// 后台服务未安装或版本与界面不同时（.dmg 版首次打开或升级后），经管理员授权运行程序包内的
/// install.sh 安装。.pkg 版在安装时已完成，不会弹出。
#[cfg(target_os = "macos")]
fn ensure_service() {
    // 本程序位于 OpenFarLink.app/Contents/MacOS/ 下；直接运行未打包的程序时不安装
    let Some(app) = std::env::current_exe().ok().and_then(|e| e.ancestors().nth(3).map(|a| a.to_path_buf()))
    else {
        return;
    };
    let script = app.join("Contents/Resources/install.sh");
    if app.extension().is_none_or(|e| e != "app") || !script.exists() {
        return;
    }
    let current = matches!(
        ofl_api::call(&ofl_api::default_socket(), &Request::Status),
        Ok(Response::Status(s)) if s.version == env!("CARGO_PKG_VERSION")
    );
    if current {
        return;
    }
    let command =
        format!("{} {}", shell_quote(&script.to_string_lossy()), shell_quote(&app.to_string_lossy()));
    // 此时页面尚未告知界面语言，同时显示中英文
    let prompt =
        "OpenFarLink 需要安装后台服务才能组网。\nOpenFarLink needs to install its background service.";
    if let Err(e) = admin_shell(&command, prompt)
        && e != CANCELLED
    {
        eprintln!("{e}");
    }
}

#[cfg(target_os = "linux")]
fn elevated(args: &[&str], _: bool) -> Result<(), String> {
    if args.contains(&"backup") {
        return Err(tr(
            "请在终端中运行 sudo ofl backup 查看恢复短语",
            "Run sudo ofl backup in a terminal to view the recovery phrase",
        ));
    }
    Err(tr("此操作需要管理员权限", "This needs administrator rights"))
}

/// 用户取消管理员确认时返回的错误，界面据此不显示错误。
const CANCELLED: &str = "CANCELLED";

/// 页面切换语言时调用，托盘菜单随之更新。
#[tauri::command]
fn set_lang(app: AppHandle, lang: String) {
    ENGLISH.store(lang == "en", Ordering::Relaxed);
    if let Some(tray) = app.tray_by_id("main")
        && let Ok(menu) = tray_menu(&app)
    {
        let _ = tray.set_menu(Some(menu));
        let _ = tray.set_tooltip(Some(tray_text()));
    }
}

/// 把邀请链接画成二维码（SVG），供手机扫描。
#[tauri::command]
fn qr(text: String) -> Result<String, String> {
    let code = qrcode::QrCode::new(text.as_bytes())
        .map_err(|e| tr("无法生成二维码：", "Cannot create the QR code: ") + &e.to_string())?;
    Ok(code.render::<qrcode::render::svg::Color>().min_dimensions(220, 220).quiet_zone(true).build())
}

fn show(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
    }
}

fn tray_menu(app: &AppHandle) -> tauri::Result<Menu<tauri::Wry>> {
    let open =
        MenuItem::with_id(app, "open", tr("打开 OpenFarLink", "Open OpenFarLink"), true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", tr("退出界面", "Quit"), true, None::<&str>)?;
    Menu::with_items(app, &[&open, &quit])
}

fn tray(app: &AppHandle) -> tauri::Result<TrayIcon> {
    let menu = tray_menu(app)?;
    let mut builder = TrayIconBuilder::with_id("main")
        .tooltip("OpenFarLink")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id.as_ref() {
            "open" => show(app),
            // 只退出界面，后台服务和网络连接不受影响
            "quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    builder.build(app)
}

/// 托盘提示中显示在线设备数。
fn tray_text() -> String {
    let Ok(Response::Status(s)) = send(&Request::Status) else {
        return tr("OpenFarLink：后台服务未运行", "OpenFarLink: background service not running");
    };
    let online: usize =
        s.networks.iter().map(|n| n.members.iter().filter(|m| !m.me && m.path.is_some()).count()).sum();
    let total: usize = s.networks.iter().map(|n| n.members.iter().filter(|m| !m.me).count()).sum();
    let mut text = if ENGLISH.load(Ordering::Relaxed) {
        format!("OpenFarLink: {online}/{total} devices connected")
    } else {
        format!("OpenFarLink：{online}/{total} 台设备已连接")
    };
    let waiting: usize = s.networks.iter().map(|n| n.requests.len()).sum();
    if waiting > 0 {
        text += &if ENGLISH.load(Ordering::Relaxed) {
            format!(", {waiting} join requests waiting")
        } else {
            format!("，{waiting} 个加入申请待批准")
        };
    }
    text
}

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![call, qr, set_setting, set_lang, backup_phrase])
        .setup(|app| {
            let tray = tray(app.handle())?;
            #[cfg(target_os = "macos")]
            std::thread::spawn(ensure_service);
            // 开机自动启动时只在托盘中运行
            if !std::env::args().any(|a| a == "--minimized") {
                show(app.handle());
            }
            std::thread::spawn(move || {
                loop {
                    let _ = tray.set_tooltip(Some(tray_text()));
                    std::thread::sleep(TRAY_REFRESH);
                }
            });
            Ok(())
        })
        .on_window_event(|window, event| {
            // 关闭窗口时缩到托盘，从托盘菜单退出
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .build(tauri::generate_context!())
        .expect("failed to start the GUI")
        .run(|app, event| {
            // macOS 上点击程序坞中的图标时重新显示窗口
            #[cfg(target_os = "macos")]
            if let tauri::RunEvent::Reopen { .. } = event {
                show(app);
            }
            #[cfg(not(target_os = "macos"))]
            let _ = (app, event);
        });
}
