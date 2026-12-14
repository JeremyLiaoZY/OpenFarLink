//! OpenFarLink 桌面图形界面（设计文档 8.1）。不持有网卡和密钥，经本地接口与 `ofld` 通信，
//! 与命令行 `ofl` 使用同一套请求。

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::time::Duration;

use ofl_api::{Request, Response};
use tauri::{
    AppHandle, Manager, WindowEvent,
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent},
};

/// 托盘提示的刷新间隔。
const TRAY_REFRESH: Duration = Duration::from_secs(5);

fn explain(e: &std::io::Error) -> String {
    use std::io::ErrorKind::*;
    match e.kind() {
        NotFound | ConnectionRefused => "无法连接后台服务。请确认已以管理员身份运行 ofld install".into(),
        PermissionDenied if cfg!(windows) => "没有权限连接后台服务".into(),
        PermissionDenied => "没有权限连接后台服务。请把当前用户加入 openfarlink 组后重新登录".into(),
        _ => format!("与后台服务通信失败：{e}"),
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
        return Err("无效的设置".into());
    }
    tauri::async_runtime::spawn_blocking(move || {
        let request = Request::Set { key: key.clone(), value: value.clone() };
        match send(&request)? {
            Response::Error { message } if cfg!(windows) && message.contains("管理员") => {
                elevated_set(&key, &value)
            }
            Response::Error { message } => Err(message),
            _ => Ok(()),
        }
    })
    .await
    .map_err(|e| e.to_string())?
}

/// 以管理员身份运行已安装的 ofl.exe。键和值已检查只含字母和数字。
#[cfg(windows)]
fn elevated_set(key: &str, value: &str) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    // 使用 ofld install 安装到 Program Files 的副本，普通用户无法改写
    let base = std::env::var_os("ProgramFiles").unwrap_or_else(|| r"C:\Program Files".into());
    let cli = std::path::Path::new(&base).join("OpenFarLink").join("ofl.exe");
    if !cli.exists() {
        return Err("找不到 ofl.exe，请先以管理员身份运行 ofld install".into());
    }
    let path = cli.display().to_string().replace('\'', "''");
    let script = format!(
        "try {{ $p = Start-Process -FilePath '{path}' -ArgumentList 'set','{key}','{value}' \
         -Verb RunAs -WindowStyle Hidden -Wait -PassThru; exit $p.ExitCode }} catch {{ exit 1223 }}"
    );
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let status = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map_err(|e| format!("无法请求管理员确认：{e}"))?;
    match status.code() {
        Some(0) => Ok(()),
        Some(1223) => Err("已取消".into()),
        _ => Err("修改失败".into()),
    }
}

#[cfg(not(windows))]
fn elevated_set(_: &str, _: &str) -> Result<(), String> {
    Err("此操作需要管理员权限".into())
}

/// 把邀请链接画成二维码（SVG），供手机扫描。
#[tauri::command]
fn qr(text: String) -> Result<String, String> {
    let code = qrcode::QrCode::new(text.as_bytes()).map_err(|e| format!("无法生成二维码：{e}"))?;
    Ok(code.render::<qrcode::render::svg::Color>().min_dimensions(220, 220).quiet_zone(true).build())
}

fn show(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
    }
}

fn tray(app: &AppHandle) -> tauri::Result<TrayIcon> {
    let open = MenuItem::with_id(app, "open", "打开 OpenFarLink", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "退出界面", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&open, &quit])?;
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
        return "OpenFarLink：后台服务未运行".into();
    };
    let online: usize =
        s.networks.iter().map(|n| n.members.iter().filter(|m| !m.me && m.path.is_some()).count()).sum();
    let total: usize = s.networks.iter().map(|n| n.members.iter().filter(|m| !m.me).count()).sum();
    let mut text = format!("OpenFarLink：{online}/{total} 台设备已连接");
    let waiting: usize = s.networks.iter().map(|n| n.requests.len()).sum();
    if waiting > 0 {
        text += &format!("，{waiting} 个加入申请待批准");
    }
    text
}

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![call, qr, set_setting])
        .setup(|app| {
            let tray = tray(app.handle())?;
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
        .run(tauri::generate_context!())
        .expect("启动界面失败");
}
