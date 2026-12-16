//! 本地管理接口的服务端。

use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::Context;
use ofl_api::{MAX_LINE, Response};
use ofl_service::Service;
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    sync::Semaphore,
};

const TIMEOUT: Duration = Duration::from_secs(30);
const MAX_CLIENTS: usize = 32;

/// 已占用的接口位置。
pub struct Listener {
    #[cfg(unix)]
    listener: tokio::net::UnixListener,
    #[cfg(windows)]
    first: tokio::net::windows::named_pipe::NamedPipeServer,
    #[cfg(windows)]
    security: crate::caller::PipeSecurity,
    path: PathBuf,
}

#[cfg(unix)]
impl Listener {
    pub fn bind(path: &Path) -> anyhow::Result<Self> {
        use std::{fs, os::unix::fs::PermissionsExt};
        if std::os::unix::net::UnixStream::connect(path).is_ok() {
            anyhow::bail!("已有后台服务在运行（{}）", path.display());
        }
        if let Some(dir) = path.parent().filter(|d| !d.exists()) {
            fs::create_dir_all(dir)?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
        let _ = fs::remove_file(path);
        let listener = tokio::net::UnixListener::bind(path)
            .with_context(|| format!("无法创建管理接口 {}", path.display()))?;
        // 默认只有运行服务的用户（通常为 root）能够连接。存在 openfarlink 组时，组内用户也能连接，
        // 但不能执行需要管理员的操作
        match crate::caller::group_id(crate::caller::GROUP) {
            Some(gid) => {
                if let Some(dir) = path.parent() {
                    std::os::unix::fs::chown(dir, None, Some(gid))?;
                    fs::set_permissions(dir, fs::Permissions::from_mode(0o750))?;
                }
                std::os::unix::fs::chown(path, None, Some(gid))?;
                fs::set_permissions(path, fs::Permissions::from_mode(0o660))?;
            }
            None => fs::set_permissions(path, fs::Permissions::from_mode(0o600))?,
        }
        Ok(Self { listener, path: path.into() })
    }

    pub async fn serve(self, service: Arc<Service>) -> anyhow::Result<()> {
        let limit = Arc::new(Semaphore::new(MAX_CLIENTS));
        loop {
            let permit = limit.clone().acquire_owned().await?;
            match self.listener.accept().await {
                Ok((stream, _)) => {
                    use std::os::unix::fs::MetadataExt;
                    let owner = std::fs::metadata(&self.path).map(|m| m.uid()).ok();
                    let uid = stream.peer_cred().ok().map(|c| c.uid());
                    let admin = uid.is_some_and(|u| u == 0 || Some(u) == owner);
                    let service = service.clone();
                    tokio::spawn(async move {
                        handle(&service, stream, admin).await;
                        drop(permit);
                    });
                }
                Err(e) => {
                    tracing::warn!("管理接口出错：{e}");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
        }
    }
}

#[cfg(unix)]
impl Drop for Listener {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(windows)]
impl Listener {
    /// 系统、管理员和交互登录的用户可以连接，拒绝远程访问。
    pub fn bind(path: &Path) -> anyhow::Result<Self> {
        let security = crate::caller::PipeSecurity::new()?;
        let first = Self::create(path, &security, true)
            .with_context(|| format!("无法创建管理接口 {}，可能已有后台服务在运行", path.display()))?;
        Ok(Self { first, security, path: path.into() })
    }

    #[allow(unsafe_code)]
    fn create(
        path: &Path,
        security: &crate::caller::PipeSecurity,
        first: bool,
    ) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
        let mut options = tokio::net::windows::named_pipe::ServerOptions::new();
        options.first_pipe_instance(first).reject_remote_clients(true);
        // SAFETY: 安全属性在 `security` 存活期间有效，调用后不再使用
        unsafe { options.create_with_security_attributes_raw(path, security.as_ptr()) }
    }

    pub async fn serve(self, service: Arc<Service>) -> anyhow::Result<()> {
        let limit = Arc::new(Semaphore::new(MAX_CLIENTS));
        let mut pipe = self.first;
        loop {
            let permit = limit.clone().acquire_owned().await?;
            let connected = pipe.connect().await;
            let next = Self::create(&self.path, &self.security, false)?;
            let stream = std::mem::replace(&mut pipe, next);
            if connected.is_ok() {
                let admin = crate::caller::client_is_admin(&stream);
                let service = service.clone();
                tokio::spawn(async move {
                    handle(&service, stream, admin).await;
                    drop(permit);
                });
            }
        }
    }
}

async fn handle(service: &Service, stream: impl AsyncRead + AsyncWrite + Unpin, admin: bool) {
    let (rx, mut tx) = tokio::io::split(stream);
    let exchange = async {
        let mut line = String::new();
        BufReader::new(rx.take(MAX_LINE as u64)).read_line(&mut line).await?;
        let response = match serde_json::from_str(&line) {
            Ok(request) if !admin && crate::caller::requires_admin(&request) => Response::Error {
                message: "此操作需要管理员权限，请以管理员身份运行".into(),
            },
            Ok(request) => {
                service.execute(request).unwrap_or_else(|e| Response::Error { message: format!("{e:#}") })
            }
            Err(_) => {
                Response::Error { message: "无法识别请求，ofl 与 ofld 的版本可能不同".into() }
            }
        };
        let mut text = serde_json::to_string(&response)?;
        text.push('\n');
        tx.write_all(text.as_bytes()).await?;
        tx.flush().await?;
        // 等对方读完再关闭，命名管道关闭时会丢弃未读的内容
        let _ = tokio::time::timeout(Duration::from_secs(2), tx.shutdown()).await;
        anyhow::Ok(())
    };
    match tokio::time::timeout(TIMEOUT, exchange).await {
        Ok(Err(e)) => tracing::debug!("管理接口连接出错：{e:#}"),
        Err(_) => tracing::debug!("管理接口连接超时"),
        Ok(Ok(())) => {}
    }
}
