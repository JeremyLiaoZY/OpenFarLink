//! 日志输出。

use tracing_subscriber::EnvFilter;

fn filter() -> EnvFilter {
    EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| "info,noq=warn,noq_proto=warn,noq_udp=warn,tun_rs=warn".into())
}

/// 输出到终端。Linux 服务的输出由 journald 保存，Windows 和 macOS 的服务写入文件。
pub fn console() {
    // 写入 journal 或文件时不带颜色
    let ansi = std::io::IsTerminal::is_terminal(&std::io::stdout()) && std::env::var_os("NO_COLOR").is_none();
    tracing_subscriber::fmt().with_env_filter(filter()).with_target(false).with_ansi(ansi).init();
}

/// 输出到文件，超过上限时保留一份旧文件。
#[cfg(any(windows, target_os = "macos"))]
pub fn file(path: std::path::PathBuf) -> std::io::Result<()> {
    let file = std::sync::Mutex::new(RotatingFile::open(path)?);
    tracing_subscriber::fmt()
        .with_env_filter(filter())
        .with_target(false)
        .with_ansi(false)
        .with_writer(file)
        .init();
    Ok(())
}

#[cfg(any(windows, target_os = "macos"))]
struct RotatingFile {
    path: std::path::PathBuf,
    file: std::fs::File,
    size: u64,
}

#[cfg(any(windows, target_os = "macos"))]
impl RotatingFile {
    const LIMIT: u64 = 5 * 1024 * 1024;

    fn open(path: std::path::PathBuf) -> std::io::Result<Self> {
        let file = std::fs::OpenOptions::new().create(true).append(true).open(&path)?;
        let size = file.metadata()?.len();
        Ok(Self { path, file, size })
    }
}

#[cfg(any(windows, target_os = "macos"))]
impl std::io::Write for RotatingFile {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.size > Self::LIMIT {
            let _ = std::fs::rename(&self.path, self.path.with_extension("old.log"));
            *self = Self::open(self.path.clone())?;
            // 无法改名时继续写入，避免每次都重试
            self.size = 0;
        }
        let n = self.file.write(buf)?;
        self.size += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

#[cfg(all(test, any(windows, target_os = "macos")))]
mod tests {
    use std::io::Write;

    use super::*;

    #[test]
    fn rotates() {
        let dir = std::env::temp_dir().join(format!("ofl-log-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut f = RotatingFile::open(dir.join("ofld.log")).unwrap();
        f.write_all(b"old").unwrap();
        f.size = RotatingFile::LIMIT + 1;
        f.write_all(b"new").unwrap();
        assert_eq!(std::fs::read(dir.join("ofld.old.log")).unwrap(), b"old");
        assert_eq!(std::fs::read(dir.join("ofld.log")).unwrap(), b"new");
        drop(f);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
