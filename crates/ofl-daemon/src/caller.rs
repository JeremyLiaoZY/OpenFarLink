//! 本地管理接口的访问权限：登录的普通用户可以使用，查看恢复短语、任命管理员、修改本机设置
//! 等操作须以管理员身份运行（设计文档 8.1）。

#[cfg(windows)]
pub use windows_impl::{PipeSecurity, client_is_admin};

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows_impl {
    use std::{ffi::c_void, os::windows::io::AsRawHandle};

    use tokio::net::windows::named_pipe::NamedPipeServer;
    use windows::{
        Win32::{
            Foundation::{CloseHandle, HANDLE, HLOCAL, LocalFree},
            Security::{
                Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
                GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_ELEVATION, TOKEN_QUERY,
                TokenElevation,
            },
            System::{
                Pipes::GetNamedPipeClientProcessId,
                Threading::{OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION},
            },
        },
        core::w,
    };

    /// 系统、管理员和创建者（OW）完全控制；交互登录的用户（IU）只能读写，不能创建同名管道实例，
    /// 以免冒充后台服务（0x12019b 为读写权限去掉 FILE_CREATE_PIPE_INSTANCE）。
    const SDDL: windows::core::PCWSTR = w!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;0x12019b;;;IU)");

    pub struct PipeSecurity {
        descriptor: PSECURITY_DESCRIPTOR,
        attributes: SECURITY_ATTRIBUTES,
    }

    // 描述符创建后只读
    unsafe impl Send for PipeSecurity {}
    unsafe impl Sync for PipeSecurity {}

    impl PipeSecurity {
        pub fn new() -> anyhow::Result<Self> {
            let mut descriptor = PSECURITY_DESCRIPTOR::default();
            // SAFETY: SDDL 是以 0 结尾的常量字符串，descriptor 由系统分配，在 Drop 中释放
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    SDDL,
                    SDDL_REVISION_1,
                    &mut descriptor,
                    None,
                )?
            };
            let attributes = SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: descriptor.0,
                bInheritHandle: false.into(),
            };
            Ok(Self { descriptor, attributes })
        }

        /// 供 `create_with_security_attributes_raw` 使用，在本对象存活期间有效。
        pub fn as_ptr(&self) -> *mut c_void {
            &self.attributes as *const SECURITY_ATTRIBUTES as *mut c_void
        }
    }

    impl Drop for PipeSecurity {
        fn drop(&mut self) {
            // SAFETY: descriptor 由 ConvertStringSecurityDescriptorToSecurityDescriptorW 分配
            unsafe { LocalFree(Some(HLOCAL(self.descriptor.0))) };
        }
    }

    /// 连接方进程是否以管理员身份（已提升）运行。无法判断时视为否。
    pub fn client_is_admin(pipe: &NamedPipeServer) -> bool {
        let pipe = HANDLE(pipe.as_raw_handle());
        let mut pid = 0;
        // SAFETY: pipe 在调用期间有效，其余句柄在本函数内打开并关闭
        unsafe {
            if GetNamedPipeClientProcessId(pipe, &mut pid).is_err() {
                return false;
            }
            let Ok(process) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
                return false;
            };
            let mut token = HANDLE::default();
            let opened = OpenProcessToken(process, TOKEN_QUERY, &mut token);
            let _ = CloseHandle(process);
            if opened.is_err() {
                return false;
            }
            let mut elevation = TOKEN_ELEVATION::default();
            let mut len = 0;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                Some(&mut elevation as *mut TOKEN_ELEVATION as *mut c_void),
                size_of::<TOKEN_ELEVATION>() as u32,
                &mut len,
            );
            let _ = CloseHandle(token);
            ok.is_ok() && elevation.TokenIsElevated != 0
        }
    }
}

/// 允许使用管理接口的用户组。存在时，组内用户可以连接，但不能执行需要管理员的操作。
#[cfg(unix)]
pub const GROUP: &str = "openfarlink";

/// 从 /etc/group 查找组 ID。
#[cfg(target_os = "linux")]
pub fn group_id(name: &str) -> Option<u32> {
    let text = std::fs::read_to_string("/etc/group").ok()?;
    text.lines().find_map(|line| {
        let mut parts = line.split(':');
        (parts.next()? == name).then_some(())?;
        parts.nth(1)?.parse().ok()
    })
}

/// macOS 的用户组保存在目录服务中，/etc/group 里没有自建的组。
#[cfg(target_os = "macos")]
pub fn group_id(name: &str) -> Option<u32> {
    nix::unistd::Group::from_name(name).ok().flatten().map(|g| g.gid.as_raw())
}

/// 图形界面中可以修改的协助设置。Linux 上 openfarlink 组的用户可以直接修改，
/// Windows 上由界面请求管理员确认。
pub const ASSIST_SETTINGS: &[&str] =
    &["assist_strangers", "relay_strangers", "relay_members", "relay_monthly_mb"];

/// 需要以管理员身份运行的请求：查看恢复短语、管理员任免、本机设置，或向局域网开放端口。
/// 确认备份须提供恢复短语本身，因此普通用户也可以进行。
pub fn requires_admin(request: &ofl_api::Request) -> bool {
    use ofl_api::Request::*;
    match request {
        Phrase { .. } | AdminAdd { .. } | AdminRevoke { .. } | Settings => true,
        Set { key, .. } => !(cfg!(unix) && ASSIST_SETTINGS.contains(&key.replace('-', "_").as_str())),
        NodeAdd { local, .. } | NodeRemove { local, .. } => *local,
        ForwardAdd { bind, .. } => bind
            .as_deref()
            .is_some_and(|b| b.parse::<std::net::IpAddr>().map_or(true, |ip| !ip.is_loopback())),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use ofl_api::Request;

    use super::*;

    #[test]
    fn sensitive_requests() {
        assert!(requires_admin(&Request::Phrase { network: None }));
        assert!(!requires_admin(&Request::ConfirmBackup { network: None, phrase: String::new() }));
        assert!(requires_admin(&Request::Settings));
        assert!(!requires_admin(&Request::Status));
        let forward = |bind: Option<&str>| Request::ForwardAdd {
            network: None,
            device: "nas".into(),
            port: 22,
            local: None,
            bind: bind.map(Into::into),
        };
        assert!(!requires_admin(&forward(None)));
        assert!(!requires_admin(&forward(Some("127.0.0.1"))));
        assert!(requires_admin(&forward(Some("0.0.0.0"))));
        let set = |key: &str| Request::Set { key: key.into(), value: "on".into() };
        assert!(requires_admin(&set("port")));
        assert_eq!(requires_admin(&set("relay-strangers")), cfg!(windows));
    }
}
