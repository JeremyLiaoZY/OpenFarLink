//! 供 Kotlin 调用的 JNI 接口，对应 `link.openfar.android.Core`。
//!
//! 参数和结果使用 JSON，类型见 `ofl-api`。所有函数都可能阻塞，不应在主线程调用。

use std::{
    os::fd::{FromRawFd, OwnedFd},
    panic::{AssertUnwindSafe, catch_unwind},
    path::Path,
    sync::{Arc, Mutex, OnceLock},
};

use anyhow::Context;
use jni::{
    JNIEnv, JavaVM,
    objects::{JClass, JObject, JString},
    sys::{jint, jstring},
};
use ofl_api::Response;

use crate::core::{Core, Event, Listener};

static CORE: Mutex<Option<Core>> = Mutex::new(None);

fn core<T>(f: impl FnOnce(&Core) -> anyhow::Result<T>) -> anyhow::Result<T> {
    // 某次调用中 panic 后仍可继续使用
    let guard = CORE.lock().unwrap_or_else(|e| e.into_inner());
    f(guard.as_ref().context("尚未启动")?)
}

/// panic 不能越过 JNI。
fn guarded<T>(f: impl FnOnce() -> anyhow::Result<T>) -> anyhow::Result<T> {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|_| Err(anyhow::anyhow!("内部错误，详见日志")))
}

fn text(env: &mut JNIEnv, s: &str) -> jstring {
    env.new_string(s).map_or(std::ptr::null_mut(), |s| s.into_raw())
}

/// 成功时返回空字符串，失败时返回原因。
fn outcome(env: &mut JNIEnv, result: anyhow::Result<()>) -> jstring {
    let message = result.err().map(|e| format!("{e:#}")).unwrap_or_default();
    if !message.is_empty() {
        tracing::error!("{message}");
    }
    text(env, &message)
}

/// 日志写入状态目录，启动时超过上限则保留一份旧文件。
fn init_log(dir: &Path) {
    static DONE: OnceLock<()> = OnceLock::new();
    DONE.get_or_init(|| {
        let path = dir.join("ofl.log");
        if std::fs::metadata(&path).is_ok_and(|m| m.len() > 2 * 1024 * 1024) {
            let _ = std::fs::rename(&path, dir.join("ofl.old.log"));
        }
        let Ok(file) = std::fs::OpenOptions::new().create(true).append(true).open(&path) else { return };
        tracing_subscriber::fmt()
            .with_env_filter("info,noq=warn,noq_proto=warn,noq_udp=warn,tun_rs=warn")
            .with_target(false)
            .with_ansi(false)
            .with_writer(Mutex::new(file))
            .init();
        std::panic::set_hook(Box::new(|info| tracing::error!("{info}")));
    });
}

fn listener(vm: JavaVM, target: jni::objects::GlobalRef) -> Listener {
    Arc::new(move |Event::Tun| {
        let call = || -> jni::errors::Result<()> {
            let mut env = vm.attach_current_thread()?;
            env.call_method(&target, "onTunChanged", "()V", &[])?;
            Ok(())
        };
        if let Err(e) = call() {
            tracing::error!("通知界面失败：{e}");
        }
    })
}

#[allow(unsafe_code)]
#[unsafe(no_mangle)]
extern "system" fn Java_link_openfar_android_Core_nativeStart(
    mut env: JNIEnv,
    _: JClass,
    dir: JString,
    name: JString,
    target: JObject,
) -> jstring {
    let result = guarded(|| {
        let dir: String = env.get_string(&dir)?.into();
        let name: String = env.get_string(&name)?.into();
        let dir = Path::new(&dir);
        std::fs::create_dir_all(dir)?;
        init_log(dir);
        let mut guard = CORE.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            let listener = listener(env.get_java_vm()?, env.new_global_ref(target)?);
            *guard = Some(Core::start(dir, &name, listener)?);
        }
        Ok(())
    });
    outcome(&mut env, result)
}

#[allow(unsafe_code)]
#[unsafe(no_mangle)]
extern "system" fn Java_link_openfar_android_Core_nativeStop(_: JNIEnv, _: JClass) {
    let _ = guarded(|| {
        let core = CORE.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(core) = core {
            core.stop();
        }
        Ok(())
    });
}

#[allow(unsafe_code)]
#[unsafe(no_mangle)]
extern "system" fn Java_link_openfar_android_Core_nativeRequest(
    mut env: JNIEnv,
    _: JClass,
    request: JString,
) -> jstring {
    let result = guarded(|| {
        let request: String = env.get_string(&request)?.into();
        let request = serde_json::from_str(&request).context("请求格式有误")?;
        core(|c| Ok(c.request(request)))
    });
    let response = result.unwrap_or_else(|e| Response::Error { message: format!("{e:#}") });
    text(&mut env, &serde_json::to_string(&response).unwrap_or_default())
}

/// 虚拟网卡的配置。没有启动时返回空字符串。
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
extern "system" fn Java_link_openfar_android_Core_nativeTunConfig(mut env: JNIEnv, _: JClass) -> jstring {
    let config = guarded(|| core(|c| Ok(serde_json::to_string(&c.plan())?))).unwrap_or_default();
    text(&mut env, &config)
}

/// `fd` 的所有权随调用移交，负数表示没有虚拟网卡。
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
extern "system" fn Java_link_openfar_android_Core_nativeSetTun(
    mut env: JNIEnv,
    _: JClass,
    fd: jint,
) -> jstring {
    // SAFETY: Kotlin 用 `detachFd` 交出所有权，此后不再使用
    let fd = (fd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(fd) });
    let result = guarded(|| core(|c| c.set_tun(fd)));
    outcome(&mut env, result)
}

#[allow(unsafe_code)]
#[unsafe(no_mangle)]
extern "system" fn Java_link_openfar_android_Core_nativeNetworkChanged(_: JNIEnv, _: JClass) {
    let _ = guarded(|| {
        core(|c| {
            c.network_changed();
            Ok(())
        })
    });
}
