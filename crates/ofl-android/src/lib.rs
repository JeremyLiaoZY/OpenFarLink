//! 安卓端的 Rust 部分（见 docs/ANDROID.md）：运行节点，在系统的虚拟网卡和节点之间传递 IP 包。
//!
//! 除 JNI 接口和虚拟网卡外都不依赖安卓，可在桌面系统上测试。

#[cfg(target_os = "android")]
mod bridge;
mod core;
mod source;
mod tun;

pub use crate::core::{Core, Event, Listener};
pub use crate::tun::Plan;
