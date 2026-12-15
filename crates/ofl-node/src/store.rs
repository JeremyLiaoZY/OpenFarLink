//! 本机状态的读写。写入临时文件后再原子替换，防止断电损坏（设计文档第 11 节）。
//!
//! ```text
//! device.key  node.key  settings.json  cache.json  joins.json
//! networks/<网络 ID>/records  local.json  root.key
//! ```

use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

use anyhow::Context;
use ofl_identity::{DiscoveryKey, PublicKey, SecretKey, SignedRecord};
use prost::Message;
use serde::{Deserialize, Serialize, de::DeserializeOwned};

#[derive(Debug, Clone)]
pub struct Store {
    dir: PathBuf,
}

#[derive(Clone, PartialEq, Message)]
struct RecordFile {
    #[prost(message, repeated, tag = "1")]
    records: Vec<SignedRecord>,
}

/// 网络中只属于本机的内容。
#[derive(Debug, Default, Serialize, Deserialize)]
struct Local {
    /// 预授权邀请附带的寻址密钥，管理员正式发放前使用。
    keys: Vec<[u8; 32]>,
}

/// 从磁盘读出的一个网络。
pub struct Saved {
    pub id: PublicKey,
    pub records: Vec<SignedRecord>,
    pub keys: Vec<DiscoveryKey>,
    /// 用户尚未确认备份的网络密钥。
    pub root: Option<SecretKey>,
}

/// 原子替换。文件只允许所有者读取，Windows 上继承目录的权限。
fn write(path: &Path, data: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut f = opts.open(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    fs::rename(tmp, path)
}

impl Store {
    pub fn open(dir: &Path) -> anyhow::Result<Self> {
        let store = Self { dir: dir.to_path_buf() };
        fs::create_dir_all(dir.join("networks"))
            .with_context(|| format!("无法创建目录 {}", dir.display()))?;
        #[cfg(unix)]
        fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
        Ok(store)
    }

    /// 首次运行时生成。
    pub fn key(&self, name: &str) -> anyhow::Result<SecretKey> {
        let path = self.dir.join(name);
        if path.exists() {
            return SecretKey::load(&path).with_context(|| format!("无法读取密钥 {}", path.display()));
        }
        let key = SecretKey::generate();
        key.save(&path).with_context(|| format!("无法写入密钥 {}", path.display()))?;
        Ok(key)
    }

    /// 文件不存在时返回默认值。内容损坏时报错，不静默丢弃用户的设置。
    pub fn read<T: DeserializeOwned + Default>(&self, name: &str) -> anyhow::Result<T> {
        let path = self.dir.join(name);
        match fs::read(&path) {
            Ok(data) => {
                serde_json::from_slice(&data).with_context(|| format!("{} 的内容无法识别", path.display()))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(T::default()),
            Err(e) => Err(e).with_context(|| format!("无法读取 {}", path.display())),
        }
    }

    pub fn write<T: Serialize>(&self, name: &str, value: &T) -> anyhow::Result<()> {
        let path = self.dir.join(name);
        write(&path, &serde_json::to_vec_pretty(value)?)
            .with_context(|| format!("无法写入 {}", path.display()))
    }

    fn network_dir(&self, id: &PublicKey) -> PathBuf {
        self.dir.join("networks").join(id.to_string())
    }

    pub fn networks(&self) -> anyhow::Result<Vec<Saved>> {
        let mut out = Vec::new();
        for entry in fs::read_dir(self.dir.join("networks"))? {
            let dir = entry?.path();
            let Some(id) = dir.file_name().and_then(|n| n.to_str()?.parse().ok()) else { continue };
            let load = || -> anyhow::Result<Saved> {
                let records = RecordFile::decode(&fs::read(dir.join("records"))?[..])?.records;
                let local: Local = match fs::read(dir.join("local.json")) {
                    Ok(data) => serde_json::from_slice(&data)?,
                    Err(_) => Local::default(),
                };
                let root = dir.join("root.key");
                let root = root.exists().then(|| SecretKey::load(&root)).transpose()?;
                let keys = local.keys.iter().filter_map(|k| DiscoveryKey::from_slice(k)).collect();
                Ok(Saved { id, records, keys, root })
            };
            match load() {
                Ok(saved) => out.push(saved),
                // 一个网络损坏不影响其他网络
                Err(e) => tracing::error!("网络 {id:?} 的数据无法读取，已跳过：{e:#}"),
            }
        }
        Ok(out)
    }

    pub fn save_network(
        &self,
        id: &PublicKey,
        records: Vec<SignedRecord>,
        keys: &[DiscoveryKey],
        root: Option<&SecretKey>,
    ) -> anyhow::Result<()> {
        let dir = self.network_dir(id);
        fs::create_dir_all(&dir)?;
        let root_path = dir.join("root.key");
        // 这里不删除网络密钥，只能由用户确认备份后经 `remove_root` 删除
        if let Some(root) = root
            && !root_path.exists()
        {
            root.save(&root_path)?;
        }
        let local = Local { keys: keys.iter().map(|k| *k.as_bytes()).collect() };
        write(&dir.join("local.json"), &serde_json::to_vec(&local)?)?;
        write(&dir.join("records"), &RecordFile { records }.encode_to_vec())?;
        Ok(())
    }

    pub fn remove_root(&self, id: &PublicKey) -> anyhow::Result<()> {
        let path = self.network_dir(id).join("root.key");
        match fs::remove_file(&path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => {
                Err(e).with_context(|| format!("无法删除网络密钥 {}", path.display()))
            }
            _ => Ok(()),
        }
    }

    pub fn remove_network(&self, id: &PublicKey) -> anyhow::Result<()> {
        match fs::remove_dir_all(self.network_dir(id)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }
}
