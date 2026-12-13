//! 只为本地区转发时使用的地址范围（设计文档 6.9）。
//!
//! 由节点运营者提供，每行一个网段，例如 `1.0.1.0/24` 或 `240e::/20`，`#` 之后为注释。
//! 也可写成“起始地址 数量”，例如 `1.0.1.0 1536`，与各地区互联网注册机构发布的分配记录一致。

use std::net::IpAddr;

use anyhow::{Context, bail};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Region {
    /// 已排序、互不重叠的闭区间，IPv4 映射到 IPv6 后统一比较。
    ranges: Vec<(u128, u128)>,
}

impl Region {
    pub fn parse(text: &str) -> anyhow::Result<Self> {
        let mut ranges = Vec::new();
        for (n, line) in text.lines().enumerate() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let range = parse_net(line).with_context(|| format!("第 {} 行“{line}”不是有效的网段", n + 1))?;
            ranges.push(range);
        }
        if ranges.is_empty() {
            bail!("没有任何网段");
        }
        ranges.sort_unstable();
        let mut merged: Vec<(u128, u128)> = Vec::with_capacity(ranges.len());
        for (start, end) in ranges {
            match merged.last_mut() {
                Some(last) if start <= last.1.saturating_add(1) => last.1 = last.1.max(end),
                _ => merged.push((start, end)),
            }
        }
        Ok(Self { ranges: merged })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let n = number(ip);
        let i = self.ranges.partition_point(|r| r.0 <= n);
        i > 0 && n <= self.ranges[i - 1].1
    }

    pub fn len(&self) -> usize {
        self.ranges.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }
}

fn number(ip: IpAddr) -> u128 {
    match ip.to_canonical() {
        IpAddr::V4(ip) => u128::from(ip.to_ipv6_mapped()),
        IpAddr::V6(ip) => u128::from(ip),
    }
}

fn parse_net(s: &str) -> Option<(u128, u128)> {
    if let Some((ip, count)) = s.split_once(char::is_whitespace) {
        let start = number(ip.trim().parse().ok()?);
        let count: u128 = count.trim().parse().ok().filter(|c| *c > 0)?;
        return Some((start, start.checked_add(count - 1)?));
    }
    let (ip, prefix) = s.split_once('/').unwrap_or((s, ""));
    let ip: IpAddr = ip.trim().parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let prefix: u32 = if prefix.is_empty() { max } else { prefix.trim().parse().ok()? };
    if prefix > max {
        return None;
    }
    // IPv4 映射地址的前 96 位固定
    let prefix = prefix + (128 - max);
    let host = u128::MAX.checked_shr(prefix).unwrap_or(0);
    let start = number(ip) & !host;
    Some((start, start | host))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_listed_networks() {
        let text = "# 注释\n1.0.1.0/24\n1.0.2.0/23 # 合并\n240e::/20\n\n8.8.8.8\n9.0.0.0 1536\n";
        let r = Region::parse(text).unwrap();
        assert_eq!(r.len(), 4);
        for ip in ["1.0.1.0", "1.0.3.255", "240e:1::1", "8.8.8.8", "::ffff:1.0.1.9", "9.0.5.255"] {
            assert!(r.contains(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["1.0.0.255", "1.0.4.0", "2400::1", "8.8.8.9", "::1", "9.0.6.0"] {
            assert!(!r.contains(ip.parse().unwrap()), "{ip}");
        }
        assert!(Region::parse("1.2.3.4/33").is_err());
        assert!(Region::parse("# 空\n").is_err());
    }
}
