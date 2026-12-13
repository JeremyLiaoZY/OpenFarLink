//! 设备名解析所需的最小 DNS 实现（设计文档 8.3）：只回答 A 和 AAAA 查询。

use std::net::IpAddr;

/// 所有设备名共用的后缀。`.internal` 是保留给私有用途的顶级域。
pub const SUFFIX: &str = "ofl.internal";

/// 回复中的存活时间，较短以便地址变化后很快生效。
const TTL: u32 = 60;

const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;
const TYPE_ANY: u16 = 255;
const CLASS_IN: u16 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rcode {
    NoError = 0,
    NxDomain = 3,
    Refused = 5,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    id: u16,
    recursion: bool,
    /// 小写，不含末尾的点。
    pub name: String,
    pub qtype: u16,
    /// 原始的问题部分，回复时原样带回。
    question: Vec<u8>,
}

impl Query {
    /// 解析只含一个问题的标准查询。其他内容返回 `None`，不予回复。
    pub fn parse(buf: &[u8]) -> Option<Self> {
        let header: &[u8; 12] = buf.first_chunk()?;
        let flags = u16::from_be_bytes([header[2], header[3]]);
        let (response, opcode) = (flags & 0x8000 != 0, (flags >> 11) & 0xf);
        if response || opcode != 0 || u16::from_be_bytes([header[4], header[5]]) != 1 {
            return None;
        }
        let mut labels = Vec::new();
        let mut pos = 12;
        loop {
            let len = usize::from(*buf.get(pos)?);
            pos += 1;
            if len == 0 {
                break;
            }
            // 查询中不应出现压缩指针
            if len > 63 {
                return None;
            }
            let label = std::str::from_utf8(buf.get(pos..pos + len)?).ok()?;
            labels.push(label.to_ascii_lowercase());
            pos += len;
        }
        let fixed: &[u8; 4] = buf.get(pos..)?.first_chunk()?;
        let (qtype, class) =
            (u16::from_be_bytes([fixed[0], fixed[1]]), u16::from_be_bytes([fixed[2], fixed[3]]));
        if class != CLASS_IN {
            return None;
        }
        Some(Self {
            id: u16::from_be_bytes([header[0], header[1]]),
            recursion: flags & 0x0100 != 0,
            name: labels.join("."),
            qtype,
            question: buf[12..pos + 4].to_vec(),
        })
    }

    /// 是否为本程序负责的名字。
    pub fn ours(&self) -> bool {
        self.name == SUFFIX || self.name.ends_with(&format!(".{SUFFIX}"))
    }

    /// 生成回复，只包含与查询类型相符的地址。
    pub fn answer(&self, rcode: Rcode, addrs: &[IpAddr]) -> Vec<u8> {
        let wanted: Vec<_> = addrs
            .iter()
            .filter(|a| match a {
                IpAddr::V4(_) => matches!(self.qtype, TYPE_A | TYPE_ANY),
                IpAddr::V6(_) => matches!(self.qtype, TYPE_AAAA | TYPE_ANY),
            })
            .collect();
        // 权威回答，不提供递归
        let flags = 0x8400 | u16::from(self.recursion) << 8 | rcode as u16;
        let mut out = Vec::with_capacity(12 + self.question.len() + wanted.len() * 28);
        for v in [self.id, flags, 1, wanted.len() as u16, 0, 0] {
            out.extend_from_slice(&v.to_be_bytes());
        }
        out.extend_from_slice(&self.question);
        for addr in wanted {
            // 名字用指针指向问题中的名字
            out.extend_from_slice(&[0xc0, 12]);
            let (kind, data) = match addr {
                IpAddr::V4(ip) => (TYPE_A, ip.octets().to_vec()),
                IpAddr::V6(ip) => (TYPE_AAAA, ip.octets().to_vec()),
            };
            out.extend_from_slice(&kind.to_be_bytes());
            out.extend_from_slice(&CLASS_IN.to_be_bytes());
            out.extend_from_slice(&TTL.to_be_bytes());
            out.extend_from_slice(&(data.len() as u16).to_be_bytes());
            out.extend_from_slice(&data);
        }
        out
    }
}

/// 把设备名或网络名转换为 DNS 标签：小写字母、数字和连字符，中文等字符转为 Punycode。
/// 无法转换时返回 `None`。
pub fn label(name: &str) -> Option<String> {
    let mut s = String::new();
    for c in name.trim().chars().flat_map(char::to_lowercase) {
        match c {
            c if c.is_alphanumeric() => s.push(c),
            _ if !s.ends_with('-') => s.push('-'),
            _ => {}
        }
    }
    let s = s.trim_matches('-');
    if s.is_empty() {
        return None;
    }
    let ascii = idna::domain_to_ascii(s).ok()?;
    (!ascii.contains('.') && (1..=63).contains(&ascii.len())).then_some(ascii)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(name: &str, qtype: u16) -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for part in name.split('.') {
            q.push(part.len() as u8);
            q.extend_from_slice(part.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&CLASS_IN.to_be_bytes());
        q
    }

    #[test]
    fn answers_queries() {
        let q = Query::parse(&query("Laptop.Home.ofl.internal", TYPE_A)).unwrap();
        assert_eq!(q.name, "laptop.home.ofl.internal");
        assert!(q.ours());
        let addrs = ["10.0.0.2".parse().unwrap(), "fd00::2".parse().unwrap()];
        let reply = q.answer(Rcode::NoError, &addrs);
        assert_eq!(&reply[..2], [0x12, 0x34]);
        assert_eq!(u16::from_be_bytes([reply[2], reply[3]]), 0x8500);
        // 只有一条 A 记录
        assert_eq!(&reply[6..8], [0, 1]);
        assert_eq!(&reply[reply.len() - 4..], [10, 0, 0, 2]);

        let q = Query::parse(&query("laptop.home.ofl.internal", TYPE_AAAA)).unwrap();
        let reply = q.answer(Rcode::NoError, &addrs);
        assert_eq!(reply[reply.len() - 1], 2);
        assert_eq!(reply.len(), query("laptop.home.ofl.internal", TYPE_AAAA).len() + 12 + 16);

        let q = Query::parse(&query("example.com", TYPE_A)).unwrap();
        assert!(!q.ours());
        let reply = q.answer(Rcode::Refused, &[]);
        assert_eq!(reply[3] & 0xf, 5);
        assert_eq!(&reply[6..8], [0, 0]);
    }

    #[test]
    fn rejects_malformed() {
        let good = query("a.ofl.internal", TYPE_A);
        assert!(Query::parse(&good[..good.len() - 1]).is_none());
        assert!(Query::parse(&good[..11]).is_none());
        let mut response = good.clone();
        response[2] |= 0x80;
        assert!(Query::parse(&response).is_none());
        let mut pointer = good.clone();
        pointer[12] = 0xc0;
        assert!(Query::parse(&pointer).is_none());
    }

    #[test]
    fn labels() {
        assert_eq!(label("Ethan's Laptop").as_deref(), Some("ethan-s-laptop"));
        assert_eq!(label("  NAS_01 ").as_deref(), Some("nas-01"));
        assert_eq!(label("我的电脑").as_deref(), Some("xn--wnuz93by2az6x"));
        assert_eq!(label("a.b").as_deref(), Some("a-b"));
        assert_eq!(label("---"), None);
        assert_eq!(label(&"x".repeat(64)), None);
    }
}
