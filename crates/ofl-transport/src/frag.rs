//! 把一个包拆成最多两个数据报（设计文档 7.3）。
//!
//! 虚拟网卡包和转发的 QUIC 包使用同一机制。任一片丢失则整包丢弃。

use std::collections::VecDeque;

use bytes::{BufMut, Bytes, BytesMut};

const WHOLE: u8 = 0;
const FIRST: u8 = 1;
const SECOND: u8 = 2;
/// 片头长度：标志 1 字节，包序号 2 字节。
pub const HEADER: usize = 3;
/// 同时等待另一半的包数上限。
const MAX_PENDING: usize = 64;

/// 超过两片时返回 `None`。`prefix` 会加在每一片的最前面。
pub fn split(prefix: &[u8], id: u16, data: &[u8], max: usize) -> Option<Vec<Bytes>> {
    let room = max.checked_sub(prefix.len() + HEADER)?;
    if data.len() > room * 2 {
        return None;
    }
    let piece = |flag: u8, part: &[u8]| {
        let mut b = BytesMut::with_capacity(prefix.len() + HEADER + part.len());
        b.put_slice(prefix);
        b.put_u8(flag);
        b.put_u16(id);
        b.put_slice(part);
        b.freeze()
    };
    Some(if data.len() <= room {
        vec![piece(WHOLE, data)]
    } else {
        let (a, b) = data.split_at(data.len().div_ceil(2));
        vec![piece(FIRST, a), piece(SECOND, b)]
    })
}

#[derive(Default, Debug)]
pub struct Reassembler {
    pending: VecDeque<(u16, u8, Bytes)>,
}

impl Reassembler {
    pub fn push(&mut self, mut data: Bytes) -> Option<Bytes> {
        if data.len() < HEADER {
            return None;
        }
        let head = data.split_to(HEADER);
        let (flag, id) = (head[0], u16::from_be_bytes([head[1], head[2]]));
        if flag == WHOLE {
            return Some(data);
        }
        if flag != FIRST && flag != SECOND {
            return None;
        }
        if let Some(i) = self.pending.iter().position(|p| p.0 == id) {
            let (_, other_flag, other) = self.pending.remove(i).unwrap();
            if other_flag != flag {
                let (a, b) = if flag == FIRST { (data, other) } else { (other, data) };
                let mut out = BytesMut::with_capacity(a.len() + b.len());
                out.put(a);
                out.put(b);
                return Some(out.freeze());
            }
        }
        if self.pending.len() == MAX_PENDING {
            self.pending.pop_front();
        }
        self.pending.push_back((id, flag, data));
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_and_join() {
        let data: Vec<u8> = (0..1280u32).map(|i| i as u8).collect();
        for max in [1400, 1287, 1286, 1000] {
            let parts = split(&[5, 6], 1, &data, max).unwrap();
            assert!(parts.iter().all(|p| p.len() <= max && p[..2] == [5, 6]));
            for order in [false, true] {
                let mut r = Reassembler::default();
                let mut parts = parts.clone();
                if order {
                    parts.reverse();
                }
                let got: Vec<_> = parts.into_iter().filter_map(|p| r.push(p.slice(2..))).collect();
                assert_eq!(got, vec![Bytes::from(data.clone())]);
            }
        }
        assert!(split(&[], 1, &data, 600).is_none());
    }

    #[test]
    fn pending_is_bounded() {
        let mut r = Reassembler::default();
        for id in 0..1000 {
            let parts = split(&[], id, &[0; 100], 60).unwrap();
            assert!(r.push(parts[0].clone()).is_none());
        }
        assert_eq!(r.pending.len(), MAX_PENDING);
    }
}
