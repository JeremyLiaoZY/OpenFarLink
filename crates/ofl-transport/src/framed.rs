use anyhow::bail;
use noq::{RecvStream, SendStream};
use ofl_proto::message::{self, MAX_LEN};
use prost::Message;

pub async fn send_message(stream: &mut SendStream, msg: &impl Message) -> anyhow::Result<()> {
    Ok(stream.write_all(&message::encode(msg)).await?)
}

/// 先检查长度再分配内存。对方正常结束时返回错误，由调用方结束循环。
pub async fn recv_message<M: Message + Default>(stream: &mut RecvStream) -> anyhow::Result<M> {
    let mut len = [0; 4];
    stream.read_exact(&mut len).await?;
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_LEN {
        bail!(message::Error::TooLong(len));
    }
    let mut buf = vec![0; len];
    stream.read_exact(&mut buf).await?;
    Ok(M::decode(&buf[..])?)
}
