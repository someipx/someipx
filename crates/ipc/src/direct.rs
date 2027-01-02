//! Lean, zero-serde binary framing for verified peer-to-peer direct streams.
//! Steady-state request/reply heads encode directly into a 64-byte stack buffer
//! with no heap allocation or string metadata.

use crate::binary::with_lazy_deadline;
use crate::{LocalClockKind, LocalDeadline, Payload, ReceiveBuffers};
use bytes::Bytes;
use someipx_wire::ByteBudgetRejection;
use std::io;
use std::time::Duration;

pub const HEADER_LEN: usize = 16;
pub const MAX_DIRECT_META: usize = 4096;

pub const FLAG_FAILURE_CAUSE: u16 = 1;
pub const FLAG_ONE_WAY: u16 = 2;
pub const FLAG_WIRE_PREFIX: u16 = 4;

const KIND_REQUEST: u8 = 1;
const KIND_REPLY: u8 = 2;
const KIND_CANCEL: u8 = 3;

pub const REQUEST_BODY_LEN: usize = 20;
pub const REPLY_BODY_LEN: usize = 12;
pub const REPLY_WITH_CAUSE_BODY_LEN: usize = 13;
pub const CANCEL_BODY_LEN: usize = 12;

fn bad() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid direct IPC frame")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirectMessage {
    Request {
        operation_id: u64,
        method: u16,
        flags: u16,
        deadline: LocalDeadline,
        wire_prefix: Option<[u8; 8]>,
        payload: Payload,
    },
    Reply {
        operation_id: u64,
        message_type: u8,
        return_code: u8,
        flags: u16,
        failure_cause: Option<u8>,
        wire_prefix: Option<[u8; 8]>,
        payload: Payload,
    },
    Cancel {
        operation_id: u64,
        deadline_elapsed: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectHeader {
    pub kind: u8,
    pub flags: u16,
    pub body_len: usize,
    pub payload_len: usize,
}

impl DirectHeader {
    pub fn is_data_frame(&self) -> bool {
        matches!(self.kind, KIND_REQUEST | KIND_REPLY)
    }
}

pub struct DirectHead(pub [u8; 64], pub usize);

impl DirectHead {
    pub fn as_slice(&self) -> &[u8] {
        &self.0[..self.1]
    }
}

fn write_header(buf: &mut [u8], kind: u8, flags: u16, body_len: usize, payload_len: usize) {
    // The dedicated socket uses the SXIP tag for kind and flags.
    crate::binary::write_header(
        buf,
        u16::from_be_bytes([kind, flags as u8]),
        body_len + payload_len,
        body_len,
    );
}

fn check_payload_len(payload_len: usize, max_payload: usize) -> io::Result<()> {
    if payload_len > max_payload || payload_len > u32::MAX as usize {
        return Err(bad());
    }
    Ok(())
}

/// Encode a `Request` header and 20- or 28-byte metadata directly into a stack buffer.
#[allow(clippy::too_many_arguments)]
pub fn encode_direct_request_head(
    operation_id: u64,
    method: u16,
    flags: u16,
    deadline: LocalDeadline,
    wire_prefix: Option<[u8; 8]>,
    payload_len: usize,
    out: &mut [u8; 64],
) -> io::Result<usize> {
    if flags & !(FLAG_ONE_WAY | FLAG_WIRE_PREFIX) != 0 || !deadline.is_valid() {
        return Err(bad());
    }
    let wire_flags = if wire_prefix.is_some() {
        flags | FLAG_WIRE_PREFIX
    } else {
        flags & !FLAG_WIRE_PREFIX
    };
    let body_len = if wire_prefix.is_some() {
        REQUEST_BODY_LEN + 8
    } else {
        REQUEST_BODY_LEN
    };
    if payload_len > u32::MAX as usize - body_len {
        return Err(bad());
    }
    write_header(out, KIND_REQUEST, wire_flags, body_len, payload_len);
    out[16..24].copy_from_slice(&operation_id.to_be_bytes());
    out[24..26].copy_from_slice(&method.to_be_bytes());
    out[26] = deadline.kind as u8;
    out[27] = 0;
    out[28..36].copy_from_slice(&deadline.deadline_ns.to_be_bytes());
    if let Some(prefix) = wire_prefix {
        out[36..44].copy_from_slice(&prefix);
    }
    Ok(HEADER_LEN + body_len)
}

/// Encode a `Reply` header and fixed metadata (optionally with failure cause and/or 8-byte wire prefix).
#[allow(clippy::too_many_arguments)]
pub fn encode_direct_reply_head(
    operation_id: u64,
    message_type: u8,
    return_code: u8,
    flags: u16,
    failure_cause: Option<u8>,
    wire_prefix: Option<[u8; 8]>,
    payload_len: usize,
    out: &mut [u8; 64],
) -> io::Result<usize> {
    if payload_len > u32::MAX as usize || flags & !(FLAG_FAILURE_CAUSE | FLAG_WIRE_PREFIX) != 0 {
        return Err(bad());
    }
    let mut wire_flags = flags;
    if failure_cause.is_some() {
        wire_flags |= FLAG_FAILURE_CAUSE;
    } else {
        wire_flags &= !FLAG_FAILURE_CAUSE;
    }
    if wire_prefix.is_some() {
        wire_flags |= FLAG_WIRE_PREFIX;
    } else {
        wire_flags &= !FLAG_WIRE_PREFIX;
    }
    let base_body = if failure_cause.is_some() {
        REPLY_WITH_CAUSE_BODY_LEN
    } else {
        REPLY_BODY_LEN
    };
    let body_len = base_body + if wire_prefix.is_some() { 8 } else { 0 };
    if payload_len > u32::MAX as usize - body_len {
        return Err(bad());
    }
    write_header(out, KIND_REPLY, wire_flags, body_len, payload_len);
    out[16..24].copy_from_slice(&operation_id.to_be_bytes());
    out[24] = message_type;
    out[25] = return_code;
    out[26..28].copy_from_slice(&0u16.to_be_bytes());
    let mut offset = 28;
    if let Some(cause) = failure_cause {
        out[offset] = cause;
        offset += 1;
    }
    if let Some(prefix) = wire_prefix {
        out[offset..offset + 8].copy_from_slice(&prefix);
    }
    Ok(HEADER_LEN + body_len)
}

/// Encode any fixed-size direct message head into a 64-byte stack buffer.
pub fn encode_direct_head(msg: &DirectMessage, out: &mut [u8; 64]) -> io::Result<usize> {
    match msg {
        DirectMessage::Request {
            operation_id,
            method,
            flags,
            deadline,
            wire_prefix,
            payload,
        } => encode_direct_request_head(
            *operation_id,
            *method,
            *flags,
            *deadline,
            *wire_prefix,
            payload.len(),
            out,
        ),
        DirectMessage::Reply {
            operation_id,
            message_type,
            return_code,
            flags,
            failure_cause,
            wire_prefix,
            payload,
        } => encode_direct_reply_head(
            *operation_id,
            *message_type,
            *return_code,
            *flags,
            *failure_cause,
            *wire_prefix,
            payload.len(),
            out,
        ),
        DirectMessage::Cancel {
            operation_id,
            deadline_elapsed,
        } => {
            write_header(out, KIND_CANCEL, 0, CANCEL_BODY_LEN, 0);
            out[16..24].copy_from_slice(&operation_id.to_be_bytes());
            out[24] = u8::from(*deadline_elapsed);
            out[25..28].fill(0);
            Ok(HEADER_LEN + CANCEL_BODY_LEN)
        }
    }
}

/// Encode any `DirectMessage`, using stack storage for steady-state frames and
/// zero-copy cloning of `payload` bytes.
pub fn encode_direct_frame(
    msg: &DirectMessage,
    max_payload: usize,
) -> io::Result<(DirectHead, Bytes)> {
    let payload = match msg {
        DirectMessage::Request { payload, .. } | DirectMessage::Reply { payload, .. } => {
            check_payload_len(payload.len(), max_payload)?;
            payload.bytes.clone()
        }
        DirectMessage::Cancel { .. } => Bytes::new(),
    };
    let mut inline = [0u8; 64];
    let len = encode_direct_head(msg, &mut inline)?;
    Ok((DirectHead(inline, len), payload))
}

/// Validate a 16-byte direct IPC header before allocating body or payload buffers.
pub fn decode_direct_header(
    raw: &[u8; HEADER_LEN],
    max_payload: usize,
) -> io::Result<DirectHeader> {
    let (tag, total, body_len) = crate::binary::parse_header(raw, usize::MAX)?;
    let [kind, flags] = tag.to_be_bytes();
    let flags = u16::from(flags);
    let payload_len = total - body_len;
    if body_len > MAX_DIRECT_META || payload_len > max_payload {
        return Err(bad());
    }
    body_len.checked_add(payload_len).ok_or_else(bad)?;

    match kind {
        KIND_REQUEST => {
            if flags & !(FLAG_ONE_WAY | FLAG_WIRE_PREFIX) != 0 {
                return Err(bad());
            }
            let expected = REQUEST_BODY_LEN + if flags & FLAG_WIRE_PREFIX != 0 { 8 } else { 0 };
            if body_len != expected {
                return Err(bad());
            }
        }
        KIND_REPLY => {
            if flags & !(FLAG_FAILURE_CAUSE | FLAG_WIRE_PREFIX) != 0 {
                return Err(bad());
            }
            let base = if flags & FLAG_FAILURE_CAUSE != 0 {
                REPLY_WITH_CAUSE_BODY_LEN
            } else {
                REPLY_BODY_LEN
            };
            let expected = base + if flags & FLAG_WIRE_PREFIX != 0 { 8 } else { 0 };
            if body_len != expected {
                return Err(bad());
            }
        }
        KIND_CANCEL => {
            if flags != 0 || payload_len != 0 || body_len != CANCEL_BODY_LEN {
                return Err(bad());
            }
        }
        _ => return Err(bad()),
    }

    Ok(DirectHeader {
        kind,
        flags,
        body_len,
        payload_len,
    })
}

fn read_u16(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([b[off], b[off + 1]])
}

fn read_u64(b: &[u8], off: usize) -> u64 {
    u64::from_be_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

pub fn decode_direct_frame(
    header: DirectHeader,
    body: &[u8],
    payload: Bytes,
) -> io::Result<DirectMessage> {
    if body.len() != header.body_len {
        return Err(bad());
    }
    Ok(match header.kind {
        KIND_REQUEST => {
            if body[11] != 0 {
                return Err(bad());
            }
            let deadline = LocalDeadline {
                kind: LocalClockKind::from_wire(body[10]).ok_or_else(bad)?,
                deadline_ns: read_u64(body, 12),
            };
            if !deadline.is_valid() {
                return Err(bad());
            }
            let wire_prefix = if header.flags & FLAG_WIRE_PREFIX != 0 {
                Some(
                    body[REQUEST_BODY_LEN..REQUEST_BODY_LEN + 8]
                        .try_into()
                        .unwrap(),
                )
            } else {
                None
            };
            DirectMessage::Request {
                operation_id: read_u64(body, 0),
                method: read_u16(body, 8),
                flags: header.flags,
                deadline,
                wire_prefix,
                payload: Payload::from_bytes(payload),
            }
        }
        KIND_REPLY => {
            if read_u16(body, 10) != 0 {
                return Err(bad());
            }
            let (failure_cause, prefix_off) = if header.flags & FLAG_FAILURE_CAUSE != 0 {
                (Some(body[12]), REPLY_WITH_CAUSE_BODY_LEN)
            } else {
                (None, REPLY_BODY_LEN)
            };
            let wire_prefix = if header.flags & FLAG_WIRE_PREFIX != 0 {
                Some(body[prefix_off..prefix_off + 8].try_into().unwrap())
            } else {
                None
            };
            DirectMessage::Reply {
                operation_id: read_u64(body, 0),
                message_type: body[8],
                return_code: body[9],
                flags: header.flags,
                failure_cause,
                wire_prefix,
                payload: Payload::from_bytes(payload),
            }
        }
        KIND_CANCEL => {
            if !payload.is_empty() || body[9..12] != [0, 0, 0] {
                return Err(bad());
            }
            let deadline_elapsed = match body[8] {
                0 => false,
                1 => true,
                _ => return Err(bad()),
            };
            DirectMessage::Cancel {
                operation_id: read_u64(body, 0),
                deadline_elapsed,
            }
        }
        _ => return Err(bad()),
    })
}

#[cold]
async fn drain_bytes(
    reader: &mut (impl tokio::io::AsyncRead + Unpin),
    mut remaining: usize,
) -> io::Result<()> {
    use tokio::io::AsyncReadExt;
    // Keep the 8 KiB discard buffer off the inline async state machine so
    // happy-path direct IPC reads stay compact.
    let mut scratch = vec![0u8; remaining.min(8192)];
    while remaining != 0 {
        let take = remaining.min(scratch.len());
        reader.read_exact(&mut scratch[..take]).await?;
        remaining -= take;
    }
    Ok(())
}

/// Result of reading a direct frame against a bounded `ReceiveBuffers` pool.
/// With a `rejection`, the payload was drained without allocation and the
/// frame must not be dispatched. The rejection retains the usage at admission.
pub struct DirectBudgetedFrame {
    pub message: DirectMessage,
    pub rejection: Option<ByteBudgetRejection>,
    pub payload_len: usize,
}

/// Read one direct frame while charging non-empty payloads to `buffers`.
/// Control frames (`Cancel`) and empty payloads never contend on the payload receive budget.
pub async fn read_direct_frame_budgeted(
    reader: &mut (impl tokio::io::AsyncRead + Unpin),
    buffers: &ReceiveBuffers,
    max_payload: usize,
) -> io::Result<DirectBudgetedFrame> {
    use tokio::io::AsyncReadExt;
    let mut h = [0u8; HEADER_LEN];
    reader.read_exact(&mut h[..1]).await?;
    with_lazy_deadline(
        Duration::from_secs(5),
        "direct IPC partial-frame deadline",
        async {
            reader.read_exact(&mut h[1..]).await?;
            let header = decode_direct_header(&h, max_payload)?;
            debug_assert!(header.body_len <= 64);
            let mut body = [0u8; 64];
            reader.read_exact(&mut body[..header.body_len]).await?;
            let (payload, rejection) = if header.payload_len == 0 {
                (Bytes::new(), None)
            } else {
                match buffers.read(reader, header.payload_len).await? {
                    Ok(bytes) => (bytes, None),
                    Err(rejection) => {
                        drain_bytes(reader, header.payload_len).await?;
                        (Bytes::new(), Some(rejection))
                    }
                }
            };
            let message = decode_direct_frame(header, &body[..header.body_len], payload)?;
            Ok(DirectBudgetedFrame {
                message,
                rejection,
                payload_len: header.payload_len,
            })
        },
    )
    .await
}

#[cfg(test)]
#[path = "internal_tests/direct_tests.rs"]
mod tests;
