use meridian_core::{Block, BlockHeader, Transaction};
use meridian_crypto::{hash_domain_parts, Hash256};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const PROTOCOL_VERSION: u32 = 1;
pub const PROTOCOL_VERSION_COMPACT: u32 = 2;
const COMPACT_MAGIC: u8 = 0x01;
const COMPACT_HEX_ESC: u8 = 0xFF;
pub const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024; // 4 MiB DoS cap

#[derive(Debug, Error)]
pub enum WireError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("network magic mismatch: expected 0x{expected:08x}, got 0x{got:08x}")]
    MagicMismatch { expected: u32, got: u32 },
    #[error("frame size {0} exceeds maximum allowed {MAX_FRAME_BYTES}")]
    FrameTooLarge(usize),
    #[error("frame integrity checksum mismatch")]
    ChecksumMismatch,
    #[error("json decode error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("corrupt compact binary frame")]
    CorruptCompactFrame,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum NetMessage {
    Handshake {
        protocol_version: u32,
        chain_id: u32,
        node_id: String,
        listen_addr: String,
        tip_height: u64,
        tip_hash: Hash256,
        cum_work: String,
    },
    GetPeers,
    Peers(Vec<String>),
    GetBlocksFrom {
        locator_hashes: Vec<Hash256>,
        max_blocks: usize,
    },
    GetHeaders {
        locator_hashes: Vec<Hash256>,
        max_headers: usize,
    },
    Headers(Vec<BlockHeader>),
    Blocks(Vec<Block>),
    NewBlock(Block),
    NewTx(Transaction),
    Ping(u64),
    Pong(u64),
}

fn frame_checksum(chain_id: u32, payload: &[u8]) -> Hash256 {
    hash_domain_parts(
        "meridian/net/frame/v1",
        &[&chain_id.to_le_bytes(), &(payload.len() as u32).to_le_bytes(), payload],
    )
}


fn is_lower_hex(b: u8) -> bool {
    matches!(b, b'0'..=b'9' | b'a'..=b'f')
}

/// Lossless compact binary encoding for JSON payloads containing long lowercase hex strings
/// (such as ML-DSA-65 public keys and signatures). Replaces runs of `>= 64` even hex bytes
/// inside JSON strings with `[0xFF, len_lo, len_hi, raw_bytes...]`, cutting full Hybrid PQ
/// block frames by ~2x on the wire with zero extra dependencies.
pub fn compact_encode_json(json: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(json.len() / 2 + 64);
    out.push(COMPACT_MAGIC);
    let mut i = 0usize;
    while i < json.len() {
        if json[i] == COMPACT_HEX_ESC {
            // Escape literal 0xFF as [0xFF, 0, 0]
            out.extend_from_slice(&[COMPACT_HEX_ESC, 0, 0]);
            i += 1;
            continue;
        }
        if json[i] == b'"' {
            // Check if the quoted token is a long lowercase hex string (>= 64 chars, even length)
            let mut j = i + 1;
            while j < json.len() && is_lower_hex(json[j]) {
                j += 1;
            }
            let hex_len = j - (i + 1);
            if j < json.len() && json[j] == b'"' && hex_len >= 64 && hex_len % 2 == 0 && (hex_len / 2) <= u16::MAX as usize {
                let raw = hex::decode(&json[i + 1..j]).expect("validated hex");
                let rlen = raw.len() as u16;
                out.push(b'"');
                out.push(COMPACT_HEX_ESC);
                out.extend_from_slice(&rlen.to_le_bytes());
                out.extend_from_slice(&raw);
                out.push(b'"');
                i = j + 1;
                continue;
            }
        }
        out.push(json[i]);
        i += 1;
    }
    out
}

/// Inverse of `compact_encode_json`. Rejects malformed or oversized expansions (> MAX_FRAME_BYTES).
pub fn compact_decode_json(data: &[u8]) -> Result<Vec<u8>, WireError> {
    if data.first() != Some(&COMPACT_MAGIC) {
        return Err(WireError::CorruptCompactFrame);
    }
    let mut out = Vec::with_capacity(data.len().min(65_536));
    let mut i = 1usize;
    while i < data.len() {
        if data[i] == COMPACT_HEX_ESC {
            if i + 3 > data.len() {
                return Err(WireError::CorruptCompactFrame);
            }
            let rlen = u16::from_le_bytes([data[i + 1], data[i + 2]]) as usize;
            i += 3;
            if rlen == 0 {
                if out.len() >= MAX_FRAME_BYTES {
                    return Err(WireError::FrameTooLarge(out.len() + 1));
                }
                out.push(COMPACT_HEX_ESC);
            } else {
                if i + rlen > data.len() {
                    return Err(WireError::CorruptCompactFrame);
                }
                if out.len().saturating_add(rlen * 2) > MAX_FRAME_BYTES {
                    return Err(WireError::FrameTooLarge(out.len() + rlen * 2));
                }
                out.extend_from_slice(hex::encode(&data[i..i + rlen]).as_bytes());
                i += rlen;
            }
        } else {
            if out.len() >= MAX_FRAME_BYTES {
                return Err(WireError::FrameTooLarge(out.len() + 1));
            }
            out.push(data[i]);
            i += 1;
        }
    }
    Ok(out)
}

/// Write a compact binary-encoded authenticated P2P frame (~2x smaller for Hybrid PQ blocks).
pub async fn write_frame_compact<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    chain_id: u32,
    msg: &NetMessage,
) -> Result<usize, WireError> {
    let raw_json = serde_json::to_vec(msg)?;
    let payload = compact_encode_json(&raw_json);
    if payload.len() > MAX_FRAME_BYTES {
        return Err(WireError::FrameTooLarge(payload.len()));
    }
    let chk = frame_checksum(chain_id, &payload);
    let mut header = [0u8; 40];
    header[0..4].copy_from_slice(&chain_id.to_le_bytes());
    header[4..8].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    header[8..40].copy_from_slice(chk.as_bytes());
    writer.write_all(&header).await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(payload.len() + 40)
}

/// Write an authenticated framed P2P message over an async stream.
pub async fn write_frame<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    chain_id: u32,
    msg: &NetMessage,
) -> Result<(), WireError> {
    let payload = serde_json::to_vec(msg)?;
    if payload.len() > MAX_FRAME_BYTES {
        return Err(WireError::FrameTooLarge(payload.len()));
    }
    let chk = frame_checksum(chain_id, &payload);
    let mut header = [0u8; 40];
    header[0..4].copy_from_slice(&chain_id.to_le_bytes());
    header[4..8].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    header[8..40].copy_from_slice(chk.as_bytes());
    writer.write_all(&header).await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(())
}

/// Read and authenticate a framed P2P message from an async stream.
pub async fn read_frame<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    expected_chain_id: u32,
) -> Result<NetMessage, WireError> {
    let mut header = [0u8; 40];
    reader.read_exact(&mut header).await?;
    let magic = u32::from_le_bytes(header[0..4].try_into().unwrap());
    if magic != expected_chain_id {
        return Err(WireError::MagicMismatch {
            expected: expected_chain_id,
            got: magic,
        });
    }
    let len = u32::from_le_bytes(header[4..8].try_into().unwrap()) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(WireError::FrameTooLarge(len));
    }
    let mut expected_chk = [0u8; 32];
    expected_chk.copy_from_slice(&header[8..40]);

    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    let actual_chk = frame_checksum(expected_chain_id, &payload);
    if actual_chk.0 != expected_chk {
        return Err(WireError::ChecksumMismatch);
    }
    let decoded = if payload.first() == Some(&COMPACT_MAGIC) {
        compact_decode_json(&payload)?
    } else {
        payload
    };
    let msg: NetMessage = serde_json::from_slice(&decoded)?;
    Ok(msg)
}
