use meridian_core::{Block, Transaction};
use meridian_crypto::{hash_domain_parts, Hash256};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const PROTOCOL_VERSION: u32 = 1;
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
    let msg: NetMessage = serde_json::from_slice(&payload)?;
    Ok(msg)
}
