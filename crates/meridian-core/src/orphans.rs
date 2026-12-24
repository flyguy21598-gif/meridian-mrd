//! Bounded orphan-block pool (blocks whose parent is not yet known).
//!
//! Hard caps on block count, total bytes and per-peer share bound memory under an
//! orphan flood. Eviction is FIFO (oldest first). Orphans are indexed by `prev_hash`
//! so children can be connected iteratively as soon as their parent is accepted.
use crate::types::Block;
use meridian_crypto::Hash256;
use std::collections::{HashMap, VecDeque};

struct Entry {
    block: Block,
    size: usize,
    peer: String,
}

#[derive(Default)]
pub struct OrphanPool {
    blocks: HashMap<Hash256, Entry>,
    order: VecDeque<Hash256>,
    by_prev: HashMap<Hash256, Vec<Hash256>>,
    bytes: usize,
    /// Cumulative number of FIFO evictions (observability).
    pub evicted: u64,
    /// Cumulative number of refused insertions (observability).
    pub refused: u64,
}

impl OrphanPool {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn len(&self) -> usize {
        self.blocks.len()
    }
    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }
    pub fn bytes(&self) -> usize {
        self.bytes
    }
    pub fn contains(&self, h: &Hash256) -> bool {
        self.blocks.contains_key(h)
    }
    pub fn peer_count(&self, peer: &str) -> usize {
        self.blocks.values().filter(|e| e.peer == peer).count()
    }

    fn remove(&mut self, h: &Hash256) -> Option<Entry> {
        let e = self.blocks.remove(h)?;
        self.bytes -= e.size;
        self.order.retain(|x| x != h);
        if let Some(v) = self.by_prev.get_mut(&e.block.header.prev_hash) {
            v.retain(|x| x != h);
            if v.is_empty() {
                self.by_prev.remove(&e.block.header.prev_hash);
            }
        }
        Some(e)
    }

    /// Insert an orphan. Errors (without inserting) if the peer exceeded its share or
    /// the block alone exceeds the byte budget.
    pub fn insert(
        &mut self,
        block: Block,
        size: usize,
        peer: &str,
        max_blocks: usize,
        max_bytes: usize,
        max_per_peer: usize,
    ) -> Result<(), String> {
        let h = block.hash();
        if self.blocks.contains_key(&h) {
            return Ok(());
        }
        if size > max_bytes {
            self.refused += 1;
            return Err(format!("orphan of {size} bytes exceeds pool byte budget {max_bytes}"));
        }
        if self.peer_count(peer) >= max_per_peer {
            self.refused += 1;
            return Err(format!("peer orphan quota ({max_per_peer}) exhausted"));
        }
        while !self.order.is_empty() && (self.blocks.len() >= max_blocks || self.bytes + size > max_bytes) {
            let oldest = *self.order.front().unwrap();
            self.remove(&oldest);
            self.evicted += 1;
        }
        self.by_prev.entry(block.header.prev_hash).or_default().push(h);
        self.order.push_back(h);
        self.bytes += size;
        self.blocks.insert(h, Entry { block, size, peer: peer.to_string() });
        Ok(())
    }

    /// Remove and return all orphans whose parent is `prev`.
    pub fn take_children(&mut self, prev: &Hash256) -> Vec<Block> {
        let hashes = self.by_prev.get(prev).cloned().unwrap_or_default();
        hashes.iter().filter_map(|h| self.remove(h)).map(|e| e.block).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{BlockHeader, Transaction};
    use meridian_crypto::Network;

    fn mk(i: u64, prev: Hash256) -> Block {
        let cb = Transaction::new_coinbase(Network::Testnet, i, 0, None, i, "o");
        Block {
            header: BlockHeader {
                version: BlockHeader::BASE_VERSION,
                height: i,
                prev_hash: prev,
                merkle_root: Hash256::ZERO,
                witness_root: Hash256::ZERO,
                timestamp: 1,
                bits: 0x200f_ffff,
                nonce: i,
                pow_algo: 3,
                aux_proof_hex: String::new(),
            },
            transactions: vec![cb],
        }
    }

    #[test]
    fn caps_hold_under_flood_and_children_connect() {
        let mut p = OrphanPool::new();
        for i in 0..1000u64 {
            let peer = format!("p{}", i % 100);
            let _ = p.insert(mk(i + 1, Hash256::from_bytes([(i % 250) as u8; 32])), 1000, &peer, 64, 20_000, 16);
            assert!(p.len() <= 64 && p.bytes() <= 20_000);
        }
        assert!(p.evicted > 0);
        // per-peer quota
        let mut q = OrphanPool::new();
        let mut refused = 0;
        for i in 0..40u64 {
            if q.insert(mk(i + 1, Hash256::ZERO), 100, "evil", 64, 1_000_000, 16).is_err() {
                refused += 1;
            }
        }
        assert_eq!(q.len(), 16);
        assert_eq!(refused, 24);
        let kids = q.take_children(&Hash256::ZERO);
        assert_eq!(kids.len(), 16);
        assert!(q.is_empty() && q.bytes() == 0);
    }
}
