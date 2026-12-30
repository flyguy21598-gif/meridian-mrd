use crate::types::{OutPoint, Transaction};
use meridian_crypto::Hash256;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MempoolEntry {
    pub tx: Transaction,
    pub txid: Hash256,
    pub fee: u64,
    pub size_bytes: usize,
    pub fee_rate_per_byte: u64,
}

/// Fee-rate-prioritized transaction mempool with DoS eviction and double-spend conflict rejection.
pub struct Mempool {
    max_txs: usize,
    max_bytes: usize,
    current_bytes: usize,
    entries: HashMap<Hash256, MempoolEntry>,
    spent_outpoints: HashMap<OutPoint, Hash256>,
}

impl Mempool {
    pub fn new(max_txs: usize, max_bytes: usize) -> Self {
        Self {
            max_txs,
            max_bytes,
            current_bytes: 0,
            entries: HashMap::new(),
            spent_outpoints: HashMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn total_bytes(&self) -> usize {
        self.current_bytes
    }

    pub fn contains(&self, txid: &Hash256) -> bool {
        self.entries.contains_key(txid)
    }

    pub fn get(&self, txid: &Hash256) -> Option<&MempoolEntry> {
        self.entries.get(txid)
    }

    pub fn all_entries(&self) -> Vec<MempoolEntry> {
        let mut list: Vec<MempoolEntry> = self.entries.values().cloned().collect();
        list.sort_by(|a, b| b.fee_rate_per_byte.cmp(&a.fee_rate_per_byte));
        list
    }

    /// Insert a pre-validated transaction. Rejects mempool double-spends and evicts
    /// lower-fee-rate transactions when full (spam/DoS protection).
    pub fn insert(&mut self, tx: Transaction, fee: u64) -> Result<Hash256, String> {
        let txid = tx.txid();
        if self.entries.contains_key(&txid) {
            return Err("transaction already in mempool".into());
        }
        for inp in &tx.inputs {
            if let Some(existing) = self.spent_outpoints.get(&inp.prevout) {
                return Err(format!(
                    "mempool double-spend conflict on {}:{} (already spent by {})",
                    inp.prevout.txid, inp.prevout.vout, existing
                ));
            }
        }
        let size_bytes = tx.encoded_size().max(1);
        if size_bytes > self.max_bytes || self.max_txs == 0 {
            return Err(format!(
                "transaction size {size_bytes} exceeds mempool byte capacity {}",
                self.max_bytes
            ));
        }
        let fee_rate = fee / (size_bytes as u64);

        // Plan evictions in a read-only pass so a rejected insertion NEVER mutates the mempool.
        if self.entries.len() >= self.max_txs || self.current_bytes + size_bytes > self.max_bytes {
            let mut candidates: Vec<(u64, u64, Hash256, usize)> = self
                .entries
                .values()
                .filter(|e| fee_rate > e.fee_rate_per_byte)
                .map(|e| (e.fee_rate_per_byte, e.fee, e.txid, e.size_bytes))
                .collect();
            candidates.sort_by_key(|&(rate, f, id, _)| (rate, f, id));

            let mut sim_len = self.entries.len();
            let mut sim_bytes = self.current_bytes;
            let mut to_evict = Vec::new();
            for (_, _, evict_id, evict_sz) in candidates {
                if sim_len < self.max_txs && sim_bytes + size_bytes <= self.max_bytes {
                    break;
                }
                sim_len = sim_len.saturating_sub(1);
                sim_bytes = sim_bytes.saturating_sub(evict_sz);
                to_evict.push(evict_id);
            }

            if sim_len >= self.max_txs || sim_bytes + size_bytes > self.max_bytes {
                return Err(format!(
                    "mempool full: tx fee rate {fee_rate} arcs/B too low to displace existing entries"
                ));
            }
            for evict_id in to_evict {
                self.remove(&evict_id);
            }
        }

        for inp in &tx.inputs {
            self.spent_outpoints.insert(inp.prevout.clone(), txid);
        }
        self.current_bytes += size_bytes;
        self.entries.insert(
            txid,
            MempoolEntry {
                tx,
                txid,
                fee,
                size_bytes,
                fee_rate_per_byte: fee_rate,
            },
        );
        Ok(txid)
    }

    pub fn remove(&mut self, txid: &Hash256) -> Option<MempoolEntry> {
        if let Some(entry) = self.entries.remove(txid) {
            self.current_bytes = self.current_bytes.saturating_sub(entry.size_bytes);
            for inp in &entry.tx.inputs {
                self.spent_outpoints.remove(&inp.prevout);
            }
            Some(entry)
        } else {
            None
        }
    }

    /// Remove confirmed transactions and any mempool transactions conflicting with spent inputs.
    pub fn prune_for_block(&mut self, block_txs: &[Transaction]) {
        let mut spent_in_block = HashSet::new();
        for tx in block_txs {
            self.remove(&tx.txid());
            for inp in &tx.inputs {
                spent_in_block.insert(inp.prevout.clone());
            }
        }
        let conflicting: Vec<Hash256> = spent_in_block
            .iter()
            .filter_map(|op| self.spent_outpoints.get(op).copied())
            .collect();
        for cid in conflicting {
            self.remove(&cid);
        }
    }

    /// Select top fee-rate transactions fitting within `max_txs` and `max_bytes`.
    pub fn select_for_block(&self, max_txs: usize, max_bytes: usize) -> Vec<MempoolEntry> {
        let mut sorted = self.all_entries();
        let mut selected = Vec::new();
        let mut bytes = 0usize;
        for entry in sorted.drain(..) {
            if selected.len() >= max_txs {
                break;
            }
            if bytes + entry.size_bytes <= max_bytes {
                bytes += entry.size_bytes;
                selected.push(entry);
            }
        }
        selected
    }

    /// Estimate recommended fee rate (arcs/byte) based on current mempool pressure.
    pub fn estimate_fee_rate(&self, min_rate: u64) -> u64 {
        if self.entries.len() < self.max_txs / 4 {
            return min_rate;
        }
        let mut rates: Vec<u64> = self.entries.values().map(|e| e.fee_rate_per_byte).collect();
        rates.sort_unstable();
        let p75 = rates[(rates.len() * 3) / 4];
        p75.max(min_rate)
    }
}
