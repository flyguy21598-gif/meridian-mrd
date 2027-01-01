use crate::consensus::{
    build_genesis_block, validate_block_precheck, validate_header_context,
    validate_header_pow, validate_tx_stateful, ChainParams, ConsensusError,
    PUBLIC_MAINNET_LAUNCH_BLOCKED,
};
use crate::orphans::OrphanPool;
use crate::mempool::{Mempool, MempoolEntry};
use crate::storage::{Storage, StorageError, StoredBlockMeta, TxLocation};
use crate::types::{Block, BlockHeader, BlockUndo, OutPoint, Transaction, UtxoEntry};
use meridian_crypto::{Address, Hash256, Network};
use meridian_monetary::{consensus_block_subsidy, MIN_FEE_RATE_ARCS_PER_BYTE};
use meridian_pow::{block_work, compute_next_bits_lwma, EpochDag, PowAlgorithm};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ChainError {
    #[error("consensus error: {0}")]
    Consensus(#[from] ConsensusError),
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),
    #[error("mempool error: {0}")]
    Mempool(String),
    #[error("block already known: {0}")]
    DuplicateBlock(Hash256),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockAcceptResult {
    pub block_hash: Hash256,
    pub height: u64,
    pub is_new_tip: bool,
    pub reorg_occurred: bool,
    pub reorg_depth: usize,
    pub cumulative_work: u128,
    /// Number of buffered orphan descendants connected as a consequence of this block.
    #[serde(default)]
    pub orphans_connected: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainTipInfo {
    pub hash: Hash256,
    pub height: u64,
    pub timestamp: u64,
    pub bits: u32,
    pub cumulative_work: String,
    pub total_supply_arcs: u64,
    pub utxo_count: usize,
    pub mempool_txs: usize,
    pub mempool_bytes: usize,
    pub stored_blocks: usize,
    pub reorg_count: u64,
    pub network: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GovernanceSignalingReport {
    pub window_blocks: usize,
    pub tip_height: u64,
    /// Map from proposal bit (0..=27) to `(signaling_count, percentage)`
    pub bit_counts: HashMap<u8, (usize, f64)>,
}

/// Complete Meridian Blockchain Engine combining consensus, SQLite UTXO persistence,
/// fork resolution with atomic reorgs, Epoch DAG cache, and fee-prioritized mempool.
pub struct Blockchain {
    pub params: ChainParams,
    pub storage: Storage,
    pub mempool: Mempool,
    /// LRU cache keyed by `(epoch, boundary_ancestor_hash)`; most-recently-used last.
    dag_cache: Vec<((u64, Hash256), Arc<EpochDag>)>,
    orphans: OrphanPool,
    dag_builds: u64,
}

impl Blockchain {
    pub fn open(db_path: &Path, params: ChainParams) -> Result<Self, ChainError> {
        let storage = Storage::open(db_path)?;
        Self::init_with_storage(storage, params)
    }

    pub fn open_in_memory(params: ChainParams) -> Result<Self, ChainError> {
        let storage = Storage::open_in_memory()?;
        Self::init_with_storage(storage, params)
    }

    fn init_with_storage(storage: Storage, params: ChainParams) -> Result<Self, ChainError> {
        // Defense in depth: the mainnet interlock is enforced at open, not only at header validation.
        if params.network == Network::MainnetSpec && PUBLIC_MAINNET_LAUNCH_BLOCKED {
            return Err(ConsensusError::MainnetLaunchBlocked.into());
        }
        let mut chain = Self {
            params,
            storage,
            mempool: Mempool::new(2048, 8_000_000),
            dag_cache: Vec::new(),
            orphans: OrphanPool::new(),
            dag_builds: 0,
        };
        let genesis = build_genesis_block(&chain.params);
        let ghash = genesis.hash();
        if let Some(expected) = chain.params.expected_genesis_hash {
            if ghash != expected {
                return Err(ConsensusError::GenesisMismatch { expected, got: ghash }.into());
            }
        }
        if chain.storage.get_tip_hash()?.is_none() {
            let gwork = block_work(genesis.header.bits);
            chain.storage.put_block(&genesis, gwork, 0, true)?;
            chain.storage.put_undo(
                &ghash,
                &BlockUndo {
                    spent_utxos: Vec::new(),
                    created_outpoints: Vec::new(),
                },
            )?;
            chain.storage.put_tx_location(&TxLocation {
                txid: genesis.transactions[0].txid(),
                block_hash: ghash,
                block_height: 0,
                tx_index: 0,
            })?;
            chain.storage.set_meta("tip_hash", &ghash.to_hex())?;
        } else if let Some(stored_genesis) = chain.storage.get_main_hash_by_height(0)? {
            if stored_genesis != ghash {
                return Err(ConsensusError::GenesisMismatch {
                    expected: ghash,
                    got: stored_genesis,
                }
                .into());
            }
        }
        // Pre-warm Epoch 0 DAG
        let _ = chain.get_or_build_dag(0)?;
        Ok(chain)
    }

    pub fn now_unix_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    pub fn genesis_hash(&self) -> Result<Hash256, ChainError> {
        Ok(self
            .storage
            .get_main_hash_by_height(0)?
            .expect("genesis always exists"))
    }

    pub fn tip_meta(&self) -> Result<StoredBlockMeta, ChainError> {
        let h = self.storage.get_tip_hash()?.expect("tip always exists");
        Ok(self.storage.get_block_meta(&h)?.expect("tip meta exists"))
    }

    pub fn tip_block(&self) -> Result<Block, ChainError> {
        let h = self.storage.get_tip_hash()?.expect("tip always exists");
        Ok(self.storage.get_block(&h)?.expect("tip block exists"))
    }

    pub fn tip_info(&self) -> Result<ChainTipInfo, ChainError> {
        let meta = self.tip_meta()?;
        let (supply, utxos) = self.storage.total_utxo_supply()?;
        Ok(ChainTipInfo {
            hash: meta.hash,
            height: meta.height,
            timestamp: meta.timestamp,
            bits: meta.bits,
            cumulative_work: meta.cum_work.to_string(),
            total_supply_arcs: supply,
            utxo_count: utxos,
            mempool_txs: self.mempool.len(),
            mempool_bytes: self.mempool.total_bytes(),
            stored_blocks: self.storage.total_stored_blocks()?,
            reorg_count: self.storage.get_reorg_count()?,
            network: self.params.network.hrp().to_string(),
        })
    }

    /// Number of epoch DAGs currently cached (bounded by `params.dag_cache_epochs`).
    pub fn dag_cache_len(&self) -> usize {
        self.dag_cache.len()
    }

    /// Total number of DAG constructions performed (cache misses) since open.
    pub fn dag_builds(&self) -> u64 {
        self.dag_builds
    }

    /// `(blocks, bytes, evicted_total, refused_total)` of the orphan pool.
    pub fn orphan_stats(&self) -> (usize, usize, u64, u64) {
        (self.orphans.len(), self.orphans.bytes(), self.orphans.evicted, self.orphans.refused)
    }

    fn dag_for(&mut self, epoch: u64, boundary: Hash256) -> Arc<EpochDag> {
        let key = (epoch, boundary);
        if let Some(pos) = self.dag_cache.iter().position(|(k, _)| *k == key) {
            let entry = self.dag_cache.remove(pos);
            let dag = entry.1.clone();
            self.dag_cache.push(entry);
            return dag;
        }
        let seed = EpochDag::derive_seed(epoch, &boundary);
        let dag = Arc::new(EpochDag::generate(epoch, seed, self.params.pow_config.dag_size_kib));
        self.dag_builds += 1;
        self.dag_cache.push((key, dag.clone()));
        while self.dag_cache.len() > self.params.dag_cache_epochs.max(1) {
            self.dag_cache.remove(0);
        }
        dag
    }

    /// DAG for a block at `height` whose parent is `parent`. The epoch seed is bound to the
    /// block's *own ancestry*: the hash of its ancestor at height `epoch*len - 1`
    /// (zero for epoch 0). This is restart-safe and fork-correct. Because `height == parent+1`
    /// is verified before this is called, a peer can never trigger a build for a far-future epoch.
    fn dag_for_parent(&mut self, parent: &StoredBlockMeta, height: u64) -> Result<Arc<EpochDag>, ChainError> {
        let epoch = height / self.params.epoch_length;
        if epoch == 0 {
            return Ok(self.dag_for(0, Hash256::ZERO));
        }
        let target_h = epoch * self.params.epoch_length - 1;
        let mut cur = parent.clone();
        while cur.height > target_h {
            cur = self
                .storage
                .get_block_meta(&cur.prev_hash)?
                .ok_or(ConsensusError::UnknownParent(cur.prev_hash))?;
        }
        Ok(self.dag_for(epoch, cur.hash))
    }

    /// Pre-build the next epoch DAG once the chain reaches the final block of the current epoch
    /// (`(tip.height + 1) % epoch_length == 0`) so epoch transitions do not stall block validation.
    pub fn prewarm_next_epoch_if_needed(&mut self) -> Result<bool, ChainError> {
        let tip = self.tip_meta()?;
        let next_h = tip.height + 1;
        if next_h > 0 && next_h % self.params.epoch_length == 0 {
            let next_epoch = next_h / self.params.epoch_length;
            let _ = self.dag_for(next_epoch, tip.hash);
            return Ok(true);
        }
        Ok(false)
    }

    /// DAG a miner needs to extend the current main chain at `height` (`height <= tip + 1`).
    pub fn get_or_build_dag(&mut self, height: u64) -> Result<Arc<EpochDag>, ChainError> {
        if height / self.params.epoch_length == 0 {
            return Ok(self.dag_for(0, Hash256::ZERO));
        }
        let tip = self.tip_meta()?;
        if height > tip.height + 1 || height == 0 {
            return Err(ConsensusError::HeaderSanity(format!(
                "no DAG available for height {height} (tip {})",
                tip.height
            ))
            .into());
        }
        let parent_hash = self
            .storage
            .get_main_hash_by_height(height - 1)?
            .ok_or(ConsensusError::UnknownParent(Hash256::ZERO))?;
        let parent = self.storage.get_block_meta(&parent_hash)?.expect("main block meta");
        self.dag_for_parent(&parent, height)
    }

    /// Collect chronological `(timestamp, bits)` ancestors ending at `parent_hash` (inclusive).
    fn collect_recent_headers(
        &self,
        parent_hash: &Hash256,
        limit: usize,
    ) -> Result<Vec<(u64, u32)>, ChainError> {
        let mut rev = Vec::with_capacity(limit);
        let mut cur = *parent_hash;
        while rev.len() < limit {
            let meta = match self.storage.get_block_meta(&cur)? {
                Some(m) => m,
                None => break,
            };
            rev.push((meta.timestamp, meta.bits));
            if meta.height == 0 {
                break;
            }
            cur = meta.prev_hash;
        }
        rev.reverse();
        Ok(rev)
    }

    /// Compute exact integer trailing average block fees ending at `parent_hash`.
    pub fn trailing_avg_fees(&self, parent_hash: &Hash256) -> Result<u64, ChainError> {
        let mut sum: u128 = 0;
        let mut count: u128 = 0;
        let mut cur = *parent_hash;
        while (count as usize) < self.params.fee_window_blocks {
            let meta = match self.storage.get_block_meta(&cur)? {
                Some(m) => m,
                None => break,
            };
            if meta.height == 0 {
                break;
            }
            sum += meta.total_fees as u128;
            count += 1;
            cur = meta.prev_hash;
        }
        if count == 0 {
            Ok(0)
        } else {
            Ok((sum / count) as u64)
        }
    }

    /// Validate and insert a transaction into the local mempool.
    pub fn submit_transaction(&mut self, tx: Transaction) -> Result<Hash256, ChainError> {
        if self.params.network == Network::MainnetSpec && PUBLIC_MAINNET_LAUNCH_BLOCKED {
            return Err(ConsensusError::MainnetLaunchBlocked.into());
        }
        let tip = self.tip_meta()?;
        let lookup = |op: &OutPoint| self.storage.get_utxo(op).ok().flatten();
        let fee = validate_tx_stateful(&tx, &lookup, tip.height + 1, &self.params, true)?;
        self.mempool
            .insert(tx, fee)
            .map_err(ChainError::Mempool)
    }

    /// Build a candidate block template ready for mining on top of the current tip.
    pub fn build_block_template(
        &mut self,
        miner_address: Address,
        algo: PowAlgorithm,
        version_bits: u32,
        extra_nonce: u64,
    ) -> Result<Block, ChainError> {
        if self.params.network == Network::MainnetSpec && PUBLIC_MAINNET_LAUNCH_BLOCKED {
            return Err(ConsensusError::MainnetLaunchBlocked.into());
        }
        let tip = self.tip_meta()?;
        let next_height = tip.height + 1;
        let recent = self.collect_recent_headers(&tip.hash, self.params.lwma_window + 2)?;
        let bits = compute_next_bits_lwma(
            &recent,
            self.params.target_block_time_secs,
            self.params.lwma_window,
            self.params.max_bits,
        );
        let mtp = crate::consensus::compute_mtp(
            &recent.iter().map(|h| h.0).collect::<Vec<u64>>(),
        );
        let timestamp = Self::now_unix_secs().max(mtp + 1);

        let selected: Vec<MempoolEntry> = self.mempool.select_for_block(
            self.params.max_block_txs.saturating_sub(1),
            self.params.max_block_bytes.saturating_sub(4096),
        );

        // Filter out any mempool tx that became stale (defensive)
        let mut valid_txs = Vec::new();
        let mut total_fees: u64 = 0;
        let mut used_inputs = HashSet::new();
        for entry in selected {
            let mut conflict = false;
            for inp in &entry.tx.inputs {
                if used_inputs.contains(&inp.prevout) {
                    conflict = true;
                    break;
                }
            }
            if conflict {
                continue;
            }
            let lookup = |op: &OutPoint| self.storage.get_utxo(op).ok().flatten();
            if let Ok(fee) =
                validate_tx_stateful(&entry.tx, &lookup, next_height, &self.params, false)
            {
                for inp in &entry.tx.inputs {
                    used_inputs.insert(inp.prevout.clone());
                }
                total_fees = total_fees.saturating_add(fee);
                valid_txs.push(entry.tx);
            }
        }

        let avg_fees = self.trailing_avg_fees(&tip.hash)?;
        let subsidy = consensus_block_subsidy(next_height, avg_fees);
        let fee_payout: u64 = if next_height >= self.params.mip0005_activation_height {
            let prior_resv = self.storage.get_block_reservoir_balance(&tip.hash)?;
            let (immediate, deposited) = meridian_monetary::reservoir::split_block_fee(
                total_fees,
                self.params.mip0005_config.immediate_share_bps,
            )
            .map_err(|e| ConsensusError::TxError(format!("MIP-0005 split error: {e}")))?;
            let (drip, _) = meridian_monetary::reservoir::compute_reservoir_drip(
                prior_resv,
                deposited,
                self.params.mip0005_config.drip_divisor,
            )
            .map_err(|e| ConsensusError::TxError(format!("MIP-0005 drip error: {e}")))?;
            u64::try_from(immediate.saturating_add(drip)).unwrap_or(u64::MAX)
        } else {
            total_fees
        };
        let mut coinbase = Transaction::new_coinbase(
            self.params.network,
            next_height,
            subsidy.saturating_add(fee_payout),
            Some(miner_address),
            extra_nonce,
            format!("Meridian block #{next_height}"),
        );
        coinbase.chain_id = self.params.network_magic;

        let mut txs = Vec::with_capacity(1 + valid_txs.len());
        txs.push(coinbase);
        txs.extend(valid_txs);

        let (merkle_root, witness_root) = Block::compute_roots(&txs);
        let version = BlockHeader::BASE_VERSION | (version_bits & 0x0fff_ffff);
        let header = BlockHeader {
            version,
            height: next_height,
            prev_hash: tip.hash,
            merkle_root,
            witness_root,
            timestamp,
            bits,
            nonce: 0,
            pow_algo: algo as u8,
            aux_proof_hex: String::new(),
        };
        Ok(Block {
            header,
            transactions: txs,
        })
    }

    /// Independently validate and accept a block, handling side-chains and heaviest-work reorgs.
    pub fn submit_block(&mut self, block: Block) -> Result<BlockAcceptResult, ChainError> {
        self.submit_block_with_time(block, Self::now_unix_secs())
    }

    pub fn submit_block_with_time(
        &mut self,
        block: Block,
        now_unix_secs: u64,
    ) -> Result<BlockAcceptResult, ChainError> {
        self.submit_block_from(block, now_unix_secs, None)
    }

    /// Like `submit_block_with_time`, attributing any buffered orphan to `peer` (for per-peer quotas).
    /// On success, buffered orphan descendants are connected iteratively.
    pub fn submit_block_from(
        &mut self,
        block: Block,
        now_unix_secs: u64,
        peer: Option<&str>,
    ) -> Result<BlockAcceptResult, ChainError> {
        let mut res = self.submit_block_inner(block, now_unix_secs, peer)?;
        res.orphans_connected = self.connect_orphans(res.block_hash, now_unix_secs);
        Ok(res)
    }

    fn connect_orphans(&mut self, accepted: Hash256, now: u64) -> usize {
        let mut connected = 0usize;
        let mut queue = std::collections::VecDeque::from([accepted]);
        while let Some(h) = queue.pop_front() {
            for child in self.orphans.take_children(&h) {
                let ch = child.hash();
                if self.submit_block_inner(child, now, None).is_ok() {
                    connected += 1;
                    queue.push_back(ch);
                }
            }
        }
        connected
    }

    /// Buffer a structurally-sound block whose parent is unknown, then report `UnknownParent`.
    fn handle_orphan(&mut self, block: Block, peer: Option<&str>) -> Result<BlockAcceptResult, ChainError> {
        let prev = block.header.prev_hash;
        let tip_h = self.tip_meta()?.height;
        if block.header.height > tip_h.saturating_add(self.params.orphan_max_height_ahead) {
            self.orphans.refused += 1;
            return Err(ConsensusError::OrphanRejected(format!(
                "height {} is more than {} ahead of tip {}",
                block.header.height, self.params.orphan_max_height_ahead, tip_h
            ))
            .into());
        }
        let size = block.encoded_size();
        if size > self.params.max_block_bytes {
            return Err(ConsensusError::BlockTooLarge(size).into());
        }
        let (mr, wr) = Block::compute_roots(&block.transactions);
        if mr != block.header.merkle_root {
            return Err(ConsensusError::MerkleRootMismatch.into());
        }
        if wr != block.header.witness_root {
            return Err(ConsensusError::WitnessRootMismatch.into());
        }
        self.orphans
            .insert(
                block,
                size,
                peer.unwrap_or("local"),
                self.params.max_orphan_blocks,
                self.params.max_orphan_bytes,
                self.params.max_orphans_per_peer,
            )
            .map_err(ConsensusError::OrphanRejected)?;
        Err(ConsensusError::UnknownParent(prev).into())
    }

    /// Validation order (cheapest first, PoW late):
    /// 1. duplicate  2. context-free precheck  3. parent lookup (else orphan path)
    /// 4. height/MTP/drift/LWMA bits  5. epoch DAG (LRU)  6. PoW  7. roots + body.
    fn submit_block_inner(
        &mut self,
        block: Block,
        now_unix_secs: u64,
        peer: Option<&str>,
    ) -> Result<BlockAcceptResult, ChainError> {
        let bhash = block.hash();
        if self.storage.get_block_meta(&bhash)?.is_some() {
            return Err(ChainError::DuplicateBlock(bhash));
        }
        if self.orphans.contains(&bhash) {
            return Err(ChainError::DuplicateBlock(bhash));
        }
        validate_block_precheck(&block, &self.params)?;
        let parent_meta = match self.storage.get_block_meta(&block.header.prev_hash)? {
            Some(m) => m,
            None => return self.handle_orphan(block, peer),
        };
        let parent_block = self
            .storage
            .get_block(&parent_meta.hash)?
            .ok_or(ConsensusError::UnknownParent(block.header.prev_hash))?;

        let recent_headers =
            self.collect_recent_headers(&parent_meta.hash, self.params.lwma_window + 2)?;
        validate_header_context(
            &block.header,
            &parent_block.header,
            &recent_headers,
            now_unix_secs,
            &self.params,
        )?;
        let dag = self.dag_for_parent(&parent_meta, block.header.height)?;
        validate_header_pow(&block.header, &dag, &self.params)?;

        let new_cum_work = parent_meta
            .cum_work
            .saturating_add(block_work(block.header.bits));
        let cur_tip = self.tip_meta()?;

        // Case A: Direct extension of active main chain
        if parent_meta.hash == cur_tip.hash {
            let avg_fees = self.trailing_avg_fees(&parent_meta.hash)?;
            let prior_resv = self.storage.get_block_reservoir_balance(&parent_meta.hash)?;
            let lookup = |op: &OutPoint| self.storage.get_utxo(op).ok().flatten();
            let (total_fees, next_resv) = crate::consensus::validate_block_body_with_reservoir(
                &block,
                &lookup,
                avg_fees,
                prior_resv,
                &self.params,
            )?;

            self.storage.with_transaction(|| -> Result<(), ChainError> {
                self.apply_block_to_state(&block, new_cum_work, total_fees, next_resv)?;
                self.storage.set_meta("tip_hash", &bhash.to_hex())?;
                Ok(())
            })?;
            self.mempool.prune_for_block(&block.transactions);

            return Ok(BlockAcceptResult {
                block_hash: bhash,
                height: block.header.height,
                is_new_tip: true,
                reorg_occurred: false,
                reorg_depth: 0,
                cumulative_work: new_cum_work,
                orphans_connected: 0,
            });
        }

        // Case B: Side-chain block (not extending current tip)
        // Store header+block tentatively, and if cumulative work exceeds current tip, execute atomic reorg!
        if new_cum_work <= cur_tip.cum_work {
            // Validate basic structure (merkle/witness roots) before persisting side block
            let (mr, wr) = Block::compute_roots(&block.transactions);
            if mr != block.header.merkle_root {
                return Err(ConsensusError::MerkleRootMismatch.into());
            }
            if wr != block.header.witness_root {
                return Err(ConsensusError::WitnessRootMismatch.into());
            }
            self.storage.put_block(&block, new_cum_work, 0, false)?;
            return Ok(BlockAcceptResult {
                block_hash: bhash,
                height: block.header.height,
                is_new_tip: false,
                reorg_occurred: false,
                reorg_depth: 0,
                cumulative_work: new_cum_work,
                orphans_connected: 0,
            });
        }

        // Case C: Heaviest-work chain reorganization!
        // Find common ancestor between `cur_tip` and `parent_meta`.
        let (to_disconnect, mut to_connect) = self.find_reorg_path(&cur_tip.hash, &parent_meta.hash)?;
        let reorg_depth = to_disconnect.len();
        to_connect.push(block.clone());

        let mut disconnected_txs: Vec<Transaction> = Vec::new();
        let mut connected_txs: Vec<Transaction> = Vec::new();

        // Execute atomic rollback + forward-validation + connect inside a single SQLite transaction.
        // If ANY block on the new fork is invalid, SQLite ROLLBACK cleanly restores the original chain!
        self.storage.with_transaction(|| -> Result<(), ChainError> {
            // Disconnect old branch tip -> ancestor
            for old_hash in &to_disconnect {
                let old_block = self.storage.get_block(old_hash)?.expect("main block exists");
                let undo = self.storage.get_undo(old_hash)?.expect("undo exists");
                self.disconnect_block_from_state(&old_block, &undo)?;
                for tx in old_block.transactions.into_iter().skip(1) {
                    disconnected_txs.push(tx);
                }
            }

            // Validate & connect new branch ancestor -> new tip
            for blk in &to_connect {
                let pmeta = self
                    .storage
                    .get_block_meta(&blk.header.prev_hash)?
                    .ok_or(ConsensusError::UnknownParent(blk.header.prev_hash))?;
                let avg_fees = self.trailing_avg_fees(&pmeta.hash)?;
                let prior_resv = self.storage.get_block_reservoir_balance(&pmeta.hash)?;
                let lookup = |op: &OutPoint| self.storage.get_utxo(op).ok().flatten();
                let (fees, next_resv) = crate::consensus::validate_block_body_with_reservoir(
                    blk,
                    &lookup,
                    avg_fees,
                    prior_resv,
                    &self.params,
                )?;
                let cw = pmeta.cum_work.saturating_add(block_work(blk.header.bits));
                self.apply_block_to_state(blk, cw, fees, next_resv)?;
                connected_txs.extend(blk.transactions.clone());
            }

            self.storage.set_meta("tip_hash", &bhash.to_hex())?;
            self.storage.increment_reorg_count()?;
            Ok(())
        })?;

        // Update mempool: prune newly confirmed txs, try re-adding orphaned txs
        self.mempool.prune_for_block(&connected_txs);
        for tx in disconnected_txs {
            let _ = self.submit_transaction(tx);
        }

        Ok(BlockAcceptResult {
            block_hash: bhash,
            height: block.header.height,
            is_new_tip: true,
            reorg_occurred: true,
            reorg_depth,
            cumulative_work: new_cum_work,
            orphans_connected: 0,
        })
    }

    fn apply_block_to_state(
        &self,
        block: &Block,
        cum_work: u128,
        total_fees: u64,
        next_reservoir_balance: u128,
    ) -> Result<(), ChainError> {
        let bhash = block.hash();
        let mut spent_utxos = Vec::new();
        let mut created_outpoints = Vec::new();
        let mut created_in_block: HashSet<OutPoint> = HashSet::new();

        for (tx_index, tx) in block.transactions.iter().enumerate() {
            let txid = tx.txid();
            for inp in &tx.inputs {
                if !created_in_block.contains(&inp.prevout) {
                    if let Some(u) = self.storage.get_utxo(&inp.prevout)? {
                        spent_utxos.push(u);
                    }
                }
                self.storage.delete_utxo(&inp.prevout)?;
            }
            for (vout, out) in tx.outputs.iter().enumerate() {
                let op = OutPoint {
                    txid,
                    vout: vout as u32,
                };
                self.storage.put_utxo(&UtxoEntry {
                    outpoint: op.clone(),
                    output: out.clone(),
                    height: block.header.height,
                    is_coinbase: tx.is_coinbase(),
                })?;
                created_in_block.insert(op.clone());
                created_outpoints.push(op);
            }
            self.storage.put_tx_location(&TxLocation {
                txid,
                block_hash: bhash,
                block_height: block.header.height,
                tx_index,
            })?;
        }

        self.storage.put_block(block, cum_work, total_fees, true)?;
        self.storage
            .set_block_reservoir_balance(&bhash, next_reservoir_balance)?;
        self.storage.put_undo(
            &bhash,
            &BlockUndo {
                spent_utxos,
                created_outpoints,
            },
        )?;
        Ok(())
    }

    fn disconnect_block_from_state(
        &self,
        block: &Block,
        undo: &BlockUndo,
    ) -> Result<(), ChainError> {
        let bhash = block.hash();
        let created_set: HashSet<&OutPoint> = undo.created_outpoints.iter().collect();
        for op in &undo.created_outpoints {
            self.storage.delete_utxo(op)?;
        }
        for u in &undo.spent_utxos {
            if !created_set.contains(&u.outpoint) {
                self.storage.put_utxo(u)?;
            }
        }
        for tx in &block.transactions {
            self.storage.delete_tx_location(&tx.txid())?;
        }
        self.storage.set_block_main_chain(&bhash, false)?;
        Ok(())
    }

    fn find_reorg_path(
        &self,
        old_tip: &Hash256,
        new_parent: &Hash256,
    ) -> Result<(Vec<Hash256>, Vec<Block>), ChainError> {
        let mut old_meta = self
            .storage
            .get_block_meta(old_tip)?
            .ok_or(ConsensusError::UnknownParent(*old_tip))?;
        let mut new_meta = self
            .storage
            .get_block_meta(new_parent)?
            .ok_or(ConsensusError::UnknownParent(*new_parent))?;

        let mut disconnect = Vec::new();
        let mut connect_rev = Vec::new();

        while old_meta.height > new_meta.height {
            disconnect.push(old_meta.hash);
            old_meta = self
                .storage
                .get_block_meta(&old_meta.prev_hash)?
                .ok_or(ConsensusError::UnknownParent(old_meta.prev_hash))?;
        }
        while new_meta.height > old_meta.height {
            let blk = self
                .storage
                .get_block(&new_meta.hash)?
                .ok_or(ConsensusError::UnknownParent(new_meta.hash))?;
            let prev = new_meta.prev_hash;
            connect_rev.push(blk);
            new_meta = self
                .storage
                .get_block_meta(&prev)?
                .ok_or(ConsensusError::UnknownParent(prev))?;
        }
        while old_meta.hash != new_meta.hash {
            disconnect.push(old_meta.hash);
            let blk = self
                .storage
                .get_block(&new_meta.hash)?
                .ok_or(ConsensusError::UnknownParent(new_meta.hash))?;
            let new_prev = new_meta.prev_hash;
            connect_rev.push(blk);
            old_meta = self
                .storage
                .get_block_meta(&old_meta.prev_hash)?
                .ok_or(ConsensusError::UnknownParent(old_meta.prev_hash))?;
            new_meta = self
                .storage
                .get_block_meta(&new_prev)?
                .ok_or(ConsensusError::UnknownParent(new_prev))?;
        }
        connect_rev.reverse();
        Ok((disconnect, connect_rev))
    }

    pub fn get_balance(&self, address: &str) -> Result<(u64, u64, Vec<UtxoEntry>), ChainError> {
        let tip_height = self.tip_meta()?.height;
        let utxos = self.storage.get_utxos_by_address(address)?;
        let mut spendable = 0u64;
        let mut immature = 0u64;
        for u in &utxos {
            if u.is_coinbase && tip_height + 1 < u.height + self.params.coinbase_maturity {
                immature = immature.saturating_add(u.output.amount);
            } else {
                spendable = spendable.saturating_add(u.output.amount);
            }
        }
        Ok((spendable, immature, utxos))
    }

    pub fn get_confirmations(&self, txid: &Hash256) -> Result<Option<(u64, TxLocation)>, ChainError> {
        let tip_h = self.tip_meta()?.height;
        match self.storage.get_tx_location(txid)? {
            Some(loc) => Ok(Some((tip_h.saturating_sub(loc.block_height) + 1, loc))),
            None => Ok(None),
        }
    }

    pub fn get_governance_signaling(
        &self,
        window: usize,
    ) -> Result<GovernanceSignalingReport, ChainError> {
        let tip = self.tip_meta()?;
        let mut counts: HashMap<u8, usize> = HashMap::new();
        let mut sampled = 0usize;
        let mut cur_h = tip.height;
        while sampled < window {
            if let Some(blk) = self.storage.get_main_block_by_height(cur_h)? {
                sampled += 1;
                for bit in 0..28u8 {
                    if blk.header.signals_bit(bit) {
                        *counts.entry(bit).or_insert(0) += 1;
                    }
                }
            }
            if cur_h == 0 {
                break;
            }
            cur_h -= 1;
        }
        let mut bit_counts = HashMap::new();
        for (bit, cnt) in counts {
            let pct = if sampled > 0 {
                (cnt as f64 / sampled as f64) * 100.0
            } else {
                0.0
            };
            bit_counts.insert(bit, (cnt, pct));
        }
        Ok(GovernanceSignalingReport {
            window_blocks: sampled,
            tip_height: tip.height,
            bit_counts,
        })
    }

    pub fn recommended_fee_rate(&self) -> u64 {
        self.mempool.estimate_fee_rate(MIN_FEE_RATE_ARCS_PER_BYTE)
    }
}

#[cfg(test)]
mod public_testnet_tests {
    use super::*;
    use crate::consensus::validate_block_body;
    use crate::consensus::PUBLIC_TESTNET_MAGIC;

    #[test]
    fn public_testnet_genesis_lock_is_distinct_and_rejects_mismatched_db() {
        let priv_params = ChainParams::private_testnet();
        let pub_params = ChainParams::public_testnet();
        assert_eq!(pub_params.network, Network::Testnet);
        assert_eq!(pub_params.network_magic, PUBLIC_TESTNET_MAGIC);
        assert_ne!(pub_params.network_magic, priv_params.network_magic);
        assert!(PUBLIC_MAINNET_LAUNCH_BLOCKED);

        let g_priv = build_genesis_block(&priv_params).hash();
        let g_pub = build_genesis_block(&pub_params).hash();
        assert_ne!(g_priv, g_pub);
        assert_eq!(pub_params.expected_genesis_hash, Some(g_pub));

        // Opening a private_testnet DB with public_testnet params must fail with GenesisMismatch.
        let tmp = std::env::temp_dir().join(format!(
            "mrd_genesis_lock_test_{}.sqlite",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&tmp);
        {
            let _c1 = Blockchain::open(&tmp, priv_params).expect("open private_testnet db");
        }
        let err = Blockchain::open(&tmp, pub_params)
            .err()
            .expect("must reject mismatched genesis");
        assert!(
            matches!(err, ChainError::Consensus(ConsensusError::GenesisMismatch { .. })),
            "expected GenesisMismatch, got {err:?}"
        );
        let _ = std::fs::remove_file(&tmp);
        let _ = std::fs::remove_file(tmp.with_extension("sqlite-wal"));
        let _ = std::fs::remove_file(tmp.with_extension("sqlite-shm"));
    }

    #[test]
    fn coinbase_rejects_zero_value_and_wrong_network_outputs() {
        use crate::types::{TxOutput, Witness};
        let params = ChainParams::fast_test();
        let kp = meridian_crypto::Keypair::generate();
        let good_addr = kp.address(Network::Testnet);
        let wrong_net_addr = kp.address(Network::MainnetSpec);

        let make_block = |outputs: Vec<TxOutput>| -> Block {
            let cb = Transaction {
                version: Transaction::VERSION_V1_HEX_WITNESS,
                chain_id: params.network.chain_id(),
                inputs: Vec::new(),
                outputs,
                lock_time: 0,
                witnesses: vec![Witness::Coinbase {
                    height: 1,
                    extra_nonce: 0,
                    memo: "test".into(),
                }],
            };
            let txs = vec![cb];
            let (merkle_root, witness_root) = Block::compute_roots(&txs);
            Block {
                header: BlockHeader {
                    version: BlockHeader::BASE_VERSION,
                    height: 1,
                    prev_hash: Hash256::ZERO,
                    merkle_root,
                    witness_root,
                    timestamp: params.genesis_timestamp + 2,
                    bits: params.initial_bits,
                    nonce: 0,
                    pow_algo: PowAlgorithm::Hybrid as u8,
                    aux_proof_hex: String::new(),
                },
                transactions: txs,
            }
        };

        // 1. Zero-value coinbase output must be rejected
        let blk_zero = make_block(vec![
            TxOutput { amount: 1_000, recipient: good_addr.clone() },
            TxOutput { amount: 0, recipient: good_addr.clone() },
        ]);
        let err_zero = validate_block_body(&blk_zero, &|_| None, 0, &params)
            .expect_err("zero-value coinbase output must fail");
        assert!(err_zero.to_string().contains("zero-value coinbase output"), "got {err_zero}");

        // 2. Wrong-network coinbase output (mrd1... on testnet) must be rejected
        let blk_net = make_block(vec![TxOutput {
            amount: 1_000,
            recipient: wrong_net_addr,
        }]);
        let err_net = validate_block_body(&blk_net, &|_| None, 0, &params)
            .expect_err("wrong-network coinbase output must fail");
        assert!(err_net.to_string().contains("different network"), "got {err_net}");
    }

    #[test]
    fn parallel_pass2_rejects_bad_signature_with_early_exit() {
        use crate::types::{TxInput, TxOutput};
        let params = ChainParams::fast_test();
        let kp = meridian_crypto::Keypair::generate();
        let addr = kp.address(Network::Testnet);

        // Build 6 valid UTXOs and 6 spend transactions (triggers >= 4 parallel Pass 2 path).
        let mut utxos = HashMap::new();
        let mut txs = vec![Transaction::new_coinbase(
            params.network,
            10,
            1_000,
            Some(addr.clone()),
            0,
            "cb",
        )];
        for i in 0..6u32 {
            let op = OutPoint {
                txid: meridian_crypto::hash_domain("test/utxo", &i.to_le_bytes()),
                vout: 0,
            };
            utxos.insert(
                op.clone(),
                UtxoEntry {
                    outpoint: op.clone(),
                    output: TxOutput {
                        amount: 100_000,
                        recipient: addr.clone(),
                    },
                    height: 1,
                    is_coinbase: false,
                },
            );
            let mut tx = Transaction {
                version: Transaction::VERSION_V1_HEX_WITNESS,
                chain_id: params.network.chain_id(),
                inputs: vec![TxInput { prevout: op, sequence: 0 }],
                outputs: vec![TxOutput { amount: 90_000, recipient: addr.clone() }],
                lock_time: 0,
                witnesses: Vec::new(),
            };
            tx.sign_ed25519(&[&kp]);
            // Corrupt signature on tx #2 to force Pass 2 parallel rejection + abort flag
            if i == 2 {
                if let crate::types::Witness::Ed25519 { signature_hex, .. } = &mut tx.witnesses[0] {
                    let mut b = hex::decode(signature_hex.as_str()).unwrap();
                    b[0] ^= 0xff;
                    *signature_hex = hex::encode(b);
                }
            }
            txs.push(tx);
        }
        let (merkle_root, witness_root) = Block::compute_roots(&txs);
        let blk = Block {
            header: BlockHeader {
                version: BlockHeader::BASE_VERSION,
                height: 10,
                prev_hash: Hash256::ZERO,
                merkle_root,
                witness_root,
                timestamp: params.genesis_timestamp + 20,
                bits: params.initial_bits,
                nonce: 0,
                pow_algo: PowAlgorithm::Hybrid as u8,
                aux_proof_hex: String::new(),
            },
            transactions: txs,
        };
        let err = validate_block_body(&blk, &|op| utxos.get(op).cloned(), 0, &params)
            .expect_err("corrupted signature in parallel Pass 2 must fail");
        assert!(err.to_string().contains("signature") || err.to_string().contains("Ed25519"), "got {err}");
    }
}

