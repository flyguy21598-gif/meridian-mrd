use crate::types::{Block, BlockUndo, OutPoint, TxOutput, UtxoEntry};
use meridian_crypto::{Address, Hash256};
use rusqlite::{params, Connection, OptionalExtension};
use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("corrupt data: {0}")]
    Corrupt(String),
}

#[derive(Debug, Clone)]
pub struct StoredBlockMeta {
    pub hash: Hash256,
    pub height: u64,
    pub prev_hash: Hash256,
    pub cum_work: u128,
    pub timestamp: u64,
    pub bits: u32,
    pub total_fees: u64,
    pub is_main_chain: bool,
}

#[derive(Debug, Clone)]
pub struct TxLocation {
    pub txid: Hash256,
    pub block_hash: Hash256,
    pub block_height: u64,
    pub tx_index: usize,
}

/// WAL checkpoint strategy. Measured trade-offs are in `docs/AUDIT_HARDENING_REPORT.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckpointPolicy {
    /// `COMMIT; PRAGMA wal_checkpoint(TRUNCATE)` on the writer's critical path (original behaviour).
    /// Keeps the main DB file current, so a raw single-file copy is valid between commits.
    InlineTruncate,
    /// `COMMIT; PRAGMA wal_checkpoint(PASSIVE)` inline: never blocks on readers, never truncates.
    InlinePassive,
    /// Plain COMMIT; a separate thread/connection runs PASSIVE checkpoints every `interval_ms`.
    /// Writer latency is decoupled from checkpoint I/O; main file lags the WAL by up to the interval.
    Background { interval_ms: u64 },
    /// Plain COMMIT, SQLite's autocheckpoint (1000 pages) only.
    None,
}

/// Per-transaction timing sample (nanoseconds), recorded when `enable_timing(true)`.
#[derive(Debug, Clone, Copy, Default)]
pub struct TxTiming {
    /// Time spent acquiring the write lock (`BEGIN IMMEDIATE`), i.e. writer contention.
    pub begin_wait_ns: u64,
    /// Time inside the transaction body.
    pub body_ns: u64,
    /// `COMMIT` only.
    pub commit_ns: u64,
    /// Inline checkpoint only (0 for non-inline policies).
    pub checkpoint_ns: u64,
}

/// Persistent ACID SQLite store for blocks, UTXOs, undo logs, and transaction index.
pub struct Storage {
    conn: Connection,
    path: Option<PathBuf>,
    policy: CheckpointPolicy,
    timing: RefCell<Option<Vec<TxTiming>>>,
    bg_stop: Option<Arc<AtomicBool>>,
}

impl Drop for Storage {
    fn drop(&mut self) {
        if let Some(f) = &self.bg_stop {
            f.store(true, Ordering::Relaxed);
        }
    }
}

impl Storage {
    pub fn open(path: &Path) -> Result<Self, StorageError> {
        Self::open_with_policy(path, CheckpointPolicy::InlineTruncate)
    }

    pub fn open_with_policy(path: &Path, policy: CheckpointPolicy) -> Result<Self, StorageError> {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let conn = Connection::open(path)?;
        conn.busy_timeout(Duration::from_millis(5000))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        if !matches!(policy, CheckpointPolicy::None) {
            // We drive checkpoints ourselves (inline or background).
            conn.pragma_update(None, "wal_autocheckpoint", 0)?;
        }
        let mut store = Self {
            conn,
            path: Some(path.to_path_buf()),
            policy,
            timing: RefCell::new(None),
            bg_stop: None,
        };
        store.init_schema()?;
        if let CheckpointPolicy::Background { interval_ms } = policy {
            let stop = Arc::new(AtomicBool::new(false));
            let flag = stop.clone();
            let p = path.to_path_buf();
            std::thread::spawn(move || {
                let Ok(c) = Connection::open(&p) else { return };
                let _ = c.busy_timeout(Duration::from_millis(5000));
                while !flag.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(interval_ms));
                    let _ = c.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
                }
            });
            store.bg_stop = Some(stop);
        }
        Ok(store)
    }

    pub fn checkpoint_policy(&self) -> CheckpointPolicy {
        self.policy
    }

    /// Start/stop collecting per-transaction timing samples.
    pub fn enable_timing(&self, on: bool) {
        *self.timing.borrow_mut() = if on { Some(Vec::new()) } else { None };
    }

    pub fn take_timings(&self) -> Vec<TxTiming> {
        self.timing.borrow_mut().as_mut().map(std::mem::take).unwrap_or_default()
    }

    /// Consistent online snapshot: `VACUUM INTO` a temp file in the destination directory, then an
    /// atomic rename. The result is a single self-contained SQLite file reflecting exactly one
    /// committed state, independent of WAL checkpoint position. Never overwrites a non-backup path.
    pub fn backup_to(&self, dest: &Path) -> Result<(), StorageError> {
        if dest.exists() {
            return Err(StorageError::Corrupt(format!(
                "refusing to overwrite existing path: {}",
                dest.display()
            )));
        }
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent).map_err(|e| StorageError::Corrupt(e.to_string()))?;
        }
        let pid = std::process::id();
        let tmp = dest.with_extension(format!("{pid}.sqlite.partial"));
        let _ = std::fs::remove_file(&tmp);
        let tmp_s = tmp.to_string_lossy().replace('\'', "''");
        self.conn.execute_batch(&format!("VACUUM INTO '{tmp_s}'"))?;
        // Atomic non-overwriting publish: hard_link fails with AlreadyExists if dest appeared concurrently.
        if let Err(e) = std::fs::hard_link(&tmp, dest) {
            let _ = std::fs::remove_file(&tmp);
            return Err(StorageError::Corrupt(format!(
                "refusing to overwrite destination {}: {e}",
                dest.display()
            )));
        }
        let _ = std::fs::remove_file(&tmp);
        Ok(())
    }

    /// Path of the database file (None for in-memory).
    pub fn db_path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Every UTXO as `(txid, vout, amount, address, height, is_coinbase)`, ordered deterministically.
    pub fn all_utxos(&self) -> Result<Vec<(String, u32, u64, String, u64, bool)>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT txid, vout, amount, address, height, is_coinbase FROM utxos ORDER BY txid, vout",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)? as u32,
                r.get::<_, i64>(2)? as u64,
                r.get::<_, String>(3)?,
                r.get::<_, i64>(4)? as u64,
                r.get::<_, i64>(5)? != 0,
            ))
        })?;
        let mut v = Vec::new();
        for r in rows {
            v.push(r?);
        }
        Ok(v)
    }

    pub fn open_in_memory() -> Result<Self, StorageError> {
        let conn = Connection::open_in_memory()?;
        let store = Self {
            conn,
            path: None,
            policy: CheckpointPolicy::None,
            timing: RefCell::new(None),
            bg_stop: None,
        };
        store.init_schema()?;
        Ok(store)
    }

    fn init_schema(&self) -> Result<(), StorageError> {
        self.conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS blocks (
                hash TEXT PRIMARY KEY,
                height INTEGER NOT NULL,
                prev_hash TEXT NOT NULL,
                cum_work TEXT NOT NULL,
                timestamp INTEGER NOT NULL,
                bits INTEGER NOT NULL,
                total_fees INTEGER NOT NULL,
                is_main_chain INTEGER NOT NULL,
                block_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_blocks_height ON blocks(height);
            CREATE INDEX IF NOT EXISTS idx_blocks_main_height ON blocks(is_main_chain, height);

            CREATE TABLE IF NOT EXISTS utxos (
                txid TEXT NOT NULL,
                vout INTEGER NOT NULL,
                amount INTEGER NOT NULL,
                address TEXT NOT NULL,
                height INTEGER NOT NULL,
                is_coinbase INTEGER NOT NULL,
                PRIMARY KEY (txid, vout)
            );
            CREATE INDEX IF NOT EXISTS idx_utxos_addr ON utxos(address);

            CREATE TABLE IF NOT EXISTS undo_logs (
                block_hash TEXT PRIMARY KEY,
                undo_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS tx_index (
                txid TEXT PRIMARY KEY,
                block_hash TEXT NOT NULL,
                block_height INTEGER NOT NULL,
                tx_index INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            ",
        )?;
        Ok(())
    }

    pub fn get_meta(&self, key: &str) -> Result<Option<String>, StorageError> {
        Ok(self
            .conn
            .query_row("SELECT value FROM meta WHERE key = ?1", params![key], |r| {
                r.get(0)
            })
            .optional()?)
    }

    pub fn set_meta(&self, key: &str, value: &str) -> Result<(), StorageError> {
        self.conn.execute(
            "INSERT INTO meta(key, value) VALUES(?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn get_tip_hash(&self) -> Result<Option<Hash256>, StorageError> {
        match self.get_meta("tip_hash")? {
            Some(s) => Hash256::from_hex(&s)
                .map(Some)
                .map_err(|e| StorageError::Corrupt(e.to_string())),
            None => Ok(None),
        }
    }

    pub fn get_block_reservoir_balance(&self, hash: &Hash256) -> Result<u128, StorageError> {
        let key = format!("resv_bal_{}", hash.to_hex());
        match self.get_meta(&key)? {
            Some(s) => s
                .parse::<u128>()
                .map_err(|e| StorageError::Corrupt(format!("invalid reservoir balance: {e}"))),
            None => Ok(0),
        }
    }

    pub fn set_block_reservoir_balance(
        &self,
        hash: &Hash256,
        balance_arcs: u128,
    ) -> Result<(), StorageError> {
        let key = format!("resv_bal_{}", hash.to_hex());
        self.set_meta(&key, &balance_arcs.to_string())
    }

    pub fn current_reservoir_balance(&self) -> Result<u128, StorageError> {
        match self.get_tip_hash()? {
            Some(tip) => self.get_block_reservoir_balance(&tip),
            None => Ok(0),
        }
    }

    pub fn get_reorg_count(&self) -> Result<u64, StorageError> {
        Ok(self
            .get_meta("reorg_count")?
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0))
    }

    pub fn increment_reorg_count(&self) -> Result<(), StorageError> {
        let cur = self.get_reorg_count()?;
        self.set_meta("reorg_count", &(cur + 1).to_string())
    }

    pub fn put_block(
        &self,
        block: &Block,
        cum_work: u128,
        total_fees: u64,
        is_main_chain: bool,
    ) -> Result<(), StorageError> {
        let hash = block.hash().to_hex();
        let prev = block.header.prev_hash.to_hex();
        let json = serde_json::to_string(block)?;
        self.conn.execute(
            "INSERT OR REPLACE INTO blocks
             (hash, height, prev_hash, cum_work, timestamp, bits, total_fees, is_main_chain, block_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                hash,
                block.header.height as i64,
                prev,
                cum_work.to_string(),
                block.header.timestamp as i64,
                block.header.bits as i64,
                total_fees as i64,
                if is_main_chain { 1i64 } else { 0i64 },
                json
            ],
        )?;
        Ok(())
    }

    pub fn set_block_main_chain(
        &self,
        hash: &Hash256,
        is_main: bool,
    ) -> Result<(), StorageError> {
        self.conn.execute(
            "UPDATE blocks SET is_main_chain = ?1 WHERE hash = ?2",
            params![if is_main { 1i64 } else { 0i64 }, hash.to_hex()],
        )?;
        Ok(())
    }

    pub fn get_block(&self, hash: &Hash256) -> Result<Option<Block>, StorageError> {
        let opt: Option<String> = self
            .conn
            .query_row(
                "SELECT block_json FROM blocks WHERE hash = ?1",
                params![hash.to_hex()],
                |r| r.get(0),
            )
            .optional()?;
        match opt {
            Some(s) => Ok(Some(serde_json::from_str(&s)?)),
            None => Ok(None),
        }
    }

    pub fn get_block_meta(&self, hash: &Hash256) -> Result<Option<StoredBlockMeta>, StorageError> {
        let row = self
            .conn
            .query_row(
                "SELECT hash, height, prev_hash, cum_work, timestamp, bits, total_fees, is_main_chain
                 FROM blocks WHERE hash = ?1",
                params![hash.to_hex()],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, i64>(5)?,
                        r.get::<_, i64>(6)?,
                        r.get::<_, i64>(7)?,
                    ))
                },
            )
            .optional()?;
        match row {
            Some((h, height, prev, cw, ts, bits, fees, main)) => Ok(Some(StoredBlockMeta {
                hash: Hash256::from_hex(&h).map_err(|e| StorageError::Corrupt(e.to_string()))?,
                height: height as u64,
                prev_hash: Hash256::from_hex(&prev)
                    .map_err(|e| StorageError::Corrupt(e.to_string()))?,
                cum_work: cw
                    .parse::<u128>()
                    .map_err(|e| StorageError::Corrupt(e.to_string()))?,
                timestamp: ts as u64,
                bits: bits as u32,
                total_fees: fees as u64,
                is_main_chain: main != 0,
            })),
            None => Ok(None),
        }
    }

    pub fn get_main_block_by_height(&self, height: u64) -> Result<Option<Block>, StorageError> {
        let opt: Option<String> = self
            .conn
            .query_row(
                "SELECT block_json FROM blocks WHERE is_main_chain = 1 AND height = ?1",
                params![height as i64],
                |r| r.get(0),
            )
            .optional()?;
        match opt {
            Some(s) => Ok(Some(serde_json::from_str(&s)?)),
            None => Ok(None),
        }
    }

    pub fn get_main_hash_by_height(&self, height: u64) -> Result<Option<Hash256>, StorageError> {
        let opt: Option<String> = self
            .conn
            .query_row(
                "SELECT hash FROM blocks WHERE is_main_chain = 1 AND height = ?1",
                params![height as i64],
                |r| r.get(0),
            )
            .optional()?;
        match opt {
            Some(s) => Ok(Some(
                Hash256::from_hex(&s).map_err(|e| StorageError::Corrupt(e.to_string()))?,
            )),
            None => Ok(None),
        }
    }

    pub fn get_utxo(&self, op: &OutPoint) -> Result<Option<UtxoEntry>, StorageError> {
        let row = self
            .conn
            .query_row(
                "SELECT amount, address, height, is_coinbase FROM utxos WHERE txid = ?1 AND vout = ?2",
                params![op.txid.to_hex(), op.vout as i64],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, i64>(3)?,
                    ))
                },
            )
            .optional()?;
        match row {
            Some((amount, addr_str, height, is_cb)) => {
                let recipient = Address::decode(&addr_str)
                    .map_err(|e| StorageError::Corrupt(e.to_string()))?;
                Ok(Some(UtxoEntry {
                    outpoint: op.clone(),
                    output: TxOutput {
                        amount: amount as u64,
                        recipient,
                    },
                    height: height as u64,
                    is_coinbase: is_cb != 0,
                }))
            }
            None => Ok(None),
        }
    }

    pub fn get_utxos_by_address(&self, address: &str) -> Result<Vec<UtxoEntry>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT txid, vout, amount, address, height, is_coinbase FROM utxos WHERE address = ?1 ORDER BY height ASC",
        )?;
        let rows = stmt.query_map(params![address], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, i64>(5)?,
            ))
        })?;
        let mut out = Vec::new();
        for item in rows {
            let (txid_s, vout, amount, addr_s, height, is_cb) = item?;
            out.push(UtxoEntry {
                outpoint: OutPoint {
                    txid: Hash256::from_hex(&txid_s)
                        .map_err(|e| StorageError::Corrupt(e.to_string()))?,
                    vout: vout as u32,
                },
                output: TxOutput {
                    amount: amount as u64,
                    recipient: Address::decode(&addr_s)
                        .map_err(|e| StorageError::Corrupt(e.to_string()))?,
                },
                height: height as u64,
                is_coinbase: is_cb != 0,
            });
        }
        Ok(out)
    }

    pub fn total_utxo_supply(&self) -> Result<(u64, usize), StorageError> {
        let (sum, cnt): (Option<i64>, i64) = self
            .conn
            .query_row("SELECT SUM(amount), COUNT(*) FROM utxos", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?;
        Ok((sum.unwrap_or(0) as u64, cnt as usize))
    }

    pub fn put_utxo(&self, entry: &UtxoEntry) -> Result<(), StorageError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO utxos (txid, vout, amount, address, height, is_coinbase)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                entry.outpoint.txid.to_hex(),
                entry.outpoint.vout as i64,
                entry.output.amount as i64,
                entry.output.recipient.encode(),
                entry.height as i64,
                if entry.is_coinbase { 1i64 } else { 0i64 },
            ],
        )?;
        Ok(())
    }

    pub fn delete_utxo(&self, op: &OutPoint) -> Result<(), StorageError> {
        self.conn.execute(
            "DELETE FROM utxos WHERE txid = ?1 AND vout = ?2",
            params![op.txid.to_hex(), op.vout as i64],
        )?;
        Ok(())
    }

    pub fn put_undo(&self, block_hash: &Hash256, undo: &BlockUndo) -> Result<(), StorageError> {
        let json = serde_json::to_string(undo)?;
        self.conn.execute(
            "INSERT OR REPLACE INTO undo_logs (block_hash, undo_json) VALUES (?1, ?2)",
            params![block_hash.to_hex(), json],
        )?;
        Ok(())
    }

    pub fn get_undo(&self, block_hash: &Hash256) -> Result<Option<BlockUndo>, StorageError> {
        let opt: Option<String> = self
            .conn
            .query_row(
                "SELECT undo_json FROM undo_logs WHERE block_hash = ?1",
                params![block_hash.to_hex()],
                |r| r.get(0),
            )
            .optional()?;
        match opt {
            Some(s) => Ok(Some(serde_json::from_str(&s)?)),
            None => Ok(None),
        }
    }

    pub fn put_tx_location(&self, loc: &TxLocation) -> Result<(), StorageError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO tx_index (txid, block_hash, block_height, tx_index)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                loc.txid.to_hex(),
                loc.block_hash.to_hex(),
                loc.block_height as i64,
                loc.tx_index as i64
            ],
        )?;
        Ok(())
    }

    pub fn delete_tx_location(&self, txid: &Hash256) -> Result<(), StorageError> {
        self.conn.execute(
            "DELETE FROM tx_index WHERE txid = ?1",
            params![txid.to_hex()],
        )?;
        Ok(())
    }

    pub fn get_tx_location(&self, txid: &Hash256) -> Result<Option<TxLocation>, StorageError> {
        let row = self
            .conn
            .query_row(
                "SELECT block_hash, block_height, tx_index FROM tx_index WHERE txid = ?1",
                params![txid.to_hex()],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                },
            )
            .optional()?;
        match row {
            Some((bh, h, idx)) => Ok(Some(TxLocation {
                txid: *txid,
                block_hash: Hash256::from_hex(&bh)
                    .map_err(|e| StorageError::Corrupt(e.to_string()))?,
                block_height: h as u64,
                tx_index: idx as usize,
            })),
            None => Ok(None),
        }
    }

    pub fn total_stored_blocks(&self) -> Result<usize, StorageError> {
        let cnt: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM blocks", [], |r| r.get(0))?;
        Ok(cnt as usize)
    }

    /// Execute a closure inside one atomic SQLite write transaction (block connect / reorg).
    pub fn with_transaction<F, T, E>(&self, f: F) -> Result<T, E>
    where
        F: FnOnce() -> Result<T, E>,
        E: From<StorageError>,
    {
        let t0 = Instant::now();
        self.conn
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(StorageError::from)?;
        let t1 = Instant::now();
        match f() {
            Ok(v) => {
                let t2 = Instant::now();
                self.conn.execute_batch("COMMIT").map_err(StorageError::from)?;
                let t3 = Instant::now();
                // Post-commit checkpoint is best-effort: COMMIT has already succeeded durably
                // under synchronous=FULL, so a busy concurrent reader MUST NOT cause the caller
                // to treat a committed block as failed and diverge in-memory state from SQLite.
                match self.policy {
                    CheckpointPolicy::InlineTruncate => {
                        let _ = self.conn.query_row(
                            "PRAGMA wal_checkpoint(TRUNCATE)",
                            [],
                            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?)),
                        );
                    }
                    CheckpointPolicy::InlinePassive => {
                        let _ = self.conn.query_row(
                            "PRAGMA wal_checkpoint(PASSIVE)",
                            [],
                            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?)),
                        );
                    }
                    _ => {}
                }
                let t4 = Instant::now();
                if let Some(log) = self.timing.borrow_mut().as_mut() {
                    log.push(TxTiming {
                        begin_wait_ns: (t1 - t0).as_nanos() as u64,
                        body_ns: (t2 - t1).as_nanos() as u64,
                        commit_ns: (t3 - t2).as_nanos() as u64,
                        checkpoint_ns: (t4 - t3).as_nanos() as u64,
                    });
                }
                Ok(v)
            }
            Err(e) => {
                let _ = self.conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }
}
