use crate::types::{Block, BlockHeader, OutPoint, Transaction, UtxoEntry, Witness};
use meridian_crypto::{
    verify_ed25519_strict, verify_hybrid_pq, Address, AddressVersion, Hash256, HybridPqSignature,
    Network, VaultSpendAuth,
};
use meridian_monetary::{consensus_block_subsidy, MIN_FEE_RATE_ARCS_PER_BYTE};
use meridian_pow::{
    compute_next_bits_lwma, verify_pow, EpochDag, PowAlgorithm, PowConfig, MAX_TARGET_BITS,
    TESTNET_INITIAL_BITS,
};
use std::collections::{HashMap, HashSet};
use thiserror::Error;

/// Safety interlock: public mainnet monetary launch is explicitly disabled in software
/// until external cryptographic, economic, and legal reviews have been completed.
pub const PUBLIC_MAINNET_LAUNCH_BLOCKED: bool = true;

#[derive(Debug, Error, Clone)]
pub enum ConsensusError {
    #[error("public mainnet launch is blocked pending independent review")]
    MainnetLaunchBlocked,
    #[error("invalid block height: expected {expected}, got {got}")]
    InvalidHeight { expected: u64, got: u64 },
    #[error("unknown parent block: {0}")]
    UnknownParent(Hash256),
    #[error("unsupported or disallowed PoW algorithm: {0}")]
    DisallowedPowAlgo(u8),
    #[error("invalid auxiliary PoW proof hex")]
    InvalidAuxProof,
    #[error("PoW verification failed: {0}")]
    InvalidPow(String),
    #[error("invalid difficulty bits: expected 0x{expected:08x}, got 0x{got:08x}")]
    InvalidDifficulty { expected: u32, got: u32 },
    #[error("timestamp {ts} is not greater than median-time-past {mtp}")]
    TimestampTooOld { ts: u64, mtp: u64 },
    #[error("timestamp {ts} exceeds maximum allowed future drift (limit {max_ts})")]
    TimestampTooFarInFuture { ts: u64, max_ts: u64 },
    #[error("block contains no transactions")]
    EmptyBlock,
    #[error("block exceeds maximum transaction count ({0})")]
    TooManyTransactions(usize),
    #[error("block exceeds maximum size in bytes ({0})")]
    BlockTooLarge(usize),
    #[error("merkle root mismatch")]
    MerkleRootMismatch,
    #[error("witness root mismatch")]
    WitnessRootMismatch,
    #[error("first transaction must be a valid coinbase")]
    MissingCoinbase,
    #[error("unexpected extra coinbase transaction at index {0}")]
    ExtraCoinbase(usize),
    #[error("coinbase height mismatch: expected {expected}, got {got}")]
    CoinbaseHeightMismatch { expected: u64, got: u64 },
    #[error("coinbase output {actual} exceeds allowed subsidy+fees {max_allowed}")]
    CoinbaseInflation { actual: u64, max_allowed: u64 },
    #[error("transaction error: {0}")]
    TxError(String),
    #[error("incompatible protocol version: 0x{0:08x}")]
    IncompatibleProtocolVersion(u32),
    #[error("header sanity check failed: {0}")]
    HeaderSanity(String),
    #[error("orphan block rejected by pool policy: {0}")]
    OrphanRejected(String),
    #[error("genesis block hash mismatch: expected {expected}, got {got}")]
    GenesisMismatch { expected: Hash256, got: Hash256 },
}

/// P2P wire magic for the Meridian public testnet (`"PTMR"`), distinct from private testnet (`0x544D5244`).
pub const PUBLIC_TESTNET_MAGIC: u32 = 0x5054_4D52;
/// Fixed genesis timestamp for the Meridian public testnet (`2026-12-30T00:00:00Z`).
pub const PUBLIC_TESTNET_GENESIS_TIMESTAMP: u64 = 1_798_588_800;
/// Pinned zero-premine genesis block hash for the Meridian public testnet (`--public-testnet`).
pub const PUBLIC_TESTNET_GENESIS_HASH_HEX: &str =
    "00430ecdd4956133578fe3f59e783dd8bcc97dc8448a5da0ba2848784691797f";

#[derive(Debug, Clone)]
pub struct ChainParams {
    pub network: Network,
    /// 4-byte P2P wire magic used to isolate distinct testnets on the network layer.
    pub network_magic: u32,
    pub target_block_time_secs: u64,
    pub lwma_window: usize,
    pub fee_window_blocks: usize,
    pub coinbase_maturity: u64,
    pub initial_bits: u32,
    pub max_bits: u32,
    pub max_block_txs: usize,
    pub max_block_bytes: usize,
    pub max_tx_bytes: usize,
    pub max_future_drift_secs: u64,
    pub epoch_length: u64,
    pub allowed_pow_algos: Vec<PowAlgorithm>,
    pub pow_config: PowConfig,
    pub genesis_timestamp: u64,
    /// Optional pinned genesis hash verified on DB creation and reopen.
    pub expected_genesis_hash: Option<Hash256>,
    /// Maximum number of unknown-parent blocks buffered (bounded orphan pool).
    pub max_orphan_blocks: usize,
    /// Maximum total encoded bytes buffered in the orphan pool.
    pub max_orphan_bytes: usize,
    /// Orphans whose height exceeds `tip + this` are refused outright.
    pub orphan_max_height_ahead: u64,
    /// Maximum orphans retained per announcing peer.
    pub max_orphans_per_peer: usize,
    /// Number of epoch DAGs kept in the LRU cache (each is `pow_config.dag_size_kib`).
    pub dag_cache_epochs: usize,
    /// Upper bound on the auxiliary PoW proof (hex chars) accepted in a header.
    pub max_aux_proof_hex_len: usize,
    /// Height at which MIP-0001 (`tx.version == 2` binary witness encoding) activates.
    pub mip0001_activation_height: u64,
    /// Height at which MIP-0005 (protocol fee-smoothing reservoir) activates.
    /// Defaults to `u64::MAX` (dormant) on all standard presets (`public_testnet`, `private_testnet`, `fast_test`).
    pub mip0005_activation_height: u64,
    /// Reference MIP-0005 fee-smoothing reservoir configuration (used only at/above `mip0005_activation_height`).
    pub mip0005_config: meridian_monetary::reservoir::ReservoirConfig,
}

impl ChainParams {
    /// Deterministic private testnet parameters suitable for local multi-node networks and CI.
    pub fn private_testnet() -> Self {
        Self {
            network: Network::Testnet,
            network_magic: Network::Testnet.chain_id(),
            target_block_time_secs: 6,
            lwma_window: 30,
            fee_window_blocks: 30,
            coinbase_maturity: 2,
            initial_bits: TESTNET_INITIAL_BITS,
            max_bits: MAX_TARGET_BITS,
            max_block_txs: 2048,
            max_block_bytes: 2_000_000,
            max_tx_bytes: 100_000,
            max_future_drift_secs: 120,
            epoch_length: 2048,
            allowed_pow_algos: vec![PowAlgorithm::Hybrid],
            pow_config: PowConfig::testnet_default(),
            genesis_timestamp: 1_767_225_600, // 2026-01-01T00:00:00Z
            expected_genesis_hash: None,
            max_orphan_blocks: 64,
            max_orphan_bytes: 8_000_000,
            orphan_max_height_ahead: 288,
            max_orphans_per_peer: 16,
            dag_cache_epochs: 2,
            max_aux_proof_hex_len: 2048,
            mip0001_activation_height: 0,
            mip0005_activation_height: u64::MAX,
            mip0005_config: meridian_monetary::reservoir::ReservoirConfig::default(),
        }
    }

    /// Public WAN testnet preset with isolated wire magic (`0x50544D52`), 30-second target
    /// block interval, 60-block LWMA window, 10-block coinbase maturity, and a distinct
    /// deterministic zero-premine genesis timestamp (`2026-12-30T00:00:00Z`).
    /// Note: `PUBLIC_MAINNET_LAUNCH_BLOCKED` remains `true`; this is strictly a non-monetary testnet.
    pub fn public_testnet() -> Self {
        let mut p = Self::private_testnet();
        p.network_magic = PUBLIC_TESTNET_MAGIC;
        p.target_block_time_secs = 30;
        p.lwma_window = 60;
        p.fee_window_blocks = 60;
        p.coinbase_maturity = 10;
        p.genesis_timestamp = PUBLIC_TESTNET_GENESIS_TIMESTAMP;
        p.expected_genesis_hash = Some(
            Hash256::from_hex(PUBLIC_TESTNET_GENESIS_HASH_HEX)
                .expect("pinned public testnet genesis hash"),
        );
        p
    }

    /// Fast testnet parameters with easier PoW target for instant automated tests.
    pub fn fast_test() -> Self {
        let mut p = Self::private_testnet();
        p.initial_bits = MAX_TARGET_BITS; // ~16 attempts average
        p.target_block_time_secs = 2;
        p.pow_config.dag_size_kib = 512;
        p
    }
}

/// Build the deterministic zero-premine Meridian genesis block for `params`.
pub fn build_genesis_block(params: &ChainParams) -> Block {
    let mut coinbase = Transaction::new_coinbase(
        params.network,
        0,
        0, // Zero premine!
        None,
        0,
        "Meridian Genesis 2026 — Autonomous Global Monetary Network (Zero Premine, Open Verification)",
    );
    coinbase.chain_id = params.network_magic;
    let txs = vec![coinbase];
    let (merkle_root, witness_root) = Block::compute_roots(&txs);
    let header = BlockHeader {
        version: BlockHeader::BASE_VERSION,
        height: 0,
        prev_hash: Hash256::ZERO,
        merkle_root,
        witness_root,
        timestamp: params.genesis_timestamp,
        bits: params.initial_bits,
        nonce: 0,
        pow_algo: PowAlgorithm::Hybrid as u8,
        aux_proof_hex: String::new(),
    };
    Block {
        header,
        transactions: txs,
    }
}

/// Compute Median-Time-Past (MTP) of up to the last 11 ancestor timestamps.
pub fn compute_mtp(ancestor_timestamps: &[u64]) -> u64 {
    if ancestor_timestamps.is_empty() {
        return 0;
    }
    let start = ancestor_timestamps.len().saturating_sub(11);
    let mut slice: Vec<u64> = ancestor_timestamps[start..].to_vec();
    slice.sort_unstable();
    slice[slice.len() / 2]
}

/// Stateless structural validation of a non-coinbase transaction.
pub fn validate_tx_structure(tx: &Transaction, params: &ChainParams) -> Result<(), ConsensusError> {
    if tx.version != Transaction::VERSION_V1_HEX_WITNESS && tx.version != Transaction::VERSION_V2_BINARY_WITNESS {
        return Err(ConsensusError::TxError(format!(
            "unsupported tx version {}",
            tx.version
        )));
    }
    if tx.chain_id != params.network_magic {
        return Err(ConsensusError::TxError(format!(
            "wrong chain_id: expected 0x{:08x}, got 0x{:08x} (replay rejected)",
            params.network_magic,
            tx.chain_id
        )));
    }
    let size = tx.encoded_size();
    if size > params.max_tx_bytes {
        return Err(ConsensusError::TxError(format!(
            "transaction size {size} exceeds max {}",
            params.max_tx_bytes
        )));
    }
    if tx.inputs.is_empty() {
        return Err(ConsensusError::TxError(
            "non-coinbase transaction must have at least one input".into(),
        ));
    }
    if tx.outputs.is_empty() {
        return Err(ConsensusError::TxError(
            "transaction must have at least one output".into(),
        ));
    }
    if tx.inputs.len() != tx.witnesses.len() {
        return Err(ConsensusError::TxError(
            "witness count must match input count".into(),
        ));
    }
    let mut seen_inputs = HashSet::with_capacity(tx.inputs.len());
    for inp in &tx.inputs {
        if !seen_inputs.insert(inp.prevout.clone()) {
            return Err(ConsensusError::TxError(
                "duplicate input outpoint within same transaction".into(),
            ));
        }
    }
    let mut total_out: u64 = 0;
    for out in &tx.outputs {
        if out.amount == 0 {
            return Err(ConsensusError::TxError("zero-value output forbidden".into()));
        }
        if out.recipient.network != params.network {
            return Err(ConsensusError::TxError(
                "output address belongs to different network".into(),
            ));
        }
        total_out = total_out
            .checked_add(out.amount)
            .ok_or_else(|| ConsensusError::TxError("output sum integer overflow".into()))?;
    }
    Ok(())
}

/// Validate a non-coinbase transaction against a UTXO lookup map and current block height.
/// Returns the verified transaction fee in arcs.
pub fn validate_tx_stateful(
    tx: &Transaction,
    utxo_lookup: &dyn Fn(&OutPoint) -> Option<UtxoEntry>,
    spend_height: u64,
    params: &ChainParams,
    enforce_min_fee_rate: bool,
) -> Result<u64, ConsensusError> {
    validate_tx_structure(tx, params)?;
    if tx.version == Transaction::VERSION_V2_BINARY_WITNESS && spend_height < params.mip0001_activation_height {
        return Err(ConsensusError::TxError(format!(
            "MIP-0001 tx version 2 not active until height {} (current {})",
            params.mip0001_activation_height, spend_height
        )));
    }
    if tx.lock_time > spend_height {
        return Err(ConsensusError::TxError(format!(
            "transaction lock_time {} not yet reached at height {}",
            tx.lock_time, spend_height
        )));
    }

    let mut total_in: u64 = 0;
    for (idx, inp) in tx.inputs.iter().enumerate() {
        let utxo = utxo_lookup(&inp.prevout).ok_or_else(|| {
            ConsensusError::TxError(format!(
                "missing or already-spent input {}:{}",
                inp.prevout.txid, inp.prevout.vout
            ))
        })?;
        if utxo.is_coinbase && spend_height < utxo.height + params.coinbase_maturity {
            return Err(ConsensusError::TxError(format!(
                "immature coinbase output at height {} (requires {} confirmations)",
                utxo.height, params.coinbase_maturity
            )));
        }
        verify_input_witness(tx, idx, spend_height, &utxo.output.recipient, &tx.witnesses[idx])?;
        total_in = total_in
            .checked_add(utxo.output.amount)
            .ok_or_else(|| ConsensusError::TxError("input sum overflow".into()))?;
    }

    let total_out: u64 = tx
        .outputs
        .iter()
        .try_fold(0u64, |acc, o| acc.checked_add(o.amount))
        .ok_or_else(|| ConsensusError::TxError("output sum overflow".into()))?;

    if total_in < total_out {
        return Err(ConsensusError::TxError(format!(
            "insufficient input value: inputs={total_in} < outputs={total_out}"
        )));
    }
    let fee = total_in - total_out;
    if enforce_min_fee_rate {
        let min_fee = (tx.encoded_size() as u64).saturating_mul(MIN_FEE_RATE_ARCS_PER_BYTE);
        if fee < min_fee {
            return Err(ConsensusError::TxError(format!(
                "fee {fee} arcs below minimum relay fee {min_fee} arcs"
            )));
        }
    }
    Ok(fee)
}

fn verify_input_witness(
    tx: &Transaction,
    input_idx: usize,
    spend_height: u64,
    expected_addr: &Address,
    witness: &Witness,
) -> Result<(), ConsensusError> {
    let sighash = tx.sighash(input_idx);
    match (expected_addr.version, witness) {
        (
            AddressVersion::V0Ed25519,
            Witness::Ed25519 {
                pubkey_hex,
                signature_hex,
            },
        ) => {
            let pk_bytes = hex::decode(pubkey_hex)
                .map_err(|_| ConsensusError::TxError("invalid ed25519 pubkey hex".into()))?;
            let sig_bytes = hex::decode(signature_hex)
                .map_err(|_| ConsensusError::TxError("invalid ed25519 sig hex".into()))?;
            let pk: [u8; 32] = pk_bytes
                .try_into()
                .map_err(|_| ConsensusError::TxError("ed25519 pubkey must be 32 bytes".into()))?;
            let sig: [u8; 64] = sig_bytes
                .try_into()
                .map_err(|_| ConsensusError::TxError("ed25519 sig must be 64 bytes".into()))?;
            let derived = Address::from_ed25519_pubkey(expected_addr.network, &pk);
            if &derived != expected_addr {
                return Err(ConsensusError::TxError(
                    "public key does not match UTXO recipient address".into(),
                ));
            }
            verify_ed25519_strict(&pk, sighash.as_bytes(), &sig)
                .map_err(|e| ConsensusError::TxError(format!("ed25519 verify failed: {e}")))?;
            Ok(())
        }
        (
            AddressVersion::V1HybridPq,
            Witness::HybridPq {
                ed25519_pk_hex,
                mldsa65_pk_hex,
                ed25519_sig_hex,
                mldsa65_sig_hex,
            },
        ) => {
            let ed_pk_vec = hex::decode(ed25519_pk_hex)
                .map_err(|_| ConsensusError::TxError("invalid hybrid ed25519 pk".into()))?;
            let ed_pk: [u8; 32] = ed_pk_vec
                .try_into()
                .map_err(|_| ConsensusError::TxError("ed25519 pk must be 32 bytes".into()))?;
            let pq_pk = hex::decode(mldsa65_pk_hex)
                .map_err(|_| ConsensusError::TxError("invalid mldsa65 pk".into()))?;
            let ed_sig = hex::decode(ed25519_sig_hex)
                .map_err(|_| ConsensusError::TxError("invalid ed25519 sig".into()))?;
            let pq_sig = hex::decode(mldsa65_sig_hex)
                .map_err(|_| ConsensusError::TxError("invalid mldsa65 sig".into()))?;

            let derived = Address::from_hybrid_pq_pubkeys(expected_addr.network, &ed_pk, &pq_pk);
            if &derived != expected_addr {
                return Err(ConsensusError::TxError(
                    "hybrid PQ public key does not match UTXO recipient address".into(),
                ));
            }
            let hsig = HybridPqSignature {
                ed25519_sig: ed_sig,
                mldsa65_sig: pq_sig,
            };
            verify_hybrid_pq(&ed_pk, &pq_pk, sighash.as_bytes(), &hsig)
                .map_err(|e| ConsensusError::TxError(format!("hybrid PQ verify failed: {e}")))?;
            Ok(())
        }
        (
            AddressVersion::V2DynastyVault,
            Witness::DynastyVault {
                policy,
                primary_sig_hex,
                heir_sigs,
            },
        ) => {
            let derived = Address::from_dynasty_vault_policy(expected_addr.network, policy);
            if &derived != expected_addr {
                return Err(ConsensusError::TxError(
                    "dynasty vault policy does not match UTXO recipient address".into(),
                ));
            }
            let auth = match primary_sig_hex {
                Some(sig_hex) => {
                    if !heir_sigs.is_empty() {
                        return Err(ConsensusError::TxError(
                            "dynasty vault witness cannot mix primary and heir signatures".into(),
                        ));
                    }
                    let sig_bytes = hex::decode(sig_hex)
                        .map_err(|_| ConsensusError::TxError("invalid vault primary sig hex".into()))?;
                    let sig: [u8; 64] = sig_bytes
                        .try_into()
                        .map_err(|_| ConsensusError::TxError("vault primary sig must be 64 bytes".into()))?;
                    VaultSpendAuth::Primary { signature: sig }
                }
                None => {
                    let mut parsed = Vec::with_capacity(heir_sigs.len());
                    for (idx, sig_hex) in heir_sigs {
                        let sig_bytes = hex::decode(sig_hex)
                            .map_err(|_| ConsensusError::TxError("invalid vault heir sig hex".into()))?;
                        let sig: [u8; 64] = sig_bytes
                            .try_into()
                            .map_err(|_| ConsensusError::TxError("vault heir sig must be 64 bytes".into()))?;
                        parsed.push((*idx, sig));
                    }
                    VaultSpendAuth::HeirThreshold { signers: parsed }
                }
            };
            policy
                .verify_spend(spend_height, &sighash, &auth)
                .map_err(|e| ConsensusError::TxError(format!("dynasty vault verify failed: {e}")))?;
            Ok(())
        }
        _ => Err(ConsensusError::TxError(
            "witness type does not match address cryptographic version".into(),
        )),
    }
}

/// Context-free, O(1)-ish pre-PoW sanity checks. Nothing here touches chain state, a DAG, or PoW,
/// so garbage can be rejected at near-zero cost before any expensive work is spent.
pub fn validate_block_precheck(block: &Block, params: &ChainParams) -> Result<(), ConsensusError> {
    if params.network == Network::MainnetSpec && PUBLIC_MAINNET_LAUNCH_BLOCKED {
        return Err(ConsensusError::MainnetLaunchBlocked);
    }
    let h = &block.header;
    if (h.version & 0xe000_0000) != 0x2000_0000 {
        return Err(ConsensusError::IncompatibleProtocolVersion(h.version));
    }
    if h.height == 0 {
        return Err(ConsensusError::HeaderSanity("non-genesis block claims height 0".into()));
    }
    let algo = PowAlgorithm::from_u8(h.pow_algo)
        .map_err(|_| ConsensusError::DisallowedPowAlgo(h.pow_algo))?;
    if !params.allowed_pow_algos.contains(&algo) {
        return Err(ConsensusError::DisallowedPowAlgo(h.pow_algo));
    }
    // Claimed target must be non-zero and no easier than the network's floor difficulty.
    let t = meridian_pow::bits_to_target(h.bits);
    if t == [0u8; 32] || t > meridian_pow::bits_to_target(params.max_bits) {
        return Err(ConsensusError::HeaderSanity(format!(
            "bits 0x{:08x} outside permitted target range",
            h.bits
        )));
    }
    if h.aux_proof_hex.len() > params.max_aux_proof_hex_len {
        return Err(ConsensusError::InvalidAuxProof);
    }
    if algo != PowAlgorithm::VerifiableWork && !h.aux_proof_hex.is_empty() {
        return Err(ConsensusError::InvalidAuxProof);
    }
    if !h.aux_proof_hex.is_empty() && h.aux_proof_bytes().is_err() {
        return Err(ConsensusError::InvalidAuxProof);
    }
    if block.transactions.is_empty() {
        return Err(ConsensusError::EmptyBlock);
    }
    if block.transactions.len() > params.max_block_txs {
        return Err(ConsensusError::TooManyTransactions(block.transactions.len()));
    }
    let sz = block.encoded_size();
    if sz > params.max_block_bytes {
        return Err(ConsensusError::BlockTooLarge(sz));
    }
    if !block.transactions[0].is_coinbase() {
        return Err(ConsensusError::MissingCoinbase);
    }
    Ok(())
}

/// Header validation that needs the parent chain but NOT the PoW DAG:
/// version, height linkage, algo, MTP/drift timestamps and exact LWMA difficulty.
pub fn validate_header_context(
    header: &BlockHeader,
    parent: &BlockHeader,
    recent_headers: &[(u64, u32)],
    now_unix_secs: u64,
    params: &ChainParams,
) -> Result<(), ConsensusError> {
    if params.network == Network::MainnetSpec && PUBLIC_MAINNET_LAUNCH_BLOCKED {
        return Err(ConsensusError::MainnetLaunchBlocked);
    }
    if (header.version & 0xe000_0000) != 0x2000_0000 {
        return Err(ConsensusError::IncompatibleProtocolVersion(header.version));
    }
    if header.height != parent.height + 1 {
        return Err(ConsensusError::InvalidHeight {
            expected: parent.height + 1,
            got: header.height,
        });
    }
    if header.prev_hash != parent.block_hash() {
        return Err(ConsensusError::UnknownParent(header.prev_hash));
    }
    let algo = PowAlgorithm::from_u8(header.pow_algo)
        .map_err(|_| ConsensusError::DisallowedPowAlgo(header.pow_algo))?;
    if !params.allowed_pow_algos.contains(&algo) {
        return Err(ConsensusError::DisallowedPowAlgo(header.pow_algo));
    }

    // Timestamp manipulation protection: > MTP(11) and <= now + drift
    let timestamps: Vec<u64> = recent_headers.iter().map(|h| h.0).collect();
    let mtp = compute_mtp(&timestamps);
    if header.timestamp <= mtp {
        return Err(ConsensusError::TimestampTooOld {
            ts: header.timestamp,
            mtp,
        });
    }
    let max_ts = now_unix_secs.saturating_add(params.max_future_drift_secs);
    if header.timestamp > max_ts {
        return Err(ConsensusError::TimestampTooFarInFuture {
            ts: header.timestamp,
            max_ts,
        });
    }

    // Exact LWMA difficulty verification
    let expected_bits = compute_next_bits_lwma(
        recent_headers,
        params.target_block_time_secs,
        params.lwma_window,
        params.max_bits,
    );
    if header.bits != expected_bits {
        return Err(ConsensusError::InvalidDifficulty {
            expected: expected_bits,
            got: header.bits,
        });
    }
    Ok(())
}

/// Proof-of-work verification only (the single expensive header step).
pub fn validate_header_pow(
    header: &BlockHeader,
    dag: &EpochDag,
    params: &ChainParams,
) -> Result<(), ConsensusError> {
    let algo = PowAlgorithm::from_u8(header.pow_algo)
        .map_err(|_| ConsensusError::DisallowedPowAlgo(header.pow_algo))?;
    let aux_bytes = header
        .aux_proof_bytes()
        .map_err(|_| ConsensusError::InvalidAuxProof)?;
    let commit = header.pow_commitment();
    verify_pow(
        algo,
        &commit,
        header.nonce,
        header.bits,
        &aux_bytes,
        dag,
        &params.pow_config,
    )
    .map_err(|e| ConsensusError::InvalidPow(e.to_string()))?;
    Ok(())
}

/// Validate a block header against its parent, recent ancestor timestamps/bits, and epoch DAG.
/// Cheap context checks run first; PoW is evaluated last.
pub fn validate_block_header(
    header: &BlockHeader,
    parent: &BlockHeader,
    recent_headers: &[(u64, u32)],
    now_unix_secs: u64,
    dag: &EpochDag,
    params: &ChainParams,
) -> Result<(), ConsensusError> {
    validate_header_context(header, parent, recent_headers, now_unix_secs, params)?;
    validate_header_pow(header, dag, params)
}

/// Validate a block's transactions, Merkle/Witness roots, UTXO spends, and exact monetary issuance.
/// Returns total verified fees in arcs.
pub fn validate_block_body(
    block: &Block,
    utxo_lookup: &dyn Fn(&OutPoint) -> Option<UtxoEntry>,
    trailing_avg_fees_arcs: u64,
    params: &ChainParams,
) -> Result<u64, ConsensusError> {
    validate_block_body_with_reservoir(block, utxo_lookup, trailing_avg_fees_arcs, 0, params)
        .map(|(fees, _)| fees)
}

/// Validate block body and return `(total_fees_arcs, ending_reservoir_balance_arcs)`.
/// When `block.header.height < params.mip0005_activation_height`, enforces untouched control rules
/// (`coinbase <= subsidy + total_fees`) and returns `ending_reservoir_balance_arcs = 0`.
pub fn validate_block_body_with_reservoir(
    block: &Block,
    utxo_lookup: &dyn Fn(&OutPoint) -> Option<UtxoEntry>,
    trailing_avg_fees_arcs: u64,
    prior_reservoir_balance_arcs: u128,
    params: &ChainParams,
) -> Result<(u64, u128), ConsensusError> {
    if block.transactions.is_empty() {
        return Err(ConsensusError::EmptyBlock);
    }
    if block.transactions.len() > params.max_block_txs {
        return Err(ConsensusError::TooManyTransactions(block.transactions.len()));
    }
    let sz = block.encoded_size();
    if sz > params.max_block_bytes {
        return Err(ConsensusError::BlockTooLarge(sz));
    }

    let (merkle_root, witness_root) = Block::compute_roots(&block.transactions);
    if merkle_root != block.header.merkle_root {
        return Err(ConsensusError::MerkleRootMismatch);
    }
    if witness_root != block.header.witness_root {
        return Err(ConsensusError::WitnessRootMismatch);
    }

    // Validate coinbase transaction
    let cb = &block.transactions[0];
    if !cb.is_coinbase() {
        return Err(ConsensusError::MissingCoinbase);
    }
    if cb.version != Transaction::VERSION_V1_HEX_WITNESS
        && cb.version != Transaction::VERSION_V2_BINARY_WITNESS
    {
        return Err(ConsensusError::TxError(format!(
            "unsupported coinbase tx version {}",
            cb.version
        )));
    }
    if cb.version == Transaction::VERSION_V2_BINARY_WITNESS
        && block.header.height < params.mip0001_activation_height
    {
        return Err(ConsensusError::TxError(format!(
            "MIP-0001 coinbase version 2 not active until height {} (current {})",
            params.mip0001_activation_height, block.header.height
        )));
    }
    if cb.chain_id != params.network_magic {
        return Err(ConsensusError::TxError("coinbase chain_id mismatch".into()));
    }
    let cb_size = cb.encoded_size();
    if cb_size > params.max_tx_bytes {
        return Err(ConsensusError::TxError(format!(
            "coinbase size {cb_size} exceeds max {}",
            params.max_tx_bytes
        )));
    }
    for out in &cb.outputs {
        if out.amount == 0 {
            return Err(ConsensusError::TxError(
                "zero-value coinbase output forbidden".into(),
            ));
        }
        if out.recipient.network != params.network {
            return Err(ConsensusError::TxError(
                "coinbase output address belongs to different network".into(),
            ));
        }
    }
    if let Witness::Coinbase { height, .. } = &cb.witnesses[0] {
        if *height != block.header.height {
            return Err(ConsensusError::CoinbaseHeightMismatch {
                expected: block.header.height,
                got: *height,
            });
        }
    }

    // Pass 1: Fast structural, UTXO-overlay, double-spend, maturity, and value-conservation checks.
    // Collects `(tx_idx, input_idx, expected_addr)` tasks for parallel cryptographic verification.
    let mut spent_in_block: HashSet<OutPoint> = HashSet::new();
    let mut created_in_block: HashMap<OutPoint, UtxoEntry> = HashMap::new();
    let mut sig_tasks: Vec<(usize, usize, Address)> = Vec::new();
    let mut total_fees: u64 = 0;

    for (idx, tx) in block.transactions.iter().enumerate().skip(1) {
        if tx.is_coinbase() {
            return Err(ConsensusError::ExtraCoinbase(idx));
        }
        validate_tx_structure(tx, params)?;
        if tx.version == Transaction::VERSION_V2_BINARY_WITNESS
            && block.header.height < params.mip0001_activation_height
        {
            return Err(ConsensusError::TxError(format!(
                "MIP-0001 tx version 2 not active until height {} (current {})",
                params.mip0001_activation_height, block.header.height
            )));
        }
        if tx.lock_time > block.header.height {
            return Err(ConsensusError::TxError(format!(
                "transaction lock_time {} not yet reached at height {}",
                tx.lock_time, block.header.height
            )));
        }

        let mut total_in: u64 = 0;
        for (in_idx, inp) in tx.inputs.iter().enumerate() {
            if spent_in_block.contains(&inp.prevout) {
                return Err(ConsensusError::TxError(format!(
                    "intra-block double spend of {}:{}",
                    inp.prevout.txid, inp.prevout.vout
                )));
            }
            let utxo = if let Some(created) = created_in_block.get(&inp.prevout) {
                created.clone()
            } else {
                utxo_lookup(&inp.prevout).ok_or_else(|| {
                    ConsensusError::TxError(format!(
                        "missing or already-spent input {}:{}",
                        inp.prevout.txid, inp.prevout.vout
                    ))
                })?
            };
            if utxo.is_coinbase && block.header.height < utxo.height + params.coinbase_maturity {
                return Err(ConsensusError::TxError(format!(
                    "immature coinbase output at height {} (requires {} confirmations)",
                    utxo.height, params.coinbase_maturity
                )));
            }
            total_in = total_in
                .checked_add(utxo.output.amount)
                .ok_or_else(|| ConsensusError::TxError("input sum overflow".into()))?;
            sig_tasks.push((idx, in_idx, utxo.output.recipient));
        }

        let total_out: u64 = tx
            .outputs
            .iter()
            .try_fold(0u64, |acc, o| acc.checked_add(o.amount))
            .ok_or_else(|| ConsensusError::TxError("output sum overflow".into()))?;
        if total_in < total_out {
            return Err(ConsensusError::TxError(format!(
                "insufficient input value: inputs={total_in} < outputs={total_out}"
            )));
        }
        let fee = total_in - total_out;
        total_fees = total_fees
            .checked_add(fee)
            .ok_or_else(|| ConsensusError::TxError("total block fees overflow".into()))?;

        for inp in &tx.inputs {
            spent_in_block.insert(inp.prevout.clone());
        }
        let txid = tx.txid();
        for (vout, out) in tx.outputs.iter().enumerate() {
            let op = OutPoint {
                txid,
                vout: vout as u32,
            };
            created_in_block.insert(
                op.clone(),
                UtxoEntry {
                    outpoint: op,
                    output: out.clone(),
                    height: block.header.height,
                    is_coinbase: false,
                },
            );
        }
    }

    // Validate coinbase total output <= deterministic subsidy + fee payout BEFORE parallel sigs
    let subsidy = consensus_block_subsidy(block.header.height, trailing_avg_fees_arcs);
    let (allowed_fee_payout, next_reservoir_balance): (u64, u128) =
        if block.header.height >= params.mip0005_activation_height {
            let (immediate, deposited) = meridian_monetary::reservoir::split_block_fee(
                total_fees,
                params.mip0005_config.immediate_share_bps,
            )
            .map_err(|e| ConsensusError::TxError(format!("MIP-0005 fee split error: {e}")))?;
            let (drip, ending_balance) = meridian_monetary::reservoir::compute_reservoir_drip(
                prior_reservoir_balance_arcs,
                deposited,
                params.mip0005_config.drip_divisor,
            )
            .map_err(|e| ConsensusError::TxError(format!("MIP-0005 drip error: {e}")))?;
            let payout_u128 = immediate
                .checked_add(drip)
                .ok_or_else(|| ConsensusError::TxError("MIP-0005 fee payout overflow".into()))?;
            let payout_u64 = u64::try_from(payout_u128)
                .map_err(|_| ConsensusError::TxError("MIP-0005 fee payout exceeds u64".into()))?;
            (payout_u64, ending_balance)
        } else {
            (total_fees, 0u128)
        };
    let max_allowed = subsidy
        .checked_add(allowed_fee_payout)
        .ok_or_else(|| ConsensusError::TxError("coinbase max overflow".into()))?;
    let actual_cb_out: u64 = cb
        .outputs
        .iter()
        .try_fold(0u64, |acc, o| acc.checked_add(o.amount))
        .ok_or_else(|| ConsensusError::TxError("coinbase output overflow".into()))?;
    if actual_cb_out > max_allowed {
        return Err(ConsensusError::CoinbaseInflation {
            actual: actual_cb_out,
            max_allowed,
        });
    }

    // Pass 2: Cryptographic witness verification (parallelized across up to 4 threads for >= 4 inputs).
    let spend_height = block.header.height;
    let txs = &block.transactions;
    if sig_tasks.len() < 4 {
        for (tx_idx, in_idx, expected_addr) in &sig_tasks {
            let tx = &txs[*tx_idx];
            verify_input_witness(tx, *in_idx, spend_height, expected_addr, &tx.witnesses[*in_idx])?;
        }
    } else {
        let threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(2, 4);
        let chunk_sz = (sig_tasks.len() + threads - 1) / threads;
        let abort = std::sync::atomic::AtomicBool::new(false);
        let first_err: Option<ConsensusError> = std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(threads);
            let abort_ref = &abort;
            for chunk in sig_tasks.chunks(chunk_sz) {
                handles.push(scope.spawn(move || -> Result<(), ConsensusError> {
                    for (tx_idx, in_idx, expected_addr) in chunk {
                        if abort_ref.load(std::sync::atomic::Ordering::Relaxed) {
                            break;
                        }
                        let tx = &txs[*tx_idx];
                        if let Err(e) = verify_input_witness(
                            tx,
                            *in_idx,
                            spend_height,
                            expected_addr,
                            &tx.witnesses[*in_idx],
                        ) {
                            abort_ref.store(true, std::sync::atomic::Ordering::Relaxed);
                            return Err(e);
                        }
                    }
                    Ok(())
                }));
            }
            let mut err = None;
            for h in handles {
                if let Err(e) = h.join().unwrap() {
                    if err.is_none() {
                        err = Some(e);
                    }
                }
            }
            err
        });
        if let Some(e) = first_err {
            return Err(e);
        }
    }

    Ok((total_fees, next_reservoir_balance))
}
