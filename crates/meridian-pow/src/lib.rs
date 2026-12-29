#![forbid(unsafe_code)]

pub mod dag;
pub mod hybrid;
pub mod memdag;
pub mod target;
pub mod vwork;

pub use dag::EpochDag;
pub use hybrid::{eval_hybrid, eval_hybrid_with_scratch, HybridParams, HybridScratchpad};
pub use memdag::{eval_memdag, MemDagParams};
pub use target::{
    bits_to_target, block_work, compute_next_bits_lwma, hash_meets_target, scale_target,
    target_to_bits, MAX_TARGET_BITS, TESTNET_INITIAL_BITS,
};
pub use vwork::{eval_vwork, VWorkParams};

use meridian_crypto::Hash256;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PowError {
    #[error("unknown PoW algorithm id: {0}")]
    UnknownAlgorithm(u8),
    #[error("PoW digest does not satisfy target bits 0x{0:08x}")]
    TargetNotMet(u32),
    #[error("PoW auxiliary proof mismatch")]
    ProofMismatch,
}

/// Registered Meridian PoW algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum PowAlgorithm {
    /// Candidate A: Memory-hard Epoch DAG random walk (`mrd-memdag`)
    MemoryDag = 1,
    /// Candidate B: Verifiable sequential modular-squaring work (`mrd-vwork`)
    VerifiableWork = 2,
    /// Candidate C (Selected Default): Hybrid memory-hard + integer matrix compute (`mrd-hybrid`)
    Hybrid = 3,
}

impl PowAlgorithm {
    pub fn from_u8(v: u8) -> Result<Self, PowError> {
        match v {
            1 => Ok(Self::MemoryDag),
            2 => Ok(Self::VerifiableWork),
            3 => Ok(Self::Hybrid),
            other => Err(PowError::UnknownAlgorithm(other)),
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::MemoryDag => "mrd-memdag",
            Self::VerifiableWork => "mrd-vwork",
            Self::Hybrid => "mrd-hybrid",
        }
    }
}

/// Consensus-level parameter bundle for PoW evaluation.
#[derive(Debug, Clone, Copy)]
pub struct PowConfig {
    pub dag_size_kib: usize,
    pub memdag: MemDagParams,
    pub vwork: VWorkParams,
    pub hybrid: HybridParams,
}

impl PowConfig {
    /// Fast, memory-bounded configuration for local private testnets and automated tests.
    /// Mainnet specification scales `dag_size_kib` to 1_048_576 (1 GiB) and `scratch_lanes` to 2048 (128 KiB).
    pub fn testnet_default() -> Self {
        Self {
            dag_size_kib: 4096, // 4 MiB deterministic epoch DAG
            memdag: MemDagParams { walk_steps: 48 },
            vwork: VWorkParams {
                seq_steps: 192,
                checkpoint_interval: 32,
            },
            hybrid: HybridParams {
                scratch_lanes: 256, // 16 KiB per thread
                memory_rounds: 24,
                compute_rounds: 12,
            },
        }
    }
}

/// Evaluate a single `(header_commitment, nonce)` pair for the given algorithm.
/// Returns `(pow_digest, auxiliary_proof_bytes)`.
pub fn evaluate_pow(
    algo: PowAlgorithm,
    header_commitment: &Hash256,
    nonce: u64,
    dag: &EpochDag,
    cfg: &PowConfig,
) -> (Hash256, Vec<u8>) {
    match algo {
        PowAlgorithm::MemoryDag => (eval_memdag(header_commitment, nonce, dag, cfg.memdag), Vec::new()),
        PowAlgorithm::VerifiableWork => eval_vwork(header_commitment, nonce, cfg.vwork),
        PowAlgorithm::Hybrid => (eval_hybrid(header_commitment, nonce, dag, cfg.hybrid), Vec::new()),
    }
}

/// Independently verify a claimed PoW proof against target `bits`.
pub fn verify_pow(
    algo: PowAlgorithm,
    header_commitment: &Hash256,
    nonce: u64,
    bits: u32,
    expected_aux_proof: &[u8],
    dag: &EpochDag,
    cfg: &PowConfig,
) -> Result<Hash256, PowError> {
    let (digest, actual_proof) = evaluate_pow(algo, header_commitment, nonce, dag, cfg);
    if !expected_aux_proof.is_empty() && actual_proof != expected_aux_proof {
        return Err(PowError::ProofMismatch);
    }
    if algo == PowAlgorithm::VerifiableWork && actual_proof != expected_aux_proof {
        return Err(PowError::ProofMismatch);
    }
    if !hash_meets_target(&digest, bits) {
        return Err(PowError::TargetNotMet(bits));
    }
    Ok(digest)
}

#[derive(Debug, Clone)]
pub struct MineResult {
    pub nonce: u64,
    pub digest: Hash256,
    pub aux_proof: Vec<u8>,
    pub attempts: u64,
}

/// Search for a valid nonce starting at `start_nonce` up to `max_attempts`,
/// aborting early if `cancel` becomes true.
pub fn mine_nonce(
    algo: PowAlgorithm,
    header_commitment: &Hash256,
    bits: u32,
    dag: &EpochDag,
    cfg: &PowConfig,
    start_nonce: u64,
    max_attempts: u64,
    cancel: Option<&Arc<AtomicBool>>,
) -> Option<MineResult> {
    let mut scratch = HybridScratchpad::new(cfg.hybrid.scratch_lanes);
    for i in 0..max_attempts {
        if i & 63 == 0 {
            if let Some(flag) = cancel {
                if flag.load(Ordering::Relaxed) {
                    return None;
                }
            }
        }
        let nonce = start_nonce.wrapping_add(i);
        let (digest, aux_proof) = match algo {
            PowAlgorithm::MemoryDag => (
                eval_memdag(header_commitment, nonce, dag, cfg.memdag),
                Vec::new(),
            ),
            PowAlgorithm::VerifiableWork => eval_vwork(header_commitment, nonce, cfg.vwork),
            PowAlgorithm::Hybrid => (
                eval_hybrid_with_scratch(
                    header_commitment,
                    nonce,
                    dag,
                    cfg.hybrid,
                    &mut scratch,
                ),
                Vec::new(),
            ),
        };
        if hash_meets_target(&digest, bits) {
            return Some(MineResult {
                nonce,
                digest,
                aux_proof,
                attempts: i + 1,
            });
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use meridian_crypto::hash_domain;

    #[test]
    fn all_three_pow_candidates_mine_verify_and_reproduce() {
        let seed = EpochDag::derive_seed(0, &Hash256::ZERO);
        let dag = EpochDag::generate(0, seed, 256);
        let cfg = PowConfig::testnet_default();
        let commitment = hash_domain("test/header", b"meridian-genesis-test");
        let easy_bits = 0x200f_ffff; // ~16 attempts average

        for algo in [
            PowAlgorithm::MemoryDag,
            PowAlgorithm::VerifiableWork,
            PowAlgorithm::Hybrid,
        ] {
            let mined = mine_nonce(algo, &commitment, easy_bits, &dag, &cfg, 0, 50_000, None)
                .expect("should mine easy target");
            let verified = verify_pow(
                algo,
                &commitment,
                mined.nonce,
                easy_bits,
                &mined.aux_proof,
                &dag,
                &cfg,
            )
            .expect("valid proof must verify");
            assert_eq!(verified, mined.digest);

            // Reproducibility check: second evaluation yields bit-identical digest
            let (re_eval, re_proof) = evaluate_pow(algo, &commitment, mined.nonce, &dag, &cfg);
            assert_eq!(re_eval, mined.digest);
            assert_eq!(re_proof, mined.aux_proof);

            // Reject invalid nonce / forged target
            assert!(verify_pow(
                algo,
                &commitment,
                mined.nonce,
                0x1b00_0001, // impossible difficulty
                &mined.aux_proof,
                &dag,
                &cfg
            )
            .is_err());
        }
    }

    #[test]
    fn lwma_adjusts_difficulty_up_on_fast_blocks_and_down_on_slow_blocks() {
        let start_bits = TESTNET_INITIAL_BITS;
        let fast: Vec<(u64, u32)> = (0..30).map(|i| (1_700_000_000 + i * 10, start_bits)).collect();
        let harder = compute_next_bits_lwma(&fast, 60, 60, MAX_TARGET_BITS);
        assert!(block_work(harder) > block_work(start_bits));

        let slow: Vec<(u64, u32)> = (0..30).map(|i| (1_700_000_000 + i * 180, start_bits)).collect();
        let easier = compute_next_bits_lwma(&slow, 60, 60, MAX_TARGET_BITS);
        assert!(block_work(easier) < block_work(start_bits));
    }
}
