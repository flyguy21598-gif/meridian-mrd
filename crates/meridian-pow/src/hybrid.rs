use crate::dag::{mix_state_64, EpochDag};
use meridian_crypto::{hash_domain_parts, xof_domain, Hash256};

/// Candidate C: MeridianHybridProof (`mrd-hybrid` — "Meridian-Hash")
/// Two-stage hybrid cryptographic proof-of-work combining:
/// 1) Shared Epoch DAG DRAM random-access gathers interleaved with a per-nonce
///    L1/L2 scratchpad (random read-modify-write latency + memory bandwidth).
/// 2) 4x4 64-bit integer matrix-vector mixing & ARX rounds (wide ALU compute)
///    finalized with domain-separated BLAKE3-256.
#[derive(Debug, Clone, Copy)]
pub struct HybridParams {
    /// Per-nonce thread-local scratchpad in 64-byte lanes (default 512 = 32 KiB L1/L2).
    pub scratch_lanes: usize,
    /// Interleaved DAG + scratchpad memory walk rounds.
    pub memory_rounds: usize,
    /// 4x4 integer matrix-vector compute mixing rounds.
    pub compute_rounds: usize,
}

impl Default for HybridParams {
    fn default() -> Self {
        Self {
            scratch_lanes: 512, // 32 KiB per thread
            memory_rounds: 32,
            compute_rounds: 16,
        }
    }
}

/// Reusable scratchpad buffer to avoid per-nonce heap allocations during mining.
pub struct HybridScratchpad {
    lanes: Vec<[u8; 64]>,
}

impl HybridScratchpad {
    pub fn new(scratch_lanes: usize) -> Self {
        Self {
            lanes: vec![[0u8; 64]; scratch_lanes.max(16)],
        }
    }
}

pub fn eval_hybrid_with_scratch(
    header_commitment: &Hash256,
    nonce: u64,
    dag: &EpochDag,
    params: HybridParams,
    scratch: &mut HybridScratchpad,
) -> Hash256 {
    let lanes_needed = params.scratch_lanes.max(16);
    if scratch.lanes.len() != lanes_needed {
        scratch.lanes.resize(lanes_needed, [0u8; 64]);
    }

    let mut seed_input = [0u8; 40];
    seed_input[..32].copy_from_slice(header_commitment.as_bytes());
    seed_input[32..].copy_from_slice(&nonce.to_le_bytes());

    // Stage 1a: Seed active state and initialize thread-local scratchpad with data-dependent writes
    let mut state = [0u8; 64];
    xof_domain("meridian/pow/hybrid/init/v1", &seed_input, &mut state);

    // Fill scratchpad rapidly using chained ARX expansion (no heap alloc)
    scratch.lanes[0] = state;
    let dag_len = dag.len();
    for i in 1..lanes_needed {
        let dag_idx = (u64::from_le_bytes(state[0..8].try_into().unwrap()) as usize) % dag_len;
        mix_state_64(&mut state, &dag.nodes[dag_idx], i as u64);
        scratch.lanes[i] = state;
    }

    // Stage 1b: Interleaved Epoch DAG gather + Scratchpad random read-modify-write
    for round in 0..params.memory_rounds {
        let dag_idx = (u64::from_le_bytes(state[0..8].try_into().unwrap()) as usize) % dag_len;
        let s_read_idx =
            (u64::from_le_bytes(state[8..16].try_into().unwrap()) as usize) % lanes_needed;
        let s_write_idx =
            (u64::from_le_bytes(state[16..24].try_into().unwrap()) as usize) % lanes_needed;

        let dag_lane = &dag.nodes[dag_idx];
        let scratch_lane = scratch.lanes[s_read_idx];
        mix_state_64(&mut state, dag_lane, round as u64);
        mix_state_64(&mut state, &scratch_lane, (round as u64) ^ 0xA5A5_5A5A);

        // Mutate scratchpad lane in-place so pure read-only lookup tables cannot bypass statefulness
        for b in 0..64 {
            scratch.lanes[s_write_idx][b] ^= state[b];
        }
    }

    // Fold 4 deterministic scratchpad lanes into a 4x4 matrix of u64 values (16 words = 128 bytes)
    let mut mat = [0u64; 16];
    let mut vec4 = [0u64; 4];
    for i in 0..4 {
        let o = i * 8;
        vec4[i] = u64::from_le_bytes(state[o..o + 8].try_into().unwrap());
    }
    for row in 0..4 {
        let idx = (vec4[row] as usize) % lanes_needed;
        let lane = &scratch.lanes[idx];
        for col in 0..4 {
            let o = col * 8;
            mat[row * 4 + col] = u64::from_le_bytes(lane[o..o + 8].try_into().unwrap())
                ^ u64::from_le_bytes(lane[o + 32..o + 40].try_into().unwrap()).rotate_left(13);
        }
    }

    // Stage 2: 4x4 64-bit integer matrix-vector mixing with wide u128 accumulation
    for r in 0..params.compute_rounds {
        let mut next_vec = [0u64; 4];
        for row in 0..4 {
            let mut acc: u128 = (r as u128).wrapping_mul(0x9E37_79B9_7F4A_7C15);
            for col in 0..4 {
                let m = mat[row * 4 + col] | 1;
                let prod = (m as u128).wrapping_mul(vec4[col] as u128);
                acc = acc.wrapping_add(prod ^ (prod >> 64));
            }
            next_vec[row] = (acc as u64).rotate_left(((row * 13 + 7) & 63) as u32)
                ^ ((acc >> 64) as u64);
        }
        // Perturb matrix diagonal with newly mixed vector
        for i in 0..4 {
            mat[i * 4 + i] = mat[i * 4 + i].wrapping_add(next_vec[(i + 1) & 3]);
        }
        vec4 = next_vec;
    }

    let mut folded = [0u8; 96];
    folded[..64].copy_from_slice(&state);
    for i in 0..4 {
        folded[64 + i * 8..64 + (i + 1) * 8].copy_from_slice(&vec4[i].to_le_bytes());
    }

    hash_domain_parts(
        "meridian/pow/hybrid/final/v1",
        &[&folded, header_commitment.as_bytes(), &nonce.to_le_bytes()],
    )
}

pub fn eval_hybrid(
    header_commitment: &Hash256,
    nonce: u64,
    dag: &EpochDag,
    params: HybridParams,
) -> Hash256 {
    let mut scratch = HybridScratchpad::new(params.scratch_lanes);
    eval_hybrid_with_scratch(header_commitment, nonce, dag, params, &mut scratch)
}
