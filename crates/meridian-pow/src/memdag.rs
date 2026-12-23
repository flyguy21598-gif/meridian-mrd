use crate::dag::{mix_state_64, EpochDag};
use meridian_crypto::{hash_domain_parts, xof_domain, Hash256};

/// Candidate A: MeridianMemoryDAG (`mrd-memdag`)
/// Pure memory-hard random-walk PoW over the epoch-bound DAG.
/// Bottleneck: DRAM random-access bandwidth & latency.
#[derive(Debug, Clone, Copy)]
pub struct MemDagParams {
    pub walk_steps: usize,
}

impl Default for MemDagParams {
    fn default() -> Self {
        Self { walk_steps: 64 }
    }
}

pub fn eval_memdag(
    header_commitment: &Hash256,
    nonce: u64,
    dag: &EpochDag,
    params: MemDagParams,
) -> Hash256 {
    let mut seed_input = [0u8; 40];
    seed_input[..32].copy_from_slice(header_commitment.as_bytes());
    seed_input[32..].copy_from_slice(&nonce.to_le_bytes());

    let mut state = [0u8; 64];
    xof_domain("meridian/pow/memdag/state/v1", &seed_input, &mut state);

    let dag_len = dag.len();
    for step in 0..params.walk_steps {
        let idx = (u64::from_le_bytes(state[0..8].try_into().unwrap()) as usize) % dag_len;
        let lane = &dag.nodes[idx];
        mix_state_64(&mut state, lane, step as u64);
    }

    hash_domain_parts(
        "meridian/pow/memdag/final/v1",
        &[&state, header_commitment.as_bytes(), &nonce.to_le_bytes()],
    )
}
