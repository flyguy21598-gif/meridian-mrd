use meridian_crypto::{compute_merkle_root, hash_domain_parts, Hash256};

/// Candidate B: MeridianVerifiableWork (`mrd-vwork`)
/// Verifiable Sequential Computational-Work PoW.
/// Computes a non-parallelizable sequential modular-arithmetic chain over the
/// Mersenne prime M127 = 2^127 - 1 with Merkle-committed checkpoints so verifiers
/// can validate both the sequential work proof and final target digest.
///
/// NOTE: Explicitly distinguishes verifiable sequential security work from
/// arbitrary "useful computation" (such as ML training), which lacks
/// deterministic cross-platform verification and progress-freeness.
#[derive(Debug, Clone, Copy)]
pub struct VWorkParams {
    pub seq_steps: usize,
    pub checkpoint_interval: usize,
}

impl Default for VWorkParams {
    fn default() -> Self {
        Self {
            seq_steps: 256,
            checkpoint_interval: 32,
        }
    }
}

/// Mersenne prime 2^127 - 1 for exact, fast, overflow-free modular squaring.
const M127: u128 = (1u128 << 127) - 1;

#[inline]
fn mod_m127_add(a: u128, b: u128) -> u128 {
    let s = a + b;
    let r = (s & M127) + (s >> 127);
    if r >= M127 {
        r - M127
    } else {
        r
    }
}

/// Exact multiplication modulo M127 = 2^127 - 1 using 64-bit limb decomposition.
#[inline]
fn mod_m127_mul(a: u128, b: u128) -> u128 {
    let a_lo = a as u64 as u128;
    let a_hi = (a >> 64) as u64 as u128;
    let b_lo = b as u64 as u128;
    let b_hi = (b >> 64) as u64 as u128;

    let p0 = a_lo * b_lo;
    let p1 = a_lo * b_hi + a_hi * b_lo;
    let p2 = a_hi * b_hi;

    // 2^128 ≡ 2 (mod 2^127 - 1)
    let lo_part = (p0 & M127) + (p0 >> 127);
    let mid_lo = (p1 & ((1u128 << 63) - 1)) << 64;
    let mid_hi = (p1 >> 63) & M127;
    let hi_part = (p2 << 1) & M127;

    let t1 = mod_m127_add(lo_part % M127, mid_lo % M127);
    let t2 = mod_m127_add(mid_hi % M127, hi_part % M127);
    mod_m127_add(t1, t2)
}

#[inline]
fn vwork_step(a: u128, b: u128, salt_a: u128, salt_b: u128) -> (u128, u128) {
    // Non-linear coupled modular squaring over F_{M127}: strictly sequential per attempt
    let a2 = mod_m127_mul(a, a);
    let b2 = mod_m127_mul(b, b);
    let next_a = mod_m127_add(a2, mod_m127_add(b, salt_a));
    let next_b = mod_m127_add(b2, mod_m127_add(next_a, salt_b));
    (next_a, next_b)
}

pub fn eval_vwork(
    header_commitment: &Hash256,
    nonce: u64,
    params: VWorkParams,
) -> (Hash256, Vec<u8>) {
    let init = hash_domain_parts(
        "meridian/pow/vwork/init/v1",
        &[header_commitment.as_bytes(), &nonce.to_le_bytes()],
    );
    let mut a = u128::from_le_bytes(init.0[0..16].try_into().unwrap()) & M127;
    let mut b = u128::from_le_bytes(init.0[16..32].try_into().unwrap()) & M127;
    if a == 0 {
        a = 3;
    }
    if b == 0 {
        b = 5;
    }
    let salt_a = (u128::from_le_bytes(header_commitment.0[0..16].try_into().unwrap()) & M127) | 1;
    let salt_b = (u128::from_le_bytes(header_commitment.0[16..32].try_into().unwrap()) & M127) | 1;

    let interval = params.checkpoint_interval.max(1);
    let mut checkpoints = Vec::with_capacity(params.seq_steps / interval + 2);
    let mut proof_bytes = Vec::with_capacity(32);

    for step in 1..=params.seq_steps {
        let (na, nb) = vwork_step(a, b, salt_a, salt_b);
        a = na;
        b = nb;
        if step % interval == 0 || step == params.seq_steps {
            let mut state_bytes = [0u8; 32];
            state_bytes[0..16].copy_from_slice(&a.to_le_bytes());
            state_bytes[16..32].copy_from_slice(&b.to_le_bytes());
            checkpoints.push(Hash256(state_bytes));
        }
    }

    let checkpoint_root = compute_merkle_root(&checkpoints);
    proof_bytes.extend_from_slice(checkpoint_root.as_bytes());

    let mut final_state = [0u8; 32];
    final_state[0..16].copy_from_slice(&a.to_le_bytes());
    final_state[16..32].copy_from_slice(&b.to_le_bytes());

    let digest = hash_domain_parts(
        "meridian/pow/vwork/final/v1",
        &[
            &final_state,
            checkpoint_root.as_bytes(),
            header_commitment.as_bytes(),
            &nonce.to_le_bytes(),
        ],
    );
    (digest, proof_bytes)
}
