use meridian_crypto::{hash_domain_parts, xof_domain, Hash256};

/// Cache-line-aligned 64-byte DAG node.
pub const DAG_NODE_BYTES: usize = 64;

/// Deterministic epoch-bound memory-hard DAG shared across mining threads and verifiers.
#[derive(Clone)]
pub struct EpochDag {
    pub epoch: u64,
    pub seed: Hash256,
    pub nodes: Vec<[u8; DAG_NODE_BYTES]>,
}

impl EpochDag {
    /// Derive deterministic epoch seed from epoch number and boundary hash.
    pub fn derive_seed(epoch: u64, epoch_boundary_hash: &Hash256) -> Hash256 {
        hash_domain_parts(
            "meridian/pow/epoch-seed/v1",
            &[&epoch.to_le_bytes(), epoch_boundary_hash.as_bytes()],
        )
    }

    /// Generate a memory-hard epoch DAG of `size_kib` KiB.
    /// Every node >= 4 depends on pseudo-randomly indexed prior nodes, imposing a
    /// strict time-memory tradeoff against cache-free ASIC/GPU recomputation.
    pub fn generate(epoch: u64, seed: Hash256, size_kib: usize) -> Self {
        let total_bytes = (size_kib.max(64)) * 1024;
        let num_nodes = (total_bytes / DAG_NODE_BYTES).max(16);
        let mut nodes = vec![[0u8; DAG_NODE_BYTES]; num_nodes];

        // Bootstrap first 4 nodes from BLAKE3-XOF
        let mut bootstrap = [0u8; DAG_NODE_BYTES * 4];
        xof_domain("meridian/pow/dag-bootstrap/v1", seed.as_bytes(), &mut bootstrap);
        for i in 0..4 {
            nodes[i].copy_from_slice(&bootstrap[i * DAG_NODE_BYTES..(i + 1) * DAG_NODE_BYTES]);
        }

        // Sequentially populate remaining nodes with two pseudo-random backward dependencies
        for i in 4..num_nodes {
            let prev = nodes[i - 1];
            let idx_a = (u64::from_le_bytes(prev[0..8].try_into().unwrap()) as usize) % i;
            let idx_b = (u64::from_le_bytes(prev[8..16].try_into().unwrap()) as usize) % i;
            let node_a = nodes[idx_a];
            let node_b = nodes[idx_b];

            let mut mixed = [0u8; DAG_NODE_BYTES];
            for k in 0..8 {
                let off = k * 8;
                let p = u64::from_le_bytes(prev[off..off + 8].try_into().unwrap());
                let a = u64::from_le_bytes(node_a[off..off + 8].try_into().unwrap());
                let b = u64::from_le_bytes(node_b[off..off + 8].try_into().unwrap());
                // Non-linear ARX + odd-constant multiplication prevents linear shortcuts
                let v = p
                    .wrapping_add(a.rotate_left(((k * 7 + 5) & 63) as u32))
                    .wrapping_mul(0x9E37_79B9_7F4A_7C15)
                    ^ b.rotate_right(((k * 11 + 3) & 63) as u32)
                    ^ ((i as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9));
                mixed[off..off + 8].copy_from_slice(&v.to_le_bytes());
            }
            // Cryptographic diffusion pass every 16th node (high speed + collision resistance)
            if i & 15 == 0 {
                let mut h = blake3::Hasher::new();
                h.update(&mixed);
                let mut xof = h.finalize_xof();
                xof.fill(&mut mixed);
            }
            nodes[i] = mixed;
        }

        Self { epoch, seed, nodes }
    }

    pub fn size_bytes(&self) -> usize {
        self.nodes.len() * DAG_NODE_BYTES
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.nodes.len()
    }
}

/// ARX + wide-multiply 64-byte state mixer used across PoW candidates.
#[inline]
pub fn mix_state_64(state: &mut [u8; 64], lane: &[u8; 64], step: u64) {
    let mut s = [0u64; 8];
    let mut l = [0u64; 8];
    for i in 0..8 {
        let o = i * 8;
        s[i] = u64::from_le_bytes(state[o..o + 8].try_into().unwrap());
        l[i] = u64::from_le_bytes(lane[o..o + 8].try_into().unwrap());
    }
    for i in 0..8 {
        let next = s[(i + 1) & 7];
        s[i] = s[i]
            .wrapping_add(l[i])
            .wrapping_add(step.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        s[i] ^= next.rotate_left(((i * 9 + 7) & 63) as u32);
        s[i] = s[i].wrapping_mul(0xD6E8_FEB8_6659_FD93);
        s[i] ^= s[i] >> 32;
    }
    for i in 0..8 {
        state[i * 8..(i + 1) * 8].copy_from_slice(&s[i].to_le_bytes());
    }
}
