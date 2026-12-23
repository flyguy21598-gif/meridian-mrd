use crate::hash::{hash_domain, Hash256};
use serde::{Deserialize, Serialize};

const LEAF_DOMAIN: &str = "meridian/merkle/leaf/v1";
const NODE_DOMAIN: &str = "meridian/merkle/node/v1";
const EMPTY_DOMAIN: &str = "meridian/merkle/empty/v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleProofStep {
    pub sibling: Hash256,
    /// True if `sibling` is on the left, false if `sibling` is on the right.
    pub sibling_is_left: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleProof {
    pub leaf_index: usize,
    pub leaf_hash: Hash256,
    pub total_leaves: usize,
    pub steps: Vec<MerkleProofStep>,
}

fn hash_leaf(item: &Hash256) -> Hash256 {
    hash_domain(LEAF_DOMAIN, item.as_bytes())
}

fn hash_pair(left: &Hash256, right: &Hash256) -> Hash256 {
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(left.as_bytes());
    buf[32..].copy_from_slice(right.as_bytes());
    hash_domain(NODE_DOMAIN, &buf)
}

/// Compute a second-preimage-resistant Merkle root over ordered item hashes.
/// Unlike Bitcoin's legacy Merkle tree, odd nodes are promoted cleanly with a
/// domain-separated internal node prefix instead of duplicating the last leaf,
/// eliminating CVE-2012-2459 duplicate-tail malleability.
pub fn compute_merkle_root(items: &[Hash256]) -> Hash256 {
    if items.is_empty() {
        return hash_domain(EMPTY_DOMAIN, &[]);
    }
    let mut level: Vec<Hash256> = items.iter().map(hash_leaf).collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity((level.len() + 1) / 2);
        let mut i = 0;
        while i < level.len() {
            if i + 1 < level.len() {
                next.push(hash_pair(&level[i], &level[i + 1]));
            } else {
                // Promote odd node cleanly while tagging with its lone-promotion domain
                next.push(hash_domain("meridian/merkle/promote/v1", level[i].as_bytes()));
            }
            i += 2;
        }
        level = next;
    }
    level[0]
}

/// Generate a compact Merkle inclusion proof for `leaf_index`.
pub fn generate_merkle_proof(items: &[Hash256], leaf_index: usize) -> Option<MerkleProof> {
    if items.is_empty() || leaf_index >= items.len() {
        return None;
    }
    let mut level: Vec<Hash256> = items.iter().map(hash_leaf).collect();
    let mut idx = leaf_index;
    let mut steps = Vec::new();

    while level.len() > 1 {
        let mut next = Vec::with_capacity((level.len() + 1) / 2);
        let mut i = 0;
        while i < level.len() {
            if i + 1 < level.len() {
                if i == idx {
                    steps.push(MerkleProofStep {
                        sibling: level[i + 1],
                        sibling_is_left: false,
                    });
                } else if i + 1 == idx {
                    steps.push(MerkleProofStep {
                        sibling: level[i],
                        sibling_is_left: true,
                    });
                }
                next.push(hash_pair(&level[i], &level[i + 1]));
            } else {
                if i == idx {
                    // Sentinel step with ZERO sibling and special verification via total_leaves
                    steps.push(MerkleProofStep {
                        sibling: Hash256::ZERO,
                        sibling_is_left: false,
                    });
                }
                next.push(hash_domain("meridian/merkle/promote/v1", level[i].as_bytes()));
            }
            i += 2;
        }
        idx /= 2;
        level = next;
    }

    Some(MerkleProof {
        leaf_index,
        leaf_hash: items[leaf_index],
        total_leaves: items.len(),
        steps,
    })
}

/// Independently verify a Merkle inclusion proof against an expected root.
pub fn verify_merkle_proof(proof: &MerkleProof, expected_root: &Hash256) -> bool {
    if proof.total_leaves == 0 || proof.leaf_index >= proof.total_leaves {
        return false;
    }
    let mut current = hash_leaf(&proof.leaf_hash);
    let mut level_size = proof.total_leaves;
    let mut idx = proof.leaf_index;
    let mut step_iter = proof.steps.iter();

    while level_size > 1 {
        let step = match step_iter.next() {
            Some(s) => s,
            None => return false,
        };
        if idx == level_size - 1 && level_size % 2 == 1 {
            // Promoted odd node
            if step.sibling != Hash256::ZERO || step.sibling_is_left {
                return false;
            }
            current = hash_domain("meridian/merkle/promote/v1", current.as_bytes());
        } else if idx % 2 == 0 {
            if step.sibling_is_left {
                return false;
            }
            current = hash_pair(&current, &step.sibling);
        } else {
            if !step.sibling_is_left {
                return false;
            }
            current = hash_pair(&step.sibling, &current);
        }
        idx /= 2;
        level_size = (level_size + 1) / 2;
    }

    if step_iter.next().is_some() {
        return false;
    }

    current == *expected_root
}
