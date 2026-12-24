//! Bit-identical mrd-hybrid reproducibility across 1, 2, 3, and 4 threads (4,096 nonces).
use crate::common::*;
use meridian_crypto::{hash_domain, Hash256};
use meridian_pow::{eval_hybrid_with_scratch, EpochDag, HybridScratchpad, PowConfig};
use serde_json::json;
use std::sync::Arc;

fn eval_with_threads(
    dag: Arc<EpochDag>,
    commit: Hash256,
    cfg: PowConfig,
    count: usize,
    threads: usize,
) -> Vec<Hash256> {
    let chunk = (count + threads - 1) / threads;
    let mut handles = Vec::with_capacity(threads);
    for t in 0..threads {
        let start = t * chunk;
        let end = (start + chunk).min(count);
        let d = dag.clone();
        handles.push(std::thread::spawn(move || {
            let mut scratch = HybridScratchpad::new(cfg.hybrid.scratch_lanes);
            let mut out = Vec::with_capacity(end.saturating_sub(start));
            for n in start..end {
                out.push(eval_hybrid_with_scratch(&commit, n as u64, &d, cfg.hybrid, &mut scratch));
            }
            out
        }));
    }
    let mut all = Vec::with_capacity(count);
    for h in handles {
        all.extend(h.join().unwrap());
    }
    all
}

pub fn run(out: &str, nonces: usize) {
    let cfg = PowConfig::testnet_default();
    let seed = EpochDag::derive_seed(0, &Hash256::ZERO);
    let dag = Arc::new(EpochDag::generate(0, seed, 512));
    let commit = hash_domain("audit/pow-repro", b"meridian-hybrid-repro-v1");

    let ref_1t = eval_with_threads(dag.clone(), commit, cfg, nonces, 1);
    let mut ref_bytes = Vec::with_capacity(nonces * 32);
    for h in &ref_1t {
        ref_bytes.extend_from_slice(h.as_bytes());
    }
    let ref_sha = sha256_hex(&ref_bytes);

    let mut per_thread = Vec::new();
    let mut all_identical = true;
    for threads in [1usize, 2, 3, 4] {
        let res = eval_with_threads(dag.clone(), commit, cfg, nonces, threads);
        let mismatches = res.iter().zip(ref_1t.iter()).filter(|(a, b)| a != b).count();
        let mut bytes = Vec::with_capacity(nonces * 32);
        for h in &res {
            bytes.extend_from_slice(h.as_bytes());
        }
        let sha = sha256_hex(&bytes);
        let identical = mismatches == 0 && sha == ref_sha;
        all_identical &= identical;
        per_thread.push(json!({
            "threads": threads,
            "nonces": nonces,
            "mismatches_vs_1t": mismatches,
            "digest_sha256": sha,
            "bit_identical": identical,
        }));
    }
    assert!(all_identical, "mrd-hybrid must be bit-identical across thread counts");

    write_json(out, &json!({
        "binary_sha256": binary_sha256(),
        "nonces_tested": nonces,
        "dag_size_kib": 512,
        "commit_hex": commit.to_hex(),
        "reference_1t_sha256": ref_sha,
        "all_thread_counts_identical": all_identical,
        "sample_digests": [
            {"nonce": 0, "digest": ref_1t[0].to_hex()},
            {"nonce": 1, "digest": ref_1t[1].to_hex()},
            {"nonce": nonces - 1, "digest": ref_1t[nonces - 1].to_hex()},
        ],
        "runs": per_thread,
    }));
}
