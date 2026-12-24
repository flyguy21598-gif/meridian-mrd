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

/// Benchmark mrd-hybrid at the actual Mainnet specification parameters:
/// 1 GiB Epoch DAG (1,048,576 KiB = 16,777,216 x 64-byte nodes) + 128 KiB per-thread scratchpad
/// (2,048 lanes), 32 memory rounds, 16 compute rounds.
pub fn run_mainnet_1gib(out: &str, evals_per_thread: usize) {
    use meridian_pow::HybridParams;
    use std::time::Instant;

    let seed = EpochDag::derive_seed(0, &Hash256::ZERO);
    let dag_kib = 1_048_576usize; // 1 GiB
    let t_dag = Instant::now();
    let dag = Arc::new(EpochDag::generate(0, seed, dag_kib));
    let dag_gen_s = t_dag.elapsed().as_secs_f64();
    let rss_after_dag_mib = rss_kib() as f64 / 1024.0;

    let hp = HybridParams {
        scratch_lanes: 2048, // 128 KiB per thread
        memory_rounds: 32,
        compute_rounds: 16,
    };
    let commit = hash_domain("audit/mainnet-1gib", b"meridian-mainnet-spec-bench");

    // 1-thread verify latency & H/s
    let mut scratch = HybridScratchpad::new(hp.scratch_lanes);
    let mut single_us = Vec::with_capacity(evals_per_thread);
    let t1 = Instant::now();
    let mut first_digest = Hash256::ZERO;
    for n in 0..evals_per_thread {
        let ts = Instant::now();
        let d = eval_hybrid_with_scratch(&commit, n as u64, &dag, hp, &mut scratch);
        if n == 0 {
            first_digest = d;
        }
        single_us.push(ts.elapsed().as_secs_f64() * 1e6);
    }
    let wall_1t_s = t1.elapsed().as_secs_f64();
    let hps_1t = evals_per_thread as f64 / wall_1t_s;

    // 4-thread parallel H/s
    let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).min(4);
    let t4 = Instant::now();
    let mut handles = Vec::with_capacity(threads);
    for tid in 0..threads {
        let d_arc = dag.clone();
        handles.push(std::thread::spawn(move || {
            let mut sc = HybridScratchpad::new(hp.scratch_lanes);
            let base = (tid as u64) * 1_000_000;
            for n in 0..evals_per_thread {
                let _ = eval_hybrid_with_scratch(&commit, base + n as u64, &d_arc, hp, &mut sc);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let wall_nt_s = t4.elapsed().as_secs_f64();
    let hps_nt = (threads * evals_per_thread) as f64 / wall_nt_s;

    write_json(out, &json!({
        "binary_sha256": binary_sha256(),
        "dag_size_kib": dag_kib,
        "dag_size_bytes": dag.size_bytes(),
        "dag_generation_seconds": dag_gen_s,
        "process_rss_mib": rss_after_dag_mib,
        "hybrid_params": {"scratch_lanes": hp.scratch_lanes, "scratch_kib": hp.scratch_lanes * 64 / 1024, "memory_rounds": hp.memory_rounds, "compute_rounds": hp.compute_rounds},
        "evals_per_thread": evals_per_thread,
        "verify_latency_us": dist(single_us),
        "single_thread_hps": hps_1t,
        "multi_thread_count": threads,
        "multi_thread_hps": hps_nt,
        "sample_nonce_0_digest": first_digest.to_hex(),
    }));
}
