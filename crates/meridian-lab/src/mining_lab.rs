use meridian_crypto::{benchmark_signature_schemes, hash_domain, Hash256, PqBenchmarkResult};
use meridian_pow::{
    eval_hybrid_with_scratch, eval_memdag, eval_vwork, EpochDag, HybridParams, HybridScratchpad,
    MemDagParams, PowAlgorithm, VWorkParams,
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MiningSweepRecord {
    pub config_id: String,
    pub algorithm: String,
    pub dag_size_kib: usize,
    pub param_primary: usize,
    pub param_secondary: usize,
    pub threads: usize,
    pub total_attempts: u64,
    pub elapsed_secs: f64,
    pub hashes_per_sec: f64,
    pub verify_time_us: f64,
    pub memory_footprint_kib: usize,
    pub dag_build_ms: f64,
    pub energy_est_j_per_kh: f64,
    pub reproducible_digest_match: bool,
    pub sample_digest_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MiningLabReport {
    pub hardware_threads: usize,
    pub cpu_model: String,
    pub sweeps: Vec<MiningSweepRecord>,
    pub pq_benchmarks: Vec<PqBenchmarkResult>,
}

fn read_cpu_model() -> String {
    if let Ok(txt) = fs::read_to_string("/proc/cpuinfo") {
        for line in txt.lines() {
            if line.starts_with("model name") {
                if let Some((_, val)) = line.split_once(':') {
                    return val.trim().to_string();
                }
            }
        }
    }
    "Unknown x86_64 CPU".to_string()
}

/// Run real multi-threaded & parameter-sweep benchmarks across all 3 candidate PoW algorithms
/// plus NIST post-quantum signature benchmarks.
pub fn run_mining_lab(out_dir: &Path) -> MiningLabReport {
    let hw_threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2);
    let cpu_model = read_cpu_model();
    let commitment = hash_domain("meridian/lab/pow-bench/v1", b"deterministic-header-seed-2026");
    let epoch_seed = EpochDag::derive_seed(0, &Hash256::ZERO);

    let mut sweeps = Vec::new();
    let mut cfg_idx = 1usize;

    // Pre-build DAGs at 3 memory sizes: 1 MiB, 4 MiB, 16 MiB
    let dag_sizes = [1024usize, 4096usize, 16384usize];
    let mut dags: Vec<(usize, Arc<EpochDag>, f64)> = Vec::new();
    for &sz in &dag_sizes {
        let t0 = Instant::now();
        let dag = Arc::new(EpochDag::generate(0, epoch_seed, sz));
        let build_ms = t0.elapsed().as_secs_f64() * 1000.0;
        dags.push((sz, dag, build_ms));
    }

    let thread_counts: Vec<usize> = if hw_threads >= 4 {
        vec![1, 2, 4]
    } else if hw_threads >= 2 {
        vec![1, 2]
    } else {
        vec![1]
    };

    // Estimate nominal CPU package power (W) for rough J/kH relative comparison (~15W/core Xeon vCPU)
    let watts_per_thread = 15.0f64;

    // 1. Candidate A: MeridianMemoryDAG (mrd-memdag) sweep (3 DAG sizes x 2 walk lengths x thread counts = 18 configs)
    for (dag_kib, dag, build_ms) in &dags {
        for &walk_steps in &[32usize, 64usize] {
            for &threads in &thread_counts {
                let iters_per_thread = 1200u64;
                let params = MemDagParams { walk_steps };
                let t0 = Instant::now();
                let mut handles = Vec::new();
                for t in 0..threads {
                    let d = dag.clone();
                    handles.push(std::thread::spawn(move || {
                        let base = (t as u64) * 1_000_000;
                        let mut last = Hash256::ZERO;
                        for i in 0..iters_per_thread {
                            last = eval_memdag(&commitment, base + i, &d, params);
                        }
                        last
                    }));
                }
                for h in handles {
                    let _ = h.join().unwrap();
                }
                let elapsed = t0.elapsed().as_secs_f64();
                let total_attempts = iters_per_thread * threads as u64;
                let hps = total_attempts as f64 / elapsed;

                // Single-attempt verification latency & reproducibility
                let tv = Instant::now();
                let d1 = eval_memdag(&commitment, 42, dag, params);
                let verify_us = tv.elapsed().as_secs_f64() * 1e6;
                let d2 = eval_memdag(&commitment, 42, dag, params);

                sweeps.push(MiningSweepRecord {
                    config_id: format!("POW-{cfg_idx:03}"),
                    algorithm: PowAlgorithm::MemoryDag.name().to_string(),
                    dag_size_kib: *dag_kib,
                    param_primary: walk_steps,
                    param_secondary: 0,
                    threads,
                    total_attempts,
                    elapsed_secs: elapsed,
                    hashes_per_sec: hps,
                    verify_time_us: verify_us,
                    memory_footprint_kib: *dag_kib,
                    dag_build_ms: *build_ms,
                    energy_est_j_per_kh: (watts_per_thread * threads as f64) / (hps / 1000.0),
                    reproducible_digest_match: d1 == d2,
                    sample_digest_hex: d1.to_hex(),
                });
                cfg_idx += 1;
            }
        }
    }

    // 2. Candidate B: MeridianVerifiableWork (mrd-vwork) sweep (3 seq lengths x 2 intervals x thread counts = 18 configs)
    for &seq_steps in &[128usize, 256usize, 512usize] {
        for &interval in &[16usize, 32usize] {
            for &threads in &thread_counts {
                let iters_per_thread = if seq_steps >= 512 { 400u64 } else { 800u64 };
                let params = VWorkParams {
                    seq_steps,
                    checkpoint_interval: interval,
                };
                let t0 = Instant::now();
                let mut handles = Vec::new();
                for t in 0..threads {
                    handles.push(std::thread::spawn(move || {
                        let base = (t as u64) * 1_000_000;
                        let mut last = Hash256::ZERO;
                        for i in 0..iters_per_thread {
                            let (d, _) = eval_vwork(&commitment, base + i, params);
                            last = d;
                        }
                        last
                    }));
                }
                for h in handles {
                    let _ = h.join().unwrap();
                }
                let elapsed = t0.elapsed().as_secs_f64();
                let total_attempts = iters_per_thread * threads as u64;
                let hps = total_attempts as f64 / elapsed;

                let tv = Instant::now();
                let (d1, p1) = eval_vwork(&commitment, 42, params);
                let verify_us = tv.elapsed().as_secs_f64() * 1e6;
                let (d2, p2) = eval_vwork(&commitment, 42, params);

                sweeps.push(MiningSweepRecord {
                    config_id: format!("POW-{cfg_idx:03}"),
                    algorithm: PowAlgorithm::VerifiableWork.name().to_string(),
                    dag_size_kib: 0,
                    param_primary: seq_steps,
                    param_secondary: interval,
                    threads,
                    total_attempts,
                    elapsed_secs: elapsed,
                    hashes_per_sec: hps,
                    verify_time_us: verify_us,
                    memory_footprint_kib: 4 * threads, // tiny stack/checkpoint footprint
                    dag_build_ms: 0.0,
                    energy_est_j_per_kh: (watts_per_thread * threads as f64) / (hps / 1000.0),
                    reproducible_digest_match: d1 == d2 && p1 == p2,
                    sample_digest_hex: d1.to_hex(),
                });
                cfg_idx += 1;
            }
        }
    }

    // 3. Candidate C: MeridianHybridProof (mrd-hybrid) sweep (3 DAG sizes x 2 scratchpad/round configs x thread counts = 18 configs)
    for (dag_kib, dag, build_ms) in &dags {
        for &(scratch_lanes, mem_rounds, comp_rounds) in
            &[(256usize, 24usize, 12usize), (512usize, 32usize, 16usize)]
        {
            for &threads in &thread_counts {
                let iters_per_thread = if scratch_lanes >= 512 { 350u64 } else { 600u64 };
                let params = HybridParams {
                    scratch_lanes,
                    memory_rounds: mem_rounds,
                    compute_rounds: comp_rounds,
                };
                let t0 = Instant::now();
                let mut handles = Vec::new();
                for t in 0..threads {
                    let d = dag.clone();
                    handles.push(std::thread::spawn(move || {
                        let base = (t as u64) * 1_000_000;
                        let mut scratch = HybridScratchpad::new(params.scratch_lanes);
                        let mut last = Hash256::ZERO;
                        for i in 0..iters_per_thread {
                            last = eval_hybrid_with_scratch(
                                &commitment,
                                base + i,
                                &d,
                                params,
                                &mut scratch,
                            );
                        }
                        last
                    }));
                }
                for h in handles {
                    let _ = h.join().unwrap();
                }
                let elapsed = t0.elapsed().as_secs_f64();
                let total_attempts = iters_per_thread * threads as u64;
                let hps = total_attempts as f64 / elapsed;

                let mut scratch = HybridScratchpad::new(params.scratch_lanes);
                let tv = Instant::now();
                let d1 = eval_hybrid_with_scratch(&commitment, 42, dag, params, &mut scratch);
                let verify_us = tv.elapsed().as_secs_f64() * 1e6;
                let d2 = eval_hybrid_with_scratch(&commitment, 42, dag, params, &mut scratch);
                let scratch_kib = (scratch_lanes * 64) / 1024;

                sweeps.push(MiningSweepRecord {
                    config_id: format!("POW-{cfg_idx:03}"),
                    algorithm: PowAlgorithm::Hybrid.name().to_string(),
                    dag_size_kib: *dag_kib,
                    param_primary: scratch_kib,
                    param_secondary: mem_rounds + comp_rounds,
                    threads,
                    total_attempts,
                    elapsed_secs: elapsed,
                    hashes_per_sec: hps,
                    verify_time_us: verify_us,
                    memory_footprint_kib: *dag_kib + scratch_kib * threads,
                    dag_build_ms: *build_ms,
                    energy_est_j_per_kh: (watts_per_thread * threads as f64) / (hps / 1000.0),
                    reproducible_digest_match: d1 == d2,
                    sample_digest_hex: d1.to_hex(),
                });
                cfg_idx += 1;
            }
        }
    }

    // 4. NIST Post-Quantum & Classical Signature Benchmarks
    let pq_benchmarks = benchmark_signature_schemes();

    let report = MiningLabReport {
        hardware_threads: hw_threads,
        cpu_model,
        sweeps,
        pq_benchmarks,
    };

    fs::create_dir_all(out_dir).expect("create out_dir");
    fs::write(
        out_dir.join("mining_lab_report.json"),
        serde_json::to_string_pretty(&report).unwrap(),
    )
    .expect("write mining_lab_report.json");

    // Also emit clean CSV for plotting
    let mut csv = String::from(
        "config_id,algorithm,dag_size_kib,param_primary,param_secondary,threads,total_attempts,elapsed_secs,hashes_per_sec,verify_time_us,memory_footprint_kib,dag_build_ms,energy_est_j_per_kh,reproducible\n",
    );
    for s in &report.sweeps {
        csv.push_str(&format!(
            "{},{},{},{},{},{},{},{:.6},{:.2},{:.2},{},{:.3},{:.4},{}\n",
            s.config_id,
            s.algorithm,
            s.dag_size_kib,
            s.param_primary,
            s.param_secondary,
            s.threads,
            s.total_attempts,
            s.elapsed_secs,
            s.hashes_per_sec,
            s.verify_time_us,
            s.memory_footprint_kib,
            s.dag_build_ms,
            s.energy_est_j_per_kh,
            s.reproducible_digest_match
        ));
    }
    fs::write(out_dir.join("mining_sweeps.csv"), csv).expect("write mining_sweeps.csv");

    report
}
