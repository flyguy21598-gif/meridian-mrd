//! meridian-audit: deterministic vector export, stress, fault, and replay harnesses.
mod common;
mod crypto_diff;
mod dst;
mod fuzz;
mod guardrails;
mod monetary_stress;
mod pow_repro;
mod pq_stress;
mod replay;
mod storm;
mod vectors;
mod wal;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "meridian-audit")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Export golden consensus vectors (JSON) for the independent Python oracle.
    Vectors {
        #[arg(long, default_value = "artifacts/differential/rust_vectors.json")]
        out: String,
    },
    /// Export Ed25519, ML-DSA-65, address, and keystore vectors for Python differential checks.
    CryptoVectors {
        #[arg(long, default_value = "artifacts/differential/rust_crypto_vectors.json")]
        out: String,
    },
    /// Verify foreign signatures produced by Python libraries.
    VerifyForeign {
        #[arg(long)]
        input: String,
        #[arg(long)]
        out: String,
    },
    /// Decrypt a foreign EncryptedKeystore produced by Python.
    KeystoreDecrypt {
        #[arg(long)]
        input: String,
        #[arg(long)]
        passphrase: String,
        #[arg(long)]
        expected_seed_hex: String,
    },
    /// Header/block-storm & orphan-flood benchmark.
    Storm {
        #[arg(long, default_value = "artifacts/storm/storm_report.json")]
        out: String,
        #[arg(long, default_value_t = 5)]
        secs: u64,
    },
    /// SQLite WAL checkpoint & contention benchmark across all 4 policies.
    WalBench {
        #[arg(long, default_value = "artifacts/wal/wal_bench.json")]
        out: String,
        #[arg(long, default_value_t = 1000)]
        commits: usize,
        #[arg(long, default_value_t = 50)]
        churn: usize,
    },
    /// Internal child process for SIGKILL WAL fault-injection.
    WalChild {
        #[arg(long)]
        db: String,
        #[arg(long)]
        policy: String,
        #[arg(long)]
        seed: u64,
    },
    /// Multi-seed SIGKILL crash + WAL/raw-copy/VACUUM-backup fault harness.
    WalFault {
        #[arg(long, default_value = "artifacts/wal/wal_fault.json")]
        out: String,
        #[arg(long, default_value_t = 10)]
        seeds: usize,
    },
    /// Hybrid PQ (Ed25519 + ML-DSA-65) witness/block/mempool/P2P stress benchmark.
    PqStress {
        #[arg(long, default_value = "artifacts/pq/pq_stress.json")]
        out: String,
    },
    /// 100-year correlated fee-demand/key-loss stress suite for HybridBoundedTail.
    MonetaryStress {
        #[arg(long, default_value = "artifacts/monetary/monetary_stress.json")]
        out_json: String,
        #[arg(long, default_value = "artifacts/monetary/monetary_stress.csv")]
        out_csv: String,
        #[arg(long, default_value_t = 50)]
        seeds: usize,
    },
    /// Benchmark mrd-hybrid at real Mainnet spec parameters (1 GiB DAG, 128 KiB scratchpad).
    MainnetPowBench {
        #[arg(long, default_value = "artifacts/pow/mainnet_1gib_bench.json")]
        out: String,
        #[arg(long, default_value_t = 500)]
        evals: usize,
    },
    /// Bit-identical mrd-hybrid reproducibility across 1/2/3/4 threads.
    PowRepro {
        #[arg(long, default_value = "artifacts/pow/pow_repro.json")]
        out: String,
        #[arg(long, default_value_t = 4096)]
        nonces: usize,
    },
    /// Deterministic seeded fuzzing & property-testing harness across parsers, framing, Golay, and DynastyVault.
    Fuzz {
        #[arg(long, default_value = "artifacts/fuzz/fuzz_report.json")]
        out: String,
        #[arg(long, default_value_t = 5000)]
        iters: usize,
        #[arg(long, default_value_t = 20261224)]
        seed: u64,
    },
    /// Static source-code guardrail audit across consensus crates.
    Guardrails {
        #[arg(long, default_value = "artifacts/guardrails/guardrails_report.json")]
        out: String,
        #[arg(long, default_value = ".")]
        repo_root: String,
    },
    /// Record seeded partition, eclipse, and orphan-flood replay archives.
    ReplayRecord {
        #[arg(long, default_value = "artifacts/replay")]
        dir: String,
        #[arg(long, default_value_t = 8)]
        seeds: usize,
    },
    /// Replay every archived scenario byte-for-byte and check outcome SHA-256.
    ReplayVerify {
        #[arg(long, default_value = "artifacts/replay")]
        dir: String,
        #[arg(long, default_value = "artifacts/replay/replay_verify.json")]
        out: String,
    },
    /// TigerBeetle-style single-seed Deterministic Simulation Testing (partitions, packet drops, Byzantine blocks, node wipes).
    Dst {
        #[arg(long, default_value = "artifacts/dst/dst_report.json")]
        out: String,
        #[arg(long, default_value_t = 0x5150_2026)]
        seed: u64,
        #[arg(long, default_value_t = 8)]
        sweep: usize,
        #[arg(long, default_value_t = 6)]
        nodes: usize,
        #[arg(long, default_value_t = 36)]
        ticks: u64,
    },
}

fn main() {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Vectors { out } => vectors::run(&out),
        Cmd::CryptoVectors { out } => crypto_diff::export_crypto_vectors(&out),
        Cmd::VerifyForeign { input, out } => crypto_diff::verify_foreign(&input, &out),
        Cmd::KeystoreDecrypt { input, passphrase, expected_seed_hex } => {
            crypto_diff::keystore_decrypt(&input, &passphrase, &expected_seed_hex)
        }
        Cmd::Storm { out, secs } => storm::run(&out, secs),
        Cmd::WalBench { out, commits, churn } => wal::run_bench(&out, commits, churn),
        Cmd::WalChild { db, policy, seed } => wal::run_child(&db, &policy, seed),
        Cmd::WalFault { out, seeds } => wal::run_fault(&out, seeds),
        Cmd::PqStress { out } => pq_stress::run(&out),
        Cmd::MonetaryStress { out_json, out_csv, seeds } => monetary_stress::run(&out_json, &out_csv, seeds),
        Cmd::MainnetPowBench { out, evals } => pow_repro::run_mainnet_1gib(&out, evals),
        Cmd::PowRepro { out, nonces } => pow_repro::run(&out, nonces),
        Cmd::Fuzz { out, iters, seed } => fuzz::run(&out, iters, seed),
        Cmd::Guardrails { out, repo_root } => guardrails::run(&out, &repo_root),
        Cmd::ReplayRecord { dir, seeds } => replay::run_record(&dir, seeds),
        Cmd::ReplayVerify { dir, out } => replay::run_verify(&dir, &out),
        Cmd::Dst { out, seed, sweep, nodes, ticks } => dst::run(&out, seed, sweep, nodes, ticks),
    }
}
