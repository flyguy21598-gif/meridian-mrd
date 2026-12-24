use meridian_core::{Block, Blockchain};
use meridian_pow::{mine_nonce, PowAlgorithm};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::path::Path;

pub fn mine_block(chain: &mut Blockchain, mut blk: Block) -> Block {
    let dag = chain.get_or_build_dag(blk.header.height).unwrap();
    let algo = PowAlgorithm::from_u8(blk.header.pow_algo).unwrap();
    let commit = blk.header.pow_commitment();
    let res = mine_nonce(algo, &commit, blk.header.bits, &dag, &chain.params.pow_config, 0, 5_000_000, None)
        .expect("mine");
    blk.header.nonce = res.nonce;
    blk.header.aux_proof_hex = hex::encode(res.aux_proof);
    blk
}

pub fn pct(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx]
}

#[derive(Serialize, Clone, Debug)]
pub struct Dist {
    pub n: usize,
    pub mean: f64,
    pub p50: f64,
    pub p95: f64,
    pub p99: f64,
    pub max: f64,
}

pub fn dist(mut v: Vec<f64>) -> Dist {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let n = v.len();
    let mean = if n == 0 { 0.0 } else { v.iter().sum::<f64>() / n as f64 };
    Dist { n, mean, p50: pct(&v, 0.5), p95: pct(&v, 0.95), p99: pct(&v, 0.99), max: v.last().copied().unwrap_or(0.0) }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn sha256_file(p: &Path) -> String {
    sha256_hex(&std::fs::read(p).unwrap())
}

pub fn write_json<T: Serialize>(path: &str, v: &T) {
    if let Some(parent) = Path::new(path).parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, serde_json::to_string_pretty(v).unwrap()).unwrap();
    println!("wrote {path}");
}

/// utime+stime of this process in clock ticks (100 Hz on Linux).
pub fn cpu_ticks() -> u64 {
    let s = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let rest = s.rsplit(')').next().unwrap_or("");
    let f: Vec<&str> = rest.split_whitespace().collect();
    let ut: u64 = f.get(11).and_then(|x| x.parse().ok()).unwrap_or(0);
    let st: u64 = f.get(12).and_then(|x| x.parse().ok()).unwrap_or(0);
    ut + st
}

#[allow(dead_code)]
pub fn rss_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .unwrap_or_default()
        .lines()
        .find(|l| l.starts_with("VmRSS:"))
        .and_then(|l| l.split_whitespace().nth(1)?.parse().ok())
        .unwrap_or(0)
}

pub fn binary_sha256() -> String {
    sha256_file(&std::env::current_exe().unwrap())
}
