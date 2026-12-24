use meridian_crypto::{hash_domain, hash_domain_parts, compute_merkle_root, xof_domain, Hash256};
use meridian_monetary::consensus_block_subsidy;
use meridian_pow::*;
use serde_json::{json, Value};

pub fn run(out: &str) {
    let mut v = serde_json::Map::new();

    // hashing
    let mut h = vec![];
    for (d, data) in [("a", &b""[..]), ("meridian/test", b"hello"), ("x", &[7u8; 300][..])] {
        let mut xo = [0u8; 100];
        xof_domain(d, data, &mut xo);
        h.push(json!({"domain": d, "data": hex::encode(data), "hash": hash_domain(d, data).to_hex(),
            "parts": hash_domain_parts(d, &[data, b"zz"]).to_hex(), "xof100": hex::encode(xo)}));
    }
    v.insert("hash".into(), Value::Array(h));

    // merkle sizes 0..=13
    let mut m = vec![];
    for n in 0..=13usize {
        let items: Vec<Hash256> = (0..n).map(|i| hash_domain("test/item", &(i as u64).to_le_bytes())).collect();
        m.push(json!({"n": n, "root": compute_merkle_root(&items).to_hex()}));
    }
    v.insert("merkle".into(), Value::Array(m));

    // bits -> target / work
    let mut bits_list: Vec<u32> = vec![0x200f_ffff, 0x1f0f_ffff, 0x1d00_ffff, 0x1c00_ffff, 0x1b04_864c,
        0x1900_ffff, 0x1a00_ffff, 0x1800_ffff, 0x1700_ffff, 0x1500_1234, 0x1200_ffff, 0x0f00_ffff,
        0x0a12_3456, 0x0400_7fff, 0x0300_7fff, 0x0200_7fff, 0x0100_007f, 0x2100_ffff, 0x1f00_0001, 0x1e7f_ffff];
    for e in 4u32..=0x20 { bits_list.push((e << 24) | 0x0012_3456); }
    let mut t = vec![];
    for &b in &bits_list {
        let target = bits_to_target(b);
        t.push(json!({"bits": b, "target": hex::encode(target), "roundtrip": target_to_bits(&target),
            "work": block_work(b).to_string()}));
    }
    v.insert("targets".into(), Value::Array(t));

    // LWMA cases (target_spacing 60, window 30), deterministic pseudo-random histories
    let mut cases = vec![];
    let mut seed = 0x1234_5678_9abc_def0u64;
    let mut rnd = move || { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; seed };
    let base_bits = [0x1f0f_ffffu32, 0x1d00_ffff, 0x1a7f_ffff, 0x1900_ffff, 0x1a00_8000, 0x1b12_3456, 0x1c7f_ff00, 0x1800_ffff];
    for (ci, &bb) in base_bits.iter().enumerate() {
        for len in [3usize, 10, 32] {
            let mut ts = 1_700_000_000u64;
            let mut hist = vec![];
            for i in 0..len {
                ts += 1 + rnd() % 150;
                // vary bits slightly so limbs differ
                let b = if i % 3 == 0 { bb } else { bb.wrapping_sub((rnd() % 5) as u32) | (bb & 0xff00_0000) };
                hist.push((ts, b));
            }
            let nb = compute_next_bits_lwma(&hist, 60, 30, MAX_TARGET_BITS);
            cases.push(json!({"id": format!("c{ci}_{len}"), "hist": hist, "spacing": 60, "window": 30,
                "max_bits": MAX_TARGET_BITS, "next_bits": nb}));
        }
    }
    v.insert("lwma".into(), Value::Array(cases));

    // subsidy
    let mut s = vec![];
    let mut heights = vec![0u64, 1, 2, 262_800, 262_801, 262_802, 525_601, 10_000_000, 52_560_000, 52_560_001];
    for e in [10u64, 50, 100, 150, 200, 201, 250] { heights.push(e * 262_800 + 1); }
    for &hh in &heights {
        for fees in [0u64, 1, 75_000_000, 149_999_999, 150_000_000, 10_000_000_000] {
            s.push(json!({"height": hh, "fees": fees, "subsidy": consensus_block_subsidy(hh, fees)}));
        }
    }
    v.insert("subsidy".into(), Value::Array(s));

    // hybrid PoW digests on fast_test DAG
    let cfg = PowConfig::testnet_default();
    let boundary = Hash256::ZERO;
    let seed_h = EpochDag::derive_seed(0, &boundary);
    let dag = EpochDag::generate(0, seed_h, 512);
    let commit = hash_domain("audit/commit", b"golden");
    let mut p = vec![];
    for nonce in [0u64, 1, 2, 3, 255, 65_536, u64::MAX] {
        let (d, _) = evaluate_pow(PowAlgorithm::Hybrid, &commit, nonce, &dag, &cfg);
        p.push(json!({"nonce": nonce, "digest": d.to_hex()}));
    }
    v.insert("pow".into(), json!({"seed": seed_h.to_hex(), "dag_kib": 512, "commit": commit.to_hex(),
        "scratch_lanes": cfg.hybrid.scratch_lanes, "memory_rounds": cfg.hybrid.memory_rounds,
        "compute_rounds": cfg.hybrid.compute_rounds, "digests": p}));

    std::fs::create_dir_all(std::path::Path::new(out).parent().unwrap()).ok();
    std::fs::write(out, serde_json::to_string_pretty(&Value::Object(v)).unwrap()).unwrap();
    println!("wrote {out}");
}
