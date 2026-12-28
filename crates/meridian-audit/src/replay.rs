//! Deterministic seeded P2P partition, eclipse, and orphan-flood replay harness.
//! Archives raw blocks, delivery schedule, seed, binary hash, and byte-exact outcome.
use crate::common::*;
use meridian_core::{Block, Blockchain, ChainParams};
use meridian_crypto::{hash_domain, Keypair, Network};
use meridian_pow::PowAlgorithm;
use rand::Rng;
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::path::Path;

#[derive(Serialize, Deserialize, Clone)]
struct DeliveryEvent {
    node: usize,
    block_index: usize,
    peer: String,
    now_unix: u64,
}

#[derive(Serialize, Deserialize)]
struct ArchiveMeta {
    scenario: String,
    seed: u64,
    num_nodes: usize,
    binary_sha256: String,
    genesis_timestamp: u64,
    #[serde(default = "default_preset")]
    preset: String,
    #[serde(default = "default_coinbase_maturity")]
    coinbase_maturity: u64,
    #[serde(default = "default_address_hrp")]
    address_hrp: String,
    #[serde(default = "default_genesis_bits")]
    genesis_bits: u32,
}

fn default_preset() -> String { "fast-test".into() }
fn default_coinbase_maturity() -> u64 { ChainParams::fast_test().coinbase_maturity }
fn default_address_hrp() -> String { ChainParams::fast_test().network.hrp().into() }
fn default_genesis_bits() -> u32 { ChainParams::fast_test().initial_bits }

#[derive(Serialize, Deserialize, PartialEq, Eq, Debug)]
struct NodeOutcome {
    node: usize,
    tip_hash: String,
    tip_height: u64,
    cum_work: String,
    utxo_count: usize,
    total_supply_arcs: u64,
    utxo_digest_sha256: String,
    orphan_pool_len: usize,
    reorg_count: u64,
}

#[derive(Serialize, Deserialize, PartialEq, Eq, Debug)]
struct ReplayOutcome {
    scenario: String,
    seed: u64,
    delivery_codes: Vec<String>,
    nodes: Vec<NodeOutcome>,
    all_nodes_converged: bool,
}

fn utxo_digest(chain: &Blockchain) -> String {
    let utxos = chain.storage.all_utxos().unwrap();
    let canonical = serde_json::to_vec(&utxos).unwrap();
    sha256_hex(&canonical)
}

fn mine_on(chain: &mut Blockchain, addr: &meridian_crypto::Address, extra: u64, ts_override: u64) -> Block {
    let mut tpl = chain.build_block_template(addr.clone(), PowAlgorithm::Hybrid, 0, extra).unwrap();
    tpl.header.timestamp = ts_override;
    let blk = mine_block(chain, tpl);
    chain.submit_block_with_time(blk.clone(), ts_override).unwrap();
    blk
}

fn execute_schedule(num_nodes: usize, blocks: &[Block], schedule: &[DeliveryEvent], scenario: &str, seed: u64) -> ReplayOutcome {
    let params = ChainParams::fast_test();
    let mut nodes: Vec<Blockchain> = (0..num_nodes)
        .map(|_| Blockchain::open_in_memory(params.clone()).unwrap())
        .collect();
    let mut codes = Vec::with_capacity(schedule.len());
    for ev in schedule {
        let blk = blocks[ev.block_index].clone();
        let code = match nodes[ev.node].submit_block_from(blk, ev.now_unix, Some(&ev.peer)) {
            Ok(acc) => format!("OK:h={}:tip={}:reorg={}:orphans={}", acc.height, acc.is_new_tip, acc.reorg_occurred, acc.orphans_connected),
            Err(e) => {
                let s = e.to_string();
                if s.contains("already known") { "DUP".into() }
                else if s.contains("unknown parent") { "ORPHAN_BUFFERED".into() }
                else if s.contains("orphan block rejected") { "ORPHAN_REJECTED".into() }
                else { format!("ERR:{}", s.chars().take(48).collect::<String>()) }
            }
        };
        codes.push(code);
    }
    let mut node_outs = Vec::with_capacity(num_nodes);
    for (i, n) in nodes.iter().enumerate() {
        let tip = n.tip_meta().unwrap();
        let (sup, cnt) = n.storage.total_utxo_supply().unwrap();
        node_outs.push(NodeOutcome {
            node: i,
            tip_hash: tip.hash.to_hex(),
            tip_height: tip.height,
            cum_work: tip.cum_work.to_string(),
            utxo_count: cnt,
            total_supply_arcs: sup,
            utxo_digest_sha256: utxo_digest(n),
            orphan_pool_len: n.orphan_stats().0,
            reorg_count: n.storage.get_reorg_count().unwrap(),
        });
    }
    let first_hash = &node_outs[0].tip_hash;
    let first_utxo = &node_outs[0].utxo_digest_sha256;
    let converged = node_outs.iter().all(|o| &o.tip_hash == first_hash && &o.utxo_digest_sha256 == first_utxo);
    ReplayOutcome { scenario: scenario.into(), seed, delivery_codes: codes, nodes: node_outs, all_nodes_converged: converged }
}

fn build_scenario(scenario: &str, seed: u64) -> (usize, Vec<Block>, Vec<DeliveryEvent>) {
    let mut rng = ChaCha20Rng::seed_from_u64(seed ^ 0x5245_504C_4159_0000);
    let params = ChainParams::fast_test();
    let base_ts = params.genesis_timestamp + 10;
    let mut blocks: Vec<Block> = Vec::new();
    let mut sched: Vec<DeliveryEvent> = Vec::new();
    let miner_a = Keypair::from_secret_bytes(&[seed as u8; 32]).address(Network::Testnet);
    let miner_b = Keypair::from_secret_bytes(&[(seed.wrapping_add(77)) as u8; 32]).address(Network::Testnet);

    match scenario {
        "partition" => {
            // 3 nodes. Common base (2 blocks), then partition: Branch A mines 3..4 blocks, Branch B mines 5..6 blocks,
            // then partition heals and all 3 nodes must converge on the heavier branch via atomic reorg.
            let mut ca = Blockchain::open_in_memory(params.clone()).unwrap();
            let mut cb = Blockchain::open_in_memory(params.clone()).unwrap();
            let mut ts = base_ts;
            for i in 0..2u64 {
                ts += 2;
                let b = mine_on(&mut ca, &miner_a, i, ts);
                cb.submit_block_with_time(b.clone(), ts).unwrap();
                let idx = blocks.len();
                blocks.push(b);
                for n in 0..3 {
                    sched.push(DeliveryEvent { node: n, block_index: idx, peer: "sync".into(), now_unix: ts });
                }
            }
            let len_a = rng.gen_range(2..=3);
            let len_b = len_a + rng.gen_range(2..=3);
            let mut a_idxs = Vec::new();
            let mut ts_a = ts;
            for i in 0..len_a {
                ts_a += 2;
                let b = mine_on(&mut ca, &miner_a, 100 + i, ts_a);
                let idx = blocks.len();
                blocks.push(b);
                a_idxs.push((idx, ts_a));
                // Node 0 and Node 1 are on Partition A
                sched.push(DeliveryEvent { node: 0, block_index: idx, peer: "partA".into(), now_unix: ts_a });
                sched.push(DeliveryEvent { node: 1, block_index: idx, peer: "partA".into(), now_unix: ts_a });
            }
            let mut b_idxs = Vec::new();
            let mut ts_b = ts;
            for i in 0..len_b {
                ts_b += 2;
                let b = mine_on(&mut cb, &miner_b, 200 + i, ts_b);
                let idx = blocks.len();
                blocks.push(b);
                b_idxs.push((idx, ts_b));
                // Node 2 is on Partition B
                sched.push(DeliveryEvent { node: 2, block_index: idx, peer: "partB".into(), now_unix: ts_b });
            }
            let heal_ts = ts_a.max(ts_b) + 2;
            // Partition heals: cross-deliver all blocks
            for (idx, _) in &b_idxs {
                sched.push(DeliveryEvent { node: 0, block_index: *idx, peer: "heal".into(), now_unix: heal_ts });
                sched.push(DeliveryEvent { node: 1, block_index: *idx, peer: "heal".into(), now_unix: heal_ts });
            }
            for (idx, _) in &a_idxs {
                sched.push(DeliveryEvent { node: 2, block_index: *idx, peer: "heal".into(), now_unix: heal_ts });
            }
            (3, blocks, sched)
        }
        "eclipse" => {
            // Victim (node 1) is fed only a shorter attacker fork (2 blocks) while honest node 0 advances 5 blocks;
            // then eclipse breaks and victim reconnects to honest peer and reorgs to honest tip.
            let mut honest = Blockchain::open_in_memory(params.clone()).unwrap();
            let mut attacker = Blockchain::open_in_memory(params.clone()).unwrap();
            let ts = base_ts;
            let b0 = mine_on(&mut honest, &miner_a, 1, ts);
            attacker.submit_block_with_time(b0.clone(), ts).unwrap();
            blocks.push(b0);
            for n in 0..2 {
                sched.push(DeliveryEvent { node: n, block_index: 0, peer: "init".into(), now_unix: ts });
            }
            let mut h_idxs = Vec::new();
            let mut ts_h = ts;
            let h_len = rng.gen_range(4..=6);
            for i in 0..h_len {
                ts_h += 2;
                let b = mine_on(&mut honest, &miner_a, 10 + i, ts_h);
                let idx = blocks.len();
                blocks.push(b);
                h_idxs.push(idx);
                sched.push(DeliveryEvent { node: 0, block_index: idx, peer: "honest".into(), now_unix: ts_h });
            }
            let mut ts_e = ts;
            for i in 0..2u64 {
                ts_e += 2;
                let b = mine_on(&mut attacker, &miner_b, 50 + i, ts_e);
                let idx = blocks.len();
                blocks.push(b);
                sched.push(DeliveryEvent { node: 1, block_index: idx, peer: "eclipse_attacker".into(), now_unix: ts_e });
            }
            // Eclipse breaks: honest chain delivered to victim
            let break_ts = ts_h.max(ts_e) + 2;
            for idx in h_idxs {
                sched.push(DeliveryEvent { node: 1, block_index: idx, peer: "honest_recovery".into(), now_unix: break_ts });
            }
            (2, blocks, sched)
        }
        "orphan_flood" => {
            // Honest chain of 4 blocks delivered out-of-order interleaved with 40 attacker orphan blocks from one peer
            // (exceeding per-peer quota 16) + far-future height orphans. Node 0 (clean) and Node 1 (under flood) must converge.
            let mut ref_c = Blockchain::open_in_memory(params.clone()).unwrap();
            let mut ts = base_ts;
            let mut honest_idxs = Vec::new();
            for i in 0..4u64 {
                ts += 2;
                let b = mine_on(&mut ref_c, &miner_a, i, ts);
                let idx = blocks.len();
                blocks.push(b);
                honest_idxs.push(idx);
                sched.push(DeliveryEvent { node: 0, block_index: idx, peer: "honest".into(), now_unix: ts });
            }
            let template = blocks[0].clone();
            let mut flood_idxs = Vec::new();
            for k in 0..40u64 {
                let mut o = template.clone();
                o.header.prev_hash = hash_domain("replay/orphan", &(seed * 1000 + k).to_le_bytes());
                o.header.height = if k % 5 == 0 { 5000 } else { 3 };
                let idx = blocks.len();
                blocks.push(o);
                flood_idxs.push(idx);
            }
            // Deliver honest blocks 3, 2, 1 (reverse) to node 1 interleaved with orphan flood, then block 0 to trigger cascade!
            let flood_ts = ts + 2;
            for &fi in &flood_idxs[..20] {
                sched.push(DeliveryEvent { node: 1, block_index: fi, peer: "flood_attacker".into(), now_unix: flood_ts });
            }
            sched.push(DeliveryEvent { node: 1, block_index: honest_idxs[3], peer: "honest".into(), now_unix: flood_ts });
            sched.push(DeliveryEvent { node: 1, block_index: honest_idxs[2], peer: "honest".into(), now_unix: flood_ts });
            for &fi in &flood_idxs[20..] {
                sched.push(DeliveryEvent { node: 1, block_index: fi, peer: "flood_attacker".into(), now_unix: flood_ts });
            }
            sched.push(DeliveryEvent { node: 1, block_index: honest_idxs[1], peer: "honest".into(), now_unix: flood_ts });
            sched.push(DeliveryEvent { node: 1, block_index: honest_idxs[0], peer: "honest".into(), now_unix: flood_ts });
            (2, blocks, sched)
        }
        other => panic!("unknown scenario {other}"),
    }
}

pub fn run_record(dir: &str, seeds: usize) {
    let base = Path::new(dir);
    std::fs::create_dir_all(base).unwrap();
    let bin_sha = binary_sha256();
    let mut index = Vec::new();

    for scenario in ["partition", "eclipse", "orphan_flood"] {
        for seed in 1..=(seeds as u64) {
            let case_dir = base.join(format!("{scenario}_seed_{seed}"));
            std::fs::create_dir_all(&case_dir).unwrap();
            let (num_nodes, blocks, sched) = build_scenario(scenario, seed);
            let outcome = execute_schedule(num_nodes, &blocks, &sched, scenario, seed);
            assert!(outcome.all_nodes_converged, "nodes failed to converge in {scenario} seed {seed}");

            let p = ChainParams::fast_test();
            let meta = ArchiveMeta {
                scenario: scenario.into(),
                seed,
                num_nodes,
                binary_sha256: bin_sha.clone(),
                genesis_timestamp: p.genesis_timestamp,
                preset: "fast-test".into(),
                coinbase_maturity: p.coinbase_maturity,
                address_hrp: p.network.hrp().into(),
                genesis_bits: p.initial_bits,
            };
            let meta_bytes = serde_json::to_vec_pretty(&meta).unwrap();
            let blocks_bytes = serde_json::to_vec_pretty(&blocks).unwrap();
            let sched_bytes = serde_json::to_vec_pretty(&sched).unwrap();
            let outcome_bytes = serde_json::to_vec_pretty(&outcome).unwrap();

            std::fs::write(case_dir.join("meta.json"), &meta_bytes).unwrap();
            std::fs::write(case_dir.join("blocks.json"), &blocks_bytes).unwrap();
            std::fs::write(case_dir.join("schedule.json"), &sched_bytes).unwrap();
            std::fs::write(case_dir.join("outcome.json"), &outcome_bytes).unwrap();

            index.push(json!({
                "case": format!("{scenario}_seed_{seed}"),
                "scenario": scenario,
                "seed": seed,
                "converged": outcome.all_nodes_converged,
                "tip_height": outcome.nodes[0].tip_height,
                "utxo_digest_sha256": outcome.nodes[0].utxo_digest_sha256,
                "outcome_sha256": sha256_hex(&outcome_bytes),
                "blocks_sha256": sha256_hex(&blocks_bytes),
                "schedule_sha256": sha256_hex(&sched_bytes),
            }));
        }
    }
    write_json(&base.join("replay_index.json").to_string_lossy(), &json!({
        "binary_sha256": bin_sha,
        "cases_recorded": index.len(),
        "cases": index,
    }));
}

pub fn run_verify(dir: &str, out: &str) {
    let base = Path::new(dir);
    let idx: serde_json::Value = serde_json::from_slice(&std::fs::read(base.join("replay_index.json")).unwrap()).unwrap();
    let cases = idx["cases"].as_array().unwrap();
    let mut results = Vec::new();
    let mut matched = 0usize;

    for c in cases {
        let name = c["case"].as_str().unwrap();
        let case_dir = base.join(name);
        let meta: ArchiveMeta = serde_json::from_slice(&std::fs::read(case_dir.join("meta.json")).unwrap()).unwrap();
        let blocks: Vec<Block> = serde_json::from_slice(&std::fs::read(case_dir.join("blocks.json")).unwrap()).unwrap();
        let sched: Vec<DeliveryEvent> = serde_json::from_slice(&std::fs::read(case_dir.join("schedule.json")).unwrap()).unwrap();
        let expected_bytes = std::fs::read(case_dir.join("outcome.json")).unwrap();
        let expected_sha = sha256_hex(&expected_bytes);

        let actual = execute_schedule(meta.num_nodes, &blocks, &sched, &meta.scenario, meta.seed);
        let actual_bytes = serde_json::to_vec_pretty(&actual).unwrap();
        let actual_sha = sha256_hex(&actual_bytes);
        let ok = actual_sha == expected_sha && actual.all_nodes_converged;
        if ok {
            matched += 1;
        }
        results.push(json!({
            "case": name,
            "expected_outcome_sha256": expected_sha,
            "actual_outcome_sha256": actual_sha,
            "byte_identical": ok,
        }));
    }
    let all_ok = matched == cases.len();
    write_json(out, &json!({
        "binary_sha256": binary_sha256(),
        "total_cases": cases.len(),
        "byte_identical_matches": matched,
        "all_verified": all_ok,
        "results": results,
    }));
    assert!(all_ok, "replay verification failed: {matched}/{} matched", cases.len());
}
