//! TigerBeetle / FoundationDB-style Single-Seed Deterministic Simulation Testing (DST).
//!
//! Runs `N` real in-memory `meridian_core::Blockchain` instances inside a single deterministic
//! discrete-event loop driven solely by `ChaCha20Rng::seed_from_u64(seed)`.
//! Simulates:
//! - Deterministic packet latency, reordering, and random packet drops
//! - Scheduled mid-run network partitions and heals (forcing multi-block reorgs)
//! - Byzantine block injection (coinbase inflation, zero-value coinbase outputs, wrong-network outputs)
//! - Node crash/wipe + full IBD catch-up from surviving peers
//! - Bit-identical reproducibility check: re-running the same seed produces the exact same tip & UTXO digest.

use crate::common::{mine_block, sha256_hex, write_json};
use meridian_core::{Block, Blockchain, ChainParams, Transaction, TxOutput, Witness};
use meridian_crypto::{Address, Keypair, Network};
use meridian_monetary::consensus_block_subsidy;
use meridian_pow::PowAlgorithm;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;
use serde::Serialize;

#[derive(Clone)]
struct InFlightBlock {
    deliver_tick: u64,
    to_node: usize,
    block: Block,
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct DstSeedOutcome {
    pub seed: u64,
    pub nodes: usize,
    pub ticks: u64,
    pub blocks_mined: u64,
    pub packets_dropped: u64,
    pub byzantine_injected: u64,
    pub byzantine_rejected: u64,
    pub node_wipes: u64,
    pub reorgs_observed: u64,
    pub final_height: u64,
    pub final_tip_hash: String,
    pub final_cum_work: String,
    pub final_supply_arcs: u64,
    pub final_utxo_digest: String,
    pub all_nodes_converged: bool,
    pub all_utxo_digests_match: bool,
    pub supply_conserved: bool,
    pub passed: bool,
}

#[derive(Serialize, Debug)]
struct DstReport {
    base_seed: u64,
    sweep_count: usize,
    nodes_per_run: usize,
    ticks_per_run: u64,
    determinism_verified: bool,
    all_passed: bool,
    runs: Vec<DstSeedOutcome>,
}

fn utxo_digest(chain: &Blockchain) -> String {
    let mut rows = chain.storage.all_utxos().unwrap();
    rows.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    let bytes = serde_json::to_vec(&rows).unwrap();
    sha256_hex(&bytes)
}

/// Deterministic keypair derived solely from `rng` (no OS entropy) so every DST run is 100% reproducible.
fn det_keypair(rng: &mut ChaCha20Rng) -> Keypair {
    let mut seed = [0u8; 32];
    rng.fill(&mut seed);
    Keypair::from_secret_bytes(&seed)
}

/// Mine a deterministic block with explicit simulated timestamp (no wall-clock dependency).
fn mine_deterministic_block(
    chain: &mut Blockchain,
    miner_addr: Address,
    sim_ts: u64,
    extra_nonce: u64,
) -> Block {
    let mut tpl = chain
        .build_block_template(miner_addr, PowAlgorithm::Hybrid, 0, extra_nonce)
        .expect("build template");
    // Override wall-clock timestamp with deterministic simulated clock (> MTP).
    let tip_ts = chain.tip_meta().map(|m| m.timestamp).unwrap_or(0);
    tpl.header.timestamp = sim_ts.max(tip_ts + 1);
    mine_block(chain, tpl)
}

/// Construct a deterministic Byzantine block (mode 0 = coinbase inflation, 1 = zero-value cb output, 2 = wrong-network cb output).
fn make_byzantine_block(chain: &mut Blockchain, miner_addr: Address, sim_ts: u64, mode: u8) -> Block {
    let tip = chain.tip_meta().unwrap();
    let h = tip.height + 1;
    let subsidy = consensus_block_subsidy(h, 0);
    let wrong_net_addr = Address::from_ed25519_pubkey(Network::MainnetSpec, &[0x42u8; 32]);
    let outputs = match mode % 3 {
        0 => vec![TxOutput {
            amount: subsidy + 1,
            recipient: miner_addr,
        }],
        1 => vec![
            TxOutput {
                amount: subsidy,
                recipient: miner_addr.clone(),
            },
            TxOutput {
                amount: 0,
                recipient: miner_addr,
            },
        ],
        _ => vec![TxOutput {
            amount: subsidy,
            recipient: wrong_net_addr.clone(),
        }],
    };
    let cb = Transaction {
        version: Transaction::VERSION_V1_HEX_WITNESS,
        chain_id: chain.params.network.chain_id(),
        inputs: Vec::new(),
        outputs,
        lock_time: 0,
        witnesses: vec![Witness::Coinbase {
            height: h,
            extra_nonce: 9999 + mode as u64,
            memo: "byzantine-dst".into(),
        }],
    };
    let txs = vec![cb];
    let (merkle_root, witness_root) = Block::compute_roots(&txs);
    let mut tpl = chain
        .build_block_template(wrong_net_addr, PowAlgorithm::Hybrid, 0, 0)
        .unwrap();
    tpl.header.timestamp = sim_ts.max(tip.timestamp + 1);
    tpl.header.merkle_root = merkle_root;
    tpl.header.witness_root = witness_root;
    tpl.transactions = txs;
    mine_block(chain, tpl)
}

pub fn run_single_seed(seed: u64, num_nodes: usize, ticks: u64) -> DstSeedOutcome {
    assert!(num_nodes >= 2, "DST requires at least 2 nodes");
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let params = ChainParams::fast_test();
    let base_ts = params.genesis_timestamp;

    let mut nodes: Vec<Blockchain> = (0..num_nodes)
        .map(|_| Blockchain::open_in_memory(params.clone()).expect("open in-memory chain"))
        .collect();
    let addrs: Vec<Address> = (0..num_nodes)
        .map(|_| det_keypair(&mut rng).address(Network::Testnet))
        .collect();

    let mut wire: Vec<InFlightBlock> = Vec::new();
    let mut all_honest_blocks: Vec<Block> = Vec::new();

    let part_start = ticks / 3;
    let part_end = (2 * ticks) / 3;
    let wipe_tick = (ticks * 3) / 4;
    let split = num_nodes / 2;

    let mut blocks_mined = 0u64;
    let mut packets_dropped = 0u64;
    let mut byzantine_injected = 0u64;
    let mut byzantine_rejected = 0u64;
    let mut node_wipes = 0u64;
    let mut reorgs_observed = 0u64;

    for tick in 1..=ticks {
        let partitioned = tick >= part_start && tick < part_end;
        let sim_ts = base_ts + tick * 2;

        // 1. Deliver due in-flight blocks (with deterministic shuffling for reordering)
        let mut due = Vec::new();
        let mut remaining = Vec::new();
        for msg in wire.drain(..) {
            if msg.deliver_tick <= tick {
                due.push(msg);
            } else {
                remaining.push(msg);
            }
        }
        wire = remaining;
        // Deterministic Fisher-Yates shuffle of same-tick arrivals
        for i in (1..due.len()).rev() {
            let j = rng.gen_range(0..=i);
            due.swap(i, j);
        }
        for msg in due {
            if let Ok(res) = nodes[msg.to_node].submit_block(msg.block) {
                if res.reorg_occurred {
                    reorgs_observed += 1;
                }
            }
        }

        // 2. One randomly chosen miner produces a valid block on ~65% of ticks
        if rng.gen_bool(0.65) {
            let miner = rng.gen_range(0..num_nodes);
            let blk = mine_deterministic_block(&mut nodes[miner], addrs[miner].clone(), sim_ts, tick);
            let accepted = nodes[miner].submit_block(blk.clone());
            if let Ok(res) = accepted {
                if res.reorg_occurred {
                    reorgs_observed += 1;
                }
                blocks_mined += 1;
                all_honest_blocks.push(blk.clone());
                // Broadcast over simulated lossy/delayed network
                for peer in 0..num_nodes {
                    if peer == miner {
                        continue;
                    }
                    // Respect partition boundary during [part_start, part_end)
                    if partitioned && ((miner < split) != (peer < split)) {
                        packets_dropped += 1;
                        continue;
                    }
                    // 12% random packet drop
                    if rng.gen_bool(0.12) {
                        packets_dropped += 1;
                        continue;
                    }
                    let delay = rng.gen_range(1..=4);
                    wire.push(InFlightBlock {
                        deliver_tick: tick + delay,
                        to_node: peer,
                        block: blk.clone(),
                    });
                }
            }
        }

        // 3. Inject Byzantine invalid blocks periodically and assert 100% rejection
        if tick % 7 == 0 {
            let victim = rng.gen_range(0..num_nodes);
            let mode = (tick / 7) as u8;
            let bad = make_byzantine_block(&mut nodes[victim], addrs[victim].clone(), sim_ts, mode);
            byzantine_injected += 1;
            if nodes[victim].submit_block(bad).is_err() {
                byzantine_rejected += 1;
            }
        }

        // 4. Simulate a node crash + full disk wipe at `wipe_tick`
        if tick == wipe_tick {
            let target = rng.gen_range(0..num_nodes);
            nodes[target] = Blockchain::open_in_memory(params.clone()).expect("fresh node after wipe");
            node_wipes += 1;
        }
    }

    // 5. Partition heal & full anti-entropy IBD sync across all N nodes
    for msg in wire.drain(..) {
        if let Ok(res) = nodes[msg.to_node].submit_block(msg.block) {
            if res.reorg_occurred {
                reorgs_observed += 1;
            }
        }
    }
    // Sort all honest blocks by height to simulate ordered IBD catch-up (and handle wiped nodes)
    all_honest_blocks.sort_by_key(|b| b.header.height);
    for node in &mut nodes {
        for blk in &all_honest_blocks {
            if let Ok(res) = node.submit_block(blk.clone()) {
                if res.reorg_occurred {
                    reorgs_observed += 1;
                }
            }
        }
    }

    // 6. Check strict invariants across all N nodes
    let tip0 = nodes[0].tip_info().expect("tip0");
    let dig0 = utxo_digest(&nodes[0]);
    let all_nodes_converged = nodes.iter().all(|n| {
        let t = n.tip_info().unwrap();
        t.hash == tip0.hash && t.height == tip0.height && t.cumulative_work == tip0.cumulative_work
    });
    let all_utxo_digests_match = nodes.iter().all(|n| utxo_digest(n) == dig0);

    let mut max_subsidy_bound = 0u64;
    for h in 1..=tip0.height {
        max_subsidy_bound = max_subsidy_bound.saturating_add(consensus_block_subsidy(h, 0));
    }
    let supply_conserved = tip0.total_supply_arcs <= max_subsidy_bound;
    let byz_all_rejected = byzantine_injected == byzantine_rejected;

    let passed = all_nodes_converged && all_utxo_digests_match && supply_conserved && byz_all_rejected;

    DstSeedOutcome {
        seed,
        nodes: num_nodes,
        ticks,
        blocks_mined,
        packets_dropped,
        byzantine_injected,
        byzantine_rejected,
        node_wipes,
        reorgs_observed,
        final_height: tip0.height,
        final_tip_hash: tip0.hash.to_hex(),
        final_cum_work: tip0.cumulative_work,
        final_supply_arcs: tip0.total_supply_arcs,
        final_utxo_digest: dig0,
        all_nodes_converged,
        all_utxo_digests_match,
        supply_conserved,
        passed,
    }
}

pub fn run(out: &str, base_seed: u64, sweep: usize, nodes: usize, ticks: u64) {
    let mut runs = Vec::with_capacity(sweep);
    for i in 0..sweep {
        let s = base_seed.wrapping_add(i as u64);
        runs.push(run_single_seed(s, nodes, ticks));
    }
    // Verify 100% bit-identical determinism by re-running the first seed and asserting equality.
    let replay_check = run_single_seed(base_seed, nodes, ticks);
    let determinism_verified = runs.first().map(|r| r == &replay_check).unwrap_or(false);
    let all_passed = determinism_verified && runs.iter().all(|r| r.passed);

    let report = DstReport {
        base_seed,
        sweep_count: sweep,
        nodes_per_run: nodes,
        ticks_per_run: ticks,
        determinism_verified,
        all_passed,
        runs,
    };
    write_json(out, &report);
    println!(
        "dst: sweep={} nodes={} ticks={} determinism={} all_passed={}",
        sweep, nodes, ticks, determinism_verified, all_passed
    );
    if !all_passed {
        std::process::exit(1);
    }
}
