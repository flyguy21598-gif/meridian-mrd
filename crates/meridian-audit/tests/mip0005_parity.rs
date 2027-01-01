//! 3-Way Cross-Language Parity Archive & Historical Compatibility Suite for MIP-0005.
//!
//! 1. `historical_24_archives_remain_compatible_with_mip0005_disabled`:
//!    Replays all 24 committed historical archives in `artifacts/replay/` under
//!    `ChainParams::fast_test()` (`mip0005_activation_height = u64::MAX`) and verifies
//!    exact tip hash, cumulative work, UTXO supply, UTXO digest, and `reservoir_balance == 0`.
//!
//! 2. `mip0005_activated_30blk_archive_matches_rust_replay_and_reorg`:
//!    Verifies the committed 30-block activated-state multi-fork archive in
//!    `artifacts/replay_mip0005/mip0005_activated_30blks/` (pre-activation blocks 1..=4
//!    with a spend, activation at height 5, shared post-activation blocks 5..=10,
//!    losing Fork A heights 11..=15 with high fees, and winning Fork B heights 11..=30
//!    with varying fees + consecutive zero-fee drip-only blocks).
//!    This same archive is independently verified by Go (`clients/meridian-go-verifier/replay_test.go`)
//!    and Python (`scripts/oracle/diff_crypto_and_chain.py`).

use std::path::{Path, PathBuf};

use meridian_core::{Block, Blockchain, ChainError, ChainParams, ConsensusError, Transaction, TxInput, TxOutput};
use meridian_crypto::{Keypair, Network};
use meridian_monetary::consensus_block_subsidy;
use meridian_monetary::reservoir::ReservoirConfig;
use meridian_pow::{mine_nonce, PowAlgorithm};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn utxo_digest(chain: &Blockchain) -> String {
    let utxos = chain.storage.all_utxos().unwrap();
    let canonical = serde_json::to_vec(&utxos).unwrap();
    sha256_hex(&canonical)
}

fn mine_tpl(chain: &mut Blockchain, mut tpl: Block) -> Block {
    let dag = chain.get_or_build_dag(tpl.header.height).unwrap();
    let res = mine_nonce(
        PowAlgorithm::Hybrid,
        &tpl.header.pow_commitment(),
        tpl.header.bits,
        &dag,
        &chain.params.pow_config,
        0,
        2_000_000,
        None,
    )
    .expect("mine block");
    tpl.header.nonce = res.nonce;
    tpl
}

#[derive(Deserialize)]
struct ReplayIndex {
    cases: Vec<ReplayIndexCase>,
}

#[derive(Deserialize)]
struct ReplayIndexCase {
    case: String,
}

#[derive(Deserialize)]
struct DeliveryEvent {
    node: usize,
    block_index: usize,
    peer: String,
    now_unix: u64,
}

#[derive(Deserialize)]
struct HistMeta {
    num_nodes: usize,
}

#[derive(Deserialize)]
struct OutcomeFile {
    nodes: Vec<NodeOutcome>,
}

#[derive(Deserialize, Serialize)]
struct NodeOutcome {
    node: usize,
    tip_hash: String,
    tip_height: u64,
    cum_work: String,
    utxo_count: u64,
    total_supply_arcs: u64,
    utxo_digest_sha256: String,
    #[serde(default)]
    reservoir_balance_arcs: u64,
    #[serde(default)]
    cumulative_subsidies_arcs: u64,
}

#[test]
fn historical_24_archives_remain_compatible_with_mip0005_disabled() {
    let replay_dir = repo_root().join("artifacts").join("replay");
    let idx: ReplayIndex =
        serde_json::from_slice(&std::fs::read(replay_dir.join("replay_index.json")).unwrap()).unwrap();
    assert_eq!(idx.cases.len(), 24, "expected 24 historical replay archives");

    let params = ChainParams::fast_test();
    assert_eq!(
        params.mip0005_activation_height,
        u64::MAX,
        "historical fast_test preset must keep MIP-0005 disabled"
    );

    for c in &idx.cases {
        let cdir = replay_dir.join(&c.case);
        let meta: HistMeta = serde_json::from_slice(&std::fs::read(cdir.join("meta.json")).unwrap()).unwrap();
        let blocks: Vec<Block> = serde_json::from_slice(&std::fs::read(cdir.join("blocks.json")).unwrap()).unwrap();
        let sched: Vec<DeliveryEvent> =
            serde_json::from_slice(&std::fs::read(cdir.join("schedule.json")).unwrap()).unwrap();
        let expected: OutcomeFile =
            serde_json::from_slice(&std::fs::read(cdir.join("outcome.json")).unwrap()).unwrap();

        let mut nodes: Vec<Blockchain> = (0..meta.num_nodes)
            .map(|_| Blockchain::open_in_memory(params.clone()).unwrap())
            .collect();
        for ev in &sched {
            let _ = nodes[ev.node].submit_block_from(blocks[ev.block_index].clone(), ev.now_unix, Some(&ev.peer));
        }

        for (i, n) in nodes.iter().enumerate() {
            let tip = n.tip_meta().unwrap();
            let (sup, _) = n.storage.total_utxo_supply().unwrap();
            let dig = utxo_digest(n);
            let resv = n.storage.current_reservoir_balance().unwrap();
            let exp = &expected.nodes[i];
            assert_eq!(tip.hash.to_hex(), exp.tip_hash, "{}: node {i} tip mismatch", c.case);
            assert_eq!(tip.cum_work.to_string(), exp.cum_work, "{}: node {i} cum_work mismatch", c.case);
            assert_eq!(sup, exp.total_supply_arcs, "{}: node {i} supply mismatch", c.case);
            assert_eq!(dig, exp.utxo_digest_sha256, "{}: node {i} utxo digest mismatch", c.case);
            assert_eq!(resv, 0, "{}: node {i} reservoir must remain 0 when MIP-0005 disabled", c.case);
        }
    }
}

fn build_spend_tx(
    chain: &Blockchain,
    sender: &Keypair,
    recipient: &Keypair,
    height: u64,
    maturity: u64,
    send_amt: u64,
    fee: u64,
    network_magic: u32,
) -> Transaction {
    let (_, _, utxos) = chain.get_balance(&sender.address(Network::Testnet).encode()).unwrap();
    let spendable = utxos
        .into_iter()
        .find(|u| u.is_coinbase && height >= u.height + maturity && u.output.amount >= send_amt + fee + 100_000_000)
        .expect("mature coinbase UTXO for spend");
    let mut tx = Transaction {
        version: 1,
        chain_id: network_magic,
        inputs: vec![TxInput { prevout: spendable.outpoint, sequence: 0 }],
        outputs: vec![
            TxOutput { amount: send_amt, recipient: recipient.address(Network::Testnet) },
            TxOutput {
                amount: spendable.output.amount - send_amt - fee,
                recipient: sender.address(Network::Testnet),
            },
        ],
        lock_time: 0,
        witnesses: Vec::new(),
    };
    tx.sign_ed25519(&[sender]);
    tx
}

fn generate_mip0005_30blk_archive(archive_root: &Path) {
    let case_name = "mip0005_activated_30blks";
    let case_dir = archive_root.join(case_name);
    std::fs::create_dir_all(&case_dir).unwrap();

    let mut params = ChainParams::fast_test();
    params.mip0005_activation_height = 5;
    params.mip0005_config = ReservoirConfig::default();

    let miner_a = Keypair::from_secret_bytes(&[0xA1u8; 32]);
    let miner_b = Keypair::from_secret_bytes(&[0xB2u8; 32]);
    let bob = Keypair::from_secret_bytes(&[0xC3u8; 32]);

    let base_ts = params.genesis_timestamp; // 1767225600 (deterministic!)
    let step_secs = params.target_block_time_secs.max(1);
    let now_unix = base_ts + 100 * step_secs;

    // 1. Mine shared prefix heights 1..=10
    let mut shared_blocks: Vec<Block> = Vec::new();
    let mut chain_shared = Blockchain::open_in_memory(params.clone()).unwrap();
    for h in 1..=10u64 {
        // Pre-activation spend at height 4 (1 MRD fee -> 100% to miner, reservoir stays 0)
        // Post-activation spends at heights 5 (5 MRD), 6 (6 MRD), 8 (3.5 MRD), 9 (7.25 MRD), 10 (1.5 MRD)
        // Height 7 is intentionally zero-fee to exercise post-activation drip-only block
        let fee_opt: Option<u64> = match h {
            4 => Some(100_000_000),
            5 => Some(500_000_000),
            6 => Some(600_000_000),
            8 => Some(350_000_000),
            9 => Some(725_000_000),
            10 => Some(150_000_000),
            _ => None,
        };
        if let Some(fee) = fee_opt {
            let tx = build_spend_tx(
                &chain_shared,
                &miner_a,
                &bob,
                h,
                params.coinbase_maturity,
                1_000_000_000,
                fee,
                params.network_magic,
            );
            chain_shared.submit_transaction(tx).unwrap();
        }
        let mut tpl = chain_shared
            .build_block_template(miner_a.address(Network::Testnet), PowAlgorithm::Hybrid, 0, h)
            .unwrap();
        tpl.header.timestamp = base_ts + h * step_secs;
        let blk = mine_tpl(&mut chain_shared, tpl);
        chain_shared.submit_block_with_time(blk.clone(), now_unix).unwrap();
        shared_blocks.push(blk);
    }

    // 2. Competing shorter Fork A (heights 11..=15) with large fees (discarded by fork choice)
    let mut fork_a_blocks: Vec<Block> = Vec::new();
    {
        let mut chain_a = Blockchain::open_in_memory(params.clone()).unwrap();
        for blk in &shared_blocks {
            chain_a.submit_block_with_time(blk.clone(), now_unix).unwrap();
        }
        for h in 11..=15u64 {
            let fee_opt: Option<u64> = match h {
                11 => Some(1_000_000_000),
                12 => Some(800_000_000),
                14 => Some(600_000_000),
                15 => Some(400_000_000),
                _ => None,
            };
            if let Some(fee) = fee_opt {
                let tx = build_spend_tx(
                    &chain_a,
                    &miner_a,
                    &bob,
                    h,
                    params.coinbase_maturity,
                    500_000_000,
                    fee,
                    params.network_magic,
                );
                chain_a.submit_transaction(tx).unwrap();
            }
            let mut tpl = chain_a
                .build_block_template(miner_a.address(Network::Testnet), PowAlgorithm::Hybrid, 0, 100 + h)
                .unwrap();
            tpl.header.timestamp = base_ts + h * step_secs;
            let blk = mine_tpl(&mut chain_a, tpl);
            chain_a.submit_block_with_time(blk.clone(), now_unix).unwrap();
            fork_a_blocks.push(blk);
        }
    }

    // 3. Winning heavier Fork B (heights 11..=30) with varied fees + consecutive zero-fee drip blocks
    let mut fork_b_blocks: Vec<Block> = Vec::new();
    let mut chain_b = Blockchain::open_in_memory(params.clone()).unwrap();
    for blk in &shared_blocks {
        chain_b.submit_block_with_time(blk.clone(), now_unix).unwrap();
    }
    for h in 11..=30u64 {
        // Heights 14..=18 and 24..=28 and 30 are zero-fee drip-only blocks
        let fee_opt: Option<u64> = match h {
            11 => Some(250_000_000),
            12 => Some(123_456_789), // non-round fee to stress integer floor division
            13 => Some(400_000_000),
            19 => Some(999_999_999),
            20 => Some(50_000_000),
            21 => Some(38_101), // minimum relay fee + 1 arc edge case
            22 => Some(333_333_333),
            23 => Some(777_777_777),
            29 => Some(1_200_000_000),
            _ => None,
        };
        if let Some(fee) = fee_opt {
            // Spend from miner_b once miner_b has mature coinbases (h >= 13), otherwise miner_a
            let sender = if h >= 14 { &miner_b } else { &miner_a };
            let tx = build_spend_tx(
                &chain_b,
                sender,
                &bob,
                h,
                params.coinbase_maturity,
                500_000_000,
                fee,
                params.network_magic,
            );
            chain_b.submit_transaction(tx).unwrap();
        }
        let mut tpl = chain_b
            .build_block_template(miner_b.address(Network::Testnet), PowAlgorithm::Hybrid, 0, 200 + h)
            .unwrap();
        tpl.header.timestamp = base_ts + h * step_secs;
        let blk = mine_tpl(&mut chain_b, tpl);
        chain_b.submit_block_with_time(blk.clone(), now_unix).unwrap();
        fork_b_blocks.push(blk);
    }

    // All 35 blocks in archive (shared 1..=10, losing Fork A 11..=15, winning Fork B 11..=30)
    let mut all_blocks = Vec::with_capacity(shared_blocks.len() + fork_a_blocks.len() + fork_b_blocks.len());
    all_blocks.extend(shared_blocks);
    all_blocks.extend(fork_a_blocks);
    all_blocks.extend(fork_b_blocks);

    let tip = chain_b.tip_meta().unwrap();
    let (sup, cnt) = chain_b.storage.total_utxo_supply().unwrap();
    let resv = chain_b.storage.current_reservoir_balance().unwrap();
    let dig = utxo_digest(&chain_b);
    let cumulative_subsidies: u64 = (1..=30u64).map(|h| consensus_block_subsidy(h, 0)).sum();
    assert_eq!(sup as u128 + resv, cumulative_subsidies as u128);

    let meta_json = json!({
        "scenario": "mip0005_activated_30blks_reorg",
        "seed": 14,
        "num_nodes": 1,
        "genesis_timestamp": params.genesis_timestamp,
        "preset": "fast-test-mip0005",
        "coinbase_maturity": params.coinbase_maturity,
        "address_hrp": "tmrd",
        "genesis_bits": params.initial_bits,
        "fee_window_blocks": params.fee_window_blocks,
        "mip0005_activation_height": params.mip0005_activation_height,
        "mip0005_immediate_share_bps": params.mip0005_config.immediate_share_bps,
        "mip0005_drip_divisor": params.mip0005_config.drip_divisor,
    });
    let outcome_json = json!({
        "scenario": "mip0005_activated_30blks_reorg",
        "seed": 14,
        "nodes": [{
            "node": 0,
            "tip_hash": tip.hash.to_hex(),
            "tip_height": tip.height,
            "cum_work": tip.cum_work.to_string(),
            "utxo_count": cnt,
            "total_supply_arcs": sup,
            "utxo_digest_sha256": dig,
            "reservoir_balance_arcs": resv as u64,
            "cumulative_subsidies_arcs": cumulative_subsidies,
        }],
        "all_nodes_converged": true,
    });

    let blocks_bytes = serde_json::to_vec_pretty(&all_blocks).unwrap();
    let outcome_bytes = serde_json::to_vec_pretty(&outcome_json).unwrap();
    std::fs::write(case_dir.join("meta.json"), serde_json::to_vec_pretty(&meta_json).unwrap()).unwrap();
    std::fs::write(case_dir.join("blocks.json"), &blocks_bytes).unwrap();
    std::fs::write(case_dir.join("outcome.json"), &outcome_bytes).unwrap();

    let index_json = json!({
        "cases": [{
            "case": case_name,
            "scenario": "mip0005_activated_30blks_reorg",
            "seed": 14,
            "tip_height": tip.height,
            "utxo_digest_sha256": dig,
            "reservoir_balance_arcs": resv as u64,
            "blocks_sha256": sha256_hex(&blocks_bytes),
            "outcome_sha256": sha256_hex(&outcome_bytes),
            "converged": true,
        }]
    });
    std::fs::write(
        archive_root.join("replay_index.json"),
        serde_json::to_vec_pretty(&index_json).unwrap(),
    )
    .unwrap();
}

#[test]
fn mip0005_activated_30blk_archive_matches_rust_replay_and_reorg() {
    let archive_root = repo_root().join("artifacts").join("replay_mip0005");
    if std::env::var("MERIDIAN_WRITE_MIP0005_ARCHIVE").ok().as_deref() == Some("1") {
        generate_mip0005_30blk_archive(&archive_root);
    }

    let case_dir = archive_root.join("mip0005_activated_30blks");
    let meta: serde_json::Value = serde_json::from_slice(&std::fs::read(case_dir.join("meta.json")).unwrap()).unwrap();
    let blocks: Vec<Block> = serde_json::from_slice(&std::fs::read(case_dir.join("blocks.json")).unwrap()).unwrap();
    let expected: OutcomeFile =
        serde_json::from_slice(&std::fs::read(case_dir.join("outcome.json")).unwrap()).unwrap();
    assert_eq!(blocks.len(), 35, "expected 10 shared + 5 losing Fork A + 20 winning Fork B blocks");

    let mut params = ChainParams::fast_test();
    params.mip0005_activation_height = meta["mip0005_activation_height"].as_u64().unwrap();
    params.mip0005_config = ReservoirConfig {
        immediate_share_bps: meta["mip0005_immediate_share_bps"].as_u64().unwrap() as u16,
        drip_divisor: meta["mip0005_drip_divisor"].as_u64().unwrap(),
    };
    let now_unix = params.genesis_timestamp + 100 * params.target_block_time_secs.max(1);

    // Order 1: Submit all 35 blocks (shared -> Fork A -> Fork B) forcing a live post-activation reorg
    let mut node_reorg = Blockchain::open_in_memory(params.clone()).unwrap();
    let mut saw_reorg = false;
    for (idx, blk) in blocks.iter().enumerate() {
        let acc = node_reorg.submit_block_with_time(blk.clone(), now_unix).unwrap();
        if acc.reorg_occurred {
            saw_reorg = true;
        }
        if idx == 3 {
            // Height 4 (pre-activation with 1 MRD fee): reservoir must still be 0
            assert_eq!(node_reorg.storage.current_reservoir_balance().unwrap(), 0);
        } else if idx == 4 {
            // Height 5 (activation boundary): reservoir must become > 0
            assert!(node_reorg.storage.current_reservoir_balance().unwrap() > 0);
        }
    }
    assert!(saw_reorg, "heavier Fork B must trigger a post-activation reorg");

    // Order 2: Clean winning-chain replay (shared 0..10 + Fork B 15..35)
    let mut node_clean = Blockchain::open_in_memory(params.clone()).unwrap();
    for blk in blocks[0..10].iter().chain(blocks[15..35].iter()) {
        node_clean.submit_block_with_time(blk.clone(), now_unix).unwrap();
    }

    let exp = &expected.nodes[0];
    for (label, node) in [("reorg", &node_reorg), ("clean", &node_clean)] {
        let tip = node.tip_meta().unwrap();
        let (sup, cnt) = node.storage.total_utxo_supply().unwrap();
        let resv = node.storage.current_reservoir_balance().unwrap();
        let dig = utxo_digest(node);
        assert_eq!(tip.hash.to_hex(), exp.tip_hash, "{label}: tip mismatch");
        assert_eq!(tip.height, exp.tip_height, "{label}: height mismatch");
        assert_eq!(tip.cum_work.to_string(), exp.cum_work, "{label}: cum_work mismatch");
        assert_eq!(cnt as u64, exp.utxo_count, "{label}: utxo_count mismatch");
        assert_eq!(sup, exp.total_supply_arcs, "{label}: supply mismatch");
        assert_eq!(dig, exp.utxo_digest_sha256, "{label}: utxo digest mismatch");
        assert_eq!(resv as u64, exp.reservoir_balance_arcs, "{label}: reservoir balance mismatch");
        assert!(resv > 0, "{label}: activated reservoir balance must be positive");
        assert_eq!(
            (sup as u128) + resv,
            exp.cumulative_subsidies_arcs as u128,
            "{label}: exact conservation total_supply + reservoir == cumulative_subsidies failed"
        );
    }

    // Negative control: mutating height-5 (activation block) coinbase by +1 arc MUST fail with CoinbaseInflation
    let mut neg = Blockchain::open_in_memory(params).unwrap();
    for blk in &blocks[0..4] {
        neg.submit_block_with_time(blk.clone(), now_unix).unwrap();
    }
    let mut bad = blocks[4].clone();
    bad.transactions[0].outputs[0].amount += 1;
    let (mr, wr) = Block::compute_roots(&bad.transactions);
    bad.header.merkle_root = mr;
    bad.header.witness_root = wr;
    let bad = mine_tpl(&mut neg, bad);
    let err = neg.submit_block_with_time(bad, now_unix).unwrap_err();
    assert!(
        matches!(err, ChainError::Consensus(ConsensusError::CoinbaseInflation { .. })),
        "expected CoinbaseInflation on +1 arc MIP-0005 violation, got {err:?}"
    );
}
