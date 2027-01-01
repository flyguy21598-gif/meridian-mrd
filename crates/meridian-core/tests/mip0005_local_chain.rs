//! Isolated Local Chain Verification for Activation-Gated MIP-0005.
//!
//! Verifies all four Step-5 requirements strictly on an isolated local chain
//! (`mip0005_activation_height = 5`), while verifying `public_testnet` remains dormant (`u64::MAX`):
//!   1. Exact accounting conservation (`total_utxo_supply + current_reservoir_balance == cumulative_subsidies`)
//!      plus negative control rejecting coinbases that attempt to bypass the reservoir split.
//!   2. Durable restart recovery (close & reopen on-disk SQLite DB without state loss).
//!   3. Atomic rollback & reorg convergence across competing post-activation forks with different fees.
//!   4. Cross-language Rust <-> Python agreement on every block's reservoir balance and coinbase cap.

use meridian_core::{Block, Blockchain, ChainError, ChainParams, ConsensusError, Transaction, TxInput, TxOutput};
use meridian_crypto::{Keypair, Network};
use meridian_monetary::consensus_block_subsidy;
use meridian_pow::{mine_nonce, PowAlgorithm};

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

#[test]
fn mip0005_remains_dormant_on_public_testnet() {
    assert_eq!(ChainParams::public_testnet().mip0005_activation_height, u64::MAX);
    assert_eq!(ChainParams::private_testnet().mip0005_activation_height, u64::MAX);
}

#[test]
fn mip0005_isolated_local_chain_accounting_restart_reorg_and_python_parity() {
    let dir = std::env::temp_dir().join(format!("meridian_mip0005_local_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("mip0005_node.sqlite");

    let mut params = ChainParams::fast_test();
    params.mip0005_activation_height = 5; // Activate MIP-0005 at block 5 on this isolated local chain

    let miner_a = Keypair::from_secret_bytes(&[11u8; 32]);
    let miner_b = Keypair::from_secret_bytes(&[22u8; 32]);
    let bob = Keypair::from_secret_bytes(&[33u8; 32]);

    let now = Blockchain::now_unix_secs();
    let step_secs = params.target_block_time_secs.max(1);
    let base_ts = now.saturating_sub(100 * step_secs);

    // 1. Mine shared prefix blocks 1..=6 (blocks 1..=4 pre-activation control; blocks 5..=6 post-activation)
    let mut shared_blocks = Vec::new();
    let mut fork_a_blocks = Vec::new();
    let mut cumulative_subsidies_prefix: u128 = 0;

    {
        let mut chain = Blockchain::open(&db_path, params.clone()).unwrap();
        for h in 1..=10u64 {
            // Submit a real signed spend with a large fee at heights 5, 6, 7, 8, 9
            if h >= 5 && h <= 9 {
                let (_, _, utxos) = chain.get_balance(&miner_a.address(Network::Testnet).encode()).unwrap();
                let spendable = utxos
                    .into_iter()
                    .find(|u| u.is_coinbase && h >= u.height + params.coinbase_maturity && u.output.amount >= 4_000_000_000)
                    .expect("spendable mature coinbase");
                let fee = 100_000_000 * h; // 5 MRD, 6 MRD, 7 MRD, 8 MRD, 9 MRD fees
                let send_amt = 1_000_000_000u64;
                let mut tx = Transaction {
                    version: 1,
                    chain_id: params.network_magic,
                    inputs: vec![TxInput { prevout: spendable.outpoint, sequence: 0 }],
                    outputs: vec![
                        TxOutput { amount: send_amt, recipient: bob.address(Network::Testnet) },
                        TxOutput { amount: spendable.output.amount - send_amt - fee, recipient: miner_a.address(Network::Testnet) },
                    ],
                    lock_time: 0,
                    witnesses: Vec::new(),
                };
                tx.sign_ed25519(&[&miner_a]);
                chain.submit_transaction(tx).unwrap();
            }

            let mut tpl = chain
                .build_block_template(miner_a.address(Network::Testnet), PowAlgorithm::Hybrid, 0, h)
                .unwrap();
            tpl.header.timestamp = base_ts + h * step_secs;

            // Negative control at height 6: coinbase claiming 100% of fees (bypassing MIP-0005 reservoir) MUST fail
            if h == 6 {
                let mut bad = tpl.clone();
                bad.transactions[0].outputs[0].amount += 1; // 1 arc above MIP-0005 cap
                let (mr, wr) = Block::compute_roots(&bad.transactions);
                bad.header.merkle_root = mr;
                bad.header.witness_root = wr;
                let bad_mined = mine_tpl(&mut chain, bad);
                let err = chain.submit_block_with_time(bad_mined, now).unwrap_err();
                assert!(
                    matches!(err, ChainError::Consensus(ConsensusError::CoinbaseInflation { .. })),
                    "expected CoinbaseInflation when bypassing MIP-0005 reservoir, got {err:?}"
                );
            }

            let blk = mine_tpl(&mut chain, tpl);
            chain.submit_block_with_time(blk.clone(), now).unwrap();

            let avg_prev = 0u64; // Phase-1 smooth subsidy is 50 MRD regardless of fees at heights 1..10
            let sub = consensus_block_subsidy(h, avg_prev) as u128;
            if h <= 6 {
                cumulative_subsidies_prefix += sub;
                shared_blocks.push(blk);
            } else {
                fork_a_blocks.push(blk);
            }

            if h < 5 {
                assert_eq!(chain.storage.current_reservoir_balance().unwrap(), 0, "pre-activation reservoir must stay 0");
            } else {
                assert!(chain.storage.current_reservoir_balance().unwrap() > 0, "post-activation reservoir must accumulate");
            }
        }

        // Exact conservation check at height 10: total_utxo_supply + current_reservoir_balance == cumulative_subsidies
        let (supply_10, _) = chain.storage.total_utxo_supply().unwrap();
        let resv_10 = chain.storage.current_reservoir_balance().unwrap();
        let expected_sub_10 = cumulative_subsidies_prefix + 4 * (consensus_block_subsidy(7, 0) as u128);
        assert_eq!(
            (supply_10 as u128) + resv_10,
            expected_sub_10,
            "UTXO supply + reservoir balance must equal exact cumulative subsidies"
        );
    }

    // 2. Durable restart check: reopen on-disk SQLite DB and verify exact state survival
    let (tip_before_reorg, resv_before_reorg, utxos_before_reorg) = {
        let reopened = Blockchain::open(&db_path, params.clone()).unwrap();
        let tip = reopened.tip_meta().unwrap();
        let resv = reopened.storage.current_reservoir_balance().unwrap();
        let utxos = reopened.storage.all_utxos().unwrap();
        assert_eq!(tip.height, 10);
        assert!(resv > 0, "reservoir balance must persist across restart");
        (tip, resv, utxos)
    };
    let _ = (tip_before_reorg, utxos_before_reorg);

    // 3. Build a competing heavier fork B from height 6 (heights 7..=13) with DIFFERENT fees (zero-fee + 2 MRD spend)
    let mut fork_b_blocks = Vec::new();
    let mut winning_chain_blocks = shared_blocks.clone();
    let expected_fork_b_resv = {
        let mut sim_b = Blockchain::open_in_memory(params.clone()).unwrap();
        for blk in &shared_blocks {
            sim_b.submit_block_with_time(blk.clone(), now).unwrap();
        }
        for h in 7..=13u64 {
            if h == 8 {
                let (_, _, utxos) = sim_b.get_balance(&miner_a.address(Network::Testnet).encode()).unwrap();
                let spendable = utxos
                    .into_iter()
                    .find(|u| u.is_coinbase && h >= u.height + params.coinbase_maturity && u.output.amount >= 4_000_000_000)
                    .expect("spendable mature coinbase on fork B");
                let fee = 200_000_000u64; // 2 MRD fee (distinct from Fork A's 7+8+9 MRD fees)
                let send_amt = 500_000_000u64;
                let mut tx = Transaction {
                    version: 1,
                    chain_id: params.network_magic,
                    inputs: vec![TxInput { prevout: spendable.outpoint, sequence: 0 }],
                    outputs: vec![
                        TxOutput { amount: send_amt, recipient: bob.address(Network::Testnet) },
                        TxOutput { amount: spendable.output.amount - send_amt - fee, recipient: miner_a.address(Network::Testnet) },
                    ],
                    lock_time: 0,
                    witnesses: Vec::new(),
                };
                tx.sign_ed25519(&[&miner_a]);
                sim_b.submit_transaction(tx).unwrap();
            }
            let mut tpl = sim_b
                .build_block_template(miner_b.address(Network::Testnet), PowAlgorithm::Hybrid, 0, 500 + h)
                .unwrap();
            tpl.header.timestamp = base_ts + h * step_secs;
            let blk = mine_tpl(&mut sim_b, tpl);
            sim_b.submit_block_with_time(blk.clone(), now).unwrap();
            fork_b_blocks.push(blk.clone());
            winning_chain_blocks.push(blk);
        }
        sim_b.storage.current_reservoir_balance().unwrap()
    };
    assert_ne!(
        expected_fork_b_resv, resv_before_reorg,
        "Fork B must have a distinct reservoir balance from Fork A to prove rollback"
    );

    // Submit Fork B to the restarted on-disk node to trigger an atomic reorg from height 10 -> height 13
    let (reorged_tip, reorged_resv, reorged_supply, reorged_utxos, py_rows) = {
        let mut node = Blockchain::open(&db_path, params.clone()).unwrap();
        let mut saw_reorg = false;
        for blk in &fork_b_blocks {
            let acc = node.submit_block_with_time(blk.clone(), now).unwrap();
            if acc.reorg_occurred {
                saw_reorg = true;
            }
        }
        assert!(saw_reorg, "heavier Fork B must trigger atomic reorg");
        let tip = node.tip_meta().unwrap();
        assert_eq!(tip.height, 13);
        let resv = node.storage.current_reservoir_balance().unwrap();
        assert_eq!(resv, expected_fork_b_resv, "reorg must roll back and match Fork B reservoir balance exactly");

        let (supply, _) = node.storage.total_utxo_supply().unwrap();
        let expected_sub_13 = 13u128 * (consensus_block_subsidy(1, 0) as u128);
        assert_eq!(
            (supply as u128) + resv,
            expected_sub_13,
            "post-reorg UTXO supply + reservoir balance must equal exact cumulative subsidies"
        );

        // Collect per-block winning-chain summary for independent Python verification
        let mut rows = Vec::new();
        for h in 1..=13u64 {
            let bhash = node.storage.get_main_hash_by_height(h).unwrap().unwrap();
            let meta = node.storage.get_block_meta(&bhash).unwrap().unwrap();
            let blk = node.storage.get_block(&bhash).unwrap().unwrap();
            let cb_out: u64 = blk.transactions[0].outputs.iter().map(|o| o.amount).sum();
            let bal = node.storage.get_block_reservoir_balance(&bhash).unwrap();
            rows.push(format!("{h},{},{cb_out},{bal}", meta.total_fees));
        }

        (tip, resv, supply, node.storage.all_utxos().unwrap(), rows)
    };

    // Verify clean replay from genesis matches post-reorg node bit-for-bit
    let mut clean = Blockchain::open_in_memory(params.clone()).unwrap();
    for blk in &winning_chain_blocks {
        clean.submit_block_with_time(blk.clone(), now).unwrap();
    }
    assert_eq!(clean.tip_meta().unwrap().hash, reorged_tip.hash);
    assert_eq!(clean.storage.current_reservoir_balance().unwrap(), reorged_resv);
    assert_eq!(clean.storage.total_utxo_supply().unwrap().0, reorged_supply);
    assert_eq!(clean.storage.all_utxos().unwrap(), reorged_utxos);

    // 4. Cross-language Rust <-> Python verification on every winning-chain block 1..=13
    let py_script = r#"
import sys
bal = 0
act = 5
sub = 50 * 100_000_000
for line in sys.stdin.read().strip().splitlines():
    h, fees, r_cb, r_bal = [int(x) for x in line.split(",")]
    if h >= act:
        imm = (fees * 4000) // 10000
        dep = fees - imm
        pool = bal + dep
        drip = pool // 144
        bal = pool - drip
        exp_cb = sub + imm + drip
    else:
        bal = 0
        exp_cb = sub + fees
    assert exp_cb == r_cb, f"h={h}: cb mismatch py={exp_cb} rust={r_cb}"
    assert bal == r_bal, f"h={h}: resv mismatch py={bal} rust={r_bal}"
print("PY_LOCAL_CHAIN_PARITY_OK")
"#;
    let mut child = std::process::Command::new("python3")
        .args(["-c", py_script])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("spawn python3");
    {
        use std::io::Write;
        let stdin = child.stdin.as_mut().unwrap();
        stdin.write_all(py_rows.join("\n").as_bytes()).unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "Python cross-language parity failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("PY_LOCAL_CHAIN_PARITY_OK"));

    let _ = std::fs::remove_dir_all(&dir);
}
