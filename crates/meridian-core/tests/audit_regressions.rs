//! Regression tests for all independent adversarial audit findings on commit 29be8d1.
//! 1. CRITICAL: Intra-block spend UTXO inflation on chain reorganization.
//! 2. HIGH: Cross-preset transaction replay between private_testnet and public_testnet.
//! 3. HIGH: Oversized side-branch blocks accepted before full size validation.
//! 4. MEDIUM: Rejected mempool insertion evicting an existing transaction.
//! 5. MEDIUM: Storage::backup_to overwriting an existing destination file.
//! 7. LOW: Public testnet genesis timestamp matching 2026-12-24T00:00:00Z.

use meridian_core::{
    build_genesis_block, consensus::PUBLIC_TESTNET_GENESIS_TIMESTAMP, validate_tx_structure, Block,
    Blockchain, ChainError, ChainParams, ConsensusError, Mempool, OutPoint, Storage, Transaction,
    TxInput, TxOutput,
};
use meridian_crypto::{Keypair, Network};
use meridian_pow::{mine_nonce, PowAlgorithm};

fn mine_block_template(chain: &mut Blockchain, mut blk: Block) -> Block {
    let dag = chain.get_or_build_dag(blk.header.height).unwrap();
    let commit = blk.header.pow_commitment();
    let res = mine_nonce(
        PowAlgorithm::Hybrid,
        &commit,
        blk.header.bits,
        &dag,
        &chain.params.pow_config,
        0,
        5_000_000,
        None,
    )
    .expect("should mine fast_test block");
    blk.header.nonce = res.nonce;
    blk.header.aux_proof_hex = hex::encode(res.aux_proof);
    blk
}

/// Finding #1 (CRITICAL): Disconnecting a block that contains an intra-block spend
/// (Tx2 spending an output created by Tx1 in the SAME block) MUST NOT resurrect Tx1's
/// output into the UTXO set on chain reorganization.
#[test]
fn finding1_reorg_intra_block_spend_does_not_inflate_utxo_set() {
    let params = ChainParams::fast_test();
    let mut node_reorg = Blockchain::open_in_memory(params.clone()).unwrap();
    let mut node_clean = Blockchain::open_in_memory(params.clone()).unwrap();

    let alice = Keypair::from_secret_bytes(&[11u8; 32]);
    let bob = Keypair::from_secret_bytes(&[22u8; 32]);
    let charlie = Keypair::from_secret_bytes(&[33u8; 32]);
    let miner = Keypair::from_secret_bytes(&[44u8; 32]);

    // Mine 3 shared blocks so Alice's block #1 coinbase is mature (coinbase_maturity = 2).
    let mut shared_blocks = Vec::new();
    for i in 0..3u64 {
        let recipient = if i == 0 {
            alice.address(Network::Testnet)
        } else {
            miner.address(Network::Testnet)
        };
        let tpl = node_reorg
            .build_block_template(recipient, PowAlgorithm::Hybrid, 0, i + 1)
            .unwrap();
        let blk = mine_block_template(&mut node_reorg, tpl);
        node_reorg.submit_block(blk.clone()).unwrap();
        node_clean.submit_block(blk.clone()).unwrap();
        shared_blocks.push(blk);
    }

    let alice_cb_txid = shared_blocks[0].transactions[0].txid();
    let alice_cb_amt = shared_blocks[0].transactions[0].outputs[0].amount;

    // Build Branch A block #4 containing an intra-block spend chain:
    // Tx1: Alice -> Bob (10_000 arcs) + change to Alice
    // Tx2: Bob -> Charlie (8_000 arcs, spending Tx1's output in the SAME block)
    let mut tx1 = Transaction {
        version: 1,
        chain_id: params.network_magic,
        inputs: vec![TxInput {
            prevout: OutPoint {
                txid: alice_cb_txid,
                vout: 0,
            },
            sequence: 0,
        }],
        outputs: vec![
            TxOutput {
                amount: 10_000,
                recipient: bob.address(Network::Testnet),
            },
            TxOutput {
                amount: alice_cb_amt - 10_000 - 100_000,
                recipient: alice.address(Network::Testnet),
            },
        ],
        lock_time: 0,
        witnesses: Vec::new(),
    };
    tx1.sign_ed25519(&[&alice]);
    let tx1_id = tx1.txid();

    let mut tx2 = Transaction {
        version: 1,
        chain_id: params.network_magic,
        inputs: vec![TxInput {
            prevout: OutPoint {
                txid: tx1_id,
                vout: 0,
            },
            sequence: 0,
        }],
        outputs: vec![TxOutput {
            amount: 8_000,
            recipient: charlie.address(Network::Testnet),
        }],
        lock_time: 0,
        witnesses: Vec::new(),
    };
    tx2.sign_ed25519(&[&bob]);

    let mut branch_a_b4 = node_reorg
        .build_block_template(miner.address(Network::Testnet), PowAlgorithm::Hybrid, 0, 100)
        .unwrap();
    // Add fees from tx1 (100_000) + tx2 (2_000) to coinbase
    branch_a_b4.transactions[0].outputs[0].amount += 102_000;
    branch_a_b4.transactions.push(tx1);
    branch_a_b4.transactions.push(tx2);
    let (mr, wr) = Block::compute_roots(&branch_a_b4.transactions);
    branch_a_b4.header.merkle_root = mr;
    branch_a_b4.header.witness_root = wr;
    let branch_a_b4 = mine_block_template(&mut node_reorg, branch_a_b4);
    node_reorg.submit_block(branch_a_b4).unwrap();

    // Now mine a heavier 2-block Branch B on node_clean (blocks #4 and #5 without tx1/tx2)
    let mut branch_b = Vec::new();
    for extra in 200..202u64 {
        let tpl = node_clean
            .build_block_template(miner.address(Network::Testnet), PowAlgorithm::Hybrid, 0, extra)
            .unwrap();
        let blk = mine_block_template(&mut node_clean, tpl);
        node_clean.submit_block(blk.clone()).unwrap();
        branch_b.push(blk);
    }

    // Feed Branch B into node_reorg, triggering a reorg that disconnects Branch A block #4
    for blk in branch_b {
        node_reorg.submit_block(blk).unwrap();
    }

    assert_eq!(
        node_reorg.tip_meta().unwrap().hash,
        node_clean.tip_meta().unwrap().hash,
        "both nodes must converge on the exact same tip"
    );

    // Bob's 10_000-arc intra-block output MUST NOT exist in node_reorg!
    assert!(
        node_reorg
            .storage
            .get_utxo(&OutPoint {
                txid: tx1_id,
                vout: 0,
            })
            .unwrap()
            .is_none(),
        "intra-block UTXO must not be resurrected after reorg"
    );

    // Exact UTXO supply and full UTXO set MUST match node_clean bit-for-bit!
    assert_eq!(
        node_reorg.storage.total_utxo_supply().unwrap(),
        node_clean.storage.total_utxo_supply().unwrap(),
        "reorged node supply must match clean node with zero phantom inflation"
    );
    assert_eq!(
        node_reorg.storage.all_utxos().unwrap(),
        node_clean.storage.all_utxos().unwrap(),
        "reorged node UTXO set must be identical to clean node"
    );
}

/// Finding #2 (HIGH): Public testnet and private testnet MUST NOT share a transaction signing domain.
#[test]
fn finding2_public_and_private_testnets_have_isolated_tx_chain_ids() {
    let priv_params = ChainParams::private_testnet();
    let pub_params = ChainParams::public_testnet();
    assert_ne!(priv_params.network_magic, pub_params.network_magic);

    let alice = Keypair::from_secret_bytes(&[55u8; 32]);
    let bob = Keypair::from_secret_bytes(&[66u8; 32]);

    let mut priv_tx = Transaction {
        version: 1,
        chain_id: priv_params.network_magic,
        inputs: vec![TxInput {
            prevout: OutPoint {
                txid: meridian_crypto::Hash256([7u8; 32]),
                vout: 0,
            },
            sequence: 0,
        }],
        outputs: vec![TxOutput {
            amount: 50_000,
            recipient: bob.address(Network::Testnet),
        }],
        lock_time: 0,
        witnesses: Vec::new(),
    };
    priv_tx.sign_ed25519(&[&alice]);

    assert!(validate_tx_structure(&priv_tx, &priv_params).is_ok());
    assert!(
        validate_tx_structure(&priv_tx, &pub_params).is_err(),
        "private_testnet tx must be rejected on public_testnet"
    );

    let mut pub_tx = priv_tx.clone();
    pub_tx.chain_id = pub_params.network_magic;
    pub_tx.sign_ed25519(&[&alice]);
    assert!(validate_tx_structure(&pub_tx, &pub_params).is_ok());
    assert!(
        validate_tx_structure(&pub_tx, &priv_params).is_err(),
        "public_testnet tx must be rejected on private_testnet"
    );
}

/// Finding #3 (HIGH): Oversized side-branch blocks MUST be rejected before storage.
#[test]
fn finding3_oversized_side_branch_block_rejected_before_storage() {
    let mut params = ChainParams::fast_test();
    params.max_block_bytes = 2_000; // small cap so a padded side-branch coinbase exceeds it
    let mut chain = Blockchain::open_in_memory(params).unwrap();
    let miner = Keypair::from_secret_bytes(&[77u8; 32]);

    // Advance main chain to height 2 so a block at height 1 is a lower-work side branch.
    let b1_tpl = chain
        .build_block_template(miner.address(Network::Testnet), PowAlgorithm::Hybrid, 0, 1)
        .unwrap();
    let side_parent_tpl = b1_tpl.clone();
    let b1 = mine_block_template(&mut chain, b1_tpl);
    chain.submit_block(b1).unwrap();

    let b2_tpl = chain
        .build_block_template(miner.address(Network::Testnet), PowAlgorithm::Hybrid, 0, 2)
        .unwrap();
    let b2 = mine_block_template(&mut chain, b2_tpl);
    chain.submit_block(b2).unwrap();

    // Build an oversized side-branch block at height 1 (> max_block_bytes = 2000)
    let mut oversized = side_parent_tpl;
    if let meridian_core::Witness::Coinbase { memo, .. } = &mut oversized.transactions[0].witnesses[0] {
        *memo = "X".repeat(3_000);
    }
    let (mr, wr) = Block::compute_roots(&oversized.transactions);
    oversized.header.merkle_root = mr;
    oversized.header.witness_root = wr;
    let oversized_hash = oversized.hash();

    let err = chain.submit_block(oversized).unwrap_err();
    assert!(
        matches!(err, ChainError::Consensus(ConsensusError::BlockTooLarge(_))),
        "expected BlockTooLarge, got {err:?}"
    );
    assert!(
        chain.storage.get_block(&oversized_hash).unwrap().is_none(),
        "oversized side-branch block must never be persisted"
    );
}

/// Finding #4 (MEDIUM): A rejected mempool insertion MUST NOT evict existing entries.
#[test]
fn finding4_rejected_mempool_insert_does_not_evict_existing_tx() {
    let kp = Keypair::from_secret_bytes(&[88u8; 32]);
    let addr = kp.address(Network::Testnet);

    let make_tx = |nonce: u8, n_outs: usize| {
        let mut tx = Transaction {
            version: 1,
            chain_id: ChainParams::fast_test().network_magic,
            inputs: vec![TxInput {
                prevout: OutPoint {
                    txid: meridian_crypto::Hash256([nonce; 32]),
                    vout: 0,
                },
                sequence: 0,
            }],
            outputs: (0..n_outs)
                .map(|_| TxOutput {
                    amount: 1_000,
                    recipient: addr.clone(),
                })
                .collect(),
            lock_time: 0,
            witnesses: Vec::new(),
        };
        tx.sign_ed25519(&[&kp]);
        tx
    };

    let low_tx = make_tx(1, 1);
    let high_tx = make_tx(2, 1);
    let mid_big_tx = make_tx(3, 4); // larger than low_tx alone, so requires evicting high_tx too

    let cap_bytes = low_tx.encoded_size() + high_tx.encoded_size();
    assert!(mid_big_tx.encoded_size() > low_tx.encoded_size());
    assert!(mid_big_tx.encoded_size() <= cap_bytes);

    let mut mp = Mempool::new(10, cap_bytes);
    let low_id = mp.insert(low_tx.clone(), low_tx.encoded_size() as u64 * 100).unwrap();
    let high_id = mp.insert(high_tx.clone(), high_tx.encoded_size() as u64 * 500).unwrap();

    // Mid-fee tx (rate 200) beats low_tx (100) but NOT high_tx (500), and cannot fit with high_tx present.
    let res = mp.insert(mid_big_tx.clone(), mid_big_tx.encoded_size() as u64 * 200);
    assert!(res.is_err(), "mid-fee tx must be rejected");
    assert!(mp.contains(&low_id), "low-fee tx must NOT be evicted by a rejected insert");
    assert!(mp.contains(&high_id), "high-fee tx must remain in mempool");
    assert_eq!(mp.len(), 2);
}

/// Finding #5 (MEDIUM): Storage::backup_to MUST refuse to overwrite an existing file.
#[test]
fn finding5_backup_to_never_overwrites_existing_file() {
    let dir = std::env::temp_dir().join(format!("meridian_f5_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let db_path = dir.join("node.sqlite");
    let store = Storage::open(&db_path).unwrap();
    store.set_meta("k", "v").unwrap();

    let sentinel_path = dir.join("existing.sqlite");
    std::fs::write(&sentinel_path, b"SENTINEL_DO_NOT_OVERWRITE").unwrap();

    let err = store.backup_to(&sentinel_path);
    assert!(err.is_err(), "backup_to must fail when destination already exists");
    assert_eq!(
        std::fs::read(&sentinel_path).unwrap(),
        b"SENTINEL_DO_NOT_OVERWRITE",
        "existing file contents must remain untouched"
    );

    // Backup to a fresh path must succeed.
    let fresh_path = dir.join("fresh_backup.sqlite");
    store.backup_to(&fresh_path).unwrap();
    assert!(fresh_path.exists());

    let _ = std::fs::remove_dir_all(&dir);
}

/// Finding #7 (LOW): Public testnet genesis timestamp must match 2026-12-30T00:00:00Z (1_798_588_800).
#[test]
fn finding7_public_testnet_genesis_timestamp_is_2026_12_30() {
    // 2026-12-30T00:00:00Z == 1_798_588_800
    assert_eq!(PUBLIC_TESTNET_GENESIS_TIMESTAMP, 1_798_588_800);
    let params = ChainParams::public_testnet();
    let genesis = build_genesis_block(&params);
    println!("PUBLIC_TESTNET_GENESIS_HASH={}", genesis.hash().to_hex());
    assert_eq!(genesis.header.timestamp, 1_798_588_800);
    assert_eq!(genesis.transactions[0].chain_id, params.network_magic);
}

/// Hardening: Non-empty aux_proof_hex on Hybrid PoW and uppercase hex malleability MUST be rejected.
#[test]
fn hardening_aux_proof_hex_malleability_is_rejected() {
    let params = ChainParams::fast_test();
    let mut chain = Blockchain::open_in_memory(params.clone()).unwrap();
    let miner = Keypair::from_secret_bytes(&[91u8; 32]);
    let tpl = chain
        .build_block_template(miner.address(Network::Testnet), PowAlgorithm::Hybrid, 0, 1)
        .unwrap();
    let mut blk = mine_block_template(&mut chain, tpl);

    // Hybrid PoW must reject any non-empty aux_proof_hex
    blk.header.aux_proof_hex = "abcd".to_string();
    let err = meridian_core::validate_block_precheck(&blk, &params).unwrap_err();
    assert!(matches!(err, ConsensusError::InvalidAuxProof));

    // Uppercase hex must be rejected as non-canonical even for VerifiableWork
    let mut vparams = params;
    vparams.allowed_pow_algos = vec![PowAlgorithm::VerifiableWork];
    blk.header.pow_algo = PowAlgorithm::VerifiableWork as u8;
    blk.header.aux_proof_hex = "Abcd".to_string();
    let err2 = meridian_core::validate_block_precheck(&blk, &vparams).unwrap_err();
    assert!(matches!(err2, ConsensusError::InvalidAuxProof));
}

/// Hardening: MIP-0001 version 2 coinbase transactions MUST be rejected before activation height.
#[test]
fn hardening_mip0001_v2_coinbase_rejected_before_activation() {
    let mut params = ChainParams::fast_test();
    params.mip0001_activation_height = 5;
    let mut chain = Blockchain::open_in_memory(params).unwrap();
    let miner = Keypair::from_secret_bytes(&[92u8; 32]);
    let mut tpl = chain
        .build_block_template(miner.address(Network::Testnet), PowAlgorithm::Hybrid, 0, 1)
        .unwrap();
    tpl.transactions[0].version = Transaction::VERSION_V2_BINARY_WITNESS;
    let (mr, wr) = Block::compute_roots(&tpl.transactions);
    tpl.header.merkle_root = mr;
    tpl.header.witness_root = wr;
    let blk = mine_block_template(&mut chain, tpl);
    let err = chain.submit_block(blk).unwrap_err();
    assert!(
        matches!(err, ChainError::Consensus(ConsensusError::TxError(_))),
        "expected TxError for premature v2 coinbase, got {err:?}"
    );
}

/// Reliability Gate #4: Normal restart + online SQLite backup restore MUST match a clean
/// genesis-to-tip replay bit-for-bit across 250 blocks with real spends on tip hash,
/// cumulative work, total supply, and full UTXO set.
#[test]
fn reliability_backup_restart_and_clean_replay_match_bit_for_bit() {
    use std::time::Instant;

    const BENCH_BLOCKS: u64 = 250;
    let dir = std::env::temp_dir().join(format!("meridian_rel_recovery_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let db_path = dir.join("live.sqlite");
    let backup_path = dir.join("backup.sqlite");
    let params = ChainParams::fast_test();
    let miner = Keypair::from_secret_bytes(&[77u8; 32]);
    let recipient = Keypair::from_secret_bytes(&[88u8; 32]);
    let now = Blockchain::now_unix_secs();
    let step = params.target_block_time_secs.max(1);
    let base_ts = now.saturating_sub((BENCH_BLOCKS + 10) * step);

    let mut mined_blocks = Vec::with_capacity(BENCH_BLOCKS as usize);
    let mut spends_included = 0usize;
    let (live_tip, live_supply, live_utxos) = {
        let mut chain = Blockchain::open(&db_path, params.clone()).unwrap();
        // Mine 250 blocks with a real spend every 25 blocks once coinbases mature
        for h in 1..=BENCH_BLOCKS {
            if h >= 10 && h % 25 == 0 {
                let (_, _, utxos) = chain.get_balance(&miner.address(Network::Testnet).encode()).unwrap();
                if let Some(spendable) = utxos
                    .into_iter()
                    .find(|u| (!u.is_coinbase || h >= u.height + params.coinbase_maturity) && u.output.amount > 1_500_000_000)
                {
                    let mut tx = Transaction {
                        version: 1,
                        chain_id: params.network_magic,
                        inputs: vec![TxInput { prevout: spendable.outpoint, sequence: 0 }],
                        outputs: vec![
                            TxOutput { amount: 1_000_000_000, recipient: recipient.address(Network::Testnet) },
                            TxOutput { amount: spendable.output.amount - 1_000_100_000, recipient: miner.address(Network::Testnet) },
                        ],
                        lock_time: 0,
                        witnesses: Vec::new(),
                    };
                    tx.sign_ed25519(&[&miner]);
                    chain.submit_transaction(tx).unwrap();
                    spends_included += 1;
                }
            }
            let mut tpl = chain
                .build_block_template(miner.address(Network::Testnet), PowAlgorithm::Hybrid, 0, h)
                .unwrap();
            tpl.header.timestamp = base_ts + h * step;
            let blk = mine_block_template(&mut chain, tpl);
            chain.submit_block_with_time(blk.clone(), now).unwrap();
            mined_blocks.push(blk);
        }
        let t_backup = Instant::now();
        chain.storage.backup_to(&backup_path).unwrap();
        let backup_ms = t_backup.elapsed().as_millis();
        println!("reliability_benchmark({BENCH_BLOCKS}blks, {spends_included}spends): online_backup_ms={backup_ms}");
        (
            chain.tip_meta().unwrap(),
            chain.storage.total_utxo_supply().unwrap(),
            chain.storage.all_utxos().unwrap(),
        )
    };
    assert!(spends_included >= 9, "expected periodic spends across 250-block benchmark");

    // 1. Ordinary restart: reopen the persisted SQLite database
    let t_restart = Instant::now();
    let restarted = Blockchain::open(&db_path, params.clone()).unwrap();
    let restart_ms = t_restart.elapsed().as_millis();
    assert_eq!(restarted.tip_meta().unwrap().hash, live_tip.hash);
    assert_eq!(restarted.storage.total_utxo_supply().unwrap(), live_supply);
    assert_eq!(restarted.storage.all_utxos().unwrap(), live_utxos);

    // 2. Backup recovery: open the backed-up SQLite file independently
    let t_restore = Instant::now();
    let restored = Blockchain::open(&backup_path, params.clone()).unwrap();
    let restore_ms = t_restore.elapsed().as_millis();
    assert_eq!(restored.tip_meta().unwrap().hash, live_tip.hash);
    assert_eq!(restored.storage.total_utxo_supply().unwrap(), live_supply);
    assert_eq!(restored.storage.all_utxos().unwrap(), live_utxos);

    // 3. Clean replay from genesis into a brand-new empty node
    let t_replay = Instant::now();
    let mut clean = Blockchain::open_in_memory(params).unwrap();
    for blk in mined_blocks {
        clean.submit_block_with_time(blk, now).unwrap();
    }
    let replay_ms = t_replay.elapsed().as_millis();
    assert_eq!(clean.tip_meta().unwrap().hash, live_tip.hash);
    assert_eq!(clean.tip_meta().unwrap().cum_work, live_tip.cum_work);
    assert_eq!(clean.storage.total_utxo_supply().unwrap(), live_supply);
    assert_eq!(clean.storage.all_utxos().unwrap(), live_utxos);

    println!(
        "reliability_benchmark({BENCH_BLOCKS}blks): restart_ms={restart_ms} restore_ms={restore_ms} clean_replay_ms={replay_ms} utxos={}",
        live_utxos.len()
    );

    let _ = std::fs::remove_dir_all(&dir);
}
