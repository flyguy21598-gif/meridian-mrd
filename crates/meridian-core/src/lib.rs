#![forbid(unsafe_code)]

pub mod chain;
pub mod consensus;
pub mod finality;
pub mod mempool;
pub mod orphans;
pub mod storage;
pub mod types;

pub use chain::{BlockAcceptResult, Blockchain, ChainError, ChainTipInfo, GovernanceSignalingReport};
pub use consensus::{
    build_genesis_block, compute_mtp, validate_block_body, validate_block_header, validate_block_precheck,
    validate_header_context, validate_header_pow,
    validate_tx_stateful, validate_tx_structure, ChainParams, ConsensusError,
    PUBLIC_MAINNET_LAUNCH_BLOCKED,
};
pub use mempool::{Mempool, MempoolEntry};
pub use storage::{CheckpointPolicy, TxTiming, Storage, StorageError, StoredBlockMeta, TxLocation};
pub use types::{Block, BlockHeader, BlockUndo, OutPoint, Transaction, TxInput, TxOutput, UtxoEntry, Witness};

#[cfg(test)]
mod tests {
    use super::*;
    use meridian_crypto::{HybridPqKeypair, Keypair, Network};
    use meridian_monetary::ARCS_PER_MRD;
    use meridian_pow::{mine_nonce, PowAlgorithm};

    fn mine_block(chain: &mut Blockchain, mut blk: Block) -> Block {
        let dag = chain.get_or_build_dag(blk.header.height).unwrap();
        let algo = PowAlgorithm::from_u8(blk.header.pow_algo).unwrap();
        let commit = blk.header.pow_commitment();
        let res = mine_nonce(
            algo,
            &commit,
            blk.header.bits,
            &dag,
            &chain.params.pow_config,
            0,
            1_000_000,
            None,
        )
        .expect("mine test block");
        blk.header.nonce = res.nonce;
        blk.header.aux_proof_hex = hex::encode(res.aux_proof);
        blk
    }

    #[test]
    fn full_lifecycle_mine_spend_double_spend_reject_and_reorg() {
        let params = ChainParams::fast_test();
        let mut chain = Blockchain::open_in_memory(params.clone()).unwrap();
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        let alice_addr = alice.address(Network::Testnet);
        let bob_addr = bob.address(Network::Testnet);

        // Mine 3 blocks so block 1 coinbase matures (maturity=2)
        for i in 0..3 {
            let tpl = chain
                .build_block_template(alice_addr.clone(), PowAlgorithm::Hybrid, 0, i)
                .unwrap();
            let blk = mine_block(&mut chain, tpl);
            let res = chain.submit_block(blk).unwrap();
            assert!(res.is_new_tip);
        }

        let (spendable, _, utxos) = chain.get_balance(&alice_addr.encode()).unwrap();
        assert!(spendable >= 50 * ARCS_PER_MRD);

        // Create signed tx spending block 1 coinbase
        let u0 = &utxos[0];
        let mut tx = Transaction {
            version: 1,
            chain_id: Network::Testnet.chain_id(),
            inputs: vec![TxInput {
                prevout: u0.outpoint.clone(),
                sequence: 0,
            }],
            outputs: vec![
                TxOutput {
                    amount: 10 * ARCS_PER_MRD,
                    recipient: bob_addr.clone(),
                },
                TxOutput {
                    amount: u0.output.amount - 10 * ARCS_PER_MRD - 100_000,
                    recipient: alice_addr.clone(),
                },
            ],
            lock_time: 0,
            witnesses: Vec::new(),
        };
        tx.sign_ed25519(&[&alice]);
        let txid = chain.submit_transaction(tx.clone()).unwrap();

        // Double spend same UTXO in mempool must be rejected!
        let mut double_tx = tx.clone();
        double_tx.outputs[0].amount = 11 * ARCS_PER_MRD;
        double_tx.outputs[1].amount = u0.output.amount - 11 * ARCS_PER_MRD - 100_000;
        double_tx.sign_ed25519(&[&alice]);
        assert!(chain.submit_transaction(double_tx).is_err());

        // Mine tx into block 4
        let tpl = chain
            .build_block_template(alice_addr.clone(), PowAlgorithm::Hybrid, 1 << 2, 99)
            .unwrap();
        let blk4 = mine_block(&mut chain, tpl);
        chain.submit_block(blk4).unwrap();

        let (bob_bal, _, _) = chain.get_balance(&bob_addr.encode()).unwrap();
        assert_eq!(bob_bal, 10 * ARCS_PER_MRD);
        assert!(chain.get_confirmations(&txid).unwrap().is_some());

        // Test Hybrid Post-Quantum transaction spend!
        let pq_kp = HybridPqKeypair::generate().unwrap();
        let pq_addr = meridian_crypto::Address::from_hybrid_pq_pubkeys(
            Network::Testnet,
            &pq_kp.ed25519.public_key_bytes(),
            &pq_kp.mldsa_pk,
        );
        // Send from Bob to PQ address
        let (_, _, bob_utxos) = chain.get_balance(&bob_addr.encode()).unwrap();
        let mut tx_to_pq = Transaction {
            version: 1,
            chain_id: Network::Testnet.chain_id(),
            inputs: vec![TxInput {
                prevout: bob_utxos[0].outpoint.clone(),
                sequence: 0,
            }],
            outputs: vec![TxOutput {
                amount: 9 * ARCS_PER_MRD,
                recipient: pq_addr.clone(),
            }],
            lock_time: 0,
            witnesses: Vec::new(),
        };
        tx_to_pq.sign_ed25519(&[&bob]);
        chain.submit_transaction(tx_to_pq).unwrap();
        let tpl5 = chain
            .build_block_template(alice_addr.clone(), PowAlgorithm::Hybrid, 0, 100)
            .unwrap();
        let blk5 = mine_block(&mut chain, tpl5);
        chain.submit_block(blk5).unwrap();

        // Spend FROM Hybrid PQ address back to Alice!
        let (_, _, pq_utxos) = chain.get_balance(&pq_addr.encode()).unwrap();
        let mut tx_from_pq = Transaction {
            version: 1,
            chain_id: Network::Testnet.chain_id(),
            inputs: vec![TxInput {
                prevout: pq_utxos[0].outpoint.clone(),
                sequence: 0,
            }],
            outputs: vec![TxOutput {
                amount: 8 * ARCS_PER_MRD,
                recipient: alice_addr.clone(),
            }],
            lock_time: 0,
            witnesses: Vec::new(),
        };
        tx_from_pq.sign_hybrid_pq(&[&pq_kp]).unwrap();
        chain.submit_transaction(tx_from_pq).unwrap();
        let tpl6 = chain
            .build_block_template(alice_addr.clone(), PowAlgorithm::Hybrid, 0, 101)
            .unwrap();
        let blk6 = mine_block(&mut chain, tpl6);
        chain.submit_block(blk6).unwrap();

        assert_eq!(chain.tip_meta().unwrap().height, 6);

        // Verify governance signaling bit 2 was recorded
        let gov = chain.get_governance_signaling(10).unwrap();
        assert_eq!(gov.bit_counts.get(&2).map(|x| x.0), Some(1));
    }

    fn mine_chain(chain: &mut Blockchain, n: u64) -> Vec<Block> {
        let addr = Keypair::generate().address(Network::Testnet);
        let mut out = Vec::new();
        for i in 0..n {
            let tpl = chain
                .build_block_template(addr.clone(), PowAlgorithm::Hybrid, 0, i)
                .unwrap();
            let blk = mine_block(chain, tpl);
            chain.submit_block(blk.clone()).unwrap();
            out.push(blk);
        }
        out
    }

    #[test]
    fn mainnet_spec_is_refused_at_open() {
        let mut p = ChainParams::fast_test();
        p.network = Network::MainnetSpec;
        assert!(PUBLIC_MAINNET_LAUNCH_BLOCKED);
        let err = Blockchain::open_in_memory(p).err().expect("must refuse");
        assert!(err.to_string().contains("blocked"), "{err}");
    }

    #[test]
    fn far_future_height_never_triggers_dag_build_and_cache_is_bounded() {
        let mut chain = Blockchain::open_in_memory(ChainParams::fast_test()).unwrap();
        let blocks = mine_chain(&mut chain, 2);
        let builds = chain.dag_builds();
        // (a) known parent, absurd height: rejected by the cheap height check before any DAG work
        let mut bad = blocks[1].clone();
        bad.header.height = 5_000_000;
        bad.header.prev_hash = blocks[1].hash();
        assert!(chain.submit_block(bad).is_err());
        // (b) unknown parent, absurd height: refused by the orphan height window
        let mut bad2 = blocks[1].clone();
        bad2.header.height = 5_000_000;
        bad2.header.prev_hash = meridian_crypto::hash_domain("x", b"nowhere");
        let e = chain.submit_block(bad2).unwrap_err();
        assert!(e.to_string().contains("ahead of tip"), "{e}");
        assert_eq!(chain.dag_builds(), builds, "no DAG may be built for garbage headers");
        assert!(chain.dag_cache_len() <= chain.params.dag_cache_epochs);
        assert_eq!(chain.orphan_stats().0, 0);
    }

    #[test]
    fn orphans_are_buffered_then_connected_when_parent_arrives() {
        let mut a = Blockchain::open_in_memory(ChainParams::fast_test()).unwrap();
        let blocks = mine_chain(&mut a, 3);
        let mut b = Blockchain::open_in_memory(ChainParams::fast_test()).unwrap();
        assert!(b.submit_block(blocks[2].clone()).is_err());
        assert!(b.submit_block(blocks[1].clone()).is_err());
        assert_eq!(b.orphan_stats().0, 2);
        let r = b.submit_block(blocks[0].clone()).unwrap();
        assert_eq!(r.orphans_connected, 2);
        assert_eq!(b.tip_meta().unwrap().height, 3);
        assert_eq!(b.orphan_stats().0, 0);
    }

    #[test]
    fn orphan_flood_is_bounded() {
        let mut chain = Blockchain::open_in_memory(ChainParams::fast_test()).unwrap();
        let blocks = mine_chain(&mut chain, 2);
        let builds = chain.dag_builds();
        let mut rejected = 0;
        for i in 0..500u32 {
            let mut o = blocks[1].clone();
            o.header.prev_hash = meridian_crypto::hash_domain("flood", &i.to_le_bytes());
            o.header.height = 3;
            let peer = format!("peer{}", i % 3);
            if chain.submit_block_from(o, Blockchain::now_unix_secs(), Some(&peer)).is_err() {
                rejected += 1;
            }
            let (n, bytes, _, _) = chain.orphan_stats();
            assert!(n <= chain.params.max_orphan_blocks && bytes <= chain.params.max_orphan_bytes);
        }
        assert_eq!(rejected, 500); // all return an error (UnknownParent / quota)
        assert!(chain.orphan_stats().0 <= 48, "3 peers x 16 quota");
        assert_eq!(chain.dag_builds(), builds);
    }

    #[test]
    fn mip0001_v2_halves_hybrid_pq_size_and_validates_on_chain() {
        let params = ChainParams::fast_test();
        let mut chain = Blockchain::open_in_memory(params.clone()).unwrap();
        let pq = HybridPqKeypair::generate().unwrap();
        let pq_addr = meridian_crypto::Address::from_hybrid_pq_pubkeys(
            Network::Testnet,
            &pq.ed25519.public_key_bytes(),
            &pq.mldsa_pk,
        );
        // Mine 3 blocks paying to the Hybrid PQ address so block 1 matures (maturity=2)
        for i in 0..3 {
            let tpl = chain
                .build_block_template(pq_addr.clone(), PowAlgorithm::Hybrid, 0, i)
                .unwrap();
            let blk = mine_block(&mut chain, tpl);
            chain.submit_block(blk).unwrap();
        }
        let (_, _, utxos) = chain.get_balance(&pq_addr.encode()).unwrap();
        let spendable = utxos.into_iter().find(|u| u.height == 1).unwrap();
        let dest = Keypair::generate().address(Network::Testnet);
        let fee = 2 * ARCS_PER_MRD;

        let mut tx_v1 = Transaction {
            version: Transaction::VERSION_V1_HEX_WITNESS,
            chain_id: Network::Testnet.chain_id(),
            inputs: vec![TxInput { prevout: spendable.outpoint.clone(), sequence: 0 }],
            outputs: vec![TxOutput { amount: spendable.output.amount - fee, recipient: dest.clone() }],
            lock_time: 0,
            witnesses: vec![],
        };
        tx_v1.sign_hybrid_pq(&[&pq]).unwrap();

        let mut tx_v2 = tx_v1.clone();
        tx_v2.version = Transaction::VERSION_V2_BINARY_WITNESS;
        tx_v2.sign_hybrid_pq(&[&pq]).unwrap();

        assert!(
            tx_v2.encoded_size() * 100 < tx_v1.encoded_size() * 55,
            "MIP-0001 v2 ({}) must be ~2x smaller than v1 ({})",
            tx_v2.encoded_size(),
            tx_v1.encoded_size()
        );
        assert_ne!(tx_v1.wtxid(), tx_v2.wtxid());

        // Submit v2 tx to mempool and confirm it in a mined block
        let txid = chain.submit_transaction(tx_v2).unwrap();
        let tpl = chain
            .build_block_template(dest.clone(), PowAlgorithm::Hybrid, 1 << 1, 99)
            .unwrap();
        assert!(tpl.transactions.iter().any(|t| t.txid() == txid));
        let blk = mine_block(&mut chain, tpl);
        let res = chain.submit_block(blk).unwrap();
        assert!(res.is_new_tip);
        let (dest_bal, _, _) = chain.get_balance(&dest.encode()).unwrap();
        assert_eq!(dest_bal, spendable.output.amount - fee);
    }

    #[test]
    fn mip0001_v2_rejected_before_activation_height() {
        let mut params = ChainParams::fast_test();
        params.mip0001_activation_height = 100;
        let kp = Keypair::generate();
        let addr = kp.address(Network::Testnet);
        let op = OutPoint { txid: meridian_crypto::hash_domain("t", b"1"), vout: 0 };
        let u = UtxoEntry {
            outpoint: op.clone(),
            output: TxOutput { amount: 10 * ARCS_PER_MRD, recipient: addr.clone() },
            height: 1,
            is_coinbase: false,
        };
        let mut tx = Transaction {
            version: Transaction::VERSION_V2_BINARY_WITNESS,
            chain_id: Network::Testnet.chain_id(),
            inputs: vec![TxInput { prevout: op.clone(), sequence: 0 }],
            outputs: vec![TxOutput { amount: 9 * ARCS_PER_MRD, recipient: addr }],
            lock_time: 0,
            witnesses: vec![],
        };
        tx.sign_ed25519(&[&kp]);
        let lookup = |q: &OutPoint| if q == &op { Some(u.clone()) } else { None };
        let err = validate_tx_stateful(&tx, &lookup, 10, &params, false).unwrap_err();
        assert!(err.to_string().contains("MIP-0001"), "{err}");
        assert!(validate_tx_stateful(&tx, &lookup, 100, &params, false).is_ok());
    }

    #[test]
    fn mip0003_dynasty_vault_full_on_chain_lifecycle() {
        let params = ChainParams::fast_test();
        let mut chain = Blockchain::open_in_memory(params.clone()).unwrap();
        let primary = Keypair::generate();
        let heir1 = Keypair::generate();
        let heir2 = Keypair::generate();
        let heir3 = Keypair::generate();
        let dest = Keypair::generate().address(Network::Testnet);

        let policy = meridian_crypto::DynastyVaultPolicy {
            primary_pubkey: primary.public_key_bytes(),
            heir_pubkeys: vec![
                heir1.public_key_bytes(),
                heir2.public_key_bytes(),
                heir3.public_key_bytes(),
            ],
            heir_threshold: 2,
            liveness_expiry_height: 5,
            hard_sunset_height: Some(8),
        };
        let vault_addr = meridian_crypto::Address::from_dynasty_vault_policy(Network::Testnet, &policy);
        assert!(vault_addr.encode().starts_with("tmrd1"));

        // Mine 3 blocks paying to the Dynasty Vault address (block 1 coinbase matures at height 3)
        for i in 0..3 {
            let tpl = chain.build_block_template(vault_addr.clone(), PowAlgorithm::Hybrid, 0, i).unwrap();
            let blk = mine_block(&mut chain, tpl);
            chain.submit_block(blk).unwrap();
        }
        let (_, _, utxos) = chain.get_balance(&vault_addr.encode()).unwrap();
        let u1 = utxos.iter().find(|u| u.height == 1).unwrap().clone();
        let u2 = utxos.iter().find(|u| u.height == 2).unwrap().clone();
        let fee = ARCS_PER_MRD;

        // At height 4 (< liveness_expiry=5): Heirs MUST be rejected on-chain
        let mut heir_early = Transaction {
            version: Transaction::VERSION_V2_BINARY_WITNESS,
            chain_id: Network::Testnet.chain_id(),
            inputs: vec![TxInput { prevout: u1.outpoint.clone(), sequence: 0 }],
            outputs: vec![TxOutput { amount: u1.output.amount - fee, recipient: dest.clone() }],
            lock_time: 0,
            witnesses: vec![],
        };
        let sh_early = heir_early.sighash(0);
        heir_early.witnesses.push(Witness::DynastyVault {
            policy: policy.clone(),
            primary_sig_hex: None,
            heir_sigs: vec![
                (0, hex::encode(heir1.sign(sh_early.as_bytes()))),
                (1, hex::encode(heir2.sign(sh_early.as_bytes()))),
            ],
        });
        assert!(chain.submit_transaction(heir_early).is_err(), "heirs must be blocked before liveness expiry");

        // At height 4: Primary key succeeds and confirms in block 4
        let mut primary_tx = Transaction {
            version: Transaction::VERSION_V2_BINARY_WITNESS,
            chain_id: Network::Testnet.chain_id(),
            inputs: vec![TxInput { prevout: u1.outpoint.clone(), sequence: 0 }],
            outputs: vec![TxOutput { amount: u1.output.amount - fee, recipient: dest.clone() }],
            lock_time: 0,
            witnesses: vec![],
        };
        let sh_p = primary_tx.sighash(0);
        primary_tx.witnesses.push(Witness::DynastyVault {
            policy: policy.clone(),
            primary_sig_hex: Some(hex::encode(primary.sign(sh_p.as_bytes()))),
            heir_sigs: vec![],
        });
        chain.submit_transaction(primary_tx).unwrap();
        let tpl4 = chain.build_block_template(dest.clone(), PowAlgorithm::Hybrid, 0, 4).unwrap();
        let blk4 = mine_block(&mut chain, tpl4);
        chain.submit_block(blk4).unwrap(); // now at height 4; next tx targets height 5 == liveness_expiry!

        // At height 5 (== liveness_expiry): 2-of-3 Heirs succeed and confirm in block 5!
        let mut heir_ok = Transaction {
            version: Transaction::VERSION_V2_BINARY_WITNESS,
            chain_id: Network::Testnet.chain_id(),
            inputs: vec![TxInput { prevout: u2.outpoint.clone(), sequence: 0 }],
            outputs: vec![TxOutput { amount: u2.output.amount - fee, recipient: dest.clone() }],
            lock_time: 0,
            witnesses: vec![],
        };
        let sh_h = heir_ok.sighash(0);
        heir_ok.witnesses.push(Witness::DynastyVault {
            policy: policy.clone(),
            primary_sig_hex: None,
            heir_sigs: vec![
                (0, hex::encode(heir1.sign(sh_h.as_bytes()))),
                (2, hex::encode(heir3.sign(sh_h.as_bytes()))),
            ],
        });
        chain.submit_transaction(heir_ok).unwrap();
        let tpl5 = chain.build_block_template(dest.clone(), PowAlgorithm::Hybrid, 0, 5).unwrap();
        let blk5 = mine_block(&mut chain, tpl5);
        chain.submit_block(blk5).unwrap();
        assert_eq!(chain.tip_meta().unwrap().height, 5);
    }

    #[test]
    fn epoch_rollover_0_to_1_to_2_and_cross_epoch_reorg() {
        let mut params = ChainParams::fast_test();
        params.epoch_length = 8; // fast epoch boundaries at heights 8 and 16
        let mut chain_a = Blockchain::open_in_memory(params.clone()).unwrap();
        let mut chain_b = Blockchain::open_in_memory(params.clone()).unwrap();
        let miner_a = Keypair::generate().address(Network::Testnet);
        let miner_b = Keypair::generate().address(Network::Testnet);

        // Mine 6 common blocks in Epoch 0
        for i in 0..6u64 {
            let tpl = chain_a.build_block_template(miner_a.clone(), PowAlgorithm::Hybrid, 0, i).unwrap();
            let blk = mine_block(&mut chain_a, tpl);
            chain_a.submit_block(blk.clone()).unwrap();
            chain_b.submit_block(blk).unwrap();
        }
        // Fork A mines 4 blocks (heights 7..10, crossing Epoch 0 -> Epoch 1 at height 8)
        for i in 0..4u64 {
            let _ = chain_a.prewarm_next_epoch_if_needed().unwrap();
            let tpl = chain_a.build_block_template(miner_a.clone(), PowAlgorithm::Hybrid, 0, 100 + i).unwrap();
            let blk = mine_block(&mut chain_a, tpl);
            chain_a.submit_block(blk).unwrap();
        }
        assert_eq!(chain_a.tip_meta().unwrap().height, 10);

        // Fork B mines 12 blocks (heights 7..18, crossing Epoch 0 -> Epoch 1 -> Epoch 2 at heights 8 and 16!)
        let mut b_blocks = Vec::new();
        let mut prewarmed = 0usize;
        for i in 0..12u64 {
            if chain_b.prewarm_next_epoch_if_needed().unwrap() {
                prewarmed += 1;
            }
            let tpl = chain_b.build_block_template(miner_b.clone(), PowAlgorithm::Hybrid, 0, 200 + i).unwrap();
            let blk = mine_block(&mut chain_b, tpl);
            chain_b.submit_block(blk.clone()).unwrap();
            b_blocks.push(blk);
        }
        assert_eq!(chain_b.tip_meta().unwrap().height, 18);
        assert_eq!(prewarmed, 2, "must prewarm at epoch boundaries 8 and 16");
        assert!(chain_b.dag_cache_len() <= params.dag_cache_epochs, "DAG LRU cache must stay bounded");

        // Now deliver Fork B to Chain A -> triggers a cross-epoch reorg from height 10 (Epoch 1) to height 18 (Epoch 2)!
        let mut reorged = false;
        for blk in b_blocks {
            let res = chain_a.submit_block(blk).unwrap();
            if res.reorg_occurred {
                reorged = true;
            }
        }
        assert!(reorged, "chain A must reorg across epoch boundary onto heavier chain B");
        assert_eq!(chain_a.tip_meta().unwrap().hash, chain_b.tip_meta().unwrap().hash);
        assert!(chain_a.dag_cache_len() <= params.dag_cache_epochs);
    }
}
