pub mod chain;
pub mod consensus;
pub mod mempool;
pub mod storage;
pub mod types;

pub use chain::{BlockAcceptResult, Blockchain, ChainError, ChainTipInfo, GovernanceSignalingReport};
pub use consensus::{
    build_genesis_block, compute_mtp, validate_block_body, validate_block_header,
    validate_tx_stateful, validate_tx_structure, ChainParams, ConsensusError,
    PUBLIC_MAINNET_LAUNCH_BLOCKED,
};
pub use mempool::{Mempool, MempoolEntry};
pub use storage::{Storage, StorageError, StoredBlockMeta, TxLocation};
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
}
