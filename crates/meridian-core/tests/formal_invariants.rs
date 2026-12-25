//! Exhaustive & Mathematical Invariant Proofs for Meridian (MRD) Consensus Primitives.
//!
//! Runs on every `cargo test --workspace` and CI commit to prove universal properties
//! across monetary policy, PoW target/work arithmetic, Extended Binary Golay [24,12,8]
//! error correction, UTXO value conservation, and the public mainnet safety interlock.

use meridian_core::{
    validate_block_body, Block, BlockHeader, Blockchain, ChainParams, ConsensusError, OutPoint,
    Transaction, TxOutput, UtxoEntry, Witness, PUBLIC_MAINNET_LAUNCH_BLOCKED,
};
use meridian_crypto::{golay24_decode, golay24_encode, Hash256, Keypair, Network};
use meridian_monetary::{
    compute_bounded_tail_subsidy, consensus_block_subsidy, phase1_smooth_subsidy,
    DECAY_EPOCH_BLOCKS, INITIAL_BLOCK_SUBSIDY_ARCS, MAX_TAIL_SUBSIDY_ARCS, MIN_TAIL_SUBSIDY_ARCS,
    TARGET_FEE_SECURITY_ARCS,
};
use meridian_pow::{bits_to_target, block_work, PowAlgorithm};

#[test]
fn proof_monetary_subsidy_total_bounds_and_monotonicity() {
    // 1. Genesis (height 0) is strictly zero-premine for all possible fee inputs.
    for fees in [0u64, 1, TARGET_FEE_SECURITY_ARCS, u64::MAX / 2, u64::MAX] {
        assert_eq!(consensus_block_subsidy(0, fees), 0);
    }

    // 2. Bounded tail is strictly within [0.50, 2.00 MRD] and monotonically non-increasing in fees.
    let mut prev_tail = MAX_TAIL_SUBSIDY_ARCS;
    for step in 0..=10_000u64 {
        let fees = if step == 10_000 {
            u64::MAX
        } else {
            (TARGET_FEE_SECURITY_ARCS.saturating_mul(2) / 10_000).saturating_mul(step)
        };
        let tail = compute_bounded_tail_subsidy(fees);
        assert!(
            (MIN_TAIL_SUBSIDY_ARCS..=MAX_TAIL_SUBSIDY_ARCS).contains(&tail),
            "tail {tail} escaped [{MIN_TAIL_SUBSIDY_ARCS}, {MAX_TAIL_SUBSIDY_ARCS}] at fees={fees}"
        );
        assert!(
            tail <= prev_tail,
            "tail not monotone: tail({fees})={tail} > prev={prev_tail}"
        );
        prev_tail = tail;
    }
    assert_eq!(compute_bounded_tail_subsidy(0), MAX_TAIL_SUBSIDY_ARCS);
    assert_eq!(
        compute_bounded_tail_subsidy(TARGET_FEE_SECURITY_ARCS),
        MIN_TAIL_SUBSIDY_ARCS
    );
    assert_eq!(compute_bounded_tail_subsidy(u64::MAX), MIN_TAIL_SUBSIDY_ARCS);

    // 3. Phase-1 smooth decay is monotonically non-increasing across all 205 epochs and never overflows.
    let mut prev_smooth = INITIAL_BLOCK_SUBSIDY_ARCS;
    for epoch in 0..=205u64 {
        let h = epoch.saturating_mul(DECAY_EPOCH_BLOCKS);
        let s = phase1_smooth_subsidy(h);
        assert!(s <= prev_smooth, "phase1 non-monotone at epoch {epoch}");
        prev_smooth = s;
    }
    assert_eq!(phase1_smooth_subsidy(u64::MAX), 0);

    // 4. Combined consensus_block_subsidy(h, fees) for h >= 1 is always in [MIN_TAIL, INITIAL].
    for h in [
        1u64,
        2,
        DECAY_EPOCH_BLOCKS,
        DECAY_EPOCH_BLOCKS + 1,
        10_000_000,
        50_000_000,
        u64::MAX,
    ] {
        for fees in [0u64, 1, TARGET_FEE_SECURITY_ARCS / 2, TARGET_FEE_SECURITY_ARCS, u64::MAX] {
            let s = consensus_block_subsidy(h, fees);
            assert!(
                (MIN_TAIL_SUBSIDY_ARCS..=INITIAL_BLOCK_SUBSIDY_ARCS).contains(&s),
                "subsidy({h}, {fees})={s} out of global bounds"
            );
        }
    }
}

#[test]
fn proof_block_work_monotonicity_and_total_safety() {
    // 1. Total safety (zero panics) across extreme u32 compact encodings.
    for bits in [
        0u32,
        1,
        0x007f_ffff,
        0x0100_0001,
        0x0300_0001,
        0x1d00_ffff,
        0x1e0f_ffff,
        0x200f_ffff,
        0x207f_ffff,
        0x217f_ffff,
        0xff7f_ffff,
        u32::MAX,
    ] {
        let _ = bits_to_target(bits);
        let _ = block_work(bits);
    }

    // 2. Monotonicity: smaller target => >= block_work across all valid exponents 3..=32.
    let mut samples: Vec<([u8; 32], u128)> = Vec::new();
    for exp in 3u32..=32 {
        for man in [0x0001_0000u32, 0x0010_0000, 0x0040_0000, 0x007f_ffff] {
            let bits = (exp << 24) | man;
            samples.push((bits_to_target(bits), block_work(bits)));
        }
    }
    samples.sort_by_key(|(t, _)| *t);
    for w in samples.windows(2) {
        if w[0].0 < w[1].0 {
            assert!(
                w[0].1 >= w[1].1,
                "block_work monotonicity violated: work({:?})={} < work({:?})={}",
                w[0].0,
                w[0].1,
                w[1].0,
                w[1].1
            );
        }
    }
}

#[test]
fn proof_golay24_exhaustive_hamming_ball_radius_3() {
    // 1. Exhaustive minimum distance proof across ALL 4,096 codewords (2^12).
    assert_eq!(golay24_encode(0), 0);
    for m in 1u16..4096 {
        let cw = golay24_encode(m);
        let wt = cw.count_ones();
        assert!(
            wt >= 8,
            "Golay [24,12,8] minimum distance violated: m={m} cw=0x{cw:06x} wt={wt}"
        );
        assert_eq!(golay24_decode(cw), Some(m));
    }

    // 2. Exhaustive decoding proof across ALL 2,325 error vectors in the Hamming ball of radius 3:
    //    C(24,0)=1 + C(24,1)=24 + C(24,2)=276 + C(24,3)=2024 = 2325.
    let test_msgs = [0x000u16, 0x5A3, 0xA5C, 0xFFF];
    for &msg in &test_msgs {
        let cw = golay24_encode(msg);
        let mut tested = 0usize;
        // Weight 0
        assert_eq!(golay24_decode(cw), Some(msg));
        tested += 1;
        // Weight 1
        for i in 0..24u32 {
            assert_eq!(golay24_decode(cw ^ (1 << i)), Some(msg));
            tested += 1;
        }
        // Weight 2
        for i in 0..24u32 {
            for j in (i + 1)..24u32 {
                assert_eq!(golay24_decode(cw ^ (1 << i) ^ (1 << j)), Some(msg));
                tested += 1;
            }
        }
        // Weight 3
        for i in 0..24u32 {
            for j in (i + 1)..24u32 {
                for k in (j + 1)..24u32 {
                    assert_eq!(
                        golay24_decode(cw ^ (1 << i) ^ (1 << j) ^ (1 << k)),
                        Some(msg)
                    );
                    tested += 1;
                }
            }
        }
        assert_eq!(tested, 2325, "must cover 100% of Hamming ball radius 3");
    }
}

#[test]
fn proof_value_conservation_and_mainnet_interlock() {
    assert!(PUBLIC_MAINNET_LAUNCH_BLOCKED);
    let mut mainnet = ChainParams::private_testnet();
    mainnet.network = Network::MainnetSpec;
    assert!(Blockchain::open_in_memory(mainnet).is_err());

    // Any +1 arc over exact subsidy must be rejected by validate_block_body.
    let params = ChainParams::fast_test();
    let addr = Keypair::generate().address(Network::Testnet);
    for h in [1u64, 100, 1_000_000, 20_000_000] {
        let exact = consensus_block_subsidy(h, 0);
        let cb = Transaction {
            version: Transaction::VERSION_V1_HEX_WITNESS,
            chain_id: params.network.chain_id(),
            inputs: Vec::new(),
            outputs: vec![TxOutput {
                amount: exact + 1,
                recipient: addr.clone(),
            }],
            lock_time: 0,
            witnesses: vec![Witness::Coinbase {
                height: h,
                extra_nonce: 0,
                memo: "inv".into(),
            }],
        };
        let txs = vec![cb];
        let (merkle_root, witness_root) = Block::compute_roots(&txs);
        let blk = Block {
            header: BlockHeader {
                version: BlockHeader::BASE_VERSION,
                height: h,
                prev_hash: Hash256::ZERO,
                merkle_root,
                witness_root,
                timestamp: params.genesis_timestamp + h,
                bits: params.initial_bits,
                nonce: 0,
                pow_algo: PowAlgorithm::Hybrid as u8,
                aux_proof_hex: String::new(),
            },
            transactions: txs,
        };
        let err = validate_block_body(&blk, &|_: &OutPoint| -> Option<UtxoEntry> { None }, 0, &params)
            .expect_err("must reject +1 arc coinbase inflation");
        assert!(matches!(err, ConsensusError::CoinbaseInflation { .. }));
    }
}
