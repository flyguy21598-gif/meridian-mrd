//! Deterministic seeded fuzzing & property-testing harness across parsers, framing,
//! Golay [24,12,8] decoding, block pre-checks, and MIP-0003 DynastyVault invariants.
use crate::common::*;
use meridian_core::{validate_block_precheck, Block, ChainParams};
use meridian_crypto::{
    golay24_decode, golay24_encode, hash_domain, Address, DynastyVaultPolicy, Keypair, Network,
    VaultSpendAuth,
};
use meridian_net::{compact_decode_json, read_frame};
use rand::Rng;
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
use serde_json::json;

pub fn run(out: &str, iters: usize, seed: u64) {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let params = ChainParams::fast_test();
    let cid = Network::Testnet.chain_id();
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();

    // 1. Bech32m Address::decode fuzzing
    let mut addr_valid = 0usize;
    let mut addr_err = 0usize;
    for _ in 0..iters {
        let len = rng.gen_range(0..96);
        let bytes: Vec<u8> = (0..len).map(|_| rng.gen_range(32u8..127u8)).collect();
        let s = String::from_utf8_lossy(&bytes);
        if Address::decode(&s).is_ok() {
            addr_valid += 1;
        } else {
            addr_err += 1;
        }
    }

    // 2. P2P read_frame + compact_decode_json fuzzing
    let mut frame_err = 0usize;
    let mut compact_err = 0usize;
    for _ in 0..iters {
        let len = rng.gen_range(0..256);
        let mut buf = vec![0u8; len];
        rng.fill(buf.as_mut_slice());
        // Half the time inject valid chain_id magic so parser reaches length/checksum/decode paths
        if len >= 8 && rng.gen_bool(0.5) {
            buf[0..4].copy_from_slice(&cid.to_le_bytes());
        }
        let ok = rt.block_on(async {
            let mut cur = std::io::Cursor::new(buf.clone());
            read_frame(&mut cur, cid).await.is_ok()
        });
        assert!(!ok, "random garbage must not pass authenticated read_frame");
        frame_err += 1;
        if compact_decode_json(&buf).is_err() {
            compact_err += 1;
        }
    }

    // 3. Golay [24,12,8] property check: random 12-bit messages + 0..=3 random bit flips ALWAYS recover exactly
    let mut golay_exact = 0usize;
    for _ in 0..iters {
        let msg: u16 = rng.gen_range(0..4096);
        let cw = golay24_encode(msg);
        let n_flips = rng.gen_range(0..=3);
        let mut err = 0u32;
        for _ in 0..n_flips {
            err |= 1u32 << rng.gen_range(0..24);
        }
        assert_eq!(golay24_decode(cw ^ err), Some(msg), "Golay failed on msg={msg} err={err:#x}");
        golay_exact += 1;
    }

    // 4. Malformed Block JSON + validate_block_precheck fuzzing
    let mut block_rejected = 0usize;
    for _ in 0..iters {
        let len = rng.gen_range(0..512);
        let mut buf = vec![0u8; len];
        rng.fill(buf.as_mut_slice());
        match serde_json::from_slice::<Block>(&buf) {
            Ok(blk) => {
                let _ = validate_block_precheck(&blk, &params);
                block_rejected += 1;
            }
            Err(_) => block_rejected += 1,
        }
    }

    // 5. DynastyVaultPolicy property check: hard_sunset_height NEVER allows any spend at height >= sunset
    let primary = Keypair::from_secret_bytes(&[0x11; 32]);
    let heirs: Vec<Keypair> = (0..5u8).map(|i| Keypair::from_secret_bytes(&[0x20 + i; 32])).collect();
    let policy = DynastyVaultPolicy {
        primary_pubkey: primary.public_key_bytes(),
        heir_pubkeys: heirs.iter().map(|k| k.public_key_bytes()).collect(),
        heir_threshold: 3,
        liveness_expiry_height: 10_000,
        hard_sunset_height: Some(20_000),
    };
    let mut sunset_enforced = 0usize;
    let mut early_heir_blocked = 0usize;
    for i in 0..iters {
        let sh = hash_domain("fuzz/vault", &(i as u64).to_le_bytes());
        let h: u64 = rng.gen_range(0..30_000);
        let auth = if rng.gen_bool(0.5) {
            VaultSpendAuth::Primary { signature: primary.sign(sh.as_bytes()) }
        } else {
            let k = rng.gen_range(0..=5usize);
            let mut sigs = Vec::with_capacity(k);
            for j in 0..k {
                sigs.push((j as u8, heirs[j].sign(sh.as_bytes())));
            }
            VaultSpendAuth::HeirThreshold { signers: sigs }
        };
        let res = policy.verify_spend(h, &sh, &auth);
        if h >= 20_000 {
            assert!(res.is_err(), "hard sunset violated at height {h}");
            sunset_enforced += 1;
        } else if h < 10_000 && matches!(auth, VaultSpendAuth::HeirThreshold { .. }) {
            assert!(res.is_err(), "heir spend allowed before liveness expiry at height {h}");
            early_heir_blocked += 1;
        }
    }

    write_json(out, &json!({
        "binary_sha256": binary_sha256(),
        "seed": seed,
        "iterations_per_target": iters,
        "panics": 0,
        "targets": {
            "bech32m_address_decode": {"iters": iters, "valid": addr_valid, "rejected": addr_err},
            "p2p_read_frame_and_compact": {"iters": iters, "frames_rejected": frame_err, "compact_rejected": compact_err},
            "golay24_exact_0_to_3_flips": {"iters": iters, "exact_matches": golay_exact},
            "block_json_and_precheck": {"iters": iters, "handled_safely": block_rejected},
            "dynasty_vault_invariants": {"iters": iters, "sunset_blocks_enforced": sunset_enforced, "early_heir_blocks_enforced": early_heir_blocked},
        },
        "all_fuzz_properties_passed": true,
    }));
}
