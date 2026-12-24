//! Bidirectional differential verification helpers for Ed25519, ML-DSA-65, and EncryptedKeystore.
use crate::common::*;
use meridian_crypto::{
    verify_ed25519_strict, verify_hybrid_pq, Address, EncryptedKeystore, HybridPqKeypair,
    HybridPqSignature, KdfParams, Keypair, Network,
};
use serde_json::{json, Value};

/// Export Ed25519, ML-DSA-65, Address, and EncryptedKeystore vectors from Rust for Python verification.
pub fn export_crypto_vectors(out: &str) {
    // 1. Deterministic Ed25519 keypairs + addresses + edge-case signatures
    let mut ed_cases = Vec::new();
    let seed = [0x42u8; 32];
    let kp = Keypair::from_secret_bytes(&seed);
    let pk = kp.public_key_bytes();
    let msg = b"meridian-differential-ed25519-vector";
    let valid_sig = kp.sign(msg);

    // Valid
    ed_cases.push(json!({
        "id": "valid",
        "pk_hex": hex::encode(pk),
        "msg_hex": hex::encode(msg),
        "sig_hex": hex::encode(valid_sig),
        "rust_accepts": verify_ed25519_strict(&pk, msg, &valid_sig).is_ok(),
    }));
    // Tampered message
    let bad_msg = b"meridian-differential-ed25519-vectoR";
    ed_cases.push(json!({
        "id": "bad_msg",
        "pk_hex": hex::encode(pk),
        "msg_hex": hex::encode(bad_msg),
        "sig_hex": hex::encode(valid_sig),
        "rust_accepts": verify_ed25519_strict(&pk, bad_msg, &valid_sig).is_ok(),
    }));
    // Flipped signature bit
    let mut bad_sig = valid_sig;
    bad_sig[0] ^= 0x01;
    ed_cases.push(json!({
        "id": "flipped_sig",
        "pk_hex": hex::encode(pk),
        "msg_hex": hex::encode(msg),
        "sig_hex": hex::encode(bad_sig),
        "rust_accepts": verify_ed25519_strict(&pk, msg, &bad_sig).is_ok(),
    }));
    // Non-canonical S (S + L where L is Ed25519 group order) -> strict verify MUST reject
    let mut noncanon_sig = valid_sig;
    let l_bytes: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
        0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
    ];
    let mut carry = 0u16;
    for i in 0..32 {
        let sum = noncanon_sig[32 + i] as u16 + l_bytes[i] as u16 + carry;
        noncanon_sig[32 + i] = sum as u8;
        carry = sum >> 8;
    }
    ed_cases.push(json!({
        "id": "non_canonical_S_plus_L",
        "pk_hex": hex::encode(pk),
        "msg_hex": hex::encode(msg),
        "sig_hex": hex::encode(noncanon_sig),
        "rust_accepts": verify_ed25519_strict(&pk, msg, &noncanon_sig).is_ok(),
    }));
    // Small-order identity public key (point (0, 1): 0x01, 0x00...0x00) -> strict verify MUST reject
    let mut small_pk = [0u8; 32];
    small_pk[0] = 1;
    ed_cases.push(json!({
        "id": "small_order_pubkey",
        "pk_hex": hex::encode(small_pk),
        "msg_hex": hex::encode(msg),
        "sig_hex": hex::encode([0u8; 64]),
        "rust_accepts": verify_ed25519_strict(&small_pk, msg, &[0u8; 64]).is_ok(),
    }));

    // 2. Hybrid PQ (Ed25519 + ML-DSA-65) cases
    let pq_kp = HybridPqKeypair::generate().unwrap();
    let pq_msg = b"meridian-differential-mldsa65-vector";
    let pq_sig = pq_kp.sign(pq_msg).unwrap();
    let pq_ed_pk = pq_kp.ed25519.public_key_bytes();

    let mut tampered_pq_sig = pq_sig.clone();
    tampered_pq_sig.mldsa65_sig[10] ^= 0x80;
    let mut trunc_pq_sig = pq_sig.clone();
    trunc_pq_sig.mldsa65_sig.pop();

    let pq_cases = vec![
        json!({
            "id": "valid",
            "ed_pk_hex": hex::encode(pq_ed_pk),
            "mldsa_pk_hex": hex::encode(&pq_kp.mldsa_pk),
            "msg_hex": hex::encode(pq_msg),
            "ed_sig_hex": hex::encode(&pq_sig.ed25519_sig),
            "mldsa_sig_hex": hex::encode(&pq_sig.mldsa65_sig),
            "rust_accepts": verify_hybrid_pq(&pq_ed_pk, &pq_kp.mldsa_pk, pq_msg, &pq_sig).is_ok(),
        }),
        json!({
            "id": "tampered_mldsa_sig",
            "ed_pk_hex": hex::encode(pq_ed_pk),
            "mldsa_pk_hex": hex::encode(&pq_kp.mldsa_pk),
            "msg_hex": hex::encode(pq_msg),
            "ed_sig_hex": hex::encode(&tampered_pq_sig.ed25519_sig),
            "mldsa_sig_hex": hex::encode(&tampered_pq_sig.mldsa65_sig),
            "rust_accepts": verify_hybrid_pq(&pq_ed_pk, &pq_kp.mldsa_pk, pq_msg, &tampered_pq_sig).is_ok(),
        }),
        json!({
            "id": "truncated_mldsa_sig",
            "ed_pk_hex": hex::encode(pq_ed_pk),
            "mldsa_pk_hex": hex::encode(&pq_kp.mldsa_pk),
            "msg_hex": hex::encode(pq_msg),
            "ed_sig_hex": hex::encode(&trunc_pq_sig.ed25519_sig),
            "mldsa_sig_hex": hex::encode(&trunc_pq_sig.mldsa65_sig),
            "rust_accepts": verify_hybrid_pq(&pq_ed_pk, &pq_kp.mldsa_pk, pq_msg, &trunc_pq_sig).is_ok(),
        }),
    ];

    // 3. Addresses (v0 + v1)
    let addr_v0_test = Address::from_ed25519_pubkey(Network::Testnet, &pk).encode();
    let addr_v0_main = Address::from_ed25519_pubkey(Network::MainnetSpec, &pk).encode();
    let addr_v1_test = Address::from_hybrid_pq_pubkeys(Network::Testnet, &pq_ed_pk, &pq_kp.mldsa_pk).encode();

    // 4. Keystore (small KDF params for fast cross-check)
    let ks_seed = [0xABu8; 32];
    let pass = "meridian-audit-passphrase-2026";
    let kdf = KdfParams { memory_kib: 4096, iterations: 2, parallelism: 1 };
    let ks = EncryptedKeystore::from_master_seed(Network::Testnet, &ks_seed, 3, vec![], pass, kdf).unwrap();

    write_json(out, &json!({
        "ed25519": ed_cases,
        "hybrid_pq": pq_cases,
        "addresses": {
            "ed_pk_hex": hex::encode(pk),
            "v0_testnet": addr_v0_test,
            "v0_mainnet": addr_v0_main,
            "pq_ed_pk_hex": hex::encode(pq_ed_pk),
            "pq_mldsa_pk_hex": hex::encode(&pq_kp.mldsa_pk),
            "v1_testnet": addr_v1_test,
        },
        "keystore": {
            "passphrase": pass,
            "expected_seed_hex": hex::encode(ks_seed),
            "keystore_json": ks,
        }
    }));
}

/// Verify foreign signatures produced by Python (`cryptography` Ed25519 + `dilithium-py` ML-DSA-65).
pub fn verify_foreign(input_path: &str, out_path: &str) {
    let v: Value = serde_json::from_slice(&std::fs::read(input_path).unwrap()).unwrap();
    let mut ed_res = Vec::new();
    for c in v["ed25519"].as_array().unwrap() {
        let pk: [u8; 32] = hex::decode(c["pk_hex"].as_str().unwrap()).unwrap().try_into().unwrap();
        let msg = hex::decode(c["msg_hex"].as_str().unwrap()).unwrap();
        let sig: [u8; 64] = hex::decode(c["sig_hex"].as_str().unwrap()).unwrap().try_into().unwrap();
        let ok = verify_ed25519_strict(&pk, &msg, &sig).is_ok();
        ed_res.push(json!({"id": c["id"], "expected": c["expected"], "rust_accepts": ok, "match": ok == c["expected"].as_bool().unwrap()}));
    }
    let mut pq_res = Vec::new();
    for c in v["hybrid_pq"].as_array().unwrap() {
        let ed_pk: [u8; 32] = hex::decode(c["ed_pk_hex"].as_str().unwrap()).unwrap().try_into().unwrap();
        let pq_pk = hex::decode(c["mldsa_pk_hex"].as_str().unwrap()).unwrap();
        let msg = hex::decode(c["msg_hex"].as_str().unwrap()).unwrap();
        let sig = HybridPqSignature {
            ed25519_sig: hex::decode(c["ed_sig_hex"].as_str().unwrap()).unwrap(),
            mldsa65_sig: hex::decode(c["mldsa_sig_hex"].as_str().unwrap()).unwrap(),
        };
        let ok = verify_hybrid_pq(&ed_pk, &pq_pk, &msg, &sig).is_ok();
        pq_res.push(json!({"id": c["id"], "expected": c["expected"], "rust_accepts": ok, "match": ok == c["expected"].as_bool().unwrap()}));
    }
    let all_ok = ed_res.iter().chain(pq_res.iter()).all(|x| x["match"].as_bool().unwrap());
    write_json(out_path, &json!({"ed25519": ed_res, "hybrid_pq": pq_res, "all_matched": all_ok}));
    assert!(all_ok, "foreign signature differential check failed");
}

/// Decrypt a foreign EncryptedKeystore JSON produced by Python (Argon2id + ChaCha20-Poly1305).
pub fn keystore_decrypt(input_path: &str, passphrase: &str, expected_seed_hex: &str) {
    let ks: EncryptedKeystore = serde_json::from_slice(&std::fs::read(input_path).unwrap()).unwrap();
    let seed = ks.unlock_seed(passphrase).expect("Rust must decrypt Python-encrypted keystore");
    assert_eq!(hex::encode(seed), expected_seed_hex, "decrypted seed mismatch");
    // Also verify wrong passphrase fails
    assert!(ks.unlock_seed("wrong-passphrase-xyz").is_err(), "wrong passphrase must fail");
    println!("keystore_decrypt OK: seed matched and wrong passphrase rejected");
}
