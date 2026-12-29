#![forbid(unsafe_code)]

pub mod address;
pub mod dynasty_vault;
pub mod fuzzy_unlock;
pub mod hash;
pub mod keys;
pub mod keystore;
pub mod merkle;
pub mod pq;

pub use address::{Address, AddressError, AddressVersion, Network};
pub use dynasty_vault::{DynastyVaultError, DynastyVaultPolicy, VaultSpendAuth, MAX_VAULT_HEIRS};
pub use fuzzy_unlock::{golay24_decode, golay24_encode, EncryptedDeviceSecretBackup, FuzzyEnclaveVault, FEATURE_VECTOR_BYTES, GOLAY_BLOCKS};
pub use hash::{hash_domain, hash_domain_parts, xof_domain, Hash256};
pub use keys::{verify_ed25519_strict, KeyError, Keypair};
pub use keystore::{
    decode_recovery_token, encode_recovery_token, EncryptedKeystore, KdfParams, KeystoreError,
};
pub use merkle::{compute_merkle_root, generate_merkle_proof, verify_merkle_proof, MerkleProof};
pub use pq::{benchmark_signature_schemes, verify_hybrid_pq, HybridPqKeypair, HybridPqSignature, PqBenchmarkResult};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_roundtrip_and_checksum_validation() {
        let kp = Keypair::generate();
        let addr = kp.address(Network::Testnet);
        let encoded = addr.encode();
        assert!(encoded.starts_with("tmrd1"));
        let decoded = Address::decode(&encoded).unwrap();
        assert_eq!(addr, decoded);

        // Corrupt 1 character and verify rejection
        let mut tampered = encoded.into_bytes();
        let last = tampered.len() - 1;
        tampered[last] = if tampered[last] == b'q' { b'p' } else { b'q' };
        let tampered_str = String::from_utf8(tampered).unwrap();
        assert!(Address::decode(&tampered_str).is_err());
    }

    #[test]
    fn merkle_proof_verification_for_various_sizes() {
        for n in [1usize, 2, 3, 4, 5, 7, 8, 13] {
            let items: Vec<Hash256> = (0..n)
                .map(|i| hash_domain("test/item", &(i as u64).to_le_bytes()))
                .collect();
            let root = compute_merkle_root(&items);
            for i in 0..n {
                let proof = generate_merkle_proof(&items, i).unwrap();
                assert!(verify_merkle_proof(&proof, &root), "failed for n={n}, i={i}");
            }
            // Reject duplicate-tail malleability: [A, B, C] != [A, B, C, C]
            if n == 3 {
                let mut dup = items.clone();
                dup.push(items[2]);
                assert_ne!(root, compute_merkle_root(&dup));
            }
        }
    }

    #[test]
    fn keystore_encrypt_decrypt_rotate_and_recovery() {
        let params = KdfParams {
            memory_kib: 4096,
            iterations: 1,
            parallelism: 1,
        };
        let (mut ks, seed) = EncryptedKeystore::create(Network::Testnet, "correct-horse", params).unwrap();
        assert!(ks.unlock_seed("wrong-pass").is_err());
        assert_eq!(ks.unlock_seed("correct-horse").unwrap(), seed);

        let token = encode_recovery_token(&seed);
        assert_eq!(decode_recovery_token(&token).unwrap(), seed);
        assert!(decode_recovery_token(&format!("{token}0")).is_err());

        let old_addr = ks.primary_address.clone();
        let new_addr = ks.rotate_key("correct-horse").unwrap();
        assert_ne!(old_addr, new_addr.encode());
        assert_eq!(ks.rotated_addresses, vec![old_addr]);
    }

    #[test]
    fn hybrid_pq_sign_and_verify() {
        let kp = HybridPqKeypair::generate().unwrap();
        let msg = b"meridian post-quantum payment";
        let sig = kp.sign(msg).unwrap();
        let ed_pk = kp.ed25519.public_key_bytes();
        assert!(verify_hybrid_pq(&ed_pk, &kp.mldsa_pk, msg, &sig).is_ok());
        assert!(verify_hybrid_pq(&ed_pk, &kp.mldsa_pk, b"tampered", &sig).is_err());
    }
}
