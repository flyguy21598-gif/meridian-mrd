use crate::keys::{verify_ed25519_strict, KeyError, Keypair};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes as Fips204SerDes, Signer as Fips204Signer, Verifier as Fips204Verifier};
use fips205::slh_dsa_shake_128s;
use fips205::traits::{SerDes as Fips205SerDes, Signer as Fips205Signer, Verifier as Fips205Verifier};
use serde::{Deserialize, Serialize};
use std::time::Instant;

use zeroize::{Zeroize, Zeroizing};

const PQ_CONTEXT: &[u8] = b"meridian/pq-sig/v1";

/// Hybrid Classical + Post-Quantum keypair: Ed25519 + NIST FIPS 204 ML-DSA-65.
/// Ensures transactions remain secure as long as EITHER Ed25519 OR ML-DSA-65 holds.
pub struct HybridPqKeypair {
    pub ed25519: Keypair,
    pub mldsa_pk: Vec<u8>,
    pub mldsa_sk: Vec<u8>,
}

impl Drop for HybridPqKeypair {
    fn drop(&mut self) {
        self.mldsa_sk.zeroize();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HybridPqSignature {
    pub ed25519_sig: Vec<u8>,
    pub mldsa65_sig: Vec<u8>,
}

impl HybridPqKeypair {
    pub fn generate() -> Result<Self, KeyError> {
        let ed25519 = Keypair::generate();
        let (pk, sk) = ml_dsa_65::try_keygen().map_err(|_| KeyError::InvalidPublicKey)?;
        Ok(Self {
            ed25519,
            mldsa_pk: pk.into_bytes().to_vec(),
            mldsa_sk: sk.into_bytes().to_vec(),
        })
    }

    pub fn sign(&self, message: &[u8]) -> Result<HybridPqSignature, KeyError> {
        let ed_sig = self.ed25519.sign(message).to_vec();
        let sk_arr: Zeroizing<[u8; ml_dsa_65::SK_LEN]> = Zeroizing::new(
            self.mldsa_sk
                .as_slice()
                .try_into()
                .map_err(|_| KeyError::InvalidSignature)?,
        );
        let sk = ml_dsa_65::PrivateKey::try_from_bytes(*sk_arr)
            .map_err(|_| KeyError::InvalidSignature)?;
        let pq_sig = sk
            .try_sign(message, PQ_CONTEXT)
            .map_err(|_| KeyError::InvalidSignature)?;
        Ok(HybridPqSignature {
            ed25519_sig: ed_sig,
            mldsa65_sig: pq_sig.to_vec(),
        })
    }
}

pub fn verify_hybrid_pq(
    ed25519_pk: &[u8; 32],
    mldsa65_pk: &[u8],
    message: &[u8],
    sig: &HybridPqSignature,
) -> Result<(), KeyError> {
    let ed_sig: [u8; 64] = sig
        .ed25519_sig
        .as_slice()
        .try_into()
        .map_err(|_| KeyError::InvalidSignature)?;
    verify_ed25519_strict(ed25519_pk, message, &ed_sig)?;

    let pk_arr: [u8; ml_dsa_65::PK_LEN] = mldsa65_pk
        .try_into()
        .map_err(|_| KeyError::InvalidPublicKey)?;
    let sig_arr: [u8; ml_dsa_65::SIG_LEN] = sig
        .mldsa65_sig
        .as_slice()
        .try_into()
        .map_err(|_| KeyError::InvalidSignature)?;
    let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
        .map_err(|_| KeyError::InvalidPublicKey)?;
    if !pk.verify(message, &sig_arr, PQ_CONTEXT) {
        return Err(KeyError::VerificationFailed);
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqBenchmarkResult {
    pub scheme: String,
    pub standard: String,
    pub public_key_bytes: usize,
    pub signature_bytes: usize,
    pub keygen_us: f64,
    pub sign_us: f64,
    pub verify_us: f64,
}

/// Run real wall-clock benchmarks comparing Ed25519, NIST FIPS 204 ML-DSA-65,
/// Hybrid Ed25519+ML-DSA-65, and NIST FIPS 205 SLH-DSA-SHAKE-128s.
pub fn benchmark_signature_schemes() -> Vec<PqBenchmarkResult> {
    let msg = b"meridian-tx-sighash-benchmark-payload-v1";
    let mut results = Vec::new();

    // 1. Ed25519 (RFC 8032)
    let iters = 100u32;
    let t0 = Instant::now();
    let mut last_kp = Keypair::generate();
    for _ in 1..iters {
        last_kp = Keypair::generate();
    }
    let keygen_us = t0.elapsed().as_secs_f64() * 1e6 / iters as f64;

    let t1 = Instant::now();
    let mut last_sig = [0u8; 64];
    for _ in 0..iters {
        last_sig = last_kp.sign(msg);
    }
    let sign_us = t1.elapsed().as_secs_f64() * 1e6 / iters as f64;

    let pk = last_kp.public_key_bytes();
    let t2 = Instant::now();
    for _ in 0..iters {
        assert!(verify_ed25519_strict(&pk, msg, &last_sig).is_ok());
    }
    let verify_us = t2.elapsed().as_secs_f64() * 1e6 / iters as f64;

    results.push(PqBenchmarkResult {
        scheme: "Ed25519".to_string(),
        standard: "RFC 8032 (Classical)".to_string(),
        public_key_bytes: 32,
        signature_bytes: 64,
        keygen_us,
        sign_us,
        verify_us,
    });

    // 2. ML-DSA-65 (NIST FIPS 204)
    let pq_iters = 20u32;
    let t0 = Instant::now();
    let (mut ml_pk, mut ml_sk) = ml_dsa_65::try_keygen().expect("ml_dsa_65 keygen");
    for _ in 1..pq_iters {
        let pair = ml_dsa_65::try_keygen().expect("ml_dsa_65 keygen");
        ml_pk = pair.0;
        ml_sk = pair.1;
    }
    let ml_keygen_us = t0.elapsed().as_secs_f64() * 1e6 / pq_iters as f64;

    let t1 = Instant::now();
    let mut ml_sig = ml_sk.try_sign(msg, PQ_CONTEXT).expect("ml_dsa_65 sign");
    for _ in 1..pq_iters {
        ml_sig = ml_sk.try_sign(msg, PQ_CONTEXT).expect("ml_dsa_65 sign");
    }
    let ml_sign_us = t1.elapsed().as_secs_f64() * 1e6 / pq_iters as f64;

    let t2 = Instant::now();
    for _ in 0..pq_iters {
        assert!(ml_pk.verify(msg, &ml_sig, PQ_CONTEXT));
    }
    let ml_verify_us = t2.elapsed().as_secs_f64() * 1e6 / pq_iters as f64;

    results.push(PqBenchmarkResult {
        scheme: "ML-DSA-65".to_string(),
        standard: "NIST FIPS 204 (Level 3 PQ)".to_string(),
        public_key_bytes: ml_dsa_65::PK_LEN,
        signature_bytes: ml_dsa_65::SIG_LEN,
        keygen_us: ml_keygen_us,
        sign_us: ml_sign_us,
        verify_us: ml_verify_us,
    });

    // 3. Hybrid Ed25519 + ML-DSA-65
    let hy_iters = 10u32;
    let t0 = Instant::now();
    let mut hy_kp = HybridPqKeypair::generate().expect("hybrid keygen");
    for _ in 1..hy_iters {
        hy_kp = HybridPqKeypair::generate().expect("hybrid keygen");
    }
    let hy_keygen_us = t0.elapsed().as_secs_f64() * 1e6 / hy_iters as f64;

    let t1 = Instant::now();
    let mut hy_sig = hy_kp.sign(msg).expect("hybrid sign");
    for _ in 1..hy_iters {
        hy_sig = hy_kp.sign(msg).expect("hybrid sign");
    }
    let hy_sign_us = t1.elapsed().as_secs_f64() * 1e6 / hy_iters as f64;

    let hy_ed_pk = hy_kp.ed25519.public_key_bytes();
    let t2 = Instant::now();
    for _ in 0..hy_iters {
        assert!(verify_hybrid_pq(&hy_ed_pk, &hy_kp.mldsa_pk, msg, &hy_sig).is_ok());
    }
    let hy_verify_us = t2.elapsed().as_secs_f64() * 1e6 / hy_iters as f64;

    results.push(PqBenchmarkResult {
        scheme: "Hybrid Ed25519+ML-DSA-65".to_string(),
        standard: "RFC 8032 + NIST FIPS 204".to_string(),
        public_key_bytes: 32 + ml_dsa_65::PK_LEN,
        signature_bytes: 64 + ml_dsa_65::SIG_LEN,
        keygen_us: hy_keygen_us,
        sign_us: hy_sign_us,
        verify_us: hy_verify_us,
    });

    // 4. SLH-DSA-SHAKE-128s (NIST FIPS 205 — stateless hash-based)
    let t0 = Instant::now();
    let (slh_pk, slh_sk) = slh_dsa_shake_128s::try_keygen().expect("slh_dsa keygen");
    let slh_keygen_us = t0.elapsed().as_secs_f64() * 1e6;

    let t1 = Instant::now();
    let slh_sig = slh_sk
        .try_sign(msg, PQ_CONTEXT, true)
        .expect("slh_dsa sign");
    let slh_sign_us = t1.elapsed().as_secs_f64() * 1e6;

    let t2 = Instant::now();
    assert!(slh_pk.verify(msg, &slh_sig, PQ_CONTEXT));
    let slh_verify_us = t2.elapsed().as_secs_f64() * 1e6;

    results.push(PqBenchmarkResult {
        scheme: "SLH-DSA-SHAKE-128s".to_string(),
        standard: "NIST FIPS 205 (Hash-Based PQ)".to_string(),
        public_key_bytes: slh_pk.into_bytes().len(),
        signature_bytes: slh_sig.len(),
        keygen_us: slh_keygen_us,
        sign_us: slh_sign_us,
        verify_us: slh_verify_us,
    });

    results
}
