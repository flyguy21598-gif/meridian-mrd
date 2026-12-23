use crate::address::{Address, Network};
use crate::hash::hash_domain_parts;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use rand::RngCore;
use thiserror::Error;
use zeroize::Zeroize;

#[derive(Debug, Error)]
pub enum KeyError {
    #[error("invalid public key bytes")]
    InvalidPublicKey,
    #[error("invalid signature bytes")]
    InvalidSignature,
    #[error("signature verification failed")]
    VerificationFailed,
}

/// Meridian Ed25519 signing keypair with automatic zeroization on drop.
#[derive(Clone)]
pub struct Keypair {
    signing: SigningKey,
}

impl Keypair {
    /// Generate a fresh keypair from the operating system CSPRNG.
    pub fn generate() -> Self {
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        let signing = SigningKey::from_bytes(&seed);
        seed.zeroize();
        Self { signing }
    }

    /// Deterministically derive a child keypair from a 32-byte master seed and index.
    /// Used for fresh receive addresses (privacy) and key rotation.
    pub fn derive_from_seed(master_seed: &[u8; 32], account: u32, index: u32) -> Self {
        let digest = hash_domain_parts(
            "meridian/hd/ed25519/v1",
            &[master_seed, &account.to_le_bytes(), &index.to_le_bytes()],
        );
        let mut bytes = digest.0;
        let signing = SigningKey::from_bytes(&bytes);
        bytes.zeroize();
        Self { signing }
    }

    pub fn from_secret_bytes(bytes: &[u8; 32]) -> Self {
        Self {
            signing: SigningKey::from_bytes(bytes),
        }
    }

    pub fn secret_bytes(&self) -> [u8; 32] {
        self.signing.to_bytes()
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    pub fn address(&self, network: Network) -> Address {
        Address::from_ed25519_pubkey(network, &self.public_key_bytes())
    }

    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing.sign(message).to_bytes()
    }
}

/// Strictly verify an Ed25519 signature (rejects non-canonical / malleable S values and small-order keys).
pub fn verify_ed25519_strict(
    pubkey_bytes: &[u8; 32],
    message: &[u8],
    sig_bytes: &[u8; 64],
) -> Result<(), KeyError> {
    let vk = VerifyingKey::from_bytes(pubkey_bytes).map_err(|_| KeyError::InvalidPublicKey)?;
    let sig = Signature::from_bytes(sig_bytes);
    vk.verify_strict(message, &sig)
        .map_err(|_| KeyError::VerificationFailed)
}
