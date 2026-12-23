use crate::address::{Address, Network};
use crate::hash::hash_domain;
use crate::keys::Keypair;
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroize;

#[derive(Debug, Error)]
pub enum KeystoreError {
    #[error("key derivation failed: {0}")]
    KdfFailed(String),
    #[error("encryption failed")]
    EncryptFailed,
    #[error("decryption failed: invalid passphrase or corrupted keystore")]
    DecryptFailed,
    #[error("invalid recovery phrase")]
    InvalidRecoveryPhrase,
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KdfParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        // OWASP-aligned Argon2id defaults (64 MiB, 3 iterations, 1 lane)
        Self {
            memory_kib: 65_536,
            iterations: 3,
            parallelism: 1,
        }
    }
}

/// Encrypted wallet file format stored on disk.
/// Uses Argon2id KDF + ChaCha20-Poly1305 AEAD.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedKeystore {
    pub version: u32,
    pub network: Network,
    pub kdf: String,
    pub kdf_params: KdfParams,
    pub salt_hex: String,
    pub nonce_hex: String,
    pub ciphertext_hex: String,
    /// Public metadata: active derivation index & rotated historical addresses
    pub active_index: u32,
    pub primary_address: String,
    pub rotated_addresses: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct KeystoreSecretPayload {
    master_seed_hex: String,
    active_index: u32,
}

impl EncryptedKeystore {
    pub fn create(
        network: Network,
        passphrase: &str,
        kdf_params: KdfParams,
    ) -> Result<(Self, [u8; 32]), KeystoreError> {
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        let ks = Self::from_master_seed(network, &seed, 0, Vec::new(), passphrase, kdf_params)?;
        Ok((ks, seed))
    }

    pub fn from_master_seed(
        network: Network,
        master_seed: &[u8; 32],
        active_index: u32,
        rotated_addresses: Vec<String>,
        passphrase: &str,
        kdf_params: KdfParams,
    ) -> Result<Self, KeystoreError> {
        let mut salt = [0u8; 16];
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut nonce_bytes);

        let mut enc_key = derive_key(passphrase, &salt, &kdf_params)?;
        let cipher = ChaCha20Poly1305::new_from_slice(&enc_key)
            .map_err(|_| KeystoreError::EncryptFailed)?;

        let payload = KeystoreSecretPayload {
            master_seed_hex: hex::encode(master_seed),
            active_index,
        };
        let mut plaintext = serde_json::to_vec(&payload)?;
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), plaintext.as_ref())
            .map_err(|_| KeystoreError::EncryptFailed)?;

        enc_key.zeroize();
        plaintext.zeroize();

        let active_kp = Keypair::derive_from_seed(master_seed, 0, active_index);
        let primary_address = active_kp.address(network).encode();

        Ok(Self {
            version: 1,
            network,
            kdf: "argon2id".to_string(),
            kdf_params,
            salt_hex: hex::encode(salt),
            nonce_hex: hex::encode(nonce_bytes),
            ciphertext_hex: hex::encode(ciphertext),
            active_index,
            primary_address,
            rotated_addresses,
        })
    }

    /// Decrypt and return the 32-byte master seed.
    pub fn unlock_seed(&self, passphrase: &str) -> Result<[u8; 32], KeystoreError> {
        let salt = hex::decode(&self.salt_hex).map_err(|_| KeystoreError::DecryptFailed)?;
        let nonce_bytes =
            hex::decode(&self.nonce_hex).map_err(|_| KeystoreError::DecryptFailed)?;
        let ciphertext =
            hex::decode(&self.ciphertext_hex).map_err(|_| KeystoreError::DecryptFailed)?;
        if nonce_bytes.len() != 12 {
            return Err(KeystoreError::DecryptFailed);
        }
        let mut enc_key = derive_key(passphrase, &salt, &self.kdf_params)?;
        let cipher = ChaCha20Poly1305::new_from_slice(&enc_key)
            .map_err(|_| KeystoreError::DecryptFailed)?;
        let mut plaintext = cipher
            .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext.as_ref())
            .map_err(|_| KeystoreError::DecryptFailed)?;
        enc_key.zeroize();

        let payload: KeystoreSecretPayload =
            serde_json::from_slice(&plaintext).map_err(|_| KeystoreError::DecryptFailed)?;
        plaintext.zeroize();

        let raw =
            hex::decode(&payload.master_seed_hex).map_err(|_| KeystoreError::DecryptFailed)?;
        if raw.len() != 32 {
            return Err(KeystoreError::DecryptFailed);
        }
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&raw);
        Ok(seed)
    }

    pub fn active_keypair(&self, passphrase: &str) -> Result<Keypair, KeystoreError> {
        let mut seed = self.unlock_seed(passphrase)?;
        let kp = Keypair::derive_from_seed(&seed, 0, self.active_index);
        seed.zeroize();
        Ok(kp)
    }

    /// Rotate to the next derived keypair (preserving previous address in audit list).
    pub fn rotate_key(&mut self, passphrase: &str) -> Result<Address, KeystoreError> {
        let mut seed = self.unlock_seed(passphrase)?;
        let old_addr = self.primary_address.clone();
        let next_idx = self.active_index + 1;
        let mut rotated = self.rotated_addresses.clone();
        rotated.push(old_addr);
        let updated = Self::from_master_seed(
            self.network,
            &seed,
            next_idx,
            rotated,
            passphrase,
            self.kdf_params.clone(),
        )?;
        let new_addr = Keypair::derive_from_seed(&seed, 0, next_idx).address(self.network);
        seed.zeroize();
        *self = updated;
        Ok(new_addr)
    }
}

/// Encode a 32-byte master seed into a checksummed human-readable recovery token
/// (`MRD-SEED-<8 groups of 8 hex chars>-<4-char checksum>`).
pub fn encode_recovery_token(seed: &[u8; 32]) -> String {
    let checksum = hash_domain("meridian/seed-checksum/v1", seed);
    let hex_str = hex::encode(seed);
    let groups: Vec<&str> = (0..8).map(|i| &hex_str[i * 8..(i + 1) * 8]).collect();
    format!(
        "MRD-SEED-{}-{}",
        groups.join("-"),
        hex::encode(&checksum.0[..2])
    )
}

/// Decode and validate a recovery token back into the exact 32-byte master seed.
pub fn decode_recovery_token(token: &str) -> Result<[u8; 32], KeystoreError> {
    let trimmed = token.trim();
    let rest = trimmed
        .strip_prefix("MRD-SEED-")
        .ok_or(KeystoreError::InvalidRecoveryPhrase)?;
    let parts: Vec<&str> = rest.split('-').collect();
    if parts.len() != 9 {
        return Err(KeystoreError::InvalidRecoveryPhrase);
    }
    let hex_seed = parts[..8].concat();
    let expected_chk = parts[8].to_ascii_lowercase();
    let raw = hex::decode(&hex_seed).map_err(|_| KeystoreError::InvalidRecoveryPhrase)?;
    if raw.len() != 32 {
        return Err(KeystoreError::InvalidRecoveryPhrase);
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&raw);
    let actual_chk = hex::encode(&hash_domain("meridian/seed-checksum/v1", &seed).0[..2]);
    if actual_chk != expected_chk {
        return Err(KeystoreError::InvalidRecoveryPhrase);
    }
    Ok(seed)
}

fn derive_key(
    passphrase: &str,
    salt: &[u8],
    params: &KdfParams,
) -> Result<[u8; 32], KeystoreError> {
    let argon_params = Params::new(
        params.memory_kib,
        params.iterations,
        params.parallelism,
        Some(32),
    )
    .map_err(|e| KeystoreError::KdfFailed(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut key = [0u8; 32];
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|e| KeystoreError::KdfFailed(e.to_string()))?;
    Ok(key)
}
