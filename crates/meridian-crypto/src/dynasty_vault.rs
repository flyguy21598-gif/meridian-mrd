//! MIP-0003: No-Fallback Dynasty Vault Policy (Deterministic Layer-1 Spend Rules).
//!
//! Enforces a closed-loop inheritance / dead-man's-switch policy with ZERO external override:
//! - `spend_height < liveness_expiry_height`: ONLY the active primary key may spend.
//! - `liveness_expiry_height <= spend_height < hard_sunset_height`: primary key OR an M-of-N
//!   threshold of distinct enrolled heir keys may spend.
//! - `hard_sunset_height == Some(s)` and `spend_height >= s`: PERMANENTLY UNSPENDABLE by anyone
//!   (protocol-enforced cryptographic burn; reduces circulating supply cleanly under HybridBoundedTail).
//!
//! No biometric data or helper sketch ever appears in this policy or on-chain.

use crate::hash::{hash_domain_parts, Hash256};
use crate::keys::verify_ed25519_strict;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use thiserror::Error;

pub const MAX_VAULT_HEIRS: usize = 15;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DynastyVaultError {
    #[error("invalid vault policy: {0}")]
    InvalidPolicy(String),
    #[error("vault permanently locked at hard sunset height {sunset} (current height {height})")]
    PermanentlyLockedSunset { height: u64, sunset: u64 },
    #[error("heir path locked until liveness expiry height {expiry} (current height {height})")]
    LivenessTimerActive { height: u64, expiry: u64 },
    #[error("primary signature verification failed")]
    InvalidPrimarySignature,
    #[error("invalid heir index {0}")]
    InvalidHeirIndex(u8),
    #[error("duplicate heir signer index {0}")]
    DuplicateHeirSigner(u8),
    #[error("heir signature verification failed for index {0}")]
    InvalidHeirSignature(u8),
    #[error("insufficient heir signatures: required {required}, got {got}")]
    InsufficientHeirSignatures { required: u8, got: usize },
}

/// Deterministic Layer-1 spend policy for a No-Fallback Dynasty Vault.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DynastyVaultPolicy {
    pub primary_pubkey: [u8; 32],
    pub heir_pubkeys: Vec<[u8; 32]>,
    pub heir_threshold: u8,
    pub liveness_expiry_height: u64,
    /// Optional Hardest Mode deadline: at `height >= s`, funds become permanently unspendable.
    pub hard_sunset_height: Option<u64>,
}

/// Spend authorization witness for a `DynastyVaultPolicy`.
#[derive(Debug, Clone)]
pub enum VaultSpendAuth {
    /// Active owner spend (also used to roll the UTXO forward and reset the liveness timer).
    Primary { signature: [u8; 64] },
    /// Enrolled heir M-of-N spend after `liveness_expiry_height` (and before `hard_sunset_height`).
    HeirThreshold { signers: Vec<(u8, [u8; 64])> },
}

impl DynastyVaultPolicy {
    pub fn validate(&self) -> Result<(), DynastyVaultError> {
        let n = self.heir_pubkeys.len();
        if n == 0 || n > MAX_VAULT_HEIRS {
            return Err(DynastyVaultError::InvalidPolicy(format!(
                "heir count {n} must be in 1..={MAX_VAULT_HEIRS}"
            )));
        }
        if self.heir_threshold == 0 || (self.heir_threshold as usize) > n {
            return Err(DynastyVaultError::InvalidPolicy(format!(
                "threshold {} must be in 1..={n}",
                self.heir_threshold
            )));
        }
        let mut seen = HashSet::with_capacity(n + 1);
        seen.insert(self.primary_pubkey);
        for pk in &self.heir_pubkeys {
            if !seen.insert(*pk) {
                return Err(DynastyVaultError::InvalidPolicy(
                    "duplicate pubkey between primary/heirs".into(),
                ));
            }
        }
        if let Some(sunset) = self.hard_sunset_height {
            if sunset <= self.liveness_expiry_height {
                return Err(DynastyVaultError::InvalidPolicy(format!(
                    "hard_sunset_height ({sunset}) must exceed liveness_expiry_height ({})",
                    self.liveness_expiry_height
                )));
            }
        }
        Ok(())
    }

    /// Canonical domain-separated BLAKE3-256 commitment to the vault policy.
    pub fn policy_commitment(&self) -> Hash256 {
        let mut buf = Vec::with_capacity(64 + self.heir_pubkeys.len() * 32);
        buf.extend_from_slice(&self.primary_pubkey);
        buf.push(self.heir_threshold);
        buf.push(self.heir_pubkeys.len() as u8);
        for pk in &self.heir_pubkeys {
            buf.extend_from_slice(pk);
        }
        buf.extend_from_slice(&self.liveness_expiry_height.to_le_bytes());
        match self.hard_sunset_height {
            Some(s) => {
                buf.push(1);
                buf.extend_from_slice(&s.to_le_bytes());
            }
            None => buf.push(0),
        }
        hash_domain_parts("meridian/dynasty-vault/policy/v1", &[&buf])
    }

    /// Deterministically verify a spend authorization at `spend_height` over `sighash`.
    pub fn verify_spend(
        &self,
        spend_height: u64,
        sighash: &Hash256,
        auth: &VaultSpendAuth,
    ) -> Result<(), DynastyVaultError> {
        self.validate()?;
        if let Some(sunset) = self.hard_sunset_height {
            if spend_height >= sunset {
                return Err(DynastyVaultError::PermanentlyLockedSunset {
                    height: spend_height,
                    sunset,
                });
            }
        }
        match auth {
            VaultSpendAuth::Primary { signature } => {
                verify_ed25519_strict(&self.primary_pubkey, sighash.as_bytes(), signature)
                    .map_err(|_| DynastyVaultError::InvalidPrimarySignature)
            }
            VaultSpendAuth::HeirThreshold { signers } => {
                if spend_height < self.liveness_expiry_height {
                    return Err(DynastyVaultError::LivenessTimerActive {
                        height: spend_height,
                        expiry: self.liveness_expiry_height,
                    });
                }
                if signers.len() < self.heir_threshold as usize {
                    return Err(DynastyVaultError::InsufficientHeirSignatures {
                        required: self.heir_threshold,
                        got: signers.len(),
                    });
                }
                let mut used = HashSet::with_capacity(signers.len());
                for &(idx, ref sig) in signers {
                    let pk = self
                        .heir_pubkeys
                        .get(idx as usize)
                        .ok_or(DynastyVaultError::InvalidHeirIndex(idx))?;
                    if !used.insert(idx) {
                        return Err(DynastyVaultError::DuplicateHeirSigner(idx));
                    }
                    verify_ed25519_strict(pk, sighash.as_bytes(), sig)
                        .map_err(|_| DynastyVaultError::InvalidHeirSignature(idx))?;
                }
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fuzzy_unlock::{
        EncryptedDeviceSecretBackup, FuzzyEnclaveVault, FEATURE_VECTOR_BYTES, GOLAY_BLOCKS,
    };
    use crate::hash::hash_domain;
    use crate::keys::Keypair;
    use crate::keystore::KdfParams;

    fn sample_policy() -> (Keypair, Vec<Keypair>, DynastyVaultPolicy) {
        let primary = Keypair::from_secret_bytes(&[1u8; 32]);
        let heirs = vec![
            Keypair::from_secret_bytes(&[2u8; 32]),
            Keypair::from_secret_bytes(&[3u8; 32]),
            Keypair::from_secret_bytes(&[4u8; 32]),
        ];
        let policy = DynastyVaultPolicy {
            primary_pubkey: primary.public_key_bytes(),
            heir_pubkeys: heirs.iter().map(|k| k.public_key_bytes()).collect(),
            heir_threshold: 2,
            liveness_expiry_height: 525_600,       // ~1 year
            hard_sunset_height: Some(5_781_600),   // +10 years hard burn
        };
        policy.validate().unwrap();
        (primary, heirs, policy)
    }

    #[test]
    fn primary_active_blocks_heirs_until_liveness_expiry() {
        let (primary, heirs, policy) = sample_policy();
        let sighash = hash_domain("test/sighash", b"dynasty-spend-1");

        // Primary can spend before liveness expiry
        let p_auth = VaultSpendAuth::Primary { signature: primary.sign(sighash.as_bytes()) };
        assert!(policy.verify_spend(100_000, &sighash, &p_auth).is_ok());

        // 2-of-3 heirs are BLOCKED while liveness timer is active
        let h_auth = VaultSpendAuth::HeirThreshold {
            signers: vec![
                (0, heirs[0].sign(sighash.as_bytes())),
                (2, heirs[2].sign(sighash.as_bytes())),
            ],
        };
        assert!(matches!(
            policy.verify_spend(525_599, &sighash, &h_auth),
            Err(DynastyVaultError::LivenessTimerActive { .. })
        ));
    }

    #[test]
    fn heirs_spend_after_expiry_and_duplicate_signer_is_rejected() {
        let (_primary, heirs, policy) = sample_policy();
        let sighash = hash_domain("test/sighash", b"dynasty-spend-2");

        // Valid 2-of-3 after liveness expiry
        let ok_auth = VaultSpendAuth::HeirThreshold {
            signers: vec![
                (0, heirs[0].sign(sighash.as_bytes())),
                (1, heirs[1].sign(sighash.as_bytes())),
            ],
        };
        assert!(policy.verify_spend(525_600, &sighash, &ok_auth).is_ok());

        // Single heir signing twice MUST be rejected
        let dup_auth = VaultSpendAuth::HeirThreshold {
            signers: vec![
                (0, heirs[0].sign(sighash.as_bytes())),
                (0, heirs[0].sign(sighash.as_bytes())),
            ],
        };
        assert_eq!(
            policy.verify_spend(525_600, &sighash, &dup_auth),
            Err(DynastyVaultError::DuplicateHeirSigner(0))
        );

        // 1-of-3 below threshold MUST be rejected
        let low_auth = VaultSpendAuth::HeirThreshold {
            signers: vec![(0, heirs[0].sign(sighash.as_bytes()))],
        };
        assert!(matches!(
            policy.verify_spend(525_600, &sighash, &low_auth),
            Err(DynastyVaultError::InsufficientHeirSignatures { required: 2, got: 1 })
        ));
    }

    #[test]
    fn hard_sunset_permanently_locks_vault_for_everyone() {
        let (primary, heirs, policy) = sample_policy();
        let sighash = hash_domain("test/sighash", b"dynasty-sunset");

        let p_auth = VaultSpendAuth::Primary { signature: primary.sign(sighash.as_bytes()) };
        let all_heirs = VaultSpendAuth::HeirThreshold {
            signers: vec![
                (0, heirs[0].sign(sighash.as_bytes())),
                (1, heirs[1].sign(sighash.as_bytes())),
                (2, heirs[2].sign(sighash.as_bytes())),
            ],
        };
        // Both Primary and 3-of-3 Heirs are permanently locked out at height >= hard_sunset_height
        assert!(matches!(
            policy.verify_spend(5_781_600, &sighash, &p_auth),
            Err(DynastyVaultError::PermanentlyLockedSunset { .. })
        ));
        assert!(matches!(
            policy.verify_spend(5_781_600, &sighash, &all_heirs),
            Err(DynastyVaultError::PermanentlyLockedSunset { .. })
        ));
    }

    #[test]
    fn scenario_b_living_heir_recovers_on_fresh_hardware_without_trustee() {
        let kdf = KdfParams { memory_kib: 4096, iterations: 1, parallelism: 1 };
        // Two heirs enroll with Layer-0 FuzzyEnclaveVault + passphrase-encrypted DeviceSecret backup
        let mut heir_vaults = Vec::new();
        let mut heir_backups = Vec::new();
        let mut heir_templates = Vec::new();
        let mut heir_kps = Vec::new();

        for i in 0..2u8 {
            let mut template = [0u8; FEATURE_VECTOR_BYTES];
            for (j, b) in template.iter_mut().enumerate() {
                *b = (j as u8).wrapping_mul(17 + i * 13).wrapping_add(i + 5);
            }
            let dev_secret = [0xA0u8 + i; 32];
            let master_seed = [0xC0u8 + i; 32];
            let kp = Keypair::derive_from_seed(&master_seed, 0, 0);
            let vault = FuzzyEnclaveVault::enroll(&template, &dev_secret, &master_seed, kdf.clone(), 0).unwrap();
            let backup = EncryptedDeviceSecretBackup::seal(&dev_secret, &format!("heir-pass-{i}"), kdf.clone()).unwrap();
            heir_vaults.push(vault);
            heir_backups.push(backup);
            heir_templates.push(template);
            heir_kps.push(kp);
        }

        let primary = Keypair::from_secret_bytes(&[0x11; 32]);
        let policy = DynastyVaultPolicy {
            primary_pubkey: primary.public_key_bytes(),
            heir_pubkeys: heir_kps.iter().map(|k| k.public_key_bytes()).collect(),
            heir_threshold: 2,
            liveness_expiry_height: 1000,
            hard_sunset_height: Some(2000),
        };
        let sighash = hash_domain("test/sighash", b"scenario-b-recovery");

        // Disaster strikes: original enclaves are lost. Heirs recover on fresh hardware using
        // ONLY their encrypted DeviceSecret backup + noisy local reading (2 bit flips per Golay block).
        let mut recovered_sigs = Vec::new();
        for i in 0..2usize {
            assert!(heir_backups[i].open("wrong-pass").is_err());
            let recovered_dev = heir_backups[i].open(&format!("heir-pass-{i}")).unwrap();
            let mut noisy = heir_templates[i];
            for blk in 0..GOLAY_BLOCKS {
                noisy[blk * 3] ^= 0x01;
                noisy[blk * 3 + 2] ^= 0x40;
            }
            let recovered_seed = heir_vaults[i].unlock(&noisy, &recovered_dev).unwrap();
            let recovered_kp = Keypair::derive_from_seed(&recovered_seed, 0, 0);
            recovered_sigs.push((i as u8, recovered_kp.sign(sighash.as_bytes())));
        }

        let auth = VaultSpendAuth::HeirThreshold { signers: recovered_sigs };
        assert!(policy.verify_spend(1500, &sighash, &auth).is_ok());
    }
}
