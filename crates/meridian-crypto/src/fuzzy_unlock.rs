//! Layer-0 Fuzzy-Extractor + Rotatable-Salt + Device-Secret Keystore Unlock (MIP-0002).
//!
//! Architecture:
//! - Strictly Layer 0 (local wallet / enclave edge). No raw biometric template or helper sketch
//!   ever enters consensus, P2P messages, or the blockchain ledger.
//! - Uses the Dodis-Reyzin-Smith code-offset fuzzy extractor over 22 blocks of the exact
//!   Extended Binary Golay [24, 12, 8] linear code (66-byte / 528-bit feature vector ->
//!   264-bit uniform random secret `R`), tolerating up to 3 bit errors per 24-bit block.
//! - Mixes recovered `R` with a hardware-bound `device_secret` and a `rotatable_salt` via
//!   domain-separated BLAKE3 + Argon2id to unwrap a ChaCha20-Poly1305 AEAD envelope.
//! - Revocation: rotating `rotatable_salt`, `device_secret`, and `sketch` invalidates leaked
//!   helper data without changing the underlying biological template.

use crate::hash::hash_domain_parts;
use crate::keystore::{KdfParams, KeystoreError};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// Number of Golay [24, 12, 8] blocks: 22 * 24 = 528 bits (66 bytes) of noisy feature input,
/// encoding 22 * 12 = 264 bits (33 bytes) of uniform random secret.
pub const GOLAY_BLOCKS: usize = 22;
pub const FEATURE_VECTOR_BYTES: usize = GOLAY_BLOCKS * 3; // 66 bytes

/// Standard 12x12 parity submatrix `B` of the Extended Binary Golay [24, 12, 8] code (`G = [I_12 | B]`).
/// Every row has weight 7 (or 11 for the last row); `B` is symmetric (`B^T = B`).
const GOLAY_B: [u16; 12] = [
    0xDC5, 0xB8B, 0x717, 0xE2D, 0xC5B, 0x8B7,
    0x16F, 0x2DD, 0x5B9, 0xB71, 0x6E3, 0xFFE,
];

/// Encode a 12-bit message `m` (`0..4096`) into a 24-bit Extended Golay codeword `(m << 12) | parity`.
pub fn golay24_encode(m: u16) -> u32 {
    let msg = m & 0x0FFF;
    let mut parity: u16 = 0;
    for i in 0..12 {
        if (msg >> (11 - i)) & 1 != 0 {
            parity ^= GOLAY_B[i];
        }
    }
    ((msg as u32) << 12) | (parity as u32)
}

/// Compute 12-bit syndrome `s = H * r^T` for a 24-bit received word `r = (hi << 12) | lo`.
fn golay24_syndrome(r: u32) -> u16 {
    let hi = ((r >> 12) & 0x0FFF) as u16;
    let lo = (r & 0x0FFF) as u16;
    let mut s = lo;
    for i in 0..12 {
        if (hi >> (11 - i)) & 1 != 0 {
            s ^= GOLAY_B[i];
        }
    }
    s
}

/// Exact bounded-distance decoder for Extended Golay [24, 12, 8].
/// Corrects any error pattern of Hamming weight <= 3 and returns the original 12-bit message.
/// Returns `None` if a weight-4 (uncorrectable) error pattern is detected.
pub fn golay24_decode(r: u32) -> Option<u16> {
    let r = r & 0x00FF_FFFF;
    let s = golay24_syndrome(r);
    // Case 1: weight(s) <= 3 -> all errors are in the lower 12 parity bits.
    if s.count_ones() <= 3 {
        let corrected = r ^ (s as u32);
        return Some(((corrected >> 12) & 0x0FFF) as u16);
    }
    // Case 2: 1 error in upper 12 bits, <= 2 errors in lower 12 bits.
    for i in 0..12 {
        let s_i = s ^ GOLAY_B[i];
        if s_i.count_ones() <= 2 {
            let err = (1u32 << (23 - i)) | (s_i as u32);
            let corrected = r ^ err;
            return Some(((corrected >> 12) & 0x0FFF) as u16);
        }
    }
    // Compute second syndrome s2 = B * s (since B^T = B).
    let mut s2: u16 = 0;
    for i in 0..12 {
        if (s >> (11 - i)) & 1 != 0 {
            s2 ^= GOLAY_B[i];
        }
    }
    // Case 3: weight(s2) <= 3 -> all errors are in the upper 12 message bits.
    if s2.count_ones() <= 3 {
        let corrected = r ^ ((s2 as u32) << 12);
        return Some(((corrected >> 12) & 0x0FFF) as u16);
    }
    // Case 4: 1 error in lower 12 bits, <= 2 errors in upper 12 bits.
    for i in 0..12 {
        let s2_i = s2 ^ GOLAY_B[i];
        if s2_i.count_ones() <= 2 {
            let err = ((s2_i as u32) << 12) | (1u32 << (11 - i));
            let corrected = r ^ err;
            return Some(((corrected >> 12) & 0x0FFF) as u16);
        }
    }
    None
}

/// Encrypted Layer-0 vault wrapping a 32-byte Meridian `master_seed`.
/// Contains ONLY helper sketch, rotatable salt, nonce, and AEAD ciphertext — never raw biometric data.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FuzzyEnclaveVault {
    pub version: u32,
    pub kdf_params: KdfParams,
    /// Public code-offset helper sketch (`reading XOR Golay(R)`), 66 bytes hex-encoded.
    pub helper_sketch_hex: String,
    /// Rotatable 16-byte salt (revocation handle).
    pub rotatable_salt_hex: String,
    /// 12-byte ChaCha20-Poly1305 nonce.
    pub nonce_hex: String,
    /// AEAD-encrypted 32-byte master seed.
    pub ciphertext_hex: String,
    /// Monotonic rotation counter for auditability.
    pub rotation_epoch: u32,
}

fn derive_vault_key(
    secret_r: &[u8; 33],
    device_secret: &[u8; 32],
    rotatable_salt: &[u8; 16],
    kdf_params: &KdfParams,
) -> Result<[u8; 32], KeystoreError> {
    let combined = hash_domain_parts(
        "meridian/fuzzy-enclave/kdf-input/v1",
        &[secret_r, device_secret],
    );
    let params = Params::new(
        kdf_params.memory_kib,
        kdf_params.iterations,
        kdf_params.parallelism,
        Some(32),
    )
    .map_err(|e| KeystoreError::KdfFailed(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; 32];
    argon2
        .hash_password_into(combined.as_bytes(), rotatable_salt, &mut out)
        .map_err(|e| KeystoreError::KdfFailed(e.to_string()))?;
    Ok(out)
}

fn pack_12bit_chunks(chunks: &[u16; GOLAY_BLOCKS]) -> [u8; 33] {
    let mut out = [0u8; 33];
    for pair in 0..(GOLAY_BLOCKS / 2) {
        let a = chunks[pair * 2] & 0x0FFF;
        let b = chunks[pair * 2 + 1] & 0x0FFF;
        let o = pair * 3;
        out[o] = (a >> 4) as u8;
        out[o + 1] = (((a & 0x0F) << 4) | (b >> 8)) as u8;
        out[o + 2] = (b & 0xFF) as u8;
    }
    out
}

impl FuzzyEnclaveVault {
    /// Enroll a 66-byte feature reading with a hardware-bound `device_secret` to wrap `master_seed`.
    pub fn enroll(
        reading: &[u8; FEATURE_VECTOR_BYTES],
        device_secret: &[u8; 32],
        master_seed: &[u8; 32],
        kdf_params: KdfParams,
        rotation_epoch: u32,
    ) -> Result<Self, KeystoreError> {
        let mut raw_r = [0u8; 33];
        OsRng.fill_bytes(&mut raw_r);
        let mut chunks = [0u16; GOLAY_BLOCKS];
        for pair in 0..(GOLAY_BLOCKS / 2) {
            let o = pair * 3;
            chunks[pair * 2] = ((raw_r[o] as u16) << 4) | ((raw_r[o + 1] as u16) >> 4);
            chunks[pair * 2 + 1] = (((raw_r[o + 1] as u16) & 0x0F) << 8) | (raw_r[o + 2] as u16);
        }
        let mut secret_r = pack_12bit_chunks(&chunks);

        let mut sketch = [0u8; FEATURE_VECTOR_BYTES];
        for (i, &m) in chunks.iter().enumerate() {
            let cw = golay24_encode(m);
            let o = i * 3;
            sketch[o] = reading[o] ^ ((cw >> 16) as u8);
            sketch[o + 1] = reading[o + 1] ^ ((cw >> 8) as u8);
            sketch[o + 2] = reading[o + 2] ^ (cw as u8);
        }

        let mut salt = [0u8; 16];
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut nonce_bytes);

        let mut kek = derive_vault_key(&secret_r, device_secret, &salt, &kdf_params)?;
        let cipher =
            ChaCha20Poly1305::new_from_slice(&kek).map_err(|_| KeystoreError::EncryptFailed)?;
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), master_seed.as_ref())
            .map_err(|_| KeystoreError::EncryptFailed)?;

        raw_r.zeroize();
        secret_r.zeroize();
        kek.zeroize();

        Ok(Self {
            version: 1,
            kdf_params,
            helper_sketch_hex: hex::encode(sketch),
            rotatable_salt_hex: hex::encode(salt),
            nonce_hex: hex::encode(nonce_bytes),
            ciphertext_hex: hex::encode(ciphertext),
            rotation_epoch,
        })
    }

    /// Attempt to unlock `master_seed` using a (possibly noisy) 66-byte reading and `device_secret`.
    /// Succeeds if every 24-bit block has <= 3 bit errors AND `device_secret` matches.
    pub fn unlock(
        &self,
        noisy_reading: &[u8; FEATURE_VECTOR_BYTES],
        device_secret: &[u8; 32],
    ) -> Result<[u8; 32], KeystoreError> {
        let sketch: [u8; FEATURE_VECTOR_BYTES] = hex::decode(&self.helper_sketch_hex)
            .map_err(|_| KeystoreError::DecryptFailed)?
            .try_into()
            .map_err(|_| KeystoreError::DecryptFailed)?;
        let salt: [u8; 16] = hex::decode(&self.rotatable_salt_hex)
            .map_err(|_| KeystoreError::DecryptFailed)?
            .try_into()
            .map_err(|_| KeystoreError::DecryptFailed)?;
        let nonce_bytes: [u8; 12] = hex::decode(&self.nonce_hex)
            .map_err(|_| KeystoreError::DecryptFailed)?
            .try_into()
            .map_err(|_| KeystoreError::DecryptFailed)?;
        let ciphertext =
            hex::decode(&self.ciphertext_hex).map_err(|_| KeystoreError::DecryptFailed)?;

        let mut chunks = [0u16; GOLAY_BLOCKS];
        for i in 0..GOLAY_BLOCKS {
            let o = i * 3;
            let b0 = (noisy_reading[o] ^ sketch[o]) as u32;
            let b1 = (noisy_reading[o + 1] ^ sketch[o + 1]) as u32;
            let b2 = (noisy_reading[o + 2] ^ sketch[o + 2]) as u32;
            let received = (b0 << 16) | (b1 << 8) | b2;
            chunks[i] = golay24_decode(received).ok_or(KeystoreError::DecryptFailed)?;
        }
        let mut secret_r = pack_12bit_chunks(&chunks);
        let mut kek = derive_vault_key(&secret_r, device_secret, &salt, &self.kdf_params)?;
        let cipher =
            ChaCha20Poly1305::new_from_slice(&kek).map_err(|_| KeystoreError::DecryptFailed)?;
        let mut pt = cipher
            .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext.as_ref())
            .map_err(|_| KeystoreError::DecryptFailed)?;

        secret_r.zeroize();
        kek.zeroize();

        let seed: [u8; 32] = pt
            .as_slice()
            .try_into()
            .map_err(|_| KeystoreError::DecryptFailed)?;
        pt.zeroize();
        Ok(seed)
    }

    /// Revoke leaked helper data / salt by re-enrolling with a fresh random `R`, fresh `helper_sketch`,
    /// fresh `rotatable_salt`, and optional new `new_device_secret`.
    pub fn rotate(
        &self,
        reading: &[u8; FEATURE_VECTOR_BYTES],
        old_device_secret: &[u8; 32],
        new_device_secret: &[u8; 32],
    ) -> Result<Self, KeystoreError> {
        let mut seed = self.unlock(reading, old_device_secret)?;
        let next = Self::enroll(
            reading,
            new_device_secret,
            &seed,
            self.kdf_params.clone(),
            self.rotation_epoch + 1,
        )?;
        seed.zeroize();
        Ok(next)
    }
}

/// Passphrase-encrypted backup of a hardware `device_secret` (MIP-0003 Scenario B defense).
/// Lets a living heir recover their `device_secret` on fresh hardware after a fire/disaster
/// without granting any external trustee, lawyer, or custodian authority to spend funds.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedDeviceSecretBackup {
    pub version: u32,
    pub kdf_params: KdfParams,
    pub salt_hex: String,
    pub nonce_hex: String,
    pub ciphertext_hex: String,
}

impl EncryptedDeviceSecretBackup {
    pub fn seal(
        device_secret: &[u8; 32],
        passphrase: &str,
        kdf_params: KdfParams,
    ) -> Result<Self, KeystoreError> {
        let mut salt = [0u8; 16];
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut nonce_bytes);
        let params = Params::new(
            kdf_params.memory_kib,
            kdf_params.iterations,
            kdf_params.parallelism,
            Some(32),
        )
        .map_err(|e| KeystoreError::KdfFailed(e.to_string()))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut key = [0u8; 32];
        argon2
            .hash_password_into(passphrase.as_bytes(), &salt, &mut key)
            .map_err(|e| KeystoreError::KdfFailed(e.to_string()))?;
        let cipher =
            ChaCha20Poly1305::new_from_slice(&key).map_err(|_| KeystoreError::EncryptFailed)?;
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), device_secret.as_ref())
            .map_err(|_| KeystoreError::EncryptFailed)?;
        key.zeroize();
        Ok(Self {
            version: 1,
            kdf_params,
            salt_hex: hex::encode(salt),
            nonce_hex: hex::encode(nonce_bytes),
            ciphertext_hex: hex::encode(ciphertext),
        })
    }

    pub fn open(&self, passphrase: &str) -> Result<[u8; 32], KeystoreError> {
        let salt: [u8; 16] = hex::decode(&self.salt_hex)
            .map_err(|_| KeystoreError::DecryptFailed)?
            .try_into()
            .map_err(|_| KeystoreError::DecryptFailed)?;
        let nonce_bytes: [u8; 12] = hex::decode(&self.nonce_hex)
            .map_err(|_| KeystoreError::DecryptFailed)?
            .try_into()
            .map_err(|_| KeystoreError::DecryptFailed)?;
        let ciphertext =
            hex::decode(&self.ciphertext_hex).map_err(|_| KeystoreError::DecryptFailed)?;
        let params = Params::new(
            self.kdf_params.memory_kib,
            self.kdf_params.iterations,
            self.kdf_params.parallelism,
            Some(32),
        )
        .map_err(|e| KeystoreError::KdfFailed(e.to_string()))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut key = [0u8; 32];
        argon2
            .hash_password_into(passphrase.as_bytes(), &salt, &mut key)
            .map_err(|e| KeystoreError::KdfFailed(e.to_string()))?;
        let cipher =
            ChaCha20Poly1305::new_from_slice(&key).map_err(|_| KeystoreError::DecryptFailed)?;
        let mut pt = cipher
            .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext.as_ref())
            .map_err(|_| KeystoreError::DecryptFailed)?;
        key.zeroize();
        let out: [u8; 32] = pt
            .as_slice()
            .try_into()
            .map_err(|_| KeystoreError::DecryptFailed)?;
        pt.zeroize();
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn golay24_encodes_and_corrects_all_up_to_3_bit_errors() {
        for msg in [0x000u16, 0x001, 0x5A5, 0xABC, 0xFFF] {
            let cw = golay24_encode(msg);
            assert_eq!(golay24_decode(cw), Some(msg));
            // 1-bit errors
            for i in 0..24 {
                assert_eq!(golay24_decode(cw ^ (1 << i)), Some(msg));
            }
            // 2-bit errors (sample)
            for i in 0..24 {
                let j = (i + 7) % 24;
                assert_eq!(golay24_decode(cw ^ (1 << i) ^ (1 << j)), Some(msg));
            }
            // 3-bit errors across message + parity boundary
            for (a, b, c) in [(0, 1, 2), (0, 12, 23), (5, 11, 18), (10, 15, 22)] {
                let err = (1 << a) | (1 << b) | (1 << c);
                assert_eq!(golay24_decode(cw ^ err), Some(msg));
            }
        }
    }

    #[test]
    fn fuzzy_vault_tolerates_noise_rejects_imposter_or_twin_and_rotates() {
        let kdf = KdfParams {
            memory_kib: 4096,
            iterations: 1,
            parallelism: 1,
        };
        let mut template = [0u8; FEATURE_VECTOR_BYTES];
        for (i, b) in template.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37).wrapping_add(11);
        }
        let dev_secret = [0x55u8; 32];
        let master_seed = [0x99u8; 32];

        let vault = FuzzyEnclaveVault::enroll(&template, &dev_secret, &master_seed, kdf, 0).unwrap();
        // Exact reading unlocks
        assert_eq!(vault.unlock(&template, &dev_secret).unwrap(), master_seed);

        // Noisy reading: flip 3 bits in EVERY 24-bit block (66 bit errors total = 12.5% BER!)
        let mut noisy = template;
        for blk in 0..GOLAY_BLOCKS {
            let o = blk * 3;
            noisy[o] ^= 0x01;
            noisy[o + 1] ^= 0x04;
            noisy[o + 2] ^= 0x80;
        }
        assert_eq!(vault.unlock(&noisy, &dev_secret).unwrap(), master_seed);

        // Twin / lifted sample: exact biometric template, wrong hardware DeviceSecret -> MUST reject
        let wrong_dev = [0x56u8; 32];
        assert!(vault.unlock(&template, &wrong_dev).is_err());

        // Imposter: different biometric template with right DeviceSecret -> MUST reject
        let mut imposter = template;
        for b in imposter.iter_mut() {
            *b ^= 0xFF;
        }
        assert!(vault.unlock(&imposter, &dev_secret).is_err());

        // Revocation / rotation: new DeviceSecret + fresh sketch + fresh salt
        let new_dev = [0x77u8; 32];
        let rotated = vault.rotate(&noisy, &dev_secret, &new_dev).unwrap();
        assert_eq!(rotated.rotation_epoch, 1);
        assert_ne!(rotated.helper_sketch_hex, vault.helper_sketch_hex);
        assert_ne!(rotated.rotatable_salt_hex, vault.rotatable_salt_hex);
        assert!(rotated.unlock(&template, &dev_secret).is_err());
        assert_eq!(rotated.unlock(&noisy, &new_dev).unwrap(), master_seed);
    }
}
