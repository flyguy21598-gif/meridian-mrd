# MIP-0002: Layer-0 Fuzzy-Extractor + Rotatable-Salt Enclave Unlock

- **MIP:** 0002
- **Title:** Split-Responsibility Local Biometric/Fuzzy-Extractor Keystore Unlock
- **Status:** Prototype Implemented (`crates/meridian-crypto/src/fuzzy_unlock.rs`) — Wallet Layer Only (Zero Consensus Changes)
- **Author:** Meridian Security Architecture

## 1. Design Principle: Split Responsibility

| Layer | Responsibility | Properties |
|---|---|---|
| **Layer 0 (Local Sensor + HSM/TEE Enclave)** | Physical presence & local biometric/feature match | Fuzzy, physical, non-exportable `DeviceSecret` |
| **Layer 0→1 Bridge (Fuzzy Extractor + Rotatable Salt)** | Error-correcting sketch + `Argon2id` + `ChaCha20-Poly1305` | Revocable, noise-tolerant, zero raw template stored |
| **Layer 1 (Meridian Consensus)** | Pure deterministic math (`Ed25519`, `ML-DSA-65`, `mrd-hybrid`) | Exact, fast, private, globally verifiable |

**Hard Invariant:** Raw biometric readings, genetic panels, and helper sketches **never** touch the P2P network, mempool, or blockchain ledger.

## 2. Construction (`crates/meridian-crypto/src/fuzzy_unlock.rs`)

1. **Error-Correcting Code-Offset Sketch (Dodis–Reyzin–Smith):**
   - Input is a 66-byte (`528`-bit) fixed-length feature vector partitioned into 22 blocks of 24 bits.
   - During enrollment (`FuzzyEnclaveVault::enroll`), 264 bits of uniform random entropy `R` are encoded into 22 **Extended Binary Golay [24, 12, 8]** codewords `C` (`golay24_encode`), and the public helper sketch `sketch = reading XOR C` is stored.
   - During unlock (`FuzzyEnclaveVault::unlock`), each 24-bit block `noisy_reading XOR sketch` is decoded via exact bounded-distance decoding (`golay24_decode`), correcting up to **3 bit errors per 24-bit block** (up to 66 total bit errors / 12.5% BER).
2. **Revocation & Twin/Coercion Defense:**
   - Key derivation mixes the recovered secret `R` with a hardware-bound `device_secret` and a `rotatable_salt`:
     `kek = Argon2id(BLAKE3_domain("meridian/fuzzy-enclave/kdf-input/v1", [R, device_secret]), rotatable_salt)`
   - `kek` unwraps the `ChaCha20-Poly1305` AEAD envelope containing the 32-byte Meridian `master_seed`.
   - **Lifted-sample / twin defense:** Without the physical enclave's `device_secret`, even an identical biometric reading fails AEAD decryption.
   - **Revocation (`FuzzyEnclaveVault::rotate`):** Re-enrolls with a fresh random `R`, fresh `helper_sketch`, fresh `rotatable_salt`, and optionally a new `device_secret`, invalidating any leaked helper data without changing the underlying biological template.

## 3. Explicit Security Boundaries & Limitations

- **Sensor Liveness Boundary:** Software cryptography (including any optional ZK-proof over the fuzzy match) cannot prove that a reading came from living tissue rather than a replayed/spoofed sensor feed. Liveness and anti-spoofing are strictly the responsibility of the physical reader and attested hardware enclave.
- **Enclave Loss Recovery:** Because `device_secret` is hardware-bound, production deployments MUST pair this vault with a recovery strategy (e.g., M-of-N hardware multisig or an offline recovery token via `encode_recovery_token`) so device destruction does not permanently burn funds.
- **Consensus Isolation:** Because `meridian-core`, `meridian-pow`, and `meridian-monetary` are completely untouched, this module adds zero consensus attack surface and zero block-size overhead.
