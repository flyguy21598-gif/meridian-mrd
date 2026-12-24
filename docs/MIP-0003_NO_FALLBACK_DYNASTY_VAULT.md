# MIP-0003: No-Fallback Dynasty Vault Policy (Closed-Loop Inheritance & Hard Sunset)

- **MIP:** 0003
- **Title:** Deterministic Timelocked M-of-N Dynasty Vault with Optional Hard Sunset & Zero External Override
- **Status:** Prototype Implemented (`crates/meridian-crypto/src/dynasty_vault.rs`, `fuzzy_unlock.rs`)
- **Author:** Meridian Security Architecture

## 1. Philosophy: Closed-Loop Terminal Finality

A No-Fallback Dynasty Vault intentionally omits any third-party trustee, legal custodian, or break-glass override key:

| Block Height Window | Authorized Spenders | Behavior |
|---|---|---|
| `height < liveness_expiry_height` | **Primary Key only** | Active owner spends or rolls the UTXO forward to reset the liveness timer. Heirs are strictly blocked. |
| `liveness_expiry_height <= height < hard_sunset_height` | **Primary Key** OR **M-of-N distinct enrolled Heirs** | Dead-man's switch opens the enrolled heir threshold. Duplicate heir signers are rejected. |
| `height >= hard_sunset_height` *(optional Hardest Mode)* | **None** | Vault permanently locks (`PermanentlyLockedSunset`). Funds become a protocol-enforced cryptographic burn. |

## 2. Separating Scenario B (Hardware Loss) from Scenario A (Lineage Ended)

Without an external trustee, losing a hardware enclave in a fire or disaster could accidentally lock out living heirs. MIP-0003 solves this purely at Layer 0 via `EncryptedDeviceSecretBackup`:
- Each heir seals their hardware `device_secret` under a memorized passphrase (`Argon2id + ChaCha20-Poly1305`) and may store the ciphertext redundantly across physical locations.
- No third party holding the ciphertext can spend funds (they lack both the passphrase and the heir's Layer-0 fuzzy reading).
- On fresh hardware, a living heir recovers `device_secret`, unlocks their MIP-0002 `FuzzyEnclaveVault` (Golay [24, 12, 8] noise-tolerant sketch), derives their signing key, and satisfies the M-of-N `DynastyVaultPolicy`.

## 3. Economic Compatibility with `HybridBoundedTail`

In fixed-supply networks, permanent cryptographic burns shrink circulating supply while issuance decays to zero. Meridian's `HybridBoundedTail` (`0.50–2.00 MRD/block`, stress-tested in `artifacts/monetary/monetary_stress.json` up to 1% annual permanent key-loss) absorbs permanently locked dynasty vaults cleanly without eroding the long-term mining security budget.
