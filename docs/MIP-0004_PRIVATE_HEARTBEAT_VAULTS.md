# MIP-0004: Private-Heartbeat Dynasty Vaults (2-Leaf Hash-Based MAST)

- **Status:** Draft *(Specification Only — Not Activated in Consensus; Post-Audit Candidate)*
- **Relates To:** `MIP-0003` (`AddressVersion::V2DynastyVault`, `crates/meridian-crypto/src/dynasty_vault.rs`)
- **Consensus Impact:** None until explicitly activated via version signaling in a future release. `v0.9.0-rc.3` consensus remains frozen for external review.

---

## 1. Motivation & Threat Model

Under `MIP-0003` (`V2DynastyVault`), an unspent vault UTXO only exposes a 20-byte BLAKE3 commitment on-chain—neither the heir public keys, nor `liveness_expiry_height`, nor `hard_sunset_height` are visible while the UTXO sits idle.

**Identified Metadata Leakage (External Review):**
When the active owner performs a routine liveness heartbeat (spending the `V2DynastyVault` UTXO via `VaultSpendAuth::Primary` to roll the funds into a new vault UTXO with a refreshed timer), the spend witness reveals the **entire previous `DynastyVaultPolicy`** on-chain. Although the *new* output's expiry height remains hidden behind its new 20-byte commitment, a chain observer learns:
1. That the UTXO was a Dynasty Vault (and its heir count / threshold).
2. The previous `liveness_expiry_height`, enabling **cadence fingerprinting** if the owner renews on a predictable schedule (e.g., every 180 days).

## 2. Design Choice: 2-Leaf Hash-Based MAST (Not Elliptic-Curve Taproot)

Rather than adopting Bitcoin-style elliptic-curve key tweaking (`Q = P + t·G`), `MIP-0004` specifies a **pure hash-based 2-leaf MAST** using Meridian's existing BLAKE3-256 primitive:

- **Zero custom elliptic-curve arithmetic:** Avoids Ed25519 scalar-clamping pitfalls and custom curve implementations.
- **Post-Quantum compatible:** Works identically whether the primary key is `Ed25519` or Hybrid `Ed25519 + NIST FIPS 204 ML-DSA-65`.

### Commitment Structure (`V3MastVault`, Reserved)

```text
heir_branch_hash = BLAKE3_domain(
    "meridian/dynasty-vault/heir-branch/v1",
    heir_threshold || heir_count || heir_pubkeys[0..N] || liveness_expiry_height || hard_sunset_opt
)

vault_commitment = BLAKE3_domain(
    "meridian/dynasty-vault/mast/v1",
    primary_pubkey || heir_branch_hash
)[0..20]
```

### Spend Paths

1. **Owner Heartbeat / Sweep (`PrimaryKeyPath`):**
   - **Witness reveals:** `(primary_pubkey, primary_sig, heir_branch_hash)`.
   - **Node verifies:** `BLAKE3_domain("meridian/dynasty-vault/mast/v1", primary_pubkey || heir_branch_hash)[0..20] == expected_addr_hash` and `verify_sig(primary_pubkey, sighash, primary_sig)`.
   - **Privacy gained:** `heir_pubkeys`, `heir_threshold`, `liveness_expiry_height`, and `hard_sunset_height` are **never revealed on-chain** during any owner heartbeat or sweep.
   - **Important trade-off (Hard Sunset):** Because `hard_sunset_height` lives inside the unrevealed `heir_branch_hash`, `PrimaryKeyPath` cannot enforce `hard_sunset_height` against the owner unless `hard_sunset_height` is either placed outside `heir_branch_hash` (revealing only the sunset height) or only enforced on the heir branch. A final pre-activation specification must choose between:
     - **Option A (Strict Hard Sunset):** Commit `hard_sunset_opt` at the top level alongside `primary_pubkey` (heirs & liveness expiry remain hidden; sunset is revealed on spend).
     - **Option B (Owner-Unlimited, Heir-Bounded Sunset):** Keep `hard_sunset_opt` hidden inside `heir_branch_hash` so only the heir claim window expires while a living owner with their primary key can always sweep.

2. **Heir Recovery (`HeirScriptPath`):**
   - **Witness reveals:** `(primary_pubkey, heir_threshold, heir_pubkeys, liveness_expiry_height, hard_sunset_opt, heir_sigs)`.
   - **Node verifies:** Recomputes `heir_branch_hash` and `vault_commitment`, enforces `spend_height >= liveness_expiry_height`, enforces `hard_sunset_height` if set, and validates `M`-of-`N` distinct enrolled heir signatures.

## 3. Honest Remaining Limitations

- **Timing analysis:** Even with `heir_branch_hash` hidden, an owner who sweeps the exact same coin balance every 90 days on the dot still creates a timing pattern. Wallet implementations should recommend randomized heartbeat jitter (e.g., ±15–30% of the liveness window).
- **Backward compatibility:** Existing `V2DynastyVault` UTXOs remain permanently valid under `MIP-0003` rules; `MIP-0004` would activate only as an opt-in address version (`V3MastVault`) after external cryptographic review and governance signaling.
