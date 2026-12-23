# Meridian (MRD) — Cryptographic Security & Post-Quantum Architecture

## 1. Established Cryptographic Primitives (Zero Homegrown Crypto)
All security-critical primitives rely exclusively on peer-reviewed, standardized Rust implementations pinned in `Cargo.lock`:

| Security Function | Primitive / Standard | Rust Crate | Purpose |
|---|---|---|---|
| **Hashing & XOF** | BLAKE3-256 (domain-separated) | `blake3 1.8` | Txids, headers, Merkle trees, P2P frame integrity |
| **Classical Signatures** | Ed25519 (RFC 8032, `verify_strict`) | `ed25519-dalek 2.2` | Default compact UTXO spending (rejects malleable S & small-order keys) |
| **Post-Quantum Lattice Sig** | **ML-DSA-65 (NIST FIPS 204)** | `fips204 0.5` | Hybrid `v1` quantum-resistant UTXO spending (NIST Level 3) |
| **Post-Quantum Hash Sig** | **SLH-DSA-SHAKE-128s (NIST FIPS 205)** | `fips205 0.5` | Evaluated stateless hash-based fallback (minimal assumptions) |
| **Wallet KDF** | Argon2id (RFC 9106, 64 MiB, t=3) | `argon2 0.5` | Offline brute-force resistance (`210.3 ms/guess` measured) |
| **Wallet AEAD** | ChaCha20-Poly1305 (RFC 8439) | `chacha20poly1305 0.10` | Authenticated encryption of 32-byte master seed on disk |
| **CSPRNG & Zeroization** | OS `getrandom` + `Zeroize` | `rand`, `zeroize` | Key generation & automatic secret memory erasure |

## 2. NIST Post-Quantum Cryptography Evaluation (Measured on Xeon 2.30 GHz)
Executed live in `meridian-crypto::benchmark_signature_schemes()` (`experiments/data/mining_lab_report.json`):

| Scheme | Standard | Public Key | Signature | Keygen | Sign | Verify | L1 Suitability |
|---|---|---|---|---|---|---|---|
| **Ed25519** | RFC 8032 | `32 B` | `64 B` | `26.8 µs` | `26.0 µs` | **`63.4 µs`** | Default high-throughput retail L1 |
| **ML-DSA-65** | **NIST FIPS 204** | `1,952 B` | `3,309 B` | `350.8 µs` | `1,291.2 µs` | **`245.6 µs`** | Strong L1 PQ candidate (~52× larger sig) |
| **Hybrid Ed25519+ML-DSA-65** | **RFC 8032 + FIPS 204** | `1,984 B` | `3,373 B` | `527.3 µs` | `1,137.1 µs` | **`375.9 µs`** | **Implemented & active in Meridian `v1` addresses** |
| **SLH-DSA-SHAKE-128s** | **NIST FIPS 205** | `32 B` | `7,856 B` | `394,196 µs` | `2,973,960 µs` | `2,825.0 µs` | Cold-vault / emergency hash-only fallback |

### Cryptographic Migration Strategy (Algorithm Agility)
1. **Hash-Protected Unspent Outputs (`v0`):** Because `v0` addresses publish only a 20-byte BLAKE3 hash of the public key (and never expose the raw Ed25519 public key until spend time), **fresh, un-reused addresses already resist long-range Shor key-recovery attacks** prior to spending.
2. **Live Hybrid `v1` Transition (`AddressVersion::V1HybridPq`):** Already implemented and verified in `meridian-core`! Users and institutions holding long-term reserves can immediately migrate funds to `v1` Hybrid Ed25519 + ML-DSA-65 outputs, remaining secure as long as *either* Ed25519 *or* ML-DSA-65 remains unbroken.
3. **Governance-Activated Deprecation:** If cryptographically relevant quantum computers (CRQCs) approach feasibility, a MIP via version-bit signaling can phase out `v0` spends after a multi-year migration window, with `SLH-DSA` reserved as a `v2` stateless hash-based emergency fallback if lattice assumptions are ever weakened.

## 3. Alignment with Federal Reserve Digital Currency Security Research
Consistent with the Federal Reserve's technical analysis of digital currency security and resilience (e.g., *Money and Payments: The U.S. Dollar in the Age of Digital Transformation* and *Project Hamilton*):
- **Single-Point-of-Failure Elimination:** Unlike centralized RTGS or federated CBDC databases, Meridian requires zero central ledger servers; compromise of any individual node cannot forge UTXOs or halt global settlement.
- **Deterministic Integrity & Non-Repudiation:** Cryptographic signatures, segregated witnesses, and domain-separated Merkle roots enforce mathematical settlement integrity even across mutually untrusted jurisdictions.
- **Honest Resilience Boundaries:** Decentralized PoW trades higher per-transaction verification and finality latency (~6 minutes for 6 confirmations) compared to centralized databases (which achieve sub-second finality at the cost of single-operator trust). Offline payment finality without trusted hardware remains an open double-spend risk documented in `GLOBAL_INFRASTRUCTURE.md`.

![Post-Quantum Signature Benchmarks](../experiments/graphs/pq_signature_benchmarks.png)
