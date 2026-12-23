# Meridian (MRD) — Privacy and Financial Transparency Architecture

## 1. Fundamental Distinction: Pseudonymity vs. Anonymity
Meridian's base UTXO ledger is **publicly verifiable and auditable**, meaning every node independently verifies total monetary supply, coinbase issuance, and non-inflation without trusting any central operator.

> [!IMPORTANT]
> A public UTXO ledger provides **pseudonymity**, NOT anonymity. Claiming that public cryptographic addresses automatically guarantee privacy is false and dangerous for users.

### Known Public-Ledger Privacy Risks
1. **Address Reuse:** Reusing a single `tmrd1...`/`mrd1...` address links all historical receipts and balances into a single public cluster.
2. **Common-Input-Ownership Heuristics:** Spending multiple UTXOs in one transaction reveals that those inputs were likely controlled by the same entity.
3. **Change-Output Fingerprinting:** Naive wallet change selection exposes payment vs. change outputs to chain-analysis heuristics.
4. **Network-Layer Correlation:** Broadcasting transactions directly from a user's home IP without relay jitter or onion routing leaks IP-to-txid mapping.

## 2. Implemented Wallet-Level Privacy Controls (No Hidden Surveillance Backdoor)
Meridian protects ordinary users at the wallet and protocol edge while preserving **zero hidden surveillance authority** and **full public monetary auditability**:
- **Deterministic Key Derivation & Rotation (`meridian-crypto`):** HD-style derivation (`Keypair::derive_from_seed(master_seed, account, index)`) and `wallet-rotate` enable fresh receive and change addresses per invoice, minimizing trivial address-reuse exposure.
- **No Trusted Surveillance Key:** Meridian intentionally contains **no master viewing key, no balance confiscation hook, and no central freeze list**.
- **Selective Disclosure & Auditability:** Because transactions are deterministic and carry verifiable Merkle inclusion proofs (`GET /api/v1/proof/{txid}`), users, merchants, and regulated institutions can voluntarily prove payment receipt, tax basis, or organizational reserve solvency to an auditor without exposing unrelated wallets.

## 3. Zero-Knowledge Proof Feasibility & Trade-Off Evaluation
We evaluated integrating shielded zero-knowledge pools (e.g., Groth16/Halo2/STARK commitments) directly into Layer-1 consensus vs. keeping Layer-1 transparent:

| Dimension | Transparent UTXO + Fresh Addresses (Meridian v1) | Native L1 Shielded ZK Pools |
|---|---|---|
| **Supply Auditability** | Trivial & trustless (`SUM(utxos)` exact) | Risk of undetected sound-ness/setup inflation bugs |
| **Verification Latency** | ~40–60 µs (Ed25519) | 5–40 ms per proof (higher node CPU floor) |
| **Post-Quantum Safety** | Ready via `v1` Hybrid Ed25519 + ML-DSA-65 | Pairing-based SNARKs (Groth16) are quantum-vulnerable; STARKs have 30–100 KB proofs |
| **Low-Bandwidth / Mobile SPV** | Tiny headers + ~300 B tx + O(log N) Merkle proof | Heavy client-side proving (2–10s RAM-intensive) |
| **Lawful Transparency** | Voluntary selective disclosure via tx/Merkle proofs | Requires explicit viewing-key workflows; higher regulatory friction |

**Architectural Decision:** Meridian Layer-1 retains a **transparent, quantum-upgradeable UTXO ledger** with mandatory fresh-address UX, key rotation, and selective disclosure proofs, while documenting **optional opt-in Layer-2 / Chaumian / STARK privacy channels** as future protocol proposals subject to open governance rather than hard-coding trusted-setup cryptography into base monetary consensus.
