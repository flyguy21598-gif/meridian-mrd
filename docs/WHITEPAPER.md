# MERIDIAN (MRD): An Autonomous, Quantum-Agile Global Monetary Network

**Technical White Paper — Version `0.9.0-rc.1` (Release Candidate — Private Testnet Only)**

---

## Abstract
Meridian (`MRD`) is an independently engineered, open-participation global digital monetary network built from first principles in Rust. Inspired by Bitcoin's distributed verification, cryptographic ownership, and Nakamoto consensus—yet rejecting direct SHA-256 cloning and unexamined hard-cap orthodoxy—Meridian introduces:
1. **A Hybrid Deterministic Monetary Policy (`HybridBoundedTail`)** validated across 36 quantitative 100-year simulations: zero premine, smooth 6-month disinflation (eliminating 50% halving shocks), and a strictly bounded on-chain fee-modulated tail (`0.50–2.00 MRD/block`) that maintains permanent miner security (`7.7×` higher than Fixed Supply under low-fee stress) while capping long-term gross inflation at `0.14–0.41%/yr`.
2. **An Original Hybrid Proof-of-Work Protocol (`mrd-hybrid`, "Meridian-Hash")**, selected after benchmarking three original PoW candidates across 54 multi-threaded hardware parameter sweeps, combining shared Epoch-DAG DRAM random accesses, per-thread L1/L2 mutable scratchpads, and 4×4 64-bit integer matrix-vector mixing with sub-millisecond (`35.9 µs`) verification.
3. **Quantum-Agile Security Architecture**, implementing RFC 8032 Ed25519 (`v0`) alongside live **NIST FIPS 204 ML-DSA-65** hybrid signatures (`v1`) and benchmarked **NIST FIPS 205 SLH-DSA** fallback paths, second-preimage-resistant Merkle/Witness trees, Argon2id+ChaCha20-Poly1305 encrypted wallets, and per-block clamped LWMA difficulty adjustment.
4. **Empirical Adversarial & Independent Validation**, backed by 198 automated laboratory experiments (54 PoW sweeps, 4 PQ benchmarks, 124 seeded simulations, 20 live attack scenarios) and a multi-process independent validation suite.

> [!CAUTION]
> **Deployment Boundary:** Software can create and verify an autonomous monetary network, but cannot confer international legal recognition or universal adoption. Public mainnet launch is explicitly locked in software (`PUBLIC_MAINNET_LAUNCH_BLOCKED = true`) until independent external cryptographic, economic, and legal reviews are completed.

---

## 1. Monetary Direction & Architectural Positioning
Rather than guessing between Fixed, Adaptive, or Hybrid supply, Meridian evaluated all three quantitatively over 100 years (see `docs/MONETARY_POLICY.md`):
- **Strategic Aspiration:** Meridian is engineered as a **universal neutral digital currency, international peer-to-peer settlement network, and transparent reserve-grade base ledger** that operates independently of any single nation's banking system while remaining interoperable with national currencies at open exchange boundaries.
- **Selected Value Model:** **Model C — Hybrid Deterministic Issuance with Bounded Adaptive Tail**. Pure fixed supply suffers severe long-term security-budget collapse (`0.07%/yr`) if L1 fees remain low; unconstrained elastic supply erodes store-of-value credibility (`723M MRD`, `4.04%/yr` inflation by Year 100). Meridian's bounded hybrid model stabilizes active circulating supply (~`146–195M MRD` accounting for `0.25%/yr` lost keys) while preserving a deterministic, oracle-free miner security floor.

## 2. Original Mining Protocol (`mrd-hybrid`)
Meridian engineered and compared three non-SHA-256 PoW candidates (full mathematical specs in `docs/MINING_PROTOCOL.md`):
- **`mrd-memdag` (Candidate A):** Pure Epoch-DAG DRAM random walk (`951 kH/s` mean on 4 Xeon threads, `7.2 µs` verify).
- **`mrd-vwork` (Candidate B):** Sequential modular squaring modulo $M_{127} = 2^{127}-1$ with Merkle checkpoints (`312 kH/s`, `16.2 µs` verify, `16 KiB` RAM — highest ASIC-concentration risk).
- **`mrd-hybrid` (Candidate C — Selected):** Interleaved Epoch-DAG DRAM gathers + per-thread mutable L1/L2 scratchpad + 4×4 64-bit integer matrix-vector rounds + BLAKE3-256 finalization (`186 kH/s` mean, `35.9 µs` verify, `100%` bit-identical reproducibility across all 54 sweeps).

## 3. Blockchain Core, Cryptography & Post-Quantum Readiness
- **UTXO Core (`meridian-core`):** Segregated witnesses (`txid` excludes signatures -> zero malleability), `chain_id` replay protection, domain-separated Merkle & Witness trees, WAL-checkpointed ACID SQLite storage with atomic `BlockUndo` reorgs, and fee-rate-prioritized spam-resistant mempool.
- **Post-Quantum Benchmarks (`meridian-crypto`):** Measured live on Xeon 2.30 GHz: `Ed25519` (`64 B` sig, `63.4 µs` verify), `ML-DSA-65` (`3,309 B`, `245.6 µs`), **live `Hybrid Ed25519+ML-DSA-65`** (`3,373 B`, `375.9 µs`), and `SLH-DSA-SHAKE-128s` (`7,856 B`, `2,825 µs`).
- **Privacy & Governance:** Pseudonymous transparent L1 with fresh HD key derivation/rotation, zero surveillance backdoors, selective Merkle-proof auditability, BIP-9-style version-bit upgrade signaling, and strictly read-only diagnostics (`consensus_override_possible: false`).

## 4. Security Testing, Independent Validation & Milestone Status
- **Milestone 1 — Meridian Alpha (Complete):** Working UTXO blockchain, 3 original PoW algorithms, encrypted wallets, Ed25519 & Hybrid PQ transactions.
- **Milestone 2 — Meridian Beta (Complete):** Live multi-node TCP P2P private testnet, 20-scenario adversarial attack laboratory, 124 deterministic simulations + 54 PoW sweeps.
- **Milestone 3 — Meridian Release Candidate (Complete — Mainnet Blocked):** Independent 5-node validation suite (`meridian-validator`), pinned reproducible `Cargo.lock` builds, SQLite WAL crash-backup repair verified, full technical documentation, charts, and Evidence/Acceptance ledgers.

## 5. Companion Specifications & Artifacts
- [Monetary Policy Specification](MONETARY_POLICY.md)
- [Original Mining Protocol & Lab Report](MINING_PROTOCOL.md)
- [Blockchain Protocol Specification](BLOCKCHAIN_PROTOCOL.md)
- [Cryptographic Security & Post-Quantum Evaluation](CRYPTO_AND_SECURITY.md)
- [Threat Model & 20-Attack Report](THREAT_MODEL.md)
- [Privacy & Transparency Architecture](PRIVACY_ARCHITECTURE.md)
- [Decentralized Governance Specification](GOVERNANCE.md)
- [Global Infrastructure & Scaling Analysis](GLOBAL_INFRASTRUCTURE.md)
- [REST API Reference](API_REFERENCE.md)
- [Installation & Reproduction Guide](INSTALL_AND_REPRODUCE.md)
- [Independent Evidence Ledger](EVIDENCE_LEDGER.md)
- [Final 20-Criterion Acceptance Ledger](ACCEPTANCE_LEDGER.md)
