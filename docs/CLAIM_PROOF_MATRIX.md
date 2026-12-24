# Meridian (MRD) Claim-to-Proof Matrix

Every claim in `docs/EVIDENCE_LEDGER.md` is classified into exactly one epistemological tier. No `EXTERNAL_NON_PROVEN` claim may carry a `SUPPORTED`, `PASS`, or "verified" status.

## Why 100% Certainty Is Impossible in Every Tier

1. **`DETERMINISTIC_PROOF`** *(replayable golden vectors, invariants, differential oracle checks, static source scans)*:
   - **Limits:** Proves agreement only on the tested finite input domain, the chosen Rust compiler (`rustc` + LLVM), OS kernel, and third-party crates (`blake3`, `ed25519-dalek`, `fips204`, `rusqlite`). It cannot rule out untested edge-case inputs, shared specification misunderstandings between implementer and oracle, compiler/hardware miscompilation, or cryptanalytic breaks in underlying primitives.
2. **`ADVERSARIAL_BOUND`** *(seeded fault-injection, SIGKILL crash tests, TCP storm benchmarks, Monte Carlo simulations)*:
   - **Limits:** Empirical bounds hold only for the sampled seeds, time durations, host hardware (4 vCPU Xeon, loopback TCP, local filesystem), and modeled threat capabilities. Absence of an observed failure across `N` seeds or `T` seconds does not prove absence of an exploit under a stronger, adaptive, or differently-timed adversary (e.g., distributed multi-IP botnet, filesystem power-loss reordering, or real-world macro shocks outside AR(1)).
3. **`EXTERNAL_NON_PROVEN`** *(physical ASIC fabrication economics, macro/market adoption, legal/regulatory status)*:
   - **Limits:** Fundamentally outside software verification. Requires physical RTL synthesis / 3nm tape-out measurements, independent external cryptographic and economic peer review, and jurisdictional legal analysis. **Blocked permanently from verified/supported status in CI (`scripts/verify_audit.py`).**

## Claim-to-Proof Classification Table

| Claim ID | Claim Summary | Ledger Status | Proof Tier | Backing Artifact | Artifact SHA-256 (prefix) |
|---|---|---|---|---|---|
| `EV-01` | Deterministic keystore encryption, recovery token, and key rotation | **SUPPORTED** | `DETERMINISTIC_PROOF` | `artifacts/differential/crypto_diff_report.json` | `204a78992363b03a` |
| `EV-02` | Independent raw-block verification (PoW, Merkle, subsidy) across nodes | **SUPPORTED** | `DETERMINISTIC_PROOF` | `experiments/data/evidence_ledger.json` | `4f3edd5e00283f2c` |
| `EV-03` | Valid signed transaction confirmation and balance conservation | **SUPPORTED** | `DETERMINISTIC_PROOF` | `artifacts/differential/chain_replay_oracle_report.json` | `f73054df8e5d4b9f` |
| `EV-04` | Double-spend rejection in mempool and block consensus | **SUPPORTED** | `DETERMINISTIC_PROOF` | `experiments/data/evidence_ledger.json` | `4f3edd5e00283f2c` |
| `EV-05` | Network partition survival and heaviest-work fork convergence | **SUPPORTED** | `ADVERSARIAL_BOUND` | `artifacts/replay/replay_verify.json` | `a9e07edc37b62a38` |
| `EV-06` | Crash persistence, standalone SQLite backup restoration, clean-install sync | **SUPPORTED** | `ADVERSARIAL_BOUND` | `artifacts/wal/wal_fault.json` | `327fb4792f6d1d20` |
| `EV-07` | Public mainnet launch blocked in software; read-only diagnostics | **SUPPORTED** | `DETERMINISTIC_PROOF` | `artifacts/guardrails/guardrails_report.json` | `5f351728756b6eb7` |
| `EV-08` | Long-term physical ASIC-resistance of mrd-hybrid on 3nm silicon | **NOT YET TESTABLE** | `EXTERNAL_NON_PROVEN` | `experiments/data/evidence_ledger.json` | `4f3edd5e00283f2c` |
| `EV-09` | Resistance of Nakamoto PoW to sustained >50% global hashrate | **DISPROVED** | `ADVERSARIAL_BOUND` | `experiments/data/attack_lab_report.json` | `34f0be09bbd0ba8f` |
| `EV-10` | Readiness for public real-money mainnet & international legal recognition | **NOT YET TESTABLE** | `EXTERNAL_NON_PROVEN` | `experiments/data/evidence_ledger.json` | `4f3edd5e00283f2c` |
| `EV-11` | Online VACUUM INTO backup RPC, same-origin CSRF guard, finality RPC warning | **SUPPORTED** | `DETERMINISTIC_PROOF` | `experiments/data/evidence_ledger.json` | `4f3edd5e00283f2c` |
| `AUD-01` | Exact 256-bit block_work and 320-bit LWMA target averaging match independent oracle | **SUPPORTED** | `DETERMINISTIC_PROOF` | `artifacts/differential/postfix_run.json` | `05981e5590bd76cb` |
| `AUD-02` | mrd-hybrid bit-identical reproducibility across 1/2/3/4 threads (4,096 nonces) | **SUPPORTED** | `DETERMINISTIC_PROOF` | `artifacts/pow/pow_repro.json` | `8038206a5040a903` |
| `AUD-03` | Bidirectional Ed25519 strict + ML-DSA-65 + Bech32m + keystore oracle parity | **SUPPORTED** | `DETERMINISTIC_PROOF` | `artifacts/differential/crypto_diff_report.json` | `204a78992363b03a` |
| `AUD-04` | Pre-PoW DoS hardening, 2-epoch DAG LRU, bounded orphan pool, P2P anti-framing & deadlock fix | **SUPPORTED** | `ADVERSARIAL_BOUND` | `artifacts/storm/storm_report.json` | `07806fb25d7d0dc5` |
| `AUD-05` | SQLite WAL checkpoint latency profiling & multi-seed SIGKILL crash/backup recovery | **SUPPORTED** | `ADVERSARIAL_BOUND` | `artifacts/wal/wal_fault.json` | `327fb4792f6d1d20` |
| `AUD-06` | Hybrid PQ (Ed25519 + ML-DSA-65) witness/block/mempool/P2P bottleneck characterization | **SUPPORTED** | `ADVERSARIAL_BOUND` | `artifacts/pq/pq_stress.json` | `177ea6f6ab06a151` |
| `AUD-07` | 100-year correlated AR(1) HybridBoundedTail stress (2,000 runs, 0 bound violations) | **SUPPORTED** | `ADVERSARIAL_BOUND` | `artifacts/monetary/monetary_stress.json` | `c039d64124dd723a` |
| `AUD-08` | Static consensus guardrails (0 unsafe, 0 static mut, 0 env::var, locked mainnet & tail) | **SUPPORTED** | `DETERMINISTIC_PROOF` | `artifacts/guardrails/guardrails_report.json` | `5f351728756b6eb7` |
| `AUD-09` | 24 seeded partition/eclipse/orphan-flood archives replay byte-identically & match Python oracle | **SUPPORTED** | `ADVERSARIAL_BOUND` | `artifacts/replay/replay_verify.json` | `a9e07edc37b62a38` |
| `AUD-10` | Bit-identical --locked release builds of meridian-node and meridian-cli on this toolchain | **SUPPORTED** | `DETERMINISTIC_PROOF` | `artifacts/repro_build/repro_build_report.json` | `9ce1096dc2e81d96` |
