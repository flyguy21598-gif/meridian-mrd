# Meridian (MRD) Independent Evidence Ledger

Generated from `experiments/data/evidence_ledger.json` and the audit hardening suite (`meridian-audit`, `scripts/oracle/`, `scripts/verify_audit.py`).
**Mainnet Interlock:** `PUBLIC_MAINNET_LAUNCH_BLOCKED = true`.

## Validator Evidence Entries (EV-01 – EV-11)

| Claim ID | Claim | Classification | Measured Evidence |
|---|---|---|---|
| `EV-01` | Encrypted wallet generation, Argon2id+ChaCha20-Poly1305 protection, and deterministic seed recovery | **SUPPORTED** | Original address tmrd1qqawk3nc9gkgclv5z7g6ne4e7ssd32w73z7hm6u == restored address tmrd1qqawk3nc9gkgclv5z7g6ne4e7ssd32w73z7hm6u via checksummed token |
| `EV-02` | Independent multi-node PoW block verification, Merkle integrity, and zero-premine monetary issuance | **SUPPORTED** | 3 nodes converged at height 4 (60ed1941d89396f4); independently verified 5/5 blocks (err='') |
| `EV-03` | Transaction signing, P2P broadcast, confirmation, SPV Merkle proof, double-spend & replay rejection | **SUPPORTED** | tx_broadcast=true, double_spend_rejected=true, replay_rejected=true, node3_synced_h=5, bob_balance_12mrd=true, spv_proof_verified=true |
| `EV-04` | Deliberately invalid block and incompatible protocol version rejected by live nodes | **SUPPORTED** | Live node2 rejected forged/incompatible block HTTP 400 = true |
| `EV-05` | Live multi-process network partition creates competing forks and heals via heaviest-work reorganization | **SUPPORTED** | Partition diverged (node3 h=6 vs node1 h=8); after healing, node3 converged to h=8 matching tip f3d37b8f769e61e6 with reorg_count=1 |
| `EV-06` | Crash persistence, standalone SQLite backup restoration, and clean-install full synchronization from genesis | **SUPPORTED** | restarted_node2_h=8 (matches tip), standalone_backup_node4_h=8, clean_install_node5_synced_h=8 (matches tip) |
| `EV-07` | Public mainnet launch remains blocked in software and diagnostics dashboard cannot override consensus | **SUPPORTED** | mainnet_launch_blocked=true, consensus_override_possible=false |
| `EV-08` | Long-term physical ASIC-resistance of mrd-hybrid under custom 3nm tape-out fabrication | **NOT YET TESTABLE** | CPU benchmarks confirm memory-bandwidth and L2 scratchpad latency pressure, but physical ASIC cost advantage cannot be proven without RTL synthesis and silicon fabrication. |
| `EV-09` | Resistance of Nakamoto PoW to sustained >50% global hashrate attacks | **DISPROVED** | Attack Lab Scenario #1 confirms >50% sustained hashrate reverses 6-confirmation finality at high probability (inherent Nakamoto PoW bound). |
| `EV-10` | Readiness for public real-money mainnet deployment and international legal recognition | **NOT YET TESTABLE** | Blocked intentionally pending independent third-party cryptographic audit, economic peer review, and jurisdictional legal assessment. |
| `EV-11` | Online VACUUM INTO backup RPC, same-origin CSRF/CORS guard, and >50% finality risk RPC warning | **SUPPORTED** | online_backup_ok=true, exists=true, sha256_prefix=5705da01f299a18c, csrf_403_no_cors=true, finality_warning_present=true |

## Audit Hardening & Verification Entries (AUD-01 – AUD-10)

| Claim ID | Claim | Classification | Tier | Backing Artifact (`sha256[:16]`) | Measured Evidence |
|---|---|---|---|---|---|
| `AUD-01` | Exact 256-bit `block_work` and 320-bit LWMA target averaging match independent Python oracle | **SUPPORTED** | `DETERMINISTIC_PROOF` | `artifacts/differential/postfix_run.json` (`05981e5590bd76cb`) | Pre-fix caught 43 `block_work` + 2 LWMA mismatches (`prefix_run.json`); post-fix: 0 mismatches across all 297 checks. |
| `AUD-02` | `mrd-hybrid` bit-identical across 1/2/3/4 threads | **SUPPORTED** | `DETERMINISTIC_PROOF` | `artifacts/pow/pow_repro.json` (`8038206a5040a903`) | 4096 nonces across 1, 2, 3, 4 threads: `all_thread_counts_identical=True` (SHA-256 `bce3920afd49e687…`). |
| `AUD-03` | Bidirectional Ed25519 strict + ML-DSA-65 + Bech32m + Argon2id/ChaCha20Poly1305 oracle parity | **SUPPORTED** | `DETERMINISTIC_PROOF` | `artifacts/differential/crypto_diff_report.json` (`204a78992363b03a`) | `all_passed=True`: 5/5 Ed25519 edge cases (incl. `S+L`, small-order pk), ML-DSA-65 valid/tampered/truncated/wrong-ctx, v0/v1 Bech32m, Rust↔Python keystore round-trip. |
| `AUD-04` | Pre-PoW DoS hardening, 2-epoch DAG LRU, bounded orphan pool, P2P anti-framing & deadlock fix | **SUPPORTED** | `ADVERSARIAL_BOUND` | `artifacts/storm/storm_report.json` (`07806fb25d7d0dc5`) | 0 DAG builds on 9M-height spam; S1 banned after 2 forged blocks; S4 orphan pool capped at 64/64 (58173 evicted, 2798 throttles, 57942 syncs suppressed); AB-BA deadlock eliminated. |
| `AUD-05` | SQLite WAL checkpoint profiling & multi-seed SIGKILL crash/backup recovery | **SUPPORTED** | `ADVERSARIAL_BOUND` | `artifacts/wal/wal_fault.json` (`327fb4792f6d1d20`) | `InlineTruncate` p50=19.98ms/p99=27.74ms (10/10 WAL, 10/10 raw copy, 17/17 VACUUM); `Background` p50=1.01ms/p99=2.48ms (10/10 WAL, 5/10 raw copy max lag 55, 138/138 VACUUM). |
| `AUD-06` | Hybrid PQ (Ed25519 + ML-DSA-65) witness/block/mempool/P2P bottleneck characterization | **SUPPORTED** | `ADVERSARIAL_BOUND` | `artifacts/pq/pq_stress.json` (`0c32d266c7b90c29`) | PQ tx=10855 B (2.00× hex witness inflation), max 183 tx/2MB (3.05 TPS), 4-thread verify 2.02× speedup, missing-UTXO reject 2.94 µs vs bad PQ sig 487.17 µs. |
| `AUD-07` | 100-year correlated AR(1) `HybridBoundedTail` stress (2,000 runs) | **SUPPORTED** | `ADVERSARIAL_BOUND` | `artifacts/monetary/monetary_stress.json` (`c039d64124dd723a`) | 2000 runs, 0 tail-bound violations, reproducible=True, worst-case Hybrid min budget p5=0.438% vs Fixed p50=0.022%. |
| `AUD-08` | Static consensus guardrails & immutable mainnet/tail locks | **SUPPORTED** | `DETERMINISTIC_PROOF` | `artifacts/guardrails/guardrails_report.json` (`e0e6fb070c9365b9`) | 22 files scanned: 0 `unsafe`, 0 `static mut`, 0 `env::var`, `PUBLIC_MAINNET_LAUNCH_BLOCKED=true` literal+runtime, tail constants single-def & pinned. |
| `AUD-09` | Seeded partition, eclipse & orphan-flood replay archives + Python oracle | **SUPPORTED** | `ADVERSARIAL_BOUND` | `artifacts/replay/replay_verify.json` (`a9e07edc37b62a38`) | 24/24 byte-identical replays; 24/24 independent Python UTXO conservation matches. |
| `AUD-10` | Bit-identical `--locked` release builds (`meridian-node`, `meridian-cli`) | **SUPPORTED** | `DETERMINISTIC_PROOF` | `artifacts/repro_build/repro_build_report.json` (`9ce1096dc2e81d96`) | `all_bit_identical=True` across two isolated `CARGO_TARGET_DIR`s with `--remap-path-prefix`. |

## Measured Regressions & Engineering Trade-Offs

- **WAL Checkpoint Trade-Off:** Keeping `InlineTruncate` as default avoids the 5/10 raw single-file copy corruption observed under `Background` + `SIGKILL`, at the cost of `27.74 ms` p99 commit latency vs `2.48 ms` in `Background` mode. Operators requiring high write throughput should select `CheckpointPolicy::Background` and use `POST /api/v1/admin/backup` (`VACUUM INTO`) exclusively.
- **Hybrid PQ Capacity Trade-Off:** Hex-encoded witnesses inflate PQ transactions by `2.00×`, limiting 2 MB blocks to `183` PQ txs (`3.05 TPS`), and multi-block `NetMessage::Blocks` IBD responses of full PQ blocks can exceed `MAX_FRAME_BYTES` (4 MiB) without byte-bounded batching.
- **Loopback vs. WAN P2P Ban Scope:** On loopback testnets, peers are keyed by `ip:port` so multi-node tests work on `127.0.0.1`; on non-loopback networks, bans key by IP, which still does not stop a distributed multi-IP botnet.

## Scope Boundary for `NOT YET TESTABLE` (`EXTERNAL_NON_PROVEN`) Claims

The following claims remain **strictly outside software verification** and MUST NOT be marked `SUPPORTED` or `PASS`:
- **`EV-08` (3nm ASIC Resistance):** Physical silicon area/power/cost advantage of `mrd-hybrid` cannot be established without RTL synthesis, place-and-route, and foundry fabrication economics.
- **`EV-10` (Public Mainnet & Legal/Regulatory Readiness):** Requires independent third-party cryptographic audit, macroeconomic peer review, and jurisdictional legal/regulatory assessment. `PUBLIC_MAINNET_LAUNCH_BLOCKED` remains `true`.

## Exact Reproduction Commands

```bash
cargo test --workspace --release
./target/release/meridian-audit vectors --out artifacts/differential/postfix_rust_vectors.json
python3 scripts/oracle/diff_vectors.py artifacts/differential/postfix_rust_vectors.json artifacts/differential/postfix_run.json
./target/release/meridian-audit storm --secs 5
./target/release/meridian-audit wal-bench --commits 1000 --churn 50
./target/release/meridian-audit wal-fault --seeds 10
./target/release/meridian-audit pq-stress
./target/release/meridian-audit monetary-stress --seeds 50
./target/release/meridian-audit pow-repro --nonces 4096
./target/release/meridian-audit guardrails
./target/release/meridian-audit crypto-vectors
python3 scripts/oracle/diff_crypto_and_chain.py crypto artifacts/differential/rust_crypto_vectors.json ./target/release/meridian-audit artifacts/differential/crypto_diff_report.json
./target/release/meridian-audit replay-record --seeds 8
./target/release/meridian-audit replay-verify
python3 scripts/oracle/diff_crypto_and_chain.py replay artifacts/replay artifacts/differential/chain_replay_oracle_report.json
./target/release/meridian-validator --node-bin ./target/release/meridian-node --out-dir experiments/data
python3 scripts/audit_report.py
python3 scripts/verify_audit.py
```
