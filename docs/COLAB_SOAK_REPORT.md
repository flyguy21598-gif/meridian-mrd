# Meridian (MRD) Independent Google Colab Soak Report

**Environment:** Google Colab (2 vCPU independent host), built from `flyguy21598-gif/meridian-mrd` (`--locked`).
**Safety Lock:** `PUBLIC_MAINNET_LAUNCH_BLOCKED = true` (`soak_guardrails.json`: `24/24` consensus files scanned, `all_guardrails_passed = true`).

## Summary of Measured Soak Results (`artifacts/colab_soak/`)

| Soak Suite | Scale | Outcome | Key Measured Numbers |
|---|---|---|---|
| **Live 3-Node Testnet Soak** (`soak_testnet_telemetry.json`) | 891.6 s (~15 min), 90 samples | **PASS** | Converged to height **646** (`646` UTXOs on all 3 nodes), max height skew **1 block**, live competing-miner reorgs handled cleanly (`4 / 6 / 7`), **15/15** online `VACUUM INTO` backups succeeded |
| **Extended Fuzz & Property Soak** (`soak_fuzz.json`) | 50,000 iters × 5 targets (250,000 checks) | **PASS** | **0 panics**, `all_fuzz_properties_passed = true` (Bech32m, P2P compact framing, Golay [24,12,8], malformed blocks, MIP-0003 DynastyVault sunset invariants) |
| **Multi-Seed `SIGKILL` WAL Faults** (`soak_wal_fault.json`) | 25 seeds × 2 policies (50 crashes) | **PASS** | `InlineTruncate`: **25/25** WAL, **25/25** raw copy (0 lag), **83/83** `VACUUM INTO`; `Background`: **25/25** WAL, **15/25** raw copy (max lag 90 commits), **571/571** `VACUUM INTO` (100%) |
| **Heavy UTXO Churn WAL Soak** (`soak_wal_bench.json`) | 5,000 commits × 50 del / 51 ins per policy | **PASS** | `InlineTruncate`: `57.9` c/s (`p50=16.67 ms`, `p99=31.08 ms`); `Background(250ms)`: `362.7` c/s (**6.3× faster**, `p50=2.23 ms`, `p99=11.25 ms`, `max=18.48 ms`) |
| **15s Sustained Storm & Orphan Flood** (`soak_storm.json`) | 15 s × 4 live TCP scenarios | **PASS** | **0 DAG builds** on 9M-height spam; `S4` handled `87,639` orphan frames with `4,058` throttles, `410` bans, orphan pool hard-capped at `64/64` |
| **Hybrid PQ (`v2` MIP-0001) Benchmark** (`soak_pq.json`) | 400 txs, 183-tx full PQ block | **PASS** | `v1=10,855 B → v2=5,498 B` (`6.05 TPS`), parallel block verify `83.7 ms` on 2 vCPUs |

![Colab 3-Node Convergence](../artifacts/colab_soak/soak_convergence.png)
