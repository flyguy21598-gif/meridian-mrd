# Meridian (MRD) Security Audit, Hardening & Verification Report

**Safety Lock:** `PUBLIC_MAINNET_LAUNCH_BLOCKED = true` (verified at compile time, node startup, block validation, and transaction submission).
**Reproducible Build Check:** `all_bit_identical = True` (`rustc 1.100.0 (0ef1bc386 2026-11-09)`, `Cargo.lock` SHA-256 `a8bbfb7cda8acb87…`).

## 1. Critical Findings Discovered & Fixed During Audit

1. **Consensus `block_work` Saturation Flaw (`crates/meridian-pow/src/target.rs`)**:
   - *Before:* Left-shift was clamped with `.min(63)`, collapsing all targets with ≥8 leading zero bytes to identical work. Caught by the independent Python big-int oracle (`artifacts/differential/prefix_run.json`: **43/49 mismatches**).
   - *Fix:* Replaced with exact 256-bit unsigned restoring division `(!target) / (target + 1) + 1` saturating to `u128::MAX`.
   - *After:* `artifacts/differential/postfix_run.json`: **0/49 mismatches**.
2. **LWMA Target Averaging Bitwise-OR & Carry Bug (`crates/meridian-pow/src/target.rs`)**:
   - *Before:* Per-limb `u128` accumulation used `(rem << 64) | sum` without propagating carries across limbs, producing mathematically wrong targets when mantissas straddled limb boundaries (`exp 0x19`/`0x1a`). Caught by the Python oracle (**2/24 mismatches**).
   - *Fix:* Exact 5-limb (320-bit) addition with carry propagation and MSB-first long division.
   - *After:* **0/24 mismatches** (`TOTAL MISMATCHES = 0`).
3. **Pre-PoW DAG Build DoS & Unbounded Orphan Handling (`crates/meridian-core/src/chain.rs`, `consensus.rs`, `orphans.rs`)**:
   - *Before:* `submit_block_with_time` called `get_or_build_dag(height)` before header validation, allowing a far-future height header to trigger a 4 MiB DAG build; unknown-parent blocks were dropped with unthrottled `GetBlocksFrom` sync storms.
   - *Fix:* Ordered validation (duplicate → context-free `validate_block_precheck` → parent lookup / bounded `OrphanPool` [64 blocks, 8 MB, 16/peer, height ≤ tip+288, FIFO eviction] → `validate_header_context` → 2-epoch LRU DAG cache → `validate_header_pow` → body).
4. **P2P Peer-Framing Ban Bug & AB-BA Lock-Order Deadlock (`crates/meridian-net/src/lib.rs`)**:
   - *Before:* Penalties and bans keyed on attacker-claimed handshake `listen_addr` (allowing peer framing and ban evasion); `stats()` locked `peers`→`scores` while `penalize_peer()` locked `scores`→`peers`, causing an AB-BA deadlock under concurrent storm + telemetry polling.
   - *Fix:* Key scoring/bans on real socket identity (IP for remote peers, `ip:port` on loopback), added per-connection token bucket (200 burst, 50/s refill, +10 penalty), 1s orphan-sync rate limit, and released `scores` lock before acquiring `banned`/`peers` in `penalize_peer()`. Attack #20 updated to verify anti-framing (`claimed_listen_addr_banned=false`).
5. **Permissive Localhost CORS (`crates/meridian-node/src/main.rs`)**:
   - *Before:* `CorsLayer::permissive()` allowed any web origin to POST to localhost RPC endpoints (`/api/v1/mine/once`, `/api/v1/network/isolate`, `/api/v1/peers/connect`).
   - *Fix:* Removed `tower-http` CORS layer and added `same_origin_guard` middleware returning `403 Forbidden` on cross-origin state-changing requests (verified by `EV-11`).
6. **Finality & >50% Hashrate Reorg Risk Disclosure (`crates/meridian-core/src/finality.rs`, `meridian-node`)**:
   - Implemented Nakamoto §11 Poisson catch-up formula (tested against all 7 whitepaper golden values) and exposed `finality_warning` + `reorg_risk` in `/api/v1/info` and `/api/v1/tx/:txid`, explicitly referencing Attack #1.

## 2. Measured Hardening Benchmarks & Trade-Offs

### A. PoW & Block-Storm DoS Hardening (`artifacts/storm/storm_report.json`)
| Rejection Class | Mean (µs) | p99 (µs) | DAG Builds |
|---|---:|---:|---:|
| Pre-check empty block | 7.8 | 25.1 | 0 |
| Pre-check bits out of range | 8.3 | 38.2 | 0 |
| Duplicate block | 10.2 | 66.7 | 0 |
| Unknown-parent orphan | 34.7 | 77.6 | 0 |
| Known parent, far height (9,000,000) | 61.0 | 129.0 | 0 |
| Known parent, wrong LWMA bits | 60.9 | 112.2 | 0 |
| Forged PoW (full path) | 73.1 | 127.0 | 0 |

Live TCP storm (5s per scenario):
- **Single-connection forged PoW (`S1`)**: banned after **2** blocks (`bans=1`, CPU `6.8%` of 1 core).
- **8-connection reconnect forged PoW (`S2`)**: `4958` blocks processed, `2479` bans, CPU `50.7%`, honest `tip_meta` p99 `543 -> 1895 µs`.
- **Single-connection orphan flood (`S3`)**: capped at `16` orphans, `15` sync requests suppressed, banned (`bans=1`).
- **8-connection reconnect orphan flood (`S4`)**: pool hard-capped at `64/64` blocks (`58173` FIFO evictions), `2798` token-bucket throttles, `57942` syncs suppressed, `285` bans, CPU `354.1%` (caveat: loopback assigns distinct `ip:port` identities so reconnects evade IP ban; remote peers are banned by IP).

### B. SQLite WAL Checkpoint Latency & SIGKILL Crash-Backup Trade-Off (`artifacts/wal/wal_bench.json`, `wal_fault.json`)
Workload: 1000 commits × (50 UTXO deletes + 51 inserts) with concurrent reader thread.

| Policy | Commits/s | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) | Inline Ckpt p99 (ms) | Max WAL (KiB) | `VACUUM INTO` (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `InlineTruncate` (default) | 49.1 | 19.98 | 24.03 | 27.74 | 52.22 | 18.30 | 0 | 17.2 |
| `InlinePassive` | 44.6 | 21.80 | 28.79 | 38.35 | 66.90 | 27.33 | 281 | 18.3 |
| `Background(250ms)` | 904.7 | 1.01 | 1.66 | 2.48 | 4.81 | 0.00 | 102690 | 54.6 |
| `None` (autockpt) | 526.8 | 0.96 | 7.09 | 25.15 | 49.87 | 0.00 | 4148 | 19.7 |

**Multi-seed `SIGKILL` fault results (10 seeds/policy):**
- `InlineTruncate`: DB+WAL recovery **10/10**, raw single-file copy **10/10** (max lag **0** commits), `VACUUM INTO` snapshots **17/17**.
- `Background(150ms)`: DB+WAL recovery **10/10**, raw single-file copy **5/10** (max lag **55** commits — unsafe without `-wal`!), `VACUUM INTO` snapshots **138/138 (100%)**.
- **Design Decision & Trade-Off:** Keep `InlineTruncate` as default so raw single-file copies remain crash-consistent (`EV-06`), while exposing `CheckpointPolicy::Background` + `POST /api/v1/admin/backup` (`VACUUM INTO` + atomic rename) for operators who need **18.4×** higher write throughput and **11×** lower p99 latency without raw-file backup hazards.

### C. Hybrid PQ (Ed25519 + ML-DSA-65) Mempool & Sync Bottlenecks (`artifacts/pq/pq_stress.json`)
- **Witness Hex Inflation Bottleneck:** `serialize_witnesses()` encodes ML-DSA-65 pk+sig as ASCII hex (`10735 B` vs `5357 B` raw = **2.00×** overhead). A single Hybrid PQ tx is **10855 B** (**33.4×** larger than Ed25519's `325 B`), capping a 2 MB block at **183 PQ txs** (**3.05 tx/s** at 60s spacing) vs `6141` Ed25519 txs.
- **P2P Frame Limit Bottleneck:** One full PQ block is `2029744 B` (`12.14 ms` loopback vs `1.10 ms` for Ed25519), fitting under `MAX_FRAME_BYTES` (4 MiB) individually, **but multi-block `NetMessage::Blocks(256)` IBD batches of full PQ blocks will exceed 4 MiB** unless byte-bounded (recommended MIP).
- **Verification Batching:** Full 183-tx PQ block validation takes `94.33 ms` sequentially (vs `14.10 ms` Ed25519); 4-thread parallel batching reduces tx verification from `90.08 ms` to `44.60 ms` (**2.02×** speedup).
- **Mempool Eviction & DoS:** Under a 400-tx PQ flood into a 1 MB mempool cap, `insert` + eviction stays fast (`p50=5.0 µs`, `p99=35.1 µs`). Missing-UTXO rejection (`2.94 µs`) precedes ML-DSA-65 verification (`487.17 µs`), giving a **230×** cheap-reject ratio against forged-input spam.

### D. Monetary Tail Sensitivity & Guardrails (`artifacts/monetary/monetary_stress.json`, `artifacts/guardrails/guardrails_report.json`)
- **2000** correlated 100-year AR(1) (`φ=0.7`) stress runs across 40 `(ρ, fee_mult, base_loss)` cells × 50 seeds using live `consensus_block_subsidy`:
  - Tail-bound violations (`[0.50, 2.00]` MRD/block): **0**
  - Bit-identical reproducibility across double run: **True** (CSV SHA-256 `52d302e94c2c5672…`)
  - Worst-case Hybrid min security budget after Y25 (p5): **0.438%** vs FixedSupply Y100 p50 **0.022%**
  - Worst-case Hybrid max inflation after Y25 (p95): **0.634%**
- **Static Guardrails (`guardrails_report.json`):** `23` Rust files scanned across 4 consensus crates — `unsafe=0`, `static mut=0`, `env::var=0`, `PUBLIC_MAINNET_LAUNCH_BLOCKED = true` literal & runtime verified, tail constants single-definition and pinned, zero CLI/RPC mutation paths.

### E. Deterministic Verification, Replay Harness & Reproducible Builds
- **Thread-count PoW Reproducibility (`artifacts/pow/pow_repro.json`):** `4096` nonces across 1/2/3/4 threads bit-identical (`True`, digest `bce3920afd49e687…`).
- **Bidirectional Crypto Oracle (`artifacts/differential/crypto_diff_report.json`):** `all_passed=True` (Rust ↔ Python `cryptography` Ed25519 strict edge cases + `dilithium-py` ML-DSA-65 + Bech32m + Argon2id/ChaCha20Poly1305 keystore).
- **Seeded Replay Archives (`artifacts/replay/replay_verify.json` + `artifacts/differential/chain_replay_oracle_report.json`):** **24/24** byte-identical Rust replays and **24/24** independent Python chain-replay UTXO conservation matches across partition, eclipse, and orphan-flood scenarios.
- **Reproducible Builds (`artifacts/repro_build/repro_build_report.json`):** Two clean `--locked` release builds in separate `CARGO_TARGET_DIR`s with `--remap-path-prefix` produced bit-identical `meridian-node` (`b71e800d81f13257…`) and `meridian-cli` (`1a69eb657c4d6f05…`) binaries (`all_bit_identical=True`).
