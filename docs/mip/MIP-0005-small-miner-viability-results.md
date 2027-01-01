# MIP-0005 Research Milestone 2 Results: Small-Miner Viability vs. Conventional Pools

- **Frozen Spec:** [`MIP-0005-small-miner-viability-spec.md`](MIP-0005-small-miner-viability-spec.md) (`spec_sha256 = 1496df0a9d928b55...`)
- **Simulator:** [`crates/meridian-audit/examples/small_miner_viability.rs`](../../crates/meridian-audit/examples/small_miner_viability.rs) (`315,360,000` blocks simulated = `3` regimes × `200` paired 1-year trials × `525,600` blocks/year, `max_reservoir_residual_arcs = 0`)
- **Raw Dataset:** [`experiments/data/mip0005_small_miner_viability.json`](../../experiments/data/mip0005_small_miner_viability.json)
- **Independent Verifier:** [`scripts/oracle/verify_small_miner_viability.py`](../../scripts/oracle/verify_small_miner_viability.py) (`1,576,800` blocks independently replayed bit-for-bit, `36/36` crossover interval checks passed, `residual = 0`)

## Executive Verdict (Falsification-First)

1. **`MIP-0005` materially lowers solo-mining capital requirements and insolvency risk in fee-dominated eras, but does NOT make micro-miners (`<= 0.01%` hashrate) solvent without a pool.**
2. **Isolating the 4th arm (`mip0005_pool` vs. `control_pool`):** Daily FPPS pooling already eliminates working-capital drawdown (`MinCap95 = 0.00 days`, `P_insolvency = 0.0%` across the entire grid). Adding `MIP-0005` to a conventional pool changes net annual income by `< 0.05%` (year-end reservoir carryover) with no liquidity advantage. The reservoir's practical value is **specifically for solo / non-pooled miners** in fee-dominated regimes.
3. **Phase-1 subsidy era (`phase1_normal`):** Because transaction fees are ~2% of block rewards in Year 1, `MIP-0005` has negligible impact on solo insolvency (`0.01%` solo: `MinCap95 = 51.81d` vs. `52.22d`, `P_insolvency(30d) = 17.5%` for both).
4. **Fee-dominated eras (`fee_dominated_normal`, `fee_dominated_blackout`):**
   - At **`0.05%` hashrate** (~263 blocks/year), `control_solo` **fails** the pre-committed `<= 5%` insolvency gate at `30d` working capital (`9.5%`–`18.0%` insolvency), whereas `mip0005_solo` **passes** (`0.0%`–`1.0%` insolvency) and cuts required `p95` starting capital by **`57.5%` to `66.4%`** (e.g., `55.65d → 18.71d` in `fee_dominated_blackout` at `opex_92`).
   - At **`0.01%` hashrate** (~52 blocks/year), `mip0005_solo` cuts `p95` starting capital by `38%–48%` (`105.67d → 64.84d` normal, `131.58d → 73.67d` blackout/`opex_92`), **yet still fails the `<= 5%` insolvency gate at `30d` capital (`21.0%`–`30.5%` insolvency)** due to irreducible Poisson block-arrival droughts.

## Measured 4-Arm Summary (`opex_85`, Primary Competitive Benchmark, 1% Pool Fee)

| Regime | Hashrate | Arm | Mean Net (MRD/yr) | Median Net (MRD/yr) | MinCap `p95` (days) | `P(insolvency \| 30d)` | `P(insolvency \| 90d)` |
|---|---:|---|---:|---:|---:|---:|---:|
| `phase1_normal` | `0.01%` | `control_pool_1pct` | `361.06` | `361.07` | `0.00` | `0.000` | `0.000` |
| `phase1_normal` | `0.01%` | `mip0005_pool_1pct` | `361.05` | `361.06` | `0.00` | `0.000` | `0.000` |
| `phase1_normal` | `0.01%` | `control_solo` | `417.02` | `416.82` | `52.22` | `0.175` | `0.000` |
| `phase1_normal` | `0.01%` | `mip0005_solo` | `416.87` | `417.24` | `51.81` | `0.175` | `0.000` |
| `fee_dominated_normal` | `0.01%` | `control_pool_1pct` | `24.92` | `24.91` | `0.00` | `0.000` | `0.000` |
| `fee_dominated_normal` | `0.01%` | `mip0005_pool_1pct` | `24.91` | `24.90` | `0.00` | `0.000` | `0.000` |
| `fee_dominated_normal` | `0.01%` | `control_solo` | `28.12` | `25.73` | `105.67` | `0.500` | `0.085` |
| `fee_dominated_normal` | `0.01%` | `mip0005_solo` | `26.93` | `27.88` | `64.84` | `0.210` | `0.000` |
| `fee_dominated_normal` | `0.05%` | `control_pool_1pct` | `124.60` | `124.56` | `0.00` | `0.000` | `0.000` |
| `fee_dominated_normal` | `0.05%` | `mip0005_pool_1pct` | `124.55` | `124.50` | `0.00` | `0.000` | `0.000` |
| `fee_dominated_normal` | `0.05%` | `control_solo` | `127.87` | `125.29` | `39.09` | `0.095` | `0.000` |
| `fee_dominated_normal` | `0.05%` | `mip0005_solo` | `129.83` | `127.24` | `15.74` | `0.000` | `0.000` |
| `fee_dominated_blackout` | `0.01%` | `control_pool_1pct` | `28.34` | `28.34` | `0.00` | `0.000` | `0.000` |
| `fee_dominated_blackout` | `0.01%` | `mip0005_pool_1pct` | `28.33` | `28.33` | `0.00` | `0.000` | `0.000` |
| `fee_dominated_blackout` | `0.01%` | `control_solo` | `29.44` | `23.05` | `117.89` | `0.555` | `0.120` |
| `fee_dominated_blackout` | `0.01%` | `mip0005_solo` | `29.01` | `27.96` | `60.95` | `0.240` | `0.015` |
| `fee_dominated_blackout` | `0.05%` | `control_pool_1pct` | `141.69` | `141.72` | `0.00` | `0.000` | `0.000` |
| `fee_dominated_blackout` | `0.05%` | `mip0005_pool_1pct` | `141.63` | `141.65` | `0.00` | `0.000` | `0.000` |
| `fee_dominated_blackout` | `0.05%` | `control_solo` | `141.56` | `139.49` | `38.07` | `0.075` | `0.000` |
| `fee_dominated_blackout` | `0.05%` | `mip0005_solo` | `143.09` | `143.83` | `13.41` | `0.005` | `0.000` |

## Pre-Committed Crossover Intervals (`C_0 = 30d`, `alpha = 5%`)

- **`mip0005_solo` vs. `control_pool` (`1%` & `2%`) and `mip0005_pool` (`1%` & `2%`):** **`[0.01%, 0.05%]`** of network hashrate across all 3 regimes and all 3 opex tiers (`opex_75`, `opex_85`, `opex_92`).
- **`control_solo` (without `MIP-0005`) in fee-dominated eras:** fails at `0.05%` (`P_insolvency = 7.5%`–`18.0%`), placing its crossover in **`[0.05%, 0.10%]`**.

## Unverified / Out-of-Scope Boundaries

- Real-world MRD/USD exchange-rate volatility, difficulty retargeting during hash-price crashes, pool operator credit/custody risk, and orphan/stale block propagation latency are **not modeled** (`UNVERIFIED`).
- Public testnet activation and mainnet launch remain **HOLD / BLOCKED**.
