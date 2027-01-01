# MIP-0005 Research Milestone 2 Results: Small-Miner Viability vs. Conventional Pools

- **Frozen Spec:** [`MIP-0005-small-miner-viability-spec.md`](MIP-0005-small-miner-viability-spec.md)
  - Full SHA-256: `1496df0a9d928b55a51ca76f5a25b0243667d3267eb02511f25959150f8a85d7`
- **Simulator:** [`crates/meridian-audit/examples/small_miner_viability.rs`](../../crates/meridian-audit/examples/small_miner_viability.rs) (`315,360,000` blocks simulated = `3` regimes × `200` paired 1-year trials × `525,600` blocks/year, `max_reservoir_residual_arcs = 0`)
- **Aggregated Dataset:** [`experiments/data/mip0005_small_miner_viability.json`](../../experiments/data/mip0005_small_miner_viability.json)
- **Raw Per-Trial Dataset (ALL 3 opex tiers × ALL 8 arms, 12,600 rows):** [`experiments/data/mip0005_small_miner_viability_trials.csv`](../../experiments/data/mip0005_small_miner_viability_trials.csv)
  - Full SHA-256: `f934527b7207fd4f5b514a71ed9e8d5043d406532a1a17116d4e60fbf142a426`
- **Independent Verifier & CI Research Gate:** [`scripts/oracle/verify_small_miner_viability.py`](../../scripts/oracle/verify_small_miner_viability.py) (enforced by [`.github/workflows/mip0005-viability-research.yml`](../../.github/workflows/mip0005-viability-research.yml)): independently replays `3,153,600` blocks (`6` full-year trials × `0.01%` / `0.05%` / `0.50%` × `3` opex tiers × `8` arms = `432` exact `(net, cmin)` pairs), verifies all `12,600/12,600` raw CSV rows, recomputes all `504/504` arm summaries & Clopper-Pearson 95% CIs, and recomputes all `36/36` claimed crossover intervals directly from the raw CSV (`residual = 0`).

## Executive Verdict (Falsification-First)

1. **`MIP-0005` materially lowers solo-mining capital requirements and insolvency risk in fee-dominated eras, but does NOT make micro-miners (`<= 0.01%` hashrate) solvent without a pool.**
2. **Zero observed insolvencies (`0/200`) does NOT mean zero true probability.** Every insolvency rate is reported with its exact two-sided **95% Clopper-Pearson binomial confidence interval**: `0/200` corresponds to `0.0% [0.00%, 1.83%]`, and `1/200` corresponds to `0.5% [0.01%, 2.75%]` — both strictly below the pre-committed `5.0%` threshold across their entire 95% CI.
3. **4th Arm Isolation (`mip0005_pool` vs. `control_pool`) & Payout-Timing Sensitivity:**
   - Daily end-of-day FPPS pooling (`1,440` blocks/day) yields `MinCap95 = 0.00 days` (`0/200`, `95% CI [0.00%, 1.83%]`) across the entire grid.
   - Weekly 7-day pool settlement (`control_pool_1pct_weekly_7d` / `mip0005_pool_1pct_weekly_7d`, settling on days `6, 13, ..., 363, 364`) increases pool `MinCap95` to `6.00 days` (`0/200`, `95% CI [0.00%, 1.83%]`).
   - Adding `MIP-0005` to a conventional pool changes net annual income by `< 0.05%` (year-end reservoir carryover) with no liquidity advantage. The reservoir's practical value is **specifically for solo / non-pooled miners in fee-dominated regimes**.
4. **Preserved Negative Results (Where `MIP-0005` Loses or Adds Negligible Value):**
   - **Micro-miners (`0.01%` hashrate, ~52 blocks/yr):** Even though `mip0005_solo` cuts `MinCap95` by `38%–48%` in fee-dominated eras (`105.67d → 64.84d` normal, `117.89d → 60.95d` blackout at `opex_85`), `0.01%` solo miners still fail the `<= 5%` insolvency gate at `30d` capital (`42/200 = 21.0% [15.57%, 27.31%]` normal; `48/200 = 24.0% [18.26%, 30.53%]` blackout). At `<= 0.01%`, conventional pools remain necessary.
   - **Early Phase-1 subsidy era (`phase1_normal`, Year 1):** Fees are ~2% of block reward, so `MIP-0005` has negligible impact on solo insolvency (`0.01%` solo: `35/200 = 17.5% [12.50%, 23.49%]` for both `control_solo` and `mip0005_solo`, `MinCap95 = 52.22d` vs. `51.81d`).
   - **Pooled miners:** Gain no meaningful liquidity advantage from `MIP-0005`.

## Payout Timing Model

- **Solo arms (`control_solo`, `mip0005_solo`):** Block rewards are credited on day `d` for blocks mined on day `d` (matching `coinbase_maturity = 10` blocks = `10` minutes within a `1,440`-block day).
- **Primary pool arms (`control_pool_1pct`, `mip0005_pool_1pct`, `*_2pct`):** End-of-day pro-rata settlement every `1,440` blocks.
- **Payout-timing sensitivity pool arms (`control_pool_1pct_weekly_7d`, `mip0005_pool_1pct_weekly_7d`):** Weekly 7-day settlement on days `6, 13, ..., 363` and final day `364`.

## Measured 4-Arm Summary (`opex_85`, Primary Competitive Benchmark, 1% Pool Fee)

| Regime | Hashrate | Arm | Mean Net (MRD/yr) | Median Net (MRD/yr) | MinCap `p95` (days) | Insolvent (`30d`) | `P(insolvency \| 30d)` (`95%` Clopper-Pearson CI) |
|---|---:|---|---:|---:|---:|---:|---:|
| `phase1_normal` | `0.01%` | `control_pool_1pct` | `361.06` | `361.07` | `0.00` | `0/200` | `0.0% [0.00%, 1.83%]` |
| `phase1_normal` | `0.01%` | `control_pool_1pct_weekly_7d` | `361.06` | `361.07` | `6.00` | `0/200` | `0.0% [0.00%, 1.83%]` |
| `phase1_normal` | `0.01%` | `mip0005_pool_1pct` | `361.05` | `361.06` | `0.00` | `0/200` | `0.0% [0.00%, 1.83%]` |
| `phase1_normal` | `0.01%` | `control_solo` | `417.02` | `416.82` | `52.22` | `35/200` | `17.5% [12.50%, 23.49%]` |
| `phase1_normal` | `0.01%` | `mip0005_solo` | `416.87` | `417.24` | `51.81` | `35/200` | `17.5% [12.50%, 23.49%]` |
| `fee_dominated_normal` | `0.01%` | `control_pool_1pct` | `24.92` | `24.91` | `0.00` | `0/200` | `0.0% [0.00%, 1.83%]` |
| `fee_dominated_normal` | `0.01%` | `control_pool_1pct_weekly_7d` | `24.92` | `24.91` | `6.00` | `0/200` | `0.0% [0.00%, 1.83%]` |
| `fee_dominated_normal` | `0.01%` | `mip0005_pool_1pct` | `24.91` | `24.90` | `0.00` | `0/200` | `0.0% [0.00%, 1.83%]` |
| `fee_dominated_normal` | `0.01%` | `control_solo` | `28.12` | `25.73` | `105.67` | `100/200` | `50.0% [42.87%, 57.13%]` |
| `fee_dominated_normal` | `0.01%` | `mip0005_solo` | `26.93` | `27.88` | `64.84` | `42/200` | `21.0% [15.57%, 27.31%]` |
| `fee_dominated_normal` | `0.05%` | `control_pool_1pct` | `124.60` | `124.56` | `0.00` | `0/200` | `0.0% [0.00%, 1.83%]` |
| `fee_dominated_normal` | `0.05%` | `control_pool_1pct_weekly_7d` | `124.60` | `124.56` | `6.00` | `0/200` | `0.0% [0.00%, 1.83%]` |
| `fee_dominated_normal` | `0.05%` | `mip0005_pool_1pct` | `124.55` | `124.50` | `0.00` | `0/200` | `0.0% [0.00%, 1.83%]` |
| `fee_dominated_normal` | `0.05%` | `control_solo` | `127.87` | `125.29` | `39.09` | `19/200` | `9.5% [5.82%, 14.44%]` |
| `fee_dominated_normal` | `0.05%` | `mip0005_solo` | `129.83` | `127.24` | `15.74` | `0/200` | `0.0% [0.00%, 1.83%]` |
| `fee_dominated_blackout` | `0.01%` | `control_pool_1pct` | `28.34` | `28.34` | `0.00` | `0/200` | `0.0% [0.00%, 1.83%]` |
| `fee_dominated_blackout` | `0.01%` | `control_pool_1pct_weekly_7d` | `28.34` | `28.34` | `6.00` | `0/200` | `0.0% [0.00%, 1.83%]` |
| `fee_dominated_blackout` | `0.01%` | `mip0005_pool_1pct` | `28.33` | `28.33` | `0.00` | `0/200` | `0.0% [0.00%, 1.83%]` |
| `fee_dominated_blackout` | `0.01%` | `control_solo` | `29.44` | `23.05` | `117.89` | `111/200` | `55.5% [48.32%, 62.51%]` |
| `fee_dominated_blackout` | `0.01%` | `mip0005_solo` | `29.01` | `27.96` | `60.95` | `48/200` | `24.0% [18.26%, 30.53%]` |
| `fee_dominated_blackout` | `0.05%` | `control_pool_1pct` | `141.69` | `141.72` | `0.00` | `0/200` | `0.0% [0.00%, 1.83%]` |
| `fee_dominated_blackout` | `0.05%` | `control_pool_1pct_weekly_7d` | `141.69` | `141.72` | `6.00` | `0/200` | `0.0% [0.00%, 1.83%]` |
| `fee_dominated_blackout` | `0.05%` | `mip0005_pool_1pct` | `141.63` | `141.65` | `0.00` | `0/200` | `0.0% [0.00%, 1.83%]` |
| `fee_dominated_blackout` | `0.05%` | `control_solo` | `141.56` | `139.49` | `38.07` | `15/200` | `7.5% [4.26%, 12.07%]` |
| `fee_dominated_blackout` | `0.05%` | `mip0005_solo` | `143.09` | `143.83` | `13.41` | `1/200` | `0.5% [0.01%, 2.75%]` |

## Pre-Committed Crossover Intervals (`C_0 = 30d`, `alpha = 5%`)

- **`mip0005_solo` vs. `control_pool` (`1%` & `2%`) and `mip0005_pool` (`1%` & `2%`):** **`[0.01%, 0.05%]`** of network hashrate across all 3 regimes and all 3 opex tiers (`opex_75`, `opex_85`, `opex_92`). At `0.05%` (`opex_85`), `mip0005_solo`'s entire 95% Clopper-Pearson CI (`[0.00%, 1.83%]` normal, `[0.01%, 2.75%]` blackout) lies strictly below `5.0%`.
- **`control_solo` (without `MIP-0005`) in fee-dominated eras:** fails at `0.05%` (`9.5% [5.82%, 14.44%]` normal; `7.5% [4.26%, 12.07%]` blackout), placing its crossover in **`[0.05%, 0.10%]`**.

## Unverified / Out-of-Scope Boundaries

- Real-world MRD/USD exchange-rate volatility, difficulty retargeting during hash-price crashes, pool operator credit/custody risk, and orphan/stale block propagation latency are **not modeled** (`UNVERIFIED`).
- Public testnet activation and mainnet launch remain **HOLD / BLOCKED**.
