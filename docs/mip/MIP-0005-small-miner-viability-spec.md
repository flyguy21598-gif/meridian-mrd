# MIP-0005 Research Milestone 2: Small-Miner Economic Viability vs. Conventional Pools

> **Status:** FROZEN EXPERIMENTAL SPECIFICATION (Pre-Execution Baseline)  
> **Branch:** `research/mip0005-small-miner-viability` (isolated off `main` `46eb8ab`)  
> **Consensus Impact:** NONE — offline economic research only. `PUBLIC_MAINNET_LAUNCH_BLOCKED = true`, `public_testnet` untouched, `mip0005_activation_height = u64::MAX`.

## 1. Objective & Falsification Principle

Previous research (`mip0005-research-v1`, `561b9f8`) verified exact integer accounting conservation (`residual = 0`) and showed that the `MIP-0005` fee-smoothing reservoir (`40%` immediate / `60%` reservoir, `D = 144`) reduces per-block fee volatility in synthetic traces. However, **per-block fee smoothing does not change Poisson block-arrival variance**.

This study tests whether solo mining under `MIP-0005` is actually **economically viable for small miners compared to conventional mining pools** when **minimum starting capital**, **insolvency probability**, and **net annual income** are evaluated jointly. Solo mining is **never** declared superior merely because it avoids pool fees.

## 2. Frozen 2×2 Factorial Design (4 Arms)

To isolate the reservoir's effect from the payout method, all experiments run four paired arms:

| Arm ID | Fee Rules | Payout Method | Pool Fee | What It Isolates |
|---|---|---|---|---|
| `control_pool` | Unmodified (100% immediate) | Conventional FPPS/PPS+ daily pro-rata pool | `100 bps` (1%) and `200 bps` (2%) | Industry baseline |
| `control_solo` | Unmodified (100% immediate) | Solo mining | `0 bps` | Unmodified solo baseline |
| `mip0005_solo` | `MIP-0005` (`40/60`, `D = 144`) | Solo mining | `0 bps` | Candidate "miner-as-bank" arm |
| `mip0005_pool` | `MIP-0005` (`40/60`, `D = 144`) | Conventional FPPS/PPS+ daily pro-rata pool | `100 bps` (1%) and `200 bps` (2%) | Isolates reservoir effect from payout method |

- Comparing `mip0005_pool` vs. `control_pool` isolates the **pure reservoir effect** under pooled payouts.
- Comparing `mip0005_solo` vs. `control_solo` isolates the **pure reservoir effect** under solo payouts.
- Comparing `mip0005_solo` vs. `mip0005_pool` isolates the **pure payout-method effect** (solo vs. pool) holding `MIP-0005` constant.

## 3. Frozen Pairing, Regimes & Input Domain

- **Horizon:** 1 full year = `365` days = `525,600` blocks (`1,440` blocks/day).
- **Monte Carlo Trials:** `N = 200` deterministic paired trials per regime (`SplitMix64`, seeded `20270101 + regime_id * 1_000_000 + trial_id`).
- **Identical Fee Traces:** Within each `(regime, trial)`, one exact `u64` fee trace `fees[0..525_600]` is generated and fed identically to all 4 arms and all 7 hashrate shares.
- **Paired Monotonic Miner-Win Draws:** For each block `b`, one uniform integer `u_b ∈ [0, 1_000_000)` is drawn. A miner with hashrate `h_ppm` wins block `b` iff `u_b < h_ppm`. All 4 arms experience the exact same block wins.
- **Hashrate Grid (`h_ppm`):** `100` (`0.01%`), `500` (`0.05%`), `1_000` (`0.10%`), `5_000` (`0.50%`), `10_000` (`1.00%`), `20_000` (`2.00%`), `50_000` (`5.00%`).
- **Three Regimes:**
  1. `phase1_normal` (Year 1, heights `1..=525_600`, subsidy-dominated ~`50 MRD`/block): `5%` zero-fee, `78%` base (`0.5 MRD`), `15%` busy (`2.5 MRD`), `2%` spike (`15 MRD`).
  2. `fee_dominated_normal` (Year 40, heights `21_024_001..=21_549_600`, tail subsidy + fee-dominated): `10%` zero-fee, `72%` base (`0.2 MRD`), `15%` busy (`2.0 MRD`), `3%` spike (`25 MRD`).
  3. `fee_dominated_blackout` (Year 40, tail subsidy + two 14-day zero-fee demand blackouts on days `60..=73` and `210..=223`): outside blackouts `25%` zero-fee, `57%` base (`0.2 MRD`), `15%` busy (`2.0 MRD`), `3%` spike (`30 MRD`).

## 4. Frozen Absolute Operating-Cost & Cash-Reserve Model

Operating cost is **strictly absolute** (`arcs/day`) and is **never recalculated from an arm's realized income**:

- For each regime, compute the fixed analytical expected network daily revenue `E_net_daily_arcs` (expected block subsidy + expected raw block fee × `1,440` blocks/day).
- For each `(regime, hashrate h_ppm, opex_tier)`:
  - `opex_75`: `abs_daily_opex = floor(0.75 * h_ppm * E_net_daily_arcs / 1_000_000)` arcs/day
  - `opex_85`: `abs_daily_opex = floor(0.85 * h_ppm * E_net_daily_arcs / 1_000_000)` arcs/day *(primary competitive benchmark)*
  - `opex_92`: `abs_daily_opex = floor(0.92 * h_ppm * E_net_daily_arcs / 1_000_000)` arcs/day
- All 4 arms pay the exact same `abs_daily_opex` on every day `d ∈ {1..365}` using exact `i128` integer accounting:
  - `cash_d = cash_{d-1} + payout_d - abs_daily_opex`
  - **Insolvency:** trial `t` is insolvent at starting capital `C_0` iff `min_{1 <= d <= 365} cash_d(t) < 0`.
  - **Exact minimum starting capital per trial:** `C_min(t) = max(0, -min_{1 <= d <= 365} sum_{k=1..d}(payout_k(t) - abs_daily_opex))`.

## 5. Pre-Committed Acceptable Insolvency Threshold & Crossover Interval Rule

- **Acceptable insolvency probability:** `alpha = 0.05` (`P(insolvency) <= 5.0%` over 1 year), with secondary strict reporting at `alpha = 0.01` (`1.0%`).
- **Benchmark working capital:** `C_0 = 30 days` of `abs_daily_opex` (with sensitivity reported at `14d`, `60d`, `90d`).
- **Joint Viability Dominance Criterion:** At tested hashrate `h_i`, `mip0005_solo` beats a pool arm (`control_pool` or `mip0005_pool`) **if and only if**:
  1. `P_insolvency(mip0005_solo, h_i, C_0 = 30d) <= 0.05`, **AND**
  2. `mean_net_annual_income(mip0005_solo, h_i) > mean_net_annual_income(pool_arm, h_i)`, **AND**
  3. `median_net_annual_income(mip0005_solo, h_i) > median_net_annual_income(pool_arm, h_i)`.
- **Crossover Interval Reporting:** Report strictly as an interval `[h_{k-1}, h_k]` between adjacent tested grid points (never an interpolated point threshold), or `"<= 0.01%"` if all grid points pass, or `"> 5.00% (none in tested grid)"` if no grid point passes.

## 6. Independent Verification Requirements

1. The Rust simulator invokes the actual [`FeeReservoirState::apply_block_fees`](file:///home/antigravity/meridian/crates/meridian-monetary/src/reservoir.rs) and [`consensus_block_subsidy`](file:///home/antigravity/meridian/crates/meridian-monetary/src/lib.rs) functions.
2. An independent Python verifier (`scripts/oracle/verify_small_miner_viability.py`) independently re-executes paired trials from the exact same PRNG seed, verifies exact integer conservation (`reservoir_residual == 0`, exact pool fee accounting, exact drawdown `C_min(t)`), and checks all reported metrics and crossover intervals against the committed JSON report.
