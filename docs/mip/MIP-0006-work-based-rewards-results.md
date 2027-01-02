# MIP-0006 v3 Research Results: Protocol-Native Work-Based Rewards (Calibrated Untouched Holdout)

- **Prior Evidence Preserved:** `abc43d0` (tag `mip0006-fixed-cost-v2`) preserved verbatim.
- **Frozen Spec (v3):** [`MIP-0006-work-based-rewards-proposal.md`](MIP-0006-work-based-rewards-proposal.md)
  - Full SHA-256: `fad22de76802f795341d43563dcbe9866a174fa25e791e2894d854438f1349a7`
- **Simulator:** [`crates/meridian-audit/examples/mip0006_work_rewards.rs`](../../crates/meridian-audit/examples/mip0006_work_rewards.rs) (144-block FIFO unpaid settlement/expiry queue, genuine fixed 7-day delay vs. weekly batching with no forced year-end payout, calibrated tail-era opex, fair Hypergeometric share-cap retention, `315,360,000` holdout blocks, `max_cash_residual_arcs = 0`, `max_obligation_residual_arcs = 0`)
- **Aggregated Dataset:** [`experiments/data/mip0006_work_rewards.json`](../../experiments/data/mip0006_work_rewards.json)
- **Raw Holdout Per-Trial CSV (`trials 100..300`, ALL 3 calibrated opex tiers × 2 hashrates × 8 arms = 3,600 rows):** [`experiments/data/mip0006_work_rewards_trials.csv`](../../experiments/data/mip0006_work_rewards_trials.csv)
  - Full SHA-256: `2532dd9e557886659276cfcc4d2ccf48003074d6255d561ff331624e8a4162c5`
- **Independent Verifier & CI Research Gate:** [`scripts/oracle/verify_mip0006_work_rewards.py`](../../scripts/oracle/verify_mip0006_work_rewards.py) (enforced by [`.github/workflows/mip0006-work-rewards-research.yml`](../../.github/workflows/mip0006-work-rewards-research.yml)): verifies all 4 tiny deterministic controls, independently replays `3,153,600` holdout blocks (`288` exact arm pairs), checks `cash_residual = 0`, `obligation_residual = 0`, `reorg_residual = 0`, recomputes all `144/144` Clopper-Pearson 95% CIs from raw CSV, and independently enforces both insolvency (`<= 3/200`, `ci95_hi < 0.05`) and accrual-income gates.

## 1. Tiny Deterministic Controls (Executed Before 315M-Block Run)

1. **144-Block FIFO Settlement & Expiry:** `created = 3,543,750,016` arcs → `settled = 210,000,016` arcs (`miner_settled = 13,125,001`), `expired = 813,750,000` arcs (`miner_expired = 7,109,375`), `cash_residual = 0`, `obligation_residual = 0` (**PASS**).
2. **Genuine Fixed 7-Day Delay vs. Weekly Batching (No Forced Year-End Payout):** Constant `100` arcs/day (`opex = 85`) yields `fixed_delay_7d cmin = 595` (`7.00d`, `in_flight = 700`) vs. `weekly_batch_7d cmin = 510` (`6.00d`, `in_flight = 100`) (**PASS**).
3. **Fair Hypergeometric Share-Cap Retention:** `10,000` draws (`m_nb = 10`, `m_nonblock = 100`, `slots = 63`) yield empirical retention `0.6300` vs. theoretical `0.6300` (**PASS**).
4. **Clopper-Pearson 95% Boundary Enforcement:** `3/200 → 0.0432 < 0.05` (**PASS**) vs. `4/200 → 0.0504 >= 0.05` (**FAIL**) (**PASS**).

## 2. Calibrated Untouched Holdout Summary (`trials 100..300`, `0.01%` Hashrate, `k16_p30`)

### Primary Competitive Tier: Calibrated `opex_85` (True 85.0% Cost Ratio) — **ALL GATES PASS**

| Regime | 144-Blk FIFO Settled | Arm | Accrual Mean Net (MRD/yr) | MinCap `p95` (days) | Insolvent (`30d`) | `P(insolvency \| 30d)` (`95%` CI) |
|---|---:|---|---:|---:|---:|---:|
| `phase1_normal` | `99.34%` | `mip0005_solo` (control) | `402.70` | `51.63` | `43/200` | `21.5% [16.02%, 27.85%]` |
| `phase1_normal` | `99.34%` | `control_pool_1pct` (daily / fix7d) | `361.05` | `0.00 / 7.00` | `0/200` | `0.0% [0.00%, 1.83%]` |
| `phase1_normal` | `99.34%` | `mip0006_selected (k16_p30)` | `383.74` | `6.10` | `0/200` | `0.0% [0.00%, 1.83%]` |
| `phase1_normal` | `99.34%` | `mip0006_selected_fixed_delay_7d` | `383.74` | `13.10` | `0/200` | `0.0% [0.00%, 1.83%]` |
| `phase1_normal` | `99.34%` | `mip0006_selected_weekly_7d` | `383.74` | `11.66` | `0/200` | `0.0% [0.00%, 1.83%]` |
| `fee_dominated_normal` | `98.20%` | `mip0005_solo` (control) | `18.99` | `70.02` | `61/200` | `30.5% [24.20%, 37.39%]` |
| `fee_dominated_normal` | `98.20%` | `control_pool_1pct` (daily / fix7d) | `16.16` | `0.00 / 7.00` | `0/200` | `0.0% [0.00%, 1.83%]` |
| `fee_dominated_normal` | `98.20%` | `mip0006_selected (k16_p30)` | `17.37` | `13.42` | `1/200` | `0.5% [0.01%, 2.75%]` |
| `fee_dominated_normal` | `98.20%` | `mip0006_selected_fixed_delay_7d` | `17.37` | `20.42` | `1/200` | `0.5% [0.01%, 2.75%]` |
| `fee_dominated_normal` | `98.20%` | `mip0006_selected_weekly_7d` | `17.37` | `18.46` | `1/200` | `0.5% [0.01%, 2.75%]` |
| `fee_dominated_blackout` | `97.80%` | `mip0005_solo` (control) | `19.87` | `85.35` | `66/200` | `33.0% [26.53%, 39.98%]` |
| `fee_dominated_blackout` | `97.80%` | `control_pool_1pct` (daily / fix7d) | `16.64` | `0.00 / 7.00` | `0/200` | `0.0% [0.00%, 1.83%]` |
| `fee_dominated_blackout` | `97.80%` | `mip0006_selected (k16_p30)` | `18.97` | `11.22` | `1/200` | `0.5% [0.01%, 2.75%]` |
| `fee_dominated_blackout` | `97.80%` | `mip0006_selected_fixed_delay_7d` | `18.97` | `18.22` | `2/200` | `1.0% [0.12%, 3.57%]` |
| `fee_dominated_blackout` | `97.80%` | `mip0006_selected_weekly_7d` | `18.97` | `16.24` | `1/200` | `0.5% [0.01%, 2.75%]` |

## 3. Preserved Negative Results & Tight-Margin / Adversarial Boundaries

1. **Calibrated `opex_92` (True 8% Gross Margin) — `k16_p30` FAILS the `< 5%` Upper Bound in Tail Regimes:**
   - `fee_dominated_normal` (`opex_92`): `mip0006_selected` `7/200 = 3.5% [1.42%, 7.08%]` (**FAIL**); `fixed_delay_7d` `13/200 = 6.5% [3.51%, 10.86%]` (**FAIL**).
   - `fee_dominated_blackout` (`opex_92`): `mip0006_selected` `3/200 = 1.5% [0.31%, 4.32%]` (pass), `fixed_delay_7d` `12/200 = 6.0% [3.14%, 10.25%]` (**FAIL**).
   - Conventional `1%` pool remains `0/200 [0.00%, 1.83%]` at `opex_92`. At razor-thin `8%` operating margins with `7-day` payout delays, `k16_p30` is insufficient without higher `K` or larger working capital (`> 30d`).
2. **Worst-Case 10% Permanent Share Censorship (`mip0006_selected_censor10pct`):** Drops net income below `control_pool_1pct` across all 3 regimes and fails the `< 5%` upper bound at calibrated `opex_85` in both tail regimes (`7/200 = 3.5% [1.42%, 7.08%]` normal; `4/200 = 2.0% [0.55%, 5.04%]` blackout).
3. **`UNVERIFIED` Scope:** Cash-flow and ledger reconciliation results alone do **not** prove consensus censorship resistance, selfish-mining resistance, UTXO/dust scalability, or full pool independence. Mainnet and public testnet activation remain **HOLD**.
