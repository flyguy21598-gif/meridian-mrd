# MIP-0006 v2 Research Results: Protocol-Native Work-Based Rewards (Untouched Holdout)

- **Frozen Spec (v2):** [`MIP-0006-work-based-rewards-proposal.md`](MIP-0006-work-based-rewards-proposal.md)
  - Full SHA-256: `412f29af678816ced9c1d4b0527ca19cb5df73f8d719ac47d2103b63dd9922cf`
- **Simulator:** [`crates/meridian-audit/examples/mip0006_work_rewards.rs`](../../crates/meridian-audit/examples/mip0006_work_rewards.rs) (coupled single-PoW `Geometric(1/K)` + `Binomial(M, h)`, fixed work-weighted entitlement `floor(share_deposit / K)`, explicit `work_buffer_arcs` + `unpaid_entitlement_arcs` ledger, `315,360,000` holdout blocks, `max_cross_block_residual_arcs = 0`)
- **Aggregated Dataset:** [`experiments/data/mip0006_work_rewards.json`](../../experiments/data/mip0006_work_rewards.json)
- **Raw Holdout Per-Trial CSV (`trials 100..300`, ALL 3 opex tiers × 2 hashrates × 6 arms = 3,600 rows):** [`experiments/data/mip0006_work_rewards_trials.csv`](../../experiments/data/mip0006_work_rewards_trials.csv)
  - Full SHA-256: `b5699b0b2367e813e50aab00c8835f2d80389ccd3424b635645fdb39ae311eb6`
- **Independent Verifier & CI Research Gate:** [`scripts/oracle/verify_mip0006_work_rewards.py`](../../scripts/oracle/verify_mip0006_work_rewards.py) (enforced by [`.github/workflows/mip0006-work-rewards-research.yml`](../../.github/workflows/mip0006-work-rewards-research.yml)): independently replays `3,153,600` holdout blocks (`6` full-year trials × `216` exact `(net, cmin)` pairs), checks `reorg_residual = 0` and `cross_block_residual = 0`, and recomputes all `108/108` holdout arm summaries and Clopper-Pearson 95% CIs directly from the `3,600`-row raw CSV.

## 1. Dev Selection (`trials 0..100`) & Untouched Holdout Verdict (`trials 100..300`)

- **Selected on Dev (`trials 0..100`):** **`k16_p30`** (`K = 16` expected work-shares/block, `proposer_bps = 3000` = `30%` proposer share, `70%` fixed-entitlement work-share buffer) — the lowest-overhead (`K = 16`, max `64` shares/block) and highest-proposer-incentive (`30%`) configuration among those passing `< 5%` upper 95% CI across all 3 regimes on dev.
- **Untouched Holdout Gate Verdict (`trials 100..300`, `0.01%` hashrate, `opex_85`, `C_0 = 30d`):** **PASS (Modeled Cash-Flow & Accounting Gate)**
  - Across **all 3 regimes** (`phase1_normal`, `fee_dominated_normal`, `fee_dominated_blackout`), `mip0006_selected (k16_p30)` achieves **`0/200` insolvencies (`0.0%`, exact 95% Clopper-Pearson CI `[0.00%, 1.83%] < 5.0%`)** under **both** normal daily credit (`MinCap95 = 6.54–7.49 days`) **and** `7-day` delayed settlement (`MinCap95 = 11.90–12.24 days`), compared to `mip0005_solo`'s `20.0%–21.5%` (`[14.69%, 27.85%]`, `MinCap95 = 51.63–60.22 days`).
  - Even at tight **`opex_92`** (8% gross margin), `mip0006_selected` and `mip0006_selected_delayed_7d` both achieve **`0/200` (`[0.00%, 1.83%]`)** across all 3 regimes.
  - **Zero Extra Issuance & Reorg Reconciliation:** `max_cross_block_residual_arcs == 0` across all `315,360,000` holdout blocks, and the explicit 6-block rollback/reorg check (`anchor → Fork A → rollback → Fork B`) reconciles with `reorg_residual_arcs == 0`.

## 2. Untouched Holdout Summary (`trials 100..300`, `0.01%` Hashrate, `opex_85`)

| Regime | Arm | Mean Net (MRD/yr) | Median Net (MRD/yr) | MinCap `p95` (days) | Insolvent (`30d`) | `P(insolvency \| 30d)` (`95%` Clopper-Pearson CI) |
|---|---|---:|---:|---:|---:|---:|
| `phase1_normal` | `mip0005_solo` (control) | `402.70` | `383.24` | `51.63` | `43/200` | `21.5% [16.02%, 27.85%]` |
| `phase1_normal` | `control_pool_1pct` | `361.05` | `361.06` | `0.00` | `0/200` | `0.0% [0.00%, 1.83%]` |
| `phase1_normal` | `control_pool_1pct_weekly_7d` | `361.05` | `361.06` | `6.00` | `0/200` | `0.0% [0.00%, 1.83%]` |
| `phase1_normal` | `mip0006_selected (k16_p30)` | `425.72` | `419.17` | `7.00` | `0/200` | `0.0% [0.00%, 1.83%]` |
| `phase1_normal` | `mip0006_selected_delayed_7d` | `425.72` | `419.17` | `12.03` | `0/200` | `0.0% [0.00%, 1.83%]` |
| `phase1_normal` | `mip0006_selected_censor10pct` (stress) | `252.81` | `242.83` | `10.33` | `0/200` | `0.0% [0.00%, 1.83%]` |
| `fee_dominated_normal` | `mip0005_solo` (control) | `27.76` | `28.04` | `53.31` | `41/200` | `20.5% [15.13%, 26.77%]` |
| `fee_dominated_normal` | `control_pool_1pct` | `24.93` | `24.92` | `0.00` | `0/200` | `0.0% [0.00%, 1.83%]` |
| `fee_dominated_normal` | `control_pool_1pct_weekly_7d` | `24.93` | `24.92` | `6.00` | `0/200` | `0.0% [0.00%, 1.83%]` |
| `fee_dominated_normal` | `mip0006_selected (k16_p30)` | `27.67` | `27.75` | `7.49` | `0/200` | `0.0% [0.00%, 1.83%]` |
| `fee_dominated_normal` | `mip0006_selected_delayed_7d` | `27.67` | `27.75` | `12.24` | `0/200` | `0.0% [0.00%, 1.83%]` |
| `fee_dominated_normal` | `mip0006_selected_censor10pct` (stress) | `20.08` | `20.10` | `11.80` | `0/200` | `0.0% [0.00%, 1.83%]` |
| `fee_dominated_blackout` | `mip0005_solo` (control) | `31.56` | `31.87` | `60.22` | `40/200` | `20.0% [14.69%, 26.22%]` |
| `fee_dominated_blackout` | `control_pool_1pct` | `28.33` | `28.35` | `0.00` | `0/200` | `0.0% [0.00%, 1.83%]` |
| `fee_dominated_blackout` | `control_pool_1pct_weekly_7d` | `28.33` | `28.35` | `6.00` | `0/200` | `0.0% [0.00%, 1.83%]` |
| `fee_dominated_blackout` | `mip0006_selected (k16_p30)` | `31.91` | `31.76` | `6.54` | `0/200` | `0.0% [0.00%, 1.83%]` |
| `fee_dominated_blackout` | `mip0006_selected_delayed_7d` | `31.91` | `31.76` | `11.90` | `0/200` | `0.0% [0.00%, 1.83%]` |
| `fee_dominated_blackout` | `mip0006_selected_censor10pct` (stress) | `24.20` | `24.16` | `8.61` | `0/200` | `0.0% [0.00%, 1.83%]` |

## 3. Preserved Negative Results, Stress Limits & `UNVERIFIED` Boundaries

1. **Worst-Case 10% Permanent Share-Censorship Stress (`mip0006_selected_censor10pct`):** If `10%` of rival proposers permanently drop a small miner's shares without recovery, annual net income falls sharply below `control_pool_1pct` (`252.81` vs. `361.05 MRD` Phase 1; `20.08` vs. `24.93 MRD` normal), and at tight `opex_92` in Phase 1 insolvency rises to `5/200 = 2.5% [0.82%, 5.74%]` (upper bound `> 5%`). This confirms that **cash-flow smoothing alone does not prove censorship resistance**; protocol-level share gossip, multi-block inclusion windows, and honest-proposer inclusion incentives remain mandatory before any consensus design.
2. **Temporary Buffer Shortfalls (`unpaid_entitlement_arcs`):** Because `work_buffer_arcs` starts at `0` at block 1 and experiences Geometric(`1/16`) share bursts, temporary unpaid entitlement shortfalls occur (`max_unpaid = 132,979 MRD` in Phase 1 vs. `~18.0M MRD` annual share budget ≈ `0.74%`). Any consensus design must define exact buffer-seeding or bounded settlement-window behavior.
3. **`UNVERIFIED` Scope:** Cash-flow simulation alone does **not** prove consensus security, Sybil/withholding impossibility, UTXO-set scalability (payout aggregation per address/epoch is required), network propagation latency for work-shares, or MRD/USD exchange-rate risk. Public testnet activation and mainnet launch remain **HOLD / BLOCKED**.
