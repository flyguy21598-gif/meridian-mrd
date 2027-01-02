# MIP-0006: Protocol-Native Work-Based Rewards (Decentralized Risk-Sharing Proposal v3)

> **Status:** FROZEN EXPERIMENTAL SPECIFICATION v3 (Pre-Execution Baseline)  
> **Prior Evidence Preserved:** `abc43d0` (tag `mip0006-fixed-cost-v2`) preserved verbatim as positive fixed-cost evidence.  
> **Branch:** `research/mip0006-work-based-rewards` (isolated off `main` `46eb8ab`)  
> **Consensus Impact:** NONE — offline economic & accounting research only. `PUBLIC_MAINNET_LAUNCH_BLOCKED = true`, `public_testnet` untouched, `mip0005_activation_height = u64::MAX`.

## 1. Objective & Scope Boundary

`MIP-0006 v3` resolves four methodological defects identified in v2 (`abc43d0`):
1. **Real 144-block FIFO Unpaid Settlement Window:** Shortfalls are queued per block (`created_block`), settled in FIFO order from future `work_buffer_arcs` surplus within `W_settle = 144` blocks, and explicitly **expired** when `block - created_block >= 144` without ever minting coins. Both cash conservation (`cash_residual == 0`) and obligation conservation (`created == settled + expired + active_queue`, `obligation_residual == 0`) are enforced on every block and across reorgs.
2. **Genuine Fixed 7-Day Delay vs. Weekly Batching (No Forced Year-End Payout):**
   - `mip0006_selected_fixed_delay_7d`: earnings from day `d` are credited strictly on day `d + 7` (`days 0..6` receive `0`; `days 358..364` remain in flight at year-end with **no** forced year-end payout).
   - `mip0006_selected_weekly_7d`: weekly batch settlement on days `6, 13, ..., 363` (`52` weeks; day `364` remains in flight with **no** forced year-end payout).
3. **Calibrated Realized-Baseline Absolute Operating Costs:**
   - Due to the `0.50 MRD` bounded tail subsidy floor during fee spikes (Jensen's inequality), realized unmodified-control daily network revenue in the tail eras exceeds `2.00 MRD/block × 1440`.
   - Frozen absolute baseline daily revenues (identical across ALL arms, never recalculated per arm):
     - `phase1_normal`: `7,065,360,000,000` arcs/day (`49.065 MRD/block`)
     - `fee_dominated_normal`: `316,261,685,762` arcs/day (`~2.1963 MRD/block`)
     - `fee_dominated_blackout`: `325,674,096,804` arcs/day (`~2.2616 MRD/block`)
   - `opex_75`, `opex_85`, and `opex_92` now represent true `75%`, `85%`, and `92%` operating cost ratios across all 3 regimes.
4. **Fair Hypergeometric Share-Cap Retention & Independent Gate Enforcement:**
   - When `1 + M_nonblock > MAX_SHARES_PER_BLOCK = 4 * K`, the winning full block occupies `1` slot and the remaining `4 * K - 1` slots are sampled **fairly without replacement (Hypergeometric)** from the `M_nonblock` non-block shares.
   - The independent Python verifier enforces both the insolvency upper-bound gate (`cp95(k, 200)[1] < 0.05`, where `3/200` → `0.0432` PASSES and `4/200` → `0.0504` FAILS) and the net-income gate against `control_pool_1pct`.

> **Scope Honesty:** Cash-flow simulation results alone do **not** prove consensus security, Sybil/censorship impossibility, or complete pool independence.

## 2. Protocol Accounting Rules (Exact Integer Arithmetic)

- **Coupled Single-PoW Arrivals:** `M_nonblock ~ Geometric(p = 1/K)`, `m_nb ~ Binomial(M_nonblock, h)`, fair Hypergeometric cap at `MAX_SHARES_PER_BLOCK = 4 * K`, winning full block counted as `1` share exactly once.
- **Fixed Work-Weighted Entitlement:** `proposer_base = floor(R_B * proposer_bps / 10_000)`, `share_deposit = R_B - proposer_base`, `fixed_entitlement = floor(share_deposit / K)` (independent of `N_shares`).
- **144-Block FIFO Settlement Queue:**
  1. Expire front entries with `height - entry.created_block >= 144` (`cum_unpaid_expired += entry.remaining_total`).
  2. Deposit `share_deposit` into `work_buffer_arcs`.
  3. Pay current block's `N_shares`: `per_share = min(fixed_entitlement, work_buffer_arcs // N_shares)`. Push any unpaid shortfall `(desired - paid)` onto FIFO queue with `created_block = height`.
  4. Use remaining `work_buffer_arcs` to settle oldest unexpired FIFO queue entries (pro-rata integer credit to `miner` for their queued share).
  5. Excess `work_buffer_arcs` above `32 * share_deposit` drains into `MIP-0005` reservoir.
- **Dual Conservation Invariants (Every Block & Across Reorgs):**
  - `cum_subsidy + cum_fees_in == cum_proposer_paid + cum_shares_paid + resv.balance + work_buffer` (`cash_residual == 0`)
  - `cum_unpaid_created == cum_unpaid_settled + cum_unpaid_expired + active_queue_remaining` (`obligation_residual == 0`)

## 3. Frozen Dev / Holdout Split & Mandatory Holdout Gate

- **Dev (`trials 0..100`):** Select single `(K*, proposer_bps*)` from `K ∈ {16, 32, 64}` × `proposer_bps ∈ {1000, 2000, 3000}` on calibrated `opex_85`.
- **Untouched Holdout (`trials 100..300`, `200` untouched seeds/regime):** Evaluate `(K*, proposer_bps*)` across all 3 regimes, all 3 calibrated opex tiers, normal daily credit, genuine fixed 7-day delay, weekly 7-day batching (no forced year-end payout), and 10% permanent share-censorship stress.
- **Mandatory Holdout `PASS` Gate (`0.01%` hashrate, calibrated `opex_85`, `C_0 = 30d`):**
  1. `p_insolvency_30d_ci95[1] < 0.05` (`<= 3/200` insolvencies) across all 3 regimes for BOTH `mip0006_selected` AND `mip0006_selected_fixed_delay_7d`.
  2. `max_cash_residual == 0`, `max_obligation_residual == 0`, and `reorg_residual == 0`.
  3. Realized + in-flight net annual income (`mean` and `median`) strictly exceeds `control_pool_1pct` across all 3 regimes.
