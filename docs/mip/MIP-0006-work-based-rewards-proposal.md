# MIP-0006: Protocol-Native Work-Based Rewards (Decentralized Risk-Sharing Proposal v2)

> **Status:** FROZEN EXPERIMENTAL SPECIFICATION v2 (Pre-Execution Baseline)  
> **Branch:** `research/mip0006-work-based-rewards` (isolated off `main` `46eb8ab`)  
> **Consensus Impact:** NONE — offline economic & accounting research only. `PUBLIC_MAINNET_LAUNCH_BLOCKED = true`, `public_testnet` untouched, `mip0005_activation_height = u64::MAX`.

## 1. Objective & Scope Boundary

The frozen `MIP-0005` viability milestone (`mip0005-viability-research-v1`, `1b0cd28`) proved that fee smoothing alone leaves `0.01%` micro-miners with `21.0%–24.0%` 30-day insolvency in fee-dominated eras (`17.5%` in Phase 1).

`MIP-0006` evaluates **protocol-native decentralized risk-sharing** via fixed-entitlement sub-target work-shares backed by an explicit protocol settlement buffer.

> **Scope Honesty:** Cash-flow simulation results alone do **not** prove consensus security, Sybil/censorship impossibility, or complete pool independence. They test strictly whether a fixed-entitlement, zero-extra-issuance work-share ledger can push the `0.01%` miner's **upper 95% Clopper-Pearson insolvency bound below `5.0%`** on untouched holdout seeds under realistic delayed payouts and operating costs.

## 2. Revised Protocol Mechanism (Fixed Work-Weighted Entitlement + Bounded Buffer)

### 2.1 Coupled Single Proof-of-Work Process
Shares and full blocks come from the **exact same memoryless `mrd-hybrid` PoW process** with sub-target threshold $T_{\text{share}} = \min(T_{\max}, K \cdot T_{\text{block}})$:
- Every valid PoW event is independently a full block with probability `1 / K` and a non-block work-share with probability `(K - 1) / K`.
- Therefore, the number of non-block work-shares `M` arriving between consecutive full blocks follows the exact **Geometric(`p = 1 / K`)** distribution (mean `K - 1`, variance `K * (K - 1)` — strictly capturing slow-block/fast-block PoW arrival variance rather than independent Poisson counts).
- Given `M` non-block work-shares in a block interval, a miner with hashrate fraction `h` finds `m_nonblock ~ Binomial(M, h)` non-block shares.
- **Winning block counted exactly once:** The full-block winner's block counts as exactly `1` work-share (`total_shares = 1 + M`, `miner_shares = (1 if miner_won_block else 0) + m_nonblock`).

### 2.2 Fixed Work-Weighted Entitlement (Anti-Censorship Accounting)
Unlike `share_budget / N_shares` (which incentivizes proposers to omit rival shares to inflate their own per-share payout), `MIP-0006` fixes each valid share's entitlement strictly from the consensus target `K`:

1. Block reward under `MIP-0005` fee smoothing: $R_B = \text{subsidy}_B + \text{mip0005\_fee\_payout}_B$ (zero extra issuance).
2. Proposer base payout: `proposer_base = floor(R_B * proposer_bps / 10_000)`.
3. Work-share buffer deposit: `share_deposit = R_B - proposer_base` is added to the protocol-native **`work_buffer_arcs`**.
4. **Fixed per-share entitlement:** `fixed_entitlement = floor(share_deposit / K)` (strictly independent of how many shares the proposer includes!).
5. **Bounded settlement & zero-inflation cap:**
   - Up to `MAX_SHARES_PER_BLOCK = 4 * K` valid shares are settled per block.
   - If `work_buffer_arcs >= N_shares * fixed_entitlement`: every included share receives the exact `fixed_entitlement`, and the remainder stays in `work_buffer_arcs`.
   - If `work_buffer_arcs < N_shares * fixed_entitlement` (extreme rapid-share burst): each included share receives `paid_per_share = work_buffer_arcs // N_shares`, and the unpaid shortfall `(fixed_entitlement - paid_per_share)` is explicitly tracked in `unpaid_entitlement_arcs` (bounded settlement window `W_settle = 144` blocks; expires cleanly without minting coins).
   - **Buffer equilibrium drain:** If `work_buffer_arcs` exceeds `32 * share_deposit`, excess above the cap drains into the `MIP-0005` reservoir (preserving zero extra issuance and preventing unbounded buffer lockup).
   - **Why censorship yields zero per-share inflation:** Omitting rival shares leaves `fixed_entitlement` unchanged; unspent `share_deposit` remains in `work_buffer_arcs` rather than going to the censoring proposer.

### 2.3 Cross-Block & Reorg Ledger Conservation (Every Arc Reconciles)
On **every block `b`** and across **rollback/reorg transitions**, the following identity MUST hold with **`residual == 0`**:

$$\sum_{i=1}^{b} (\text{subsidy}_i + \text{fees\_in}_i) = \sum_{i=1}^{b} (\text{proposer\_paid}_i + \text{shares\_paid}_i) + \text{mip0005\_reservoir}_b + \text{work\_buffer}_b$$

## 3. Frozen Dev / Holdout Split & Acceptance Gate

- **Original Controls Preserved:**
  - `mip0005_solo` (on exact original `SplitMix64` `(r_fee, u_win)` stream — verified bit-for-bit against `mip0005-viability-research-v1` on seeds `0..200`).
  - `control_pool_1pct` (daily 1% FPPS pool) and `control_pool_1pct_weekly_7d` (weekly 7-day 1% FPPS pool).
- **Strict Development vs. Untouched Holdout Split:**
  - **Development Set (`trials 0..100`, `100` paired 1-year trials per regime):** Sweep all `9` `(K, proposer_bps)` configurations (`K ∈ {16, 32, 64}` × `proposer_bps ∈ {1000, 2000, 3000}`) to select the single best configuration `(K*, proposer_bps*)`.
  - **Untouched Holdout Set (`trials 100..300`, `200` untouched paired 1-year trials per regime):** Evaluate ONLY the dev-selected `(K*, proposer_bps*)` on `200` untouched seeds across:
    - All `3` regimes (`phase1_normal`, `fee_dominated_normal`, `fee_dominated_blackout`)
    - All `3` opex tiers (`opex_75`, `opex_85`, `opex_92`)
    - Both **normal settlement (`1-day` / `144-block` cadence)** and **delayed payout (`7-day` settlement delay)**
    - Plus a **10% permanent share-loss stress test** and an explicit **6-block reorg reconciliation check**.
- **Mandatory Holdout `PASS` Gate (at `0.01%` hashrate, `opex_85`, `C_0 = 30d`):**
  1. Upper 95% Clopper-Pearson insolvency bound strictly `< 5.0%` (`ci95_hi < 0.05`) across **all 3 regimes** on the **untouched holdout set** (both normal AND `7-day` delayed payouts).
  2. `max_cross_block_residual_arcs == 0` on every block of every trial AND across the 6-block reorg reconciliation check.
  3. Mean and median net annual income strictly exceed `control_pool_1pct` across all 3 regimes on the holdout set.
