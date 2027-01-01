# MIP-0005: Protocol-Enforced Fee-Smoothing Reservoir ("Miner-as-Bank")

- **Status:** `DRAFT — SPECIFICATION & QUANTITATIVE SIMULATION ONLY (CONSENSUS ACTIVATION ON HOLD)`
- **Control Baseline:** Meridian's existing `HybridBoundedTail` monetary policy (`crates/meridian-monetary/src/lib.rs`) is preserved untouched as the control.
- **Mainnet Guardrail:** `PUBLIC_MAINNET_LAUNCH_BLOCKED = true` remains unaffected. Consensus activation remains **ON HOLD** pending independent review of all invariants, reorg-rollback semantics, and out-of-band fee-bypass boundaries.

---

## 1. Motivation

In a conventional UTXO proof-of-work blockchain, 100% of a block's transaction fees are paid immediately to the single miner who finds that block. As block subsidies decay over decades toward Meridian's bounded tail floor (`0.50–2.00 MRD/block`), transaction fees become the dominant driver of miner revenue volatility:

1. **Fee-Sniping / Reorg Bribes:** A single congestion-spike block carrying 20x–100x normal fees incentivizes miners to fork the tip and re-mine that block rather than extending the honest chain.
2. **Volatile Miner Cash Flow:** During quiet mempool hours or prolonged low-fee troughs, small and solo miners experience sharp revenue drops even while continuously securing the network.

**MIP-0005** replaces lump-sum fee payouts with a deterministic, zero-custody, pure-integer **Protocol Fee-Smoothing Reservoir**: every block pays an immediate settlement share directly to the block miner and routes the remainder into an on-chain accounting reservoir that streams a fixed integer fraction (`floor(pool / D)`) to every subsequent block miner.

---

## 2. Exact Integer Accounting Rules & Kani Formal Verification

Let all amounts be unsigned integers in `arcs` (`1 MRD = 100,000,000 arcs`), using `u128` intermediates with zero floating-point arithmetic.

### Per-Block State Transition
Given previous reservoir balance $B_{h-1} \in \mathbb{Z}_{\ge 0}$, collected block fees $F_h \in \mathbb{Z}_{\ge 0}$, immediate share $s \in [0, 10{,}000]$ bps, and integer divisor $D \ge 1$:

$$I_h = \left\lfloor \frac{F_h \cdot s}{10{,}000} \right\rfloor, \quad D_h = F_h - I_h, \quad P_h = B_{h-1} + D_h, \quad R_h = \left\lfloor \frac{P_h}{D} \right\rfloor, \quad B_h = P_h - R_h$$

$$\text{MinerFeePayout}_h = I_h + R_h$$

### Formal Invariants (Kani-Verified in `artifacts/formal/kani_mip0005_proof.txt` — 9 / 9 Harnesses)
1. **Exact Per-Block Conservation:** $I_h + R_h + B_h = B_{h-1} + F_h$ (zero rounding dust created or destroyed).
2. **Exact Cumulative Conservation:** $\sum_{i=1}^{h} F_i = \sum_{i=1}^{h} I_i + \sum_{i=1}^{h} R_i + B_h$ (residual $= 0$ arcs).
3. **Zero Currency Creation:** $\sum_{i=1}^{h} (I_i + R_i) \le \sum_{i=1}^{h} F_i$ at every height $h$.
4. **Non-Exhaustion / No Underflow:** $R_h \le P_h$ and $B_h \ge 0$ unconditionally for all $D \ge 1$.

**Exact Modular Proof Scope (No Overstatement):**
All three original monolithic `u32` proofs (`40/60 D=144`, `20/80 D=36`, `60/40 D=1440`) are preserved alongside three modular proofs:
- **Lemma 1 (`prove_modular_lemma1_split_block_fee_full_u64`):** Invokes `split_block_fee` over `0..=u64::MAX` **fixed to the `40/60` (`4000` bps) reference split** (not arbitrary `s`).
- **Lemma 2 (`prove_modular_lemma2_reservoir_drip_full_u64`):** Invokes `compute_reservoir_drip` over `0..=u64::MAX` balance and deposit **fixed to the `D=144` reference divisor** (not arbitrary `D`).
- **Lemma 3 (`prove_modular_lemma3_inductive_cumulative_conservation_full_u64`):** Invokes the **actual production `FeeReservoirState::apply_fee_accounting_step` function** over **any valid `u128` prior cumulative state** (`prior_total_in == prior_bal + prior_imm + prior_drip`), proving true mathematical induction (`Ok` preserves `total_fees_in == total_immediate + total_dripped + balance` and zero currency creation; `Err` preserves `st == prior` bit-for-bit via atomic error handling).

---

## 3. Full Continuous 52,560,000-Block (100-Year) Simulation vs. Untouched Control

> [!NOTE]
> The stabilization results below are measured within this synthetic fee-demand model and do **not** constitute proven real-world miner profitability.

Reproducible via:
```bash
cargo run -p meridian-monetary --example mip0005_report --release --locked
python3 scripts/oracle/verify_mip0005_reservoir.py
cargo test -p meridian-monetary --release --locked
cargo kani -p meridian-monetary
```

- **Timeline Coverage:** **100.00% continuous (`52,560,000` consecutive blocks, zero subsampling)** with exact block-by-block rolling 144-block fee-dependent `HybridBoundedTail` subsidies (`consensus_block_subsidy`).
- **Extended Zero-Fee Blackouts:** **1,094,400 zero-fee blackout blocks** injected continuously (annual 7-day = `10,080`-block zero-fee blackouts in every year + two 30-day = `43,200`-block zero-fee blackouts in Years 50 and 85).
- **Reference Configuration (Not a Final Parameter Decision):** `40%` immediate (`4000` bps), `drip_divisor = 144` (see Section 4 for full 16-point parameter sensitivity sweep).

| Metric (Post-Decay Years 31–100: `36,792,000` blocks) | Normal Demand (`1.0x`) Control → Reservoir | Prolonged Low-Fee (`0.1x`) Control → Reservoir |
|---|---|---|
| Total Blocks Simulated | `52,560,000` (100% continuous) | `52,560,000` (100% continuous) |
| Zero-Fee Blackout Blocks | `1,094,400` | `1,094,400` |
| Total Fees Collected (`arcs`) | `5,041,162,751,552,496` | `504,116,252,801,489` |
| **Conservation Residual (`arcs`)** | **`0`** | **`0`** |
| **Total Miner Income CV (`subsidy + fees`)** | **`3.1766 → 1.2859` (`-59.52%`)** | **`0.3353 → 0.1363` (`-59.36%`)** |
| Fee-Only CV | `6.2549 → 2.5413` | `6.2549 → 2.5413` |
| Single-Block Fee-Sniping Ratio | **`0.4171`** (`-58.29%` peak bribe) | **`0.4171`** (`-58.29%` peak bribe) |
| Max Consecutive Shortfall `< 2.00 MRD/blk` | `180 → 144 blocks` | `180 → 144 blocks` |
| Max Consecutive Shortfall `< 1.50 MRD/blk` | `137 → 103 blocks` | **`33 → 0 blocks`** |
| **1% Small-Miner Weekly Cash-Flow CV** | **`0.3246 → 0.1604` (`-50.6%`)** | **`0.1051 → 0.1010` (`-3.9%`)** |
| **1% Small-Miner Worst Single-Week Income** | **`95.41 → 122.57 MRD` (`+28.5%`)** | `129.44 → 132.16 MRD` (`+2.1%`) |
| **1% Solo vs. 40% Pool Revenue/Block Ratio** | **`1.0001`** (hashrate-neutral) | **`1.0001`** (hashrate-neutral) |
| Peak Reservoir Balance (`MRD`) | `562.34 MRD` | `56.23 MRD` |

> [!NOTE]
> **Demand-Dependent Small-Miner Stabilization:** Small-miner (1% hashrate) weekly cash-flow volatility fell **`50.6%`** under normal fee demand (`1.0x`) but only **`3.9%`** under prolonged low-fee demand (`0.1x`). In low-fee regimes, Meridian's untouched `HybridBoundedTail` subsidy already supplies >90% of miner revenue and dominates weekly variance; the reservoir's marginal cash-flow stabilization scales directly with the fee share of total miner income.

### 3.1 Independent Python Differential Replay (`scripts/oracle/verify_mip0005_reservoir.py`)
Attested in `artifacts/verify_manifest.json` and executed on every CI push (`.github/workflows/ci.yml`), an independent pure-Python arbitrary-precision re-implementation (zero shared Rust code) verifies bit-for-bit integer parity against Rust:
- **Block-by-block replay (`10,000 / 10,000` blocks against identical fee inputs, including dust boundaries `0, 1, 143, 144, 10_000, 100 MRD` and a 500-block zero-fee blackout):** exact match on every block's `subsidy`, `immediate`, `drip`, `miner_fee_payout`, `closing_reserve` (`2,593,429,035` arcs), `total_payouts` (`383,937,291,259` arcs), and `residual = 0`.
- **Continuous `1,000,000`-block post-decay segment (including `63,360` zero-fee blackout blocks):** exact match on every aggregate (`total_fees_in_arcs = 102,365,536,365,464`, `total_payouts = 102,357,405,965,277`, `closing_reserve = 8,130,400,187`, `residual = 0`, shortfall durations, CVs `< 1e-9`) **plus** an exact 128-bit FNV-1a sequential per-transition state commitment (`rolling_state_digest_hex`) folded over every single block transition `(h, fee, subsidy, immediate, drip, ending_balance, total_paid)`.

---

## 4. Parameter Sensitivity Sweep (Years 50–60 = `5,256,000` Continuous Blocks, `1.0x`)

Sweeping `immediate_share_bps` $\in \{20\%, 40\%, 60\%, 80\%\}$ and `drip_divisor` $\in \{36, 144, 720, 1440\}$ over 10 continuous post-decay years (including a 30-day zero-fee blackout; Control Total Income CV = `3.1636`, Conservation Residual = `0` for all 16 points):

| Immediate Share | Drip Divisor | Total Income CV | CV Reduction | Fee-Sniping Ratio | 40% Pool Self-Wash Loss | Max Shortfall `<2 MRD` | Peak Reservoir (MRD) |
|---:|---:|---:|---:|---:|---:|---:|---:|
| `20%` | `36` | `0.7398` | `76.61%` | `0.2579` | `48.00%` | `195 blks` | `374.57` |
| `20%` | `144` | `0.6569` | `79.23%` | `0.2201` | `48.00%` | `128 blks` | `560.59` |
| `20%` | `720` | `0.6495` | `79.47%` | `0.2089` | `48.00%` | `144 blks` | `1,264.26` |
| `20%` | `1440` | `0.6501` | `79.45%` | `0.2073` | `48.00%` | `144 blks` | `2,089.74` |
| `40%` | `36` | `1.3282` | `58.02%` | `0.4428` | `36.00%` | `195 blks` | `280.93` |
| `40%` | `144` | `1.2806` | `59.52%` | `0.4143` | `36.00%` | `144 blks` | `420.44` |
| `40%` | `720` | `1.2739` | `59.73%` | `0.4065` | `36.00%` | `144 blks` | `948.20` |
| `40%` | `1440` | `1.2735` | `59.74%` | `0.4053` | `36.00%` | `144 blks` | `1,567.30` |
| `60%` | `36` | `1.9356` | `38.82%` | `0.6278` | `24.00%` | `195 blks` | `187.29` |
| `60%` | `144` | `1.9076` | `39.70%` | `0.6093` | `24.00%` | `144 blks` | `280.29` |
| `60%` | `720` | `1.9028` | `39.85%` | `0.6041` | `24.00%` | `144 blks` | `632.13` |
| `60%` | `1440` | `1.9024` | `39.86%` | `0.6033` | `24.00%` | `144 blks` | `1,044.87` |
| `80%` | `36` | `2.5484` | `19.44%` | `0.8127` | `12.00%` | `197 blks` | `93.64` |
| `80%` | `144` | `2.5354` | `19.86%` | `0.8044` | `12.00%` | `144 blks` | `140.15` |
| `80%` | `720` | `2.5330` | `19.93%` | `0.8020` | `12.00%` | `147 blks` | `316.07` |
| `80%` | `1440` | `2.5327` | `19.94%` | `0.8016` | `12.00%` | `147 blks` | `522.43` |

### Key Takeaways from the Sensitivity Sweep
1. **Diminishing returns beyond `drip_divisor = 144`:** Increasing `D` from `36 → 144` meaningfully cuts shortfall duration (`195 → 144` blocks), whereas `144 → 1440` yields only `+0.22%` additional CV reduction while locking up **3.7x more capital** in the reservoir.
2. **Immediate share (`s`) is a direct security-vs-bypass trade-off:** Lower `s` (`20%`) maximizes smoothing (`79.2%` CV reduction) and anti-sniping (`0.22x`), but creates the highest incentive for out-of-band fee payments (`80%` of on-chain fees shared). Higher `s` (`40%–60%`) trades some smoothing for much weaker out-of-band bypass pressure. Parameter selection should remain an explicit governance/audit decision rather than assumed optimal.

---

## 5. Activation-Gated Consensus Criteria (Currently ON HOLD)

MIP-0005 will **not** be wired into `meridian-core` consensus until:
1. Out-of-band fee-bypass game theory and exact `(s, D)` parameter selection are independently reviewed.
2. Reorg-rollback semantics (`reservoir_balance` persisted per block and restored atomically on `disconnect_block_from_state`) are specified and proven across Rust, Go, and Python differential verifiers.
3. An explicit future activation height (`mip0005_activation_height`) is gated strictly above live testnet heights.
