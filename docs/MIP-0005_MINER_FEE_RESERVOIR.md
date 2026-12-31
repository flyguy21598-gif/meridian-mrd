# MIP-0005: Protocol-Enforced Fee-Smoothing Reservoir ("Miner-as-Bank")

- **Status:** `DRAFT — SPECIFICATION & QUANTITATIVE SIMULATION ONLY (NOT IN CONSENSUS)`
- **Control Baseline:** Meridian's existing `HybridBoundedTail` monetary policy (`crates/meridian-monetary/src/lib.rs`) is preserved untouched as the control.
- **Mainnet Guardrail:** `PUBLIC_MAINNET_LAUNCH_BLOCKED = true` remains unaffected. Consensus activation will **only** be considered if all mathematical, economic, and adversarial gates below remain satisfied under independent review.

---

## 1. Motivation

In a conventional UTXO proof-of-work blockchain, 100% of a block's transaction fees are paid immediately to the single miner who finds that block. As block subsidies decay over decades toward the tail floor (`0.50–2.00 MRD/block` in Meridian), transaction fees become the dominant share of miner revenue. Lump-sum fee payouts create two structural hazards:

1. **Fee-Sniping / Reorg Bribes:** A single congestion-spike block carrying 20x–100x normal fees incentivizes miners to fork the tip and re-mine that block rather than extending the honest chain.
2. **Volatile Miner Cash Flow:** During quiet mempool hours or prolonged low-fee troughs, small and solo miners experience severe revenue cliffs even while continuously securing the network.

**MIP-0005** replaces lump-sum fee payouts with a deterministic, zero-custody, pure-integer **Protocol Fee-Smoothing Reservoir**: every block pays an immediate settlement share directly to the block miner and routes the remainder into an on-chain accounting reservoir that streams a fixed integer fraction (`floor(pool / D)`) to every subsequent block miner. Every miner effectively operates as a self-settled settlement bank receiving steady streaming fee yield without custodians, admin keys, price oracles, or extra currency issuance.

---

## 2. Exact Integer Accounting Rules

Let all amounts be unsigned integers in `arcs` (`1 MRD = 100,000,000 arcs`), using `u128` intermediates with zero floating-point arithmetic.

### Parameters (Simulation Reference)
- `BPS_DENOM = 10_000`
- `immediate_share_bps = 4_000` (`40%` immediate settlement to the block miner; `60%` routed to the reservoir)
- `drip_divisor = 144` (`floor(pool / 144)` ≈ `0.694%` per block; ~100-block / ~1.67-hour half-life at 60s blocks)

### Per-Block State Transition
Given previous reservoir balance $B_{h-1} \in \mathbb{Z}_{\ge 0}$ and collected block fees $F_h \in \mathbb{Z}_{\ge 0}$:

$$I_h = \left\lfloor \frac{F_h \cdot \text{immediate\_share\_bps}}{10{,}000} \right\rfloor$$

$$D_h = F_h - I_h$$

$$P_h = B_{h-1} + D_h$$

$$R_h = \left\lfloor \frac{P_h}{\text{drip\_divisor}} \right\rfloor$$

$$B_h = P_h - R_h$$

$$\text{MinerFeePayout}_h = I_h + R_h$$

### Formal Invariants (Unit-Tested & Kani-Specified in `crates/meridian-monetary/src/reservoir.rs`)
1. **Exact Per-Block Conservation:** $I_h + R_h + B_h = B_{h-1} + F_h$ (zero rounding dust created or destroyed).
2. **Exact Cumulative Conservation:** $\sum_{i=1}^{h} F_i = \sum_{i=1}^{h} I_i + \sum_{i=1}^{h} R_i + B_h$ (residual $= 0$ arcs).
3. **Zero Currency Creation:** $\sum_{i=1}^{h} (I_i + R_i) \le \sum_{i=1}^{h} F_i$ at every height $h$.
4. **Non-Exhaustion / No Underflow:** Because $R_h = \lfloor P_h / \text{drip\_divisor} \rfloor \le P_h$ for all $\text{drip\_divisor} \ge 1$, $B_h = P_h - R_h \ge 0$ always holds. Any sub-divisor dust ($P_h < \text{drip\_divisor}$) remains accounted in $B_h$ without underflow.

---

## 3. Adversarial & Game-Theoretic Analysis

| Threat | Mechanism & Quantitative Result |
|---|---|
| **Fee-Sniping / Tip Reorg** | Peak single-block fee payout drops to **`43.2%`** of the lump-sum control (**`56.8%` reduction** in single-block reorg bribe). |
| **Self-Fee-Washing / Manipulation** | A miner with hashrate fraction $\alpha \in (0,1)$ paying fake fee $F$ to its own block recovers $sF$ immediately and $\alpha(1-s)F$ in expectation from future drips. Net EV is $-F(1-s)(1-\alpha) < 0$ for every $\alpha < 1$ (strictly negative EV across $\alpha \in \{1\%, 10\%, 25\%, 40\%, 49\%\}$). |
| **Dominant Pool Advantage** | Every block receives the same deterministic drip $R_h$ regardless of miner identity. 20,000-block Monte Carlo comparison between a 40% dominant pool and a 10% pool confirms per-block revenue neutrality (`<5%` sampling noise) while cutting solo-miner payout variance by ~59%. |
| **Out-of-Band Fee Bypass** | Retaining a `40%` immediate share plus Meridian's protocol minimum relay/inclusion fee (`100 arcs/byte`) preserves direct inclusion incentives for normal transactions; extreme out-of-band payments remain an economic boundary to monitor before any consensus activation. |

---

## 4. Quantitative Simulation Results vs. Untouched Control

Reproducible via:
```bash
cargo run -p meridian-monetary --example mip0005_report --release --locked
cargo test -p meridian-monetary --release --locked
```

### 4.1 10,000-Block Bursty Stress Regimes (`immediate_share_bps=4000`, `drip_divisor=144`)

| Metric | Normal Demand (`1.0x`) | Prolonged Low-Fee Drought (`0.1x`) |
|---|---|---|
| Total Fees Collected (`arcs`) | `427,951,400,000` | `42,540,170,000` |
| Total Paid by Reservoir (`arcs`) | `425,009,887,328` | `42,357,856,811` |
| Ending Reservoir Balance (`arcs`) | `2,941,512,672` | `182,313,189` |
| **Conservation Residual (`arcs`)** | **`0`** | **`0`** |
| Control Fee CV (std / mean) | `4.4521` | `4.4590` |
| **Reservoir Fee CV (std / mean)** | **`1.8372` (`-58.73%`)** | **`1.8303` (`-58.95%`)** |
| **Fee-Sniping Incentive Ratio** | **`0.4318` (`-56.82%`)** | **`0.4327` (`-56.73%`)** |
| Control Drought-Floor Fee (`arcs`) | `400,000` | `40,000` |
| **Reservoir Drought-Floor Fee (`arcs`)** | **`6,039,880` (`15.1x`)** | **`775,389` (`19.4x`)** |

### 4.2 100-Year Comparison Against Untouched `HybridBoundedTail` Control

Block subsidy is **identical** in both arms; only fee timing changes. Conservation residual is `0` at every year.

| Year | Height | Control Subsidy (MRD) | Normal `1.0x` CV (Ctrl → Resv) | Normal `1.0x` Resv Bal (MRD) | Low-Fee `0.1x` CV (Ctrl → Resv) | Low-Fee `0.1x` Resv Bal (MRD) | Residual |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 525,600 | 46.0000 | `4.552 → 1.931` | 7.1592 | `4.552 → 1.931` | 0.7159 | `0` |
| 10 | 5,256,000 | 10.2551 | `4.448 → 1.851` | 35.6545 | `4.448 → 1.851` | 3.5655 | `0` |
| 25 | 13,140,000 | 1.3886 / 1.9389 | `4.201 → 1.760` | 63.5755 | `4.201 → 1.760` | 6.3576 | `0` |
| 50 | 26,280,000 | 1.2094 / 1.9209 | `4.409 → 1.814` | 37.9280 | `4.409 → 1.814` | 3.7928 | `0` |
| 75 | 39,420,000 | 1.2717 / 1.9272 | `4.564 → 1.906` | 62.1302 | `4.564 → 1.906` | 6.2130 | `0` |
| 100 | 52,560,000 | 1.1803 / 1.9180 | `4.529 → 1.859` | 56.0952 | `4.529 → 1.859` | 5.6095 | `0` |

---

## 5. Activation-Gated Consensus Criteria (Future Phase — Not Yet Enabled)

MIP-0005 will **not** be wired into `meridian-core` consensus until all of the following gates are met:
1. Independent review of the integer accounting rules, reorg-rollback semantics (`reservoir_balance` stored per block header/meta and rolled back atomically on `disconnect_block_from_state`), and out-of-band fee-bypass sensitivity.
2. Three-way differential parity implementation across Rust (`meridian-core`), Go (`verifiers/go`), and Python (`scripts/oracle`) with zero-residual checks across reorgs.
3. Explicit activation height (`mip0005_activation_height`) gated strictly above current testnet heights so existing blocks remain 100% unchanged.
