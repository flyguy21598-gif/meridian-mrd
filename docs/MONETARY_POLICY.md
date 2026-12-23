# Meridian (MRD) — Monetary Policy Specification & Quantitative Analysis

## 1. Currency Parameters
- **Name:** Meridian
- **Ticker:** `MRD`
- **Smallest Subunit:** `arc` ($1\text{ MRD} = 10^8\text{ arcs}$, 8 decimal places)
- **Initial Supply / Premine / Founder Allocation:** **`0 MRD`** (strictly zero premine; Genesis Block 0 creates zero spendable outputs).
- **Target Block Spacing:** `60 seconds` (`1,440` blocks/day; `525,600` blocks/year).
- **Consensus Arithmetic:** Pure integer (`u64`/`u128`), zero floating-point operations, zero external price oracles.

## 2. Quantitative Evaluation: Fixed vs. Adaptive vs. Hybrid Supply
Before selecting Meridian's consensus issuance function, we executed **36 deterministic 100-year simulations** in `meridian-lab` (`experiments/data/simulation_suite.json`) across 3 candidate models, 4 lost-coin decay rates (`0%`, `0.25%`, `0.50%`, `1.00%/yr`), and 3 on-chain fee regimes (`0.1x` low-fee stress, `1.0x` baseline, `3.0x` high-fee).

### Baseline Regime (`0.25%/yr` lost coins, `1.0x` on-chain fee demand)
| Model | Yr 10 Issued / Active | Yr 25 Issued / Active | Yr 50 Issued / Active | Yr 100 Issued / Active | Yr 100 Gross Inflation | Yr 100 Security Budget |
|---|---|---|---|---|---|---|
| **Model A: Fixed Supply** | 133.26M / 131.17M | 161.71M / 154.06M | 164.21M / 147.10M | 164.25M / 129.83M | `0.00%` | `0.75%` |
| **Model B: Adaptive Elastic** | 29.23M / 28.58M | 40.89M / 39.01M | 100.38M / 94.65M | 723.11M / 680.28M | `4.04%` | `4.27%` |
| **Model C: Meridian Hybrid (Selected)** | **133.26M / 131.17M** | **161.71M / 154.06M** | **168.53M / 151.32M** | **181.67M / 145.87M** | **`0.14%`** | **`0.85%`** |

### Low-Fee Stress Regime (`0.25%/yr` lost coins, `0.1x` fee demand — testing long-term miner security)
| Model | Yr 25 Security Budget | Yr 50 Security Budget | Yr 100 Security Budget | Yr 100 Gross Inflation | Yr 100 Active Supply |
|---|---|---|---|---|---|
| **Model A: Fixed Supply** | `0.34%` | **`0.07%` (Collapse)** | **`0.07%` (Collapse)** | `0.00%` | 129.83M MRD |
| **Model C: Meridian Hybrid (Selected)** | **`0.68%`** | **`0.62%`** | **`0.54%` (7.7× stronger)** | **`0.41%`** | 194.50M MRD |

## 3. Selected Consensus Rule: Model C — Hybrid Bounded Deterministic Tail
1. **Phase 1 — Smooth Disinflation (Years 0–24):**
   - Block 1 starts at `50.00000000 MRD` (`5,000,000,000 arcs`).
   - Every `262,800` blocks (~6 months), block subsidy decays smoothly by `92 / 100` (`-8%` per 6 months ≈ `-15.36%/yr`) using exact integer recurrence:
     $$\text{subsidy}_{e+1} = \left\lfloor \frac{\text{subsidy}_e \times 92}{100} \right\rfloor$$
   - Smooth 6-month decay avoids violent 50% halving shocks to global miner economics and difficulty stability.
2. **Phase 2 — Bounded Fee-Modulated Security Tail (Year 24+):**
   - Once Phase 1 falls below the deterministic tail, consensus enforces:
     $$\text{tail}(F_{\text{avg}}) = \begin{cases} 0.50\text{ MRD} & \text{if } F_{\text{avg}} \ge 1.50\text{ MRD} \\ 2.00\text{ MRD} - \left\lfloor \frac{1.50\text{ MRD} \times F_{\text{avg}}}{1.50\text{ MRD}} \right\rfloor & \text{otherwise} \end{cases}$$
   - Where $F_{\text{avg}}$ is the exact integer trailing average of on-chain transaction fees over the consensus fee window (`60` blocks spec / `30` blocks testnet).
   - **Hard Bounds:** Tail issuance can **never** exceed `2.00 MRD/block` and never drops below `0.50 MRD/block`. Even under worst-case zero-fee stress, annual gross inflation stays strictly below `0.5%/yr` after Year 25 and declines asymptotically toward `~0.4%/yr` by Year 100 — closely balancing empirical key-loss decay (`0.25–0.50%/yr`) while preventing fee-only instability (Carlsten et al., 2016).
3. **Transaction Fee Structure:**
   - Minimum relay fee rate: `100 arcs/byte` (`0.000001 MRD/byte` ≈ `0.00028 MRD` for a typical 280-byte Ed25519 payment), dynamically prioritized by fee-rate in `Mempool`.

![Monetary Policy 100-Year Comparison](../experiments/graphs/monetary_100yr_comparison.png)
