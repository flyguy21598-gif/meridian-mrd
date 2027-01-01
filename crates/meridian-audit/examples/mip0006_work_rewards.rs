//! MIP-0006 v2 Research Simulator: Protocol-Native Work-Based Rewards.
//!
//! Strictly implements `docs/mip/MIP-0006-work-based-rewards-proposal.md`:
//!   1. Coupled single PoW process: non-block shares M ~ Geometric(p = 1/K), miner non-block
//!      shares ~ Binomial(M, h), winning block counted as 1 share exactly once, original
//!      control draws (r_fee, u_win) preserved untouched.
//!   2. Fixed work-weighted entitlement (`floor(share_deposit / K)`) funded from an explicit
//!      `work_buffer_arcs` ledger (independent of proposer-included share count N_shares),
//!      with explicit `unpaid_entitlement_arcs` tracking and reservoir overflow drain.
//!   3. Cross-block & 6-block reorg ledger reconciliation (`residual == 0` on every block).
//!   4. Strict Dev (trials 0..100, 9-config selection) vs. Untouched Holdout (trials 100..300,
//!      200 untouched seeds) evaluation, including 7-day delayed payout timing and 10%
//!      permanent share-loss stress testing.

use std::path::Path;

use meridian_monetary::reservoir::{FeeReservoirState, ReservoirConfig};
use meridian_monetary::{consensus_block_subsidy, ARCS_PER_MRD, BLOCKS_PER_DAY};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const DAYS_PER_YEAR: usize = 365;
const DEV_TRIALS: usize = 100; // trials 0..100 (config selection ONLY)
const HOLDOUT_START: usize = 100;
const HOLDOUT_TRIALS: usize = 200; // trials 100..300 (untouched holdout evaluation)
const FEE_WINDOW: usize = 30;
const SEED_BASE: u64 = 2027_0101;
const SHARE_SEED_XOR: u64 = 0x4D49_5036_0000_0002;
const CDF_SCALE: u64 = 1_000_000_000_000; // 10^12 integer CDF scale

const TARGET_HASHRATES_PPM: [u64; 2] = [100, 500]; // 0.01% (primary target), 0.05% (regression check)
const OPEX_TIERS_BPS: [(&str, u64); 3] = [("opex_75", 7500), ("opex_85", 8500), ("opex_92", 9200)];
const WORKING_CAP_DAYS: [u64; 4] = [14, 30, 60, 90];

const K_VALUES: [u64; 3] = [16, 32, 64];
const PROPOSER_BPS_VALUES: [u64; 3] = [1000, 2000, 3000];

#[inline]
fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb1331_11eb);
    z ^ (z >> 31)
}

/// Exact integer-scaled Geometric(p = 1/K) CDF for non-block shares M = 0..=max_m.
fn build_geometric_cdf(k_val: u64, max_m: usize) -> Vec<u64> {
    let p = 1.0 / (k_val as f64);
    let q = 1.0 - p;
    let mut cdf = Vec::with_capacity(max_m + 1);
    let mut cum = 0.0f64;
    let mut term = p;
    for m in 0..=max_m {
        if m > 0 {
            term *= q;
        }
        cum += term;
        cdf.push(((cum * (CDF_SCALE as f64)).round() as u64).min(CDF_SCALE));
    }
    if let Some(last) = cdf.last_mut() {
        *last = CDF_SCALE;
    }
    cdf
}

/// Exact integer-scaled Binomial(M, h) CDF table for k = 0..=max_k (small h => k <= 8 covers 1-1e-12).
fn build_binomial_cdfs(max_m: usize, h_frac: f64) -> Vec<[u64; 9]> {
    let mut out = Vec::with_capacity(max_m + 1);
    for m in 0..=max_m {
        let mut row = [CDF_SCALE; 9];
        let mut cum = 0.0f64;
        let mut p = (1.0 - h_frac).powi(m as i32);
        for k in 0..=8usize {
            if k > m {
                row[k] = CDF_SCALE;
                continue;
            }
            if k > 0 {
                p *= ((m - k + 1) as f64 / (k as f64)) * (h_frac / (1.0 - h_frac));
            }
            cum += p;
            row[k] = ((cum * (CDF_SCALE as f64)).round() as u64).min(CDF_SCALE);
        }
        row[8] = CDF_SCALE;
        out.push(row);
    }
    out
}

#[inline]
fn sample_cdf(cdf: &[u64], u: u64) -> usize {
    match cdf.binary_search(&u) {
        Ok(idx) => idx,
        Err(idx) => idx.min(cdf.len() - 1),
    }
}

#[derive(Clone, Copy)]
struct RegimeSpec {
    id: u64,
    name: &'static str,
    start_height: u64,
    expected_net_daily_arcs: u128,
}

fn regime_specs() -> [RegimeSpec; 3] {
    [
        RegimeSpec {
            id: 1,
            name: "phase1_normal",
            start_height: 1,
            expected_net_daily_arcs: 4_906_500_000u128 * (BLOCKS_PER_DAY as u128),
        },
        RegimeSpec {
            id: 2,
            name: "fee_dominated_normal",
            start_height: 21_024_001,
            expected_net_daily_arcs: 200_000_000u128 * (BLOCKS_PER_DAY as u128),
        },
        RegimeSpec {
            id: 3,
            name: "fee_dominated_blackout",
            start_height: 21_024_001,
            expected_net_daily_arcs: 200_000_000u128 * (BLOCKS_PER_DAY as u128),
        },
    ]
}

#[inline]
fn draw_block_fee(regime_id: u64, day: usize, r_fee: u64) -> u64 {
    match regime_id {
        1 => {
            if r_fee < 500 {
                0
            } else if r_fee < 8_300 {
                ARCS_PER_MRD / 2
            } else if r_fee < 9_800 {
                (5 * ARCS_PER_MRD) / 2
            } else {
                15 * ARCS_PER_MRD
            }
        }
        2 => {
            if r_fee < 1_000 {
                0
            } else if r_fee < 8_200 {
                ARCS_PER_MRD / 5
            } else if r_fee < 9_700 {
                2 * ARCS_PER_MRD
            } else {
                25 * ARCS_PER_MRD
            }
        }
        3 => {
            if (60..=73).contains(&day) || (210..=223).contains(&day) {
                return 0;
            }
            if r_fee < 2_500 {
                0
            } else if r_fee < 8_200 {
                ARCS_PER_MRD / 5
            } else if r_fee < 9_700 {
                2 * ARCS_PER_MRD
            } else {
                30 * ARCS_PER_MRD
            }
        }
        _ => unreachable!(),
    }
}

fn log_factorial(n: usize) -> f64 {
    let mut s = 0.0f64;
    for i in 2..=n {
        s += (i as f64).ln();
    }
    s
}

fn binom_pmf(k: usize, n: usize, p: f64) -> f64 {
    if p <= 0.0 {
        return if k == 0 { 1.0 } else { 0.0 };
    }
    if p >= 1.0 {
        return if k == n { 1.0 } else { 0.0 };
    }
    let log_c = log_factorial(n) - log_factorial(k) - log_factorial(n - k);
    (log_c + (k as f64) * p.ln() + ((n - k) as f64) * (1.0 - p).ln()).exp()
}

fn clopper_pearson_95(k: usize, n: usize) -> (f64, f64) {
    let alpha_half = 0.025f64;
    let lo = if k == 0 {
        0.0
    } else {
        let mut a = 0.0f64;
        let mut b = (k as f64) / (n as f64);
        for _ in 0..64 {
            let mid = 0.5 * (a + b);
            let mut tail = 0.0f64;
            for j in k..=n {
                tail += binom_pmf(j, n, mid);
            }
            if tail < alpha_half {
                a = mid;
            } else {
                b = mid;
            }
        }
        0.5 * (a + b)
    };
    let hi = if k == n {
        1.0
    } else {
        let mut a = (k as f64) / (n as f64);
        let mut b = 1.0f64;
        for _ in 0..64 {
            let mid = 0.5 * (a + b);
            let mut tail = 0.0f64;
            for j in 0..=k {
                tail += binom_pmf(j, n, mid);
            }
            if tail > alpha_half {
                a = mid;
            } else {
                b = mid;
            }
        }
        0.5 * (a + b)
    };
    ((lo * 10_000.0).round() / 10_000.0, (hi * 10_000.0).round() / 10_000.0)
}

/// Explicit cross-block MIP-0006 + MIP-0005 protocol accounting ledger.
#[derive(Clone, Copy, Default)]
struct WorkShareLedger {
    resv: FeeReservoirState,
    work_buffer_arcs: u128,
    unpaid_entitlement_arcs: u128,
    cum_subsidy_arcs: u128,
    cum_fees_in_arcs: u128,
    cum_proposer_paid_arcs: u128,
    cum_shares_paid_arcs: u128,
}

impl WorkShareLedger {
    /// Apply one block with fixed work-weighted entitlement `floor(share_deposit / K)`.
    /// Returns `(miner_payout_arcs, cross_block_residual_arcs)`.
    #[inline]
    fn apply_block(
        &mut self,
        subsidy: u128,
        fee: u64,
        resv_cfg: &ReservoirConfig,
        k_val: u64,
        proposer_bps: u64,
        miner_won_block: bool,
        miner_shares: u64,
        total_shares: u64,
    ) -> (u128, u128) {
        let step = self.resv.apply_block_fees(fee, resv_cfg).expect("apply_block_fees");
        let block_reward = subsidy + step.total_miner_fee_payout_arcs;

        let proposer_base = (block_reward * (proposer_bps as u128)) / 10_000u128;
        let share_deposit = block_reward - proposer_base;
        self.work_buffer_arcs += share_deposit;

        let n_shares = total_shares.max(1) as u128;
        let m_shares = (miner_shares as u128).min(n_shares);
        let fixed_entitlement = share_deposit / (k_val as u128);
        let desired_total = fixed_entitlement * n_shares;

        let per_share = if self.work_buffer_arcs >= desired_total {
            fixed_entitlement
        } else {
            let paid = self.work_buffer_arcs / n_shares;
            self.unpaid_entitlement_arcs += desired_total - paid * n_shares;
            paid
        };
        let shares_paid = per_share * n_shares;
        self.work_buffer_arcs -= shares_paid;

        // Buffer equilibrium cap: excess above 32x share_deposit drains cleanly into MIP-0005 reservoir
        let buf_cap = 32u128 * share_deposit;
        if self.work_buffer_arcs > buf_cap {
            let excess = self.work_buffer_arcs - buf_cap;
            self.work_buffer_arcs -= excess;
            self.resv.balance_arcs += excess;
        }

        self.cum_subsidy_arcs += subsidy;
        self.cum_fees_in_arcs += fee as u128;
        self.cum_proposer_paid_arcs += proposer_base;
        self.cum_shares_paid_arcs += shares_paid;

        // Cross-block conservation check on EVERY block:
        // cum_subsidy + cum_fees_in == cum_proposer_paid + cum_shares_paid + resv.balance + work_buffer
        let lhs = self.cum_subsidy_arcs + self.cum_fees_in_arcs;
        let rhs = self.cum_proposer_paid_arcs
            + self.cum_shares_paid_arcs
            + self.resv.balance_arcs
            + self.work_buffer_arcs;
        let residual = lhs.abs_diff(rhs);

        let mut miner_pay = m_shares * per_share;
        if miner_won_block {
            miner_pay += proposer_base;
        }
        (miner_pay, residual)
    }
}

#[derive(Default)]
struct ArmStats {
    net_annual_income: Vec<i128>,
    min_capital: Vec<u128>,
    insolvent_counts: [usize; 4],
}

impl ArmStats {
    fn new(cap: usize) -> Self {
        Self {
            net_annual_income: Vec::with_capacity(cap),
            min_capital: Vec::with_capacity(cap),
            insolvent_counts: [0; 4],
        }
    }

    fn record(&mut self, daily_payouts: &[u128; DAYS_PER_YEAR], abs_daily_opex: u128) -> (i128, u128) {
        let opex = abs_daily_opex as i128;
        let mut cum: i128 = 0;
        let mut min_cum: i128 = 0;
        for &p in daily_payouts {
            cum += (p as i128) - opex;
            if cum < min_cum {
                min_cum = cum;
            }
        }
        let c_min = if min_cum < 0 { (-min_cum) as u128 } else { 0 };
        self.net_annual_income.push(cum);
        self.min_capital.push(c_min);
        for (ci, &days) in WORKING_CAP_DAYS.iter().enumerate() {
            if c_min > abs_daily_opex * (days as u128) {
                self.insolvent_counts[ci] += 1;
            }
        }
        (cum, c_min)
    }

    fn summarize(&self, abs_daily_opex: u128) -> Value {
        let n = self.net_annual_income.len();
        let mut sorted_net = self.net_annual_income.clone();
        sorted_net.sort_unstable();
        let mean_net: f64 = sorted_net.iter().map(|&x| x as f64).sum::<f64>() / (n as f64);
        let median_net = sorted_net[n / 2];
        let p10_net = sorted_net[(n * 10) / 100];
        let p90_net = sorted_net[(n * 90) / 100];

        let mut sorted_cap = self.min_capital.clone();
        sorted_cap.sort_unstable();
        let idx_p95 = ((n * 95 + 99) / 100).saturating_sub(1).min(n - 1);
        let idx_p99 = ((n * 99 + 99) / 100).saturating_sub(1).min(n - 1);
        let cap_p95 = sorted_cap[idx_p95];
        let cap_p99 = sorted_cap[idx_p99];
        let opex_f = (abs_daily_opex.max(1)) as f64;
        let (ci30_lo, ci30_hi) = clopper_pearson_95(self.insolvent_counts[1], n);
        let (ci90_lo, ci90_hi) = clopper_pearson_95(self.insolvent_counts[3], n);

        json!({
            "trials": n,
            "mean_net_annual_arcs": mean_net.round() as i64,
            "median_net_annual_arcs": median_net as i64,
            "p10_net_annual_arcs": p10_net as i64,
            "p90_net_annual_arcs": p90_net as i64,
            "min_capital_p95_arcs": cap_p95 as u64,
            "min_capital_p95_days": ((cap_p95 as f64) / opex_f * 100.0).round() / 100.0,
            "min_capital_p99_arcs": cap_p99 as u64,
            "min_capital_p99_days": ((cap_p99 as f64) / opex_f * 100.0).round() / 100.0,
            "insolvent_30d_count": self.insolvent_counts[1],
            "p_insolvency_14d": (self.insolvent_counts[0] as f64) / (n as f64),
            "p_insolvency_30d": (self.insolvent_counts[1] as f64) / (n as f64),
            "p_insolvency_30d_ci95": [ci30_lo, ci30_hi],
            "p_insolvency_60d": (self.insolvent_counts[2] as f64) / (n as f64),
            "p_insolvency_90d": (self.insolvent_counts[3] as f64) / (n as f64),
            "p_insolvency_90d_ci95": [ci90_lo, ci90_hi],
        })
    }
}

/// Explicit 6-block rollback/reorg reconciliation check on `WorkShareLedger`.
fn run_reorg_reconciliation_check(k_val: u64, proposer_bps: u64, resv_cfg: &ReservoirConfig) -> Value {
    let mut ledger = WorkShareLedger::default();
    let sub = 100_000_000u128; // 1 MRD tail subsidy
    // Build 100-block shared prefix
    for b in 0..100u64 {
        let fee = if b % 5 == 0 { 500_000_000 } else { 20_000_000 };
        let (_, res) = ledger.apply_block(sub, fee, resv_cfg, k_val, proposer_bps, b % 10 == 0, 1, k_val);
        assert_eq!(res, 0);
    }
    let anchor = ledger;

    // Fork A: 6 blocks with heavy share bursts (3*K shares/block)
    let mut fork_a = anchor;
    for b in 0..6u64 {
        let (_, res) = fork_a.apply_block(sub, 1_000_000_000, resv_cfg, k_val, proposer_bps, b == 2, 2, 3 * k_val);
        assert_eq!(res, 0);
    }

    // Roll back to anchor and apply Fork B: 8 blocks with low/zero non-block shares (1 share/block) + zero fees
    let mut fork_b = anchor;
    for b in 0..8u64 {
        let fee = if b < 4 { 0 } else { 250_000_000 };
        let (_, res) = fork_b.apply_block(sub, fee, resv_cfg, k_val, proposer_bps, b == 5, 1, 1);
        assert_eq!(res, 0);
    }

    let lhs_b = fork_b.cum_subsidy_arcs + fork_b.cum_fees_in_arcs;
    let rhs_b = fork_b.cum_proposer_paid_arcs
        + fork_b.cum_shares_paid_arcs
        + fork_b.resv.balance_arcs
        + fork_b.work_buffer_arcs;
    assert_eq!(lhs_b, rhs_b);

    json!({
        "k": k_val,
        "proposer_bps": proposer_bps,
        "anchor_work_buffer_arcs": anchor.work_buffer_arcs as u64,
        "fork_a_work_buffer_arcs": fork_a.work_buffer_arcs as u64,
        "fork_a_unpaid_entitlement_arcs": fork_a.unpaid_entitlement_arcs as u64,
        "fork_b_work_buffer_arcs": fork_b.work_buffer_arcs as u64,
        "fork_b_reservoir_arcs": fork_b.resv.balance_arcs as u64,
        "reorg_residual_arcs": lhs_b.abs_diff(rhs_b) as u64,
        "passed": lhs_b == rhs_b && fork_a.work_buffer_arcs != fork_b.work_buffer_arcs,
    })
}

fn delay_payouts_7d(daily: &[u128; DAYS_PER_YEAR]) -> [u128; DAYS_PER_YEAR] {
    let mut out = [0u128; DAYS_PER_YEAR];
    let mut acc = 0u128;
    for d in 0..DAYS_PER_YEAR {
        acc += daily[d];
        if d % 7 == 6 || d + 1 == DAYS_PER_YEAR {
            out[d] = acc;
            acc = 0;
        }
    }
    out
}

fn main() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let spec_path = repo_root.join("docs/mip/MIP-0006-work-based-rewards-proposal.md");
    let spec_bytes = std::fs::read(&spec_path).expect("read frozen MIP-0006 v2 spec");
    let spec_sha256 = hex::encode(Sha256::digest(&spec_bytes));

    let resv_cfg = ReservoirConfig::default();
    let regimes = regime_specs();

    // Precompute exact coupled Geometric(1/K) and Binomial(M, h) CDF tables
    let max_m_global = (16 * 64) as usize;
    let geom_cdfs: Vec<Vec<u64>> = K_VALUES
        .iter()
        .map(|&k| build_geometric_cdf(k, (16 * k) as usize))
        .collect();
    let binom_cdfs: Vec<Vec<[u64; 9]>> = TARGET_HASHRATES_PPM
        .iter()
        .map(|&hp| build_binomial_cdfs(max_m_global, (hp as f64) / 1_000_000.0))
        .collect();

    // =========================================================================
    // PHASE 1: DEVELOPMENT SELECTION (trials 0..100, 9 configs at 0.01% opex_85)
    // =========================================================================
    let mut dev_stats: Vec<Vec<ArmStats>> = (0..9)
        .map(|_| (0..3).map(|_| ArmStats::new(DEV_TRIALS)).collect())
        .collect();
    let mut dev_max_residual: u128 = 0;

    for (ri, reg) in regimes.iter().enumerate() {
        let abs_opex_001_85 = (8500u128 * 100u128 * reg.expected_net_daily_arcs) / (10_000u128 * 1_000_000u128);
        for trial in 0..DEV_TRIALS {
            let seed = SEED_BASE + reg.id * 1_000_000 + (trial as u64);
            let mut rng = seed;
            let mut rng_s = seed ^ SHARE_SEED_XOR;
            let mut fee_ring = [0u64; FEE_WINDOW];
            let mut ring_sum: u128 = 0;
            let mut ring_len: usize = 0;
            let mut ring_pos: usize = 0;

            let mut ledgers = [WorkShareLedger::default(); 9];
            let mut day_pay = [[0u128; DAYS_PER_YEAR]; 9];

            for day in 0..DAYS_PER_YEAR {
                for blk in 0..(BLOCKS_PER_DAY as usize) {
                    let h = reg.start_height + (day * (BLOCKS_PER_DAY as usize) + blk) as u64;
                    let r_fee = splitmix64(&mut rng) % 10_000;
                    let u_win = splitmix64(&mut rng) % 1_000_000;
                    let fee = draw_block_fee(reg.id, day, r_fee);
                    let avg_fees = if ring_len == 0 { 0 } else { (ring_sum / (ring_len as u128)) as u64 };
                    let sub = consensus_block_subsidy(h, avg_fees) as u128;

                    let u_geom = splitmix64(&mut rng_s) % CDF_SCALE;
                    let u_binom = splitmix64(&mut rng_s) % CDF_SCALE;
                    let won = u_win < 100;

                    for (ki, &k_val) in K_VALUES.iter().enumerate() {
                        let m_nonblock = sample_cdf(&geom_cdfs[ki], u_geom);
                        let m_miner_nb = sample_cdf(&binom_cdfs[0][m_nonblock], u_binom) as u64;
                        let max_s = 4 * k_val;
                        let tot_s = (1 + m_nonblock as u64).min(max_s);
                        let m_s = ((if won { 1 } else { 0 }) + m_miner_nb).min(tot_s);
                        for (pi, &pbps) in PROPOSER_BPS_VALUES.iter().enumerate() {
                            let ci = ki * 3 + pi;
                            let (mpay, res) =
                                ledgers[ci].apply_block(sub, fee, &resv_cfg, k_val, pbps, won, m_s, tot_s);
                            if res > dev_max_residual {
                                dev_max_residual = res;
                            }
                            day_pay[ci][day] += mpay;
                        }
                    }

                    if ring_len < FEE_WINDOW {
                        fee_ring[ring_pos] = fee;
                        ring_sum += fee as u128;
                        ring_len += 1;
                        ring_pos = (ring_pos + 1) % FEE_WINDOW;
                    } else {
                        ring_sum -= fee_ring[ring_pos] as u128;
                        fee_ring[ring_pos] = fee;
                        ring_sum += fee as u128;
                        ring_pos = (ring_pos + 1) % FEE_WINDOW;
                    }
                }
            }
            for ci in 0..9 {
                dev_stats[ci][ri].record(&day_pay[ci], abs_opex_001_85);
            }
        }
    }
    assert_eq!(dev_max_residual, 0);

    // Select single winning (K*, proposer_bps*) strictly on dev trials (0..100)
    let mut dev_summary = Vec::new();
    let mut best_ci: usize = 4; // fallback K=32, p20
    let mut best_score = (false, f64::INFINITY, 0u64, u64::MAX);
    for (ki, &k_val) in K_VALUES.iter().enumerate() {
        for (pi, &pbps) in PROPOSER_BPS_VALUES.iter().enumerate() {
            let ci = ki * 3 + pi;
            let mut all_lt_5 = true;
            let mut max_cap95 = 0.0f64;
            let mut reg_map = serde_json::Map::new();
            for (ri, reg) in regimes.iter().enumerate() {
                let opex = (8500u128 * 100u128 * reg.expected_net_daily_arcs) / (10_000u128 * 1_000_000u128);
                let s = dev_stats[ci][ri].summarize(opex);
                let ci_hi = s["p_insolvency_30d_ci95"][1].as_f64().unwrap();
                let cap95 = s["min_capital_p95_days"].as_f64().unwrap();
                if ci_hi >= 0.05 {
                    all_lt_5 = false;
                }
                if cap95 > max_cap95 {
                    max_cap95 = cap95;
                }
                reg_map.insert(reg.name.into(), s);
            }
            // Prefer: (1) all_lt_5 == true, (2) highest proposer_bps (security), (3) lowest K (overhead), (4) lowest max_cap95
            let better = match (all_lt_5, best_score.0) {
                (true, false) => true,
                (false, true) => false,
                _ => {
                    if all_lt_5 {
                        // Among passing configs, pick highest proposer_bps, then lowest K, then lowest cap95
                        (pbps, std::cmp::Reverse(k_val)) > (best_score.2, std::cmp::Reverse(best_score.3))
                    } else {
                        max_cap95 < best_score.1
                    }
                }
            };
            if better {
                best_ci = ci;
                best_score = (all_lt_5, max_cap95, pbps, k_val);
            }
            dev_summary.push(json!({
                "config": format!("k{k_val}_p{}", pbps / 100),
                "k": k_val,
                "proposer_bps": pbps,
                "dev_all_regimes_ci95_hi_lt_5pct": all_lt_5,
                "dev_max_min_capital_p95_days": max_cap95,
                "regimes": Value::Object(reg_map),
            }));
        }
    }
    let sel_ki = best_ci / 3;
    let sel_pi = best_ci % 3;
    let sel_k = K_VALUES[sel_ki];
    let sel_pbps = PROPOSER_BPS_VALUES[sel_pi];

    // =========================================================================
    // PHASE 2: UNTOUCHED HOLDOUT EVALUATION (trials 100..300, 200 seeds/regime)
    // =========================================================================
    let mut holdout_regimes = Vec::new();
    let mut holdout_samples = Vec::new();
    let mut total_holdout_blocks: u64 = 0;

    let mut csv_lines: Vec<String> = Vec::with_capacity(3 * 3 * HOLDOUT_TRIALS * 2 + 1);
    csv_lines.push(
        "regime,opex_tier,trial,hashrate_ppm,abs_daily_opex_arcs,mip0005_solo_net,mip0005_solo_cmin,control_pool_1pct_net,control_pool_1pct_cmin,control_pool_1pct_wk7_net,control_pool_1pct_wk7_cmin,mip0006_sel_net,mip0006_sel_cmin,mip0006_sel_delayed7d_net,mip0006_sel_delayed7d_cmin,mip0006_sel_censor10pct_net,mip0006_sel_censor10pct_cmin"
            .to_string(),
    );

    for reg in regimes {
        let mut mip5_solo: Vec<Vec<ArmStats>> = (0..3)
            .map(|_| (0..2).map(|_| ArmStats::new(HOLDOUT_TRIALS)).collect())
            .collect();
        let mut ctrl_pool: Vec<Vec<ArmStats>> = (0..3)
            .map(|_| (0..2).map(|_| ArmStats::new(HOLDOUT_TRIALS)).collect())
            .collect();
        let mut ctrl_pool_wk7: Vec<Vec<ArmStats>> = (0..3)
            .map(|_| (0..2).map(|_| ArmStats::new(HOLDOUT_TRIALS)).collect())
            .collect();
        let mut mip6_sel: Vec<Vec<ArmStats>> = (0..3)
            .map(|_| (0..2).map(|_| ArmStats::new(HOLDOUT_TRIALS)).collect())
            .collect();
        let mut mip6_del7: Vec<Vec<ArmStats>> = (0..3)
            .map(|_| (0..2).map(|_| ArmStats::new(HOLDOUT_TRIALS)).collect())
            .collect();
        let mut mip6_cen10: Vec<Vec<ArmStats>> = (0..3)
            .map(|_| (0..2).map(|_| ArmStats::new(HOLDOUT_TRIALS)).collect())
            .collect();

        let mut max_residual: u128 = 0;
        let mut max_unpaid_entitlement: u128 = 0;

        for trial in HOLDOUT_START..(HOLDOUT_START + HOLDOUT_TRIALS) {
            let seed = SEED_BASE + reg.id * 1_000_000 + (trial as u64);
            let mut rng = seed;
            let mut rng_s = seed ^ SHARE_SEED_XOR;
            let mut fee_ring = [0u64; FEE_WINDOW];
            let mut ring_sum: u128 = 0;
            let mut ring_len: usize = 0;
            let mut ring_pos: usize = 0;

            let mut resv_ctrl = FeeReservoirState::default();
            let mut ledger_hr = [WorkShareLedger::default(); 2];
            let mut ledger_cen = [WorkShareLedger::default(); 2];

            let mut day_net_ctrl = [0u128; DAYS_PER_YEAR];
            let mut day_mip5 = [[0u128; DAYS_PER_YEAR]; 2];
            let mut day_mip6 = [[0u128; DAYS_PER_YEAR]; 2];
            let mut day_mip6_cen = [[0u128; DAYS_PER_YEAR]; 2];

            for day in 0..DAYS_PER_YEAR {
                let mut d_ctrl: u128 = 0;
                for blk in 0..(BLOCKS_PER_DAY as usize) {
                    let h = reg.start_height + (day * (BLOCKS_PER_DAY as usize) + blk) as u64;
                    let r_fee = splitmix64(&mut rng) % 10_000;
                    let u_win = splitmix64(&mut rng) % 1_000_000;
                    let fee = draw_block_fee(reg.id, day, r_fee);
                    let avg_fees = if ring_len == 0 { 0 } else { (ring_sum / (ring_len as u128)) as u64 };
                    let sub = consensus_block_subsidy(h, avg_fees) as u128;

                    let step5 = resv_ctrl.apply_block_fees(fee, &resv_cfg).expect("apply_block_fees");
                    let rev_ctrl = sub + (fee as u128);
                    let rev_mip5 = sub + step5.total_miner_fee_payout_arcs;
                    d_ctrl += rev_ctrl;

                    let u_geom = splitmix64(&mut rng_s) % CDF_SCALE;
                    let u_binom = splitmix64(&mut rng_s) % CDF_SCALE;
                    let u_censor = splitmix64(&mut rng_s) % 100;

                    let m_nonblock = sample_cdf(&geom_cdfs[sel_ki], u_geom);
                    let max_s = 4 * sel_k;
                    let tot_s = (1 + m_nonblock as u64).min(max_s);

                    for (hi, &h_ppm) in TARGET_HASHRATES_PPM.iter().enumerate() {
                        let won = u_win < h_ppm;
                        if won {
                            day_mip5[hi][day] += rev_mip5;
                        }
                        let m_nb = sample_cdf(&binom_cdfs[hi][m_nonblock], u_binom) as u64;
                        let m_s = ((if won { 1 } else { 0 }) + m_nb).min(tot_s);
                        let (mpay, res) =
                            ledger_hr[hi].apply_block(sub, fee, &resv_cfg, sel_k, sel_pbps, won, m_s, tot_s);
                        if res > max_residual {
                            max_residual = res;
                        }
                        day_mip6[hi][day] += mpay;

                        let cen_m_s = if !won && u_censor < 10 { 0 } else { m_s };
                        let cen_tot = if !won && u_censor < 10 {
                            tot_s.saturating_sub(m_s).max(1)
                        } else {
                            tot_s
                        };
                        let (mpay_c, res_c) = ledger_cen[hi].apply_block(
                            sub, fee, &resv_cfg, sel_k, sel_pbps, won, cen_m_s, cen_tot,
                        );
                        if res_c > max_residual {
                            max_residual = res_c;
                        }
                        day_mip6_cen[hi][day] += mpay_c;
                    }

                    if ring_len < FEE_WINDOW {
                        fee_ring[ring_pos] = fee;
                        ring_sum += fee as u128;
                        ring_len += 1;
                        ring_pos = (ring_pos + 1) % FEE_WINDOW;
                    } else {
                        ring_sum -= fee_ring[ring_pos] as u128;
                        fee_ring[ring_pos] = fee;
                        ring_sum += fee as u128;
                        ring_pos = (ring_pos + 1) % FEE_WINDOW;
                    }
                    total_holdout_blocks += 1;
                }
                day_net_ctrl[day] = d_ctrl;
            }

            if ledger_hr[0].unpaid_entitlement_arcs > max_unpaid_entitlement {
                max_unpaid_entitlement = ledger_hr[0].unpaid_entitlement_arcs;
            }
            assert_eq!(max_residual, 0);

            if trial < HOLDOUT_START + 2 {
                holdout_samples.push(json!({
                    "regime": reg.name,
                    "regime_id": reg.id,
                    "trial": trial,
                    "seed": seed,
                    "ending_reservoir_arcs": ledger_hr[0].resv.balance_arcs as u64,
                    "ending_work_buffer_arcs": ledger_hr[0].work_buffer_arcs as u64,
                    "unpaid_entitlement_arcs": ledger_hr[0].unpaid_entitlement_arcs as u64,
                    "cum_proposer_paid_arcs": ledger_hr[0].cum_proposer_paid_arcs as u64,
                    "cum_shares_paid_arcs": ledger_hr[0].cum_shares_paid_arcs as u64,
                }));
            }

            for (oi, &(opex_name, opex_bps)) in OPEX_TIERS_BPS.iter().enumerate() {
                for (hi, &h_ppm) in TARGET_HASHRATES_PPM.iter().enumerate() {
                    let abs_opex = (opex_bps as u128 * (h_ppm as u128) * reg.expected_net_daily_arcs)
                        / (10_000u128 * 1_000_000u128);
                    let m5_r = mip5_solo[oi][hi].record(&day_mip5[hi], abs_opex);

                    let mut p_ctrl = [0u128; DAYS_PER_YEAR];
                    for d in 0..DAYS_PER_YEAR {
                        p_ctrl[d] = (day_net_ctrl[d] * (h_ppm as u128) * 9_900u128)
                            / (1_000_000u128 * 10_000u128);
                    }
                    let p_wk7 = delay_payouts_7d(&p_ctrl);
                    let cp_r = ctrl_pool[oi][hi].record(&p_ctrl, abs_opex);
                    let cpw_r = ctrl_pool_wk7[oi][hi].record(&p_wk7, abs_opex);

                    let m6_r = mip6_sel[oi][hi].record(&day_mip6[hi], abs_opex);
                    let d7 = delay_payouts_7d(&day_mip6[hi]);
                    let m6d_r = mip6_del7[oi][hi].record(&d7, abs_opex);
                    let m6c_r = mip6_cen10[oi][hi].record(&day_mip6_cen[hi], abs_opex);

                    csv_lines.push(format!(
                        "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}",
                        reg.name, opex_name, trial, h_ppm, abs_opex,
                        m5_r.0, m5_r.1, cp_r.0, cp_r.1, cpw_r.0, cpw_r.1,
                        m6_r.0, m6_r.1, m6d_r.0, m6d_r.1, m6c_r.0, m6c_r.1
                    ));
                }
            }
        }

        let mut opex_reports = Vec::new();
        for (oi, &(opex_name, opex_bps)) in OPEX_TIERS_BPS.iter().enumerate() {
            let mut hr_rows = Vec::new();
            for (hi, &h_ppm) in TARGET_HASHRATES_PPM.iter().enumerate() {
                let abs_opex = (opex_bps as u128 * (h_ppm as u128) * reg.expected_net_daily_arcs)
                    / (10_000u128 * 1_000_000u128);
                hr_rows.push(json!({
                    "hashrate_ppm": h_ppm,
                    "hashrate_pct": format!("{:.2}%", (h_ppm as f64) / 10_000.0),
                    "abs_daily_opex_arcs": abs_opex as u64,
                    "arms": {
                        "mip0005_solo": mip5_solo[oi][hi].summarize(abs_opex),
                        "control_pool_1pct": ctrl_pool[oi][hi].summarize(abs_opex),
                        "control_pool_1pct_weekly_7d": ctrl_pool_wk7[oi][hi].summarize(abs_opex),
                        "mip0006_selected": mip6_sel[oi][hi].summarize(abs_opex),
                        "mip0006_selected_delayed_7d": mip6_del7[oi][hi].summarize(abs_opex),
                        "mip0006_selected_censor10pct": mip6_cen10[oi][hi].summarize(abs_opex),
                    }
                }));
            }
            opex_reports.push(json!({
                "opex_tier": opex_name,
                "opex_bps_of_baseline_rev": opex_bps,
                "hashrates": hr_rows,
            }));
        }

        holdout_regimes.push(json!({
            "regime": reg.name,
            "start_height": reg.start_height,
            "expected_net_daily_arcs": reg.expected_net_daily_arcs as u64,
            "max_cross_block_residual_arcs": max_residual as u64,
            "max_unpaid_entitlement_arcs": max_unpaid_entitlement as u64,
            "opex_tiers": opex_reports,
        }));
    }

    let reorg_check = run_reorg_reconciliation_check(sel_k, sel_pbps, &resv_cfg);

    let csv_path = repo_root.join("experiments/data/mip0006_work_rewards_trials.csv");
    let csv_content = csv_lines.join("\n") + "\n";
    std::fs::write(&csv_path, csv_content.as_bytes()).expect("write MIP-0006 holdout CSV");
    let raw_csv_sha256 = hex::encode(Sha256::digest(csv_content.as_bytes()));

    let report = json!({
        "spec_file": "docs/mip/MIP-0006-work-based-rewards-proposal.md",
        "spec_sha256": spec_sha256,
        "raw_trials_csv": "experiments/data/mip0006_work_rewards_trials.csv",
        "raw_trials_csv_sha256": raw_csv_sha256,
        "raw_trials_csv_rows": csv_lines.len() - 1,
        "dev_trials_range": [0, DEV_TRIALS],
        "holdout_trials_range": [HOLDOUT_START, HOLDOUT_START + HOLDOUT_TRIALS],
        "selected_config": {
            "k": sel_k,
            "proposer_bps": sel_pbps,
            "label": format!("k{sel_k}_p{}", sel_pbps / 100),
        },
        "total_holdout_blocks_simulated": total_holdout_blocks,
        "reorg_reconciliation_check": reorg_check,
        "dev_selection_summary": dev_summary,
        "holdout_verification_samples": holdout_samples,
        "holdout_regimes": holdout_regimes,
    });

    let out_path = repo_root.join("experiments/data/mip0006_work_rewards.json");
    std::fs::write(&out_path, serde_json::to_string_pretty(&report).unwrap()).expect("write MIP-0006 JSON");
    println!(
        "Wrote {} + {} (selected=k{}_p{}, holdout_blocks={}, spec_sha256={}, csv_sha256={})",
        out_path.display(),
        csv_path.display(),
        sel_k,
        sel_pbps / 100,
        total_holdout_blocks,
        spec_sha256,
        raw_csv_sha256
    );
}
