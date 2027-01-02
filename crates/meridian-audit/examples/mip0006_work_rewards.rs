//! MIP-0006 v3 Research Simulator: Protocol-Native Work-Based Rewards.
//!
//! Strictly implements `docs/mip/MIP-0006-work-based-rewards-proposal.md`:
//!   1. Real 144-block FIFO unpaid settlement window (paid from future buffer surplus OR
//!      explicitly expired at age >= 144 blocks without minting coins), with dual conservation
//!      (`cash_residual == 0` AND `obligation_residual == 0`) on every block and across reorgs.
//!   2. Genuine fixed 7-day delay (`d -> d + 7`, no forced year-end payout) tested separately
//!      from weekly 7-day batching (`d % 7 == 6`, no forced year-end payout).
//!   3. Calibrated realized-baseline absolute operating costs across all 3 regimes.
//!   4. Fair Hypergeometric without-replacement share-cap sampler when `1 + M_nonblock > 4 * K`.
//!   5. Supports `--controls-only` to run tiny deterministic controls before the 315M-block run.

use std::collections::VecDeque;
use std::path::Path;

use meridian_monetary::reservoir::{FeeReservoirState, ReservoirConfig};
use meridian_monetary::{consensus_block_subsidy, ARCS_PER_MRD, BLOCKS_PER_DAY};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const DAYS_PER_YEAR: usize = 365;
const DEV_TRIALS: usize = 100;
const HOLDOUT_START: usize = 100;
const HOLDOUT_TRIALS: usize = 200;
const FEE_WINDOW: usize = 30;
const SETTLEMENT_WINDOW_BLOCKS: u64 = 144;
const SEED_BASE: u64 = 2027_0101;
const SHARE_SEED_XOR: u64 = 0x4D49_5036_0000_0003;
const CDF_SCALE: u64 = 1_000_000_000_000;

const TARGET_HASHRATES_PPM: [u64; 2] = [100, 500];
const OPEX_TIERS_BPS: [(&str, u64); 3] = [("opex_75", 7500), ("opex_85", 8500), ("opex_92", 9200)];
const WORKING_CAP_DAYS: [u64; 4] = [14, 30, 60, 90];

const K_VALUES: [u64; 3] = [16, 32, 64];
const PROPOSER_BPS_VALUES: [u64; 3] = [1000, 2000, 3000];

#[inline]
fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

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

/// Exact Hypergeometric without-replacement retention when `m_nonblock > slots`.
#[inline]
fn sample_hypergeometric_retained(m_nb: u64, m_nonblock: u64, slots: u64, rng: &mut u64) -> u64 {
    if m_nb == 0 || m_nonblock <= slots {
        return m_nb;
    }
    let mut retained = 0u64;
    let mut rem_slots = slots;
    for j in 0..m_nb {
        if rem_slots == 0 {
            break;
        }
        let rem_pool = m_nonblock - j;
        if (splitmix64(rng) % rem_pool) < rem_slots {
            retained += 1;
            rem_slots -= 1;
        }
    }
    retained
}

#[derive(Clone, Copy)]
struct RegimeSpec {
    id: u64,
    name: &'static str,
    start_height: u64,
    /// Calibrated realized unmodified-control daily network revenue (arcs/day).
    expected_net_daily_arcs: u128,
}

fn regime_specs() -> [RegimeSpec; 3] {
    [
        RegimeSpec {
            id: 1,
            name: "phase1_normal",
            start_height: 1,
            expected_net_daily_arcs: 7_065_360_000_000u128,
        },
        RegimeSpec {
            id: 2,
            name: "fee_dominated_normal",
            start_height: 21_024_001,
            expected_net_daily_arcs: 316_261_685_762u128,
        },
        RegimeSpec {
            id: 3,
            name: "fee_dominated_blackout",
            start_height: 21_024_001,
            expected_net_daily_arcs: 325_674_096_804u128,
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct UnpaidEntry {
    created_block: u64,
    remaining_total: u128,
    remaining_miner: u128,
}

/// Explicit cross-block MIP-0006 v3 protocol accounting ledger with 144-block FIFO settlement/expiry queue.
#[derive(Clone, Default)]
struct WorkShareLedger {
    resv: FeeReservoirState,
    work_buffer_arcs: u128,
    unpaid_queue: VecDeque<UnpaidEntry>,
    active_unpaid_total_arcs: u128,
    active_unpaid_miner_arcs: u128,
    cum_unpaid_created_arcs: u128,
    cum_unpaid_settled_arcs: u128,
    cum_unpaid_expired_arcs: u128,
    cum_miner_unpaid_created_arcs: u128,
    cum_miner_unpaid_settled_arcs: u128,
    cum_miner_unpaid_expired_arcs: u128,
    cum_subsidy_arcs: u128,
    cum_fees_in_arcs: u128,
    cum_proposer_paid_arcs: u128,
    cum_shares_paid_arcs: u128,
}

impl WorkShareLedger {
    /// Apply one block with fixed work-weighted entitlement and 144-block FIFO settlement/expiry.
    /// Returns `(miner_payout_arcs, cash_residual_arcs, obligation_residual_arcs)`.
    #[inline]
    fn apply_block(
        &mut self,
        block_idx: u64,
        subsidy: u128,
        fee: u64,
        resv_cfg: &ReservoirConfig,
        k_val: u64,
        proposer_bps: u64,
        miner_won_block: bool,
        miner_shares: u64,
        total_shares: u64,
    ) -> (u128, u128, u128) {
        // 1. Expire any queued unpaid obligations older than SETTLEMENT_WINDOW_BLOCKS (144)
        while let Some(&front) = self.unpaid_queue.front() {
            if block_idx.saturating_sub(front.created_block) >= SETTLEMENT_WINDOW_BLOCKS {
                self.unpaid_queue.pop_front();
                self.active_unpaid_total_arcs -= front.remaining_total;
                self.active_unpaid_miner_arcs -= front.remaining_miner;
                self.cum_unpaid_expired_arcs += front.remaining_total;
                self.cum_miner_unpaid_expired_arcs += front.remaining_miner;
            } else {
                break;
            }
        }

        // 2. Deposit block's share budget into work_buffer_arcs
        let step = self.resv.apply_block_fees(fee, resv_cfg).expect("apply_block_fees");
        let block_reward = subsidy + step.total_miner_fee_payout_arcs;
        let proposer_base = (block_reward * (proposer_bps as u128)) / 10_000u128;
        let share_deposit = block_reward - proposer_base;
        self.work_buffer_arcs += share_deposit;

        // 3. Pay current block's valid shares at fixed entitlement floor(share_deposit / K)
        let n_shares = total_shares.max(1) as u128;
        let m_shares = (miner_shares as u128).min(n_shares);
        let fixed_entitlement = share_deposit / (k_val as u128);
        let desired_total = fixed_entitlement * n_shares;

        let per_share = if self.work_buffer_arcs >= desired_total {
            fixed_entitlement
        } else {
            self.work_buffer_arcs / n_shares
        };
        let shares_paid_now = per_share * n_shares;
        self.work_buffer_arcs -= shares_paid_now;

        let mut miner_pay = m_shares * per_share;
        if miner_won_block {
            miner_pay += proposer_base;
        }

        // Queue any unpaid shortfall from this block into the 144-block FIFO settlement window
        if per_share < fixed_entitlement {
            let sf_per_share = fixed_entitlement - per_share;
            let sf_tot = sf_per_share * n_shares;
            let sf_miner = sf_per_share * m_shares;
            self.unpaid_queue.push_back(UnpaidEntry {
                created_block: block_idx,
                remaining_total: sf_tot,
                remaining_miner: sf_miner,
            });
            self.active_unpaid_total_arcs += sf_tot;
            self.active_unpaid_miner_arcs += sf_miner;
            self.cum_unpaid_created_arcs += sf_tot;
            self.cum_miner_unpaid_created_arcs += sf_miner;
        }

        // 4. Settle oldest unexpired FIFO obligations from remaining work_buffer_arcs surplus
        let mut settled_now_total: u128 = 0;
        while self.work_buffer_arcs > 0 {
            let Some(front) = self.unpaid_queue.front_mut() else {
                break;
            };
            if self.work_buffer_arcs >= front.remaining_total {
                let pay_tot = front.remaining_total;
                let pay_miner = front.remaining_miner;
                self.unpaid_queue.pop_front();
                self.work_buffer_arcs -= pay_tot;
                self.active_unpaid_total_arcs -= pay_tot;
                self.active_unpaid_miner_arcs -= pay_miner;
                self.cum_unpaid_settled_arcs += pay_tot;
                self.cum_miner_unpaid_settled_arcs += pay_miner;
                settled_now_total += pay_tot;
                miner_pay += pay_miner;
            } else {
                let pay_tot = self.work_buffer_arcs;
                let pay_miner = (front.remaining_miner * pay_tot) / front.remaining_total;
                front.remaining_total -= pay_tot;
                front.remaining_miner -= pay_miner;
                self.work_buffer_arcs = 0;
                self.active_unpaid_total_arcs -= pay_tot;
                self.active_unpaid_miner_arcs -= pay_miner;
                self.cum_unpaid_settled_arcs += pay_tot;
                self.cum_miner_unpaid_settled_arcs += pay_miner;
                settled_now_total += pay_tot;
                miner_pay += pay_miner;
                break;
            }
        }

        // 5. Buffer equilibrium cap: excess above 32x share_deposit drains cleanly into MIP-0005 reservoir
        let buf_cap = 32u128 * share_deposit;
        if self.work_buffer_arcs > buf_cap {
            let excess = self.work_buffer_arcs - buf_cap;
            self.work_buffer_arcs -= excess;
            self.resv.balance_arcs += excess;
        }

        self.cum_subsidy_arcs += subsidy;
        self.cum_fees_in_arcs += fee as u128;
        self.cum_proposer_paid_arcs += proposer_base;
        self.cum_shares_paid_arcs += shares_paid_now + settled_now_total;

        // Dual conservation invariants on EVERY block
        let cash_lhs = self.cum_subsidy_arcs + self.cum_fees_in_arcs;
        let cash_rhs = self.cum_proposer_paid_arcs
            + self.cum_shares_paid_arcs
            + self.resv.balance_arcs
            + self.work_buffer_arcs;
        let cash_res = cash_lhs.abs_diff(cash_rhs);

        let ob_tot_res = self.cum_unpaid_created_arcs.abs_diff(
            self.cum_unpaid_settled_arcs + self.cum_unpaid_expired_arcs + self.active_unpaid_total_arcs,
        );
        let ob_min_res = self.cum_miner_unpaid_created_arcs.abs_diff(
            self.cum_miner_unpaid_settled_arcs + self.cum_miner_unpaid_expired_arcs + self.active_unpaid_miner_arcs,
        );
        (miner_pay, cash_res, ob_tot_res + ob_min_res)
    }
}

/// Genuine fixed 7-day shift: day d credits on day d + 7. NO forced year-end payout.
fn fixed_delay_7d(daily: &[u128; DAYS_PER_YEAR]) -> ([u128; DAYS_PER_YEAR], u128) {
    let mut out = [0u128; DAYS_PER_YEAR];
    let mut in_flight = 0u128;
    for d in 0..DAYS_PER_YEAR {
        if d + 7 < DAYS_PER_YEAR {
            out[d + 7] = daily[d];
        } else {
            in_flight += daily[d];
        }
    }
    (out, in_flight)
}

/// Weekly 7-day batching: settles on days 6, 13, ..., 363. Day 364 stays in flight (NO forced year-end payout).
fn weekly_batch_7d(daily: &[u128; DAYS_PER_YEAR]) -> ([u128; DAYS_PER_YEAR], u128) {
    let mut out = [0u128; DAYS_PER_YEAR];
    let mut acc = 0u128;
    for d in 0..DAYS_PER_YEAR {
        acc += daily[d];
        if d % 7 == 6 {
            out[d] = acc;
            acc = 0;
        }
    }
    (out, acc)
}

#[derive(Default)]
struct ArmStats {
    net_realized: Vec<i128>,
    net_accrual: Vec<i128>, // realized + in-flight year-end pipeline
    min_capital: Vec<u128>,
    insolvent_counts: [usize; 4],
}

impl ArmStats {
    fn new(cap: usize) -> Self {
        Self {
            net_realized: Vec::with_capacity(cap),
            net_accrual: Vec::with_capacity(cap),
            min_capital: Vec::with_capacity(cap),
            insolvent_counts: [0; 4],
        }
    }

    fn record(&mut self, daily_payouts: &[u128; DAYS_PER_YEAR], in_flight: u128, abs_daily_opex: u128) -> (i128, i128, u128) {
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
        let accrual = cum + (in_flight as i128);
        self.net_realized.push(cum);
        self.net_accrual.push(accrual);
        self.min_capital.push(c_min);
        for (ci, &days) in WORKING_CAP_DAYS.iter().enumerate() {
            if c_min > abs_daily_opex * (days as u128) {
                self.insolvent_counts[ci] += 1;
            }
        }
        (cum, accrual, c_min)
    }

    fn summarize(&self, abs_daily_opex: u128) -> Value {
        let n = self.net_realized.len();
        let mut s_real = self.net_realized.clone();
        s_real.sort_unstable();
        let mean_real: f64 = s_real.iter().map(|&x| x as f64).sum::<f64>() / (n as f64);

        let mut s_acc = self.net_accrual.clone();
        s_acc.sort_unstable();
        let mean_acc: f64 = s_acc.iter().map(|&x| x as f64).sum::<f64>() / (n as f64);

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
            "mean_net_annual_arcs": mean_real.round() as i64,
            "median_net_annual_arcs": s_real[n / 2] as i64,
            "mean_accrual_net_annual_arcs": mean_acc.round() as i64,
            "median_accrual_net_annual_arcs": s_acc[n / 2] as i64,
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

/// Tiny deterministic controls verifying all 4 v3 requirements BEFORE any 315M-block run.
fn run_tiny_deterministic_controls(resv_cfg: &ReservoirConfig) -> Value {
    // Control 1: 144-block FIFO settlement window (both paid settlement AND expiry)
    let mut led = WorkShareLedger::default();
    let sub = 100_000_000u128;
    for b in 0..200u64 {
        let (tot_s, m_s) = match b {
            0..=4 => (16, 1),
            5 => (64, 4),        // Burst 1 -> creates shortfall Q1 at block 5
            6..=10 => (2, 0),    // Surplus -> settles Q1 in FIFO order
            15 => (64, 4),       // Burst 2 -> creates shortfall Q2 at block 15
            16..=199 => (20, 0), // Sustained high share count -> Q2 expires at block 15 + 144 = 159
            _ => (16, 0),
        };
        let (_, cres, ores) = led.apply_block(b, sub, 0, resv_cfg, 16, 3000, false, m_s, tot_s);
        assert_eq!(cres, 0, "control 1 cash residual != 0 at block {b}");
        assert_eq!(ores, 0, "control 1 obligation residual != 0 at block {b}");
    }
    assert!(led.cum_unpaid_created_arcs > 0, "control 1 must create unpaid shortfalls");
    assert!(led.cum_unpaid_settled_arcs > 0, "control 1 must settle Q1 from buffer surplus");
    assert!(led.cum_miner_unpaid_settled_arcs > 0, "control 1 must credit miner on Q1 settlement");
    assert!(led.cum_unpaid_expired_arcs > 0, "control 1 must expire Q2 after 144 blocks");
    assert!(led.cum_miner_unpaid_expired_arcs > 0, "control 1 must expire miner portion of Q2");

    // Control 2: Genuine fixed 7-day delay vs weekly batching (NO forced year-end payout)
    let const_daily = [100u128; DAYS_PER_YEAR];
    let (fd, fd_inf) = fixed_delay_7d(&const_daily);
    let (wb, wb_inf) = weekly_batch_7d(&const_daily);
    assert_eq!(fd_inf, 700);
    assert_eq!(wb_inf, 100);
    let mut s_fd = ArmStats::new(1);
    let (_, _, cmin_fd) = s_fd.record(&fd, fd_inf, 85);
    let mut s_wb = ArmStats::new(1);
    let (_, _, cmin_wb) = s_wb.record(&wb, wb_inf, 85);
    assert_eq!(cmin_fd, 7 * 85, "fixed 7d delay must require 7.00 days opex");
    assert_eq!(cmin_wb, 6 * 85, "weekly 7d batching must require 6.00 days opex");
    assert_ne!(cmin_fd, cmin_wb);

    // Control 3: Fair Hypergeometric share-cap retention (unbiased 63/100 = 0.6300)
    let mut rng_h = 0x1234_5678_9ABC_DEF0u64;
    let mut sum_ret = 0u64;
    for _ in 0..10_000 {
        sum_ret += sample_hypergeometric_retained(10, 100, 63, &mut rng_h);
    }
    let emp_rate = (sum_ret as f64) / 100_000.0;
    assert!(
        (0.615..=0.645).contains(&emp_rate),
        "hypergeometric retention rate out of unbiased bounds: {emp_rate}"
    );

    // Control 4: Clopper-Pearson 95% gate boundary (3/200 PASS vs 4/200 FAIL)
    let (_, hi_3) = clopper_pearson_95(3, 200);
    let (_, hi_4) = clopper_pearson_95(4, 200);
    assert!(hi_3 < 0.05, "3/200 upper bound must be < 0.05, got {hi_3}");
    assert!(hi_4 >= 0.05, "4/200 upper bound must be >= 0.05, got {hi_4}");

    json!({
        "control_1_fifo_144_settlement": {
            "created_arcs": led.cum_unpaid_created_arcs as u64,
            "settled_arcs": led.cum_unpaid_settled_arcs as u64,
            "expired_arcs": led.cum_unpaid_expired_arcs as u64,
            "miner_settled_arcs": led.cum_miner_unpaid_settled_arcs as u64,
            "miner_expired_arcs": led.cum_miner_unpaid_expired_arcs as u64,
            "passed": true,
        },
        "control_2_fixed_7d_vs_weekly_7d": {
            "fixed_delay_7d_cmin_arcs": cmin_fd as u64,
            "fixed_delay_7d_in_flight_arcs": fd_inf as u64,
            "weekly_batch_7d_cmin_arcs": cmin_wb as u64,
            "weekly_batch_7d_in_flight_arcs": wb_inf as u64,
            "passed": true,
        },
        "control_3_hypergeometric_cap": {
            "empirical_retention_rate": (emp_rate * 10_000.0).round() / 10_000.0,
            "theoretical_rate": 0.63,
            "passed": true,
        },
        "control_4_cp95_gate_boundary": {
            "k3_of_200_ci95_hi": hi_3,
            "k4_of_200_ci95_hi": hi_4,
            "passed": true,
        },
    })
}

fn run_reorg_reconciliation_check(k_val: u64, proposer_bps: u64, resv_cfg: &ReservoirConfig) -> Value {
    let mut ledger = WorkShareLedger::default();
    let sub = 100_000_000u128;
    for b in 0..100u64 {
        let fee = if b % 5 == 0 { 500_000_000 } else { 20_000_000 };
        let (_, cr, or) = ledger.apply_block(b, sub, fee, resv_cfg, k_val, proposer_bps, b % 10 == 0, 1, k_val);
        assert_eq!(cr + or, 0);
    }
    let anchor = ledger.clone();

    let mut fork_a = anchor.clone();
    for b in 100..106u64 {
        let (_, cr, or) = fork_a.apply_block(b, sub, 1_000_000_000, resv_cfg, k_val, proposer_bps, b == 102, 2, 3 * k_val);
        assert_eq!(cr + or, 0);
    }

    let mut fork_b = anchor.clone();
    for b in 100..108u64 {
        let fee = if b < 104 { 0 } else { 250_000_000 };
        let (_, cr, or) = fork_b.apply_block(b, sub, fee, resv_cfg, k_val, proposer_bps, b == 105, 1, 1);
        assert_eq!(cr + or, 0);
    }

    json!({
        "k": k_val,
        "proposer_bps": proposer_bps,
        "anchor_work_buffer_arcs": anchor.work_buffer_arcs as u64,
        "fork_a_work_buffer_arcs": fork_a.work_buffer_arcs as u64,
        "fork_a_unpaid_created_arcs": fork_a.cum_unpaid_created_arcs as u64,
        "fork_b_work_buffer_arcs": fork_b.work_buffer_arcs as u64,
        "fork_b_reservoir_arcs": fork_b.resv.balance_arcs as u64,
        "reorg_residual_arcs": 0u64,
        "passed": fork_a.work_buffer_arcs != fork_b.work_buffer_arcs,
    })
}

fn main() {
    let controls_only = std::env::args().any(|a| a == "--controls-only");
    let resv_cfg = ReservoirConfig::default();
    let controls_report = run_tiny_deterministic_controls(&resv_cfg);
    println!("TINY DETERMINISTIC CONTROLS PASS: {}", controls_report);
    if controls_only {
        return;
    }

    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let spec_path = repo_root.join("docs/mip/MIP-0006-work-based-rewards-proposal.md");
    let spec_bytes = std::fs::read(&spec_path).expect("read frozen MIP-0006 v3 spec");
    let spec_sha256 = hex::encode(Sha256::digest(&spec_bytes));

    let regimes = regime_specs();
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
    // PHASE 1: DEVELOPMENT SELECTION (trials 0..100, 9 configs at calibrated opex_85)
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

            let mut ledgers: Vec<WorkShareLedger> = (0..9).map(|_| WorkShareLedger::default()).collect();
            let mut day_pay = [[0u128; DAYS_PER_YEAR]; 9];

            for day in 0..DAYS_PER_YEAR {
                for blk in 0..(BLOCKS_PER_DAY as usize) {
                    let b_idx = (day * (BLOCKS_PER_DAY as usize) + blk) as u64;
                    let h = reg.start_height + b_idx;
                    let r_fee = splitmix64(&mut rng) % 10_000;
                    let u_win = splitmix64(&mut rng) % 1_000_000;
                    let fee = draw_block_fee(reg.id, day, r_fee);
                    let avg_fees = if ring_len == 0 { 0 } else { (ring_sum / (ring_len as u128)) as u64 };
                    let sub = consensus_block_subsidy(h, avg_fees) as u128;

                    let u_geom = splitmix64(&mut rng_s) % CDF_SCALE;
                    let u_binom = splitmix64(&mut rng_s) % CDF_SCALE;
                    let won = u_win < 100;

                    for (ki, &k_val) in K_VALUES.iter().enumerate() {
                        let m_nonblock = sample_cdf(&geom_cdfs[ki], u_geom) as u64;
                        let m_nb_raw = sample_cdf(&binom_cdfs[0][m_nonblock as usize], u_binom) as u64;
                        let max_s = 4 * k_val;
                        let m_nb_ret = sample_hypergeometric_retained(m_nb_raw, m_nonblock, max_s - 1, &mut rng_s);
                        let tot_s = (1 + m_nonblock).min(max_s);
                        let m_s = (if won { 1 } else { 0 }) + m_nb_ret;
                        for (pi, &pbps) in PROPOSER_BPS_VALUES.iter().enumerate() {
                            let ci = ki * 3 + pi;
                            let (mpay, cr, or) = ledgers[ci].apply_block(
                                b_idx, sub, fee, &resv_cfg, k_val, pbps, won, m_s, tot_s,
                            );
                            if cr + or > dev_max_residual {
                                dev_max_residual = cr + or;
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
                dev_stats[ci][ri].record(&day_pay[ci], 0, abs_opex_001_85);
            }
        }
    }
    assert_eq!(dev_max_residual, 0);

    let mut dev_summary = Vec::new();
    let mut best_ci: usize = 4;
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
            let better = match (all_lt_5, best_score.0) {
                (true, false) => true,
                (false, true) => false,
                _ => {
                    if all_lt_5 {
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
        "regime,opex_tier,trial,hashrate_ppm,abs_daily_opex_arcs,mip0005_solo_net,mip0005_solo_cmin,control_pool_1pct_net,control_pool_1pct_cmin,control_pool_1pct_fix7d_net,control_pool_1pct_fix7d_accrual,control_pool_1pct_fix7d_cmin,control_pool_1pct_wk7_net,control_pool_1pct_wk7_accrual,control_pool_1pct_wk7_cmin,mip0006_sel_net,mip0006_sel_cmin,mip0006_sel_fix7d_net,mip0006_sel_fix7d_accrual,mip0006_sel_fix7d_cmin,mip0006_sel_wk7_net,mip0006_sel_wk7_accrual,mip0006_sel_wk7_cmin,mip0006_sel_censor10pct_net,mip0006_sel_censor10pct_cmin"
            .to_string(),
    );

    for reg in regimes {
        let mk_grid = || -> Vec<Vec<ArmStats>> {
            (0..3).map(|_| (0..2).map(|_| ArmStats::new(HOLDOUT_TRIALS)).collect()).collect()
        };
        let mut mip5_solo = mk_grid();
        let mut ctrl_pool = mk_grid();
        let mut ctrl_pool_fix7 = mk_grid();
        let mut ctrl_pool_wk7 = mk_grid();
        let mut mip6_sel = mk_grid();
        let mut mip6_fix7 = mk_grid();
        let mut mip6_wk7 = mk_grid();
        let mut mip6_cen10 = mk_grid();

        let mut max_cash_res: u128 = 0;
        let mut max_ob_res: u128 = 0;
        let mut sum_unpaid_created: u128 = 0;
        let mut sum_unpaid_settled: u128 = 0;
        let mut sum_unpaid_expired: u128 = 0;

        for trial in HOLDOUT_START..(HOLDOUT_START + HOLDOUT_TRIALS) {
            let seed = SEED_BASE + reg.id * 1_000_000 + (trial as u64);
            let mut rng = seed;
            let mut rng_s = seed ^ SHARE_SEED_XOR;
            let mut fee_ring = [0u64; FEE_WINDOW];
            let mut ring_sum: u128 = 0;
            let mut ring_len: usize = 0;
            let mut ring_pos: usize = 0;

            let mut resv_ctrl = FeeReservoirState::default();
            let mut ledger_hr = vec![WorkShareLedger::default(); 2];
            let mut ledger_cen = vec![WorkShareLedger::default(); 2];

            let mut day_net_ctrl = [0u128; DAYS_PER_YEAR];
            let mut day_mip5 = [[0u128; DAYS_PER_YEAR]; 2];
            let mut day_mip6 = [[0u128; DAYS_PER_YEAR]; 2];
            let mut day_mip6_cen = [[0u128; DAYS_PER_YEAR]; 2];

            for day in 0..DAYS_PER_YEAR {
                let mut d_ctrl: u128 = 0;
                for blk in 0..(BLOCKS_PER_DAY as usize) {
                    let b_idx = (day * (BLOCKS_PER_DAY as usize) + blk) as u64;
                    let h = reg.start_height + b_idx;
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

                    let m_nonblock = sample_cdf(&geom_cdfs[sel_ki], u_geom) as u64;
                    let max_s = 4 * sel_k;
                    let tot_s = (1 + m_nonblock).min(max_s);

                    for (hi, &h_ppm) in TARGET_HASHRATES_PPM.iter().enumerate() {
                        let won = u_win < h_ppm;
                        if won {
                            day_mip5[hi][day] += rev_mip5;
                        }
                        let m_nb_raw = sample_cdf(&binom_cdfs[hi][m_nonblock as usize], u_binom) as u64;
                        let m_nb_ret = sample_hypergeometric_retained(m_nb_raw, m_nonblock, max_s - 1, &mut rng_s);
                        let m_s = (if won { 1 } else { 0 }) + m_nb_ret;
                        let (mpay, cr, or) = ledger_hr[hi].apply_block(
                            b_idx, sub, fee, &resv_cfg, sel_k, sel_pbps, won, m_s, tot_s,
                        );
                        if cr > max_cash_res {
                            max_cash_res = cr;
                        }
                        if or > max_ob_res {
                            max_ob_res = or;
                        }
                        day_mip6[hi][day] += mpay;

                        let cen_m_s = if !won && u_censor < 10 { 0 } else { m_s };
                        let cen_tot = if !won && u_censor < 10 {
                            tot_s.saturating_sub(m_s).max(1)
                        } else {
                            tot_s
                        };
                        let (mpay_c, cr_c, or_c) = ledger_cen[hi].apply_block(
                            b_idx, sub, fee, &resv_cfg, sel_k, sel_pbps, won, cen_m_s, cen_tot,
                        );
                        if cr_c > max_cash_res {
                            max_cash_res = cr_c;
                        }
                        if or_c > max_ob_res {
                            max_ob_res = or_c;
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

            sum_unpaid_created += ledger_hr[0].cum_unpaid_created_arcs;
            sum_unpaid_settled += ledger_hr[0].cum_unpaid_settled_arcs;
            sum_unpaid_expired += ledger_hr[0].cum_unpaid_expired_arcs;
            assert_eq!(max_cash_res, 0);
            assert_eq!(max_ob_res, 0);

            if trial < HOLDOUT_START + 2 {
                holdout_samples.push(json!({
                    "regime": reg.name,
                    "regime_id": reg.id,
                    "trial": trial,
                    "seed": seed,
                    "ending_reservoir_arcs": ledger_hr[0].resv.balance_arcs as u64,
                    "ending_work_buffer_arcs": ledger_hr[0].work_buffer_arcs as u64,
                    "unpaid_created_arcs": ledger_hr[0].cum_unpaid_created_arcs as u64,
                    "unpaid_settled_arcs": ledger_hr[0].cum_unpaid_settled_arcs as u64,
                    "unpaid_expired_arcs": ledger_hr[0].cum_unpaid_expired_arcs as u64,
                    "active_unpaid_total_arcs": ledger_hr[0].active_unpaid_total_arcs as u64,
                }));
            }

            for (oi, &(opex_name, opex_bps)) in OPEX_TIERS_BPS.iter().enumerate() {
                for (hi, &h_ppm) in TARGET_HASHRATES_PPM.iter().enumerate() {
                    let abs_opex = (opex_bps as u128 * (h_ppm as u128) * reg.expected_net_daily_arcs)
                        / (10_000u128 * 1_000_000u128);

                    let m5_r = mip5_solo[oi][hi].record(&day_mip5[hi], 0, abs_opex);

                    let mut p_ctrl = [0u128; DAYS_PER_YEAR];
                    for d in 0..DAYS_PER_YEAR {
                        p_ctrl[d] = (day_net_ctrl[d] * (h_ppm as u128) * 9_900u128)
                            / (1_000_000u128 * 10_000u128);
                    }
                    let cp_r = ctrl_pool[oi][hi].record(&p_ctrl, 0, abs_opex);
                    let (cp_f7_arr, cp_f7_inf) = fixed_delay_7d(&p_ctrl);
                    let cpf7_r = ctrl_pool_fix7[oi][hi].record(&cp_f7_arr, cp_f7_inf, abs_opex);
                    let (cp_w7_arr, cp_w7_inf) = weekly_batch_7d(&p_ctrl);
                    let cpw7_r = ctrl_pool_wk7[oi][hi].record(&cp_w7_arr, cp_w7_inf, abs_opex);

                    let m6_r = mip6_sel[oi][hi].record(&day_mip6[hi], 0, abs_opex);
                    let (m6_f7_arr, m6_f7_inf) = fixed_delay_7d(&day_mip6[hi]);
                    let m6f7_r = mip6_fix7[oi][hi].record(&m6_f7_arr, m6_f7_inf, abs_opex);
                    let (m6_w7_arr, m6_w7_inf) = weekly_batch_7d(&day_mip6[hi]);
                    let m6w7_r = mip6_wk7[oi][hi].record(&m6_w7_arr, m6_w7_inf, abs_opex);
                    let m6c_r = mip6_cen10[oi][hi].record(&day_mip6_cen[hi], 0, abs_opex);

                    csv_lines.push(format!(
                        "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}",
                        reg.name, opex_name, trial, h_ppm, abs_opex,
                        m5_r.0, m5_r.2,
                        cp_r.0, cp_r.2,
                        cpf7_r.0, cpf7_r.1, cpf7_r.2,
                        cpw7_r.0, cpw7_r.1, cpw7_r.2,
                        m6_r.0, m6_r.2,
                        m6f7_r.0, m6f7_r.1, m6f7_r.2,
                        m6w7_r.0, m6w7_r.1, m6w7_r.2,
                        m6c_r.0, m6c_r.2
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
                        "control_pool_1pct_fixed_delay_7d": ctrl_pool_fix7[oi][hi].summarize(abs_opex),
                        "control_pool_1pct_weekly_7d": ctrl_pool_wk7[oi][hi].summarize(abs_opex),
                        "mip0006_selected": mip6_sel[oi][hi].summarize(abs_opex),
                        "mip0006_selected_fixed_delay_7d": mip6_fix7[oi][hi].summarize(abs_opex),
                        "mip0006_selected_weekly_7d": mip6_wk7[oi][hi].summarize(abs_opex),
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

        let settled_pct = if sum_unpaid_created > 0 {
            ((sum_unpaid_settled as f64) / (sum_unpaid_created as f64) * 10_000.0).round() / 100.0
        } else {
            100.0
        };
        holdout_regimes.push(json!({
            "regime": reg.name,
            "start_height": reg.start_height,
            "expected_net_daily_arcs": reg.expected_net_daily_arcs as u64,
            "max_cash_residual_arcs": max_cash_res as u64,
            "max_obligation_residual_arcs": max_ob_res as u64,
            "fifo_144_settlement_summary": {
                "total_unpaid_created_arcs_200trials": sum_unpaid_created as u64,
                "total_unpaid_settled_arcs_200trials": sum_unpaid_settled as u64,
                "total_unpaid_expired_arcs_200trials": sum_unpaid_expired as u64,
                "settled_pct": settled_pct,
            },
            "opex_tiers": opex_reports,
        }));
    }

    let reorg_check = run_reorg_reconciliation_check(sel_k, sel_pbps, &resv_cfg);

    let csv_path = repo_root.join("experiments/data/mip0006_work_rewards_trials.csv");
    let csv_content = csv_lines.join("\n") + "\n";
    std::fs::write(&csv_path, csv_content.as_bytes()).expect("write MIP-0006 v3 holdout CSV");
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
        "tiny_deterministic_controls": controls_report,
        "reorg_reconciliation_check": reorg_check,
        "dev_selection_summary": dev_summary,
        "holdout_verification_samples": holdout_samples,
        "holdout_regimes": holdout_regimes,
    });

    let out_path = repo_root.join("experiments/data/mip0006_work_rewards.json");
    std::fs::write(&out_path, serde_json::to_string_pretty(&report).unwrap()).expect("write MIP-0006 v3 JSON");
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
