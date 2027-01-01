//! MIP-0005 Research Milestone 2: 4-Arm Paired Small-Miner vs. Conventional Pool Viability Simulator.
//!
//! Strictly implements the frozen specification in `docs/mip/MIP-0005-small-miner-viability-spec.md`:
//!   - 2x2 factorial 4-arm design: `control_pool`, `control_solo`, `mip0005_solo`, `mip0005_pool`
//!   - Identical fee traces & monotonically coupled paired miner-win draws across all 4 arms
//!   - Actual `meridian_monetary::consensus_block_subsidy` + `FeeReservoirState::apply_block_fees`
//!   - Frozen absolute daily opex (never recalculated from realized arm income)
//!   - Exact `i128` daily cash-reserve tracking, insolvency probability, minimum starting capital
//!     (`p95` for alpha=0.05, `p99` for alpha=0.01), net annual income, and grid crossover intervals.

use std::path::Path;

use meridian_monetary::reservoir::{FeeReservoirState, ReservoirConfig};
use meridian_monetary::{consensus_block_subsidy, ARCS_PER_MRD, BLOCKS_PER_DAY, BLOCKS_PER_YEAR};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const DAYS_PER_YEAR: usize = 365;
const NUM_TRIALS: usize = 200;
const FEE_WINDOW: usize = 30;
const SEED_BASE: u64 = 2027_0101;
const HASHRATES_PPM: [u64; 7] = [100, 500, 1_000, 5_000, 10_000, 20_000, 50_000];
const POOL_FEES_BPS: [u64; 2] = [100, 200]; // 1% and 2%
const OPEX_TIERS_BPS: [(&str, u64); 3] = [("opex_75", 7500), ("opex_85", 8500), ("opex_92", 9200)];
const WORKING_CAP_DAYS: [u64; 4] = [14, 30, 60, 90];

#[inline]
fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

#[derive(Clone, Copy)]
struct RegimeSpec {
    id: u64,
    name: &'static str,
    start_height: u64,
    /// Analytical expected network daily revenue (arcs/day) under unmodified control baseline,
    /// frozen strictly from regime parameters so opex is identical across all 4 arms.
    expected_net_daily_arcs: u128,
}

fn regime_specs() -> [RegimeSpec; 3] {
    // 1. phase1_normal: heights 1..=525_600.
    //    Half year at 50 MRD + half year at 46 MRD => E[subsidy] = 48.0 MRD/block.
    //    Fees: 5%*0 + 78%*0.5 + 15%*2.5 + 2%*15 = 0.39 + 0.375 + 0.30 = 1.065 MRD/block.
    //    Total E[rev/block] = 49.065 MRD = 4_906_500_000 arcs => daily = 7_065_360_000_000 arcs.
    let e_day_1 = 4_906_500_000u128 * (BLOCKS_PER_DAY as u128);

    // 2. fee_dominated_normal: heights 21_024_001..=21_549_600 (Year 40 tail era).
    //    Fees: 10%*0 + 72%*0.2 + 15%*2.0 + 3%*25 = 0.144 + 0.30 + 0.75 = 1.194 MRD/block.
    //    At avg_fee = 1.194 MRD, bounded tail subsidy = 2.0 - 1.5*(1.194/1.5) = 0.806 MRD/block.
    //    Total E[rev/block] = 2.000 MRD = 200_000_000 arcs => daily = 288_000_000_000 arcs.
    let e_day_2 = 200_000_000u128 * (BLOCKS_PER_DAY as u128);

    // 3. fee_dominated_blackout: Year 40 tail era with 28 blackout days (28/365) at 0 fees
    //    (subsidy = 2.0 MRD/block during blackout) and 337/365 normal-spiky days:
    //    Outside blackout fees: 25%*0 + 57%*0.2 + 15%*2.0 + 3%*30 = 0.114 + 0.30 + 0.90 = 1.314 MRD/block.
    //    Tail subsidy outside blackout at 1.314 MRD avg fee = 0.686 MRD/block => total = 2.000 MRD/block.
    //    During blackout: 0 fees + 2.000 MRD tail subsidy => total = 2.000 MRD/block!
    //    Total E[rev/block] = 2.000 MRD = 200_000_000 arcs => daily = 288_000_000_000 arcs.
    let e_day_3 = 200_000_000u128 * (BLOCKS_PER_DAY as u128);

    [
        RegimeSpec {
            id: 1,
            name: "phase1_normal",
            start_height: 1,
            expected_net_daily_arcs: e_day_1,
        },
        RegimeSpec {
            id: 2,
            name: "fee_dominated_normal",
            start_height: 21_024_001,
            expected_net_daily_arcs: e_day_2,
        },
        RegimeSpec {
            id: 3,
            name: "fee_dominated_blackout",
            start_height: 21_024_001,
            expected_net_daily_arcs: e_day_3,
        },
    ]
}

#[inline]
fn draw_block_fee(regime_id: u64, day: usize, r_fee: u64) -> u64 {
    match regime_id {
        1 => {
            // phase1_normal: 5% zero, 78% 0.5 MRD, 15% 2.5 MRD, 2% 15 MRD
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
            // fee_dominated_normal: 10% zero, 72% 0.2 MRD, 15% 2.0 MRD, 3% 25 MRD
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
            // fee_dominated_blackout: two 14-day zero-fee blackouts (days 60..=73, 210..=223)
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

#[derive(Default)]
struct ArmTrialStats {
    net_annual_income: Vec<i128>,
    min_capital: Vec<u128>,
    insolvent_counts: [usize; 4], // for WORKING_CAP_DAYS = [14, 30, 60, 90]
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

/// Exact two-sided 95% Clopper-Pearson binomial confidence interval [lo, hi].
fn clopper_pearson_95(k: usize, n: usize) -> (f64, f64) {
    let alpha_half = 0.025f64;
    let lo = if k == 0 {
        0.0
    } else {
        let mut a = 0.0f64;
        let mut b = (k as f64) / (n as f64);
        for _ in 0..64 {
            let mid = 0.5 * (a + b);
            // Upper tail P(X >= k | p = mid)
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
            // Lower tail P(X <= k | p = mid)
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

impl ArmTrialStats {
    fn new() -> Self {
        Self {
            net_annual_income: Vec::with_capacity(NUM_TRIALS),
            min_capital: Vec::with_capacity(NUM_TRIALS),
            insolvent_counts: [0; 4],
        }
    }

    fn record_trial(&mut self, daily_payouts: &[u128; DAYS_PER_YEAR], abs_daily_opex: u128) -> (i128, u128) {
        let opex = abs_daily_opex as i128;
        let mut cum_net: i128 = 0;
        let mut min_cum_net: i128 = 0;
        for &p in daily_payouts {
            cum_net += (p as i128) - opex;
            if cum_net < min_cum_net {
                min_cum_net = cum_net;
            }
        }
        let c_min = if min_cum_net < 0 {
            (-min_cum_net) as u128
        } else {
            0u128
        };
        self.net_annual_income.push(cum_net);
        self.min_capital.push(c_min);
        for (ci, &days) in WORKING_CAP_DAYS.iter().enumerate() {
            let cap = abs_daily_opex * (days as u128);
            if c_min > cap {
                self.insolvent_counts[ci] += 1;
            }
        }
        (cum_net, c_min)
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
        // Exact upper quantile: index ceil((1 - alpha) * n) - 1 guarantees <= alpha empirical insolvency
        let idx_p95 = ((n * 95 + 99) / 100).saturating_sub(1).min(n - 1);
        let idx_p99 = ((n * 99 + 99) / 100).saturating_sub(1).min(n - 1);
        let cap_p95 = sorted_cap[idx_p95];
        let cap_p99 = sorted_cap[idx_p99];
        let opex_f = (abs_daily_opex.max(1)) as f64;
        let (ci30_lo, ci30_hi) = clopper_pearson_95(self.insolvent_counts[1], n);
        let (ci90_lo, ci90_hi) = clopper_pearson_95(self.insolvent_counts[3], n);

        json!({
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

fn format_hr(ppm: u64) -> String {
    format!("{:.2}%", (ppm as f64) / 10_000.0)
}

fn compute_crossover_interval(passes: &[bool]) -> String {
    // Require sustained pass from index k through the top of the grid
    let mut first_sustained: Option<usize> = None;
    for k in 0..passes.len() {
        if passes[k..].iter().all(|&p| p) {
            first_sustained = Some(k);
            break;
        }
    }
    match first_sustained {
        None => format!("> {} (none in tested grid)", format_hr(*HASHRATES_PPM.last().unwrap())),
        Some(0) => format!("<= {}", format_hr(HASHRATES_PPM[0])),
        Some(k) => format!("[{}, {}]", format_hr(HASHRATES_PPM[k - 1]), format_hr(HASHRATES_PPM[k])),
    }
}

fn main() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let spec_path = repo_root.join("docs/mip/MIP-0005-small-miner-viability-spec.md");
    let spec_bytes = std::fs::read(&spec_path).expect("read frozen spec");
    let spec_sha256 = hex::encode(Sha256::digest(&spec_bytes));

    let cfg = ReservoirConfig::default();
    let regimes = regime_specs();

    let mut regime_reports = Vec::new();
    let mut trial_verification_samples = Vec::new();
    let mut total_blocks_simulated: u64 = 0;
    let mut raw_csv_lines: Vec<String> = Vec::with_capacity(3 * NUM_TRIALS * HASHRATES_PPM.len() + 1);
    raw_csv_lines.push(
        "regime,trial,hashrate_ppm,abs_daily_opex_arcs,control_solo_net,control_solo_cmin,mip0005_solo_net,mip0005_solo_cmin,control_pool_1pct_net,control_pool_1pct_cmin,mip0005_pool_1pct_net,mip0005_pool_1pct_cmin,control_pool_1pct_wk7_net,control_pool_1pct_wk7_cmin,mip0005_pool_1pct_wk7_net,mip0005_pool_1pct_wk7_cmin"
            .to_string(),
    );

    for reg in regimes {
        // Storage: [opex_tier_idx][hashrate_idx] for each arm
        // Pool arms additionally indexed by pool_fee_idx (0 => 1%, 1 => 2%)
        let mut ctrl_solo: Vec<Vec<ArmTrialStats>> = (0..3)
            .map(|_| (0..HASHRATES_PPM.len()).map(|_| ArmTrialStats::new()).collect())
            .collect();
        let mut mip_solo: Vec<Vec<ArmTrialStats>> = (0..3)
            .map(|_| (0..HASHRATES_PPM.len()).map(|_| ArmTrialStats::new()).collect())
            .collect();
        let mut ctrl_pool: Vec<Vec<Vec<ArmTrialStats>>> = (0..2)
            .map(|_| {
                (0..3)
                    .map(|_| (0..HASHRATES_PPM.len()).map(|_| ArmTrialStats::new()).collect())
                    .collect()
            })
            .collect();
        let mut mip_pool: Vec<Vec<Vec<ArmTrialStats>>> = (0..2)
            .map(|_| {
                (0..3)
                    .map(|_| (0..HASHRATES_PPM.len()).map(|_| ArmTrialStats::new()).collect())
                    .collect()
            })
            .collect();
        let mut ctrl_pool_wk7: Vec<Vec<ArmTrialStats>> = (0..3)
            .map(|_| (0..HASHRATES_PPM.len()).map(|_| ArmTrialStats::new()).collect())
            .collect();
        let mut mip_pool_wk7: Vec<Vec<ArmTrialStats>> = (0..3)
            .map(|_| (0..HASHRATES_PPM.len()).map(|_| ArmTrialStats::new()).collect())
            .collect();

        let mut max_reservoir_residual: u128 = 0;

        for trial in 0..NUM_TRIALS {
            let mut rng = SEED_BASE + reg.id * 1_000_000 + (trial as u64);
            let mut resv = FeeReservoirState::default();
            let mut fee_ring = [0u64; FEE_WINDOW];
            let mut fee_ring_sum: u128 = 0;
            let mut fee_ring_len: usize = 0;
            let mut fee_ring_pos: usize = 0;

            // Per-day network totals (exact integer arcs)
            let mut day_net_ctrl = [0u128; DAYS_PER_YEAR];
            let mut day_net_mip = [0u128; DAYS_PER_YEAR];
            // Per-day solo payouts [hashrate_idx][day]
            let mut day_solo_ctrl = [[0u128; DAYS_PER_YEAR]; HASHRATES_PPM.len()];
            let mut day_solo_mip = [[0u128; DAYS_PER_YEAR]; HASHRATES_PPM.len()];

            for day in 0..DAYS_PER_YEAR {
                let mut d_ctrl: u128 = 0;
                let mut d_mip: u128 = 0;
                for blk_in_day in 0..(BLOCKS_PER_DAY as usize) {
                    let b_idx = (day * (BLOCKS_PER_DAY as usize) + blk_in_day) as u64;
                    let height = reg.start_height + b_idx;

                    let r_fee = splitmix64(&mut rng) % 10_000;
                    let u_win = splitmix64(&mut rng) % 1_000_000;
                    let fee = draw_block_fee(reg.id, day, r_fee);

                    let avg_fees = if fee_ring_len == 0 {
                        0u64
                    } else {
                        (fee_ring_sum / (fee_ring_len as u128)) as u64
                    };
                    let subsidy = consensus_block_subsidy(height, avg_fees) as u128;

                    let step = resv.apply_block_fees(fee, &cfg).expect("apply_block_fees");

                    let rev_ctrl = subsidy + (fee as u128);
                    let rev_mip = subsidy + step.total_miner_fee_payout_arcs;
                    d_ctrl += rev_ctrl;
                    d_mip += rev_mip;

                    // Monotonically coupled paired wins across hashrate grid
                    for (hi, &h_ppm) in HASHRATES_PPM.iter().enumerate() {
                        if u_win < h_ppm {
                            day_solo_ctrl[hi][day] += rev_ctrl;
                            day_solo_mip[hi][day] += rev_mip;
                        }
                    }

                    // Update trailing 30-block fee window
                    if fee_ring_len < FEE_WINDOW {
                        fee_ring[fee_ring_pos] = fee;
                        fee_ring_sum += fee as u128;
                        fee_ring_len += 1;
                        fee_ring_pos = (fee_ring_pos + 1) % FEE_WINDOW;
                    } else {
                        fee_ring_sum -= fee_ring[fee_ring_pos] as u128;
                        fee_ring[fee_ring_pos] = fee;
                        fee_ring_sum += fee as u128;
                        fee_ring_pos = (fee_ring_pos + 1) % FEE_WINDOW;
                    }
                    total_blocks_simulated += 1;
                }
                day_net_ctrl[day] = d_ctrl;
                day_net_mip[day] = d_mip;
            }

            // Exact conservation assertion on every single trial
            let lhs = resv.total_immediate_arcs + resv.total_dripped_arcs + resv.balance_arcs;
            let residual = resv.total_fees_in_arcs.abs_diff(lhs);
            if residual > max_reservoir_residual {
                max_reservoir_residual = residual;
            }
            assert_eq!(residual, 0, "reservoir conservation violated");

            // Emit exact trial-0 verification sample for independent Python replay check
            if trial == 0 {
                let sample_hi = 3; // 0.50% hashrate (5_000 ppm)
                let sample_opex = (8500u128 * (HASHRATES_PPM[sample_hi] as u128) * reg.expected_net_daily_arcs)
                    / (10_000u128 * 1_000_000u128);
                let mut pool_ctrl_1pct = [0u128; DAYS_PER_YEAR];
                let mut pool_mip_1pct = [0u128; DAYS_PER_YEAR];
                for d in 0..DAYS_PER_YEAR {
                    pool_ctrl_1pct[d] = (day_net_ctrl[d] * (HASHRATES_PPM[sample_hi] as u128) * 9_900u128)
                        / (1_000_000u128 * 10_000u128);
                    pool_mip_1pct[d] = (day_net_mip[d] * (HASHRATES_PPM[sample_hi] as u128) * 9_900u128)
                        / (1_000_000u128 * 10_000u128);
                }
                let calc_cmin_and_net = |payouts: &[u128; DAYS_PER_YEAR]| -> (i64, u64) {
                    let mut c: i128 = 0;
                    let mut m: i128 = 0;
                    for &p in payouts {
                        c += (p as i128) - (sample_opex as i128);
                        if c < m {
                            m = c;
                        }
                    }
                    (c as i64, if m < 0 { (-m) as u64 } else { 0 })
                };
                let (sc_net, sc_cmin) = calc_cmin_and_net(&day_solo_ctrl[sample_hi]);
                let (sm_net, sm_cmin) = calc_cmin_and_net(&day_solo_mip[sample_hi]);
                let (pc_net, pc_cmin) = calc_cmin_and_net(&pool_ctrl_1pct);
                let (pm_net, pm_cmin) = calc_cmin_and_net(&pool_mip_1pct);
                trial_verification_samples.push(json!({
                    "regime": reg.name,
                    "regime_id": reg.id,
                    "trial": trial,
                    "seed": SEED_BASE + reg.id * 1_000_000 + (trial as u64),
                    "hashrate_ppm": HASHRATES_PPM[sample_hi],
                    "opex_tier": "opex_85",
                    "abs_daily_opex_arcs": sample_opex as u64,
                    "total_fees_in_arcs": resv.total_fees_in_arcs as u64,
                    "closing_reservoir_arcs": resv.balance_arcs as u64,
                    "control_solo_net_arcs": sc_net,
                    "control_solo_cmin_arcs": sc_cmin,
                    "mip0005_solo_net_arcs": sm_net,
                    "mip0005_solo_cmin_arcs": sm_cmin,
                    "control_pool_1pct_net_arcs": pc_net,
                    "control_pool_1pct_cmin_arcs": pc_cmin,
                    "mip0005_pool_1pct_net_arcs": pm_net,
                    "mip0005_pool_1pct_cmin_arcs": pm_cmin,
                }));
            }

            // Record all 4 arms (+ 7-day weekly pool payout timing sensitivity) across all opex tiers and hashrates
            for (oi, &(_, opex_bps)) in OPEX_TIERS_BPS.iter().enumerate() {
                for (hi, &h_ppm) in HASHRATES_PPM.iter().enumerate() {
                    let abs_daily_opex = (opex_bps as u128 * (h_ppm as u128) * reg.expected_net_daily_arcs)
                        / (10_000u128 * 1_000_000u128);

                    let (cs_net, cs_cmin) = ctrl_solo[oi][hi].record_trial(&day_solo_ctrl[hi], abs_daily_opex);
                    let (ms_net, ms_cmin) = mip_solo[oi][hi].record_trial(&day_solo_mip[hi], abs_daily_opex);

                    let mut cp1_res = (0i128, 0u128);
                    let mut mp1_res = (0i128, 0u128);
                    let mut cp1_wk7_res = (0i128, 0u128);
                    let mut mp1_wk7_res = (0i128, 0u128);

                    for (pi, &pf_bps) in POOL_FEES_BPS.iter().enumerate() {
                        let keep_bps = (10_000 - pf_bps) as u128;
                        let mut p_ctrl = [0u128; DAYS_PER_YEAR];
                        let mut p_mip = [0u128; DAYS_PER_YEAR];
                        for d in 0..DAYS_PER_YEAR {
                            p_ctrl[d] = (day_net_ctrl[d] * (h_ppm as u128) * keep_bps)
                                / (1_000_000u128 * 10_000u128);
                            p_mip[d] = (day_net_mip[d] * (h_ppm as u128) * keep_bps)
                                / (1_000_000u128 * 10_000u128);
                        }
                        let r_cp = ctrl_pool[pi][oi][hi].record_trial(&p_ctrl, abs_daily_opex);
                        let r_mp = mip_pool[pi][oi][hi].record_trial(&p_mip, abs_daily_opex);

                        if pi == 0 {
                            cp1_res = r_cp;
                            mp1_res = r_mp;
                            // Payout-timing sensitivity: 7-day weekly pool settlement (days 6, 13, ..., 363, 364)
                            let mut p_ctrl_wk7 = [0u128; DAYS_PER_YEAR];
                            let mut p_mip_wk7 = [0u128; DAYS_PER_YEAR];
                            let mut acc_c = 0u128;
                            let mut acc_m = 0u128;
                            for d in 0..DAYS_PER_YEAR {
                                acc_c += p_ctrl[d];
                                acc_m += p_mip[d];
                                if d % 7 == 6 || d + 1 == DAYS_PER_YEAR {
                                    p_ctrl_wk7[d] = acc_c;
                                    p_mip_wk7[d] = acc_m;
                                    acc_c = 0;
                                    acc_m = 0;
                                }
                            }
                            cp1_wk7_res = ctrl_pool_wk7[oi][hi].record_trial(&p_ctrl_wk7, abs_daily_opex);
                            mp1_wk7_res = mip_pool_wk7[oi][hi].record_trial(&p_mip_wk7, abs_daily_opex);
                        }
                    }

                    // Export raw per-trial data for the primary competitive benchmark (opex_85, oi == 1)
                    if oi == 1 {
                        raw_csv_lines.push(format!(
                            "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}",
                            reg.name,
                            trial,
                            h_ppm,
                            abs_daily_opex,
                            cs_net,
                            cs_cmin,
                            ms_net,
                            ms_cmin,
                            cp1_res.0,
                            cp1_res.1,
                            mp1_res.0,
                            mp1_res.1,
                            cp1_wk7_res.0,
                            cp1_wk7_res.1,
                            mp1_wk7_res.0,
                            mp1_wk7_res.1
                        ));
                    }
                }
            }
        }

        // Summarize regime results & crossover intervals
        let mut opex_reports = Vec::new();
        for (oi, &(opex_name, opex_bps)) in OPEX_TIERS_BPS.iter().enumerate() {
            let mut grid_rows = Vec::new();
            let mut pass_vs_ctrl_pool_1 = Vec::new();
            let mut pass_vs_mip_pool_1 = Vec::new();
            let mut pass_vs_ctrl_pool_2 = Vec::new();
            let mut pass_vs_mip_pool_2 = Vec::new();

            for (hi, &h_ppm) in HASHRATES_PPM.iter().enumerate() {
                let abs_daily_opex = (opex_bps as u128 * (h_ppm as u128) * reg.expected_net_daily_arcs)
                    / (10_000u128 * 1_000_000u128);

                let s_cs = ctrl_solo[oi][hi].summarize(abs_daily_opex);
                let s_ms = mip_solo[oi][hi].summarize(abs_daily_opex);
                let s_cp1 = ctrl_pool[0][oi][hi].summarize(abs_daily_opex);
                let s_mp1 = mip_pool[0][oi][hi].summarize(abs_daily_opex);
                let s_cp2 = ctrl_pool[1][oi][hi].summarize(abs_daily_opex);
                let s_mp2 = mip_pool[1][oi][hi].summarize(abs_daily_opex);
                let s_cp1_wk7 = ctrl_pool_wk7[oi][hi].summarize(abs_daily_opex);
                let s_mp1_wk7 = mip_pool_wk7[oi][hi].summarize(abs_daily_opex);

                let ms_solvent_30d = s_ms["p_insolvency_30d"].as_f64().unwrap() <= 0.05;
                let ms_mean = s_ms["mean_net_annual_arcs"].as_i64().unwrap();
                let ms_med = s_ms["median_net_annual_arcs"].as_i64().unwrap();

                let beats = |pool: &Value| -> bool {
                    ms_solvent_30d
                        && ms_mean > pool["mean_net_annual_arcs"].as_i64().unwrap()
                        && ms_med > pool["median_net_annual_arcs"].as_i64().unwrap()
                };
                pass_vs_ctrl_pool_1.push(beats(&s_cp1));
                pass_vs_mip_pool_1.push(beats(&s_mp1));
                pass_vs_ctrl_pool_2.push(beats(&s_cp2));
                pass_vs_mip_pool_2.push(beats(&s_mp2));

                grid_rows.push(json!({
                    "hashrate_ppm": h_ppm,
                    "hashrate_pct": format_hr(h_ppm),
                    "abs_daily_opex_arcs": abs_daily_opex as u64,
                    "arms": {
                        "control_solo": s_cs,
                        "mip0005_solo": s_ms,
                        "control_pool_1pct": s_cp1,
                        "mip0005_pool_1pct": s_mp1,
                        "control_pool_2pct": s_cp2,
                        "mip0005_pool_2pct": s_mp2,
                        "control_pool_1pct_weekly_7d": s_cp1_wk7,
                        "mip0005_pool_1pct_weekly_7d": s_mp1_wk7,
                    }
                }));
            }

            opex_reports.push(json!({
                "opex_tier": opex_name,
                "opex_bps_of_baseline_rev": opex_bps,
                "crossover_intervals_at_30d_cap_alpha_5pct": {
                    "mip0005_solo_vs_control_pool_1pct": compute_crossover_interval(&pass_vs_ctrl_pool_1),
                    "mip0005_solo_vs_mip0005_pool_1pct": compute_crossover_interval(&pass_vs_mip_pool_1),
                    "mip0005_solo_vs_control_pool_2pct": compute_crossover_interval(&pass_vs_ctrl_pool_2),
                    "mip0005_solo_vs_mip0005_pool_2pct": compute_crossover_interval(&pass_vs_mip_pool_2),
                },
                "grid": grid_rows,
            }));
        }

        regime_reports.push(json!({
            "regime": reg.name,
            "start_height": reg.start_height,
            "expected_net_daily_arcs": reg.expected_net_daily_arcs as u64,
            "max_reservoir_residual_arcs": max_reservoir_residual as u64,
            "opex_tiers": opex_reports,
        }));
    }

    let csv_path = repo_root.join("experiments/data/mip0005_small_miner_viability_trials.csv");
    let csv_content = raw_csv_lines.join("\n") + "\n";
    std::fs::write(&csv_path, csv_content.as_bytes()).expect("write raw trials csv");
    let raw_trials_csv_sha256 = hex::encode(Sha256::digest(csv_content.as_bytes()));

    let report = json!({
        "spec_file": "docs/mip/MIP-0005-small-miner-viability-spec.md",
        "spec_sha256": spec_sha256,
        "raw_trials_csv": "experiments/data/mip0005_small_miner_viability_trials.csv",
        "raw_trials_csv_sha256": raw_trials_csv_sha256,
        "raw_trials_csv_rows": raw_csv_lines.len() - 1,
        "payout_timing_model": {
            "solo_credit_cadence": "daily (blocks mined on day d credited on day d; coinbase_maturity=10 blocks = 10 min)",
            "pool_primary_cadence": "daily end-of-day pro-rata settlement (1,440 blocks/day)",
            "pool_sensitivity_cadence": "weekly 7-day settlement (days 6, 13, ..., 363, 364)"
        },
        "blocks_per_year": BLOCKS_PER_YEAR,
        "trials_per_regime": NUM_TRIALS,
        "total_blocks_simulated": total_blocks_simulated,
        "acceptable_insolvency_alpha": 0.05,
        "benchmark_working_capital_days": 30,
        "reservoir_config": {
            "immediate_share_bps": cfg.immediate_share_bps,
            "drip_divisor": cfg.drip_divisor,
        },
        "trial_verification_samples": trial_verification_samples,
        "regimes": regime_reports,
    });

    let out_path = repo_root.join("experiments/data/mip0005_small_miner_viability.json");
    std::fs::write(&out_path, serde_json::to_string_pretty(&report).unwrap()).expect("write report");
    println!(
        "Wrote {} + {} (total_blocks_simulated={}, spec_sha256={}, csv_sha256={})",
        out_path.display(),
        csv_path.display(),
        total_blocks_simulated,
        spec_sha256,
        raw_trials_csv_sha256
    );
}
