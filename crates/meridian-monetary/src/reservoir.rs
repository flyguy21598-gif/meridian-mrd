//! MIP-0005 Economic Simulation: Protocol-Enforced Fee-Smoothing Reservoir ("Miner-as-Bank").
//!
//! IMPORTANT: This module is strictly a specification and quantitative simulation harness.
//! It does NOT alter Meridian's active consensus rules (`consensus_block_subsidy` remains
//! the untouched control). All accounting uses exact integer arithmetic (`u128`/`u64`)
//! with zero floating-point operations in the state transition.

use serde::{Deserialize, Serialize};

use crate::{ARCS_PER_MRD, BLOCKS_PER_YEAR, consensus_block_subsidy};

/// Basis-point denominator (10,000 bps = 100%).
pub const BPS_DENOM: u128 = 10_000;

/// Configuration for the protocol fee-smoothing reservoir.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReservoirConfig {
    /// Immediate share paid to the block's miner in basis points (e.g., 4000 = 40%).
    /// The remainder `(10_000 - immediate_share_bps)` is deposited into the reservoir.
    pub immediate_share_bps: u16,
    /// Integer divisor applied to `(balance + deposit)` each block to compute the drip payout.
    /// Example: `144` pays `floor(pool / 144)` (~0.694%/block, ~100-block half-life).
    pub drip_divisor: u64,
}

impl Default for ReservoirConfig {
    fn default() -> Self {
        Self {
            immediate_share_bps: 4_000, // 40% immediate, 60% into smoothing reservoir
            drip_divisor: 144,          // ~0.694%/block (~100-block half-life at 60s blocks)
        }
    }
}

/// Exact integer state of the fee-smoothing reservoir.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FeeReservoirState {
    /// Current undistributed balance held in the protocol reservoir (arcs).
    pub balance_arcs: u128,
    /// Cumulative transaction fees collected across all processed blocks (arcs).
    pub total_fees_in_arcs: u128,
    /// Cumulative immediate fee payouts to block miners (arcs).
    pub total_immediate_arcs: u128,
    /// Cumulative smoothed drip payouts from the reservoir (arcs).
    pub total_dripped_arcs: u128,
}

/// Exact per-block accounting output of applying one block's transaction fees.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReservoirStep {
    pub block_fees_arcs: u64,
    pub immediate_payout_arcs: u128,
    pub deposited_arcs: u128,
    pub drip_payout_arcs: u128,
    pub total_miner_fee_payout_arcs: u128,
    pub ending_balance_arcs: u128,
}

/// Pure integer fee split: returns `(immediate_payout_arcs, deposited_arcs)`.
/// Guarantees `immediate + deposited == block_fees_arcs` with zero rounding dust.
pub fn split_block_fee(
    block_fees_arcs: u64,
    immediate_share_bps: u16,
) -> Result<(u128, u128), &'static str> {
    if immediate_share_bps as u128 > BPS_DENOM {
        return Err("immediate_share_bps exceeds 10_000");
    }
    let fees = block_fees_arcs as u128;
    let immediate = (fees * immediate_share_bps as u128) / BPS_DENOM;
    let deposited = fees - immediate;
    Ok((immediate, deposited))
}

/// Pure integer reservoir drip: returns `(drip_payout_arcs, ending_balance_arcs)`.
/// Guarantees `drip + ending_balance == prior_balance + deposited` with zero underflow.
pub fn compute_reservoir_drip(
    prior_balance_arcs: u128,
    deposited_arcs: u128,
    drip_divisor: u64,
) -> Result<(u128, u128), &'static str> {
    if drip_divisor == 0 {
        return Err("drip_divisor must be >= 1");
    }
    let pool_before_drip = prior_balance_arcs
        .checked_add(deposited_arcs)
        .ok_or("reservoir balance overflow")?;
    let drip = pool_before_drip / (drip_divisor as u128);
    let ending_balance = pool_before_drip - drip;
    Ok((drip, ending_balance))
}

impl FeeReservoirState {
    /// Atomic accounting commit for a single block's fee split and reservoir drip.
    ///
    /// Computes all checked additions before mutating `self`, guaranteeing that any
    /// overflow error leaves the prior `FeeReservoirState` completely unchanged.
    pub fn apply_fee_accounting_step(
        &mut self,
        block_fees_arcs: u64,
        immediate: u128,
        deposited: u128,
        drip: u128,
        ending_balance: u128,
    ) -> Result<ReservoirStep, &'static str> {
        let fees = block_fees_arcs as u128;
        let total_miner_fee_payout = immediate
            .checked_add(drip)
            .ok_or("miner fee payout overflow")?;
        let new_total_fees_in = self
            .total_fees_in_arcs
            .checked_add(fees)
            .ok_or("total_fees_in overflow")?;
        let new_total_immediate = self
            .total_immediate_arcs
            .checked_add(immediate)
            .ok_or("total_immediate overflow")?;
        let new_total_dripped = self
            .total_dripped_arcs
            .checked_add(drip)
            .ok_or("total_dripped overflow")?;

        // All fallible checks succeeded — commit atomically.
        self.balance_arcs = ending_balance;
        self.total_fees_in_arcs = new_total_fees_in;
        self.total_immediate_arcs = new_total_immediate;
        self.total_dripped_arcs = new_total_dripped;

        debug_assert_eq!(
            self.total_fees_in_arcs,
            self.total_immediate_arcs + self.total_dripped_arcs + self.balance_arcs,
            "exact integer conservation invariant violated"
        );

        Ok(ReservoirStep {
            block_fees_arcs,
            immediate_payout_arcs: immediate,
            deposited_arcs: deposited,
            drip_payout_arcs: drip,
            total_miner_fee_payout_arcs: total_miner_fee_payout,
            ending_balance_arcs: ending_balance,
        })
    }

    /// Apply one block's collected transaction fees using pure integer math.
    ///
    /// Invariants guaranteed for all valid configs (`immediate_share_bps <= 10_000`, `drip_divisor >= 1`):
    /// 1. Exact per-block conservation: `immediate + drip + ending_balance == prev_balance + block_fees`
    /// 2. Exact cumulative conservation: `total_fees_in == total_immediate + total_dripped + balance`
    /// 3. Zero currency creation: `total_immediate + total_dripped <= total_fees_in`
    /// 4. Non-exhaustion / no underflow: `ending_balance >= 0` and `drip <= prev_balance + deposit`
    /// 5. Error atomicity: any `Err` leaves `self` completely unchanged.
    pub fn apply_block_fees(
        &mut self,
        block_fees_arcs: u64,
        cfg: &ReservoirConfig,
    ) -> Result<ReservoirStep, &'static str> {
        let (immediate, deposited) = split_block_fee(block_fees_arcs, cfg.immediate_share_bps)?;
        let (drip, ending_balance) =
            compute_reservoir_drip(self.balance_arcs, deposited, cfg.drip_divisor)?;
        self.apply_fee_accounting_step(block_fees_arcs, immediate, deposited, drip, ending_balance)
    }

    /// Exact conservation residual: MUST always be 0.
    pub fn conservation_residual_arcs(&self) -> i128 {
        let accounted = self.total_immediate_arcs + self.total_dripped_arcs + self.balance_arcs;
        (self.total_fees_in_arcs as i128) - (accounted as i128)
    }
}

/// Summary comparing the untouched Control (100% immediate fees) vs. MIP-0005 Reservoir.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReservoirComparisonSummary {
    pub scenario: String,
    pub blocks_simulated: u64,
    pub total_fees_in_arcs: u128,
    pub total_paid_control_arcs: u128,
    pub total_paid_reservoir_arcs: u128,
    pub ending_reservoir_balance_arcs: u128,
    pub conservation_residual_arcs: i128,
    pub control_fee_cv: f64,
    pub reservoir_fee_cv: f64,
    pub variance_reduction_pct: f64,
    pub control_max_single_block_fee_arcs: u128,
    pub reservoir_max_single_block_fee_arcs: u128,
    pub fee_sniping_incentive_ratio: f64,
    pub control_min_drought_fee_arcs: u128,
    pub reservoir_min_drought_fee_arcs: u128,
}

/// Deterministic xorshift64 PRNG so simulations are 100% reproducible across platforms.
fn xorshift64(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

/// Generate deterministic bursty per-block fee series (in arcs) for a given demand multiplier.
pub fn generate_bursty_fee_series(blocks: usize, demand_multiplier: f64, seed: u64) -> Vec<u64> {
    let mut rng = seed.max(1);
    let mut out = Vec::with_capacity(blocks);
    for i in 0..blocks {
        let r = xorshift64(&mut rng) % 100;
        // Realistic mempool burst distribution:
        // 75% quiet blocks, 20% moderate blocks, 4% busy blocks, 1% 25x congestion spikes
        let base_arcs: f64 = if r < 75 {
            0.08 * ARCS_PER_MRD as f64
        } else if r < 95 {
            0.60 * ARCS_PER_MRD as f64
        } else if r < 99 {
            3.50 * ARCS_PER_MRD as f64
        } else {
            20.0 * ARCS_PER_MRD as f64
        };
        // Inject a prolonged low-fee trough every 1,000 blocks (200 quiet blocks at 5% base)
        let drought_factor = if (i % 1_000) >= 700 && (i % 1_000) < 900 {
            0.05
        } else {
            1.0
        };
        let fee = (base_arcs * demand_multiplier * drought_factor).round().max(0.0) as u64;
        out.push(fee);
    }
    out
}

fn coefficient_of_variation(values: &[u128]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let n = values.len() as f64;
    let mean = values.iter().map(|&v| v as f64).sum::<f64>() / n;
    if mean == 0.0 {
        return 0.0;
    }
    let var = values
        .iter()
        .map(|&v| {
            let d = (v as f64) - mean;
            d * d
        })
        .sum::<f64>()
        / n;
    var.sqrt() / mean
}

/// Compare Control (100% immediate fees) vs. MIP-0005 Reservoir over a block fee series.
pub fn compare_control_vs_reservoir(
    scenario: &str,
    fee_series: &[u64],
    cfg: &ReservoirConfig,
) -> ReservoirComparisonSummary {
    let mut state = FeeReservoirState::default();
    let mut control_payouts = Vec::with_capacity(fee_series.len());
    let mut reservoir_payouts = Vec::with_capacity(fee_series.len());

    let mut total_control: u128 = 0;
    let mut max_control: u128 = 0;
    let mut max_reservoir: u128 = 0;
    let mut min_drought_control: u128 = u128::MAX;
    let mut min_drought_reservoir: u128 = u128::MAX;

    // Warm-up skip for drought minimum: measure after first 300 blocks so reservoir is populated.
    for (idx, &fee) in fee_series.iter().enumerate() {
        let step = state.apply_block_fees(fee, cfg).expect("valid reservoir config");
        let c = fee as u128;
        let r = step.total_miner_fee_payout_arcs;
        total_control += c;
        if c > max_control {
            max_control = c;
        }
        if r > max_reservoir {
            max_reservoir = r;
        }
        if idx >= 300 {
            if c < min_drought_control {
                min_drought_control = c;
            }
            if r < min_drought_reservoir {
                min_drought_reservoir = r;
            }
        }
        control_payouts.push(c);
        reservoir_payouts.push(r);
    }

    let control_cv = coefficient_of_variation(&control_payouts);
    let reservoir_cv = coefficient_of_variation(&reservoir_payouts);
    let variance_reduction_pct = if control_cv > 0.0 {
        (1.0 - (reservoir_cv / control_cv)) * 100.0
    } else {
        0.0
    };
    let sniping_ratio = if max_control > 0 {
        max_reservoir as f64 / max_control as f64
    } else {
        1.0
    };

    ReservoirComparisonSummary {
        scenario: scenario.to_string(),
        blocks_simulated: fee_series.len() as u64,
        total_fees_in_arcs: state.total_fees_in_arcs,
        total_paid_control_arcs: total_control,
        total_paid_reservoir_arcs: state.total_immediate_arcs + state.total_dripped_arcs,
        ending_reservoir_balance_arcs: state.balance_arcs,
        conservation_residual_arcs: state.conservation_residual_arcs(),
        control_fee_cv: control_cv,
        reservoir_fee_cv: reservoir_cv,
        variance_reduction_pct,
        control_max_single_block_fee_arcs: max_control,
        reservoir_max_single_block_fee_arcs: max_reservoir,
        fee_sniping_incentive_ratio: sniping_ratio,
        control_min_drought_fee_arcs: if min_drought_control == u128::MAX { 0 } else { min_drought_control },
        reservoir_min_drought_fee_arcs: if min_drought_reservoir == u128::MAX { 0 } else { min_drought_reservoir },
    }
}

/// Annual snapshot comparing the 100-year `HybridBoundedTail` control against `HybridBoundedTail + MIP-0005`.
/// Note: The block subsidy schedule is IDENTICAL in both arms; only fee timing changes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct YearlyReservoirComparison {
    pub year: u32,
    pub block_height: u64,
    pub subsidy_arcs: u64,
    pub control_fee_cv: f64,
    pub reservoir_fee_cv: f64,
    pub total_miner_revenue_control_mrd: f64,
    pub total_miner_revenue_reservoir_mrd: f64,
    pub reservoir_balance_mrd: f64,
    pub conservation_residual_arcs: i128,
}

/// Run a 100-year comparative simulation (sampling 2,000 blocks per year for tractable exact per-block
/// integer accounting while preserving exact 100-year subsidy decay milestones).
pub fn run_100yr_reservoir_comparison(
    fee_demand_multiplier: f64,
    cfg: &ReservoirConfig,
) -> Vec<YearlyReservoirComparison> {
    const SAMPLE_BLOCKS_PER_YEAR: usize = 2_000;
    let mut state = FeeReservoirState::default();
    let mut out = Vec::with_capacity(100);

    for year in 1..=100u32 {
        let height = (year as u64) * BLOCKS_PER_YEAR;
        // Adoption curve matching existing `run_monetary_simulation`
        let adoption = 1.0 - (-0.08 * year as f64).exp();
        let effective_mult = (0.05 + 1.8 * adoption) * fee_demand_multiplier;
        let fees = generate_bursty_fee_series(
            SAMPLE_BLOCKS_PER_YEAR,
            effective_mult,
            0x5EED_0005u64.wrapping_add(year as u64 * 997),
        );
        let avg_fee: u64 = (fees.iter().map(|&f| f as u128).sum::<u128>() / SAMPLE_BLOCKS_PER_YEAR as u128) as u64;
        // Identical untouched consensus subsidy control
        let subsidy = consensus_block_subsidy(height, avg_fee);

        let mut c_vec = Vec::with_capacity(SAMPLE_BLOCKS_PER_YEAR);
        let mut r_vec = Vec::with_capacity(SAMPLE_BLOCKS_PER_YEAR);
        for &f in &fees {
            let step = state.apply_block_fees(f, cfg).expect("valid config");
            c_vec.push(f as u128);
            r_vec.push(step.total_miner_fee_payout_arcs);
        }

        let avg_c = c_vec.iter().map(|&v| v as f64).sum::<f64>() / SAMPLE_BLOCKS_PER_YEAR as f64;
        let avg_r = r_vec.iter().map(|&v| v as f64).sum::<f64>() / SAMPLE_BLOCKS_PER_YEAR as f64;

        out.push(YearlyReservoirComparison {
            year,
            block_height: height,
            subsidy_arcs: subsidy,
            control_fee_cv: coefficient_of_variation(&c_vec),
            reservoir_fee_cv: coefficient_of_variation(&r_vec),
            total_miner_revenue_control_mrd: (subsidy as f64 + avg_c) / ARCS_PER_MRD as f64,
            total_miner_revenue_reservoir_mrd: (subsidy as f64 + avg_r) / ARCS_PER_MRD as f64,
            reservoir_balance_mrd: state.balance_arcs as f64 / ARCS_PER_MRD as f64,
            conservation_residual_arcs: state.conservation_residual_arcs(),
        });
    }
    out
}

/// Exact Welford online mean/variance accumulator (O(1) memory across 52.56M blocks).
#[derive(Debug, Clone, Default)]
struct OnlineStats {
    n: u64,
    mean: f64,
    m2: f64,
    min: f64,
    max: f64,
}

impl OnlineStats {
    fn push(&mut self, x: f64) {
        if self.n == 0 {
            self.min = x;
            self.max = x;
        } else {
            if x < self.min {
                self.min = x;
            }
            if x > self.max {
                self.max = x;
            }
        }
        self.n += 1;
        let delta = x - self.mean;
        self.mean += delta / (self.n as f64);
        let delta2 = x - self.mean;
        self.m2 += delta * delta2;
    }

    fn cv(&self) -> f64 {
        if self.n < 2 || self.mean == 0.0 {
            return 0.0;
        }
        (self.m2 / (self.n as f64)).sqrt() / self.mean
    }
}

/// Full 100-year continuous timeline report (all 52,560,000 blocks — 100% of timeline, zero subsampling).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FullContinuousReport {
    pub scenario: String,
    pub total_blocks: u64,
    pub zero_fee_blackout_blocks: u64,
    pub total_fees_in_arcs: u128,
    pub total_paid_reservoir_arcs: u128,
    pub ending_reservoir_balance_arcs: u128,
    pub conservation_residual_arcs: i128,
    /// Sequential 128-bit FNV-1a rolling commitment over EVERY block transition
    /// `(h, fee, subsidy, immediate, drip, ending_balance, total_paid)` from start_height..=end_height.
    pub rolling_state_digest_hex: String,
    /// Post-decay era (Years 31–100, heights 15,768,001..=52,560,000) where fees dominate security.
    pub post_decay_control_total_income_cv: f64,
    pub post_decay_reservoir_total_income_cv: f64,
    pub post_decay_total_income_cv_reduction_pct: f64,
    pub post_decay_control_fee_cv: f64,
    pub post_decay_reservoir_fee_cv: f64,
    pub post_decay_fee_sniping_ratio: f64,
    /// Longest consecutive run of post-decay blocks where total income < 2.00 MRD/block.
    pub max_shortfall_below_2_00_mrd_control_blocks: u64,
    pub max_shortfall_below_2_00_mrd_reservoir_blocks: u64,
    /// Longest consecutive run of post-decay blocks where total income < 1.50 MRD/block.
    pub max_shortfall_below_1_50_mrd_control_blocks: u64,
    pub max_shortfall_below_1_50_mrd_reservoir_blocks: u64,
    /// Small-miner (1% hashrate) weekly (10,080-block) total cash-flow CV in post-decay era.
    pub small_miner_1pct_weekly_cv_control: f64,
    pub small_miner_1pct_weekly_cv_reservoir: f64,
    /// Small-miner (1% hashrate) worst single-week total revenue (MRD) in post-decay era.
    pub small_miner_1pct_worst_week_mrd_control: f64,
    pub small_miner_1pct_worst_week_mrd_reservoir: f64,
    /// Revenue per block ratio: (1% solo miner avg) / (40% dominant pool avg) across post-decay era.
    pub small_vs_dominant_per_block_ratio_reservoir: f64,
    /// Peak reservoir balance (MRD) observed across all 52.56M blocks.
    pub peak_reservoir_balance_mrd: f64,
}

/// Deterministic continuous per-block fee generator for height `h` (1-indexed) across 100 years,
/// injecting annual 7-day (10,080-block) zero-fee blackouts plus 30-day (43,200-block) zero-fee
/// blackouts in Years 50 and 85.
#[inline]
fn continuous_block_fee(h: u64, demand_multiplier: f64, rng: &mut u64) -> u64 {
    let year_idx = (h - 1) / BLOCKS_PER_YEAR; // 0..100
    let block_in_year = (h - 1) % BLOCKS_PER_YEAR;

    // Annual 7-day zero-fee blackout (10,080 consecutive zero-fee blocks every year)
    if (250_000..260_080).contains(&block_in_year) {
        return 0;
    }
    // Extended 30-day zero-fee blackouts (43,200 consecutive zero-fee blocks) in Year 50 and Year 85
    if (year_idx == 49 || year_idx == 84) && (350_000..393_200).contains(&block_in_year) {
        return 0;
    }

    let r = xorshift64(rng) % 1000;
    // Realistic heavy-tailed mempool fee distribution:
    // 75% quiet (0.08 MRD), 20% moderate (0.60 MRD), 4% busy (3.50 MRD), 0.9% spike (20 MRD), 0.1% extreme (100 MRD)
    let base_arcs: f64 = if r < 750 {
        0.08 * ARCS_PER_MRD as f64
    } else if r < 950 {
        0.60 * ARCS_PER_MRD as f64
    } else if r < 990 {
        3.50 * ARCS_PER_MRD as f64
    } else if r < 999 {
        20.0 * ARCS_PER_MRD as f64
    } else {
        100.0 * ARCS_PER_MRD as f64
    };

    // Smooth adoption ramp matching `run_monetary_simulation`
    let adoption = 1.0 - (-0.08 * (year_idx + 1) as f64).exp();
    let effective = (0.05 + 1.8 * adoption) * demand_multiplier;
    (base_arcs * effective) as u64
}

/// Run the continuous block-by-block simulation over `[start_height ..= end_height]` with:
/// - Exact untouched rolling 144-block fee-dependent subsidy (`consensus_block_subsidy`)
/// - Exact integer reservoir accounting (`FeeReservoirState`)
/// - Annual 7-day + post-decay 30-day zero-fee blackouts
/// - Total miner income CV, shortfall duration, and 1% small-miner vs 40% dominant-pool cash flow.
pub fn run_continuous_segment_simulation(
    scenario: &str,
    start_height: u64,
    end_height: u64,
    post_decay_measure_start: u64,
    fee_demand_multiplier: f64,
    cfg: &ReservoirConfig,
    seed: u64,
) -> FullContinuousReport {
    use crate::{compute_bounded_tail_subsidy, phase1_smooth_subsidy, DECAY_EPOCH_BLOCKS};

    const FEE_WINDOW: usize = 144;
    const WEEK_BLOCKS: u64 = 10_080;
    const FLOOR_2_00_MRD: u128 = 2 * ARCS_PER_MRD as u128;
    const FLOOR_1_50_MRD: u128 = (3 * ARCS_PER_MRD as u128) / 2;

    let mut ring = [0u64; FEE_WINDOW];
    let mut ring_sum: u128 = 0;
    let mut ring_count: u64 = 0;

    let mut state = FeeReservoirState::default();
    let mut rng = seed.max(1);
    let mut miner_rng = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).max(1);

    let mut ctrl_total_stats = OnlineStats::default();
    let mut resv_total_stats = OnlineStats::default();
    let mut ctrl_fee_stats = OnlineStats::default();
    let mut resv_fee_stats = OnlineStats::default();
    let mut small_wk_ctrl = OnlineStats::default();
    let mut small_wk_resv = OnlineStats::default();

    let mut cur_shortfall_2_ctrl = 0u64;
    let mut max_shortfall_2_ctrl = 0u64;
    let mut cur_shortfall_2_resv = 0u64;
    let mut max_shortfall_2_resv = 0u64;

    let mut cur_shortfall_15_ctrl = 0u64;
    let mut max_shortfall_15_ctrl = 0u64;
    let mut cur_shortfall_15_resv = 0u64;
    let mut max_shortfall_15_resv = 0u64;

    let mut max_fee_ctrl: u128 = 0;
    let mut max_fee_resv: u128 = 0;
    let mut zero_fee_blocks: u64 = 0;
    let mut peak_balance_arcs: u128 = 0;

    let mut wk_small_ctrl_arcs: u128 = 0;
    let mut wk_small_resv_arcs: u128 = 0;
    let mut wk_blocks: u64 = 0;

    let mut small_total_blocks: u64 = 0;
    let mut small_total_resv_arcs: u128 = 0;
    let mut dom40_total_blocks: u64 = 0;
    let mut dom40_total_resv_arcs: u128 = 0;

    let mut cached_epoch: u64 = u64::MAX;
    let mut cached_smooth: u64 = 0;

    // 128-bit FNV-1a rolling commitment across EVERY sequential block transition
    const FNV1A_128_OFFSET: u128 = 0x6c62272e07bb0142_62b821756295c58d;
    const FNV1A_128_PRIME: u128 = 0x0000000001000000_000000000000013b;
    let mut state_chain_hash: u128 = FNV1A_128_OFFSET;

    for h in start_height..=end_height {
        // Exact rolling average of trailing 144 blocks' fees feeding untouched HybridBoundedTail subsidy
        let trailing_avg_fee = if ring_count == 0 {
            0u64
        } else {
            (ring_sum / (ring_count.min(FEE_WINDOW as u64) as u128)) as u64
        };

        let epoch = (h - 1) / DECAY_EPOCH_BLOCKS;
        if epoch != cached_epoch {
            cached_epoch = epoch;
            cached_smooth = phase1_smooth_subsidy(h - 1);
        }
        let tail = compute_bounded_tail_subsidy(trailing_avg_fee);
        let subsidy = cached_smooth.max(tail) as u128;

        let fee = continuous_block_fee(h, fee_demand_multiplier, &mut rng);
        if fee == 0 {
            zero_fee_blocks += 1;
        }

        // Update sliding fee window for subsequent block's subsidy calculation
        let slot = ((h - start_height) as usize) % FEE_WINDOW;
        ring_sum -= ring[slot] as u128;
        ring[slot] = fee;
        ring_sum += fee as u128;
        ring_count += 1;

        let step = state.apply_block_fees(fee, cfg).expect("valid config");
        if step.ending_balance_arcs > peak_balance_arcs {
            peak_balance_arcs = step.ending_balance_arcs;
        }

        let total_paid_now = state.total_immediate_arcs + state.total_dripped_arcs;
        for word in [
            h as u128,
            fee as u128,
            subsidy,
            step.immediate_payout_arcs,
            step.drip_payout_arcs,
            step.ending_balance_arcs,
            total_paid_now,
        ] {
            state_chain_hash ^= word;
            state_chain_hash = state_chain_hash.wrapping_mul(FNV1A_128_PRIME);
        }

        if h >= post_decay_measure_start {
            let fee_ctrl = fee as u128;
            let fee_resv = step.total_miner_fee_payout_arcs;
            let tot_ctrl = subsidy + fee_ctrl;
            let tot_resv = subsidy + fee_resv;

            ctrl_total_stats.push(tot_ctrl as f64);
            resv_total_stats.push(tot_resv as f64);
            ctrl_fee_stats.push(fee_ctrl as f64);
            resv_fee_stats.push(fee_resv as f64);

            if fee_ctrl > max_fee_ctrl {
                max_fee_ctrl = fee_ctrl;
            }
            if fee_resv > max_fee_resv {
                max_fee_resv = fee_resv;
            }

            if tot_ctrl < FLOOR_2_00_MRD {
                cur_shortfall_2_ctrl += 1;
                if cur_shortfall_2_ctrl > max_shortfall_2_ctrl {
                    max_shortfall_2_ctrl = cur_shortfall_2_ctrl;
                }
            } else {
                cur_shortfall_2_ctrl = 0;
            }
            if tot_resv < FLOOR_2_00_MRD {
                cur_shortfall_2_resv += 1;
                if cur_shortfall_2_resv > max_shortfall_2_resv {
                    max_shortfall_2_resv = cur_shortfall_2_resv;
                }
            } else {
                cur_shortfall_2_resv = 0;
            }

            if tot_ctrl < FLOOR_1_50_MRD {
                cur_shortfall_15_ctrl += 1;
                if cur_shortfall_15_ctrl > max_shortfall_15_ctrl {
                    max_shortfall_15_ctrl = cur_shortfall_15_ctrl;
                }
            } else {
                cur_shortfall_15_ctrl = 0;
            }
            if tot_resv < FLOOR_1_50_MRD {
                cur_shortfall_15_resv += 1;
                if cur_shortfall_15_resv > max_shortfall_15_resv {
                    max_shortfall_15_resv = cur_shortfall_15_resv;
                }
            } else {
                cur_shortfall_15_resv = 0;
            }

            // Deterministic miner draw: 0 => 1% small miner, 1..=40 => 40% dominant pool
            let draw = xorshift64(&mut miner_rng) % 100;
            if draw == 0 {
                wk_small_ctrl_arcs += tot_ctrl;
                wk_small_resv_arcs += tot_resv;
                small_total_blocks += 1;
                small_total_resv_arcs += tot_resv;
            } else if draw <= 40 {
                dom40_total_blocks += 1;
                dom40_total_resv_arcs += tot_resv;
            }

            wk_blocks += 1;
            if wk_blocks == WEEK_BLOCKS {
                small_wk_ctrl.push(wk_small_ctrl_arcs as f64 / ARCS_PER_MRD as f64);
                small_wk_resv.push(wk_small_resv_arcs as f64 / ARCS_PER_MRD as f64);
                wk_small_ctrl_arcs = 0;
                wk_small_resv_arcs = 0;
                wk_blocks = 0;
            }
        }
    }

    let ctrl_tot_cv = ctrl_total_stats.cv();
    let resv_tot_cv = resv_total_stats.cv();
    let tot_cv_red = if ctrl_tot_cv > 0.0 {
        (1.0 - (resv_tot_cv / ctrl_tot_cv)) * 100.0
    } else {
        0.0
    };
    let sniping_ratio = if max_fee_ctrl > 0 {
        max_fee_resv as f64 / max_fee_ctrl as f64
    } else {
        1.0
    };
    let small_avg = if small_total_blocks > 0 {
        small_total_resv_arcs as f64 / small_total_blocks as f64
    } else {
        0.0
    };
    let dom40_avg = if dom40_total_blocks > 0 {
        dom40_total_resv_arcs as f64 / dom40_total_blocks as f64
    } else {
        1.0
    };

    FullContinuousReport {
        scenario: scenario.to_string(),
        total_blocks: end_height - start_height + 1,
        zero_fee_blackout_blocks: zero_fee_blocks,
        total_fees_in_arcs: state.total_fees_in_arcs,
        total_paid_reservoir_arcs: state.total_immediate_arcs + state.total_dripped_arcs,
        ending_reservoir_balance_arcs: state.balance_arcs,
        conservation_residual_arcs: state.conservation_residual_arcs(),
        rolling_state_digest_hex: format!("{state_chain_hash:032x}"),
        post_decay_control_total_income_cv: ctrl_tot_cv,
        post_decay_reservoir_total_income_cv: resv_tot_cv,
        post_decay_total_income_cv_reduction_pct: tot_cv_red,
        post_decay_control_fee_cv: ctrl_fee_stats.cv(),
        post_decay_reservoir_fee_cv: resv_fee_stats.cv(),
        post_decay_fee_sniping_ratio: sniping_ratio,
        max_shortfall_below_2_00_mrd_control_blocks: max_shortfall_2_ctrl,
        max_shortfall_below_2_00_mrd_reservoir_blocks: max_shortfall_2_resv,
        max_shortfall_below_1_50_mrd_control_blocks: max_shortfall_15_ctrl,
        max_shortfall_below_1_50_mrd_reservoir_blocks: max_shortfall_15_resv,
        small_miner_1pct_weekly_cv_control: small_wk_ctrl.cv(),
        small_miner_1pct_weekly_cv_reservoir: small_wk_resv.cv(),
        small_miner_1pct_worst_week_mrd_control: small_wk_ctrl.min,
        small_miner_1pct_worst_week_mrd_reservoir: small_wk_resv.min,
        small_vs_dominant_per_block_ratio_reservoir: small_avg / dom40_avg,
        peak_reservoir_balance_mrd: peak_balance_arcs as f64 / ARCS_PER_MRD as f64,
    }
}

/// Run the FULL 100-year continuous timeline (all 52,560,000 blocks, zero subsampling).
pub fn run_full_100yr_continuous_simulation(
    scenario: &str,
    fee_demand_multiplier: f64,
    cfg: &ReservoirConfig,
) -> FullContinuousReport {
    run_continuous_segment_simulation(
        scenario,
        1,
        100 * BLOCKS_PER_YEAR,
        30 * BLOCKS_PER_YEAR + 1,
        fee_demand_multiplier,
        cfg,
        0x4D52_4405_u64,
    )
}

/// Row in the parameter sensitivity sweep across `(immediate_share_bps, drip_divisor)`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SensitivityRow {
    pub immediate_share_bps: u16,
    pub drip_divisor: u64,
    pub total_income_cv_control: f64,
    pub total_income_cv_reservoir: f64,
    pub total_income_cv_reduction_pct: f64,
    pub fee_sniping_ratio: f64,
    pub self_wash_net_loss_at_40pct_pool_pct: f64,
    pub max_shortfall_below_2_00_mrd_blocks: u64,
    pub peak_reservoir_balance_mrd: f64,
    pub conservation_residual_arcs: i128,
}

/// Sweep 16 `(immediate_share_bps, drip_divisor)` combinations over a continuous 10-year
/// post-decay segment (Years 50–60 = 5,256,000 consecutive blocks, including a 30-day zero-fee blackout).
pub fn run_parameter_sensitivity_sweep(fee_demand_multiplier: f64) -> Vec<SensitivityRow> {
    let shares = [2_000u16, 4_000, 6_000, 8_000];
    let divisors = [36u64, 144, 720, 1_440];
    let start_h = 49 * BLOCKS_PER_YEAR + 1;
    let end_h = 59 * BLOCKS_PER_YEAR;
    let mut rows = Vec::with_capacity(shares.len() * divisors.len());

    for &s in &shares {
        for &d in &divisors {
            let cfg = ReservoirConfig {
                immediate_share_bps: s,
                drip_divisor: d,
            };
            let rep = run_continuous_segment_simulation(
                "sensitivity",
                start_h,
                end_h,
                start_h + 10_000, // 10k-block warmup
                fee_demand_multiplier,
                &cfg,
                0x5EED_5060_u64,
            );
            let imm = s as f64 / BPS_DENOM as f64;
            // Net loss % for a 40% dominant pool attempting self-fee-washing: (1 - s) * (1 - 0.40) * 100
            let wash_loss_pct = (1.0 - imm) * 0.60 * 100.0;
            rows.push(SensitivityRow {
                immediate_share_bps: s,
                drip_divisor: d,
                total_income_cv_control: rep.post_decay_control_total_income_cv,
                total_income_cv_reservoir: rep.post_decay_reservoir_total_income_cv,
                total_income_cv_reduction_pct: rep.post_decay_total_income_cv_reduction_pct,
                fee_sniping_ratio: rep.post_decay_fee_sniping_ratio,
                self_wash_net_loss_at_40pct_pool_pct: wash_loss_pct,
                max_shortfall_below_2_00_mrd_blocks: rep.max_shortfall_below_2_00_mrd_reservoir_blocks,
                peak_reservoir_balance_mrd: rep.peak_reservoir_balance_mrd,
                conservation_residual_arcs: rep.conservation_residual_arcs,
            });
        }
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_integer_conservation_and_zero_currency_creation() {
        let cfg = ReservoirConfig::default();
        let mut state = FeeReservoirState::default();
        let series = [0u64, 1, 7, 143, 144, 9_999, 10_000, ARCS_PER_MRD, 50 * ARCS_PER_MRD, 0, 0, 0];
        for &fee in &series {
            let prev = state.balance_arcs;
            let step = state.apply_block_fees(fee, &cfg).unwrap();
            assert_eq!(
                step.immediate_payout_arcs + step.drip_payout_arcs + step.ending_balance_arcs,
                prev + fee as u128,
                "per-block conservation must be exact"
            );
            assert_eq!(state.conservation_residual_arcs(), 0);
            assert!(
                state.total_immediate_arcs + state.total_dripped_arcs <= state.total_fees_in_arcs,
                "reservoir must never create currency"
            );
        }
    }

    #[test]
    fn reservoir_stabilizes_income_and_cuts_fee_sniping_under_normal_and_low_fee_regimes() {
        let cfg = ReservoirConfig::default();

        let normal_fees = generate_bursty_fee_series(10_000, 1.0, 42);
        let normal = compare_control_vs_reservoir("normal-10k", &normal_fees, &cfg);
        assert_eq!(normal.conservation_residual_arcs, 0);
        assert!(
            normal.reservoir_fee_cv < normal.control_fee_cv * 0.60,
            "expected >=40% CV reduction in normal regime: control={:.3} reservoir={:.3}",
            normal.control_fee_cv,
            normal.reservoir_fee_cv
        );
        assert!(
            normal.fee_sniping_incentive_ratio < 0.50,
            "expected >50% cut in single-block fee-sniping incentive: ratio={:.3}",
            normal.fee_sniping_incentive_ratio
        );
        assert!(
            normal.reservoir_min_drought_fee_arcs > normal.control_min_drought_fee_arcs * 2,
            "reservoir must lift drought-floor fee income: control={} reservoir={}",
            normal.control_min_drought_fee_arcs,
            normal.reservoir_min_drought_fee_arcs
        );

        let low_fees = generate_bursty_fee_series(10_000, 0.1, 99);
        let low = compare_control_vs_reservoir("prolonged-low-fee-10k", &low_fees, &cfg);
        assert_eq!(low.conservation_residual_arcs, 0);
        assert!(low.reservoir_fee_cv < low.control_fee_cv * 0.60);
        assert!(low.reservoir_min_drought_fee_arcs > low.control_min_drought_fee_arcs * 2);
    }

    #[test]
    fn self_fee_wash_manipulation_is_strictly_negative_ev_for_all_honest_shares() {
        let cfg = ReservoirConfig::default();
        let fake_fee: f64 = 100.0 * ARCS_PER_MRD as f64;
        let immediate_frac = cfg.immediate_share_bps as f64 / BPS_DENOM as f64;
        let deposited_frac = 1.0 - immediate_frac;

        for alpha in [0.01f64, 0.10, 0.25, 0.40, 0.49] {
            // Attacker pays `fake_fee` to own block: gets immediate_frac immediately
            // and in expectation `alpha * deposited_frac` from future reservoir drips.
            let expected_return = fake_fee * (immediate_frac + alpha * deposited_frac);
            let net_ev = expected_return - fake_fee;
            assert!(
                net_ev < 0.0,
                "self-fee wash must be strictly negative EV for alpha={alpha}: net_ev={net_ev}"
            );
        }
    }

    #[test]
    fn reservoir_is_hashrate_neutral_between_dominant_pool_and_solo_miner() {
        let cfg = ReservoirConfig::default();
        let fees = generate_bursty_fee_series(20_000, 1.0, 2026);
        let mut state = FeeReservoirState::default();
        let mut rng = 0xCAFE_BABEu64;

        // 40% dominant pool vs 10% medium pool vs 50% small miners
        let mut pool40_blocks = 0u64;
        let mut pool10_blocks = 0u64;
        let mut pool40_rev = 0u128;
        let mut pool10_rev = 0u128;

        for &f in &fees {
            let step = state.apply_block_fees(f, &cfg).unwrap();
            let draw = xorshift64(&mut rng) % 100;
            if draw < 40 {
                pool40_blocks += 1;
                pool40_rev += step.total_miner_fee_payout_arcs;
            } else if draw < 50 {
                pool10_blocks += 1;
                pool10_rev += step.total_miner_fee_payout_arcs;
            }
        }

        let avg_per_block_40 = pool40_rev as f64 / pool40_blocks as f64;
        let avg_per_block_10 = pool10_rev as f64 / pool10_blocks as f64;
        let rel_diff = ((avg_per_block_40 - avg_per_block_10) / avg_per_block_40).abs();
        assert!(
            rel_diff < 0.05,
            "per-block fee revenue must be hashrate-neutral (no dominant pool bias): 40%={avg_per_block_40:.0} vs 10%={avg_per_block_10:.0} (diff={rel_diff:.4})"
        );
    }

    #[test]
    fn hundred_year_control_vs_reservoir_preserves_conservation_in_normal_and_low_fee_modes() {
        let cfg = ReservoirConfig::default();
        for mult in [1.0, 0.1] {
            let rows = run_100yr_reservoir_comparison(mult, &cfg);
            assert_eq!(rows.len(), 100);
            for row in &rows {
                assert_eq!(row.conservation_residual_arcs, 0);
                assert!(row.reservoir_fee_cv < row.control_fee_cv);
            }
        }
    }

    #[test]
    fn apply_block_fees_errors_leave_prior_state_intact() {
        let base = FeeReservoirState {
            balance_arcs: 500_000,
            total_fees_in_arcs: 1_000_000,
            total_immediate_arcs: 300_000,
            total_dripped_arcs: 200_000,
        };

        // 1. Invalid immediate_share_bps (> 10_000)
        let mut s = base;
        assert!(s.apply_block_fees(10_000, &ReservoirConfig { immediate_share_bps: 10_001, drip_divisor: 144 }).is_err());
        assert_eq!(s, base);

        // 2. Invalid drip_divisor (0)
        let mut s = base;
        assert!(s.apply_block_fees(10_000, &ReservoirConfig { immediate_share_bps: 4_000, drip_divisor: 0 }).is_err());
        assert_eq!(s, base);

        // 3. Reservoir balance overflow
        let bal_ovf = FeeReservoirState { balance_arcs: u128::MAX, ..base };
        let mut s = bal_ovf;
        assert!(s.apply_block_fees(10_000, &ReservoirConfig::default()).is_err());
        assert_eq!(s, bal_ovf);

        // 4. total_fees_in_arcs overflow
        let fees_ovf = FeeReservoirState { total_fees_in_arcs: u128::MAX, ..base };
        let mut s = fees_ovf;
        assert!(s.apply_block_fees(10_000, &ReservoirConfig::default()).is_err());
        assert_eq!(s, fees_ovf);

        // 5. total_immediate_arcs overflow
        let imm_ovf = FeeReservoirState { total_immediate_arcs: u128::MAX, ..base };
        let mut s = imm_ovf;
        assert!(s.apply_block_fees(10_000, &ReservoirConfig::default()).is_err());
        assert_eq!(s, imm_ovf);

        // 6. total_dripped_arcs overflow
        let drip_ovf = FeeReservoirState { total_dripped_arcs: u128::MAX, ..base };
        let mut s = drip_ovf;
        assert!(s.apply_block_fees(10_000, &ReservoirConfig::default()).is_err());
        assert_eq!(s, drip_ovf);
    }
}

#[allow(unexpected_cfgs)]
#[cfg(kani)]
mod kani_reservoir_proofs {
    use super::*;

    #[kani::proof]
    fn prove_reservoir_exact_conservation_and_no_creation() {
        let prev_bal: u32 = kani::any();
        let block_fees: u32 = kani::any();
        let cfg = ReservoirConfig {
            immediate_share_bps: 4_000,
            drip_divisor: 144,
        };
        let mut st = FeeReservoirState {
            balance_arcs: prev_bal as u128,
            total_fees_in_arcs: prev_bal as u128,
            total_immediate_arcs: 0,
            total_dripped_arcs: 0,
        };
        let step = st.apply_block_fees(block_fees as u64, &cfg).unwrap();
        assert!(
            step.immediate_payout_arcs + step.drip_payout_arcs + step.ending_balance_arcs
                == (prev_bal as u128) + (block_fees as u128)
        );
        assert!(st.conservation_residual_arcs() == 0);
        assert!(st.total_immediate_arcs + st.total_dripped_arcs <= st.total_fees_in_arcs);
        assert!(step.drip_payout_arcs <= (prev_bal as u128) + step.deposited_arcs);
    }

    #[kani::proof]
    fn prove_reservoir_exact_conservation_20_80_d36() {
        let prev_bal: u32 = kani::any();
        let block_fees: u32 = kani::any();
        let cfg = ReservoirConfig {
            immediate_share_bps: 2_000,
            drip_divisor: 36,
        };
        let mut st = FeeReservoirState {
            balance_arcs: prev_bal as u128,
            total_fees_in_arcs: prev_bal as u128,
            total_immediate_arcs: 0,
            total_dripped_arcs: 0,
        };
        let step = st.apply_block_fees(block_fees as u64, &cfg).unwrap();
        assert!(
            step.immediate_payout_arcs + step.drip_payout_arcs + step.ending_balance_arcs
                == (prev_bal as u128) + (block_fees as u128)
        );
        assert!(st.conservation_residual_arcs() == 0);
        assert!(st.total_immediate_arcs + st.total_dripped_arcs <= st.total_fees_in_arcs);
        assert!(step.drip_payout_arcs <= (prev_bal as u128) + step.deposited_arcs);
    }

    #[kani::proof]
    fn prove_reservoir_exact_conservation_60_40_d1440() {
        let prev_bal: u32 = kani::any();
        let block_fees: u32 = kani::any();
        let cfg = ReservoirConfig {
            immediate_share_bps: 6_000,
            drip_divisor: 1_440,
        };
        let mut st = FeeReservoirState {
            balance_arcs: prev_bal as u128,
            total_fees_in_arcs: prev_bal as u128,
            total_immediate_arcs: 0,
            total_dripped_arcs: 0,
        };
        let step = st.apply_block_fees(block_fees as u64, &cfg).unwrap();
        assert!(
            step.immediate_payout_arcs + step.drip_payout_arcs + step.ending_balance_arcs
                == (prev_bal as u128) + (block_fees as u128)
        );
        assert!(st.conservation_residual_arcs() == 0);
        assert!(st.total_immediate_arcs + st.total_dripped_arcs <= st.total_fees_in_arcs);
        assert!(step.drip_payout_arcs <= (prev_bal as u128) + step.deposited_arcs);
    }

    /// Modular Proof Lemma 1 (FULL u64 domain: 0..=u64::MAX, fixed to reference 40/60 split):
    /// Proves `split_block_fee` preserves exact integer conservation with zero dust or overflow.
    #[kani::proof]
    fn prove_modular_lemma1_split_block_fee_full_u64() {
        let block_fees: u64 = kani::any();
        let (immediate, deposited) = split_block_fee(block_fees, 4_000).unwrap();
        assert!(immediate + deposited == block_fees as u128);
        assert!(immediate <= block_fees as u128);
        assert!(deposited <= block_fees as u128);
    }

    /// Modular Proof Lemma 2 (FULL u64 balance + FULL u64 deposit, fixed to reference D=144):
    /// Proves `compute_reservoir_drip` preserves exact integer conservation with zero underflow.
    #[kani::proof]
    fn prove_modular_lemma2_reservoir_drip_full_u64() {
        let prior_bal: u64 = kani::any();
        let deposited: u64 = kani::any();
        let (drip, ending_bal) =
            compute_reservoir_drip(prior_bal as u128, deposited as u128, 144).unwrap();
        let pool = (prior_bal as u128) + (deposited as u128);
        assert!(drip + ending_bal == pool);
        assert!(drip <= pool);
        assert!(ending_bal <= pool);
    }

    /// Modular Proof Lemma 3 (TRUE inductive cumulative proof invoking the ACTUAL production
    /// `FeeReservoirState::apply_fee_accounting_step` over ANY valid `u128` prior cumulative state):
    ///
    /// Inductive invariant I(st):
    ///   st.total_fees_in_arcs == st.total_immediate_arcs + st.total_dripped_arcs + st.balance_arcs
    ///
    /// For ANY valid prior `u128` state satisfying I(prior), ANY `block_fees: u64`, ANY split
    /// satisfying Lemma 1, and ANY drip satisfying Lemma 2:
    ///   - If `apply_fee_accounting_step` returns `Ok(step)`: I(post) holds identically,
    ///     `post.total_fees_in_arcs == prior.total_fees_in_arcs + block_fees`, and
    ///     `post.total_immediate_arcs + post.total_dripped_arcs <= post.total_fees_in_arcs`.
    ///   - If `apply_fee_accounting_step` returns `Err(_)`: `post == prior` (error atomicity),
    ///     so I(post) trivially still holds.
    #[kani::proof]
    fn prove_modular_lemma3_inductive_cumulative_conservation_full_u64() {
        let prior_bal: u128 = kani::any();
        let prior_imm: u128 = kani::any();
        let prior_drip: u128 = kani::any();
        let block_fees: u64 = kani::any();

        // Any valid prior u128 state whose components sum without u128 overflow
        let Some(prior_paid) = prior_imm.checked_add(prior_drip) else {
            return;
        };
        let Some(prior_total_in) = prior_paid.checked_add(prior_bal) else {
            return;
        };

        // Lemma 1 postcondition: immediate + deposited == block_fees
        let immediate_u64: u64 = kani::any();
        kani::assume(immediate_u64 <= block_fees);
        let immediate = immediate_u64 as u128;
        let deposited = (block_fees - immediate_u64) as u128;

        // Lemma 2 postcondition: pool == prior_bal + deposited, drip + ending_bal == pool
        let Some(pool) = prior_bal.checked_add(deposited) else {
            return;
        };
        let drip: u128 = kani::any();
        kani::assume(drip <= pool);
        let ending_bal = pool - drip;

        let prior = FeeReservoirState {
            balance_arcs: prior_bal,
            total_fees_in_arcs: prior_total_in,
            total_immediate_arcs: prior_imm,
            total_dripped_arcs: prior_drip,
        };
        let mut st = prior;

        // Invoke the ACTUAL production accounting function (not a hand-modeled copy)
        match st.apply_fee_accounting_step(block_fees, immediate, deposited, drip, ending_bal) {
            Ok(step) => {
                assert!(step.immediate_payout_arcs + step.drip_payout_arcs == step.total_miner_fee_payout_arcs);
                assert!(st.total_fees_in_arcs == prior_total_in + (block_fees as u128));
                assert!(
                    st.total_fees_in_arcs
                        == st.total_immediate_arcs + st.total_dripped_arcs + st.balance_arcs
                );
                assert!(st.total_immediate_arcs + st.total_dripped_arcs <= st.total_fees_in_arcs);
            }
            Err(_) => {
                // Error atomicity: prior state must remain bit-for-bit intact
                assert!(st == prior);
            }
        }
    }
}
