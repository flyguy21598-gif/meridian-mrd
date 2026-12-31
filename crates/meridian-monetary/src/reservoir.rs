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

impl FeeReservoirState {
    /// Apply one block's collected transaction fees using pure integer math.
    ///
    /// Invariants guaranteed for all valid configs (`immediate_share_bps <= 10_000`, `drip_divisor >= 1`):
    /// 1. Exact per-block conservation: `immediate + drip + ending_balance == prev_balance + block_fees`
    /// 2. Exact cumulative conservation: `total_fees_in == total_immediate + total_dripped + balance`
    /// 3. Zero currency creation: `total_immediate + total_dripped <= total_fees_in`
    /// 4. Non-exhaustion / no underflow: `ending_balance >= 0` and `drip <= prev_balance + deposit`
    pub fn apply_block_fees(
        &mut self,
        block_fees_arcs: u64,
        cfg: &ReservoirConfig,
    ) -> Result<ReservoirStep, &'static str> {
        if cfg.immediate_share_bps as u128 > BPS_DENOM {
            return Err("immediate_share_bps exceeds 10_000");
        }
        if cfg.drip_divisor == 0 {
            return Err("drip_divisor must be >= 1");
        }

        let fees = block_fees_arcs as u128;
        let immediate = (fees * cfg.immediate_share_bps as u128) / BPS_DENOM;
        // Exact remainder goes to reservoir — zero rounding dust is ever lost or created.
        let deposited = fees - immediate;
        let pool_before_drip = self
            .balance_arcs
            .checked_add(deposited)
            .ok_or("reservoir balance overflow")?;
        let drip = pool_before_drip / (cfg.drip_divisor as u128);
        let ending_balance = pool_before_drip - drip;
        let total_miner_fee_payout = immediate
            .checked_add(drip)
            .ok_or("miner fee payout overflow")?;

        self.balance_arcs = ending_balance;
        self.total_fees_in_arcs = self
            .total_fees_in_arcs
            .checked_add(fees)
            .ok_or("total_fees_in overflow")?;
        self.total_immediate_arcs = self
            .total_immediate_arcs
            .checked_add(immediate)
            .ok_or("total_immediate overflow")?;
        self.total_dripped_arcs = self
            .total_dripped_arcs
            .checked_add(drip)
            .ok_or("total_dripped overflow")?;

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
}

#[allow(unexpected_cfgs)]
#[cfg(kani)]
mod kani_reservoir_proofs {
    use super::*;

    #[kani::proof]
    fn prove_reservoir_exact_conservation_and_no_creation() {
        let prev_bal: u64 = kani::any();
        let block_fees: u64 = kani::any();
        let immediate_bps: u16 = kani::any();
        let drip_div: u64 = kani::any();
        kani::assume(immediate_bps <= 10_000);
        kani::assume(drip_div >= 1);

        let cfg = ReservoirConfig {
            immediate_share_bps: immediate_bps,
            drip_divisor: drip_div,
        };
        let mut st = FeeReservoirState {
            balance_arcs: prev_bal as u128,
            total_fees_in_arcs: prev_bal as u128,
            total_immediate_arcs: 0,
            total_dripped_arcs: 0,
        };
        let step = st.apply_block_fees(block_fees, &cfg).unwrap();
        assert_eq!(
            step.immediate_payout_arcs + step.drip_payout_arcs + step.ending_balance_arcs,
            (prev_bal as u128) + (block_fees as u128)
        );
        assert_eq!(st.conservation_residual_arcs(), 0);
        assert!(st.total_immediate_arcs + st.total_dripped_arcs <= st.total_fees_in_arcs);
    }
}
