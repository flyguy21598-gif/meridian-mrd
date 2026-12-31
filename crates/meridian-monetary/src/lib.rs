#![forbid(unsafe_code)]

pub mod reservoir;

use serde::{Deserialize, Serialize};

/// Currency metadata constants.
pub const CURRENCY_NAME: &str = "Meridian";
pub const CURRENCY_TICKER: &str = "MRD";
pub const SUBUNIT_NAME: &str = "arc";
pub const DECIMALS: u8 = 8;
pub const ARCS_PER_MRD: u64 = 100_000_000;

/// Zero premine, zero undocumented founder allocation.
pub const INITIAL_SUPPLY_ARCS: u64 = 0;

/// Target block time: 60 seconds (525,600 blocks/year).
pub const TARGET_BLOCK_TIME_SECS: u64 = 60;
pub const BLOCKS_PER_DAY: u64 = 1_440;
pub const BLOCKS_PER_YEAR: u64 = 525_600;

/// Smooth decay epoch: 262,800 blocks (~6 months).
pub const DECAY_EPOCH_BLOCKS: u64 = 262_800;

/// Initial block subsidy: 50 MRD (5,000,000,000 arcs).
pub const INITIAL_BLOCK_SUBSIDY_ARCS: u64 = 50 * ARCS_PER_MRD;

/// Smooth geometric decay factor per 6-month epoch: 92 / 100 (8% reduction per 6 months).
pub const EPOCH_DECAY_NUM: u128 = 92;
pub const EPOCH_DECAY_DEN: u128 = 100;

/// Hybrid bounded tail-emission bounds (strictly enforced in consensus).
pub const MIN_TAIL_SUBSIDY_ARCS: u64 = ARCS_PER_MRD / 2; // 0.50 MRD/block floor
pub const MAX_TAIL_SUBSIDY_ARCS: u64 = 2 * ARCS_PER_MRD; // 2.00 MRD/block hard cap
/// On-chain trailing average fee revenue threshold at which tail hits its minimum floor.
pub const TARGET_FEE_SECURITY_ARCS: u64 = (3 * ARCS_PER_MRD) / 2; // 1.50 MRD/block

/// Minimum relay/inclusion base fee per transaction byte (100 arcs/byte = 0.000001 MRD/byte).
pub const MIN_FEE_RATE_ARCS_PER_BYTE: u64 = 100;

/// Candidate monetary models compared quantitatively prior to consensus selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MonetaryModel {
    /// Model A: Fixed supply cap (~164.25M MRD), decays strictly to 0.
    FixedSupply,
    /// Model B: Uncapped algorithmic elastic supply targeting 2% annual expansion modulated by demand.
    AdaptiveSupply,
    /// Model C (Selected Consensus Model): Smooth disinflation + bounded deterministic fee-modulated tail.
    HybridBoundedTail,
}

impl MonetaryModel {
    pub fn name(&self) -> &'static str {
        match self {
            Self::FixedSupply => "FixedSupply",
            Self::AdaptiveSupply => "AdaptiveSupply",
            Self::HybridBoundedTail => "HybridBoundedTail",
        }
    }
}

/// Pure deterministic integer calculation of Phase 1 smooth-decay subsidy at `height`.
/// Uses zero floating-point operations so all architectures agree bit-for-bit.
pub fn phase1_smooth_subsidy(height: u64) -> u64 {
    let epoch = height / DECAY_EPOCH_BLOCKS;
    if epoch > 200 {
        return 0;
    }
    let mut subsidy: u128 = INITIAL_BLOCK_SUBSIDY_ARCS as u128;
    for _ in 0..epoch {
        subsidy = (subsidy * EPOCH_DECAY_NUM) / EPOCH_DECAY_DEN;
        if subsidy == 0 {
            return 0;
        }
    }
    subsidy as u64
}

/// Deterministic consensus block subsidy for Meridian (Model C: HybridBoundedTail).
/// `trailing_avg_fees_arcs` is the exact integer average of transaction fees over the
/// trailing consensus fee window (blocks `[height-W .. height-1]`).
pub fn consensus_block_subsidy(height: u64, trailing_avg_fees_arcs: u64) -> u64 {
    if height == 0 {
        // Genesis block carries zero spendable premine — fair open start at block 1.
        return 0;
    }
    let smooth = phase1_smooth_subsidy(height - 1);
    let tail = compute_bounded_tail_subsidy(trailing_avg_fees_arcs);
    smooth.max(tail)
}

/// Compute bounded adaptive tail subsidy in `[MIN_TAIL_SUBSIDY_ARCS, MAX_TAIL_SUBSIDY_ARCS]`.
/// Pure integer math, zero external price oracles.
pub fn compute_bounded_tail_subsidy(trailing_avg_fees_arcs: u64) -> u64 {
    if trailing_avg_fees_arcs >= TARGET_FEE_SECURITY_ARCS {
        return MIN_TAIL_SUBSIDY_ARCS;
    }
    let spread = (MAX_TAIL_SUBSIDY_ARCS - MIN_TAIL_SUBSIDY_ARCS) as u128;
    let reduction = (spread * trailing_avg_fees_arcs as u128) / (TARGET_FEE_SECURITY_ARCS as u128);
    MAX_TAIL_SUBSIDY_ARCS.saturating_sub(reduction as u64)
}

/// Compute block subsidy under any of the 3 candidate models for comparative simulation.
pub fn simulate_model_subsidy(
    model: MonetaryModel,
    height: u64,
    current_supply_arcs: u128,
    trailing_avg_fees_arcs: u64,
    demand_utilization: f64,
) -> u64 {
    if height == 0 {
        return 0;
    }
    match model {
        MonetaryModel::FixedSupply => phase1_smooth_subsidy(height - 1),
        MonetaryModel::AdaptiveSupply => {
            // Elastic model: base 2% annual expansion modulated by on-chain demand [0.5%..4.0%]
            if height <= BLOCKS_PER_YEAR {
                INITIAL_BLOCK_SUBSIDY_ARCS
            } else {
                let target_rate = (0.005 + 0.035 * demand_utilization.clamp(0.0, 1.0)).clamp(0.005, 0.04);
                let per_block = (current_supply_arcs as f64 * target_rate) / (BLOCKS_PER_YEAR as f64);
                per_block.max(ARCS_PER_MRD as f64 * 0.25) as u64
            }
        }
        MonetaryModel::HybridBoundedTail => consensus_block_subsidy(height, trailing_avg_fees_arcs),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct YearlyMonetarySnapshot {
    pub year: u32,
    pub block_height: u64,
    pub total_issued_mrd: f64,
    pub cumulative_lost_mrd: f64,
    pub active_circulating_mrd: f64,
    pub annual_issuance_mrd: f64,
    pub gross_inflation_pct: f64,
    pub net_circulating_growth_pct: f64,
    pub avg_block_subsidy_mrd: f64,
    pub avg_block_fees_mrd: f64,
    pub total_miner_revenue_per_block_mrd: f64,
    pub fee_share_of_security_pct: f64,
    pub security_budget_ratio_pct: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MonetarySimulationConfig {
    pub model: MonetaryModel,
    pub years: u32,
    /// Annual fraction of active coins permanently lost (e.g., 0.003 = 0.3%/yr).
    pub annual_loss_rate: f64,
    /// Fee demand scenario multiplier (1.0 = moderate global adoption, 0.1 = low fee, 3.0 = high fee).
    pub fee_demand_multiplier: f64,
}

/// Run a multi-decade quantitative simulation (e.g., 100 years) at annual resolution
/// using exact epoch/block reward math.
pub fn run_monetary_simulation(cfg: &MonetarySimulationConfig) -> Vec<YearlyMonetarySnapshot> {
    let mut snapshots = Vec::with_capacity(cfg.years as usize);
    let mut total_supply_arcs: u128 = INITIAL_SUPPLY_ARCS as u128;
    let mut lost_mrd: f64 = 0.0;
    let mut active_mrd: f64 = 0.0;

    for year in 1..=cfg.years {
        let start_h = (year as u64 - 1) * BLOCKS_PER_YEAR + 1;
        let end_h = (year as u64) * BLOCKS_PER_YEAR;

        // Smooth S-curve adoption for on-chain transaction fee demand over 100 years
        let adoption = 1.0 / (1.0 + (-0.12 * (year as f64 - 18.0)).exp());
        let avg_fees_mrd = (0.05 + 1.80 * adoption) * cfg.fee_demand_multiplier;
        let avg_fees_arcs = (avg_fees_mrd * ARCS_PER_MRD as f64) as u64;

        // Evaluate 2 half-year epochs per year for exactness without iterating 52M blocks
        let mid_h = start_h + DECAY_EPOCH_BLOCKS;
        let sub_first_half = simulate_model_subsidy(
            cfg.model,
            start_h,
            total_supply_arcs,
            avg_fees_arcs,
            adoption,
        );
        let first_half_issued = (sub_first_half as u128) * (DECAY_EPOCH_BLOCKS as u128);
        let supply_mid = total_supply_arcs + first_half_issued;

        let sub_second_half = simulate_model_subsidy(
            cfg.model,
            mid_h,
            supply_mid,
            avg_fees_arcs,
            adoption,
        );
        let second_half_issued = (sub_second_half as u128) * (DECAY_EPOCH_BLOCKS as u128);

        let annual_issued_arcs = first_half_issued + second_half_issued;
        let prev_total_mrd = total_supply_arcs as f64 / ARCS_PER_MRD as f64;
        let prev_active_mrd = active_mrd;

        total_supply_arcs += annual_issued_arcs;
        let total_issued_mrd = total_supply_arcs as f64 / ARCS_PER_MRD as f64;
        let annual_issuance_mrd = annual_issued_arcs as f64 / ARCS_PER_MRD as f64;

        // Natural key-loss decay on active circulating coins
        let newly_lost = (active_mrd + annual_issuance_mrd * 0.5) * cfg.annual_loss_rate;
        lost_mrd += newly_lost;
        active_mrd = (total_issued_mrd - lost_mrd).max(0.0);

        let gross_inflation_pct = if prev_total_mrd > 0.0 {
            (annual_issuance_mrd / prev_total_mrd) * 100.0
        } else {
            100.0
        };
        let net_circulating_growth_pct = if prev_active_mrd > 0.0 {
            ((active_mrd - prev_active_mrd) / prev_active_mrd) * 100.0
        } else {
            100.0
        };

        let avg_block_subsidy_mrd =
            (sub_first_half as f64 + sub_second_half as f64) / (2.0 * ARCS_PER_MRD as f64);
        let total_rev_block = avg_block_subsidy_mrd + avg_fees_mrd;
        let fee_share_pct = if total_rev_block > 0.0 {
            (avg_fees_mrd / total_rev_block) * 100.0
        } else {
            0.0
        };
        // Annualized security budget as % of active market supply
        let annual_security_mrd = total_rev_block * BLOCKS_PER_YEAR as f64;
        let security_budget_ratio_pct = if active_mrd > 0.0 {
            (annual_security_mrd / active_mrd) * 100.0
        } else {
            0.0
        };

        snapshots.push(YearlyMonetarySnapshot {
            year,
            block_height: end_h,
            total_issued_mrd,
            cumulative_lost_mrd: lost_mrd,
            active_circulating_mrd: active_mrd,
            annual_issuance_mrd,
            gross_inflation_pct,
            net_circulating_growth_pct,
            avg_block_subsidy_mrd,
            avg_block_fees_mrd: avg_fees_mrd,
            total_miner_revenue_per_block_mrd: total_rev_block,
            fee_share_of_security_pct: fee_share_pct,
            security_budget_ratio_pct,
        });
    }

    snapshots
}

/// Format an integer `arcs` balance as a human-readable `MRD` string with 8 decimal places.
pub fn format_mrd(arcs: u64) -> String {
    let whole = arcs / ARCS_PER_MRD;
    let frac = arcs % ARCS_PER_MRD;
    format!("{whole}.{frac:08} MRD")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn genesis_has_zero_premine_and_deterministic_subsidy_bounds() {
        assert_eq!(consensus_block_subsidy(0, 0), 0);
        assert_eq!(consensus_block_subsidy(1, 0), INITIAL_BLOCK_SUBSIDY_ARCS);
        // Exact epoch-0 -> epoch-1 boundary (kills height - 1 mutations)
        assert_eq!(consensus_block_subsidy(DECAY_EPOCH_BLOCKS, 0), INITIAL_BLOCK_SUBSIDY_ARCS);
        assert_eq!(
            consensus_block_subsidy(DECAY_EPOCH_BLOCKS + 1, 0),
            (INITIAL_BLOCK_SUBSIDY_ARCS * 92) / 100
        );
        // Exact epoch 200 vs 201 boundary (kills epoch > 200 mutations)
        assert_eq!(phase1_smooth_subsidy(200 * DECAY_EPOCH_BLOCKS), 280);
        assert_eq!(phase1_smooth_subsidy(201 * DECAY_EPOCH_BLOCKS), 0);

        // After 50 years (100 epochs), Phase 1 decays near 0, so bounded tail kicks in
        let h_yr50 = 50 * BLOCKS_PER_YEAR;
        assert_eq!(consensus_block_subsidy(h_yr50, 0), MAX_TAIL_SUBSIDY_ARCS);
        assert_eq!(consensus_block_subsidy(h_yr50, TARGET_FEE_SECURITY_ARCS), MIN_TAIL_SUBSIDY_ARCS);
        assert_eq!(
            consensus_block_subsidy(h_yr50, TARGET_FEE_SECURITY_ARCS * 2),
            MIN_TAIL_SUBSIDY_ARCS
        );
        // Exact midpoint fee revenue (0.75 MRD) -> exact midpoint tail subsidy (1.25 MRD = 125_000_000 arcs)
        let mid_fee = TARGET_FEE_SECURITY_ARCS / 2;
        assert_eq!(mid_fee, 75_000_000);
        assert_eq!(consensus_block_subsidy(h_yr50, mid_fee), 125_000_000);
        assert_eq!(format_mrd(125_000_000), "1.25000000 MRD");
    }

    #[test]
    fn hundred_year_simulation_compares_all_three_models() {
        for model in [
            MonetaryModel::FixedSupply,
            MonetaryModel::AdaptiveSupply,
            MonetaryModel::HybridBoundedTail,
        ] {
            let snaps = run_monetary_simulation(&MonetarySimulationConfig {
                model,
                years: 100,
                annual_loss_rate: 0.003,
                fee_demand_multiplier: 1.0,
            });
            assert_eq!(snaps.len(), 100);
            assert!(snaps[99].total_issued_mrd > snaps[9].total_issued_mrd);
        }
        // Under low fees at Year 100, Hybrid preserves minimum security budget while Fixed collapses
        let fixed_low = run_monetary_simulation(&MonetarySimulationConfig {
            model: MonetaryModel::FixedSupply,
            years: 100,
            annual_loss_rate: 0.003,
            fee_demand_multiplier: 0.05,
        });
        let hybrid_low = run_monetary_simulation(&MonetarySimulationConfig {
            model: MonetaryModel::HybridBoundedTail,
            years: 100,
            annual_loss_rate: 0.003,
            fee_demand_multiplier: 0.05,
        });
        assert!(
            hybrid_low[99].security_budget_ratio_pct > fixed_low[99].security_budget_ratio_pct * 5.0
        );
    }
}

#[allow(unexpected_cfgs)]
#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn prove_bounded_tail_subsidy_invariants() {
        let fees: u64 = kani::any();
        let tail = compute_bounded_tail_subsidy(fees);
        assert!(tail >= MIN_TAIL_SUBSIDY_ARCS);
        assert!(tail <= MAX_TAIL_SUBSIDY_ARCS);
        if fees >= TARGET_FEE_SECURITY_ARCS {
            assert_eq!(tail, MIN_TAIL_SUBSIDY_ARCS);
        }
        if fees == 0 {
            assert_eq!(tail, MAX_TAIL_SUBSIDY_ARCS);
        }
    }

    #[kani::proof]
    fn prove_zero_premine_genesis_subsidy() {
        let fees: u64 = kani::any();
        assert_eq!(consensus_block_subsidy(0, fees), 0);
    }

    #[kani::proof]
    fn prove_post_decay_always_bounded_by_tail() {
        let height: u64 = kani::any();
        let fees: u64 = kani::any();
        kani::assume(height > 201 * DECAY_EPOCH_BLOCKS);
        let sub = consensus_block_subsidy(height, fees);
        assert!(sub >= MIN_TAIL_SUBSIDY_ARCS);
        assert!(sub <= MAX_TAIL_SUBSIDY_ARCS);
    }
}

