use std::time::Instant;
use meridian_monetary::reservoir::{
    run_full_100yr_continuous_simulation, run_parameter_sensitivity_sweep, ReservoirConfig,
};

fn main() {
    let cfg = ReservoirConfig::default();
    println!("=== MIP-0005 FULL CONTINUOUS 52,560,000-BLOCK (100-YEAR) SIMULATION ===");
    println!(
        "Reference Config: immediate_share_bps={} ({}%), drip_divisor={} (~{:.3}%/block)\n",
        cfg.immediate_share_bps,
        cfg.immediate_share_bps as f64 / 100.0,
        cfg.drip_divisor,
        100.0 / cfg.drip_divisor as f64
    );

    for (label, mult) in [
        ("Normal Demand (1.0x, 52.56M continuous blocks + blackouts)", 1.0),
        ("Prolonged Low-Fee (0.1x, 52.56M continuous blocks + blackouts)", 0.1),
    ] {
        let t0 = Instant::now();
        let r = run_full_100yr_continuous_simulation(label, mult, &cfg);
        let secs = t0.elapsed().as_secs_f64();
        println!("Scenario: {} (elapsed={:.2}s)", r.scenario, secs);
        println!("  total_blocks                              = {}", r.total_blocks);
        println!("  zero_fee_blackout_blocks                  = {}", r.zero_fee_blackout_blocks);
        println!("  total_fees_in_arcs                        = {}", r.total_fees_in_arcs);
        println!("  total_paid_reservoir_arcs                 = {}", r.total_paid_reservoir_arcs);
        println!("  ending_reservoir_balance_arcs             = {}", r.ending_reservoir_balance_arcs);
        println!("  conservation_residual_arcs                = {}", r.conservation_residual_arcs);
        println!("  peak_reservoir_balance_mrd                = {:.4}", r.peak_reservoir_balance_mrd);
        println!("  [Post-Decay Years 31-100: Total Miner Income (Subsidy + Fees)]");
        println!("    control_total_income_cv                 = {:.4}", r.post_decay_control_total_income_cv);
        println!("    reservoir_total_income_cv               = {:.4}", r.post_decay_reservoir_total_income_cv);
        println!("    total_income_cv_reduction_pct           = {:.2}%", r.post_decay_total_income_cv_reduction_pct);
        println!("    control_fee_cv / reservoir_fee_cv       = {:.4} -> {:.4}", r.post_decay_control_fee_cv, r.post_decay_reservoir_fee_cv);
        println!("    fee_sniping_ratio (max single blk)      = {:.4}", r.post_decay_fee_sniping_ratio);
        println!("    max_shortfall_<2.00_MRD (ctrl -> resv)  = {} -> {} blocks", r.max_shortfall_below_2_00_mrd_control_blocks, r.max_shortfall_below_2_00_mrd_reservoir_blocks);
        println!("    max_shortfall_<1.50_MRD (ctrl -> resv)  = {} -> {} blocks", r.max_shortfall_below_1_50_mrd_control_blocks, r.max_shortfall_below_1_50_mrd_reservoir_blocks);
        println!("    1pct_miner_weekly_cv (ctrl -> resv)     = {:.4} -> {:.4}", r.small_miner_1pct_weekly_cv_control, r.small_miner_1pct_weekly_cv_reservoir);
        println!("    1pct_miner_worst_week_mrd (ctrl -> resv)= {:.2} -> {:.2}", r.small_miner_1pct_worst_week_mrd_control, r.small_miner_1pct_worst_week_mrd_reservoir);
        println!("    1pct_vs_40pct_per_block_ratio (resv)    = {:.4}\n", r.small_vs_dominant_per_block_ratio_reservoir);
    }

    println!("=== PARAMETER SENSITIVITY SWEEP (Years 50-60 = 5,256,000 Continuous Blocks, Normal 1.0x) ===");
    println!("Share% | Divisor | Ctrl_TotCV | Resv_TotCV | TotCV_Red% | SnipeRatio | 40%WashLoss% | Shortfall<2MRD | PeakBal(MRD) | Res");
    for row in run_parameter_sensitivity_sweep(1.0) {
        println!(
            "{:>5}% | {:>7} | {:>10.4} | {:>10.4} | {:>9.2}% | {:>10.4} | {:>11.2}% | {:>14} | {:>12.2} | {}",
            row.immediate_share_bps / 100,
            row.drip_divisor,
            row.total_income_cv_control,
            row.total_income_cv_reservoir,
            row.total_income_cv_reduction_pct,
            row.fee_sniping_ratio,
            row.self_wash_net_loss_at_40pct_pool_pct,
            row.max_shortfall_below_2_00_mrd_blocks,
            row.peak_reservoir_balance_mrd,
            row.conservation_residual_arcs
        );
    }
}
