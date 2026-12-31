use meridian_monetary::reservoir::{
    compare_control_vs_reservoir, generate_bursty_fee_series, run_100yr_reservoir_comparison,
    ReservoirConfig,
};

fn main() {
    let cfg = ReservoirConfig::default();
    println!("=== MIP-0005 Quantitative Simulation Report ===");
    println!(
        "Config: immediate_share_bps={} ({}%), drip_divisor={} (~{:.3}%/block)\n",
        cfg.immediate_share_bps,
        cfg.immediate_share_bps as f64 / 100.0,
        cfg.drip_divisor,
        100.0 / cfg.drip_divisor as f64
    );

    for (name, mult, seed) in [
        ("Normal Demand (1.0x, 10k blocks)", 1.0, 42u64),
        ("Prolonged Low-Fee Drought (0.1x, 10k blocks)", 0.1, 99u64),
    ] {
        let fees = generate_bursty_fee_series(10_000, mult, seed);
        let s = compare_control_vs_reservoir(name, &fees, &cfg);
        println!("Scenario: {}", s.scenario);
        println!("  total_fees_in_arcs           = {}", s.total_fees_in_arcs);
        println!("  total_paid_reservoir_arcs    = {}", s.total_paid_reservoir_arcs);
        println!("  ending_reservoir_balance     = {}", s.ending_reservoir_balance_arcs);
        println!("  conservation_residual_arcs   = {}", s.conservation_residual_arcs);
        println!("  control_fee_cv               = {:.4}", s.control_fee_cv);
        println!("  reservoir_fee_cv             = {:.4}", s.reservoir_fee_cv);
        println!("  variance_reduction_pct       = {:.2}%", s.variance_reduction_pct);
        println!("  fee_sniping_incentive_ratio  = {:.4}", s.fee_sniping_incentive_ratio);
        println!("  control_min_drought_fee_arcs = {}", s.control_min_drought_fee_arcs);
        println!("  reservoir_min_drought_arcs   = {}\n", s.reservoir_min_drought_fee_arcs);
    }

    for (label, mult) in [("100-Year Normal (1.0x)", 1.0), ("100-Year Low-Fee (0.1x)", 0.1)] {
        let rows = run_100yr_reservoir_comparison(mult, &cfg);
        println!("=== {label} Milestones ===");
        println!("Year | Height | Subsidy(MRD) | Ctrl_CV | Resv_CV | Ctrl_Rev | Resv_Rev | Resv_Bal(MRD) | Residual");
        for y in [1usize, 10, 25, 50, 75, 100] {
            let r = &rows[y - 1];
            println!(
                "{:>4} | {:>8} | {:>12.4} | {:>7.3} | {:>7.3} | {:>8.4} | {:>8.4} | {:>13.4} | {}",
                r.year,
                r.block_height,
                r.subsidy_arcs as f64 / 1e8,
                r.control_fee_cv,
                r.reservoir_fee_cv,
                r.total_miner_revenue_control_mrd,
                r.total_miner_revenue_reservoir_mrd,
                r.reservoir_balance_mrd,
                r.conservation_residual_arcs
            );
        }
        println!();
    }
}
