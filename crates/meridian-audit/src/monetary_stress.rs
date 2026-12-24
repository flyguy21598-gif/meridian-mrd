//! Correlated fee-demand / key-loss 100-year stress suite for HybridBoundedTail (0.50-2.00 MRD/block).
use crate::common::*;
use meridian_monetary::{
    consensus_block_subsidy, phase1_smooth_subsidy, ARCS_PER_MRD, BLOCKS_PER_YEAR,
    MAX_TAIL_SUBSIDY_ARCS, MIN_TAIL_SUBSIDY_ARCS, TARGET_FEE_SECURITY_ARCS,
};
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
use rand::Rng;
use serde_json::json;
use std::io::Write;

fn std_normal(rng: &mut ChaCha20Rng) -> f64 {
    let u1: f64 = rng.gen::<f64>().max(1e-12);
    let u2: f64 = rng.gen::<f64>();
    (-2.0 * u1.ln()).sqrt() * (2.0 * std::f64::consts::PI * u2).cos()
}

struct RunOut {
    y100_security_budget_pct: f64,
    y100_fixed_security_budget_pct: f64,
    max_inflation_after_y25_pct: f64,
    min_security_budget_pct: f64,
    y100_active_supply_mrd: f64,
    y100_total_supply_mrd: f64,
    tail_bound_violations: u64,
}

fn simulate_one(rho: f64, fee_mult: f64, base_loss: f64, seed: u64) -> RunOut {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let phi = 0.7f64;
    let sigma = 0.35f64;
    let mut z_fee = 0.0f64;
    let mut z_loss = 0.0f64;

    let mut total_supply_arcs: u128 = 0;
    let mut fixed_supply_arcs: u128 = 0;
    let mut active_supply_arcs: f64 = 0.0;
    let mut max_inf_after_25 = 0.0f64;
    let mut min_sec_budget = f64::INFINITY;
    let mut y100_sec = 0.0f64;
    let mut y100_fixed_sec = 0.0f64;
    let mut violations = 0u64;

    for year in 1..=100u64 {
        let e1 = std_normal(&mut rng);
        let e2 = rho * e1 + (1.0 - rho * rho).max(0.0).sqrt() * std_normal(&mut rng);
        z_fee = phi * z_fee + sigma * e1;
        z_loss = phi * z_loss + sigma * e2;

        // Correlated fee demand (base 1.50 MRD/block * fee_mult * exp(shock))
        let avg_fees_arcs = ((TARGET_FEE_SECURITY_ARCS as f64) * fee_mult * z_fee.exp())
            .clamp(0.0, (50 * ARCS_PER_MRD) as f64) as u64;
        // Correlated annual key-loss fraction
        let loss_rate = (base_loss * z_loss.exp()).clamp(0.0, 0.05);

        // Sample 12 monthly steps per year using exact consensus_block_subsidy
        let blocks_per_step = BLOCKS_PER_YEAR / 12;
        let mut annual_issuance_arcs: u128 = 0;
        let mut annual_fixed_issuance: u128 = 0;
        let mut annual_fees_arcs: u128 = 0;

        for step in 0..12u64 {
            let h = (year - 1) * BLOCKS_PER_YEAR + step * blocks_per_step + 1;
            let sub = consensus_block_subsidy(h, avg_fees_arcs);
            let p1 = phase1_smooth_subsidy(h - 1);
            // Verify hard tail bounds whenever Phase 1 has decayed below MAX_TAIL
            if p1 <= MAX_TAIL_SUBSIDY_ARCS {
                if sub < MIN_TAIL_SUBSIDY_ARCS || sub > MAX_TAIL_SUBSIDY_ARCS {
                    violations += 1;
                }
            }
            annual_issuance_arcs += (sub as u128) * (blocks_per_step as u128);
            annual_fixed_issuance += (p1 as u128) * (blocks_per_step as u128);
            annual_fees_arcs += (avg_fees_arcs as u128) * (blocks_per_step as u128);
        }

        let prev_supply = total_supply_arcs.max(1);
        total_supply_arcs += annual_issuance_arcs;
        fixed_supply_arcs += annual_fixed_issuance;
        active_supply_arcs = active_supply_arcs * (1.0 - loss_rate) + (annual_issuance_arcs as f64);

        let inflation_pct = (annual_issuance_arcs as f64 / prev_supply as f64) * 100.0;
        let sec_budget_pct = ((annual_issuance_arcs + annual_fees_arcs) as f64 / total_supply_arcs as f64) * 100.0;
        let fixed_sec_pct = ((annual_fixed_issuance + annual_fees_arcs) as f64 / fixed_supply_arcs.max(1) as f64) * 100.0;

        if year > 25 {
            max_inf_after_25 = max_inf_after_25.max(inflation_pct);
            min_sec_budget = min_sec_budget.min(sec_budget_pct);
        }
        if year == 100 {
            y100_sec = sec_budget_pct;
            y100_fixed_sec = fixed_sec_pct;
        }
    }

    RunOut {
        y100_security_budget_pct: y100_sec,
        y100_fixed_security_budget_pct: y100_fixed_sec,
        max_inflation_after_y25_pct: max_inf_after_25,
        min_security_budget_pct: min_sec_budget,
        y100_active_supply_mrd: active_supply_arcs / ARCS_PER_MRD as f64,
        y100_total_supply_mrd: total_supply_arcs as f64 / ARCS_PER_MRD as f64,
        tail_bound_violations: violations,
    }
}

fn run_grid(seeds: usize) -> (Vec<serde_json::Value>, String, u64) {
    let rhos = [-0.8f64, -0.4, 0.0, 0.4, 0.8];
    let fee_mults = [0.05f64, 0.1, 0.5, 1.0];
    let losses = [0.0025f64, 0.01];
    let mut cells = Vec::new();
    let mut csv = String::from("rho,fee_mult,base_loss,seeds,y100_sec_p5,y100_sec_p50,y100_sec_p95,y100_fixed_sec_p50,max_inf_after_y25_p95,min_sec_p5,y100_active_mrd_p50,y100_total_mrd_p50,tail_violations\n");
    let mut total_violations = 0u64;

    for (ri, &rho) in rhos.iter().enumerate() {
        for (fi, &fm) in fee_mults.iter().enumerate() {
            for (li, &bl) in losses.iter().enumerate() {
                let mut y100_sec = Vec::with_capacity(seeds);
                let mut y100_fsec = Vec::with_capacity(seeds);
                let mut max_inf = Vec::with_capacity(seeds);
                let mut min_sec = Vec::with_capacity(seeds);
                let mut active = Vec::with_capacity(seeds);
                let mut total = Vec::with_capacity(seeds);
                let mut viol = 0u64;
                for s in 0..seeds {
                    let seed = 0x4D52_4400_0000_0000u64
                        ^ ((ri as u64) << 40)
                        ^ ((fi as u64) << 32)
                        ^ ((li as u64) << 24)
                        ^ (s as u64 + 1);
                    let r = simulate_one(rho, fm, bl, seed);
                    y100_sec.push(r.y100_security_budget_pct);
                    y100_fsec.push(r.y100_fixed_security_budget_pct);
                    max_inf.push(r.max_inflation_after_y25_pct);
                    min_sec.push(r.min_security_budget_pct);
                    active.push(r.y100_active_supply_mrd);
                    total.push(r.y100_total_supply_mrd);
                    viol += r.tail_bound_violations;
                }
                total_violations += viol;
                y100_sec.sort_by(|a, b| a.partial_cmp(b).unwrap());
                y100_fsec.sort_by(|a, b| a.partial_cmp(b).unwrap());
                max_inf.sort_by(|a, b| a.partial_cmp(b).unwrap());
                min_sec.sort_by(|a, b| a.partial_cmp(b).unwrap());
                active.sort_by(|a, b| a.partial_cmp(b).unwrap());
                total.sort_by(|a, b| a.partial_cmp(b).unwrap());

                let (s5, s50, s95) = (pct(&y100_sec, 0.05), pct(&y100_sec, 0.50), pct(&y100_sec, 0.95));
                let fs50 = pct(&y100_fsec, 0.50);
                let mi95 = pct(&max_inf, 0.95);
                let ms5 = pct(&min_sec, 0.05);
                let act50 = pct(&active, 0.50);
                let tot50 = pct(&total, 0.50);

                csv.push_str(&format!(
                    "{rho:.2},{fm:.2},{bl:.4},{seeds},{s5:.6},{s50:.6},{s95:.6},{fs50:.6},{mi95:.6},{ms5:.6},{act50:.2},{tot50:.2},{viol}\n"
                ));
                cells.push(json!({
                    "rho": rho, "fee_mult": fm, "base_loss": bl, "seeds": seeds,
                    "y100_security_budget_pct": {"p5": s5, "p50": s50, "p95": s95},
                    "y100_fixed_security_budget_pct_p50": fs50,
                    "max_inflation_after_y25_pct_p95": mi95,
                    "min_security_budget_after_y25_pct_p5": ms5,
                    "y100_active_supply_mrd_p50": act50,
                    "y100_total_supply_mrd_p50": tot50,
                    "tail_bound_violations": viol,
                }));
            }
        }
    }
    (cells, csv, total_violations)
}

pub fn run(out_json: &str, out_csv: &str, seeds: usize) {
    let (cells1, csv1, viol1) = run_grid(seeds);
    let (_, csv2, _) = run_grid(seeds);
    let d1 = sha256_hex(csv1.as_bytes());
    let d2 = sha256_hex(csv2.as_bytes());
    assert_eq!(d1, d2, "monetary stress simulation must be bit-identical across runs");

    if let Some(p) = std::path::Path::new(out_csv).parent() {
        std::fs::create_dir_all(p).unwrap();
    }
    let mut f = std::fs::File::create(out_csv).unwrap();
    f.write_all(csv1.as_bytes()).unwrap();
    println!("wrote {out_csv}");

    let worst_min_sec = cells1
        .iter()
        .map(|c| c["min_security_budget_after_y25_pct_p5"].as_f64().unwrap())
        .fold(f64::INFINITY, f64::min);
    let worst_fixed_sec = cells1
        .iter()
        .map(|c| c["y100_fixed_security_budget_pct_p50"].as_f64().unwrap())
        .fold(f64::INFINITY, f64::min);
    let worst_max_inf = cells1
        .iter()
        .map(|c| c["max_inflation_after_y25_pct_p95"].as_f64().unwrap())
        .fold(0.0f64, f64::max);

    write_json(out_json, &json!({
        "binary_sha256": binary_sha256(),
        "total_grid_cells": cells1.len(),
        "seeds_per_cell": seeds,
        "total_100yr_runs": cells1.len() * seeds,
        "ar1_phi": 0.7,
        "tail_bounds_arcs": {"min": MIN_TAIL_SUBSIDY_ARCS, "max": MAX_TAIL_SUBSIDY_ARCS, "target_fee": TARGET_FEE_SECURITY_ARCS},
        "total_tail_bound_violations": viol1,
        "double_run_csv_sha256": d1,
        "reproducible_bit_identical": d1 == d2,
        "summary": {
            "worst_case_hybrid_min_security_budget_after_y25_p5_pct": worst_min_sec,
            "worst_case_fixed_y100_security_budget_p50_pct": worst_fixed_sec,
            "worst_case_hybrid_max_inflation_after_y25_p95_pct": worst_max_inf,
        },
        "cells": cells1,
    }));
}
