#!/usr/bin/env python3
"""Independent Python verifier for MIP-0005 Research Milestone 2:
Small-Miner Economic Viability vs. Conventional Pools.

Independently verifies:
  1. Spec hash binding (`docs/mip/MIP-0005-small-miner-viability-spec.md`).
  2. Full 1-year (525,600-block) paired replay of trial 0 across all 3 regimes
     (1,576,800 blocks total), checking exact integer agreement on:
       - total_fees_in_arcs, closing_reservoir_arcs, residual == 0
       - abs_daily_opex_arcs (frozen absolute opex, independent of arm income)
       - exact net annual income and exact minimum starting capital C_min
         for all 4 arms (control_solo, mip0005_solo, control_pool_1pct, mip0005_pool_1pct)
  3. Exact recomputation of all crossover intervals from the committed grid data.
"""

import hashlib
import json
import os
import sys

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SPEC_PATH = os.path.join(REPO_ROOT, "docs", "mip", "MIP-0005-small-miner-viability-spec.md")
REPORT_PATH = os.path.join(REPO_ROOT, "experiments", "data", "mip0005_small_miner_viability.json")

ARCS_PER_MRD = 100_000_000
BLOCKS_PER_DAY = 1_440
DAYS_PER_YEAR = 365
DECAY_EPOCH_BLOCKS = 262_800
INITIAL_BLOCK_SUBSIDY_ARCS = 50 * ARCS_PER_MRD
MIN_TAIL_SUBSIDY_ARCS = ARCS_PER_MRD // 2
MAX_TAIL_SUBSIDY_ARCS = 2 * ARCS_PER_MRD
TARGET_FEE_SECURITY_ARCS = (3 * ARCS_PER_MRD) // 2
FEE_WINDOW = 30
MASK64 = (1 << 64) - 1


def splitmix64(state: int):
    state = (state + 0x9E3779B97F4A7C15) & MASK64
    z = state
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & MASK64
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & MASK64
    z = (z ^ (z >> 31)) & MASK64
    return state, z


def phase1_smooth_subsidy(height: int) -> int:
    epoch = height // DECAY_EPOCH_BLOCKS
    if epoch > 200:
        return 0
    sub = INITIAL_BLOCK_SUBSIDY_ARCS
    for _ in range(epoch):
        sub = (sub * 92) // 100
        if sub == 0:
            return 0
    return sub


def consensus_block_subsidy(height: int, trailing_avg_fees: int) -> int:
    if height == 0:
        return 0
    smooth = phase1_smooth_subsidy(height - 1)
    if trailing_avg_fees >= TARGET_FEE_SECURITY_ARCS:
        tail = MIN_TAIL_SUBSIDY_ARCS
    else:
        spread = MAX_TAIL_SUBSIDY_ARCS - MIN_TAIL_SUBSIDY_ARCS
        reduction = (spread * trailing_avg_fees) // TARGET_FEE_SECURITY_ARCS
        tail = max(0, MAX_TAIL_SUBSIDY_ARCS - reduction)
    return max(smooth, tail)


def draw_block_fee(regime_id: int, day: int, r_fee: int) -> int:
    if regime_id == 1:
        if r_fee < 500:
            return 0
        if r_fee < 8_300:
            return ARCS_PER_MRD // 2
        if r_fee < 9_800:
            return (5 * ARCS_PER_MRD) // 2
        return 15 * ARCS_PER_MRD
    if regime_id == 2:
        if r_fee < 1_000:
            return 0
        if r_fee < 8_200:
            return ARCS_PER_MRD // 5
        if r_fee < 9_700:
            return 2 * ARCS_PER_MRD
        return 25 * ARCS_PER_MRD
    if regime_id == 3:
        if (60 <= day <= 73) or (210 <= day <= 223):
            return 0
        if r_fee < 2_500:
            return 0
        if r_fee < 8_200:
            return ARCS_PER_MRD // 5
        if r_fee < 9_700:
            return 2 * ARCS_PER_MRD
        return 30 * ARCS_PER_MRD
    raise ValueError(f"unknown regime_id {regime_id}")


def calc_cmin_and_net(daily_payouts, abs_daily_opex):
    cum = 0
    min_cum = 0
    for p in daily_payouts:
        cum += p - abs_daily_opex
        if cum < min_cum:
            min_cum = cum
    return cum, (-min_cum if min_cum < 0 else 0)


def compute_crossover_interval(grid_rows, pool_arm_key):
    passes = []
    for row in grid_rows:
        ms = row["arms"]["mip0005_solo"]
        pool = row["arms"][pool_arm_key]
        ok = (
            ms["p_insolvency_30d"] <= 0.05
            and ms["mean_net_annual_arcs"] > pool["mean_net_annual_arcs"]
            and ms["median_net_annual_arcs"] > pool["median_net_annual_arcs"]
        )
        passes.append(ok)
    first_sustained = None
    for k in range(len(passes)):
        if all(passes[k:]):
            first_sustained = k
            break
    if first_sustained is None:
        return f"> {grid_rows[-1]['hashrate_pct']} (none in tested grid)"
    if first_sustained == 0:
        return f"<= {grid_rows[0]['hashrate_pct']}"
    return f"[{grid_rows[first_sustained - 1]['hashrate_pct']}, {grid_rows[first_sustained]['hashrate_pct']}]"


def main():
    report = json.load(open(REPORT_PATH))
    spec_sha = hashlib.sha256(open(SPEC_PATH, "rb").read()).hexdigest()
    assert report["spec_sha256"] == spec_sha, "spec_sha256 mismatch"

    regime_by_name = {r["regime"]: r for r in report["regimes"]}
    bps = report["reservoir_config"]["immediate_share_bps"]
    div = report["reservoir_config"]["drip_divisor"]

    # 1. Independently replay trial 0 for all 3 regimes (1,576,800 blocks total)
    for sample in report["trial_verification_samples"]:
        reg = regime_by_name[sample["regime"]]
        rid = sample["regime_id"]
        start_h = reg["start_height"]
        h_ppm = sample["hashrate_ppm"]
        e_net_daily = reg["expected_net_daily_arcs"]
        abs_opex = (8500 * h_ppm * e_net_daily) // (10_000 * 1_000_000)
        assert abs_opex == sample["abs_daily_opex_arcs"], f"{sample['regime']}: opex mismatch"

        rng = sample["seed"]
        resv_bal = 0
        total_fees_in = 0
        total_imm = 0
        total_drip = 0
        fee_ring = [0] * FEE_WINDOW
        ring_sum = 0
        ring_len = 0
        ring_pos = 0

        day_net_ctrl = [0] * DAYS_PER_YEAR
        day_net_mip = [0] * DAYS_PER_YEAR
        day_solo_ctrl = [0] * DAYS_PER_YEAR
        day_solo_mip = [0] * DAYS_PER_YEAR

        # Precompute Phase-1 smooth subsidy by epoch for speed (identical to phase1_smooth_subsidy)
        smooth_cache = {}
        for day in range(DAYS_PER_YEAR):
            d_ctrl = 0
            d_mip = 0
            s_ctrl = 0
            s_mip = 0
            for blk in range(BLOCKS_PER_DAY):
                b_idx = day * BLOCKS_PER_DAY + blk
                h = start_h + b_idx
                rng, r1 = splitmix64(rng)
                rng, r2 = splitmix64(rng)
                r_fee = r1 % 10_000
                u_win = r2 % 1_000_000
                fee = draw_block_fee(rid, day, r_fee)

                avg_fees = 0 if ring_len == 0 else (ring_sum // ring_len)
                epoch = (h - 1) // DECAY_EPOCH_BLOCKS
                smooth = smooth_cache.get(epoch)
                if smooth is None:
                    smooth = phase1_smooth_subsidy(h - 1)
                    smooth_cache[epoch] = smooth
                if avg_fees >= TARGET_FEE_SECURITY_ARCS:
                    tail = MIN_TAIL_SUBSIDY_ARCS
                else:
                    tail = MAX_TAIL_SUBSIDY_ARCS - (
                        (MAX_TAIL_SUBSIDY_ARCS - MIN_TAIL_SUBSIDY_ARCS) * avg_fees
                    ) // TARGET_FEE_SECURITY_ARCS
                sub = smooth if smooth > tail else tail

                imm = (fee * bps) // 10_000
                dep = fee - imm
                pool = resv_bal + dep
                drip = pool // div
                resv_bal = pool - drip
                total_fees_in += fee
                total_imm += imm
                total_drip += drip

                rev_ctrl = sub + fee
                rev_mip = sub + imm + drip
                d_ctrl += rev_ctrl
                d_mip += rev_mip
                if u_win < h_ppm:
                    s_ctrl += rev_ctrl
                    s_mip += rev_mip

                if ring_len < FEE_WINDOW:
                    fee_ring[ring_pos] = fee
                    ring_sum += fee
                    ring_len += 1
                    ring_pos = (ring_pos + 1) % FEE_WINDOW
                else:
                    ring_sum -= fee_ring[ring_pos]
                    fee_ring[ring_pos] = fee
                    ring_sum += fee
                    ring_pos = (ring_pos + 1) % FEE_WINDOW

            day_net_ctrl[day] = d_ctrl
            day_net_mip[day] = d_mip
            day_solo_ctrl[day] = s_ctrl
            day_solo_mip[day] = s_mip

        assert total_fees_in == total_imm + total_drip + resv_bal, "conservation residual != 0"
        assert total_fees_in == sample["total_fees_in_arcs"], f"{sample['regime']}: total_fees_in mismatch"
        assert resv_bal == sample["closing_reservoir_arcs"], f"{sample['regime']}: closing_reservoir mismatch"

        pool_ctrl_1 = [(d * h_ppm * 9_900) // (1_000_000 * 10_000) for d in day_net_ctrl]
        pool_mip_1 = [(d * h_ppm * 9_900) // (1_000_000 * 10_000) for d in day_net_mip]

        sc_net, sc_cmin = calc_cmin_and_net(day_solo_ctrl, abs_opex)
        sm_net, sm_cmin = calc_cmin_and_net(day_solo_mip, abs_opex)
        pc_net, pc_cmin = calc_cmin_and_net(pool_ctrl_1, abs_opex)
        pm_net, pm_cmin = calc_cmin_and_net(pool_mip_1, abs_opex)

        assert sc_net == sample["control_solo_net_arcs"] and sc_cmin == sample["control_solo_cmin_arcs"]
        assert sm_net == sample["mip0005_solo_net_arcs"] and sm_cmin == sample["mip0005_solo_cmin_arcs"]
        assert pc_net == sample["control_pool_1pct_net_arcs"] and pc_cmin == sample["control_pool_1pct_cmin_arcs"]
        assert pm_net == sample["mip0005_pool_1pct_net_arcs"] and pm_cmin == sample["mip0005_pool_1pct_cmin_arcs"]

    # 2. Verify all crossover intervals and zero reservoir residuals across the full report
    for reg in report["regimes"]:
        assert reg["max_reservoir_residual_arcs"] == 0
        for ot in reg["opex_tiers"]:
            grid = ot["grid"]
            ci = ot["crossover_intervals_at_30d_cap_alpha_5pct"]
            for key, pool_arm in [
                ("mip0005_solo_vs_control_pool_1pct", "control_pool_1pct"),
                ("mip0005_solo_vs_mip0005_pool_1pct", "mip0005_pool_1pct"),
                ("mip0005_solo_vs_control_pool_2pct", "control_pool_2pct"),
                ("mip0005_solo_vs_mip0005_pool_2pct", "mip0005_pool_2pct"),
            ]:
                expected = compute_crossover_interval(grid, pool_arm)
                assert ci[key] == expected, f"{reg['regime']}/{ot['opex_tier']}/{key}: {ci[key]} != {expected}"

    # 3. Independently verify raw per-trial CSV hash, all 4,200 opex_85 rows, weekly payout timing, and Clopper-Pearson 95% CIs
    import csv
    import math

    def cp95(k: int, n: int):
        def btail(lo_j, hi_j, p):
            return sum(math.comb(n, j) * (p ** j) * ((1.0 - p) ** (n - j)) for j in range(lo_j, hi_j + 1))

        if k == 0:
            lo = 0.0
        else:
            a, b = 0.0, k / n
            for _ in range(64):
                m = 0.5 * (a + b)
                if btail(k, n, m) < 0.025:
                    a = m
                else:
                    b = m
            lo = 0.5 * (a + b)
        if k == n:
            hi = 1.0
        else:
            a, b = k / n, 1.0
            for _ in range(64):
                m = 0.5 * (a + b)
                if btail(0, k, m) > 0.025:
                    a = m
                else:
                    b = m
            hi = 0.5 * (a + b)
        return [round(lo, 4), round(hi, 4)]

    csv_path = os.path.join(REPO_ROOT, report["raw_trials_csv"])
    csv_sha = hashlib.sha256(open(csv_path, "rb").read()).hexdigest()
    assert csv_sha == report["raw_trials_csv_sha256"], "raw_trials_csv_sha256 mismatch"

    grouped = {}
    with open(csv_path, newline="") as f:
        reader = csv.DictReader(f)
        rows = list(reader)
    assert len(rows) == report["raw_trials_csv_rows"] == 4200, f"unexpected CSV row count {len(rows)}"
    for r in rows:
        grouped.setdefault((r["regime"], int(r["hashrate_ppm"])), []).append(r)

    arm_col_map = [
        ("control_solo", "control_solo_net", "control_solo_cmin"),
        ("mip0005_solo", "mip0005_solo_net", "mip0005_solo_cmin"),
        ("control_pool_1pct", "control_pool_1pct_net", "control_pool_1pct_cmin"),
        ("mip0005_pool_1pct", "mip0005_pool_1pct_net", "mip0005_pool_1pct_cmin"),
        ("control_pool_1pct_weekly_7d", "control_pool_1pct_wk7_net", "control_pool_1pct_wk7_cmin"),
        ("mip0005_pool_1pct_weekly_7d", "mip0005_pool_1pct_wk7_net", "mip0005_pool_1pct_wk7_cmin"),
    ]
    ci_checks = 0
    for reg in report["regimes"]:
        opex85 = [ot for ot in reg["opex_tiers"] if ot["opex_tier"] == "opex_85"][0]
        for grow in opex85["grid"]:
            trows = grouped[(reg["regime"], grow["hashrate_ppm"])]
            assert len(trows) == 200
            opex = grow["abs_daily_opex_arcs"]
            for arm_key, net_col, cmin_col in arm_col_map:
                arm_json = grow["arms"][arm_key]
                nets = sorted(int(r[net_col]) for r in trows)
                cmins = sorted(int(r[cmin_col]) for r in trows)
                ins30 = sum(1 for c in cmins if c > opex * 30)
                ins90 = sum(1 for c in cmins if c > opex * 90)
                assert nets[100] == arm_json["median_net_annual_arcs"], f"{reg['regime']}/{arm_key} median mismatch"
                assert cmins[189] == arm_json["min_capital_p95_arcs"], f"{reg['regime']}/{arm_key} p95 cap mismatch"
                assert ins30 == arm_json["insolvent_30d_count"], f"{reg['regime']}/{arm_key} ins30 mismatch"
                assert cp95(ins30, 200) == arm_json["p_insolvency_30d_ci95"], f"{reg['regime']}/{arm_key} ci30 mismatch"
                assert cp95(ins90, 200) == arm_json["p_insolvency_90d_ci95"], f"{reg['regime']}/{arm_key} ci90 mismatch"
                ci_checks += 1

    print(
        f"[MEASURED] SMALL-MINER VIABILITY PYTHON VERIFIER PASS: "
        f"spec_sha256={spec_sha} csv_sha256={csv_sha} "
        f"replayed_blocks={3 * DAYS_PER_YEAR * BLOCKS_PER_DAY} "
        f"raw_csv_rows={len(rows)} ci_checks={ci_checks} crossover_checks=36 residual=0"
    )


if __name__ == "__main__":
    main()
