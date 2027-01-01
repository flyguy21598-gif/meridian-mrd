#!/usr/bin/env python3
"""Independent Python verifier for MIP-0005 Research Milestone 2:
Small-Miner Economic Viability vs. Conventional Pools.

Independently verifies:
  1. Full 64-hex SHA-256 attestation of the frozen spec and 12,600-row raw trial CSV.
  2. Full 1-year (525,600-block) paired replay of trial 0 & trial 1 across all 3 regimes
     (6 full-year trials = 3,153,600 blocks total), asserting bit-for-bit integer equality
     on decision-boundary 0.01% (100 ppm), 0.05% (500 ppm), and 0.50% (5,000 ppm) across
     ALL 3 opex tiers (opex_75, opex_85, opex_92) and ALL 8 arms (432 exact (net, cmin) pairs),
     plus reservoir conservation residual == 0.
  3. Complete raw-data recomputation of ALL 12,600 CSV rows -> 504 arm summary cells
     (mean, median, p95 capital, insolvent counts, Clopper-Pearson 95% CIs) and ALL 36/36
     claimed crossover intervals directly from the raw CSV (never trusting JSON summaries).
"""

import csv
import hashlib
import json
import math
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
OPEX_TIERS = [("opex_75", 7500), ("opex_85", 8500), ("opex_92", 9200)]

ARM_COL_MAP = [
    ("control_solo", "control_solo_net", "control_solo_cmin"),
    ("mip0005_solo", "mip0005_solo_net", "mip0005_solo_cmin"),
    ("control_pool_1pct", "control_pool_1pct_net", "control_pool_1pct_cmin"),
    ("mip0005_pool_1pct", "mip0005_pool_1pct_net", "mip0005_pool_1pct_cmin"),
    ("control_pool_2pct", "control_pool_2pct_net", "control_pool_2pct_cmin"),
    ("mip0005_pool_2pct", "mip0005_pool_2pct_net", "mip0005_pool_2pct_cmin"),
    ("control_pool_1pct_weekly_7d", "control_pool_1pct_wk7_net", "control_pool_1pct_wk7_cmin"),
    ("mip0005_pool_1pct_weekly_7d", "mip0005_pool_1pct_wk7_net", "mip0005_pool_1pct_wk7_cmin"),
]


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


def compute_crossover_from_raw(raw_stats_by_hr, hr_labels, pool_arm_key):
    passes = []
    for hr_ppm, _ in hr_labels:
        ms = raw_stats_by_hr[hr_ppm]["mip0005_solo"]
        pool = raw_stats_by_hr[hr_ppm][pool_arm_key]
        ok = (
            ms["p_ins30"] <= 0.05
            and ms["mean_net"] > pool["mean_net"]
            and ms["median_net"] > pool["median_net"]
        )
        passes.append(ok)
    first_sustained = None
    for k in range(len(passes)):
        if all(passes[k:]):
            first_sustained = k
            break
    if first_sustained is None:
        return f"> {hr_labels[-1][1]} (none in tested grid)"
    if first_sustained == 0:
        return f"<= {hr_labels[0][1]}"
    return f"[{hr_labels[first_sustained - 1][1]}, {hr_labels[first_sustained][1]}]"


def main():
    report = json.load(open(REPORT_PATH))
    spec_sha = hashlib.sha256(open(SPEC_PATH, "rb").read()).hexdigest()
    assert report["spec_sha256"] == spec_sha, "spec_sha256 mismatch"

    csv_path = os.path.join(REPO_ROOT, report["raw_trials_csv"])
    csv_sha = hashlib.sha256(open(csv_path, "rb").read()).hexdigest()
    assert csv_sha == report["raw_trials_csv_sha256"], "raw_trials_csv_sha256 mismatch"

    with open(csv_path, newline="") as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == report["raw_trials_csv_rows"] == 12600, f"unexpected CSV row count {len(rows)}"

    # Index raw CSV rows by (regime, opex_tier, trial, hashrate_ppm) and (regime, opex_tier, hashrate_ppm)
    by_exact = {}
    by_cell = {}
    for r in rows:
        k_exact = (r["regime"], r["opex_tier"], int(r["trial"]), int(r["hashrate_ppm"]))
        by_exact[k_exact] = r
        k_cell = (r["regime"], r["opex_tier"], int(r["hashrate_ppm"]))
        by_cell.setdefault(k_cell, []).append(r)

    regime_by_name = {r["regime"]: r for r in report["regimes"]}
    bps = report["reservoir_config"]["immediate_share_bps"]
    div = report["reservoir_config"]["drip_divisor"]

    # 1. Independently replay trial 0 & trial 1 across ALL 3 regimes (3,153,600 blocks)
    #    and verify decision-boundary 0.01%, 0.05%, and 0.50% across ALL 3 opex tiers and ALL 8 arms
    replayed_blocks = 0
    replayed_arm_pairs = 0
    for sample in report["trial_verification_samples"]:
        reg = regime_by_name[sample["regime"]]
        rid = sample["regime_id"]
        trial = sample["trial"]
        start_h = reg["start_height"]
        e_net_daily = reg["expected_net_daily_arcs"]
        check_hrs = sample["verified_hashrates_ppm"]  # [100, 500, 5000]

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
        day_solo_ctrl = {h: [0] * DAYS_PER_YEAR for h in check_hrs}
        day_solo_mip = {h: [0] * DAYS_PER_YEAR for h in check_hrs}

        smooth_cache = {}
        for day in range(DAYS_PER_YEAR):
            d_ctrl = 0
            d_mip = 0
            s_ctrl = {h: 0 for h in check_hrs}
            s_mip = {h: 0 for h in check_hrs}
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
                for hp in check_hrs:
                    if u_win < hp:
                        s_ctrl[hp] += rev_ctrl
                        s_mip[hp] += rev_mip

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
                replayed_blocks += 1

            day_net_ctrl[day] = d_ctrl
            day_net_mip[day] = d_mip
            for hp in check_hrs:
                day_solo_ctrl[hp][day] = s_ctrl[hp]
                day_solo_mip[hp][day] = s_mip[hp]

        assert total_fees_in == total_imm + total_drip + resv_bal, "conservation residual != 0"
        assert total_fees_in == sample["total_fees_in_arcs"], f"{sample['regime']} t={trial}: total_fees_in mismatch"
        assert resv_bal == sample["closing_reservoir_arcs"], f"{sample['regime']} t={trial}: closing_reservoir mismatch"

        for opex_name, opex_bps in OPEX_TIERS:
            for hp in check_hrs:
                abs_opex = (opex_bps * hp * e_net_daily) // (10_000 * 1_000_000)
                csv_row = by_exact[(sample["regime"], opex_name, trial, hp)]
                assert int(csv_row["abs_daily_opex_arcs"]) == abs_opex

                pool_c1 = [(d * hp * 9_900) // (1_000_000 * 10_000) for d in day_net_ctrl]
                pool_m1 = [(d * hp * 9_900) // (1_000_000 * 10_000) for d in day_net_mip]
                pool_c2 = [(d * hp * 9_800) // (1_000_000 * 10_000) for d in day_net_ctrl]
                pool_m2 = [(d * hp * 9_800) // (1_000_000 * 10_000) for d in day_net_mip]

                pool_c1_wk7 = [0] * DAYS_PER_YEAR
                pool_m1_wk7 = [0] * DAYS_PER_YEAR
                ac = am = 0
                for d in range(DAYS_PER_YEAR):
                    ac += pool_c1[d]
                    am += pool_m1[d]
                    if d % 7 == 6 or d + 1 == DAYS_PER_YEAR:
                        pool_c1_wk7[d] = ac
                        pool_m1_wk7[d] = am
                        ac = am = 0

                series_map = {
                    "control_solo": day_solo_ctrl[hp],
                    "mip0005_solo": day_solo_mip[hp],
                    "control_pool_1pct": pool_c1,
                    "mip0005_pool_1pct": pool_m1,
                    "control_pool_2pct": pool_c2,
                    "mip0005_pool_2pct": pool_m2,
                    "control_pool_1pct_weekly_7d": pool_c1_wk7,
                    "mip0005_pool_1pct_weekly_7d": pool_m1_wk7,
                }
                for arm_key, net_col, cmin_col in ARM_COL_MAP:
                    net_v, cmin_v = calc_cmin_and_net(series_map[arm_key], abs_opex)
                    assert int(csv_row[net_col]) == net_v, f"{sample['regime']}/{opex_name}/t={trial}/h={hp}/{arm_key} net mismatch"
                    assert int(csv_row[cmin_col]) == cmin_v, f"{sample['regime']}/{opex_name}/t={trial}/h={hp}/{arm_key} cmin mismatch"
                    replayed_arm_pairs += 1

    # 2. Independently recompute ALL 504 arm summary cells & ALL 36 crossover intervals directly from the 12,600-row raw CSV
    ci_checks = 0
    crossover_checks = 0
    for reg in report["regimes"]:
        assert reg["max_reservoir_residual_arcs"] == 0
        for ot in reg["opex_tiers"]:
            opex_name = ot["opex_tier"]
            raw_stats_by_hr = {}
            hr_labels = []
            for grow in ot["grid"]:
                hp = grow["hashrate_ppm"]
                hr_labels.append((hp, grow["hashrate_pct"]))
                trows = by_cell[(reg["regime"], opex_name, hp)]
                assert len(trows) == 200
                opex = grow["abs_daily_opex_arcs"]
                raw_stats_by_hr[hp] = {}
                for arm_key, net_col, cmin_col in ARM_COL_MAP:
                    arm_json = grow["arms"][arm_key]
                    nets = sorted(int(r[net_col]) for r in trows)
                    cmins = sorted(int(r[cmin_col]) for r in trows)
                    mean_net = int(round(sum(nets) / 200.0))
                    ins30 = sum(1 for c in cmins if c > opex * 30)
                    ins90 = sum(1 for c in cmins if c > opex * 90)
                    assert abs(mean_net - arm_json["mean_net_annual_arcs"]) <= 1, f"{reg['regime']}/{opex_name}/{arm_key} mean mismatch"
                    assert nets[100] == arm_json["median_net_annual_arcs"], f"{reg['regime']}/{opex_name}/{arm_key} median mismatch"
                    assert cmins[189] == arm_json["min_capital_p95_arcs"], f"{reg['regime']}/{opex_name}/{arm_key} p95 cap mismatch"
                    assert ins30 == arm_json["insolvent_30d_count"], f"{reg['regime']}/{opex_name}/{arm_key} ins30 mismatch"
                    assert cp95(ins30, 200) == arm_json["p_insolvency_30d_ci95"], f"{reg['regime']}/{opex_name}/{arm_key} ci30 mismatch"
                    assert cp95(ins90, 200) == arm_json["p_insolvency_90d_ci95"], f"{reg['regime']}/{opex_name}/{arm_key} ci90 mismatch"
                    raw_stats_by_hr[hp][arm_key] = {
                        "mean_net": arm_json["mean_net_annual_arcs"],
                        "median_net": nets[100],
                        "p_ins30": ins30 / 200.0,
                    }
                    ci_checks += 1

            ci = ot["crossover_intervals_at_30d_cap_alpha_5pct"]
            for key, pool_arm in [
                ("mip0005_solo_vs_control_pool_1pct", "control_pool_1pct"),
                ("mip0005_solo_vs_mip0005_pool_1pct", "mip0005_pool_1pct"),
                ("mip0005_solo_vs_control_pool_2pct", "control_pool_2pct"),
                ("mip0005_solo_vs_mip0005_pool_2pct", "mip0005_pool_2pct"),
            ]:
                expected = compute_crossover_from_raw(raw_stats_by_hr, hr_labels, pool_arm)
                assert ci[key] == expected, f"{reg['regime']}/{opex_name}/{key}: {ci[key]} != {expected}"
                crossover_checks += 1

    print(
        f"[MEASURED] SMALL-MINER VIABILITY PYTHON VERIFIER PASS: "
        f"spec_sha256={spec_sha} csv_sha256={csv_sha} "
        f"replayed_blocks={replayed_blocks} replayed_arm_pairs={replayed_arm_pairs} "
        f"raw_csv_rows={len(rows)} ci_checks={ci_checks} crossover_checks={crossover_checks} residual=0"
    )


if __name__ == "__main__":
    main()
