#!/usr/bin/env python3
"""Independent Python verifier for MIP-0006 v3: Protocol-Native Work-Based Rewards.

Independently verifies:
  1. Tiny deterministic controls (144-block FIFO settlement + expiry, genuine fixed 7-day delay
     vs weekly batching without year-end forcing, fair Hypergeometric share-cap retention, and
     Clopper-Pearson 95% gate boundary: 3/200 PASS [0.0432 < 0.05] vs 4/200 FAIL [0.0504 >= 0.05]).
  2. Full 64-hex SHA-256 attestation of the frozen MIP-0006 v3 spec and 3,600-row holdout CSV.
  3. Exact coupled PoW + Hypergeometric cap + 144-block FIFO settlement/expiry replay on 6 untouched
     holdout trials (3,153,600 blocks), verifying bit-for-bit integer equality across all 3 calibrated
     opex tiers, both hashrates (0.01%, 0.05%), and all 8 arms (288 exact (net, cmin) pairs), plus
     cash_residual == 0 and obligation_residual == 0.
  4. Complete raw-CSV recomputation of all 144 holdout arm summaries and Clopper-Pearson 95% CIs,
     AND independent enforcement of BOTH the insolvency upper-bound gate (< 5.0%) AND the
     net-income gate vs control_pool_1pct at 0.01% calibrated opex_85.
"""

import bisect
import csv
import hashlib
import json
import math
import os
from collections import deque

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SPEC_PATH = os.path.join(REPO_ROOT, "docs", "mip", "MIP-0006-work-based-rewards-proposal.md")
REPORT_PATH = os.path.join(REPO_ROOT, "experiments", "data", "mip0006_work_rewards.json")

ARCS_PER_MRD = 100_000_000
BLOCKS_PER_DAY = 1_440
DAYS_PER_YEAR = 365
DECAY_EPOCH_BLOCKS = 262_800
INITIAL_BLOCK_SUBSIDY_ARCS = 50 * ARCS_PER_MRD
MIN_TAIL_SUBSIDY_ARCS = ARCS_PER_MRD // 2
MAX_TAIL_SUBSIDY_ARCS = 2 * ARCS_PER_MRD
TARGET_FEE_SECURITY_ARCS = (3 * ARCS_PER_MRD) // 2
FEE_WINDOW = 30
SETTLEMENT_WINDOW_BLOCKS = 144
MASK64 = (1 << 64) - 1
SHARE_SEED_XOR = 0x4D49503600000003
CDF_SCALE = 1_000_000_000_000

TARGET_HRS = [100, 500]
OPEX_TIERS = [("opex_75", 7500), ("opex_85", 8500), ("opex_92", 9200)]
ARM_COLS = [
    ("mip0005_solo", "mip0005_solo_net", None, "mip0005_solo_cmin"),
    ("control_pool_1pct", "control_pool_1pct_net", None, "control_pool_1pct_cmin"),
    ("control_pool_1pct_fixed_delay_7d", "control_pool_1pct_fix7d_net", "control_pool_1pct_fix7d_accrual", "control_pool_1pct_fix7d_cmin"),
    ("control_pool_1pct_weekly_7d", "control_pool_1pct_wk7_net", "control_pool_1pct_wk7_accrual", "control_pool_1pct_wk7_cmin"),
    ("mip0006_selected", "mip0006_sel_net", None, "mip0006_sel_cmin"),
    ("mip0006_selected_fixed_delay_7d", "mip0006_sel_fix7d_net", "mip0006_sel_fix7d_accrual", "mip0006_sel_fix7d_cmin"),
    ("mip0006_selected_weekly_7d", "mip0006_sel_wk7_net", "mip0006_sel_wk7_accrual", "mip0006_sel_wk7_cmin"),
    ("mip0006_selected_censor10pct", "mip0006_sel_censor10pct_net", None, "mip0006_sel_censor10pct_cmin"),
]


def splitmix64(state: int):
    state = (state + 0x9E3779B97F4A7C15) & MASK64
    z = state
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & MASK64
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & MASK64
    z = (z ^ (z >> 31)) & MASK64
    return state, z


def build_geometric_cdf(k_val: int, max_m: int):
    p = 1.0 / k_val
    q = 1.0 - p
    cdf = []
    cum = 0.0
    term = p
    for m in range(max_m + 1):
        if m > 0:
            term *= q
        cum += term
        cdf.append(min(int(round(cum * CDF_SCALE)), CDF_SCALE))
    cdf[-1] = CDF_SCALE
    return cdf


def build_binomial_cdfs(max_m: int, h_frac: float):
    out = []
    for m in range(max_m + 1):
        row = [CDF_SCALE] * 9
        cum = 0.0
        p = (1.0 - h_frac) ** m
        for k in range(9):
            if k > m:
                row[k] = CDF_SCALE
                continue
            if k > 0:
                p *= ((m - k + 1) / k) * (h_frac / (1.0 - h_frac))
            cum += p
            row[k] = min(int(round(cum * CDF_SCALE)), CDF_SCALE)
        row[8] = CDF_SCALE
        out.append(row)
    return out


def sample_cdf(cdf, u: int) -> int:
    idx = bisect.bisect_left(cdf, u)
    return min(idx, len(cdf) - 1)


def sample_hypergeometric_retained(m_nb: int, m_nonblock: int, slots: int, rng: int):
    if m_nb == 0 or m_nonblock <= slots:
        return m_nb, rng
    retained = 0
    rem_slots = slots
    for j in range(m_nb):
        if rem_slots == 0:
            break
        rem_pool = m_nonblock - j
        rng, val = splitmix64(rng)
        if (val % rem_pool) < rem_slots:
            retained += 1
            rem_slots -= 1
    return retained, rng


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


class WorkShareLedger:
    def __init__(self):
        self.resv_bal = 0
        self.work_buf = 0
        self.queue = deque()  # [created_block, rem_total, rem_miner]
        self.active_tot = 0
        self.active_min = 0
        self.cum_created = 0
        self.cum_settled = 0
        self.cum_expired = 0
        self.cum_m_created = 0
        self.cum_m_settled = 0
        self.cum_m_expired = 0
        self.cum_sub = 0
        self.cum_fees = 0
        self.cum_prop = 0
        self.cum_shares = 0

    def apply_block(self, b_idx: int, sub: int, fee: int, k_val: int, pbps: int, won: bool, m_s: int, tot_s: int):
        while self.queue and (b_idx - self.queue[0][0]) >= SETTLEMENT_WINDOW_BLOCKS:
            _, rt, rm = self.queue.popleft()
            self.active_tot -= rt
            self.active_min -= rm
            self.cum_expired += rt
            self.cum_m_expired += rm

        imm = (fee * 4000) // 10_000
        dep = fee - imm
        pool = self.resv_bal + dep
        drip = pool // 144
        self.resv_bal = pool - drip
        blk_rev = sub + imm + drip

        p_base = (blk_rev * pbps) // 10_000
        s_dep = blk_rev - p_base
        self.work_buf += s_dep

        n = max(1, tot_s)
        m = min(m_s, n)
        fixed_ent = s_dep // k_val
        desired = fixed_ent * n
        per_share = fixed_ent if self.work_buf >= desired else (self.work_buf // n)
        paid_now = per_share * n
        self.work_buf -= paid_now
        mpay = m * per_share + (p_base if won else 0)

        if per_share < fixed_ent:
            sf_ps = fixed_ent - per_share
            sf_tot = sf_ps * n
            sf_min = sf_ps * m
            self.queue.append([b_idx, sf_tot, sf_min])
            self.active_tot += sf_tot
            self.active_min += sf_min
            self.cum_created += sf_tot
            self.cum_m_created += sf_min

        settled_now = 0
        while self.work_buf > 0 and self.queue:
            front = self.queue[0]
            if self.work_buf >= front[1]:
                pt, pm = front[1], front[2]
                self.queue.popleft()
                self.work_buf -= pt
                self.active_tot -= pt
                self.active_min -= pm
                self.cum_settled += pt
                self.cum_m_settled += pm
                settled_now += pt
                mpay += pm
            else:
                pt = self.work_buf
                pm = (front[2] * pt) // front[1]
                front[1] -= pt
                front[2] -= pm
                self.work_buf = 0
                self.active_tot -= pt
                self.active_min -= pm
                self.cum_settled += pt
                self.cum_m_settled += pm
                settled_now += pt
                mpay += pm
                break

        cap = 32 * s_dep
        if self.work_buf > cap:
            excess = self.work_buf - cap
            self.work_buf -= excess
            self.resv_bal += excess

        self.cum_sub += sub
        self.cum_fees += fee
        self.cum_prop += p_base
        self.cum_shares += paid_now + settled_now

        assert self.cum_sub + self.cum_fees == self.cum_prop + self.cum_shares + self.resv_bal + self.work_buf
        assert self.cum_created == self.cum_settled + self.cum_expired + self.active_tot
        assert self.cum_m_created == self.cum_m_settled + self.cum_m_expired + self.active_min
        return mpay


def fixed_delay_7d(daily):
    out = [0] * DAYS_PER_YEAR
    in_flight = 0
    for d in range(DAYS_PER_YEAR):
        if d + 7 < DAYS_PER_YEAR:
            out[d + 7] = daily[d]
        else:
            in_flight += daily[d]
    return out, in_flight


def weekly_batch_7d(daily):
    out = [0] * DAYS_PER_YEAR
    acc = 0
    for d in range(DAYS_PER_YEAR):
        acc += daily[d]
        if d % 7 == 6:
            out[d] = acc
            acc = 0
    return out, acc


def calc_cmin_and_net(daily, in_flight: int, opex: int):
    cum = 0
    min_cum = 0
    for p in daily:
        cum += p - opex
        if cum < min_cum:
            min_cum = cum
    return cum, cum + in_flight, (-min_cum if min_cum < 0 else 0)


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


def run_python_controls():
    # Verify Clopper-Pearson 95% gate boundary: 3/200 PASSES (< 0.05), 4/200 FAILS (>= 0.05)
    assert cp95(3, 200)[1] < 0.05, f"3/200 must pass: {cp95(3, 200)}"
    assert cp95(4, 200)[1] >= 0.05, f"4/200 must fail: {cp95(4, 200)}"
    # Verify fixed 7d delay vs weekly batching (no forced year-end payout)
    const = [100] * DAYS_PER_YEAR
    fd, fd_inf = fixed_delay_7d(const)
    wb, wb_inf = weekly_batch_7d(const)
    assert fd_inf == 700 and wb_inf == 100
    assert calc_cmin_and_net(fd, fd_inf, 85)[2] == 595
    assert calc_cmin_and_net(wb, wb_inf, 85)[2] == 510


def main():
    run_python_controls()
    report = json.load(open(REPORT_PATH))
    spec_sha = hashlib.sha256(open(SPEC_PATH, "rb").read()).hexdigest()
    assert report["spec_sha256"] == spec_sha, "spec_sha256 mismatch"

    csv_path = os.path.join(REPO_ROOT, report["raw_trials_csv"])
    csv_sha = hashlib.sha256(open(csv_path, "rb").read()).hexdigest()
    assert csv_sha == report["raw_trials_csv_sha256"], "raw_trials_csv_sha256 mismatch"

    with open(csv_path, newline="") as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == report["raw_trials_csv_rows"] == 3600

    sel_k = report["selected_config"]["k"]
    sel_pbps = report["selected_config"]["proposer_bps"]
    geom_cdf = build_geometric_cdf(sel_k, 16 * sel_k)
    binom_cdfs = [build_binomial_cdfs(16 * 64, hp / 1_000_000.0) for hp in TARGET_HRS]

    by_exact = {}
    by_cell = {}
    for r in rows:
        by_exact[(r["regime"], r["opex_tier"], int(r["trial"]), int(r["hashrate_ppm"]))] = r
        by_cell.setdefault((r["regime"], r["opex_tier"], int(r["hashrate_ppm"])), []).append(r)

    reg_map = {r["regime"]: r for r in report["holdout_regimes"]}

    # 1. Independently replay 6 untouched holdout trials (3,153,600 blocks) & verify all 288 arm tuples
    replayed_blocks = 0
    replayed_pairs = 0
    for s in report["holdout_verification_samples"]:
        reg = reg_map[s["regime"]]
        rid = s["regime_id"]
        trial = s["trial"]
        start_h = reg["start_height"]
        e_net = reg["expected_net_daily_arcs"]

        rng = s["seed"]
        rng_s = s["seed"] ^ SHARE_SEED_XOR
        resv5 = 0
        ledgers = [WorkShareLedger(), WorkShareLedger()]
        ledgers_cen = [WorkShareLedger(), WorkShareLedger()]
        fee_ring = [0] * FEE_WINDOW
        ring_sum = ring_len = ring_pos = 0
        day_net_ctrl = [0] * DAYS_PER_YEAR
        day_mip5 = [[0] * DAYS_PER_YEAR for _ in range(2)]
        day_mip6 = [[0] * DAYS_PER_YEAR for _ in range(2)]
        day_mip6_cen = [[0] * DAYS_PER_YEAR for _ in range(2)]
        smooth_cache = {}

        for day in range(DAYS_PER_YEAR):
            d_ctrl = 0
            for blk in range(BLOCKS_PER_DAY):
                b_idx = day * BLOCKS_PER_DAY + blk
                h = start_h + b_idx
                rng, r1 = splitmix64(rng)
                rng, r2 = splitmix64(rng)
                fee = draw_block_fee(rid, day, r1 % 10_000)
                u_win = r2 % 1_000_000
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

                imm5 = (fee * 4000) // 10_000
                pool5 = resv5 + (fee - imm5)
                drip5 = pool5 // 144
                resv5 = pool5 - drip5
                rev_mip5 = sub + imm5 + drip5
                d_ctrl += sub + fee

                rng_s, sg = splitmix64(rng_s)
                rng_s, sb = splitmix64(rng_s)
                rng_s, sc = splitmix64(rng_s)
                m_nonblock = sample_cdf(geom_cdf, sg % CDF_SCALE)
                max_s = 4 * sel_k
                tot_s = min(max_s, 1 + m_nonblock)
                u_b = sb % CDF_SCALE
                u_c = sc % 100

                for hi, hp in enumerate(TARGET_HRS):
                    won = u_win < hp
                    if won:
                        day_mip5[hi][day] += rev_mip5
                    m_nb_raw = sample_cdf(binom_cdfs[hi][m_nonblock], u_b)
                    m_nb_ret, rng_s = sample_hypergeometric_retained(m_nb_raw, m_nonblock, max_s - 1, rng_s)
                    m_s = (1 if won else 0) + m_nb_ret
                    day_mip6[hi][day] += ledgers[hi].apply_block(b_idx, sub, fee, sel_k, sel_pbps, won, m_s, tot_s)

                    cm = 0 if (not won and u_c < 10) else m_s
                    ct = max(1, tot_s - m_s) if (not won and u_c < 10) else tot_s
                    day_mip6_cen[hi][day] += ledgers_cen[hi].apply_block(b_idx, sub, fee, sel_k, sel_pbps, won, cm, ct)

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

        assert ledgers[0].resv_bal == s["ending_reservoir_arcs"]
        assert ledgers[0].work_buf == s["ending_work_buffer_arcs"]
        assert ledgers[0].cum_created == s["unpaid_created_arcs"]
        assert ledgers[0].cum_settled == s["unpaid_settled_arcs"]
        assert ledgers[0].cum_expired == s["unpaid_expired_arcs"]
        assert ledgers[0].active_tot == s["active_unpaid_total_arcs"]

        for opex_name, opex_bps in OPEX_TIERS:
            for hi, hp in enumerate(TARGET_HRS):
                abs_opex = (opex_bps * hp * e_net) // (10_000 * 1_000_000)
                crow = by_exact[(s["regime"], opex_name, trial, hp)]
                assert int(crow["abs_daily_opex_arcs"]) == abs_opex
                p_ctrl = [(d * hp * 9_900) // (1_000_000 * 10_000) for d in day_net_ctrl]
                series = {
                    "mip0005_solo": (day_mip5[hi], 0),
                    "control_pool_1pct": (p_ctrl, 0),
                    "control_pool_1pct_fixed_delay_7d": fixed_delay_7d(p_ctrl),
                    "control_pool_1pct_weekly_7d": weekly_batch_7d(p_ctrl),
                    "mip0006_selected": (day_mip6[hi], 0),
                    "mip0006_selected_fixed_delay_7d": fixed_delay_7d(day_mip6[hi]),
                    "mip0006_selected_weekly_7d": weekly_batch_7d(day_mip6[hi]),
                    "mip0006_selected_censor10pct": (day_mip6_cen[hi], 0),
                }
                for arm_key, net_col, acc_col, cmin_col in ARM_COLS:
                    arr, inf = series[arm_key]
                    nv, av, cv = calc_cmin_and_net(arr, inf, abs_opex)
                    assert int(crow[net_col]) == nv, f"{s['regime']}/{opex_name}/t={trial}/h={hp}/{arm_key} net"
                    if acc_col is not None:
                        assert int(crow[acc_col]) == av, f"{s['regime']}/{opex_name}/t={trial}/h={hp}/{arm_key} accrual"
                    assert int(crow[cmin_col]) == cv, f"{s['regime']}/{opex_name}/t={trial}/h={hp}/{arm_key} cmin"
                    replayed_pairs += 1

    # 2. Verify all 144 holdout arm summaries/CIs from raw CSV AND independently enforce acceptance gates
    assert report["reorg_reconciliation_check"]["passed"] is True
    assert report["reorg_reconciliation_check"]["reorg_residual_arcs"] == 0

    ci_checks = 0
    gate_failures = []
    for reg in report["holdout_regimes"]:
        assert reg["max_cash_residual_arcs"] == 0
        assert reg["max_obligation_residual_arcs"] == 0
        for ot in reg["opex_tiers"]:
            for hrow in ot["hashrates"]:
                trows = by_cell[(reg["regime"], ot["opex_tier"], hrow["hashrate_ppm"])]
                assert len(trows) == 200
                opex = hrow["abs_daily_opex_arcs"]
                for arm_key, net_col, acc_col, cmin_col in ARM_COLS:
                    aj = hrow["arms"][arm_key]
                    nets = sorted(int(r[net_col]) for r in trows)
                    accs = sorted(int(r[acc_col if acc_col else net_col]) for r in trows)
                    cmins = sorted(int(r[cmin_col]) for r in trows)
                    ins30 = sum(1 for c in cmins if c > opex * 30)
                    ins90 = sum(1 for c in cmins if c > opex * 90)
                    assert nets[100] == aj["median_net_annual_arcs"]
                    assert accs[100] == aj["median_accrual_net_annual_arcs"]
                    assert cmins[189] == aj["min_capital_p95_arcs"]
                    assert ins30 == aj["insolvent_30d_count"]
                    assert cp95(ins30, 200) == aj["p_insolvency_30d_ci95"]
                    assert cp95(ins90, 200) == aj["p_insolvency_90d_ci95"]
                    ci_checks += 1

                # Independent enforcement of mandatory holdout gates at 0.01%, calibrated opex_85, 30d capital
                if ot["opex_tier"] == "opex_85" and hrow["hashrate_ppm"] == 100:
                    pool = hrow["arms"]["control_pool_1pct"]
                    for target_arm in ("mip0006_selected", "mip0006_selected_fixed_delay_7d"):
                        cand = hrow["arms"][target_arm]
                        if cand["p_insolvency_30d_ci95"][1] >= 0.05:
                            gate_failures.append(
                                f"{reg['regime']}/{target_arm}: ci95_hi={cand['p_insolvency_30d_ci95'][1]} >= 0.05 (k={cand['insolvent_30d_count']}/200)"
                            )
                        if not (
                            cand["mean_accrual_net_annual_arcs"] > pool["mean_accrual_net_annual_arcs"]
                            and cand["median_accrual_net_annual_arcs"] > pool["median_accrual_net_annual_arcs"]
                        ):
                            gate_failures.append(
                                f"{reg['regime']}/{target_arm}: accrual net income did not beat control_pool_1pct"
                            )

    assert not gate_failures, "MANDATORY HOLDOUT ACCEPTANCE GATE FAILED:\n  " + "\n  ".join(gate_failures)

    print(
        f"[MEASURED] MIP-0006 v3 PYTHON VERIFIER PASS: "
        f"selected=k{sel_k}_p{sel_pbps // 100} spec_sha256={spec_sha} csv_sha256={csv_sha} "
        f"replayed_blocks={replayed_blocks} replayed_pairs={replayed_pairs} "
        f"raw_csv_rows={len(rows)} ci_checks={ci_checks} holdout_gates=ALL_PASS "
        f"cash_residual=0 obligation_residual=0 reorg_residual=0"
    )


if __name__ == "__main__":
    main()
