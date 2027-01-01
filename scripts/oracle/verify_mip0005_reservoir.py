#!/usr/bin/env python3
"""Independent Python differential replay verifier for MIP-0005 fee-smoothing reservoir.

Re-implements the MIP-0005 integer reservoir accounting and HybridBoundedTail rolling
144-block fee-dependent subsidy from first principles using Python arbitrary-precision
integers (zero shared Rust code), replays 1,000,000 continuous post-decay blocks
(including 7-day and 30-day zero-fee blackouts), and asserts bit-for-bit integer parity
against Rust's `meridian-monetary` simulation (`mip0005_report --verify-segment`).
"""

import json
import math
import subprocess
import sys

ARCS_PER_MRD = 100_000_000
BLOCKS_PER_YEAR = 525_600
DECAY_EPOCH_BLOCKS = 262_800
INITIAL_BLOCK_SUBSIDY_ARCS = 50 * ARCS_PER_MRD
MIN_TAIL_SUBSIDY_ARCS = ARCS_PER_MRD // 2
MAX_TAIL_SUBSIDY_ARCS = 2 * ARCS_PER_MRD
TARGET_FEE_SECURITY_ARCS = (3 * ARCS_PER_MRD) // 2
BPS_DENOM = 10_000

MASK64 = (1 << 64) - 1


def xorshift64(x: int) -> int:
    x = (x ^ ((x << 13) & MASK64)) & MASK64
    x = (x ^ (x >> 7)) & MASK64
    x = (x ^ ((x << 17) & MASK64)) & MASK64
    return x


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


def compute_bounded_tail_subsidy(trailing_avg_fee: int) -> int:
    if trailing_avg_fee >= TARGET_FEE_SECURITY_ARCS:
        return MIN_TAIL_SUBSIDY_ARCS
    spread = MAX_TAIL_SUBSIDY_ARCS - MIN_TAIL_SUBSIDY_ARCS
    reduction = (spread * trailing_avg_fee) // TARGET_FEE_SECURITY_ARCS
    return max(0, MAX_TAIL_SUBSIDY_ARCS - reduction)


def replay_python(start_h: int, end_h: int, demand_mult: float, immediate_bps: int, drip_divisor: int, seed: int):
    fee_window = 144
    ring = [0] * fee_window
    ring_sum = 0
    ring_count = 0

    balance = 0
    total_fees_in = 0
    total_immediate = 0
    total_dripped = 0
    zero_fee_blocks = 0

    rng = max(1, seed)
    cached_epoch = -1
    cached_smooth = 0

    # Welford accumulators for post-decay total income CV check
    n_stats = 0
    ctrl_mean = 0.0
    ctrl_m2 = 0.0
    resv_mean = 0.0
    resv_m2 = 0.0

    cur_sf2_ctrl = max_sf2_ctrl = 0
    cur_sf2_resv = max_sf2_resv = 0
    cur_sf15_ctrl = max_sf15_ctrl = 0
    cur_sf15_resv = max_sf15_resv = 0
    floor_2 = 2 * ARCS_PER_MRD
    floor_15 = (3 * ARCS_PER_MRD) // 2

    # Precompute adoption factor per year index to keep pure Python fast (~1.5s for 1M blocks)
    adoption_by_year = {
        y: (0.05 + 1.8 * (1.0 - math.exp(-0.08 * (y + 1)))) * demand_mult
        for y in range(105)
    }
    base_tiers = (
        0.08 * ARCS_PER_MRD,
        0.60 * ARCS_PER_MRD,
        3.50 * ARCS_PER_MRD,
        20.0 * ARCS_PER_MRD,
        100.0 * ARCS_PER_MRD,
    )

    fnv_offset = 0x6C62272E07BB014262B821756295C58D
    fnv_prime = 0x0000000001000000000000000000013B
    mask128 = (1 << 128) - 1
    state_chain_hash = fnv_offset

    for idx, h in enumerate(range(start_h, end_h + 1)):
        trailing_avg = 0 if ring_count == 0 else (ring_sum // min(ring_count, fee_window))
        epoch = (h - 1) // DECAY_EPOCH_BLOCKS
        if epoch != cached_epoch:
            cached_epoch = epoch
            cached_smooth = phase1_smooth_subsidy(h - 1)
        subsidy = max(cached_smooth, compute_bounded_tail_subsidy(trailing_avg))

        year_idx = (h - 1) // BLOCKS_PER_YEAR
        block_in_year = (h - 1) % BLOCKS_PER_YEAR
        if (250_000 <= block_in_year < 260_080) or (
            year_idx in (49, 84) and 350_000 <= block_in_year < 393_200
        ):
            fee = 0
            zero_fee_blocks += 1
        else:
            rng = xorshift64(rng)
            r = rng % 1000
            if r < 750:
                b = base_tiers[0]
            elif r < 950:
                b = base_tiers[1]
            elif r < 990:
                b = base_tiers[2]
            elif r < 999:
                b = base_tiers[3]
            else:
                b = base_tiers[4]
            fee = int(b * adoption_by_year[year_idx])

        slot = idx % fee_window
        ring_sum = ring_sum - ring[slot] + fee
        ring[slot] = fee
        ring_count += 1

        # Exact integer MIP-0005 transition
        immediate = (fee * immediate_bps) // BPS_DENOM
        deposited = fee - immediate
        pool = balance + deposited
        drip = pool // drip_divisor
        balance = pool - drip

        total_fees_in += fee
        total_immediate += immediate
        total_dripped += drip
        total_paid_now = total_immediate + total_dripped

        for word in (h, fee, subsidy, immediate, drip, balance, total_paid_now):
            state_chain_hash = ((state_chain_hash ^ word) * fnv_prime) & mask128

        tot_ctrl = subsidy + fee
        tot_resv = subsidy + immediate + drip

        n_stats += 1
        dc = tot_ctrl - ctrl_mean
        ctrl_mean += dc / n_stats
        ctrl_m2 += dc * (tot_ctrl - ctrl_mean)
        dr = tot_resv - resv_mean
        resv_mean += dr / n_stats
        resv_m2 += dr * (tot_resv - resv_mean)

        if tot_ctrl < floor_2:
            cur_sf2_ctrl += 1
            if cur_sf2_ctrl > max_sf2_ctrl:
                max_sf2_ctrl = cur_sf2_ctrl
        else:
            cur_sf2_ctrl = 0
        if tot_resv < floor_2:
            cur_sf2_resv += 1
            if cur_sf2_resv > max_sf2_resv:
                max_sf2_resv = cur_sf2_resv
        else:
            cur_sf2_resv = 0
        if tot_ctrl < floor_15:
            cur_sf15_ctrl += 1
            if cur_sf15_ctrl > max_sf15_ctrl:
                max_sf15_ctrl = cur_sf15_ctrl
        else:
            cur_sf15_ctrl = 0
        if tot_resv < floor_15:
            cur_sf15_resv += 1
            if cur_sf15_resv > max_sf15_resv:
                max_sf15_resv = cur_sf15_resv
        else:
            cur_sf15_resv = 0

    residual = total_fees_in - (total_immediate + total_dripped + balance)
    assert residual == 0, f"conservation residual must be 0, got {residual}"
    assert total_immediate + total_dripped <= total_fees_in

    ctrl_cv = math.sqrt(ctrl_m2 / n_stats) / ctrl_mean
    resv_cv = math.sqrt(resv_m2 / n_stats) / resv_mean
    return {
        "total_blocks": end_h - start_h + 1,
        "zero_fee_blackout_blocks": zero_fee_blocks,
        "total_fees_in_arcs": total_fees_in,
        "total_paid_reservoir_arcs": total_immediate + total_dripped,
        "ending_reservoir_balance_arcs": balance,
        "conservation_residual_arcs": residual,
        "rolling_state_digest_hex": f"{state_chain_hash:032x}",
        "post_decay_control_total_income_cv": ctrl_cv,
        "post_decay_reservoir_total_income_cv": resv_cv,
        "max_shortfall_below_2_00_mrd_control_blocks": max_sf2_ctrl,
        "max_shortfall_below_2_00_mrd_reservoir_blocks": max_sf2_resv,
        "max_shortfall_below_1_50_mrd_control_blocks": max_sf15_ctrl,
        "max_shortfall_below_1_50_mrd_reservoir_blocks": max_sf15_resv,
    }


def verify_block_by_block():
    cmd = [
        "cargo", "run", "-q", "-p", "meridian-monetary",
        "--example", "mip0005_report", "--release", "--locked",
        "--", "--verify-block-by-block",
    ]
    lines = subprocess.check_output(cmd, text=True).strip().splitlines()
    assert len(lines) == 10_000, f"expected 10,000 block rows, got {len(lines)}"

    ring = [0] * 144
    ring_sum = 0
    balance = 0
    total_fees_in = 0
    total_immediate = 0
    total_dripped = 0
    immediate_bps = 4_000
    drip_divisor = 144

    for idx, line in enumerate(lines):
        parts = [int(x) for x in line.split(",")]
        h, fee, r_sub, r_imm, r_drip, r_payout, r_close_bal, r_total_paid, r_res = parts

        trailing_avg = 0 if idx == 0 else (ring_sum // min(idx, 144))
        p_sub = max(phase1_smooth_subsidy(h - 1), compute_bounded_tail_subsidy(trailing_avg))

        slot = idx % 144
        ring_sum = ring_sum - ring[slot] + fee
        ring[slot] = fee

        p_imm = (fee * immediate_bps) // BPS_DENOM
        p_dep = fee - p_imm
        p_pool = balance + p_dep
        p_drip = p_pool // drip_divisor
        balance = p_pool - p_drip
        p_payout = p_imm + p_drip

        total_fees_in += fee
        total_immediate += p_imm
        total_dripped += p_drip
        p_total_paid = total_immediate + total_dripped
        p_res = total_fees_in - (p_total_paid + balance)

        assert p_sub == r_sub, f"block {h}: subsidy mismatch py={p_sub} != rust={r_sub}"
        assert p_imm == r_imm, f"block {h}: immediate mismatch py={p_imm} != rust={r_imm}"
        assert p_drip == r_drip, f"block {h}: drip mismatch py={p_drip} != rust={r_drip}"
        assert p_payout == r_payout, f"block {h}: payout mismatch py={p_payout} != rust={r_payout}"
        assert balance == r_close_bal, f"block {h}: closing_reserve mismatch py={balance} != rust={r_close_bal}"
        assert p_total_paid == r_total_paid, f"block {h}: total_payouts mismatch py={p_total_paid} != rust={r_total_paid}"
        assert p_res == 0 and r_res == 0, f"block {h}: nonzero residual py={p_res} rust={r_res}"

    return len(lines), total_fees_in, total_immediate + total_dripped, balance


def main():
    bb_blocks, bb_in, bb_paid, bb_close = verify_block_by_block()
    print(
        "MIP-0005 BLOCK-BY-BLOCK REPLAY PASS: "
        f"verified_blocks={bb_blocks}/10000 total_fees_in={bb_in} "
        f"total_payouts={bb_paid} closing_reserve={bb_close} residual=0"
    )

    cmd = ["cargo", "run", "-q", "-p", "meridian-monetary", "--example", "mip0005_report", "--release", "--locked", "--", "--verify-segment"]
    rust_raw = subprocess.check_output(cmd, text=True).strip()
    rust = json.loads(rust_raw)

    start_h = 49 * BLOCKS_PER_YEAR + 1
    end_h = start_h + 1_000_000 - 1
    py = replay_python(start_h, end_h, 1.0, 4_000, 144, 0x4D52_4405)

    exact_keys = [
        "total_blocks",
        "zero_fee_blackout_blocks",
        "total_fees_in_arcs",
        "total_paid_reservoir_arcs",
        "ending_reservoir_balance_arcs",
        "conservation_residual_arcs",
        "rolling_state_digest_hex",
        "max_shortfall_below_2_00_mrd_control_blocks",
        "max_shortfall_below_2_00_mrd_reservoir_blocks",
        "max_shortfall_below_1_50_mrd_control_blocks",
        "max_shortfall_below_1_50_mrd_reservoir_blocks",
    ]
    for k in exact_keys:
        assert rust[k] == py[k], f"MISMATCH on {k}: rust={rust[k]} != python={py[k]}"

    for fk in ("post_decay_control_total_income_cv", "post_decay_reservoir_total_income_cv"):
        diff = abs(rust[fk] - py[fk])
        assert diff < 1e-9, f"FLOAT MISMATCH on {fk}: rust={rust[fk]} python={py[fk]} diff={diff}"

    print(
        "MIP-0005 CONTINUOUS 1M-BLOCK REPLAY PASS: "
        f"blocks={py['total_blocks']} zero_fee_blackouts={py['zero_fee_blackout_blocks']} "
        f"total_fees_in_arcs={py['total_fees_in_arcs']} total_payouts={py['total_paid_reservoir_arcs']} "
        f"closing_reserve={py['ending_reservoir_balance_arcs']} residual={py['conservation_residual_arcs']} "
        f"seq_digest={py['rolling_state_digest_hex']} "
        f"ctrl_cv={py['post_decay_control_total_income_cv']:.6f} "
        f"resv_cv={py['post_decay_reservoir_total_income_cv']:.6f}"
    )


if __name__ == "__main__":
    sys.exit(main())
