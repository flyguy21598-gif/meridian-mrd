use meridian_crypto::Hash256;

/// Maximum (easiest) target for private testnet mining.
/// Leading 4 zero bits (~16 attempts on average for instant genesis/dev, adjustable).
pub const MAX_TARGET_BITS: u32 = 0x200f_ffff;
/// Default testnet initial difficulty (~256 expected attempts per block).
pub const TESTNET_INITIAL_BITS: u32 = 0x1f0f_ffff;

/// Convert compact `bits` (Bitcoin-style base-256 exponent + 24-bit mantissa)
/// into a 32-byte big-endian 256-bit target.
pub fn bits_to_target(bits: u32) -> [u8; 32] {
    let exp = ((bits >> 24) & 0xff) as usize;
    let mantissa = bits & 0x007f_ffff;
    let mut target = [0u8; 32];
    if exp == 0 || mantissa == 0 {
        return target;
    }
    let bytes = [
        ((mantissa >> 16) & 0xff) as u8,
        ((mantissa >> 8) & 0xff) as u8,
        (mantissa & 0xff) as u8,
    ];
    if exp <= 3 {
        let shift = 3 - exp;
        for i in 0..exp {
            target[32 - exp + i] = bytes[i];
        }
        let _ = shift;
    } else if exp <= 32 {
        let start = 32 - exp;
        target[start] = bytes[0];
        if start + 1 < 32 {
            target[start + 1] = bytes[1];
        }
        if start + 2 < 32 {
            target[start + 2] = bytes[2];
        }
    } else {
        target = [0xff; 32];
    }
    target
}

/// Encode a 32-byte big-endian target back into compact `bits`.
pub fn target_to_bits(target: &[u8; 32]) -> u32 {
    // Find first non-zero byte
    let first_nz = match target.iter().position(|&b| b != 0) {
        Some(idx) => idx,
        None => return 0,
    };
    let mut exp = 32 - first_nz;
    let mut mantissa: u32 = ((target[first_nz] as u32) << 16)
        | if first_nz + 1 < 32 {
            (target[first_nz + 1] as u32) << 8
        } else {
            0
        }
        | if first_nz + 2 < 32 {
            target[first_nz + 2] as u32
        } else {
            0
        };
    // Keep sign bit clear (highest bit of 24-bit mantissa must be 0)
    if mantissa & 0x0080_0000 != 0 {
        mantissa >>= 8;
        exp += 1;
    }
    if exp > 0x20 {
        return MAX_TARGET_BITS;
    }
    ((exp as u32) << 24) | (mantissa & 0x007f_ffff)
}

/// Check if a 32-byte digest meets (<=) the target encoded by `bits`.
pub fn hash_meets_target(digest: &Hash256, bits: u32) -> bool {
    let target = bits_to_target(bits);
    if target == [0u8; 32] {
        return false;
    }
    digest.0 <= target
}

/// Compute expected work for a given `bits` target as a deterministic u128.
/// Work = floor(2^256 / (target + 1)), approximated cleanly via top-128 bits scaling
/// so heavier chains strictly dominate lighter chains.
pub fn block_work(bits: u32) -> u128 {
    let target = bits_to_target(bits);
    if target == [0u8; 32] {
        return 0;
    }
    // Find leading byte position to compute 2^256 / (target + 1) with high precision
    let first_nz = target.iter().position(|&b| b != 0).unwrap_or(31);
    let mut top64: u64 = 0;
    for i in 0..8 {
        top64 <<= 8;
        if first_nz + i < 32 {
            top64 |= target[first_nz + i] as u64;
        }
    }
    if top64 == 0 {
        return u128::MAX;
    }
    // target ≈ top64 * 2^(8 * (32 - first_nz - 8))
    // 2^256 / target ≈ (2^64 / top64) * 2^(8 * first_nz)
    let base_ratio = ((1u128 << 64) / (top64 as u128)).max(1);
    let shift_bits = (first_nz * 8).min(63);
    base_ratio.saturating_mul(1u128 << shift_bits).max(1)
}

/// Scale a 256-bit big-endian target by `num / den` using exact 32-bit limb arithmetic.
pub fn scale_target(target: &[u8; 32], num: u64, den: u64) -> [u8; 32] {
    if den == 0 {
        return bits_to_target(MAX_TARGET_BITS);
    }
    // Convert to 4 x u64 limbs (big-endian: limbs[0] is MSB)
    let mut limbs = [0u64; 4];
    for i in 0..4 {
        let off = i * 8;
        limbs[i] = u64::from_be_bytes([
            target[off],
            target[off + 1],
            target[off + 2],
            target[off + 3],
            target[off + 4],
            target[off + 5],
            target[off + 6],
            target[off + 7],
        ]);
    }
    // Multiply by num (with overflow clamp to max target)
    let mut carry: u128 = 0;
    let mut mul_limbs = [0u64; 4];
    for i in (0..4).rev() {
        let prod = (limbs[i] as u128) * (num as u128) + carry;
        mul_limbs[i] = prod as u64;
        carry = prod >> 64;
    }
    // Divide (carry || mul_limbs) by den
    let mut rem: u128 = carry;
    let mut out_limbs = [0u64; 4];
    for i in 0..4 {
        let cur = (rem << 64) | (mul_limbs[i] as u128);
        let q = cur / (den as u128);
        rem = cur % (den as u128);
        if q > u64::MAX as u128 {
            return bits_to_target(MAX_TARGET_BITS);
        }
        out_limbs[i] = q as u64;
    }

    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..(i + 1) * 8].copy_from_slice(&out_limbs[i].to_be_bytes());
    }
    let max_t = bits_to_target(MAX_TARGET_BITS);
    if out > max_t {
        return max_t;
    }
    if out == [0u8; 32] {
        out[31] = 1;
    }
    out
}

/// LWMA (Linearly Weighted Moving Average) per-block difficulty adjustment.
/// `recent_headers` contains chronological `(timestamp, bits)` pairs up to the parent block.
/// Clamps individual solve times to `[1, 6 * target_spacing]` to resist timestamp manipulation
/// and bounds per-block difficulty shift to `[0.5x, 2.0x]`.
pub fn compute_next_bits_lwma(
    recent_headers: &[(u64, u32)],
    target_spacing_secs: u64,
    window: usize,
    max_bits: u32,
) -> u32 {
    if recent_headers.len() < 3 {
        return recent_headers
            .last()
            .map(|h| h.1)
            .unwrap_or(TESTNET_INITIAL_BITS);
    }
    let n = (recent_headers.len() - 1).min(window);
    let slice = &recent_headers[recent_headers.len() - (n + 1)..];
    let target_spacing = target_spacing_secs.max(1);

    let mut weighted_solvetime: u128 = 0;
    let mut weight_sum: u128 = 0;
    let mut avg_target_sum = [0u128; 4];

    for i in 1..=n {
        let raw_dt = slice[i].0.saturating_sub(slice[i - 1].0);
        // Clamp solve time to prevent negative/zero or huge timestamp-warp attacks
        let clamped_dt = raw_dt.clamp(1, 6 * target_spacing);
        let w = i as u128;
        weighted_solvetime += w * (clamped_dt as u128);
        weight_sum += w;

        let t = bits_to_target(slice[i].1);
        for limb_idx in 0..4 {
            let off = limb_idx * 8;
            let val = u64::from_be_bytes([
                t[off],
                t[off + 1],
                t[off + 2],
                t[off + 3],
                t[off + 4],
                t[off + 5],
                t[off + 6],
                t[off + 7],
            ]);
            avg_target_sum[limb_idx] += val as u128;
        }
    }

    // Average target over the window
    let mut avg_target = [0u8; 32];
    let mut rem: u128 = 0;
    for limb_idx in 0..4 {
        let cur = (rem << 64) | avg_target_sum[limb_idx];
        let q = cur / (n as u128);
        rem = cur % (n as u128);
        avg_target[limb_idx * 8..(limb_idx + 1) * 8].copy_from_slice(&(q as u64).to_be_bytes());
    }

    let expected_weighted = weight_sum * (target_spacing as u128);
    // Clamp ratio to [0.5, 2.0] per block for oscillation damping
    let clamped_num = weighted_solvetime.clamp(expected_weighted / 2, expected_weighted * 2);
    let next_target = scale_target(&avg_target, clamped_num as u64, expected_weighted as u64);
    let max_t = bits_to_target(max_bits);
    let final_target = if next_target > max_t { max_t } else { next_target };
    target_to_bits(&final_target)
}
