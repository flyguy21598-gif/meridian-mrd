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

/// Big-endian 32 bytes -> 4 little-endian u64 limbs.
fn to_limbs(be: &[u8; 32]) -> [u64; 4] {
    let mut l = [0u64; 4];
    for i in 0..4 {
        let off = 24 - i * 8;
        l[i] = u64::from_be_bytes(be[off..off + 8].try_into().unwrap());
    }
    l
}

fn limbs_ge(a: &[u64; 4], b: &[u64; 4]) -> bool {
    for i in (0..4).rev() {
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    true
}

fn limbs_sub(a: &mut [u64; 4], b: &[u64; 4]) {
    let mut borrow = 0u64;
    for i in 0..4 {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        a[i] = d2;
        borrow = (b1 | b2) as u64;
    }
}

/// Exact 256-bit unsigned long division (bitwise restoring division): returns `n / d`.
fn limbs_div(n: &[u64; 4], d: &[u64; 4]) -> [u64; 4] {
    let mut q = [0u64; 4];
    let mut r = [0u64; 4];
    for bit in (0..256).rev() {
        // r = (r << 1) | n.bit
        let mut carry = (n[bit / 64] >> (bit % 64)) & 1;
        for limb in r.iter_mut() {
            let next = *limb >> 63;
            *limb = (*limb << 1) | carry;
            carry = next;
        }
        // r < 2*d <= 2^257: if the shift overflowed 256 bits, r >= d is guaranteed.
        if carry == 1 || limbs_ge(&r, d) {
            limbs_sub(&mut r, d);
            q[bit / 64] |= 1u64 << (bit % 64);
        }
    }
    q
}

/// Exact expected work for `bits`: `floor(2^256 / (target + 1))`, saturating at `u128::MAX`.
/// Computed as `(!target) / (target + 1) + 1` (identity avoiding a 257-bit numerator).
/// A zero target (invalid) has zero work. Heavier chains therefore always dominate at any
/// difficulty, including targets with 8 or more leading zero bytes.
pub fn block_work(bits: u32) -> u128 {
    let target = bits_to_target(bits);
    if target == [0u8; 32] {
        return 0;
    }
    let t = to_limbs(&target);
    if t == [u64::MAX; 4] {
        return 1;
    }
    // t + 1 (cannot overflow: t != MAX)
    let mut t1 = t;
    for l in t1.iter_mut() {
        let (v, o) = l.overflowing_add(1);
        *l = v;
        if !o {
            break;
        }
    }
    let not_t = [!t[0], !t[1], !t[2], !t[3]];
    let q = limbs_div(&not_t, &t1);
    // + 1
    let mut w = q;
    for l in w.iter_mut() {
        let (v, o) = l.overflowing_add(1);
        *l = v;
        if !o {
            break;
        }
    }
    if w[2] != 0 || w[3] != 0 {
        return u128::MAX;
    }
    ((w[1] as u128) << 64) | (w[0] as u128)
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
    // Exact sum of targets: 5 little-endian u64 limbs (320 bits) so no carry is ever lost.
    let mut sum5 = [0u64; 5];

    for i in 1..=n {
        let raw_dt = slice[i].0.saturating_sub(slice[i - 1].0);
        // Clamp solve time to prevent negative/zero or huge timestamp-warp attacks
        let clamped_dt = raw_dt.clamp(1, 6 * target_spacing);
        let w = i as u128;
        weighted_solvetime += w * (clamped_dt as u128);
        weight_sum += w;

        let t = to_limbs(&bits_to_target(slice[i].1));
        let mut carry = 0u64;
        for k in 0..5 {
            let add = if k < 4 { t[k] } else { 0 };
            let (v1, o1) = sum5[k].overflowing_add(add);
            let (v2, o2) = v1.overflowing_add(carry);
            sum5[k] = v2;
            carry = (o1 | o2) as u64;
        }
    }

    // Exact average target = sum / n (long division over u64 limbs, most significant first).
    let mut avg_limbs = [0u64; 5];
    let mut rem: u128 = 0;
    for k in (0..5).rev() {
        let cur = (rem << 64) | (sum5[k] as u128);
        avg_limbs[k] = (cur / (n as u128)) as u64;
        rem = cur % (n as u128);
    }
    debug_assert_eq!(avg_limbs[4], 0, "average of 256-bit targets fits in 256 bits");
    let mut avg_target = [0u8; 32];
    for k in 0..4 {
        let off = 24 - k * 8;
        avg_target[off..off + 8].copy_from_slice(&avg_limbs[k].to_be_bytes());
    }

    let expected_weighted = weight_sum * (target_spacing as u128);
    // Clamp ratio to [0.5, 2.0] per block for oscillation damping
    let clamped_num = weighted_solvetime.clamp(expected_weighted / 2, expected_weighted * 2);
    let next_target = scale_target(&avg_target, clamped_num as u64, expected_weighted as u64);
    let max_t = bits_to_target(max_bits);
    let final_target = if next_target > max_t { max_t } else { next_target };
    target_to_bits(&final_target)
}

#[cfg(test)]
mod exact_math_tests {
    use super::*;

    #[test]
    fn work_is_exact_at_high_difficulty() {
        // Golden values computed with Python big ints: (1<<256)//(target+1)
        assert_eq!(block_work(0x1d00_ffff), 4_295_032_833);
        assert_eq!(block_work(0x1c00_ffff), 1_099_528_405_248);
        // 8+ leading zero bytes: old implementation saturated shift at 63 bits
        assert!(block_work(0x1700_ffff) > block_work(0x1800_ffff));
        assert!(block_work(0x1500_ffff) > block_work(0x1700_ffff));
        assert_eq!(block_work(0x2100_ffff), 1); // max target saturates to minimum work
        assert_eq!(block_work(0), 0);
    }

    #[test]
    fn work_monotonic_in_difficulty() {
        let mut last = 0u128;
        for exp in (0x10..=0x20u32).rev() {
            let w = block_work((exp << 24) | 0x00ff_ffff & 0x007f_ffff);
            assert!(w >= last, "work must not decrease as target shrinks");
            last = w;
        }
    }
}

#[allow(unexpected_cfgs)]
#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(34)]
    fn prove_bits_to_target_no_panic() {
        let bits: u32 = kani::any();
        let target = bits_to_target(bits);
        let exp = (bits >> 24) & 0xff;
        let mantissa = bits & 0x007f_ffff;
        if exp == 0 || mantissa == 0 {
            assert_eq!(target, [0u8; 32]);
        }
    }

    #[kani::proof]
    #[kani::unwind(34)]
    fn prove_target_to_bits_no_panic_and_valid() {
        let target: [u8; 32] = kani::any();
        let bits = target_to_bits(&target);
        // Sign bit of 24-bit mantissa must never be set
        assert_eq!(bits & 0x0080_0000, 0);
        // Exponent must never exceed 0x20
        assert!(((bits >> 24) & 0xff) <= 0x20);
    }

    #[kani::proof]
    #[kani::unwind(34)]
    fn prove_hash_meets_target_zero_target_always_false() {
        let digest = Hash256(kani::any());
        let bits: u32 = kani::any();
        let target = bits_to_target(bits);
        if target == [0u8; 32] {
            assert!(!hash_meets_target(&digest, bits));
        }
    }
}

