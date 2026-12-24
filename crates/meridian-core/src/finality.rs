//! Reorg / finality risk estimation (Nakamoto, "Bitcoin: A Peer-to-Peer Electronic Cash System", §11).
//!
//! `attacker_success_probability(q, z)` is the probability that an attacker controlling a
//! fraction `q` of total hashrate ever catches up from `z` blocks behind. When `q >= 0.5`
//! the probability is exactly 1: **there is no finality against a majority-hashrate attacker**
//! (see THREAT_MODEL, Attack #1, and `experiments/data/attack_lab_report.json`).
//! This is a probabilistic bound under the stated model, not a guarantee.

/// Nakamoto §11 Poisson catch-up probability.
pub fn attacker_success_probability(q: f64, z: u64) -> f64 {
    if !(q.is_finite()) || q <= 0.0 {
        return 0.0;
    }
    let p = 1.0 - q;
    if q >= p {
        return 1.0;
    }
    let lambda = z as f64 * (q / p);
    let mut sum = 1.0;
    let mut poisson = (-lambda).exp();
    for k in 0..=z {
        if k > 0 {
            poisson *= lambda / k as f64;
        }
        sum -= poisson * (1.0 - (q / p).powi((z - k) as i32));
    }
    sum.clamp(0.0, 1.0)
}

pub const FINALITY_WARNING: &str = "Probabilistic finality only: an attacker with >50% of hashrate \
can reorganize any number of confirmations with probability 1 (Attack #1). Confirmations reduce \
risk only against attackers below 50% hashrate.";

/// Risk table for assumed attacker hashrate shares at `confirmations` depth.
pub fn risk_table(confirmations: u64) -> Vec<(f64, f64)> {
    [0.10, 0.25, 0.30, 0.40, 0.45, 0.51]
        .iter()
        .map(|&q| (q, attacker_success_probability(q, confirmations)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn close(a: f64, b: f64) -> bool {
        (a - b).abs() < 5e-7
    }

    #[test]
    fn matches_nakamoto_whitepaper_table() {
        // Values printed in the whitepaper §11 (7 decimal places).
        assert!(close(attacker_success_probability(0.1, 0), 1.0));
        assert!(close(attacker_success_probability(0.1, 1), 0.2045873));
        assert!(close(attacker_success_probability(0.1, 2), 0.0509779));
        assert!(close(attacker_success_probability(0.1, 5), 0.0009137));
        assert!(close(attacker_success_probability(0.1, 10), 0.0000012));
        assert!(close(attacker_success_probability(0.3, 5), 0.1773523));
        assert!(close(attacker_success_probability(0.3, 10), 0.0416605));
    }

    #[test]
    fn majority_attacker_always_wins() {
        for z in [0u64, 1, 6, 100, 10_000] {
            assert_eq!(attacker_success_probability(0.5, z), 1.0);
            assert_eq!(attacker_success_probability(0.51, z), 1.0);
        }
        assert_eq!(attacker_success_probability(0.0, 6), 0.0);
    }
}
