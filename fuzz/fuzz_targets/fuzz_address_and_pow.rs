#![no_main]
use libfuzzer_sys::fuzz_target;
use meridian_crypto::Address;
use meridian_monetary::{compute_bounded_tail_subsidy, consensus_block_subsidy};
use meridian_pow::{bits_to_target, block_work, target_to_bits};

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        if let Ok(addr) = Address::decode(s) {
            let reencoded = addr.encode();
            let decoded_again = Address::decode(&reencoded).expect("round-trip decode must succeed");
            assert_eq!(addr, decoded_again);
        }
    }

    if data.len() >= 4 {
        let bits = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
        let target = bits_to_target(bits);
        let _ = target_to_bits(&target);
        let _ = block_work(bits);
    }

    if data.len() >= 16 {
        let height = u64::from_le_bytes(data[0..8].try_into().unwrap());
        let fees = u64::from_le_bytes(data[8..16].try_into().unwrap());
        let tail = compute_bounded_tail_subsidy(fees);
        let sub = consensus_block_subsidy(height, fees);
        if height == 0 {
            assert_eq!(sub, 0);
        } else {
            assert!(sub >= tail);
        }
    }
});
