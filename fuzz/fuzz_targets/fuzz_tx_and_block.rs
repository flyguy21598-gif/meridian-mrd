#![no_main]
use libfuzzer_sys::fuzz_target;
use meridian_core::{
    validate_block_precheck, validate_tx_structure, Block, ChainParams, Transaction,
};

fuzz_target!(|data: &[u8]| {
    let params = ChainParams::public_testnet();
    if let Ok(tx) = serde_json::from_slice::<Transaction>(data) {
        let _ = tx.txid();
        let _ = validate_tx_structure(&tx, &params);
    }
    if let Ok(block) = serde_json::from_slice::<Block>(data) {
        let _ = validate_block_precheck(&block, &params);
    }
});
