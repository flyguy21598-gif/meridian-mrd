#![no_main]
use libfuzzer_sys::fuzz_target;
use meridian_net::{compact_decode_json, NetMessage, MAX_FRAME_BYTES};

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_FRAME_BYTES {
        return;
    }
    let _ = serde_json::from_slice::<NetMessage>(data);
    if let Ok(decoded) = compact_decode_json(data) {
        let _ = serde_json::from_slice::<NetMessage>(&decoded);
    }
});
