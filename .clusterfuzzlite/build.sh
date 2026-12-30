#!/bin/bash -eu
cd "$SRC/meridian"
cargo fuzz build --release --target x86_64-unknown-linux-gnu
for target in fuzz_address_and_pow fuzz_wire_decode fuzz_tx_and_block; do
  cp "fuzz/target/x86_64-unknown-linux-gnu/release/$target" "$OUT/$target"
done
