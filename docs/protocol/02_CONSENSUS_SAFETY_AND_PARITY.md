# Protocol 02: Consensus Safety and Multi-Language Parity

## Mandatory Constraints
- `PUBLIC_MAINNET_LAUNCH_BLOCKED = true` in `crates/meridian-core/src/consensus.rs` remains unconditionally enforced.
- All consensus state transitions (PoW, LWMA, UTXO, coinbase maturity, fee accounting, reorg disconnect/connect) use deterministic integer arithmetic with zero floating-point operations.
- Every consensus rule change requires 3-way differential parity across Rust (`meridian-core`), Python (`scripts/oracle`), and Go (`clients/meridian-go-verifier`).

## Acceptance Criteria
- `cargo test --workspace --release --locked` passes with 0 failures (`>= 60` tests).
- Go verifier (`go test ./...`) and Python differential oracles (`diff_vectors.py`, `diff_crypto_and_chain.py`) pass on all 24 replay archives.
- Deep-fork (>256 blocks) P2P recovery test verifies both header agreement AND bit-for-bit UTXO-set agreement.
