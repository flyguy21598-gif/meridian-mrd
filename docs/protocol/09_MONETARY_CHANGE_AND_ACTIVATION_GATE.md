# Protocol 09: Monetary Policy Changes and Activation-Gated Rollout

## Mandatory Constraints
- The existing `HybridBoundedTail` monetary policy must remain preserved untouched as the control baseline during research and simulation.
- Any monetary proposal (such as `MIP-0005`) must pass full continuous 100-year (`52,560,000`-block) simulation, parameter sensitivity sweeps, formal conservation/error-atomicity proofs, and independent cross-language differential replay (`verify_mip0005_reservoir.py`) before any consensus integration.
- Consensus integration must begin strictly on an **isolated local chain** (`activation_height` disabled / `u64::MAX` on `public_testnet`), verifying accounting, restart persistence, reorg rollback, and cross-language agreement before any public testnet activation is considered.

## Acceptance Criteria
- `python3 scripts/oracle/verify_mip0005_reservoir.py` passes both 10,000 block-by-block parity and 1,000,000-block sequential transition digest parity (`residual = 0`).
- `public_testnet` remains 100% untouched while `MIP-0005` is verified on an isolated local activation-gated chain.
