# Protocol 05: Adversarial, Boundary, and Negative-Control Testing

## Mandatory Constraints
- Every state-mutating consensus or accounting function must guarantee error-path atomicity: any returned `Err` leaves prior state bit-for-bit intact.
- Tests must include boundary values (0, 1, dust thresholds, `u64::MAX`, `u128::MAX` overflow guards), negative controls (invalid signatures, oversized blocks, premature activation, rejected mempool inserts), and deterministic simulation testing (DST).

## Acceptance Criteria
- `apply_block_fees_errors_leave_prior_state_intact` passes across all 6 error paths.
- Seeded fuzzing (`meridian-audit fuzz`) and DST (`meridian-audit dst`, 8 seeds × 6 nodes) pass in CI with 0 invariant violations.
