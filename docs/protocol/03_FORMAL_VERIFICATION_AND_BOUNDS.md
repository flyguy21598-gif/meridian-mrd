# Protocol 03: Formal Verification and Honest Proof Bounds

## Mandatory Constraints
- Formal proofs (AWS Kani / CBMC) must invoke actual production functions rather than hand-modeled copies of state transitions.
- Every proof must explicitly state its exact verified input domain and any fixed parameters (never extrapolate a fixed-parameter or narrow-domain proof to arbitrary parameters).
- Raw verbatim solver logs must be committed under `artifacts/formal/`.

## Acceptance Criteria
- `cargo kani -p meridian-monetary` passes all `9 / 9` harnesses with `0` failures, including full-`u64` modular split/drip proofs and true `u128` inductive cumulative conservation + error-atomicity invoking `apply_fee_accounting_step`.
- Verbatim solver output is retained at `artifacts/formal/kani_mip0005_proof.txt` and checked by `scripts/verify_acceptance.py`.
