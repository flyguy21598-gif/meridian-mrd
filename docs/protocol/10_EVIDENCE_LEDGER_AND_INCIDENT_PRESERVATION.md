# Protocol 10: Evidence Ledger and Failure Preservation

## Mandatory Constraints
- Both passing AND failing verification runs must be preserved verbatim; never erase or conceal prior failures to present a clean history.
- Every recorded result must bind to an exact git commit, run ID, and evidence class (`MEASURED`, `PROVEN`, `INFERRED`, or `UNVERIFIED`).

## Preserved Failure & Incident History
- **`29be8d1` (Independent Audit FAIL):** 7 findings (intra-block reorg UTXO inflation, cross-preset signing domain, oversized side-branch storage, mempool eviction on rejected insert, backup overwrite, manifest verifier binary-tamper gap, genesis timestamp). Fixed in `cf9a5da` / `9ba2351`.
- **`2612118` (Live Deep-Fork Sync Stall):** Partitioned seeds stalled on >256-block side-chain sync; fixed in `crates/meridian-net/src/lib.rs` with permanent regression test `deep_fork_over_256_blocks_syncs_and_matches_utxo_state` (`8a5f920`).
- **`8a5f920` (18:02 UTC Cold-Start `height: 0` HOLD):** Ephemeral Cloud Run `/tmp` node scaled to zero and served `HTTP 200` at `height: 0`; replaced with stateless HTTPS explorer gateway (`15fdd1a`).
- **`69bee41` (CI Manifest Drift FAIL — Run `53098680463`):** `scripts/verify_audit.py` swept untracked local `scripts/oracle/__pycache__/*.pyc` files into `artifacts/verify_manifest.json` (`238` files locally vs `236` on clean CI checkout), failing both `ci.yml` and `acceptance.yml`. Fixed by filtering non-reproducible cache/bytecode files in `scripts/verify_audit.py` and verifying from a clean git checkout.

## Acceptance Criteria
- Frozen baseline tag `mip0005-research-v1` (`561b9f8`) remains intact.
- Clean-checkout verification passes `scripts/verify_acceptance.py --run-gates --allow-rebuilt-binaries` with 0 errors.
