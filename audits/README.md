# External Security Audits

**Current Status: No independent external third-party security audit has been completed yet.**

## Policy
This directory is reserved exclusively for **unedited, independently authored** external security, cryptographic, and economic audit reports.

- Internal self-tests, differential oracles, mutation tests, and fault-injection results are **not** external audits and live separately in `docs/` and `artifacts/`.
- `PUBLIC_MAINNET_LAUNCH_BLOCKED = true` remains enforced in `crates/meridian-core/src/consensus.rs` until independent external review is completed and published here.
- For vulnerability disclosure instructions, see [SECURITY.md](../SECURITY.md).
- For the file-by-file in-scope map and trust boundaries prepared for external reviewers, see [docs/AUDIT_SCOPE.md](../docs/AUDIT_SCOPE.md).
