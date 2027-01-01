# Meridian (`MRD`) Agent Instructions

## Mandatory Pre-Work Requirement

Before reading code, proposing changes, running builds, or reporting any result, every coding agent **MUST** load and obey the full mandatory directive in:

- [`docs/protocol/ENGINEERING_ACCEPTANCE.md`](docs/protocol/ENGINEERING_ACCEPTANCE.md)

## Frozen Invariants & Protected Acceptance Authority

1. **Consensus / Mainnet Hold:** `PUBLIC_MAINNET_LAUNCH_BLOCKED = true` in `crates/meridian-core/src/consensus.rs` MUST remain enforced. `MIP-0005` consensus activation remains `HOLD` until explicitly authorized after all formal, differential, and reorg gates pass.
2. **Frozen Baselines:** Do not delete, move, or rewrite frozen milestone tags (e.g., `mip0005-research-v1` on `561b9f8`).
3. **Protected Acceptance Files (No Self-Modification):** Do **not** edit `AGENTS.md`, `CLAUDE.md`, `.github/CODEOWNERS`, `docs/protocol/ENGINEERING_ACCEPTANCE.md`, `docs/protocol/acceptance.lock.json`, `scripts/verify_acceptance.py`, or `.github/workflows/acceptance.yml` without explicit human rebaseline authorization.
4. **Independent Verification:** Before reporting `DONE`, run the read-only verifier:
   ```bash
   python3 scripts/verify_acceptance.py --allow-rebuilt-binaries
   ```
   and classify every claim strictly as `MEASURED`, `PROVEN` (with exact domain), `INFERRED`, or `UNVERIFIED`.
