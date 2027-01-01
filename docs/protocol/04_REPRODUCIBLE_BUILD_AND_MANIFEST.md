# Protocol 04: Reproducible Builds and Attested Manifests

## Mandatory Constraints
- All Rust builds must run with `--locked` against `Cargo.lock`; all Python oracle dependencies must be hash-pinned (`--require-hashes`).
- `artifacts/verify_manifest.json` must include **only reproducible tracked files** — never ephemeral cache or bytecode files (`__pycache__`, `*.pyc`, `*.pyo`, `.DS_Store`, `node_modules`).
- `scripts/verify_audit.py` is strictly read-only by default and rejects inert/non-executable binaries.

## Acceptance Criteria
- `python3 scripts/verify_audit.py --allow-rebuilt-binaries` passes on a clean git checkout with zero missing or extra attested files.
- All four GitHub Actions workflows (`ci.yml`, `acceptance.yml`, `security-audit.yml`, `scorecard.yml`) pass on the exact commit.
