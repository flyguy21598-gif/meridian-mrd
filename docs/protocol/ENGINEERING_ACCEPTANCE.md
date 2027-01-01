# ENGINEERING DIRECTIVE: PROOF BEFORE COMPLETION

**Status:** MANDATORY — Applies to all contributors and all coding agents working on Meridian (`MRD`).  
**Lockfile:** [`docs/protocol/acceptance.lock.json`](./acceptance.lock.json)  
**Independent Verifier:** [`scripts/verify_acceptance.py`](../../scripts/verify_acceptance.py)  
**Independent CI Gate:** [`.github/workflows/acceptance.yml`](../../.github/workflows/acceptance.yml)

---

## Core Objective

Your objective is to satisfy the original requirement, **not** to produce a passing result.

Completion is a **verified state transition**, not an assertion made by the builder.

---

## The Eight Mandatory Rules

1. **Freeze Before Building:**  
   Before building, freeze the baseline, constraints, acceptance tests, metrics, input domain, and required evidence. Record their cryptographic hashes in [`docs/protocol/acceptance.lock.json`](./acceptance.lock.json).

2. **No Weakening or Reinterpreting Gates:**  
   Never weaken, skip, narrow, replace, or reinterpret a requirement to obtain `PASS`. If a test, oracle, or formal solver fails, **preserve the failure**. Any proposed amendment to a gate, bound, or requirement must be separately authorized by the repository owner and explicitly rebaselined.

3. **Separation of Builder and Acceptance Authority:**  
   Implementation may change; acceptance authority may not. Run checks through an independent, read-only verifier ([`scripts/verify_acceptance.py`](../../scripts/verify_acceptance.py)) and independent CI workflow ([`.github/workflows/acceptance.yml`](../../.github/workflows/acceptance.yml)) outside the builder's control.

4. **Verify the Actual Delivery Path:**  
   Verify the actual production code and delivery path — not a substitute, mock, hand-modeled copy, or simplified model. Include boundary cases, negative controls, error-path atomicity, and regressions.

5. **Exact Provenance & Raw Logs:**  
   Bind every result to the exact git commit, dependency lockfile (`Cargo.lock`), configuration, inputs, and executable. Retain raw verification logs (e.g., `artifacts/formal/kani_mip0005_proof.txt`). Never invent evidence or infer a full-system pass from component success.

6. **Strict Evidence Taxonomy:**  
   Explicitly distinguish:
   - **`MEASURED`**: Directly observed from an executed run bound to a specific commit and log.
   - **`PROVEN`**: Formally verified by a solver (e.g., Kani/CBMC) — and **only within its actual verified input domain and fixed parameters**.
   - **`INFERRED`**: Reasoned from partial measurements or component results (never sufficient alone to mark a mandatory gate `DONE`).
   - **`UNVERIFIED`**: Not executed or not independently checked in the current state.

7. **Strict Completion Criterion (`DONE` vs `FAIL`/`UNRESOLVED`):**  
   `DONE` requires **every** original mandatory gate to pass. Otherwise report `FAIL` or `UNRESOLVED`, the precise reason, and the smallest remaining corrective step.

8. **Preserve the Frozen Working Version:**  
   Preserve frozen baselines and tags (e.g., `mip0005-research-v1` at `561b9f8`, `PUBLIC_MAINNET_LAUNCH_BLOCKED = true`). No deployment, merge, or consensus activation based on incomplete evidence.

---

## Builder-Edit Protection Policy

The following governance and acceptance-authority files are **protected** and MUST NOT be modified by a builder agent unless the human repository owner explicitly authorizes a rebaseline:

- `AGENTS.md`
- `CLAUDE.md`
- `.github/CODEOWNERS`
- `docs/protocol/ENGINEERING_ACCEPTANCE.md`
- `docs/protocol/acceptance.lock.json`
- `scripts/verify_acceptance.py`
- `.github/workflows/acceptance.yml`

Unauthorized modification of any protected file causes [`scripts/verify_acceptance.py`](../../scripts/verify_acceptance.py) and [`.github/workflows/acceptance.yml`](../../.github/workflows/acceptance.yml) to **FAIL** automatically.
