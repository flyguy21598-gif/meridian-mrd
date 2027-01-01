#!/usr/bin/env python3
"""Independent read-only verifier for Meridian's Engineering Acceptance Protocol.

Enforces docs/protocol/acceptance.lock.json:
  1. Verifies SHA-256 hashes of all protected protocol, gate, oracle, and workflow files.
  2. Verifies frozen consensus guardrails (PUBLIC_MAINNET_LAUNCH_BLOCKED = true).
  3. Optionally checks git diff (--check-protected-diff <base_ref>) to block unauthorized
     builder edits to protected protocol/acceptance files in pull requests.
  4. Executes mandatory acceptance gates when --run-gates is passed (used in CI).
  5. Strictly read-only by default; --rebaseline is reserved for explicit human rebaselining.
"""

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LOCK_PATH = ROOT / "docs/protocol/acceptance.lock.json"

PROTECTED_FILES = [
    "AGENTS.md",
    "CLAUDE.md",
    ".github/CODEOWNERS",
    "docs/protocol/ENGINEERING_ACCEPTANCE.md",
    "docs/protocol/01_PROOF_BEFORE_COMPLETION.md",
    "docs/protocol/02_CONSENSUS_SAFETY_AND_PARITY.md",
    "docs/protocol/03_FORMAL_VERIFICATION_AND_BOUNDS.md",
    "docs/protocol/04_REPRODUCIBLE_BUILD_AND_MANIFEST.md",
    "docs/protocol/05_ADVERSARIAL_AND_NEGATIVE_TESTING.md",
    "docs/protocol/06_BACKUP_RECOVERY_AND_REPLAY.md",
    "docs/protocol/07_CRYPTOGRAPHY_AND_KEY_HYGIENE.md",
    "docs/protocol/08_INFRASTRUCTURE_AND_GATEWAY_TRUTH.md",
    "docs/protocol/09_MONETARY_CHANGE_AND_ACTIVATION_GATE.md",
    "docs/protocol/10_EVIDENCE_LEDGER_AND_INCIDENT_PRESERVATION.md",
    "scripts/verify_acceptance.py",
    ".github/workflows/acceptance.yml",
    "scripts/verify_audit.py",
    "scripts/oracle/verify_mip0005_reservoir.py",
    "deploy/cloudrun-gateway/server.test.mjs",
]

LOCKED_INVARIANTS = {
    "mainnet_launch_blocked_file": "crates/meridian-core/src/consensus.rs",
    "mainnet_launch_blocked_pattern": r"pub const PUBLIC_MAINNET_LAUNCH_BLOCKED:\s*bool\s*=\s*true;",
    "frozen_research_tag": "mip0005-research-v1",
    "frozen_research_commit": "561b9f8",
    "min_rust_tests": 60,
    "min_gateway_tests": 5,
    "min_kani_monetary_harnesses": 9,
}


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_lock_payload() -> dict:
    files = {}
    for rel in PROTECTED_FILES:
        p = ROOT / rel
        if not p.is_file():
            raise FileNotFoundError(f"missing protected file: {rel}")
        files[rel] = {
            "sha256": sha256_file(p),
            "bytes": p.stat().st_size,
        }
    return {
        "schema_version": 1,
        "protocol": "docs/protocol/ENGINEERING_ACCEPTANCE.md",
        "invariants": LOCKED_INVARIANTS,
        "protected_files": files,
    }


def verify_lock(errors: list[str]) -> dict | None:
    if not LOCK_PATH.is_file():
        errors.append("missing docs/protocol/acceptance.lock.json")
        return None
    lock = json.loads(LOCK_PATH.read_text(encoding="utf-8"))
    committed = lock.get("protected_files", {})
    for rel in PROTECTED_FILES:
        p = ROOT / rel
        if not p.is_file():
            errors.append(f"protected file missing on disk: {rel}")
            continue
        if rel not in committed:
            errors.append(f"protected file missing from acceptance.lock.json: {rel}")
            continue
        actual_hash = sha256_file(p)
        expected_hash = committed[rel].get("sha256")
        if actual_hash != expected_hash:
            errors.append(
                f"protected file hash mismatch for {rel}: actual={actual_hash} != locked={expected_hash}"
            )
    return lock


def verify_invariants(lock: dict, errors: list[str]):
    inv = lock.get("invariants", {})
    cons_path = ROOT / inv.get("mainnet_launch_blocked_file", "crates/meridian-core/src/consensus.rs")
    pat = inv.get("mainnet_launch_blocked_pattern", LOCKED_INVARIANTS["mainnet_launch_blocked_pattern"])
    if not cons_path.is_file():
        errors.append(f"missing consensus file: {cons_path}")
    else:
        text = cons_path.read_text(encoding="utf-8")
        if not re.search(pat, text):
            errors.append("CRITICAL INVARIANT VIOLATION: PUBLIC_MAINNET_LAUNCH_BLOCKED = true not found")

    kani_log = ROOT / "artifacts/formal/kani_mip0005_proof.txt"
    if not kani_log.is_file():
        errors.append("missing verbatim Kani proof log: artifacts/formal/kani_mip0005_proof.txt")
    else:
        raw = kani_log.read_text(encoding="utf-8", errors="replace")
        min_kani = int(inv.get("min_kani_monetary_harnesses", 9))
        m = re.search(r"Complete - (\d+) successfully verified harnesses, (\d+) failures, (\d+) total\.", raw)
        if not m:
            errors.append("Kani proof log missing final Complete summary line")
        else:
            passed, failed, total = int(m.group(1)), int(m.group(2)), int(m.group(3))
            if failed != 0 or passed < min_kani or passed != total:
                errors.append(
                    f"Kani proof gate failed: passed={passed} failed={failed} total={total} (min={min_kani})"
                )


def check_protected_diff(base_ref: str, errors: list[str]):
    try:
        out = subprocess.check_output(
            ["git", "diff", "--name-only", f"{base_ref}...HEAD"],
            cwd=ROOT,
            text=True,
        )
    except Exception as e:
        errors.append(f"failed to compute protected diff against {base_ref}: {e}")
        return
    changed = {line.strip() for line in out.splitlines() if line.strip()}
    protected_set = set(PROTECTED_FILES) | {"docs/protocol/acceptance.lock.json"}
    touched = sorted(changed & protected_set)
    if touched:
        errors.append(
            "UNAUTHORIZED PROTECTED-FILE MODIFICATION (requires explicit human rebaseline): "
            + ", ".join(touched)
        )


def run_mandatory_gates(lock: dict, allow_rebuilt_binaries: bool, errors: list[str]):
    inv = lock.get("invariants", {})
    min_rust = int(inv.get("min_rust_tests", 60))

    # Gate 1: Rust workspace test suite (count verified >= min_rust)
    proc = subprocess.run(
        ["cargo", "test", "--workspace", "--release", "--locked"],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        errors.append(f"cargo test failed (exit {proc.returncode}):\n{proc.stdout[-800:]}\n{proc.stderr[-800:]}")
    else:
        passed_counts = [int(m.group(1)) for m in re.finditer(r"test result: ok\. (\d+) passed; 0 failed;", proc.stdout)]
        total_passed = sum(passed_counts)
        if total_passed < min_rust:
            errors.append(f"Rust test count regression: {total_passed} < locked minimum {min_rust}")
        else:
            print(f"[MEASURED] Rust workspace tests: {total_passed} passed, 0 failed (min={min_rust})")

    # Gate 2: Stateless gateway automated tests
    gw_proc = subprocess.run(
        ["node", "--test", "deploy/cloudrun-gateway/server.test.mjs"],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    if gw_proc.returncode != 0:
        errors.append(f"gateway tests failed (exit {gw_proc.returncode}): {gw_proc.stderr[-400:]}")
    else:
        print("[MEASURED] Cloud Run stateless gateway tests: PASS")

    # Gate 3: Independent Python MIP-0005 differential replay (10k block-by-block + 1M sequential digest)
    py_proc = subprocess.run(
        ["python3", "scripts/oracle/verify_mip0005_reservoir.py"],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    if py_proc.returncode != 0:
        errors.append(f"MIP-0005 Python oracle failed (exit {py_proc.returncode}): {py_proc.stderr[-400:]}")
    else:
        for line in py_proc.stdout.strip().splitlines():
            print(f"[MEASURED] {line}")

    # Gate 4: Attested audit manifest
    audit_cmd = ["python3", "scripts/verify_audit.py"]
    if allow_rebuilt_binaries:
        audit_cmd.append("--allow-rebuilt-binaries")
    aud_proc = subprocess.run(audit_cmd, cwd=ROOT, capture_output=True, text=True)
    if aud_proc.returncode != 0:
        errors.append(f"verify_audit.py failed (exit {aud_proc.returncode}): {aud_proc.stdout[-500:]}")
    else:
        print(f"[MEASURED] {aud_proc.stdout.strip()}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Independent read-only Engineering Acceptance verifier")
    ap.add_argument(
        "--rebaseline",
        action="store_true",
        help="Explicitly regenerate docs/protocol/acceptance.lock.json (human-authorized rebaseline only)",
    )
    ap.add_argument(
        "--run-gates",
        action="store_true",
        help="Execute mandatory Rust, gateway, MIP-0005 Python oracle, and audit manifest gates",
    )
    ap.add_argument(
        "--allow-rebuilt-binaries",
        action="store_true",
        help="Pass --allow-rebuilt-binaries to scripts/verify_audit.py (for CI runners)",
    )
    ap.add_argument(
        "--check-protected-diff",
        metavar="BASE_REF",
        help="Fail if any protected protocol/acceptance file was modified relative to BASE_REF",
    )
    args = ap.parse_args()

    if args.rebaseline:
        payload = build_lock_payload()
        LOCK_PATH.parent.mkdir(parents=True, exist_ok=True)
        LOCK_PATH.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        print(f"acceptance[rebaseline]: locked {len(payload['protected_files'])} protected files in {LOCK_PATH.relative_to(ROOT)}")
        return 0

    errors: list[str] = []
    lock = verify_lock(errors)
    if lock is not None:
        verify_invariants(lock, errors)
    if args.check_protected_diff:
        check_protected_diff(args.check_protected_diff, errors)
    if args.run_gates and lock is not None:
        run_mandatory_gates(lock, args.allow_rebuilt_binaries, errors)

    if errors:
        for err in errors:
            print(f"ACCEPTANCE FAIL: {err}", file=sys.stderr)
        print(f"acceptance[verify]: passed=False errors={len(errors)}", file=sys.stderr)
        return 1

    print(f"acceptance[verify]: protected_files={len(PROTECTED_FILES)} passed=True")
    return 0


if __name__ == "__main__":
    sys.exit(main())
