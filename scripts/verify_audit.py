#!/usr/bin/env python3
"""Verify artifacts/verify_manifest.json (SHA-256 digests) and enforce strict audit gates.

Default mode (`python3 scripts/verify_audit.py`) is strictly READ-ONLY verification:
  - Never overwrites `artifacts/verify_manifest.json`.
  - Verifies every attested file's SHA-256 digest against the committed manifest.
  - Verifies every release binary in `target/release/` has valid executable magic bytes
    (ELF / Mach-O / PE) and executable permissions, rejecting inert text replacements.
  - Pass `--allow-rebuilt-binaries` on CI runners where freshly compiled binaries have
    different build-path hashes (still enforces executable magic + all non-binary hashes).
  - Pass `--write-manifest` explicitly to regenerate `artifacts/verify_manifest.json`.
"""
import argparse, hashlib, json, os, re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RELEASE_BINS = [
    "meridian-node",
    "meridian-cli",
    "meridian-lab",
    "meridian-validator",
    "meridian-audit",
]

# Valid native executable magic headers: ELF, Mach-O (32/64/fat), PE/MZ
EXEC_MAGICS = (
    b"\x7fELF",
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"MZ",
)

def sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()

def is_real_executable(p: Path) -> tuple[bool, str]:
    if not p.is_file():
        return False, "not a regular file"
    size = p.stat().st_size
    if size < 4096:
        return False, f"suspiciously small binary ({size} bytes)"
    with open(p, "rb") as f:
        head = f.read(4)
    if not any(head.startswith(m) for m in EXEC_MAGICS):
        return False, f"invalid executable magic {head!r} (inert text or non-binary)"
    if os.name != "nt" and not os.access(p, os.X_OK):
        return False, "file is not executable (+x missing)"
    return True, "ok"

def json_ptr(obj, ptr: str):
    cur = obj
    for tok in ptr.lstrip("/").split("/"):
        if not tok:
            continue
        cur = cur[int(tok)] if isinstance(cur, list) else cur[tok]
    return cur

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--write-manifest",
        action="store_true",
        help="Explicitly regenerate artifacts/verify_manifest.json after verifying all gates",
    )
    ap.add_argument(
        "--allow-rebuilt-binaries",
        action="store_true",
        help="Verify release binary executable format without requiring bit-identical hashes to committed manifest (for CI runners)",
    )
    args = ap.parse_args()

    errors = []
    files_to_hash = []
    # 1. Cargo.lock
    files_to_hash.append(ROOT / "Cargo.lock")
    # 2. Release binaries
    release_rel_set = set()
    for b in RELEASE_BINS:
        p = ROOT / "target/release" / b
        rel = p.relative_to(ROOT).as_posix()
        release_rel_set.add(rel)
        if not p.exists():
            errors.append(f"missing release binary: {p}")
        else:
            ok, reason = is_real_executable(p)
            if not ok:
                errors.append(f"invalid release binary {rel}: {reason}")
            files_to_hash.append(p)
    # 3. Rust source tree (crates/**/*.rs) for full source-bound provenance
    for p in sorted((ROOT / "crates").rglob("*.rs")):
        if p.is_file():
            files_to_hash.append(p)
    # 4. experiments/data, experiments/graphs, docs, scripts/oracle, deploy/cloudrun-gateway
    # Strictly exclude non-reproducible cache/bytecode files (__pycache__, *.pyc, *.pyo, .DS_Store, node_modules)
    def is_reproducible(path: Path) -> bool:
        if not path.is_file():
            return False
        if any(part in ("__pycache__", "node_modules", ".pytest_cache") for part in path.parts):
            return False
        if path.suffix in (".pyc", ".pyo") or path.name == ".DS_Store":
            return False
        return True

    for sub in ["experiments/data", "experiments/graphs", "docs", "scripts/oracle", "deploy/cloudrun-gateway"]:
        for p in sorted((ROOT / sub).rglob("*")):
            if is_reproducible(p):
                files_to_hash.append(p)
    # 5. artifacts/ (excluding verify_manifest.json itself)
    for p in sorted((ROOT / "artifacts").rglob("*")):
        if is_reproducible(p) and p.name != "verify_manifest.json":
            files_to_hash.append(p)

    actual_manifest = {}
    for p in files_to_hash:
        rel = p.relative_to(ROOT).as_posix()
        actual_manifest[rel] = {"sha256": sha256(p), "bytes": p.stat().st_size}

    # Gate 0 (Default Verify Mode): Independently verify against committed artifacts/verify_manifest.json
    manifest_path = ROOT / "artifacts/verify_manifest.json"
    if not args.write_manifest:
        if not manifest_path.exists():
            errors.append("missing committed artifacts/verify_manifest.json")
        else:
            committed = json.load(open(manifest_path)).get("files", {})
            for rel, expected_entry in committed.items():
                if rel not in actual_manifest:
                    errors.append(f"attested file missing on disk: {rel}")
                    continue
                if rel in release_rel_set and args.allow_rebuilt_binaries:
                    continue
                act = actual_manifest[rel]
                if act["sha256"] != expected_entry.get("sha256"):
                    errors.append(
                        f"sha256 mismatch for {rel}: actual={act['sha256']} != committed={expected_entry.get('sha256')}"
                    )
                if act["bytes"] != expected_entry.get("bytes"):
                    errors.append(
                        f"byte-size mismatch for {rel}: actual={act['bytes']} != committed={expected_entry.get('bytes')}"
                    )

    # Gate 1: PUBLIC_MAINNET_LAUNCH_BLOCKED = true in source
    cons = (ROOT / "crates/meridian-core/src/consensus.rs").read_text()
    if "pub const PUBLIC_MAINNET_LAUNCH_BLOCKED: bool = true;" not in cons:
        errors.append("PUBLIC_MAINNET_LAUNCH_BLOCKED != true in consensus.rs")

    # Gate 2: Every claim in docs/claims_registry.json maps to an existing hashed artifact and exact value
    reg = json.load(open(ROOT / "docs/claims_registry.json"))
    for c in reg["claims"]:
        art = c["artifact"]
        if art not in actual_manifest:
            errors.append(f"claim {c['id']}: artifact {art} missing from manifest")
            continue
        try:
            data = json.load(open(ROOT / art))
            actual = json_ptr(data, c["pointer"])
            if actual != c["expected"]:
                errors.append(f"claim {c['id']}: {art}{c['pointer']} actual={actual!r} != expected={c['expected']!r}")
        except Exception as e:
            errors.append(f"claim {c['id']}: failed to resolve {art}{c['pointer']}: {e}")
        doc_path = ROOT / c["doc"]
        if not doc_path.exists():
            errors.append(f"claim {c['id']}: doc {c['doc']} does not exist")

    # Gate 3: Every claim in CLAIM_PROOF_MATRIX.md has a valid backing artifact in manifest,
    #         and NO EXTERNAL_NON_PROVEN claim is marked SUPPORTED/PASS/VERIFIED
    matrix_text = (ROOT / "docs/CLAIM_PROOF_MATRIX.md").read_text()
    matrix_rows = re.findall(r"^\|\s*`([^`]+)`\s*\|[^|]+\|\s*\*\*([^*]+)\*\*\s*\|\s*`([^`]+)`\s*\|\s*`([^`]+)`\s*\|", matrix_text, re.M)
    if len(matrix_rows) < 20:
        errors.append(f"expected >=20 rows in CLAIM_PROOF_MATRIX.md, got {len(matrix_rows)}")
    for cid, status, tier, art in matrix_rows:
        if art not in actual_manifest:
            errors.append(f"matrix {cid}: backing artifact {art} missing from manifest")
        if tier == "EXTERNAL_NON_PROVEN" and status.upper() in ("SUPPORTED", "PASS", "VERIFIED"):
            errors.append(f"matrix {cid}: EXTERNAL_NON_PROVEN claim illegally marked {status}")

    # Gate 4: Evidence ledger JSON must keep EV-08 and EV-10 as NOT YET TESTABLE, EV-09 as DISPROVED
    ev = {e["claim_id"]: e["classification"] for e in json.load(open(ROOT / "experiments/data/evidence_ledger.json"))}
    for cid, must in [("EV-08", "NOT YET TESTABLE"), ("EV-09", "DISPROVED"), ("EV-10", "NOT YET TESTABLE"), ("EV-11", "SUPPORTED")]:
        if ev.get(cid) != must:
            errors.append(f"evidence_ledger.json {cid}={ev.get(cid)!r}, required {must!r}")

    # Gate 5: No unresolved TBD/TODO/FIXME markers in generated audit docs
    for d in ["docs/AUDIT_HARDENING_REPORT.md", "docs/CLAIM_PROOF_MATRIX.md", "docs/EVIDENCE_LEDGER.md"]:
        txt = (ROOT / d).read_text()
        if re.search(r"\b(TODO|TBD|FIXME|PLACEHOLDER)\b", txt):
            errors.append(f"unresolved placeholder marker found in {d}")

    if args.write_manifest and not errors:
        out = {
            "schema_version": 1,
            "mainnet_launch_blocked": True,
            "total_attested_files": len(actual_manifest),
            "registered_claims_checked": len(reg["claims"]),
            "matrix_claims_checked": len(matrix_rows),
            "verification_passed": True,
            "errors": [],
            "files": actual_manifest,
        }
        json.dump(out, open(manifest_path, "w"), indent=2)

    mode = "write-manifest" if args.write_manifest else "verify"
    print(f"verify_audit[{mode}]: files={len(actual_manifest)} claims={len(reg['claims'])} matrix={len(matrix_rows)} passed={len(errors)==0}")
    if errors:
        for e in errors:
            print("  ERROR:", e, file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()
