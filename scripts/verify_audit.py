#!/usr/bin/env python3
"""Build artifacts/verify_manifest.json (SHA-256 digests) and enforce strict audit gates.
Exits non-zero if any claim lacks a hashed artifact, mismatches its artifact value,
marks an EXTERNAL_NON_PROVEN claim as SUPPORTED/PASS, or weakens PUBLIC_MAINNET_LAUNCH_BLOCKED."""
import hashlib, json, re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

def sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()

def json_ptr(obj, ptr: str):
    cur = obj
    for tok in ptr.lstrip("/").split("/"):
        if not tok:
            continue
        cur = cur[int(tok)] if isinstance(cur, list) else cur[tok]
    return cur

def main():
    errors = []
    files_to_hash = []
    # 1. Cargo.lock
    files_to_hash.append(ROOT / "Cargo.lock")
    # 2. Release binaries
    for b in ["meridian-node", "meridian-cli", "meridian-lab", "meridian-validator", "meridian-audit"]:
        p = ROOT / "target/release" / b
        if p.exists():
            files_to_hash.append(p)
        else:
            errors.append(f"missing release binary: {p}")
    # 3. experiments/data & experiments/graphs
    for sub in ["experiments/data", "experiments/graphs", "docs"]:
        for p in sorted((ROOT / sub).rglob("*")):
            if p.is_file():
                files_to_hash.append(p)
    # 4. artifacts/ (excluding verify_manifest.json itself)
    for p in sorted((ROOT / "artifacts").rglob("*")):
        if p.is_file() and p.name != "verify_manifest.json":
            files_to_hash.append(p)

    manifest = {}
    for p in files_to_hash:
        rel = p.relative_to(ROOT).as_posix()
        manifest[rel] = {"sha256": sha256(p), "bytes": p.stat().st_size}

    # Gate 1: PUBLIC_MAINNET_LAUNCH_BLOCKED = true in source
    cons = (ROOT / "crates/meridian-core/src/consensus.rs").read_text()
    if "pub const PUBLIC_MAINNET_LAUNCH_BLOCKED: bool = true;" not in cons:
        errors.append("PUBLIC_MAINNET_LAUNCH_BLOCKED != true in consensus.rs")

    # Gate 2: Every claim in docs/claims_registry.json maps to an existing hashed artifact and exact value
    reg = json.load(open(ROOT / "docs/claims_registry.json"))
    for c in reg["claims"]:
        art = c["artifact"]
        if art not in manifest:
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
        if art not in manifest:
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

    out = {
        "schema_version": 1,
        "mainnet_launch_blocked": True,
        "total_attested_files": len(manifest),
        "registered_claims_checked": len(reg["claims"]),
        "matrix_claims_checked": len(matrix_rows),
        "verification_passed": len(errors) == 0,
        "errors": errors,
        "files": manifest,
    }
    json.dump(out, open(ROOT / "artifacts/verify_manifest.json", "w"), indent=2)
    print(f"verify_audit: files={len(manifest)} claims={len(reg['claims'])} matrix={len(matrix_rows)} passed={len(errors)==0}")
    if errors:
        for e in errors:
            print("  ERROR:", e, file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()
