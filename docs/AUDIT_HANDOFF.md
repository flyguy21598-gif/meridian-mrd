# Meridian (MRD) External Audit Handoff Package

This guide lets an independent auditor reproduce every build, test, benchmark, differential oracle check, and SHA-256 attestation in this repository from scratch.

## 1. Repository Map
- `crates/meridian-crypto` — Domain-separated BLAKE3, Bech32m addresses (v0 Ed25519, v1 Hybrid PQ), Ed25519 strict, NIST FIPS 204 ML-DSA-65, FIPS 205 SLH-DSA benchmarks, Argon2id + ChaCha20-Poly1305 keystore.
- `crates/meridian-pow` — `mrd-memdag`, `mrd-vwork`, `mrd-hybrid`, exact 256-bit `block_work`, exact 320-bit LWMA difficulty adjustment.
- `crates/meridian-monetary` — Zero-premine `HybridBoundedTail` (`0.50–2.00 MRD/block`) integer subsidy engine and 100-year simulator.
- `crates/meridian-core` — UTXO ledger, SQLite WAL storage (`CheckpointPolicy` + `VACUUM INTO`), mempool, bounded `OrphanPool`, Nakamoto §11 `finality`, `PUBLIC_MAINNET_LAUNCH_BLOCKED = true`.
- `crates/meridian-net` — Length-prefixed TCP P2P with socket-identity banning, token bucket, orphan-sync throttling, and byte-bounded IBD batching.
- `crates/meridian-node` / `meridian-cli` — Full node (same-origin guarded HTTP RPC + explorer/wallet UI) and CLI wallet.
- `crates/meridian-lab` / `meridian-validator` / `meridian-audit` — Mining/monetary/attack labs, independent 5-node validator, and deterministic audit/fault/replay harnesses.
- `scripts/oracle/` — Independent pure-Python BLAKE3, exact big-int consensus oracle, `cryptography`/`dilithium-py` crypto oracle, and chain-replay UTXO oracle.

## 2. Quick Verification (No Changes Required)
```bash
# 1. Run all Rust unit & integration tests
cargo test --workspace --release

# 2. Verify all 148 attested files, 17 metric claims, 21 matrix rows, and mainnet lock
python3 scripts/verify_audit.py

# 3. Replay all 24 archived partition/eclipse/orphan-flood scenarios byte-for-byte
./target/release/meridian-audit replay-verify
python3 scripts/oracle/diff_crypto_and_chain.py replay artifacts/replay artifacts/differential/chain_replay_oracle_report.json
```

## 3. Full End-to-End Reproduction
```bash
bash scripts/reproduce_all.sh
```

## 4. Primary Audit Documents
- [AUDIT_HARDENING_REPORT.md](AUDIT_HARDENING_REPORT.md) — Findings, fixes, and measured benchmarks.
- [CLAIM_PROOF_MATRIX.md](CLAIM_PROOF_MATRIX.md) — `DETERMINISTIC_PROOF` / `ADVERSARIAL_BOUND` / `EXTERNAL_NON_PROVEN` classification and epistemic limits.
- [EVIDENCE_LEDGER.md](EVIDENCE_LEDGER.md) — `EV-01..11` + `AUD-01..10`, commands, and artifact digests.
- [MAINNET_READINESS_CHECKLIST.md](MAINNET_READINESS_CHECKLIST.md) — External sign-off gates required before any mainnet launch.
- [MIP-0001_BINARY_WITNESS_ENCODING.md](MIP-0001_BINARY_WITNESS_ENCODING.md) — Proposed binary witness encoding upgrade.
- `artifacts/verify_manifest.json` — SHA-256 manifest of `Cargo.lock`, binaries, lab outputs, charts, replay archives, and docs.
