# Contributing to Meridian (MRD)

Meridian prioritizes **deterministic verification, cryptographic honesty, and reproducible evidence** over hype. All pull requests are verified automatically by `.github/workflows/ci.yml`.

## Mandatory Pull Request Gates
Before opening a PR, verify all gates locally:
```bash
# 1. Zero-warning release build & all Rust unit/integration tests
cargo test --workspace --release --locked

# 2. Static consensus guardrails (0 unsafe, 0 static mut, 0 env::var, PUBLIC_MAINNET_LAUNCH_BLOCKED = true)
./target/release/meridian-audit guardrails

# 3. 3-way Rust / Python / Go consensus parity
(cd clients/meridian-go-verifier && go test -v ./...)
python3 scripts/oracle/diff_vectors.py artifacts/differential/postfix_rust_vectors.json /tmp/diff.json

# 4. Seeded fuzzing & byte-exact replay verification
./target/release/meridian-audit fuzz --iters 5000
./target/release/meridian-audit replay-verify

# 5. Attested SHA-256 manifest & claim-to-proof gate
python3 scripts/verify_audit.py
```

## Non-Negotiable Rules
- **Never** weaken `PUBLIC_MAINNET_LAUNCH_BLOCKED = true` without all external gates in `docs/MAINNET_READINESS_CHECKLIST.md` signed off.
- **Never** mark `EXTERNAL_NON_PROVEN` claims (`EV-08` 3nm ASIC resistance, `EV-10` legal/mainnet readiness) as verified or supported.
- **Never** commit secrets, API keys, private keys, or live node databases.
- Security vulnerabilities must be reported privately per [SECURITY.md](SECURITY.md).
