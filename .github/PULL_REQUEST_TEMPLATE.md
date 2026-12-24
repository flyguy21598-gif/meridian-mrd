## Summary
<!-- Describe what this PR changes and why. -->

## Verification Checklist
- [ ] `cargo test --workspace` passes
- [ ] `(cd clients/meridian-go-verifier && go test -v ./...)` passes
- [ ] `python3 scripts/verify_audit.py` passes (all SHA-256 digests and claim gates green)
- [ ] `PUBLIC_MAINNET_LAUNCH_BLOCKED = true` remains intact and no `EXTERNAL_NON_PROVEN` claim (`EV-08`, `EV-10`) is marked verified
- [ ] No secrets, tokens, or private keys are included
