# Meridian (MRD) Emergency Incident Response Playbook

## Core Constraint: Zero Consensus Override
No maintainer, operator, or emergency team holds a backdoor key, checkpoint override, or ability to freeze funds or alter monetary rules (`PUBLIC_MAINNET_LAUNCH_BLOCKED = true`, `consensus_override_possible = false`). Every mitigation is **strictly opt-in** by independent node operators running verified open-source releases.

## Severity Classification & Response SLAs

| Severity | Scope | Target Triage | Target Patch |
|---|---|---|---|
| **SEV-1 (Critical)** | Consensus split, inflation bug, remote crash/DoS, signature forgery | ≤ 4 hours | ≤ 24 hours |
| **SEV-2 (High)** | P2P eclipse/amplification, mempool DoS, WAL corruption | ≤ 12 hours | ≤ 72 hours |
| **SEV-3 (Medium/Low)** | RPC/UI bug, performance regression, non-consensus edge case | ≤ 48 hours | Next release |

## Step-by-Step Playbook
1. **Intake & Reproduction:** Receive private advisory via GitHub Security Advisories (`SECURITY.md`). Capture a minimal deterministic reproduction (`meridian-audit replay-record` archive or unit test).
2. **Containment (Non-Consensus First):** For P2P/DoS issues, operators can immediately tighten peer limits, ban offending IPs via `peers_state.json`, or run `POST /api/v1/admin/backup` (`VACUUM INTO`) to preserve a clean snapshot before upgrading.
3. **Patch & Differential Verification:** Develop the minimal fix on a private security fork; verify against `cargo test --workspace --release`, `meridian-audit guardrails`, `meridian-audit fuzz`, the Python oracle (`scripts/oracle/`), and the Go consensus verifier (`clients/meridian-go-verifier/`).
4. **Coordinated Release:** Tag a signed release (`vX.Y.Z`) via `.github/workflows/release.yml`, publish `SHA256SUMS.txt` and CVE/GHSA advisory simultaneously, and allow independent operators to audit and adopt the upgrade voluntarily.
5. **Post-Mortem:** Add permanent regression tests and update `docs/THREAT_MODEL.md` and `docs/EVIDENCE_LEDGER.md`.
