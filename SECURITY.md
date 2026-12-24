# Meridian (MRD) Security Policy

## Scope & Protocol Guarantees
- **Mainnet Safety Lock:** `PUBLIC_MAINNET_LAUNCH_BLOCKED = true` (`crates/meridian-core/src/consensus.rs`) remains enforced until independent third-party cryptographic, economic, and legal reviews are completed.
- **No Consensus Override:** No maintainer, operator, or diagnostics RPC can override consensus rules, alter the `0.50–2.00 MRD/block` bounded tail constants, or confiscate user UTXOs.

## Reporting a Vulnerability
Please **do not** open a public GitHub Issue for consensus-splitting, cryptographic, P2P DoS, or private-key vulnerabilities.
1. Use GitHub **Private Vulnerability Reporting** on `flyguy21598-gif/meridian-mrd` (Security → Advisories → Report a vulnerability).
2. Include a minimal reproduction (ideally a deterministic seed or `meridian-audit replay-record` archive) and affected commit hash.
3. Initial acknowledgement target: 48 hours. Coordinated disclosure follows patch verification and regression testing.
