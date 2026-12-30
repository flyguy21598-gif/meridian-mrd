# Meridian (MRD) Security Policy

## Supported Versions

| Version / Branch | Security Support | Notes |
| --- | --- | --- |
| `v0.9.0-rc.*` / `main` | Supported (Public Testnet) | Active security fixes and pre-audit hardening |
| `< v0.9.0-rc.1` | Not supported | Superseded pre-testnet prototypes |

## Scope & Protocol Guarantees
- **Mainnet Safety Lock:** `PUBLIC_MAINNET_LAUNCH_BLOCKED = true` (`crates/meridian-core/src/consensus.rs`) remains enforced until independent third-party cryptographic, economic, and legal reviews are completed.
- **No Consensus Override:** No maintainer, operator, or diagnostics RPC can override consensus rules, alter the `0.50–2.00 MRD/block` bounded tail constants, or confiscate user UTXOs.
- **Full Audit Scope:** See [`docs/AUDIT_SCOPE.md`](docs/AUDIT_SCOPE.md) and [`audits/README.md`](audits/README.md).

## Reporting a Vulnerability

Please **do not** open a public GitHub Issue or Pull Request for consensus-splitting, cryptographic, P2P DoS, wallet encryption, or private-key vulnerabilities.

1. **Private Reporting Channel (Preferred):** Submit a confidential report via GitHub Private Vulnerability Reporting at:
   https://github.com/flyguy21598-gif/meridian-mrd/security/advisories/new
2. **What to Include:**
   - Affected crate, file path, and commit hash (`git rev-parse HEAD`).
   - A minimal reproduction (ideally a deterministic seed, unit test, or `meridian-audit replay-record` archive).
   - Impact assessment (e.g., chain split, inflation, remote crash/DoS, key recovery).

## Response & Coordinated Disclosure Policy

- **Acknowledgement:** Within **48 hours** of report receipt.
- **Initial Triage & Severity Assessment:** Within **5 business days**.
- **Patch & Regression Test:** Critical consensus/crypto bugs are prioritized immediately with a regression test and cross-language (Rust/Go/Python) oracle update before public disclosure.
- **Coordinated Disclosure:** We follow a **90-day** coordinated vulnerability disclosure window (or earlier by mutual agreement once a fix is released) and credit reporters in the release advisory unless anonymity is requested.
