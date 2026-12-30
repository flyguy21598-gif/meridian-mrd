![Meridian (MRD) — Autonomous Rust UTXO Monetary Network](docs/assets/meridian-banner.jpg)

# MERIDIAN (`MRD`) — Autonomous Global Monetary Network

[![Live CI & 5-Node Validator](https://github.com/flyguy21598-gif/meridian-mrd/actions/workflows/ci.yml/badge.svg)](https://github.com/flyguy21598-gif/meridian-mrd/actions/workflows/ci.yml)
[![Release v0.9.0-rc.3](https://img.shields.io/github/v/release/flyguy21598-gif/meridian-mrd?include_prereleases)](https://github.com/flyguy21598-gif/meridian-mrd/releases/tag/v0.9.0-rc.3)
[![Open In Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/flyguy21598-gif/meridian-mrd/blob/main/notebooks/Meridian_Colab_Soak_Test.ipynb)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
![Mainnet Blocked](https://img.shields.io/badge/PUBLIC__MAINNET__LAUNCH__BLOCKED-true-orange)

**Official Website (GitHub Pages):** https://flyguy21598-gif.github.io/meridian-mrd/  
**Interactive Browser Crypto Lab (Golay [24,12,8], Dynasty Vault, BLAKE3 Merkle):** https://flyguy21598-gif.github.io/meridian-mrd/lab.html  
**Engineering Notes (43-Bug Oracle Catch & DST):** https://flyguy21598-gif.github.io/meridian-mrd/story.html  
**Live Public Testnet Explorer (Read-Only):** https://meridian-testnet-264985319824.us-east1.run.app  
**Live Multi-Region P2P Seed Nodes (`--public-testnet`):** `104.236.10.219:19401` (`nyc3`) · `142.93.90.122:19401` (`sfo2`)

Meridian (`MRD`) is an independently engineered, zero-premine global digital currency and UTXO blockchain written in Rust, accompanied by independent **Python** and **Go** consensus verifiers, an automated adversarial/fault-injection laboratory, and a SHA-256 attested proof bundle.

> **Engineering Honesty & Scope Boundary:** `PUBLIC_MAINNET_LAUNCH_BLOCKED = true` is enforced at compile time, node open, block validation, and transaction submission. Software tests cannot prove 3nm ASIC resistance (`EV-08`) or legal/macroeconomic readiness (`EV-10`). See [docs/CLAIM_PROOF_MATRIX.md](docs/CLAIM_PROOF_MATRIX.md) and [docs/MAINNET_READINESS_CHECKLIST.md](docs/MAINNET_READINESS_CHECKLIST.md).

---

## Architecture Highlights

- **Hybrid Bounded-Tail Monetary Policy (`crates/meridian-monetary`):** Zero premine, smooth 6-month disinflation (no 50% halving shocks), and a deterministic on-chain fee-modulated tail (`0.50–2.00 MRD/block`). Stress-tested across **2,000** correlated 100-year AR(1) runs (`0` bound violations, bit-identical reproducible CSV).
- **Original Proof-of-Work (`crates/meridian-pow` — `mrd-hybrid`):** Combines a shared DRAM Epoch DAG + mutable per-thread L1/L2 scratchpad + 4×4 64-bit ARX matrix compute + domain-separated BLAKE3-256. Benchmarked at real **1 GiB DAG / 128 KiB scratchpad** mainnet parameters (`7.75 s` DAG build, `592 µs` p50 verify, `8,044 H/s` on 4 threads) and bit-identical across 1/2/3/4 threads.
- **Quantum-Agile Cryptography & Vaults (`crates/meridian-crypto`):**
  - `v0` RFC 8032 strict Ed25519 + `v1` Hybrid **Ed25519 + NIST FIPS 204 ML-DSA-65** + **MIP-0001** (`tx.version == 2` binary witness encoding: **1.97× smaller** PQ txs, `5,498 B`, `6.05 TPS` at 60s blocks).
  - **MIP-0002** Layer-0 Extended Binary Golay `[24, 12, 8]` fuzzy-extractor + rotatable-salt enclave unlock (zero raw biometrics on-chain).
  - **MIP-0003** `v2` No-Fallback Dynasty Vault (`DynastyVaultPolicy`: primary liveness timer, M-of-N enrolled heir threshold, optional permanent hard sunset).
- **Hardened Core, Storage & WAN P2P (`crates/meridian-core`, `crates/meridian-net`, `crates/meridian-node`):**
  - Parallel multi-thread block witness verification (`3.04×` speedup on 183-tx Hybrid PQ blocks).
  - Exact 256-bit `block_work` and 320-bit LWMA difficulty verified across **3 independent languages (Rust, Python, Go)**.
  - Pre-PoW DoS checks, 2-epoch LRU DAG cache with background rollover pre-warming, bounded `OrphanPool`, compact binary P2P framing, `/16` outbound subnet diversity, DNS seed discovery, headers-first sync, persistent bans, same-origin CSRF guard, `--public-read-only` mode, and `VACUUM INTO` online backups (`SIGKILL` fault-tested across 50 crashes).

---

## Independent Verification & Audit Bundle

| Artifact / Suite | Result | Link |
|---|---|---|
| **3-Way Consensus Parity (Rust / Python / Go)** | `0` mismatches | [clients/meridian-go-verifier/](clients/meridian-go-verifier/), [scripts/oracle/](scripts/oracle/) |
| **Audit Hardening Report** | 6 findings fixed & measured | [docs/AUDIT_HARDENING_REPORT.md](docs/AUDIT_HARDENING_REPORT.md) |
| **Claim-to-Proof Matrix** | 21 claims tiered + epistemic limits | [docs/CLAIM_PROOF_MATRIX.md](docs/CLAIM_PROOF_MATRIX.md) |
| **Evidence & Acceptance Ledgers** | `EV-01..11` + `AUD-01..10`, `20/20 PASS` | [docs/EVIDENCE_LEDGER.md](docs/EVIDENCE_LEDGER.md) |
| **Independent Google Colab Soak (2 vCPU)** | 15m live 3-node (h=646, skew≤1), 250k fuzz, 50 `SIGKILL`s | [docs/COLAB_SOAK_REPORT.md](docs/COLAB_SOAK_REPORT.md) |
| **Attested SHA-256 Manifest** | 167+ files, CI-enforced | [artifacts/verify_manifest.json](artifacts/verify_manifest.json) |

---

## Quick Start

```bash
# 1. Verify every test, 3-way oracle, guardrail, and attested SHA-256 manifest
cargo test --workspace --release --locked
(cd clients/meridian-go-verifier && go test -v ./...)
python3 scripts/verify_audit.py

# 2. Launch a local 3-node private testnet (Explorer + Wallet + Diagnostics on 18401..18403)
./scripts/testnet_up.sh

# 3. Stop and cleanly wipe the private testnet
./scripts/testnet_down.sh --wipe
```

### Documentation Index
- **Protocol & Specs:** [WHITEPAPER.md](docs/WHITEPAPER.md) · [BLOCKCHAIN_PROTOCOL.md](docs/BLOCKCHAIN_PROTOCOL.md) · [MINING_PROTOCOL.md](docs/MINING_PROTOCOL.md) · [MONETARY_POLICY.md](docs/MONETARY_POLICY.md) · [CRYPTO_AND_SECURITY.md](docs/CRYPTO_AND_SECURITY.md)
- **MIPs:** [MIP-0001 (Binary Witness)](docs/MIP-0001_BINARY_WITNESS_ENCODING.md) · [MIP-0002 (Layer-0 Fuzzy Enclave)](docs/MIP-0002_LAYER0_FUZZY_ENCLAVE_UNLOCK.md) · [MIP-0003 (Dynasty Vault)](docs/MIP-0003_NO_FALLBACK_DYNASTY_VAULT.md)
- **Audit & Operations:** [AUDIT_HANDOFF.md](docs/AUDIT_HANDOFF.md) · [THREAT_MODEL.md](docs/THREAT_MODEL.md) · [PUBLIC_TESTNET_GUIDE.md](docs/PUBLIC_TESTNET_GUIDE.md) · [GENESIS_CEREMONY_PLAN.md](docs/GENESIS_CEREMONY_PLAN.md) · [INCIDENT_RESPONSE_PLAYBOOK.md](docs/INCIDENT_RESPONSE_PLAYBOOK.md) · [SECURITY.md](SECURITY.md)

## License
Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
