# MERIDIAN (`MRD`) — Autonomous Global Monetary Network

**Version:** `0.9.0-rc.1` (Release Candidate — Private Testnet Only; Public Mainnet Blocked in Software)

Meridian (`MRD`) is an independently engineered global digital currency and UTXO blockchain infrastructure written in Rust, featuring:
- **Hybrid Bounded-Tail Monetary Policy (`meridian-monetary`):** Zero premine, smooth 6-month disinflation (no 50% halving shocks), and a deterministic on-chain fee-modulated tail (`0.50–2.00 MRD/block`) selected after 36 quantitative 100-year simulations.
- **Original Proof-of-Work Protocol (`meridian-pow`):** Three original candidates (`mrd-memdag`, `mrd-vwork`, `mrd-hybrid`) benchmarked across 54 hardware parameter sweeps, selecting `mrd-hybrid` ("Meridian-Hash") with `35.9 µs` verification.
- **Quantum-Agile Cryptography (`meridian-crypto`):** RFC 8032 Ed25519 (`v0`), live **NIST FIPS 204 ML-DSA-65** Hybrid signatures (`v1`), benchmarked **NIST FIPS 205 SLH-DSA**, second-preimage-resistant Merkle trees, and Argon2id + ChaCha20-Poly1305 encrypted wallets.
- **Full UTXO Blockchain, P2P Network, Node, CLI & Multilingual Web Suite (`meridian-core`, `meridian-net`, `meridian-node`, `meridian-cli`):** WAL-checkpointed SQLite storage with atomic `BlockUndo` reorgs, per-block LWMA difficulty, TCP P2P gossip with misbehavior banning, SPV Merkle proofs, Merchant QR invoicing, and a strictly read-only Diagnostics Dashboard.
- **Laboratory & Independent Validation (`meridian-lab`, `meridian-validator`):** 198 automated experimental runs (54 PoW sweeps, 4 PQ benchmarks, 124 seeded simulations, 20 live adversarial attacks) + 5-node independent validation verifying `20/20` acceptance criteria.

## Quick Start
```bash
# Reproduce all builds, tests, 198 lab experiments, independent validation, and charts
./scripts/reproduce_all.sh

# Launch a local 3-node private testnet (Explorer + Wallet + Diagnostics on ports 18401..18403)
./scripts/testnet_up.sh

# Stop and cleanly wipe the private testnet
./scripts/testnet_down.sh --wipe
```

See [docs/WHITEPAPER.md](docs/WHITEPAPER.md), [docs/EVIDENCE_LEDGER.md](docs/EVIDENCE_LEDGER.md), and [docs/ACCEPTANCE_LEDGER.md](docs/ACCEPTANCE_LEDGER.md) for full specifications and measured evidence.
