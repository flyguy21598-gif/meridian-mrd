# Meridian (MRD) — Installation, Developer Guide & Full Reproduction Instructions

## 1. Prerequisites
- **Rust toolchain** (1.80+; verified on `rustc 1.100.0` / `cargo 1.100.0`)
- **Python 3.10+** with `matplotlib` and `numpy` (only required to regenerate PNG graphs from raw CSV/JSON datasets)
- **No external databases or cloud services required** — SQLite is statically bundled via `rusqlite` and the web suite has zero CDN dependencies.

## 2. Workspace Architecture
```
meridian/
├── Cargo.toml / Cargo.lock        # Pinned reproducible Rust workspace
├── crates/
│   ├── meridian-crypto/           # BLAKE3, Bech32m, Merkle, Ed25519, FIPS 204 ML-DSA-65, FIPS 205 SLH-DSA, Argon2id+ChaCha20 keystore
│   ├── meridian-pow/              # 3 original PoW candidates (mrd-memdag, mrd-vwork, mrd-hybrid) + LWMA target engine
│   ├── meridian-monetary/         # Deterministic integer issuance + Fixed/Adaptive/Hybrid 100-year simulator
│   ├── meridian-core/             # UTXO engine, SegWit witnesses, consensus validator, WAL SQLite store, atomic reorgs, mempool
│   ├── meridian-net/              # Framed authenticated Tokio TCP P2P gossip, IBD sync, misbehavior scoring & peer banning
│   ├── meridian-node/             # Full node daemon, background PoW miner, REST API, embedded multilingual Web Suite
│   ├── meridian-cli/              # Standalone CLI encrypted wallet, offline signer, key rotation, recovery, SPV verifier
│   ├── meridian-lab/              # PoW benchmark sweeps, 124 seeded simulations, and 20 adversarial attack scenarios
│   └── meridian-validator/        # Independent multi-process validation suite & Evidence/Acceptance ledger generator
├── scripts/
│   ├── reproduce_all.sh           # One-command full build, test, lab, validation, and chart pipeline
│   ├── testnet_up.sh              # Launch local 3-node private testnet
│   ├── testnet_down.sh            # Stop (and optionally --wipe) private testnet
│   └── generate_charts.py         # Generates PNG charts & Markdown ledgers from real CSV/JSON outputs
├── experiments/
│   ├── data/                      # Raw CSV/JSON outputs from mining sweeps, 124 sims, 20 attacks, and validator
│   └── graphs/                    # High-DPI publication charts
└── docs/                          # Complete technical specifications, threat model, white paper, and ledgers
```

## 3. One-Command Full Reproduction
```bash
cd /home/antigravity/meridian
./scripts/reproduce_all.sh
```
This deterministically executes:
1. `cargo test --workspace` (all unit & end-to-end tests across crypto, PoW, monetary, and UTXO core).
2. `cargo build --release --workspace` (optimized release binaries with pinned `Cargo.lock`).
3. `./target/release/meridian-lab --out-dir ./experiments/data all` (54 PoW parameter sweeps + 4 NIST PQ signature benchmarks + 124 seeded simulations + 20 adversarial attacks).
4. `./target/release/meridian-validator ...` (independent 5-node live testnet verification including partition healing, crash restart, backup restoration, and clean-install genesis sync).
5. `python3 ./scripts/generate_charts.py` (renders 5 charts in `experiments/graphs/` and updates `docs/EVIDENCE_LEDGER.md` & `docs/ACCEPTANCE_LEDGER.md`).

## 4. Operating a Private 3-Node Testnet
```bash
# Start 3 independent local nodes (2 miners + 1 observer/validator)
./scripts/testnet_up.sh

# Inspect live chain via CLI
./target/release/meridian-cli --rpc http://127.0.0.1:18401 info

# Create an encrypted wallet & verify SPV proof
./target/release/meridian-cli wallet-create --out ./my_wallet.json --passphrase "strong-passphrase"

# Tear down and wipe cleanly for scratch recreation
./scripts/testnet_down.sh --wipe
```
> [!CAUTION]
> Public mainnet deployment is intentionally disabled (`PUBLIC_MAINNET_LAUNCH_BLOCKED = true`) in `meridian-core/src/consensus.rs`. Do not enable real-money operation without independent external cryptographic, economic, and legal reviews.
