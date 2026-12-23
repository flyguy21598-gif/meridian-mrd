# Meridian (MRD) — Final Acceptance Criteria Ledger (Part XIV)

**Summary:** `20 / 20` criteria verified `PASS` from actual software execution and independent validation.

> [!WARNING]
> Passing all 20 software engineering and private-testnet acceptance criteria does **NOT** authorize public real-money mainnet deployment. Mainnet launch remains locked in code (`PUBLIC_MAINNET_LAUNCH_BLOCKED = true`) pending independent third-party cryptographic, economic, and legal reviews.

| # | Acceptance Criterion | Status | Verified Evidence |
|---|---|---|---|
| 1 | A functioning blockchain exists | **PASS** | Meridian UTXO blockchain persisted in SQLite across 5 node instances up to height 8 |
| 2 | The mining algorithm executes | **PASS** | All 3 original PoW candidates (mrd-memdag, mrd-vwork, mrd-hybrid) executed and mined blocks |
| 3 | Independent nodes verify mining proofs | **PASS** | Validator independently verified 5/5 raw blocks from Node 2 without trusting miner |
| 4 | New blocks are produced | **PASS** | Produced 8 valid main-chain blocks + 1 competing fork block across independent nodes |
| 5 | Wallets can be generated | **PASS** | Generated Argon2id+ChaCha20-Poly1305 encrypted keystore (tmrd1qz5jz3499k9v8uwynj5qqnw46vl7whndghvv5qm) and verified recovery token |
| 6 | Transactions can be signed | **PASS** | Signed Ed25519 tx 8fafd918da46fae1ac9acad64082dcf2f6750680f064daf93da51cddae54fd82 (plus Hybrid Ed25519+ML-DSA-65 verified in unit suite) |
| 7 | Transactions can be broadcast | **PASS** | Broadcast via HTTP/P2P from Node 1 and observed confirmed on Node 3 |
| 8 | Double spending is rejected | **PASS** | Conflicting UTXO spend rejected HTTP 400 on live node and in Attack Lab #2 |
| 9 | Invalid blocks are rejected | **PASS** | Forged/incompatible block rejected HTTP 400 on live Node 2 and in Attack Lab #8 |
| 10 | Monetary issuance follows the specification | **PASS** | Zero-premine genesis + exact 50 MRD Phase-1 subsidy verified independently; bounded tail tested |
| 11 | Difficulty adjustment works | **PASS** | LWMA per-block difficulty adjustment verified in unit tests and 24 hashrate-shock simulations |
| 12 | Multiple nodes synchronize | **PASS** | 3 initial nodes + clean-install Node 5 synced identically from genesis to height 8 |
| 13 | Network partitions are tested | **PASS** | Live TCP isolation of Node 3 created competing fork and healed cleanly via reorg_count=1 |
| 14 | Attack simulations execute | **PASS** | All 20 adversarial scenarios executed in meridian-lab with recorded outcomes |
| 15 | Reports contain real measurements | **PASS** | Raw CSV/JSON datasets generated from real hardware benchmarks and 124+ deterministic sims |
| 16 | The network survives restart and recovery tests | **PASS** | Killed Node 2 restarted cleanly (h=8); backup Node 4 restored standalone (h=8) |
| 17 | The full test network can be recreated from scratch | **PASS** | Clean-install Node 5 synced from empty directory + automated testnet_up/down scripts provided |
| 18 | Documentation is complete | **PASS** | Full specs, threat model, privacy, governance, API docs, and white paper delivered in docs/ |
| 19 | Source code and dependencies are included | **PASS** | Complete Rust workspace (9 crates), Cargo.lock, web suite, and Python graph generator included |
| 20 | Independent validation results are delivered | **PASS** | 10 evidence claims classified (SUPPORTED/DISPROVED/NOT YET TESTABLE) in EVIDENCE_LEDGER.md |
