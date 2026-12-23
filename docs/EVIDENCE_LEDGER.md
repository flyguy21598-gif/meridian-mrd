# Meridian (MRD) — Independent Validation Evidence Ledger

Generated automatically from live multi-node execution of `meridian-validator`.

| ID | Claim | Classification | Measured Evidence |
|---|---|---|---|
| `EV-01` | Encrypted wallet generation, Argon2id+ChaCha20-Poly1305 protection, and deterministic seed recovery | **SUPPORTED** | Original address tmrd1qz5jz3499k9v8uwynj5qqnw46vl7whndghvv5qm == restored address tmrd1qz5jz3499k9v8uwynj5qqnw46vl7whndghvv5qm via checksummed token |
| `EV-02` | Independent multi-node PoW block verification, Merkle integrity, and zero-premine monetary issuance | **SUPPORTED** | 3 nodes converged at height 4 (65f70ba7556ecb61); independently verified 5/5 blocks (err='') |
| `EV-03` | Transaction signing, P2P broadcast, confirmation, SPV Merkle proof, double-spend & replay rejection | **SUPPORTED** | tx_broadcast=true, double_spend_rejected=true, replay_rejected=true, node3_synced_h=5, bob_balance_12mrd=true, spv_proof_verified=true |
| `EV-04` | Deliberately invalid block and incompatible protocol version rejected by live nodes | **SUPPORTED** | Live node2 rejected forged/incompatible block HTTP 400 = true |
| `EV-05` | Live multi-process network partition creates competing forks and heals via heaviest-work reorganization | **SUPPORTED** | Partition diverged (node3 h=6 vs node1 h=8); after healing, node3 converged to h=8 matching tip 0820ea420ae3711e with reorg_count=1 |
| `EV-06` | Crash persistence, standalone SQLite backup restoration, and clean-install full synchronization from genesis | **SUPPORTED** | restarted_node2_h=8 (matches tip), standalone_backup_node4_h=8, clean_install_node5_synced_h=8 (matches tip) |
| `EV-07` | Public mainnet launch remains blocked in software and diagnostics dashboard cannot override consensus | **SUPPORTED** | mainnet_launch_blocked=true, consensus_override_possible=false |
| `EV-08` | Long-term physical ASIC-resistance of mrd-hybrid under custom 3nm tape-out fabrication | **NOT YET TESTABLE** | CPU benchmarks confirm memory-bandwidth and L2 scratchpad latency pressure, but physical ASIC cost advantage cannot be proven without RTL synthesis and silicon fabrication. |
| `EV-09` | Resistance of Nakamoto PoW to sustained >50% global hashrate attacks | **DISPROVED** | Attack Lab Scenario #1 confirms >50% sustained hashrate reverses 6-confirmation finality at high probability (inherent Nakamoto PoW bound). |
| `EV-10` | Readiness for public real-money mainnet deployment and international legal recognition | **NOT YET TESTABLE** | Blocked intentionally pending independent third-party cryptographic audit, economic peer review, and jurisdictional legal assessment. |
