# Meridian (MRD) — Threat Model & 20-Scenario Adversarial Lab Report

## 1. Explicit Threat Model & Security Assumptions
We model a hostile global internet adversary capable of:
- Operating arbitrary numbers of malicious TCP peers (Sybil, eclipse, DoS, malformed wire payloads).
- Controlling varying fractions ($\alpha \in [10\%, 60\%]$) of global mining hash power.
- Stealing encrypted wallet files from user devices or compromising individual derived keys.
- Attempting cross-network replay, transaction malleability, timestamp skewing, and inflation forgery.

**Core Assumptions:**
1. Honest miners control a strict majority ($>50\%$) of global PoW hash power over sustained settlement windows.
2. Each honest node maintains at least one un-eclipsed path to the honest peer graph.
3. Underlying standardized primitives (BLAKE3, Ed25519, NIST FIPS 204 ML-DSA-65, Argon2id, ChaCha20-Poly1305) remain unbroken.

> [!WARNING]
> **Scientific Honesty Clause:** Never claim a system is "unhackable" or "attack-proof" merely because a simulation passed. Every test below records both measured defense behavior AND residual limitations.

## 2. Executed Adversarial Attack Results (`meridian-lab attack`)
All **20 required attack scenarios** were executed directly against live `meridian-core`, `meridian-crypto`, and `meridian-net` code (`experiments/data/attack_lab_report.json`):

| # | Attack Scenario | Outcome | Real Measured Evidence | Residual Limitation / Caveat |
|---|---|---|---|---|
| 1 | **Majority-Hash-Power (51%) Reorg** | `INHERENT_POW_LIMITATION` | 6-conf reversal (200 trials): 30%→0.5%, 45%→19.0%, 51%→70.5%, 60%→100.0% | Fundamental Nakamoto PoW bound; mitigated only by high PoW cost & deeper confirmations |
| 2 | **Double-Spend (Mempool & Intra-Block)** | `DETECTED_AND_REJECTED` | `mempool_conflict_rejected=true`, `intra_block_double_spend_rejected=true` | 0-conf payments remain exposed to race attacks prior to block confirmation |
| 3 | **Selfish Mining (Block Withholding)** | `INHERENT_POW_LIMITATION` | 5000-blk MC ($\gamma=0.5$): $\alpha=0.25\to0.217$, $0.33\to0.333$, $0.40\to0.429$ | Profitable above ~25–33% hashrate depending on network propagation $\gamma$ |
| 4 | **Sybil Peer Table Flood** | `MITIGATED` | 100 synthetic peers capped to $\le 16$ per message; `connected_peers=0` | Production deployment needs ASN/subnet bucketing & diverse seed anchors |
| 5 | **Eclipse Attack (Stale Isolation)** | `PARTIAL_VULNERABILITY` | Victim stalled at h=1 vs honest h=6; immediate sync once 1 honest peer connected | Total socket isolation cannot be defeated in-protocol without diverse outbound peers |
| 6 | **Network Partition & Healing** | `MITIGATED` | 4-blk vs 2-blk partition converged cleanly (`reorg_occurred=true`, identical tips) | Minority-partition txs roll back to mempool during healing |
| 7 | **Transaction Replay** | `DETECTED_AND_REJECTED` | `cross_chain_id_rejected=true`, `spent_utxo_replay_rejected=true` | Deterministically blocked by `chain_id` in sighash & UTXO consumption |
| 8 | **Invalid Block Injection** | `DETECTED_AND_REJECTED` | `bad_pow=true`, `bad_merkle=true`, `coinbase_inflation=true` (all rejected) | Enforced independently by every full node |
| 9 | **Malformed Transaction Injection** | `DETECTED_AND_REJECTED` | `overflow=true`, `wrong_key_sig=true`, `zero_out=true` (all rejected) | Checked arithmetic + strict Ed25519 enforcement |
| 10 | **Timestamp Manipulation** | `DETECTED_AND_REJECTED` | `below_mtp=true`, `future_drift=true` (all rejected) | $\pm 120\text{s}$ jitter remains permitted for distributed clock skew |
| 11 | **Difficulty Manipulation** | `DETECTED_AND_REJECTED` | `forged_bits_rejected=true` | Exact per-block LWMA target equality required |
| 12 | **Wallet Theft (Offline Brute Force)** | `MITIGATED` | Wrong passphrases rejected; Argon2id (64 MiB, t=3) = `210.3 ms/guess` (`4.76/s/core`) | Weak user passphrases remain crackable offline |
| 13 | **Private-Key Compromise & Rotation** | `MITIGATED` | Compromised key #0 blocked on rotated key #1 UTXO; rotated key succeeded | Compromise of root master seed requires migration to a brand-new seed |
| 14 | **Network DoS (Oversized 500 MB Frame)** | `DETECTED_AND_REJECTED` | `invalid_messages_rejected=1`, `banned_peers_count=1` | Volumetric L3/L4 SYN floods still require OS/edge rate limiting |
| 15 | **Spam Tx Flood & Mempool Eviction** | `MITIGATED` | Excess low-fee spam rejected; high-fee tx displaced lowest spam; cap held at 5 | Sustained spam raises clearing fee rates during attack |
| 16 | **Resource Exhaustion (168 KB Tx)** | `DETECTED_AND_REJECTED` | `tx_bytes=168269` (>100 KB limit) statelessly rejected prior to crypto | Bounded tx/block limits protect CPU & disk |
| 17 | **Deep Chain Reorg & UTXO Integrity** | `MITIGATED` | Depth-4 reorg rolled back Bob's balance cleanly; exact supply conservation = `true` | Cannot stop a genuinely heavier chain in PoW |
| 18 | **Consensus Disagreement** | `DETECTED_AND_REJECTED` | `bad_version=true`, `non_consensus_pow=true` (both rejected) | Divergent forks isolate cleanly |
| 19 | **Mining Pool Concentration** | `PARTIAL_VULNERABILITY` | 20-pool NC=8 (HHI 550) vs oligopoly top-3 NC=2 (HHI 2454) | Economic variance pooling can still concentrate template control without Stratum v2 |
| 20 | **Malicious P2P Node (Invalid Stream)** | `DETECTED_AND_REJECTED` | `invalid_rejected=2`, `peer_auto_banned=true`, `connected_peers=0` | IP-based bans can be rotated by well-resourced botnets |

## 3. Unresolved Vulnerabilities & Pre-Mainnet Blockers
1. **Un-audited Custom PoW (`mrd-hybrid`):** Experimental until external cryptanalysis and hardware/RTL synthesis studies evaluate real silicon speedup bounds.
2. **Network-Layer Eclipse Hardening:** Production P2P requires ASN/prefix bucketing, feeler connections, and encrypted Noise/TLS transport (planned before any public launch).
3. **Pool Template Decentralization:** Integration of miner-side block-template negotiation (Stratum v2) to mitigate mining pool censorship.

![Attack & Defense Lab Summary](../experiments/graphs/attack_defense_summary.png)

## Audit Hardening Addendum

- **>50% Hashrate Reorg & Finality Risk (Attack #1):** Explicitly surfaced in `/api/v1/info`, `/api/v1/tx/:txid`, and `crates/meridian-core/src/finality.rs` (Nakamoto §11 Poisson catch-up formula). Confirmations reduce reorg probability only for attackers strictly below 50% of global hashrate (`q < 0.5`); for `q >= 0.5`, catch-up probability is 1.
- **Pre-PoW DoS & Orphan Floods:** `submit_block_inner` executes context-free pre-checks, parent lookup, bounded `OrphanPool` (64 blocks, 8 MB, 16/peer, height ≤ tip+288, FIFO eviction), and header context (height/MTP/LWMA) before touching the 2-epoch LRU DAG cache or evaluating `mrd-hybrid` PoW.
- **P2P Peer Framing & Lock-Order Deadlock:** Peer scoring and bans key on socket identity (IP for remote peers, `ip:port` on loopback) rather than self-declared handshake `listen_addr`; per-connection token bucket (200 burst, 50/s refill) and 1s orphan-sync throttling limit amplification; AB-BA lock ordering between `stats()` and `penalize_peer()` was eliminated.
- **SQLite WAL Raw-File Backup Hazard:** Under `CheckpointPolicy::Background`, raw single-file copies without `-wal`/`-shm` failed 5/10 `SIGKILL` trials (up to 55 commits of lag), while `VACUUM INTO` snapshots passed 138/138 (100%). Default remains `InlineTruncate` (10/10 raw copy); operators using `Background` must use `POST /api/v1/admin/backup`.
