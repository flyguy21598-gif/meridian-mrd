# Meridian (`MRD`) External Audit Scope & Trust Boundaries

> **Status:** Public Testnet Release Candidate (`v0.9.0-rc.3`, `PUBLIC_MAINNET_LAUNCH_BLOCKED = true`).  
> **Independent External Audits Completed:** `0` (see [audits/README.md](../audits/README.md)).  
> **Memory Safety Enforcement:** All five consensus/protocol library crates (`meridian-monetary`, `meridian-pow`, `meridian-crypto`, `meridian-core`, `meridian-net`) enforce `#![forbid(unsafe_code)]` at compile time.

---

## 1. In-Scope Consensus & Security-Critical Files (9,328 Lines Total)

| Crate | File | Lines | Primary Audit Focus |
| :--- | :--- | ---: | :--- |
| **`meridian-monetary`** | `crates/meridian-monetary/src/lib.rs` | 324 | Zero-premine genesis, integer-only Phase-1 smooth decay, `[0.50, 2.00 MRD]` fee-modulated bounded tail |
| **`meridian-pow`** | `crates/meridian-pow/src/target.rs` | 320 | Compact `bits` encoding, exact 256-bit `block_work`, 320-bit carry-propagating LWMA difficulty |
| | `crates/meridian-pow/src/hybrid.rs` | 148 | Selected `mrd-hybrid` PoW (DAG + scratchpad + 4×4 ARX + BLAKE3) |
| | `crates/meridian-pow/src/dag.rs` | 105 | Deterministic Epoch DAG generation |
| | `crates/meridian-pow/src/lib.rs` | 252 | PoW dispatch, mining/verification API |
| | `crates/meridian-pow/src/memdag.rs`, `vwork.rs` | 169 | Alternative PoW candidates (disabled on default testnet) |
| **`meridian-crypto`** | `crates/meridian-crypto/src/pq.rs` | 227 | Hybrid RFC 8032 Ed25519 + NIST FIPS 204 `ML-DSA-65` signing/verification |
| | `crates/meridian-crypto/src/dynasty_vault.rs` | 330 | `MIP-0003` No-Fallback Dynasty Vault policy & spend rules |
| | `crates/meridian-crypto/src/fuzzy_unlock.rs` | 450 | `MIP-0002` Layer-0 Extended Binary Golay `[24,12,8]` fuzzy-extractor enclave unlock |
| | `crates/meridian-crypto/src/address.rs` | 272 | Bech32m address encoding (`mrd` / `tmrd`, versions `v0`/`v1`/`v2`) |
| | `crates/meridian-crypto/src/keystore.rs` | 247 | Argon2id + ChaCha20-Poly1305 encrypted wallet keystore |
| | `crates/meridian-crypto/src/merkle.rs`, `hash.rs`, `keys.rs`, `lib.rs` | 430 | Domain-separated BLAKE3-256, Merkle trees/proofs, strict Ed25519 |
| **`meridian-core`** | `crates/meridian-core/src/consensus.rs` | 844 | Mainnet interlock, `validate_block_precheck`, `validate_header_context`, `validate_block_body` (Pass 1 + parallel Pass 2), `MIP-0001` |
| | `crates/meridian-core/src/chain.rs` | 998 | Chain state machine, fork choice, atomic reorgs, DAG LRU cache, genesis lock |
| | `crates/meridian-core/src/storage.rs` | 639 | SQLite WAL persistence, checkpoint policies, `VACUUM INTO` hot backups |
| | `crates/meridian-core/src/types.rs` | 403 | Block/Tx/Witness canonical serialization (`txid`, `wtxid`, `sighash`, `MIP-0001` binary witness) |
| | `crates/meridian-core/src/mempool.rs`, `orphans.rs`, `finality.rs`, `lib.rs` | 887 | Fee-prioritized mempool, bounded `OrphanPool`, Nakamoto §11 finality math |
| **`meridian-net`** | `crates/meridian-net/src/lib.rs` | 1,085 | WAN P2P peering, `/16` subnet diversity, token buckets, bans, Ping keepalive, IBD batching |
| | `crates/meridian-net/src/protocol.rs` | 221 | Wire framing (`MAX_FRAME_BYTES = 4 MiB`), compact binary JSON hex compression, checksums |
| **`meridian-node`** | `crates/meridian-node/src/main.rs` | 977 | HTTP API, `--public-read-only` guard, same-origin CSRF guard, `--public-testnet` preset |

## 2. Out-of-Scope Directories
- `site/` (static GitHub Pages site & client-side educational browser lab)
- `docs/`, `experiments/`, `notebooks/`, `scripts/` (documentation, simulations, and verification tooling — though `scripts/oracle/` and `clients/meridian-go-verifier/` are useful as independent differential references)
- `crates/meridian-lab/`, `crates/meridian-validator/`, `crates/meridian-audit/` (test/benchmark harnesses)

## 3. Untrusted Input Trust Boundaries
1. **Raw TCP P2P Ingress (`meridian-net/src/protocol.rs`, `lib.rs`):** Untrusted bytes → 4-byte network magic (`0x50544d52` on public testnet) → length cap (`4 MiB`) → domain-separated BLAKE3 checksum → compact binary decompression (expansion capped at `4 MiB`) → JSON decode → per-peer token bucket & ban score.
2. **Block & Header Ingress (`meridian-core/src/consensus.rs`):** Context-free `validate_block_precheck` → parent lookup / bounded `OrphanPool` → `validate_header_context` (MTP + drift + LWMA) → `validate_header_pow` (`mrd-hybrid`) → `validate_block_body` Pass 1 (Merkle/witness roots, coinbase rules, UTXO/maturity/double-spend/inflation) → Pass 2 (parallel Ed25519 / ML-DSA-65 / DynastyVault verification with shared `AtomicBool` early-exit).
3. **HTTP / RPC Ingress (`meridian-node/src/main.rs`):** `same_origin_guard` (rejects foreign `Origin` on state-changing requests with `403`) → `public_read_only_guard` (disables wallet/mining/admin routes unless `--admin-token` is presented).
4. **Crash / Persistence Boundary (`meridian-core/src/storage.rs`):** SQLite WAL commits under `InlineTruncate` (default) vs. `VACUUM INTO` atomic backups.

## 4. Core Consensus Invariants (Must Never Be Violated)
1. **Mainnet Safety Lock:** `PUBLIC_MAINNET_LAUNCH_BLOCKED = true` must reject `Network::MainnetSpec` at compile time, DB open, precheck, and header validation.
2. **Zero Unauthorized Inflation:** For every valid block at height `h >= 1`, `sum(coinbase.outputs) <= consensus_block_subsidy(h, trailing_avg_fees) + sum(tx_fees)`, and every coinbase/non-coinbase output has `amount > 0` and `recipient.network == params.network`.
3. **No Double-Spend or Immature Spend:** No UTXO may be spent twice (intra-block or cross-block) or before `utxo.height + params.coinbase_maturity`.
4. **Deterministic Multi-Language Agreement:** Rust, Python (`scripts/oracle/`), and Go (`clients/meridian-go-verifier/`) must agree bit-for-bit on BLAKE3 domain hashing, Merkle roots, 256-bit `block_work`, 320-bit LWMA, subsidy, `mrd-hybrid` digests, and full UTXO replay digests.
5. **No Panics on Untrusted Network Input:** Malformed frames, compact encodings, transactions, witnesses, or headers must return typed errors rather than panicking.

## 5. Known Documented Trade-Offs & Open Pre-Mainnet Considerations
- **3nm ASIC Resistance (`EV-08`) & Legal/Macro Readiness (`EV-10`):** Explicitly classified `EXTERNAL_NON_PROVEN` in `docs/CLAIM_PROOF_MATRIX.md`.
- **SQLite WAL Checkpointing:** Default `InlineTruncate` preserves raw single-file crash copies at higher tail latency (~27–31 ms p99); `Background(250ms)` is 6–18× faster but requires `VACUUM INTO` for safe backups (`docs/AUDIT_HARDENING_REPORT.md`).
- **Dynasty Vault Heartbeat Cadence:** `V2DynastyVault` reveals the previous policy on owner heartbeat spends; draft `docs/MIP-0004_PRIVATE_HEARTBEAT_VAULTS.md` documents a post-audit hash-based MAST alternative.
- **Monetary Tail Fee-Offset Slope:** Under `TARGET_FEE_SECURITY_ARCS = 1.50 MRD` with `[0.50, 2.00 MRD]` tail bounds, the fee-to-subsidy offset slope is 1:1 in `[0, 1.50 MRD]`; raising the threshold (e.g., to `3.00 MRD` for a 0.5:1 slope) is noted as a pre-mainnet economic review item.

## 6. Reproducing All Verification Suites Locally
```bash
cargo test --workspace --release --locked
(cd clients/meridian-go-verifier && go test -v -count=1 ./...)
./target/release/meridian-audit dst --out /tmp/dst.json --sweep 8 --nodes 6 --ticks 36
python3 scripts/verify_audit.py
```
