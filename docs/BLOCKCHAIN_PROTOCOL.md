# Meridian (MRD) — Blockchain Protocol Specification

**Status:** Release Candidate (`v0.9.0-rc.1`) — Private Testnet Only (`PUBLIC_MAINNET_LAUNCH_BLOCKED = true`)

## 1. Ledger Model & State Machine
Meridian implements a deterministic **Unspent Transaction Output (UTXO)** ledger with segregated cryptographic witnesses.

- **Smallest Unit:** `1 MRD = 100,000,000 arcs` (`u64` integer arithmetic; zero floating-point operations anywhere in consensus).
- **Malleability Protection:** Every transaction defines two distinct domain-separated BLAKE3-256 digests:
  - `txid = BLAKE3("meridian/tx/v1", serialize_base(tx))` — commits to `version`, `chain_id`, `inputs`, `outputs`, `lock_time` (and coinbase `height || extra_nonce || memo`), excluding non-coinbase witnesses.
  - `wtxid = BLAKE3("meridian/wtx/v1", txid || serialize_witnesses(tx))` — commits to all signatures and public keys.
- **Replay Protection:** Every transaction binds a 32-bit `chain_id` (`0x544D5244` testnet, `0x4D524401` reserved mainnet spec) into both the serialized body and `sighash(input_index)`. Cross-network transactions are deterministically rejected.

## 2. Cryptographic Address Format
Addresses use a Bech32m-style polymod checksum (`BECH32M_CONST = 0x2bc830a3`) with a network human-readable prefix (`tmrd1...` for testnet, `mrd1...` reserved for mainnet) and an explicit 1-byte **cryptographic agility version**:
- `v0` (`0x00`): 20-byte BLAKE3 hash of an Ed25519 (RFC 8032) public key.
- `v1` (`0x01`): 20-byte BLAKE3 hash of `ed25519_pk || mldsa65_pk` (Hybrid Classical + NIST FIPS 204 ML-DSA-65 post-quantum output).

## 3. Second-Preimage-Resistant Merkle & Witness Trees
Every block header commits to both `merkle_root` (over `txid`s) and `witness_root` (over `wtxid`s) using RFC 6962-style domain separation:
- Leaf nodes: `BLAKE3("meridian/merkle/leaf/v1", item)`
- Internal pair nodes: `BLAKE3("meridian/merkle/node/v1", left || right)`
- Odd node promotion: `BLAKE3("meridian/merkle/promote/v1", lone_node)` — eliminates legacy Bitcoin duplicate-tail malleability (CVE-2012-2459).

## 4. Block Header Structure
| Field | Type | Consensus Role |
|---|---|---|
| `version` | `u32` | Mandatory top bits `0x2000_0000` + 28 BIP-9-style governance signaling bits |
| `height` | `u64` | Strictly `parent.height + 1` |
| `prev_hash` | `Hash256` | Full canonical hash of parent block header |
| `merkle_root` | `Hash256` | Domain-separated Merkle root of ordered `txid`s |
| `witness_root` | `Hash256` | Domain-separated Merkle root of ordered `wtxid`s |
| `timestamp` | `u64` | Unix seconds; must satisfy `timestamp > MTP(11)` and `timestamp <= now + 120s` |
| `bits` | `u32` | Exact compact 256-bit difficulty target computed by per-block LWMA |
| `nonce` | `u64` | Proof-of-Work search nonce |
| `pow_algo` | `u8` | Consensus PoW algorithm ID (`3` = `mrd-hybrid` default; `1` = `mrd-memdag`, `2` = `mrd-vwork`) |
| `aux_proof_hex` | `String` | Optional checkpoint proof commitment (used by `mrd-vwork`) |

## 5. Difficulty Adjustment (Per-Block Clamped LWMA)
Rather than 2016-block step adjustments, Meridian adjusts difficulty every block via **Linearly Weighted Moving Average (LWMA)** over the preceding $N$ blocks ($N=60$ mainnet spec, $N=30$ private testnet):
- Individual inter-block solve times are clamped to `[1, 6 * T_target]` to resist timestamp warp attacks.
- Per-block target adjustment ratio is clamped to `[0.5x, 2.0x]` to damp hash-rate oscillation.
- All target scaling uses exact 4×64-bit integer limb arithmetic.

## 6. Consensus Validation & Fork Resolution
Every full node independently validates every received block without trusting the miner:
1. Header version, height continuity, parent linkage, allowed PoW algorithm, MTP/future timestamp bounds, exact LWMA `bits`, and PoW verification.
2. Block size (`<= 2,000,000` bytes) and tx count (`<= 2,048` testnet / `4,096` spec) DoS caps.
3. Exact `merkle_root` and `witness_root` recomputation.
4. Single coinbase at index 0 matching block height and `coinbase_out <= deterministic_subsidy(height, trailing_avg_fees) + total_tx_fees`.
5. Intra-block and UTXO double-spend prevention, coinbase maturity enforcement, strict canonical Ed25519 / Hybrid ML-DSA-65 verification, checked integer overflow checks.
6. **Fork Choice Rule:** Heaviest **cumulative proof-of-work** (`sum(block_work(bits))`), NOT longest height. Competing heavier chains trigger atomic SQLite rollback using persisted `BlockUndo` records, re-applying transactions and returning orphaned valid transactions to the mempool.
