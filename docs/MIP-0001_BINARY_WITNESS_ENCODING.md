# MIP-0001: Binary Witness Encoding for Hybrid Post-Quantum Transactions

- **MIP:** 0001
- **Title:** Binary Witness Encoding for `Transaction::serialize_witnesses` and P2P Wire Format
- **Status:** Implemented (`crates/meridian-core/src/types.rs`, `consensus.rs`; active at `mip0001_activation_height = 0` on private testnet)
- **Signaling Bit:** Version bit `1` (`header.version & (1 << 1)`)
- **Author:** Meridian Audit & Hardening Team

## 1. Motivation

Audit benchmark `artifacts/pq/pq_stress.json` measured that `Transaction::serialize_witnesses()` currently encodes Ed25519 and ML-DSA-65 public keys and signatures as ASCII hex strings (`2` bytes per raw byte):

| Metric | Current Hex Encoding (v1) | Proposed Binary Encoding (v2) | Improvement |
|---|---:|---:|---:|
| Hybrid PQ witness bytes | 10,735 B | 5,378 B (measured) | **2.00× smaller** |
| Hybrid PQ tx encoded size | 10,855 B | 5,498 B (measured) | **1.97× smaller** |
| Max Hybrid PQ txs per 2 MB block | 183 txs | 363 txs (measured) | **+98.4% capacity** |
| Max Hybrid PQ throughput (60s block) | 3.05 TPS | 6.05 TPS (measured) | **+98.4% TPS** |

Because `wtxid` commits directly to `serialize_witnesses()`, changing the encoding is consensus-critical and MUST be activated via a coordinated version-bit upgrade rather than silently mutated.

## 2. Specification

1. **Transaction Version `2` (`tx.version == 2`):**
   - `serialize_base()` remains unchanged (`txid` format unchanged).
   - `serialize_witnesses()` replaces hex string fields with length-prefixed raw byte arrays:
     - `Witness::Ed25519`: tag `0x11` + `u32le(32)` + `pk[32]` + `u32le(64)` + `sig[64]`.
     - `Witness::HybridPq`: tag `0x12` + `u32le(32)` + `ed_pk[32]` + `u32le(1952)` + `mldsa_pk[1952]` + `u32le(64)` + `ed_sig[64]` + `u32le(3309)` + `mldsa_sig[3309]`.
2. **P2P Binary Framing (Non-Consensus Transport Upgrade):**
   - Negotiate `PROTOCOL_VERSION = 2` in `NetMessage::Handshake` supporting compact binary block/witness serialization (e.g., `bincode` / custom length-prefixed frames) to eliminate JSON overhead during IBD.
   - Until `PROTOCOL_VERSION = 2` is deployed, byte-bounded `NetMessage::Blocks` batching (`MAX_BLOCKS_BATCH_WIRE_BYTES = MAX_FRAME_BYTES - 65_536`, implemented in `crates/meridian-net/src/lib.rs`) prevents `WireError::FrameTooLarge` during full-PQ IBD.

## 3. Activation & Safety

- **Signaling:** Miners signal readiness on header version bit `1` over a 2,016-block window with a **95% threshold**, followed by a 2,016-block lock-in grace period before activation.
- **Backward Compatibility:** `tx.version == 1` transactions remain valid indefinitely; nodes reject `tx.version == 2` prior to activation height.
- **Security Impact:** Zero change to cryptographic primitives (Ed25519 strict + FIPS 204 ML-DSA-65 with `meridian/pq-sig/v1` context); reduces P2P bandwidth and disk growth by ~50% for PQ workloads.
