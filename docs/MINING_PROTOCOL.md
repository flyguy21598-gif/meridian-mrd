# Meridian (MRD) — Original Mining Protocol Specification & Lab Report

## 1. Design Goals & Scientific Honesty
Meridian does **not** copy Bitcoin's SHA-256d mining. We independently designed, implemented, and benchmarked **three distinct Proof-of-Work candidates** in `crates/meridian-pow`, sweeping memory sizes, iteration depths, and thread counts across **54 hardware experiments** (`experiments/data/mining_sweeps.csv`).

> [!IMPORTANT]
> **No Unproven Claims:**
> 1. We do **not** claim absolute "ASIC-resistance." Any deterministic algorithm can eventually be implemented in custom silicon; the engineering goal is reducing the **performance-per-watt and performance-per-dollar gap** between commodity hardware and custom ASICs by binding work to commodity DRAM bandwidth, L1/L2 SRAM area, and wide 64-bit integer ALUs.
> 2. We explicitly distinguish **security-producing computation** (progress-free, deterministic, unforgeable, cheap to verify) from **"useful computation"** (such as ML training or folding, which suffers from floating-point non-determinism, verification symmetry, and centralization).

## 2. Mathematical Specification of the Three Candidate Algorithms

### Candidate A: `MeridianMemoryDAG` (`mrd-memdag`, `algo_id = 1`)
- **Epoch DAG:** Every `2,048` blocks, an epoch seed $E = \text{BLAKE3}(\text{"meridian/pow/epoch-seed/v1"}, \text{epoch} \parallel H_{\text{boundary}})$ generates a read-only table of 64-byte cache-line nodes ($M \in [1\text{ MiB}..16\text{ MiB}]$ in lab sweeps; `1 GiB` mainnet spec). Each node $i \ge 4$ depends on `node[i-1]` and two data-dependent prior nodes `node[idx_a]`, `node[idx_b]` mixed via non-linear ARX + odd-constant multiplication, with periodic BLAKE3 diffusion.
- **Mining:** Expand `state` (64 B) from `(header_commitment || nonce)` via BLAKE3-XOF; perform `walk_steps` (32–64) data-dependent random reads across the DAG with `mix_state_64`; finalize with `BLAKE3("meridian/pow/memdag/final/v1", state || commit || nonce) <= target(bits)`.
- **Trade-off:** High DRAM bandwidth pressure, but very fast on wide-memory GPUs (HBM/GDDR6X) once DAG fits in VRAM.

### Candidate B: `MeridianVerifiableWork` (`mrd-vwork`, `algo_id = 2`)
- **Sequential Chain:** Computes $T \in \{128, 256, 512\}$ strictly sequential coupled modular squarings modulo the Mersenne prime $M_{127} = 2^{127} - 1$ over paired 128-bit state limbs $(a_t, b_t)$ seeded from `(header_commitment || nonce)`.
- **Checkpoint Commitment:** Every `checkpoint_interval` steps, intermediate states are hashed into a domain-separated Merkle tree whose root is embedded in `header.aux_proof_hex` and bound into the final digest.
- **Trade-off:** Minimal memory footprint (`~16 KiB` total across 4 threads). While each individual nonce evaluation is strictly sequential, *multiple nonces* can still be evaluated in parallel across thousands of narrow ASIC pipelines — making Candidate B the **highest ASIC-concentration risk**.

### Candidate C (Selected Default): `MeridianHybridProof` (`mrd-hybrid`, **"Meridian-Hash"**, `algo_id = 3`)
Combines **three orthogonal hardware bottlenecks** simultaneously:
1. **Shared Epoch DAG DRAM Gathers:** Data-dependent reads from the shared read-only Epoch DAG (DRAM bandwidth/latency pressure).
2. **Per-Thread L1/L2 Mutable Scratchpad:** Each mining attempt initializes a thread-local mutable scratchpad (`16–32 KiB` testnet / `128 KiB` spec) and performs `memory_rounds` interleaved Epoch-DAG gathers + random read-modify-write mutations across the scratchpad — imposing high SRAM die-area cost per parallel lane on GPUs and ASICs while fitting naturally inside modern CPU L2 caches.
3. **4×4 64-bit Integer Matrix-Vector Compute:** Folds 4 data-dependent scratchpad lanes into a 4×4 `u64` matrix and executes `compute_rounds` wide `u128` multiply-accumulate + rotation rounds, finalized via domain-separated BLAKE3-256.

## 3. Real Measured Hardware Benchmarks (`Intel Xeon @ 2.30 GHz`, 4 vCPUs)
All 54 configurations passed **100% bit-identical reproducibility verification** (`reproducible = true`).

| Algorithm | 4-Thread Throughput (H/s) | Mean Verify Latency | Working Set Memory | Est. Energy Cost | Primary Hardware Bottleneck | ASIC / GPU Risk Assessment |
|---|---|---|---|---|---|---|
| `mrd-memdag` (A) | 501,955 – 1,466,023 (mean **951,177**) | `7.2 µs` | 1 – 16 MiB | `0.07 J/kH` | DRAM random reads | High GPU HBM advantage |
| `mrd-vwork` (B) | 143,462 – 589,152 (mean **311,626**) | `16.2 µs` | 16 KiB | `0.24 J/kH` | Sequential 128-bit modmul | **High ASIC parallelism risk** (tiny RAM) |
| **`mrd-hybrid` (C — Selected)** | **83,862 – 316,783 (mean 185,980)** | **`35.9 µs`** | **1.1 – 16.5 MiB** | **`0.39 J/kH`** | **DRAM + L2 SRAM RMW + 64-bit Matrix ALU** | **Most balanced CPU-favorable profile** |

### Selection Rationale
`mrd-hybrid` is selected as Meridian's reference consensus PoW because it imposes the highest combined **memory-bandwidth + per-lane SRAM area + wide-integer ALU cost** per hash while still verifying in just **`35.9 µs`** (`0.036 ms`) per block on an ordinary CPU — a verification overhead negligible even for low-powered nodes syncing thousands of blocks. Candidates A and B remain implemented, unit-tested, and selectable via `--pow-algo` for ongoing comparative research.

![Mining Algorithm Benchmarks](../experiments/graphs/mining_pow_comparison.png)
