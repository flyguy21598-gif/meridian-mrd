# Meridian (MRD) — Global Transaction Infrastructure, Accessibility & Scaling Measurements

## 1. Worldwide Accessibility & Low-Bandwidth Design
Meridian is designed to operate across borders, consumer hardware, and constrained connectivity without central payment intermediaries:
- **Zero-CDN Self-Contained Web Suite:** `meridian-node` serves an offline-capable, mobile-responsive Block Explorer, Web Wallet, Merchant QR generator, and Read-Only Diagnostics Dashboard with **5-language i18n** (English, Spanish, French, Mandarin Chinese, Arabic with RTL support).
- **Low-Bandwidth SPV Light-Client Endpoints:**
  - `GET /api/v1/headers?from=H&limit=N` transfers compact ~160-byte headers instead of full blocks (~84 MB/year of headers vs. multi-GB full blocks — **< 230 KB/day**!).
  - `GET /api/v1/proof/{txid}` provides $O(\log_2 N)$ Merkle inclusion proofs (`~350 bytes` for a 1,000-tx block), verified independently in `meridian-cli spv-verify`.
- **Standardized International Merchant URI & QR:** `meridian:<tmrd1...|mrd1...>?amount=<MRD>&memo=<text>` with deterministic offline SVG QR matrix generation.

## 2. Offline & Intermittent-Connectivity Payment Analysis
Can users transact with zero internet connectivity? We analyze offline payment mechanisms separately and honestly:
- **Signed Offline Transaction Relay (Supported):** Because `meridian-cli` signs transactions completely offline using local UTXO metadata, a payer can sign a transaction on an air-gapped or offline phone and relay the ~280-byte payload via SMS, Bluetooth, QR code, or local mesh radio to any connected merchant/gateway for broadcast.
- **Unavoidable Offline Double-Spend & Settlement Risk:** Without online mempool/chain verification at the moment of sale, a malicious payer can hand two different offline merchants two conflicting signed spends of the same UTXO. **Pure cryptographic software cannot prevent offline double-spending without either (a) post-hoc settlement wait/credit risk or (b) tamper-resistant trusted hardware enclaves (which reintroduce hardware-manufacturer trust).** Meridian explicitly documents this boundary rather than making false "trustless instant offline finality" claims.

## 3. Measured Global Scaling Limits (`experiments/data/simulation_suite.json`, Group 4)
Using Meridian's real measured average 1-in-2-out Ed25519 transaction size (`~280 bytes`) across 24 deterministic scaling configurations:

| Block Size Cap | Target Block Time | Max L1 Throughput (TPS) | Propagation Delay (5 Mbps / 25 Mbps) | Est. Orphan Rate (5 Mbps / 25 Mbps) | Annual Full-Node Storage (at 100% full) |
|---|---|---|---|---|---|
| `1.0 MB` | `60 s` | `59.5 TPS` | `2.32 s` / `1.04 s` | `3.79%` / `1.72%` | `525.6 GB/yr` |
| **`2.0 MB` (Meridian Default)** | **`60 s`** | **`119.0 TPS`** | **`3.92 s` / `1.36 s`** | **`6.32%` / `2.24%`** | **`1,051.2 GB/yr`** |
| `4.0 MB` | `60 s` | `238.1 TPS` | `7.12 s` / `2.00 s` | `11.19%` / `3.28%` | `2,102.4 GB/yr` |
| `8.0 MB` | `30 s` | `952.4 TPS` | `13.52 s` / `3.28 s` | `36.28%` / `10.36%` | `8,409.6 GB/yr` |

### Realistic Scaling Verdict
- **Layer-1 (`2 MB` blocks / `60 s`)** provides a credible, decentralized global base settlement layer up to **~119 TPS** (~10.3 million settlements/day) while keeping broadband orphan rates around **2.2%** and verification latency tiny (`~36 µs` PoW + `~63 µs/sig` Ed25519).
- **Global Retail Scale (10,000+ TPS)** CANNOT be achieved on Layer-1 alone without severe centralization (notice `8 MB / 30 s` drives 5 Mbps emerging-market orphan rates to **36.3%** and storage to **8.4 TB/yr**). Scaling to global everyday retail requires Layer-2 payment channels / rollups anchored to Meridian's high-integrity Layer-1 settlement finality.

![Network Stability, Selfish Mining, and Global Scaling](../experiments/graphs/network_scaling_and_stability.png)
