# Meridian (MRD) Fair-Launch Genesis Ceremony Plan

This document specifies how an independent community launch of Meridian Mainnet establishes a **verifiable, zero-premine, non-secret genesis block** once all external audit and legal gates in `docs/MAINNET_READINESS_CHECKLIST.md` are signed off.

## 1. Zero-Premine & No-Pre-Mining Rules
1. `build_genesis_block()` creates a coinbase output of **0 arcs** (verified in consensus and `meridian-monetary`).
2. `genesis_timestamp` and genesis coinbase `memo` MUST be anchored to a **future, unpredictable public entropy source** announced at least 7 days in advance:
   - Primary anchor: hash of a pre-announced future Bitcoin mainnet block height `B_anchor` + NIST Randomness Beacon pulse at the corresponding UTC timestamp.
   - Example memo format: `"Meridian Mainnet Genesis | BTC#<B_anchor>=<btc_hash> | Zero Premine"`.
3. Because the genesis block hash commits to the coinbase memo, no party can pre-mine Epoch 0 or Block 1 before `B_anchor` is publicly mined.

## 2. Reproducible Release & Multi-Operator Bootstrap
1. Tag the audited commit (`v1.0.0`), run `.github/workflows/release.yml` to produce deterministic Linux/macOS/Windows binaries and `SHA256SUMS.txt`.
2. At least 5 independent operators publish verified SHA-256 digests of the release binaries built from source (`cargo build --release --locked`).
3. At least 5 geographically distributed seed nodes operated by unaffiliated entities start with `--peer` bootstrap lists and `/16` outbound subnet diversity enabled.
