# Meridian (MRD) Mainnet Readiness Checklist

**Current Status:** `PUBLIC_MAINNET_LAUNCH_BLOCKED = true` (`crates/meridian-core/src/consensus.rs`).
Software verification on private testnets is **necessary but NOT sufficient** for a public real-money monetary network. Every gate below must be signed off by independent reviewers before any community release removes the mainnet interlock.

## 1. Cryptographic & PoW Review (Blocks `EV-08` & `EV-10`)
- [ ] Independent third-party cryptographic audit of `meridian-crypto` (domain separation, Bech32m, Ed25519 strict verification, FIPS 204 ML-DSA-65 integration, Argon2id + ChaCha20-Poly1305 keystore).
- [ ] Independent cryptanalysis of `mrd-hybrid` (memory-hard Epoch DAG + L2 scratchpad + 4×4 ARX matrix mixing) for shortcut attacks, time-memory trade-offs, and preimage/collision weaknesses.
- [ ] Hardware feasibility & RTL synthesis study for `mrd-hybrid` mainnet parameters (`1 GiB` DAG, `128 KiB` scratchpad) evaluating GPU vs. CPU vs. custom ASIC cost ratios.

## 2. Consensus, Protocol & Storage Hardening
- [x] Exact 256-bit `block_work` and 320-bit LWMA difficulty math verified against independent Python big-int oracle (`0` mismatches, `AUD-01`).
- [x] Pre-PoW DoS checks, 2-epoch LRU DAG cache, bounded `OrphanPool`, P2P socket-identity anti-framing, token bucket, and AB-BA deadlock fix (`AUD-04`).
- [x] Byte-bounded `NetMessage::Blocks` IBD batching under `MAX_FRAME_BYTES` (`crates/meridian-net/src/lib.rs`).
- [x] Multi-seed `SIGKILL` WAL crash-recovery & online `VACUUM INTO` backup verification (`AUD-05`, `EV-11`).
- [x] Implement MIP-0001 binary witness encoding (`tx.version == 2`, measured 5,498 B / 363 PQ tx per 2 MB block / 6.05 TPS; gated by `mip0001_activation_height`).
- [ ] Independent second full-node implementation (in a separate language/codebase) tested for consensus parity on a long-running public incentivized testnet.

## 3. Monetary & Economic Peer Review
- [x] 100-year correlated AR(1) `HybridBoundedTail` stress simulation (`2,000` runs, `0` bound violations, `AUD-07`).
- [x] Static source guardrails confirming immutable tail constants and zero hidden premine (`AUD-08`).
- [ ] Independent macroeconomic peer review of the `0.50–2.00 MRD/block` bounded tail, fee-market dynamics, and mining pool centralization incentives (Attack #19).

## 4. Network Operations & Genesis Ceremony
- [ ] Public incentivized testnet running ≥6 months across ≥50 geographically distributed independent operators (WAN latency, real BGP/NAT, real reorgs, upgrade dry-runs).
- [ ] Publicly verifiable, reproducible genesis block timestamp & entropy ceremony with multi-party attestation and zero premine.
- [ ] Independent DNS seed / bootstrap infrastructure operated by multiple unaffiliated entities.

## 5. Legal, Regulatory & Governance Assessment
- [ ] Jurisdictional legal review across major operating regions regarding open-source monetary protocol publication and non-custodial wallet distribution.
- [x] Published security disclosure policy (`SECURITY.md`) and emergency incident response playbook (`docs/INCIDENT_RESPONSE_PLAYBOOK.md`) that cannot override consensus rules.
