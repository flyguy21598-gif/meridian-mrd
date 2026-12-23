# Meridian (MRD) — Decentralized Governance & Protocol Upgrade Architecture

## 1. Core Non-Capture Principles
Meridian is engineered so that **no founder, core team, foundation, corporation, government, or single mining pool can unilaterally alter monetary supply, confiscate funds, or force a consensus rule change**:
- **No Admin Keys:** The codebase contains zero privileged signing keys and zero runtime consensus override hooks.
- **Read-Only Administrative Diagnostics:** The diagnostics dashboard (`meridian-node` web suite and `/api/v1/*`) can inspect peers, mempool health, reorg metrics, and version-bit signaling, and reports `consensus_override_possible: false`.
- **Voluntary Node Sovereignty:** Consensus rules exist only in open-source node software chosen by independent economic full nodes. Miners cannot force invalid inflation on non-upgraded nodes because nodes reject invalid blocks automatically.

## 2. Meridian Improvement Proposal (MIP) Lifecycle
1. **Public Proposal & Specification:** Any contributor publishes an open MIP detailing motivation, exact deterministic consensus rules, backward-compatibility analysis, and reference test vectors.
2. **Open-Source Peer Review & Independent Implementation:** Independent review, adversarial testing in `meridian-lab`, and multi-node verification in `meridian-validator`.
3. **Version-Bit Signaling (BIP-9-Style):** Block headers reserve bits `0..27` inside `header.version` (guarded by top mask `0x2000_0000`). Miners transparently signal readiness by setting the assigned bit (`--signal-bit <N>`), observable in real time via `GET /api/v1/governance`.
4. **Activation Threshold & Grace Period:**
   - **Soft-fork upgrades** require a supermajority threshold (recommended `>= 75%` of blocks within a 2016-block retarget window) followed by a mandatory **lock-in grace period** (at least 2 weeks / 20,160 blocks) allowing non-mining nodes and merchants time to upgrade safely.
   - **Monetary policy invariance:** Changing Phase-1 decay or bounded tail caps is treated as a breaking hard fork that existing nodes automatically reject, protecting holders against silent monetary dilution.

## 3. Emergency Vulnerability Handling
- Critical consensus/DoS vulnerabilities follow coordinated responsible disclosure with signed security advisories and minimal, auditable patch releases.
- No remote auto-update or kill-switch exists; node operators retain full verification control over binaries (reproducible builds via pinned `Cargo.lock`).

## 4. Treasury & Development Funding Trade-Offs
We evaluated three development funding models:

| Model | Advantages | Governance Capture Risks | Meridian Stance |
|---|---|---|---|
| **Protocol Dev-Tax / Founder Reward** | Predictable funding | Creates a permanent rent-seeking central committee & political capture vector | **Rejected** (0% premine, 0% protocol tax) |
| **On-Chain Coin-Voted Treasury** | Token-holder involvement | Plutocratic whale/exchange capture & low voter participation | **Rejected for L1** |
| **Voluntary Open-Source Grants & Ecosystem Sponsorship** | Zero protocol-level capture; multiple competing client teams possible | Requires diverse community/merchant sponsorship | **Adopted** |

## 5. Governance Model Trade-Off Summary
- **Off-chain rough consensus + BIP-9 signaling + user-activated node sovereignty** is intentionally conservative and slow to change — which is a *feature* for a global monetary base layer where predictability and resistance to political capture matter far more than rapid feature iteration.
