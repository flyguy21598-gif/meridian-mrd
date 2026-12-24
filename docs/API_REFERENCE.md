# Meridian (MRD) — REST API & Payment Interface Reference

Every `meridian-node` serves a local JSON REST API and self-contained Web UI (default `http://127.0.0.1:18400`).

## Read-Only Chain, Explorer & Light-Client (SPV) Endpoints

| Method | Path | Description |
|---|---|---|
| `GET` | `/` | Embedded multilingual Web Suite (Block Explorer, Wallet, Merchant QR, Read-Only Diagnostics) |
| `GET` | `/api/v1/info` | Node status, tip height/hash, issued supply, UTXO count, mempool stats, `mainnet_launch_blocked`, `consensus_override_possible` |
| `GET` | `/api/v1/blocks?limit=20` | Recent main-chain block summaries (up to 100) |
| `GET` | `/api/v1/block/height/{height}` | Complete block JSON at main-chain height |
| `GET` | `/api/v1/block/hash/{hash}` | Complete block JSON by 64-char hex hash |
| `GET` | `/api/v1/headers?from=0&limit=50` | **Low-bandwidth compact headers** for mobile/intermittent-connectivity SPV clients |
| `GET` | `/api/v1/tx/{txid}` | Transaction payload, status (`mempool` / `confirmed`), and confirmation depth |
| `GET` | `/api/v1/proof/{txid}` | **SPV Merkle inclusion proof** + block `merkle_root` for independent light-client verification |
| `GET` | `/api/v1/address/{addr}` | Spendable & immature balance (`arcs` and formatted `MRD`) plus unspent UTXOs |
| `GET` | `/api/v1/mempool` | Mempool count, byte footprint, recommended fee rate (`arcs/byte`), and fee-sorted entries |
| `GET` | `/api/v1/peers` | Connected TCP peers, misbehavior scores, banned peers, and P2P counters |
| `GET` | `/api/v1/governance` | BIP-9-style version-bit signaling counts and percentages over trailing 100 blocks |

## Transaction, Wallet, Merchant & Testnet Topology Endpoints

| Method | Path | Body / Purpose |
|---|---|---|
| `POST` | `/api/v1/tx/submit` | Raw signed `Transaction` JSON -> validates against UTXO set, adds to mempool, gossips via P2P |
| `POST` | `/api/v1/block/submit` | Raw `Block` JSON -> independently validates header/PoW/Merkle/UTXOs/issuance & broadcasts |
| `POST` | `/api/v1/mine/once` | Mines 1 valid PoW block on demand (testnet automation; full PoW execution required) |
| `POST` | `/api/v1/peers/connect` | `{"addr":"127.0.0.1:19402"}` -> initiates outbound TCP P2P handshake |
| `POST` | `/api/v1/network/isolate` | `{"isolated":true\|false}` -> testnet network partition toggle (cannot alter consensus) |
| `POST` | `/api/v1/wallet/create` | `{"passphrase":"..."}` -> returns Argon2id+ChaCha20-Poly1305 keystore + `MRD-SEED-...` recovery token |
| `POST` | `/api/v1/wallet/send` | `{keystore, passphrase, to_address, amount_arcs}` -> builds, signs, and broadcasts payment |
| `POST` | `/api/v1/merchant/invoice` | `{address, amount_arcs, memo}` -> returns standardized `meridian:<addr>?amount=...&memo=...` URI + inline SVG QR matrix |

## Audit-Hardened Endpoints & Security Headers (v0.9.0-rc.1 Hardening)

- **Same-Origin / CSRF Guard (No Permissive CORS):** `CorsLayer::permissive()` was removed. State-changing requests (`POST`, `PUT`, `DELETE`, `PATCH`) carrying an `Origin` header whose authority does not match `Host` receive `403 Forbidden`, and no `Access-Control-Allow-Origin` header is emitted.
- **Finality Risk Warnings (`GET /api/v1/info`, `GET /api/v1/tx/:txid`):** Both responses now include `finality_warning` (explicitly warning that >50% hashrate defeats any confirmation depth per Attack #1) and a Nakamoto §11 Poisson `reorg_risk` / `reorg_risk_at_6_confirmations` table.
- **`POST /api/v1/admin/backup`:** Executes an atomic online SQLite `VACUUM INTO` snapshot written strictly under `<data_dir>/backups/<unix_ts>.sqlite` (atomic rename from `.sqlite.partial`) and returns `{ path, bytes, sha256, tip_height_at_snapshot_or_later }`. Safe under all `CheckpointPolicy` modes.
