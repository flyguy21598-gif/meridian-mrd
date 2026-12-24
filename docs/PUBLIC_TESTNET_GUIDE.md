# Meridian (MRD) Public Testnet Operator Guide

**Release:** `v0.9.0-rc.2` (`PUBLIC_MAINNET_LAUNCH_BLOCKED = true`)

## Pinned Public Testnet Parameters

Every public testnet node running `--public-testnet` enforces these constants at startup and rejects mismatched databases or P2P frames from private/fast testnets:

| Parameter | Value |
| :--- | :--- |
| **CLI Preset Flag** | `--public-testnet` |
| **Address Prefix (HRP)** | `tmrd1...` |
| **P2P Wire Magic** | `0x50544d52` (`"PTMR"`) |
| **Genesis Timestamp** | `1766534400` (`2026-12-24T00:00:00Z`) |
| **Pinned Genesis Hash** | `2df7d136c341197250e6596e40529d1e145c125c20d5eed761c1dcc4e6b11e8c` |
| **Target Block Time** | `30 s` (LWMA-60, coinbase maturity `10`) |
| **Default P2P Port** | `19401/tcp` |
| **Public Explorer** | https://meridian-testnet-264985319824.us-east1.run.app |
| **Community Seed Registry** | `deploy/public-testnet-seeds.json` |

---

## 1. Download & Verify Release Binaries
Download the archive for your OS from https://github.com/flyguy21598-gif/meridian-mrd/releases/tag/v0.9.0-rc.2 and verify SHA-256 checksums:
```bash
sha256sum -c SHA256SUMS.txt
```

## 2. Run a Public Testnet Node (Read-Only Explorer + P2P)
Open TCP port `19401` on your firewall for P2P, and always pass `--public-read-only` whenever exposing `--http-addr`:
```bash
./meridian-node \
  --node-id my-testnet-node \
  --data-dir ./meridian_testnet_data \
  --public-testnet \
  --public-read-only \
  --http-addr 127.0.0.1:18400 \
  --p2p-addr 0.0.0.0:19401 \
  --dns-seed your-seed.duckdns.org
```
Verify your node locked onto the official public testnet genesis:
```bash
curl -s http://127.0.0.1:18400/api/v1/info | jq '{preset, network_magic, genesis_hash, mainnet_launch_blocked}'
```

## 3. One-Command Self-Healing Seed Node (Docker Compose)
Runs non-root with `restart: unless-stopped`, memory/PID caps, dropped Linux capabilities, and an automatic HTTP healthcheck:
```bash
docker compose -f deploy/docker-compose.seed.yml up -d --build
```

## 4. Hardened Bare-Metal / VPS Seed Node (`systemd` + UFW + Backups)
1. Install `meridian-node` to `/usr/local/bin/meridian-node` and create the system user:
   ```bash
   sudo useradd --system --create-home --home-dir /var/lib/meridian --shell /usr/sbin/nologin meridian
   sudo cp deploy/meridian-seed.service /etc/systemd/system/
   sudo systemctl daemon-reload && sudo systemctl enable --now meridian-seed
   ```
2. Lock down the firewall (SSH + `19401/tcp` P2P only; add `--allow-https` if serving TLS via Caddy/Nginx):
   ```bash
   sudo ./deploy/harden-seed-ufw.sh
   ```
3. Schedule automated daily `VACUUM INTO` hot backups with SHA-256 verification and 7-day retention:
   ```bash
   # Add to root crontab: 0 3 * * * MERIDIAN_DATA_DIR=/var/lib/meridian /opt/meridian/deploy/backup-seed.sh
   ./deploy/backup-seed.sh
   ```

## 5. Free Seed Hosting & Free DNS Records (\$0)
- **Self-Hosted (No Credit Card):** Run on any always-on home PC, old laptop, or Raspberry Pi with `19401/tcp` port-forwarded (or via a free raw-TCP tunnel).
- **Oracle Cloud Always Free (\$0/mo forever, card required for verification only):** 2× AMD 1 GB VMs + Arm Ampere A1 (2 OCPUs / 12 GB RAM total) + 200 GB storage + 10 TB/mo egress.
- **FreeDNS (`freedns.afraid.org`) or DuckDNS (`duckdns.org`):** 100% free, no credit card DNS `A` records pointing to your seed IP(s). Once live, open a PR adding your hostname to `deploy/public-testnet-seeds.json`.
