# Meridian (MRD) Public Testnet Operator Guide

**Release:** `v0.9.0-rc.1` (`PUBLIC_MAINNET_LAUNCH_BLOCKED = true`)

## 1. Download & Verify Release Binaries
Download the archive for your OS from https://github.com/flyguy21598-gif/meridian-mrd/releases/tag/v0.9.0-rc.1 and verify SHA-256 checksums:
```bash
sha256sum -c SHA256SUMS.txt
```

## 2. Run a Public Testnet Node (Read-Only Explorer + P2P)
Open TCP port `19401` on your firewall for P2P, and pass `--public-read-only` whenever binding `--http-addr` to `0.0.0.0`:
```bash
./meridian-node \
  --node-id my-testnet-node \
  --data-dir ./meridian_testnet_data \
  --http-addr 0.0.0.0:18400 \
  --p2p-addr 0.0.0.0:19401 \
  --public-read-only \
  --dns-seed seed1.meridian-testnet.example \
  --fast-test
```

## 3. Optional Free DNS Records (Zero Cost)
To give your seed VPS a stable hostname without buying a domain:
- **DuckDNS (100% Free):** Create a subdomain (e.g., `meridian-seed1.duckdns.org`) at https://www.duckdns.org pointing to your VPS IPv4 address.
- **Cloudflare Free DNS:** Point an `A` record (`seed1.yourdomain.org`) with proxy **OFF** (DNS-only grey cloud) so raw TCP port `19401` reaches your node.

## 4. Docker Deployment (VPS)
```bash
docker build -f deploy/Dockerfile.vps -t meridian-node:v0.9.0-rc.1 .
docker run -d --name meridian-seed -p 18400:18400 -p 19401:19401 -v meridian_data:/var/lib/meridian meridian-node:v0.9.0-rc.1
```
