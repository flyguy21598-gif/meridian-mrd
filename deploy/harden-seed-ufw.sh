#!/usr/bin/env bash
# Minimal UFW firewall hardening for a Meridian Public Testnet seed node.
# Allows only SSH (22/tcp), Meridian P2P (19401/tcp), and optional HTTPS (443/tcp) if Caddy/Nginx is used.
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run with sudo: sudo $0 [--allow-https]" >&2
  exit 1
fi

ALLOW_HTTPS="${1:-}"

ufw default deny incoming
ufw default allow outgoing
ufw limit 22/tcp comment "SSH rate-limited"
ufw allow 19401/tcp comment "Meridian Public Testnet P2P"

if [[ "${ALLOW_HTTPS}" == "--allow-https" ]]; then
  ufw allow 80/tcp comment "ACME HTTP-01 challenge"
  ufw allow 443/tcp comment "Meridian Public Explorer HTTPS"
fi

ufw --force enable
ufw status verbose
