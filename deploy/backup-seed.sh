#!/usr/bin/env bash
# Automated consistent SQLite backup (VACUUM INTO) + SHA-256 verification + 7-day retention.
# Suitable for daily cron or systemd timer on a Meridian seed node.
#
# Modes:
#   1. Online via node API (preferred when MERIDIAN_ADMIN_TOKEN is set):
#      MERIDIAN_ADMIN_TOKEN=... ./deploy/backup-seed.sh
#   2. Direct SQLite VACUUM INTO (works without admin token; requires sqlite3):
#      MERIDIAN_DATA_DIR=/var/lib/meridian ./deploy/backup-seed.sh
set -euo pipefail

DATA_DIR="${MERIDIAN_DATA_DIR:-/var/lib/meridian}"
BACKUP_DIR="${DATA_DIR}/backups"
HTTP_URL="${MERIDIAN_HTTP_URL:-http://127.0.0.1:18400}"
RETENTION_DAYS="${MERIDIAN_BACKUP_RETENTION_DAYS:-7}"

mkdir -p "${BACKUP_DIR}"

if [[ -n "${MERIDIAN_ADMIN_TOKEN:-}" ]]; then
  echo "[backup] Requesting online VACUUM INTO snapshot from ${HTTP_URL}/api/v1/admin/backup"
  resp="$(curl -fsS -X POST \
    -H "Authorization: Bearer ${MERIDIAN_ADMIN_TOKEN}" \
    "${HTTP_URL}/api/v1/admin/backup")"
  echo "[backup] Online snapshot response: ${resp}"
else
  DB_PATH="${DATA_DIR}/meridian.sqlite"
  if [[ ! -f "${DB_PATH}" ]]; then
    echo "[backup] Database not found at ${DB_PATH}" >&2
    exit 1
  fi
  TS="$(date -u +%Y%m%dT%H%M%SZ)"
  TMP_OUT="${BACKUP_DIR}/meridian-${TS}.sqlite.tmp"
  FINAL_OUT="${BACKUP_DIR}/meridian-${TS}.sqlite"
  rm -f "${TMP_OUT}"
  sqlite3 "${DB_PATH}" "VACUUM INTO '${TMP_OUT}';"
  mv "${TMP_OUT}" "${FINAL_OUT}"
  sha256sum "${FINAL_OUT}" > "${FINAL_OUT}.sha256"
  sqlite3 "${FINAL_OUT}" "PRAGMA quick_check;" | grep -qx "ok"
  echo "[backup] Verified snapshot: ${FINAL_OUT} ($(stat -c%s "${FINAL_OUT}") bytes)"
fi

# Prune old snapshots beyond retention window
find "${BACKUP_DIR}" -maxdepth 1 -type f \( -name '*.sqlite' -o -name '*.sqlite.sha256' \) -mtime +"${RETENTION_DAYS}" -delete
