#!/usr/bin/env bash
# Launch a 3-node private Meridian (MRD) testnet locally with zero third-party dependencies.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${ROOT_DIR}/target/release/meridian-node"
CLI="${ROOT_DIR}/target/release/meridian-cli"
NET_DIR="${ROOT_DIR}/testnet_data"

if [[ ! -x "$BIN" ]]; then
  echo "[Meridian] Building release binaries..."
  (cd "$ROOT_DIR" && cargo build --release --bin meridian-node --bin meridian-cli)
fi

mkdir -p "$NET_DIR/logs" "$NET_DIR/wallets"

# Create deterministic miner wallets if not already present
for i in 1 2 3; do
  if [[ ! -f "$NET_DIR/wallets/miner-${i}.json" ]]; then
    "$CLI" wallet-create --out "$NET_DIR/wallets/miner-${i}.json" --passphrase "testnet-miner-${i}" \
      > "$NET_DIR/wallets/miner-${i}.info.txt"
  fi
done

ADDR1=$(grep "Primary Address:" "$NET_DIR/wallets/miner-1.info.txt" | awk '{print $3}')
ADDR2=$(grep "Primary Address:" "$NET_DIR/wallets/miner-2.info.txt" | awk '{print $3}')
ADDR3=$(grep "Primary Address:" "$NET_DIR/wallets/miner-3.info.txt" | awk '{print $3}')

echo "[Meridian] Starting Node 1 (HTTP 18401, P2P 19401, Miner $ADDR1)..."
"$BIN" --node-id testnet-node-1 --data-dir "$NET_DIR/node1" \
  --http-addr 127.0.0.1:18401 --p2p-addr 127.0.0.1:19401 \
  --miner-address "$ADDR1" --mine --fast-test --signal-bit 0 \
  > "$NET_DIR/logs/node1.log" 2>&1 &
echo $! > "$NET_DIR/node1.pid"

sleep 1

echo "[Meridian] Starting Node 2 (HTTP 18402, P2P 19402, Miner $ADDR2)..."
"$BIN" --node-id testnet-node-2 --data-dir "$NET_DIR/node2" \
  --http-addr 127.0.0.1:18402 --p2p-addr 127.0.0.1:19402 \
  --peer 127.0.0.1:19401 --miner-address "$ADDR2" --mine --fast-test --signal-bit 0 \
  > "$NET_DIR/logs/node2.log" 2>&1 &
echo $! > "$NET_DIR/node2.pid"

echo "[Meridian] Starting Node 3 (HTTP 18403, P2P 19403, Observer/Validator)..."
"$BIN" --node-id testnet-node-3 --data-dir "$NET_DIR/node3" \
  --http-addr 127.0.0.1:18403 --p2p-addr 127.0.0.1:19403 \
  --peer 127.0.0.1:19401 --peer 127.0.0.1:19402 \
  --miner-address "$ADDR3" --fast-test \
  > "$NET_DIR/logs/node3.log" 2>&1 &
echo $! > "$NET_DIR/node3.pid"

sleep 2
echo "[Meridian] Private 3-node testnet is UP!"
echo "  Node 1 Explorer/Wallet/Diagnostics: http://127.0.0.1:18401"
echo "  Node 2 Explorer/Wallet/Diagnostics: http://127.0.0.1:18402"
echo "  Node 3 Explorer/Wallet/Diagnostics: http://127.0.0.1:18403"
echo "  NOTE: Public mainnet launch is explicitly blocked in software."
