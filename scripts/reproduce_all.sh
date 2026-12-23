#!/usr/bin/env bash
# Full deterministic reproduction pipeline: build -> unit tests -> lab (198 configs) -> independent multi-node validation -> charts
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "=== [1/5] Running Rust workspace unit & integration tests ==="
cargo test --workspace

echo "=== [2/5] Building optimized release binaries (pinned Cargo.lock) ==="
cargo build --release --workspace

echo "=== [3/5] Running Mining Lab, 124 Deterministic Simulations, and 20 Attack Scenarios ==="
./target/release/meridian-lab --out-dir ./experiments/data all

echo "=== [4/5] Running Independent Multi-Node Validation Suite ==="
./target/release/meridian-validator \
  --node-bin ./target/release/meridian-node \
  --work-dir ./experiments/validator_run \
  --out-dir ./experiments/data

echo "=== [5/5] Generating Publication-Grade Graphs & Markdown Ledgers ==="
python3 ./scripts/generate_charts.py

echo "=== REPRODUCTION COMPLETE ==="
