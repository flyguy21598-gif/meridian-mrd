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

# --- Audit Hardening & Verification Harness ---
./target/release/meridian-audit vectors --out artifacts/differential/postfix_rust_vectors.json
python3 scripts/oracle/diff_vectors.py artifacts/differential/postfix_rust_vectors.json artifacts/differential/postfix_run.json
./target/release/meridian-audit storm --secs 5
./target/release/meridian-audit wal-bench --commits 1000 --churn 50
./target/release/meridian-audit wal-fault --seeds 10
./target/release/meridian-audit pq-stress
./target/release/meridian-audit monetary-stress --seeds 50
./target/release/meridian-audit pow-repro --nonces 4096
./target/release/meridian-audit guardrails
./target/release/meridian-audit crypto-vectors
python3 scripts/oracle/diff_crypto_and_chain.py crypto artifacts/differential/rust_crypto_vectors.json ./target/release/meridian-audit artifacts/differential/crypto_diff_report.json
./target/release/meridian-audit replay-record --seeds 8
./target/release/meridian-audit replay-verify
python3 scripts/oracle/diff_crypto_and_chain.py replay artifacts/replay artifacts/differential/chain_replay_oracle_report.json
python3 scripts/audit_report.py
python3 scripts/verify_audit.py
