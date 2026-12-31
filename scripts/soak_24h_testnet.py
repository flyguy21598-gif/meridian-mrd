#!/usr/bin/env python3
"""24-hour Meridian public testnet soak monitor (no keepalive traffic).

Samples the stateless HTTPS explorer gateway and per-seed passthrough receipts at an
interval longer than Cloud Run's idle scale-to-zero window (default: 20 minutes = 1200s)
so every sample exercises real cold-start behavior without artificial keepalive traffic.
"""

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone


def fetch_json(url: str, timeout: float = 15.0):
    started = time.monotonic()
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            return resp.status, round((time.monotonic() - started) * 1000, 1), body, None
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            body = json.loads(raw)
        except Exception:
            body = {"raw": raw[:200]}
        return e.code, round((time.monotonic() - started) * 1000, 1), body, f"HTTP {e.code}"
    except Exception as e:
        return 0, round((time.monotonic() - started) * 1000, 1), None, str(e)


def sample_once(gateway_url: str):
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    gw_status, gw_ms, gw_body, gw_err = fetch_json(f"{gateway_url}/api/v1/gateway/status")
    nyc_status, nyc_ms, nyc_body, nyc_err = fetch_json(f"{gateway_url}/seeds/nyc3/api/v1/state/digest")
    sfo_status, sfo_ms, sfo_body, sfo_err = fetch_json(f"{gateway_url}/seeds/sfo2/api/v1/state/digest")

    nyc_h = (nyc_body or {}).get("height")
    sfo_h = (sfo_body or {}).get("height")
    lag = abs(nyc_h - sfo_h) if isinstance(nyc_h, int) and isinstance(sfo_h, int) else None
    same_height = isinstance(nyc_h, int) and nyc_h == sfo_h and nyc_h > 0
    exact_utxo_match = (
        same_height
        and (nyc_body or {}).get("utxo_set_sha256") == (sfo_body or {}).get("utxo_set_sha256")
        and (nyc_body or {}).get("checkpoint_hash") == (sfo_body or {}).get("checkpoint_hash")
    )

    return {
        "timestamp_utc": ts,
        "gateway_http": gw_status,
        "gateway_latency_ms": gw_ms,
        "gateway_role": (gw_body or {}).get("gateway_role"),
        "consensus_agreement": (gw_body or {}).get("consensus_agreement"),
        "nyc3_http": nyc_status,
        "nyc3_latency_ms": nyc_ms,
        "nyc3_height": nyc_h,
        "nyc3_utxo_sha256": (nyc_body or {}).get("utxo_set_sha256"),
        "sfo2_http": sfo_status,
        "sfo2_latency_ms": sfo_ms,
        "sfo2_height": sfo_h,
        "sfo2_utxo_sha256": (sfo_body or {}).get("utxo_set_sha256"),
        "sync_lag_blocks": lag,
        "exact_utxo_match": exact_utxo_match,
        "errors": [e for e in (gw_err, nyc_err, sfo_err) if e],
    }


def main():
    p = argparse.ArgumentParser(description="24h Meridian public testnet soak monitor (no keepalive)")
    p.add_argument(
        "--gateway",
        default="https://meridian-testnet-264985319824.us-east1.run.app",
        help="Stateless HTTPS explorer gateway base URL",
    )
    p.add_argument("--interval-secs", type=int, default=1200, help="Seconds between samples (default 1200 = 20m)")
    p.add_argument("--samples", type=int, default=72, help="Total samples (default 72 x 20m = 24 hours)")
    p.add_argument("--out", default="soak_24h_results.jsonl", help="Output JSONL log path")
    args = p.parse_args()

    records = []
    with open(args.out, "a", encoding="utf-8") as fh:
        for idx in range(args.samples):
            rec = sample_once(args.gateway.rstrip("/"))
            records.append(rec)
            fh.write(json.dumps(rec) + "\n")
            fh.flush()
            print(
                f"[{rec['timestamp_utc']}] sample {idx+1}/{args.samples}: "
                f"gw={rec['gateway_http']} ({rec['gateway_latency_ms']}ms) "
                f"agreement={rec['consensus_agreement']} "
                f"nyc3={rec['nyc3_height']} sfo2={rec['sfo2_height']} "
                f"lag={rec['sync_lag_blocks']} exact_utxo={rec['exact_utxo_match']}",
                flush=True,
            )
            if idx + 1 < args.samples:
                time.sleep(args.interval_secs)

    ok_gw = sum(1 for r in records if r["gateway_http"] == 200)
    ok_agree = sum(1 for r in records if r["exact_utxo_match"] or (r["sync_lag_blocks"] is not None and r["sync_lag_blocks"] <= 1))
    max_lag = max((r["sync_lag_blocks"] for r in records if r["sync_lag_blocks"] is not None), default=None)
    summary = {
        "samples": len(records),
        "gateway_availability_pct": round(100.0 * ok_gw / max(len(records), 1), 2),
        "synchronized_samples_pct": round(100.0 * ok_agree / max(len(records), 1), 2),
        "max_sync_lag_blocks": max_lag,
    }
    print("SUMMARY:", json.dumps(summary), flush=True)


if __name__ == "__main__":
    sys.exit(main())
