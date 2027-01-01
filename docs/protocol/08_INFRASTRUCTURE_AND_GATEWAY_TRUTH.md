# Protocol 08: Infrastructure Truthfulness and Stateless Gateway Semantics

## Mandatory Constraints
- Stateless serverless gateways (e.g., Cloud Run Starter Tier) must explicitly declare `"gateway_role": "stateless-explorer"` and `"is_validator": false`, and must never be misrepresented as durable validators.
- Gateways must report each authoritative upstream's identity, reachability, latency, freshness, and full UTXO digest independently.
- Gateways must never relay an unsynchronized `height: 0` or diverged state as `HTTP 200`; unavailable, lagging, or diverged states must return explicit `HTTP 503` / degraded verdicts.

## Acceptance Criteria
- `node --test deploy/cloudrun-gateway/server.test.mjs` passes all `5 / 5` tests (synchronized match, stale upstream, state divergence `503`, unavailable/`height: 0` `503`, and cold-start instance replacement).
