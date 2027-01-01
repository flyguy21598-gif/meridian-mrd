# Protocol 01: Proof Before Completion

Canonical directive: [`docs/protocol/ENGINEERING_ACCEPTANCE.md`](./ENGINEERING_ACCEPTANCE.md).

## Acceptance Criteria
- Every mandatory gate in [`acceptance.lock.json`](./acceptance.lock.json) must pass before reporting `DONE`.
- Every claim must be classified strictly as `MEASURED`, `PROVEN` (with exact domain), `INFERRED`, or `UNVERIFIED`.
- No gate may be weakened, narrowed, or reinterpreted to obtain `PASS`; failures must be preserved verbatim.
