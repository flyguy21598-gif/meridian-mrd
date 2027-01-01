# Meridian (`MRD`) Coding Agent Entry Point

Load and strictly obey [`AGENTS.md`](AGENTS.md) and [`docs/protocol/ENGINEERING_ACCEPTANCE.md`](docs/protocol/ENGINEERING_ACCEPTANCE.md) before performing any work.

All acceptance gates are frozen in [`docs/protocol/acceptance.lock.json`](docs/protocol/acceptance.lock.json) and enforced independently by [`scripts/verify_acceptance.py`](scripts/verify_acceptance.py) and [`.github/workflows/acceptance.yml`](.github/workflows/acceptance.yml). Do not modify protected protocol or acceptance files without explicit human rebaseline authorization.
