# Protocol 06: Durable Persistence, Backup, Recovery, and Clean Replay

## Mandatory Constraints
- Authoritative nodes use `PRAGMA synchronous = FULL` with atomic SQLite transactions and non-overwriting online backups (`Storage::backup_to`).
- Ordinary restarts and backup restores must recover exact chain tip, cumulative work, total supply, and full UTXO set without resetting to height 0.
- Full state after restart and backup restore must match a clean genesis-to-tip replay bit-for-bit.

## Acceptance Criteria
- `reliability_backup_restart_and_clean_replay_match_bit_for_bit` (250 blocks, 10 real spends, 260 UTXOs) passes with exact UTXO-set equality across live DB, restarted DB, restored backup, and clean replay.
- `finding5_backup_to_never_overwrites_existing_file` passes.
