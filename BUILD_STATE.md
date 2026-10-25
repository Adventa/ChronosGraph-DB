# ChronosDB build state

Updated 2026-10-24. Nothing here is production qualified.

## Inputs
Build package (`spec/`, `tools/verify_build_inputs.py`) was **not available**; the master prompt was truncated mid section 20.
Working from the prompt text and the first SRS paste (74 of 360 IDs, sections 1-6.2). Register: `traceability/implementation.json`.

## Implemented (compiles, `cargo clippy --workspace --all-targets` clean)
- `cdb-types` ids/errors; `cdb-codec` 17-byte tenant|model|id key (provisional, ADR-0002);
- `cdb-wal` checksummed WAL, fsync-on-append, poison-on-failure, torn-tail truncation vs. mid-log corruption refusal;
- `cdb-auth` tenant-bound `Principal`, default deny (no authentication);
- `cdb-storage` durable serializable KV store: write gate, snapshots, atomic multi-key commit, replay with sequence check, limits;
- `cdb-storage` checkpoints (`Store::checkpoint`, crash-safe install, WAL reset, replay skips covered records; corrupt checkpoint refuses open);
- `cdb-sql` parser + executor for the documented SQL subset (`docs/sql-subset.md`, ADR-0004), per-tenant catalog, bounded scans, atomic statements;
- `storage` range scans (`scan`, MAX_SCAN);
- `cdb-cli` `chronosdbctl <dir> <tenant> put|get|del|checkpoint|sql "<stmt>"` (dev only, tenant from argv).

## Tests`n`cargo test --workspace` on 2026-10-25: 39 passed, 0 failed (types 2, codec 4, wal 8, auth 1, storage 12, sql 12). Clippy clean.`nCLI smoke test: put/get across separate processes returns the value; a different tenant gets "not found".`nNot covered: power-loss/fsync fault injection, directory sync, long-run concurrency.`n`n## Not started
pgwire/HTTP, SQL joins/aggregates/indexes/constraints beyond PK+NOT NULL, documents/graph/temporal beyond key tag, indexes, checkpoints/compaction/GC, idempotency + outcome lookup,
encryption/FIPS crypto, audit, consensus/HA, backup/restore, AI1/RAG, admin UI, packaging, CI, SBOM, fuzz/proofs, no_std core.
Renames still to do when package arrives: confirm `chronosdb` server binary and `CHRONOSDB_` config prefix.

## Next action
1. Secondary indexes + joins/aggregates + parameters + multi-statement transactions. 2. Real authentication. 3. Fault-injected I/O adapter (fsync/short-write failures) and in-memory history GC.


