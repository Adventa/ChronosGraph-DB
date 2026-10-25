# ChronosDB build state

Updated 2026-10-25. Nothing here is production qualified.

## Inputs
The build package (`spec/`, `tools/verify_build_inputs.py`) was **not available** and the master prompt was truncated mid section 20.
Working from the prompt text and the first SRS paste (74 of 360 IDs, sections 1-6.2). Register: `traceability/implementation.json`
(8 IDs `partial`, the rest `not_started`; none complete).

## Implemented
| Crate | What exists |
|---|---|
| `cdb-types` | ids, typed errors |
| `cdb-codec` | 17-byte `tenant|model|id` key, provisional (ADR-0002) |
| `cdb-wal` | checksummed WAL, fsync per append, poison on failure, torn-tail truncation vs mid-log corruption refusal, `WalFile` trait + `FaultyFile` fault injection |
| `cdb-auth` | tenant-bound `Principal`, default deny |
| `cdb-storage` | durable serializable store: write gate, snapshots, atomic commit, replay, range scans, checkpoints, interactive `Transaction` (bounded wait and lifetime) |
| `cdb-sql` | SQL subset v0.2 (`docs/sql-subset.md`): DDL, DML, parameters, joins, aggregates, GROUP BY/HAVING, DISTINCT, equality + unique indexes, EXPLAIN, sessions with BEGIN/COMMIT/ROLLBACK |
| `cdb-identity` | users in reserved tenant 0, PBKDF2 passwords, lockout, admin-only user management |
| `cdb-cli` | `chronosdbctl <dir> init-admin ...` / `--user NAME <cmd>` (password in env) / `--dev-tenant N` |

Decisions: ADR-0002 key layout, ADR-0003 concurrency/durability, ADR-0004 SQL mapping, ADR-0005 identity/transactions/indexes.

## Tests
`cargo test --workspace` (2026-10-25): **62 passed, 0 failed**; `cargo clippy --workspace --all-targets` clean.
CLI end-to-end verified by hand: init-admin, authenticated SQL with parameters, user-add, tenant isolation, non-admin denied, wrong password denied.
Covered by fault injection: failed fsync, failed write, torn write (WAL and store level).
Not covered: real power loss, directory sync, disk-full, long-run concurrency, fuzzing, performance.

## Known gaps / defects
- A transaction holds the global write gate; an idle client blocks others until its lifetime check fires (no reaper). Readers block too.
- In-memory version history is never trimmed; whole tables are materialized for scans (100,000-row cap).
- Login lockout is in memory only; no MFA; PBKDF2 is not FIPS-validated (CG-DOD-007 unmet); `Principal::new` is public (library-level trust boundary).
- No audit log (CG-DOD-006), encryption at rest/in transit, network server, pgwire/HTTP, SDK crate, composite keys, CHECK/FK/DEFAULT, ALTER, upsert, views, AVG.
- Not started: documents/graph/temporal APIs, idempotent outcome lookup, backup/restore, replication/HA, AI1/RAG, admin UI, packaging, CI, SBOM, fuzz/proofs, no_std core.
- Naming (`chronosdb` server binary, `CHRONOSDB_` config prefix) pending the real package.

## Next action
1. Network server (`cdb-server`) with TLS and the authenticated session; then pgwire subset for psql.
2. Audit log; backup/restore; version-history GC.
3. Import all 360 requirement IDs once the spec package is available.
