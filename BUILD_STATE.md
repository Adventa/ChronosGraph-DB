# ChronosDB build state

Updated 2026-10-25. Nothing here is production qualified.

## Inputs
The build package (`spec/`, `tools/verify_build_inputs.py`) was **not available** and the master prompt was truncated mid section 20.
Working from the prompt text and the first SRS paste (74 of 360 IDs, sections 1-6.2). Register: `traceability/implementation.json`
(partial IDs listed there; none complete). Workaround: `traceability/derived.json` (non-normative planning register) and `cdb-xtask import-srs` (see `docs/requirements-workaround.md`).

## Implemented
| Crate | What exists |
|---|---|
| `cdb-types` | ids, typed errors |
| `cdb-codec` | 17-byte `tenant|model|id` key, provisional (ADR-0002) |
| `cdb-wal` | checksummed WAL, fsync per append, poison on failure, torn-tail truncation vs mid-log corruption refusal, `WalFile` + `FaultyFile` fault injection |
| `cdb-auth` | tenant-bound `Principal`, default deny |
| `cdb-storage` | durable serializable store: write gate, snapshots, atomic commit, replay, scans, checkpoints, interactive `Transaction`, exclusive data-dir lock |
| `cdb-sql` | SQL subset v0.2 (`docs/sql-subset.md`): DDL, DML, parameters (typed and untyped), joins, aggregates, GROUP BY/HAVING, DISTINCT, AS aliases, equality + unique indexes, EXPLAIN, sessions, describe |
| `cdb-identity` | users in tenant 0, PBKDF2, lockout, admin-only user management, SCRAM-SHA-256 server |
| `cdb-pgwire` | PostgreSQL protocol subset (`docs/pgwire.md`): simple + extended query, text/binary, SQLSTATEs |
| `cdb-server` | `chronosdb serve` / `gen-cert`: TCP + rustls TLS, connection limits, timeouts |
| `cdb-xtask` | `import-srs` loads real CG-* requirements into the register; `report` counts by status and family |
| `cdb-cli` | `chronosdbctl <dir> init-admin ...` / `--user NAME <cmd>` / `--dev-tenant N` |

Decisions: ADR-0002 .. ADR-0006.

## Tests
`cargo test --workspace` (2026-10-25): **88 passed, 0 failed**; `cargo clippy --workspace --all-targets` clean.
Interop: Rust `postgres` driver over TLS+SCRAM with binary params (automated, 6 tests: SQLSTATEs, transactions, tenant isolation, plaintext refusal, connection limit, malformed input);
Node `pg` over TLS verified by hand (connect, parameters, aggregate alias, unique violation code).
**not_run:** Python client, psql, ORM/migration tool, soak tests, fuzzing, real power loss, performance, TLS against a real CA chain.

## Known gaps / defects
- A transaction holds the global write gate; an idle client blocks others until its lifetime check fires (no reaper). Readers block too.
- In-memory version history is never trimmed; scans materialize whole tables (100,000-row cap). Thread-per-connection.
- No audit log (CG-DOD-006), encryption at rest, MFA, FIPS module (rustls/ring, RustCrypto PBKDF2), cancel requests, SCRAM channel binding.
- PBKDF2 default is 100,000 iterations (below OWASP 600,000) for client interop (ADR-0006). Login lockout is in memory.
- `Principal::new` is public: the trust boundary is the process. `chronosdbctl` cannot run while `chronosdb serve` holds the data directory.
- No documents/graph/temporal APIs, idempotent outcome lookup, backup/restore, replication/HA, AI1/RAG, admin UI, SDK crate, packaging, CI, SBOM, fuzz/proofs, no_std core.
- Naming (`CHRONOSDB_` prefix, engine binary `chronosdb`) to be confirmed against the real package.

## Next action
1. Audit log + backup/restore; version-history GC; let `chronosdbctl` talk to a running server.
2. Rust SDK crate, Dockerfile and a ten-minute `chronosdb init` flow; Python/psql/ORM interop runs.
3. Import all 360 requirement IDs once the spec package is available.
