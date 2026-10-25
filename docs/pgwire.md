# PostgreSQL protocol subset (v0)

Server: `chronosdb serve`. Declared subset of the PostgreSQL frontend/backend protocol 3.0; everything else is rejected, not approximated.

| Area | Supported | Not supported |
|---|---|---|
| Transport | TLS 1.3 only via SSLRequest (rustls; CG-CRY-001); plaintext only with `CHRONOSDB_ALLOW_PLAINTEXT=1` on loopback | GSSAPI encryption, client certificates, cancel requests |
| Authentication | SCRAM-SHA-256 (no channel binding) against ChronosDB users | cleartext, md5, SCRAM-SHA-256-PLUS |
| Simple query | one statement per `Query`; `EmptyQueryResponse`; text results | multi-statement strings, COPY, LISTEN/NOTIFY, functions |
| Extended query | Parse, Bind, Describe (statement/portal), Execute (with row limit / `PortalSuspended`), Close, Sync, Flush | recovery beyond skip-to-Sync |
| Value formats | text and binary for `int8`/`int4`/`int2` input, `bool`, `text`; results are `int8`, `bool`, `text` | other types (numeric, timestamp, bytea, arrays, ...) |
| Parameters | types inferred from the column they are compared with or stored in; client-declared OIDs are ignored | parameters with no column context default to `text` |
| Errors | `ErrorResponse` with SQLSTATE (23505, 23502, 42P01, 42703, 42601, 22P02, 0A000, 42501, 54000, ...) | |
| Transactions | `BEGIN`/`START TRANSACTION`/`COMMIT`/`END`/`ROLLBACK`/`ABORT`; ReadyForQuery reports `I`/`T` | a failed statement does not put the transaction in `E` state (it is undone alone) |

Limits: startup packet 10 kB, message body 1 MiB, 100 prepared statements and 100 portals per connection, 4096 parameters, 64 connections (configurable),
10 s to authenticate, 15 min idle. `server_version` is reported as `0.1.0` (CG-PGW-006: no false PostgreSQL version); ChronosDB is **not** PostgreSQL and implements only the SQL in `sql-subset.md`.

Tested clients: Rust `postgres` 0.19 over TLS+SCRAM with binary parameters (automated, `crates/cdb-server/tests/pg.rs`);
Node `pg` over TLS (manual smoke test). Not run: Python client, psql, an ORM/migration tool (CG-GEN-013 stays partial).

Configuration: `CHRONOSDB_DATA_DIR`, `CHRONOSDB_LISTEN` (default `127.0.0.1:5433`), `CHRONOSDB_TLS_CERT`/`CHRONOSDB_TLS_KEY`, `CHRONOSDB_ALLOW_PLAINTEXT`,
`CHRONOSDB_MAX_CONNECTIONS`. `chronosdb gen-cert <dir>` writes a self-signed development certificate. One server process owns a data directory
(an exclusive lock refuses a second opener, including `chronosdbctl` while the server runs).
