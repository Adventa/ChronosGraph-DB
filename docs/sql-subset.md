# Supported SQL subset (v0)

One statement per call, optional trailing `;`. Keywords and identifiers are case-insensitive (identifiers are lower-cased; no quoting).
Anything else fails with `sql error: ...`; nothing is approximated.

| Statement | Supported |
|---|---|
| `CREATE TABLE t (col type [PRIMARY KEY] [NOT NULL], ...)` | types `INT/INTEGER/BIGINT`, `TEXT`, `BOOL/BOOLEAN`; exactly one `INT PRIMARY KEY`; max 64 columns, 1000 tables |
| `DROP TABLE t` | deletes rows (bounded by the 10,000-operation transaction limit) |
| `INSERT INTO t [(cols)] VALUES (...), (...)` | up to 1000 rows, all-or-nothing; omitted columns are NULL |
| `SELECT cols\|* FROM t [WHERE ...] [ORDER BY col [ASC\|DESC]] [LIMIT n]` | single table, no joins/aggregates/GROUP BY/DISTINCT |
| `UPDATE t SET col = lit, ... [WHERE ...]` | primary key cannot be updated |
| `DELETE FROM t [WHERE ...]` | |

`WHERE`: `col op literal` joined by `AND`; ops `= <> != < <= > >=`, `IS [NOT] NULL`.
Semantics: comparing with a NULL column value is unknown and does not match; `= NULL` is rejected. Text compares bytewise.
`ORDER BY` puts NULL first ascending; ties keep primary-key order. Primary keys must be in `0..2^48`.
Literals: integers (i64), `'text'` with `''` escape, `TRUE`, `FALSE`, `NULL`. No parameters yet, no multi-statement transactions.
Scans fail with a limit error beyond 100,000 rows instead of returning partial results.
