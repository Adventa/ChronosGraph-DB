# Supported SQL subset (v0.2)

One statement per call, optional trailing `;`. Keywords and identifiers are case-insensitive (identifiers are lower-cased; no quoting).
Anything else fails with `sql error: ...`; nothing is approximated. Parameters `$1, $2, ...` bind **values only** (never identifiers or syntax);
the parameter count must match exactly.

| Statement | Supported |
|---|---|
| `CREATE TABLE t (col type [PRIMARY KEY] [NOT NULL] [UNIQUE], ...)` | types `INT/INTEGER/BIGINT`, `TEXT`, `BOOL/BOOLEAN`; exactly one `INT PRIMARY KEY`; max 64 columns, 1000 tables; `UNIQUE` creates a unique index |
| `CREATE [UNIQUE] INDEX name ON t (col)` | single column, equality (hash) index, backfills existing rows; fails if existing rows violate UNIQUE |
| `DROP TABLE t` | deletes rows and index entries (bounded by the 10,000-operation transaction limit) |
| `INSERT INTO t [(cols)] VALUES (...), (...)` | up to 1000 rows, all-or-nothing; omitted columns are NULL |
| `SELECT [DISTINCT] items FROM t [alias] [[LEFT] JOIN u [alias] ON a = b] [WHERE ...] [GROUP BY cols] [HAVING ...] [ORDER BY item [ASC\|DESC]] [LIMIT n]` | items: `*`, columns (`col` or `alias.col`), `COUNT(*)`, `COUNT(col)`, `SUM(col)` (INT, overflow is an error), `MIN(col)`, `MAX(col)`; at most one join, equality on one column from each side, same type |
| `EXPLAIN SELECT ...` | one-row plan: index lookup, full scan, or hash join |
| `UPDATE t SET col = lit, ... [WHERE ...]` | primary key cannot be updated |
| `DELETE FROM t [WHERE ...]` | |
| `BEGIN` / `COMMIT` / `ROLLBACK` | sessions only (`Engine::session`); see below |

`WHERE`: `col op literal` joined by `AND`; ops `= <> != < <= > >=`, `IS [NOT] NULL`. `HAVING` takes the same form over aggregates or group columns.
Semantics: comparing with a NULL value is unknown and does not match; `= NULL` is rejected. Text compares bytewise. NULLs form one group in `GROUP BY`
and are ignored by aggregates (`COUNT(*)` counts rows; aggregates over zero rows give `COUNT = 0` and NULL otherwise; with `GROUP BY` and zero rows there are no groups).
Groups appear in first-seen order unless `ORDER BY` is given. `ORDER BY` puts NULL first ascending; ties keep primary-key order.
Non-aggregated select items must appear in `GROUP BY`. `SELECT *` cannot be aggregated. No AVG (an exact result would need decimals).
Primary keys must be in `0..2^48`. Literals: integers (i64), `'text'` with `''` escape, `TRUE`, `FALSE`, `NULL`.

Indexes are used for the first `col = literal` condition on an indexed column of a single-table query (also for UPDATE/DELETE); joins always scan both tables.
Results are always re-checked against rows, so index hash collisions never change answers.

Transactions: autocommit statements are atomic and durable. Inside BEGIN..COMMIT all statements are applied together at COMMIT; a failing statement is undone alone
and the transaction stays open. A transaction holds the store-wide write gate: other writers and readers wait (BEGIN waits up to 5 s, then fails), and it must finish within 30 s.
Isolation is serializable. Scans fail with a limit error beyond 100,000 rows rather than returning partial results.
