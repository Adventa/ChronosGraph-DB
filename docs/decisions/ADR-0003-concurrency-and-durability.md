# ADR-0003: Serializable baseline and durability rule
Status: accepted for the single-node slice.
- Read-write transactions hold one store-wide mutex from before the first read to publication: serializable, no write skew;
  throughput limited to one writer. Closures run under the gate, so they must be short (no lock-wait/lifetime bound yet).
- One commit = one WAL frame; acknowledged only after `sync_data` succeeds; then published in memory. Buffered I/O.
- After a write/sync error the WAL is poisoned (no retry), the outcome of that commit is unknown, reopen revalidates.
- Alternatives (MVCC with SSI, direct I/O, io_uring) deferred until the reference model and crash tests exist.
Gaps: directory fsync on creation, power-loss testing, unbounded version history.
