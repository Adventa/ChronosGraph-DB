# Phase 0 analysis

## 1. SRS coverage (important limitation)
Only SRS sections 1-6.2 were supplied: **74 requirement IDs** (GOV 3, SCP 5, GEN 20, SET 18, ASS 16, DOD 12).
The SRS header claims 360 requirements across 34 sections; **sections 6.3-34 (SAF, SUP, SEC, CRY, VRF, VEC, LEX, RAG,
OPT, transactions, WAL, query, HA, edge, deployment, ledger, ...) have not been read.** Coverage analysis, dependencies and
the traceability register are therefore incomplete. See `docs/verification/traceability.csv`; every row is
`not-started` except CG-SCP-001 (`partial`). Nothing is marked complete (CG-GOV-002).

## 2. Architecture (trust boundaries)
Trusted core (CG-ASS-004 Level A target): `cdb-auth`, `cdb-transactions`, `cdb-encoding`, `cdb-wal`, resource accounting,
crypto/nonce interfaces. Untrusted/contained: SQL front end, wire protocol, importers, drivers, optional AI modules,
admin UI. Rule: no outer component may reach storage except through the core's tenant-checked API.
Dependency direction: `cdb-types` <- `cdb-encoding`, `cdb-wal`, `cdb-auth` <- `cdb-transactions` <- (future) query/protocol/server.
Core crates forbid `unsafe` and deny `unwrap`/`expect`/`panic` (workspace lints).

## 3. Technology recommendations (proposals, to be ratified by ADR)
| Area | Recommendation | Trade-off |
|---|---|---|
| Storage | Own log-structured engine over WAL + page/segment files; no embedded third-party engine in the trusted core | More work; keeps assurance evidence scoped to code we own |
| Concurrency | Single-writer commit pipeline + MVCC snapshots first; SSI later | Simple to prove; lower write scaling |
| HA | Raft-style quorum log with fencing tokens; evaluate existing Rust Raft crates vs. own | Reuse vs. assurance of dependency |
| SQL | `sqlparser-rs` for parsing; own semantic analyzer/planner | Parser dependency needs supply-chain review (CG-ASS-015) |
| Wire | PostgreSQL v3 protocol subset implemented in `cdb-protocol` on `tokio` | Compatibility limited to declared subset (CG-GEN-013) |
| Crypto | Selected FIPS 140-3 validated module (candidate: aws-lc-rs FIPS) behind `cdb-crypto` trait | Build complexity; validation scope must be checked (CG-DOD-007) |
| Testing | `proptest`, `cargo-fuzz`, `loom`, Kani (proofs), `cargo-llvm-cov`/MC/DC tooling TBD | MC/DC tooling for Rust is immature; tool assessment needed (CG-ASS-006/007) |
| Supply chain | `cargo-deny`, `cargo-vet`, locked builds, signed artifacts | Process overhead |

## 4. Top risks
1. **Incomplete SRS input** - cannot plan dependent work for unseen sections.
2. Durability protocol (fsync, directory sync, torn writes) differs across filesystems/containers; Railway/Cloud Run volume semantics unverified.
3. Level A MC/DC coverage and tool qualification for Rust toolchain: no mature precedent.
4. 99.999% HA on platforms with single-region volumes may be unattainable; profile may need to be declared incompatible (CG-DOD-003).
5. FIPS 140-3 module scope vs. dependency choices; no silent downgrade.
6. PostgreSQL compatibility scope creep (CG-GEN-013/020).
7. Cross-model authorization (graph paths, vectors, caches) enforced at one choke point.
8. Ten-minute setup includes download time; image size budget needed.

## 5. Roadmap with completion criteria
- **Phase 0**: full SRS ingested, register complete, ADRs for storage/concurrency/crypto. *Done when* all 360 IDs registered with owner + method.
- **Phase 1**: durable WAL I/O with crash-injection tests, MVCC store, tenant-checked API. *Done when* crash/torn-write suite green and recovery invariants proven for stated bounds.
- **Phase 2**: SQL subset, documents, KV, constraints, PG protocol, 3 client tests. 
- **Phase 3**: graph, temporal, ingestion. **Phase 4**: replication/fencing/backup/DR drills. **Phase 5**: AI1. **Phase 6**: independent verification, qualification, manifest.
No phase output is an R1 release.

## 6. Foundation status
Implemented: `cdb-types`, `cdb-encoding` (fixed-width key), `cdb-wal` (frame codec, no I/O), `cdb-auth` (tenant default-deny),
stubs: `cdb-transactions`, `cdb-cli`. Other proposed crates are deliberately not created until they contain content.
