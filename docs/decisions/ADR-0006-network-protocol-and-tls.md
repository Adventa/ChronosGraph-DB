# ADR-0006: Network protocol, TLS, SCRAM
Status: provisional.

- Speak the PostgreSQL wire protocol (subset) so standard drivers work; chosen over a bespoke protocol for ten-minute onboarding (CG-SET). It is not a PostgreSQL proxy: the engine is ours.
- SCRAM-SHA-256 reuses the stored PBKDF2 output as SaltedPassword, so no password or reversible secret crosses the wire or is stored. Channel binding is not implemented.
- TLS: rustls with the `ring` provider, thread per connection with hard limits. Not FIPS-validated (CG-DOD-007 open). An `aws-lc-rs` FIPS build is the candidate replacement; it needs build tooling (cmake/Go) not present here.
- PBKDF2 cost: node-postgres refuses SCRAM iteration counts above 100,000 (observed: "exceeds scramMaxIterations"), so the default is 100,000 rather than OWASP's 600,000. Revisit if clients raise the cap; per-user stored counts allow raising it later.
- Parameters arrive as typed values (binary) or `Untyped` text coerced to the column type at the point of use; error messages never echo parameter contents.
- A process-level file lock (`LOCK`) prevents two processes from sharing a data directory (a risk found while adding the server; it was unguarded before).
- Alternatives: an async runtime (tokio) for many idle connections is deferred; thread-per-connection is simpler to bound and review.
