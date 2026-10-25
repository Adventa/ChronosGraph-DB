# ADR-0005: Identity, sessions, indexes
Status: provisional.
- Users live in reserved tenant 0; SQL is denied for tenant 0. Passwords: PBKDF2-HMAC-SHA256 (RustCrypto), 100k iterations (interop cap, see ADR-0006), 16-byte random salt, constant-time compare,
  uniform "invalid credentials", in-memory lockout (5 failures, 30 s). Not FIPS-validated; no MFA. Passwords come from the environment, never argv.
- Interactive transactions hold the single write gate (ADR-0003). Chosen over optimistic MVCC for provable serializability; cost is that an idle client blocks everyone
  until the 30 s lifetime check fires on its next call (no reaper thread yet). Readers also block while a transaction is open.
- Equality indexes use a 48-bit FNV-1a hash bucket (key = index_id<<48|hash) holding primary keys; unique checks compare actual values. Buckets are capped at 1 MiB.
  Alternative (ordered index with variable-length keys) needs the wider key layout of SRS section 10.
