# ADR-0002: Provisional key layout
Status: provisional. 17-byte `tenant(8,BE) | model(1) | id(8,BE)`. The prompt proposes a 64-byte key including entity,
component, record kind, version and temporal fields; SRS section 10 is unavailable. Version lives in the store's version
list, not the key. Revisit (and add a format version tag) before any on-disk compatibility promise. Golden-byte test exists.
