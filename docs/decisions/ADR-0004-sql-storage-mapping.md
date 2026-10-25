# ADR-0004: SQL storage mapping
Status: provisional. Catalog = `Model::Document` records keyed by table id (schema blob). Rows = `Model::Relational` records keyed
`table_id<<48 | pk`, row blob = tagged values. No secondary indexes: every WHERE is a full table scan within a bounded budget.
Consequences: PK limited to 0..2^48, one INT PK, no composite keys. Table scans read whole tables into memory (MAX_SCAN).
Reversal: catalog/row formats are internal and unversioned until a format-version tag is added (needed before any compatibility promise).
Alternatives: wider keys (needs the SRS section 10 layout), a B-tree index layer (next milestone).
