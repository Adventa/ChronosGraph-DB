# Working without the full requirement set

Only SRS sections 1-6.2 (74 IDs) and the master prompt were available. Two measures keep work honest and unblocked:

1. `traceability/derived.json` - a **derived, non-normative** planning register (about 60 items) extracted from master prompt sections 5-20, each classed
   `build` (code can satisfy it), `build+evidence` (code plus external evidence/assessment) or `external` (cannot be met by code alone), with current status.
   It is a planning aid. It is not the 360 requirements and no claim of coverage may rest on it.
2. `cargo run -p cdb-xtask -- import-srs spec/srs.txt` - loads every real `CG-XXX-NNN.` requirement from the SRS text into
   `traceability/implementation.json`, preserving recorded progress. Run it as soon as the full SRS text is available.

Run `cargo run -p cdb-xtask -- report` for counts by status and by ID family.
