# spec/

Put the specification text here, then import it:

    spec/srs.txt      the full SRS text (the part you pasted, plus sections 6.3 to 34)
    cargo run -p cdb-xtask -- import-srs spec/srs.txt
    cargo run -p cdb-xtask -- report

The importer reads every line of the form `CG-XXX-NNN. requirement text` (continuation lines allowed),
keeps the progress already recorded in traceability/implementation.json, and reports how many of the 360 are registered.
