//! Repository tooling.
//!
//!   cargo run -p cdb-xtask -- import-srs <srs.txt> [register.json]
//!       Reads every `CG-XXX-NNN. text` requirement from the SRS text and merges it
//!       into the implementation register (default traceability/implementation.json),
//!       keeping existing status, modules, tests and limitations.
//!   cargo run -p cdb-xtask -- report [register.json]
//!       Counts requirements by status and by ID family.
//!
//! Expected SRS text format (as in the SRS 4.0 document): headings such as
//! `6 1 Nondeferrable release requirements`, requirements as `CG-ASS-001. Text...`,
//! continuation lines until a blank line or the next requirement/heading.

use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::path::Path;
use std::process::ExitCode;

const DEFAULT_REGISTER: &str = "traceability/implementation.json";
/// Number of requirements the SRS header claims.
const EXPECTED_TOTAL: usize = 360;

#[derive(Debug, PartialEq, Eq)]
struct Req {
    id: String,
    section: String,
    text: String,
}

/// `CG-ABC-012.` prefix -> (id, rest of line).
fn split_requirement(line: &str) -> Option<(&str, &str)> {
    let (head, rest) = line
        .split_once(". ")
        .or_else(|| line.strip_suffix('.').map(|h| (h, "")))?;
    let mut parts = head.split('-');
    let (cg, family, num) = (parts.next()?, parts.next()?, parts.next()?);
    let ok = cg == "CG"
        && !family.is_empty()
        && family
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        && num.len() == 3
        && num.bytes().all(|b| b.is_ascii_digit())
        && parts.next().is_none();
    ok.then_some((head, rest.trim()))
}

/// Section heading such as `6 1 Nondeferrable ...` or `12 Write ahead logging` -> "6.1" / "12".
fn heading(line: &str) -> Option<String> {
    let mut words = line.split_whitespace();
    let first = words.next()?;
    if !first.bytes().all(|b| b.is_ascii_digit()) || first.len() > 2 {
        return None;
    }
    let mut number = first.to_string();
    let mut rest = words.peekable();
    if let Some(second) = rest.peek() {
        if second.len() <= 2 && second.bytes().all(|b| b.is_ascii_digit()) {
            number = format!("{number}.{second}");
            rest.next();
        }
    }
    let next = rest.next()?;
    next.chars()
        .next()
        .is_some_and(char::is_uppercase)
        .then_some(number)
}

fn parse_srs(text: &str) -> Vec<Req> {
    let mut out: Vec<Req> = Vec::new();
    let mut section = String::new();
    let mut open = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            open = false;
            continue;
        }
        if let Some((id, rest)) = split_requirement(line) {
            out.push(Req {
                id: id.to_string(),
                section: section.clone(),
                text: rest.to_string(),
            });
            open = true;
        } else if let Some(h) = heading(line).filter(|_| !open || line.len() < 80) {
            section = h;
            open = false;
        } else if open {
            if let Some(last) = out.last_mut() {
                last.text.push(' ');
                last.text.push_str(line);
            }
        }
    }
    out
}

fn load_register(path: &Path) -> Result<Vec<Value>, String> {
    match std::fs::read_to_string(path) {
        Ok(s) => {
            let v: Value =
                serde_json::from_str(&s).map_err(|e| format!("{}: {e}", path.display()))?;
            Ok(v.get("requirements")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

fn merge(existing: Vec<Value>, reqs: &[Req]) -> (Vec<Value>, Vec<String>) {
    let mut by_id: BTreeMap<String, Map<String, Value>> = existing
        .into_iter()
        .filter_map(|v| {
            let m = v.as_object()?.clone();
            Some((m.get("id")?.as_str()?.to_string(), m))
        })
        .collect();
    let mut warnings = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for r in reqs {
        if !seen.insert(r.id.clone()) {
            warnings.push(format!(
                "duplicate requirement id {} in the SRS text (first one kept)",
                r.id
            ));
            continue;
        }
        let entry = by_id.entry(r.id.clone()).or_insert_with(|| {
            let mut m = Map::new();
            m.insert("id".into(), json!(r.id));
            m.insert("status".into(), json!("not_started"));
            m.insert("modules".into(), json!([]));
            m.insert("tests".into(), json!([]));
            m.insert("limitations".into(), json!(""));
            m
        });
        entry.insert("srs_section".into(), json!(r.section));
        entry.insert("text".into(), json!(r.text));
    }
    for id in by_id.keys().filter(|id| !seen.contains(*id)) {
        warnings.push(format!(
            "{id} is in the register but not in the SRS text (kept)"
        ));
    }
    (by_id.into_values().map(Value::Object).collect(), warnings)
}

fn write_register(path: &Path, reqs: Vec<Value>) -> Result<(), String> {
    let total = reqs.len();
    let doc = json!({
        "note": format!("{total} requirements registered; the SRS header claims {EXPECTED_TOTAL}."),
        "requirements": reqs,
    });
    let text = serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?;
    std::fs::write(path, text + "\n").map_err(|e| format!("{}: {e}", path.display()))
}

fn report(reqs: &[Value]) -> String {
    let mut by_status: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_family: BTreeMap<String, usize> = BTreeMap::new();
    for r in reqs {
        let status = r.get("status").and_then(Value::as_str).unwrap_or("unknown");
        *by_status.entry(status.to_string()).or_default() += 1;
        let id = r.get("id").and_then(Value::as_str).unwrap_or("");
        let family = id.split('-').nth(1).unwrap_or("?");
        *by_family.entry(family.to_string()).or_default() += 1;
    }
    let mut out = format!(
        "{} of {EXPECTED_TOTAL} requirements registered\n",
        reqs.len()
    );
    out.push_str("by status:\n");
    for (k, v) in &by_status {
        out.push_str(&format!("  {k}: {v}\n"));
    }
    out.push_str("by family:\n");
    for (k, v) in &by_family {
        out.push_str(&format!("  {k}: {v}\n"));
    }
    let missing = EXPECTED_TOTAL.saturating_sub(reqs.len());
    if missing > 0 {
        out.push_str(&format!(
            "{missing} requirements are not in the register yet\n"
        ));
    }
    out
}

fn run(args: &[String]) -> Result<String, String> {
    match args {
        [c, srs, rest @ ..] if c == "import-srs" => {
            let path = rest.first().map_or(DEFAULT_REGISTER, String::as_str);
            let text = std::fs::read_to_string(srs).map_err(|e| format!("{srs}: {e}"))?;
            let reqs = parse_srs(&text);
            if reqs.is_empty() {
                return Err("no `CG-XXX-NNN.` requirements found in the SRS text".into());
            }
            let (merged, warnings) = merge(load_register(Path::new(path))?, &reqs);
            let summary = report(&merged);
            write_register(Path::new(path), merged)?;
            let mut out = format!(
                "parsed {} requirements from {srs}, wrote {path}\n",
                reqs.len()
            );
            for w in warnings {
                out.push_str(&format!("warning: {w}\n"));
            }
            out.push_str(&summary);
            Ok(out)
        }
        [c, rest @ ..] if c == "report" => {
            let path = rest.first().map_or(DEFAULT_REGISTER, String::as_str);
            Ok(report(&load_register(Path::new(path))?))
        }
        _ => Err(
            "usage: cdb-xtask import-srs <srs.txt> [register.json] | report [register.json]".into(),
        ),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(out) => {
            print!("{out}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
6 Mandatory security safety and assurance baseline

Intro paragraph that is not a requirement.

6 1 Nondeferrable release requirements

CG-ASS-001. R1 shall include the mandatory security, safety engineering,
formal analysis and supply-chain evidence defined here.

CG-ASS-002. The assurance plan shall identify trusted components.

6 2 DoD aligned control implementation and assessment

CG-DOD-001. The baseline shall select and assess applicable controls.
CG-DOD-002. Each selected rule shall record authoritative source and version.
Table: ignored heading words
";

    #[test]
    fn parses_ids_sections_and_continuations() {
        let r = parse_srs(SAMPLE);
        let ids: Vec<_> = r.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(
            ids,
            ["CG-ASS-001", "CG-ASS-002", "CG-DOD-001", "CG-DOD-002"]
        );
        assert_eq!(r[0].section, "6.1");
        assert!(r[0].text.contains("supply-chain evidence defined here."));
        assert_eq!(r[2].section, "6.2");
        assert!(r[3].text.ends_with("version. Table: ignored heading words"));
    }

    #[test]
    fn id_syntax_is_strict() {
        for ok in ["CG-GOV-001. text", "CG-SAF-360."] {
            assert!(split_requirement(ok).is_some(), "{ok}");
        }
        for bad in [
            "CG-GOV-01. text",
            "cg-gov-001. text",
            "CG-GOV-001 text",
            "XCG-GOV-001. t",
            "CG--001. t",
            "CG-GOV-001-002. t",
        ] {
            assert!(split_requirement(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn merge_keeps_progress_and_flags_differences() {
        let existing = vec![
            json!({"id":"CG-ASS-001","status":"partial","modules":["x"],"tests":[],"limitations":"l"}),
            json!({"id":"CG-OLD-001","status":"not_started","modules":[],"tests":[],"limitations":""}),
        ];
        let reqs = parse_srs(SAMPLE);
        let (merged, warnings) = merge(existing, &reqs);
        assert_eq!(merged.len(), 5);
        let first = merged.iter().find(|v| v["id"] == "CG-ASS-001").unwrap();
        assert_eq!(first["status"], "partial");
        assert_eq!(first["modules"], json!(["x"]));
        assert!(first["text"]
            .as_str()
            .unwrap()
            .starts_with("R1 shall include"));
        assert!(warnings.iter().any(|w| w.contains("CG-OLD-001")));
        let mut dup = parse_srs(SAMPLE);
        dup.extend(parse_srs(SAMPLE));
        assert!(merge(Vec::new(), &dup)
            .1
            .iter()
            .any(|w| w.contains("duplicate")));
    }

    #[test]
    fn report_counts_by_status_and_family() {
        let (merged, _) = merge(Vec::new(), &parse_srs(SAMPLE));
        let text = report(&merged);
        assert!(text.contains("4 of 360"));
        assert!(text.contains("not_started: 4"));
        assert!(text.contains("DOD: 2"));
        assert!(text.contains("356 requirements are not in the register yet"));
    }
}
