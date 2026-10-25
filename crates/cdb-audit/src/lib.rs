//! Tamper-evident, append-only audit log (CG-DOD-006 direction).
//!
//! Each record is one text line:
//! `seq TAB unix_ms TAB actor TAB action TAB outcome TAB detail TAB prev_hash TAB hash`
//! where `hash = SHA-256(prev_hash 0x1F seq 0x1F unix_ms 0x1F actor 0x1F action 0x1F outcome 0x1F detail)`.
//! Editing, deleting or reordering any record breaks the chain and is found by
//! [`verify`]. Truncating the *end* of the log cannot be detected from the file
//! alone: record the head hash and count somewhere the log writer cannot reach
//! (an independently protected sink) and pass them to [`verify_against`].
//!
//! Every append is synced before it returns. Callers must treat an `Err` from
//! [`AuditLog::record`] as a failure of the audited operation (fail closed).
//! Field values are sanitized (control characters become spaces, length capped)
//! and callers must not pass secrets, SQL text or row data as `detail`.

use cdb_types::{Error, Result};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const MAX_FIELD: usize = 200;
const SEP: char = '\u{1f}';

/// One decoded audit record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// Position in the chain, starting at 1.
    pub seq: u64,
    /// Milliseconds since the Unix epoch when the record was written.
    pub unix_ms: u64,
    /// Who acted (user name or `system`).
    pub actor: String,
    /// What happened (`login`, `user.create`, ...).
    pub action: String,
    /// `ok`, `denied` or `error`.
    pub outcome: String,
    /// Short non-sensitive detail.
    pub detail: String,
    /// Hash of the previous record (genesis for the first).
    pub prev_hash: String,
    /// Hash of this record.
    pub hash: String,
}

fn clean(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_FIELD)
        .collect()
}

fn compute_hash(
    prev: &str,
    seq: u64,
    ms: u64,
    actor: &str,
    action: &str,
    outcome: &str,
    detail: &str,
) -> String {
    let mut h = Sha256::new();
    for part in [
        prev,
        &seq.to_string(),
        &ms.to_string(),
        actor,
        action,
        outcome,
        detail,
    ] {
        h.update(part.as_bytes());
        h.update([SEP as u8]);
    }
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn parse_line(line: &str) -> Option<Record> {
    let f: Vec<&str> = line.split('\t').collect();
    let [seq, ms, actor, action, outcome, detail, prev, hash] = f[..] else {
        return None;
    };
    Some(Record {
        seq: seq.parse().ok()?,
        unix_ms: ms.parse().ok()?,
        actor: actor.into(),
        action: action.into(),
        outcome: outcome.into(),
        detail: detail.into(),
        prev_hash: prev.into(),
        hash: hash.into(),
    })
}

fn format_line(r: &Record) -> String {
    format!(
        "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
        r.seq, r.unix_ms, r.actor, r.action, r.outcome, r.detail, r.prev_hash, r.hash
    )
}

/// State of a verified chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    /// Number of records.
    pub count: u64,
    /// Hash of the last record (genesis when empty).
    pub hash: String,
}

fn verify_text(text: &str) -> Result<(Vec<Record>, Head)> {
    let bad = |m: &'static str| Error::Corruption(m);
    let mut records = Vec::new();
    let mut prev = GENESIS.to_string();
    for (i, line) in text.lines().enumerate() {
        let r = parse_line(line).ok_or(bad("malformed audit record"))?;
        if r.seq != i as u64 + 1 {
            return Err(bad("audit sequence gap or reorder"));
        }
        if r.prev_hash != prev {
            return Err(bad("audit chain broken"));
        }
        if compute_hash(
            &r.prev_hash,
            r.seq,
            r.unix_ms,
            &r.actor,
            &r.action,
            &r.outcome,
            &r.detail,
        ) != r.hash
        {
            return Err(bad("audit record altered"));
        }
        prev = r.hash.clone();
        records.push(r);
    }
    let head = Head {
        count: records.len() as u64,
        hash: prev,
    };
    Ok((records, head))
}

/// Verify the chain in the file at `path`; returns the head.
pub fn verify(path: &Path) -> Result<Head> {
    let text = std::fs::read_to_string(path)?;
    verify_text(&text).map(|(_, h)| h)
}

/// Verify the chain and compare it with an externally stored head, which detects tail truncation.
pub fn verify_against(path: &Path, expected: &Head) -> Result<Head> {
    let head = verify(path)?;
    if head.count < expected.count {
        return Err(Error::Corruption(
            "audit log is shorter than the recorded head (truncated)",
        ));
    }
    if head.count == expected.count && head.hash != expected.hash {
        return Err(Error::Corruption(
            "audit head hash differs from the recorded head",
        ));
    }
    if head.count > expected.count {
        let (records, _) = verify_text(&std::fs::read_to_string(path)?)?;
        let at = records.get(expected.count.saturating_sub(1) as usize);
        if expected.count > 0 && at.map(|r| r.hash.as_str()) != Some(expected.hash.as_str()) {
            return Err(Error::Corruption(
                "audit history diverges from the recorded head",
            ));
        }
    }
    Ok(head)
}

/// Read all records of a verified log.
pub fn read_all(path: &Path) -> Result<Vec<Record>> {
    verify_text(&std::fs::read_to_string(path)?).map(|(r, _)| r)
}

struct State {
    file: File,
    count: u64,
    last_hash: String,
    poisoned: bool,
}

/// Append-only audit log writer, safe to share between threads.
pub struct AuditLog {
    state: Mutex<State>,
}

impl AuditLog {
    /// Open or create the log. A damaged chain refuses to open (fail closed); an
    /// unterminated final line from an interrupted append is discarded.
    pub fn open(path: &Path) -> Result<AuditLog> {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        let mut text = String::new();
        file.read_to_string(&mut text)
            .map_err(|_| Error::Corruption("audit log is not valid UTF-8"))?;
        let complete_len = text.rfind('\n').map_or(0, |i| i + 1);
        let torn = complete_len < text.len();
        let (_, head) = verify_text(text.get(..complete_len).unwrap_or_default())?;
        if torn {
            file.set_len(complete_len as u64)?;
            file.sync_all()?;
        }
        file.seek(SeekFrom::Start(complete_len as u64))?;
        Ok(AuditLog {
            state: Mutex::new(State {
                file,
                count: head.count,
                last_hash: head.hash,
                poisoned: false,
            }),
        })
    }

    /// Append a record durably. On error the audited operation must not proceed.
    pub fn record(&self, actor: &str, action: &str, outcome: &str, detail: &str) -> Result<Record> {
        let mut st = self
            .state
            .lock()
            .map_err(|_| Error::Corruption("audit state poisoned"))?;
        if st.poisoned {
            return Err(Error::Io("audit log poisoned by an earlier failure".into()));
        }
        let ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64);
        let (actor, action, outcome, detail) =
            (clean(actor), clean(action), clean(outcome), clean(detail));
        let seq = st.count + 1;
        let hash = compute_hash(&st.last_hash, seq, ms, &actor, &action, &outcome, &detail);
        let rec = Record {
            seq,
            unix_ms: ms,
            actor,
            action,
            outcome,
            detail,
            prev_hash: st.last_hash.clone(),
            hash,
        };
        let line = format_line(&rec);
        let res = st
            .file
            .write_all(line.as_bytes())
            .and_then(|()| st.file.sync_data());
        if let Err(e) = res {
            st.poisoned = true;
            return Err(e.into());
        }
        st.count = seq;
        st.last_hash = rec.hash.clone();
        Ok(rec)
    }

    /// Current head (count and last hash).
    pub fn head(&self) -> Result<Head> {
        let st = self
            .state
            .lock()
            .map_err(|_| Error::Corruption("audit state poisoned"))?;
        Ok(Head {
            count: st.count,
            hash: st.last_hash.clone(),
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn path(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("cdb-audit-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d.join("audit.log")
    }

    fn fill(p: &Path, n: usize) -> AuditLog {
        let log = AuditLog::open(p).unwrap();
        for i in 0..n {
            log.record("root", "user.create", "ok", &format!("user{i}"))
                .unwrap();
        }
        log
    }

    #[test]
    fn chain_verifies_and_continues_after_reopen() {
        let p = path("chain");
        let head = fill(&p, 3).head().unwrap();
        assert_eq!(verify(&p).unwrap(), head);
        let log = AuditLog::open(&p).unwrap();
        let r = log
            .record("ann", "login", "denied", "bad password")
            .unwrap();
        assert_eq!(r.seq, 4);
        assert_eq!(r.prev_hash, head.hash);
        assert_eq!(verify(&p).unwrap().count, 4);
        assert_eq!(read_all(&p).unwrap()[3].outcome, "denied");
    }

    #[test]
    fn edits_deletions_and_reordering_are_detected() {
        let p = path("tamper");
        fill(&p, 4);
        let original = std::fs::read_to_string(&p).unwrap();
        let lines: Vec<&str> = original.lines().collect();
        let variants = [
            original.replacen("user1", "userX", 1),
            [lines[0], lines[2], lines[3]].join("\n") + "\n",
            [lines[0], lines[2], lines[1], lines[3]].join("\n") + "\n",
            original.replacen("\tok\t", "\tdenied\t", 1),
        ];
        for v in variants {
            std::fs::write(&p, &v).unwrap();
            assert!(matches!(verify(&p), Err(Error::Corruption(_))), "{v}");
            assert!(
                AuditLog::open(&p).is_err(),
                "a damaged chain must not be extended"
            );
        }
    }

    #[test]
    fn tail_truncation_needs_the_external_head() {
        let p = path("trunc");
        let head = fill(&p, 5).head().unwrap();
        let text = std::fs::read_to_string(&p).unwrap();
        let cut: String = text.lines().take(3).map(|l| format!("{l}\n")).collect();
        std::fs::write(&p, cut).unwrap();
        assert!(
            verify(&p).is_ok(),
            "a shortened chain is internally consistent"
        );
        assert!(
            verify_against(&p, &head).is_err(),
            "but the external head exposes it"
        );
        // Growth past the recorded head is fine; a rewritten history is not.
        std::fs::write(&p, &text).unwrap();
        let log = AuditLog::open(&p).unwrap();
        log.record("root", "x", "ok", "").unwrap();
        assert!(verify_against(&p, &head).is_ok());
    }

    #[test]
    fn torn_final_line_is_dropped_and_sanitizing_keeps_one_line_per_record() {
        let p = path("torn");
        fill(&p, 2);
        let mut f = OpenOptions::new().append(true).open(&p).unwrap();
        f.write_all(b"3\t12345\troot\tpartial").unwrap();
        drop(f);
        let log = AuditLog::open(&p).unwrap();
        log.record("a\tb\nc", "act\rion", "ok", &"x".repeat(1000))
            .unwrap();
        let recs = read_all(&p).unwrap();
        assert_eq!(recs.len(), 3);
        assert_eq!(recs[2].actor, "a b c");
        assert_eq!(recs[2].detail.len(), MAX_FIELD);
    }

    #[test]
    fn concurrent_writers_keep_a_single_valid_chain() {
        let p = path("conc");
        let log = std::sync::Arc::new(AuditLog::open(&p).unwrap());
        let hs: Vec<_> = (0..4)
            .map(|t| {
                let log = log.clone();
                std::thread::spawn(move || {
                    for i in 0..25 {
                        log.record("t", "evt", "ok", &format!("{t}-{i}")).unwrap();
                    }
                })
            })
            .collect();
        for h in hs {
            h.join().unwrap();
        }
        assert_eq!(verify(&p).unwrap().count, 100);
    }
}
