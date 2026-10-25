//! Consistent online backup and verified offline restore.
//!
//! A backup directory holds `checkpoint.bin` (the latest committed value of every
//! key, same format as a store checkpoint) and `MANIFEST`, written last, which
//! records the commit sequence, entry count and SHA-256 of the checkpoint.
//! A directory without a valid `MANIFEST` is not a backup. Backups are **not
//! encrypted** and do not include `audit.log`; protect and copy them separately.
//! `backup` holds the store-wide write gate while it writes, so writers wait.

use crate::{checkpoint, Store};
use cdb_types::{CommitSeq, Error, Result};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;

const FORMAT: &str = "chronosdb-backup 1";
const MANIFEST: &str = "MANIFEST";
const DATA: &str = "checkpoint.bin";

/// What a backup contains.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupInfo {
    /// Commit sequence the backup reflects.
    pub seq: CommitSeq,
    /// Number of live keys.
    pub entries: u64,
    /// SHA-256 of `checkpoint.bin`, lower-case hex.
    pub sha256: String,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha256_file(path: &Path) -> Result<String> {
    Ok(hex(&Sha256::digest(std::fs::read(path)?)))
}

fn require_empty_dir(dir: &Path) -> Result<()> {
    match std::fs::read_dir(dir) {
        Ok(mut it) => {
            if it.next().is_some() {
                return Err(Error::Io(format!("{} is not empty", dir.display())));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

fn sync_file(path: &Path) -> Result<()> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)?
        .sync_all()?;
    Ok(())
}

impl Store {
    /// Write a consistent backup of the latest committed state into `dest`
    /// (which must not exist or be empty).
    pub fn backup(&self, dest: &Path) -> Result<BackupInfo> {
        require_empty_dir(dest)?;
        let guard = self.lock()?;
        std::fs::create_dir_all(dest)?;
        let live: Vec<_> = guard
            .data
            .iter()
            .filter_map(|(k, v)| {
                v.last()
                    .and_then(|(_, val)| val.as_deref())
                    .map(|val| (*k, val))
            })
            .collect();
        checkpoint::write(dest, guard.seq, &live)?;
        let info = BackupInfo {
            seq: CommitSeq(guard.seq),
            entries: live.len() as u64,
            sha256: sha256_file(&dest.join(DATA))?,
        };
        let text = format!(
            "{FORMAT}\nsequence={}\nentries={}\ncheckpoint_sha256={}\n",
            info.seq.0, info.entries, info.sha256
        );
        let tmp = dest.join("MANIFEST.tmp");
        let mut f = File::create(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, dest.join(MANIFEST))?;
        Ok(info)
    }
}

fn parse_manifest(text: &str) -> Result<BackupInfo> {
    let bad = || Error::Corruption("malformed backup manifest");
    let mut lines = text.lines();
    if lines.next() != Some(FORMAT) {
        return Err(Error::Corruption("unsupported backup format"));
    }
    let mut get = |key: &str| -> Result<String> {
        lines
            .next()
            .and_then(|l| l.strip_prefix(key))
            .and_then(|l| l.strip_prefix('='))
            .map(str::to_string)
            .ok_or_else(bad)
    };
    let seq = get("sequence")?.parse().map_err(|_| bad())?;
    let entries = get("entries")?.parse().map_err(|_| bad())?;
    let sha256 = get("checkpoint_sha256")?;
    Ok(BackupInfo {
        seq: CommitSeq(seq),
        entries,
        sha256,
    })
}

/// Check a backup directory end to end: manifest, checksum, and the checkpoint's own validation.
pub fn verify_backup(dir: &Path) -> Result<BackupInfo> {
    let manifest = std::fs::read_to_string(dir.join(MANIFEST))
        .map_err(|_| Error::Corruption("backup has no valid MANIFEST (incomplete backup?)"))?;
    let info = parse_manifest(&manifest)?;
    if sha256_file(&dir.join(DATA))? != info.sha256 {
        return Err(Error::Corruption(
            "backup data does not match its manifest checksum",
        ));
    }
    let (seq, entries) =
        checkpoint::read(dir)?.ok_or(Error::Corruption("backup has no data file"))?;
    if seq != info.seq.0 || entries.len() as u64 != info.entries {
        return Err(Error::Corruption("backup manifest disagrees with its data"));
    }
    Ok(info)
}

/// Restore the verified backup in `src` into the new, empty data directory `dest`.
/// Opens nothing and needs no running server; the result is a normal data directory.
pub fn restore_backup(src: &Path, dest: &Path) -> Result<BackupInfo> {
    let info = verify_backup(src)?;
    require_empty_dir(dest)?;
    std::fs::create_dir_all(dest)?;
    let tmp = dest.join("checkpoint.tmp");
    std::fs::copy(src.join(DATA), &tmp)?;
    sync_file(&tmp)?;
    std::fs::rename(&tmp, dest.join(DATA))?;
    let wal = File::create(dest.join("wal.log"))?;
    wal.sync_all()?;
    // Re-verify what was written before declaring success.
    let (seq, entries) =
        checkpoint::read(dest)?.ok_or(Error::Corruption("restore wrote no data"))?;
    if seq != info.seq.0 || entries.len() as u64 != info.entries {
        return Err(Error::Corruption("restored data differs from the backup"));
    }
    Ok(info)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use cdb_auth::Principal;
    use cdb_codec::Model;
    use cdb_types::TenantId;

    fn tmp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("cdb-backup-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn populated(name: &str) -> (Store, std::path::PathBuf) {
        let dir = tmp(name).join("data");
        let s = Store::open(&dir).unwrap();
        for t in 1..=2u64 {
            let p = Principal::new(TenantId(t));
            s.transact(&p, |tx| {
                tx.put(Model::KeyValue, 1, format!("t{t}-a").as_bytes())?;
                tx.put(Model::KeyValue, 2, b"gone")
            })
            .unwrap();
            s.transact(&p, |tx| tx.delete(Model::KeyValue, 2)).unwrap();
        }
        (s, dir)
    }

    #[test]
    fn backup_restore_round_trip_preserves_every_tenant() {
        let (s, dir) = populated("rt");
        let b = dir.parent().unwrap().join("bk");
        let info = s.backup(&b).unwrap();
        assert_eq!((info.seq, info.entries), (CommitSeq(4), 2));
        // Writes after the backup are not in it.
        s.transact(&Principal::new(TenantId(1)), |tx| {
            tx.put(Model::KeyValue, 9, b"later")
        })
        .unwrap();
        assert_eq!(verify_backup(&b).unwrap(), info);
        let restored = dir.parent().unwrap().join("restored");
        assert_eq!(restore_backup(&b, &restored).unwrap(), info);
        drop(s);
        let r = Store::open(&restored).unwrap();
        assert_eq!(r.committed().unwrap(), CommitSeq(4));
        for t in 1..=2u64 {
            let snap = r.snapshot(&Principal::new(TenantId(t))).unwrap();
            assert_eq!(
                snap.get(Model::KeyValue, 1).unwrap(),
                Some(format!("t{t}-a").into_bytes())
            );
            assert_eq!(snap.get(Model::KeyValue, 2).unwrap(), None);
        }
        assert_eq!(
            r.snapshot(&Principal::new(TenantId(1)))
                .unwrap()
                .get(Model::KeyValue, 9)
                .unwrap(),
            None
        );
        // The restored store is fully writable and continues the sequence.
        let (_, seq) = r
            .transact(&Principal::new(TenantId(1)), |tx| {
                tx.put(Model::KeyValue, 3, b"x")
            })
            .unwrap();
        assert_eq!(seq, CommitSeq(5));
    }

    #[test]
    fn tampering_truncation_and_incomplete_backups_are_rejected() {
        let (s, dir) = populated("bad");
        let root = dir.parent().unwrap().to_path_buf();
        let b = root.join("bk");
        s.backup(&b).unwrap();
        let data = std::fs::read(b.join(DATA)).unwrap();
        let mut flipped = data.clone();
        flipped[data.len() / 2] ^= 1;
        std::fs::write(b.join(DATA), &flipped).unwrap();
        assert!(matches!(verify_backup(&b), Err(Error::Corruption(_))));
        assert!(restore_backup(&b, &root.join("r1")).is_err());
        assert!(
            !root.join("r1").join("wal.log").exists(),
            "nothing is created for a bad backup"
        );
        std::fs::write(b.join(DATA), &data[..data.len() - 3]).unwrap();
        assert!(verify_backup(&b).is_err());
        std::fs::write(b.join(DATA), &data).unwrap();
        assert!(verify_backup(&b).is_ok());
        // Manifest missing (interrupted backup) or edited.
        let manifest = std::fs::read_to_string(b.join(MANIFEST)).unwrap();
        std::fs::write(
            b.join(MANIFEST),
            manifest.replace("sequence=4", "sequence=5"),
        )
        .unwrap();
        assert!(verify_backup(&b).is_err());
        std::fs::remove_file(b.join(MANIFEST)).unwrap();
        assert!(verify_backup(&b).is_err());
    }

    #[test]
    fn destinations_must_be_empty_and_backups_are_never_overwritten() {
        let (s, dir) = populated("dest");
        let root = dir.parent().unwrap().to_path_buf();
        let b = root.join("bk");
        s.backup(&b).unwrap();
        assert!(s.backup(&b).is_err(), "existing backup is not overwritten");
        assert!(
            restore_backup(&b, &dir).is_err(),
            "live data directory is not overwritten"
        );
        std::fs::create_dir_all(root.join("occupied")).unwrap();
        std::fs::write(root.join("occupied").join("x"), b"1").unwrap();
        assert!(restore_backup(&b, &root.join("occupied")).is_err());
    }

    #[test]
    fn backup_of_an_empty_store_restores() {
        let dir = tmp("empty").join("data");
        let s = Store::open(&dir).unwrap();
        let b = dir.parent().unwrap().join("bk");
        let info = s.backup(&b).unwrap();
        assert_eq!((info.seq, info.entries), (CommitSeq(0), 0));
        let r = dir.parent().unwrap().join("r");
        restore_backup(&b, &r).unwrap();
        drop(s);
        assert_eq!(Store::open(&r).unwrap().committed().unwrap(), CommitSeq(0));
    }
}
