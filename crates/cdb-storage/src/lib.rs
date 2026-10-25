//! Durable, tenant-scoped, serializable key-value store with snapshot reads.
//!
//! * Every read-write transaction runs under one store-wide write gate taken
//!   before its first read (conservative serializable baseline, see ADR-0003).
//! * A commit is one WAL record; it is acknowledged only after
//!   [`cdb_wal::FileWal::append`] made it durable, then published atomically.
//! * Keys are built from the [`Principal`]'s tenant; callers cannot name a tenant.
//! * Recovery replays the validated WAL and requires consecutive sequence numbers.
//!
//! * [`Store::checkpoint`] bounds WAL growth and recovery time.
//!
//! Known gaps: in-memory version history is never garbage-collected, no
//! idempotent outcome lookup, an I/O failure during commit leaves the outcome
//! unknown (the store then refuses writes until reopened), no encryption.

use cdb_auth::Principal;
use cdb_codec::{Key, Model, KEY_LEN};
use cdb_types::{CommitSeq, Error, Result};
use cdb_wal::{FileWal, MAX_PAYLOAD};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

mod checkpoint;

/// Maximum operations in one transaction.
pub const MAX_OPS: usize = 10_000;
/// Maximum value size in bytes.
pub const MAX_VALUE: usize = 1024 * 1024;

type RawKey = [u8; KEY_LEN];
/// Versions of one key, ascending by commit sequence; `None` is a tombstone.
type Versions = Vec<(u64, Option<Vec<u8>>)>;

struct Inner {
    dir: PathBuf,
    wal: FileWal,
    data: BTreeMap<RawKey, Versions>,
    seq: u64,
}

/// The store.
pub struct Store {
    inner: Mutex<Inner>,
}

fn visible(versions: &Versions, seq: u64) -> Option<&Vec<u8>> {
    versions
        .iter()
        .rev()
        .find(|(s, _)| *s <= seq)
        .and_then(|(_, v)| v.as_ref())
}

fn encode_record(seq: u64, writes: &BTreeMap<RawKey, Option<Vec<u8>>>) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    out.extend_from_slice(&seq.to_le_bytes());
    let n = u32::try_from(writes.len()).map_err(|_| Error::Limit("too many operations"))?;
    out.extend_from_slice(&n.to_le_bytes());
    for (k, v) in writes {
        out.extend_from_slice(k);
        match v {
            None => out.push(0),
            Some(bytes) => {
                out.push(1);
                let len =
                    u32::try_from(bytes.len()).map_err(|_| Error::Limit("value too large"))?;
                out.extend_from_slice(&len.to_le_bytes());
                out.extend_from_slice(bytes);
            }
        }
        if out.len() > MAX_PAYLOAD {
            return Err(Error::Limit("transaction exceeds maximum log record size"));
        }
    }
    Ok(out)
}

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (head, tail) = self
            .0
            .split_at_checked(n)
            .ok_or(Error::Corruption("truncated commit record"))?;
        self.0 = tail;
        Ok(head)
    }
    fn u32(&mut self) -> Result<u32> {
        <[u8; 4]>::try_from(self.take(4)?)
            .map(u32::from_le_bytes)
            .map_err(|_| Error::Corruption("bad commit record"))
    }
    fn u64(&mut self) -> Result<u64> {
        <[u8; 8]>::try_from(self.take(8)?)
            .map(u64::from_le_bytes)
            .map_err(|_| Error::Corruption("bad commit record"))
    }
}

#[allow(clippy::type_complexity)]
fn decode_record(payload: &[u8]) -> Result<(u64, Vec<(RawKey, Option<Vec<u8>>)>)> {
    let mut c = Cursor(payload);
    let seq = c.u64()?;
    let n = c.u32()? as usize;
    if n > MAX_OPS {
        return Err(Error::Corruption("commit record exceeds operation limit"));
    }
    let mut ops = Vec::with_capacity(n);
    for _ in 0..n {
        let key: RawKey = c
            .take(KEY_LEN)?
            .try_into()
            .map_err(|_| Error::Corruption("bad key"))?;
        Key::decode(&key).map_err(|_| Error::Corruption("undecodable key in log"))?;
        let value = match c.take(1)? {
            [0] => None,
            [1] => {
                let len = c.u32()? as usize;
                if len > MAX_VALUE {
                    return Err(Error::Corruption("value exceeds limit"));
                }
                Some(c.take(len)?.to_vec())
            }
            _ => return Err(Error::Corruption("unknown operation tag")),
        };
        ops.push((key, value));
    }
    if !c.0.is_empty() {
        return Err(Error::Corruption("trailing bytes in commit record"));
    }
    Ok((seq, ops))
}

impl Store {
    /// Open (creating if needed) the store in `dir`, replaying its WAL.
    pub fn open(dir: &Path) -> Result<Store> {
        std::fs::create_dir_all(dir)?;
        checkpoint::remove_stale_tmp(dir)?;
        let mut data: BTreeMap<RawKey, Versions> = BTreeMap::new();
        let mut seq = 0u64;
        if let Some((ckpt_seq, entries)) = checkpoint::read(dir)? {
            for (k, v) in entries {
                data.entry(k).or_default().push((ckpt_seq, Some(v)));
            }
            seq = ckpt_seq;
        }
        let ckpt_seq = seq;
        let (wal, records) = FileWal::open(&dir.join("wal.log"))?;
        for rec in &records {
            let (rseq, ops) = decode_record(rec)?;
            // Already contained in the checkpoint (crash before WAL reset).
            if rseq <= ckpt_seq {
                continue;
            }
            if rseq
                != seq
                    .checked_add(1)
                    .ok_or(Error::Corruption("sequence overflow"))?
            {
                return Err(Error::Corruption("non-consecutive commit sequence"));
            }
            for (k, v) in ops {
                data.entry(k).or_default().push((rseq, v));
            }
            seq = rseq;
        }
        Ok(Store {
            inner: Mutex::new(Inner {
                dir: dir.to_path_buf(),
                wal,
                data,
                seq,
            }),
        })
    }

    /// Write a checkpoint of the latest committed state, then reset the WAL.
    ///
    /// Crash-safe at every step: before the rename the old checkpoint + WAL are
    /// intact; after it, WAL records at or below the checkpoint sequence are
    /// skipped on replay, so a crash before the reset is harmless. Blocks writers.
    pub fn checkpoint(&self) -> Result<CommitSeq> {
        let mut guard = self.lock()?;
        let live: Vec<(RawKey, &[u8])> = guard
            .data
            .iter()
            .filter_map(|(k, v)| {
                v.last()
                    .and_then(|(_, val)| val.as_deref())
                    .map(|val| (*k, val))
            })
            .collect();
        checkpoint::write(&guard.dir, guard.seq, &live)?;
        guard.wal.reset()?;
        Ok(CommitSeq(guard.seq))
    }

    fn lock(&self) -> Result<MutexGuard<'_, Inner>> {
        self.inner
            .lock()
            .map_err(|_| Error::Corruption("store state poisoned by panic"))
    }

    /// Latest committed sequence.
    pub fn committed(&self) -> Result<CommitSeq> {
        Ok(CommitSeq(self.lock()?.seq))
    }

    /// Open a read-only snapshot of the latest committed state for `p`'s tenant.
    pub fn snapshot(&self, p: &Principal) -> Result<Snapshot<'_>> {
        let seq = self.lock()?.seq;
        Ok(Snapshot {
            store: self,
            principal: *p,
            seq,
        })
    }

    /// Run a read-write transaction. The closure sees its own writes; if it
    /// returns `Err` nothing is written. On `Ok`, the writes are made durable as
    /// one atomic record before this returns the closure result and commit sequence.
    pub fn transact<R>(
        &self,
        p: &Principal,
        f: impl FnOnce(&mut Tx<'_>) -> Result<R>,
    ) -> Result<(R, CommitSeq)> {
        let mut guard = self.lock()?;
        let mut tx = Tx {
            data: &guard.data,
            seq: guard.seq,
            principal: *p,
            writes: BTreeMap::new(),
        };
        let result = f(&mut tx)?;
        let writes = tx.writes;
        if writes.is_empty() {
            return Ok((result, CommitSeq(guard.seq)));
        }
        let next = guard
            .seq
            .checked_add(1)
            .ok_or(Error::Limit("commit sequence exhausted"))?;
        let record = encode_record(next, &writes)?;
        guard.wal.append(&record)?;
        for (k, v) in writes {
            guard.data.entry(k).or_default().push((next, v));
        }
        guard.seq = next;
        Ok((result, CommitSeq(next)))
    }
}

/// Maximum rows a single scan may materialize.
pub const MAX_SCAN: usize = 100_000;

/// Visible entries of one tenant/model with `lo <= id <= hi`, ascending by id.
fn scan_range(
    data: &BTreeMap<RawKey, Versions>,
    seq: u64,
    p: &Principal,
    model: Model,
    lo: u64,
    hi: u64,
) -> Result<BTreeMap<u64, Vec<u8>>> {
    let mut out = BTreeMap::new();
    if lo > hi {
        return Ok(out);
    }
    let range = make_key(p, model, lo)..=make_key(p, model, hi);
    for (raw, versions) in data.range(range) {
        if let Some(v) = visible(versions, seq) {
            if out.len() >= MAX_SCAN {
                return Err(Error::Limit("scan exceeds maximum row count"));
            }
            let id = Key::decode(raw)
                .map_err(|_| Error::Corruption("undecodable key in store"))?
                .id;
            out.insert(id, v.clone());
        }
    }
    Ok(out)
}

impl Snapshot<'_> {
    /// Scan ids in `lo..=hi` as of the snapshot, ascending. Fails with
    /// [`Error::Limit`] rather than returning a truncated result.
    pub fn scan(&self, model: Model, lo: u64, hi: u64) -> Result<Vec<(u64, Vec<u8>)>> {
        let guard = self.store.lock()?;
        Ok(
            scan_range(&guard.data, self.seq, &self.principal, model, lo, hi)?
                .into_iter()
                .collect(),
        )
    }
}

impl Tx<'_> {
    /// Scan ids in `lo..=hi`, including this transaction's own writes.
    pub fn scan(&self, model: Model, lo: u64, hi: u64) -> Result<Vec<(u64, Vec<u8>)>> {
        let mut rows = scan_range(self.data, self.seq, &self.principal, model, lo, hi)?;
        for (raw, v) in &self.writes {
            let k = Key::decode(raw).map_err(|_| Error::Corruption("undecodable staged key"))?;
            if k.tenant != self.principal.tenant() || k.model != model || k.id < lo || k.id > hi {
                continue;
            }
            match v {
                Some(bytes) => {
                    rows.insert(k.id, bytes.clone());
                }
                None => {
                    rows.remove(&k.id);
                }
            }
        }
        if rows.len() > MAX_SCAN {
            return Err(Error::Limit("scan exceeds maximum row count"));
        }
        Ok(rows.into_iter().collect())
    }
}

fn make_key(p: &Principal, model: Model, id: u64) -> RawKey {
    Key {
        tenant: p.tenant(),
        model,
        id,
    }
    .encode()
}

/// Consistent read-only view at one commit sequence.
pub struct Snapshot<'a> {
    store: &'a Store,
    principal: Principal,
    seq: u64,
}

impl Snapshot<'_> {
    /// The commit sequence this snapshot reads at.
    pub fn seq(&self) -> CommitSeq {
        CommitSeq(self.seq)
    }

    /// Read a value as of the snapshot.
    pub fn get(&self, model: Model, id: u64) -> Result<Option<Vec<u8>>> {
        let key = make_key(&self.principal, model, id);
        let guard = self.store.lock()?;
        Ok(guard
            .data
            .get(&key)
            .and_then(|v| visible(v, self.seq))
            .cloned())
    }
}

/// A read-write transaction handle (valid only inside [`Store::transact`]).
pub struct Tx<'a> {
    data: &'a BTreeMap<RawKey, Versions>,
    seq: u64,
    principal: Principal,
    writes: BTreeMap<RawKey, Option<Vec<u8>>>,
}

impl Tx<'_> {
    /// Read, observing this transaction's own writes.
    pub fn get(&self, model: Model, id: u64) -> Option<Vec<u8>> {
        let key = make_key(&self.principal, model, id);
        match self.writes.get(&key) {
            Some(v) => v.clone(),
            None => self
                .data
                .get(&key)
                .and_then(|v| visible(v, self.seq))
                .cloned(),
        }
    }

    fn stage(&mut self, model: Model, id: u64, value: Option<Vec<u8>>) -> Result<()> {
        let key = make_key(&self.principal, model, id);
        if !self.writes.contains_key(&key) && self.writes.len() >= MAX_OPS {
            return Err(Error::Limit("too many operations in transaction"));
        }
        self.writes.insert(key, value);
        Ok(())
    }

    /// Stage a write.
    pub fn put(&mut self, model: Model, id: u64, value: &[u8]) -> Result<()> {
        if value.len() > MAX_VALUE {
            return Err(Error::Limit("value too large"));
        }
        self.stage(model, id, Some(value.to_vec()))
    }

    /// Stage a delete.
    pub fn delete(&mut self, model: Model, id: u64) -> Result<()> {
        self.stage(model, id, None)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use cdb_types::TenantId;

    fn dir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("cdb-store-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn alice() -> Principal {
        Principal::new(TenantId(1))
    }
    fn bob() -> Principal {
        Principal::new(TenantId(2))
    }

    #[test]
    fn committed_data_survives_reopen() {
        let d = dir("reopen");
        {
            let s = Store::open(&d).unwrap();
            let ((), seq) = s
                .transact(&alice(), |tx| {
                    tx.put(Model::KeyValue, 1, b"a")?;
                    tx.put(Model::Document, 2, b"b")
                })
                .unwrap();
            assert_eq!(seq, CommitSeq(1));
            s.transact(&alice(), |tx| tx.delete(Model::KeyValue, 1))
                .unwrap();
        }
        let s = Store::open(&d).unwrap();
        assert_eq!(s.committed().unwrap(), CommitSeq(2));
        let snap = s.snapshot(&alice()).unwrap();
        assert_eq!(snap.get(Model::KeyValue, 1).unwrap(), None);
        assert_eq!(snap.get(Model::Document, 2).unwrap(), Some(b"b".to_vec()));
    }

    #[test]
    fn failed_transaction_writes_nothing() {
        let d = dir("abort");
        let s = Store::open(&d).unwrap();
        let r: Result<((), CommitSeq)> = s.transact(&alice(), |tx| {
            tx.put(Model::KeyValue, 1, b"x")?;
            Err(Error::Unsupported("abort"))
        });
        assert!(r.is_err());
        assert_eq!(s.committed().unwrap(), CommitSeq(0));
        assert_eq!(
            s.snapshot(&alice())
                .unwrap()
                .get(Model::KeyValue, 1)
                .unwrap(),
            None
        );
        drop(s);
        assert_eq!(Store::open(&d).unwrap().committed().unwrap(), CommitSeq(0));
    }

    #[test]
    fn snapshot_is_stable_across_later_commits() {
        let d = dir("snap");
        let s = Store::open(&d).unwrap();
        s.transact(&alice(), |tx| tx.put(Model::KeyValue, 1, b"v1"))
            .unwrap();
        let snap = s.snapshot(&alice()).unwrap();
        s.transact(&alice(), |tx| tx.put(Model::KeyValue, 1, b"v2"))
            .unwrap();
        assert_eq!(snap.get(Model::KeyValue, 1).unwrap(), Some(b"v1".to_vec()));
        let now = s.snapshot(&alice()).unwrap();
        assert_eq!(now.get(Model::KeyValue, 1).unwrap(), Some(b"v2".to_vec()));
    }

    #[test]
    fn tenants_are_isolated() {
        let d = dir("tenants");
        let s = Store::open(&d).unwrap();
        s.transact(&alice(), |tx| tx.put(Model::KeyValue, 7, b"secret"))
            .unwrap();
        let (seen, _) = s
            .transact(&bob(), |tx| Ok(tx.get(Model::KeyValue, 7)))
            .unwrap();
        assert_eq!(seen, None);
        assert_eq!(
            s.snapshot(&bob()).unwrap().get(Model::KeyValue, 7).unwrap(),
            None
        );
    }

    #[test]
    fn transaction_reads_own_writes_and_limits_apply() {
        let d = dir("limits");
        let s = Store::open(&d).unwrap();
        s.transact(&alice(), |tx| {
            tx.put(Model::KeyValue, 1, b"x")?;
            assert_eq!(tx.get(Model::KeyValue, 1), Some(b"x".to_vec()));
            tx.delete(Model::KeyValue, 1)?;
            assert_eq!(tx.get(Model::KeyValue, 1), None);
            Ok(())
        })
        .unwrap();
        let big = vec![0u8; MAX_VALUE + 1];
        let r = s.transact(&alice(), |tx| tx.put(Model::KeyValue, 1, &big));
        assert_eq!(r.unwrap_err(), Error::Limit("value too large"));
    }

    #[test]
    fn concurrent_increments_do_not_lose_updates() {
        let d = dir("conc");
        let s = std::sync::Arc::new(Store::open(&d).unwrap());
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let s = s.clone();
                std::thread::spawn(move || {
                    for _ in 0..25 {
                        s.transact(&alice(), |tx| {
                            let cur = tx
                                .get(Model::KeyValue, 1)
                                .and_then(|v| <[u8; 8]>::try_from(v).ok())
                                .map_or(0, u64::from_le_bytes);
                            tx.put(Model::KeyValue, 1, &(cur + 1).to_le_bytes())
                        })
                        .unwrap();
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        let v = s
            .snapshot(&alice())
            .unwrap()
            .get(Model::KeyValue, 1)
            .unwrap()
            .unwrap();
        assert_eq!(u64::from_le_bytes(v.try_into().unwrap()), 100);
    }

    #[test]
    fn open_rejects_sequence_gap() {
        let d = dir("gap");
        std::fs::create_dir_all(&d).unwrap();
        let mut w = Vec::new();
        let mut m = BTreeMap::new();
        m.insert(make_key(&alice(), Model::KeyValue, 1), Some(b"x".to_vec()));
        cdb_wal::append(&mut w, &encode_record(2, &m).unwrap()).unwrap();
        std::fs::write(d.join("wal.log"), w).unwrap();
        assert!(matches!(Store::open(&d), Err(Error::Corruption(_))));
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod checkpoint_tests {
    use super::*;
    use cdb_types::TenantId;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("cdb-ckpt-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn p() -> Principal {
        Principal::new(TenantId(1))
    }

    fn put(s: &Store, id: u64, v: &[u8]) {
        s.transact(&p(), |tx| tx.put(Model::KeyValue, id, v))
            .unwrap();
    }

    fn get(s: &Store, id: u64) -> Option<Vec<u8>> {
        s.snapshot(&p()).unwrap().get(Model::KeyValue, id).unwrap()
    }

    #[test]
    fn checkpoint_then_more_commits_recover() {
        let d = dir("basic");
        {
            let s = Store::open(&d).unwrap();
            put(&s, 1, b"a");
            put(&s, 2, b"b");
            s.transact(&p(), |tx| tx.delete(Model::KeyValue, 1))
                .unwrap();
            assert_eq!(s.checkpoint().unwrap(), CommitSeq(3));
            put(&s, 3, b"c");
        }
        let s = Store::open(&d).unwrap();
        assert_eq!(s.committed().unwrap(), CommitSeq(4));
        assert_eq!(get(&s, 1), None);
        assert_eq!(get(&s, 2), Some(b"b".to_vec()));
        assert_eq!(get(&s, 3), Some(b"c".to_vec()));
        assert!(std::fs::metadata(d.join("wal.log")).unwrap().len() > 0);
    }

    #[test]
    fn crash_after_checkpoint_before_wal_reset_is_harmless() {
        let d = dir("pre-reset");
        let saved_wal;
        {
            let s = Store::open(&d).unwrap();
            put(&s, 1, b"a");
            put(&s, 1, b"b");
            put(&s, 2, b"c");
            saved_wal = std::fs::read(d.join("wal.log")).unwrap();
            s.checkpoint().unwrap();
        }
        // Simulate the crash: checkpoint installed, WAL still holds old records.
        std::fs::write(d.join("wal.log"), &saved_wal).unwrap();
        let s = Store::open(&d).unwrap();
        assert_eq!(s.committed().unwrap(), CommitSeq(3));
        assert_eq!(get(&s, 1), Some(b"b".to_vec()));
        put(&s, 3, b"d");
        drop(s);
        let s = Store::open(&d).unwrap();
        assert_eq!(s.committed().unwrap(), CommitSeq(4));
        assert_eq!(get(&s, 3), Some(b"d".to_vec()));
    }

    #[test]
    fn crash_before_rename_leaves_old_state_and_tmp_is_cleaned() {
        let d = dir("pre-rename");
        {
            let s = Store::open(&d).unwrap();
            put(&s, 1, b"a");
        }
        std::fs::write(d.join("checkpoint.tmp"), b"half written garbage").unwrap();
        let s = Store::open(&d).unwrap();
        assert_eq!(get(&s, 1), Some(b"a".to_vec()));
        assert!(!d.join("checkpoint.tmp").exists());
    }

    #[test]
    fn corrupt_checkpoint_is_refused_not_skipped() {
        let d = dir("corrupt");
        {
            let s = Store::open(&d).unwrap();
            put(&s, 1, b"a");
            s.checkpoint().unwrap();
        }
        let path = d.join("checkpoint.bin");
        let mut bytes = std::fs::read(&path).unwrap();
        let mid = bytes.len() / 2;
        bytes[mid] ^= 0xFF;
        std::fs::write(&path, &bytes).unwrap();
        assert!(matches!(Store::open(&d), Err(Error::Corruption(_))));
        // Truncated checkpoint is refused too.
        std::fs::write(&path, &bytes[..bytes.len() - 5]).unwrap();
        assert!(matches!(Store::open(&d), Err(Error::Corruption(_))));
    }

    #[test]
    fn repeated_checkpoints_keep_wal_small() {
        let d = dir("repeat");
        let s = Store::open(&d).unwrap();
        for i in 0..50u64 {
            put(&s, 1, &i.to_le_bytes());
            s.checkpoint().unwrap();
        }
        assert_eq!(std::fs::metadata(d.join("wal.log")).unwrap().len(), 0);
        drop(s);
        let s = Store::open(&d).unwrap();
        assert_eq!(s.committed().unwrap(), CommitSeq(50));
        assert_eq!(get(&s, 1), Some(49u64.to_le_bytes().to_vec()));
    }
}
