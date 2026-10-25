//! Write-ahead log: frames `len (u32 LE) | crc32 (u32 LE) | payload`.
//!
//! Recovery rules ([`FileWal::open`]):
//! * a bad frame with **no** valid frame after it is a torn tail from an
//!   interrupted append; it is truncated;
//! * a bad frame **followed by** a valid frame is corruption of previously
//!   written data; open fails with [`Error::Corruption`] and nothing is changed
//!   (a checksum detects damage, it cannot repair it).
//!
//! Empty payloads are rejected so that zero-filled space is never a valid frame.
//!
//! Durability contract: [`FileWal::append`] returns `Ok` only after
//! `File::sync_data` succeeded for the written frame. After any write or sync
//! failure the log is poisoned and refuses further appends, because the kernel
//! may have dropped dirty pages and a retry could falsely succeed.
//! Not yet covered: directory sync on creation, power-loss testing, segment
//! rotation, authentication/encryption of frames.

use cdb_types::{Error, Result};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

const HEADER: usize = 8;
/// Maximum payload size accepted, bounding memory use on recovery.
pub const MAX_PAYLOAD: usize = 16 * 1024 * 1024;

/// CRC-32 (IEEE, reflected, polynomial 0xEDB88320), bitwise implementation.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (!(crc & 1)).wrapping_add(1);
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Append one framed record to `out`.
pub fn append(out: &mut Vec<u8>, payload: &[u8]) -> Result<()> {
    if payload.is_empty() {
        return Err(Error::Unsupported("empty WAL payload"));
    }
    if payload.len() > MAX_PAYLOAD {
        return Err(Error::Limit("WAL payload exceeds maximum size"));
    }
    let len = u32::try_from(payload.len()).map_err(|_| Error::Limit("WAL payload too large"))?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&crc32(payload).to_le_bytes());
    out.extend_from_slice(payload);
    Ok(())
}

fn read_u32(bytes: &[u8]) -> Option<u32> {
    <[u8; 4]>::try_from(bytes).ok().map(u32::from_le_bytes)
}

/// Parse one frame at the start of `rest`; returns (payload, total frame size).
fn parse_frame(rest: &[u8]) -> Option<(&[u8], usize)> {
    let len = rest.get(0..4).and_then(read_u32)? as usize;
    let crc = rest.get(4..8).and_then(read_u32)?;
    if len == 0 || len > MAX_PAYLOAD {
        return None;
    }
    let payload = rest.get(HEADER..HEADER.checked_add(len)?)?;
    (crc32(payload) == crc).then_some((payload, HEADER + len))
}

/// Result of scanning a log image.
#[derive(Debug, PartialEq, Eq)]
pub struct Scan<'a> {
    /// Intact payloads, in order.
    pub records: Vec<&'a [u8]>,
    /// Byte length of the valid prefix.
    pub valid_len: usize,
    /// True if bytes remain after the valid prefix.
    pub tail_invalid: bool,
}

/// Scan a log image, stopping at the first invalid frame.
pub fn scan(log: &[u8]) -> Scan<'_> {
    let mut records = Vec::new();
    let mut pos = 0usize;
    while let Some((payload, size)) = log.get(pos..).and_then(parse_frame) {
        records.push(payload);
        pos += size;
    }
    Scan {
        records,
        valid_len: pos,
        tail_invalid: pos < log.len(),
    }
}

/// True if any valid frame starts strictly after `from`.
fn valid_frame_after(log: &[u8], from: usize) -> bool {
    (from.saturating_add(1)..log.len()).any(|off| log.get(off..).and_then(parse_frame).is_some())
}

/// File operations the WAL needs. Implemented for [`File`]; tests substitute
/// [`FaultyFile`] to inject write and sync failures.
pub trait WalFile: Send {
    /// Read the entire file from the start.
    fn read_all(&mut self) -> std::io::Result<Vec<u8>>;
    /// Write all bytes at the current position.
    fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()>;
    /// Flush file data to stable storage.
    fn sync_data(&mut self) -> std::io::Result<()>;
    /// Flush data and metadata to stable storage.
    fn sync_all(&mut self) -> std::io::Result<()>;
    /// Truncate or extend to `len` bytes.
    fn set_len(&mut self, len: u64) -> std::io::Result<()>;
    /// Move the write position to absolute offset `pos`.
    fn seek_to(&mut self, pos: u64) -> std::io::Result<()>;
}

impl WalFile for File {
    fn read_all(&mut self) -> std::io::Result<Vec<u8>> {
        self.seek(SeekFrom::Start(0))?;
        let mut v = Vec::new();
        self.read_to_end(&mut v)?;
        Ok(v)
    }
    fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
        Write::write_all(self, buf)
    }
    fn sync_data(&mut self) -> std::io::Result<()> {
        File::sync_data(self)
    }
    fn sync_all(&mut self) -> std::io::Result<()> {
        File::sync_all(self)
    }
    fn set_len(&mut self, len: u64) -> std::io::Result<()> {
        File::set_len(self, len)
    }
    fn seek_to(&mut self, pos: u64) -> std::io::Result<()> {
        self.seek(SeekFrom::Start(pos)).map(|_| ())
    }
}

/// Faults a [`FaultyFile`] should inject; shared so a test can change it while the WAL runs.
#[derive(Debug, Default, Clone, Copy)]
pub struct FaultPlan {
    /// Fail every `sync_data`/`sync_all`.
    pub fail_sync: bool,
    /// Fail every write without writing anything.
    pub fail_write: bool,
    /// Write only this many bytes of the next write, then fail (torn write).
    pub short_write: Option<usize>,
}

/// Handle to a [`FaultPlan`].
pub type FaultHandle = std::sync::Arc<std::sync::Mutex<FaultPlan>>;

/// A real file with injectable failures (test support).
pub struct FaultyFile {
    inner: File,
    plan: FaultHandle,
}

impl FaultyFile {
    /// Wrap `inner`; returns the file and the handle controlling its faults.
    pub fn new(inner: File) -> (FaultyFile, FaultHandle) {
        let plan = FaultHandle::default();
        (
            FaultyFile {
                inner,
                plan: plan.clone(),
            },
            plan,
        )
    }

    fn plan(&self) -> FaultPlan {
        self.plan.lock().map(|p| *p).unwrap_or_default()
    }
}

fn injected(what: &str) -> std::io::Error {
    std::io::Error::other(format!("injected {what} failure"))
}

impl WalFile for FaultyFile {
    fn read_all(&mut self) -> std::io::Result<Vec<u8>> {
        self.inner.read_all()
    }
    fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
        let plan = self.plan();
        if plan.fail_write {
            return Err(injected("write"));
        }
        if let Some(n) = plan.short_write {
            if let Ok(mut p) = self.plan.lock() {
                p.short_write = None;
            }
            let part = buf.get(..n.min(buf.len())).unwrap_or_default();
            WalFile::write_all(&mut self.inner, part)?;
            return Err(injected("short write"));
        }
        WalFile::write_all(&mut self.inner, buf)
    }
    fn sync_data(&mut self) -> std::io::Result<()> {
        if self.plan().fail_sync {
            return Err(injected("sync"));
        }
        WalFile::sync_data(&mut self.inner)
    }
    fn sync_all(&mut self) -> std::io::Result<()> {
        if self.plan().fail_sync {
            return Err(injected("sync"));
        }
        WalFile::sync_all(&mut self.inner)
    }
    fn set_len(&mut self, len: u64) -> std::io::Result<()> {
        WalFile::set_len(&mut self.inner, len)
    }
    fn seek_to(&mut self, pos: u64) -> std::io::Result<()> {
        self.inner.seek_to(pos)
    }
}

/// A file-backed WAL.
pub struct FileWal {
    file: Box<dyn WalFile>,
    poisoned: bool,
}

impl std::fmt::Debug for FileWal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileWal")
            .field("poisoned", &self.poisoned)
            .finish_non_exhaustive()
    }
}

impl FileWal {
    /// Open or create the log at `path`, returning all recovered payloads.
    pub fn open(path: &Path) -> Result<(FileWal, Vec<Vec<u8>>)> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        Self::open_file(Box::new(file))
    }

    /// Recover from an already opened log file (used to inject faults in tests).
    pub fn open_file(mut file: Box<dyn WalFile>) -> Result<(FileWal, Vec<Vec<u8>>)> {
        let bytes = file.read_all()?;
        let s = scan(&bytes);
        if s.tail_invalid {
            if valid_frame_after(&bytes, s.valid_len) {
                return Err(Error::Corruption("invalid WAL frame before valid data"));
            }
            file.set_len(s.valid_len as u64)?;
            file.sync_all()?;
        }
        let records = s.records.iter().map(|r| r.to_vec()).collect();
        file.seek_to(s.valid_len as u64)?;
        Ok((
            FileWal {
                file,
                poisoned: false,
            },
            records,
        ))
    }

    /// Discard all records (used after their contents are durable in a checkpoint).
    pub fn reset(&mut self) -> Result<()> {
        if self.poisoned {
            return Err(Error::Io("WAL poisoned by earlier failure".into()));
        }
        let res = self
            .file
            .set_len(0)
            .and_then(|()| self.file.seek_to(0))
            .and_then(|()| self.file.sync_all());
        if let Err(e) = res {
            self.poisoned = true;
            return Err(e.into());
        }
        Ok(())
    }

    /// Append a record and make it durable before returning.
    pub fn append(&mut self, payload: &[u8]) -> Result<()> {
        if self.poisoned {
            return Err(Error::Io("WAL poisoned by earlier failure".into()));
        }
        let mut frame = Vec::with_capacity(HEADER + payload.len());
        append(&mut frame, payload)?;
        let res = self
            .file
            .write_all(&frame)
            .and_then(|()| self.file.sync_data());
        if let Err(e) = res {
            self.poisoned = true;
            return Err(e.into());
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    const PAYLOADS: [&[u8]; 3] = [b"alpha", b"beta", b"gamma"];

    #[test]
    fn crc32_known_vector() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn empty_payload_rejected_and_zero_fill_is_invalid() {
        assert!(append(&mut Vec::new(), b"").is_err());
        let s = scan(&[0u8; 64]);
        assert!(s.records.is_empty());
        assert!(s.tail_invalid);
    }

    #[test]
    fn roundtrip() {
        let mut log = Vec::new();
        for p in PAYLOADS {
            append(&mut log, p).unwrap();
        }
        let s = scan(&log);
        assert_eq!(s.records, PAYLOADS.to_vec());
        assert_eq!(s.valid_len, log.len());
        assert!(!s.tail_invalid);
    }

    #[test]
    fn every_truncation_yields_a_valid_prefix() {
        let mut log = Vec::new();
        let mut boundaries = vec![0];
        for p in PAYLOADS {
            append(&mut log, p).unwrap();
            boundaries.push(log.len());
        }
        for cut in 0..=log.len() {
            let s = scan(&log[..cut]);
            let expected = boundaries
                .iter()
                .copied()
                .filter(|b| *b <= cut)
                .max()
                .unwrap();
            assert_eq!(s.valid_len, expected, "cut at {cut}");
            assert_eq!(s.tail_invalid, expected < cut, "cut at {cut}");
            assert!(!valid_frame_after(&log[..cut], s.valid_len), "cut at {cut}");
        }
    }

    #[test]
    fn bit_flip_before_valid_data_is_detected_as_corruption() {
        let mut log = Vec::new();
        append(&mut log, b"first").unwrap();
        let first_len = log.len();
        append(&mut log, b"second").unwrap();
        log[first_len + HEADER] ^= 0x01;
        let s = scan(&log);
        assert_eq!(s.records, vec![&b"first"[..]]);
        assert!(s.tail_invalid);
        let mut third = log.clone();
        append(&mut third, b"third").unwrap();
        assert!(valid_frame_after(&third, s.valid_len));
    }

    #[test]
    fn oversized_length_is_rejected() {
        let log = vec![0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0, b'x'];
        let s = scan(&log);
        assert!(s.records.is_empty());
        assert_eq!(s.valid_len, 0);
    }

    fn temp_path(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("cdb-wal-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("wal.log")
    }

    #[test]
    fn file_wal_persists_and_truncates_torn_tail() {
        let path = temp_path("torn");
        let _ = std::fs::remove_file(&path);
        {
            let (mut w, recovered) = FileWal::open(&path).unwrap();
            assert!(recovered.is_empty());
            w.append(b"one").unwrap();
            w.append(b"two").unwrap();
        }
        let mut f = OpenOptions::new().append(true).open(&path).unwrap();
        Write::write_all(&mut f, &[9, 0, 0, 0, 1, 2, 3]).unwrap();
        drop(f);
        let (mut w, recovered) = FileWal::open(&path).unwrap();
        assert_eq!(recovered, vec![b"one".to_vec(), b"two".to_vec()]);
        w.append(b"three").unwrap();
        drop(w);
        let (_, recovered) = FileWal::open(&path).unwrap();
        assert_eq!(recovered.len(), 3);
    }

    #[test]
    fn file_wal_refuses_mid_log_corruption() {
        let path = temp_path("corrupt");
        let _ = std::fs::remove_file(&path);
        {
            let (mut w, _) = FileWal::open(&path).unwrap();
            w.append(b"one").unwrap();
            w.append(b"two").unwrap();
        }
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[HEADER] ^= 0xFF;
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(
            FileWal::open(&path).unwrap_err(),
            Error::Corruption("invalid WAL frame before valid data")
        );
        assert_eq!(
            std::fs::read(&path).unwrap(),
            bytes,
            "file must be untouched"
        );
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod fault_tests {
    use super::*;

    fn faulty(name: &str) -> (std::path::PathBuf, Box<dyn WalFile>, FaultHandle) {
        let dir = std::env::temp_dir().join(format!("cdb-wal-fault-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("wal.log");
        let _ = std::fs::remove_file(&path);
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .unwrap();
        let (ff, h) = FaultyFile::new(f);
        (path, Box::new(ff), h)
    }

    #[test]
    fn sync_failure_poisons_and_is_never_retried() {
        let (path, f, h) = faulty("sync");
        let (mut w, _) = FileWal::open_file(f).unwrap();
        w.append(b"ok").unwrap();
        h.lock().unwrap().fail_sync = true;
        assert!(w.append(b"unacked").is_err());
        h.lock().unwrap().fail_sync = false;
        assert!(
            w.append(b"after").is_err(),
            "poisoned: no retry even if the disk recovers"
        );
        assert!(w.reset().is_err());
        // The unacknowledged record may or may not be present, but there is never a gap.
        let (_, recs) = FileWal::open(&path).unwrap();
        assert!(recs == vec![b"ok".to_vec()] || recs == vec![b"ok".to_vec(), b"unacked".to_vec()]);
    }

    #[test]
    fn torn_write_is_truncated_on_recovery() {
        let (path, f, h) = faulty("torn");
        let (mut w, _) = FileWal::open_file(f).unwrap();
        w.append(b"first").unwrap();
        h.lock().unwrap().short_write = Some(11);
        assert!(w.append(b"second record").is_err());
        drop(w);
        let (mut w, recs) = FileWal::open(&path).unwrap();
        assert_eq!(recs, vec![b"first".to_vec()]);
        w.append(b"third").unwrap();
        drop(w);
        let (_, recs) = FileWal::open(&path).unwrap();
        assert_eq!(recs, vec![b"first".to_vec(), b"third".to_vec()]);
    }

    #[test]
    fn write_failure_leaves_log_intact() {
        let (path, f, h) = faulty("write");
        let (mut w, _) = FileWal::open_file(f).unwrap();
        w.append(b"keep").unwrap();
        h.lock().unwrap().fail_write = true;
        assert!(w.append(b"nope").is_err());
        drop(w);
        let (_, recs) = FileWal::open(&path).unwrap();
        assert_eq!(recs, vec![b"keep".to_vec()]);
    }
}
