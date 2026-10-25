//! Checkpoint file: the latest live value of every key at one commit sequence.
//!
//! Layout: `"CDBCKPT1" | seq u64 | count u64 | (key[17] | len u32 | value)* | crc32 u32`
//! (little endian; the CRC covers everything before it). It is written to a
//! temporary file, synced, atomically renamed over `checkpoint.bin`, and the
//! directory is synced where the platform allows. A damaged checkpoint is never
//! skipped: the WAL it replaced may already be truncated, so open must fail.

use crate::{RawKey, MAX_VALUE};
use cdb_codec::{Key, KEY_LEN};
use cdb_types::{Error, Result};
use cdb_wal::crc32;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

const MAGIC: &[u8; 8] = b"CDBCKPT1";
const FILE: &str = "checkpoint.bin";
const TMP: &str = "checkpoint.tmp";

/// Live entries of a checkpoint.
pub(crate) type Entries = Vec<(RawKey, Vec<u8>)>;

fn bad(what: &'static str) -> Error {
    Error::Corruption(what)
}

/// Durably install a checkpoint for `seq`.
pub(crate) fn write(dir: &Path, seq: u64, entries: &[(RawKey, &[u8])]) -> Result<()> {
    let mut buf = Vec::new();
    buf.extend_from_slice(MAGIC);
    buf.extend_from_slice(&seq.to_le_bytes());
    buf.extend_from_slice(&(entries.len() as u64).to_le_bytes());
    for (k, v) in entries {
        let len = u32::try_from(v.len()).map_err(|_| Error::Limit("value too large"))?;
        buf.extend_from_slice(k);
        buf.extend_from_slice(&len.to_le_bytes());
        buf.extend_from_slice(v);
    }
    let crc = crc32(&buf);
    buf.extend_from_slice(&crc.to_le_bytes());

    let tmp = dir.join(TMP);
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp)?;
    f.write_all(&buf)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, dir.join(FILE))?;
    sync_dir(dir)
}

#[cfg(unix)]
fn sync_dir(dir: &Path) -> Result<()> {
    std::fs::File::open(dir)?.sync_all()?;
    Ok(())
}

// Directories cannot be opened for syncing on Windows; NTFS rename is journaled.
#[cfg(not(unix))]
fn sync_dir(_dir: &Path) -> Result<()> {
    Ok(())
}

/// Remove a leftover temporary file from an interrupted checkpoint.
pub(crate) fn remove_stale_tmp(dir: &Path) -> Result<()> {
    match std::fs::remove_file(dir.join(TMP)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

fn take<'a>(rest: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    let (head, tail) = rest
        .split_at_checked(n)
        .ok_or(bad("truncated checkpoint"))?;
    *rest = tail;
    Ok(head)
}

fn take_u64(rest: &mut &[u8]) -> Result<u64> {
    <[u8; 8]>::try_from(take(rest, 8)?)
        .map(u64::from_le_bytes)
        .map_err(|_| bad("truncated checkpoint"))
}

fn take_u32(rest: &mut &[u8]) -> Result<u32> {
    <[u8; 4]>::try_from(take(rest, 4)?)
        .map(u32::from_le_bytes)
        .map_err(|_| bad("truncated checkpoint"))
}

/// Load the checkpoint if present, fully validated.
pub(crate) fn read(dir: &Path) -> Result<Option<(u64, Entries)>> {
    let bytes = match std::fs::read(dir.join(FILE)) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let body_len = bytes
        .len()
        .checked_sub(4)
        .ok_or(bad("checkpoint too short"))?;
    let (body, crc_bytes) = bytes.split_at(body_len);
    let mut crc_rest = crc_bytes;
    if crc32(body) != take_u32(&mut crc_rest)? {
        return Err(bad("checkpoint checksum mismatch"));
    }
    let mut rest = body;
    if take(&mut rest, 8)? != MAGIC {
        return Err(bad("checkpoint magic mismatch"));
    }
    let seq = take_u64(&mut rest)?;
    let count = take_u64(&mut rest)?;
    let mut entries = Vec::new();
    for _ in 0..count {
        let key: RawKey = take(&mut rest, KEY_LEN)?
            .try_into()
            .map_err(|_| bad("bad key"))?;
        Key::decode(&key).map_err(|_| bad("undecodable key in checkpoint"))?;
        let len = take_u32(&mut rest)? as usize;
        if len > MAX_VALUE {
            return Err(bad("checkpoint value exceeds limit"));
        }
        entries.push((key, take(&mut rest, len)?.to_vec()));
    }
    if !rest.is_empty() {
        return Err(bad("trailing bytes in checkpoint"));
    }
    Ok(Some((seq, entries)))
}
