//! Identifiers and typed errors shared by all ChronosDB crates.

use std::fmt;

/// Tenant identifier; every stored key carries one (CG-SCP-001).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TenantId(pub u64);

/// Monotonic commit sequence number identifying a database snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CommitSeq(pub u64);

/// Documented failure kinds. Unsupported behaviour is never approximated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The operation is not supported.
    Unsupported(&'static str),
    /// Input bytes do not form a valid canonical encoding.
    InvalidEncoding(&'static str),
    /// A stored record failed integrity verification; the store must not serve.
    Corruption(&'static str),
    /// A configured bound was exceeded; nothing was written.
    Limit(&'static str),
    /// The caller is not authorized.
    Denied(&'static str),
    /// A SQL statement is invalid or violates a constraint; nothing was changed.
    Sql(String),
    /// An I/O operation failed. The store refuses further writes (see `cdb-wal`).
    Io(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Unsupported(w) => write!(f, "unsupported operation: {w}"),
            Error::InvalidEncoding(w) => write!(f, "invalid encoding: {w}"),
            Error::Corruption(w) => write!(f, "corruption detected: {w}"),
            Error::Limit(w) => write!(f, "limit exceeded: {w}"),
            Error::Denied(w) => write!(f, "denied: {w}"),
            Error::Sql(w) => write!(f, "sql error: {w}"),
            Error::Io(w) => write!(f, "i/o error: {w}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e.to_string())
    }
}

/// Result alias using [`Error`].
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commit_seq_orders() {
        assert!(CommitSeq(1) < CommitSeq(2));
    }

    #[test]
    fn errors_display() {
        assert_eq!(Error::Corruption("x").to_string(), "corruption detected: x");
        assert_eq!(Error::Limit("y").to_string(), "limit exceeded: y");
    }
}
