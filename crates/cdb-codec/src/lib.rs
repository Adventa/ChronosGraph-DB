//! Canonical key encoding: `tenant (8B BE) | model tag (1B) | record id (8B BE)`.
//!
//! Big-endian fixed-width fields make byte order equal logical order, so range
//! scans stay inside one tenant and one model. Tenant identity is part of every
//! key (CG-SCP-001, CG-DOD-005). This layout is provisional pending ADR-0002.

use cdb_types::{Error, Result, TenantId};

/// Encoded key length in bytes.
pub const KEY_LEN: usize = 17;

/// Data model a record belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Model {
    /// Relational row.
    Relational = 1,
    /// JSON document.
    Document = 2,
    /// Key-value entry.
    KeyValue = 3,
    /// Graph node or edge.
    Graph = 4,
    /// Time-series sample.
    Temporal = 5,
    /// Secondary-index entry.
    Index = 6,
}

impl Model {
    fn from_tag(tag: u8) -> Result<Self> {
        match tag {
            1 => Ok(Model::Relational),
            2 => Ok(Model::Document),
            3 => Ok(Model::KeyValue),
            4 => Ok(Model::Graph),
            5 => Ok(Model::Temporal),
            6 => Ok(Model::Index),
            _ => Err(Error::InvalidEncoding("unknown model tag")),
        }
    }
}

/// A decoded record key. Field order gives the same ordering as the bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Key {
    /// Owning tenant.
    pub tenant: TenantId,
    /// Data model.
    pub model: Model,
    /// Record identifier within the tenant and model.
    pub id: u64,
}

impl Key {
    /// Encode to the canonical byte form.
    pub fn encode(&self) -> [u8; KEY_LEN] {
        let mut out = [0u8; KEY_LEN];
        let (head, rest) = out.split_at_mut(8);
        head.copy_from_slice(&self.tenant.0.to_be_bytes());
        let (tag, id) = rest.split_at_mut(1);
        tag.copy_from_slice(&[self.model as u8]);
        id.copy_from_slice(&self.id.to_be_bytes());
        out
    }

    /// Decode, rejecting wrong lengths and unknown tags (no lenient parsing).
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let arr: &[u8; KEY_LEN] = bytes
            .try_into()
            .map_err(|_| Error::InvalidEncoding("wrong key length"))?;
        let [t0, t1, t2, t3, t4, t5, t6, t7, tag, i0, i1, i2, i3, i4, i5, i6, i7] = *arr;
        Ok(Key {
            tenant: TenantId(u64::from_be_bytes([t0, t1, t2, t3, t4, t5, t6, t7])),
            model: Model::from_tag(tag)?,
            id: u64::from_be_bytes([i0, i1, i2, i3, i4, i5, i6, i7]),
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn key(t: u64, m: Model, id: u64) -> Key {
        Key {
            tenant: TenantId(t),
            model: m,
            id,
        }
    }

    #[test]
    fn golden_bytes() {
        let k = key(1, Model::KeyValue, 2);
        assert_eq!(
            k.encode(),
            [0, 0, 0, 0, 0, 0, 0, 1, 3, 0, 0, 0, 0, 0, 0, 0, 2]
        );
    }

    #[test]
    fn roundtrip() {
        let k = key(u64::MAX, Model::Temporal, 0xDEAD_BEEF);
        assert_eq!(Key::decode(&k.encode()).unwrap(), k);
    }

    #[test]
    fn byte_order_matches_logical_order() {
        let a = key(1, Model::Graph, u64::MAX);
        let b = key(2, Model::Relational, 0);
        assert!(a < b);
        assert!(a.encode() < b.encode());
        let c = key(1, Model::Document, 5);
        let d = key(1, Model::Document, 256);
        assert!(c.encode() < d.encode());
    }

    #[test]
    fn rejects_bad_input() {
        assert!(Key::decode(&[0u8; 3]).is_err());
        let mut raw = key(1, Model::KeyValue, 1).encode();
        raw[8] = 0;
        assert!(Key::decode(&raw).is_err());
        raw[8] = 99;
        assert!(Key::decode(&raw).is_err());
    }
}
