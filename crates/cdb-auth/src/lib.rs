//! Principal and tenant authorization.
//!
//! Default-deny: a principal may touch only its own tenant (CG-SCP-001,
//! CG-DOD-004, CG-DOD-005). Authentication itself (passwords, MFA, tokens) is
//! not implemented: a `Principal` is whatever the embedding process vouches for.
//! Role and attribute policy is not implemented either.

use cdb_types::TenantId;

/// A caller bound to exactly one tenant. The storage API derives every key's
/// tenant from this value, never from caller-supplied data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Principal {
    tenant: TenantId,
}

impl Principal {
    /// Bind a principal to a tenant (the caller is responsible for having authenticated it).
    pub fn new(tenant: TenantId) -> Self {
        Principal { tenant }
    }

    /// The tenant this principal belongs to.
    pub fn tenant(&self) -> TenantId {
        self.tenant
    }
}

/// Decide whether `p` may access data owned by `target`. Default-deny.
pub fn may_access_tenant(p: &Principal, target: TenantId) -> bool {
    p.tenant == target
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn denies_cross_tenant() {
        let p = Principal::new(TenantId(1));
        assert!(may_access_tenant(&p, TenantId(1)));
        assert!(!may_access_tenant(&p, TenantId(2)));
    }
}
