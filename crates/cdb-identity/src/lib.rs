//! Password authentication and user administration.
//!
//! Users live in the reserved system tenant 0 (`Model::Document`, one record per
//! user). A password is stored only as PBKDF2-HMAC-SHA256 with a random 16-byte
//! salt; verification is constant-time. [`Authenticated`] can only be produced by
//! [`Identity::authenticate`], and administration requires an authenticated admin.
//!
//! Limits and honesty notes:
//! * PBKDF2 here comes from the RustCrypto crates, which are **not** a FIPS 140-3
//!   validated module (CG-DOD-007 is unmet). No MFA (CG-DOD-004) yet.
//! * Login throttling is per process and in memory; it resets on restart.
//! * Lookup by name scans the user table (bounded by [`MAX_USERS`]).
//! * `Principal::new` is public, so this is a library-level boundary: code in the
//!   same process can bypass it. A network server must be the only holder of the store.

use cdb_auth::Principal;
use cdb_codec::Model;
use cdb_storage::Store;
use cdb_types::{Error, Result, TenantId};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

mod scram;
pub use scram::ScramServer;

/// Maximum number of users.
pub const MAX_USERS: usize = 10_000;
/// Minimum password length in bytes.
pub const MIN_PASSWORD: usize = 12;
/// Maximum password length in bytes.
pub const MAX_PASSWORD: usize = 256;
/// Default PBKDF2 iteration count. OWASP 2023 suggests 600,000 for HMAC-SHA256, but
/// SCRAM clients cap what they accept (node-postgres refuses above 100,000), so the
/// default is the highest value the tested JavaScript client interoperates with.
pub const DEFAULT_ITERATIONS: u32 = 100_000;
/// Failed attempts before a username is locked out.
const MAX_FAILURES: u32 = 5;
/// Lockout duration after too many failures.
const LOCKOUT: Duration = Duration::from_secs(30);

const SYSTEM: TenantId = TenantId(0);
const SALT_LEN: usize = 16;
const HASH_LEN: usize = 32;

fn denied<T>(msg: &'static str) -> Result<T> {
    Err(Error::Denied(msg))
}

/// Proof of successful authentication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authenticated {
    username: String,
    principal: Principal,
    admin: bool,
}

impl Authenticated {
    /// The authenticated user name.
    pub fn username(&self) -> &str {
        &self.username
    }
    /// The tenant-bound principal to use with the data APIs.
    pub fn principal(&self) -> Principal {
        self.principal
    }
    /// Whether the user may administer users and the store.
    pub fn is_admin(&self) -> bool {
        self.admin
    }
}

struct User {
    id: u64,
    name: String,
    tenant: u64,
    admin: bool,
    iterations: u32,
    salt: [u8; SALT_LEN],
    hash: [u8; HASH_LEN],
}

fn encode_user(u: &User) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(u.name.len() as u16).to_le_bytes());
    out.extend_from_slice(u.name.as_bytes());
    out.extend_from_slice(&u.tenant.to_le_bytes());
    out.push(u8::from(u.admin));
    out.extend_from_slice(&u.iterations.to_le_bytes());
    out.extend_from_slice(&u.salt);
    out.extend_from_slice(&u.hash);
    out
}

fn decode_user(id: u64, bytes: &[u8]) -> Result<User> {
    let bad = || Error::Corruption("bad user record");
    let (len, rest) = bytes.split_at_checked(2).ok_or_else(bad)?;
    let len = usize::from(u16::from_le_bytes(
        <[u8; 2]>::try_from(len).map_err(|_| bad())?,
    ));
    let (name, rest) = rest.split_at_checked(len).ok_or_else(bad)?;
    let (tenant, rest) = rest.split_at_checked(8).ok_or_else(bad)?;
    let (admin, rest) = rest.split_at_checked(1).ok_or_else(bad)?;
    let (iters, rest) = rest.split_at_checked(4).ok_or_else(bad)?;
    let (salt, hash) = rest.split_at_checked(SALT_LEN).ok_or_else(bad)?;
    Ok(User {
        id,
        name: String::from_utf8(name.to_vec()).map_err(|_| bad())?,
        tenant: u64::from_le_bytes(<[u8; 8]>::try_from(tenant).map_err(|_| bad())?),
        admin: admin.first() == Some(&1),
        iterations: u32::from_le_bytes(<[u8; 4]>::try_from(iters).map_err(|_| bad())?),
        salt: <[u8; SALT_LEN]>::try_from(salt).map_err(|_| bad())?,
        hash: <[u8; HASH_LEN]>::try_from(hash).map_err(|_| bad())?,
    })
}

fn derive(password: &str, salt: &[u8], iterations: u32) -> [u8; HASH_LEN] {
    let mut out = [0u8; HASH_LEN];
    pbkdf2::pbkdf2_hmac::<sha2::Sha256>(password.as_bytes(), salt, iterations, &mut out);
    out
}

fn valid_username(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-')
        })
}

fn check_password(password: &str) -> Result<()> {
    if password.len() < MIN_PASSWORD {
        return Err(Error::Sql(format!(
            "password must be at least {MIN_PASSWORD} bytes"
        )));
    }
    if password.len() > MAX_PASSWORD {
        return Err(Error::Limit("password too long"));
    }
    Ok(())
}

/// User directory and authenticator.
pub struct Identity<'a> {
    store: &'a Store,
    iterations: u32,
    failures: Mutex<HashMap<String, (u32, Option<Instant>)>>,
}

impl<'a> Identity<'a> {
    /// Use `store` with the default PBKDF2 cost.
    pub fn new(store: &'a Store) -> Self {
        Self::with_iterations(store, DEFAULT_ITERATIONS)
    }

    /// Use a custom PBKDF2 cost for new passwords (tests use a low value).
    pub fn with_iterations(store: &'a Store, iterations: u32) -> Self {
        Identity {
            store,
            iterations: iterations.max(1),
            failures: Mutex::new(HashMap::new()),
        }
    }

    fn system(&self) -> Principal {
        Principal::new(SYSTEM)
    }

    fn users(&self) -> Result<Vec<User>> {
        self.store
            .snapshot(&self.system())?
            .scan(Model::Document, 1, u64::MAX)?
            .into_iter()
            .map(|(id, b)| decode_user(id, &b))
            .collect()
    }

    fn new_user(
        &self,
        name: &str,
        password: &str,
        tenant: u64,
        admin: bool,
        id: u64,
    ) -> Result<User> {
        if !valid_username(name) {
            return Err(Error::Sql(
                "user names are 1-64 chars of a-z 0-9 _ . -".into(),
            ));
        }
        if tenant == 0 {
            return denied("tenant 0 is reserved for the system");
        }
        check_password(password)?;
        let mut salt = [0u8; SALT_LEN];
        getrandom::fill(&mut salt).map_err(|e| Error::Io(format!("entropy source failed: {e}")))?;
        Ok(User {
            id,
            name: name.to_string(),
            tenant,
            admin,
            iterations: self.iterations,
            salt,
            hash: derive(password, &salt, self.iterations),
        })
    }

    fn insert(&self, make: impl FnOnce(u64) -> Result<User>) -> Result<()> {
        self.store
            .transact(&self.system(), |tx| {
                let rows = tx.scan(Model::Document, 1, u64::MAX)?;
                if rows.len() >= MAX_USERS {
                    return Err(Error::Limit("too many users"));
                }
                let id = rows.iter().map(|(id, _)| *id).max().unwrap_or(0) + 1;
                let user = make(id)?;
                for (rid, b) in &rows {
                    if decode_user(*rid, b)?.name == user.name {
                        return Err(Error::Sql(format!("user {} already exists", user.name)));
                    }
                }
                tx.put(Model::Document, user.id, &encode_user(&user))
            })
            .map(|_| ())
    }

    /// Create the first administrator. Fails if any user already exists.
    pub fn bootstrap_admin(&self, name: &str, password: &str, tenant: u64) -> Result<()> {
        if !self.users()?.is_empty() {
            return denied("users already exist; an administrator must create new users");
        }
        self.insert(|id| self.new_user(name, password, tenant, true, id))
    }

    /// Create a user. Requires an authenticated administrator.
    pub fn create_user(
        &self,
        actor: &Authenticated,
        name: &str,
        password: &str,
        tenant: u64,
        admin: bool,
    ) -> Result<()> {
        if !actor.admin {
            return denied("administrator privileges required");
        }
        self.insert(|id| self.new_user(name, password, tenant, admin, id))
    }

    /// Delete a user. Requires an authenticated administrator; an administrator cannot delete itself.
    pub fn delete_user(&self, actor: &Authenticated, name: &str) -> Result<()> {
        if !actor.admin {
            return denied("administrator privileges required");
        }
        if actor.username == name {
            return denied("an administrator cannot delete itself");
        }
        let user = self
            .users()?
            .into_iter()
            .find(|u| u.name == name)
            .ok_or_else(|| Error::Sql(format!("unknown user {name}")))?;
        self.store
            .transact(&self.system(), |tx| tx.delete(Model::Document, user.id))
            .map(|_| ())
    }

    fn locked(&self, name: &str) -> bool {
        let Ok(map) = self.failures.lock() else {
            return true;
        };
        map.get(name)
            .and_then(|(_, until)| *until)
            .is_some_and(|until| Instant::now() < until)
    }

    fn record_failure(&self, name: &str) {
        if let Ok(mut map) = self.failures.lock() {
            if map.len() > 10_000 {
                map.clear();
            }
            let e = map.entry(name.to_string()).or_insert((0, None));
            e.0 += 1;
            if e.0 >= MAX_FAILURES {
                *e = (0, Some(Instant::now() + LOCKOUT));
            }
        }
    }

    /// Verify credentials. All failures return the same error.
    pub fn authenticate(&self, name: &str, password: &str) -> Result<Authenticated> {
        const FAIL: Error = Error::Denied("invalid credentials");
        if self.locked(name) {
            return Err(Error::Denied("too many failed attempts; try again later"));
        }
        if password.len() > MAX_PASSWORD {
            return Err(FAIL);
        }
        let user = self.users()?.into_iter().find(|u| u.name == name);
        // Unknown users still pay for one derivation so timing does not reveal them.
        let (salt, iterations) = user
            .as_ref()
            .map_or(([0u8; SALT_LEN], self.iterations), |u| {
                (u.salt, u.iterations)
            });
        let candidate = derive(password, &salt, iterations);
        let ok = user
            .as_ref()
            .is_some_and(|u| bool::from(candidate.ct_eq(&u.hash)));
        match user {
            Some(u) if ok => {
                if let Ok(mut map) = self.failures.lock() {
                    map.remove(name);
                }
                Ok(Authenticated {
                    username: u.name,
                    principal: Principal::new(TenantId(u.tenant)),
                    admin: u.admin,
                })
            }
            _ => {
                self.record_failure(name);
                Err(FAIL)
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    const PW: &str = "correct horse battery";

    fn store(name: &str) -> Store {
        let d = std::env::temp_dir().join(format!("cdb-id-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        Store::open(&d).unwrap()
    }

    #[test]
    fn bootstrap_authenticate_and_create_users() {
        let s = store("basic");
        let id = Identity::with_iterations(&s, 10);
        id.bootstrap_admin("root", PW, 1).unwrap();
        assert!(
            id.bootstrap_admin("again", PW, 1).is_err(),
            "only the first admin is unauthenticated"
        );
        let admin = id.authenticate("root", PW).unwrap();
        assert!(admin.is_admin());
        assert_eq!(admin.principal().tenant(), TenantId(1));
        id.create_user(&admin, "ann", "another long password", 7, false)
            .unwrap();
        let ann = id.authenticate("ann", "another long password").unwrap();
        assert_eq!(ann.principal().tenant(), TenantId(7));
        assert!(!ann.is_admin());
        assert!(
            id.create_user(&ann, "eve", PW, 7, true).is_err(),
            "non-admin cannot create users"
        );
        assert!(
            id.create_user(&admin, "ann", PW, 7, false).is_err(),
            "duplicate"
        );
        assert!(
            id.create_user(&admin, "sys", PW, 0, false).is_err(),
            "system tenant"
        );
        assert!(id.create_user(&admin, "Bad Name", PW, 3, false).is_err());
        assert!(id.create_user(&admin, "short", "short", 3, false).is_err());
    }

    #[test]
    fn wrong_credentials_are_indistinguishable() {
        let s = store("wrong");
        let id = Identity::with_iterations(&s, 10);
        id.bootstrap_admin("root", PW, 1).unwrap();
        let a = id.authenticate("root", "not the password").unwrap_err();
        let b = id.authenticate("nobody", "not the password").unwrap_err();
        assert_eq!(a, b);
    }

    #[test]
    fn lockout_after_repeated_failures_even_for_correct_password() {
        let s = store("lock");
        let id = Identity::with_iterations(&s, 10);
        id.bootstrap_admin("root", PW, 1).unwrap();
        for _ in 0..MAX_FAILURES {
            assert!(id.authenticate("root", "wrong wrong wrong").is_err());
        }
        assert!(id.authenticate("root", PW).is_err(), "locked");
    }

    #[test]
    fn password_is_not_stored_in_clear_and_survives_restart() {
        let d = std::env::temp_dir().join(format!("cdb-id-restart-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        {
            let s = Store::open(&d).unwrap();
            Identity::with_iterations(&s, 10)
                .bootstrap_admin("root", PW, 1)
                .unwrap();
        }
        let wal = std::fs::read(d.join("wal.log")).unwrap();
        assert!(!wal.windows(PW.len()).any(|w| w == PW.as_bytes()));
        let s = Store::open(&d).unwrap();
        assert!(Identity::with_iterations(&s, 10)
            .authenticate("root", PW)
            .is_ok());
    }

    #[test]
    fn delete_user_rules() {
        let s = store("delete");
        let id = Identity::with_iterations(&s, 10);
        id.bootstrap_admin("root", PW, 1).unwrap();
        let admin = id.authenticate("root", PW).unwrap();
        id.create_user(&admin, "ann", PW, 2, false).unwrap();
        assert!(id.delete_user(&admin, "root").is_err());
        id.delete_user(&admin, "ann").unwrap();
        assert!(id.authenticate("ann", PW).is_err());
        assert!(id.delete_user(&admin, "ann").is_err());
    }

    #[test]
    fn user_records_are_invisible_to_ordinary_tenants() {
        let s = store("isolation");
        Identity::with_iterations(&s, 10)
            .bootstrap_admin("root", PW, 1)
            .unwrap();
        let snap = s.snapshot(&Principal::new(TenantId(1))).unwrap();
        assert!(snap.scan(Model::Document, 0, u64::MAX).unwrap().is_empty());
    }
}
