//! Server side of SCRAM-SHA-256 (RFC 5802 / RFC 7677) without channel binding.
//!
//! The stored PBKDF2 output is exactly SCRAM's `SaltedPassword`, so clients can
//! authenticate without the password ever crossing the wire. The only way to
//! obtain an [`Authenticated`] from this exchange is a valid client proof, and
//! failures are counted toward the same lockout as password logins.

use crate::{Authenticated, Identity, User, HASH_LEN, SALT_LEN};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use cdb_auth::Principal;
use cdb_types::{Error, Result, TenantId};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

const FAIL: Error = Error::Denied("invalid credentials");
/// Longest client message accepted.
const MAX_MESSAGE: usize = 1024;

fn hmac(key: &[u8], msg: &[u8]) -> [u8; HASH_LEN] {
    // HMAC accepts keys of any length, so `new_from_slice` never fails; the
    // all-zero fallback only keeps the function total (it would fail every proof).
    HmacSha256::new_from_slice(key).map_or([0u8; HASH_LEN], |mut mac| {
        mac.update(msg);
        mac.finalize().into_bytes().into()
    })
}

fn attr(msg: &str, key: char) -> Option<&str> {
    msg.split(',')
        .find_map(|p| p.strip_prefix(key).and_then(|r| r.strip_prefix('=')))
}

enum State {
    Start,
    Sent {
        client_first_bare: String,
        server_first: String,
        gs2_b64: String,
        nonce: String,
    },
    Done,
}

/// One SCRAM exchange for a user named in the connection's startup message.
pub struct ScramServer<'a, 'b> {
    identity: &'b Identity<'a>,
    name: String,
    user: Option<User>,
    salt: [u8; SALT_LEN],
    iterations: u32,
    state: State,
}

impl<'a> Identity<'a> {
    /// Begin a SCRAM-SHA-256 exchange for `name`. Unknown users get a
    /// deterministic fake salt so the exchange looks the same until the proof fails.
    pub fn scram(&self, name: &str) -> Result<ScramServer<'a, '_>> {
        if self.locked(name) {
            return Err(Error::Denied("too many failed attempts; try again later"));
        }
        let user = self.users()?.into_iter().find(|u| u.name == name);
        let (salt, iterations) = match &user {
            Some(u) => (u.salt, u.iterations),
            None => {
                let digest =
                    Sha256::digest([b"cdb-scram-fake:".as_slice(), name.as_bytes()].concat());
                let mut salt = [0u8; SALT_LEN];
                salt.copy_from_slice(digest.get(..SALT_LEN).unwrap_or(&[0u8; SALT_LEN]));
                (salt, self.iterations)
            }
        };
        Ok(ScramServer {
            identity: self,
            name: name.to_string(),
            user,
            salt,
            iterations,
            state: State::Start,
        })
    }
}

impl ScramServer<'_, '_> {
    /// Process `client-first-message`; returns `server-first-message`.
    pub fn client_first(&mut self, msg: &str) -> Result<String> {
        if !matches!(self.state, State::Start) || msg.len() > MAX_MESSAGE {
            return Err(FAIL);
        }
        let gs2 = if msg.starts_with("n,,") {
            "n,,"
        } else if msg.starts_with("y,,") {
            "y,,"
        } else {
            return Err(Error::Unsupported("SCRAM channel binding or authzid"));
        };
        let bare = msg.get(gs2.len()..).ok_or(FAIL)?;
        let cnonce = attr(bare, 'r').filter(|n| !n.is_empty()).ok_or(FAIL)?;
        if cnonce.bytes().any(|b| b == b',' || !b.is_ascii_graphic()) {
            return Err(FAIL);
        }
        let mut raw = [0u8; 18];
        getrandom::fill(&mut raw).map_err(|e| Error::Io(format!("entropy source failed: {e}")))?;
        let nonce = format!("{cnonce}{}", B64.encode(raw));
        let server_first = format!(
            "r={nonce},s={},i={}",
            B64.encode(self.salt),
            self.iterations
        );
        self.state = State::Sent {
            client_first_bare: bare.to_string(),
            server_first: server_first.clone(),
            gs2_b64: B64.encode(gs2),
            nonce,
        };
        Ok(server_first)
    }

    /// Process `client-final-message`; on success returns `server-final-message`
    /// and the authenticated identity.
    pub fn client_final(&mut self, msg: &str) -> Result<(String, Authenticated)> {
        let State::Sent {
            client_first_bare,
            server_first,
            gs2_b64,
            nonce,
        } = std::mem::replace(&mut self.state, State::Done)
        else {
            return Err(FAIL);
        };
        let result = self.verify(msg, &client_first_bare, &server_first, &gs2_b64, &nonce);
        match &result {
            Ok(_) => {
                if let Ok(mut map) = self.identity.failures.lock() {
                    map.remove(&self.name);
                }
            }
            Err(_) => self.identity.record_failure(&self.name),
        }
        result
    }

    fn verify(
        &self,
        msg: &str,
        client_first_bare: &str,
        server_first: &str,
        gs2_b64: &str,
        nonce: &str,
    ) -> Result<(String, Authenticated)> {
        if msg.len() > MAX_MESSAGE {
            return Err(FAIL);
        }
        let (without_proof, proof_b64) = msg.rsplit_once(",p=").ok_or(FAIL)?;
        if attr(without_proof, 'c') != Some(gs2_b64) || attr(without_proof, 'r') != Some(nonce) {
            return Err(FAIL);
        }
        let proof = B64.decode(proof_b64).map_err(|_| FAIL)?;
        let auth_message = format!("{client_first_bare},{server_first},{without_proof}");

        let zero = [0u8; HASH_LEN];
        let salted = self.user.as_ref().map_or(&zero, |u| &u.hash);
        let client_key_check = hmac(salted, b"Client Key");
        let stored_key = Sha256::digest(client_key_check);
        let signature = hmac(&stored_key, auth_message.as_bytes());
        if proof.len() != HASH_LEN {
            return Err(FAIL);
        }
        let client_key: Vec<u8> = proof.iter().zip(signature).map(|(p, s)| p ^ s).collect();
        let derived = Sha256::digest(&client_key);
        let proof_ok = bool::from(derived.as_slice().ct_eq(stored_key.as_slice()));
        let Some(user) = self.user.as_ref().filter(|_| proof_ok) else {
            return Err(FAIL);
        };
        let server_key = hmac(salted, b"Server Key");
        let server_sig = hmac(&server_key, auth_message.as_bytes());
        Ok((
            format!("v={}", B64.encode(server_sig)),
            Authenticated {
                username: user.name.clone(),
                principal: Principal::new(TenantId(user.tenant)),
                admin: user.admin,
            },
        ))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use cdb_storage::Store;

    const PW: &str = "correct horse battery";

    /// Minimal SCRAM client used only to test the server.
    fn client_final(
        pw: &str,
        cfirst_bare: &str,
        server_first: &str,
        gs2_b64: &str,
    ) -> (String, Vec<u8>) {
        let nonce = attr(server_first, 'r').unwrap();
        let salt = B64.decode(attr(server_first, 's').unwrap()).unwrap();
        let iters: u32 = attr(server_first, 'i').unwrap().parse().unwrap();
        let mut salted = [0u8; HASH_LEN];
        pbkdf2::pbkdf2_hmac::<Sha256>(pw.as_bytes(), &salt, iters, &mut salted);
        let client_key = hmac(&salted, b"Client Key");
        let stored = Sha256::digest(client_key);
        let without = format!("c={gs2_b64},r={nonce}");
        let auth = format!("{cfirst_bare},{server_first},{without}");
        let sig = hmac(&stored, auth.as_bytes());
        let proof: Vec<u8> = client_key.iter().zip(sig).map(|(a, b)| a ^ b).collect();
        let server_sig = hmac(&hmac(&salted, b"Server Key"), auth.as_bytes());
        (
            format!("{without},p={}", B64.encode(proof)),
            server_sig.to_vec(),
        )
    }

    fn setup(name: &str) -> Store {
        let d = std::env::temp_dir().join(format!("cdb-scram-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let s = Store::open(&d).unwrap();
        Identity::with_iterations(&s, 10)
            .bootstrap_admin("root", PW, 4)
            .unwrap();
        s
    }

    fn exchange(id: &Identity<'_>, user: &str, pw: &str) -> Result<Authenticated> {
        let mut srv = id.scram(user)?;
        let bare = "n=,r=clientnonce123";
        let sf = srv.client_first(&format!("n,,{bare}"))?;
        let (cf, expected_sig) = client_final(pw, bare, &sf, "biws");
        let (sfinal, auth) = srv.client_final(&cf)?;
        assert_eq!(
            sfinal,
            format!("v={}", B64.encode(expected_sig)),
            "server signature verifies for the client"
        );
        Ok(auth)
    }

    #[test]
    fn full_exchange_authenticates() {
        let s = setup("ok");
        let id = Identity::with_iterations(&s, 10);
        let auth = exchange(&id, "root", PW).unwrap();
        assert_eq!(auth.username(), "root");
        assert!(auth.is_admin());
        assert_eq!(auth.principal().tenant(), TenantId(4));
    }

    #[test]
    fn wrong_password_unknown_user_and_tampering_fail() {
        let s = setup("bad");
        let id = Identity::with_iterations(&s, 10);
        assert_eq!(
            exchange(&id, "root", "wrong wrong wrong").unwrap_err(),
            FAIL
        );
        assert_eq!(exchange(&id, "ghost", PW).unwrap_err(), FAIL);

        let mut srv = id.scram("root").unwrap();
        let sf = srv.client_first("n,,n=,r=abc").unwrap();
        let (cf, _) = client_final(PW, "n=,r=abc", &sf, "biws");
        assert!(
            srv.client_final(&cf.replace("r=abc", "r=xyz")).is_err(),
            "wrong nonce"
        );
        // The exchange cannot be replayed after a failure.
        assert!(srv.client_final(&cf).is_err());

        let mut srv = id.scram("root").unwrap();
        let sf = srv.client_first("n,,n=,r=abc").unwrap();
        let (cf, _) = client_final(PW, "n=,r=abc", &sf, "biws");
        assert!(
            srv.client_final(&cf.replace("c=biws", "c=eSws")).is_err(),
            "gs2 header mismatch"
        );
    }

    #[test]
    fn rejects_channel_binding_and_out_of_order_messages() {
        let s = setup("order");
        let id = Identity::with_iterations(&s, 10);
        let mut srv = id.scram("root").unwrap();
        assert!(srv.client_final("c=biws,r=x,p=AAAA").is_err());
        let mut srv = id.scram("root").unwrap();
        assert!(srv
            .client_first("p=tls-server-end-point,,n=,r=abc")
            .is_err());
        let mut srv = id.scram("root").unwrap();
        assert!(srv
            .client_first(&format!("n,,n=,r={}", "a".repeat(5000)))
            .is_err());
    }

    #[test]
    fn repeated_scram_failures_lock_the_account() {
        let s = setup("lock");
        let id = Identity::with_iterations(&s, 10);
        for _ in 0..5 {
            assert!(exchange(&id, "root", "wrong wrong wrong").is_err());
        }
        assert!(id.scram("root").is_err(), "locked out");
        assert!(
            id.authenticate("root", PW).is_err(),
            "shared with password logins"
        );
    }
}
