#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]
//! Interoperability tests: the stock Rust `postgres` driver talks to a real
//! ChronosDB server over TLS with SCRAM-SHA-256 (CG-GEN-013, Rust client).

use cdb_identity::Identity;
use cdb_server::{generate_dev_cert, Config, Server};
use cdb_sql::Engine;
use postgres::error::SqlState;
use postgres::{Client, Config as PgConfig, NoTls};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::CertificateDer;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

const ROOT_PW: &str = "root password 123";
const ANN_PW: &str = "ann password 1234";

struct Running {
    addr: SocketAddr,
    cert: PathBuf,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn start(name: &str, max_connections: usize) -> Running {
    let dir = std::env::temp_dir().join(format!("cdb-pg-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    {
        let engine = Engine::open(&dir).unwrap();
        let id = Identity::with_iterations(engine.store(), 10);
        id.bootstrap_admin("root", ROOT_PW, 1).unwrap();
        let root = id.authenticate("root", ROOT_PW).unwrap();
        id.create_user(&root, "ann", ANN_PW, 2, false).unwrap();
    }
    let (cert, key) = generate_dev_cert(&dir.join("tls"), vec!["127.0.0.1".into()]).unwrap();
    let mut cfg = Config::new(dir);
    cfg.listen = "127.0.0.1:0".parse().unwrap();
    cfg.tls = Some((cert.clone(), key));
    cfg.max_connections = max_connections;
    cfg.auth_timeout = Duration::from_secs(5);
    let server = Server::bind(cfg).unwrap();
    let addr = server.local_addr().unwrap();
    let stop = server.stop_handle();
    let thread = std::thread::spawn(move || server.run().unwrap());
    Running {
        addr,
        cert,
        stop,
        thread: Some(thread),
    }
}

fn tls(cert: &PathBuf) -> tokio_postgres_rustls::MakeRustlsConnect {
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_file_iter(cert).unwrap() {
        roots.add(c.unwrap()).unwrap();
    }
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    tokio_postgres_rustls::MakeRustlsConnect::new(cfg)
}

fn pg_config(r: &Running, user: &str, pw: &str) -> PgConfig {
    let mut c = PgConfig::new();
    c.host("127.0.0.1")
        .port(r.addr.port())
        .user(user)
        .password(pw)
        .dbname("chronos")
        .connect_timeout(Duration::from_secs(10));
    c
}

fn connect(r: &Running, user: &str, pw: &str) -> Result<Client, postgres::Error> {
    pg_config(r, user, pw)
        .ssl_mode(postgres::config::SslMode::Require)
        .connect(tls(&r.cert))
}

#[test]
fn tls_scram_login_and_typed_queries() {
    let r = start("typed", 8);
    let mut c = connect(&r, "root", ROOT_PW).unwrap();
    c.batch_execute("create table t (id int primary key, name text, ok bool)")
        .unwrap();
    // Extended protocol: the driver sends binary parameters of the server-inferred types.
    let n = c
        .execute(
            "insert into t values ($1, $2, $3)",
            &[&1i64, &"alpha", &true],
        )
        .unwrap();
    assert_eq!(n, 1);
    c.execute(
        "insert into t values ($1, $2, $3)",
        &[&2i64, &None::<String>, &false],
    )
    .unwrap();
    let rows = c
        .query(
            "select id, name, ok from t where id >= $1 order by id",
            &[&1i64],
        )
        .unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].get::<_, i64>(0), 1);
    assert_eq!(
        rows[0].get::<_, Option<String>>(1).as_deref(),
        Some("alpha")
    );
    assert!(rows[0].get::<_, bool>(2));
    assert_eq!(rows[1].get::<_, Option<String>>(1), None);
    let count = c.query_one("select count(*) from t", &[]).unwrap();
    assert_eq!(count.get::<_, i64>(0), 2);
    // Simple protocol returns text.
    let msgs = c.simple_query("select id from t order by id").unwrap();
    let texts: Vec<_> = msgs
        .iter()
        .filter_map(|m| match m {
            postgres::SimpleQueryMessage::Row(r) => r.get(0).map(str::to_string),
            _ => None,
        })
        .collect();
    assert_eq!(texts, vec!["1", "2"]);
    // Prepared statement reuse.
    let stmt = c.prepare("select name from t where id = $1").unwrap();
    assert_eq!(stmt.params().len(), 1);
    for (id, want) in [(1i64, Some("alpha")), (2, None)] {
        let row = c.query_one(&stmt, &[&id]).unwrap();
        assert_eq!(row.get::<_, Option<String>>(0).as_deref(), want);
    }
}

#[test]
fn errors_carry_sqlstates_and_the_connection_survives() {
    let r = start("errors", 8);
    let mut c = connect(&r, "root", ROOT_PW).unwrap();
    c.batch_execute("create table t (id int primary key, v text not null)")
        .unwrap();
    c.execute("insert into t values ($1, $2)", &[&1i64, &"a"])
        .unwrap();
    let dup = c
        .execute("insert into t values ($1, $2)", &[&1i64, &"b"])
        .unwrap_err();
    assert_eq!(dup.code(), Some(&SqlState::UNIQUE_VIOLATION));
    let nn = c
        .batch_execute("insert into t values (2, NULL)")
        .unwrap_err();
    assert_eq!(nn.code(), Some(&SqlState::NOT_NULL_VIOLATION));
    let missing = c.batch_execute("select * from nope").unwrap_err();
    assert_eq!(missing.code(), Some(&SqlState::UNDEFINED_TABLE));
    let syntax = c.batch_execute("selec 1").unwrap_err();
    assert_eq!(syntax.code(), Some(&SqlState::SYNTAX_ERROR));
    // Still usable after errors in both protocols.
    assert_eq!(
        c.query_one("select count(*) from t", &[])
            .unwrap()
            .get::<_, i64>(0),
        1
    );
}

#[test]
fn transactions_commit_and_roll_back() {
    let r = start("tx", 8);
    let mut c = connect(&r, "root", ROOT_PW).unwrap();
    c.batch_execute("create table t (id int primary key)")
        .unwrap();
    let mut tx = c.transaction().unwrap();
    tx.execute("insert into t values ($1)", &[&1i64]).unwrap();
    assert_eq!(
        tx.query_one("select count(*) from t", &[])
            .unwrap()
            .get::<_, i64>(0),
        1
    );
    tx.commit().unwrap();
    let mut tx = c.transaction().unwrap();
    tx.execute("insert into t values ($1)", &[&2i64]).unwrap();
    tx.rollback().unwrap();
    assert_eq!(
        c.query_one("select count(*) from t", &[])
            .unwrap()
            .get::<_, i64>(0),
        1
    );
}

#[test]
fn authentication_failures_and_tenant_isolation() {
    let r = start("auth", 8);
    assert!(connect(&r, "root", "wrong password!!").is_err());
    assert!(connect(&r, "nobody", ROOT_PW).is_err());
    let mut root = connect(&r, "root", ROOT_PW).unwrap();
    root.batch_execute("create table secret (id int primary key)")
        .unwrap();
    root.execute("insert into secret values ($1)", &[&1i64])
        .unwrap();
    let mut ann = connect(&r, "ann", ANN_PW).unwrap();
    let e = ann.batch_execute("select * from secret").unwrap_err();
    assert_eq!(e.code(), Some(&SqlState::UNDEFINED_TABLE));
    ann.batch_execute("create table secret (id int primary key)")
        .unwrap();
    assert_eq!(
        ann.query_one("select count(*) from secret", &[])
            .unwrap()
            .get::<_, i64>(0),
        0
    );
}

#[test]
fn plaintext_is_refused_when_tls_is_configured() {
    let r = start("plain", 8);
    let attempt = pg_config(&r, "root", ROOT_PW)
        .ssl_mode(postgres::config::SslMode::Disable)
        .connect(NoTls);
    assert!(attempt.is_err());
}

#[test]
fn connection_limit_and_malformed_input_do_not_hurt_the_server() {
    let r = start("limits", 2);
    // Garbage and oversized packets are dropped.
    for packet in [
        vec![0xFFu8, 0xFF, 0xFF, 0xFF, 0, 3, 0, 0],
        vec![0, 0, 0, 8, 0, 9, 9, 9],
        b"GET / HTTP/1.1\r\n\r\n".to_vec(),
    ] {
        let mut s = TcpStream::connect(r.addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(&packet).unwrap();
        let mut sink = Vec::new();
        let _ = s.read_to_end(&mut sink);
    }
    let a = connect(&r, "root", ROOT_PW).unwrap();
    let b = connect(&r, "ann", ANN_PW).unwrap();
    assert!(
        connect(&r, "root", ROOT_PW).is_err(),
        "third connection exceeds the limit"
    );
    drop(a);
    std::thread::sleep(Duration::from_millis(300));
    let mut c = connect(&r, "root", ROOT_PW).unwrap();
    assert!(c
        .batch_execute("create table t (id int primary key)")
        .is_ok());
    drop((b, c));
}

#[test]
fn audit_log_records_logins_denials_and_schema_changes() {
    let r = start("audit", 8);
    assert!(connect(&r, "root", "wrong password!!").is_err());
    {
        let mut c = connect(&r, "root", ROOT_PW).unwrap();
        c.batch_execute("create table t (id int primary key)")
            .unwrap();
        c.execute("insert into t values ($1)", &[&1i64]).unwrap();
        c.batch_execute("drop table t").unwrap();
    }
    let path = std::env::temp_dir()
        .join(format!("cdb-pg-audit-{}", std::process::id()))
        .join("audit.log");
    let head = cdb_audit::verify(&path).unwrap();
    let recs = cdb_audit::read_all(&path).unwrap();
    assert_eq!(head.count as usize, recs.len());
    let events: Vec<(String, String, String)> = recs
        .iter()
        .map(|r| (r.actor.clone(), r.action.clone(), r.outcome.clone()))
        .collect();
    let has =
        |a: &str, act: &str, o: &str| events.iter().any(|e| e.0 == a && e.1 == act && e.2 == o);
    assert!(has("system", "server.start", "ok"));
    assert!(has("root", "login", "denied"));
    assert!(has("root", "login", "ok"));
    assert_eq!(recs.iter().filter(|r| r.action == "ddl").count(), 2);
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(
        !text.contains(ROOT_PW) && !text.contains("insert"),
        "no secrets or statement text in the log"
    );
}
