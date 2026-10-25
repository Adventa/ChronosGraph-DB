//! ChronosDB network server: TCP listener, TLS (rustls), connection limits and
//! timeouts, serving the PostgreSQL protocol subset from `cdb-pgwire`.
//!
//! Security posture (CG-SET-004): TLS is required unless plaintext is explicitly
//! allowed, and plaintext is only allowed on loopback. Authentication is
//! SCRAM-SHA-256 against `cdb-identity`; nothing is served before it succeeds.
//! TLS comes from rustls with the `ring` provider, which is **not** a FIPS 140-3
//! validated module (CG-DOD-007 unmet).

use cdb_audit::AuditLog;
use cdb_identity::Identity;
use cdb_pgwire::{read_initial, serve, Initial};
use cdb_sql::Engine;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Server settings.
#[derive(Debug, Clone)]
pub struct Config {
    /// Data directory (one server process per directory).
    pub data_dir: PathBuf,
    /// Address to listen on.
    pub listen: SocketAddr,
    /// PEM certificate chain and private key for TLS.
    pub tls: Option<(PathBuf, PathBuf)>,
    /// Allow unencrypted connections (loopback addresses only).
    pub allow_plaintext: bool,
    /// Maximum simultaneous connections.
    pub max_connections: usize,
    /// Time allowed for a client to finish startup and authentication.
    pub auth_timeout: Duration,
    /// Idle time after which a connection is dropped.
    pub idle_timeout: Duration,
}

impl Config {
    /// Defaults: loopback port 5433, TLS required, 64 connections.
    pub fn new(data_dir: PathBuf) -> Config {
        Config {
            data_dir,
            listen: SocketAddr::from(([127, 0, 0, 1], 5433)),
            tls: None,
            allow_plaintext: false,
            max_connections: 64,
            auth_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(15 * 60),
        }
    }
}

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

fn load_tls(cert: &Path, key: &Path) -> io::Result<Arc<rustls::ServerConfig>> {
    let certs = CertificateDer::pem_file_iter(cert)
        .map_err(|e| invalid(format!("cannot read certificate: {e}")))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| invalid(format!("invalid certificate: {e}")))?;
    let key = PrivateKeyDer::from_pem_file(key)
        .map_err(|e| invalid(format!("cannot read private key: {e}")))?;
    // CG-CRY-001: TLS 1.3 is the default server policy; no TLS 1.2 fallback is offered.
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(|e| invalid(format!("TLS configuration: {e}")))?
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .map_err(|e| invalid(format!("certificate and key do not match: {e}")))?;
    Ok(Arc::new(cfg))
}

/// A bound server.
pub struct Server {
    engine: Arc<Engine>,
    audit: Arc<AuditLog>,
    listener: TcpListener,
    tls: Option<Arc<rustls::ServerConfig>>,
    cfg: Config,
    stop: Arc<AtomicBool>,
    active: Arc<AtomicUsize>,
}

impl Server {
    /// Validate the configuration, open the store and bind the listener.
    pub fn bind(cfg: Config) -> io::Result<Server> {
        let tls = match &cfg.tls {
            Some((cert, key)) => Some(load_tls(cert, key)?),
            None => None,
        };
        if tls.is_none() {
            if !cfg.allow_plaintext {
                return Err(invalid(
                    "TLS is not configured; set CHRONOSDB_TLS_CERT and CHRONOSDB_TLS_KEY \
                     (or CHRONOSDB_ALLOW_PLAINTEXT=1 for a loopback-only development server)",
                ));
            }
            if !cfg.listen.ip().is_loopback() {
                return Err(invalid(
                    "plaintext connections are only allowed on a loopback address",
                ));
            }
        }
        if cfg.max_connections == 0 {
            return Err(invalid("max_connections must be at least 1"));
        }
        let engine = Engine::open(&cfg.data_dir).map_err(|e| io::Error::other(e.to_string()))?;
        // A damaged audit chain refuses to start the server (fail closed).
        let audit = AuditLog::open(&cfg.data_dir.join("audit.log"))
            .map_err(|e| io::Error::other(format!("audit log: {e}")))?;
        audit
            .record("system", "server.start", "ok", "")
            .map_err(|e| io::Error::other(format!("audit log: {e}")))?;
        let listener = TcpListener::bind(cfg.listen)?;
        listener.set_nonblocking(true)?;
        Ok(Server {
            engine: Arc::new(engine),
            audit: Arc::new(audit),
            listener,
            tls,
            cfg,
            stop: Arc::new(AtomicBool::new(false)),
            active: Arc::new(AtomicUsize::new(0)),
        })
    }

    /// The address actually bound (useful with port 0).
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Flag that makes [`Server::run`] return after in-flight connections finish.
    pub fn stop_handle(&self) -> Arc<AtomicBool> {
        self.stop.clone()
    }

    /// Accept connections until the stop flag is set, then wait up to 10 s for
    /// connections to end. Each connection runs on its own thread.
    pub fn run(&self) -> io::Result<()> {
        while !self.stop.load(Ordering::Relaxed) {
            match self.listener.accept() {
                Ok((stream, peer)) => self.spawn(stream, peer),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(e) => return Err(e),
            }
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        while self.active.load(Ordering::Relaxed) > 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(())
    }

    fn spawn(&self, stream: TcpStream, peer: SocketAddr) {
        if self.active.fetch_add(1, Ordering::SeqCst) >= self.cfg.max_connections {
            self.active.fetch_sub(1, Ordering::SeqCst);
            eprintln!("connection from {peer} refused: connection limit reached");
            let _ = self
                .audit
                .record("-", "connect", "denied", "connection limit reached");
            return;
        }
        let ctx = Ctx {
            engine: self.engine.clone(),
            audit: self.audit.clone(),
            tls: self.tls.clone(),
            cfg: self.cfg.clone(),
            stop: self.stop.clone(),
        };
        let active = self.active.clone();
        let spawned = std::thread::Builder::new()
            .name("cdb-conn".into())
            .spawn(move || {
                if let Err(e) = handle(stream, &ctx) {
                    if e.kind() != io::ErrorKind::UnexpectedEof {
                        eprintln!("connection from {peer} ended: {e}");
                    }
                }
                active.fetch_sub(1, Ordering::SeqCst);
            });
        if spawned.is_err() {
            self.active.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

struct Ctx {
    engine: Arc<Engine>,
    audit: Arc<AuditLog>,
    tls: Option<Arc<rustls::ServerConfig>>,
    cfg: Config,
    stop: Arc<AtomicBool>,
}

fn fatal<W: Write>(w: &mut W, code: &str, msg: &str) -> io::Result<()> {
    let mut body = Vec::new();
    for (k, v) in [(b'S', "FATAL"), (b'V', "FATAL"), (b'C', code), (b'M', msg)] {
        body.push(k);
        body.extend_from_slice(v.as_bytes());
        body.push(0);
    }
    body.push(0);
    let mut out = vec![b'E'];
    out.extend_from_slice(&((body.len() as u32 + 4).to_be_bytes()));
    out.extend(body);
    w.write_all(&out)?;
    w.flush()
}

fn handle(stream: TcpStream, ctx: &Ctx) -> io::Result<()> {
    // Accepted sockets may inherit the listener's non-blocking mode on some platforms.
    stream.set_nonblocking(false)?;
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(ctx.cfg.auth_timeout))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;
    let timeouts = stream.try_clone()?;
    let mut plain = stream;
    // Negotiate encryption: any number of GSS refusals, at most one SSL upgrade.
    let mut initial = read_initial(&mut plain)?;
    loop {
        match initial {
            Initial::GssRequest => {
                plain.write_all(b"N")?;
                initial = read_initial(&mut plain)?;
            }
            Initial::SslRequest => {
                let Some(cfg) = ctx.tls.clone() else {
                    plain.write_all(b"N")?;
                    initial = read_initial(&mut plain)?;
                    continue;
                };
                plain.write_all(b"S")?;
                let conn = rustls::ServerConnection::new(cfg).map_err(io::Error::other)?;
                let mut tls = rustls::StreamOwned::new(conn, plain);
                let Initial::Startup(startup) = read_initial(&mut tls)? else {
                    return Err(invalid("expected a startup message after TLS"));
                };
                timeouts.set_read_timeout(Some(ctx.cfg.idle_timeout))?;
                return run_session(&mut tls, &startup, ctx);
            }
            Initial::Cancel => return Ok(()),
            Initial::Startup(startup) => {
                if ctx.tls.is_some() && !ctx.cfg.allow_plaintext {
                    let _ = ctx.audit.record(
                        &startup.user,
                        "connect",
                        "denied",
                        "plaintext refused: TLS required",
                    );
                    return fatal(&mut plain, "28000", "connection requires SSL/TLS");
                }
                timeouts.set_read_timeout(Some(ctx.cfg.idle_timeout))?;
                return run_session(&mut plain, &startup, ctx);
            }
        }
    }
}

fn run_session<S: Read + Write>(
    stream: &mut S,
    startup: &cdb_pgwire::Startup,
    ctx: &Ctx,
) -> io::Result<()> {
    if ctx.stop.load(Ordering::Relaxed) {
        return fatal(stream, "57P01", "server is shutting down");
    }
    let identity = Identity::new(ctx.engine.store());
    serve(stream, startup, &ctx.engine, &identity, &ctx.audit)
}

/// Write a self-signed certificate and key for development into `dir`
/// (`server.crt`, `server.key`). Production deployments should use a real CA.
pub fn generate_dev_cert(dir: &Path, names: Vec<String>) -> io::Result<(PathBuf, PathBuf)> {
    std::fs::create_dir_all(dir)?;
    let ck = rcgen::generate_simple_self_signed(names).map_err(io::Error::other)?;
    let (crt, key) = (dir.join("server.crt"), dir.join("server.key"));
    std::fs::write(&crt, ck.cert.pem())?;
    std::fs::write(&key, ck.signing_key.serialize_pem())?;
    Ok((crt, key))
}
