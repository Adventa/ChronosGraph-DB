//! `chronosdb`: the ChronosDB server.
//!
//! chronosdb serve                 run the server
//! chronosdb gen-cert <dir> [name] write a self-signed development certificate
//!
//! Configuration (environment):
//!   CHRONOSDB_DATA_DIR         data directory (required for `serve`)
//!   CHRONOSDB_LISTEN           listen address, default 127.0.0.1:5433
//!   CHRONOSDB_TLS_CERT / _KEY  PEM files; TLS is required unless plaintext is allowed
//!   CHRONOSDB_ALLOW_PLAINTEXT  `1` permits unencrypted loopback connections
//!   CHRONOSDB_MAX_CONNECTIONS  default 64

use cdb_server::{generate_dev_cert, Config, Server};
use std::path::PathBuf;
use std::process::ExitCode;

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn config_from_env() -> Result<Config, String> {
    let dir = env("CHRONOSDB_DATA_DIR").ok_or("set CHRONOSDB_DATA_DIR")?;
    let mut cfg = Config::new(PathBuf::from(dir));
    if let Some(l) = env("CHRONOSDB_LISTEN") {
        cfg.listen = l
            .parse()
            .map_err(|_| format!("invalid CHRONOSDB_LISTEN {l:?}"))?;
    }
    match (env("CHRONOSDB_TLS_CERT"), env("CHRONOSDB_TLS_KEY")) {
        (Some(c), Some(k)) => cfg.tls = Some((PathBuf::from(c), PathBuf::from(k))),
        (None, None) => {}
        _ => return Err("set both CHRONOSDB_TLS_CERT and CHRONOSDB_TLS_KEY".into()),
    }
    cfg.allow_plaintext = env("CHRONOSDB_ALLOW_PLAINTEXT").as_deref() == Some("1");
    if let Some(n) = env("CHRONOSDB_MAX_CONNECTIONS") {
        cfg.max_connections = n.parse().map_err(|_| "invalid CHRONOSDB_MAX_CONNECTIONS")?;
    }
    Ok(cfg)
}

fn run(args: &[String]) -> Result<(), String> {
    match args {
        [c] if c == "serve" => {
            let server = Server::bind(config_from_env()?).map_err(|e| e.to_string())?;
            let addr = server.local_addr().map_err(|e| e.to_string())?;
            eprintln!("chronosdb listening on {addr}");
            server.run().map_err(|e| e.to_string())
        }
        [c, dir, names @ ..] if c == "gen-cert" => {
            let names = if names.is_empty() {
                vec!["localhost".to_string(), "127.0.0.1".to_string()]
            } else {
                names.to_vec()
            };
            let (crt, key) =
                generate_dev_cert(&PathBuf::from(dir), names).map_err(|e| e.to_string())?;
            println!("wrote {} and {}", crt.display(), key.display());
            Ok(())
        }
        _ => Err("usage: chronosdb serve | chronosdb gen-cert <dir> [name ...]".into()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
