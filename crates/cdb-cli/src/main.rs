//! `chronosdbctl`: local key-value administration tool.
//!
//! DEVELOPMENT ONLY: the tenant is taken from the command line, which is not
//! authentication. A real deployment derives the principal from an authenticated
//! connection (CG-DOD-004); that path does not exist yet.

use cdb_auth::Principal;
use cdb_codec::Model;
use cdb_sql::Engine;
use cdb_types::TenantId;
use std::path::Path;
use std::process::ExitCode;

const USAGE: &str =
    "usage: chronosdbctl <data-dir> <tenant-id> put <id> <value> | get <id> | del <id> | checkpoint | sql <statement>";

fn run(args: &[String]) -> Result<String, String> {
    let [dir, tenant, cmd, rest @ ..] = args else {
        return Err(USAGE.into());
    };
    let tenant: u64 = tenant
        .parse()
        .map_err(|_| "tenant-id must be an integer".to_string())?;
    let principal = Principal::new(TenantId(tenant));
    let engine = Engine::open(Path::new(dir)).map_err(|e| e.to_string())?;
    let store = engine.store();
    let parse_id = |s: &String| {
        s.parse::<u64>()
            .map_err(|_| "id must be an integer".to_string())
    };
    match (cmd.as_str(), rest) {
        ("put", [id, value]) => {
            let id = parse_id(id)?;
            let (_, seq) = store
                .transact(&principal, |tx| {
                    tx.put(Model::KeyValue, id, value.as_bytes())
                })
                .map_err(|e| e.to_string())?;
            Ok(format!("committed at sequence {}", seq.0))
        }
        ("get", [id]) => {
            let snap = store.snapshot(&principal).map_err(|e| e.to_string())?;
            match snap
                .get(Model::KeyValue, parse_id(id)?)
                .map_err(|e| e.to_string())?
            {
                Some(v) => Ok(String::from_utf8_lossy(&v).into_owned()),
                None => Err("not found".into()),
            }
        }
        ("sql", [stmt]) => {
            let r = engine
                .execute(&principal, stmt)
                .map_err(|e| e.to_string())?;
            if r.columns.is_empty() {
                return Ok(format!("OK, {} row(s) affected", r.affected));
            }
            let mut out = r.columns.join("	");
            for row in &r.rows {
                let cells: Vec<String> = row.iter().map(ToString::to_string).collect();
                out.push_str(&format!(
                    "
{}",
                    cells.join("	")
                ));
            }
            Ok(out)
        }
        ("checkpoint", []) => {
            let seq = store.checkpoint().map_err(|e| e.to_string())?;
            Ok(format!("checkpoint at sequence {}", seq.0))
        }
        ("del", [id]) => {
            let id = parse_id(id)?;
            let (_, seq) = store
                .transact(&principal, |tx| tx.delete(Model::KeyValue, id))
                .map_err(|e| e.to_string())?;
            Ok(format!("committed at sequence {}", seq.0))
        }
        _ => Err(USAGE.into()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(out) => {
            println!("{out}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
