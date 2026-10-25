//! `chronosdbctl`: local administration and query tool.
//!
//! Passwords are never taken from the command line:
//!   CHRONOSDB_PASSWORD      password of `--user`
//!   CHRONOSDB_NEW_PASSWORD  password of a user being created
//!
//! `--dev-tenant N` skips authentication and is for local development only.
//! Administrative actions and logins are written to `<dir>/audit.log`; if that
//! cannot be written the action is not performed.
//! The data directory is locked by one process: stop `chronosdb serve` first.

use cdb_audit::AuditLog;
use cdb_auth::Principal;
use cdb_identity::{Authenticated, Identity};
use cdb_sql::{ddl_kind, Engine, Value};
use cdb_types::TenantId;
use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "usage:
  chronosdbctl <dir> init-admin <user> <tenant>
  chronosdbctl <dir> (--user <name> | --dev-tenant <id>) <command>
  chronosdbctl restore <backup-dir> <new-data-dir>     (offline, needs filesystem access only)
  chronosdbctl verify-backup <backup-dir>
commands:
  sql \"<statement>\" [param ...]   ($1, $2 ... ; integers, true/false, null, else text)
  user-add <name> <tenant> [--admin]   (admin only)
  user-del <name>                      (admin only)
  checkpoint                           (admin only)
  backup <new-dir>                     (admin only)
  audit-verify | audit-export          (admin only)";

fn env_secret(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|_| format!("set {name} in the environment"))
}

fn parse_param(s: &str) -> Value {
    if let Ok(i) = s.parse::<i64>() {
        Value::Int(i)
    } else {
        match s {
            "true" => Value::Bool(true),
            "false" => Value::Bool(false),
            "null" => Value::Null,
            _ => Value::Text(s.to_string()),
        }
    }
}

fn render(r: &cdb_sql::QueryResult) -> String {
    if r.columns.is_empty() {
        return format!("OK, {} row(s) affected", r.affected);
    }
    let mut out = r.columns.join("\t");
    for row in &r.rows {
        let cells: Vec<String> = row.iter().map(ToString::to_string).collect();
        out.push('\n');
        out.push_str(&cells.join("\t"));
    }
    out
}

struct Caller {
    name: String,
    principal: Principal,
    auth: Option<Authenticated>,
}

impl Caller {
    fn require_admin(&self) -> Result<&Authenticated, String> {
        match &self.auth {
            Some(a) if a.is_admin() => Ok(a),
            _ => Err("administrator privileges required".into()),
        }
    }
}

fn offline(args: &[String]) -> Option<Result<String, String>> {
    match args {
        [c, backup, dest] if c == "restore" => Some(
            cdb_storage::restore_backup(Path::new(backup), Path::new(dest))
                .map_err(|e| e.to_string())
                .and_then(|info| {
                    let log = AuditLog::open(&Path::new(dest).join("audit.log"))
                        .map_err(|e| e.to_string())?;
                    log.record(
                        "system",
                        "restore",
                        "ok",
                        &format!("sequence {}", info.seq.0),
                    )
                    .map_err(|e| e.to_string())?;
                    Ok(format!(
                        "restored {} keys at sequence {} into {dest}",
                        info.entries, info.seq.0
                    ))
                }),
        ),
        [c, backup] if c == "verify-backup" => Some(
            cdb_storage::verify_backup(Path::new(backup))
                .map(|i| {
                    format!(
                        "backup OK: sequence {}, {} keys, sha256 {}",
                        i.seq.0, i.entries, i.sha256
                    )
                })
                .map_err(|e| e.to_string()),
        ),
        _ => None,
    }
}

fn run(args: &[String]) -> Result<String, String> {
    if let Some(r) = offline(args) {
        return r;
    }
    let e = |e: cdb_types::Error| e.to_string();
    let [dir, rest @ ..] = args else {
        return Err(USAGE.into());
    };
    let engine = Engine::open(Path::new(dir)).map_err(e)?;
    let audit = AuditLog::open(&Path::new(dir).join("audit.log")).map_err(e)?;
    let identity = Identity::new(engine.store());

    let (caller, cmd): (Caller, &[String]) = match rest {
        [c, user, tenant] if c == "init-admin" => {
            let tenant: u64 = tenant.parse().map_err(|_| "tenant must be an integer")?;
            audit
                .record("system", "user.bootstrap", "ok", user)
                .map_err(e)?;
            identity
                .bootstrap_admin(user, &env_secret("CHRONOSDB_NEW_PASSWORD")?, tenant)
                .map_err(e)?;
            return Ok(format!("administrator {user} created for tenant {tenant}"));
        }
        [flag, user, cmd @ ..] if flag == "--user" => {
            let auth = match identity.authenticate(user, &env_secret("CHRONOSDB_PASSWORD")?) {
                Ok(a) => a,
                Err(err) => {
                    let _ = audit.record(user, "login", "denied", "chronosdbctl");
                    return Err(err.to_string());
                }
            };
            audit
                .record(user, "login", "ok", "chronosdbctl")
                .map_err(e)?;
            (
                Caller {
                    name: user.clone(),
                    principal: auth.principal(),
                    auth: Some(auth),
                },
                cmd,
            )
        }
        [flag, tenant, cmd @ ..] if flag == "--dev-tenant" => {
            let tenant: u64 = tenant.parse().map_err(|_| "tenant must be an integer")?;
            eprintln!("warning: --dev-tenant is unauthenticated and for development only");
            (
                Caller {
                    name: format!("dev-tenant-{tenant}"),
                    principal: Principal::new(TenantId(tenant)),
                    auth: None,
                },
                cmd,
            )
        }
        _ => return Err(USAGE.into()),
    };
    let actor = caller.name.as_str();

    match cmd {
        [c, stmt, params @ ..] if c == "sql" => {
            if let Some(kind) = ddl_kind(stmt) {
                audit.record(actor, "ddl", "ok", kind).map_err(e)?;
            }
            let params: Vec<Value> = params.iter().map(|p| parse_param(p)).collect();
            let r = engine
                .execute_with(&caller.principal, stmt, &params)
                .map_err(e)?;
            Ok(render(&r))
        }
        [c, name, tenant, flags @ ..] if c == "user-add" => {
            let admin = caller.require_admin()?;
            let tenant: u64 = tenant.parse().map_err(|_| "tenant must be an integer")?;
            let make_admin = flags.iter().any(|f| f == "--admin");
            audit
                .record(
                    actor,
                    "user.create",
                    "ok",
                    &format!(
                        "{name} tenant {tenant}{}",
                        if make_admin { " admin" } else { "" }
                    ),
                )
                .map_err(e)?;
            identity
                .create_user(
                    admin,
                    name,
                    &env_secret("CHRONOSDB_NEW_PASSWORD")?,
                    tenant,
                    make_admin,
                )
                .map_err(e)?;
            Ok(format!("user {name} created"))
        }
        [c, name] if c == "user-del" => {
            let admin = caller.require_admin()?;
            audit.record(actor, "user.delete", "ok", name).map_err(e)?;
            identity.delete_user(admin, name).map_err(e)?;
            Ok(format!("user {name} deleted"))
        }
        [c] if c == "checkpoint" => {
            caller.require_admin()?;
            audit.record(actor, "checkpoint", "ok", "").map_err(e)?;
            let seq = engine.store().checkpoint().map_err(e)?;
            Ok(format!("checkpoint at sequence {}", seq.0))
        }
        [c, dest] if c == "backup" => {
            caller.require_admin()?;
            audit.record(actor, "backup", "ok", "started").map_err(e)?;
            let info = engine.store().backup(Path::new(dest)).map_err(e)?;
            audit
                .record(
                    actor,
                    "backup",
                    "ok",
                    &format!("sequence {} complete", info.seq.0),
                )
                .map_err(e)?;
            Ok(format!(
                "backup of {} keys at sequence {} written to {dest} (unencrypted; sha256 {})",
                info.entries, info.seq.0, info.sha256
            ))
        }
        [c] if c == "audit-verify" => {
            caller.require_admin()?;
            let head = cdb_audit::verify(&Path::new(dir).join("audit.log")).map_err(e)?;
            Ok(format!(
                "audit chain OK: {} records, head {} (store this outside the data directory to detect truncation)",
                head.count, head.hash
            ))
        }
        [c] if c == "audit-export" => {
            caller.require_admin()?;
            let recs = cdb_audit::read_all(&Path::new(dir).join("audit.log")).map_err(e)?;
            Ok(recs
                .iter()
                .map(|r| {
                    format!(
                        "{}\t{}\t{}\t{}\t{}\t{}\t{}",
                        r.seq, r.unix_ms, r.actor, r.action, r.outcome, r.detail, r.hash
                    )
                })
                .collect::<Vec<_>>()
                .join("\n"))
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
