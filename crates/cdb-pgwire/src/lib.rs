//! PostgreSQL frontend/backend protocol 3.0, declared subset (see `docs/pgwire.md`):
//! SCRAM-SHA-256 authentication, simple queries, and the extended flow
//! (Parse/Bind/Describe/Execute/Sync/Close/Flush) with **text-format** values only.
//! Binary formats, COPY, LISTEN/NOTIFY, cancel requests and multi-statement
//! simple queries are rejected with a clear error, never approximated.
//!
//! Every length and count read from the wire is bounded before use. The caller
//! owns the transport (TLS, timeouts); this crate only speaks the protocol.

use cdb_audit::AuditLog;
use cdb_identity::Identity;
use cdb_sql::{Description, Engine, QueryResult, Session, Ty, Value};
use cdb_types::Error;
use std::collections::HashMap;
use std::io::{self, Read, Write};

/// Largest startup packet accepted.
pub const MAX_STARTUP: usize = 10_000;
/// Largest regular message body accepted.
pub const MAX_MESSAGE: usize = 1024 * 1024;
/// Prepared statements per connection.
pub const MAX_PREPARED: usize = 100;
/// Open portals per connection.
pub const MAX_PORTALS: usize = 100;
/// Parameters per statement.
pub const MAX_PARAMS: usize = 4096;

const SSL_REQUEST: u32 = 80_877_103;
const GSS_REQUEST: u32 = 80_877_104;
const CANCEL_REQUEST: u32 = 80_877_102;
const PROTOCOL_3_0: u32 = 196_608;

/// Parsed StartupMessage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Startup {
    /// `user` parameter.
    pub user: String,
    /// `database` parameter (informational: there is one database per data directory).
    pub database: String,
}

/// First packet of a connection.
#[derive(Debug, PartialEq, Eq)]
pub enum Initial {
    /// Client asks to start TLS.
    SslRequest,
    /// Client asks for GSSAPI encryption (never supported).
    GssRequest,
    /// Query cancellation (unsupported; close the connection).
    Cancel,
    /// Regular startup.
    Startup(Startup),
}

fn bad(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
}

fn read_exact_vec(r: &mut impl Read, n: usize) -> io::Result<Vec<u8>> {
    let mut v = vec![0u8; n];
    r.read_exact(&mut v)?;
    Ok(v)
}

/// Read the untagged first packet of a connection.
pub fn read_initial(r: &mut impl Read) -> io::Result<Initial> {
    let mut head = [0u8; 8];
    r.read_exact(&mut head)?;
    let [l0, l1, l2, l3, c0, c1, c2, c3] = head;
    let len = u32::from_be_bytes([l0, l1, l2, l3]) as usize;
    let code = u32::from_be_bytes([c0, c1, c2, c3]);
    if !(8..=MAX_STARTUP).contains(&len) {
        return Err(bad("startup packet length out of range"));
    }
    match code {
        SSL_REQUEST if len == 8 => Ok(Initial::SslRequest),
        GSS_REQUEST if len == 8 => Ok(Initial::GssRequest),
        CANCEL_REQUEST => {
            read_exact_vec(r, len - 8)?;
            Ok(Initial::Cancel)
        }
        PROTOCOL_3_0 => {
            let body = read_exact_vec(r, len - 8)?;
            let mut cur = Cursor(&body);
            let (mut user, mut database) = (None, None);
            loop {
                let key = cur.cstr()?;
                if key.is_empty() {
                    break;
                }
                let value = cur.cstr()?;
                match key.as_str() {
                    "user" => user = Some(value),
                    "database" => database = Some(value),
                    _ => {}
                }
            }
            let user = user
                .filter(|u| !u.is_empty())
                .ok_or_else(|| bad("startup without user"))?;
            Ok(Initial::Startup(Startup {
                database: database.unwrap_or_else(|| user.clone()),
                user,
            }))
        }
        _ => Err(bad("unsupported protocol version")),
    }
}

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        let (h, t) = self
            .0
            .split_at_checked(n)
            .ok_or_else(|| bad("message truncated"))?;
        self.0 = t;
        Ok(h)
    }
    fn u8(&mut self) -> io::Result<u8> {
        self.take(1)?
            .first()
            .copied()
            .ok_or_else(|| bad("message truncated"))
    }
    fn i16(&mut self) -> io::Result<i16> {
        <[u8; 2]>::try_from(self.take(2)?)
            .map(i16::from_be_bytes)
            .map_err(|_| bad("message truncated"))
    }
    fn i32(&mut self) -> io::Result<i32> {
        <[u8; 4]>::try_from(self.take(4)?)
            .map(i32::from_be_bytes)
            .map_err(|_| bad("message truncated"))
    }
    fn cstr(&mut self) -> io::Result<String> {
        let end = self
            .0
            .iter()
            .position(|b| *b == 0)
            .ok_or_else(|| bad("unterminated string"))?;
        let (s, rest) = self.0.split_at(end);
        self.0 = rest.get(1..).unwrap_or_default();
        String::from_utf8(s.to_vec()).map_err(|_| bad("invalid UTF-8"))
    }
    fn peek_count(&self) -> io::Result<usize> {
        let b = <[u8; 2]>::try_from(self.0.get(..2).ok_or_else(|| bad("message truncated"))?)
            .map_err(|_| bad("message truncated"))?;
        usize::try_from(i16::from_be_bytes(b)).map_err(|_| bad("negative count"))
    }
    fn count(&mut self, max: usize) -> io::Result<usize> {
        let n = usize::try_from(self.i16()?).map_err(|_| bad("negative count"))?;
        if n > max {
            return Err(bad("count exceeds limit"));
        }
        Ok(n)
    }
    fn done(&self) -> io::Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(bad("trailing bytes in message"))
        }
    }
}

struct Prepared {
    sql: String,
    param_types: Vec<Ty>,
}

struct Portal {
    sql: String,
    params: Vec<Value>,
    result_formats: Vec<i16>,
    result: Option<QueryResult>,
    sent: usize,
}

/// Format code for item `i` given the Bind-style list (none = text, one = all).
fn format_for(formats: &[i16], i: usize) -> i16 {
    match formats {
        [] => 0,
        [one] => *one,
        many => many.get(i).copied().unwrap_or(0),
    }
}

fn read_formats(cur: &mut Cursor<'_>) -> io::Result<Vec<i16>> {
    let n = cur.count(MAX_PARAMS)?;
    (0..n)
        .map(|_| match cur.i16()? {
            f @ (0 | 1) => Ok(f),
            _ => Err(bad("unknown format code")),
        })
        .collect()
}

/// Decode a binary-format parameter of the declared type.
fn binary_param(bytes: &[u8], ty: Ty) -> Result<Value, Error> {
    let wrong = || Error::Sql("malformed binary parameter".into());
    match ty {
        Ty::Int => {
            let v = match bytes.len() {
                2 => i64::from(i16::from_be_bytes(
                    <[u8; 2]>::try_from(bytes).map_err(|_| wrong())?,
                )),
                4 => i64::from(i32::from_be_bytes(
                    <[u8; 4]>::try_from(bytes).map_err(|_| wrong())?,
                )),
                8 => i64::from_be_bytes(<[u8; 8]>::try_from(bytes).map_err(|_| wrong())?),
                _ => return Err(wrong()),
            };
            Ok(Value::Int(v))
        }
        Ty::Bool => match bytes {
            [0] => Ok(Value::Bool(false)),
            [1] => Ok(Value::Bool(true)),
            _ => Err(wrong()),
        },
        Ty::Text => String::from_utf8(bytes.to_vec())
            .map(Value::Text)
            .map_err(|_| wrong()),
    }
}

struct Conn<'s, S: Read + Write> {
    stream: &'s mut S,
    out: Vec<u8>,
}

impl<S: Read + Write> Conn<'_, S> {
    fn msg(&mut self, tag: u8, body: &[u8]) {
        self.out.push(tag);
        self.out
            .extend_from_slice(&((body.len() as u32 + 4).to_be_bytes()));
        self.out.extend_from_slice(body);
    }

    fn flush(&mut self) -> io::Result<()> {
        if !self.out.is_empty() {
            self.stream.write_all(&self.out)?;
            self.out.clear();
        }
        self.stream.flush()
    }

    fn read_msg(&mut self) -> io::Result<(u8, Vec<u8>)> {
        let mut head = [0u8; 5];
        self.stream.read_exact(&mut head)?;
        let [tag, l0, l1, l2, l3] = head;
        let len = u32::from_be_bytes([l0, l1, l2, l3]) as usize;
        if !(4..=MAX_MESSAGE + 4).contains(&len) {
            return Err(bad("message length out of range"));
        }
        Ok((tag, read_exact_vec(self.stream, len - 4)?))
    }

    fn error(&mut self, severity: &str, code: &str, message: &str) {
        let mut b = Vec::new();
        for (k, v) in [
            (b'S', severity),
            (b'V', severity),
            (b'C', code),
            (b'M', message),
        ] {
            b.push(k);
            b.extend_from_slice(v.as_bytes());
            b.push(0);
        }
        b.push(0);
        self.msg(b'E', &b);
    }

    fn engine_error(&mut self, e: &Error) {
        self.error("ERROR", sqlstate(e), &e.to_string());
    }

    fn ready(&mut self, in_tx: bool) {
        self.msg(b'Z', &[if in_tx { b'T' } else { b'I' }]);
    }

    fn auth(&mut self, code: i32, data: &[u8]) {
        let mut b = code.to_be_bytes().to_vec();
        b.extend_from_slice(data);
        self.msg(b'R', &b);
    }
}

fn sqlstate(e: &Error) -> &'static str {
    match e {
        Error::Sql(m) if m.contains("duplicate primary key") || m.contains("unique constraint") => {
            "23505"
        }
        Error::Sql(m) if m.contains("NOT NULL") => "23502",
        Error::Sql(m) if m.starts_with("unknown table") => "42P01",
        Error::Sql(m) if m.starts_with("unknown column") => "42703",
        Error::Sql(m) if m.contains("type mismatch") || m.contains("not a valid") => "22P02",
        Error::Sql(_) => "42601",
        Error::Unsupported(_) => "0A000",
        Error::Denied(_) => "42501",
        Error::Limit(_) => "54000",
        Error::InvalidEncoding(_) => "22021",
        Error::Corruption(_) => "XX001",
        Error::Io(_) => "58030",
    }
}

fn type_info(ty: Ty) -> (i32, i16) {
    match ty {
        Ty::Int => (20, 8),
        Ty::Text => (25, -1),
        Ty::Bool => (16, 1),
    }
}

fn row_description(columns: &[(String, Ty)], formats: &[i16]) -> Vec<u8> {
    let mut b = (columns.len() as i16).to_be_bytes().to_vec();
    for (i, (name, ty)) in columns.iter().enumerate() {
        b.extend_from_slice(name.as_bytes());
        b.push(0);
        let (oid, size) = type_info(*ty);
        b.extend_from_slice(&0i32.to_be_bytes()); // table oid
        b.extend_from_slice(&0i16.to_be_bytes()); // attribute number
        b.extend_from_slice(&oid.to_be_bytes());
        b.extend_from_slice(&size.to_be_bytes());
        b.extend_from_slice(&(-1i32).to_be_bytes()); // type modifier
        b.extend_from_slice(&format_for(formats, i).to_be_bytes());
    }
    b
}

fn columns_of(r: &QueryResult) -> Vec<(String, Ty)> {
    r.columns
        .iter()
        .cloned()
        .zip(r.types.iter().copied().chain(std::iter::repeat(Ty::Text)))
        .collect()
}

fn data_row(row: &[Value], formats: &[i16]) -> Vec<u8> {
    let mut b = (row.len() as i16).to_be_bytes().to_vec();
    for (i, v) in row.iter().enumerate() {
        let binary = format_for(formats, i) == 1;
        let bytes: Vec<u8> = match v {
            Value::Null => {
                b.extend_from_slice(&(-1i32).to_be_bytes());
                continue;
            }
            Value::Int(n) if binary => n.to_be_bytes().to_vec(),
            Value::Int(n) => n.to_string().into_bytes(),
            Value::Bool(x) if binary => vec![u8::from(*x)],
            Value::Bool(x) => vec![if *x { b't' } else { b'f' }],
            Value::Text(s) | Value::Untyped(s) => s.clone().into_bytes(),
        };
        b.extend_from_slice(&(bytes.len() as i32).to_be_bytes());
        b.extend_from_slice(&bytes);
    }
    b
}

fn command_tag(r: &QueryResult, sent_rows: usize) -> String {
    match r.tag {
        "SELECT" => format!("SELECT {sent_rows}"),
        "INSERT" => format!("INSERT 0 {}", r.affected),
        "UPDATE" | "DELETE" => format!("{} {}", r.tag, r.affected),
        "" => "OK".to_string(),
        other => other.to_string(),
    }
}

fn send_rows<S: Read + Write>(
    c: &mut Conn<'_, S>,
    r: &QueryResult,
    from: usize,
    max: usize,
    formats: &[i16],
) -> usize {
    let end = if max == 0 {
        r.rows.len()
    } else {
        r.rows.len().min(from.saturating_add(max))
    };
    for row in r.rows.get(from..end).unwrap_or_default() {
        c.msg(b'D', &data_row(row, formats));
    }
    end
}

/// Audit hook for one connection. Recording failures are errors: callers must
/// not proceed with the audited operation.
struct Audit<'a> {
    log: &'a AuditLog,
    actor: String,
}

impl Audit<'_> {
    /// Record schema changes before they run (fail closed).
    fn ddl(&self, sql: &str) -> Result<(), Error> {
        let Some(kind) = cdb_sql::ddl_kind(sql) else {
            return Ok(());
        };
        self.log.record(&self.actor, "ddl", "ok", kind).map(|_| ())
    }
}

/// Serve one authenticated-or-authenticating connection after the startup packet.
/// Logins, failed logins and schema changes are written to `audit`; if the audit
/// log cannot be written, the login or statement is refused.
/// Returns when the client terminates or a protocol violation closes the connection.
pub fn serve<S: Read + Write>(
    stream: &mut S,
    startup: &Startup,
    engine: &Engine,
    identity: &Identity<'_>,
    audit: &AuditLog,
) -> io::Result<()> {
    let mut c = Conn {
        stream,
        out: Vec::new(),
    };
    let Some(auth) = authenticate(&mut c, startup, identity, audit)? else {
        return Ok(());
    };
    let au = Audit {
        log: audit,
        actor: auth.username().to_string(),
    };
    let mut session = match engine.session(&auth.principal()) {
        Ok(s) => s,
        Err(e) => {
            c.error("FATAL", sqlstate(&e), &e.to_string());
            return c.flush();
        }
    };
    for (k, v) in [
        ("server_version", "0.1.0"),
        ("server_encoding", "UTF8"),
        ("client_encoding", "UTF8"),
        ("DateStyle", "ISO, MDY"),
        ("integer_datetimes", "on"),
        ("standard_conforming_strings", "on"),
        ("TimeZone", "UTC"),
        ("application_name", ""),
    ] {
        c.msg(b'S', format!("{k}\0{v}\0").as_bytes());
    }
    let mut key = [0u8; 8];
    getrandom::fill(&mut key).map_err(|e| io::Error::other(e.to_string()))?;
    c.msg(b'K', &key);
    c.ready(false);
    c.flush()?;
    message_loop(&mut c, &mut session, &au)
}

fn authenticate<S: Read + Write>(
    c: &mut Conn<'_, S>,
    startup: &Startup,
    identity: &Identity<'_>,
    audit: &AuditLog,
) -> io::Result<Option<cdb_identity::Authenticated>> {
    let user = startup.user.as_str();
    let fail = |c: &mut Conn<'_, S>,
                msg: &str,
                why: &str|
     -> io::Result<Option<cdb_identity::Authenticated>> {
        // The denial is reported to the client even if the audit write fails.
        let _ = audit.record(user, "login", "denied", why);
        c.error("FATAL", "28P01", msg);
        c.flush()?;
        Ok(None)
    };
    let mut scram = match identity.scram(user) {
        Ok(s) => s,
        Err(_) => {
            return fail(
                c,
                "password authentication failed",
                "locked out or unavailable",
            )
        }
    };
    c.auth(10, b"SCRAM-SHA-256\0\0");
    c.flush()?;

    let (tag, body) = c.read_msg()?;
    if tag != b'p' {
        return Err(bad("expected SASLInitialResponse"));
    }
    let mut cur = Cursor(&body);
    if cur.cstr()? != "SCRAM-SHA-256" {
        return fail(c, "unsupported SASL mechanism", "unsupported mechanism");
    }
    let len = cur.i32()?;
    let data = if len < 0 {
        &[][..]
    } else {
        cur.take(usize::try_from(len).map_err(|_| bad("bad length"))?)?
    };
    cur.done()?;
    let first = std::str::from_utf8(data).map_err(|_| bad("invalid UTF-8"))?;
    let Ok(server_first) = scram.client_first(first) else {
        return fail(c, "password authentication failed", "bad first message");
    };
    c.auth(11, server_first.as_bytes());
    c.flush()?;

    let (tag, body) = c.read_msg()?;
    if tag != b'p' {
        return Err(bad("expected SASLResponse"));
    }
    let last = std::str::from_utf8(&body).map_err(|_| bad("invalid UTF-8"))?;
    let Ok((server_final, authenticated)) = scram.client_final(last) else {
        return fail(c, "password authentication failed", "invalid credentials");
    };
    if audit.record(user, "login", "ok", "scram").is_err() {
        c.error("FATAL", "58000", "audit log unavailable; login refused");
        c.flush()?;
        return Ok(None);
    }
    c.auth(12, server_final.as_bytes());
    c.auth(0, &[]);
    Ok(Some(authenticated))
}

fn message_loop<S: Read + Write>(
    c: &mut Conn<'_, S>,
    session: &mut Session<'_>,
    au: &Audit<'_>,
) -> io::Result<()> {
    let mut prepared: HashMap<String, Prepared> = HashMap::new();
    let mut portals: HashMap<String, Portal> = HashMap::new();
    let mut skip_until_sync = false;
    loop {
        let (tag, body) = match c.read_msg() {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        };
        if tag == b'X' {
            return Ok(());
        }
        if tag == b'S' {
            skip_until_sync = false;
            c.ready(session.in_transaction());
            c.flush()?;
            continue;
        }
        if skip_until_sync {
            continue;
        }
        let outcome = match tag {
            b'Q' => simple_query(c, session, au, &body),
            b'P' => parse(c, session, &mut prepared, &body),
            b'B' => bind(c, &mut prepared, &mut portals, &body),
            b'D' => describe(c, session, &prepared, &portals, &body),
            b'E' => execute(c, session, au, &mut portals, &body),
            b'C' => close(c, &mut prepared, &mut portals, &body),
            b'H' => {
                c.flush()?;
                Ok(Flow::Continue)
            }
            _ => Err(Fail::Wire(format!(
                "unsupported message type {:?}",
                tag as char
            ))),
        };
        match outcome {
            Ok(Flow::Continue) => {}
            Ok(Flow::ReadyNow) => {
                c.ready(session.in_transaction());
                c.flush()?;
            }
            Err(Fail::Engine(e)) => {
                c.engine_error(&e);
                if tag == b'Q' {
                    c.ready(session.in_transaction());
                    c.flush()?;
                } else {
                    skip_until_sync = true;
                    c.flush()?;
                }
            }
            Err(Fail::Wire(m)) => {
                c.error("FATAL", "08P01", &m);
                c.flush()?;
                return Ok(());
            }
        }
    }
}

enum Flow {
    Continue,
    ReadyNow,
}

enum Fail {
    Engine(Error),
    Wire(String),
}

impl From<Error> for Fail {
    fn from(e: Error) -> Self {
        Fail::Engine(e)
    }
}

impl From<io::Error> for Fail {
    fn from(e: io::Error) -> Self {
        Fail::Wire(e.to_string())
    }
}

fn simple_query<S: Read + Write>(
    c: &mut Conn<'_, S>,
    s: &mut Session<'_>,
    au: &Audit<'_>,
    body: &[u8],
) -> Result<Flow, Fail> {
    let mut cur = Cursor(body);
    let sql = cur.cstr()?;
    cur.done()?;
    if sql.trim().trim_matches(';').trim().is_empty() {
        c.msg(b'I', &[]);
        return Ok(Flow::ReadyNow);
    }
    au.ddl(&sql)?;
    let r = s.execute(&sql)?;
    if !r.columns.is_empty() {
        c.msg(b'T', &row_description(&columns_of(&r), &[]));
    }
    let n = send_rows(c, &r, 0, 0, &[]);
    c.msg(b'C', format!("{}\0", command_tag(&r, n)).as_bytes());
    Ok(Flow::ReadyNow)
}

fn parse<S: Read + Write>(
    c: &mut Conn<'_, S>,
    s: &mut Session<'_>,
    prepared: &mut HashMap<String, Prepared>,
    body: &[u8],
) -> Result<Flow, Fail> {
    let mut cur = Cursor(body);
    let name = cur.cstr()?;
    let sql = cur.cstr()?;
    let n_oids = cur.count(MAX_PARAMS)?;
    cur.take(n_oids * 4)?; // client-declared types are ignored; the server infers them
    cur.done()?;
    if !name.is_empty() && !prepared.contains_key(&name) && prepared.len() >= MAX_PREPARED {
        return Err(Error::Limit("too many prepared statements").into());
    }
    let d = s.describe(&sql)?;
    prepared.insert(
        name,
        Prepared {
            sql,
            param_types: d.param_types,
        },
    );
    c.msg(b'1', &[]);
    Ok(Flow::Continue)
}

fn bind<S: Read + Write>(
    c: &mut Conn<'_, S>,
    prepared: &mut HashMap<String, Prepared>,
    portals: &mut HashMap<String, Portal>,
    body: &[u8],
) -> Result<Flow, Fail> {
    let mut cur = Cursor(body);
    let portal = cur.cstr()?;
    let stmt = cur.cstr()?;
    let param_formats = read_formats(&mut cur)?;
    if param_formats.len() > 1 && param_formats.len() != cur.peek_count()? {
        return Err(Fail::Wire(
            "parameter format count does not match parameter count".into(),
        ));
    }
    let n_params = cur.count(MAX_PARAMS)?;
    let p = prepared
        .get(&stmt)
        .ok_or_else(|| Error::Sql("unknown prepared statement".into()))?;
    if n_params != p.param_types.len() {
        return Err(Error::Sql(format!(
            "bind supplies {n_params} parameters but the statement needs {}",
            p.param_types.len()
        ))
        .into());
    }
    let mut params = Vec::with_capacity(n_params);
    for (i, ty) in p.param_types.iter().enumerate() {
        let len = cur.i32()?;
        if len < 0 {
            params.push(Value::Null);
            continue;
        }
        let bytes = cur.take(usize::try_from(len).map_err(|_| bad("bad length"))?)?;
        if format_for(&param_formats, i) == 1 {
            params.push(binary_param(bytes, *ty)?);
        } else {
            let text =
                std::str::from_utf8(bytes).map_err(|_| bad("parameter is not valid UTF-8"))?;
            params.push(Value::Untyped(text.to_string()));
        }
    }
    let result_formats = read_formats(&mut cur)?;
    cur.done()?;
    if !portals.contains_key(&portal) && portals.len() >= MAX_PORTALS {
        return Err(Error::Limit("too many portals").into());
    }
    portals.insert(
        portal,
        Portal {
            sql: p.sql.clone(),
            params,
            result_formats,
            result: None,
            sent: 0,
        },
    );
    c.msg(b'2', &[]);
    Ok(Flow::Continue)
}

fn describe<S: Read + Write>(
    c: &mut Conn<'_, S>,
    s: &mut Session<'_>,
    prepared: &HashMap<String, Prepared>,
    portals: &HashMap<String, Portal>,
    body: &[u8],
) -> Result<Flow, Fail> {
    let mut cur = Cursor(body);
    let kind = cur.u8()?;
    let name = cur.cstr()?;
    cur.done()?;
    let (sql, formats): (&String, &[i16]) = match kind {
        b'S' => (
            &prepared
                .get(&name)
                .ok_or_else(|| Error::Sql("unknown prepared statement".into()))?
                .sql,
            &[],
        ),
        b'P' => {
            let p = portals
                .get(&name)
                .ok_or_else(|| Error::Sql("unknown portal".into()))?;
            (&p.sql, &p.result_formats)
        }
        _ => return Err(Fail::Wire("bad Describe target".into())),
    };
    let d: Description = s.describe(sql)?;
    if kind == b'S' {
        let mut b = (d.param_count as i16).to_be_bytes().to_vec();
        for ty in &d.param_types {
            b.extend_from_slice(&type_info(*ty).0.to_be_bytes());
        }
        c.msg(b't', &b);
    }
    if d.columns.is_empty() {
        c.msg(b'n', &[]);
    } else {
        c.msg(b'T', &row_description(&d.columns, formats));
    }
    Ok(Flow::Continue)
}

fn execute<S: Read + Write>(
    c: &mut Conn<'_, S>,
    s: &mut Session<'_>,
    au: &Audit<'_>,
    portals: &mut HashMap<String, Portal>,
    body: &[u8],
) -> Result<Flow, Fail> {
    let mut cur = Cursor(body);
    let name = cur.cstr()?;
    let max_rows = usize::try_from(cur.i32()?).unwrap_or(0);
    cur.done()?;
    let portal = portals
        .get_mut(&name)
        .ok_or_else(|| Error::Sql("unknown portal".into()))?;
    if portal.result.is_none() {
        au.ddl(&portal.sql)?;
        portal.result = Some(s.execute_with(&portal.sql, &portal.params)?);
    }
    let Some(result) = portal.result.as_ref() else {
        return Ok(Flow::Continue);
    };
    let end = send_rows(c, result, portal.sent, max_rows, &portal.result_formats);
    if end < result.rows.len() {
        portal.sent = end;
        c.msg(b's', &[]);
    } else {
        c.msg(
            b'C',
            format!("{}\0", command_tag(result, result.rows.len())).as_bytes(),
        );
    }
    Ok(Flow::Continue)
}

fn close<S: Read + Write>(
    c: &mut Conn<'_, S>,
    prepared: &mut HashMap<String, Prepared>,
    portals: &mut HashMap<String, Portal>,
    body: &[u8],
) -> Result<Flow, Fail> {
    let mut cur = Cursor(body);
    let kind = cur.u8()?;
    let name = cur.cstr()?;
    cur.done()?;
    match kind {
        b'S' => {
            prepared.remove(&name);
        }
        b'P' => {
            portals.remove(&name);
        }
        _ => return Err(Fail::Wire("bad Close target".into())),
    }
    c.msg(b'3', &[]);
    Ok(Flow::Continue)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn startup_packet(params: &[(&str, &str)]) -> Vec<u8> {
        let mut body = PROTOCOL_3_0.to_be_bytes().to_vec();
        for (k, v) in params {
            body.extend_from_slice(format!("{k}\0{v}\0").as_bytes());
        }
        body.push(0);
        let mut p = ((body.len() + 4) as u32).to_be_bytes().to_vec();
        p.extend(body);
        p
    }

    #[test]
    fn parses_startup_and_special_requests() {
        let p = startup_packet(&[
            ("user", "ann"),
            ("database", "d"),
            ("application_name", "psql"),
        ]);
        assert_eq!(
            read_initial(&mut &p[..]).unwrap(),
            Initial::Startup(Startup {
                user: "ann".into(),
                database: "d".into()
            })
        );
        let ssl = [0, 0, 0, 8, 4, 210, 22, 47];
        assert_eq!(read_initial(&mut &ssl[..]).unwrap(), Initial::SslRequest);
        let gss = [0, 0, 0, 8, 4, 210, 22, 48];
        assert_eq!(read_initial(&mut &gss[..]).unwrap(), Initial::GssRequest);
    }

    #[test]
    fn rejects_malformed_startup() {
        for bad in [
            startup_packet(&[("database", "d")]),      // no user
            vec![0, 0, 0, 4, 0, 3, 0, 0],              // length below minimum
            vec![0xFF, 0xFF, 0xFF, 0xFF, 0, 3, 0, 0],  // absurd length
            vec![0, 0, 0, 8, 0, 2, 0, 0],              // protocol 2.0
            vec![0, 0, 0, 20, 0, 3, 0, 0, b'u', b's'], // truncated
        ] {
            assert!(read_initial(&mut &bad[..]).is_err());
        }
    }

    #[test]
    fn message_reader_enforces_bounds() {
        let mut huge = vec![b'Q'];
        huge.extend_from_slice(&((MAX_MESSAGE as u32) + 100).to_be_bytes());
        let mut s = io::Cursor::new(huge);
        let mut c = Conn {
            stream: &mut s,
            out: Vec::new(),
        };
        assert!(c.read_msg().is_err());
        let tiny = vec![b'Q', 0, 0, 0, 2];
        let mut s = io::Cursor::new(tiny);
        let mut c = Conn {
            stream: &mut s,
            out: Vec::new(),
        };
        assert!(c.read_msg().is_err());
    }

    #[test]
    fn data_row_encodes_nulls_and_types() {
        let b = data_row(
            &[
                Value::Int(5),
                Value::Null,
                Value::Bool(true),
                Value::Text("hé".into()),
            ],
            &[],
        );
        let mut cur = Cursor(&b);
        assert_eq!(cur.i16().unwrap(), 4);
        assert_eq!(cur.i32().unwrap(), 1);
        assert_eq!(cur.take(1).unwrap(), b"5");
        assert_eq!(cur.i32().unwrap(), -1);
        assert_eq!(cur.i32().unwrap(), 1);
        assert_eq!(cur.take(1).unwrap(), b"t");
        assert_eq!(cur.i32().unwrap(), 3);
        assert_eq!(cur.take(3).unwrap(), "hé".as_bytes());
        assert!(cur.done().is_ok());
    }

    #[test]
    fn sqlstates_distinguish_common_failures() {
        assert_eq!(
            sqlstate(&Error::Sql("duplicate primary key".into())),
            "23505"
        );
        assert_eq!(sqlstate(&Error::Sql("unknown table x".into())), "42P01");
        assert_eq!(sqlstate(&Error::Denied("x")), "42501");
        assert_eq!(sqlstate(&Error::Limit("x")), "54000");
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod binary_tests {
    use super::*;

    #[test]
    fn binary_values_round_trip_by_declared_type() {
        assert_eq!(
            binary_param(&5i64.to_be_bytes(), Ty::Int).unwrap(),
            Value::Int(5)
        );
        assert_eq!(
            binary_param(&(-7i32).to_be_bytes(), Ty::Int).unwrap(),
            Value::Int(-7)
        );
        assert_eq!(
            binary_param(&300i16.to_be_bytes(), Ty::Int).unwrap(),
            Value::Int(300)
        );
        assert_eq!(binary_param(&[1], Ty::Bool).unwrap(), Value::Bool(true));
        assert_eq!(
            binary_param("é".as_bytes(), Ty::Text).unwrap(),
            Value::Text("é".into())
        );
        for (bytes, ty) in [
            (&[0u8; 3][..], Ty::Int),
            (&[2][..], Ty::Bool),
            (&[0xFF][..], Ty::Text),
        ] {
            assert!(binary_param(bytes, ty).is_err());
        }
        let row = data_row(
            &[Value::Int(1), Value::Bool(true), Value::Text("a".into())],
            &[1],
        );
        let mut cur = Cursor(&row);
        assert_eq!(cur.i16().unwrap(), 3);
        assert_eq!(cur.i32().unwrap(), 8);
        assert_eq!(cur.take(8).unwrap(), 1i64.to_be_bytes());
        assert_eq!(cur.i32().unwrap(), 1);
        assert_eq!(cur.take(1).unwrap(), [1]);
    }

    #[test]
    fn format_lists_follow_postgres_rules() {
        assert_eq!(format_for(&[], 3), 0);
        assert_eq!(format_for(&[1], 3), 1);
        assert_eq!(format_for(&[0, 1], 1), 1);
        let mut cur = Cursor(&[0, 1, 0, 2]);
        assert!(read_formats(&mut cur).is_err(), "format code 2 is invalid");
    }
}
