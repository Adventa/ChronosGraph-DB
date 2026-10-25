//! SQL subset over [`cdb_storage::Store`]: tables with an INT primary key,
//! INT/TEXT/BOOL columns, NOT NULL, INSERT/SELECT/UPDATE/DELETE with
//! AND-ed comparisons, ORDER BY, LIMIT. See `docs/sql-subset.md`.
//!
//! Each statement is one atomic, durable transaction. Tenant isolation comes
//! from the [`Principal`]: catalog and rows live under its tenant only.
//!
//! Storage mapping (provisional, ADR-0004): catalog entries are `Model::Document`
//! records keyed by table id; rows are `Model::Relational` records keyed by
//! `table_id << 48 | primary key`, so primary keys are limited to `0..2^48`.

mod parser;

pub use parser::{parse, ColDef, Cond, Op, Stmt, Ty, MAX_COLS, MAX_INSERT_ROWS, MAX_SQL};

use cdb_auth::Principal;
use cdb_codec::Model;
use cdb_storage::{Snapshot, Store, Tx};
use cdb_types::{Error, Result};
use std::cmp::Ordering;
use std::fmt;
use std::path::Path;

/// Maximum tables per tenant.
pub const MAX_TABLES: usize = 1000;
const PK_MAX: i64 = (1 << 48) - 1;

fn sql_err<T>(msg: impl Into<String>) -> Result<T> {
    Err(Error::Sql(msg.into()))
}

/// A SQL value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// NULL.
    Null,
    /// Integer.
    Int(i64),
    /// Text.
    Text(String),
    /// Boolean.
    Bool(bool),
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Null => write!(f, "NULL"),
            Value::Int(i) => write!(f, "{i}"),
            Value::Text(s) => write!(f, "{s}"),
            Value::Bool(b) => write!(f, "{b}"),
        }
    }
}

impl Value {
    fn fits(&self, ty: Ty) -> bool {
        matches!(
            (self, ty),
            (Value::Null, _)
                | (Value::Int(_), Ty::Int)
                | (Value::Text(_), Ty::Text)
                | (Value::Bool(_), Ty::Bool)
        )
    }
}

/// NULL sorts before every other value.
fn cmp_values(a: &Value, b: &Value) -> Ordering {
    match (a, b) {
        (Value::Null, Value::Null) => Ordering::Equal,
        (Value::Null, _) => Ordering::Less,
        (_, Value::Null) => Ordering::Greater,
        (Value::Int(x), Value::Int(y)) => x.cmp(y),
        (Value::Text(x), Value::Text(y)) => x.as_bytes().cmp(y.as_bytes()),
        (Value::Bool(x), Value::Bool(y)) => x.cmp(y),
        // Type mismatches are rejected before comparison; keep the order total.
        (Value::Int(_), _) => Ordering::Less,
        (_, Value::Int(_)) => Ordering::Greater,
        (Value::Text(_), _) => Ordering::Less,
        (_, Value::Text(_)) => Ordering::Greater,
    }
}

/// Result of a statement.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct QueryResult {
    /// Column names of `rows`.
    pub columns: Vec<String>,
    /// Result rows (SELECT only).
    pub rows: Vec<Vec<Value>>,
    /// Rows inserted, updated or deleted.
    pub affected: u64,
}

#[derive(Debug, Clone)]
struct Table {
    id: u16,
    name: String,
    cols: Vec<ColDef>,
    pk: usize,
}

impl Table {
    fn range(&self) -> (u64, u64) {
        let lo = u64::from(self.id) << 48;
        (lo, lo | PK_MAX as u64)
    }

    fn row_id(&self, pk: i64) -> Result<u64> {
        if !(0..=PK_MAX).contains(&pk) {
            return sql_err("primary key must be between 0 and 2^48-1");
        }
        Ok((u64::from(self.id) << 48) | pk as u64)
    }

    fn col_index(&self, name: &str) -> Result<usize> {
        self.cols
            .iter()
            .position(|c| c.name == name)
            .map_or_else(|| sql_err(format!("unknown column {name}")), Ok)
    }
}

// ---- schema / row encoding -------------------------------------------------

fn encode_schema(t: &Table) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    put_str(&mut out, &t.name)?;
    out.extend_from_slice(&(t.cols.len() as u16).to_le_bytes());
    for c in &t.cols {
        put_str(&mut out, &c.name)?;
        out.push(match c.ty {
            Ty::Int => 1,
            Ty::Text => 2,
            Ty::Bool => 3,
        });
        out.push(u8::from(c.not_null) | (u8::from(c.pk) << 1));
    }
    Ok(out)
}

fn put_str(out: &mut Vec<u8>, s: &str) -> Result<()> {
    let len = u16::try_from(s.len()).map_err(|_| Error::Limit("identifier too long"))?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

struct Rd<'a>(&'a [u8]);

impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (h, t) = self
            .0
            .split_at_checked(n)
            .ok_or(Error::Corruption("truncated SQL record"))?;
        self.0 = t;
        Ok(h)
    }
    fn u8(&mut self) -> Result<u8> {
        self.take(1)?
            .first()
            .copied()
            .ok_or(Error::Corruption("truncated SQL record"))
    }
    fn u16(&mut self) -> Result<u16> {
        <[u8; 2]>::try_from(self.take(2)?)
            .map(u16::from_le_bytes)
            .map_err(|_| Error::Corruption("truncated SQL record"))
    }
    fn u32(&mut self) -> Result<u32> {
        <[u8; 4]>::try_from(self.take(4)?)
            .map(u32::from_le_bytes)
            .map_err(|_| Error::Corruption("truncated SQL record"))
    }
    fn i64(&mut self) -> Result<i64> {
        <[u8; 8]>::try_from(self.take(8)?)
            .map(i64::from_le_bytes)
            .map_err(|_| Error::Corruption("truncated SQL record"))
    }
    fn string(&mut self, len: usize) -> Result<String> {
        String::from_utf8(self.take(len)?.to_vec()).map_err(|_| Error::Corruption("invalid UTF-8"))
    }
}

fn decode_schema(id: u16, bytes: &[u8]) -> Result<Table> {
    let mut r = Rd(bytes);
    let n = usize::from(r.u16()?);
    let name = r.string(n)?;
    let ncols = usize::from(r.u16()?);
    if ncols == 0 || ncols > MAX_COLS {
        return Err(Error::Corruption("bad column count"));
    }
    let mut cols = Vec::with_capacity(ncols);
    for _ in 0..ncols {
        let n = usize::from(r.u16()?);
        let cname = r.string(n)?;
        let ty = match r.u8()? {
            1 => Ty::Int,
            2 => Ty::Text,
            3 => Ty::Bool,
            _ => return Err(Error::Corruption("bad column type")),
        };
        let flags = r.u8()?;
        cols.push(ColDef {
            name: cname,
            ty,
            not_null: flags & 1 != 0,
            pk: flags & 2 != 0,
        });
    }
    let pk = cols
        .iter()
        .position(|c| c.pk)
        .ok_or(Error::Corruption("table without primary key"))?;
    Ok(Table { id, name, cols, pk })
}

fn encode_row(values: &[Value]) -> Vec<u8> {
    let mut out = Vec::new();
    for v in values {
        match v {
            Value::Null => out.push(0),
            Value::Int(i) => {
                out.push(1);
                out.extend_from_slice(&i.to_le_bytes());
            }
            Value::Text(s) => {
                out.push(2);
                out.extend_from_slice(&(s.len() as u32).to_le_bytes());
                out.extend_from_slice(s.as_bytes());
            }
            Value::Bool(b) => out.extend_from_slice(&[3, u8::from(*b)]),
        }
    }
    out
}

fn decode_row(ncols: usize, bytes: &[u8]) -> Result<Vec<Value>> {
    let mut r = Rd(bytes);
    let mut out = Vec::with_capacity(ncols);
    for _ in 0..ncols {
        out.push(match r.u8()? {
            0 => Value::Null,
            1 => Value::Int(r.i64()?),
            2 => {
                let n = r.u32()? as usize;
                Value::Text(r.string(n)?)
            }
            3 => Value::Bool(r.u8()? != 0),
            _ => return Err(Error::Corruption("bad value tag")),
        });
    }
    if !r.0.is_empty() {
        return Err(Error::Corruption("trailing bytes in row"));
    }
    Ok(out)
}

// ---- reads -----------------------------------------------------------------

trait Reader {
    fn scan_rows(&self, model: Model, lo: u64, hi: u64) -> Result<Vec<(u64, Vec<u8>)>>;
}

impl Reader for Tx<'_> {
    fn scan_rows(&self, model: Model, lo: u64, hi: u64) -> Result<Vec<(u64, Vec<u8>)>> {
        self.scan(model, lo, hi)
    }
}

impl Reader for Snapshot<'_> {
    fn scan_rows(&self, model: Model, lo: u64, hi: u64) -> Result<Vec<(u64, Vec<u8>)>> {
        self.scan(model, lo, hi)
    }
}

fn catalog(r: &impl Reader) -> Result<Vec<Table>> {
    r.scan_rows(Model::Document, 1, u64::from(u16::MAX))?
        .into_iter()
        .map(|(id, bytes)| {
            let id = u16::try_from(id).map_err(|_| Error::Corruption("bad table id"))?;
            decode_schema(id, &bytes)
        })
        .collect()
}

fn find_table(r: &impl Reader, name: &str) -> Result<Table> {
    catalog(r)?
        .into_iter()
        .find(|t| t.name == name)
        .map_or_else(|| sql_err(format!("unknown table {name}")), Ok)
}

fn matching_rows(r: &impl Reader, t: &Table, filter: &[Cond]) -> Result<Vec<(u64, Vec<Value>)>> {
    let checks = filter
        .iter()
        .map(|c| {
            let idx = t.col_index(&c.col)?;
            let col = t.cols.get(idx).ok_or(Error::Corruption("column index"))?;
            if !matches!(c.op, Op::IsNull | Op::IsNotNull) {
                if c.lit == Value::Null {
                    return sql_err("comparison with NULL; use IS NULL");
                }
                if !c.lit.fits(col.ty) {
                    return sql_err(format!("type mismatch for column {}", c.col));
                }
            }
            Ok((idx, c))
        })
        .collect::<Result<Vec<_>>>()?;
    let (lo, hi) = t.range();
    let mut out = Vec::new();
    for (id, bytes) in r.scan_rows(Model::Relational, lo, hi)? {
        let row = decode_row(t.cols.len(), &bytes)?;
        let keep = checks.iter().all(|(idx, c)| {
            let v = row.get(*idx).unwrap_or(&Value::Null);
            match c.op {
                Op::IsNull => *v == Value::Null,
                Op::IsNotNull => *v != Value::Null,
                _ if *v == Value::Null => false, // unknown is not true
                op => {
                    let ord = cmp_values(v, &c.lit);
                    match op {
                        Op::Eq => ord == Ordering::Equal,
                        Op::Ne => ord != Ordering::Equal,
                        Op::Lt => ord == Ordering::Less,
                        Op::Le => ord != Ordering::Greater,
                        Op::Gt => ord == Ordering::Greater,
                        _ => ord != Ordering::Less,
                    }
                }
            }
        });
        if keep {
            out.push((id, row));
        }
    }
    Ok(out)
}

fn check_row(t: &Table, row: &[Value]) -> Result<()> {
    for (c, v) in t.cols.iter().zip(row) {
        if !v.fits(c.ty) {
            return sql_err(format!("type mismatch for column {}", c.name));
        }
        if c.not_null && *v == Value::Null {
            return sql_err(format!("NULL in NOT NULL column {}", c.name));
        }
    }
    Ok(())
}

fn pk_of(t: &Table, row: &[Value]) -> Result<i64> {
    match row.get(t.pk) {
        Some(Value::Int(i)) => Ok(*i),
        _ => sql_err("primary key must be an integer"),
    }
}

// ---- engine ----------------------------------------------------------------

/// SQL engine bound to one store.
pub struct Engine {
    store: Store,
}

impl Engine {
    /// Open the store in `dir`.
    pub fn open(dir: &Path) -> Result<Engine> {
        Ok(Engine {
            store: Store::open(dir)?,
        })
    }

    /// Access the underlying store (checkpoints, snapshots).
    pub fn store(&self) -> &Store {
        &self.store
    }

    /// Parse and execute one statement as `p`.
    pub fn execute(&self, p: &Principal, sql: &str) -> Result<QueryResult> {
        match parse(sql)? {
            Stmt::Select {
                table,
                cols,
                filter,
                order,
                limit,
            } => {
                let snap = self.store.snapshot(p)?;
                select(&snap, &table, cols, &filter, order, limit)
            }
            Stmt::CreateTable { name, cols } => self.write(p, |tx| create(tx, name, cols)),
            Stmt::DropTable { name } => self.write(p, |tx| drop_table(tx, &name)),
            Stmt::Insert { table, cols, rows } => {
                self.write(p, |tx| insert(tx, &table, cols, rows))
            }
            Stmt::Update { table, set, filter } => {
                self.write(p, |tx| update(tx, &table, &set, &filter))
            }
            Stmt::Delete { table, filter } => self.write(p, |tx| delete(tx, &table, &filter)),
        }
    }

    fn write(
        &self,
        p: &Principal,
        f: impl FnOnce(&mut Tx<'_>) -> Result<u64>,
    ) -> Result<QueryResult> {
        let (affected, _) = self.store.transact(p, f)?;
        Ok(QueryResult {
            affected,
            ..QueryResult::default()
        })
    }
}

fn select(
    snap: &Snapshot<'_>,
    table: &str,
    cols: Option<Vec<String>>,
    filter: &[Cond],
    order: Option<(String, bool)>,
    limit: Option<u64>,
) -> Result<QueryResult> {
    let t = find_table(snap, table)?;
    let proj: Vec<usize> = match &cols {
        None => (0..t.cols.len()).collect(),
        Some(names) => names
            .iter()
            .map(|n| t.col_index(n))
            .collect::<Result<_>>()?,
    };
    let order_idx = order
        .as_ref()
        .map(|(c, desc)| t.col_index(c).map(|i| (i, *desc)))
        .transpose()?;
    let mut rows: Vec<Vec<Value>> = matching_rows(snap, &t, filter)?
        .into_iter()
        .map(|(_, r)| r)
        .collect();
    if let Some((i, desc)) = order_idx {
        // Stable sort: ties keep primary-key order, so results are deterministic.
        rows.sort_by(|a, b| {
            let o = cmp_values(
                a.get(i).unwrap_or(&Value::Null),
                b.get(i).unwrap_or(&Value::Null),
            );
            if desc {
                o.reverse()
            } else {
                o
            }
        });
    }
    let take = limit.map_or(usize::MAX, |l| usize::try_from(l).unwrap_or(usize::MAX));
    let rows = rows
        .into_iter()
        .take(take)
        .map(|r| {
            proj.iter()
                .map(|i| r.get(*i).cloned().unwrap_or(Value::Null))
                .collect()
        })
        .collect();
    let columns = proj
        .iter()
        .filter_map(|i| t.cols.get(*i).map(|c| c.name.clone()))
        .collect();
    Ok(QueryResult {
        columns,
        rows,
        affected: 0,
    })
}

fn create(tx: &mut Tx<'_>, name: String, cols: Vec<ColDef>) -> Result<u64> {
    let mut cols = cols;
    let pks: Vec<usize> = cols
        .iter()
        .enumerate()
        .filter(|(_, c)| c.pk)
        .map(|(i, _)| i)
        .collect();
    let [pk] = pks[..] else {
        return sql_err("exactly one PRIMARY KEY column is required");
    };
    if cols.get(pk).map(|c| c.ty) != Some(Ty::Int) {
        return sql_err("PRIMARY KEY must be INT");
    }
    for (i, c) in cols.iter().enumerate() {
        if cols.iter().skip(i + 1).any(|d| d.name == c.name) {
            return sql_err(format!("duplicate column {}", c.name));
        }
    }
    for c in &mut cols {
        c.not_null |= c.pk;
    }
    let existing = catalog(tx)?;
    if existing.iter().any(|t| t.name == name) {
        return sql_err(format!("table {name} already exists"));
    }
    if existing.len() >= MAX_TABLES {
        return Err(Error::Limit("too many tables"));
    }
    let id = existing.iter().map(|t| t.id).max().unwrap_or(0);
    let id = id
        .checked_add(1)
        .ok_or(Error::Limit("table ids exhausted"))?;
    let table = Table { id, name, cols, pk };
    tx.put(Model::Document, u64::from(id), &encode_schema(&table)?)?;
    Ok(0)
}

fn drop_table(tx: &mut Tx<'_>, name: &str) -> Result<u64> {
    let t = find_table(tx, name)?;
    let (lo, hi) = t.range();
    let mut n = 0;
    for (id, _) in tx.scan(Model::Relational, lo, hi)? {
        tx.delete(Model::Relational, id)?;
        n += 1;
    }
    tx.delete(Model::Document, u64::from(t.id))?;
    Ok(n)
}

fn insert(
    tx: &mut Tx<'_>,
    table: &str,
    cols: Option<Vec<String>>,
    rows: Vec<Vec<Value>>,
) -> Result<u64> {
    let t = find_table(tx, table)?;
    let targets: Vec<usize> = match &cols {
        None => (0..t.cols.len()).collect(),
        Some(names) => {
            let idx: Vec<usize> = names
                .iter()
                .map(|n| t.col_index(n))
                .collect::<Result<_>>()?;
            for (i, a) in idx.iter().enumerate() {
                if idx.iter().skip(i + 1).any(|b| a == b) {
                    return sql_err("duplicate column in INSERT list");
                }
            }
            idx
        }
    };
    let mut n = 0;
    for values in rows {
        if values.len() != targets.len() {
            return sql_err("value count does not match column count");
        }
        let mut row = vec![Value::Null; t.cols.len()];
        for (i, v) in targets.iter().zip(values) {
            if let Some(slot) = row.get_mut(*i) {
                *slot = v;
            }
        }
        check_row(&t, &row)?;
        let id = t.row_id(pk_of(&t, &row)?)?;
        if tx.get(Model::Relational, id).is_some() {
            return sql_err("duplicate primary key");
        }
        tx.put(Model::Relational, id, &encode_row(&row))?;
        n += 1;
    }
    Ok(n)
}

fn update(tx: &mut Tx<'_>, table: &str, set: &[(String, Value)], filter: &[Cond]) -> Result<u64> {
    let t = find_table(tx, table)?;
    let assigns = set
        .iter()
        .map(|(c, v)| {
            let i = t.col_index(c)?;
            if i == t.pk {
                return sql_err("updating the primary key is not supported");
            }
            Ok((i, v.clone()))
        })
        .collect::<Result<Vec<_>>>()?;
    let mut n = 0;
    for (id, mut row) in matching_rows(tx, &t, filter)? {
        for (i, v) in &assigns {
            if let Some(slot) = row.get_mut(*i) {
                *slot = v.clone();
            }
        }
        check_row(&t, &row)?;
        tx.put(Model::Relational, id, &encode_row(&row))?;
        n += 1;
    }
    Ok(n)
}

fn delete(tx: &mut Tx<'_>, table: &str, filter: &[Cond]) -> Result<u64> {
    let t = find_table(tx, table)?;
    let mut n = 0;
    for (id, _) in matching_rows(tx, &t, filter)? {
        tx.delete(Model::Relational, id)?;
        n += 1;
    }
    Ok(n)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;
    use cdb_types::TenantId;

    fn engine(name: &str) -> (Engine, std::path::PathBuf) {
        let d = std::env::temp_dir().join(format!("cdb-sql-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        (Engine::open(&d).unwrap(), d)
    }

    fn p(t: u64) -> Principal {
        Principal::new(TenantId(t))
    }

    fn rows(e: &Engine, sql: &str) -> Vec<Vec<Value>> {
        e.execute(&p(1), sql).unwrap().rows
    }

    fn setup(e: &Engine) {
        e.execute(
            &p(1),
            "create table items (id int primary key, name text not null, qty int, ok bool)",
        )
        .unwrap();
        e.execute(
            &p(1),
            "insert into items values (1,'bolt',10,true),(2,'nut',NULL,false),(3,'cog',5,true)",
        )
        .unwrap();
    }

    #[test]
    fn create_insert_select_and_persist() {
        let (e, d) = engine("basic");
        setup(&e);
        let r = e
            .execute(
                &p(1),
                "select name, qty from items where qty >= 5 order by qty desc",
            )
            .unwrap();
        assert_eq!(r.columns, vec!["name", "qty"]);
        assert_eq!(
            r.rows,
            vec![
                vec![Value::Text("bolt".into()), Value::Int(10)],
                vec![Value::Text("cog".into()), Value::Int(5)],
            ]
        );
        drop(e);
        let e = Engine::open(&d).unwrap();
        assert_eq!(rows(&e, "select id from items").len(), 3);
        e.store().checkpoint().unwrap();
        drop(e);
        let e = Engine::open(&d).unwrap();
        assert_eq!(rows(&e, "select id from items where ok = true").len(), 2);
    }

    #[test]
    fn null_semantics_and_ordering() {
        let (e, _) = engine("null");
        setup(&e);
        assert_eq!(
            rows(&e, "select id from items where qty <> 10").len(),
            1,
            "NULL is not <> 10"
        );
        assert_eq!(
            rows(&e, "select id from items where qty is null"),
            vec![vec![Value::Int(2)]]
        );
        let asc = rows(&e, "select id from items order by qty");
        assert_eq!(asc[0], vec![Value::Int(2)], "NULL sorts first");
        let lim = rows(&e, "select id from items order by id desc limit 2");
        assert_eq!(lim, vec![vec![Value::Int(3)], vec![Value::Int(2)]]);
    }

    #[test]
    fn constraints_are_enforced_atomically() {
        let (e, _) = engine("constraints");
        setup(&e);
        let me = p(1);
        assert!(e
            .execute(&me, "insert into items values (1,'dup',1,true)")
            .is_err());
        assert!(e
            .execute(&me, "insert into items values (9,NULL,1,true)")
            .is_err());
        assert!(e
            .execute(&me, "insert into items values (9,5,1,true)")
            .is_err());
        assert!(
            e.execute(&me, "insert into items (id) values (9)").is_err(),
            "name NOT NULL"
        );
        // second row violates PK: first must not be applied
        assert!(e
            .execute(
                &me,
                "insert into items values (20,'a',1,true),(1,'b',1,true)"
            )
            .is_err());
        assert_eq!(rows(&e, "select id from items").len(), 3);
        assert!(e
            .execute(&me, "insert into items values (-1,'neg',1,true)")
            .is_err());
        assert!(e
            .execute(&me, "create table items (id int primary key)")
            .is_err());
        assert!(e.execute(&me, "create table x (a int, b int)").is_err());
        assert!(e.execute(&me, "select nope from items").is_err());
        assert!(e
            .execute(&me, "select * from items where qty = 'x'")
            .is_err());
        assert!(e.execute(&me, "select * from missing").is_err());
    }

    #[test]
    fn update_and_delete() {
        let (e, _) = engine("upd");
        setup(&e);
        let me = p(1);
        assert_eq!(
            e.execute(&me, "update items set qty = 99 where id <= 2")
                .unwrap()
                .affected,
            2
        );
        assert_eq!(
            rows(&e, "select qty from items where id = 2"),
            vec![vec![Value::Int(99)]]
        );
        assert!(e.execute(&me, "update items set id = 7").is_err());
        assert!(e.execute(&me, "update items set name = NULL").is_err());
        assert_eq!(
            rows(&e, "select name from items where id = 1"),
            vec![vec![Value::Text("bolt".into())]]
        );
        assert_eq!(
            e.execute(&me, "delete from items where ok = false")
                .unwrap()
                .affected,
            1
        );
        assert_eq!(rows(&e, "select id from items").len(), 2);
        assert_eq!(e.execute(&me, "delete from items").unwrap().affected, 2);
        assert!(rows(&e, "select id from items").is_empty());
    }

    #[test]
    fn drop_table_removes_rows_and_name_is_reusable() {
        let (e, _) = engine("drop");
        setup(&e);
        let me = p(1);
        assert_eq!(e.execute(&me, "drop table items").unwrap().affected, 3);
        assert!(e.execute(&me, "select * from items").is_err());
        e.execute(&me, "create table items (id int primary key)")
            .unwrap();
        assert!(rows(&e, "select * from items").is_empty());
    }

    #[test]
    fn tenants_cannot_see_each_others_tables() {
        let (e, _) = engine("tenants");
        setup(&e);
        assert!(e.execute(&p(2), "select * from items").is_err());
        e.execute(
            &p(2),
            "create table items (id int primary key, secret text)",
        )
        .unwrap();
        e.execute(&p(2), "insert into items values (1,'t2-only')")
            .unwrap();
        assert_eq!(rows(&e, "select id from items").len(), 3);
        assert_eq!(
            e.execute(&p(2), "select secret from items")
                .unwrap()
                .rows
                .len(),
            1
        );
    }

    #[test]
    fn injection_attempts_stay_data() {
        let (e, _) = engine("inject");
        setup(&e);
        let me = p(1);
        e.execute(
            &me,
            "insert into items values (4,'x''); drop table items; --',1,true)",
        )
        .unwrap();
        assert!(e
            .execute(&me, "select * from items; drop table items")
            .is_err());
        assert_eq!(rows(&e, "select id from items").len(), 4);
    }
}
