//! SQL subset over [`cdb_storage::Store`]. See `docs/sql-subset.md`.
//!
//! Each autocommit statement is one atomic, durable transaction; a [`Session`]
//! can group statements with BEGIN/COMMIT/ROLLBACK. Tenant isolation comes from
//! the [`Principal`]: catalog, rows and indexes live under its tenant only.
//!
//! Storage mapping (provisional, ADR-0004): catalog entries are `Model::Document`
//! records keyed by table id; rows are `Model::Relational` records keyed by
//! `table_id << 48 | primary key`; secondary-index buckets are `Model::Index`
//! records keyed by `index_id << 48 | hash48(value)` holding the primary keys
//! with that value. Candidates from an index are always re-checked against the
//! row, so hash collisions affect only bucket size, never results.

mod parser;

pub use parser::{
    param_count, parse, parse_with, AggFn, ColDef, Cond, HavingCond, JoinClause, Op, SelItem,
    SelectStmt, Stmt, Ty, MAX_COLS, MAX_INSERT_ROWS, MAX_SQL,
};

use cdb_auth::Principal;
use cdb_codec::Model;
use cdb_storage::{Snapshot, Store, Transaction, Tx, MAX_SCAN, MAX_VALUE};
use cdb_types::{Error, Result, TenantId};
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;
use std::time::Duration;

/// Maximum tables per tenant.
pub const MAX_TABLES: usize = 1000;
const PK_MAX: i64 = (1 << 48) - 1;
const HASH_MASK: u64 = (1 << 48) - 1;
/// How long a session waits for the write gate at BEGIN.
const BEGIN_WAIT: Duration = Duration::from_secs(5);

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
    /// Text parameter of unknown type (from the PostgreSQL protocol); coerced to
    /// the column type where it is used, never stored as is.
    Untyped(String),
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Null => write!(f, "NULL"),
            Value::Int(i) => write!(f, "{i}"),
            Value::Text(s) | Value::Untyped(s) => write!(f, "{s}"),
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
        (Value::Untyped(x), Value::Untyped(y)) => x.as_bytes().cmp(y.as_bytes()),
        (Value::Untyped(_), _) => Ordering::Less,
        (_, Value::Untyped(_)) => Ordering::Greater,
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
    /// Result rows (SELECT and EXPLAIN).
    pub rows: Vec<Vec<Value>>,
    /// Rows inserted, updated or deleted.
    pub affected: u64,
    /// Type of each column in `columns` (empty for statements without rows).
    pub types: Vec<Ty>,
    /// Command tag such as `SELECT` or `INSERT` (as in a PostgreSQL CommandComplete).
    pub tag: &'static str,
}

#[derive(Debug, Clone)]
struct IndexDef {
    id: u16,
    name: String,
    col: usize,
    unique: bool,
}

#[derive(Debug, Clone)]
struct Table {
    id: u16,
    name: String,
    cols: Vec<ColDef>,
    pk: usize,
    indexes: Vec<IndexDef>,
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

    fn src_cols(&self, alias: &str) -> Vec<SrcCol> {
        self.cols
            .iter()
            .map(|c| SrcCol {
                alias: alias.to_string(),
                name: c.name.clone(),
                ty: c.ty,
            })
            .collect()
    }
}

/// A column of an intermediate row set.
#[derive(Debug, Clone)]
struct SrcCol {
    alias: String,
    name: String,
    ty: Ty,
}

fn resolve(cols: &[SrcCol], name: &str) -> Result<usize> {
    if let Some((q, n)) = name.split_once('.') {
        return cols
            .iter()
            .position(|c| c.alias == q && c.name == n)
            .map_or_else(|| sql_err(format!("unknown column {name}")), Ok);
    }
    let mut hits = cols.iter().enumerate().filter(|(_, c)| c.name == name);
    match (hits.next(), hits.next()) {
        (Some((i, _)), None) => Ok(i),
        (Some(_), Some(_)) => sql_err(format!("column {name} is ambiguous")),
        _ => sql_err(format!("unknown column {name}")),
    }
}

// ---- schema / row encoding -------------------------------------------------

fn put_str(out: &mut Vec<u8>, s: &str) -> Result<()> {
    let len = u16::try_from(s.len()).map_err(|_| Error::Limit("identifier too long"))?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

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
    out.extend_from_slice(&(t.indexes.len() as u16).to_le_bytes());
    for ix in &t.indexes {
        out.extend_from_slice(&ix.id.to_le_bytes());
        put_str(&mut out, &ix.name)?;
        out.extend_from_slice(&(ix.col as u16).to_le_bytes());
        out.push(u8::from(ix.unique));
    }
    Ok(out)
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
    fn name(&mut self) -> Result<String> {
        let n = usize::from(self.u16()?);
        self.string(n)
    }
}

fn decode_schema(id: u16, bytes: &[u8]) -> Result<Table> {
    let mut r = Rd(bytes);
    let name = r.name()?;
    let ncols = usize::from(r.u16()?);
    if ncols == 0 || ncols > MAX_COLS {
        return Err(Error::Corruption("bad column count"));
    }
    let mut cols = Vec::with_capacity(ncols);
    for _ in 0..ncols {
        let cname = r.name()?;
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
            unique: false,
        });
    }
    let pk = cols
        .iter()
        .position(|c| c.pk)
        .ok_or(Error::Corruption("table without primary key"))?;
    let mut indexes = Vec::new();
    for _ in 0..r.u16()? {
        let ix_id = r.u16()?;
        let ix_name = r.name()?;
        let col = usize::from(r.u16()?);
        let unique = r.u8()? != 0;
        if col >= cols.len() {
            return Err(Error::Corruption("index column out of range"));
        }
        indexes.push(IndexDef {
            id: ix_id,
            name: ix_name,
            col,
            unique,
        });
    }
    if !r.0.is_empty() {
        return Err(Error::Corruption("trailing bytes in schema"));
    }
    Ok(Table {
        id,
        name,
        cols,
        pk,
        indexes,
    })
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
            Value::Text(s) | Value::Untyped(s) => {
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

// ---- reading ---------------------------------------------------------------

trait Reader {
    fn scan_rows(&self, model: Model, lo: u64, hi: u64) -> Result<Vec<(u64, Vec<u8>)>>;
    fn get_one(&self, model: Model, id: u64) -> Result<Option<Vec<u8>>>;
}

impl Reader for Tx<'_> {
    fn scan_rows(&self, model: Model, lo: u64, hi: u64) -> Result<Vec<(u64, Vec<u8>)>> {
        self.scan(model, lo, hi)
    }
    fn get_one(&self, model: Model, id: u64) -> Result<Option<Vec<u8>>> {
        Ok(self.get(model, id))
    }
}

impl Reader for Snapshot<'_> {
    fn scan_rows(&self, model: Model, lo: u64, hi: u64) -> Result<Vec<(u64, Vec<u8>)>> {
        self.scan(model, lo, hi)
    }
    fn get_one(&self, model: Model, id: u64) -> Result<Option<Vec<u8>>> {
        self.get(model, id)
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

fn scan_table(r: &impl Reader, t: &Table) -> Result<Vec<(u64, Vec<Value>)>> {
    let (lo, hi) = t.range();
    r.scan_rows(Model::Relational, lo, hi)?
        .into_iter()
        .map(|(id, b)| Ok((id, decode_row(t.cols.len(), &b)?)))
        .collect()
}

// ---- secondary indexes -------------------------------------------------------

/// FNV-1a over the value encoding, truncated to 48 bits. Not cryptographic:
/// collisions only enlarge a bucket, and every candidate is re-checked.
fn index_key(ix: &IndexDef, v: &Value) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in encode_row(std::slice::from_ref(v)) {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    (u64::from(ix.id) << 48) | (h & HASH_MASK)
}

fn bucket_get(r: &impl Reader, key: u64) -> Result<Vec<i64>> {
    let Some(bytes) = r.get_one(Model::Index, key)? else {
        return Ok(Vec::new());
    };
    if bytes.len() % 8 != 0 {
        return Err(Error::Corruption("bad index bucket"));
    }
    Ok(bytes
        .as_chunks::<8>()
        .0
        .iter()
        .map(|c| i64::from_le_bytes(*c))
        .collect())
}

fn bucket_put(tx: &mut Tx<'_>, key: u64, pks: &[i64]) -> Result<()> {
    if pks.is_empty() {
        return tx.delete(Model::Index, key);
    }
    if pks.len() * 8 > MAX_VALUE {
        return Err(Error::Limit("index bucket too large"));
    }
    let bytes: Vec<u8> = pks.iter().flat_map(|p| p.to_le_bytes()).collect();
    tx.put(Model::Index, key, &bytes)
}

fn index_add(tx: &mut Tx<'_>, t: &Table, row: &[Value], pk: i64) -> Result<()> {
    for ix in &t.indexes {
        let Some(v) = row.get(ix.col).filter(|v| **v != Value::Null) else {
            continue;
        };
        let key = index_key(ix, v);
        let mut bucket = bucket_get(tx, key)?;
        if ix.unique {
            for other in bucket.iter().filter(|p| **p != pk) {
                let bytes = tx.get(Model::Relational, t.row_id(*other)?);
                if let Some(bytes) = bytes {
                    if decode_row(t.cols.len(), &bytes)?.get(ix.col) == Some(v) {
                        return sql_err(format!("unique constraint {} violated", ix.name));
                    }
                }
            }
        }
        if !bucket.contains(&pk) {
            bucket.push(pk);
            bucket_put(tx, key, &bucket)?;
        }
    }
    Ok(())
}

fn index_remove(tx: &mut Tx<'_>, t: &Table, row: &[Value], pk: i64) -> Result<()> {
    for ix in &t.indexes {
        let Some(v) = row.get(ix.col).filter(|v| **v != Value::Null) else {
            continue;
        };
        let key = index_key(ix, v);
        let mut bucket = bucket_get(tx, key)?;
        let before = bucket.len();
        bucket.retain(|p| *p != pk);
        if bucket.len() != before {
            bucket_put(tx, key, &bucket)?;
        }
    }
    Ok(())
}

type RowSet = Vec<(u64, Vec<Value>)>;

// ---- conditions ----------------------------------------------------------------

/// A condition with its column resolved and its literal coerced to the column type.
struct Compiled {
    idx: usize,
    op: Op,
    lit: Value,
}

/// Convert a text parameter of unknown type (`Value::Untyped`) to `ty`.
/// Parameter contents are deliberately not echoed in errors.
fn coerce(v: &Value, ty: Ty) -> Result<Value> {
    let Value::Untyped(s) = v else {
        return Ok(v.clone());
    };
    match ty {
        Ty::Text => Ok(Value::Text(s.clone())),
        Ty::Int => s
            .trim()
            .parse::<i64>()
            .map(Value::Int)
            .or_else(|_| sql_err("parameter is not a valid integer")),
        Ty::Bool => match s.trim().to_ascii_lowercase().as_str() {
            "t" | "true" | "1" | "yes" | "on" => Ok(Value::Bool(true)),
            "f" | "false" | "0" | "no" | "off" => Ok(Value::Bool(false)),
            _ => sql_err("parameter is not a valid boolean"),
        },
    }
}

fn compile_conds(cols: &[SrcCol], conds: &[Cond]) -> Result<Vec<Compiled>> {
    conds
        .iter()
        .map(|c| {
            let idx = resolve(cols, &c.col)?;
            let ty = cols
                .get(idx)
                .map(|s| s.ty)
                .ok_or(Error::Corruption("column index"))?;
            let mut lit = c.lit.clone();
            if !matches!(c.op, Op::IsNull | Op::IsNotNull) {
                lit = coerce(&lit, ty)?;
                if lit == Value::Null {
                    return sql_err("comparison with NULL; use IS NULL");
                }
                if !lit.fits(ty) {
                    return sql_err(format!("type mismatch for column {}", c.col));
                }
            }
            Ok(Compiled { idx, op: c.op, lit })
        })
        .collect()
}

fn test_value(v: &Value, op: Op, lit: &Value) -> bool {
    match op {
        Op::IsNull => *v == Value::Null,
        Op::IsNotNull => *v != Value::Null,
        _ if *v == Value::Null => false, // unknown is not true
        op => {
            let ord = cmp_values(v, lit);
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
}

fn row_matches(row: &[Value], checks: &[Compiled]) -> bool {
    checks
        .iter()
        .all(|c| test_value(row.get(c.idx).unwrap_or(&Value::Null), c.op, &c.lit))
}

/// Rows of `t` that may satisfy `filter`: via a secondary index when an
/// equality condition matches one, otherwise a full scan. Returns the index
/// name used. Callers still apply the full filter.
fn candidates(
    r: &impl Reader,
    t: &Table,
    cols: &[SrcCol],
    filter: &[Cond],
) -> Result<(RowSet, Option<String>)> {
    for c in filter
        .iter()
        .filter(|c| c.op == Op::Eq && c.lit != Value::Null)
    {
        let i = resolve(cols, &c.col)?;
        let usable = t.indexes.iter().find(|ix| ix.col == i);
        if let (Some(ix), Some(col)) = (usable, t.cols.get(i)) {
            let lit = coerce(&c.lit, col.ty)?;
            if lit.fits(col.ty) {
                let mut rows = Vec::new();
                for pk in bucket_get(r, index_key(ix, &lit))? {
                    let id = t.row_id(pk)?;
                    if let Some(bytes) = r.get_one(Model::Relational, id)? {
                        rows.push((id, decode_row(t.cols.len(), &bytes)?));
                    }
                }
                return Ok((rows, Some(ix.name.clone())));
            }
        }
    }
    Ok((scan_table(r, t)?, None))
}

fn matching_rows(r: &impl Reader, t: &Table, filter: &[Cond]) -> Result<Vec<(u64, Vec<Value>)>> {
    let cols = t.src_cols(&t.name);
    let checks = compile_conds(&cols, filter)?;
    let (rows, _) = candidates(r, t, &cols, filter)?;
    Ok(rows
        .into_iter()
        .filter(|(_, row)| row_matches(row, &checks))
        .collect())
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

// ---- SELECT ------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
enum RItem {
    Col(usize),
    Agg(AggFn, Option<usize>),
}

fn resolve_item(cols: &[SrcCol], item: &SelItem) -> Result<RItem> {
    match item {
        SelItem::Col(c) => Ok(RItem::Col(resolve(cols, c)?)),
        SelItem::Agg(f, None) => Ok(RItem::Agg(*f, None)),
        SelItem::Agg(f, Some(c)) => {
            let i = resolve(cols, c)?;
            if *f == AggFn::Sum && cols.get(i).map(|s| s.ty) != Some(Ty::Int) {
                return sql_err("SUM requires an INT column");
            }
            Ok(RItem::Agg(*f, Some(i)))
        }
    }
}

fn eval_agg(f: AggFn, col: Option<usize>, rows: &[&Vec<Value>]) -> Result<Value> {
    let vals = || {
        rows.iter()
            .filter_map(move |r| col.and_then(|c| r.get(c)))
            .filter(|v| **v != Value::Null)
    };
    Ok(match f {
        AggFn::Count => match col {
            None => Value::Int(rows.len() as i64),
            Some(_) => Value::Int(vals().count() as i64),
        },
        AggFn::Sum => {
            let mut acc: Option<i64> = None;
            for v in vals() {
                if let Value::Int(i) = v {
                    acc = Some(
                        acc.unwrap_or(0)
                            .checked_add(*i)
                            .ok_or_else(|| Error::Sql("SUM overflows INT".into()))?,
                    );
                }
            }
            acc.map_or(Value::Null, Value::Int)
        }
        AggFn::Min => vals()
            .min_by(|a, b| cmp_values(a, b))
            .cloned()
            .unwrap_or(Value::Null),
        AggFn::Max => vals()
            .max_by(|a, b| cmp_values(a, b))
            .cloned()
            .unwrap_or(Value::Null),
    })
}

fn source_rows(r: &impl Reader, s: &SelectStmt) -> Result<(Vec<SrcCol>, Vec<Vec<Value>>, String)> {
    let t1 = find_table(r, &s.from)?;
    let a1 = s.alias.clone().unwrap_or_else(|| t1.name.clone());
    let Some(j) = &s.join else {
        let cols = t1.src_cols(&a1);
        let (rows, ix) = candidates(r, &t1, &cols, &s.filter)?;
        let plan = match ix {
            Some(name) => format!("index lookup on {} using {name}", t1.name),
            None => format!("full scan of {}", t1.name),
        };
        return Ok((cols, rows.into_iter().map(|(_, r)| r).collect(), plan));
    };
    let t2 = find_table(r, &j.table)?;
    let a2 = j.alias.clone().unwrap_or_else(|| t2.name.clone());
    if a1 == a2 {
        return sql_err("joined tables need distinct names or aliases");
    }
    let mut cols = t1.src_cols(&a1);
    let lw = cols.len();
    cols.extend(t2.src_cols(&a2));
    let a = resolve(&cols, &j.on_left)?;
    let b = resolve(&cols, &j.on_right)?;
    let (li, ri) = match (a < lw, b < lw) {
        (true, false) => (a, b - lw),
        (false, true) => (b, a - lw),
        _ => return sql_err("JOIN ... ON must compare one column from each table"),
    };
    let (lt, rt) = (cols.get(li).map(|c| c.ty), cols.get(lw + ri).map(|c| c.ty));
    if lt != rt {
        return sql_err("JOIN columns have different types");
    }
    let left: Vec<Vec<Value>> = scan_table(r, &t1)?.into_iter().map(|(_, r)| r).collect();
    let right: Vec<Vec<Value>> = scan_table(r, &t2)?.into_iter().map(|(_, r)| r).collect();
    let mut map: BTreeMap<Vec<u8>, Vec<usize>> = BTreeMap::new();
    for (i, row) in right.iter().enumerate() {
        if let Some(v) = row.get(ri).filter(|v| **v != Value::Null) {
            map.entry(encode_row(std::slice::from_ref(v)))
                .or_default()
                .push(i);
        }
    }
    let nulls = vec![Value::Null; t2.cols.len()];
    let mut out = Vec::new();
    for l in &left {
        let hits = l
            .get(li)
            .filter(|v| **v != Value::Null)
            .and_then(|v| map.get(&encode_row(std::slice::from_ref(v))));
        let mut push = |rr: &[Value]| -> Result<()> {
            if out.len() >= MAX_SCAN {
                return Err(Error::Limit("join result exceeds maximum row count"));
            }
            out.push(l.iter().chain(rr).cloned().collect::<Vec<_>>());
            Ok(())
        };
        match hits {
            Some(idxs) => {
                for i in idxs {
                    push(right.get(*i).map_or(&nulls[..], |r| &r[..]))?;
                }
            }
            None if j.left_outer => push(&nulls)?,
            None => {}
        }
    }
    let kind = if j.left_outer { "left" } else { "inner" };
    let plan = format!(
        "hash join ({kind}) of {} and {}; full scans",
        t1.name, t2.name
    );
    Ok((cols, out, plan))
}

fn select(r: &impl Reader, s: &SelectStmt) -> Result<(QueryResult, String)> {
    let aliased;
    let s = match (&s.order, &s.items) {
        (Some((SelItem::Col(name), desc)), Some(items)) if !name.contains('.') => {
            match s
                .aliases
                .iter()
                .position(|a| a.as_deref() == Some(name.as_str()))
            {
                Some(i) => {
                    let mut c = s.clone();
                    c.order = items.get(i).map(|it| (it.clone(), *desc));
                    aliased = c;
                    &aliased
                }
                None => s,
            }
        }
        _ => s,
    };
    let (cols, rows, plan) = source_rows(r, s)?;
    let checks = compile_conds(&cols, &s.filter)?;
    let rows: Vec<Vec<Value>> = rows
        .into_iter()
        .filter(|row| row_matches(row, &checks))
        .collect();

    let items: Vec<SelItem> = match &s.items {
        Some(v) => v.clone(),
        None => cols
            .iter()
            .map(|c| SelItem::Col(format!("{}.{}", c.alias, c.name)))
            .collect(),
    };
    let ritems = items
        .iter()
        .map(|i| resolve_item(&cols, i))
        .collect::<Result<Vec<_>>>()?;
    let names: Vec<String> = output_names(&items, &s.aliases);
    let aggregated = !s.group_by.is_empty()
        || !s.having.is_empty()
        || ritems.iter().any(|i| matches!(i, RItem::Agg(..)));

    let out_rows: Vec<Vec<Value>> = if aggregated {
        if s.items.is_none() {
            return sql_err("SELECT * cannot be combined with aggregation");
        }
        aggregate(&cols, &rows, &ritems, s)?
    } else {
        let mut rows = rows;
        if let Some((item, desc)) = &s.order {
            let RItem::Col(i) = resolve_item(&cols, item)? else {
                return sql_err("aggregate in ORDER BY requires aggregation");
            };
            // Stable sort: ties keep primary-key order, so results are deterministic.
            rows.sort_by(|a, b| {
                let o = cmp_values(
                    a.get(i).unwrap_or(&Value::Null),
                    b.get(i).unwrap_or(&Value::Null),
                );
                if *desc {
                    o.reverse()
                } else {
                    o
                }
            });
        }
        rows.iter()
            .map(|row| {
                ritems
                    .iter()
                    .map(|it| match it {
                        RItem::Col(i) => row.get(*i).cloned().unwrap_or(Value::Null),
                        RItem::Agg(..) => Value::Null,
                    })
                    .collect()
            })
            .collect()
    };

    let mut out_rows = out_rows;
    if s.distinct {
        let mut seen = std::collections::BTreeSet::new();
        out_rows.retain(|r| seen.insert(encode_row(r)));
    }
    let take = s
        .limit
        .map_or(usize::MAX, |l| usize::try_from(l).unwrap_or(usize::MAX));
    out_rows.truncate(take);
    Ok((
        QueryResult {
            columns: names,
            rows: out_rows,
            affected: 0,
            tag: "SELECT",
            types: ritems.iter().map(|i| item_ty(&cols, i)).collect(),
        },
        plan,
    ))
}

fn output_names(items: &[SelItem], aliases: &[Option<String>]) -> Vec<String> {
    items
        .iter()
        .enumerate()
        .map(|(i, it)| {
            aliases
                .get(i)
                .cloned()
                .flatten()
                .unwrap_or_else(|| it.name())
        })
        .collect()
}

fn item_ty(cols: &[SrcCol], it: &RItem) -> Ty {
    match it {
        RItem::Col(i) | RItem::Agg(AggFn::Min | AggFn::Max, Some(i)) => {
            cols.get(*i).map_or(Ty::Text, |c| c.ty)
        }
        RItem::Agg(..) => Ty::Int,
    }
}

/// Output column names and types of a SELECT without reading any rows.
fn describe_select(r: &impl Reader, s: &SelectStmt) -> Result<(Vec<String>, Vec<Ty>)> {
    let t1 = find_table(r, &s.from)?;
    let a1 = s.alias.clone().unwrap_or_else(|| t1.name.clone());
    let mut cols = t1.src_cols(&a1);
    if let Some(j) = &s.join {
        let t2 = find_table(r, &j.table)?;
        cols.extend(t2.src_cols(&j.alias.clone().unwrap_or_else(|| t2.name.clone())));
    }
    let items: Vec<SelItem> = match &s.items {
        Some(v) => v.clone(),
        None => cols
            .iter()
            .map(|c| SelItem::Col(format!("{}.{}", c.alias, c.name)))
            .collect(),
    };
    let ritems = items
        .iter()
        .map(|i| resolve_item(&cols, i))
        .collect::<Result<Vec<_>>>()?;
    Ok((
        output_names(&items, &s.aliases),
        ritems.iter().map(|i| item_ty(&cols, i)).collect(),
    ))
}

fn mark_param(types: &mut [Ty], v: &Value, ty: Ty) {
    if let Value::Untyped(s) = v {
        if let Some(slot) = s
            .parse::<usize>()
            .ok()
            .and_then(|k| k.checked_sub(1))
            .and_then(|k| types.get_mut(k))
        {
            *slot = ty;
        }
    }
}

fn select_cols(r: &impl Reader, s: &SelectStmt) -> Result<Vec<SrcCol>> {
    let t1 = find_table(r, &s.from)?;
    let mut cols = t1.src_cols(&s.alias.clone().unwrap_or_else(|| t1.name.clone()));
    if let Some(j) = &s.join {
        let t2 = find_table(r, &j.table)?;
        cols.extend(t2.src_cols(&j.alias.clone().unwrap_or_else(|| t2.name.clone())));
    }
    Ok(cols)
}

/// Describe `stmt` (parsed with numbered `Untyped` placeholders): result columns
/// and the type each `$n` takes from the column it is compared with or stored in.
fn describe_stmt(r: &impl Reader, stmt: &Stmt, n: usize) -> Result<Description> {
    let mut types = vec![Ty::Text; n];
    let mut columns = Vec::new();
    let mark_conds = |types: &mut [Ty], cols: &[SrcCol], conds: &[Cond]| -> Result<()> {
        for c in conds {
            let i = resolve(cols, &c.col)?;
            if let Some(sc) = cols.get(i) {
                mark_param(types, &c.lit, sc.ty);
            }
        }
        Ok(())
    };
    match stmt {
        Stmt::Select(s) => {
            let (names, tys) = describe_select(r, s)?;
            columns = names.into_iter().zip(tys).collect();
            let cols = select_cols(r, s)?;
            mark_conds(&mut types, &cols, &s.filter)?;
            for h in &s.having {
                let ty = item_ty(&cols, &resolve_item(&cols, &h.item)?);
                mark_param(&mut types, &h.lit, ty);
            }
        }
        Stmt::Explain(_) => columns.push(("plan".to_string(), Ty::Text)),
        Stmt::Insert { table, cols, rows } => {
            let t = find_table(r, table)?;
            let targets: Vec<usize> = match cols {
                None => (0..t.cols.len()).collect(),
                Some(names) => names
                    .iter()
                    .map(|n| t.col_index(n))
                    .collect::<Result<_>>()?,
            };
            for row in rows {
                for (i, v) in targets.iter().zip(row) {
                    if let Some(c) = t.cols.get(*i) {
                        mark_param(&mut types, v, c.ty);
                    }
                }
            }
        }
        Stmt::Update { table, set, filter } => {
            let t = find_table(r, table)?;
            for (name, v) in set {
                let ty = t.cols.get(t.col_index(name)?).map_or(Ty::Text, |c| c.ty);
                mark_param(&mut types, v, ty);
            }
            mark_conds(&mut types, &t.src_cols(&t.name), filter)?;
        }
        Stmt::Delete { table, filter } => {
            let t = find_table(r, table)?;
            mark_conds(&mut types, &t.src_cols(&t.name), filter)?;
        }
        _ => {}
    }
    Ok(Description {
        param_count: n,
        param_types: types,
        columns,
    })
}

fn aggregate(
    cols: &[SrcCol],
    rows: &[Vec<Value>],
    ritems: &[RItem],
    s: &SelectStmt,
) -> Result<Vec<Vec<Value>>> {
    let group_idx = s
        .group_by
        .iter()
        .map(|g| resolve(cols, g))
        .collect::<Result<Vec<_>>>()?;
    let check_item = |it: &RItem| -> Result<()> {
        match it {
            RItem::Col(i) if !group_idx.contains(i) => {
                sql_err("column must appear in GROUP BY or inside an aggregate")
            }
            _ => Ok(()),
        }
    };
    ritems.iter().try_for_each(check_item)?;

    // Groups in first-appearance order.
    let mut order: Vec<Vec<&Vec<Value>>> = Vec::new();
    if group_idx.is_empty() {
        order.push(rows.iter().collect());
    } else {
        let mut index: BTreeMap<Vec<u8>, usize> = BTreeMap::new();
        for row in rows {
            let key: Vec<Value> = group_idx
                .iter()
                .map(|i| row.get(*i).cloned().unwrap_or(Value::Null))
                .collect();
            let slot = *index.entry(encode_row(&key)).or_insert_with(|| {
                order.push(Vec::new());
                order.len() - 1
            });
            if let Some(g) = order.get_mut(slot) {
                g.push(row);
            }
        }
    }

    let eval = |it: &RItem, g: &[&Vec<Value>]| -> Result<Value> {
        match it {
            RItem::Col(i) => Ok(g
                .first()
                .and_then(|r| r.get(*i))
                .cloned()
                .unwrap_or(Value::Null)),
            RItem::Agg(f, c) => eval_agg(*f, *c, g),
        }
    };
    let type_of = |it: &RItem| -> Option<Ty> {
        match it {
            RItem::Col(i) => cols.get(*i).map(|c| c.ty),
            RItem::Agg(AggFn::Count | AggFn::Sum, _) => Some(Ty::Int),
            RItem::Agg(_, Some(i)) => cols.get(*i).map(|c| c.ty),
            RItem::Agg(_, None) => None,
        }
    };

    let having = s
        .having
        .iter()
        .map(|h| {
            let it = resolve_item(cols, &h.item)?;
            check_item(&it)?;
            let mut lit = h.lit.clone();
            if !matches!(h.op, Op::IsNull | Op::IsNotNull) {
                let Some(ty) = type_of(&it) else {
                    return sql_err("HAVING literal has the wrong type");
                };
                lit = coerce(&lit, ty)?;
                if !lit.fits(ty) || lit == Value::Null {
                    return sql_err("HAVING literal has the wrong type");
                }
            }
            Ok((it, h.op, lit))
        })
        .collect::<Result<Vec<_>>>()?;
    let order_item = s
        .order
        .as_ref()
        .map(|(it, desc)| -> Result<(RItem, bool)> {
            let it = resolve_item(cols, it)?;
            check_item(&it)?;
            Ok((it, *desc))
        })
        .transpose()?;

    let mut kept: Vec<(Vec<Value>, Value)> = Vec::new();
    for g in &order {
        let mut pass = true;
        for (it, op, lit) in &having {
            if !test_value(&eval(it, g)?, *op, lit) {
                pass = false;
                break;
            }
        }
        if !pass {
            continue;
        }
        let out = ritems
            .iter()
            .map(|it| eval(it, g))
            .collect::<Result<Vec<_>>>()?;
        let key = match &order_item {
            Some((it, _)) => eval(it, g)?,
            None => Value::Null,
        };
        kept.push((out, key));
    }
    if let Some((_, desc)) = order_item {
        kept.sort_by(|a, b| {
            let o = cmp_values(&a.1, &b.1);
            if desc {
                o.reverse()
            } else {
                o
            }
        });
    }
    Ok(kept.into_iter().map(|(r, _)| r).collect())
}

// ---- writes --------------------------------------------------------------------

fn next_index_id(tables: &[Table]) -> Result<u16> {
    let max = tables
        .iter()
        .flat_map(|t| t.indexes.iter().map(|i| i.id))
        .max()
        .unwrap_or(0);
    max.checked_add(1)
        .ok_or(Error::Limit("index ids exhausted"))
}

fn create_table(tx: &mut Tx<'_>, name: String, cols: Vec<ColDef>) -> Result<u64> {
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
    let mut next = next_index_id(&existing)?;
    let mut indexes = Vec::new();
    for (i, c) in cols.iter().enumerate().filter(|(_, c)| c.unique && !c.pk) {
        indexes.push(IndexDef {
            id: next,
            name: format!("{name}_{}_key", c.name),
            col: i,
            unique: true,
        });
        next = next
            .checked_add(1)
            .ok_or(Error::Limit("index ids exhausted"))?;
    }
    let table = Table {
        id,
        name,
        cols,
        pk,
        indexes,
    };
    tx.put(Model::Document, u64::from(id), &encode_schema(&table)?)?;
    Ok(0)
}

fn create_index(tx: &mut Tx<'_>, name: &str, table: &str, col: &str, unique: bool) -> Result<u64> {
    let all = catalog(tx)?;
    if all.iter().flat_map(|t| &t.indexes).any(|i| i.name == name) {
        return sql_err(format!("index {name} already exists"));
    }
    let mut t = find_table(tx, table)?;
    let ci = t.col_index(col)?;
    if ci == t.pk {
        return sql_err("the primary key is already indexed");
    }
    t.indexes.push(IndexDef {
        id: next_index_id(&all)?,
        name: name.to_string(),
        col: ci,
        unique,
    });
    let ix = t
        .indexes
        .last()
        .cloned()
        .ok_or(Error::Corruption("index list"))?;
    let only = Table {
        indexes: vec![ix],
        ..t.clone()
    };
    let mut n = 0;
    for (_, row) in scan_table(tx, &t)? {
        let pk = pk_of(&t, &row)?;
        index_add(tx, &only, &row, pk)?;
        n += 1;
    }
    tx.put(Model::Document, u64::from(t.id), &encode_schema(&t)?)?;
    Ok(n)
}

fn drop_table(tx: &mut Tx<'_>, name: &str) -> Result<u64> {
    let t = find_table(tx, name)?;
    let (lo, hi) = t.range();
    let mut n = 0;
    for (id, _) in tx.scan(Model::Relational, lo, hi)? {
        tx.delete(Model::Relational, id)?;
        n += 1;
    }
    for ix in &t.indexes {
        let lo = u64::from(ix.id) << 48;
        for (id, _) in tx.scan(Model::Index, lo, lo | HASH_MASK)? {
            tx.delete(Model::Index, id)?;
        }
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
        for (slot, col) in row.iter_mut().zip(&t.cols) {
            *slot = coerce(slot, col.ty)?;
        }
        check_row(&t, &row)?;
        let pk = pk_of(&t, &row)?;
        let id = t.row_id(pk)?;
        if tx.get(Model::Relational, id).is_some() {
            return sql_err("duplicate primary key");
        }
        tx.put(Model::Relational, id, &encode_row(&row))?;
        index_add(tx, &t, &row, pk)?;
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
            let ty = t.cols.get(i).map_or(Ty::Text, |c| c.ty);
            Ok((i, coerce(v, ty)?))
        })
        .collect::<Result<Vec<_>>>()?;
    let mut n = 0;
    for (id, old) in matching_rows(tx, &t, filter)? {
        let pk = pk_of(&t, &old)?;
        let mut row = old.clone();
        for (i, v) in &assigns {
            if let Some(slot) = row.get_mut(*i) {
                *slot = v.clone();
            }
        }
        check_row(&t, &row)?;
        index_remove(tx, &t, &old, pk)?;
        tx.put(Model::Relational, id, &encode_row(&row))?;
        index_add(tx, &t, &row, pk)?;
        n += 1;
    }
    Ok(n)
}

fn delete(tx: &mut Tx<'_>, table: &str, filter: &[Cond]) -> Result<u64> {
    let t = find_table(tx, table)?;
    let mut n = 0;
    for (id, row) in matching_rows(tx, &t, filter)? {
        let pk = pk_of(&t, &row)?;
        index_remove(tx, &t, &row, pk)?;
        tx.delete(Model::Relational, id)?;
        n += 1;
    }
    Ok(n)
}

// ---- engine and sessions ---------------------------------------------------------

fn affected(n: u64) -> QueryResult {
    QueryResult {
        affected: n,
        ..QueryResult::default()
    }
}

fn explain_result(plan: String) -> QueryResult {
    QueryResult {
        columns: vec!["plan".into()],
        rows: vec![vec![Value::Text(plan)]],
        affected: 0,
        types: vec![Ty::Text],
        tag: "EXPLAIN",
    }
}

/// Execute a non-transaction-control statement inside a transaction.
fn tagged(mut r: QueryResult, tag: &'static str) -> QueryResult {
    r.tag = tag;
    r
}

fn apply(tx: &mut Tx<'_>, stmt: Stmt) -> Result<QueryResult> {
    match stmt {
        Stmt::Select(s) => select(tx, &s).map(|(r, _)| tagged(r, "SELECT")),
        Stmt::Explain(s) => select(tx, &s).map(|(_, plan)| tagged(explain_result(plan), "EXPLAIN")),
        Stmt::CreateTable { name, cols } => {
            create_table(tx, name, cols).map(|n| tagged(affected(n), "CREATE TABLE"))
        }
        Stmt::CreateIndex {
            name,
            table,
            col,
            unique,
        } => create_index(tx, &name, &table, &col, unique)
            .map(|n| tagged(affected(n), "CREATE INDEX")),
        Stmt::DropTable { name } => {
            drop_table(tx, &name).map(|n| tagged(affected(n), "DROP TABLE"))
        }
        Stmt::Insert { table, cols, rows } => {
            insert(tx, &table, cols, rows).map(|n| tagged(affected(n), "INSERT"))
        }
        Stmt::Update { table, set, filter } => {
            update(tx, &table, &set, &filter).map(|n| tagged(affected(n), "UPDATE"))
        }
        Stmt::Delete { table, filter } => {
            delete(tx, &table, &filter).map(|n| tagged(affected(n), "DELETE"))
        }
        Stmt::Begin | Stmt::Commit | Stmt::Rollback => {
            sql_err("transaction control is only available through a session")
        }
    }
}

fn check_tenant(p: &Principal) -> Result<()> {
    if p.tenant() == TenantId(0) {
        return Err(Error::Denied("tenant 0 is reserved for the system"));
    }
    Ok(())
}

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

    /// Parse and execute one autocommit statement as `p`.
    pub fn execute(&self, p: &Principal, sql: &str) -> Result<QueryResult> {
        self.execute_with(p, sql, &[])
    }

    /// Like [`Engine::execute`], binding `$n` placeholders to `params`.
    pub fn execute_with(&self, p: &Principal, sql: &str, params: &[Value]) -> Result<QueryResult> {
        check_tenant(p)?;
        run_autocommit(&self.store, p, parse_with(sql, params)?)
    }

    /// Start a session that supports BEGIN/COMMIT/ROLLBACK.
    pub fn session(&self, p: &Principal) -> Result<Session<'_>> {
        check_tenant(p)?;
        Ok(Session {
            store: &self.store,
            principal: *p,
            tx: None,
        })
    }
}

fn run_autocommit(store: &Store, p: &Principal, stmt: Stmt) -> Result<QueryResult> {
    match stmt {
        Stmt::Select(s) => {
            let snap = store.snapshot(p)?;
            select(&snap, &s).map(|(r, _)| r)
        }
        Stmt::Explain(s) => {
            let snap = store.snapshot(p)?;
            select(&snap, &s).map(|(_, plan)| explain_result(plan))
        }
        Stmt::Begin | Stmt::Commit | Stmt::Rollback => {
            sql_err("transaction control is only available through a session")
        }
        write => store.transact(p, |tx| apply(tx, write)).map(|(r, _)| r),
    }
}

/// `Some(kind)` when `sql` is a schema-changing statement (for audit logging).
pub fn ddl_kind(sql: &str) -> Option<&'static str> {
    match parse(sql) {
        Ok(Stmt::CreateTable { .. }) => Some("create table"),
        Ok(Stmt::CreateIndex { .. }) => Some("create index"),
        Ok(Stmt::DropTable { .. }) => Some("drop table"),
        _ => None,
    }
}

/// Statement metadata for prepared-statement style clients.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Description {
    /// Highest `$n` placeholder used.
    pub param_count: usize,
    /// Type of each `$n` placeholder, inferred from context (text when unknown).
    pub param_types: Vec<Ty>,
    /// Result columns (empty for statements that return no rows).
    pub columns: Vec<(String, Ty)>,
}

/// A connection-like handle. Without BEGIN each statement autocommits; after
/// BEGIN statements share one transaction that holds the store's write gate
/// until COMMIT, ROLLBACK or drop (see `Store::begin` for the lifetime bound).
/// A failing statement inside a transaction is undone alone; the transaction
/// stays open (unlike PostgreSQL, it is not marked aborted).
pub struct Session<'a> {
    store: &'a Store,
    principal: Principal,
    tx: Option<Transaction<'a>>,
}

impl Session<'_> {
    /// Parameter types, parameter count and result columns of a statement,
    /// without running it.
    pub fn describe(&mut self, sql: &str) -> Result<Description> {
        let n = param_count(sql)?;
        let placeholders: Vec<Value> = (1..=n).map(|i| Value::Untyped(i.to_string())).collect();
        let stmt = parse_with(sql, &placeholders)?;
        match self.tx.as_mut() {
            Some(tx) => tx.with(|t| describe_stmt(t, &stmt, n)),
            None => {
                let snap = self.store.snapshot(&self.principal)?;
                describe_stmt(&snap, &stmt, n)
            }
        }
    }

    /// True between BEGIN and COMMIT/ROLLBACK.
    pub fn in_transaction(&self) -> bool {
        self.tx.is_some()
    }

    /// Execute one statement.
    pub fn execute(&mut self, sql: &str) -> Result<QueryResult> {
        self.execute_with(sql, &[])
    }

    /// Execute one statement with `$n` parameters.
    pub fn execute_with(&mut self, sql: &str, params: &[Value]) -> Result<QueryResult> {
        match parse_with(sql, params)? {
            Stmt::Begin => {
                if self.tx.is_some() {
                    return sql_err("a transaction is already open");
                }
                self.tx = Some(self.store.begin(&self.principal, BEGIN_WAIT)?);
                Ok(tagged(QueryResult::default(), "BEGIN"))
            }
            Stmt::Commit => {
                let Some(tx) = self.tx.take() else {
                    return sql_err("no transaction is open");
                };
                tx.commit()?;
                Ok(tagged(QueryResult::default(), "COMMIT"))
            }
            Stmt::Rollback => {
                let Some(tx) = self.tx.take() else {
                    return sql_err("no transaction is open");
                };
                tx.rollback();
                Ok(tagged(QueryResult::default(), "ROLLBACK"))
            }
            stmt => match self.tx.as_mut() {
                Some(tx) => tx.with(|t| apply(t, stmt)),
                None => run_autocommit(self.store, &self.principal, stmt),
            },
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;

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

    fn int(i: i64) -> Value {
        Value::Int(i)
    }

    fn text(s: &str) -> Value {
        Value::Text(s.into())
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
            vec![vec![text("bolt"), int(10)], vec![text("cog"), int(5)]]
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
            vec![vec![int(2)]]
        );
        assert_eq!(
            rows(&e, "select id from items order by qty")[0],
            vec![int(2)],
            "NULL sorts first"
        );
        assert_eq!(
            rows(&e, "select id from items order by id desc limit 2"),
            vec![vec![int(3)], vec![int(2)]]
        );
    }

    #[test]
    fn constraints_are_enforced_atomically() {
        let (e, _) = engine("constraints");
        setup(&e);
        let me = p(1);
        for bad in [
            "insert into items values (1,'dup',1,true)",
            "insert into items values (9,NULL,1,true)",
            "insert into items values (9,5,1,true)",
            "insert into items (id) values (9)",
            "insert into items values (20,'a',1,true),(1,'b',1,true)",
            "insert into items values (-1,'neg',1,true)",
            "create table items (id int primary key)",
            "create table x (a int, b int)",
            "select nope from items",
            "select * from items where qty = 'x'",
            "select * from missing",
        ] {
            assert!(e.execute(&me, bad).is_err(), "{bad}");
        }
        assert_eq!(rows(&e, "select id from items").len(), 3);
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
            vec![vec![int(99)]]
        );
        assert!(e.execute(&me, "update items set id = 7").is_err());
        assert!(e.execute(&me, "update items set name = NULL").is_err());
        assert_eq!(
            e.execute(&me, "delete from items where ok = false")
                .unwrap()
                .affected,
            1
        );
        assert_eq!(e.execute(&me, "delete from items").unwrap().affected, 2);
        assert!(rows(&e, "select id from items").is_empty());
    }

    #[test]
    fn drop_table_removes_rows_and_name_is_reusable() {
        let (e, _) = engine("drop");
        setup(&e);
        let me = p(1);
        e.execute(&me, "create index qi on items (qty)").unwrap();
        assert_eq!(e.execute(&me, "drop table items").unwrap().affected, 3);
        assert!(e.execute(&me, "select * from items").is_err());
        e.execute(&me, "create table items (id int primary key, qty int)")
            .unwrap();
        e.execute(&me, "create index qi on items (qty)").unwrap();
        assert!(rows(&e, "select * from items").is_empty());
        let leftovers = e
            .store()
            .snapshot(&me)
            .unwrap()
            .scan(Model::Index, 0, u64::MAX)
            .unwrap();
        assert!(
            leftovers.is_empty(),
            "no index entries survive the dropped table or its re-created empty twin"
        );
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
    fn system_tenant_is_denied() {
        let (e, _) = engine("tenant0");
        assert!(matches!(
            e.execute(&p(0), "select 1"),
            Err(Error::Denied(_))
        ));
        assert!(e.session(&p(0)).is_err());
    }

    #[test]
    fn parameters_are_values_not_syntax() {
        let (e, _) = engine("params");
        setup(&e);
        let me = p(1);
        let evil = text("x'); drop table items; --");
        e.execute_with(
            &me,
            "insert into items values ($1, $2, $3, $4)",
            &[int(4), evil.clone(), Value::Null, Value::Bool(true)],
        )
        .unwrap();
        let r = e
            .execute_with(&me, "select name from items where id = $1", &[int(4)])
            .unwrap();
        assert_eq!(r.rows, vec![vec![evil.clone()]]);
        let r = e
            .execute_with(&me, "select id from items where name = $1", &[evil])
            .unwrap();
        assert_eq!(r.rows, vec![vec![int(4)]]);
        assert_eq!(rows(&e, "select id from items").len(), 4);
        assert!(e
            .execute_with(&me, "select id from items where id = $1", &[text("1")])
            .is_err());
    }

    #[test]
    fn aggregates_group_by_having() {
        let (e, _) = engine("agg");
        let me = p(1);
        e.execute(
            &me,
            "create table s (id int primary key, region text, amt int)",
        )
        .unwrap();
        e.execute(
            &me,
            "insert into s values (1,'eu',10),(2,'eu',20),(3,'us',5),(4,'us',NULL),(5,'ap',7)",
        )
        .unwrap();
        assert_eq!(
            rows(
                &e,
                "select count(*), count(amt), sum(amt), min(amt), max(amt) from s"
            ),
            vec![vec![int(5), int(4), int(42), int(5), int(20)]]
        );
        let r = rows(
            &e,
            "select region, count(*), sum(amt) from s group by region order by sum(amt) desc",
        );
        assert_eq!(
            r,
            vec![
                vec![text("eu"), int(2), int(30)],
                vec![text("ap"), int(1), int(7)],
                vec![text("us"), int(2), int(5)],
            ]
        );
        let r = rows(
            &e,
            "select region from s group by region having count(*) > 1 order by region",
        );
        assert_eq!(r, vec![vec![text("eu")], vec![text("us")]]);
        // Aggregate over no rows: one row of COUNT 0 / NULLs; with GROUP BY: no rows.
        assert_eq!(
            rows(&e, "select count(*), sum(amt) from s where id > 100"),
            vec![vec![int(0), Value::Null]]
        );
        assert!(rows(
            &e,
            "select region, count(*) from s where id > 100 group by region"
        )
        .is_empty());
        for bad in [
            "select region, count(*) from s",
            "select * from s group by region",
            "select sum(region) from s group by region",
            "select region from s group by region having count(*) > 'x'",
            "select id from s group by region",
        ] {
            assert!(e.execute(&me, bad).is_err(), "{bad}");
        }
        e.execute(&me, "insert into s values (6,'eu',9223372036854775807)")
            .unwrap();
        assert!(
            e.execute(&me, "select sum(amt) from s").is_err(),
            "SUM overflow is an error"
        );
    }

    #[test]
    fn distinct_and_qualified_names() {
        let (e, _) = engine("distinct");
        setup(&e);
        e.execute(&p(1), "insert into items values (4,'bolt',1,true)")
            .unwrap();
        assert_eq!(rows(&e, "select distinct name from items").len(), 3);
        assert_eq!(
            rows(&e, "select i.name from items i where i.id = 1"),
            vec![vec![text("bolt")]]
        );
        assert!(e.execute(&p(1), "select x.name from items i").is_err());
    }

    #[test]
    fn inner_and_left_joins() {
        let (e, _) = engine("join");
        let me = p(1);
        e.execute(&me, "create table c (id int primary key, name text)")
            .unwrap();
        e.execute(
            &me,
            "create table o (id int primary key, cid int, total int)",
        )
        .unwrap();
        e.execute(&me, "insert into c values (1,'ann'),(2,'bob'),(3,'cy')")
            .unwrap();
        e.execute(
            &me,
            "insert into o values (10,1,5),(11,1,7),(12,2,9),(13,NULL,1),(14,99,2)",
        )
        .unwrap();
        let r = rows(
            &e,
            "select c.name, o.total from c join o on c.id = o.cid order by o.total",
        );
        assert_eq!(
            r,
            vec![
                vec![text("ann"), int(5)],
                vec![text("ann"), int(7)],
                vec![text("bob"), int(9)]
            ]
        );
        let r = rows(
            &e,
            "select c.name, o.id from c left join o on o.cid = c.id where c.id = 3",
        );
        assert_eq!(r, vec![vec![text("cy"), Value::Null]]);
        let r = rows(&e, "select c.name, count(o.id), sum(o.total) from c left join o on c.id = o.cid group by c.name order by c.name");
        assert_eq!(
            r,
            vec![
                vec![text("ann"), int(2), int(12)],
                vec![text("bob"), int(1), int(9)],
                vec![text("cy"), int(0), Value::Null],
            ]
        );
        assert!(
            e.execute(&me, "select id from c join o on c.id = o.cid")
                .is_err(),
            "ambiguous column"
        );
        assert!(e
            .execute(&me, "select * from c join o on c.id = c.id")
            .is_err());
        assert!(e
            .execute(&me, "select * from c join o on c.name = o.cid")
            .is_err());
        assert!(e
            .execute(&me, "select * from c a join o a on a.id = a.cid")
            .is_err());
    }

    #[test]
    fn indexes_speed_lookups_and_stay_consistent() {
        let (e, d) = engine("index");
        let me = p(1);
        e.execute(&me, "create table u (id int primary key, tag text, n int)")
            .unwrap();
        let mut values = Vec::new();
        for i in 0..200 {
            values.push(format!("({i},'t{}',{})", i % 7, i % 5));
        }
        e.execute(&me, &format!("insert into u values {}", values.join(",")))
            .unwrap();
        e.execute(&me, "create index u_tag on u (tag)").unwrap(); // backfill
        let plan = |sql: &str| match &e.execute(&me, sql).unwrap().rows[0][0] {
            Value::Text(t) => t.clone(),
            _ => panic!(),
        };
        assert_eq!(
            plan("explain select * from u where tag = 't3'"),
            "index lookup on u using u_tag"
        );
        assert_eq!(
            plan("explain select * from u where n = 3"),
            "full scan of u"
        );
        assert_eq!(
            plan("explain select * from u where tag <> 't3'"),
            "full scan of u"
        );

        let check = |e: &Engine| {
            for t in 0..7 {
                let via_index = e
                    .execute(
                        &me,
                        &format!("select id from u where tag = 't{t}' order by id"),
                    )
                    .unwrap()
                    .rows;
                // `tag || ''` style bypass: a range predicate forces a full scan
                let via_scan = e
                    .execute(
                        &me,
                        &format!(
                            "select id from u where tag >= 't{t}' and tag <= 't{t}' order by id"
                        ),
                    )
                    .unwrap()
                    .rows;
                assert_eq!(via_index, via_scan, "tag t{t}");
            }
        };
        check(&e);
        e.execute(&me, "update u set tag = 't0' where n = 1")
            .unwrap();
        e.execute(&me, "update u set tag = NULL where id < 10")
            .unwrap();
        e.execute(&me, "delete from u where n = 2").unwrap();
        e.execute(&me, "insert into u values (500,'t3',0)").unwrap();
        check(&e);
        e.store().checkpoint().unwrap();
        drop(e);
        let e = Engine::open(&d).unwrap();
        check(&e);
        assert!(
            e.execute(&me, "create index u_tag on u (n)").is_err(),
            "duplicate index name"
        );
        assert!(
            e.execute(&me, "create index x on u (id)").is_err(),
            "pk is already indexed"
        );
    }

    #[test]
    fn unique_constraints() {
        let (e, _) = engine("unique");
        let me = p(1);
        e.execute(
            &me,
            "create table a (id int primary key, email text unique, n int)",
        )
        .unwrap();
        e.execute(
            &me,
            "insert into a values (1,'x@y',1),(2,NULL,2),(3,NULL,3)",
        )
        .unwrap();
        assert!(e.execute(&me, "insert into a values (4,'x@y',4)").is_err());
        assert!(e
            .execute(&me, "update a set email = 'x@y' where id = 2")
            .is_err());
        e.execute(&me, "update a set email = 'z@y' where id = 1")
            .unwrap();
        e.execute(&me, "insert into a values (4,'x@y',4)").unwrap();
        assert_eq!(rows(&e, "select count(*) from a"), vec![vec![int(4)]]);
        e.execute(&me, "create table b (id int primary key, v int)")
            .unwrap();
        e.execute(&me, "insert into b values (1,5),(2,5)").unwrap();
        assert!(
            e.execute(&me, "create unique index bv on b (v)").is_err(),
            "existing duplicates"
        );
        e.execute(&me, "create index bv on b (v)").unwrap();
    }

    #[test]
    fn sessions_commit_rollback_and_statement_atomicity() {
        let (e, d) = engine("session");
        let me = p(1);
        e.execute(&me, "create table k (id int primary key, v int not null)")
            .unwrap();
        {
            let mut s = e.session(&me).unwrap();
            s.execute("begin").unwrap();
            assert!(s.in_transaction());
            s.execute("insert into k values (1, 10)").unwrap();
            assert!(
                s.execute("insert into k values (2, NULL)").is_err(),
                "statement fails alone"
            );
            s.execute_with("insert into k values ($1, $2)", &[int(3), int(30)])
                .unwrap();
            assert_eq!(
                s.execute("select count(*) from k").unwrap().rows,
                vec![vec![int(2)]],
                "sees own writes"
            );
            s.execute("commit").unwrap();
            assert!(!s.in_transaction());
        }
        assert_eq!(
            rows(&e, "select id from k order by id"),
            vec![vec![int(1)], vec![int(3)]]
        );
        {
            let mut s = e.session(&me).unwrap();
            s.execute("begin").unwrap();
            s.execute("delete from k").unwrap();
            s.execute("rollback").unwrap();
            s.execute("begin").unwrap();
            s.execute("delete from k").unwrap();
        } // dropped open: rolled back
        assert_eq!(rows(&e, "select count(*) from k"), vec![vec![int(2)]]);
        let mut s = e.session(&me).unwrap();
        assert!(s.execute("commit").is_err());
        assert!(
            e.execute(&me, "begin").is_err(),
            "autocommit API has no transactions"
        );
        drop(s);
        drop(e);
        let e = Engine::open(&d).unwrap();
        assert_eq!(rows(&e, "select count(*) from k"), vec![vec![int(2)]]);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod pg_support_tests {
    use super::*;

    fn engine(name: &str) -> Engine {
        let d = std::env::temp_dir().join(format!("cdb-sql-pg-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        Engine::open(&d).unwrap()
    }

    fn untyped(s: &str) -> Value {
        Value::Untyped(s.into())
    }

    #[test]
    fn untyped_parameters_are_coerced_to_column_types() {
        let e = engine("coerce");
        let me = Principal::new(TenantId(1));
        e.execute(
            &me,
            "create table t (id int primary key, name text, ok bool)",
        )
        .unwrap();
        e.execute(&me, "create index tn on t (name)").unwrap();
        // The text '42' goes into an INT column as 42 and into a TEXT column as text.
        e.execute_with(
            &me,
            "insert into t values ($1, $2, $3)",
            &[untyped("7"), untyped("42"), untyped("t")],
        )
        .unwrap();
        let r = e
            .execute_with(
                &me,
                "select id, name, ok from t where id = $1",
                &[untyped("7")],
            )
            .unwrap();
        assert_eq!(
            r.rows,
            vec![vec![
                Value::Int(7),
                Value::Text("42".into()),
                Value::Bool(true)
            ]]
        );
        let r = e
            .execute_with(&me, "select id from t where name = $1", &[untyped("42")])
            .unwrap();
        assert_eq!(r.rows.len(), 1, "index lookup with a coerced parameter");
        e.execute_with(
            &me,
            "update t set name = $1 where id = $2",
            &[untyped("x"), untyped("7")],
        )
        .unwrap();
        let r = e
            .execute_with(
                &me,
                "select count(*) from t group by ok having count(*) = $1",
                &[untyped("1")],
            )
            .unwrap();
        assert_eq!(r.rows.len(), 1);
        for (sql, p) in [
            ("insert into t values ($1, 'a', true)", "abc"),
            ("select * from t where id = $1", "1.5"),
            ("insert into t values (9, 'a', $1)", "maybe"),
        ] {
            let err = e
                .execute_with(&me, sql, &[untyped(p)])
                .unwrap_err()
                .to_string();
            assert!(
                !err.contains(p),
                "error must not echo parameter contents: {err}"
            );
        }
    }

    #[test]
    fn describe_reports_parameters_columns_and_types() {
        let e = engine("describe");
        let me = Principal::new(TenantId(1));
        e.execute(
            &me,
            "create table t (id int primary key, name text, ok bool)",
        )
        .unwrap();
        let mut s = e.session(&me).unwrap();
        let d = s
            .describe(
                "select id, name, count(*) from t where ok = $1 and id > $2 group by id, name",
            )
            .unwrap();
        assert_eq!(d.param_count, 2);
        assert_eq!(
            d.columns,
            vec![
                ("id".into(), Ty::Int),
                ("name".into(), Ty::Text),
                ("count(*)".into(), Ty::Int)
            ]
        );
        assert_eq!(
            s.describe("insert into t values (1,'a',true)").unwrap(),
            Description::default()
        );
        assert!(s.describe("select nope from t").is_err());
    }

    #[test]
    fn results_carry_types_and_command_tags() {
        let e = engine("tags");
        let me = Principal::new(TenantId(1));
        assert_eq!(
            e.execute(&me, "create table t (id int primary key, ok bool)")
                .unwrap()
                .tag,
            "CREATE TABLE"
        );
        assert_eq!(
            e.execute(&me, "insert into t values (1,true)").unwrap().tag,
            "INSERT"
        );
        let r = e.execute(&me, "select ok, id from t").unwrap();
        assert_eq!((r.tag, r.types), ("SELECT", vec![Ty::Bool, Ty::Int]));
        assert_eq!(e.execute(&me, "delete from t").unwrap().tag, "DELETE");
        let mut s = e.session(&me).unwrap();
        assert_eq!(s.execute("begin").unwrap().tag, "BEGIN");
        assert_eq!(s.execute("rollback").unwrap().tag, "ROLLBACK");
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod alias_tests {
    use super::*;

    #[test]
    fn output_aliases_rename_columns_and_work_in_order_by() {
        let d = std::env::temp_dir().join(format!("cdb-sql-alias-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let e = Engine::open(&d).unwrap();
        let me = Principal::new(TenantId(1));
        e.execute(&me, "create table t (id int primary key, g text)")
            .unwrap();
        e.execute(&me, "insert into t values (1,'a'),(2,'a'),(3,'b')")
            .unwrap();
        let r = e
            .execute(
                &me,
                "select g as grp, count(*) as n from t group by g order by n desc",
            )
            .unwrap();
        assert_eq!(r.columns, vec!["grp", "n"]);
        assert_eq!(r.rows[0], vec![Value::Text("a".into()), Value::Int(2)]);
        let r = e
            .execute(&me, "select id as k from t order by k desc limit 1")
            .unwrap();
        assert_eq!(
            (r.columns, r.rows),
            (vec!["k".to_string()], vec![vec![Value::Int(3)]])
        );
        let mut s = e.session(&me).unwrap();
        assert_eq!(
            s.describe("select count(*) as total from t")
                .unwrap()
                .columns,
            vec![("total".into(), Ty::Int)]
        );
    }
}
