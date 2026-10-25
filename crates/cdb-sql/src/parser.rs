//! Lexer and parser for the supported SQL subset (see `docs/sql-subset.md`).
//! Anything outside the subset is rejected with [`Error::Sql`], never approximated.
//! Parameters (`$1`, `$2`, ...) are substituted as values after lexing, so a
//! parameter can never change the structure of a statement.

use crate::Value;
use cdb_types::{Error, Result};

/// Maximum statement length in bytes.
pub const MAX_SQL: usize = 64 * 1024;
/// Maximum rows in one INSERT.
pub const MAX_INSERT_ROWS: usize = 1000;
/// Maximum columns in a table or list.
pub const MAX_COLS: usize = 64;

fn err<T>(msg: impl Into<String>) -> Result<T> {
    Err(Error::Sql(msg.into()))
}

/// Column type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ty {
    /// 64-bit signed integer.
    Int,
    /// UTF-8 text with binary collation.
    Text,
    /// Boolean.
    Bool,
}

/// Column definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColDef {
    /// Lower-cased name.
    pub name: String,
    /// Type.
    pub ty: Ty,
    /// NOT NULL (implied for the primary key).
    pub not_null: bool,
    /// PRIMARY KEY.
    pub pk: bool,
    /// UNIQUE (creates a unique index).
    pub unique: bool,
}

/// Condition operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// `=`
    Eq,
    /// `<>` / `!=`
    Ne,
    /// `<`
    Lt,
    /// `<=`
    Le,
    /// `>`
    Gt,
    /// `>=`
    Ge,
    /// `IS NULL`
    IsNull,
    /// `IS NOT NULL`
    IsNotNull,
}

/// `column op literal`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cond {
    /// Column reference (`col` or `table.col`).
    pub col: String,
    /// Operator.
    pub op: Op,
    /// Literal operand (`Null` for IS [NOT] NULL).
    pub lit: Value,
}

/// Aggregate function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AggFn {
    /// COUNT
    Count,
    /// SUM (INT only, overflow is an error)
    Sum,
    /// MIN
    Min,
    /// MAX
    Max,
}

/// A select-list, ORDER BY or HAVING item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelItem {
    /// Column reference.
    Col(String),
    /// Aggregate; `None` column means `COUNT(*)`.
    Agg(AggFn, Option<String>),
}

impl SelItem {
    /// Output column name.
    pub fn name(&self) -> String {
        match self {
            SelItem::Col(c) => c.rsplit('.').next().unwrap_or(c).to_string(),
            SelItem::Agg(f, c) => {
                let f = match f {
                    AggFn::Count => "count",
                    AggFn::Sum => "sum",
                    AggFn::Min => "min",
                    AggFn::Max => "max",
                };
                format!("{f}({})", c.as_deref().unwrap_or("*"))
            }
        }
    }
}

/// `item op literal` in HAVING.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HavingCond {
    /// Aggregate or group column.
    pub item: SelItem,
    /// Operator.
    pub op: Op,
    /// Literal operand.
    pub lit: Value,
}

/// `[LEFT] JOIN table [alias] ON a = b`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinClause {
    /// LEFT OUTER join if true, else INNER.
    pub left_outer: bool,
    /// Joined table.
    pub table: String,
    /// Alias.
    pub alias: Option<String>,
    /// Left side of the equality.
    pub on_left: String,
    /// Right side of the equality.
    pub on_right: String,
}

/// A parsed SELECT.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectStmt {
    /// SELECT DISTINCT.
    pub distinct: bool,
    /// Projection; `None` is `*`.
    pub items: Option<Vec<SelItem>>,
    /// `AS` alias for each item (parallel to `items`).
    pub aliases: Vec<Option<String>>,
    /// FROM table.
    pub from: String,
    /// FROM alias.
    pub alias: Option<String>,
    /// Optional single join.
    pub join: Option<JoinClause>,
    /// AND-ed WHERE conditions.
    pub filter: Vec<Cond>,
    /// GROUP BY columns.
    pub group_by: Vec<String>,
    /// AND-ed HAVING conditions.
    pub having: Vec<HavingCond>,
    /// ORDER BY item and descending flag.
    pub order: Option<(SelItem, bool)>,
    /// LIMIT.
    pub limit: Option<u64>,
}

/// A parsed statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stmt {
    /// CREATE TABLE.
    CreateTable {
        /// Table name.
        name: String,
        /// Columns.
        cols: Vec<ColDef>,
    },
    /// CREATE [UNIQUE] INDEX.
    CreateIndex {
        /// Index name.
        name: String,
        /// Table name.
        table: String,
        /// Indexed column.
        col: String,
        /// Unique index.
        unique: bool,
    },
    /// DROP TABLE.
    DropTable {
        /// Table name.
        name: String,
    },
    /// INSERT.
    Insert {
        /// Table name.
        table: String,
        /// Explicit column list.
        cols: Option<Vec<String>>,
        /// Value rows.
        rows: Vec<Vec<Value>>,
    },
    /// SELECT.
    Select(SelectStmt),
    /// EXPLAIN SELECT.
    Explain(SelectStmt),
    /// UPDATE.
    Update {
        /// Table name.
        table: String,
        /// Assignments.
        set: Vec<(String, Value)>,
        /// AND-ed conditions.
        filter: Vec<Cond>,
    },
    /// DELETE.
    Delete {
        /// Table name.
        table: String,
        /// AND-ed conditions.
        filter: Vec<Cond>,
    },
    /// BEGIN.
    Begin,
    /// COMMIT.
    Commit,
    /// ROLLBACK.
    Rollback,
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Ident(String),
    Num(String),
    Str(String),
    Param(usize),
    Sym(&'static str),
}

fn lex(sql: &str) -> Result<Vec<Tok>> {
    let chars: Vec<char> = sql.chars().collect();
    let mut out = Vec::new();
    let mut i = 0usize;
    while let Some(&c) = chars.get(i) {
        let next = chars.get(i + 1).copied();
        if c.is_whitespace() {
            i += 1;
        } else if c.is_ascii_alphabetic() || c == '_' {
            let start = i;
            while chars
                .get(i)
                .is_some_and(|c| c.is_ascii_alphanumeric() || *c == '_')
            {
                i += 1;
            }
            let s: String = chars.get(start..i).unwrap_or_default().iter().collect();
            out.push(Tok::Ident(s.to_ascii_lowercase()));
        } else if c.is_ascii_digit() || c == '$' {
            let start = if c == '$' { i + 1 } else { i };
            i = start;
            while chars.get(i).is_some_and(char::is_ascii_digit) {
                i += 1;
            }
            let s: String = chars.get(start..i).unwrap_or_default().iter().collect();
            if c == '$' {
                let n: usize = s.parse().or_else(|_| err("invalid parameter number"))?;
                if n == 0 || n > MAX_COLS * MAX_INSERT_ROWS {
                    return err("parameter number out of range");
                }
                out.push(Tok::Param(n));
            } else {
                out.push(Tok::Num(s));
            }
        } else if c == '\'' {
            i += 1;
            let mut s = String::new();
            loop {
                match chars.get(i) {
                    None => return err("unterminated string literal"),
                    Some('\'') if chars.get(i + 1) == Some(&'\'') => {
                        s.push('\'');
                        i += 2;
                    }
                    Some('\'') => {
                        i += 1;
                        break;
                    }
                    Some(&ch) => {
                        s.push(ch);
                        i += 1;
                    }
                }
            }
            out.push(Tok::Str(s));
        } else {
            let (sym, width) = match (c, next) {
                ('<', Some('>')) | ('!', Some('=')) => ("<>", 2),
                ('<', Some('=')) => ("<=", 2),
                ('>', Some('=')) => (">=", 2),
                ('(', _) => ("(", 1),
                (')', _) => (")", 1),
                (',', _) => (",", 1),
                (';', _) => (";", 1),
                ('*', _) => ("*", 1),
                ('=', _) => ("=", 1),
                ('<', _) => ("<", 1),
                ('>', _) => (">", 1),
                ('-', _) => ("-", 1),
                ('.', _) => (".", 1),
                _ => return err(format!("unexpected character {c:?}")),
            };
            out.push(Tok::Sym(sym));
            i += width;
        }
    }
    Ok(out)
}

const NOT_ALIAS: [&str; 14] = [
    "where", "join", "inner", "left", "outer", "on", "order", "group", "having", "limit", "set",
    "values", "as", "union",
];

struct Parser<'p> {
    toks: Vec<Tok>,
    pos: usize,
    params: &'p [Value],
    max_param: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn peek_at(&self, off: usize) -> Option<&Tok> {
        self.toks.get(self.pos + off)
    }

    fn eat_kw(&mut self, kw: &str) -> bool {
        if matches!(self.peek(), Some(Tok::Ident(s)) if s == kw) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect_kw(&mut self, kw: &str) -> Result<()> {
        if self.eat_kw(kw) {
            Ok(())
        } else {
            err(format!("expected {}", kw.to_ascii_uppercase()))
        }
    }

    fn eat_sym(&mut self, sym: &str) -> bool {
        if matches!(self.peek(), Some(Tok::Sym(s)) if *s == sym) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect_sym(&mut self, sym: &str) -> Result<()> {
        if self.eat_sym(sym) {
            Ok(())
        } else {
            err(format!("expected '{sym}'"))
        }
    }

    fn ident(&mut self) -> Result<String> {
        match self.peek() {
            Some(Tok::Ident(s)) => {
                let s = s.clone();
                self.pos += 1;
                Ok(s)
            }
            _ => err("expected identifier"),
        }
    }

    /// `name` or `qualifier.name`.
    fn col_ref(&mut self) -> Result<String> {
        let first = self.ident()?;
        if self.eat_sym(".") {
            Ok(format!("{first}.{}", self.ident()?))
        } else {
            Ok(first)
        }
    }

    fn ident_list(&mut self) -> Result<Vec<String>> {
        let mut v = vec![self.ident()?];
        while self.eat_sym(",") {
            v.push(self.ident()?);
            if v.len() > MAX_COLS {
                return err("too many columns");
            }
        }
        Ok(v)
    }

    fn int(s: &str, negative: bool) -> Result<Value> {
        let text = if negative {
            format!("-{s}")
        } else {
            s.to_string()
        };
        text.parse::<i64>()
            .map(Value::Int)
            .or_else(|_| err("integer literal out of range"))
    }

    fn literal(&mut self) -> Result<Value> {
        let negative = self.eat_sym("-");
        match self.peek().cloned() {
            Some(Tok::Num(n)) => {
                self.pos += 1;
                Self::int(&n, negative)
            }
            Some(Tok::Param(n)) if !negative => {
                self.pos += 1;
                self.max_param = self.max_param.max(n);
                self.params
                    .get(n - 1)
                    .cloned()
                    .map_or_else(|| err(format!("missing value for ${n}")), Ok)
            }
            _ if negative => err("expected number after '-'"),
            Some(Tok::Str(s)) => {
                self.pos += 1;
                Ok(Value::Text(s))
            }
            Some(Tok::Ident(k)) if k == "null" => {
                self.pos += 1;
                Ok(Value::Null)
            }
            Some(Tok::Ident(k)) if k == "true" => {
                self.pos += 1;
                Ok(Value::Bool(true))
            }
            Some(Tok::Ident(k)) if k == "false" => {
                self.pos += 1;
                Ok(Value::Bool(false))
            }
            _ => err("expected literal"),
        }
    }

    fn literal_row(&mut self) -> Result<Vec<Value>> {
        self.expect_sym("(")?;
        let mut v = vec![self.literal()?];
        while self.eat_sym(",") {
            v.push(self.literal()?);
            if v.len() > MAX_COLS {
                return err("too many values");
            }
        }
        self.expect_sym(")")?;
        Ok(v)
    }

    fn comparison(&mut self) -> Result<(Op, Value)> {
        if self.eat_kw("is") {
            let op = if self.eat_kw("not") {
                Op::IsNotNull
            } else {
                Op::IsNull
            };
            self.expect_kw("null")?;
            return Ok((op, Value::Null));
        }
        let op = if self.eat_sym("=") {
            Op::Eq
        } else if self.eat_sym("<>") {
            Op::Ne
        } else if self.eat_sym("<=") {
            Op::Le
        } else if self.eat_sym(">=") {
            Op::Ge
        } else if self.eat_sym("<") {
            Op::Lt
        } else if self.eat_sym(">") {
            Op::Gt
        } else {
            return err("expected comparison operator");
        };
        Ok((op, self.literal()?))
    }

    fn cond(&mut self) -> Result<Cond> {
        let col = self.col_ref()?;
        let (op, lit) = self.comparison()?;
        Ok(Cond { col, op, lit })
    }

    fn where_clause(&mut self) -> Result<Vec<Cond>> {
        let mut v = Vec::new();
        if self.eat_kw("where") {
            v.push(self.cond()?);
            while self.eat_kw("and") {
                v.push(self.cond()?);
                if v.len() > MAX_COLS {
                    return err("too many conditions");
                }
            }
        }
        Ok(v)
    }

    fn sel_item(&mut self) -> Result<SelItem> {
        let func = match self.peek() {
            Some(Tok::Ident(s)) if matches!(self.peek_at(1), Some(Tok::Sym("("))) => {
                match s.as_str() {
                    "count" => Some(AggFn::Count),
                    "sum" => Some(AggFn::Sum),
                    "min" => Some(AggFn::Min),
                    "max" => Some(AggFn::Max),
                    _ => None,
                }
            }
            _ => None,
        };
        let Some(func) = func else {
            return Ok(SelItem::Col(self.col_ref()?));
        };
        self.pos += 2;
        let col = if self.eat_sym("*") {
            if func != AggFn::Count {
                return err("only COUNT accepts *");
            }
            None
        } else {
            Some(self.col_ref()?)
        };
        self.expect_sym(")")?;
        Ok(SelItem::Agg(func, col))
    }

    fn alias(&mut self) -> Result<Option<String>> {
        if self.eat_kw("as") {
            return self.ident().map(Some);
        }
        match self.peek() {
            Some(Tok::Ident(s)) if !NOT_ALIAS.contains(&s.as_str()) => self.ident().map(Some),
            _ => Ok(None),
        }
    }

    fn col_def(&mut self) -> Result<ColDef> {
        let name = self.ident()?;
        let ty = match self.ident()?.as_str() {
            "int" | "integer" | "bigint" => Ty::Int,
            "text" => Ty::Text,
            "bool" | "boolean" => Ty::Bool,
            other => return err(format!("unsupported type {other}")),
        };
        let (mut not_null, mut pk, mut unique) = (false, false, false);
        loop {
            if self.eat_kw("primary") {
                self.expect_kw("key")?;
                pk = true;
                not_null = true;
            } else if self.eat_kw("not") {
                self.expect_kw("null")?;
                not_null = true;
            } else if self.eat_kw("unique") {
                unique = true;
            } else {
                break;
            }
        }
        Ok(ColDef {
            name,
            ty,
            not_null,
            pk,
            unique,
        })
    }

    fn select(&mut self) -> Result<SelectStmt> {
        let distinct = self.eat_kw("distinct");
        let mut aliases = Vec::new();
        let items = if self.eat_sym("*") {
            None
        } else {
            let mut v = Vec::new();
            loop {
                v.push(self.sel_item()?);
                aliases.push(if self.eat_kw("as") {
                    Some(self.ident()?)
                } else {
                    None
                });
                if !self.eat_sym(",") {
                    break;
                }
                if v.len() >= MAX_COLS {
                    return err("too many select items");
                }
            }
            Some(v)
        };
        self.expect_kw("from")?;
        let from = self.ident()?;
        let alias = self.alias()?;
        let join = if self.peek().is_some_and(
            |t| matches!(t, Tok::Ident(s) if s == "join" || s == "inner" || s == "left"),
        ) {
            let left_outer = self.eat_kw("left");
            if left_outer {
                self.eat_kw("outer");
            } else {
                self.eat_kw("inner");
            }
            self.expect_kw("join")?;
            let table = self.ident()?;
            let alias = self.alias()?;
            self.expect_kw("on")?;
            let on_left = self.col_ref()?;
            self.expect_sym("=")?;
            let on_right = self.col_ref()?;
            Some(JoinClause {
                left_outer,
                table,
                alias,
                on_left,
                on_right,
            })
        } else {
            None
        };
        let filter = self.where_clause()?;
        let mut group_by = Vec::new();
        if self.eat_kw("group") {
            self.expect_kw("by")?;
            group_by.push(self.col_ref()?);
            while self.eat_sym(",") {
                group_by.push(self.col_ref()?);
                if group_by.len() > MAX_COLS {
                    return err("too many GROUP BY columns");
                }
            }
        }
        let mut having = Vec::new();
        if self.eat_kw("having") {
            loop {
                let item = self.sel_item()?;
                let (op, lit) = self.comparison()?;
                having.push(HavingCond { item, op, lit });
                if !self.eat_kw("and") {
                    break;
                }
                if having.len() > MAX_COLS {
                    return err("too many HAVING conditions");
                }
            }
        }
        let order = if self.eat_kw("order") {
            self.expect_kw("by")?;
            let item = self.sel_item()?;
            let desc = if self.eat_kw("desc") {
                true
            } else {
                self.eat_kw("asc");
                false
            };
            Some((item, desc))
        } else {
            None
        };
        let limit = if self.eat_kw("limit") {
            match self.peek().cloned() {
                Some(Tok::Num(n)) => {
                    self.pos += 1;
                    Some(n.parse::<u64>().or_else(|_| err("LIMIT out of range"))?)
                }
                _ => return err("expected number after LIMIT"),
            }
        } else {
            None
        };
        Ok(SelectStmt {
            distinct,
            items,
            aliases,
            from,
            alias,
            join,
            filter,
            group_by,
            having,
            order,
            limit,
        })
    }

    fn statement(&mut self) -> Result<Stmt> {
        let stmt = if self.eat_kw("create") {
            let unique = self.eat_kw("unique");
            if self.eat_kw("index") {
                let name = self.ident()?;
                self.expect_kw("on")?;
                let table = self.ident()?;
                self.expect_sym("(")?;
                let col = self.ident()?;
                self.expect_sym(")")?;
                Stmt::CreateIndex {
                    name,
                    table,
                    col,
                    unique,
                }
            } else if unique {
                return err("expected INDEX after UNIQUE");
            } else {
                self.expect_kw("table")?;
                let name = self.ident()?;
                self.expect_sym("(")?;
                let mut cols = vec![self.col_def()?];
                while self.eat_sym(",") {
                    cols.push(self.col_def()?);
                    if cols.len() > MAX_COLS {
                        return err("too many columns");
                    }
                }
                self.expect_sym(")")?;
                Stmt::CreateTable { name, cols }
            }
        } else if self.eat_kw("drop") {
            self.expect_kw("table")?;
            Stmt::DropTable {
                name: self.ident()?,
            }
        } else if self.eat_kw("insert") {
            self.expect_kw("into")?;
            let table = self.ident()?;
            let cols = if self.eat_sym("(") {
                let c = self.ident_list()?;
                self.expect_sym(")")?;
                Some(c)
            } else {
                None
            };
            self.expect_kw("values")?;
            let mut rows = vec![self.literal_row()?];
            while self.eat_sym(",") {
                rows.push(self.literal_row()?);
                if rows.len() > MAX_INSERT_ROWS {
                    return err("too many rows in INSERT");
                }
            }
            Stmt::Insert { table, cols, rows }
        } else if self.eat_kw("select") {
            Stmt::Select(self.select()?)
        } else if self.eat_kw("explain") {
            self.expect_kw("select")?;
            Stmt::Explain(self.select()?)
        } else if self.eat_kw("update") {
            let table = self.ident()?;
            self.expect_kw("set")?;
            let mut set = Vec::new();
            loop {
                let c = self.ident()?;
                self.expect_sym("=")?;
                set.push((c, self.literal()?));
                if !self.eat_sym(",") {
                    break;
                }
                if set.len() > MAX_COLS {
                    return err("too many assignments");
                }
            }
            let filter = self.where_clause()?;
            Stmt::Update { table, set, filter }
        } else if self.eat_kw("delete") {
            self.expect_kw("from")?;
            let table = self.ident()?;
            let filter = self.where_clause()?;
            Stmt::Delete { table, filter }
        } else if self.eat_kw("start") {
            self.expect_kw("transaction")?;
            Stmt::Begin
        } else if self.eat_kw("begin") {
            if !self.eat_kw("transaction") {
                self.eat_kw("work");
            }
            Stmt::Begin
        } else if self.eat_kw("commit") || self.eat_kw("end") {
            if !self.eat_kw("transaction") {
                self.eat_kw("work");
            }
            Stmt::Commit
        } else if self.eat_kw("rollback") || self.eat_kw("abort") {
            if !self.eat_kw("transaction") {
                self.eat_kw("work");
            }
            Stmt::Rollback
        } else {
            return err("unsupported statement");
        };
        self.eat_sym(";");
        if self.pos != self.toks.len() {
            return err("unexpected tokens after end of statement");
        }
        if self.max_param != self.params.len() {
            return err("number of parameters does not match the statement");
        }
        Ok(stmt)
    }
}

/// Highest `$n` placeholder in `sql` (0 if none).
pub fn param_count(sql: &str) -> Result<usize> {
    if sql.len() > MAX_SQL {
        return Err(Error::Limit("SQL statement too long"));
    }
    Ok(lex(sql)?
        .iter()
        .filter_map(|t| match t {
            Tok::Param(n) => Some(*n),
            _ => None,
        })
        .max()
        .unwrap_or(0))
}

/// Parse exactly one statement without parameters.
pub fn parse(sql: &str) -> Result<Stmt> {
    parse_with(sql, &[])
}

/// Parse exactly one statement, binding `$n` placeholders to `params`.
pub fn parse_with(sql: &str, params: &[Value]) -> Result<Stmt> {
    if sql.len() > MAX_SQL {
        return Err(Error::Limit("SQL statement too long"));
    }
    Parser {
        toks: lex(sql)?,
        pos: 0,
        params,
        max_param: 0,
    }
    .statement()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn select(sql: &str) -> SelectStmt {
        let Stmt::Select(s) = parse(sql).unwrap() else {
            panic!("not a select")
        };
        s
    }

    #[test]
    fn parses_create() {
        let s = parse("CREATE TABLE t (id INT PRIMARY KEY, name TEXT NOT NULL UNIQUE, ok bool);")
            .unwrap();
        let Stmt::CreateTable { name, cols } = s else {
            panic!()
        };
        assert_eq!(name, "t");
        assert_eq!(cols.len(), 3);
        assert!(cols[0].pk && cols[0].not_null);
        assert!(cols[1].not_null && cols[1].unique && !cols[1].pk);
    }

    #[test]
    fn parses_select_with_everything() {
        let s = select("select distinct a, count(*), sum(b) from t x left join u on x.a = u.a where a >= -5 and b is not null group by a having count(*) > 1 order by sum(b) desc limit 3");
        assert!(s.distinct);
        assert_eq!(s.items.unwrap().len(), 3);
        assert_eq!(s.alias.as_deref(), Some("x"));
        assert!(s.join.unwrap().left_outer);
        assert_eq!(s.filter[0].lit, Value::Int(-5));
        assert_eq!(s.filter[1].op, Op::IsNotNull);
        assert_eq!(s.group_by, vec!["a"]);
        assert_eq!(s.having[0].item, SelItem::Agg(AggFn::Count, None));
        assert_eq!(
            s.order,
            Some((SelItem::Agg(AggFn::Sum, Some("b".into())), true))
        );
        assert_eq!(s.limit, Some(3));
    }

    #[test]
    fn parameters_bind_as_values_only() {
        let evil = Value::Text("x'; drop table t; --".into());
        let s = parse_with(
            "insert into t values ($1, $2)",
            &[Value::Int(1), evil.clone()],
        )
        .unwrap();
        let Stmt::Insert { rows, .. } = s else {
            panic!()
        };
        assert_eq!(rows[0], vec![Value::Int(1), evil]);
        assert!(parse_with("select * from t where a = $1", &[]).is_err());
        assert!(parse_with(
            "select * from t where a = $1",
            &[Value::Int(1), Value::Int(2)]
        )
        .is_err());
        assert!(
            parse_with("select * from $1", &[Value::Int(1)]).is_err(),
            "no parameter identifiers"
        );
    }

    #[test]
    fn string_escape_and_injection_shape() {
        let s = parse("insert into t values (1, 'it''s; drop table t')").unwrap();
        let Stmt::Insert { rows, .. } = s else {
            panic!()
        };
        assert_eq!(rows[0][1], Value::Text("it's; drop table t".into()));
        assert!(parse("select * from t; drop table t").is_err());
    }

    #[test]
    fn rejects_unsupported_and_malformed() {
        for bad in [
            "",
            "select",
            "select * from",
            "select * from t where a ~ 1",
            "select * from t join u",
            "select sum(*) from t",
            "select * from t group a",
            "insert into t values (1",
            "insert into t values (99999999999999999999)",
            "select * from t limit x",
            "create table t (a float)",
            "create unique table t (a int)",
            "select * from t where name = 'unterminated",
            "grant all on t",
            "select * from t union select * from u",
        ] {
            assert!(matches!(parse(bad), Err(Error::Sql(_))), "{bad}");
        }
        assert!(matches!(
            parse(&"x".repeat(MAX_SQL + 1)),
            Err(Error::Limit(_))
        ));
    }

    #[test]
    fn transaction_and_explain_statements() {
        assert_eq!(parse("begin").unwrap(), Stmt::Begin);
        assert_eq!(parse("START TRANSACTION").unwrap(), Stmt::Begin);
        assert_eq!(parse("begin work;").unwrap(), Stmt::Begin);
        assert_eq!(parse("end").unwrap(), Stmt::Commit);
        assert_eq!(parse("abort transaction").unwrap(), Stmt::Rollback);
        assert!(
            parse("start").is_err(),
            "START must be followed by TRANSACTION"
        );
        assert_eq!(parse("COMMIT;").unwrap(), Stmt::Commit);
        assert_eq!(parse("rollback").unwrap(), Stmt::Rollback);
        assert!(matches!(
            parse("explain select * from t").unwrap(),
            Stmt::Explain(_)
        ));
        assert!(matches!(
            parse("create unique index i on t (a)").unwrap(),
            Stmt::CreateIndex { unique: true, .. }
        ));
    }

    #[test]
    fn min_integer_literal_parses() {
        let s = select("select * from t where a = -9223372036854775808");
        assert_eq!(s.filter[0].lit, Value::Int(i64::MIN));
    }
}
