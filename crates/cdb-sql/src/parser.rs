//! Lexer and parser for the supported SQL subset (see `docs/sql-subset.md`).
//! Anything outside the subset is rejected with [`Error::Sql`], never approximated.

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
    /// Column name.
    pub col: String,
    /// Operator.
    pub op: Op,
    /// Literal operand (`Null` for IS [NOT] NULL).
    pub lit: Value,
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
    Select {
        /// Table name.
        table: String,
        /// Projection; `None` is `*`.
        cols: Option<Vec<String>>,
        /// AND-ed conditions.
        filter: Vec<Cond>,
        /// ORDER BY column and descending flag.
        order: Option<(String, bool)>,
        /// LIMIT.
        limit: Option<u64>,
    },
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
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Ident(String),
    Num(String),
    Str(String),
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
        } else if c.is_ascii_digit() {
            let start = i;
            while chars.get(i).is_some_and(char::is_ascii_digit) {
                i += 1;
            }
            let s: String = chars.get(start..i).unwrap_or_default().iter().collect();
            out.push(Tok::Num(s));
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
                _ => return err(format!("unexpected character {c:?}")),
            };
            out.push(Tok::Sym(sym));
            i += width;
        }
    }
    Ok(out)
}

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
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

    fn cond(&mut self) -> Result<Cond> {
        let col = self.ident()?;
        if self.eat_kw("is") {
            let op = if self.eat_kw("not") {
                Op::IsNotNull
            } else {
                Op::IsNull
            };
            self.expect_kw("null")?;
            return Ok(Cond {
                col,
                op,
                lit: Value::Null,
            });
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
        let lit = self.literal()?;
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

    fn col_def(&mut self) -> Result<ColDef> {
        let name = self.ident()?;
        let ty = match self.ident()?.as_str() {
            "int" | "integer" | "bigint" => Ty::Int,
            "text" => Ty::Text,
            "bool" | "boolean" => Ty::Bool,
            other => return err(format!("unsupported type {other}")),
        };
        let (mut not_null, mut pk) = (false, false);
        loop {
            if self.eat_kw("primary") {
                self.expect_kw("key")?;
                pk = true;
                not_null = true;
            } else if self.eat_kw("not") {
                self.expect_kw("null")?;
                not_null = true;
            } else {
                break;
            }
        }
        Ok(ColDef {
            name,
            ty,
            not_null,
            pk,
        })
    }

    fn statement(&mut self) -> Result<Stmt> {
        let stmt = if self.eat_kw("create") {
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
            let cols = if self.eat_sym("*") {
                None
            } else {
                Some(self.ident_list()?)
            };
            self.expect_kw("from")?;
            let table = self.ident()?;
            let filter = self.where_clause()?;
            let order = if self.eat_kw("order") {
                self.expect_kw("by")?;
                let c = self.ident()?;
                let desc = if self.eat_kw("desc") {
                    true
                } else {
                    self.eat_kw("asc");
                    false
                };
                Some((c, desc))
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
            Stmt::Select {
                table,
                cols,
                filter,
                order,
                limit,
            }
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
        } else {
            return err("unsupported statement");
        };
        self.eat_sym(";");
        if self.pos != self.toks.len() {
            return err("unexpected tokens after end of statement");
        }
        Ok(stmt)
    }
}

/// Parse exactly one statement.
pub fn parse(sql: &str) -> Result<Stmt> {
    if sql.len() > MAX_SQL {
        return Err(Error::Limit("SQL statement too long"));
    }
    Parser {
        toks: lex(sql)?,
        pos: 0,
    }
    .statement()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn parses_create() {
        let s = parse("CREATE TABLE t (id INT PRIMARY KEY, name TEXT NOT NULL, ok bool);").unwrap();
        let Stmt::CreateTable { name, cols } = s else {
            panic!()
        };
        assert_eq!(name, "t");
        assert_eq!(cols.len(), 3);
        assert!(cols[0].pk && cols[0].not_null);
        assert!(cols[1].not_null && !cols[1].pk);
    }

    #[test]
    fn parses_select_with_everything() {
        let s = parse("select a, b from t where a >= -5 and b is not null order by a desc limit 3")
            .unwrap();
        let Stmt::Select {
            cols,
            filter,
            order,
            limit,
            ..
        } = s
        else {
            panic!()
        };
        assert_eq!(cols.unwrap().len(), 2);
        assert_eq!(filter[0].lit, Value::Int(-5));
        assert_eq!(filter[1].op, Op::IsNotNull);
        assert_eq!(order, Some(("a".into(), true)));
        assert_eq!(limit, Some(3));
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
            "select * from t join u",
            "select * from t where a ~ 1",
            "insert into t values (1",
            "insert into t values (99999999999999999999)",
            "select * from t limit x",
            "create table t (a float)",
            "select * from t where name = 'unterminated",
            "grant all on t",
        ] {
            assert!(matches!(parse(bad), Err(Error::Sql(_))), "{bad}");
        }
        assert!(matches!(
            parse(&"x".repeat(MAX_SQL + 1)),
            Err(Error::Limit(_))
        ));
    }

    #[test]
    fn min_integer_literal_parses() {
        let s = parse("select * from t where a = -9223372036854775808").unwrap();
        let Stmt::Select { filter, .. } = s else {
            panic!()
        };
        assert_eq!(filter[0].lit, Value::Int(i64::MIN));
    }
}
