//! In-process SQL over typed values: `sql`, `sqlite_query`, `sql_value`.
//!
//! The benchmarks' central finding (`docs/LANGUAGE_FIRST_PRINCIPLES.md` §2–3)
//! is that an agent writes a borrowed syntax right the first time far more
//! often than an invented one, and that SQL is the borrowed syntax for set and
//! aggregate work. sqlite3 won E1 outright on tokens. This puts SQL *inside*
//! the shell, over the values the shell already has, so the query is SQL and
//! the result is still a typed value with structured errors around it:
//!
//! ```text
//! ls("src") | sql("select name, size from t where size > 1000 order by size desc")
//! sql_value("issues.json", "select count(*) from issues where state = 'open'")
//! ```
//!
//! Sources:
//! - a piped array of records (or table) is the table `t`;
//! - a piped record whose fields are arrays is one table per field;
//! - a `.json`, `.jsonl`/`.ndjson`, `.csv` or `.tsv` path is a table named after
//!   the file's stem, also reachable as `t` (an empty CSV/TSV cell is NULL);
//! - any other path is an existing SQLite database, opened read-only;
//!   `":memory:"` is an empty one.
//!
//! Loaded values keep SQLite's dynamic typing: Int, Float, String and Null map
//! directly, Bool is stored as 0/1 (SQLite has no boolean, and `TRUE`/`FALSE`
//! compare as 1/0), and nested arrays and records are stored as JSON text, so
//! `user ->> 'login'` and `json_array_length(labels)` work on them.
//!
//! Every form is **read-only** and cannot reach the filesystem: an authorizer
//! admits only reads, functions and read-only pragmas, `ATTACH` is limited to
//! zero databases, and a statement SQLite reports as writing is refused.
//! `db_sqlite_exec` remains the way to change a database file. That is what
//! lets these builtins be classed `ReadLocal` instead of `Exec`: they used to
//! spawn the `sqlite3` CLI, which made them approval-gated in agent mode and
//! absent on any host without it — the absence that once zeroed E7's SQL arm.

use crate::safety::{ErrorCode, SafetyError};
use crate::value::Value;
use anyhow::Result;
use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
use rusqlite::limits::Limit;
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// Wall-clock budget for one query. A recursive CTE can run forever; the
/// search builtins use the same 30 s.
const QUERY_BUDGET: Duration = Duration::from_secs(30);
/// Rows a result may hold before it is refused rather than materialized.
const MAX_ROWS: usize = 1_000_000;
/// Columns named per table in an error hint, so a wide table cannot make the
/// hint cost more than the retry it saves.
const HINT_COLUMNS: usize = 40;

/// A named table of rows, in the order the rows arrived.
struct Loaded {
    name: String,
    rows: Vec<BTreeMap<String, Value>>,
    /// Columns the source declares even when no row has them (the header of a
    /// CSV or TSV with no rows).
    header: Vec<String>,
}

/// A structured `E_BAD_ARG` with a hint the caller chooses.
fn bad(builtin: &str, message: String, hint: String, expected: &str, got: String) -> anyhow::Error {
    anyhow::Error::new(SafetyError {
        code: ErrorCode::BadArg,
        // Some callers already begin their message with the builtin's name.
        message: if message.starts_with(&format!("{builtin}: ")) {
            message
        } else {
            format!("{builtin}: {message}")
        },
        builtin: builtin.to_string(),
        hint,
        approval: None,
        did_you_mean: Vec::new(),
        expected: expected.to_string(),
        got,
        extra: serde_json::Map::new(),
    })
}

/// Rows of an array whose every element is a record.
fn rows_of(builtin: &str, what: &str, items: Vec<Value>) -> Result<Vec<BTreeMap<String, Value>>> {
    items
        .into_iter()
        .enumerate()
        .map(|(i, v)| match v {
            Value::Record(r) => Ok(r),
            other => Err(bad(
                builtin,
                format!("{what}: element {i} is {}, not a record", other.type_name()),
                "SQL needs rows: pass an array of records, e.g. from from_json or ls".to_string(),
                "Array of Record",
                other.type_name().to_string(),
            )),
        })
        .collect()
}

/// Tables from a piped value.
fn tables_from_subject(builtin: &str, subject: Value) -> Result<Vec<Loaded>> {
    match subject {
        Value::Array(items) => Ok(vec![Loaded {
            name: "t".to_string(),
            rows: rows_of(builtin, "the piped array", items)?,
            header: Vec::new(),
        }]),
        Value::Table(t) => Ok(vec![Loaded {
            name: "t".to_string(),
            rows: t.rows,
            header: Vec::new(),
        }]),
        Value::Record(fields)
            if !fields.is_empty()
                && fields
                    .values()
                    .all(|v| matches!(v, Value::Array(_) | Value::Table(_))) =>
        {
            let mut out = Vec::new();
            for (name, v) in fields {
                let rows = match v {
                    Value::Array(items) => rows_of(builtin, &format!("field `{name}`"), items)?,
                    Value::Table(t) => t.rows,
                    _ => unreachable!("guarded above"),
                };
                out.push(Loaded {
                    name,
                    rows,
                    header: Vec::new(),
                });
            }
            Ok(out)
        }
        other => Err(bad(
            builtin,
            format!("cannot query a piped {}", other.type_name()),
            "pipe an array of records (the table `t`), or a record of arrays (one table \
             per field)"
                .to_string(),
            "Array of Record, or Record of Array",
            other.type_name().to_string(),
        )),
    }
}

/// The file extension, lower-cased, if the path names a tabular text format.
fn tabular_kind(path: &str) -> Option<&'static str> {
    let ext = std::path::Path::new(path)
        .extension()?
        .to_str()?
        .to_ascii_lowercase();
    match ext.as_str() {
        "json" => Some("json"),
        "jsonl" | "ndjson" => Some("jsonl"),
        "csv" => Some("csv"),
        "tsv" => Some("tsv"),
        _ => None,
    }
}

/// Load a JSON, JSONL, CSV or TSV file as a table named after its stem.
fn table_from_file(builtin: &str, path: &str, kind: &str) -> Result<Vec<Loaded>> {
    let text = std::fs::read_to_string(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            crate::safety::not_found(builtin, "file", path)
        } else {
            crate::safety::fs_error(builtin, path, &e)
        }
    })?;
    let stem = std::path::Path::new(path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("t")
        .to_string();
    let parse_err = |line: Option<usize>, e: &dyn std::fmt::Display| {
        let at = line.map(|n| format!(" (line {n})")).unwrap_or_default();
        bad(
            builtin,
            format!("{path} is not valid {kind}{at}: {e}"),
            format!("check the file with `cat(\"{path}\") | take(5)`"),
            kind,
            e.to_string(),
        )
    };
    let tables = match kind {
        "json" => {
            let json: serde_json::Value =
                serde_json::from_str(&text).map_err(|e| parse_err(None, &e))?;
            match Value::from_json(&json) {
                Value::Array(items) => vec![Loaded {
                    name: stem,
                    rows: rows_of(builtin, path, items)?,
                    header: Vec::new(),
                }],
                // An object whose fields are all arrays is one table per field, as
                // a piped record of arrays is. Any other object is not rows.
                Value::Record(fields)
                    if !fields.is_empty()
                        && fields.values().all(|v| matches!(v, Value::Array(_))) =>
                {
                    tables_from_subject(builtin, Value::Record(fields))?
                }
                other => {
                    return Err(bad(
                        builtin,
                        format!("{path} holds a {}, not rows", other.type_name()),
                        "sql reads a JSON Array of records, JSONL, or an object of arrays"
                            .to_string(),
                        "Array of Record",
                        other.type_name().to_string(),
                    ))
                }
            }
        }
        "jsonl" => {
            let mut rows = Vec::new();
            for (i, line) in text.lines().enumerate() {
                if line.trim().is_empty() {
                    continue;
                }
                // serde places the error within this one record ("at line 1
                // column 5"), which reads as the file's line 1: keep its
                // reason, and give the column after the file's own line.
                let json: serde_json::Value = serde_json::from_str(line).map_err(|e| {
                    let full = e.to_string();
                    let reason = full
                        .rsplit_once(" at line ")
                        .map_or(full.as_str(), |(r, _)| r);
                    parse_err(Some(i + 1), &format!("column {}: {reason}", e.column()))
                })?;
                rows.push(Value::from_json(&json));
            }
            vec![Loaded {
                name: stem,
                rows: rows_of(builtin, path, rows)?,
                header: Vec::new(),
            }]
        }
        _ => {
            // A TSV is read as `open` reads it: a tab delimiter and no quoting.
            let mut builder = csv::ReaderBuilder::new();
            if kind == "tsv" {
                builder.delimiter(b'\t').quoting(false);
            }
            let mut reader = builder.from_reader(text.as_bytes());
            let headers: Vec<String> = reader
                .headers()
                .map_err(|e| parse_err(None, &e))?
                .iter()
                .map(str::to_string)
                .collect();
            crate::builtins::check_csv_headers(builtin, &headers)?;
            // A `;`- or tab-separated `.csv` is judged as `open` judges it:
            // refused at three or more columns, read with a note at two.
            let other_sep = if kind == "csv" {
                crate::builtins::other_separator_check(
                    builtin,
                    builtin,
                    &headers,
                    &text,
                    Some(path),
                )?
            } else {
                None
            };
            // Typed as from_csv and open type them, blanks in numeric columns included.
            let mut records = Vec::new();
            for (i, record) in reader.records().enumerate() {
                records.push(record.map_err(|e| parse_err(Some(i + 2), &e))?);
            }
            if let Some(sep) = other_sep {
                crate::builtins::other_separator_note(
                    builtin,
                    builtin,
                    &headers[0],
                    sep,
                    Some(path),
                );
            }
            let rows = crate::builtins::csv_rows_sql(&headers, &records);
            vec![Loaded {
                name: stem,
                rows,
                header: headers,
            }]
        }
    };
    Ok(tables)
}

fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// A shell value as the SQLite value it is stored as.
pub(crate) fn to_sql(v: &Value) -> rusqlite::types::Value {
    use rusqlite::types::Value as S;
    match v {
        Value::Null => S::Null,
        Value::Bool(b) => S::Integer(i64::from(*b)),
        Value::Int(i) => S::Integer(*i),
        Value::Float(f) => S::Real(*f),
        Value::Str(s) | Value::Uri(s) => S::Text(s.clone()),
        other => S::Text(other.to_json().to_string()),
    }
}

/// Create and fill each table. Columns are the union of the rows' keys, in
/// sorted order (records are sorted maps); a row without a key stores NULL.
fn load(conn: &Connection, builtin: &str, tables: &[Loaded]) -> Result<()> {
    let tx = conn
        .unchecked_transaction()
        .map_err(|e| internal(builtin, &e))?;
    for t in tables {
        let mut cols: Vec<&String> = t
            .rows
            .iter()
            .flat_map(|r| r.keys())
            .chain(t.header.iter())
            .collect();
        cols.sort();
        cols.dedup();
        if cols.is_empty() {
            // An empty source is still a table a query can name; it has no rows
            // and so no columns to infer. One placeholder column keeps
            // `select count(*) from t` answering 0 instead of "no such table".
            tx.execute_batch(&format!("CREATE TABLE {} (\"_\")", quote_ident(&t.name)))
                .map_err(|e| internal(builtin, &e))?;
            continue;
        }
        let col_list: Vec<String> = cols.iter().map(|c| quote_ident(c)).collect();
        tx.execute_batch(&format!(
            "CREATE TABLE {} ({})",
            quote_ident(&t.name),
            col_list.join(", ")
        ))
        .map_err(|e| {
            bad(
                builtin,
                format!("cannot create table `{}`: {e}", t.name),
                "two sources or fields may share a name that differs only in case".to_string(),
                "distinct table and column names",
                e.to_string(),
            )
        })?;
        let placeholders = vec!["?"; cols.len()].join(", ");
        let mut stmt = tx
            .prepare(&format!(
                "INSERT INTO {} ({}) VALUES ({placeholders})",
                quote_ident(&t.name),
                col_list.join(", ")
            ))
            .map_err(|e| internal(builtin, &e))?;
        for row in &t.rows {
            let params: Vec<rusqlite::types::Value> = cols
                .iter()
                .map(|c| {
                    row.get(*c)
                        .map(to_sql)
                        .unwrap_or(rusqlite::types::Value::Null)
                })
                .collect();
            stmt.execute(rusqlite::params_from_iter(params))
                .map_err(|e| internal(builtin, &e))?;
        }
    }
    tx.commit().map_err(|e| internal(builtin, &e))?;
    Ok(())
}

/// A failure of the loading machinery itself, not of the caller's query.
fn internal(builtin: &str, e: &dyn std::fmt::Display) -> anyhow::Error {
    anyhow::Error::new(SafetyError {
        code: ErrorCode::BadState,
        message: format!("{builtin}: SQLite failed while loading the data: {e}"),
        builtin: builtin.to_string(),
        hint: "this is a defect in the builtin, not in the query; report it".to_string(),
        approval: None,
        did_you_mean: Vec::new(),
        expected: String::new(),
        got: e.to_string(),
        extra: serde_json::Map::new(),
    })
}

/// The tables and columns a query can name, for an error hint.
fn schema_hint(conn: &Connection) -> String {
    let tables: Vec<String> = conn
        .prepare("SELECT name FROM sqlite_schema WHERE type IN ('table','view') ORDER BY name")
        .and_then(|mut s| {
            s.query_map([], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()
        })
        .unwrap_or_default();
    if tables.is_empty() {
        return "there are no tables; pipe rows in, or name a .json, .jsonl, .csv or .tsv file, or a database"
            .to_string();
    }
    let described: Vec<String> = tables
        .iter()
        .map(|t| {
            let cols: Vec<String> = conn
                .prepare(&format!(
                    "SELECT name FROM pragma_table_info({})",
                    sql_string(t)
                ))
                .and_then(|mut s| {
                    s.query_map([], |r| r.get::<_, String>(0))?
                        .collect::<rusqlite::Result<Vec<_>>>()
                })
                .unwrap_or_default();
            let more = cols.len().saturating_sub(HINT_COLUMNS);
            let mut shown: Vec<String> = cols.into_iter().take(HINT_COLUMNS).collect();
            if more > 0 {
                shown.push(format!("…{more} more"));
            }
            format!("{t}({})", shown.join(", "))
        })
        .collect();
    format!("tables: {}", described.join("; "))
}

fn sql_string(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// SQLite functions that can read/write arbitrary host files or load native
/// extensions and are therefore denied even in authorized write statements.
fn is_dangerous_sqlite_function(name: &str) -> bool {
    name.eq_ignore_ascii_case("load_extension")
        || name.eq_ignore_ascii_case("readfile")
        || name.eq_ignore_ascii_case("writefile")
        || name.eq_ignore_ascii_case("edit")
        || name.eq_ignore_ascii_case("fts3_tokenizer")
}

/// Admit reads, safe functions and read-only pragmas; refuse everything else.
fn read_only_authorizer(ctx: AuthContext<'_>) -> Authorization {
    match ctx.action {
        AuthAction::Function { function_name } if is_dangerous_sqlite_function(function_name) => {
            Authorization::Deny
        }
        AuthAction::Select
        | AuthAction::Read { .. }
        | AuthAction::Function { .. }
        | AuthAction::Recursive => Authorization::Allow,
        AuthAction::Pragma {
            pragma_value: None, ..
        } => Authorization::Allow,
        // `pragma_table_info('t')` passes the table as the pragma's value, so
        // the rule above would refuse the one question an agent most needs
        // answered about data it cannot see. These three only describe.
        AuthAction::Pragma { pragma_name, .. }
            if matches!(pragma_name, "table_info" | "table_xinfo" | "table_list") =>
        {
            Authorization::Allow
        }
        _ => Authorization::Deny,
    }
}

/// Authorizer for `db_sqlite_exec` bound statements: allows ordinary DDL/DML
/// within the opened database while refusing `ATTACH`/`DETACH`, `VACUUM INTO`
/// (which attaches an external file), and file/extension-loading SQL functions.
fn write_authorizer(ctx: AuthContext<'_>) -> Authorization {
    match ctx.action {
        AuthAction::Attach { .. } | AuthAction::Detach { .. } => Authorization::Deny,
        AuthAction::Function { function_name } if is_dangerous_sqlite_function(function_name) => {
            Authorization::Deny
        }
        _ => Authorization::Allow,
    }
}

/// Whether `sql` contains a `VACUUM ... INTO` clause outside string literals,
/// quoted identifiers and SQL comments.
fn sql_has_vacuum_into(sql: &str) -> bool {
    let bytes = sql.as_bytes();
    let mut i = 0usize;
    let mut words: Vec<String> = Vec::new();
    while i < bytes.len() {
        let b = bytes[i];
        let next = bytes.get(i + 1).copied();
        if b == b'-' && next == Some(b'-') {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if b == b'/' && next == Some(b'*') {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
        } else if matches!(b, b'\'' | b'"' | b'`') {
            let q = b;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == q {
                    if bytes.get(i + 1) == Some(&q) {
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    i += 1;
                }
            }
        } else if b == b'[' {
            i += 1;
            while i < bytes.len() && bytes[i] != b']' {
                i += 1;
            }
            i = (i + 1).min(bytes.len());
        } else if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            words.push(sql[start..i].to_ascii_lowercase());
        } else {
            i += 1;
        }
    }
    words
        .iter()
        .enumerate()
        .any(|(idx, w)| w == "vacuum" && words[idx + 1..].iter().any(|next| next == "into"))
}

/// A call's bind parameters: a trailing Array after the query, when something
/// comes before it. A lone Array stays the query, so the refusal still says a
/// query must be a String.
fn split_params(args: &[Value]) -> (&[Value], &[Value]) {
    match args.split_last() {
        Some((Value::Array(values), rest)) if !rest.is_empty() => (rest, values.as_slice()),
        _ => (args, &[]),
    }
}

/// Whether a String opens with a read the query runner takes: select, with or
/// values, in any letter case.
fn looks_like_query(text: &str) -> bool {
    text.split_whitespace().next().is_some_and(|word| {
        ["select", "with", "values"]
            .iter()
            .any(|kw| word.eq_ignore_ascii_case(kw))
    })
}

/// A result with two columns of one name cannot be a Record: the second
/// overwrote the first, so `select 1 as a, 2 as a` answered {a: 2} and a
/// self-join lost one `name`. Refused, with the fix named.
fn refuse_duplicate_columns(builtin: &str, columns: &[String]) -> Result<()> {
    let mut seen = std::collections::BTreeSet::new();
    for name in columns {
        if !seen.insert(name.as_str()) {
            return Err(bad(
                builtin,
                format!(
                    "{builtin}: the result has two columns named \"{name}\"; give each a distinct name with AS"
                ),
                "alias each column with its own name, such as select a.name as a_name, b.name as b_name".to_string(),
                "distinct column names",
                name.clone(),
            ));
        }
    }
    Ok(())
}

/// A bind parameter as the SQLite value it is bound as. Only the scalars a
/// comparison can use are accepted; a Bool binds as 1 or 0, as it is stored.
fn bind_value(builtin: &str, position: usize, v: &Value) -> Result<rusqlite::types::Value> {
    use rusqlite::types::Value as S;
    Ok(match v {
        Value::Null => S::Null,
        Value::Bool(b) => S::Integer(i64::from(*b)),
        Value::Int(i) => S::Integer(*i),
        Value::Float(f) => S::Real(*f),
        Value::Str(s) => S::Text(s.clone()),
        other => {
            return Err(bad(
                builtin,
                format!(
                    "bind parameter {} is {}, not a null, Bool, Int, Float or String",
                    position + 1,
                    other.type_name()
                ),
                "pass scalar values in the params array, one for each ? in the query".to_string(),
                "Int, Float, String, Bool or null",
                other.type_name().to_string(),
            ))
        }
    })
}

/// Run one statement that may write, binding `params` to its `?` placeholders in
/// order, as the query runner binds them. `db_sqlite_exec(db, sql, params)` uses
/// this; without params it hands the SQL to the sqlite3 CLI instead. One
/// statement only, since placeholders are numbered across a single statement.
pub(crate) fn exec_bound(builtin: &str, db_path: &str, sql: &str, params: &[Value]) -> Result<()> {
    if sql_has_vacuum_into(sql) {
        return Err(crate::safety::policy_deny(
            builtin,
            format!("{builtin}: VACUUM INTO is refused because it writes an external database file outside the guarded target"),
            "copy or back up the database with db_sqlite_backup inside the workspace instead",
        ));
    }
    // No SQLITE_OPEN_URI, as for the reader: a `file:` name is a path here.
    let mut conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| {
        bad(
            builtin,
            format!("{db_path} could not be opened as a SQLite database: {e}"),
            "name a SQLite file, or a path that does not exist yet".to_string(),
            "a SQLite database",
            e.to_string(),
        )
    })?;
    conn.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0)
        .map_err(|e| internal(builtin, &e))?;
    conn.authorizer(Some(write_authorizer))
        .map_err(|e| internal(builtin, &e))?;
    let sql_err = |e: rusqlite::Error| {
        let text = e.to_string();
        bad(
            builtin,
            text.clone(),
            "check the statement, and that it holds one ? for each bind parameter".to_string(),
            "a valid SQL statement",
            text,
        )
    };
    let mut stmt = conn.prepare(sql).map_err(sql_err)?;
    let wanted = stmt.parameter_count();
    if wanted != params.len() {
        return Err(bad(
            builtin,
            format!(
                "the statement has {wanted} placeholder(s) but {} bind parameter(s) were given",
                params.len()
            ),
            "pass one value in the params array for each ? in the statement, in order".to_string(),
            &format!("{wanted} bind parameter(s)"),
            params.len().to_string(),
        ));
    }
    let bound = params
        .iter()
        .enumerate()
        .map(|(i, v)| bind_value(builtin, i, v))
        .collect::<Result<Vec<_>>>()?;
    let mut rows = stmt
        .query(rusqlite::params_from_iter(bound))
        .map_err(sql_err)?;
    // A statement that returns rows (a SELECT, RETURNING) is run to its end and
    // its rows are dropped, as the CLI path drops its output.
    while rows.next().map_err(sql_err)?.is_some() {}
    Ok(())
}

/// Run one read-only statement, binding `params` to its `?` placeholders in
/// order, and return column names and rows.
fn run(
    builtin: &str,
    conn: &mut Connection,
    query: &str,
    params: &[Value],
) -> Result<(Vec<String>, Vec<Vec<Value>>)> {
    if query.trim().is_empty() {
        return Err(bad(
            builtin,
            "the query is empty".to_string(),
            "pass a SELECT, such as select * from t".to_string(),
            "a SQL query",
            "an empty String".to_string(),
        ));
    }
    conn.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0)
        .map_err(|e| internal(builtin, &e))?;
    conn.authorizer(Some(read_only_authorizer))
        .map_err(|e| internal(builtin, &e))?;
    let started = Instant::now();
    conn.progress_handler(
        10_000,
        Some(move || started.elapsed() > QUERY_BUDGET || crate::safety::check_deadline().is_err()),
    )
    .map_err(|e| internal(builtin, &e))?;

    // ATTACH is the one statement the authorizer refuses that a caller might
    // expect to work, so only it is named; a write or a pragma gets the plain
    // read-only hint.
    let is_attach = query
        .split_whitespace()
        .next()
        .is_some_and(|word| word.eq_ignore_ascii_case("attach"));
    let query_err = |e: rusqlite::Error| {
        let text = e.to_string();
        let (message, hint) = if text.contains("not authorized") {
            (
                format!("only reads are allowed here ({text})"),
                if is_attach {
                    "sql is read-only and cannot ATTACH; use db_sqlite_exec to change a database \
                     file"
                        .to_string()
                } else {
                    "sql is read-only: use db_sqlite_exec to change a database file".to_string()
                },
            )
        } else if text.contains("interrupted") {
            // The run's own deadline stopped it before the query's budget did.
            if started.elapsed() <= QUERY_BUDGET && crate::safety::deadline_passed() {
                return crate::safety::budget_exceeded(
                    builtin,
                    "the query was stopped because the run's --timeout expired".to_string(),
                    "narrow the query, or give the run a longer --timeout SECONDS",
                );
            }
            return crate::safety::budget_exceeded(
                builtin,
                format!("the query ran past its {}s budget", QUERY_BUDGET.as_secs()),
                "narrow the query, or bound a recursive CTE with LIMIT",
            );
        } else if text.contains(crate::sql_num::MARKER) {
            (
                text.clone(),
                "a text column is not converted to numbers for sum, total or avg; clean it and \
                 cast it first, e.g. sum(cast(replace(replace(p, ',', ''), '$', '') as real)), \
                 or use nullif(p, '') to skip blanks. Arithmetic such as p * 2 does not refuse \
                 text: SQLite reads its leading number"
                    .to_string(),
            )
        } else if text.contains("Multiple statements") {
            (
                "sql takes one statement per call: the query holds more than one".to_string(),
                "remove the text after the first `;`, or make one sql call per query (a query \
                 can still use WITH or a subquery to combine steps)"
                    .to_string(),
            )
        } else if text.contains("no such table") {
            // Several tables come in as a Record of Arrays, one field per
            // table; a piped Array is only ever the table `t`.
            (
                text.clone(),
                format!(
                    "{}; to join several tables, pass a Record of tables as the subject: {{t: a, customers: b}} | sql(\"select ... from t join customers c on ...\")",
                    schema_hint(conn)
                ),
            )
        } else {
            (text.clone(), schema_hint(conn))
        };
        bad(builtin, message, hint, "a valid read-only SQL query", text)
    };

    let mut stmt = conn.prepare(query).map_err(query_err)?;
    if !stmt.readonly() {
        return Err(bad(
            builtin,
            "only reads are allowed here".to_string(),
            "sql is read-only; use db_sqlite_exec to change a database file".to_string(),
            "a read-only SQL query",
            "a statement that writes".to_string(),
        ));
    }
    // Placeholders are bound by position, so the counts must agree.
    let wanted = stmt.parameter_count();
    if wanted != params.len() {
        return Err(bad(
            builtin,
            format!(
                "the query has {wanted} placeholder(s) but {} bind parameter(s) were given",
                params.len()
            ),
            "pass one value in the params array for each ? in the query, in order".to_string(),
            &format!("{wanted} bind parameter(s)"),
            params.len().to_string(),
        ));
    }
    let bound = params
        .iter()
        .enumerate()
        .map(|(i, v)| bind_value(builtin, i, v))
        .collect::<Result<Vec<_>>>()?;
    let columns: Vec<String> = stmt.column_names().map(|c| c.to_string()).collect();
    let mut rows_out = Vec::new();
    let mut rows = stmt
        .query(rusqlite::params_from_iter(bound))
        .map_err(query_err)?;
    while let Some(row) = rows.next().map_err(query_err)? {
        if rows_out.len() >= MAX_ROWS {
            return Err(crate::safety::budget_exceeded(
                builtin,
                format!("the result has more than {MAX_ROWS} rows"),
                "add a WHERE clause, an aggregate, or LIMIT",
            ));
        }
        let mut cells = Vec::with_capacity(columns.len());
        for i in 0..columns.len() {
            cells.push(match row.get_ref(i).map_err(query_err)? {
                ValueRef::Null => Value::Null,
                ValueRef::Integer(n) => Value::Int(n),
                // IronShell numbers are finite: `select 1e999` and an
                // overflowing product are refused, as the language's own
                // `float overflow` is, naming the column.
                ValueRef::Real(f) if !f.is_finite() => {
                    return Err(crate::safety::value_not_representable(
                        builtin,
                        format!(
                            "{builtin}: float overflow in column {}: the result is not a finite number",
                            columns[i]
                        ),
                        "SQL's REAL has an infinity that IronShell numbers do not; keep the values smaller, or cast the column to text",
                    ));
                }
                ValueRef::Real(f) => Value::Float(f),
                ValueRef::Text(t) => Value::Str(String::from_utf8_lossy(t).into_owned()),
                ValueRef::Blob(b) => Value::Str(b.iter().map(|x| format!("{x:02x}")).collect()),
            });
        }
        rows_out.push(cells);
    }
    Ok((columns, rows_out))
}

/// A file as loaded: its canonical path, size and modification time. Any
/// change to the file changes the key, so a cached table is never stale.
type FileKey = (String, u64, std::time::SystemTime);

/// Files larger than this are loaded per query rather than kept.
const CACHE_MAX_FILE: u64 = 64 << 20;
/// Loaded files kept per thread.
const CACHE_ENTRIES: usize = 4;

thread_local! {
    /// In-memory databases already built from files, for a session that asks
    /// several questions of the same file (`ish mcp stdio`, `ish agent serve`,
    /// the REPL). Building one parses the file and inserts every row, which
    /// was most of a warm query's cost; the queries are read-only, so reuse
    /// is safe.
    static FILE_CACHE: std::cell::RefCell<Vec<(FileKey, Connection)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

fn file_key(path: &str) -> Option<FileKey> {
    let md = std::fs::metadata(path).ok()?;
    if md.len() > CACHE_MAX_FILE {
        return None;
    }
    let canonical = std::fs::canonicalize(path).ok()?;
    Some((
        canonical.to_string_lossy().into_owned(),
        md.len(),
        md.modified().ok()?,
    ))
}

fn cache_take(key: &FileKey) -> Option<Connection> {
    FILE_CACHE.with(|c| {
        let mut c = c.borrow_mut();
        let i = c.iter().position(|(k, _)| k == key)?;
        Some(c.remove(i).1)
    })
}

fn cache_put(key: FileKey, conn: Connection) {
    FILE_CACHE.with(|c| {
        let mut c = c.borrow_mut();
        // Any older version of the same file is superseded.
        c.retain(|(k, _)| k.0 != key.0);
        c.push((key, conn));
        while c.len() > CACHE_ENTRIES {
            c.remove(0);
        }
    })
}

/// Open the connection a call's arguments describe and load its tables. The
/// key is set when the connection came from a file and may be cached.
fn connect(
    builtin: &str,
    args: &[Value],
    subject: Option<Value>,
) -> Result<(Connection, String, Option<FileKey>)> {
    let str_arg = |i: usize, what: &str| match args.get(i) {
        Some(Value::Str(s)) => Ok(s.clone()),
        other => Err(bad(
            builtin,
            format!("{what} must be a String"),
            format!("{builtin}(query) over piped rows, or {builtin}(source, query)"),
            "String",
            other
                .map(|v| v.type_name())
                .unwrap_or("nothing")
                .to_string(),
        )),
    };
    // Tables built from shell values get the strict sum, total and avg, which
    // refuse text that is not a clean number instead of reading its prefix.
    let memory = || {
        let conn = Connection::open_in_memory().map_err(|e| internal(builtin, &e))?;
        crate::sql_num::register(&conn).map_err(|e| internal(builtin, &e))?;
        Ok::<Connection, anyhow::Error>(conn)
    };
    match args.len() {
        1 => {
            let query = str_arg(0, "the query")?;
            // No rows piped in and no source named: the query runs over an empty
            // database with no tables, so `sql("select 1 as x")` answers its own
            // constant and `sql("select * from t")` is "no such table", not `[]`.
            // Piped rows, even none (`[] | sql(...)`), are the table `t`.
            let tables = match subject {
                Some(subject) => tables_from_subject(builtin, subject)?,
                None => Vec::new(),
            };
            let conn = memory()?;
            load(&conn, builtin, &tables)?;
            Ok((conn, query, None))
        }
        // Rows (or a Record of tables) given as the first argument are the rows, as if
        // piped: `sql(rows, query)`, `sql({a: rows, b: rows}, query)`.
        2 if subject.is_none()
            && matches!(args[0], Value::Array(_) | Value::Table(_) | Value::Record(_)) =>
        {
            let query = str_arg(1, "the query")?;
            let tables = tables_from_subject(builtin, args[0].clone())?;
            let conn = memory()?;
            load(&conn, builtin, &tables)?;
            Ok((conn, query, None))
        }
        2 => {
            // `sql("select ? as x", "notarray")`: the second String would be read
            // as the query and the first as a source file, which answered "no
            // database named". Text where the parameters go is named as the
            // mistake instead.
            if let (Value::Str(first), Value::Str(second)) = (&args[0], &args[1]) {
                if first.contains(char::is_whitespace)
                    && looks_like_query(first)
                    && !looks_like_query(second)
                {
                    return Err(bad(
                        builtin,
                        format!(
                            "{builtin}: the parameters must be an Array, e.g. {builtin}(\"select ? as x\", [\"notarray\"])"
                        ),
                        format!("pass the bind values as an Array after the query: {builtin}(query, [value, ...])"),
                        "Array",
                        "String".to_string(),
                    ));
                }
            }
            let source = str_arg(0, "the source")?;
            let query = str_arg(1, "the query")?;
            // A file source is read: the jail judges it as it judges `open`,
            // before the cache, so a copy cached earlier is not a way around it.
            if source != ":memory:" {
                crate::security::check_read_jail(builtin, &source)?;
            }
            if let Some(kind) = tabular_kind(&source) {
                let key = file_key(&source);
                if let Some(conn) = key.as_ref().and_then(cache_take) {
                    return Ok((conn, query, key));
                }
                let tables = table_from_file(builtin, &source, kind)?;
                let conn = memory()?;
                load(&conn, builtin, &tables)?;
                if let [only] = tables.as_slice() {
                    if only.name != "t" {
                        conn.execute_batch(&format!(
                            "CREATE VIEW t AS SELECT * FROM {}",
                            quote_ident(&only.name)
                        ))
                        .map_err(|e| internal(builtin, &e))?;
                    }
                }
                return Ok((conn, query, key));
            }
            if source == ":memory:" {
                return Ok((memory()?, query, None));
            }
            if !std::path::Path::new(&source).is_file() {
                return Err(crate::safety::not_found(builtin, "database", &source));
            }
            // No SQLITE_OPEN_URI: a `file:…?mode=rwc` name must not reopen the
            // database writable.
            let conn = Connection::open_with_flags(
                &source,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
            .map_err(|e| {
                bad(
                    builtin,
                    format!("{source} could not be opened as a SQLite database: {e}"),
                    "name a SQLite file, or a .json/.jsonl/.csv/.tsv file".to_string(),
                    "a SQLite database",
                    e.to_string(),
                )
            })?;
            Ok((conn, query, None))
        }
        // `sql(source, query, "Ann")`: the bind values are the trailing Array, so
        // a third argument that is not one is named as the mistake.
        n if n >= 3 && !matches!(args.last(), Some(Value::Array(_))) => {
            let got = args.last().map(|v| v.type_name()).unwrap_or("nothing");
            Err(bad(
                builtin,
                format!("params must be an Array, e.g. [\"Ann\"], got {got}"),
                format!("pass the bind values as an Array: {builtin}(source, query, [value, ...])"),
                "Array",
                got.to_string(),
            ))
        }
        n => Err(bad(
            builtin,
            format!("takes 1 or 2 arguments, got {n}"),
            format!(
                "{builtin}(query) over piped rows, or {builtin}(source, query); either may end with a params Array"
            ),
            "1 or 2 arguments",
            n.to_string(),
        )),
    }
}

/// Connect, run, and return a file's database to the cache whether or not the
/// query succeeded -- a typo in a query should not cost the next one a reload.
fn query_once(
    builtin: &str,
    args: &[Value],
    subject: Option<Value>,
) -> Result<(Vec<String>, Vec<Vec<Value>>)> {
    let (args, params) = split_params(args);
    let (mut conn, query, key) = connect(builtin, args, subject)?;
    let result = run(builtin, &mut conn, &query, params);
    if let Some(k) = key {
        cache_put(k, conn);
    }
    let (columns, rows) = result?;
    refuse_duplicate_columns(builtin, &columns)?;
    Ok((columns, rows))
}

/// `sql` / `sqlite_query` / `db_sqlite_query`: rows as records. A trailing
/// Array is the bind parameters for the query's `?` placeholders.
pub fn sql(builtin: &str, args: Vec<Value>, subject: Option<Value>) -> Result<Value> {
    let (columns, rows) = query_once(builtin, &args, subject)?;
    Ok(Value::Array(
        rows.into_iter()
            .map(|cells| Value::Record(columns.iter().cloned().zip(cells).collect()))
            .collect(),
    ))
}

/// `sql_value`: the single cell of a one-row, one-column result.
///
/// A separate name rather than `sql` returning a scalar when the result
/// happens to be 1×1, because a result whose type depends on the data is the
/// defect `docs/TYPED_SHELL_RESPONSE.md` spent a section removing. This one
/// says what it returns, and refuses when the query did not produce it.
pub fn sql_value(args: Vec<Value>, subject: Option<Value>) -> Result<Value> {
    const NAME: &str = "sql_value";
    let (columns, mut rows) = query_once(NAME, &args, subject)?;
    if rows.len() == 1 && columns.len() == 1 {
        return Ok(rows.remove(0).remove(0));
    }
    Err(anyhow::Error::new(SafetyError {
        code: ErrorCode::BadState,
        message: format!(
            "{NAME}: the query returned {} row(s) of {} column(s), not exactly one value",
            rows.len(),
            columns.len()
        ),
        builtin: NAME.to_string(),
        hint: "select a single column and reduce to one row (an aggregate, or LIMIT 1), or use \
               sql for rows"
            .to_string(),
        approval: None,
        did_you_mean: Vec::new(),
        expected: "1 row × 1 column".to_string(),
        got: format!("{} × {}", rows.len(), columns.len()),
        extra: serde_json::Map::new(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(pairs: &[(&str, Value)]) -> Value {
        Value::Record(
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.clone()))
                .collect(),
        )
    }

    fn rows() -> Value {
        Value::Array(vec![
            rec(&[
                ("n", Value::Int(1)),
                ("s", Value::Str("a".into())),
                ("b", Value::Bool(true)),
            ]),
            rec(&[("n", Value::Int(2)), ("s", Value::Str("b".into()))]),
            rec(&[
                ("n", Value::Int(3)),
                ("s", Value::Str("c".into())),
                ("u", rec(&[("login", Value::Str("ann".into()))])),
            ]),
        ])
    }

    fn q(query: &str) -> Result<Value> {
        sql("sql", vec![Value::Str(query.into())], Some(rows()))
    }

    #[test]
    fn piped_rows_are_table_t() {
        assert_eq!(
            q("select sum(n) as total from t").unwrap(),
            Value::Array(vec![rec(&[("total", Value::Int(6))])])
        );
    }

    #[test]
    fn missing_keys_are_null_and_nested_values_are_json() {
        assert_eq!(
            sql_value(
                vec![Value::Str("select u ->> 'login' from t where n = 3".into())],
                Some(rows())
            )
            .unwrap(),
            Value::Str("ann".into())
        );
        assert_eq!(
            sql_value(
                vec![Value::Str("select count(*) from t where b is null".into())],
                Some(rows())
            )
            .unwrap(),
            Value::Int(2)
        );
    }

    #[test]
    fn sql_value_refuses_a_result_that_is_not_one_cell() {
        let e = sql_value(vec![Value::Str("select n from t".into())], Some(rows())).unwrap_err();
        let se = e.downcast_ref::<SafetyError>().expect("structured");
        assert_eq!(se.code, ErrorCode::BadState);
        assert!(
            se.message.contains("3 row(s) of 1 column(s)"),
            "{}",
            se.message
        );
    }

    #[test]
    fn a_bad_query_names_the_tables_and_columns() {
        let e = q("select nope from t").unwrap_err();
        let se = e.downcast_ref::<SafetyError>().expect("structured");
        assert_eq!(se.code, ErrorCode::BadArg);
        assert!(se.hint.contains("t(b, n, s, u)"), "{}", se.hint);
    }

    #[test]
    fn writes_and_attach_are_refused_and_touch_no_file() {
        let dir = std::env::temp_dir().join(format!("ae_sql_ro_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("escaped.db");
        let t = target.to_string_lossy().replace('\'', "''");
        for query in [
            format!("attach database '{t}' as x"),
            format!("vacuum into '{t}'"),
            "insert into t (n) values (9)".to_string(),
            "create table z (a)".to_string(),
            "select 1; drop table t".to_string(),
            "pragma journal_mode = wal".to_string(),
        ] {
            let e = q(&query).expect_err(&query);
            let se = e.downcast_ref::<SafetyError>().expect("structured");
            assert_eq!(se.code, ErrorCode::BadArg, "{query}: {}", se.message);
        }
        assert!(!target.exists(), "a query created a file on disk");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_runaway_recursive_query_is_cut_off() {
        // Not the 30 s budget itself -- the row cap, which a counting CTE hits
        // first. Either way the answer is E_BUDGET_EXCEEDED, not a hang.
        let e =
            q("with recursive c(x) as (select 1 union all select x + 1 from c) select x from c")
                .unwrap_err();
        let se = e.downcast_ref::<SafetyError>().expect("structured");
        assert_eq!(se.code, ErrorCode::BudgetExceeded, "{}", se.message);
    }

    #[test]
    fn a_cached_file_is_reloaded_when_it_changes() {
        let dir = std::env::temp_dir().join(format!("ae_sql_cache_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("rows.json");
        let p = path.to_string_lossy().to_string();
        let count = || {
            sql_value(
                vec![
                    Value::Str(p.clone()),
                    Value::Str("select count(*) from rows".into()),
                ],
                None,
            )
            .unwrap()
        };
        std::fs::write(&path, r#"[{"a":1},{"a":2}]"#).unwrap();
        assert_eq!(count(), Value::Int(2));
        assert_eq!(count(), Value::Int(2), "served from the cache");
        // A different size is a different key, whatever the timestamp says.
        std::fs::write(&path, r#"[{"a":1},{"a":2},{"a":3}]"#).unwrap();
        assert_eq!(
            count(),
            Value::Int(3),
            "a changed file must not be served stale"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_json_file_is_a_table_named_after_it_and_also_t() {
        let dir = std::env::temp_dir().join(format!("ae_sql_file_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("issues.json");
        std::fs::write(
            &path,
            r#"[{"state":"open"},{"state":"closed"},{"state":"open"}]"#,
        )
        .unwrap();
        let p = path.to_string_lossy().to_string();
        for query in [
            "select count(*) from issues where state = 'open'",
            "select count(*) from t where state = 'open'",
        ] {
            assert_eq!(
                sql_value(vec![Value::Str(p.clone()), Value::Str(query.into())], None).unwrap(),
                Value::Int(2),
                "{query}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
