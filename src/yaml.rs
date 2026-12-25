//! A YAML subset parser and emitter with an explicit, enforced boundary.
//!
//! # Why this exists
//!
//! `from-yaml` previously split each line on the first `:` and collected the
//! results into one flat record. That silently mis-parsed almost every real
//! YAML document: nesting collapsed, sequences vanished (a `- item` line has no
//! colon, so it was dropped), `#` comments were kept as part of the value, and
//! `---` document markers became a `{"---": ""}` entry. `to-yaml` emitted
//! values unquoted, so any string containing `: ` produced output that would
//! not read back.
//!
//! For a shell whose entire pitch is *deterministic typed output*, silently
//! returning wrong data is the worst available behavior — an agent cannot
//! detect it and will act on the corruption.
//!
//! # The contract
//!
//! This module implements the commonly-used subset of YAML and **fails loudly**
//! on everything else, naming the construct it cannot handle. Callers get
//! either correct data or an error — never quiet corruption.
//!
//! Supported:
//! - Nested block mappings (indentation-based) and block sequences (`- `)
//! - Scalars: null/`~`, booleans, integers, floats, strings
//! - Single-quoted scalars (`''` is the one escape) and double-quoted scalars,
//!   which decode every YAML 1.2 escape: `\0 \a \b \e \f \v \n \r \t \" \/ \\`,
//!   `\xhh`, `\uhhhh` and `\Uhhhhhhhh`
//! - `#` comments, blank lines, leading `---` and trailing `...`, and the
//!   `%YAML 1.x` and `%TAG` directives before a `---` (no document of their own)
//! - Plain scalars that go on over more-indented lines, folded as PyYAML
//!   folds them (one line break is a space, each empty line a line break)
//! - Flow collections that are valid JSON (`[1, 2]`, `{"a": 1}`)
//! - Block scalars, literal (`|`) and folded (`>`), with the chomping
//!   indicators (`-`, `+`) and an explicit indentation indicator, as a mapping
//!   value or a sequence item
//! - Anchors (`&a`) and aliases (`*a`), and merge keys (`<<: *a`,
//!   `<<: [*a, *b]`). The nodes the aliases of one document expand to are
//!   capped at [`MAX_ALIAS_NODES`], so a billion-laughs document is refused.
//! - Explicit keys: `? key` on one line, then `: value` at the same indent
//! - A tag on a key (`!!str d: x` is the key `d`); every key is a string
//!
//! Rejected with a clear error (rather than mis-parsed):
//! - Explicit tags on a value (`!!str`, `!Custom`)
//! - A complex key (`?` with a collection, or a key over several lines)
//! - An anchor or alias on a mapping key
//! - Multiple documents in one string
//! - A `key: value` line inside a multi-line plain scalar, a directive with no
//!   `---` after it, and a plain scalar that starts with a reserved indicator
//!   (`@`, a backtick, `%`, `,`, `]`, `}`)
//!
//! # Example
//!
//! ```
//! use ironshell::yaml;
//! use ironshell::value::Value;
//!
//! let v = yaml::parse("name: ae\nports:\n  - 80\n  - 443\n").unwrap();
//! let Value::Record(r) = &v else { panic!("expected a record") };
//! assert_eq!(r.get("name"), Some(&Value::Str("ae".into())));
//! assert_eq!(
//!     r.get("ports"),
//!     Some(&Value::Array(vec![Value::Int(80), Value::Int(443)]))
//! );
//! ```

use crate::value::Value;
use anyhow::{anyhow, Result};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};

/// The most nodes (scalars, sequence items and mapping values) the aliases of one
/// document may expand to: 1,000,000. Each use of an alias is charged the size
/// of the node it names, so nested aliases that multiply at every level
/// (a billion-laughs document) stop at E_BUDGET_EXCEEDED, not in memory.
pub const MAX_ALIAS_NODES: usize = 1_000_000;

/// The key a pending `<<` merge is kept under until its mapping is complete.
const MERGE_KEY: &str = "\u{1}<<";

#[derive(Default)]
struct Anchors {
    /// The value of each anchor, its node count, and whether it was defined
    /// under a secret name.
    defined: HashMap<String, (Value, usize, bool)>,
    expanded: usize,
}

thread_local! {
    static ANCHORS: RefCell<Anchors> = RefCell::new(Anchors::default());
    /// How many secret-named keys (`password:`) enclose the node being read.
    static SECRET_DEPTH: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Whether the document being read can define an anchor (it holds `&`):
    /// only then are key names judged for [`SecretScope`].
    static MAY_ANCHOR: std::cell::Cell<bool> = const { std::cell::Cell::new(true) };
    /// When true (only inside [`parse_preserving_numeric_text`]), valid finite
    /// plain numeric scalars are returned as their original source text rather
    /// than coerced to `Int`/`Float`, so manifests like `Chart.yaml` keep
    /// spellings such as `1.10`, `1.0`, and `007` through aliases, next-line
    /// values, merges, and flow mappings.
    static PRESERVE_NUMERIC_TEXT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn preserve_numeric_text() -> bool {
    PRESERVE_NUMERIC_TEXT.with(std::cell::Cell::get)
}

/// Counts one secret-named key around the node being read, while it lives.
struct SecretScope(bool);

impl SecretScope {
    fn enter(key: &str) -> SecretScope {
        let secret = MAY_ANCHOR.with(|m| m.get()) && crate::safety::is_secret_name(key);
        if secret {
            SECRET_DEPTH.with(|d| d.set(d.get() + 1));
        }
        SecretScope(secret)
    }
}

impl Drop for SecretScope {
    fn drop(&mut self) {
        if self.0 {
            SECRET_DEPTH.with(|d| d.set(d.get().saturating_sub(1)));
        }
    }
}

/// Whether the node being read sits under a secret-named key.
fn under_secret() -> bool {
    SECRET_DEPTH.with(|d| d.get() > 0)
}

/// Hand each scalar of `v` to the output redaction as a known secret: the
/// value of an anchor defined under a secret name, reached through an alias
/// or a merge key under another name, stays redacted there.
fn register_secret_scalars(v: &Value) {
    match v {
        Value::Str(s) => crate::safety::register_secret_value(s),
        Value::Int(i) => crate::safety::register_secret_value(&i.to_string()),
        Value::Float(f) => crate::safety::register_secret_value(&f.to_string()),
        Value::Array(items) => items.iter().for_each(register_secret_scalars),
        Value::Record(m) => m.values().for_each(register_secret_scalars),
        _ => {}
    }
}

/// How many nodes `v` holds, itself included.
fn node_count(v: &Value) -> usize {
    match v {
        Value::Array(a) => 1 + a.iter().map(node_count).sum::<usize>(),
        Value::Record(r) => 1 + r.values().map(node_count).sum::<usize>(),
        _ => 1,
    }
}

/// Remember `value` under the anchor `name` (a later anchor of the same name
/// replaces it, as in YAML).
fn define_anchor(name: &str, value: &Value) {
    let n = node_count(value);
    let secret = under_secret();
    ANCHORS.with(|a| {
        a.borrow_mut()
            .defined
            .insert(name.to_string(), (value.clone(), n, secret));
    });
}

/// The value of the alias `*name`, charged against [`MAX_ALIAS_NODES`].
fn resolve_alias(name: &str, number: usize) -> Result<Value> {
    ANCHORS.with(|a| {
        let mut a = a.borrow_mut();
        let Some((v, n, secret)) = a.defined.get(name).cloned() else {
            return Err(anyhow!(
                "line {number}: the alias *{name} names no anchor (&{name}) earlier in the document"
            ));
        };
        a.expanded = a.expanded.saturating_add(n);
        if a.expanded > MAX_ALIAS_NODES {
            return Err(crate::safety::budget_exceeded(
                "from_yaml",
                format!(
                    "line {number}: the aliases expand to more than {MAX_ALIAS_NODES} nodes (aliases that contain aliases)"
                ),
                "write the repeated part out, or split the document; a document that expands to this many nodes is not read",
            ));
        }
        if secret {
            register_secret_scalars(&v);
        }
        Ok(v)
    })
}

/// The length of a leading `&name` and the spaces after it; 0 when `s` has none.
fn anchor_len(s: &str) -> usize {
    if !s.starts_with('&') {
        return 0;
    }
    let end = s.find([' ', '\t']).unwrap_or(s.len());
    let rest = &s[end..];
    end + rest.len() - rest.trim_start().len()
}

/// Split a leading anchor from a value: the anchor's name and the rest.
fn split_anchor(v: &str, number: usize) -> Result<(Option<String>, &str)> {
    let v = v.trim();
    if let Some(body) = v.strip_prefix('&') {
        let name = body.split([' ', '\t']).next().unwrap_or("");
        if name.is_empty() || name.contains([',', '[', ']', '{', '}']) {
            return Err(anyhow!("line {number}: an anchor (&) needs a name"));
        }
        let rest = body[name.len()..].trim();
        if rest.starts_with('!') {
            return Err(tag_error(number));
        }
        return Ok((Some(name.to_string()), rest));
    }
    if v.starts_with('!') {
        return Err(tag_error(number));
    }
    Ok((None, v))
}

fn tag_error(number: usize) -> anyhow::Error {
    anyhow!(
        "line {number}: explicit tags (!!type) are not supported by IronShell's YAML subset; \
         remove the tag, and the value is read as plain data"
    )
}

/// The alias name when `v` is exactly `*name` (a ` #` comment may follow).
fn alias_name(v: &str) -> Option<&str> {
    let body = v.strip_prefix('*')?;
    let name = body.split([' ', '\t']).next().unwrap_or("");
    let rest = body[name.len()..].trim();
    (!name.is_empty() && (rest.is_empty() || rest.starts_with('#'))).then_some(name)
}

/// Queue the merge sources a `<<` key names, to apply when its mapping is done.
fn queue_merge(map: &mut BTreeMap<String, Value>, v: Value, number: usize) -> Result<()> {
    let mut sources = match v {
        Value::Record(_) => vec![v],
        Value::Array(items) if items.iter().all(|i| matches!(i, Value::Record(_))) => items,
        _ => {
            return Err(anyhow!(
                "line {number}: a merge key (<<) takes a mapping or a list of mappings"
            ))
        }
    };
    if let Some(Value::Array(old)) = map.remove(MERGE_KEY) {
        sources.extend(old);
    }
    map.insert(MERGE_KEY.to_string(), Value::Array(sources));
    Ok(())
}

/// Apply the queued merges: a key the mapping writes itself wins, then the
/// earlier of the merged mappings.
fn apply_merges(map: &mut BTreeMap<String, Value>) {
    if let Some(Value::Array(sources)) = map.remove(MERGE_KEY) {
        for src in sources {
            if let Value::Record(r) = src {
                for (k, v) in r {
                    map.entry(k).or_insert(v);
                }
            }
        }
    }
}

/// A block scalar header (`|`, `>-`, `|2+`, with an optional comment).
struct BlockHeader {
    folded: bool,
    strip: bool,
    keep: bool,
    indent: Option<usize>,
}

/// Read a block scalar header from the start of `v`, after any anchor. `None`
/// when `v` is not one; an error when it starts like one and is malformed.
fn block_header(v: &str, number: usize) -> Result<Option<BlockHeader>> {
    let v = &v[anchor_len(v)..];
    let mut chars = v.chars();
    let folded = match chars.next() {
        Some('|') => false,
        Some('>') => true,
        _ => return Ok(None),
    };
    let mut h = BlockHeader {
        folded,
        strip: false,
        keep: false,
        indent: None,
    };
    let mut rest = chars.as_str();
    while let Some(c) = rest.chars().next() {
        match c {
            '-' if !h.strip && !h.keep => h.strip = true,
            '+' if !h.strip && !h.keep => h.keep = true,
            '1'..='9' if h.indent.is_none() => h.indent = Some(c as usize - '0' as usize),
            _ => break,
        }
        rest = &rest[1..];
    }
    let t = rest.trim_start();
    if !t.is_empty() && !(t.starts_with('#') && rest.len() > t.len()) {
        return Err(anyhow!(
            "line {number}: a block scalar header ({}) may hold only a chomping indicator (-, +), an indentation digit 1-9 and a comment, found {:?}",
            if folded { ">" } else { "|" },
            rest.trim()
        ));
    }
    Ok(Some(h))
}

/// Read the lines of a block scalar from `rows`, and give its text. `parent` is
/// the indentation of the mapping or sequence that holds it (-1 for none).
fn read_block_scalar(
    h: &BlockHeader,
    parent: i64,
    rows: &mut std::iter::Enumerate<std::str::Lines<'_>>,
) -> String {
    let min_indent = (parent + 1).max(1) as usize;
    let mut indent = h.indent.map(|m| parent.max(0) as usize + m);
    let mut lines: Vec<String> = Vec::new(); // an empty string is a blank line
    loop {
        let mut peek = rows.clone();
        let Some((_, l)) = peek.next() else { break };
        let spaces = l.bytes().take_while(|b| *b == b' ').count();
        let blank_text = l.trim().is_empty();
        match indent {
            None => {
                if blank_text {
                    lines.push(String::new());
                    *rows = peek;
                    continue;
                }
                if spaces < min_indent {
                    break;
                }
                indent = Some(spaces);
            }
            Some(c) => {
                if blank_text && l.len() <= c {
                    lines.push(String::new());
                    *rows = peek;
                    continue;
                }
                if spaces < c {
                    break;
                }
            }
        }
        let c = indent.unwrap_or(0);
        lines.push(l.get(c..).unwrap_or("").to_string());
        *rows = peek;
    }
    let trailing = lines.iter().rev().take_while(|l| l.is_empty()).count();
    lines.truncate(lines.len() - trailing);
    let mut out = String::new();
    if h.folded {
        let mut prev_normal: Option<bool> = None;
        let mut blanks = 0usize;
        for l in &lines {
            if l.is_empty() {
                blanks += 1;
                continue;
            }
            let normal = !l.starts_with([' ', '\t']);
            match prev_normal {
                None => out.push_str(&"\n".repeat(blanks)),
                Some(true) if normal => {
                    if blanks == 0 {
                        out.push(' ');
                    } else {
                        out.push_str(&"\n".repeat(blanks));
                    }
                }
                Some(_) => out.push_str(&"\n".repeat(blanks + 1)),
            }
            out.push_str(l);
            prev_normal = Some(normal);
            blanks = 0;
        }
    } else {
        out = lines.join("\n");
    }
    let has_content = !lines.is_empty();
    if h.keep {
        if has_content {
            out.push('\n');
        }
        out.push_str(&"\n".repeat(trailing));
    } else if has_content && !h.strip {
        out.push('\n');
    }
    out
}

/// One significant line: its indentation depth and its content.
#[derive(Debug, Clone)]
struct Line {
    indent: usize,
    content: String,
    /// 1-based source line number, for error messages.
    number: usize,
}

/// If `line` starts with a YAML 1.2 document-start marker (`---` at column 0
/// followed by end-of-line, space, or tab), return the remainder after the
/// marker with leading spaces/tabs stripped (preserving any trailing whitespace
/// for multi-line quoted scalars). `---foo` without whitespace is not a marker.
fn doc_start_rest(line: &str) -> Option<&str> {
    let rest = line.strip_prefix("---")?;
    if rest.is_empty() || rest.starts_with([' ', '\t']) {
        Some(rest.trim_start_matches([' ', '\t']))
    } else {
        None
    }
}

/// If `line` starts with a YAML 1.2 document-end marker (`...` at column 0
/// followed by end-of-line, space, or tab), return the trimmed remainder.
/// Only empty text or a `#` comment may legally follow `...` on the same line.
fn doc_end_rest(line: &str) -> Option<&str> {
    let rest = line.strip_prefix("...")?;
    if rest.is_empty() || rest.starts_with([' ', '\t']) {
        Some(rest.trim())
    } else {
        None
    }
}

/// The most documents one stream may hold: 100,000. A stream of two million tiny
/// documents is a denial of service, not data an agent reads.
const MAX_DOCUMENTS: usize = 100_000;

/// Parse every document of a YAML stream, as PyYAML's `safe_load_all` does.
///
/// Documents are separated by `---`; `...` ends one. An empty document (nothing
/// but comments, as in `---` followed at once by `---`) is Null. A stream with
/// no content at all is no documents. Each document is read by [`parse`], so the
/// subset and the error text are the same, and a line number in an error is the
/// line of the whole stream.
pub fn parse_all(src: &str) -> Result<Vec<Value>> {
    let src = src.strip_prefix('\u{feff}').unwrap_or(src);
    parse_stream(src).map_err(|e| scrub_secret_error(src, e))
}

fn parse_stream(src: &str) -> Result<Vec<Value>> {
    // The line of a directive (`%YAML 1.2`) still waiting for its `---`, and
    // whether the coming document has had its %YAML directive.
    let mut directive_at: Option<usize> = None;
    let mut yaml_directive = false;
    let mut docs = Vec::new();
    let mut start = 0usize; // line index of the first line of the current document
    let mut body = String::new();
    let mut explicit = false; // the current document began with `---`
    let mut content = false; // the current document has a line that is not a comment
    let mut ended = false; // a `...` ended the previous document; `---` is required next
    let flush = |docs: &mut Vec<Value>,
                 body: &mut String,
                 start: usize,
                 explicit: &mut bool,
                 content: &mut bool|
     -> Result<()> {
        if *explicit || *content {
            if docs.len() >= MAX_DOCUMENTS {
                return Err(crate::safety::budget_exceeded(
                    "from_yaml_all",
                    format!("the stream holds more than {MAX_DOCUMENTS} documents"),
                    "split the stream and read it in parts",
                ));
            }
            // Run against the clock, so a long stream ends at `--timeout`.
            crate::safety::check_deadline_now()?;
            if *content {
                // The document's lines keep the line numbers of the stream: an
                // offset, not padding, which made a long stream quadratic.
                docs.push(parse_at(body, start)?);
            } else {
                docs.push(Value::Null);
            }
        }
        body.clear();
        *explicit = false;
        *content = false;
        Ok(())
    };
    for (i, raw) in src.lines().enumerate() {
        if let Some(rest) = doc_start_rest(raw) {
            flush(&mut docs, &mut body, start, &mut explicit, &mut content)?;
            ended = false;
            explicit = true;
            directive_at = None;
            yaml_directive = false;
            let inline = rest.trim_end_matches([' ', '\t']);
            if inline.is_empty() || inline.starts_with('#') {
                start = i + 1;
            } else {
                // Keep the `--- <inline>` line so `parse_at` validates inline
                // root-node rules and preserves exact stream line numbers.
                content = true;
                start = i;
                body.push_str(raw);
                body.push('\n');
            }
        } else if raw.starts_with('%') && !explicit && !content {
            // A directive before a document's `---`, at the start of the stream
            // or after `...`: it is no document of its own.
            directive(raw, i + 1, &mut yaml_directive)?;
            directive_at = Some(i + 1);
        } else if let Some(rest) = doc_end_rest(raw) {
            let number = i + 1;
            if let Some(at) = directive_at {
                return Err(directive_without_document(at));
            }
            if !rest.is_empty() && !rest.starts_with('#') {
                return Err(anyhow!(
                    "line {number}: unexpected content after document-end marker (`...`)"
                ));
            }
            if !explicit && !content && !ended {
                return Err(anyhow!(
                    "line {number}: unexpected document-end marker (`...`) before any document"
                ));
            }
            flush(&mut docs, &mut body, start, &mut explicit, &mut content)?;
            ended = true;
            start = i + 1;
        } else {
            let t = raw.trim();
            if !t.is_empty() && !t.starts_with('#') {
                if let Some(at) = directive_at {
                    return Err(directive_without_document(at));
                }
                if ended {
                    let number = i + 1;
                    return Err(anyhow!(
                        "line {number}: expected a document-start marker (`---`) after `...` before starting another document"
                    ));
                }
                content = true;
            }
            if !ended {
                body.push_str(raw);
                body.push('\n');
            }
        }
    }
    if let Some(at) = directive_at {
        return Err(directive_without_document(at));
    }
    flush(&mut docs, &mut body, start, &mut explicit, &mut content)?;
    Ok(docs)
}

/// Read a directive line that comes before a document's `---`: `%YAML 1.x`
/// (once per document), `%TAG handle prefix`, or a reserved directive, which
/// YAML says to ignore. A `%YAML` of another major version, or a malformed
/// `%YAML` or `%TAG`, is refused by name. Tags are refused where they are used,
/// so a `%TAG` changes nothing this reader reads.
fn directive(raw: &str, number: usize, seen_yaml: &mut bool) -> Result<()> {
    let line = match raw.find(" #").or_else(|| raw.find("\t#")) {
        Some(i) => &raw[..i],
        None => raw,
    };
    let mut words = line[1..].split_whitespace();
    let name = words.next().unwrap_or("");
    let args: Vec<&str> = words.collect();
    match name {
        "YAML" => {
            if *seen_yaml {
                return Err(anyhow!(
                    "line {number}: a second %YAML directive for the same document"
                ));
            }
            *seen_yaml = true;
            let version = match args.as_slice() {
                [v] => *v,
                _ => {
                    return Err(anyhow!(
                        "line {number}: a %YAML directive takes one version, such as `%YAML 1.2`"
                    ))
                }
            };
            let numeric = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
            match version.split_once('.') {
                Some((major, minor)) if numeric(major) && numeric(minor) => {
                    if major.trim_start_matches('0') != "1" {
                        return Err(anyhow!(
                            "line {number}: `%YAML {version}` is not YAML 1.x, which this reader reads"
                        ));
                    }
                    Ok(())
                }
                _ => Err(anyhow!(
                    "line {number}: `%YAML {version}` is not a YAML version, such as 1.2"
                )),
            }
        }
        "TAG" => {
            let handle_ok = |h: &str| {
                h == "!"
                    || h == "!!"
                    || (h.len() > 2
                        && h.starts_with('!')
                        && h.ends_with('!')
                        && h[1..h.len() - 1]
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-'))
            };
            match args.as_slice() {
                [handle, _prefix] if handle_ok(handle) => Ok(()),
                _ => Err(anyhow!(
                    "line {number}: a %TAG directive takes a handle and a prefix, such as `%TAG ! tag:example.com,2000:`"
                )),
            }
        }
        "" => Err(anyhow!(
            "line {number}: a `%` at the start of a line begins a directive, and this one has no name; quote a value that starts with `%`"
        )),
        _ => Ok(()),
    }
}

/// The refusal for a directive that no `---` follows: YAML puts directives
/// only before the `---` of the document they apply to.
fn directive_without_document(at: usize) -> anyhow::Error {
    anyhow!(
        "line {at}: a directive (`%...`) must be followed by `---` and its document; \
         put `---` after the directives, or quote a value that starts with `%`"
    )
}

/// Parse a YAML document into a [`Value`].
///
/// Returns an error naming the unsupported construct rather than guessing —
/// see the module docs for the supported subset.
pub fn parse(src: &str) -> Result<Value> {
    parse_at(src, 0).map_err(|e| scrub_secret_error(src, e))
}

/// Like [`parse`], but keeps valid plain numeric scalars (`1.10`, `1.0`, `007`)
/// as `Value::Str` holding their exact written text while still validating
/// overflow/non-finite limits and keeping booleans, nulls, sequences, and
/// mappings typed. Used by `project_version()` for `Chart.yaml` so aliases,
/// next-line values, merge keys, and flow-style mappings all preserve version
/// spellings without ad-hoc line scanning.
pub fn parse_preserving_numeric_text(src: &str) -> Result<Value> {
    let prev = PRESERVE_NUMERIC_TEXT.with(|p| p.replace(true));
    let out = parse(src);
    PRESERVE_NUMERIC_TEXT.with(|p| p.set(prev));
    out
}

/// The line number an error message starts with (`line N: ...`), anywhere in
/// the message (a builtin's name may come first).
fn error_line(message: &str) -> Option<usize> {
    let at = message.find("line ")? + 5;
    let digits: String = message[at..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    digits.parse().ok()
}

/// `message` with each double-quoted part (as `{:?}` writes a value) replaced
/// with the redaction marker, and `value` (the text of the line's value) too.
fn scrub_message(message: &str, value: &str) -> String {
    let marker = crate::safety::REDACTION_MARKER;
    let mut out = String::with_capacity(message.len());
    let mut chars = message.chars();
    while let Some(c) = chars.next() {
        if c != '"' {
            out.push(c);
            continue;
        }
        // A quoted part: skip to its closing quote, past escapes.
        let mut escaped = false;
        for d in chars.by_ref() {
            if escaped {
                escaped = false;
            } else if d == '\\' {
                escaped = true;
            } else if d == '"' {
                break;
            }
        }
        out.push('"');
        out.push_str(marker);
        out.push('"');
    }
    let value = value.trim().trim_matches(['"', '\'']);
    if value.len() >= 4 {
        out = out.replace(value, marker);
    }
    out
}

/// In agent mode, an error whose line holds a secret (by the output redaction
/// rule, or under a secret name such as `password:`) does not quote that
/// line's text: each quoted
/// part of the message, and the value, become `[REDACTED]`. A parse error is
/// read by the agent, and the message text alone (`the quoted scalar "abc" is
/// not closed`) carries no secret name for the output filter to go by.
fn scrub_secret_error(src: &str, e: anyhow::Error) -> anyhow::Error {
    if crate::safety::current_mode() != crate::safety::Mode::Agent {
        return e;
    }
    let se = e.downcast_ref::<crate::safety::SafetyError>().cloned();
    let message = se
        .as_ref()
        .map_or_else(|| e.to_string(), |s| s.message.clone());
    let Some(number) = error_line(&message) else {
        return e;
    };
    let Some(line) = src.lines().nth(number.saturating_sub(1)) else {
        return e;
    };
    // A secret by the redaction rule, or a value under a secret name however it
    // is written (`password: "abc" trailing ...` has too short a first part).
    let (key, value) = line.split_once(':').unwrap_or(("", line));
    let key = key
        .trim()
        .trim_start_matches("- ")
        .trim()
        .trim_matches(['"', '\'']);
    if !crate::safety::text_holds_secret(line) && !crate::safety::is_secret_name(key) {
        return e;
    }
    match se {
        Some(mut s) => {
            s.message = scrub_message(&s.message, value);
            s.hint = scrub_message(&s.hint, value);
            anyhow::Error::new(s)
        }
        None => anyhow!("{}", scrub_message(&message, value)),
    }
}

/// [`parse`] for a document that starts `offset` lines into its stream: the line
/// numbers in an error count from there.
fn parse_at(src: &str, offset: usize) -> Result<Value> {
    ANCHORS.with(|a| *a.borrow_mut() = Anchors::default());
    MAY_ANCHOR.with(|m| m.set(src.contains('&')));
    let out = parse_document(src, offset);
    MAY_ANCHOR.with(|m| m.set(true));
    ANCHORS.with(|a| *a.borrow_mut() = Anchors::default());
    out
}

/// Pre-processed lines of a single YAML document.
enum DocLines {
    Empty,
    /// A root value written inline on the `---` line (flow collection, quoted
    /// scalar, plain scalar, or block scalar converted to a double-quoted
    /// scalar), optionally preceded by an `&anchor`.
    Inline {
        content: String,
        number: usize,
    },
    /// A block document (or standalone scalar/flow without inline `---`).
    Block {
        anchor: Option<String>,
        lines: Vec<Line>,
    },
}

fn parse_document(src: &str, offset: usize) -> Result<Value> {
    match significant_lines(src, offset)? {
        DocLines::Empty => Ok(Value::Null),
        DocLines::Inline { content, number } => parse_inline_root(&content, number),
        DocLines::Block { anchor, lines } => {
            if lines.is_empty() {
                if let Some(a) = &anchor {
                    define_anchor(a, &Value::Null);
                }
                return Ok(Value::Null);
            }
            let mut pos = 0usize;
            let base = lines[0].indent;
            let value = parse_block(&lines, &mut pos, base)?;
            if pos < lines.len() {
                return Err(anyhow!(
                    "line {}: unexpected content at indentation {} (expected {})",
                    lines[pos].number,
                    lines[pos].indent,
                    base
                ));
            }
            if let Some(a) = &anchor {
                define_anchor(a, &value);
            }
            Ok(value)
        }
    }
}

/// Parse a root value written inline on a `---` document-start line.
fn parse_inline_root(content: &str, number: usize) -> Result<Value> {
    let (anchor, body) = split_anchor(content, number)?;
    let value = if body.is_empty() || body.starts_with('#') {
        Value::Null
    } else if let Some(name) = alias_name(body) {
        resolve_alias(name, number)?
    } else {
        parse_scalar(body, number)?
    };
    if let Some(a) = &anchor {
        define_anchor(a, &value);
    }
    Ok(value)
}

/// Strip blanks, comments and document markers; reject unsupported constructs.
fn significant_lines(src: &str, offset: usize) -> Result<DocLines> {
    let mut out = Vec::new();
    let mut inline_root: Option<(String, usize)> = None;
    let mut root_anchor: Option<String> = None;
    let mut seen_doc_start = false;
    let mut seen_doc_end = false;
    // The line of a directive still waiting for its `---`.
    let mut directive_at: Option<usize> = None;
    let mut yaml_directive = false;
    // A leading byte order mark is not part of the first key.
    let src = src.strip_prefix('\u{feff}').unwrap_or(src);

    let mut rows = src.lines().enumerate();
    while let Some((i, raw)) = rows.next() {
        let number = i + 1 + offset;
        if i % 4096 == 4095 {
            crate::safety::check_deadline_now()?;
        }
        let indent = raw.len() - raw.trim_start().len();
        let trimmed = raw.trim();

        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if raw.starts_with('%') && !seen_doc_start && out.is_empty() && inline_root.is_none() {
            if seen_doc_end {
                return Err(anyhow!(
                    "line {number}: multiple YAML documents are not supported here; \
                     read them with from_yaml_all(text), or open(path) for a file"
                ));
            }
            directive(raw, number, &mut yaml_directive)?;
            directive_at = Some(number);
            continue;
        }
        if let Some(at) = directive_at {
            if doc_start_rest(raw).is_none() {
                return Err(directive_without_document(at));
            }
            directive_at = None;
        }
        if let Some(rest) = doc_start_rest(raw) {
            if seen_doc_start || !out.is_empty() || inline_root.is_some() || seen_doc_end {
                return Err(anyhow!(
                    "line {number}: multiple YAML documents are not supported here; \
                     read them with from_yaml_all(text), or open(path) for a file"
                ));
            }
            seen_doc_start = true;
            let inline = rest.trim_end_matches([' ', '\t']);
            if inline.is_empty() || inline.starts_with('#') {
                continue;
            }
            let (anchor, after_anchor) = split_anchor(inline, number)?;
            if after_anchor.is_empty() || after_anchor.starts_with('#') {
                root_anchor = anchor;
                continue;
            }
            if let Some(header) = block_header(inline, number)? {
                let text = read_block_scalar(&header, -1, &mut rows);
                let al = anchor_len(inline);
                let content = format!("{}\"{}\"", &inline[..al], escape_double(&text));
                inline_root = Some((content, number));
                continue;
            }
            if after_anchor == "-"
                || after_anchor.starts_with("- ")
                || after_anchor.starts_with("-\t")
            {
                return Err(anyhow!(
                    "line {number}: a block sequence cannot start on the same line as `---`; \
                     put `-` on the next line"
                ));
            }
            if after_anchor == "?"
                || after_anchor.starts_with("? ")
                || after_anchor.starts_with("?\t")
            {
                return Err(anyhow!(
                    "line {number}: a block mapping key (`?`) cannot start on the same line as `---`; \
                     put it on the next line"
                ));
            }
            if after_anchor == ":"
                || after_anchor.starts_with(": ")
                || after_anchor.starts_with(":\t")
            {
                return Err(anyhow!(
                    "line {number}: a mapping value (`:`) cannot start on the same line as `---`"
                ));
            }
            let content = if after_anchor.starts_with(['{', '[']) {
                join_flow_lines(inline, &mut rows, number)?
            } else if after_anchor.starts_with(['"', '\'']) && quote_end(after_anchor).is_none() {
                let al = anchor_len(inline);
                join_quoted_lines(rest, al, &mut rows, number)?
            } else if let Some(joined) =
                // A plain scalar on the `---` line goes on over the lines
                // below it, at any indentation (`--- x` then `y` is "x y").
                join_plain_lines(inline, 0, None, true, &mut rows, number)?
            {
                joined
            } else {
                inline.to_string()
            };
            inline_root = Some((content, number));
            continue;
        }
        if let Some(rest) = doc_end_rest(raw) {
            if !rest.is_empty() && !rest.starts_with('#') {
                return Err(anyhow!(
                    "line {number}: unexpected content after document-end marker (`...`)"
                ));
            }
            if !seen_doc_start && out.is_empty() && inline_root.is_none() && !seen_doc_end {
                return Err(anyhow!(
                    "line {number}: unexpected document-end marker (`...`) before any document"
                ));
            }
            seen_doc_end = true;
            continue;
        }
        if seen_doc_end {
            return Err(anyhow!(
                "line {number}: unexpected content after document-end marker (`...`); \
                 start another document with `---` and read multi-document YAML with from_yaml_all(text)"
            ));
        }
        if inline_root.is_some() {
            return Err(anyhow!(
                "line {number}: unexpected content after document value on `---` line"
            ));
        }
        if raw[..indent].contains('\t') {
            return Err(anyhow!(
                "line {number}: a tab cannot indent YAML (the specification forbids it); \
                 indent with spaces instead"
            ));
        }

        reject_unsupported(trimmed, number)?;

        // `- - 1` is a sequence whose first item is a sequence that starts on
        // the dash line: read it as `-` with the inner sequence beneath it.
        let mut indent = indent;
        let mut content = trimmed;
        loop {
            let rest = content.strip_prefix('-').map(str::trim_start);
            match rest {
                Some(rest)
                    if content.starts_with("- ") && (rest.starts_with("- ") || rest == "-") =>
                {
                    out.push(Line {
                        indent,
                        content: "-".to_string(),
                        number,
                    });
                    indent += content.len() - rest.len();
                    content = rest;
                }
                _ => break,
            }
        }
        if let Some(line) = block_scalar_line(content, indent, number, &mut rows)? {
            out.push(Line {
                indent,
                content: line,
                number,
            });
            continue;
        }
        let content = if flow_starts(content) {
            join_flow_lines(content, &mut rows, number)?
        } else if let Some(at) = open_quote_offset(content) {
            // The white space at the end of the line is the scalar's to fold,
            // and `\ ` before it is an escaped space, not a line break.
            let trailing = &raw.trim_start()[trimmed.len()..];
            join_quoted_lines(&format!("{content}{trailing}"), at, &mut rows, number)?
        } else if let Some(joined) = join_plain_lines(
            content,
            indent,
            out.last(),
            out.is_empty(),
            &mut rows,
            number,
        )? {
            joined
        } else {
            content.to_string()
        };
        out.push(Line {
            indent,
            content,
            number,
        });
    }
    if let Some(at) = directive_at {
        return Err(directive_without_document(at));
    }
    if let Some((content, number)) = inline_root {
        Ok(DocLines::Inline { content, number })
    } else if out.is_empty() && root_anchor.is_none() {
        Ok(DocLines::Empty)
    } else {
        Ok(DocLines::Block {
            anchor: root_anchor,
            lines: out,
        })
    }
}

/// A line whose value is a block scalar header (`key: |`, `- >-`, `k: &a |`),
/// read with the lines under it: the same line with the value as a double-quoted
/// scalar. `None` when the line holds no block scalar.
fn block_scalar_line(
    content: &str,
    indent: usize,
    number: usize,
    rows: &mut std::iter::Enumerate<std::str::Lines<'_>>,
) -> Result<Option<String>> {
    // A leading `- ` belongs to the line; what follows is the entry.
    let dash = if content.starts_with("- ") {
        content.len() - content[1..].trim_start().len()
    } else {
        0
    };
    let inner = &content[dash..];
    let (value, parent) = match split_key(inner) {
        Some((_, v)) => (v, (indent + dash) as i64),
        None => (inner.to_string(), if dash > 0 { indent as i64 } else { -1 }),
    };
    let Some(header) = block_header(&value, number)? else {
        return Ok(None);
    };
    let text = read_block_scalar(&header, parent, rows);
    let al = anchor_len(&value);
    let head = &content[..content.len() - value.len()];
    Ok(Some(format!(
        "{head}{}\"{}\"",
        &value[..al],
        escape_double(&text)
    )))
}

/// A plain scalar that goes on over more-indented lines, folded as YAML 1.2
/// and PyYAML fold it: the line breaks between its lines become one space each,
/// an empty line between two of them becomes a line break, and white space
/// around a break goes. The same line comes back with the scalar written as one
/// double-quoted scalar (a scalar over several lines is always a String).
///
/// A line goes on the scalar when it is indented more than the collection the
/// scalar is a value of: the mapping of `key: text`, the sequence of `- text`,
/// or, for a scalar alone on its line (`key:` then the text on the next line),
/// the collection of the line before it. A comment line ends the scalar, and a
/// line that holds `: ` (a mapping entry) is refused, as YAML refuses it.
/// `None` when the value on this line is not a plain scalar that goes on.
fn join_plain_lines(
    content: &str,
    indent: usize,
    prev: Option<&Line>,
    first: bool,
    rows: &mut std::iter::Enumerate<std::str::Lines<'_>>,
    number: usize,
) -> Result<Option<String>> {
    // The value on this line, and the indentation a continuation must pass
    // (`None` for a document of one scalar, where any indentation goes on).
    let after_dash = |c: &str| c.len() - c[1..].trim_start().len();
    let (value, limit): (&str, Option<usize>) = if content.starts_with("- ") {
        let item = &content[after_dash(content)..];
        match split_key(item) {
            Some((_, v)) => (
                &content[content.len() - v.len()..],
                Some(indent + after_dash(content)),
            ),
            None => (item, Some(indent)),
        }
    } else if content.starts_with(": ") {
        // The value of an explicit key (`? a` then `: x`), which goes on over
        // the lines indented past its `:`.
        (content[1..].trim_start(), Some(indent))
    } else if content == "-" || content.starts_with(['?', ':']) {
        return Ok(None);
    } else if let Some((_, v)) = split_key(content) {
        (&content[content.len() - v.len()..], Some(indent))
    } else {
        // A scalar alone on its line: the value of the `key:` or `-` above.
        let limit = match prev {
            None if first => None,
            None => return Ok(None),
            Some(p) => {
                let pc = p.content.as_str();
                if pc == "-" {
                    Some(p.indent)
                } else {
                    let (dash, inner) = if pc.starts_with("- ") {
                        (after_dash(pc), &pc[after_dash(pc)..])
                    } else {
                        (0, pc)
                    };
                    match split_key(inner) {
                        Some((_, v)) if v.is_empty() || v.starts_with('#') => Some(p.indent + dash),
                        _ => return Ok(None),
                    }
                }
            }
        };
        (content, limit)
    };
    let anchor = anchor_len(value);
    let text = &value[anchor..];
    if text.is_empty()
        || text.starts_with(['#', '"', '\'', '[', '{', '|', '>', '*', '!', '&'])
        || text.contains(" #")
        || text.contains("\t#")
        || split_key(text).is_some()
        || !content.ends_with(value)
    {
        return Ok(None);
    }
    let goes_on = |raw: &str| -> bool {
        let lead = raw.len() - raw.trim_start_matches(' ').len();
        let t = raw.trim();
        !t.is_empty()
            && !t.starts_with('#')
            && !raw[lead..].starts_with('\t')
            && limit.is_none_or(|l| lead > l)
            && doc_start_rest(raw).is_none()
            && doc_end_rest(raw).is_none()
    };
    let mut folded = text.to_string();
    let mut used = 0usize;
    let mut look = rows.clone();
    let mut breaks = 0usize;
    let mut taken = 0usize;
    for (_, raw) in look.by_ref() {
        taken += 1;
        if raw.trim().is_empty() {
            breaks += 1;
            continue;
        }
        if !goes_on(raw) {
            break;
        }
        let line = raw.trim();
        let (line, comment) = match line.find(" #").or_else(|| line.find("\t#")) {
            Some(c) => (line[..c].trim_end(), true),
            None => (line, false),
        };
        if split_key(line).is_some() {
            return Err(anyhow!(
                "line {}: a mapping entry is not allowed inside the plain scalar that starts on line {number} \
                 (a scalar over several lines cannot hold `: `); quote the value, or indent the entry under a key of its own",
                number + taken
            ));
        }
        if breaks == 0 {
            folded.push(' ');
        } else {
            folded.push_str(&"\n".repeat(breaks));
        }
        folded.push_str(line);
        breaks = 0;
        used = taken;
        if comment {
            break;
        }
    }
    if used == 0 {
        return Ok(None);
    }
    for _ in 0..used {
        rows.next();
    }
    let head = &content[..content.len() - value.len()];
    Ok(Some(format!(
        "{head}{}\"{}\"",
        &value[..anchor],
        escape_double(&folded)
    )))
}

/// Whether the value on this line (the whole line, or what follows `key:`)
/// opens a flow collection.
fn flow_starts(content: &str) -> bool {
    flow_offset(content).is_some()
}

/// Where the flow collection of this line begins: after any `- ` markers and
/// `key: `, so `- k: [1,` gives the index of the `[`.
fn flow_offset(content: &str) -> Option<usize> {
    let mut start = 0usize;
    while content[start..].starts_with("- ") {
        start += 1;
        start += content[start..].len() - content[start..].trim_start().len();
    }
    let rest = &content[start..];
    let skip = anchor_len(rest);
    if rest[skip..].starts_with(['{', '[']) {
        return Some(start + skip);
    }
    let (_, value) = split_key(rest)?;
    let skip = anchor_len(&value);
    value[skip..]
        .starts_with(['{', '['])
        .then(|| content.len() - value.len() + skip)
}

/// Where the value of this line opens a quoted scalar that the line does not
/// close (`k: "a`, `- 'a`, `- k: &x "a`): the index of the quote. `None` when
/// the value is not quoted, or its quote closes on this line.
fn open_quote_offset(content: &str) -> Option<usize> {
    let mut start = 0usize;
    while content[start..].starts_with("- ") {
        start += 1;
        start += content[start..].len() - content[start..].trim_start().len();
    }
    let rest = &content[start..];
    // `k: "a` (and `"k": "a`): the value after the key. A line that opens a
    // quote it never closes has no `: ` outside quotes, so it is the value.
    let value_at = match split_key(rest) {
        Some((_, value)) => content.len() - value.len(),
        None => start,
    };
    let value = &content[value_at..];
    let at = value_at + anchor_len(value);
    let quoted = &content[at..];
    (quoted.starts_with(['"', '\'']) && quote_end(quoted).is_none()).then_some(at)
}

/// A quoted scalar that runs over several lines, joined into one line: the
/// same line with the scalar written as one double-quoted scalar, then
/// whatever followed its closing quote (a comment). The lines are folded as
/// YAML 1.2 and PyYAML fold a flow scalar: white space at the end of a line
/// and at the start of the next goes, one line break becomes a space, and each
/// empty line between two lines becomes a line break. In double quotes a `\`
/// at the end of a line joins the lines with nothing between them, and the
/// escapes are read as they are on one line. A scalar that never closes is
/// an error naming its key, not quoting its text.
fn join_quoted_lines(
    first: &str,
    at: usize,
    rows: &mut std::iter::Enumerate<std::str::Lines<'_>>,
    number: usize,
) -> Result<String> {
    let quote = if first[at..].starts_with('"') {
        '"'
    } else {
        '\''
    };
    let double = quote == '"';
    let whose = match split_key(first[..at].trim_start_matches("- ").trim_start()) {
        Some((key, _)) if !key.is_empty() => format!("of `{}`", key.trim()),
        _ => "that starts here".to_string(),
    };
    let unclosed = || {
        anyhow!(
            "line {number}: the {} scalar {whose} is not closed before the end of the document",
            if double {
                "double-quoted"
            } else {
                "single-quoted"
            }
        )
    };
    // The scalar's text with escapes still written (double quotes) or already
    // read (single quotes); the folds are put in as the characters they make.
    let mut raw = String::new();
    let mut line: &str = &first[at + 1..];
    let mut continuation = false;
    loop {
        let chars: Vec<char> = line.chars().collect();
        let mut i = 0usize;
        if continuation {
            while i < chars.len() && matches!(chars[i], ' ' | '\t') {
                i += 1;
            }
        }
        let mut ended_escaped = false;
        while i < chars.len() {
            let c = chars[i];
            if double && c == '\\' {
                match chars.get(i + 1) {
                    Some(n) => {
                        raw.push(c);
                        raw.push(*n);
                        i += 2;
                    }
                    None => {
                        ended_escaped = true;
                        i += 1;
                    }
                }
                continue;
            }
            if c == quote {
                if !double && chars.get(i + 1) == Some(&quote) {
                    raw.push(quote);
                    i += 2;
                    continue;
                }
                let text = if double {
                    unescape_double(&raw, number)?
                } else {
                    raw
                };
                let after: String = chars[i + 1..].iter().collect();
                // An implicit key is one line long in YAML, so `"a\n b": 1` is
                // an error (PyYAML's too), not the key "a b".
                if continuation && after.trim_start().starts_with(':') {
                    return Err(anyhow!(
                        "line {number}: a quoted mapping key cannot run over several lines"
                    ));
                }
                return Ok(format!(
                    "{}\"{}\"{}",
                    &first[..at],
                    escape_double(&text),
                    after
                ));
            }
            if matches!(c, ' ' | '\t') {
                let run_end = (i..chars.len())
                    .find(|&k| !matches!(chars[k], ' ' | '\t'))
                    .unwrap_or(chars.len());
                if run_end < chars.len() {
                    raw.extend(&chars[i..run_end]);
                }
                i = run_end;
                continue;
            }
            raw.push(c);
            i += 1;
        }
        // The line break after this line was escaped (`\` at its end).
        let escaped_break = ended_escaped;
        // The next line that holds text; each empty line on the way is a break.
        let mut breaks = 0usize;
        let next = loop {
            let Some((_, next)) = rows.next() else {
                return Err(unclosed());
            };
            // A document marker at column 0 ends the document, inside a
            // quoted scalar too, as PyYAML reads it.
            if doc_start_rest(next).is_some() || doc_end_rest(next).is_some() {
                return Err(unclosed());
            }
            if next.trim_matches([' ', '\t']).is_empty() {
                breaks += 1;
                continue;
            }
            break next;
        };
        if breaks > 0 {
            raw.extend(std::iter::repeat_n('\n', breaks));
        } else if !escaped_break {
            raw.push(' ');
        }
        line = next;
        continuation = true;
    }
}

/// Bracket and quote state while reading a flow collection, which may run over
/// several lines.
#[derive(Default)]
struct FlowScan {
    depth: i64,
    quote: Option<char>,
}

impl FlowScan {
    /// Read one line: update the state and return the line without its
    /// ` # comment`.
    fn line(&mut self, text: &str) -> String {
        let chars: Vec<char> = text.chars().collect();
        let mut out = String::new();
        let mut i = 0usize;
        // The last significant character outside a quote: a quote opens a
        // scalar only after `[`, `{`, `,` or `:`, so `don't` is plain text.
        let mut prev: Option<char> = Some('[');
        while i < chars.len() {
            let c = chars[i];
            match self.quote {
                Some(q) => {
                    out.push(c);
                    if q == '"' && c == '\\' {
                        i += 1;
                        if let Some(n) = chars.get(i) {
                            out.push(*n);
                        }
                    } else if c == q {
                        if q == '\'' && chars.get(i + 1) == Some(&'\'') {
                            i += 1;
                            out.push('\'');
                        } else {
                            self.quote = None;
                            prev = Some(c);
                        }
                    }
                }
                None => {
                    if c == '#' && (i == 0 || chars[i - 1].is_whitespace()) {
                        break;
                    }
                    if (c == '"' || c == '\'') && matches!(prev, Some('[' | '{' | ',' | ':')) {
                        self.quote = Some(c);
                    } else if c == '[' || c == '{' {
                        self.depth += 1;
                    } else if c == ']' || c == '}' {
                        self.depth -= 1;
                    }
                    if !c.is_whitespace() {
                        prev = Some(c);
                    }
                    out.push(c);
                }
            }
            i += 1;
        }
        out
    }
}

/// A flow collection that continues on later lines is joined into one line
/// (a comment inside it is dropped); one that never closes is an error.
fn join_flow_lines(
    first: &str,
    rows: &mut std::iter::Enumerate<std::str::Lines<'_>>,
    number: usize,
) -> Result<String> {
    let mut scan = FlowScan::default();
    // Only the flow part of the line is scanned; `key: ` before it is not.
    let start = flow_offset(first).unwrap_or(0);
    let mut joined = format!("{}{}", &first[..start], scan.line(&first[start..]));
    // Empty lines met while a quoted scalar is open: each is a line break of
    // the scalar, folded as in block context (see `join_quoted_lines`).
    let mut breaks = 0usize;
    while scan.depth > 0 || scan.quote.is_some() {
        let Some((_, next)) = rows.next() else {
            return Err(anyhow!(
                "line {number}: the flow collection is not closed before the end of the text"
            ));
        };
        if doc_start_rest(next).is_some() || doc_end_rest(next).is_some() {
            return Err(anyhow!(
                "line {number}: the flow collection is not closed before the end of the text"
            ));
        }
        let t = next.trim();
        if t.is_empty() {
            if scan.quote.is_some() {
                breaks += 1;
            }
            continue;
        }
        if scan.quote.is_none() && t.starts_with('#') {
            continue;
        }
        match scan.quote {
            // A line break inside a quoted scalar folds as YAML folds a flow
            // scalar: one break is a space, each empty line a line break, and
            // in double quotes a `\` at the end of a line joins the lines with
            // nothing between them.
            Some(q) => {
                let trailing = joined.len() - joined.trim_end_matches('\\').len();
                if q == '"' && trailing % 2 == 1 {
                    joined.pop();
                } else if breaks > 0 {
                    let brk = if q == '"' { "\\n" } else { "\n" };
                    joined.push_str(&brk.repeat(breaks));
                } else {
                    joined.push(' ');
                }
            }
            None => joined.push(' '),
        }
        breaks = 0;
        joined.push_str(scan.line(t).trim_end());
    }
    Ok(joined.trim_end().to_string())
}

/// Reject YAML features this parser does not implement, by name: explicit tags.
fn reject_unsupported(line: &str, number: usize) -> Result<()> {
    // Look at the value side of `key:` when there is one, else the whole line.
    let value_part: String = match split_key(line) {
        Some((_, rest)) => rest.trim().to_string(),
        None => line.trim_start_matches("- ").trim().to_string(),
    };
    let value_part = value_part.as_str();
    let after_anchor = &value_part[anchor_len(value_part)..];
    if value_part.starts_with('!') || after_anchor.starts_with('!') {
        return Err(tag_error(number));
    }
    Ok(())
}

/// Parse a block (mapping or sequence) at the given indentation.
fn parse_block(lines: &[Line], pos: &mut usize, indent: usize) -> Result<Value> {
    if *pos >= lines.len() {
        return Ok(Value::Null);
    }
    let content = lines[*pos].content.as_str();
    if content.starts_with("- ") || content == "-" {
        parse_sequence(lines, pos, indent)
    } else if split_key(content).is_none()
        && !content.starts_with('?')
        && lines.get(*pos + 1).is_none_or(|next| next.indent != indent)
    {
        // A scalar alone at its indentation: a document of one scalar, as
        // `to_yaml(5)` writes it, or the value of a `key:` (or `-`) written on
        // the line below it.
        let number = lines[*pos].number;
        *pos += 1;
        parse_scalar(content, number)
    } else if content.starts_with(['{', '['])
        && ((!preserve_numeric_text()
            && serde_json::from_str::<serde_json::Value>(content).is_ok())
            || match parse_flow(content, lines[*pos].number) {
                Ok(_) => true,
                // A well-formed collection whose scalar is refused (`{@x: 1}`)
                // is that refusal, not a mapping key that starts with `{`.
                Err(e) if e.downcast_ref::<FlowSyntax>().is_none() => return Err(e),
                // A line that opens a flow collection is that collection: a
                // malformed one is refused (`[: x]`, `[&a k: v]`), never read
                // as a mapping whose key starts with `[` or `{`.
                Err(_) => {
                    if split_key(content).is_some_and(|(k, _)| {
                        let k = k.trim_end();
                        (k.starts_with('[') && k.ends_with(']'))
                            || (k.starts_with('{') && k.ends_with('}'))
                    }) {
                        return Err(anyhow!(
                            "line {}: a complex mapping key (a flow collection used as a key) \
                             is not supported by IronShell's YAML subset; write the key as a scalar",
                            lines[*pos].number
                        ));
                    }
                    true
                }
            })
    {
        // A whole JSON-style flow collection on its own line: the `{}` or `[]`
        // that `to-yaml` writes for an empty top-level value.
        let number = lines[*pos].number;
        *pos += 1;
        parse_scalar(content, number)
    } else {
        parse_mapping(lines, pos, indent)
    }
}

fn parse_sequence(lines: &[Line], pos: &mut usize, indent: usize) -> Result<Value> {
    let mut items = Vec::new();
    while *pos < lines.len() && lines[*pos].indent == indent {
        let line = &lines[*pos];
        if !(line.content.starts_with("- ") || line.content == "-") {
            break;
        }
        let after_dash = line.content[1..].trim().to_string();
        *pos += 1;
        let (anchor, rest_value) = split_anchor(&after_dash, line.number)?;
        let rest = rest_value.to_string();

        if rest.is_empty() || rest.starts_with('#') {
            // `-` alone: the item is the nested block beneath it.
            let item = parse_nested(lines, pos, indent)?;
            if let Some(a) = &anchor {
                define_anchor(a, &item);
            }
            items.push(item);
        } else if let Some(name) = alias_name(&rest) {
            items.push(resolve_alias(name, line.number)?);
        } else if let Some((key, value)) =
            split_key(&rest).filter(|_| !rest.starts_with(['{', '[']))
        {
            if anchor.is_some() {
                return Err(anyhow!(
                    "line {}: an anchor on a mapping key (`- &a key: value`) is not supported; put the anchor on its own line after the dash",
                    line.number
                ));
            }
            // `- key: value` — a mapping that starts on the dash line. Its
            // logical indent is where the key text begins.
            let inner_indent = indent + (line.content.len() - rest.len());
            let mut map = BTreeMap::new();
            insert_entry(&mut map, key, value, lines, pos, inner_indent, line.number)?;
            while *pos < lines.len() && lines[*pos].indent == inner_indent {
                if explicit_entry(&mut map, lines, pos, inner_indent)? {
                    continue;
                }
                let l = &lines[*pos];
                let Some((k, v)) = split_key(&l.content) else {
                    break;
                };
                let n = l.number;
                *pos += 1;
                insert_entry(&mut map, k, v, lines, pos, inner_indent, n)?;
            }
            apply_merges(&mut map);
            items.push(Value::Record(map));
        } else {
            let item = parse_scalar(&rest, line.number)?;
            if let Some(a) = &anchor {
                define_anchor(a, &item);
            }
            items.push(item);
        }
    }
    Ok(Value::Array(items))
}

fn parse_mapping(lines: &[Line], pos: &mut usize, indent: usize) -> Result<Value> {
    let mut map = BTreeMap::new();
    while *pos < lines.len() && lines[*pos].indent == indent {
        if explicit_entry(&mut map, lines, pos, indent)? {
            continue;
        }
        let line = lines[*pos].clone();
        let Some((key, value)) = split_key(&line.content) else {
            return Err(anyhow!(
                "line {}: expected `key: value`, found {:?}",
                line.number,
                line.content
            ));
        };
        *pos += 1;
        insert_entry(&mut map, key, value, lines, pos, indent, line.number)?;
    }
    apply_merges(&mut map);
    Ok(Value::Record(map))
}

/// An explicit mapping entry at `lines[*pos]`: `? key` on one line, then
/// `: value` (or `:` and a nested block) on the next line at the same indent,
/// as YAML writes a key with the `?` indicator. Without the `:` line the value
/// is null. Only a scalar key on the `?` line is read; a collection or a key
/// over several lines is refused by name. `Ok(false)` when the line is not one.
fn explicit_entry(
    map: &mut BTreeMap<String, Value>,
    lines: &[Line],
    pos: &mut usize,
    indent: usize,
) -> Result<bool> {
    let line = &lines[*pos];
    let c = line.content.as_str();
    if !(c == "?" || c.starts_with("? ") || c.starts_with("?\t")) {
        return Ok(false);
    }
    let number = line.number;
    let key = c[1..].trim();
    let key = match key.find(" #") {
        Some(i) if !key.starts_with(['"', '\'']) => key[..i].trim(),
        _ => key,
    };
    if key.is_empty() || key.starts_with(['[', '{', '-', '|', '>']) {
        return Err(anyhow!(
            "line {number}: a complex mapping key (`?` with a collection or a key over several lines) \
             is not supported by IronShell's YAML subset; write the key as a scalar on the `?` line"
        ));
    }
    *pos += 1;
    let value_line = lines.get(*pos).filter(|l| {
        l.indent == indent
            && (l.content == ":" || l.content.starts_with(": ") || l.content.starts_with(":\t"))
    });
    match value_line {
        Some(l) => {
            let value = l.content[1..].trim().to_string();
            let n = l.number;
            *pos += 1;
            insert_entry(map, key.to_string(), value, lines, pos, indent, n)?;
        }
        None => {
            let name = key_name(key, number)?;
            if map.insert(name.clone(), Value::Null).is_some() {
                return Err(anyhow!("line {number}: duplicate key {name:?}"));
            }
        }
    }
    Ok(true)
}

/// Insert one `key: value` entry, descending into a nested block when the
/// value is empty.
fn insert_entry(
    map: &mut BTreeMap<String, Value>,
    key: String,
    value: String,
    lines: &[Line],
    pos: &mut usize,
    indent: usize,
    number: usize,
) -> Result<()> {
    let is_merge = key.trim() == "<<";
    let key = key_name(&key, number)?;
    let _scope = SecretScope::enter(&key);
    let (anchor, value) = split_anchor(&value, number)?;
    let value = value.to_string();
    let parsed = if value.trim().is_empty() || value.trim().starts_with('#') {
        // A block sequence may sit at the key's own indentation (`a:\n- 1`),
        // as PyYAML writes it.
        if *pos < lines.len()
            && lines[*pos].indent == indent
            && (lines[*pos].content.starts_with("- ") || lines[*pos].content == "-")
        {
            parse_sequence(lines, pos, indent)?
        } else {
            parse_nested(lines, pos, indent)?
        }
    } else if let Some(name) = alias_name(value.trim()) {
        resolve_alias(name, number)?
    } else {
        parse_scalar(value.trim(), number)?
    };
    if let Some(a) = &anchor {
        define_anchor(a, &parsed);
    }
    if is_merge {
        return queue_merge(map, parsed, number);
    }
    if map.insert(key.clone(), parsed).is_some() {
        // Duplicate keys are a YAML error, and silently keeping the last one
        // is precisely the sort of quiet data loss this module exists to stop.
        return Err(anyhow!("line {number}: duplicate key {key:?}"));
    }
    Ok(())
}

/// Parse the block nested beneath the current line, if any.
fn parse_nested(lines: &[Line], pos: &mut usize, indent: usize) -> Result<Value> {
    if *pos < lines.len() && lines[*pos].indent > indent {
        let deeper = lines[*pos].indent;
        parse_block(lines, pos, deeper)
    } else {
        // `key:` with nothing under it is an explicit null, as in YAML.
        Ok(Value::Null)
    }
}

/// Split `key: value`, respecting quotes so `"a: b": 1` works.
///
/// Returns `None` when the line has no top-level `:` separator.
fn split_key(line: &str) -> Option<(String, String)> {
    let bytes: Vec<char> = line.chars().collect();
    let mut quote: Option<char> = None;
    // What decides whether a quote opens a scalar, of the text before `i`,
    // kept as the scan goes (round 100a S-H3: it was rebuilt from the whole
    // prefix at each quote, quadratic on a long line of quoted words).
    let mut prefix = QuotePrefix::default();
    let mut i = 0usize;
    while i < bytes.len() {
        let c = bytes[i];
        match quote {
            Some(q) => {
                if c == '\\' {
                    prefix.push(c);
                    if let Some(&n) = bytes.get(i + 1) {
                        prefix.push(n);
                    }
                    i += 2;
                    continue;
                } else if c == q {
                    quote = None;
                }
            }
            None => {
                if (c == '"' || c == '\'') && prefix.opens_quote() {
                    quote = Some(c);
                } else if c == ':' {
                    // A `:` only separates when followed by space or EOL —
                    // otherwise it is part of a scalar such as `12:30` or a URL.
                    let next = bytes.get(i + 1);
                    if next.is_none() || next == Some(&' ') || next == Some(&'\t') {
                        let key = line[..byte_index(line, i)].trim();
                        let value = line[byte_index(line, i + 1)..].trim();
                        return Some((key.to_string(), value.to_string()));
                    }
                }
            }
        }
        prefix.push(c);
        i += 1;
    }
    None
}

/// The text before a position of a line, kept one character at a time: its
/// last character that is not white space, and whether every word of it starts
/// with `!` or `&`. A quote opens a quoted scalar only at the start of the key,
/// after a flow indicator (`[`, `{`, `,`), or after the key's properties (a
/// tag `!!str` or an anchor `&a`). Inside a plain scalar a quote is an ordinary
/// character, so `it's: x` and `O'Reilly: y` are keys, as YAML (and PyYAML)
/// read them.
#[derive(Default)]
struct QuotePrefix {
    last: Option<char>,
    other_word: bool,
    in_word: bool,
}

impl QuotePrefix {
    fn push(&mut self, c: char) {
        if c.is_whitespace() {
            self.in_word = false;
            return;
        }
        if !self.in_word && c != '!' && c != '&' {
            self.other_word = true;
        }
        self.in_word = true;
        self.last = Some(c);
    }

    /// Whether a quote after the text pushed so far opens a quoted scalar.
    fn opens_quote(&self) -> bool {
        self.last.is_none() || matches!(self.last, Some('[' | '{' | ',')) || !self.other_word
    }
}

/// Byte offset of the `n`th character.
fn byte_index(s: &str, n: usize) -> usize {
    s.char_indices().nth(n).map(|(b, _)| b).unwrap_or(s.len())
}

/// The name of a mapping key: quotes are stripped, and a double-quoted key
/// decodes its escapes the same way a double-quoted value does.
fn key_name(raw: &str, number: usize) -> Result<String> {
    let mut t = raw.trim();
    // A tag on a key (`!!str d: x`): every key here is a string, so the tag is
    // dropped and the key is the text after it, as YAML reads `!!str d` as `d`.
    if t.starts_with('!') {
        match t.find([' ', '\t']) {
            Some(i) => t = t[i..].trim_start(),
            None => return Err(tag_error(number)),
        }
    }
    if t.starts_with(['&', '*']) {
        return Err(anyhow!(
            "line {number}: an anchor or alias on a mapping key ({t:?}) is not supported by IronShell's YAML subset; use it on the value"
        ));
    }
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        unescape_double(&t[1..t.len() - 1], number)
    } else if t.len() >= 2 && t.starts_with('\'') && t.ends_with('\'') {
        Ok(t[1..t.len() - 1].replace("''", "'"))
    } else {
        if let Some(e) = reserved_start(t, "key", number) {
            return Err(e);
        }
        Ok(t.to_string())
    }
}

/// The refusal for a plain scalar (a value, a key or a flow item: `what`) that
/// starts with a character YAML reserves: `@` and the backtick are reserved,
/// `%` begins a directive, and `,`, `]` and `}` belong to flow collections.
/// PyYAML refuses each, so the text is not read as a String.
fn reserved_start(s: &str, what: &str, number: usize) -> Option<anyhow::Error> {
    let c = s
        .chars()
        .next()
        .filter(|c| matches!(c, '@' | '`' | '%' | ',' | ']' | '}'))?;
    Some(anyhow!(
        "line {number}: a plain scalar cannot start with `{c}` (YAML reserves it as an indicator, and PyYAML refuses it); \
         quote the {what}, such as \"{}\"",
        s.replace('\\', "\\\\").replace('"', "\\\"")
    ))
}

/// Parse a scalar: quoted string, JSON flow collection, or plain scalar.
/// The quoted scalar at the start of `s` when only a ` #` comment follows it:
/// `"x" # note` gives `"x"`. `None` when `s` is not quoted or something other
/// than a comment follows the closing quote.
fn quoted_before_comment(s: &str) -> Option<&str> {
    let quote = s.chars().next().filter(|c| *c == '"' || *c == '\'')?;
    let bytes = s.as_bytes();
    let mut i = 1;
    let end = loop {
        let b = *bytes.get(i)?;
        if quote == '"' && b == b'\\' {
            i += 2;
            continue;
        }
        if b == quote as u8 {
            // In single quotes, '' is an escaped quote, not the end.
            if quote == '\'' && bytes.get(i + 1) == Some(&b'\'') {
                i += 2;
                continue;
            }
            break i;
        }
        i += 1;
    };
    let rest = &s[end + 1..];
    let trimmed = rest.trim_start();
    if trimmed.is_empty() {
        return None;
    }
    (trimmed.starts_with('#') && rest.len() > trimmed.len()).then(|| &s[..=end])
}

/// Byte index of the quote that closes the quoted scalar at the start of `s`.
fn quote_end(s: &str) -> Option<usize> {
    let quote = s.chars().next().filter(|c| *c == '"' || *c == '\'')?;
    let bytes = s.as_bytes();
    let mut i = 1;
    loop {
        let b = *bytes.get(i)?;
        if quote == '"' && b == b'\\' {
            i += 2;
            continue;
        }
        if b == quote as u8 {
            if quote == '\'' && bytes.get(i + 1) == Some(&b'\'') {
                i += 2;
                continue;
            }
            return Some(i);
        }
        i += 1;
    }
}

fn parse_scalar(raw: &str, number: usize) -> Result<Value> {
    let s = raw.trim();
    // A value that starts with `#` is a comment: the scalar is empty.
    if s.starts_with('#') {
        return Ok(Value::Null);
    }
    // A quoted scalar followed by a comment, `"x" # note`: the comment goes,
    // and the quoted scalar is read as one, quotes and all.
    let s = quoted_before_comment(s).unwrap_or(s);

    // A scalar that opens a quote must close it, with nothing after the quote:
    // `"abc` and `"a" b` are errors in YAML, never the text itself.
    // (`"ends\"` has no closing quote either; the unescape step names that.)
    let quote_ok = match quote_end(s) {
        Some(e) => e == s.len() - 1,
        None => s.len() >= 2 && s.ends_with(s.chars().next().unwrap_or('"')),
    };
    if s.starts_with(['"', '\'']) && !quote_ok {
        return Err(match quote_end(s) {
            Some(end) => {
                let after = crate::secret_input::head(&s[end + 1..], 40).text;
                anyhow!(
                    "line {number}: a quoted scalar has text after its closing quote: {after:?}"
                )
            }
            None => anyhow!("line {number}: a quoted scalar is not closed"),
        });
    }

    // Quoted strings keep everything inside verbatim (after escapes), so a `#`
    // or `:` inside quotes is data, not syntax.
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        return Ok(Value::Str(unescape_double(&s[1..s.len() - 1], number)?));
    }
    if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        // Single quotes: only '' is an escape, for a literal quote.
        return Ok(Value::Str(s[1..s.len() - 1].replace("''", "'")));
    }

    // Flow collections: JSON is a subset of YAML flow style, so anything that
    // parses as JSON is correct here. Other flow text (plain scalars, bare
    // keys) goes through the flow reader; what neither accepts is rejected
    // rather than guessed at.
    if s.starts_with('[') || s.starts_with('{') {
        if preserve_numeric_text() {
            return match parse_flow(s, number) {
                Ok(v) => Ok(v),
                Err(flow_err) if flow_err.downcast_ref::<FlowSyntax>().is_none() => Err(flow_err),
                Err(_) => Err(anyhow!(
                    "line {number}: flow collection {s:?} is malformed; \
                     IronShell's YAML subset supports JSON-compatible flow style \
                     and plain scalars in flow collections only"
                )),
            };
        }
        return match serde_json::from_str::<serde_json::Value>(s) {
            Ok(j) => match crate::builtins::wide_integer_refusal("from_yaml", s) {
                Some(refusal) => Err(refusal),
                None => Ok(json_to_value(j)),
            },
            Err(e) => match parse_flow(s, number) {
                Ok(v) => Ok(v),
                // A refusal of a value (overflow, not finite) is the answer itself.
                Err(flow_err) if flow_err.downcast_ref::<FlowSyntax>().is_none() => Err(flow_err),
                Err(_) => Err(anyhow!(
                    "line {number}: flow collection {s:?} is not valid JSON ({e}); \
                     IronShell's YAML subset supports JSON-compatible flow style \
                     and plain scalars in flow collections only"
                )),
            },
        };
    }

    // `&`, `*`, `!`, `|` and `>` cannot start a plain scalar. Where an anchor, alias
    // or block scalar is read they are taken before this point, so one that gets
    // here sits somewhere this parser does not read it.
    if s.starts_with(['&', '*', '|', '>']) {
        return Err(anyhow!(
            "line {number}: {s:?} starts with an anchor, alias or block scalar indicator where this YAML subset does not read one; \
             anchors and aliases go on a mapping value or a sequence item, a block scalar on `key: |` or `- |`"
        ));
    }
    if s.starts_with('!') {
        return Err(tag_error(number));
    }
    // `@` and the backtick are reserved, `%` begins a directive, and `,`, `]`
    // and `}` belong to flow collections: none of them may start a plain
    // scalar (PyYAML refuses each), so the value is not read as text.
    if let Some(e) = reserved_start(s, "value", number) {
        return Err(e);
    }

    // A plain scalar cannot start a sequence entry (`a: - b`).
    if s.starts_with("- ") {
        return Err(anyhow!(
            "line {number}: a sequence entry is not allowed here ({s:?}); \
             quote the value, or put the sequence on its own indented lines"
        ));
    }

    // Plain scalar: an unquoted ` #` starts a comment.
    let s = match s.find(" #") {
        Some(i) => s[..i].trim(),
        None => s,
    };

    // `a: x: y` is an error in YAML: a mapping value cannot start a mapping.
    if split_key(s).is_some() {
        return Err(anyhow!(
            "line {number}: a mapping value is not allowed here ({s:?} contains `: `); \
             quote the value, such as \"{}\", or put the nested mapping on its own indented lines",
            s.replace('"', "\\\"")
        ));
    }
    plain_typed(s, number)
}

/// Marker for a flow collection that is not well formed (as against a value
/// inside it that is refused), so the caller can name the JSON error instead.
#[derive(Debug)]
struct FlowSyntax;

impl std::fmt::Display for FlowSyntax {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "malformed flow collection")
    }
}

impl std::error::Error for FlowSyntax {}

/// Parse a flow collection (`[a, 1]`, `{b: 1, c: [x, y]}`) whose scalars may be
/// plain, as well as quoted. A trailing ` # comment` is allowed.
fn parse_flow(s: &str, number: usize) -> Result<Value> {
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0usize;
    let v = flow_value(&chars, &mut i, number, 0)?;
    flow_skip_ws(&chars, &mut i);
    if i < chars.len() && chars[i] != '#' {
        return Err(anyhow::Error::new(FlowSyntax));
    }
    Ok(v)
}

/// The refusal for an anchor or alias on a key inside a flow collection
/// (`{&a k: v}`, `[&a k: v]`), worded as the block reader's.
fn flow_anchor_key_error(key: &str, number: usize) -> anyhow::Error {
    anyhow!(
        "line {number}: an anchor or alias on a mapping key ({key:?}) is not supported by IronShell's YAML subset; use it on the value"
    )
}

/// An explicit key inside a flow collection (`{? k : v}`, `[? k]`): skips the
/// `?` and the white space after it and says whether there was one.
fn flow_explicit_key(c: &[char], i: &mut usize) -> bool {
    // A `?` before a flow indicator or the end is the indicator too (YAML 1.2:
    // a plain scalar starts with `?` only before a character that is safe in
    // flow context), so `[?]` is an entry with an empty key, as PyYAML reads
    // it (round 124: it was the text `?`).
    if c.get(*i) == Some(&'?')
        && c.get(*i + 1)
            .is_none_or(|n| n.is_whitespace() || matches!(n, ',' | ']' | '}'))
    {
        *i += 1;
        flow_skip_ws(c, i);
        return true;
    }
    false
}

/// An explicit key with no key text (`[?]`, `[? : 1]`, `{? }`): a null key,
/// which a Record cannot hold; refused as the block form `? ` then `: v` is.
fn flow_empty_key_error(c: &[char], i: usize, number: usize) -> Option<anyhow::Error> {
    c.get(i)
        .is_none_or(|n| matches!(n, ':' | ',' | ']' | '}'))
        .then(|| {
            anyhow!(
                "line {number}: an explicit key (`?`) with no key is a null key, which IronShell's YAML subset \
                 cannot hold as a Record key; write the key (`? k: v`), or quote a literal `?`"
            )
        })
}

/// A flow scalar that starts with a block indicator: `-` or `?` followed by
/// white space (`[- a]`, `{k: - b}`, `{k: ? b}`), which PyYAML refuses and
/// IronShell read as the text `- a` (round 120). A `?` that opens an entry is
/// an explicit key, taken before this is asked.
fn flow_indicator_error(c: &[char], i: usize, number: usize) -> Option<anyhow::Error> {
    let ch = *c.get(i)?;
    // A `?` before a flow indicator is the indicator as well (`{k: ?}`, which
    // PyYAML refuses; round 124: it was the text `?`); a `-` there is the text
    // `-` (`[-]`), as PyYAML reads it.
    let next_ends = |n: &char| n.is_whitespace() || (ch == '?' && matches!(n, ',' | ']' | '}'));
    if !matches!(ch, '-' | '?') || !c.get(i + 1).is_none_or(next_ends) {
        return None;
    }
    let text: String = c[i..]
        .iter()
        .take_while(|&&x| !matches!(x, ',' | ']' | '}'))
        .collect();
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    Some(if ch == '-' {
        anyhow!(
            "line {number}: a sequence entry is not allowed here ({text:?}); \
             quote the value, or put the sequence on its own indented lines"
        )
    } else {
        anyhow!(
            "line {number}: an explicit key (`?`) is not allowed here ({text:?}); \
             quote the value"
        )
    })
}

fn flow_skip_ws(c: &[char], i: &mut usize) {
    while *i < c.len() && c[*i].is_whitespace() {
        *i += 1;
    }
}

/// Parse one entry of a YAML flow sequence (`[a, b: c]`): either a regular
/// flow value or a YAML 1.2 single-pair mapping (`b: c`, `b:`, `"b": c`).
fn flow_seq_entry(c: &[char], i: &mut usize, number: usize, depth: usize) -> Result<Value> {
    if depth > 100 {
        return Err(anyhow!(
            "line {number}: flow collections are nested more than 100 deep"
        ));
    }
    flow_skip_ws(c, i);
    let explicit = flow_explicit_key(c, i);
    if explicit {
        if let Some(e) = flow_empty_key_error(c, *i, number) {
            return Err(e);
        }
    }
    let start = *i;
    if matches!(c.get(*i), Some('&') | Some('*')) {
        // `[&a k: v]`: an anchor on the key of a single-pair mapping.
        let mut j = *i;
        while j < c.len() && !c[j].is_whitespace() && !matches!(c[j], ',' | ']' | '}') {
            j += 1;
        }
        flow_skip_ws(c, &mut j);
        flow_plain_text(c, &mut j, true);
        if c.get(j) == Some(&':') || explicit {
            let text: String = c[start..j].iter().collect();
            return Err(flow_anchor_key_error(text.trim(), number));
        }
    }
    match c.get(*i) {
        Some('"') | Some('\'') => {
            let first = flow_quoted(c, i, number)?;
            flow_skip_ws(c, i);
            if c.get(*i) == Some(&':') {
                let Value::Str(key) = first else {
                    return Err(anyhow::Error::new(FlowSyntax));
                };
                *i += 1;
                flow_skip_ws(c, i);
                let value = {
                    let _scope = SecretScope::enter(&key);
                    match c.get(*i) {
                        Some(',') | Some(']') => Value::Null,
                        _ => flow_value(c, i, number, depth + 1)?,
                    }
                };
                let mut map = BTreeMap::new();
                map.insert(key, value);
                return Ok(Value::Record(map));
            }
            if explicit {
                let Value::Str(key) = first else {
                    return Err(anyhow::Error::new(FlowSyntax));
                };
                return Ok(Value::Record(BTreeMap::from([(key, Value::Null)])));
            }
            Ok(first)
        }
        Some('[' | '{') if explicit => Err(anyhow!(
            "line {number}: a complex mapping key (`?` with a collection) is not supported by IronShell's YAML subset; write the key as a scalar"
        )),
        Some('[' | '{' | '&' | '*') => flow_value(c, i, number, depth),
        Some(_) => {
            if let Some(e) = flow_indicator_error(c, *i, number) {
                return Err(e);
            }
            let key = flow_plain_text(c, i, true).trim().to_string();
            if c.get(*i) == Some(&':') || (explicit && !key.is_empty()) {
                if c.get(*i) != Some(&':') {
                    if key.starts_with('!') {
                        return Err(tag_error(number));
                    }
                    if let Some(e) = reserved_start(&key, "key", number) {
                        return Err(e);
                    }
                    return Ok(Value::Record(BTreeMap::from([(key, Value::Null)])));
                }
                if key.is_empty() {
                    return Err(anyhow::Error::new(FlowSyntax));
                }
                if key.starts_with('!') {
                    return Err(tag_error(number));
                }
                if let Some(e) = reserved_start(&key, "key", number) {
                    return Err(e);
                }
                *i += 1;
                flow_skip_ws(c, i);
                let value = {
                    let _scope = SecretScope::enter(&key);
                    match c.get(*i) {
                        Some(',') | Some(']') => Value::Null,
                        _ => flow_value(c, i, number, depth + 1)?,
                    }
                };
                let mut map = BTreeMap::new();
                map.insert(key, value);
                return Ok(Value::Record(map));
            }
            *i = start;
            flow_value(c, i, number, depth)
        }
        None => Err(anyhow::Error::new(FlowSyntax)),
    }
}

fn flow_value(c: &[char], i: &mut usize, number: usize, depth: usize) -> Result<Value> {
    if depth > 100 {
        return Err(anyhow!(
            "line {number}: flow collections are nested more than 100 deep"
        ));
    }
    flow_skip_ws(c, i);
    if matches!(c.get(*i), Some('&') | Some('*')) {
        let marker = c[*i];
        let start = *i + 1;
        let mut j = start;
        while j < c.len() && !c[j].is_whitespace() && !matches!(c[j], ',' | ']' | '}') {
            j += 1;
        }
        let name: String = c[start..j].iter().collect();
        if name.is_empty() {
            return Err(anyhow!(
                "line {number}: an anchor or alias (&, *) needs a name"
            ));
        }
        *i = j;
        if marker == '*' {
            return resolve_alias(&name, number);
        }
        let v = flow_value(c, i, number, depth + 1)?;
        define_anchor(&name, &v);
        return Ok(v);
    }
    match c.get(*i) {
        Some('[') => {
            *i += 1;
            let mut items = Vec::new();
            loop {
                flow_skip_ws(c, i);
                match c.get(*i) {
                    Some(']') => {
                        *i += 1;
                        return Ok(Value::Array(items));
                    }
                    None => return Err(anyhow::Error::new(FlowSyntax)),
                    _ => {}
                }
                items.push(flow_seq_entry(c, i, number, depth + 1)?);
                flow_skip_ws(c, i);
                match c.get(*i) {
                    Some(',') => *i += 1,
                    Some(']') => {}
                    _ => return Err(anyhow::Error::new(FlowSyntax)),
                }
            }
        }
        Some('{') => {
            *i += 1;
            let mut map = BTreeMap::new();
            loop {
                flow_skip_ws(c, i);
                match c.get(*i) {
                    Some('}') => {
                        *i += 1;
                        apply_merges(&mut map);
                        return Ok(Value::Record(map));
                    }
                    None => return Err(anyhow::Error::new(FlowSyntax)),
                    _ => {}
                }
                let explicit = flow_explicit_key(c, i);
                if explicit {
                    if let Some(e) = flow_empty_key_error(c, *i, number) {
                        return Err(e);
                    }
                }
                if explicit && matches!(c.get(*i), Some('[') | Some('{')) {
                    return Err(anyhow!(
                        "line {number}: a complex mapping key (`?` with a collection) is not supported by IronShell's YAML subset; write the key as a scalar"
                    ));
                }
                let plain_key = !matches!(c.get(*i), Some('"') | Some('\''));
                let key = match c.get(*i) {
                    Some('"') | Some('\'') => match flow_quoted(c, i, number)? {
                        Value::Str(k) => k,
                        _ => return Err(anyhow::Error::new(FlowSyntax)),
                    },
                    _ => {
                        if let Some(e) = flow_indicator_error(c, *i, number) {
                            return Err(e);
                        }
                        let key = flow_plain_text(c, i, true).trim().to_string();
                        if key.is_empty() {
                            // `{: x}`: a key that is empty (null), which
                            // PyYAML refuses and a Record cannot hold.
                            return Err(anyhow::Error::new(FlowSyntax));
                        }
                        if key.starts_with(['&', '*']) {
                            return Err(flow_anchor_key_error(&key, number));
                        }
                        if key.starts_with('!') {
                            return Err(tag_error(number));
                        }
                        if let Some(e) = reserved_start(&key, "key", number) {
                            return Err(e);
                        }
                        key
                    }
                };
                flow_skip_ws(c, i);
                let value = if matches!(c.get(*i), Some(',') | Some('}')) {
                    // `{? k}`, and `{k}` or `{k, j: 1}` (round 120; it was
                    // refused as "not valid JSON"): a key with no value is
                    // null, as PyYAML reads it.
                    Value::Null
                } else {
                    if c.get(*i) != Some(&':') {
                        return Err(anyhow::Error::new(FlowSyntax));
                    }
                    *i += 1;
                    flow_skip_ws(c, i);
                    let _scope = SecretScope::enter(&key);
                    match c.get(*i) {
                        Some(',') | Some('}') => Value::Null,
                        _ => flow_value(c, i, number, depth + 1)?,
                    }
                };
                if plain_key && key == "<<" {
                    queue_merge(&mut map, value, number)?;
                } else if map.insert(key.clone(), value).is_some() {
                    return Err(anyhow!("line {number}: duplicate key {key:?}"));
                }
                flow_skip_ws(c, i);
                match c.get(*i) {
                    Some(',') => *i += 1,
                    Some('}') => {}
                    _ => return Err(anyhow::Error::new(FlowSyntax)),
                }
            }
        }
        Some('"') | Some('\'') => flow_quoted(c, i, number),
        Some(_) => {
            if let Some(e) = flow_indicator_error(c, *i, number) {
                return Err(e);
            }
            let text = flow_plain_text(c, i, false);
            let text = text.trim();
            if text.is_empty() {
                return Err(anyhow::Error::new(FlowSyntax));
            }
            if text.starts_with('!') {
                return Err(tag_error(number));
            }
            if let Some(e) = reserved_start(text, "item", number) {
                return Err(e);
            }
            if text.starts_with(['|', '>']) {
                return Err(anyhow!(
                    "line {number}: a block scalar (| or >) cannot sit inside a flow collection; \
                     write the text as a quoted scalar there"
                ));
            }
            if split_key(text).is_some() {
                // `[a: b]` and `{k: v: w}`: a mapping value cannot start here.
                return Err(anyhow::Error::new(FlowSyntax));
            }
            plain_typed(text, number)
        }
        None => Err(anyhow::Error::new(FlowSyntax)),
    }
}

/// A quoted scalar inside a flow collection, starting at the opening quote.
fn flow_quoted(c: &[char], i: &mut usize, number: usize) -> Result<Value> {
    let quote = c[*i];
    let start = *i + 1;
    let mut j = start;
    loop {
        match c.get(j) {
            None => return Err(anyhow::Error::new(FlowSyntax)),
            Some('\\') if quote == '"' => j += 2,
            Some(&q) if q == quote => {
                if quote == '\'' && c.get(j + 1) == Some(&'\'') {
                    j += 2;
                    continue;
                }
                break;
            }
            Some(_) => j += 1,
        }
    }
    let inner: String = c[start..j].iter().collect();
    *i = j + 1;
    if quote == '"' {
        Ok(Value::Str(unescape_double(&inner, number)?))
    } else {
        Ok(Value::Str(inner.replace("''", "'")))
    }
}

/// The text of a plain scalar inside a flow collection: up to a `,`, `]` or `}`
/// (and, for a key, up to the `:` that ends it).
fn flow_plain_text(c: &[char], i: &mut usize, key: bool) -> String {
    let start = *i;
    while *i < c.len() {
        let ch = c[*i];
        if matches!(ch, ',' | ']' | '}') {
            break;
        }
        if key && ch == ':' {
            let next = c.get(*i + 1);
            if next.is_none()
                || next.is_some_and(|n| n.is_whitespace() || matches!(n, ',' | ']' | '}'))
            {
                break;
            }
        }
        if ch == '#' && *i > start && c[*i - 1].is_whitespace() {
            break;
        }
        *i += 1;
    }
    c[start..*i].iter().collect()
}

/// Type a plain scalar (comment already removed): integer overflow, the
/// non-finite spellings and an overflowing float are refused, then the YAML 1.2
/// core typing applies.
fn plain_typed(s: &str, number: usize) -> Result<Value> {
    // An integer past the 64-bit range would read as a Float and lose its digits.
    // A 0o or 0x integer past it is refused the same way.
    let overflow = || {
        crate::safety::value_not_representable(
            "from_yaml",
            format!("from_yaml: line {number}: integer overflow at {s}: it does not fit in a 64-bit Int"),
            &format!("quote it as a string to keep the digits, such as \"{s}\""),
        )
    };
    if let Some((radix, digits)) = radix_integer(s) {
        return i64::from_str_radix(digits, radix)
            .map(|n| {
                if preserve_numeric_text() {
                    Value::Str(s.to_string())
                } else {
                    Value::Int(n)
                }
            })
            .map_err(|_| overflow());
    }
    if crate::builtins::is_wide_integer(s) {
        return Err(overflow());
    }
    // IronShell numbers are finite (`float("inf")` is refused), so the YAML
    // spellings of infinity and not-a-number are refused here, not read as Floats.
    if matches!(
        s,
        ".inf"
            | ".Inf"
            | ".INF"
            | "+.inf"
            | "+.Inf"
            | "+.INF"
            | "-.inf"
            | "-.Inf"
            | "-.INF"
            | ".nan"
            | ".NaN"
            | ".NAN"
    ) {
        return Err(crate::safety::value_not_representable(
            "from_yaml",
            format!("from_yaml: line {number}: {s} is not a finite number; IronShell numbers are finite"),
            &format!("quote it as a string to keep the text, such as \"{s}\""),
        ));
    }
    let v = plain_scalar(s);
    // `1e400` overflows to infinity: a number that is not finite is refused
    // however it is spelled.
    if matches!(&v, Value::Float(f) if !f.is_finite()) {
        return Err(crate::safety::value_not_representable(
            "from_yaml",
            format!("from_yaml: line {number}: {s} is not a finite number; IronShell numbers are finite"),
            &format!("quote it as a string to keep the text, such as \"{s}\""),
        ));
    }
    if preserve_numeric_text() && matches!(v, Value::Int(_) | Value::Float(_)) {
        return Ok(Value::Str(s.to_string()));
    }
    Ok(v)
}

/// The digits and radix of a YAML 1.2 core octal (`0o17`) or hex (`0x1F`)
/// integer: no sign, a lowercase prefix, and at least one digit.
fn radix_integer(s: &str) -> Option<(u32, &str)> {
    if let Some(digits) = s.strip_prefix("0o") {
        return (!digits.is_empty() && digits.bytes().all(|b| (b'0'..=b'7').contains(&b)))
            .then_some((8, digits));
    }
    let digits = s.strip_prefix("0x")?;
    (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_hexdigit())).then_some((16, digits))
}

/// Type a plain (unquoted) scalar the way YAML 1.2 core schema does.
fn plain_scalar(s: &str) -> Value {
    match s {
        "" | "~" | "null" | "Null" | "NULL" => Value::Null,
        "true" | "True" | "TRUE" => Value::Bool(true),
        "false" | "False" | "FALSE" => Value::Bool(false),
        // The YAML 1.2 core spellings of the special floats.
        ".inf" | ".Inf" | ".INF" | "+.inf" | "+.Inf" | "+.INF" => Value::Float(f64::INFINITY),
        "-.inf" | "-.Inf" | "-.INF" => Value::Float(f64::NEG_INFINITY),
        ".nan" | ".NaN" | ".NAN" => Value::Float(f64::NAN),
        _ => {
            if let Ok(i) = s.parse::<i64>() {
                Value::Int(i)
            } else if let Ok(f) = s.parse::<f64>() {
                // Reject things Rust parses but YAML does not treat as numbers,
                // e.g. "inf" alone; YAML spells it `.inf`.
                if s.chars().any(|c| c.is_ascii_digit()) {
                    Value::Float(f)
                } else {
                    Value::Str(s.to_string())
                }
            } else {
                Value::Str(s.to_string())
            }
        }
    }
}

/// Decode the escapes of a double-quoted scalar, per YAML 1.2. An unknown
/// escape, a short hex escape, or a value that is not a Unicode code point is
/// an error naming the line, not a guess.
fn unescape_double(s: &str, number: usize) -> Result<String> {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        let Some(e) = chars.next() else {
            return Err(anyhow!(
                "line {number}: a double-quoted string ends in a lone backslash"
            ));
        };
        match e {
            '0' => out.push('\0'),
            'a' => out.push('\u{7}'),
            'b' => out.push('\u{8}'),
            'e' => out.push('\u{1b}'),
            'f' => out.push('\u{c}'),
            'v' => out.push('\u{b}'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            '"' => out.push('"'),
            '/' => out.push('/'),
            '\\' => out.push('\\'),
            ' ' => out.push(' '),
            '\t' => out.push('\t'),
            'N' => out.push('\u{85}'),
            '_' => out.push('\u{a0}'),
            'L' => out.push('\u{2028}'),
            'P' => out.push('\u{2029}'),
            'x' => out.push(hex_escape(&mut chars, 'x', 2, number)?),
            'u' => out.push(hex_escape(&mut chars, 'u', 4, number)?),
            'U' => out.push(hex_escape(&mut chars, 'U', 8, number)?),
            other => {
                return Err(anyhow!(
                    "line {number}: unknown escape \\{other} in a double-quoted string"
                ))
            }
        }
    }
    Ok(out)
}

/// The character named by the `digits` hex digits that follow `\x`, `\u` or `\U`.
fn hex_escape(
    chars: &mut std::str::Chars<'_>,
    kind: char,
    digits: usize,
    number: usize,
) -> Result<char> {
    let hex: String = chars.by_ref().take(digits).collect();
    if hex.len() != digits || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(anyhow!(
            "line {number}: \\{kind} needs {digits} hex digits, found {hex:?}"
        ));
    }
    u32::from_str_radix(&hex, 16)
        .ok()
        .and_then(char::from_u32)
        .ok_or_else(|| anyhow!("line {number}: \\{kind}{hex} is not a Unicode code point"))
}

fn json_to_value(j: serde_json::Value) -> Value {
    match j {
        serde_json::Value::Null => Value::Null,
        serde_json::Value::Bool(b) => Value::Bool(b),
        serde_json::Value::Number(n) => n
            .as_i64()
            .map(Value::Int)
            .or_else(|| n.as_f64().map(Value::Float))
            .unwrap_or(Value::Null),
        serde_json::Value::String(s) => Value::Str(s),
        serde_json::Value::Array(a) => Value::Array(a.into_iter().map(json_to_value).collect()),
        serde_json::Value::Object(o) => {
            Value::Record(o.into_iter().map(|(k, v)| (k, json_to_value(v))).collect())
        }
    }
}

// ============================================================================
// EMIT
// ============================================================================

/// Render a [`Value`] as YAML.
///
/// Output is quoted wherever quoting is required, so the result reads back
/// through [`parse`] as the same value — the property the previous emitter did
/// not have.
pub fn emit(value: &Value) -> String {
    let mut out = String::new();
    emit_into(value, 0, &mut out);
    if out.is_empty() {
        out.push_str("null\n");
    }
    out
}

fn emit_into(value: &Value, indent: usize, out: &mut String) {
    let pad = " ".repeat(indent);
    match value {
        Value::Record(map) if map.is_empty() => out.push_str("{}\n"),
        Value::Record(map) => {
            for (k, v) in map {
                out.push_str(&pad);
                out.push_str(&quote_key(k));
                match v {
                    Value::Record(inner) if !inner.is_empty() => {
                        out.push_str(":\n");
                        emit_into(v, indent + 2, out);
                    }
                    Value::Array(items) if !items.is_empty() => {
                        out.push_str(":\n");
                        emit_into(v, indent + 2, out);
                    }
                    Value::Record(_) => out.push_str(": {}\n"),
                    Value::Array(_) => out.push_str(": []\n"),
                    _ => {
                        out.push_str(": ");
                        out.push_str(&scalar_to_yaml(v));
                        out.push('\n');
                    }
                }
            }
        }
        Value::Array(items) if items.is_empty() => out.push_str("[]\n"),
        Value::Array(items) => {
            for item in items {
                out.push_str(&pad);
                match item {
                    Value::Record(m) if m.is_empty() => out.push_str("- {}\n"),
                    Value::Array(a) if a.is_empty() => out.push_str("- []\n"),
                    Value::Record(_) | Value::Array(_) => {
                        // Nested collections start on the following line so the
                        // dash does not disturb their indentation.
                        out.push_str("-\n");
                        emit_into(item, indent + 2, out);
                    }
                    _ => {
                        out.push_str("- ");
                        out.push_str(&scalar_to_yaml(item));
                        out.push('\n');
                    }
                }
            }
        }
        other => {
            out.push_str(&pad);
            out.push_str(&scalar_to_yaml(other));
            out.push('\n');
        }
    }
}

fn quote_key(k: &str) -> String {
    if needs_quoting(k) {
        format!("\"{}\"", escape_double(k))
    } else {
        k.to_string()
    }
}

fn scalar_to_yaml(v: &Value) -> String {
    match v {
        Value::Null => "null".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Int(i) => i.to_string(),
        Value::Float(f) => {
            if f.is_finite() {
                float_text(*f)
            } else if f.is_nan() {
                ".nan".to_string()
            } else if *f > 0.0 {
                ".inf".to_string()
            } else {
                "-.inf".to_string()
            }
        }
        Value::Str(s) | Value::Uri(s) => {
            if needs_quoting(s) {
                format!("\"{}\"", escape_double(s))
            } else {
                s.clone()
            }
        }
        // Anything else (lambdas, futures, tables) has no YAML representation;
        // render its display form as a quoted string rather than emitting
        // something that would not read back.
        other => format!("\"{}\"", escape_double(&other.to_display_string())),
    }
}

/// A finite Float as YAML text that YAML 1.2 and a YAML 1.1 reader (PyYAML)
/// both read back as that Float: the shortest digits that round-trip, a point
/// in the mantissa (`1.0`, `1.0e+16`), and a sign on the exponent, as PyYAML's
/// float pattern needs one (`1.0e16` is a String to it).
pub(crate) fn float_text(f: f64) -> String {
    // Debug keeps the point on whole numbers (1.0, -0.0) and switches to an
    // exponent past 1e16 and below 1e-4.
    let text = format!("{f:?}");
    let Some(i) = text.find('e') else {
        return text;
    };
    let (mantissa, exp) = (&text[..i], &text[i + 1..]);
    let point = if mantissa.contains('.') { "" } else { ".0" };
    let sign = if exp.starts_with('-') { "" } else { "+" };
    format!("{mantissa}{point}e{sign}{exp}")
}

/// Whether a scalar must be quoted to survive a round trip.
pub(crate) fn needs_quoting(s: &str) -> bool {
    if s.is_empty() || s == "=" || s == "<<" {
        // `=` and `<<` are the value and merge tags of a YAML 1.1 reader.
        return true;
    }
    // Anything that would re-parse as a different type, or that contains
    // structural characters, has to be quoted.
    if !matches!(plain_scalar(s), Value::Str(_)) {
        return true;
    }
    // YAML 1.1 readers (PyYAML and others) read these words as booleans. This
    // reader keeps them as strings, but the output must mean the same everywhere.
    if matches!(
        s,
        "y" | "Y"
            | "yes"
            | "Yes"
            | "YES"
            | "n"
            | "N"
            | "no"
            | "No"
            | "NO"
            | "on"
            | "On"
            | "ON"
            | "off"
            | "Off"
            | "OFF"
    ) {
        return true;
    }
    // A 0o or 0x integer reads back as an Int, so a String that looks like one is quoted.
    if radix_integer(s).is_some() || s.chars().any(needs_escape) {
        return true;
    }
    // A number or date to a YAML 1.1 reader, though this reader keeps it a String.
    if yaml11_non_string(s) || pyyaml_resolves(s) {
        return true;
    }
    // A plain scalar cannot start with an indicator (YAML 1.2 `c-indicator`:
    // `- ? : , [ ] { } # & * ! | > ' " % @` and the backtick), and a document
    // marker (`---`, `...`) at the start of a line ends the document, which a
    // top-level scalar would be.
    s.contains(':')
        || s.contains('#')
        || s.contains('\n')
        || s.contains('\t')
        || s.contains('"')
        || s.contains('\'')
        || s.starts_with([
            '-', '?', '&', '*', '!', '|', '>', '%', '@', '`', '[', ']', '{', '}', ',',
        ])
        || s.starts_with("...")
        || s.trim() != s
}

/// Whether PyYAML's implicit resolvers (YAML 1.1) read the plain scalar `s` as
/// something other than a String: its int, float, bool, null, merge, value and
/// timestamp patterns, as `yaml/resolver.py` writes them. Such a String is
/// quoted so that a YAML 1.1 consumer reads the same String.
fn pyyaml_resolves(s: &str) -> bool {
    use std::sync::OnceLock;
    static PATTERN: OnceLock<regex::Regex> = OnceLock::new();
    let re = PATTERN.get_or_init(|| {
        regex::Regex::new(concat!(
            r"^(?:",
            // bool
            r"yes|Yes|YES|no|No|NO|true|True|TRUE|false|False|FALSE|on|On|ON|off|Off|OFF",
            // float
            r"|[-+]?(?:[0-9][0-9_]*)\.[0-9_]*(?:[eE][-+][0-9]+)?",
            r"|\.[0-9_]+(?:[eE][-+][0-9]+)?",
            r"|[-+]?[0-9][0-9_]*(?::[0-5]?[0-9])+\.[0-9_]*",
            r"|[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN)",
            // int
            r"|[-+]?0b[0-1_]+|[-+]?0[0-7_]+|[-+]?(?:0|[1-9][0-9_]*)",
            r"|[-+]?0x[0-9a-fA-F_]+|[-+]?[1-9][0-9_]*(?::[0-5]?[0-9])+",
            // merge, null, value
            r"|<<|~|null|Null|NULL|=",
            // timestamp
            r"|[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]",
            r"|[0-9][0-9][0-9][0-9]-[0-9][0-9]?-[0-9][0-9]?(?:[Tt]|[ \t]+)[0-9][0-9]?",
            r":[0-9][0-9]:[0-9][0-9](?:\.[0-9]*)?(?:[ \t]*(?:Z|[-+][0-9][0-9]?(?::[0-9][0-9])?))?",
            r")$"
        ))
        .expect("PyYAML resolver pattern")
    });
    re.is_match(s)
}

/// Whether a YAML 1.1 reader (PyYAML) reads `s` as a number or a date: digits
/// with underscores (`1_000`), an ISO date or datetime prefix (`2026-01-02`), a
/// binary integer (`0b101`), or a number with a leading `+` or `.` (`+12`, `.5`).
/// A sexagesimal `1:20` is already quoted by the colon rule.
fn yaml11_non_string(s: &str) -> bool {
    let b = s.as_bytes();
    let digits_with_underscores = s.contains('_')
        && b.first().is_some_and(u8::is_ascii_digit)
        && b.iter().all(|c| c.is_ascii_digit() || *c == b'_');
    let date = b.len() >= 10
        && b[..4].iter().all(u8::is_ascii_digit)
        && b[4] == b'-'
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[7] == b'-'
        && b[8..10].iter().all(u8::is_ascii_digit);
    let unsigned = s.strip_prefix(['+', '-']).unwrap_or(s);
    let binary = unsigned
        .strip_prefix("0b")
        .is_some_and(|d| !d.is_empty() && d.bytes().all(|c| c == b'0' || c == b'1'));
    let dotted = (s.starts_with('+') || s.starts_with('.'))
        && s[1..].starts_with(|c: char| c.is_ascii_digit());
    digits_with_underscores || date || binary || dotted
}

/// Whether `c` is written escaped in a double-quoted scalar: a C0 control, DEL,
/// or a character a reader may take for a line or paragraph break.
fn needs_escape(c: char) -> bool {
    // A C1 control, U+FEFF (a byte order mark, which a reader drops at the
    // start of a document), U+FFFE and U+FFFF are not in PyYAML's printable set
    // either: written raw, the file is refused.
    c < ' '
        || matches!(
            c,
            '\u{7f}'..='\u{9f}' | '\u{2028}' | '\u{2029}' | '\u{feff}' | '\u{fffe}' | '\u{ffff}'
        )
}

/// `s` as a double-quoted YAML scalar, escaped as `to_yaml` writes it.
pub(crate) fn quote_double(s: &str) -> String {
    format!("\"{}\"", escape_double(s))
}

fn escape_double(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\0' => out.push_str("\\0"),
            '\u{7}' => out.push_str("\\a"),
            '\u{8}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{b}' => out.push_str("\\v"),
            '\u{c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            '\u{1b}' => out.push_str("\\e"),
            c if c < ' ' || c == '\u{7f}' => out.push_str(&format!("\\x{:02X}", c as u32)),
            c if needs_escape(c) => out.push_str(&format!("\\u{:04X}", c as u32)),
            other => out.push(other),
        }
    }
    out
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

    // ---- the failures of the previous line-splitting implementation ----

    #[test]
    fn parses_nested_mappings() {
        // The old parser flattened this into one record, losing the structure.
        let v = parse("server:\n  host: localhost\n  port: 8080\n").unwrap();
        assert_eq!(
            v,
            rec(&[(
                "server",
                rec(&[
                    ("host", Value::Str("localhost".into())),
                    ("port", Value::Int(8080)),
                ])
            )])
        );
    }

    #[test]
    fn parses_sequences() {
        // The old parser dropped these entirely: a `- item` line has no colon.
        let v = parse("ports:\n  - 80\n  - 443\n").unwrap();
        assert_eq!(
            v,
            rec(&[("ports", Value::Array(vec![Value::Int(80), Value::Int(443)]))])
        );
    }

    #[test]
    fn parses_sequence_of_mappings() {
        let v = parse("users:\n  - name: ada\n    admin: true\n  - name: bob\n    admin: false\n")
            .unwrap();
        let Value::Record(r) = &v else { panic!() };
        let Some(Value::Array(items)) = r.get("users") else {
            panic!("expected array, got {r:?}")
        };
        assert_eq!(items.len(), 2);
        assert_eq!(
            items[0],
            rec(&[
                ("name", Value::Str("ada".into())),
                ("admin", Value::Bool(true))
            ])
        );
    }

    #[test]
    fn strips_comments() {
        // The old parser kept " # the port" as part of the value.
        let v = parse("# leading\nport: 8080 # the port\n").unwrap();
        assert_eq!(v, rec(&[("port", Value::Int(8080))]));
    }

    #[test]
    fn keeps_hash_inside_quotes() {
        let v = parse(r##"color: "#ff0000""##).unwrap();
        assert_eq!(v, rec(&[("color", Value::Str("#ff0000".into()))]));
    }

    #[test]
    fn ignores_document_start_marker() {
        // The old parser turned `---` into a {"---": ""} entry.
        let v = parse("---\nname: ae\n").unwrap();
        assert_eq!(v, rec(&[("name", Value::Str("ae".into()))]));
    }

    #[test]
    fn colon_inside_a_value_is_not_a_separator() {
        let v = parse("time: 12:30\nurl: https://example.com/x\n").unwrap();
        assert_eq!(
            v,
            rec(&[
                ("time", Value::Str("12:30".into())),
                ("url", Value::Str("https://example.com/x".into())),
            ])
        );
    }

    // ---- typing ----

    #[test]
    fn types_plain_scalars() {
        let v = parse("i: 42\nf: 1.5\nt: true\nf2: False\nn: null\ne: ~\ns: hello\n").unwrap();
        assert_eq!(
            v,
            rec(&[
                ("i", Value::Int(42)),
                ("f", Value::Float(1.5)),
                ("t", Value::Bool(true)),
                ("f2", Value::Bool(false)),
                ("n", Value::Null),
                ("e", Value::Null),
                ("s", Value::Str("hello".into())),
            ])
        );
    }

    #[test]
    fn quoted_numbers_stay_strings() {
        let v = parse("version: \"1.0\"\nzip: '01234'\n").unwrap();
        assert_eq!(
            v,
            rec(&[
                ("version", Value::Str("1.0".into())),
                ("zip", Value::Str("01234".into())),
            ])
        );
    }

    #[test]
    fn handles_escapes_in_double_quotes() {
        let v = parse(r#"msg: "line1\nline2\ttabbed""#).unwrap();
        assert_eq!(
            v,
            rec(&[("msg", Value::Str("line1\nline2\ttabbed".into()))])
        );
    }

    #[test]
    fn parses_json_flow_collections() {
        let v = parse("list: [1, 2, 3]\nmap: {\"a\": 1}\n").unwrap();
        assert_eq!(
            v,
            rec(&[
                (
                    "list",
                    Value::Array(vec![Value::Int(1), Value::Int(2), Value::Int(3)])
                ),
                ("map", rec(&[("a", Value::Int(1))])),
            ])
        );
    }

    #[test]
    fn key_with_no_value_is_null() {
        let v = parse("empty:\n").unwrap();
        assert_eq!(v, rec(&[("empty", Value::Null)]));
    }

    // ---- loud failure instead of quiet corruption ----

    #[test]
    fn rejects_unsupported_constructs_by_name() {
        for (src, expect) in [
            ("a: *alias\n", "names no anchor"),
            ("a: !!str 1\n", "tags"),
            ("&k a: 1\n", "mapping key"),
            ("a: |x\n  t\n", "block scalar header"),
            ("<<: base\n", "merge key"),
            ("a: [|]\n", "flow collection"),
            ("a: 1\n---\nb: 2\n", "multiple YAML documents"),
        ] {
            let err = parse(src).unwrap_err().to_string();
            assert!(
                err.contains(expect),
                "parsing {src:?} should name {expect:?}, said: {err}"
            );
        }
    }

    fn text(s: &str) -> Value {
        Value::Str(s.to_string())
    }

    #[test]
    fn block_scalars_follow_the_chomping_and_folding_rules() {
        let get = |src: &str| match parse(src).unwrap() {
            Value::Record(r) => r["k"].clone(),
            other => panic!("not a record: {other:?}"),
        };
        assert_eq!(get("k: |\n  a\n  b\n"), text("a\nb\n"));
        assert_eq!(get("k: |-\n  a\n  b\n"), text("a\nb"));
        assert_eq!(get("k: |+\n  a\n\n\nz: 1\n"), text("a\n\n\n"));
        assert_eq!(get("k: >\n  a\n  b\n\n  c\n"), text("a b\nc\n"));
        assert_eq!(get("k: >-\n  a\n   b\n  c\n"), text("a\n b\nc"));
        assert_eq!(get("k: |2\n    a\n  b\n"), text("  a\nb\n"));
        assert_eq!(get("k: | # note\n  a: b # kept\n"), text("a: b # kept\n"));
        let seq = parse("- |\n  one\n- >\n  two\n  three\n- k: |\n    deep\n").unwrap();
        let Value::Array(items) = seq else { panic!() };
        assert_eq!(items[0], text("one\n"));
        assert_eq!(items[1], text("two three\n"));
    }

    #[test]
    fn anchors_aliases_and_merge_keys() {
        let v = parse("base: &b {a: 1, b: 2}\nd:\n  <<: *b\n  b: 3\nl: [*b, &c x, *c]\n").unwrap();
        let Value::Record(r) = v else { panic!() };
        let Value::Record(d) = &r["d"] else { panic!() };
        assert_eq!(d["a"], Value::Int(1));
        assert_eq!(d["b"], Value::Int(3));
        let Value::Array(l) = &r["l"] else { panic!() };
        assert_eq!(l[2], text("x"));
        // The earlier mapping of a merge list wins, an explicit key wins over both.
        let v = parse("x: &x {a: 1}\ny: &y {a: 2, b: 2}\nz:\n  <<: [*x, *y]\n").unwrap();
        let Value::Record(r) = v else { panic!() };
        let Value::Record(z) = &r["z"] else { panic!() };
        assert_eq!(
            (z["a"].clone(), z["b"].clone()),
            (Value::Int(1), Value::Int(2))
        );
    }

    #[test]
    fn alias_expansion_is_capped() {
        let mut src = String::from("a: &a [x, x, x, x, x, x, x, x, x]\n");
        let mut prev = 'a';
        for c in 'b'..='i' {
            let items = vec![format!("*{prev}"); 9].join(", ");
            src.push_str(&format!("{c}: &{c} [{items}]\n"));
            prev = c;
        }
        let err = parse(&src).unwrap_err();
        let se = err.downcast_ref::<crate::safety::SafetyError>().unwrap();
        assert_eq!(se.code, crate::safety::ErrorCode::BudgetExceeded);
    }

    #[test]
    fn parse_all_reads_every_document() {
        let all = |s: &str| parse_all(s).unwrap();
        assert_eq!(all("a: 1\n---\nb: 2\n").len(), 2);
        assert_eq!(all("---\na: 1\n---\nb: 2\n").len(), 2);
        assert_eq!(all("---\r\na: 1\r\n---\r\nb: 2\r\n").len(), 2);
        assert_eq!(all("a: 1\n...\n---\nb: 2\n...\n").len(), 2);
        assert_eq!(
            all("# c\na: 1\n---\n# only a comment\n---\nb: 2\n").len(),
            3
        );
        assert_eq!(
            all("a: 1\n---\n"),
            vec![all("a: 1")[0].clone(), Value::Null]
        );
        assert_eq!(all("---\n---\n"), vec![Value::Null, Value::Null]);
        assert!(all("").is_empty());
        assert!(all("# nothing\n").is_empty());
        assert_eq!(all("a: 1\n").len(), 1);
    }

    #[test]
    fn parse_all_errors_keep_stream_line_numbers() {
        let err = parse_all("a: 1\n---\nb: 2\n  c: 3\n")
            .unwrap_err()
            .to_string();
        assert!(err.contains("line 4"), "{err}");
    }

    #[test]
    fn rejects_duplicate_keys() {
        // Silently keeping the last value is the class of bug this module exists
        // to eliminate.
        let err = parse("a: 1\na: 2\n").unwrap_err().to_string();
        assert!(err.contains("duplicate key"), "got {err}");
    }

    #[test]
    fn rejects_malformed_flow_collections() {
        let err = parse("a: [1, 2\n").unwrap_err().to_string();
        assert!(err.contains("flow collection is not closed"), "got {err}");
        let err = parse("a: [1 2]]\n").unwrap_err().to_string();
        assert!(err.contains("not valid JSON"), "got {err}");
    }

    #[test]
    fn flow_collections_are_sequence_items_and_run_over_lines() {
        assert_eq!(
            parse("- {a: 1}\n- {\"b\": [1, 2]}\n").unwrap(),
            Value::Array(vec![
                rec(&[("a", Value::Int(1))]),
                rec(&[("b", Value::Array(vec![Value::Int(1), Value::Int(2)]))]),
            ])
        );
        assert_eq!(
            parse("k: [\n  1, # one\n  2,\n]\n").unwrap(),
            rec(&[("k", Value::Array(vec![Value::Int(1), Value::Int(2)]))])
        );
        assert!(parse("a: \"open\n").is_err());
    }

    #[test]
    fn rejects_a_line_that_is_not_a_mapping_entry() {
        // A bare line alone is a plain scalar (a String), as in YAML; next to
        // mapping entries it is an error.
        assert_eq!(
            parse("just a bare line\n").unwrap(),
            Value::Str("just a bare line".into())
        );
        // PyYAML reads `key: 1` as part of the scalar and refuses it.
        let err = parse("just a bare line\nkey: 1\n").unwrap_err().to_string();
        assert!(err.contains("line 2: a mapping entry"), "got {err}");
        let err = parse("key: 1\njust a bare line\n").unwrap_err().to_string();
        assert!(err.contains("expected `key: value`"), "got {err}");
    }

    #[test]
    fn empty_input_is_null() {
        assert_eq!(parse("").unwrap(), Value::Null);
        assert_eq!(parse("# only a comment\n").unwrap(), Value::Null);
    }

    // ---- emit ----

    #[test]
    fn emits_nested_structures() {
        let v = rec(&[(
            "server",
            rec(&[
                ("host", Value::Str("localhost".into())),
                ("port", Value::Int(8080)),
            ]),
        )]);
        assert_eq!(emit(&v), "server:\n  host: localhost\n  port: 8080\n");
    }

    #[test]
    fn emits_sequences() {
        let v = rec(&[("ports", Value::Array(vec![Value::Int(80), Value::Int(443)]))]);
        assert_eq!(emit(&v), "ports:\n  - 80\n  - 443\n");
    }

    #[test]
    fn quotes_values_that_would_not_read_back() {
        // The old emitter wrote these bare, producing unreadable YAML.
        let v = rec(&[
            ("colon", Value::Str("a: b".into())),
            ("hash", Value::Str("#tag".into())),
            ("numeric", Value::Str("42".into())),
            ("empty", Value::Str(String::new())),
        ]);
        let out = emit(&v);
        assert!(out.contains(r#"colon: "a: b""#), "got {out}");
        assert!(out.contains(r##"hash: "#tag""##), "got {out}");
        assert!(out.contains(r#"numeric: "42""#), "got {out}");
        assert!(out.contains(r#"empty: """#), "got {out}");
    }

    #[test]
    fn round_trips() {
        // The property that matters: emit then parse yields the same value.
        let original = rec(&[
            ("name", Value::Str("ae".into())),
            ("version", Value::Str("1.6.0".into())),
            ("port", Value::Int(8080)),
            ("ratio", Value::Float(0.5)),
            ("debug", Value::Bool(false)),
            ("nothing", Value::Null),
            ("tricky", Value::Str("a: b # c".into())),
            (
                "nested",
                rec(&[("deep", Value::Array(vec![Value::Int(1), Value::Int(2)]))]),
            ),
            (
                "list",
                Value::Array(vec![Value::Str("x".into()), Value::Str("y".into())]),
            ),
        ]);
        let text = emit(&original);
        let reparsed = parse(&text).unwrap_or_else(|e| panic!("reparse failed: {e}\n---\n{text}"));
        assert_eq!(reparsed, original, "round trip changed the value:\n{text}");
    }

    #[test]
    fn round_trips_a_sequence_of_records() {
        let original = rec(&[(
            "users",
            Value::Array(vec![
                rec(&[("name", Value::Str("ada".into()))]),
                rec(&[("name", Value::Str("bob".into()))]),
            ]),
        )]);
        let text = emit(&original);
        assert_eq!(parse(&text).unwrap(), original, "\n{text}");
    }

    #[test]
    fn emits_empty_collections() {
        assert_eq!(emit(&Value::Record(BTreeMap::new())), "{}\n");
        assert_eq!(emit(&Value::Array(vec![])), "[]\n");
    }

    #[test]
    fn inline_values_and_comments_on_document_markers() {
        assert_eq!(parse("--- {a: 1}\n").unwrap(), rec(&[("a", Value::Int(1))]));
        assert_eq!(parse("--- 42\n").unwrap(), Value::Int(42));
        assert_eq!(parse("--- \"hello\"\n").unwrap(), text("hello"));
        assert_eq!(parse("--- true\n").unwrap(), Value::Bool(true));
        assert_eq!(parse("--- null\n").unwrap(), Value::Null);
        assert_eq!(
            parse("--- [1, 2]\n").unwrap(),
            Value::Array(vec![Value::Int(1), Value::Int(2)])
        );
        assert_eq!(parse("--- |-\n  hello\n").unwrap(), text("hello"));
        assert_eq!(
            parse("--- >-\n  hello\n  world\n").unwrap(),
            text("hello world")
        );
        assert_eq!(parse("---foo\n").unwrap(), text("---foo"));
        assert_eq!(
            parse("--- # doc 1\na: 1\n").unwrap(),
            rec(&[("a", Value::Int(1))])
        );
        assert_eq!(
            parse("a: 1\n...\n# trailing comment\n").unwrap(),
            rec(&[("a", Value::Int(1))])
        );
        assert_eq!(
            parse("a: 1\n... # comment\n").unwrap(),
            rec(&[("a", Value::Int(1))])
        );
        assert_eq!(
            parse_all("--- {a: 1}\n---\n--- 42\n").unwrap(),
            vec![rec(&[("a", Value::Int(1))]), Value::Null, Value::Int(42)]
        );
        assert_eq!(
            parse_all("--- {a: 1}\n--- {b: 2}\n").unwrap(),
            vec![rec(&[("a", Value::Int(1))]), rec(&[("b", Value::Int(2))])]
        );
        // Invalid inline block structures and trailing content after `...`.
        for bad in [
            "--- a: 1\n",
            "--- - 1\n",
            "--- -\n",
            "--- ? a\n: b\n",
            "--- {a: 1}\nb: 2\n",
            "a: 1\n...\n---\nb: 2\n",
            "...\na: 1\n",
            "...\n",
            "a: 1\n...\nb: 2\n",
            "a: 1\n... foo\n",
        ] {
            assert!(parse(bad).is_err(), "parse({bad:?}) should fail");
        }
        assert!(parse("a: 1\n...\n---\nb: 2\n")
            .unwrap_err()
            .to_string()
            .contains("multiple YAML documents"));
        assert!(parse_all("a: 1\n...\nb: 2\n").is_err());
        assert!(parse_all("...\na: 1\n").is_err());
        assert!(parse_all("...\n").is_err());
    }
}
