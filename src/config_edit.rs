//! `config_edit(path, key, value)`: change one scalar value of a TOML, YAML or
//! JSON file in place, keeping every other byte (comments, order, quoting,
//! line ends) as it was.
//!
//! `from_toml(text) | to_toml` loses comments and key order, and
//! `file.replace` replaces every occurrence of the old text (a `version =
//! "1.0.0"` bump also hit a dependency pinned at 1.0.0). This finds the one
//! value the key path names, replaces only its characters, and then parses
//! the result: the edit stands only when the new document equals the old one
//! with that one value changed. Anything it cannot edit that way (a block or
//! multi-line value, an anchor or alias, a flow collection, an array, a key
//! that is not written in the file) is refused, and nothing is written.

use crate::value::Value;

/// The formats `config_edit` edits, by file extension.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Format {
    Toml,
    Yaml,
    Json,
}

impl Format {
    pub fn of_path(path: &str) -> Option<Format> {
        let lower = path.to_ascii_lowercase();
        if lower.ends_with(".toml") {
            Some(Format::Toml)
        } else if lower.ends_with(".yaml") || lower.ends_with(".yml") {
            Some(Format::Yaml)
        } else if lower.ends_with(".json") {
            Some(Format::Json)
        } else {
            None
        }
    }
}

/// Why an edit was refused. `NotFound` when the key path is not written in
/// the file; `Unsafe` when it is but cannot be edited in place.
#[derive(Debug)]
pub enum EditError {
    NotFound(String),
    Unsafe(String),
    /// The file is not valid in its format.
    Parse(String),
    /// The edited text did not read back as the old document with only the
    /// one value changed; nothing is written (E_BAD_VALUE).
    Mismatch(String),
}

/// The edited text and the value it held before.
pub struct Edited {
    pub text: String,
    pub old: Value,
}

/// Split `a.b.c` into its keys. A key holding a dot is written in quotes:
/// `tool."my.key".x`. A quote opens a quoted key only at the start of a key;
/// inside one it is an ordinary character, so `O'Reilly` names the YAML key
/// `O'Reilly:` (round 92b).
pub fn split_key(key: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut quoted_seg = false;
    for c in key.chars() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => cur.push(c),
            None if (c == '"' || c == '\'') && cur.is_empty() && !quoted_seg => {
                quote = Some(c);
                quoted_seg = true;
            }
            None if c == '.' => {
                if cur.is_empty() && !quoted_seg {
                    return None;
                }
                out.push(std::mem::take(&mut cur));
                quoted_seg = false;
            }
            None => cur.push(c),
        }
    }
    if quote.is_some() || (cur.is_empty() && !quoted_seg) {
        return None;
    }
    out.push(cur);
    Some(out)
}

/// Edit `text` (in `format`) so the value at `keys` is `value`.
pub fn edit(
    text: &str,
    format: Format,
    keys: &[String],
    value: &Value,
) -> Result<Edited, EditError> {
    match value {
        Value::Str(_) | Value::Int(_) | Value::Bool(_) => {}
        Value::Float(f) if f.is_finite() => {}
        Value::Null if format != Format::Toml => {}
        other => {
            return Err(EditError::Unsafe(format!(
                "the new value is {}; config_edit writes a String, Int, finite Float or Bool{}",
                other.type_name(),
                if format == Format::Toml {
                    ""
                } else {
                    " (or null)"
                }
            )))
        }
    }
    // A UTF-8 byte-order mark is not part of the document: edit the rest and
    // keep the mark in the output.
    let (bom, body) = match text.strip_prefix('\u{feff}') {
        Some(rest) => ("\u{feff}", rest),
        None => ("", text),
    };
    let before = match parse(body, format) {
        Ok(doc) => doc,
        Err(e) => {
            if format == Format::Yaml
                && e.contains("multiple YAML documents")
                && crate::yaml::parse_all(body).is_ok_and(|docs| docs.len() > 1)
            {
                return Err(EditError::Unsafe(
                    "the file holds several YAML documents".to_string(),
                ));
            }
            return Err(EditError::Parse(e));
        }
    };
    let edited = match format {
        Format::Toml => toml_edit_value(body, before, keys, value),
        Format::Yaml => yaml_edit_value(body, before, keys, value),
        Format::Json => json_edit_value(body, before, keys, value),
    }?;
    if bom.is_empty() {
        Ok(edited)
    } else {
        Ok(Edited {
            text: format!("{bom}{}", edited.text),
            old: edited.old,
        })
    }
}

/// `value` set at `keys` inside a parsed document, or `None` when the path
/// is not there.
fn set_in(doc: &mut Value, keys: &[String], value: Value) -> Option<()> {
    let (last, parents) = keys.split_last()?;
    let mut cur = doc;
    for k in parents {
        cur = match cur {
            Value::Record(r) => r.get_mut(k)?,
            Value::Array(a) => a.get_mut(k.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    match cur {
        Value::Record(r) => {
            let slot = r.get_mut(last)?;
            *slot = value;
        }
        Value::Array(a) => {
            let slot = a.get_mut(last.parse::<usize>().ok()?)?;
            *slot = value;
        }
        _ => return None,
    }
    Some(())
}

fn get_in<'a>(doc: &'a Value, keys: &[String]) -> Option<&'a Value> {
    let mut cur = doc;
    for k in keys {
        cur = match cur {
            Value::Record(r) => r.get(k)?,
            Value::Array(a) => a.get(k.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(cur)
}

/// Explain why a key that exists in the parsed TOML/YAML document cannot be
/// edited in place when the line-based locator did not find a plain scalar line.
fn uneditable_reason(format: Format, keys: &[String], val: &Value) -> String {
    let what = join_segments(keys);
    match (format, val) {
        (Format::Toml, Value::Record(_)) => {
            format!("`{what}` is a table or inline table, not a single scalar value")
        }
        (Format::Toml, Value::Array(_)) => {
            format!("`{what}` is an array, not a single scalar value")
        }
        (Format::Toml, _) => {
            format!(
                "`{what}` is inside an inline table or array, which config_edit cannot edit in place"
            )
        }
        (Format::Yaml, Value::Record(_)) => {
            format!(
                "`{what}` is a mapping (or comes from a flow collection or merged mapping), not a single scalar value"
            )
        }
        (Format::Yaml, Value::Array(_)) => {
            format!(
                "`{what}` is a list (or comes from a flow collection or merged mapping), not a single scalar value"
            )
        }
        (Format::Yaml, _) => {
            format!(
                "`{what}` exists inside a flow collection, merged mapping, or alias, which config_edit cannot edit in place"
            )
        }
        (Format::Json, _) => {
            format!("`{what}` exists in the document, but config_edit cannot edit it in place")
        }
    }
}

/// Why a JSON array index segment failed to select an element.
#[derive(Debug, PartialEq, Eq)]
pub enum JsonIndexError {
    /// A canonical non-negative integer index that is `>= len`.
    OutOfBounds,
    /// A negative integer index (JSON array indices start at 0).
    Negative,
    /// A non-integer or non-canonical segment (e.g. `foo`, `01`).
    NotInteger,
}

/// Why a key path that `edit` called `NotFound` is not editable: the value is
/// there but cannot be edited in place, a list index is out of bounds or
/// invalid, it is probably a typo or missing key near existing key paths, or
/// nothing more is known.
#[derive(Debug, PartialEq)]
pub enum Missing {
    /// The key exists in the parsed document (for example inside a YAML flow
    /// collection, a TOML inline table, or a YAML merge/alias), so it is not
    /// missing — it simply cannot be edited in place.
    UneditableInPlace(String),
    /// A JSON array index failed to select an element of `array`.
    JsonArrayIndex {
        /// Key path to the array (empty when the document root is an array).
        array: String,
        /// The failing path segment.
        segment: String,
        /// Number of elements currently in the array.
        len: usize,
        /// Why the segment failed.
        kind: JsonIndexError,
        /// Suggested valid paths when the caller omitted an index (e.g.
        /// `servers.host` -> `servers.0.host`) or used a non-canonical index.
        did_you_mean: Vec<String>,
    },
    /// Nearest existing key paths (or editable keys in a reached object).
    Typo(Vec<String>),
    Plain,
}

/// Split `name[3]` segments into `name`, `3` (for diagnosis only).
fn expand_indices(keys: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for k in keys {
        if let Some(open) = k.find('[') {
            if k.ends_with(']') && open > 0 {
                out.push(k[..open].to_string());
                for part in k[open + 1..k.len() - 1].split("][") {
                    out.push(part.to_string());
                }
                continue;
            }
        }
        out.push(k.clone());
    }
    out
}

fn format_segment(seg: &str) -> String {
    if seg.contains('.') || seg.contains('"') || seg.contains('\'') {
        serde_json::to_string(seg).unwrap_or_else(|_| seg.to_string())
    } else {
        seg.to_string()
    }
}

fn join_segments(segs: &[String]) -> String {
    segs.iter()
        .map(|s| format_segment(s))
        .collect::<Vec<_>>()
        .join(".")
}

fn canonical_index(seg: &str) -> Option<usize> {
    seg.parse::<usize>()
        .ok()
        .filter(|idx| idx.to_string() == seg)
}

fn json_get_in<'a>(doc: &'a Value, keys: &[String]) -> Option<&'a Value> {
    let mut cur = doc;
    for k in keys {
        cur = match cur {
            Value::Record(r) => r.get(k)?,
            Value::Array(a) => a.get(canonical_index(k)?)?,
            _ => return None,
        };
    }
    Some(cur)
}

const MAX_LEAF_PATHS: usize = 4096;

fn leaf_paths(v: &Value, prefix: &str, include_arrays: bool, out: &mut Vec<String>) {
    if out.len() >= MAX_LEAF_PATHS {
        return;
    }
    match v {
        Value::Record(r) => {
            for (k, child) in r {
                if out.len() >= MAX_LEAF_PATHS {
                    break;
                }
                let seg = format_segment(k);
                let p = if prefix.is_empty() {
                    seg
                } else {
                    format!("{prefix}.{seg}")
                };
                out.push(p.clone());
                leaf_paths(child, &p, include_arrays, out);
            }
        }
        Value::Array(a) if include_arrays => {
            for (i, child) in a.iter().enumerate() {
                if out.len() >= MAX_LEAF_PATHS {
                    break;
                }
                let p = if prefix.is_empty() {
                    i.to_string()
                } else {
                    format!("{prefix}.{i}")
                };
                out.push(p.clone());
                leaf_paths(child, &p, include_arrays, out);
            }
        }
        _ => {}
    }
}

fn scalar_paths(
    v: &Value,
    prefix: &str,
    include_arrays: bool,
    limit: usize,
    out: &mut Vec<String>,
) {
    if out.len() >= limit {
        return;
    }
    match v {
        Value::Record(r) => {
            for (k, child) in r {
                if out.len() >= limit {
                    break;
                }
                let seg = format_segment(k);
                let p = if prefix.is_empty() {
                    seg
                } else {
                    format!("{prefix}.{seg}")
                };
                scalar_paths(child, &p, include_arrays, limit, out);
            }
        }
        Value::Array(a) if include_arrays => {
            for (i, child) in a.iter().enumerate() {
                if out.len() >= limit {
                    break;
                }
                let p = if prefix.is_empty() {
                    i.to_string()
                } else {
                    format!("{prefix}.{i}")
                };
                scalar_paths(child, &p, include_arrays, limit, out);
            }
        }
        _ => {
            if !prefix.is_empty() {
                out.push(prefix.to_string());
            }
        }
    }
}

fn explain_missing_json(doc: &Value, keys: &[String], allow_expand: bool) -> Missing {
    let mut cur = doc;
    let mut stopped_at: Option<(usize, Option<&std::collections::BTreeMap<String, Value>>)> = None;
    for (i, k) in keys.iter().enumerate() {
        match cur {
            Value::Record(r) => match r.get(k) {
                Some(next) => cur = next,
                None => {
                    stopped_at = Some((i, Some(r)));
                    break;
                }
            },
            Value::Array(a) => {
                if let Some(idx) = canonical_index(k) {
                    if let Some(next) = a.get(idx) {
                        cur = next;
                        continue;
                    }
                    return Missing::JsonArrayIndex {
                        array: join_segments(&keys[..i]),
                        segment: k.clone(),
                        len: a.len(),
                        kind: JsonIndexError::OutOfBounds,
                        did_you_mean: Vec::new(),
                    };
                }
                let array = join_segments(&keys[..i]);
                let mut did_you_mean = Vec::new();
                let kind = if k.parse::<i64>().is_ok_and(|n| n < 0) {
                    JsonIndexError::Negative
                } else {
                    let trimmed = k.strip_prefix('+').unwrap_or(k);
                    if let Ok(idx) = trimmed.parse::<usize>() {
                        if idx < a.len() {
                            let mut fixed = keys.to_vec();
                            fixed[i] = idx.to_string();
                            if json_get_in(doc, &fixed).is_some() {
                                did_you_mean.push(join_segments(&fixed));
                            }
                        }
                    } else if let Some(first) = a.first() {
                        // Caller omitted the index, e.g. `servers.host` -> `servers.0.host`.
                        if json_get_in(first, &keys[i..]).is_some() {
                            let mut with_zero = keys[..i].to_vec();
                            with_zero.push("0".to_string());
                            with_zero.extend_from_slice(&keys[i..]);
                            did_you_mean.push(join_segments(&with_zero));
                        }
                    }
                    JsonIndexError::NotInteger
                };
                return Missing::JsonArrayIndex {
                    array,
                    segment: k.clone(),
                    len: a.len(),
                    kind,
                    did_you_mean,
                };
            }
            _ => {
                stopped_at = Some((i, None));
                break;
            }
        }
    }

    // If the caller wrote bracket syntax (`servers[0].host`), prefer the dotted
    // JSON path (`servers.0.host`) or diagnose the expanded index path.
    if allow_expand {
        let expanded = expand_indices(keys);
        if expanded != keys {
            if json_get_in(doc, &expanded).is_some() {
                return Missing::Typo(vec![join_segments(&expanded)]);
            }
            if stopped_at.is_some_and(|(i, _)| keys[i].contains('[')) {
                return explain_missing_json(doc, &expanded, false);
            }
        }
    }

    let requested = join_segments(keys);
    let mut paths = Vec::new();
    leaf_paths(doc, "", true, &mut paths);
    let near = crate::builtins::nearest_names(
        &requested,
        paths.iter().map(String::as_str).filter(|p| *p != requested),
    );
    if !near.is_empty() {
        return Missing::Typo(near);
    }

    if let Some((i, parent_rec)) = stopped_at {
        let prefix = join_segments(&keys[..i]);
        if let Some(r) = parent_rec {
            let near_seg = crate::builtins::nearest_names(&keys[i], r.keys().map(String::as_str));
            if !near_seg.is_empty() {
                let qualified: Vec<String> = near_seg
                    .into_iter()
                    .map(|k| {
                        let seg = format_segment(&k);
                        if prefix.is_empty() {
                            seg
                        } else {
                            format!("{prefix}.{seg}")
                        }
                    })
                    .collect();
                return Missing::Typo(qualified);
            }
            if i > 0 {
                let mut available = Vec::new();
                scalar_paths(cur, &prefix, true, 3, &mut available);
                if available.is_empty() {
                    for k in r.keys().take(3) {
                        available.push(format!("{prefix}.{}", format_segment(k)));
                    }
                }
                if !available.is_empty() {
                    return Missing::Typo(available);
                }
            }
        } else if !prefix.is_empty() {
            return Missing::Typo(vec![prefix]);
        }
    }

    Missing::Plain
}

/// Explain a `NotFound`: read the document and say whether the path names a
/// value that cannot be edited in place (TOML/YAML), misses a list index, or
/// which existing key paths it nearly spells. A list item is named by its
/// index, counted from 0 (`deps.0.v`), in every format.
pub fn explain_missing(text: &str, format: Format, keys: &[String]) -> Missing {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let Ok(doc) = parse(text, format) else {
        return Missing::Plain;
    };
    if format != Format::Json {
        if let Some(val) = json_get_in(&doc, keys) {
            return Missing::UneditableInPlace(uneditable_reason(format, keys, val));
        }
    }
    explain_missing_json(&doc, keys, true)
}

/// Parse a document of `format` as a Value.
fn parse(text: &str, format: Format) -> Result<Value, String> {
    match format {
        Format::Toml => toml::from_str::<toml::Value>(text)
            .map(crate::plugins::toml_to_value)
            .map_err(|e| e.message().to_string()),
        Format::Yaml => crate::yaml::parse(text).map_err(|e| e.to_string()),
        Format::Json => serde_json::from_str::<serde_json::Value>(text)
            .map(|j| json_value(&j))
            .map_err(|e| e.to_string()),
    }
}

fn json_value(j: &serde_json::Value) -> Value {
    match j {
        serde_json::Value::Null => Value::Null,
        serde_json::Value::Bool(b) => Value::Bool(*b),
        serde_json::Value::Number(n) => match n.as_i64() {
            Some(i) => Value::Int(i),
            None => Value::Float(n.as_f64().unwrap_or(f64::NAN)),
        },
        serde_json::Value::String(s) => Value::Str(s.clone()),
        serde_json::Value::Array(a) => Value::Array(a.iter().map(json_value).collect()),
        serde_json::Value::Object(o) => {
            Value::Record(o.iter().map(|(k, v)| (k.clone(), json_value(v))).collect())
        }
    }
}

/// Replace `text[start..end]` with `with`, then check that the result parses
/// to the old document with only `keys` changed to `value`.
fn splice_checked(
    text: &str,
    format: Format,
    before: Value,
    keys: &[String],
    value: &Value,
    span: (usize, usize),
    with: &str,
) -> Result<Edited, EditError> {
    let old = get_in(&before, keys)
        .cloned()
        .ok_or_else(|| EditError::NotFound(keys.join(".")))?;
    let mut new_text = String::with_capacity(text.len() + with.len());
    new_text.push_str(&text[..span.0]);
    new_text.push_str(with);
    new_text.push_str(&text[span.1..]);
    let after = parse(&new_text, format).map_err(|e| {
        EditError::Mismatch(format!(
            "the edited text does not parse ({e}); nothing was written"
        ))
    })?;
    let mut expected = before;
    set_in(&mut expected, keys, value.clone())
        .ok_or_else(|| EditError::NotFound(keys.join(".")))?;
    if after != expected {
        // The key does not hold the new value: the text does not say what was
        // asked (E_BAD_VALUE). It does, but another value moved with it: the
        // value is shared through an anchor or a merge (E_BAD_STATE).
        if get_in(&after, keys) != Some(value) {
            return Err(EditError::Mismatch(format!(
                "the edited text reads back as {}, not the new value; nothing was written",
                get_in(&after, keys)
                    .map(|v| v.to_display_string())
                    .unwrap_or_else(|| "no value".to_string())
            )));
        }
        return Err(EditError::Unsafe(
            "the edit would change more than that one value (the value is shared through an              anchor or merge, or is written in a form this edit does not keep); nothing was              written"
                .to_string(),
        ));
    }
    Ok(Edited {
        text: new_text,
        old,
    })
}

// ── TOML ────────────────────────────────────────────────────────────────

/// The keys of a TOML key expression (`a."b.c".d`), with the byte length of
/// the expression, or `None` when it is not one.
fn toml_keys(s: &str) -> Option<(Vec<String>, usize)> {
    let b = s.as_bytes();
    let mut i = 0;
    let mut keys = Vec::new();
    loop {
        while i < b.len() && (b[i] == b' ' || b[i] == b'\t') {
            i += 1;
        }
        let start = i;
        match b.get(i)? {
            b'"' => {
                i += 1;
                let mut key = String::new();
                loop {
                    match b.get(i)? {
                        b'"' => break,
                        b'\\' => {
                            let esc = s.get(i..)?;
                            let (ch, used) = toml_escape(esc)?;
                            key.push(ch);
                            i += used;
                            continue;
                        }
                        _ => {
                            let c = s[i..].chars().next()?;
                            key.push(c);
                            i += c.len_utf8();
                            continue;
                        }
                    }
                }
                i += 1;
                keys.push(key);
            }
            b'\'' => {
                i += 1;
                let close = s[i..].find('\'')?;
                keys.push(s[i..i + close].to_string());
                i += close + 1;
            }
            _ => {
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'-')
                {
                    i += 1;
                }
                if i == start {
                    return None;
                }
                keys.push(s[start..i].to_string());
            }
        }
        let mut j = i;
        while j < b.len() && (b[j] == b' ' || b[j] == b'\t') {
            j += 1;
        }
        if b.get(j) == Some(&b'.') {
            i = j + 1;
            continue;
        }
        return Some((keys, i));
    }
}

/// One escape of a TOML basic string at the start of `s` (which starts with a
/// backslash): the character and how many bytes it took.
fn toml_escape(s: &str) -> Option<(char, usize)> {
    let b = s.as_bytes();
    let c = match b.get(1)? {
        b'"' => '"',
        b'\\' => '\\',
        b'n' => '\n',
        b't' => '\t',
        b'r' => '\r',
        b'b' => '\u{8}',
        b'f' => '\u{c}',
        b'e' => '\u{1b}',
        b'u' => {
            let hex = s.get(2..6)?;
            return Some((char::from_u32(u32::from_str_radix(hex, 16).ok()?)?, 6));
        }
        b'U' => {
            let hex = s.get(2..10)?;
            return Some((char::from_u32(u32::from_str_radix(hex, 16).ok()?)?, 10));
        }
        _ => return None,
    };
    Some((c, 2))
}

/// The end of a TOML basic (`"`) or literal (`'`) one-line string starting at
/// `s[0]`, as a byte offset past its closing quote.
fn string_end(s: &str, quote: u8) -> Option<usize> {
    let b = s.as_bytes();
    let mut i = 1;
    while i < b.len() {
        match b[i] {
            b'\\' if quote == b'"' => i += 2,
            c if c == quote => return Some(i + 1),
            b'\n' => return None,
            _ => i += 1,
        }
    }
    None
}

/// Whether `line` (outside any string) opens more brackets than it closes,
/// or opens a multi-line string it does not close: the value goes on to the
/// next line.
fn toml_continues(rest: &str, depth: &mut i32, in_ml: &mut Option<&'static str>) {
    let b = rest.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if let Some(close) = *in_ml {
            if rest[i..].starts_with(close) {
                *in_ml = None;
                i += 3;
            } else {
                i += if b[i] == b'\\' && close == "\"\"\"" {
                    2
                } else {
                    1
                };
            }
            continue;
        }
        if rest[i..].starts_with("\"\"\"") {
            *in_ml = Some("\"\"\"");
            i += 3;
            continue;
        }
        if rest[i..].starts_with("'''") {
            *in_ml = Some("'''");
            i += 3;
            continue;
        }
        match b[i] {
            b'"' | b'\'' => match string_end(&rest[i..], b[i]) {
                Some(n) => i += n,
                None => return,
            },
            b'#' => return,
            b'[' | b'{' => {
                *depth += 1;
                i += 1;
            }
            b']' | b'}' => {
                *depth -= 1;
                i += 1;
            }
            _ => i += 1,
        }
    }
}

fn toml_edit_value(
    text: &str,
    before: Value,
    keys: &[String],
    value: &Value,
) -> Result<Edited, EditError> {
    let mut table: Vec<String> = Vec::new();
    // How many elements each array of tables (`[[a]]`) has had so far, by its
    // path with the index of each enclosing element (`a.0.b`): a key path names
    // an element by its index, counted from 0.
    let mut aot: std::collections::HashMap<Vec<String>, usize> = std::collections::HashMap::new();
    // A table header's keys as a path: after the name of an array of tables,
    // the index of its latest element (`[a.b]` after `[[a]]` is `a.N.b`).
    let resolve = |aot: &std::collections::HashMap<Vec<String>, usize>, keys: Vec<String>| {
        let mut path = Vec::new();
        for k in keys {
            path.push(k);
            if let Some(n) = aot.get(&path) {
                path.push(n.saturating_sub(1).to_string());
            }
        }
        path
    };
    let mut depth = 0i32;
    let mut in_ml: Option<&'static str> = None;
    let mut found: Option<(usize, usize, String)> = None;
    let mut offset = 0usize;
    for raw in text.split_inclusive('\n') {
        let line_start = offset;
        offset += raw.len();
        let line = raw.trim_end_matches(['\n', '\r']);
        if depth > 0 || in_ml.is_some() {
            toml_continues(line, &mut depth, &mut in_ml);
            continue;
        }
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(h) = trimmed.strip_prefix("[[") {
            if let Some((mut k, _)) = toml_keys(h) {
                let last = k.pop().unwrap_or_default();
                let mut path = resolve(&aot, k);
                path.push(last);
                let n = aot.entry(path.clone()).or_insert(0);
                *n += 1;
                path.push((*n - 1).to_string());
                table = path;
            }
            continue;
        }
        if let Some(h) = trimmed.strip_prefix('[') {
            table = resolve(&aot, toml_keys(h).map(|(k, _)| k).unwrap_or_default());
            continue;
        }
        let Some((key, used)) = toml_keys(trimmed) else {
            continue;
        };
        let after_key = &trimmed[used..];
        let Some(eq) = after_key.trim_start().strip_prefix('=') else {
            continue;
        };
        let value_text = eq.trim_start();
        // `value_text` is the end of `line`, so it starts where the rest is cut.
        let value_at = line_start + (line.len() - value_text.len());
        let mut full = table.clone();
        full.extend(key);
        if full == keys {
            let vb = value_text.as_bytes();
            let len = match vb.first() {
                _ if value_text.starts_with("\"\"\"") || value_text.starts_with("'''") => {
                    return Err(EditError::Unsafe(format!(
                        "`{}` is a multi-line string, which config_edit does not rewrite",
                        keys.join(".")
                    )))
                }
                Some(b'[') | Some(b'{') => {
                    return Err(EditError::Unsafe(format!(
                        "`{}` is an array or inline table, not a single value",
                        keys.join(".")
                    )))
                }
                Some(q @ (b'"' | b'\'')) => string_end(value_text, *q).ok_or_else(|| {
                    EditError::Unsafe(format!(
                        "the string of `{}` is not closed on its line",
                        keys.join(".")
                    ))
                })?,
                Some(_) => value_text
                    .find(['#', '\r'])
                    .unwrap_or(value_text.len())
                    .min(value_text.len()),
                None => 0,
            };
            let token = value_text[..len].trim_end();
            found = Some((value_at, value_at + token.len(), token.to_string()));
        }
        toml_continues(value_text, &mut depth, &mut in_ml);
    }
    let Some((start, end, token)) = found else {
        if let Some(val) = json_get_in(&before, keys) {
            return Err(EditError::Unsafe(uneditable_reason(
                Format::Toml,
                keys,
                val,
            )));
        }
        return Err(EditError::NotFound(keys.join(".")));
    };
    let with = match value {
        Value::Str(s) => {
            if token.starts_with('\'')
                && !s.contains('\'')
                && !s.contains('\n')
                && !s.contains('\r')
            {
                format!("'{s}'")
            } else {
                serde_json::to_string(s).unwrap_or_default()
            }
        }
        Value::Int(n) => n.to_string(),
        Value::Float(f) => format!("{f:?}"),
        Value::Bool(b) => b.to_string(),
        _ => unreachable!("checked in edit()"),
    };
    splice_checked(text, Format::Toml, before, keys, value, (start, end), &with)
}

// ── YAML ────────────────────────────────────────────────────────────────

/// The key and the rest of a `key: value` line (after the indent), or `None`.
fn yaml_key(s: &str) -> Option<(String, &str)> {
    let (key, rest) = match s.as_bytes().first()? {
        b'"' => {
            let end = string_end(s, b'"')?;
            let key: String = serde_json::from_str(&s[..end]).ok()?;
            (key, &s[end..])
        }
        b'\'' => {
            let mut i = 1;
            let b = s.as_bytes();
            loop {
                match b.get(i)? {
                    b'\'' if b.get(i + 1) == Some(&b'\'') => i += 2,
                    b'\'' => break,
                    _ => i += 1,
                }
            }
            (s[1..i].replace("''", "'"), &s[i + 1..])
        }
        b'-' | b'#' | b'[' | b'{' | b'&' | b'*' | b'!' | b'|' | b'>' | b'%' | b'@' | b'`' => {
            return None
        }
        _ => {
            // A plain key ends at the first `: ` (or `:` at the end).
            let mut idx = None;
            for (i, _) in s.match_indices(':') {
                let next = s[i + 1..].chars().next();
                if next.is_none() || next == Some(' ') || next == Some('\t') {
                    idx = Some(i);
                    break;
                }
            }
            let i = idx?;
            (s[..i].trim_end().to_string(), &s[i..])
        }
    };
    let rest = rest.trim_start_matches([' ', '\t']);
    let rest = rest.strip_prefix(':')?;
    if !(rest.is_empty() || rest.starts_with([' ', '\t'])) {
        return None;
    }
    Some((key, rest))
}

/// Plain text that YAML reads back as the String `s`.
fn yaml_plain_ok(s: &str) -> bool {
    // The writer of to_yaml quotes what a YAML 1.1 or 1.2 consumer would read
    // differently or reject (`@x`, `%x`, a lone `-`, `yes`, a date); this
    // reader is more lenient, so its own re-read alone is not enough.
    if crate::yaml::needs_quoting(s) {
        return false;
    }
    match crate::yaml::parse(&format!("k: {s}\n")) {
        Ok(Value::Record(r)) => r.get("k") == Some(&Value::Str(s.to_string())),
        _ => false,
    }
}

fn yaml_edit_value(
    text: &str,
    before: Value,
    keys: &[String],
    value: &Value,
) -> Result<Edited, EditError> {
    // The open entries above the line: their column, their key (or the index
    // of a sequence item), and whether they are an item.
    let mut stack: Vec<(usize, String, bool)> = Vec::new();
    let mut found: Option<(usize, usize, String, usize)> = None;
    let mut offset = 0usize;
    let mut seen_content = false;
    // The indent of a block scalar being skipped, and of the key that opened it.
    let mut block_of: Option<usize> = None;
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    for (n, raw) in lines.iter().enumerate() {
        let line_start = offset;
        offset += raw.len();
        let line = raw.trim_end_matches(['\n', '\r']);
        let trimmed = line.trim_start_matches(' ');
        let indent = line.len() - trimmed.len();
        if let Some(owner) = block_of {
            if trimmed.is_empty() || indent > owner {
                continue;
            }
            block_of = None;
        }
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('\t') {
            return Err(EditError::Unsafe("the file indents with a tab".to_string()));
        }
        // A directive (`%YAML 1.2`, `%TAG ...`) before the first document is
        // no content: the `---` after it starts the one document.
        if !seen_content && line.starts_with('%') {
            continue;
        }
        if line == "---"
            || line.starts_with("--- ")
            || line.starts_with("---\t")
            || line == "..."
            || line.starts_with("... ")
            || line.starts_with("...\t")
        {
            // A marker after the content starts another document only when
            // content follows it: on its own line (`--- x`) or below it. An
            // end marker (`...`) or a `---` with only comments and blank
            // lines after it closes the one document the reader sees.
            if seen_content {
                let own = line[3..].trim_start_matches([' ', '\t']);
                let more_here = !own.is_empty() && !own.starts_with('#');
                let more_below = lines[n + 1..].iter().any(|l| {
                    let t = l.trim_end_matches(['\n', '\r']).trim();
                    !t.is_empty() && !t.starts_with('#') && t != "---" && t != "..."
                });
                if more_here || more_below {
                    return Err(EditError::Unsafe(
                        "the file holds several YAML documents".to_string(),
                    ));
                }
            }
            continue;
        }
        seen_content = true;
        let dash = trimmed == "-" || trimmed.starts_with("- ");
        // Close the entries this line ends: deeper ones, and one at its own
        // indent, except the key that a sequence at that indent belongs to
        // (`a:` then `- 1`). A dash line after an item at its indent is the
        // next item of that sequence.
        let mut index = 0usize;
        while let Some((i, seg, item)) = stack.last() {
            if *i > indent || (*i == indent && !dash) {
                stack.pop();
            } else if *i == indent && *item {
                index = seg.parse::<usize>().map_or(0, |n| n + 1);
                stack.pop();
                break;
            } else {
                break;
            }
        }
        // The node text of this line and its column: after the dashes of a
        // sequence item (`- - x` is an item of an item), each item counted
        // from 0 in its sequence.
        let mut col = indent;
        let mut rest = trimmed;
        let mut owner = indent;
        if dash {
            loop {
                stack.push((col, index.to_string(), true));
                owner = col;
                let after = rest[1..].trim_start_matches(' ');
                col += rest.len() - after.len();
                rest = after;
                if rest == "-" || rest.starts_with("- ") {
                    index = 0;
                    continue;
                }
                break;
            }
            if rest.is_empty() || rest.starts_with('#') {
                // An item with nothing on its line (`-` then a nested node, or
                // an empty item) is not a value that can be set in place.
                let path: Vec<&String> = stack.iter().map(|(_, k, _)| k).collect();
                if path.len() == keys.len() && path.iter().zip(keys).all(|(a, b)| *a == b) {
                    return Err(EditError::Unsafe(format!(
                        "`{}` has no value on its line (a mapping, a list or an empty value)",
                        keys.join(".")
                    )));
                }
                continue;
            }
        }
        let value_text = match yaml_key(rest) {
            Some((key, after_key)) => {
                stack.push((col, key, false));
                owner = col;
                after_key.trim_start_matches([' ', '\t'])
            }
            // A scalar item (`- x`); any other line holds nothing to edit.
            None if dash => rest,
            None => continue,
        };
        if value_text.starts_with('|') || value_text.starts_with('>') {
            block_of = Some(owner);
        }
        let path: Vec<&String> = stack.iter().map(|(_, k, _)| k).collect();
        if path.len() != keys.len() || path.iter().zip(keys).any(|(a, b)| *a != b) {
            continue;
        }
        let what = keys.join(".");
        let refuse = |why: &str| Err(EditError::Unsafe(format!("`{what}` {why}")));
        let first = value_text.as_bytes().first().copied();
        let len = match first {
            None | Some(b'#') => {
                return refuse("has no value on its line (a mapping, a list or an empty value)")
            }
            Some(b'|') | Some(b'>') => {
                return refuse("is a block scalar (| or >), which config_edit does not rewrite")
            }
            Some(b'&') => return refuse("carries an anchor (&), so other values may share it"),
            Some(b'*') => return refuse("is an alias (*) of another value"),
            Some(b'!') => return refuse("carries a tag (!)"),
            Some(b'[') | Some(b'{') => {
                return refuse("is a flow collection ([...] or {...}), not a single value")
            }
            Some(b'"') => match string_end(value_text, b'"') {
                Some(e) => e,
                None => return refuse("is a quoted string that goes on to the next line"),
            },
            Some(b'\'') => {
                let b = value_text.as_bytes();
                let mut i = 1;
                loop {
                    match b.get(i) {
                        None => return refuse("is a quoted string that goes on to the next line"),
                        Some(b'\'') if b.get(i + 1) == Some(&b'\'') => i += 2,
                        Some(b'\'') => break i + 1,
                        Some(_) => i += 1,
                    }
                }
            }
            Some(_) => value_text
                .find(" #")
                .or_else(|| value_text.find("\t#"))
                .unwrap_or(value_text.len()),
        };
        // A plain scalar that goes on to lines indented past its mapping or
        // sequence is multi-line.
        if !matches!(first, Some(b'"') | Some(b'\'')) {
            let next = lines[n + 1..]
                .iter()
                .map(|l| l.trim_end_matches(['\n', '\r']))
                .find(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'));
            if let Some(next) = next {
                let ni = next.len() - next.trim_start_matches(' ').len();
                if ni > owner && yaml_key(next.trim_start()).is_none() {
                    return refuse("is a plain scalar written over several lines");
                }
            }
        }
        let token = value_text[..len].trim_end();
        let at = line_start + (line.len() - value_text.len());
        found = Some((at, at + token.len(), token.to_string(), indent));
    }
    let Some((start, end, token, _)) = found else {
        if let Some(val) = json_get_in(&before, keys) {
            return Err(EditError::Unsafe(uneditable_reason(
                Format::Yaml,
                keys,
                val,
            )));
        }
        return Err(EditError::NotFound(keys.join(".")));
    };
    let with = match value {
        Value::Str(s) => {
            if token.starts_with('\'')
                && !s
                    .chars()
                    .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
            {
                format!("'{}'", s.replace('\'', "''"))
            } else if token.starts_with('"') || !yaml_plain_ok(s) {
                crate::yaml::quote_double(s)
            } else {
                s.clone()
            }
        }
        Value::Int(n) => n.to_string(),
        Value::Float(f) => crate::yaml::float_text(*f),
        Value::Bool(b) => b.to_string(),
        Value::Null => "null".to_string(),
        _ => unreachable!("checked in edit()"),
    };
    splice_checked(text, Format::Yaml, before, keys, value, (start, end), &with)
}

// ── JSON ────────────────────────────────────────────────────────────────

struct JsonScan<'a> {
    b: &'a [u8],
    keys: &'a [String],
    found: Option<(usize, usize, u8)>,
}

impl JsonScan<'_> {
    fn ws(&self, mut i: usize) -> usize {
        while i < self.b.len() && matches!(self.b[i], b' ' | b'\t' | b'\n' | b'\r') {
            i += 1;
        }
        i
    }

    fn string(&self, i: usize) -> Option<usize> {
        let mut j = i + 1;
        while j < self.b.len() {
            match self.b[j] {
                b'\\' => j += 2,
                b'"' => return Some(j + 1),
                _ => j += 1,
            }
        }
        None
    }

    /// Scan the value at `i`; `depth` keys of the path matched so far when
    /// `on_path`. Returns the offset past it.
    fn value(&mut self, i: usize, depth: usize, on_path: bool) -> Option<usize> {
        let i = self.ws(i);
        let first = *self.b.get(i)?;
        let end = match first {
            b'{' => {
                let mut j = self.ws(i + 1);
                if self.b.get(j) == Some(&b'}') {
                    return Some(j + 1);
                }
                loop {
                    let ks = self.ws(j);
                    let ke = self.string(ks)?;
                    let key: String = serde_json::from_slice(&self.b[ks..ke]).ok()?;
                    j = self.ws(ke);
                    if self.b.get(j) != Some(&b':') {
                        return None;
                    }
                    let here = on_path && self.keys.get(depth) == Some(&key);
                    j = self.value(j + 1, depth + 1, here)?;
                    j = self.ws(j);
                    match self.b.get(j)? {
                        b',' => j += 1,
                        b'}' => break j + 1,
                        _ => return None,
                    }
                }
            }
            b'[' => {
                let mut j = self.ws(i + 1);
                if self.b.get(j) == Some(&b']') {
                    return Some(j + 1);
                }
                let mut idx = 0usize;
                loop {
                    let here = on_path && self.keys.get(depth) == Some(&idx.to_string());
                    j = self.value(j, depth + 1, here)?;
                    j = self.ws(j);
                    idx += 1;
                    match self.b.get(j)? {
                        b',' => j += 1,
                        b']' => break j + 1,
                        _ => return None,
                    }
                }
            }
            b'"' => self.string(i)?,
            _ => {
                let mut j = i;
                while j < self.b.len()
                    && !matches!(self.b[j], b',' | b'}' | b']' | b' ' | b'\t' | b'\n' | b'\r')
                {
                    j += 1;
                }
                j
            }
        };
        if on_path && depth == self.keys.len() {
            self.found = Some((i, end, first));
        }
        Some(end)
    }
}

/// The byte span of the JSON value at `keys` in `text` (object keys and array
/// indexes), or `None` when the text is not JSON or the path is not there.
pub fn json_span(text: &str, keys: &[String]) -> Option<(usize, usize)> {
    let mut scan = JsonScan {
        b: text.as_bytes(),
        keys,
        found: None,
    };
    scan.value(0, 0, true)?;
    scan.found.map(|(s, e, _)| (s, e))
}

fn json_edit_value(
    text: &str,
    before: Value,
    keys: &[String],
    value: &Value,
) -> Result<Edited, EditError> {
    let mut scan = JsonScan {
        b: text.as_bytes(),
        keys,
        found: None,
    };
    if scan.value(0, 0, true).is_none() {
        return Err(EditError::Parse("the text is not JSON".to_string()));
    }
    let Some((s, e, first)) = scan.found else {
        return Err(EditError::NotFound(keys.join(".")));
    };
    if matches!(first, b'{' | b'[') {
        return Err(EditError::Unsafe(format!(
            "`{}` is an object or array, not a single value",
            keys.join(".")
        )));
    }
    let with = match value {
        Value::Str(s) => serde_json::to_string(s).unwrap_or_default(),
        Value::Int(n) => n.to_string(),
        Value::Float(f) => format!("{f:?}"),
        Value::Bool(b) => b.to_string(),
        Value::Null => "null".to_string(),
        _ => unreachable!("checked in edit()"),
    };
    splice_checked(text, Format::Json, before, keys, value, (s, e), &with)
}

/// A unified-style diff of the lines that differ between `old` and `new`.
pub fn diff(path: &str, old: &str, new: &str) -> String {
    let a: Vec<&str> = old.split_inclusive('\n').collect();
    let b: Vec<&str> = new.split_inclusive('\n').collect();
    let mut head = 0;
    while head < a.len() && head < b.len() && a[head] == b[head] {
        head += 1;
    }
    if head == a.len() && head == b.len() {
        return String::new();
    }
    let mut tail = 0;
    while tail < a.len() - head
        && tail < b.len() - head
        && a[a.len() - 1 - tail] == b[b.len() - 1 - tail]
    {
        tail += 1;
    }
    let line = |l: &str| l.trim_end_matches(['\n', '\r']).to_string();
    let mut out = format!("--- {path}\n+++ {path}\n@@ line {} @@\n", head + 1);
    for l in &a[head..a.len() - tail] {
        out.push_str(&format!("-{}\n", line(l)));
    }
    for l in &b[head..b.len() - tail] {
        out.push_str(&format!("+{}\n", line(l)));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(k: &str) -> Vec<String> {
        split_key(k).unwrap()
    }

    #[test]
    fn toml_keeps_comments_and_other_pins() {
        let t = "# top\n[package]\nname = \"x\" # n\nversion = \"1.0.0\" # bump me\n\n[dependencies]\nfoo = { version = \"1.0.0\" }\nbar = \"1.0.0\"\n";
        let e = edit(
            t,
            Format::Toml,
            &keys("package.version"),
            &Value::Str("1.1.0".into()),
        )
        .unwrap();
        assert_eq!(
            e.text,
            t.replace(
                "version = \"1.0.0\" # bump me",
                "version = \"1.1.0\" # bump me"
            )
        );
        assert_eq!(e.old, Value::Str("1.0.0".into()));
    }

    #[test]
    fn toml_dotted_and_crlf() {
        let t = "[tool.poetry]\r\nversion = '0.1.0'\r\n[project]\r\nversion=\"2\"\r\n";
        let e = edit(
            t,
            Format::Toml,
            &keys("tool.poetry.version"),
            &Value::Str("0.2.0".into()),
        )
        .unwrap();
        assert_eq!(
            e.text,
            "[tool.poetry]\r\nversion = '0.2.0'\r\n[project]\r\nversion=\"2\"\r\n"
        );
        let e = edit(
            t,
            Format::Toml,
            &keys("project.version"),
            &Value::Str("3".into()),
        )
        .unwrap();
        assert!(e.text.ends_with("version=\"3\"\r\n"), "{}", e.text);
    }

    #[test]
    fn toml_refuses_what_it_cannot_edit() {
        let t = "a = \"\"\"x\ny\"\"\"\nb = [1, 2]\n";
        assert!(matches!(
            edit(t, Format::Toml, &keys("a"), &Value::Int(1)),
            Err(EditError::Unsafe(_))
        ));
        assert!(matches!(
            edit(t, Format::Toml, &keys("b"), &Value::Int(1)),
            Err(EditError::Unsafe(_))
        ));
        assert!(matches!(
            edit(t, Format::Toml, &keys("c"), &Value::Int(1)),
            Err(EditError::NotFound(_))
        ));
    }

    #[test]
    fn yaml_keeps_quotes_and_refuses_anchors() {
        let t = "apiVersion: v2\nversion: 1.10.0 # chart\nappVersion: \"1.10.0\"\nbase: &b\n  tag: x\nprod:\n  <<: *b\n  img: |\n    a\n";
        let e = edit(
            t,
            Format::Yaml,
            &keys("version"),
            &Value::Str("1.11.0".into()),
        )
        .unwrap();
        assert!(e.text.contains("version: 1.11.0 # chart\n"));
        let e = edit(
            t,
            Format::Yaml,
            &keys("appVersion"),
            &Value::Str("1.11.0".into()),
        )
        .unwrap();
        assert!(e.text.contains("appVersion: \"1.11.0\"\n"));
        assert!(matches!(
            edit(t, Format::Yaml, &keys("base"), &Value::Int(1)),
            Err(EditError::Unsafe(_))
        ));
        assert!(matches!(
            edit(t, Format::Yaml, &keys("prod.img"), &Value::Int(1)),
            Err(EditError::Unsafe(_))
        ));
        // Shared through the anchor: prod.tag changes too.
        assert!(matches!(
            edit(t, Format::Yaml, &keys("base.tag"), &Value::Str("y".into())),
            Err(EditError::Unsafe(_))
        ));
    }

    #[test]
    fn json_edits_one_value() {
        let t =
            "{\n  \"name\": \"x\",\n  \"version\": \"1.0.0\",\n  \"deps\": {\"a\": \"1.0.0\"}\n}\n";
        let e = edit(
            t,
            Format::Json,
            &keys("version"),
            &Value::Str("1.1.0".into()),
        )
        .unwrap();
        assert_eq!(e.text, t.replacen("\"1.0.0\"", "\"1.1.0\"", 1));
        assert!(matches!(
            edit(t, Format::Json, &keys("deps"), &Value::Int(1)),
            Err(EditError::Unsafe(_))
        ));
    }

    #[test]
    fn json_explain_missing_handles_arrays_without_list_refusal() {
        let t = "{\"keywords\":[\"a\",\"b\"],\"servers\":[{\"host\":\"x\"}],\"empty\":[]}\n";
        assert_eq!(
            explain_missing(t, Format::Json, &keys("servers.0.missing_key")),
            Missing::Typo(vec!["servers.0.host".to_string()])
        );
        assert_eq!(
            explain_missing(t, Format::Json, &keys("servers.0.hoss")),
            Missing::Typo(vec!["servers.0.host".to_string()])
        );
        assert_eq!(
            explain_missing(t, Format::Json, &keys("keywords.99")),
            Missing::JsonArrayIndex {
                array: "keywords".to_string(),
                segment: "99".to_string(),
                len: 2,
                kind: JsonIndexError::OutOfBounds,
                did_you_mean: vec![],
            }
        );
        assert_eq!(
            explain_missing(t, Format::Json, &keys("keywords.-1")),
            Missing::JsonArrayIndex {
                array: "keywords".to_string(),
                segment: "-1".to_string(),
                len: 2,
                kind: JsonIndexError::Negative,
                did_you_mean: vec![],
            }
        );
        assert_eq!(
            explain_missing(t, Format::Json, &keys("keywords.foo")),
            Missing::JsonArrayIndex {
                array: "keywords".to_string(),
                segment: "foo".to_string(),
                len: 2,
                kind: JsonIndexError::NotInteger,
                did_you_mean: vec![],
            }
        );
        assert_eq!(
            explain_missing(t, Format::Json, &keys("servers.host")),
            Missing::JsonArrayIndex {
                array: "servers".to_string(),
                segment: "host".to_string(),
                len: 1,
                kind: JsonIndexError::NotInteger,
                did_you_mean: vec!["servers.0.host".to_string()],
            }
        );
        assert_eq!(
            explain_missing(t, Format::Json, &keys("servers[0].host")),
            Missing::Typo(vec!["servers.0.host".to_string()])
        );
        assert_eq!(
            explain_missing(t, Format::Json, &keys("empty.0")),
            Missing::JsonArrayIndex {
                array: "empty".to_string(),
                segment: "0".to_string(),
                len: 0,
                kind: JsonIndexError::OutOfBounds,
                did_you_mean: vec![],
            }
        );
        // YAML and TOML name list items the same way (round 88b).
        let yaml = "a:\n  - v: 1\n";
        assert_eq!(
            explain_missing(yaml, Format::Yaml, &keys("a[0].v")),
            Missing::Typo(vec!["a.0.v".to_string()])
        );
        assert!(matches!(
            explain_missing(yaml, Format::Yaml, &keys("a.3.v")),
            Missing::JsonArrayIndex {
                kind: JsonIndexError::OutOfBounds,
                len: 1,
                ..
            }
        ));
        let toml = "[project]\ndependencies = [\"a\"]\n";
        assert_eq!(
            explain_missing(toml, Format::Toml, &keys("project.dependencies[0]")),
            Missing::Typo(vec!["project.dependencies.0".to_string()])
        );
        assert!(matches!(
            explain_missing(toml, Format::Toml, &keys("project.dependencies.0")),
            Missing::UneditableInPlace(_)
        ));
    }

    #[test]
    fn list_items_are_edited_by_index_in_every_format() {
        let y = "a:\n  - v: 1 # one\n    w: x\n  - v: 2\nb:\n- s\n- - t\n  - u\n";
        let e = edit(y, Format::Yaml, &keys("a.1.v"), &Value::Int(9)).unwrap();
        assert_eq!(e.text, y.replace("v: 2", "v: 9"));
        let e = edit(y, Format::Yaml, &keys("a.0.v"), &Value::Int(7)).unwrap();
        assert_eq!(e.text, y.replace("v: 1 #", "v: 7 #"));
        let e = edit(y, Format::Yaml, &keys("b.0"), &Value::Str("S".into())).unwrap();
        assert_eq!(e.text, y.replace("- s\n", "- S\n"));
        let e = edit(y, Format::Yaml, &keys("b.1.1"), &Value::Str("U".into())).unwrap();
        assert_eq!(e.text, y.replace("- u\n", "- U\n"));
        assert!(matches!(
            edit(y, Format::Yaml, &keys("a.2.v"), &Value::Int(1)),
            Err(EditError::NotFound(_))
        ));
        let t = "[[bin]]\nname = \"a\"\n[bin.extra]\nk = 1\n\n[[bin]]\nname = \"b\"\n[bin.extra]\nk = 2\n";
        let e = edit(
            t,
            Format::Toml,
            &keys("bin.1.name"),
            &Value::Str("c".into()),
        )
        .unwrap();
        assert_eq!(e.text, t.replace("\"b\"", "\"c\""));
        let e = edit(t, Format::Toml, &keys("bin.0.extra.k"), &Value::Int(5)).unwrap();
        assert_eq!(e.text, t.replacen("k = 1", "k = 5", 1));
        let e = edit(t, Format::Toml, &keys("bin.1.extra.k"), &Value::Int(6)).unwrap();
        assert_eq!(e.text, t.replacen("k = 2", "k = 6", 1));
        let j = "{\"deps\": [{\"v\": 1}, {\"v\": 2}]}\n";
        let e = edit(j, Format::Json, &keys("deps.1.v"), &Value::Int(9)).unwrap();
        assert_eq!(e.text, j.replace("2}", "9}"));
    }

    #[test]
    fn m1_uneditable_in_place_keys_are_unsafe_and_never_self_suggest() {
        let yaml_flow = "flow: {k: 1}\n";
        assert!(matches!(
            edit(
                yaml_flow,
                Format::Yaml,
                &keys("flow.k"),
                &Value::Str("x".into())
            ),
            Err(EditError::Unsafe(_))
        ));
        assert!(matches!(
            explain_missing(yaml_flow, Format::Yaml, &keys("flow.k")),
            Missing::UneditableInPlace(_)
        ));

        let toml_inline = "inl = { a = 1, b = 2 }\n";
        assert!(matches!(
            edit(
                toml_inline,
                Format::Toml,
                &keys("inl.a"),
                &Value::Str("x".into())
            ),
            Err(EditError::Unsafe(_))
        ));
        assert!(matches!(
            explain_missing(toml_inline, Format::Toml, &keys("inl.a")),
            Missing::UneditableInPlace(_)
        ));

        let yaml_merge = "base: &b\n  x: 1\nderived:\n  <<: *b\n  y: 2\n";
        assert!(matches!(
            edit(
                yaml_merge,
                Format::Yaml,
                &keys("derived.x"),
                &Value::Int(99)
            ),
            Err(EditError::Unsafe(_))
        ));
        assert!(matches!(
            explain_missing(yaml_merge, Format::Yaml, &keys("derived.x")),
            Missing::UneditableInPlace(_)
        ));

        let toml_table = "[sec]\nx = 1\n";
        assert!(matches!(
            edit(toml_table, Format::Toml, &keys("sec"), &Value::Int(1)),
            Err(EditError::Unsafe(_))
        ));
        assert!(matches!(
            explain_missing(toml_table, Format::Toml, &keys("sec")),
            Missing::UneditableInPlace(_)
        ));
    }

    #[test]
    fn l1_invalid_syntax_returns_parse_error_before_not_found_or_unsafe() {
        let dup_toml = "[a]\n[a]\nx = 1\n";
        assert!(matches!(
            edit(dup_toml, Format::Toml, &keys("a.nope"), &Value::Int(2)),
            Err(EditError::Parse(_))
        ));
        assert!(matches!(
            edit(dup_toml, Format::Toml, &keys("a.x"), &Value::Int(2)),
            Err(EditError::Parse(_))
        ));

        let broken_toml = "a = [1, 2\n";
        assert!(matches!(
            edit(broken_toml, Format::Toml, &keys("a"), &Value::Int(2)),
            Err(EditError::Parse(_))
        ));

        let broken_yaml = "a: [1, 2\n";
        assert!(matches!(
            edit(broken_yaml, Format::Yaml, &keys("a"), &Value::Int(2)),
            Err(EditError::Parse(_))
        ));
        let tab_yaml = "a:\n\tb: 1\n";
        assert!(matches!(
            edit(tab_yaml, Format::Yaml, &keys("a.b"), &Value::Int(2)),
            Err(EditError::Parse(_))
        ));

        let bad_json = "{\"a\": tru}\n";
        assert!(matches!(
            edit(bad_json, Format::Json, &keys("b"), &Value::Int(2)),
            Err(EditError::Parse(_))
        ));

        // Valid multi-document YAML keeps its Unsafe (E_BAD_STATE) refusal.
        let multi_yaml = "a: 1\n---\nb: 2\n";
        assert!(matches!(
            edit(multi_yaml, Format::Yaml, &keys("a"), &Value::Int(2)),
            Err(EditError::Unsafe(_))
        ));
    }
}
