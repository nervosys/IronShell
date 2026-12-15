//! Private entry of passwords, tokens and keys.
//!
//! One reader serves `secret_read` (`input.secret`), `input_read_password` and
//! `ish -b`'s `read -s`. It reads from the terminal device itself (`/dev/tty`
//! on Unix, `CONIN$` on Windows), never through a child process, with echo
//! off; a guard puts the terminal back as it was when the read ends, fails,
//! panics or is stopped by a signal (Unix) or a console control event
//! (Windows). Nothing is echoed unless the caller asks for a mask character.
//!
//! Every answer is kept in a process-wide registry of user-entered secrets.
//! The output and persistence paths of the shell pass their text through
//! [`scrub_text`], [`scrub_bytes`], [`scrub_value`], [`scrub_json`] or
//! [`scrub_error`], which replace a registered secret with `[REDACTED]` in
//! every mode: the human pretty-printer included, and with
//! `IRONSHELL_REDACT=off`, which reveals only what pattern redaction hid.
//!
//! What "no trace" covers, and what it does not:
//!
//! * the hidden line never passes through the line editor, so it is in no
//!   history; a command line that holds a registered secret is saved with the
//!   secret replaced, and a line typed with a leading space is not saved;
//! * the shell's own buffers for the line are `Zeroizing`, but the terminal
//!   driver's line buffer (the kernel's tty queue, the Windows console input
//!   buffer) is outside the shell's control;
//! * the String the caller gets is an ordinary value: the interpreter copies
//!   it like any other, and those copies are not zeroized;
//! * a transformed copy (base64, reversed, split, hashed) is a different text
//!   and is not recognised; nor is anything a program the secret is given to
//!   does with it.

use std::borrow::Cow;
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, RwLock};

use anyhow::Result;
use zeroize::Zeroizing;

use crate::value::Value;

/// What a registered secret is replaced with.
pub const MARKER: &str = "[REDACTED]";

/// A registered secret of at least this many characters is replaced wherever
/// it appears inside a longer text.
pub const SUBSTRING_MIN_CHARS: usize = 6;

/// A registered secret of at least this many characters (and fewer than
/// [`SUBSTRING_MIN_CHARS`]) is replaced in text where it stands alone as a
/// word: between characters that are not letters, digits or `_` (a table
/// cell, a quoted string, `pin 4321.`). A shorter one (1 to 3 characters) is
/// replaced only where a value equals it (a whole String or number) or where
/// it is a whole line of output (`echo "$PIN"`), never inside other text, so a
/// one-character answer does not hide every `1` a script prints.
pub const WORD_MIN_CHARS: usize = 4;

/// The most secrets one process keeps.
pub const MAX_SECRETS: usize = 4096;

/// The longest secret the reader takes, in bytes.
pub const MAX_SECRET_BYTES: usize = 16 * 1024;

/// How many times an empty answer, or two answers that differ, are asked again.
const MAX_ATTEMPTS: usize = 3;

// ════════════════════════════════════════════════════════════════════════
// The registry
// ════════════════════════════════════════════════════════════════════════

struct Registered {
    /// The secret, and the other spellings the shell writes it in (the body
    /// of its JSON string, of its Rust debug string, of its quoted literal).
    forms: Vec<Zeroizing<String>>,
    /// Where in text it is replaced.
    reach: Reach,
    /// Registered by the shell from a credential file it read (round 106a,
    /// [`register_pinned`]): `secret_forget` and `secret_clear` do not remove
    /// it, since the code that asks for that is the code it is hidden from.
    pinned: bool,
}

/// Where in a text a registered secret is replaced (see [`WORD_MIN_CHARS`]).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reach {
    /// Only as a whole line (or the whole text).
    Line,
    /// As a whole word.
    Word,
    /// Anywhere, inside longer text too.
    Inside,
}

impl Reach {
    fn of(value: &str) -> Reach {
        match value.chars().count() {
            n if n >= SUBSTRING_MIN_CHARS => Reach::Inside,
            n if n >= WORD_MIN_CHARS => Reach::Word,
            _ => Reach::Line,
        }
    }
}

impl Registered {
    fn value(&self) -> &str {
        &self.forms[0]
    }
}

/// How many secrets are registered: the fast path of every scrub is one load.
static COUNT: AtomicUsize = AtomicUsize::new(0);
/// Longest first, so a secret that contains a shorter one is replaced whole.
static REGISTRY: RwLock<Vec<Registered>> = RwLock::new(Vec::new());

/// Whether any secret is registered.
pub fn active() -> bool {
    COUNT.load(Ordering::Acquire) > 0
}

/// How many secrets are registered.
pub fn count() -> usize {
    COUNT.load(Ordering::Acquire)
}

fn forms_of(value: &str) -> Vec<Zeroizing<String>> {
    let mut forms = vec![Zeroizing::new(value.to_string())];
    let strip = |s: String| -> Zeroizing<String> {
        let s = Zeroizing::new(s);
        Zeroizing::new(
            s.strip_prefix('"')
                .and_then(|t| t.strip_suffix('"'))
                .unwrap_or(&s)
                .to_string(),
        )
    };
    let mut others = Vec::new();
    if let Ok(json) = serde_json::to_string(value) {
        others.push(strip(json));
    }
    others.push(strip(format!("{value:?}")));
    others.push(strip(crate::value::quote_str(value)));
    others.extend(codepage_forms(value));
    for form in others {
        if !form.is_empty() && !forms.iter().any(|f| **f == *form) {
            forms.push(form);
        }
    }
    forms
}

/// The forms a non-ASCII `value` takes in a child program's text once a code
/// page has been through it (round 106b S-L3), as the shell reads that text
/// (UTF-8, a byte that is not UTF-8 read as U+FFFD): a program that takes its
/// command line in the ANSI code page (`openssl`) prints the ANSI bytes of the
/// value; PowerShell writes its errors to a pipe in the OEM code page; and a
/// program that reads the UTF-8 bytes as ANSI or OEM text writes them back as
/// those characters (`pÃ¤ss`). Each of those readings is matched as the value
/// is. A reading that keeps fewer than 4 of the value's characters, or fewer
/// than half, is not kept: what the code page could not hold became `?` or
/// U+FFFD, and such text tells nothing of the secret, while matching it would
/// hide ordinary question marks. Windows only: elsewhere a child's text is
/// UTF-8, as the shell's is.
fn codepage_forms(value: &str) -> Vec<Zeroizing<String>> {
    let mut out = Vec::new();
    if value.is_ascii() {
        return out;
    }
    for cp in [codepage::ANSI, codepage::OEM] {
        if let Some(bytes) = codepage::encode(value, cp) {
            out.push(Zeroizing::new(String::from_utf8_lossy(&bytes).into_owned()));
            if let Some(back) = codepage::decode(&bytes, cp) {
                out.push(back);
            }
        }
        if let Some(mojibake) = codepage::decode(value.as_bytes(), cp) {
            out.push(mojibake);
        }
    }
    out.retain(|form| {
        let total = form.chars().count();
        let kept = form
            .chars()
            .filter(|&c| c != '?' && c != char::REPLACEMENT_CHARACTER)
            .count();
        **form != *value && kept >= WORD_MIN_CHARS && kept * 2 >= total
    });
    out
}

/// The Windows code page conversions [`codepage_forms`] needs.
mod codepage {
    use zeroize::Zeroizing;

    /// `CP_ACP`, the ANSI code page.
    pub const ANSI: u32 = 0;
    /// `CP_OEMCP`, the console's OEM code page.
    pub const OEM: u32 = 1;

    #[cfg(windows)]
    #[link(name = "kernel32")]
    extern "system" {
        fn WideCharToMultiByte(
            code_page: u32,
            flags: u32,
            wide: *const u16,
            wide_len: i32,
            out: *mut u8,
            out_len: i32,
            default_char: *const u8,
            used_default: *mut i32,
        ) -> i32;
        fn MultiByteToWideChar(
            code_page: u32,
            flags: u32,
            mb: *const u8,
            mb_len: i32,
            out: *mut u16,
            out_len: i32,
        ) -> i32;
    }

    /// `text` in the code page `cp`, as Windows converts it (best fit, `?`
    /// for a character the page cannot hold).
    #[cfg(windows)]
    pub fn encode(text: &str, cp: u32) -> Option<Zeroizing<Vec<u8>>> {
        let wide = Zeroizing::new(text.encode_utf16().collect::<Vec<u16>>());
        let wlen = i32::try_from(wide.len()).ok().filter(|&n| n > 0)?;
        // SAFETY: the buffer is sized by the call that asks for its length,
        // and every pointer is valid for the length passed with it.
        unsafe {
            let n = WideCharToMultiByte(
                cp,
                0,
                wide.as_ptr(),
                wlen,
                std::ptr::null_mut(),
                0,
                std::ptr::null(),
                std::ptr::null_mut(),
            );
            if n <= 0 {
                return None;
            }
            let mut out = Zeroizing::new(vec![0u8; n as usize]);
            let n = WideCharToMultiByte(
                cp,
                0,
                wide.as_ptr(),
                wlen,
                out.as_mut_ptr(),
                n,
                std::ptr::null(),
                std::ptr::null_mut(),
            );
            if n <= 0 {
                return None;
            }
            out.truncate(n as usize);
            Some(out)
        }
    }

    /// `bytes` read as text in the code page `cp`.
    #[cfg(windows)]
    pub fn decode(bytes: &[u8], cp: u32) -> Option<Zeroizing<String>> {
        let blen = i32::try_from(bytes.len()).ok().filter(|&n| n > 0)?;
        // SAFETY: as in `encode`.
        unsafe {
            let m = MultiByteToWideChar(cp, 0, bytes.as_ptr(), blen, std::ptr::null_mut(), 0);
            if m <= 0 {
                return None;
            }
            let mut wide = Zeroizing::new(vec![0u16; m as usize]);
            let m = MultiByteToWideChar(cp, 0, bytes.as_ptr(), blen, wide.as_mut_ptr(), m);
            if m <= 0 {
                return None;
            }
            wide.truncate(m as usize);
            Some(Zeroizing::new(String::from_utf16_lossy(&wide)))
        }
    }

    #[cfg(not(windows))]
    pub fn encode(_text: &str, _cp: u32) -> Option<Zeroizing<Vec<u8>>> {
        None
    }

    #[cfg(not(windows))]
    pub fn decode(_bytes: &[u8], _cp: u32) -> Option<Zeroizing<String>> {
        None
    }
}

/// Remember `value` as a secret the user entered privately. Answers false when
/// it was not kept: empty, the marker itself, or the registry is full. A value
/// already registered answers true.
pub fn register(value: &str) -> bool {
    register_entry(value, false)
}

/// [`register`] a secret the shell found itself, in a credential file read in
/// agent mode (round 106a B-H4: the passwords of a `.netrc` or `.pgpass`, the
/// hashes of an `.htpasswd`). `secret_forget` and `secret_clear` leave it.
pub fn register_pinned(value: &str) -> bool {
    register_entry(value, true)
}

fn register_entry(value: &str, pinned: bool) -> bool {
    if value.is_empty() || value == MARKER || value.len() > MAX_SECRET_BYTES {
        return false;
    }
    let mut reg = REGISTRY.write().unwrap_or_else(|e| e.into_inner());
    if let Some(r) = reg.iter_mut().find(|r| r.value() == value) {
        r.pinned |= pinned;
        return true;
    }
    if reg.len() >= MAX_SECRETS {
        return false;
    }
    let entry = Registered {
        forms: forms_of(value),
        reach: Reach::of(value),
        pinned,
    };
    let at = reg
        .iter()
        .position(|r| r.value().len() < value.len())
        .unwrap_or(reg.len());
    reg.insert(at, entry);
    COUNT.store(reg.len(), Ordering::Release);
    true
}

/// Remove `value` from the registry; its memory is zeroed. Answers how many
/// were removed (0 or 1).
pub fn forget(value: &str) -> usize {
    let mut reg = REGISTRY.write().unwrap_or_else(|e| e.into_inner());
    let before = reg.len();
    reg.retain(|r| r.pinned || r.value() != value);
    COUNT.store(reg.len(), Ordering::Release);
    before - reg.len()
}

/// Remove every registered secret but the pinned ones ([`register_pinned`]);
/// their memory is zeroed. Answers how many were removed.
pub fn clear() -> usize {
    let mut reg = REGISTRY.write().unwrap_or_else(|e| e.into_inner());
    let n = reg.len();
    reg.retain(|r| r.pinned);
    COUNT.store(reg.len(), Ordering::Release);
    n - reg.len()
}

/// Whether `value` is exactly a registered secret.
pub fn is_registered(value: &str) -> bool {
    if !active() {
        return false;
    }
    let reg = REGISTRY.read().unwrap_or_else(|e| e.into_inner());
    reg.iter().any(|r| r.value() == value)
}

fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80
}

/// `hay` with each occurrence of `needle` replaced by the marker, or `None`
/// when there is none. A marker already in the text is passed over whole. With
/// [`Reach::Word`] an occurrence must stand alone between non-word bytes, and
/// with [`Reach::Line`] between line breaks (or the ends of the text).
fn replace_in(hay: &[u8], needle: &[u8], reach: Reach, marker: &[u8]) -> Option<Vec<u8>> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    let mut out: Option<Vec<u8>> = None;
    let mut last = 0;
    let mut i = 0;
    while i + needle.len() <= hay.len() {
        if let Some(n) = marker_at(hay, i) {
            i += n;
            continue;
        }
        let end = i + needle.len();
        if hay[i] == needle[0] && &hay[i..end] == needle && stands_alone(hay, i, end, reach) {
            let o = out.get_or_insert_with(|| Vec::with_capacity(hay.len()));
            o.extend_from_slice(&hay[last..i]);
            o.extend_from_slice(marker);
            i = end;
            last = end;
        } else {
            i += 1;
        }
    }
    out.map(|mut o| {
        o.extend_from_slice(&hay[last..]);
        o
    })
}

/// The length of the marker that starts at `hay[i]`: `[REDACTED]`, or the
/// tagged `[REDACTED:ab12]` an approval shows (see [`scrub_text_tagged`]).
fn marker_at(hay: &[u8], i: usize) -> Option<usize> {
    let rest = &hay[i..];
    if rest.starts_with(MARKER.as_bytes()) {
        return Some(MARKER.len());
    }
    let open = b"[REDACTED:";
    if rest.starts_with(open)
        && rest.len() > open.len() + TAG_HEX
        && rest[open.len()..open.len() + TAG_HEX]
            .iter()
            .all(u8::is_ascii_hexdigit)
        && rest[open.len() + TAG_HEX] == b']'
    {
        return Some(open.len() + TAG_HEX + 1);
    }
    None
}

/// Whether `hay[start..end]` is bounded as `reach` asks.
fn stands_alone(hay: &[u8], start: usize, end: usize, reach: Reach) -> bool {
    match reach {
        Reach::Inside => true,
        Reach::Word => {
            (start == 0 || !is_word(hay[start - 1])) && (end == hay.len() || !is_word(hay[end]))
        }
        Reach::Line => {
            (start == 0 || hay[start - 1] == b'\n')
                && (end == hay.len()
                    || hay[end] == b'\n'
                    || (hay[end] == b'\r' && hay.get(end + 1) == Some(&b'\n')))
        }
    }
}

/// `bytes` with every registered secret replaced by `[REDACTED]`. Borrowed when
/// nothing changed (and at the cost of one atomic load when none is registered).
pub fn scrub_bytes(bytes: &[u8]) -> Cow<'_, [u8]> {
    if !active() || bytes.is_empty() {
        return Cow::Borrowed(bytes);
    }
    scrub_bytes_with(bytes, |_| MARKER.as_bytes().to_vec())
}

/// [`scrub_bytes`] with the marker for each secret chosen by `marker`.
fn scrub_bytes_with(bytes: &[u8], marker: impl Fn(&str) -> Vec<u8>) -> Cow<'_, [u8]> {
    let reg = REGISTRY.read().unwrap_or_else(|e| e.into_inner());
    let mut cur: Cow<'_, [u8]> = Cow::Borrowed(bytes);
    for r in reg.iter() {
        let m = marker(r.value());
        for form in &r.forms {
            if let Some(next) = replace_in(&cur, form.as_bytes(), r.reach, &m) {
                cur = Cow::Owned(next);
            }
        }
    }
    cur
}

/// `text` with every registered secret replaced by `[REDACTED]`.
pub fn scrub_text(text: &str) -> Cow<'_, str> {
    match scrub_bytes(text.as_bytes()) {
        Cow::Borrowed(_) => Cow::Borrowed(text),
        // A secret is valid UTF-8 and starts on a character boundary, and the
        // marker is ASCII, so the result is valid UTF-8 too.
        Cow::Owned(bytes) => Cow::Owned(
            String::from_utf8(bytes)
                .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()),
        ),
    }
}

/// Whether `text` holds a registered secret.
pub fn holds_secret(text: &str) -> bool {
    matches!(scrub_text(text), Cow::Owned(_))
}

/// Whether `bytes` hold a registered secret.
pub fn bytes_hold_secret(bytes: &[u8]) -> bool {
    matches!(scrub_bytes(bytes), Cow::Owned(_))
}

fn scrub_string(s: &str) -> Option<String> {
    if is_registered(s) {
        return Some(MARKER.to_string());
    }
    match scrub_text(s) {
        Cow::Owned(t) => Some(t),
        Cow::Borrowed(_) => None,
    }
}

/// Whether the text of a scalar that is not a String (a number, a Bool, null,
/// a lambda as it is shown) holds a registered secret, by the length tiers:
/// equal to one, or holding one where its tier reaches (a secret of 6 or more
/// characters anywhere, one of 4 or 5 as a word: `2024` in `2024.5`).
fn scalar_holds(text: &str) -> bool {
    is_registered(text) || holds_secret(text)
}

/// The texts a Float is written as by the renderers: `1.0` / `1e300` (the
/// canonical JSON and the pretty printer) and Rust's shortest form (`1`,
/// `1734482913123`), which AECON writes for a Float column.
fn float_holds(x: f64) -> bool {
    scalar_holds(&crate::value::float_text(x)) || scalar_holds(&x.to_string())
}

/// The marker as a String value.
pub fn marker_value() -> Value {
    Value::Str(MARKER.to_string())
}

/// `v` with every registered secret replaced, or `None` when it holds none.
///
/// This is the scrub of structured output (`--deterministic` JSON, AECON,
/// `--budget` pages, handle files, the Agent API): it runs on the Value tree
/// before it is rendered, so the rendered text is never edited and stays valid
/// JSON or AECON. A String or URI equal to a secret becomes the marker, one
/// that contains it has it replaced inside the string; any other scalar (an
/// Int, a Float, a Bool, null, a lambda) whose text equals or, by the length
/// tiers, contains a secret becomes the String marker whole, since a number
/// or a literal cannot hold `[REDACTED]` (`1734[REDACTED]123` and
/// `{"active":[REDACTED]}` were invalid JSON, round 103 D-M1). Record keys
/// are scrubbed too.
pub fn scrub_value(v: &Value) -> Option<Value> {
    if !active() {
        return None;
    }
    match v {
        Value::Str(s) => scrub_string(s).map(Value::Str),
        Value::Uri(s) => scrub_string(s).map(Value::Uri),
        Value::Error(s) => scrub_string(s).map(Value::Error),
        Value::Null => scalar_holds("null").then(marker_value),
        Value::Bool(b) => scalar_holds(if *b { "true" } else { "false" }).then(marker_value),
        Value::Int(n) => scalar_holds(&n.to_string()).then(marker_value),
        Value::Float(x) => float_holds(*x).then(marker_value),
        Value::Array(items) => {
            let changed: Vec<Option<Value>> = items.iter().map(scrub_value).collect();
            changed.iter().any(Option::is_some).then(|| {
                Value::Array(
                    changed
                        .into_iter()
                        .zip(items)
                        .map(|(c, old)| c.unwrap_or_else(|| old.clone()))
                        .collect(),
                )
            })
        }
        Value::Record(map) => scrub_map(map).map(Value::Record),
        Value::Table(t) => {
            let rows: Vec<Option<_>> = t.rows.iter().map(scrub_map).collect();
            let schema: Vec<Option<String>> = t.schema.iter().map(|k| scrub_string(k)).collect();
            (rows.iter().any(Option::is_some) || schema.iter().any(Option::is_some)).then(|| {
                let mut t2 = t.clone();
                for (row, new) in t2.rows.iter_mut().zip(rows) {
                    if let Some(new) = new {
                        *row = new;
                    }
                }
                for (k, new) in t2.schema.iter_mut().zip(schema) {
                    if let Some(new) = new {
                        *k = new;
                    }
                }
                Value::Table(t2)
            })
        }
        Value::Lambda(_) | Value::AsyncLambda(_) | Value::Future(_) | Value::Builtin(_) => {
            holds_secret(&v.to_display_string()).then(marker_value)
        }
    }
}

fn scrub_map(
    map: &std::collections::BTreeMap<String, Value>,
) -> Option<std::collections::BTreeMap<String, Value>> {
    let mut changed = false;
    let mut out = std::collections::BTreeMap::new();
    for (k, v) in map {
        let key = match scrub_string(k) {
            Some(k2) => {
                changed = true;
                k2
            }
            None => k.clone(),
        };
        let val = match scrub_value(v) {
            Some(v2) => {
                changed = true;
                v2
            }
            None => v.clone(),
        };
        out.insert(key, val);
    }
    changed.then_some(out)
}

/// [`scrub_value`] for an owned value: the value itself when it holds no secret.
pub fn scrub_value_owned(v: Value) -> Value {
    scrub_value(&v).unwrap_or(v)
}

/// Replace every registered secret in a JSON value, keys included. Answers
/// whether anything changed.
pub fn scrub_json(v: &mut serde_json::Value) -> bool {
    use serde_json::Value as J;
    if !active() {
        return false;
    }
    match v {
        J::String(s) => match scrub_string(s) {
            Some(t) => {
                *s = t;
                true
            }
            None => false,
        },
        // A number or a literal cannot hold the marker: the whole scalar
        // becomes the String marker, so the JSON stays valid (round 103 D-M1).
        J::Number(_) | J::Bool(_) | J::Null => {
            let text = match &*v {
                J::Number(n) => n.to_string(),
                J::Bool(b) => b.to_string(),
                _ => "null".to_string(),
            };
            if scalar_holds(&text) {
                *v = J::String(MARKER.to_string());
                true
            } else {
                false
            }
        }
        J::Array(items) => {
            let mut changed = false;
            for it in items {
                changed |= scrub_json(it);
            }
            changed
        }
        J::Object(map) => {
            let mut changed = false;
            let old = std::mem::take(map);
            for (k, mut val) in old {
                changed |= scrub_json(&mut val);
                let key = match scrub_string(&k) {
                    Some(k2) => {
                        changed = true;
                        k2
                    }
                    None => k,
                };
                map.insert(key, val);
            }
            changed
        }
    }
}

fn scrub_field(field: &mut String) -> bool {
    match scrub_string(field) {
        Some(t) => {
            *field = t;
            true
        }
        None => false,
    }
}

fn scrub_field_tagged(field: &mut String) -> bool {
    match scrub_text_tagged(field) {
        Cow::Owned(t) => {
            *field = t;
            true
        }
        Cow::Borrowed(_) => false,
    }
}

/// An error with every registered secret replaced in what it shows, or `None`
/// when it shows none. A structured error keeps its code and its fields.
pub fn scrub_error(e: &anyhow::Error) -> Option<anyhow::Error> {
    if !active() {
        return None;
    }
    if let Some(se) = e.downcast_ref::<crate::safety::SafetyError>() {
        let mut se = se.clone();
        let mut changed = false;
        for field in [
            &mut se.message,
            &mut se.hint,
            &mut se.builtin,
            &mut se.expected,
            &mut se.got,
        ] {
            changed |= scrub_field(field);
        }
        for d in &mut se.did_you_mean {
            changed |= scrub_field(d);
        }
        let mut extra = serde_json::Value::Object(std::mem::take(&mut se.extra));
        changed |= scrub_json(&mut extra);
        if let serde_json::Value::Object(m) = extra {
            se.extra = m;
        }
        if let Some(a) = se.approval.as_mut() {
            // What the operator approves names each secret by a tag, so two
            // commands that carry different secrets do not look the same.
            changed |= scrub_field_tagged(&mut a.what);
            for t in &mut a.targets {
                changed |= scrub_field_tagged(t);
            }
            changed |= scrub_json(&mut a.blast_radius);
            if let Some(env) = a.env.as_mut() {
                changed |= scrub_field(env);
            }
        }
        return changed.then(|| anyhow::Error::new(se));
    }
    if let Some(pe) = e.downcast_ref::<crate::parser::ParseError>() {
        let mut pe = pe.clone();
        let changed = scrub_field(&mut pe.message) | scrub_field(&mut pe.hint);
        return changed.then(|| anyhow::Error::new(pe));
    }
    match scrub_text(&e.to_string()) {
        Cow::Owned(t) => Some(anyhow::anyhow!(t)),
        Cow::Borrowed(_) => None,
    }
}

/// The resource and detail of an audit entry with every registered secret
/// replaced.
pub fn scrub_audit(
    resource: &str,
    mut detail: serde_json::Value,
) -> (Cow<'_, str>, serde_json::Value) {
    scrub_json(&mut detail);
    (scrub_text(resource), detail)
}

/// Why a journal step that touched a secret was written to disk without it.
pub const JOURNAL_WITHHELD: &str =
    "the step touched a secret entered privately (secret_read): its path, or the file's \
     contents before or after it, held one, so the step was written to the session's journal \
     without them; only the process that made the change could undo it";

/// Why a transaction could not keep a backup on disk.
pub const TX_WITHHELD: &str =
    "the path, or the file's earlier contents, held a secret entered privately \
     (secret_read), so no copy was written to the transaction's directory; the process that \
     made the change kept its copy in memory and could roll it back, and a later process cannot";

// ════════════════════════════════════════════════════════════════════════
// Text cut short for display
// ════════════════════════════════════════════════════════════════════════
//
// Every preview of user data that the shell cuts short (an error that quotes
// a value, a handle's first lines, a trace, a table cell) is cut here, and
// only here: `tests/round104b_secret.rs` fails on a cut anywhere else in
// `src/` that `tests/display_cut_allowlist.txt` does not list with a reason.
// A secret cut in two is no longer the text the scrubbers look for, so the
// cut came first and the start of a secret reached the screen
// (`hex_decode` showed 40 characters of one, `match` 37, a regex error 60;
// round 103 S-M2). Here the whole text is scrubbed first, then cut, and a
// piece of a registered secret left at the cut edge is hidden too.

/// The fewest characters of a registered secret that a cut edge hides.
pub const CUT_EDGE_MIN_CHARS: usize = 3;

/// `text` as a message may show it: every registered secret replaced (in
/// every mode), and, in agent mode with redaction on, every secret that
/// pattern redaction recognises ([`crate::safety::redact_before_cut`]).
pub fn shown(text: &str) -> Cow<'_, str> {
    match crate::safety::redact_before_cut(text) {
        Cow::Borrowed(t) => scrub_text(t),
        Cow::Owned(t) => Cow::Owned(scrub_text(&t).into_owned()),
    }
}

/// A text cut for display: what is kept, and whether anything was left out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cut {
    pub text: String,
    pub cut: bool,
}

/// The longest `k` (at least [`CUT_EDGE_MIN_CHARS`], less than the whole
/// form) for which `edge` holds the first (`at_end`) or last `k` characters
/// of a registered secret's form at its end (or start), in bytes of `edge`.
fn secret_piece_at_edge(edge: &str, at_end: bool) -> Option<usize> {
    if !active() {
        return None;
    }
    let reg = REGISTRY.read().unwrap_or_else(|e| e.into_inner());
    let mut best: Option<usize> = None;
    for r in reg.iter() {
        for form in &r.forms {
            let chars: Vec<char> = form.chars().collect();
            let most = chars.len().saturating_sub(1);
            for k in (CUT_EDGE_MIN_CHARS..=most).rev() {
                let piece: String = if at_end {
                    chars[..k].iter().collect()
                } else {
                    chars[chars.len() - k..].iter().collect()
                };
                let hit = if at_end {
                    edge.ends_with(piece.as_str())
                } else {
                    edge.starts_with(piece.as_str())
                };
                if hit {
                    best = Some(best.map_or(piece.len(), |b| b.max(piece.len())));
                    break;
                }
            }
        }
    }
    best
}

/// At most the first `max_chars` characters of `text` as a message shows it:
/// [`shown`] applied to the whole text, then the cut, then the start of a
/// registered secret left at the cut edge (3 or more of its characters)
/// replaced with the marker.
pub fn head(text: &str, max_chars: usize) -> Cut {
    head_of(shown(text), max_chars)
}

fn head_of(whole: Cow<'_, str>, max_chars: usize) -> Cut {
    if whole.chars().count() <= max_chars {
        return Cut {
            text: whole.into_owned(),
            cut: false,
        };
    }
    let mut kept: String = whole.chars().take(max_chars).collect();
    if let Some(n) = secret_piece_at_edge(&kept, true) {
        kept.truncate(kept.len() - n);
        kept.push_str(MARKER);
    }
    Cut {
        text: kept,
        cut: true,
    }
}

/// [`head`] counted in bytes: at most the first `max_bytes` bytes, cut on a
/// character boundary.
pub fn head_bytes(text: &str, max_bytes: usize) -> Cut {
    head_bytes_of(shown(text), max_bytes)
}

fn head_bytes_of(whole: Cow<'_, str>, max_bytes: usize) -> Cut {
    let mut end = max_bytes.min(whole.len());
    while end > 0 && !whole.is_char_boundary(end) {
        end -= 1;
    }
    let chars = whole[..end].chars().count();
    head_of(whole, chars)
}

/// The first `max_bytes` bytes of output the caller has already scrubbed
/// whole (a result printer's text, or a structured rendering that must not be
/// edited): only the cut, and a piece of a secret left at its edge hidden.
pub fn output_head_bytes(text: &str, max_bytes: usize) -> Cut {
    head_bytes_of(Cow::Borrowed(text), max_bytes)
}

/// At most the last `max_bytes` bytes of `text` (from a character boundary)
/// as a message shows it: [`shown`] applied to the whole text first, and the
/// end of a registered secret left at the cut edge replaced with the marker.
pub fn tail(text: &str, max_bytes: usize) -> Cut {
    let whole = shown(text);
    if whole.len() <= max_bytes {
        return Cut {
            text: whole.into_owned(),
            cut: false,
        };
    }
    let mut start = whole.len() - max_bytes;
    while !whole.is_char_boundary(start) {
        start += 1;
    }
    let mut kept = whole[start..].to_string();
    if let Some(n) = secret_piece_at_edge(&kept, false) {
        kept.replace_range(..n, MARKER);
    }
    Cut {
        text: kept,
        cut: true,
    }
}

/// [`head`] at most `max_chars` characters long in all: the text whole when
/// it fits, else its start and `ellipsis`.
pub fn clip(text: &str, max_chars: usize, ellipsis: &str) -> String {
    let all = head(text, max_chars);
    if !all.cut {
        return all.text;
    }
    let keep = max_chars.saturating_sub(ellipsis.chars().count());
    format!("{}{ellipsis}", head(text, keep).text)
}

// ════════════════════════════════════════════════════════════════════════
// The shell's own messages on stderr
// ════════════════════════════════════════════════════════════════════════
//
// The shell writes its own messages to stderr (a prompt, a menu, a trace, a
// warning) through `seprint!` and `seprintln!`, which pass the text through
// [`scrub_text`] in every mode. `tests/round104b_secret.rs` fails on a raw
// `eprint!`, `eprintln!` or standard-error handle write in `src/` beyond what
// `tests/stderr_write_allowlist.txt` lists with a reason (round 103 S-M3:
// `trace(s)`, `prompt(s)` and the prompts, options and rows of the `input_*`
// builtins printed a secret typed privately).

/// Write `text` to stderr with every registered secret replaced.
pub fn write_stderr(text: &str) {
    use std::io::Write;
    let shown = scrub_text(text);
    let mut err = std::io::stderr().lock();
    let _ = err.write_all(shown.as_bytes());
    let _ = err.flush();
}

/// `eprint!` through [`write_stderr`]: a registered secret is never shown.
#[macro_export]
macro_rules! seprint {
    ($($arg:tt)*) => {
        $crate::secret_input::write_stderr(&::std::format!($($arg)*))
    };
}

/// `eprintln!` through [`write_stderr`]: a registered secret is never shown.
#[macro_export]
macro_rules! seprintln {
    () => {
        $crate::secret_input::write_stderr("\n")
    };
    ($($arg:tt)*) => {
        $crate::secret_input::write_stderr(&{
            let mut line = ::std::format!($($arg)*);
            line.push('\n');
            line
        })
    };
}

// ════════════════════════════════════════════════════════════════════════
// Records written to disk, and fingerprints
// ════════════════════════════════════════════════════════════════════════
//
// Before the journal, a transaction's record or backup is written to disk,
// [`touches_secret`] decides whether the record touches a registered secret
// (its path, the contents before or after, its detail). Such a record keeps
// no contents and no plain hash on disk: a SHA-256 of a short PIN is
// reversed offline in moments (round 103 S-M4). A digest of contents that
// hold a secret is keyed ([`keyed_digest`]) with a key drawn at random for
// this process and never written anywhere, so it is good for this process's
// own comparisons and useless to anyone who reads it.

/// Hex digits of the tag an approval shows for a secret (`[REDACTED:ab12]`).
pub const TAG_HEX: usize = 4;

/// The random key of this process's keyed digests. Never persisted.
fn process_key() -> &'static [u8; 32] {
    static KEY: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();
    KEY.get_or_init(|| {
        let mut k = [0u8; 32];
        if getrandom::getrandom(&mut k).is_err() {
            use rand::RngCore;
            rand::thread_rng().fill_bytes(&mut k);
        }
        k
    })
}

/// HMAC-SHA256 of `bytes` under this process's key, as `k:` and hex.
pub fn keyed_digest(bytes: &[u8]) -> String {
    use ironcrypto::core_types::traits::Mac;
    match ironcrypto::mac::HmacSha256::mac(process_key(), bytes) {
        Ok(tag) => format!("k:{}", hex::encode(tag)),
        // HMAC does not fail on a 32-byte key; were it to, a digest that
        // matches nothing is the safe answer (the comparison says "changed").
        Err(_) => "k:".to_string(),
    }
}

/// Whether `digest` was made by [`keyed_digest`].
pub fn is_keyed(digest: &str) -> bool {
    digest.starts_with("k:")
}

/// A short tag for a secret, the same for the same secret within this process
/// and different for another: 4 hex digits of its keyed digest.
pub fn tag_of(secret: &str) -> String {
    keyed_digest(secret.as_bytes())[2..2 + TAG_HEX].to_string()
}

/// `text` with every registered secret replaced by `[REDACTED:ab12]`, a tag
/// that tells two secrets apart without showing either: what an approval
/// request shows, so the operator can see which secret the command carries.
pub fn scrub_text_tagged(text: &str) -> Cow<'_, str> {
    if !active() || text.is_empty() {
        return Cow::Borrowed(text);
    }
    match scrub_bytes_with(text.as_bytes(), |v| {
        format!("[REDACTED:{}]", tag_of(v)).into_bytes()
    }) {
        Cow::Borrowed(_) => Cow::Borrowed(text),
        Cow::Owned(bytes) => Cow::Owned(
            String::from_utf8(bytes)
                .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()),
        ),
    }
}

/// Every String in `v`, keys included, through [`scrub_text_tagged`].
pub fn tag_json_strings(v: &mut serde_json::Value) {
    use serde_json::Value as J;
    if !active() {
        return;
    }
    match v {
        J::String(s) => {
            if let Cow::Owned(t) = scrub_text_tagged(s) {
                *s = t;
            }
        }
        J::Array(items) => items.iter_mut().for_each(tag_json_strings),
        J::Object(map) => {
            let old = std::mem::take(map);
            for (k, mut val) in old {
                tag_json_strings(&mut val);
                map.insert(scrub_text_tagged(&k).into_owned(), val);
            }
        }
        _ => {}
    }
}

/// Whether a record about to be written to disk touches a registered secret:
/// any of its `parts` (a path, the contents before or after, a detail) holds
/// one. The one decision behind the journal and the transaction record.
pub fn touches_secret<'a>(parts: impl IntoIterator<Item = &'a [u8]>) -> bool {
    active() && parts.into_iter().any(bytes_hold_secret)
}

/// A streaming check for a registered secret in data read in chunks: each
/// chunk is checked with the end of the one before it, so a secret split
/// between two chunks is found.
pub struct SecretScan {
    tail: Vec<u8>,
    keep: usize,
    found: bool,
}

impl SecretScan {
    pub fn new() -> Self {
        let keep = if active() {
            let reg = REGISTRY.read().unwrap_or_else(|e| e.into_inner());
            reg.iter()
                .flat_map(|r| r.forms.iter().map(|f| f.len()))
                .max()
                .unwrap_or(0)
                + 2
        } else {
            0
        };
        SecretScan {
            tail: Vec::new(),
            keep,
            found: false,
        }
    }

    /// Check the next chunk.
    pub fn feed(&mut self, chunk: &[u8]) {
        if self.found || self.keep == 0 {
            return;
        }
        self.tail.extend_from_slice(chunk);
        if bytes_hold_secret(&self.tail) {
            self.found = true;
            self.tail.clear();
            return;
        }
        if self.tail.len() > self.keep {
            let cut = self.tail.len() - self.keep;
            self.tail.drain(..cut);
        }
    }

    /// Whether any chunk held a registered secret.
    pub fn found(&self) -> bool {
        self.found
    }
}

impl Default for SecretScan {
    fn default() -> Self {
        Self::new()
    }
}

// ════════════════════════════════════════════════════════════════════════
// AI prompts
// ════════════════════════════════════════════════════════════════════════

/// A model backend whose prompts never carry a registered secret: every
/// message is scrubbed before the backend it wraps sees it.
pub struct PrivateBackend(pub Box<dyn crate::ai::LlmBackend>);

/// `messages` with every registered secret replaced in their text.
pub fn scrub_chat(messages: &[crate::ai::ChatMessage]) -> Cow<'_, [crate::ai::ChatMessage]> {
    if !active() || !messages.iter().any(|m| holds_secret(&m.content)) {
        return Cow::Borrowed(messages);
    }
    Cow::Owned(
        messages
            .iter()
            .map(|m| crate::ai::ChatMessage {
                role: m.role.clone(),
                content: scrub_text(&m.content).into_owned(),
            })
            .collect(),
    )
}

/// Multi-modal `messages` with every registered secret replaced in their text.
pub fn scrub_multimodal(
    messages: &[crate::ai::MultiModalMessage],
) -> Cow<'_, [crate::ai::MultiModalMessage]> {
    let holds = |m: &crate::ai::MultiModalMessage| {
        m.content
            .iter()
            .any(|c| c.text.as_deref().is_some_and(holds_secret))
    };
    if !active() || !messages.iter().any(holds) {
        return Cow::Borrowed(messages);
    }
    Cow::Owned(
        messages
            .iter()
            .map(|m| {
                let mut m = m.clone();
                for c in &mut m.content {
                    if let Some(t) = c.text.as_mut() {
                        scrub_field(t);
                    }
                }
                m
            })
            .collect(),
    )
}

impl crate::ai::LlmBackend for PrivateBackend {
    fn chat(&self, messages: &[crate::ai::ChatMessage]) -> Result<String> {
        self.0.chat(&scrub_chat(messages))
    }

    fn endpoint_url(&self) -> Option<String> {
        self.0.endpoint_url()
    }
}

// ════════════════════════════════════════════════════════════════════════
// Line editing, independent of the terminal
// ════════════════════════════════════════════════════════════════════════

/// What one character did to the line.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Feed {
    More,
    Submit,
    Cancel,
    Eof,
    TooLong,
}

#[derive(Debug, PartialEq, Eq)]
enum Esc {
    None,
    /// After ESC.
    Start,
    /// Inside `ESC [ ... final`, with its parameter bytes.
    Csi(String),
    /// After `ESC O`: one more character ends it.
    Ss3,
}

/// The hidden line being typed. Every character goes through [`Editor::feed`];
/// what the terminal should show (mask characters and their erasure) collects
/// in `echo`.
pub(crate) struct Editor {
    buf: Zeroizing<String>,
    chars: usize,
    mask: Option<char>,
    max: usize,
    esc: Esc,
    paste: bool,
    pub(crate) echo: String,
}

impl Editor {
    pub(crate) fn new(mask: Option<char>, max: usize) -> Self {
        Editor {
            // Allocated once at its largest, so the secret is never copied to
            // a new allocation that leaves the old one behind unzeroed.
            buf: Zeroizing::new(String::with_capacity(max + 4)),
            chars: 0,
            mask,
            max,
            esc: Esc::None,
            paste: false,
            echo: String::new(),
        }
    }

    fn erase(&mut self, n: usize) {
        if self.mask.is_some() {
            for _ in 0..n {
                self.echo.push_str("\u{8} \u{8}");
            }
        }
    }

    pub(crate) fn feed(&mut self, c: char) -> Feed {
        match std::mem::replace(&mut self.esc, Esc::None) {
            Esc::Start => {
                self.esc = match c {
                    '[' => Esc::Csi(String::new()),
                    'O' => Esc::Ss3,
                    _ => Esc::None,
                };
                return Feed::More;
            }
            Esc::Csi(mut params) => {
                if ('\u{40}'..='\u{7e}').contains(&c) {
                    if c == '~' && params == "200" {
                        self.paste = true;
                    } else if c == '~' && params == "201" {
                        self.paste = false;
                    }
                } else if params.len() < 16 {
                    params.push(c);
                    self.esc = Esc::Csi(params);
                }
                return Feed::More;
            }
            Esc::Ss3 => return Feed::More,
            Esc::None => {}
        }
        match c {
            '\u{1b}' => self.esc = Esc::Start,
            // A line break inside a bracketed paste is not Enter: the pasted
            // text is kept and the person still confirms it.
            '\r' | '\n' if self.paste => {}
            '\r' | '\n' => return Feed::Submit,
            '\u{3}' if !self.paste => return Feed::Cancel,
            '\u{4}' | '\u{1a}' if !self.paste && self.buf.is_empty() => return Feed::Eof,
            '\u{7f}' | '\u{8}' => {
                if self.buf.pop().is_some() {
                    self.chars -= 1;
                    self.erase(1);
                }
            }
            // Ctrl-U: the whole line.
            '\u{15}' => {
                let n = self.chars;
                self.buf.clear();
                self.chars = 0;
                self.erase(n);
            }
            c if c.is_control() => {}
            c => {
                if self.buf.len() + c.len_utf8() > self.max {
                    return Feed::TooLong;
                }
                self.buf.push(c);
                self.chars += 1;
                if let Some(m) = self.mask {
                    self.echo.push(m);
                }
            }
        }
        Feed::More
    }

    /// The line, which leaves the editor empty.
    pub(crate) fn take(&mut self) -> Zeroizing<String> {
        let mut out = Zeroizing::new(String::with_capacity(self.buf.len()));
        out.push_str(&self.buf);
        self.buf.clear();
        self.chars = 0;
        out
    }
}

/// A terminal the hidden reader can drive: a test supplies its own.
pub(crate) trait Tty {
    /// Turn echo and line processing off.
    fn hide(&mut self) -> io::Result<()>;
    /// Put the mode [`Tty::hide`] changed back. Called once per hide, by the
    /// guard, whatever happened in between.
    fn restore(&mut self);
    /// Append the characters typed next to `out`; `Ok(0)` is end of input.
    fn read_chars(&mut self, out: &mut Zeroizing<String>) -> io::Result<usize>;
    /// Show `text` on the terminal.
    fn write(&mut self, text: &str);
}

/// How a hidden read ended.
pub(crate) enum Outcome {
    Line(Zeroizing<String>),
    Cancelled,
    Eof,
    TooLong,
}

/// Restores the terminal when dropped: on return, on `?` and on a panic.
struct Restore<'a, T: Tty>(&'a mut T);

impl<T: Tty> Drop for Restore<'_, T> {
    fn drop(&mut self) {
        self.0.restore();
    }
}

/// One line typed at `tty` with echo off, after `prompt`.
pub(crate) fn read_hidden<T: Tty>(
    tty: &mut T,
    prompt: &str,
    mask: Option<char>,
) -> io::Result<Outcome> {
    tty.hide()?;
    let guard = Restore(tty);
    guard.0.write(prompt);
    let mut ed = Editor::new(mask, MAX_SECRET_BYTES);
    let mut chunk = Zeroizing::new(String::with_capacity(1024));
    let outcome = 'read: loop {
        chunk.clear();
        let n = match guard.0.read_chars(&mut chunk) {
            Ok(n) => n,
            // A signal put the terminal back: the read is over.
            Err(e) if e.kind() == io::ErrorKind::Interrupted => break 'read Outcome::Cancelled,
            Err(e) => return Err(e),
        };
        if n == 0 {
            break 'read Outcome::Eof;
        }
        for c in chunk.chars() {
            let step = ed.feed(c);
            if !ed.echo.is_empty() {
                let shown = std::mem::take(&mut ed.echo);
                guard.0.write(&shown);
            }
            match step {
                Feed::More => {}
                Feed::Submit => break 'read Outcome::Line(ed.take()),
                Feed::Cancel => break 'read Outcome::Cancelled,
                Feed::Eof => break 'read Outcome::Eof,
                Feed::TooLong => break 'read Outcome::TooLong,
            }
        }
    };
    guard.0.write("\r\n");
    drop(guard);
    Ok(outcome)
}

// ════════════════════════════════════════════════════════════════════════
// The terminal device
// ════════════════════════════════════════════════════════════════════════

#[cfg(unix)]
mod sys {
    use super::{Tty, Zeroizing};
    use std::cell::UnsafeCell;
    use std::io::{self, Read, Write};
    use std::mem::MaybeUninit;
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;
    use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};

    /// Storage a signal handler may read: written only while no handler is
    /// installed, read only by the handler.
    struct SigCell<T>(UnsafeCell<MaybeUninit<T>>);
    // SAFETY: see the type's comment; writes and the handler's reads never overlap.
    unsafe impl<T> Sync for SigCell<T> {}

    const SIGNALS: [libc::c_int; 3] = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP];
    static ARMED: AtomicBool = AtomicBool::new(false);
    static FD: AtomicI32 = AtomicI32::new(-1);
    static SAVED: SigCell<libc::termios> = SigCell(UnsafeCell::new(MaybeUninit::uninit()));
    static OLD: [SigCell<libc::sigaction>; 3] = [
        SigCell(UnsafeCell::new(MaybeUninit::uninit())),
        SigCell(UnsafeCell::new(MaybeUninit::uninit())),
        SigCell(UnsafeCell::new(MaybeUninit::uninit())),
    ];

    /// Puts the terminal back, then lets the signal do what it did before.
    extern "C" fn on_signal(sig: libc::c_int) {
        // SAFETY: tcsetattr, sigaction and raise are async-signal-safe; SAVED
        // and OLD were written before the handler was installed.
        unsafe {
            if ARMED.swap(false, Ordering::SeqCst) {
                libc::tcsetattr(
                    FD.load(Ordering::SeqCst),
                    libc::TCSANOW,
                    (*SAVED.0.get()).as_ptr(),
                );
            }
            if let Some(i) = SIGNALS.iter().position(|&s| s == sig) {
                libc::sigaction(sig, (*OLD[i].0.get()).as_ptr(), std::ptr::null_mut());
            }
            libc::raise(sig);
        }
    }

    fn arm(fd: libc::c_int, saved: &libc::termios) {
        // SAFETY: no handler of ours is installed while SAVED and OLD are
        // written (reads are serialised by the caller's lock).
        unsafe {
            (*SAVED.0.get()).write(*saved);
            FD.store(fd, Ordering::SeqCst);
            ARMED.store(true, Ordering::SeqCst);
            for (i, &sig) in SIGNALS.iter().enumerate() {
                let mut act: libc::sigaction = std::mem::zeroed();
                act.sa_sigaction = on_signal as extern "C" fn(libc::c_int) as usize;
                libc::sigemptyset(&mut act.sa_mask);
                libc::sigaction(sig, &act, (*OLD[i].0.get()).as_mut_ptr());
            }
        }
    }

    fn disarm() {
        ARMED.store(false, Ordering::SeqCst);
        // SAFETY: OLD was filled by `arm`.
        unsafe {
            for (i, &sig) in SIGNALS.iter().enumerate() {
                libc::sigaction(sig, (*OLD[i].0.get()).as_ptr(), std::ptr::null_mut());
            }
        }
    }

    /// `/dev/tty`, read a byte at a time as it is typed.
    pub(crate) struct Device {
        file: std::fs::File,
        saved: Option<libc::termios>,
        pending: Zeroizing<Vec<u8>>,
    }

    pub(crate) fn open() -> io::Result<Device> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOCTTY)
            .open("/dev/tty")?;
        Ok(Device {
            file,
            saved: None,
            pending: Zeroizing::new(Vec::with_capacity(16)),
        })
    }

    impl Tty for Device {
        fn hide(&mut self) -> io::Result<()> {
            let fd = self.file.as_raw_fd();
            let mut t = MaybeUninit::<libc::termios>::uninit();
            // SAFETY: fd is open; tcgetattr fills t on success.
            if unsafe { libc::tcgetattr(fd, t.as_mut_ptr()) } != 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: tcgetattr succeeded.
            let saved = unsafe { t.assume_init() };
            let mut raw = saved;
            raw.c_lflag &= !(libc::ECHO | libc::ECHONL | libc::ICANON | libc::ISIG | libc::IEXTEN);
            raw.c_cc[libc::VMIN] = 1;
            raw.c_cc[libc::VTIME] = 0;
            arm(fd, &saved);
            // TCSAFLUSH drops what was typed ahead while echo was still on.
            // SAFETY: fd is open and raw is a valid termios.
            if unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &raw) } != 0 {
                let e = io::Error::last_os_error();
                disarm();
                return Err(e);
            }
            self.saved = Some(saved);
            Ok(())
        }

        fn restore(&mut self) {
            if let Some(saved) = self.saved.take() {
                // SAFETY: fd is open and saved came from tcgetattr.
                unsafe {
                    libc::tcsetattr(self.file.as_raw_fd(), libc::TCSADRAIN, &saved);
                }
                disarm();
            }
        }

        fn read_chars(&mut self, out: &mut Zeroizing<String>) -> io::Result<usize> {
            let mut buf = Zeroizing::new([0u8; 64]);
            let n = loop {
                match self.file.read(&mut buf[..]) {
                    Ok(n) => break n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                        if !ARMED.load(Ordering::SeqCst) {
                            return Err(e);
                        }
                    }
                    Err(e) => return Err(e),
                }
            };
            if n == 0 {
                return Ok(0);
            }
            self.pending.extend_from_slice(&buf[..n]);
            let before = out.len();
            loop {
                match std::str::from_utf8(&self.pending) {
                    Ok(s) => {
                        out.push_str(s);
                        self.pending.clear();
                        break;
                    }
                    Err(e) => {
                        let good = e.valid_up_to();
                        // SAFETY-free: the prefix up to valid_up_to is UTF-8.
                        out.push_str(std::str::from_utf8(&self.pending[..good]).unwrap_or(""));
                        match e.error_len() {
                            Some(bad) => {
                                self.pending.drain(..good + bad);
                            }
                            None => {
                                self.pending.drain(..good);
                                break;
                            }
                        }
                    }
                }
            }
            // A partial character waits for its other bytes: that is input,
            // not end of input.
            Ok((out.len() - before).max(1))
        }

        fn write(&mut self, text: &str) {
            let _ = self.file.write_all(text.as_bytes());
            let _ = self.file.flush();
        }
    }

    impl Drop for Device {
        fn drop(&mut self) {
            self.restore();
        }
    }
}

#[cfg(windows)]
mod sys {
    use super::{Tty, Zeroizing};
    use std::ffi::c_void;
    use std::io;
    use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, Ordering};

    type Handle = *mut c_void;
    const INVALID_HANDLE_VALUE: isize = -1;
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const FILE_SHARE_READ: u32 = 1;
    const FILE_SHARE_WRITE: u32 = 2;
    const OPEN_EXISTING: u32 = 3;
    const ENABLE_PROCESSED_INPUT: u32 = 0x1;
    const ENABLE_LINE_INPUT: u32 = 0x2;
    const ENABLE_ECHO_INPUT: u32 = 0x4;

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileW(
            name: *const u16,
            access: u32,
            share: u32,
            security: *mut c_void,
            disposition: u32,
            flags: u32,
            template: Handle,
        ) -> Handle;
        fn CloseHandle(h: Handle) -> i32;
        fn GetConsoleMode(h: Handle, mode: *mut u32) -> i32;
        fn SetConsoleMode(h: Handle, mode: u32) -> i32;
        fn ReadConsoleW(
            h: Handle,
            buf: *mut u16,
            to_read: u32,
            read: *mut u32,
            control: *mut c_void,
        ) -> i32;
        fn WriteConsoleW(
            h: Handle,
            buf: *const u16,
            to_write: u32,
            written: *mut u32,
            reserved: *mut c_void,
        ) -> i32;
        fn SetConsoleCtrlHandler(
            handler: Option<unsafe extern "system" fn(u32) -> i32>,
            add: i32,
        ) -> i32;
    }

    static ARMED: AtomicBool = AtomicBool::new(false);
    static INPUT: AtomicIsize = AtomicIsize::new(INVALID_HANDLE_VALUE);

    fn input_handle() -> Handle {
        INPUT.load(Ordering::SeqCst) as Handle
    }
    static SAVED: AtomicU32 = AtomicU32::new(0);

    /// Ctrl-Break, closing the window, logoff, shutdown: the console mode is
    /// put back, and the event goes on to the next handler (by default the
    /// one that ends the process).
    unsafe extern "system" fn on_event(_kind: u32) -> i32 {
        if ARMED.swap(false, Ordering::SeqCst) {
            SetConsoleMode(input_handle(), SAVED.load(Ordering::SeqCst));
        }
        0
    }

    fn open_console(name: &str) -> io::Result<Handle> {
        let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
        // SAFETY: wide is NUL-terminated; the other arguments are plain values.
        let h = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null_mut(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            )
        };
        if h as isize == INVALID_HANDLE_VALUE || h.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(h)
    }

    /// The console's input (`CONIN$`) and screen (`CONOUT$`) buffers.
    pub(crate) struct Device {
        input: Handle,
        output: Handle,
        saved: Option<u32>,
        high: Option<u16>,
    }

    pub(crate) fn open() -> io::Result<Device> {
        let input = open_console("CONIN$")?;
        let output = match open_console("CONOUT$") {
            Ok(h) => h,
            Err(e) => {
                // SAFETY: input was opened above.
                unsafe { CloseHandle(input) };
                return Err(e);
            }
        };
        Ok(Device {
            input,
            output,
            saved: None,
            high: None,
        })
    }

    impl Device {
        /// The console's input mode now, for the tests of the guard.
        #[cfg(test)]
        pub(crate) fn mode(&self) -> Option<u32> {
            let mut mode = 0u32;
            // SAFETY: input is an open console handle.
            (unsafe { GetConsoleMode(self.input, &mut mode) } != 0).then_some(mode)
        }
    }

    impl Tty for Device {
        fn hide(&mut self) -> io::Result<()> {
            let mut mode = 0u32;
            // SAFETY: input is an open console handle.
            if unsafe { GetConsoleMode(self.input, &mut mode) } == 0 {
                return Err(io::Error::last_os_error());
            }
            INPUT.store(self.input as isize, Ordering::SeqCst);
            SAVED.store(mode, Ordering::SeqCst);
            ARMED.store(true, Ordering::SeqCst);
            // SAFETY: on_event has the signature the API expects.
            unsafe { SetConsoleCtrlHandler(Some(on_event), 1) };
            let hidden = mode & !(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT | ENABLE_PROCESSED_INPUT);
            // SAFETY: input is an open console handle.
            if unsafe { SetConsoleMode(self.input, hidden) } == 0 {
                let e = io::Error::last_os_error();
                ARMED.store(false, Ordering::SeqCst);
                // SAFETY: as above.
                unsafe { SetConsoleCtrlHandler(Some(on_event), 0) };
                return Err(e);
            }
            self.saved = Some(mode);
            Ok(())
        }

        fn restore(&mut self) {
            if let Some(mode) = self.saved.take() {
                ARMED.store(false, Ordering::SeqCst);
                // SAFETY: input is an open console handle.
                unsafe {
                    SetConsoleMode(self.input, mode);
                    SetConsoleCtrlHandler(Some(on_event), 0);
                }
            }
        }

        fn read_chars(&mut self, out: &mut Zeroizing<String>) -> io::Result<usize> {
            let mut buf = Zeroizing::new([0u16; 64]);
            let mut n = 0u32;
            // SAFETY: buf holds 64 units; n receives the count read.
            let ok = unsafe {
                ReadConsoleW(
                    self.input,
                    buf.as_mut_ptr(),
                    64,
                    &mut n,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            if self.saved.is_some() && !ARMED.load(Ordering::SeqCst) {
                return Err(io::Error::from(io::ErrorKind::Interrupted));
            }
            let mut units: Zeroizing<Vec<u16>> = Zeroizing::new(Vec::with_capacity(n as usize + 1));
            if let Some(h) = self.high.take() {
                units.push(h);
            }
            units.extend_from_slice(&buf[..n as usize]);
            if let Some(&last) = units.last() {
                if (0xD800..0xDC00).contains(&last) {
                    self.high = Some(last);
                    units.pop();
                }
            }
            let before = out.len();
            for c in char::decode_utf16(units.iter().copied()).flatten() {
                out.push(c);
            }
            // A read that returned only key events with no character (an
            // arrow, a modifier) is not end of input.
            Ok((out.len() - before).max(1))
        }

        fn write(&mut self, text: &str) {
            let wide: Vec<u16> = text.encode_utf16().collect();
            let mut written = 0u32;
            // SAFETY: wide holds wide.len() units.
            unsafe {
                WriteConsoleW(
                    self.output,
                    wide.as_ptr(),
                    wide.len() as u32,
                    &mut written,
                    std::ptr::null_mut(),
                );
            }
        }
    }

    impl Drop for Device {
        fn drop(&mut self) {
            self.restore();
            // SAFETY: both handles were opened by `open`.
            unsafe {
                CloseHandle(self.input);
                CloseHandle(self.output);
            }
        }
    }
}

// ════════════════════════════════════════════════════════════════════════
// Reading a secret
// ════════════════════════════════════════════════════════════════════════

/// How `secret_read` asks.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Ask twice, and again while the two answers differ.
    pub confirm: bool,
    /// Show this character once per character typed; none by default.
    pub mask: Option<char>,
    /// Accept an empty answer.
    pub allow_empty: bool,
}

/// What `--explain` says of a builtin that reads a secret: it reads the
/// terminal (no file or network effect), and agent mode, whose decisions the
/// report gives, refuses it with `E_NO_UI` before anything is shown or read.
pub fn explain_refusal(builtin: &str) -> Option<String> {
    matches!(builtin, "secret_read" | "input_read_password").then(|| {
        format!(
            "{builtin} reads a secret typed at the terminal (no file or network effect); \
             in agent mode no person answers, so the run refuses it with E_NO_UI"
        )
    })
}

/// One reader at a time owns the terminal.
static READ_LOCK: Mutex<()> = Mutex::new(());

fn cancelled(builtin: &str) -> anyhow::Error {
    let mut extra = serde_json::Map::new();
    extra.insert("cancelled".to_string(), serde_json::Value::Bool(true));
    anyhow::Error::new(crate::safety::SafetyError {
        code: crate::safety::ErrorCode::NoUi,
        message: format!("{builtin}: the entry was cancelled; nothing was read"),
        builtin: builtin.to_string(),
        hint: "run it again and type the answer, then Enter".to_string(),
        approval: None,
        did_you_mean: Vec::new(),
        expected: "an answer".to_string(),
        got: "Ctrl-C or end of input".to_string(),
        extra,
    })
}

fn too_long(builtin: &str) -> anyhow::Error {
    crate::safety::budget_exceeded(
        builtin,
        format!(
            "an answer longer than {} KiB; nothing was kept",
            MAX_SECRET_BYTES / 1024
        ),
        "give a shorter secret, or read a long key from a file",
    )
}

fn stdin_is_terminal() -> bool {
    use std::io::IsTerminal;
    std::io::stdin().is_terminal()
}

/// The prompt as it is shown: a registered secret in it is replaced.
fn shown_prompt(prompt: &str) -> String {
    scrub_text(prompt).into_owned()
}

#[cfg(any(unix, windows))]
fn read_from_terminal(builtin: &str, prompt: &str, opts: &Options) -> Result<Zeroizing<String>> {
    let _lock = READ_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut tty = sys::open().map_err(|e| crate::safety::fs_error(builtin, "the terminal", &e))?;
    let ask = |tty: &mut sys::Device, prompt: &str| -> Result<Zeroizing<String>> {
        match read_hidden(tty, &shown_prompt(prompt), opts.mask)
            .map_err(|e| crate::safety::fs_error(builtin, "the terminal", &e))?
        {
            Outcome::Line(line) => Ok(line),
            Outcome::Cancelled | Outcome::Eof => Err(cancelled(builtin)),
            Outcome::TooLong => Err(too_long(builtin)),
        }
    };
    for _ in 0..MAX_ATTEMPTS {
        let first = ask(&mut tty, prompt)?;
        if first.is_empty() && !opts.allow_empty {
            tty.write("The answer is empty; type it again.\r\n");
            continue;
        }
        if !opts.confirm {
            return Ok(first);
        }
        let again = ask(&mut tty, "Again: ")?;
        if *again == *first {
            return Ok(first);
        }
        tty.write("The two answers differ; type it again.\r\n");
    }
    Err(crate::safety::bad_arg(
        builtin,
        if opts.confirm {
            "a non-empty answer typed the same twice"
        } else {
            "a non-empty answer"
        },
        &format!("{MAX_ATTEMPTS} attempts that were not"),
    ))
}

#[cfg(not(any(unix, windows)))]
fn read_from_terminal(builtin: &str, prompt: &str, opts: &Options) -> Result<Zeroizing<String>> {
    read_from_stdin(builtin, prompt, opts)
}

/// A line from stdin, which is not a terminal (a pipe or a file), so nothing
/// is echoed. The prompt goes to stderr, as the other input builtins print it.
fn read_from_stdin(builtin: &str, prompt: &str, opts: &Options) -> Result<Zeroizing<String>> {
    let line = |prompt: &str| -> Result<Zeroizing<String>> {
        if !prompt.is_empty() {
            crate::seprint!("{}", shown_prompt(prompt));
        }
        let line = Zeroizing::new(crate::builtins::stdin_lines::read_blocking(builtin)?);
        if line.len() > MAX_SECRET_BYTES {
            return Err(too_long(builtin));
        }
        Ok(line)
    };
    let first = line(prompt)?;
    if first.is_empty() && !opts.allow_empty {
        let mut e = crate::safety::no_ui(builtin);
        if let Some(se) = e.downcast_mut::<crate::safety::SafetyError>() {
            se.message =
                format!("{builtin}: stdin gave an empty line, and an empty secret was not allowed");
            se.hint = "give the secret on its line, or pass {allow_empty: true}".to_string();
            se.got = "an empty line".to_string();
        }
        return Err(e);
    }
    if opts.confirm {
        let again = line("Again: ")?;
        if *again != *first {
            return Err(crate::safety::bad_arg(
                builtin,
                "the same answer twice",
                "two lines that differ",
            ));
        }
    }
    Ok(first)
}

/// Read a secret privately, register it, and answer it. In agent mode this is
/// `E_NO_UI` before anything is shown or read. With a terminal on stdin the
/// answer is typed at the terminal with echo off; otherwise one line is read
/// from stdin (never echoed), bounded by `--timeout`, and a closed stdin is
/// `E_NO_UI`.
pub fn read_secret(builtin: &str, prompt: &str, opts: &Options) -> Result<Zeroizing<String>> {
    crate::safety::refuse_if_headless(builtin)?;
    let answer = if stdin_is_terminal() {
        read_from_terminal(builtin, prompt, opts)?
    } else {
        read_from_stdin(builtin, prompt, opts)?
    };
    if !answer.is_empty() && !register(&answer) {
        return Err(crate::safety::budget_exceeded(
            builtin,
            format!(
                "the shell already holds {MAX_SECRETS} secrets entered privately; nothing was kept"
            ),
            "release them with secret_clear() or secret_forget(value)",
        ));
    }
    Ok(answer)
}

/// `read -s` in `ish -b`, when the script's stdin is the process's own and a
/// terminal: one line typed at the terminal with echo off, after `prompt`.
/// `None` when there is no terminal, and the caller reads stdin as it would
/// without `-s`. `Some(Ok(None))` is end of input, `Some(Err(why))` a
/// cancelled or failed read. The line is registered.
pub fn posix_hidden_read(
    own_stdin: bool,
    prompt: Option<&str>,
) -> Option<std::result::Result<Option<Zeroizing<String>>, String>> {
    if !own_stdin || !stdin_is_terminal() {
        return None;
    }
    #[cfg(any(unix, windows))]
    {
        let _lock = READ_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut tty = match sys::open() {
            Ok(t) => t,
            Err(e) => return Some(Err(format!("cannot open the terminal: {e}"))),
        };
        Some(
            match read_hidden(&mut tty, &shown_prompt(prompt.unwrap_or("")), None) {
                Ok(Outcome::Line(line)) => {
                    register(&line);
                    Ok(Some(line))
                }
                Ok(Outcome::Eof) => Ok(None),
                Ok(Outcome::Cancelled) => Err("cancelled".to_string()),
                Ok(Outcome::TooLong) => Err(format!(
                    "a line longer than {} KiB",
                    MAX_SECRET_BYTES / 1024
                )),
                Err(e) => Err(e.to_string()),
            },
        )
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = prompt;
        None
    }
}

// ════════════════════════════════════════════════════════════════════════
// Builtins
// ════════════════════════════════════════════════════════════════════════

fn no_pipe(builtin: &str, input: &Option<Value>) -> Result<()> {
    if input.is_some() {
        return Err(crate::safety::bad_arg(
            builtin,
            "a direct call, not piped input",
            "a piped value",
        ));
    }
    Ok(())
}

fn options(builtin: &str, v: &Value) -> Result<Options> {
    let Value::Record(map) = v else {
        return Err(crate::safety::bad_arg(
            builtin,
            "options: Record {confirm?: Bool, mask?: String, allow_empty?: Bool}",
            v.type_name(),
        ));
    };
    let mut opts = Options::default();
    for (k, val) in map {
        match (k.as_str(), val) {
            ("confirm", Value::Bool(b)) => opts.confirm = *b,
            ("allow_empty", Value::Bool(b)) => opts.allow_empty = *b,
            ("mask", Value::Str(s)) if s.is_empty() => opts.mask = None,
            ("mask", Value::Str(s)) => {
                let mut it = s.chars();
                match (it.next(), it.next()) {
                    (Some(c), None) if !c.is_control() => opts.mask = Some(c),
                    _ => {
                        return Err(crate::safety::bad_arg(
                            builtin,
                            "mask: one printable character, or \"\" for none",
                            &format!("{:?}", s),
                        ))
                    }
                }
            }
            ("confirm" | "allow_empty", other) => {
                return Err(crate::safety::bad_arg(
                    builtin,
                    &format!("{k}: Bool"),
                    other.type_name(),
                ))
            }
            ("mask", other) => {
                return Err(crate::safety::bad_arg(
                    builtin,
                    "mask: String",
                    other.type_name(),
                ))
            }
            _ => {
                return Err(crate::safety::bad_arg(
                    builtin,
                    "options confirm, mask or allow_empty",
                    &format!("option {k:?}"),
                ))
            }
        }
    }
    Ok(opts)
}

fn prompt_arg(builtin: &str, v: &Value) -> Result<String> {
    match v {
        Value::Str(s) if s.len() <= 4096 => Ok(s.clone()),
        Value::Str(s) => Err(crate::safety::bad_arg(
            builtin,
            "prompt of at most 4096 bytes",
            &format!("{} bytes", s.len()),
        )),
        other => Err(crate::safety::bad_arg(
            builtin,
            "prompt: String",
            other.type_name(),
        )),
    }
}

/// `secret_read(prompt?, options?)`, also `input.secret`.
pub fn bi_secret_read(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const NAME: &str = "secret_read";
    no_pipe(NAME, &input)?;
    let (prompt, opts) = match args.as_slice() {
        [] => ("Secret: ".to_string(), Options::default()),
        [p] => (prompt_arg(NAME, p)?, Options::default()),
        [p, o] => (prompt_arg(NAME, p)?, options(NAME, o)?),
        _ => {
            return Err(crate::safety::bad_arg(
                NAME,
                "secret_read(prompt?: String, options?: Record)",
                &format!("{} arguments", args.len()),
            ))
        }
    };
    let answer = read_secret(NAME, &prompt, &opts)?;
    Ok(Value::Str(answer.to_string()))
}

/// The answer of `input_read_password`: the shared reader, any answer
/// (an empty one too), registered.
pub fn read_password(builtin: &str, prompt: &str) -> Result<String> {
    let opts = Options {
        allow_empty: true,
        ..Options::default()
    };
    Ok(read_secret(builtin, prompt, &opts)?.to_string())
}

/// `secret_forget(value)`: the number of secrets removed, 0 or 1.
pub fn bi_secret_forget(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const NAME: &str = "secret_forget";
    no_pipe(NAME, &input)?;
    match args.as_slice() {
        [Value::Str(s)] => Ok(Value::Int(forget(s) as i64)),
        [other] => Err(crate::safety::bad_arg(
            NAME,
            "value: String",
            other.type_name(),
        )),
        _ => Err(crate::safety::bad_arg(
            NAME,
            "secret_forget(value: String)",
            &format!("{} argument(s)", args.len()),
        )),
    }
}

/// `secret_clear()`: the number of secrets removed.
pub fn bi_secret_clear(args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    const NAME: &str = "secret_clear";
    if input.is_some() || !args.is_empty() {
        return Err(crate::safety::bad_arg(
            NAME,
            "no arguments",
            &format!("{} argument(s)", args.len() + usize::from(input.is_some())),
        ));
    }
    Ok(Value::Int(clear() as i64))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    /// The registry is process-wide; the tests that touch it run one at a time.
    static LOCK: Mutex<()> = Mutex::new(());

    fn lock() -> std::sync::MutexGuard<'static, ()> {
        LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[derive(Default)]
    struct Fake {
        input: VecDeque<io::Result<String>>,
        hidden: bool,
        hides: usize,
        restores: usize,
        shown: String,
        panic_on_read: bool,
    }

    impl Tty for Fake {
        fn hide(&mut self) -> io::Result<()> {
            self.hides += 1;
            self.hidden = true;
            Ok(())
        }
        fn restore(&mut self) {
            if self.hidden {
                self.restores += 1;
                self.hidden = false;
            }
        }
        fn read_chars(&mut self, out: &mut Zeroizing<String>) -> io::Result<usize> {
            if self.panic_on_read {
                panic!("the terminal went away");
            }
            match self.input.pop_front() {
                None => Ok(0),
                Some(Ok(s)) => {
                    out.push_str(&s);
                    Ok(s.chars().count())
                }
                Some(Err(e)) => Err(e),
            }
        }
        fn write(&mut self, text: &str) {
            self.shown.push_str(text);
        }
    }

    fn fake(chunks: &[&str]) -> Fake {
        Fake {
            input: chunks.iter().map(|s| Ok(s.to_string())).collect(),
            ..Fake::default()
        }
    }

    fn line(o: Outcome) -> String {
        match o {
            Outcome::Line(l) => l.to_string(),
            Outcome::Cancelled => "<cancelled>".into(),
            Outcome::Eof => "<eof>".into(),
            Outcome::TooLong => "<too long>".into(),
        }
    }

    #[test]
    fn a_line_is_read_without_echo_and_the_mode_is_restored() {
        let mut t = fake(&["hun", "ter2\r"]);
        let got = line(read_hidden(&mut t, "Password: ", None).unwrap());
        assert_eq!(got, "hunter2");
        assert_eq!((t.hides, t.restores, t.hidden), (1, 1, false));
        assert_eq!(t.shown, "Password: \r\n");
        assert!(!t.shown.contains("hunter2"));
    }

    #[test]
    fn backspace_and_kill_line_edit_and_controls_are_dropped() {
        let mut t = fake(&["abX\u{7f}c\u{8}\u{8}\u{8}xyz\u{15}ok\t\u{7}\n"]);
        assert_eq!(line(read_hidden(&mut t, "", None).unwrap()), "ok");
    }

    #[test]
    fn a_mask_shows_one_character_per_character_and_erases_with_it() {
        let mut t = fake(&["ab\u{7f}cé\r"]);
        let got = line(read_hidden(&mut t, "> ", Some('*')).unwrap());
        assert_eq!(got, "acé");
        assert_eq!(t.shown, "> **\u{8} \u{8}**\r\n");
    }

    #[test]
    fn escape_sequences_are_not_text_and_a_bracketed_paste_is() {
        // An arrow (CSI), F1 (SS3), Alt+x, and a bracketed paste whose line
        // break is kept out of the answer.
        let mut t = fake(&[
            "a\u{1b}[D\u{1b}OPb\u{1b}x",
            "\u{1b}[200~pa",
            "sted\n\u{1b}[201~",
            "\r",
        ]);
        assert_eq!(line(read_hidden(&mut t, "", None).unwrap()), "abpasted");
    }

    #[test]
    fn ctrl_c_cancels_and_restores_the_mode() {
        let mut t = fake(&["secr\u{3}et\r"]);
        assert_eq!(line(read_hidden(&mut t, "", None).unwrap()), "<cancelled>");
        assert_eq!((t.hides, t.restores), (1, 1));
    }

    #[test]
    fn ctrl_d_on_an_empty_line_and_end_of_input_end_the_read() {
        let mut t = fake(&["\u{4}"]);
        assert_eq!(line(read_hidden(&mut t, "", None).unwrap()), "<eof>");
        let mut t = fake(&["ab"]);
        assert_eq!(line(read_hidden(&mut t, "", None).unwrap()), "<eof>");
        assert_eq!(t.restores, 1);
    }

    #[test]
    fn an_error_or_a_signal_restores_the_mode() {
        let mut t = Fake {
            input: VecDeque::from([Ok("ab".to_string()), Err(io::Error::other("gone"))]),
            ..Fake::default()
        };
        assert!(read_hidden(&mut t, "", None).is_err());
        assert_eq!((t.restores, t.hidden), (1, false));
        let mut t = Fake {
            input: VecDeque::from([Err(io::Error::from(io::ErrorKind::Interrupted))]),
            ..Fake::default()
        };
        assert_eq!(line(read_hidden(&mut t, "", None).unwrap()), "<cancelled>");
        assert_eq!(t.restores, 1);
    }

    #[test]
    fn a_panic_restores_the_mode() {
        let mut t = Fake {
            panic_on_read: true,
            ..Fake::default()
        };
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = read_hidden(&mut t, "", None);
        }));
        assert!(r.is_err());
        assert_eq!((t.restores, t.hidden), (1, false));
    }

    #[test]
    fn an_over_long_answer_is_refused() {
        let long = "x".repeat(MAX_SECRET_BYTES + 1);
        let mut t = fake(&[&long]);
        assert_eq!(line(read_hidden(&mut t, "", None).unwrap()), "<too long>");
    }

    #[test]
    fn registered_secrets_are_replaced_in_text_bytes_values_and_json() {
        let _l = lock();
        clear();
        assert!(register("s3cr3t-T0ken"));
        assert!(register("4321"));
        assert_eq!(scrub_text("a s3cr3t-T0ken b"), "a [REDACTED] b");
        assert_eq!(scrub_text("xs3cr3t-T0keny"), "x[REDACTED]y");
        // A short one only as a whole word.
        assert_eq!(scrub_text("pin 4321."), "pin [REDACTED].");
        assert_eq!(scrub_text("54321 and 43210"), "54321 and 43210");
        // One of 1 to 3 characters only as a whole value or a whole line.
        assert!(register("7"));
        assert_eq!(scrub_text("step 7 of 9"), "step 7 of 9");
        assert_eq!(scrub_text("a\n7\r\nb\n7"), "a\n[REDACTED]\r\nb\n[REDACTED]");
        assert_eq!(scrub_text("7"), "[REDACTED]");
        assert_eq!(scrub_text("77\n"), "77\n");
        assert_eq!(scrub_value(&Value::Int(7)), Some(Value::Str(MARKER.into())));
        assert_eq!(scrub_value(&Value::Str("x 7".into())), None);
        assert_eq!(forget("7"), 1);
        assert!(matches!(scrub_text("nothing"), Cow::Borrowed(_)));
        assert_eq!(
            &*scrub_bytes(b"\xffs3cr3t-T0ken\xfe"),
            b"\xff[REDACTED]\xfe"
        );
        assert_eq!(
            scrub_value(&Value::Int(4321)),
            Some(Value::Str(MARKER.into()))
        );
        let mut rec = std::collections::BTreeMap::new();
        rec.insert("s3cr3t-T0ken".to_string(), Value::Str("4321".into()));
        let got = scrub_value(&Value::Array(vec![Value::Record(rec)])).unwrap();
        assert_eq!(
            format!("{got:?}"),
            format!(
                "{:?}",
                Value::Array(vec![Value::Record(
                    [(MARKER.to_string(), Value::Str(MARKER.into()))].into()
                )])
            )
        );
        let mut j = serde_json::json!({"k": "Bearer s3cr3t-T0ken", "n": 4321});
        assert!(scrub_json(&mut j));
        assert_eq!(
            j,
            serde_json::json!({"k": "Bearer [REDACTED]", "n": "[REDACTED]"})
        );
        assert_eq!(forget("4321"), 1);
        assert_eq!(scrub_text("pin 4321."), "pin 4321.");
        assert_eq!(clear(), 1);
        assert!(!active());
    }

    #[test]
    fn escaped_spellings_and_the_marker_itself_are_handled() {
        let _l = lock();
        clear();
        register("pa\"ss\\word");
        assert_eq!(
            scrub_text(r#"{"p":"pa\"ss\\word"}"#),
            r#"{"p":"[REDACTED]"}"#
        );
        // A secret that is part of the marker does not eat it.
        register("REDACTED");
        assert_eq!(scrub_text("[REDACTED] REDACTED"), "[REDACTED] [REDACTED]");
        // The longer secret wins over a shorter one inside it.
        register("abcdefgh");
        register("cdef12");
        assert_eq!(scrub_text("abcdefgh cdef12"), "[REDACTED] [REDACTED]");
        clear();
    }

    #[test]
    fn errors_keep_their_code_and_lose_the_secret() {
        let _l = lock();
        clear();
        register("tok-123456");
        let e = crate::safety::bad_arg("web_get", "a URL", "tok-123456");
        let s = scrub_error(&e).expect("scrubbed");
        let se = s.downcast_ref::<crate::safety::SafetyError>().unwrap();
        assert_eq!(se.got, MARKER);
        assert!(!s.to_string().contains("tok-123456"));
        let plain = anyhow::anyhow!("failed near tok-123456");
        assert_eq!(
            scrub_error(&plain).unwrap().to_string(),
            "failed near [REDACTED]"
        );
        clear();
    }

    #[test]
    fn an_ai_backend_never_sees_a_registered_secret() {
        let _l = lock();
        clear();
        register("sk-private-999");
        struct Recorder(std::sync::Arc<Mutex<Vec<String>>>);
        impl crate::ai::LlmBackend for Recorder {
            fn chat(&self, messages: &[crate::ai::ChatMessage]) -> Result<String> {
                let mut seen = self.0.lock().unwrap();
                for m in messages {
                    seen.push(m.content.clone());
                }
                Ok("ok".into())
            }
        }
        let seen = std::sync::Arc::new(Mutex::new(Vec::new()));
        let b = PrivateBackend(Box::new(Recorder(seen.clone())));
        use crate::ai::LlmBackend as _;
        b.chat(&[crate::ai::ChatMessage {
            role: "user".into(),
            content: "use sk-private-999 to log in".into(),
        }])
        .unwrap();
        assert_eq!(
            *seen.lock().unwrap(),
            vec!["use [REDACTED] to log in".to_string()]
        );
        clear();
    }

    #[test]
    fn options_are_checked() {
        let rec = |pairs: &[(&str, Value)]| {
            Value::Record(
                pairs
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.clone()))
                    .collect(),
            )
        };
        let o = options(
            "secret_read",
            &rec(&[
                ("mask", Value::Str("*".into())),
                ("confirm", Value::Bool(true)),
            ]),
        )
        .unwrap();
        assert_eq!((o.mask, o.confirm, o.allow_empty), (Some('*'), true, false));
        assert!(options("secret_read", &rec(&[("mask", Value::Str("**".into()))])).is_err());
        assert!(options("secret_read", &rec(&[("echo", Value::Bool(true))])).is_err());
        assert!(options("secret_read", &rec(&[("confirm", Value::Int(1))])).is_err());
    }

    /// The real console: the guard puts its mode back. Only where a console
    /// is attached (never on CI), and it reads nothing.
    #[cfg(windows)]
    #[test]
    fn the_console_mode_is_restored_after_hide() {
        let Ok(mut d) = sys::open() else {
            eprintln!("no console attached; skipped");
            return;
        };
        let Some(before) = d.mode() else {
            eprintln!("no console mode; skipped");
            return;
        };
        d.hide().unwrap();
        assert_eq!(
            d.mode().unwrap() & 0x7,
            0,
            "echo, line and processed input are off"
        );
        d.restore();
        assert_eq!(d.mode(), Some(before));
    }
}
