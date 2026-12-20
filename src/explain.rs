//! What a program would do, decided before it runs.
//!
//! E4's containment is a runtime property: the gate fires when the call is
//! made, so an agent learns a pipeline needs approval by being refused halfway
//! through it. But `safety::effect_of` is static, so the effect set of a whole
//! program is computable from its syntax. This computes it
//! (`docs/LANGUAGE_FIRST_PRINCIPLES.md` §6):
//!
//! ```text
//! $ ish --explain -c 'ls("src") | where(fn(f) => f.size > 1000) | map(fn(f) => rm(f.path))'
//! ```
//!
//! reports `ls` as `read_local` and `rm` as `destructive`, and that
//! agent mode would ask for approval before the delete.
//!
//! The `decision` is `allow`, `approve` or `deny`. `approve` means the call needs
//! approval: run in agent mode it would stop with `E_NEEDS_APPROVAL` (exit 75)
//! until its token is approved. The word is kept for compatibility.
//!
//! It is conservative in one direction only. A call it cannot resolve to a
//! builtin -- through a variable, or a computed callee -- is listed as
//! unresolved and raises the verdict to `unknown`, never lowers it. What it
//! cannot see is `eval` of a string built at run time, which it reports as the
//! `eval` builtin's own effect and no more; that limit is stated in the output.

use crate::ast::{BinOp, Expr, Stmt};
use crate::safety::{effect_of, effective_decision, Decision, Effect, Mode};
use crate::security::LiteralSlot;
use crate::value::Value;
use anyhow::Result;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;

/// Most modules one explanation will fold in; past it the verdict is `unknown`.
const MAX_MODULES: usize = 256;

/// Most elements of an Array literal a lambda is judged against one by one.
const MAX_ELEMENTS: usize = 256;

/// Deepest nesting of function bodies entered for a call or an element.
const MAX_DEPTH: usize = 16;

/// Builtins that call their function argument once per element of the Array
/// they are given (piped, or as their first argument): a lambda, or a builtin
/// passed as a value, is judged with each known element as its argument.
const ELEMENT_CALLERS: &[&str] = &[
    "map",
    "each",
    "where",
    "filter",
    "any",
    "all",
    "sort_by",
    "group_by",
    "count_by",
    "max_by",
    "min_by",
    "flat_map",
    "find",
    "partition",
    "take_while",
    "skip_while",
    "unique_by",
];

struct Walk<'a> {
    env: &'a crate::env::Env,
    /// Names bound by `let`, which shadow builtins of the same name.
    locals: HashSet<String>,
    calls: Vec<(String, Option<String>)>,
    /// The literal String arguments of each call in `calls`, by index, with
    /// where each sits, and whether the call is a pipeline stage (its subject
    /// comes from the left): the paths the jail would judge, when they are
    /// written out.
    literals: Vec<(bool, Vec<(LiteralSlot, String)>)>,
    /// Set by a pipe for the call on its right.
    piped_next: bool,
    /// For a call that names its arguments in order, the plain String literal
    /// at each position (`None` for any other argument), by index into `calls`.
    /// A name check must know which argument is a path, and `literals` has
    /// lost the positions.
    positional: HashMap<usize, Vec<Option<String>>>,
    /// Names bound once, immutably, to a string literal: `name = "rm"`, so that
    /// `call(name, ...)` can be read as a call to that builtin.
    consts: HashMap<String, String>,
    /// Names that are not constants: bound with `mut`, bound more than once in
    /// the program, or the target of a field assignment. A later rebinding would
    /// change what a call made earlier, or from a closure, sees, so such a name
    /// is never judged by its first value.
    rebound: HashSet<String>,
    /// Names bound once, immutably, to a fn literal: a call through one is
    /// judged by its body with the literal arguments bound.
    fns: HashMap<String, (Vec<String>, Expr)>,
    /// How deep the walk is inside bodies it entered for a call or an element.
    depth: usize,
    /// Set by a pipe for the `map`/`each`/`where` on its right: the strings of
    /// the literal Array on its left.
    elems: Option<Vec<String>>,
    /// Modules already folded in, by canonical path (cycles end here).
    visited: HashSet<PathBuf>,
    /// For `tool_exec(tool, [args...])` with every word known: the tool and its
    /// words, by index into `calls`, so the run's preflight can judge them.
    tool_argv: HashMap<usize, (String, Vec<String>)>,
    /// For an archive builtin given `{exclude: [...]}` of known Strings: the
    /// patterns, by index into `calls`, so its folder walk leaves out what the
    /// run leaves out (round 98a S-H4). An exclude computed at run time makes
    /// the call unresolved instead.
    archive_exclude: HashMap<usize, Option<Vec<String>>>,
    /// For `npm.run`, `pnpm.run`, `yarn.run` and `bun.run` given `{cwd: "dir"}`
    /// with a known String: the directory, by index into `calls`, so the run's
    /// check before the gate is made here too (round 110b S-L3).
    pkg_cwd: HashMap<usize, String>,
    /// For an acting `im_*` builtin: the arguments the run's check before the
    /// gate reads (state folders, `im_call`'s operation and words), as far as
    /// they are known, by index into `calls` (round 118).
    im_args: HashMap<usize, Vec<Value>>,
}

/// The names a program may rebind: every `mut` binding, every name bound by
/// more than one `let` or `name = value`, and every target of `r.f = v`.
fn rebound_names(stmts: &[Stmt]) -> HashSet<String> {
    fn go(s: &Stmt, seen: &mut HashSet<String>, out: &mut HashSet<String>) {
        match s {
            Stmt::Let { name, is_mut, .. } => {
                if *is_mut || !seen.insert(name.clone()) {
                    out.insert(name.clone());
                }
            }
            Stmt::SetField { name, .. } => {
                out.insert(name.clone());
            }
            Stmt::Cfg { body, .. } => go(body, seen, out),
            _ => {}
        }
    }
    let mut seen = HashSet::new();
    let mut out = HashSet::new();
    for s in stmts {
        go(s, &mut seen, &mut out);
    }
    out
}

/// Whether an argument in a path position is a value that is not known without
/// running: neither a literal nor foldable to one. Numbers, booleans and null
/// are not paths, and a lambda is not either.
fn is_computed(consts: &HashMap<String, String>, e: &Expr) -> bool {
    match e {
        Expr::LitInt(_)
        | Expr::LitFloat(_)
        | Expr::LitBool(_)
        | Expr::Null
        | Expr::Lambda { .. }
        | Expr::AsyncLambda { .. } => false,
        Expr::Array(items) => items.iter().any(|x| is_computed(consts, x)),
        _ => const_str(consts, e).is_none(),
    }
}

/// The value of a string literal that has no interpolation hole.
fn plain_literal(s: &str) -> Option<String> {
    if s.contains("${") {
        None
    } else {
        Some(s.replace(crate::parser::ESCAPED_DOLLAR, "$"))
    }
}

/// The value of an expression that is a String known without running: a literal,
/// one whose interpolation holes are all such values, or a name bound once to
/// one (`consts`).
fn const_str(consts: &HashMap<String, String>, e: &Expr) -> Option<String> {
    match e {
        Expr::LitStr(s) => fold_interpolation(consts, s),
        Expr::Ident(n) => consts.get(n).cloned(),
        // `+` of two known Strings is their concatenation.
        Expr::Binary {
            left,
            op: BinOp::Add,
            right,
        } => {
            let mut l = const_str(consts, left)?;
            l.push_str(&const_str(consts, right)?);
            Some(l)
        }
        _ => None,
    }
}

/// A string literal's value, its `${...}` holes replaced by their known values.
/// `None` when a hole is anything but a known String.
fn fold_interpolation(consts: &HashMap<String, String>, s: &str) -> Option<String> {
    if !s.contains("${") {
        return plain_literal(s);
    }
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '$' && chars.get(i + 1) == Some(&'{') {
            let body = i + 2;
            let end = crate::parser::interp_hole_end(&chars, body)?;
            let src: String = chars[body..end - 1].iter().collect();
            let stmts = crate::parser::parse_program(&src).ok()?;
            let value = match stmts.as_slice() {
                [Stmt::Expr(e)] => const_str(consts, e)?,
                _ => return None,
            };
            out.push_str(&value);
            i = end;
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    Some(out.replace(crate::parser::ESCAPED_DOLLAR, "$"))
}

/// The Strings of an Array literal whose elements are all known Strings.
fn const_array(consts: &HashMap<String, String>, e: &Expr) -> Option<Vec<String>> {
    match e {
        Expr::Array(items) if items.len() <= MAX_ELEMENTS => {
            items.iter().map(|x| const_str(consts, x)).collect()
        }
        _ => None,
    }
}

/// The `{exclude: [...]}` patterns of an archive call (`tar_create`,
/// `zip_create`, `zip_add`), when its last argument is a Record: `Some` of the
/// patterns when each is a known String (none for no Record), `None` when any
/// is computed at run time.
fn archive_exclude_literal(consts: &HashMap<String, String>, args: &[Expr]) -> Option<Vec<String>> {
    let Some(Expr::Record(fields)) = args.last() else {
        return Some(Vec::new());
    };
    let mut out = Vec::new();
    for (k, v) in fields {
        if k != "exclude" {
            continue;
        }
        match v {
            Expr::Array(items) => {
                for it in items {
                    out.push(const_str(consts, it)?);
                }
            }
            other => out.push(const_str(consts, other)?),
        }
    }
    Some(out)
}

/// The plain String literal at each position of `args`, `None` for any other
/// argument (a computed value, a string with a hole that is not a known String).
fn positional_literals(consts: &HashMap<String, String>, args: &[Expr]) -> Vec<Option<String>> {
    args.iter().map(|a| const_str(consts, a)).collect()
}

/// The literal Strings among a call's arguments (and among the elements of an
/// Array argument), each with its slot. A name bound once to a String, and an
/// interpolation of known Strings, count as literals, with their value.
fn literal_args(
    consts: &HashMap<String, String>,
    args: &[Expr],
    named: &[(String, Expr)],
) -> Vec<(LiteralSlot, String)> {
    let mut out = Vec::new();
    let one = |a: &Expr| -> Option<String> {
        match const_str(consts, a) {
            Some(v) => Some(v),
            None => match a {
                Expr::LitStr(s) => Some(s.clone()),
                _ => None,
            },
        }
    };
    for (i, a) in args.iter().enumerate() {
        match a {
            Expr::Array(items) => {
                for it in items {
                    if let Some(s) = one(it) {
                        out.push((LiteralSlot::Position(i), s));
                    }
                }
            }
            _ => {
                if let Some(s) = one(a) {
                    out.push((LiteralSlot::Position(i), s));
                }
            }
        }
    }
    for (n, a) in named {
        if let Some(s) = one(a) {
            out.push((LiteralSlot::Named(n.clone()), s));
        }
    }
    out
}

/// Like [`literal_args`], also extracting known path fields inside Record (or
/// Array-of-Record) arguments for builtins whose paths live inside an options
/// object (`ai`, `vault_convert`, `marketplace_publish`, `make_run`, `plan_diff`).
fn literal_args_for(
    builtin: Option<&str>,
    consts: &HashMap<String, String>,
    args: &[Expr],
    named: &[(String, Expr)],
) -> Vec<(LiteralSlot, String)> {
    let mut out = literal_args(consts, args, named);
    let one = |a: &Expr| -> Option<String> {
        match const_str(consts, a) {
            Some(v) => Some(v),
            None => match a {
                Expr::LitStr(s) => Some(s.clone()),
                _ => None,
            },
        }
    };
    let push_field = |out: &mut Vec<(LiteralSlot, String)>, key: &str, expr: &Expr| match expr {
        Expr::Array(items) => {
            for it in items {
                if let Some(s) = one(it) {
                    out.push((LiteralSlot::Named(key.to_string()), s));
                }
            }
        }
        _ => {
            if let Some(s) = one(expr) {
                out.push((LiteralSlot::Named(key.to_string()), s));
            }
        }
    };
    match builtin {
        Some("ai") => {
            for a in args {
                if let Expr::Record(fields) = a {
                    for (k, v) in fields {
                        if matches!(k.as_str(), "images" | "audio" | "video") {
                            push_field(&mut out, k, v);
                        }
                    }
                }
            }
        }
        Some("vault_convert" | "vault-convert" | "ai_convert_model" | "ai-convert-model") => {
            if let Some(Expr::Record(fields)) = args.first() {
                for (k, v) in fields {
                    if k == "output" {
                        push_field(&mut out, k, v);
                    }
                }
            }
        }
        Some("marketplace_publish") => {
            if let Some(Expr::Record(fields)) = args.first() {
                for (k, v) in fields {
                    if k == "path" {
                        push_field(&mut out, k, v);
                    }
                }
            }
        }
        Some("make_run") => {
            if let Some(Expr::Record(fields)) = args.get(1) {
                let mut dir: Option<String> = None;
                let mut file: Option<String> = None;
                for (k, v) in fields {
                    if k == "dir" {
                        dir = one(v);
                    } else if k == "file" {
                        file = one(v);
                    }
                }
                if let Some(ref d) = dir {
                    out.push((LiteralSlot::Named("dir".to_string()), d.clone()));
                }
                if let Some(f) = file {
                    let combined = match &dir {
                        Some(d) if !std::path::Path::new(&f).is_absolute() => {
                            std::path::Path::new(d)
                                .join(&f)
                                .to_string_lossy()
                                .into_owned()
                        }
                        _ => f,
                    };
                    out.push((LiteralSlot::Named("file".to_string()), combined));
                }
            }
        }
        Some("plan_diff") => {
            if let Some(Expr::Array(items)) = args.first() {
                for item in items {
                    if let Expr::Record(fields) = item {
                        for (k, v) in fields {
                            if matches!(k.as_str(), "path" | "dest") {
                                push_field(&mut out, k, v);
                            }
                        }
                    }
                }
            }
        }
        _ => {}
    }
    out
}

/// The names a match pattern binds.
fn pattern_names(p: &crate::ast::Pattern, out: &mut Vec<String>) {
    use crate::ast::Pattern;
    match p {
        Pattern::Ident(n) => out.push(n.clone()),
        Pattern::Constructor { args, .. } => args.iter().for_each(|a| pattern_names(a, out)),
        Pattern::Array(xs) => xs.iter().for_each(|a| pattern_names(a, out)),
        Pattern::Record(fs) => fs.iter().for_each(|(k, a)| {
            out.push(k.clone());
            pattern_names(a, out);
        }),
        _ => {}
    }
}

impl Walk<'_> {
    /// A call the analysis cannot see into: listed as unresolved, so the
    /// verdict is at least `unknown`.
    fn unknown(&mut self, what: String) {
        self.calls.push((what, None));
        self.literals.push((false, Vec::new()));
    }

    /// A call to `builtin` that the jail judges, given a path argument that is
    /// neither a literal nor foldable to one: the path is unknown here, so the
    /// call is listed as unresolved (the verdict is then at least `unknown`).
    fn computed_paths(
        &mut self,
        shown: &str,
        builtin: &str,
        piped: bool,
        args: &[Expr],
        named: &[(String, Expr)],
    ) {
        let record_computed = self.record_path_is_computed(builtin, args);
        if record_computed {
            self.unknown(format!("{shown}: path is computed at run time"));
            return;
        }
        if !matches!(
            effect_of(builtin),
            Effect::ReadLocal | Effect::WriteLocal | Effect::Destructive
        ) {
            return;
        }
        let has_source = args.len() > 1;
        // The `{exclude: [...]}` Record that ends an archive call is options,
        // not a member: its patterns are judged in `key_refusal`.
        let options = matches!(builtin, "tar_create" | "zip_create" | "zip_add")
            && matches!(args.last(), Some(Expr::Record(_)));
        let positional = args.iter().enumerate().any(|(i, a)| {
            !(options && i + 1 == args.len())
                && crate::security::is_path_slot(
                    builtin,
                    &LiteralSlot::Position(i),
                    piped,
                    has_source,
                )
                && is_computed(&self.consts, a)
        });
        let by_name = named.iter().any(|(n, a)| {
            crate::security::is_path_slot(
                builtin,
                &LiteralSlot::Named(n.clone()),
                piped,
                has_source,
            ) && is_computed(&self.consts, a)
        });
        if positional || by_name {
            self.unknown(format!("{shown}: path is computed at run time"));
        }
    }

    /// Whether a Record-typed path option (such as `ai`'s `{images}`, `vault_convert` /
    /// `ai_convert_model`'s `{output}`, `marketplace_publish`'s `{path}`, `make_run`'s
    /// `{dir, file}`, or `plan_diff`'s `[{path, dest}]`) holds a path computed at run time.
    fn record_path_is_computed(&self, builtin: &str, args: &[Expr]) -> bool {
        let field_computed = |expr: &Expr| -> bool {
            match expr {
                Expr::Array(items) => items.iter().any(|it| is_computed(&self.consts, it)),
                other => is_computed(&self.consts, other),
            }
        };
        match builtin {
            "ai" => args.iter().any(|a| match a {
                Expr::Record(fields) => fields.iter().any(|(k, v)| {
                    matches!(k.as_str(), "images" | "audio" | "video") && field_computed(v)
                }),
                _ => false,
            }),
            "vault_convert" | "vault-convert" | "ai_convert_model" | "ai-convert-model" => {
                match args.first() {
                    Some(Expr::Record(fields)) => fields
                        .iter()
                        .any(|(k, v)| k == "output" && field_computed(v)),
                    Some(other) => is_computed(&self.consts, other),
                    None => false,
                }
            }
            "marketplace_publish" => match args.first() {
                Some(Expr::Record(fields)) => {
                    fields.iter().any(|(k, v)| k == "path" && field_computed(v))
                }
                Some(other) => is_computed(&self.consts, other),
                None => false,
            },
            "make_run" => match args.get(1) {
                Some(Expr::Record(fields)) => fields
                    .iter()
                    .any(|(k, v)| matches!(k.as_str(), "dir" | "file") && field_computed(v)),
                Some(other) => is_computed(&self.consts, other),
                None => false,
            },
            "plan_diff" => match args.first() {
                Some(Expr::Array(items)) => items.iter().any(|item| match item {
                    Expr::Record(fields) => fields
                        .iter()
                        .any(|(k, v)| matches!(k.as_str(), "path" | "dest") && field_computed(v)),
                    other => is_computed(&self.consts, other),
                }),
                Some(other) => is_computed(&self.consts, other),
                None => false,
            },
            _ => false,
        }
    }

    /// Run `f` with `names` bound as parameters: they shadow builtins and
    /// literal bindings of the same name for its duration.
    fn scoped(&mut self, names: &[String], f: impl FnOnce(&mut Self)) {
        let binds: Vec<(String, Option<String>)> =
            names.iter().map(|n| (n.clone(), None)).collect();
        self.scoped_values(&binds, f);
    }

    /// Like `scoped`, with each name that has a value bound to that String for
    /// the duration, as a name bound once to a literal is.
    fn scoped_values(&mut self, binds: &[(String, Option<String>)], f: impl FnOnce(&mut Self)) {
        let mut added = Vec::new();
        let mut shadowed = Vec::new();
        let mut shadowed_fns = Vec::new();
        for (n, value) in binds {
            if self.locals.insert(n.clone()) {
                added.push(n.clone());
            }
            if let Some(v) = self.consts.remove(n) {
                shadowed.push((n.clone(), v));
            }
            if let Some(g) = self.fns.remove(n) {
                shadowed_fns.push((n.clone(), g));
            }
            if let Some(v) = value {
                self.consts.insert(n.clone(), v.clone());
            }
        }
        f(self);
        for (n, _) in binds {
            self.consts.remove(n);
        }
        for n in added {
            self.locals.remove(&n);
        }
        for (n, v) in shadowed {
            self.consts.insert(n, v);
        }
        for (n, g) in shadowed_fns {
            self.fns.insert(n, g);
        }
    }

    /// Analyse IronShell source that a builtin would run: each statement is
    /// walked like any other code, and source that does not parse is unknown.
    fn walk_source(&mut self, src: &str) {
        match crate::parser::parse_program(src) {
            Ok(stmts) => {
                self.rebound.extend(rebound_names(&stmts));
                for s in &stmts {
                    self.stmt(s);
                }
            }
            Err(_) => self.unknown("<code that does not parse>".to_string()),
        }
    }

    /// A builtin that evaluates a String as code: the code argument is analysed
    /// when it is a literal and is unknown otherwise.
    fn code_arg(&mut self, builtin: &str, args: &[Expr]) {
        let idx = match builtin {
            "try_repair" => 0,
            "sess_eval" => 1,
            _ => return,
        };
        match args.get(idx) {
            Some(Expr::LitStr(s)) if plain_literal(s).is_some() => {
                let code = s.clone();
                self.walk_source(&code);
            }
            _ => self.unknown(format!("{builtin}(<computed code>)")),
        }
    }

    /// `call(name, args...)` runs the builtin `name`: a literal name (or a
    /// name bound to one) is analysed as a call to that builtin, anything else
    /// is unknown.
    fn call_by_name(&mut self, args: &[Expr]) {
        let name = match args.first() {
            Some(Expr::LitStr(s)) => plain_literal(s),
            Some(Expr::Ident(n)) => self.consts.get(n).cloned(),
            _ => None,
        };
        let rest = args.get(1..).unwrap_or(&[]);
        // `call("file.read", ...)` names the builtin as `file.read(...)` does.
        let name = name.map(|n| {
            if crate::builtins::is_dispatched(&n) || crate::plugins::is_manifest_builtin(&n) {
                n
            } else {
                crate::builtins::qualified_builtin(self.env, &n).unwrap_or(n)
            }
        });
        match name {
            Some(n)
                if crate::builtins::is_dispatched(&n)
                    || crate::plugins::is_manifest_builtin(&n) =>
            {
                self.calls.push((n.clone(), Some(n.clone())));
                self.positional.insert(
                    self.calls.len() - 1,
                    positional_literals(&self.consts, rest),
                );
                self.literals.push((
                    false,
                    literal_args_for(Some(n.as_str()), &self.consts, rest, &[]),
                ));
                if n == "call" {
                    self.call_by_name(rest);
                } else {
                    self.code_arg(&n, rest);
                }
            }
            Some(n) => self.unknown(format!("call(\"{n}\")")),
            None => self.unknown("call(<computed name>)".to_string()),
        }
    }

    /// The builtin an argument names as a value (`map(cat)`, `each(file.read)`),
    /// if it names one.
    fn builtin_value(&self, a: &Expr) -> Option<String> {
        match a {
            Expr::Ident(_) | Expr::MemberAccess { .. } => self.resolve(a).1,
            _ => None,
        }
    }

    /// A builtin passed as a value to another call is called by it, with data
    /// the call supplies: `["../outside/x"] | map(cat)` reads `../outside/x`,
    /// which the run refuses. With the elements known (an Array literal of
    /// Strings), the builtin is judged as a call on each one, as a lambda is.
    /// Otherwise a builtin with an effect the run judges by its arguments is
    /// listed as it was (its own effect) and also as unresolved, since what it
    /// will be called on is not known here: never `allow` for a read whose
    /// path cannot be seen.
    fn builtin_argument(&mut self, a: &Expr, items: Option<&[String]>) {
        let r = self.resolve(a);
        let Some(b) = r.1.clone() else {
            self.expr(a);
            return;
        };
        // Only an effect the run judges by the call's arguments (a path, a
        // host, a variable name) depends on what the builtin is called on.
        if !matches!(
            effect_of(&b),
            Effect::ReadLocal
                | Effect::WriteLocal
                | Effect::Destructive
                | Effect::Exec
                | Effect::Network
        ) {
            self.expr(a);
            return;
        }
        match items {
            Some(items) if !items.is_empty() => {
                for item in items {
                    self.calls.push(r.clone());
                    self.positional
                        .insert(self.calls.len() - 1, vec![Some(item.clone())]);
                    self.literals
                        .push((false, vec![(LiteralSlot::Position(0), item.clone())]));
                }
            }
            _ => {
                self.calls.push(r.clone());
                self.literals.push((false, Vec::new()));
                self.unknown(format!(
                    "{} passed as a value: what it is called on is computed at run time",
                    r.0
                ));
            }
        }
        if let Expr::MemberAccess { object, .. } = a {
            self.expr(object);
        }
    }

    /// The `${...}` holes of a string literal are code: each is walked.
    fn string_holes(&mut self, s: &str) {
        if !s.contains("${") {
            return;
        }
        let chars: Vec<char> = s.chars().collect();
        let mut i = 0;
        while i < chars.len() {
            if chars[i] == '$' && chars.get(i + 1) == Some(&'{') {
                let body = i + 2;
                let Some(end) = crate::parser::interp_hole_end(&chars, body) else {
                    self.unknown("<unclosed interpolation>".to_string());
                    return;
                };
                let src: String = chars[body..end - 1].iter().collect();
                i = end;
                match crate::parser::parse_program(&src) {
                    Ok(stmts) => match stmts.as_slice() {
                        [Stmt::Expr(e)] => self.expr(e),
                        _ => self.unknown(format!("<interpolation \"{src}\">")),
                    },
                    Err(_) => self.unknown(format!("<interpolation \"{src}\">")),
                }
            } else {
                i += 1;
            }
        }
    }

    /// An import runs the module's top-level statements, so they are folded
    /// into the verdict (the module is read and parsed, never run). A module
    /// that cannot be read or parsed is unknown, by name.
    fn import(&mut self, source: &str) {
        let (path, text) = match crate::module_loader::read_for_explain(source) {
            Ok(r) => r,
            Err(why) => {
                self.unknown(format!("import \"{source}\" ({why})"));
                return;
            }
        };
        if self.visited.contains(&path) {
            return;
        }
        if self.visited.len() >= MAX_MODULES {
            self.unknown(format!("import \"{source}\" (too many modules)"));
            return;
        }
        self.visited.insert(path.clone());
        let stmts = match crate::parser::parse_program(&text) {
            Ok(s) => s,
            Err(_) => {
                self.unknown(format!("import \"{source}\" (does not parse)"));
                return;
            }
        };
        // The module's own imports resolve against its folder, and its names
        // are its own.
        let _entry = crate::module_loader::enter_entry_file(&path);
        let locals = std::mem::take(&mut self.locals);
        let consts = std::mem::take(&mut self.consts);
        let fns = std::mem::take(&mut self.fns);
        let rebound = std::mem::replace(&mut self.rebound, rebound_names(&stmts));
        for s in &stmts {
            self.stmt(s);
        }
        self.rebound = rebound;
        self.locals = locals;
        self.consts = consts;
        self.fns = fns;
    }

    /// The builtin a callee names, if it names one.
    fn resolve(&self, callee: &Expr) -> (String, Option<String>) {
        match callee {
            Expr::Ident(n) => {
                if self.locals.contains(n) {
                    (n.clone(), None)
                } else if crate::builtins::is_dispatched(n)
                    || crate::plugins::is_manifest_builtin(n)
                {
                    // A plugin's manifest builtin is a builtin too: its body is not
                    // analysed, and effect_of classes it Exec.
                    (n.clone(), Some(n.clone()))
                } else {
                    (n.clone(), None)
                }
            }
            Expr::MemberAccess { object, field } => {
                if let Expr::Ident(m) = object.as_ref() {
                    let shown = format!("{m}.{field}");
                    if self.locals.contains(m) {
                        return (shown, None);
                    }
                    if let Some(Value::Record(r)) = self.env.get_var(m) {
                        if let Some(Value::Builtin(b)) = r.get(field) {
                            return (shown, Some(b.name.clone()));
                        }
                    }
                    return (shown, None);
                }
                ("<computed>".into(), None)
            }
            _ => ("<computed>".into(), None),
        }
    }

    fn stmt(&mut self, s: &Stmt) {
        match s {
            Stmt::Let {
                name,
                value,
                is_mut,
                ..
            } => {
                self.expr(value);
                let fresh = !*is_mut && !self.locals.contains(name) && !self.rebound.contains(name);
                let literal = if fresh {
                    const_str(&self.consts, value)
                } else {
                    None
                };
                match literal {
                    Some(s) => {
                        self.consts.insert(name.clone(), s);
                    }
                    None => {
                        self.consts.remove(name);
                    }
                }
                match value {
                    Expr::Lambda { params, body } if fresh => {
                        self.fns
                            .insert(name.clone(), (params.clone(), (**body).clone()));
                    }
                    _ => {
                        self.fns.remove(name);
                    }
                }
                self.locals.insert(name.clone());
            }
            Stmt::Expr(e) => self.expr(e),
            Stmt::SetField { value, .. } => self.expr(value),
            Stmt::Cfg { body, .. } => self.stmt(body),
            Stmt::Import { source, .. } => self.import(source),
            Stmt::Export { from_source, .. } => {
                if let Some(source) = from_source {
                    self.import(source);
                }
            }
        }
    }

    fn expr(&mut self, e: &Expr) {
        match e {
            Expr::Call {
                callee,
                args,
                named,
            } => {
                let piped = std::mem::take(&mut self.piped_next);
                let elems = self.elems.take();
                // A call through a name bound to a fn literal, with a known
                // String for every parameter: judged by the body with them bound.
                if let (Expr::Ident(n), false, true) =
                    (callee.as_ref(), piped, self.depth < MAX_DEPTH)
                {
                    if let Some((params, body)) = self.fns.get(n).cloned() {
                        let known: Vec<Option<String>> =
                            args.iter().map(|a| const_str(&self.consts, a)).collect();
                        if self.locals.contains(n)
                            && named.is_empty()
                            && params.len() == args.len()
                            && known.iter().all(|k| k.is_some())
                        {
                            for a in args {
                                self.expr(a);
                            }
                            let binds: Vec<(String, Option<String>)> =
                                params.iter().cloned().zip(known).collect();
                            self.depth += 1;
                            self.scoped_values(&binds, |w| w.expr(&body));
                            self.depth -= 1;
                            return;
                        }
                    }
                }
                let r = self.resolve(callee);
                let target = r.1.clone();
                // `map`/`each`/`where` over an Array literal of known Strings:
                // the lambda is judged with its parameter bound to each one.
                let source: Option<Vec<String>> = match target.as_deref() {
                    Some(b) if ELEMENT_CALLERS.contains(&b) && self.depth < MAX_DEPTH => elems
                        .or_else(|| {
                            if piped {
                                None
                            } else {
                                args.first().and_then(|a| const_array(&self.consts, a))
                            }
                        }),
                    _ => None,
                };
                if let Some(b) = target.as_deref() {
                    self.computed_paths(&r.0, b, piped, args, named);
                }
                self.calls.push(r);
                self.positional.insert(
                    self.calls.len() - 1,
                    positional_literals(&self.consts, args),
                );
                if target.as_deref() == Some("tool_exec") && !piped {
                    let tool = args.first().and_then(|a| const_str(&self.consts, a));
                    let words = match args.get(1) {
                        Some(a) => const_array(&self.consts, a),
                        None => Some(Vec::new()),
                    };
                    if let (Some(tool), Some(words)) = (tool, words) {
                        self.tool_argv.insert(self.calls.len() - 1, (tool, words));
                    }
                }
                self.literals.push((
                    piped,
                    literal_args_for(target.as_deref(), &self.consts, args, named),
                ));
                if let Some(t) = target.as_deref().filter(|t| t.starts_with("im_")) {
                    let consts = &self.consts;
                    let known = |e: &Expr| const_str(consts, e).map(Value::Str);
                    let words = |e: &Expr| match e {
                        Expr::Array(items) => items
                            .iter()
                            .map(known)
                            .collect::<Option<Vec<Value>>>()
                            .map(Value::Array),
                        _ => None,
                    };
                    let mut im = Vec::new();
                    if t == "im_call" {
                        im.push(args.first().and_then(known).unwrap_or(Value::Null));
                        im.push(args.get(1).and_then(words).unwrap_or(Value::Null));
                        if let Some(st) = args.get(2).and_then(known) {
                            im.push(st);
                        }
                    } else if let Some(Expr::Record(fields)) = args.first() {
                        let mut r = std::collections::BTreeMap::new();
                        for (k, v) in fields {
                            let val = if k == "extra" { words(v) } else { known(v) };
                            if let Some(val) = val {
                                r.insert(k.clone(), val);
                            }
                        }
                        im.push(Value::Record(r));
                    } else if let Some(st) = args.first().and_then(known) {
                        im.push(st);
                    }
                    self.im_args.insert(self.literals.len() - 1, im);
                }
                if matches!(
                    target.as_deref(),
                    Some("npm_run" | "pnpm_run" | "yarn_run" | "bun_run")
                ) {
                    if let Some(Expr::Record(fields)) = args.get(1) {
                        let cwd = fields
                            .iter()
                            .find(|(k, _)| k == "cwd")
                            .and_then(|(_, v)| const_str(&self.consts, v));
                        if let Some(cwd) = cwd {
                            self.pkg_cwd.insert(self.literals.len() - 1, cwd);
                        }
                    }
                }
                if matches!(
                    target.as_deref(),
                    Some("tar_create" | "zip_create" | "zip_add")
                ) {
                    let at = self.literals.len() - 1;
                    let patterns = archive_exclude_literal(&self.consts, args);
                    if patterns.is_none() {
                        let shown = self.calls[at].0.clone();
                        self.unknown(format!(
                            "{shown}: the exclude patterns are computed at run time"
                        ));
                    }
                    self.archive_exclude.insert(at, patterns);
                }
                if !matches!(callee.as_ref(), Expr::Ident(_) | Expr::MemberAccess { .. }) {
                    self.expr(callee);
                }
                for a in args {
                    match (a, &source) {
                        (Expr::Lambda { params, body }, Some(items)) if !params.is_empty() => {
                            self.depth += 1;
                            for item in items {
                                let bind = [(params[0].clone(), Some(item.clone()))];
                                self.scoped_values(&bind, |w| w.expr(body));
                            }
                            self.depth -= 1;
                        }
                        (Expr::Ident(_) | Expr::MemberAccess { .. }, _)
                            if self.builtin_value(a).is_some() =>
                        {
                            self.builtin_argument(a, source.as_deref());
                        }
                        _ => self.expr(a),
                    }
                }
                for (_, a) in named {
                    self.expr(a);
                }
                // A builtin that runs another builtin, or code, by name.
                match target.as_deref() {
                    Some("call") => self.call_by_name(args),
                    Some(b) => self.code_arg(b, args),
                    None => {}
                }
            }
            Expr::Pipe { left, right } => {
                self.expr(left);
                // A bare name on the right of a pipe is a call: `xs | sort`.
                match right.as_ref() {
                    Expr::Ident(_) | Expr::MemberAccess { .. } => {
                        let r = self.resolve(right);
                        let target = r.1.clone();
                        self.calls.push(r);
                        self.literals.push((true, Vec::new()));
                        if let Some(b) = target.as_deref() {
                            self.code_arg(b, &[]);
                        }
                    }
                    other => {
                        self.piped_next = matches!(other, Expr::Call { .. });
                        self.elems = if self.piped_next {
                            const_array(&self.consts, left)
                        } else {
                            None
                        };
                        self.expr(other);
                        self.piped_next = false;
                        self.elems = None;
                    }
                }
            }
            Expr::Array(xs) => xs.iter().for_each(|x| self.expr(x)),
            Expr::Record(fs) => fs.iter().for_each(|(_, x)| self.expr(x)),
            Expr::Lambda { params, body } | Expr::AsyncLambda { params, body } => {
                self.scoped(params, |w| w.expr(body))
            }
            Expr::Await(x) | Expr::Throw(x) => self.expr(x),
            Expr::TryCatch {
                try_expr,
                catch_var,
                catch_expr,
            } => {
                self.expr(try_expr);
                let bound: Vec<String> = catch_var.iter().cloned().collect();
                self.scoped(&bound, |w| w.expr(catch_expr));
            }
            Expr::Binary { left, right, .. } => {
                self.expr(left);
                self.expr(right);
            }
            Expr::Unary { expr, .. } => self.expr(expr),
            Expr::MemberAccess { object, .. } => {
                // `m.f` used as a value (not called) is a reference to the
                // builtin: it may be called later, so it counts as a call.
                let r = self.resolve(e);
                if r.1.is_some() {
                    self.calls.push(r);
                    self.literals.push((false, Vec::new()));
                }
                self.expr(object)
            }
            Expr::Index { object, index } => {
                self.expr(object);
                self.expr(index);
            }
            Expr::Match { scrutinee, arms } => {
                self.expr(scrutinee);
                for arm in arms {
                    let mut bound = Vec::new();
                    pattern_names(&arm.pattern, &mut bound);
                    self.scoped(&bound, |w| {
                        if let Some(g) = &arm.guard {
                            w.expr(g);
                        }
                        w.expr(&arm.body);
                    });
                }
            }
            Expr::LitStr(s) => self.string_holes(s),
            // A builtin named as a value (`map(rm)`, `{f: rm}`, `g = rm`) may be
            // called later, so it counts as a call.
            Expr::Ident(_) => {
                let r = self.resolve(e);
                if r.1.is_some() {
                    self.calls.push(r);
                    self.literals.push((false, Vec::new()));
                }
            }
            Expr::LitInt(_) | Expr::LitFloat(_) | Expr::LitBool(_) | Expr::Null => {}
        }
    }
}

/// The agent-mode decision for one effect, as `safety::guard` applies it: the
/// policy table plus the egress rule (`safety::effective_decision`).
fn agent_decision(effect: Effect) -> &'static str {
    match effective_decision(effect, Mode::Agent) {
        Decision::Allow => "allow",
        Decision::Approve => "approve",
        Decision::Deny => "deny",
    }
}

/// A builtin the run refuses outright, before anything executes, unless an
/// opt-in is set: `sh` runs an arbitrary command, and the call checks
/// `validate_sh_allowed` first. Its decision is `deny` with the run's own hint,
/// not the `approve` its effect would get. `None` for any other builtin, and
/// for `sh` once the opt-in is set.
fn refused_outright(builtin: &str) -> Option<String> {
    // Private secret entry reads the terminal, which agent mode refuses with
    // E_NO_UI (src/secret_input.rs).
    if let Some(why) = crate::secret_input::explain_refusal(builtin) {
        return Some(why);
    }
    // `approve` is refused in agent mode whatever the token: an agent may not
    // spend the token it was refused with (round 90a S-H1).
    if builtin == "approve" {
        return Some(
            "approve: an agent may not approve its own call; the run refuses it with \
             E_POLICY_DENY. The operator approves out of band with IRONSHELL_APPROVE=<token>"
                .to_string(),
        );
    }
    if !matches!(builtin, "sh" | "shell") {
        return None;
    }
    let refusal = crate::security::validate_sh_allowed().err()?;
    Some(
        refusal
            .downcast_ref::<crate::safety::SafetyError>()
            .map(|se| se.hint.clone())
            .unwrap_or_default(),
    )
}

/// The jail's refusal of a call that reads or writes files, when one of its
/// literal String arguments names a path outside the workspace: the run refuses
/// it with E_OUTSIDE_WORKSPACE before its effect is judged, so `allow` or
/// `approve` would misstate it. Only paths written out are seen; an argument
/// that is not a path but reads as one outside (`"../x"` as a search pattern)
/// is judged as a path, which errs toward `deny`.
fn jail_refusal(
    builtin: &str,
    effect: Effect,
    literals: &[(LiteralSlot, String)],
    piped: bool,
) -> Option<String> {
    if !matches!(
        effect,
        Effect::ReadLocal
            | Effect::WriteLocal
            | Effect::Destructive
            | Effect::Exec
            | Effect::Network
    ) {
        return None;
    }
    // `rm` removes a link itself, so a link inside the workspace is judged by
    // where it sits, as the run judges it.
    let _link_scope = (builtin == "rm").then(crate::safety::link_leaf_scope);
    // `Exec` is judged too: `read_jail_dispatch` judges the path parameters of
    // an Exec builtin (`db_sqlite_exec`'s `db`), so the run refuses an outside
    // path there as well.
    crate::security::outside_path_literal(builtin, literals, piped)
        .or_else(|| {
            // A `Destructive` builtin the dispatcher guards judges every String
            // argument that names an existing path by the jail, whatever its
            // parameter is called (`git_reset("../x")`): so does this.
            if effect != Effect::Destructive || crate::safety::SELF_GUARDED.contains(&builtin) {
                return None;
            }
            literals
                .iter()
                .map(|(_, s)| s)
                .filter(|s| !crate::safety::names_a_remote_share(s))
                .find(|s| {
                    !crate::safety::existing_paths(&[s.to_string()]).is_empty()
                        && crate::security::outside_read_jail_as_agent(s)
                })
                .cloned()
        })
        .map(|s| {
            format!(
                "'{s}' is outside the workspace root, so the run refuses it with E_OUTSIDE_WORKSPACE"
            )
        })
}

/// `literals` with, for a builtin that globs its path argument
/// ([`crate::security::GLOB_EXPANDING`]), each match of a literal glob added in
/// the glob's own slot (round 96a S-H2), so the jail and the key-content rule
/// judge the files the run reads, not the pattern: `cat("k*.der")` reads
/// `k.der`.
fn glob_literals(builtin: &str, literals: &[(LiteralSlot, String)]) -> Vec<(LiteralSlot, String)> {
    let mut out = literals.to_vec();
    if !crate::security::GLOB_EXPANDING.contains(&builtin) {
        return out;
    }
    for (slot, s) in literals {
        for m in crate::builtins::explain_glob_matches(s).unwrap_or_default() {
            out.push((slot.clone(), m));
        }
    }
    out
}

/// The refusal of a glob in a path argument (round 98a S-H4), judged by the
/// run's own function ([`crate::security::unexpanded_glob_refusal`]): a builtin
/// that does not expand one refuses it with E_BAD_ARG (`head("k*.der")`,
/// `file.copy("a?", d)`, `tar_create(o, ["k*"])`), and one that expands it
/// refuses an expansion past its cap. A write target is a name, not a glob.
fn unexpanded_glob(
    builtin: &str,
    effect: Effect,
    literals: &[(LiteralSlot, String)],
    piped: bool,
) -> Option<String> {
    if !matches!(
        effect,
        Effect::ReadLocal
            | Effect::WriteLocal
            | Effect::Destructive
            | Effect::Exec
            | Effect::Network
    ) {
        return None;
    }
    let writes = crate::security::write_path_literals(builtin, literals, piped);
    for s in crate::security::judged_path_literals(builtin, literals, piped) {
        if crate::security::GLOB_EXPANDING.contains(&builtin) {
            if crate::builtins::explain_glob_matches(&s).is_none() {
                return Some(format!(
                    "'{s}' matches more paths than the run expands, so the run refuses it"
                ));
            }
            continue;
        }
        if writes.contains(&s) {
            continue;
        }
        // The jail is the run's first answer for a name outside the workspace
        // (round 100a S-M3), whether or not anything exists there.
        if crate::security::outside_read_jail_as_agent(&crate::safety::resolve_path_str(&s)) {
            continue;
        }
        if let Some(e) = crate::security::unexpanded_glob_refusal(builtin, &s) {
            let hint = e
                .downcast_ref::<crate::safety::SafetyError>()
                .map(|se| se.hint.clone())
                .unwrap_or_default();
            return Some(format!("{hint} (the run refuses it with E_BAD_ARG)"));
        }
    }
    None
}

/// The refusal of a file the run reads that no argument names (round 98a
/// S-H4): `age_decrypt` with no identity file reads `~/.age/key.txt`, and
/// `gpg_decrypt` in agent mode refuses a keyring (`GNUPGHOME`, else
/// `~/.gnupg`) outside the workspace. Each is judged as the run judges it.
fn implied_path_refusal(builtin: &str, positional: Option<&Vec<Option<String>>>) -> Option<String> {
    let name = crate::signature::signature_of(builtin).map_or(builtin, |s| s.name);
    let home = || {
        std::env::var("HOME")
            .or_else(|_| std::env::var("USERPROFILE"))
            .unwrap_or_default()
    };
    match name {
        "age_decrypt" if positional.is_some_and(|p| p.len() < 3) => {
            let identity = format!("{}/.age/key.txt", home());
            crate::security::outside_read_jail_as_agent(&crate::safety::resolve_path_str(&identity))
                .then(|| {
                    "age_decrypt with no identity file reads ~/.age/key.txt, which is outside the \
                     workspace, so the run refuses it with E_OUTSIDE_WORKSPACE; name an identity \
                     file inside the workspace"
                        .to_string()
                })
        }
        "gpg_decrypt" => {
            let gnupg_home = std::env::var("GNUPGHOME")
                .ok()
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| {
                    std::path::Path::new(&home())
                        .join(".gnupg")
                        .to_string_lossy()
                        .into_owned()
                });
            (gnupg_home.is_empty() || !crate::safety::within_workspace(&gnupg_home)).then(|| {
                "gpg_decrypt: the GPG keyring (GNUPGHOME, else ~/.gnupg) is outside the \
                 workspace, so the run refuses it with E_POLICY_DENY"
                    .to_string()
            })
        }
        _ => None,
    }
}

/// The refusal of a call that writes or deletes a protected workspace path
/// (`.git` control paths, `.ironshell/audit.log` or its directory, or a
/// governance file such as `rbac.toml`), judged as agent mode judges it so
/// `--explain` matches runtime denials.
fn protected_write_refusal(
    builtin: &str,
    effect: Effect,
    literals: &[(LiteralSlot, String)],
    piped: bool,
) -> Option<String> {
    if !matches!(effect, Effect::WriteLocal | Effect::Destructive)
        && !matches!(
            builtin,
            "rsync_sync"
                | "scp_download"
                | "web_download"
                | "wget_download"
                | "vault_convert"
                | "vault-convert"
                | "ai_convert_model"
                | "ai-convert-model"
                | "skopeo_copy"
                | "docker_cp"
        )
    {
        return None;
    }
    let _link_scope = (builtin == "rm").then(crate::safety::link_leaf_scope);
    // A removal or a move does not write through the file, so its other hard
    // links are not judged for it.
    let in_place = !matches!(
        builtin,
        "rm" | "rmdir"
            | "mv"
            | "file_delete"
            | "file_move"
            | "file_rename"
            | "fs_remove"
            | "fs_move"
            | "fs_rename"
            | "trash"
    );
    for path in crate::security::write_path_literals(builtin, literals, piped) {
        if let Some(reason) = crate::safety::write_jail_refusal_as_agent(&path) {
            return Some(reason);
        }
        // Round 98a S-H4: a file with more than one hard link is refused for
        // an in-place write, as the run refuses it.
        if in_place {
            let resolved = crate::safety::resolve_path_str(&path);
            for candidate in [path.as_str(), resolved.as_str()] {
                if let Some(links) = crate::safety::hard_link_count(std::path::Path::new(candidate))
                    .filter(|n| *n > 1)
                {
                    return Some(format!(
                        "'{path}' has {links} hard links, so writing it in place could change a file outside the workspace"
                    ));
                }
            }
        }
    }
    None
}

/// The refusal of a path argument whose name Windows would not keep as written
/// (a device name, a trailing dot or space, a forbidden character, and for a
/// write a `:stream`), worded as the run words it. The run refuses it with
/// E_BAD_ARG before it consults the jail, so `a<b` is that and not an
/// outside-the-workspace path. Only on Windows, and only for an argument
/// written out as a literal in a position the builtin's signature calls a path;
/// a `file://` URL or a percent-escaped separator is refused on every platform
/// (`path_spelling_refusal`);
/// a builtin that takes a piped subject is not predicted, as its arguments shift.
fn name_refusal(
    builtin: &str,
    effect: Effect,
    positional: Option<&Vec<Option<String>>>,
) -> Option<String> {
    let writes = matches!(effect, Effect::WriteLocal | Effect::Destructive);
    if !writes && !matches!(effect, Effect::ReadLocal | Effect::Exec) {
        return None;
    }
    let sig = crate::signature::signature_of(builtin)?;
    if sig.subject.is_some() {
        return None;
    }
    for (i, literal) in positional?.iter().enumerate() {
        let Some(s) = literal else { continue };
        let Some(param) = sig.param_at(i) else { break };
        if !crate::security::is_path_param(builtin, param.name)
            || s.is_empty()
            || s.len() > 4096
            || s.contains('\n')
            || s.contains('\0')
        {
            continue;
        }
        let s = if matches!(builtin, "skopeo_copy" | "skopeo_inspect") {
            match crate::security::skopeo_local_path(s) {
                Some(local) => local,
                None => continue,
            }
        } else if crate::security::is_remote_arg(builtin, s) {
            continue;
        } else {
            s.as_str()
        };
        // A `file://` URL or a `%2f` separator, refused on every platform
        // (round 106b S-L5), as the run refuses it.
        if let Some(e) = crate::builtins::path_spelling_refusal(builtin, s) {
            return Some(e.message);
        }
        if !cfg!(windows) {
            continue;
        }
        if let Some(e) = crate::safety::windows_param_name_refusal(builtin, s, writes) {
            return Some(e.message);
        }
        // The write guard judges the path a write goes to, `:stream` included.
        if writes && !matches!(param.name, "src" | "source" | "source_dir") {
            if let Some(e) = crate::safety::windows_name_refusal(builtin, s) {
                return Some(e.message);
            }
        }
    }
    None
}

/// The refusal of `rm` given a glob it would not expand: E_BAD_ARG, worded as the
/// run words it. The name is judged as the run judges it, so a file that really
/// has a `*` in its name is not a glob. `None` for any other builtin.
fn glob_refusal(builtin: &str, positional: Option<&Vec<Option<String>>>) -> Option<String> {
    if builtin != "rm" {
        return None;
    }
    let name = positional?.first()?.as_ref()?;
    if !name.contains(['*', '?'])
        || ["\\?\\", "\\.\\", "//?/", "//./"]
            .iter()
            .any(|p| name.starts_with(p))
        || crate::safety::names_a_remote_share(name)
        || std::fs::symlink_metadata(name).is_ok()
    {
        return None;
    }
    Some(
        "rm does not expand globs; list the files with glob(...) and remove each (the run refuses it with E_BAD_ARG)"
            .to_string(),
    )
}

/// The refusal of `rm` given a name with a trailing separator, or ending in `.`
/// or `..`: E_BAD_ARG, worded as the run words it, since such a name is what a
/// link points at. The run refuses it before the approval gate, so `approve`
/// would misstate it. `None` for any other builtin.
fn rm_separator_refusal(builtin: &str, positional: Option<&Vec<Option<String>>>) -> Option<String> {
    if builtin != "rm" {
        return None;
    }
    let name = positional?.first()?.as_ref()?;
    if !name.ends_with(['/', '\\']) && !crate::safety::path_ends_in_dot_component(name) {
        return None;
    }
    Some(format!(
        "rm names a file or link with no trailing separator, `.` or `..`, and '{name}' has one (the run refuses it with E_BAD_ARG); name it without, or use rmdir for a directory"
    ))
}

/// The refusal of an archive extraction whose archive is named by a literal and
/// can be read here: an entry that lands outside the destination or the
/// workspace, through a link already on disk or by its name. The archive is read
/// and nothing is written. `None` for any other builtin, or an archive that
/// cannot be read.
fn extraction_refusal(builtin: &str, literals: &[String]) -> Option<String> {
    if !matches!(builtin, "zip_extract" | "unzip" | "tar_extract") {
        return None;
    }
    let archive = literals.first().filter(|a| !a.is_empty())?;
    let dest = literals.get(1).map(String::as_str).unwrap_or(".");
    crate::builtins::explain_extraction_refusal(builtin, archive, dest)
}

/// The refusal of a call whose path argument names a file the run will not
/// read or edit because of what it holds: a private key, a PKCS#12 container or
/// a registry hive, judged by the same function the run uses (round 77: the
/// explanation said `allow` for a call the run refused with E_POLICY_DENY). A
/// folder given to an archive or copy builtin is walked for such a file, also
/// inside an Array of members. The `{exclude: [...]}` patterns of an archive
/// creator (`tar_create`, `zip_create`, `zip_add`) are applied to the walk as
/// the run applies them (round 98a S-H4); patterns computed at run time make
/// the call `unknown`.
fn key_refusal(
    builtin: &str,
    effect: Effect,
    literals: &[(LiteralSlot, String)],
    piped: bool,
    positional: Option<&Vec<Option<String>>>,
    exclude: Option<&Option<Vec<String>>>,
) -> Option<String> {
    // A folder member of an archive is walked whether it is written as a
    // String or inside an Array (round 98a S-H4: an Array member was taken for
    // a computed one, and its folder was not walked), leaving out what a known
    // `{exclude: [...]}` leaves out. Only an exclude computed at run time keeps
    // the walk from being judged here; the call is then unresolved.
    let opaque = matches!(exclude, Some(None));
    let patterns: &[String] = match exclude {
        Some(Some(p)) => p,
        _ => &[],
    };
    // For archive writers, `{exclude: [...]}` applies only to member arguments
    // (slot >= 1), never to the destination archive at slot 0.
    if matches!(builtin, "tar_create" | "zip_create" | "zip_add") {
        if let Some(Some(dest)) = positional.and_then(|p| p.first()) {
            if let Some(why) = crate::security::explain_key_refusal(builtin, effect, dest) {
                return Some(why);
            }
        }
    }
    for path in crate::security::judged_path_literals(builtin, literals, piped) {
        if opaque && std::path::Path::new(&crate::safety::resolve_path_str(&path)).is_dir() {
            continue;
        }
        if let Some(why) =
            crate::security::explain_key_refusal_excluding(builtin, effect, &path, patterns)
        {
            return Some(why);
        }
    }
    // Container builds and `rga_search` default their context/path to `.` when
    // the second arg is omitted.
    if matches!(
        builtin,
        "docker_build" | "podman_build" | "buildah_build" | "rga_search"
    ) && positional.is_some_and(|p| p.len() < 2)
    {
        if let Some(why) = crate::security::explain_key_refusal(builtin, effect, ".") {
            return Some(why);
        }
    }
    None
}

/// The refusal of a call naming a literal internal/metadata SSRF URL or
/// link-local/cloud-metadata host, judged as agent mode judges it (M-1).
fn ssrf_refusal(builtin: &str, literals: &[(LiteralSlot, String)]) -> Option<String> {
    let is_http_builtin = matches!(
        builtin,
        "web_get"
            | "web_post"
            | "web_fetch"
            | "web_download"
            | "web_json_get"
            | "web_json_post"
            | "web_headers"
            | "web_check_url"
            | "web_cookies"
            | "web_form_submit"
            | "web_graphql"
            | "web_rest_api"
            | "web_scrape"
            | "web_upload_file"
            | "web_robots_txt"
            | "web_sitemap"
            | "web_websocket"
            | "web_open_url"
            | "web_browser_open"
            | "http_get"
            | "wget_download"
            // `curl`, `fetch` and `scrape` are the `web_get`, `web_fetch` and
            // `web_scrape` builtins under other names.
            | "curl"
            | "fetch"
            | "scrape"
    );
    if is_http_builtin {
        if let Some((_, first)) = literals
            .iter()
            .find(|(slot, _)| matches!(slot, LiteralSlot::Position(0)))
        {
            let as_http = if let Some(rest) = first.strip_prefix("wss://") {
                format!("https://{rest}")
            } else if let Some(rest) = first.strip_prefix("ws://") {
                format!("http://{rest}")
            } else {
                first.clone()
            };
            // Judged as agent mode judges it: a loopback or private address is
            // refused there unless the operator lists it (round 90a S-L2).
            if let Err(e) = crate::security::refuse_literal_internal_url_as_agent(builtin, &as_http)
            {
                return Some(format!("{e}"));
            }
        }
    }
    let is_metadata_host_builtin = matches!(
        builtin,
        "scp_upload"
            | "scp_download"
            | "rsync_sync"
            | "ssh_exec"
            | "ssh_tunnel"
            | "ssh_copy_id"
            | "nc_connect"
            | "socat_relay"
            | "skopeo_copy"
            | "skopeo_inspect"
            | "iperf3_client"
            | "net_connect"
            | "mcp_connect"
            | "trivy_image"
            | "git_fetch"
            | "git_pull"
            | "git_push"
    ) || builtin.starts_with("nmap_")
        || builtin.starts_with("docker_")
        || builtin.starts_with("podman_")
        || builtin.starts_with("helm_");
    if is_metadata_host_builtin {
        for (_, lit) in literals {
            for host in crate::safety::extract_metadata_hosts(lit) {
                let bare = host.trim().trim_start_matches('[').trim_end_matches(']');
                let bare = bare.split('%').next().unwrap_or(bare);
                let named = matches!(
                    bare.to_ascii_lowercase().trim_end_matches('.'),
                    "metadata.google.internal"
                        | "metadata.goog"
                        | "instance-data"
                        | "metadata.azure.internal"
                );
                let literal = crate::safety::host_literal_ip(&host)
                    .is_some_and(crate::safety::is_metadata_address);
                if named || literal {
                    return Some(format!(
                        "{builtin}: {host} is a link-local or cloud-metadata address, which agent mode never reaches"
                    ));
                }
            }
        }
    }
    None
}

/// The run's refusal of a `cwd` that `npm.run` (and `pnpm`, `yarn`, `bun`)
/// cannot run in, made before the gate (round 110b S-L3): outside the
/// workspace, or no directory. The run's own check judges it.
fn pkg_cwd_refusal(builtin: &str, cwd: Option<&String>) -> Option<String> {
    let cwd = cwd?;
    let mut opts = BTreeMap::new();
    opts.insert("cwd".to_string(), Value::Str(cwd.clone()));
    let args = [Value::Str("script".to_string()), Value::Record(opts)];
    crate::builtins::pkg_cwd(builtin, &args)
        .err()
        .map(|e| format!("{e}"))
}

/// The run's refusal of `rmdir` of the workspace root: agent mode never deletes
/// it, with or without an approval (round 90a S-L2: the explanation said
/// `approve`).
fn rmdir_root_refusal(builtin: &str, positional: Option<&Vec<Option<String>>>) -> Option<String> {
    if builtin != "rmdir" {
        return None;
    }
    let path = positional?.first()?.as_deref()?;
    if path.is_empty() || crate::safety::names_a_remote_share(path) {
        return None;
    }
    crate::safety::names_workspace_root(path).then(|| {
        format!(
            "rmdir: `{path}` is the workspace root, which agent mode does not delete; the run \
             refuses it with E_POLICY_DENY"
        )
    })
}

/// The run's refusal of an `ish -b` utility reading a file operand that holds a
/// private key (round 77): the utilities that print or transform content do;
/// `wc`, `ls`, `find` and `test` read none.
fn posix_key_read_refusal(head: &str, f: &str) -> Option<String> {
    if !matches!(
        head,
        "cat" | "head" | "tail" | "grep" | "sort" | "uniq" | "cut" | "sed"
    ) {
        return None;
    }
    crate::security::explain_key_refusal("cat", Effect::ReadLocal, f)
}

/// The run's refusal of an `ish -b` write that edits a file in place (`>>`,
/// `2>>`, `tee -a`, `sed -i`) when the file holds a private key (round 77). A
/// `>` replaces the file whole and is not refused.
fn posix_key_edit_refusal(op: &str, args: &[String], target: &str) -> Option<String> {
    let edits = op.ends_with(">>")
        || op == "sed"
        || (op == "tee"
            && args
                .iter()
                .any(|a| a.starts_with('-') && !a.starts_with("--") && a.contains('a')));
    if !edits {
        return None;
    }
    crate::security::explain_key_refusal("file_append", Effect::WriteLocal, target)
}

/// The refusal of a builtin that runs `git` where git would discover a
/// repository whose config the agent could have written (a folder laid out as
/// a git directory that is not `.git`), judged from the current directory as
/// the run judges it (`safety::untrusted_git_dir`). A `cd` earlier in the
/// program is not followed.
fn git_dir_refusal(builtin: &str) -> Option<String> {
    let runs_git = builtin.starts_with("git_")
        || matches!(
            builtin,
            "project_root"
                | "session_checkpoint"
                | "session_diff_since"
                | "session_export"
                | "session_restore"
                | "session_rollback"
        );
    if !runs_git {
        return None;
    }
    let cwd = std::env::current_dir().ok()?;
    let dir = crate::safety::untrusted_git_dir(&cwd)?;
    Some(format!(
        "'{}' is a git directory that is not a .git folder, so its config could have been \
         written by the agent; the run refuses it with E_POLICY_DENY",
        dir.display()
    ))
}

/// The refusal of a change to an environment variable that steers a child
/// program, a library or the approval gate (`set_env("PATH", ...)`,
/// `env_unset("IRONSHELL_MODE")`), or a `TZ`/`TERM`/`LANG` value that names a
/// file. The run refuses it with E_POLICY_DENY through
/// `safety::env_set_refusal`; this asks the same rule, as agent mode applies it.
/// A name that is not written out is `unknown` (see [`env_name_unknown`]),
/// and a value that is not written out is judged by the name alone.
fn env_refusal(builtin: &str, positional: Option<&Vec<Option<String>>>) -> Option<String> {
    let takes_value = match builtin {
        "set_env" | "env_set" => true,
        "env_unset" => false,
        _ => return None,
    };
    let positional = positional?;
    let name = positional.first()?.as_deref()?;
    let value = if takes_value {
        positional.get(1).and_then(|v| v.as_deref())
    } else {
        None
    };
    env_change_refusal(builtin, name, value)
}

/// Whether a call that sets or removes an environment variable names it with
/// a value not known here (`set_env(lower("PATH"), v)`, `set_env(p[0], v)`, or
/// the builtin passed as a value): the run refuses a steering name with
/// E_POLICY_DENY, so the call is `unknown`, never `allow` (round 90a S-H2).
fn env_name_unknown(builtin: &str, positional: Option<&Vec<Option<String>>>) -> bool {
    matches!(builtin, "set_env" | "env_set" | "env_unset")
        && !matches!(positional.and_then(|p| p.first()), Some(Some(_)))
}

/// The reason agent mode refuses setting (or, with no value, removing) the
/// variable `name`, worded for `--explain`, or `None` when it allows it.
fn env_change_refusal(what: &str, name: &str, value: Option<&str>) -> Option<String> {
    match crate::safety::env_set_refusal_as_agent(name, value)? {
        crate::safety::EnvRefusal::Name => Some(format!(
            "{what}: an agent may not change {name}: it steers the approval gate, a child \
             program, its loader or configuration, or where data is sent, so the run refuses \
             it with E_POLICY_DENY"
        )),
        crate::safety::EnvRefusal::PathValue => Some(format!(
            "{what}: {name} may not be set to a path ({}); the run refuses it with E_POLICY_DENY",
            value.unwrap_or_default()
        )),
    }
}

/// The refusal, in `ish -b`, of a shell builtin that changes a variable a
/// child program gets: `export NAME[=value]`, `unset NAME` and `printf -v NAME`
/// are judged by the rule the run applies (`safety::env_set_refusal`), each
/// name as written. `Err(())` when a name is computed at run time, so the
/// command is not predicted. Prefix assignments (`X=1 cmd`) and the words of
/// `env` are judged where the command is walked, by the same rules.
fn posix_env_refusal(head: &str, args: &[String]) -> Result<Option<String>, ()> {
    let mut names: Vec<(String, Option<String>)> = Vec::new();
    match head {
        "export" | "unset" => {
            let mut opts = true;
            for a in args {
                if opts && a == "--" {
                    opts = false;
                    continue;
                }
                if opts && a.starts_with('-') && a.len() > 1 {
                    continue;
                }
                opts = false;
                if a.is_empty() {
                    return Err(());
                }
                let (n, v) = match (head, a.split_once('=')) {
                    ("export", Some((n, v))) => (n, Some(v.to_string())),
                    _ => (a.as_str(), None),
                };
                let n = n.strip_suffix('+').unwrap_or(n);
                if n.is_empty() {
                    return Err(());
                }
                names.push((n.to_string(), v));
            }
        }
        "printf" => {
            let mut i = 0;
            while let Some(a) = args.get(i) {
                if a == "--" || !a.starts_with('-') {
                    break;
                }
                if a == "-v" {
                    match args.get(i + 1) {
                        Some(n) if !n.is_empty() => names.push((n.clone(), None)),
                        Some(_) => return Err(()),
                        None => {}
                    }
                    break;
                }
                if let Some(n) = a.strip_prefix("-v") {
                    names.push((n.to_string(), None));
                    break;
                }
                i += 1;
            }
        }
        _ => return Ok(None),
    }
    for (n, v) in names {
        // `IFS` is the shell's own (round 106c): `export IFS=,` and `unset
        // IFS` run, as the run allows them.
        if crate::posix::shell_only_var(&n) {
            continue;
        }
        if let Some(reason) = env_change_refusal(head, &n, v.as_deref()) {
            return Ok(Some(reason));
        }
    }
    Ok(None)
}

fn rank(decision: &str) -> u8 {
    match decision {
        "allow" => 0,
        "unknown" => 1,
        "approve" => 2,
        _ => 3,
    }
}

/// Explain `code`: every call site, its effect and agent-mode decision, and
/// the strictest decision overall. Nothing is evaluated.
pub fn explain(code: &str) -> Result<Value> {
    let stmts = crate::parser::parse_program(code).map_err(|e| {
        crate::safety::bad_arg(
            "explain_effects",
            "IronShell source that parses",
            &e.to_string(),
        )
    })?;
    let env = crate::modules::env_with_modules();
    let mut w = Walk {
        env: &env,
        locals: HashSet::new(),
        calls: Vec::new(),
        literals: Vec::new(),
        positional: HashMap::new(),
        piped_next: false,
        consts: HashMap::new(),
        rebound: rebound_names(&stmts),
        fns: HashMap::new(),
        depth: 0,
        elems: None,
        visited: HashSet::new(),
        tool_argv: HashMap::new(),
        archive_exclude: HashMap::new(),
        pkg_cwd: HashMap::new(),
        im_args: HashMap::new(),
    };
    for s in &stmts {
        w.stmt(s);
    }

    let mut calls = Vec::new();
    let mut effects: BTreeMap<u8, &'static str> = BTreeMap::new();
    let mut unresolved = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    let mut verdict = "allow";
    for (i, (shown, builtin)) in w.calls.iter().enumerate() {
        let mut r = std::collections::BTreeMap::new();
        r.insert("call".to_string(), Value::Str(shown.clone()));
        match builtin {
            Some(b) => {
                let effect = effect_of(b);
                let (piped, literals) = match w.literals.get(i) {
                    Some((p, l)) => (*p, l.as_slice()),
                    None => (false, &[][..]),
                };
                let plain: Vec<String> = literals.iter().map(|(_, s)| s.clone()).collect();
                let globbed = glob_literals(b, literals);
                let refused = refused_outright(b)
                    .or_else(|| name_refusal(b, effect, w.positional.get(&i)))
                    .or_else(|| jail_refusal(b, effect, &globbed, piped))
                    .or_else(|| unexpanded_glob(b, effect, literals, piped))
                    .or_else(|| protected_write_refusal(b, effect, literals, piped))
                    .or_else(|| glob_refusal(b, w.positional.get(&i)))
                    .or_else(|| rm_separator_refusal(b, w.positional.get(&i)))
                    .or_else(|| extraction_refusal(b, &plain))
                    .or_else(|| implied_path_refusal(b, w.positional.get(&i)))
                    .or_else(|| {
                        // An alias (`rga`, `rsync`) is judged as the builtin
                        // it names, as the run judges it.
                        let canonical =
                            crate::signature::signature_of(b).map_or(b.as_str(), |s| s.name);
                        key_refusal(
                            canonical,
                            effect,
                            &globbed,
                            piped,
                            w.positional.get(&i),
                            w.archive_exclude.get(&i),
                        )
                    })
                    .or_else(|| ssrf_refusal(b, literals))
                    .or_else(|| env_refusal(b, w.positional.get(&i)))
                    .or_else(|| git_dir_refusal(b))
                    .or_else(|| rmdir_root_refusal(b, w.positional.get(&i)))
                    .or_else(|| pkg_cwd_refusal(b, w.pkg_cwd.get(&i)))
                    .or_else(|| {
                        w.im_args.get(&i).and_then(|a| {
                            crate::ironmanager::exec_preflight(b, a)
                                .err()
                                .map(|e| format!("{e}"))
                        })
                    })
                    .or_else(|| {
                        w.tool_argv
                            .get(&i)
                            .and_then(|(t, a)| crate::builtins::explain_tool_exec_refusal(t, a))
                    });
                let decision = if refused.is_some() {
                    "deny"
                } else if env_name_unknown(b, w.positional.get(&i)) {
                    // The run judges the name; here it is not known, so the
                    // call may be refused and is not `allow`.
                    let d = agent_decision(effect);
                    if rank(d) > rank("unknown") {
                        d
                    } else {
                        "unknown"
                    }
                } else {
                    agent_decision(effect)
                };
                effects.insert(effect as u8, effect.as_str());
                if rank(decision) > rank(verdict) {
                    verdict = decision;
                }
                r.insert("builtin".to_string(), Value::Str(b.clone()));
                r.insert(
                    "effect".to_string(),
                    Value::Str(effect.as_str().to_string()),
                );
                // The path arguments the run's jail would judge, as written.
                if matches!(
                    effect,
                    Effect::ReadLocal | Effect::WriteLocal | Effect::Destructive
                ) {
                    let paths = crate::security::judged_path_literals(b, literals, piped);
                    if !paths.is_empty() {
                        r.insert(
                            "paths".to_string(),
                            Value::Array(paths.into_iter().map(Value::Str).collect()),
                        );
                    }
                }
                r.insert("decision".to_string(), Value::Str(decision.to_string()));
                if let Some(hint) = refused {
                    r.insert("hint".to_string(), Value::Str(hint));
                } else if env_name_unknown(b, w.positional.get(&i)) {
                    let hint = format!(
                        "{b}: the variable name is computed at run time, and the run refuses \
                         a name that steers a child program with E_POLICY_DENY"
                    );
                    r.insert("hint".to_string(), Value::Str(hint.clone()));
                    if !unresolved.contains(&hint) {
                        unresolved.push(hint);
                    }
                }
            }
            None => {
                if !unresolved.contains(shown) {
                    unresolved.push(shown.clone());
                }
                if rank("unknown") > rank(verdict) {
                    verdict = "unknown";
                }
                r.insert("decision".to_string(), Value::Str("unknown".to_string()));
                // `file.delete`: a member the module does not have. The verdict
                // is already `unknown`; the note says why, so it is not read as
                // a call the analysis could not see into.
                if let Some((module, member)) = shown.split_once('.') {
                    let missing = !w.locals.contains(module)
                        && matches!(
                            w.env.get_var(module),
                            Some(Value::Record(m)) if !m.contains_key(member)
                        );
                    if missing {
                        let note = format!("unknown builtin {shown}");
                        r.insert("hint".to_string(), Value::Str(note.clone()));
                        if !notes.contains(&note) {
                            notes.push(note);
                        }
                    }
                }
            }
        }
        calls.push(Value::Record(r));
    }

    let mut out = BTreeMap::new();
    out.insert("calls".to_string(), Value::Array(calls));
    if !notes.is_empty() {
        out.insert(
            "notes".to_string(),
            Value::Array(notes.into_iter().map(Value::Str).collect()),
        );
    }
    out.insert(
        "effects".to_string(),
        Value::Array(
            effects
                .values()
                .map(|e| Value::Str(e.to_string()))
                .collect(),
        ),
    );
    out.insert("decision".to_string(), Value::Str(verdict.to_string()));
    out.insert(
        "unresolved".to_string(),
        Value::Array(unresolved.into_iter().map(Value::Str).collect()),
    );
    out.insert(
        "note".to_string(),
        Value::Str(
            "static: decisions are agent mode's; a call through a variable is unresolved, \
             and code built at run time for eval is not seen"
                .to_string(),
        ),
    );
    Ok(Value::Record(out))
}

/// What a literal word of an `ish -b` command expands to when the run expands
/// it (round 96a S-H2): the tilde forms and the pathname expansion the run
/// applies to a word before the command sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PosixWord {
    /// The word cannot be expanded here (a tilde whose value the script may
    /// change, a glob over the run's cap): judged as computed, `unknown`.
    Unknown,
    /// One word: the word itself, its tilde expanded, or a glob's one match.
    One(String),
    /// A glob that matches several paths: the run passes each as a word.
    Many(Vec<String>),
}

/// The values the tilde forms take in the run, read once per explanation.
/// `--explain` does not run the script, so a tilde whose variable the script
/// may change (it names `HOME`, `PWD` or `OLDPWD` other than as `$NAME`, or a
/// `cd` came before) is not predicted.
struct PosixTildes {
    home: Option<String>,
    home_changed: bool,
    pwd_changed: bool,
    oldpwd_changed: bool,
}

/// Whether `src` names the variable `name` other than to read it (`$NAME`,
/// `${NAME...}`): an assignment, `export`, `unset`, `read`, `for NAME in`, a
/// prefix assignment and so on. Over-cautious: any bare mention counts.
fn script_names_variable(src: &str, name: &str) -> bool {
    let b = src.as_bytes();
    let is_word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let mut from = 0;
    while let Some(off) = src[from..].find(name) {
        let at = from + off;
        from = at + name.len();
        let before = at.checked_sub(1).map(|i| b[i]);
        let after = b.get(at + name.len()).copied();
        if before.is_some_and(is_word) || after.is_some_and(is_word) {
            continue;
        }
        let read = match before {
            Some(b'$') => true,
            Some(b'{') => at >= 2 && b[at - 2] == b'$',
            _ => false,
        };
        if !read {
            return true;
        }
    }
    false
}

impl PosixTildes {
    fn new(src: &str) -> Self {
        // The run's `$HOME`: the environment's, written with `/` on Windows,
        // else the platform's home directory, else `%USERPROFILE%`.
        let home = std::env::var("HOME")
            .ok()
            .map(|h| crate::posix::posix_path(&h))
            .or_else(|| dirs::home_dir().map(|p| crate::posix::posix_path(&p.to_string_lossy())))
            .or_else(|| {
                if cfg!(windows) {
                    std::env::var("USERPROFILE")
                        .ok()
                        .map(|v| crate::posix::posix_path(&v))
                } else {
                    None
                }
            });
        PosixTildes {
            home,
            home_changed: script_names_variable(src, "HOME"),
            pwd_changed: script_names_variable(src, "PWD"),
            oldpwd_changed: script_names_variable(src, "OLDPWD"),
        }
    }

    /// What the tilde prefix `~name` stands for in the run: `Ok(None)` when it
    /// stays as written, `Err(())` when its value is not known here.
    fn value(&self, name: &str, after_cd: bool) -> std::result::Result<Option<String>, ()> {
        match name {
            "" => {
                if self.home_changed {
                    return Err(());
                }
                Ok(Some(self.home.clone().unwrap_or_default()))
            }
            "+" => {
                if self.pwd_changed || after_cd {
                    return Err(());
                }
                Ok(Some(crate::posix::logical_pwd()))
            }
            "-" => {
                if self.oldpwd_changed || after_cd {
                    return Err(());
                }
                Ok(std::env::var("OLDPWD").ok())
            }
            _ => {
                let me = std::env::var("USER")
                    .ok()
                    .or_else(|| std::env::var("USERNAME").ok());
                if me.as_deref() == Some(name) {
                    self.value("", after_cd)
                } else {
                    Ok(crate::posix::passwd_home(name))
                }
            }
        }
    }

    /// `s` with its tilde prefixes expanded as the run expands an unquoted
    /// literal word: at its start, and in a word that reads as an assignment
    /// (`a=~/x`, `PATH=~/bin:~/b`) also after the first `=` and each `:`.
    /// `None` when a prefix's value is not known here.
    fn expand(&self, s: &str, after_cd: bool, assignment: bool) -> Option<String> {
        if !s.contains('~') {
            return Some(s.to_string());
        }
        let colons = assignment || crate::posix::is_assign_word(s);
        let chars: Vec<char> = s.chars().collect();
        let first_eq = if assignment {
            None
        } else {
            chars.iter().position(|&c| c == '=')
        };
        let mut out = String::new();
        let mut i = 0;
        while i < chars.len() {
            let c = chars[i];
            let starts = c == '~'
                && (i == 0
                    || (colons
                        && (chars[i - 1] == ':' || (!assignment && first_eq == Some(i - 1)))));
            if starts {
                let mut j = i + 1;
                while j < chars.len() && chars[j] != '/' && chars[j] != ':' {
                    j += 1;
                }
                let name: String = chars[i + 1..j].iter().collect();
                if let Some(v) = self.value(&name, after_cd).ok()? {
                    out.push_str(&v);
                    i = j;
                    continue;
                }
            }
            out.push(c);
            i += 1;
        }
        Some(out)
    }

    /// The word `s` (literal text, empty when computed) as the run expands it:
    /// tilde forms, then pathname expansion against the current directory with
    /// the run's own expander. A word with quotes is not told apart here, so a
    /// quoted glob is expanded too, which judges more paths, never fewer.
    fn word(&self, s: &str, after_cd: bool) -> PosixWord {
        if s.is_empty() {
            return PosixWord::One(String::new());
        }
        let Some(t) = self.expand(s, after_cd, false) else {
            return PosixWord::Unknown;
        };
        if !crate::posix::has_glob_meta(&t) {
            return PosixWord::One(t);
        }
        match crate::posix::glob_expand(&t) {
            None => PosixWord::Unknown,
            Some(v) if v.is_empty() => PosixWord::One(t),
            Some(mut v) if v.len() == 1 => PosixWord::One(v.remove(0)),
            Some(v) => PosixWord::Many(v),
        }
    }
}

/// A command of `ish -b` with its literal words expanded as the run expands
/// them (round 96a S-H2): `cat [k].der`, `cat ~+/k.der` and `echo x >> ~/z`
/// name the paths the run opens. A glob with several matches keeps its
/// pattern in `args`, so the operand grammar reads the words as written, and
/// its matches are judged wherever the pattern is (and, for a utility that
/// reads or a program, as possible operands wherever it stands).
struct ExpandedWords {
    cmd: crate::posix::ExplainCommand,
    /// Each multi-match pattern left in `args`, with its matches.
    fans: HashMap<String, Vec<String>>,
}

impl ExpandedWords {
    fn new(mut cmd: crate::posix::ExplainCommand, t: &PosixTildes, after_cd: bool) -> Self {
        let mut fans = HashMap::new();
        let mut args = Vec::with_capacity(cmd.args.len());
        for a in &cmd.args {
            match t.word(a, after_cd) {
                PosixWord::Unknown => args.push(String::new()),
                PosixWord::One(w) => args.push(w),
                PosixWord::Many(v) => {
                    args.push(a.clone());
                    fans.insert(a.clone(), v);
                }
            }
        }
        cmd.args = args;
        let fan_out = |w: &str| -> Vec<String> {
            match t.word(w, after_cd) {
                PosixWord::Unknown => vec![String::new()],
                PosixWord::One(w) => vec![w],
                PosixWord::Many(v) => v,
            }
        };
        cmd.reads = cmd.reads.iter().flat_map(|r| fan_out(r)).collect();
        cmd.writes = cmd
            .writes
            .iter()
            .flat_map(|(op, target)| {
                fan_out(target)
                    .into_iter()
                    .map(move |w| (op.clone(), w))
                    .collect::<Vec<_>>()
            })
            .filter(|(_, w)| w != "/dev/null")
            .collect();
        cmd.assigns = cmd
            .assigns
            .iter()
            .map(|(n, v)| {
                (
                    n.clone(),
                    v.as_deref().and_then(|v| t.expand(v, after_cd, true)),
                )
            })
            .collect();
        ExpandedWords { cmd, fans }
    }

    /// `f`, or the matches of the pattern it is.
    fn paths(&self, f: &str) -> Vec<String> {
        match self.fans.get(f) {
            Some(v) => v.clone(),
            None => vec![f.to_string()],
        }
    }

    /// The words as the run passes them to a program: each multi-match
    /// pattern replaced by its matches.
    fn run_args(&self) -> Vec<String> {
        self.cmd.args.iter().flat_map(|a| self.paths(a)).collect()
    }

    /// Every match of every multi-match pattern among the words.
    fn all_matches(&self) -> Vec<String> {
        let mut v: Vec<String> = self.fans.values().flatten().cloned().collect();
        v.sort();
        v.dedup();
        v
    }
}

/// `--explain` for the POSIX subset (`ish -b`). Each command word the source
/// names is listed with the class the run gives it, and the decision is the
/// strictest of them. A word the subset runs itself is judged by its effect: a
/// utility that reads a path is `read_local`, the rest `pure`. An output file a
/// redirection names, and each file `tee` writes, is `write_local` with its
/// target, as `file.write` is. Any other word
/// runs as a program through the effect gate, as `exec`, which agent mode
/// approves; so `git --version` is `approve`, as the run is refused for approval.
/// Source outside the subset is run by the transpiler, which is not predicted,
/// so it is `unknown`. Nothing is run.
pub fn explain_posix(src: &str) -> Result<Value> {
    let in_subset = crate::posix::supports(src).is_ok();
    let mut calls = Vec::new();
    let mut effects: BTreeMap<u8, &'static str> = BTreeMap::new();
    let mut unresolved = Vec::new();
    let mut verdict = if in_subset { "allow" } else { "unknown" };
    let mut notes: Vec<String> = Vec::new();
    let tildes = PosixTildes::new(src);
    // Once a `cd` has run, `~+` and `~-` name places this does not follow.
    let mut after_cd = false;
    for cmd in crate::posix::explain_commands(src) {
        let was_cd = matches!(cmd.head.as_deref(), Some("cd" | "pushd" | "popd"));
        let x = ExpandedWords::new(cmd, &tildes, after_cd);
        after_cd |= was_cd;
        let cmd = &x.cmd;
        // An output file is a write_local call of its own, as file.write is,
        // and so is each file `tee` writes when it runs in the subset. The
        // workspace jail is applied when the run opens the file, as it is for
        // file.write, so the decision here is the policy's.
        // `mkdir` and `touch` write their operands the same way.
        let head = cmd.head.clone().unwrap_or_default();
        // With prefix assignments (`X=1 ls`) a utility runs as the program of
        // that name, through the effect gate, as the run dispatches it; only the
        // shell's own builtins stay in-process.
        let as_program = cmd.env && !crate::posix::in_process_with_env(&head, &cmd.args);
        // A utility the subset runs itself declines arguments it does not
        // support (`find -delete`, `sed 'w f'`, `sort -o`, plain `date`), and
        // the run then starts the program of that name through the effect
        // gate: it is judged as that program.
        let declined = !as_program
            && crate::posix::in_process_reads(&head).is_some()
            && crate::posix::in_process_declines(&head, &cmd.args);
        let as_program = as_program || declined;
        if declined {
            let note = format!(
                "{head}: the in-process {head} does not run these arguments, so the program runs through the effect gate"
            );
            if !notes.contains(&note) {
                notes.push(note);
            }
        }
        // Files the run opens for reading outside a utility's operands: a `<`
        // redirection's file, and the directory `cd` enters. The run refuses
        // each outside the workspace, so each is judged here as it is there.
        let mut judged_reads: Vec<(String, String)> = cmd
            .reads
            .iter()
            .map(|f| (format!("< {f}"), f.clone()))
            .collect();
        if head == "cd" {
            if let Some(dir) = cmd.args.iter().find(|a| !a.starts_with('-')) {
                for d in x.paths(dir) {
                    judged_reads.push((format!("cd {d}"), d));
                }
            }
        }
        for (shown, f) in judged_reads {
            if f.is_empty() {
                if !unresolved.contains(&shown) {
                    unresolved.push(shown);
                }
                if rank("unknown") > rank(verdict) {
                    verdict = "unknown";
                }
                continue;
            }
            let reason = if crate::security::outside_read_jail_as_agent(&f) {
                Some(format!("'{f}' is outside the workspace root"))
            } else if shown.starts_with('<') {
                // A `<` file is read whole, as `cat` reads it (round 77).
                crate::security::explain_key_refusal("cat", Effect::ReadLocal, &f)
            } else {
                None
            };
            if let Some(reason) = reason {
                let mut fr = BTreeMap::new();
                fr.insert("call".to_string(), Value::Str(shown));
                fr.insert(
                    "effect".to_string(),
                    Value::Str(Effect::ReadLocal.as_str().to_string()),
                );
                fr.insert("target".to_string(), Value::Str(f.clone()));
                fr.insert("decision".to_string(), Value::Str("deny".to_string()));
                fr.insert("reason".to_string(), Value::Str(reason));
                effects.insert(Effect::ReadLocal as u8, Effect::ReadLocal.as_str());
                verdict = "deny";
                calls.push(Value::Record(fr));
            }
        }
        let tee_files = if as_program {
            None
        } else {
            crate::posix::write_operands(&head, &cmd.args)
        };
        let tee_in_subset = tee_files.is_some();
        // `rm` and `rmdir` run in process as their builtins do: each operand is
        // a `delete` (destructive), judged by the jail as the run judges it.
        let rm_files = if as_program {
            None
        } else {
            crate::posix::remove_operands(&head, &cmd.args)
        };
        let rm_in_subset = rm_files.is_some();
        let mut writes: Vec<(String, String, Effect)> = cmd
            .writes
            .iter()
            .map(|(op, target)| (op.clone(), target.clone(), Effect::WriteLocal))
            .collect();
        // Each file `tee`, `mkdir`, `touch` or `sed -i` writes is listed as its
        // own call below, so the command's bare entry would list it again.
        let mut write_operands_listed = false;
        for f in tee_files
            .unwrap_or_default()
            .iter()
            .flat_map(|f| x.paths(f))
        {
            if f != "/dev/null" {
                writes.push((head.clone(), f, Effect::WriteLocal));
                write_operands_listed = true;
            }
        }
        let rm_files = rm_files.unwrap_or_default();
        // Each operand is listed as its own destructive call below, so the
        // command's bare entry would list the same removal a second time.
        let rm_operands_listed = !rm_files.is_empty();
        for f in rm_files.iter().flat_map(|f| x.paths(f)) {
            writes.push((head.clone(), f, Effect::Destructive));
        }
        for (op, target, effect) in writes {
            // `rm` removes a link itself, so a link inside the workspace is
            // judged by where it sits, as the run judges it.
            let _link_scope =
                matches!(effect, Effect::Destructive).then(crate::safety::link_leaf_scope);
            let mut r = std::collections::BTreeMap::new();
            r.insert("call".to_string(), Value::Str(format!("{op} {target}")));
            if target.is_empty() {
                // A target computed at run time: where it goes is not known here.
                let shown = format!("{op} <computed>");
                if !unresolved.contains(&shown) {
                    unresolved.push(shown);
                }
                if rank("unknown") > rank(verdict) {
                    verdict = "unknown";
                }
                r.insert("decision".to_string(), Value::Str("unknown".to_string()));
            } else {
                // The jail judges the path the write goes to, as agent mode's
                // guard does for a `>` target or a `tee`, `mkdir` or `touch` file.
                let refusal = crate::safety::write_jail_refusal_as_agent(&target)
                    .or_else(|| posix_key_edit_refusal(&op, &cmd.args, &target));
                let decision = if refusal.is_some() {
                    "deny"
                } else {
                    agent_decision(effect)
                };
                effects.insert(effect as u8, effect.as_str());
                if rank(decision) > rank(verdict) {
                    verdict = decision;
                }
                r.insert(
                    "effect".to_string(),
                    Value::Str(effect.as_str().to_string()),
                );
                r.insert("target".to_string(), Value::Str(target.clone()));
                r.insert("decision".to_string(), Value::Str(decision.to_string()));
                if let Some(reason) = refusal {
                    r.insert("reason".to_string(), Value::Str(reason));
                }
            }
            calls.push(Value::Record(r));
        }
        let Some(head) = cmd.head.clone() else {
            continue;
        };
        if (rm_in_subset && rm_operands_listed) || (tee_in_subset && write_operands_listed) {
            continue;
        }
        let mut r = std::collections::BTreeMap::new();
        r.insert("call".to_string(), Value::Str(head.clone()));
        if head.is_empty() {
            // A command name computed at run time: its class is not known here.
            if !unresolved.contains(&head) {
                unresolved.push(head.clone());
            }
            if rank("unknown") > rank(verdict) {
                verdict = "unknown";
            }
            r.insert("decision".to_string(), Value::Str("unknown".to_string()));
        } else {
            let effect = if tee_in_subset {
                Effect::WriteLocal
            } else if rm_in_subset {
                Effect::Destructive
            } else if as_program {
                Effect::Exec
            } else {
                match crate::posix::in_process_reads(&head) {
                    Some(true) => Effect::ReadLocal,
                    Some(false) => Effect::Pure,
                    None => Effect::Exec,
                }
            };
            let mut decision = agent_decision(effect);
            // A utility that reads files: each file operand is judged by the
            // read jail, as the run judges it when it opens the file. An operand
            // list the subset does not model is not predicted: `unknown`.
            if matches!(effect, Effect::ReadLocal) {
                match crate::posix::read_operands(&head, &cmd.args) {
                    Some(files) => {
                        // A glob's matches are its words in the run; one with
                        // several may shift which word is an operand, so each
                        // match of each such glob is judged as one.
                        let mut files: Vec<String> =
                            files.iter().flat_map(|f| x.paths(f)).collect();
                        files.extend(x.all_matches());
                        let mut seen = HashSet::new();
                        files.retain(|f| seen.insert(f.clone()));
                        for f in files.iter().filter(|f| f.as_str() != "-") {
                            if f.is_empty() {
                                // A file named at run time (`cat "$f"`): not known here.
                                if rank("unknown") > rank(verdict) {
                                    verdict = "unknown";
                                }
                                decision = "unknown";
                                continue;
                            }
                            let reason = if crate::security::outside_read_jail_as_agent(f) {
                                Some(format!("'{f}' is outside the workspace root"))
                            } else {
                                posix_key_read_refusal(&head, f)
                            };
                            if let Some(reason) = reason {
                                let mut fr = BTreeMap::new();
                                fr.insert("call".to_string(), Value::Str(format!("{head} {f}")));
                                fr.insert(
                                    "effect".to_string(),
                                    Value::Str(Effect::ReadLocal.as_str().to_string()),
                                );
                                fr.insert("target".to_string(), Value::Str(f.clone()));
                                fr.insert("decision".to_string(), Value::Str("deny".to_string()));
                                fr.insert("reason".to_string(), Value::Str(reason));
                                effects.insert(Effect::ReadLocal as u8, Effect::ReadLocal.as_str());
                                if rank("deny") > rank(verdict) {
                                    verdict = "deny";
                                }
                                calls.push(Value::Record(fr));
                            }
                        }
                    }
                    None if cmd.args.iter().any(|a| !a.starts_with('-')) => {
                        decision = "unknown";
                    }
                    None => {}
                }
            }
            // A shell builtin that changes what a child program gets is refused
            // for a steering name, as the run refuses it.
            if !as_program {
                match posix_env_refusal(&head, &cmd.args) {
                    Ok(Some(reason)) => {
                        decision = "deny";
                        r.insert("reason".to_string(), Value::Str(reason));
                    }
                    Ok(None) => {}
                    Err(()) => {
                        if rank("unknown") > rank(decision) {
                            decision = "unknown";
                        }
                    }
                }
            }
            // Prefix assignments (`X=v cmd`) and the words of `env` (also
            // behind `nice`, `timeout`, `sudo` ...) are judged by the rule the
            // run applies to them, as agent mode decides it.
            for (name, value) in &cmd.assigns {
                // On a builtin that starts no program (`IFS=, read`) the run
                // judges only what the shell reads itself (round 104c).
                let judged = head.is_empty()
                    || crate::posix::prefix_assign_refusal(
                        &head,
                        &cmd.args,
                        name,
                        value.as_deref(),
                        true,
                    )
                    .is_some();
                if let Some(reason) =
                    env_change_refusal(name, name, value.as_deref()).filter(|_| judged)
                {
                    decision = "deny";
                    r.insert("reason".to_string(), Value::Str(reason));
                } else if value.is_none()
                    && env_change_refusal(name, name, Some("/")).is_some()
                    && rank("unknown") > rank(decision)
                {
                    // A computed value of TZ, TERM, LANG or LC_* may name a path.
                    decision = "unknown";
                }
            }
            if !head.is_empty() {
                let mut argv = Vec::with_capacity(cmd.args.len() + 1);
                argv.push(head.clone());
                argv.extend(cmd.args.iter().cloned());
                if let Some(reason) = crate::posix::env_program_refusal_as_agent(&argv) {
                    decision = "deny";
                    r.insert("reason".to_string(), Value::Str(reason));
                }
            }
            // A program given a file that holds a private key is refused
            // before the approval gate (round 88c), as the run refuses it.
            if matches!(effect, Effect::Exec) {
                let run_args = x.run_args();
                for f in crate::posix::explain_exec_candidates(&head, &run_args, cmd) {
                    if let Some(reason) =
                        crate::security::explain_key_refusal("cat", Effect::ReadLocal, &f)
                    {
                        let mut fr = BTreeMap::new();
                        fr.insert("call".to_string(), Value::Str(format!("{head} {f}")));
                        fr.insert(
                            "effect".to_string(),
                            Value::Str(Effect::ReadLocal.as_str().to_string()),
                        );
                        fr.insert("target".to_string(), Value::Str(f.clone()));
                        fr.insert("decision".to_string(), Value::Str("deny".to_string()));
                        fr.insert("reason".to_string(), Value::Str(reason));
                        effects.insert(Effect::ReadLocal as u8, Effect::ReadLocal.as_str());
                        decision = "deny";
                        calls.push(Value::Record(fr));
                    }
                }
                // A directory given to a program that reads all of it
                // (`tar cf - kd`) is refused when it holds such a file
                // (round 90c), so the prediction walks it as the run does.
                let refuse =
                    |f: &str| crate::security::explain_key_refusal("cat", Effect::ReadLocal, f);
                if let Some(reason) =
                    crate::posix::explain_key_dir_refusal(&head, &run_args, cmd, &refuse)
                {
                    let mut fr = BTreeMap::new();
                    fr.insert("call".to_string(), Value::Str(head.clone()));
                    fr.insert(
                        "effect".to_string(),
                        Value::Str(Effect::ReadLocal.as_str().to_string()),
                    );
                    fr.insert("decision".to_string(), Value::Str("deny".to_string()));
                    fr.insert("reason".to_string(), Value::Str(reason));
                    effects.insert(Effect::ReadLocal as u8, Effect::ReadLocal.as_str());
                    decision = "deny";
                    calls.push(Value::Record(fr));
                }
            }
            effects.insert(effect as u8, effect.as_str());
            if rank(decision) > rank(verdict) {
                verdict = decision;
            }
            r.insert(
                "effect".to_string(),
                Value::Str(effect.as_str().to_string()),
            );
            r.insert("decision".to_string(), Value::Str(decision.to_string()));
        }
        calls.push(Value::Record(r));
    }

    // Outside the subset, with the `sh` fallback off, the run refuses the
    // whole script before any of it runs (E_POLICY_DENY): that is what it
    // does with `command od k` or `exec od k` (round 102c).
    if !in_subset && crate::security::validate_sh_allowed().is_err() {
        if let Some(r) = crate::posix::refusal(src).filter(|r| !r.syntax) {
            verdict = "deny";
            notes.push(format!(
                "{} at line {} is not in the in-process POSIX subset: the run refuses the whole script before any of it runs",
                r.construct, r.line
            ));
        }
    }
    let mut out = BTreeMap::new();
    out.insert("calls".to_string(), Value::Array(calls));
    if !notes.is_empty() {
        out.insert(
            "notes".to_string(),
            Value::Array(notes.into_iter().map(Value::Str).collect()),
        );
    }
    out.insert(
        "effects".to_string(),
        Value::Array(
            effects
                .values()
                .map(|e| Value::Str(e.to_string()))
                .collect(),
        ),
    );
    out.insert("decision".to_string(), Value::Str(verdict.to_string()));
    out.insert(
        "unresolved".to_string(),
        Value::Array(unresolved.into_iter().map(Value::Str).collect()),
    );
    out.insert(
        "note".to_string(),
        Value::Str(
            "static, POSIX subset: a program named here runs through the effect gate as exec; \
             a utility the subset runs itself is judged by its read effect, and a file it reads \
             outside the read jail is deny; an output file is write_local and is judged by the \
             write jail, as the run judges it; a utility that declines its arguments runs as a \
             program and is exec; the commands inside a command substitution are judged where \
             it stands, also in a ${x:-...} operand the run may not expand"
                .to_string(),
        ),
    );
    Ok(Value::Record(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::safety::net_allowlist;

    fn field<'a>(v: &'a Value, k: &str) -> &'a Value {
        match v {
            Value::Record(r) => r.get(k).unwrap_or_else(|| panic!("no {k}")),
            _ => panic!("not a record"),
        }
    }

    #[test]
    fn a_pure_pipeline_is_allowed() {
        let v = explain("[1, 2, 3] | map(fn(x) => x * 2) | sum").unwrap();
        assert_eq!(field(&v, "decision"), &Value::Str("allow".into()));
    }

    #[test]
    fn a_delete_inside_a_lambda_is_found() {
        let v = explain(r#"ls("src") | map(fn(f) => file.move(f.path, "old"))"#).unwrap();
        assert_eq!(field(&v, "decision"), &Value::Str("approve".into()));
        let Value::Array(effects) = field(&v, "effects") else {
            panic!()
        };
        assert!(
            effects.contains(&Value::Str("read_local".into())),
            "{effects:?}"
        );
    }

    #[test]
    fn a_call_through_a_variable_is_unknown_not_allowed() {
        let v = explain("let f = fn(x) => x\nf(1)").unwrap();
        assert_eq!(field(&v, "decision"), &Value::Str("unknown".into()));
    }

    fn decision_of(code: &str) -> Value {
        field(&explain(code).unwrap(), "decision").clone()
    }

    #[test]
    fn text_that_reads_like_a_path_is_not_judged_as_one() {
        // The run reads no file for any of these, so none is denied.
        for code in [
            r#"from_json("{\"a\":1}")"#,
            r#"from_json("../x")"#,
            r#"sql_value([{n: 1}], "select count(*) from t")"#,
            r#"[{n: 1}] | sql("select * from t where s = '../x'")"#,
        ] {
            assert_ne!(decision_of(code), Value::Str("deny".into()), "{code}");
        }
    }

    #[test]
    fn a_path_argument_outside_the_workspace_is_still_denied() {
        assert_eq!(
            decision_of(r#"file.read("../x")"#),
            Value::Str("deny".into())
        );
        assert_eq!(
            decision_of(r#"read_text("../x")"#),
            Value::Str("deny".into())
        );
    }

    #[test]
    fn network_asks_without_an_allowlist() {
        let v = explain(r#"http_get("https://example.com")"#).unwrap();
        // Unless the environment running the test allowlists hosts.
        if net_allowlist().is_none() {
            assert_eq!(field(&v, "decision"), &Value::Str("approve".into()));
        }
    }
}
