//! Check which optional argument forms are shown in worked examples.
//! This is a source check. The declaration suite runs the examples.
use iron_shell::ast::{Expr, Stmt, UnOp};
use iron_shell::modules::builtin_for_member;
use iron_shell::parser::parse_program;
use iron_shell::signature::{signature_of, Signature, Ty, SIGNATURES};
use std::collections::BTreeSet;

fn visit_statement(stmt: &Stmt, call: &mut impl FnMut(&Expr, &[Expr], bool)) {
    match stmt {
        Stmt::Expr(expr) | Stmt::Let { value: expr, .. } | Stmt::SetField { value: expr, .. } => {
            visit_expression(expr, false, call);
        }
        Stmt::Cfg { body, .. } => visit_statement(body, call),
        Stmt::Import { .. } | Stmt::Export { .. } => {}
    }
}

fn visit_expression(expr: &Expr, piped: bool, call: &mut impl FnMut(&Expr, &[Expr], bool)) {
    match expr {
        Expr::Call { callee, args, .. } => {
            call(callee, args, piped);
            visit_expression(callee, false, call);
            for arg in args {
                visit_expression(arg, false, call);
            }
        }
        Expr::Pipe { left, right } => {
            visit_expression(left, piped, call);
            if matches!(right.as_ref(), Expr::Ident(_)) {
                call(right, &[], true);
            } else {
                visit_expression(right, true, call);
            }
        }
        Expr::Array(items) => {
            for item in items {
                visit_expression(item, false, call);
            }
        }
        Expr::Record(fields) => {
            for (_, value) in fields {
                visit_expression(value, false, call);
            }
        }
        Expr::Lambda { body, .. } | Expr::AsyncLambda { body, .. } => {
            visit_expression(body, false, call);
        }
        Expr::Await(expr)
        | Expr::Throw(expr)
        | Expr::Unary { expr, .. }
        | Expr::MemberAccess { object: expr, .. } => visit_expression(expr, piped, call),
        Expr::TryCatch {
            try_expr,
            catch_expr,
            ..
        } => {
            visit_expression(try_expr, piped, call);
            visit_expression(catch_expr, false, call);
        }
        Expr::Binary { left, right, .. }
        | Expr::Index {
            object: left,
            index: right,
        } => {
            visit_expression(left, piped, call);
            visit_expression(right, false, call);
        }
        Expr::Match { scrutinee, arms } => {
            visit_expression(scrutinee, piped, call);
            for arm in arms {
                if let Some(guard) = &arm.guard {
                    visit_expression(guard, false, call);
                }
                visit_expression(&arm.body, false, call);
            }
        }
        Expr::LitInt(_)
        | Expr::LitFloat(_)
        | Expr::LitStr(_)
        | Expr::LitBool(_)
        | Expr::Null
        | Expr::Ident(_) => {}
    }
}

fn called_signature(callee: &Expr) -> Option<&'static Signature> {
    match callee {
        Expr::Ident(name) => signature_of(name),
        Expr::MemberAccess { object, field } => {
            let Expr::Ident(module) = object.as_ref() else {
                return None;
            };
            signature_of(&builtin_for_member(module, field)?)
        }
        _ => None,
    }
}

fn matches_literal(ty: Ty, expr: &Expr) -> Option<bool> {
    if ty == Ty::Any {
        return Some(true);
    }
    Some(match expr {
        Expr::LitInt(_) => matches!(ty, Ty::Int | Ty::Numeric),
        Expr::LitFloat(_) => ty == Ty::Numeric,
        Expr::LitStr(_) => matches!(ty, Ty::Str | Ty::Sequence),
        Expr::LitBool(_) => ty == Ty::Bool,
        Expr::Array(_) => matches!(ty, Ty::Array | Ty::Sequence),
        Expr::Record(_) => ty == Ty::Record,
        Expr::Lambda { .. } | Expr::AsyncLambda { .. } => ty == Ty::Lambda,
        Expr::Unary {
            op: UnOp::Neg,
            expr,
        } if matches!(ty, Ty::Int | Ty::Numeric) => {
            return matches_literal(ty, expr);
        }
        Expr::Unary { op: UnOp::Not, .. } => ty == Ty::Bool,
        Expr::Null => false,
        _ => return None,
    })
}

fn parameter_presence(sig: &Signature, args: &[Expr], piped: bool) -> Vec<Option<bool>> {
    // These declarations describe the explicit inputs again as parameters.
    // SQL uses its first parameter for the source or for a standalone query.
    // For lines and assert, the pipe replaces the first explicit parameter.
    let subject_in_params = matches!(sig.name, "assert" | "lines");
    let explicit_source = matches!(sig.name, "sql" | "sql_value" | "db_sqlite_query");
    let subject = usize::from(
        !piped
            && sig.subject.is_some()
            && !args.is_empty()
            && !subject_in_params
            && !explicit_source,
    );
    if sig.name == "crypto_hash" {
        // One direct String is data. Two Strings give the algorithm and data
        // in either order. The pipe supplies data, and a trailing Record is
        // the encoding option in both forms.
        let options = match args.last() {
            Some(last) => matches_literal(Ty::Record, last),
            None => Some(false),
        };
        let Some(has_options) = options else {
            return vec![None; sig.params.len()];
        };
        let strings = args.len() - usize::from(has_options);
        return vec![
            Some(strings > usize::from(!piped)),
            Some(!piped && strings > 0),
            options,
        ];
    }
    let args = &args[subject..];
    let mut presence = vec![Some(false); sig.params.len()];
    let variadic = sig.params.iter().position(|param| param.variadic);
    let param_start = usize::from(piped && subject_in_params);
    for (index, arg) in (param_start..).zip(args) {
        let last = index + 1 == param_start + args.len();
        let slot = variadic.map_or(index, |rest| rest.min(index));
        let Some(param) = sig.params.get(slot) else {
            continue;
        };
        if let Some(tail) = sig.params.get(slot + 1) {
            let optional_skip = !param.required && !tail.required;
            if last && (param.variadic || optional_skip) {
                let current = matches_literal(param.ty, arg);
                let next = matches_literal(tail.ty, arg);
                match (param.variadic, current, next) {
                    (_, _, Some(false)) | (false, Some(true), _) => {}
                    // A valid call must supply the required variadic argument
                    // before it can pass a trailing options record.
                    (true, _, None) if param.required && presence[slot] == Some(false) => {}
                    (true, _, Some(true)) | (false, Some(false), Some(true)) => {
                        presence[slot + 1] = Some(true);
                        continue;
                    }
                    _ => {
                        if presence[slot] != Some(true) {
                            presence[slot] = None;
                        }
                        presence[slot + 1] = None;
                        continue;
                    }
                }
            }
        }
        presence[slot] = Some(true);
    }
    presence
}

fn missing_forms(sig: &Signature, optional: &[usize]) -> Vec<String> {
    let mut supplied = vec![false; sig.params.len()];
    let mut omitted = vec![false; sig.params.len()];
    for (example, expected) in sig.examples {
        // Skip examples whose expected result is argument rejection.
        if *expected == "E_BAD_ARG" {
            continue;
        }
        let source = parse_program(example)
            .unwrap_or_else(|error| panic!("{} example did not parse: {error}", sig.name));
        for stmt in &source {
            visit_statement(stmt, &mut |callee, args, piped| {
                if !called_signature(callee).is_some_and(|called| called.name == sig.name) {
                    return;
                }
                let presence = parameter_presence(sig, args, piped);
                for &index in optional {
                    supplied[index] |= presence[index] == Some(true);
                    omitted[index] |= presence[index] == Some(false);
                }
            });
        }
    }
    optional
        .iter()
        .filter_map(|&index| {
            let missing = match (supplied[index], omitted[index]) {
                (true, true) => return None,
                (true, false) => "omitted",
                (false, true) => "supplied",
                (false, false) => "supplied omitted",
            };
            Some(format!(
                "{}.{}: {missing}",
                sig.name, sig.params[index].name
            ))
        })
        .collect()
}

fn optional_indices(sig: &Signature) -> Vec<usize> {
    sig.params
        .iter()
        .enumerate()
        .filter_map(|(i, param)| (!param.required).then_some(i))
        .collect()
}

#[test]
fn examples_demonstrate_optional_parameters() {
    let mut missing = BTreeSet::new();
    let mut checked = 0;
    for sig in SIGNATURES {
        let optional = optional_indices(sig);
        if !optional.is_empty() {
            checked += optional.len();
            missing.extend(missing_forms(sig, &optional));
        }
    }
    assert!(checked > 100, "only {checked} optional parameters checked");
    let known: BTreeSet<_> = include_str!("fixtures/optional-example-gaps.txt")
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_owned)
        .collect();
    let added: Vec<_> = missing.difference(&known).collect();
    let resolved: Vec<_> = known.difference(&missing).collect();
    eprintln!(
        "{} of {checked} optional parameters missing a worked form",
        missing.len()
    );
    assert!(
        added.is_empty() && resolved.is_empty(),
        "Optional example coverage changed. New gaps {added:?}. Resolved gaps {resolved:?}."
    );
}

#[test]
fn repeated_calls_and_bad_arguments_do_not_fill_the_other_form() {
    let sig = Signature {
        examples: &[
            ("[1, 2] | head", "[1, 2]"),
            ("head([1, 2])", "[1, 2]"),
            (
                "try { [1, 2] | head(-1) } catch e { e.error.code }",
                "E_BAD_ARG",
            ),
            ("[1, 2] | map(fn(x) => head(x))", "irrelevant"),
        ],
        ..*signature_of("head").unwrap()
    };
    assert_eq!(missing_forms(&sig, &[0]), ["head.count_or_path: supplied"]);
}

#[test]
fn qualified_calls_and_pipes_witness_overloaded_arguments() {
    let sig = Signature {
        examples: &[
            (r#"crypto.hash("hello")"#, "default digest"),
            (r#""hello" | hash("sha256")"#, "digest"),
            (
                r#"crypto.hash("sha256", "hello", {encoding: "base64"})"#,
                "encoded digest",
            ),
        ],
        ..*signature_of("crypto_hash").unwrap()
    };
    assert!(missing_forms(&sig, &optional_indices(&sig)).is_empty());
}

#[test]
fn a_trailing_options_record_does_not_count_as_a_variadic_argument() {
    let sig = Signature {
        examples: &[
            (r#"proc_spawn("tool", {timeout_ms: 100})"#, "options only"),
            (r#"proc_spawn("tool")"#, "neither option"),
        ],
        ..*signature_of("proc_spawn").unwrap()
    };
    assert_eq!(
        missing_forms(&sig, &optional_indices(&sig)),
        ["proc_spawn.args: supplied"]
    );
}

#[test]
fn a_required_archive_member_can_be_a_variable() {
    let sig = Signature {
        examples: &[
            ("zip_add(bundle_path, member_path)", "true"),
            (
                r#"zip_add(bundle_path, member_path, {exclude: "skip.txt"})"#,
                "true",
            ),
        ],
        ..*signature_of("zip_add").unwrap()
    };
    assert!(missing_forms(&sig, &optional_indices(&sig)).is_empty());
}
