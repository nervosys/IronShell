//! Whole-file, syntactic renaming of one Rust identifier. Every identifier
//! token whose normalized text equals the old name becomes the new name,
//! spliced into the original text at the token's byte span; lifetimes,
//! strings and comments are not identifiers, and all text, comments and layout
//! outside the renamed tokens is kept byte for byte.
use crate::{safety, value::Value};
use anyhow::Result;
use quote::ToTokens;
use syn::visit::Visit;
const RESERVED: [&str; 5] = ["self", "Self", "super", "crate", "_"];
fn bad(name: &str, message: &str) -> anyhow::Error {
    safety::arg_err(format!("{name}: {message}"))
}
fn budget(name: &str) -> anyhow::Error {
    safety::budget_exceeded(
        name,
        "input/output exceeds rename limits".into(),
        "supply source <=256 KiB/4096 punctuation, names <=256 bytes/32 punctuation, output <=2 MiB",
    )
}
fn text<'a>(name: &str, value: &'a Value, bytes: usize, punctuation: usize) -> Result<&'a str> {
    let Value::Str(value) = value else {
        return Err(bad(name, "arguments must be Strings"));
    };
    if value.len() > bytes || value.bytes().filter(u8::is_ascii_punctuation).count() > punctuation {
        return Err(budget(name));
    }
    Ok(value)
}
fn normalized(ident: &syn::Ident) -> String {
    ident.to_string().trim_start_matches("r#").to_string()
}
/// Conservative textual scan: any identifier-like word in the tokens (raw
/// prefixes split off, string contents included) equal to `name` matches.
fn mentions(tokens: &str, name: &str) -> bool {
    tokens
        .split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .any(|word| word == name)
}
/// Doc comments are attributes of the form `#[doc = "..."]`; their text is
/// not renamed, so they are exempt from the attribute token scan.
fn doc(attribute: &syn::Attribute) -> bool {
    attribute.path().is_ident("doc")
        && matches!(&attribute.meta, syn::Meta::NameValue(value) if matches!(&value.value, syn::Expr::Lit(value) if matches!(value.lit, syn::Lit::Str(_))))
}
/// Identifier occurrences plus everything that makes a rename unsound to
/// perform mechanically: macros or attributes mentioning the old or new name,
/// verbatim syntax, and whether the new name is already taken.
struct Scan<'a> {
    old: &'a str,
    new: &'a str,
    old_count: usize,
    new_count: usize,
    opaque_old: bool,
    opaque_new: bool,
    opaque_verbatim: bool,
}
impl<'ast> Visit<'ast> for Scan<'_> {
    fn visit_ident(&mut self, ident: &'ast syn::Ident) {
        let word = normalized(ident);
        self.old_count += usize::from(word == self.old);
        self.new_count += usize::from(word == self.new);
    }
    fn visit_lifetime(&mut self, _: &'ast syn::Lifetime) {}
    fn visit_macro(&mut self, value: &'ast syn::Macro) {
        let tokens = value.tokens.to_string();
        self.opaque_old |= mentions(&tokens, self.old);
        self.opaque_new |= mentions(&tokens, self.new);
        syn::visit::visit_macro(self, value);
    }
    fn visit_attribute(&mut self, attribute: &'ast syn::Attribute) {
        self.opaque_old |= if doc(attribute) {
            attribute
                .path()
                .get_ident()
                .is_some_and(|ident| normalized(ident) == self.old)
        } else {
            mentions(&attribute.to_token_stream().to_string(), self.old)
        };
        syn::visit::visit_attribute(self, attribute);
    }
    fn visit_expr(&mut self, value: &'ast syn::Expr) {
        self.opaque_verbatim |= matches!(value, syn::Expr::Verbatim(_));
        syn::visit::visit_expr(self, value);
    }
    fn visit_pat(&mut self, value: &'ast syn::Pat) {
        self.opaque_verbatim |= matches!(value, syn::Pat::Verbatim(_));
        syn::visit::visit_pat(self, value);
    }
    fn visit_type(&mut self, value: &'ast syn::Type) {
        self.opaque_verbatim |= matches!(value, syn::Type::Verbatim(_));
        syn::visit::visit_type(self, value);
    }
    fn visit_item(&mut self, value: &'ast syn::Item) {
        self.opaque_verbatim |= matches!(value, syn::Item::Verbatim(_));
        syn::visit::visit_item(self, value);
    }
    fn visit_impl_item(&mut self, value: &'ast syn::ImplItem) {
        self.opaque_verbatim |= matches!(value, syn::ImplItem::Verbatim(_));
        syn::visit::visit_impl_item(self, value);
    }
    fn visit_trait_item(&mut self, value: &'ast syn::TraitItem) {
        self.opaque_verbatim |= matches!(value, syn::TraitItem::Verbatim(_));
        syn::visit::visit_trait_item(self, value);
    }
    fn visit_foreign_item(&mut self, value: &'ast syn::ForeignItem) {
        self.opaque_verbatim |= matches!(value, syn::ForeignItem::Verbatim(_));
        syn::visit::visit_foreign_item(self, value);
    }
}
/// Collects the byte span of every identifier whose normalized text is
/// `old`. Lifetimes and labels are not identifiers in the source, so they are
/// skipped. The text between the spans is never touched.
struct Spans<'a> {
    old: &'a str,
    spans: Vec<std::ops::Range<usize>>,
}
impl<'ast> Visit<'ast> for Spans<'_> {
    fn visit_ident(&mut self, ident: &'ast syn::Ident) {
        if normalized(ident) == self.old {
            self.spans.push(ident.span().byte_range());
        }
    }
    fn visit_lifetime(&mut self, _: &'ast syn::Lifetime) {}
}
/// Replaces each byte range of `source` (ascending, non-overlapping) with its
/// text, copying everything between the ranges unchanged.
pub(super) fn splice(source: &str, edits: &[(std::ops::Range<usize>, String)]) -> Option<String> {
    let mut out = String::with_capacity(source.len());
    let mut at = 0;
    for (range, text) in edits {
        if range.start < at
            || range.end < range.start
            || !source.is_char_boundary(range.start)
            || !source.is_char_boundary(range.end)
        {
            return None;
        }
        out.push_str(&source[at..range.start]);
        out.push_str(text);
        at = range.end;
    }
    out.push_str(&source[at..]);
    Some(out)
}
fn identifier(name: &str, value: &str, what: &str) -> Result<syn::Ident> {
    let ident = syn::parse_str::<syn::Ident>(value)
        .map_err(|_| bad(name, &format!("expected Rust identifier for {what}")))?;
    if RESERVED.contains(&normalized(&ident).as_str()) {
        return Err(bad(
            name,
            &format!("{what} cannot be self, Self, super, crate or _"),
        ));
    }
    Ok(ident)
}
pub(super) fn run(name: &str, args: Vec<Value>, input: Option<Value>) -> Result<Value> {
    if args.len() != 3 || input.is_some() {
        return Err(bad(name, "invalid argument count or pipeline input"));
    }
    let source = text(name, &args[0], 262144, 4096)?;
    let old_text = text(name, &args[1], 256, 32)?;
    let new_text = text(name, &args[2], 256, 32)?;
    let old_ident = identifier(name, old_text, "old name")?;
    let new_ident = identifier(name, new_text, "new name")?;
    let old = normalized(&old_ident);
    let new = normalized(&new_ident);
    if old == new {
        return Err(bad(name, "old and new names are equal"));
    }
    let (bom, body) = match source.strip_prefix('\u{feff}') {
        Some(rest) => ("\u{feff}", rest),
        None => ("", source),
    };
    let file = syn::parse_file(body).map_err(|_| bad(name, "expected one Rust source file"))?;
    let mut scan = Scan {
        old: &old,
        new: &new,
        old_count: 0,
        new_count: 0,
        opaque_old: false,
        opaque_new: false,
        opaque_verbatim: false,
    };
    scan.visit_file(&file);
    if scan.new_count > 0 {
        return Err(bad(name, "new name already occurs as an identifier"));
    }
    if scan.old_count == 0 {
        return Err(bad(name, "old name does not occur as an identifier"));
    }
    if scan.opaque_old && scan.opaque_new {
        return Err(bad(
            name,
            "old and new names both occur in a macro or non-doc attribute",
        ));
    }
    if scan.opaque_old {
        return Err(bad(name, "old name occurs in a macro or non-doc attribute"));
    }
    if scan.opaque_new {
        return Err(bad(name, "new name occurs in a macro"));
    }
    if scan.opaque_verbatim {
        return Err(bad(name, "source contains unsupported verbatim syntax"));
    }
    let mut spans = Spans {
        old: &old,
        spans: Vec::new(),
    };
    spans.visit_file(&file);
    spans.spans.sort_by_key(|range| range.start);
    spans.spans.dedup();
    let edits: Vec<_> = spans
        .spans
        .into_iter()
        .map(|range| (range, new_text.to_string()))
        .collect();
    let renamed_body = splice(body, &edits)
        .ok_or_else(|| bad(name, "identifier spans do not match the source text"))?;
    if bom.len().saturating_add(renamed_body.len()) > 2_097_152 {
        return Err(budget(name));
    }
    let renamed = syn::parse_file(&renamed_body)
        .map_err(|_| bad(name, "output is not a Rust source file"))?;
    let mut check = Scan {
        old: &old,
        new: &new,
        old_count: 0,
        new_count: 0,
        opaque_old: false,
        opaque_new: false,
        opaque_verbatim: false,
    };
    check.visit_file(&renamed);
    if check.old_count != 0 || check.new_count != scan.old_count {
        return Err(bad(
            name,
            "rename did not change exactly the matching identifiers",
        ));
    }
    let output = if bom.is_empty() {
        renamed_body
    } else {
        let mut out = String::with_capacity(bom.len() + renamed_body.len());
        out.push_str(bom);
        out.push_str(&renamed_body);
        out
    };
    Ok(Value::Str(output))
}
