//! Bracket expressions for `ish -b`, read as the oracle's tools read them in the
//! `C.UTF-8` locale: glibc's regex compiler for `sed` and `grep` (equivalence
//! classes, collating symbols, the errors it gives for a bracket it refuses, and
//! the case folding of `I` and `-i`), and bash's own matcher for globs and the
//! `${x#p}` family (which has its own idea of what a bracket holds).
//!
//! In `C.UTF-8` an equivalence class `[=x=]` is the character `x` itself, a
//! collating symbol `[.x.]` is a one-byte character, and a range runs over code
//! points whose ends are ASCII. glibc's regex also refuses a range that has a
//! class or an equivalence class at an end, a range that runs backwards, a
//! class name it does not know, and a multi-byte character as the end of a range
//! or inside `[=...=]` and `[....]`, each with its own message.

use super::ctype;
use std::collections::HashMap;
use std::sync::OnceLock;

/// What GNU's `dfa.c` says about a bracket written `[:alpha:]`.
pub(crate) const CONFUSING: &str = "character class syntax is [[:space:]], not [:space:]";

/// What glibc's regex compiler says about a bracket expression it refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BrErr {
    /// `[` or `[^` at the end of the pattern (`REG_BADPAT`).
    Bad,
    /// A bracket expression that is never closed (`REG_EBRACK`).
    Unmatched,
    /// `[[:foo:]]` (`REG_ECTYPE`).
    Class,
    /// `[c-a]`, `[a-c-e]`, a class or an equivalence class at an end of a range
    /// (`REG_ERANGE`).
    Range,
    /// `[[.hyphen.]]`, `[[=ab=]]`, `[a-\u{e9}]` (`REG_ECOLLATE`).
    Collate,
}

impl BrErr {
    /// The message glibc's `regerror` gives, as GNU sed and grep print it.
    pub(crate) fn message(self) -> &'static str {
        match self {
            BrErr::Bad => "Invalid regular expression",
            BrErr::Unmatched => "Unmatched [, [^, [:, [., or [=",
            BrErr::Class => "Invalid character class name",
            BrErr::Range => "Invalid range end",
            BrErr::Collate => "Invalid collation character",
        }
    }
}

/// Sorted, disjoint, inclusive runs of code points.
#[derive(Clone, Default, Debug)]
pub(crate) struct CharSet(Vec<(u32, u32)>);

impl CharSet {
    fn add(&mut self, lo: u32, hi: u32) {
        self.0.push((lo, hi));
    }

    /// Sorts and merges the runs.
    fn normalize(&mut self) {
        self.0.sort_unstable();
        let mut out: Vec<(u32, u32)> = Vec::with_capacity(self.0.len());
        for &(lo, hi) in &self.0 {
            match out.last_mut() {
                Some(last) if lo <= last.1.saturating_add(1) => last.1 = last.1.max(hi),
                _ => out.push((lo, hi)),
            }
        }
        self.0 = out;
    }

    fn contains(&self, c: u32) -> bool {
        self.0
            .binary_search_by(|&(lo, hi)| {
                if hi < c {
                    std::cmp::Ordering::Less
                } else if lo > c {
                    std::cmp::Ordering::Greater
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .is_ok()
    }

    /// The set without the code points in `points` (sorted).
    fn without(&self, points: &[u32]) -> CharSet {
        let mut out = Vec::with_capacity(self.0.len() + points.len());
        for &(lo, hi) in &self.0 {
            let mut start = lo;
            let first = points.partition_point(|&p| p < lo);
            for &p in points[first..].iter().take_while(|&&p| p <= hi) {
                if p > start {
                    out.push((start, p - 1));
                }
                start = p + 1;
            }
            if start <= hi && start >= lo {
                out.push((start, hi));
            }
        }
        CharSet(out)
    }

    fn regex_body(&self) -> String {
        let mut s = String::new();
        for &(lo, hi) in &self.0 {
            if lo == hi {
                s.push_str(&format!("\\x{{{lo:X}}}"));
            } else {
                s.push_str(&format!("\\x{{{lo:X}}}-\\x{{{hi:X}}}"));
            }
        }
        s
    }
}

/// The code points glibc's `towupper` changes, as `(char, its upper case)`,
/// using Unicode's simple upper-case mapping.
fn case_pairs() -> &'static [(u32, u32)] {
    static PAIRS: OnceLock<Vec<(u32, u32)>> = OnceLock::new();
    PAIRS.get_or_init(|| {
        let mut v = Vec::new();
        for cp in 0..0x30000u32 {
            if let Some(c) = char::from_u32(cp) {
                let u = upper(c);
                if u != c {
                    v.push((cp, u as u32));
                }
            }
        }
        v
    })
}

/// `towupper` of glibc's `C.UTF-8`: the simple upper-case mapping.
pub(crate) fn upper(c: char) -> char {
    if c.is_ascii() {
        return c.to_ascii_uppercase();
    }
    // Greek letters with iota subscript expand in the full uppercase mapping
    // but have single-character uppercase forms in UnicodeData.txt.
    match c {
        '\u{1f80}'..='\u{1f87}' | '\u{1f90}'..='\u{1f97}' | '\u{1fa0}'..='\u{1fa7}' => {
            return char::from_u32(c as u32 + 8).unwrap_or(c);
        }
        '\u{1fb3}' => return '\u{1fbc}',
        '\u{1fc3}' => return '\u{1fcc}',
        '\u{1ff3}' => return '\u{1ffc}',
        _ => {}
    }
    let mut it = c.to_uppercase();
    match (it.next(), it.next()) {
        (Some(u), None) => u,
        _ => c,
    }
}

/// For an upper-case character, every character that folds to it.
fn variants() -> &'static HashMap<u32, Vec<u32>> {
    static MAP: OnceLock<HashMap<u32, Vec<u32>>> = OnceLock::new();
    MAP.get_or_init(|| {
        let mut m: HashMap<u32, Vec<u32>> = HashMap::new();
        for &(t, u) in case_pairs() {
            m.entry(u).or_default().push(t);
        }
        m
    })
}

/// A literal character for the regex engine. Under `icase` a character with
/// other cases becomes the class of everything glibc treats as equal to it:
/// glibc folds the pattern and the text with `towupper` and compares those, so
/// `k` does not match the Kelvin sign and `i` does match a dotless `\u{131}`.
pub(crate) fn push_lit(out: &mut String, c: char, icase: bool) {
    if icase && !c.is_ascii_digit() {
        let u = upper(c);
        let has = u.is_ascii_alphabetic() || variants().contains_key(&(u as u32));
        if has {
            let mut all = vec![u as u32];
            if let Some(v) = variants().get(&(u as u32)) {
                all.extend(v.iter().copied());
            }
            if u.is_ascii_alphabetic() {
                all.push(u.to_ascii_lowercase() as u32);
            }
            all.sort_unstable();
            all.dedup();
            out.push('[');
            for cp in all {
                out.push_str(&format!("\\x{{{cp:X}}}"));
            }
            out.push(']');
            return;
        }
    }
    out.push(c);
}

/// The runs of the class `name` as `[:name:]` means in a regex.
fn class_runs(name: &str) -> Option<Vec<(u32, u32)>> {
    Some(match name {
        "digit" => vec![(0x30, 0x39)],
        "xdigit" => vec![(0x30, 0x39), (0x41, 0x46), (0x61, 0x66)],
        _ => ctype::table(name)?
            .iter()
            .filter(|&&(lo, _)| lo <= 0x10FF7F)
            .map(|&(lo, hi)| (lo, hi.min(0x10FF7F)))
            .collect(),
    })
}

/// A bracket expression read for a regex.
#[derive(Debug, Clone)]
pub(crate) struct Bracket {
    negate: bool,
    set: CharSet,
    icase: bool,
    /// `[:alpha:]` written for `[[:alpha:]]`: GNU's `dfa.c` refuses it.
    confusing: bool,
}

impl Bracket {
    /// The bracket as a class of the `regex` crate.
    pub(crate) fn to_regex(&self) -> String {
        let set = if self.icase {
            // The text is folded before it is compared, so a character matches
            // when its upper case is in the set.
            let mut keep = Vec::new();
            let mut drop = Vec::new();
            for &(t, u) in case_pairs() {
                if self.set.contains(u) {
                    keep.push(t);
                } else {
                    drop.push(t);
                }
            }
            let mut s = self.set.without(&drop);
            for t in keep {
                s.add(t, t);
            }
            s.normalize();
            s
        } else {
            self.set.clone()
        };
        format!(
            "[{}{}]",
            if self.negate { "^" } else { "" },
            set.regex_body()
        )
    }
}

enum Elem {
    Ch(char),
    Coll(String),
    Equiv(String),
    Class(String),
}

/// One element of a bracket expression, read at `c[i]`: a `[.x.]`, `[=x=]` or
/// `[:x:]`, or one character. `accept_hyphen` is false for a `-` that starts an
/// element after the first, which is an error unless the bracket ends there.
fn elem(c: &[char], i: usize, accept_hyphen: bool) -> Result<(Elem, usize), BrErr> {
    let n = c.len();
    if i >= n {
        return Err(BrErr::Unmatched);
    }
    if c[i] == '[' && i + 1 < n && matches!(c[i + 1], '.' | '=' | ':') {
        let delim = c[i + 1];
        let mut name = String::new();
        let mut p = i + 2;
        loop {
            if name.len() >= 32 || p >= n || p + 1 >= n {
                return Err(BrErr::Unmatched);
            }
            let ch = c[p];
            if ch == delim && c[p + 1] == ']' {
                p += 2;
                break;
            }
            name.push(ch);
            p += 1;
        }
        let e = match delim {
            '.' => Elem::Coll(name),
            '=' => Elem::Equiv(name),
            _ => Elem::Class(name),
        };
        return Ok((e, p));
    }
    if c[i] == '-' && !accept_hyphen && c.get(i + 1) != Some(&']') {
        return Err(BrErr::Range);
    }
    Ok((Elem::Ch(c[i]), i + 1))
}

/// The single character of a range end, or the error glibc gives for it.
fn range_char(e: &Elem) -> Result<char, BrErr> {
    match e {
        Elem::Equiv(_) | Elem::Class(_) => Err(BrErr::Range),
        Elem::Coll(name) if name.len() != 1 => Err(BrErr::Collate),
        Elem::Coll(name) => Ok(name.chars().next().unwrap_or('\0')),
        Elem::Ch(ch) if !ch.is_ascii() => Err(BrErr::Collate),
        Elem::Ch(ch) => Ok(*ch),
    }
}

/// Reads the bracket expression whose `[` is just before `c[start]`: the
/// bracket and the index after its closing `]`, or glibc's error.
pub(crate) fn parse(c: &[char], start: usize, icase: bool) -> Result<(Bracket, usize), BrErr> {
    let n = c.len();
    let mut i = start;
    if i >= n {
        return Err(BrErr::Bad);
    }
    let mut negate = false;
    if c[i] == '^' {
        negate = true;
        i += 1;
        if i >= n {
            return Err(BrErr::Bad);
        }
    }
    let fold = |ch: char| if icase { upper(ch) } else { ch };
    let mut set = CharSet::default();
    let mut first = true;
    // The plain characters of the bracket, and whether it holds anything else.
    let mut plain: Vec<char> = Vec::new();
    let mut complex = false;
    loop {
        let (se, ni) = elem(c, i, first)?;
        first = false;
        i = ni;
        let mut end = None;
        if !matches!(se, Elem::Class(_) | Elem::Equiv(_)) {
            if i >= n {
                return Err(BrErr::Unmatched);
            }
            if c[i] == '-' {
                if i + 1 >= n {
                    return Err(BrErr::Unmatched);
                }
                if c[i + 1] != ']' {
                    let (ee, nj) = elem(c, i + 1, true)?;
                    i = nj;
                    end = Some(ee);
                }
            }
        }
        match end {
            Some(ee) => {
                complex = true;
                if matches!(se, Elem::Equiv(_) | Elem::Class(_))
                    || matches!(ee, Elem::Equiv(_) | Elem::Class(_))
                {
                    return Err(BrErr::Range);
                }
                let lo = range_char(&se)?;
                let hi = range_char(&ee)?;
                let (lo, hi) = (fold(lo), fold(hi));
                if lo > hi {
                    return Err(BrErr::Range);
                }
                set.add(lo as u32, hi as u32);
            }
            None => match se {
                Elem::Ch(ch) => {
                    plain.push(ch);
                    set.add(fold(ch) as u32, fold(ch) as u32)
                }
                Elem::Coll(name) | Elem::Equiv(name) => {
                    complex = true;
                    if name.len() != 1 {
                        return Err(BrErr::Collate);
                    }
                    let ch = fold(name.chars().next().unwrap_or('\0'));
                    set.add(ch as u32, ch as u32);
                }
                Elem::Class(name) => {
                    complex = true;
                    let name = if icase && (name == "upper" || name == "lower") {
                        "alpha".to_string()
                    } else {
                        name
                    };
                    let runs = class_runs(&name).ok_or(BrErr::Class)?;
                    for (lo, hi) in runs {
                        set.add(lo, hi);
                    }
                }
            },
        }
        if i >= n {
            return Err(BrErr::Unmatched);
        }
        if c[i] == ']' {
            i += 1;
            break;
        }
    }
    set.normalize();
    let confusing = !complex
        && plain.first() == Some(&':')
        && plain.last() == Some(&':')
        && plain.iter().any(|&ch| ch != ':');
    Ok((
        Bracket {
            negate,
            set,
            icase,
            confusing,
        },
        i,
    ))
}

/// The index after the `]` that closes the bracket expression whose `[` is just
/// before `c[start]`, as the scan for the end of a `sed` regex finds it: a `]`
/// first (after an optional `^`) is a member, and `[:x:]`, `[.x.]` and `[=x=]`
/// are skipped whole. `None` when it is not closed before the end or a newline.
pub(crate) fn scan_end(c: &[char], start: usize, delim: char) -> Option<usize> {
    let mut i = start;
    if c.get(i) == Some(&'^') {
        i += 1;
    }
    if c.get(i) == Some(&']') {
        i += 1;
    }
    while i < c.len() {
        match c[i] {
            '\n' => return None,
            ']' => return Some(i + 1),
            '\\' if c.get(i + 1) == Some(&delim) => i += 2,
            '[' if matches!(c.get(i + 1), Some('.' | '=' | ':')) => {
                let d = c[i + 1];
                // GNU sed's `snarf_char_class` advances past the character
                // after a non-closing `d` without re-testing it, so `[[===]]`,
                // `[[...]]` and `[[:::]]` consume the closing `d` as lookahead
                // and leave the bracket unterminated.
                let mut j = i + 2;
                let mut closed = false;
                while j < c.len() && c[j] != '\n' {
                    if c[j] == d {
                        j += 1;
                        if c.get(j) == Some(&']') {
                            j += 1;
                            closed = true;
                            break;
                        }
                        if j >= c.len() || c[j] == '\n' {
                            break;
                        }
                    }
                    j += 1;
                }
                if !closed {
                    return None;
                }
                i = j;
            }
            _ => i += 1,
        }
    }
    None
}

/// The error glibc gives for a bracket expression in `p`, if there is one: the
/// first bracket that does not parse. A `\[` is not a bracket.
pub(crate) fn regex_error(p: &str, icase: bool) -> Option<BrErr> {
    let c: Vec<char> = p.chars().collect();
    let mut i = 0;
    while i < c.len() {
        match c[i] {
            '\\' => i += 2,
            '[' => match parse(&c, i + 1, icase) {
                Ok((_, next)) => i = next,
                Err(e) => return Some(e),
            },
            _ => i += 1,
        }
    }
    None
}

/// Whether `p` holds a bracket expression written `[:name:]`, which GNU sed and
/// grep refuse after their regex compiler has accepted every bracket (`sed` says
/// so with status 4, `grep` with status 2).
pub(crate) fn confusing_bracket(p: &str, icase: bool) -> bool {
    let c: Vec<char> = p.chars().collect();
    let mut i = 0;
    while i < c.len() {
        match c[i] {
            // A back reference may be the error GNU says first (its regex compiler
            // runs before `dfa.c`): leave that one to the program that says it.
            '\\' if c.get(i + 1).is_some_and(|d| ('1'..='9').contains(d)) => return false,
            '\\' => i += 2,
            '[' => match parse(&c, i + 1, icase) {
                Ok((b, next)) => {
                    if b.confusing {
                        return true;
                    }
                    i = next;
                }
                Err(_) => return false,
            },
            _ => i += 1,
        }
    }
    false
}

/// The character a POSIX collating symbol name stands for, as bash's glob
/// matcher knows it (the names of the portable character set).
fn collsym(name: &[char]) -> Option<char> {
    if let [one] = name {
        return Some(*one);
    }
    let name: String = name.iter().collect();
    const NAMES: &[(&str, u32)] = &[
        ("NUL", 0),
        ("SOH", 1),
        ("STX", 2),
        ("ETX", 3),
        ("EOT", 4),
        ("ENQ", 5),
        ("ACK", 6),
        ("alert", 7),
        ("backspace", 8),
        ("BS", 8),
        ("tab", 9),
        ("HT", 9),
        ("newline", 10),
        ("LF", 10),
        ("vertical-tab", 11),
        ("VT", 11),
        ("form-feed", 12),
        ("FF", 12),
        ("carriage-return", 13),
        ("CR", 13),
        ("SO", 14),
        ("SI", 15),
        ("DLE", 16),
        ("DC1", 17),
        ("DC2", 18),
        ("DC3", 19),
        ("DC4", 20),
        ("NAK", 21),
        ("SYN", 22),
        ("ETB", 23),
        ("CAN", 24),
        ("EM", 25),
        ("SUB", 26),
        ("ESC", 27),
        ("IS4", 28),
        ("FS", 28),
        ("IS3", 29),
        ("GS", 29),
        ("IS2", 30),
        ("RS", 30),
        ("IS1", 31),
        ("US", 31),
        ("space", 32),
        ("exclamation-mark", 33),
        ("quotation-mark", 34),
        ("number-sign", 35),
        ("dollar-sign", 36),
        ("percent-sign", 37),
        ("ampersand", 38),
        ("apostrophe", 39),
        ("left-parenthesis", 40),
        ("right-parenthesis", 41),
        ("asterisk", 42),
        ("plus-sign", 43),
        ("comma", 44),
        ("hyphen", 45),
        ("hyphen-minus", 45),
        ("full-stop", 46),
        ("period", 46),
        ("slash", 47),
        ("solidus", 47),
        ("zero", 48),
        ("one", 49),
        ("two", 50),
        ("three", 51),
        ("four", 52),
        ("five", 53),
        ("six", 54),
        ("seven", 55),
        ("eight", 56),
        ("nine", 57),
        ("colon", 58),
        ("semicolon", 59),
        ("less-than-sign", 60),
        ("equals-sign", 61),
        ("greater-than-sign", 62),
        ("question-mark", 63),
        ("commercial-at", 64),
        ("left-square-bracket", 91),
        ("backslash", 92),
        ("reverse-solidus", 92),
        ("right-square-bracket", 93),
        ("circumflex", 94),
        ("circumflex-accent", 94),
        ("underscore", 95),
        ("low-line", 95),
        ("grave-accent", 96),
        ("left-brace", 123),
        ("left-curly-bracket", 123),
        ("vertical-line", 124),
        ("right-brace", 125),
        ("right-curly-bracket", 125),
        ("tilde", 126),
        ("DEL", 127),
    ];
    NAMES
        .iter()
        .find(|(n, _)| *n == name)
        .and_then(|&(_, cp)| char::from_u32(cp))
}

/// How bash's glob matcher answers a bracket expression.
pub(crate) enum GlobBracket {
    /// It matches; the pattern goes on at this index of the text after `[`.
    Match(usize),
    NoMatch,
    /// It is never closed: the `[` is an ordinary character.
    Literal,
}

/// Bash's matcher for the bracket expression whose `[` is just before `p[0]`,
/// tried on the character `test`: `!` or `^` negates, `\` quotes, a range runs
/// over code points, `[=x=]` is the one character `x`, `[.x.]` a character or a
/// name of the portable character set, and `[:name:]` a class. A class name it
/// does not know, and a name it has no entry for, match nothing; a bracket that
/// has no closing `]` leaves the `[` as itself.
pub(crate) fn glob_bracket(p: &[char], test: char) -> GlobBracket {
    let at = |i: usize| p.get(i).copied().unwrap_or('\0');
    let unclosed = || {
        if test == '[' {
            GlobBracket::Literal
        } else {
            GlobBracket::NoMatch
        }
    };
    let mut i = 0;
    let not = matches!(at(0), '!' | '^');
    if not {
        i += 1;
    }
    let result = |matched: bool, end: usize| {
        if matched != not {
            GlobBracket::Match(end)
        } else {
            GlobBracket::NoMatch
        }
    };
    // After an element matched: the end of the whole bracket expression.
    let skip_rest = |mut j: usize| -> Option<usize> {
        // Bash's own scan, with its single `brchrp` and nesting count.
        let mut c = at(j);
        let mut brcnt = 1;
        let mut brchrp: Option<char> = None;
        while brcnt > 0 {
            if c == '\0' {
                return None;
            }
            let oc = c;
            c = at(j);
            j += 1;
            if c == '[' && matches!(at(j), '=' | ':' | '.') {
                brcnt += 1;
                brchrp = Some(at(j));
                j += 1;
                c = at(j);
                if c == '\0' {
                    return None;
                }
            } else if c == ']' && brcnt > 1 && brchrp.is_some() && Some(oc) == brchrp {
                brcnt -= 1;
                brchrp = None;
            } else if c == ']' && brchrp != Some('.') && brcnt >= 1 {
                brcnt = 0;
            } else if c == '\\' {
                if at(j) == '\0' {
                    return None;
                }
                j += 1;
            }
        }
        Some(j)
    };
    let mut c = at(i);
    i += 1;
    loop {
        if c == '\0' {
            return unclosed();
        }
        let mut cstart = c;
        let mut cend = c;
        let mut none = false;
        if c == '[' && at(i) == '=' && at(i + 2) == '=' && at(i + 3) == ']' {
            let pc = at(i + 1);
            i += 4;
            if pc == test {
                return match skip_rest(i) {
                    Some(end) => result(true, end),
                    None => unclosed(),
                };
            }
            c = at(i);
            i += 1;
            if c == '\0' {
                return unclosed();
            }
            if c == ']' {
                // Bash's matcher answers no here even for `[^[=x=]]`.
                return GlobBracket::NoMatch;
            }
            continue;
        }
        if c == '[' && at(i) == ':' {
            let name_start = i + 1;
            let close =
                (name_start..p.len().saturating_sub(1)).find(|&j| p[j] == ':' && p[j + 1] == ']');
            match close {
                Some(j) => {
                    let name: String = p[name_start..j].iter().collect();
                    i = j + 2;
                    // A held byte (an invalid byte of the text) is in no class.
                    let held = test >= '\u{10FF80}';
                    let hit = !held
                        && match name.as_str() {
                            "digit" => test.is_ascii_digit(),
                            "xdigit" => test.is_ascii_hexdigit(),
                            other => ctype::is_class(other, test).unwrap_or(false),
                        };
                    if hit {
                        return match skip_rest(i) {
                            Some(end) => result(true, end),
                            None => unclosed(),
                        };
                    }
                    c = at(i);
                    i += 1;
                    if c == '\0' {
                        return unclosed();
                    }
                    if c == ']' {
                        return result(false, i);
                    }
                    continue;
                }
                None => {
                    // No `:]` anywhere: the `[` is a member and the rest is read
                    // as ordinary characters, starting with the `:`.
                    i = name_start;
                    cstart = ':';
                    cend = ':';
                }
            }
        } else if c == '[' && at(i) == '.' {
            let name_start = i + 1;
            match (name_start..p.len().saturating_sub(1)).find(|&j| p[j] == '.' && p[j + 1] == ']')
            {
                Some(j) => {
                    i = j + 2;
                    match collsym(&p[name_start..j]) {
                        Some(s) => {
                            cstart = s;
                            cend = s;
                        }
                        None => none = true,
                    }
                }
                // `[.` with no `.]` after it: the bracket is never closed.
                None => return unclosed(),
            }
        } else if c == '\\' {
            cstart = at(i);
            cend = cstart;
            if cstart == '\0' {
                return unclosed();
            }
            i += 1;
        }
        let mut next = at(i);
        i += 1;
        if next == '-' && at(i) != ']' && at(i) != '\0' {
            let mut e = at(i);
            i += 1;
            if e == '\\' {
                e = at(i);
                i += 1;
            } else if e == '[' && at(i) == '.' {
                let name_start = i + 1;
                match (name_start..p.len().saturating_sub(1))
                    .find(|&j| p[j] == '.' && p[j + 1] == ']')
                {
                    Some(j) => {
                        i = j + 2;
                        match collsym(&p[name_start..j]) {
                            Some(s) => e = s,
                            None => none = true,
                        }
                    }
                    None => return unclosed(),
                }
            }
            cend = e;
            next = at(i);
            i += 1;
        }
        if !none && cstart <= test && test <= cend {
            // The lookahead character was read but not used: scan from it.
            return match skip_rest(i - 1) {
                Some(end) => result(true, end),
                None => unclosed(),
            };
        }
        if next == '\0' {
            return unclosed();
        }
        if next == ']' {
            return result(false, i);
        }
        c = next;
    }
}
