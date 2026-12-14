//! Whether a word the shell expands as a glob can become a word a pattern
//! word matches, and one such word.
//!
//! `touch token; gh auth tok*` runs `gh auth token`: the shell replaces the
//! unquoted `tok*` with the names it matches in the working directory, which
//! may not exist yet when the command is checked. A rule's word (`token*`)
//! is then matched against what the glob may become, not against its text:
//! [`witness`] searches both globs at once for a word each accepts.
//!
//! What the shell's glob may become, as bash expands it without `dotglob`:
//! - `*`, `?` and a class never stand for `/`, nor for a `.` that starts a
//!   name: those are matched only when written out;
//! - a word it makes is a file name, which is taken to name neither an
//!   option (`-x`) nor a classifier's tag (`@alias`): a wildcard does not
//!   stand for a leading `-` or `@`, so `rm -rf *` is not read as
//!   `rm -rf --no-preserve-root` (docs/LIMITS.md).
//!
//! The rule's word is read as globset reads it: `*` and `?` match any
//! character, `{a,b}` alternatives, `[…]` classes and `\` escapes. The word
//! found is only a candidate: the caller matches it with the rule's real
//! matcher, so a reading here that differs from globset can miss a word,
//! never invent a match.

/// Most alternatives one rule word's `{…}` may spell; past it the rest are not tried.
const MAX_ALTERNATIVES: usize = 64;

/// One element of a glob.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Elem {
    Literal(char),
    /// `?`: one character.
    One,
    /// `*`: any number of characters.
    Star,
    /// `[…]`: one character in (or, negated, outside) the ranges.
    Class {
        negated: bool,
        ranges: Vec<(char, char)>,
    },
}

impl Elem {
    fn accepts(&self, c: char) -> bool {
        match self {
            Self::Literal(l) => *l == c,
            Self::One | Self::Star => true,
            Self::Class { negated, ranges } => {
                ranges.iter().any(|(lo, hi)| (*lo..=*hi).contains(&c)) != *negated
            }
        }
    }

    /// Characters worth trying for this element.
    fn candidates(&self) -> Vec<char> {
        match self {
            Self::Literal(l) => vec![*l],
            Self::Class {
                negated: false,
                ranges,
            } => ranges
                .iter()
                .flat_map(|(lo, hi)| [*lo, *hi])
                .chain(ranges.iter().flat_map(|(lo, hi)| (*lo..=*hi).take(64)))
                .collect(),
            _ => Vec::new(),
        }
    }
}

/// Characters tried where both elements are wildcards.
const POOL: &str = "a0_xZ-.@~/";

/// The elements of `glob`. With `escapes`, `\x` is a literal `x` (a rule
/// word); without, a backslash is itself (a shell word, its quoting removed).
/// A `[` with no closing `]` is a literal, as for the shell.
fn parse(glob: &str, escapes: bool) -> Vec<Elem> {
    let chars: Vec<char> = glob.chars().collect();
    let mut out = Vec::with_capacity(chars.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        i += 1;
        match c {
            '\\' if escapes && i < chars.len() => {
                out.push(Elem::Literal(chars[i]));
                i += 1;
            }
            '*' => {
                // `**` is one `*` here: it may name more directories, never other words
                if out.last() != Some(&Elem::Star) {
                    out.push(Elem::Star);
                }
            }
            '?' => out.push(Elem::One),
            '[' => match class(&chars[i..], escapes) {
                Some((elem, used)) => {
                    out.push(elem);
                    i += used;
                }
                None => out.push(Elem::Literal('[')),
            },
            _ => out.push(Elem::Literal(c)),
        }
    }
    out
}

/// The class after a `[`, and how many characters it used up to its `]`.
fn class(rest: &[char], escapes: bool) -> Option<(Elem, usize)> {
    let mut i = 0;
    let negated = matches!(rest.first(), Some('!' | '^'));
    if negated {
        i += 1;
    }
    let mut ranges = Vec::new();
    let mut first = true;
    loop {
        let mut c = *rest.get(i)?;
        if c == ']' && !first {
            return Some((Elem::Class { negated, ranges }, i + 1));
        }
        first = false;
        i += 1;
        if c == '\\' && escapes {
            c = *rest.get(i)?;
            i += 1;
        }
        let hi = match (rest.get(i), rest.get(i + 1)) {
            (Some('-'), Some(&hi)) if hi != ']' => {
                i += 2;
                hi
            }
            _ => c,
        };
        ranges.push((c.min(hi), c.max(hi)));
    }
}

/// The words `{a,b}` spells (`{gh,*/gh}` → `gh`, `*/gh`), at most
/// [`MAX_ALTERNATIVES`]. An escaped brace is a literal.
fn alternatives(word: &str) -> Vec<String> {
    let mut out = Vec::new();
    spell(word, &mut out);
    out
}

fn spell(word: &str, out: &mut Vec<String>) {
    if out.len() >= MAX_ALTERNATIVES {
        return;
    }
    let bytes = word.as_bytes();
    let mut open = None;
    let mut depth = 0_usize;
    let mut commas = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 1,
            b'{' => {
                if depth == 0 {
                    open = Some(i);
                    commas.clear();
                }
                depth += 1;
            }
            b',' if depth == 1 => commas.push(i),
            b'}' if depth > 0 => {
                depth -= 1;
                if let (0, Some(start)) = (depth, open) {
                    let (head, tail) = (&word[..start], &word[i + 1..]);
                    let mut from = start + 1;
                    for end in commas.iter().copied().chain([i]) {
                        spell(&format!("{head}{}{tail}", &word[from..end]), out);
                        from = end + 1;
                    }
                    return;
                }
            }
            _ => {}
        }
        i += 1;
    }
    out.push(word.to_owned());
}

/// A word that the shell glob `expanded` (a command word as the classifier
/// holds it) may become and the rule word `rule` matches, if there is one.
pub(super) fn witness(expanded: &str, rule: &str) -> Option<String> {
    let shell = parse(expanded, false);
    alternatives(rule)
        .iter()
        .find_map(|alt| search(&shell, &parse(alt, true)))
}

/// Where a search through both globs is: the next element of each, and
/// whether the word so far is empty or ends a directory (`/`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct State {
    a: usize,
    b: usize,
    empty: bool,
    name_start: bool,
}

/// How a state was reached: the index of the state before it in the walk, and
/// the character consumed (none for a skipped `*`).
type Step = (usize, Option<char>);

/// A word both `shell` and `rule` match, shortest first: a breadth-first
/// walk over pairs of positions, each step consuming one character both
/// elements accept, or skipping a `*` on either side.
fn search(shell: &[Elem], rule: &[Elem]) -> Option<String> {
    let start = State {
        a: 0,
        b: 0,
        empty: true,
        name_start: true,
    };
    // each state once, with the state and character it was reached from
    let mut seen: Vec<(State, Option<Step>)> = vec![(start, None)];
    let index = |s: State| {
        (((s.a * (rule.len() + 1) + s.b) * 2) + usize::from(s.empty)) * 2
            + usize::from(s.name_start)
    };
    let mut visited = vec![false; (shell.len() + 1) * (rule.len() + 1) * 4];
    visited[index(start)] = true;
    let mut next = 0;
    while let Some(&(state, _)) = seen.get(next) {
        let here = next;
        next += 1;
        if state.a == shell.len() && state.b == rule.len() {
            let mut word = Vec::new();
            let mut at = here;
            while let Some((from, c)) = seen[at].1 {
                word.extend(c);
                at = from;
            }
            return Some(word.into_iter().rev().collect());
        }
        let mut reach = |to: State, c: Option<char>| {
            if !std::mem::replace(&mut visited[index(to)], true) {
                seen.push((to, Some((here, c))));
            }
        };
        if shell.get(state.a) == Some(&Elem::Star) {
            reach(
                State {
                    a: state.a + 1,
                    ..state
                },
                None,
            );
        }
        if rule.get(state.b) == Some(&Elem::Star) {
            reach(
                State {
                    b: state.b + 1,
                    ..state
                },
                None,
            );
        }
        let (Some(ea), Some(eb)) = (shell.get(state.a), rule.get(state.b)) else {
            continue;
        };
        let a = if *ea == Elem::Star {
            state.a
        } else {
            state.a + 1
        };
        let b = if *eb == Elem::Star {
            state.b
        } else {
            state.b + 1
        };
        if (a, b) == (state.a, state.b) {
            continue;
        }
        let wildcard = !matches!(ea, Elem::Literal(_));
        let allowed = |c: char| {
            ea.accepts(c)
                && eb.accepts(c)
                && !(wildcard
                    && (c == '/'
                        || (state.name_start && c == '.')
                        || (state.empty && matches!(c, '-' | '@'))))
        };
        let tried = ea.candidates().into_iter().chain(eb.candidates());
        if let Some(c) = tried.chain(POOL.chars()).find(|c| allowed(*c)) {
            reach(
                State {
                    a,
                    b,
                    empty: false,
                    name_start: c == '/',
                },
                Some(c),
            );
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::witness;

    #[test]
    fn a_glob_becomes_the_word_a_rule_names() {
        for (shell, rule, word) in [
            ("tok*", "token*", "token"),
            ("t?ken", "token*", "token"),
            ("*oken", "token*", "token"),
            ("[t]oken", "token", "token"),
            ("tokenX*", "token*", "tokenX"),
            ("g?", "{gh,*/gh}", "gh"),
            ("/usr/bin/g?", "{gh,*/gh}", "/usr/bin/gh"),
            ("-*", "-f*", "-f"),
            ("[!a]oken", "token", "token"),
            ("[a-z]oken", "token", "token"),
            // a file `token.rs` is a word `token*` matches
            ("*.rs", "token*", "token.rs"),
        ] {
            assert_eq!(
                witness(shell, rule).as_deref(),
                Some(word),
                "{shell} {rule}"
            );
        }
    }

    #[test]
    fn a_glob_never_becomes_what_the_shell_does_not_make() {
        for (shell, rule) in [
            // a wildcard is not `/`, a leading `.`, or a leading `-` or `@`
            ("*", "/[*]"),
            ("*", "//"),
            ("*", "~/[*]"),
            ("*", ".env"),
            ("x/*", "x/.env"),
            ("*", "--no-preserve-root*"),
            ("*", "-f*"),
            ("*.txt", "@*"),
            ("?", "@stdin"),
            // the texts differ
            ("tok*", "auth"),
            ("*.rs", "token"),
            ("[ab]oken", "token"),
            ("[!t]oken", "token"),
        ] {
            assert_eq!(witness(shell, rule), None, "{shell} {rule}");
        }
    }

    #[test]
    fn rule_words_read_as_globset_reads_them() {
        assert_eq!(witness("*", r"\*").as_deref(), Some("*"));
        assert_eq!(witness("x*", "{a,{b,xy}}").as_deref(), Some("xy"));
        assert_eq!(witness("[", "[").as_deref(), Some("["));
        assert_eq!(witness("a*", "a[*]").as_deref(), Some("a*"));
    }
}
