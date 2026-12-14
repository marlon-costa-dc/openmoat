//! Request rules in the search (ADR-143): every method and path of every
//! host the old policy's `requests:` entries name, for a request the new
//! rules pass and the old ones refuse (`RequestRules::check`).
//!
//! A host only the new rules name passes nothing the old ones did not: their
//! entries only narrow. A host only the old rules name widens, since they
//! refuse at least a path the server could read as another. For a host both
//! name, the methods fall into finitely many classes: each method a rule
//! names, the same in other letters (which a deny rule matches and an allow
//! rule does not) and any other. So do the segments of a path: those equal
//! to an allow rule's literal, those equal to a literal only in other
//! letters, the empty one that ends a path with `/`, and any other. A rule
//! is an automaton over segments (a literal or `*` takes one, `**` any
//! number), and the search walks the product of every rule of both policies
//! over the paths a server reads (no empty segment but the last), deciding
//! each state exactly as `check` does: deny first, also against the path
//! without its trailing `/`; then, when an entry lists allow rules, refused
//! unless one matches. The walk is finite, so no request is missed; a state
//! that widens gives a request the real rules then decide.

use std::collections::{BTreeSet, HashMap, VecDeque};

use super::super::{Outcome, Widening, WideningSource};
use super::{MAX_STATES, finish};
use crate::requests::{RequestCheck, RequestRules, Rules};
use crate::route::Segment;
use crate::verdict::Verdict;

/// A path the server could read as another: refused by any entry.
const REFUSED_PATH: &str = "/.";

/// Search the requests to every host `old` names for one `new` passes and
/// `old` refuses. `source` names the rules (`requests (hook)`).
pub(in super::super) fn search(
    old: &RequestRules,
    new: &RequestRules,
    source: &'static str,
    found: &mut Vec<Widening>,
) -> Outcome {
    let before = found.len();
    let mut unconfirmed = None;
    for host in old.hosts() {
        let mut requests = Vec::new();
        if new.names(&host) {
            let rules = HostRules::new(old, new, &host);
            for method in rules.methods() {
                match rules.search(&method) {
                    Ok(Some(target)) => requests.push((method, target)),
                    Ok(None) => {}
                    Err(why) => return Outcome::NotProven(why),
                }
            }
        } else {
            requests.push(("GET".to_owned(), REFUSED_PATH.to_owned()));
        }
        for (method, target) in requests {
            match confirm(old, new, &host, &method, &target, source) {
                Ok(w) => found.push(w),
                Err(why) => unconfirmed = unconfirmed.or(Some(why)),
            }
        }
    }
    finish(found.len() > before, unconfirmed)
}

/// Both policies' rules for one host.
struct HostRules<'r> {
    /// Per policy, old then new: each entry's deny and allow rules.
    sides: [Vec<(&'r Rules, &'r Rules)>; 2],
}

/// One policy's rules for one method: deny and allow rules as segments,
/// and whether any entry lists allow rules.
struct ForMethod<'r> {
    deny: Vec<&'r [Segment]>,
    allow: Vec<&'r [Segment]>,
    listing: bool,
}

impl<'r> HostRules<'r> {
    fn new(old: &'r RequestRules, new: &'r RequestRules, host: &'r str) -> Self {
        Self {
            sides: [old.rules_of(host).collect(), new.rules_of(host).collect()],
        }
    }

    fn routes(&self) -> impl Iterator<Item = (bool, &crate::route::Route)> {
        self.sides.iter().flatten().flat_map(|(deny, allow)| {
            deny.iter()
                .map(|(_, r)| (true, r))
                .chain(allow.iter().map(|(_, r)| (false, r)))
        })
    }

    /// A method of each class: every method a rule names, each in lowercase
    /// too, and one no rule names in any letters.
    fn methods(&self) -> Vec<String> {
        let named: BTreeSet<&str> = self.routes().map(|(_, r)| r.parts().0).collect();
        let mut out: Vec<String> = named
            .iter()
            .flat_map(|m| [(*m).to_owned(), m.to_ascii_lowercase()])
            .collect();
        // one of these is not named: there are more of them than names
        let other = (1..=named.len() + 1)
            .map(|n| "X".repeat(n))
            .find(|m| !named.contains(m.as_str()))
            .unwrap_or_default();
        out.push(other);
        out
    }

    fn for_method(&self, side: usize, method: &str) -> ForMethod<'r> {
        let upper = method.to_ascii_uppercase();
        let entries = &self.sides[side];
        let pick = |rules: &'r Rules, m: &str| {
            rules
                .iter()
                .map(|(_, r)| r.parts())
                .filter(move |(rm, _)| *rm == m)
                .map(|(_, s)| s)
                .collect::<Vec<_>>()
        };
        ForMethod {
            deny: entries.iter().flat_map(|(d, _)| pick(d, &upper)).collect(),
            allow: entries.iter().flat_map(|(_, a)| pick(a, method)).collect(),
            listing: entries.iter().any(|(_, a)| !a.is_empty()),
        }
    }

    /// A segment of each class.
    fn segments(&self) -> Result<Vec<String>, String> {
        let mut allow = BTreeSet::new();
        let mut folded = BTreeSet::new();
        for (deny, r) in self.routes() {
            for s in r.parts().1 {
                if let Segment::Literal(l) = s {
                    if !deny {
                        allow.insert(l.clone());
                    }
                    folded.insert(l.to_ascii_lowercase());
                }
            }
        }
        let mut out: BTreeSet<String> = allow.iter().cloned().collect();
        out.insert(String::new());
        for l in &folded {
            out.insert(other_case(l, &allow)?);
        }
        let other = (0..=folded.len())
            .map(|n| format!("x{n}"))
            .find(|w| !folded.contains(w))
            .unwrap_or_default();
        out.insert(other);
        Ok(out.into_iter().collect())
    }

    /// A path a `method` request widens at, if one does.
    fn search(&self, method: &str) -> Result<Option<String>, String> {
        let sides = [self.for_method(0, method), self.for_method(1, method)];
        let routes: Vec<(&[Segment], bool)> = sides
            .iter()
            .flat_map(|s| {
                s.deny
                    .iter()
                    .map(|r| (*r, true))
                    .chain(s.allow.iter().map(|r| (*r, false)))
            })
            .collect();
        let words = self.segments()?;
        let start = Path {
            ended: false,
            segments: 0,
            at: routes.iter().map(|(r, _)| close(r, 1)).collect(),
            bare: [false; 2],
        };
        let mut states: HashMap<Path, usize> = HashMap::from([(start.clone(), 0)]);
        let mut parents: Vec<(usize, usize)> = vec![(0, 0)];
        let mut queue = VecDeque::from([(start, 0)]);
        while let Some((path, at)) = queue.pop_front() {
            let verdicts = path.verdicts(&sides, &routes);
            if verdicts[1] < verdicts[0] {
                return Ok(Some(target(&parents, at, &words)));
            }
            if path.ended {
                continue;
            }
            for (n, word) in words.iter().enumerate() {
                let next = if word.is_empty() {
                    if path.segments == 0 {
                        continue;
                    }
                    let mut bare = [false; 2];
                    for (side, b) in bare.iter_mut().enumerate() {
                        *b = path.deny_hit(side, &sides, &routes);
                    }
                    path.step(&routes, word, true, bare)
                } else {
                    path.step(&routes, word, false, [false; 2])
                };
                if !states.contains_key(&next) {
                    if states.len() >= MAX_STATES {
                        return Err(format!(
                            "the search of request paths passed {MAX_STATES} states"
                        ));
                    }
                    states.insert(next.clone(), parents.len());
                    parents.push((at, n));
                    queue.push_back((next, parents.len() - 1));
                }
            }
        }
        Ok(None)
    }
}

/// `lower` in other letters, not one of `allow`: the first of its spellings
/// with some letters in capitals. Itself when it has no letter.
fn other_case(lower: &str, allow: &BTreeSet<String>) -> Result<String, String> {
    let letters: Vec<usize> = lower
        .char_indices()
        .filter(|(_, c)| c.is_ascii_alphabetic())
        .map(|(i, _)| i)
        .collect();
    let tries = 1usize << letters.len().min(16);
    for mask in 0..tries {
        let mut word = lower.as_bytes().to_vec();
        for (bit, &i) in letters.iter().enumerate().take(16) {
            if mask & (1 << bit) != 0 {
                word[i] = word[i].to_ascii_uppercase();
            }
        }
        let word = String::from_utf8(word).unwrap_or_default();
        if !allow.contains(&word) {
            return Ok(word);
        }
    }
    if letters.len() <= 16 {
        // every spelling is an allow rule's literal, each a class of its own
        return Ok(lower.to_owned());
    }
    Err(format!(
        "every spelling tried of the segment `{lower}` is an allow rule's literal"
    ))
}

/// Positions of a rule's automaton: bit `i` is "segment `i` is next".
type Pos = u128;

/// `set` with the position after every `**` it holds: a `**` takes none.
fn close(rule: &[Segment], mut set: Pos) -> Pos {
    for (i, s) in rule.iter().enumerate() {
        if *s == Segment::Any && set & (1 << i) != 0 {
            set |= 1 << (i + 1);
        }
    }
    set
}

fn accepts(rule: &[Segment], set: Pos) -> bool {
    set & (1 << rule.len()) != 0
}

/// A product state: the path read so far, abstracted.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Path {
    /// The last segment was the empty one: nothing follows.
    ended: bool,
    /// Segments read, counted up to one.
    segments: u8,
    /// Each rule's positions, in the order of `routes`.
    at: Vec<Pos>,
    /// Per policy, whether a deny rule matched the path before its
    /// trailing `/`.
    bare: [bool; 2],
}

impl Path {
    fn step(&self, routes: &[(&[Segment], bool)], word: &str, ends: bool, bare: [bool; 2]) -> Self {
        let at = routes
            .iter()
            .zip(&self.at)
            .map(|((rule, deny), &set)| {
                let mut next = 0;
                for (i, s) in rule.iter().enumerate() {
                    if set & (1 << i) == 0 {
                        continue;
                    }
                    let takes = match s {
                        Segment::Any => {
                            next |= 1 << i;
                            false
                        }
                        Segment::One => !word.is_empty(),
                        Segment::Literal(l) if *deny => word.to_ascii_lowercase() == *l,
                        Segment::Literal(l) => word == l,
                    };
                    if takes {
                        next |= 1 << (i + 1);
                    }
                }
                close(rule, next)
            })
            .collect();
        Self {
            ended: ends,
            segments: 1,
            at,
            bare,
        }
    }

    /// The rules of policy `side` (0 old, 1 new) among `routes`, by index.
    fn of_side<'a>(
        &'a self,
        side: usize,
        sides: &[ForMethod<'_>; 2],
        routes: &'a [(&[Segment], bool)],
    ) -> impl Iterator<Item = (&'a (&'a [Segment], bool), Pos)> {
        let first = if side == 0 {
            0
        } else {
            sides[0].deny.len() + sides[0].allow.len()
        };
        let count = sides[side].deny.len() + sides[side].allow.len();
        routes
            .iter()
            .zip(self.at.iter().copied())
            .skip(first)
            .take(count)
    }

    fn deny_hit(
        &self,
        side: usize,
        sides: &[ForMethod<'_>; 2],
        routes: &[(&[Segment], bool)],
    ) -> bool {
        self.bare[side]
            || self
                .of_side(side, sides, routes)
                .any(|((rule, deny), set)| *deny && accepts(rule, set))
    }

    /// Both policies' verdicts on the path read so far.
    fn verdicts(&self, sides: &[ForMethod<'_>; 2], routes: &[(&[Segment], bool)]) -> [Verdict; 2] {
        let one = |side: usize| {
            if self.deny_hit(side, sides, routes) {
                return Verdict::Deny;
            }
            let allowed = self
                .of_side(side, sides, routes)
                .any(|((rule, deny), set)| !*deny && accepts(rule, set));
            if sides[side].listing && !allowed {
                Verdict::Deny
            } else {
                Verdict::Allow
            }
        };
        [one(0), one(1)]
    }
}

/// The request target the search read to reach state `at`.
fn target(parents: &[(usize, usize)], mut at: usize, words: &[String]) -> String {
    let mut segments = Vec::new();
    while at != 0 {
        let (parent, n) = parents[at];
        segments.push(words[n].as_str());
        at = parent;
    }
    segments.reverse();
    format!("/{}", segments.join("/"))
}

/// The real rules' answers to one request: a widening when they agree with
/// the search, else why the request rules are not proven.
fn confirm(
    old: &RequestRules,
    new: &RequestRules,
    host: &str,
    method: &str,
    target: &str,
    source: &'static str,
) -> Result<Widening, String> {
    let verdict = |rules: &RequestRules| match rules.check(host, method, target, &[]) {
        RequestCheck::Refused(why) => (Verdict::Deny, vec![why]),
        _ => (Verdict::Allow, Vec::new()),
    };
    let (was, now) = (verdict(old), verdict(new));
    let case = format!("{method} https://{host}{target}");
    if now.0 < was.0 {
        Ok(Widening::new(case, WideningSource::Proof(source), was, now))
    } else {
        Err(format!(
            "a possible widening the request rules do not confirm ({case})"
        ))
    }
}

#[cfg(test)]
mod tests;
