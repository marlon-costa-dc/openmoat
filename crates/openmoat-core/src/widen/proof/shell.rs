//! Shell commands and whole pipelines in the search (ADR-143): every list of
//! words, for one the new policy decides less strictly than the old one.
//!
//! A shell pattern (docs/POLICY.md §3.1) is read as an automaton over words
//! ([`Argv`]): a word token takes one word its predicate accepts
//! (`words.rs`), a bare `*` any number of words that do not end a pipeline,
//! and after the last token every following word is accepted, unless the
//! pattern ends with `$`, which accepts only the end of the words. That is
//! the language `pattern/sequence.rs` matches (the tests below hold the two
//! to the same answers). The search walks the product of both policies'
//! patterns breadth first, as `proof.rs` walks a path's, but over the
//! classes of words the patterns still alive at each state tell apart, with
//! the shortest word of each: a finite walk over every word list. A state
//! that widens gives its words, which the engine then decides as a command
//! (`shell`, decided by `defaults` when no rule matches) or a whole pipeline
//! (no default: a pipeline no rule names adds nothing to a call).

use std::collections::{BTreeSet, HashMap, VecDeque};

use super::super::nfa::Unsupported;
use super::super::{Outcome, Widening};
use super::conditional::{Role, Shared};
use super::side::{self, Deny, Judge, List, Live, Side};
use super::words::{Word, Words};
use super::{MAX_FOUND, MAX_STATES, confirm_atom, finish};

/// Once a widening is found, at most this many more states are visited for
/// widenings with other rules: each state of this search may cost a walk
/// of word classes, and the kind widens either way.
const MORE_AFTER_FOUND_HERE: usize = 200;

/// Most of the new policy's deny patterns tried as the cover of one old
/// pattern, those sharing the most tokens with it first.
const MAX_COVER_TRIES: usize = 8;
use crate::action::AtomicAction;
use crate::engine::CompiledPolicy;
use crate::pattern::{ProofToken, ShellPattern};
use crate::verdict::Verdict;

/// The two shell atoms a pattern decides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in super::super) enum ShellTarget {
    /// One command's words.
    Command,
    /// A whole pipeline or list, its separators kept as words.
    Pipeline,
}

impl ShellTarget {
    pub(in super::super) const ALL: [Self; 2] = [Self::Command, Self::Pipeline];

    pub(in super::super) fn name(self) -> &'static str {
        match self {
            Self::Command => "shell",
            Self::Pipeline => "shell (a whole pipeline)",
        }
    }

    fn atom(self, argv: Vec<String>) -> AtomicAction {
        match self {
            Self::Command => AtomicAction::Shell { argv },
            Self::Pipeline => AtomicAction::Pipeline { argv },
        }
    }

    /// What decides an atom no rule matches.
    fn default(self, policy: &CompiledPolicy<'_>) -> Verdict {
        match self {
            Self::Command => policy.policy().defaults.for_atom(&self.atom(Vec::new())).0,
            // the engine gives none, which the check reads as allow
            Self::Pipeline => Verdict::Allow,
        }
    }
}

/// The positions of a pattern's automaton: bit `i` is "token `i` is next",
/// bit `n` "every token matched".
type Pos = u128;

/// Most tokens a pattern may have for the search to read it.
const MAX_TOKENS: usize = 127;

#[derive(Debug, Clone, Copy)]
enum Tok {
    Any,
    Word(usize),
}

/// One shell pattern as an automaton over words.
struct Argv {
    toks: Vec<Tok>,
    anchored: bool,
}

impl Argv {
    fn new(pattern: &ShellPattern, words: &mut Words) -> Result<Self, Unsupported> {
        let (tokens, anchored) = pattern.proof_tokens();
        if tokens.len() > MAX_TOKENS {
            return Err(Unsupported(format!(
                "a shell pattern of more than {MAX_TOKENS} words"
            )));
        }
        let toks = tokens
            .into_iter()
            .map(|t| {
                Ok(match t {
                    ProofToken::Any => Tok::Any,
                    ProofToken::Literal(text) => Tok::Word(words.literal(text)),
                    ProofToken::Regex(regex) => Tok::Word(words.regex(regex)?),
                })
            })
            .collect::<Result<Vec<Tok>, Unsupported>>()?;
        // The engine's matcher lets only the last `*` give back a word
        // (`pattern/sequence.rs`). Where a word token between two `*`s can
        // take a list separator, an earlier `*` may need to give one back
        // and the matcher answers no where the language above says yes
        // (`* ? * $` against `a ;`): such a pattern is not read.
        let star = |t: &Tok| matches!(t, Tok::Any);
        for (i, t) in toks.iter().enumerate() {
            if let Tok::Word(m) = t
                && toks[..i].iter().any(star)
                && toks[i + 1..].iter().any(star)
                && words.takes_separator(*m)
            {
                return Err(Unsupported(format!(
                    "`{}`, whose word between two `*`s can be a list separator",
                    pattern.text()
                )));
            }
        }
        Ok(Self { toks, anchored })
    }

    fn end(&self) -> Pos {
        1 << self.toks.len()
    }

    /// `set` with the position after every `*` it holds: a `*` takes none.
    fn close(&self, mut set: Pos) -> Pos {
        for (i, t) in self.toks.iter().enumerate() {
            if matches!(t, Tok::Any) && set & (1 << i) != 0 {
                set |= 1 << (i + 1);
            }
        }
        set
    }

    fn start(&self) -> Pos {
        self.close(1)
    }

    fn accepts(&self, set: Pos) -> bool {
        set & self.end() != 0
    }

    /// Whether every continuation is accepted: all tokens matched, no `$`.
    fn universal(&self, set: Pos) -> bool {
        !self.anchored && self.accepts(set)
    }

    fn step(&self, set: Pos, word: &Word) -> Pos {
        let mut next = 0;
        if self.universal(set) {
            next |= self.end();
        }
        for (i, t) in self.toks.iter().enumerate() {
            if set & (1 << i) == 0 {
                continue;
            }
            match t {
                Tok::Any if !word.separator => next |= 1 << i,
                Tok::Word(m) if word.has(*m) => next |= 1 << (i + 1),
                _ => {}
            }
        }
        self.close(next)
    }

    /// How many tokens `self` and `other` have alike, place by place.
    fn shared(&self, other: &Self) -> usize {
        self.toks
            .iter()
            .zip(&other.toks)
            .filter(|(a, b)| match (a, b) {
                (Tok::Any, Tok::Any) => true,
                (Tok::Word(x), Tok::Word(y)) => x == y,
                _ => false,
            })
            .count()
    }

    /// The word predicates the tokens at `set` read next.
    fn wants(&self, set: Pos, out: &mut BTreeSet<usize>) {
        for (i, t) in self.toks.iter().enumerate() {
            if let Tok::Word(m) = t
                && set & (1 << i) != 0
            {
                out.insert(*m);
            }
        }
    }
}

/// Every distinct shell pattern of both policies, as automata, and their
/// word predicates.
struct Store {
    argvs: Vec<Argv>,
    index: HashMap<String, usize>,
    words: Words,
    /// Whether each new deny pattern covers an old one (`cover.rs`).
    covered: HashMap<(Deny, Deny), cover::Cover>,
}

impl Store {
    fn list(
        &mut self,
        patterns: &[ShellPattern],
        target: ShellTarget,
    ) -> Result<List, Unsupported> {
        let mut list = List {
            pos: Vec::new(),
            neg: Vec::new(),
        };
        for pattern in patterns
            .iter()
            .filter(|p| p.is_pipeline_pattern() == (target == ShellTarget::Pipeline))
        {
            let key = format!("{:?}", pattern.proof_tokens());
            let at = if let Some(&at) = self.index.get(&key) {
                at
            } else {
                let argv = Argv::new(pattern, &mut self.words)?;
                self.argvs.push(argv);
                self.index.insert(key, self.argvs.len() - 1);
                self.argvs.len() - 1
            };
            if pattern.negated {
                list.neg.push(at);
            } else {
                list.pos.push(at);
            }
        }
        Ok(list)
    }

    fn side(
        &mut self,
        policy: &CompiledPolicy<'_>,
        target: ShellTarget,
        role: Role,
        shared: &Shared,
    ) -> Result<Side, Unsupported> {
        side::build(policy, role, shared, target.default(policy), |g, _| {
            Ok((vec![self.list(g.shell(), target)?], None))
        })
    }
}

/// A product state: each live pattern's index and positions.
type State = Vec<(u32, Pos)>;

/// Search the word lists of both shell atoms for one `new` decides less
/// strictly than `old`. Shell patterns name no path of the evaluation
/// context, so one search holds for every context.
pub(in super::super) fn search(
    old: &CompiledPolicy<'_>,
    new: &CompiledPolicy<'_>,
    found: &mut Vec<Widening>,
) -> Vec<(ShellTarget, Outcome)> {
    let mut store = Store {
        argvs: Vec::new(),
        index: HashMap::new(),
        words: Words::new(),
        covered: HashMap::new(),
    };
    let shared = Shared::new(old, new);
    ShellTarget::ALL
        .into_iter()
        .map(|target| {
            let outcome = search_target(&mut store, &shared, (old, new), target, found);
            (target, outcome)
        })
        .collect()
}

/// [`search`] for one atom.
fn search_target(
    store: &mut Store,
    shared: &Shared,
    (old, new): (&CompiledPolicy<'_>, &CompiledPolicy<'_>),
    target: ShellTarget,
    found: &mut Vec<Widening>,
) -> Outcome {
    let sides = store
        .side(old, target, Role::Old, shared)
        .and_then(|o| Ok((o, store.side(new, target, Role::New, shared)?)));
    let (old_side, new_side) = match sides {
        Ok(sides) => sides,
        Err(Unsupported(why)) => return Outcome::NotProven(format!("a pattern reads as {why}")),
    };
    let Store {
        argvs,
        words,
        covered,
        ..
    } = store;
    // A deny pattern changed only in ways that hold more (a command added
    // to its list) is covered by its new spelling: it cannot lower a verdict.
    // One that is not covered by its closest new spelling gives a word list
    // to decide first.
    let mut uncovered: Vec<Vec<Option<String>>> = Vec::new();
    let judge = Judge::with_covered(&old_side, &new_side, |own, denies| {
        // the new spelling of a rewritten pattern shares most of its words:
        // tried first, it ends the search for a cover early
        let mut denies: Vec<(usize, &Deny)> = denies
            .iter()
            .map(|d| (argvs[own.0].shared(&argvs[d.0]), d))
            .filter(|(shared, _)| *shared > 0)
            .collect();
        denies.sort_by_key(|(shared, _)| std::cmp::Reverse(*shared));
        let mut closest = None;
        // a few of the closest only: a pattern left uncovered stays among
        // the changed ones, which costs search time, never a widening
        for (_, d) in denies.into_iter().take(MAX_COVER_TRIES) {
            let result = covered
                .entry((own.clone(), d.clone()))
                .or_insert_with(|| cover::cover(argvs, words, own, d));
            match result {
                Ok(()) => return true,
                Err(Some(list)) if closest.is_none() => closest = Some(list.clone()),
                Err(_) => {}
            }
        }
        uncovered.extend(closest);
        false
    });
    let before = found.len();
    for list in uncovered {
        let argv: Option<Vec<String>> = list.into_iter().collect();
        if let Some(Ok(widening)) =
            argv.map(|argv| confirm_atom(old, new, &target.atom(argv), target.name()))
        {
            found.push(widening);
        }
    }
    // the kind widens: a widening each rule's closest spelling shows is enough
    if found.len() > before {
        return Outcome::Widens;
    }
    let start: State = argvs
        .iter()
        .enumerate()
        .filter_map(|(m, a)| u32::try_from(m).ok().map(|m| (m, a.start())))
        .collect();
    let mut states: HashMap<State, usize> = HashMap::from([(start.clone(), 0)]);
    let mut parents: Vec<(usize, Option<String>)> = vec![(0, None)];
    let mut queue = VecDeque::from([(start, 0)]);
    let mut seen_pairs = BTreeSet::new();
    let mut unconfirmed = None;
    let mut stop_at = MAX_STATES;
    while let Some((state, at)) = queue.pop_front() {
        let accepted: BTreeSet<usize> = state
            .iter()
            .filter(|(m, set)| argvs[*m as usize].accepts(*set))
            .map(|(m, _)| *m as usize)
            .collect();
        if let Some(pair) = judge.widens(&accepted)
            && seen_pairs.insert(pair)
        {
            match confirm(old, new, target, &parents, at) {
                Ok(widening) => found.push(widening),
                Err(why) => unconfirmed = unconfirmed.or(Some(why)),
            }
            if found.len() - before >= MAX_FOUND {
                break;
            }
            if found.len() > before {
                stop_at = stop_at.min(states.len() + MORE_AFTER_FOUND_HERE);
            }
        }
        let mut liveness = vec![Live::Dead; argvs.len()];
        for (m, set) in &state {
            liveness[*m as usize] = if argvs[*m as usize].universal(*set) {
                Live::Always
            } else {
                Live::Alive
            };
        }
        let live = |m: usize| liveness.get(m).copied().unwrap_or(Live::Dead);
        if judge.settled(state.iter().map(|(m, _)| *m as usize), &live) {
            continue;
        }
        let mut wanted = BTreeSet::new();
        for (m, set) in &state {
            argvs[*m as usize].wants(*set, &mut wanted);
        }
        let wanted: Vec<usize> = wanted.into_iter().collect();
        let classes = match words.classes(&wanted) {
            Ok(classes) => classes,
            Err(Unsupported(why)) => return Outcome::NotProven(why),
        };
        for word in classes.iter() {
            let next: State = state
                .iter()
                .filter_map(|(m, set)| {
                    let to = argvs[*m as usize].step(*set, word);
                    (to != 0).then_some((*m, to))
                })
                .collect();
            if !states.contains_key(&next) {
                if states.len() >= stop_at && found.len() > before {
                    return Outcome::Widens;
                }
                if states.len() >= MAX_STATES {
                    return Outcome::NotProven(format!(
                        "the search passed {MAX_STATES} states; checked over samples only"
                    ));
                }
                states.insert(next.clone(), parents.len());
                parents.push((at, word.text.clone()));
                queue.push_back((next, parents.len() - 1));
            }
        }
    }
    finish(found.len() > before, unconfirmed)
}

/// The engine's verdicts for the words the search read to reach state `at`.
fn confirm(
    old: &CompiledPolicy<'_>,
    new: &CompiledPolicy<'_>,
    target: ShellTarget,
    parents: &[(usize, Option<String>)],
    mut at: usize,
) -> Result<Widening, String> {
    let mut argv = Vec::new();
    while at != 0 {
        let (parent, word) = &parents[at];
        argv.push(
            word.clone()
                .ok_or("a possible widening for a word that is not text")?,
        );
        at = *parent;
    }
    argv.reverse();
    confirm_atom(old, new, &target.atom(argv), target.name())
}

mod cover;
#[cfg(test)]
mod tests;
