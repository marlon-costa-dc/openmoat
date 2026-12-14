//! The words of a command line as the shell search reads them (ADR-143).
//!
//! A shell pattern's token other than `*` is a predicate on one word: a
//! literal compared as a string, or a glob matched by globset's regex, which
//! is read as an automaton over bytes (`nfa.rs`) as the path search reads
//! one. The words that matter at a state of the search are told apart only
//! by which of the predicates the state can use next accept them, and
//! whether they end a pipeline (`;`, `&&`, `||`, `&`, which no `*` takes).
//! [`Words::classes`] finds every such combination some word has, with the
//! shortest word that has it, by walking the product of the predicates'
//! automata breadth first, as `proof.rs` walks the patterns of a path: the
//! walk is finite, so no combination is missed.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::rc::Rc;

use super::super::nfa::{Nfa, Unsupported};
use super::place::{Place, place, unplace};
use super::{Local, classes};
use crate::pattern::BACKSLASH_BYTE;

/// Most product states one enumeration of word classes visits.
const MAX_WORD_STATES: usize = 200_000;

/// The words that end one pipeline: a `*` never takes one
/// (`pattern/sequence.rs`).
const SEPARATORS: [&str; 4] = [";", "&&", "||", "&"];

/// A product state of [`Words::walk`]: the globs' places, and the word while
/// it still begins a literal.
type State = (Vec<Place>, Option<Vec<u8>>);

/// One class of words: the predicates that accept each of them, whether
/// they end a pipeline, and the shortest one, `None` when the only words
/// found are bytes that are not text (no command has such a word).
#[derive(Debug, Clone)]
pub(super) struct Word {
    accepts: Vec<usize>,
    pub(super) separator: bool,
    pub(super) text: Option<String>,
}

impl Word {
    /// Whether predicate `m` accepts this class's words.
    pub(super) fn has(&self, m: usize) -> bool {
        self.accepts.binary_search(&m).is_ok()
    }
}

/// Every distinct word predicate of both policies, as automata.
pub(super) struct Words {
    nfas: Vec<Nfa>,
    /// Each predicate's literal, `None` for a glob.
    texts: Vec<Option<String>>,
    index: HashMap<String, usize>,
    separators: Vec<usize>,
    cache: HashMap<Vec<usize>, Rc<Vec<Word>>>,
}

impl Words {
    pub(super) fn new() -> Self {
        let mut words = Self {
            nfas: Vec::new(),
            texts: Vec::new(),
            index: HashMap::new(),
            separators: Vec::new(),
            cache: HashMap::new(),
        };
        for s in SEPARATORS {
            let at = words.literal(s);
            words.separators.push(at);
        }
        words
    }

    fn add(
        &mut self,
        key: String,
        text: Option<&str>,
        nfa: impl FnOnce() -> Result<Nfa, Unsupported>,
    ) -> Result<usize, Unsupported> {
        if let Some(&at) = self.index.get(&key) {
            return Ok(at);
        }
        self.nfas.push(nfa()?);
        self.texts.push(text.map(str::to_owned));
        self.index.insert(key, self.nfas.len() - 1);
        Ok(self.nfas.len() - 1)
    }

    /// The predicate that accepts exactly `text`.
    pub(super) fn literal(&mut self, text: &str) -> usize {
        self.add(format!("L{text}"), Some(text), || {
            Ok(Nfa::literal(text.as_bytes()))
        })
        .unwrap_or_default()
    }

    /// The predicate a word glob's `regex` is, its candidate's `\` read as
    /// the matcher reads it.
    pub(super) fn regex(&mut self, regex: &str) -> Result<usize, Unsupported> {
        self.add(format!("R{regex}"), None, || {
            Ok(Nfa::union([regex])?.reading_backslash_as(BACKSLASH_BYTE))
        })
    }

    /// Every class of words the predicates `wanted` and the separators
    /// tell apart, with a word of each.
    pub(super) fn classes(&mut self, wanted: &[usize]) -> Result<Rc<Vec<Word>>, Unsupported> {
        if let Some(known) = self.cache.get(wanted) {
            return Ok(Rc::clone(known));
        }
        let mut members: Vec<usize> = wanted.iter().chain(&self.separators).copied().collect();
        members.sort_unstable();
        members.dedup();
        let found = Rc::new(self.walk(&members)?);
        self.cache.insert(wanted.to_vec(), Rc::clone(&found));
        Ok(found)
    }

    /// The classes of `members`: each literal's own, with the globs that
    /// accept it, and those of the words no literal is, found by the
    /// breadth-first walk of the product of the globs' automata and of how
    /// far a word still spells a literal.
    fn walk(&self, members: &[usize]) -> Result<Vec<Word>, Unsupported> {
        let (literals, globs): (Vec<usize>, Vec<usize>) =
            members.iter().partition(|&&m| self.texts[m].is_some());
        let spelled: BTreeSet<&str> = literals
            .iter()
            .filter_map(|&m| self.texts[m].as_deref())
            .collect();
        let mut out: Vec<Word> = literals
            .iter()
            .map(|&m| {
                let text = self.texts[m].clone().unwrap_or_default();
                let mut accepts: Vec<usize> = globs
                    .iter()
                    .copied()
                    .filter(|&g| accepts(&self.nfas[g], &text))
                    .chain([m])
                    .collect();
                accepts.sort_unstable();
                self.word(accepts, Some(text))
            })
            .collect();
        if globs.is_empty() {
            // one of these is no literal: there are more of them than literals
            let other = (0..=spelled.len())
                .map(|n| format!("x{n}"))
                .find(|w| !spelled.contains(w.as_str()))
                .unwrap_or_default();
            out.push(self.word(Vec::new(), Some(other)));
            return Ok(out);
        }
        let spelled_bytes: BTreeSet<&[u8]> = spelled.iter().map(|s| s.as_bytes()).collect();
        let nfas: Vec<&Nfa> = globs.iter().map(|&m| &self.nfas[m]).collect();
        // every byte a literal holds is a class of its own
        let reps = classes(
            nfas.iter()
                .copied()
                .chain(literals.iter().map(|&m| &self.nfas[m])),
        );
        let mut locals: Vec<Local> = nfas.iter().map(|n| Local::new(n, reps.len())).collect();
        let start: Vec<Place> = (0..locals.len())
            .filter_map(|i| u32::try_from(i).ok().map(|i| place(i, 1)))
            .collect();
        let start: State = (start, Some(Vec::new()));
        let mut states: HashMap<State, usize> = HashMap::from([(start.clone(), 0)]);
        let mut parents: Vec<(usize, u8)> = vec![(0, 0)];
        let mut queue = VecDeque::from([(start, 0)]);
        let mut universal: HashMap<Place, bool> = HashMap::new();
        let mut found: BTreeMap<Vec<usize>, Option<String>> = BTreeMap::new();
        while let Some(((state, prefix), at)) = queue.pop_front() {
            let is_literal = prefix
                .as_ref()
                .is_some_and(|p| spelled_bytes.contains(p.as_slice()));
            if !is_literal {
                let accepts: Vec<usize> = state
                    .iter()
                    .map(|&p| unplace(p))
                    .filter(|&(i, l)| locals[i as usize].accept[l as usize])
                    .map(|(i, _)| globs[i as usize])
                    .collect();
                let text = String::from_utf8(bytes(&parents, at)).ok();
                // The shortest word that is text, not the empty word where
                // another one will do: a witness reads better.
                let slot = found.entry(accepts).or_insert(None);
                if slot.as_ref().is_none_or(String::is_empty) && text.is_some() {
                    *slot = text;
                }
            }
            // A state whose every live automaton accepts whatever follows,
            // past every literal, keeps its class for every longer word.
            let settled = prefix.is_none()
                && state.iter().all(|&p| {
                    let (i, l) = unplace(p);
                    *universal
                        .entry(p)
                        .or_insert_with(|| locals[i as usize].universal(nfas[i as usize], l, &reps))
                });
            if settled {
                continue;
            }
            for (class, &byte) in reps.iter().enumerate() {
                let next: Vec<Place> = state
                    .iter()
                    .filter_map(|&p| {
                        let (i, l) = unplace(p);
                        let to = locals[i as usize].step(nfas[i as usize], l, class, byte);
                        (to != 0).then(|| place(i, to))
                    })
                    .collect();
                let longer = prefix.as_ref().and_then(|p| {
                    let mut p = p.clone();
                    p.push(byte);
                    // the first literal not below `p` begins with it if any does
                    spelled_bytes
                        .range(p.as_slice()..)
                        .next()
                        .is_some_and(|l| l.starts_with(&p))
                        .then_some(p)
                });
                let next = (next, longer);
                if !states.contains_key(&next) {
                    if states.len() >= MAX_WORD_STATES {
                        return Err(Unsupported(format!(
                            "words the shell patterns tell apart in more than {MAX_WORD_STATES} \
                             states"
                        )));
                    }
                    states.insert(next.clone(), parents.len());
                    parents.push((at, byte));
                    queue.push_back((next, parents.len() - 1));
                }
            }
        }
        out.extend(
            found
                .into_iter()
                .map(|(accepts, text)| self.word(accepts, text)),
        );
        Ok(out)
    }

    fn word(&self, accepts: Vec<usize>, text: Option<String>) -> Word {
        Word {
            separator: self.separators.iter().any(|s| accepts.contains(s)),
            accepts,
            text,
        }
    }
}

/// Whether `nfa` accepts `text`, by simulation.
fn accepts(nfa: &Nfa, text: &str) -> bool {
    let mut states = vec![0];
    nfa.closure(&mut states);
    for b in text.bytes() {
        let mut next: Vec<usize> = states
            .iter()
            .flat_map(|&s| &nfa.edges[s])
            .filter(|(set, _)| set.contains(b))
            .map(|&(_, t)| t)
            .collect();
        nfa.closure(&mut next);
        states = next;
    }
    states.contains(&nfa.accept)
}

impl Words {
    /// Whether predicate `m` accepts `text`.
    pub(super) fn accepts_text(&self, m: usize, text: &str) -> bool {
        match &self.texts[m] {
            Some(literal) => literal == text,
            None => accepts(&self.nfas[m], text),
        }
    }

    /// Whether predicate `wide` accepts every word predicate `narrow` does:
    /// a walk of the pair's automata for a word only `narrow` accepts.
    /// Undecided past [`MAX_WORD_STATES`] states: no.
    pub(super) fn includes(&self, narrow: usize, wide: usize) -> bool {
        if narrow == wide {
            return true;
        }
        if let Some(literal) = &self.texts[narrow] {
            return self.accepts_text(wide, literal);
        }
        let nfas = [&self.nfas[narrow], &self.nfas[wide]];
        let reps = classes(nfas);
        let mut locals = nfas.map(|n| Local::new(n, reps.len()));
        let mut seen = std::collections::HashSet::from([(1u32, 1u32)]);
        let mut todo = vec![(1u32, 1u32)];
        while let Some((x, y)) = todo.pop() {
            if locals[0].accept[x as usize] && !locals[1].accept[y as usize] {
                return false;
            }
            for (class, &byte) in reps.iter().enumerate() {
                let nx = locals[0].step(nfas[0], x, class, byte);
                if nx == 0 {
                    continue;
                }
                let ny = locals[1].step(nfas[1], y, class, byte);
                if seen.insert((nx, ny)) {
                    if seen.len() > MAX_WORD_STATES {
                        return false;
                    }
                    todo.push((nx, ny));
                }
            }
        }
        true
    }

    /// A word predicate `m` accepts, if one that is text was found.
    pub(super) fn sample(&mut self, m: usize) -> Option<String> {
        if let Some(literal) = &self.texts[m] {
            return Some(literal.clone());
        }
        let classes = self.classes(&[m]).ok()?;
        classes
            .iter()
            .find(|c| c.has(m))
            .and_then(|c| c.text.clone())
    }

    /// Whether predicate `m` accepts a word that ends a pipeline.
    pub(super) fn takes_separator(&self, m: usize) -> bool {
        SEPARATORS.iter().any(|s| accepts(&self.nfas[m], s))
    }
}

#[cfg(test)]
impl Words {
    /// The class of `text`, each predicate's automaton run on it.
    pub(super) fn of(&self, text: &str) -> Word {
        let accepts: Vec<usize> = (0..self.nfas.len())
            .filter(|&m| accepts(&self.nfas[m], text))
            .collect();
        Word {
            separator: self.separators.iter().any(|s| accepts.contains(s)),
            accepts,
            text: Some(text.to_owned()),
        }
    }

    /// Whether some class [`Self::classes`] finds for `wanted` agrees with
    /// `word` on every predicate of `wanted` and on being a separator.
    pub(super) fn covered(&mut self, wanted: &[usize], word: &Word) -> bool {
        let classes = self.classes(wanted).unwrap();
        classes.iter().any(|c| {
            c.separator == word.separator && wanted.iter().all(|&m| c.has(m) == word.has(m))
        })
    }
}

/// The bytes the walk read to reach state `at`.
fn bytes(parents: &[(usize, u8)], mut at: usize) -> Vec<u8> {
    let mut out = Vec::new();
    while at != 0 {
        let (parent, byte) = parents[at];
        out.push(byte);
        at = parent;
    }
    out.reverse();
    out
}
