//! The symbolic half of the never-widen check (ADR-111, ADR-143): for each
//! atom kind a glob decides (file reads and writes, hosts, fetches,
//! environment names, MCP tools), search every string for one the new policy
//! decides less strictly than the old one; for shell commands and whole
//! pipelines, every list of words (`shell.rs`); for request rules, every
//! method and path of every host they name (`requests.rs`).
//!
//! Each pattern of both policies is read as an automaton over bytes
//! (`nfa.rs`); the search walks their product breadth first, one byte class
//! at a time, and at every state computes both policies' verdict exactly as
//! `CompiledPolicy::evaluate_atomic` does (`side.rs`). The walk is finite:
//! when it ends without such a state, no subject of that kind widens, for
//! this evaluation context. A state that widens gives the shortest string
//! reaching it, which the real engine then decides: only a confirmed string
//! is reported as a widening.
//!
//! One part is approximated on the safe side: an allow rule's `host:port`
//! patterns apply to a host only when it is written with a port. The search
//! lets the new policy's allow rules use them always and the old policy's
//! never, so it can only find more; a string the engine does not confirm
//! leaves the kind not proven instead of reported. Groups with `when`
//! conditions (ADR-113) are read the same way: the old policy's as if their
//! conditions held, the new policy's as absent (`conditional.rs`), so a
//! proven kind holds whatever arguments a call passes.

use std::collections::{BTreeSet, HashMap, VecDeque};

use super::nfa::{Bytes, Nfa, Unsupported};
use super::{Outcome, Widening, WideningSource};
use crate::action::AtomicAction;
use crate::engine::{CompiledPolicy, Section};
use crate::kind::Kind;
use crate::verdict::Verdict;
use conditional::{Role, Shared};
use place::{Place, place, unplace};
use side::{Judge, List, Live};

mod conditional;
mod differing;
mod place;
pub(super) mod requests;
pub(super) mod shell;
mod side;
mod words;

/// Most product states one search visits before it gives up unproven.
const MAX_STATES: usize = 250_000;
/// Most widenings one search reports: one per distinct pair of deciding rules.
const MAX_FOUND: usize = 16;
/// Once a widening is found, at most this many more states are visited for
/// widenings with other rules: the kind widens either way.
const MORE_AFTER_FOUND: usize = 20_000;
/// Most states of one pattern's automaton visited to tell whether it accepts
/// every continuation; past it, it is taken as not doing so (no pruning).
const MAX_UNIVERSAL_STATES: usize = 64;

/// The atoms whose subject a glob decides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Target {
    Read,
    Write,
    Net,
    NetWord,
    Fetch,
    EnvRead,
    EnvSet,
    Mcp,
}

impl Target {
    pub(super) const ALL: [Self; 8] = [
        Self::Read,
        Self::Write,
        Self::Net,
        Self::NetWord,
        Self::Fetch,
        Self::EnvRead,
        Self::EnvSet,
        Self::Mcp,
    ];

    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Read => "fs.read",
            Self::Write => "fs.write",
            Self::Net => "net",
            Self::NetWord => "net (a word that looks like a host)",
            Self::Fetch => "fetch",
            Self::EnvRead => "env.read",
            Self::EnvSet => "env.set",
            Self::Mcp => "mcp",
        }
    }

    pub(super) fn atom(self, subject: String) -> AtomicAction {
        match self {
            Self::Read => AtomicAction::FsRead { path: subject },
            Self::Write => AtomicAction::FsWrite { path: subject },
            Self::Net => AtomicAction::Net { host: subject },
            Self::NetWord => AtomicAction::NetWord { host: subject },
            Self::Fetch => AtomicAction::Fetch { host: subject },
            Self::EnvRead => AtomicAction::EnvRead { name: subject },
            Self::EnvSet => AtomicAction::EnvSet { name: subject },
            Self::Mcp => AtomicAction::McpTool { name: subject },
        }
    }

    fn kind(self) -> Kind {
        self.atom(String::new()).kind()
    }

    /// Whether allow rules match this atom with their port-less patterns.
    fn bare(self) -> bool {
        matches!(self, Self::Net | Self::Fetch)
    }
}

/// Every distinct pattern of both policies, as automata.
#[derive(Default)]
struct Matchers {
    nfas: Vec<Nfa>,
    index: HashMap<String, usize>,
}

impl Matchers {
    fn list(&mut self, globs: &[crate::pattern::GlobPattern]) -> Result<List, Unsupported> {
        let mut list = List {
            pos: Vec::new(),
            neg: Vec::new(),
        };
        for glob in globs {
            let key: Vec<&str> = glob.regexes().collect();
            let key = key.join("\0");
            let at = if let Some(&at) = self.index.get(&key) {
                at
            } else {
                self.nfas.push(Nfa::union(glob.regexes())?);
                self.index.insert(key, self.nfas.len() - 1);
                self.nfas.len() - 1
            };
            if glob.negated {
                list.neg.push(at);
            } else {
                list.pos.push(at);
            }
        }
        Ok(list)
    }

    /// `policy`'s lists for `target`, its `when` groups placed for `role`
    /// (`conditional.rs`).
    fn side(
        &mut self,
        policy: &CompiledPolicy<'_>,
        target: Target,
        role: Role,
        shared: &Shared,
    ) -> Result<side::Side, Unsupported> {
        let kinds = target.kind().rule_kinds();
        let probe = target.atom("\u{0}".to_owned());
        let default = policy.policy().defaults.for_atom(&probe).0;
        side::build(policy, role, shared, default, |g, place| {
            let lists = kinds
                .iter()
                .map(|k| self.list(g.globs(*k)))
                .collect::<Result<_, _>>()?;
            let bare = match (target.bare(), place) {
                (true, Section::Allow) => Some(
                    kinds
                        .iter()
                        .map(|k| self.list(g.bare_globs(*k).unwrap_or_default()))
                        .collect::<Result<_, _>>()?,
                ),
                _ => None,
            };
            Ok((lists, bare))
        })
    }
}

/// Each matcher's automaton made deterministic as the search reaches its
/// states. State 0 is the empty set: the matcher can no longer match.
pub(super) struct Local {
    sets: Vec<Vec<usize>>,
    ids: HashMap<Vec<usize>, u32>,
    next: Vec<Vec<u32>>,
    pub(super) accept: Vec<bool>,
}

impl Local {
    pub(super) fn new(nfa: &Nfa, classes: usize) -> Self {
        let mut local = Self {
            sets: Vec::new(),
            ids: HashMap::new(),
            next: Vec::new(),
            accept: Vec::new(),
        };
        local.id(nfa, Vec::new(), classes);
        let mut start = vec![0];
        nfa.closure(&mut start);
        local.id(nfa, start, classes);
        local
    }

    fn id(&mut self, nfa: &Nfa, set: Vec<usize>, classes: usize) -> u32 {
        if let Some(&id) = self.ids.get(&set) {
            return id;
        }
        let id = u32::try_from(self.sets.len()).unwrap_or(u32::MAX);
        self.accept.push(set.contains(&nfa.accept));
        self.ids.insert(set.clone(), id);
        self.sets.push(set);
        self.next.push(vec![u32::MAX; classes]);
        id
    }

    /// Whether `state` and every state after it accepts: the pattern matches
    /// whatever follows. Undecided past [`MAX_UNIVERSAL_STATES`] states: no.
    pub(super) fn universal(&mut self, nfa: &Nfa, state: u32, reps: &[u8]) -> bool {
        let mut seen = vec![state];
        let mut todo = vec![state];
        while let Some(s) = todo.pop() {
            if !self.accept[s as usize] {
                return false;
            }
            for (class, &byte) in reps.iter().enumerate() {
                let next = self.step(nfa, s, class, byte);
                if !seen.contains(&next) {
                    if seen.len() >= MAX_UNIVERSAL_STATES {
                        return false;
                    }
                    seen.push(next);
                    todo.push(next);
                }
            }
        }
        true
    }

    pub(super) fn step(&mut self, nfa: &Nfa, state: u32, class: usize, byte: u8) -> u32 {
        let at = state as usize;
        let known = self.next[at][class];
        if known != u32::MAX {
            return known;
        }
        let mut set: Vec<usize> = self.sets[at]
            .iter()
            .flat_map(|&s| &nfa.edges[s])
            .filter(|(bytes, _)| bytes.contains(byte))
            .map(|&(_, t)| t)
            .collect();
        nfa.closure(&mut set);
        let classes = self.next[at].len();
        let id = self.id(nfa, set, classes);
        self.next[at][class] = id;
        id
    }
}

/// The byte classes no automaton tells apart, by a representative each:
/// a lowercase letter, digit or other printable ASCII byte where the class
/// has one, so a witness reads as text.
pub(super) fn classes<'a>(nfas: impl IntoIterator<Item = &'a Nfa>) -> Vec<u8> {
    let sets: std::collections::HashSet<Bytes> = nfas
        .into_iter()
        .flat_map(|n| n.edges.iter().flatten())
        .map(|(b, _)| *b)
        .collect();
    let sets: Vec<Bytes> = sets.into_iter().collect();
    let mut by_signature: HashMap<Vec<bool>, u8> = HashMap::new();
    let rank = |b: u8| match b {
        b'a'..=b'z' => 0,
        b'0'..=b'9' => 1,
        b'!'..=b'~' => 2,
        _ => 3,
    };
    for b in 0..=u8::MAX {
        let signature: Vec<bool> = sets.iter().map(|s| s.contains(b)).collect();
        let best = by_signature.entry(signature).or_insert(b);
        if rank(b) < rank(*best) {
            *best = b;
        }
    }
    let mut reps: Vec<u8> = by_signature.into_values().collect();
    reps.sort_unstable();
    reps
}

/// Search `target`'s subjects for one `new` decides less strictly than `old`.
pub(super) fn search(
    old: &CompiledPolicy<'_>,
    new: &CompiledPolicy<'_>,
    target: Target,
    found: &mut Vec<Widening>,
) -> Outcome {
    let mut matchers = Matchers::default();
    let shared = Shared::new(old, new);
    let sides = matchers
        .side(old, target, Role::Old, &shared)
        .and_then(|o| Ok((o, matchers.side(new, target, Role::New, &shared)?)));
    let (old_side, new_side) = match sides {
        Ok(sides) => sides,
        Err(Unsupported(why)) => return Outcome::NotProven(format!("a pattern reads as {why}")),
    };
    let judge = Judge::new(&old_side, &new_side);
    let reps = classes(&matchers.nfas);
    let mut locals: Vec<Local> = matchers
        .nfas
        .iter()
        .map(|n| Local::new(n, reps.len()))
        .collect();
    let start: Vec<Place> = (0..locals.len())
        .filter_map(|m| u32::try_from(m).ok().map(|m| place(m, 1)))
        .collect();
    let mut states: HashMap<Vec<Place>, usize> = HashMap::from([(start.clone(), 0)]);
    let mut parents: Vec<(usize, u8)> = vec![(0, 0)];
    let mut queue = VecDeque::from([(start, 0)]);
    let mut seen_pairs = BTreeSet::new();
    let mut unconfirmed = None;
    let before = found.len();
    let mut universal: HashMap<Place, bool> = HashMap::new();
    let mut stop_at = MAX_STATES;
    while let Some((state, at)) = queue.pop_front() {
        let accepted: BTreeSet<usize> = state
            .iter()
            .map(|&p| unplace(p))
            .filter(|&(m, l)| locals[m as usize].accept[l as usize])
            .map(|(m, _)| m as usize)
            .collect();
        if let Some(pair) = judge.widens(&accepted)
            && seen_pairs.insert(pair)
        {
            match confirm(old, new, target, witness(&parents, at)) {
                Ok(widening) => found.push(widening),
                Err(why) => unconfirmed = unconfirmed.or(Some(why)),
            }
            if found.len() - before >= MAX_FOUND {
                break;
            }
            if found.len() > before {
                stop_at = stop_at.min(states.len() + MORE_AFTER_FOUND);
            }
        }
        // A matcher not in the state is dead.
        let mut liveness = vec![Live::Dead; locals.len()];
        for &p in &state {
            let (m, l) = unplace(p);
            let always = *universal.entry(p).or_insert_with(|| {
                locals[m as usize].universal(&matchers.nfas[m as usize], l, &reps)
            });
            liveness[m as usize] = if always { Live::Always } else { Live::Alive };
        }
        let live = |m: usize| liveness.get(m).copied().unwrap_or(Live::Dead);
        if judge.settled(state.iter().map(|&p| unplace(p).0 as usize), &live) {
            continue;
        }
        for (class, &byte) in reps.iter().enumerate() {
            let next: Vec<Place> = state
                .iter()
                .filter_map(|&p| {
                    let (m, l) = unplace(p);
                    let to = locals[m as usize].step(&matchers.nfas[m as usize], l, class, byte);
                    (to != 0).then(|| place(m, to))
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
                parents.push((at, byte));
                queue.push_back((next, parents.len() - 1));
            }
        }
    }
    finish(found.len() > before, unconfirmed)
}

/// The outcome once a search ended: widens when it found a confirmed
/// widening, not proven when it found only unconfirmed ones, else proven.
pub(super) fn finish(found: bool, unconfirmed: Option<String>) -> Outcome {
    match (found, unconfirmed) {
        (true, _) => Outcome::Widens,
        (false, Some(why)) => Outcome::NotProven(why),
        (false, None) => Outcome::Proven,
    }
}

/// The bytes the search read to reach state `at`.
fn witness(parents: &[(usize, u8)], mut at: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    while at != 0 {
        let (parent, byte) = parents[at];
        bytes.push(byte);
        at = parent;
    }
    bytes.reverse();
    bytes
}

/// The engine's verdicts for `atom` under both policies: a widening when
/// the new one is less strict, else why the search's state is not confirmed.
pub(super) fn confirm_atom(
    old: &CompiledPolicy<'_>,
    new: &CompiledPolicy<'_>,
    atom: &AtomicAction,
    source: &'static str,
) -> Result<Widening, String> {
    let decide = |p: &CompiledPolicy<'_>| {
        p.evaluate_atomic(atom)
            .map_or((Verdict::Allow, Vec::new()), |d| (d.verdict, d.rules))
    };
    let (was, now) = (decide(old), decide(new));
    if now.0 < was.0 {
        Ok(Widening::new(
            atom.describe(),
            WideningSource::Proof(source),
            was,
            now,
        ))
    } else {
        Err(format!(
            "a possible widening the engine does not confirm ({})",
            atom.describe()
        ))
    }
}

/// The engine's own verdicts for `witness`: a widening when they agree with
/// the search, else why the kind is not proven.
fn confirm(
    old: &CompiledPolicy<'_>,
    new: &CompiledPolicy<'_>,
    target: Target,
    witness: Vec<u8>,
) -> Result<Widening, String> {
    let text = String::from_utf8(witness).map_err(|e| {
        format!(
            "a possible widening for bytes that are not text ({:?})",
            String::from_utf8_lossy(e.as_bytes())
        )
    })?;
    confirm_atom(old, new, &target.atom(text), target.name())
}
