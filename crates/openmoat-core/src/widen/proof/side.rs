//! One policy's rule lists for one search (`proof.rs`, `shell.rs`), as
//! matcher indices, and its verdict at a product state, computed exactly as
//! `CompiledPolicy::evaluate_atomic` does (deny, repository review, allow,
//! review, defer, default; strictest of own and repository review). The
//! matchers are a glob's automaton over bytes or a shell pattern's over
//! words: a side only names them by index.

use std::collections::BTreeSet;

use super::conditional::{Role, Shared};
use crate::engine::{CompiledGroup, CompiledPolicy, Section};
use crate::verdict::Verdict;

use super::super::nfa::Unsupported;

/// One pattern list of a group for one rule kind: matches when a positive
/// pattern does and no exclusion does.
pub(super) struct List {
    pub(super) pos: Vec<usize>,
    pub(super) neg: Vec<usize>,
}

pub(super) struct Group {
    pub(super) id: String,
    pub(super) lists: Vec<List>,
    /// An allow group's `net` or `fetch` lists without `host:port`
    /// patterns (`proof.rs`); `None` elsewhere.
    pub(super) bare: Option<Vec<List>>,
}

/// A policy's lists for one target, as matcher indices.
pub(super) struct Side {
    pub(super) sections: Vec<(Section, Vec<Group>)>,
    pub(super) default: Verdict,
}

/// A group's lists and bare lists, for the list it is searched in.
pub(super) type Lists = (Vec<List>, Option<Vec<List>>);

/// `policy`'s lists, its `when` groups placed for `role` (`conditional.rs`),
/// each group's lists made by `lists` for the list it is searched in.
pub(super) fn build(
    policy: &CompiledPolicy<'_>,
    role: Role,
    shared: &Shared,
    default: Verdict,
    mut lists: impl FnMut(&CompiledGroup, Section) -> Result<Lists, Unsupported>,
) -> Result<Side, Unsupported> {
    let mut sections: Vec<(Section, Vec<Group>)> =
        Section::ALL.iter().map(|s| (*s, Vec::new())).collect();
    for section in Section::ALL {
        for g in policy.section(section) {
            let Some(place) = shared.place(role, section, g) else {
                continue;
            };
            let (lists, bare) = lists(g, place)?;
            let group = Group {
                id: g.id().to_owned(),
                lists,
                bare,
            };
            if let Some((_, groups)) = sections.iter_mut().find(|(s, _)| *s == place) {
                groups.push(group);
            }
        }
    }
    Ok(Side { sections, default })
}

/// Both sides of one search: what a product state says.
pub(super) struct Judge<'s> {
    old: &'s Side,
    new: &'s Side,
    /// The matchers whose change may lower a verdict (`differing.rs`);
    /// `None` when every subject may differ.
    differing: Option<BTreeSet<usize>>,
}

/// A deny pattern and the exclusions of its list.
pub(super) type Deny = (usize, Vec<usize>);

/// Both policies' verdict and deciding rules at one state.
pub(super) type Pair = ((Verdict, Vec<String>), (Verdict, Vec<String>));

impl<'s> Judge<'s> {
    pub(super) fn new(old: &'s Side, new: &'s Side) -> Self {
        Self {
            old,
            new,
            differing: old.differing(new),
        }
    }

    /// [`Self::new`], less each matcher the old policy only denies with,
    /// that the new one does not name and that `covered` shows one of the
    /// new policy's deny patterns to match, and none of its list's
    /// exclusions, wherever it does: every subject it matches the new
    /// policy still denies, so it cannot lower a verdict.
    pub(super) fn with_covered(
        old: &'s Side,
        new: &'s Side,
        mut covered: impl FnMut(&Deny, &[Deny]) -> bool,
    ) -> Self {
        let mut judge = Self::new(old, new);
        let denies = new.denies();
        let was = old.denies();
        if let Some(differing) = &mut judge.differing {
            differing.retain(|&m| {
                // the one old deny list it is in, with that list's exclusions
                let mut lists = was.iter().filter(|(d, _)| *d == m);
                let (Some(own), None) = (lists.next(), lists.next()) else {
                    return true;
                };
                !(old.only_denies(m) && !new.mentions(m) && covered(own, &denies))
            });
        }
        judge
    }

    /// Both verdicts for a subject the matchers in `accepted` match, when
    /// the new one is less strict.
    pub(super) fn widens(&self, accepted: &BTreeSet<usize>) -> Option<Pair> {
        let was = self.old.verdict(accepted, false);
        let now = self.new.verdict(accepted, true);
        (now.0 < was.0).then_some((was, now))
    }

    /// Whether no continuation of a state whose live matchers are `alive`
    /// can widen: every changed pattern that may lower a verdict can no
    /// longer match (`differing.rs`), or the new policy holds at least what
    /// the old one gives any continuation at most.
    pub(super) fn settled(
        &self,
        mut alive: impl Iterator<Item = usize>,
        live: &dyn Fn(usize) -> Live,
    ) -> bool {
        if self
            .differing
            .as_ref()
            .is_some_and(|d| !alive.any(|m| d.contains(&m)))
        {
            return true;
        }
        self.new.lowest(live) >= self.old.highest(live)
    }
}

/// Where one matcher stands at a product state: it can no longer match,
/// it may, or it matches whatever follows.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Live {
    Dead,
    Alive,
    Always,
}

impl Side {
    /// Every list of every group, with its section.
    fn lists(&self) -> impl Iterator<Item = (Section, &List)> {
        self.sections.iter().flat_map(|(s, groups)| {
            groups
                .iter()
                .flat_map(|g| g.lists.iter().chain(g.bare.iter().flatten()))
                .map(move |l| (*s, l))
        })
    }

    /// Whether matcher `m` is in some list.
    fn mentions(&self, m: usize) -> bool {
        self.lists()
            .any(|(_, l)| l.pos.contains(&m) || l.neg.contains(&m))
    }

    /// Whether matcher `m` is only ever a deny pattern, never an exclusion.
    fn only_denies(&self, m: usize) -> bool {
        self.lists()
            .all(|(s, l)| !l.neg.contains(&m) && (s == Section::Deny || !l.pos.contains(&m)))
    }

    /// Each pattern of a deny list with the list's exclusions: whatever the
    /// pattern matches and no exclusion does is denied.
    fn denies(&self) -> Vec<Deny> {
        self.lists()
            .filter(|(s, _)| *s == Section::Deny)
            .flat_map(|(_, l)| l.pos.iter().map(|&m| (m, l.neg.clone())))
            .collect()
    }

    fn groups(&self, section: Section) -> impl Iterator<Item = &Group> {
        self.sections
            .iter()
            .filter(move |(s, _)| *s == section)
            .flat_map(|(_, groups)| groups)
    }

    /// Whether `g` may still match some continuation.
    fn alive(g: &Group, live: &dyn Fn(usize) -> Live) -> bool {
        g.lists
            .iter()
            .chain(g.bare.iter().flatten())
            .any(|l| l.pos.iter().any(|m| live(*m) != Live::Dead))
    }

    /// Whether `g` matches every continuation (never for a group whose
    /// `host:port` patterns are approximated).
    fn always(g: &Group, live: &dyn Fn(usize) -> Live) -> bool {
        g.bare.is_none()
            && g.lists.iter().any(|l| {
                l.pos.iter().any(|m| live(*m) == Live::Always)
                    && l.neg.iter().all(|m| live(*m) == Live::Dead)
            })
    }

    /// The least verdict any continuation can get.
    pub(super) fn lowest(&self, live: &dyn Fn(usize) -> Live) -> Verdict {
        let always = |s| self.groups(s).any(|g| Self::always(g, live));
        let alive = |s| self.groups(s).any(|g| Self::alive(g, live));
        if always(Section::Deny) {
            Verdict::Deny
        } else if always(Section::RepoReview) || (!alive(Section::Allow) && always(Section::Review))
        {
            Verdict::Review
        } else {
            Verdict::Allow
        }
    }

    /// The greatest verdict any continuation can get.
    pub(super) fn highest(&self, live: &dyn Fn(usize) -> Live) -> Verdict {
        let alive = |s| self.groups(s).any(|g| Self::alive(g, live));
        if alive(Section::Deny) || alive(Section::RepoReview) {
            return Verdict::Deny;
        }
        if self.groups(Section::Allow).any(|g| Self::always(g, live)) {
            return Verdict::Allow;
        }
        let mut most = self.default;
        if alive(Section::Review) {
            most = most.max(Verdict::Review);
        }
        if alive(Section::Defer) {
            most = most.max(Verdict::Defer);
        }
        most
    }

    /// The verdict for a subject the matchers in `accepted` match, and the
    /// ids of the groups that decided it. `wide` reads an allow rule's
    /// `host:port` patterns as matching (the new policy), else as not.
    pub(super) fn verdict(&self, accepted: &BTreeSet<usize>, wide: bool) -> (Verdict, Vec<String>) {
        let list = |l: &List| {
            l.pos.iter().any(|m| accepted.contains(m))
                && !l.neg.iter().any(|m| accepted.contains(m))
        };
        let hits = |section: Section| -> Vec<String> {
            self.groups(section)
                .filter(|g| {
                    let full = g.lists.iter().any(list);
                    match &g.bare {
                        None => full,
                        Some(bare) if wide => full || bare.iter().any(list),
                        Some(bare) => full && bare.iter().any(list),
                    }
                })
                .map(|g| g.id.clone())
                .collect()
        };
        let deny = hits(Section::Deny);
        if !deny.is_empty() {
            return (Verdict::Deny, deny);
        }
        let own = [
            (Section::Allow, Verdict::Allow),
            (Section::Review, Verdict::Review),
            (Section::Defer, Verdict::Defer),
        ]
        .into_iter()
        .map(|(s, v)| (v, hits(s)))
        .find(|(_, ids)| !ids.is_empty())
        .unwrap_or((self.default, vec!["default".to_owned()]));
        let repo = hits(Section::RepoReview);
        if !repo.is_empty() && own.0 <= Verdict::Review {
            return (Verdict::Review, repo);
        }
        own
    }
}
