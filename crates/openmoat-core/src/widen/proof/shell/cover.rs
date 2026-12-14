//! Whether a deny pattern the old policy has and the new one does not is
//! covered by one of the new policy's deny patterns (ADR-143): every word
//! list it denied, the new one denies too. A pattern rewritten with one
//! more command in its list is then no changed pattern for the search; one
//! that is not covered yields a word list that may widen, which the engine
//! decides before the search starts.

use std::collections::{BTreeSet, HashSet};

use super::super::side::Deny;
use super::super::words::Words;
use super::{Argv, Pos, Tok};

/// Most product states one inclusion check visits; past it, undecided.
const MAX_INCLUSION_STATES: usize = 2_000;

/// What [`cover`] found: covered, or not, with a word list `narrow` denies
/// and `wide` does not when one was found (`None` in it: a word that is
/// not text).
pub(super) type Cover = Result<(), Option<Vec<Option<String>>>>;

/// Whether deny pattern `wide`, with none of its list's exclusions
/// matching, accepts every word list deny pattern `narrow` denies (it
/// accepts, and none of its own list's exclusions does).
pub(super) fn cover(argvs: &[Argv], words: &mut Words, narrow: &Deny, wide: &Deny) -> Cover {
    if alike(argvs, words, narrow, wide) {
        return Ok(());
    }
    walk(argvs, words, narrow, wide)
}

/// The common case of [`cover`], decided token by token: the same shape
/// (`*`s in the same places, a `$` only if the narrow one has one), each
/// word token of `wide` accepting every word its narrow counterpart does,
/// and no exclusion of `wide`'s list the narrow list lacks. Every match of
/// `narrow` is then one of `wide`, excluded by no more.
fn alike(argvs: &[Argv], words: &mut Words, narrow: &Deny, wide: &Deny) -> bool {
    let (a, b) = (&argvs[narrow.0], &argvs[wide.0]);
    a.toks.len() == b.toks.len()
        && (a.anchored || !b.anchored)
        && wide.1.iter().all(|e| narrow.1.contains(e))
        && a.toks.iter().zip(&b.toks).all(|pair| match pair {
            (Tok::Any, Tok::Any) => true,
            (Tok::Word(p), Tok::Word(q)) => words.includes(*p, *q),
            _ => false,
        })
}

/// [`cover`] by a walk of both patterns and their lists' exclusions over
/// the classes of their words: it fails at a list `narrow` denies and
/// `wide` does not. Undecided past [`MAX_INCLUSION_STATES`] states or a
/// class not read.
fn walk(argvs: &[Argv], words: &mut Words, narrow: &Deny, wide: &Deny) -> Cover {
    // Most pairs differ in their first word: one the narrow pattern takes
    // that the wide one does not settles it without a walk (an exclusion
    // could still hold it, so this answers "not covered" without a list).
    if let (Some(Tok::Word(p)), Some(Tok::Word(q))) =
        (argvs[narrow.0].toks.first(), argvs[wide.0].toks.first())
        && let Some(first) = words.sample(*p)
        && !words.accepts_text(*q, &first)
    {
        return Err(None);
    }
    let (old_except, new_except) = (narrow.1.len(), wide.1.len());
    let members: Vec<&Argv> = [narrow.0, wide.0]
        .into_iter()
        .chain(narrow.1.iter().copied())
        .chain(wide.1.iter().copied())
        .map(|m| &argvs[m])
        .collect();
    let any =
        |at: &[Pos], from: usize, len: usize| (from..from + len).any(|i| members[i].accepts(at[i]));
    let start: Vec<Pos> = members.iter().map(|a| a.start()).collect();
    let mut seen = HashSet::from([start.clone()]);
    // each list read so far: its parent and its last word
    let mut lists: Vec<(usize, Option<String>)> = vec![(0, None)];
    let mut todo = vec![(start, 0)];
    while let Some((at, list)) = todo.pop() {
        let denied_before = members[0].accepts(at[0]) && !any(&at, 2, old_except);
        let denied_after = members[1].accepts(at[1]) && !any(&at, 2 + old_except, new_except);
        if denied_before && !denied_after {
            return Err(Some(spelled(&lists, list)));
        }
        let new_exclusions_dead = at[2 + old_except..].iter().all(|&set| set == 0);
        if at[0] == 0 || (members[1].universal(at[1]) && new_exclusions_dead) {
            continue;
        }
        let mut wanted = BTreeSet::new();
        for (a, &set) in members.iter().zip(&at) {
            a.wants(set, &mut wanted);
        }
        let wanted: Vec<usize> = wanted.into_iter().collect();
        let Ok(classes) = words.classes(&wanted) else {
            return Err(None);
        };
        for word in classes.iter() {
            let next: Vec<Pos> = members
                .iter()
                .zip(&at)
                .map(|(a, &set)| a.step(set, word))
                .collect();
            if seen.insert(next.clone()) {
                if seen.len() > MAX_INCLUSION_STATES {
                    return Err(None);
                }
                lists.push((list, word.text.clone()));
                todo.push((next, lists.len() - 1));
            }
        }
    }
    Ok(())
}

/// The words of list `at`, first to last.
fn spelled(lists: &[(usize, Option<String>)], mut at: usize) -> Vec<Option<String>> {
    let mut out = Vec::new();
    while at != 0 {
        let (parent, word) = &lists[at];
        out.push(word.clone());
        at = *parent;
    }
    out.reverse();
    out
}
