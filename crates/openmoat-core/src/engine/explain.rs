//! The matching pattern and an allow rule's near miss in a decision's reasons.
//
// Copyright 2026 Datacosmos
// Author: Marlon Costa <marlon.costa@datacosmos.com.br>
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{CompiledGroup, CompiledPolicy};
use crate::action::AtomicAction;
use crate::pattern::{GlobPattern, Matcher, ShellPattern};
use crate::verdict::{Decision, Verdict};

impl CompiledPolicy<'_> {
    pub(super) fn with_allow_hint(
        &self,
        mut decision: Decision,
        action: &AtomicAction,
    ) -> Decision {
        if matches!(decision.verdict, Verdict::Review | Verdict::Deny)
            && let AtomicAction::Shell { argv } = action
            && let Some(hint) = self.allow_near_miss_hint(argv)
            && let Some(first) = decision.reasons.first_mut()
            && !first.contains("[allow hint:")
        {
            first.push_str(" [allow hint: ");
            first.push_str(&hint);
            first.push(']');
        }
        decision
    }

    /// Exclusions and required arguments explain a near miss without changing
    /// the decision: an allow rule can never override a deny.
    fn allow_near_miss_hint(&self, argv: &[String]) -> Option<String> {
        for group in &self.allow {
            let mut positive = None;
            let mut excluded = None;
            let mut candidates = Vec::new();
            for pattern in group.shell.iter().filter(|p| !p.is_pipeline_pattern()) {
                if pattern.is_match(argv) {
                    if pattern.negated {
                        excluded.get_or_insert(pattern.source());
                    } else {
                        positive.get_or_insert(pattern.source());
                    }
                } else if !pattern.negated
                    && pattern.matches_command_head(argv)
                    && candidates.len() < 3
                {
                    candidates.push(format!("`{}`", pattern.source()));
                }
            }
            if let (Some(positive), Some(excluded)) = (positive, excluded) {
                return Some(format!(
                    "allow [{}] matched `{positive}` but excluded by `{excluded}`",
                    group.id
                ));
            }
            if positive.is_none() && !candidates.is_empty() {
                return Some(format!(
                    "allow [{}] only allows {}",
                    group.id,
                    candidates.join(", ")
                ));
            }
        }
        None
    }
}

impl CompiledGroup {
    /// A simple-command pattern never matches a whole-pipeline atom, or vice
    /// versa; sub-command atoms already carry their own decisions.
    pub(super) fn matched_pattern(&self, action: &AtomicAction) -> Option<&str> {
        match (action, action.subject()) {
            (AtomicAction::Shell { argv } | AtomicAction::Pipeline { argv }, _) => {
                let pipeline = matches!(action, AtomicAction::Pipeline { .. });
                matched(
                    self.shell
                        .iter()
                        .filter(|p| p.is_pipeline_pattern() == pipeline),
                    argv.as_slice(),
                )
                .map(ShellPattern::source)
            }
            (_, Some(subject)) => {
                let globs = match &self.bare_hosts {
                    Some(bare)
                        if matches!(
                            action,
                            AtomicAction::Net { .. } | AtomicAction::Fetch { .. }
                        ) && crate::host::port_pattern(subject).is_none() =>
                    {
                        bare
                    }
                    _ => &self.globs,
                };
                action.kind().rule_kinds().iter().find_map(|kind| {
                    matched(&globs[*kind as usize], subject).map(GlobPattern::source)
                })
            }
            (_, None) => None,
        }
    }
}

/// The first positive match, unless any exclusion in this list matches too.
fn matched<'a, C: ?Sized, M: Matcher<C> + 'a>(
    patterns: impl IntoIterator<Item = &'a M>,
    candidate: &C,
) -> Option<&'a M> {
    let mut positive = None;
    for pattern in patterns {
        if pattern.is_match(candidate) {
            if pattern.negated() {
                return None;
            }
            positive.get_or_insert(pattern);
        }
    }
    positive
}
