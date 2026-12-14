//! What an agent does with a tool call when OpenMoat's hook fails (ADR-079),
//! from its [`HookFailure`] facts: `moat status --format json` carries them
//! per agent, and `moat status` and `moat doctor` name an agent that runs the
//! call then ("fails open") under its row, with what to do about it.

use openmoat_core::rule_id::HOOK_FAILS_OPEN;
use openmoat_core::{Decision, Verdict};
use openmoat_hosts::{FailState, FailureOutcome, HookFailure, Host, RunFacts, Unanswered};
use serde::Serialize;

use crate::install::HostConfig;

/// What to do about an agent that fails open: the OS sandbox of `openmoat
/// run` holds whether or not the hook answers, and `require.run:
/// full-boundary` makes `openmoat run` refuse to start without all of it.
pub const FIX: &str = "start it with `openmoat run`, whose OS sandbox holds when the hook \
                       does not (docs/SANDBOX.md), and add `require.run: full-boundary` to the \
                       policy so `openmoat run` refuses to start without it";

/// The exact step that closes `host`'s fail-open cases: for an agent that
/// blocks a failed hook's call from a version, updating it and running
/// `openmoat init` (which then writes the flag); and [`FIX`] where `openmoat
/// run` has a command for the agent. Where it has none (its spec's
/// [`RunFacts::Unknown`]), the words say so and why, so no step is offered
/// that cannot work.
pub fn fix(host: Host) -> String {
    let name = host.display_name();
    let run = match host.spec().run {
        RunFacts::Known { .. } => FIX.to_owned(),
        RunFacts::Unknown { why } => format!(
            "`openmoat run` has no command for {name} yet ({why}), so until it does, use an agent \
             that blocks a failed hook's call where that matters"
        ),
    };
    match host.spec().hook_failure.state() {
        FailState::ClosedFrom((major, minor, patch)) => format!(
            "update {name} to {major}.{minor}.{patch} or later (every copy: the one on PATH and \
             any an editor extension bundles), then run `openmoat init`, which writes the flag \
             that makes it block; or {run}"
        ),
        FailState::Closed | FailState::Open => run,
    }
}

/// Whether a failed hook of `config`'s agent blocks the call on this
/// machine, for an agent that does so only from a version
/// ([`FailState::ClosedFrom`]): every copy found is that version or later
/// (`blocks_on_failure`, which a copy whose version cannot be read fails),
/// and OpenMoat's entry carries the flag. Meaningless for any other state.
pub fn blocks_here(config: &HostConfig) -> bool {
    (config.blocks_on_failure)(config.host) && !config.runs_calls_when_hook_fails()
}

/// Under `sandbox.strict: true` (ADR-149): the deny for a call of `host`
/// outside `openmoat run` when the agent would run a call unchecked if
/// OpenMoat's hook failed; `None` inside `openmoat run` (`within_run`, whose
/// OS sandbox holds when the hook does not), for an agent that fails closed,
/// and for one that fails closed from a version when `blocks_here` says this
/// machine has it. `blocks_here` is asked only then. Whether strict mode is
/// on is the caller's to check.
pub fn strict_refusal(
    host: Host,
    within_run: bool,
    blocks_here: impl FnOnce() -> bool,
) -> Option<Decision> {
    if within_run {
        return None;
    }
    let facts = &host.spec().hook_failure;
    let name = host.display_name();
    let state = facts.state();
    if state == FailState::Closed || (matches!(state, FailState::ClosedFrom(_)) && blocks_here()) {
        return None;
    }
    let why = match state {
        FailState::Closed => return None,
        FailState::ClosedFrom((major, minor, patch)) => format!(
            "{name} blocks a call whose hook failed only from {major}.{minor}.{patch} and with \
             the flag OpenMoat's entry carries then; here a copy of {name} is older, its \
             version could not be read, none was found, or the entry lacks the flag, so it \
             would run the call unchecked when OpenMoat's hook {}",
            facts.open_cases(false).join(" or ")
        ),
        FailState::Open => format!(
            "{name} runs a call unchecked when OpenMoat's hook {}",
            facts.open_cases(true).join(" or ")
        ),
    };
    let reason = format!(
        "`sandbox.strict: true` in your policy refuses an agent whose hook fails open outside \
         `openmoat run`: {why}; to fix it, {}, or turn `sandbox.strict` off with `openmoat policy edit`",
        fix(host)
    );
    Some(Decision::single(Verdict::Deny, HOOK_FAILS_OPEN, reason))
}

/// One agent's hook-failure facts as they hold on this machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Failure {
    /// The hook crashes or exits non-zero: `blocks`, `runs` or
    /// `not-documented` (which OpenMoat takes as `runs`).
    pub fails: &'static str,
    /// The hook cannot start (its binary is gone): the same words; differs
    /// from [`Self::fails`] where the host blocks only that case.
    pub cannot_start: &'static str,
    /// The hook does not answer within [`Self::timeout_s`]: `blocks` too where
    /// the guard's own deny comes first ([`Self::deadline_s`], ADR-120).
    pub times_out: &'static str,
    /// The time limit as `openmoat init` installs it, in seconds.
    pub timeout_s: Option<u32>,
    /// Seconds after which the guard answers deny on its own (ADR-120).
    pub deadline_s: u64,
    /// Where [`Self::times_out`] is `blocks` because the guard's deny comes
    /// first: what the agent does when the guard cannot answer at all before
    /// the limit (stopped, or killed with the hook command), `runs` or
    /// `not-documented`; `None` where the agent blocks a timed-out hook itself.
    pub unanswered: Option<&'static str>,
    /// How the hook is turned off, when every call runs unchecked.
    pub turned_off_by: &'static str,
    /// The cases in which the call runs unchecked; empty when it never does.
    pub fails_open: Vec<&'static str>,
    /// The vendor documentation or source each fact comes from.
    pub sources: &'static [&'static str],
    /// The step that closes the fail-open cases ([`fix`]).
    #[serde(skip)]
    pub fix: String,
}

impl Failure {
    /// The row under the agent's for an agent that fails open; `None` for one
    /// that blocks in every case.
    pub fn line(&self) -> Option<String> {
        (!self.fails_open.is_empty()).then(|| {
            format!(
                "fails open: runs the call when the hook {}; {}",
                self.fails_open.join(" or "),
                self.fix
            )
        })
    }
}

/// `host`'s facts, a [`FailureOutcome::BlocksFrom`] resolved by
/// `blocks_from`: whether every copy of the host found reads the flag that
/// asks for it, so that `openmoat init` wrote it.
pub fn of(host: Host, blocks_from: bool) -> Failure {
    let facts: &HookFailure = &host.spec().hook_failure;
    let word = |outcome: FailureOutcome| match outcome {
        FailureOutcome::Blocks | FailureOutcome::GuardDenies(_) => "blocks",
        FailureOutcome::BlocksFrom(_) if blocks_from => "blocks",
        FailureOutcome::BlocksFrom(_)
        | FailureOutcome::BlocksWhenMissing
        | FailureOutcome::Runs => "runs",
        FailureOutcome::NotDocumented => "not-documented",
    };
    Failure {
        fails: word(facts.fails),
        cannot_start: match facts.fails {
            FailureOutcome::BlocksWhenMissing => "blocks",
            other => word(other),
        },
        times_out: word(facts.times_out),
        timeout_s: facts.timeout_s,
        deadline_s: host.spec().guard_deadline_s(),
        unanswered: match facts.times_out {
            FailureOutcome::GuardDenies(Unanswered::Runs) => Some("runs"),
            FailureOutcome::GuardDenies(Unanswered::NotDocumented) => Some("not-documented"),
            _ => None,
        },
        turned_off_by: facts.turned_off_by,
        fails_open: facts.open_cases(blocks_from),
        sources: facts.sources,
        fix: fix(host),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every agent's facts resolve, and an agent that fails open says so with
    /// the way out; one that blocks in every case has no row.
    #[test]
    fn an_agent_that_fails_open_gets_a_row_with_the_fix() {
        for host in Host::EVERY {
            for blocks_from in [true, false] {
                let failure = of(host, blocks_from);
                if let Some(line) = failure.line() {
                    assert!(line.starts_with("fails open: runs the call when the hook "));
                    assert!(line.ends_with(&fix(host)), "{line}");
                    assert!(line.contains("`openmoat run`"), "{line}");
                    if matches!(host.spec().run, RunFacts::Known { .. }) {
                        assert!(line.contains("require.run: full-boundary"), "{line}");
                    }
                } else {
                    assert_eq!(failure.fails, "blocks", "{host:?}");
                    assert_eq!(failure.times_out, "blocks", "{host:?}");
                }
            }
        }
    }

    /// An agent whose facts say it blocks only from a version reads as
    /// failing open where the version found does not read the flag.
    #[test]
    fn a_version_gated_block_holds_only_where_the_version_reads_it() {
        let gated = Host::EVERY
            .into_iter()
            .find(|h| matches!(h.spec().hook_failure.fails, FailureOutcome::BlocksFrom(_)));
        let Some(host) = gated else {
            return;
        };
        assert_eq!(of(host, true).fails, "blocks");
        assert_eq!(of(host, false).fails, "runs");
        assert!(of(host, false).line().is_some());
    }

    /// A host that blocks only a hook that cannot start reports that case as
    /// `blocks` and a crash as `runs`, which still fails open.
    #[test]
    fn a_block_when_missing_reports_each_case() {
        for host in Host::EVERY {
            let failure = of(host, true);
            if host.spec().hook_failure.fails == FailureOutcome::BlocksWhenMissing {
                assert_eq!((failure.cannot_start, failure.fails), ("blocks", "runs"));
                let line = failure.line().unwrap_or_default();
                assert!(line.contains("crashes or exits non-zero"), "{line}");
                assert!(!line.contains("cannot start"), "{line}");
            } else {
                assert_eq!(failure.cannot_start, failure.fails, "{host:?}");
            }
        }
    }

    /// A timeout the guard's deny answers first reads `blocks`, with what the
    /// agent does when the guard cannot answer at all beside it.
    #[test]
    fn a_timeout_the_guard_answers_first_blocks_and_names_what_remains() {
        for host in Host::EVERY {
            let failure = of(host, true);
            if let FailureOutcome::GuardDenies(_) = host.spec().hook_failure.times_out {
                assert_eq!(failure.times_out, "blocks", "{host:?}");
                assert!(failure.unanswered.is_some(), "{host:?}");
                assert!(!failure.fails_open.contains(&"times out"), "{host:?}");
            } else {
                assert_eq!(failure.unanswered, None, "{host:?}");
            }
            assert!(
                failure.deadline_s <= openmoat_hosts::GUARD_BUDGET_S,
                "{host:?}"
            );
        }
    }

    /// Strict mode's refusal follows each host's state: none inside `openmoat
    /// run` or for a host that fails closed (whose machine is never asked),
    /// a `hook-fails-open` deny naming the fix for one that fails open, and
    /// for a version-gated one only where this machine lacks the version.
    #[test]
    fn strict_refusal_follows_each_hosts_state() {
        let never = || -> bool { panic!("not asked for this state") };
        for host in Host::EVERY {
            assert_eq!(strict_refusal(host, true, never), None, "{host:?}");
            match host.spec().hook_failure.state() {
                FailState::Closed => assert_eq!(strict_refusal(host, false, never), None),
                FailState::Open => {
                    let d = strict_refusal(host, false, never).unwrap();
                    assert_eq!(d.verdict, Verdict::Deny);
                    assert_eq!(d.rules, [HOOK_FAILS_OPEN]);
                    let reason = d.reasons.join(" ");
                    assert!(reason.contains("`sandbox.strict: true`"), "{reason}");
                    assert!(reason.contains(&fix(host)), "{reason}");
                    assert!(reason.contains("turn `sandbox.strict` off"), "{reason}");
                }
                FailState::ClosedFrom((major, minor, patch)) => {
                    assert_eq!(strict_refusal(host, false, || true), None, "{host:?}");
                    let d = strict_refusal(host, false, || false).unwrap();
                    assert_eq!(d.rules, [HOOK_FAILS_OPEN]);
                    let reason = d.reasons.join(" ");
                    assert!(
                        reason.contains(&format!("{major}.{minor}.{patch}")),
                        "{reason}"
                    );
                    assert!(reason.contains("version could not be read"), "{reason}");
                }
            }
        }
    }

    /// Not documented is reported as such, and counted as failing open.
    #[test]
    fn not_documented_fails_open() {
        for host in Host::EVERY {
            let failure = of(host, true);
            if failure.fails == "not-documented" {
                assert!(!failure.fails_open.is_empty(), "{host:?}");
            }
        }
    }
}
