//! `openmoat doctor`'s rows about what each agent does with a call when
//! OpenMoat's hook fails (ADR-079): under `sandbox.strict: true` a problem
//! for every agent whose hook fails open here, whose calls the guard denies
//! outside `openmoat run` (`hook-fails-open`, ADR-149); and, with
//! `--verbose`, one row per agent with its state from its spec
//! ([`openmoat_hosts::HookFailure::state`]) and what holds on this machine.
//! The row with the fix under each fail-open agent is `report::fails_open_rows`.

use openmoat_core::rule_id::HOOK_FAILS_OPEN;
use openmoat_hosts::{FailState, Host};

use super::Area;
use super::human::Place;
use super::rows::Report;
use crate::protection::Protection;
use crate::report::{Mark, Row};

/// The strict-mode problems and the `--verbose` table, for `agents`.
pub(super) fn rows(report: &mut Report, agents: &[Protection], strict: bool) {
    for agent in agents {
        let Some(host) = Host::ALL.into_iter().find(|h| h.id() == agent.host) else {
            continue;
        };
        let failure = agent.hook_failure.as_ref();
        let open_here = failure.is_some_and(|f| !f.fails_open.is_empty());
        if strict && open_here {
            let fix = crate::protection::hook_failure::fix(host);
            let detail = format!(
                "strict mode denies every call of {} outside `openmoat run` \
                 ({HOOK_FAILS_OPEN}): its hook fails open here",
                agent.name
            );
            let text = format!("{:<16} {detail}; to fix it, {fix}", agent.name);
            let row = Row::new(Mark::Broken, agent.name, detail).fix(fix);
            report.line_as(Area::Hook, false, text, Place::Attention, row);
        }
        report.human(
            Place::Details,
            Row::new(Mark::Info, agent.name, table_row(host, agent, open_here)),
        );
    }
}

/// One agent's row of the `--verbose` table: the state its spec gives, and
/// for an agent whose hook is in place, whether a failed hook's call runs
/// here.
fn table_row(host: Host, agent: &Protection, open_here: bool) -> String {
    let state = host.spec().hook_failure.state();
    let here = match (&agent.hook_failure, open_here) {
        (None, _) => "hook not in place here".to_owned(),
        (Some(_), false) => "blocks here".to_owned(),
        (Some(failure), true) => {
            format!(
                "runs the call here when the hook {}",
                failure.fails_open.join(" or ")
            )
        }
    };
    // Where it blocks here the guard lets its calls be decided as usual.
    let refused = state != FailState::Closed && (open_here || agent.hook_failure.is_none());
    let strict = if refused {
        "; `sandbox.strict: true` denies its calls outside `openmoat run`"
    } else {
        ""
    };
    format!("if the hook fails: {}; {here}{strict}", state.words())
}
