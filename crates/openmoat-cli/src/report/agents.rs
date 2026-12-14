//! The `Agents` section `init`, `doctor` and `status` share: one row per
//! agent from its protection level ([`crate::protection`]), and one line for
//! the agents not on this machine.

use openmoat_hosts::Host;

use super::{Attention, Mark, Row};
use crate::protection::{Level, OsSandbox, Protection, Required};
use crate::sandbox::install as host_sandbox;

/// The agent rows and the names of the agents not installed here.
#[derive(Debug, Default)]
pub struct AgentTable {
    pub rows: Vec<Row>,
    pub not_installed: Vec<&'static str>,
}

/// One row per agent in `agents`: `✔` with the hook, `✗` not protected, `·`
/// left out by `openmoat init`; an agent `attention` names gets `!` instead of
/// `✔`. With `verbose`, a reason that only says the agent has no OpenMoat
/// sandbox (its expected level) is shown too.
pub fn agent_table(agents: &[Protection], attention: &Attention, verbose: bool) -> AgentTable {
    let mut table = AgentTable::default();
    for agent in agents {
        let host = Host::ALL.into_iter().find(|h| h.id() == agent.host);
        let (mark, text) = match agent.level {
            Level::NotFound => {
                table.not_installed.push(agent.name);
                continue;
            }
            Level::NotSetUp => {
                let text = format!("not set up (openmoat init --hosts {})", agent.host);
                (Mark::Info, text)
            }
            Level::NotProtected => (Mark::Broken, with_reason(agent, true)),
            Level::HookOnly => {
                let expected = host.is_none_or(expected_hook_only);
                let mark = if expected { Mark::Ok } else { Mark::Attention };
                // "No OS sandbox from OpenMoat" is what hook only means; any
                // other reason (not on this system, drifted) is said.
                let no_sandbox = host.is_none_or(|h| host_sandbox::format(h).is_none());
                (mark, with_reason(agent, verbose || !no_sandbox))
            }
            Level::HookAndOsSandbox => (Mark::Ok, with_reason(agent, true)),
        };
        let mark = if mark == Mark::Ok && attention.names(agent.name) {
            Mark::Attention
        } else {
            mark
        };
        // Below the level the policy requires, every call is denied (ADR-064).
        let below = agent.required.as_ref().filter(|r| !r.met);
        let mark = if below.is_some() { Mark::Broken } else { mark };
        // The hook a version runs OpenMoat through, where versions differ
        // (OpenCode 1's and 2's).
        let through = host
            .filter(|_| agent.level.hooked())
            .and_then(crate::install::host_version::hook_api);
        let text = match through {
            Some(through) => format!("{text} · {through}"),
            None => text,
        };
        // How much of the OS boundary is in force as it starts here (ADR-108):
        // the gap stays in view.
        let text = match agent.score {
            Some(score) => format!("{text} · {}", score.words()),
            None => text,
        };
        table.rows.push(Row::new(mark, agent.name, text));
        if let Some(required) = &agent.required {
            table.rows.push(required_row(agent.name, required));
        }
        if let Some(limit) = agent.limit.filter(|_| agent.level.hooked()) {
            table.rows.push(Row::new(
                Mark::Attention,
                agent.name,
                format!("limit: {limit}"),
            ));
        }
    }
    table
}

/// One row per agent at `hook only` that OpenMoat writes no sandbox for here,
/// on how to reach an OS sandbox (ADR-076): `moat status` and `moat doctor`
/// only, `moat init` having said enough.
pub fn os_sandbox_rows(agents: &[Protection]) -> Vec<Row> {
    os_sandbox_rows_but(agents, &[])
}

/// [`os_sandbox_rows`] less the agents `shown` names, whose command is in
/// `Needs your attention` already ([`hook_only_rows`]). A reason `openmoat
/// run` has no sandbox that two or more agents share (this system's, such as
/// a macOS release too old) is one short row, not one long row per agent.
pub fn os_sandbox_rows_but(agents: &[Protection], shown: &[&str]) -> Vec<Row> {
    let listed: Vec<&Protection> = agents
        .iter()
        .filter(|agent| !shown.contains(&agent.host) && agent.os_sandbox.is_some())
        .collect();
    let shared = |why: &str| {
        listed
            .iter()
            .filter(
                |a| matches!(&a.os_sandbox, Some(OsSandbox::Unavailable { why: w }) if w == why),
            )
            .count()
            > 1
    };
    let mut rows = Vec::new();
    let mut grouped: Vec<&str> = Vec::new();
    for agent in &listed {
        let Some(sandbox) = agent.os_sandbox.as_ref() else {
            continue;
        };
        match sandbox {
            OsSandbox::Unavailable { why } if shared(why) => {
                if grouped.contains(&why.as_str()) {
                    continue;
                }
                grouped.push(why);
                rows.push(shared_row(&listed, why));
            }
            _ => rows.push(Row::new(Mark::Info, agent.name, sandbox.line())),
        }
    }
    rows
}

/// The one row for the agents in `listed` that share `why`: their names and
/// the reason's first clause (`needs macOS 13 or later`); `openmoat doctor`
/// gives the rest.
fn shared_row(listed: &[&Protection], why: &str) -> Row {
    let names: Vec<&str> = listed
        .iter()
        .filter(|a| matches!(&a.os_sandbox, Some(OsSandbox::Unavailable { why: w }) if w == why))
        .map(|a| a.name)
        .collect();
    let short = why.split_once("; ").map_or(why, |(first, _)| first);
    Row::new(
        Mark::Info,
        "openmoat run",
        format!("no OS sandbox for {}: {short}", names.join(", ")),
    )
}

/// `openmoat status`'s `Needs your attention` rows for agents only the hook
/// checks (ADR-108): each agent at `hook only` that `openmoat run` can confine
/// here and that does not start in it already (no sandboxed-start shim,
/// `shimmed` says by host id), with the one command that confines it. A
/// warning: the hook is what the agent offers, so the status stays healthy.
pub fn hook_only_rows(agents: &[Protection], shimmed: &dyn Fn(&str) -> bool) -> Vec<Row> {
    agents
        .iter()
        .filter(|agent| agent.level == Level::HookOnly && !shimmed(agent.host))
        .filter_map(|agent| match agent.os_sandbox.as_ref()? {
            OsSandbox::Command { command, .. } => Some(
                Row::new(
                    Mark::Attention,
                    agent.name,
                    format!(
                        "hook only: no OS boundary, so an allowed call runs with your \
                         permissions and a classifier mistake is a bypass; start it confined \
                         ({})",
                        if agent.score.is_some_and(|s| s.confined_run_checked) {
                            "the real agent passed OpenMoat's weekly run under `openmoat run` \
                             on this system"
                        } else {
                            "not yet checked with the real agent under `openmoat run` on this \
                             system: a directory it writes that is not named shows up as a \
                             refused write"
                        }
                    ),
                )
                .fix(command.clone()),
            ),
            OsSandbox::Unavailable { .. } | OsSandbox::Unknown { .. } => None,
        })
        .collect()
}

/// One row per agent whose hook is in place but which runs a call when the
/// hook fails (ADR-079), with what to do about it: `moat status` and `moat
/// doctor`. Information, not a problem: the hook is what the agent offers.
pub fn fails_open_rows(agents: &[Protection]) -> Vec<Row> {
    agents
        .iter()
        .filter_map(|agent| {
            let line = agent.hook_failure.as_ref()?.line()?;
            Some(Row::new(Mark::Info, agent.name, line))
        })
        .collect()
}

/// The row under an agent's for the level the policy requires of it: met, or
/// what is missing and the step that brings the agent there.
fn required_row(name: &str, required: &Required) -> Row {
    let head = format!("required: {} ({})", required.label(), required.by);
    match (&required.missing, &required.fix) {
        (Some(missing), Some(fix)) => Row::new(
            Mark::Broken,
            name,
            format!("{head}, not met, so every call is denied: {missing}; to meet it, {fix}"),
        ),
        _ => Row::new(Mark::Ok, name, format!("{head}, met")),
    }
}

/// Whether hook only is all OpenMoat gives `host` here: it writes no sandbox
/// for it, or none on this system.
fn expected_hook_only(host: Host) -> bool {
    host_sandbox::format(host).is_none() || host_sandbox::unavailable(host).is_some()
}

/// The level's label, with the reason in brackets when `reason` is asked for
/// and there is one.
fn with_reason(agent: &Protection, reason: bool) -> String {
    match agent.reason.as_deref().filter(|_| reason) {
        Some(why) => format!("{} ({why})", agent.level.label()),
        None => agent.level.label().to_owned(),
    }
}
