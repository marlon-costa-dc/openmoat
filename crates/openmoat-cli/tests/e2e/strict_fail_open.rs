//! Strict mode's refusal of an agent whose hook fails open (ADR-149): with
//! `sandbox.strict: true`, every call of an agent that would run a call
//! unchecked when OpenMoat's hook crashed or could not start is denied with
//! `hook-fails-open`, outside `openmoat run`; inside it the call is decided as
//! usual. An agent that blocks such a call only from a version is refused
//! unless every copy found is that version or later and OpenMoat's entry
//! carries the flag, so an older or unreadable version is a refusal. Without
//! strict mode nothing changes. The hosts come from their specs
//! ([`openmoat_hosts::HookFailure::state`]), never by name.

use std::process::Output;

use openmoat_hosts::{FailState, Host};

use crate::common::{Sandbox, USAGE, output, text};
use crate::hosts::{self, dir_of, rows::Row};

/// A run session id as `openmoat run` names its sessions.
const RUN_SESSION: &str = "run-1760000000000-ab12";

/// The first installable host in `state`, with a call its row says the
/// default policy allows.
fn host_in(state: fn(FailState) -> bool) -> (Host, Row) {
    Host::ALL
        .into_iter()
        .filter(|h| state(h.spec().hook_failure.state()))
        .map(|h| (h, hosts::row(h.id())))
        .find(|(_, row)| row.benign.is_some())
        .unwrap_or_else(|| panic!("no host in that state has a benign call"))
}

fn open() -> (Host, Row) {
    host_in(|s| s == FailState::Open)
}

fn gated() -> (Host, Row) {
    host_in(|s| matches!(s, FailState::ClosedFrom(_)))
}

fn closed() -> (Host, Row) {
    host_in(|s| s == FailState::Closed)
}

/// The installed home with every host the tests use.
fn installed() -> Sandbox {
    let dirs: Vec<String> = [open(), gated(), closed()]
        .iter()
        .map(|(host, _)| dir_of(*host))
        .collect();
    let refs: Vec<&str> = dirs.iter().map(String::as_str).collect();
    Sandbox::installed(&refs)
}

/// `sandbox.strict: true` in the person's policy, re-pinned as a person
/// would.
fn strict(sb: &Sandbox) {
    let path = sb.home.join(".moat/policy.yaml");
    let mut policy: serde_json::Value =
        openmoat_core::yaml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    policy["sandbox"]["strict"] = true.into();
    std::fs::write(&path, openmoat_core::yaml::to_string(&policy).unwrap()).unwrap();
    // Turning strict mode on narrows the policy, so the re-pin review asks
    // only for the person's `y` after the diff, not `--accept-widening`.
    let out = sb.moat_approving(&["doctor", "--accept"]);
    assert!(text(&out).contains("re-pinned"), "{}", text(&out));
}

/// The row's allowed call through the guard; `env` added to its environment,
/// and `--relayed` with a run session when `within_run`, as `openmoat run`'s
/// guard is started.
fn call(sb: &Sandbox, row: &Row, env: &[(&str, &str)], within_run: bool) -> Output {
    let payload = (row.benign.unwrap())(sb);
    let mut cmd = sb.command();
    cmd.args(["guard", "--host", row.hook]);
    if within_run {
        cmd.arg("--relayed").env("MOAT_RUN_SESSION", RUN_SESSION);
    }
    for (name, value) in env {
        cmd.env(name, value);
    }
    if let Some(var) = row.env {
        cmd.env(var, &sb.home);
    }
    output(&mut cmd, Some(&payload))
}

/// The variable debug builds read `host`'s version from instead of running
/// it (`install/on_failure.rs`).
fn version_variable(host: Host) -> String {
    format!(
        "MOAT_{}_VERSION",
        host.id().to_ascii_uppercase().replace('-', "_")
    )
}

#[track_caller]
fn assert_refused(row: &Row, out: &Output) {
    assert_eq!(hosts::verdict(row, out), "deny", "{}", text(out));
    hosts::assert_reason(row, out, "hook-fails-open", "strict refusal");
}

#[track_caller]
fn assert_allowed(row: &Row, out: &Output) {
    assert_eq!(hosts::verdict(row, out), "allow", "{}", text(out));
}

/// Without strict mode the agent that fails open gets its usual decision;
/// with it, every call is denied outside `openmoat run`, and inside it the
/// usual decision comes back. The audit log records the refusal.
#[test]
fn strict_mode_refuses_an_agent_that_fails_open_outside_openmoat_run() {
    let sb = installed();
    let (_, row) = open();
    assert_allowed(&row, &call(&sb, &row, &[], false));

    strict(&sb);
    let refused = call(&sb, &row, &[], false);
    assert_refused(&row, &refused);
    assert_allowed(&row, &call(&sb, &row, &[], true));

    let shown = text(&sb.moat(&["show", "--recent", "20", "--format", "json"]));
    assert!(shown.contains("hook-fails-open"), "{shown}");
}

/// An agent that fails closed is decided as usual in strict mode.
#[test]
fn strict_mode_leaves_an_agent_that_fails_closed_alone() {
    let sb = installed();
    let (_, row) = closed();
    strict(&sb);
    assert_allowed(&row, &call(&sb, &row, &[], false));
}

/// The version-gated agent: at the version that reads the flag, with the
/// flag `init` wrote, it is decided as usual; an older copy, or none whose
/// version can be read, is a refusal (fail closed), and `openmoat run` still
/// decides it as usual.
#[test]
fn strict_mode_refuses_a_version_gated_agent_below_its_version() {
    let sb = installed();
    let (host, row) = gated();
    let FailState::ClosedFrom((major, minor, patch)) = host.spec().hook_failure.state() else {
        unreachable!("gated() returns a version-gated host");
    };
    let variable = version_variable(host);
    let older = format!("{major}.{minor}.{}", patch.saturating_sub(1));
    // Non-strict: the version does not matter to the decision.
    assert_allowed(&row, &call(&sb, &row, &[(&variable, &older)], false));

    strict(&sb);
    assert_allowed(&row, &call(&sb, &row, &[], false));
    assert_refused(&row, &call(&sb, &row, &[(&variable, &older)], false));
    // None found, and a version that cannot be read: refused.
    assert_refused(&row, &call(&sb, &row, &[(&variable, "")], false));
    assert_refused(&row, &call(&sb, &row, &[(&variable, "unknown")], false));
    assert_allowed(&row, &call(&sb, &row, &[(&variable, &older)], true));
}

/// `openmoat doctor` names the agent that fails open as a problem under
/// strict mode, with its fix, and `--verbose` lists every agent's state.
#[test]
fn doctor_names_each_agent_that_fails_open_and_lists_every_state() {
    let sb = installed();
    let (open_host, _) = open();
    let (closed_host, _) = closed();
    let out = sb.moat(&["doctor", "--verbose"]);
    let said = text(&out);
    assert!(said.contains("if the hook fails: fails open"), "{said}");
    assert!(said.contains("if the hook fails: fails closed"), "{said}");
    assert!(said.contains(closed_host.display_name()), "{said}");
    assert!(!said.contains("hook-fails-open"), "{said}");

    strict(&sb);
    let out = sb.moat(&["doctor"]);
    let said = text(&out);
    assert_eq!(out.status.code(), Some(USAGE), "{said}");
    assert!(
        said.contains(&format!(
            "strict mode denies every call of {} outside `openmoat run`",
            open_host.display_name()
        )),
        "{said}"
    );
    assert!(said.contains("hook-fails-open"), "{said}");
}
