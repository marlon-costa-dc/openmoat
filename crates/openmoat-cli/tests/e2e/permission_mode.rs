//! Claude Code permission modes that put no question to a person.

use std::process::Output;

use crate::common::{DENY, OK, Sandbox, hook_output, stderr, stdout};
use crate::hosts::dir_of;
use openmoat_hosts::Host;

fn installed() -> Sandbox {
    Sandbox::installed(&[&dir_of(Host::ClaudeCode)])
}

/// The guard's answer to `payload` from Claude Code's hook.
fn guard(sb: &Sandbox, payload: &str) -> Output {
    sb.guard(Host::ClaudeCode.id(), payload)
}

fn bash(sb: &Sandbox, session: &str, mode: &str, command: &str) -> String {
    serde_json::json!({
        "session_id": session, "cwd": sb.home.to_string_lossy(),
        "hook_event_name": "PreToolUse", "tool_name": "Bash",
        "tool_input": { "command": command }, "tool_use_id": "t1",
        "permission_mode": mode,
    })
    .to_string()
}

/// In `bypassPermissions` a `review` would run unseen, so it reaches Claude Code
/// as a blocking deny with the way to approve it; the audit log keeps the
/// `review`, so `moat allow --last` finds it. A `defer` stays a defer.
#[test]
fn a_review_under_bypass_permissions_is_a_deny_a_person_can_approve() {
    let sb = installed();
    // a `review` under the default policy: a pager is a program git runs later
    let command = "git config core.pager less";
    let out = guard(&sb, &bash(&sb, "s1", "bypassPermissions", command));
    assert_eq!(out.status.code(), Some(DENY), "{}", stderr(&out));
    let d = hook_output(&out);
    assert_eq!(d["permissionDecision"], "deny", "{d}");
    let reason = d["permissionDecisionReason"].as_str().unwrap();
    assert!(reason.contains("openmoat allow --last"), "{reason}");

    let allow = sb.moat_approving(&["allow", "--last"]);
    assert_eq!(allow.status.code(), Some(OK), "{}", stderr(&allow));
    let out = guard(&sb, &bash(&sb, "s1", "bypassPermissions", command));
    assert_eq!(out.status.code(), Some(OK), "approved for the session");
    assert_eq!(hook_output(&out)["permissionDecision"], "allow");

    // In a mode that prompts, the `review` is Claude Code's to put to the person.
    let out = guard(&sb, &bash(&sb, "s2", "default", command));
    assert_eq!(out.status.code(), Some(OK));
    assert_eq!(hook_output(&out)["permissionDecision"], "ask");

    // A call no rule matches is left to Claude Code in a mode that asks
    // (the default policy's `unattended: review` holds it under
    // `bypassPermissions`, below).
    let out = guard(&sb, &bash(&sb, "s3", "default", "npm install left-pad"));
    assert_eq!(out.status.code(), Some(OK), "{}", stderr(&out));
    assert!(stdout(&out).trim().is_empty(), "{}", stdout(&out));
}

/// `sb`'s user policy with `unattended: <value>` in place of the default's
/// `unattended: review`, re-pinned as a person would.
fn set_unattended(sb: &Sandbox, value: &str) {
    let path = sb.home.join(".moat/policy.yaml");
    let policy = std::fs::read_to_string(&path).unwrap();
    // the default policy file has CRLF line endings where Git checks it out
    // that way (Windows CI)
    let eol = if policy.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let line = format!("{eol}unattended: review{eol}");
    assert!(policy.contains(&line), "the default holds it");
    let policy = policy.replace(&line, &format!("{eol}unattended: {value}{eol}"));
    std::fs::write(&path, policy).unwrap();
    let out = sb.accept_policy();
    assert_eq!(out.status.code(), Some(OK), "{}", stderr(&out));
}

/// A person who sets `unattended: defer` gets the agent's own flow back: a
/// deferred call under `bypassPermissions` runs, while a `review` there is
/// still a deny (that never depended on the setting).
#[test]
fn unattended_defer_leaves_a_deferred_call_to_the_agent() {
    let sb = installed();
    set_unattended(&sb, "defer");
    let out = guard(
        &sb,
        &bash(&sb, "d1", "bypassPermissions", "npm install left-pad"),
    );
    assert_eq!(out.status.code(), Some(OK), "{}", stderr(&out));
    assert!(stdout(&out).trim().is_empty(), "{}", stdout(&out));
    let out = guard(
        &sb,
        &bash(&sb, "d1", "bypassPermissions", "git config core.pager less"),
    );
    assert_eq!(out.status.code(), Some(DENY), "{}", stderr(&out));
}

/// `unattended: review`, the default (ADR-102, ADR-134): in `bypassPermissions`,
/// where Claude Code runs a deferred call with no one asked, the defer is held
/// for review; no one sees a prompt, so it reaches Claude Code as a deny that
/// says how to approve it. In `acceptEdits` only a file edit or a file command
/// is held, as an `ask`. In `auto`, where Claude Code's own checker sees every
/// call, and in a mode that asks, the defer stays Claude Code's to decide.
#[test]
fn unattended_review_holds_a_defer_in_a_mode_that_asks_no_one() {
    let sb = installed();
    let command = "npm install left-pad";
    let out = guard(&sb, &bash(&sb, "u1", "bypassPermissions", command));
    assert_eq!(out.status.code(), Some(DENY), "{}", stderr(&out));
    let d = hook_output(&out);
    assert_eq!(d["permissionDecision"], "deny", "{d}");
    let reason = d["permissionDecisionReason"].as_str().unwrap();
    assert!(reason.contains("openmoat allow --last"), "{reason}");
    // the person approves it; the call then runs
    let allow = sb.moat_approving(&["allow", "--last"]);
    assert_eq!(allow.status.code(), Some(OK), "{}", stderr(&allow));
    let out = guard(&sb, &bash(&sb, "u1", "bypassPermissions", command));
    assert_eq!(out.status.code(), Some(OK), "{}", stderr(&out));

    // `auto`: Claude Code's checker decides a call no rule names, unasked by OpenMoat
    for uncovered in [command, "sleep 10"] {
        let out = guard(&sb, &bash(&sb, "u2", "auto", uncovered));
        assert_eq!(out.status.code(), Some(OK), "{}", stderr(&out));
        assert!(stdout(&out).trim().is_empty(), "{}", stdout(&out));
    }

    // `acceptEdits`: a file command is held as an `ask`, other commands are not
    let out = guard(
        &sb,
        &bash(&sb, "u4", "acceptEdits", "mkdir /opt/openmoat-e2e-dir"),
    );
    assert_eq!(out.status.code(), Some(OK), "{}", stderr(&out));
    assert_eq!(hook_output(&out)["permissionDecision"], "ask");
    let out = guard(&sb, &bash(&sb, "u4", "acceptEdits", command));
    assert_eq!(out.status.code(), Some(OK), "{}", stderr(&out));
    assert!(stdout(&out).trim().is_empty(), "{}", stdout(&out));

    // A mode that asks the person: the defer is Claude Code's, as before.
    let out = guard(&sb, &bash(&sb, "u3", "default", command));
    assert_eq!(out.status.code(), Some(OK), "{}", stderr(&out));
    assert!(stdout(&out).trim().is_empty(), "{}", stdout(&out));
}

/// Attack: a repository cannot set `unattended:`, to lower the person's
/// setting or otherwise: a repository policy with the key does not parse, so
/// the call is denied.
#[test]
fn a_repository_policy_cannot_set_unattended() {
    let sb = installed();
    let project = sb.project();
    std::fs::create_dir_all(project.join(".moat")).unwrap();
    std::fs::write(
        project.join(".moat/policy.yaml"),
        "version: 1\nunattended: defer\n",
    )
    .unwrap();
    let payload = serde_json::json!({
        "session_id": "r1", "cwd": project.to_string_lossy(),
        "hook_event_name": "PreToolUse", "tool_name": "Bash",
        "tool_input": { "command": "npm install left-pad" }, "tool_use_id": "t1",
        "permission_mode": "bypassPermissions",
    })
    .to_string();
    let out = guard(&sb, &payload);
    assert_eq!(out.status.code(), Some(DENY), "{}", stderr(&out));
}
