//! When no one is asked (ADR-102, ADR-134): under the default policy's
//! `unattended: review`, each agent whose hook is shown a mode that asks no
//! person holds a deferred call there, as a deny that says how to approve it
//! where no prompt reaches a person, or as the agent's prompt where one does;
//! the same call in an attended session is left to the agent, and a `review`
//! there stays a `review`.

use std::process::Output;

use openmoat_hosts::Host;
use serde_json::{Value, json};

use crate::common::{DENY, OK, Sandbox, output, stderr, stdout};
use crate::hosts::dir_of;

/// A command no rule of the default policy names: it defers.
const DEFERRED: &str = "npm install left-pad";
/// A command the default policy holds for review (a program git runs later).
const REVIEWED: &str = "git config core.pager less";

/// `openmoat guard --host <host>` on `payload` with the variables `env`.
fn guard(sb: &Sandbox, host: Host, payload: &str, env: &[(&str, &str)]) -> Output {
    let mut cmd = sb.command();
    cmd.args(["guard", "--host", host.id()]);
    for (name, value) in env {
        cmd.env(name, value);
    }
    output(&mut cmd, Some(payload))
}

/// A Claude Code-format `PreToolUse` payload for a shell command in `mode`.
fn claude_format(sb: &Sandbox, tool: &str, command: &str, mode: &str) -> String {
    json!({
        "session_id": "u1", "cwd": sb.project().to_string_lossy(),
        "hook_event_name": "PreToolUse", "permission_mode": mode,
        "tool_name": tool, "tool_input": { "command": command }, "tool_use_id": "t1",
    })
    .to_string()
}

fn reply(out: &Output) -> Value {
    serde_json::from_str(stdout(out).trim()).unwrap_or(Value::Null)
}

/// A deny whose reason says how to approve the call.
fn assert_deny_that_says_how(out: &Output) {
    assert_eq!(out.status.code(), Some(DENY), "{}", stderr(out));
    let text = format!("{}{}", stdout(out), stderr(out));
    assert!(text.contains("openmoat allow --last"), "{text}");
}

/// Codex's approval policy `never` reaches the hook as `bypassPermissions`:
/// a deferred call is a deny that says how to approve it; under any other
/// policy (`default`) it is left to Codex.
#[test]
fn codex_holds_a_deferred_call_under_approval_policy_never() {
    let sb = Sandbox::installed(&[&dir_of(Host::Codex)]);
    let never = claude_format(&sb, "Bash", DEFERRED, "bypassPermissions");
    assert_deny_that_says_how(&guard(&sb, Host::Codex, &never, &[]));
    let attended = claude_format(&sb, "Bash", DEFERRED, "default");
    let out = guard(&sb, Host::Codex, &attended, &[]);
    assert_eq!(out.status.code(), Some(OK), "{}", stderr(&out));
    assert!(stdout(&out).trim().is_empty(), "{}", stdout(&out));
}

/// Qwen Code puts a hook's `ask` to the person in every approval mode, YOLO
/// included: a deferred call in `yolo` is asked about, in `default` left to
/// Qwen Code, and a review is asked about in both.
#[test]
fn qwen_code_asks_about_a_deferred_call_in_yolo() {
    let sb = Sandbox::installed(&[&dir_of(Host::QwenCode)]);
    let shell = "run_shell_command";
    let out = guard(
        &sb,
        Host::QwenCode,
        &claude_format(&sb, shell, DEFERRED, "yolo"),
        &[],
    );
    assert_eq!(out.status.code(), Some(OK), "{}", stderr(&out));
    assert_eq!(
        reply(&out)["hookSpecificOutput"]["permissionDecision"],
        "ask"
    );
    let attended = claude_format(&sb, shell, DEFERRED, "default");
    let out = guard(&sb, Host::QwenCode, &attended, &[]);
    assert!(stdout(&out).trim().is_empty(), "{}", stdout(&out));
    let reviewed = claude_format(&sb, shell, REVIEWED, "default");
    let out = guard(&sb, Host::QwenCode, &reviewed, &[]);
    assert_eq!(
        reply(&out)["hookSpecificOutput"]["permissionDecision"],
        "ask"
    );
}

/// goose with `GOOSE_MODE=auto` approves every tool itself: a deferred call
/// is a deny that says how to approve it; with another mode, left to goose.
#[test]
fn goose_holds_a_deferred_call_under_goose_mode_auto() {
    let dir = dir_of(Host::Goose);
    let sb = Sandbox::installed(&[&dir]);
    let payload = json!({
        "event": "PreToolUse", "session_id": "goose-1", "matcher_context": "shell",
        "tool_call_id": "call-1", "tool_name": "shell", "tool_input": { "command": DEFERRED },
        "working_dir": sb.project().to_string_lossy(),
    })
    .to_string();
    assert_deny_that_says_how(&guard(
        &sb,
        Host::Goose,
        &payload,
        &[("GOOSE_MODE", "auto")],
    ));
    let out = guard(
        &sb,
        Host::Goose,
        &payload,
        &[("GOOSE_MODE", "smart_approve")],
    );
    assert_eq!(out.status.code(), Some(OK), "{}", stderr(&out));
    assert!(stdout(&out).trim().is_empty(), "{}", stdout(&out));
}

/// GitHub Copilot CLI run with `COPILOT_ALLOW_ALL` asks no one: a deferred
/// call and a review are each a deny that says how to approve it; without
/// it the review is Copilot's `ask` and the deferred call is Copilot's.
#[test]
fn copilot_cli_holds_calls_under_copilot_allow_all() {
    let sb = Sandbox::installed(&[&dir_of(Host::CopilotCli)]);
    let payload = |command: &str| {
        json!({
            "sessionId": "cp-1", "timestamp": 1_792_540_800_000_u64,
            "cwd": sb.project().to_string_lossy(), "toolName": "bash",
            "toolArgs": json!({ "command": command }).to_string(),
        })
        .to_string()
    };
    let all = [("COPILOT_ALLOW_ALL", "true")];
    for command in [DEFERRED, REVIEWED] {
        let out = guard(&sb, Host::CopilotCli, &payload(command), &all);
        assert_eq!(
            reply(&out)["permissionDecision"],
            "deny",
            "{command}: {}",
            stdout(&out)
        );
        assert!(
            stdout(&out).contains("openmoat allow --last"),
            "{}",
            stdout(&out)
        );
    }
    let out = guard(&sb, Host::CopilotCli, &payload(REVIEWED), &[]);
    assert_eq!(reply(&out)["permissionDecision"], "ask", "{}", stdout(&out));
    let out = guard(&sb, Host::CopilotCli, &payload(DEFERRED), &[]);
    assert!(stdout(&out).trim().is_empty(), "{}", stdout(&out));
}
