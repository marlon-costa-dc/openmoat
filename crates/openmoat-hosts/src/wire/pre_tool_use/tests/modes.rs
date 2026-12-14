//! Which calls run unasked in Codex's and Qwen Code's modes (ADR-134).

use crate::{HookEvent, HookRequest, Host};

fn call_in_mode(host: Host, tool: &str, input: &serde_json::Value, mode: &str) -> HookRequest {
    let payload = serde_json::json!({
        "hook_event_name": "PreToolUse",
        "session_id": "s1",
        "cwd": "/p",
        "tool_name": tool,
        "tool_input": input,
        "permission_mode": mode,
    });
    host.parse_request(&payload.to_string()).unwrap()
}

/// Codex names its approval policy `never` `bypassPermissions` and every
/// other `default` (ADR-134): only the first runs a deferred call unasked,
/// and a review stays a `PreToolUse`, which Codex receives as a deny.
#[test]
fn codex_calls_under_approval_policy_never_are_unattended() {
    let shell = |mode| {
        call_in_mode(
            Host::Codex,
            "Bash",
            &serde_json::json!({"command": "npm install x"}),
            mode,
        )
    };
    let never = shell("bypassPermissions");
    assert!(never.unattended);
    assert_eq!(never.event, HookEvent::PreToolUse);
    assert!(!shell("default").unattended);
}

/// Qwen Code's approval modes (ADR-134): `yolo` and `auto` run a deferred
/// call unasked, `auto_edit` only an edit, `default` and `plan` none; a
/// review is put to the person in each, so the event stays `PreToolUse`.
#[test]
fn qwen_code_calls_that_run_unasked_are_unattended() {
    let shell = |mode| {
        call_in_mode(
            Host::QwenCode,
            "run_shell_command",
            &serde_json::json!({"command": "npm install x"}),
            mode,
        )
    };
    let write = |mode| {
        call_in_mode(
            Host::QwenCode,
            "write_file",
            &serde_json::json!({"file_path": "/tmp/notes.txt", "content": "x"}),
            mode,
        )
    };
    for mode in ["yolo", "auto"] {
        let request = shell(mode);
        assert!(request.unattended, "{mode}");
        assert_eq!(request.event, HookEvent::PreToolUse, "{mode}");
    }
    assert!(write("auto_edit").unattended);
    assert!(!shell("auto_edit").unattended);
    for mode in ["default", "plan"] {
        assert!(!shell(mode).unattended, "{mode}");
        assert!(!write(mode).unattended, "{mode}");
    }
}
