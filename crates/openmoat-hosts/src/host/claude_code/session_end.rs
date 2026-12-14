//! Claude Code `SessionEnd` hook: a session ends, on exit, `/clear`, logout
//! or another reason (ADR-150).
//!
//! OpenMoat uses it to end the session's `openmoat proxy` credential: the
//! guard records the end, and the proxy then refuses every credential issued
//! to the session before it, so a process the session left running cannot
//! keep using the proxy as that session. Nothing is decided: Claude Code
//! cannot block a session from ending, and it ignores the hook's output and
//! exit code. A start after the end (`claude --resume`) issues the session a
//! new credential, which the proxy accepts again.
//!
//! Claude Code sends `reason` (`clear`, `logout`, `prompt_input_exit`,
//! `other`, and more in later versions).

use openmoat_core::Decision;
use serde::Deserialize;

use crate::{HookEvent, HookRequest, Host, HostError};

pub(crate) const EVENT: &str = "SessionEnd";

#[derive(Deserialize)]
struct Payload {
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

pub(crate) fn parse(host: Host, payload: &str) -> Result<HookRequest, HostError> {
    let p: Payload = serde_json::from_str(payload)?;
    Ok(HookRequest {
        host,
        session_id: crate::session_or_unknown(p.session_id),
        call_id: None,
        cwd: p.cwd,
        tool: EVENT.to_owned(),
        action: None,
        content: None,
        edits: Vec::new(),
        patch: None,
        mcp_arguments: None,
        input: None,
        sandboxed: false,
        unattended: false,
        event: HookEvent::SessionEnd {
            reason: p.reason.unwrap_or_default(),
        },
    })
}

/// Always empty: Claude Code reads nothing from a `SessionEnd` hook.
pub(crate) fn render(_decision: &Decision) -> String {
    String::new()
}

#[cfg(test)]
mod tests {
    use openmoat_core::Verdict;

    use super::*;

    fn fixture() -> String {
        let dir = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/host/claude_code/fixtures"
        );
        std::fs::read_to_string(format!("{dir}/session-end.json")).unwrap()
    }

    #[test]
    fn parses_the_session_and_its_reason_and_names_no_action() {
        let req = Host::ClaudeCode.parse_request(&fixture()).unwrap();
        assert_eq!(req.session_id, "7c1e4b2a-55d0-4b8e-9a51-0e3c2f7d9b10");
        assert_eq!(req.cwd.as_deref(), Some("/p"));
        assert_eq!(req.tool, EVENT);
        assert_eq!(req.action, None);
        assert_eq!(
            req.event,
            HookEvent::SessionEnd {
                reason: "prompt_input_exit".into()
            }
        );
        assert_eq!(
            Host::ClaudeCode.event_of(&fixture()),
            HookEvent::SessionEnd {
                reason: String::new()
            }
        );
    }

    #[test]
    fn the_response_is_always_empty() {
        let event = HookEvent::SessionEnd {
            reason: "other".into(),
        };
        for verdict in [Verdict::Allow, Verdict::Deny] {
            assert_eq!(
                Host::ClaudeCode.render_response(&event, &Decision::new(verdict)),
                ""
            );
        }
    }

    #[test]
    fn a_malformed_payload_is_an_error() {
        let bad = r#"{"hook_event_name": "SessionEnd", "session_id": 7}"#;
        assert!(Host::ClaudeCode.parse_request(bad).is_err());
    }
}
