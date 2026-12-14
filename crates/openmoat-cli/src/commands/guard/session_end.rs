//! Claude Code's `SessionEnd` hook: the end of the session's `openmoat proxy`
//! credential (ADR-150).
//!
//! The session-start hook gives a session's sandboxed commands a credential
//! that lasts a day (`proxy_session.rs`), and every process the session
//! starts inherits it, a background one too. So when the session ends the
//! guard records a row with [`SESSION_END`], and the proxy refuses every
//! credential issued to the session before that row (`taint/issued.rs`): a
//! process the session left running can no longer use the proxy as that
//! session. A later start of the session (`claude --resume`) records a new
//! issue, whose credential the proxy accepts again.
//!
//! The row is recorded whatever the policy says: it only ever narrows what
//! the proxy accepts, and a proxy may serve the session even if the policy
//! changed since it started. Nothing is decided and nothing is shown: Claude
//! Code cannot block a session from ending.

use openmoat_core::rule_id::SESSION_END;
use openmoat_core::{Decision, Verdict};
use openmoat_hosts::{HookEvent, HookRequest};

/// The row a session end records.
pub(super) fn decision(request: &HookRequest, within_run: bool) -> Decision {
    let reason = match &request.event {
        HookEvent::SessionEnd { reason } if !reason.is_empty() => reason.as_str(),
        _ => "no reason given",
    };
    let why = if within_run {
        format!(
            "the session ended ({reason}) inside `openmoat run`, whose own proxy credential ends \
             with the run"
        )
    } else {
        format!(
            "the session ended ({reason}): `openmoat proxy` accepts no credential issued to it \
             before now"
        )
    };
    Decision::single(Verdict::Allow, SESSION_END, why)
}

#[cfg(test)]
mod tests {
    use openmoat_hosts::{Host, ProxySessions};

    use super::*;

    /// A session end of the host whose sessions take an `openmoat proxy`
    /// credential, as its hook sends it.
    fn request(reason: &str) -> HookRequest {
        let host = Host::ALL
            .iter()
            .find(|h| {
                h.spec()
                    .sandbox
                    .as_ref()
                    .is_some_and(|s| matches!(s.proxy_sessions, ProxySessions::EnvFile(_)))
            })
            .expect("a host whose sessions take a proxy credential");
        let payload = format!(
            r#"{{"hook_event_name": "SessionEnd", "session_id": "s-1", "cwd": "/p", "reason": "{reason}"}}"#
        );
        host.parse_request(&payload).unwrap()
    }

    #[test]
    fn a_session_end_is_an_allow_row_that_names_its_reason() {
        let decision = decision(&request("logout"), false);
        assert_eq!(decision.verdict, Verdict::Allow);
        assert_eq!(decision.rules, vec![SESSION_END.to_owned()]);
        assert!(decision.reasons[0].contains("(logout)"), "{decision:?}");
        assert!(decision.reasons[0].contains("before now"), "{decision:?}");
        let inside = super::decision(&request(""), true);
        assert!(inside.reasons[0].contains("no reason given"), "{inside:?}");
        assert!(inside.reasons[0].contains("openmoat run"), "{inside:?}");
    }
}
