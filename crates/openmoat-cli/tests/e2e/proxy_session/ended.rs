//! A session's credential after the session ended (ADR-150): Claude Code's
//! `SessionEnd` hook records the end, and the proxy refuses the credential.

use super::*;

fn session_end(session: &str, cwd: &Path) -> String {
    json!({
        "session_id": session, "cwd": cwd.to_string_lossy(),
        "hook_event_name": "SessionEnd", "reason": "prompt_input_exit",
        "transcript_path": "/dev/null"
    })
    .to_string()
}

/// Attack: a process session A left running, or session B holding A's
/// credential, replays it after A ended. Refused with 407 from the end on;
/// B's own credential still works, and A's next start serves A again.
#[test]
fn a_credential_replayed_after_its_session_ended_gets_407() {
    let (sb, port, project) = setup();
    let (user_a, password_a) = userinfo(&issued_url(&sb, SESSION_A, &project));
    let (user_b, password_b) = userinfo(&issued_url(&sb, SESSION_B, &project));
    let _proxy = sb.start_proxy();
    let send = |user: &str, password: &str| {
        ask(
            port,
            &format!(
                "GET http://evil.example/ HTTP/1.1\r\n{}",
                authorization(user, password)
            ),
        )
    };
    assert!(send(&user_a, &password_a).starts_with("HTTP/1.1 403"));

    let out = hook(&sb, &session_end(SESSION_A, &project), None);
    assert_eq!(out.status.code(), Some(OK), "{}", text(&out));
    assert_eq!(stdout(&out), "", "the agent reads nothing back");
    let ended = rows(&sb, SESSION_A);
    assert!(
        ended.iter().any(|r| rules(r) == ["session-end"]),
        "{ended:?}"
    );

    let reply = send(&user_a, &password_a);
    assert!(reply.starts_with("HTTP/1.1 407"), "{reply}");
    assert!(reply.contains("has ended"), "{reply}");
    assert!(send(&user_b, &password_b).starts_with("HTTP/1.1 403"));

    // `claude --resume`: a new issue, served again.
    let (user, password) = userinfo(&issued_url(&sb, SESSION_A, &project));
    assert!(send(&user, &password).starts_with("HTTP/1.1 403"));
}
