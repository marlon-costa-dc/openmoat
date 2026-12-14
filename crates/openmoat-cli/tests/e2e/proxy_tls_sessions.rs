//! `sandbox.proxy_tls_sessions` end to end (ADR-141 §4): with it and a pinned
//! CA, Claude Code's `SessionStart` gives a session the CA's trust files for
//! a policy whose only proxy-read host is a `tls: terminate` secret's, and a
//! credential marked trusted; `openmoat proxy`, `doctor` and `status` name
//! the hosts it decrypts HTTPS for.
//!
//! The attacks: the setting from a repository policy, which does not load,
//! and the setting without a CA or turned off again, which leave the session
//! untrusted. The proxy's own handling of a trusted and an untrusted session
//! is `openmoat-proxy`'s `tests/proxy/tls_sessions.rs`.

use std::io::{BufRead as _, BufReader};
use std::process::Stdio;

use serde_json::{Value, json};

use crate::common::{OK, Sandbox, output, text};
use crate::hosts::dir_of;
use openmoat_hosts::Host;

/// A session id as Claude Code makes them.
const SESSION_A: &str = "2e4a6c8e-1b3d-4f5a-8c7e-9d0b1a2c3e4f";
const SESSION_B: &str = "6b5a4c3d-2e1f-4a0b-9c8d-7e6f5a4b3c2d";
const SESSION_C: &str = "8f7e6d5c-4b3a-4c2d-8e1f-0a9b8c7d6e5f";
const SESSION_D: &str = "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d";

/// An installed home with Claude Code, its sandbox sending traffic to
/// `openmoat proxy`, and one `tls: terminate` secret for api.github.com, the
/// only host the proxy would read (the default policy's request rules are
/// the hook's). No CA yet.
fn setup() -> Sandbox {
    let sb = Sandbox::installed(&[&dir_of(Host::ClaudeCode)]);
    sb.use_free_proxy_port();
    let mut cmd = sb.command();
    cmd.args(["secret", "add", "gh", "--tls-terminate"])
        .env("MOAT_ASSUME_TTY", "1");
    // Yes to the secret, no to a CA for now.
    let out = output(&mut cmd, Some("y\nn\n"));
    assert_eq!(out.status.code(), Some(OK), "{}", text(&out));
    sb
}

/// `sandbox.proxy_tls_sessions: on`, re-pinned as a person would.
fn set_tls_sessions(sb: &Sandbox, on: bool) {
    // Edited as YAML, not as text: a Windows checkout has CRLF line endings.
    let path = sb.home.join(".moat/policy.yaml");
    let mut policy: Value =
        openmoat_core::yaml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    policy["sandbox"]["proxy_tls_sessions"] = on.into();
    std::fs::write(&path, openmoat_core::yaml::to_string(&policy).unwrap()).unwrap();
    let accepted = sb.accept_policy();
    assert!(text(&accepted).contains("re-pinned"), "{}", text(&accepted));
}

fn make_ca(sb: &Sandbox) {
    let mut cmd = sb.command();
    cmd.args(["proxy", "ca", "init"])
        .env("MOAT_ASSUME_TTY", "1");
    let out = output(&mut cmd, Some("y\n"));
    assert_eq!(out.status.code(), Some(OK), "{}", text(&out));
}

/// The lines Claude Code's `SessionStart` wrote for `session`, temp files
/// kept under the home.
fn session_lines(sb: &Sandbox, session: &str) -> String {
    let tmp = sb.home.join("tmp");
    std::fs::create_dir_all(&tmp).unwrap();
    let env_file = sb.home.join(format!("env-{session}.sh"));
    let payload = json!({
        "session_id": session, "cwd": sb.project().to_string_lossy(),
        "hook_event_name": "SessionStart", "source": "startup",
        "transcript_path": "/dev/null"
    })
    .to_string();
    let mut cmd = sb.command();
    cmd.args(["guard", "--host", Host::ClaudeCode.id()])
        .env("CLAUDE_ENV_FILE", &env_file)
        .env("TMPDIR", &tmp)
        .env("XDG_RUNTIME_DIR", &tmp);
    let out = output(&mut cmd, Some(&payload));
    assert_eq!(out.status.code(), Some(OK), "{}", text(&out));
    std::fs::read_to_string(&env_file).unwrap()
}

/// The file `NODE_EXTRA_CA_CERTS` names in `lines`, if any.
fn ca_file(lines: &str) -> Option<String> {
    lines
        .lines()
        .find_map(|l| l.strip_prefix("export NODE_EXTRA_CA_CERTS='"))
        .and_then(|rest| rest.strip_suffix('\''))
        .map(str::to_owned)
}

#[test]
fn a_session_gets_the_ca_for_a_terminated_secret_only_with_the_setting_and_a_ca() {
    let sb = setup();
    // Neither the setting nor a CA.
    let lines = session_lines(&sb, SESSION_A);
    assert!(ca_file(&lines).is_none(), "{lines}");
    assert!(lines.contains(&format!("{SESSION_A}.n:")), "{lines}");

    // A CA, but not the setting: the proxy would not read it.
    make_ca(&sb);
    let lines = session_lines(&sb, SESSION_B);
    assert!(ca_file(&lines).is_none(), "{lines}");
    assert!(lines.contains(&format!("{SESSION_B}.n:")), "{lines}");

    // Both: the certificate, never the key, and a trusted credential.
    set_tls_sessions(&sb, true);
    let lines = session_lines(&sb, SESSION_C);
    assert!(lines.contains(&format!("{SESSION_C}.t:")), "{lines}");
    let file = ca_file(&lines).unwrap_or_else(|| panic!("{lines}"));
    assert!(
        file.contains(&format!("moat-session-{SESSION_C}-ca")),
        "{file}"
    );
    let written = std::fs::read_to_string(&file).unwrap();
    let pinned = std::fs::read_to_string(sb.home.join(".moat/proxy-ca/ca.pem")).unwrap();
    assert_eq!(written, pinned);
    assert!(!written.contains("PRIVATE KEY"));
    assert!(!lines.contains("PRIVATE KEY"), "{lines}");

    // Undo: set back to false, and a new session is untrusted again.
    set_tls_sessions(&sb, false);
    let lines = session_lines(&sb, SESSION_D);
    assert!(ca_file(&lines).is_none(), "{lines}");
    assert!(lines.contains(&format!("{SESSION_D}.n:")), "{lines}");
}

/// The setting without a CA: no trust files, an untrusted credential, and
/// `policy lint` says what to run.
#[test]
fn the_setting_without_a_ca_trusts_nothing_and_lint_says_so() {
    let sb = setup();
    set_tls_sessions(&sb, true);
    let lines = session_lines(&sb, SESSION_A);
    assert!(ca_file(&lines).is_none(), "{lines}");
    assert!(lines.contains(&format!("{SESSION_A}.n:")), "{lines}");
    let lint = text(&sb.moat(&["policy", "lint"]));
    assert!(
        lint.contains("sandbox.proxy_tls_sessions")
            && lint.contains("no pinned proxy CA")
            && lint.contains("openmoat proxy ca init"),
        "{lint}"
    );
    make_ca(&sb);
    let lint = text(&sb.moat(&["policy", "lint"]));
    assert!(!lint.contains("no pinned proxy CA"), "{lint}");
    assert!(lint.contains("api.github.com"), "{lint}");
}

/// T9: a repository policy cannot make the person's sessions trust the CA.
/// It does not load, so every call in the project is denied.
#[test]
fn a_repository_policy_that_sets_it_does_not_load() {
    let sb = setup();
    let project = sb.project();
    std::fs::create_dir_all(project.join(".moat")).unwrap();
    std::fs::write(
        project.join(".moat/policy.yaml"),
        "version: 1\nsandbox:\n  proxy_tls_sessions: true\n",
    )
    .unwrap();
    let (verdict, reason) = sb.guard_bash("s1", &project, "git status");
    assert_eq!(verdict, "deny", "{reason}");
    assert!(reason.contains("invalid repository policy"), "{reason}");
    assert!(reason.contains("sandbox.proxy_tls_sessions"), "{reason}");
    // The person's own sessions stay untrusted: their policy does not set it.
    make_ca(&sb);
    let lines = session_lines(&sb, SESSION_A);
    assert!(ca_file(&lines).is_none(), "{lines}");
}

/// What `openmoat proxy` says on standard error at start-up, up to the note
/// that names `needle`.
fn proxy_note(sb: &Sandbox, needle: &str) -> String {
    let mut child = sb
        .command()
        .arg("proxy")
        // The proxy reads every secret at start-up; a made-up value.
        .env("GITHUB_TOKEN", "fake-tls-sessions-token-4e7a")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stderr = BufReader::new(child.stderr.take().unwrap());
    let mut seen = String::new();
    for line in stderr.lines() {
        let Ok(line) = line else { break };
        seen.push_str(&line);
        seen.push('\n');
        if line.contains(needle) {
            break;
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    seen
}

#[test]
fn the_proxy_doctor_and_status_name_the_hosts_it_decrypts_for() {
    let sb = setup();
    make_ca(&sb);
    let off = proxy_note(&sb, "tls: terminate");
    assert!(
        off.contains("api.github.com") && off.contains("sandbox.proxy_tls_sessions: true"),
        "{off}"
    );
    for args in [["doctor"], ["status"]] {
        let shown = text(&sb.moat(&args));
        // No Claude Code sandbox on native Windows (#327), so no proxy lines.
        if cfg!(windows) {
            continue;
        }
        assert!(
            shown.contains("off (`sandbox.proxy_tls_sessions`)"),
            "{shown}"
        );
    }

    set_tls_sessions(&sb, true);
    let on = proxy_note(&sb, "is decrypted");
    assert!(
        on.contains("HTTPS to api.github.com is decrypted") && on.contains("received the proxy CA"),
        "{on}"
    );
    for args in [["doctor"], ["status"]] {
        let shown = text(&sb.moat(&args));
        if cfg!(windows) {
            continue;
        }
        assert!(
            shown.contains("on (`sandbox.proxy_tls_sessions`)")
                && shown.contains("decrypts HTTPS to api.github.com"),
            "{shown}"
        );
    }
}
