//! Credential helpers for sessions the standalone `openmoat proxy` serves
//! (ADR-141): Claude Code's `SessionStart` sets up git's helper for a minted
//! `helper:` secret, as `openmoat run` does, beside the session's proxy
//! credential, and none for a secret read from a long-lived source.
//!
//! The attack: any command of the session can start the helper, so a
//! long-lived token handed to it would be the agent's. Nothing here mints or
//! leaves the machine: the hook writes settings, never a value.

use serde_json::{Value, json};

use crate::common::{OK, Sandbox, json as json_of, stdout, text};
use crate::hosts::dir_of;
use openmoat_hosts::Host;

/// A session id as Claude Code makes them.
const SESSION: &str = "4e3d2c1b-0a9f-4e8d-9c7b-6a5f4e3d2c1b";

fn session_start(session: &str, cwd: &std::path::Path) -> String {
    json!({
        "session_id": session, "cwd": cwd.to_string_lossy(),
        "hook_event_name": "SessionStart", "source": "startup",
        "transcript_path": "/dev/null"
    })
    .to_string()
}

/// A home with Claude Code sending its sandboxed commands to `openmoat
/// proxy`, and a policy with a minted and a long-lived `helper:` secret,
/// re-pinned as a person would.
fn setup() -> (Sandbox, std::path::PathBuf) {
    let sb = Sandbox::installed(&[&dir_of(Host::ClaudeCode)]);
    sb.use_free_proxy_port();
    let project = sb.project();
    // Edited as YAML, not as text: a Windows checkout has CRLF line endings.
    let path = sb.home.join(".moat/policy.yaml");
    let mut policy: Value =
        openmoat_core::yaml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    policy["secrets"] = json!([
        {
            "id": "gh-git", "host": "github.com", "header": "Authorization",
            "helper": { "git": { "username": "x-access-token" } },
            "source": { "mint": { "github-app": {
                "app": "Iv23liExample", "installation": 42, "key": "~/apps/openmoat.pem",
                "repositories": ["openmoat"], "permissions": { "contents": "read" }
            } } }
        },
        {
            "id": "gh-pat", "host": "git.example.com", "header": "Authorization",
            "helper": { "git": { "username": "me" } },
            "source": { "env": "FAKE_GH_PAT" }
        }
    ]);
    std::fs::write(&path, openmoat_core::yaml::to_string(&policy).unwrap()).unwrap();
    let accepted = sb.accept_policy();
    assert!(text(&accepted).contains("re-pinned"), "{}", text(&accepted));
    (sb, project)
}

#[test]
fn a_session_start_sets_up_helpers_for_minted_secrets_only() {
    let (sb, project) = setup();
    let env_file = sb.home.join("env-helpers.sh");
    let mut cmd = sb.command();
    cmd.args(["guard", "--host", Host::ClaudeCode.id()])
        .env("CLAUDE_ENV_FILE", &env_file);
    let out = crate::common::output(&mut cmd, Some(&session_start(SESSION, &project)));
    assert_eq!(out.status.code(), Some(OK), "{}", text(&out));
    // Claude Code adds a SessionStart hook's stdout to the model's context.
    assert_eq!(stdout(&out), "", "nothing for the model");
    let lines = std::fs::read_to_string(&env_file).unwrap();
    assert!(
        lines.contains("__openmoat_git 'credential.https://github.com.helper' ''"),
        "{lines}"
    );
    assert!(lines.contains(r"credential git '\''gh-git'\''"), "{lines}");
    assert!(!lines.contains("gh-pat"), "{lines}");
    assert!(!lines.contains("git.example.com"), "{lines}");
    // The session's proxy credential is still written, which the helper sends.
    assert!(lines.contains("export HTTPS_PROXY=http://v2."), "{lines}");

    let shown = sb.moat(&["show", "--session", SESSION, "--format", "json"]);
    let rows = json_of(&shown).as_array().cloned().unwrap_or_default();
    let row = rows
        .iter()
        .find(|r| r["rules"].to_string().contains("proxy-credential"))
        .unwrap_or_else(|| panic!("{rows:?}"))
        .to_string();
    assert!(
        row.contains("`gh-pat`") && row.contains("not minted"),
        "{row}"
    );
    assert!(row.contains("`gh-git`"), "{row}");
}
