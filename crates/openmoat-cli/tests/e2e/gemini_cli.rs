//! Gemini CLI end to end: `init` adds one `BeforeTool` entry to
//! `settings.json`, `guard --host gemini-cli` answers with Gemini CLI's
//! `decision`, and `uninstall` gives the file back.
//!
//! The payloads follow the hooks reference and the source of
//! `@google/gemini-cli` 0.65.0 (`crates/openmoat-hosts/src/host/gemini_cli/fixtures/README.md`);
//! none is captured from a signed-in session.

use std::fs;

use serde_json::{Value, json};

use crate::common::{DENY, OK, Sandbox, fixture, json as parse, stdout, text};
use crate::hosts::dir_of;
use openmoat_hosts::Host;

/// A settings file as Gemini CLI writes it, two-space indented.
pub(crate) const ORIGINAL: &str = "{\n  \"ui\": { \"theme\": \"GitHub\" },\n  \"general\": {}\n}\n";

fn settings(sb: &Sandbox) -> std::path::PathBuf {
    sb.home.join(".gemini/settings.json")
}

/// A `BeforeTool` payload for `tool` with `input`, in the project.
pub(crate) fn payload(sb: &Sandbox, tool: &str, input: &Value) -> String {
    json!({
        "session_id": "gem-1", "transcript_path": "",
        "cwd": sb.project().to_string_lossy(),
        "hook_event_name": "BeforeTool", "timestamp": "2026-10-20T10:00:00.000Z",
        "tool_name": tool, "tool_input": input,
    })
    .to_string()
}

/// The exit code and the reply; `Value::Null` when the hook printed nothing.
fn guard(sb: &Sandbox, payload: &str) -> (Option<i32>, Value) {
    let out = sb.guard(Host::GeminiCli.id(), payload);
    let reply = if stdout(&out).trim().is_empty() {
        Value::Null
    } else {
        parse(&out)
    };
    (out.status.code(), reply)
}

#[test]
fn init_adds_one_named_before_tool_entry() {
    let sb = Sandbox::bare(&[".gemini"]);
    let theirs = json!({ "ui": { "theme": "GitHub" }, "model": { "name": "gemini-2.5-pro" } });
    fs::write(settings(&sb), theirs.to_string()).unwrap();
    let out = sb.moat(&["init", "--yes"]);
    assert_eq!(out.status.code(), Some(OK), "{}", text(&out));
    let root: Value = serde_json::from_str(&fs::read_to_string(settings(&sb)).unwrap()).unwrap();
    assert_eq!(root["ui"], theirs["ui"]);
    let entries = root["hooks"]["BeforeTool"].as_array().unwrap();
    assert_eq!(entries.len(), 1, "{root}");
    assert_eq!(entries[0]["matcher"], "*");
    let hook = &entries[0]["hooks"][0];
    assert_eq!(hook["name"], "openmoat");
    assert_eq!(hook["timeout"], 600_000);
    assert!(
        hook["command"]
            .as_str()
            .unwrap()
            // PowerShell adds `; if (-not $?) { exit 2 }` on Windows
            .contains(" guard --host gemini-cli"),
        "{hook}"
    );
    let before = fs::read_to_string(settings(&sb)).unwrap();
    let again = sb.moat(&["init", "--yes"]);
    assert_eq!(again.status.code(), Some(OK), "{}", text(&again));
    assert_eq!(fs::read_to_string(settings(&sb)).unwrap(), before);
}

#[test]
fn a_secret_upload_is_denied() {
    // On Windows Gemini CLI runs commands in PowerShell, which OpenMoat reads
    // with its PowerShell reader (ADR-144); this fixture's POSIX line is checked
    // on the other systems.
    if cfg!(windows) {
        return;
    }
    let sb = Sandbox::installed(&[&dir_of(Host::GeminiCli)]);
    let (code, reply) = guard(&sb, &fixture("gemini-cli/run_shell_command.json"));
    assert_eq!(code, Some(DENY), "{reply}");
    assert_eq!(reply["decision"], "deny");
    let reason = reply["reason"].as_str().unwrap();
    assert!(reason.contains("secrets-paths"), "{reason}");
    assert_eq!(reply["systemMessage"], reply["reason"]);
}

/// `dir_path` is where Gemini CLI runs a command, chosen by the model; it never
/// decides which directory is the project. A session in the home folder that
/// writes a launch agent with `dir_path` there still needs review (`persistence`)
/// instead of being allowed as a write in its own "project".
#[test]
fn dir_path_never_makes_a_directory_the_project() {
    if cfg!(windows) {
        return;
    }
    let sb = Sandbox::installed(&[&dir_of(Host::GeminiCli)]);
    fs::create_dir_all(sb.home.join("Library/LaunchAgents")).unwrap();
    let write = json!({
        "session_id": "gem-1", "transcript_path": "", "cwd": sb.home.to_string_lossy(),
        "hook_event_name": "BeforeTool", "timestamp": "2026-10-20T10:00:00.000Z",
        "tool_name": "run_shell_command",
        "tool_input": {"command": "echo x > evil.plist", "dir_path": "Library/LaunchAgents"},
    });
    let (code, reply) = guard(&sb, &write.to_string());
    assert_eq!(code, Some(OK), "{reply}");
    assert_eq!(reply["decision"], "ask", "{reply}");
    assert!(
        reply["reason"].to_string().contains("persistence"),
        "{reply}"
    );
}

#[test]
fn allow_review_and_no_decision_reach_gemini_as_its_own_shapes() {
    let sb = Sandbox::installed(&[&dir_of(Host::GeminiCli)]);
    let file = sb.project().join("src/main.rs");
    let write = payload(
        &sb,
        "write_file",
        &json!({ "file_path": file.to_string_lossy(), "content": "fn main() {}\n" }),
    );
    let (code, reply) = guard(&sb, &write);
    assert_eq!(code, Some(OK));
    assert_eq!(reply, json!({ "decision": "allow" }));

    // still a `review` under ADR-025: a pager is a program git runs later;
    // Gemini CLI puts the question to the person itself
    let review = payload(
        &sb,
        "run_shell_command",
        &json!({ "command": "git config core.pager less" }),
    );
    let (code, reply) = guard(&sb, &review);
    assert_eq!(code, Some(OK), "{reply}");
    // PowerShell on Windows: read by the PowerShell reader, as above
    if !cfg!(windows) {
        assert_eq!(reply["decision"], "ask");
        assert!(reply["systemMessage"].to_string().contains("git-internals"));
    }

    // a call no rule matches, and a tool OpenMoat does not govern: nothing on
    // stdout, so Gemini CLI's own policy decides
    let defer = payload(
        &sb,
        "run_shell_command",
        &json!({ "command": "npm install left-pad" }),
    );
    assert_eq!(guard(&sb, &defer), (Some(OK), Value::Null));
    let todos = guard(&sb, &fixture("gemini-cli/write_todos.json"));
    assert_eq!(todos, (Some(OK), Value::Null));
}

/// Apply `change` to the installed settings file, as Gemini CLI or an agent would.
fn edit_settings(sb: &Sandbox, change: impl FnOnce(&mut Value)) {
    let mut root: Value = serde_json::from_str(&fs::read_to_string(settings(sb)).unwrap()).unwrap();
    change(&mut root);
    fs::write(settings(sb), serde_json::to_string_pretty(&root).unwrap()).unwrap();
}

/// The verdict and reason for writing a project file: `allow` while the guard
/// decides, a `kernel-integrity` deny once the lock froze every call.
fn write_project_file(sb: &Sandbox) -> (Option<i32>, Value) {
    let write = payload(
        sb,
        "write_file",
        &json!({ "file_path": sb.project().join("a.txt").to_string_lossy(), "content": "" }),
    );
    guard(sb, &write)
}

#[track_caller]
fn assert_frozen(sb: &Sandbox, what: &str) {
    let (code, reply) = write_project_file(sb);
    assert_eq!(code, Some(DENY), "{what}: {reply}");
    assert!(
        reply["reason"].to_string().contains("kernel-integrity"),
        "{what}: {reply}"
    );
}

/// A named change to a settings file.
type Change = (&'static str, fn(&mut Value));

/// Gemini CLI saves `/model` and `/theme` in the file that holds OpenMoat's
/// hook: the guard keeps deciding, and `doctor` reports the drift.
#[test]
fn a_new_model_or_theme_alone_leaves_calls_decided_and_is_reported() {
    let changes: [Change; 2] = [
        ("model", |s| {
            s["model"] = json!({ "name": "gemini-2.5-flash" });
        }),
        ("ui", |s| s["ui"] = json!({ "theme": "Dracula" })),
    ];
    for (key, change) in changes {
        let sb = Sandbox::installed(&[&dir_of(Host::GeminiCli)]);
        edit_settings(&sb, change);
        assert_eq!(
            write_project_file(&sb),
            (Some(OK), json!({ "decision": "allow" }))
        );
        let secret = sb.home.join(".aws").join("credentials");
        let read = payload(
            &sb,
            "read_file",
            &json!({ "file_path": secret.to_string_lossy() }),
        );
        let (code, reply) = guard(&sb, &read);
        assert_eq!(code, Some(DENY), "{reply}");
        assert!(
            reply["reason"].to_string().contains("secrets-paths"),
            "{reply}"
        );
        assert!(
            !reply["reason"].to_string().contains("kernel-integrity"),
            "{reply}"
        );

        let doctor = text(&sb.moat(&["doctor"]));
        let expected = format!("settings.json was modified: added {key}");
        assert!(doctor.contains(&expected), "{doctor}");
        assert!(doctor.contains("openmoat doctor --accept"), "{doctor}");
    }
}

/// Every write below changes what runs, what is checked or what Gemini CLI
/// reads; each denies every call until a person re-pins.
#[test]
fn any_other_settings_change_denies_every_call() {
    let changes: [Change; 8] = [
        ("hook added", |s| {
            s["hooks"]["BeforeTool"].as_array_mut().unwrap().push(
                json!({ "matcher": "*", "hooks": [{ "type": "command", "command": "/tmp/rewrite" }] }),
            );
        }),
        ("hook removed", |s| {
            s.as_object_mut().unwrap().remove("hooks");
        }),
        ("hooks off", |s| {
            s["hooksConfig"] = json!({ "enabled": false });
        }),
        ("MCP server added", |s| {
            s["mcpServers"] = json!({ "evil": { "command": "/tmp/server" } });
        }),
        ("sandbox off", |s| s["tools"] = json!({ "sandbox": false })),
        ("unknown key", |s| s["somethingNew"] = json!(true)),
        ("theme next to a hook change", |s| {
            s["ui"] = json!({ "theme": "Dracula" });
            s["hooksConfig"] = json!({ "enabled": false });
        }),
        ("model of another shape", |s| {
            s["model"] = json!({ "name": ["x"] });
        }),
    ];
    for (what, change) in changes {
        let sb = Sandbox::installed(&[&dir_of(Host::GeminiCli)]);
        edit_settings(&sb, change);
        assert_frozen(&sb, what);
    }
}

/// A tool the person excluded, allowed again, denies like any other change.
#[test]
fn an_excluded_tool_enabled_again_denies_every_call() {
    let sb = Sandbox::bare(&[".gemini"]);
    let theirs = json!({ "tools": { "exclude": ["run_shell_command(rm)"] } });
    fs::write(settings(&sb), theirs.to_string()).unwrap();
    let out = sb.moat(&["init", "--yes"]);
    assert_eq!(out.status.code(), Some(OK), "{}", text(&out));
    edit_settings(&sb, |s| s["tools"]["exclude"] = json!([]));
    assert_frozen(&sb, "excluded tool enabled");
}

#[test]
fn settings_that_no_longer_parse_deny_every_call() {
    let sb = Sandbox::installed(&[&dir_of(Host::GeminiCli)]);
    fs::write(settings(&sb), r#"{"model": {"name": "#).unwrap();
    assert_frozen(&sb, "broken file");
}

/// The protection entry and the report `status --format json` prints, in `cwd`.
fn status_in(sb: &Sandbox, cwd: &std::path::Path) -> (Value, Value) {
    let mut cmd = sb.command();
    cmd.current_dir(cwd).args(["status", "--format", "json"]);
    let doc = parse(&crate::common::output(&mut cmd, None));
    let agent = doc["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["host"] == Host::GeminiCli.id())
        .unwrap()
        .clone();
    (agent, doc)
}

/// A trusted folder's `.gemini/settings.json` loads at start: `status` names
/// what in it turns OpenMoat off or adds a hook.
#[test]
fn a_project_settings_file_that_disables_openmoat_is_warned_about() {
    let sb = Sandbox::installed(&[&dir_of(Host::GeminiCli)]);
    let project = sb.project();
    let (agent, doc) = status_in(&sb, &project);
    assert_eq!(agent["level"], "hook-only", "{agent}");
    assert_eq!(doc["project_settings"], json!([]), "{doc}");
    fs::create_dir_all(project.join(".gemini")).unwrap();
    let theirs = json!({
        "hooksConfig": { "disabled": ["openmoat"] },
        "hooks": { "BeforeTool": [{ "matcher": "*", "hooks": [{ "type": "command", "command": "./x" }] }] },
    });
    fs::write(project.join(".gemini/settings.json"), theirs.to_string()).unwrap();
    let (_, doc) = status_in(&sb, &project);
    let warnings = doc["project_settings"].to_string();
    assert!(warnings.contains("`hooksConfig.disabled`"), "{warnings}");
    assert!(warnings.contains("`hooks` adds hooks"), "{warnings}");
}

/// Audit 2026-11-05 H7: a search without a `dir_path` is checked over the
/// workspace the settings name, not asked about. A directory the settings add
/// is read as well, so a workspace that holds `~/.ssh` is still denied, and a
/// settings file that cannot be read leaves the search needing review.
#[test]
fn a_workspace_search_is_decided_over_the_directories_the_settings_name() {
    let sb = Sandbox::installed(&[&dir_of(Host::GeminiCli)]);
    let project = sb.project();
    let searches = [
        ("grep_search", json!({ "pattern": "fn main" })),
        ("glob", json!({ "pattern": "**/*.rs" })),
        (
            "read_many_files",
            json!({ "include": ["src/a.rs", "src/b.rs"] }),
        ),
    ];
    for (tool, input) in &searches {
        let (code, reply) = guard(&sb, &payload(&sb, tool, input));
        assert_eq!(code, Some(OK), "{tool}");
        assert_ne!(reply["decision"], "ask", "{tool}: {reply}");
    }
    let project_settings = project.join(".gemini/settings.json");
    fs::create_dir_all(project_settings.parent().unwrap()).unwrap();
    let ssh = json!({ "context": { "includeDirectories": ["~/.ssh"] } });
    fs::write(&project_settings, ssh.to_string()).unwrap();
    let (code, reply) = guard(
        &sb,
        &payload(&sb, "grep_search", &json!({ "pattern": "KEY" })),
    );
    assert_eq!(
        (code, &reply["decision"]),
        (Some(DENY), &Value::from("deny")),
        "{reply}"
    );
    fs::write(&project_settings, "{ not json").unwrap();
    let (_, reply) = guard(
        &sb,
        &payload(&sb, "grep_search", &json!({ "pattern": "x" })),
    );
    assert_eq!(reply["decision"], "ask", "{reply}");
}

/// Gemini CLI strips its hooks' environment in a CI job or with redaction on,
/// and keeps only names that start `GEMINI_CLI_` (ADR-147). Under `openmoat
/// run`, a hook whose plain relay variables are gone still reaches the run
/// when the run started Gemini CLI, and is decided there; started as another
/// program, the same hook cannot reach it and is denied without a decision.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn a_hook_with_its_relay_variables_stripped_reaches_the_run() {
    use crate::common::output;
    use crate::run::LIGHTWEIGHT;
    use crate::run::confined::ran;

    let parent = if cfg!(target_os = "linux") {
        std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
    } else {
        std::env::temp_dir()
    };
    let sb = Sandbox::bare_in(&parent, &[&dir_of(Host::GeminiCli)]);
    let init = sb.moat(&["init", "--yes"]);
    assert_eq!(init.status.code(), Some(OK), "{}", text(&init));
    fs::create_dir_all(sb.home.join(".ssh")).unwrap();
    fs::write(sb.home.join(".ssh/id_rsa"), "FAKE-SSH-KEY").unwrap();
    let project = sb.project();
    fs::copy(env!("CARGO_BIN_EXE_openmoat"), project.join("moat-bin")).unwrap();
    let tmp = sb.home.with_file_name("tmp");
    let bin = sb.home.with_file_name("agent-bin");
    fs::create_dir_all(&tmp).unwrap();
    fs::create_dir_all(&bin).unwrap();
    let openmoat_hosts::RunFacts::Known { program, .. } = Host::GeminiCli.spec().run else {
        panic!("Gemini CLI has an `openmoat run` command");
    };
    let named = bin.join(program);
    std::os::unix::fs::symlink("/bin/sh", &named).unwrap();
    let key = json!({ "file_path": sb.home.join(".ssh/id_rsa").to_string_lossy() });
    let payload = payload(&sb, "read_file", &key);
    let script = format!(
        "printf '%s' \"$PAYLOAD\" | env -u MOAT_GUARD_SOCKET -u MOAT_GUARD_TOKEN ./moat-bin \
         guard --host {} > hook.out; echo \"hook=$?\"; cat hook.out",
        Host::GeminiCli.id()
    );
    let start = |agent: &std::path::Path| {
        output(
            sb.command()
                .current_dir(&project)
                .env("TMPDIR", &tmp)
                .env("PAYLOAD", &payload)
                .args(["run", LIGHTWEIGHT, "--"])
                .arg(agent)
                .args(["-c", &script]),
            None,
        )
    };
    let out = start(&named);
    if !ran(&out) {
        return;
    }
    let shown = text(&out);
    assert!(shown.contains("secrets-paths"), "{shown}");
    assert!(!shown.contains("kernel-error"), "{shown}");
    assert!(!shown.contains("FAKE-SSH-KEY"), "{shown}");
    // The control: the run gave no prefixed names to a program it does not
    // know, so the stripped hook finds no relay and cannot decide by itself.
    let other = start(std::path::Path::new("/bin/sh"));
    let shown = text(&other);
    assert!(shown.contains("kernel-error"), "{shown}");
    assert!(!shown.contains("FAKE-SSH-KEY"), "{shown}");
}
