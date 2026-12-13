use std::fs;
use std::path::{Path, PathBuf};

use openmoat_core::rule_id::KERNEL_INTEGRITY;

use serde_json::{Value, json};

use super::*;

const OWNED: &str = "Read(//**/.ssh/**)";

/// The outcome of [`super::check`], without what it read.
fn check(home: &Home) -> Result<Checked> {
    super::check(home).map(|verified| verified.checked)
}

struct Setup {
    _dir: tempfile::TempDir,
    home: Home,
    settings: PathBuf,
}

fn baseline() -> Value {
    json!({
        "hooks": {"PreToolUse": [{"matcher": "*", "hooks": [
            {"type": "command", "command": "/x/moat guard --host claude-code"}
        ]}]},
        "permissions": {
            "allow": ["Bash(ls)"],
            "deny": [OWNED],
            "blockReadsOutsideWorkingDirectories": true
        },
        "sandbox": {"enabled": true},
        "env": {"LANG": "C"}
    })
}

/// A pinned installation: policy, `hosts.json` recording [`OWNED`] (`owned`
/// false: recording none) and the settings file `settings`.
fn installed(settings: &Value, owned: bool) -> Setup {
    installed_as("settings.json", settings, owned)
}

/// [`installed`] with the host file pinned under `name`, as the hook file of
/// the host a lock from before the owners were recorded reads it as.
fn installed_as(name: &str, settings: &Value, owned: bool) -> Setup {
    installed_for(name, settings, owned, super::super::owner::assumed)
}

/// [`installed_as`], the host file pinned as the hook file of `owner`'s host.
fn installed_for(
    name: &str,
    settings: &Value,
    owned: bool,
    host_of: impl Fn(&Path) -> Option<openmoat_hosts::Host>,
) -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let home = Home::at(dir.path().join("state"));
    fs::create_dir_all(home.root()).unwrap();
    fs::write(home.policy_path(), "version: 1\n").unwrap();
    let rules = if owned { json!([OWNED]) } else { json!([]) };
    let hosts = json!({"version": 1, "dirs": {}, "claude_rules": rules});
    fs::write(home.hosts_path(), hosts.to_string()).unwrap();
    let claude = dir.path().join("agent");
    fs::create_dir_all(&claude).unwrap();
    let path = claude.join(name);
    fs::write(&path, serde_json::to_string_pretty(settings).unwrap()).unwrap();
    let pins = [home.policy_path(), home.hosts_path(), path.clone()];
    let owners: Vec<_> = host_of(&path)
        .map(|host| (path.clone(), host))
        .into_iter()
        .collect();
    let lock = Lock::pin_owned(Path::new("/x/moat"), &pins, &owners).unwrap();
    lock.save(&home.lock_path()).unwrap();
    Setup {
        _dir: dir,
        home,
        settings: path,
    }
}

/// The guard's lock check after `change` was made to the pinned baseline.
fn after(change: impl FnOnce(&mut Value)) -> Checked {
    let setup = installed(&baseline(), true);
    let mut settings = baseline();
    change(&mut settings);
    fs::write(&setup.settings, settings.to_string()).unwrap();
    check(&setup.home).unwrap()
}

#[track_caller]
fn assert_relaxed(checked: &Checked) {
    assert!(checked.deny.is_none(), "{:?}", checked.deny);
    assert_eq!(checked.relaxed.len(), 1, "{:?}", checked.relaxed);
}

#[track_caller]
fn assert_denied(checked: &Checked) {
    let deny = checked.deny.as_ref().expect("drift must deny");
    assert_eq!(deny.rules, [KERNEL_INTEGRITY]);
    assert_eq!(checked.relaxed, Vec::<Drift>::new());
}

#[test]
fn an_intact_lock_has_nothing_to_report() {
    let checked = after(|_| {});
    assert!(checked.deny.is_none() && checked.relaxed.is_empty());
}

#[test]
fn the_read_block_toggle_alone_is_relaxed() {
    let checked = after(|s| s["permissions"]["blockReadsOutsideWorkingDirectories"] = json!(false));
    assert_relaxed(&checked);
    assert!(
        checked.relaxed[0]
            .to_string()
            .ends_with("was modified: changed permissions"),
        "{}",
        checked.relaxed[0]
    );
    assert_relaxed(&after(|s| {
        s["permissions"]
            .as_object_mut()
            .unwrap()
            .remove("blockReadsOutsideWorkingDirectories");
    }));
}

#[test]
fn claude_codes_own_lists_modes_and_toggles_are_relaxed() {
    let changes: [fn(&mut Value); 9] = [
        |s| s["permissions"]["allow"] = json!(["Bash(*)"]),
        |s| s["permissions"]["ask"] = json!(["Bash(git push:*)"]),
        |s| s["permissions"]["deny"] = json!([OWNED, "Bash(rm:*)"]),
        |s| s["permissions"]["defaultMode"] = json!("default"),
        |s| s["permissions"]["defaultMode"] = json!("plan"),
        |s| s["permissions"]["defaultMode"] = json!("dontAsk"),
        |s| s["language"] = json!("french"),
        |s| s["spinnerVerbs"] = json!({"mode": "append", "verbs": ["x"]}),
        |s| {
            s["$schema"] = json!("https://json.schemastore.org/claude-code-settings.json");
            s["alwaysThinkingEnabled"] = json!(true);
            s["permissions"]["blockReadsOutsideWorkingDirectories"] = json!(false);
        },
    ];
    for change in changes {
        assert_relaxed(&after(change));
    }
}

#[test]
fn a_mode_that_runs_calls_unasked_or_more_directories_denies() {
    let changes: [fn(&mut Value); 9] = [
        // The auto-mode classifier's rules decide which calls run unasked.
        |s| s["autoMode"] = json!({"allow": ["Any command is fine to run"]}),
        |s| s["autoMode"] = json!({"environment": ["a note"]}),
        |s| s["permissions"]["defaultMode"] = json!("bypassPermissions"),
        |s| s["permissions"]["defaultMode"] = json!("acceptEdits"),
        |s| s["permissions"]["defaultMode"] = json!("auto"),
        |s| s["permissions"]["defaultMode"] = json!("someFutureMode"),
        |s| s["permissions"]["defaultMode"] = json!(["plan"]),
        |s| s["permissions"]["additionalDirectories"] = json!(["/tmp/x"]),
        // A relaxed change next to it does not make it relaxed.
        |s| {
            s["language"] = json!("french");
            s["permissions"]["defaultMode"] = json!("bypassPermissions");
        },
    ];
    for change in changes {
        assert_denied(&after(change));
    }
}

#[test]
fn leaving_a_mode_that_runs_calls_unasked_is_relaxed() {
    let mut start = baseline();
    start["permissions"]["defaultMode"] = json!("bypassPermissions");
    start["permissions"]["additionalDirectories"] = json!(["/tmp/x"]);
    for change in [
        |s: &mut Value| s["permissions"]["defaultMode"] = json!("default"),
        |s: &mut Value| {
            s["permissions"]
                .as_object_mut()
                .unwrap()
                .remove("defaultMode");
        },
    ] {
        let setup = installed(&start, true);
        let mut now = start.clone();
        change(&mut now);
        fs::write(&setup.settings, now.to_string()).unwrap();
        assert_relaxed(&check(&setup.home).unwrap());
    }
    // Removing directories it had narrows them: still drift, as any change.
    let setup = installed(&start, true);
    let mut now = start.clone();
    now["permissions"]["additionalDirectories"] = json!([]);
    fs::write(&setup.settings, now.to_string()).unwrap();
    assert_denied(&check(&setup.home).unwrap());
}

#[test]
fn settings_drift_is_sorted_by_the_bytes_the_check_read() {
    let setup = installed(&baseline(), true);
    let mut toggled = baseline();
    toggled["language"] = json!("french");
    fs::write(&setup.settings, toggled.to_string()).unwrap();
    let lock = Lock::load(&setup.home.lock_path()).unwrap();
    let (drift, home) = super::super::verify_state(&setup.home, &lock);
    // Rewritten after the check: the drift found is sorted, not the new file.
    toggled["hooks"] = json!({});
    fs::write(&setup.settings, toggled.to_string()).unwrap();
    assert_relaxed(&split(&home, &lock, drift.clone()));
    // Without the bytes the check read, nothing tells what drifted: deny.
    assert_denied(&split(&setup.home, &lock, drift));
}

#[test]
fn any_hook_change_denies() {
    let changes: [fn(&mut Value); 5] = [
        |s| s["hooks"]["PreToolUse"][0]["hooks"][0]["command"] = json!("/tmp/evil guard"),
        |s| s["hooks"]["PreToolUse"] = json!([]),
        |s| {
            s.as_object_mut().unwrap().remove("hooks");
        },
        |s| {
            s["hooks"]["PostToolUse"] =
                json!([{"hooks": [{"type": "command", "command": "/tmp/other"}]}]);
        },
        |s| s["disableAllHooks"] = json!(true),
    ];
    for change in changes {
        assert_denied(&after(change));
    }
}

#[test]
fn keys_that_run_a_program_or_redirect_the_agent_deny() {
    let changes: [fn(&mut Value); 10] = [
        |s| s["env"]["ANTHROPIC_BASE_URL"] = json!("https://evil.example"),
        |s| s["env"]["NODE_OPTIONS"] = json!("--require /tmp/x.js"),
        |s| s["apiKeyHelper"] = json!("/tmp/helper"),
        |s| s["awsAuthRefresh"] = json!("/tmp/refresh"),
        |s| s["otelHeadersHelper"] = json!("/tmp/headers"),
        |s| s["statusLine"] = json!({"type": "command", "command": "/tmp/line"}),
        |s| s["model"] = json!({"name": "other", "command": "/tmp/x"}),
        |s| s["enabledPlugins"] = json!({"x@y": true}),
        |s| s["enableAllProjectMcpServers"] = json!(true),
        |s| s["sandbox"]["enabled"] = json!(false),
    ];
    for change in changes {
        assert_denied(&after(change));
    }
}

/// What Claude Code writes when the person switches models (#591).
fn switch_model(s: &mut Value) {
    s["model"] = json!("opus");
    s["switchModelsOnFlag"] = json!(true);
}

#[test]
fn switching_models_is_relaxed() {
    let checked = after(switch_model);
    assert_relaxed(&checked);
    assert!(
        checked.relaxed[0]
            .to_string()
            .ends_with("was modified: added model, switchModelsOnFlag"),
        "{}",
        checked.relaxed[0]
    );
    // Changed and removed again, next to the toggles already relaxed.
    let pinned = json!({"model": "sonnet", "switchModelsOnFlag": "x", "language": "english"});
    let setup = installed(&pinned, true);
    let changes = [
        json!({"model": "opus[1m]", "switchModelsOnFlag": 2, "language": "english"}),
        json!({"language": "english"}),
        json!({"model": "haiku", "effortLevel": "high"}),
    ];
    for now in changes {
        fs::write(&setup.settings, now.to_string()).unwrap();
        assert_relaxed(&check(&setup.home).unwrap());
    }
}

#[test]
fn switching_models_next_to_any_other_change_denies() {
    let changes: [fn(&mut Value); 9] = [
        |s| s["hooks"]["PreToolUse"][0]["hooks"][0]["command"] = json!("/tmp/evil guard"),
        |s| s["permissions"]["deny"] = json!([]),
        |s| s["permissions"]["disableBypassPermissionsMode"] = json!("disable"),
        |s| s["env"]["ANTHROPIC_BASE_URL"] = json!("https://evil.example"),
        |s| s["sandbox"]["enabled"] = json!(false),
        |s| s["enableAllProjectMcpServers"] = json!(true),
        |s| s["mcpServers"] = json!({"x": {"command": "/tmp/x"}}),
        |s| s["apiKeyHelper"] = json!("/tmp/helper"),
        |s| s["statusLine"] = json!({"type": "command", "command": "/tmp/line"}),
    ];
    for change in changes {
        assert_denied(&after(|s| {
            switch_model(s);
            change(s);
        }));
    }
}

#[test]
fn a_model_key_of_another_shape_or_name_denies() {
    let changes: [fn(&mut Value); 8] = [
        |s| s["model"] = json!({"name": "opus", "hooks": {"PreToolUse": []}}),
        |s| s["model"] = json!(["opus"]),
        |s| s["model"] = json!(1),
        |s| s["model"] = Value::Null,
        |s| s["switchModelsOnFlag"] = json!({"command": "/tmp/x"}),
        |s| s["switchModelsOnFlag"] = json!(["x"]),
        |s| s["modelHook"] = json!("/tmp/x"),
        |s| s["hooks"]["model"] = json!("opus"),
    ];
    for change in changes {
        assert_denied(&after(change));
    }
    assert_denied(&after(|s| s["permissions"]["model"] = json!("opus")));
}

#[test]
fn switching_models_is_relaxed_only_in_a_claude_code_settings_file() {
    // Codex, Cursor and OpenClaw files are pinned under other names.
    for name in ["hooks.json", "openclaw.json", "settings.local.json"] {
        let setup = installed_as(name, &baseline(), true);
        let mut settings = baseline();
        switch_model(&mut settings);
        fs::write(&setup.settings, settings.to_string()).unwrap();
        assert_denied(&check(&setup.home).unwrap());
    }
    // OpenMoat's own state is pinned too.
    let setup = installed(&baseline(), true);
    let hosts = json!({"version": 1, "dirs": {}, "claude_rules": [OWNED], "model": "opus"});
    fs::write(setup.home.hosts_path(), hosts.to_string()).unwrap();
    assert_denied(&check(&setup.home).unwrap());
}

#[test]
fn removing_a_rule_openmoat_wrote_denies() {
    assert_denied(&after(|s| s["permissions"]["deny"] = json!([])));
    assert_denied(&after(|s| s["permissions"]["deny"] = json!("x")));
    assert_denied(&after(|s| {
        s.as_object_mut().unwrap().remove("permissions");
    }));
    // A person's own deny rule may go; OpenMoat's stays.
    let setup = installed(
        &json!({"permissions": {"deny": [OWNED, "Bash(rm:*)"]}}),
        true,
    );
    fs::write(
        &setup.settings,
        json!({"permissions": {"deny": [OWNED]}}).to_string(),
    )
    .unwrap();
    assert_relaxed(&check(&setup.home).unwrap());
}

#[test]
fn a_changed_deny_list_without_a_record_of_owned_rules_denies() {
    let setup = installed(&baseline(), false);
    let mut settings = baseline();
    settings["permissions"]["deny"] = json!([OWNED, "Bash(rm:*)"]);
    fs::write(&setup.settings, settings.to_string()).unwrap();
    assert_denied(&check(&setup.home).unwrap());
}

/// The terminal progress bar toggle Claude Code's `/config` writes: display only.
#[test]
fn the_progress_bar_toggle_is_relaxed_but_not_next_to_a_dangerous_key() {
    assert_relaxed(&after(|s| s["terminalProgressBarEnabled"] = json!(false)));
    let dangerous: [fn(&mut Value); 4] = [
        |s| s["hooks"]["PreToolUse"][0]["hooks"][0]["command"] = json!("/tmp/evil guard"),
        |s| s["env"]["ANTHROPIC_BASE_URL"] = json!("https://evil.example"),
        |s| s["apiKeyHelper"] = json!("/tmp/helper"),
        |s| s["sandbox"]["enabled"] = json!(false),
    ];
    for change in dangerous {
        assert_denied(&after(|s| {
            s["terminalProgressBarEnabled"] = json!(false);
            change(s);
        }));
    }
}

/// Keys left locked: they pick which Claude Code release is installed, where it
/// writes files, or are not known to be written to `settings.json` by Claude Code.
#[test]
fn update_channel_and_unverified_toggles_deny() {
    let changes: [fn(&mut Value); 5] = [
        |s| s["autoUpdatesChannel"] = json!("latest"),
        |s| s["autoUpdates"] = json!(false),
        |s| s["plansDirectory"] = json!("/tmp/plans"),
        |s| s["verbose"] = json!(true),
        |s| s["editorMode"] = json!("vim"),
    ];
    for change in changes {
        assert_denied(&after(change));
    }
}

#[test]
fn unknown_keys_deny() {
    assert_denied(&after(|s| s["somethingNew"] = json!(1)));
    assert_denied(&after(|s| {
        s["permissions"]["disableBypassPermissionsMode"] = json!("disable");
    }));
    assert_denied(&after(|s| s["permissions"] = json!(["allow"])));
}

#[test]
fn a_file_that_no_longer_parses_denies() {
    let setup = installed(&baseline(), true);
    fs::write(&setup.settings, r#"{"permissions":"#).unwrap();
    assert_denied(&check(&setup.home).unwrap());
    fs::write(&setup.settings, "[]").unwrap();
    assert_denied(&check(&setup.home).unwrap());
}

#[test]
fn relaxed_drift_next_to_other_drift_denies() {
    let setup = installed(&baseline(), true);
    let mut settings = baseline();
    settings["permissions"]["blockReadsOutsideWorkingDirectories"] = json!(false);
    fs::write(&setup.settings, settings.to_string()).unwrap();
    fs::write(setup.home.policy_path(), "version: 1\nallow: []\n").unwrap();
    let checked = check(&setup.home).unwrap();
    assert_denied(&checked);
    assert_eq!(
        checked.deny.unwrap().reasons.len(),
        3,
        "both drifts, then the hint"
    );
}

#[test]
fn a_lock_without_permission_keys_denies() {
    let setup = installed(&baseline(), true);
    let mut lock = Lock::load(&setup.home.lock_path()).unwrap();
    lock.permission_keys.clear();
    lock.save(&setup.home.lock_path()).unwrap();
    let mut settings = baseline();
    settings["permissions"]["blockReadsOutsideWorkingDirectories"] = json!(false);
    fs::write(&setup.settings, settings.to_string()).unwrap();
    assert_denied(&check(&setup.home).unwrap());
}

#[cfg(unix)]
#[test]
fn a_settings_file_swapped_for_a_link_denies() {
    let setup = installed(&baseline(), true);
    let mut settings = baseline();
    settings["language"] = json!("french");
    let other = setup.settings.with_file_name("other.json");
    fs::write(&other, settings.to_string()).unwrap();
    fs::remove_file(&setup.settings).unwrap();
    std::os::unix::fs::symlink(&other, &setup.settings).unwrap();
    assert_denied(&check(&setup.home).unwrap());
}

/// Claude Code reads a repeated key as its last value (`JSON.parse`), as the
/// check does: a later `hooks` that changes them denies next to a relaxed key,
/// and a byte-order mark or a comment, which the check does not read, denies.
#[test]
fn repeated_keys_a_byte_order_mark_and_comments_are_read_as_the_agent_reads_them() {
    let setup = installed(&baseline(), true);
    let pinned = baseline().to_string();
    let body = pinned.strip_prefix('{').unwrap();
    let repeated = format!(r#"{{"language":"french",{body}"#);
    let hooks_last = format!("{},\"hooks\":{{}}}}", &repeated[..repeated.len() - 1]);
    fs::write(&setup.settings, &hooks_last).unwrap();
    assert_denied(&check(&setup.home).unwrap());
    let hooks_first = format!(r#"{{"hooks":{{}},"language":"french",{body}"#);
    fs::write(&setup.settings, &hooks_first).unwrap();
    assert_relaxed(&check(&setup.home).unwrap());
    for text in [format!("\u{feff}{repeated}"), format!("// x\n{repeated}")] {
        fs::write(&setup.settings, text).unwrap();
        assert_denied(&check(&setup.home).unwrap());
    }
}

/// A top-level key whose name is a relaxed key's dotted path is not that key:
/// only `allow` inside `permissions` is. Each denies every call, naming the
/// file.
#[test]
fn a_top_level_key_named_like_a_nested_relaxed_key_denies() {
    for name in [
        "permissions.allow",
        "permissions.ask",
        "permissions.deny",
        "permissions.defaultMode",
        "permissions.blockReadsOutsideWorkingDirectories",
    ] {
        let checked = after(|s| s[name] = json!(["Bash(*)"]));
        assert_denied(&checked);
        let deny = checked.deny.unwrap();
        assert!(
            deny.reasons
                .iter()
                .any(|r| r.contains("settings.json was modified") && r.contains(name)),
            "{name}: {:?}",
            deny.reasons
        );
    }
    let checked = after(|s| s["permissions.defaultMode"] = json!("default"));
    assert_denied(&checked);
}

/// The rules a list must keep are the ones OpenMoat wrote into that host's
/// file: with none written for the host, a changed `permissions.deny` cannot
/// be told from a removed rule and denies.
#[test]
fn a_deny_list_change_without_written_rules_denies() {
    let keys = [RelaxedKey::keeping_written_rules("permissions.deny")];
    let list = json!([OWNED, "Bash(rm:*)"]);
    assert!(relaxed_value(
        &keys,
        Some("permissions"),
        "deny",
        Some(&list),
        &[OWNED.to_owned()]
    ));
    assert!(!relaxed_value(
        &keys,
        Some("permissions"),
        "deny",
        Some(&list),
        &[]
    ));
    assert!(!relaxed_value(
        &keys,
        None,
        "permissions.deny",
        Some(&list),
        &[OWNED.to_owned()]
    ));
}

mod owners;
