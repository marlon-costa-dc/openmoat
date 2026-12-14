//! `moat policy upgrade`: a policy from an older release gains what the new
//! default added, keeps every line its owner changed, and can be put back.

use serde_json::json;

use crate::common::{OK, REVIEW, Sandbox, USAGE, output, text, verdict};
use crate::hosts::dir_of;
use openmoat_hosts::Host;

/// What `moat init` wrote from 0.1.1 to 0.3.0, before it recorded a base.
const V0_3_0: &str = include_str!("../../src/upgrade/default-v0.3.0.yaml");
const DEFAULT: &str = include_str!("../../../openmoat-core/policies/default-v1.yaml");

/// The shipped default with the policy's LF line ends, whatever a Windows checkout made of it.
fn default_lf() -> String {
    DEFAULT.replace("\r\n", "\n")
}

fn policy(sb: &Sandbox) -> String {
    std::fs::read_to_string(sb.home.join(".moat/policy.yaml")).unwrap()
}

/// A home set up by a release before this one: `policy`, no recorded base,
/// re-pinned and the sandbox synced by a person.
fn older_home(policy: &str) -> Sandbox {
    let sb = Sandbox::installed(&[&dir_of(Host::ClaudeCode)]);
    std::fs::write(sb.home.join(".moat/policy.yaml"), policy).unwrap();
    std::fs::remove_file(sb.home.join(".moat/policy.base.yaml")).unwrap();
    sb.accept_policy();
    let out = sb.moat_as_person(&["sandbox", "sync"]);
    assert_eq!(out.status.code(), Some(OK), "{}", text(&out));
    intact(&sb);
    sb
}

fn intact(sb: &Sandbox) {
    let doctor = sb.moat(&["doctor"]);
    assert!(text(&doctor).contains("all intact"), "{}", text(&doctor));
}

fn web_search(sb: &Sandbox) -> String {
    let proj = sb.project();
    let payload = json!({
        "session_id": "s1", "cwd": proj.to_string_lossy(), "hook_event_name": "PreToolUse",
        "tool_name": "WebSearch", "tool_input": {"query": "serde rename_all"}, "tool_use_id": "t1"
    });
    verdict(&sb.guard(Host::ClaudeCode.id(), &payload.to_string()))
}

/// Exit code of `moat policy check` for writing a `.git` below the project root.
fn nested_git_write(sb: &Sandbox) -> Option<i32> {
    let proj = sb.project();
    let target = proj.join("vendor/lib/.git/config");
    let (proj, target) = (proj.to_string_lossy(), target.to_string_lossy());
    let args = [
        "policy",
        "check",
        &target,
        "--kind",
        "fs-write",
        "--project",
        &proj,
    ];
    sb.moat(&args).status.code()
}

#[test]
fn a_new_policy_records_its_base_and_has_nothing_to_upgrade() {
    let sb = Sandbox::installed(&[&dir_of(Host::ClaudeCode)]);
    let base = std::fs::read_to_string(sb.home.join(".moat/policy.base.yaml")).unwrap();
    assert_eq!(base, DEFAULT);
    let out = sb.moat(&["policy", "upgrade", "--dry-run"]);
    assert_eq!(out.status.code(), Some(OK), "{}", text(&out));
    assert!(text(&out).contains("has every change"), "{}", text(&out));
}

/// The default before `unattended: review` (ADR-134), as the previous release
/// wrote it and recorded it as the base.
fn before_unattended_review() -> String {
    let before = default_lf().replace("\nunattended: review\n", "\n");
    assert_ne!(
        before,
        default_lf(),
        "the default holds `unattended: review`"
    );
    before
}

/// A policy from the release before offers `unattended: review` as a new
/// protection, with no widening and no `--accept-widening`; once applied, a
/// deferred call in a mode that asks no one is a deny that says how to
/// approve it.
#[test]
fn upgrade_offers_unattended_review_as_a_protection() {
    let sb = Sandbox::installed(&[&dir_of(Host::ClaudeCode)]);
    let before = before_unattended_review();
    std::fs::write(sb.home.join(".moat/policy.yaml"), &before).unwrap();
    std::fs::write(sb.home.join(".moat/policy.base.yaml"), &before).unwrap();
    sb.accept_policy();
    let bypass = || {
        let payload = json!({
            "session_id": "s1", "cwd": sb.project().to_string_lossy(),
            "hook_event_name": "PreToolUse", "tool_name": "Bash",
            "tool_input": {"command": "npm install left-pad"}, "tool_use_id": "t1",
            "permission_mode": "bypassPermissions",
        });
        verdict(&sb.guard(Host::ClaudeCode.id(), &payload.to_string()))
    };
    // before the upgrade the call is left to Claude Code, which in
    // `bypassPermissions` runs it unasked
    assert_eq!(bypass(), "defer");

    let out = sb.moat(&["policy", "upgrade", "--dry-run"]);
    let shown = text(&out);
    assert_eq!(out.status.code(), Some(OK), "{shown}");
    assert!(shown.contains("  New protections\n"), "{shown}");
    assert!(shown.contains("`unattended: review`"), "{shown}");
    assert!(!shown.contains("widens your policy"), "{shown}");

    let out = sb.moat_as_person(&["policy", "upgrade", "--yes"]);
    assert_eq!(out.status.code(), Some(OK), "{}", text(&out));
    assert_eq!(policy(&sb), default_lf());
    assert_eq!(bypass(), "deny");
}

/// The changes are shown grouped by what they do; `--diff`, or `d` at the
/// question, shows the full diff, and the question's default stays no.
#[test]
fn the_changes_are_grouped_and_d_shows_the_diff() {
    let sb = older_home(V0_3_0);
    let out = sb.moat(&["policy", "upgrade", "--dry-run"]);
    let shown = text(&out);
    assert_eq!(out.status.code(), Some(OK), "{shown}");
    // The changes grow with every later default; the two 0.4.0 additions must be among them.
    assert!(
        shown.contains("has new default rules for your policy"),
        "{shown}"
    );
    assert!(shown.contains("  New protections\n"), "{shown}");
    assert!(shown.contains("· `defaults:` changed"), "{shown}");
    assert!(
        shown.contains("+ `project-fs` no longer allows "),
        "{shown}"
    );
    assert!(shown.contains("comment and wording update"), "{shown}");
    assert!(shown.contains("OpenMoat 0.3.0 default"), "{shown}");
    // The summary, not the diff, unless asked for.
    assert!(!shown.contains("+  web.search: allow"), "{shown}");
    let out = sb.moat(&["policy", "upgrade", "--dry-run", "--diff"]);
    let shown = text(&out);
    assert!(shown.contains("+  web.search: allow"), "{shown}");
    assert!(shown.contains(r#""!${project}/**/.git/**""#), "{shown}");

    // `d` shows the full diff and asks again; an empty answer is still no.
    // 0.3.0 → this default widens, so the question comes only with
    // `--accept-widening` (ADR-111).
    let mut person = sb.command();
    person
        .env("MOAT_ASSUME_TTY", "1")
        .args(["policy", "upgrade", "--accept-widening"]);
    let out = output(&mut person, Some("d\n\n"));
    let shown = text(&out);
    assert_eq!(
        shown.matches("Apply these changes? [y/N/d]").count(),
        2,
        "{shown}"
    );
    assert!(shown.contains("+  web.search: allow"), "{shown}");
    assert!(shown.contains("the policy was not changed"), "{shown}");
    assert_eq!(policy(&sb), V0_3_0);
}

#[test]
fn a_0_3_0_policy_gains_the_new_defaults_and_undo_restores_it() {
    let sb = older_home(V0_3_0);
    assert_eq!(web_search(&sb), "ask");
    assert_eq!(nested_git_write(&sb), Some(OK));

    // No terminal: nothing changes, `--yes` or not.
    let out = sb.moat(&["policy", "upgrade", "--yes"]);
    assert_eq!(out.status.code(), Some(USAGE), "{}", text(&out));
    assert!(
        text(&out).contains("must be run by a person"),
        "{}",
        text(&out)
    );
    assert_eq!(policy(&sb), V0_3_0);
    let out = sb.moat_as_person(&["policy", "upgrade"]);
    assert!(
        text(&out).contains("the policy was not changed"),
        "{}",
        text(&out)
    );
    assert_eq!(policy(&sb), V0_3_0);

    // The quiet default (ADR-025) leaves calls to the agent that 0.3.0 held
    // for review: a widening, listed case by case and applied only with
    // `--accept-widening` (ADR-111).
    let out = sb.moat_as_person(&["policy", "upgrade", "--yes"]);
    assert_eq!(out.status.code(), Some(REVIEW), "{}", text(&out));
    let shown = text(&out);
    assert!(
        shown.contains("This upgrade widens your policy:"),
        "{shown}"
    );
    assert!(shown.contains("--accept-widening"), "{shown}");
    assert_eq!(policy(&sb), V0_3_0);

    let out = sb.moat_as_person(&["policy", "upgrade", "--yes", "--accept-widening"]);
    assert_eq!(out.status.code(), Some(OK), "{}", text(&out));
    assert!(
        text(&out).contains("openmoat policy upgrade --undo"),
        "{}",
        text(&out)
    );
    // The sandbox sync it used to ask the person for is done, with its checks.
    assert!(
        text(&out).contains("✔ Agents' sandboxes "),
        "{}",
        text(&out)
    );
    assert!(
        !text(&out).contains("run `openmoat sandbox sync`"),
        "{}",
        text(&out)
    );
    assert_eq!(policy(&sb), default_lf());
    intact(&sb);
    let sync = sb.moat_as_person(&["sandbox", "sync"]);
    assert!(
        !text(&sync).contains("(sandbox updated)"),
        "the upgrade left nothing to sync: {}",
        text(&sync)
    );
    assert_eq!(web_search(&sb), "allow");
    assert_eq!(nested_git_write(&sb), Some(REVIEW));

    let out = sb.moat(&["policy", "upgrade", "--undo", "--yes"]);
    assert_eq!(out.status.code(), Some(USAGE), "{}", text(&out));
    let out = sb.moat_as_person(&["policy", "upgrade", "--undo", "--yes"]);
    assert_eq!(out.status.code(), Some(OK), "{}", text(&out));
    assert_eq!(policy(&sb).as_bytes(), V0_3_0.as_bytes());
    assert!(!sb.home.join(".moat/policy.base.yaml").exists());
    intact(&sb);
    let out = sb.moat_as_person(&["policy", "upgrade", "--undo", "--yes"]);
    assert!(text(&out).contains("no upgrade to undo"), "{}", text(&out));
}

#[test]
fn the_owners_changes_are_kept_and_a_conflicting_change_is_listed() {
    let fs_write = r#"fs.write: ["${project}/**", "!${project}/.git/**", "!${project}/.moat/**"]"#;
    let mine = r#"fs.write: ["${project}/**", "!${project}/.git/**", "!${project}/.moat/**", "!${project}/keys/**"]"#;
    let rule = "  - id: my-rule\n    shell: [\"make deploy\"]\n";
    // The 0.3.0 default names the list `ask:`, which the upgrade also renames.
    let edited = V0_3_0
        .replace(fs_write, mine)
        .replace("ask:\n", &format!("ask:\n{rule}"));
    assert_ne!(edited, V0_3_0);
    let sb = older_home(&edited);

    let out = sb.moat(&["policy", "upgrade", "--dry-run"]);
    let shown = text(&out);
    assert!(
        shown.contains("has new default rules for your policy"),
        "{shown}"
    );
    assert!(
        shown.contains("Not applied: you changed the policy at line"),
        "{shown}"
    );

    let out = sb.moat_as_person(&["policy", "upgrade", "--yes", "--accept-widening"]);
    assert_eq!(out.status.code(), Some(OK), "{}", text(&out));
    let upgraded = policy(&sb);
    assert!(
        upgraded.contains(mine) && upgraded.contains(rule),
        "{upgraded}"
    );
    assert!(upgraded.contains("web.search: allow"), "{upgraded}");
    intact(&sb);

    // The change left out is listed again, and nothing else is offered.
    let out = sb.moat(&["policy", "upgrade", "--dry-run"]);
    let shown = text(&out);
    assert!(!shown.contains("has new default rules"), "{shown}");
    assert!(shown.contains("Not applied"), "{shown}");
}

#[test]
fn a_policy_not_made_from_the_default_is_left_alone() {
    let own = "version: 1\ndefaults:\n  \"*\": review\n";
    let sb = older_home(own);
    let out = sb.moat_as_person(&["policy", "upgrade", "--yes"]);
    assert_eq!(out.status.code(), Some(OK), "{}", text(&out));
    assert!(
        text(&out).contains("not made from OpenMoat's default"),
        "{}",
        text(&out)
    );
    assert_eq!(policy(&sb), own);
}

/// ADR-053: a policy that still says `ask` decides as before, `policy lint`
/// names the old name, and `policy upgrade` renames it, also in a policy not
/// made from the default; a file with both `ask:` and `review:` is refused.
#[test]
fn the_old_name_ask_is_warned_about_and_renamed_by_upgrade() {
    let own = "version: 1\ndefaults:\n  \"*\": ask # strict\nask:\n  - id: deploy\n    \
               shell: [\"make deploy\"]\n";
    let sb = older_home(own);
    let out = sb.moat(&["policy", "lint"]);
    assert_eq!(out.status.code(), Some(OK), "{}", text(&out));
    assert!(
        text(&out).contains("`ask:` is the old name of `review:`")
            && text(&out).contains("`ask` is the old name of the `review` verdict")
            // the third: `deploy` has no `title` (ADR-059)
            && text(&out).contains("3 warnings"),
        "{}",
        text(&out)
    );

    let out = sb.moat(&["policy", "upgrade", "--dry-run"]);
    let shown = text(&out);
    assert!(shown.contains("renames a word in your policy"), "{shown}");
    assert!(
        shown.contains("  Renamed\n    ~ `ask` is now `review` (same behaviour)"),
        "{shown}"
    );
    // The rename only: nothing else is named.
    assert!(!shown.contains("New protections"), "{shown}");
    assert!(!shown.contains("Other changes"), "{shown}");
    let out = sb.moat(&["policy", "upgrade", "--dry-run", "--diff"]);
    let shown = text(&out);
    assert!(
        shown.contains("-ask:") && shown.contains("+review:"),
        "{shown}"
    );
    assert_eq!(policy(&sb), own);

    let out = sb.moat_as_person(&["policy", "upgrade", "--yes"]);
    assert_eq!(out.status.code(), Some(OK), "{}", text(&out));
    assert_eq!(policy(&sb), own.replace("ask", "review"));
    intact(&sb);
    let out = sb.moat(&["policy", "lint"]);
    assert!(!text(&out).contains("old name"), "{}", text(&out));
    let out = sb.moat(&["policy", "upgrade", "--dry-run"]);
    assert!(!text(&out).contains("rename"), "{}", text(&out));

    let both = sb.home.join("both.yaml");
    std::fs::write(
        &both,
        format!("{own}review:\n  - id: x\n    shell: [\"x\"]\n"),
    )
    .unwrap();
    let out = sb.moat(&["policy", "lint", &both.to_string_lossy()]);
    assert_eq!(out.status.code(), Some(USAGE), "{}", text(&out));
    assert!(
        text(&out).contains("both `ask:` and `review:`"),
        "{}",
        text(&out)
    );
}

#[test]
fn init_doctor_and_the_home_screen_offer_an_available_update() {
    let sb = older_home(V0_3_0);
    let update = "changes from the OpenMoat";
    let out = sb.moat(&["doctor"]);
    assert_eq!(out.status.code(), Some(OK), "{}", text(&out));
    let shown = crate::common::squash(&text(&out));
    assert!(
        shown.contains("! Policy ")
            && shown.contains(update)
            && shown.contains("to review → openmoat policy upgrade"),
        "{shown}"
    );
    let out = sb.moat(&["init", "--yes"]);
    assert!(
        text(&out).contains("Review the new default rules (")
            && text(&out).contains(update)
            && text(&out).contains("): openmoat policy upgrade"),
        "{}",
        text(&out)
    );

    let out = sb.moat(&[]);
    let shown = text(&out);
    assert!(
        shown.contains("Policy update available: ") && shown.contains(update),
        "{shown}"
    );
    assert!(shown.contains("`openmoat policy upgrade`") && !shown.contains("Nothing needs you"));
    assert_eq!(policy(&sb), V0_3_0);

    // 0.3.0 → this default widens (calls 0.3.0 held for review now defer):
    // the home screen shows the cases and refuses, as `policy upgrade` does
    // without `--accept-widening` (ADR-111); it never asks to apply them.
    let out = output(sb.command().env("MOAT_ASSUME_TTY", "1"), Some("y\ny\n"));
    let shown = text(&out);
    assert_eq!(out.status.code(), Some(REVIEW), "{shown}");
    assert!(
        shown.contains("See the changes? [y/N]")
            && shown.contains("This upgrade widens your policy:")
            && shown.contains("openmoat policy upgrade --accept-widening")
            && !shown.contains("Apply these changes? [y/N/d]"),
        "{shown}"
    );
    assert_eq!(policy(&sb), V0_3_0);

    let out = sb.moat_as_person(&["policy", "upgrade", "--yes", "--accept-widening"]);
    assert_eq!(out.status.code(), Some(OK), "{}", text(&out));
    assert!(text(&out).contains("✔ Policy upgraded"), "{}", text(&out));
    assert_eq!(policy(&sb), default_lf());
    assert!(text(&sb.moat(&[])).contains("Nothing needs you."));
}

/// Exit code of `moat policy check` for writing `path`, from the project.
fn write_check(sb: &Sandbox, path: &std::path::Path) -> Option<i32> {
    let proj = sb.project();
    let (path, proj) = (path.to_string_lossy(), proj.to_string_lossy());
    let args = [
        "policy", "check", &path, "--kind", "fs-write", "--cwd", &proj,
    ];
    sb.moat(&args).status.code()
}

/// What `moat allow --dir` wrote before directory grants: the `.git` paths and
/// `.vscode/tasks.json` of its day copied in, for each spelling of the directory.
fn old_dir_rule(spellings: &[String]) -> String {
    let quoted = |paths: Vec<String>| {
        let list: Vec<String> = paths.iter().map(|p| format!("\"{p}\"")).collect();
        list.join(", ")
    };
    let tree: Vec<String> = spellings
        .iter()
        .flat_map(|d| [d.clone(), format!("{d}/**")])
        .collect();
    let left_out = spellings.iter().flat_map(|d| {
        [".git/**", "**/.git/**", "**/.vscode/tasks.json"].map(|p| format!("!{d}/{p}"))
    });
    format!(
        "version: 1\nallow:\n- id: approved-1\n  reason: approved with `moat allow --dir` on \
         2026-10-15 09:12\n  fs.read: [{}]\n  fs.write: [{}]\n",
        quoted(tree.clone()),
        quoted(tree.into_iter().chain(left_out).collect())
    )
}

/// A directory allowed by an earlier release kept the protections of its day;
/// `doctor` says so, and `policy upgrade` turns it into a grant that follows the policy.
#[test]
fn an_old_dir_grant_is_brought_up_to_date() {
    let sb = Sandbox::installed(&[&dir_of(Host::ClaudeCode)]);
    let shared = sb.home.join("work/shared");
    std::fs::create_dir_all(&shared).unwrap();
    let written = shared.to_string_lossy().replace('\\', "/");
    let real = std::fs::canonicalize(&shared).unwrap();
    let real = real.to_string_lossy().replace('\\', "/");
    let real = real.strip_prefix("//?/").unwrap_or(&real).to_owned();
    let mut spellings = vec![written];
    if real != spellings[0] {
        spellings.push(real);
    }
    let overlay = sb.home.join(".moat/policy.d/approved.yaml");
    std::fs::write(&overlay, old_dir_rule(&spellings)).unwrap();
    sb.accept_policy();
    let settings = shared.join(".vscode/settings.json");
    assert_eq!(
        write_check(&sb, &settings),
        Some(OK),
        "the old rule allows what the policy added since"
    );
    assert_eq!(
        write_check(&sb, &shared.join(".vscode/tasks.json")),
        Some(REVIEW)
    );
    let doctor = crate::common::squash(&text(&sb.moat(&["doctor"])));
    assert!(
        doctor.contains("1 directory grant from an earlier release to review"),
        "{doctor}"
    );

    let out = sb.moat(&["policy", "upgrade", "--dry-run"]);
    let shown = text(&out);
    assert!(
        shown.contains("Directory grants") && shown.contains("`approved-1`"),
        "{shown}"
    );
    let out = sb.moat_as_person(&["policy", "upgrade", "--yes"]);
    let shown = text(&out);
    assert_eq!(out.status.code(), Some(OK), "{shown}");
    assert!(
        shown.contains("1 directory grant brought up to date"),
        "{shown}"
    );
    assert!(
        !shown.contains("✔ Policy upgraded"),
        "the policy itself had nothing: {shown}"
    );

    let rules = std::fs::read_to_string(&overlay).unwrap();
    assert!(
        rules.contains("dirs:") && !rules.contains("tasks.json"),
        "{rules}"
    );
    assert_eq!(write_check(&sb, &settings), Some(REVIEW));
    assert_eq!(
        write_check(&sb, &shared.join(".vscode/tasks.json")),
        Some(REVIEW)
    );
    assert_eq!(write_check(&sb, &shared.join("notes.md")), Some(OK));
    intact(&sb);
    let doctor = text(&sb.moat(&["doctor"]));
    assert!(!doctor.contains("directory grant"), "{doctor}");
}
