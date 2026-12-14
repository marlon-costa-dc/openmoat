use super::*;

const BEFORE: &str = "version: 1
# Deny rules come first.
deny:
  - id: secrets-paths
    reason: secret material
    fs.read: [\"~/.ssh/**\"]
allow:
  - id: dev-readonly
    reason: read-only tools
    shell: [\"git status\"]
  - id: project-fs
    fs.write: [\"${project}/**\"]
ask:
  - id: runs-later
    reason: runs later
    fs.write: [\"${project}/.git/hooks/**\"]
";

/// A new rule, a pattern added to a deny rule, one added to an allow rule, an
/// exception added to an allow rule, a reworded comment, and the rename.
const AFTER: &str = "version: 1
# Deny rules come first, then allow, then review.
deny:
  - id: secrets-paths
    reason: secret material
    fs.read: [\"~/.ssh/**\", \"~/.cline/data/secrets.json\"]
  - id: card-egress
    reason: sends a payment card number to a host off this machine
    net: [\"cards.example\"]
allow:
  - id: dev-readonly
    reason: read-only tools
    shell: [\"git status\", \"git config user.name\"]
  - id: project-fs
    fs.write: [\"${project}/**\", \"!${project}/**/.git/**\"]
review:
  - id: runs-later
    reason: runs later
    fs.write: [\"${project}/.git/hooks/**\"]
";

fn change(yours: &str, default: &str) -> Change {
    Change {
        clean: true,
        line: 1,
        yours: yours.to_owned(),
        default: default.to_owned(),
    }
}

/// The stretches the merge would apply for [`AFTER`]: one comment, three of code.
fn changes() -> Vec<Change> {
    vec![
        change(
            "# Deny rules come first.\n",
            "# Deny rules come first, then allow, then review.\n",
        ),
        change(
            "    fs.read: [\"~/.ssh/**\"]\n",
            "    fs.read: [\"~/.ssh/**\", \"~/.cline/data/secrets.json\"]\n  - id: card-egress\n",
        ),
        change(
            "    shell: [\"git status\"]\n",
            "    shell: [\"git status\", \"git config user.name\"]\n",
        ),
        change(
            "    fs.write: [\"${project}/**\"]\n",
            "    fs.write: [\"${project}/**\", \"!${project}/**/.git/**\"]\n",
        ),
    ]
}

#[test]
fn each_change_is_grouped_by_what_it_does() {
    let changes = changes();
    let applied: Vec<&Change> = changes.iter().collect();
    let summary = summarise(BEFORE, AFTER, &applied, true);
    assert_eq!(
        summary,
        Summary {
            protections: vec![
                "Denied: sends a payment card number to a host off this machine (`card-egress`)"
                    .to_owned(),
                "`project-fs` no longer allows `${project}/**/.git/**`".to_owned(),
                "`secrets-paths` now also denies `~/.cline/data/secrets.json`".to_owned(),
            ],
            fewer: vec!["`dev-readonly` now also allows `git config user.name`".to_owned()],
            renamed: true,
            wording: 1,
            folded: 0,
            dir_grants: Vec::new(),
            other: Vec::new(),
            unexplained: 0,
        }
    );
    let mut shown = Vec::new();
    summary.write(&mut shown).unwrap();
    let shown = String::from_utf8(shown).unwrap();
    println!("{shown}");
    assert_eq!(
        shown,
        "  New protections
    + Denied: sends a payment card number to a host off this machine (`card-egress`)
    + `project-fs` no longer allows `${project}/**/.git/**`
    + `secrets-paths` now also denies `~/.cline/data/secrets.json`
  Fewer interruptions
    − `dev-readonly` now also allows `git config user.name`
  Renamed
    ~ `ask` is now `review` (same behaviour)
  + 1 comment and wording update
"
    );
}

#[test]
fn a_removed_pattern_and_a_reworded_reason_are_told_apart() {
    let after = BEFORE
        .replace("[\"~/.ssh/**\"]", "[]\n    fs.write: [\"~/.ssh/**\"]")
        .replace(
            "reason: runs later",
            "reason: runs later, outside any sandbox",
        );
    let changes = [change("a\n", "b\n"), change("c\n", "d\n")];
    let applied: Vec<&Change> = changes.iter().collect();
    let summary = summarise(BEFORE, &after, &applied, false);
    assert_eq!(
        summary.fewer,
        ["`secrets-paths` no longer denies `~/.ssh/**`"],
        "{summary:?}"
    );
    assert_eq!(
        summary.protections,
        ["`secrets-paths` now also denies `~/.ssh/**`"],
        "a read rule became a write rule: {summary:?}"
    );
    assert_eq!(summary.wording, 1, "{summary:?}");
}

/// ADR-059: the titles an upgrade adds change the words shown, nothing decided;
/// a new rule is named by its title.
#[test]
fn a_title_added_is_a_wording_update_and_names_a_new_rule() {
    let after = BEFORE.replace(
        "    reason: secret material\n",
        "    reason: secret material\n    title: reading your keys\n    why: they cannot be taken back\n",
    );
    let changes = [change("a\n", "b\n")];
    let applied: Vec<&Change> = changes.iter().collect();
    let summary = summarise(BEFORE, &after, &applied, false);
    assert_eq!(summary.wording, 1, "{summary:?}");
    assert_eq!(summary.unexplained, 0, "{summary:?}");
    assert!(
        summary.protections.is_empty() && summary.other.is_empty(),
        "{summary:?}"
    );

    let titled = AFTER.replace(
        "    reason: sends a payment card number to a host off this machine\n",
        "    reason: r\n    title: sending a payment card number off this machine\n",
    );
    let summary = summarise(BEFORE, &titled, &[], false);
    assert!(
        summary.protections.contains(
            &"Denied: sending a payment card number off this machine (`card-egress`)".to_owned()
        ),
        "{summary:?}"
    );
}

#[test]
fn a_change_it_cannot_name_is_counted_for_d_to_show() {
    // The same patterns in another order: the policy decides the same.
    let after = BEFORE.replace(
        "    reason: read-only tools\n    shell: [\"git status\"]\n",
        "    shell: [\"git status\"]\n    reason: read-only tools\n",
    );
    let changes = [change("    reason: x\n", "    shell: x\n")];
    let applied: Vec<&Change> = changes.iter().collect();
    let summary = summarise(BEFORE, &after, &applied, false);
    assert_eq!(summary.unexplained, 1, "{summary:?}");
    let mut shown = Vec::new();
    summary.write(&mut shown).unwrap();
    assert_eq!(
        String::from_utf8(shown).unwrap(),
        "  Other changes: 1 (d to see)\n"
    );
    // A policy that does not read is never described as more than that.
    let summary = summarise(BEFORE, "version: [", &applied, false);
    assert_eq!(summary.unexplained, 1, "{summary:?}");
    assert!(summary.protections.is_empty() && summary.fewer.is_empty());
}

#[test]
fn a_section_besides_the_rules_is_named() {
    let after = format!("{BEFORE}executables:\n  git: [\"/usr/bin/git\"]\n");
    let changes = [change("", "executables:\n")];
    let applied: Vec<&Change> = changes.iter().collect();
    let summary = summarise(BEFORE, &after, &applied, false);
    assert_eq!(summary.other, ["`executables:` changed"], "{summary:?}");
    assert_eq!(summary.unexplained, 0);
}

/// `unattended: review` arriving from the default is a new protection, named
/// as one (ADR-134); going back to `defer` is not.
#[test]
fn unattended_review_is_named_a_new_protection() {
    let after = format!("{BEFORE}unattended: review\n");
    let changes = [change("", "unattended: review\n")];
    let applied: Vec<&Change> = changes.iter().collect();
    let summary = summarise(BEFORE, &after, &applied, false);
    assert_eq!(summary.protections, [UNATTENDED_REVIEW], "{summary:?}");
    assert!(summary.other.is_empty(), "{summary:?}");

    let back = format!("{BEFORE}unattended: defer\n");
    let changes = [change("unattended: review\n", "unattended: defer\n")];
    let applied: Vec<&Change> = changes.iter().collect();
    let summary = summarise(&after, &back, &applied, false);
    assert_eq!(summary.other, ["`unattended:` changed"], "{summary:?}");
}

/// `hooks.foreign: hold` arriving from the default is a new protection, named
/// as one (ADR-138); going back to `warn` is not.
#[test]
fn foreign_hold_is_named_a_new_protection() {
    let after = format!("{BEFORE}hooks:\n  foreign: hold\n");
    let changes = [change("", "hooks:\n  foreign: hold\n")];
    let applied: Vec<&Change> = changes.iter().collect();
    let summary = summarise(BEFORE, &after, &applied, false);
    assert_eq!(summary.protections, [FOREIGN_HOLD], "{summary:?}");
    assert!(summary.other.is_empty(), "{summary:?}");

    let back = format!("{BEFORE}hooks:\n  foreign: warn\n");
    let changes = [change(
        "hooks:\n  foreign: hold\n",
        "hooks:\n  foreign: warn\n",
    )];
    let applied: Vec<&Change> = changes.iter().collect();
    let summary = summarise(&after, &back, &applied, false);
    assert_eq!(summary.other, ["`hooks:` changed"], "{summary:?}");
}

/// The OpenMoat 0.3.0 default upgraded to this release's: what a person who
/// set up OpenMoat then is shown.
#[test]
fn the_0_3_0_default_upgraded_to_this_release() {
    let dir = tempfile::tempdir().unwrap();
    let home = crate::home::Home::at(dir.path().join("state"));
    std::fs::create_dir_all(home.root()).unwrap();
    let v0_3_0 = include_str!("../../../../upgrade/default-v0.3.0.yaml");
    std::fs::write(home.policy_path(), v0_3_0).unwrap();
    let plan = crate::upgrade::Plan::for_home(&home).unwrap();
    let applied: Vec<&Change> = plan.merge.applied().collect();
    let summary = summarise(&plan.current, &plan.merge.text, &applied, plan.renamed);
    let mut shown = Vec::new();
    summary.write(&mut shown).unwrap();
    let shown = String::from_utf8(shown).unwrap();
    println!("{shown}");
    assert!(summary.renamed, "{shown}");
    assert!(
        summary
            .protections
            .iter()
            .any(|l| l.contains("(`card-egress`)")),
        "{shown}"
    );
    assert!(
        summary.fewer.iter().any(|l| l.contains("web.search")) || shown.contains("defaults"),
        "the 0.4.0 `web.search: allow` default is named: {shown}"
    );
}

/// The 0.16.0 default's lines that 0.17.0 replaced: `runs-later` and
/// `project-fs` named `.vscode/tasks.json` alone, where 0.17.0 names all of `.vscode/`.
const V0_16_RUNS_LATER: (&str, &str) = (
    "      \"**/.vscode/**\", \"**/.vscode\", \"**/*.code-workspace\", ",
    "      \"**/.vscode/tasks.json\", ",
);
const V0_16_PROJECT_FS: (&str, &str) = (
    "      \"!${project}/**/.vscode/**\", \"!${project}/**/.vscode\", \"!${project}/**/*.code-workspace\",\n",
    "      \"!${project}/**/.vscode/tasks.json\",\n",
);

/// 0.16.0 → 0.17.0 as the maintainer met it: `.vscode/tasks.json` went into
/// `.vscode/**`, so it still needs review; nothing interrupts less.
#[test]
fn a_pattern_folded_into_a_broader_one_is_not_fewer_interruptions() {
    let after = openmoat_core::DEFAULT_POLICY.replace("\r\n", "\n");
    let before =
        [V0_16_RUNS_LATER, V0_16_PROJECT_FS]
            .iter()
            .fold(after.clone(), |text, (now, then)| {
                assert!(
                    text.contains(now),
                    "the 0.17.0 line is in the default: {now}"
                );
                text.replacen(now, then, 1)
            });
    let summary = summarise(&before, &after, &[], false);
    assert!(summary.fewer.is_empty(), "{summary:?}");
    assert_eq!(summary.folded, 2, "{summary:?}");
    assert!(
        summary
            .protections
            .iter()
            .any(|l| l.starts_with("`runs-later` now also holds") && l.contains("`**/.vscode/**`")),
        "{summary:?}"
    );
    assert!(
        summary
            .protections
            .iter()
            .any(|l| l.starts_with("`project-fs` no longer allows")),
        "{summary:?}"
    );
    let mut shown = Vec::new();
    summary.write(&mut shown).unwrap();
    let shown = String::from_utf8(shown).unwrap();
    assert!(!shown.contains("Fewer interruptions"), "{shown}");
    assert!(
        shown.contains("  + 2 narrow patterns now matched by a broader one\n"),
        "{shown}"
    );
}

/// A pattern taken out with nothing as broad left still interrupts less, in a
/// review group and as an exclusion of an allow group alike.
#[test]
fn a_removal_nothing_covers_is_still_fewer_interruptions() {
    let narrowed = BEFORE.replace(
        "    fs.write: [\"${project}/.git/hooks/**\"]",
        "    fs.write: [\"${project}/.git/hooks/pre-commit\"]",
    );
    let summary = summarise(BEFORE, &narrowed, &[], false);
    assert_eq!(
        summary.fewer,
        ["`runs-later` no longer holds for review `${project}/.git/hooks/**`"],
        "{summary:?}"
    );
    assert_eq!(summary.folded, 0, "{summary:?}");

    // `!` exclusions of `project-fs`: one folded into a broader one, one dropped
    let wider = AFTER.replace(
        "[\"${project}/**\", \"!${project}/**/.git/**\"]",
        "[\"${project}/**\", \"!${project}/**/.git/**\", \"!${project}/**/.vscode/tasks.json\", \"!${project}/.env\"]",
    );
    let broader = AFTER.replace(
        "[\"${project}/**\", \"!${project}/**/.git/**\"]",
        "[\"${project}/**\", \"!${project}/**/.git/**\", \"!${project}/**/.vscode/**\"]",
    );
    let summary = summarise(&wider, &broader, &[], false);
    assert_eq!(summary.folded, 1, "{summary:?}");
    assert_eq!(
        summary.fewer,
        ["`project-fs` now also allows `${project}/.env`"],
        "{summary:?}"
    );
    assert_eq!(
        summary.protections,
        ["`project-fs` no longer allows `${project}/**/.vscode/**`"],
        "{summary:?}"
    );
}

/// 0.26.0 → 0.27.0 as the maintainer met it: 15 `kernel-self` lines gained
/// `team` in their `{…}` list. That is one broadening, shown once under "New
/// protections", never as 15 patterns no longer denied.
#[test]
fn a_list_that_gained_an_entry_is_one_broadening_not_a_removal() {
    let v0_26_0 = include_str!("default-v0.26.0.yaml").replace("\r\n", "\n");
    let after = openmoat_core::DEFAULT_POLICY.replace("\r\n", "\n");
    let summary = summarise(&v0_26_0, &after, &[], false);
    let mut shown = Vec::new();
    summary.write(&mut shown).unwrap();
    let shown = String::from_utf8(shown).unwrap();
    println!("{shown}");
    assert!(
        summary.fewer.iter().all(|l| !l.contains("kernel-self")),
        "{shown}"
    );
    assert!(!shown.contains("no longer denies"), "{shown}");
    assert!(
        summary
            .protections
            .contains(&"`kernel-self`: 15 patterns now also cover `team`".to_owned()),
        "{shown}"
    );
    // The two `team join|update|leave` lines and the two for remote MCP
    // tokens (`~/.moat/mcp-remote/`) are new, not broadenings.
    assert!(
        summary
            .protections
            .contains(&"`kernel-self` now also denies 4 patterns".to_owned()),
        "{shown}"
    );
}

/// A true removal stays one, beside a broadening in the same group; a
/// broadened allow pattern and a broadened exception go where they lead.
#[test]
fn a_removal_beside_a_broadening_is_still_named() {
    let before = "version: 1
deny:
  - id: self
    shell: [\"x {allow,trust}*\", \"y {a,b}*\", \"z *\"]
allow:
  - id: tools
    shell: [\"git {status,log}\"]
    fs.write: [\"${project}/**\", \"!${project}/{.git}/**\"]
";
    let after = "version: 1
deny:
  - id: self
    shell: [\"x {allow,team,trust}*\", \"y {a,c}*\"]
allow:
  - id: tools
    shell: [\"git {status,log,diff}\"]
    fs.write: [\"${project}/**\", \"!${project}/{.git,.vscode}/**\"]
";
    let summary = summarise(before, after, &[], false);
    assert_eq!(
        summary.protections,
        [
            "`self`: 1 pattern now also covers `team`",
            "`self` now also denies `y {a,c}*`",
            "`tools`: 1 exception now also covers `.vscode`",
        ],
        "{summary:?}"
    );
    assert_eq!(
        summary.fewer,
        [
            "`self` no longer denies `y {a,b}*`, `z *`",
            "`tools`: 1 pattern now also covers `diff`",
        ],
        "{summary:?}"
    );
}

#[test]
fn comments_are_read_as_yaml_reads_them() {
    assert_eq!(strip_comment("  - id: x # note"), "  - id: x ");
    assert_eq!(
        strip_comment("    shell: [\"a # b\"]"),
        "    shell: [\"a # b\"]"
    );
    assert_eq!(strip_comment("# all of it"), "");
    assert_eq!(strip_comment("  url: a#b"), "  url: a#b");
    assert_eq!(
        without_comments("# one\n\n  - id: x  # two\n"),
        without_comments("# changed\n  - id: x\n")
    );
}
