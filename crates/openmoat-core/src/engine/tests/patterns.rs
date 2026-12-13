//! Rule-pattern provenance and the distinction between commands and pipelines.
//
// Copyright 2026 Datacosmos
// Author: Marlon Costa <marlon.costa@datacosmos.com.br>
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

#[test]
fn simple_shell_rules_do_not_false_match_whole_pipelines_and_reasons_carry_patterns() {
    let p = Policy::parse(crate::DEFAULT_POLICY).unwrap();
    let compiled = CompiledPolicy::compile(&p, &ctx()).unwrap();
    let d = compiled.decide(&shell("git remote -v | head -2"));
    assert_eq!(d.verdict, Verdict::Allow, "{d:?}");
    let d = compiled.decide(&shell("git remote add origin https://github.com/a/b"));
    assert_eq!(d.verdict, Verdict::Review, "{d:?}");
    assert_eq!(d.rules, ["git-internals"]);
    assert!(
        d.reasons[0].contains("[pattern `git remote *`]")
            && d.reasons[0].contains("[allow hint: allow [dev-shell] only allows"),
        "{:?}",
        d.reasons
    );
}

#[test]
fn a_pipeline_rule_still_denies_its_pipeline() {
    let p =
        policy("version: 1\ndefaults: allow\ndeny:\n  - id: pipe\n    shell: ['printf * | sh']\n");
    let compiled = CompiledPolicy::compile(&p, &ctx()).unwrap();
    let d = compiled.decide(&shell("printf hello | sh"));
    assert_eq!(d.verdict, Verdict::Deny, "{d:?}");
    assert_eq!(d.rules, ["pipe"]);
    assert!(d.reasons[0].contains("[pattern `printf * | sh`]"), "{d:?}");
    let d = compiled.decide(&shell("printf hello '|' sh"));
    assert_eq!(d.verdict, Verdict::Allow, "{d:?}");
}

#[test]
fn an_excluded_allow_explains_both_patterns_in_either_order() {
    for patterns in ["['tool *', '!tool unsafe']", "['!tool unsafe', 'tool *']"] {
        let p = policy(&format!(
            "version: 1\ndefaults: review\nallow:\n  - id: safe\n    shell: {patterns}\n"
        ));
        let d = evaluate(&p, &ctx(), &shell("tool unsafe")).unwrap();
        assert_eq!(d.verdict, Verdict::Review);
        assert!(
            d.reasons[0].contains(
                "[allow hint: allow [safe] matched `tool *` but excluded by `!tool unsafe`]"
            ),
            "{d:?}"
        );
    }
}

#[test]
fn a_path_reason_names_the_pattern_that_matched() {
    let p =
        policy("version: 1\ndefaults: allow\ndeny:\n  - id: secrets\n    fs.read: ['~/.ssh/**']\n");
    let d = evaluate(
        &p,
        &ctx(),
        &Action::FsRead {
            path: "/h/.ssh/id_rsa".into(),
        },
    )
    .unwrap();
    assert_eq!(d.verdict, Verdict::Deny);
    assert!(d.reasons[0].contains("[pattern `/h/.ssh/**`]"), "{d:?}");
}

#[test]
fn the_widening_proof_keeps_pipeline_patterns_out_of_simple_commands() {
    let old =
        policy("version: 1\ndefaults: allow\nreview:\n  - id: pipe\n    shell: ['tool * | sh']\n");
    let new = policy("version: 1\ndefaults: allow\n");
    let report = crate::widen::compare(&old, &new, &[ctx()], &[]).unwrap();
    for (kind, expected) in [
        ("shell", crate::widen::Outcome::Proven),
        ("shell (a whole pipeline)", crate::widen::Outcome::Widens),
    ] {
        let proof = report
            .proof
            .iter()
            .find(|proof| proof.kind == kind)
            .unwrap();
        assert_eq!(proof.outcome, expected, "{proof:?}");
    }
}
