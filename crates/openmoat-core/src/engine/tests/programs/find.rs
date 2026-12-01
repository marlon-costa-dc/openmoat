//! Program pins for commands whose arguments are supplied by `find`.
//
// Copyright 2026 Marlon Costa <marlon.costa@datacosmos.com.br>
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

#[test]
fn find_directory_launchers_cannot_exempt_a_relative_program() {
    let p = policy("version: 1\ndefaults: allow\nexecutables:\n  python3: ['/usr/bin/python3']\n");
    let compiled = CompiledPolicy::compile(&p, &ctx()).unwrap();
    for (command, expected) in [
        (
            "find /elsewhere -execdir .venv/bin/python3 --version \\;",
            Verdict::Review,
        ),
        (
            "find /elsewhere -okdir .venv/bin/python3 --version \\;",
            Verdict::Review,
        ),
        (
            "find /elsewhere -execdir env .venv/bin/python3 --version \\;",
            Verdict::Review,
        ),
        (
            "find /elsewhere -exec .venv/bin/python3 --version \\;",
            Verdict::Allow,
        ),
        (
            "find /elsewhere -ok .venv/bin/python3 --version \\;",
            Verdict::Allow,
        ),
        (
            "find /elsewhere -execdir /usr/bin/python3 --version \\;",
            Verdict::Allow,
        ),
        (
            "find /elsewhere -okdir /usr/bin/python3 --version \\;",
            Verdict::Allow,
        ),
    ] {
        let decision = compiled.decide_with_projects(
            &shell(command),
            &MapResolver::default(),
            &NoResolver,
            &Projects,
        );
        assert_eq!(decision.verdict, expected, "{command}: {decision:?}");
    }
}

#[test]
fn find_generated_program_names_cannot_hide_pins() {
    let p = policy("version: 1\ndefaults: allow\nexecutables:\n  git: ['/usr/bin/git']\n");
    let compiled = CompiledPolicy::compile(&p, &ctx()).unwrap();
    for command in [
        "find . -exec {} \\;",
        "find . -exec prefix{}suffix \\;",
        "find . -execdir {} \\;",
        "find . -okdir prefix{}suffix \\;",
        "find . -execdir /tmp/pre{}post \\;",
        "find . -execdir env {} \\;",
        "find . -execdir sh -c '\"{}\"' \\;",
    ] {
        let decision = compiled.decide_with_projects(
            &shell(command),
            &MapResolver::default(),
            &NoResolver,
            &Projects,
        );
        assert_eq!(decision.verdict, Verdict::Review, "{command}: {decision:?}");
        assert!(
            decision
                .rules
                .contains(&crate::rule_id::UNPARSEABLE.to_owned())
        );
    }
    let decision = compiled.decide_with_projects(
        &shell("find . -execdir true {} \\; ; prefix{}suffix"),
        &MapResolver::default(),
        &NoResolver,
        &Projects,
    );
    assert_eq!(decision.verdict, Verdict::Allow, "{decision:?}");
}

#[test]
fn find_names_run_as_code_reach_the_existing_opaque_code_rule() {
    let p = policy(
        "version: 1\ndefaults: allow\nreview:\n  - id: opaque-code\n    shell: ['sh @stdin']\n",
    );
    let compiled = CompiledPolicy::compile(&p, &ctx()).unwrap();
    let decision = compiled.decide_with_projects(
        &shell("find . -exec sh -c 'echo {}' \\;"),
        &MapResolver::default(),
        &NoResolver,
        &Projects,
    );
    assert_eq!(decision.verdict, Verdict::Review, "{decision:?}");
    assert!(decision.rules.contains(&"opaque-code".to_owned()));
}

#[test]
fn find_selected_code_reaches_review_and_keeps_later_denies() {
    let p = policy(
        "version: 1\ndefaults: allow\nreview:\n  - id: opaque-code\n    shell: ['@opaque-code *']\ndeny:\n  - id: secret\n    fs.read: ['/h/.ssh/id_rsa']\n",
    );
    let compiled = CompiledPolicy::compile(&p, &ctx()).unwrap();
    for (command, expected) in [
        ("find . -exec sh {} \\;", Verdict::Review),
        ("find /elsewhere -execdir sh local.sh \\;", Verdict::Review),
        (
            "find /elsewhere -execdir sh /safe/known.sh \\;",
            Verdict::Allow,
        ),
        ("find . -exec sh -c '. \"$1\"' sh {} \\;", Verdict::Review),
        ("find . -exec sh -c 'echo \"$@\"' sh {} \\;", Verdict::Allow),
        ("find . -exec sh {} \\; ; cat /h/.ssh/id_rsa", Verdict::Deny),
    ] {
        let decision = compiled.decide_with_projects(
            &shell(command),
            &MapResolver::default(),
            &NoResolver,
            &Projects,
        );
        assert_eq!(decision.verdict, expected, "{command}: {decision:?}");
    }
}
