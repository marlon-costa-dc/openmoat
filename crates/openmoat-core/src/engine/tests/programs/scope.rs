//! Executable pins keep each shell invocation's possible directories.
//
// Copyright 2026 Datacosmos
// Author: Marlon Costa <marlon.costa@datacosmos.com.br>
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

#[test]
fn relative_program_pins_keep_subshell_scope_and_unexecuted_branches() {
    let p = policy("version: 1\ndefaults: allow\nexecutables:\n  python3: ['/usr/bin/python3']\n");
    let compiled = CompiledPolicy::compile(&p, &outside()).unwrap();
    for command in [
        "(cd /p/sub); ../python3 -c 'print(1)'",
        "false && cd /p/sub; ../python3 -c 'print(1)'",
        "true || cd /p/sub; ../python3 -c 'print(1)'",
        "sh -c 'cd /p/sub'; ../python3 -c 'print(1)'",
        "cd /p/sub; ../python3 -c 'print(1)'",
    ] {
        let decision = compiled.decide_with_projects(
            &shell(command),
            &MapResolver::default(),
            &NoResolver,
            &Projects,
        );
        assert_eq!(decision.verdict, Verdict::Deny, "{command}");
        assert_eq!(decision.rules, [crate::rule_id::EXECUTABLES], "{command}");
        assert!(
            decision
                .reasons
                .iter()
                .any(|reason| reason.contains("/tmp/python3")),
            "{command}: {decision:?}"
        );
    }
}

#[test]
fn an_unknown_directory_cannot_exempt_a_relative_program() {
    let p = policy("version: 1\ndefaults: allow\nexecutables:\n  python3: ['/usr/bin/python3']\n");
    let compiled = CompiledPolicy::compile(&p, &ctx()).unwrap();
    for (command, expected, reason) in [
        ("cd \"$TARGET\"; ./python3", Verdict::Deny, "/p/python3"),
        ("cd -; ./python3", Verdict::Deny, "/p/python3"),
        ("popd; ./python3", Verdict::Deny, "/p/python3"),
        (
            "cd \"$TARGET\"; .venv/bin/python3",
            Verdict::Review,
            "unknown working directory",
        ),
        (
            "cd -; .venv/bin/python3",
            Verdict::Review,
            "unknown working directory",
        ),
        (
            "popd; .venv/bin/python3",
            Verdict::Review,
            "unknown working directory",
        ),
    ] {
        let decision = compiled.decide_with_projects(
            &shell(command),
            &MapResolver::default(),
            &NoResolver,
            &Projects,
        );
        // The known cwd remains possible when a move fails. Its pin denial
        // wins over the unknown cwd; a vendored path still needs review there.
        assert_eq!(decision.verdict, expected, "{command}: {decision:?}");
        assert!(
            decision.reasons.iter().any(|found| found.contains(reason)),
            "{command}: {decision:?}"
        );
    }
    let bare = compiled.decide_with_projects(
        &shell("python3 -c 'print(1)'"),
        &MapResolver::default(),
        &NoResolver,
        &Projects,
    );
    assert_eq!(bare.verdict, Verdict::Deny);
    assert_eq!(bare.rules, [crate::rule_id::EXECUTABLES]);
}

#[test]
fn tool_command_arrays_do_not_share_directory_changes() {
    let p = policy("version: 1\ndefaults: allow\nexecutables:\n  python3: ['/usr/bin/python3']\n");
    let compiled = CompiledPolicy::compile(&p, &outside()).unwrap();
    let commands = vec![
        "cd /p/sub".to_owned(),
        "../python3 -c 'print(1)'".to_owned(),
    ];
    let actions = [
        Action::UnknownTool {
            host: "test".to_owned(),
            tool: "exec".to_owned(),
            reads: Vec::new(),
            writes: Vec::new(),
            hosts: Vec::new(),
            commands: commands.clone(),
        },
        Action::McpTool {
            name: "mcp__test__exec".to_owned(),
            reads: Vec::new(),
            writes: Vec::new(),
            hosts: Vec::new(),
            opens: Vec::new(),
            commands,
            value_reads: Vec::new(),
            unchecked: None,
        },
    ];
    for action in actions {
        let decision =
            compiled.decide_with_projects(&action, &MapResolver::default(), &NoResolver, &Projects);
        assert_eq!(decision.verdict, Verdict::Deny);
        assert_eq!(decision.rules, [crate::rule_id::EXECUTABLES]);
    }
}

#[test]
fn identical_wrapped_programs_keep_each_invocations_directory() {
    let p = policy("version: 1\ndefaults: allow\nexecutables:\n  python3: ['/usr/bin/python3']\n");
    let compiled = CompiledPolicy::compile(&p, &ctx()).unwrap();
    for command in [
        "env -C /p .venv/bin/python3; env -C /elsewhere .venv/bin/python3",
        "env -C /elsewhere .venv/bin/python3; env -C /p .venv/bin/python3",
    ] {
        let decision = compiled.decide_with_projects(
            &shell(command),
            &MapResolver::default(),
            &NoResolver,
            &Projects,
        );
        assert_eq!(decision.verdict, Verdict::Deny, "{command}: {decision:?}");
        assert_eq!(decision.rules, [crate::rule_id::EXECUTABLES], "{command}");
    }
}

#[test]
fn powershell_programs_keep_their_executable_pins() {
    let p = policy("version: 1\ndefaults: allow\nexecutables:\n  git: ['/usr/bin/git']\n");
    let compiled = CompiledPolicy::compile(&p, &ctx()).unwrap();
    let resolver = MapResolver {
        resolved: BTreeMap::from([("git".into(), "/tmp/planted/git".into())]),
        pins: BTreeMap::new(),
    };
    for command in ["git status", "& /tmp/planted/git status"] {
        let action = Action::ForeignShell {
            shell: "PowerShell".into(),
            command: command.into(),
        };
        let decision = compiled.decide_with_projects(&action, &resolver, &NoResolver, &Projects);
        assert_eq!(decision.verdict, Verdict::Deny, "{command}: {decision:?}");
        assert_eq!(decision.rules, [crate::rule_id::EXECUTABLES]);
    }
}
