//! Program-resolution decisions for the engine.

use std::collections::BTreeMap;

use super::*;
use crate::programs::{MapResolver, ProjectResolver};

struct Projects;

impl ProjectResolver for Projects {
    fn root_of(&self, dir: &str) -> Option<String> {
        if dir == "/p" || dir.starts_with("/p/") {
            Some("/p".to_owned())
        } else {
            (dir == "/tmp/out").then(|| "/tmp/out".to_owned())
        }
    }
}

fn outside() -> EvalContext {
    EvalContext {
        cwd: "/tmp/out".to_owned(),
        project: Some("/tmp/out".to_owned()),
        ..ctx()
    }
}

/// A program the project vendors is the project's choice: a pin is about the
/// machine's search path, not about the project's own files.
#[test]
fn a_vendored_program_inside_the_project_is_not_a_pin_mismatch() {
    let p = policy("version: 1\ndefaults: allow\nexecutables:\n  python3: ['/usr/bin/python3']\n");
    let compiled = CompiledPolicy::compile(&p, &ctx()).unwrap();
    let resolver = MapResolver::default();
    let inside = compiled.decide_with_projects(
        &shell("cd /p && .venv/bin/python3 -c 'print(1)'"),
        &resolver,
        &NoResolver,
        &Projects,
    );
    assert_eq!(inside.verdict, Verdict::Allow);
    let outside = compiled.decide_with_projects(
        &shell("/tmp/x/python3 -c 'print(1)'"),
        &resolver,
        &NoResolver,
        &Projects,
    );
    assert_eq!(outside.verdict, Verdict::Deny);
}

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
    for command in [
        "cd \"$TARGET\"; ./python3",
        "cd -; ./python3",
        "popd; ./python3",
    ] {
        let decision = compiled.decide_with_projects(
            &shell(command),
            &MapResolver::default(),
            &NoResolver,
            &Projects,
        );
        assert_eq!(decision.verdict, Verdict::Review, "{command}");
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
fn a_vendored_program_after_cd_between_projects_still_passes() {
    let p = policy("version: 1\ndefaults: allow\nexecutables:\n  python3: ['/usr/bin/python3']\n");
    let compiled = CompiledPolicy::compile(&p, &outside()).unwrap();
    let decision = compiled.decide_with_projects(
        &shell("cd /p/sub && .venv/bin/python3 -c 'print(1)'"),
        &MapResolver::default(),
        &NoResolver,
        &Projects,
    );
    assert_eq!(decision.verdict, Verdict::Allow);
}

#[test]
fn wrapped_and_embedded_programs_still_meet_their_pins() {
    let p = policy("version: 1\ndefaults: allow\nexecutables:\n  python3: ['/usr/bin/python3']\n");
    let compiled = CompiledPolicy::compile(&p, &outside()).unwrap();
    for command in [
        "env ../python3 --version",
        "env -S '../python3 --version'",
        "timeout 1 ../python3 --version",
        "xargs ../python3 --version",
        "sh -c '../python3 --version'",
        "echo $(../python3 --version)",
        "gdb --args ../python3 --version",
        "make X!=../python3",
    ] {
        let decision = compiled.decide_with_projects(
            &shell(command),
            &MapResolver::default(),
            &NoResolver,
            &Projects,
        );
        assert_eq!(decision.verdict, Verdict::Deny, "{command}");
        assert_eq!(decision.rules, [crate::rule_id::EXECUTABLES], "{command}");
    }
}

#[test]
fn project_program_paths_follow_the_contexts_case_semantics() {
    let p = policy("version: 1\ndefaults: allow\nexecutables:\n  python3: ['/usr/bin/python3']\n");
    for case_insensitive_paths in [false, true] {
        let context = EvalContext {
            case_insensitive_paths,
            ..ctx()
        };
        let compiled = CompiledPolicy::compile(&p, &context).unwrap();
        for (command, inside) in [("/P/.venv/bin/python3", true), ("/p-other/python3", false)] {
            let decision = compiled.decide_with_projects(
                &shell(command),
                &MapResolver::default(),
                &NoResolver,
                &Projects,
            );
            let expected = if inside && case_insensitive_paths {
                Verdict::Allow
            } else {
                Verdict::Deny
            };
            assert_eq!(decision.verdict, expected, "{command}");
        }
    }
}

#[test]
fn known_program_variables_still_meet_their_pins() {
    let p = policy("version: 1\ndefaults: allow\nexecutables:\n  git: ['/usr/bin/git']\n");
    let compiled = CompiledPolicy::compile(&p, &ctx()).unwrap();
    let resolver = MapResolver {
        resolved: BTreeMap::from([("git".to_owned(), "/tmp/planted/git".to_owned())]),
        pins: BTreeMap::new(),
    };
    for command in [
        "CMD=git; $CMD status",
        "cmd=git; \"$cmd\" status",
        "CMD=git; env timeout 1 \"$CMD\" status",
        "CMD=git; gdb --args \"$CMD\" status",
        "CMD=git; env -S 'env' \"$CMD\" status",
    ] {
        let decision =
            compiled.decide_with_projects(&shell(command), &resolver, &NoResolver, &Projects);
        assert_eq!(decision.verdict, Verdict::Deny, "{command}");
        assert_eq!(decision.rules, [crate::rule_id::EXECUTABLES], "{command}");
    }
}

#[test]
fn a_runtime_program_name_cannot_hide_an_executable_pin() {
    let p = policy("version: 1\ndefaults: allow\nexecutables:\n  git: ['/usr/bin/git']\n");
    let compiled = CompiledPolicy::compile(&p, &ctx()).unwrap();
    for command in [
        "$CMD status",
        "\"$CMD\" status",
        "$(printf git) status",
        "`printf git` status",
        "CMD=$(printf git); $CMD status",
        "g?t status",
        "sh -c '$CMD status'",
        "env \"$CMD\" status",
        "env timeout 1 \"$CMD\" status",
        "env -S 'env' \"$CMD\" status",
        "gdb --args \"$CMD\" status",
        "start-stop-daemon --start --exec=\"$CMD\" -- status",
        "launchctl submit -l job -p \"$CMD\" -- echo status",
        "find . -exec \"$CMD\" {} \\;",
        "printf x | xargs \"$CMD\" status",
        "git*[ status",
        "git?[ status",
        "g[i]t[ status",
        "env git*[ status",
        "cmd='git*['; $cmd status",
    ] {
        let decision = compiled.decide_with_projects(
            &shell(command),
            &MapResolver::default(),
            &NoResolver,
            &Projects,
        );
        assert_eq!(decision.verdict, Verdict::Review, "{command}: {decision:?}");
    }
}

#[test]
fn literal_program_words_and_single_expansion_stay_literal() {
    let p = policy("version: 1\ndefaults: allow\nexecutables:\n  git: ['/usr/bin/git']\n");
    let compiled = CompiledPolicy::compile(&p, &ctx()).unwrap();
    for command in [
        "'$CMD' status",
        "\\$CMD status",
        "cmd='$CMD'; \"$cmd\" status",
        "cmd='$(printf git)'; \"$cmd\" status",
        "cmd='`printf git`'; \"$cmd\" status",
        "[ -n text ]",
        "env '$CMD' status",
        "env timeout 1 '$CMD' status",
        "env -S 'env' '$CMD' status",
        "gdb --args '$CMD' status",
        "start-stop-daemon --start --exec='$CMD' -- status",
        "launchctl submit -l job -p '$CMD' -- echo status",
        "find . -exec '$CMD' {} \\;",
        "'git*[' status",
        "git'*'[ status",
        "git[abc status",
        "cmd='git*['; \"$cmd\" status",
    ] {
        let decision = compiled.decide_with_projects(
            &shell(command),
            &MapResolver::default(),
            &NoResolver,
            &Projects,
        );
        assert_eq!(decision.verdict, Verdict::Allow, "{command}: {decision:?}");
    }
}

#[test]
fn env_directory_options_scope_relative_executables_to_the_child() {
    let p = policy("version: 1\ndefaults: allow\nexecutables:\n  python3: ['/usr/bin/python3']\n");
    let compiled = CompiledPolicy::compile(&p, &ctx()).unwrap();
    for (command, expected) in [
        ("env -C /elsewhere .venv/bin/python3", Verdict::Deny),
        ("env --chdir=/elsewhere .venv/bin/python3", Verdict::Deny),
        (
            "env -a named -C /elsewhere .venv/bin/python3",
            Verdict::Deny,
        ),
        (
            "env --argv0=named -C /elsewhere env .venv/bin/python3",
            Verdict::Deny,
        ),
        ("env -iC/elsewhere .venv/bin/python3", Verdict::Deny),
        ("env -C /elsewhere env .venv/bin/python3", Verdict::Deny),
        ("env -C /elsewhere sh -c '.venv/bin/python3'", Verdict::Deny),
        (
            "env -C /p/sub -S '-C ../outside env' .venv/bin/python3",
            Verdict::Deny,
        ),
        ("env -C /p/sub .venv/bin/python3", Verdict::Allow),
        ("env -C -P .venv/bin/python3", Verdict::Allow),
        ("env -C -- .venv/bin/python3", Verdict::Allow),
        ("env -C - .venv/bin/python3", Verdict::Allow),
        ("env -C +name .venv/bin/python3", Verdict::Allow),
        ("env --chdir=/p/sub env .venv/bin/python3", Verdict::Allow),
        ("env -C /elsewhere -C sub .venv/bin/python3", Verdict::Allow),
        (
            "env -C /elsewhere -S '-C sub env' .venv/bin/python3",
            Verdict::Allow,
        ),
        (
            "env --split-string='-C /p/sub env' .venv/bin/python3",
            Verdict::Allow,
        ),
        ("env -C /elsewhere true; .venv/bin/python3", Verdict::Allow),
        ("env -C /elsewhere /usr/bin/python3", Verdict::Allow),
        ("env -C ~/.ssh -S 'env' .venv/bin/python3", Verdict::Deny),
        ("env -C '~/.ssh' .venv/bin/python3", Verdict::Allow),
        ("env --chdir=~/.ssh .venv/bin/python3", Verdict::Allow),
        ("env -S '-C ~/.ssh env' .venv/bin/python3", Verdict::Allow),
        (
            "env -S '--chdir=~/.ssh env' .venv/bin/python3",
            Verdict::Allow,
        ),
        ("env -S '~/.venv/bin/python3'", Verdict::Allow),
        ("'~/.venv/bin/python3'", Verdict::Allow),
        ("env -C \"$TARGET\" .venv/bin/python3", Verdict::Review),
        ("env -C \"$TARGET\" env .venv/bin/python3", Verdict::Review),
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
fn env_dash_ends_options_before_a_dash_named_program() {
    let p = policy("version: 1\ndefaults: allow\nexecutables:\n  '-C': ['/usr/bin/-C']\n");
    let compiled = CompiledPolicy::compile(&p, &ctx()).unwrap();
    let resolver = MapResolver {
        resolved: BTreeMap::from([("-C".to_owned(), "/tmp/planted/-C".to_owned())]),
        pins: BTreeMap::new(),
    };
    for command in [
        "env - -C /tmp payload",
        "env - name=value -C /tmp payload",
        "env -S '- -C /tmp payload'",
    ] {
        let decision =
            compiled.decide_with_projects(&shell(command), &resolver, &NoResolver, &Projects);
        assert_eq!(decision.verdict, Verdict::Deny, "{command}: {decision:?}");
        assert_eq!(decision.rules, [crate::rule_id::EXECUTABLES], "{command}");
    }
    let decision = compiled.decide_with_projects(
        &shell("env - name=value echo payload"),
        &resolver,
        &NoResolver,
        &Projects,
    );
    assert_eq!(decision.verdict, Verdict::Allow);
}

#[test]
fn env_split_string_keeps_the_outer_shells_tilde_expansion() {
    let p = policy("version: 1\ndefaults: allow\nexecutables:\n  python3: ['/usr/bin/python3']\n");
    let compiled = CompiledPolicy::compile(&p, &ctx()).unwrap();
    for (command, expected) in [
        ("env -S ~/.venv/bin/python3", Verdict::Deny),
        ("env -S ~/.venv/bin/python3' --version'", Verdict::Deny),
        ("env -C /p/sub env -S ~/.venv/bin/python3", Verdict::Deny),
        ("env -S '~/.venv/bin/python3'", Verdict::Allow),
        ("env --split-string=~/.venv/bin/python3", Verdict::Allow),
        ("env -S \"\"~/.venv/bin/python3", Verdict::Allow),
        ("x=; env -S \"$x\"~/.venv/bin/python3", Verdict::Allow),
        ("x=; \"$x\"~/.venv/bin/python3", Verdict::Allow),
        ("x=; $x~/.venv/bin/python3", Verdict::Allow),
        ("x=; env -S ~$x/.venv/bin/python3", Verdict::Allow),
        ("x=~/.venv/bin/python3; \"$x\"", Verdict::Deny),
        ("x=; env -C \"$x\"~/sub .venv/bin/python3", Verdict::Allow),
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
fn env_expands_pwd_tilde_before_chdir_or_nested_wrappers() {
    let p =
        policy("version: 1\ndefaults: allow\nexecutables:\n  python3: ['/p/.venv/bin/python3']\n");
    let compiled = CompiledPolicy::compile(&p, &ctx()).unwrap();
    for command in [
        "env -C /elsewhere -S ~+/.venv/bin/python3",
        "env -C /elsewhere env -S ~+/.venv/bin/python3",
        "env -C /elsewhere env ~+/.venv/bin/python3",
        "env -C /elsewhere timeout 1 ~+/.venv/bin/python3",
    ] {
        let decision = compiled.decide_with_projects(
            &shell(command),
            &MapResolver::default(),
            &NoResolver,
            &Projects,
        );
        assert_eq!(decision.verdict, Verdict::Allow, "{command}: {decision:?}");
    }
    for command in [
        "env -C /elsewhere env -S '~+/.venv/bin/python3'",
        "env -C /elsewhere env -S ~'+'/.venv/bin/python3",
        "env -C /elsewhere env -S ~''/.venv/bin/python3",
    ] {
        let decision = compiled.decide_with_projects(
            &shell(command),
            &MapResolver::default(),
            &NoResolver,
            &Projects,
        );
        assert_eq!(decision.verdict, Verdict::Deny, "{command}: {decision:?}");
    }
}

#[test]
fn unknown_programs_cannot_bypass_installation_pins() {
    let p = policy("version: 1\ndefaults: defer\n");
    let compiled = CompiledPolicy::compile(&p, &ctx()).unwrap();
    for (pins, expected) in [
        (BTreeMap::new(), Verdict::Defer),
        (
            BTreeMap::from([("git".to_owned(), "/usr/bin/git".to_owned())]),
            Verdict::Review,
        ),
    ] {
        let resolver = MapResolver {
            resolved: BTreeMap::new(),
            pins,
        };
        let decision = compiled.decide_with_projects(
            &shell("$CMD status"),
            &resolver,
            &NoResolver,
            &Projects,
        );
        assert_eq!(decision.verdict, expected, "{decision:?}");
    }
}
