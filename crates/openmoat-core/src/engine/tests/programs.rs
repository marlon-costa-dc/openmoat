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
    for command in ["CMD=git; $CMD status", "cmd=git; \"$cmd\" status"] {
        let decision =
            compiled.decide_with_projects(&shell(command), &resolver, &NoResolver, &Projects);
        assert_eq!(decision.verdict, Verdict::Deny, "{command}");
        assert_eq!(decision.rules, [crate::rule_id::EXECUTABLES], "{command}");
    }
}
