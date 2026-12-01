//! `find` supplies matched paths without making the child directory known.
//
// Copyright 2026 Marlon Costa <marlon.costa@datacosmos.com.br>
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

#[test]
fn find_match_operands_are_not_literal_files() {
    for mode in ["-exec", "-execdir", "-ok", "-okdir"] {
        let command = format!("find /elsewhere {mode} rm {{}} \\;");
        let atoms = parsed(&command);
        assert!(has_shell(&atoms, "rm {}"), "{command}: {atoms:?}");
        assert!(has_read(&atoms, "/elsewhere"), "{command}: {atoms:?}");
        assert!(!has_read(&atoms, "/p/{}"), "{command}: {atoms:?}");
        assert!(!has_write(&atoms, "/p/{}"), "{command}: {atoms:?}");
    }
    let atoms = parsed("find /elsewhere -execdir rm {} +; cat '{}'");
    assert!(has_shell(&atoms, "rm {}"));
    assert!(has_read(&atoms, "/p/{}"));
}

#[test]
fn find_directory_children_keep_real_relative_paths_unknown() {
    for command in [
        "find /elsewhere -execdir cat private.txt \\;",
        "find /elsewhere -okdir cat private.txt \\;",
        "find /elsewhere -execdir cp /tmp/a output.txt \\;",
    ] {
        let ParseOutcome::Unparseable { reason, atoms, .. } = classify(command, &ctx()) else {
            panic!("a found directory is unknown: {command}");
        };
        assert!(reason.contains("directory that is not known"), "{reason}");
        assert!(!has_read(&atoms, "/p/private.txt"), "{command}: {atoms:?}");
        assert!(!has_write(&atoms, "/p/output.txt"), "{command}: {atoms:?}");
    }
    let atoms = parsed("find /elsewhere -execdir cat /safe/file \\;");
    assert!(has_read(&atoms, "/safe/file"));
    let atoms = parsed("find /elsewhere -execdir env -C /p cat private.txt \\;");
    assert!(has_read(&atoms, "/p/private.txt"));
}

#[test]
fn composed_find_paths_remain_unknown_even_when_absolute() {
    for command in [
        "find /elsewhere -execdir cat prefix{}suffix \\;",
        "find /elsewhere -execdir cat /tmp/pre{}post \\;",
        "find /elsewhere -exec cat /tmp/pre{}post \\;",
        "find /elsewhere -execdir sh -c 'cat /tmp/pre{}post' \\;",
    ] {
        assert!(
            matches!(classify(command, &ctx()), ParseOutcome::Unparseable { .. }),
            "{command}"
        );
    }
}

#[test]
fn find_replacement_scope_is_restored_after_child_errors() {
    for command in [
        "find . -execdir cat private.txt \\; ; cat '{}'",
        "find . -execdir env env env env env rm {} \\; ; cat '{}'",
    ] {
        let ParseOutcome::Unparseable { atoms, .. } = classify(command, &ctx()) else {
            panic!("the child could not be classified: {command}");
        };
        assert!(has_read(&atoms, "/p/{}"), "{command}: {atoms:?}");
    }
}

#[test]
fn find_names_inserted_as_shell_code_are_opaque() {
    let command = "find . -exec sh -c 'echo {}' \\;";
    let ParseOutcome::Unparseable { atoms, .. } = classify(command, &ctx()) else {
        panic!("a matched name can contain shell code");
    };
    assert!(has_shell(&atoms, "sh @stdin"), "{atoms:?}");
    let (atoms, _) = classify("find . -exec sh -c 'echo \"$@\"' sh {} \\;", &ctx()).into_parts();
    assert!(!has_shell(&atoms, "sh @stdin"), "{atoms:?}");
    let atoms = parsed("find . -exec sh -c 'cat \\{\\}' \\;");
    assert!(has_read(&atoms, "/p/{}"), "{atoms:?}");
    let escaped = "find . -execdir sh -c 'cat \\{\\}' \\;";
    assert!(matches!(
        classify(escaped, &ctx()),
        ParseOutcome::Unparseable { .. }
    ));
}

#[test]
fn find_selected_scripts_are_opaque_without_inventing_executed_paths() {
    for command in [
        "find . -exec sh {} \\;",
        "find . -exec python3 {} \\;",
        "find . -execdir sh {} \\;",
        "find /elsewhere -execdir sh local.sh \\;",
        "find . -exec env sh {} \\;",
        "find . -exec sh prefix{}suffix \\;",
        "find . -exec sh -c '. \"$1\"' sh {} \\;",
        "find . -exec sh -c 'sh \"$1\"' sh {} \\;",
    ] {
        let ParseOutcome::Unparseable { atoms, .. } = classify(command, &ctx()) else {
            panic!("the matched script is not a known file: {command}");
        };
        assert!(
            has_shell(&atoms, "@opaque-code find"),
            "{command}: {atoms:?}"
        );
        assert!(!has_read(&atoms, "/p/{}"), "{command}: {atoms:?}");
        assert_eq!(
            crate::shell::executes::executed(command, &ctx()),
            [] as [(String, bool); 0]
        );
    }
    let command = "find /elsewhere -execdir sh local.sh \\;";
    let ParseOutcome::Unparseable { reason, .. } = classify(command, &ctx()) else {
        panic!("the script's directory is not known");
    };
    assert!(reason.contains("directory that is not known"), "{reason}");
}

#[test]
fn find_shell_arguments_do_not_hide_known_script_files() {
    for (command, path) in [
        ("find . -exec sh -c '. ./known.sh' sh {} \\;", "/p/known.sh"),
        (
            "find /elsewhere -execdir sh /safe/known.sh \\;",
            "/safe/known.sh",
        ),
        ("find . -exec sh -c '. ./\\{\\}' \\;", "/p/{}"),
    ] {
        let atoms = parsed(command);
        assert!(
            !has_shell(&atoms, "@opaque-code find"),
            "{command}: {atoms:?}"
        );
        assert!(has_read(&atoms, path), "{command}: {atoms:?}");
        assert!(crate::shell::executes::executed(command, &ctx()).contains(&(path.into(), false)));
    }
    for command in [
        "find . -exec sh {} \\; ; . ./after.sh",
        "find /elsewhere -execdir sh local.sh \\; ; . ./after.sh",
    ] {
        let (atoms, _) = classify(command, &ctx()).into_parts();
        assert!(has_read(&atoms, "/p/after.sh"), "{atoms:?}");
        assert!(
            crate::shell::executes::executed(command, &ctx())
                .contains(&("/p/after.sh".into(), false))
        );
    }
    let command = "cd \"$unknown\"; sh ./local.sh";
    let ParseOutcome::Unparseable { atoms, .. } = classify(command, &ctx()) else {
        panic!("the script's directory is not known");
    };
    assert!(!has_shell(&atoms, "@opaque-code find"), "{atoms:?}");
}
