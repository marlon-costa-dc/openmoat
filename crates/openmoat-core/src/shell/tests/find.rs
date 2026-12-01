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
