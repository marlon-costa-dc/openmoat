//! A write of the unquoted glob `*` directly below the home or the root is
//! `@every-entry <dir>`, however the command reaches the folder.

use crate::action::AtomicAction;
use crate::shell::{ParseOutcome, ShellContext, classify};

fn tagged(cmd: &str, cwd: &str) -> Vec<String> {
    let dirs = [Some(cwd.to_owned())];
    let ctx = ShellContext {
        home: "/Users/me",
        cwd: &dirs,
    };
    let atoms = match classify(cmd, &ctx) {
        ParseOutcome::Parsed(atoms) | ParseOutcome::Unparseable { atoms, .. } => atoms,
    };
    atoms
        .into_iter()
        .filter_map(|a| match a {
            AtomicAction::Shell { argv } if argv[0] == "@every-entry" => Some(argv[1].clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn every_entry_of_the_home_or_the_root_is_tagged() {
    for (cmd, cwd, dir) in [
        ("rm -rf ../*", "/Users/me/proj", "~"),
        ("cd ..; rm -rf *", "/Users/me/proj", "~"),
        ("rm -rf ~/*", "/p", "~"),
        ("mv ../* /tmp/x/", "/Users/me/proj", "~"),
        ("rm -rf ../../*", "/srv/app", "/"),
        ("rm -rf *", "/", "/"),
    ] {
        assert_eq!(tagged(cmd, cwd), [dir], "{cmd} in {cwd}");
    }
}

#[test]
fn other_writes_and_literal_names_are_not_tagged() {
    for (cmd, cwd) in [
        // a quoted `*` is a file of that name
        ("rm -rf '../*'", "/Users/me/proj"),
        // a glob below another folder, or not the whole folder
        ("rm -rf *", "/Users/me/proj"),
        ("rm -rf build/*", "/Users/me/proj"),
        ("rm -rf ../*.log", "/Users/me/proj"),
        // a read of every entry is no write
        ("ls ../*", "/Users/me/proj"),
    ] {
        assert!(tagged(cmd, cwd).is_empty(), "{cmd} in {cwd}");
    }
}
