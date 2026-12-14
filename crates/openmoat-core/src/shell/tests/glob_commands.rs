//! Commands with a word the shell expands as a glob (`gh auth tok*`), which
//! the classifier lists for the engine to match as what the glob may become.

mod every_entry;

use super::ctx;
use crate::action::AtomicAction;

fn listed(cmd: &str) -> Vec<String> {
    crate::shell::classify_globs(cmd, &ctx())
        .1
        .into_iter()
        .filter_map(|(atom, _)| match atom {
            AtomicAction::Shell { argv } => Some(argv.join(" ")),
            _ => None,
        })
        .collect()
}

/// Listed wherever it runs: on its own, in a substitution, behind a wrapper,
/// in a child shell.
#[test]
fn commands_with_a_glob_word_are_listed() {
    for (cmd, command) in [
        ("touch token; gh auth tok*", "gh auth tok*"),
        ("g? auth token", "g? auth token"),
        ("echo $(gh auth t?ken)", "gh auth t?ken"),
        ("sudo gh auth [t]oken", "gh auth [t]oken"),
        ("sh -c 'gh auth tok*'", "gh auth tok*"),
    ] {
        assert!(
            listed(cmd).contains(&command.to_owned()),
            "{cmd}: {:?}",
            listed(cmd)
        );
    }
}

/// A quoted or escaped pattern is one literal word, and a classifier's tag
/// is no command the shell runs.
#[test]
fn literal_words_and_tags_are_not_listed() {
    for cmd in [
        "gh auth 'tok*'",
        "gh auth tok\\*",
        "gh auth token",
        "cat \"$X\"/*",
    ] {
        let found = listed(cmd);
        assert!(
            found
                .iter()
                .all(|c| !c.starts_with("gh") && !c.starts_with('@')),
            "{cmd}: {found:?}"
        );
    }
}
