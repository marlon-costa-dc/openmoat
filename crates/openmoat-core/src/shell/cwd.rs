//! Working directories moved to by `cd` and `pushd` within one command line.
//!
//! `cd ~/.ssh && cat id_rsa` reads `~/.ssh/id_rsa`, so relative paths after a
//! `cd` resolve against its target. Whether a later command runs before or
//! after the move (`cd x || cat y`, `false || cd x && cat y`, a failed `cd`
//! before `;`) is not tracked: every directory the command line may be in is
//! kept, and a relative path becomes one action per directory, so the
//! strictest verdict covers all of them. A subshell `( … )` restores the set
//! when it closes, and `$( … )`, `sh -c` and other nested commands start from
//! the set in effect where they appear.
//!
//! A glob target (`cd ~/.ss?`) is kept as written: a relative path after it is
//! a glob below it, and the engine checks every directory it names
//! (`crate::expand`), so `cd ~/.ss?; cat id_rsa` reads `~/.ssh/id_rsa`.
//!
//! A target that cannot be known (`cd "$DIR"`, `cd -`, `popd`, and `eval` or
//! `source`, which can run a `cd` of their own) adds an unknown directory:
//! relative paths after it cannot be resolved. Each is an `@unknown-path
//! <word>` atom, which the `secret-names` rule holds for review when the word
//! is a secret's file name (`cd "$X"; cat id_rsa`), and the line is otherwise
//! decided as one the classifier did not read in full (ADR-025: the policy's
//! catch-all, so `source .venv/bin/activate && python x.py` is not held).
//! Entering a directory reads nothing, so `cd` adds no action of its own beyond
//! what any argument gets (a path-looking target is still an `fs.read`, as
//! before); what is read after it is checked at its resolved location.
//! `CDPATH` is not consulted.

use super::tables::{CWD_PREFIXES, MAY_CHANGE_CWD};
use super::tokens::assignment_name;
use super::{ClassifyError, MAX_DIRS, ShellContext};
use crate::lexer::Word;

/// Add `moved` to the directories the command line may be in.
pub(super) fn merge(
    dirs: &mut Vec<Option<String>>,
    moved: Vec<Option<String>>,
) -> Result<(), ClassifyError> {
    for dir in moved {
        if !dirs.contains(&dir) {
            dirs.push(dir);
        }
    }
    if dirs.len() > MAX_DIRS {
        return Err(ClassifyError::TooManyDirectories);
    }
    Ok(())
}

/// The directories the simple command `words`, run with `ctx`, may leave the
/// shell in; empty when it does not move it.
pub(super) fn targets(words: &[Word], ctx: &ShellContext<'_>) -> Vec<Option<String>> {
    let mut rest = words
        .iter()
        .skip_while(|w| assignment_name(&w.text).is_some())
        .skip_while(|w| CWD_PREFIXES.contains(&w.text.as_str()));
    let Some(program) = rest.next().map(|w| w.text.as_str()) else {
        return Vec::new();
    };
    if MAY_CHANGE_CWD.contains(&program) {
        return vec![None];
    }
    if program != "cd" && program != "pushd" {
        return Vec::new();
    }
    let mut options_ended = false;
    let mut physical = false;
    let target = rest.find(|w| {
        if !options_ended && w.text == "--" {
            options_ended = true;
            return false;
        }
        let operand = options_ended || !w.text.starts_with('-') || w.text == "-";
        physical |= !operand && w.text[1..].contains('P');
        operand
    });
    match target {
        None if program == "cd" => vec![Some(ctx.home.to_owned())],
        // `cd -P` resolves links before `..`, so the directory is also kept
        // in the form with its `..` for the engine to follow (`paths::traversal`)
        Some(word) if knowable(word) => ctx.paths(&word.text).map_or_else(
            |_| vec![None],
            |paths| {
                let traversals = physical.then(|| ctx.traversals(&word.text));
                paths
                    .into_iter()
                    .chain(traversals.into_iter().flatten())
                    .map(Some)
                    .collect()
            },
        ),
        _ => vec![None],
    }
}

/// A target whose text is the directory, or a glob naming it: no expansion,
/// not `-` and not a `pushd +N` stack index. A glob (`cd ~/.ss?`) stays a
/// glob in the directories kept: a path relative to it is a glob too
/// ([`ShellContext::under_glob`]), which the engine expands as the shell
/// does (`crate::expand`).
fn knowable(word: &Word) -> bool {
    word.substitutions.is_empty()
        && word.text != "-"
        && !word.text.starts_with('+')
        && !word.text.contains(['$', '`'])
}

/// Whether `dir`, a directory `cd` moved to, is a glob the shell expanded.
pub(super) fn is_glob(dir: &str) -> bool {
    dir.contains(['*', '?', '['])
}

/// Whether `command`, run in a shell that stays open for later commands (an
/// agent host's persistent shell session), may leave that shell in a directory
/// that cannot be known from the command alone: a `cd` or `pushd` to a target
/// that is not written out (`cd "$X"`, `cd -`, `cd s*`), `popd`, or `eval`, outside a
/// subshell. `source` and `.` are not counted: what a sourced file runs is
/// unchecked anyway, as any script's commands are, and counting them would hold
/// on every `source .venv/bin/activate`. A later command
/// in that shell would then be checked against the wrong directory. A command
/// line that cannot be read counts as such a move. A `cd` to a written-out
/// target is checked by the classifier itself, as a read of that directory.
#[must_use]
pub fn leaves_unknown_directory(command: &str) -> bool {
    let Ok(tokens) = crate::lexer::lex(command) else {
        return true;
    };
    let cwd = [Some("/".to_owned())];
    let ctx = ShellContext {
        home: "/",
        cwd: &cwd,
    };
    let unknown = |words: &[Word]| {
        let program = words
            .iter()
            .find(|w| assignment_name(&w.text).is_none())
            .map(|w| w.text.as_str());
        // a glob target is checked by the classifier, but which directory it
        // names is not known from the command alone
        !matches!(program, Some("source" | "."))
            && targets(words, &ctx)
                .iter()
                .any(|dir| dir.as_deref().is_none_or(is_glob))
    };
    let mut subshells = 0_usize;
    let mut words: Vec<Word> = Vec::new();
    for token in &tokens {
        let crate::lexer::Token::Operator(op) = token else {
            if let crate::lexer::Token::Word(word) = token {
                words.push(word.clone());
            }
            continue;
        };
        if !(op.is_separator() || op.is_grouping()) {
            continue;
        }
        if subshells == 0 && unknown(&words) {
            return true;
        }
        words.clear();
        match op {
            crate::lexer::Operator::OpenParen => subshells += 1,
            crate::lexer::Operator::CloseParen => subshells = subshells.saturating_sub(1),
            _ => {}
        }
    }
    subshells == 0 && unknown(&words)
}

#[cfg(test)]
mod tests {
    use crate::action::AtomicAction;
    use crate::shell::{ParseOutcome, ShellContext, classify};

    fn classified(cmd: &str) -> ParseOutcome {
        let cwd = [Some("/p".to_owned())];
        let ctx = ShellContext {
            home: "/Users/me",
            cwd: &cwd,
        };
        classify(cmd, &ctx)
    }

    fn reads(cmd: &str) -> Vec<String> {
        match classified(cmd) {
            ParseOutcome::Parsed(atoms) => atoms
                .into_iter()
                .filter_map(|a| match a {
                    AtomicAction::FsRead { path } => Some(path),
                    _ => None,
                })
                .collect(),
            ParseOutcome::Unparseable { reason, .. } => panic!("`{cmd}`: {reason}"),
        }
    }

    #[test]
    fn relative_paths_follow_cd() {
        for cmd in [
            "cd ~/.ssh && cat id_rsa",
            "cd /tmp; cd ~/.ssh && head id_rsa",
            "cd -- ~/.ssh && cat id_rsa",
            "cd -P ~/.ssh || cat id_rsa",
            "builtin cd ~/.ssh; cat id_rsa",
            "{ cd ~/.ssh; }; cat id_rsa",
            "if cd ~/.ssh; then cat ./id_rsa; fi",
            "pushd ~/.ssh && cat id_rsa",
            "cd ~ && cat .ssh/id_rsa",
            "cd && cat .ssh/id_rsa",
            "cd ~/x && cd ../.ssh && cat id_rsa",
            "cd ~/.ssh && echo $(cat id_rsa)",
            "cd ~/.ssh && sh -c 'cat id_rsa'",
            "(cd ~/.ssh && cat id_rsa)",
        ] {
            let r = reads(cmd);
            assert!(
                r.contains(&"/Users/me/.ssh/id_rsa".to_owned()),
                "{cmd}: {r:?}"
            );
        }
        let r = reads("cd src && cat main.rs");
        assert!(r.contains(&"/p/src/main.rs".to_owned()), "{r:?}");
    }

    #[test]
    fn subshells_restore_and_nothing_else_moves() {
        for cmd in ["(cd ~/.ssh); cat id_rsa", "/bin/cd ~/.ssh; cat id_rsa"] {
            let r = reads(cmd);
            assert!(
                !r.contains(&"/Users/me/.ssh/id_rsa".to_owned()),
                "{cmd}: {r:?}"
            );
        }
    }

    #[test]
    fn unknown_targets_make_relative_paths_unresolvable() {
        for cmd in [
            "cd \"$DIR\" && cat id_rsa",
            "cd - && cat id_rsa",
            "cd $(dirname x) && cat id_rsa",
            "popd; cat id_rsa",
            "pushd && cat id_rsa",
            "pushd +1 && cat id_rsa",
            "source env.sh && cat id_rsa",
            "cd ~-/x && cat id_rsa",
        ] {
            assert!(
                matches!(classified(cmd), ParseOutcome::Unparseable { .. }),
                "{cmd}"
            );
        }
        reads("cd \"$DIR\" && cat /etc/hosts && cargo test");
    }

    /// A relative path after an unknown `cd` names its word in an
    /// `@unknown-path` atom, which `secret-names` holds when it is a secret's
    /// file name; the line is still one not read in full, not one to review.
    #[test]
    fn unknown_targets_name_the_relative_word() {
        for cmd in [
            "cd \"$X\"; cat id_rsa",
            "cd -; cat id_rsa",
            "popd; cat id_rsa",
        ] {
            let ParseOutcome::Unparseable {
                atoms,
                needs_review,
                ..
            } = classified(cmd)
            else {
                panic!("{cmd}: parsed");
            };
            let tag = AtomicAction::Shell {
                argv: vec!["@unknown-path".to_owned(), "id_rsa".to_owned()],
            };
            assert!(atoms.contains(&tag), "{cmd}: {atoms:?}");
            assert!(!needs_review, "{cmd}");
        }
    }

    /// The three tilde forms a shell word may start with: `~+` is the
    /// working directory, read where it is; `~-` is the previous one, not
    /// known, so the word is an `@unknown-path` atom on a line not read in
    /// full, never one to review; `~alice` is another user's home, an
    /// `@other-home` atom. Each keeps its own tag, so `secret-names` and
    /// `other-home` decide them and the catch-all decides the rest.
    #[test]
    fn tilde_forms_keep_their_atoms() {
        assert_eq!(reads("cat ~+/notes.txt"), ["/p/notes.txt"]);
        for (cmd, tag, word) in [
            ("cat ~-/notes.txt", "@unknown-path", "~-/notes.txt"),
            ("cat ~-/.ssh/id_rsa", "@unknown-path", "~-/.ssh/id_rsa"),
            ("cat ~alice/notes.txt", "@other-home", "~alice/notes.txt"),
        ] {
            let ParseOutcome::Unparseable {
                atoms,
                needs_review,
                ..
            } = classified(cmd)
            else {
                panic!("{cmd}: parsed");
            };
            let tagged = AtomicAction::Shell {
                argv: vec![tag.to_owned(), word.to_owned()],
            };
            assert!(atoms.contains(&tagged), "{cmd}: {atoms:?}");
            assert!(!needs_review, "{cmd}");
        }
    }

    /// `cd ~/.ss?` moves to whichever directory the glob names: a path
    /// relative to it is that glob below it, listed for the engine to expand.
    #[test]
    fn glob_targets_make_relative_paths_globs() {
        let cwd = [Some("/p".to_owned())];
        let ctx = ShellContext {
            home: "/Users/me",
            cwd: &cwd,
        };
        for (cmd, path) in [
            ("cd ~/.ss?; cat id_rsa", "/Users/me/.ss?/id_rsa"),
            ("cd ~/.s*h && cat ./id_rsa", "/Users/me/.s*h/id_rsa"),
            ("cd s* && cat main.rs", "/p/s*/main.rs"),
            ("cd ~/.ss?; echo x > id_rsa", "/Users/me/.ss?/id_rsa"),
        ] {
            let (outcome, globs) = crate::shell::classify_globs(cmd, &ctx);
            let ParseOutcome::Parsed(atoms) = outcome else {
                panic!("{cmd}: {outcome:?}");
            };
            assert!(
                atoms.iter().any(|a| a.subject() == Some(path)),
                "{cmd}: {atoms:?}"
            );
            assert!(
                globs.iter().any(|(a, _)| a.subject() == Some(path)),
                "{cmd}: {globs:?}"
            );
        }
        // an absolute path does not depend on the directory
        let (_, globs) = crate::shell::classify_globs("cd ~/.ss?; cat /etc/hosts", &ctx);
        assert!(
            !globs.iter().any(|(a, _)| a.subject() == Some("/etc/hosts")),
            "{globs:?}"
        );
    }

    /// A persistent shell keeps the directory a command leaves it in: one that
    /// cannot be known is reported, one in a subshell or written out is not.
    #[test]
    fn moves_a_persistent_shell_cannot_follow_are_reported() {
        for cmd in [
            "cd \"$HOME/.ssh\"",
            "cd -",
            "cd s*",
            "ls && cd $(dirname x)",
            "popd",
            "pushd",
            "true; eval \"$X\"",
            "if true; then cd \"$X\"; fi",
            "echo 'unterminated",
        ] {
            assert!(super::leaves_unknown_directory(cmd), "{cmd}");
        }
        for cmd in [
            "cd src && cargo test",
            "cd ~/.ssh",
            "cd",
            "(cd \"$X\" && ls)",
            "ls; (source env.sh); pwd",
            "source .venv/bin/activate",
            ". ./env.sh",
            "cargo test --workspace",
            "echo cd \"$X\"",
        ] {
            assert!(!super::leaves_unknown_directory(cmd), "{cmd}");
        }
    }

    #[test]
    fn directory_set_is_bounded() {
        let many: Vec<String> = (0..super::MAX_DIRS).map(|i| format!("cd /d{i}")).collect();
        assert!(matches!(
            classified(&format!("{}; ls", many.join("; "))),
            ParseOutcome::Unparseable { .. }
        ));
    }
}
