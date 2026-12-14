//! Program words, their possible directories and values only the shell knows.
//!
//! `$CMD status`, `$(printf git) status` and `g?t status` run a program the
//! line does not name: no pin can be checked against it, so it must not pass
//! as an unpinned literal (`crate::programs::unresolved`).

use super::{ClassifyError, MAX_ATOMS, ShellContext, Sink, commands};
use crate::lexer::Word;

/// One program word with the classifier's possible working directories.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Invocation {
    pub word: String,
    pub dirs: Vec<Option<String>>,
}

/// Note `word`, a command's program word, when the shell decides its value at
/// run time, and its possible directories. Known locals were already
/// substituted once (`locals.rs`).
pub(super) fn note(
    word: &Word,
    ctx: &ShellContext<'_>,
    sink: &mut Sink,
) -> Result<(), ClassifyError> {
    // a relative path under `find -execdir` is found from each match
    let home = word.text.starts_with('~') && !word.literal_tilde();
    let relative = word.text.contains('/') && !word.text.starts_with('/') && !home;
    // `find -exec {}` runs whatever each match names
    let replaced = sink.site.find_scope.expands(&word.text);
    if replaced {
        sink.skip(ClassifyError::UnknownValue(word.text.clone()));
    }
    if replaced || unresolved(word) || (sink.site.unknown_dir && relative) {
        note_found_at_run_time(word, sink);
    }
    let invocation = Invocation {
        word: if word.literal_tilde() && word.text.contains(['/', '\\']) {
            format!("./{}", word.text)
        } else {
            word.text.clone()
        },
        dirs: ctx.cwd.to_vec(),
    };
    if !sink.programs.contains(&invocation) {
        if sink.programs.len() >= MAX_ATOMS {
            return Err(ClassifyError::TooManyActions);
        }
        sink.programs.push(invocation);
    }
    Ok(())
}

/// Note `word`, a command's program word, whatever its text: the shell finds
/// it from a directory the line does not name (`env -C "$TARGET" .venv/bin/x`).
pub(super) fn note_found_at_run_time(word: &Word, sink: &mut Sink) {
    if sink.unresolved_programs.len() < MAX_ATOMS && !sink.unresolved_programs.contains(&word.text)
    {
        sink.unresolved_programs.push(word.text.clone());
    }
}

/// The lexer keeps substitutions and literal spans: a `$` from single quotes,
/// `\$` or an already-expanded value expands nothing. An incomplete bracket
/// alone is no shell glob (`[ -n x ]`).
fn unresolved(word: &Word) -> bool {
    if !word.substitutions.is_empty() || has_glob(word) {
        return true;
    }
    let expanded: String = word
        .text
        .char_indices()
        .map(|(at, c)| match c {
            '`' => '_',
            '$' if word.literal.iter().any(|span| span.contains(&at)) => '_',
            _ => c,
        })
        .collect();
    crate::paths::has_unexpanded_variable(&expanded)
}

/// An incomplete bracket does not cancel another wildcard in the word.
/// Use the lexer's unquoted spans; quoted wildcards remain ordinary text.
fn has_glob(word: &Word) -> bool {
    if !word.glob {
        return false;
    }
    let unquoted: String = word
        .unquoted
        .iter()
        .filter_map(|span| word.text.get(span.clone()))
        .collect();
    unquoted.contains(['*', '?'])
        || unquoted
            .split_once('[')
            .is_some_and(|(_, rest)| rest.contains(']'))
}

/// The program words of `command` the shell decides at run time, read as the
/// classifier reads it, nested commands and both spellings of `$IFS` included.
#[must_use]
pub(crate) fn unresolved_in(command: &str, ctx: &ShellContext<'_>) -> Vec<String> {
    let mut sink = Sink::default();
    let _ = commands::classify_into(command, ctx, &mut sink, 0);
    let split = command.replace("${IFS}", " ").replace("$IFS", " ");
    if split != command {
        let _ = commands::classify_into(&split, ctx, &mut sink, 0);
    }
    sink.unresolved_programs
}

/// Every invocation, with the same nested, IFS and folded commands the
/// classifier visits. Directories stay attached before atoms are deduplicated.
pub(crate) fn in_command(command: &str, ctx: &ShellContext<'_>) -> Vec<Invocation> {
    let mut sink = Sink::default();
    let _ = commands::classify_into(command, ctx, &mut sink, 0);
    let split = command.replace("${IFS}", " ").replace("$IFS", " ");
    if split != command {
        let _ = commands::classify_into(&split, ctx, &mut sink, 0);
    }
    if let Some(folded) = super::fold::substitutions(command)
        && folded != command
    {
        let _ = commands::classify_into(&folded, ctx, &mut sink, 0);
    }
    sink.programs
}

/// The PowerShell reader records invocations through the same sink when it
/// translates a statement. Keep those pins without parsing PowerShell as POSIX.
pub(crate) fn in_powershell(command: &str, ctx: &ShellContext<'_>) -> Vec<Invocation> {
    let mut sink = Sink::default();
    let _ = super::powershell::classify_into(command, ctx, &mut sink, 0);
    sink.programs
}
