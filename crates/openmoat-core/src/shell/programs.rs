//! Program words and the directories they may run in, from the shell classifier.
//! Keeping its cwd sets preserves branches, subshells and wrapper commands.
//
// Copyright 2026 Marlon Costa <marlon.costa@datacosmos.com.br>
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{ClassifyError, MAX_ATOMS, ShellContext, Sink, commands};
use crate::lexer::Word;

/// One program word with the classifier's possible working directories.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Invocation {
    pub word: String,
    pub dirs: Vec<Option<String>>,
    pub unresolved: bool,
}

pub(super) fn note(
    word: &Word,
    ctx: &ShellContext<'_>,
    sink: &mut Sink,
) -> Result<(), ClassifyError> {
    let replaced = sink.find_replacements && word.text.contains("{}");
    if replaced {
        sink.skip(ClassifyError::UnknownValue(word.text.clone()));
    }
    let invocation = Invocation {
        word: if word.literal_tilde() && word.text.contains(['/', '\\']) {
            format!("./{}", word.text)
        } else {
            word.text.clone()
        },
        dirs: ctx.cwd.to_vec(),
        unresolved: replaced || unresolved(word),
    };
    if sink.programs.contains(&invocation) {
        return Ok(());
    }
    if sink.programs.len() >= MAX_ATOMS {
        return Err(ClassifyError::TooManyActions);
    }
    sink.programs.push(invocation);
    Ok(())
}

/// The lexer retains substitutions and literal spans; known locals have
/// already been expanded once. Never treat a remaining runtime program name
/// as an unpinned literal. An incomplete bracket alone is not a shell glob.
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

/// The same classifier visits nested commands and both spellings of IFS.
pub(crate) fn in_command(command: &str, ctx: &ShellContext<'_>) -> Vec<Invocation> {
    let mut sink = Sink::default();
    let _ = commands::classify_into(command, ctx, &mut sink, 0);
    let split = command.replace("${IFS}", " ").replace("$IFS", " ");
    if split != command {
        let _ = commands::classify_into(&split, ctx, &mut sink, 0);
    }
    sink.programs
}
