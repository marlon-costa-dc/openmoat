//! Program words and the directories they may run in, from the shell classifier.
//! Keeping its cwd sets preserves branches, subshells and wrapper commands.
//
// Copyright 2026 Marlon Costa <marlon.costa@datacosmos.com.br>
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{ClassifyError, MAX_ATOMS, ShellContext, Sink, commands};

/// One program word with the classifier's possible working directories.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Invocation {
    pub word: String,
    pub dirs: Vec<Option<String>>,
}

pub(super) fn note(
    word: &str,
    ctx: &ShellContext<'_>,
    sink: &mut Sink,
) -> Result<(), ClassifyError> {
    let invocation = Invocation {
        word: word.to_owned(),
        dirs: ctx.cwd.to_vec(),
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
