//! A simple command and the provenance of words passed through wrappers.
//
// Copyright 2026 Marlon Costa <marlon.costa@datacosmos.com.br>
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::piped::Piped;
use crate::lexer::{Token, Word};

/// One simple command: words (assignments + argv), its redirection targets and
/// its stdin data.
#[derive(Debug, Default, Clone)]
pub(super) struct SimpleCommand {
    pub(super) words: Vec<Word>,
    pub(super) reads: Vec<String>,
    pub(super) writes: Vec<String>,
    /// `<<<` here-strings and unquoted here-document bodies: expanded by the shell.
    pub(super) stdin: Vec<Word>,
    /// Here-document bodies with a quoted delimiter: taken literally.
    pub(super) literal_stdin: Vec<String>,
    /// Data the previous command of a pipe passes on (`piped.rs`).
    pub(super) piped: Vec<Piped>,
    /// The words of the command this one pipes into, when there is one.
    pub(super) consumer: Option<Vec<String>>,
    /// For a command a wrapper runs: the original expansion metadata of its
    /// words. The outer shell has expanded them once; retain what remains
    /// unknown for program pins and text a nested shell runs as its program.
    pub(super) outer_words: Vec<Word>,
}

impl SimpleCommand {
    pub(super) fn is_empty(&self) -> bool {
        self.words.is_empty()
            && self.reads.is_empty()
            && self.writes.is_empty()
            && self.stdin.is_empty()
            && self.literal_stdin.is_empty()
    }

    pub(super) fn stdin_texts(&self) -> impl Iterator<Item = &str> {
        let expanded = self.stdin.iter().map(|w| w.text.as_str());
        expanded.chain(self.literal_stdin.iter().map(String::as_str))
    }

    /// A wrapper keeps the source word's metadata when its text is unchanged.
    /// Generated arguments (`xargs -I`) instead use the word that will run.
    pub(super) fn source_word(&self, at: usize) -> &Word {
        let word = &self.words[at];
        self.outer_words
            .get(at)
            .filter(|source| source.text == word.text)
            .unwrap_or(word)
    }

    pub(super) fn words_of_last(&self, n: usize) -> Vec<Word> {
        let start = self.words.len().saturating_sub(n);
        (start..self.words.len())
            .map(|at| self.source_word(at).clone())
            .collect()
    }

    /// The command substitutions the shell expands in each of the last `n`
    /// words: the word's own, or those of the word a wrapper was handed.
    pub(super) fn substitutions_of_last(&self, n: usize) -> Vec<&[String]> {
        let start = self.words.len().saturating_sub(n);
        (start..self.words.len())
            .map(|i| match &self.words[i].substitutions {
                own if !own.is_empty() => own.as_slice(),
                _ => self
                    .outer_words
                    .get(i)
                    .map_or(&[][..], |word| word.substitutions.as_slice()),
            })
            .collect()
    }
}

/// env's split string does not perform shell tilde expansion. Its leading
/// directory option and trailing argv were expanded by the outer shell and
/// retain their original metadata instead.
pub(super) fn restore_env_words(tokens: &mut [Token], tail: &[Word], directory: Option<&Word>) {
    for token in &mut *tokens {
        if let Token::Word(word) = token {
            word.literal.extend(
                word.text
                    .char_indices()
                    .filter(|(_, c)| *c == '~')
                    .map(|(at, _)| at..at + 1),
            );
        }
    }
    if let (Some(source), Some(Token::Word(word))) = (directory, tokens.get_mut(2))
        && word.text == source.text
    {
        *word = source.clone();
    }
    for (token, source) in tokens.iter_mut().rev().zip(tail.iter().rev()) {
        if let Token::Word(word) = token
            && word.text == source.text
        {
            *word = source.clone();
        }
    }
}
