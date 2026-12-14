//! The command a wrapper runs (`sudo rm …` → `rm …`): its words keep how
//! the wrapping command wrote them, quoting and substitutions included, so
//! a program only the running shell names is still noted (`env "$CMD"`).

use super::super::{ClassifyError, MAX_DEPTH, ShellContext, Sink};
use super::{SimpleCommand, classify_simple};
use crate::lexer::Word;

impl SimpleCommand {
    /// Word `at` as written: the word a wrapper was handed while its text is
    /// unchanged, else the word itself (`xargs` adds words of its input).
    pub(super) fn source_word(&self, at: usize) -> &Word {
        let word = &self.words[at];
        self.outer_words
            .get(at)
            .filter(|source| source.text == word.text)
            .unwrap_or(word)
    }

    /// The last `n` words as written ([`Self::source_word`]).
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

/// Classify a wrapper's inner argv (`sudo rm …` → `rm …`) as its own command.
///
/// `outer` holds the original words aligned with `inner`, so program words
/// are noted with their real quoting (`env "$CMD"`) and a nested shell still
/// runs what outer substitutions print (`env sh -c "$(curl URL)"`). Words
/// made up from `xargs` input have no source.
pub(in crate::shell) fn classify_wrapped(
    inner: &[String],
    outer: &[Word],
    ctx: &ShellContext<'_>,
    sink: &mut Sink,
    depth: u8,
) -> Result<(), ClassifyError> {
    if depth >= MAX_DEPTH {
        return Err(ClassifyError::TooDeep);
    }
    // The wrapping command already recorded the variables these words expand,
    // with their quoting; the inner words carry none, so they are not rescanned.
    let cmd = SimpleCommand {
        words: inner
            .iter()
            .map(|t| Word {
                text: t.clone(),
                literal: std::iter::once(0..t.len()).collect(),
                ..Word::default()
            })
            .collect(),
        outer_words: outer.to_vec(),
        ..SimpleCommand::default()
    };
    classify_simple(&cmd, ctx, sink, depth + 1)
}
