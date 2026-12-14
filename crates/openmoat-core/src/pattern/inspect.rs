//! The source and command scope a shell pattern describes.
//
// Copyright 2026 Datacosmos
// Author: Marlon Costa <marlon.costa@datacosmos.com.br>
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{ShellPattern, Token, has_glob_syntax};

impl ShellPattern {
    /// The pattern as it was compiled, including a leading `!`.
    #[must_use]
    pub fn source(&self) -> &str {
        &self.source
    }

    /// Whether a pipeline or list operator makes this a whole-pipeline pattern.
    #[must_use]
    pub fn is_pipeline_pattern(&self) -> bool {
        self.tokens.iter().any(|token| {
            matches!(
                token,
                Token::One(_, text) if matches!(text.as_str(), "|" | ";" | "&&" | "||" | "&")
            )
        })
    }

    /// Whether the program word matches, and a literal subcommand matches
    /// when the pattern names one, for explaining a near miss in an allow rule.
    #[must_use]
    pub fn matches_command_head(&self, argv: &[String]) -> bool {
        let Some(first) = argv.first() else {
            return false;
        };
        let mut tokens = self
            .tokens
            .iter()
            .filter(|token| !matches!(token, Token::End));
        let Some(Token::One(program, _)) = tokens.next() else {
            return false;
        };
        if !program.is_match(first) {
            return false;
        }
        if let (Some(second), Some(Token::One(subcommand, source))) = (argv.get(1), tokens.next())
            && !source.starts_with('-')
            && !has_glob_syntax(source)
        {
            return subcommand.is_match(second);
        }
        true
    }
}
