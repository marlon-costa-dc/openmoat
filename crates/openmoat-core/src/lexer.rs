//! POSIX-shell lexer sufficient for policy classification.
//!
//! The lexer does **not** execute anything and does not expand variables; it
//! produces words and control operators so that the classifier (`shell/`) can decompose a
//! command line into simple commands, redirections and nested commands.
//!
//! Supported syntax:
//! - whitespace and newlines; `#` comments at word start;
//! - single quotes, double quotes (with `\"`, `\\`, `\$`, `` \` `` escapes), backslash
//!   escapes outside quotes; `$'…'` decoded like bash (`\x2f`, `\057`, `\u…`, `\'`) into
//!   quoted text, and `$"…"` read as `"…"`;
//! - control operators `|`, `||`, `&`, `&&`, `;`, `(`, `)`, newline;
//! - redirections `<`, `>`, `>>`, `<>`, `&>`, `&>>`, `<&`, `>&`, with optional
//!   leading file-descriptor digits (`2>&1`, `3<file`);
//! - here-documents `<<` / `<<-`: the body (up to the delimiter line) is stdin data,
//!   exposed on a token at the position of the `<<`. With an unquoted delimiter the shell
//!   expands `$( … )`, backticks and `$VAR` in the body, so they are captured as for a
//!   word; a quoted delimiter (`<<'EOF'`, `<<"EOF"`, `<<\EOF`) keeps the body literal;
//! - here-strings `<<<`: a redirect operator whose following word is stdin data; the
//!   word is lexed like any other, so its `$( … )` substitutions are still captured;
//! - command substitution `$( … )` (nesting aware) and backticks; the inner text is
//!   attached to the containing word so it can be classified as its own command.
//!
//! Anything the lexer cannot make sense of is an error; the engine maps lexer
//! errors to `review`, never to `allow`. Brace expansion (`brace.rs`) is a separate
//! step the classifier runs on the tokens, so policy patterns are lexed as written.

mod ansi_c;
mod brace;
mod heredoc;
mod names;
mod operator;
#[cfg(test)]
mod tests;

use std::fmt;
use std::ops::Range;

pub use brace::{MAX_BRACE_WORDS, expand_braces};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operator {
    Pipe,
    And,
    Or,
    Sequence,
    Background,
    OpenParen,
    CloseParen,
    RedirectIn,
    RedirectOut,
    RedirectAppend,
    RedirectReadWrite,
    /// `<&` / `>&`: duplicates a descriptor; the target is a descriptor or `-`.
    DuplicateDescriptor,
    /// `<<<`: the following word is the command's stdin, not a file.
    HereString,
}

impl Operator {
    #[must_use]
    pub fn is_separator(self) -> bool {
        matches!(
            self,
            Self::Pipe | Self::And | Self::Or | Self::Sequence | Self::Background
        )
    }

    #[must_use]
    pub fn is_grouping(self) -> bool {
        matches!(self, Self::OpenParen | Self::CloseParen)
    }

    #[must_use]
    pub fn is_redirect(self) -> bool {
        matches!(
            self,
            Self::RedirectIn
                | Self::RedirectOut
                | Self::RedirectAppend
                | Self::RedirectReadWrite
                | Self::DuplicateDescriptor
                | Self::HereString
        )
    }

    #[must_use]
    pub fn symbol(self) -> &'static str {
        match self {
            Self::Pipe => "|",
            Self::And => "&&",
            Self::Or => "||",
            Self::Sequence => ";",
            Self::Background => "&",
            Self::OpenParen => "(",
            Self::CloseParen => ")",
            Self::RedirectIn => "<",
            Self::RedirectOut => ">",
            Self::RedirectAppend => ">>",
            Self::RedirectReadWrite => "<>",
            Self::DuplicateDescriptor => ">&",
            Self::HereString => "<<<",
        }
    }
}

/// A shell word with quoting removed and nested commands extracted.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Word {
    /// The word with quotes and escapes resolved. `$VAR` text is preserved.
    pub text: String,
    /// True if any part of the word was quoted (affects glob/host heuristics).
    pub quoted: bool,
    /// True if an unquoted, unescaped `*`, `?` or `[` is part of the word: the
    /// shell replaces such a word with the file names it matches.
    pub glob: bool,
    /// Byte ranges of `text` from single quotes, a backslash-escaped `$` (`\$`)
    /// or an already-expanded value: the shell does not expand a `$` there.
    /// A `~` after another word fragment is literal too, even if expansion
    /// later removes that fragment or it was an empty quote.
    pub literal: Vec<Range<usize>>,
    /// Byte ranges of `text` taken from unquoted, unescaped source: only there
    /// are `{`, `,` and `}` brace syntax (`brace.rs`).
    pub unquoted: Vec<Range<usize>>,
    /// Inner text of every `$( … )` / `` ` … ` `` found inside the word.
    pub substitutions: Vec<String>,
}

impl Word {
    /// Quoting or an earlier expansion keeps a leading tilde literal.
    pub(crate) fn literal_tilde(&self) -> bool {
        if !self.text.starts_with('~') {
            return false;
        }
        let end = self.text.find('/').unwrap_or(self.text.len());
        self.literal
            .iter()
            .any(|span| span.start <= end && span.end > 0)
            || !self
                .unquoted
                .iter()
                .any(|span| span.start == 0 && span.end >= end)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Token {
    Word(Word),
    Operator(Operator),
    /// A here-document body: stdin data. Unless `literal`, `body` is expanded like a
    /// double-quoted word (escapes resolved, substitutions captured).
    HereDoc {
        body: Word,
        literal: bool,
    },
}

/// Why a command line could not be tokenised. Any of these makes the action `review`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum LexError {
    #[error("unterminated single quote")]
    UnterminatedSingleQuote,
    #[error("unterminated double quote")]
    UnterminatedDoubleQuote,
    #[error("unterminated `$(` command substitution")]
    UnterminatedSubstitution,
    #[error("unterminated backtick substitution")]
    UnterminatedBacktick,
    #[error("here-document `{delimiter}` has no terminating line")]
    UnterminatedHereDoc { delimiter: String },
    #[error("command ends with a backslash")]
    TrailingBackslash,
    #[error("command exceeds {max} bytes")]
    TooLong { max: usize },
    #[error("`$( … )` nested more than {MAX_SUBSTITUTION_DEPTH} deep")]
    TooDeep,
    #[error("braces expand past what can be checked ({MAX_BRACE_WORDS} words)")]
    TooManyBraceWords,
    #[error("`$'…'` decodes to a NUL byte, bytes that are not text or an escape not understood")]
    AnsiC,
}

/// Upper bound on input size; larger commands are refused (and therefore `review`).
pub const MAX_COMMAND_BYTES: usize = 64 * 1024;

/// How deep `$( … )` may nest before the line is refused (and therefore `review`):
/// each level's end is found by a lexer of its own.
pub const MAX_SUBSTITUTION_DEPTH: usize = 64;

/// Tokenise a command line.
pub fn lex(input: &str) -> Result<Vec<Token>, LexError> {
    if input.len() > MAX_COMMAND_BYTES {
        return Err(LexError::TooLong {
            max: MAX_COMMAND_BYTES,
        });
    }
    Lexer::new(input).run()
}

struct Lexer {
    chars: Vec<char>,
    pos: usize,
    tokens: Vec<Token>,
    pending_heredocs: Vec<heredoc::Pending>,
    current: Option<Word>,
    /// Offsets into the current word's text where its quoting changed (a quote
    /// or an escape began or ended), where a variable name ends (`names.rs`).
    boundaries: Vec<usize>,
    /// Set while this lexer finds where a `$( … )` ends ([`Lexer::substitution_end`]).
    closing: Option<Closing>,
    /// How many `$( … )` this lexer is inside.
    nesting: usize,
}

/// What a lexer finding the end of `$( … )` tracks: the `)` that ends it is the
/// first one the shell would not match, so comments, quotes, here-document
/// bodies and nested substitutions are read by the same rules as the rest of
/// the line, and a `case` pattern's `)` does not end it.
#[derive(Debug, Default)]
struct Closing {
    /// `(` operators not yet closed.
    depth: usize,
    /// `case` commands not yet closed by `esac`.
    cases: usize,
    /// Whether the next word starts a command.
    command_start: bool,
}

impl Lexer {
    fn new(src: &str) -> Self {
        Self {
            chars: src.chars().collect(),
            pos: 0,
            tokens: Vec::new(),
            pending_heredocs: Vec::new(),
            current: None,
            boundaries: Vec::new(),
            closing: None,
            nesting: 0,
        }
    }

    /// Where the `$( … )` whose text starts at the current position ends: the
    /// index of its closing `)`. A lexer of its own reads it, by the same
    /// rules as the rest of the line; it borrows the input and gives it back.
    fn substitution_end(&mut self) -> Result<usize, LexError> {
        if self.nesting >= MAX_SUBSTITUTION_DEPTH {
            return Err(LexError::TooDeep);
        }
        let mut sub = Self {
            chars: std::mem::take(&mut self.chars),
            pos: self.pos,
            tokens: Vec::new(),
            pending_heredocs: Vec::new(),
            current: None,
            boundaries: Vec::new(),
            closing: Some(Closing {
                command_start: true,
                ..Closing::default()
            }),
            nesting: self.nesting + 1,
        };
        let end = sub.scan();
        self.chars = std::mem::take(&mut sub.chars);
        end?.ok_or(LexError::UnterminatedSubstitution)
    }

    /// In a lexer finding the end of `$( … )`: whether the `)` at the current
    /// position ends it. Any other `(` or `)` is counted.
    fn closes_substitution(&mut self, c: char) -> bool {
        if self.closing.is_none() {
            return false;
        }
        if c == ')' {
            // A `)` ends the word before it: an `esac` right before it counts.
            self.flush_word();
        }
        let Some(closing) = self.closing.as_mut() else {
            return false;
        };
        match c {
            '(' => closing.depth += 1,
            ')' if closing.depth > 0 => closing.depth -= 1,
            ')' if closing.cases == 0 => return true,
            _ => {}
        }
        false
    }

    /// Note that the quoting changes here, at the end of the current word's text.
    fn boundary(&mut self) {
        let at = self.current.as_ref().map_or(0, |w| w.text.len());
        self.boundaries.push(at);
        if let Some(word) = &mut self.current
            && word.text.starts_with('~')
            && !word.text.contains('/')
        {
            // Quoting inside a tilde prefix, even an empty quote, prevents
            // its expansion. Quoting after its slash does not.
            word.literal.push(0..1);
        }
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<char> {
        self.chars.get(self.pos + offset).copied()
    }

    fn bump(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += 1;
        Some(c)
    }

    fn word(&mut self) -> &mut Word {
        self.current.get_or_insert_with(Word::default)
    }

    fn flush_word(&mut self) {
        let boundaries = std::mem::take(&mut self.boundaries);
        if let Some(mut w) = self.current.take() {
            if let Some(pending) = self.awaiting_delimiter() {
                // The word following `<<` is the delimiter, not an argument.
                pending.literal |= w.quoted;
                pending.delimiter = Some(w.text);
                return;
            }
            names::end_names(&mut w, &boundaries);
            if let Some(closing) = self.closing.as_mut() {
                let bare = !w.quoted;
                if bare && closing.command_start && w.text == "case" {
                    closing.cases += 1;
                } else if bare && w.text == "esac" {
                    closing.cases = closing.cases.saturating_sub(1);
                }
                closing.command_start = false;
            }
            self.tokens.push(Token::Word(w));
        }
    }

    fn push_operator(&mut self, op: Operator) {
        self.flush_word();
        if let Some(closing) = self.closing.as_mut() {
            closing.command_start = op.is_separator() || op.is_grouping();
        }
        self.tokens.push(Token::Operator(op));
    }

    fn run(mut self) -> Result<Vec<Token>, LexError> {
        self.scan()?;
        self.flush_word();
        // `<<` at end of input with no delimiter: treat as plain input redirect.
        if let Some(delimiter) = self
            .pending_heredocs
            .iter()
            .find_map(|h| h.delimiter.clone())
        {
            return Err(LexError::UnterminatedHereDoc { delimiter });
        }
        Ok(self.tokens)
    }

    /// Read to the end of the input, or, finding the end of `$( … )`, to its
    /// closing `)`, whose index is returned.
    fn scan(&mut self) -> Result<Option<usize>, LexError> {
        while let Some(c) = self.peek() {
            if self.closes_substitution(c) {
                return Ok(Some(self.pos));
            }
            if let Some(first) = operator::First::of(c) {
                self.operator(first);
                continue;
            }
            match c {
                ' ' | '\t' | '\r' => {
                    self.bump();
                    self.flush_word();
                }
                '\n' => {
                    self.bump();
                    self.flush_word();
                    self.consume_heredoc_bodies()?;
                    if let Some(closing) = self.closing.as_mut() {
                        closing.command_start = true;
                    }
                    self.tokens.push(Token::Operator(Operator::Sequence));
                }
                '#' if self.current.is_none() => {
                    while self.peek().is_some_and(|c| c != '\n') {
                        self.bump();
                    }
                }
                '\'' => {
                    self.bump();
                    if self.take_unquoted_dollar() {
                        self.boundary();
                        self.ansi_c_quoted()?;
                    } else {
                        self.boundary();
                        self.single_quoted()?;
                    }
                    self.boundary();
                }
                '"' => {
                    self.bump();
                    // `$"…"` (locale translation) is a double-quoted string
                    self.take_unquoted_dollar();
                    self.boundary();
                    self.double_quoted()?;
                    self.boundary();
                }
                '\\' => {
                    self.bump();
                    match self.bump() {
                        Some('\n') => {}
                        Some(escaped) => {
                            if let Some(pending) = self.awaiting_delimiter() {
                                pending.literal = true;
                            }
                            self.boundary();
                            if escaped == '$' {
                                self.escaped_dollar();
                            } else {
                                self.word().text.push(escaped);
                            }
                            self.boundary();
                        }
                        None => return Err(LexError::TrailingBackslash),
                    }
                }
                '`' => {
                    self.bump();
                    self.backtick()?;
                }
                '$' if self.peek_at(1) == Some('(') => {
                    self.pos += 2;
                    self.dollar_paren()?;
                }
                _ => {
                    self.bump();
                    let continued = self.current.is_some();
                    let word = self.word();
                    word.glob |= matches!(c, '*' | '?' | '[');
                    let at = word.text.len();
                    word.text.push(c);
                    if c == '~' && continued {
                        word.literal.push(at..word.text.len());
                    }
                    match word.unquoted.last_mut() {
                        Some(run) if run.end == at => run.end = word.text.len(),
                        _ => word.unquoted.push(at..word.text.len()),
                    }
                }
            }
        }
        Ok(None)
    }

    /// Take off the `$` that ends the current word, when the shell reads it as the
    /// start of `$'…'` or `$"…"`: unquoted, and not the second half of `$$`.
    fn take_unquoted_dollar(&mut self) -> bool {
        let Some(word) = self.current.as_mut() else {
            return false;
        };
        let Some(run) = word
            .unquoted
            .last_mut()
            .filter(|r| r.end == word.text.len())
        else {
            return false;
        };
        let dollars = word.text[run.clone()]
            .bytes()
            .rev()
            .take_while(|&b| b == b'$')
            .count();
        if dollars % 2 == 0 {
            return false;
        }
        word.text.pop();
        run.end -= 1;
        if run.start == run.end {
            word.unquoted.pop();
        }
        true
    }

    fn single_quoted(&mut self) -> Result<(), LexError> {
        let word = self.word();
        word.quoted = true;
        let start = word.text.len();
        loop {
            match self.bump() {
                Some('\'') => {
                    let word = self.word();
                    if word.text.len() > start {
                        word.literal.push(start..word.text.len());
                    }
                    return Ok(());
                }
                Some(c) => self.word().text.push(c),
                None => return Err(LexError::UnterminatedSingleQuote),
            }
        }
    }

    /// A `\$`, unquoted, in double quotes or in an unquoted here-document body: the
    /// shell passes a plain `$` and expands nothing there, as inside single quotes,
    /// so the `$` is marked literal (`awk "{print \$2}"` gives awk `{print $2}`).
    fn escaped_dollar(&mut self) {
        let word = self.word();
        let at = word.text.len();
        word.text.push('$');
        word.literal.push(at..word.text.len());
    }

    fn double_quoted(&mut self) -> Result<(), LexError> {
        self.word().quoted = true;
        self.expanding(Some('"'))
    }

    /// Text where only `\`, `$( … )`, backticks and `$VAR` are special: the inside of
    /// double quotes (`close` = `"`) or an unquoted here-document body (`close` = `None`).
    fn expanding(&mut self, close: Option<char>) -> Result<(), LexError> {
        loop {
            match self.bump() {
                Some(c) if Some(c) == close => return Ok(()),
                Some('\\') => match self.bump() {
                    Some('$') => self.escaped_dollar(),
                    Some(c @ ('\\' | '`')) => self.word().text.push(c),
                    Some(c) if Some(c) == close => self.word().text.push(c),
                    Some('\n') => {}
                    Some(c) => {
                        self.word().text.push('\\');
                        self.word().text.push(c);
                    }
                    None if close.is_none() => self.word().text.push('\\'),
                    None => return Err(LexError::UnterminatedDoubleQuote),
                },
                Some('`') => self.backtick()?,
                Some('$') if self.peek() == Some('(') => {
                    self.bump();
                    self.dollar_paren()?;
                }
                Some(c) => self.word().text.push(c),
                None if close.is_none() => return Ok(()),
                None => return Err(LexError::UnterminatedDoubleQuote),
            }
        }
    }

    /// `$( … )`; the inner text is recorded as a substitution. Its end is the
    /// `)` the shell would close it at ([`Lexer::substitution_end`]): a `)` in a
    /// comment, a quoted string, a here-document body or a `case` pattern
    /// inside does not end it.
    fn dollar_paren(&mut self) -> Result<(), LexError> {
        let start = self.pos;
        let end = self.substitution_end()?;
        let inner: String = self.chars[start..end].iter().collect();
        self.pos = end + 1;
        let w = self.word();
        w.quoted = true;
        w.substitutions.push(inner.trim().to_owned());
        w.text.push_str("$(…)");
        Ok(())
    }

    /// `` `…` ``; the inner text is recorded as a substitution as the shell runs
    /// it: a backslash before `` ` ``, `\` or `$` is removed first, so a nested
    /// `` \`…\` `` is a substitution of its own when the inner text is read.
    fn backtick(&mut self) -> Result<(), LexError> {
        let mut inner = String::new();
        while let Some(c) = self.bump() {
            match c {
                '\\' => match self.bump() {
                    Some(e @ ('`' | '\\' | '$')) => inner.push(e),
                    Some(e) => {
                        inner.push('\\');
                        inner.push(e);
                    }
                    None => return Err(LexError::UnterminatedBacktick),
                },
                '`' => {
                    let w = self.word();
                    w.quoted = true;
                    w.substitutions.push(inner.trim().to_owned());
                    w.text.push_str("`…`");
                    return Ok(());
                }
                c => inner.push(c),
            }
        }
        Err(LexError::UnterminatedBacktick)
    }
}

impl fmt::Display for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Word(w) => f.write_str(&w.text),
            Self::Operator(op) => f.write_str(op.symbol()),
            Self::HereDoc { .. } => f.write_str("<<heredoc"),
        }
    }
}
