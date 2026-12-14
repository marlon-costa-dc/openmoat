//! Words before the command a simple command runs, and names that stand for
//! another command: reserved words, `function` and `coproc` headers, aliases.

use super::classify_into;
use crate::action::AtomicAction;
use crate::lexer::Word;
use crate::shell::tables::RESERVED_PREFIXES;
use crate::shell::{ClassifyError, ShellContext, Sink};

/// The index of the word `words` runs: past reserved words (`do`, `if`, `{`,
/// [`RESERVED_PREFIXES`]) and the names a `function` or `coproc` header gives.
/// A quoted word is never reserved.
///
/// - `function f { cmd`: every word up to the `{` names the function (zsh
///   takes several), so `cmd` is next, as for `f() { cmd`; `function f` alone
///   (its body after `()` or on a later line) runs nothing here. The body is
///   decided where it is written, whether or not `f` is called.
/// - `coproc cmd args` (bash 4 and later) runs `cmd` now; `coproc NAME { cmd`
///   names the coprocess first, which only a compound command allows.
pub(super) fn command_start(words: &[Word]) -> usize {
    let reserved = |w: &Word, text: &str| !w.quoted && w.text == text;
    let mut idx = 0;
    while let Some(word) = words.get(idx).filter(|w| !w.quoted) {
        idx += match word.text.as_str() {
            text if RESERVED_PREFIXES.contains(&text) => 1,
            "function" => words[idx..]
                .iter()
                .position(|w| reserved(w, "{"))
                .unwrap_or(words.len() - idx),
            "coproc" if words.get(idx + 2).is_some_and(|w| reserved(w, "{")) => 2,
            "coproc" => 1,
            _ => break,
        };
    }
    idx
}

/// `alias g='gh auth'`: once aliases are expanded (`shopt -s expand_aliases`
/// in bash, always in zsh), `g token` runs `gh auth token`, which the
/// classifier cannot see at the call. Each definition adds `@alias <name>`,
/// which the `opaque-code` rule holds for review, and its value is classified
/// as a command of its own, so a whole command hidden in it is decided too.
/// Nothing for a program other than `alias`.
pub(super) fn push_aliases(
    argv: &[String],
    program: &str,
    ctx: &ShellContext<'_>,
    sink: &mut Sink,
    depth: u8,
) -> Result<(), ClassifyError> {
    if program != "alias" {
        return Ok(());
    }
    for (name, value) in argv[1..].iter().filter_map(|a| a.split_once('=')) {
        if name.is_empty() || name.starts_with('-') {
            continue;
        }
        sink.push(AtomicAction::Shell {
            argv: vec![ALIAS_TAG.to_owned(), name.to_owned()],
        })?;
        classify_into(value, ctx, sink, depth + 1)?;
    }
    Ok(())
}

/// The tag of an alias definition's atom ([`push_aliases`]).
const ALIAS_TAG: &str = "@alias";
