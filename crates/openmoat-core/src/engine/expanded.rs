//! Commands with a word the shell expands as a glob.
//!
//! `touch token; gh auth tok*` runs `gh auth token`: the shell replaces
//! `tok*` with the file names it matches, which may not exist until the line
//! runs. Such a command is matched against every `deny` and `review` shell
//! pattern as the words its globs may become
//! ([`crate::pattern::ShellPattern::expansion_match`]); each command made that
//! way adds the deny or review its rules give, and nothing else, as another
//! spelling of a program does (`aliases.rs`). An allow is never read from
//! what a glob may become.

use super::CompiledPolicy;
use crate::action::AtomicAction;
use crate::verdict::{Decision, Verdict};

impl CompiledPolicy<'_> {
    /// The deny and review decisions of what the glob words of `commands`
    /// may become. A word with `*`, `?` or `[` in a command that has one the
    /// shell expands counts as a glob, quoted or not: stricter, never looser.
    pub(super) fn expanded_commands(&self, commands: &[Vec<String>]) -> Vec<Decision> {
        let patterns: Vec<_> = self
            .deny
            .iter()
            .chain(&self.repo_review)
            .chain(&self.review)
            .flat_map(|group| &group.shell)
            .collect();
        let mut made: Vec<Vec<String>> = Vec::new();
        for argv in commands {
            for pattern in &patterns {
                if let Some(command) =
                    pattern.expansion_match(argv, |w| w.contains(['*', '?', '[']))
                    && !made.contains(&command)
                {
                    made.push(command);
                }
            }
        }
        made.into_iter()
            .filter_map(|argv| self.matched_rules(&AtomicAction::Shell { argv }))
            .filter(|hit| matches!(hit.verdict, Verdict::Deny | Verdict::Review))
            .collect()
    }
}
