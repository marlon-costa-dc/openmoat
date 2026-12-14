//! IR globs in the glob syntax of Claude Code's sandbox runtime
//! (`@anthropic-ai/sandbox-runtime`, `src/sandbox/glob-pattern.ts`).
//!
//! The runtime reads `*`, `?`, `**` and sets (`[…]`) in a `denyRead`,
//! `denyWrite`, `allowRead` or `allowWrite` entry, and nothing else: no
//! character escapes another, `{`, `}` and `,` are text, and a set runs from a
//! `[` to the first `]` after it, so `[]]` is not a set but the text `[]]`.
//! An entry with none of `*`, `?`, `[`, `]` is a literal path
//! (`containsGlobChars` in `sandbox-utils.ts`).
//!
//! The IR writes a glob character in a home or moved directory's name as a
//! one-character class (`/h/a[*]b`). Here `[*]`, `[?]` and `[[]` stay sets,
//! which the runtime reads the same way, and `]`, `{`, `}` and `,` are written
//! as themselves, which it reads as text. The same entries become Claude
//! Code's `Read(//…)` and `Edit(//…)` rules, whose gitignore syntax reads
//! them the same way. A name holding `*`, `?`, `[` or `]` still makes the
//! entry a glob, which on Linux the runtime expands when each command starts
//! (reads) or drops (writes), as [`super::Filesystem::linux_glob_names`]
//! reports.

use std::borrow::Cow;

use openmoat_core::Kind;

use super::{Filesystem, Report};
use crate::sandbox::patterns::spliced_class;

/// `pattern`, an IR glob, in the runtime's syntax; unchanged without a
/// one-character class of a spliced name.
pub(super) fn spelling(pattern: &str) -> Cow<'_, str> {
    if !pattern.contains('[') {
        return Cow::Borrowed(pattern);
    }
    let mut out = String::with_capacity(pattern.len());
    let mut rest = pattern;
    while let Some(c) = rest.chars().next() {
        match spliced_class(rest) {
            Some(text @ (']' | '{' | '}' | ',')) => {
                out.push(text);
                rest = &rest[3..];
            }
            Some(_) => {
                out.push_str(&rest[..3]);
                rest = &rest[3..];
            }
            None => {
                out.push(c);
                rest = &rest[c.len_utf8()..];
            }
        }
    }
    Cow::Owned(out)
}

/// Whether the runtime reads `entry` as a glob rather than a literal path.
pub(super) fn is_glob(entry: &str) -> bool {
    entry.contains(['*', '?', '[', ']'])
}

impl Filesystem {
    /// On Linux, the read denies of one place each that the runtime takes for
    /// globs because a directory name holds `*`, `?`, `[` or `]`: it hides
    /// only what they match when each command starts. Their write denies are
    /// among `claude-code.linux-write-globs`.
    pub(super) fn linux_glob_names(&self, report: &mut Report) {
        if self.glob_names.is_empty() {
            return;
        }
        report.allowance(
            Kind::FsRead,
            "claude-code.linux-glob-names",
            self.glob_names.clone(),
            "on Linux the sandbox runtime reads `*`, `?`, `[` and `]` in a directory's name as glob \
             syntax, which has no escape, and hides only the files these match when each \
             command starts: a file created after that stays readable for sandboxed commands; \
             the hook still denies every call that names them",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spliced_names_are_written_as_the_runtime_reads_them() {
        for (ir, runtime) in [
            ("/h/a[*]b/.ssh", "/h/a[*]b/.ssh"),
            ("/h/a[?]b/.ssh", "/h/a[?]b/.ssh"),
            ("/h/a[[]b/.ssh", "/h/a[[]b/.ssh"),
            ("/h/a[]]b/.ssh", "/h/a]b/.ssh"),
            ("/h/a[{]b/.ssh", "/h/a{b/.ssh"),
            ("/h/a[}]b/.ssh", "/h/a}b/.ssh"),
            ("/h/a[,]b/.ssh", "/h/a,b/.ssh"),
            ("/h/x[[]y[]]/.ssh/**", "/h/x[[]y]/.ssh/**"),
            // a class the policy wrote is left as it is
            ("/h/.aws/[ab]*", "/h/.aws/[ab]*"),
            ("/h/.ssh/**", "/h/.ssh/**"),
        ] {
            assert_eq!(spelling(ir), runtime, "{ir}");
        }
        assert!(!is_glob("/h/a{b,c}/.ssh"));
        assert!(is_glob("/h/a]b/.ssh") && is_glob("/h/a[*]b"));
    }
}
