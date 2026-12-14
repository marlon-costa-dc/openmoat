//! The git configuration outside any repository (ADR-138): the person's own
//! (`~/.gitconfig`, `$XDG_CONFIG_HOME/git/config`) and the system's, which
//! git reads in every repository before the repository's own. A program
//! named there (`core.fsmonitor`, `core.sshCommand`, `credential.helper`, a
//! `!` alias) runs for every git command of every agent.

use std::path::{Path, PathBuf};

use super::{Read, program_values, read};

/// The system configuration files git builds read: `/etc/gitconfig` (the
/// default `--prefix=/usr`), Homebrew's on Apple silicon and on Intel, and
/// Git for Windows' (`etc/gitconfig` under its install, and the
/// `ProgramData` file it reads first).
const SYSTEM_FILES: &[&str] = &[
    "/etc/gitconfig",
    "/opt/homebrew/etc/gitconfig",
    "/usr/local/etc/gitconfig",
    "C:\\Program Files\\Git\\etc\\gitconfig",
    "C:\\ProgramData\\Git\\config",
];

/// The person's and the system's git configuration files that exist.
fn files(user_home: &Path) -> Vec<PathBuf> {
    let xdg = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map_or_else(|| user_home.join(".config"), PathBuf::from);
    let mut files = vec![user_home.join(".gitconfig"), xdg.join("git").join("config")];
    files.extend(SYSTEM_FILES.iter().map(PathBuf::from));
    let mut seen = Vec::new();
    for file in files {
        if file.is_file() && !seen.contains(&file) {
            seen.push(file);
        }
    }
    seen
}

/// Each key of the person's and the system's git configuration that makes
/// git run a program, with its file and value, in file order; a file too
/// large to read is left out.
#[must_use]
pub fn user_programs(user_home: &Path) -> Vec<(PathBuf, String, String)> {
    let mut found = Vec::new();
    for file in files(user_home) {
        if let Read::Text(text) = read(&file) {
            for (key, value) in program_values(&text) {
                found.push((file.clone(), key, value));
            }
        }
    }
    found
}
