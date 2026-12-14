//! The credential helpers of an agent session `openmoat proxy` serves
//! (ADR-141): what `openmoat run` sets up for its own agent (ADR-118,
//! `commands/run/helpers.rs`), written into the session's environment file
//! instead, so git and the AWS tools of a session the hook issued a proxy
//! credential to ask the proxy for a minted value.
//!
//! - git: `GIT_CONFIG_*` entries appended after those the command already
//!   has. The file runs as shell code before each command, after the
//!   command's own environment is set, so the entries are counted there, by
//!   a shell function, rather than here: a count the hook saw could replace
//!   an entry the host sets for its commands (`safe.bareRepository`).
//! - AWS: a config file of the session's own, in a folder like its trust
//!   files' (`proxy_ca::session_folder`), and the variables that point the
//!   AWS tools at it.
//!
//! Only minted secrets get a helper: any command of the session can start
//! one, so a long-lived value there would be the agent's. The proxy refuses
//! any other anyway (`Broker::hand_out`). Nothing here holds a value.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use openmoat_core::{Policy, SecretSource};

use crate::commands::run::helpers::{AWS_REMOVED, aws_config, git_entries, quoted};
use crate::home::write_private;

/// The shell function that appends one `GIT_CONFIG_*` entry, and does
/// nothing when `GIT_CONFIG_COUNT` is not a number (git then refuses every
/// command anyway).
const GIT_FUNCTION: &str = "__openmoat_git() { __openmoat_n=${GIT_CONFIG_COUNT:-0}; \
     case $__openmoat_n in ''|*[!0-9]*) return 0 ;; esac; \
     export \"GIT_CONFIG_KEY_$__openmoat_n=$1\" \"GIT_CONFIG_VALUE_$__openmoat_n=$2\" \
     \"GIT_CONFIG_COUNT=$((__openmoat_n + 1))\"; }\n";

/// The policy's secrets with `helper:`, split: a copy of the policy with the
/// minted ones only, and the ids of the others.
fn minted_only(policy: &Policy) -> (Policy, Vec<String>) {
    let mut minted = policy.clone();
    let mut skipped = Vec::new();
    minted.secrets.retain(|s| {
        let keep = s.helper.is_some() && matches!(s.source, SecretSource::Mint(_));
        if s.helper.is_some() && !keep {
            skipped.push(s.id.clone());
        }
        keep
    });
    (minted, skipped)
}

/// The lines that set up git's helpers for `entries` (from [`git_entries`]).
fn git_lines(entries: &[(String, String)]) -> String {
    let mut lines = String::from(GIT_FUNCTION);
    for (key, value) in entries {
        let _ = writeln!(lines, "__openmoat_git {} {}", quoted(key), quoted(value));
    }
    lines.push_str("unset -f __openmoat_git; unset __openmoat_n\n");
    lines
}

/// The lines that point the AWS tools at `config` and the empty `credentials`.
fn aws_lines(config: &Path, credentials: &Path, profile: Option<&str>) -> String {
    let path = |p: &Path| quoted(&crate::context::path_string(p));
    let mut lines = format!(
        "export AWS_CONFIG_FILE={}\nexport AWS_SHARED_CREDENTIALS_FILE={}\n",
        path(config),
        path(credentials)
    );
    match profile {
        Some(profile) => {
            let _ = writeln!(lines, "export AWS_PROFILE={}", quoted(profile));
        }
        None => lines.push_str("unset AWS_PROFILE\n"),
    }
    let _ = writeln!(lines, "unset {}", AWS_REMOVED.join(" "));
    lines
}

/// Write the AWS config file and an empty credentials file in the session's
/// own folder; their paths.
fn write_aws(session: &str, config: &str) -> Result<(PathBuf, PathBuf)> {
    let dir = crate::proxy_ca::session_folder(session, "helpers")?;
    let config_file = dir.join("aws-config");
    let credentials_file = dir.join("aws-credentials");
    write_private(&config_file, config.as_bytes())?;
    write_private(&credentials_file, b"")?;
    crate::key_file::private_folder(&dir, &config_file)?;
    Ok((config_file, credentials_file))
}

/// The lines for a session of `policy` started as `session`, and what its
/// row says; `None` lines when it has no minted secret with `helper:`.
/// `moat` is the binary the helpers run.
pub(super) fn for_session(
    policy: &Policy,
    session: &str,
    moat: &dyn Fn() -> Result<String>,
) -> (Option<String>, Vec<String>) {
    let (minted, skipped) = minted_only(policy);
    let mut notes: Vec<String> = skipped
        .iter()
        .map(|id| {
            format!(
                "secret `{id}` has `helper:` but is not minted, so the session gets no helper \
                 for it (ADR-141)"
            )
        })
        .collect();
    if minted.secrets.is_empty() {
        return (None, notes);
    }
    let moat = match moat() {
        Ok(moat) => moat,
        Err(error) => {
            notes.push(format!("the session gets no credential helper: {error:#}"));
            return (None, notes);
        }
    };
    let mut lines = String::from(
        "# openmoat: git and the AWS tools ask `openmoat proxy` for this session's minted \
         secrets (ADR-141)\n",
    );
    let git = git_entries(&minted, &moat);
    if !git.is_empty() {
        lines.push_str(&git_lines(&git));
    }
    if let Some((config, profile)) = aws_config(&minted, &moat) {
        match write_aws(session, &config) {
            Ok((config, credentials)) => {
                lines.push_str(&aws_lines(&config, &credentials, profile.as_deref()));
            }
            Err(error) => notes.push(format!(
                "the AWS tools get no helper: its files were not written: {error:#}"
            )),
        }
    }
    let ids: Vec<String> = minted
        .secrets
        .iter()
        .map(|s| format!("`{}`", s.id))
        .collect();
    notes.push(format!(
        "the session's git and AWS tools ask `openmoat proxy` for minted {} through their \
         helpers",
        ids.join(", ")
    ));
    (Some(lines), notes)
}

/// The binary this hook runs as, which the helpers start.
pub(super) fn this_binary() -> Result<String> {
    let moat = std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .context("locating the openmoat binary for the credential helpers")?;
    Ok(crate::context::path_string(&moat))
}

#[cfg(test)]
mod tests;
