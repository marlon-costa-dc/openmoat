//! The lockfile check of `openmoat guard` (ADR-139): before `npm ci`, `pnpm
//! install`, `yarn`, `uv sync`, `poetry install`, `pip install -r`, `cargo
//! build` or `go mod download` runs, the lockfile or requirements file it
//! would read gets `policy check-diff`'s supply-chain checks (ADR-125): a
//! look-alike name anywhere in it, and, compared with the copy the last
//! commit holds, an install script, a source outside the registry or a hash
//! changed under the same version.
//!
//! - A finding holds the call at its `check-diff` level (`lockfile-install`),
//!   which the policy's `check_diff.levels` sets as it does for the merge
//!   check; `off` drops it.
//! - A file that is absent is nothing to check. One that is too large, cannot
//!   be read, or is not reached within [`BUDGET`] needs review: what was not
//!   read is never allowed.
//! - The findings of one file are kept in the session's cache rows of the
//!   audit log, keyed by a digest of the file, its committed copy's id and
//!   this build, so an unchanged file is read and hashed but not checked again.
//!
//! The core finds the installs and where they start
//! (`CompiledPolicy::lock_installs`) and checks a file's text
//! (`diffscan::installed`); reading files and git is I/O, so it is done here.

mod files;

use std::time::{Duration, Instant};

use openmoat_audit::{Cached, EventId, Store};
use openmoat_core::diffscan::{self, Hit, Level, Settings};
use openmoat_core::rule_id::LOCKFILE_INSTALL;
use openmoat_core::{Action, CompiledPolicy, Decision, EvalContext, LockInstall, Verdict};
use openmoat_hosts::Host;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::environment::Snapshot;
use crate::push::git::Git;

/// The time reading and checking every file of one call may take, git
/// included, well inside the guard's own deadline.
const BUDGET: Duration = Duration::from_secs(3);

/// A file larger than this is not read: it needs review.
pub(crate) const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// At most this many files are checked for one call; more need review.
const MAX_FILES: usize = 16;

/// The installs of one call and what deciding them needs.
pub struct Installs<'a> {
    listed: Vec<LockInstall>,
    settings: Option<&'a Settings>,
    project: Option<&'a str>,
    git: Option<std::path::PathBuf>,
}

/// One finding as the cache keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Found {
    rule: String,
    level: Level,
    line: Option<usize>,
    reason: String,
}

impl From<Hit> for Found {
    fn from(hit: Hit) -> Self {
        Self {
            rule: hit.rule.to_owned(),
            level: hit.level,
            line: hit.line,
            reason: hit.reason,
        }
    }
}

/// What checking the files of one call found.
#[derive(Debug, Default, PartialEq, Eq)]
struct Outcome {
    /// `(level, reason)` of each finding the policy does not turn off.
    found: Vec<(Level, String)>,
    /// Why part of it was not checked.
    unchecked: Vec<String>,
}

impl<'a> Installs<'a> {
    /// The installs `action` holds under `compiled`, run from `ctx`; git is
    /// the one `snapshot`, the search path `openmoat init` recorded, finds.
    pub fn of(
        compiled: &'a CompiledPolicy<'_>,
        action: &Action,
        ctx: &'a EvalContext,
        snapshot: &Snapshot,
    ) -> Self {
        let listed = compiled.lock_installs(action);
        Self {
            git: (!listed.is_empty())
                .then(|| snapshot.program("git"))
                .flatten(),
            listed,
            settings: compiled.policy().check_diff.as_ref(),
            project: ctx.project.as_deref(),
        }
    }

    /// `decision` after the check: unchanged without an install or when it
    /// already denies; only tightens. `session` names the cache rows.
    pub fn checked(&self, store: &Store, session: (Host, &str), decision: Decision) -> Decision {
        if self.listed.is_empty() || decision.verdict == Verdict::Deny {
            return decision;
        }
        let cache = Cache {
            store,
            host: format!("{}+lockfiles", session.0.id()),
            session: session.1,
        };
        let outcome = self.check(&cache, Instant::now() + budget());
        tightened(decision, outcome)
    }

    fn check(&self, cache: &Cache<'_>, deadline: Instant) -> Outcome {
        let mut outcome = Outcome::default();
        let mut queue = files::to_read(&self.listed, self.project, &mut outcome.unchecked);
        let mut done: Vec<String> = Vec::new();
        while let Some(file) = queue.pop_front() {
            if done.contains(&file.path) {
                continue;
            }
            if done.len() == MAX_FILES {
                outcome.unchecked.push(format!(
                    "`{}` reads more than {MAX_FILES} lockfiles and requirements files",
                    file.command
                ));
                break;
            }
            done.push(file.path.clone());
            if Instant::now() >= deadline {
                outcome.unchecked.push(format!(
                    "{} was not checked within {} ms",
                    self.shown(&file.path),
                    budget().as_millis()
                ));
                continue;
            }
            let text = match files::read(&file.path) {
                Ok(Some(text)) => text,
                Ok(None) => continue,
                Err(why) => {
                    outcome
                        .unchecked
                        .push(format!("{} {why}", self.shown(&file.path)));
                    continue;
                }
            };
            if file.requirements {
                queue.extend(files::included(&file, &text));
            }
            let found = self.findings(cache, &file.path, &text, deadline, &mut outcome.unchecked);
            for hit in found {
                let level = diffscan::rule(&hit.rule).map_or(hit.level, |rule| {
                    let probe = Hit {
                        rule: rule.id,
                        level: hit.level,
                        line: hit.line,
                        reason: String::new(),
                    };
                    Settings::level(self.settings, &probe)
                });
                if level == Level::Off {
                    continue;
                }
                let line = hit.line.map(|n| format!(", line {n}")).unwrap_or_default();
                outcome.found.push((
                    level,
                    format!(
                        "`{}` installs from {}, which {} ({}{line})",
                        file.command,
                        self.shown(&file.path),
                        hit.reason,
                        hit.rule
                    ),
                ));
            }
        }
        outcome
    }

    /// The findings of `text`, read from `path`: from the cache when this
    /// file, with this committed copy, was checked before.
    fn findings(
        &self,
        cache: &Cache<'_>,
        path: &str,
        text: &str,
        deadline: Instant,
        unchecked: &mut Vec<String>,
    ) -> Vec<Found> {
        let (dir, name) = path.rsplit_once('/').unwrap_or((".", path));
        let git = self.git.as_ref().map(|program| {
            Git::new(
                program,
                if dir.is_empty() { "/" } else { dir },
                deadline,
                budget(),
            )
        });
        // the id of the committed copy, when git tracks the file
        let blob = match &git {
            Some(git) => {
                match git.value(&["rev-parse", "--verify", "-q", &format!("HEAD:./{name}")]) {
                    Ok(id) => id,
                    Err(why) => {
                        unchecked.push(format!(
                        "the committed copy of {} could not be read ({}), so its hashes were not \
                         compared",
                        self.shown(path),
                        why.0
                    ));
                        None
                    }
                }
            }
            None => None,
        };
        let key = digest(path, blob.as_deref(), text);
        if let Some(found) = cache.get(&key) {
            return found;
        }
        let base = git
            .as_ref()
            .zip(blob.as_deref())
            .and_then(|(git, id)| files::blob(git, id));
        let found: Vec<Found> = diffscan::installed(path, text, base.as_deref())
            .into_iter()
            .map(Found::from)
            .collect();
        cache.put(&key, &found);
        found
    }

    /// `path` relative to the project when it is inside it.
    fn shown(&self, path: &str) -> String {
        let inside = self
            .project
            .and_then(|p| path.strip_prefix(&format!("{}/", p.trim_end_matches('/'))));
        format!("`{}`", inside.unwrap_or(path))
    }
}

/// Debug builds take the budget from this variable, in milliseconds, so the
/// tests can reach it. Release builds do not read it.
#[cfg(debug_assertions)]
const BUDGET_ENV: &str = "MOAT_TEST_LOCKFILE_BUDGET_MS";

fn budget() -> Duration {
    #[cfg(debug_assertions)]
    if let Some(ms) = std::env::var(BUDGET_ENV)
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
    {
        return Duration::from_millis(ms);
    }
    BUDGET
}

/// The cache key of one file's check: this build, the file's path and
/// content, and the id of its committed copy.
fn digest(path: &str, blob: Option<&str>, text: &str) -> String {
    let mut hash = Sha256::new();
    for part in [
        "lockfile-install/1",
        env!("CARGO_PKG_VERSION"),
        path,
        blob.unwrap_or("-"),
    ] {
        hash.update(part.as_bytes());
        hash.update([0]);
    }
    hash.update(text.as_bytes());
    format!("lockfile:{}", crate::remote::hex(&hash.finalize()))
}

/// The session's cache rows for lockfile checks, beside its taint rows
/// under a host name of their own so neither pushes the other out.
struct Cache<'a> {
    store: &'a Store,
    host: String,
    session: &'a str,
}

impl Cache<'_> {
    fn get(&self, key: &str) -> Option<Vec<Found>> {
        let row = self
            .store
            .session_cache(self.session, &self.host, key)
            .ok()??;
        serde_json::from_str(&row.state).ok()
    }

    /// Best effort: a row not written is checked again next time.
    fn put(&self, key: &str, found: &[Found]) {
        let Ok(state) = serde_json::to_string(found) else {
            return;
        };
        let row = Cached {
            digest: key.to_owned(),
            upto: EventId(1),
            state,
        };
        let _ = self
            .store
            .try_set_session_cache(self.session, &self.host, &row);
    }
}

/// `decision` with the findings and what was not checked.
fn tightened(decision: Decision, outcome: Outcome) -> Decision {
    let mut decision = decision;
    for (level, reason) in outcome.found {
        let verdict = if level == Level::Deny {
            Verdict::Deny
        } else {
            Verdict::Review
        };
        decision = crate::push::tighten(decision, verdict, LOCKFILE_INSTALL, reason);
    }
    for why in outcome.unchecked {
        decision = crate::push::tighten(
            decision,
            Verdict::Review,
            LOCKFILE_INSTALL,
            format!("{why}; an install from a file OpenMoat could not check needs review"),
        );
    }
    decision
}

#[cfg(test)]
mod tests;
