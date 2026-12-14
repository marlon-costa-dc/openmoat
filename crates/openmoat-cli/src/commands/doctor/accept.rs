//! `openmoat doctor --accept`: re-pin from a terminal when the policy lints
//! and the lock is not intact, clearing the problems a re-pin fixes. A changed
//! policy is shown and asked about first (`repin_review.rs`); changed hook
//! files are listed and re-pinned as before.

use std::io::Write as _;
use std::path::Path;

use anyhow::{Context as _, Result, bail};

use super::rows::Report;
use super::{Area, foreign_hooks, mcp};
use crate::commands::repin_review::{self, Review};
use crate::home::Home;
use crate::integrity::{self, HookPins};

/// The command, as named in its refusals and in the gate's ledger.
const COMMAND: &str = "openmoat doctor --accept";

/// What the checks found that `--accept` decides on.
pub(super) struct State {
    pub policy_lints: bool,
    pub intact: bool,
    /// The person's `--accept-widening`.
    pub accept_widening: bool,
}

pub(super) fn run(report: &mut Report, home: &Home, binary: &Path, state: &State) -> Result<()> {
    crate::terminal::refuse_agent(COMMAND)?;
    if !crate::terminal::interactive() {
        bail!("`{COMMAND}` must be run by a person in a terminal, not from a hook or script");
    }
    if !state.policy_lints {
        bail!("refusing to pin a policy that does not lint; fix it, then run `{COMMAND}` again");
    }
    writeln!(report.out)?;
    if state.intact {
        // MCP definitions are not files of the lock: accepted on their own, after
        // a person has seen each change.
        if home.lock_path().is_file() {
            mcp::accept(report, home, binary)?;
            foreign_hooks::accept(report, home, binary)?;
        }
        writeln!(report.out, "nothing else to accept: lock is intact")?;
        return Ok(());
    }
    // Without a readable lock there is no telling which hook files to keep
    // pinned, nor what the policy was: `openmoat init` is the way back. A
    // missing lock pins everything afresh, the policy reviewed as unknown.
    let lock = if home.lock_path().exists() {
        Some(
            integrity::Lock::load(&home.lock_path())
                .context("cannot tell which hook files are pinned; run `openmoat init`")?,
        )
    } else {
        None
    };
    let drift = lock
        .as_ref()
        .map(integrity::Lock::verify)
        .unwrap_or_default();
    let policy_drift = lock
        .as_ref()
        .and_then(|lock| lock.verify_one(&home.policy_path()));
    let mut drifted: Vec<String> = match &lock {
        Some(_) => drift.iter().map(ToString::to_string).collect(),
        None => vec![format!("{} is missing", home.lock_path().display())],
    };
    // A changed policy is shown, checked for loosening and asked about.
    let review = repin_review::policy(
        home,
        lock.as_ref(),
        None,
        COMMAND,
        state.accept_widening,
        false,
        &mut report.out,
    )?;
    let accepted = match review {
        Review::Declined => return Ok(()),
        Review::Unchanged => None,
        Review::Accepted(accepted) => Some(accepted),
    };
    // The other files are re-pinned as they are, as before; each is named.
    let others: Vec<_> = drift
        .iter()
        .filter(|d| Some(*d) != policy_drift.as_ref())
        .collect();
    if !others.is_empty() {
        writeln!(report.out, "re-pinning over:")?;
        for d in others {
            writeln!(report.out, "  {d}")?;
        }
    }
    // Re-pinning over drift accepts every changed file: the gate asks (ADR-117).
    let pass = crate::gate::pass(home, COMMAND)?;
    if let Some(accepted) = &accepted {
        accepted.still_shown(home)?;
        drifted.extend(accepted.details.iter().cloned());
    }
    let lock = integrity::repin(home, binary, HookPins::Keep)?;
    pass.record(home, "lock re-pinned over drift", &drifted);
    writeln!(
        report.out,
        "✔ lock re-pinned for {} files",
        lock.entries.len()
    )?;
    report
        .problems
        .retain(|(area, _)| !matches!(area, Area::Lock | Area::Binary));
    mcp::accept(report, home, binary)?;
    foreign_hooks::accept(report, home, binary)
}
