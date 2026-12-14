//! What `init` refuses before it writes anything: a re-pin its checks do not
//! allow, and a binary an agent could replace.

use std::io::Write as _;

use anyhow::{Result, bail};
use openmoat_core::rule_id::KERNEL_INTEGRITY;
use openmoat_core::{DEFAULT_POLICY, Policy};

use super::repin_checks;
use crate::commands::repin_review::{self, Accepted, Review};
use crate::home::Home;
use crate::integrity;
use crate::render::Deferred;
use crate::sandbox::Plan;

/// What [`refuse_repin`] let through.
#[derive(Debug, Default)]
pub(super) struct Repin {
    /// A lock existed before this run.
    pub lock_existed: bool,
    /// The changed policy the person accepted over drift; checked again
    /// just before the re-pin.
    pub policy: Option<Accepted>,
}

/// Refuse, before anything is written, a re-pin [`repin_checks`] does not
/// allow. An unreadable lock counts as drift: `init` at a terminal is how a
/// person recovers from one, and without a terminal it is refused like any
/// other drift. A changed policy is shown and asked about first
/// (`repin_review.rs`), with `--accept-widening` for a loosening; `declared`
/// is the policy `init --policy` will write, reviewed in place of the
/// installed one before anything is written.
pub(super) fn refuse_repin(
    home: &Home,
    declared: Option<&str>,
    accept_widening: bool,
    json: bool,
    out: &mut Deferred,
) -> Result<Repin> {
    let lock_path = home.lock_path();
    let lock_exists = lock_path.exists();
    // The control plane the release was built for re-pins without a person
    // (`installer.rs`, ADR-104); a loosening still needs `--accept-widening`.
    let control_plane = crate::installer::authorized();
    let checks = repin_checks(lock_exists, crate::terminal::interactive(), control_plane);
    let lock = lock_exists.then(|| integrity::Lock::load(&lock_path));
    let drift: Vec<String> = match &lock {
        Some(Ok(lock)) => drift(home, lock, declared),
        Some(Err(error)) => vec![format!("{} cannot be read: {error:#}", lock_path.display())],
        None => Vec::new(),
    };
    if checks.drift && !drift.is_empty() {
        bail!(
            "refusing to re-pin while the policy lock shows drift ({}) and no person is at \
             a terminal:\n  {}\nrun `openmoat doctor` to see what changed, then `openmoat doctor \
             --accept` in a terminal of your own if the changes are yours",
            KERNEL_INTEGRITY,
            drift.join("\n  ")
        );
    }
    if checks.agent {
        crate::terminal::refuse_agent("openmoat init")?;
    }
    let mut policy = None;
    if !drift.is_empty() {
        let pinned = lock.as_ref().and_then(|lock| lock.as_ref().ok());
        if json && repin_review::changed(home, pinned, declared) {
            bail!(
                "refusing to re-pin over a changed policy with `--format json`, which shows no \
                 change: run `openmoat init` without it to see what changed"
            );
        }
        match repin_review::policy(
            home,
            pinned,
            declared,
            "openmoat init",
            accept_widening,
            control_plane,
            out,
        )? {
            Review::Unchanged => {}
            Review::Accepted(accepted) => policy = Some(accepted),
            Review::Declined => {
                out.flush()?;
                bail!("nothing was set up: the changed policy was not accepted");
            }
        }
    }
    // Re-pinning over drift accepts every changed file, and a lock gone while
    // the gate is on is one taken away: either asks the gate (ADR-117). A
    // first `init`, and one over an intact lock, ask nothing.
    if !drift.is_empty() || (!lock_exists && crate::gate::enrolled(home)) {
        let what = if lock_exists {
            "lock re-pinned over drift"
        } else {
            "lock made again while the gate is on"
        };
        let mut details = drift.clone();
        if let Some(accepted) = &policy {
            details.extend(accepted.details.iter().cloned());
        }
        crate::gate::pass(home, "openmoat init")?.record(home, what, &details);
    }
    if !drift.is_empty() {
        writeln!(
            out,
            "! lock drift       re-pinning over: {}",
            drift.join("; ")
        )?;
    }
    Ok(Repin {
        lock_existed: lock_exists,
        policy,
    })
}

/// What re-pinning over `lock` accepts: the files drifted from it, with the
/// installed policy's drift replaced by the `declared` policy's, which `init`
/// writes in its place once the re-pin is allowed.
fn drift(home: &Home, lock: &integrity::Lock, declared: Option<&str>) -> Vec<String> {
    let mut drift = lock.verify();
    let Some(text) = declared else {
        return drift.iter().map(ToString::to_string).collect();
    };
    let installed = lock.verify_one(&home.policy_path());
    drift.retain(|found| Some(found) != installed.as_ref());
    let mut drift: Vec<String> = drift.iter().map(ToString::to_string).collect();
    if repin_review::changed(home, Some(lock), Some(text)) {
        drift.push(format!(
            "{} would be replaced by the declared policy",
            home.policy_path().display()
        ));
    }
    drift
}

/// Refuse, before anything is written, a binary an agent could replace; the
/// sandboxes' writable directories come from the policy `init` will apply:
/// the `declared` one `init --policy` writes in place of the installed one.
pub(super) fn refuse_writable_binary(
    home: &Home,
    binary: &std::path::Path,
    declared: Option<&str>,
) -> Result<()> {
    let policy = match declared {
        Some(text) => Ok(Policy::parse(text)?),
        None if home.policy_path().exists() => home.load_policy(),
        None => Ok(Policy::parse(DEFAULT_POLICY)?),
    };
    // A policy that does not lint is reported by `sandboxes`, which then
    // writes no sandbox, so there are no sandbox grants to check.
    let writable = policy
        .and_then(|p| Plan::for_binary(home, &p, binary))
        .map(|plan| plan.writable_dirs())
        .unwrap_or_default();
    crate::install::self_paths::refuse_writable(binary, &writable)
}
