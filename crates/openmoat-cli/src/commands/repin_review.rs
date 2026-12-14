//! What re-pinning over a changed policy accepts, shown before the person
//! agrees: `openmoat doctor --accept`, and `openmoat init` over drift.
//!
//! The lock says that the policy changed, not how. Any process outside the
//! hooks and sandboxes that can write `~/.moat/policy.yaml` could otherwise
//! loosen it and wait for the person's usual `doctor --accept` after a
//! `kernel-integrity` block. So the change is shown as a diff against the
//! policy as last accepted (`integrity/accepted.rs`) and run through the
//! never-widen check (ADR-111), as `openmoat policy edit` and `openmoat
//! policy upgrade` do:
//!
//! - nothing widens: the diff, then `[y/N]`;
//! - something widens, or cannot be ranked: each widening listed, and the
//!   re-pin refused unless the person also gave `--accept-widening` (the flag
//!   `policy upgrade` takes for the same thing), then `[y/N]`;
//! - no trusted copy of the last accepted policy (one an older release
//!   pinned, or a missing or unreadable lock): the previous version is unknown, so the
//!   policy is compared with OpenMoat's default instead and the re-pin is
//!   handled as a widening.
//!
//! The command's own terminal and agent checks run first, and the gate
//! (ADR-117) after: this adds what the person sees, it replaces neither.

use std::io::Write as _;

use anyhow::{Result, bail};
use openmoat_core::DEFAULT_POLICY;
use openmoat_core::widen::Report;
use similar::{Algorithm, udiff::unified_diff};

use super::edit::confirm;
use crate::context::read_policy;
use crate::home::Home;
use crate::integrity::{Lock, accepted, sha256_hex};
use crate::render::{DIFF_CONTEXT_LINES, Deferred};

/// What the person decided about the policy a re-pin would accept.
#[derive(Debug)]
pub(super) enum Review {
    /// The policy is the one the lock pins: nothing to ask.
    Unchanged,
    /// The person accepted the policy shown.
    Accepted(Accepted),
    /// Not accepted; the reason was written. Nothing may be re-pinned.
    Declined,
}

/// The policy a person accepted, and what the policy-change ledger records
/// of it (ADR-117).
#[derive(Debug)]
pub(super) struct Accepted {
    shown: String,
    /// One line each: the widenings, or that the previous version is unknown.
    pub details: Vec<String>,
}

impl Accepted {
    /// Refuse when the policy on disk is no longer the one shown: it changed
    /// while OpenMoat waited for the answer, and re-pinning would accept that
    /// unseen.
    pub fn still_shown(&self, home: &Home) -> Result<()> {
        if read_policy(&home.policy_path())? != self.shown {
            bail!(
                "refusing to re-pin: {} changed while OpenMoat waited for your answer; run the \
                 command again to see the change",
                home.policy_path().display()
            );
        }
        Ok(())
    }
}

/// Whether the policy is one a re-pin under `lock` would newly accept: it is
/// there and drifted from its pin, or there is no readable lock to tell. A
/// policy that is gone is not one: `init` writes the default in its place, and
/// `doctor --accept` refuses a policy that does not lint. `declared`: the
/// policy `init --policy` will write in place of the installed one, compared
/// with the pin before it is written.
pub(super) fn changed(home: &Home, lock: Option<&Lock>, declared: Option<&str>) -> bool {
    let policy = home.policy_path();
    match declared {
        Some(text) => lock.is_none_or(|lock| {
            // no pin for the policy: what it replaces is unknown, so it is
            // reviewed as a change against the default (a widening)
            lock.pinned_digest(&policy)
                .is_none_or(|pin| sha256_hex(text.as_bytes()) != pin)
        }),
        None => policy.is_file() && lock.is_none_or(|lock| lock.verify_one(&policy).is_some()),
    }
}

/// Show what a re-pin under `lock` (`None`: missing or unreadable) would accept of the
/// policy (`declared`, else the installed one; see [`changed`]) and ask
/// `command`'s person; `accept_widening` is the person's `--accept-widening`.
/// `control_plane`: the control plane the release was built for asked
/// (`installer.rs`, ADR-104); the change is still shown and a loosening still
/// needs `--accept-widening`, but nobody is asked `[y/N]`.
pub(super) fn policy(
    home: &Home,
    lock: Option<&Lock>,
    declared: Option<&str>,
    command: &str,
    accept_widening: bool,
    control_plane: bool,
    out: &mut Deferred,
) -> Result<Review> {
    if !changed(home, lock, declared) {
        return Ok(Review::Unchanged);
    }
    let current = match declared {
        Some(text) => text.to_owned(),
        None => read_policy(&home.policy_path())?,
    };
    let previous = lock.and_then(|lock| accepted::previous(home, lock));
    let found = match &previous {
        Some(previous) => against_previous(previous, &current, out)?,
        None => against_default(&current, out)?,
    };
    if found.widens && !accept_widening {
        writeln!(
            out,
            "\nthe lock was not changed: {}. Read what is listed above; if the change is yours, run \
             `{command} --accept-widening` to accept it",
            found.why
        )?;
        return Ok(Review::Declined);
    }
    let question = if found.widens {
        "\nAccept this policy, loosening included, and re-pin the lock? [y/N] "
    } else {
        "\nAccept this policy and re-pin the lock? [y/N] "
    };
    if !control_plane && !confirm(out, question)? {
        writeln!(out, "the lock was not changed")?;
        return Ok(Review::Declined);
    }
    Ok(Review::Accepted(Accepted {
        shown: current,
        details: found.details,
    }))
}

/// What the comparison found.
struct Found {
    /// The re-pin needs `--accept-widening`.
    widens: bool,
    /// Why, completing "the lock was not changed: …".
    why: &'static str,
    /// The policy-change ledger's lines.
    details: Vec<String>,
}

/// The diff from the policy as last accepted and what it widens.
fn against_previous(previous: &str, current: &str, out: &mut Deferred) -> Result<Found> {
    writeln!(out, "The policy changed since it was last accepted:")?;
    let diff = unified_diff(
        Algorithm::Myers,
        previous,
        current,
        DIFF_CONTEXT_LINES,
        Some(("policy.yaml (last accepted)", "policy.yaml (now)")),
    );
    write!(out, "{diff}")?;
    let report = crate::widen::between(previous, current);
    let widens = written(
        &report,
        [
            "This change loosens your policy:",
            "✔ Nothing here moves a call toward allow",
        ],
        out,
    )?;
    let mut details = vec!["policy.yaml changed since it was last accepted".to_owned()];
    details.extend(ledger(&report));
    Ok(Found {
        widens,
        why: "this change loosens the policy (listed above)",
        details,
    })
}

/// Without a trusted copy of the last accepted policy: say so, and compare
/// the policy with OpenMoat's default, so what in it is looser is still seen.
fn against_default(current: &str, out: &mut Deferred) -> Result<Found> {
    writeln!(
        out,
        "The policy changed, and OpenMoat has no copy of the version last accepted (a release \
         before this one kept none), so what changed cannot be shown."
    )?;
    let report = crate::widen::between(DEFAULT_POLICY, current);
    written(
        &report,
        [
            "Compared with OpenMoat's default policy, this policy is looser here:",
            "✔ Compared with OpenMoat's default policy, nothing in this policy moves a call \
             toward allow",
        ],
        out,
    )?;
    let mut details = vec![
        "policy.yaml changed; the version last accepted is unknown, compared with the default"
            .to_owned(),
    ];
    details.extend(ledger(&report));
    Ok(Found {
        widens: true,
        why: "the previous version of the policy is unknown",
        details,
    })
}

/// Write what `report` widens under the first of `[widens, none]`, or the
/// second when nothing does, each naming what was compared; whether it
/// widens, or could not be compared, which counts as widening.
fn written(report: &Result<Report>, [widens, none]: [&str; 2], out: &mut Deferred) -> Result<bool> {
    writeln!(out)?;
    match report {
        Ok(report) if report.widens() || report.unchecked() => {
            writeln!(out, "{widens}")?;
            crate::widen::write_widenings(out, report, false)?;
            writeln!(out, "  {}", crate::widen::summary(report))?;
            Ok(true)
        }
        Ok(report) => {
            writeln!(out, "{none}")?;
            writeln!(out, "  {}", crate::widen::summary(report))?;
            Ok(false)
        }
        Err(error) => {
            writeln!(
                out,
                "✖ the policies could not be compared ({error:#}); counted as loosening"
            )?;
            Ok(true)
        }
    }
}

/// The ledger's lines for `report`.
fn ledger(report: &Result<Report>) -> Vec<String> {
    match report {
        Ok(report) => crate::widen::ledger_lines(report),
        Err(error) => vec![format!("not compared: {error:#}")],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Without the last accepted version, the person is told what the
    /// policy was compared with whichever way the comparison goes, and the
    /// re-pin is held as a loosening either way.
    #[test]
    fn an_unknown_previous_version_names_the_default_it_was_compared_with() {
        let stricter = DEFAULT_POLICY.replacen("\"*\": defer", "\"*\": review", 1);
        let looser = DEFAULT_POLICY.replacen("unattended: review", "unattended: defer", 1);
        for (policy, shown) in [
            (stricter.as_str(), "nothing in this policy moves a call"),
            (looser.as_str(), "this policy is looser here:"),
        ] {
            let mut out = Deferred::capturing();
            let found = against_default(policy, &mut out).unwrap();
            let text = out.captured();
            assert!(
                text.contains("no copy of the version last accepted"),
                "{text}"
            );
            assert!(text.contains("OpenMoat's default policy"), "{text}");
            assert!(text.contains(shown), "{text}");
            assert!(found.widens, "an unknown previous version is held: {text}");
        }
    }

    /// A lock with no pin for the policy cannot vouch for what a declared
    /// policy replaces: it is reviewed, held as a loosening, not installed.
    #[test]
    fn a_declared_policy_the_lock_does_not_pin_is_reviewed_as_a_widening() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::at(dir.path().join("state"));
        let other = dir.path().join("other");
        std::fs::write(&other, "x").unwrap();
        let lock = Lock::pin(&other, std::slice::from_ref(&other)).unwrap();
        assert!(lock.pinned_digest(&home.policy_path()).is_none());
        assert!(changed(&home, Some(&lock), Some(DEFAULT_POLICY)));
        let mut out = Deferred::capturing();
        let review = policy(
            &home,
            Some(&lock),
            Some(DEFAULT_POLICY),
            "openmoat init",
            false,
            true,
            &mut out,
        )
        .unwrap();
        let text = out.captured();
        assert!(matches!(review, Review::Declined), "{text}");
        assert!(text.contains("--accept-widening"), "{text}");
    }

    #[test]
    fn a_narrowing_says_nothing_moves_toward_allow() {
        let stricter = DEFAULT_POLICY.replacen("\"*\": defer", "\"*\": review", 1);
        let mut out = Deferred::capturing();
        let found = against_previous(DEFAULT_POLICY, &stricter, &mut out).unwrap();
        let text = out.captured();
        assert!(!found.widens, "{text}");
        assert!(text.contains("+  \"*\": review"), "{text}");
        assert!(
            text.contains("Nothing here moves a call toward allow"),
            "{text}"
        );
    }
}
