//! Turning sandboxed start on for the agents a person chose, as `openmoat
//! init`'s question and `openmoat confine` both do: the shims, then the two
//! lines that put their directory first on `PATH` (ADR-106, ADR-108 §8).

use std::io::Write as _;
use std::path::Path;

use anyhow::Result;
use openmoat_hosts::{ConfinedRunChecked, Host, Runner};

use super::{Record, Shim, rc, shim_dir};
use crate::home::Home;
use crate::render::Deferred;
use crate::report::Paths;

/// `hook only 0/100 → openmoat run 85/100`: what the agent has today and what
/// `openmoat run`'s default tier would give it here (ADR-108 §2).
pub fn score_change(run: Option<u32>) -> String {
    match run {
        Some(points) => format!("hook only 0/100 → openmoat run {points}/100"),
        None => "hook only 0/100 → openmoat run".to_owned(),
    }
}

/// The answer `openmoat init`'s sandboxed-start question takes on Enter, and
/// the one line that says why (ADR-136).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultAnswer {
    pub yes: bool,
    pub why: String,
}

/// Yes only where `openmoat run` scores 100 here and the real agent passed
/// the weekly job's confined step on this system; no everywhere else.
pub fn default_answer(host: Host, run: Option<u32>) -> DefaultAnswer {
    answer(
        host.display_name(),
        host.spec().weekly.confined_run_checked,
        Runner::this_system(),
        run,
    )
}

/// Whether the real agent passed the weekly confined step on this system, in
/// the words `openmoat confine` and `openmoat status` add to its row.
pub fn evidence(host: Host) -> String {
    evidence_words(
        host.display_name(),
        host.spec().weekly.confined_run_checked,
        Runner::this_system(),
    )
}

fn system(runner: Runner) -> &'static str {
    match runner {
        Runner::Linux => "Linux",
        Runner::Mac => "macOS",
    }
}

fn evidence_words(name: &str, checked: ConfinedRunChecked, here: Option<Runner>) -> String {
    match here {
        Some(runner) if checked.on(runner) => format!(
            "the real {name} passed OpenMoat's weekly run under `openmoat run` on {}",
            system(runner)
        ),
        Some(runner) => format!(
            "the real {name} has not yet passed OpenMoat's weekly run under `openmoat run` on {}",
            system(runner)
        ),
        None => "OpenMoat's weekly check runs no real agent on this system".to_owned(),
    }
}

fn answer(
    name: &str,
    checked: ConfinedRunChecked,
    here: Option<Runner>,
    run: Option<u32>,
) -> DefaultAnswer {
    let evidence = evidence_words(name, checked, here);
    let full = run == Some(100);
    let proven = here.is_some_and(|r| checked.on(r));
    let why = match run {
        _ if full && proven => {
            format!("default yes: `openmoat run` scores 100/100 here and {evidence}")
        }
        Some(points) if points < 100 => {
            format!("default no: `openmoat run` scores {points}/100 here, not 100")
        }
        None => "default no: `openmoat run` has no sandbox here".to_owned(),
        _ => format!("default no: {evidence}"),
    };
    DefaultAnswer {
        yes: full && proven,
        why,
    }
}

/// What typing the shim's command starts confined: the agent, or for a host
/// that serves a port its server alone (`openclaw gateway`).
pub fn what_starts(shim: &Shim) -> String {
    match shim.host.spec().run_listen {
        Some(listen) => match shim.host.spec().run {
            openmoat_hosts::RunFacts::Known { args, .. } if !args.is_empty() => format!(
                "typing `{} {}` starts {} confined; its other commands start as before",
                shim.name,
                args.join(" "),
                listen.what
            ),
            _ => format!("typing `{}` starts it confined", shim.name),
        },
        None => format!("typing `{}` starts it confined", shim.name),
    }
}

/// Write `shims`, and the `PATH` lines into the start-up file of the shell
/// `$SHELL` names once, after a backup; one line to `out` saying what was
/// written. The caller re-pins the lock.
pub fn enable(
    home: &Home,
    shims: &[Shim],
    (user, paths): (&Path, &Paths),
    out: &mut Deferred,
) -> Result<()> {
    let dir = shim_dir(home);
    let shell = std::env::var("SHELL").ok();
    let rc_file = rc::file(user, shell.as_deref());
    let lines = rc::lines(&dir, user);
    let names: Vec<&str> = shims.iter().map(|s| s.name).collect();
    super::write(home, shims)?;
    let Some(file) = rc_file else {
        writeln!(
            out,
            "! sandboxed start  shims in {}; add this line to your shell's start-up file, then \
             open a new shell: {}",
            paths.path(&dir),
            lines.lines().last().unwrap_or_default()
        )?;
        return Ok(());
    };
    let mut record = Record::load(home)?;
    // Lines written by an earlier `init` stay where they are, one file only.
    let written = match &record.rc {
        Some(earlier) => Err(earlier.path.clone()),
        None => Ok(rc::add(home, &file, &lines)?),
    };
    let rc_note = match written {
        Ok(Some(written)) => {
            let backup = if written.created {
                "a new file".to_owned()
            } else {
                let backup = crate::install::backup_path(&file, crate::install::HOOK_BACKUP);
                format!("backup {}", paths.path(&backup))
            };
            record.rc = Some(written);
            record.save(home)?;
            format!("{} puts it first on PATH ({backup})", paths.path(&file))
        }
        Ok(None) => format!("{} already puts it first on PATH", paths.path(&file)),
        Err(earlier) => format!("{} already puts it first on PATH", paths.path(&earlier)),
    };
    writeln!(
        out,
        "✔ sandboxed start  {}: shims in {}; {rc_note}; open a new shell to use it",
        names.join(", "),
        paths.path(&dir)
    )?;
    Ok(())
}

/// What `d` shows for sandboxed start: each shim whole, and the lines added
/// to the start-up file.
pub fn diff(home: &Home, shims: &[Shim], user: &Path, out: &mut Deferred) -> Result<()> {
    let dir = shim_dir(home);
    for shim in shims {
        writeln!(out, "--- {} (new file)", dir.join(shim.name).display())?;
        for line in shim.text.lines() {
            writeln!(out, "+ {line}")?;
        }
    }
    let shell = std::env::var("SHELL").ok();
    if let Some(file) = rc::file(user, shell.as_deref())
        && Record::load(home)?.rc.is_none()
    {
        write!(out, "{}", rc::diff(&file, &rc::lines(&dir, user)))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_score_change_names_both_sides() {
        assert_eq!(
            score_change(Some(85)),
            "hook only 0/100 → openmoat run 85/100"
        );
        assert_eq!(score_change(None), "hook only 0/100 → openmoat run");
    }

    const LINUX_RUN: ConfinedRunChecked = ConfinedRunChecked {
        runners: &[Runner::Linux],
        run: Some("https://example.test/actions/runs/1"),
    };

    /// Yes needs both: the whole score here and a passing real run on this
    /// system (ADR-136). Each answer says why in one line.
    #[test]
    fn the_default_is_yes_only_with_a_full_score_and_a_real_run_here() {
        let yes = answer("Agent X", LINUX_RUN, Some(Runner::Linux), Some(100));
        assert!(yes.yes);
        assert_eq!(
            yes.why,
            "default yes: `openmoat run` scores 100/100 here and the real Agent X passed \
             OpenMoat's weekly run under `openmoat run` on Linux"
        );
        let low = answer("Agent X", LINUX_RUN, Some(Runner::Linux), Some(95));
        assert!(!low.yes);
        assert_eq!(
            low.why,
            "default no: `openmoat run` scores 95/100 here, not 100"
        );
        let none = answer("Agent X", LINUX_RUN, Some(Runner::Linux), None);
        assert!(!none.yes);
        assert_eq!(none.why, "default no: `openmoat run` has no sandbox here");
        let elsewhere = answer("Agent X", LINUX_RUN, Some(Runner::Mac), Some(100));
        assert!(!elsewhere.yes);
        assert_eq!(
            elsewhere.why,
            "default no: the real Agent X has not yet passed OpenMoat's weekly run under \
             `openmoat run` on macOS"
        );
        let unchecked = answer(
            "Agent X",
            ConfinedRunChecked::NONE,
            Some(Runner::Linux),
            Some(100),
        );
        assert!(!unchecked.yes);
        let no_runner = answer("Agent X", LINUX_RUN, None, Some(100));
        assert!(!no_runner.yes);
        assert_eq!(
            no_runner.why,
            "default no: OpenMoat's weekly check runs no real agent on this system"
        );
        for why in [yes.why, low.why, none.why, elsewhere.why, no_runner.why] {
            assert!(!why.contains('\n'), "{why}");
        }
    }

    /// Until a host's spec records a real run, every agent's default stays no.
    #[test]
    fn no_agent_defaults_to_yes_without_recorded_evidence() {
        for host in Host::EVERY {
            if host.spec().weekly.confined_run_checked.runners.is_empty() {
                assert!(!default_answer(host, Some(100)).yes, "{host:?}");
            }
        }
    }
}
