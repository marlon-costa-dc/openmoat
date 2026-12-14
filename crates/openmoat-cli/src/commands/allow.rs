//! `moat allow`: turn a `review` (a shell command or a file action) into a session
//! grant or a standing rule, allow a site or a directory, until removed or for a
//! while (`--for`), remove a standing rule, or remove those that ended (`--prune`).

use std::io::Write as _;
use std::path::Path;

use anyhow::{Context as _, Result, bail, ensure};
use openmoat_audit::Event;
use openmoat_core::rule_id::{KERNEL_INTEGRITY, SESSION_TAINT, SESSION_WRITTEN_CODE};
use openmoat_core::{Action, PathResolver as _, RuleGroup, Verdict};

use crate::approvals::{self, Entry, GRANT_TTL_MS, Grants, Overlay};
use crate::cli::AllowArgs;
use crate::context::{absolute, path_string};
use crate::exit::Code;
use crate::home::Home;
use crate::integrity::{self, HookPins};
use crate::realpath::FsPathResolver;
use crate::render::{self, Deferred};

mod expiry;

/// How many recent events `--last` searches for the newest `review` it can approve.
const LAST_ASK_SEARCH: usize = 200;

pub fn run(args: &AllowArgs) -> Result<Code> {
    let (home, checkpoint) = checked_home()?;
    let mut out = Deferred::default();
    expiry::check_for(args)?;
    if args.prune {
        if !expiry::prune(&home, &mut out)? {
            out.finish()?;
            return Ok(Code::Ok);
        }
        repin(&home, &checkpoint, out)?;
        return sync_sandboxes();
    }
    if args.site.is_some() || args.dir.is_some() || args.remove.is_some() {
        change_overlay(&home, args, &mut out)?;
        repin(&home, &checkpoint, out)?;
        return sync_sandboxes();
    }
    let (who, action) = match (&args.command, args.last) {
        (Some(command), false) => (
            Who {
                host: args.host.map(|h| h.id().to_owned()),
                session: args.session.clone(),
                project: project_in(args.project.as_deref())?,
            },
            Action::Shell {
                command: command.trim().to_owned(),
            },
        ),
        (None, true) => {
            let event = newest_review(&home.open_audit()?)?
                .context("no recent `review` for a shell command or a file in the audit log")?;
            let action = reviewed(&event)?;
            let last = format!(
                "last review: {} on {} (session {}), {} ago, wanted to {}",
                event.id,
                event.host,
                event.session_id,
                crate::time::duration(crate::time::now_ms().saturating_sub(event.ts_ms)),
                approvals::describe(&action)
            );
            render::line(&mut out, &last)?;
            // A permanent rule is an allow, and code the session wrote needs review
            // whatever allows the command (ADR-039): only a session grant answers it.
            if args.always && event.rules.iter().any(|r| r == SESSION_WRITTEN_CODE) {
                out.finish()?;
                bail!(
                    "it runs code this session wrote, which needs review whatever a rule allows; run \
                     `openmoat allow --last` without --always to approve it for this session"
                );
            }
            // The newest review of any agent session: say which one before approving
            // it, so a person never approves a call they did not see.
            let taint = !args.always && event.rules.iter().any(|r| r == SESSION_TAINT);
            let answer = if taint {
                writeln!(
                    out,
                    "  it needs review because the session read untrusted content earlier; `s` \
                     approves every protected write of this session until it reads \
                     untrusted content again"
                )?;
                super::edit::answer(&mut out, "Approve it? [y/s/N] ")?
            } else {
                super::edit::answer(&mut out, "Approve it? [y/N] ")?
            };
            let covers_taint = match answer.as_str() {
                "y" | "yes" => false,
                "s" if taint => true,
                _ => {
                    writeln!(out, "nothing approved")?;
                    out.finish()?;
                    return Ok(Code::Ok);
                }
            };
            // The person read the lock's state before the question; what changed
            // since is not what they approved over.
            checkpoint.verify(&home, &[])?;
            let who = Who::of(&event)?;
            let approval = Approval {
                always: args.always,
                covers_taint,
                for_ms: args.for_ms,
            };
            return approve(&home, &checkpoint, who, &action, approval, out);
        }
        _ => bail!("give a command, or --last to take the most recent review"),
    };
    let approval = Approval {
        always: args.always,
        covers_taint: false,
        for_ms: args.for_ms,
    };
    approve(&home, &checkpoint, who, &action, approval, out)
}

/// What an approval writes: a standing rule (`always`), which ends after
/// `for_ms` when given, or a session grant, which with `covers_taint` also
/// answers the session's other taint reviews.
#[derive(Clone, Copy)]
struct Approval {
    always: bool,
    covers_taint: bool,
    for_ms: Option<i64>,
}

/// Approve exactly `action` (from [`reviewed`]) of `event` for its host session,
/// or for good with `always`: the home screen's answer, with the same checks as
/// `run`.
pub(super) fn run_for(event: &Event, action: &Action, always: bool) -> Result<Code> {
    let (home, checkpoint) = checked_home()?;
    let who = Who::of(event)?;
    let approval = Approval {
        always,
        covers_taint: false,
        for_ms: None,
    };
    approve(
        &home,
        &checkpoint,
        who,
        action,
        approval,
        Deferred::default(),
    )
}

/// The host session a grant is for, and the project it applies in
/// ([`approvals::project_of`]).
struct Who {
    host: Option<String>,
    session: Option<String>,
    project: String,
}

impl Who {
    /// The session of a call held for review, in the project of its working
    /// directory; a call recorded without one is taken as held for review in the
    /// current directory, where the person approves it.
    fn of(event: &Event) -> Result<Self> {
        Ok(Self {
            host: Some(event.host.clone()),
            session: Some(event.session_id.clone()),
            project: project_in(event.cwd.as_deref().map(Path::new))?,
        })
    }
}

/// The project of `dir`, or of the current directory without one.
fn project_in(dir: Option<&Path>) -> Result<String> {
    let dir = match dir {
        Some(dir) => absolute(dir)?,
        None => std::env::current_dir().context("determining the current directory")?,
    };
    Ok(approvals::project_of(&dir, &crate::home::user_home()?))
}

/// The state directory, once a person at a terminal is confirmed and the lock
/// shows no drift, with the lock as it was then.
fn checked_home() -> Result<(Home, integrity::Checkpoint)> {
    crate::terminal::refuse_agent("openmoat allow")?;
    if !crate::terminal::interactive() {
        bail!("`openmoat allow` must be run by a person in a terminal, not from a hook or script");
    }
    let home = Home::locate()?;
    home.require_exists()?;
    // The re-pin below covers every pinned file, so approving one command over a
    // drifted lock would also accept a tampered policy or hook unseen. Without a
    // lock there is nothing to accept yet and the re-pin creates one.
    if home.lock_path().exists()
        && let Some(deny) = integrity::violation(&home)?
    {
        bail!(
            "refusing to approve while the policy lock shows drift ({}):\n  {}",
            KERNEL_INTEGRITY,
            deny.reasons.join("\n  ")
        );
    }
    let checkpoint = integrity::Checkpoint::take(&home)?;
    Ok((home, checkpoint))
}

/// Write the session grant, or with `always` the permanent rule, then re-pin
/// over `checkpoint`; a permanent file rule also updates the agents'
/// sandboxes. With `covers_taint` the session grant also answers the session's
/// other taint reviews from untrusted content ([`approvals::Grant::covers_taint`]).
fn approve(
    home: &Home,
    checkpoint: &integrity::Checkpoint,
    who: Who,
    action: &Action,
    approval: Approval,
    mut out: Deferred,
) -> Result<Code> {
    let Approval {
        always,
        covers_taint,
        for_ms,
    } = approval;
    // After every question: the code confirms what the person just agreed to.
    let pass = crate::gate::pass(home, "openmoat allow")?;
    let what = format!(
        "{} {}",
        if always {
            "permanent rule:"
        } else {
            "session grant:"
        },
        approvals::describe(action)
    );
    if always {
        let path = home.overlay_path();
        let mut overlay = Overlay::load(&path)?;
        let rule = if let Action::Shell { command } = action {
            overlay.allow_command(command)?.clone()
        } else {
            let (reads, writes) = approvals::files(action);
            overlay
                .allow_files(&spellings(reads), &spellings(writes))?
                .clone()
        };
        let ends = expiry::set(&mut overlay, &rule.id, for_ms);
        render::line(&mut out, &will_allow(&rule))?;
        overlay.save(&path)?;
        if let Action::Shell { command } = action {
            let kind = if for_ms.is_some() { "" } else { "permanent " };
            let added = format!("✔ {kind}rule {} allows shell \"{command}\"", rule.id);
            render::line(&mut out, &added)?;
        } else {
            writeln!(out, "✔ added to {}:", path.display())?;
            for line in openmoat_core::yaml::to_string(&[&rule])?.lines() {
                render::line(&mut out, &format!("    {line}"))?;
            }
            writeln!(
                out,
                "  `openmoat allow --dir <dir>` allows a whole directory, `openmoat policy edit` any pattern"
            )?;
        }
        writeln!(out, "  {ends}")?;
        writeln!(out, "  undo: openmoat allow --remove {}", rule.id)?;
        warn_if_shadowed(home, &rule.id, &mut out)?;
    } else {
        let session = who.session.context(
            "give --host and --session for a session grant, --always for a permanent rule, or --last",
        )?;
        let host = who.host.context("--session needs --host")?;
        let scope = approvals::Scope {
            host: &host,
            session_id: &session,
            project: &who.project,
        };
        if openmoat_hosts::is_unknown_session(&session) {
            bail!(
                "this call came with no session id, so a session grant would hold in every \
                 session that sends none; approve it in the agent, or give --always for a \
                 permanent rule you can remove with `openmoat allow --remove`"
            );
        }
        let path = home.grants_path();
        let mut grants = Grants::load(&path)?;
        let now = crate::time::now_ms();
        // The newest event so far: a taint review is answered only if the session
        // read nothing untrusted after it, whatever the clock says.
        let seen = home.open_audit()?.latest_id()?.map_or(0, |id| id.0);
        grants.grant(scope, action, now, Some(seen));
        if covers_taint {
            grants.cover_taint(scope, action);
        }
        grants.save(&path, now)?;
        let granted = format!(
            "✔ session {session} on {host} may {} for {}",
            approvals::describe(action),
            crate::time::duration(GRANT_TTL_MS)
        );
        render::line(&mut out, &granted)?;
        if covers_taint {
            writeln!(
                out,
                "  and every protected write of this session until it reads untrusted content again"
            )?;
        }
        let resume = openmoat_hosts::Host::EVERY
            .into_iter()
            .find(|h| h.id() == host)
            .and_then(|h| h.spec().resume_hint)
            .map(|hint| format!(" ({hint})"))
            .unwrap_or_default();
        writeln!(
            out,
            "  only in this agent session: a new session needs review again{resume}"
        )?;
        if matches!(action, Action::Shell { .. }) || covers_taint {
            render::line(
                &mut out,
                &format!(
                    "  only in project {}: elsewhere it needs review again",
                    who.project
                ),
            )?;
        }
    }
    pass.record(home, &what, &[]);
    repin(home, checkpoint, out)?;
    // a command rule is the hook's alone; a file rule is also a sandbox grant
    if always && !matches!(action, Action::Shell { .. }) {
        return sync_sandboxes();
    }
    Ok(Code::Ok)
}

/// A rule that names a directory, a file or a host changes what the agents'
/// OS sandboxes may reach, so write them now, as `moat sandbox sync` does:
/// until then a sandboxed command still meets the old settings.
fn sync_sandboxes() -> Result<Code> {
    println!("Updating the agents' sandbox settings:");
    super::sandbox::sync()
}

/// What a permanent rule from `--always` will match, printed before it is
/// written: shell rules are prefixes (`Overlay::allow_command`), file rules
/// name exact paths.
fn will_allow(rule: &RuleGroup) -> String {
    let what = if rule.shell.is_empty() {
        let files: Vec<String> = [("read", &rule.fs_read), ("write", &rule.fs_write)]
            .iter()
            .filter(|(_, paths)| !paths.is_empty())
            .map(|(verb, paths)| format!("{verb} exactly {}", paths.join(", ")))
            .collect();
        format!("{} (no other path)", files.join(" and "))
    } else {
        // an install's near-miss atoms (`Overlay::allow_command`) are named apart
        let (near_misses, commands): (Vec<&str>, Vec<&str>) = rule
            .shell
            .iter()
            .map(String::as_str)
            .partition(|p| p.starts_with("@package-near-miss "));
        let notes: String = near_misses
            .iter()
            .filter_map(|atom| {
                let mut words = atom.split(' ').skip(2);
                let (name, popular) = (words.next()?, words.next()?);
                Some(format!(", even though \"{name}\" is not \"{popular}\""))
            })
            .collect();
        format!(
            "{} (and the same command with extra arguments){notes}",
            commands.join(", ")
        )
    };
    format!("will allow: {what}; deny rules still win")
}

/// Each path as held for review and with its symlinks resolved, since the hook checks a
/// path both ways and the stricter answer wins.
fn spellings(paths: &[String]) -> Vec<String> {
    let mut out = paths.to_vec();
    for real in paths.iter().filter_map(|p| FsPathResolver.resolve(p)) {
        if !out.contains(&real) {
            out.push(real);
        }
    }
    out
}

/// Re-pin over `checkpoint`, accepting changes only to the files `allow`
/// writes: the grants and the overlay.
fn repin(home: &Home, checkpoint: &integrity::Checkpoint, mut out: Deferred) -> Result<Code> {
    let binary = crate::install::hook_binary()?;
    let written = [home.grants_path(), home.overlay_path()];
    let lock = integrity::repin_after(home, &binary, HookPins::Keep, checkpoint, &written)?;
    writeln!(out, "✔ lock re-pinned ({} files)", lock.entries.len())?;
    out.finish()?;
    Ok(Code::Ok)
}

/// `--site`, `--dir` or `--remove`: change the overlay, check that the merged
/// policy still lints (restoring the overlay if not), and print the rule exactly
/// as written so the person sees what changed and how to take it back.
fn change_overlay(home: &Home, args: &AllowArgs, out: &mut Deferred) -> Result<()> {
    let path = home.overlay_path();
    let before = Overlay::load(&path)?;
    let mut overlay = before.clone();
    let (verb, rule) = if let Some(id) = &args.remove {
        let ids: Vec<&str> = before.ids().collect();
        let rule = overlay.remove(id).with_context(|| {
            format!(
                "no rule `{id}` in {}; rules there: {}",
                path.display(),
                if ids.is_empty() {
                    "none".to_owned()
                } else {
                    ids.join(", ")
                }
            )
        })?;
        ("removed from", rule)
    } else if let Some(host) = &args.site {
        (
            "added to",
            Entry::Rule(Box::new(overlay.allow_site(host)?.clone())),
        )
    } else {
        let dir = args
            .dir
            .as_deref()
            .context("give --site, --dir or --remove")?;
        let grant = overlay.allow_dir(&dir_spellings(dir)?).clone();
        ("added to", Entry::Dir(grant))
    };
    let ends = args
        .remove
        .is_none()
        .then(|| expiry::set(&mut overlay, rule.id(), args.for_ms));
    // The same site or directory allowed again keeps its id: say so.
    let verb = if ends.is_some() && before.ids().any(|id| id == rule.id()) {
        "updated in"
    } else {
        verb
    };
    // Taking a rule out only narrows; adding or extending one asks the gate.
    let pass = match args.remove {
        Some(_) => None,
        None => Some(crate::gate::pass(home, "openmoat allow")?),
    };
    overlay.save(&path)?;
    if let Err(error) = home.load_policy() {
        before.save(&path)?;
        return Err(error.context(format!("{} left unchanged", path.display())));
    }
    if let Some(pass) = pass {
        pass.record(
            home,
            &format!("rule {} {verb} the allow rules", rule.id()),
            &[],
        );
    }
    writeln!(out, "✔ {verb} {}:", path.display())?;
    for line in openmoat_core::yaml::to_string(&[&rule])?.lines() {
        writeln!(out, "    {line}")?;
    }
    if let Some(ends) = ends {
        writeln!(out, "  {ends}")?;
        if args.dir.is_some() {
            writeln!(
                out,
                "  writes the policy holds for review stay held there (a `.git`, CI and editor \
                 files, and any a later policy adds); deny rules still win: secrets and kernel \
                 files in it stay denied"
            )?;
        }
        writeln!(out, "  undo: openmoat allow --remove {}", rule.id())?;
        warn_if_shadowed(home, rule.id(), out)?;
    }
    Ok(())
}

/// The directory as written (made absolute) and with its symlinks resolved,
/// since the hook checks a path both ways. Refuses a directory that would open
/// the home directory or the whole machine, and one whose name holds glob
/// characters, which a rule would read as wildcards.
fn dir_spellings(dir: &Path) -> Result<Vec<String>> {
    let written = absolute(dir)?;
    let real = std::fs::canonicalize(&written)
        .with_context(|| format!("{} does not exist", written.display()))?;
    ensure!(real.is_dir(), "{} is not a directory", written.display());
    ensure!(
        crate::project::trusted(&written, &crate::home::user_home()?),
        "refusing to allow {}: it is the home directory, one of its ancestors or a \
         filesystem root; name a directory inside it",
        written.display()
    );
    let mut spellings = vec![path_string(&written)];
    let real = path_string(&real);
    if real != spellings[0] {
        spellings.push(real);
    }
    ensure!(
        !spellings
            .iter()
            .any(|s| s.contains(['*', '?', '[', ']', '{', '}', '\\'])),
        "{} contains glob characters; write it in the policy with `openmoat policy edit` instead",
        written.display()
    );
    Ok(spellings)
}

/// A rule a deny already covers can never decide anything; say so rather than
/// let the person believe the command is now allowed.
fn warn_if_shadowed(home: &Home, id: &str, out: &mut Deferred) -> Result<()> {
    let Ok(policy) = home.load_policy() else {
        return Ok(());
    };
    for warning in openmoat_core::lint::warnings(&policy) {
        if warning.rule == id {
            writeln!(out, "warning: {warning}")?;
        }
    }
    Ok(())
}

/// The action a review named, as a grant or rule approves it ([`approvals::approvable`]).
pub(super) fn reviewed(event: &Event) -> Result<Action> {
    let cwd = match event.cwd.as_deref() {
        Some(cwd) => Some(path_string(&absolute(Path::new(cwd))?)),
        None => None,
    };
    let home = path_string(&crate::home::user_home()?);
    event
        .action
        .as_ref()
        .and_then(|a| approvals::approvable(a, cwd.as_deref(), &home))
        .with_context(|| {
            format!(
                "review {} names no file `openmoat allow` can approve (none, or a relative path \
                 without a working directory); allow it with `openmoat policy edit` instead",
                event.id
            )
        })
}

/// The most recent `review` for a shell command or a file: what `--last` takes.
pub(super) fn newest_review(store: &openmoat_audit::Store) -> Result<Option<Event>> {
    Ok(store.recent(LAST_ASK_SEARCH)?.into_iter().find(|e| {
        e.verdict == Verdict::Review
            && matches!(
                e.action,
                Some(
                    Action::Shell { .. }
                        | Action::FsRead { .. }
                        | Action::FsWrite { .. }
                        | Action::Patch { .. }
                        | Action::ReadFiles { .. }
                )
            )
    }))
}
